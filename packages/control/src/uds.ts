import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { randomBytes } from 'node:crypto'
import { createConnection, createServer, type Server, type Socket } from 'node:net'
import { dirname, join } from 'node:path'
import {
  AntibodyError,
  controlRequestSchema,
  controlResponseSchema,
  isErrorCode,
  toSerializedError,
  type ControlRequest,
  type ControlResponse,
} from '@antibody/core'
import { resolveDataDir, type Store } from '@antibody/store'

// ---------------------------------------------------------------------------
// Paths & atomic file writes
// ---------------------------------------------------------------------------

export function agentSocketPath(dataDir?: string): string {
  return join(resolveDataDir(dataDir), 'run', 'agent.sock')
}

export function agentHealthPath(dataDir?: string): string {
  return join(resolveDataDir(dataDir), 'health.json')
}

export function writeJsonAtomic(filePath: string, value: unknown, mode = 0o600): void {
  const dir = dirname(filePath)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const tmp = `${filePath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
  try {
    writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, { encoding: 'utf8', mode })
    renameSync(tmp, filePath)
  } catch (error) {
    rmSync(tmp, { force: true })
    throw error
  }
}

// ---------------------------------------------------------------------------
// UDS server (`antibody.control.v1` NDJSON)
// ---------------------------------------------------------------------------

export interface ControlHandlerOutput {
  data: unknown
  /** Optional callback invoked after the response has been flushed to the socket. */
  afterResponse?: () => void
}

export type ControlHandler = (request: ControlRequest) => Promise<ControlHandlerOutput | unknown>

function responseOk(id: string | undefined, data: unknown): ControlResponse {
  const response: Record<string, unknown> = { schema: 'antibody.control.v1', ok: true }
  if (data !== undefined) response.data = data
  if (id !== undefined) response.id = id
  return response as ControlResponse
}

function responseError(id: string | undefined, error: unknown): ControlResponse {
  const serialized = toSerializedError(error)
  const response: Record<string, unknown> = {
    schema: 'antibody.control.v1',
    ok: false,
    error: {
      code: serialized.code,
      message: serialized.message,
      ...(serialized.details !== undefined ? { details: serialized.details } : {}),
    },
  }
  if (id !== undefined) response.id = id
  return response as ControlResponse
}

export interface UdsServerOptions {
  socketPath: string
  handler: ControlHandler
}

/** Local Unix-domain-socket control server: run dir 0700, socket 0600, NDJSON. */
export class ControlUdsServer {
  private readonly socketPath: string
  private readonly handler: ControlHandler
  private server: Server | null = null
  private readonly sockets = new Set<Socket>()
  private activeRequests = 0
  private idleWaiters: Array<() => void> = []
  private stopped = false

  constructor(options: UdsServerOptions) {
    this.socketPath = options.socketPath
    this.handler = options.handler
  }

  get path(): string {
    return this.socketPath
  }

  async start(): Promise<void> {
    const dir = dirname(this.socketPath)
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    try {
      chmodSync(dir, 0o700)
    } catch {
      // best effort on filesystems without POSIX modes
    }
    if (existsSync(this.socketPath)) {
      try {
        const stat = lstatSync(this.socketPath)
        if (stat.isSocket() || stat.isFile() || stat.isSymbolicLink()) {
          unlinkSync(this.socketPath)
        } else {
          throw new AntibodyError('E_INTERNAL', `control socket path exists and is not a socket: ${this.socketPath}`)
        }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
      }
    }
    const server = createServer((socket) => this.handleSocket(socket))
    this.server = server
    await new Promise<void>((resolve, reject) => {
      const onError = (error: Error) => {
        server.off('error', onError)
        reject(new AntibodyError('E_INTERNAL', `failed to listen on control socket ${this.socketPath}: ${error.message}`))
      }
      server.once('error', onError)
      server.listen(this.socketPath, () => {
        server.off('error', onError)
        resolve()
      })
    })
    try {
      chmodSync(this.socketPath, 0o600)
    } catch {
      // best effort
    }
    this.stopped = false
  }

  async stop(): Promise<void> {
    if (this.stopped) return
    this.stopped = true
    const server = this.server
    this.server = null
    let closePromise: Promise<void> = Promise.resolve()
    if (server) {
      closePromise = new Promise<void>((resolve) => {
        server.close(() => resolve())
      })
    }
    // Drain in-flight requests briefly, then tear down remaining connections so
    // `server.close` can finish even when clients keep idle sockets open.
    if (this.activeRequests > 0) {
      await Promise.race([
        new Promise<void>((resolve) => {
          this.idleWaiters.push(resolve)
        }),
        new Promise<void>((resolve) => setTimeout(resolve, 500)),
      ])
    }
    for (const socket of [...this.sockets]) {
      socket.destroy()
    }
    this.sockets.clear()
    await closePromise
    if (existsSync(this.socketPath)) {
      try {
        const stat = lstatSync(this.socketPath)
        if (stat.isSocket()) unlinkSync(this.socketPath)
      } catch {
        // ignore cleanup races
      }
    }
  }

  private handleSocket(socket: Socket): void {
    this.sockets.add(socket)
    let buffer = ''
    let chain = Promise.resolve()
    socket.on('data', (chunk: Buffer | string) => {
      buffer += typeof chunk === 'string' ? chunk : chunk.toString('utf8')
      if (buffer.length > 4 * 1024 * 1024) {
        socket.destroy()
        return
      }
      let index = buffer.indexOf('\n')
      while (index !== -1) {
        const line = buffer.slice(0, index).trim()
        buffer = buffer.slice(index + 1)
        if (line.length > 0) {
          chain = chain.then(() => this.handleLine(socket, line))
        }
        index = buffer.indexOf('\n')
      }
    })
    const cleanup = () => {
      this.sockets.delete(socket)
    }
    socket.on('close', cleanup)
    socket.on('error', cleanup)
  }

  private send(socket: Socket, response: ControlResponse, afterFlush?: () => void): void {
    if (!socket.destroyed && socket.writable) {
      socket.write(`${JSON.stringify(response)}\n`, () => afterFlush?.())
    } else {
      afterFlush?.()
    }
  }

  private async handleLine(socket: Socket, line: string): Promise<void> {
    let parsed: unknown
    try {
      parsed = JSON.parse(line) as unknown
    } catch (error) {
      this.send(
        socket,
        responseError(
          undefined,
          new AntibodyError('E_CONFIG_INVALID', `invalid control message JSON: ${error instanceof Error ? error.message : String(error)}`),
        ),
      )
      return
    }
    const safe = controlRequestSchema.safeParse(parsed)
    if (!safe.success) {
      const maybeId =
        typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed) && typeof (parsed as Record<string, unknown>).id === 'string'
          ? ((parsed as Record<string, unknown>).id as string)
          : undefined
      this.send(
        socket,
        responseError(
          maybeId,
          new AntibodyError('E_CONFIG_INVALID', 'invalid antibody.control.v1 request', {
            issues: safe.error.issues.map((issue) => ({ path: issue.path.join('.'), message: issue.message })),
          }),
        ),
      )
      return
    }
    const request = safe.data
    this.activeRequests += 1
    try {
      const result = await this.handler(request)
      const hasEnvelope =
        typeof result === 'object' && result !== null && !Array.isArray(result) &&
        'data' in (result as Record<string, unknown>)
      const data = hasEnvelope ? (result as ControlHandlerOutput).data : result
      const afterResponse = hasEnvelope ? (result as ControlHandlerOutput).afterResponse : undefined
      const response = responseOk(request.id, data)
      const checked = controlResponseSchema.safeParse(response)
      this.send(socket, (checked.success ? checked.data : response) as ControlResponse, afterResponse)
    } catch (error) {
      this.send(socket, responseError(request.id, error))
    } finally {
      this.activeRequests -= 1
      if (this.activeRequests === 0) {
        const waiters = this.idleWaiters.splice(0)
        for (const resolve of waiters) resolve()
      }
    }
  }
}

// ---------------------------------------------------------------------------
// UDS client
// ---------------------------------------------------------------------------

export interface ControlClientOptions {
  dataDir?: string
  socketPath?: string
  timeoutMs?: number
}

let requestSeq = 0

function isNoAgentSocketError(error: unknown): boolean {
  const code = (error as NodeJS.ErrnoException | undefined)?.code
  return code === 'ENOENT' || code === 'ECONNREFUSED' || code === 'ENOTSOCK' || code === 'EACCES' || code === 'EPIPE'
}

/**
 * Send one `antibody.control.v1` request to the local agent UDS. When no agent
 * socket is reachable the error is `E_NO_AGENT`; remote contract errors are
 * re-thrown as `AntibodyError` with the response code/message/details.
 */
export async function controlRequest(
  op: string,
  args: Record<string, unknown> = {},
  options: ControlClientOptions = {},
): Promise<unknown> {
  const socketPath = options.socketPath ?? agentSocketPath(options.dataDir)
  const timeoutMs = Math.max(100, options.timeoutMs ?? 10_000)
  const id = `req_${++requestSeq}`
  const request: ControlRequest = {
    schema: 'antibody.control.v1',
    op,
    args,
    id,
  }
  const line = `${JSON.stringify(request)}\n`

  return await new Promise<unknown>((resolve, reject) => {
    let settled = false
    let buffer = ''
    const socket = createConnection(socketPath)
    const finish = (fn: () => void) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.destroy()
      fn()
    }
    const timer = setTimeout(() => {
      finish(() => reject(new AntibodyError('E_INTERNAL', `control request ${op} timed out after ${timeoutMs}ms`, {
        op,
        socket: socketPath,
      })))
    }, timeoutMs)
    socket.on('connect', () => {
      socket.write(line)
    })
    socket.on('data', (chunk: Buffer | string) => {
      buffer += typeof chunk === 'string' ? chunk : chunk.toString('utf8')
      const index = buffer.indexOf('\n')
      if (index === -1) return
      const responseLine = buffer.slice(0, index).trim()
      finish(() => {
        let parsed: unknown
        try {
          parsed = JSON.parse(responseLine) as unknown
        } catch (error) {
          reject(new AntibodyError('E_INTERNAL', `invalid control response JSON: ${error instanceof Error ? error.message : String(error)}`))
          return
        }
        const checked = controlResponseSchema.safeParse(parsed)
        if (!checked.success) {
          reject(new AntibodyError('E_INTERNAL', 'invalid antibody.control.v1 response', {
            issues: checked.error.issues.map((issue) => ({ path: issue.path.join('.'), message: issue.message })),
          }))
          return
        }
        const response = checked.data
        if (response.ok) {
          resolve(response.data)
          return
        }
        const code = isErrorCode(response.error.code) ? response.error.code : 'E_INTERNAL'
        reject(new AntibodyError(code, response.error.message, response.error.details))
      })
    })
    socket.on('error', (error) => {
      finish(() => {
        if (isNoAgentSocketError(error)) {
          reject(new AntibodyError('E_NO_AGENT', `no running agent at ${socketPath}`, { socket: socketPath }))
        } else {
          reject(new AntibodyError('E_INTERNAL', `control socket error: ${error.message}`, { socket: socketPath }))
        }
      })
    })
    socket.on('close', () => {
      if (!settled) {
        finish(() => reject(new AntibodyError('E_NO_AGENT', `no running agent at ${socketPath}`, { socket: socketPath })))
      }
    })
  })
}

/** True when a live agent UDS accepts connections at the data dir. */
export async function isAgentReachable(dataDir?: string): Promise<boolean> {
  try {
    await controlRequest('mode.get', {}, { dataDir, timeoutMs: 2000 })
    return true
  } catch (error) {
    if (error instanceof AntibodyError && error.code === 'E_NO_AGENT') return false
    return true
  }
}

export function readHealthFile(dataDir?: string): unknown | null {
  const path = agentHealthPath(dataDir)
  if (!existsSync(path)) return null
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as unknown
  } catch {
    return null
  }
}

export type { Store }
