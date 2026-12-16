import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

/** Repository root (tests/e2e/lib -> repo root). */
export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../..')
export const CLI_BIN = join(REPO_ROOT, 'packages', 'cli', 'dist', 'bin.js')
export const GUARD_PATH = join(REPO_ROOT, 'tests', 'e2e', 'lib', 'no-network.mjs')
export const FIXTURES = join(REPO_ROOT, 'fixtures')

export function fixture(...parts: string[]): string {
  return join(FIXTURES, ...parts)
}

export type CheckStatus = 'PASS' | 'FAIL' | 'SKIP'

export interface AssertionRecord {
  name: string
  ok: boolean
  detail?: string
}

export interface CheckResult {
  id: string
  title: string
  status: CheckStatus
  duration_ms: number
  assertions: AssertionRecord[]
  skipped: string[]
  error?: string
  logs: string[]
  metrics?: Record<string, number | string | null>
}

export class CheckRecorder {
  readonly assertions: AssertionRecord[] = []
  readonly skipped: string[] = []
  readonly logs: string[] = []
  readonly metrics: Record<string, number | string | null> = {}
  private skipWholeReason: string | null = null

  assert(name: string, condition: unknown, detail?: string): void {
    const ok = Boolean(condition)
    this.assertions.push({ name, ok, ...(detail !== undefined ? { detail: String(detail).slice(0, 2000) } : {}) })
    if (!ok) {
      throw new Error(this.failMessage(name, detail))
    }
  }

  assertEqual(name: string, actual: unknown, expected: unknown): void {
    const same = JSON.stringify(actual) === JSON.stringify(expected)
    const detail = same ? undefined : `expected ${truncate(JSON.stringify(expected))} got ${truncate(JSON.stringify(actual))}`
    this.assertions.push({ name, ok: same, ...(detail !== undefined ? { detail } : {}) })
    if (!same) throw new Error(this.failMessage(name, detail))
  }

  log(message: string): void {
    this.logs.push(message)
  }

  metric(name: string, value: number | string | null): void {
    this.metrics[name] = value
  }

  skip(name: string, reason: string): void {
    this.skipped.push(`${name}: ${reason}`)
  }

  skipAll(reason: string): void {
    this.skipWholeReason = reason
  }

  get wholeSkipReason(): string | null {
    return this.skipWholeReason
  }

  private failMessage(name: string, detail?: string): string {
    return detail ? `${name}: ${detail}` : name
  }
}

export function truncate(text: string, max = 1200): string {
  if (text.length <= max) return text
  return `${text.slice(0, max)}...(${text.length - max} more chars)`
}

export interface CliResult {
  cmd: string
  status: number | null
  signal: NodeJS.Signals | null
  stdout: string
  stderr: string
  duration_ms: number
}

export interface RunCliOptions {
  env?: Record<string, string | undefined>
  timeoutMs?: number
}

/** Environment for offline child processes: never pass a real model key by default. */
export function offlineEnv(extra: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env }
  delete env.ANTIBODY_LLM_API_KEY
  const guardImport = `--import=file://${GUARD_PATH}`
  const current = env.NODE_OPTIONS ?? ''
  if (!current.includes(guardImport)) {
    env.NODE_OPTIONS = `${current} ${guardImport}`.trim()
  }
  if (process.env.ANTIBODY_NETGUARD_LOG !== undefined) {
    env.ANTIBODY_NETGUARD_LOG = process.env.ANTIBODY_NETGUARD_LOG
  }
  for (const [key, value] of Object.entries(extra)) {
    if (value === undefined) delete env[key]
    else env[key] = value
  }
  return env
}

export function runCli(args: string[], options: RunCliOptions = {}): CliResult {
  const started = performance.now()
  const result = spawnSync(process.execPath, [CLI_BIN, ...args], {
    cwd: REPO_ROOT,
    env: offlineEnv(options.env ?? {}),
    encoding: 'utf8',
    timeout: options.timeoutMs ?? 60_000,
    maxBuffer: 16 * 1024 * 1024,
  })
  return {
    cmd: `node packages/cli/dist/bin.js ${args.join(' ')}`,
    status: result.status,
    signal: result.signal,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
    duration_ms: performance.now() - started,
  }
}

export function parseJson<T = any>(text: string, label: string): T {
  try {
    return JSON.parse(text) as T
  } catch (error) {
    throw new Error(`${label}: invalid JSON (${error instanceof Error ? error.message : String(error)}): ${truncate(text, 400)}`)
  }
}

export function cliOk(result: CliResult, label: string): any {
  if (result.status !== 0) {
    throw new Error(
      `${label} failed (exit ${result.status}${result.signal ? `, signal ${result.signal}` : ''})\ncmd: ${result.cmd}\nstderr: ${truncate(result.stderr, 1200)}\nstdout: ${truncate(result.stdout, 600)}`,
    )
  }
  const parsed = parseJson<Record<string, any>>(result.stdout, label)
  if (parsed.ok === false) {
    throw new Error(`${label} returned ok=false unexpectedly: ${truncate(result.stdout, 600)}`)
  }
  return parsed
}

export function cliError(result: CliResult, expectedCode: string, label: string): any {
  if (result.status === 0) {
    throw new Error(`${label} unexpectedly succeeded\ncmd: ${result.cmd}\nstdout: ${truncate(result.stdout, 600)}`)
  }
  const parsed = parseJson<Record<string, any>>(result.stderr, `${label} stderr`)
  const code = parsed?.error?.code
  if (code !== expectedCode) {
    throw new Error(`${label}: expected error ${expectedCode}, got ${String(code)}\ncmd: ${result.cmd}\nstderr: ${truncate(result.stderr, 1200)}`)
  }
  return parsed
}

export interface TempDir {
  path: string
  cleanup(): void
}

export function tempDir(prefix = 'antibody-e2e-'): TempDir {
  const path = mkdtempSync(join(tmpdir(), prefix))
  let cleaned = false
  return {
    path,
    cleanup() {
      if (cleaned) return
      cleaned = true
      rmSync(path, { recursive: true, force: true })
    },
  }
}

export async function waitFor(
  check: () => boolean | Promise<boolean>,
  timeoutMs = 8000,
  intervalMs = 50,
  label = 'condition',
): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (await check()) return
    await sleep(intervalMs)
  }
  if (!(await check())) throw new Error(`timed out after ${timeoutMs}ms waiting for ${label}`)
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolveDelay) => setTimeout(resolveDelay, ms))
}

export interface AgentHandle {
  child: ChildProcess
  ready: Record<string, any>
  pid: number
  stdout(): string
  stderr(): string
  stop(signal?: NodeJS.Signals): Promise<{ code: number | null; signal: NodeJS.Signals | null }>
}

export async function startAgent(args: string[], label = 'agent run'): Promise<AgentHandle> {
  const child = spawn(process.execPath, [CLI_BIN, ...args], {
    cwd: REPO_ROOT,
    env: offlineEnv(),
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (chunk) => {
    stdout += chunk.toString('utf8')
  })
  child.stderr?.on('data', (chunk) => {
    stderr += chunk.toString('utf8')
  })
  const ready = await new Promise<Record<string, any>>((resolveReady, rejectReady) => {
    const timer = setTimeout(() => {
      rejectReady(new Error(`${label}: agent did not become ready in 15s\nstdout: ${truncate(stdout)}\nstderr: ${truncate(stderr)}`))
    }, 15_000)
    let done = false
    const onData = () => {
      if (done) return
      const trimmed = stdout.trim()
      if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
        try {
          const parsed = JSON.parse(trimmed) as Record<string, any>
          done = true
          clearTimeout(timer)
          resolveReady(parsed)
        } catch {
          // wait for the full line
        }
      }
      if (child.exitCode !== null && !done) {
        done = true
        clearTimeout(timer)
        rejectReady(new Error(`${label}: agent exited early with ${child.exitCode}\nstdout: ${truncate(stdout)}\nstderr: ${truncate(stderr)}`))
      }
    }
    child.stdout?.on('data', onData)
    child.once('exit', () => onData())
    onData()
  })
  return {
    child,
    ready,
    pid: Number(ready.pid ?? child.pid),
    stdout: () => stdout,
    stderr: () => stderr,
    async stop(signal: NodeJS.Signals = 'SIGTERM') {
      if (child.exitCode !== null || child.signalCode !== null) {
        return { code: child.exitCode, signal: child.signalCode }
      }
      const exit = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolveExit) => {
        child.once('exit', (code, sig) => resolveExit({ code, signal: sig }))
      })
      child.kill(signal)
      const timeout = new Promise<'timeout'>((done) => setTimeout(() => done('timeout'), 8000))
      const raced = await Promise.race([exit, timeout])
      if (raced === 'timeout') {
        child.kill('SIGKILL')
        return exit
      }
      return raced
    },
  }
}

export async function stopAgentSafe(agent: AgentHandle | null): Promise<void> {
  if (!agent) return
  try {
    await agent.stop('SIGTERM')
  } catch {
    try {
      agent.child.kill('SIGKILL')
    } catch {
      // ignore
    }
  }
}

/** Recursively list files under a directory. */
export function listFilesRecursive(dir: string, ignoreDirs: Set<string> = new Set()): string[] {
  const out: string[] = []
  if (!existsSync(dir)) return out
  const walk = (current: string) => {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (ignoreDirs.has(entry.name)) continue
        walk(join(current, entry.name))
      } else if (entry.isFile()) {
        out.push(join(current, entry.name))
      }
    }
  }
  walk(dir)
  return out
}

/** Scan every file (bytes) under a directory for a token; returns matching file paths. */
export function scanDirectoryForToken(dir: string, token: string, ignoreDirs = new Set(['.git', 'node_modules', 'dist'])): string[] {
  const needle = Buffer.from(token, 'utf8')
  const hit: string[] = []
  for (const file of listFilesRecursive(dir, ignoreDirs)) {
    try {
      const data = readFileSync(file)
      if (data.indexOf(needle) !== -1) hit.push(file)
    } catch {
      // ignore unreadable files
    }
  }
  return hit
}

export function scanTextForToken(text: string, token: string): boolean {
  return text.includes(token)
}

export function readJsonFile<T = any>(path: string): T {
  return JSON.parse(readFileSync(path, 'utf8')) as T
}

export function readNdjson<T = any>(path: string, skipHeader = true): T[] {
  const lines = readFileSync(path, 'utf8')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
  return (skipHeader ? lines.slice(1) : lines).map((line) => JSON.parse(line) as T)
}

/** Extract attack-fixture sample tokens (process paths/argv/hashes/ips/ids) for leakage scans. */
export function attackSampleTokens(): string[] {
  const events = readNdjson<Record<string, any>>(fixture('traces', 'attack.trace.ndjson'), true)
  const tokens = new Set<string>()
  const add = (value: unknown, minLength = 1) => {
    if (typeof value === 'string' && value.length >= minLength) tokens.add(value)
  }
  for (const event of events) {
    add(event.trace?.trace_id)
    add(event.event_id)
    add(event.process?.exe)
    add(event.process?.exe_sha256)
    add(event.process?.cwd, 6)
    for (const arg of event.process?.argv ?? []) add(arg, 6)
    if (event.file) add(event.file.path)
    if (event.net) {
      add(event.net.remote?.ip)
      add(event.net.local?.ip)
    }
  }
  return [...tokens]
}

export function assertFileExists(path: string): void {
  if (!existsSync(path)) throw new Error(`expected file to exist: ${path}`)
}

export function fileMode(path: string): number {
  return statSync(path).mode & 0o777
}

export function writeTempFile(dir: string, name: string, content: string): string {
  const path = join(dir, name)
  writeFileSync(path, content, 'utf8')
  return path
}
