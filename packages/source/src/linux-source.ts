import { spawn, type ChildProcess } from 'node:child_process'
import { appendFileSync, mkdirSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import {
  P1_RESERVED_EVENT_KINDS,
  isSensitiveKey,
  type AntibodyEvent,
  type CollectorMessage,
  type EventBatch,
  type EventSource,
  type SourceCapabilities,
  type SourceHealth,
  type TraceHeader,
} from '@antibody/core'
import { resolveDataDir } from '@antibody/store'
import {
  COLLECTOR_P0_SOURCES,
  COLLECTOR_P1_SOURCES,
  COLLECTOR_P1_DISABLED_REASON,
  COLLECTOR_SOURCE_NAMES,
  parseCollectorLine,
  probeCollectorCapabilities,
  resolveCollectorBinary,
  sanitizeHost,
  type CapabilityProbeOptions,
  type CapabilityProbeResult,
  type CollectorP0Source,
} from './collector.js'

export interface CollectorRestartOptions {
  /** Initial backoff delay before the first restart (default 250ms). */
  initialDelayMs?: number
  /** Maximum backoff delay (default 5000ms). */
  maxDelayMs?: number
  /** Maximum automatic restarts after an unexpected helper exit (default 5). */
  maxRestarts?: number
}

export interface SourceLinuxOptions {
  dataDir?: string
  /** Explicit helper binary path (overrides `$ANTIBODY_COLLECTOR_BIN` and defaults). */
  binaryPath?: string
  host?: string
  /** File metadata filter: `default` (write/change/perms + sensitive opens) or `all`. */
  fileCapture?: 'default' | 'all'
  /** Optional `dev:ino` target PID namespace passed to the helper as `--pid-ns`. */
  pidNamespace?: string
  /** Collector log path (default `<data-dir>/logs/collector.log`). */
  logPath?: string
  restarts?: CollectorRestartOptions
  helloTimeoutMs?: number
  stopTimeoutMs?: number
  /** Probe overrides/seams (tests simulate Linux/caps/BTF deterministically). */
  probe?: CapabilityProbeOptions
  /** Extra environment variables merged over `process.env` for the helper child. */
  env?: NodeJS.ProcessEnv
  /** Test seam for `node:child_process.spawn`. */
  spawnImpl?: typeof spawn
}

interface DataWaiter {
  resolve: () => void
  timer: NodeJS.Timeout
}

const COLLECTOR_ENV_ALLOWLIST = [
  'PATH',
  'HOME',
  'LANG',
  'LC_ALL',
  'LC_CTYPE',
  'TMPDIR',
  'TMP',
  'TEMP',
  'TZ',
  'USER',
  'LOGNAME',
] as const

/** Minimal child environment for the native sidecar: no ambient secrets/LLM keys. */
function collectorChildEnv(overrides?: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {}
  for (const key of COLLECTOR_ENV_ALLOWLIST) {
    const value = process.env[key]
    if (value !== undefined) env[key] = value
  }
  for (const [key, value] of Object.entries(overrides ?? {})) {
    if (value === undefined) continue
    if (isSensitiveKey(key) || /api_?key|secret|token|passw/i.test(key)) continue
    env[key] = value
  }
  return env
}

const MAX_QUEUED_EVENTS = 50_000
const MAX_LINE_BUFFER = 1_000_000

function sourceForEventKind(kind: AntibodyEvent['kind']): CollectorP0Source | null {
  if (kind === 'process.exec') return 'process'
  if (kind === 'file.access') return 'file'
  if (kind === 'net.connect') return 'net'
  return null
}

function sleep(ms: number): Promise<void> {
  return new Promise((done) => setTimeout(done, ms))
}

/**
 * `source-linux` EventSource plugin (architecture §6.1–§6.2, N10).
 *
 * - Probes platform/helper/BTF/kernel/capabilities before spawning; ineligible
 *   environments stay up and expose per-source `unavailable` + reason.
 * - Manages the native `collector-linux` sidecar lifecycle: spawn, NDJSON
 *   `antibody.collector.v1` parsing, stderr logging to
 *   `<data-dir>/logs/collector.log`, exponential backoff on unexpected exit,
 *   and orphan-free termination (SIGTERM -> grace -> SIGKILL) on `stop()` /
 *   effect disposal.
 * - Emits events through the shared Normalizer pipeline via
 *   `ctx.sources.ingestSource` (re-validated against `antibody.event.v1`),
 *   tracks per-source health / `events_lost`, and keeps P1 sources disabled.
 */
export class SourceLinux implements EventSource {
  readonly name = 'live'
  readonly dataDir: string
  readonly logPath: string
  private readonly options: SourceLinuxOptions
  private readonly probeResultInternal: CapabilityProbeResult
  private readonly healthMap = new Map<string, SourceHealth>()
  private readonly waiters: DataWaiter[] = []
  private readonly helloWaiters = new Set<() => void>()

  private capabilitiesState: SourceCapabilities
  private hostName: string
  private pidNamespaceName: string | null = null
  private collectorVersionName: string | null = null
  private child: ChildProcess | null = null
  private lineBuffer = ''
  private lastStderr = ''
  private protocolErrors = 0
  private lastError: string | null = null
  private started = false
  private starting: Promise<void> | null = null
  private stopping = false
  private stopped = false
  private stopPromise: Promise<void> | null = null
  private helloSeen = false
  private restartTimer: NodeJS.Timeout | null = null
  private restartCount = 0
  private endOfStream = false
  private readonly queue: AntibodyEvent[] = []
  private pendingLost = 0

  constructor(options: SourceLinuxOptions = {}) {
    this.options = options
    this.dataDir = resolveDataDir(options.dataDir)
    const env: NodeJS.ProcessEnv = { ...process.env, ...(options.env ?? {}) }
    const overrides: CapabilityProbeOptions = options.probe ?? {}
    const binaryPath =
      overrides.binaryPath !== undefined
        ? overrides.binaryPath
        : resolveCollectorBinary({
            dataDir: this.dataDir,
            ...(options.binaryPath !== undefined ? { binaryPath: options.binaryPath } : {}),
            env,
            ...(overrides.existsSync ? { exists: overrides.existsSync } : {}),
          })
    this.probeResultInternal = probeCollectorCapabilities({
      dataDir: this.dataDir,
      env,
      binaryPath,
      ...(options.host !== undefined ? { host: options.host } : {}),
      ...overrides,
    })
    this.hostName = sanitizeHost(this.probeResultInternal.host)
    this.logPath = options.logPath !== undefined ? resolve(options.logPath) : join(this.dataDir, 'logs', 'collector.log')
    for (const source of this.probeResultInternal.sources) {
      this.healthMap.set(source.name, { ...source })
    }
    this.capabilitiesState = {
      process: this.probeResultInternal.eligible,
      file: this.probeResultInternal.eligible,
      net: this.probeResultInternal.eligible,
      auth: false,
      persistence: false,
    }
  }

  /** Full probe snapshot used by doctor/status diagnostics. */
  get probeResult(): CapabilityProbeResult {
    return this.probeResultInternal
  }

  /** Marker for recorded trace header (host/collector/source are set by TraceWriter). */
  get header(): Partial<TraceHeader> | null {
    return {
      source: 'live',
      host: this.hostName,
      collector: 'collector-linux',
    }
  }

  get pidNamespace(): string | null {
    return this.pidNamespaceName
  }

  get collectorVersion(): string | null {
    return this.collectorVersionName
  }

  get lastErrorMessage(): string | null {
    return this.lastError
  }

  get protocolErrorCount(): number {
    return this.protocolErrors
  }

  get lastStderrText(): string {
    return this.lastStderr
  }

  capabilities(): SourceCapabilities {
    return { ...this.capabilitiesState }
  }

  health(): SourceHealth[] {
    const ordered: SourceHealth[] = []
    const seen = new Set<string>()
    for (const name of COLLECTOR_SOURCE_NAMES) {
      const entry = this.healthMap.get(name)
      if (entry) {
        ordered.push({ ...entry })
        seen.add(name)
      }
    }
    for (const [name, entry] of this.healthMap) {
      if (!seen.has(name)) ordered.push({ ...entry })
    }
    return ordered
  }

  private logLine(message: string): void {
    const clean = message.replace(/\r?\n/g, ' ').slice(0, 4096)
    try {
      mkdirSync(dirname(this.logPath), { recursive: true, mode: 0o700 })
      appendFileSync(this.logPath, `[${new Date().toISOString()}] ${clean}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      })
    } catch {
      // Logging failures never crash the collector/agent path.
    }
  }

  private sourceEntry(name: string): SourceHealth | undefined {
    return this.healthMap.get(name)
  }

  private setSourceState(name: string, state: SourceHealth['state'], reason: string | null): void {
    const entry = this.sourceEntry(name)
    if (!entry) return
    entry.state = state
    entry.reason = reason
  }

  private p0Names(): readonly string[] {
    return COLLECTOR_P0_SOURCES
  }

  private markAllP0(state: SourceHealth['state'], reason: string | null): void {
    for (const name of this.p0Names()) this.setSourceState(name, state, reason)
  }

  private finishHelloWaiters(): void {
    const pending = [...this.helloWaiters]
    this.helloWaiters.clear()
    for (const finish of pending) finish()
  }

  private notifyWaiters(): void {
    const pending = this.waiters.splice(0)
    for (const waiter of pending) {
      clearTimeout(waiter.timer)
      waiter.resolve()
    }
  }

  private waitForData(timeoutMs: number): Promise<void> {
    if (timeoutMs <= 0) return Promise.resolve()
    return new Promise((resolveWait) => {
      const waiter: DataWaiter = {
        resolve: () => resolveWait(),
        timer: setTimeout(() => {
          const index = this.waiters.indexOf(waiter)
          if (index >= 0) this.waiters.splice(index, 1)
          resolveWait()
        }, timeoutMs),
      }
      this.waiters.push(waiter)
    })
  }

  start(): Promise<void> {
    if (this.starting) return this.starting
    if (this.started) return Promise.resolve()
    this.started = true
    this.starting = this.doStart()
    return this.starting
  }

  private async doStart(): Promise<void> {
    this.stopping = false
    this.stopped = false
    this.endOfStream = false
    if (!this.probeResultInternal.eligible) {
      const reason = this.probeResultInternal.reason ?? 'unavailable'
      this.logLine(`collector unavailable: ${reason}`)
      this.markAllP0('unavailable', reason)
      return
    }
    this.markAllP0('available', null)
    this.spawnCollector()
    await this.waitForHello()
  }

  private collectorArgs(): string[] {
    const args = [
      '--stdio',
      '--file-capture',
      this.options.fileCapture === 'all' ? 'all' : 'default',
      '--exclude-pid',
      String(process.pid),
    ]
    if (this.options.pidNamespace !== undefined && this.options.pidNamespace.length > 0) {
      args.push('--pid-ns', this.options.pidNamespace)
    }
    if (this.options.host !== undefined && this.options.host.length > 0) {
      args.push('--host', this.options.host)
    }
    return args
  }

  private spawnCollector(): void {
    if (this.stopping || this.stopped) return
    const binary = this.probeResultInternal.binary_path
    const args = this.collectorArgs()
    this.lineBuffer = ''
    this.helloSeen = false
    let child: ChildProcess
    try {
      const spawnImpl = this.options.spawnImpl ?? spawn
      const env = collectorChildEnv(this.options.env)
      child = spawnImpl(binary, args, { stdio: ['ignore', 'pipe', 'pipe'], env, detached: false })
    } catch (error) {
      this.handleSpawnFailure(error)
      return
    }
    this.child = child
    this.logLine(`spawned collector pid=${child.pid ?? 'unknown'} bin=${binary} args=${args.join(' ')}`)

    child.stdout?.on('data', (chunk: Buffer | string) => {
      this.handleStdout(chunk.toString('utf8'))
    })
    child.stderr?.on('data', (chunk: Buffer | string) => {
      const text = chunk.toString('utf8')
      this.lastStderr = `${this.lastStderr}${text}`.slice(-4096)
      this.logLine(`stderr: ${text}`)
    })
    child.on('error', (error: Error) => {
      this.logLine(`collector process error: ${error.message}`)
      if (this.child === child) this.handleSpawnFailure(error)
    })
    child.on('exit', (code: number | null, signal: NodeJS.Signals | null) => {
      this.handleChildExit(child, code, signal)
    })
  }

  private async waitForHello(): Promise<void> {
    if (this.helloSeen || this.stopping || this.stopped) {
      this.finishHelloWaiters()
      return
    }
    // No child (spawn threw or already exited): do not block startup.
    if (!this.child) return
    await new Promise<void>((resolveHello) => {
      let settled = false
      const finish = (): void => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        this.helloWaiters.delete(finish)
        resolveHello()
      }
      const timer = setTimeout(() => {
        if (!this.helloSeen && !this.stopping && !this.stopped) {
          this.logLine('collector hello timeout')
          for (const name of this.p0Names()) {
            const entry = this.sourceEntry(name)
            if (entry && entry.state === 'available') {
              this.setSourceState(name, 'degraded', 'collector_no_hello')
            }
          }
        }
        finish()
      }, Math.max(1, this.options.helloTimeoutMs ?? 3000))
      this.helloWaiters.add(finish)
      if (this.helloSeen) finish()
    })
  }

  private handleSpawnFailure(error: unknown): void {
    const code =
      typeof error === 'object' && error !== null && 'code' in error
        ? String((error as { code?: unknown }).code ?? 'spawn_failed')
        : 'spawn_failed'
    const message = error instanceof Error ? error.message : String(error)
    this.lastError = `${code}: ${message}`
    this.child = null
    this.finishHelloWaiters()
    if (this.stopping || this.stopped) return
    this.markAllP0('unavailable', `collector_spawn_failed:${code}`)
    this.logLine(`collector spawn failed: ${code}: ${message}`)
  }

  private handleChildExit(child: ChildProcess, code: number | null, signal: NodeJS.Signals | null): void {
    if (this.child !== child) return
    this.child = null
    this.finishHelloWaiters()
    const exitDesc = signal !== null ? `signal:${signal}` : `code:${String(code)}`
    this.logLine(`collector exited ${exitDesc}`)
    if (this.stopping || this.stopped) return

    const initialDelay = Math.max(0, this.options.restarts?.initialDelayMs ?? 250)
    const maxDelay = Math.max(initialDelay, this.options.restarts?.maxDelayMs ?? 5000)
    const maxRestarts = Math.max(0, Math.floor(this.options.restarts?.maxRestarts ?? 5))
    if (this.restartCount < maxRestarts) {
      const delay = Math.min(maxDelay, initialDelay * 2 ** this.restartCount)
      this.restartCount += 1
      for (const name of this.p0Names()) {
        const entry = this.sourceEntry(name)
        if (entry && entry.state !== 'disabled') {
          this.setSourceState(name, 'degraded', `collector_exited:${exitDesc}`)
        }
      }
      this.logLine(`collector restart scheduled in ${delay}ms (attempt ${this.restartCount}/${maxRestarts})`)
      this.restartTimer = setTimeout(() => {
        this.restartTimer = null
        if (!this.stopping && !this.stopped) this.spawnCollector()
      }, delay)
    } else {
      this.markAllP0('unavailable', `collector_restart_exhausted:${exitDesc}`)
      this.logLine('collector restart budget exhausted; sources marked unavailable')
    }
  }

  private handleStdout(chunk: string): void {
    this.lineBuffer += chunk
    if (this.lineBuffer.length > MAX_LINE_BUFFER) {
      this.logLine('collector stdout line exceeded limit; discarding buffered line')
      this.lineBuffer = ''
      return
    }
    for (;;) {
      const newline = this.lineBuffer.indexOf('\n')
      if (newline === -1) break
      const line = this.lineBuffer.slice(0, newline).replace(/\r$/, '').trim()
      this.lineBuffer = this.lineBuffer.slice(newline + 1)
      if (line.length > 0) this.handleLine(line)
    }
  }

  private handleLine(line: string): void {
    const parsed = parseCollectorLine(line)
    if (!parsed.ok) {
      this.protocolErrors += 1
      this.logLine(`invalid collector message: ${parsed.error}`)
      for (const name of this.p0Names()) {
        const entry = this.sourceEntry(name)
        if (entry && entry.state === 'available') {
          this.setSourceState(name, 'degraded', 'collector_protocol_error')
        }
      }
      return
    }
    const message = parsed.message
    switch (message.type) {
      case 'hello':
        this.handleHello(message)
        break
      case 'event':
        this.handleEvent(message.event)
        break
      case 'health':
        this.handleHealth(message.sources)
        break
      case 'lost':
        this.handleLost(message.source, message.count, message.reason)
        break
      case 'error':
        this.handleError(message.code, message.message)
        break
    }
  }

  private handleHello(message: Extract<CollectorMessage, { type: 'hello' }>): void {
    this.helloSeen = true
    this.collectorVersionName = message.collector_version
    this.hostName = sanitizeHost(message.host)
    this.pidNamespaceName = message.pid_namespace ?? null
    this.capabilitiesState = {
      process: message.capabilities.process,
      file: message.capabilities.file,
      net: message.capabilities.net,
      auth: message.capabilities.auth === true,
      persistence: message.capabilities.persistence === true,
    }
    const caps: Record<string, boolean> = {
      process: message.capabilities.process,
      file: message.capabilities.file,
      net: message.capabilities.net,
    }
    for (const name of this.p0Names()) {
      const entry = this.sourceEntry(name)
      if (!entry) continue
      if (caps[name] === false) {
        this.setSourceState(name, 'unavailable', 'capability_unavailable')
      } else if (entry.events_lost > 0) {
        this.setSourceState(name, 'degraded', `events_lost:${entry.events_lost}`)
      } else {
        this.setSourceState(name, 'available', null)
      }
    }
    // P1 placeholders remain disabled regardless of helper claims in V1.
    for (const name of COLLECTOR_P1_SOURCES) {
      this.setSourceState(name, 'disabled', COLLECTOR_P1_DISABLED_REASON)
    }
    this.logLine(
      `collector hello version=${message.collector_version} host=${this.hostName} pid_namespace=${this.pidNamespaceName ?? 'init'}`,
    )
    this.finishHelloWaiters()
  }

  private handleEvent(event: AntibodyEvent): void {
    if ((P1_RESERVED_EVENT_KINDS as readonly string[]).includes(event.kind)) {
      this.protocolErrors += 1
      this.logLine(`dropping reserved P1 event kind from collector: ${event.kind}`)
      return
    }
    const source = sourceForEventKind(event.kind)
    if (!source) {
      this.protocolErrors += 1
      this.logLine(`dropping event with unsupported kind: ${String(event.kind)}`)
      return
    }
    const entry = this.sourceEntry(source)
    if (entry) {
      entry.events_total += 1
      if (entry.last_event_at === null || event.ts > entry.last_event_at) entry.last_event_at = event.ts
      if (entry.state === 'unavailable' && this.probeResultInternal.eligible) {
        entry.state = entry.events_lost > 0 ? 'degraded' : 'available'
        entry.reason = entry.events_lost > 0 ? `events_lost:${entry.events_lost}` : null
      }
    }
    if (this.queue.length >= MAX_QUEUED_EVENTS) {
      if (entry) {
        entry.events_lost += 1
        entry.state = 'degraded'
        entry.reason = `events_lost:${entry.events_lost}`
      }
      this.pendingLost += 1
      this.logLine(`ingest queue full; dropping ${event.kind} event`)
      return
    }
    this.queue.push(event)
    this.notifyWaiters()
  }

  private handleHealth(sources: ReadonlyArray<SourceHealth>): void {
    for (const reported of sources) {
      const entry = this.sourceEntry(reported.name)
      if (!entry) {
        this.logLine(`health message for unknown source ignored: ${reported.name}`)
        continue
      }
      // Events/lost deltas are counted from `event`/`lost` messages so helper
      // health snapshots cannot double-count; health contributes state/reason.
      if (reported.last_event_at !== null && (entry.last_event_at === null || reported.last_event_at > entry.last_event_at)) {
        entry.last_event_at = reported.last_event_at
      }
      if ((COLLECTOR_P1_SOURCES as readonly string[]).includes(reported.name)) {
        entry.state = 'disabled'
        entry.reason = reported.reason ?? COLLECTOR_P1_DISABLED_REASON
        continue
      }
      if (reported.state === 'disabled') {
        entry.state = 'unavailable'
        entry.reason = reported.reason ?? 'disabled_by_collector'
        continue
      }
      if (reported.state === 'available') {
        if (entry.events_lost > 0) {
          entry.state = 'degraded'
          entry.reason = `events_lost:${entry.events_lost}`
        } else {
          entry.state = 'available'
          entry.reason = null
        }
        continue
      }
      entry.state = reported.state
      entry.reason = reported.reason ?? (reported.state === 'degraded' ? 'degraded' : 'unavailable')
    }
  }

  private handleLost(sourceName: string, count: number, reason: string | undefined): void {
    if (!Number.isFinite(count) || count <= 0) return
    const entry = this.sourceEntry(sourceName)
    if (!entry) {
      this.logLine(`lost message for unknown source ignored: ${sourceName}`)
      return
    }
    if (entry.state === 'disabled') return
    entry.events_lost += Math.floor(count)
    this.pendingLost += Math.floor(count)
    if (entry.state !== 'unavailable') {
      entry.state = 'degraded'
      entry.reason = `events_lost:${entry.events_lost}`
    }
    this.logLine(
      `collector events lost source=${sourceName} count=${Math.floor(count)} total=${entry.events_lost}${reason ? ` reason=${reason}` : ''}`,
    )
  }

  private handleError(code: string, message: string): void {
    this.lastError = `${code}: ${message}`
    this.logLine(`collector error ${code}: ${message}`)
    for (const name of this.p0Names()) {
      const entry = this.sourceEntry(name)
      if (entry && entry.state === 'available') {
        entry.state = 'degraded'
        entry.reason = `collector_error:${code}`
      }
    }
  }

  async nextBatch(max: number, timeoutMs: number): Promise<EventBatch> {
    const limit = Number.isFinite(max) ? Math.max(1, Math.floor(max)) : 256
    const timeout = Number.isFinite(timeoutMs) ? Math.max(0, timeoutMs) : 1000
    const deadline = Date.now() + timeout
    while (this.queue.length === 0 && !this.endOfStream) {
      const remaining = deadline - Date.now()
      if (remaining <= 0) break
      await this.waitForData(remaining)
    }
    const events = this.queue.splice(0, limit)
    const lost = this.pendingLost
    this.pendingLost = 0
    const eof = this.endOfStream && this.queue.length === 0
    return { events, lost, eof }
  }

  private async waitChildExit(child: ChildProcess, timeoutMs: number): Promise<boolean> {
    if (child.exitCode !== null || child.signalCode !== null) return true
    return new Promise<boolean>((resolveExit) => {
      let settled = false
      const finish = (exited: boolean): void => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        resolveExit(exited)
      }
      const timer = setTimeout(() => finish(false), Math.max(1, timeoutMs))
      child.once('exit', () => finish(true))
    })
  }

  stop(): Promise<void> {
    if (this.stopPromise) return this.stopPromise
    this.stopPromise = this.doStop()
    return this.stopPromise
  }

  private async doStop(): Promise<void> {
    if (this.stopped) return
    this.stopping = true
    if (this.restartTimer !== null) {
      clearTimeout(this.restartTimer)
      this.restartTimer = null
    }
    this.finishHelloWaiters()
    const child = this.child
    if (child) {
      if (child.exitCode === null && child.signalCode === null) {
        const stopTimeout = Math.max(1, this.options.stopTimeoutMs ?? 1000)
        try {
          child.kill('SIGTERM')
        } catch {
          // child may already be gone
        }
        const exited = await this.waitChildExit(child, stopTimeout)
        if (!exited && child.exitCode === null && child.signalCode === null) {
          this.logLine('collector did not exit after SIGTERM; sending SIGKILL')
          try {
            child.kill('SIGKILL')
          } catch {
            // ignore
          }
          await Promise.race([this.waitChildExit(child, 500), sleep(100)])
        }
      }
      if (this.child === child) this.child = null
    }
    this.stopping = false
    this.stopped = true
    this.endOfStream = true
    this.notifyWaiters()
    this.logLine('collector stopped')
  }
}

export default SourceLinux
