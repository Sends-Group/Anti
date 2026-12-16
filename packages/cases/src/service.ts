import { Service, type Context } from 'cordis'
import type {} from '@antibody/policy'
import type {} from '@antibody/store'
import {
  AntibodyError,
  DEFAULT_CASE_WINDOW_MS,
  DEFAULT_SENSITIVE_GLOBS,
  DEFAULT_WRITABLE_PATHS,
  SIGNAL_IDS,
  canonicalJson,
  caseIdFor,
  caseSchema,
  newRunId,
  redactArgv,
  type AntibodyCase,
  type AntibodyEvent,
  type Baseline,
  type Mode,
  type ProcessSnapshot,
  type Signal,
  type SignalsConfig,
} from '@antibody/core'
import type { BaselineRecord, Store } from '@antibody/store'
import {
  addProcessSnapshot,
  baselineContentSha256,
  buildBaselineFromEvents,
  selectProcessSnapshot,
  validateBaselineRecord,
  type BuildBaselineOptions,
} from './baseline.js'
import { evaluateActorSignals } from './signals.js'

declare module 'cordis' {
  interface Context {
    cases: CasesService
  }
}

export interface CasesRunOptions {
  runId?: string
  traceId?: string | null
  mode?: Mode
}

export interface ActiveBaseline {
  baseline: Baseline
  generation: number
}

export interface BaselineStatus {
  baseline_id: string | null
  generation: number
  last_error: string | null
}

export interface ActivationResult {
  baseline_id: string
  generation: number
  active: true
  baseline: Baseline
}

export interface LearnBaselineResult {
  baseline: Baseline
  created: boolean
  active: boolean
  generation: number
}

export interface BaselineSummary {
  baseline_id: string
  generation: number
  active: boolean
  valid: boolean
  generated_at: string
  trace_id: string | null
  source: string | null
  processes: number
  destinations: number
  sensitive_reads: number
  event_count: number | null
}

export interface RunStats {
  cases_created: number
  case_ids: string[]
  windows_open: number
  windows_evicted: number
  events_dropped: number
}

interface ActorWindowState {
  key: string
  pid: number
  startTicks: number
  subject: ProcessSnapshot
  traceId: string | null
  hostId: string
  windowStartMs: number
  windowStartWallMs: number
  windowStartTs: string
  windowEndTs: string
  eventCount: number
  events: AntibodyEvent[]
}

const MAX_WINDOW_EVENTS = 4096
const MAX_CONTEXT_ITEMS = 64
const MAX_INDEX_PIDS = 8192
export const MAX_ACTOR_WINDOWS = 2048

function defaultSignalsConfig(): SignalsConfig {
  return {
    window_ms: DEFAULT_CASE_WINDOW_MS,
    writable_exec: {
      enabled: true,
      paths: [...DEFAULT_WRITABLE_PATHS],
      trusted_exes: [],
    },
    sensitive_access: {
      enabled: true,
      globs: [...DEFAULT_SENSITIVE_GLOBS],
    },
    nonbaseline_egress: { enabled: true },
    baseline_deviation: { enabled: true },
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function buildProcessTree(
  subject: ProcessSnapshot,
  index: Map<number, ProcessSnapshot[]>,
): AntibodyCase['context']['process_tree'] {
  const chain: AntibodyCase['context']['process_tree'] = []
  const seen = new Set<string>()
  let current: ProcessSnapshot | undefined = subject
  let guard = 0
  while (current && chain.length < MAX_CONTEXT_ITEMS && guard++ < MAX_CONTEXT_ITEMS * 2) {
    const key = `${current.pid}:${current.start_time_ticks}`
    if (seen.has(key)) break
    seen.add(key)
    chain.unshift({
      pid: current.pid,
      ppid: current.ppid,
      exe: current.exe,
      start_time_ticks: current.start_time_ticks,
    })
    if (current.ppid <= 1) break
    const parent = selectProcessSnapshot(index, current.ppid, current.start_time_ticks)
    if (!parent) break
    current = parent
  }
  return chain
}

function collectFilePaths(events: readonly AntibodyEvent[]): string[] {
  const paths = new Set<string>()
  for (const event of events) {
    if (event.kind === 'file.access' && event.file) paths.add(event.file.path)
  }
  return [...paths].sort().slice(0, MAX_CONTEXT_ITEMS)
}

function collectRemoteEndpoints(events: readonly AntibodyEvent[]): string[] {
  const endpoints = new Set<string>()
  for (const event of events) {
    if (event.kind === 'net.connect' && event.net) {
      endpoints.add(`${event.net.remote.ip}:${event.net.remote.port}`)
    }
  }
  return [...endpoints].sort().slice(0, MAX_CONTEXT_ITEMS)
}

/**
 * `ctx.cases` service (architecture §3.2 / §6.3, N3):
 *   - process correlation table (pid + start_time_ticks snapshots / lineage)
 *   - four deterministic attention signals evaluated per actor event window
 *   - event-time window aggregation with watermark/EOF flush
 *   - deterministic `case_id` and bounded, metadata-only context packet
 *   - persisted `queued` Case queue and `case/created` events
 *   - baseline learn / import / export / active pointer / hot activation
 *
 * The service never calls a model and does not depend on `ctx.llm`; Triage
 * consumes the persisted `queued` Cases in N6.
 */
export class CasesService extends Service {
  static inject = ['store', 'policy']

  private active: ActiveBaseline | null = null
  private activeLastError: string | null = null

  private run: { runId: string; traceId: string | null; mode: Mode } | null = null
  private fallbackRunId: string | null = null
  private actorWindows = new Map<string, ActorWindowState>()
  private processIndex = new Map<number, ProcessSnapshot[]>()
  private ancestorPids = new Set<number>()
  private runStats: RunStats = {
    cases_created: 0,
    case_ids: [],
    windows_open: 0,
    windows_evicted: 0,
    events_dropped: 0,
  }
  private watermarkMs = Number.NEGATIVE_INFINITY
  private flushTimer: ReturnType<typeof setTimeout> | null = null

  constructor(ctx: Context) {
    super(ctx, 'cases')
    ctx.on('event/ingested', (event: AntibodyEvent) => this.handleIngested(event))
    ctx.effect(
      () => () => {
        this.clearFlushTimer()
      },
      'cases-watermark-flush-timer',
    )
    try {
      this.refreshActiveFromStore()
    } catch (error) {
      this.activeLastError = errorMessage(error)
    }
  }

  private get store(): Store {
    return (this.ctx as unknown as { store: Store }).store
  }

  // -------------------------------------------------------------------------
  // Baseline state / lifecycle
  // -------------------------------------------------------------------------

  private readActiveRow(): BaselineRecord | null {
    const rows = this.store.listBaselines()
    return rows.find((row) => row.active) ?? null
  }

  private refreshActiveFromStore(): void {
    const row = this.readActiveRow()
    if (!row) {
      this.active = null
      return
    }
    const baseline = validateBaselineRecord(row.content)
    if (baseline.baseline_id !== row.baseline_id) {
      throw new AntibodyError(
        'E_BASELINE_INVALID',
        `active baseline_id mismatch: row ${row.baseline_id}, content ${baseline.baseline_id}`,
      )
    }
    this.active = { baseline, generation: row.version }
  }

  activeBaseline(): ActiveBaseline | null {
    return this.active
  }

  /** Alias kept for downstream tool/status consumers. */
  getActiveBaseline(): ActiveBaseline | null {
    return this.active
  }

  baselineStatus(): BaselineStatus {
    return {
      baseline_id: this.active?.baseline.baseline_id ?? null,
      generation: this.active?.generation ?? 0,
      last_error: this.activeLastError,
    }
  }

  private validateStoredBaseline(row: BaselineRecord): Baseline {
    const baseline = validateBaselineRecord(row.content)
    if (baseline.baseline_id !== row.baseline_id) {
      throw new AntibodyError(
        'E_BASELINE_INVALID',
        `baseline_id mismatch: row ${row.baseline_id}, content ${baseline.baseline_id}`,
      )
    }
    return baseline
  }

  /**
   * Hot-activate a persisted baseline: validates the record first, bumps the
   * persistent generation (stored in `baselines.version`) inside a SQLite
   * transaction, then swaps the in-memory snapshot. On any failure the previous
   * active baseline and generation stay untouched (`E_BASELINE_INVALID`).
   */
  activateBaseline(baselineId: string): ActivationResult {
    let baseline: Baseline
    try {
      const row = this.store.getBaseline(baselineId)
      if (!row) {
        throw new AntibodyError('E_BASELINE_INVALID', `unknown baseline: ${baselineId}`, {
          baseline_id: baselineId,
        })
      }
      baseline = this.validateStoredBaseline(row)
    } catch (error) {
      this.activeLastError = errorMessage(error)
      throw error
    }

    try {
      this.store.activateBaseline(baselineId)
      const updated = this.store.getBaseline(baselineId)
      if (!updated) {
        throw new AntibodyError('E_BASELINE_INVALID', `unknown baseline after activation: ${baselineId}`)
      }
      const generation = updated.version
      this.active = { baseline, generation }
      this.activeLastError = null
      return { baseline_id: baseline.baseline_id, generation, active: true, baseline }
    } catch (error) {
      this.activeLastError = errorMessage(error)
      throw error
    }
  }

  /**
   * Learn a baseline from normalized events, persist it idempotently and (by
   * default) activate it. Re-learning the same trace yields the same
   * `baseline_id`; if it is already active the generation is left unchanged.
   */
  learnBaselineFromEvents(
    events: readonly AntibodyEvent[],
    options: BuildBaselineOptions & { activate?: boolean } = {},
  ): LearnBaselineResult {
    const policy = this.ctx.policy.get()
    const baseline = buildBaselineFromEvents(events, {
      traceId: options.traceId,
      source: options.source,
      generatedAt: options.generatedAt,
      sensitiveGlobs: options.sensitiveGlobs ?? policy?.signals.sensitive_access.globs,
    })

    const existing = this.store.getBaseline(baseline.baseline_id)
    let created = false
    if (!existing) {
      this.store.insertBaseline({
        baseline_id: baseline.baseline_id,
        version: 0,
        generated_at: baseline.generated_at,
        content_sha256: baselineContentSha256(baseline),
        content: baseline,
        active: false,
      })
      created = true
    } else {
      // Content-addressed id: verify an existing row was not tampered with.
      this.validateStoredBaseline(existing)
    }

    const activeRow = this.readActiveRow()
    const alreadyActive = activeRow?.baseline_id === baseline.baseline_id
    if (options.activate === false) {
      if (alreadyActive) this.refreshActiveFromStore()
      return {
        baseline,
        created,
        active: alreadyActive,
        generation: alreadyActive ? activeRow!.version : 0,
      }
    }
    if (alreadyActive) {
      this.refreshActiveFromStore()
      return {
        baseline,
        created,
        active: true,
        generation: activeRow!.version,
      }
    }
    const activation = this.activateBaseline(baseline.baseline_id)
    return {
      baseline: activation.baseline,
      created,
      active: true,
      generation: activation.generation,
    }
  }

  /** Import a validated baseline record (`antibody.baseline.v1`); optionally activate it. */
  importBaseline(raw: unknown, options: { activate?: boolean } = {}): LearnBaselineResult {
    const baseline = validateBaselineRecord(raw)
    const existing = this.store.getBaseline(baseline.baseline_id)
    let created = false
    if (!existing) {
      this.store.insertBaseline({
        baseline_id: baseline.baseline_id,
        version: 0,
        generated_at: baseline.generated_at,
        content_sha256: baselineContentSha256(baseline),
        content: baseline,
        active: false,
      })
      created = true
    } else {
      const stored = this.validateStoredBaseline(existing)
      if (canonicalJson(stored) !== canonicalJson(baseline)) {
        throw new AntibodyError(
          'E_BASELINE_INVALID',
          `baseline ${baseline.baseline_id} already exists with different content`,
        )
      }
    }

    const activeRow = this.readActiveRow()
    const alreadyActive = activeRow?.baseline_id === baseline.baseline_id
    if (options.activate === true && !alreadyActive) {
      const activation = this.activateBaseline(baseline.baseline_id)
      return { baseline, created, active: true, generation: activation.generation }
    }
    if (alreadyActive) this.refreshActiveFromStore()
    return {
      baseline,
      created,
      active: alreadyActive,
      generation: alreadyActive ? activeRow!.version : 0,
    }
  }

  listBaselines(): BaselineSummary[] {
    return this.store.listBaselines().map((row) => {
      let valid = true
      let baseline: Baseline | null = null
      try {
        baseline = this.validateStoredBaseline(row)
      } catch {
        valid = false
      }
      return {
        baseline_id: row.baseline_id,
        generation: row.version,
        active: row.active,
        valid,
        generated_at: baseline?.generated_at ?? row.generated_at,
        trace_id: baseline?.trace_id ?? null,
        source: baseline?.source ?? null,
        processes: baseline?.processes.length ?? 0,
        destinations: baseline?.destinations.length ?? 0,
        sensitive_reads: baseline?.sensitive_reads.length ?? 0,
        event_count: baseline?.stats?.event_count ?? null,
      }
    })
  }

  getBaseline(baselineId?: string): Baseline {
    const row = baselineId === undefined ? this.readActiveRow() : this.store.getBaseline(baselineId)
    if (!row) {
      throw new AntibodyError(
        'E_BASELINE_INVALID',
        baselineId === undefined ? 'no active baseline' : `unknown baseline: ${baselineId}`,
        baselineId === undefined ? undefined : { baseline_id: baselineId },
      )
    }
    return this.validateStoredBaseline(row)
  }

  exportBaseline(baselineId?: string): Baseline {
    return this.getBaseline(baselineId)
  }

  // -------------------------------------------------------------------------
  // Run lifecycle / Case queue
  // -------------------------------------------------------------------------

  /** Start a new logical ingestion run (resets per-run correlation/windows). */
  beginRun(options: CasesRunOptions = {}): void {
    const policy = this.ctx.policy.get()
    this.clearFlushTimer()
    this.actorWindows.clear()
    this.processIndex.clear()
    this.ancestorPids.clear()
    this.watermarkMs = Number.NEGATIVE_INFINITY
    this.runStats = {
      cases_created: 0,
      case_ids: [],
      windows_open: 0,
      windows_evicted: 0,
      events_dropped: 0,
    }
    this.run = {
      runId: options.runId ?? newRunId(),
      traceId: options.traceId ?? null,
      mode: options.mode ?? policy?.mode ?? 'detect',
    }
  }

  private effectiveMode(): Mode {
    return this.run?.mode ?? this.ctx.policy.get()?.mode ?? 'detect'
  }

  private resolveRunId(): string {
    if (this.run) return this.run.runId
    if (this.fallbackRunId) return this.fallbackRunId
    const latest = this.store.listRuns(1)[0]
    this.fallbackRunId = latest?.run_id ?? newRunId()
    return this.fallbackRunId
  }

  private signalsConfig(): SignalsConfig {
    return this.ctx.policy.get()?.signals ?? defaultSignalsConfig()
  }

  /** Number of Cases persisted in the `queued` state (durable triage queue). */
  pendingCount(): number {
    return this.store.listCases('queued', 100000).length
  }

  /** Number of actor windows currently buffered in memory. */
  openWindowCount(): number {
    return this.actorWindows.size
  }

  getRunStats(): RunStats {
    return {
      cases_created: this.runStats.cases_created,
      case_ids: [...this.runStats.case_ids],
      windows_open: this.actorWindows.size,
      windows_evicted: this.runStats.windows_evicted,
      events_dropped: this.runStats.events_dropped,
    }
  }

  private clearFlushTimer(): void {
    if (this.flushTimer !== null) {
      clearTimeout(this.flushTimer)
      this.flushTimer = null
    }
  }

  /**
   * Wall-clock safety net for streaming ingestion with no further events: flush
   * windows whose local arrival age exceeded window_ms so a short-lived single
   * actor still produces its queued Case without waiting for EOF or a later
   * event from the same actor.
   */
  private scheduleFlushTimer(): void {
    if (this.flushTimer !== null) return
    if (this.actorWindows.size === 0) return
    const windowMs = this.signalsConfig().window_ms ?? DEFAULT_CASE_WINDOW_MS
    let earliest = Number.POSITIVE_INFINITY
    for (const state of this.actorWindows.values()) {
      const deadline = state.windowStartWallMs + windowMs
      if (deadline < earliest) earliest = deadline
    }
    if (!Number.isFinite(earliest)) return
    const delay = Math.max(1, Math.ceil(earliest - Date.now()) + 1)
    const timer = setTimeout(() => {
      this.flushTimer = null
      this.flushExpiredWindows()
    }, delay)
    if (typeof timer === 'object' && timer !== null && 'unref' in timer) {
      ;(timer as { unref?: () => void }).unref?.()
    }
    this.flushTimer = timer
  }

  private flushExpiredWindows(): void {
    const windowMs = this.signalsConfig().window_ms ?? DEFAULT_CASE_WINDOW_MS
    const now = Date.now()
    const created: AntibodyCase[] = []
    try {
      for (const [key, state] of [...this.actorWindows.entries()]) {
        if (now - state.windowStartWallMs >= windowMs) {
          created.push(...this.flushWindow(key))
        }
      }
    } catch (error) {
      this.activeLastError = errorMessage(error)
    }
    if (created.length > 0) {
      void this.emitCreated(created).catch((error) => {
        this.activeLastError = errorMessage(error)
      })
    }
    this.scheduleFlushTimer()
  }

  /** Public single-event entry point (same path as the `event/ingested` listener). */
  async processEvent(event: AntibodyEvent): Promise<void> {
    const created = this.consumeEvent(event)
    await this.emitCreated(created)
  }

  private async handleIngested(event: AntibodyEvent): Promise<void> {
    await this.processEvent(event)
  }

  private async emitCreated(created: readonly AntibodyCase[]): Promise<void> {
    for (const record of created) {
      await this.ctx.parallel('case/created', record)
    }
  }

  private indexProcess(snapshot: ProcessSnapshot): void {
    if (!this.processIndex.has(snapshot.pid) && this.processIndex.size >= MAX_INDEX_PIDS) {
      const oldest = this.processIndex.keys().next().value
      if (oldest !== undefined) this.processIndex.delete(oldest)
    }
    addProcessSnapshot(this.processIndex, snapshot)
  }

  private consumeEvent(event: AntibodyEvent): AntibodyCase[] {
    if (this.effectiveMode() !== 'detect') return []
    this.indexProcess(event.process)
    if (event.process.ppid > 0) this.ancestorPids.add(event.process.ppid)

    const policy = this.ctx.policy.get()
    const windowMs = policy?.signals.window_ms ?? DEFAULT_CASE_WINDOW_MS
    const tsMs = Date.parse(event.ts)
    const key = `${event.process.pid}:${event.process.start_time_ticks}`
    const created: AntibodyCase[] = []

    // Event-time watermark sweep: flush every open actor window older than
    // window_ms, regardless of which actor the new event belongs to.
    if (Number.isFinite(tsMs) && tsMs > this.watermarkMs) this.watermarkMs = tsMs
    if (Number.isFinite(this.watermarkMs) && this.actorWindows.size > 0) {
      for (const [windowKey, state] of [...this.actorWindows.entries()]) {
        if (this.watermarkMs - state.windowStartMs > windowMs) {
          created.push(...this.flushWindow(windowKey))
        }
      }
    }

    let state = this.actorWindows.get(key)
    if (!state) {
      if (this.actorWindows.size >= MAX_ACTOR_WINDOWS) {
        const oldestKey = this.actorWindows.keys().next().value
        if (oldestKey !== undefined) {
          const evicted = this.actorWindows.get(oldestKey)
          if (evicted) {
            this.runStats.windows_evicted += 1
            this.runStats.events_dropped += evicted.eventCount
          }
          this.actorWindows.delete(oldestKey)
        }
      }
      state = {
        key,
        pid: event.process.pid,
        startTicks: event.process.start_time_ticks,
        subject: event.process,
        traceId: event.trace?.trace_id ?? this.run?.traceId ?? null,
        hostId: event.host,
        windowStartMs: Number.isFinite(tsMs) ? tsMs : 0,
        windowStartWallMs: Date.now(),
        windowStartTs: event.ts,
        windowEndTs: event.ts,
        eventCount: 0,
        events: [],
      }
      this.actorWindows.set(key, state)
    }

    state.eventCount++
    state.windowEndTs = event.ts
    if (event.kind === 'process.exec') state.subject = event.process
    if (state.events.length < MAX_WINDOW_EVENTS) state.events.push(event)
    else this.runStats.events_dropped += 1
    this.scheduleFlushTimer()
    return created
  }

  /** Flush every open actor window (replay EOF / explicit drain). */
  async flush(): Promise<AntibodyCase[]> {
    this.clearFlushTimer()
    const created: AntibodyCase[] = []
    for (const key of [...this.actorWindows.keys()]) {
      created.push(...this.flushWindow(key))
    }
    await this.emitCreated(created)
    return created
  }

  /** End the current run: flush open windows and clear the run context. */
  async endRun(): Promise<AntibodyCase[]> {
    const created = await this.flush()
    this.run = null
    this.watermarkMs = Number.NEGATIVE_INFINITY
    return created
  }

  private flushWindow(key: string): AntibodyCase[] {
    const state = this.actorWindows.get(key)
    if (!state) return []
    this.actorWindows.delete(key)
    if (state.events.length === 0) return []

    const signals = this.signalsConfig()
    const baseline = this.active?.baseline ?? null
    const evaluated = evaluateActorSignals(state.events, {
      signals,
      baseline,
      processIndex: this.processIndex,
      ancestorPids: this.ancestorPids,
    })
    if (evaluated.signals.length === 0 || evaluated.first_trigger_event_id === null) return []

    const traceIdOrHost = state.traceId ?? state.hostId
    const caseId = caseIdFor(
      traceIdOrHost,
      state.pid,
      state.startTicks,
      evaluated.first_trigger_event_id,
    )
    if (this.store.getCase(caseId)) return []

    const subject: ProcessSnapshot = { ...state.subject, argv: redactArgv(state.subject.argv) }
    const windowStart = state.windowStartTs
    const windowEnd = state.windowEndTs
    const record: AntibodyCase = {
      schema: 'antibody.case.v1',
      case_id: caseId,
      run_id: this.resolveRunId(),
      trace_id: state.traceId,
      window: { start: windowStart, end: windowEnd },
      signals: evaluated.signals,
      subject,
      context: {
        process_tree: buildProcessTree(subject, this.processIndex),
        file_paths: collectFilePaths(state.events),
        remote_endpoints: collectRemoteEndpoints(state.events),
        event_count: state.eventCount,
        event_time_start: windowStart,
        event_time_end: windowEnd,
      },
      baseline: this.active
        ? { baseline_id: this.active.baseline.baseline_id, generation: this.active.generation }
        : null,
      memory_hints: [],
      status: 'queued',
    }

    const parsed = caseSchema.safeParse(record)
    if (!parsed.success) {
      const first = parsed.error.issues[0]
      throw new AntibodyError(
        'E_INTERNAL',
        `built case ${caseId} failed case.v1 validation${first ? `: ${first.message}` : ''}`,
        { issues: parsed.error.issues },
      )
    }
    const caseRecord = parsed.data

    this.store.insertCase({
      case_id: caseRecord.case_id,
      run_id: caseRecord.run_id,
      trace_id: caseRecord.trace_id,
      actor_pid: state.pid,
      start_ticks: state.startTicks,
      window_start: caseRecord.window.start,
      window_end: caseRecord.window.end,
      signals: caseRecord.signals,
      packet: caseRecord,
      status: 'queued',
      suppressed_by: null,
      degraded_reason: null,
      created_at: windowEnd,
    })
    this.runStats.cases_created++
    this.runStats.case_ids.push(caseRecord.case_id)
    return [caseRecord]
  }
}

export { SIGNAL_IDS }
export default CasesService
