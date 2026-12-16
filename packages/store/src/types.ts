import type { AntibodyEvent, EventKind } from '@antibody/core'

/** Options for opening a SQLite store. */
export interface StoreOptions {
  /** Data directory that holds `antibody.db` (default `~/.local/share/antibody`). */
  dataDir?: string
  /** Explicit database file path; overrides `dataDir`. `:memory:` is supported. */
  dbPath?: string
  /** Open an existing database read-only (no migrations, no writer registration). */
  readOnly?: boolean
  /** SQLite busy timeout in milliseconds (default 5000). */
  busyTimeoutMs?: number
}

/** Mirrors `antibody.status.v1` `store` block. */
export interface StoreDescription {
  driver: string
  path: string | null
  schema_version: number
  ok: boolean
}

export interface EventCursorKey {
  ts: string
  seq: number | null
  event_id: string
}

export interface EventQueryFilter {
  event_id?: string
  trace_id?: string
  kind?: EventKind
  pid?: number
  source?: string
  /** Inclusive lower bound on `ts` (RFC3339 UTC milliseconds). */
  from?: string
  /** Inclusive upper bound on `ts` (RFC3339 UTC milliseconds). */
  to?: string
  /** Keyset pagination cursor in the unified `(ts, seq, event_id)` total order. */
  after?: EventCursorKey
  order?: 'asc' | 'desc'
  limit?: number
  offset?: number
}

export interface EventQueryResult {
  events: AntibodyEvent[]
  total: number
  limit: number
  offset: number
}

export interface InsertEventsResult {
  inserted: number
  skipped: number
}

export interface PruneOptions {
  /** Delete events with `ts` strictly older than this RFC3339 timestamp. */
  olderThan?: string
  /** Keep only the latest N events (by event time, then seq, then event_id). */
  keepLatest?: number
}

export interface PruneResult {
  deleted_events: number
}

export interface RunRecord {
  run_id: string
  profile: string
  mode: string
  response_mode: string
  trace_id: string | null
  started_at: string
  ended_at: string | null
}

export interface BaselineRecord {
  baseline_id: string
  version: number
  generated_at: string
  content_sha256: string
  content: unknown
  active: boolean
}

export interface ConfigEventRecord {
  generation: number
  kind: string
  version: string | null
  hash: string | null
  loaded_at: string
  status: 'ok' | 'rejected'
  error: string | null
}

export interface CaseRow {
  case_id: string
  run_id: string
  trace_id: string | null
  actor_pid: number
  start_ticks: number
  window_start: string
  window_end: string
  signals: unknown
  packet: unknown
  status: string
  suppressed_by: string | null
  degraded_reason: string | null
  created_at: string
}

export interface AnalysisRow {
  analysis_id: string
  case_id: string
  run_id: string
  analysis_origin: string
  ai_generated: boolean
  verdict: string
  severity: string
  confidence: number
  verdict_hash: string
  evidence_refs: unknown
  record: unknown
  prompt_version: string | null
  tools_version: string | null
  model: string | null
  latency_ms: number | null
  usage: unknown
}

export interface LlmStepRow {
  id?: number
  case_id: string | null
  analysis_id: string | null
  run_id: string | null
  step: number | null
  kind: string
  prompt_version: string | null
  tools_version: string | null
  request_hash: string | null
  tool_name: string | null
  tool_version: string | null
  tool_args_digest: string | null
  tool_status: string | null
  usage: unknown
  latency_ms: number | null
  finish_reason: string | null
  error_code: string | null
}

export interface AlertRow {
  alert_id: string
  case_id: string
  analysis_id: string
  analysis_origin: string
  ai_generated: boolean
  verdict: string
  severity: string
  confidence: number
  status: string
  record: unknown
}

export interface FeedbackRow {
  feedback_id: string
  alert_id: string
  verdict: string
  note: string | null
  actor: string
  created_at: string
}

export interface MemoryItemRow {
  id: string
  type: string
  scope: unknown
  content: unknown
  active: boolean
  source_feedback_id: string | null
  actor: string
  created_at: string
  generation: number
}

export interface ResponseActionRow {
  id: string
  alert_id: string
  case_id: string
  idempotency_key: string
  action: string
  executor: string
  status: string
  target_pid: number | null
  detail: string | null
  created_at: string
}

/**
 * `ctx.store` seam (architecture §6.4). All persistence goes through this
 * interface so the SQLite driver can be swapped (`node:sqlite` today).
 */
export interface Store {
  describe(): StoreDescription
  getSchemaVersion(): number
  listTables(): string[]
  close(): void
  transaction<T>(fn: () => T): T

  insertEvents(events: AntibodyEvent[]): InsertEventsResult
  getEvent(eventId: string): AntibodyEvent | null
  queryEvents(filter?: EventQueryFilter): EventQueryResult
  countEvents(filter?: EventQueryFilter): number
  pruneEvents(options: PruneOptions): PruneResult

  createRun(run: Omit<RunRecord, 'ended_at'>): void
  finishRun(runId: string, endedAt: string): void
  getRun(runId: string): RunRecord | null
  listRuns(limit?: number): RunRecord[]

  insertBaseline(baseline: BaselineRecord): void
  getBaseline(baselineId: string): BaselineRecord | null
  listBaselines(): BaselineRecord[]
  activateBaseline(baselineId: string): void

  insertConfigEvent(event: ConfigEventRecord): void
  listConfigEvents(limit?: number): ConfigEventRecord[]

  insertCase(row: CaseRow): void
  getCase(caseId: string): CaseRow | null
  updateCaseStatus(caseId: string, status: string, extra?: Partial<Pick<CaseRow, 'suppressed_by' | 'degraded_reason'>>): void
  updateCasePacket(caseId: string, packet: unknown): void
  listCases(status?: string, limit?: number): CaseRow[]

  insertAnalysis(row: AnalysisRow): void
  getAnalysis(analysisId: string): AnalysisRow | null
  listAnalyses(caseId?: string, limit?: number): AnalysisRow[]

  insertLlmStep(row: LlmStepRow): void
  listLlmSteps(caseId?: string, limit?: number): LlmStepRow[]

  insertAlert(row: AlertRow): void
  getAlert(alertId: string): AlertRow | null
  updateAlertStatus(alertId: string, status: string): void
  listAlerts(limit?: number): AlertRow[]

  insertFeedback(row: FeedbackRow): void
  listFeedback(alertId?: string): FeedbackRow[]

  insertMemoryItem(row: MemoryItemRow): void
  getMemoryItem(id: string): MemoryItemRow | null
  updateMemoryItemActive(id: string, active: boolean): void
  /** Revoke one memory item (active=false) and record the new memory generation for audit (N8). */
  revokeMemoryItem(id: string, generation: number): void
  listMemoryItems(active?: boolean, limit?: number): MemoryItemRow[]

  insertResponseAction(row: ResponseActionRow): void
  updateResponseAction(
    id: string,
    fields: Partial<Pick<ResponseActionRow, 'action' | 'executor' | 'status' | 'target_pid' | 'detail'>>,
  ): void
  listResponseActions(alertId?: string, limit?: number): ResponseActionRow[]
}
