import { chmodSync, existsSync, mkdirSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import { DatabaseSync, type SQLInputValue } from 'node:sqlite'
import {
  AntibodyError,
  EVENT_KINDS,
  PATTERNS,
  canonicalJson,
  type AntibodyEvent,
  type EventKind,
} from '@antibody/core'
import { LATEST_SCHEMA_VERSION, MIGRATIONS } from './migrations.js'
import type {
  AlertRow,
  AnalysisRow,
  BaselineRecord,
  CaseRow,
  ConfigEventRecord,
  EventQueryFilter,
  EventQueryResult,
  FeedbackRow,
  InsertEventsResult,
  LlmStepRow,
  MemoryItemRow,
  PruneOptions,
  PruneResult,
  ResponseActionRow,
  RunRecord,
  Store,
  StoreDescription,
  StoreOptions,
} from './types.js'

export const DEFAULT_DATA_DIR_NAME = join('.local', 'share', 'antibody')
export const DB_FILE_NAME = 'antibody.db'

/** Default data directory: `$ANTIBODY_DATA_DIR` or `~/.local/share/antibody`. */
export function defaultDataDir(): string {
  const fromEnv = process.env.ANTIBODY_DATA_DIR
  if (fromEnv && fromEnv.trim().length > 0) return resolve(fromEnv)
  return join(homedir(), DEFAULT_DATA_DIR_NAME)
}

export function resolveDataDir(dataDir?: string): string {
  if (dataDir === undefined || dataDir === '') return defaultDataDir()
  return resolve(dataDir)
}

/** Resolve the SQLite file path for a data directory. */
export function dbPathForDataDir(dataDir?: string): string {
  return join(resolveDataDir(dataDir), DB_FILE_NAME)
}

/**
 * Process-wide single-writer guard: at most one writable Store per database
 * file in this process. Cross-process contention is handled by SQLite
 * `BEGIN IMMEDIATE` + busy_timeout and surfaces as `E_DB_BUSY`.
 */
const ACTIVE_WRITERS = new Set<string>()

export function mapSqliteError(error: unknown): AntibodyError {
  if (error instanceof AntibodyError) return error
  const message = error instanceof Error ? error.message : String(error)
  if (/SQLITE_BUSY|SQLITE_LOCKED|database is locked|database table is locked/i.test(message)) {
    return new AntibodyError('E_DB_BUSY', `database is busy: ${message}`)
  }
  return new AntibodyError('E_DB_ERROR', message)
}

function parseJson(value: unknown): unknown {
  if (typeof value !== 'string') return value
  try {
    return JSON.parse(value)
  } catch {
    return value
  }
}

function jsonColumn(value: unknown): string | null {
  if (value === undefined || value === null) return null
  return canonicalJson(value)
}

function tightenPermissions(dbPath: string): void {
  if (dbPath === ':memory:') return
  const dir = dirname(dbPath)
  for (const [path, mode] of [
    [dir, 0o700],
    [dbPath, 0o600],
    [`${dbPath}-wal`, 0o600],
    [`${dbPath}-shm`, 0o600],
  ] as const) {
    try {
      if (existsSync(path)) chmodSync(path, mode)
    } catch {
      // Best-effort POSIX permissions (Windows / unsupported filesystems ignore).
    }
  }
}

const TIMESTAMP_RE = new RegExp(PATTERNS.timestamp)

function assertTimestamp(value: string, field: string): void {
  if (!TIMESTAMP_RE.test(value)) {
    throw new AntibodyError('E_CONFIG_INVALID', `${field} must be an RFC3339 UTC millisecond timestamp`, { field, value })
  }
}

export class SqliteStore implements Store {
  readonly dbPath: string
  readonly readOnly: boolean
  private db: DatabaseSync | null
  private closed = false
  private txDepth = 0
  private writerRegistered = false

  constructor(options: StoreOptions = {}) {
    this.readOnly = options.readOnly === true
    const explicit = options.dbPath
    if (explicit === ':memory:') {
      this.dbPath = ':memory:'
    } else if (explicit !== undefined) {
      this.dbPath = isAbsolute(explicit) ? explicit : resolve(explicit)
    } else {
      this.dbPath = dbPathForDataDir(options.dataDir)
    }

    const busyTimeout = Math.max(0, Math.floor(options.busyTimeoutMs ?? 5000))

    if (this.readOnly) {
      if (this.dbPath !== ':memory:' && !existsSync(this.dbPath)) {
        throw new AntibodyError('E_DB_ERROR', `database not found: ${this.dbPath}`)
      }
      try {
        this.db = new DatabaseSync(this.dbPath, { readOnly: true })
      } catch (error) {
        throw mapSqliteError(error)
      }
      this.execRaw(`PRAGMA busy_timeout = ${busyTimeout}`)
      this.execRaw('PRAGMA query_only = ON')
      return
    }

    if (this.dbPath !== ':memory:') {
      if (ACTIVE_WRITERS.has(this.dbPath)) {
        throw new AntibodyError('E_DB_BUSY', `another writer already owns database: ${this.dbPath}`)
      }
      try {
        mkdirSync(dirname(this.dbPath), { recursive: true, mode: 0o700 })
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        throw new AntibodyError('E_DB_ERROR', `failed to create data directory: ${message}`)
      }
    }

    let db: DatabaseSync | null = null
    try {
      db = new DatabaseSync(this.dbPath)
      this.db = db
      this.execRaw(`PRAGMA busy_timeout = ${busyTimeout}`)
      this.execRaw('PRAGMA journal_mode = WAL')
      this.execRaw('PRAGMA synchronous = NORMAL')
      this.execRaw('PRAGMA foreign_keys = ON')
      this.migrate()
      if (this.dbPath !== ':memory:') {
        tightenPermissions(this.dbPath)
      }
      if (this.dbPath !== ':memory:') {
        ACTIVE_WRITERS.add(this.dbPath)
        this.writerRegistered = true
      }
    } catch (error) {
      try {
        db?.close()
      } catch {
        // ignore close errors during failed open
      }
      this.db = null
      throw mapSqliteError(error)
    }
  }

  // -------------------------------------------------------------------------
  // Low-level helpers (map SQLite errors to contract codes)
  // -------------------------------------------------------------------------

  private requireDb(): DatabaseSync {
    if (this.closed || !this.db) {
      throw new AntibodyError('E_DB_ERROR', 'store is closed')
    }
    return this.db
  }

  private execRaw(sql: string): void {
    this.requireDb().exec(sql)
  }

  private exec(sql: string): void {
    try {
      this.requireDb().exec(sql)
    } catch (error) {
      throw mapSqliteError(error)
    }
  }

  private run(sql: string, ...params: SQLInputValue[]): { changes: number; lastInsertRowid: number } {
    try {
      const result = this.requireDb().prepare(sql).run(...params)
      return { changes: Number(result.changes), lastInsertRowid: Number(result.lastInsertRowid) }
    } catch (error) {
      throw mapSqliteError(error)
    }
  }

  private get<T>(sql: string, ...params: SQLInputValue[]): T | undefined {
    try {
      return this.requireDb().prepare(sql).get(...params) as unknown as T | undefined
    } catch (error) {
      throw mapSqliteError(error)
    }
  }

  private all<T>(sql: string, ...params: SQLInputValue[]): T[] {
    try {
      return this.requireDb().prepare(sql).all(...params) as unknown as T[]
    } catch (error) {
      throw mapSqliteError(error)
    }
  }

  private migrate(): void {
    this.execRaw(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`)
    const applied = new Set(
      this.all<{ version: number }>('SELECT version FROM schema_migrations ORDER BY version').map((row) => Number(row.version)),
    )
    for (const migration of MIGRATIONS) {
      if (applied.has(migration.version)) continue
      const now = new Date().toISOString()
      try {
        this.execRaw('BEGIN IMMEDIATE')
        this.execRaw(migration.sql)
        this.run('INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)', migration.version, now)
        this.execRaw('COMMIT')
      } catch (error) {
        try {
          this.execRaw('ROLLBACK')
        } catch {
          // ignore rollback failure
        }
        throw error
      }
    }
  }

  transaction<T>(fn: () => T): T {
    this.requireDb()
    if (this.txDepth > 0) {
      this.txDepth++
      try {
        return fn()
      } finally {
        this.txDepth--
      }
    }
    try {
      this.execRaw('BEGIN IMMEDIATE')
    } catch (error) {
      throw mapSqliteError(error)
    }
    this.txDepth = 1
    try {
      const result = fn()
      this.execRaw('COMMIT')
      return result
    } catch (error) {
      try {
        this.execRaw('ROLLBACK')
      } catch {
        // ignore rollback failure; surface original error
      }
      throw mapSqliteError(error)
    } finally {
      this.txDepth = 0
    }
  }

  // -------------------------------------------------------------------------
  // Lifecycle / metadata
  // -------------------------------------------------------------------------

  describe(): StoreDescription {
    if (this.closed) {
      return { driver: 'sqlite', path: this.dbPath === ':memory:' ? null : this.dbPath, schema_version: 0, ok: false }
    }
    return {
      driver: 'sqlite',
      path: this.dbPath === ':memory:' ? null : this.dbPath,
      schema_version: this.getSchemaVersion(),
      ok: true,
    }
  }

  getSchemaVersion(): number {
    const row = this.get<{ version: number | null }>('SELECT MAX(version) AS version FROM schema_migrations')
    return row?.version === null || row?.version === undefined ? 0 : Number(row.version)
  }

  listTables(): string[] {
    return this.all<{ name: string }>(
      `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`,
    ).map((row) => row.name)
  }

  get journalMode(): string {
    const row = this.get<{ journal_mode: string }>('PRAGMA journal_mode')
    return row?.journal_mode ?? ''
  }

  close(): void {
    if (this.closed) return
    this.closed = true
    try {
      this.db?.close()
    } catch {
      // ignore close errors
    }
    this.db = null
    if (this.writerRegistered) {
      ACTIVE_WRITERS.delete(this.dbPath)
      this.writerRegistered = false
    }
  }

  // -------------------------------------------------------------------------
  // Events
  // -------------------------------------------------------------------------

  insertEvents(events: AntibodyEvent[]): InsertEventsResult {
    if (events.length === 0) return { inserted: 0, skipped: 0 }
    let inserted = 0
    this.transaction(() => {
      for (const event of events) {
        const result = this.run(
          `INSERT INTO events (event_id, trace_id, seq, ts, kind, pid, source, payload_json, schema)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT DO NOTHING`,
          event.event_id,
          event.trace?.trace_id ?? null,
          event.trace?.seq ?? null,
          event.ts,
          event.kind,
          event.process.pid,
          event.source,
          canonicalJson(event),
          event.schema,
        )
        if (result.changes > 0) inserted++
      }
    })
    return { inserted, skipped: events.length - inserted }
  }

  getEvent(eventId: string): AntibodyEvent | null {
    const row = this.get<{ payload_json: string }>('SELECT payload_json FROM events WHERE event_id = ?', eventId)
    if (!row) return null
    return JSON.parse(row.payload_json) as AntibodyEvent
  }

  private buildEventWhere(filter: EventQueryFilter): { clause: string; params: SQLInputValue[] } {
    const where: string[] = []
    const params: SQLInputValue[] = []
    if (filter.event_id !== undefined) {
      where.push('event_id = ?')
      params.push(filter.event_id)
    }
    if (filter.trace_id !== undefined) {
      where.push('trace_id = ?')
      params.push(filter.trace_id)
    }
    if (filter.kind !== undefined) {
      if (!(EVENT_KINDS as readonly string[]).includes(filter.kind)) {
        throw new AntibodyError('E_CONFIG_INVALID', `unknown event kind filter: ${String(filter.kind)}`)
      }
      where.push('kind = ?')
      params.push(filter.kind)
    }
    if (filter.pid !== undefined) {
      if (!Number.isInteger(filter.pid) || filter.pid < 0) {
        throw new AntibodyError('E_CONFIG_INVALID', `pid filter must be a non-negative integer`, { pid: filter.pid })
      }
      where.push('pid = ?')
      params.push(filter.pid)
    }
    if (filter.source !== undefined) {
      where.push('source = ?')
      params.push(filter.source)
    }
    if (filter.from !== undefined) {
      assertTimestamp(filter.from, 'from')
      where.push('ts >= ?')
      params.push(filter.from)
    }
    if (filter.to !== undefined) {
      assertTimestamp(filter.to, 'to')
      where.push('ts <= ?')
      params.push(filter.to)
    }
    if (filter.after !== undefined) {
      assertTimestamp(filter.after.ts, 'after.ts')
      const seq = filter.after.seq ?? -1
      where.push(
        '(ts > ? OR (ts = ? AND (COALESCE(seq, -1) > ? OR (COALESCE(seq, -1) = ? AND event_id > ?))))',
      )
      params.push(filter.after.ts, filter.after.ts, seq, seq, filter.after.event_id)
    }
    return { clause: where.length > 0 ? `WHERE ${where.join(' AND ')}` : '', params }
  }

  queryEvents(filter: EventQueryFilter = {}): EventQueryResult {
    const limit = filter.limit ?? 100
    const offset = filter.offset ?? 0
    if (!Number.isInteger(limit) || limit < 1 || limit > 1000) {
      throw new AntibodyError('E_CONFIG_INVALID', `limit must be an integer between 1 and 1000`, { limit })
    }
    if (!Number.isInteger(offset) || offset < 0) {
      throw new AntibodyError('E_CONFIG_INVALID', `offset must be a non-negative integer`, { offset })
    }
    const order = filter.order ?? 'asc'
    if (order !== 'asc' && order !== 'desc') {
      throw new AntibodyError('E_CONFIG_INVALID', `order must be asc or desc`, { order })
    }
    const dir = order === 'desc' ? 'DESC' : 'ASC'
    const { clause, params } = this.buildEventWhere(filter)
    const totalRow = this.get<{ n: number }>(`SELECT COUNT(*) AS n FROM events ${clause}`, ...params)
    const rows = this.all<{ payload_json: string }>(
      `SELECT payload_json FROM events ${clause}
       ORDER BY ts ${dir}, COALESCE(seq, -1) ${dir}, event_id ${dir}
       LIMIT ? OFFSET ?`,
      ...params,
      limit,
      offset,
    )
    return {
      events: rows.map((row) => JSON.parse(row.payload_json) as AntibodyEvent),
      total: Number(totalRow?.n ?? 0),
      limit,
      offset,
    }
  }

  countEvents(filter: EventQueryFilter = {}): number {
    const { clause, params } = this.buildEventWhere(filter)
    const row = this.get<{ n: number }>(`SELECT COUNT(*) AS n FROM events ${clause}`, ...params)
    return Number(row?.n ?? 0)
  }

  pruneEvents(options: PruneOptions): PruneResult {
    if (options.olderThan === undefined && options.keepLatest === undefined) {
      return { deleted_events: 0 }
    }
    if (options.olderThan !== undefined) assertTimestamp(options.olderThan, 'olderThan')
    if (options.keepLatest !== undefined && (!Number.isInteger(options.keepLatest) || options.keepLatest < 0)) {
      throw new AntibodyError('E_CONFIG_INVALID', `keepLatest must be a non-negative integer`, {
        keepLatest: options.keepLatest,
      })
    }
    let deleted = 0
    this.transaction(() => {
      if (options.olderThan !== undefined) {
        const res = this.run('DELETE FROM events WHERE ts < ?', options.olderThan)
        deleted += res.changes
      }
      if (options.keepLatest !== undefined) {
        if (options.keepLatest === 0) {
          const res = this.run('DELETE FROM events')
          deleted += res.changes
        } else {
          const res = this.run(
            `DELETE FROM events WHERE event_id NOT IN (
               SELECT event_id FROM events ORDER BY ts DESC, seq DESC, event_id DESC LIMIT ?
             )`,
            options.keepLatest,
          )
          deleted += res.changes
        }
      }
    })
    return { deleted_events: deleted }
  }

  // -------------------------------------------------------------------------
  // Runs
  // -------------------------------------------------------------------------

  createRun(run: Omit<RunRecord, 'ended_at'>): void {
    this.run(
      `INSERT INTO runs (run_id, profile, mode, response_mode, trace_id, started_at, ended_at)
       VALUES (?, ?, ?, ?, ?, ?, NULL)`,
      run.run_id,
      run.profile,
      run.mode,
      run.response_mode,
      run.trace_id,
      run.started_at,
    )
  }

  finishRun(runId: string, endedAt: string): void {
    this.run('UPDATE runs SET ended_at = ? WHERE run_id = ?', endedAt, runId)
  }

  private mapRun(row: Record<string, unknown>): RunRecord {
    return {
      run_id: String(row.run_id),
      profile: String(row.profile),
      mode: String(row.mode),
      response_mode: String(row.response_mode),
      trace_id: row.trace_id === null || row.trace_id === undefined ? null : String(row.trace_id),
      started_at: String(row.started_at),
      ended_at: row.ended_at === null || row.ended_at === undefined ? null : String(row.ended_at),
    }
  }

  getRun(runId: string): RunRecord | null {
    const row = this.get<Record<string, unknown>>('SELECT * FROM runs WHERE run_id = ?', runId)
    return row ? this.mapRun(row) : null
  }

  listRuns(limit = 100): RunRecord[] {
    const rows = this.all<Record<string, unknown>>('SELECT * FROM runs ORDER BY started_at DESC, run_id DESC LIMIT ?', limit)
    return rows.map((row) => this.mapRun(row))
  }

  // -------------------------------------------------------------------------
  // Baselines
  // -------------------------------------------------------------------------

  insertBaseline(baseline: BaselineRecord): void {
    this.run(
      `INSERT INTO baselines (baseline_id, version, generated_at, content_sha256, content_json, active)
       VALUES (?, ?, ?, ?, ?, ?)`,
      baseline.baseline_id,
      baseline.version,
      baseline.generated_at,
      baseline.content_sha256,
      canonicalJson(baseline.content),
      baseline.active ? 1 : 0,
    )
  }

  private mapBaseline(row: Record<string, unknown>): BaselineRecord {
    return {
      baseline_id: String(row.baseline_id),
      version: Number(row.version),
      generated_at: String(row.generated_at),
      content_sha256: String(row.content_sha256),
      content: parseJson(row.content_json),
      active: Number(row.active) === 1,
    }
  }

  getBaseline(baselineId: string): BaselineRecord | null {
    const row = this.get<Record<string, unknown>>('SELECT * FROM baselines WHERE baseline_id = ?', baselineId)
    return row ? this.mapBaseline(row) : null
  }

  listBaselines(): BaselineRecord[] {
    return this.all<Record<string, unknown>>('SELECT * FROM baselines ORDER BY baseline_id ASC').map((row) =>
      this.mapBaseline(row),
    )
  }

  activateBaseline(baselineId: string): void {
    this.transaction(() => {
      const exists = this.get<{ n: number }>('SELECT COUNT(*) AS n FROM baselines WHERE baseline_id = ?', baselineId)
      if (!exists || Number(exists.n) === 0) {
        throw new AntibodyError('E_BASELINE_INVALID', `unknown baseline: ${baselineId}`, { baseline_id: baselineId })
      }
      // `version` carries the activation generation: every activation bumps a
      // persistent, monotonically increasing generation (architecture §6.3).
      const maxRow = this.get<{ v: number | null }>('SELECT MAX(version) AS v FROM baselines')
      const nextGeneration = Number(maxRow?.v ?? 0) + 1
      this.run('UPDATE baselines SET active = 0 WHERE active = 1')
      this.run('UPDATE baselines SET active = 1, version = ? WHERE baseline_id = ?', nextGeneration, baselineId)
    })
  }

  // -------------------------------------------------------------------------
  // Config events
  // -------------------------------------------------------------------------

  insertConfigEvent(event: ConfigEventRecord): void {
    this.run(
      `INSERT INTO config_events (generation, kind, version, hash, loaded_at, status, error)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      event.generation,
      event.kind,
      event.version,
      event.hash,
      event.loaded_at,
      event.status,
      event.error,
    )
  }

  listConfigEvents(limit = 100): ConfigEventRecord[] {
    return this.all<Record<string, unknown>>(
      'SELECT * FROM config_events ORDER BY generation DESC LIMIT ?',
      limit,
    ).map((row) => ({
      generation: Number(row.generation),
      kind: String(row.kind),
      version: row.version === null || row.version === undefined ? null : String(row.version),
      hash: row.hash === null || row.hash === undefined ? null : String(row.hash),
      loaded_at: String(row.loaded_at),
      status: String(row.status) === 'ok' ? 'ok' : 'rejected',
      error: row.error === null || row.error === undefined ? null : String(row.error),
    }))
  }

  // -------------------------------------------------------------------------
  // Cases
  // -------------------------------------------------------------------------

  insertCase(row: CaseRow): void {
    this.run(
      `INSERT INTO cases (case_id, run_id, trace_id, actor_pid, start_ticks, window_start, window_end,
         signals_json, packet_json, status, suppressed_by, degraded_reason, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      row.case_id,
      row.run_id,
      row.trace_id,
      row.actor_pid,
      row.start_ticks,
      row.window_start,
      row.window_end,
      canonicalJson(row.signals),
      canonicalJson(row.packet),
      row.status,
      row.suppressed_by,
      row.degraded_reason,
      row.created_at,
    )
  }

  private mapCase(row: Record<string, unknown>): CaseRow {
    return {
      case_id: String(row.case_id),
      run_id: String(row.run_id),
      trace_id: row.trace_id === null || row.trace_id === undefined ? null : String(row.trace_id),
      actor_pid: Number(row.actor_pid),
      start_ticks: Number(row.start_ticks),
      window_start: String(row.window_start),
      window_end: String(row.window_end),
      signals: parseJson(row.signals_json),
      packet: parseJson(row.packet_json),
      status: String(row.status),
      suppressed_by: row.suppressed_by === null || row.suppressed_by === undefined ? null : String(row.suppressed_by),
      degraded_reason:
        row.degraded_reason === null || row.degraded_reason === undefined ? null : String(row.degraded_reason),
      created_at: String(row.created_at),
    }
  }

  getCase(caseId: string): CaseRow | null {
    const row = this.get<Record<string, unknown>>('SELECT * FROM cases WHERE case_id = ?', caseId)
    return row ? this.mapCase(row) : null
  }

  updateCaseStatus(
    caseId: string,
    status: string,
    extra: Partial<Pick<CaseRow, 'suppressed_by' | 'degraded_reason'>> = {},
  ): void {
    const sets = ['status = ?']
    const params: SQLInputValue[] = [status]
    if (extra.suppressed_by !== undefined) {
      sets.push('suppressed_by = ?')
      params.push(extra.suppressed_by)
    }
    if (extra.degraded_reason !== undefined) {
      sets.push('degraded_reason = ?')
      params.push(extra.degraded_reason)
    }
    params.push(caseId)
    this.run(`UPDATE cases SET ${sets.join(', ')} WHERE case_id = ?`, ...params)
  }

  updateCasePacket(caseId: string, packet: unknown): void {
    this.run('UPDATE cases SET packet_json = ? WHERE case_id = ?', JSON.stringify(packet), caseId)
  }

  listCases(status?: string, limit = 100): CaseRow[] {
    const rows = status
      ? this.all<Record<string, unknown>>(
          'SELECT * FROM cases WHERE status = ? ORDER BY created_at DESC, case_id DESC LIMIT ?',
          status,
          limit,
        )
      : this.all<Record<string, unknown>>('SELECT * FROM cases ORDER BY created_at DESC, case_id DESC LIMIT ?', limit)
    return rows.map((row) => this.mapCase(row))
  }

  // -------------------------------------------------------------------------
  // Analyses
  // -------------------------------------------------------------------------

  insertAnalysis(row: AnalysisRow): void {
    this.run(
      `INSERT INTO analyses (analysis_id, case_id, run_id, analysis_origin, ai_generated, verdict, severity,
         confidence, verdict_hash, evidence_refs_json, json, prompt_version, tools_version, model, latency_ms, usage_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      row.analysis_id,
      row.case_id,
      row.run_id,
      row.analysis_origin,
      row.ai_generated ? 1 : 0,
      row.verdict,
      row.severity,
      row.confidence,
      row.verdict_hash,
      canonicalJson(row.evidence_refs),
      canonicalJson(row.record),
      row.prompt_version,
      row.tools_version,
      row.model,
      row.latency_ms,
      jsonColumn(row.usage),
    )
  }

  private mapAnalysis(row: Record<string, unknown>): AnalysisRow {
    return {
      analysis_id: String(row.analysis_id),
      case_id: String(row.case_id),
      run_id: String(row.run_id),
      analysis_origin: String(row.analysis_origin),
      ai_generated: Number(row.ai_generated) === 1,
      verdict: String(row.verdict),
      severity: String(row.severity),
      confidence: Number(row.confidence),
      verdict_hash: String(row.verdict_hash),
      evidence_refs: parseJson(row.evidence_refs_json),
      record: parseJson(row.json),
      prompt_version: row.prompt_version === null || row.prompt_version === undefined ? null : String(row.prompt_version),
      tools_version: row.tools_version === null || row.tools_version === undefined ? null : String(row.tools_version),
      model: row.model === null || row.model === undefined ? null : String(row.model),
      latency_ms: row.latency_ms === null || row.latency_ms === undefined ? null : Number(row.latency_ms),
      usage: row.usage_json === null || row.usage_json === undefined ? null : parseJson(row.usage_json),
    }
  }

  getAnalysis(analysisId: string): AnalysisRow | null {
    const row = this.get<Record<string, unknown>>('SELECT * FROM analyses WHERE analysis_id = ?', analysisId)
    return row ? this.mapAnalysis(row) : null
  }

  listAnalyses(caseId?: string, limit = 100): AnalysisRow[] {
    const rows = caseId
      ? this.all<Record<string, unknown>>(
          'SELECT * FROM analyses WHERE case_id = ? ORDER BY analysis_id ASC LIMIT ?',
          caseId,
          limit,
        )
      : this.all<Record<string, unknown>>('SELECT * FROM analyses ORDER BY analysis_id ASC LIMIT ?', limit)
    return rows.map((row) => this.mapAnalysis(row))
  }

  // -------------------------------------------------------------------------
  // LLM steps
  // -------------------------------------------------------------------------

  insertLlmStep(row: LlmStepRow): void {
    this.run(
      `INSERT INTO llm_steps (case_id, analysis_id, run_id, step, kind, prompt_version, tools_version, request_hash,
         tool_name, tool_version, tool_args_digest, tool_status, usage_json, latency_ms, finish_reason, error_code)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      row.case_id,
      row.analysis_id,
      row.run_id,
      row.step,
      row.kind,
      row.prompt_version,
      row.tools_version,
      row.request_hash,
      row.tool_name,
      row.tool_version,
      row.tool_args_digest,
      row.tool_status,
      jsonColumn(row.usage),
      row.latency_ms,
      row.finish_reason,
      row.error_code,
    )
  }

  listLlmSteps(caseId?: string, limit = 200): LlmStepRow[] {
    const rows = caseId
      ? this.all<Record<string, unknown>>('SELECT * FROM llm_steps WHERE case_id = ? ORDER BY id ASC LIMIT ?', caseId, limit)
      : this.all<Record<string, unknown>>('SELECT * FROM llm_steps ORDER BY id ASC LIMIT ?', limit)
    return rows.map((row) => ({
      id: Number(row.id),
      case_id: row.case_id === null || row.case_id === undefined ? null : String(row.case_id),
      analysis_id: row.analysis_id === null || row.analysis_id === undefined ? null : String(row.analysis_id),
      run_id: row.run_id === null || row.run_id === undefined ? null : String(row.run_id),
      step: row.step === null || row.step === undefined ? null : Number(row.step),
      kind: String(row.kind),
      prompt_version: row.prompt_version === null || row.prompt_version === undefined ? null : String(row.prompt_version),
      tools_version: row.tools_version === null || row.tools_version === undefined ? null : String(row.tools_version),
      request_hash: row.request_hash === null || row.request_hash === undefined ? null : String(row.request_hash),
      tool_name: row.tool_name === null || row.tool_name === undefined ? null : String(row.tool_name),
      tool_version: row.tool_version === null || row.tool_version === undefined ? null : String(row.tool_version),
      tool_args_digest:
        row.tool_args_digest === null || row.tool_args_digest === undefined ? null : String(row.tool_args_digest),
      tool_status: row.tool_status === null || row.tool_status === undefined ? null : String(row.tool_status),
      usage: row.usage_json === null || row.usage_json === undefined ? null : parseJson(row.usage_json),
      latency_ms: row.latency_ms === null || row.latency_ms === undefined ? null : Number(row.latency_ms),
      finish_reason: row.finish_reason === null || row.finish_reason === undefined ? null : String(row.finish_reason),
      error_code: row.error_code === null || row.error_code === undefined ? null : String(row.error_code),
    }))
  }

  // -------------------------------------------------------------------------
  // Alerts
  // -------------------------------------------------------------------------

  insertAlert(row: AlertRow): void {
    this.run(
      `INSERT INTO alerts (alert_id, case_id, analysis_id, analysis_origin, ai_generated, verdict, severity, confidence, status, json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      row.alert_id,
      row.case_id,
      row.analysis_id,
      row.analysis_origin,
      row.ai_generated ? 1 : 0,
      row.verdict,
      row.severity,
      row.confidence,
      row.status,
      canonicalJson(row.record),
    )
  }

  private mapAlert(row: Record<string, unknown>): AlertRow {
    return {
      alert_id: String(row.alert_id),
      case_id: String(row.case_id),
      analysis_id: String(row.analysis_id),
      analysis_origin: String(row.analysis_origin),
      ai_generated: Number(row.ai_generated) === 1,
      verdict: String(row.verdict),
      severity: String(row.severity),
      confidence: Number(row.confidence),
      status: String(row.status),
      record: parseJson(row.json),
    }
  }

  getAlert(alertId: string): AlertRow | null {
    const row = this.get<Record<string, unknown>>('SELECT * FROM alerts WHERE alert_id = ?', alertId)
    return row ? this.mapAlert(row) : null
  }

  updateAlertStatus(alertId: string, status: string): void {
    this.run('UPDATE alerts SET status = ? WHERE alert_id = ?', status, alertId)
  }

  listAlerts(limit = 100): AlertRow[] {
    return this.all<Record<string, unknown>>('SELECT * FROM alerts ORDER BY alert_id ASC LIMIT ?', limit).map((row) =>
      this.mapAlert(row),
    )
  }

  // -------------------------------------------------------------------------
  // Feedback / memory / response actions
  // -------------------------------------------------------------------------

  insertFeedback(row: FeedbackRow): void {
    this.run(
      `INSERT INTO feedback (feedback_id, alert_id, verdict, note, actor, created_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT DO NOTHING`,
      row.feedback_id,
      row.alert_id,
      row.verdict,
      row.note,
      row.actor,
      row.created_at,
    )
  }

  listFeedback(alertId?: string): FeedbackRow[] {
    const rows = alertId
      ? this.all<Record<string, unknown>>('SELECT * FROM feedback WHERE alert_id = ? ORDER BY created_at ASC', alertId)
      : this.all<Record<string, unknown>>('SELECT * FROM feedback ORDER BY created_at ASC')
    return rows.map((row) => ({
      feedback_id: String(row.feedback_id),
      alert_id: String(row.alert_id),
      verdict: String(row.verdict),
      note: row.note === null || row.note === undefined ? null : String(row.note),
      actor: String(row.actor),
      created_at: String(row.created_at),
    }))
  }

  insertMemoryItem(row: MemoryItemRow): void {
    this.run(
      `INSERT INTO memory_items (id, type, scope_json, content_json, active, source_feedback_id, actor, created_at, generation)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      row.id,
      row.type,
      canonicalJson(row.scope),
      canonicalJson(row.content),
      row.active ? 1 : 0,
      row.source_feedback_id,
      row.actor,
      row.created_at,
      row.generation,
    )
  }

  private mapMemoryItem(row: Record<string, unknown>): MemoryItemRow {
    return {
      id: String(row.id),
      type: String(row.type),
      scope: parseJson(row.scope_json),
      content: parseJson(row.content_json),
      active: Number(row.active) === 1,
      source_feedback_id:
        row.source_feedback_id === null || row.source_feedback_id === undefined ? null : String(row.source_feedback_id),
      actor: String(row.actor),
      created_at: String(row.created_at),
      generation: Number(row.generation),
    }
  }

  getMemoryItem(id: string): MemoryItemRow | null {
    const row = this.get<Record<string, unknown>>('SELECT * FROM memory_items WHERE id = ?', id)
    return row ? this.mapMemoryItem(row) : null
  }

  updateMemoryItemActive(id: string, active: boolean): void {
    this.run('UPDATE memory_items SET active = ? WHERE id = ?', active ? 1 : 0, id)
  }

  revokeMemoryItem(id: string, generation: number): void {
    if (!Number.isInteger(generation) || generation < 0) {
      throw new AntibodyError('E_CONFIG_INVALID', 'memory generation must be a non-negative integer', {
        generation,
      })
    }
    this.run('UPDATE memory_items SET active = 0, generation = ? WHERE id = ?', generation, id)
  }

  listMemoryItems(active?: boolean, limit = 200): MemoryItemRow[] {
    const rows =
      active === undefined
        ? this.all<Record<string, unknown>>('SELECT * FROM memory_items ORDER BY created_at ASC, id ASC LIMIT ?', limit)
        : this.all<Record<string, unknown>>(
            'SELECT * FROM memory_items WHERE active = ? ORDER BY created_at ASC, id ASC LIMIT ?',
            active ? 1 : 0,
            limit,
          )
    return rows.map((row) => this.mapMemoryItem(row))
  }

  insertResponseAction(row: ResponseActionRow): void {
    this.run(
      `INSERT INTO response_actions (id, alert_id, case_id, idempotency_key, action, executor, status, target_pid, detail, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      row.id,
      row.alert_id,
      row.case_id,
      row.idempotency_key,
      row.action,
      row.executor,
      row.status,
      row.target_pid,
      row.detail,
      row.created_at,
    )
  }

  updateResponseAction(
    id: string,
    fields: Partial<Pick<ResponseActionRow, 'action' | 'executor' | 'status' | 'target_pid' | 'detail'>>,
  ): void {
    const sets: string[] = []
    const params: SQLInputValue[] = []
    for (const key of ['action', 'executor', 'status', 'target_pid', 'detail'] as const) {
      const value = fields[key]
      if (value !== undefined) {
        sets.push(`${key} = ?`)
        params.push(value)
      }
    }
    if (sets.length === 0) return
    params.push(id)
    this.run(`UPDATE response_actions SET ${sets.join(', ')} WHERE id = ?`, ...params)
  }

  listResponseActions(alertId?: string, limit = 100): ResponseActionRow[] {
    const rows = alertId
      ? this.all<Record<string, unknown>>(
          'SELECT * FROM response_actions WHERE alert_id = ? ORDER BY created_at ASC, id ASC LIMIT ?',
          alertId,
          limit,
        )
      : this.all<Record<string, unknown>>('SELECT * FROM response_actions ORDER BY created_at ASC, id ASC LIMIT ?', limit)
    return rows.map((row) => ({
      id: String(row.id),
      alert_id: String(row.alert_id),
      case_id: String(row.case_id),
      idempotency_key: String(row.idempotency_key),
      action: String(row.action),
      executor: String(row.executor),
      status: String(row.status),
      target_pid: row.target_pid === null || row.target_pid === undefined ? null : Number(row.target_pid),
      detail: row.detail === null || row.detail === undefined ? null : String(row.detail),
      created_at: String(row.created_at),
    }))
  }
}

/** Open a SQLite-backed Store (`node:sqlite`, WAL, migrations on writer open). */
export function openStore(options: StoreOptions = {}): SqliteStore {
  return new SqliteStore(options)
}

export { LATEST_SCHEMA_VERSION }
export type { EventKind }
