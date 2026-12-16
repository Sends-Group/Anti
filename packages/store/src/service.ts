import { Service, type Context } from 'cordis'
import { AntibodyError, type AntibodyEvent } from '@antibody/core'
import { SqliteStore, openStore } from './sqlite-store.js'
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

declare module 'cordis' {
  interface Context {
    store: StoreService
  }
}

export type StoreServiceConfig = StoreOptions

/**
 * `ctx.store` service (architecture §3.2 / §6.4). The SQLite database is
 * opened as a reversible Cordis effect: one writer per process per database
 * file, WAL mode, versioned migrations, all v1 tables.
 */
export class StoreService extends Service implements Store {
  private impl: SqliteStore | null = null

  constructor(ctx: Context, config?: StoreServiceConfig) {
    super(ctx, 'store')
    ctx.effect(() => {
      const store = openStore(config ?? {})
      this.impl = store
      return () => {
        store.close()
        this.impl = null
      }
    }, 'store-sqlite')
  }

  private get db(): SqliteStore {
    if (!this.impl) throw new AntibodyError('E_DB_ERROR', 'store is not ready')
    return this.impl
  }

  describe(): StoreDescription {
    return this.db.describe()
  }

  getSchemaVersion(): number {
    return this.db.getSchemaVersion()
  }

  listTables(): string[] {
    return this.db.listTables()
  }

  close(): void {
    this.db.close()
  }

  transaction<T>(fn: () => T): T {
    return this.db.transaction(fn)
  }

  insertEvents(events: AntibodyEvent[]): InsertEventsResult {
    return this.db.insertEvents(events)
  }

  getEvent(eventId: string): AntibodyEvent | null {
    return this.db.getEvent(eventId)
  }

  queryEvents(filter?: EventQueryFilter): EventQueryResult {
    return this.db.queryEvents(filter)
  }

  countEvents(filter?: EventQueryFilter): number {
    return this.db.countEvents(filter)
  }

  pruneEvents(options: PruneOptions): PruneResult {
    return this.db.pruneEvents(options)
  }

  createRun(run: Omit<RunRecord, 'ended_at'>): void {
    this.db.createRun(run)
  }

  finishRun(runId: string, endedAt: string): void {
    this.db.finishRun(runId, endedAt)
  }

  getRun(runId: string): RunRecord | null {
    return this.db.getRun(runId)
  }

  listRuns(limit?: number): RunRecord[] {
    return this.db.listRuns(limit)
  }

  insertBaseline(baseline: BaselineRecord): void {
    this.db.insertBaseline(baseline)
  }

  getBaseline(baselineId: string): BaselineRecord | null {
    return this.db.getBaseline(baselineId)
  }

  listBaselines(): BaselineRecord[] {
    return this.db.listBaselines()
  }

  activateBaseline(baselineId: string): void {
    this.db.activateBaseline(baselineId)
  }

  insertConfigEvent(event: ConfigEventRecord): void {
    this.db.insertConfigEvent(event)
  }

  listConfigEvents(limit?: number): ConfigEventRecord[] {
    return this.db.listConfigEvents(limit)
  }

  insertCase(row: CaseRow): void {
    this.db.insertCase(row)
  }

  getCase(caseId: string): CaseRow | null {
    return this.db.getCase(caseId)
  }

  updateCaseStatus(
    caseId: string,
    status: string,
    extra?: Partial<Pick<CaseRow, 'suppressed_by' | 'degraded_reason'>>,
  ): void {
    this.db.updateCaseStatus(caseId, status, extra)
  }

  listCases(status?: string, limit?: number): CaseRow[] {
    return this.db.listCases(status, limit)
  }

  updateCasePacket(caseId: string, packet: unknown): void {
    this.db.updateCasePacket(caseId, packet)
  }

  insertAnalysis(row: AnalysisRow): void {
    this.db.insertAnalysis(row)
  }

  getAnalysis(analysisId: string): AnalysisRow | null {
    return this.db.getAnalysis(analysisId)
  }

  listAnalyses(caseId?: string, limit?: number): AnalysisRow[] {
    return this.db.listAnalyses(caseId, limit)
  }

  insertLlmStep(row: LlmStepRow): void {
    this.db.insertLlmStep(row)
  }

  listLlmSteps(caseId?: string, limit?: number): LlmStepRow[] {
    return this.db.listLlmSteps(caseId, limit)
  }

  insertAlert(row: AlertRow): void {
    this.db.insertAlert(row)
  }

  getAlert(alertId: string): AlertRow | null {
    return this.db.getAlert(alertId)
  }

  updateAlertStatus(alertId: string, status: string): void {
    this.db.updateAlertStatus(alertId, status)
  }

  listAlerts(limit?: number): AlertRow[] {
    return this.db.listAlerts(limit)
  }

  insertFeedback(row: FeedbackRow): void {
    this.db.insertFeedback(row)
  }

  listFeedback(alertId?: string): FeedbackRow[] {
    return this.db.listFeedback(alertId)
  }

  insertMemoryItem(row: MemoryItemRow): void {
    this.db.insertMemoryItem(row)
  }

  getMemoryItem(id: string): MemoryItemRow | null {
    return this.db.getMemoryItem(id)
  }

  updateMemoryItemActive(id: string, active: boolean): void {
    this.db.updateMemoryItemActive(id, active)
  }

  revokeMemoryItem(id: string, generation: number): void {
    this.db.revokeMemoryItem(id, generation)
  }

  listMemoryItems(active?: boolean, limit?: number): MemoryItemRow[] {
    return this.db.listMemoryItems(active, limit)
  }

  insertResponseAction(row: ResponseActionRow): void {
    this.db.insertResponseAction(row)
  }

  updateResponseAction(
    id: string,
    fields: Partial<Pick<ResponseActionRow, 'action' | 'executor' | 'status' | 'target_pid' | 'detail'>>,
  ): void {
    this.db.updateResponseAction(id, fields)
  }

  listResponseActions(alertId?: string, limit?: number): ResponseActionRow[] {
    return this.db.listResponseActions(alertId, limit)
  }
}

export default StoreService
