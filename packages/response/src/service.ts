import { appendFileSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { Service, type Context } from 'cordis'
import {
  AntibodyError,
  alertIdFor,
  baselineSchema,
  caseSchema,
  hex16,
  sha256Hex,
  verdictSchema,
  type Alert,
  type AntibodyCase,
  type PolicySnapshot,
  type RecommendedAction,
  type ResponseActionStatus,
  type ResponseDecision,
  type ResponseExecution,
  type ResponseExecutorName,
  type ResponseMode,
  type ResponseRequest,
  type Verdict,
} from '@antibody/core'
import type {} from '@antibody/memory'
import type {} from '@antibody/policy'
import type {} from '@antibody/store'
import type { Store } from '@antibody/store'
import { buildAlert } from './alert.js'
import { planResponse, type ResponsePlan } from './arbitration.js'
import {
  DryRunExecutor,
  NotifyExecutor,
  OsExecutor,
  SimulatedExecutor,
  type BlockExecutionInput,
} from './executors.js'
import { createDefaultOsBackend, type OsBackend } from './os.js'

declare module 'cordis' {
  interface Context {
    response: ResponseService
  }
}

export interface ResponseServiceOptions {
  /** OS seam override for tests; production reads `/proc` and signals real processes. */
  osBackend?: OsBackend
  /** SIGTERM -> SIGKILL grace period (default 500ms). */
  termGraceMs?: number
  /** Clock override for deterministic created_at values in tests. */
  now?: () => number
  /** Override JSON notify log sink (default appends `<data_dir>/logs/agent.jsonl`). */
  notifyLogger?: (entry: Record<string, unknown>) => void
}

export type ResponseServiceStatus = ResponseStatus

export interface ResponseStatus {
  alerts_generated: number
  notified: number
  dry_run: number
  simulated: number
  executed: number
  already_exited: number
  refused: number
  failed: number
  last_alert_id: string | null
  last_error: string | null
}

export interface BaselineProtectedProcess {
  exe: string
  exe_sha256: string
}

function actionRowId(alertId: string, idempotencyKey: string): string {
  return `act_${hex16(sha256Hex(`${alertId}|${idempotencyKey}`))}`
}

/**
 * `ctx.response` service (architecture §3.2 / §4.3 / §7.1, N7):
 *   - listens to `verdict/created` and generates `antibody.alert.v1` for `ai`
 *     and `degraded_fallback` suspicious/malicious verdicts only (`case_id`
 *     UNIQUE + deterministic `alert_id` make replay idempotent);
 *   - runs the `response/request` waterfall policy arbitration;
 *   - executes through dry-run / notify / simulated / guarded OS executors;
 *   - persists `alerts` + `response_actions` audit (refused/failed include
 *     `E_BLOCK_REFUSED` / `E_BLOCK_FAILED`) and emits `response/executed`.
 *
 * Default response mode is `notify`; `block` requires explicit enabled+confirmed
 * policy; replay defaults to the simulated executor unless `replay.actions=os`.
 */
export class ResponseService extends Service {
  static inject = ['store', 'policy', 'memory']

  private readonly osBackend: OsBackend
  private readonly termGraceMs: number | undefined
  private readonly now: () => number
  private readonly notifyLoggerOverride: ((entry: Record<string, unknown>) => void) | undefined

  private disposed = false
  private readonly counts = {
    alerts_generated: 0,
    notified: 0,
    dry_run: 0,
    simulated: 0,
    executed: 0,
    already_exited: 0,
    refused: 0,
    failed: 0,
  }
  private lastAlertId: string | null = null
  private lastError: string | null = null
  private readonly alertLocks = new Map<string, Promise<void>>()

  constructor(ctx: Context, options: ResponseServiceOptions = {}) {
    super(ctx, 'response')
    this.osBackend = options.osBackend ?? createDefaultOsBackend()
    this.termGraceMs = options.termGraceMs
    this.now = options.now ?? (() => Date.now())
    this.notifyLoggerOverride = options.notifyLogger

    ctx.effect(() => {
      const offVerdict = ctx.on('verdict/created', async (verdict) => {
        if (this.disposed) return
        await this.handleVerdict(verdict)
      })
      return () => {
        this.disposed = true
        offVerdict()
      }
    }, 'response-alerts')
  }

  private get store(): Store {
    return this.ctx.store
  }

  private isoNow(): string {
    return new Date(this.now()).toISOString()
  }

  status(): ResponseStatus {
    return {
      ...this.counts,
      last_alert_id: this.lastAlertId,
      last_error: this.lastError,
    }
  }

  /**
   * Handle one `verdict/created` payload. Returns the persisted alert, or null
   * when the verdict must not generate an alert (benign, suppressed or another
   * origin). Repeated or concurrent calls for the same Case share one
   * pre-execution lock: the same alert is claimed before any OS signal and the
   * first result is persisted/replayed without duplicate side effects.
   */
  async handleVerdict(verdict: Verdict): Promise<Alert | null> {
    if (verdict.analysis_origin !== 'ai' && verdict.analysis_origin !== 'degraded_fallback') {
      return null
    }
    if (verdict.verdict !== 'suspicious' && verdict.verdict !== 'malicious') {
      return null
    }
    const alertId = alertIdFor(verdict.case_id)
    return this.withAlertLock(alertId, () => this.handleVerdictLocked(verdict, alertId))
  }

  /**
   * Pre-execution placeholder/mutex for one alert id. The claim is taken
   * synchronously before the first await, so a concurrent delivery waits for
   * the first attempt to persist the alert + response action and then returns
   * the recorded result instead of executing OS block again.
   */
  private async withAlertLock<T>(alertId: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.alertLocks.get(alertId) ?? Promise.resolve()
    let release!: () => void
    const gate = new Promise<void>((resolve) => {
      release = resolve
    })
    const tail = previous.catch(() => undefined).then(() => gate)
    this.alertLocks.set(alertId, tail)
    await previous.catch(() => undefined)
    try {
      return await fn()
    } finally {
      release()
      if (this.alertLocks.get(alertId) === tail) this.alertLocks.delete(alertId)
    }
  }

  private async handleVerdictLocked(verdict: Verdict, alertId: string): Promise<Alert | null> {
    const existing = this.store.getAlert(alertId)
    if (existing) return existing.record as Alert

    const caseRow = this.store.getCase(verdict.case_id)
    if (!caseRow) {
      throw new AntibodyError('E_INTERNAL', `Case not found for verdict ${verdict.analysis_id}`, {
        case_id: verdict.case_id,
        analysis_id: verdict.analysis_id,
      })
    }
    const parsedCase = caseSchema.safeParse(caseRow.packet)
    if (!parsedCase.success) {
      throw new AntibodyError('E_INTERNAL', `stored Case ${verdict.case_id} failed case.v1 validation`, {
        case_id: verdict.case_id,
        issues: parsedCase.error.issues.map((issue) => ({ path: issue.path.join('.'), message: issue.message })),
      })
    }
    const policy = this.ctx.policy.get()
    if (!policy) {
      throw new AntibodyError('E_POLICY_INVALID', 'policy snapshot is unavailable')
    }

    const caseRecord = parsedCase.data
    const baselineProtected = this.activeBaselineProtected()
    const decision = await this.decide(verdict, caseRecord, policy, alertId, baselineProtected)

    const createdAt = this.isoNow()
    const alert = buildAlert({
      caseRecord,
      verdict,
      response: decision,
      createdAt,
      store: this.store,
    })
    const actionRow = {
      id: actionRowId(alertId, decision.idempotency_key),
      alert_id: alertId,
      case_id: caseRecord.case_id,
      idempotency_key: decision.idempotency_key,
      action: decision.action,
      executor: decision.executor,
      status: decision.status,
      target_pid: decision.action === 'block_process' ? caseRecord.subject.pid : null,
      detail: decision.detail ?? null,
      created_at: createdAt,
    }

    let created = false
    this.store.transaction(() => {
      if (this.store.getAlert(alertId)) return
      this.store.insertAlert({
        alert_id: alert.alert_id,
        case_id: alert.case_id,
        analysis_id: alert.analysis_id,
        analysis_origin: alert.analysis_origin,
        ai_generated: alert.ai_generated,
        verdict: alert.verdict,
        severity: alert.severity,
        confidence: alert.confidence,
        status: 'open',
        record: alert,
      })
      const existingActions = this.store.listResponseActions(alertId, 1000)
      if (!existingActions.some((row) => row.idempotency_key === decision.idempotency_key)) {
        this.store.insertResponseAction(actionRow)
      }
      created = true
    })

    if (!created) {
      const stored = this.store.getAlert(alertId)
      return stored ? (stored.record as Alert) : alert
    }

    this.logNotifyIfNeeded(verdict, decision, alertId, createdAt)
    this.recordStats(alert)
    this.emitExecuted(decision, alert.case_id, alertId, createdAt)
    return alert
  }

  private async decide(
    verdict: Verdict,
    caseRecord: AntibodyCase,
    policy: PolicySnapshot,
    alertId: string,
    baselineProtected: readonly BaselineProtectedProcess[],
  ): Promise<ResponseDecision> {
    const request: ResponseRequest = {
      case_record: caseRecord,
      verdict,
      recommended_action: verdict.recommended_action,
    }
    return this.ctx.waterfall('response/request', request, async () => {
      const plan = planResponse(policy, request)
      return this.runPlan(plan, request, caseRecord, policy, alertId, baselineProtected)
    })
  }

  private async runPlan(
    plan: ResponsePlan,
    request: ResponseRequest,
    caseRecord: AntibodyCase,
    policy: PolicySnapshot,
    alertId: string,
    baselineProtected: readonly BaselineProtectedProcess[],
  ): Promise<ResponseDecision> {
    const target = {
      pid: caseRecord.subject.pid,
      start_time_ticks: caseRecord.subject.start_time_ticks,
      exe: caseRecord.subject.exe,
      exe_sha256: caseRecord.subject.exe_sha256,
    }
    const at = this.isoNow()

    if (plan.kind === 'dry-run') {
      const outcome = new DryRunExecutor().execute({ plan })
      return this.toDecision(plan, alertId, outcome)
    }

    if (plan.kind === 'notify') {
      const executor = new NotifyExecutor()
      const outcome = executor.execute({ plan, alertId, request, at })
      return this.toDecision(plan, alertId, outcome)
    }

    if (plan.kind === 'simulate-block') {
      const outcome = new SimulatedExecutor().execute({ plan, target })
      return this.toDecision(plan, alertId, outcome)
    }

    const input: BlockExecutionInput = {
      alertId,
      policy,
      request,
      target,
      baselineProtected,
    }
    const osExecutor = new OsExecutor({
      backend: this.osBackend,
      ...(this.termGraceMs !== undefined ? { termGraceMs: this.termGraceMs } : {}),
    })
    // L-2: persist the placeholder/pending action row before sending any OS
    // signal so a crash between execution and persistence cannot hide an
    // attempted block. The row is updated with the final outcome afterwards.
    const placeholderId = actionRowId(alertId, alertId)
    const existingPending = this.store
      .listResponseActions(alertId, 1000)
      .some((row) => row.idempotency_key === alertId)
    if (!existingPending) {
      this.store.transaction(() => {
        if (
          !this.store
            .listResponseActions(alertId, 1000)
            .some((row) => row.idempotency_key === alertId)
        ) {
          this.store.insertResponseAction({
            id: placeholderId,
            alert_id: alertId,
            case_id: caseRecord.case_id,
            idempotency_key: alertId,
            action: 'block_process',
            executor: 'os',
            status: 'pending',
            target_pid: target.pid,
            detail: null,
            created_at: at,
          })
        }
      })
    }
    let outcome: Awaited<ReturnType<OsExecutor['executeBlock']>>
    try {
      outcome = await osExecutor.executeBlock(input)
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      this.store.updateResponseAction(placeholderId, {
        status: 'failed',
        action: 'block_process',
        executor: 'os',
        detail: `os block execution threw: ${message}`,
      })
      throw error
    }
    this.store.updateResponseAction(placeholderId, {
      status: outcome.status,
      action: outcome.action,
      executor: outcome.executor,
      detail: outcome.detail,
      target_pid: outcome.target_pid ?? target.pid,
    })
    if (outcome.status === 'refused' || outcome.status === 'failed') {
      this.lastError = outcome.detail
    }
    return this.toDecision(plan, alertId, outcome)
  }

  private toDecision(
    plan: ResponsePlan,
    alertId: string,
    outcome: {
      status: ResponseActionStatus
      action: RecommendedAction
      executor: ResponseExecutorName
      detail: string
    },
  ): ResponseDecision {
    return {
      configured_mode: plan.configured_mode,
      planned_action: plan.planned_action,
      action: outcome.action,
      status: outcome.status,
      executor: outcome.executor,
      idempotency_key: alertId,
      detail: outcome.detail,
    }
  }

  private logNotifyIfNeeded(
    verdict: Verdict,
    decision: ResponseDecision,
    alertId: string,
    at: string,
  ): void {
    if (decision.executor !== 'notify' || decision.action !== 'notify') return
    if (decision.status !== 'notified') return
    this.appendNotifyLog({
      schema: 'antibody.alert.v1',
      event: 'alert.notify',
      alert_id: alertId,
      case_id: verdict.case_id,
      analysis_id: verdict.analysis_id,
      analysis_origin: verdict.analysis_origin,
      ai_generated: verdict.ai_generated,
      degraded_reason: verdict.degraded_reason,
      verdict: verdict.verdict,
      severity: verdict.severity,
      confidence: verdict.confidence,
      recommended_action: verdict.recommended_action,
      planned_action: decision.planned_action,
      action: decision.action,
      status: decision.status,
      executor: decision.executor,
      detail: decision.detail ?? null,
      at,
    })
  }

  private appendNotifyLog(entry: Record<string, unknown>): void {
    if (this.notifyLoggerOverride) {
      try {
        this.notifyLoggerOverride(entry)
      } catch (error) {
        this.lastError = `notify logger failed: ${error instanceof Error ? error.message : String(error)}`
      }
      return
    }
    const dataDir = this.ctx.policy.get()?.data_dir
    if (typeof dataDir !== 'string' || dataDir.length === 0) return
    try {
      const logDir = join(dataDir, 'logs')
      mkdirSync(logDir, { recursive: true, mode: 0o700 })
      appendFileSync(join(logDir, 'agent.jsonl'), `${JSON.stringify(entry)}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      })
    } catch (error) {
      this.lastError = `notify log write failed: ${error instanceof Error ? error.message : String(error)}`
    }
  }

  private activeBaselineProtected(): BaselineProtectedProcess[] {
    try {
      const active = this.store.listBaselines().find((row) => row.active)
      if (!active) return []
      const parsed = baselineSchema.safeParse(active.content)
      if (!parsed.success) return []
      return parsed.data.processes.map((process) => ({
        exe: process.exe,
        exe_sha256: process.exe_sha256,
      }))
    } catch {
      return []
    }
  }

  private emitExecuted(
    decision: ResponseDecision,
    caseId: string,
    alertId: string,
    executedAt: string,
  ): void {
    const execution: ResponseExecution = {
      ...decision,
      case_id: caseId,
      alert_id: alertId,
      executed_at: executedAt,
    }
    this.ctx.emit('response/executed', execution)
  }

  private recordStats(alert: Alert): void {
    this.counts.alerts_generated += 1
    this.lastAlertId = alert.alert_id
    const { executor, status } = alert.response
    if (executor === 'notify') this.counts.notified += 1
    else if (executor === 'dry-run') this.counts.dry_run += 1
    else if (executor === 'simulated') this.counts.simulated += 1
    else if (executor === 'os') {
      if (status === 'executed') this.counts.executed += 1
      else if (status === 'already_exited') this.counts.already_exited += 1
      else if (status === 'refused') this.counts.refused += 1
      else if (status === 'failed') this.counts.failed += 1
    }
    if (status === 'failed' && alert.response.detail) this.lastError = alert.response.detail
  }

  /**
   * Idempotently (re-)execute the response for an existing alert. If a
   * `response_actions` row already exists for the alert/idempotency key, the
   * first recorded result is returned without sending any further signal.
   */
  async executeAlert(alertId: string): Promise<ResponseExecution> {
    return this.withAlertLock(alertId, () => this.executeAlertLocked(alertId))
  }

  private async executeAlertLocked(alertId: string): Promise<ResponseExecution> {
    const row = this.store.getAlert(alertId)
    if (!row) {
      throw new AntibodyError('E_ALERT_NOT_FOUND', `alert not found: ${alertId}`, { alert_id: alertId })
    }
    const existingActions = this.store.listResponseActions(alertId, 1000)
    const record = row.record as Partial<Alert>
    const recorded = existingActions[0]
    if (recorded) {
      const response = record.response
      return {
        configured_mode: response?.configured_mode ?? this.fallbackResponseMode(),
        planned_action: response?.planned_action ?? (recorded.action as RecommendedAction),
        action: recorded.action as RecommendedAction,
        status: recorded.status as ResponseActionStatus,
        executor: recorded.executor as ResponseExecutorName,
        idempotency_key: recorded.idempotency_key,
        ...(recorded.detail !== null ? { detail: recorded.detail } : {}),
        case_id: row.case_id,
        alert_id: alertId,
        executed_at: recorded.created_at,
      }
    }

    const analysisRow = this.store.getAnalysis(row.analysis_id)
    if (!analysisRow) {
      throw new AntibodyError('E_INTERNAL', `analysis not found for alert ${alertId}`, {
        alert_id: alertId,
        analysis_id: row.analysis_id,
      })
    }
    const verdict = verdictSchema.safeParse(analysisRow.record)
    if (!verdict.success) {
      throw new AntibodyError('E_VERDICT_INVALID', `stored analysis for alert ${alertId} is invalid`, {
        alert_id: alertId,
        analysis_id: row.analysis_id,
      })
    }
    const caseRow = this.store.getCase(row.case_id)
    if (!caseRow) {
      throw new AntibodyError('E_INTERNAL', `Case not found for alert ${alertId}`, {
        case_id: row.case_id,
      })
    }
    const parsedCase = caseSchema.safeParse(caseRow.packet)
    if (!parsedCase.success) {
      throw new AntibodyError('E_INTERNAL', `stored Case ${row.case_id} failed case.v1 validation`)
    }
    const policy = this.ctx.policy.get()
    if (!policy) throw new AntibodyError('E_POLICY_INVALID', 'policy snapshot is unavailable')
    const decision = await this.decide(
      verdict.data,
      parsedCase.data,
      policy,
      alertId,
      this.activeBaselineProtected(),
    )
    const createdAt = this.isoNow()
    this.store.transaction(() => {
      const nowExisting = this.store.listResponseActions(alertId, 1000)
      if (nowExisting.some((existing) => existing.idempotency_key === decision.idempotency_key)) return
      this.store.insertResponseAction({
        id: actionRowId(alertId, decision.idempotency_key),
        alert_id: alertId,
        case_id: row.case_id,
        idempotency_key: decision.idempotency_key,
        action: decision.action,
        executor: decision.executor,
        status: decision.status,
        target_pid: decision.action === 'block_process' ? parsedCase.data.subject.pid : null,
        detail: decision.detail ?? null,
        created_at: createdAt,
      })
    })
    this.logNotifyIfNeeded(verdict.data, decision, alertId, createdAt)
    this.emitExecuted(decision, row.case_id, alertId, createdAt)
    return {
      ...decision,
      case_id: row.case_id,
      alert_id: alertId,
      executed_at: createdAt,
    }
  }

  private fallbackResponseMode(): ResponseMode {
    return this.ctx.policy.get()?.response_mode ?? 'notify'
  }
}

export default ResponseService
