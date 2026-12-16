import {
  AntibodyError,
  type PolicySnapshot,
  type RecommendedAction,
  type ResponseActionStatus,
  type ResponseExecutorName,
  type ResponseRequest,
} from '@antibody/core'
import { PF_KTHREAD, createDefaultOsBackend, type OsBackend, type OsProcessStat } from './os.js'
import type { ResponsePlan } from './arbitration.js'

export interface ExecutorOutcome {
  status: ResponseActionStatus
  action: RecommendedAction
  executor: ResponseExecutorName
  detail: string
  target_pid: number | null
}

export interface ResponseTarget {
  pid: number
  start_time_ticks: number
  exe: string
  exe_sha256: string
}

export interface BlockExecutionInput {
  alertId: string
  policy: PolicySnapshot
  request: ResponseRequest
  target: ResponseTarget
  /** Active-baseline processes treated as protected (exe + sha256). */
  baselineProtected?: readonly { exe: string; exe_sha256: string }[]
}

/** Dry-run executor: records the rehearsal and never emits notify output or OS actions. */
export class DryRunExecutor {
  readonly name = 'dry-run' as const

  execute(input: { plan: ResponsePlan }): ExecutorOutcome {
    const { plan } = input
    const status: ResponseActionStatus = plan.planned_action === 'block_process' ? 'would_execute' : 'simulated'
    return {
      status,
      action: 'dry_run',
      executor: 'dry-run',
      detail: plan.detail,
      target_pid: null,
    }
  }
}

export type NotifyLogger = (entry: Record<string, unknown>) => void

/** Notify executor (default): alert persistence + JSON log only; never performs OS actions. */
export class NotifyExecutor {
  readonly name = 'notify' as const
  private readonly logger: NotifyLogger | undefined

  constructor(options: { logger?: NotifyLogger } = {}) {
    this.logger = options.logger
  }

  execute(input: {
    plan: ResponsePlan
    alertId: string
    request: ResponseRequest
    at: string
  }): ExecutorOutcome {
    const { plan, alertId, request, at } = input
    const verdict = request.verdict
    if (this.logger) {
      this.logger({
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
        planned_action: plan.planned_action,
        action: plan.action,
        status: 'notified',
        executor: 'notify',
        at,
      })
    }
    return {
      status: 'notified',
      action: 'notify',
      executor: 'notify',
      detail: plan.detail,
      target_pid: null,
    }
  }
}

/** Replay-default simulated executor: reports what would happen with no OS side effects. */
export class SimulatedExecutor {
  readonly name = 'simulated' as const

  execute(input: { plan: ResponsePlan; target: ResponseTarget }): ExecutorOutcome {
    return {
      status: 'simulated',
      action: 'block_process',
      executor: 'simulated',
      detail: input.plan.detail,
      target_pid: input.target.pid,
    }
  }
}

export interface OsExecutorOptions {
  backend?: OsBackend
  /** Grace period between SIGTERM and SIGKILL (default 500ms, architecture §7.1). */
  termGraceMs?: number
}

const DEFAULT_TERM_GRACE_MS = 500

function errorCode(error: unknown): string | undefined {
  if (typeof error === 'object' && error !== null && 'code' in error) {
    const code = (error as { code?: unknown }).code
    return typeof code === 'string' ? code : undefined
  }
  return undefined
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

/**
 * Guarded OS process termination executor (architecture §7.1). Every signal
 * emission is preceded by deterministic identity/permission guardrails:
 *   - refuse pid <= 1, the agent process itself, its parent and the Case's
 *     non-subject targets (pid/start_time_ticks must equal the Case subject);
 *   - refuse `protected_exes` and active-baseline protected processes;
 *   - refuse kernel threads (pid 2 / `PF_KTHREAD` / kthreadd children);
 *   - require `/proc/<pid>/stat` starttime to equal the Case
 *     `subject.start_time_ticks` exactly (PID-reuse protection);
 *   - a missing/`Z` target is `already_exited`; send SIGTERM, wait 500ms, then
 *     SIGKILL only when the same process is still alive;
 *   - signal/OS errors become `failed` (`E_BLOCK_FAILED`), rejected guardrails
 *     become `refused` (`E_BLOCK_REFUSED`); neither sends further signals.
 * Idempotency is enforced by the response service via `response_actions`
 * UNIQUE(alert_id, idempotency_key); a repeated execution returns the first
 * recorded outcome without signalling again.
 */
export class OsExecutor {
  readonly name = 'os' as const
  private readonly backend: OsBackend
  private readonly termGraceMs: number

  constructor(options: OsExecutorOptions = {}) {
    this.backend = options.backend ?? createDefaultOsBackend()
    this.termGraceMs = Math.max(0, Math.floor(options.termGraceMs ?? DEFAULT_TERM_GRACE_MS))
  }

  private refused(target: ResponseTarget, reason: string): ExecutorOutcome {
    return {
      status: 'refused',
      action: 'block_process',
      executor: 'os',
      detail: `E_BLOCK_REFUSED: ${reason}`,
      target_pid: target.pid,
    }
  }

  private failed(target: ResponseTarget, reason: string): ExecutorOutcome {
    return {
      status: 'failed',
      action: 'block_process',
      executor: 'os',
      detail: `E_BLOCK_FAILED: ${reason}`,
      target_pid: target.pid,
    }
  }

  private alreadyExited(target: ResponseTarget, reason = 'target process no longer exists'): ExecutorOutcome {
    return {
      status: 'already_exited',
      action: 'block_process',
      executor: 'os',
      detail: reason,
      target_pid: target.pid,
    }
  }

  private executed(target: ResponseTarget, reason: string): ExecutorOutcome {
    return {
      status: 'executed',
      action: 'block_process',
      executor: 'os',
      detail: reason,
      target_pid: target.pid,
    }
  }

  private isKernelThread(pid: number, stat: OsProcessStat): boolean {
    if (pid === 2) return true
    if (stat.ppid === 2) return true
    if (stat.flags !== undefined && (stat.flags & PF_KTHREAD) !== 0) return true
    return false
  }

  async executeBlock(input: BlockExecutionInput): Promise<ExecutorOutcome> {
    const { target, policy, request } = input
    const subject = request.case_record.subject

    // Static identity guards before touching /proc or signalling.
    if (!Number.isInteger(target.pid) || target.pid <= 1) {
      return this.refused(target, 'refusing to signal pid <= 1')
    }
    if (target.pid === this.backend.selfPid()) {
      return this.refused(target, 'refusing to signal the antibody agent process itself')
    }
    if (target.pid === this.backend.parentPid()) {
      return this.refused(target, 'refusing to signal the antibody agent parent process')
    }
    if (target.pid !== subject.pid || target.start_time_ticks !== subject.start_time_ticks) {
      return this.refused(target, 'target does not match the Case subject pid/start_time_ticks')
    }
    if (policy.protected_exes.includes(subject.exe)) {
      return this.refused(target, `target exe is in protected_exes: ${subject.exe}`)
    }
    for (const protectedProcess of input.baselineProtected ?? []) {
      if (
        protectedProcess.exe === subject.exe &&
        protectedProcess.exe_sha256 === subject.exe_sha256
      ) {
        return this.refused(target, 'target exe is protected by the active baseline')
      }
    }

    const stat = this.backend.readStat(target.pid)
    if (!stat) return this.alreadyExited(target)
    if (stat.state === 'Z' || stat.state === 'X' || stat.state === 'x') {
      return this.alreadyExited(target, `target process is already ${stat.state === 'Z' ? 'a zombie' : 'dead'}`)
    }
    if (this.isKernelThread(target.pid, stat)) {
      return this.refused(target, 'refusing to signal a kernel thread')
    }
    if (stat.starttimeTicks !== target.start_time_ticks) {
      return this.refused(
        target,
        `starttime mismatch for pid ${target.pid}: observed ${stat.starttimeTicks}, expected ${target.start_time_ticks}`,
      )
    }

    try {
      this.backend.signal(target.pid, 'SIGTERM')
    } catch (error) {
      if (errorCode(error) === 'ESRCH') return this.alreadyExited(target)
      return this.failed(target, `SIGTERM failed: ${errorMessage(error)}`)
    }

    await this.backend.delay(this.termGraceMs)

    let afterTerm: OsProcessStat | null
    try {
      afterTerm = this.backend.readStat(target.pid)
    } catch (error) {
      return this.failed(target, `failed to verify target after SIGTERM: ${errorMessage(error)}`)
    }
    if (
      afterTerm === null ||
      afterTerm.state === 'Z' ||
      afterTerm.state === 'X' ||
      afterTerm.state === 'x' ||
      afterTerm.starttimeTicks !== target.start_time_ticks
    ) {
      return this.executed(target, 'terminated by SIGTERM')
    }

    try {
      this.backend.signal(target.pid, 'SIGKILL')
    } catch (error) {
      if (errorCode(error) === 'ESRCH') return this.alreadyExited(target)
      return this.failed(target, `SIGKILL failed: ${errorMessage(error)}`)
    }
    return this.executed(target, 'terminated after SIGTERM grace period via SIGKILL')
  }
}

export function isAntibodyRefusal(error: unknown): boolean {
  return error instanceof AntibodyError && error.code === 'E_BLOCK_REFUSED'
}
