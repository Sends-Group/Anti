import {
  AntibodyError,
  type PolicySnapshot,
  type RecommendedAction,
  type ResponseExecutorName,
  type ResponseMode,
  type ResponseRequest,
  type Severity,
} from '@antibody/core'

export const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
}

export type ResponsePlanKind = 'notify' | 'dry-run' | 'simulate-block' | 'os-block'

export interface ResponsePlan {
  kind: ResponsePlanKind
  configured_mode: ResponseMode
  planned_action: RecommendedAction
  action: RecommendedAction
  executor: ResponseExecutorName
  detail: string
}

/**
 * Explicit-confirmation invariant for block mode (architecture §7.1): block
 * execution is only ever allowed when `response_mode=block` AND `block.enabled`
 * AND `block.confirmed` are all explicitly set. Mirrors `validatePolicy` as a
 * defense-in-depth runtime check before any plan is produced.
 */
export function assertBlockExplicitlyConfirmed(policy: PolicySnapshot): void {
  if (policy.response_mode !== 'block') {
    if (policy.block.enabled || policy.block.confirmed) {
      throw new AntibodyError(
        'E_POLICY_INVALID',
        'block.enabled/block.confirmed are only allowed when response_mode=block',
      )
    }
    return
  }
  if (!policy.block.enabled || !policy.block.confirmed) {
    throw new AntibodyError(
      'E_POLICY_INVALID',
      'response_mode=block requires block.enabled=true and block.confirmed=true (explicit --confirm-block / policy set response-mode block --confirm)',
    )
  }
}

function notifyPlan(
  configured: ResponseMode,
  planned: RecommendedAction,
  detail: string,
): ResponsePlan {
  return {
    kind: 'notify',
    configured_mode: configured,
    planned_action: planned,
    action: 'notify',
    executor: 'notify',
    detail,
  }
}

function dryRunPlan(
  configured: ResponseMode,
  planned: RecommendedAction,
  detail: string,
): ResponsePlan {
  return {
    kind: 'dry-run',
    configured_mode: configured,
    planned_action: planned,
    action: 'dry_run',
    executor: 'dry-run',
    detail,
  }
}

/**
 * Deterministic policy arbitration for `response/request` (architecture §7.1):
 *   - default `notify`: record + JSON log only; every recommendation (including
 *     `block_process`) is downgraded to notify with no OS side effects.
 *   - `dry-run`: rehearsal only; no notify output and no OS side effects.
 *   - `block` (explicit enabled+confirmed): only an `ai` analysis with
 *     suspicious/malicious verdict, action `block_process`, severity and
 *     confidence at/above the configured thresholds reaches an executor.
 *     `degraded_fallback` analyses are notify-only and never block.
 *   - Replay defaults to `simulated`; only an explicit `response_executor=os`
 *     (live, or replay with `replay.actions=os` / `--replay-actions=os`) uses
 *     the real `OsExecutor` (which still applies every guardrail).
 */
export function planResponse(
  policy: PolicySnapshot,
  request: ResponseRequest,
): ResponsePlan {
  if (policy.response_mode === 'block') assertBlockExplicitlyConfirmed(policy)
  else if (policy.block.enabled || policy.block.confirmed) {
    assertBlockExplicitlyConfirmed(policy)
  }

  const configured = policy.response_mode
  const planned = request.recommended_action
  const verdict = request.verdict

  if (configured === 'dry-run') {
    return dryRunPlan(
      configured,
      planned,
      'dry-run mode: alert and planned action recorded without notify output or OS side effects',
    )
  }

  if (configured === 'notify') {
    return notifyPlan(
      configured,
      planned,
      planned === 'block_process'
        ? 'default notify mode recorded the alert without OS side effects'
        : 'notify mode recorded the alert without OS side effects',
    )
  }

  // response_mode === 'block' (explicitly confirmed above)
  if (verdict.analysis_origin !== 'ai') {
    return notifyPlan(
      configured,
      planned,
      `${verdict.analysis_origin} analyses are notify-only and never block`,
    )
  }

  if (planned !== 'block_process') {
    if (planned === 'dry_run') {
      return dryRunPlan(configured, planned, 'recommended_action=dry_run mapped to dry-run rehearsal')
    }
    return notifyPlan(
      configured,
      planned,
      `recommended_action=${planned} does not request block; notify only`,
    )
  }

  if (verdict.verdict !== 'suspicious' && verdict.verdict !== 'malicious') {
    return notifyPlan(configured, planned, `verdict=${verdict.verdict} cannot be blocked`)
  }

  if (SEVERITY_RANK[verdict.severity] < SEVERITY_RANK[policy.block.min_severity]) {
    return notifyPlan(
      configured,
      planned,
      `block skipped: severity ${verdict.severity} is below block_min_severity ${policy.block.min_severity}`,
    )
  }

  if (verdict.confidence < policy.block.min_confidence) {
    return notifyPlan(
      configured,
      planned,
      `block skipped: confidence ${verdict.confidence} is below block_min_confidence ${policy.block.min_confidence}`,
    )
  }

  if (policy.seams.response_executor === 'os') {
    return {
      kind: 'os-block',
      configured_mode: configured,
      planned_action: planned,
      action: 'block_process',
      executor: 'os',
      detail: 'block requested with confirmed policy; executing guarded OS termination',
    }
  }

  return {
    kind: 'simulate-block',
    configured_mode: configured,
    planned_action: planned,
    action: 'block_process',
    executor: 'simulated',
    detail: 'block termination simulated (replay actions=simulated); no OS side effects',
  }
}
