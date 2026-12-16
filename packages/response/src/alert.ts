import {
  AntibodyError,
  REDACTION_RULES,
  alertIdFor,
  alertSchema,
  type Alert,
  type AntibodyCase,
  type ResponseDecision,
  type Verdict,
  type VerdictEvidenceRef,
} from '@antibody/core'
import type { Store } from '@antibody/store'

export interface BuildAlertInput {
  caseRecord: AntibodyCase
  verdict: Verdict
  response: ResponseDecision
  createdAt: string
  store: Pick<Store, 'getEvent' | 'getMemoryItem'>
}

function alertTitle(verdict: Verdict, caseRecord: AntibodyCase): string {
  if (verdict.analysis_origin === 'degraded_fallback') {
    return `Degraded non-AI fallback alert (${verdict.degraded_reason ?? 'unknown reason'})`
  }
  const signalIds = new Set(caseRecord.signals.map((signal) => signal.id))
  const hasSensitive = signalIds.has('SIG_SENSITIVE_ACCESS')
  const hasEgress = signalIds.has('SIG_NONBASELINE_EGRESS')
  if (hasSensitive && hasEgress) return 'Potential credential access with non-baseline egress'
  if (hasSensitive) return 'Potential sensitive file access'
  if (hasEgress) return 'Potential non-baseline outbound egress'
  if (signalIds.has('SIG_WRITABLE_EXEC')) return 'Potential execution from a writable directory'
  return `AI triage verdict: ${verdict.verdict} (${verdict.severity})`
}

function buildEvidenceRefs(
  verdict: Verdict,
  store: Pick<Store, 'getEvent' | 'getMemoryItem'>,
): Alert['evidence_refs'] {
  const refs: Alert['evidence_refs'] = []
  for (const ref of verdict.evidence_refs as readonly VerdictEvidenceRef[]) {
    if (ref.kind === 'event') {
      const event = store.getEvent(ref.id)
      refs.push({
        kind: 'event',
        id: ref.id,
        ...(event ? { ts: event.ts, event_kind: event.kind } : {}),
        why: ref.why,
      })
    } else {
      const memory = store.getMemoryItem(ref.id)
      refs.push({
        kind: 'memory',
        id: ref.id,
        ...(memory ? { ts: memory.created_at } : {}),
        why: ref.why,
      })
    }
  }
  return refs
}

/**
 * Build `antibody.alert.v1` from a persisted analysis verdict `ai` or
 * `degraded_fallback` and its Case (architecture §4.3 / §7.1). The alert only
 * carries redacted metadata and evidence ids; the deterministic `alert_id`
 * (`al_` + sha256(case_id)) plus `alerts.case_id UNIQUE` make replay idempotent.
 */
export function buildAlert(input: BuildAlertInput): Alert {
  const { caseRecord, verdict, response, createdAt, store } = input
  const subject = caseRecord.subject
  const candidate = {
    schema: 'antibody.alert.v1' as const,
    alert_id: alertIdFor(caseRecord.case_id),
    case_id: caseRecord.case_id,
    analysis_id: verdict.analysis_id,
    analysis_origin: verdict.analysis_origin,
    ai_generated: verdict.ai_generated,
    degraded_reason: verdict.degraded_reason,
    run_id: verdict.run_id,
    created_at: createdAt,
    verdict: verdict.verdict,
    severity: verdict.severity,
    confidence: verdict.confidence,
    title: alertTitle(verdict, caseRecord),
    reasoning: verdict.reasoning,
    evidence_refs: buildEvidenceRefs(verdict, store),
    entities: {
      subject: {
        pid: subject.pid,
        ppid: subject.ppid,
        uid: subject.uid,
        exe: subject.exe,
        exe_sha256: subject.exe_sha256,
        argv: [...subject.argv],
        cwd: subject.cwd,
        start_time_ticks: subject.start_time_ticks,
      },
      file_paths: [...caseRecord.context.file_paths],
      remote_endpoints: [...caseRecord.context.remote_endpoints],
      event_time_start: caseRecord.context.event_time_start,
      event_time_end: caseRecord.context.event_time_end,
    },
    trigger_signals: caseRecord.signals.map((signal) => ({ ...signal })),
    recommended_action: verdict.recommended_action,
    response: {
      configured_mode: response.configured_mode,
      planned_action: response.planned_action,
      action: response.action,
      status: response.status,
      executor: response.executor,
      idempotency_key: response.idempotency_key,
      ...(response.detail !== undefined ? { detail: response.detail } : {}),
    },
    model_meta: verdict.model_meta,
    redaction: {
      applied: true,
      rules: [...REDACTION_RULES],
    },
  }

  const parsed = alertSchema.safeParse(candidate)
  if (!parsed.success) {
    throw new AntibodyError('E_INTERNAL', `built alert failed alert.v1 validation for case ${caseRecord.case_id}`, {
      case_id: caseRecord.case_id,
      issues: parsed.error.issues.map((issue) => ({ path: issue.path.join('.'), message: issue.message })),
    })
  }
  return parsed.data
}
