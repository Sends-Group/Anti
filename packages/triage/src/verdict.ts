import {
  AntibodyError,
  VERDICT_FALLBACK_CONFIDENCE,
  VERDICT_SUPPRESSION_CONFIDENCE,
  analysisIdFor,
  canonicalJson,
  verdictEvidenceRefSchema,
  verdictHashFor,
  verdictSchema,
  type AnalysisOrigin,
  type AntibodyCase,
  type DegradedReason,
  type MemoryHint,
  type ModelMeta,
  type RecommendedAction,
  type Severity,
  type TokenUsage,
  type Verdict,
  type VerdictEvidenceRef,
  type VerdictValue,
} from '@antibody/core'
import { redactOutboundText } from '@antibody/llm'
import type { Store } from '@antibody/store'

/** Top-level fields a model may emit for a candidate AI verdict. Runtime fields are forbidden. */
export const AI_CANDIDATE_FIELDS = [
  'verdict',
  'severity',
  'confidence',
  'reasoning',
  'evidence_refs',
  'recommended_action',
  'recommended_action_rationale',
] as const

const AI_CANDIDATE_FIELD_SET = new Set<string>(AI_CANDIDATE_FIELDS)
const AI_VERDICTS = new Set<VerdictValue>(['benign', 'suspicious', 'malicious'])
const MAX_REASONING_LENGTH = 8000
const MAX_EVIDENCE_REFS = 32
const MAX_WHY_LENGTH = 500
const MAX_RATIONALE_LENGTH = 1000
const MAX_CANDIDATE_CONTENT_CHARS = 262_144

export interface AiVerdictCandidate {
  verdict: VerdictValue
  severity: Severity
  confidence: number
  reasoning: string
  evidence_refs: VerdictEvidenceRef[]
  recommended_action: RecommendedAction
  recommended_action_rationale?: string
}

export type VerificationStore = Pick<Store, 'getEvent' | 'getMemoryItem' | 'queryEvents'>

export interface VerdictValidationScope {
  store: VerificationStore
  caseRecord: AntibodyCase
  /** Allowed extension beyond the Case window for evidence refs (default 5 min). */
  evidenceExtensionMs?: number
}

export const DEFAULT_EVIDENCE_EXTENSION_MS = 5 * 60_000

export type CandidateValidationResult =
  | { ok: true; candidate: AiVerdictCandidate }
  | { ok: false; errors: string[] }

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

/** Parse the model response content into a JSON value (strict single JSON object). */
export function parseCandidateContent(
  content: string | null | undefined,
): { ok: true; value: unknown } | { ok: false; errors: string[] } {
  const text = typeof content === 'string' ? content.trim() : ''
  if (text.length === 0) {
    return { ok: false, errors: ['response content is empty; expected a single JSON object'] }
  }
  if (text.length > MAX_CANDIDATE_CONTENT_CHARS) {
    return {
      ok: false,
      errors: [`response content exceeds ${MAX_CANDIDATE_CONTENT_CHARS} characters`],
    }
  }
  try {
    const value = JSON.parse(text) as unknown
    if (!isRecord(value)) {
      return { ok: false, errors: ['response must be a JSON object, not an array or primitive'] }
    }
    return { ok: true, value }
  } catch (error) {
    const message = redactOutboundText(errorMessage(error)).slice(0, 200)
    return { ok: false, errors: [`response is not valid JSON: ${message}`] }
  }
}

function sanitizeText(text: string): string {
  return redactOutboundText(text.trim())
}

/**
 * Deterministically validate a candidate AI verdict against the contract:
 * fields/enums, evidence ref existence + Case scope, action invariants and
 * runtime-field prohibition. Returns concise, content-free error paths so a
 * single repair retry can be fed back safely.
 */
export function validateAiVerdictCandidate(
  raw: unknown,
  scope: VerdictValidationScope,
): CandidateValidationResult {
  const errors: string[] = []
  if (!isRecord(raw)) {
    return { ok: false, errors: ['candidate verdict must be a JSON object'] }
  }

  for (const key of Object.keys(raw)) {
    if (!AI_CANDIDATE_FIELD_SET.has(key)) {
      const safeKey = redactOutboundText(key.slice(0, 64))
      errors.push(`unexpected field "${safeKey}" (runtime metadata must not be supplied by the model)`)
    }
  }

  // verdict
  const verdictRaw = raw.verdict
  if (typeof verdictRaw !== 'string' || !AI_VERDICTS.has(verdictRaw as VerdictValue)) {
    errors.push('verdict must be one of benign|suspicious|malicious')
  }
  const verdict = typeof verdictRaw === 'string' ? (verdictRaw as VerdictValue) : null

  // severity
  const severityRaw = raw.severity
  const severity =
    typeof severityRaw === 'string' &&
    (['info', 'low', 'medium', 'high', 'critical'] as readonly string[]).includes(severityRaw)
      ? (severityRaw as Severity)
      : null
  if (severity === null) {
    errors.push('severity must be one of info|low|medium|high|critical')
  }

  // confidence
  const confidenceRaw = raw.confidence
  const confidence =
    typeof confidenceRaw === 'number' && Number.isFinite(confidenceRaw) && confidenceRaw >= 0 && confidenceRaw <= 1
      ? confidenceRaw
      : null
  if (confidence === null) {
    errors.push('confidence must be a finite number between 0 and 1')
  }

  // reasoning
  const reasoningRaw = raw.reasoning
  let reasoning = ''
  if (typeof reasoningRaw !== 'string' || reasoningRaw.trim().length === 0) {
    errors.push('reasoning must be a non-empty string')
  } else {
    reasoning = sanitizeText(reasoningRaw)
    if (reasoning.length === 0) errors.push('reasoning must be a non-empty string')
    if (reasoning.length > MAX_REASONING_LENGTH) {
      errors.push(`reasoning exceeds ${MAX_REASONING_LENGTH} characters`)
    }
  }

  // evidence_refs (bounded count/length + trace/host binding)
  const refsRaw = raw.evidence_refs
  const evidenceRefs: VerdictEvidenceRef[] = []
  if (!Array.isArray(refsRaw)) {
    errors.push('evidence_refs must be an array')
  } else {
    if (refsRaw.length > MAX_EVIDENCE_REFS) {
      errors.push(`evidence_refs must contain at most ${MAX_EVIDENCE_REFS} entries`)
    }
    let trustedHost: string | null = null
    let trustedTrace: string | null = scope.caseRecord.trace_id
    for (const signal of scope.caseRecord.signals) {
      const trigger = scope.store.getEvent(signal.event_id)
      if (!trigger) continue
      trustedHost = trigger.host
      if (trustedTrace === null) trustedTrace = trigger.trace?.trace_id ?? null
      break
    }
    const extension = Math.max(0, scope.evidenceExtensionMs ?? DEFAULT_EVIDENCE_EXTENSION_MS)
    const windowStart = Date.parse(scope.caseRecord.window.start)
    const windowEnd = Date.parse(scope.caseRecord.window.end)
    const allowedStart = Number.isFinite(windowStart) ? windowStart - extension : -Infinity
    const allowedEnd = Number.isFinite(windowEnd) ? windowEnd + extension : Infinity
    refsRaw.slice(0, MAX_EVIDENCE_REFS).forEach((item, index) => {
      const parsed = verdictEvidenceRefSchema.safeParse(item)
      if (!parsed.success) {
        errors.push(`evidence_refs[${index}] is invalid`)
        return
      }
      const ref = parsed.data
      if (ref.why.length > MAX_WHY_LENGTH) {
        errors.push(`evidence_refs[${index}].why exceeds ${MAX_WHY_LENGTH} characters`)
        return
      }
      if (ref.kind === 'event') {
        const event = scope.store.getEvent(ref.id)
        if (!event) {
          errors.push(`evidence_refs[${index}].id references an event that does not exist`)
          return
        }
        if (trustedTrace !== null && (event.trace?.trace_id ?? null) !== trustedTrace) {
          errors.push(`evidence_refs[${index}].id references an event outside the Case trace scope`)
          return
        }
        if (trustedHost !== null && event.host !== trustedHost) {
          errors.push(`evidence_refs[${index}].id references an event outside the Case host scope`)
          return
        }
        const eventTs = Date.parse(event.ts)
        if (!Number.isFinite(eventTs) || eventTs < allowedStart || eventTs > allowedEnd) {
          errors.push(`evidence_refs[${index}].id references an event outside the Case scope window`)
          return
        }
      } else {
        const memory = scope.store.getMemoryItem(ref.id)
        if (!memory) {
          errors.push(`evidence_refs[${index}].id references a memory item that does not exist`)
          return
        }
      }
      evidenceRefs.push({
        kind: ref.kind,
        id: ref.id,
        why: sanitizeText(ref.why) || 'evidence cited by the model',
      } as VerdictEvidenceRef)
    })
  }

  const hasEventRef = evidenceRefs.some((ref) => ref.kind === 'event')
  if ((verdict === 'suspicious' || verdict === 'malicious') && !hasEventRef) {
    errors.push('suspicious/malicious verdicts require at least one event evidence reference')
  }

  // recommended_action / invariants
  const actionRaw = raw.recommended_action
  const action =
    typeof actionRaw === 'string' &&
    (['notify', 'dry_run', 'block_process', 'needs_human', 'none'] as readonly string[]).includes(actionRaw)
      ? (actionRaw as RecommendedAction)
      : null
  if (action === null) {
    errors.push('recommended_action must be one of notify|dry_run|block_process|needs_human|none')
  } else {
    if (action === 'none' && verdict !== 'benign' && verdict !== 'suppressed') {
      errors.push('recommended_action=none is only valid for benign/suppressed verdicts')
    }
    if (verdict === 'benign' && action === 'block_process') {
      errors.push('benign verdicts must not recommend block_process')
    }
  }

  let rationale: string | undefined
  if (raw.recommended_action_rationale !== undefined) {
    if (typeof raw.recommended_action_rationale !== 'string') {
      errors.push('recommended_action_rationale must be a string')
    } else if (raw.recommended_action_rationale.length > MAX_RATIONALE_LENGTH) {
      errors.push(`recommended_action_rationale exceeds ${MAX_RATIONALE_LENGTH} characters`)
    } else {
      rationale = sanitizeText(raw.recommended_action_rationale)
    }
  }

  if (errors.length > 0 || verdict === null || severity === null || confidence === null || action === null) {
    return { ok: false, errors: errors.length > 0 ? errors.slice(0, 12) : ['candidate verdict is invalid'] }
  }

  return {
    ok: true,
    candidate: {
      verdict,
      severity,
      confidence,
      reasoning,
      evidence_refs: evidenceRefs,
      recommended_action: action,
      ...(rationale !== undefined && rationale.length > 0
        ? { recommended_action_rationale: rationale }
        : {}),
    },
  }
}

export interface VerdictHashInput {
  case_id: string
  analysis_origin: AnalysisOrigin
  verdict: VerdictValue
  severity: Severity
  confidence: number
  evidence_refs: readonly VerdictEvidenceRef[]
  recommended_action: RecommendedAction
  model_meta: ModelMeta | null
}

/**
 * Canonical `verdict_hash` over normalized, deterministic fields only:
 * case id, origin, verdict/severity/confidence, sorted evidence ids, action and
 * model/prompt/tools versions. Free text, timestamps, run id and analysis id are
 * excluded so repeat runs with the same inputs yield the same hash.
 */
export function computeVerdictHash(input: VerdictHashInput): string {
  const refs = input.evidence_refs
    .map((ref) => ({ kind: ref.kind, id: ref.id }))
    .sort((a, b) => (a.kind === b.kind ? (a.id < b.id ? -1 : a.id > b.id ? 1 : 0) : a.kind < b.kind ? -1 : 1))
  const model = input.model_meta
    ? {
        adapter: input.model_meta.adapter,
        provider: input.model_meta.provider,
        model: input.model_meta.model,
        prompt_version: input.model_meta.prompt_version,
        tools_version: input.model_meta.tools_version,
      }
    : null
  return verdictHashFor({
    case_id: input.case_id,
    analysis_origin: input.analysis_origin,
    verdict: input.verdict,
    severity: input.severity,
    confidence: input.confidence,
    evidence_refs: refs,
    recommended_action: input.recommended_action,
    model_meta: model,
  })
}

function finalizeVerdict(input: Omit<Verdict, 'schema' | 'verdict_hash'>): Verdict {
  const candidate: Omit<Verdict, 'schema' | 'verdict_hash'> & { schema: 'antibody.verdict.v1' } = {
    schema: 'antibody.verdict.v1',
    ...input,
  }
  const verdictHash = computeVerdictHash({
    case_id: candidate.case_id,
    analysis_origin: candidate.analysis_origin,
    verdict: candidate.verdict,
    severity: candidate.severity,
    confidence: candidate.confidence,
    evidence_refs: candidate.evidence_refs,
    recommended_action: candidate.recommended_action,
    model_meta: candidate.model_meta,
  })
  const record = { ...candidate, verdict_hash: verdictHash }
  const parsed = verdictSchema.safeParse(record)
  if (!parsed.success) {
    throw new AntibodyError('E_VERDICT_INVALID', 'assembled verdict failed verdict.v1 validation', {
      issues: parsed.error.issues.map((issue) => ({ path: issue.path.join('.'), message: issue.message })),
    })
  }
  return parsed.data
}

export interface AiVerdictBuildInput {
  caseRecord: AntibodyCase
  candidate: AiVerdictCandidate
  modelMeta: ModelMeta
  usage: TokenUsage | null
  latencyMs: number
  steps: number
}

export function buildAiVerdict(input: AiVerdictBuildInput): Verdict {
  const { caseRecord, candidate } = input
  const analysisId = analysisIdFor(caseRecord.case_id, 'ai', caseRecord.run_id)
  return finalizeVerdict({
    analysis_id: analysisId,
    case_id: caseRecord.case_id,
    run_id: caseRecord.run_id,
    analysis_origin: 'ai',
    ai_generated: true,
    degraded_reason: null,
    verdict: candidate.verdict,
    severity: candidate.severity,
    confidence: candidate.confidence,
    reasoning: candidate.reasoning,
    evidence_refs: candidate.evidence_refs,
    recommended_action: candidate.recommended_action,
    ...(candidate.recommended_action_rationale !== undefined
      ? { recommended_action_rationale: candidate.recommended_action_rationale }
      : {}),
    model_meta: input.modelMeta,
    usage: input.usage,
    latency_ms: Math.max(0, Math.round(input.latencyMs)),
    steps: Math.max(0, input.steps),
  })
}

const DEGRADED_REASON_TEXT: Record<DegradedReason, string> = {
  llm_unavailable: 'the model endpoint was unavailable',
  llm_timeout: 'the model endpoint timed out',
  llm_response_invalid: 'the model output stayed invalid after the bounded repair retry',
  budget_exhausted: 'the triage budget (steps/tool rounds/tokens/wall clock) was exhausted',
  provider_circuit_open: 'the model provider circuit breaker is open',
}

function hasTriggerEventRefs(store: VerificationStore, caseRecord: AntibodyCase): VerdictEvidenceRef[] {
  const refs: VerdictEvidenceRef[] = []
  const seen = new Set<string>()
  for (const signal of caseRecord.signals) {
    if (seen.has(signal.event_id)) continue
    if (!store.getEvent(signal.event_id)) continue
    seen.add(signal.event_id)
    refs.push({
      kind: 'event',
      id: signal.event_id,
      why: `triggering deterministic signal ${signal.id}`,
    })
  }
  if (refs.length === 0) {
    const fallback = store.queryEvents({
      from: caseRecord.window.start,
      to: caseRecord.window.end,
      order: 'asc',
      limit: 1,
    })
    const event = fallback.events[0]
    if (event) {
      refs.push({ kind: 'event', id: event.event_id, why: 'event observed in the Case window' })
    }
  }
  return refs
}

/** Default deterministic severity table for degraded fallback (architecture §4.3). */
export function degradedFallbackSeverity(caseRecord: AntibodyCase): Severity {
  const ids = new Set(caseRecord.signals.map((signal) => signal.id))
  if (ids.has('SIG_SENSITIVE_ACCESS') && ids.has('SIG_NONBASELINE_EGRESS')) return 'high'
  return 'medium'
}

export interface DegradedFallbackInput {
  caseRecord: AntibodyCase
  reason: DegradedReason
  store: VerificationStore
  usage: TokenUsage | null
  latencyMs: number
  steps: number
}

/**
 * Deterministic non-AI fallback verdict (degraded_fallback): suspicious,
 * confidence 0.3, notify only (never block_process), model_meta null, citing
 * only real trigger signal events.
 */
export function buildDegradedFallbackVerdict(input: DegradedFallbackInput): Verdict {
  const { caseRecord, reason } = input
  const evidenceRefs = hasTriggerEventRefs(input.store, caseRecord)
  if (evidenceRefs.length === 0) {
    throw new AntibodyError(
      'E_INTERNAL',
      `cannot build degraded fallback for ${caseRecord.case_id}: no real trigger event exists in the store`,
    )
  }
  const analysisId = analysisIdFor(caseRecord.case_id, 'degraded_fallback', caseRecord.run_id)
  const severity = degradedFallbackSeverity(caseRecord)
  const reasoning =
    `Non-AI degraded fallback verdict (${reason}): ${DEGRADED_REASON_TEXT[reason]}. ` +
    'Deterministic attention signals were mapped to a conservative suspicious verdict. ' +
    'Notify only; block_process is never recommended for fallback analyses.'
  return finalizeVerdict({
    analysis_id: analysisId,
    case_id: caseRecord.case_id,
    run_id: caseRecord.run_id,
    analysis_origin: 'degraded_fallback',
    ai_generated: false,
    degraded_reason: reason,
    verdict: 'suspicious',
    severity,
    confidence: VERDICT_FALLBACK_CONFIDENCE,
    reasoning,
    evidence_refs: evidenceRefs,
    recommended_action: 'notify',
    recommended_action_rationale: 'Degraded fallback is notify-only and can never request blocking.',
    model_meta: null,
    usage: input.usage,
    latency_ms: Math.max(0, Math.round(input.latencyMs)),
    steps: Math.max(0, input.steps),
  })
}

export interface SuppressionVerdictInput {
  caseRecord: AntibodyCase
  memoryId: string
  store: VerificationStore
  latencyMs: number
}

/**
 * Deterministic memory-suppression verdict: no LLM call, no alert, cites the
 * matching memory item plus real trigger events.
 */
export function buildMemorySuppressionVerdict(input: SuppressionVerdictInput): Verdict {
  const { caseRecord, memoryId } = input
  const triggerRefs = hasTriggerEventRefs(input.store, caseRecord)
  const evidenceRefs: VerdictEvidenceRef[] = [
    {
      kind: 'memory',
      id: memoryId,
      why: 'active suppression memory matches the subject executable, hash and signal set',
    },
    ...triggerRefs,
  ]
  const analysisId = analysisIdFor(caseRecord.case_id, 'memory_suppression', caseRecord.run_id)
  const reasoning =
    'Deterministic memory suppression gate matched an active human-authored suppression memory before any LLM call. ' +
    'No model was invoked and no alert is generated.'
  return finalizeVerdict({
    analysis_id: analysisId,
    case_id: caseRecord.case_id,
    run_id: caseRecord.run_id,
    analysis_origin: 'memory_suppression',
    ai_generated: false,
    degraded_reason: null,
    verdict: 'suppressed',
    severity: 'info',
    confidence: VERDICT_SUPPRESSION_CONFIDENCE,
    reasoning,
    evidence_refs: evidenceRefs,
    recommended_action: 'none',
    recommended_action_rationale: 'Suppressed by active memory item.',
    model_meta: null,
    usage: null,
    latency_ms: Math.max(0, Math.round(input.latencyMs)),
    steps: 0,
  })
}

/** Render memory hints for prompt/collect; deterministic order as provided. */
export function warnInvalidMemoryHints(hints: unknown[]): MemoryHint[] {
  const out: MemoryHint[] = []
  const seen = new Set<string>()
  for (const item of hints) {
    if (!isRecord(item)) continue
    const rawId = typeof item.memory_id === 'string' ? item.memory_id : typeof item.id === 'string' ? item.id : null
    if (rawId === null || !/^mem_[a-f0-9]{16}$/.test(rawId)) continue
    if (typeof item.type !== 'string') continue
    if (!['suppression', 'allowlist', 'precedent', 'lesson'].includes(item.type)) continue
    const rawSummary =
      typeof item.summary === 'string'
        ? item.summary
        : isRecord(item.content) && typeof item.content.summary === 'string'
          ? item.content.summary
          : null
    if (rawSummary === null || rawSummary.trim().length === 0) continue
    if (seen.has(rawId)) continue
    seen.add(rawId)
    out.push({ memory_id: rawId, type: item.type as MemoryHint['type'], summary: rawSummary })
    if (out.length >= 16) break
  }
  return out
}

export function candidateContentDigest(value: unknown): string {
  return canonicalJson(value)
}
