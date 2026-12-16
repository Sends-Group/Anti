import { z } from 'zod'
import {
  ANALYSIS_ORIGINS,
  CASE_STATUSES,
  DEGRADED_REASONS,
  RECOMMENDED_ACTIONS,
  SEVERITIES,
  VERDICTS,
  analysisIdSchema,
  caseIdSchema,
  modelMetaSchema,
  nonEmpty,
  nonNegInt,
  runIdSchema,
  sha256Schema,
  tokenUsageSchema,
  verdictEvidenceRefSchema,
} from './common.js'

/** Confidence values are frozen by the contract for non-AI origins. */
export const VERDICT_FALLBACK_CONFIDENCE = 0.3
export const VERDICT_SUPPRESSION_CONFIDENCE = 1.0

export const verdictBaseSchema = z.object({
  schema: z.literal('antibody.verdict.v1'),
  analysis_id: analysisIdSchema,
  case_id: caseIdSchema,
  run_id: runIdSchema,
  analysis_origin: z.enum(ANALYSIS_ORIGINS),
  ai_generated: z.boolean(),
  degraded_reason: z.enum(DEGRADED_REASONS).nullable(),
  verdict: z.enum(VERDICTS),
  severity: z.enum(SEVERITIES),
  confidence: z.number().min(0).max(1),
  reasoning: nonEmpty,
  evidence_refs: z.array(verdictEvidenceRefSchema),
  recommended_action: z.enum(RECOMMENDED_ACTIONS),
  recommended_action_rationale: z.string().optional(),
  model_meta: modelMetaSchema.nullable(),
  usage: tokenUsageSchema.nullable().optional(),
  latency_ms: nonNegInt.nullable().optional(),
  steps: nonNegInt.nullable().optional(),
  verdict_hash: sha256Schema,
})

export const verdictSchema = verdictBaseSchema.superRefine((verdict, ctx) => {
  const hasEventRef = verdict.evidence_refs.some((ref) => ref.kind === 'event')
  const hasMemoryRef = verdict.evidence_refs.some((ref) => ref.kind === 'memory')

  if (verdict.analysis_origin === 'ai') {
    if (!verdict.ai_generated) {
      ctx.addIssue({ code: 'custom', message: 'analysis_origin=ai requires ai_generated=true', path: ['ai_generated'] })
    }
    if (verdict.model_meta === null) {
      ctx.addIssue({ code: 'custom', message: 'analysis_origin=ai requires model_meta', path: ['model_meta'] })
    }
    if (verdict.degraded_reason !== null) {
      ctx.addIssue({
        code: 'custom',
        message: 'analysis_origin=ai requires degraded_reason=null',
        path: ['degraded_reason'],
      })
    }
  } else {
    if (verdict.ai_generated) {
      ctx.addIssue({ code: 'custom', message: 'non-AI origins require ai_generated=false', path: ['ai_generated'] })
    }
    if (verdict.model_meta !== null) {
      ctx.addIssue({ code: 'custom', message: 'non-AI origins require model_meta=null', path: ['model_meta'] })
    }
  }

  if (verdict.analysis_origin === 'degraded_fallback') {
    if (verdict.degraded_reason === null) {
      ctx.addIssue({ code: 'custom', message: 'degraded_fallback requires degraded_reason', path: ['degraded_reason'] })
    }
    if (verdict.verdict !== 'suspicious') {
      ctx.addIssue({ code: 'custom', message: 'degraded_fallback verdict must be suspicious', path: ['verdict'] })
    }
    if (verdict.confidence !== VERDICT_FALLBACK_CONFIDENCE) {
      ctx.addIssue({
        code: 'custom',
        message: `degraded_fallback confidence must be ${VERDICT_FALLBACK_CONFIDENCE}`,
        path: ['confidence'],
      })
    }
    if (verdict.recommended_action !== 'notify') {
      ctx.addIssue({
        code: 'custom',
        message: 'degraded_fallback recommended_action must be notify (never block)',
        path: ['recommended_action'],
      })
    }
  }

  if (verdict.analysis_origin === 'memory_suppression') {
    if (verdict.degraded_reason !== null) {
      ctx.addIssue({
        code: 'custom',
        message: 'memory_suppression requires degraded_reason=null',
        path: ['degraded_reason'],
      })
    }
    if (verdict.verdict !== 'suppressed') {
      ctx.addIssue({ code: 'custom', message: 'memory_suppression verdict must be suppressed', path: ['verdict'] })
    }
    if (verdict.severity !== 'info') {
      ctx.addIssue({ code: 'custom', message: 'memory_suppression severity must be info', path: ['severity'] })
    }
    if (verdict.confidence !== VERDICT_SUPPRESSION_CONFIDENCE) {
      ctx.addIssue({
        code: 'custom',
        message: `memory_suppression confidence must be ${VERDICT_SUPPRESSION_CONFIDENCE}`,
        path: ['confidence'],
      })
    }
    if (verdict.recommended_action !== 'none') {
      ctx.addIssue({
        code: 'custom',
        message: 'memory_suppression recommended_action must be none',
        path: ['recommended_action'],
      })
    }
    if (!hasMemoryRef) {
      ctx.addIssue({
        code: 'custom',
        message: 'memory_suppression evidence_refs must reference the matching memory item',
        path: ['evidence_refs'],
      })
    }
  }

  if ((verdict.verdict === 'suspicious' || verdict.verdict === 'malicious') && !hasEventRef) {
    ctx.addIssue({
      code: 'custom',
      message: 'suspicious/malicious verdicts require at least one event evidence reference',
      path: ['evidence_refs'],
    })
  }

  if (verdict.recommended_action === 'none' && verdict.verdict !== 'benign' && verdict.verdict !== 'suppressed') {
    ctx.addIssue({
      code: 'custom',
      message: 'recommended_action=none is only valid for benign/suppressed verdicts',
      path: ['recommended_action'],
    })
  }

  if (verdict.verdict === 'benign' && verdict.recommended_action === 'block_process') {
    ctx.addIssue({
      code: 'custom',
      message: 'benign verdicts must not recommend block_process',
      path: ['recommended_action'],
    })
  }
})
export type Verdict = z.infer<typeof verdictSchema>

export { CASE_STATUSES }
