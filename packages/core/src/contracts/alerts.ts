import { z } from 'zod'
import { EVENT_KINDS } from '../constants.js'
import {
  DEGRADED_REASONS,
  RECOMMENDED_ACTIONS,
  RESPONSE_ACTION_STATUSES,
  RESPONSE_EXECUTORS,
  RESPONSE_MODES,
  SEVERITIES,
  alertIdSchema,
  analysisIdSchema,
  caseIdSchema,
  eventIdSchema,
  memoryIdSchema,
  modelMetaSchema,
  nonEmpty,
  processSnapshotSchema,
  runIdSchema,
  signalSchema,
  timestampSchema,
} from './common.js'

export const alertEvidenceRefSchema = z.union([
  z.object({
    kind: z.literal('event'),
    id: eventIdSchema,
    ts: timestampSchema.optional(),
    event_kind: z.enum(EVENT_KINDS).optional(),
    role: z.string().optional(),
    why: nonEmpty,
  }),
  z.object({
    kind: z.literal('memory'),
    id: memoryIdSchema,
    ts: timestampSchema.optional(),
    role: z.string().optional(),
    why: nonEmpty,
  }),
])
export type AlertEvidenceRef = z.infer<typeof alertEvidenceRefSchema>

export const alertResponseSchema = z.object({
  configured_mode: z.enum(RESPONSE_MODES),
  planned_action: z.enum(RECOMMENDED_ACTIONS),
  action: z.enum(RECOMMENDED_ACTIONS),
  status: z.enum(RESPONSE_ACTION_STATUSES),
  executor: z.enum(RESPONSE_EXECUTORS),
  idempotency_key: nonEmpty,
  detail: z.string().optional(),
})
export type AlertResponseInfo = z.infer<typeof alertResponseSchema>

export const alertBaseSchema = z.object({
  schema: z.literal('antibody.alert.v1'),
  alert_id: alertIdSchema,
  case_id: caseIdSchema,
  analysis_id: analysisIdSchema,
  analysis_origin: z.enum(['ai', 'degraded_fallback']),
  ai_generated: z.boolean(),
  degraded_reason: z.enum(DEGRADED_REASONS).nullable(),
  run_id: runIdSchema,
  created_at: timestampSchema,
  verdict: z.enum(['suspicious', 'malicious']),
  severity: z.enum(SEVERITIES),
  confidence: z.number().min(0).max(1),
  title: nonEmpty,
  reasoning: nonEmpty,
  evidence_refs: z.array(alertEvidenceRefSchema),
  entities: z.object({
    subject: processSnapshotSchema,
    file_paths: z.array(nonEmpty),
    remote_endpoints: z.array(nonEmpty),
    event_time_start: timestampSchema,
    event_time_end: timestampSchema,
  }),
  trigger_signals: z.array(signalSchema),
  recommended_action: z.enum(RECOMMENDED_ACTIONS),
  response: alertResponseSchema,
  model_meta: modelMetaSchema.nullable(),
  redaction: z.object({
    applied: z.boolean(),
    rules: z.array(z.string()),
  }),
})

export const alertSchema = alertBaseSchema.superRefine((alert, ctx) => {
  if (alert.analysis_origin === 'ai') {
    if (!alert.ai_generated) {
      ctx.addIssue({ code: 'custom', message: 'analysis_origin=ai requires ai_generated=true', path: ['ai_generated'] })
    }
    if (alert.model_meta === null) {
      ctx.addIssue({ code: 'custom', message: 'analysis_origin=ai requires model_meta', path: ['model_meta'] })
    }
    if (alert.degraded_reason !== null) {
      ctx.addIssue({
        code: 'custom',
        message: 'analysis_origin=ai requires degraded_reason=null',
        path: ['degraded_reason'],
      })
    }
    return
  }

  // degraded_fallback
  if (alert.ai_generated) {
    ctx.addIssue({ code: 'custom', message: 'degraded_fallback alerts require ai_generated=false', path: ['ai_generated'] })
  }
  if (alert.model_meta !== null) {
    ctx.addIssue({ code: 'custom', message: 'degraded_fallback alerts require model_meta=null', path: ['model_meta'] })
  }
  if (alert.degraded_reason === null) {
    ctx.addIssue({ code: 'custom', message: 'degraded_fallback alerts require degraded_reason', path: ['degraded_reason'] })
  }
  if (alert.verdict !== 'suspicious') {
    ctx.addIssue({ code: 'custom', message: 'degraded_fallback alert verdict must be suspicious', path: ['verdict'] })
  }
  if (alert.recommended_action !== 'notify') {
    ctx.addIssue({
      code: 'custom',
      message: 'degraded_fallback alerts must recommend notify (never block)',
      path: ['recommended_action'],
    })
  }
  if (alert.response.planned_action === 'block_process' || alert.response.action === 'block_process') {
    ctx.addIssue({
      code: 'custom',
      message: 'degraded_fallback alerts must never plan or execute block_process',
      path: ['response'],
    })
  }
  if (alert.response.executor === 'os') {
    ctx.addIssue({
      code: 'custom',
      message: 'degraded_fallback alerts must never use the os executor',
      path: ['response', 'executor'],
    })
  }
})
export type Alert = z.infer<typeof alertSchema>
