import { z } from 'zod'
import { SIGNAL_IDS } from '../constants.js'
import {
  MEMORY_TYPES,
  alertIdSchema,
  feedbackIdSchema,
  memoryIdSchema,
  nonEmpty,
  nonNegInt,
  sha256Schema,
  timestampSchema,
} from './common.js'

export const memoryScopeSchema = z.object({
  exe: nonEmpty.optional(),
  exe_sha256: sha256Schema.optional(),
  signals: z.array(z.enum(SIGNAL_IDS)).optional(),
  paths: z.array(nonEmpty).optional(),
  remotes: z.array(nonEmpty).optional(),
})
export type MemoryScope = z.infer<typeof memoryScopeSchema>

export const memoryContentSchema = z.object({
  summary: nonEmpty,
  note: z.string().optional(),
  verdict: z.string().optional(),
  alert_id: alertIdSchema.optional(),
})
export type MemoryContent = z.infer<typeof memoryContentSchema>

export const memoryItemSchema = z
  .object({
    schema: z.literal('antibody.memory.v1'),
    id: memoryIdSchema,
    type: z.enum(MEMORY_TYPES),
    scope: memoryScopeSchema,
    content: memoryContentSchema,
    source_feedback_id: feedbackIdSchema.nullable(),
    actor: nonEmpty,
    active: z.boolean(),
    created_at: timestampSchema,
    generation: nonNegInt,
    revoked_at: timestampSchema.nullable().optional(),
  })
  .superRefine((item, ctx) => {
    if (item.type === 'suppression') {
      if (!item.scope.exe) {
        ctx.addIssue({ code: 'custom', message: 'suppression memory requires scope.exe', path: ['scope', 'exe'] })
      }
      if (!item.scope.exe_sha256) {
        ctx.addIssue({
          code: 'custom',
          message: 'suppression memory requires scope.exe_sha256',
          path: ['scope', 'exe_sha256'],
        })
      }
      if (!item.scope.signals || item.scope.signals.length === 0) {
        ctx.addIssue({
          code: 'custom',
          message: 'suppression memory requires non-empty scope.signals',
          path: ['scope', 'signals'],
        })
      }
    }
  })
export type MemoryItem = z.infer<typeof memoryItemSchema>
