import { z } from 'zod'
import {
  caseIdSchema,
  nonEmpty,
  nonNegInt,
  posInt,
  sha256Schema,
  timestampSchema,
  tokenUsageSchema,
} from './common.js'

export const CASSETTE_ERROR_CODES = ['E_LLM_UNAVAILABLE', 'E_LLM_TIMEOUT', 'E_LLM_RESPONSE_INVALID'] as const

export const cassetteToolCallSchema = z.object({
  id: nonEmpty,
  name: nonEmpty,
  arguments: z.string(),
})

export const cassetteResponseSchema = z
  .object({
    content: z.string().nullable().optional(),
    tool_calls: z.array(cassetteToolCallSchema).optional(),
    finish_reason: z.string().nullable().optional(),
    usage: tokenUsageSchema.nullable().optional(),
    error: z
      .object({
        code: z.enum(CASSETTE_ERROR_CODES),
        message: nonEmpty,
      })
      .nullable()
      .optional(),
  })
  .superRefine((response, ctx) => {
    const hasError = response.error != null
    const hasContent = typeof response.content === 'string'
    const hasToolCalls = Array.isArray(response.tool_calls) && response.tool_calls.length > 0
    if (!hasError && !hasContent && !hasToolCalls) {
      ctx.addIssue({
        code: 'custom',
        message: 'cassette response must carry error, content or tool_calls',
        path: [],
      })
    }
  })

export const llmCassetteEntrySchema = z.object({
  schema: z.literal('antibody.llm_cassette_entry.v1'),
  case_id: caseIdSchema,
  step: posInt,
  request_hash: sha256Schema,
  prompt_version: nonEmpty,
  tools_version: nonEmpty,
  model: nonEmpty,
  response: cassetteResponseSchema,
  latency_ms: nonNegInt.optional(),
  recorded_at: timestampSchema.optional(),
})
export type LlmCassetteEntry = z.infer<typeof llmCassetteEntrySchema>

export const cassetteSchema = z.object({
  schema: z.literal('antibody.cassette.v1'),
  cassette_id: nonEmpty,
  prompt_version: nonEmpty,
  tools_version: nonEmpty,
  model: nonEmpty,
  created_at: timestampSchema.optional(),
  entries: z.array(llmCassetteEntrySchema).min(1),
})
export type Cassette = z.infer<typeof cassetteSchema>
