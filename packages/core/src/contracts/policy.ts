import { z } from 'zod'
import {
  LLM_ADAPTER_SEAMS,
  MODES,
  PROFILE_NAMES,
  RESPONSE_EXECUTOR_SEAMS,
  RESPONSE_MODES,
  SEVERITIES,
  SOURCE_SEAMS,
  fixedToolAllowlistSchema,
  nonEmpty,
  posInt,
  promptVersionSchema,
} from './common.js'

export const seamsSchema = z.object({
  source: z.enum(SOURCE_SEAMS),
  llm_adapter: z.enum(LLM_ADAPTER_SEAMS),
  response_executor: z.enum(RESPONSE_EXECUTOR_SEAMS),
})
export type Seams = z.infer<typeof seamsSchema>

export const blockConfigSchema = z.object({
  enabled: z.boolean(),
  confirmed: z.boolean(),
  min_severity: z.enum(SEVERITIES),
  min_confidence: z.number().min(0).max(1),
})
export type BlockConfig = z.infer<typeof blockConfigSchema>

export const signalsConfigSchema = z.object({
  window_ms: posInt,
  writable_exec: z.object({
    enabled: z.boolean(),
    paths: z.array(nonEmpty).min(1),
    trusted_exes: z.array(nonEmpty),
  }),
  sensitive_access: z.object({
    enabled: z.boolean(),
    globs: z.array(nonEmpty).min(1),
  }),
  nonbaseline_egress: z.object({ enabled: z.boolean() }),
  baseline_deviation: z.object({ enabled: z.boolean() }),
})
export type SignalsConfig = z.infer<typeof signalsConfigSchema>

export const llmConfigSchema = z.object({
  provider: nonEmpty,
  base_url: nonEmpty,
  model: nonEmpty,
  api_key_env: nonEmpty,
  endpoint_confirmed: z.boolean(),
  timeout_ms: posInt,
  max_steps: posInt,
  max_tool_rounds: posInt,
  token_budget: posInt,
  case_deadline_ms: posInt,
  retries: z.number().int().min(0),
  tool_mode: z.enum(['native', 'prompt-json']),
})
export type LlmConfig = z.infer<typeof llmConfigSchema>

export const replayConfigSchema = z.object({
  actions: z.enum(['simulated', 'os']),
})

export const policySnapshotSchema = z.object({
  schema: z.literal('antibody.policy.v1'),
  profile: z.enum(PROFILE_NAMES),
  seams: seamsSchema,
  mode: z.enum(MODES),
  response_mode: z.enum(RESPONSE_MODES),
  block: blockConfigSchema,
  replay: replayConfigSchema,
  protected_exes: z.array(nonEmpty),
  signals: signalsConfigSchema,
  llm: llmConfigSchema,
  prompt_version: promptVersionSchema,
  tools: z.object({ enabled: z.array(fixedToolAllowlistSchema) }),
  data_dir: nonEmpty.optional(),
})
export type PolicySnapshot = z.infer<typeof policySnapshotSchema>

/** Raw input accepted by `validatePolicy` (profile-dependent fields may be omitted). */
export type RawPolicyInput = {
  schema?: 'antibody.policy.v1'
  profile: string
  seams?: Partial<Seams>
  mode?: string
  response_mode?: string
  block?: Partial<BlockConfig>
  replay?: Partial<z.infer<typeof replayConfigSchema>>
  protected_exes?: string[]
  signals?: Partial<SignalsConfig> & {
    writable_exec?: Partial<SignalsConfig['writable_exec']>
    sensitive_access?: Partial<SignalsConfig['sensitive_access']>
    nonbaseline_egress?: Partial<SignalsConfig['nonbaseline_egress']>
    baseline_deviation?: Partial<SignalsConfig['baseline_deviation']>
  }
  llm?: Partial<LlmConfig>
  prompt_version?: string
  tools?: { enabled?: string[] }
  data_dir?: string
  [key: string]: unknown
}
