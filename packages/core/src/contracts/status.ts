import { z } from 'zod'
import {
  AGENT_STATES,
  CASE_STATUSES,
  LLM_STATES,
  MODES,
  PROFILE_NAMES,
  RESPONSE_MODES,
  SEVERITIES,
  SOURCE_STATES,
  baselineIdSchema,
  nonEmpty,
  nonNegInt,
  timestampSchema,
} from './common.js'

const counter = () => nonNegInt

export const statusSchema = z.object({
  schema: z.literal('antibody.status.v1'),
  agent: z.object({
    state: z.enum(AGENT_STATES),
    pid: nonNegInt.nullable(),
    profile: z.enum(PROFILE_NAMES),
    data_dir: nonEmpty,
  }),
  mode: z.enum(MODES),
  response_mode: z.enum(RESPONSE_MODES),
  degraded: z.boolean(),
  degraded_reasons: z.array(nonEmpty),
  sources: z.array(
    z.object({
      name: nonEmpty,
      state: z.enum(SOURCE_STATES),
      reason: z.string().nullable(),
      events_total: counter(),
      events_lost: counter(),
      last_event_at: timestampSchema.nullable(),
    }),
  ),
  llm: z.object({
    state: z.enum(LLM_STATES),
    reason: z.string().nullable(),
    endpoint: nonEmpty,
    model: nonEmpty.nullable(),
    adapter: nonEmpty,
    prompt_version: nonEmpty,
    tools_version: nonEmpty,
    requests: counter(),
    failures: counter(),
    consecutive_failures: counter(),
    circuit_open: z.boolean(),
    tokens_in: counter(),
    tokens_out: counter(),
    cassette_hits: counter(),
    cassette_misses: counter(),
    last_error: z.string().nullable(),
    last_latency_ms: nonNegInt.nullable(),
  }),
  cases: z.object(Object.fromEntries(CASE_STATUSES.map((s) => [s, counter()])) as Record<(typeof CASE_STATUSES)[number], z.ZodNumber>),
  analyses: z.object({
    total: counter(),
    ai: counter(),
    degraded_fallback: counter(),
    memory_suppression: counter(),
    budget_exhausted: counter(),
  }),
  baseline: z.object({
    baseline_id: baselineIdSchema.nullable(),
    generation: counter(),
    last_error: z.string().nullable(),
  }),
  memory: z.object({
    items: counter(),
    suppressions: counter(),
    precedents: counter(),
    generation: counter(),
  }),
  policy: z.object({
    generation: counter(),
    config_generation: counter(),
    block_enabled: z.boolean(),
    block_min_severity: z.enum(SEVERITIES),
    block_min_confidence: z.number().min(0).max(1),
    last_error: z.string().nullable(),
  }),
  store: z.object({
    driver: nonEmpty,
    path: z.string().nullable(),
    schema_version: nonNegInt,
    ok: z.boolean(),
  }),
  pipeline: z.object({
    ingest_queue_depth: counter(),
    triage_queue_depth: counter(),
    events_dropped: counter(),
    cases_dropped: counter(),
    case_build_latency_p95_ms: z.number().min(0),
  }),
  runtime: z
    .object({
      last_error: z.string().nullable(),
    })
    .optional(),
})
export type StatusReport = z.infer<typeof statusSchema>
