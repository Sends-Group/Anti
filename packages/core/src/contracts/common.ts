import { z } from 'zod'
import { FIXED_TOOL_ALLOWLIST, SIGNAL_IDS } from '../constants.js'

/** Regex source strings mirrored by `schemas/*.v1.schema.json`. */
export const PATTERNS = {
  timestamp: '^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d{3}Z$',
  sha256: '^[a-f0-9]{64}$',
  eventId: '^(?:[0-9A-HJKMNP-TV-Z]{26}|ev_[a-f0-9]{8}_\\d{8})$',
  caseId: '^case_[a-f0-9]{16}$',
  analysisId: '^an_[a-f0-9]{16}$',
  alertId: '^al_[a-f0-9]{16}$',
  baselineId: '^bl_[a-f0-9]{16}$',
  memoryId: '^mem_[a-f0-9]{16}$',
  feedbackId: '^fb_[a-f0-9]{16}$',
  runId: '^run_[a-z0-9]{8,32}$',
  traceId: '^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$',
  hostId: '^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$',
  promptVersion: '^[a-z0-9][a-z0-9._-]{0,31}$',
  toolsVersion: '^[a-z0-9][a-z0-9._-]{0,47}$',
} as const

export const re = (pattern: string): RegExp => new RegExp(pattern)

export const nonEmpty = z.string().min(1)
export const nonNegInt = z.number().int().min(0)
export const posInt = z.number().int().min(1)

export const timestampSchema = z.string().regex(re(PATTERNS.timestamp), 'expected RFC3339 UTC timestamp with milliseconds')
export const sha256Schema = z.string().regex(re(PATTERNS.sha256), 'expected lowercase hex sha256')
export const eventIdSchema = z
  .string()
  .regex(re(PATTERNS.eventId), 'expected ULID or ev_<trace_sha8>_<seq:08d>')
export const caseIdSchema = z.string().regex(re(PATTERNS.caseId), 'expected case_<hex16>')
export const analysisIdSchema = z.string().regex(re(PATTERNS.analysisId), 'expected an_<hex16>')
export const alertIdSchema = z.string().regex(re(PATTERNS.alertId), 'expected al_<hex16>')
export const baselineIdSchema = z.string().regex(re(PATTERNS.baselineId), 'expected bl_<hex16>')
export const memoryIdSchema = z.string().regex(re(PATTERNS.memoryId), 'expected mem_<hex16>')
export const feedbackIdSchema = z.string().regex(re(PATTERNS.feedbackId), 'expected fb_<hex16>')
export const runIdSchema = z.string().regex(re(PATTERNS.runId), 'expected run_<id>')
export const traceIdSchema = z.string().regex(re(PATTERNS.traceId), 'expected trace id')
export const hostIdSchema = z.string().regex(re(PATTERNS.hostId), 'expected host id')
export const promptVersionSchema = z.string().regex(re(PATTERNS.promptVersion), 'expected prompt version slug')
export const toolsVersionSchema = z.string().regex(re(PATTERNS.toolsVersion), 'expected tools version slug')

// ---------------------------------------------------------------------------
// Enumerations (shared by records, policy and status)
// ---------------------------------------------------------------------------

export const MODES = ['learn', 'detect'] as const
export type Mode = (typeof MODES)[number]

export const RESPONSE_MODES = ['dry-run', 'notify', 'block'] as const
export type ResponseMode = (typeof RESPONSE_MODES)[number]

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const
export type Severity = (typeof SEVERITIES)[number]

export const VERDICTS = ['benign', 'suspicious', 'malicious', 'suppressed'] as const
export type VerdictValue = (typeof VERDICTS)[number]

export const ANALYSIS_ORIGINS = ['ai', 'degraded_fallback', 'memory_suppression'] as const
export type AnalysisOrigin = (typeof ANALYSIS_ORIGINS)[number]

export const RECOMMENDED_ACTIONS = ['notify', 'dry_run', 'block_process', 'needs_human', 'none'] as const
export type RecommendedAction = (typeof RECOMMENDED_ACTIONS)[number]

export const DEGRADED_REASONS = [
  'llm_unavailable',
  'llm_timeout',
  'llm_response_invalid',
  'budget_exhausted',
  'provider_circuit_open',
] as const
export type DegradedReason = (typeof DEGRADED_REASONS)[number]

export const RESPONSE_ACTION_STATUSES = [
  'simulated',
  'would_execute',
  'skipped',
  'executed',
  'already_exited',
  'refused',
  'failed',
  'notified',
] as const
export type ResponseActionStatus = (typeof RESPONSE_ACTION_STATUSES)[number]

export const RESPONSE_EXECUTORS = ['dry-run', 'notify', 'os', 'simulated'] as const
export type ResponseExecutorName = (typeof RESPONSE_EXECUTORS)[number]

export const SOURCE_STATES = ['available', 'degraded', 'unavailable', 'disabled'] as const
export type SourceState = (typeof SOURCE_STATES)[number]

export const LLM_STATES = ['available', 'degraded', 'unavailable'] as const
export type LlmState = (typeof LLM_STATES)[number]

export const PROFILE_NAMES = ['live', 'replay', 'test'] as const
export type ProfileName = (typeof PROFILE_NAMES)[number]

export const SOURCE_SEAMS = ['live', 'replay', 'fake'] as const
export const LLM_ADAPTER_SEAMS = ['openai-compatible', 'cassette', 'scripted'] as const
export const RESPONSE_EXECUTOR_SEAMS = ['os', 'simulated', 'dry-run'] as const
export type SourceSeam = (typeof SOURCE_SEAMS)[number]
export type LlmAdapterSeam = (typeof LLM_ADAPTER_SEAMS)[number]
export type ResponseExecutorSeam = (typeof RESPONSE_EXECUTOR_SEAMS)[number]

export const MEMORY_TYPES = ['suppression', 'allowlist', 'precedent', 'lesson'] as const
export type MemoryType = (typeof MEMORY_TYPES)[number]

export const CASE_STATUSES = [
  'queued',
  'triaging',
  'benign',
  'suspicious',
  'malicious',
  'suppressed',
  'degraded_fallback',
  'error',
] as const
export type CaseStatus = (typeof CASE_STATUSES)[number]

export const AGENT_STATES = ['starting', 'running', 'stopping', 'degraded', 'stopped'] as const

// ---------------------------------------------------------------------------
// Shared record fragments
// ---------------------------------------------------------------------------

export const processSnapshotSchema = z.object({
  pid: nonNegInt,
  ppid: nonNegInt,
  uid: nonNegInt,
  exe: nonEmpty,
  exe_sha256: sha256Schema,
  argv: z.array(z.string()),
  cwd: nonEmpty,
  start_time_ticks: nonNegInt,
})
export type ProcessSnapshot = z.infer<typeof processSnapshotSchema>

export const signalSchema = z.object({
  id: z.enum(SIGNAL_IDS),
  event_id: eventIdSchema,
  detail: z.string().optional(),
})
export type Signal = z.infer<typeof signalSchema>

export const modelMetaSchema = z.object({
  adapter: nonEmpty,
  provider: nonEmpty,
  model: nonEmpty,
  prompt_version: nonEmpty,
  tools_version: nonEmpty,
})
export type ModelMeta = z.infer<typeof modelMetaSchema>

export const tokenUsageSchema = z.object({
  prompt_tokens: nonNegInt.optional(),
  completion_tokens: nonNegInt.optional(),
  total_tokens: nonNegInt.optional(),
})
export type TokenUsage = z.infer<typeof tokenUsageSchema>

export const eventEvidenceRefSchema = z.object({
  kind: z.literal('event'),
  id: eventIdSchema,
  why: nonEmpty,
})

export const memoryEvidenceRefSchema = z.object({
  kind: z.literal('memory'),
  id: memoryIdSchema,
  why: nonEmpty,
})

export const verdictEvidenceRefSchema = z.union([eventEvidenceRefSchema, memoryEvidenceRefSchema])
export type VerdictEvidenceRef = z.infer<typeof verdictEvidenceRefSchema>

export const fixedToolAllowlistSchema = z.enum(FIXED_TOOL_ALLOWLIST)
export type FixedToolName = z.infer<typeof fixedToolAllowlistSchema>
