import type { AntibodyEvent } from './contracts/events.js'
import type { AntibodyCase, MemoryHint } from './contracts/cases.js'
import type { Verdict } from './contracts/verdicts.js'
import type { ProfileName, ResponseActionStatus, ResponseExecutorName, ResponseMode, RecommendedAction, Severity } from './contracts/common.js'
import type { MemoryType } from './contracts/common.js'
import type { SerializedAntibodyError } from './errors.js'

// ---------------------------------------------------------------------------
// Event source seam (`EventSource` shared by live collector and replay)
// ---------------------------------------------------------------------------

export interface SourceCapabilities {
  process: boolean
  file: boolean
  net: boolean
  auth: boolean
  persistence: boolean
}

export interface SourceHealth {
  name: string
  state: 'available' | 'degraded' | 'unavailable' | 'disabled'
  reason: string | null
  events_total: number
  events_lost: number
  last_event_at: string | null
}

export interface EventBatch {
  events: AntibodyEvent[]
  lost: number
  eof: boolean
}

export interface EventSource {
  readonly name: string
  start(): Promise<void> | void
  /** Events must be delivered in non-decreasing event-time order; `eof` marks end of trace. */
  nextBatch(max: number, timeoutMs: number): Promise<EventBatch>
  health(): SourceHealth[]
  capabilities(): SourceCapabilities
  stop(): Promise<void> | void
}

// ---------------------------------------------------------------------------
// LLM seam (`LlmAdapter` implemented by openai-compatible / cassette / scripted)
// ---------------------------------------------------------------------------

export type ChatRole = 'system' | 'user' | 'assistant' | 'tool'

export interface ChatToolCall {
  id: string
  name: string
  arguments: string
}

export interface ChatMessage {
  role: ChatRole
  content?: string | null
  toolCalls?: ChatToolCall[]
  toolCallId?: string
  name?: string
}

export interface ChatToolSchema {
  name: string
  description?: string
  parameters: Record<string, unknown>
}

export interface ChatRequestMetadata {
  caseId?: string
  step?: number
  promptVersion?: string
  toolsVersion?: string
}

export interface ChatRequest {
  model: string
  messages: ChatMessage[]
  tools?: ChatToolSchema[]
  toolChoice?: 'auto' | 'none' | 'required'
  responseFormat?: { type: 'json_object' | 'text' }
  params?: { temperature?: number; maxTokens?: number }
  metadata?: ChatRequestMetadata
}

export interface ChatUsage {
  promptTokens?: number
  completionTokens?: number
  totalTokens?: number
}

export interface ChatResponse {
  content?: string
  toolCalls?: ChatToolCall[]
  finishReason?: string
  usage?: ChatUsage
  rawMeta?: Record<string, unknown>
}

export interface LlmAdapter {
  readonly name: string
  capabilities(): Record<string, unknown>
  chat(request: ChatRequest, signal?: AbortSignal): Promise<ChatResponse>
  check?(): Promise<{ ok: boolean; detail?: string }>
}

// ---------------------------------------------------------------------------
// Tool, prompt, response, memory and event payload types
// ---------------------------------------------------------------------------

export interface PromptSection {
  id: string
  title?: string
  content: string
}

export interface PromptDraft {
  prompt_version: string
  system: string
  sections: PromptSection[]
  memory_hints: MemoryHint[]
}

export interface ToolCallRequest {
  id: string
  name: string
  arguments: string
  case_id: string
  run_id?: string
}

export interface ToolResult {
  call_id: string
  name: string
  ok: boolean
  content: string
  error_code?: string
  duration_ms?: number
  bytes?: number
  redacted?: boolean
  /** True when the result content was bounded/truncated to the configured size limit. */
  truncated?: boolean
  /** Version of the fixed tool definition that produced this result (N5). */
  tool_version?: string
  /** Explicitly exposes a failed audit write (the tool outcome is still returned). */
  audit_error?: string
}

export interface ResponseRequest {
  case_record: AntibodyCase
  verdict: Verdict
  recommended_action: RecommendedAction
}

export interface ResponseDecision {
  configured_mode: ResponseMode
  planned_action: RecommendedAction
  action: RecommendedAction
  status: ResponseActionStatus
  executor: ResponseExecutorName
  idempotency_key: string
  detail?: string
}

export interface ResponseExecution extends ResponseDecision {
  case_id: string
  alert_id?: string
  executed_at?: string
}

export interface FeedbackRecord {
  feedback_id: string
  alert_id: string
  verdict: 'false_positive' | 'confirmed'
  note?: string
  actor: string
  created_at: string
}

export interface PolicyUpdatedPayload {
  generation: number
  config_generation: number
  prompt_version: string
  tools_version: string
  profile: ProfileName
}

export interface MemoryUpdatedPayload {
  generation: number
  memory_id: string
  type: MemoryType
  active: boolean
}

export interface LlmExchange {
  request: ChatRequest
  response?: ChatResponse
  error?: SerializedAntibodyError
  request_hash: string
  latency_ms: number
  case_id?: string
  step?: number
}

export interface VerdictSummary {
  analysis_id: string
  case_id: string
  verdict: Verdict['verdict']
  severity: Severity
  confidence: number
  analysis_origin: Verdict['analysis_origin']
}
