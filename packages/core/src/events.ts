import type {} from 'cordis'
import type { AntibodyCase } from './contracts/cases.js'
import type { AntibodyEvent } from './contracts/events.js'
import type { Verdict } from './contracts/verdicts.js'
import type { StatusReport } from './contracts/status.js'
import type {
  ChatRequest,
  FeedbackRecord,
  LlmExchange,
  MemoryUpdatedPayload,
  PolicyUpdatedPayload,
  PromptDraft,
  ResponseDecision,
  ResponseExecution,
  ResponseRequest,
  ToolCallRequest,
  ToolResult,
  ChatResponse,
} from './seams.js'

/**
 * Typed Cordis events (architecture §3.3). Dispatch modes are documented in
 * `EVENT_MODES` and enforced by convention + skeleton tests:
 *   - emit: response/executed, memory/updated, policy/updated, agent/ready, agent/stopping
 *   - parallel: event/ingested, case/created, case/closed, llm/post-response,
 *               verdict/created, feedback/recorded
 *   - waterfall: prompt/collect, llm/pre-request, tools/pre-execute, tools/execute,
 *                tools/post-execute, response/request, status/collect
 *
 * Waterfall event signatures take `(payload, next)`; callers supply the terminal
 * callback as the last argument: `ctx.waterfall('prompt/collect', draft, () => draft)`.
 */
export type AgentStepKind =
  | 'llm_request'
  | 'tool_call'
  | 'validation_retry'
  | 'fallback'
  | 'verdict'
  | 'memory_suppression'

/** Bounded Triage Agent loop progress event (`agent/step`, N6). */
export interface AgentStepEvent {
  case_id: string
  analysis_id: string | null
  run_id: string
  step: number
  kind: AgentStepKind
  status?: string
  tool_names?: string[]
  error_code?: string | null
  degraded_reason?: string | null
}

declare module 'cordis' {
  interface Events {
    'event/ingested'(event: AntibodyEvent): void
    'case/created'(caseRecord: AntibodyCase): void
    'case/closed'(caseRecord: AntibodyCase): void

    'prompt/collect'(
      draft: PromptDraft,
      next: () => PromptDraft | Promise<PromptDraft>,
    ): PromptDraft | Promise<PromptDraft>

    'llm/pre-request'(
      request: ChatRequest,
      next: () => ChatRequest | Promise<ChatRequest>,
    ): ChatRequest | Promise<ChatRequest>
    'llm/post-response'(exchange: LlmExchange): void | Promise<void>

    'tools/pre-execute'(
      call: ToolCallRequest,
      next: () => ToolCallRequest | Promise<ToolCallRequest>,
    ): ToolCallRequest | Promise<ToolCallRequest>
    'tools/execute'(call: ToolCallRequest, next: () => Promise<ToolResult>): Promise<ToolResult>
    'tools/post-execute'(
      result: ToolResult,
      next: () => ToolResult | Promise<ToolResult>,
    ): ToolResult | Promise<ToolResult>

    'verdict/created'(verdict: Verdict): void | Promise<void>
    /** Triage Agent step progress (llm request / tool call / repair / fallback / verdict). */
    'agent/step'(step: AgentStepEvent): void

    'response/request'(
      request: ResponseRequest,
      next: () => ResponseDecision | Promise<ResponseDecision>,
    ): ResponseDecision | Promise<ResponseDecision>
    'response/executed'(execution: ResponseExecution): void

    'memory/updated'(payload: MemoryUpdatedPayload): void
    'feedback/recorded'(feedback: FeedbackRecord): void | Promise<void>

    'policy/updated'(payload: PolicyUpdatedPayload): void

    'status/collect'(
      status: StatusReport,
      next: () => StatusReport | Promise<StatusReport>,
    ): StatusReport | Promise<StatusReport>

    'agent/ready'(): void
    'agent/stopping'(): void
  }
}

export type { ChatResponse }
