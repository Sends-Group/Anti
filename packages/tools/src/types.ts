import type {
  AntibodyCase,
  AntibodyEvent,
  Baseline,
  PolicySnapshot,
  ToolCallRequest,
} from '@antibody/core'
import type { CasesService } from '@antibody/cases'
import type { Store } from '@antibody/store'

export type JsonSchema = Record<string, unknown>

export interface ToolScopeWindow {
  /** Case window start/end (base, never extended). */
  window_start: string
  window_end: string
  window_start_ms: number
  window_end_ms: number
  /** Allowed query range after bounded scope extension. */
  allowed_start: string
  allowed_end: string
  allowed_start_ms: number
  allowed_end_ms: number
  extension_ms: number
  /** Maximum extension allowed by the service (hard cap). */
  max_extension_ms: number
  /** Case evidence binding (trace/host) so queries cannot cross traces/hosts. */
  trace_id: string | null
  host: string | null
}

export interface ToolRuntimeContext {
  call: ToolCallRequest
  caseRecord: AntibodyCase
  scope: ToolScopeWindow
  store: Store
  cases: CasesService
  policy: PolicySnapshot | null
  /** Abort signal firing on timeout/dispose. */
  signal: AbortSignal
}

export interface ToolDefinition {
  /** Must be one of the fixed allowlist names in `@antibody/core`. */
  name: string
  /** Per-tool schema/implementation version recorded in audit rows. */
  version: string
  description: string
  /** Fixed allowlist tools are read-only; anything else is denied at pre-execute. */
  readOnly: boolean
  /** Model-facing JSON Schema for the JSON object arguments. */
  parameters: JsonSchema
  execute(args: Record<string, unknown>, runtime: ToolRuntimeContext): unknown | Promise<unknown>
}

export interface ToolExecuteOptions {
  /** Case context; when omitted the Case is loaded by `call.case_id` from the store. */
  case?: AntibodyCase | null
  runId?: string
  analysisId?: string
  step?: number
  /** Per-call timeout override (ms). */
  timeoutMs?: number
  /** Per-call result size limit override (bytes). */
  maxResultBytes?: number
  /** Allow queries to extend beyond the Case window by this many ms (bounded). */
  scopeExtensionMs?: number
  signal?: AbortSignal
}

export interface ToolDescriptor {
  name: string
  version: string
  description: string
  readOnly: boolean
  enabled: boolean
  parameters: JsonSchema
}

export interface PreparedToolCall {
  call: ToolCallRequest
  definition: ToolDefinition
  args: Record<string, unknown>
  caseRecord: AntibodyCase
  scope: ToolScopeWindow
}

export interface FrozenToolScope {
  window_start: string
  window_end: string
  window_start_ms: number
  window_end_ms: number
  allowed_start: string
  allowed_end: string
  allowed_start_ms: number
  allowed_end_ms: number
  extension_ms: number
}

/** Shared event view shape used by tool result helpers. */
export type ScopedEvent = AntibodyEvent

/** Snapshot of the active baseline used by `get_case`/`get_baseline`. */
export interface BaselineSnapshot {
  baseline: Baseline
  generation: number
}
