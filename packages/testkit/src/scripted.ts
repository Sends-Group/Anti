import {
  AntibodyError,
  isErrorCode,
  type ChatRequest,
  type ChatResponse,
  type ErrorCode,
  type LlmAdapter,
} from '@antibody/core'

/**
 * Scripted response step for `ScriptedAdapter` (architecture §5.1 test double).
 * A step is either a static `ChatResponse`, a scripted error, or a callback that
 * can derive the response from the request (and optionally wait on the signal).
 */
export type ScriptedStep =
  | ChatResponse
  | {
      error: {
        code: ErrorCode
        message?: string
        retryable?: boolean
        details?: Record<string, unknown>
      }
    }
  | ((
      request: ChatRequest,
      callIndex: number,
      signal?: AbortSignal,
    ) => ChatResponse | Promise<ChatResponse>)

export interface ScriptedAdapterOptions {
  /** Adapter name registered with `ctx.llm` (defaults to `scripted`). */
  name?: string
}

/**
 * Deterministic in-memory LLM test double. Same `LlmAdapter` interface as the
 * real `openai-compatible` and `cassette` adapters; never touches the network.
 * Used by unit/integration tests to exercise tool denial, validation retries,
 * budget exhaustion, degraded fallback and prompt-injection branches.
 */
export class ScriptedAdapter implements LlmAdapter {
  readonly name: string
  /** Every request received, in call order (already redacted by `ctx.llm`). */
  readonly requests: ChatRequest[] = []

  private readonly queue: ScriptedStep[]
  private cursor = 0

  constructor(steps: ScriptedStep[] = [], options: ScriptedAdapterOptions = {}) {
    this.name = options.name ?? 'scripted'
    this.queue = [...steps]
  }

  /** Append more scripted steps (useful when a test drives multiple cases). */
  enqueue(...steps: ScriptedStep[]): this {
    this.queue.push(...steps)
    return this
  }

  remaining(): number {
    return Math.max(0, this.queue.length - this.cursor)
  }

  capabilities(): Record<string, unknown> {
    return { scripted: true, remaining: this.remaining(), total: this.queue.length }
  }

  async chat(request: ChatRequest, signal?: AbortSignal): Promise<ChatResponse> {
    if (signal?.aborted) {
      throw new AntibodyError('E_LLM_TIMEOUT', 'scripted llm request aborted', {
        retryable: false,
        aborted: true,
        scripted: true,
      })
    }
    const index = this.cursor
    const step = this.queue[this.cursor]
    this.cursor += 1
    this.requests.push(request)

    if (step === undefined) {
      throw new AntibodyError('E_LLM_UNAVAILABLE', 'scripted response sequence exhausted', {
        retryable: false,
        scripted: true,
        calls: this.cursor,
      })
    }

    if (typeof step === 'function') {
      const response = await step(request, index, signal)
      if (signal?.aborted) {
        throw new AntibodyError('E_LLM_TIMEOUT', 'scripted llm request aborted', {
          retryable: false,
          aborted: true,
          scripted: true,
        })
      }
      return structuredClone(response)
    }

    if ('error' in step && step.error) {
      const code: ErrorCode = isErrorCode(step.error.code) ? step.error.code : 'E_LLM_UNAVAILABLE'
      throw new AntibodyError(code, step.error.message ?? `scripted ${code}`, {
        ...(step.error.details ?? {}),
        retryable: step.error.retryable ?? false,
        scripted: true,
      })
    }

    return structuredClone(step as ChatResponse)
  }

  async check(): Promise<{ ok: boolean; detail?: string }> {
    const remaining = this.remaining()
    return remaining > 0
      ? { ok: true, detail: `scripted adapter ready (${remaining} steps remaining)` }
      : { ok: false, detail: 'scripted response sequence exhausted' }
  }
}

export function createScriptedAdapter(...steps: ScriptedStep[]): ScriptedAdapter {
  return new ScriptedAdapter(steps)
}
