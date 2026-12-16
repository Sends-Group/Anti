import {
  AntibodyError,
  DEFAULT_API_KEY_ENV,
  DEFAULT_BASE_URL,
  DEFAULT_LLM_RETRIES,
  DEFAULT_LLM_TIMEOUT_MS,
  DEFAULT_MODEL,
  isAntibodyError,
  type ChatMessage,
  type ChatRequest,
  type ChatResponse,
  type ChatToolCall,
  type ChatToolSchema,
  type ChatUsage,
  type LlmAdapter,
} from '@antibody/core'
import { validateModelEndpoint, type ValidatedEndpoint } from './request.js'

export interface OpenAiCompatibleConfig {
  /** `http://host:port/v1` style base URL (localhost by default). */
  base_url?: string
  model?: string
  /** Name of the environment variable holding the API key (value never stored). */
  api_key_env?: string
  /** Required `true` for non-localhost endpoints. */
  endpoint_confirmed?: boolean
  timeout_ms?: number
  retries?: number
  tool_mode?: 'native' | 'prompt-json'
  /** Base backoff for retryable failures (tests may lower this). */
  retry_base_delay_ms?: number
  /** Injectable fetch implementation (defaults to global fetch). */
  fetch?: typeof fetch
  now?: () => number
}

interface ResolvedConfig {
  baseUrl: string
  model: string
  apiKeyEnv: string
  endpointConfirmed: boolean
  timeoutMs: number
  retries: number
  toolMode: 'native' | 'prompt-json'
  retryBaseDelayMs: number
  fetch: typeof fetch
  now: () => number
}

const MAX_ERROR_BODY_CHARS = 200
/** Hard cap on a single model response body (bytes) to prevent memory/DB abuse. */
export const MAX_RESPONSE_BODY_BYTES = 1_048_576

async function readResponseTextBounded(
  res: Response,
  maxBytes: number,
  signal?: AbortSignal,
): Promise<string> {
  const body = (res as unknown as { body?: ReadableStream<Uint8Array> | null }).body
  if (body && typeof (body as { getReader?: unknown }).getReader === 'function') {
    const reader = body.getReader()
    const chunks: Buffer[] = []
    let total = 0
    try {
      for (;;) {
        if (signal?.aborted) {
          await reader.cancel().catch(() => undefined)
          throw new AntibodyError('E_LLM_TIMEOUT', 'llm response aborted', {
            retryable: false,
            aborted: true,
          })
        }
        const step = await reader.read()
        if (step.done) break
        const value = step.value
        if (value === undefined) continue
        total += value.byteLength
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined)
          throw new AntibodyError(
            'E_LLM_RESPONSE_INVALID',
            `llm response body exceeds ${maxBytes} bytes`,
            { retryable: false, response_too_large: true, max_bytes: maxBytes },
          )
        }
        chunks.push(Buffer.from(value))
      }
      return Buffer.concat(chunks).toString('utf8')
    } finally {
      try {
        reader.releaseLock()
      } catch {
        // ignore release errors
      }
    }
  }
  const text = await res.text()
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new AntibodyError('E_LLM_RESPONSE_INVALID', `llm response body exceeds ${maxBytes} bytes`, {
      retryable: false,
      response_too_large: true,
      max_bytes: maxBytes,
    })
  }
  return text
}

function toAntibodyError(error: unknown): AntibodyError {
  if (isAntibodyError(error)) return error
  if (error instanceof Error) {
    return new AntibodyError('E_LLM_UNAVAILABLE', error.message, { retryable: true })
  }
  return new AntibodyError('E_LLM_UNAVAILABLE', String(error), { retryable: true })
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function withAttempts(error: AntibodyError, attempts: number, retryable: boolean): AntibodyError {
  const details = error.details && typeof error.details === 'object' ? (error.details as Record<string, unknown>) : {}
  return new AntibodyError(error.code, error.message, { ...details, attempts, retryable }, { cause: error })
}

function buildPromptJsonProtocol(tools: ChatToolSchema[]): string {
  return [
    'Tool protocol: when you need evidence, respond with ONLY a JSON object of the form',
    '{"tool_calls":[{"name":"<tool_name>","arguments":{...}}]}',
    'Do not wrap tool calls in prose. When you are ready to give the final verdict, respond',
    'with the verdict JSON object instead (without a tool_calls key).',
    'Available tools:',
    ...tools.map(
      (tool) =>
        `- ${tool.name}: ${tool.description ?? ''} parameters=${JSON.stringify(tool.parameters)}`,
    ),
  ].join('\n')
}

function toOpenAiMessage(message: ChatMessage): Record<string, unknown> {
  const out: Record<string, unknown> = { role: message.role }
  if (message.content !== undefined) out.content = message.content
  if (message.toolCalls !== undefined && message.toolCalls.length > 0) {
    out.tool_calls = message.toolCalls.map((call) => ({
      id: call.id,
      type: 'function',
      function: { name: call.name, arguments: call.arguments },
    }))
  }
  if (message.toolCallId !== undefined) out.tool_call_id = message.toolCallId
  if (message.name !== undefined) out.name = message.name
  return out
}

interface PromptJsonParseResult {
  content?: string
  toolCalls?: ChatToolCall[]
}

function parsePromptJsonContent(content: string): PromptJsonParseResult {
  const trimmed = content.trim()
  const fenced = /^```(?:json)?\s*([\s\S]*?)\s*```$/i.exec(trimmed)
  const raw = fenced ? fenced[1]!.trim() : trimmed
  try {
    const parsed = JSON.parse(raw) as unknown
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const record = parsed as Record<string, unknown>
      const rawCalls = record.tool_calls
      if (Array.isArray(rawCalls) && rawCalls.length > 0) {
        const toolCalls: ChatToolCall[] = rawCalls.map((rawCall, index) => {
          if (!rawCall || typeof rawCall !== 'object') {
            throw new Error('tool_call entry must be an object')
          }
          const call = rawCall as Record<string, unknown>
          if (typeof call.name !== 'string' || call.name.length === 0) {
            throw new Error('tool_call entry requires a non-empty name')
          }
          const rawArgs = call.arguments
          const args =
            rawArgs === undefined
              ? '{}'
              : typeof rawArgs === 'string'
                ? rawArgs
                : JSON.stringify(rawArgs)
          const id = typeof call.id === 'string' && call.id.length > 0 ? call.id : `call_${index + 1}`
          return { id, name: call.name, arguments: args }
        })
        return { toolCalls }
      }
    }
  } catch {
    // Not a tool-call envelope: keep the raw content for the triage parser.
  }
  return { content }
}

function parseUsage(raw: unknown): ChatUsage | undefined {
  if (!raw || typeof raw !== 'object') return undefined
  const usage = raw as Record<string, unknown>
  const pick = (...keys: string[]): number | undefined => {
    for (const key of keys) {
      const value = usage[key]
      if (typeof value === 'number' && Number.isFinite(value) && value >= 0) return value
    }
    return undefined
  }
  const promptTokens = pick('prompt_tokens', 'input_tokens')
  const completionTokens = pick('completion_tokens', 'output_tokens')
  const totalTokens = pick('total_tokens')
  const out: ChatUsage = {}
  if (promptTokens !== undefined) out.promptTokens = promptTokens
  if (completionTokens !== undefined) out.completionTokens = completionTokens
  if (totalTokens !== undefined) out.totalTokens = totalTokens
  else if (promptTokens !== undefined || completionTokens !== undefined) {
    out.totalTokens = (promptTokens ?? 0) + (completionTokens ?? 0)
  }
  return Object.keys(out).length > 0 ? out : undefined
}

function abortableDelay(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve()
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(
        new AntibodyError('E_LLM_TIMEOUT', 'llm request aborted', { retryable: false, aborted: true }),
      )
      return
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    timer.unref?.()
    const onAbort = (): void => {
      clearTimeout(timer)
      reject(
        new AntibodyError('E_LLM_TIMEOUT', 'llm request aborted', { retryable: false, aborted: true }),
      )
    }
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

/**
 * Production adapter: single OpenAI-compatible Chat Completions endpoint.
 * - `POST {base_url}/chat/completions` with `Authorization: Bearer $apiKeyEnv`
 *   (API key read from the environment per request; never stored/logged).
 * - Native `tools` / `tool_calls` or `tool_mode: "prompt-json"` envelope parsing.
 * - `temperature: 0` default, per-request timeout, bounded retries with backoff
 *   + jitter for network errors / 408 / 429 / 5xx, fixed error classification
 *   (`E_LLM_UNAVAILABLE`, `E_LLM_TIMEOUT`, `E_LLM_RESPONSE_INVALID`).
 * - Endpoint policy enforced at construction (`E_ENDPOINT_INVALID`).
 */
export class OpenAiCompatibleAdapter implements LlmAdapter {
  readonly name = 'openai-compatible'

  private readonly config: ResolvedConfig
  private readonly endpoint: ValidatedEndpoint

  constructor(config: OpenAiCompatibleConfig = {}) {
    const baseUrl = config.base_url ?? DEFAULT_BASE_URL
    const endpointConfirmed = config.endpoint_confirmed ?? false
    const endpoint = validateModelEndpoint(baseUrl, endpointConfirmed)
    const fetchFn =
      config.fetch ??
      ((input: string | URL | Request, init?: RequestInit) => globalThis.fetch(input, init))
    this.endpoint = endpoint
    this.config = {
      baseUrl: baseUrl.replace(/\/+$/, ''),
      model: config.model ?? DEFAULT_MODEL,
      apiKeyEnv: config.api_key_env ?? DEFAULT_API_KEY_ENV,
      endpointConfirmed,
      timeoutMs: config.timeout_ms ?? DEFAULT_LLM_TIMEOUT_MS,
      retries: Math.max(0, config.retries ?? DEFAULT_LLM_RETRIES),
      toolMode: config.tool_mode ?? 'native',
      retryBaseDelayMs: Math.max(0, config.retry_base_delay_ms ?? 100),
      fetch: fetchFn,
      now: config.now ?? (() => Date.now()),
    }
  }

  /** Build from a validated `policy.llm` snapshot. */
  static fromPolicy(
    llm: {
      base_url: string
      model: string
      api_key_env: string
      endpoint_confirmed: boolean
      timeout_ms: number
      retries: number
      tool_mode: 'native' | 'prompt-json'
    },
    options: Pick<OpenAiCompatibleConfig, 'retry_base_delay_ms' | 'fetch' | 'now'> = {},
  ): OpenAiCompatibleAdapter {
    return new OpenAiCompatibleAdapter({ ...llm, ...options })
  }

  /** Non-secret endpoint facts for status/doctor output. */
  endpointInfo(): { base_url: string; local: boolean } {
    return { base_url: this.config.baseUrl, local: this.endpoint.local }
  }

  capabilities(): Record<string, unknown> {
    return {
      tools: true,
      tool_mode: this.config.toolMode,
      prompt_json: this.config.toolMode === 'prompt-json',
      json_object: true,
      streaming: false,
      endpoint_local: this.endpoint.local,
      timeout_ms: this.config.timeoutMs,
      retries: this.config.retries,
    }
  }

  private readApiKey(): string | null {
    const value = process.env[this.config.apiKeyEnv]
    return typeof value === 'string' && value.length > 0 ? value : null
  }

  /** Scrub the API key value from any string that may reach errors/logs/audit. */
  private scrub(text: string): string {
    const key = this.readApiKey()
    if (!key) return text
    return text.split(key).join('***')
  }

  private headers(): Record<string, string> {
    const headers: Record<string, string> = {
      'content-type': 'application/json',
      accept: 'application/json',
    }
    const key = this.readApiKey()
    if (key) headers.authorization = `Bearer ${key}`
    return headers
  }

  private buildBody(request: ChatRequest): Record<string, unknown> {
    const messages = request.messages.map(toOpenAiMessage)
    const body: Record<string, unknown> = {
      model: request.model || this.config.model,
      messages,
      temperature: request.params?.temperature ?? 0,
      stream: false,
    }
    if (request.params?.maxTokens !== undefined) body.max_tokens = request.params.maxTokens
    if (request.responseFormat?.type === 'json_object') {
      body.response_format = { type: 'json_object' }
    }
    if (request.tools !== undefined && request.tools.length > 0) {
      if (this.config.toolMode === 'native') {
        body.tools = request.tools.map((tool) => ({
          type: 'function',
          function: {
            name: tool.name,
            ...(tool.description !== undefined ? { description: tool.description } : {}),
            parameters: tool.parameters,
          },
        }))
        if (request.toolChoice !== undefined) body.tool_choice = request.toolChoice
      } else {
        const protocol = buildPromptJsonProtocol(request.tools)
        const systemMessage = messages.find((message) => message.role === 'system')
        if (systemMessage && typeof systemMessage.content === 'string') {
          systemMessage.content = `${systemMessage.content}\n\n${protocol}`
        } else {
          messages.unshift({ role: 'system', content: protocol })
        }
      }
    }
    return body
  }

  async chat(request: ChatRequest, signal?: AbortSignal): Promise<ChatResponse> {
    const maxAttempts = 1 + this.config.retries
    let lastError: AntibodyError | undefined

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      if (signal?.aborted) {
        throw new AntibodyError('E_LLM_TIMEOUT', 'llm request aborted', {
          retryable: false,
          aborted: true,
          attempts: attempt - 1,
        })
      }
      try {
        return await this.attempt(request, signal, attempt)
      } catch (error) {
        const classified = toAntibodyError(error)
        lastError = classified
        const retryable = Boolean((classified.details as { retryable?: boolean } | undefined)?.retryable)
        if (!retryable || attempt >= maxAttempts) {
          throw withAttempts(classified, attempt, false)
        }
        const backoff = this.config.retryBaseDelayMs * 2 ** (attempt - 1)
        const jitter = backoff > 0 ? Math.floor(Math.random() * Math.max(1, Math.floor(backoff / 4))) : 0
        await abortableDelay(backoff + jitter, signal)
      }
    }

    throw (
      lastError ??
      new AntibodyError('E_LLM_UNAVAILABLE', 'llm request failed', {
        retryable: false,
        attempts: maxAttempts,
      })
    )
  }

  private async attempt(
    request: ChatRequest,
    signal: AbortSignal | undefined,
    attempt: number,
  ): Promise<ChatResponse> {
    const controller = new AbortController()
    let timedOut = false
    const onAbort = (): void => controller.abort()
    if (signal) {
      if (signal.aborted) {
        throw new AntibodyError('E_LLM_TIMEOUT', 'llm request aborted', {
          retryable: false,
          aborted: true,
          attempt,
        })
      }
      signal.addEventListener('abort', onAbort, { once: true })
    }
    const timer = setTimeout(() => {
      timedOut = true
      controller.abort()
    }, this.config.timeoutMs)
    timer.unref?.()

    const url = `${this.config.baseUrl}/chat/completions`
    const body = JSON.stringify(this.buildBody(request))

    let res: Response
    let rawText = ''
    try {
      try {
        res = await this.config.fetch(url, {
          method: 'POST',
          headers: this.headers(),
          body,
          signal: controller.signal,
          redirect: 'error',
        })
      } catch (error) {
        if (isAntibodyError(error)) throw error
        if (timedOut) {
          throw new AntibodyError(
            'E_LLM_TIMEOUT',
            `llm request timed out after ${this.config.timeoutMs}ms`,
            { retryable: true, timeout_ms: this.config.timeoutMs, attempt },
          )
        }
        if (signal?.aborted) {
          throw new AntibodyError('E_LLM_TIMEOUT', 'llm request aborted', {
            retryable: false,
            aborted: true,
            attempt,
          })
        }
        throw new AntibodyError('E_LLM_UNAVAILABLE', `llm request failed: ${this.scrub(errorMessage(error))}`, {
          retryable: true,
          network_error: true,
          attempt,
        })
      }

      try {
        rawText = await readResponseTextBounded(res, MAX_RESPONSE_BODY_BYTES, controller.signal)
      } catch (error) {
        if (isAntibodyError(error)) throw error
        if (timedOut) {
          throw new AntibodyError(
            'E_LLM_TIMEOUT',
            `llm response timed out after ${this.config.timeoutMs}ms`,
            { retryable: true, timeout_ms: this.config.timeoutMs, attempt },
          )
        }
        if (signal?.aborted) {
          throw new AntibodyError('E_LLM_TIMEOUT', 'llm request aborted', {
            retryable: false,
            aborted: true,
            attempt,
          })
        }
        throw new AntibodyError('E_LLM_UNAVAILABLE', `llm response read failed: ${this.scrub(errorMessage(error))}`, {
          retryable: true,
          network_error: true,
          attempt,
        })
      }
    } finally {
      clearTimeout(timer)
      signal?.removeEventListener('abort', onAbort)
    }

    if (!res.ok) {
      const status = res.status
      const excerpt = this.scrub(rawText.slice(0, MAX_ERROR_BODY_CHARS))
      if (status === 408) {
        throw new AntibodyError('E_LLM_TIMEOUT', `llm endpoint timed out (HTTP 408)`, {
          retryable: true,
          status,
          attempt,
          body_excerpt: excerpt,
        })
      }
      const retryable = status === 429 || status >= 500
      throw new AntibodyError('E_LLM_UNAVAILABLE', `llm endpoint returned HTTP ${status}`, {
        retryable,
        status,
        attempt,
        body_excerpt: excerpt,
      })
    }

    let parsed: unknown
    try {
      parsed = JSON.parse(rawText)
    } catch {
      throw new AntibodyError('E_LLM_RESPONSE_INVALID', 'llm response is not valid JSON', {
        retryable: true,
        status: res.status,
        attempt,
      })
    }

    return this.parseResponse(parsed, attempt)
  }

  private parseResponse(parsed: unknown, attempt: number): ChatResponse {
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new AntibodyError('E_LLM_RESPONSE_INVALID', 'llm response must be a JSON object', {
        retryable: true,
        attempt,
      })
    }
    const json = parsed as Record<string, unknown>
    const choices = json.choices
    if (!Array.isArray(choices) || choices.length === 0) {
      throw new AntibodyError('E_LLM_RESPONSE_INVALID', 'llm response has no choices', {
        retryable: true,
        attempt,
      })
    }
    const choice = choices[0]
    if (!choice || typeof choice !== 'object') {
      throw new AntibodyError('E_LLM_RESPONSE_INVALID', 'llm response choice is malformed', {
        retryable: true,
        attempt,
      })
    }
    const choiceRecord = choice as Record<string, unknown>
    const message = choiceRecord.message
    if (!message || typeof message !== 'object' || Array.isArray(message)) {
      throw new AntibodyError('E_LLM_RESPONSE_INVALID', 'llm response message is malformed', {
        retryable: true,
        attempt,
      })
    }
    const messageRecord = message as Record<string, unknown>
    const rawContent = messageRecord.content
    const content = typeof rawContent === 'string' ? this.scrub(rawContent) : undefined

    let toolCalls: ChatToolCall[] | undefined
    const rawToolCalls = messageRecord.tool_calls
    if (rawToolCalls !== undefined && rawToolCalls !== null) {
      if (!Array.isArray(rawToolCalls)) {
        throw new AntibodyError('E_LLM_RESPONSE_INVALID', 'llm response tool_calls must be an array', {
          retryable: true,
          attempt,
        })
      }
      if (rawToolCalls.length > 0) {
        toolCalls = rawToolCalls.map((rawCall, index) => {
          if (!rawCall || typeof rawCall !== 'object') {
            throw new AntibodyError('E_LLM_RESPONSE_INVALID', 'malformed tool_call entry', {
              retryable: true,
              attempt,
            })
          }
          const call = rawCall as Record<string, unknown>
          const fn = call.function
          if (!fn || typeof fn !== 'object') {
            throw new AntibodyError('E_LLM_RESPONSE_INVALID', 'tool_call.function is missing', {
              retryable: true,
              attempt,
            })
          }
          const fnRecord = fn as Record<string, unknown>
          if (typeof fnRecord.name !== 'string' || fnRecord.name.length === 0) {
            throw new AntibodyError('E_LLM_RESPONSE_INVALID', 'tool_call.function.name is missing', {
              retryable: true,
              attempt,
            })
          }
          const rawArgs = fnRecord.arguments
          const args =
            typeof rawArgs === 'string'
              ? rawArgs
              : rawArgs === undefined || rawArgs === null
                ? '{}'
                : JSON.stringify(rawArgs)
          const id =
            typeof call.id === 'string' && call.id.length > 0 ? call.id : `call_${index + 1}`
          return { id, name: fnRecord.name, arguments: this.scrub(args) }
        })
      }
    }

    if (content === undefined && toolCalls === undefined) {
      throw new AntibodyError(
        'E_LLM_RESPONSE_INVALID',
        'llm response message has neither content nor tool_calls',
        { retryable: true, attempt },
      )
    }

    let finishReason =
      typeof choiceRecord.finish_reason === 'string' ? choiceRecord.finish_reason : undefined
    let finalContent = content

    if (this.config.toolMode === 'prompt-json' && content !== undefined) {
      const parsedContent = parsePromptJsonContent(content)
      if (parsedContent.toolCalls && parsedContent.toolCalls.length > 0) {
        toolCalls = parsedContent.toolCalls.map((call) => ({
          ...call,
          arguments: this.scrub(call.arguments),
        }))
        finalContent = undefined
        finishReason = 'tool_calls'
      } else {
        finalContent = parsedContent.content
      }
    }

    const response: ChatResponse = {}
    if (finalContent !== undefined) response.content = finalContent
    if (toolCalls !== undefined) response.toolCalls = toolCalls
    if (finishReason !== undefined) response.finishReason = finishReason
    const usage = parseUsage(json.usage)
    if (usage !== undefined) response.usage = usage
    response.rawMeta = {
      ...(typeof json.id === 'string' ? { id: json.id } : {}),
      ...(typeof json.model === 'string' ? { model: json.model } : {}),
      ...(typeof json.object === 'string' ? { object: json.object } : {}),
      adapter: 'openai-compatible',
      endpoint_local: this.endpoint.local,
    }
    return response
  }

  /** Minimal endpoint probe used by `ctx.llm.check()` / `antibody model check`. */
  async check(): Promise<{ ok: boolean; detail?: string }> {
    const started = this.config.now()
    const controller = new AbortController()
    let timedOut = false
    const timer = setTimeout(() => {
      timedOut = true
      controller.abort()
    }, this.config.timeoutMs)
    timer.unref?.()
    try {
      const res = await this.config.fetch(`${this.config.baseUrl}/chat/completions`, {
        method: 'POST',
        headers: this.headers(),
        body: JSON.stringify({
          model: this.config.model,
          messages: [{ role: 'user', content: 'ping' }],
          temperature: 0,
          max_tokens: 1,
          stream: false,
        }),
        signal: controller.signal,
        redirect: 'error',
      })
      const text = await readResponseTextBounded(res, MAX_RESPONSE_BODY_BYTES, controller.signal).catch(
        () => '',
      )
      if (!res.ok) {
        return {
          ok: false,
          detail: this.scrub(`HTTP ${res.status}${text ? `: ${text.slice(0, MAX_ERROR_BODY_CHARS)}` : ''}`),
        }
      }
      let json: Record<string, unknown> | null = null
      try {
        const parsed = JSON.parse(text) as unknown
        json = parsed && typeof parsed === 'object' && !Array.isArray(parsed)
          ? (parsed as Record<string, unknown>)
          : null
      } catch {
        json = null
      }
      if (!json || !Array.isArray(json.choices) || json.choices.length === 0) {
        return { ok: false, detail: 'invalid chat/completions probe response' }
      }
      return { ok: true, detail: `reachable in ${Math.max(0, this.config.now() - started)}ms` }
    } catch (error) {
      if (timedOut) return { ok: false, detail: `timeout after ${this.config.timeoutMs}ms` }
      return { ok: false, detail: this.scrub(errorMessage(error)) }
    } finally {
      clearTimeout(timer)
    }
  }
}

