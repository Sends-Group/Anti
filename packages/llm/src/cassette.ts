import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import {
  AntibodyError,
  CASSETTE_ERROR_CODES,
  cassetteSchema,
  llmCassetteEntrySchema,
  type Cassette,
  type ChatRequest,
  type ChatResponse,
  type ChatUsage,
  type LlmAdapter,
  type LlmCassetteEntry,
  type LlmExchange,
} from '@antibody/core'
import { computeRequestHash, redactOutboundText } from './request.js'

type CassetteErrorCode = (typeof CASSETTE_ERROR_CODES)[number]

function isCassetteErrorCode(value: string): value is CassetteErrorCode {
  return (CASSETTE_ERROR_CODES as readonly string[]).includes(value)
}

/** Validate a raw cassette object against `antibody.cassette.v1`. */
export function parseCassette(input: unknown, sourceLabel = 'cassette'): Cassette {
  const parsed = cassetteSchema.safeParse(input)
  if (!parsed.success) {
    throw new AntibodyError('E_CONFIG_INVALID', `invalid cassette (${sourceLabel}): schema validation failed`, {
      source: sourceLabel,
      issues: parsed.error.issues.map((issue) => ({ path: issue.path.join('.'), message: issue.message })),
    })
  }
  return parsed.data
}

/** Load and validate a cassette JSON file from disk (no network). */
export function loadCassette(path: string): Cassette {
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch (error) {
    throw new AntibodyError(
      'E_CONFIG_INVALID',
      `failed to read cassette ${path}: ${error instanceof Error ? error.message : String(error)}`,
      { path },
    )
  }
  let raw: unknown
  try {
    raw = JSON.parse(text)
  } catch (error) {
    throw new AntibodyError(
      'E_CONFIG_INVALID',
      `cassette ${path} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`,
      { path },
    )
  }
  return parseCassette(raw, path)
}

export interface CassetteAdapterOptions {
  /** In-memory cassette object (validated). */
  cassette?: Cassette
  /** Path to a cassette JSON file (validated). */
  path?: string
  name?: string
}

export interface CassetteStats {
  hits: number
  misses: number
  loaded: boolean
  entries: number
}

function usageFromCassette(usage: CassetteResponseUsage | null | undefined): ChatUsage | undefined {
  if (!usage) return undefined
  const out: ChatUsage = {}
  if (usage.prompt_tokens !== undefined) out.promptTokens = usage.prompt_tokens
  if (usage.completion_tokens !== undefined) out.completionTokens = usage.completion_tokens
  if (usage.total_tokens !== undefined) out.totalTokens = usage.total_tokens
  return Object.keys(out).length > 0 ? out : undefined
}

type CassetteResponseUsage = NonNullable<LlmCassetteEntry['response']['usage']>

/**
 * Deterministic replay test double (`llm-cassette`). Looks up entries by
 * `(case_id, step)` from `request.metadata` and verifies the canonical
 * `request_hash` (plus model / prompt_version / tools_version). Missing entries
 * and hash mismatches fail with `E_CASSETTE_MISS` / `E_CASSETTE_MISMATCH` and
 * never touch the network. Recorded error entries are replayed as classified
 * `E_LLM_*` failures so the offline degraded-fallback path can be exercised.
 */
export class CassetteAdapter implements LlmAdapter {
  readonly name: string
  private cassette: Cassette | null = null
  private hits = 0
  private misses = 0

  constructor(options: CassetteAdapterOptions = {}) {
    this.name = options.name ?? 'cassette'
    if (options.cassette !== undefined) this.cassette = parseCassette(options.cassette)
    else if (options.path !== undefined) this.cassette = loadCassette(options.path)
  }

  /** Replace the loaded cassette (in-memory object or file path). */
  load(cassette: Cassette | string): void {
    this.cassette = typeof cassette === 'string' ? loadCassette(cassette) : parseCassette(cassette)
  }

  stats(): CassetteStats {
    return {
      hits: this.hits,
      misses: this.misses,
      loaded: this.cassette !== null,
      entries: this.cassette?.entries.length ?? 0,
    }
  }

  capabilities(): Record<string, unknown> {
    return {
      tools: true,
      cassette: true,
      loaded: this.cassette !== null,
      cassette_id: this.cassette?.cassette_id ?? null,
      entries: this.cassette?.entries.length ?? 0,
      hits: this.hits,
      misses: this.misses,
    }
  }

  async chat(request: ChatRequest, signal?: AbortSignal): Promise<ChatResponse> {
    if (signal?.aborted) {
      throw new AntibodyError('E_LLM_TIMEOUT', 'llm request aborted', {
        retryable: false,
        aborted: true,
      })
    }

    const caseId = request.metadata?.caseId
    const step = request.metadata?.step
    if (!caseId || step === undefined) {
      this.misses += 1
      throw new AntibodyError(
        'E_CASSETTE_MISS',
        'cassette lookup requires request.metadata.caseId and request.metadata.step',
        { retryable: false, case_id: caseId ?? null, step: step ?? null },
      )
    }
    if (!this.cassette) {
      this.misses += 1
      throw new AntibodyError('E_CASSETTE_MISS', 'no cassette loaded', {
        retryable: false,
        case_id: caseId,
        step,
      })
    }

    const cassette = this.cassette
    const entry = cassette.entries.find((item) => item.case_id === caseId && item.step === step)
    if (!entry) {
      this.misses += 1
      throw new AntibodyError('E_CASSETTE_MISS', `no cassette entry for (${caseId}, step ${step})`, {
        retryable: false,
        case_id: caseId,
        step,
        cassette_id: cassette.cassette_id,
      })
    }

    const requestHash = computeRequestHash(request)
    const reasons: string[] = []
    if (entry.request_hash !== requestHash) {
      reasons.push(`request_hash expected ${entry.request_hash} got ${requestHash}`)
    }
    if (entry.model !== request.model) {
      reasons.push(`model expected ${entry.model} got ${request.model}`)
    }
    const promptVersion = request.metadata?.promptVersion
    const toolsVersion = request.metadata?.toolsVersion
    if (entry.prompt_version !== promptVersion) {
      reasons.push(`prompt_version expected ${entry.prompt_version} got ${String(promptVersion)}`)
    }
    if (entry.tools_version !== toolsVersion) {
      reasons.push(`tools_version expected ${entry.tools_version} got ${String(toolsVersion)}`)
    }
    if (cassette.model !== request.model) {
      reasons.push(`cassette model expected ${cassette.model} got ${request.model}`)
    }
    if (cassette.prompt_version !== promptVersion) {
      reasons.push(
        `cassette prompt_version expected ${cassette.prompt_version} got ${String(promptVersion)}`,
      )
    }
    if (cassette.tools_version !== toolsVersion) {
      reasons.push(
        `cassette tools_version expected ${cassette.tools_version} got ${String(toolsVersion)}`,
      )
    }

    if (reasons.length > 0) {
      this.misses += 1
      throw new AntibodyError(
        'E_CASSETTE_MISMATCH',
        `cassette entry mismatch for (${caseId}, step ${step}): ${reasons.join('; ')}`,
        {
          retryable: false,
          case_id: caseId,
          step,
          cassette_id: cassette.cassette_id,
          expected_hash: entry.request_hash,
          actual_hash: requestHash,
          reasons,
        },
      )
    }

    this.hits += 1
    const recorded = entry.response
    if (recorded.error) {
      throw new AntibodyError(recorded.error.code, recorded.error.message, {
        retryable: false,
        recorded: true,
        case_id: caseId,
        step,
        cassette_id: cassette.cassette_id,
      })
    }

    const response: ChatResponse = {}
    if (typeof recorded.content === 'string') response.content = recorded.content
    if (recorded.tool_calls !== undefined && recorded.tool_calls.length > 0) {
      response.toolCalls = recorded.tool_calls.map((call) => ({
        id: call.id,
        name: call.name,
        arguments: call.arguments,
      }))
    }
    if (typeof recorded.finish_reason === 'string') response.finishReason = recorded.finish_reason
    const usage = usageFromCassette(recorded.usage)
    if (usage !== undefined) response.usage = usage
    response.rawMeta = {
      cassette_id: cassette.cassette_id,
      recorded: true,
      ...(entry.latency_ms !== undefined ? { recorded_latency_ms: entry.latency_ms } : {}),
    }
    return response
  }

  async check(): Promise<{ ok: boolean; detail?: string }> {
    if (!this.cassette) return { ok: false, detail: 'no cassette loaded' }
    return {
      ok: this.cassette.entries.length > 0,
      detail: `cassette ${this.cassette.cassette_id} loaded (${this.cassette.entries.length} entries)`,
    }
  }
}

function toCassetteResponse(
  response: ChatResponse,
): NonNullable<LlmCassetteEntry['response']> & { error: null } {
  const content =
    response.content !== undefined
      ? redactOutboundText(response.content)
      : response.toolCalls !== undefined && response.toolCalls.length > 0
        ? null
        : ''
  const toolCalls = (response.toolCalls ?? []).map((call) => ({
    id: call.id,
    name: call.name,
    arguments: redactOutboundText(call.arguments),
  }))
  let usage: NonNullable<LlmCassetteEntry['response']['usage']> | null = null
  if (response.usage) {
    const mapped: NonNullable<LlmCassetteEntry['response']['usage']> = {}
    if (response.usage.promptTokens !== undefined) mapped.prompt_tokens = response.usage.promptTokens
    if (response.usage.completionTokens !== undefined) {
      mapped.completion_tokens = response.usage.completionTokens
    }
    if (response.usage.totalTokens !== undefined) mapped.total_tokens = response.usage.totalTokens
    if (Object.keys(mapped).length > 0) usage = mapped
  }
  return {
    content,
    tool_calls: toolCalls,
    finish_reason: response.finishReason ?? null,
    usage,
    error: null,
  }
}

export interface CassetteRecordingMeta {
  cassette_id: string
  prompt_version: string
  tools_version: string
  model: string
  created_at?: string
}

export interface CassetteRecorderOptions {
  now?: () => number
}

/**
 * Records `llm/post-response` exchanges into an `antibody.cassette.v1` file.
 * Responses are redacted before storage; API keys and request headers are never
 * written (entries store only the canonical request hash + response).
 */
export class CassetteRecorder {
  private readonly meta: CassetteRecordingMeta
  private readonly now: () => number
  private readonly recorded = new Map<string, LlmCassetteEntry>()

  constructor(meta: CassetteRecordingMeta, options: CassetteRecorderOptions = {}) {
    this.meta = { ...meta }
    this.now = options.now ?? (() => Date.now())
  }

  get size(): number {
    return this.recorded.size
  }

  recordExchange(exchange: LlmExchange): void {
    const caseId = exchange.case_id ?? exchange.request.metadata?.caseId
    const step = exchange.step ?? exchange.request.metadata?.step
    if (!caseId || step === undefined) return

    const requestHash = exchange.request_hash || computeRequestHash(exchange.request)
    const promptVersion = exchange.request.metadata?.promptVersion ?? this.meta.prompt_version
    const toolsVersion = exchange.request.metadata?.toolsVersion ?? this.meta.tools_version

    let cassetteResponse: LlmCassetteEntry['response']
    if (exchange.error) {
      const code: CassetteErrorCode = isCassetteErrorCode(exchange.error.code)
        ? exchange.error.code
        : 'E_LLM_UNAVAILABLE'
      cassetteResponse = {
        content: null,
        tool_calls: [],
        finish_reason: null,
        usage: null,
        error: { code, message: redactOutboundText(exchange.error.message) },
      }
    } else if (exchange.response) {
      cassetteResponse = toCassetteResponse(exchange.response)
    } else {
      return
    }

    const entry: LlmCassetteEntry = {
      schema: 'antibody.llm_cassette_entry.v1',
      case_id: caseId,
      step,
      request_hash: requestHash,
      prompt_version: promptVersion,
      tools_version: toolsVersion,
      model: exchange.request.model || this.meta.model,
      response: cassetteResponse,
      latency_ms: Math.max(0, Math.round(exchange.latency_ms)),
      recorded_at: new Date(this.now()).toISOString(),
    }
    const parsed = llmCassetteEntrySchema.safeParse(entry)
    if (!parsed.success) {
      throw new AntibodyError('E_CONFIG_INVALID', 'recorded cassette entry failed validation', {
        issues: parsed.error.issues.map((issue) => ({
          path: issue.path.join('.'),
          message: issue.message,
        })),
      })
    }
    this.recorded.set(`${caseId}#${step}`, parsed.data)
  }

  entries(): LlmCassetteEntry[] {
    return [...this.recorded.values()].sort(
      (a, b) => a.case_id.localeCompare(b.case_id) || a.step - b.step,
    )
  }

  toCassette(): Cassette {
    const cassette: Cassette = {
      schema: 'antibody.cassette.v1',
      cassette_id: this.meta.cassette_id,
      prompt_version: this.meta.prompt_version,
      tools_version: this.meta.tools_version,
      model: this.meta.model,
      ...(this.meta.created_at !== undefined ? { created_at: this.meta.created_at } : {}),
      entries: this.entries(),
    }
    const parsed = cassetteSchema.safeParse(cassette)
    if (!parsed.success) {
      throw new AntibodyError('E_CONFIG_INVALID', 'recorded cassette failed validation', {
        issues: parsed.error.issues.map((issue) => ({
          path: issue.path.join('.'),
          message: issue.message,
        })),
      })
    }
    return parsed.data
  }

  write(path: string): Cassette {
    const cassette = this.toCassette()
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, `${JSON.stringify(cassette, null, 2)}\n`, 'utf8')
    return cassette
  }
}
