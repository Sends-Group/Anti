import type {} from '@antibody/policy'
import { Service, type Context } from 'cordis'
import {
  AntibodyError,
  isAntibodyError,
  type ChatRequest,
  type ChatResponse,
  type ErrorCode,
  type LlmAdapter,
  type LlmExchange,
  type LlmState,
  type PolicySnapshot,
  type StatusReport,
} from '@antibody/core'
import type { Cassette } from '@antibody/core'
import { ScriptedAdapter } from '@antibody/testkit'
import { CassetteAdapter, CassetteRecorder, type CassetteRecordingMeta } from './cassette.js'
import { OpenAiCompatibleAdapter } from './openai.js'
import { computeRequestHash, redactChatRequest, validateModelEndpoint } from './request.js'

declare module 'cordis' {
  interface Context {
    llm: LlmService
  }
}

export type LlmStatusSnapshot = StatusReport['llm']

export const DEFAULT_TOOLS_VERSION = 'tools-v1'
export const DEFAULT_CIRCUIT_FAILURE_THRESHOLD = 3
export const DEFAULT_CIRCUIT_COOLDOWN_MS = 30_000

const PROVIDER_ERROR_CODES: ReadonlySet<string> = new Set([
  'E_LLM_UNAVAILABLE',
  'E_LLM_TIMEOUT',
  'E_LLM_RESPONSE_INVALID',
])

export interface LlmServiceOptions {
  toolsVersion?: string
  circuitFailureThreshold?: number
  circuitCooldownMs?: number
  now?: () => number
  /** Forwarded to the built-in openai-compatible adapter (tests). */
  retryBaseDelayMs?: number
  fetch?: typeof fetch
}

export interface CassetteRecordingHandle {
  recorder: CassetteRecorder
  dispose(): void
}

export interface LlmDoctorReport {
  ok: boolean
  issues: Array<{ code: ErrorCode; message: string }>
  status: LlmStatusSnapshot
}

/**
 * `ctx.llm` seam (architecture §3.2 / §5.1). Resolves a single active adapter
 * from `policy.seams.llm_adapter`:
 *   - `openai-compatible`: built-in `OpenAiCompatibleAdapter` from `policy.llm`
 *   - `cassette`: built-in `CassetteAdapter` (loaded via `loadCassette`)
 *   - `scripted`: supplied by tests via `setAdapter(new ScriptedAdapter(...))`
 *
 * `chat()` runs the `llm/pre-request` waterfall (outbound redaction fallback +
 * interception), calls the adapter with timeout/retry handled by the adapter,
 * tracks metering + health/circuit breaker, and publishes `llm/post-response`
 * (parallel) for audit / cassette recording hooks.
 */
export class LlmService extends Service {
  static inject = ['policy']

  private readonly now: () => number
  private readonly failureThreshold: number
  private readonly cooldownMs: number
  private readonly retryBaseDelayMs: number | undefined
  private readonly fetchImpl: typeof fetch | undefined

  private readonly registered = new Map<string, LlmAdapter>()
  private builtinAdapter: LlmAdapter | null = null
  private builtinKey: string | null = null
  private cassetteAdapter: CassetteAdapter | null = null
  private scriptedAdapter: ScriptedAdapter | null = null
  private cassetteDispose: (() => unknown) | undefined

  private toolsVersion: string
  private requests = 0
  private failures = 0
  private consecutiveFailures = 0
  private circuitOpen = false
  private circuitOpenedAt = 0
  private state: LlmState = 'available'
  private reason: string | null = null
  private lastError: string | null = null
  private lastLatencyMs: number | null = null
  private tokensIn = 0
  private tokensOut = 0
  private cassetteHits = 0
  private cassetteMisses = 0

  constructor(ctx: Context, options: LlmServiceOptions = {}) {
    super(ctx, 'llm')
    this.now = options.now ?? (() => Date.now())
    this.failureThreshold = Math.max(1, options.circuitFailureThreshold ?? DEFAULT_CIRCUIT_FAILURE_THRESHOLD)
    this.cooldownMs = Math.max(0, options.circuitCooldownMs ?? DEFAULT_CIRCUIT_COOLDOWN_MS)
    this.retryBaseDelayMs = options.retryBaseDelayMs
    this.fetchImpl = options.fetch
    this.toolsVersion = options.toolsVersion ?? DEFAULT_TOOLS_VERSION

    this.state = 'available'
    this.reason = null
    try {
      const adapter = this.resolveAdapter()
      if (!adapter) {
        this.state = 'unavailable'
        this.reason = 'no_adapter'
      } else if (adapter instanceof CassetteAdapter && !adapter.stats().loaded) {
        this.state = 'degraded'
        this.reason = 'cassette_not_loaded'
      }
    } catch (error) {
      const err = this.normalizeError(error, 'init')
      this.state = 'unavailable'
      this.reason = err.code
      this.lastError = `${err.code}: ${err.message}`
    }
  }

  // -------------------------------------------------------------------------
  // Adapter resolution and registration (all reversible via ctx.effect)
  // -------------------------------------------------------------------------

  private resolveAdapter(): LlmAdapter | null {
    const policy = this.ctx.policy.get()
    if (!policy) return null
    const seam = policy.seams.llm_adapter
    const registered = this.registered.get(seam)
    if (registered) return registered

    if (seam === 'openai-compatible') {
      const key = JSON.stringify(policy.llm)
      if (!this.builtinAdapter || this.builtinKey !== key) {
        this.builtinAdapter = OpenAiCompatibleAdapter.fromPolicy(policy.llm, {
          ...(this.retryBaseDelayMs !== undefined ? { retry_base_delay_ms: this.retryBaseDelayMs } : {}),
          ...(this.fetchImpl !== undefined ? { fetch: this.fetchImpl } : {}),
          now: this.now,
        })
        this.builtinKey = key
      }
      return this.builtinAdapter
    }
    if (seam === 'cassette') {
      if (!this.cassetteAdapter) this.cassetteAdapter = new CassetteAdapter()
      return this.cassetteAdapter
    }
    if (seam === 'scripted') {
      if (!this.scriptedAdapter) this.scriptedAdapter = new ScriptedAdapter([])
      return this.scriptedAdapter
    }
    return null
  }

  activeAdapter(): LlmAdapter | null {
    return this.resolveAdapter()
  }

  /**
   * Register an adapter for a seam (defaults to the adapter's own name, e.g.
   * `scripted`). Registration is a reversible Cordis effect.
   */
  setAdapter(adapter: LlmAdapter, seam: string = adapter.name): () => void {
    const dispose = this.ctx.effect(() => {
      this.registered.set(seam, adapter)
      if (this.state === 'unavailable' && (this.reason === 'no_adapter' || this.reason === 'cassette_not_loaded')) {
        this.state = 'available'
        this.reason = null
        this.lastError = null
      }
      return () => {
        if (this.registered.get(seam) === adapter) this.registered.delete(seam)
      }
    })
    return () => {
      dispose()
    }
  }

  /** Load a cassette file/object into the built-in cassette adapter (no network). */
  loadCassette(source: Cassette | string): CassetteAdapter {
    const adapter = new CassetteAdapter(typeof source === 'string' ? { path: source } : { cassette: source })
    this.cassetteDispose?.()
    const dispose = this.ctx.effect(() => {
      this.registered.set('cassette', adapter)
      if (this.state === 'degraded' && this.reason === 'cassette_not_loaded') {
        this.state = 'available'
        this.reason = null
        this.lastError = null
      }
      return () => {
        if (this.registered.get('cassette') === adapter) this.registered.delete('cassette')
      }
    })
    this.cassetteDispose = () => {
      dispose()
    }
    return adapter
  }

  /** Attach a cassette recorder to `llm/post-response` (reversible effect). */
  startCassetteRecording(meta: CassetteRecordingMeta): CassetteRecordingHandle {
    const recorder = new CassetteRecorder(meta, { now: this.now })
    const dispose = this.ctx.effect(() => {
      const off = this.ctx.on('llm/post-response', (exchange) => {
        recorder.recordExchange(exchange)
      })
      return () => {
        off()
      }
    })
    return {
      recorder,
      dispose: () => {
        dispose()
      },
    }
  }

  /** Fingerprint of the tool schemas (owned by N5); surfaced in `status.llm`. */
  setToolsVersion(version: string): void {
    if (typeof version === 'string' && version.length > 0) this.toolsVersion = version
  }

  /**
   * Record a triage-level failure against LLM health (for example a response
   * that stayed invalid after the bounded repair retry). The provider-level
   * chat path already records transport failures; this keeps `status.llm`
   * visibly degraded until the next successful chat call recovers it.
   */
  reportTriageFailure(error: { code: ErrorCode; message: string }): void {
    const err = new AntibodyError(error.code, error.message, { retryable: false })
    this.recordFailure(err, 0)
  }

  /**
   * Record triage degradation that is not a provider transport failure (for
   * example a deterministic budget fallback). Marks `status.llm` degraded for
   * visibility without counting toward the provider circuit breaker; the next
   * successful chat call restores `available`.
   */
  noteTriageDegraded(reason: string): void {
    this.failures += 1
    this.lastError = reason
    if (!this.circuitOpen) {
      this.state = 'degraded'
      this.reason = reason
    }
  }

  // -------------------------------------------------------------------------
  // chat()
  // -------------------------------------------------------------------------

  async chat(request: ChatRequest, signal?: AbortSignal): Promise<ChatResponse> {
    const startedAt = this.now()
    this.requests += 1
    const caseId = request.metadata?.caseId
    const step = request.metadata?.step

    const makeExchange = (
      finalRequest: ChatRequest,
      requestHash: string,
      latencyMs: number,
      outcome: { response?: ChatResponse; error?: AntibodyError },
    ): LlmExchange => ({
      request: finalRequest,
      request_hash: requestHash,
      latency_ms: Math.max(0, latencyMs),
      ...(caseId !== undefined ? { case_id: caseId } : {}),
      ...(step !== undefined ? { step } : {}),
      ...(outcome.response !== undefined ? { response: outcome.response } : {}),
      ...(outcome.error !== undefined ? { error: outcome.error.toJSON() } : {}),
    })

    // 1) Outbound guard: redaction fallback + interceptable waterfall.
    const secrets = this.secretValues()
    let finalRequest: ChatRequest
    try {
      const initial = redactChatRequest(request, secrets)
      const prepared = await this.ctx.waterfall('llm/pre-request', initial, () => initial)
      finalRequest = redactChatRequest(prepared, secrets)
    } catch (error) {
      const err = this.normalizeError(error, 'llm/pre-request')
      const latency = this.now() - startedAt
      this.recordFailure(err, latency)
      const safeRequest = redactChatRequest(request, secrets)
      await this.emitPostResponse(
        makeExchange(safeRequest, computeRequestHash(safeRequest), latency, { error: err }),
      )
      throw err
    }

    const requestHash = computeRequestHash(finalRequest)

    // 2) Resolve the single active adapter for the configured seam.
    let adapter: LlmAdapter | null
    try {
      adapter = this.resolveAdapter()
    } catch (error) {
      const err = this.normalizeError(error, 'adapter')
      const latency = this.now() - startedAt
      this.recordFailure(err, latency)
      await this.emitPostResponse(makeExchange(finalRequest, requestHash, latency, { error: err }))
      throw err
    }
    if (!adapter) {
      const err = new AntibodyError('E_LLM_UNAVAILABLE', 'no active llm adapter for the configured seam', {
        retryable: false,
        adapter: this.ctx.policy.get()?.seams.llm_adapter ?? null,
      })
      const latency = this.now() - startedAt
      this.recordFailure(err, latency)
      await this.emitPostResponse(makeExchange(finalRequest, requestHash, latency, { error: err }))
      throw err
    }

    // 3) Circuit breaker gate (half-open probe allowed after cooldown).
    if (this.circuitOpen) {
      const elapsed = this.now() - this.circuitOpenedAt
      if (elapsed < this.cooldownMs) {
        const err = new AntibodyError('E_LLM_UNAVAILABLE', 'llm provider circuit is open', {
          retryable: false,
          circuit_open: true,
          retry_after_ms: this.cooldownMs - elapsed,
        })
        const latency = this.now() - startedAt
        this.recordFailure(err, latency, { circuitBlocked: true })
        await this.emitPostResponse(makeExchange(finalRequest, requestHash, latency, { error: err }))
        throw err
      }
      // Half-open: this request is the probe; success closes the circuit.
    }

    // 4) Adapter call + metering + post-response event.
    try {
      const response = await adapter.chat(finalRequest, signal)
      const latency = this.now() - startedAt
      this.recordSuccess(latency, response, adapter)
      await this.emitPostResponse(
        makeExchange(finalRequest, requestHash, latency, { response }),
      )
      return response
    } catch (error) {
      const err = this.normalizeError(error, 'chat')
      const latency = this.now() - startedAt
      this.recordFailure(err, latency, { adapter })
      await this.emitPostResponse(makeExchange(finalRequest, requestHash, latency, { error: err }))
      throw err
    }
  }

  /** Configured API key value(s) scrubbed verbatim from outbound requests. */
  private secretValues(): string[] {
    const policy = this.ctx.policy.get()
    if (!policy) return []
    const value = process.env[policy.llm.api_key_env]
    return typeof value === 'string' && value.length >= 3 ? [value] : []
  }

  private async emitPostResponse(exchange: LlmExchange): Promise<void> {
    try {
      await this.ctx.parallel('llm/post-response', exchange)
    } catch {
      // Listener failures (audit/recorder hooks) must not break the LLM call.
    }
  }

  private normalizeError(error: unknown, phase: string): AntibodyError {
    if (isAntibodyError(error)) return error
    if (error instanceof Error) {
      return new AntibodyError('E_LLM_UNAVAILABLE', `${phase} failed: ${error.message}`, {
        retryable: false,
      })
    }
    return new AntibodyError('E_LLM_UNAVAILABLE', `${phase} failed: ${String(error)}`, {
      retryable: false,
    })
  }

  private syncCassetteStats(adapter: LlmAdapter | null): void {
    if (!adapter) return
    const candidate = adapter as unknown as {
      stats?: () => { hits?: number; misses?: number; loaded?: boolean }
    }
    if (typeof candidate.stats !== 'function') return
    const stats = candidate.stats()
    if (typeof stats.hits === 'number') this.cassetteHits = stats.hits
    if (typeof stats.misses === 'number') this.cassetteMisses = stats.misses
  }

  private recordSuccess(latencyMs: number, response: ChatResponse | undefined, adapter: LlmAdapter | null): void {
    this.consecutiveFailures = 0
    this.circuitOpen = false
    this.state = 'available'
    this.reason = null
    this.lastError = null
    this.lastLatencyMs = Math.max(0, Math.round(latencyMs))
    if (response?.usage) {
      if (typeof response.usage.promptTokens === 'number') this.tokensIn += response.usage.promptTokens
      if (typeof response.usage.completionTokens === 'number') {
        this.tokensOut += response.usage.completionTokens
      }
    }
    this.syncCassetteStats(adapter)
  }

  private recordFailure(
    error: AntibodyError,
    latencyMs: number,
    options: { adapter?: LlmAdapter; circuitBlocked?: boolean } = {},
  ): void {
    this.failures += 1
    this.lastLatencyMs = Math.max(0, Math.round(latencyMs))
    this.lastError = `${error.code}: ${error.message}`
    this.syncCassetteStats(options.adapter ?? null)
    if (options.circuitBlocked) return

    if (PROVIDER_ERROR_CODES.has(error.code)) {
      this.consecutiveFailures += 1
      if (this.circuitOpen) {
        // Half-open probe failed: reopen the circuit with a fresh cooldown.
        this.circuitOpenedAt = this.now()
        this.state = 'unavailable'
        this.reason = 'provider_circuit_open'
      } else if (this.consecutiveFailures >= this.failureThreshold) {
        this.circuitOpen = true
        this.circuitOpenedAt = this.now()
        this.state = 'unavailable'
        this.reason = 'provider_circuit_open'
      } else {
        this.state = 'degraded'
        this.reason = error.code
      }
      return
    }

    // Local/config errors (cassette miss/mismatch, endpoint, guard): visible in
    // status but do not trip the provider circuit.
    if (!this.circuitOpen) {
      this.state = 'degraded'
      this.reason = error.code
    }
  }

  // -------------------------------------------------------------------------
  // Health probe, doctor, status
  // -------------------------------------------------------------------------

  async check(): Promise<{ ok: boolean; detail?: string }> {
    const startedAt = this.now()
    let adapter: LlmAdapter | null
    try {
      adapter = this.resolveAdapter()
    } catch (error) {
      const err = this.normalizeError(error, 'check')
      this.requests += 1
      this.recordFailure(err, this.now() - startedAt)
      return { ok: false, detail: `${err.code}: ${err.message}` }
    }
    if (!adapter) {
      return { ok: false, detail: 'no active llm adapter for the configured seam' }
    }
    if (typeof adapter.check !== 'function') {
      return { ok: true, detail: `adapter ${adapter.name} has no probe` }
    }

    this.requests += 1
    try {
      const result = await adapter.check()
      const latency = this.now() - startedAt
      if (result.ok) {
        this.recordSuccess(latency, undefined, adapter)
        return result
      }
      const code: ErrorCode = adapter.name === 'cassette' ? 'E_CASSETTE_MISS' : 'E_LLM_UNAVAILABLE'
      this.recordFailure(
        new AntibodyError(code, result.detail ?? 'llm probe failed', { retryable: false, probe: true }),
        latency,
        { adapter },
      )
      return result
    } catch (error) {
      const err = this.normalizeError(error, 'check')
      this.recordFailure(err, this.now() - startedAt, { adapter })
      return { ok: false, detail: `${err.code}: ${err.message}` }
    }
  }

  /** Offline configuration/health report (no network). */
  doctor(): LlmDoctorReport {
    const issues: Array<{ code: ErrorCode; message: string }> = []
    const push = (code: ErrorCode, message: string): void => {
      if (!issues.some((issue) => issue.code === code && issue.message === message)) {
        issues.push({ code, message })
      }
    }
    const policy = this.ctx.policy.get()
    if (!policy) {
      push('E_CONFIG_INVALID', 'policy snapshot is unavailable')
    } else {
      try {
        validateModelEndpoint(policy.llm.base_url, policy.llm.endpoint_confirmed)
      } catch (error) {
        const err = this.normalizeError(error, 'doctor')
        push(err.code, err.message)
      }
    }

    let adapter: LlmAdapter | null = null
    try {
      adapter = this.resolveAdapter()
    } catch (error) {
      const err = this.normalizeError(error, 'doctor')
      push(err.code, err.message)
    }
    if (!adapter) {
      push('E_LLM_UNAVAILABLE', 'no active llm adapter for the configured seam')
    } else if (adapter instanceof CassetteAdapter && !adapter.stats().loaded) {
      push('E_CASSETTE_MISS', 'cassette adapter has no cassette loaded')
    }

    if (this.circuitOpen) {
      push('E_LLM_UNAVAILABLE', 'llm provider circuit is open')
    }
    if (this.state !== 'available') {
      push(
        'E_LLM_UNAVAILABLE',
        this.lastError ?? this.reason ?? `llm state is ${this.state}`,
      )
    }

    return { ok: issues.length === 0, issues, status: this.status() }
  }

  private adapterName(policy: PolicySnapshot | null): string {
    if (!policy) return 'none'
    const registered = this.registered.get(policy.seams.llm_adapter)
    if (registered) return registered.name
    try {
      const adapter = this.resolveAdapter()
      if (adapter) return adapter.name
    } catch {
      // fall back to the configured seam name
    }
    return policy.seams.llm_adapter
  }

  status(): LlmStatusSnapshot {
    const policy = this.ctx.policy.get()
    return {
      state: this.state,
      reason: this.reason,
      endpoint: policy?.llm.base_url ?? '(unset)',
      model: policy?.llm.model ?? null,
      adapter: this.adapterName(policy),
      prompt_version: policy?.prompt_version ?? 'unknown',
      tools_version: this.toolsVersion,
      requests: this.requests,
      failures: this.failures,
      consecutive_failures: this.consecutiveFailures,
      circuit_open: this.circuitOpen,
      tokens_in: this.tokensIn,
      tokens_out: this.tokensOut,
      cassette_hits: this.cassetteHits,
      cassette_misses: this.cassetteMisses,
      last_error: this.lastError,
      last_latency_ms: this.lastLatencyMs,
    }
  }
}

export default LlmService
