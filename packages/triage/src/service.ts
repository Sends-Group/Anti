import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { Service, type Context } from 'cordis'
import {
  AntibodyError,
  analysisIdFor,
  canonicalJson,
  caseSchema,
  isAntibodyError,
  loadPromptTemplate,
  verdictSchema,
  type AgentStepEvent,
  type AntibodyCase,
  type CaseStatus,
  type ChatMessage,
  type ChatRequest,
  type ChatResponse,
  type ChatUsage,
  type DegradedReason,
  type ErrorCode,
  type LlmExchange,
  type MemoryHint,
  type ModelMeta,
  type PolicySnapshot,
  type PromptDraft,
  type TokenUsage,
  type ToolCallRequest,
  type ToolResult,
  type Verdict,
} from '@antibody/core'
import type {} from '@antibody/cases'
import type {} from '@antibody/llm'
import type {} from '@antibody/policy'
import type {} from '@antibody/store'
import type {} from '@antibody/tools'
import { computeRequestHash } from '@antibody/llm'
import type { Store } from '@antibody/store'
import {
  buildPromptDraft,
  buildCaseUserMessage,
  buildRepairUserMessage,
  composeSystemPrompt,
  sanitizeToolContentForModel,
} from './prompt.js'
import {
  DEFAULT_EVIDENCE_EXTENSION_MS,
  buildAiVerdict,
  buildDegradedFallbackVerdict,
  buildMemorySuppressionVerdict,
  parseCandidateContent,
  validateAiVerdictCandidate,
  warnInvalidMemoryHints,
  type AiVerdictCandidate,
} from './verdict.js'

declare module 'cordis' {
  interface Context {
    triage: TriageService
  }
}

export interface TriageServiceOptions {
  /** Persistent queue worker concurrency (default 1). */
  concurrency?: number
  /** Start consuming the persistent queue immediately on construction (default false). */
  autoStart?: boolean
  /** Directory containing `<prompt_version>.md` templates (default `prompts`). */
  promptsDir?: string
  /** Allowed extension of the Case window for verdict evidence refs (default 5 min). */
  evidenceExtensionMs?: number
  /** Clock override for deterministic tests. */
  now?: () => number
}

export interface TriageStatus {
  running: boolean
  disposed: boolean
  concurrency: number
  active: number
  max_active: number
  pending: number
  queued: number
  processed: number
  last_error: string | null
}

export interface TriageDrainResult {
  processed: number
  ai: number
  degraded_fallback: number
  memory_suppression: number
  budget_exhausted: number
  verdicts: Verdict[]
}

/** Loose structural bridge used to integrate N8's memory service without a hard compile-time cycle. */
export interface TriageMemoryMatch {
  id?: string
  memory_id?: string
  [key: string]: unknown
}

export interface TriageMemoryHooks {
  checkSuppression?(
    caseRecord: AntibodyCase,
  ): TriageMemoryMatch | string | null | undefined | Promise<TriageMemoryMatch | string | null | undefined>
  retrievePrecedents?(caseRecord: AntibodyCase): MemoryHint[] | Promise<MemoryHint[]>
}

class BudgetExhaustedError extends Error {
  readonly budget: 'steps' | 'tool_rounds' | 'tokens' | 'case_deadline'
  constructor(budget: 'steps' | 'tool_rounds' | 'tokens' | 'case_deadline') {
    super(`triage budget exhausted: ${budget}`)
    this.name = 'BudgetExhaustedError'
    this.budget = budget
  }
}

class VerdictRepairExhaustedError extends Error {
  readonly errors: string[]
  constructor(errors: string[]) {
    super(`model output remained invalid after repair retry: ${errors.slice(0, 3).join('; ')}`)
    this.name = 'VerdictRepairExhaustedError'
    this.errors = errors
  }
}

class TriageShutdownError extends Error {
  constructor() {
    super('triage service is shutting down')
    this.name = 'TriageShutdownError'
  }
}

const MAX_REPAIR_ATTEMPTS = 1
const MAX_COMPLETED_RECENT = 1000
const MAX_TOOL_CALLS_PER_RESPONSE = 8
const MAX_TOTAL_TOOL_CALLS = 32
const MAX_TOOL_NAME_AUDIT_LENGTH = 128

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function auditErrorCode(error: unknown): ErrorCode | null {
  if (isAntibodyError(error)) return error.code
  if (error instanceof BudgetExhaustedError || error instanceof TriageShutdownError) return null
  return 'E_INTERNAL'
}

function toTokenUsage(usage: ChatUsage | undefined): TokenUsage | null {
  if (!usage) return null
  const out: TokenUsage = {}
  if (typeof usage.promptTokens === 'number') out.prompt_tokens = usage.promptTokens
  if (typeof usage.completionTokens === 'number') out.completion_tokens = usage.completionTokens
  if (typeof usage.totalTokens === 'number') out.total_tokens = usage.totalTokens
  return Object.keys(out).length > 0 ? out : null
}

function mergeUsage(total: TokenUsage | null, next: TokenUsage | null): TokenUsage | null {
  if (!next) return total
  const merged: TokenUsage = { ...(total ?? {}) }
  merged.prompt_tokens = (merged.prompt_tokens ?? 0) + (next.prompt_tokens ?? 0)
  merged.completion_tokens = (merged.completion_tokens ?? 0) + (next.completion_tokens ?? 0)
  merged.total_tokens = (merged.total_tokens ?? 0) + (next.total_tokens ?? 0)
  return merged
}

function tokenCount(usage: TokenUsage | null): number {
  if (!usage) return 0
  if (typeof usage.total_tokens === 'number') return usage.total_tokens
  return (usage.prompt_tokens ?? 0) + (usage.completion_tokens ?? 0)
}

const FATAL_CONFIG_CODES: ReadonlySet<string> = new Set([
  'E_CONFIG_INVALID',
  'E_POLICY_INVALID',
  'E_ENDPOINT_INVALID',
  'E_CASSETTE_MISS',
  'E_CASSETTE_MISMATCH',
  'E_DB_BUSY',
  'E_DB_ERROR',
  'E_SCHEMA_UNSUPPORTED',
])

/**
 * `ctx.triage` service (architecture §3.2 / §5.3, N6):
 *   - persistent `queued` Case queue worker (default concurrency 1, never blocks ingest)
 *   - `prompt/collect` waterfall assembly (generic template + policy + output schema + memory precedents)
 *   - bounded agent loop (steps / tool rounds / token / wall-clock budgets, AbortSignal, temperature 0)
 *   - deterministic Verdict.v1 validation with one repair retry
 *   - non-AI `degraded_fallback` (notify-only, never block) + LLM health reporting/recovery
 *   - deterministic `memory_suppression` gate (no LLM, no alert) and precedent hints
 *   - full `llm_steps` audit, `verdict/created` and `agent/step` events
 */
export class TriageService extends Service {
  static inject = ['llm', 'tools', 'store', 'cases', 'policy', 'memory']

  private readonly concurrency: number
  private readonly autoStart: boolean
  private readonly promptsDir: string
  private readonly evidenceExtensionMs: number
  private readonly now: () => number

  private readonly lifecycleAbort = new AbortController()
  private disposed = false
  private running = false

  private pending: string[] = []
  private known = new Set<string>()
  private inFlight = new Map<string, Promise<Verdict>>()
  private active = 0
  private maxActive = 0
  private idleWaiters: Array<() => void> = []
  private fatalErrors: unknown[] = []
  private pendingExchanges = new Map<string, LlmExchange>()

  private processed = 0
  private completed: Verdict[] = []
  private counts = { ai: 0, degraded_fallback: 0, memory_suppression: 0, budget_exhausted: 0 }
  private lastError: string | null = null

  constructor(ctx: Context, options: TriageServiceOptions = {}) {
    super(ctx, 'triage')
    this.concurrency = Math.max(1, Math.floor(options.concurrency ?? 1))
    this.autoStart = options.autoStart === true
    this.promptsDir = options.promptsDir ?? 'prompts'
    this.evidenceExtensionMs = Math.max(
      0,
      Math.floor(options.evidenceExtensionMs ?? DEFAULT_EVIDENCE_EXTENSION_MS),
    )
    this.now = options.now ?? (() => Date.now())

    ctx.effect(() => {
      const offCreated = ctx.on('case/created', (caseRecord) => {
        if (this.running && !this.disposed) this.schedule(caseRecord.case_id)
      })
      const offExchange = ctx.on('llm/post-response', (exchange) => {
        const caseId = exchange.case_id ?? exchange.request.metadata?.caseId
        const step = exchange.step ?? exchange.request.metadata?.step
        if (typeof caseId === 'string' && typeof step === 'number') {
          this.pendingExchanges.set(`${caseId}|${step}`, exchange)
          if (this.pendingExchanges.size > 256) {
            const oldest = this.pendingExchanges.keys().next().value
            if (oldest !== undefined) this.pendingExchanges.delete(oldest)
          }
        }
      })
      const offReady = ctx.on('agent/ready', () => {
        if (!this.disposed) this.start()
      })
      if (this.autoStart) this.start()
      return async () => {
        this.disposed = true
        this.running = false
        this.lifecycleAbort.abort()
        offCreated()
        offExchange()
        offReady()
        this.pending = []
        this.known.clear()
        this.pendingExchanges.clear()
        this.notifyIdle()
        // Graceful shutdown: wait for in-flight triage/tool work to settle
        // before dependent services (tools/store) are disposed.
        const active = [...this.inFlight.values()]
        if (active.length > 0) await Promise.allSettled(active)
      }
    }, 'triage-agent-worker')
  }

  private get store(): Store {
    return this.ctx.store
  }

  private loadPrompt(promptVersion: string, policy: PolicySnapshot): string {
    const candidates: string[] = []
    if (this.promptsDir !== 'prompts') {
      candidates.push(this.promptsDir)
    } else {
      if (typeof policy.data_dir === 'string' && policy.data_dir.length > 0) {
        candidates.push(join(policy.data_dir, 'prompts'))
      }
      candidates.push('prompts')
    }
    let lastError: unknown
    for (const dir of candidates) {
      if (this.promptsDir === 'prompts' && dir !== 'prompts' && !existsSync(join(dir, `${promptVersion}.md`))) {
        continue
      }
      try {
        return loadPromptTemplate(promptVersion, dir)
      } catch (error) {
        lastError = error
      }
    }
    if (lastError instanceof AntibodyError) throw lastError
    throw new AntibodyError('E_CONFIG_INVALID', `prompt template not found: ${promptVersion}`)
  }

  private memoryHooks(): TriageMemoryHooks {
    const memory = (this.ctx as unknown as { memory?: TriageMemoryHooks }).memory
    return memory ?? {}
  }

  // -------------------------------------------------------------------------
  // Persistent queue worker (default concurrency 1; ingest never waits)
  // -------------------------------------------------------------------------

  /** Start the background persistent-queue worker (also triggered by `agent/ready`). */
  start(): void {
    if (this.disposed || this.running) return
    this.running = true
    this.scheduleExistingQueued()
  }

  /** Stop scheduling new work (in-flight requests finish unless the context is disposed). */
  stop(): void {
    this.running = false
  }

  /** Enqueue one Case id (no-op when already scheduled/active or disposed). */
  schedule(caseId: string): boolean {
    if (this.disposed) return false
    if (this.known.has(caseId) || this.inFlight.has(caseId)) return false
    this.known.add(caseId)
    this.pending.push(caseId)
    this.pump()
    return true
  }

  private scheduleExistingQueued(): number {
    if (this.disposed) return 0
    const rows = this.store.listCases('queued', 100_000)
    rows.sort((a, b) => {
      if (a.created_at !== b.created_at) return a.created_at < b.created_at ? -1 : 1
      return a.case_id < b.case_id ? -1 : a.case_id > b.case_id ? 1 : 0
    })
    let added = 0
    for (const row of rows) {
      if (this.schedule(row.case_id)) added += 1
    }
    return added
  }

  private pump(): void {
    if (this.disposed) return
    while (this.active < this.concurrency && this.pending.length > 0) {
      const caseId = this.pending.shift()!
      this.active += 1
      if (this.active > this.maxActive) this.maxActive = this.active
      const run = this.processCase(caseId)
        .catch((error) => {
          if (this.disposed) return
          this.lastError = this.formatError(error)
          this.fatalErrors.push(error)
          if (this.fatalErrors.length > 100) this.fatalErrors.splice(0, this.fatalErrors.length - 100)
        })
        .finally(() => {
          this.active = Math.max(0, this.active - 1)
          this.known.delete(caseId)
          this.pump()
          this.notifyIdle()
        })
      void run
    }
    this.notifyIdle()
  }

  private notifyIdle(): void {
    if (this.active === 0 && this.pending.length === 0 && this.inFlight.size === 0) {
      const waiters = this.idleWaiters.splice(0)
      for (const resolve of waiters) resolve()
    }
  }

  private waitForIdle(): Promise<void> {
    if (this.active === 0 && this.pending.length === 0 && this.inFlight.size === 0) {
      return Promise.resolve()
    }
    return new Promise((resolve) => {
      this.idleWaiters.push(resolve)
    })
  }

  /**
   * Drain all persisted `queued` Cases (and any scheduled work) until idle.
   * Fatal configuration/test errors (cassette miss/mismatch, missing prompt,
   * invalid config) reject after the queue settles instead of degrading.
   */
  async drain(): Promise<TriageDrainResult> {
    if (this.disposed) throw new AntibodyError('E_INTERNAL', 'triage service is disposed')
    const startProcessed = this.processed
    const startCounts = { ...this.counts }
    const startCompleted = this.completed.length
    const startErrors = this.fatalErrors.length

    for (;;) {
      if (this.disposed) break
      this.scheduleExistingQueued()
      // Memory suppression hot effect: if an existing (already triaged) Case now
      // matches an active suppression memory written by human feedback, record a
      // deterministic memory_suppression verdict without any LLM call (N8/A6).
      await this.recheckExistingSuppressions()
      if (this.active === 0 && this.pending.length === 0 && this.inFlight.size === 0) {
        const remaining = this.store.listCases('queued', 100_000)
        if (remaining.length === 0) break
      }
      await this.waitForIdle()
      if (this.fatalErrors.length > startErrors) break
    }

    if (this.fatalErrors.length > startErrors) {
      const error = this.fatalErrors.splice(startErrors, 1)[0]
      throw error
    }
    if (this.disposed) throw new AntibodyError('E_INTERNAL', 'triage service is disposed')

    const verdicts = this.completed.slice(startCompleted)
    return {
      processed: this.processed - startProcessed,
      ai: this.counts.ai - startCounts.ai,
      degraded_fallback: this.counts.degraded_fallback - startCounts.degraded_fallback,
      memory_suppression: this.counts.memory_suppression - startCounts.memory_suppression,
      budget_exhausted: this.counts.budget_exhausted - startCounts.budget_exhausted,
      verdicts,
    }
  }

  status(): TriageStatus {
    let queued = 0
    try {
      queued = this.store.listCases('queued', 100_000).length
    } catch {
      queued = 0
    }
    return {
      running: this.running,
      disposed: this.disposed,
      concurrency: this.concurrency,
      active: this.active,
      max_active: this.maxActive,
      pending: this.pending.length,
      queued,
      processed: this.processed,
      last_error: this.lastError,
    }
  }

  private formatError(error: unknown): string {
    if (isAntibodyError(error)) return `${error.code}: ${error.message}`
    return errorMessage(error)
  }

  // -------------------------------------------------------------------------
  // Memory suppression re-evaluation for previously triaged Cases
  // -------------------------------------------------------------------------

  private async recheckExistingSuppressions(): Promise<void> {
    if (this.disposed) return
    const rows = this.store.listCases(undefined, 100_000)
    for (const row of rows) {
      if (this.disposed) return
      if (row.status === 'queued' || row.status === 'triaging' || row.status === 'suppressed') continue
      const parsedCase = caseSchema.safeParse(row.packet)
      if (!parsedCase.success) continue
      const caseRecord = parsedCase.data
      const gate = await this.checkSuppression(caseRecord)
      if (gate === null) continue
      const startedAt = this.now()
      const verdict = buildMemorySuppressionVerdict({
        caseRecord,
        memoryId: gate,
        store: this.store,
        latencyMs: this.now() - startedAt,
      })
      if (this.store.getAnalysis(verdict.analysis_id)) {
        this.store.updateCaseStatus(caseRecord.case_id, 'suppressed', { suppressed_by: gate })
        continue
      }
      this.persistVerdict(verdict, 'suppressed', {
        prompt_version: null,
        tools_version: null,
        model: null,
        extra: { suppressed_by: gate },
      })
      this.emitAgentStep({
        case_id: caseRecord.case_id,
        analysis_id: verdict.analysis_id,
        run_id: caseRecord.run_id,
        step: 0,
        kind: 'memory_suppression',
        status: 'suppressed',
      })
      await this.ctx.parallel('verdict/created', verdict)
    }
  }

  // -------------------------------------------------------------------------
  // Single Case processing
  // -------------------------------------------------------------------------

  processCase(caseId: string): Promise<Verdict> {
    const existing = this.inFlight.get(caseId)
    if (existing) return existing
    const promise = this.processCaseInternal(caseId)
    this.inFlight.set(caseId, promise)
    void promise
      .finally(() => {
        if (this.inFlight.get(caseId) === promise) this.inFlight.delete(caseId)
        this.notifyIdle()
      })
      .catch(() => undefined)
    return promise
  }

  private async processCaseInternal(caseId: string): Promise<Verdict> {
    const row = this.store.getCase(caseId)
    if (!row) {
      throw new AntibodyError('E_CONFIG_INVALID', `case not found: ${caseId}`, { case_id: caseId })
    }
    if (row.status !== 'queued' && row.status !== 'triaging') {
      const existing = this.store.listAnalyses(caseId, 1)
      if (existing.length > 0) {
        const parsed = verdictSchema.safeParse(existing[0]!.record)
        if (parsed.success) return parsed.data
      }
      throw new AntibodyError('E_CONFIG_INVALID', `case is not in the queued state: ${row.status}`, {
        case_id: caseId,
        status: row.status,
      })
    }

    const parsedCase = caseSchema.safeParse(row.packet)
    if (!parsedCase.success) {
      this.store.updateCaseStatus(caseId, 'error')
      throw new AntibodyError('E_INTERNAL', `stored Case ${caseId} failed case.v1 validation`, {
        case_id: caseId,
        issues: parsedCase.error.issues.map((issue) => ({ path: issue.path.join('.'), message: issue.message })),
      })
    }
    let caseRecord: AntibodyCase = parsedCase.data

    const policy = this.ctx.policy.get()
    if (!policy) {
      this.store.updateCaseStatus(caseId, 'error')
      throw new AntibodyError('E_CONFIG_INVALID', 'policy snapshot is unavailable')
    }

    const startedAt = this.now()
    const runId = caseRecord.run_id
    const promptVersion = policy.prompt_version
    const toolsVersion = this.ctx.tools.toolsVersion()
    const model = policy.llm.model
    const maxSteps = policy.llm.max_steps
    const maxToolRounds = policy.llm.max_tool_rounds
    const tokenBudget = policy.llm.token_budget
    const deadlineAt = startedAt + policy.llm.case_deadline_ms
    const aiAnalysisId = analysisIdFor(caseId, 'ai', runId)

    this.store.updateCaseStatus(caseId, 'triaging')

    // 1) Deterministic memory suppression gate (before any LLM call).
    try {
      const gate = await this.checkSuppression(caseRecord)
      if (gate !== null) {
        const verdict = buildMemorySuppressionVerdict({
          caseRecord,
          memoryId: gate,
          store: this.store,
          latencyMs: this.now() - startedAt,
        })
        this.persistVerdict(verdict, 'suppressed', {
          prompt_version: null,
          tools_version: null,
          model: null,
          extra: { suppressed_by: gate },
        })
        this.emitAgentStep({
          case_id: caseId,
          analysis_id: verdict.analysis_id,
          run_id: runId,
          step: 0,
          kind: 'memory_suppression',
          status: 'suppressed',
        })
        await this.ctx.parallel('verdict/created', verdict)
        return verdict
      }
    } catch (error) {
      if (this.disposed || error instanceof TriageShutdownError) throw error
      this.store.updateCaseStatus(caseId, 'error')
      throw error
    }

    // 2) Retrieve human-authored precedents (advisory hints).
    const hints = await this.retrievePrecedents(caseRecord)
    if (hints.length > 0) {
      caseRecord = { ...caseRecord, memory_hints: hints }
      try {
        this.store.updateCasePacket(caseId, caseRecord)
      } catch {
        // Hint persistence is best-effort; prompt assembly still receives the hints.
      }
    }

    let llmCalls = 0
    let toolRounds = 0
    let toolCallCount = 0
    let repairAttempts = 0
    let tokensUsed = 0
    let aggregatedUsage: TokenUsage | null = null
    let lastStep = 0
    let persisted = false
    const caseAbort = new AbortController()

    try {
      // 3) prompt/collect waterfall assembly.
      const template = this.loadPrompt(promptVersion, policy)
      const initialDraft = buildPromptDraft({
        template,
        promptVersion,
        policy,
        toolsVersion,
        memoryHints: hints,
      })
      const draft = await this.ctx.waterfall('prompt/collect', initialDraft, () => initialDraft)
      const systemPrompt = composeSystemPrompt(draft)
      if (systemPrompt.trim().length === 0) {
        throw new AntibodyError('E_CONFIG_INVALID', 'prompt/collect produced an empty system prompt')
      }

      const tools = this.ctx.tools.modelSchemas('triage')
      const messages: ChatMessage[] = [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: buildCaseUserMessage(caseRecord) },
      ]

      for (;;) {
        if (this.disposed || this.lifecycleAbort.signal.aborted) throw new TriageShutdownError()
        if (llmCalls >= maxSteps) throw new BudgetExhaustedError('steps')
        if (tokensUsed >= tokenBudget) throw new BudgetExhaustedError('tokens')
        if (this.now() >= deadlineAt) throw new BudgetExhaustedError('case_deadline')

        llmCalls += 1
        lastStep = llmCalls
        const request: ChatRequest = {
          model,
          messages: messages.map((message) => structuredClone(message)),
          tools,
          toolChoice: tools.length > 0 ? 'auto' : 'none',
          params: { temperature: 0 },
          metadata: {
            caseId,
            step: llmCalls,
            promptVersion,
            toolsVersion,
          },
        }
        const exchangeKey = `${caseId}|${llmCalls}`
        this.pendingExchanges.delete(exchangeKey)
        const callStartedAt = this.now()
        const signal = AbortSignal.any([this.lifecycleAbort.signal, caseAbort.signal])
        let response: ChatResponse | null = null
        let callError: unknown = null
        try {
          response = await this.raceDeadline(
            this.ctx.llm.chat(request, signal),
            deadlineAt,
            caseAbort,
          )
        } catch (error) {
          callError = error
        }
        const elapsedCall = Math.max(0, Math.round(this.now() - callStartedAt))
        const exchange = this.pendingExchanges.get(exchangeKey)
        this.pendingExchanges.delete(exchangeKey)
        const requestHash = exchange?.request_hash ?? computeRequestHash(request)
        const callLatency = exchange ? Math.max(0, Math.round(exchange.latency_ms)) : elapsedCall

        if (callError !== null) {
          this.auditLlmStep({
            case_id: caseId,
            analysis_id: aiAnalysisId,
            run_id: runId,
            step: llmCalls,
            kind: 'llm_request',
            prompt_version: promptVersion,
            tools_version: toolsVersion,
            request_hash: requestHash,
            usage:
              callError instanceof BudgetExhaustedError ? { budget: callError.budget } : null,
            latency_ms: callLatency,
            finish_reason: null,
            error_code: auditErrorCode(callError),
          })
          this.emitAgentStep({
            case_id: caseId,
            analysis_id: aiAnalysisId,
            run_id: runId,
            step: llmCalls,
            kind: 'llm_request',
            status: 'error',
            error_code: auditErrorCode(callError),
          })
          if (callError instanceof BudgetExhaustedError) throw callError
          if (callError instanceof TriageShutdownError) throw callError
          if (this.disposed || this.lifecycleAbort.signal.aborted) throw new TriageShutdownError()
          if (this.now() >= deadlineAt) throw new BudgetExhaustedError('case_deadline')
          throw callError
        }

        const responseUsage = toTokenUsage(response?.usage)
        this.auditLlmStep({
          case_id: caseId,
          analysis_id: aiAnalysisId,
          run_id: runId,
          step: llmCalls,
          kind: 'llm_request',
          prompt_version: promptVersion,
          tools_version: toolsVersion,
          request_hash: requestHash,
          usage: responseUsage,
          latency_ms: callLatency,
          finish_reason: response?.finishReason ?? null,
          error_code: null,
        })
        const hasToolCalls = Array.isArray(response?.toolCalls) && response!.toolCalls!.length > 0
        this.emitAgentStep({
          case_id: caseId,
          analysis_id: aiAnalysisId,
          run_id: runId,
          step: llmCalls,
          kind: 'llm_request',
          status: hasToolCalls ? 'tool_calls' : 'content',
        })

        if (responseUsage) {
          tokensUsed += tokenCount(responseUsage)
          aggregatedUsage = mergeUsage(aggregatedUsage, responseUsage)
        }
        if (tokensUsed > tokenBudget) throw new BudgetExhaustedError('tokens')

        if (hasToolCalls) {
          const toolCalls = response!.toolCalls!
          if (toolCalls.length > MAX_TOOL_CALLS_PER_RESPONSE) {
            throw new BudgetExhaustedError('tool_rounds')
          }
          if (toolCallCount + toolCalls.length > MAX_TOTAL_TOOL_CALLS) {
            throw new BudgetExhaustedError('tool_rounds')
          }
          if (toolRounds >= maxToolRounds) throw new BudgetExhaustedError('tool_rounds')
          toolRounds += 1
          messages.push({
            role: 'assistant',
            content: response?.content ?? null,
            toolCalls: toolCalls.map((call) => ({
              id: call.id,
              name: call.name,
              arguments: call.arguments,
            })),
          })
          for (const call of toolCalls) {
            if (this.disposed || this.lifecycleAbort.signal.aborted) throw new TriageShutdownError()
            if (this.now() >= deadlineAt) throw new BudgetExhaustedError('case_deadline')
            toolCallCount += 1
            const toolRequest: ToolCallRequest = {
              id: call.id,
              name: call.name,
              arguments: call.arguments,
              case_id: caseId,
              run_id: runId,
            }
            let result: ToolResult
            try {
              result = await this.raceDeadline(
                this.ctx.tools.execute(toolRequest, {
                  case: caseRecord,
                  runId,
                  analysisId: aiAnalysisId,
                  step: llmCalls,
                  signal,
                }),
                deadlineAt,
                caseAbort,
              )
            } catch (error) {
              if (error instanceof BudgetExhaustedError || error instanceof TriageShutdownError) throw error
              const code = auditErrorCode(error) ?? 'E_INTERNAL'
              result = {
                call_id: call.id,
                name: call.name,
                ok: false,
                content: canonicalJson({ error: { code, message: 'tool execution failed' } }),
                error_code: code,
              }
              // The tool service normally audits every call, but if execution
              // itself threw (e.g. store/audit failure) record the synthetic
              // tool_call outcome here so the audit trail has no gap.
              this.auditSyntheticToolCall({
                caseId,
                analysisId: aiAnalysisId,
                runId,
                step: llmCalls,
                toolName: call.name,
                toolStatus: code === 'E_TOOL_TIMEOUT' ? 'timeout' : code === 'E_TOOL_DENIED' ? 'denied' : 'error',
                errorCode: code,
              })
            }
            messages.push({
              role: 'tool',
              name: call.name,
              toolCallId: call.id,
              content: sanitizeToolContentForModel(result.content),
            })
            const toolStepStatus = result.ok
              ? result.truncated
                ? 'truncated'
                : 'ok'
              : result.error_code === 'E_TOOL_TIMEOUT'
                ? 'timeout'
                : result.error_code === 'E_TOOL_DENIED'
                  ? 'denied'
                  : 'error'
            this.emitAgentStep({
              case_id: caseId,
              analysis_id: aiAnalysisId,
              run_id: runId,
              step: llmCalls,
              kind: 'tool_call',
              tool_names: [String(call.name).slice(0, MAX_TOOL_NAME_AUDIT_LENGTH)],
              status: toolStepStatus,
              error_code: result.error_code ?? null,
            })
          }
          continue
        }

        // No tool calls: parse + validate candidate verdict, one repair retry.
        const parsedContent = parseCandidateContent(response?.content)
        const validation = parsedContent.ok
          ? validateAiVerdictCandidate(parsedContent.value, {
              store: this.store,
              caseRecord,
              evidenceExtensionMs: this.evidenceExtensionMs,
            })
          : { ok: false as const, errors: parsedContent.errors }

        if (!validation.ok) {
          this.auditLlmStep({
            case_id: caseId,
            analysis_id: aiAnalysisId,
            run_id: runId,
            step: llmCalls,
            kind: 'validation_retry',
            prompt_version: promptVersion,
            tools_version: toolsVersion,
            request_hash: null,
            usage: { errors: validation.errors.slice(0, 10) },
            latency_ms: 0,
            finish_reason: response?.finishReason ?? null,
            error_code: 'E_VERDICT_INVALID',
          })
          this.emitAgentStep({
            case_id: caseId,
            analysis_id: aiAnalysisId,
            run_id: runId,
            step: llmCalls,
            kind: 'validation_retry',
            status: repairAttempts >= MAX_REPAIR_ATTEMPTS ? 'exhausted' : 'retrying',
            error_code: 'E_VERDICT_INVALID',
          })
          if (repairAttempts >= MAX_REPAIR_ATTEMPTS) {
            throw new VerdictRepairExhaustedError(validation.errors)
          }
          repairAttempts += 1
          const rawContent = typeof response?.content === 'string' ? response.content : ''
          if (rawContent.trim().length > 0) {
            messages.push({
              role: 'assistant',
              content: rawContent.length > 20_000 ? rawContent.slice(0, 20_000) : rawContent,
            })
          }
          messages.push({ role: 'user', content: buildRepairUserMessage(validation.errors) })
          continue
        }

        const candidate: AiVerdictCandidate = validation.candidate
        const adapter = this.ctx.llm.activeAdapter()?.name ?? policy.seams.llm_adapter
        const modelMeta: ModelMeta = {
          adapter,
          provider: policy.llm.provider,
          model,
          prompt_version: promptVersion,
          tools_version: toolsVersion,
        }
        const verdict = buildAiVerdict({
          caseRecord,
          candidate,
          modelMeta,
          usage: aggregatedUsage,
          latencyMs: this.now() - startedAt,
          steps: llmCalls + toolCallCount,
        })
        this.persistVerdict(verdict, verdict.verdict as CaseStatus, {
          prompt_version: promptVersion,
          tools_version: toolsVersion,
          model,
        })
        persisted = true
        this.emitAgentStep({
          case_id: caseId,
          analysis_id: verdict.analysis_id,
          run_id: runId,
          step: llmCalls,
          kind: 'verdict',
          status: verdict.verdict,
        })
        await this.ctx.parallel('verdict/created', verdict)
        return verdict
      }
    } catch (error) {
      if (this.disposed || error instanceof TriageShutdownError) throw new TriageShutdownError()
      // A listener error after the verdict was already persisted must not overwrite the Case.
      if (persisted) throw error
      const fallback = this.classifyFallback(error, deadlineAt)
      if (fallback === null) {
        this.store.updateCaseStatus(caseId, 'error')
        throw error
      }
      const reason = fallback.reason
      if (fallback.reportLlmFailure) {
        const llm = this.ctx.llm as unknown as {
          reportTriageFailure?: (failure: { code: ErrorCode; message: string }) => void
        }
        llm.reportTriageFailure?.({
          code: 'E_LLM_RESPONSE_INVALID',
          message: errorMessage(error),
        })
      } else if (reason === 'budget_exhausted') {
        const llm = this.ctx.llm as unknown as {
          noteTriageDegraded?: (reason: string) => void
        }
        llm.noteTriageDegraded?.('budget_exhausted')
      }
      const verdict = buildDegradedFallbackVerdict({
        caseRecord,
        reason,
        store: this.store,
        usage: aggregatedUsage,
        latencyMs: this.now() - startedAt,
        steps: llmCalls + toolCallCount,
      })
      this.insertFallbackAudit({
        caseId,
        runId,
        step: Math.max(1, lastStep),
        promptVersion,
        toolsVersion,
        verdict,
        reason,
        errorCode: fallback.errorCode,
        budget: fallback.budget,
        latencyMs: verdict.latency_ms ?? 0,
      })
      this.persistVerdict(verdict, 'degraded_fallback', {
        prompt_version: promptVersion,
        tools_version: toolsVersion,
        model: null,
        extra: { degraded_reason: reason },
      })
      if (reason === 'budget_exhausted') this.counts.budget_exhausted += 1
      this.emitAgentStep({
        case_id: caseId,
        analysis_id: verdict.analysis_id,
        run_id: runId,
        step: Math.max(1, lastStep),
        kind: 'fallback',
        status: reason,
        error_code: fallback.errorCode,
        degraded_reason: reason,
      })
      await this.ctx.parallel('verdict/created', verdict)
      return verdict
    }
  }

  private classifyFallback(
    error: unknown,
    deadlineAt: number,
  ): { reason: DegradedReason; errorCode: ErrorCode | null; reportLlmFailure: boolean; budget?: string } | null {
    if (error instanceof BudgetExhaustedError) {
      return {
        reason: 'budget_exhausted',
        errorCode: null,
        reportLlmFailure: false,
        budget: error.budget,
      }
    }
    if (error instanceof VerdictRepairExhaustedError) {
      return {
        reason: 'llm_response_invalid',
        errorCode: 'E_LLM_RESPONSE_INVALID',
        reportLlmFailure: true,
      }
    }
    if (isAntibodyError(error)) {
      if (FATAL_CONFIG_CODES.has(error.code)) return null
      switch (error.code) {
        case 'E_LLM_TIMEOUT':
          if (this.now() >= deadlineAt) {
            return { reason: 'budget_exhausted', errorCode: null, reportLlmFailure: false, budget: 'case_deadline' }
          }
          return { reason: 'llm_timeout', errorCode: 'E_LLM_TIMEOUT', reportLlmFailure: false }
        case 'E_LLM_UNAVAILABLE': {
          const details = error.details as { circuit_open?: unknown } | undefined
          const status = (this.ctx.llm as unknown as { status?: () => { circuit_open?: boolean } }).status?.()
          if (details?.circuit_open === true || status?.circuit_open === true) {
            return { reason: 'provider_circuit_open', errorCode: 'E_LLM_UNAVAILABLE', reportLlmFailure: false }
          }
          return { reason: 'llm_unavailable', errorCode: 'E_LLM_UNAVAILABLE', reportLlmFailure: false }
        }
        case 'E_LLM_RESPONSE_INVALID':
          return { reason: 'llm_response_invalid', errorCode: 'E_LLM_RESPONSE_INVALID', reportLlmFailure: false }
        case 'E_VERDICT_INVALID':
          return { reason: 'llm_response_invalid', errorCode: 'E_LLM_RESPONSE_INVALID', reportLlmFailure: true }
        default:
          return null
      }
    }
    return null
  }

  // -------------------------------------------------------------------------
  // Memory bridge + prompt collection
  // -------------------------------------------------------------------------

  private async checkSuppression(caseRecord: AntibodyCase): Promise<string | null> {
    const hooks = this.memoryHooks()
    if (typeof hooks.checkSuppression !== 'function') {
      // Built-in deterministic gate until N8's memory service supplies the hook:
      // active suppression scope requires exe+exe_sha256 equality and scope.signals ⊆ case.signals.
      return this.findStoreSuppression(caseRecord)
    }
    const match = await hooks.checkSuppression(caseRecord)
    if (match === null || match === undefined) return null
    const rawId = typeof match === 'string' ? match : isRecord(match) ? match.id ?? match.memory_id : undefined
    if (typeof rawId !== 'string' || !/^mem_[a-f0-9]{16}$/.test(rawId)) {
      throw new AntibodyError('E_INTERNAL', 'memory suppression gate returned an invalid memory id')
    }
    return rawId
  }

  private findStoreSuppression(caseRecord: AntibodyCase): string | null {
    const caseSignals = new Set(caseRecord.signals.map((signal) => signal.id))
    for (const row of this.store.listMemoryItems(true, 10_000)) {
      if (row.type !== 'suppression') continue
      const scope = isRecord(row.scope) ? row.scope : null
      if (!scope) continue
      if (scope.exe !== caseRecord.subject.exe) continue
      if (scope.exe_sha256 !== caseRecord.subject.exe_sha256) continue
      if (!Array.isArray(scope.signals) || scope.signals.length === 0) continue
      if (!scope.signals.every((id) => typeof id === 'string' && caseSignals.has(id as never))) continue
      return row.id
    }
    return null
  }

  private async retrievePrecedents(caseRecord: AntibodyCase): Promise<MemoryHint[]> {
    const hooks = this.memoryHooks()
    if (typeof hooks.retrievePrecedents === 'function') {
      try {
        const hints = await hooks.retrievePrecedents(caseRecord)
        if (!Array.isArray(hints)) return []
        return warnInvalidMemoryHints(hints)
      } catch {
        return []
      }
    }
    return this.findStorePrecedents(caseRecord)
  }

  private findStorePrecedents(caseRecord: AntibodyCase): MemoryHint[] {
    const caseSignals = new Set(caseRecord.signals.map((signal) => signal.id))
    const paths = new Set(caseRecord.context.file_paths)
    const remotes = new Set(caseRecord.context.remote_endpoints)
    const scored: Array<{ row: ReturnType<Store['listMemoryItems']>[number]; score: number; summary: string }> = []
    for (const row of this.store.listMemoryItems(true, 10_000)) {
      if (row.type !== 'precedent' && row.type !== 'lesson') continue
      const content = isRecord(row.content) ? row.content : null
      const summary = typeof content?.summary === 'string' ? content.summary.trim() : ''
      if (summary.length === 0) continue
      const scope = isRecord(row.scope) ? row.scope : {}
      let score = 0
      let constrained = false
      if (typeof scope.exe === 'string') {
        constrained = true
        if (scope.exe === caseRecord.subject.exe) score += 3
      }
      if (typeof scope.exe_sha256 === 'string') {
        constrained = true
        if (scope.exe_sha256 === caseRecord.subject.exe_sha256) score += 3
      }
      if (Array.isArray(scope.signals) && scope.signals.length > 0) {
        constrained = true
        for (const id of scope.signals) {
          if (typeof id === 'string' && caseSignals.has(id as never)) score += 1
        }
      }
      if (Array.isArray(scope.paths) && scope.paths.length > 0) {
        constrained = true
        for (const path of scope.paths) {
          if (typeof path === 'string' && paths.has(path)) score += 2
        }
      }
      if (Array.isArray(scope.remotes) && scope.remotes.length > 0) {
        constrained = true
        for (const remote of scope.remotes) {
          if (typeof remote === 'string' && remotes.has(remote)) score += 2
        }
      }
      if (constrained && score === 0) continue
      scored.push({ row, score, summary })
    }
    scored.sort((a, b) => {
      if (a.score !== b.score) return b.score - a.score
      if (a.row.created_at !== b.row.created_at) return a.row.created_at < b.row.created_at ? -1 : 1
      return a.row.id < b.row.id ? -1 : a.row.id > b.row.id ? 1 : 0
    })
    return scored.slice(0, 3).map(({ row, summary }) => ({
      memory_id: row.id,
      type: row.type as MemoryHint['type'],
      summary,
    }))
  }

  // -------------------------------------------------------------------------
  // Deadline racing + audit / persistence helpers
  // -------------------------------------------------------------------------

  private raceDeadline<T>(promise: Promise<T>, deadlineAt: number, caseAbort: AbortController): Promise<T> {
    if (this.disposed || this.lifecycleAbort.signal.aborted) {
      return Promise.reject(new TriageShutdownError())
    }
    if (this.now() >= deadlineAt) return Promise.reject(new BudgetExhaustedError('case_deadline'))
    const remaining = Math.max(1, deadlineAt - this.now())
    return new Promise<T>((resolve, reject) => {
      let settled = false
      let timer: ReturnType<typeof setTimeout> | undefined
      const onLifecycle = (): void => {
        caseAbort.abort()
        finish(() => reject(new TriageShutdownError()))
      }
      const cleanup = (): void => {
        if (timer !== undefined) clearTimeout(timer)
        this.lifecycleAbort.signal.removeEventListener('abort', onLifecycle)
      }
      const finish = (fn: () => void): void => {
        if (settled) return
        settled = true
        cleanup()
        fn()
      }
      if (this.lifecycleAbort.signal.aborted) {
        onLifecycle()
        return
      }
      this.lifecycleAbort.signal.addEventListener('abort', onLifecycle, { once: true })
      timer = setTimeout(() => {
        caseAbort.abort()
        finish(() => reject(new BudgetExhaustedError('case_deadline')))
      }, remaining)
      Promise.resolve(promise).then(
        (value) => finish(() => resolve(value)),
        (error) => finish(() => reject(error)),
      )
    })
  }

  private auditLlmStep(row: {
    case_id: string
    analysis_id: string | null
    run_id: string
    step: number
    kind: string
    prompt_version: string | null
    tools_version: string | null
    request_hash: string | null
    usage: unknown
    latency_ms: number
    finish_reason: string | null
    error_code: string | null
  }): void {
    this.store.insertLlmStep({
      case_id: row.case_id,
      analysis_id: row.analysis_id,
      run_id: row.run_id,
      step: row.step,
      kind: row.kind,
      prompt_version: row.prompt_version,
      tools_version: row.tools_version,
      request_hash: row.request_hash,
      tool_name: null,
      tool_version: null,
      tool_args_digest: null,
      tool_status: null,
      usage: row.usage,
      latency_ms: row.latency_ms,
      finish_reason: row.finish_reason,
      error_code: row.error_code,
    })
  }

  private auditSyntheticToolCall(input: {
    caseId: string
    analysisId: string | null
    runId: string
    step: number
    toolName: string
    toolStatus: string
    errorCode: string | null
  }): void {
    const toolName = input.toolName.length > 0 ? input.toolName.slice(0, MAX_TOOL_NAME_AUDIT_LENGTH) : null
    try {
      this.store.insertLlmStep({
        case_id: input.caseId,
        analysis_id: input.analysisId,
        run_id: input.runId,
        step: input.step,
        kind: 'tool_call',
        prompt_version: null,
        tools_version: null,
        request_hash: null,
        tool_name: toolName,
        tool_version: toolName !== null ? (this.ctx.tools.getTool(toolName)?.version ?? null) : null,
        tool_args_digest: null,
        tool_status: input.toolStatus,
        usage: { synthetic: true },
        latency_ms: 0,
        finish_reason: null,
        error_code: input.errorCode,
      })
    } catch (error) {
      this.lastError = `tool_call audit failed: ${errorMessage(error)}`
    }
  }

  private insertFallbackAudit(input: {
    caseId: string
    runId: string
    step: number
    promptVersion: string
    toolsVersion: string
    verdict: Verdict
    reason: DegradedReason
    errorCode: ErrorCode | null
    budget?: string
    latencyMs: number
  }): void {
    this.auditLlmStep({
      case_id: input.caseId,
      analysis_id: input.verdict.analysis_id,
      run_id: input.runId,
      step: input.step,
      kind: 'fallback',
      prompt_version: input.promptVersion,
      tools_version: input.toolsVersion,
      request_hash: null,
      usage: {
        degraded_reason: input.reason,
        ...(input.budget !== undefined ? { budget: input.budget } : {}),
        ai_generated: false,
        recommended_action: 'notify',
      },
      latency_ms: input.latencyMs,
      finish_reason: null,
      error_code: input.errorCode,
    })
  }

  private persistVerdict(
    verdict: Verdict,
    status: CaseStatus,
    meta: {
      prompt_version: string | null
      tools_version: string | null
      model: string | null
      extra?: { suppressed_by?: string | null; degraded_reason?: DegradedReason | null }
    },
  ): void {
    this.store.transaction(() => {
      this.store.insertAnalysis({
        analysis_id: verdict.analysis_id,
        case_id: verdict.case_id,
        run_id: verdict.run_id,
        analysis_origin: verdict.analysis_origin,
        ai_generated: verdict.ai_generated,
        verdict: verdict.verdict,
        severity: verdict.severity,
        confidence: verdict.confidence,
        verdict_hash: verdict.verdict_hash,
        evidence_refs: verdict.evidence_refs,
        record: verdict,
        prompt_version: meta.prompt_version,
        tools_version: meta.tools_version,
        model: meta.model,
        latency_ms: verdict.latency_ms ?? null,
        usage: verdict.usage ?? null,
      })
      this.store.updateCaseStatus(verdict.case_id, status, meta.extra)
    })
    this.processed += 1
    if (verdict.analysis_origin === 'ai') this.counts.ai += 1
    else if (verdict.analysis_origin === 'degraded_fallback') this.counts.degraded_fallback += 1
    else if (verdict.analysis_origin === 'memory_suppression') this.counts.memory_suppression += 1
    this.completed.push(verdict)
    if (this.completed.length > MAX_COMPLETED_RECENT) {
      this.completed.splice(0, this.completed.length - MAX_COMPLETED_RECENT)
    }
  }

  private emitAgentStep(step: AgentStepEvent): void {
    try {
      this.ctx.emit('agent/step', step)
    } catch {
      // progress listeners must never break triage
    }
  }
}

export default TriageService
