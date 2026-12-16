import { Service, type Context } from 'cordis'
import {
  AntibodyError,
  FIXED_TOOL_ALLOWLIST,
  canonicalJson,
  caseSchema,
  isAntibodyError,
  sha256Hex,
  type AntibodyCase,
  type ChatToolSchema,
  type ErrorCode,
  type PolicySnapshot,
  type ToolCallRequest,
  type ToolResult,
} from '@antibody/core'
import type {} from '@antibody/policy'
import type {} from '@antibody/store'
import type {} from '@antibody/cases'
import type {} from '@antibody/llm'
import { BUILTIN_TOOL_DEFINITIONS } from './definitions.js'
import { redactArgsForDigest, redactToolString, sanitizeToolValue } from './redaction.js'
import { validateJsonSchema } from './schema.js'
import {
  DEFAULT_MAX_RESULT_BYTES,
  DEFAULT_SCOPE_EXTENSION_MS,
  DEFAULT_TOOL_TIMEOUT_MS,
  MAX_MAX_RESULT_BYTES,
  MAX_SCOPE_EXTENSION_MS,
  MAX_TOOL_TIMEOUT_MS,
  MIN_MAX_RESULT_BYTES,
  buildScopeWindow,
  clampInt,
  deny,
} from './scope.js'
import type {
  PreparedToolCall,
  ToolDefinition,
  ToolDescriptor,
  ToolExecuteOptions,
  ToolRuntimeContext,
} from './types.js'

declare module 'cordis' {
  interface Context {
    tools: ToolsService
  }
}

/**
 * Definitions whose implementation fingerprint is stable across TypeScript
 * source and compiled `dist` output (built-ins). Any other definition uses its
 * `execute` source string, so handler changes affect `tools_version`.
 */
const STABLE_TOOL_DEFINITIONS = new WeakSet<object>(BUILTIN_TOOL_DEFINITIONS)

export function markStableToolDefinition(definition: object): void {
  STABLE_TOOL_DEFINITIONS.add(definition)
}

export interface ToolsServiceOptions {
  /** Per-tool execution timeout (default 2000ms, max 30000ms). */
  timeoutMs?: number
  /** Maximum serialized result size in bytes (default 16 KiB). */
  maxResultBytes?: number
  /** Default scope extension beyond the Case window (bounded, default 5 min). */
  scopeExtensionMs?: number
  now?: () => number
}

export type ToolCallStatus = 'ok' | 'truncated' | 'denied' | 'scope_denied' | 'timeout' | 'error'

interface ParsedArgs {
  args: Record<string, unknown>
  digest: string
  error?: string
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function tryParseArgs(raw: unknown): ParsedArgs {
  const text = typeof raw === 'string' ? raw : ''
  if (text.trim().length === 0) {
    const args: Record<string, unknown> = {}
    return { args, digest: digestObject(args) }
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    return {
      args: {},
      digest: sha256Hex(canonicalJson({ raw: redactToolString(text) })),
      error: `arguments are not valid JSON: ${message}`,
    }
  }
  if (!isRecord(parsed)) {
    return {
      args: {},
      digest: sha256Hex(canonicalJson({ raw: redactToolString(text) })),
      error: 'arguments must be a JSON object',
    }
  }
  return { args: parsed, digest: digestObject(parsed) }
}

function digestObject(args: Record<string, unknown>): string {
  return sha256Hex(canonicalJson(redactArgsForDigest(args)))
}

function errorContent(code: string, message: string): string {
  return canonicalJson({ error: { code, message } })
}

function truncateToBytes(content: string, maxBytes: number): { content: string; truncated: boolean } {
  const originalBytes = Buffer.byteLength(content, 'utf8')
  if (originalBytes <= maxBytes) return { content, truncated: false }
  const envelope = (preview: string): string =>
    canonicalJson({
      truncated: true,
      original_bytes: originalBytes,
      max_bytes: maxBytes,
      preview,
    })
  const empty = envelope('')
  if (Buffer.byteLength(empty, 'utf8') > maxBytes) {
    const minimal = canonicalJson({ truncated: true })
    return {
      content: Buffer.byteLength(minimal, 'utf8') <= maxBytes ? minimal : '',
      truncated: true,
    }
  }
  let low = 0
  let high = content.length
  let best = empty
  while (low <= high) {
    const mid = Math.floor((low + high) / 2)
    const candidate = envelope(content.slice(0, mid))
    if (Buffer.byteLength(candidate, 'utf8') <= maxBytes) {
      best = candidate
      low = mid + 1
    } else {
      high = mid - 1
    }
  }
  return { content: best, truncated: true }
}

/**
 * `ctx.tools` service (architecture §3.2 / §5.2, N5):
 *   - fixed read-only allowlist registry (`registerTool` only accepts allowlisted names)
 *   - model-facing JSON Schema per enabled tool; the exact same schema validates args
 *   - deterministic `tools_version` fingerprint (propagated to `ctx.llm.status()`)
 *   - `tools/pre-execute` → `tools/execute` → `tools/post-execute` waterfall pipeline
 *     (allowlist/read-only/schema/policy/scope → timeout → redact/truncate/validate)
 *   - every call (including denials/timeouts/truncations) audited to `llm_steps`
 *
 * Models cannot register, modify or request tools outside this fixed registry.
 */
export class ToolsService extends Service {
  static inject = ['store', 'policy', 'cases', 'llm']

  private readonly registry = new Map<string, ToolDefinition>()
  private readonly now: () => number
  private readonly timeoutMs: number
  private readonly maxResultBytes: number
  private readonly scopeExtensionMs: number
  private lastToolsVersion = ''
  private readonly inFlight = new Set<Promise<void>>()
  private lastAuditError: string | null = null

  constructor(ctx: Context, options: ToolsServiceOptions = {}) {
    super(ctx, 'tools')
    this.now = options.now ?? (() => Date.now())
    this.timeoutMs = clampInt(options.timeoutMs, DEFAULT_TOOL_TIMEOUT_MS, 1, MAX_TOOL_TIMEOUT_MS)
    this.maxResultBytes = clampInt(
      options.maxResultBytes,
      DEFAULT_MAX_RESULT_BYTES,
      MIN_MAX_RESULT_BYTES,
      MAX_MAX_RESULT_BYTES,
    )
    this.scopeExtensionMs = clampInt(
      options.scopeExtensionMs,
      DEFAULT_SCOPE_EXTENSION_MS,
      0,
      MAX_SCOPE_EXTENSION_MS,
    )

    // Built-in registrations are reversible Cordis effects.
    ctx.effect(() => {
      const disposers: Array<() => void> = []
      for (const definition of BUILTIN_TOOL_DEFINITIONS) {
        disposers.push(this.installTool(definition))
      }
      this.syncToolsVersion()
      return () => {
        for (const dispose of disposers.reverse()) dispose()
        this.registry.clear()
      }
    }, 'tools-fixed-allowlist-registry')

    ctx.effect(() => {
      const off = ctx.on('policy/updated', () => {
        this.syncToolsVersion()
      })
      return () => {
        off()
      }
    }, 'tools-policy-version-sync')

    // Graceful shutdown: let in-flight tool executions finish (and audit) before
    // the fiber (and eventually the store) is disposed.
    ctx.effect(() => () => this.drainInFlight(), 'tools-inflight-drain')
  }

  private async drainInFlight(): Promise<void> {
    if (this.inFlight.size === 0) return
    await Promise.allSettled([...this.inFlight])
  }

  getLastAuditError(): string | null {
    return this.lastAuditError
  }

  private get policy(): PolicySnapshot | null {
    return this.ctx.policy?.get() ?? null
  }

  // -------------------------------------------------------------------------
  // Registry (fixed allowlist; models cannot call this)
  // -------------------------------------------------------------------------

  allowlist(): readonly string[] {
    return FIXED_TOOL_ALLOWLIST
  }

  /** Names currently registered, in fixed allowlist order. */
  registered(): string[] {
    return FIXED_TOOL_ALLOWLIST.filter((name) => this.registry.has(name))
  }

  /**
   * Register a tool definition for an allowlisted name (used by built-ins and
   * by N8 for `search_memory`). Returns a disposer; callers installing from a
   * plugin should wrap this in `ctx.effect()` so unload removes it.
   *
   * Unknown names (outside the fixed allowlist) are rejected with
   * `E_CONFIG_INVALID`; non-allowlist tools can never be registered.
   */
  registerTool(definition: ToolDefinition): () => void {
    return this.installTool(definition)
  }

  private installTool(definition: ToolDefinition): () => void {
    if (!definition || typeof definition !== 'object') {
      throw new AntibodyError('E_CONFIG_INVALID', 'tool definition must be an object')
    }
    if (typeof definition.name !== 'string' || definition.name.length === 0) {
      throw new AntibodyError('E_CONFIG_INVALID', 'tool definition requires a name')
    }
    if (!(FIXED_TOOL_ALLOWLIST as readonly string[]).includes(definition.name)) {
      throw new AntibodyError(
        'E_CONFIG_INVALID',
        `tool "${definition.name}" is not in the fixed read-only allowlist`,
        { tool: definition.name, allowlist: [...FIXED_TOOL_ALLOWLIST] },
      )
    }
    if (this.registry.has(definition.name)) {
      throw new AntibodyError('E_CONFIG_INVALID', `tool "${definition.name}" is already registered`, {
        tool: definition.name,
      })
    }
    if (typeof definition.version !== 'string' || definition.version.length === 0) {
      throw new AntibodyError('E_CONFIG_INVALID', `tool "${definition.name}" requires a version`)
    }
    if (typeof definition.description !== 'string' || definition.description.length === 0) {
      throw new AntibodyError('E_CONFIG_INVALID', `tool "${definition.name}" requires a description`)
    }
    if (!isRecord(definition.parameters)) {
      throw new AntibodyError('E_CONFIG_INVALID', `tool "${definition.name}" requires JSON Schema parameters`)
    }
    if (typeof definition.execute !== 'function') {
      throw new AntibodyError('E_CONFIG_INVALID', `tool "${definition.name}" requires an execute function`)
    }
    this.registry.set(definition.name, definition)
    this.syncToolsVersion()
    let disposed = false
    return () => {
      if (disposed) return
      disposed = true
      if (this.registry.get(definition.name) === definition) {
        this.registry.delete(definition.name)
        this.syncToolsVersion()
      }
    }
  }

  getTool(name: string): ToolDefinition | null {
    const definition = this.registry.get(name)
    if (!definition) return null
    const freeze = (value: unknown): unknown => {
      if (value && typeof value === 'object') {
        Object.freeze(value)
        for (const item of Object.values(value as Record<string, unknown>)) freeze(item)
      }
      return value
    }
    return Object.freeze({
      ...definition,
      parameters: freeze(structuredClone(definition.parameters)) as Record<string, unknown>,
    })
  }

  private isEnabledByPolicy(name: string): boolean {
    const policy = this.policy
    if (!policy) return false
    return policy.tools.enabled.includes(name as (typeof FIXED_TOOL_ALLOWLIST)[number])
  }

  /** Enabled, registered, read-only tools in fixed allowlist order. */
  private activeTools(): ToolDefinition[] {
    const out: ToolDefinition[] = []
    for (const name of FIXED_TOOL_ALLOWLIST) {
      const definition = this.registry.get(name)
      if (!definition) continue
      if (definition.readOnly !== true) continue
      if (!this.isEnabledByPolicy(name)) continue
      out.push(definition)
    }
    return out
  }

  describeTools(): ToolDescriptor[] {
    const policy = this.policy
    return FIXED_TOOL_ALLOWLIST.filter((name) => this.registry.has(name)).map((name) => {
      const definition = this.registry.get(name)!
      return {
        name,
        version: definition.version,
        description: definition.description,
        readOnly: definition.readOnly,
        enabled: Boolean(policy && policy.tools.enabled.includes(name)),
        parameters: structuredClone(definition.parameters),
      }
    })
  }

  // -------------------------------------------------------------------------
  // tools_version fingerprint & model-facing schemas
  // -------------------------------------------------------------------------

  private computeToolsVersion(): string {
    const fingerprint = this.activeTools().map((definition) => ({
      name: definition.name,
      version: definition.version,
      description: definition.description,
      parameters: definition.parameters,
      // Include the handler implementation so a different `execute` changes the
      // model-visible tools_version fingerprint.
      execute: STABLE_TOOL_DEFINITIONS.has(definition) ? 'builtin-v1' : definition.execute.toString(),
    }))
    return `tools-${sha256Hex(canonicalJson(fingerprint)).slice(0, 16)}`
  }

  /** Recompute the fingerprint and publish it to `ctx.llm.status()`. */
  syncToolsVersion(): string {
    const version = this.computeToolsVersion()
    this.lastToolsVersion = version
    const llm = (this.ctx as unknown as { llm?: { setToolsVersion?: (value: string) => void } }).llm
    if (llm && typeof llm.setToolsVersion === 'function') {
      llm.setToolsVersion(version)
    }
    return version
  }

  toolsVersion(): string {
    const version = this.computeToolsVersion()
    if (version !== this.lastToolsVersion) this.syncToolsVersion()
    return version
  }

  refresh(): string {
    return this.syncToolsVersion()
  }

  /** Model-facing tool schemas (enabled + registered + read-only only). */
  modelSchemas(_scope: 'triage' | string = 'triage'): ChatToolSchema[] {
    this.syncToolsVersion()
    return this.activeTools().map((definition) => ({
      name: definition.name,
      description: definition.description,
      parameters: structuredClone(definition.parameters),
    }))
  }

  // -------------------------------------------------------------------------
  // Execution pipeline
  // -------------------------------------------------------------------------

  private normalizeGuardError(error: unknown): AntibodyError {
    if (isAntibodyError(error)) {
      // Preserve existing contract codes (E_TOOL_DENIED/E_TOOL_TIMEOUT,
      // E_DB_ERROR, E_INTERNAL, E_POLICY_INVALID, ...): only genuine
      // pre-execution policy/schema/scope rejections surface as E_TOOL_DENIED.
      return error
    }
    const message = error instanceof Error ? error.message : String(error)
    return new AntibodyError('E_INTERNAL', `tool call failed: ${message}`)
  }

  private normalizeExecutionError(error: unknown): AntibodyError {
    if (isAntibodyError(error)) return error
    const message = error instanceof Error ? error.message : String(error)
    return new AntibodyError('E_INTERNAL', `tool execution failed: ${message}`)
  }

  private prepareCall(
    call: ToolCallRequest,
    options: ToolExecuteOptions,
    argInfo: ParsedArgs,
  ): PreparedToolCall {
    const name = typeof call.name === 'string' ? call.name : ''
    if (!(FIXED_TOOL_ALLOWLIST as readonly string[]).includes(name)) {
      deny(`unknown tool: "${name}" is not in the fixed read-only allowlist`, { tool: name })
    }
    const definition = this.registry.get(name)
    if (!definition) {
      deny(`tool "${name}" is not registered`, { tool: name })
    }
    if (definition.readOnly !== true) {
      deny(`tool "${name}" is not read-only and cannot be executed`, { tool: name })
    }
    if (!this.isEnabledByPolicy(name)) {
      deny(`tool "${name}" is disabled by policy`, { tool: name })
    }
    if (argInfo.error !== undefined) {
      deny(argInfo.error)
    }
    const schemaErrors = validateJsonSchema(definition.parameters, argInfo.args)
    if (schemaErrors.length > 0) {
      const first = schemaErrors[0]!
      deny(`invalid arguments at ${first.path}: ${first.message}`, {
        issues: schemaErrors.slice(0, 5),
      })
    }

    const caseId = typeof call.case_id === 'string' ? call.case_id : ''
    if (caseId.length === 0) deny('call is missing a case_id scope')

    let caseRecord: AntibodyCase | null = null
    if (options.case !== undefined && options.case !== null) {
      const parsed = caseSchema.safeParse(options.case)
      if (!parsed.success) deny('provided Case context is invalid', { case_id: caseId })
      if (parsed.data.case_id !== caseId) {
        deny('provided Case does not match the call case_id', {
          call_case_id: caseId,
          provided_case_id: parsed.data.case_id,
        })
      }
      caseRecord = parsed.data
    } else {
      const row = this.ctx.store.getCase(caseId)
      if (!row) deny('Case is not in scope', { case_id: caseId })
      const parsed = caseSchema.safeParse(row.packet)
      if (!parsed.success) deny('Case record is invalid', { case_id: caseId })
      caseRecord = parsed.data
    }
    if (!caseRecord) deny('Case scope could not be resolved', { case_id: caseId })

    // Bind tool queries to the Case's trace/host so overlapping traces in a
    // shared data-dir cannot expose each other's events.
    let bindingHost: string | null = null
    let bindingTrace: string | null = caseRecord.trace_id
    for (const signal of caseRecord.signals) {
      const triggerEvent = this.ctx.store.getEvent(signal.event_id)
      if (!triggerEvent) continue
      bindingHost = triggerEvent.host
      if (bindingTrace === null) bindingTrace = triggerEvent.trace?.trace_id ?? null
      break
    }
    const scope = buildScopeWindow(
      caseRecord,
      options.scopeExtensionMs ?? this.scopeExtensionMs,
      { traceId: bindingTrace, host: bindingHost },
    )
    return {
      call: { ...call },
      definition,
      args: argInfo.args,
      caseRecord,
      scope,
    }
  }

  private async runWithTimeout(
    prepared: PreparedToolCall,
    timeoutMs: number,
    outerSignal?: AbortSignal,
  ): Promise<ToolResult> {
    const startedAt = this.now()
    const controller = new AbortController()
    const runtime: ToolRuntimeContext = {
      call: prepared.call,
      caseRecord: prepared.caseRecord,
      scope: prepared.scope,
      store: this.ctx.store,
      cases: this.ctx.cases,
      policy: this.policy,
      signal: controller.signal,
    }

    let timer: ReturnType<typeof setTimeout> | undefined
    let onOuterAbort: (() => void) | undefined
    const timeoutPromise = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        controller.abort()
        reject(
          new AntibodyError(
            'E_TOOL_TIMEOUT',
            `tool "${prepared.definition.name}" timed out after ${timeoutMs}ms`,
            { tool: prepared.definition.name, timeout_ms: timeoutMs },
          ),
        )
      }, timeoutMs)
      if (typeof timer === 'object' && timer !== null && 'unref' in timer) {
        ;(timer as { unref?: () => void }).unref?.()
      }
      if (outerSignal) {
        onOuterAbort = () => {
          controller.abort()
          reject(
            new AntibodyError('E_TOOL_TIMEOUT', `tool "${prepared.definition.name}" was aborted`, {
              tool: prepared.definition.name,
              aborted: true,
            }),
          )
        }
        if (outerSignal.aborted) onOuterAbort()
        else outerSignal.addEventListener('abort', onOuterAbort, { once: true })
      }
    })

    const work = Promise.resolve().then(() =>
      prepared.definition.execute(prepared.args, runtime),
    )
    // Avoid an unhandled rejection if the handler fails after a timeout already settled.
    void work.catch(() => undefined)

    try {
      const value = await Promise.race([work, timeoutPromise])
      const elapsedMs = Math.max(0, Math.round(this.now() - startedAt))
      if (elapsedMs >= timeoutMs) {
        // A synchronous handler that blocked the event loop can finish before
        // the timer callback runs; still honour the timeout contract.
        controller.abort()
        throw new AntibodyError(
          'E_TOOL_TIMEOUT',
          `tool "${prepared.definition.name}" timed out after ${timeoutMs}ms`,
          { tool: prepared.definition.name, timeout_ms: timeoutMs, blocked_ms: elapsedMs },
        )
      }
      const durationMs = elapsedMs
      const content = canonicalJson(value === undefined ? null : value)
      return {
        call_id: prepared.call.id,
        name: prepared.definition.name,
        ok: true,
        content,
        duration_ms: durationMs,
        bytes: Buffer.byteLength(content, 'utf8'),
        redacted: false,
        truncated: false,
        tool_version: prepared.definition.version,
      }
    } catch (error) {
      const err = this.normalizeExecutionError(error)
      const durationMs = Math.max(0, Math.round(this.now() - startedAt))
      const content = errorContent(err.code, err.message)
      return {
        call_id: prepared.call.id,
        name: prepared.definition.name,
        ok: false,
        content,
        error_code: err.code,
        duration_ms: durationMs,
        bytes: Buffer.byteLength(content, 'utf8'),
        redacted: false,
        truncated: false,
        tool_version: prepared.definition.version,
      }
    } finally {
      if (timer !== undefined) clearTimeout(timer)
      if (outerSignal && onOuterAbort) outerSignal.removeEventListener('abort', onOuterAbort)
    }
  }

  /**
   * Post-execute normalization: parse/sanitize redaction + strip content-like
   * fields + enforce byte bound. Idempotent so it can run at the waterfall
   * terminal and again after external listeners.
   */
  private finalizeResult(result: ToolResult, maxBytes: number): ToolResult {
    let content = typeof result.content === 'string' ? result.content : ''
    let redacted = result.redacted === true
    let parsedJson: unknown
    let wasJson = false
    try {
      parsedJson = JSON.parse(content)
      wasJson = true
    } catch {
      wasJson = false
    }
    if (wasJson) {
      const sanitized = sanitizeToolValue(parsedJson)
      if (sanitized.changed) {
        redacted = true
        content = canonicalJson(sanitized.value)
      }
    } else {
      const scrubbed = redactToolString(content)
      if (scrubbed !== content) {
        redacted = true
        content = scrubbed
      }
    }

    const truncated = truncateToBytes(content, maxBytes)
    content = truncated.content
    const bytes = Buffer.byteLength(content, 'utf8')
    return {
      ...result,
      content,
      bytes,
      redacted,
      truncated: result.truncated === true || truncated.truncated,
    }
  }

  /**
   * Execute one model tool call through the full waterfall pipeline. Denials,
   * timeouts and truncations are returned as `ToolResult` values (never thrown
   * for ordinary tool-level failures) and always audited in `llm_steps`.
   */
  async execute(call: ToolCallRequest, options: ToolExecuteOptions = {}): Promise<ToolResult> {
    let release!: () => void
    const gate = new Promise<void>((resolveGate) => {
      release = resolveGate
    })
    this.inFlight.add(gate)
    try {
      return await this.executeInternal(call, options)
    } finally {
      this.inFlight.delete(gate)
      release()
    }
  }

  private async executeInternal(call: ToolCallRequest, options: ToolExecuteOptions = {}): Promise<ToolResult> {
    const startedAt = this.now()
    const toolsVersion = this.toolsVersion()
    const policy = this.policy
    const timeoutMs = clampInt(options.timeoutMs, this.timeoutMs, 1, MAX_TOOL_TIMEOUT_MS)
    const maxResultBytes = clampInt(
      options.maxResultBytes,
      this.maxResultBytes,
      MIN_MAX_RESULT_BYTES,
      MAX_MAX_RESULT_BYTES,
    )
    const deadlineAt = startedAt + timeoutMs
    const remainingBudgetMs = (): number => Math.max(0, deadlineAt - this.now())
    const timeoutError = (): AntibodyError =>
      new AntibodyError(
        'E_TOOL_TIMEOUT',
        `tool "${initialName}" timed out after ${timeoutMs}ms`,
        { tool: initialName, timeout_ms: timeoutMs },
      )
    const raceBudget = async <T>(promise: Promise<T>): Promise<T> => {
      const remaining = remainingBudgetMs()
      if (remaining <= 0) throw timeoutError()
      let timer: ReturnType<typeof setTimeout> | undefined
      try {
        return await Promise.race([
          promise,
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(timeoutError()), remaining)
            if (typeof timer === 'object' && timer !== null && 'unref' in timer) {
              ;(timer as { unref?: () => void }).unref?.()
            }
          }),
        ])
      } finally {
        if (timer !== undefined) clearTimeout(timer)
      }
    }
    let denialPhase: 'pre' | 'execute' | 'post' | null = null

    const callId = typeof call.id === 'string' ? call.id : ''
    const initialName = typeof call.name === 'string' ? call.name : ''
    const auditCaseId =
      (typeof call.case_id === 'string' && call.case_id.length > 0 ? call.case_id : null) ??
      options.case?.case_id ??
      null
    const auditRunId =
      options.runId ?? (typeof call.run_id === 'string' && call.run_id.length > 0 ? call.run_id : null)

    let calledName = initialName
    let definition: ToolDefinition | null = null
    let argsDigest = digestObject({ raw: redactToolString(typeof call.arguments === 'string' ? call.arguments : '') })
    let rawResult: ToolResult
    let prepared: PreparedToolCall | null = null

    const errorResult = (code: string, message: string): ToolResult => {
      const content = errorContent(code, message)
      return {
        call_id: callId,
        name: calledName,
        ok: false,
        content,
        error_code: code,
        duration_ms: Math.max(0, Math.round(this.now() - startedAt)),
        bytes: Buffer.byteLength(content, 'utf8'),
        redacted: false,
        truncated: false,
        ...(definition ? { tool_version: definition.version } : {}),
      }
    }

    try {
      const safeCall: ToolCallRequest = {
        id: callId,
        name: initialName,
        arguments: typeof call.arguments === 'string' ? call.arguments : '',
        case_id: typeof call.case_id === 'string' ? call.case_id : '',
        ...(typeof call.run_id === 'string' ? { run_id: call.run_id } : {}),
      }
      const working = await raceBudget(
        Promise.resolve().then(() => this.ctx.waterfall('tools/pre-execute', safeCall, () => safeCall)),
      )
      calledName = typeof working.name === 'string' ? working.name : initialName
      const argInfo = tryParseArgs(working.arguments)
      argsDigest = argInfo.digest
      const candidateDef = this.registry.get(calledName) ?? null
      if (candidateDef) definition = candidateDef
      prepared = this.prepareCall(working, options, argInfo)
      definition = prepared.definition
      argsDigest = digestObject(prepared.args)

      const preparedRef = prepared
      const executed = await raceBudget(
        Promise.resolve().then(() =>
          this.ctx.waterfall('tools/execute', preparedRef.call, () =>
            this.runWithTimeout(preparedRef, Math.max(1, remainingBudgetMs()), options.signal),
          ),
        ),
      )
      rawResult = executed
      if (!rawResult.ok && rawResult.error_code === 'E_TOOL_DENIED') denialPhase = 'execute'
    } catch (error) {
      const err = this.normalizeGuardError(error)
      if (err.code === 'E_TOOL_DENIED') denialPhase = 'pre'
      rawResult = errorResult(err.code, err.message)
    }

    // tools/post-execute waterfall: safe terminal + re-finalize after listeners.
    let finalResult: ToolResult
    try {
      const safeRaw = this.finalizeResult(rawResult, maxResultBytes)
      const post = await raceBudget(
        Promise.resolve().then(() => this.ctx.waterfall('tools/post-execute', safeRaw, () => safeRaw)),
      )
      finalResult = this.finalizeResult(post, maxResultBytes)
    } catch (error) {
      const err = this.normalizeGuardError(error)
      if (err.code === 'E_TOOL_DENIED') denialPhase = denialPhase ?? 'post'
      finalResult = this.finalizeResult(errorResult(err.code, err.message), maxResultBytes)
    }

    const durationMs = Math.max(
      0,
      finalResult.duration_ms ?? Math.round(this.now() - startedAt),
    )
    finalResult = { ...finalResult, duration_ms: durationMs }
    const status: ToolCallStatus = finalResult.ok
      ? finalResult.truncated
        ? 'truncated'
        : 'ok'
      : finalResult.error_code === 'E_TOOL_TIMEOUT'
        ? 'timeout'
        : finalResult.error_code === 'E_TOOL_DENIED'
          ? denialPhase === 'execute'
            ? 'scope_denied'
            : 'denied'
          : 'error'

    const usage = {
      result_bytes: finalResult.bytes ?? Buffer.byteLength(finalResult.content, 'utf8'),
      truncated: finalResult.truncated === true,
      redacted: finalResult.redacted === true,
      ...(finalResult.error_code === 'E_TOOL_DENIED'
        ? { denial_phase: denialPhase ?? 'pre' }
        : {}),
    }

    const auditToolName = calledName.length > 0 ? calledName.slice(0, 128) : null
    try {
      this.ctx.store.insertLlmStep({
        case_id: auditCaseId,
        analysis_id: options.analysisId ?? null,
        run_id: auditRunId,
        step: options.step ?? null,
        kind: 'tool_call',
        prompt_version: policy?.prompt_version ?? null,
        tools_version: toolsVersion,
        request_hash: null,
        tool_name: auditToolName,
        tool_version: definition?.version ?? null,
        tool_args_digest: argsDigest,
        tool_status: status,
        usage,
        latency_ms: durationMs,
        finish_reason: null,
        error_code: finalResult.error_code ?? null,
      })
    } catch (error) {
      // Audit write failures are surfaced explicitly on the result and through
      // lastAuditError() instead of discarding the tool outcome or hiding it.
      const message = error instanceof Error ? error.message : String(error)
      this.lastAuditError = `tool_call audit failed for ${auditToolName ?? 'unknown tool'}: ${message}`
      finalResult = { ...finalResult, audit_error: this.lastAuditError }
    }

    return finalResult
  }
}

export default ToolsService
