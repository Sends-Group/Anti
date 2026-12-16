import { readFileSync } from 'node:fs'
import { Service, type Context } from 'cordis'
import {
  AntibodyError,
  MODES,
  RESPONSE_MODES,
  canonicalJson,
  policyStandardSchema,
  sha256Hex,
  validatePolicy,
  type Mode,
  type PolicySnapshot,
  type PolicyUpdatedPayload,
  type ResponseMode,
} from '@antibody/core'
import type {} from '@antibody/store'
import type { ConfigEventRecord } from '@antibody/store'
import {
  assertNoConfigSampleLeakage,
  authoredPolicyConfigCandidates,
  authoredToolsConfigCandidates,
  collectForbiddenSamples,
  findFirstExisting,
  loadPromptForReload,
  parseConfigText,
  readConfigFile,
  readPolicyState,
  writePolicyStateAtomic,
} from './config.js'

declare module 'cordis' {
  interface Context {
    policy: PolicyService
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function errorCode(error: unknown): string {
  return error instanceof AntibodyError ? error.code : 'E_CONFIG_INVALID'
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function asAntibodyError(error: unknown): AntibodyError {
  if (error instanceof AntibodyError) return error
  return new AntibodyError('E_CONFIG_INVALID', errorMessage(error))
}

function mergeSignals(base: unknown, patch: unknown): unknown {
  if (!isRecord(base) || !isRecord(patch)) return patch
  const merged: Record<string, unknown> = { ...base, ...patch }
  for (const key of ['writable_exec', 'sensitive_access', 'nonbaseline_egress', 'baseline_deviation']) {
    if (isRecord(base[key]) && isRecord(patch[key])) {
      merged[key] = { ...(base[key] as Record<string, unknown>), ...(patch[key] as Record<string, unknown>) }
    }
  }
  return merged
}

function mergePolicyPatch(base: PolicySnapshot, patch: Record<string, unknown>): Record<string, unknown> {
  const next: Record<string, unknown> = { ...base, ...patch }
  if (isRecord(patch.block)) next.block = { ...base.block, ...patch.block }
  if (isRecord(patch.llm)) next.llm = { ...base.llm, ...patch.llm }
  if (isRecord(patch.tools)) next.tools = { ...base.tools, ...patch.tools }
  if (isRecord(patch.replay)) next.replay = { ...base.replay, ...patch.replay }
  if (isRecord(patch.signals)) next.signals = mergeSignals(base.signals, patch.signals)
  if ('block_min_severity' in patch || 'block_min_confidence' in patch) {
    const block = isRecord(next.block) ? { ...next.block } : { ...base.block }
    if ('block_min_severity' in patch) block.min_severity = patch.block_min_severity
    if ('block_min_confidence' in patch) block.min_confidence = patch.block_min_confidence
    next.block = block
    delete next.block_min_severity
    delete next.block_min_confidence
  }
  return next
}

export interface PolicyStatus {
  generation: number
  config_generation: number
  block_enabled: boolean
  block_min_severity: PolicySnapshot['block']['min_severity']
  block_min_confidence: number
  last_error: string | null
}

export interface PolicyUpdateResult {
  policy: PolicySnapshot
  generation: number
  config_generation: number
  prompt_version: string
  tools_version: string
}

export interface ConfigReloadResult extends PolicyUpdateResult {
  config_event: ConfigEventRecord
}

export interface ResponseModeOptions {
  confirm?: boolean
}

export interface PolicySetOptions {
  confirm?: boolean
}

/**
 * `ctx.policy` service (architecture §3.2 / §4.4 / §6.4, N9):
 *   - holds the validated `antibody.policy.v1` snapshot, generation counters
 *     and the last hot-update error;
 *   - hot-updates `mode` / `response_mode` (block requires explicit `confirm`)
 *     and arbitrary validated policy patches without restarting (same PID),
 *     emitting `policy/updated` with generation/prompt_version/tools_version;
 *   - `reloadConfig()` re-reads `<data-dir>/config/policy.{json,yml,yaml}` +
 *     `config/tools.{json,yml,yaml}` + prompts, validates the whole package
 *     (schema, unknown tools, unconfirmed external endpoints, block confirm,
 *     prompt presence and fixture-sample leakage), atomically swaps the
 *     snapshot + config generation on success, or rejects the whole package
 *     keeping the old snapshot and recording `last_error` + a rejected
 *     `config_events` row;
 *   - persists accepted state under `<data-dir>/state/policy.json` so mode /
 *     response mode / generations stay consistent across restarts.
 */
export class PolicyService extends Service {
  static inject = ['store']
  static Config = policyStandardSchema

  private snapshot: PolicySnapshot | null = null
  private generation = 1
  private configGeneration = 1
  private lastError: string | null = null
  private configEventSeq: number | null = null

  constructor(ctx: Context, config?: unknown) {
    super(ctx, 'policy')
    if (config !== undefined && config !== null) {
      try {
        this.snapshot = validatePolicy(config)
        this.restoreGenerationFromState(this.snapshot)
      } catch (error) {
        this.lastError = `${errorCode(error)}: ${errorMessage(error)}`
        throw error
      }
    }
  }

  private restoreGenerationFromState(snapshot: PolicySnapshot): void {
    if (typeof snapshot.data_dir !== 'string' || snapshot.data_dir.length === 0) return
    try {
      const persisted = readPolicyState(snapshot.data_dir)
      if (!persisted) return
      if (canonicalJson(persisted.policy) !== canonicalJson(snapshot)) return
      if (Number.isInteger(persisted.generation) && persisted.generation >= 1) {
        this.generation = persisted.generation
      }
      if (Number.isInteger(persisted.config_generation) && persisted.config_generation >= 1) {
        this.configGeneration = persisted.config_generation
      }
    } catch (error) {
      // A corrupt persisted state never prevents boot; it stays visible as last_error.
      this.lastError = `${errorCode(error)}: ${errorMessage(error)}`
    }
  }

  get(): PolicySnapshot | null {
    return this.snapshot
  }

  getLastError(): string | null {
    return this.lastError
  }

  generationNumber(): number {
    return this.generation
  }

  configGenerationNumber(): number {
    return this.configGeneration
  }

  status(): PolicyStatus {
    const snapshot = this.snapshot
    return {
      generation: this.generation,
      config_generation: this.configGeneration,
      block_enabled: snapshot?.block.enabled ?? false,
      block_min_severity: snapshot?.block.min_severity ?? 'high',
      block_min_confidence: snapshot?.block.min_confidence ?? 0.8,
      last_error: this.lastError,
    }
  }

  private nonInjectedService<T>(name: string): T | undefined {
    const reflect = (this.ctx as unknown as { reflect?: { get?: (name: string, strict?: boolean) => unknown } }).reflect
    if (reflect && typeof reflect.get === 'function') {
      try {
        return reflect.get(name, false) as T | undefined
      } catch {
        return undefined
      }
    }
    return undefined
  }

  private resolveToolsVersion(): string {
    const tools = this.nonInjectedService<{ toolsVersion?: () => string }>('tools')
    if (tools && typeof tools.toolsVersion === 'function') {
      try {
        const version = tools.toolsVersion()
        if (typeof version === 'string' && version.length > 0) return version
      } catch {
        // fall through to llm status / placeholder
      }
    }
    const llm = this.nonInjectedService<{ status?: () => { tools_version?: string } }>('llm')
    if (llm && typeof llm.status === 'function') {
      try {
        const version = llm.status().tools_version
        if (typeof version === 'string' && version.length > 0) return version
      } catch {
        // ignore
      }
    }
    return 'tools-pending'
  }

  private nextConfigEventGeneration(): number {
    if (this.configEventSeq === null) {
      let max = 0
      try {
        const rows = this.ctx.store.listConfigEvents(100_000)
        for (const row of rows) {
          if (Number.isInteger(row.generation) && row.generation > max) max = row.generation
        }
      } catch {
        max = 0
      }
      this.configEventSeq = max
    }
    this.configEventSeq += 1
    return this.configEventSeq
  }

  private recordConfigEvent(input: {
    kind: string
    version: string | null
    hash: string | null
    status: 'ok' | 'rejected'
    error: string | null
  }): ConfigEventRecord {
    const event: ConfigEventRecord = {
      generation: this.nextConfigEventGeneration(),
      kind: input.kind,
      version: input.version,
      hash: input.hash,
      loaded_at: new Date().toISOString(),
      status: input.status,
      error: input.error,
    }
    this.ctx.store.insertConfigEvent(event)
    return event
  }

  private emitUpdated(): void {
    if (!this.snapshot) return
    const payload: PolicyUpdatedPayload = {
      generation: this.generation,
      config_generation: this.configGeneration,
      prompt_version: this.snapshot.prompt_version,
      tools_version: this.resolveToolsVersion(),
      profile: this.snapshot.profile,
    }
    this.ctx.emit('policy/updated', payload)
  }

  private reject(error: unknown, context: { kind: string; version?: string | null }): AntibodyError {
    const err = asAntibodyError(error)
    this.lastError = `${err.code}: ${err.message}`
    if (context.kind === 'config.reload') {
      try {
        this.recordConfigEvent({
          kind: context.kind,
          version: context.version ?? null,
          hash: null,
          status: 'rejected',
          error: `${err.code}: ${err.message}`,
        })
      } catch {
        // audit failure must not mask the original rejection
      }
    }
    return err
  }

  private validateCandidate(raw: unknown, current: PolicySnapshot): PolicySnapshot {
    if (!isRecord(raw)) {
      throw new AntibodyError('E_CONFIG_INVALID', 'policy config must be a JSON object')
    }
    if (raw.profile !== undefined && raw.profile !== current.profile) {
      throw new AntibodyError(
        'E_POLICY_INVALID',
        `policy profile cannot change while running (${String(raw.profile)} != ${current.profile})`,
      )
    }
    if (raw.seams !== undefined && canonicalJson(raw.seams) !== canonicalJson(current.seams)) {
      throw new AntibodyError('E_POLICY_INVALID', 'profile seams are fixed while the agent is running; restart required')
    }
    if (
      raw.data_dir !== undefined &&
      current.data_dir !== undefined &&
      raw.data_dir !== current.data_dir
    ) {
      throw new AntibodyError('E_POLICY_INVALID', 'data_dir cannot change while the agent is running')
    }
    const candidateRaw: Record<string, unknown> = { ...raw, profile: current.profile }
    if (current.data_dir !== undefined) candidateRaw.data_dir = current.data_dir
    const next = validatePolicy(candidateRaw)
    if (next.profile !== current.profile) {
      throw new AntibodyError('E_POLICY_INVALID', 'policy profile is fixed while running')
    }
    if (canonicalJson(next.seams) !== canonicalJson(current.seams)) {
      throw new AntibodyError('E_POLICY_INVALID', 'profile seams are fixed while the agent is running; restart required')
    }
    return next
  }

  private commit(
    next: PolicySnapshot,
    options: { configReload: boolean; auditKind?: string },
  ): PolicyUpdateResult {
    const current = this.snapshot
    if (!current) {
      throw new AntibodyError('E_POLICY_INVALID', 'policy snapshot is unavailable')
    }
    const previous = {
      snapshot: this.snapshot,
      generation: this.generation,
      configGeneration: this.configGeneration,
      lastError: this.lastError,
    }
    this.snapshot = next
    this.generation += 1
    if (options.configReload) this.configGeneration += 1
    this.lastError = null
    try {
      writePolicyStateAtomic({
        schema: 'antibody.policy_state.v1',
        generation: this.generation,
        config_generation: this.configGeneration,
        policy: next,
      })
    } catch (error) {
      this.snapshot = previous.snapshot
      this.generation = previous.generation
      this.configGeneration = previous.configGeneration
      this.lastError = `${errorCode(error)}: ${errorMessage(error)}`
      throw asAntibodyError(error)
    }
    const toolsVersion = this.resolveToolsVersion()
    if (options.auditKind !== undefined) {
      this.recordConfigEvent({
        kind: options.auditKind,
        version: next.prompt_version,
        hash: sha256Hex(canonicalJson(next)),
        status: 'ok',
        error: null,
      })
    }
    this.emitUpdated()
    return {
      policy: next,
      generation: this.generation,
      config_generation: this.configGeneration,
      prompt_version: next.prompt_version,
      tools_version: toolsVersion,
    }
  }

  /** Prompt-template existence + fixture-sample leakage validation shared by reload/setPolicy. */
  private validatePromptAndLeakage(next: PolicySnapshot, extraText?: string): void {
    const dataDir = typeof next.data_dir === 'string' ? next.data_dir : undefined
    const prompt = loadPromptForReload(next.prompt_version, dataDir)
    const samples = collectForbiddenSamples(dataDir)
    assertNoConfigSampleLeakage(prompt.text, samples, `prompt:${next.prompt_version}`)
    if (extraText !== undefined) {
      assertNoConfigSampleLeakage(extraText, samples, 'policy.set')
    }
  }

  // -------------------------------------------------------------------------
  // Hot updates: mode / response-mode / policy patch
  // -------------------------------------------------------------------------

  setMode(mode: string): PolicyUpdateResult {
    const current = this.snapshot
    if (!current) throw new AntibodyError('E_POLICY_INVALID', 'policy snapshot is unavailable')
    if (!(MODES as readonly string[]).includes(mode)) {
      const err = this.reject(
        new AntibodyError('E_MODE_INVALID', `invalid mode: ${mode} (expected ${MODES.join('|')})`, { mode }),
        { kind: 'mode.set' },
      )
      throw err
    }
    const raw: Record<string, unknown> = { ...current, mode: mode as Mode }
    let next: PolicySnapshot
    try {
      next = this.validateCandidate(raw, current)
    } catch (error) {
      throw this.reject(error, { kind: 'mode.set' })
    }
    return this.commit(next, { configReload: false, auditKind: 'mode.set' })
  }

  setResponseMode(responseMode: string, options: ResponseModeOptions = {}): PolicyUpdateResult {
    const current = this.snapshot
    if (!current) throw new AntibodyError('E_POLICY_INVALID', 'policy snapshot is unavailable')
    if (!(RESPONSE_MODES as readonly string[]).includes(responseMode)) {
      const err = this.reject(
        new AntibodyError(
          'E_CONFIG_INVALID',
          `invalid response_mode: ${responseMode} (expected ${RESPONSE_MODES.join('|')})`,
          { response_mode: responseMode },
        ),
        { kind: 'response-mode.set' },
      )
      throw err
    }
    const mode = responseMode as ResponseMode
    if (mode === 'block' && options.confirm !== true) {
      const err = this.reject(
        new AntibodyError(
          'E_POLICY_INVALID',
          'response_mode=block requires explicit --confirm (block execution is never enabled implicitly)',
          { response_mode: mode },
        ),
        { kind: 'response-mode.set' },
      )
      throw err
    }
    const raw: Record<string, unknown> = {
      ...current,
      response_mode: mode,
      block:
        mode === 'block'
          ? { ...current.block, enabled: true, confirmed: true }
          : { ...current.block, enabled: false, confirmed: false },
    }
    let next: PolicySnapshot
    try {
      next = this.validateCandidate(raw, current)
    } catch (error) {
      throw this.reject(error, { kind: 'response-mode.set' })
    }
    return this.commit(next, { configReload: false, auditKind: 'response-mode.set' })
  }

  setPolicy(patch: unknown, options: PolicySetOptions = {}): PolicyUpdateResult {
    const current = this.snapshot
    if (!current) throw new AntibodyError('E_POLICY_INVALID', 'policy snapshot is unavailable')
    if (!isRecord(patch)) {
      throw this.reject(new AntibodyError('E_CONFIG_INVALID', 'policy patch must be an object'), {
        kind: 'policy.set',
      })
    }
    const raw = mergePolicyPatch(current, patch)
    const responseMode = raw.response_mode
    if (options.confirm === true && responseMode === 'block' && isRecord(raw.block)) {
      raw.block = { ...raw.block, enabled: true, confirmed: true }
    }
    if (responseMode === 'block' && isRecord(raw.block) && raw.block.confirmed !== true) {
      const err = this.reject(
        new AntibodyError(
          'E_POLICY_INVALID',
          'response_mode=block requires block.confirmed=true (explicit --confirm)',
        ),
        { kind: 'policy.set' },
      )
      throw err
    }
    if (responseMode !== 'block' && isRecord(raw.block) && (raw.block.enabled === true || raw.block.confirmed === true)) {
      raw.block = { ...raw.block, enabled: false, confirmed: false }
    }
    let next: PolicySnapshot
    try {
      next = this.validateCandidate(raw, current)
      // Same prompt existence + fixture-sample leakage checks as config reload.
      this.validatePromptAndLeakage(next, canonicalJson(next))
    } catch (error) {
      throw this.reject(error, { kind: 'policy.set' })
    }
    return this.commit(next, { configReload: false, auditKind: 'policy.set' })
  }

  // -------------------------------------------------------------------------
  // config reload: config/policy.* + config/tools.* + prompts/<version>.md
  // -------------------------------------------------------------------------

  reloadConfig(): ConfigReloadResult {
    const current = this.snapshot
    if (!current) {
      throw this.reject(new AntibodyError('E_POLICY_INVALID', 'policy snapshot is unavailable'), {
        kind: 'config.reload',
      })
    }
    const dataDir = typeof current.data_dir === 'string' ? current.data_dir : undefined
    let candidatePromptVersion: string | null = current.prompt_version
    try {
      let candidateRaw: Record<string, unknown> = { ...current }
      let configTextForLeakage = ''
      if (dataDir) {
        const policyFile = findFirstExisting(authoredPolicyConfigCandidates(dataDir))
        if (policyFile) {
          configTextForLeakage += `\n${readConfigTextForScan(policyFile)}`
          const parsed = readConfigFile(policyFile)
          if (!isRecord(parsed)) {
            throw new AntibodyError('E_CONFIG_INVALID', `policy config must be an object: ${policyFile}`)
          }
          candidateRaw = { ...candidateRaw, ...parsed }
          if (isRecord(parsed.block)) candidateRaw.block = { ...current.block, ...parsed.block }
          if (isRecord(parsed.llm)) candidateRaw.llm = { ...current.llm, ...parsed.llm }
          if (isRecord(parsed.tools)) candidateRaw.tools = { ...current.tools, ...parsed.tools }
          if (isRecord(parsed.replay)) candidateRaw.replay = { ...current.replay, ...parsed.replay }
          if (isRecord(parsed.signals)) candidateRaw.signals = mergeSignals(current.signals, parsed.signals)
          // Switching response_mode away from block without an explicit block
          // section clears the inherited block confirmation (safer default).
          if (
            parsed.response_mode !== undefined &&
            parsed.response_mode !== 'block' &&
            !isRecord(parsed.block) &&
            isRecord(candidateRaw.block)
          ) {
            candidateRaw.block = { ...candidateRaw.block, enabled: false, confirmed: false }
          }
        }
        const toolsFile = findFirstExisting(authoredToolsConfigCandidates(dataDir))
        if (toolsFile) {
          configTextForLeakage += `\n${readConfigTextForScan(toolsFile)}`
          const parsedTools = readConfigFile(toolsFile)
          let toolsValue: unknown = parsedTools
          if (isRecord(parsedTools) && isRecord(parsedTools.tools)) toolsValue = parsedTools.tools
          if (Array.isArray(parsedTools)) toolsValue = { enabled: parsedTools }
          if (isRecord(toolsValue) && Array.isArray(toolsValue.enabled)) {
            candidateRaw.tools = toolsValue
          } else if (isRecord(toolsValue) && toolsValue.enabled === undefined && Array.isArray(parsedTools)) {
            candidateRaw.tools = toolsValue
          } else if (isRecord(toolsValue)) {
            candidateRaw.tools = toolsValue
          } else {
            throw new AntibodyError('E_CONFIG_INVALID', `tools config must be an object or array: ${toolsFile}`)
          }
        }
      }
      if (typeof candidateRaw.prompt_version === 'string') candidatePromptVersion = candidateRaw.prompt_version
      if (candidateRaw.profile !== undefined && candidateRaw.profile !== current.profile) {
        throw new AntibodyError(
          'E_POLICY_INVALID',
          `policy profile cannot change while running (${String(candidateRaw.profile)} != ${current.profile})`,
        )
      }
      if (candidateRaw.seams !== undefined && canonicalJson(candidateRaw.seams) !== canonicalJson(current.seams)) {
        throw new AntibodyError('E_POLICY_INVALID', 'profile seams are fixed while the agent is running; restart required')
      }
      // data_dir is fixed for a running agent: authored config files keep the
      // active data directory even if they carry a deployment-path example.
      const next = validatePolicy({
        ...candidateRaw,
        profile: current.profile,
        ...(current.data_dir !== undefined ? { data_dir: current.data_dir } : {}),
      })
      if (next.profile !== current.profile || canonicalJson(next.seams) !== canonicalJson(current.seams)) {
        throw new AntibodyError('E_POLICY_INVALID', 'profile/seams are fixed while the agent is running')
      }
      const prompt = loadPromptForReload(next.prompt_version, dataDir)
      const samples = collectForbiddenSamples(dataDir)
      assertNoConfigSampleLeakage(prompt.text, samples, `prompt:${next.prompt_version}`)
      const configJson = JSON.stringify({ ...candidateRaw, tools: next.tools, signals: next.signals, llm: next.llm })
      assertNoConfigSampleLeakage(configJson + configTextForLeakage, samples, 'config')
      candidatePromptVersion = next.prompt_version
      const result = this.commit(next, { configReload: true })
      let event: ConfigEventRecord
      try {
        event = this.recordConfigEvent({
          kind: 'config.reload',
          version: next.prompt_version,
          hash: sha256Hex(canonicalJson(next)),
          status: 'ok',
          error: null,
        })
      } catch (error) {
        throw asAntibodyError(error)
      }
      return { ...result, config_event: event }
    } catch (error) {
      throw this.reject(error, { kind: 'config.reload', version: candidatePromptVersion })
    }
  }
}

function readConfigTextForScan(path: string): string {
  try {
    return readFileSync(path, 'utf8')
  } catch {
    return ''
  }
}

export default PolicyService
export {
  parseConfigText,
  parseYamlSubset,
  readConfigFile,
} from './config.js'
export type { PersistedPolicyState } from './config.js'
export {
  authoredPolicyConfigCandidates,
  authoredToolsConfigCandidates,
  collectForbiddenSamples,
  findFirstExisting,
  listAvailablePrompts,
  loadPromptForReload,
  policyStatePath,
  promptCandidates,
  readPolicyState,
  writePolicyStateAtomic,
} from './config.js'
