import { existsSync } from 'node:fs'
import type { Context } from 'cordis'
import {
  AntibodyError,
  CASE_STATUSES,
  FIXED_TOOL_ALLOWLIST,
  PROFILE_NAME_LIST,
  isProfileName,
  statusSchema,
  validatePolicy,
  type PolicySnapshot,
  type StatusReport,
} from '@antibody/core'
import { LATEST_SCHEMA_VERSION, dbPathForDataDir, openStore, resolveDataDir, type Store } from '@antibody/store'
import { readPolicyState, type PersistedPolicyState } from '@antibody/policy'
import { BUILTIN_TOOL_DEFINITIONS, type ToolDescriptor } from '@antibody/tools'
import type {} from '@antibody/cases'
import type {} from '@antibody/llm'
import type {} from '@antibody/memory'
import { probeCollectorCapabilities } from '@antibody/source'
import type {} from '@antibody/store'
import type {} from '@antibody/triage'
import { readHealthFile } from './uds.js'

export interface AgentIdentity {
  state: StatusReport['agent']['state']
  pid: number | null
}

function openReadStore(dataDir: string): Store | null {
  if (!existsSync(dbPathForDataDir(dataDir))) return null
  return openStore({ dataDir, readOnly: true })
}

function latestEventTs(store: Store): string | null {
  try {
    const result = store.queryEvents({ order: 'desc', limit: 1 })
    return result.events[0]?.ts ?? null
  } catch {
    return null
  }
}

function profilePlaceholderSource(profile: StatusReport['agent']['profile'], eventsTotal: number, lastEventAt: string | null): StatusReport['sources'][number] {
  if (profile === 'live') {
    return {
      name: 'live',
      state: 'unavailable',
      reason: 'collector_unavailable',
      events_total: eventsTotal,
      events_lost: 0,
      last_event_at: lastEventAt,
    }
  }
  return {
    name: profile === 'replay' ? 'replay' : 'fake',
    state: 'available',
    reason: null,
    events_total: eventsTotal,
    events_lost: 0,
    last_event_at: lastEventAt,
  }
}

/** Aggregate one `antibody.status.v1` from the live Cordis service graph. */
export async function collectStatusReport(ctx: Context, agent: AgentIdentity): Promise<StatusReport> {
  const policy = ctx.policy.get()
  const dataDir = resolveDataDir(policy?.data_dir)
  const store = ctx.store
  const storeDescription = store.describe()

  const caseRows = store.listCases(undefined, 100_000)
  const caseCounts = Object.fromEntries(CASE_STATUSES.map((status) => [status, 0])) as Record<
    (typeof CASE_STATUSES)[number],
    number
  >
  for (const row of caseRows) {
    if ((CASE_STATUSES as readonly string[]).includes(row.status)) {
      caseCounts[row.status as (typeof CASE_STATUSES)[number]] += 1
    }
  }

  const analysisRows = store.listAnalyses(undefined, 100_000)
  let ai = 0
  let degradedFallback = 0
  let memorySuppression = 0
  let budgetExhausted = 0
  for (const row of analysisRows) {
    if (row.analysis_origin === 'ai') ai += 1
    else if (row.analysis_origin === 'degraded_fallback') {
      degradedFallback += 1
      const record = row.record
      if (
        typeof record === 'object' &&
        record !== null &&
        (record as Record<string, unknown>).degraded_reason === 'budget_exhausted'
      ) {
        budgetExhausted += 1
      }
    } else if (row.analysis_origin === 'memory_suppression') memorySuppression += 1
  }

  const healthEntries = ctx.sources.listHealth()
  const dbEventsTotal = store.countEvents()
  const lastEventAt = latestEventTs(store)
  const sources: StatusReport['sources'] = healthEntries.map((entry) => ({
    name: entry.name,
    state: entry.state,
    reason: entry.reason,
    events_total: entry.events_total,
    events_lost: entry.events_lost,
    last_event_at: entry.last_event_at,
  }))
  if (sources.length === 0) {
    const profile = policy?.profile ?? 'replay'
    if (profile === 'live') {
      const probe = probeCollectorCapabilities({ dataDir })
      for (const entry of probe.sources) sources.push({ ...entry })
    } else {
      sources.push(profilePlaceholderSource(profile, dbEventsTotal, lastEventAt))
    }
  }

  const llmStatus = ctx.llm.status()
  const baselineStatus = ctx.cases.baselineStatus()
  const memoryStatus = ctx.memory.status()
  const policyStatus = ctx.policy.status()
  const triageStatus = ctx.triage.status()
  const caseRunStats = (() => {
    try {
      return ctx.cases.getRunStats()
    } catch {
      return { windows_evicted: 0, events_dropped: 0 }
    }
  })()

  const activeBaselineRow = (() => {
    try {
      return store.getBaseline(baselineStatus.baseline_id ?? '')
    } catch {
      return null
    }
  })()
  const baselineGeneration = activeBaselineRow?.active ? activeBaselineRow.version : baselineStatus.generation

  const runtimeError =
    (ctx as unknown as { control?: { getLastRuntimeError?: () => string | null } }).control?.getLastRuntimeError?.() ??
    null
  const degradedReasons: string[] = []
  const pushReason = (reason: string) => {
    if (reason.length > 0 && !degradedReasons.includes(reason)) degradedReasons.push(reason)
  }
  if (runtimeError !== null) pushReason(`runtime:${runtimeError}`)
  for (const source of sources) {
    if (source.state === 'degraded' || source.state === 'unavailable') {
      pushReason(`source:${source.name}:${source.state}${source.reason ? `:${source.reason}` : ''}`)
    }
  }
  if (llmStatus.state !== 'available') {
    pushReason(`llm:${llmStatus.state}${llmStatus.reason ? `:${llmStatus.reason}` : ''}`)
  }
  if (policyStatus.last_error) pushReason(`policy:${policyStatus.last_error}`)
  if (baselineStatus.last_error) pushReason(`baseline:${baselineStatus.last_error}`)
  if (!storeDescription.ok || storeDescription.schema_version !== LATEST_SCHEMA_VERSION) {
    pushReason(`store:${storeDescription.ok ? 'available' : 'unavailable'}:schema_version=${storeDescription.schema_version}`)
  }

  const report: StatusReport = {
    schema: 'antibody.status.v1',
    agent: {
      state: agent.state,
      pid: agent.state === 'stopped' ? null : agent.pid,
      profile: policy?.profile ?? 'replay',
      data_dir: dataDir,
    },
    mode: policy?.mode ?? 'detect',
    response_mode: policy?.response_mode ?? 'notify',
    degraded: degradedReasons.length > 0,
    degraded_reasons: degradedReasons,
    sources,
    llm: {
      state: llmStatus.state,
      reason: llmStatus.reason,
      endpoint: typeof llmStatus.endpoint === 'string' && llmStatus.endpoint.length > 0 ? llmStatus.endpoint : '(unset)',
      model: llmStatus.model,
      adapter: typeof llmStatus.adapter === 'string' && llmStatus.adapter.length > 0 ? llmStatus.adapter : 'none',
      prompt_version: llmStatus.prompt_version || policy?.prompt_version || 'unknown',
      tools_version: llmStatus.tools_version || 'tools-pending',
      requests: llmStatus.requests,
      failures: llmStatus.failures,
      consecutive_failures: llmStatus.consecutive_failures,
      circuit_open: llmStatus.circuit_open,
      tokens_in: llmStatus.tokens_in,
      tokens_out: llmStatus.tokens_out,
      cassette_hits: llmStatus.cassette_hits,
      cassette_misses: llmStatus.cassette_misses,
      last_error: llmStatus.last_error,
      last_latency_ms: llmStatus.last_latency_ms,
    },
    cases: caseCounts,
    analyses: {
      total: analysisRows.length,
      ai,
      degraded_fallback: degradedFallback,
      memory_suppression: memorySuppression,
      budget_exhausted: budgetExhausted,
    },
    baseline: {
      baseline_id: baselineStatus.baseline_id,
      generation: baselineGeneration,
      last_error: baselineStatus.last_error,
    },
    memory: {
      items: memoryStatus.items,
      suppressions: memoryStatus.suppressions,
      precedents: memoryStatus.precedents,
      generation: memoryStatus.generation,
    },
    policy: {
      generation: policyStatus.generation,
      config_generation: policyStatus.config_generation,
      block_enabled: policyStatus.block_enabled,
      block_min_severity: policyStatus.block_min_severity,
      block_min_confidence: policyStatus.block_min_confidence,
      last_error: policyStatus.last_error,
    },
    store: {
      driver: storeDescription.driver,
      path: storeDescription.path,
      schema_version: storeDescription.schema_version,
      ok: storeDescription.ok,
    },
    pipeline: {
      ingest_queue_depth: 0,
      triage_queue_depth: triageStatus.queued,
      events_dropped:
        sources.reduce((sum, source) => sum + source.events_lost, 0) +
        (caseRunStats.events_dropped ?? 0),
      cases_dropped: caseRunStats.windows_evicted ?? 0,
      case_build_latency_p95_ms: 0,
    },
    runtime: { last_error: runtimeError },
  }

  const finalReport = await ctx.waterfall('status/collect', report, () => report)
  return finalReport
}

// ---------------------------------------------------------------------------
// Offline reads (no Agent required): DB / health.json / persisted policy state
// ---------------------------------------------------------------------------

export interface OfflinePolicyInfo {
  policy: PolicySnapshot
  generation: number
  config_generation: number
  last_error: string | null
}

export function offlinePolicyInfo(
  dataDirRaw?: string,
  options: { profile?: string } = {},
): OfflinePolicyInfo {
  const dataDir = resolveDataDir(dataDirRaw)
  let persisted: PersistedPolicyState | null = null
  try {
    persisted = readPolicyState(dataDir)
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    const profile = options.profile && isProfileName(options.profile) ? options.profile : 'replay'
    const policy = validatePolicy({ profile, data_dir: dataDir })
    return { policy, generation: 0, config_generation: 0, last_error: message }
  }
  if (persisted) {
    try {
      const policy = validatePolicy(persisted.policy)
      return {
        policy,
        generation: persisted.generation,
        config_generation: persisted.config_generation,
        last_error: null,
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      const profile = options.profile && isProfileName(options.profile) ? options.profile : 'replay'
      const policy = validatePolicy({ profile, data_dir: dataDir })
      return { policy, generation: 0, config_generation: 0, last_error: message }
    }
  }
  if (options.profile !== undefined && !isProfileName(options.profile)) {
    throw new AntibodyError('E_CONFIG_INVALID', `unknown profile: ${options.profile} (expected ${PROFILE_NAME_LIST.join('|')})`)
  }
  const profile = options.profile !== undefined ? options.profile : 'replay'
  const policy = validatePolicy({ profile, data_dir: dataDir })
  return { policy, generation: 0, config_generation: 0, last_error: null }
}

/** Build a schema-valid `antibody.status.v1` without a running agent (DB + health.json). */
export function offlineStatusReport(options: { dataDir?: string; profile?: string } = {}): StatusReport {
  const dataDir = resolveDataDir(options.dataDir)
  const healthRaw = readHealthFile(dataDir)
  if (healthRaw !== null && options.profile === undefined) {
    const parsed = statusSchema.safeParse(healthRaw)
    if (parsed.success) {
      const report: StatusReport = {
        ...parsed.data,
        agent: {
          ...parsed.data.agent,
          state: 'stopped',
          pid: null,
        },
      }
      return report
    }
  }

  let profile: StatusReport['agent']['profile'] =
    options.profile !== undefined && isProfileName(options.profile)
      ? options.profile
      : 'replay'
  let policyInfo: OfflinePolicyInfo | null = null
  try {
    policyInfo = offlinePolicyInfo(dataDir, options.profile !== undefined ? { profile: options.profile } : {})
    if (options.profile === undefined) profile = policyInfo.policy.profile
  } catch {
    policyInfo = null
  }
  let policy: PolicySnapshot
  if (policyInfo) {
    policy = policyInfo.policy
  } else {
    policy = validatePolicy({ profile, data_dir: dataDir })
  }

  const store = openReadStore(dataDir)
  let storeDescription: StatusReport['store'] = {
    driver: 'sqlite',
    path: dbPathForDataDir(dataDir),
    schema_version: 0,
    ok: false,
  }
  let eventsTotal = 0
  let lastEventAt: string | null = null
  let caseCounts = Object.fromEntries(CASE_STATUSES.map((status) => [status, 0])) as Record<
    (typeof CASE_STATUSES)[number],
    number
  >
  let analyses = { total: 0, ai: 0, degraded_fallback: 0, memory_suppression: 0, budget_exhausted: 0 }
  let baseline: StatusReport['baseline'] = { baseline_id: null, generation: 0, last_error: null }
  let memory: StatusReport['memory'] = { items: 0, suppressions: 0, precedents: 0, generation: 0 }
  if (store) {
    try {
      const described = store.describe()
      storeDescription = {
        driver: described.driver,
        path: described.path,
        schema_version: described.schema_version,
        ok: described.ok,
      }
      eventsTotal = store.countEvents()
      lastEventAt = latestEventTs(store)
      const cases = store.listCases(undefined, 100_000)
      for (const row of cases) {
        if ((CASE_STATUSES as readonly string[]).includes(row.status)) {
          caseCounts[row.status as (typeof CASE_STATUSES)[number]] += 1
        }
      }
      const analysisRows = store.listAnalyses(undefined, 100_000)
      let ai = 0
      let degradedFallback = 0
      let memorySuppression = 0
      let budgetExhausted = 0
      for (const row of analysisRows) {
        if (row.analysis_origin === 'ai') ai += 1
        else if (row.analysis_origin === 'degraded_fallback') {
          degradedFallback += 1
          const record = row.record
          if (
            typeof record === 'object' &&
            record !== null &&
            (record as Record<string, unknown>).degraded_reason === 'budget_exhausted'
          ) {
            budgetExhausted += 1
          }
        } else if (row.analysis_origin === 'memory_suppression') memorySuppression += 1
      }
      analyses = {
        total: analysisRows.length,
        ai,
        degraded_fallback: degradedFallback,
        memory_suppression: memorySuppression,
        budget_exhausted: budgetExhausted,
      }
      const baselines = store.listBaselines()
      const active = baselines.find((row) => row.active) ?? null
      baseline = {
        baseline_id: active?.baseline_id ?? null,
        generation: active?.version ?? 0,
        last_error: null,
      }
      const memoryRows = store.listMemoryItems(undefined, 1_000_000)
      let maxGen = 0
      let items = 0
      let suppressions = 0
      let precedents = 0
      for (const row of memoryRows) {
        if (Number.isFinite(row.generation) && row.generation > maxGen) maxGen = row.generation
        if (!row.active) continue
        items += 1
        if (row.type === 'suppression') suppressions += 1
        if (row.type === 'precedent') precedents += 1
      }
      memory = { items, suppressions, precedents, generation: maxGen }
    } finally {
      store.close()
    }
  }

  let sources: StatusReport['sources']
  if (profile === 'live') {
    sources = probeCollectorCapabilities({ dataDir }).sources.map((entry) => ({ ...entry }))
  } else {
    sources = [profilePlaceholderSource(profile, eventsTotal, lastEventAt)]
  }
  const degradedReasons: string[] = []
  if (!storeDescription.ok || storeDescription.schema_version !== LATEST_SCHEMA_VERSION) {
    degradedReasons.push(`store:${storeDescription.ok ? 'available' : 'unavailable'}:schema_version=${storeDescription.schema_version}`)
  }
  for (const source of sources) {
    if (source.state === 'degraded' || source.state === 'unavailable') {
      const reason = `source:${source.name}:${source.state}${source.reason ? `:${source.reason}` : ''}`
      if (!degradedReasons.includes(reason)) degradedReasons.push(reason)
    }
  }
  if (policyInfo?.last_error) degradedReasons.push(`policy:${policyInfo.last_error}`)

  const healthLlm =
    healthRaw !== null && typeof healthRaw === 'object' && healthRaw !== null && !Array.isArray(healthRaw)
      ? (healthRaw as Record<string, any>).llm
      : null

  const report: StatusReport = {
    schema: 'antibody.status.v1',
    agent: {
      state: 'stopped',
      pid: null,
      profile,
      data_dir: dataDir,
    },
    mode: policy.mode,
    response_mode: policy.response_mode,
    degraded: degradedReasons.length > 0,
    degraded_reasons: degradedReasons,
    sources,
    llm: {
      state: 'unavailable',
      reason: 'agent_not_running',
      endpoint: policy.llm.base_url,
      model: policy.llm.model,
      adapter: policy.seams.llm_adapter,
      prompt_version: policy.prompt_version,
      tools_version:
        typeof healthLlm?.tools_version === 'string' && healthLlm.tools_version.length > 0
          ? healthLlm.tools_version
          : 'tools-unavailable',
      requests: 0,
      failures: 0,
      consecutive_failures: 0,
      circuit_open: false,
      tokens_in: 0,
      tokens_out: 0,
      cassette_hits: 0,
      cassette_misses: 0,
      last_error: null,
      last_latency_ms: null,
    },
    cases: caseCounts,
    analyses,
    baseline,
    memory,
    policy: {
      generation: policyInfo?.generation ?? 0,
      config_generation: policyInfo?.config_generation ?? 0,
      block_enabled: policy.block.enabled,
      block_min_severity: policy.block.min_severity,
      block_min_confidence: policy.block.min_confidence,
      last_error: policyInfo?.last_error ?? null,
    },
    store: storeDescription,
    pipeline: {
      ingest_queue_depth: 0,
      triage_queue_depth: caseCounts.queued,
      events_dropped: 0,
      cases_dropped: 0,
      case_build_latency_p95_ms: 0,
    },
    runtime: { last_error: null },
  }
  // Ensure the offline report is always a valid status.v1 document.
  const checked = statusSchema.safeParse(report)
  return checked.success ? checked.data : report
}

export interface DoctorCheck {
  name: string
  state: 'available' | 'degraded' | 'unavailable'
  detail?: string
  reason?: string | null
}

export interface DoctorResult {
  ok: boolean
  degraded: boolean
  reasons: string[]
  profile: StatusReport['agent']['profile']
  data_dir: string
  store: StatusReport['store']
  events_total: number
  checks: DoctorCheck[]
  status?: StatusReport
}

function mapSourceState(state: StatusReport['sources'][number]['state']): DoctorCheck['state'] {
  if (state === 'available' || state === 'disabled') return 'available'
  if (state === 'degraded') return 'degraded'
  return 'unavailable'
}

export function buildDoctorFromStatus(status: StatusReport): DoctorResult {
  const checks: DoctorCheck[] = []
  const storeOk = status.store.ok && status.store.schema_version === LATEST_SCHEMA_VERSION
  checks.push({
    name: 'store',
    state: storeOk ? 'available' : 'degraded',
    detail: `driver=${status.store.driver} schema_version=${status.store.schema_version} path=${status.store.path ?? ':memory:'}`,
  })
  for (const source of status.sources) {
    checks.push({
      name: `source:${source.name}`,
      state: mapSourceState(source.state),
      detail: `events_total=${source.events_total} events_lost=${source.events_lost}`,
      ...(source.reason ? { reason: source.reason } : {}),
    })
  }
  checks.push({
    name: 'llm',
    state: status.llm.state,
    detail: `adapter=${status.llm.adapter} endpoint=${status.llm.endpoint} model=${status.llm.model ?? 'null'} prompt_version=${status.llm.prompt_version} tools_version=${status.llm.tools_version}`,
    ...(status.llm.reason ? { reason: status.llm.reason } : {}),
  })
  checks.push({
    name: 'policy',
    state: status.policy.last_error ? 'degraded' : 'available',
    detail: `generation=${status.policy.generation} config_generation=${status.policy.config_generation} response_mode=${status.response_mode}`,
    ...(status.policy.last_error ? { reason: status.policy.last_error } : {}),
  })
  checks.push({
    name: 'baseline',
    state: status.baseline.last_error ? 'degraded' : 'available',
    detail: `baseline_id=${status.baseline.baseline_id ?? 'none'} generation=${status.baseline.generation}`,
    ...(status.baseline.last_error ? { reason: status.baseline.last_error } : {}),
  })
  checks.push({
    name: 'memory',
    state: 'available',
    detail: `items=${status.memory.items} suppressions=${status.memory.suppressions} precedents=${status.memory.precedents} generation=${status.memory.generation}`,
  })
  const reasons = [...status.degraded_reasons]
  if (reasons.length === 0 && status.degraded) {
    for (const check of checks) {
      if (check.state !== 'available') reasons.push(`${check.name}:${check.state}${check.reason ? `:${check.reason}` : ''}`)
    }
  }
  return {
    ok: !status.degraded,
    degraded: status.degraded,
    reasons,
    profile: status.agent.profile,
    data_dir: status.agent.data_dir,
    store: status.store,
    events_total: status.sources.reduce((sum, source) => sum + source.events_total, 0),
    checks,
    status,
  }
}

export interface OfflineToolsList {
  tools: ToolDescriptor[]
  tools_version: string
  prompt_version: string
  data_dir: string
}

export function offlineToolsList(dataDirRaw?: string, profile?: string): OfflineToolsList {
  const dataDir = resolveDataDir(dataDirRaw)
  const info = offlinePolicyInfo(dataDir, profile !== undefined ? { profile } : {})
  const policy = info.policy
  const known = new Map(BUILTIN_TOOL_DEFINITIONS.map((definition) => [definition.name, definition]))
  const tools: ToolDescriptor[] = FIXED_TOOL_ALLOWLIST.map((name) => {
    const definition = known.get(name)
    return {
      name,
      version: definition?.version ?? 'v1',
      description: definition?.description ?? '',
      readOnly: true,
      enabled: policy.tools.enabled.includes(name),
      parameters: definition ? (structuredClone(definition.parameters) as Record<string, unknown>) : { type: 'object' },
    }
  })
  const healthRaw = readHealthFile(dataDir)
  const llm =
    healthRaw !== null && typeof healthRaw === 'object' && !Array.isArray(healthRaw)
      ? (healthRaw as Record<string, any>).llm
      : null
  return {
    tools,
    tools_version:
      typeof llm?.tools_version === 'string' && llm.tools_version.length > 0 ? llm.tools_version : 'tools-unavailable',
    prompt_version: policy.prompt_version,
    data_dir: dataDir,
  }
}

export function isKnownProfile(value: string): boolean {
  return (PROFILE_NAME_LIST as readonly string[]).includes(value)
}

export function offlineConfigEvents(
  dataDirRaw: string | undefined,
  limit = 100,
): { events: ReturnType<Store['listConfigEvents']>; total: number; limit: number; data_dir: string } {
  const dataDir = resolveDataDir(dataDirRaw)
  const store = openReadStore(dataDir)
  if (!store) return { events: [], total: 0, limit, data_dir: dataDir }
  try {
    const events = store.listConfigEvents(limit)
    return { events, total: events.length, limit, data_dir: dataDir }
  } finally {
    store.close()
  }
}

export function resolveProfileOrThrow(value: string | undefined): StatusReport['agent']['profile'] | undefined {
  if (value === undefined) return undefined
  if (!isProfileName(value)) {
    throw new AntibodyError('E_CONFIG_INVALID', `unknown profile: ${value} (expected ${PROFILE_NAME_LIST.join('|')})`)
  }
  return value
}
