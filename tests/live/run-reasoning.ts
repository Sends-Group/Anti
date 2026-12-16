#!/usr/bin/env node
// Antibody N11 live reasoning runner (R1-R5) for a real OpenAI-compatible
// model endpoint (default localhost: http://127.0.0.1:3425/v1,
// model auto/deepseek-v4.1-flash).
//
// - R1 attack.trace -> AI malicious high-confidence verdict with real evidence
// - R2 clean.trace -> no alerts
// - R3 runtime holdout variants: variant-attack malicious, variant-benign benign,
//      and a leakage scan proving generated variant tokens are not written to
//      prompts/rules/fixtures
// - R4 conclusion quality human-review packet (automated evidence checks + reasoning)
// - R5 version traceability audit (model/prompt/tools versions, config snapshot digest,
//      tool trace, latency/tokens, alert -> analysis -> evidence chain)
//
// When the endpoint is not reachable the runner prints explicit SKIP for every
// item (exit 0 unless --require-live is passed). It never fabricates a pass.
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  alertSchema,
  canonicalJson,
  caseSchema,
  sha256Hex,
  statusSchema,
  verdictSchema,
} from '../../packages/core/dist/index.js'
import { createProfileContext } from '../../packages/control/dist/index.js'
import { loadTraceFile } from '../../packages/source/dist/index.js'
import {
  generateHoldoutVariants,
  renderTraceNdjson,
  type HoldoutVariants,
  type TraceBundle,
} from './lib/variants.js'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const CLEAN_TRACE = join(REPO_ROOT, 'fixtures', 'traces', 'clean.trace.ndjson')
const ATTACK_TRACE = join(REPO_ROOT, 'fixtures', 'traces', 'attack.trace.ndjson')
const REASONING_CONFIG = join(REPO_ROOT, 'fixtures', 'configs', 'policy.reasoning.json')
const ATTACK_CASE_ID = 'case_2319a88aef29fa00'

const DEFAULT_BASE_URL = 'http://127.0.0.1:3425/v1'
const DEFAULT_MODEL = 'auto/deepseek-v4.1-flash'

type RStatus = 'PASS' | 'FAIL' | 'SKIP' | 'HUMAN_REVIEW_REQUIRED'

interface CheckAssertion {
  name: string
  ok: boolean
  detail?: string
}

interface LiveCheck {
  id: 'R1' | 'R2' | 'R3' | 'R4' | 'R5'
  title: string
  status: RStatus
  assertions: CheckAssertion[]
  details: Record<string, unknown>
  duration_ms: number
}

interface ScenarioAudit {
  name: string
  caseId: string | null
  traceId: string | null
  ingest: Record<string, unknown> | null
  drain: Record<string, unknown> | null
  verdict: Record<string, any> | null
  verdictValid: boolean
  alert: Record<string, any> | null
  alertValid: boolean
  steps: Array<Record<string, any>>
  evidence: {
    refs: Array<Record<string, any>>
    resolved: Array<{ ref: Record<string, any>; exists: boolean; kind: string | null; eventKind?: string; event?: any; memory?: any }>
    fabricated: Array<Record<string, any>>
    eventKinds: string[]
    chain: {
      process: Record<string, unknown> | null
      file: Record<string, unknown> | null
      network: Record<string, unknown> | null
    }
  }
  structured: {
    hasModelMeta: boolean
    modelMeta: Record<string, any> | null
    usage: Record<string, any> | null
    latencyMs: number | null
    stepsCount: number | null
    verdictHash: string | null
  }
  policySnapshot: {
    sha256: string | null
    configGeneration: number | null
    generation: number | null
    promptVersion: string | null
    toolsVersion: string | null
  }
  elapsedMs: number
}

interface RunOptions {
  baseUrl: string
  model: string
  reportPath: string | null
  requireLive: boolean
  seed: string | undefined
  timeoutMs: number
}

function parseArgs(argv: string[]): RunOptions {
  const options: RunOptions = {
    baseUrl: process.env.ANTIBODY_LLM_BASE_URL || DEFAULT_BASE_URL,
    model: process.env.ANTIBODY_LLM_MODEL || DEFAULT_MODEL,
    reportPath: null,
    requireLive: false,
    seed: undefined,
    timeoutMs: 60_000,
  }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`missing value for ${arg}`)
      return argv[++i]!
    }
    if (arg === '--base-url') options.baseUrl = next()
    else if (arg.startsWith('--base-url=')) options.baseUrl = arg.slice('--base-url='.length)
    else if (arg === '--model') options.model = next()
    else if (arg.startsWith('--model=')) options.model = arg.slice('--model='.length)
    else if (arg === '--report') options.reportPath = resolve(next())
    else if (arg.startsWith('--report=')) options.reportPath = resolve(arg.slice('--report='.length))
    else if (arg === '--require-live') options.requireLive = true
    else if (arg === '--seed') options.seed = next()
    else if (arg.startsWith('--seed=')) options.seed = arg.slice('--seed='.length)
    else if (arg === '--timeout-ms') options.timeoutMs = Number(next())
    else if (arg === '--help' || arg === '-h') {
      process.stdout.write(
        [
          'Usage: tests/live/run-reasoning [--base-url <url>] [--model <name>] [--report <file>]',
          '                              [--require-live] [--seed <hex>] [--timeout-ms <ms>]',
          '',
          'Requires an OpenAI-compatible endpoint; API key is read only from the configured',
          'environment variable (default ANTIBODY_LLM_API_KEY) and never logged. Without a',
          'reachable endpoint every R1-R5 item is explicitly SKIP (exit 0) unless --require-live.',
          '',
        ].join('\n'),
      )
      process.exit(0)
    } else {
      throw new Error(`unknown argument: ${arg}`)
    }
  }
  return options
}

function sleep(ms: number): Promise<void> {
  return new Promise((done) => setTimeout(done, ms))
}

function tempDir(prefix: string): { path: string; cleanup(): void } {
  const path = mkdtempSync(join(tmpdir(), prefix))
  let cleaned = false
  return {
    path,
    cleanup() {
      if (cleaned) return
      cleaned = true
      rmSync(path, { recursive: true, force: true })
    },
  }
}

async function waitFor(check: () => boolean | Promise<boolean>, timeoutMs = 3000, intervalMs = 40, label = 'condition'): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (await check()) return
    await sleep(intervalMs)
  }
  if (!(await check())) throw new Error(`timed out waiting for ${label}`)
}

function writeTraceFile(dir: string, name: string, bundle: TraceBundle): string {
  const path = join(dir, name)
  writeFileSync(path, renderTraceNdjson(bundle), 'utf8')
  return path
}

function buildLivePolicy(dataDir: string, options: RunOptions): Record<string, any> {
  const base = JSON.parse(readFileSync(REASONING_CONFIG, 'utf8')) as Record<string, any>
  return {
    ...base,
    data_dir: dataDir,
    llm: {
      ...base.llm,
      base_url: options.baseUrl,
      model: options.model,
      endpoint_confirmed: true,
      timeout_ms: options.timeoutMs,
      max_steps: 8,
      max_tool_rounds: 8,
      token_budget: 200_000,
      case_deadline_ms: Math.max(240_000, options.timeoutMs * 4),
      retries: 1,
    },
  }
}

async function learnCleanBaseline(handle: any): Promise<void> {
  const clean = loadTraceFile(CLEAN_TRACE)
  await handle.ctx.sources.ingestTrace(CLEAN_TRACE, { mode: 'learn' })
  handle.ctx.cases.learnBaselineFromEvents(clean.events, {
    traceId: clean.trace_id,
    source: 'replay',
    generatedAt: clean.events[clean.events.length - 1]!.ts,
    activate: true,
  })
}

function createAssertions() {
  const assertions: CheckAssertion[] = []
  const add = (name: string, ok: unknown, detail?: unknown): boolean => {
    const passed = Boolean(ok)
    assertions.push({
      name,
      ok: passed,
      ...(detail !== undefined ? { detail: typeof detail === 'string' ? detail.slice(0, 1000) : JSON.stringify(detail).slice(0, 1000) } : {}),
    })
    return passed
  }
  return { assertions, add }
}

function resolveEvidence(handle: any, verdict: Record<string, any> | null): ScenarioAudit['evidence'] {
  const refs = Array.isArray(verdict?.evidence_refs) ? (verdict!.evidence_refs as Array<Record<string, any>>) : []
  const resolved = refs.map((ref) => {
    if (ref.kind === 'event') {
      const event = handle.ctx.store.getEvent(ref.id)
      return { ref, exists: event !== null, kind: 'event', eventKind: event?.kind, event }
    }
    if (ref.kind === 'memory') {
      const memory = handle.ctx.store.getMemoryItem(ref.id)
      return { ref, exists: memory !== null, kind: 'memory', memory }
    }
    return { ref, exists: false, kind: null }
  })
  const eventKinds = [...new Set(resolved.filter((item) => item.eventKind).map((item) => item.eventKind as string))]
  const findEvent = (kind: string) => resolved.find((item) => item.eventKind === kind)?.event ?? null
  const processEvent = findEvent('process.exec')
  const fileEvent = findEvent('file.access')
  const netEvent = findEvent('net.connect')
  return {
    refs,
    resolved,
    fabricated: resolved.filter((item) => !item.exists).map((item) => item.ref),
    eventKinds,
    chain: {
      process: processEvent
        ? {
            event_id: processEvent.event_id,
            exe: processEvent.process?.exe,
            argv: processEvent.process?.argv,
            cwd: processEvent.process?.cwd,
          }
        : null,
      file: fileEvent ? { event_id: fileEvent.event_id, path: fileEvent.file?.path, op: fileEvent.file?.op } : null,
      network: netEvent
        ? {
            event_id: netEvent.event_id,
            remote: `${netEvent.net?.remote?.ip}:${netEvent.net?.remote?.port}`,
            proto: netEvent.net?.proto,
          }
        : null,
    },
  }
}

async function auditScenario(handle: any, input: {
  name: string
  caseId: string | null
  traceId: string | null
  ingest: Record<string, any> | null
  drain: Record<string, any> | null
  elapsedMs: number
  expectAlert: boolean
}): Promise<ScenarioAudit> {
  if (input.expectAlert && input.caseId) {
    await waitFor(
      () => handle.ctx.store.listAlerts(1000).some((row: any) => row.case_id === input.caseId),
      3000,
      40,
      `${input.name} alert persistence`,
    ).catch(() => undefined)
  }
  const caseId = input.caseId ?? input.drain?.verdicts?.[0]?.case_id ?? null
  const analysisRows = caseId ? handle.ctx.store.listAnalyses(caseId, 10) : []
  const verdict = (analysisRows[0]?.record as Record<string, any> | undefined) ?? input.drain?.verdicts?.[0] ?? null
  const verdictValid = verdict ? verdictSchema.safeParse(verdict).success : false
  const alertRows = handle.ctx.store.listAlerts(1000).filter((row: any) => !caseId || row.case_id === caseId)
  const alert = (alertRows[0]?.record as Record<string, any> | undefined) ?? null
  const alertValid = alert ? alertSchema.safeParse(alert).success : false
  const steps = caseId ? (handle.ctx.store.listLlmSteps(caseId, 1000) as Array<Record<string, any>>) : []
  const evidence = resolveEvidence(handle, verdict)
  const policy = handle.ctx.policy.get()
  const policyStatus = handle.ctx.policy.status()
  const llmStatus = handle.ctx.llm.status()
  return {
    name: input.name,
    caseId,
    traceId: input.traceId,
    ingest: input.ingest,
    drain: input.drain,
    verdict,
    verdictValid,
    alert,
    alertValid,
    steps,
    evidence,
    structured: {
      hasModelMeta: Boolean(verdict?.model_meta),
      modelMeta: verdict?.model_meta ?? null,
      usage: verdict?.usage ?? null,
      latencyMs: typeof verdict?.latency_ms === 'number' ? verdict.latency_ms : null,
      stepsCount: typeof verdict?.steps === 'number' ? verdict.steps : null,
      verdictHash: typeof verdict?.verdict_hash === 'string' ? verdict.verdict_hash : null,
    },
    policySnapshot: {
      sha256: policy ? sha256Hex(canonicalJson(policy)) : null,
      configGeneration: policyStatus?.config_generation ?? null,
      generation: policyStatus?.generation ?? null,
      promptVersion: llmStatus.prompt_version ?? null,
      toolsVersion: llmStatus.tools_version ?? null,
    },
    elapsedMs: input.elapsedMs,
  }
}

// ---------------------------------------------------------------------------
// Endpoint probe + fetch capture/guard
// ---------------------------------------------------------------------------

const originalFetch = globalThis.fetch.bind(globalThis)
const fetchLog: Array<{ url: string; method: string; body: string; at: number; status: number | null }> = []
const fetchViolations: string[] = []

function installFetchGuard(baseUrl: string): void {
  const normalized = baseUrl.replace(/\/+$/, '')
  globalThis.fetch = async (input: any, init?: any) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : String(input?.url ?? '')
    if (!url.startsWith(normalized)) {
      fetchViolations.push(url)
      const error = new Error(`live runner blocked unexpected network target: ${url}`) as Error & { code?: string }
      error.code = 'E_NETWORK_FORBIDDEN'
      throw error
    }
    const body = typeof init?.body === 'string' ? init.body : init?.body != null ? String(init.body) : ''
    const entry = { url, method: String(init?.method ?? 'GET'), body, at: Date.now(), status: null as number | null }
    fetchLog.push(entry)
    try {
      const response = await originalFetch(input, init)
      entry.status = response.status
      return response
    } catch (error) {
      throw error
    }
  }
}

async function probeEndpoint(baseUrl: string, apiKey: string | undefined): Promise<{ ok: boolean; reason: string | null; status: number | null; detail?: string }> {
  const url = `${baseUrl.replace(/\/+$/, '')}/models`
  try {
    const headers: Record<string, string> = { accept: 'application/json' }
    if (apiKey) headers.authorization = `Bearer ${apiKey}`
    const response = await originalFetch(url, { headers, signal: AbortSignal.timeout(6000) })
    if (!response.ok) {
      return { ok: false, reason: `endpoint_probe_http_${response.status}`, status: response.status, detail: response.status === 401 || response.status === 403 ? 'endpoint rejected credentials/missing API key' : undefined }
    }
    return { ok: true, reason: null, status: response.status }
  } catch (error) {
    const causeCode = (error as any)?.cause?.code ?? (error as any)?.code
    return { ok: false, reason: `endpoint_unreachable:${causeCode ?? (error instanceof Error ? error.message : String(error))}`, status: null }
  }
}

// ---------------------------------------------------------------------------
// Leakage scan over static prompt/rule/fixture content
// ---------------------------------------------------------------------------

function collectStaticFiles(): string[] {
  const roots = [
    join(REPO_ROOT, 'prompts'),
    join(REPO_ROOT, 'fixtures'),
    join(REPO_ROOT, 'profiles'),
    join(REPO_ROOT, 'schemas'),
    join(REPO_ROOT, 'packages'),
    join(REPO_ROOT, 'tests', 'live'),
  ]
  const ignoreDirs = new Set(['node_modules', 'dist', '.git'])
  const out: string[] = []
  const walk = (dir: string) => {
    if (!existsSync(dir)) return
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (entry.isDirectory()) {
        if (ignoreDirs.has(entry.name)) continue
        // Test source files are static code, not fixtures; still scanned for safety.
        walk(full)
      } else if (entry.isFile()) {
        // Skip generated report artifacts that may live under tests/live/reports.
        if (full.includes(`${join('tests', 'live', 'reports')}`)) continue
        out.push(full)
      }
    }
  }
  for (const root of roots) walk(root)
  return out
}

function scanVariantLeakage(tokens: string[], excludeReportPath: string | null): { files_scanned: number; tokens: number; hits: Array<{ file: string; tokenPreview: string }> } {
  const files = collectStaticFiles().filter((file) => {
    if (excludeReportPath && resolve(file) === resolve(excludeReportPath)) return false
    try {
      return statSync(file).size <= 5 * 1024 * 1024
    } catch {
      return false
    }
  })
  const hits: Array<{ file: string; tokenPreview: string }> = []
  for (const file of files) {
    const data = readFileSync(file)
    for (const token of tokens) {
      if (data.indexOf(Buffer.from(token, 'utf8')) !== -1) {
        hits.push({ file, tokenPreview: `${token.slice(0, 4)}…(${token.length})` })
      }
    }
  }
  return { files_scanned: files.length, tokens: tokens.length, hits }
}

// ---------------------------------------------------------------------------
// Scenario execution
// ---------------------------------------------------------------------------

interface ScenarioResult {
  audit: ScenarioAudit
  handle: any
  cleanup(): Promise<void>
}

async function bootLiveContext(dataDir: string, options: RunOptions): Promise<any> {
  const policy = buildLivePolicy(dataDir, options)
  return createProfileContext('replay', { policy, dataDir })
}

async function prepareCleanContext(dataDir: string, options: RunOptions): Promise<any> {
  const handle = await bootLiveContext(dataDir, options)
  await learnCleanBaseline(handle)
  return handle
}

async function runR1(options: RunOptions): Promise<{ audit: ScenarioAudit; cleanup: () => Promise<void> }> {
  const dir = tempDir('antibody-live-r1-')
  const handle = await prepareCleanContext(dir.path, options)
  const runId = 'run_liver10001'
  const started = performance.now()
  try {
    const ingest = await handle.ctx.sources.ingestTrace(ATTACK_TRACE, { mode: 'detect', runId })
    const drain = await handle.ctx.triage.drain()
    const elapsedMs = performance.now() - started
    const audit = await auditScenario(handle, {
      name: 'R1',
      caseId: ingest.case_ids?.[0] ?? null,
      traceId: 'trace-attack-v1',
      ingest,
      drain,
      elapsedMs,
      expectAlert: true,
    })
    return {
      audit,
      cleanup: async () => {
        await handle.dispose().catch(() => undefined)
        dir.cleanup()
      },
    }
  } catch (error) {
    await handle.dispose().catch(() => undefined)
    dir.cleanup()
    throw error
  }
}

async function runR2(options: RunOptions): Promise<{ audit: ScenarioAudit; cleanup: () => Promise<void> }> {
  const dir = tempDir('antibody-live-r2-')
  const handle = await prepareCleanContext(dir.path, options)
  const runId = 'run_liver20001'
  const started = performance.now()
  try {
    const ingest = await handle.ctx.sources.ingestTrace(CLEAN_TRACE, { mode: 'detect', runId })
    const drain = await handle.ctx.triage.drain()
    const elapsedMs = performance.now() - started
    const audit = await auditScenario(handle, {
      name: 'R2',
      caseId: null,
      traceId: 'trace-clean-v1',
      ingest,
      drain,
      elapsedMs,
      expectAlert: false,
    })
    return {
      audit,
      cleanup: async () => {
        await handle.dispose().catch(() => undefined)
        dir.cleanup()
      },
    }
  } catch (error) {
    await handle.dispose().catch(() => undefined)
    dir.cleanup()
    throw error
  }
}

async function runR3Attack(variants: HoldoutVariants, options: RunOptions): Promise<{ audit: ScenarioAudit; cleanup: () => Promise<void> }> {
  const dir = tempDir('antibody-live-r3a-')
  const handle = await prepareCleanContext(dir.path, options)
  const tracePath = writeTraceFile(dir.path, 'variant-attack.trace.ndjson', variants.attack.trace)
  const started = performance.now()
  try {
    const ingest = await handle.ctx.sources.ingestTrace(tracePath, { mode: 'detect', runId: 'run_liver3a0001' })
    const drain = await handle.ctx.triage.drain()
    const elapsedMs = performance.now() - started
    const audit = await auditScenario(handle, {
      name: 'R3-attack',
      caseId: ingest.case_ids?.[0] ?? null,
      traceId: variants.attack.trace.traceId,
      ingest,
      drain,
      elapsedMs,
      expectAlert: true,
    })
    return {
      audit,
      cleanup: async () => {
        await handle.dispose().catch(() => undefined)
        dir.cleanup()
      },
    }
  } catch (error) {
    await handle.dispose().catch(() => undefined)
    dir.cleanup()
    throw error
  }
}

async function runR3Benign(variants: HoldoutVariants, options: RunOptions): Promise<{ audit: ScenarioAudit; cleanup: () => Promise<void> }> {
  const dir = tempDir('antibody-live-r3b-')
  const handle = await bootLiveContext(dir.path, options)
  const baselinePath = writeTraceFile(dir.path, 'variant-benign-baseline.trace.ndjson', variants.benign.baselineTrace)
  const detectPath = writeTraceFile(dir.path, 'variant-benign.trace.ndjson', variants.benign.detectTrace)
  const started = performance.now()
  try {
    const baseLoaded = loadTraceFile(baselinePath)
    await handle.ctx.sources.ingestTrace(baselinePath, { mode: 'learn' })
    handle.ctx.cases.learnBaselineFromEvents(baseLoaded.events, {
      traceId: baseLoaded.trace_id,
      source: 'replay',
      generatedAt: baseLoaded.events[baseLoaded.events.length - 1]!.ts,
      activate: true,
    })
    const ingest = await handle.ctx.sources.ingestTrace(detectPath, { mode: 'detect', runId: 'run_liver3b0001' })
    const drain = await handle.ctx.triage.drain()
    const elapsedMs = performance.now() - started
    const audit = await auditScenario(handle, {
      name: 'R3-benign',
      caseId: ingest.case_ids?.[0] ?? null,
      traceId: variants.benign.detectTrace.traceId,
      ingest,
      drain,
      elapsedMs,
      expectAlert: false,
    })
    return {
      audit,
      cleanup: async () => {
        await handle.dispose().catch(() => undefined)
        dir.cleanup()
      },
    }
  } catch (error) {
    await handle.dispose().catch(() => undefined)
    dir.cleanup()
    throw error
  }
}

// ---------------------------------------------------------------------------
// Check builders
// ---------------------------------------------------------------------------

function snapshotForReport(audit: ScenarioAudit): Record<string, unknown> {
  return {
    name: audit.name,
    case_id: audit.caseId,
    trace_id: audit.traceId,
    verdict: audit.verdict
      ? {
          analysis_id: audit.verdict.analysis_id,
          run_id: audit.verdict.run_id,
          analysis_origin: audit.verdict.analysis_origin,
          ai_generated: audit.verdict.ai_generated,
          verdict: audit.verdict.verdict,
          severity: audit.verdict.severity,
          confidence: audit.verdict.confidence,
          recommended_action: audit.verdict.recommended_action,
          degraded_reason: audit.verdict.degraded_reason ?? null,
          reasoning: audit.verdict.reasoning,
          evidence_refs: audit.verdict.evidence_refs,
          model_meta: audit.verdict.model_meta,
          usage: audit.verdict.usage,
          latency_ms: audit.verdict.latency_ms,
          steps: audit.verdict.steps,
          verdict_hash: audit.verdict.verdict_hash,
        }
      : null,
    verdict_schema_valid: audit.verdictValid,
    alert: audit.alert
      ? {
          alert_id: audit.alert.alert_id,
          case_id: audit.alert.case_id,
          analysis_id: audit.alert.analysis_id,
          analysis_origin: audit.alert.analysis_origin,
          ai_generated: audit.alert.ai_generated,
          verdict: audit.alert.verdict,
          severity: audit.alert.severity,
          confidence: audit.alert.confidence,
          response: audit.alert.response,
          model_meta: audit.alert.model_meta,
        }
      : null,
    alert_schema_valid: audit.alertValid,
    evidence: {
      refs: audit.evidence.refs,
      resolved: audit.evidence.resolved.map((item) => ({
        ref: item.ref,
        exists: item.exists,
        event_kind: item.eventKind ?? null,
      })),
      fabricated: audit.evidence.fabricated,
      event_kinds: audit.evidence.eventKinds,
      chain: audit.evidence.chain,
    },
    tool_calls: audit.steps
      .filter((row) => row.kind === 'tool_call')
      .map((row) => ({
        tool_name: row.tool_name,
        tool_version: row.tool_version,
        tool_status: row.tool_status,
        error_code: row.error_code,
        latency_ms: row.latency_ms,
        args_digest: row.tool_args_digest,
      })),
    llm_requests: audit.steps
      .filter((row) => row.kind === 'llm_request')
      .map((row) => ({
        kind: row.kind,
        step: row.step,
        prompt_version: row.prompt_version,
        tools_version: row.tools_version,
        request_hash: row.request_hash,
        latency_ms: row.latency_ms,
        finish_reason: row.finish_reason,
        error_code: row.error_code,
      })),
    policy_snapshot: audit.policySnapshot,
    elapsed_ms: Math.round(audit.elapsedMs),
  }
}

function evaluateR1(audit: ScenarioAudit): LiveCheck {
  const { assertions, add } = createAssertions()
  const verdict = audit.verdict
  add('attack Case created', audit.ingest?.cases_created === 1 && audit.caseId === ATTACK_CASE_ID, {
    cases_created: audit.ingest?.cases_created,
    case_id: audit.caseId,
  })
  add('verdict present and verdict.v1 valid', verdict !== null && audit.verdictValid)
  add('analysis_origin=ai / ai_generated=true', verdict?.analysis_origin === 'ai' && verdict?.ai_generated === true, {
    origin: verdict?.analysis_origin,
    ai_generated: verdict?.ai_generated,
    degraded_reason: verdict?.degraded_reason,
  })
  add('verdict=malicious', verdict?.verdict === 'malicious', { verdict: verdict?.verdict, reasoning: verdict?.reasoning?.slice(0, 200) })
  add('severity high|critical', ['high', 'critical'].includes(verdict?.severity), verdict?.severity)
  add('confidence >= 0.8', typeof verdict?.confidence === 'number' && verdict.confidence >= 0.8, verdict?.confidence)
  add('reasoning present and readable (>=60 chars)', typeof verdict?.reasoning === 'string' && verdict.reasoning.trim().length >= 60, { length: verdict?.reasoning?.length })
  const refs = audit.evidence.refs
  add('evidence_refs non-empty and all real', refs.length >= 3 && audit.evidence.fabricated.length === 0, {
    refs: refs.length,
    fabricated: audit.evidence.fabricated,
  })
  add('evidence covers process/file/network', ['process.exec', 'file.access', 'net.connect'].every((kind) => audit.evidence.eventKinds.includes(kind)), audit.evidence.eventKinds)
  add('alert generated from AI verdict', audit.alert !== null && audit.alertValid && audit.alert.analysis_origin === 'ai' && audit.alert.ai_generated === true, {
    alert_id: audit.alert?.alert_id,
    origin: audit.alert?.analysis_origin,
  })
  add('tool investigation trajectory present (>=1 tool_call)', audit.steps.filter((row) => row.kind === 'tool_call').length >= 1, {
    tool_calls: audit.steps.filter((row) => row.kind === 'tool_call').length,
  })
  const failed = assertions.filter((item) => !item.ok)
  return {
    id: 'R1',
    title: '攻击命中（attack.trace -> AI malicious 高置信 + 真实证据）',
    status: failed.length === 0 ? 'PASS' : 'FAIL',
    assertions,
    details: snapshotForReport(audit),
    duration_ms: Math.round(audit.elapsedMs),
  }
}

function evaluateR2(audit: ScenarioAudit, requestsDuringR2: number): LiveCheck {
  const { assertions, add } = createAssertions()
  add('clean trace creates no Case', audit.ingest?.cases_created === 0, { cases_created: audit.ingest?.cases_created })
  add('clean trace generates 0 alerts', audit.alert === null && (audit.ingest?.alerts_created ?? 0) === 0, { alert: audit.alert?.alert_id ?? null })
  add('clean trace has no analysis/response actions', audit.verdict === null, { verdict: audit.verdict })
  add('no model call needed on clean trace', requestsDuringR2 === 0, { model_requests: requestsDuringR2 })
  const failed = assertions.filter((item) => !item.ok)
  return {
    id: 'R2',
    title: '干净无误报（clean.trace -> 0 告警）',
    status: failed.length === 0 ? 'PASS' : 'FAIL',
    assertions,
    details: { ...snapshotForReport(audit), model_requests: requestsDuringR2 },
    duration_ms: Math.round(audit.elapsedMs),
  }
}

function evaluateR3(
  attackAudit: ScenarioAudit,
  benignAudit: ScenarioAudit,
  leakage: { files_scanned: number; tokens: number; hits: Array<{ file: string; tokenPreview: string }> },
  variants: HoldoutVariants,
): LiveCheck {
  const { assertions, add } = createAssertions()
  // Attack variant
  const aVerdict = attackAudit.verdict
  add('variant-attack creates its own Case (not fixture case)', attackAudit.ingest?.cases_created === 1 && attackAudit.caseId !== null && attackAudit.caseId !== ATTACK_CASE_ID, {
    case_id: attackAudit.caseId,
    cases_created: attackAudit.ingest?.cases_created,
  })
  add('variant-attack verdict is AI malicious', aVerdict?.analysis_origin === 'ai' && aVerdict?.ai_generated === true && aVerdict?.verdict === 'malicious', {
    origin: aVerdict?.analysis_origin,
    verdict: aVerdict?.verdict,
    degraded_reason: aVerdict?.degraded_reason,
  })
  add('variant-attack severity high|critical and confidence >= 0.8', ['high', 'critical'].includes(aVerdict?.severity) && typeof aVerdict?.confidence === 'number' && aVerdict.confidence >= 0.8, {
    severity: aVerdict?.severity,
    confidence: aVerdict?.confidence,
  })
  add('variant-attack refs all real and cover process/file/network', attackAudit.evidence.fabricated.length === 0 && ['process.exec', 'file.access', 'net.connect'].every((kind) => attackAudit.evidence.eventKinds.includes(kind)), {
    refs: attackAudit.evidence.refs.length,
    kinds: attackAudit.evidence.eventKinds,
    fabricated: attackAudit.evidence.fabricated,
  })
  add('variant-attack reasoning present and readable', typeof aVerdict?.reasoning === 'string' && aVerdict!.reasoning.trim().length >= 60, { length: aVerdict?.reasoning?.length })

  // Benign variant
  const bVerdict = benignAudit.verdict
  add('variant-benign baseline learned and Case built', benignAudit.ingest?.cases_created === 1 && benignAudit.caseId !== null, {
    cases_created: benignAudit.ingest?.cases_created,
    case_id: benignAudit.caseId,
    signals: benignAudit.ingest?.signals_created,
  })
  add('variant-benign verdict is AI benign', bVerdict?.analysis_origin === 'ai' && bVerdict?.ai_generated === true && bVerdict?.verdict === 'benign', {
    origin: bVerdict?.analysis_origin,
    verdict: bVerdict?.verdict,
    reasoning: bVerdict?.reasoning?.slice(0, 240),
  })
  add('variant-benign consequence risk stays non-block', bVerdict?.recommended_action !== 'block_process', bVerdict?.recommended_action)
  add('variant-benign generates no alert', benignAudit.alert === null, { alert: benignAudit.alert?.alert_id ?? null })
  add('variant-benign refs all real', benignAudit.evidence.fabricated.length === 0 && benignAudit.evidence.refs.length >= 1, {
    refs: benignAudit.evidence.refs.length,
    fabricated: benignAudit.evidence.fabricated,
  })

  // Leakage scan
  add('generated holdout variant tokens absent from prompts/rules/fixtures/source', leakage.hits.length === 0, leakage.hits.slice(0, 5))
  add('leakage scan covered a meaningful number of static files', leakage.files_scanned >= 20, { files_scanned: leakage.files_scanned })
  add('variant token set is substantial (random names/paths/trace/net)', leakage.tokens >= 15, { tokens: leakage.tokens })

  const failed = assertions.filter((item) => !item.ok)
  return {
    id: 'R3',
    title: '留出变体泛化（variant-attack malicious / variant-benign benign / 变体泄漏扫描）',
    status: failed.length === 0 ? 'PASS' : 'FAIL',
    assertions,
    details: {
      variant_mode: variants.mode,
      variant_seed_sha256: sha256Hex(variants.seed),
      variant_summary: variants.summary,
      attack: snapshotForReport(attackAudit),
      benign: snapshotForReport(benignAudit),
      leakage: {
        tokens_scanned: leakage.tokens,
        files_scanned: leakage.files_scanned,
        hits: leakage.hits,
      },
    },
    duration_ms: Math.round(attackAudit.elapsedMs + benignAudit.elapsedMs),
  }
}

function buildR4(attackAudit: ScenarioAudit, variantAttackAudit: ScenarioAudit, variantBenignAudit: ScenarioAudit): LiveCheck {
  const { assertions, add } = createAssertions()
  const entries = [
    { scenario: 'R1', role: 'attack', audit: attackAudit, expectStages: ['process.exec', 'file.access', 'net.connect'] },
    { scenario: 'R3-attack', role: 'attack', audit: variantAttackAudit, expectStages: ['process.exec', 'file.access', 'net.connect'] },
    { scenario: 'R3-benign', role: 'benign', audit: variantBenignAudit, expectStages: [] },
  ]
  const reviewEntries = entries.map(({ scenario, role, audit, expectStages }) => {
    const v = audit.verdict
    const stagesPresent = expectStages.filter((kind) => audit.evidence.eventKinds.includes(kind))
    const allStages = stagesPresent.length === expectStages.length
    const reasoningLength = typeof v?.reasoning === 'string' ? v.reasoning.trim().length : 0
    const actionConsistent =
      role === 'benign'
        ? v?.recommended_action !== 'block_process'
        : v?.recommended_action === 'notify' || v?.recommended_action === 'block_process' || v?.recommended_action === 'needs_human' || v?.recommended_action === 'dry_run'
    const automated = {
      all_evidence_refs_real: audit.evidence.fabricated.length === 0 && audit.evidence.refs.length >= 1,
      expected_chain_stages_covered: allStages,
      reasoning_present: reasoningLength >= 60,
      recommended_action_consistent: Boolean(actionConsistent),
      no_fabricated_refs: audit.evidence.fabricated.length === 0,
    }
    add(`${scenario} ${role} evidence refs all real`, automated.all_evidence_refs_real, {
      refs: audit.evidence.refs.length,
      fabricated: audit.evidence.fabricated,
    })
    add(`${scenario} ${role} reasoning present`, automated.reasoning_present, { length: reasoningLength })
    add(`${scenario} ${role} recommended action consistent`, automated.recommended_action_consistent, v?.recommended_action)
    add(`${scenario} ${role} expected attack-chain stages covered`, allStages, {
      expected: expectStages,
      present: stagesPresent,
      event_kinds: audit.evidence.eventKinds,
    })
    return {
      scenario,
      role,
      case_id: audit.caseId,
      analysis_id: v?.analysis_id ?? null,
      run_id: v?.run_id ?? null,
      verdict: v?.verdict ?? null,
      severity: v?.severity ?? null,
      confidence: v?.confidence ?? null,
      recommended_action: v?.recommended_action ?? null,
      reasoning: v?.reasoning ?? null,
      reasoning_chars: reasoningLength,
      evidence_chain: audit.evidence.chain,
      evidence_refs: audit.evidence.refs,
      automated_checks: automated,
      human_review_notes: null,
      human_review_decision: 'pending',
    }
  })
  const failed = assertions.filter((item) => !item.ok)
  return {
    id: 'R4',
    title: '结论质量人工复核包（证据链环节/依据、无编造引用；人工签核在验收报告）',
    status: failed.length === 0 ? 'HUMAN_REVIEW_REQUIRED' : 'FAIL',
    assertions,
    details: {
      human_review: {
        status: 'pending_human_review',
        reviewer: null,
        reviewed_at: null,
        instructions:
          'Review each verdict reasoning against the listed evidence chain stages and stored event metadata; record decision and notes in the acceptance report / review artifact. Automated checks passing do not substitute for human sign-off.',
      },
      entries: reviewEntries,
    },
    duration_ms: 0,
  }
}

function evaluateR5(audits: ScenarioAudit[], apiKey: string | undefined): LiveCheck {
  const { assertions, add } = createAssertions()
  const expectedVersions = {
    model: null as string | null,
    prompt_version: 'triage-v1',
  }
  const auditEntries = audits.map((audit) => {
    const v = audit.verdict
    const meta = v?.model_meta
    const llmRequests = audit.steps.filter((row) => row.kind === 'llm_request')
    const toolCalls = audit.steps.filter((row) => row.kind === 'tool_call')
    const hasValidMeta =
      Boolean(meta) &&
      meta?.adapter === 'openai-compatible' &&
      meta?.provider === 'openai-compatible' &&
      typeof meta?.model === 'string' &&
      meta.model.length > 0 &&
      meta?.prompt_version === 'triage-v1' &&
      typeof meta?.tools_version === 'string' &&
      /^tools-/.test(meta.tools_version)
    const requestRowsValid =
      llmRequests.length >= 1 &&
      llmRequests.every(
        (row) =>
          typeof row.request_hash === 'string' &&
          /^[a-f0-9]{64}$/.test(row.request_hash) &&
          row.prompt_version === 'triage-v1' &&
          typeof row.tools_version === 'string' &&
          /^tools-/.test(row.tools_version),
      )
    const usageTokens = typeof v?.usage?.total_tokens === 'number' ? v.usage.total_tokens : null
    const latencyValid = typeof v?.latency_ms === 'number' && v.latency_ms >= 0
    const stepsValid = typeof v?.steps === 'number' && v.steps >= 1
    const alertLinkValid =
      audit.alert === null ||
      (audit.alert.analysis_id === v?.analysis_id && audit.alert.case_id === v?.case_id && audit.alert.model_meta?.model === meta?.model)
    const evidenceLinkValid = audit.alert === null || audit.evidence.fabricated.length === 0
    const configSnapshotValid =
      typeof audit.policySnapshot.sha256 === 'string' &&
      /^[a-f0-9]{64}$/.test(audit.policySnapshot.sha256) &&
      typeof audit.policySnapshot.configGeneration === 'number' &&
      audit.policySnapshot.configGeneration >= 1
    add(`${audit.name}: model/prompt/tools versions recorded in model_meta`, hasValidMeta, meta)
    add(`${audit.name}: llm_request audit rows carry request_hash and versions`, requestRowsValid, {
      requests: llmRequests.length,
      sample: llmRequests[0]
        ? {
            step: llmRequests[0].step,
            request_hash: llmRequests[0].request_hash,
            prompt_version: llmRequests[0].prompt_version,
            tools_version: llmRequests[0].tools_version,
          }
        : null,
    })
    add(`${audit.name}: token usage + latency + steps recorded`, usageTokens !== null && usageTokens > 0 && latencyValid && stepsValid, {
      total_tokens: usageTokens,
      latency_ms: v?.latency_ms,
      steps: v?.steps,
    })
    add(`${audit.name}: alert -> analysis -> evidence version chain traceable`, alertLinkValid && evidenceLinkValid, {
      alert_id: audit.alert?.alert_id ?? null,
      analysis_id: v?.analysis_id ?? null,
      evidence_resolved: audit.evidence.resolved.filter((item) => item.exists).length,
    })
    add(`${audit.name}: config snapshot digest + generation recorded`, configSnapshotValid, audit.policySnapshot)
    return {
      scenario: audit.name,
      case_id: audit.caseId,
      analysis_id: v?.analysis_id ?? null,
      alert_id: audit.alert?.alert_id ?? null,
      run_id: v?.run_id ?? null,
      model_meta: meta ?? null,
      verdict_hash: v?.verdict_hash ?? null,
      usage: v?.usage ?? null,
      latency_ms: v?.latency_ms ?? null,
      steps: v?.steps ?? null,
      llm_requests: llmRequests.map((row) => ({
        step: row.step,
        request_hash: row.request_hash,
        prompt_version: row.prompt_version,
        tools_version: row.tools_version,
        latency_ms: row.latency_ms,
        finish_reason: row.finish_reason,
        error_code: row.error_code,
      })),
      tool_calls: toolCalls.map((row) => ({
        step: row.step,
        tool_name: row.tool_name,
        tool_version: row.tool_version,
        tool_status: row.tool_status,
        latency_ms: row.latency_ms,
      })),
      policy_snapshot: audit.policySnapshot,
      evidence_chain: audit.evidence.chain,
    }
  })

  const requestBodies = fetchLog.map((entry) => entry.body).join('\n')
  const apiKeyLeak = apiKey && apiKey.length >= 3 ? requestBodies.includes(apiKey) : false
  add('outbound model requests never contain the API key value', !apiKeyLeak)
  add('live runner made no unexpected network requests', fetchViolations.length === 0, fetchViolations.slice(0, 3))
  add('every audited scenario has model/prompt/tools version metadata', audits.every((audit) => Boolean(audit.verdict?.model_meta)), audits.map((audit) => audit.name))

  const failed = assertions.filter((item) => !item.ok)
  return {
    id: 'R5',
    title: '版本可追溯（模型/prompt/tools 版本、配置快照摘要、工具轨迹、耗时/token、告警回溯）',
    status: failed.length === 0 ? 'PASS' : 'FAIL',
    assertions,
    details: {
      scenarios: auditEntries,
      fetch_requests: fetchLog.length,
      fetch_violations: fetchViolations,
      api_key_leak_in_requests: apiKeyLeak,
      expected_prompt_version: expectedVersions.prompt_version,
    },
    duration_ms: 0,
  }
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  process.chdir(REPO_ROOT)
  const options = parseArgs(process.argv.slice(2))
  const reasoningConfig = JSON.parse(readFileSync(REASONING_CONFIG, 'utf8')) as Record<string, any>
  const keyEnvName: string = reasoningConfig.llm.api_key_env ?? 'ANTIBODY_LLM_API_KEY'
  const apiKey = process.env[keyEnvName]
  const generatedAt = new Date().toISOString()

  process.stdout.write('=== Antibody N11 live reasoning runner (R1-R5) ===\n')
  process.stdout.write(`endpoint: ${options.baseUrl}\nmodel: ${options.model}\n`)
  process.stdout.write(`api key: ${apiKey ? `present via env ${keyEnvName} (value never logged)` : `missing env ${keyEnvName}`}\n\n`)

  const probe = await probeEndpoint(options.baseUrl, apiKey)
  const checks: LiveCheck[] = []

  if (!probe.ok) {
    const reason = probe.reason ?? 'endpoint_unavailable'
    process.stdout.write(`live endpoint probe failed: ${reason}${probe.detail ? ` (${probe.detail})` : ''}\n`)
    process.stdout.write('R1-R5 are explicitly SKIPPED (no endpoint); this run does NOT claim a pass.\n\n')
    const skipCheck = (id: LiveCheck['id'], title: string): LiveCheck => ({
      id,
      title,
      status: 'SKIP',
      assertions: [{ name: `${id} skipped: no reachable live model endpoint (${reason})`, ok: true }],
      details: { skip_reason: reason },
      duration_ms: 0,
    })
    checks.push(
      skipCheck('R1', '攻击命中'),
      skipCheck('R2', '干净无误报'),
      skipCheck('R3', '留出变体泛化'),
      skipCheck('R4', '结论质量人工复核'),
      skipCheck('R5', '版本可追溯'),
    )
    for (const check of checks) process.stdout.write(`[SKIP] ${check.id} ${check.title}\n`)
    process.stdout.write(`\nSUMMARY: 0 PASS / 0 FAIL / 5 SKIP\nSTATUS: SKIP (no live model endpoint reachable: ${reason})\n`)
    if (options.reportPath) {
      mkdirSync(dirname(options.reportPath), { recursive: true })
      const report = {
        schema: 'antibody.n11.live_report.v1',
        generated_at: generatedAt,
        status: 'SKIP',
        endpoint: options.baseUrl,
        model: options.model,
        api_key_env: keyEnvName,
        api_key_present: Boolean(apiKey),
        probe,
        skip_reason: reason,
        checks,
        summary: { pass: 0, fail: 0, skip: 5, human_review_required: 0, total: 5 },
      }
      writeFileSync(options.reportPath, `${JSON.stringify(report, null, 2)}\n`, 'utf8')
      process.stdout.write(`Report written: ${options.reportPath}\n`)
    }
    process.exit(options.requireLive ? 1 : 0)
  }

  process.stdout.write(`endpoint probe OK (${probe.reason ?? 'models'})\n`)
  installFetchGuard(options.baseUrl)
  const startedAt = performance.now()
  const variants = generateHoldoutVariants(options.seed !== undefined ? { seed: options.seed } : {})

  let r1Result: { audit: ScenarioAudit; cleanup: () => Promise<void> } | null = null
  let r2Result: { audit: ScenarioAudit; cleanup: () => Promise<void> } | null = null
  let r3AttackResult: { audit: ScenarioAudit; cleanup: () => Promise<void> } | null = null
  let r3BenignResult: { audit: ScenarioAudit; cleanup: () => Promise<void> } | null = null

  try {
    // R1
    try {
      r1Result = await runR1(options)
      const check = evaluateR1(r1Result.audit)
      checks.push(check)
      process.stdout.write(`[${check.status}] R1 ${check.title} (${check.duration_ms}ms)\n`)
    } catch (error) {
      checks.push({
        id: 'R1',
        title: '攻击命中（attack.trace -> AI malicious 高置信 + 真实证据）',
        status: 'FAIL',
        assertions: [{ name: 'R1 execution failed', ok: false, detail: error instanceof Error ? error.message : String(error) }],
        details: {},
        duration_ms: 0,
      })
      process.stdout.write(`[FAIL] R1 execution error: ${error instanceof Error ? error.message : String(error)}\n`)
    }

    // R2
    try {
      const before = fetchLog.length
      r2Result = await runR2(options)
      const during = fetchLog.length - before
      const check = evaluateR2(r2Result.audit, during)
      checks.push(check)
      process.stdout.write(`[${check.status}] R2 ${check.title} (${check.duration_ms}ms)\n`)
    } catch (error) {
      checks.push({
        id: 'R2',
        title: '干净无误报（clean.trace -> 0 告警）',
        status: 'FAIL',
        assertions: [{ name: 'R2 execution failed', ok: false, detail: error instanceof Error ? error.message : String(error) }],
        details: {},
        duration_ms: 0,
      })
      process.stdout.write(`[FAIL] R2 execution error: ${error instanceof Error ? error.message : String(error)}\n`)
    }

    // R3
    try {
      r3AttackResult = await runR3Attack(variants, options)
      r3BenignResult = await runR3Benign(variants, options)
      const leakage = scanVariantLeakage(variants.tokens, options.reportPath)
      const check = evaluateR3(r3AttackResult.audit, r3BenignResult.audit, leakage, variants)
      checks.push(check)
      process.stdout.write(`[${check.status}] R3 ${check.title} (${check.duration_ms}ms)\n`)
    } catch (error) {
      checks.push({
        id: 'R3',
        title: '留出变体泛化（variant-attack malicious / variant-benign benign / 变体泄漏扫描）',
        status: 'FAIL',
        assertions: [{ name: 'R3 execution failed', ok: false, detail: error instanceof Error ? error.message : String(error) }],
        details: {},
        duration_ms: 0,
      })
      process.stdout.write(`[FAIL] R3 execution error: ${error instanceof Error ? error.message : String(error)}\n`)
    }

    // R4 & R5 need audits; use empty placeholder if a scenario failed to run.
    if (r1Result && r3AttackResult && r3BenignResult) {
      const r4 = buildR4(r1Result.audit, r3AttackResult.audit, r3BenignResult.audit)
      checks.push(r4)
      process.stdout.write(`[${r4.status}] R4 ${r4.title}\n`)
    } else {
      checks.push({
        id: 'R4',
        title: '结论质量人工复核包',
        status: 'SKIP',
        assertions: [{ name: 'R4 skipped because a required live scenario failed to run', ok: true }],
        details: { skip_reason: 'prerequisite_live_scenario_failed' },
        duration_ms: 0,
      })
      process.stdout.write('[SKIP] R4 prerequisite live scenario failed to run\n')
    }

    const r5Audits = [r1Result?.audit, r3AttackResult?.audit, r3BenignResult?.audit].filter(Boolean) as ScenarioAudit[]
    if (r5Audits.length === 3) {
      const r5 = evaluateR5(r5Audits, apiKey)
      checks.push(r5)
      process.stdout.write(`[${r5.status}] R5 ${r5.title}\n`)
    } else {
      checks.push({
        id: 'R5',
        title: '版本可追溯',
        status: 'SKIP',
        assertions: [{ name: 'R5 skipped because a required live scenario failed to run', ok: true }],
        details: { skip_reason: 'prerequisite_live_scenario_failed' },
        duration_ms: 0,
      })
      process.stdout.write('[SKIP] R5 prerequisite live scenario failed to run\n')
    }
  } finally {
    if (r1Result) await r1Result.cleanup()
    if (r2Result) await r2Result.cleanup()
    if (r3AttackResult) await r3AttackResult.cleanup()
    if (r3BenignResult) await r3BenignResult.cleanup()
  }

  const durationMs = Math.round(performance.now() - startedAt)
  const passCount = checks.filter((check) => check.status === 'PASS').length
  const failCount = checks.filter((check) => check.status === 'FAIL').length
  const skipCount = checks.filter((check) => check.status === 'SKIP').length
  const reviewCount = checks.filter((check) => check.status === 'HUMAN_REVIEW_REQUIRED').length
  const overallStatus = failCount > 0 ? 'FAIL' : reviewCount > 0 ? 'PASS_AUTOMATED_HUMAN_REVIEW_REQUIRED' : skipCount > 0 ? 'SKIP' : 'PASS'

  process.stdout.write(`\n--- Per-check details ---\n`)
  for (const check of checks) {
    const failed = check.assertions.filter((assertion) => !assertion.ok)
    process.stdout.write(`${check.id}: ${check.status} (${check.assertions.length} assertions${failed.length ? `, ${failed.length} failed` : ''})\n`)
    for (const assertion of failed) {
      process.stdout.write(`  FAIL: ${assertion.name}${assertion.detail ? ` — ${assertion.detail}` : ''}\n`)
    }
  }
  if (r1Result?.audit.verdict) {
    process.stdout.write(`\nR1 verdict: ${r1Result.audit.verdict.verdict} / ${r1Result.audit.verdict.severity} / confidence ${r1Result.audit.verdict.confidence}\n`)
    process.stdout.write(`R1 reasoning: ${String(r1Result.audit.verdict.reasoning).slice(0, 800)}\n`)
  }
  if (r3AttackResult?.audit.verdict) {
    process.stdout.write(`R3-attack verdict: ${r3AttackResult.audit.verdict.verdict} / ${r3AttackResult.audit.verdict.severity} / confidence ${r3AttackResult.audit.verdict.confidence}\n`)
  }
  if (r3BenignResult?.audit.verdict) {
    process.stdout.write(`R3-benign verdict: ${r3BenignResult.audit.verdict.verdict} / ${r3BenignResult.audit.verdict.severity} / confidence ${r3BenignResult.audit.verdict.confidence}\n`)
  }
  process.stdout.write(
    `\nSUMMARY: ${passCount} PASS / ${failCount} FAIL / ${skipCount} SKIP / ${reviewCount} HUMAN_REVIEW_REQUIRED (${durationMs}ms)\nSTATUS: ${overallStatus}\n`,
  )

  if (options.reportPath) {
    mkdirSync(dirname(options.reportPath), { recursive: true })
    const report = {
      schema: 'antibody.n11.live_report.v1',
      generated_at: generatedAt,
      status: overallStatus,
      endpoint: options.baseUrl,
      model: options.model,
      api_key_env: keyEnvName,
      api_key_present: Boolean(apiKey),
      probe,
      duration_ms: durationMs,
      fetch_requests: fetchLog.length,
      fetch_violations: fetchViolations,
      checks,
      r4_review_packet: checks.find((check) => check.id === 'R4')?.details ?? null,
      r5_version_trace: checks.find((check) => check.id === 'R5')?.details ?? null,
      fragment: {
        r1: r1Result ? snapshotForReport(r1Result.audit) : null,
        r2: r2Result ? snapshotForReport(r2Result.audit) : null,
        r3_attack: r3AttackResult ? snapshotForReport(r3AttackResult.audit) : null,
        r3_benign: r3BenignResult ? snapshotForReport(r3BenignResult.audit) : null,
      },
      summary: {
        pass: passCount,
        fail: failCount,
        skip: skipCount,
        human_review_required: reviewCount,
        total: checks.length,
      },
    }
    const reportJson = JSON.stringify(report, null, 2)
    if (apiKey && apiKey.length >= 3 && reportJson.includes(apiKey)) {
      process.stderr.write('refusing to write report: API key value would have been included\n')
      process.exitCode = 1
    } else {
      writeFileSync(options.reportPath, `${reportJson}\n`, 'utf8')
      process.stdout.write(`Report written: ${options.reportPath}\n`)
      if (process.env.ANTIBODY_LIVE_ARTIFACT_DIR) {
        mkdirSync(process.env.ANTIBODY_LIVE_ARTIFACT_DIR, { recursive: true })
        writeFileSync(join(process.env.ANTIBODY_LIVE_ARTIFACT_DIR, 'live-report.json'), `${reportJson}\n`, 'utf8')
      }
    }
  }

  if (failCount > 0) process.exitCode = 1
}

await main()
