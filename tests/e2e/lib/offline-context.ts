import { existsSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  canonicalJson,
  sha256Hex,
  makeReplayEventId,
  eventSchema,
  alertSchema,
  verdictSchema,
  statusSchema,
  caseSchema,
  memoryItemSchema,
  baselineSchema,
  cassetteSchema,
  llmCassetteEntrySchema,
  isAntibodyError,
  FIXED_TOOL_ALLOWLIST,
  alertIdFor,
  analysisIdFor,
  memoryIdFor,
} from '../../../packages/core/dist/index.js'
import { createProfileContext } from '../../../packages/control/dist/index.js'
import { loadTraceFile } from '../../../packages/source/dist/index.js'
import { openStore } from '../../../packages/store/dist/index.js'
import { ScriptedAdapter } from '../../../packages/testkit/dist/index.js'
import { computeRequestHash } from '../../../packages/llm/dist/index.js'
import { fixture, readJsonFile, readNdjson, waitFor } from './harness.js'

export {
  canonicalJson,
  sha256Hex,
  makeReplayEventId,
  eventSchema,
  alertSchema,
  verdictSchema,
  statusSchema,
  caseSchema,
  memoryItemSchema,
  baselineSchema,
  cassetteSchema,
  llmCassetteEntrySchema,
  isAntibodyError,
  FIXED_TOOL_ALLOWLIST,
  alertIdFor,
  analysisIdFor,
  memoryIdFor,
  createProfileContext,
  loadTraceFile,
  openStore,
  ScriptedAdapter,
  computeRequestHash,
}

export { fixture, readJsonFile, readNdjson, waitFor }

export const CLEAN_TRACE = fixture('traces', 'clean.trace.ndjson')
export const ATTACK_TRACE = fixture('traces', 'attack.trace.ndjson')
export const SIMILAR_TRACE = fixture('traces', 'similar-attack.trace.ndjson')
export const ATTACK_CASE_ID = 'case_2319a88aef29fa00'
export const ATTACK_ALERT_ID = 'al_876c90b4ef564b34'
export const ATTACK_EVENT_IDS = [
  'ev_1f95cdbe_00000000',
  'ev_1f95cdbe_00000001',
  'ev_1f95cdbe_00000002',
  'ev_1f95cdbe_00000003',
]

export function loadReplayFixturePolicy(): Record<string, any> {
  return readJsonFile(fixture('configs', 'policy.replay.json'))
}

export function replayPolicy(dataDir: string, overrides: Record<string, any> = {}): Record<string, any> {
  const raw = loadReplayFixturePolicy()
  const merged: Record<string, any> = {
    ...raw,
    ...overrides,
    data_dir: dataDir,
  }
  merged.llm = { ...raw.llm, ...(overrides.llm ?? {}) }
  merged.signals = { ...raw.signals, ...(overrides.signals ?? {}) }
  merged.block = { ...raw.block, ...(overrides.block ?? {}) }
  merged.replay = { ...raw.replay, ...(overrides.replay ?? {}) }
  merged.seams = { ...raw.seams, ...(overrides.seams ?? {}) }
  merged.tools = { ...raw.tools, ...(overrides.tools ?? {}) }
  return merged
}

export async function bootReplay(
  dataDir: string,
  overrides: Record<string, any> = {},
): Promise<any> {
  const policy = replayPolicy(dataDir, overrides)
  return createProfileContext(policy.profile ?? 'replay', { policy, dataDir })
}

export async function learnCleanBaseline(handle: any): Promise<void> {
  const clean = loadTraceFile(CLEAN_TRACE)
  await handle.ctx.sources.ingestTrace(CLEAN_TRACE, { mode: 'learn' })
  handle.ctx.cases.learnBaselineFromEvents(clean.events, {
    traceId: clean.trace_id,
    source: 'replay',
    generatedAt: clean.events[clean.events.length - 1]!.ts,
    activate: true,
  })
}

export async function ingestTrace(
  handle: any,
  tracePath: string,
  options: { mode?: 'learn' | 'detect'; runId?: string } = {},
): Promise<any> {
  return handle.ctx.sources.ingestTrace(tracePath, {
    mode: options.mode ?? 'detect',
    ...(options.runId !== undefined ? { runId: options.runId } : {}),
  })
}

export function candidateJson(overrides: Record<string, unknown> = {}): string {
  const base = {
    verdict: 'malicious',
    severity: 'high',
    confidence: 0.9,
    reasoning: 'The subject process executes outside the baseline, reads a sensitive credential path and opens non-baseline egress.',
    evidence_refs: [
      { kind: 'event', id: 'ev_1f95cdbe_00000001', why: 'subject executable runs from a writable directory' },
      { kind: 'event', id: 'ev_1f95cdbe_00000002', why: 'sensitive credential path read' },
      { kind: 'event', id: 'ev_1f95cdbe_00000003', why: 'non-baseline outbound connection' },
    ],
    recommended_action: 'notify',
    recommended_action_rationale: 'Default notify keeps response safe.',
  }
  return JSON.stringify({ ...base, ...overrides })
}

export function validResponse(overrides: Record<string, unknown> = {}): Record<string, any> {
  return { content: candidateJson(overrides), finishReason: 'stop' }
}

export function toolResponse(
  name: string,
  args: Record<string, unknown> = {},
  id = 'call_1',
  usage?: { promptTokens?: number; completionTokens?: number; totalTokens?: number },
): Record<string, any> {
  return {
    content: null,
    toolCalls: [{ id, name, arguments: JSON.stringify(args) }],
    finishReason: 'tool_calls',
    ...(usage !== undefined ? { usage } : {}),
  }
}

export function useScripted(handle: any, steps: any[]): any {
  const adapter = new ScriptedAdapter(steps)
  handle.ctx.llm.setAdapter(adapter, 'cassette')
  return adapter
}

export function readDb<T>(dataDir: string, fn: (store: any) => T): T {
  const dbPath = join(dataDir, 'antibody.db')
  if (!existsSync(dbPath)) throw new Error(`store database not found at ${dbPath}`)
  const store = openStore({ dataDir, readOnly: true })
  try {
    return fn(store)
  } finally {
    store.close()
  }
}

export function eventIdForTrace(traceId: string, seq: number): string {
  return makeReplayEventId(sha256Hex(traceId).slice(0, 8), seq)
}

export interface SyntheticProcess {
  pid: number
  ppid: number
  uid: number
  exe: string
  exe_sha256: string
  argv: string[]
  cwd: string
  start_time_ticks: number
}

export function syntheticProcess(overrides: Partial<SyntheticProcess> = {}): SyntheticProcess {
  return {
    pid: 4242,
    ppid: 1,
    uid: 1000,
    exe: '/tmp/.cache/synthetic-worker',
    exe_sha256: sha256Hex('antibody-synthetic-process'),
    argv: ['/tmp/.cache/synthetic-worker', '--silent'],
    cwd: '/tmp/.cache',
    start_time_ticks: 777777,
    ...overrides,
  }
}

/** Write a replayable antibody.trace.v1 NDJSON file from already-normalized events. */
export function writeSyntheticTrace(
  dir: string,
  name: string,
  traceId: string,
  events: Array<Record<string, any>>,
  overrides: { host?: string; source?: string; collector?: string; created_at?: string; eventIdStart?: number } = {},
): string {
  const host = overrides.host ?? 'host-e2e-01'
  const source = overrides.source ?? 'replay'
  const collector = overrides.collector ?? 'replay'
  const created_at = overrides.created_at ?? new Date().toISOString()
  const header = {
    schema: 'antibody.trace.v1',
    trace_id: traceId,
    host,
    collector,
    source,
    created_at,
    labels: { fixture: 'synthetic-e2e' },
  }
  const lines = [JSON.stringify(header)]
  events.forEach((event, index) => {
    const seq = index + (overrides.eventIdStart ?? 0)
    const event_id = event.event_id ?? eventIdForTrace(traceId, seq)
    lines.push(
      JSON.stringify({
        schema: 'antibody.event.v1',
        event_id,
        source,
        host,
        collector,
        process: event.process,
        kind: event.kind,
        file: event.file,
        net: event.net,
        trace: { trace_id: traceId, seq },
        ...(overrides.collector !== undefined ? { collector: overrides.collector } : {}),
        ...event.extra,
        ts: event.ts ?? new Date(Date.now() + index * 100).toISOString(),
      }),
    )
  })
  const path = join(dir, name)
  writeFileSync(path, `${lines.join('\n')}\n`, 'utf8')
  return path
}

export function insertCaseFromRecord(handle: any, caseRecord: Record<string, any>): void {
  handle.ctx.store.insertCase({
    case_id: caseRecord.case_id,
    run_id: caseRecord.run_id,
    trace_id: caseRecord.trace_id,
    actor_pid: caseRecord.subject.pid,
    start_ticks: caseRecord.subject.start_time_ticks,
    window_start: caseRecord.window.start,
    window_end: caseRecord.window.end,
    signals: caseRecord.signals,
    packet: caseRecord,
    status: 'queued',
    suppressed_by: null,
    degraded_reason: null,
    created_at: caseRecord.window.end,
  })
}

export function uniqueId(prefix: string, length = 16): string {
  return `${prefix}${sha256Hex(`${prefix}:${Math.random()}:${Date.now()}`).slice(0, length)}`
}
