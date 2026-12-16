import { execFile } from 'node:child_process'
import { existsSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { afterEach, describe, expect, it } from 'vitest'
import { Context, type Fiber } from 'cordis'
import {
  AntibodyError,
  MEMORY_TYPES,
  SIGNAL_IDS,
  alertSchema,
  analysisIdFor,
  caseSchema,
  feedbackIdFor,
  memoryItemSchema,
  type AntibodyCase,
  type ChatResponse,
  type MemoryItem,
  type Verdict,
} from '@antibody/core'
import { createProfileContext, type ProfileContext } from '@antibody/control'
import { loadTraceFile } from '@antibody/source'
import { CasesService } from '@antibody/cases'
import { LlmService } from '@antibody/llm'
import { PolicyService } from '@antibody/policy'
import { StoreService, openStore } from '@antibody/store'
import { ToolsService } from '@antibody/tools'
import {
  MemoryService,
  createMemoryItem,
  listMemoryItems,
  memoryGeneration,
} from '@antibody/memory'
import {
  ScriptedAdapter,
  createTempDataDir,
  fixturePath,
  readFixtureJson,
  readFixtureNdjson,
} from '@antibody/testkit'

const cleanPath = fixturePath('traces', 'clean.trace.ndjson')
const attackPath = fixturePath('traces', 'attack.trace.ndjson')
const ATTACK_CASE_ID = 'case_2319a88aef29fa00'
const ALERT_ID = 'al_876c90b4ef564b34'
const EXPECTED_BASELINE_ID = 'bl_9fdf1d6641cdd383'
const EXPECTED_FEEDBACK_ID = 'fb_c656e10693ef8be6'

const cassetteAttack = readFixtureJson<Record<string, any>>('cassettes', 'attack-chain.cassette.json')
const validCandidateContent = cassetteAttack.entries[1].response.content as string

const tempDirs: Array<{ cleanup(): void }> = []
function tempDir() {
  const dir = createTempDataDir()
  tempDirs.push(dir)
  return dir
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) dir.cleanup()
})

function validCandidate(overrides: Record<string, unknown> = {}): string {
  const base = JSON.parse(validCandidateContent) as Record<string, unknown>
  return JSON.stringify({ ...base, ...overrides })
}

function memorySteps(): ChatResponse[] {
  return [
    {
      content: null,
      toolCalls: [
        { id: 'call_1', name: 'get_case', arguments: '{}' },
        { id: 'call_2', name: 'query_events', arguments: '{"limit":100}' },
      ],
      finishReason: 'tool_calls',
    },
    { content: validCandidateContent, finishReason: 'stop' },
  ]
}

async function expectAntibodyError(fn: () => unknown): Promise<AntibodyError> {
  try {
    await fn()
  } catch (error) {
    expect(error).toBeInstanceOf(AntibodyError)
    return error as AntibodyError
  }
  throw new Error('expected an AntibodyError')
}

async function bootReplay(dataDir: string): Promise<ProfileContext> {
  const raw = readFixtureJson<Record<string, any>>('configs', 'policy.replay.json')
  return createProfileContext('replay', { policy: { ...raw, data_dir: dataDir }, dataDir })
}

async function learnClean(handle: ProfileContext): Promise<void> {
  const clean = loadTraceFile(cleanPath)
  await handle.ctx.sources.ingestTrace(cleanPath, { mode: 'learn' })
  handle.ctx.cases.learnBaselineFromEvents(clean.events, {
    traceId: clean.trace_id,
    source: 'replay',
    generatedAt: clean.events[clean.events.length - 1]!.ts,
    activate: true,
  })
}

async function createAttackCase(
  handle: ProfileContext,
  runId = 'run_memory0001',
): Promise<string> {
  await learnClean(handle)
  const summary = await handle.ctx.sources.ingestTrace(attackPath, { mode: 'detect', runId })
  expect(summary.cases_created).toBe(1)
  expect(summary.case_ids).toEqual([ATTACK_CASE_ID])
  return ATTACK_CASE_ID
}

function insertSecondCase(
  handle: ProfileContext,
  caseId = 'case_aaaaaaaaaaaaaaaa',
  runId = 'run_memory0002',
): string {
  const row = handle.ctx.store.getCase(ATTACK_CASE_ID)!
  const base = row.packet as AntibodyCase
  const record = caseSchema.parse({
    ...base,
    case_id: caseId,
    run_id: runId,
    status: 'queued',
  })
  handle.ctx.store.insertCase({
    case_id: record.case_id,
    run_id: record.run_id,
    trace_id: record.trace_id,
    actor_pid: record.subject.pid,
    start_ticks: record.subject.start_time_ticks,
    window_start: record.window.start,
    window_end: record.window.end,
    signals: record.signals,
    packet: record,
    status: 'queued',
    suppressed_by: null,
    degraded_reason: null,
    created_at: record.window.end,
  })
  return caseId
}

/** Create the baseline attack Case and drive one scripted AI triage to produce the alert. */
async function prepareAlert(handle: ProfileContext, runId = 'run_memory0001') {
  const adapter = new ScriptedAdapter(memorySteps())
  handle.ctx.llm.setAdapter(adapter, 'cassette')
  await createAttackCase(handle, runId)
  const summary = await handle.ctx.triage.drain()
  expect(summary.processed).toBe(1)
  expect(summary.ai).toBe(1)
  const alertRow = handle.ctx.store.getAlert(ALERT_ID)
  expect(alertRow).not.toBeNull()
  const alert = alertSchema.parse(alertRow!.record)
  return { alert, adapter, summary }
}

function memoryEvents(handle: ProfileContext) {
  const memoryUpdated: Array<Record<string, unknown>> = []
  const feedbackRecorded: Array<Record<string, unknown>> = []
  handle.ctx.on('memory/updated', (payload) => {
    memoryUpdated.push(payload as unknown as Record<string, unknown>)
  })
  handle.ctx.on('feedback/recorded', (feedback) => {
    feedbackRecorded.push(feedback as unknown as Record<string, unknown>)
  })
  return { memoryUpdated, feedbackRecorded }
}

function assertMemoryItem(item: unknown): MemoryItem {
  const parsed = memoryItemSchema.safeParse(item)
  expect(parsed.success, JSON.stringify(item)).toBe(true)
  return parsed.data as MemoryItem
}

describe('N8 memory: suppression, precedent, feedback transaction and anti-poisoning', () => {
  it('A6: false_positive writes suppression+precedent transaction, hot-suppresses replay with zero LLM, persists across restart', async () => {
    const dir = tempDir()
    const pid = process.pid
    let handle = await bootReplay(dir.path)
    let suppressionId = ''
    let precedentId = ''
    try {
      const { alert } = await prepareAlert(handle)
      expect(alert.alert_id).toBe(ALERT_ID)
      const caseRecord = handle.ctx.store.getCase(ATTACK_CASE_ID)!.packet as AntibodyCase
      const events = memoryEvents(handle)

      const first = await handle.ctx.memory.recordFeedback({
        alertId: ALERT_ID,
        verdict: 'false_positive',
        source: 'human',
        note: 'known admin task',
      })
      expect(first).toMatchObject({
        alert_id: ALERT_ID,
        verdict: 'false_positive',
        alert_status: 'false_positive',
        idempotent: false,
        generation: 1,
        previous_generation: 0,
      })
      expect(first.feedback).toMatchObject({
        feedback_id: EXPECTED_FEEDBACK_ID,
        alert_id: ALERT_ID,
        verdict: 'false_positive',
        note: 'known admin task',
        actor: 'human:cli',
      })
      expect(first.feedback.created_at).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/)
      expect(first.memories).toHaveLength(2)
      const suppression = assertMemoryItem(first.suppression!)
      const precedent = assertMemoryItem(first.precedent!)
      suppressionId = suppression.id
      precedentId = precedent.id
      expect(suppression).toMatchObject({
        type: 'suppression',
        active: true,
        actor: 'human:cli',
        source_feedback_id: EXPECTED_FEEDBACK_ID,
        generation: 1,
        scope: {
          exe: '/tmp/.cache/updater',
          exe_sha256: alert.entities.subject.exe_sha256,
          signals: ['SIG_WRITABLE_EXEC', 'SIG_SENSITIVE_ACCESS', 'SIG_NONBASELINE_EGRESS'],
        },
        content: { verdict: 'false_positive', alert_id: ALERT_ID, note: 'known admin task' },
      })
      expect(suppression.scope.signals).not.toContain('SIG_BASELINE_DEVIATION')
      expect(precedent).toMatchObject({
        type: 'precedent',
        active: true,
        source_feedback_id: EXPECTED_FEEDBACK_ID,
        generation: 1,
        scope: { exe: '/tmp/.cache/updater', paths: ['/home/alice/.ssh/id_rsa'], remotes: ['198.51.100.23:443'] },
        content: { verdict: 'false_positive', alert_id: ALERT_ID },
      })
      expect(handle.ctx.store.getAlert(ALERT_ID)?.status).toBe('false_positive')
      expect(handle.ctx.store.listFeedback(ALERT_ID)).toHaveLength(1)
      expect(handle.ctx.memory.generation()).toBe(1)
      expect(handle.ctx.memory.status()).toEqual({
        items: 2,
        suppressions: 1,
        precedents: 1,
        generation: 1,
      })
      expect(events.memoryUpdated).toEqual([
        { generation: 1, memory_id: suppressionId, type: 'suppression', active: true },
        { generation: 1, memory_id: precedentId, type: 'precedent', active: true },
      ])
      expect(events.feedbackRecorded).toHaveLength(1)
      expect(events.feedbackRecorded[0]).toMatchObject({
        feedback_id: EXPECTED_FEEDBACK_ID,
        alert_id: ALERT_ID,
        verdict: 'false_positive',
      })
      expect(process.pid).toBe(pid)

      // Same alert + verdict is idempotent: no duplicate rows, generation or events.
      const repeat = await handle.ctx.memory.recordFeedback({
        alertId: ALERT_ID,
        verdict: 'false_positive',
        source: 'human',
      })
      expect(repeat).toMatchObject({
        idempotent: true,
        generation: 1,
        previous_generation: 1,
      })
      expect(repeat.memories.map((item) => item.id)).toEqual([suppressionId, precedentId])
      expect(handle.ctx.store.listMemoryItems(undefined, 100)).toHaveLength(2)
      expect(handle.ctx.store.listFeedback(ALERT_ID)).toHaveLength(1)
      expect(events.memoryUpdated).toHaveLength(2)
      expect(events.feedbackRecorded).toHaveLength(1)

      // Hot effect: the active suppression matches the Case without a restart.
      expect(handle.ctx.memory.checkSuppression(caseRecord)?.id).toBe(suppressionId)
      const hints = handle.ctx.memory.retrievePrecedents(caseRecord)
      expect(hints).toEqual([
        { memory_id: precedentId, type: 'precedent', summary: expect.stringContaining('Human-marked false positive') },
      ])

      // Replay the same attack trace in the same data dir: no new alert, zero
      // LLM calls, a new memory_suppression verdict citing the memory and Case
      // suppressed_by/suppressed.
      const emptyAdapter = new ScriptedAdapter([])
      handle.ctx.llm.setAdapter(emptyAdapter, 'cassette')
      const llmStepsBefore = handle.ctx.store.listLlmSteps(undefined, 100_000).length
      const analysesBefore = handle.ctx.store.listAnalyses(ATTACK_CASE_ID).length
      const alertsBefore = handle.ctx.store.listAlerts(100).length
      const replay = await handle.ctx.sources.ingestTrace(attackPath, {
        mode: 'detect',
        runId: 'run_memory0003',
      })
      expect(replay.cases_created).toBe(0)
      const suppressed = await handle.ctx.triage.drain()
      expect(suppressed).toMatchObject({
        processed: 1,
        ai: 0,
        degraded_fallback: 0,
        memory_suppression: 1,
      })
      const verdict = suppressed.verdicts[0]!
      expect(verdict).toMatchObject({
        analysis_origin: 'memory_suppression',
        ai_generated: false,
        verdict: 'suppressed',
        severity: 'info',
        confidence: 1,
        recommended_action: 'none',
        model_meta: null,
        degraded_reason: null,
      })
      expect(verdict.analysis_id).toBe(analysisIdFor(ATTACK_CASE_ID, 'memory_suppression', 'run_memory0001'))
      expect(verdict.evidence_refs[0]).toMatchObject({ kind: 'memory', id: suppressionId })
      expect(verdict.evidence_refs.some((ref) => ref.kind === 'event' && ref.id === 'ev_1f95cdbe_00000002')).toBe(true)
      expect(emptyAdapter.requests).toHaveLength(0)
      expect(handle.ctx.store.listLlmSteps(undefined, 100_000)).toHaveLength(llmStepsBefore)
      expect(handle.ctx.store.getCase(ATTACK_CASE_ID)).toMatchObject({
        status: 'suppressed',
        suppressed_by: suppressionId,
      })
      expect(handle.ctx.store.listAlerts(100)).toHaveLength(alertsBefore)
      expect(handle.ctx.store.listAnalyses(ATTACK_CASE_ID)).toHaveLength(analysesBefore + 1)
      expect(handle.ctx.store.getAnalysis(verdict.analysis_id)?.record).toMatchObject({
        analysis_origin: 'memory_suppression',
        evidence_refs: expect.arrayContaining([{ kind: 'memory', id: suppressionId, why: expect.any(String) }]),
      })

      // Replaying again stays idempotent (no duplicate memory_suppression verdict).
      await handle.ctx.sources.ingestTrace(attackPath, { mode: 'detect', runId: 'run_memory0004' })
      const again = await handle.ctx.triage.drain()
      expect(again).toMatchObject({ processed: 0, memory_suppression: 0 })
      expect(handle.ctx.store.listAnalyses(ATTACK_CASE_ID)).toHaveLength(analysesBefore + 1)
      expect(handle.ctx.store.listAlerts(100)).toHaveLength(alertsBefore)
      expect(process.pid).toBe(pid)

      // Restart persistence: a fresh Context over the same data dir keeps the
      // feedback, memory items, generation and active suppression gate.
      await handle.dispose()
      handle = await bootReplay(dir.path)
      expect(handle.ctx.memory.generation()).toBe(1)
      const listed = handle.ctx.memory.list()
      expect(listed.total).toBe(2)
      expect(listed.items.map((item) => item.id)).toEqual([suppressionId, precedentId])
      expect(handle.ctx.memory.checkSuppression(caseRecord)?.id).toBe(suppressionId)
      expect(handle.ctx.store.getAlert(ALERT_ID)?.status).toBe('false_positive')
      expect(handle.ctx.store.listFeedback(ALERT_ID)).toHaveLength(1)

      // A new similar Case after restart is suppressed on the first queued
      // evaluation with zero LLM calls and no alert.
      const newCaseId = insertSecondCase(handle)
      const emptyAfterRestart = new ScriptedAdapter([])
      handle.ctx.llm.setAdapter(emptyAfterRestart, 'cassette')
      const restartSummary = await handle.ctx.triage.drain()
      expect(restartSummary).toMatchObject({ processed: 1, memory_suppression: 1, ai: 0 })
      expect(handle.ctx.store.getCase(newCaseId)).toMatchObject({
        status: 'suppressed',
        suppressed_by: suppressionId,
      })
      expect(emptyAfterRestart.requests).toHaveLength(0)
      expect(handle.ctx.store.listAlerts(100)).toHaveLength(alertsBefore)
    } finally {
      await handle.dispose().catch(() => undefined)
    }
  })

  it('confirmed writes a precedent only, does not suppress the Case or replay, and is idempotent', async () => {
    const dir = tempDir()
    const handle = await bootReplay(dir.path)
    try {
      await prepareAlert(handle)
      const caseRecord = handle.ctx.store.getCase(ATTACK_CASE_ID)!.packet as AntibodyCase
      const events = memoryEvents(handle)

      const result = await handle.ctx.memory.recordFeedback({
        alertId: ALERT_ID,
        verdict: 'confirmed',
        source: 'human',
        note: 'verified malicious activity',
      })
      expect(result).toMatchObject({
        alert_id: ALERT_ID,
        verdict: 'confirmed',
        alert_status: 'confirmed',
        idempotent: false,
        generation: 1,
        previous_generation: 0,
        suppression: null,
      })
      expect(result.memories).toHaveLength(1)
      const precedent = assertMemoryItem(result.precedent!)
      expect(precedent).toMatchObject({
        type: 'precedent',
        active: true,
        source_feedback_id: feedbackIdFor(ALERT_ID, 'confirmed'),
        content: { verdict: 'confirmed', alert_id: ALERT_ID },
      })
      expect(handle.ctx.store.getAlert(ALERT_ID)?.status).toBe('confirmed')
      expect(handle.ctx.store.listMemoryItems(true, 100)).toHaveLength(1)
      expect(handle.ctx.memory.checkSuppression(caseRecord)).toBeNull()
      expect(handle.ctx.memory.status()).toEqual({
        items: 1,
        suppressions: 0,
        precedents: 1,
        generation: 1,
      })
      expect(events.memoryUpdated).toEqual([
        { generation: 1, memory_id: precedent.id, type: 'precedent', active: true },
      ])
      expect(events.feedbackRecorded).toHaveLength(1)

      const repeat = await handle.ctx.memory.recordFeedback({ alertId: ALERT_ID, verdict: 'confirmed', source: 'human' })
      expect(repeat).toMatchObject({ idempotent: true, generation: 1 })
      expect(repeat.memories.map((item) => item.id)).toEqual([precedent.id])
      expect(handle.ctx.store.listFeedback(ALERT_ID)).toHaveLength(1)
      expect(events.memoryUpdated).toHaveLength(1)
      expect(events.feedbackRecorded).toHaveLength(1)

      // Replay same trace: no suppression, no new alert/analysis.
      const empty = new ScriptedAdapter([])
      handle.ctx.llm.setAdapter(empty, 'cassette')
      await handle.ctx.sources.ingestTrace(attackPath, { mode: 'detect', runId: 'run_memory0009' })
      const summary = await handle.ctx.triage.drain()
      expect(summary).toMatchObject({ processed: 0, memory_suppression: 0, ai: 0 })
      expect(empty.requests).toHaveLength(0)
      expect(handle.ctx.store.getCase(ATTACK_CASE_ID)?.status).toBe('malicious')
      expect(handle.ctx.store.listAnalyses(ATTACK_CASE_ID)).toHaveLength(1)
      expect(handle.ctx.store.listAlerts(100)).toHaveLength(1)
      // A similar Case is never suppressed by a confirmed precedent.
      const similar = caseSchema.parse({ ...caseRecord, case_id: 'case_bbbbbbbbbbbbbbbb', run_id: 'run_memory0010' })
      expect(handle.ctx.memory.checkSuppression(similar)).toBeNull()
    } finally {
      await handle.dispose()
    }
  })

  it('scopes suppression to exe+sha+signal subset and supports audit-preserving revoke', async () => {
    const dir = tempDir()
    const handle = await bootReplay(dir.path)
    try {
      await prepareAlert(handle)
      const caseRecord = handle.ctx.store.getCase(ATTACK_CASE_ID)!.packet as AntibodyCase
      const feedback = await handle.ctx.memory.recordFeedback({
        alertId: ALERT_ID,
        verdict: 'false_positive',
        source: 'human',
      })
      const suppression = feedback.suppression!
      expect(suppression.scope.signals).toEqual([
        'SIG_WRITABLE_EXEC',
        'SIG_SENSITIVE_ACCESS',
        'SIG_NONBASELINE_EGRESS',
      ])

      // Different exe, different hash, or missing a scope signal never match.
      const differentExe = caseSchema.parse({
        ...caseRecord,
        subject: { ...caseRecord.subject, exe: '/tmp/.cache/other' },
      })
      const differentSha = caseSchema.parse({
        ...caseRecord,
        subject: { ...caseRecord.subject, exe_sha256: '0'.repeat(64) },
      })
      const narrowerSignals = caseSchema.parse({
        ...caseRecord,
        signals: caseRecord.signals.slice(0, 2),
      })
      const otherSignals = caseSchema.parse({
        ...caseRecord,
        signals: caseRecord.signals.filter(
          (signal) => signal.id === 'SIG_SENSITIVE_ACCESS' || signal.id === 'SIG_NONBASELINE_EGRESS',
        ),
      })
      expect(handle.ctx.memory.checkSuppression(differentExe)).toBeNull()
      expect(handle.ctx.memory.checkSuppression(differentSha)).toBeNull()
      expect(handle.ctx.memory.checkSuppression(narrowerSignals)).toBeNull()
      expect(handle.ctx.memory.checkSuppression(otherSignals)).toBeNull()
      // Superset/subset rule: the exact scope signals suffice even without the
      // generic baseline-deviation signal.
      const scopedSignals = caseSchema.parse({
        ...caseRecord,
        signals: caseRecord.signals.filter((signal) => (suppression.scope.signals as string[]).includes(signal.id)),
      })
      expect(handle.ctx.memory.checkSuppression(scopedSignals)?.id).toBe(suppression.id)

      // Precedent retrieval is structured and scored; hints are bounded.
      const hints = handle.ctx.memory.retrievePrecedents(caseRecord)
      expect(hints).toHaveLength(1)
      expect(hints[0]).toMatchObject({ memory_id: feedback.precedent!.id, type: 'precedent' })
      expect(hints[0]!.summary.length).toBeGreaterThan(10)

      const events = memoryEvents(handle)
      const revoked = handle.ctx.memory.revokeMemory({ id: suppression.id, source: 'human' })
      expect(revoked).toMatchObject({
        idempotent: false,
        already_revoked: false,
        generation: 2,
        previous_generation: 1,
      })
      expect(revoked.memory).toMatchObject({ id: suppression.id, active: false, generation: 2 })
      expect(handle.ctx.memory.generation()).toBe(2)
      expect(handle.ctx.memory.checkSuppression(caseRecord)).toBeNull()
      // Row is preserved for audit; active list drops it.
      expect(handle.ctx.store.getMemoryItem(suppression.id)).toMatchObject({ active: false, generation: 2 })
      expect(handle.ctx.memory.list().total).toBe(2)
      expect(handle.ctx.memory.list({ active: true }).items.map((item) => item.id)).toEqual([feedback.precedent!.id])
      expect(events.memoryUpdated).toEqual([
        { generation: 2, memory_id: suppression.id, type: 'suppression', active: false },
      ])

      const revokeAgain = handle.ctx.memory.revokeMemory({ id: suppression.id, source: 'human' })
      expect(revokeAgain).toMatchObject({
        idempotent: true,
        already_revoked: true,
        generation: 2,
        previous_generation: 2,
      })
      expect(events.memoryUpdated).toHaveLength(1)

      const missing = await expectAntibodyError(() =>
        handle.ctx.memory.revokeMemory({ id: 'mem_0000000000000000' }),
      )
      expect(missing.code).toBe('E_FEEDBACK_INVALID')
      const wrongSource = await expectAntibodyError(() =>
        handle.ctx.memory.revokeMemory({ id: suppression.id, source: 'model' }),
      )
      expect(wrongSource.code).toBe('E_FEEDBACK_INVALID')
    } finally {
      await handle.dispose()
    }
  })

  it('similar new Case retrieves the precedent into prompt/memory_hints and its AI verdict can cite the memory', async () => {
    const dir = tempDir()
    const handle = await bootReplay(dir.path)
    try {
      await prepareAlert(handle)
      const confirmed = await handle.ctx.memory.recordFeedback({
        alertId: ALERT_ID,
        verdict: 'confirmed',
        source: 'human',
      })
      const precedent = confirmed.precedent!
      expect(confirmed.suppression).toBeNull()

      const newCaseId = insertSecondCase(handle, 'case_aaaaaaaaaaaaaaaa', 'run_memory0002')
      const cited = JSON.parse(validCandidateContent) as Record<string, any>
      cited.evidence_refs = [
        ...cited.evidence_refs,
        { kind: 'memory', id: precedent.id, why: 'similar human-confirmed precedent' },
      ]
      const adapter = new ScriptedAdapter([{ content: JSON.stringify(cited), finishReason: 'stop' }])
      handle.ctx.llm.setAdapter(adapter, 'cassette')
      const drafts: Array<{ memory_hints: unknown }> = []
      handle.ctx.on('prompt/collect', (draft, next) => {
        drafts.push({ memory_hints: draft.memory_hints })
        return next()
      })
      const verdicts: Verdict[] = []
      handle.ctx.on('verdict/created', (verdict) => {
        verdicts.push(verdict)
      })

      const summary = await handle.ctx.triage.drain()
      expect(summary).toMatchObject({ processed: 1, ai: 1, memory_suppression: 0 })
      const verdict = summary.verdicts[0]!
      expect(verdict.analysis_origin).toBe('ai')
      expect(verdict.analysis_id).toBe(analysisIdFor(newCaseId, 'ai', 'run_memory0002'))
      expect(verdict.evidence_refs).toContainEqual({
        kind: 'memory',
        id: precedent.id,
        why: 'similar human-confirmed precedent',
      })
      expect(verdicts).toHaveLength(1)

      const expectedHint = {
        memory_id: precedent.id,
        type: 'precedent',
        summary: precedent.content.summary,
      }
      expect(drafts).toHaveLength(1)
      expect(drafts[0]!.memory_hints).toEqual([expectedHint])
      expect(adapter.requests).toHaveLength(1)
      const system = adapter.requests[0]!.messages[0]!.content ?? ''
      expect(system).toContain('Human-authored memory precedents')
      expect(system).toContain(precedent.id)
      expect(system).toContain('Human-confirmed alert')
      const stored = handle.ctx.store.getCase(newCaseId)!
      expect((stored.packet as AntibodyCase).memory_hints).toEqual([expectedHint])
    } finally {
      await handle.dispose()
    }
  })

  it('rejects model/tool/forged memory writes and exposes read-only search_memory with structured filters', async () => {
    const dir = tempDir()
    const handle = await bootReplay(dir.path)
    try {
      await prepareAlert(handle)
      const caseRecord = handle.ctx.store.getCase(ATTACK_CASE_ID)!.packet as AntibodyCase

      // Model/tool sources cannot record feedback or write active memory.
      for (const source of ['model', 'tool', 'event', 'assistant']) {
        const rejected = await expectAntibodyError(() =>
          handle.ctx.memory.recordFeedback({
            alertId: ALERT_ID,
            verdict: 'false_positive',
            source,
          }),
        )
        expect(rejected.code).toBe('E_FEEDBACK_INVALID')
        const created = await expectAntibodyError(() =>
          handle.ctx.memory.createMemory({
            type: 'suppression',
            scope: { exe: '/tmp/x', exe_sha256: 'a'.repeat(64), signals: ['SIG_WRITABLE_EXEC'] },
            content: { summary: 'forged memory via model' },
            source,
          }),
        )
        expect(created.code).toBe('E_FEEDBACK_INVALID')
      }
      expect(handle.ctx.memory.list().total).toBe(0)
      expect(handle.ctx.store.listFeedback(ALERT_ID)).toHaveLength(0)
      expect(handle.ctx.store.getAlert(ALERT_ID)?.status).toBe('open')
      expect(handle.ctx.memory.generation()).toBe(0)

      // Forged source_feedback_id (no matching feedback row) is rejected.
      const forged = await expectAntibodyError(() =>
        handle.ctx.memory.createMemory({
          type: 'precedent',
          scope: { exe: '/tmp/x' },
          content: { summary: 'forged provenance' },
          source: 'human',
          source_feedback_id: 'fb_0000000000000000',
        }),
      )
      expect(forged.code).toBe('E_FEEDBACK_INVALID')
      expect(handle.ctx.memory.list().total).toBe(0)

      // Human CRUD creation works and validates against memory.v1 with a bumped generation.
      const lesson = handle.ctx.memory.createMemory({
        type: 'lesson',
        scope: { exe: '/tmp/.cache/updater', signals: ['SIG_SENSITIVE_ACCESS'] },
        content: { summary: 'Human lesson: verify admin credential rotation windows' },
        source: 'human',
        actor: 'human:analyst@host-lab-01',
      })
      expect(lesson.generation).toBe(1)
      expect(assertMemoryItem(lesson.memory)).toMatchObject({
        type: 'lesson',
        active: true,
        actor: 'human:analyst@host-lab-01',
        generation: 1,
      })
      const invalid = await expectAntibodyError(() =>
        handle.ctx.memory.createMemory({
          type: 'suppression',
          scope: { exe: '/tmp/x' },
          content: { summary: 'missing sha and signals' },
          source: 'human',
        }),
      )
      expect(invalid.code).toBe('E_FEEDBACK_INVALID')

      const feedback = await handle.ctx.memory.recordFeedback({
        alertId: ALERT_ID,
        verdict: 'false_positive',
        source: 'human',
      })
      expect(feedback.generation).toBe(2)
      expect(feedback.previous_generation).toBe(1)
      const suppressionId = feedback.suppression!.id
      const precedentId = feedback.precedent!.id

      // search_memory is a registered, read-only, allowlisted tool.
      expect(handle.ctx.tools.registered()).toContain('search_memory')
      const tool = handle.ctx.tools.getTool('search_memory')!
      expect(tool).toMatchObject({ name: 'search_memory', version: 'v1', readOnly: true })
      expect(tool.parameters).toMatchObject({ type: 'object', additionalProperties: false })

      const invoke = (name: string, args: unknown) =>
        handle.ctx.tools.execute(
          {
            id: `call_${name}`,
            name,
            arguments: typeof args === 'string' ? args : JSON.stringify(args),
            case_id: ATTACK_CASE_ID,
          },
          { case: caseRecord },
        )

      const byExe = await invoke('search_memory', { exe: '/tmp/.cache/updater' })
      expect(byExe.ok).toBe(true)
      const exePayload = JSON.parse(byExe.content)
      expect(exePayload.count).toBe(3)
      expect(exePayload.memories.map((item: any) => item.id).sort()).toEqual(
        [suppressionId, precedentId, lesson.memory.id].sort(),
      )
      const suppressionPayload = exePayload.memories.find((item: any) => item.id === suppressionId)
      expect(suppressionPayload).toMatchObject({
        memory_id: suppressionId,
        type: 'suppression',
        summary: expect.stringContaining('Human-marked false positive'),
        active: true,
        generation: 2,
        source_feedback_id: EXPECTED_FEEDBACK_ID,
      })

      const bySignals = await invoke('search_memory', {
        signals: ['SIG_NONBASELINE_EGRESS'],
      })
      expect(JSON.parse(bySignals.content).memories.map((item: any) => item.memory_id).sort()).toEqual(
        [suppressionId, precedentId].sort(),
      )
      const byTypes = await invoke('search_memory', {
        exe: '/tmp/.cache/updater',
        types: ['suppression'],
      })
      expect(JSON.parse(byTypes.content).memories.map((item: any) => item.memory_id)).toEqual([suppressionId])
      const byPath = await invoke('search_memory', { pathGlob: '/home/*/.ssh/*' })
      expect(JSON.parse(byPath.content).memories.map((item: any) => item.memory_id)).toEqual([precedentId])
      const byRemote = await invoke('search_memory', { remote: '198.51.100.23:443' })
      expect(JSON.parse(byRemote.content).memories.map((item: any) => item.memory_id)).toEqual([precedentId])
      const byRemoteHost = await invoke('search_memory', { remote: '198.51.100.23' })
      expect(JSON.parse(byRemoteHost.content).memories.map((item: any) => item.memory_id)).toEqual([precedentId])
      const limited = await invoke('search_memory', { exe: '/tmp/.cache/updater', limit: 1 })
      expect(JSON.parse(limited.content).memories).toHaveLength(1)
      expect(JSON.parse(limited.content).total).toBe(3)

      // Write-ish arguments to the read-only tool and unknown write tools are denied.
      const writeArgs = await invoke('search_memory', { exe: '/tmp/.cache/updater', active: false })
      expect(writeArgs.ok).toBe(false)
      expect(writeArgs.error_code).toBe('E_TOOL_DENIED')
      const writeContent = await invoke('search_memory', { content: { summary: 'forged' } })
      expect(writeContent.ok).toBe(false)
      expect(writeContent.error_code).toBe('E_TOOL_DENIED')
      const writeTool = await invoke('feedback_mark', { alert_id: ALERT_ID, verdict: 'false_positive' })
      expect(writeTool.ok).toBe(false)
      expect(writeTool.error_code).toBe('E_TOOL_DENIED')
      const memoryWriteTool = await invoke('memory_write', { summary: 'injected memory' })
      expect(memoryWriteTool.ok).toBe(false)
      expect(memoryWriteTool.error_code).toBe('E_TOOL_DENIED')

      // No tool call changed memory contents or generation.
      const listed = handle.ctx.memory.list()
      expect(listed.total).toBe(3)
      expect(listed.generation).toBe(2)
      expect(listed.items.filter((item) => item.active)).toHaveLength(3)
      const audit = handle.ctx.store.listLlmSteps(ATTACK_CASE_ID, 1000)
      expect(audit.some((row) => row.tool_name === 'feedback_mark' && row.tool_status === 'denied')).toBe(true)
      expect(audit.some((row) => row.tool_name === 'search_memory' && row.tool_status === 'ok')).toBe(true)
    } finally {
      await handle.dispose()
    }
  })

  it('memory list/type validation, generation and Cordis effect cleanup leave no residue', async () => {
    const dir = tempDir()
    const ctx = new Context()
    const fibers: Fiber[] = []
    const add = async (service: unknown, config?: unknown): Promise<void> => {
      const fiber = ctx.use(service as never, config as never)
      fibers.push(fiber)
      await fiber
    }
    try {
      await add(StoreService, { dataDir: dir.path })
      await add(PolicyService, { profile: 'replay' })
      await add(CasesService)
      await add(LlmService)
      await add(ToolsService)
      const baseVersion = ctx.tools.toolsVersion()
      expect(ctx.tools.registered()).not.toContain('search_memory')
      expect(ctx.tools.registered()).toHaveLength(6)

      const memoryFiber = ctx.use(MemoryService as never)
      await memoryFiber
      expect(ctx.tools.registered()).toContain('search_memory')
      expect(ctx.tools.registered()).toHaveLength(7)
      const withMemoryVersion = ctx.tools.toolsVersion()
      expect(withMemoryVersion).not.toBe(baseVersion)
      expect(ctx.llm.status().tools_version).toBe(withMemoryVersion)
      expect((ctx as unknown as { memory?: unknown }).memory).toBeDefined()

      // Tool registration is disposed with the memory fiber and reverts tools_version.
      await memoryFiber.dispose()
      expect(ctx.tools.registered()).not.toContain('search_memory')
      expect(ctx.tools.registered()).toHaveLength(6)
      expect(ctx.tools.toolsVersion()).toBe(baseVersion)
      expect(ctx.llm.status().tools_version).toBe(baseVersion)
      expect((ctx as unknown as { memory?: unknown }).memory).toBeUndefined()

      // list options are validated.
      const store = ctx.store
      expect(() => listMemoryItems(store, { type: 'bogus' as never })).toThrow(AntibodyError)
      expect(() => listMemoryItems(store, { limit: 0 })).toThrow(AntibodyError)
      expect(listMemoryItems(store, { limit: 1000 })).toEqual({ items: [], total: 0, generation: 0 })
      expect(memoryGeneration(store)).toBe(0)
      const badCreate = await expectAntibodyError(() =>
        createMemoryItem(store, {
          type: 'suppression',
          scope: { exe: '/tmp/x' },
          content: { summary: 'bad scope' },
          source: 'human',
        }),
      )
      expect(badCreate.code).toBe('E_FEEDBACK_INVALID')
      expect(MEMORY_TYPES).toHaveLength(4)
      expect(SIGNAL_IDS).toHaveLength(4)
    } finally {
      for (const fiber of [...fibers].reverse()) await fiber.dispose().catch(() => undefined)
    }
  })

  it('persisted memory rows satisfy memory.v1 and feedback rows are idempotent at the store seam', () => {
    const dir = tempDir()
    const handlePromise = bootReplay(dir.path)
    return handlePromise.then(async (handle) => {
      try {
        const lines = readFixtureNdjson<Record<string, any>>('traces', 'attack.trace.ndjson')
        expect(lines.length).toBe(5)
        await prepareAlert(handle)
        const result = await handle.ctx.memory.recordFeedback({
          alertId: ALERT_ID,
          verdict: 'false_positive',
          source: 'human',
        })
        for (const item of handle.ctx.memory.list().items) assertMemoryItem(item)
        expect(result.suppression?.id).toMatch(/^mem_[a-f0-9]{16}$/)
        expect(result.precedent?.id).toMatch(/^mem_[a-f0-9]{16}$/)
        expect(result.feedback.feedback_id).toMatch(/^fb_[a-f0-9]{16}$/)
      } finally {
        await handle.dispose()
      }
    })
  })
})

describe('N14 memory hardening (M-9/H-2)', () => {
  it('H-2: search_memory rejects pathological pathGlob with E_TOOL_DENIED', async () => {
    const dir = tempDir()
    const handle = await bootReplay(dir.path)
    try {
      await prepareAlert(handle)
      const caseRecord = handle.ctx.store.getCase(ATTACK_CASE_ID)!.packet as AntibodyCase
      const pathological = '**/'.repeat(100) + 'x'
      const started = Date.now()
      const result = await handle.ctx.tools.execute(
        {
          id: 'call_bad_glob',
          name: 'search_memory',
          arguments: JSON.stringify({ pathGlob: pathological }),
          case_id: ATTACK_CASE_ID,
        },
        { case: caseRecord },
      )
      expect(Date.now() - started).toBeLessThan(100)
      expect(result.ok).toBe(false)
      expect(result.error_code).toBe('E_TOOL_DENIED')
      const direct = await expectAntibodyError(() =>
        handle.ctx.memory.searchMemory({ pathGlob: pathological }),
      )
      expect(direct.code).toBe('E_TOOL_DENIED')
    } finally {
      await handle.dispose()
    }
  })

  it('requires an explicit human source for create/revoke (undefined and model are rejected)', async () => {
    const dir = tempDir()
    const handle = await bootReplay(dir.path)
    try {
      const missingCreate = await expectAntibodyError(() =>
        handle.ctx.memory.createMemory({
          type: 'lesson',
          scope: { exe: '/tmp/x' },
          content: { summary: 'missing source' },
        }),
      )
      expect(missingCreate.code).toBe('E_FEEDBACK_INVALID')
      const missingFeedbackSource = await expectAntibodyError(() =>
        handle.ctx.memory.recordFeedback({ alertId: ALERT_ID, verdict: 'false_positive' }),
      )
      expect(missingFeedbackSource.code).toBe('E_FEEDBACK_INVALID')
      const directCreate = await expectAntibodyError(() =>
        createMemoryItem(handle.ctx.store, {
          type: 'lesson',
          scope: { exe: '/tmp/x' },
          content: { summary: 'direct missing source' },
        }),
      )
      expect(directCreate.code).toBe('E_FEEDBACK_INVALID')

      const created = handle.ctx.memory.createMemory({
        type: 'lesson',
        scope: { exe: '/tmp/x' },
        content: { summary: 'explicit human source lesson' },
        source: 'human',
      })
      const missingRevoke = await expectAntibodyError(() =>
        handle.ctx.memory.revokeMemory({ id: created.memory.id }),
      )
      expect(missingRevoke.code).toBe('E_FEEDBACK_INVALID')
      const revoked = handle.ctx.memory.revokeMemory({
        id: created.memory.id,
        source: 'human',
      })
      expect(revoked.idempotent).toBe(false)
      expect(revoked.memory.active).toBe(false)
    } finally {
      await handle.dispose()
    }
  })

  it('keeps generations unique across two concurrent SQLite connections/processes', async () => {
    const dir = tempDir()
    const root = fileURLToPath(new URL('../../../', import.meta.url))
    const storeUrl = pathToFileURL(join(root, 'packages/store/dist/index.js')).href
    const memoryUrl = pathToFileURL(join(root, 'packages/memory/dist/index.js')).href
    const barrier = join(dir.path, 'go')
    const script = `
import fs from 'node:fs';
import { openStore } from ${JSON.stringify(storeUrl)};
import { createMemoryItem } from ${JSON.stringify(memoryUrl)};
const dataDir = process.env.AB_DATA_DIR;
const worker = process.env.AB_WORKER;
const barrier = process.env.AB_BARRIER;
const store = openStore({ dataDir });
fs.writeFileSync(process.env.AB_READY, 'ready');
while (!fs.existsSync(barrier)) await new Promise((resolve) => setTimeout(resolve, 2));
for (let i = 0; i < 12; i++) {
  createMemoryItem(store, {
    type: 'lesson',
    scope: { exe: '/tmp/x' },
    content: { summary: worker + '-' + i + '-lesson' },
    source: 'human',
    actor: 'human:test',
    now: new Date().toISOString(),
  });
}
store.close();
`
    const execFileAsync = promisify(execFile)
    const ready1 = join(dir.path, 'ready-1')
    const ready2 = join(dir.path, 'ready-2')
    const spawnWorker = (worker: string, ready: string) =>
      execFileAsync(process.execPath, ['--input-type=module', '-e', script], {
        env: {
          ...process.env,
          AB_DATA_DIR: dir.path,
          AB_WORKER: worker,
          AB_BARRIER: barrier,
          AB_READY: ready,
        },
      })
    const waitFile = async (file: string): Promise<void> => {
      const deadline = Date.now() + 5000
      while (!existsSync(file) && Date.now() < deadline) {
        await new Promise((resolve) => setTimeout(resolve, 5))
      }
      expect(existsSync(file)).toBe(true)
    }
    const first = spawnWorker('w1', ready1)
    await waitFile(ready1)
    const second = spawnWorker('w2', ready2)
    await waitFile(ready2)
    writeFileSync(barrier, 'go')
    const [r1, r2] = await Promise.all([first, second])
    expect(r1.stderr).toBe('')
    expect(r2.stderr).toBe('')

    const store = openStore({ dataDir: dir.path, readOnly: true })
    try {
      const rows = store.listMemoryItems(undefined, 1000)
      expect(rows).toHaveLength(24)
      const generations = rows.map((row) => row.generation).sort((a, b) => a - b)
      expect(generations).toEqual(Array.from({ length: 24 }, (_, i) => i + 1))
    } finally {
      store.close()
    }
  })
})
