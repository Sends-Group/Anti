import { spawn } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import {
  AntibodyError,
  alertIdFor,
  alertSchema,
  analysisIdFor,
  caseSchema,
  validatePolicy,
  verdictSchema,
  type AntibodyCase,
  type Alert,
  type ChatResponse,
  type PolicySnapshot,
  type ResponseExecution,
} from '@antibody/core'
import { createProfileContext, replayTrace, showAlert, type ProfileContext } from '@antibody/control'
import {
  OsExecutor,
  PF_KTHREAD,
  assertBlockExplicitlyConfirmed,
  createDefaultOsBackend,
  planResponse,
  readProcStat,
  type OsBackend,
  type OsProcessStat,
  type ResponseServiceOptions,
} from '@antibody/response'
import { loadTraceFile } from '@antibody/source'
import {
  ScriptedAdapter,
  createTempDataDir,
  fixturePath,
  readFixtureJson,
} from '@antibody/testkit'

const cleanPath = fixturePath('traces', 'clean.trace.ndjson')
const attackPath = fixturePath('traces', 'attack.trace.ndjson')
const ATTACK_CASE_ID = 'case_2319a88aef29fa00'
const ALERT_ID = 'al_876c90b4ef564b34'
const cassette = readFixtureJson<Record<string, any>>('cassettes', 'attack-chain.cassette.json')
const maliciousContent = cassette.entries[1].response.content as string
const attackCaseFixture = readFixtureJson<AntibodyCase>('cases', 'attack.case.json')
const memoryFixture = readFixtureJson<Record<string, any>>('memory', 'suppression.memory.json')

function jsonResponse(content: string, usage = { promptTokens: 100, completionTokens: 30, totalTokens: 130 }): ChatResponse {
  return { content, finishReason: 'stop', usage }
}

function toolCallsResponse(): ChatResponse {
  return {
    content: null,
    toolCalls: [
      { id: 'call_1', name: 'get_case', arguments: '{}' },
      { id: 'call_2', name: 'query_events', arguments: '{"limit":100}' },
    ],
    finishReason: 'tool_calls',
    usage: { promptTokens: 80, completionTokens: 20, totalTokens: 100 },
  }
}

function maliciousSteps(): ScriptedAdapter {
  return new ScriptedAdapter([toolCallsResponse(), jsonResponse(maliciousContent)], { name: 'cassette' })
}

class FakeOsBackend implements OsBackend {
  procs = new Map<number, OsProcessStat>()
  signals: Array<{ pid: number; signal: 'SIGTERM' | 'SIGKILL' }> = []
  delays: number[] = []
  errorsOnSignal = new Map<string, Error>()
  onSignal?: (pid: number, signal: 'SIGTERM' | 'SIGKILL') => void
  selfPidValue = 9001
  parentPidValue = 9000

  readStat(pid: number): OsProcessStat | null {
    const stat = this.procs.get(pid)
    return stat ? { ...stat } : null
  }

  signal(pid: number, signal: 'SIGTERM' | 'SIGKILL'): void {
    this.signals.push({ pid, signal })
    const error = this.errorsOnSignal.get(`${pid}:${signal}`)
    if (error) throw error
    this.onSignal?.(pid, signal)
  }

  async delay(ms: number): Promise<void> {
    this.delays.push(ms)
  }

  selfPid(): number {
    return this.selfPidValue
  }

  parentPid(): number {
    return this.parentPidValue
  }
}

function subjectStat(overrides: Partial<OsProcessStat> = {}): OsProcessStat {
  return {
    pid: 4242,
    state: 'S',
    ppid: 4100,
    flags: 0,
    starttimeTicks: 987654,
    ...overrides,
  }
}

async function bootReplay(
  dataDir: string,
  policyOverrides: Record<string, unknown> = {},
  responseOptions: ResponseServiceOptions = {},
): Promise<ProfileContext> {
  return createProfileContext('replay', {
    policy: {
      profile: 'replay',
      data_dir: dataDir,
      mode: 'detect',
      ...policyOverrides,
    },
    dataDir,
    response: responseOptions,
  })
}

async function createAttackCase(handle: ProfileContext, runId = 'run_resp0001'): Promise<string> {
  const clean = loadTraceFile(cleanPath)
  await handle.ctx.sources.ingestTrace(cleanPath, { mode: 'learn' })
  handle.ctx.cases.learnBaselineFromEvents(clean.events, {
    traceId: clean.trace_id,
    source: 'replay',
    generatedAt: clean.events[clean.events.length - 1]!.ts,
    activate: true,
  })
  const summary = await handle.ctx.sources.ingestTrace(attackPath, { mode: 'detect', runId })
  expect(summary.cases_created).toBe(1)
  expect(summary.case_ids[0]).toBe(ATTACK_CASE_ID)
  return ATTACK_CASE_ID
}

async function expectError(fn: () => unknown): Promise<AntibodyError> {
  try {
    await fn()
  } catch (error) {
    expect(error).toBeInstanceOf(AntibodyError)
    return error as AntibodyError
  }
  throw new Error('expected AntibodyError')
}

const tempDirs: Array<{ cleanup(): void }> = []
function tempDir() {
  const dir = createTempDataDir()
  tempDirs.push(dir)
  return dir
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) dir.cleanup()
})

function alertFromStore(handle: ProfileContext, alertId = ALERT_ID): Alert {
  const row = handle.ctx.store.getAlert(alertId)
  expect(row).not.toBeNull()
  return alertSchema.parse(row!.record)
}

describe('response alerts: alert.v1 generation, arbitration and audit (N7)', () => {
  it('A2/A9: AI malicious verdict generates deterministic alert.v1 with evidence, entities, redaction and idempotency', async () => {
    const dir = tempDir()
    const backend = new FakeOsBackend()
    const handle = await bootReplay(dir.path, {}, { osBackend: backend })
    try {
      handle.ctx.llm.setAdapter(maliciousSteps(), 'cassette')
      const executed: ResponseExecution[] = []
      handle.ctx.on('response/executed', (execution) => {
        executed.push(execution)
      })
      await createAttackCase(handle, 'run_resp0001')
      const drain = await handle.ctx.triage.drain()
      expect(drain.ai).toBe(1)
      const verdict = drain.verdicts[0]!
      expect(verdict.analysis_origin).toBe('ai')

      const alert = alertFromStore(handle)
      expect(alert.schema).toBe('antibody.alert.v1')
      expect(alert.alert_id).toBe(ALERT_ID)
      expect(alert.alert_id).toBe(alertIdFor(ATTACK_CASE_ID))
      expect(alert.analysis_id).toBe(verdict.analysis_id)
      expect(alert.analysis_id).toBe(analysisIdFor(ATTACK_CASE_ID, 'ai', 'run_resp0001'))
      expect(alert.case_id).toBe(ATTACK_CASE_ID)
      expect(alert.analysis_origin).toBe('ai')
      expect(alert.ai_generated).toBe(true)
      expect(alert.degraded_reason).toBeNull()
      expect(alert.verdict).toBe('malicious')
      expect(alert.severity).toBe('high')
      expect(alert.confidence).toBeGreaterThanOrEqual(0.8)
      expect(alert.recommended_action).toBe('block_process')
      expect(alert.evidence_refs).toHaveLength(3)
      expect(alert.evidence_refs.map((ref) => ref.kind)).toEqual(['event', 'event', 'event'])
      for (const ref of alert.evidence_refs) {
        expect(ref.kind).toBe('event')
        if (ref.kind === 'event') {
          const event = handle.ctx.store.getEvent(ref.id)
          expect(event).not.toBeNull()
          expect(ref.ts).toBe(event!.ts)
          expect(ref.event_kind).toBe(event!.kind)
          expect(ref.why.length).toBeGreaterThan(0)
        }
      }
      expect(alert.evidence_refs.map((ref) => (ref.kind === 'event' ? ref.event_kind : null))).toEqual([
        'process.exec',
        'file.access',
        'net.connect',
      ])
      expect(alert.entities.subject).toMatchObject({
        pid: 4242,
        ppid: 4100,
        uid: 1000,
        exe: '/tmp/.cache/updater',
        start_time_ticks: 987654,
      })
      expect(alert.entities.file_paths).toEqual(['/home/alice/.ssh/id_rsa'])
      expect(alert.entities.remote_endpoints).toEqual(['198.51.100.23:443'])
      expect(alert.entities.event_time_start).toBe('2026-12-16T05:00:10.000Z')
      expect(alert.entities.event_time_end).toBe('2026-12-16T05:00:10.900Z')
      expect(alert.trigger_signals.map((signal) => signal.id)).toEqual([
        'SIG_WRITABLE_EXEC',
        'SIG_SENSITIVE_ACCESS',
        'SIG_NONBASELINE_EGRESS',
        'SIG_BASELINE_DEVIATION',
      ])
      expect(alert.redaction).toEqual({ applied: true, rules: ['sensitive_flag', 'sensitive_key_value'] })
      expect(alert.model_meta).toMatchObject({ adapter: 'cassette', model: 'antibody-triage', prompt_version: 'triage-v1' })
      expect(alert.response).toMatchObject({
        configured_mode: 'notify',
        planned_action: 'block_process',
        action: 'notify',
        status: 'notified',
        executor: 'notify',
        idempotency_key: ALERT_ID,
      })
      expect(alert.response.detail).toContain('notify')

      expect(backend.signals).toEqual([])
      expect(executed).toHaveLength(1)
      expect(executed[0]).toMatchObject({
        alert_id: ALERT_ID,
        case_id: ATTACK_CASE_ID,
        configured_mode: 'notify',
        action: 'notify',
        status: 'notified',
        executor: 'notify',
      })

      const actions = handle.ctx.store.listResponseActions(ALERT_ID, 10)
      expect(actions).toHaveLength(1)
      expect(actions[0]).toMatchObject({
        alert_id: ALERT_ID,
        case_id: ATTACK_CASE_ID,
        idempotency_key: ALERT_ID,
        action: 'notify',
        executor: 'notify',
        status: 'notified',
        target_pid: null,
      })
      const logPath = join(dir.path, 'logs', 'agent.jsonl')
      expect(existsSync(logPath)).toBe(true)
      const logLines = readFileSync(logPath, 'utf8').trim().split('\n')
      expect(logLines).toHaveLength(1)
      const logEntry = JSON.parse(logLines[0]!) as Record<string, unknown>
      expect(logEntry).toMatchObject({
        schema: 'antibody.alert.v1',
        event: 'alert.notify',
        alert_id: ALERT_ID,
        case_id: ATTACK_CASE_ID,
        action: 'notify',
        status: 'notified',
        executor: 'notify',
      })
      expect(handle.ctx.response.status()).toMatchObject({
        alerts_generated: 1,
        notified: 1,
        executed: 0,
        refused: 0,
        failed: 0,
        last_alert_id: ALERT_ID,
      })

      const parsedVerdict = verdictSchema.parse(handle.ctx.store.getAnalysis(alert.analysis_id)!.record)
      const again = await handle.ctx.response.handleVerdict(parsedVerdict)
      expect(again?.alert_id).toBe(ALERT_ID)
      expect(handle.ctx.store.listAlerts(100)).toHaveLength(1)
      expect(handle.ctx.store.listResponseActions(ALERT_ID, 10)).toHaveLength(1)
      expect(readFileSync(logPath, 'utf8').trim().split('\n')).toHaveLength(1)
      expect(executed).toHaveLength(1)
      expect(backend.signals).toEqual([])

      const shown = showAlert(ALERT_ID, dir.path)
      expect(shown.alert.alert_id).toBe(ALERT_ID)
      expect(shown.status).toBe('open')
      expect(shown.analysis).toMatchObject({
        analysis_id: alert.analysis_id,
        analysis_origin: 'ai',
        verdict: 'malicious',
        model_meta: alert.model_meta,
      })
      expect(shown.response_actions).toHaveLength(1)
      expect(shown.response_actions[0]!.status).toBe('notified')
      expect(shown.llm_steps.some((step) => step.kind === 'tool_call')).toBe(true)
      expect(shown.llm_steps.some((step) => step.kind === 'llm_request')).toBe(true)
      expect(shown.evidence).toHaveLength(3)
      for (const item of shown.evidence) {
        expect(item.event).not.toBeNull()
      }
    } finally {
      await handle.dispose()
    }
  })

  it('A4: clean/benign and memory-suppressed verdicts generate no alerts or response actions', async () => {
    const dir = tempDir()
    const backend = new FakeOsBackend()
    const handle = await bootReplay(dir.path, {}, { osBackend: backend })
    try {
      const benignContent = JSON.stringify({
        verdict: 'benign',
        severity: 'info',
        confidence: 0.95,
        reasoning: 'baseline activity with no suspicious metadata chain',
        evidence_refs: [],
        recommended_action: 'notify',
      })
      handle.ctx.llm.setAdapter(
        new ScriptedAdapter([toolCallsResponse(), jsonResponse(benignContent)], { name: 'cassette' }),
        'cassette',
      )
      await createAttackCase(handle, 'run_benign0001')
      const benignDrain = await handle.ctx.triage.drain()
      expect(benignDrain.verdicts[0]!.verdict).toBe('benign')
      expect(handle.ctx.store.listAlerts(100)).toHaveLength(0)
      expect(handle.ctx.store.listResponseActions(undefined, 100)).toHaveLength(0)
      expect(handle.ctx.response.status().alerts_generated).toBe(0)
      expect(backend.signals).toEqual([])

      const dir2 = tempDir()
      const handle2 = await bootReplay(dir2.path, {}, { osBackend: backend })
      try {
        handle2.ctx.store.insertMemoryItem({
          id: memoryFixture.id,
          type: memoryFixture.type,
          scope: memoryFixture.scope,
          content: memoryFixture.content,
          active: true,
          source_feedback_id: memoryFixture.source_feedback_id,
          actor: 'human:analyst@host-lab-01',
          created_at: memoryFixture.created_at,
          generation: memoryFixture.generation,
        })
        handle2.ctx.llm.setAdapter(maliciousSteps(), 'cassette')
        await createAttackCase(handle2, 'run_suppressed01')
        const suppressed = await handle2.ctx.triage.drain()
        expect(suppressed.memory_suppression).toBe(1)
        expect(handle2.ctx.store.listAlerts(100)).toHaveLength(0)
        expect(handle2.ctx.store.listResponseActions(undefined, 100)).toHaveLength(0)
        expect(handle2.ctx.response.status().alerts_generated).toBe(0)
        expect(existsSync(join(dir2.path, 'logs', 'agent.jsonl'))).toBe(false)
      } finally {
        await handle2.dispose()
      }
    } finally {
      await handle.dispose()
    }
  })

  it('A5: dry-run records a rehearsal with no notify output and no OS side effects', async () => {
    const dir = tempDir()
    const backend = new FakeOsBackend()
    const handle = await bootReplay(dir.path, { response_mode: 'dry-run' }, { osBackend: backend })
    try {
      handle.ctx.llm.setAdapter(maliciousSteps(), 'cassette')
      await createAttackCase(handle, 'run_dryrun001')
      await handle.ctx.triage.drain()

      const alert = alertFromStore(handle)
      expect(alertSchema.safeParse(alert).success).toBe(true)
      expect(alert.response).toMatchObject({
        configured_mode: 'dry-run',
        planned_action: 'block_process',
        action: 'dry_run',
        status: 'would_execute',
        executor: 'dry-run',
        idempotency_key: ALERT_ID,
      })
      const actions = handle.ctx.store.listResponseActions(ALERT_ID, 10)
      expect(actions).toHaveLength(1)
      expect(actions[0]).toMatchObject({
        action: 'dry_run',
        executor: 'dry-run',
        status: 'would_execute',
        target_pid: null,
      })
      expect(backend.signals).toEqual([])
      expect(existsSync(join(dir.path, 'logs', 'agent.jsonl'))).toBe(false)
      expect(handle.ctx.response.status()).toMatchObject({ alerts_generated: 1, dry_run: 1, notified: 0 })
    } finally {
      await handle.dispose()
    }
  })

  it('A5: block requires explicit enabled+confirmed policy; replay defaults to simulated block', async () => {
    const dir = tempDir()
    const unconfirmed = await expectError(() =>
      validatePolicy({ profile: 'replay', response_mode: 'block' }),
    )
    expect(unconfirmed.code).toBe('E_POLICY_INVALID')
    const unconfirmedEnabled = await expectError(() =>
      validatePolicy({
        profile: 'replay',
        response_mode: 'block',
        block: { enabled: true, confirmed: false },
      }),
    )
    expect(unconfirmedEnabled.code).toBe('E_POLICY_INVALID')
    const enabledUnderNotify = await expectError(() =>
      validatePolicy({ profile: 'replay', response_mode: 'notify', block: { enabled: true, confirmed: true } }),
    )
    expect(enabledUnderNotify.code).toBe('E_POLICY_INVALID')
    expect(() =>
      assertBlockExplicitlyConfirmed({
        response_mode: 'block',
        block: { enabled: true, confirmed: false, min_severity: 'high', min_confidence: 0.8 },
      } as unknown as PolicySnapshot),
    ).toThrowError(AntibodyError)

    const replayDir = join(dir.path, 'no-data')
    const invalidReplay = await expectError(() =>
      replayTrace({
        traceFile: attackPath,
        dataDir: replayDir,
        responseMode: 'block',
      }),
    )
    expect(invalidReplay.code).toBe('E_POLICY_INVALID')
    expect(existsSync(replayDir)).toBe(false)

    const backend = new FakeOsBackend()
    backend.procs.set(4242, subjectStat())
    const handle = await bootReplay(
      dir.path,
      {
        response_mode: 'block',
        block: { enabled: true, confirmed: true, min_severity: 'high', min_confidence: 0.8 },
        replay: { actions: 'simulated' },
      },
      { osBackend: backend },
    )
    try {
      expect(handle.ctx.policy.get()?.seams.response_executor).toBe('simulated')
      handle.ctx.llm.setAdapter(maliciousSteps(), 'cassette')
      await createAttackCase(handle, 'run_simblock01')
      await handle.ctx.triage.drain()
      const alert = alertFromStore(handle)
      expect(alert.response).toMatchObject({
        configured_mode: 'block',
        planned_action: 'block_process',
        action: 'block_process',
        status: 'simulated',
        executor: 'simulated',
        idempotency_key: ALERT_ID,
      })
      expect(alert.response.detail).toContain('simulated')
      expect(backend.signals).toEqual([])
      expect(backend.delays).toEqual([])
      const actions = handle.ctx.store.listResponseActions(ALERT_ID, 10)
      expect(actions).toHaveLength(1)
      expect(actions[0]).toMatchObject({
        action: 'block_process',
        executor: 'simulated',
        status: 'simulated',
        target_pid: 4242,
      })
      expect(existsSync(join(dir.path, 'logs', 'agent.jsonl'))).toBe(false)
      expect(handle.ctx.response.status()).toMatchObject({
        alerts_generated: 1,
        simulated: 1,
        executed: 0,
        notified: 0,
      })
    } finally {
      await handle.dispose()
    }
  })

  it('A5: confirmed block + replay-actions=os terminates the subject via SIGTERM->500ms->SIGKILL and is idempotent', async () => {
    const dir = tempDir()
    const backend = new FakeOsBackend()
    backend.procs.set(4242, subjectStat())
    let pendingDuringSignal: string | null = null
    let handleRef: ProfileContext | null = null
    backend.onSignal = (pid, signal) => {
      if (signal === 'SIGTERM' && handleRef) {
        const actions = handleRef.ctx.store.listResponseActions(ALERT_ID, 10)
        pendingDuringSignal = actions.length === 1 ? actions[0]!.status : `count=${actions.length}`
      }
      if (signal === 'SIGKILL') backend.procs.delete(pid)
    }
    const handle = await bootReplay(
      dir.path,
      {
        response_mode: 'block',
        block: { enabled: true, confirmed: true, min_severity: 'high', min_confidence: 0.8 },
        replay: { actions: 'os' },
      },
      { osBackend: backend },
    )
    handleRef = handle
    try {
      expect(handle.ctx.policy.get()?.seams.response_executor).toBe('os')
      handle.ctx.llm.setAdapter(maliciousSteps(), 'cassette')
      const executedEvents: ResponseExecution[] = []
      handle.ctx.on('response/executed', (execution) => executedEvents.push(execution))
      await createAttackCase(handle, 'run_osblock001')
      await handle.ctx.triage.drain()

      const alert = alertFromStore(handle)
      expect(alertSchema.safeParse(alert).success).toBe(true)
      expect(alert.response).toMatchObject({
        configured_mode: 'block',
        planned_action: 'block_process',
        action: 'block_process',
        status: 'executed',
        executor: 'os',
        idempotency_key: ALERT_ID,
      })
      expect(alert.response.detail).toContain('SIGKILL')
      expect(backend.signals).toEqual([
        { pid: 4242, signal: 'SIGTERM' },
        { pid: 4242, signal: 'SIGKILL' },
      ])
      expect(backend.delays).toEqual([500])
      const actions = handle.ctx.store.listResponseActions(ALERT_ID, 10)
      expect(actions).toHaveLength(1)
      expect(actions[0]).toMatchObject({
        action: 'block_process',
        executor: 'os',
        status: 'executed',
        target_pid: 4242,
      })
      expect(executedEvents).toHaveLength(1)
      expect(executedEvents[0]).toMatchObject({ alert_id: ALERT_ID, status: 'executed', executor: 'os' })
      // L-2: a pending response action is persisted before any OS signal is sent.
      expect(pendingDuringSignal).toBe('pending')
      expect(handle.ctx.response.status()).toMatchObject({ alerts_generated: 1, executed: 1 })

      const repeat = await handle.ctx.response.executeAlert(ALERT_ID)
      expect(repeat).toMatchObject({
        alert_id: ALERT_ID,
        status: 'executed',
        action: 'block_process',
        executor: 'os',
        idempotency_key: ALERT_ID,
      })
      expect(backend.signals).toHaveLength(2)
      expect(handle.ctx.store.listResponseActions(ALERT_ID, 10)).toHaveLength(1)
      expect(handle.ctx.store.listAlerts(100)).toHaveLength(1)
    } finally {
      await handle.dispose()
    }
  })

  it('A5/A9: forged starttime is refused with E_BLOCK_REFUSED audit and no signal', async () => {
    const dir = tempDir()
    const backend = new FakeOsBackend()
    backend.procs.set(4242, subjectStat({ starttimeTicks: 111111 }))
    const handle = await bootReplay(
      dir.path,
      {
        response_mode: 'block',
        block: { enabled: true, confirmed: true, min_severity: 'high', min_confidence: 0.8 },
        replay: { actions: 'os' },
      },
      { osBackend: backend },
    )
    try {
      handle.ctx.llm.setAdapter(maliciousSteps(), 'cassette')
      const executedEvents: ResponseExecution[] = []
      handle.ctx.on('response/executed', (execution) => executedEvents.push(execution))
      await createAttackCase(handle, 'run_forged0001')
      await handle.ctx.triage.drain()

      const alert = alertFromStore(handle)
      expect(alert.response).toMatchObject({
        configured_mode: 'block',
        planned_action: 'block_process',
        action: 'block_process',
        status: 'refused',
        executor: 'os',
        idempotency_key: ALERT_ID,
      })
      expect(alert.response.detail).toContain('E_BLOCK_REFUSED')
      expect(alert.response.detail).toContain('starttime mismatch')
      expect(backend.signals).toEqual([])
      expect(backend.delays).toEqual([])
      const actions = handle.ctx.store.listResponseActions(ALERT_ID, 10)
      expect(actions).toHaveLength(1)
      expect(actions[0]).toMatchObject({ status: 'refused', executor: 'os', action: 'block_process', target_pid: 4242 })
      expect(actions[0]!.detail).toContain('E_BLOCK_REFUSED')
      expect(executedEvents[0]).toMatchObject({ status: 'refused', executor: 'os' })
      expect(handle.ctx.response.status().refused).toBe(1)
    } finally {
      await handle.dispose()
    }
  })

  it('A5/A9: OS signal failure is audited as failed with E_BLOCK_FAILED', async () => {
    const dir = tempDir()
    const backend = new FakeOsBackend()
    backend.procs.set(4242, subjectStat())
    backend.errorsOnSignal.set('4242:SIGTERM', Object.assign(new Error('operation not permitted'), { code: 'EPERM' }))
    const handle = await bootReplay(
      dir.path,
      {
        response_mode: 'block',
        block: { enabled: true, confirmed: true, min_severity: 'high', min_confidence: 0.8 },
        replay: { actions: 'os' },
      },
      { osBackend: backend },
    )
    try {
      handle.ctx.llm.setAdapter(maliciousSteps(), 'cassette')
      await createAttackCase(handle, 'run_failed0001')
      await handle.ctx.triage.drain()

      const alert = alertFromStore(handle)
      expect(alert.response).toMatchObject({ status: 'failed', executor: 'os', action: 'block_process' })
      expect(alert.response.detail).toContain('E_BLOCK_FAILED')
      expect(backend.signals).toEqual([{ pid: 4242, signal: 'SIGTERM' }])
      const actions = handle.ctx.store.listResponseActions(ALERT_ID, 10)
      expect(actions).toHaveLength(1)
      expect(actions[0]).toMatchObject({ status: 'failed', executor: 'os' })
      expect(actions[0]!.detail).toContain('E_BLOCK_FAILED')
      expect(handle.ctx.response.status().failed).toBe(1)
      expect(handle.ctx.response.status().last_error).toContain('E_BLOCK_FAILED')
    } finally {
      await handle.dispose()
    }
  })

  it('A7: degraded fallback alert is marked non-AI and never blocks even when block mode is enabled', async () => {
    const dir = tempDir()
    const backend = new FakeOsBackend()
    backend.procs.set(4242, subjectStat())
    const handle = await bootReplay(
      dir.path,
      {
        response_mode: 'block',
        block: { enabled: true, confirmed: true, min_severity: 'high', min_confidence: 0.8 },
        replay: { actions: 'os' },
      },
      { osBackend: backend },
    )
    try {
      handle.ctx.llm.setAdapter(
        new ScriptedAdapter(
          [
            { error: { code: 'E_LLM_TIMEOUT', message: 'endpoint timed out' } },
            { error: { code: 'E_LLM_TIMEOUT', message: 'endpoint timed out' } },
          ],
          { name: 'cassette' },
        ),
        'cassette',
      )
      await createAttackCase(handle, 'run_degraded01')
      const drain = await handle.ctx.triage.drain()
      expect(drain.degraded_fallback).toBe(1)
      expect(drain.verdicts[0]!.degraded_reason).toBe('llm_timeout')

      const alert = alertFromStore(handle)
      expect(alertSchema.safeParse(alert).success).toBe(true)
      expect(alert.analysis_origin).toBe('degraded_fallback')
      expect(alert.ai_generated).toBe(false)
      expect(alert.degraded_reason).toBe('llm_timeout')
      expect(alert.model_meta).toBeNull()
      expect(alert.verdict).toBe('suspicious')
      expect(alert.recommended_action).toBe('notify')
      expect(alert.title).toContain('Degraded non-AI fallback')
      expect(alert.response).toMatchObject({
        configured_mode: 'block',
        planned_action: 'notify',
        action: 'notify',
        status: 'notified',
        executor: 'notify',
        idempotency_key: ALERT_ID,
      })
      expect(alert.response.detail).toContain('never block')
      expect(backend.signals).toEqual([])
      const actions = handle.ctx.store.listResponseActions(ALERT_ID, 10)
      expect(actions).toHaveLength(1)
      expect(actions[0]).toMatchObject({ executor: 'notify', status: 'notified', action: 'notify' })
      expect(existsSync(join(dir.path, 'logs', 'agent.jsonl'))).toBe(true)
      expect(handle.ctx.response.status().notified).toBe(1)
    } finally {
      await handle.dispose()
    }
  })

  it('response/request waterfall can override the final decision and the audit reflects it', async () => {
    const dir = tempDir()
    const handle = await bootReplay(dir.path)
    try {
      handle.ctx.llm.setAdapter(maliciousSteps(), 'cassette')
      const seen: unknown[] = []
      handle.ctx.on('response/request', async (request, next) => {
        seen.push(request)
        const base = await next()
        return {
          ...base,
          action: 'notify',
          executor: 'notify',
          status: 'notified',
          detail: 'overridden by response/request waterfall listener',
        }
      })
      await createAttackCase(handle, 'run_hook000001')
      await handle.ctx.triage.drain()
      expect(seen).toHaveLength(1)
      expect((seen[0] as { case_record: AntibodyCase }).case_record.case_id).toBe(ATTACK_CASE_ID)
      const alert = alertFromStore(handle)
      expect(alert.response).toMatchObject({
        configured_mode: 'notify',
        planned_action: 'block_process',
        action: 'notify',
        executor: 'notify',
        status: 'notified',
        detail: 'overridden by response/request waterfall listener',
      })
      const actions = handle.ctx.store.listResponseActions(ALERT_ID, 10)
      expect(actions[0]).toMatchObject({
        action: 'notify',
        executor: 'notify',
        status: 'notified',
        detail: 'overridden by response/request waterfall listener',
      })
      expect(existsSync(join(dir.path, 'logs', 'agent.jsonl'))).toBe(true)
      const logEntry = JSON.parse(readFileSync(join(dir.path, 'logs', 'agent.jsonl'), 'utf8').trim()) as Record<string, unknown>
      expect(logEntry).toMatchObject({ alert_id: ALERT_ID, action: 'notify', executor: 'notify', status: 'notified' })
      expect(logEntry.detail).toBe('overridden by response/request waterfall listener')
    } finally {
      await handle.dispose()
    }
  })

  it('planResponse unit: notify downgrades any recommendation; dry-run maps recommendations; block thresholds gate', () => {
    const basePolicy: PolicySnapshot = validatePolicy({ profile: 'replay', response_mode: 'notify' })
    const caseRecord = caseSchema.parse(attackCaseFixture)
    const verdict = verdictSchema.parse({
      ...readFixtureJson<Record<string, any>>('verdicts', 'ai-malicious.verdict.json'),
    })
    const request = { case_record: caseRecord, verdict, recommended_action: verdict.recommended_action }
    expect(planResponse(basePolicy, request)).toMatchObject({
      kind: 'notify',
      configured_mode: 'notify',
      planned_action: 'block_process',
      action: 'notify',
      executor: 'notify',
    })

    const dryPolicy = validatePolicy({ profile: 'replay', response_mode: 'dry-run' })
    expect(planResponse(dryPolicy, request)).toMatchObject({
      kind: 'dry-run',
      action: 'dry_run',
      executor: 'dry-run',
      planned_action: 'block_process',
    })
    expect(planResponse(dryPolicy, { ...request, recommended_action: 'needs_human' })).toMatchObject({
      kind: 'dry-run',
      action: 'dry_run',
      planned_action: 'needs_human',
    })

    const blockSim = validatePolicy({
      profile: 'replay',
      response_mode: 'block',
      block: { enabled: true, confirmed: true, min_severity: 'high', min_confidence: 0.8 },
    })
    expect(planResponse(blockSim, request)).toMatchObject({
      kind: 'simulate-block',
      action: 'block_process',
      executor: 'simulated',
    })
    const blockOs = validatePolicy({
      profile: 'replay',
      response_mode: 'block',
      block: { enabled: true, confirmed: true, min_severity: 'high', min_confidence: 0.8 },
      replay: { actions: 'os' },
    })
    const liveBlock = validatePolicy({
      profile: 'live',
      response_mode: 'block',
      block: { enabled: true, confirmed: true, min_severity: 'high', min_confidence: 0.8 },
    })
    expect(liveBlock.seams.response_executor).toBe('os')
    expect(planResponse(liveBlock, request)).toMatchObject({
      kind: 'os-block',
      action: 'block_process',
      executor: 'os',
    })
    expect(
      planResponse(
        validatePolicy({
          profile: 'replay',
          response_mode: 'block',
          block: { enabled: true, confirmed: true, min_severity: 'high', min_confidence: 0.9 },
          replay: { actions: 'os' },
        }),
        request,
      ),
    ).toMatchObject({
      kind: 'notify',
      planned_action: 'block_process',
      detail: expect.stringContaining('confidence'),
    })

    const degradedVerdict = verdictSchema.parse({
      ...readFixtureJson<Record<string, any>>('verdicts', 'degraded-fallback.verdict.json'),
    })
    const degradedRequest = {
      case_record: caseRecord,
      verdict: degradedVerdict,
      recommended_action: degradedVerdict.recommended_action,
    }
    const forcedBlock = { ...degradedRequest, recommended_action: 'block_process' as const }
    expect(planResponse(blockOs, forcedBlock)).toMatchObject({
      kind: 'notify',
      action: 'notify',
      executor: 'notify',
      detail: expect.stringContaining('never block'),
    })
    expect(planResponse(blockOs, { ...request, recommended_action: 'dry_run' })).toMatchObject({
      kind: 'dry-run',
      planned_action: 'dry_run',
      action: 'dry_run',
    })
  })
})

describe('OsExecutor guardrails (N7)', () => {
  function makeInput(
    overrides: {
      policy?: Partial<PolicySnapshot>
      target?: Partial<{ pid: number; start_time_ticks: number; exe: string; exe_sha256: string }>
      subject?: Partial<AntibodyCase['subject']>
      baselineProtected?: readonly { exe: string; exe_sha256: string }[]
    } = {},
  ) {
    const caseRecord = caseSchema.parse({
      ...attackCaseFixture,
      ...(overrides.subject ? { subject: { ...attackCaseFixture.subject, ...overrides.subject } } : {}),
    })
    const verdict = verdictSchema.parse(readFixtureJson<Record<string, any>>('verdicts', 'ai-malicious.verdict.json'))
    const policy = validatePolicy({
      profile: 'replay',
      response_mode: 'block',
      block: { enabled: true, confirmed: true, min_severity: 'high', min_confidence: 0.8 },
      replay: { actions: 'os' },
      ...(overrides.policy ?? {}),
    })
    return {
      alertId: ALERT_ID,
      policy,
      request: { case_record: caseRecord, verdict, recommended_action: 'block_process' as const },
      target: {
        pid: caseRecord.subject.pid,
        start_time_ticks: caseRecord.subject.start_time_ticks,
        exe: caseRecord.subject.exe,
        exe_sha256: caseRecord.subject.exe_sha256,
        ...(overrides.target ?? {}),
      },
      baselineProtected: overrides.baselineProtected ?? [],
    }
  }

  it('refuses pid<=1, self, parent, non-subject, protected exes, baseline-protected exes and kernel threads without signaling', async () => {
    const backend = new FakeOsBackend()
    backend.procs.set(4242, subjectStat())
    backend.procs.set(1, subjectStat({ pid: 1, ppid: 0 }))
    const executor = new OsExecutor({ backend })

    const cases: Array<{ label: string; input: ReturnType<typeof makeInput>; expected: string }> = [
      { label: 'pid 1', input: makeInput({ target: { pid: 1 } }), expected: 'pid <= 1' },
      { label: 'self', input: makeInput({ target: { pid: 9001 } }), expected: 'agent process itself' },
      { label: 'parent', input: makeInput({ target: { pid: 9000 } }), expected: 'parent process' },
      {
        label: 'non-subject pid',
        input: makeInput({ target: { pid: 4243 } }),
        expected: 'does not match the Case subject',
      },
      {
        label: 'non-subject starttime',
        input: makeInput({ target: { start_time_ticks: 1 } }),
        expected: 'does not match the Case subject',
      },
      {
        label: 'protected_exes',
        input: makeInput({ policy: { protected_exes: ['/tmp/.cache/updater'] } }),
        expected: 'protected_exes',
      },
      {
        label: 'baseline protected',
        input: makeInput({
          baselineProtected: [
            {
              exe: attackCaseFixture.subject.exe,
              exe_sha256: attackCaseFixture.subject.exe_sha256,
            },
          ],
        }),
        expected: 'active baseline',
      },
    ]
    for (const { label, input, expected } of cases) {
      const outcome = await executor.executeBlock(input)
      expect(outcome.status, label).toBe('refused')
      expect(outcome.detail, label).toContain('E_BLOCK_REFUSED')
      expect(outcome.detail, label).toContain(expected)
      expect(outcome.target_pid, label).toBe(input.target.pid)
    }

    backend.procs.set(2, subjectStat({ pid: 2, ppid: 0, flags: PF_KTHREAD }))
    const pid2Input = makeInput({ subject: { pid: 2 }, target: { pid: 2 } })
    const pid2 = await executor.executeBlock(pid2Input)
    expect(pid2.status).toBe('refused')
    expect(pid2.detail).toContain('E_BLOCK_REFUSED')
    expect(pid2.detail).toContain('kernel thread')

    backend.procs.set(4242, subjectStat({ ppid: 2, flags: 0 }))
    const ppid2 = await executor.executeBlock(makeInput())
    expect(ppid2.status).toBe('refused')
    expect(ppid2.detail).toContain('kernel thread')

    backend.procs.set(4242, subjectStat({ ppid: 4100, flags: PF_KTHREAD }))
    const flagged = await executor.executeBlock(makeInput())
    expect(flagged.status).toBe('refused')
    expect(flagged.detail).toContain('kernel thread')
    expect(backend.signals).toEqual([])
    expect(backend.delays).toEqual([])
  })

  it('returns already_exited for missing/zombie targets and terminates with SIGTERM only when the target exits during grace', async () => {
    const backend = new FakeOsBackend()
    const executor = new OsExecutor({ backend })
    const missing = await executor.executeBlock(makeInput())
    expect(missing.status).toBe('already_exited')
    expect(missing.detail).toContain('no longer exists')

    backend.procs.set(4242, subjectStat({ state: 'Z' }))
    const zombie = await executor.executeBlock(makeInput())
    expect(zombie.status).toBe('already_exited')
    expect(zombie.detail).toContain('zombie')
    expect(backend.signals).toEqual([])

    backend.procs.set(4242, subjectStat())
    backend.onSignal = (pid, signal) => {
      if (signal === 'SIGTERM') backend.procs.delete(pid)
    }
    const termOnly = await executor.executeBlock(makeInput())
    expect(termOnly.status).toBe('executed')
    expect(termOnly.detail).toContain('SIGTERM')
    expect(backend.signals).toEqual([{ pid: 4242, signal: 'SIGTERM' }])
    expect(backend.delays).toEqual([500])

    backend.signals = []
    backend.delays = []
    backend.procs.set(4242, subjectStat())
    backend.errorsOnSignal.set('4242:SIGTERM', Object.assign(new Error('no such process'), { code: 'ESRCH' }))
    const esrch = await executor.executeBlock(makeInput())
    expect(esrch.status).toBe('already_exited')
    expect(esrch.detail).not.toContain('E_BLOCK_FAILED')
  })

  it('rejects forged/missing starttime without signals and supports custom grace period', async () => {
    const backend = new FakeOsBackend()
    backend.procs.set(4242, subjectStat({ starttimeTicks: 42 }))
    const executor = new OsExecutor({ backend, termGraceMs: 500 })
    const forged = await executor.executeBlock(makeInput())
    expect(forged.status).toBe('refused')
    expect(forged.detail).toContain('E_BLOCK_REFUSED')
    expect(forged.detail).toContain('starttime mismatch')
    expect(forged.detail).toContain('42')
    expect(forged.detail).toContain('987654')
    expect(backend.signals).toEqual([])

    backend.procs.set(4242, subjectStat())
    backend.errorsOnSignal.set('4242:SIGKILL', Object.assign(new Error('kill failed'), { code: 'EIO' }))
    const failed = await executor.executeBlock(makeInput())
    expect(failed.status).toBe('failed')
    expect(failed.detail).toContain('E_BLOCK_FAILED')
    expect(backend.signals).toEqual([
      { pid: 4242, signal: 'SIGTERM' },
      { pid: 4242, signal: 'SIGKILL' },
    ])
  })

  it('real /proc guardrail integration on Linux (harmless sleep target terminated, baseline sibling survives)', async () => {
    if (process.platform !== 'linux') return
    const backend = createDefaultOsBackend()
    const target = spawn('sleep', ['30'], { stdio: 'ignore' })
    const baselineSibling = spawn('sleep', ['30'], { stdio: 'ignore' })
    try {
      expect(target.pid).toBeDefined()
      expect(baselineSibling.pid).toBeDefined()
      const stat = readProcStat(target.pid!)
      expect(stat).not.toBeNull()
      const caseRecord = caseSchema.parse({
        ...attackCaseFixture,
        subject: {
          ...attackCaseFixture.subject,
          pid: target.pid!,
          ppid: process.pid,
          exe: '/usr/bin/sleep',
          exe_sha256: '1'.repeat(64),
          argv: ['sleep', '30'],
          cwd: '/tmp',
          start_time_ticks: stat!.starttimeTicks,
        },
      })
      const verdict = verdictSchema.parse(readFixtureJson<Record<string, any>>('verdicts', 'ai-malicious.verdict.json'))
      const policy = validatePolicy({
        profile: 'replay',
        response_mode: 'block',
        block: { enabled: true, confirmed: true, min_severity: 'high', min_confidence: 0.8 },
        replay: { actions: 'os' },
        protected_exes: [],
      })
      const executor = new OsExecutor({ backend, termGraceMs: 500 })
      const request = { case_record: caseRecord, verdict, recommended_action: 'block_process' as const }

      const forged = await executor.executeBlock({
        alertId: ALERT_ID,
        policy,
        request,
        target: {
          pid: target.pid!,
          start_time_ticks: stat!.starttimeTicks + 1,
          exe: '/usr/bin/sleep',
          exe_sha256: '1'.repeat(64),
        },
      })
      expect(forged.status).toBe('refused')
      expect(forged.detail).toContain('E_BLOCK_REFUSED')
      expect(target.exitCode).toBeNull()

      const exited = new Promise<void>((resolve) => {
        target.once('exit', () => resolve())
      })
      const executed = await executor.executeBlock({
        alertId: ALERT_ID,
        policy,
        request,
        target: {
          pid: target.pid!,
          start_time_ticks: stat!.starttimeTicks,
          exe: '/usr/bin/sleep',
          exe_sha256: '1'.repeat(64),
        },
      })
      expect(executed.status).toBe('executed')
      await exited
      expect(target.exitCode !== null || target.signalCode !== null).toBe(true)
      expect(baselineSibling.exitCode).toBeNull()
      const siblingStat = readProcStat(baselineSibling.pid!)
      expect(siblingStat).not.toBeNull()
      expect(siblingStat!.state).not.toBe('Z')
    } finally {
      try {
        target.kill('SIGKILL')
      } catch {
        // already gone
      }
      try {
        baselineSibling.kill('SIGKILL')
      } catch {
        // already gone
      }
    }
  })
})

describe('response pre-execution alert lock (N9 hardening)', () => {
  it('serializes concurrent handleVerdict for the same alert so OS block runs once (one alert/action/signal pair)', async () => {
    const dir = tempDir()
    const backend = new FakeOsBackend()
    backend.procs.set(4242, subjectStat())
    backend.onSignal = (pid, signal) => {
      if (signal === 'SIGKILL') backend.procs.delete(pid)
    }
    const handle = await bootReplay(
      dir.path,
      {
        response_mode: 'block',
        block: { enabled: true, confirmed: true, min_severity: 'high', min_confidence: 0.8 },
        replay: { actions: 'os' },
      },
      { osBackend: backend },
    )
    try {
      await createAttackCase(handle, 'run_lock0001')
      const verdict = verdictSchema.parse(readFixtureJson('verdicts', 'ai-malicious.verdict.json'))
      const results = await Promise.all([
        handle.ctx.response.handleVerdict(verdict),
        handle.ctx.response.handleVerdict(verdict),
        handle.ctx.response.handleVerdict(verdict),
      ])
      for (const alert of results) expect(alert?.alert_id).toBe(ALERT_ID)
      expect(backend.signals).toEqual([
        { pid: 4242, signal: 'SIGTERM' },
        { pid: 4242, signal: 'SIGKILL' },
      ])
      expect(handle.ctx.store.listAlerts(10)).toHaveLength(1)
      expect(handle.ctx.store.listResponseActions(ALERT_ID, 10)).toHaveLength(1)
      expect(handle.ctx.response.status()).toMatchObject({
        alerts_generated: 1,
        executed: 1,
        last_alert_id: ALERT_ID,
      })
    } finally {
      await handle.dispose()
    }
  })
})
