import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { alertSchema, memoryItemSchema } from '@antibody/core'
import { openStore } from '@antibody/store'
import { createTempDataDir, fixturePath, repoRoot } from '@antibody/testkit'

const root = repoRoot()
const binTs = join(root, 'packages', 'cli', 'src', 'bin.ts')
const cleanTrace = fixturePath('traces', 'clean.trace.ndjson')
const attackTrace = fixturePath('traces', 'attack.trace.ndjson')
const cassettePath = fixturePath('cassettes', 'attack-chain.cassette.json')
const EXPECTED_CASE_ID = 'case_2319a88aef29fa00'
const EXPECTED_ALERT_ID = 'al_876c90b4ef564b34'
const EXPECTED_FEEDBACK_ID = 'fb_c656e10693ef8be6'

interface CliResult {
  status: number | null
  stdout: string
  stderr: string
}

function runCli(args: string[]): CliResult {
  const result = spawnSync(process.execPath, ['--import', 'tsx', binTs, ...args], {
    cwd: root,
    encoding: 'utf8',
  })
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' }
}

function parseStdout<T = Record<string, any>>(result: CliResult): T {
  expect(result.status, result.stderr).toBe(0)
  return JSON.parse(result.stdout) as T
}

function parseStderr(result: CliResult): { ok: false; error: { code: string; message: string } } {
  return JSON.parse(result.stderr) as { ok: false; error: { code: string; message: string } }
}

function learnBaseline(dataDir: string): void {
  const learned = parseStdout(runCli(['baseline', 'learn', '--from-trace', cleanTrace, '--data-dir', dataDir]))
  expect(learned.ok).toBe(true)
  expect(learned.baseline_id).toBe('bl_9fdf1d6641cdd383')
}

function replayAttack(dataDir: string) {
  return parseStdout(
    runCli(['replay', attackTrace, '--data-dir', dataDir, '--cassette', cassettePath, '--drain']),
  )
}

function readDb<T>(dataDir: string, fn: (store: ReturnType<typeof openStore>) => T): T {
  const store = openStore({ dataDir, readOnly: true })
  try {
    return fn(store)
  } finally {
    store.close()
  }
}

describe('CLI feedback + memory (N8)', () => {
  it('A6: false_positive hot-suppresses same-trace replay with a memory-referencing verdict, zero LLM, audit list and revoke', () => {
    const dir = createTempDataDir()
    try {
      learnBaseline(dir.path)
      const first = replayAttack(dir.path)
      expect(first).toMatchObject({
        ok: true,
        cases_created: 1,
        triage: { processed: 1, ai: 1, memory_suppression: 0 },
        response: { alerts_generated: 1, notified: 1 },
      })
      const alertsAfterFirst = parseStdout(runCli(['alerts', 'list', '--data-dir', dir.path]))
      expect(alertsAfterFirst.total).toBe(1)
      expect(alertSchema.parse(alertsAfterFirst.alerts[0]).alert_id).toBe(EXPECTED_ALERT_ID)

      const mark = parseStdout(
        runCli([
          'feedback',
          'mark',
          EXPECTED_ALERT_ID,
          '--verdict',
          'false_positive',
          '--note',
          'known admin task',
          '--data-dir',
          dir.path,
        ]),
      )
      expect(mark).toMatchObject({
        ok: true,
        alert_id: EXPECTED_ALERT_ID,
        verdict: 'false_positive',
        alert_status: 'false_positive',
        idempotent: false,
        generation: 1,
        previous_generation: 0,
      })
      expect(mark.feedback).toMatchObject({
        feedback_id: EXPECTED_FEEDBACK_ID,
        alert_id: EXPECTED_ALERT_ID,
        verdict: 'false_positive',
        note: 'known admin task',
        actor: 'human:cli',
      })
      expect(memoryItemSchema.safeParse(mark.suppression).success).toBe(true)
      expect(memoryItemSchema.safeParse(mark.precedent).success).toBe(true)
      expect(mark.memories).toHaveLength(2)
      expect(mark.suppression).toMatchObject({
        type: 'suppression',
        active: true,
        source_feedback_id: EXPECTED_FEEDBACK_ID,
        generation: 1,
        scope: {
          exe: '/tmp/.cache/updater',
          signals: ['SIG_WRITABLE_EXEC', 'SIG_SENSITIVE_ACCESS', 'SIG_NONBASELINE_EGRESS'],
        },
        content: { verdict: 'false_positive', alert_id: EXPECTED_ALERT_ID },
      })
      expect(mark.precedent.type).toBe('precedent')
      const suppressionId = mark.suppression.id as string
      const precedentId = mark.precedent.id as string

      const shown = parseStdout(runCli(['alerts', 'show', EXPECTED_ALERT_ID, '--data-dir', dir.path]))
      expect(shown.status).toBe('false_positive')

      const list = parseStdout(runCli(['memory', 'list', '--data-dir', dir.path]))
      expect(list).toMatchObject({ ok: true, total: 2, generation: 1, limit: 200 })
      expect(list.items).toHaveLength(2)
      const ids = list.items.map((item: any) => item.id).sort()
      expect(ids).toEqual([suppressionId, precedentId].sort())
      for (const item of list.items) {
        expect(memoryItemSchema.safeParse(item).success).toBe(true)
        expect(item.actor).toBe('human:cli')
        expect(item.source_feedback_id).toBe(EXPECTED_FEEDBACK_ID)
        expect(item.active).toBe(true)
      }
      const filtered = parseStdout(
        runCli(['memory', 'list', '--type', 'suppression', '--active', '--data-dir', dir.path]),
      )
      expect(filtered.total).toBe(1)
      expect(filtered.items.map((item: any) => item.id)).toEqual([suppressionId])

      // Repeated feedback mark is idempotent (no duplicate rows or generation bump).
      const repeat = parseStdout(
        runCli(['feedback', 'mark', EXPECTED_ALERT_ID, '--verdict', 'false_positive', '--data-dir', dir.path]),
      )
      expect(repeat).toMatchObject({ ok: true, idempotent: true, generation: 1, previous_generation: 1 })
      expect(repeat.memories.map((item: any) => item.id).sort()).toEqual([suppressionId, precedentId].sort())
      expect(parseStdout(runCli(['memory', 'list', '--data-dir', dir.path])).total).toBe(2)

      const llmStepsBefore = readDb(dir.path, (store) => store.listLlmSteps(undefined, 100_000).length)
      const analysesBefore = readDb(dir.path, (store) => store.listAnalyses(EXPECTED_CASE_ID).length)
      expect(analysesBefore).toBe(1)

      // Hot suppression: same data-dir replay yields no new alert, new
      // memory_suppression verdict citing the memory, Case suppressed_by, and
      // zero LLM calls.
      const second = replayAttack(dir.path)
      expect(second).toMatchObject({
        ok: true,
        cases_created: 0,
        triage: { processed: 1, ai: 0, memory_suppression: 1 },
        response: { alerts_generated: 0, notified: 0 },
      })
      const suppressionVerdict = second.triage.verdicts[0]
      expect(suppressionVerdict).toMatchObject({
        analysis_origin: 'memory_suppression',
        ai_generated: false,
        verdict: 'suppressed',
        severity: 'info',
        confidence: 1,
        recommended_action: 'none',
        model_meta: null,
      })
      expect(suppressionVerdict.evidence_refs[0]).toMatchObject({ kind: 'memory', id: suppressionId })
      expect(second.response.alerts_generated).toBe(0)

      expect(parseStdout(runCli(['alerts', 'list', '--data-dir', dir.path])).total).toBe(1)
      const caseShown = parseStdout(
        runCli(['cases', 'show', EXPECTED_CASE_ID, '--data-dir', dir.path]),
      )
      expect(caseShown.case).toMatchObject({
        case_id: EXPECTED_CASE_ID,
        status: 'suppressed',
        suppressed_by: suppressionId,
      })
      const afterReplay = readDb(dir.path, (store) => ({
        llmSteps: store.listLlmSteps(undefined, 100_000).length,
        analyses: store.listAnalyses(EXPECTED_CASE_ID),
        alerts: store.listAlerts(100).length,
      }))
      expect(afterReplay.llmSteps).toBe(llmStepsBefore)
      expect(afterReplay.alerts).toBe(1)
      expect(afterReplay.analyses).toHaveLength(2)
      const suppressedAnalysis = afterReplay.analyses.find(
        (row) => row.analysis_origin === 'memory_suppression',
      )!
      expect(suppressedAnalysis).toMatchObject({
        case_id: EXPECTED_CASE_ID,
        ai_generated: false,
        verdict: 'suppressed',
        severity: 'info',
        confidence: 1,
        model: null,
      })
      expect((suppressedAnalysis.evidence_refs as any[])[0]).toMatchObject({
        kind: 'memory',
        id: suppressionId,
      })
      expect(suppressedAnalysis.record).toMatchObject({
        schema: 'antibody.verdict.v1',
        analysis_origin: 'memory_suppression',
        verdict: 'suppressed',
        model_meta: null,
        verdict_hash: expect.stringMatching(/^[a-f0-9]{64}$/),
      })

      // Third replay stays idempotent: no duplicate verdict or alert.
      const third = replayAttack(dir.path)
      expect(third).toMatchObject({
        ok: true,
        cases_created: 0,
        triage: { processed: 0, ai: 0, memory_suppression: 0 },
        response: { alerts_generated: 0 },
      })
      expect(readDb(dir.path, (store) => store.listAnalyses(EXPECTED_CASE_ID))).toHaveLength(2)
      expect(readDb(dir.path, (store) => store.listAlerts(100))).toHaveLength(1)

      // Revoke keeps the row for audit, bumps generation and disables the gate.
      const revoked = parseStdout(
        runCli(['memory', 'revoke', suppressionId, '--data-dir', dir.path]),
      )
      expect(revoked).toMatchObject({
        ok: true,
        idempotent: false,
        already_revoked: false,
        generation: 2,
        previous_generation: 1,
      })
      expect(revoked.memory).toMatchObject({ id: suppressionId, active: false, generation: 2 })
      expect(parseStdout(runCli(['memory', 'list', '--active', '--data-dir', dir.path])).total).toBe(1)
      const allAfterRevoke = parseStdout(runCli(['memory', 'list', '--data-dir', dir.path]))
      expect(allAfterRevoke.total).toBe(2)
      expect(allAfterRevoke.generation).toBe(2)
      expect(allAfterRevoke.items.find((item: any) => item.id === suppressionId).active).toBe(false)
      const revokeAgain = parseStdout(
        runCli(['memory', 'revoke', suppressionId, '--data-dir', dir.path]),
      )
      expect(revokeAgain).toMatchObject({
        ok: true,
        idempotent: true,
        already_revoked: true,
        generation: 2,
      })

      // Contract errors: invalid verdict/type/limit and unknown alert/memory.
      const badVerdict = runCli([
        'feedback',
        'mark',
        EXPECTED_ALERT_ID,
        '--verdict',
        'bogus',
        '--data-dir',
        dir.path,
      ])
      expect(badVerdict.status).toBe(1)
      expect(parseStderr(badVerdict).error.code).toBe('E_FEEDBACK_INVALID')
      const missingAlert = runCli([
        'feedback',
        'mark',
        'al_0000000000000000',
        '--verdict',
        'confirmed',
        '--data-dir',
        dir.path,
      ])
      expect(missingAlert.status).toBe(1)
      expect(parseStderr(missingAlert).error.code).toBe('E_ALERT_NOT_FOUND')
      const missingMemory = runCli(['memory', 'revoke', 'mem_0000000000000000', '--data-dir', dir.path])
      expect(missingMemory.status).toBe(1)
      expect(parseStderr(missingMemory).error.code).toBe('E_FEEDBACK_INVALID')
      const badType = runCli(['memory', 'list', '--type', 'bogus', '--data-dir', dir.path])
      expect(badType.status).toBe(1)
      expect(parseStderr(badType).error.code).toBe('E_CONFIG_INVALID')
      const badLimit = runCli(['memory', 'list', '--limit', '0', '--data-dir', dir.path])
      expect(badLimit.status).toBe(1)
      expect(parseStderr(badLimit).error.code).toBe('E_CONFIG_INVALID')

      const help = runCli(['--help'])
      expect(help.stdout).toContain('feedback')
      expect(help.stdout).toContain('memory')
    } finally {
      dir.cleanup()
    }
  })

  it('confirmed writes a precedent but never a suppression; replay does not suppress', () => {
    const dir = createTempDataDir()
    try {
      learnBaseline(dir.path)
      expect(replayAttack(dir.path).triage.ai).toBe(1)

      const mark = parseStdout(
        runCli([
          'feedback',
          'mark',
          EXPECTED_ALERT_ID,
          '--verdict',
          'confirmed',
          '--note',
          'verified credential access',
          '--data-dir',
          dir.path,
        ]),
      )
      expect(mark).toMatchObject({
        ok: true,
        alert_status: 'confirmed',
        idempotent: false,
        suppression: null,
        generation: 1,
        previous_generation: 0,
      })
      expect(mark.memories).toHaveLength(1)
      expect(mark.precedent).toMatchObject({
        type: 'precedent',
        active: true,
        content: { verdict: 'confirmed', alert_id: EXPECTED_ALERT_ID },
      })
      expect(parseStdout(runCli(['alerts', 'show', EXPECTED_ALERT_ID, '--data-dir', dir.path])).status).toBe(
        'confirmed',
      )
      const memoryList = parseStdout(runCli(['memory', 'list', '--data-dir', dir.path]))
      expect(memoryList.total).toBe(1)
      expect(memoryList.items[0].type).toBe('precedent')

      const replay = replayAttack(dir.path)
      expect(replay).toMatchObject({
        ok: true,
        cases_created: 0,
        triage: { processed: 0, ai: 0, memory_suppression: 0 },
        response: { alerts_generated: 0 },
      })
      expect(parseStdout(runCli(['alerts', 'list', '--data-dir', dir.path])).total).toBe(1)
      const caseShown = parseStdout(runCli(['cases', 'show', EXPECTED_CASE_ID, '--data-dir', dir.path]))
      expect(caseShown.case.status).toBe('malicious')
      expect(caseShown.case.suppressed_by).toBeUndefined()
      const analyses = readDb(dir.path, (store) => store.listAnalyses(EXPECTED_CASE_ID))
      expect(analyses).toHaveLength(1)
      expect(analyses[0]).toMatchObject({ analysis_origin: 'ai', verdict: 'malicious' })
    } finally {
      dir.cleanup()
    }
  })

  it('empty data dir behaves for memory list/revoke and unknown feedback', () => {
    const dir = createTempDataDir()
    try {
      const empty = parseStdout(runCli(['memory', 'list', '--data-dir', dir.path]))
      expect(empty).toMatchObject({ ok: true, items: [], total: 0, generation: 0, limit: 200 })
      const revoke = runCli(['memory', 'revoke', 'mem_0000000000000000', '--data-dir', dir.path])
      expect(revoke.status).toBe(1)
      expect(parseStderr(revoke).error.code).toBe('E_FEEDBACK_INVALID')
      const mark = runCli([
        'feedback',
        'mark',
        EXPECTED_ALERT_ID,
        '--verdict',
        'false_positive',
        '--data-dir',
        dir.path,
      ])
      expect(mark.status).toBe(1)
      expect(parseStderr(mark).error.code).toBe('E_ALERT_NOT_FOUND')
    } finally {
      dir.cleanup()
    }
  })
})
