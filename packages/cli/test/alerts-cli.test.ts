import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { alertSchema } from '@antibody/core'
import { createTempDataDir, fixturePath, repoRoot } from '@antibody/testkit'

const root = repoRoot()
const binTs = join(root, 'packages', 'cli', 'src', 'bin.ts')
const cleanTrace = fixturePath('traces', 'clean.trace.ndjson')
const attackTrace = fixturePath('traces', 'attack.trace.ndjson')
const cassettePath = fixturePath('cassettes', 'attack-chain.cassette.json')
const EXPECTED_CASE_ID = 'case_2319a88aef29fa00'
const EXPECTED_ALERT_ID = 'al_876c90b4ef564b34'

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

describe('CLI alerts + response modes (N7)', () => {
  it('default notify replay generates one alert, logs notify, exports alerts and is idempotent', () => {
    const dir = createTempDataDir()
    try {
      learnBaseline(dir.path)
      const replay = parseStdout(
        runCli([
          'replay',
          attackTrace,
          '--data-dir',
          dir.path,
          '--cassette',
          cassettePath,
          '--drain',
        ]),
      )
      expect(replay).toMatchObject({
        ok: true,
        response_mode: 'notify',
        cases_created: 1,
        triage: { processed: 1, ai: 1, degraded_fallback: 0 },
        response: {
          alerts_generated: 1,
          notified: 1,
          dry_run: 0,
          simulated: 0,
          executed: 0,
          refused: 0,
          failed: 0,
          last_alert_id: EXPECTED_ALERT_ID,
        },
      })
      const list = parseStdout(runCli(['alerts', 'list', '--data-dir', dir.path]))
      expect(list).toMatchObject({ ok: true, total: 1, limit: 100 })
      expect(list.alerts).toHaveLength(1)
      const alert = alertSchema.parse(list.alerts[0])
      expect(alert.alert_id).toBe(EXPECTED_ALERT_ID)
      expect(alert.case_id).toBe(EXPECTED_CASE_ID)
      expect(alert.analysis_origin).toBe('ai')
      expect(alert.ai_generated).toBe(true)
      expect(alert.verdict).toBe('malicious')
      expect(alert.severity).toBe('high')
      expect(alert.recommended_action).toBe('block_process')
      expect(alert.response).toMatchObject({
        configured_mode: 'notify',
        planned_action: 'block_process',
        action: 'notify',
        status: 'notified',
        executor: 'notify',
        idempotency_key: EXPECTED_ALERT_ID,
      })
      expect(alert.evidence_refs).toHaveLength(3)
      expect(alert.evidence_refs.map((ref) => (ref.kind === 'event' ? ref.event_kind : null))).toEqual([
        'process.exec',
        'file.access',
        'net.connect',
      ])

      const aiOnly = parseStdout(runCli(['alerts', 'list', '--data-dir', dir.path, '--origin', 'ai']))
      expect(aiOnly.total).toBe(1)
      const fallbackOnly = parseStdout(
        runCli(['alerts', 'list', '--data-dir', dir.path, '--origin', 'degraded_fallback']),
      )
      expect(fallbackOnly.total).toBe(0)
      const byCase = parseStdout(
        runCli(['alerts', 'list', '--data-dir', dir.path, '--case-id', EXPECTED_CASE_ID]),
      )
      expect(byCase.total).toBe(1)

      const shown = parseStdout(runCli(['alerts', 'show', EXPECTED_ALERT_ID, '--data-dir', dir.path]))
      expect(shown.ok).toBe(true)
      expect(shown.alert.alert_id).toBe(EXPECTED_ALERT_ID)
      expect(shown.status).toBe('open')
      expect(shown.analysis).toMatchObject({ analysis_origin: 'ai', verdict: 'malicious', severity: 'high' })
      expect(shown.analysis.model_meta).toEqual(alert.model_meta)
      expect(shown.response_actions).toHaveLength(1)
      expect(shown.response_actions[0]).toMatchObject({
        alert_id: EXPECTED_ALERT_ID,
        idempotency_key: EXPECTED_ALERT_ID,
        action: 'notify',
        executor: 'notify',
        status: 'notified',
        target_pid: null,
      })
      expect(shown.llm_steps.some((step: any) => step.kind === 'tool_call')).toBe(true)
      expect(shown.llm_steps.some((step: any) => step.kind === 'llm_request')).toBe(true)
      expect(shown.evidence).toHaveLength(3)
      for (const item of shown.evidence) {
        expect(item.event).not.toBeNull()
        expect(item.event.event_id).toBe(item.ref.id)
      }

      const exportFile = join(dir.path, 'exported.alerts.json')
      const exported = parseStdout(
        runCli(['alerts', 'export', '--data-dir', dir.path, '--output', exportFile]),
      )
      expect(exported).toMatchObject({ ok: true, count: 1, exported_to: exportFile })
      expect(existsSync(exportFile)).toBe(true)
      const exportedAlerts = JSON.parse(readFileSync(exportFile, 'utf8')) as unknown[]
      expect(exportedAlerts).toHaveLength(1)
      expect(alertSchema.parse(exportedAlerts[0]).alert_id).toBe(EXPECTED_ALERT_ID)
      const noOutput = parseStdout(runCli(['alerts', 'export', '--data-dir', dir.path]))
      expect(noOutput).toMatchObject({ ok: true, count: 1, exported_to: null })

      const logPath = join(dir.path, 'logs', 'agent.jsonl')
      expect(existsSync(logPath)).toBe(true)
      const logLines = readFileSync(logPath, 'utf8').trim().split('\n')
      expect(logLines).toHaveLength(1)
      expect(JSON.parse(logLines[0]!)).toMatchObject({
        event: 'alert.notify',
        alert_id: EXPECTED_ALERT_ID,
        action: 'notify',
        status: 'notified',
        executor: 'notify',
      })

      // Same trace replay: no new Case, alert, action or notify log line.
      const again = parseStdout(
        runCli([
          'replay',
          attackTrace,
          '--data-dir',
          dir.path,
          '--cassette',
          cassettePath,
          '--drain',
        ]),
      )
      expect(again).toMatchObject({
        ok: true,
        cases_created: 0,
        triage: { processed: 0 },
        response: { alerts_generated: 0, notified: 0 },
      })
      expect(parseStdout(runCli(['alerts', 'list', '--data-dir', dir.path])).total).toBe(1)
      expect(parseStdout(runCli(['alerts', 'show', EXPECTED_ALERT_ID, '--data-dir', dir.path])).response_actions).toHaveLength(1)
      expect(readFileSync(logPath, 'utf8').trim().split('\n')).toHaveLength(1)

      const missing = runCli(['alerts', 'show', 'al_0000000000000000', '--data-dir', dir.path])
      expect(missing.status).toBe(1)
      expect(parseStderr(missing).error.code).toBe('E_ALERT_NOT_FOUND')

      const badOrigin = runCli(['alerts', 'list', '--data-dir', dir.path, '--origin', 'bogus'])
      expect(badOrigin.status).toBe(1)
      expect(parseStderr(badOrigin).error.code).toBe('E_CONFIG_INVALID')
      const badLimit = runCli(['alerts', 'list', '--data-dir', dir.path, '--limit', '0'])
      expect(badLimit.status).toBe(1)
      expect(parseStderr(badLimit).error.code).toBe('E_CONFIG_INVALID')
    } finally {
      dir.cleanup()
    }
  })

  it('replay --response-mode dry-run records a simulated/would_execute action with no notify log', () => {
    const dir = createTempDataDir()
    try {
      learnBaseline(dir.path)
      const replay = parseStdout(
        runCli([
          'replay',
          attackTrace,
          '--data-dir',
          dir.path,
          '--cassette',
          cassettePath,
          '--drain',
          '--response-mode',
          'dry-run',
        ]),
      )
      expect(replay).toMatchObject({
        ok: true,
        response_mode: 'dry-run',
        cases_created: 1,
        response: { alerts_generated: 1, dry_run: 1, notified: 0, executed: 0, refused: 0, failed: 0 },
      })
      const list = parseStdout(runCli(['alerts', 'list', '--data-dir', dir.path]))
      expect(list.total).toBe(1)
      const alert = alertSchema.parse(list.alerts[0])
      expect(alert.response).toMatchObject({
        configured_mode: 'dry-run',
        planned_action: 'block_process',
        action: 'dry_run',
        status: 'would_execute',
        executor: 'dry-run',
        idempotency_key: EXPECTED_ALERT_ID,
      })
      const shown = parseStdout(runCli(['alerts', 'show', EXPECTED_ALERT_ID, '--data-dir', dir.path]))
      expect(shown.response_actions).toHaveLength(1)
      expect(shown.response_actions[0]).toMatchObject({
        action: 'dry_run',
        executor: 'dry-run',
        status: 'would_execute',
        target_pid: null,
      })
      expect(existsSync(join(dir.path, 'logs', 'agent.jsonl'))).toBe(false)
    } finally {
      dir.cleanup()
    }
  })

  it('replay --response-mode block rejects missing confirmation and defaults to simulated actions with confirmation', () => {
    const dir = createTempDataDir()
    try {
      const unconfirmedDir = join(dir.path, 'block-unconfirmed')
      const unconfirmed = runCli([
        'replay',
        attackTrace,
        '--data-dir',
        unconfirmedDir,
        '--cassette',
        cassettePath,
        '--drain',
        '--response-mode',
        'block',
      ])
      expect(unconfirmed.status).toBe(1)
      expect(parseStderr(unconfirmed).error.code).toBe('E_POLICY_INVALID')
      expect(existsSync(unconfirmedDir)).toBe(false)

      learnBaseline(dir.path)
      const replay = parseStdout(
        runCli([
          'replay',
          attackTrace,
          '--data-dir',
          dir.path,
          '--cassette',
          cassettePath,
          '--drain',
          '--response-mode',
          'block',
          '--confirm-block',
        ]),
      )
      expect(replay).toMatchObject({
        ok: true,
        response_mode: 'block',
        response: { alerts_generated: 1, simulated: 1, executed: 0, refused: 0, notified: 0 },
      })
      const alert = alertSchema.parse(parseStdout(runCli(['alerts', 'list', '--data-dir', dir.path])).alerts[0])
      expect(alert.response).toMatchObject({
        configured_mode: 'block',
        planned_action: 'block_process',
        action: 'block_process',
        status: 'simulated',
        executor: 'simulated',
        idempotency_key: EXPECTED_ALERT_ID,
      })
      const shown = parseStdout(runCli(['alerts', 'show', EXPECTED_ALERT_ID, '--data-dir', dir.path]))
      expect(shown.response_actions[0]).toMatchObject({
        action: 'block_process',
        executor: 'simulated',
        status: 'simulated',
        target_pid: 4242,
      })
      expect(existsSync(join(dir.path, 'logs', 'agent.jsonl'))).toBe(false)

      const badActions = runCli([
        'replay',
        attackTrace,
        '--data-dir',
        dir.path,
        '--cassette',
        cassettePath,
        '--drain',
        '--replay-actions',
        'unsafe',
      ])
      expect(badActions.status).toBe(1)
      expect(parseStderr(badActions).error.code).toBe('E_POLICY_INVALID')
    } finally {
      dir.cleanup()
    }
  })

  it('replay --response-mode block --confirm-block --replay-actions os uses the guarded OS executor (no real signal for replay fixture pid)', () => {
    const dir = createTempDataDir()
    try {
      learnBaseline(dir.path)
      const replay = parseStdout(
        runCli([
          'replay',
          attackTrace,
          '--data-dir',
          dir.path,
          '--cassette',
          cassettePath,
          '--drain',
          '--response-mode',
          'block',
          '--confirm-block',
          '--replay-actions',
          'os',
        ]),
      )
      expect(replay.ok).toBe(true)
      expect(replay.response_mode).toBe('block')
      expect(replay.response.alerts_generated).toBe(1)
      expect(replay.response.executed).toBe(0)
      expect(replay.response.failed).toBe(0)
      expect(replay.response.already_exited + replay.response.refused).toBe(1)
      const alert = alertSchema.parse(parseStdout(runCli(['alerts', 'list', '--data-dir', dir.path])).alerts[0])
      expect(alert.response.executor).toBe('os')
      expect(alert.response.action).toBe('block_process')
      expect(['already_exited', 'refused']).toContain(alert.response.status)
      if (alert.response.status === 'refused') {
        expect(alert.response.detail).toContain('E_BLOCK_REFUSED')
      }
      const shown = parseStdout(runCli(['alerts', 'show', EXPECTED_ALERT_ID, '--data-dir', dir.path]))
      expect(shown.response_actions).toHaveLength(1)
      expect(shown.response_actions[0].executor).toBe('os')
      expect(['already_exited', 'refused']).toContain(shown.response_actions[0].status)
      expect(existsSync(join(dir.path, 'logs', 'agent.jsonl'))).toBe(false)
    } finally {
      dir.cleanup()
    }
  })

  it('empty data dir queries return empty alerts and alerts command is in --help', () => {
    const dir = createTempDataDir()
    try {
      const empty = parseStdout(runCli(['alerts', 'list', '--data-dir', dir.path]))
      expect(empty).toMatchObject({ ok: true, alerts: [], total: 0, limit: 100 })
      const exported = parseStdout(runCli(['alerts', 'export', '--data-dir', dir.path]))
      expect(exported).toMatchObject({ ok: true, alerts: [], count: 0, exported_to: null })
      const missing = runCli(['alerts', 'show', EXPECTED_ALERT_ID, '--data-dir', dir.path])
      expect(missing.status).toBe(1)
      expect(parseStderr(missing).error.code).toBe('E_ALERT_NOT_FOUND')
      const help = runCli(['--help'])
      expect(help.status).toBe(0)
      expect(help.stdout).toContain('alerts')
      expect(help.stdout).toContain('--response-mode')
    } finally {
      dir.cleanup()
    }
  })
})