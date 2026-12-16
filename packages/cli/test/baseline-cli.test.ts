import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { createTempDataDir, fixturePath, repoRoot } from '@antibody/testkit'

const root = repoRoot()
const binTs = join(root, 'packages', 'cli', 'src', 'bin.ts')
const cleanTrace = fixturePath('traces', 'clean.trace.ndjson')
const attackTrace = fixturePath('traces', 'attack.trace.ndjson')
const EXPECTED_BASELINE_ID = 'bl_9fdf1d6641cdd383'
const EXPECTED_CASE_ID = 'case_2319a88aef29fa00'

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

function parseStderr(result: CliResult): { ok: boolean; error: { code: string; message: string } } {
  return JSON.parse(result.stderr) as { ok: false; error: { code: string; message: string } }
}

describe('CLI baseline + cases (N3)', () => {
  it('learns the same clean trace twice with the same baseline_id and lists/shows/exports it', () => {
    const dir = createTempDataDir()
    try {
      const first = parseStdout(runCli(['baseline', 'learn', '--from-trace', cleanTrace, '--data-dir', dir.path]))
      expect(first).toMatchObject({
        ok: true,
        baseline_id: EXPECTED_BASELINE_ID,
        generation: 1,
        active: true,
        created: true,
        trace_id: 'trace-clean-v1',
        events_seen: 4,
        events_inserted: 4,
        cases_created: 0,
      })
      expect(first.baseline.generated_at).toBe('2026-12-16T05:00:00.300Z')
      expect(first.baseline.processes).toHaveLength(2)
      expect(first.baseline.destinations).toHaveLength(1)

      const second = parseStdout(runCli(['baseline', 'learn', '--from-trace', cleanTrace, '--data-dir', dir.path]))
      expect(second).toMatchObject({
        ok: true,
        baseline_id: EXPECTED_BASELINE_ID,
        generation: 1,
        active: true,
        created: false,
        events_seen: 4,
        events_inserted: 0,
        events_skipped: 4,
      })

      const list = parseStdout(runCli(['baseline', 'list', '--data-dir', dir.path]))
      expect(list).toMatchObject({
        ok: true,
        active_baseline_id: EXPECTED_BASELINE_ID,
        generation: 1,
      })
      expect(list.baselines).toHaveLength(1)
      expect(list.baselines[0]).toMatchObject({
        baseline_id: EXPECTED_BASELINE_ID,
        generation: 1,
        active: true,
        valid: true,
        processes: 2,
        destinations: 1,
        sensitive_reads: 0,
        event_count: 4,
      })

      const shown = parseStdout(runCli(['baseline', 'show', '--data-dir', dir.path]))
      expect(shown).toMatchObject({ ok: true, baseline_id: EXPECTED_BASELINE_ID, generation: 1, active: true })
      expect(shown.baseline.baseline_id).toBe(EXPECTED_BASELINE_ID)

      const exportFile = join(dir.path, 'exported.baseline.json')
      const exported = parseStdout(
        runCli(['baseline', 'export', EXPECTED_BASELINE_ID, '--data-dir', dir.path, '--output', exportFile]),
      )
      expect(exported).toMatchObject({
        ok: true,
        baseline_id: EXPECTED_BASELINE_ID,
        exported_to: exportFile,
      })
      expect(existsSync(exportFile)).toBe(true)
      const exportedJson = JSON.parse(readFileSync(exportFile, 'utf8'))
      expect(exportedJson.baseline_id).toBe(EXPECTED_BASELINE_ID)
      expect(exportedJson.schema).toBe('antibody.baseline.v1')

      // Import the exported baseline into a fresh data dir and activate it.
      const dir2 = createTempDataDir()
      try {
        const imported = parseStdout(
          runCli(['baseline', 'import', exportFile, '--data-dir', dir2.path, '--activate']),
        )
        expect(imported).toMatchObject({
          ok: true,
          baseline_id: EXPECTED_BASELINE_ID,
          created: true,
          active: true,
          generation: 1,
        })
        const shown2 = parseStdout(runCli(['baseline', 'show', '--data-dir', dir2.path]))
        expect(shown2.baseline_id).toBe(EXPECTED_BASELINE_ID)
      } finally {
        dir2.cleanup()
      }
    } finally {
      dir.cleanup()
    }
  })

  it('activates baselines with an increasing generation and rejects invalid baselines without replacing the old one', () => {
    const dir = createTempDataDir()
    try {
      const learned = parseStdout(
        runCli(['baseline', 'learn', '--from-trace', cleanTrace, '--data-dir', dir.path, '--no-activate']),
      )
      expect(learned).toMatchObject({ baseline_id: EXPECTED_BASELINE_ID, active: false, generation: 0 })
      const noActive = runCli(['baseline', 'show', '--data-dir', dir.path])
      expect(noActive.status).toBe(1)
      expect(parseStderr(noActive).error.code).toBe('E_BASELINE_INVALID')

      const act1 = parseStdout(runCli(['baseline', 'activate', EXPECTED_BASELINE_ID, '--data-dir', dir.path]))
      expect(act1).toMatchObject({ ok: true, baseline_id: EXPECTED_BASELINE_ID, generation: 1, active: true })
      const act2 = parseStdout(runCli(['baseline', 'activate', EXPECTED_BASELINE_ID, '--data-dir', dir.path]))
      expect(act2.generation).toBe(2)

      // Unknown baseline id -> E_BASELINE_INVALID, active baseline and generation untouched.
      const missing = runCli(['baseline', 'activate', 'bl_0000000000000000', '--data-dir', dir.path])
      expect(missing.status).toBe(1)
      expect(parseStderr(missing).error.code).toBe('E_BASELINE_INVALID')
      const afterMissing = parseStdout(runCli(['baseline', 'list', '--data-dir', dir.path]))
      expect(afterMissing).toMatchObject({ active_baseline_id: EXPECTED_BASELINE_ID, generation: 2 })

      // Invalid imported baseline (tampered baseline_id) -> E_BASELINE_INVALID, no replacement.
      const baseline = JSON.parse(readFileSync(fixturePath('baselines', 'clean.baseline.json'), 'utf8'))
      const badFile = join(dir.path, 'bad.baseline.json')
      writeFileSync(badFile, JSON.stringify({ ...baseline, baseline_id: 'bl_1111111111111111' }))
      const badImport = runCli(['baseline', 'import', badFile, '--data-dir', dir.path, '--activate'])
      expect(badImport.status).toBe(1)
      expect(parseStderr(badImport).error.code).toBe('E_BASELINE_INVALID')
      const malformedFile = join(dir.path, 'malformed.baseline.json')
      writeFileSync(malformedFile, '{not json')
      const malformedImport = runCli(['baseline', 'import', malformedFile, '--data-dir', dir.path])
      expect(malformedImport.status).toBe(1)
      expect(parseStderr(malformedImport).error.code).toBe('E_BASELINE_INVALID')
      const afterBad = parseStdout(runCli(['baseline', 'list', '--data-dir', dir.path]))
      expect(afterBad).toMatchObject({ active_baseline_id: EXPECTED_BASELINE_ID, generation: 2 })
      expect(afterBad.baselines).toHaveLength(1)
    } finally {
      dir.cleanup()
    }
  })

  it('creates one queued Case on attack detect, none on clean or learn mode, and never calls the LLM', () => {
    const dir = createTempDataDir()
    try {
      expect(parseStdout(runCli(['baseline', 'learn', '--from-trace', cleanTrace, '--data-dir', dir.path])).active).toBe(
        true,
      )

      const attack = parseStdout(runCli(['replay', attackTrace, '--data-dir', dir.path]))
      expect(attack).toMatchObject({
        ok: true,
        mode: 'detect',
        trace_id: 'trace-attack-v1',
        events_inserted: 4,
        cases_created: 1,
        case_ids: [EXPECTED_CASE_ID],
      })

      const cases = parseStdout(runCli(['cases', 'list', '--data-dir', dir.path]))
      expect(cases).toMatchObject({ ok: true, total: 1 })
      expect(cases.cases[0]).toMatchObject({
        schema: 'antibody.case.v1',
        case_id: EXPECTED_CASE_ID,
        trace_id: 'trace-attack-v1',
        status: 'queued',
        baseline: { baseline_id: EXPECTED_BASELINE_ID, generation: 1 },
      })
      expect(cases.cases[0].signals.map((signal: any) => signal.id)).toEqual([
        'SIG_WRITABLE_EXEC',
        'SIG_SENSITIVE_ACCESS',
        'SIG_NONBASELINE_EGRESS',
        'SIG_BASELINE_DEVIATION',
      ])
      expect(cases.cases[0].context).toMatchObject({
        file_paths: ['/home/alice/.ssh/id_rsa'],
        remote_endpoints: ['198.51.100.23:443'],
        event_count: 3,
      })
      expect(cases.cases[0].window).toEqual({
        start: '2026-12-16T05:00:10.000Z',
        end: '2026-12-16T05:00:10.900Z',
      })

      const shown = parseStdout(runCli(['cases', 'show', EXPECTED_CASE_ID, '--data-dir', dir.path]))
      expect(shown.case.case_id).toBe(EXPECTED_CASE_ID)
      const missing = runCli(['cases', 'show', 'case_0000000000000000', '--data-dir', dir.path])
      expect(missing.status).toBe(1)

      // Second attack replay: same logical case_id, no new Case.
      const again = parseStdout(runCli(['replay', attackTrace, '--data-dir', dir.path]))
      expect(again).toMatchObject({ events_inserted: 0, events_skipped: 4, cases_created: 0, case_ids: [] })

      // Clean trace in detect mode: no signals, no Case.
      const clean = parseStdout(runCli(['replay', cleanTrace, '--data-dir', dir.path]))
      expect(clean).toMatchObject({ mode: 'detect', cases_created: 0, case_ids: [] })

      // Learn mode never builds Cases.
      const dir2 = createTempDataDir()
      try {
        const learnMode = parseStdout(runCli(['replay', attackTrace, '--data-dir', dir2.path, '--mode', 'learn']))
        expect(learnMode).toMatchObject({ mode: 'learn', cases_created: 0, case_ids: [] })
        expect(parseStdout(runCli(['cases', 'list', '--data-dir', dir2.path])).total).toBe(0)
      } finally {
        dir2.cleanup()
      }

      const badMode = runCli(['replay', attackTrace, '--mode', 'bogus', '--ephemeral'])
      expect(badMode.status).toBe(1)
      expect(parseStderr(badMode).error.code).toBe('E_MODE_INVALID')
    } finally {
      dir.cleanup()
    }
  })

  it('rejects invalid clean traces before touching the data dir and validates options', () => {
    const dir = createTempDataDir()
    try {
      const badTrace = join(dir.path, 'bad.ndjson')
      writeFileSync(badTrace, '{"schema":"antibody.trace.v1","trace_id":"trace-bad-v1"}\nnot json\n')
      const badData = join(dir.path, 'bad-data')
      const result = runCli(['baseline', 'learn', '--from-trace', badTrace, '--data-dir', badData])
      expect(result.status).toBe(1)
      expect(parseStderr(result).error.code).toBe('E_TRACE_INVALID')
      expect(existsSync(badData)).toBe(false)

      const missingFile = runCli(['baseline', 'learn', '--from-trace', join(dir.path, 'missing.ndjson')])
      expect(missingFile.status).toBe(1)
      expect(parseStderr(missingFile).error.code).toBe('E_TRACE_NOT_FOUND')

      const emptyList = parseStdout(runCli(['baseline', 'list', '--data-dir', dir.path]))
      expect(emptyList).toMatchObject({ ok: true, baselines: [], active_baseline_id: null, generation: 0 })

      const badStatus = runCli(['cases', 'list', '--data-dir', dir.path, '--status', 'nope'])
      expect(badStatus.status).toBe(1)
      expect(parseStderr(badStatus).error.code).toBe('E_CONFIG_INVALID')

      const help = runCli(['--help'])
      expect(help.status).toBe(0)
      expect(help.stdout).toContain('baseline')
      expect(help.stdout).toContain('cases')
    } finally {
      dir.cleanup()
    }
  })
})
