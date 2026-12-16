import { spawnSync } from 'node:child_process'
import { existsSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { createTempDataDir, fixturePath, repoRoot } from '@antibody/testkit'

const root = repoRoot()
const binTs = join(root, 'packages', 'cli', 'src', 'bin.ts')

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
  return JSON.parse(result.stderr) as { ok: boolean; error: { code: string; message: string } }
}

const attackTrace = fixturePath('traces', 'attack.trace.ndjson')
const cleanTrace = fixturePath('traces', 'clean.trace.ndjson')

describe('CLI replay + events (N2)', () => {
  it('replays a trace twice idempotently and filters events through the CLI', () => {
    const dir = createTempDataDir()
    try {
      const first = parseStdout(runCli(['replay', attackTrace, '--data-dir', dir.path]))
      expect(first).toMatchObject({
        ok: true,
        profile: 'replay',
        mode: 'detect',
        response_mode: 'notify',
        trace_id: 'trace-attack-v1',
        events_seen: 4,
        events_inserted: 4,
        events_skipped: 0,
        events_lost: 0,
        ephemeral: false,
      })

      const second = parseStdout(runCli(['replay', attackTrace, '--data-dir', dir.path]))
      expect(second).toMatchObject({
        ok: true,
        trace_id: 'trace-attack-v1',
        events_seen: 4,
        events_inserted: 0,
        events_skipped: 4,
      })

      const all = parseStdout(runCli(['events', 'list', '--data-dir', dir.path]))
      expect(all.ok).toBe(true)
      expect(all.total).toBe(4)
      expect(all.events.map((event: any) => event.event_id)).toEqual([
        'ev_1f95cdbe_00000000',
        'ev_1f95cdbe_00000001',
        'ev_1f95cdbe_00000002',
        'ev_1f95cdbe_00000003',
      ])

      const fileAccess = parseStdout(runCli(['events', 'list', '--data-dir', dir.path, '--kind', 'file.access']))
      expect(fileAccess.total).toBe(1)
      expect(fileAccess.events[0].event_id).toBe('ev_1f95cdbe_00000002')

      const byPid = parseStdout(runCli(['events', 'list', '--data-dir', dir.path, '--pid', '4242']))
      expect(byPid.total).toBe(3)

      const byTrace = parseStdout(runCli(['events', 'list', '--data-dir', dir.path, '--trace-id', 'trace-attack-v1']))
      expect(byTrace.total).toBe(4)

      const windowed = parseStdout(
        runCli([
          'events',
          'list',
          '--data-dir',
          dir.path,
          '--from',
          '2026-12-16T05:00:10.400Z',
          '--to',
          '2026-12-16T05:00:10.900Z',
        ]),
      )
      expect(windowed.events.map((event: any) => event.kind)).toEqual(['file.access', 'net.connect'])

      const paged = parseStdout(
        runCli(['events', 'list', '--data-dir', dir.path, '--order', 'desc', '--limit', '2', '--offset', '1']),
      )
      expect(paged.total).toBe(4)
      expect(paged.events.map((event: any) => event.trace.seq)).toEqual([2, 1])

      const shown = parseStdout(runCli(['events', 'show', 'ev_1f95cdbe_00000002', '--data-dir', dir.path]))
      expect(shown.ok).toBe(true)
      expect(shown.event.kind).toBe('file.access')
      expect(shown.event.file.path).toBe('/home/alice/.ssh/id_rsa')

      const missing = runCli(['events', 'show', 'ev_missing', '--data-dir', dir.path])
      expect(missing.status).toBe(1)
      expect(parseStderr(missing).error.code).toBe('E_TRACE_NOT_FOUND')
    } finally {
      dir.cleanup()
    }
  })

  it('supports --ephemeral (cleaned temp data dir) and --record (replayable artifact)', () => {
    const dir = createTempDataDir()
    try {
      const ephemeral = parseStdout(runCli(['replay', cleanTrace, '--ephemeral']))
      expect(ephemeral).toMatchObject({ ok: true, ephemeral: true, trace_id: 'trace-clean-v1', events_seen: 4 })
      expect(typeof ephemeral.data_dir).toBe('string')
      expect(existsSync(ephemeral.data_dir)).toBe(false)

      const recorded = join(dir.path, 'recorded', 'attack.trace.ndjson')
      const d1 = join(dir.path, 'd1')
      const d2 = join(dir.path, 'd2')
      const rec = parseStdout(runCli(['replay', attackTrace, '--data-dir', d1, '--record', recorded]))
      expect(rec.recorded_to).toBe(recorded)
      expect(existsSync(recorded)).toBe(true)

      const replayRecorded = parseStdout(runCli(['replay', recorded, '--data-dir', d2]))
      expect(replayRecorded).toMatchObject({ ok: true, trace_id: 'trace-attack-v1', events_seen: 4, events_inserted: 4 })

      const events = parseStdout(runCli(['events', 'list', '--data-dir', d2]))
      expect(events.events.map((event: any) => event.event_id)).toEqual([
        'ev_1f95cdbe_00000000',
        'ev_1f95cdbe_00000001',
        'ev_1f95cdbe_00000002',
        'ev_1f95cdbe_00000003',
      ])
    } finally {
      dir.cleanup()
    }
  })

  it('rejects invalid / unsupported traces with contract codes and no dirty data dir', () => {
    const dir = createTempDataDir()
    try {
      const badTrace = join(dir.path, 'bad.ndjson')
      writeFileSync(badTrace, '{"schema":"antibody.trace.v1","trace_id":"trace-bad-v1"}\nnot json\n')
      const badData = join(dir.path, 'bad-data')
      const badResult = runCli(['replay', badTrace, '--data-dir', badData])
      expect(badResult.status).toBe(1)
      expect(parseStderr(badResult).error.code).toBe('E_TRACE_INVALID')
      expect(existsSync(badData)).toBe(false)

      const v2Trace = join(dir.path, 'v2.ndjson')
      writeFileSync(
        v2Trace,
        '{"schema":"antibody.trace.v1","trace_id":"trace-v2-v1"}\n' +
          JSON.stringify({ schema: 'antibody.event.v2' }) +
          '\n',
      )
      const v2Result = runCli(['replay', v2Trace, '--data-dir', join(dir.path, 'v2-data')])
      expect(v2Result.status).toBe(1)
      expect(parseStderr(v2Result).error.code).toBe('E_SCHEMA_UNSUPPORTED')

      const missing = runCli(['replay', join(dir.path, 'missing.ndjson'), '--data-dir', join(dir.path, 'm-data')])
      expect(missing.status).toBe(1)
      expect(parseStderr(missing).error.code).toBe('E_TRACE_NOT_FOUND')
    } finally {
      dir.cleanup()
    }
  })

  it('returns empty results for a missing data dir and validates query options', () => {
    const dir = createTempDataDir()
    try {
      const empty = parseStdout(runCli(['events', 'list', '--data-dir', dir.path]))
      expect(empty).toMatchObject({ ok: true, events: [], total: 0, limit: 100, offset: 0 })

      const badKind = runCli(['events', 'list', '--data-dir', dir.path, '--kind', 'nope'])
      expect(badKind.status).toBe(1)
      expect(parseStderr(badKind).error.code).toBe('E_CONFIG_INVALID')

      const badLimit = runCli(['events', 'list', '--data-dir', dir.path, '--limit', '0'])
      expect(badLimit.status).toBe(1)
      expect(parseStderr(badLimit).error.code).toBe('E_CONFIG_INVALID')

      const badPid = runCli(['events', 'list', '--data-dir', dir.path, '--pid', 'abc'])
      expect(badPid.status).toBe(1)
      expect(parseStderr(badPid).error.code).toBe('E_CONFIG_INVALID')
    } finally {
      dir.cleanup()
    }
  })

  it('doctor skeleton reports store/schema/source checks and honors --strict exit code 2', () => {
    const dir = createTempDataDir()
    try {
      const healthy = parseStdout(runCli(['doctor', '--data-dir', dir.path, '--strict']))
      expect(healthy.ok).toBe(true)
      expect(healthy.degraded).toBe(false)
      expect(healthy.profile).toBe('replay')
      expect(healthy.store).toMatchObject({ driver: 'sqlite', ok: true, schema_version: 1 })
      expect(healthy.checks.map((check: any) => check.name)).toEqual(['store', 'data_dir', 'events', 'source:replay'])

      const live = runCli(['doctor', '--profile', 'live', '--strict', '--data-dir', dir.path])
      expect(live.status).toBe(2)
      const liveParsed = JSON.parse(live.stdout)
      expect(liveParsed.degraded).toBe(true)
      expect(liveParsed.reasons.join('\n')).toContain('source:live')

      const invalidProfile = runCli(['doctor', '--profile', 'nope', '--data-dir', dir.path])
      expect(invalidProfile.status).toBe(1)
      expect(parseStderr(invalidProfile).error.code).toBe('E_CONFIG_INVALID')

      const help = runCli(['--help'])
      expect(help.status).toBe(0)
      expect(help.stdout).toContain('replay')
      expect(help.stdout).toContain('events')
      expect(help.stdout).toContain('doctor')
    } finally {
      dir.cleanup()
    }
  })
})
