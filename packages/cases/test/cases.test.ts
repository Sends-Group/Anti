import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  AntibodyError,
  validatePolicy,
  type AntibodyCase,
  type AntibodyEvent,
  type SignalsConfig,
} from '@antibody/core'
import {
  CasesService,
  GLOB_CACHE_LIMIT,
  MAX_ACTOR_WINDOWS,
  buildBaselineFromEvents,
  cidrForIp,
  evaluateActorSignals,
  globCacheSize,
  indexProcessSnapshots,
  matchCidr,
  matchesGlob,
  validateBaselineRecord,
  validateGlobPattern,
} from '@antibody/cases'
import { createProfileContext, getCase, listCases } from '@antibody/control'
import { openStore } from '@antibody/store'
import { loadTraceFile, normalizeEvent, parseTraceText } from '@antibody/source'
import { createTempDataDir, fixturePath, readFixtureJson } from '@antibody/testkit'

const cleanPath = fixturePath('traces', 'clean.trace.ndjson')
const attackPath = fixturePath('traces', 'attack.trace.ndjson')
const cleanTraceId = 'trace-clean-v1'
const EXPECTED_BASELINE_ID = 'bl_9fdf1d6641cdd383'
const EXPECTED_CASE_ID = 'case_2319a88aef29fa00'

async function catchError(fn: () => unknown): Promise<AntibodyError> {
  try {
    await fn()
  } catch (error) {
    expect(error).toBeInstanceOf(AntibodyError)
    return error as AntibodyError
  }
  throw new Error('expected operation to throw')
}

async function withReplay<T>(
  dataDir: string,
  fn: (ctx: Awaited<ReturnType<typeof createProfileContext>>['ctx']) => Promise<T>,
  policyOverrides: Record<string, unknown> = {},
): Promise<T> {
  const handle = await createProfileContext('replay', {
    policy: { profile: 'replay', data_dir: dataDir, mode: 'detect', ...policyOverrides },
    dataDir,
  })
  try {
    return await fn(handle.ctx)
  } finally {
    await handle.dispose()
  }
}

async function learnClean(
  ctx: Awaited<ReturnType<typeof createProfileContext>>['ctx'],
  options: { activate?: boolean } = {},
) {
  const loaded = loadTraceFile(cleanPath)
  await ctx.sources.ingestTrace(cleanPath, { mode: 'learn' })
  return ctx.cases.learnBaselineFromEvents(loaded.events, {
    traceId: loaded.trace_id,
    source: loaded.header.source ?? 'replay',
    generatedAt: loaded.events[loaded.events.length - 1]!.ts,
    activate: options.activate !== false,
  })
}

const synthHeader = {
  schema: 'antibody.trace.v1',
  trace_id: 'trace-synth-n3',
  host: 'host-lab-01',
  collector: 'replay',
  source: 'replay',
}

function synthEvent(overrides: Record<string, any> = {}): Record<string, any> {
  return {
    schema: 'antibody.event.v1',
    ts: '2026-12-16T05:00:00.000Z',
    source: 'replay',
    host: 'host-lab-01',
    collector: 'replay',
    kind: 'file.access',
    process: {
      pid: 555,
      ppid: 1,
      uid: 1000,
      exe: '/usr/bin/cat',
      exe_sha256: 'b'.repeat(64),
      argv: ['/usr/bin/cat', '/home/bob/.ssh/id_ed25519'],
      cwd: '/tmp',
      start_time_ticks: 5555,
    },
    file: { path: '/home/bob/.ssh/id_ed25519', op: 'read', flags: ['O_RDONLY'], size: 42 },
    ...overrides,
  }
}

function traceText(events: Array<Record<string, unknown>>): string {
  return [JSON.stringify(synthHeader), ...events.map((event) => JSON.stringify(event))].join('\n') + '\n'
}

describe('baseline learning (N3)', () => {
  it('reproduces the clean baseline fixture deterministically', () => {
    const loaded = loadTraceFile(cleanPath)
    const baseline = buildBaselineFromEvents(loaded.events, {
      traceId: loaded.trace_id,
      source: 'replay',
      generatedAt: loaded.events[loaded.events.length - 1]!.ts,
    })
    expect(baseline).toEqual(readFixtureJson('baselines', 'clean.baseline.json'))
    expect(baseline.baseline_id).toBe(EXPECTED_BASELINE_ID)

    // Repeated learn over the same trace yields the same baseline_id.
    const again = buildBaselineFromEvents(loaded.events, {
      traceId: loaded.trace_id,
      source: 'replay',
      generatedAt: loaded.events[loaded.events.length - 1]!.ts,
    })
    expect(again.baseline_id).toBe(baseline.baseline_id)
  })

  it('rejects tampered or malformed baseline records with E_BASELINE_INVALID', () => {
    const baseline = readFixtureJson<Record<string, any>>('baselines', 'clean.baseline.json')
    expect(validateBaselineRecord(baseline).baseline_id).toBe(EXPECTED_BASELINE_ID)

    const wrongId = { ...baseline, baseline_id: 'bl_0000000000000000' }
    let thrown: unknown
    try {
      validateBaselineRecord(wrongId)
    } catch (error) {
      thrown = error
    }
    expect((thrown as AntibodyError).code).toBe('E_BASELINE_INVALID')

    let missingSchema: unknown
    try {
      validateBaselineRecord({ processes: [], destinations: [], sensitive_reads: [] })
    } catch (error) {
      missingSchema = error
    }
    expect((missingSchema as AntibodyError).code).toBe('E_BASELINE_INVALID')
  })

  it('learns, activates, hot-swaps and persists the baseline without restarting (A1)', async () => {
    const dir = createTempDataDir()
    try {
      let secondBaselineId = ''
      await withReplay(dir.path, async (ctx) => {
        const first = await learnClean(ctx)
        expect(first.baseline.baseline_id).toBe(EXPECTED_BASELINE_ID)
        expect(first.active).toBe(true)
        expect(first.generation).toBe(1)

        // Learning the same clean trace again is idempotent: same id, same generation.
        const repeat = await learnClean(ctx)
        expect(repeat.baseline.baseline_id).toBe(EXPECTED_BASELINE_ID)
        expect(repeat.created).toBe(false)
        expect(repeat.generation).toBe(1)

        // A second baseline learned from the attack trace stays inactive until activated.
        const attack = loadTraceFile(attackPath)
        const second = ctx.cases.learnBaselineFromEvents(attack.events, {
          traceId: attack.trace_id,
          source: 'replay',
          generatedAt: attack.events[attack.events.length - 1]!.ts,
          activate: false,
        })
        secondBaselineId = second.baseline.baseline_id
        expect(secondBaselineId).not.toBe(EXPECTED_BASELINE_ID)
        expect(second.created).toBe(true)
        expect(second.active).toBe(false)
        expect(ctx.cases.activeBaseline()?.baseline.baseline_id).toBe(EXPECTED_BASELINE_ID)

        const pidBefore = process.pid
        const activation = ctx.cases.activateBaseline(secondBaselineId)
        expect(activation.generation).toBe(2)
        expect(activation.baseline.baseline_id).toBe(secondBaselineId)
        expect(process.pid).toBe(pidBefore)
        expect(ctx.cases.activeBaseline()).toMatchObject({
          baseline: { baseline_id: secondBaselineId },
          generation: 2,
        })

        // Invalid stored baseline: rejected, previous active baseline/generation kept.
        ctx.store.insertBaseline({
          baseline_id: 'bl_0000000000000000',
          version: 0,
          generated_at: '2026-12-16T05:00:00.000Z',
          content_sha256: '0'.repeat(64),
          content: { processes: [], destinations: [], sensitive_reads: [] },
          active: false,
        })
        const invalid = await catchError(() => ctx.cases.activateBaseline('bl_0000000000000000'))
        expect(invalid.code).toBe('E_BASELINE_INVALID')
        const unknown = await catchError(() => ctx.cases.activateBaseline('bl_ffffffffffffffff'))
        expect(unknown.code).toBe('E_BASELINE_INVALID')
        expect(ctx.cases.activeBaseline()).toMatchObject({
          baseline: { baseline_id: secondBaselineId },
          generation: 2,
        })
        expect(ctx.store.listBaselines().find((row) => row.active)).toMatchObject({
          baseline_id: secondBaselineId,
          version: 2,
        })
      })

      // A fresh context on the same data dir restores the persisted active baseline + generation.
      await withReplay(dir.path, async (ctx) => {
        expect(ctx.cases.activeBaseline()).toMatchObject({
          baseline: { baseline_id: secondBaselineId },
          generation: 2,
        })
        expect(ctx.cases.baselineStatus()).toMatchObject({ baseline_id: secondBaselineId, generation: 2 })
        expect(ctx.cases.listBaselines().some((row) => row.baseline_id === EXPECTED_BASELINE_ID)).toBe(true)
      })
    } finally {
      dir.cleanup()
    }
  })
})

describe('attention signals and Case construction (N3)', () => {
  it('builds exactly one deterministic queued Case for the attack trace matching the fixture (A2)', async () => {
    const dir = createTempDataDir()
    try {
      await withReplay(dir.path, async (ctx) => {
        const learned = await learnClean(ctx)
        expect(learned.active).toBe(true)

        const started = performance.now()
        const summary = await ctx.sources.ingestTrace(attackPath, { mode: 'detect' })
        const elapsedMs = performance.now() - started
        expect(elapsedMs).toBeLessThan(1000)
        expect(summary.cases_created).toBe(1)
        expect(summary.case_ids).toEqual([EXPECTED_CASE_ID])

        const fixture = readFixtureJson<AntibodyCase>('cases', 'attack.case.json')
        const stored = ctx.store.getCase(EXPECTED_CASE_ID)
        expect(stored).not.toBeNull()
        expect(stored!.status).toBe('queued')
        expect(stored!.packet).toMatchObject({
          schema: 'antibody.case.v1',
          case_id: EXPECTED_CASE_ID,
          trace_id: fixture.trace_id,
          window: fixture.window,
          signals: fixture.signals,
          subject: fixture.subject,
          context: fixture.context,
          baseline: { baseline_id: EXPECTED_BASELINE_ID, generation: 1 },
          memory_hints: [],
          status: 'queued',
        })
        const packet = stored!.packet as AntibodyCase
        expect(packet.status).toBe('queued')
        expect(packet.context.event_count).toBe(3)
        expect(new Set(packet.signals.map((signal) => signal.id))).toEqual(
          new Set(['SIG_WRITABLE_EXEC', 'SIG_SENSITIVE_ACCESS', 'SIG_NONBASELINE_EGRESS', 'SIG_BASELINE_DEVIATION']),
        )

        // No LLM invocation occurs while building Cases.
        expect(ctx.store.listLlmSteps(undefined, 1000)).toEqual([])
        expect(ctx.cases.openWindowCount()).toBe(0)
        expect(ctx.cases.pendingCount()).toBe(1)

        const listed = listCases({ dataDir: dir.path })
        expect(listed.total).toBe(1)
        expect(listed.cases[0]!.case_id).toBe(EXPECTED_CASE_ID)
        expect(getCase(EXPECTED_CASE_ID, dir.path)?.status).toBe('queued')

        // Replaying the attack trace again is idempotent (same logical case_id).
        const replayAgain = await ctx.sources.ingestTrace(attackPath, { mode: 'detect' })
        expect(replayAgain.cases_created).toBe(0)
        expect(ctx.store.listCases('queued')).toHaveLength(1)

        // Clean trace in detect mode produces no signals and no Case (A4).
        const clean = await ctx.sources.ingestTrace(cleanPath, { mode: 'detect' })
        expect(clean.cases_created).toBe(0)
        expect(ctx.store.listCases('queued')).toHaveLength(1)
      })
    } finally {
      dir.cleanup()
    }
  })

  it('creates no Cases in learn mode and no baseline-dependent signals without an active baseline', async () => {
    const dir = createTempDataDir()
    try {
      await withReplay(dir.path, async (ctx) => {
        const learnRun = await ctx.sources.ingestTrace(attackPath, { mode: 'learn' })
        expect(learnRun.cases_created).toBe(0)
        expect(ctx.store.listCases()).toHaveLength(0)

        // Detect without any active baseline: only baseline-independent signals fire.
        const detectRun = await ctx.sources.ingestTrace(attackPath, { mode: 'detect' })
        expect(detectRun.cases_created).toBe(1)
        const caseId = detectRun.case_ids[0]!
        const record = ctx.store.getCase(caseId)!.packet as AntibodyCase
        expect(record.signals.map((signal) => signal.id)).toEqual(['SIG_WRITABLE_EXEC', 'SIG_SENSITIVE_ACCESS'])
        expect(record.baseline).toBeNull()

        // Clean trace without baseline creates nothing.
        const cleanRun = await ctx.sources.ingestTrace(cleanPath, { mode: 'detect' })
        expect(cleanRun.cases_created).toBe(0)
      })
    } finally {
      dir.cleanup()
    }
  })

  it('honors signal switches, globs, trusted_exes and baseline_delegation config', async () => {
    const loaded = loadTraceFile(attackPath)
    const fixtureBaseline = readFixtureJson<Record<string, any>>('baselines', 'clean.baseline.json')
    const baseline = validateBaselineRecord(fixtureBaseline)
    const processIndex = indexProcessSnapshots(loaded.events)
    const defaults: SignalsConfig = validatePolicy({ profile: 'replay' }).signals

    const evalWith = (signals: SignalsConfig, baselineValue = baseline) =>
      evaluateActorSignals(
        loaded.events.filter((event) => event.process.pid === 4242),
        { signals, baseline: baselineValue, processIndex },
      )

    expect(evalWith(defaults).signals.map((signal) => signal.id)).toEqual([
      'SIG_WRITABLE_EXEC',
      'SIG_SENSITIVE_ACCESS',
      'SIG_NONBASELINE_EGRESS',
      'SIG_BASELINE_DEVIATION',
    ])

    const trusted: SignalsConfig = {
      ...defaults,
      writable_exec: { ...defaults.writable_exec, trusted_exes: ['/tmp/.cache/updater'] },
    }
    expect(evalWith(trusted).signals.map((signal) => signal.id)).not.toContain('SIG_WRITABLE_EXEC')

    const narrowGlobs: SignalsConfig = {
      ...defaults,
      sensitive_access: { enabled: true, globs: ['/etc/shadow'] },
    }
    expect(evalWith(narrowGlobs).signals.map((signal) => signal.id)).not.toContain('SIG_SENSITIVE_ACCESS')

    const noEgress: SignalsConfig = { ...defaults, nonbaseline_egress: { enabled: false } }
    expect(evalWith(noEgress).signals.map((signal) => signal.id)).not.toContain('SIG_NONBASELINE_EGRESS')

    const noDeviation: SignalsConfig = { ...defaults, baseline_deviation: { enabled: false } }
    expect(evalWith(noDeviation).signals.map((signal) => signal.id)).not.toContain('SIG_BASELINE_DEVIATION')

    const allOff: SignalsConfig = {
      window_ms: defaults.window_ms,
      writable_exec: { ...defaults.writable_exec, enabled: false },
      sensitive_access: { ...defaults.sensitive_access, enabled: false },
      nonbaseline_egress: { enabled: false },
      baseline_deviation: { enabled: false },
    }
    expect(evalWith(allOff).signals).toEqual([])

    // Ancestor-only process (bash parent in the attack trace) contributes context, not a second Case.
    const bashEvents = loaded.events.filter((event) => event.process.pid === 4100)
    const bashEval = evaluateActorSignals(bashEvents, {
      signals: defaults,
      baseline,
      processIndex,
      ancestorPids: new Set([4100]),
    })
    expect(bashEval.signals).toEqual([])

    // A standalone unknown process still triggers lineage deviation.
    const standalone = evaluateActorSignals(
      [
        {
          ...bashEvents[0]!,
          event_id: 'ev_synth_00000001',
          process: { ...bashEvents[0]!.process, pid: 7777, ppid: 1, exe: '/opt/unknown/bin', argv: ['/opt/unknown/bin'] },
        },
      ],
      { signals: defaults, baseline, processIndex },
    )
    expect(standalone.signals.map((signal) => signal.id)).toEqual(['SIG_BASELINE_DEVIATION'])
  })

  it('splits actor windows by window_ms and flushes the final window at EOF', async () => {
    const dir = createTempDataDir()
    try {
      const tracePath = join(dir.path, 'split.trace.ndjson')
      writeFileSync(
        tracePath,
        traceText([
          synthEvent({ ts: '2026-12-16T05:00:00.000Z' }),
          synthEvent({
            ts: '2026-12-16T05:00:02.000Z',
            file: { path: '/home/bob/.ssh/id_rsa', op: 'open', flags: ['O_RDONLY'], size: 10 },
          }),
        ]),
      )
      await withReplay(
        dir.path,
        async (ctx) => {
          const summary = await ctx.sources.ingestTrace(tracePath, { mode: 'detect' })
          expect(summary.cases_created).toBe(2)
          expect(new Set(summary.case_ids).size).toBe(2)
          const rows = ctx.store.listCases('queued')
          expect(rows).toHaveLength(2)
          for (const row of rows) {
            const packet = row.packet as AntibodyCase
            expect(packet.status).toBe('queued')
            expect(packet.signals.map((signal) => signal.id)).toEqual(['SIG_SENSITIVE_ACCESS'])
            expect(packet.context.event_count).toBe(1)
          }
        },
        { signals: { window_ms: 1000 } },
      )
    } finally {
      dir.cleanup()
    }
  })

  it('redacts sensitive argv values in the Case packet and stores metadata only', async () => {
    const dir = createTempDataDir()
    try {
      const tracePath = join(dir.path, 'redact.trace.ndjson')
      const execEvent = synthEvent({
        kind: 'process.exec',
        file: undefined,
        process: {
          pid: 666,
          ppid: 1,
          uid: 1000,
          exe: '/tmp/evil',
          exe_sha256: 'c'.repeat(64),
          argv: ['/tmp/evil', '--password', 'supersecret123', 'API_KEY=abc123'],
          cwd: '/tmp',
          start_time_ticks: 6666,
        },
      })
      writeFileSync(tracePath, traceText([execEvent]))
      await withReplay(dir.path, async (ctx) => {
        const summary = await ctx.sources.ingestTrace(tracePath, { mode: 'detect' })
        expect(summary.cases_created).toBe(1)
        const row = ctx.store.getCase(summary.case_ids[0]!)
        expect(row).not.toBeNull()
        const serialized = JSON.stringify(row!.packet)
        expect(serialized).not.toContain('supersecret123')
        expect(serialized).not.toContain('abc123')
        const packet = row!.packet as AntibodyCase
        expect(packet.subject.argv).toEqual(['/tmp/evil', '--password', '***', 'API_KEY=***'])
        expect(packet.signals.map((signal) => signal.id)).toEqual(['SIG_WRITABLE_EXEC'])
        expect(ctx.store.listLlmSteps(undefined, 100)).toEqual([])
      })
    } finally {
      dir.cleanup()
    }
  })

  it('matches path globs and CIDRs for the default sensitive/egress rules', () => {
    expect(matchesGlob('/home/alice/.ssh/id_rsa', '/home/*/.ssh/id_*')).toBe(true)
    expect(matchesGlob('/home/alice/.ssh/config', '/home/*/.ssh/id_*')).toBe(false)
    expect(matchesGlob('/etc/shadow', '/etc/shadow')).toBe(true)
    expect(matchesGlob('/home/alice/.gnupg/private-keys-v1.d/key', '/home/*/.gnupg/*')).toBe(false)
    expect(matchesGlob('/home/alice/.gnupg/secring.gpg', '/home/*/.gnupg/*')).toBe(true)

    expect(cidrForIp('192.0.2.10')).toBe('192.0.2.0/24')
    expect(matchCidr('192.0.2.10', '192.0.2.0/24')).toBe(true)
    expect(matchCidr('198.51.100.23', '192.0.2.0/24')).toBe(false)
    expect(matchCidr('2001:db8::1', '2001:db8::/64')).toBe(true)
    expect(matchCidr('2001:db9::1', '2001:db8::/64')).toBe(false)
  })
})

describe('CasesService lifecycle', () => {
  it('removes its event listener on fiber disposal', async () => {
    const dir = createTempDataDir()
    try {
      const handle = await createProfileContext('replay', {
        policy: { profile: 'replay', data_dir: dir.path, mode: 'detect' },
        dataDir: dir.path,
      })
      const ctx = handle.ctx
      expect(ctx.get('cases')).toBeInstanceOf(CasesService)
      await handle.dispose()
      expect(ctx.get('cases')).toBeUndefined()
      const store = openStore({ dataDir: dir.path, readOnly: true })
      try {
        expect(store.listCases()).toHaveLength(0)
      } finally {
        store.close()
      }
    } finally {
      dir.cleanup()
    }
  })
})

describe('N14 hardening: glob matching and live window flush', () => {
  it('H-2: matches globs without catastrophic backtracking, bounds cache and rejects over-complex patterns', () => {
    const pathological = '**/'.repeat(100) + 'x'
    const started = Date.now()
    expect(matchesGlob('/tmp/' + 'a/'.repeat(90) + 'end', pathological)).toBe(false)
    expect(Date.now() - started).toBeLessThan(100)

    let thrown: unknown
    try {
      validateGlobPattern(pathological)
    } catch (error) {
      thrown = error
    }
    expect(thrown).toBeInstanceOf(AntibodyError)
    expect((thrown as AntibodyError).code).toBe('E_TOOL_DENIED')

    // Semantics preserved for `**/`, `*`, `**`, `?` and literal paths.
    expect(matchesGlob('/etc/shadow', '/etc/shadow')).toBe(true)
    expect(matchesGlob('/tmp/a/b/c.txt', '**/c.txt')).toBe(true)
    expect(matchesGlob('c.txt', '**/c.txt')).toBe(true)
    expect(matchesGlob('/tmp/a/b/c.txt', '/tmp/**/c.txt')).toBe(true)
    expect(matchesGlob('/tmp/a/b/c.txt', '/tmp/*/c.txt')).toBe(false)
    expect(matchesGlob('/tmp/a/b/c.txt', '/tmp/?.txt')).toBe(false)
    expect(matchesGlob('/tmp/a.txt', '/tmp/?.txt')).toBe(true)

    for (let i = 0; i < 600; i++) matchesGlob('/tmp/x/y', `/tmp/*${i}/?`)
    expect(globCacheSize()).toBeLessThanOrEqual(GLOB_CACHE_LIMIT)
  })

  it('H-3: wall-clock flushes a single short-lived actor window without EOF or follow-up events', async () => {
    const dir = createTempDataDir()
    const handle = await createProfileContext('replay', {
      policy: {
        profile: 'replay',
        data_dir: dir.path,
        mode: 'detect',
        signals: { window_ms: 100 },
      },
      dataDir: dir.path,
    })
    try {
      const event = normalizeEvent(
        {
          schema: 'antibody.event.v1',
          ts: '2026-12-16T05:00:00.000Z',
          source: 'replay',
          host: 'host-lab-01',
          collector: 'replay',
          kind: 'process.exec',
          process: {
            pid: 6600,
            ppid: 1,
            uid: 1000,
            exe: '/tmp/.cache/updater',
            exe_sha256: 'c'.repeat(64),
            argv: ['/tmp/.cache/updater'],
            cwd: '/tmp/.cache',
            start_time_ticks: 6600,
          },
          trace: { trace_id: 'trace-h3', seq: 1 },
        },
        { traceId: 'trace-h3', seq: 1, host: 'host-lab-01' },
      )
      await handle.ctx.cases.processEvent(event)
      expect(handle.ctx.cases.openWindowCount()).toBe(1)
      const deadline = Date.now() + 1500
      while (Date.now() < deadline && handle.ctx.store.listCases('queued').length === 0) {
        await new Promise((resolve) => setTimeout(resolve, 10))
      }
      const queued = handle.ctx.store.listCases('queued')
      expect(queued).toHaveLength(1)
      expect(handle.ctx.cases.openWindowCount()).toBe(0)
      const packet = queued[0]!.packet as AntibodyCase
      expect(packet.signals.map((signal) => signal.id)).toContain('SIG_WRITABLE_EXEC')
    } finally {
      await handle.dispose()
      dir.cleanup()
    }
  })

  it('H-3: bounds actorWindows and records eviction/dropped-event counters', async () => {
    const dir = createTempDataDir()
    const handle = await createProfileContext('replay', {
      policy: {
        profile: 'replay',
        data_dir: dir.path,
        mode: 'detect',
        signals: { window_ms: 60_000 },
      },
      dataDir: dir.path,
    })
    try {
      handle.ctx.cases.beginRun({ mode: 'detect' })
      for (let i = 0; i < MAX_ACTOR_WINDOWS + 5; i++) {
        const event = normalizeEvent(
          {
            schema: 'antibody.event.v1',
            ts: '2026-12-16T05:00:00.000Z',
            source: 'replay',
            host: 'host-lab-01',
            collector: 'replay',
            kind: 'process.exec',
            process: {
              pid: i + 1,
              ppid: 1,
              uid: 1000,
              exe: '/usr/bin/true',
              exe_sha256: 'd'.repeat(64),
              argv: ['/usr/bin/true'],
              cwd: '/tmp',
              start_time_ticks: i + 1,
            },
            trace: { trace_id: 'trace-h3-cap', seq: i },
          },
          { traceId: 'trace-h3-cap', seq: i, host: 'host-lab-01' },
        )
        await handle.ctx.cases.processEvent(event)
      }
      expect(handle.ctx.cases.openWindowCount()).toBe(MAX_ACTOR_WINDOWS)
      const stats = handle.ctx.cases.getRunStats()
      expect(stats.windows_evicted).toBe(5)
      expect(stats.events_dropped).toBeGreaterThanOrEqual(5)
      await handle.ctx.cases.flush()
      expect(handle.ctx.cases.openWindowCount()).toBe(0)
    } finally {
      await handle.dispose()
      dir.cleanup()
    }
  })
})
