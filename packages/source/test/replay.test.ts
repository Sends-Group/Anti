import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { AntibodyError, sha256Short8, type AntibodyEvent } from '@antibody/core'
import { ReplaySource, TraceWriter, loadTraceFile, parseTraceText } from '@antibody/source'
import { createProfileContext } from '@antibody/control'
import { createTempDataDir, fixturePath } from '@antibody/testkit'

const attackPath = fixturePath('traces', 'attack.trace.ndjson')
const cleanPath = fixturePath('traces', 'clean.trace.ndjson')

function catchError(fn: () => unknown): AntibodyError {
  try {
    fn()
  } catch (error) {
    expect(error).toBeInstanceOf(AntibodyError)
    return error as AntibodyError
  }
  throw new Error('expected operation to throw')
}

async function catchAsync(fn: () => Promise<unknown>): Promise<AntibodyError> {
  try {
    await fn()
  } catch (error) {
    expect(error).toBeInstanceOf(AntibodyError)
    return error as AntibodyError
  }
  throw new Error('expected operation to reject')
}

function syntheticEvent(overrides: Record<string, unknown> = {}): Record<string, any> {
  return {
    schema: 'antibody.event.v1',
    ts: '2026-12-16T05:00:00.000Z',
    source: 'replay',
    host: 'host-lab-01',
    collector: 'replay',
    kind: 'process.exec',
    process: {
      pid: 100,
      ppid: 1,
      uid: 1000,
      exe: '/bin/true',
      exe_sha256: 'a'.repeat(64),
      argv: ['/bin/true'],
      cwd: '/tmp',
      start_time_ticks: 10,
    },
    ...overrides,
  }
}

function traceText(header: Record<string, unknown>, events: Array<Record<string, unknown>>): string {
  return [JSON.stringify(header), ...events.map((event) => JSON.stringify(event))].join('\n') + '\n'
}

const synthHeader = {
  schema: 'antibody.trace.v1',
  trace_id: 'trace-synth-v1',
  host: 'host-lab-01',
  collector: 'replay',
  source: 'replay',
}

async function withReplayContext<T>(dir: string, fn: (ctx: any) => Promise<T>): Promise<T> {
  const handle = await createProfileContext('replay', {
    policy: { profile: 'replay', data_dir: dir, mode: 'detect' },
    dataDir: dir,
  })
  try {
    return await fn(handle.ctx)
  } finally {
    await handle.dispose()
  }
}

describe('trace loading and whole-file validation', () => {
  it('loads the clean and attack fixtures with preserved ids and trace metadata', () => {
    const attack = loadTraceFile(attackPath)
    expect(attack.trace_id).toBe('trace-attack-v1')
    expect(attack.trace_sha8).toBe('1f95cdbe')
    expect(attack.header.labels).toEqual({ fixture: 'attack-chain-v1' })
    expect(attack.events).toHaveLength(4)
    expect(attack.events.map((event) => event.event_id)).toEqual([
      'ev_1f95cdbe_00000000',
      'ev_1f95cdbe_00000001',
      'ev_1f95cdbe_00000002',
      'ev_1f95cdbe_00000003',
    ])
    expect(attack.events.map((event) => event.kind)).toEqual([
      'process.exec',
      'process.exec',
      'file.access',
      'net.connect',
    ])
    expect(attack.events.map((event) => event.trace)).toEqual([
      { trace_id: 'trace-attack-v1', seq: 0 },
      { trace_id: 'trace-attack-v1', seq: 1 },
      { trace_id: 'trace-attack-v1', seq: 2 },
      { trace_id: 'trace-attack-v1', seq: 3 },
    ])

    const clean = loadTraceFile(cleanPath)
    expect(clean.trace_id).toBe('trace-clean-v1')
    expect(clean.trace_sha8).toBe('c23f1014')
    expect(clean.events).toHaveLength(4)
  })

  it('completes missing event ids and trace metadata deterministically from trace_id + line order', () => {
    const loaded = parseTraceText(
      traceText(synthHeader, [
        syntheticEvent({ ts: '2026-12-16T05:00:00.000Z' }),
        syntheticEvent({ ts: '2026-12-16T05:00:00.000Z' }),
      ]),
    )
    const sha8 = sha256Short8('trace-synth-v1')
    expect(loaded.events.map((event) => event.event_id)).toEqual([
      `ev_${sha8}_00000000`,
      `ev_${sha8}_00000001`,
    ])
    expect(loaded.events.map((event) => event.trace?.seq)).toEqual([0, 1])
    // Equal timestamps are allowed (non-decreasing).
    expect(loaded.events.map((event) => event.ts)).toEqual([
      '2026-12-16T05:00:00.000Z',
      '2026-12-16T05:00:00.000Z',
    ])
  })

  it('rejects invalid traces with E_TRACE_INVALID and incompatible schemas with E_SCHEMA_UNSUPPORTED', () => {
    expect(catchError(() => parseTraceText('')).code).toBe('E_TRACE_INVALID')
    expect(catchError(() => parseTraceText('{not json}\n')).code).toBe('E_TRACE_INVALID')

    const headerV2 = traceText({ ...synthHeader, schema: 'antibody.trace.v2' }, [])
    expect(catchError(() => parseTraceText(headerV2)).code).toBe('E_SCHEMA_UNSUPPORTED')

    const eventV2 = traceText(synthHeader, [syntheticEvent({ schema: 'antibody.event.v2' })])
    expect(catchError(() => parseTraceText(eventV2)).code).toBe('E_SCHEMA_UNSUPPORTED')

    const decreasing = traceText(synthHeader, [
      syntheticEvent({ ts: '2026-12-16T05:00:01.000Z' }),
      syntheticEvent({ ts: '2026-12-16T05:00:00.000Z' }),
    ])
    expect(catchError(() => parseTraceText(decreasing)).code).toBe('E_TRACE_INVALID')

    const mismatch = traceText(synthHeader, [
      syntheticEvent({ trace: { trace_id: 'trace-other-v1', seq: 0 } }),
    ])
    expect(catchError(() => parseTraceText(mismatch)).code).toBe('E_TRACE_INVALID')

    const duplicateSeq = traceText(synthHeader, [
      syntheticEvent({ trace: { trace_id: 'trace-synth-v1', seq: 0 } }),
      syntheticEvent({ trace: { trace_id: 'trace-synth-v1', seq: 0 } }),
    ])
    expect(catchError(() => parseTraceText(duplicateSeq)).code).toBe('E_TRACE_INVALID')

    const missingProcess = syntheticEvent()
    delete missingProcess.process
    expect(catchError(() => parseTraceText(traceText(synthHeader, [missingProcess]))).code).toBe('E_TRACE_INVALID')

    const p1 = traceText(synthHeader, [syntheticEvent({ kind: 'persistence.change' })])
    expect(catchError(() => parseTraceText(p1)).code).toBe('E_TRACE_INVALID')

    expect(catchError(() => loadTraceFile(join('/nonexistent', 'trace.ndjson'))).code).toBe('E_TRACE_NOT_FOUND')
  })
})

describe('ReplaySource (EventSource seam)', () => {
  it('streams normalized events in order with EOF and reports health/capabilities', async () => {
    const source = new ReplaySource(attackPath)
    const notStarted = await catchAsync(() => source.nextBatch(10, 0))
    expect(notStarted.code).toBe('E_SOURCE_UNAVAILABLE')

    await source.start()
    expect(source.traceId).toBe('trace-attack-v1')
    expect(source.health()).toEqual([
      {
        name: 'replay',
        state: 'available',
        reason: null,
        events_total: 0,
        events_lost: 0,
        last_event_at: null,
      },
    ])
    expect(source.capabilities()).toEqual({
      process: true,
      file: true,
      net: true,
      auth: false,
      persistence: false,
    })

    const first = await source.nextBatch(2, 0)
    expect(first.events.map((event) => event.event_id)).toEqual(['ev_1f95cdbe_00000000', 'ev_1f95cdbe_00000001'])
    expect(first.eof).toBe(false)
    expect(first.lost).toBe(0)

    const second = await source.nextBatch(2, 0)
    expect(second.events.map((event) => event.event_id)).toEqual(['ev_1f95cdbe_00000002', 'ev_1f95cdbe_00000003'])
    expect(second.eof).toBe(true)

    const tail = await source.nextBatch(5, 0)
    expect(tail.events).toEqual([])
    expect(tail.eof).toBe(true)
    expect(source.health()[0]).toMatchObject({
      state: 'available',
      events_total: 4,
      events_lost: 0,
      last_event_at: '2026-12-16T05:00:10.900Z',
    })
    await source.stop()
  })
})

describe('replay ingest-only through ctx.sources + ctx.store', () => {
  it('ingests once, is stable across replays, emits event/ingested and reads back after restart', async () => {
    const dir = createTempDataDir()
    try {
      const ingested: string[] = []
      let firstEvents: AntibodyEvent[] = []
      let secondEvents: AntibodyEvent[] = []

      await withReplayContext(dir.path, async (ctx) => {
        ctx.on('event/ingested', (event: AntibodyEvent) => {
          ingested.push(event.event_id)
        })

        const first = await ctx.sources.ingestTrace(attackPath)
        expect(first).toMatchObject({
          profile: 'replay',
          mode: 'detect',
          response_mode: 'notify',
          trace_id: 'trace-attack-v1',
          events_seen: 4,
          events_inserted: 4,
          events_skipped: 0,
          events_lost: 0,
          recorded_to: null,
        })
        expect(first.source_health[0]).toMatchObject({ name: 'replay', events_total: 4, events_lost: 0 })
        expect(ingested).toEqual([
          'ev_1f95cdbe_00000000',
          'ev_1f95cdbe_00000001',
          'ev_1f95cdbe_00000002',
          'ev_1f95cdbe_00000003',
        ])

        expect(ctx.store.countEvents()).toBe(4)
        expect(ctx.store.listRuns()).toHaveLength(1)
        expect(ctx.store.listRuns()[0]?.trace_id).toBe('trace-attack-v1')
        expect(ctx.store.listRuns()[0]?.ended_at).not.toBeNull()
        firstEvents = ctx.store.queryEvents().events

        const second = await ctx.sources.ingestTrace(attackPath)
        expect(second).toMatchObject({
          trace_id: 'trace-attack-v1',
          events_seen: 4,
          events_inserted: 0,
          events_skipped: 4,
          events_lost: 0,
        })
        secondEvents = ctx.store.queryEvents().events
        expect(secondEvents).toEqual(firstEvents)
        expect(ctx.store.countEvents()).toBe(4)
        expect(ctx.store.listRuns()).toHaveLength(2)
      })

      // Restart read-back: a fresh profile context on the same data dir sees identical events.
      await withReplayContext(dir.path, async (ctx) => {
        expect(ctx.store.countEvents()).toBe(4)
        expect(ctx.store.queryEvents().events).toEqual(firstEvents)
        expect(secondEvents).toEqual(firstEvents)
      })
    } finally {
      dir.cleanup()
    }
  })

  it('leaves no dirty rows when a trace fails validation (E_TRACE_INVALID / E_SCHEMA_UNSUPPORTED)', async () => {
    const dir = createTempDataDir()
    try {
      const badPath = join(dir.path, 'bad.trace.ndjson')
      writeFileSync(
        badPath,
        traceText(synthHeader, [
          syntheticEvent({ ts: '2026-12-16T05:00:02.000Z' }),
          syntheticEvent({ ts: '2026-12-16T05:00:01.000Z' }),
        ]),
      )
      const v2Path = join(dir.path, 'v2.trace.ndjson')
      writeFileSync(v2Path, traceText(synthHeader, [syntheticEvent({ schema: 'antibody.event.v2' })]))

      const dataDir = join(dir.path, 'data')
      await withReplayContext(dataDir, async (ctx) => {
        const invalid = await catchAsync(() => ctx.sources.ingestTrace(badPath))
        expect(invalid.code).toBe('E_TRACE_INVALID')
        expect(ctx.store.countEvents()).toBe(0)
        expect(ctx.store.listRuns()).toHaveLength(0)

        const unsupported = await catchAsync(() => ctx.sources.ingestTrace(v2Path))
        expect(unsupported.code).toBe('E_SCHEMA_UNSUPPORTED')
        expect(ctx.store.countEvents()).toBe(0)
        expect(ctx.store.listRuns()).toHaveLength(0)

        const missing = await catchAsync(() => ctx.sources.ingestTrace(join(dir.path, 'missing.ndjson')))
        expect(missing.code).toBe('E_TRACE_NOT_FOUND')
        expect(ctx.store.countEvents()).toBe(0)
      })
    } finally {
      dir.cleanup()
    }
  })
})

describe('TraceWriter (--record) round trip', () => {
  it('records a replayable trace identical to the ingested events and redacts sensitive metadata', async () => {
    const dir = createTempDataDir()
    try {
      const recorded = join(dir.path, 'recorded', 'attack.trace.ndjson')
      const replayDir = join(dir.path, 'replay')
      let originalEvents: AntibodyEvent[] = []

      await withReplayContext(replayDir, async (ctx) => {
        const summary = await ctx.sources.ingestTrace(attackPath, { record: recorded })
        expect(summary.recorded_to).toBe(recorded)
        expect(existsSync(recorded)).toBe(true)
        originalEvents = ctx.store.queryEvents().events

        const loaded = loadTraceFile(recorded)
        expect(loaded.trace_id).toBe('trace-attack-v1')
        expect(loaded.events).toEqual(originalEvents)
      })

      // The recorded artifact can be fed directly back into replay.
      const secondDir = join(dir.path, 'second')
      await withReplayContext(secondDir, async (ctx) => {
        const summary = await ctx.sources.ingestTrace(recorded)
        expect(summary.events_seen).toBe(4)
        expect(summary.events_inserted).toBe(4)
        expect(ctx.store.queryEvents().events).toEqual(originalEvents)
      })

      // Sensitive metadata is redacted in the recorded artifact.
      const sensitiveTrace = join(dir.path, 'sensitive.trace.ndjson')
      writeFileSync(
        sensitiveTrace,
        traceText(synthHeader, [
          syntheticEvent({
            labels: { note: 'TOKEN=abc123' },
            process: {
              pid: 100,
              ppid: 1,
              uid: 1000,
              exe: '/bin/true',
              exe_sha256: 'a'.repeat(64),
              argv: ['/bin/true', '--password', 'hunter2', 'API_KEY=xyz789'],
              cwd: '/tmp',
              start_time_ticks: 10,
            },
          }),
        ]),
      )
      const sensitiveRecorded = join(dir.path, 'sensitive-recorded.ndjson')
      await withReplayContext(join(dir.path, 'sensitive-data'), async (ctx) => {
        await ctx.sources.ingestTrace(sensitiveTrace, { record: sensitiveRecorded })
      })
      const recordedText = readFileSync(sensitiveRecorded, 'utf8')
      expect(recordedText).not.toContain('hunter2')
      expect(recordedText).not.toContain('abc123')
      expect(recordedText).not.toContain('xyz789')
      const sensitiveLoaded = loadTraceFile(sensitiveRecorded)
      expect(sensitiveLoaded.events[0]?.process.argv).toEqual(['/bin/true', '--password', '***', 'API_KEY=***'])
      expect(sensitiveLoaded.events[0]?.labels).toEqual({ note: 'TOKEN=***' })
    } finally {
      dir.cleanup()
    }
  })

  it('writes live-style events (no trace metadata, missing id) with ULIDs and sequential trace seq', async () => {
    const dir = createTempDataDir()
    try {
      const file = join(dir.path, 'live.trace.ndjson')
      const writer = new TraceWriter({
        file,
        traceId: 'trace-live-rec-v1',
        header: { host: 'host-live-01', collector: 'live', source: 'live' },
      })
      writer.open()
      const liveRaw = syntheticEvent({ source: 'live', host: 'host-live-01', collector: 'live' })
      delete liveRaw.event_id
      const first = writer.writeEvent(liveRaw as unknown as AntibodyEvent)
      const second = writer.writeEvent(liveRaw as unknown as AntibodyEvent)
      // An event carrying a different trace id is rewritten to this writer's trace.
      const third = writer.writeEvent(
        syntheticEvent({
          trace: { trace_id: 'trace-other-v1', seq: 42 },
          event_id: 'ev_0123abcd_00000042',
        }) as unknown as AntibodyEvent,
      )
      expect(first.event_id).toMatch(/^[0-9A-HJKMNP-TV-Z]{26}$/)
      expect(second.event_id).toMatch(/^[0-9A-HJKMNP-TV-Z]{26}$/)
      expect(second.event_id).not.toBe(first.event_id)
      expect(first.trace).toEqual({ trace_id: 'trace-live-rec-v1', seq: 0 })
      expect(second.trace).toEqual({ trace_id: 'trace-live-rec-v1', seq: 1 })
      expect(third.trace).toEqual({ trace_id: 'trace-live-rec-v1', seq: 2 })
      expect(writer.eventsWritten).toBe(3)
      writer.close()

      const loaded = loadTraceFile(file)
      expect(loaded.trace_id).toBe('trace-live-rec-v1')
      expect(loaded.header.source).toBe('live')
      expect(loaded.events.map((event) => event.event_id)).toEqual([first.event_id, second.event_id, third.event_id])

      await withReplayContext(join(dir.path, 'data'), async (ctx) => {
        const summary = await ctx.sources.ingestTrace(file)
        expect(summary.events_seen).toBe(3)
        expect(ctx.store.queryEvents().events.map((event) => event.event_id)).toEqual([
          first.event_id,
          second.event_id,
          third.event_id,
        ])
      })
    } finally {
      dir.cleanup()
    }
  })
})
