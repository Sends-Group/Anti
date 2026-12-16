import { chmodSync, existsSync, mkdirSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { Context } from 'cordis'
import { describe, expect, it } from 'vitest'
import { AntibodyError, type AntibodyEvent } from '@antibody/core'
import {
  LATEST_SCHEMA_VERSION,
  StoreService,
  mapSqliteError,
  openStore,
  type CaseRow,
  type MemoryItemRow,
} from '@antibody/store'
import { createTempDataDir, readFixtureNdjson } from '@antibody/testkit'

const attackEvents = readFixtureNdjson<AntibodyEvent>('traces', 'attack.trace.ndjson').slice(1)
const cleanEvents = readFixtureNdjson<AntibodyEvent>('traces', 'clean.trace.ndjson').slice(1)

const EXPECTED_TABLES = [
  'alerts',
  'analyses',
  'baselines',
  'cases',
  'config_events',
  'events',
  'feedback',
  'llm_steps',
  'memory_items',
  'response_actions',
  'runs',
  'schema_migrations',
]

function catchError(fn: () => unknown): AntibodyError {
  try {
    fn()
  } catch (error) {
    expect(error).toBeInstanceOf(AntibodyError)
    return error as AntibodyError
  }
  throw new Error('expected operation to throw')
}

describe('SQLite store: schema, WAL and migrations', () => {
  it('creates every v1 table, runs migrations once, and reports sqlite WAL + schema version', () => {
    const dir = createTempDataDir()
    try {
      const store = openStore({ dataDir: dir.path })
      try {
        expect(store.journalMode.toLowerCase()).toBe('wal')
        expect(store.getSchemaVersion()).toBe(LATEST_SCHEMA_VERSION)
        expect(store.listTables()).toEqual(EXPECTED_TABLES)
        expect(store.describe()).toEqual({
          driver: 'sqlite',
          path: `${dir.path}/antibody.db`,
          schema_version: LATEST_SCHEMA_VERSION,
          ok: true,
        })
      } finally {
        store.close()
      }

      // Re-opening an existing database is idempotent (migrations are recorded, not re-run).
      const reopened = openStore({ dataDir: dir.path })
      try {
        expect(reopened.getSchemaVersion()).toBe(LATEST_SCHEMA_VERSION)
        expect(reopened.listTables()).toEqual(EXPECTED_TABLES)
      } finally {
        reopened.close()
      }
    } finally {
      dir.cleanup()
    }
  })

  it('opens in-memory databases without touching the filesystem', () => {
    const store = openStore({ dbPath: ':memory:' })
    try {
      expect(store.describe()).toEqual({ driver: 'sqlite', path: null, schema_version: LATEST_SCHEMA_VERSION, ok: true })
      expect(store.insertEvents(attackEvents)).toEqual({ inserted: 4, skipped: 0 })
      expect(store.countEvents()).toBe(4)
    } finally {
      store.close()
      expect(store.describe().ok).toBe(false)
    }
  })
})

describe('SQLite store: events persistence and queries', () => {
  it('stores normalized events with correct fields/ids and reads them back after restart', () => {
    const dir = createTempDataDir()
    try {
      const store = openStore({ dataDir: dir.path })
      try {
        expect(store.insertEvents(attackEvents)).toEqual({ inserted: 4, skipped: 0 })
        expect(store.countEvents()).toBe(4)
        expect(store.getEvent('ev_1f95cdbe_00000002')).toEqual(attackEvents[2])
        expect(store.getEvent('ev_missing')).toBeNull()

        const listed = store.queryEvents()
        expect(listed.total).toBe(4)
        expect(listed.events).toEqual(attackEvents)
        expect(listed.events.map((event) => event.event_id)).toEqual(attackEvents.map((event) => event.event_id))
        expect(listed.events.map((event) => event.trace?.seq)).toEqual([0, 1, 2, 3])
      } finally {
        store.close()
      }

      // Restart read-back: a fresh connection sees the same persisted events.
      const reopened = openStore({ dataDir: dir.path })
      try {
        expect(reopened.countEvents()).toBe(4)
        expect(reopened.queryEvents().events).toEqual(attackEvents)
      } finally {
        reopened.close()
      }
    } finally {
      dir.cleanup()
    }
  })

  it('re-ingesting the same trace is idempotent (no duplicate rows, stable results)', () => {
    const store = openStore({ dbPath: ':memory:' })
    try {
      expect(store.insertEvents(attackEvents)).toEqual({ inserted: 4, skipped: 0 })
      const first = store.queryEvents()
      expect(store.insertEvents(attackEvents)).toEqual({ inserted: 0, skipped: 4 })
      const second = store.queryEvents()
      expect(second).toEqual(first)
      expect(store.countEvents()).toBe(4)
    } finally {
      store.close()
    }
  })

  it('supports filtering by trace/kind/pid/source/time range, ordering, paging and count', () => {
    const store = openStore({ dbPath: ':memory:' })
    try {
      store.insertEvents(attackEvents)
      store.insertEvents(cleanEvents)

      expect(store.queryEvents({ trace_id: 'trace-attack-v1' }).events).toHaveLength(4)
      expect(store.queryEvents({ kind: 'file.access' }).events.map((event) => event.event_id)).toEqual([
        'ev_c23f1014_00000001',
        'ev_1f95cdbe_00000002',
      ])
      expect(store.queryEvents({ kind: 'net.connect', pid: 4242 }).total).toBe(1)
      expect(store.queryEvents({ pid: 1200 }).total).toBe(3)
      expect(store.queryEvents({ source: 'replay', limit: 2, offset: 1 }).events.map((e) => e.event_id)).toEqual([
        'ev_c23f1014_00000001',
        'ev_c23f1014_00000002',
      ])
      expect(
        store.queryEvents({ from: '2026-12-16T05:00:10.000Z', to: '2026-12-16T05:00:10.900Z' }).events.map((e) => e.ts),
      ).toEqual([
        '2026-12-16T05:00:10.000Z',
        '2026-12-16T05:00:10.400Z',
        '2026-12-16T05:00:10.900Z',
      ])
      const desc = store.queryEvents({ trace_id: 'trace-attack-v1', order: 'desc', limit: 2 })
      expect(desc.events.map((event) => event.trace?.seq)).toEqual([3, 2])
      expect(desc.total).toBe(4)
      expect(store.queryEvents({ event_id: 'ev_1f95cdbe_00000003' }).total).toBe(1)
      expect(store.countEvents({ trace_id: 'trace-clean-v1' })).toBe(4)

      // Invalid filters fail with contract error codes.
      expect(catchError(() => store.queryEvents({ kind: 'nope' as never })).code).toBe('E_CONFIG_INVALID')
      expect(catchError(() => store.queryEvents({ limit: 0 })).code).toBe('E_CONFIG_INVALID')
      expect(catchError(() => store.queryEvents({ limit: 5000 })).code).toBe('E_CONFIG_INVALID')
      expect(catchError(() => store.queryEvents({ offset: -1 })).code).toBe('E_CONFIG_INVALID')
      expect(catchError(() => store.queryEvents({ from: 'not-a-timestamp' })).code).toBe('E_CONFIG_INVALID')
    } finally {
      store.close()
    }
  })

  it('prunes events by retention window and by keep-latest count', () => {
    const store = openStore({ dbPath: ':memory:' })
    try {
      store.insertEvents(cleanEvents)
      store.insertEvents(attackEvents)
      expect(store.countEvents()).toBe(8)

      const pruned = store.pruneEvents({ olderThan: '2026-12-16T05:00:10.000Z' })
      // clean 4 events + attack seq 0 at 05:00:09.000Z
      expect(pruned.deleted_events).toBe(5)
      expect(store.countEvents()).toBe(3)

      const kept = store.pruneEvents({ keepLatest: 2 })
      expect(kept.deleted_events).toBe(1)
      expect(store.queryEvents().events.map((event) => event.trace?.seq)).toEqual([2, 3])
      expect(store.pruneEvents({})).toEqual({ deleted_events: 0 })
      expect(catchError(() => store.pruneEvents({ keepLatest: -1 })).code).toBe('E_CONFIG_INVALID')
      expect(catchError(() => store.pruneEvents({ olderThan: 'bad' })).code).toBe('E_CONFIG_INVALID')
    } finally {
      store.close()
    }
  })
})

describe('SQLite store: single writer, WAL readers and error mapping', () => {
  it('rejects a second writer on the same database file with E_DB_BUSY and allows a read-only reader', () => {
    const dir = createTempDataDir()
    try {
      const writer = openStore({ dataDir: dir.path })
      try {
        writer.insertEvents(attackEvents)
        const second = catchError(() => openStore({ dataDir: dir.path }))
        expect(second.code).toBe('E_DB_BUSY')

        const reader = openStore({ dataDir: dir.path, readOnly: true })
        try {
          expect(reader.countEvents()).toBe(4)
          expect(reader.queryEvents({ kind: 'net.connect' }).total).toBe(1)
          expect(catchError(() => reader.insertEvents(cleanEvents)).code).toBe('E_DB_ERROR')
        } finally {
          reader.close()
        }
      } finally {
        writer.close()
      }

      // Once the writer closes, another writer can open the same file.
      const nextWriter = openStore({ dataDir: dir.path })
      try {
        expect(nextWriter.countEvents()).toBe(4)
      } finally {
        nextWriter.close()
      }
    } finally {
      dir.cleanup()
    }
  })

  it('reports E_DB_ERROR for a missing read-only database and maps lock errors to E_DB_BUSY', () => {
    const dir = createTempDataDir()
    try {
      const missing = catchError(() => openStore({ dataDir: dir.path, readOnly: true }))
      expect(missing.code).toBe('E_DB_ERROR')
    } finally {
      dir.cleanup()
    }
    expect(mapSqliteError(new Error('database is locked')).code).toBe('E_DB_BUSY')
    expect(mapSqliteError(new Error('SQLITE_BUSY: cannot start a transaction')).code).toBe('E_DB_BUSY')
    expect(mapSqliteError(new Error('no such table: nope')).code).toBe('E_DB_ERROR')

    const busy = openStore({ dbPath: ':memory:' })
    try {
      // transaction rollback on error and typed error propagation
      const err = catchError(() =>
        busy.transaction(() => {
          busy.insertEvents(attackEvents.slice(0, 1))
          throw new AntibodyError('E_CONFIG_INVALID', 'boom')
        }),
      )
      expect(err.code).toBe('E_CONFIG_INVALID')
      expect(busy.countEvents()).toBe(0)
    } finally {
      busy.close()
    }
  })

  it('delegates through the Cordis StoreService and closes the DB on fiber dispose', async () => {
    const ctx = new Context()
    const fiber = ctx.use(StoreService, { dbPath: ':memory:' })
    await fiber
    expect(ctx.store.describe()).toMatchObject({ driver: 'sqlite', ok: true, schema_version: LATEST_SCHEMA_VERSION })
    expect(ctx.store.insertEvents(attackEvents)).toEqual({ inserted: 4, skipped: 0 })
    expect(ctx.store.queryEvents({ trace_id: 'trace-attack-v1' }).total).toBe(4)
    await fiber.dispose()
    expect((ctx as unknown as Record<string, unknown>).store).toBeUndefined()
  })
})

describe('SQLite store: full v1 table seam smoke test', () => {
  it('persists runs, baselines, config events, cases, analyses, llm_steps, alerts, feedback, memory and response actions', () => {
    const store = openStore({ dbPath: ':memory:' })
    try {
      store.createRun({
        run_id: 'run_test0001',
        profile: 'replay',
        mode: 'detect',
        response_mode: 'notify',
        trace_id: 'trace-attack-v1',
        started_at: '2026-12-16T05:00:00.000Z',
      })
      store.finishRun('run_test0001', '2026-12-16T05:00:01.000Z')
      expect(store.getRun('run_test0001')).toEqual({
        run_id: 'run_test0001',
        profile: 'replay',
        mode: 'detect',
        response_mode: 'notify',
        trace_id: 'trace-attack-v1',
        started_at: '2026-12-16T05:00:00.000Z',
        ended_at: '2026-12-16T05:00:01.000Z',
      })
      expect(store.listRuns()).toHaveLength(1)

      store.insertBaseline({
        baseline_id: 'bl_0123456789abcdef',
        version: 1,
        generated_at: '2026-12-16T05:00:00.000Z',
        content_sha256: 'a'.repeat(64),
        content: { processes: [], destinations: [], sensitive_reads: [] },
        active: true,
      })
      store.insertBaseline({
        baseline_id: 'bl_fedcba9876543210',
        version: 1,
        generated_at: '2026-12-16T05:00:00.000Z',
        content_sha256: 'b'.repeat(64),
        content: { processes: [{ exe: '/bin/true' }], destinations: [], sensitive_reads: [] },
        active: false,
      })
      expect(store.getBaseline('bl_0123456789abcdef')?.active).toBe(true)
      store.activateBaseline('bl_fedcba9876543210')
      expect(store.listBaselines().map((b) => [b.baseline_id, b.active])).toEqual([
        ['bl_0123456789abcdef', false],
        ['bl_fedcba9876543210', true],
      ])
      expect(catchError(() => store.activateBaseline('bl_missing')).code).toBe('E_BASELINE_INVALID')

      store.insertConfigEvent({
        generation: 1,
        kind: 'config',
        version: 'triage-v1',
        hash: 'c'.repeat(64),
        loaded_at: '2026-12-16T05:00:00.000Z',
        status: 'ok',
        error: null,
      })
      expect(store.listConfigEvents()[0]?.generation).toBe(1)

      const caseRow: CaseRow = {
        case_id: 'case_0123456789abcdef',
        run_id: 'run_test0001',
        trace_id: 'trace-attack-v1',
        actor_pid: 4242,
        start_ticks: 987654,
        window_start: '2026-12-16T05:00:10.000Z',
        window_end: '2026-12-16T05:01:10.000Z',
        signals: [{ id: 'SIG_WRITABLE_EXEC', event_id: 'ev_1f95cdbe_00000001' }],
        packet: { process_tree: [] },
        status: 'queued',
        suppressed_by: null,
        degraded_reason: null,
        created_at: '2026-12-16T05:00:11.000Z',
      }
      store.insertCase(caseRow)
      expect(store.getCase(caseRow.case_id)).toEqual(caseRow)
      store.updateCaseStatus(caseRow.case_id, 'malicious')
      expect(store.getCase(caseRow.case_id)?.status).toBe('malicious')
      expect(store.listCases('malicious')).toHaveLength(1)

      store.insertAnalysis({
        analysis_id: 'an_0123456789abcdef',
        case_id: caseRow.case_id,
        run_id: 'run_test0001',
        analysis_origin: 'ai',
        ai_generated: true,
        verdict: 'malicious',
        severity: 'high',
        confidence: 0.9,
        verdict_hash: 'd'.repeat(64),
        evidence_refs: [{ kind: 'event', id: 'ev_1f95cdbe_00000002', why: 'read' }],
        record: { verdict: 'malicious' },
        prompt_version: 'triage-v1',
        tools_version: 'tools-v1',
        model: 'test-model',
        latency_ms: 120,
        usage: { total_tokens: 100 },
      })
      expect(store.getAnalysis('an_0123456789abcdef')?.ai_generated).toBe(true)
      expect(store.listAnalyses(caseRow.case_id)).toHaveLength(1)

      store.insertLlmStep({
        case_id: caseRow.case_id,
        analysis_id: 'an_0123456789abcdef',
        run_id: 'run_test0001',
        step: 1,
        kind: 'tool_call',
        prompt_version: 'triage-v1',
        tools_version: 'tools-v1',
        request_hash: 'e'.repeat(64),
        tool_name: 'get_case',
        tool_version: 'tools-v1',
        tool_args_digest: 'f'.repeat(64),
        tool_status: 'ok',
        usage: null,
        latency_ms: 5,
        finish_reason: null,
        error_code: null,
      })
      expect(store.listLlmSteps(caseRow.case_id)).toHaveLength(1)

      store.insertAlert({
        alert_id: 'al_0123456789abcdef',
        case_id: caseRow.case_id,
        analysis_id: 'an_0123456789abcdef',
        analysis_origin: 'ai',
        ai_generated: true,
        verdict: 'malicious',
        severity: 'high',
        confidence: 0.9,
        status: 'open',
        record: { alert_id: 'al_0123456789abcdef' },
      })
      expect(store.getAlert('al_0123456789abcdef')?.status).toBe('open')
      store.updateAlertStatus('al_0123456789abcdef', 'false_positive')
      expect(store.getAlert('al_0123456789abcdef')?.status).toBe('false_positive')

      store.insertFeedback({
        feedback_id: 'fb_0123456789abcdef',
        alert_id: 'al_0123456789abcdef',
        verdict: 'false_positive',
        note: 'known admin task',
        actor: 'human',
        created_at: '2026-12-16T05:00:20.000Z',
      })
      // same alert + same verdict is idempotent
      store.insertFeedback({
        feedback_id: 'fb_0123456789abcdef',
        alert_id: 'al_0123456789abcdef',
        verdict: 'false_positive',
        note: 'known admin task',
        actor: 'human',
        created_at: '2026-12-16T05:00:21.000Z',
      })
      expect(store.listFeedback('al_0123456789abcdef')).toHaveLength(1)

      const memory: MemoryItemRow = {
        id: 'mem_0123456789abcdef',
        type: 'suppression',
        scope: { exe: '/tmp/x', exe_sha256: 'a'.repeat(64), signals: ['SIG_WRITABLE_EXEC'] },
        content: { reason: 'false positive' },
        active: true,
        source_feedback_id: 'fb_0123456789abcdef',
        actor: 'human',
        created_at: '2026-12-16T05:00:20.000Z',
        generation: 1,
      }
      store.insertMemoryItem(memory)
      expect(store.getMemoryItem(memory.id)).toEqual(memory)
      store.updateMemoryItemActive(memory.id, false)
      expect(store.listMemoryItems(true)).toHaveLength(0)
      expect(store.listMemoryItems(false)).toHaveLength(1)

      store.insertResponseAction({
        id: 'ra_0123456789abcdef',
        alert_id: 'al_0123456789abcdef',
        case_id: caseRow.case_id,
        idempotency_key: 'al_0123456789abcdef',
        action: 'notify',
        executor: 'notify',
        status: 'notified',
        target_pid: 4242,
        detail: null,
        created_at: '2026-12-16T05:00:20.000Z',
      })
      expect(store.listResponseActions('al_0123456789abcdef')).toHaveLength(1)
      expect(store.countEvents()).toBe(0)
    } finally {
      store.close()
    }
  })
})

describe('N14 store hardening (M-2)', () => {
  it('tightens a pre-existing data directory to 0700 and DB/WAL/SHM files to 0600', () => {
    const temp = createTempDataDir()
    try {
      const dataDir = join(temp.path, 'data')
      mkdirSync(dataDir, { recursive: true })
      chmodSync(dataDir, 0o755)
      const store = openStore({ dataDir })
      try {
        store.insertEvents(attackEvents)
        const mode = (file: string): number => statSync(file).mode & 0o777
        expect(mode(dataDir)).toBe(0o700)
        expect(mode(join(dataDir, 'antibody.db'))).toBe(0o600)
        for (const suffix of ['-wal', '-shm']) {
          const file = join(dataDir, `antibody.db${suffix}`)
          if (existsSync(file)) expect(mode(file), file).toBe(0o600)
        }
      } finally {
        store.close()
      }
    } finally {
      temp.cleanup()
    }
  })
})
