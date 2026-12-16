import { describe, expect, it } from 'vitest'
import { AntibodyError, sha256Short8, type AntibodyEvent } from '@antibody/core'
import { normalizeEvent, normalizeEventPath, serializeEvent } from '@antibody/source'

function catchError(fn: () => unknown): AntibodyError {
  try {
    fn()
  } catch (error) {
    expect(error).toBeInstanceOf(AntibodyError)
    return error as AntibodyError
  }
  throw new Error('expected operation to throw')
}

function baseRawEvent(overrides: Record<string, unknown> = {}): Record<string, any> {
  return {
    schema: 'antibody.event.v1',
    event_id: 'ev_0123abcd_00000000',
    ts: '2026-12-16T05:00:00.000Z',
    source: 'replay',
    host: 'host-lab-01',
    collector: 'replay',
    kind: 'process.exec',
    process: {
      pid: 4242,
      ppid: 1,
      uid: 1000,
      exe: '/usr/bin/tool',
      exe_sha256: 'a'.repeat(64),
      argv: ['/usr/bin/tool'],
      cwd: '/tmp',
      start_time_ticks: 1000,
    },
    ...overrides,
  }
}

describe('Normalizer: redaction', () => {
  it('redacts sensitive flag values and sensitive KEY=VALUE pairs in argv while keeping benign tokens', () => {
    const raw = baseRawEvent()
    raw.process.argv = [
      '/usr/bin/tool',
      '--password',
      'hunter2',
      '--token=abc123',
      '-p',
      's3cr3t',
      'API_KEY=xyz789',
      '--api-key=zzz',
      '--silent',
      '--port=8080',
      'env',
      'DB_PASSWORD=topsecret',
      'PLAIN=keepme',
    ]
    const snapshot = structuredClone(raw)
    const event = normalizeEvent(raw)
    expect(event.process.argv).toEqual([
      '/usr/bin/tool',
      '--password',
      '***',
      '--token=***',
      '-p',
      '***',
      'API_KEY=***',
      '--api-key=***',
      '--silent',
      '--port=8080',
      'env',
      'DB_PASSWORD=***',
      'PLAIN=keepme',
    ])
    // Input must not be mutated.
    expect(raw).toEqual(snapshot)
    const serialized = serializeEvent(event)
    expect(serialized).not.toContain('hunter2')
    expect(serialized).not.toContain('abc123')
    expect(serialized).not.toContain('s3cr3t')
    expect(serialized).not.toContain('xyz789')
    expect(serialized).not.toContain('topsecret')
  })

  it('scrubs sensitive KEY=VALUE occurrences in labels and drops unknown payload fields (no file content)', () => {
    const raw = baseRawEvent({
      kind: 'file.access',
      labels: { note: 'TOKEN=abc123 leaked', plain: 'ok' },
      file: {
        path: '/home/alice/.ssh/id_rsa',
        op: 'read',
        flags: ['O_RDONLY'],
        content: '-----BEGIN PRIVATE KEY----- secret material',
      },
    })
    const event = normalizeEvent(raw)
    expect(event.labels).toEqual({ note: 'TOKEN=*** leaked', plain: 'ok' })
    expect((event.file as unknown as Record<string, unknown>).content).toBeUndefined()
    expect(serializeEvent(event)).not.toContain('BEGIN PRIVATE KEY')
    expect(serializeEvent(event)).not.toContain('abc123')
  })

  it('normalizes relative and non-canonical paths against process.cwd', () => {
    expect(normalizeEventPath('/tmp/../var//log/./x')).toBe('/var/log/x')
    expect(normalizeEventPath('./id_rsa', '/home/alice/.ssh')).toBe('/home/alice/.ssh/id_rsa')
    expect(normalizeEventPath('../.aws/credentials', '/home/alice/.ssh')).toBe('/home/alice/.aws/credentials')

    const raw = baseRawEvent({
      kind: 'file.access',
      process: {
        pid: 1,
        ppid: 0,
        uid: 1000,
        exe: './bin/tool',
        exe_sha256: 'a'.repeat(64),
        argv: ['./bin/tool'],
        cwd: '/opt/app/./sub/..',
        start_time_ticks: 1,
      },
      file: { path: '../config/../secret.txt', op: 'open', flags: [] },
    })
    const event = normalizeEvent(raw)
    expect(event.process.cwd).toBe('/opt/app')
    expect(event.process.exe).toBe('/opt/app/bin/tool')
    expect(event.file?.path).toBe('/opt/secret.txt')
  })
})

describe('Normalizer: deterministic ids, trace metadata and idempotency', () => {
  it('completes missing event_id deterministically from trace_id + seq and preserves existing ids', () => {
    const traceId = 'trace-attack-v1'
    const expectedSha8 = sha256Short8(traceId)
    expect(expectedSha8).toBe('1f95cdbe')

    const raw = baseRawEvent()
    delete raw.event_id
    delete raw.trace
    const event = normalizeEvent(raw, { traceId, seq: 2 })
    expect(event.event_id).toBe('ev_1f95cdbe_00000002')
    expect(event.trace).toEqual({ trace_id: traceId, seq: 2 })

    // Same input -> same id; existing id preserved.
    expect(normalizeEvent(raw, { traceId, seq: 2 }).event_id).toBe(event.event_id)
    const kept = normalizeEvent(baseRawEvent(), { traceId, seq: 9 })
    expect(kept.event_id).toBe('ev_0123abcd_00000000')
  })

  it('generates a ULID for missing live/test event ids and rejects missing ids without trace context', () => {
    const raw = baseRawEvent({ source: 'live' })
    delete raw.event_id
    delete raw.trace
    const live = normalizeEvent(raw)
    expect(live.event_id).toMatch(/^[0-9A-HJKMNP-TV-Z]{26}$/)

    const replayRaw = baseRawEvent()
    delete replayRaw.event_id
    delete replayRaw.trace
    expect(catchError(() => normalizeEvent(replayRaw)).code).toBe('E_TRACE_INVALID')
  })

  it('is idempotent and deterministic: normalizing twice yields the same serialized event', () => {
    const raw = baseRawEvent({
      kind: 'file.access',
      labels: { note: 'TOKEN=abc123' },
      file: { path: './id_rsa', op: 'read', flags: ['O_RDONLY'] },
      process: {
        pid: 4242,
        ppid: 1,
        uid: 1000,
        exe: '/usr/bin/tool',
        exe_sha256: 'a'.repeat(64),
        argv: ['/usr/bin/tool', '--password', 'hunter2', 'API_KEY=xyz'],
        cwd: '/home/alice/.ssh',
        start_time_ticks: 1000,
      },
    })
    delete raw.event_id
    delete raw.trace
    const first = normalizeEvent(raw, { traceId: 'trace-test-v1', seq: 1 })
    const second = normalizeEvent(first, { traceId: 'trace-test-v1', seq: 1 })
    expect(second).toEqual(first)
    expect(serializeEvent(second)).toBe(serializeEvent(first))
    expect(first.file?.path).toBe('/home/alice/.ssh/id_rsa')
    expect(first.process.argv).toEqual(['/usr/bin/tool', '--password', '***', 'API_KEY=***'])
  })

  it('fills envelope defaults from the trace header / source', () => {
    const raw = baseRawEvent()
    delete raw.source
    delete raw.host
    delete raw.collector
    const event = normalizeEvent(raw, { source: 'replay', host: 'host-hdr', collector: 'replay' })
    expect(event.source).toBe('replay')
    expect(event.host).toBe('host-hdr')
    expect(event.collector).toBe('replay')
  })
})

describe('Normalizer: schema validation and error codes', () => {
  it('rejects incompatible major / unknown / malformed schema ids with E_SCHEMA_UNSUPPORTED', () => {
    for (const schema of ['antibody.event.v2', 'antibody.foo.v1', 'antibody.event', 'event.v1']) {
      const raw = baseRawEvent({ schema })
      expect(catchError(() => normalizeEvent(raw)).code, schema).toBe('E_SCHEMA_UNSUPPORTED')
    }
  })

  it('rejects invalid events with E_TRACE_INVALID (missing fields, wrong kind payloads, P1 kinds)', () => {
    expect(catchError(() => normalizeEvent({ schema: 'antibody.event.v1' })).code).toBe('E_TRACE_INVALID')
    const missingSchema = baseRawEvent()
    delete missingSchema.schema
    expect(catchError(() => normalizeEvent(missingSchema)).code).toBe('E_TRACE_INVALID')
    const wrongSchema = baseRawEvent({ schema: 'antibody.trace.v1' })
    expect(catchError(() => normalizeEvent(wrongSchema)).code).toBe('E_TRACE_INVALID')
    const missingFile = baseRawEvent({ kind: 'file.access' })
    expect(catchError(() => normalizeEvent(missingFile)).code).toBe('E_TRACE_INVALID')
    const missingNet = baseRawEvent({ kind: 'net.connect' })
    expect(catchError(() => normalizeEvent(missingNet)).code).toBe('E_TRACE_INVALID')
    const p1 = baseRawEvent({ kind: 'auth.session' })
    expect(catchError(() => normalizeEvent(p1)).code).toBe('E_TRACE_INVALID')
    const badId = baseRawEvent({ event_id: 'not-an-event-id' })
    expect(catchError(() => normalizeEvent(badId)).code).toBe('E_TRACE_INVALID')
    const nonObject = normalizeEvent as (raw: unknown) => AntibodyEvent
    expect(catchError(() => nonObject('nope')).code).toBe('E_TRACE_INVALID')
  })
})

describe('Normalizer: N14 metadata redaction and schema name checks', () => {
  it('H-1: scrubs credentials from argv, exe, cwd, path and labels', () => {
    const raw = baseRawEvent({
      process: {
        pid: 777,
        ppid: 1,
        uid: 1000,
        exe: '/usr/bin/curl?api_key=SECRET',
        exe_sha256: 'a'.repeat(64),
        argv: [
          'curl',
          '-H',
          'Authorization: Bearer SECRET',
          '--url=https://host/?api_key=SECRET',
        ],
        cwd: '/tmp/?token=SECRET',
        start_time_ticks: 777,
      },
      kind: 'file.access',
      file: {
        path: '/home/alice/.ssh/id_rsa?api_key=SECRET',
        op: 'read',
        flags: ['O_RDONLY'],
      },
      labels: {
        note: 'Authorization: Bearer SECRET',
        password: 'SECRET',
        plain: 'api_key=SECRET',
      },
    })
    const event = normalizeEvent(raw)
    const json = serializeEvent(event)
    expect(json).not.toContain('SECRET')
    expect(event.process.exe).toContain('api_key=***')
    expect(event.process.cwd).toContain('token=***')
    expect(event.process.argv).toEqual([
      'curl',
      '-H',
      'Authorization: ***',
      '--url=https://host/?api_key=***',
    ])
    expect(event.file?.path).toContain('api_key=***')
    expect(event.labels).toEqual({
      note: 'Authorization: ***',
      password: '***',
      plain: 'api_key=***',
    })
  })

  it('L-4: rejects prototype-chain schema names with E_SCHEMA_UNSUPPORTED', () => {
    for (const schema of [
      'antibody.constructor.v1',
      'antibody.__proto__.v1',
      'antibody.toString.v1',
    ]) {
      const raw = baseRawEvent({ schema })
      expect(catchError(() => normalizeEvent(raw)).code, schema).toBe('E_SCHEMA_UNSUPPORTED')
    }
  })
})
