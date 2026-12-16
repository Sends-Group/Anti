import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import {
  AntibodyError,
  EVENT_KINDS,
  PATTERNS,
  isProfileName,
  toSerializedError,
  type AntibodyEvent,
  type EventKind,
  type Mode,
  type ProfileName,
} from '@antibody/core'
import {
  LATEST_SCHEMA_VERSION,
  dbPathForDataDir,
  openStore,
  resolveDataDir,
  type EventQueryFilter,
  type StoreDescription,
} from '@antibody/store'
import { loadTraceFile, type IngestSummary } from '@antibody/source'
import type { TriageDrainResult } from '@antibody/triage'
import type {} from '@antibody/response'
import type { ResponseServiceStatus } from '@antibody/response'
import { createProfileContext } from './profile.js'

const TIMESTAMP_RE = new RegExp(PATTERNS.timestamp)

function assertTimestampFilter(value: string | undefined, field: string): string | undefined {
  if (value === undefined) return undefined
  if (!TIMESTAMP_RE.test(value)) {
    throw new AntibodyError('E_CONFIG_INVALID', `${field} must be an RFC3339 UTC millisecond timestamp`, {
      field,
      value,
    })
  }
  return value
}

// ---------------------------------------------------------------------------
// Replay (ingest-only) operation
// ---------------------------------------------------------------------------

export interface ReplayRequest {
  traceFile: string
  dataDir?: string
  ephemeral?: boolean
  record?: string
  batchSize?: number
  /** `learn` ingests without building Cases; `detect` (default) builds queued Cases. */
  mode?: string
  /** Optional cassette file loaded into the replay profile before ingest/drain (offline replay). */
  cassette?: string
  /** When true, drain the persistent triage queue to completion after ingest (N6). */
  drain?: boolean
  /** Response tier override for the replay run: `dry-run` | `notify` (default) | `block`. */
  responseMode?: string
  /** Replay executor selection: `simulated` (default) or `os` (explicit real OS block actions). */
  replayActions?: string
  /** Explicit confirmation required to allow `block` response mode. */
  confirmBlock?: boolean
}

export interface ReplayResult extends IngestSummary {
  data_dir: string
  ephemeral: boolean
  triage?: TriageDrainResult
  response: ResponseServiceStatus
}

/**
 * Ingest-only replay: validates the whole trace first (no dirty writes on
 * `E_TRACE_INVALID` / `E_SCHEMA_UNSUPPORTED`), then boots the `replay` profile
 * context and ingests events into SQLite. `--ephemeral` uses a temp data dir
 * that is removed after the run; `--record` writes a replayable trace.
 */
export async function replayTrace(request: ReplayRequest): Promise<ReplayResult> {
  const modeRaw = request.mode ?? 'detect'
  if (modeRaw !== 'learn' && modeRaw !== 'detect') {
    throw new AntibodyError('E_MODE_INVALID', `unknown mode: ${modeRaw} (expected learn|detect)`, {
      mode: modeRaw,
    })
  }
  const mode: Mode = modeRaw

  const tracePath = resolve(request.traceFile)
  // Whole-file validation BEFORE touching any data dir / database.
  loadTraceFile(tracePath)

  const recordPath = request.record !== undefined ? resolve(request.record) : undefined
  const ephemeral = request.ephemeral === true
  const dataDir = ephemeral ? mkdtempSync(join(tmpdir(), 'antibody-ephemeral-')) : resolveDataDir(request.dataDir)

  const confirmBlock = request.confirmBlock === true
  const responseMode = request.responseMode ?? 'notify'
  const replayActions = request.replayActions ?? 'simulated'
  const policyInput: Record<string, unknown> = {
    profile: 'replay',
    data_dir: dataDir,
    mode,
    response_mode: responseMode,
    block: { enabled: confirmBlock, confirmed: confirmBlock },
    replay: { actions: replayActions },
  }
  let handle: Awaited<ReturnType<typeof createProfileContext>>
  try {
    handle = await createProfileContext('replay', {
      policy: policyInput,
      dataDir,
    })
  } catch (error) {
    if (ephemeral) rmSync(dataDir, { recursive: true, force: true })
    throw error
  }
  try {
    if (request.cassette !== undefined) {
      handle.ctx.llm.loadCassette(resolve(request.cassette))
    }
    const summary = await handle.ctx.sources.ingestTrace(tracePath, {
      record: recordPath,
      mode,
      ...(request.batchSize !== undefined ? { batchSize: request.batchSize } : {}),
    })
    const triage =
      request.drain === true
        ? await handle.ctx.triage.drain()
        : undefined
    return {
      ...summary,
      data_dir: dataDir,
      ephemeral,
      ...(triage !== undefined ? { triage } : {}),
      response: handle.ctx.response.status(),
    }
  } finally {
    await handle.dispose().catch(() => undefined)
    if (ephemeral) {
      rmSync(dataDir, { recursive: true, force: true })
    }
  }
}

// ---------------------------------------------------------------------------
// Read-only events queries (no Agent required)
// ---------------------------------------------------------------------------

export interface EventListRequest {
  dataDir?: string
  event_id?: string
  trace_id?: string
  kind?: string
  pid?: number
  source?: string
  from?: string
  to?: string
  order?: string
  limit?: number
  offset?: number
}

export interface EventListResult {
  events: AntibodyEvent[]
  total: number
  limit: number
  offset: number
  data_dir: string
}

function buildEventFilter(request: EventListRequest): EventQueryFilter {
  const filter: EventQueryFilter = {}
  if (request.event_id !== undefined) filter.event_id = request.event_id
  if (request.trace_id !== undefined) filter.trace_id = request.trace_id
  if (request.kind !== undefined) {
    if (!(EVENT_KINDS as readonly string[]).includes(request.kind)) {
      throw new AntibodyError('E_CONFIG_INVALID', `unknown event kind: ${request.kind}`, { kind: request.kind })
    }
    filter.kind = request.kind as EventKind
  }
  if (request.pid !== undefined) {
    if (!Number.isInteger(request.pid) || request.pid < 0) {
      throw new AntibodyError('E_CONFIG_INVALID', 'pid must be a non-negative integer', { pid: request.pid })
    }
    filter.pid = request.pid
  }
  if (request.source !== undefined) filter.source = request.source
  filter.from = assertTimestampFilter(request.from, 'from')
  filter.to = assertTimestampFilter(request.to, 'to')
  if (request.order !== undefined) {
    if (request.order !== 'asc' && request.order !== 'desc') {
      throw new AntibodyError('E_CONFIG_INVALID', 'order must be asc or desc', { order: request.order })
    }
    filter.order = request.order
  }
  if (request.limit !== undefined) {
    if (!Number.isInteger(request.limit) || request.limit < 1 || request.limit > 1000) {
      throw new AntibodyError('E_CONFIG_INVALID', 'limit must be an integer between 1 and 1000', {
        limit: request.limit,
      })
    }
    filter.limit = request.limit
  }
  if (request.offset !== undefined) {
    if (!Number.isInteger(request.offset) || request.offset < 0) {
      throw new AntibodyError('E_CONFIG_INVALID', 'offset must be a non-negative integer', { offset: request.offset })
    }
    filter.offset = request.offset
  }
  return filter
}

/** List events from a data dir (read-only; empty result when the DB does not exist yet). */
export function listEvents(request: EventListRequest = {}): EventListResult {
  const filter = buildEventFilter(request)
  const dataDir = resolveDataDir(request.dataDir)
  const limit = filter.limit ?? 100
  const offset = filter.offset ?? 0
  const dbPath = dbPathForDataDir(dataDir)
  if (!existsSync(dbPath)) {
    return { events: [], total: 0, limit, offset, data_dir: dataDir }
  }
  const store = openStore({ dataDir, readOnly: true })
  try {
    const result = store.queryEvents(filter)
    return { ...result, data_dir: dataDir }
  } finally {
    store.close()
  }
}

/** Fetch one event by id (read-only). Returns null when the DB or event is missing. */
export function getEvent(eventId: string, dataDir?: string): AntibodyEvent | null {
  const dir = resolveDataDir(dataDir)
  const dbPath = dbPathForDataDir(dir)
  if (!existsSync(dbPath)) return null
  const store = openStore({ dataDir: dir, readOnly: true })
  try {
    return store.getEvent(eventId)
  } finally {
    store.close()
  }
}

// ---------------------------------------------------------------------------
// Doctor skeleton (N9 extends with full status.v1 aggregation)
// ---------------------------------------------------------------------------

export interface DoctorRequest {
  dataDir?: string
  profile?: string
  strict?: boolean
}

export interface DoctorCheck {
  name: string
  state: 'available' | 'degraded' | 'unavailable'
  detail?: string
  reason?: string | null
}

export interface DoctorResult {
  ok: boolean
  degraded: boolean
  reasons: string[]
  profile: ProfileName
  data_dir: string
  store: StoreDescription
  events_total: number
  checks: DoctorCheck[]
}

export function runDoctor(request: DoctorRequest = {}): DoctorResult {
  const profileRaw = request.profile ?? 'replay'
  if (!isProfileName(profileRaw)) {
    throw new AntibodyError('E_CONFIG_INVALID', `unknown profile: ${profileRaw} (expected live|replay|test)`)
  }
  const profile: ProfileName = profileRaw
  const dataDir = resolveDataDir(request.dataDir)
  const checks: DoctorCheck[] = []
  const reasons: string[] = []
  let eventsTotal = 0
  let storeDescription: StoreDescription = {
    driver: 'sqlite',
    path: dbPathForDataDir(dataDir),
    schema_version: 0,
    ok: false,
  }

  try {
    const store = openStore({ dataDir })
    try {
      storeDescription = store.describe()
      eventsTotal = store.countEvents()
      const schemaOk = storeDescription.ok && storeDescription.schema_version === LATEST_SCHEMA_VERSION
      checks.push({
        name: 'store',
        state: schemaOk ? 'available' : 'degraded',
        detail: `driver=${storeDescription.driver} schema_version=${storeDescription.schema_version} path=${storeDescription.path ?? ':memory:'}`,
      })
      if (!schemaOk) {
        reasons.push(
          `store schema_version ${storeDescription.schema_version} != expected ${LATEST_SCHEMA_VERSION}`,
        )
      }
      checks.push({
        name: 'data_dir',
        state: 'available',
        detail: dataDir,
      })
      checks.push({
        name: 'events',
        state: 'available',
        detail: `events_total=${eventsTotal}`,
      })
    } finally {
      store.close()
    }
  } catch (error) {
    const serialized = toSerializedError(error)
    storeDescription = { ...storeDescription, ok: false }
    checks.push({ name: 'store', state: 'unavailable', detail: serialized.message, reason: serialized.code })
    reasons.push(`${serialized.code}: ${serialized.message}`)
  }

  if (profile === 'live') {
    checks.push({
      name: 'source:live',
      state: 'unavailable',
      reason: 'live collector sidecar lands in N10',
    })
    reasons.push('source:live unavailable: live collector sidecar lands in N10')
  } else if (profile === 'replay') {
    checks.push({ name: 'source:replay', state: 'available', detail: 'source-replay' })
  } else {
    checks.push({ name: 'source:fake', state: 'available', detail: 'testkit fake source' })
  }

  const degraded = checks.some((check) => check.state !== 'available')
  return {
    ok: !degraded,
    degraded,
    reasons,
    profile,
    data_dir: dataDir,
    store: storeDescription,
    events_total: eventsTotal,
    checks,
  }
}
