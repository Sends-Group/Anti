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
import { loadTraceFile, probeCollectorCapabilities, type IngestSummary } from '@antibody/source'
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

export { listEvents, getEvent } from './events.js'
export type { EventListRequest, EventListResult } from './events.js'

// ---------------------------------------------------------------------------
// Doctor skeleton (N9 extends with full status.v1 aggregation)
// ---------------------------------------------------------------------------

export interface DoctorRequest {
  dataDir?: string
  profile?: string
  strict?: boolean
  collectorBin?: string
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
    const probe = probeCollectorCapabilities({
      dataDir,
      ...(request.collectorBin !== undefined ? { binaryPath: request.collectorBin } : {}),
    })
    for (const source of probe.sources) {
      if (source.name === 'auth' || source.name === 'persistence') {
        checks.push({
          name: `source:${source.name}`,
          state: 'available',
          detail: `state=${source.state} ${source.reason ?? ''}`.trim(),
          ...(source.reason !== null ? { reason: source.reason } : {}),
        })
        continue
      }
      const state: DoctorCheck['state'] =
        source.state === 'available' || source.state === 'disabled'
          ? 'available'
          : source.state === 'degraded'
            ? 'degraded'
            : 'unavailable'
      checks.push({
        name: `source:${source.name}`,
        state,
        detail: `state=${source.state} events_total=${source.events_total} events_lost=${source.events_lost} collector=${probe.eligible ? 'eligible' : 'ineligible'}`,
        ...(source.reason !== null ? { reason: source.reason } : {}),
      })
      if (state !== 'available') {
        reasons.push(`source:live:${source.name}:${source.state}${source.reason ? `:${source.reason}` : ''}`)
      }
    }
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
