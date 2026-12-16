import { existsSync } from 'node:fs'
import {
  AntibodyError,
  EVENT_KINDS,
  PATTERNS,
  type AntibodyEvent,
  type EventKind,
} from '@antibody/core'
import {
  dbPathForDataDir,
  openStore,
  resolveDataDir,
  type EventQueryFilter,
} from '@antibody/store'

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

