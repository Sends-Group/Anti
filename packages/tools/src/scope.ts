import {
  AntibodyError,
  EVENT_KINDS,
  PATTERNS,
  type AntibodyCase,
  type AntibodyEvent,
  type EventKind,
} from '@antibody/core'
import type { EventQueryFilter, Store } from '@antibody/store'
import type { FrozenToolScope, ToolScopeWindow } from './types.js'

export const DEFAULT_SCOPE_EXTENSION_MS = 300_000
export const MAX_SCOPE_EXTENSION_MS = 3_600_000
export const DEFAULT_TOOL_TIMEOUT_MS = 2_000
export const MAX_TOOL_TIMEOUT_MS = 30_000
export const DEFAULT_MAX_RESULT_BYTES = 16_384
export const MIN_MAX_RESULT_BYTES = 64
export const MAX_MAX_RESULT_BYTES = 1_048_576
export const SCAN_MAX_EVENTS = 5_000
export const QUERY_DEFAULT_LIMIT = 100
export const QUERY_MAX_LIMIT = 500
export const FILE_DEFAULT_LIMIT = 100
export const FILE_MAX_LIMIT = 200
export const PROCESS_TREE_MAX_DEPTH = 8
export const PROCESS_TREE_DEFAULT_DEPTH = 4

export function clampInt(value: unknown, fallback: number, min: number, max: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback
  return Math.min(max, Math.max(min, Math.trunc(value)))
}

export function deny(message: string, details?: unknown): never {
  throw new AntibodyError('E_TOOL_DENIED', message, details)
}

const TIMESTAMP_RE = new RegExp(PATTERNS.timestamp)

export function parseTimestampMs(value: unknown, field: string): number {
  if (typeof value !== 'string' || !TIMESTAMP_RE.test(value)) {
    deny(`${field} must be an RFC3339 UTC millisecond timestamp`, { field, value })
  }
  const ms = Date.parse(value)
  if (!Number.isFinite(ms)) deny(`${field} is not a valid timestamp`, { field, value })
  return ms
}

export function toIsoMs(ms: number): string {
  return new Date(ms).toISOString()
}

export function buildScopeWindow(
  caseRecord: AntibodyCase,
  extensionMsRaw: unknown,
  binding: { traceId?: string | null; host?: string | null } = {},
): ToolScopeWindow {
  const windowStartMs = parseTimestampMs(caseRecord.window.start, 'case.window.start')
  const windowEndMs = parseTimestampMs(caseRecord.window.end, 'case.window.end')
  const extensionMs = clampInt(extensionMsRaw, DEFAULT_SCOPE_EXTENSION_MS, 0, MAX_SCOPE_EXTENSION_MS)
  const allowedStartMs = windowStartMs - extensionMs
  const allowedEndMs = windowEndMs + extensionMs
  return {
    window_start: caseRecord.window.start,
    window_end: caseRecord.window.end,
    window_start_ms: windowStartMs,
    window_end_ms: windowEndMs,
    allowed_start: toIsoMs(allowedStartMs),
    allowed_end: toIsoMs(allowedEndMs),
    allowed_start_ms: allowedStartMs,
    allowed_end_ms: allowedEndMs,
    extension_ms: extensionMs,
    max_extension_ms: MAX_SCOPE_EXTENSION_MS,
    trace_id: binding.traceId ?? caseRecord.trace_id ?? null,
    host: binding.host ?? null,
  }
}

export interface ResolvedRange {
  from: string
  to: string
  from_ms: number
  to_ms: number
}

/**
 * Resolve optional `from`/`to` arguments against the Case scope. Defaults to
 * the Case window itself; explicit ranges may extend at most to the bounded
 * scope window (`case window ± extension`), and anything outside is denied.
 */
export function resolveScopeRange(
  args: Record<string, unknown>,
  scope: ToolScopeWindow,
): ResolvedRange {
  const fromMs =
    args.from === undefined
      ? scope.window_start_ms
      : parseTimestampMs(args.from, 'from')
  const toMs =
    args.to === undefined ? scope.window_end_ms : parseTimestampMs(args.to, 'to')
  if (fromMs > toMs) deny('from must be earlier than or equal to to', { from: args.from, to: args.to })
  if (fromMs < scope.allowed_start_ms || toMs > scope.allowed_end_ms) {
    deny('requested time range is outside the Case scope window', {
      requested: { from: toIsoMs(fromMs), to: toIsoMs(toMs) },
      allowed: { from: scope.allowed_start, to: scope.allowed_end },
      window: { start: scope.window_start, end: scope.window_end },
    })
  }
  return { from: toIsoMs(fromMs), to: toIsoMs(toMs), from_ms: fromMs, to_ms: toMs }
}

export interface ScanResult {
  events: AntibodyEvent[]
  scanned: number
  exhausted: boolean
  /** True when the hard scan cap was reached before the range was exhausted. */
  truncated: boolean
}

export interface ScanCursor {
  ts: string
  seq: number | null
  event_id: string
}

/**
 * Bounded scan over stored events in a time range (ascending total order
 * `(ts, seq, event_id)`). Chunked SQL keyset pagination pushes the time lower
 * bound and cursor into SQLite so pages beyond the scan cap are still reachable
 * on the next page. Stops once `collectLimit` matches are collected or the hard
 * scan cap is reached (`truncated=true` when the cap stopped the scan before
 * the range was exhausted).
 */
export function scanEvents(
  store: Store,
  options: {
    from: string
    to: string
    kind?: EventKind
    pid?: number
    trace_id?: string
    host?: string
    after?: ScanCursor
    collectLimit?: number
    maxScan?: number
  },
  predicate?: (event: AntibodyEvent) => boolean,
): ScanResult {
  const collectLimit = options.collectLimit ?? SCAN_MAX_EVENTS
  const maxScan = options.maxScan ?? SCAN_MAX_EVENTS
  const base: EventQueryFilter = {
    from: options.from,
    to: options.to,
    order: 'asc',
    limit: 1000,
    offset: 0,
  }
  if (options.kind !== undefined) base.kind = options.kind
  if (options.pid !== undefined) base.pid = options.pid
  if (options.trace_id !== undefined && options.trace_id !== null) base.trace_id = options.trace_id

  const events: AntibodyEvent[] = []
  let scanned = 0
  let exhausted = false
  let truncated = false
  let after: ScanCursor | undefined = options.after

  while (scanned < maxScan && events.length < collectLimit) {
    const pageSize = Math.min(1000, maxScan - scanned)
    const result = store.queryEvents({
      ...base,
      limit: pageSize,
      ...(after !== undefined ? { after: { ts: after.ts, seq: after.seq, event_id: after.event_id } } : {}),
    })
    const page = result.events
    if (page.length === 0) {
      exhausted = true
      break
    }
    let consumedAllPage = true
    for (const event of page) {
      scanned += 1
      if (options.host !== undefined && options.host !== null && event.host !== options.host) {
        if (events.length >= collectLimit) {
          consumedAllPage = false
          break
        }
        continue
      }
      if (!predicate || predicate(event)) {
        events.push(event)
        if (events.length >= collectLimit) {
          consumedAllPage = false
          break
        }
      }
    }
    const last = page[page.length - 1]!
    after = { ts: last.ts, seq: last.trace?.seq ?? null, event_id: last.event_id }
    if (page.length < pageSize) {
      exhausted = true
      break
    }
    if (!consumedAllPage) {
      // Stopped because collectLimit was reached; caller can page with cursor.
      break
    }
    if (scanned >= maxScan) {
      truncated = true
    }
  }

  return { events, scanned, exhausted, truncated }
}

export function isEventKind(value: unknown): value is EventKind {
  return typeof value === 'string' && (EVENT_KINDS as readonly string[]).includes(value)
}

/** Return a copy of the frozen scope fields safe to include in tool results. */
export function publicScope(scope: FrozenToolScope): Record<string, unknown> {
  return {
    window_start: scope.window_start,
    window_end: scope.window_end,
    allowed_start: scope.allowed_start,
    allowed_end: scope.allowed_end,
    extension_ms: scope.extension_ms,
  }
}
