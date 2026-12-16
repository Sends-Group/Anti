import {
  EVENT_KINDS,
  PATTERNS,
  SIGNAL_IDS,
  caseSchema,
  eventSchema,
  type AntibodyCase,
  type AntibodyEvent,
  type Baseline,
  type ToolCallRequest,
} from '@antibody/core'
import { matchCidr, matchesGlob, validateGlobPattern } from '@antibody/cases'
import {
  FILE_DEFAULT_LIMIT,
  FILE_MAX_LIMIT,
  PROCESS_TREE_DEFAULT_DEPTH,
  PROCESS_TREE_MAX_DEPTH,
  QUERY_DEFAULT_LIMIT,
  QUERY_MAX_LIMIT,
  SCAN_MAX_EVENTS,
  deny,
  publicScope,
  resolveScopeRange,
  scanEvents,
  type ScanCursor,
} from './scope.js'
import type { ToolDefinition, ToolRuntimeContext } from './types.js'

function stringOption(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined
}

function numberOption(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined
}

function booleanOption(value: unknown): boolean | undefined {
  return typeof value === 'boolean' ? value : undefined
}

function safeEvent(raw: unknown): AntibodyEvent | null {
  const parsed = eventSchema.safeParse(raw)
  return parsed.success ? parsed.data : null
}

function safeCase(raw: unknown): AntibodyCase | null {
  const parsed = caseSchema.safeParse(raw)
  return parsed.success ? parsed.data : null
}

interface ProcessNode {
  pid: number
  ppid: number
  exe: string
  start_time_ticks?: number
}

function nodeKey(node: ProcessNode): string {
  return `${node.pid}:${node.start_time_ticks ?? 'unknown'}:${node.exe}`
}

function compareNodes(a: ProcessNode, b: ProcessNode): number {
  if (a.pid !== b.pid) return a.pid - b.pid
  const at = a.start_time_ticks ?? 0
  const bt = b.start_time_ticks ?? 0
  if (at !== bt) return at - bt
  return a.exe < b.exe ? -1 : a.exe > b.exe ? 1 : 0
}

/**
 * Collect process snapshots visible within the Case scope:
 *   - every event's process snapshot in the allowed scope window
 *   - the Case subject and its bounded `context.process_tree`
 * No state outside the scope window is exposed.
 */
function collectProcessIndex(
  runtime: ToolRuntimeContext,
  events: readonly AntibodyEvent[],
): Map<number, ProcessNode[]> {
  const index = new Map<number, ProcessNode[]>()
  const seen = new Set<string>()
  const add = (node: ProcessNode): void => {
    const key = nodeKey(node)
    if (seen.has(key)) return
    seen.add(key)
    const list = index.get(node.pid)
    if (list) list.push(node)
    else index.set(node.pid, [node])
  }

  add({
    pid: runtime.caseRecord.subject.pid,
    ppid: runtime.caseRecord.subject.ppid,
    exe: runtime.caseRecord.subject.exe,
    start_time_ticks: runtime.caseRecord.subject.start_time_ticks,
  })
  for (const node of runtime.caseRecord.context.process_tree) {
    add({
      pid: node.pid,
      ppid: node.ppid,
      exe: node.exe,
      ...(node.start_time_ticks !== undefined ? { start_time_ticks: node.start_time_ticks } : {}),
    })
  }
  for (const event of events) {
    add({
      pid: event.process.pid,
      ppid: event.process.ppid,
      exe: event.process.exe,
      start_time_ticks: event.process.start_time_ticks,
    })
  }
  for (const list of index.values()) list.sort(compareNodes)
  return index
}

function selectNode(
  index: Map<number, ProcessNode[]>,
  pid: number,
  startTimeTicks?: number,
): ProcessNode | undefined {
  const list = index.get(pid)
  if (!list || list.length === 0) return undefined
  if (startTimeTicks !== undefined) {
    return list.find((node) => node.start_time_ticks === startTimeTicks)
  }
  return [...list].sort((a, b) => (b.start_time_ticks ?? -1) - (a.start_time_ticks ?? -1))[0]
}

function selectParent(
  index: Map<number, ProcessNode[]>,
  child: ProcessNode,
): ProcessNode | undefined {
  const list = index.get(child.ppid)
  if (!list || list.length === 0) return undefined
  const childStart = child.start_time_ticks ?? Number.MAX_SAFE_INTEGER
  const before = list.filter((node) => (node.start_time_ticks ?? 0) <= childStart)
  if (before.length > 0) {
    return [...before].sort(
      (a, b) => (b.start_time_ticks ?? 0) - (a.start_time_ticks ?? 0),
    )[0]
  }
  return [...list].sort((a, b) => (a.start_time_ticks ?? 0) - (b.start_time_ticks ?? 0))[0]
}

function scanAllowedEvents(runtime: ToolRuntimeContext): AntibodyEvent[] {
  const result = scanEvents(runtime.store, {
    from: runtime.scope.allowed_start,
    to: runtime.scope.allowed_end,
    ...(runtime.scope.trace_id !== null ? { trace_id: runtime.scope.trace_id } : {}),
    ...(runtime.scope.host !== null ? { host: runtime.scope.host } : {}),
    collectLimit: SCAN_MAX_EVENTS,
  })
  return result.events
}

function matchesRemoteFilter(remote: { ip: string; port: number }, filter: string): boolean {
  const trimmed = filter.trim()
  if (trimmed.length === 0) return false
  if (trimmed.includes('/')) return matchCidr(remote.ip, trimmed)
  if (trimmed.includes(':')) {
    const split = trimmed.lastIndexOf(':')
    const host = trimmed.slice(0, split)
    const portText = trimmed.slice(split + 1)
    if (/^\d+$/.test(portText)) {
      return remote.ip === host && remote.port === Number.parseInt(portText, 10)
    }
  }
  return remote.ip === trimmed
}

interface EventCursor {
  ts: string
  event_id: string
}

function parseCursor(value: unknown): EventCursor | null {
  if (value === undefined) return null
  if (typeof value !== 'string') deny('cursor must be a string')
  const split = value.indexOf('|')
  if (split <= 0 || split === value.length - 1) deny('cursor is malformed')
  const ts = value.slice(0, split)
  const eventId = value.slice(split + 1)
  try {
    const ms = Date.parse(ts)
    if (!Number.isFinite(ms) || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(ts)) {
      deny('cursor timestamp is malformed')
    }
  } catch {
    deny('cursor timestamp is malformed')
  }
  if (!/^(?:[0-9A-HJKMNP-TV-Z]{26}|ev_[a-f0-9]{8}_\d{8})$/.test(eventId)) {
    deny('cursor event id is malformed')
  }
  return { ts, event_id: eventId }
}

function resolveScanCursor(store: ToolRuntimeContext['store'], cursor: EventCursor): ScanCursor {
  const referenced = store.getEvent(cursor.event_id)
  return {
    ts: cursor.ts,
    seq: referenced?.trace?.seq ?? null,
    event_id: cursor.event_id,
  }
}

function compareEvents(a: AntibodyEvent, b: AntibodyEvent): number {
  if (a.ts !== b.ts) return a.ts < b.ts ? -1 : 1
  const as = a.trace?.seq ?? -1
  const bs = b.trace?.seq ?? -1
  if (as !== bs) return as - bs
  if (a.event_id !== b.event_id) return a.event_id < b.event_id ? -1 : 1
  return 0
}

function signalDetails(signals: AntibodyCase['signals']): Array<Record<string, unknown>> {
  return signals.map((signal) => ({
    id: signal.id,
    event_id: signal.event_id,
    ...(signal.detail !== undefined ? { detail: signal.detail } : {}),
  }))
}

function baselineSummary(runtime: ToolRuntimeContext): Record<string, unknown> | null {
  const active = runtime.cases.activeBaseline()
  if (!active) return null
  const baseline: Baseline = active.baseline
  return {
    baseline_id: baseline.baseline_id,
    generation: active.generation,
    generated_at: baseline.generated_at,
    trace_id: baseline.trace_id ?? null,
    source: baseline.source ?? null,
    counts: {
      processes: baseline.processes.length,
      destinations: baseline.destinations.length,
      sensitive_reads: baseline.sensitive_reads.length,
      event_count: baseline.stats?.event_count ?? null,
    },
  }
}

const timestampProperty = { type: 'string', pattern: PATTERNS.timestamp } as const

// ---------------------------------------------------------------------------
// Tool definitions (fixed allowlist; read-only, metadata only)
// ---------------------------------------------------------------------------

interface BoundedCaseViewResult {
  view: AntibodyCase
  truncated_fields: string[]
}

/** Keep get_case results comfortably inside the default 16 KiB tool result budget. */
function boundedCaseView(caseRecord: AntibodyCase): BoundedCaseViewResult {
  const view = structuredClone(caseRecord) as AntibodyCase
  const truncated = new Set<string>()
  const clip = (value: string, max: number, field: string): string => {
    if (value.length <= max) return value
    truncated.add(field)
    return `${value.slice(0, max - 3)}...`
  }
  view.subject.exe = clip(view.subject.exe, 512, 'subject.exe')
  view.subject.cwd = clip(view.subject.cwd, 512, 'subject.cwd')
  if (view.subject.argv.length > 8) {
    truncated.add('subject.argv')
    view.subject.argv = view.subject.argv.slice(0, 8)
  }
  view.subject.argv = view.subject.argv.map((token) => clip(token, 200, 'subject.argv'))
  if (view.signals.length > 16) {
    truncated.add('signals')
    view.signals = view.signals.slice(0, 16)
  }
  view.signals = view.signals.map((signal) =>
    signal.detail !== undefined
      ? { ...signal, detail: clip(signal.detail, 160, 'signals.detail') }
      : signal,
  )
  const ctxx = view.context
  if (ctxx.process_tree.length > 8) {
    truncated.add('context.process_tree')
    ctxx.process_tree = ctxx.process_tree.slice(0, 8)
  }
  ctxx.process_tree = ctxx.process_tree.map((node) => ({
    ...node,
    exe: clip(node.exe, 200, 'context.process_tree.exe'),
  }))
  if (ctxx.file_paths.length > 8) {
    truncated.add('context.file_paths')
    ctxx.file_paths = ctxx.file_paths.slice(0, 8)
  }
  ctxx.file_paths = ctxx.file_paths.map((path) => clip(path, 256, 'context.file_paths'))
  if (ctxx.remote_endpoints.length > 8) {
    truncated.add('context.remote_endpoints')
    ctxx.remote_endpoints = ctxx.remote_endpoints.slice(0, 8)
  }
  ctxx.remote_endpoints = ctxx.remote_endpoints.map((remote) =>
    clip(remote, 64, 'context.remote_endpoints'),
  )
  if (view.memory_hints.length > 8) {
    truncated.add('memory_hints')
    view.memory_hints = view.memory_hints.slice(0, 8)
  }
  view.memory_hints = view.memory_hints.map((hint) => ({
    ...hint,
    summary: clip(hint.summary, 160, 'memory_hints.summary'),
  }))
  return { view, truncated_fields: [...truncated].sort() }
}

const getCaseTool: ToolDefinition = {
  name: 'get_case',
  version: 'v1',
  readOnly: true,
  description:
    'Return the current Case context packet, deterministic attention signals, baseline reference and a baseline count summary (metadata only, redacted).',
  parameters: {
    type: 'object',
    properties: {
      case_id: { type: 'string', pattern: PATTERNS.caseId },
    },
    additionalProperties: false,
  },
  execute(args, runtime) {
    const requested = stringOption(args.case_id)
    if (requested !== undefined && requested !== runtime.caseRecord.case_id) {
      deny('case_id is outside the current Case scope', {
        requested,
        current: runtime.caseRecord.case_id,
      })
    }
    const { view, truncated_fields } = boundedCaseView(runtime.caseRecord)
    return {
      case: view,
      baseline_summary: baselineSummary(runtime),
      ...(truncated_fields.length > 0 ? { truncated_fields } : {}),
    }
  },
}

const queryEventsTool: ToolDefinition = {
  name: 'query_events',
  version: 'v1',
  readOnly: true,
  description:
    'Query stored event metadata inside the Case scope window (optionally extended within the bounded limit) by kind, pid, file path glob or remote endpoint, with a bounded limit and opaque cursor pagination. Never returns file contents.',
  parameters: {
    type: 'object',
    properties: {
      from: timestampProperty,
      to: timestampProperty,
      kind: { type: 'string', enum: [...EVENT_KINDS] },
      pid: { type: 'integer', minimum: 0 },
      path_glob: { type: 'string', minLength: 1, maxLength: 512 },
      remote: { type: 'string', minLength: 1, maxLength: 128 },
      limit: { type: 'integer', minimum: 1, maximum: QUERY_MAX_LIMIT },
      cursor: { type: 'string', minLength: 1, maxLength: 256 },
    },
    additionalProperties: false,
  },
  execute(args, runtime) {
    const range = resolveScopeRange(args, runtime.scope)
    const limit =
      typeof args.limit === 'number' ? Math.trunc(args.limit) : QUERY_DEFAULT_LIMIT
    if (limit < 1 || limit > QUERY_MAX_LIMIT) deny('limit is outside the allowed range')
    const kind = stringOption(args.kind)
    const pid = numberOption(args.pid)
    const pathGlob = stringOption(args.path_glob)
    if (pathGlob !== undefined) validateGlobPattern(pathGlob)
    const remote = stringOption(args.remote)
    const cursor = parseCursor(args.cursor)
    const after = cursor ? resolveScanCursor(runtime.store, cursor) : undefined

    const matches = scanEvents(
      runtime.store,
      {
        from: range.from,
        to: range.to,
        ...(kind !== undefined ? { kind: kind as AntibodyEvent['kind'] } : {}),
        ...(pid !== undefined ? { pid } : {}),
        ...(runtime.scope.trace_id !== null ? { trace_id: runtime.scope.trace_id } : {}),
        ...(runtime.scope.host !== null ? { host: runtime.scope.host } : {}),
        ...(after !== undefined ? { after } : {}),
        collectLimit: limit + 1,
        maxScan: SCAN_MAX_EVENTS,
      },
      (event) => {
        if (pathGlob !== undefined) {
          if (event.kind !== 'file.access' || !event.file) return false
          if (!matchesGlob(event.file.path, pathGlob)) return false
        }
        if (remote !== undefined) {
          if (event.kind !== 'net.connect' || !event.net) return false
          if (!matchesRemoteFilter(event.net.remote, remote)) return false
        }
        return true
      },
    )

    const parsed = matches.events
      .map((event) => safeEvent(event))
      .filter((event): event is AntibodyEvent => event !== null)
      .sort(compareEvents)
      .slice(0, limit)
    const hasMore = matches.events.length > limit || matches.truncated
    const last = parsed[parsed.length - 1]
    return {
      scope: publicScope(runtime.scope),
      range: { from: range.from, to: range.to },
      filters: {
        kind: kind ?? null,
        pid: pid ?? null,
        path_glob: pathGlob ?? null,
        remote: remote ?? null,
      },
      events: parsed,
      count: parsed.length,
      limit,
      has_more: hasMore,
      scan_truncated: matches.truncated,
      next_cursor: hasMore && last ? `${last.ts}|${last.event_id}` : null,
    }
  },
}

const getProcessTreeTool: ToolDefinition = {
  name: 'get_process_tree',
  version: 'v1',
  readOnly: true,
  description:
    'Return parent/ancestor/descendant process relationships for the Case subject or a process observed within the Case scope window, bounded to depth 8. Metadata only.',
  parameters: {
    type: 'object',
    properties: {
      pid: { type: 'integer', minimum: 0 },
      start_time_ticks: { type: 'integer', minimum: 0 },
      depth: { type: 'integer', minimum: 1, maximum: PROCESS_TREE_MAX_DEPTH },
      direction: { type: 'string', enum: ['ancestors', 'descendants', 'both'] },
    },
    additionalProperties: false,
  },
  execute(args, runtime) {
    const scopedEvents = scanAllowedEvents(runtime)
    const index = collectProcessIndex(runtime, scopedEvents)
    const requestedPid = numberOption(args.pid)
    const requestedStart = numberOption(args.start_time_ticks)
    const depth =
      typeof args.depth === 'number'
        ? Math.trunc(args.depth)
        : PROCESS_TREE_DEFAULT_DEPTH
    if (depth < 1 || depth > PROCESS_TREE_MAX_DEPTH) deny('depth is outside the allowed range')
    const direction =
      args.direction === 'ancestors' || args.direction === 'descendants' || args.direction === 'both'
        ? args.direction
        : 'both'

    let target: ProcessNode | undefined
    if (requestedPid === undefined) {
      target = selectNode(index, runtime.caseRecord.subject.pid, runtime.caseRecord.subject.start_time_ticks)
      if (!target) {
        target = {
          pid: runtime.caseRecord.subject.pid,
          ppid: runtime.caseRecord.subject.ppid,
          exe: runtime.caseRecord.subject.exe,
          start_time_ticks: runtime.caseRecord.subject.start_time_ticks,
        }
      }
    } else {
      target = selectNode(index, requestedPid, requestedStart)
      if (!target) {
        deny('process is not observed within the Case scope window', {
          pid: requestedPid,
          ...(requestedStart !== undefined ? { start_time_ticks: requestedStart } : {}),
        })
      }
    }

    const visited = new Set<string>()
    const output: Array<ProcessNode & { relation: string; depth: number }> = []
    const record = (
      node: ProcessNode,
      relation: 'self' | 'ancestor' | 'descendant',
      level: number,
    ): void => {
      const key = nodeKey(node)
      if (visited.has(key)) return
      visited.add(key)
      output.push({ ...node, relation, depth: level })
    }

    record(target, 'self', 0)

    if (direction === 'ancestors' || direction === 'both') {
      let current = target
      for (let level = 1; level <= depth; level++) {
        if (current.ppid <= 1) break
        const parent = selectParent(index, current)
        if (!parent) break
        record(parent, 'ancestor', level)
        current = parent
      }
    }

    if (direction === 'descendants' || direction === 'both') {
      // Build the ppid adjacency index once so descendant traversal is O(N + E)
      // instead of scanning every process list for every visited parent.
      const childrenByPpid = new Map<number, ProcessNode[]>()
      for (const list of index.values()) {
        for (const child of list) {
          const bucket = childrenByPpid.get(child.ppid)
          if (bucket) bucket.push(child)
          else childrenByPpid.set(child.ppid, [child])
        }
      }
      let frontier: ProcessNode[] = [target]
      const seenFrontier = new Set<string>([nodeKey(target)])
      let visitedNodes = 1
      const MAX_TREE_VISITS = 512
      for (
        let level = 1;
        level <= depth && frontier.length > 0 && visitedNodes < MAX_TREE_VISITS && output.length < 256;
        level++
      ) {
        const next: ProcessNode[] = []
        for (const parent of frontier) {
          for (const child of childrenByPpid.get(parent.pid) ?? []) {
            if (visitedNodes >= MAX_TREE_VISITS || output.length >= 256) break
            if (visited.has(nodeKey(child)) || seenFrontier.has(nodeKey(child))) continue
            if (
              parent.start_time_ticks !== undefined &&
              child.start_time_ticks !== undefined &&
              child.start_time_ticks < parent.start_time_ticks
            ) {
              continue
            }
            seenFrontier.add(nodeKey(child))
            visitedNodes += 1
            record(child, 'descendant', level)
            next.push(child)
          }
        }
        frontier = next
      }
    }

    output.sort((a, b) => {
      if (a.depth !== b.depth) return a.depth - b.depth
      return compareNodes(a, b)
    })

    return {
      root: {
        pid: target.pid,
        ...(target.start_time_ticks !== undefined
          ? { start_time_ticks: target.start_time_ticks }
          : {}),
      },
      direction,
      max_depth: depth,
      scope: publicScope(runtime.scope),
      nodes: output.slice(0, 64),
    }
  },
}

const getFileMetadataTool: ToolDefinition = {
  name: 'get_file_metadata',
  version: 'v1',
  readOnly: true,
  description:
    'Summarize file access metadata (paths, operations, counts, sizes, pids, executables) within the Case scope window for a path, path glob or pid. Never reads or returns file contents.',
  parameters: {
    type: 'object',
    properties: {
      path: { type: 'string', minLength: 1, maxLength: 1024 },
      path_glob: { type: 'string', minLength: 1, maxLength: 512 },
      pid: { type: 'integer', minimum: 0 },
      from: timestampProperty,
      to: timestampProperty,
      limit: { type: 'integer', minimum: 1, maximum: FILE_MAX_LIMIT },
    },
    anyOf: [{ required: ['path'] }, { required: ['path_glob'] }, { required: ['pid'] }],
    additionalProperties: false,
  },
  execute(args, runtime) {
    const range = resolveScopeRange(args, runtime.scope)
    const pathFilter = stringOption(args.path)
    const pathGlob = stringOption(args.path_glob)
    if (pathGlob !== undefined) validateGlobPattern(pathGlob)
    const pid = numberOption(args.pid)
    const limit = typeof args.limit === 'number' ? Math.trunc(args.limit) : FILE_DEFAULT_LIMIT
    if (limit < 1 || limit > FILE_MAX_LIMIT) deny('limit is outside the allowed range')

    interface Agg {
      path: string
      count: number
      op_counts: Record<string, number>
      pids: Set<number>
      exes: Set<string>
      sizes: Set<number>
      first_ts: string
      last_ts: string
    }
    const aggregates = new Map<string, Agg>()
    const scan = scanEvents(
      runtime.store,
      {
        from: range.from,
        to: range.to,
        kind: 'file.access',
        ...(pid !== undefined ? { pid } : {}),
        ...(runtime.scope.trace_id !== null ? { trace_id: runtime.scope.trace_id } : {}),
        ...(runtime.scope.host !== null ? { host: runtime.scope.host } : {}),
        collectLimit: SCAN_MAX_EVENTS,
      },
      (event) => {
        if (event.kind !== 'file.access' || !event.file) return false
        if (pathFilter !== undefined && event.file.path !== pathFilter) return false
        if (pathGlob !== undefined && !matchesGlob(event.file.path, pathGlob)) return false
        return true
      },
    )

    for (const event of scan.events) {
      if (event.kind !== 'file.access' || !event.file) continue
      const parsed = safeEvent(event)
      if (!parsed || !parsed.file) continue
      const file = parsed.file
      let agg = aggregates.get(file.path)
      if (!agg) {
        agg = {
          path: file.path,
          count: 0,
          op_counts: {},
          pids: new Set<number>(),
          exes: new Set<string>(),
          sizes: new Set<number>(),
          first_ts: parsed.ts,
          last_ts: parsed.ts,
        }
        aggregates.set(file.path, agg)
      }
      agg.count += 1
      agg.op_counts[file.op] = (agg.op_counts[file.op] ?? 0) + 1
      agg.pids.add(parsed.process.pid)
      agg.exes.add(parsed.process.exe)
      if (file.size !== undefined) agg.sizes.add(file.size)
      if (parsed.ts < agg.first_ts) agg.first_ts = parsed.ts
      if (parsed.ts > agg.last_ts) agg.last_ts = parsed.ts
    }

    const all = [...aggregates.values()].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
    const files = all.slice(0, limit).map((agg) => ({
      path: agg.path,
      count: agg.count,
      ops: Object.keys(agg.op_counts).sort(),
      op_counts: Object.fromEntries(Object.entries(agg.op_counts).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))),
      pids: [...agg.pids].sort((a, b) => a - b),
      exes: [...agg.exes].sort(),
      sizes: [...agg.sizes].sort((a, b) => a - b),
      first_ts: agg.first_ts,
      last_ts: agg.last_ts,
    }))

    return {
      scope: publicScope(runtime.scope),
      range: { from: range.from, to: range.to },
      filters: {
        path: pathFilter ?? null,
        path_glob: pathGlob ?? null,
        pid: pid ?? null,
      },
      files,
      total_files: all.length,
      limit,
      has_more: all.length > limit || scan.truncated,
      scan_truncated: scan.truncated,
      content_included: false,
    }
  },
}

const getNetworkSummaryTool: ToolDefinition = {
  name: 'get_network_summary',
  version: 'v1',
  readOnly: true,
  description:
    'Summarize connection metadata (endpoints, protocols, directions, counts, pids, executables) within the Case scope window and compare with the active baseline destinations. Metadata only; no packet contents.',
  parameters: {
    type: 'object',
    properties: {
      pid: { type: 'integer', minimum: 0 },
      from: timestampProperty,
      to: timestampProperty,
      include_baseline_diff: { type: 'boolean' },
    },
    additionalProperties: false,
  },
  execute(args, runtime) {
    const range = resolveScopeRange(args, runtime.scope)
    const pid = numberOption(args.pid)
    const includeDiff = booleanOption(args.include_baseline_diff) !== false
    const active = runtime.cases.activeBaseline()
    const baseline = active?.baseline ?? null

    interface EndpointAgg {
      remote_ip: string
      remote_port: number
      proto: string
      direction: string
      count: number
      pids: Set<number>
      exes: Set<string>
    }
    const endpoints = new Map<string, EndpointAgg>()
    const scan = scanEvents(
      runtime.store,
      {
        from: range.from,
        to: range.to,
        kind: 'net.connect',
        ...(pid !== undefined ? { pid } : {}),
        ...(runtime.scope.trace_id !== null ? { trace_id: runtime.scope.trace_id } : {}),
        ...(runtime.scope.host !== null ? { host: runtime.scope.host } : {}),
        collectLimit: SCAN_MAX_EVENTS,
      },
      (event) => event.kind === 'net.connect' && event.net !== undefined,
    )

    for (const event of scan.events) {
      if (event.kind !== 'net.connect' || !event.net) continue
      const parsed = safeEvent(event)
      if (!parsed || !parsed.net) continue
      const net = parsed.net
      const key = `${net.direction}|${net.proto}|${net.remote.ip}:${net.remote.port}`
      let agg = endpoints.get(key)
      if (!agg) {
        agg = {
          remote_ip: net.remote.ip,
          remote_port: net.remote.port,
          proto: net.proto,
          direction: net.direction,
          count: 0,
          pids: new Set<number>(),
          exes: new Set<string>(),
        }
        endpoints.set(key, agg)
      }
      agg.count += 1
      agg.pids.add(parsed.process.pid)
      agg.exes.add(parsed.process.exe)
    }

    const inBaselineFor = (
      exes: readonly string[],
      ip: string,
      port: number,
      proto: string,
    ): boolean | null => {
      if (!baseline) return null
      if (exes.length === 0) return false
      return exes.every((exe) =>
        baseline.destinations.some(
          (entry) =>
            entry.exe === exe &&
            entry.proto === proto &&
            entry.port === port &&
            matchCidr(ip, entry.remote_cidr),
        ),
      )
    }

    const rows = [...endpoints.values()]
      .map((agg) => {
        const exes = [...agg.exes].sort()
        return {
          remote_ip: agg.remote_ip,
          remote_port: agg.remote_port,
          remote: `${agg.remote_ip}:${agg.remote_port}`,
          proto: agg.proto,
          direction: agg.direction,
          count: agg.count,
          pids: [...agg.pids].sort((a, b) => a - b),
          exes,
          in_baseline: inBaselineFor(exes, agg.remote_ip, agg.remote_port, agg.proto),
        }
      })
      .sort((a, b) => {
        if (a.remote !== b.remote) return a.remote < b.remote ? -1 : 1
        if (a.direction !== b.direction) return a.direction < b.direction ? -1 : 1
        return a.proto < b.proto ? -1 : a.proto > b.proto ? 1 : 0
      })

    const connections = rows.reduce((sum, row) => sum + row.count, 0)
    const inBaselineCount = rows.filter((row) => row.in_baseline === true).length
    const nonBaselineCount = rows.filter((row) => row.in_baseline === false).length

    return {
      scope: publicScope(runtime.scope),
      range: { from: range.from, to: range.to },
      filters: { pid: pid ?? null, include_baseline_diff: includeDiff },
      totals: {
        connections,
        endpoints: rows.length,
        in_baseline_endpoints: inBaselineCount,
        non_baseline_endpoints: nonBaselineCount,
      },
      baseline: active
        ? { baseline_id: active.baseline.baseline_id, generation: active.generation }
        : null,
      endpoints: rows,
      scan_truncated: scan.truncated,
      ...(includeDiff
        ? { baseline_diff: rows.filter((row) => row.in_baseline === false) }
        : {}),
    }
  },
}

const getBaselineTool: ToolDefinition = {
  name: 'get_baseline',
  version: 'v1',
  readOnly: true,
  description:
    'Return the active baseline summary (metadata counts) and deterministic baseline collections filtered by exe/pid, plus the Case deviation facts filtered by signal id.',
  parameters: {
    type: 'object',
    properties: {
      exe: { type: 'string', minLength: 1, maxLength: 1024 },
      pid: { type: 'integer', minimum: 0 },
      signal: { type: 'string', enum: [...SIGNAL_IDS] },
    },
    additionalProperties: false,
  },
  execute(args, runtime) {
    const exeFilter = stringOption(args.exe)
    const pid = numberOption(args.pid)
    const signalFilter = stringOption(args.signal)
    if (signalFilter !== undefined && !(SIGNAL_IDS as readonly string[]).includes(signalFilter)) {
      deny('signal filter is not a known signal id', { signal: signalFilter })
    }

    let resolvedExe: string | null = null
    if (pid !== undefined) {
      const scoped = scanAllowedEvents(runtime)
      const index = collectProcessIndex(runtime, scoped)
      const node = selectNode(index, pid)
      if (!node) {
        deny('pid is not observed within the Case scope window', { pid })
      }
      resolvedExe = node.exe
    }

    const active = runtime.cases.activeBaseline()
    const baseline = active?.baseline ?? null

    const matchesExe = (candidate: string): boolean => {
      if (exeFilter !== undefined && candidate !== exeFilter) return false
      if (resolvedExe !== null && candidate !== resolvedExe) return false
      return true
    }

    const processes = baseline
      ? baseline.processes.filter((entry) => matchesExe(entry.exe)).map((entry) => structuredClone(entry))
      : []
    const destinations = baseline
      ? baseline.destinations
          .filter((entry) => matchesExe(entry.exe))
          .map((entry) => structuredClone(entry))
      : []
    const sensitiveReads = baseline
      ? baseline.sensitive_reads
          .filter((entry) => matchesExe(entry.exe))
          .map((entry) => structuredClone(entry))
      : []
    const deviations = runtime.caseRecord.signals
      .filter((signal) => signalFilter === undefined || signal.id === signalFilter)
      .map((signal) => ({
        id: signal.id,
        event_id: signal.event_id,
        ...(signal.detail !== undefined ? { detail: signal.detail } : {}),
      }))

    return {
      baseline: active
        ? {
            baseline_id: active.baseline.baseline_id,
            generation: active.generation,
            generated_at: active.baseline.generated_at,
            trace_id: active.baseline.trace_id ?? null,
            source: active.baseline.source ?? null,
            counts: {
              processes: active.baseline.processes.length,
              destinations: active.baseline.destinations.length,
              sensitive_reads: active.baseline.sensitive_reads.length,
              event_count: active.baseline.stats?.event_count ?? null,
            },
            stats: active.baseline.stats ? structuredClone(active.baseline.stats) : null,
          }
        : null,
      filters: {
        exe: exeFilter ?? null,
        pid: pid ?? null,
        resolved_exe: resolvedExe,
        signal: signalFilter ?? null,
      },
      processes,
      destinations,
      sensitive_reads: sensitiveReads,
      deviations,
      case_signals: signalDetails(runtime.caseRecord.signals),
    }
  },
}

export const BUILTIN_TOOL_DEFINITIONS: readonly ToolDefinition[] = [
  getCaseTool,
  queryEventsTool,
  getProcessTreeTool,
  getFileMetadataTool,
  getNetworkSummaryTool,
  getBaselineTool,
]

export const BUILTIN_TOOL_NAMES: readonly string[] = BUILTIN_TOOL_DEFINITIONS.map((tool) => tool.name)
