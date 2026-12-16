import {
  AntibodyError,
  DEFAULT_SENSITIVE_GLOBS,
  baselineContentForHash,
  baselineIdFor,
  baselineSchema,
  canonicalJson,
  sha256Hex,
  type AntibodyEvent,
  type Baseline,
  type ProcessSnapshot,
} from '@antibody/core'
import { cidrForIp, matchesGlob } from './match.js'

export interface BuildBaselineOptions {
  traceId?: string | null
  source?: 'live' | 'replay' | 'test'
  generatedAt?: string
  sensitiveGlobs?: readonly string[]
}

const EPOCH = '1970-01-01T00:00:00.000Z'

/** Index process snapshots by pid for deterministic lineage resolution. */
export function indexProcessSnapshots(events: readonly AntibodyEvent[]): Map<number, ProcessSnapshot[]> {
  const index = new Map<number, ProcessSnapshot[]>()
  for (const event of events) addProcessSnapshot(index, event.process)
  return index
}

export function addProcessSnapshot(index: Map<number, ProcessSnapshot[]>, snapshot: ProcessSnapshot): void {
  const list = index.get(snapshot.pid)
  if (!list) {
    index.set(snapshot.pid, [snapshot])
    return
  }
  const exists = list.some(
    (item) => item.start_time_ticks === snapshot.start_time_ticks && item.exe === snapshot.exe,
  )
  if (!exists) list.push(snapshot)
}

/** Pick the process snapshot for `pid` that was alive at `atTicks` (or earliest fallback). */
export function selectProcessSnapshot(
  index: Map<number, ProcessSnapshot[]>,
  pid: number,
  atTicks: number,
): ProcessSnapshot | undefined {
  const list = index.get(pid)
  if (!list || list.length === 0) return undefined
  let best: ProcessSnapshot | undefined
  for (const candidate of list) {
    if (candidate.start_time_ticks <= atTicks) {
      if (!best || candidate.start_time_ticks >= best.start_time_ticks) best = candidate
    }
  }
  if (best) return best
  return [...list].sort((a, b) => a.start_time_ticks - b.start_time_ticks)[0]
}

/**
 * Resolve the parent executable for lineage comparison. The synthetic pid 1
 * maps to `/sbin/init` (as the fixture baseline expects); otherwise an unseen
 * parent is represented deterministically as `pid:<ppid>`.
 */
export function resolveParentExe(
  ppid: number,
  childStartTicks: number,
  index: Map<number, ProcessSnapshot[]>,
): string {
  const parent = selectProcessSnapshot(index, ppid, childStartTicks)
  if (parent) return parent.exe
  if (ppid === 1) return '/sbin/init'
  return `pid:${ppid}`
}

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0
}

interface ProcessAggregate {
  exe: string
  exe_sha256: string
  uid: number
  argv0: string
  parent_exes: Set<string>
  count: number
}

interface DestinationAggregate {
  exe: string
  remote_cidr: string
  port: number
  proto: 'tcp' | 'udp'
  count: number
}

interface SensitiveReadAggregate {
  exe: string
  path: string
  uid: number
  count: number
}

/**
 * Deterministically learn an `antibody.baseline.v1` record from normalized
 * clean-workload events (architecture §6.3):
 *   - processes from `process.exec` (exe/exe_sha256/uid/argv0/parent_exes/count)
 *   - destinations from outbound `net.connect` (IPv4 grouped to /24)
 *   - sensitive_reads from open/read `file.access` matching the configured globs
 * Output ordering is canonical and `baseline_id` hashes the content only, so
 * repeated learn runs over the same trace yield the same id (A1).
 */
export function buildBaselineFromEvents(
  events: readonly AntibodyEvent[],
  options: BuildBaselineOptions = {},
): Baseline {
  const globs = options.sensitiveGlobs ?? DEFAULT_SENSITIVE_GLOBS
  const processIndex = indexProcessSnapshots(events)

  const processes = new Map<string, ProcessAggregate>()
  const destinations = new Map<string, DestinationAggregate>()
  const sensitiveReads = new Map<string, SensitiveReadAggregate>()

  for (const event of events) {
    if (event.kind === 'process.exec') {
      const proc = event.process
      const argv0 = proc.argv[0] && proc.argv[0].length > 0 ? proc.argv[0] : proc.exe
      const key = canonicalJson([proc.exe, proc.exe_sha256, proc.uid, argv0])
      let agg = processes.get(key)
      if (!agg) {
        agg = {
          exe: proc.exe,
          exe_sha256: proc.exe_sha256,
          uid: proc.uid,
          argv0,
          parent_exes: new Set<string>(),
          count: 0,
        }
        processes.set(key, agg)
      }
      agg.count++
      agg.parent_exes.add(resolveParentExe(proc.ppid, proc.start_time_ticks, processIndex))
      continue
    }

    if (event.kind === 'net.connect' && event.net) {
      const net = event.net
      if (net.direction !== 'outbound') continue
      const remoteCidr = cidrForIp(net.remote.ip)
      const key = canonicalJson([event.process.exe, remoteCidr, net.remote.port, net.proto])
      const agg = destinations.get(key)
      if (agg) {
        agg.count++
      } else {
        destinations.set(key, {
          exe: event.process.exe,
          remote_cidr: remoteCidr,
          port: net.remote.port,
          proto: net.proto,
          count: 1,
        })
      }
      continue
    }

    if (event.kind === 'file.access' && event.file) {
      if (event.file.op !== 'open' && event.file.op !== 'read') continue
      if (!globs.some((glob) => matchesGlob(event.file!.path, glob))) continue
      const key = canonicalJson([event.process.exe, event.file.path, event.process.uid])
      const agg = sensitiveReads.get(key)
      if (agg) {
        agg.count++
      } else {
        sensitiveReads.set(key, {
          exe: event.process.exe,
          path: event.file.path,
          uid: event.process.uid,
          count: 1,
        })
      }
    }
  }

  const processesOut = [...processes.values()]
    .map((agg) => ({
      exe: agg.exe,
      exe_sha256: agg.exe_sha256,
      uid: agg.uid,
      argv0: agg.argv0,
      parent_exes: [...agg.parent_exes].sort(compareStrings),
      count: agg.count,
    }))
    .sort(
      (a, b) =>
        compareStrings(a.exe, b.exe) ||
        compareStrings(a.exe_sha256, b.exe_sha256) ||
        a.uid - b.uid ||
        compareStrings(a.argv0, b.argv0),
    )

  const destinationsOut = [...destinations.values()]
    .map((agg) => ({ ...agg }))
    .sort(
      (a, b) =>
        compareStrings(a.exe, b.exe) ||
        compareStrings(a.remote_cidr, b.remote_cidr) ||
        a.port - b.port ||
        compareStrings(a.proto, b.proto),
    )

  const sensitiveReadsOut = [...sensitiveReads.values()]
    .map((agg) => ({ ...agg }))
    .sort(
      (a, b) => compareStrings(a.exe, b.exe) || compareStrings(a.path, b.path) || a.uid - b.uid,
    )

  const lastTs = events.length > 0 ? events[events.length - 1]!.ts : undefined
  const firstTs = events.length > 0 ? events[0]!.ts : undefined
  const generatedAt = options.generatedAt ?? lastTs ?? EPOCH
  const windowStart = firstTs ?? generatedAt
  const windowEnd = lastTs ?? generatedAt

  const traceId =
    options.traceId ??
    events.find((event) => event.trace !== undefined)?.trace?.trace_id ??
    null
  const source = options.source ?? events[0]?.source ?? 'replay'

  const content = {
    processes: processesOut,
    destinations: destinationsOut,
    sensitive_reads: sensitiveReadsOut,
  }
  const baselineId = baselineIdFor(content)
  const baseline: Baseline = {
    schema: 'antibody.baseline.v1',
    baseline_id: baselineId,
    generated_at: generatedAt,
    trace_id: traceId,
    source,
    processes: processesOut,
    destinations: destinationsOut,
    sensitive_reads: sensitiveReadsOut,
    stats: {
      event_count: events.length,
      window_start: windowStart,
      window_end: windowEnd,
    },
  }
  return baselineSchema.parse(baseline)
}

/** SHA-256 of the canonical baseline content (used for the `baselines` table). */
export function baselineContentSha256(baseline: Baseline): string {
  return sha256Hex(canonicalJson(baselineContentForHash(baseline)))
}

/**
 * Validate a persisted or imported baseline record. Rejects malformed records
 * and any mismatch between `baseline_id` and the hash of its content with
 * `E_BASELINE_INVALID` so invalid baselines never replace the active one.
 */
export function validateBaselineRecord(raw: unknown): Baseline {
  const parsed = baselineSchema.safeParse(raw)
  if (!parsed.success) {
    const first = parsed.error.issues[0]
    throw new AntibodyError(
      'E_BASELINE_INVALID',
      `invalid baseline${first ? ` at ${first.path.join('.') || '(root)'}: ${first.message}` : ''}`,
      { issues: parsed.error.issues },
    )
  }
  const baseline = parsed.data
  const expected = baselineIdFor(baselineContentForHash(baseline))
  if (baseline.baseline_id !== expected) {
    throw new AntibodyError(
      'E_BASELINE_INVALID',
      `baseline_id does not match hashed content: expected ${expected}, got ${baseline.baseline_id}`,
      { expected, actual: baseline.baseline_id },
    )
  }
  return baseline
}
