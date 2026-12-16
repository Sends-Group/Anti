import {
  SIGNAL_IDS,
  type AntibodyEvent,
  type Baseline,
  type ProcessSnapshot,
  type Signal,
  type SignalId,
  type SignalsConfig,
} from '@antibody/core'
import { matchCidr, matchesGlob } from './match.js'
import { resolveParentExe } from './baseline.js'

export const SIGNAL_DETAILS = {
  SIG_WRITABLE_EXEC: 'executable lives under a writable directory',
  SIG_BASELINE_DEVIATION: 'process lineage not present in active baseline',
  SIG_NONBASELINE_EGRESS: 'outbound destination not present in active baseline',
} as const

export interface SignalEvaluationContext {
  signals: SignalsConfig
  baseline: Baseline | null
  processIndex: Map<number, ProcessSnapshot[]>
  /**
   * Pids observed only as ancestors (parents) of other actors. Ancestor shells
   * contribute process_tree context; lineage deviation is reported on the
   * executing descendant rather than opening a second Case for the parent.
   */
  ancestorPids?: ReadonlySet<number>
}

export interface SignalEvaluationResult {
  signals: Signal[]
  first_trigger_event_id: string | null
}

/** True when `exe` lives under one of the configured writable directories. */
export function isWritableExe(
  exe: string,
  config: SignalsConfig['writable_exec'],
): boolean {
  if (!config.enabled) return false
  if (config.trusted_exes.includes(exe)) return false
  return config.paths.some((rawPath) => {
    const base = rawPath.endsWith('/') ? rawPath.slice(0, -1) : rawPath
    return exe === base || exe.startsWith(`${base}/`)
  })
}

/** True when the process lineage (exe/sha/uid/argv0/parent exe) exists in the baseline. */
export function isLineageInBaseline(
  process: ProcessSnapshot,
  parentExe: string,
  baseline: Baseline,
): boolean {
  const argv0 = process.argv[0] && process.argv[0].length > 0 ? process.argv[0] : process.exe
  return baseline.processes.some(
    (entry) =>
      entry.exe === process.exe &&
      entry.exe_sha256 === process.exe_sha256 &&
      entry.uid === process.uid &&
      entry.argv0 === argv0 &&
      entry.parent_exes.includes(parentExe),
  )
}

/** True when an outbound destination is present in the active baseline for this exe. */
export function isDestinationInBaseline(
  exe: string,
  net: NonNullable<AntibodyEvent['net']>,
  baseline: Baseline,
): boolean {
  return baseline.destinations.some(
    (entry) =>
      entry.exe === exe &&
      entry.proto === net.proto &&
      entry.port === net.remote.port &&
      matchCidr(net.remote.ip, entry.remote_cidr),
  )
}

function isSensitivePath(path: string, globs: readonly string[]): boolean {
  return globs.some((glob) => matchesGlob(path, glob))
}

/**
 * Evaluate the four deterministic attention signals for the events of one actor
 * window (architecture §4.3 / §6.3). Signals are candidate triggers only; they
 * never make the final triage decision and never call a model.
 *
 * Ordering is fixed by `SIGNAL_IDS`; at most one signal per signal id is kept
 * (first triggering event), which keeps Case records bounded and deterministic.
 */
export function evaluateActorSignals(
  events: readonly AntibodyEvent[],
  context: SignalEvaluationContext,
): SignalEvaluationResult {
  const { signals, baseline, processIndex } = context
  const ancestorPids = context.ancestorPids ?? new Set<number>()
  const skipDeviation = ancestorPids.has(events[0]?.process.pid ?? -1)
  const byId = new Map<SignalId, Signal>()
  let firstTriggerEventId: string | null = null

  const add = (id: SignalId, eventId: string, detail: string): void => {
    if (byId.has(id)) return
    byId.set(id, { id, event_id: eventId, detail })
    if (firstTriggerEventId === null) firstTriggerEventId = eventId
  }

  let sawExecEvent = false
  for (const event of events) {
    if (event.kind === 'process.exec') {
      sawExecEvent = true
      if (isWritableExe(event.process.exe, signals.writable_exec)) {
        add('SIG_WRITABLE_EXEC', event.event_id, SIGNAL_DETAILS.SIG_WRITABLE_EXEC)
      }
      if (signals.baseline_deviation.enabled && baseline && !skipDeviation) {
        const parentExe = resolveParentExe(event.process.ppid, event.process.start_time_ticks, processIndex)
        if (!isLineageInBaseline(event.process, parentExe, baseline)) {
          add('SIG_BASELINE_DEVIATION', event.event_id, SIGNAL_DETAILS.SIG_BASELINE_DEVIATION)
        }
      }
      continue
    }

    if (event.kind === 'file.access' && event.file && signals.sensitive_access.enabled) {
      if (event.file.op !== 'open' && event.file.op !== 'read') continue
      if (isSensitivePath(event.file.path, signals.sensitive_access.globs)) {
        add(
          'SIG_SENSITIVE_ACCESS',
          event.event_id,
          `${event.file.op} of a configured sensitive path glob`,
        )
      }
      continue
    }

    if (event.kind === 'net.connect' && event.net && signals.nonbaseline_egress.enabled && baseline) {
      if (event.net.direction !== 'outbound') continue
      if (!isDestinationInBaseline(event.process.exe, event.net, baseline)) {
        add('SIG_NONBASELINE_EGRESS', event.event_id, SIGNAL_DETAILS.SIG_NONBASELINE_EGRESS)
      }
    }
  }

  // Fallback: an actor whose window has no process.exec event can still deviate
  // from the baseline lineage; evaluate its process snapshot at the first event.
  if (
    !sawExecEvent &&
    signals.baseline_deviation.enabled &&
    baseline &&
    !skipDeviation &&
    events.length > 0 &&
    !byId.has('SIG_BASELINE_DEVIATION')
  ) {
    const first = events[0]!
    const parentExe = resolveParentExe(first.process.ppid, first.process.start_time_ticks, processIndex)
    if (!isLineageInBaseline(first.process, parentExe, baseline)) {
      add('SIG_BASELINE_DEVIATION', first.event_id, SIGNAL_DETAILS.SIG_BASELINE_DEVIATION)
    }
  }

  const ordered: Signal[] = []
  for (const id of SIGNAL_IDS) {
    const signal = byId.get(id)
    if (signal) ordered.push(signal)
  }
  return { signals: ordered, first_trigger_event_id: firstTriggerEventId }
}
