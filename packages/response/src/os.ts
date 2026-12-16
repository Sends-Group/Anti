import { readFileSync } from 'node:fs'

/**
 * Minimal OS seam used by `OsExecutor` (architecture §7.1). The production
 * backend reads Linux `/proc/<pid>/stat` and sends signals via `process.kill`;
 * unit/integration tests inject a fake backend to prove guardrails without
 * touching real processes. `readStat` returns null when the process is gone
 * (or `/proc` is unavailable, e.g. macOS).
 */
export interface OsProcessStat {
  pid: number
  state: string
  ppid: number
  flags?: number
  starttimeTicks: number
}

export interface OsBackend {
  readStat(pid: number): OsProcessStat | null
  signal(pid: number, signal: 'SIGTERM' | 'SIGKILL'): void
  delay(ms: number): Promise<void>
  selfPid(): number
  parentPid(): number
}

/** Linux `PF_KTHREAD` flag in `/proc/<pid>/stat` field 9. */
export const PF_KTHREAD = 0x00200000

/**
 * Parse `/proc/<pid>/stat`. `comm` may contain spaces or parentheses, so split
 * on the last `)`. After the comm field: index 0 = state (field 3),
 * 1 = ppid (4), 6 = flags (9), 19 = starttime (22).
 */
export function parseProcStat(pid: number, content: string): OsProcessStat | null {
  const close = content.lastIndexOf(')')
  if (close === -1) return null
  const rest = content.slice(close + 1).trim().split(/\s+/)
  if (rest.length < 20) return null
  const state = rest[0]
  const ppid = Number(rest[1])
  const flags = Number(rest[6])
  const starttimeTicks = Number(rest[19])
  if (typeof state !== 'string' || state.length === 0) return null
  if (!Number.isFinite(ppid) || !Number.isFinite(starttimeTicks)) return null
  return {
    pid,
    state,
    ppid,
    ...(Number.isFinite(flags) ? { flags } : {}),
    starttimeTicks,
  }
}

export function readProcStat(pid: number): OsProcessStat | null {
  if (!Number.isInteger(pid) || pid <= 0) return null
  try {
    const content = readFileSync(`/proc/${pid}/stat`, 'utf8')
    return parseProcStat(pid, content)
  } catch {
    return null
  }
}

export function createDefaultOsBackend(): OsBackend {
  return {
    readStat: (pid) => readProcStat(pid),
    signal: (pid, signal) => {
      process.kill(pid, signal)
    },
    delay: (ms) => new Promise((resolve) => setTimeout(resolve, Math.max(0, ms))),
    selfPid: () => process.pid,
    parentPid: () => process.ppid,
  }
}
