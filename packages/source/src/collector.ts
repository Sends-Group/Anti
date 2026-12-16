import { accessSync, constants as fsConstants, existsSync as defaultExistsSync, readFileSync as defaultReadFileSync, statSync as defaultStatSync } from 'node:fs'
import { hostname as osHostname, release as osRelease } from 'node:os'
import { join, resolve } from 'node:path'
import {
  collectorMessageSchema,
  type CollectorMessage,
  type SourceHealth,
} from '@antibody/core'
import { resolveDataDir } from '@antibody/store'

/**
 * `antibody.collector.v1` protocol + capability probing for the Linux live
 * collector sidecar (architecture §6.2, N10).
 *
 * The Node plugin never loads eBPF itself: it probes the environment
 * (platform / helper binary / BTF / kernel / capabilities), spawns the native
 * CO-RE libbpf helper when eligible, and parses its NDJSON protocol. Missing
 * capabilities are reported explicitly per source (`process`/`file`/`net`)
 * with a stable reason instead of crashing or silently collecting nothing.
 */

export const COLLECTOR_P0_SOURCES = ['process', 'file', 'net'] as const
export const COLLECTOR_P1_SOURCES = ['auth', 'persistence'] as const
export const COLLECTOR_SOURCE_NAMES = [...COLLECTOR_P0_SOURCES, ...COLLECTOR_P1_SOURCES] as const
export type CollectorP0Source = (typeof COLLECTOR_P0_SOURCES)[number]
export type CollectorSourceName = (typeof COLLECTOR_SOURCE_NAMES)[number]

export const COLLECTOR_MIN_KERNEL = '5.8.0'
export const COLLECTOR_P1_DISABLED_REASON = 'P1 reserved (disabled in V1)'

const CAP_PERFMON = 38
const CAP_BPF = 39

export interface CapabilityProbeOptions {
  dataDir?: string
  /** Explicit helper path (CLI `--collector-bin`); takes precedence over env/candidates. */
  binaryPath?: string
  platform?: NodeJS.Platform
  euid?: number
  kernelRelease?: string
  btfPath?: string
  /** Inject `/proc/self/status` CapEff (tests); otherwise probed when not root on Linux. */
  capEff?: string | null
  host?: string
  env?: NodeJS.ProcessEnv
  /** Test seams (all default to node:fs). */
  existsSync?: (path: string) => boolean
  readFileSync?: (path: string) => string
  accessSync?: (path: string, mode?: number) => void
  statSync?: (path: string) => { isDirectory(): boolean }
}

export interface CapabilityProbeResult {
  platform: string
  linux: boolean
  eligible: boolean
  /** Stable degradation reason (`platform_unsupported:<p>`, `collector_binary_missing:<path>`, `no_btf`, `kernel_too_old:<rel>`, `missing_capability:<caps>`). */
  reason: string | null
  host: string
  binary_path: string
  binary: { path: string; present: boolean; executable: boolean }
  btf: { path: string; present: boolean }
  kernel: { release: string; minimum: string; supported: boolean }
  privileges: {
    euid: number
    root: boolean
    cap_eff: string | null
    sufficient: boolean
    missing: string[]
  }
  /** Per-source initial health: `process`/`file`/`net` + disabled P1 placeholders. */
  sources: SourceHealth[]
}

export type CollectorLineParseResult =
  | { ok: true; message: CollectorMessage }
  | { ok: false; error: string }

/** Validate one NDJSON protocol line. The sidecar output is untrusted input. */
export function parseCollectorLine(line: string): CollectorLineParseResult {
  const trimmed = line.trim()
  if (trimmed.length === 0) return { ok: false, error: 'empty line' }
  let parsed: unknown
  try {
    parsed = JSON.parse(trimmed) as unknown
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    return { ok: false, error: `invalid JSON: ${message}` }
  }
  const result = collectorMessageSchema.safeParse(parsed)
  if (!result.success) {
    const first = result.error.issues[0]
    const where = first?.path.length ? ` at ${first.path.join('.')}` : ''
    return { ok: false, error: `invalid antibody.collector.v1 message${where}: ${first?.message ?? 'schema mismatch'}` }
  }
  return { ok: true, message: result.data }
}

export function sanitizeHost(raw: string): string {
  let host = raw.trim().replace(/[^A-Za-z0-9._-]/g, '-')
  if (host.length === 0) host = 'host-live-01'
  if (!/^[A-Za-z0-9]/.test(host)) host = `h${host}`
  host = host.slice(0, 63)
  if (host.length < 3) host = `${host}01`.slice(0, 63)
  return host
}

export function collectorBinaryCandidates(dataDir: string): string[] {
  return [
    join(dataDir, 'bin', 'collector-linux'),
    '/usr/local/libexec/antibody/collector-linux',
    '/usr/libexec/antibody/collector-linux',
    resolve('native', 'collector-linux', 'antibody-collector-linux'),
  ]
}

/**
 * Resolve helper binary: explicit path > `$ANTIBODY_COLLECTOR_BIN` > first
 * existing default candidate (`<data-dir>/bin/collector-linux`,
 * `/usr/local/libexec/antibody/collector-linux`, repo build output). When no
 * candidate exists the first candidate is returned so the missing-path reason
 * is deterministic.
 */
export function resolveCollectorBinary(options: {
  dataDir?: string
  binaryPath?: string
  env?: NodeJS.ProcessEnv
  exists?: (path: string) => boolean
}): string {
  if (options.binaryPath !== undefined && options.binaryPath.trim().length > 0) {
    return options.binaryPath.trim()
  }
  const envPath = (options.env ?? process.env).ANTIBODY_COLLECTOR_BIN
  if (typeof envPath === 'string' && envPath.trim().length > 0) return envPath.trim()
  const dataDir = resolveDataDir(options.dataDir)
  const candidates = collectorBinaryCandidates(dataDir)
  const exists = options.exists ?? defaultExistsSync
  for (const candidate of candidates) {
    if (exists(candidate)) return candidate
  }
  return candidates[0]!
}

function parseVersion(release: string): [number, number, number] | null {
  const match = /^(\d+)\.(\d+)(?:\.(\d+))?/.exec(release.trim())
  if (!match) return null
  return [Number.parseInt(match[1]!, 10), Number.parseInt(match[2]!, 10), Number.parseInt(match[3] ?? '0', 10)]
}

function kernelAtLeast(release: string, minimum: string): boolean {
  const actual = parseVersion(release)
  const required = parseVersion(minimum)
  if (!actual || !required) return false
  for (let i = 0; i < 3; i += 1) {
    if (actual[i]! > required[i]!) return true
    if (actual[i]! < required[i]!) return false
  }
  return true
}

export function parseCapEff(statusText: string): string | null {
  const match = /^CapEff:\s*([0-9a-fA-F]+)\s*$/m.exec(statusText)
  return match ? match[1]!.toLowerCase() : null
}

function capBitSet(capEff: string, bit: number): boolean {
  try {
    const value = BigInt(`0x${capEff}`)
    return ((value >> BigInt(bit)) & 1n) === 1n
  } catch {
    return false
  }
}

/**
 * Probe whether the environment can run the native Linux collector helper.
 * Pure/synchronous with injectable fs/os seams so the degradation matrix is
 * deterministically testable on macOS and in unprivileged CI runners.
 */
export function probeCollectorCapabilities(options: CapabilityProbeOptions = {}): CapabilityProbeResult {
  const platform = options.platform ?? process.platform
  const linux = platform === 'linux'
  const env = options.env ?? process.env
  const exists = options.existsSync ?? defaultExistsSync
  const dataDir = resolveDataDir(options.dataDir)
  const binaryPath =
    options.binaryPath !== undefined && options.binaryPath.trim().length > 0
      ? options.binaryPath.trim()
      : resolveCollectorBinary({ dataDir, env, ...(options.existsSync ? { exists } : {}) })

  const present = exists(binaryPath)
  let executable = false
  if (present) {
    try {
      const stat = (options.statSync ?? defaultStatSync)(binaryPath)
      if (!stat.isDirectory()) {
        if (options.accessSync) options.accessSync(binaryPath, fsConstants.X_OK)
        else accessSync(binaryPath, fsConstants.X_OK)
        executable = true
      }
    } catch {
      executable = false
    }
  }

  const btfPath = options.btfPath ?? '/sys/kernel/btf/vmlinux'
  const btfPresent = exists(btfPath)

  const kernelRelease = options.kernelRelease ?? osRelease()
  const kernelSupported = kernelAtLeast(kernelRelease, COLLECTOR_MIN_KERNEL)

  const euid =
    options.euid ??
    (typeof process.geteuid === 'function'
      ? process.geteuid()
      : typeof process.getuid === 'function'
        ? process.getuid()
        : 0)
  let capEff: string | null
  if (options.capEff !== undefined) {
    capEff = options.capEff
  } else if (linux) {
    // Inspect CapEff even for euid 0: root inside an unprivileged container
    // often lacks CAP_BPF/CAP_PERFMON while still reporting uid 0.
    try {
      const text = (options.readFileSync ?? ((path: string) => defaultReadFileSync(path, 'utf8')))('/proc/self/status')
      capEff = parseCapEff(text)
    } catch {
      capEff = null
    }
  } else {
    capEff = null
  }
  const root = euid === 0
  const missing: string[] = []
  if (capEff !== null) {
    if (!capBitSet(capEff, CAP_BPF)) missing.push('CAP_BPF')
    if (!capBitSet(capEff, CAP_PERFMON)) missing.push('CAP_PERFMON')
  } else if (!root) {
    // No CapEff information and not uid 0: capabilities cannot be assumed.
    missing.push('CAP_BPF', 'CAP_PERFMON')
  }
  // Legacy root with no readable CapEff (e.g. restricted /proc mounts) stays eligible.
  const sufficient = missing.length === 0

  let reason: string | null = null
  if (!linux) {
    reason = `platform_unsupported:${platform}`
  } else if (!present) {
    reason = `collector_binary_missing:${binaryPath}`
  } else if (!executable) {
    reason = `collector_binary_not_executable:${binaryPath}`
  } else if (!btfPresent) {
    reason = 'no_btf'
  } else if (!kernelSupported) {
    reason = `kernel_too_old:${kernelRelease}`
  } else if (!sufficient) {
    reason = `missing_capability:${missing.join('+') || 'CAP_BPF'}`
  }
  const eligible = reason === null

  const sources: SourceHealth[] = COLLECTOR_P0_SOURCES.map((name) => ({
    name,
    state: eligible ? 'available' : 'unavailable',
    reason: eligible ? null : reason,
    events_total: 0,
    events_lost: 0,
    last_event_at: null,
  }))
  for (const name of COLLECTOR_P1_SOURCES) {
    sources.push({
      name,
      state: 'disabled',
      reason: COLLECTOR_P1_DISABLED_REASON,
      events_total: 0,
      events_lost: 0,
      last_event_at: null,
    })
  }

  return {
    platform,
    linux,
    eligible,
    reason,
    host: sanitizeHost(options.host ?? osHostname()),
    binary_path: binaryPath,
    binary: { path: binaryPath, present, executable },
    btf: { path: btfPath, present: btfPresent },
    kernel: { release: kernelRelease, minimum: COLLECTOR_MIN_KERNEL, supported: kernelSupported },
    privileges: { euid, root, cap_eff: capEff, sufficient, missing },
    sources,
  }
}
