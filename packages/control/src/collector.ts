import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { AntibodyError, type SourceHealth } from '@antibody/core'
import { resolveDataDir } from '@antibody/store'
import {
  SourceLinux,
  probeCollectorCapabilities,
  type CapabilityProbeOptions,
  type CapabilityProbeResult,
  type CollectorRestartOptions,
  type IngestSummary,
} from '@antibody/source'
import { createProfileContext } from './profile.js'

export type CollectorProbeRequest = CapabilityProbeOptions

/** Public capability probe used by `antibody collector probe` / offline doctor. */
export function collectorProbe(options: CollectorProbeRequest = {}): CapabilityProbeResult {
  return probeCollectorCapabilities(options)
}

export interface CollectorCaptureRequest {
  /** Output trace file (`--record`), replayable by `source-replay`. */
  record: string
  dataDir?: string
  ephemeral?: boolean
  /** Bounded capture duration in milliseconds (default 3000). */
  durationMs?: number
  binaryPath?: string
  fileCapture?: 'default' | 'all'
  pidNamespace?: string
  host?: string
  mode?: string
  logPath?: string
  restarts?: CollectorRestartOptions
  env?: NodeJS.ProcessEnv
  /** Test seam: probe overrides / spawn injection for the live source. */
  probe?: CapabilityProbeOptions
  sourceOptions?: {
    probe?: CapabilityProbeOptions
    env?: NodeJS.ProcessEnv
    spawnImpl?: typeof import('node:child_process').spawn
    helloTimeoutMs?: number
    stopTimeoutMs?: number
  }
}

export interface CollectorCaptureResult extends IngestSummary {
  data_dir: string
  ephemeral: boolean
  degraded: boolean
  sources: SourceHealth[]
  probe: CapabilityProbeResult
}

/**
 * Bounded live capture: starts `source-linux` for `durationMs` (or immediately
 * stops when the environment is ineligible/degraded), ingests through the
 * shared Normalizer pipeline and records a replayable `antibody.trace.v1`
 * file. Used by `antibody collector capture --record <trace>` and tests.
 */
export async function captureLiveTrace(request: CollectorCaptureRequest): Promise<CollectorCaptureResult> {
  const recordPath = resolve(request.record)
  const durationMs = request.durationMs ?? 3000
  if (!Number.isInteger(durationMs) || durationMs < 0 || durationMs > 3_600_000) {
    throw new AntibodyError('E_CONFIG_INVALID', 'duration-ms must be an integer between 0 and 3600000', {
      duration_ms: request.durationMs,
    })
  }
  const modeRaw = request.mode ?? 'detect'
  if (modeRaw !== 'learn' && modeRaw !== 'detect') {
    throw new AntibodyError('E_MODE_INVALID', `unknown mode: ${modeRaw} (expected learn|detect)`, { mode: modeRaw })
  }
  const mode = modeRaw as 'learn' | 'detect'
  const ephemeral = request.ephemeral === true
  const dataDir = ephemeral ? mkdtempSync(join(tmpdir(), 'antibody-live-')) : resolveDataDir(request.dataDir)

  const policyInput: Record<string, unknown> = { profile: 'live', data_dir: dataDir, mode }
  let handle: Awaited<ReturnType<typeof createProfileContext>>
  try {
    handle = await createProfileContext('live', { policy: policyInput, dataDir })
  } catch (error) {
    if (ephemeral) rmSync(dataDir, { recursive: true, force: true })
    throw error
  }

  const source = new SourceLinux({
    dataDir,
    ...(request.binaryPath !== undefined ? { binaryPath: request.binaryPath } : {}),
    ...(request.fileCapture !== undefined ? { fileCapture: request.fileCapture } : {}),
    ...(request.pidNamespace !== undefined ? { pidNamespace: request.pidNamespace } : {}),
    ...(request.host !== undefined ? { host: request.host } : {}),
    ...(request.logPath !== undefined ? { logPath: request.logPath } : {}),
    ...(request.restarts !== undefined ? { restarts: request.restarts } : {}),
    ...(request.env !== undefined ? { env: request.env } : {}),
    ...(request.probe !== undefined ? { probe: request.probe } : {}),
    ...(request.sourceOptions?.probe !== undefined ? { probe: request.sourceOptions.probe } : {}),
    ...(request.sourceOptions?.env !== undefined ? { env: request.sourceOptions.env } : {}),
    ...(request.sourceOptions?.spawnImpl !== undefined ? { spawnImpl: request.sourceOptions.spawnImpl } : {}),
    ...(request.sourceOptions?.helloTimeoutMs !== undefined
      ? { helloTimeoutMs: request.sourceOptions.helloTimeoutMs }
      : {}),
    ...(request.sourceOptions?.stopTimeoutMs !== undefined
      ? { stopTimeoutMs: request.sourceOptions.stopTimeoutMs }
      : {}),
  })

  let stopTimer: NodeJS.Timeout | null = null
  try {
    await source.start()
    const stopDelay = source.probeResult.eligible ? durationMs : 0
    stopTimer = setTimeout(() => {
      void source.stop().catch(() => undefined)
    }, stopDelay)
    const summary = await handle.ctx.sources.ingestSource(source, { record: recordPath, mode, profile: 'live' })
    const sources = source.health()
    const degraded = sources.some((entry) => entry.state === 'degraded' || entry.state === 'unavailable')
    return {
      ...summary,
      data_dir: dataDir,
      ephemeral,
      degraded,
      sources,
      probe: source.probeResult,
    }
  } finally {
    if (stopTimer !== null) clearTimeout(stopTimer)
    await source.stop().catch(() => undefined)
    await handle.dispose().catch(() => undefined)
    if (ephemeral) rmSync(dataDir, { recursive: true, force: true })
  }
}

export interface CollectorDoctorProbe {
  eligible: boolean
  reason: string | null
  sources: SourceHealth[]
}

/** Probe summary helper shared by offline doctor/status payloads. */
export function probeCollectorForDataDir(dataDir?: string): CapabilityProbeResult {
  return probeCollectorCapabilities({ ...(dataDir !== undefined ? { dataDir } : {}) })
}
