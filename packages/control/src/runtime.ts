import { resolve } from 'node:path'
import type { Context } from 'cordis'
import {
  AntibodyError,
  isProfileName,
  type ProfileName,
  type StatusReport,
} from '@antibody/core'
import { resolveDataDir } from '@antibody/store'
import {
  authoredPolicyConfigCandidates,
  findFirstExisting,
  readConfigFile,
  readPolicyState,
  type PersistedPolicyState,
} from '@antibody/policy'
import type { ResponseServiceOptions } from '@antibody/response'
import { SourceLinux, type SourceLinuxOptions } from '@antibody/source'
import { createProfileContext, type ProfileContext } from './profile.js'

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolveDelay) => setTimeout(resolveDelay, ms))
}

export interface AgentRuntimeOptions {
  profile?: string
  /** Path to a policy config JSON/YAML file. */
  config?: string
  /** Pre-loaded raw policy object (programmatic/tests). */
  policy?: unknown
  dataDir?: string
  mode?: string
  responseMode?: string
  confirmBlock?: boolean
  confirm?: boolean
  cassette?: string
  response?: ResponseServiceOptions
  /** Optional hook executed after the profile context boots and before the UDS starts. */
  beforeStart?: (ctx: Context) => Promise<void> | void
  /** Graceful shutdown grace for in-flight triage work (default 1500ms). */
  gracefulTimeoutMs?: number
  /** Live profile: record ingested events as a replayable `antibody.trace.v1` file. */
  record?: string
  /** Live profile: explicit collector helper path (`--collector-bin`). */
  collectorBin?: string
  /** Live profile: file capture filter passed to the helper (`default` | `all`). */
  fileCapture?: 'default' | 'all'
  /** Live profile: optional target PID namespace `dev:ino` passed to the helper. */
  collectorPidNamespace?: string
  /** Live profile: optional host label passed to the helper. */
  collectorHost?: string
  /** Test seam: overrides merged into the live `SourceLinux` constructor options. */
  liveSourceOptions?: Partial<SourceLinuxOptions>
}

export interface AgentRuntime {
  profile: ProfileName
  dataDir: string
  socketPath: string
  healthPath: string
  pid: number
  ctx: Context
  /** Resolves once graceful stop + context disposal completed. */
  stopped: Promise<void>
  status(): Promise<StatusReport>
  stop(reason?: string): Promise<void>
  dispose(): Promise<void>
}

export interface ResolvedAgentPolicy {
  profile: ProfileName
  raw: Record<string, unknown>
  dataDir: string
}

function resolveProfileName(value: unknown): ProfileName {
  if (!isProfileName(value)) {
    throw new AntibodyError('E_CONFIG_INVALID', `unknown profile: ${String(value)} (expected live|replay|test)`)
  }
  return value
}

/**
 * Resolve the startup policy for `agent run`: persisted runtime state (if the
 * same profile) wins so mode/response-mode/config changes survive restart;
 * otherwise explicit config/policy, then `<data_dir>/config/policy.*`, then
 * profile defaults. CLI overrides (`--mode`, `--response-mode`/`--confirm`)
 * apply last.
 */
export function resolveAgentPolicy(options: AgentRuntimeOptions): ResolvedAgentPolicy {
  let explicitRaw: unknown
  if (options.policy !== undefined) explicitRaw = options.policy
  else if (options.config !== undefined) explicitRaw = readConfigFile(options.config)
  if (explicitRaw !== undefined && !isRecord(explicitRaw)) {
    throw new AntibodyError('E_CONFIG_INVALID', 'policy config must be a JSON/YAML object')
  }

  let dataDir: string
  if (options.dataDir !== undefined) {
    dataDir = resolve(options.dataDir)
  } else if (isRecord(explicitRaw) && typeof explicitRaw.data_dir === 'string' && explicitRaw.data_dir.length > 0) {
    dataDir = resolve(explicitRaw.data_dir)
  } else {
    dataDir = resolveDataDir()
  }

  const requestedProfile =
    options.profile !== undefined ? resolveProfileName(options.profile) : undefined

  let persisted: PersistedPolicyState | null = null
  try {
    persisted = readPolicyState(dataDir)
  } catch (error) {
    // A corrupt state file must not silently fall back to weaker defaults.
    throw error
  }

  let raw: Record<string, unknown>
  const explicitProfile =
    isRecord(explicitRaw) && explicitRaw.profile !== undefined ? explicitRaw.profile : undefined
  if (persisted !== null && (requestedProfile === undefined || persisted.policy.profile === requestedProfile)) {
    if (explicitProfile !== undefined && explicitProfile !== persisted.policy.profile) {
      raw = { ...(explicitRaw as Record<string, unknown>) }
    } else {
      raw = { ...(persisted.policy as unknown as Record<string, unknown>) }
    }
  } else if (explicitRaw !== undefined) {
    raw = { ...(explicitRaw as Record<string, unknown>) }
  } else {
    const authored = findFirstExisting(authoredPolicyConfigCandidates(dataDir))
    if (authored) {
      const parsed = readConfigFile(authored)
      if (!isRecord(parsed)) {
        throw new AntibodyError('E_CONFIG_INVALID', `policy config must be an object: ${authored}`)
      }
      raw = { ...parsed }
    } else {
      raw = { profile: requestedProfile ?? 'live' }
    }
  }

  let profile: ProfileName
  if (requestedProfile !== undefined) {
    profile = requestedProfile
  } else if (raw.profile !== undefined) {
    profile = resolveProfileName(raw.profile)
  } else if (persisted !== null) {
    profile = resolveProfileName(persisted.policy.profile)
  } else {
    profile = 'live'
  }
  if (raw.profile !== undefined && raw.profile !== profile) {
    throw new AntibodyError(
      'E_POLICY_INVALID',
      `policy profile is "${String(raw.profile)}" but profile "${profile}" was requested`,
      { expected: profile, actual: raw.profile },
    )
  }
  raw.profile = profile

  if (options.mode !== undefined) raw.mode = options.mode
  if (options.responseMode !== undefined) {
    raw.response_mode = options.responseMode
    const confirm = options.confirmBlock === true || options.confirm === true
    const baseBlock = isRecord(raw.block) ? raw.block : {}
    raw.block =
      options.responseMode === 'block'
        ? { ...baseBlock, enabled: confirm, confirmed: confirm }
        : { ...baseBlock, enabled: false, confirmed: false }
  }
  raw.data_dir = dataDir
  return { profile, raw, dataDir }
}

/**
 * Boot the resident Agent runtime: full Cordis service graph + UDS control
 * plane + atomic health.json. `stop()` performs a graceful SIGTERM-style
 * shutdown (agent/stopping, drain in-flight triage briefly, close socket,
 * final stopped health snapshot, dispose fibers in reverse order).
 */
export async function startAgentRuntime(options: AgentRuntimeOptions = {}): Promise<AgentRuntime> {
  const resolved = resolveAgentPolicy(options)
  let handle: ProfileContext
  try {
    handle = await createProfileContext(resolved.profile, {
      policy: resolved.raw,
      dataDir: resolved.dataDir,
      ...(options.response !== undefined ? { response: options.response } : {}),
    })
  } catch (error) {
    throw error
  }

  let liveSource: SourceLinux | null = null
  let liveStream: Promise<unknown> | null = null

  const stopLive = async (): Promise<void> => {
    if (liveSource === null) return
    await liveSource.stop().catch(() => undefined)
    if (liveStream !== null) await liveStream.catch(() => undefined)
  }

  try {
    if (options.cassette !== undefined) {
      handle.ctx.llm.loadCassette(resolve(options.cassette))
    }
    if (options.beforeStart) await options.beforeStart(handle.ctx)
    const liveProfile = resolved.profile === 'live' || handle.ctx.policy.get()?.seams.source === 'live'
    if (liveProfile) {
      const source = new SourceLinux({
        dataDir: resolved.dataDir,
        ...(options.collectorBin !== undefined ? { binaryPath: options.collectorBin } : {}),
        ...(options.fileCapture !== undefined ? { fileCapture: options.fileCapture } : {}),
        ...(options.collectorPidNamespace !== undefined ? { pidNamespace: options.collectorPidNamespace } : {}),
        ...(options.collectorHost !== undefined ? { host: options.collectorHost } : {}),
        ...(options.liveSourceOptions ?? {}),
      })
      liveSource = source
      handle.ctx.sources.registerSource(source)
      await source.start()
      const policyNow = handle.ctx.policy.get()
      liveStream = handle.ctx.sources
        .ingestSource(source, {
          profile: 'live',
          ...(policyNow?.mode !== undefined ? { mode: policyNow.mode } : {}),
          ...(policyNow?.response_mode !== undefined ? { responseMode: policyNow.response_mode } : {}),
          ...(options.record !== undefined ? { record: options.record } : {}),
        })
        .then(() => null)
        .catch((error: unknown) => {
          try {
            handle.ctx.control.noteRuntimeError(error)
          } catch {
            // recording the runtime error must not mask shutdown/original failure
          }
          return null
        })
    }
  } catch (error) {
    await stopLive()
    await handle.dispose().catch(() => undefined)
    throw error
  }

  const control = handle.ctx.control
  let resolveStopped!: () => void
  const stopped = new Promise<void>((resolvePromise) => {
    resolveStopped = resolvePromise
  })
  let stopPromise: Promise<void> | null = null
  const grace = Math.max(0, options.gracefulTimeoutMs ?? 1500)

  const stop = (): Promise<void> => {
    if (stopPromise) return stopPromise
    stopPromise = (async () => {
      try {
        await control.beginStop()
        try {
          handle.ctx.triage.stop()
        } catch {
          // ignore
        }
        await stopLive()
        const deadline = Date.now() + grace
        while (Date.now() < deadline) {
          try {
            const status = handle.ctx.triage.status()
            if (status.active === 0) break
          } catch {
            break
          }
          await sleep(15)
        }
        await control.closeTransport()
        await control.finalizeStopped()
        await handle.dispose()
      } finally {
        resolveStopped()
      }
    })()
    return stopPromise
  }

  control.setShutdownHandler(() => {
    void stop()
  })

  try {
    await control.start()
  } catch (error) {
    control.setShutdownHandler(undefined)
    await stopLive()
    await handle.dispose().catch(() => undefined)
    resolveStopped()
    throw error
  }

  return {
    profile: resolved.profile,
    dataDir: resolved.dataDir,
    socketPath: control.socketPath,
    healthPath: control.healthPath,
    pid: process.pid,
    ctx: handle.ctx,
    stopped,
    status: () => control.collectStatus(),
    stop,
    dispose: stop,
  }
}
