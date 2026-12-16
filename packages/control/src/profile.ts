import { Context, type Fiber } from 'cordis'
import {
  AntibodyError,
  isProfileName,
  validatePolicy,
  type PolicySnapshot,
  type ProfileName,
} from '@antibody/core'
import { StoreService } from '@antibody/store'
import { PolicyService } from '@antibody/policy'
import { SourcesService } from '@antibody/source'
import { CasesService } from '@antibody/cases'
import { LlmService } from '@antibody/llm'
import { ToolsService } from '@antibody/tools'
import { MemoryService } from '@antibody/memory'
import { TriageService } from '@antibody/triage'
import { ResponseService, type ResponseServiceOptions } from '@antibody/response'
import { ControlService } from './service.js'

export interface ProfileContextOptions {
  /** Raw or normalized `antibody.policy.v1` config. Defaults are derived from the profile. */
  policy?: unknown
  /** Optional data directory override (recorded on the returned handle). */
  dataDir?: string
  /** Optional response service overrides (OS seam/clock for tests). */
  response?: ResponseServiceOptions
}

export interface ProfileContext {
  profile: ProfileName
  policy: PolicySnapshot
  dataDir: string
  ctx: Context
  /** Dispose all plugin fibers in reverse registration order (effects unwind LIFO). */
  dispose(): Promise<void>
}

/** Registration order for the Cordis service graph; `inject` still governs start order. */
const PROFILE_PLUGINS = [
  StoreService,
  PolicyService,
  SourcesService,
  CasesService,
  LlmService,
  ToolsService,
  MemoryService,
  TriageService,
  ResponseService,
  ControlService,
] as const

/**
 * Create a Cordis root Context for one of the three profiles (`live` / `replay` /
 * `test`). Profiles share the same plugin graph and only swap capability seams,
 * expressed as validated policy fields (`seams.source`, `seams.llm_adapter`,
 * `seams.response_executor`). N1 loads lifecycle skeletons; later issues replace
 * skeleton implementations behind the same service keys without duplicating the
 * pipeline.
 */
export async function createProfileContext(
  profile: ProfileName,
  options: ProfileContextOptions = {},
): Promise<ProfileContext> {
  if (!isProfileName(profile)) {
    throw new AntibodyError('E_CONFIG_INVALID', `unknown profile: ${String(profile)} (expected live|replay|test)`)
  }

  const raw =
    options.policy === undefined
      ? { profile }
      : typeof options.policy === 'object' && options.policy !== null && !Array.isArray(options.policy)
        ? (options.policy as Record<string, unknown>)
        : options.policy

  let normalizedRaw: unknown = raw
  if (typeof raw === 'object' && raw !== null && !Array.isArray(raw)) {
    const record = raw as Record<string, unknown>
    normalizedRaw = record.profile === undefined ? { ...record, profile } : record
  }
  const basePolicy = validatePolicy(normalizedRaw)

  if (basePolicy.profile !== profile) {
    throw new AntibodyError(
      'E_POLICY_INVALID',
      `policy profile is "${basePolicy.profile}" but profile "${profile}" was requested`,
      { expected: profile, actual: basePolicy.profile },
    )
  }

  const policy: PolicySnapshot = {
    ...basePolicy,
    ...(options.dataDir !== undefined ? { data_dir: options.dataDir } : {}),
  }

  const ctx = new Context()
  const fibers: Fiber[] = []
  const storeConfig = { dataDir: policy.data_dir }

  try {
    for (const plugin of PROFILE_PLUGINS) {
      const fiber =
        plugin === PolicyService
          ? ctx.use(plugin, policy)
          : plugin === StoreService
            ? ctx.use(plugin, storeConfig)
            : plugin === ResponseService && options.response !== undefined
              ? ctx.use(plugin, options.response)
              : ctx.use(plugin)
      fibers.push(fiber)
      await fiber
    }
  } catch (error) {
    for (const fiber of [...fibers].reverse()) {
      await fiber.dispose().catch(() => undefined)
    }
    throw error
  }

  return {
    profile,
    policy,
    dataDir: policy.data_dir ?? '(default)',
    ctx,
    async dispose() {
      for (const fiber of [...fibers].reverse()) {
        await fiber.dispose()
      }
      fibers.length = 0
    },
  }
}
