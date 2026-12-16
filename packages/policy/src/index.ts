import { Service, type Context } from 'cordis'
import { policyStandardSchema, validatePolicy, type PolicySnapshot } from '@antibody/core'

declare module 'cordis' {
  interface Context {
    policy: PolicyService
  }
}

function isSnapshot(value: unknown): value is PolicySnapshot {
  return typeof value === 'object' && value !== null && 'seams' in value && 'profile' in value
}

/**
 * `ctx.policy` service skeleton (architecture §3.2). Holds the validated policy
 * snapshot for the active profile. Config hot reload, generation counters and
 * `policy/updated` broadcasting land in N9; invalid config is rejected here with
 * contract error codes and never replaces the previous snapshot.
 */
export class PolicyService extends Service {
  static inject = ['store']
  static Config = policyStandardSchema

  private snapshot: PolicySnapshot | null
  private lastError: string | null = null

  constructor(ctx: Context, config?: unknown) {
    super(ctx, 'policy')
    this.snapshot = null
    if (config !== undefined && config !== null) {
      try {
        this.snapshot = isSnapshot(config) ? validatePolicy(config) : validatePolicy(config)
      } catch (error) {
        this.lastError = error instanceof Error ? error.message : String(error)
        throw error
      }
    }
  }

  get(): PolicySnapshot | null {
    return this.snapshot
  }

  getLastError(): string | null {
    return this.lastError
  }
}

export default PolicyService
