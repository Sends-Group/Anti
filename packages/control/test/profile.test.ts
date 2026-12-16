import { Context, Service } from 'cordis'
import { describe, expect, it } from 'vitest'
import { AntibodyError, PROFILE_PRESETS, FIXED_TOOL_ALLOWLIST, type ProfileName } from '@antibody/core'
import { createProfileContext } from '@antibody/control'
import { PolicyService } from '@antibody/policy'
import { StoreService } from '@antibody/store'
import { createTempDataDir, readFixtureJson } from '@antibody/testkit'

const PROFILES: ProfileName[] = ['live', 'replay', 'test']

async function captureError(fn: () => Promise<unknown>): Promise<AntibodyError> {
  try {
    await fn()
  } catch (error) {
    expect(error).toBeInstanceOf(AntibodyError)
    return error as AntibodyError
  }
  throw new Error('expected operation to reject')
}

describe('Cordis root Context + profiles', () => {
  it('boots the full service skeleton graph for live/replay/test with profile seams', async () => {
    for (const profile of PROFILES) {
      const raw = readFixtureJson<Record<string, unknown>>('configs', `policy.${profile}.json`)
      const dir = createTempDataDir()
      try {
        const handle = await createProfileContext(profile, { policy: raw, dataDir: dir.path })
        try {
          expect(handle.profile).toBe(profile)
          expect(handle.policy.profile).toBe(profile)
          expect(handle.policy.seams).toEqual(PROFILE_PRESETS[profile].seams)

          const { ctx } = handle
          expect(ctx.store).toBeInstanceOf(StoreService)
          expect(ctx.store.describe()).toMatchObject({ driver: 'sqlite', ok: true, schema_version: 1 })
          expect(ctx.policy).toBeInstanceOf(PolicyService)
          expect(ctx.policy.get()).toEqual(handle.policy)
          expect(ctx.policy.getLastError()).toBeNull()
          expect(ctx.sources.listHealth()).toEqual([])
          expect(ctx.cases.pendingCount()).toBe(0)
          expect(ctx.llm.activeAdapter()?.name ?? null).toBe(
            ({ live: 'openai-compatible', replay: 'cassette', test: 'scripted' } as const)[profile],
          )
          expect(ctx.tools.allowlist()).toEqual(FIXED_TOOL_ALLOWLIST)
          expect(ctx.tools.registered()).toEqual([
            'get_case',
            'query_events',
            'get_process_tree',
            'get_file_metadata',
            'get_network_summary',
            'get_baseline',
          ])
          expect(ctx.llm.status().tools_version).toBe(ctx.tools.toolsVersion())
          expect(ctx.memory).toBeDefined()
          expect(ctx.triage).toBeDefined()
          expect(ctx.response).toBeDefined()
          expect(ctx.control).toBeDefined()
        } finally {
          await handle.dispose()
        }
      } finally {
        dir.cleanup()
      }
    }
  })

  it('derives safe defaults when only the profile is given and records dataDir overrides', async () => {
    const dir = createTempDataDir()
    try {
      const handle = await createProfileContext('replay', { dataDir: dir.path })
      try {
        expect(handle.policy.seams).toEqual(PROFILE_PRESETS.replay.seams)
        expect(handle.policy.mode).toBe('detect')
        expect(handle.policy.response_mode).toBe('notify')
        expect(handle.policy.block.enabled).toBe(false)
        expect(handle.policy.data_dir).toBe(dir.path)
        expect(handle.dataDir).toBe(dir.path)
        expect(handle.ctx.policy.get()?.data_dir).toBe(dir.path)
      } finally {
        await handle.dispose()
      }
    } finally {
      dir.cleanup()
    }
  })

  it('rejects policy/profile mismatches and invalid policies before booting any plugin', async () => {
    const replayRaw = readFixtureJson<Record<string, unknown>>('configs', 'policy.replay.json')
    const mismatch = await captureError(() => createProfileContext('live', { policy: replayRaw }))
    expect(mismatch.code).toBe('E_POLICY_INVALID')

    const external = await captureError(() =>
      createProfileContext('live', {
        policy: { profile: 'live', llm: { base_url: 'https://api.example.com/v1' } },
      }),
    )
    expect(external.code).toBe('E_ENDPOINT_INVALID')

    const block = await captureError(() =>
      createProfileContext('replay', { policy: { profile: 'replay', response_mode: 'block', block: { enabled: true } } }),
    )
    expect(block.code).toBe('E_POLICY_INVALID')

    const unknownProfile = await captureError(() => createProfileContext('prod' as ProfileName))
    expect(unknownProfile.code).toBe('E_CONFIG_INVALID')
  })

  it('validates PolicyService config through Standard Schema (Cordis Config) and keeps invalid fibers failed', async () => {
    const ctx = new Context()
    const storeFiber = ctx.use(StoreService, { dbPath: ':memory:' })
    await storeFiber

    const validFiber = ctx.use(PolicyService, { profile: 'replay' })
    await validFiber
    expect(ctx.policy.get()?.seams).toEqual(PROFILE_PRESETS.replay.seams)
    expect(ctx.policy.get()?.mode).toBe('detect')

    // Invalid raw config must fail config resolution (semantic checks included) and never activate.
    const invalidFiber = ctx.use(PolicyService, { profile: 'replay', response_mode: 'block', block: { enabled: true } })
    let error: unknown
    try {
      await invalidFiber
    } catch (caught) {
      error = caught
    }
    expect(error).toBeInstanceOf(Error)
    expect((error as Error).message).toContain('E_POLICY_INVALID')
    expect(invalidFiber.isReady).toBe(false)

    const endpointFiber = ctx.use(PolicyService, {
      profile: 'live',
      llm: { base_url: 'https://api.example.com/v1' },
    })
    let endpointError: unknown
    try {
      await endpointFiber
    } catch (caught) {
      endpointError = caught
    }
    expect(endpointError).toBeInstanceOf(Error)
    expect((endpointError as Error).message).toContain('E_ENDPOINT_INVALID')

    await validFiber.dispose()
    await storeFiber.dispose()
  })

  it('disposes plugin fibers in reverse order without residue (idempotent teardown)', async () => {
    const dir = createTempDataDir()
    try {
      const handle = await createProfileContext('test', { dataDir: dir.path })
      expect(handle.ctx.policy).toBeInstanceOf(PolicyService)
      await handle.dispose()
      // Service withdrawals are visible on the context after teardown.
      expect((handle.ctx as unknown as Record<string, unknown>).policy).toBeUndefined()
      expect((handle.ctx as unknown as Record<string, unknown>).store).toBeUndefined()
      expect((handle.ctx as unknown as Record<string, unknown>).control).toBeUndefined()
      await expect(handle.dispose()).resolves.toBeUndefined()
    } finally {
      dir.cleanup()
    }
  })
})
