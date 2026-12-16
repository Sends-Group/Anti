import { spawnSync } from 'node:child_process'
import { existsSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { createTempDataDir, repoRoot } from '@antibody/testkit'

const root = repoRoot()
const binTs = join(root, 'packages', 'cli', 'src', 'bin.ts')
const binDist = join(root, 'packages', 'cli', 'dist', 'bin.js')

interface CliResult {
  status: number | null
  stdout: string
  stderr: string
}

function runCli(args: string[], runner: 'tsx' | 'dist' = 'tsx'): CliResult {
  const result =
    runner === 'tsx'
      ? spawnSync(process.execPath, ['--import', 'tsx', binTs, ...args], { cwd: root, encoding: 'utf8' })
      : spawnSync(process.execPath, [binDist, ...args], { cwd: root, encoding: 'utf8' })
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' }
}

describe('antibody CLI skeleton', () => {
  it('--help prints usage, commands and safety notes', () => {
    const result = runCli(['--help'])
    expect(result.status).toBe(0)
    expect(result.stdout).toContain('Usage: antibody')
    expect(result.stdout).toContain('profile')
    expect(result.stdout).toContain('--version')
    expect(result.stdout).toContain('localhost')
    expect(result.stdout).toContain('notify')

    const profileHelp = runCli(['profile', '--help'])
    expect(profileHelp.status).toBe(0)
    expect(profileHelp.stdout).toContain('list')
    expect(profileHelp.stdout).toContain('validate')

    const validateHelp = runCli(['profile', 'validate', '--help'])
    expect(validateHelp.status).toBe(0)
    expect(validateHelp.stdout).toContain('--config')
  })

  it('--version prints the CLI version', () => {
    const result = runCli(['--version'])
    expect(result.status).toBe(0)
    expect(result.stdout.trim()).toBe('0.1.0')
  })

  it('profile list exposes the three profiles and their seams', () => {
    const result = runCli(['profile', 'list'])
    expect(result.status).toBe(0)
    const parsed = JSON.parse(result.stdout) as { ok: boolean; data: Array<{ name: string; seams: Record<string, string> }> }
    expect(parsed.ok).toBe(true)
    expect(parsed.data.map((entry) => entry.name)).toEqual(['live', 'replay', 'test'])
    expect(parsed.data.find((entry) => entry.name === 'replay')?.seams).toEqual({
      source: 'replay',
      llm_adapter: 'cassette',
      response_executor: 'simulated',
    })
  })

  it('profile validate accepts reference configs', () => {
    for (const profile of ['live', 'replay', 'test'] as const) {
      const result = runCli(['profile', 'validate', profile, '--config', `fixtures/configs/policy.${profile}.json`])
      expect(result.status, result.stderr).toBe(0)
      const parsed = JSON.parse(result.stdout) as { ok: boolean; profile: string; response_mode: string; block: { enabled: boolean } }
      expect(parsed.ok).toBe(true)
      expect(parsed.profile).toBe(profile)
      expect(parsed.response_mode).toBe('notify')
      expect(parsed.block.enabled).toBe(false)
    }
  })

  it('profile validate rejects invalid configs with contract error codes and exit code 1', () => {
    const dir = createTempDataDir()
    try {
      const blockConfig = join(dir.path, 'block-unconfirmed.json')
      writeFileSync(
        blockConfig,
        JSON.stringify({
          schema: 'antibody.policy.v1',
          profile: 'replay',
          response_mode: 'block',
          block: { enabled: true },
        }),
      )
      const blockResult = runCli(['profile', 'validate', 'replay', '--config', blockConfig])
      expect(blockResult.status).toBe(1)
      const blockError = JSON.parse(blockResult.stderr) as { ok: boolean; error: { code: string } }
      expect(blockError.ok).toBe(false)
      expect(blockError.error.code).toBe('E_POLICY_INVALID')

      const externalConfig = join(dir.path, 'external.json')
      writeFileSync(
        externalConfig,
        JSON.stringify({
          schema: 'antibody.policy.v1',
          profile: 'live',
          llm: { base_url: 'https://api.example.com/v1' },
        }),
      )
      const externalResult = runCli(['profile', 'validate', 'live', '--config', externalConfig])
      expect(externalResult.status).toBe(1)
      expect((JSON.parse(externalResult.stderr) as { error: { code: string } }).error.code).toBe('E_ENDPOINT_INVALID')

      const mismatchResult = runCli([
        'profile',
        'validate',
        'live',
        '--config',
        'fixtures/configs/policy.replay.json',
      ])
      expect(mismatchResult.status).toBe(1)
      expect((JSON.parse(mismatchResult.stderr) as { error: { code: string } }).error.code).toBe('E_POLICY_INVALID')

      const missingResult = runCli(['profile', 'validate', 'replay', '--config', join(dir.path, 'missing.json')])
      expect(missingResult.status).toBe(1)
      expect((JSON.parse(missingResult.stderr) as { error: { code: string } }).error.code).toBe('E_CONFIG_INVALID')
    } finally {
      dir.cleanup()
    }
  })

  it('built CLI binary (dist) behaves the same when present', () => {
    if (!existsSync(binDist)) return
    const help = runCli(['--help'], 'dist')
    expect(help.status).toBe(0)
    expect(help.stdout).toContain('Usage: antibody')
    const validate = runCli(
      ['profile', 'validate', 'replay', '--config', 'fixtures/configs/policy.replay.json'],
      'dist',
    )
    expect(validate.status, validate.stderr).toBe(0)
  })
})
