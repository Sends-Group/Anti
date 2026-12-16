import { spawn } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { createTempDataDir, repoRoot } from '@antibody/testkit'
import { chatCompletion, sendJson, startMockServer } from '../../llm/test/helpers.js'

const root = repoRoot()
const binTs = join(root, 'packages', 'cli', 'src', 'bin.ts')

interface CliResult {
  status: number | null
  stdout: string
  stderr: string
}

function runCli(
  args: string[],
  options: { env?: Record<string, string>; unset?: string[] } = {},
): Promise<CliResult> {
  return new Promise((resolve, reject) => {
    const env: NodeJS.ProcessEnv = { ...process.env, ...(options.env ?? {}) }
    for (const key of options.unset ?? []) delete env[key]
    const child = spawn(process.execPath, ['--import', 'tsx', binTs, ...args], {
      cwd: root,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (chunk) => {
      stdout += String(chunk)
    })
    child.stderr.on('data', (chunk) => {
      stderr += String(chunk)
    })
    child.on('error', reject)
    child.on('close', (code) => resolve({ status: code, stdout, stderr }))
  })
}

function writeConfig(dir: string, name: string, config: Record<string, unknown>): string {
  const path = join(dir, name)
  writeFileSync(path, JSON.stringify(config, null, 2))
  return path
}

describe('antibody model check/doctor CLI', () => {
  it('lists model check and doctor in --help', async () => {
    const result = await runCli(['model', '--help'])
    expect(result.status).toBe(0)
    expect(result.stdout).toContain('check')
    expect(result.stdout).toContain('doctor')
    const checkHelp = await runCli(['model', 'check', '--help'])
    expect(checkHelp.status).toBe(0)
    expect(checkHelp.stdout).toContain('--config')
    expect(checkHelp.stdout).toContain('--no-probe')
  })

  it('model check --no-probe validates config offline without contacting the endpoint', async () => {
    const dir = createTempDataDir()
    try {
      const server = await startMockServer((req, res) => sendJson(res, 200, chatCompletion({ content: 'pong' })))
      try {
        const configPath = writeConfig(dir.path, 'live.json', {
          schema: 'antibody.policy.v1',
          profile: 'live',
          llm: { base_url: server.baseUrl, model: 'test-model', retries: 0, timeout_ms: 500 },
        })
        const result = await runCli(['model', 'check', '--config', configPath, '--no-probe'], {
          unset: ['ANTIBODY_LLM_API_KEY'],
        })
        expect(result.status, result.stderr).toBe(0)
        const parsed = JSON.parse(result.stdout) as Record<string, any>
        expect(parsed).toMatchObject({
          ok: true,
          mode: 'offline',
          profile: 'live',
          adapter: 'openai-compatible',
          model: 'test-model',
          endpoint_local: true,
          key_env: 'ANTIBODY_LLM_API_KEY',
          key_present: false,
        })
        expect(parsed.status).toMatchObject({ state: 'available', adapter: 'openai-compatible' })
        expect(server.requests).toHaveLength(0)
      } finally {
        await server.close()
      }
    } finally {
      dir.cleanup()
    }
  })

  it('model check probes a local endpoint, reports ok, and never prints the API key', async () => {
    const dir = createTempDataDir()
    const secret = 'cli-secret-key-123'
    const server = await startMockServer((req, res) => sendJson(res, 200, chatCompletion({ content: 'pong' })))
    try {
      const configPath = writeConfig(dir.path, 'live.json', {
        schema: 'antibody.policy.v1',
        profile: 'live',
        llm: { base_url: server.baseUrl, model: 'test-model', retries: 0, timeout_ms: 500 },
      })
      const result = await runCli(['model', 'check', '--config', configPath], {
        env: { ANTIBODY_LLM_API_KEY: secret },
      })
      expect(result.status, result.stderr).toBe(0)
      const parsed = JSON.parse(result.stdout) as Record<string, any>
      expect(parsed).toMatchObject({
        ok: true,
        adapter: 'openai-compatible',
        endpoint_local: true,
        key_present: true,
        check: { ok: true },
      })
      expect(parsed.status).toMatchObject({ state: 'available', requests: 1, failures: 0 })
      expect(result.stdout).not.toContain(secret)
      expect(result.stderr).not.toContain(secret)
      expect(server.requests).toHaveLength(1)
      expect(server.requests[0]!.url).toBe('/v1/chat/completions')
      expect(server.requests[0]!.headers.authorization).toBe(`Bearer ${secret}`)
    } finally {
      await server.close()
      dir.cleanup()
    }
  })

  it('model check fails with E_LLM_UNAVAILABLE on endpoint errors without leaking the key', async () => {
    const dir = createTempDataDir()
    const secret = 'cli-secret-key-456'
    const server = await startMockServer((req, res) => sendJson(res, 503, { error: `down for ${secret}` }))
    try {
      const configPath = writeConfig(dir.path, 'live.json', {
        schema: 'antibody.policy.v1',
        profile: 'live',
        llm: { base_url: server.baseUrl, model: 'test-model', retries: 0, timeout_ms: 500 },
      })
      const result = await runCli(['model', 'check', '--config', configPath], {
        env: { ANTIBODY_LLM_API_KEY: secret },
      })
      expect(result.status).toBe(1)
      const parsed = JSON.parse(result.stderr) as Record<string, any>
      expect(parsed.ok).toBe(false)
      expect(parsed.error.code).toBe('E_LLM_UNAVAILABLE')
      expect(result.stdout).not.toContain(secret)
      expect(result.stderr).not.toContain(secret)
      expect(parsed.error.details.status.state).toBe('degraded')
    } finally {
      await server.close()
      dir.cleanup()
    }
  })

  it('rejects unconfirmed external endpoints with E_ENDPOINT_INVALID for check and doctor', async () => {
    const dir = createTempDataDir()
    try {
      const configPath = writeConfig(dir.path, 'external.json', {
        schema: 'antibody.policy.v1',
        profile: 'live',
        llm: { base_url: 'https://api.example.com/v1', model: 'test-model' },
      })
      for (const subcommand of ['check', 'doctor']) {
        const result = await runCli(['model', subcommand, '--config', configPath])
        expect(result.status).toBe(1)
        const parsed = JSON.parse(result.stderr) as Record<string, any>
        expect(parsed.ok).toBe(false)
        expect(parsed.error.code).toBe('E_ENDPOINT_INVALID')
      }
    } finally {
      dir.cleanup()
    }
  })

  it('model doctor validates cassette configs offline and reports missing cassettes', async () => {
    const result = await runCli([
      'model',
      'doctor',
      '--config',
      'fixtures/configs/policy.replay.json',
      '--cassette',
      'fixtures/cassettes/attack-chain.cassette.json',
    ])
    expect(result.status, result.stderr).toBe(0)
    const parsed = JSON.parse(result.stdout) as Record<string, any>
    expect(parsed).toMatchObject({
      ok: true,
      adapter: 'cassette',
      profile: 'replay',
      check: null,
      issues: [],
    })
    expect(parsed.status).toMatchObject({ state: 'available', adapter: 'cassette' })

    const missing = await runCli(['model', 'doctor', '--config', 'fixtures/configs/policy.replay.json'])
    expect(missing.status).toBe(1)
    const failed = JSON.parse(missing.stderr) as Record<string, any>
    expect(failed.ok).toBe(false)
    expect(failed.error.code).toBe('E_CASSETTE_MISS')
    expect(failed.issues.map((issue: { code: string }) => issue.code)).toContain('E_CASSETTE_MISS')
  })

  it('model check accepts a loaded cassette and doctor --probe runs an endpoint probe', async () => {
    const cassetteCheck = await runCli([
      'model',
      'check',
      '--config',
      'fixtures/configs/policy.replay.json',
      '--cassette',
      'fixtures/cassettes/attack-chain.cassette.json',
    ])
    expect(cassetteCheck.status, cassetteCheck.stderr).toBe(0)
    const cassetteParsed = JSON.parse(cassetteCheck.stdout) as Record<string, any>
    expect(cassetteParsed).toMatchObject({ ok: true, adapter: 'cassette', check: { ok: true } })

    const dir = createTempDataDir()
    const server = await startMockServer((req, res) => sendJson(res, 200, chatCompletion({ content: 'pong' })))
    try {
      const configPath = writeConfig(dir.path, 'live.json', {
        schema: 'antibody.policy.v1',
        profile: 'live',
        llm: { base_url: server.baseUrl, model: 'test-model', retries: 0, timeout_ms: 500 },
      })
      const doctor = await runCli(['model', 'doctor', '--config', configPath, '--probe'])
      expect(doctor.status, doctor.stderr).toBe(0)
      const parsed = JSON.parse(doctor.stdout) as Record<string, any>
      expect(parsed).toMatchObject({ ok: true, check: { ok: true }, issues: [] })
      expect(server.requests).toHaveLength(1)
    } finally {
      await server.close()
      dir.cleanup()
    }
  })
})
