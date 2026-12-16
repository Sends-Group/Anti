import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { statusSchema } from '@antibody/core'
import { createTempDataDir, fixturePath, repoRoot } from '@antibody/testkit'

const root = repoRoot()
const binTs = join(root, 'packages', 'cli', 'src', 'bin.ts')
const cassettePath = fixturePath('cassettes', 'attack-chain.cassette.json')
const promptV1 = readFileSync(join(root, 'prompts', 'triage-v1.md'), 'utf8')

interface CliResult {
  status: number | null
  stdout: string
  stderr: string
}

function runCli(args: string[]): CliResult {
  const result = spawnSync(process.execPath, ['--import', 'tsx', binTs, ...args], {
    cwd: root,
    encoding: 'utf8',
  })
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' }
}

function parseStdout<T = Record<string, any>>(result: CliResult): T {
  expect(result.status, `${result.stderr}\n${result.stdout}`).toBe(0)
  return JSON.parse(result.stdout) as T
}

function parseStderrCode(result: CliResult): string {
  const parsed = JSON.parse(result.stderr) as { ok: false; error: { code: string; message: string } }
  expect(parsed.ok).toBe(false)
  return parsed.error.code
}

interface RunningAgent {
  child: ChildProcess
  dir: string
  ready: Record<string, any>
  stderr: () => string
  stop: () => Promise<{ code: number | null; signal: NodeJS.Signals | null }>
}

const agents: RunningAgent[] = []
const dirs: Array<{ path: string; cleanup(): void }> = []

function tempDir() {
  const dir = createTempDataDir()
  dirs.push(dir)
  return dir
}

afterEach(async () => {
  for (const agent of agents.splice(0).reverse()) {
    if (agent.child.exitCode === null && agent.child.signalCode === null) {
      agent.child.kill('SIGKILL')
      await new Promise<void>((resolveExit) => agent.child.once('exit', () => resolveExit()))
    }
  }
  for (const dir of dirs.splice(0)) dir.cleanup()
})

async function startAgentCli(dir: string, extraArgs: string[] = []): Promise<RunningAgent> {
  const child = spawn(
    process.execPath,
    [
      '--import',
      'tsx',
      binTs,
      'agent',
      'run',
      '--profile',
      'replay',
      '--data-dir',
      dir,
      ...extraArgs,
    ],
    { cwd: root, stdio: ['ignore', 'pipe', 'pipe'] },
  )
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (chunk) => {
    stdout += chunk.toString('utf8')
  })
  child.stderr?.on('data', (chunk) => {
    stderr += chunk.toString('utf8')
  })
  const ready = await new Promise<Record<string, any>>((resolveReady, rejectReady) => {
    const timer = setTimeout(() => {
      rejectReady(new Error(`agent did not become ready in time; stdout=${stdout} stderr=${stderr}`))
    }, 15_000)
    let parsedReady = false
    const check = () => {
      const trimmed = stdout.trim()
      if (!parsedReady && trimmed.startsWith('{') && trimmed.endsWith('}')) {
        try {
          const parsed = JSON.parse(trimmed) as Record<string, any>
          parsedReady = true
          clearTimeout(timer)
          child.stdout?.off('data', check)
          resolveReady(parsed)
          return
        } catch {
          // JSON not complete yet
        }
      }
      if (child.exitCode !== null && !parsedReady) {
        clearTimeout(timer)
        rejectReady(new Error(`agent exited early with ${child.exitCode}; stdout=${stdout} stderr=${stderr}`))
      }
    }
    child.stdout?.on('data', check)
    child.once('exit', () => check())
    check()
  })
  const agent: RunningAgent = {
    child,
    dir,
    ready,
    stderr: () => stderr,
    stop: () =>
      new Promise((resolveExit) => {
        if (child.exitCode !== null || child.signalCode !== null) {
          resolveExit({ code: child.exitCode, signal: child.signalCode })
          return
        }
        child.once('exit', (code, signal) => resolveExit({ code, signal }))
        child.kill('SIGTERM')
      }),
  }
  agents.push(agent)
  return agent
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

describe('CLI resident runtime (N9)', () => {
  it('A6/A9: agent run + status/mode/response-mode/policy/config/tools/prompts, atomic reload and graceful SIGTERM', async () => {
    const dir = tempDir()
    const agent = await startAgentCli(dir.path, ['--cassette', cassettePath])
    expect(agent.ready).toMatchObject({ ok: true, agent: 'running', profile: 'replay' })
    expect(existsSync(join(dir.path, 'run', 'agent.sock'))).toBe(true)
    expect(statSync(join(dir.path, 'run')).mode & 0o777).toBe(0o700)
    expect(statSync(join(dir.path, 'run', 'agent.sock')).mode & 0o777).toBe(0o600)

    const status = parseStdout(runCli(['status', '--json', '--data-dir', dir.path]))
    expect(status.ok).toBe(true)
    const parsedStatus = statusSchema.parse(status)
    expect(parsedStatus.agent).toMatchObject({ state: 'running', profile: 'replay', data_dir: dir.path })
    expect(parsedStatus.mode).toBe('detect')
    expect(parsedStatus.response_mode).toBe('notify')
    expect(parsedStatus.degraded).toBe(false)

    expect(parseStdout(runCli(['mode', 'set', 'learn', '--data-dir', dir.path]))).toMatchObject({
      ok: true,
      mode: 'learn',
    })
    expect(parseStdout(runCli(['mode', 'get', '--data-dir', dir.path]))).toMatchObject({ ok: true, mode: 'learn' })

    const unconfirmed = runCli(['response-mode', 'set', 'block', '--data-dir', dir.path])
    expect(unconfirmed.status).toBe(1)
    expect(parseStderrCode(unconfirmed)).toBe('E_POLICY_INVALID')
    const blocked = parseStdout(
      runCli(['response-mode', 'set', 'block', '--confirm', '--data-dir', dir.path]),
    )
    expect(blocked).toMatchObject({ ok: true, response_mode: 'block', block: { enabled: true, confirmed: true } })
    expect(parseStdout(runCli(['response-mode', 'get', '--data-dir', dir.path]))).toMatchObject({
      ok: true,
      response_mode: 'block',
    })

    const policy = parseStdout(runCli(['policy', 'set', '--mode', 'detect', '--block-min-confidence', '0.9', '--confirm', '--data-dir', dir.path]))
    expect(policy).toMatchObject({
      ok: true,
      mode: 'detect',
      response_mode: 'block',
      policy: { mode: 'detect', response_mode: 'block', block: { min_confidence: 0.9, enabled: true, confirmed: true } },
    })
    const policyGet = parseStdout(runCli(['policy', 'get', '--data-dir', dir.path]))
    expect(policyGet).toMatchObject({ ok: true, policy: { mode: 'detect' } })

    const prompts = parseStdout(runCli(['prompts', 'list', '--data-dir', dir.path]))
    expect(prompts.prompt_version).toBe('triage-v1')
    expect(prompts.prompts.map((entry: any) => entry.version)).toContain('triage-v1')
    const toolList = parseStdout(runCli(['tools', 'list', '--data-dir', dir.path]))
    expect(toolList.tools.map((tool: any) => tool.name)).toContain('get_case')
    expect(toolList.tools.find((tool: any) => tool.name === 'get_case').enabled).toBe(true)

    // Invalid config reload: whole package rejected, old snapshot kept, error visible, rejected event recorded.
    mkdirSync(join(dir.path, 'config'), { recursive: true, mode: 0o700 })
    writeFileSync(
      join(dir.path, 'config', 'policy.json'),
      JSON.stringify({ profile: 'replay', prompt_version: 'triage-missing', mode: 'learn' }),
    )
    const badReload = runCli(['config', 'reload', '--data-dir', dir.path])
    expect(badReload.status).toBe(1)
    expect(parseStderrCode(badReload)).toBe('E_CONFIG_INVALID')
    const degradedStatus = parseStdout(runCli(['status', '--json', '--data-dir', dir.path]))
    expect(degradedStatus).toMatchObject({ degraded: true, mode: 'detect', llm: { prompt_version: 'triage-v1' } })
    expect(degradedStatus.policy.last_error).toContain('E_CONFIG_INVALID')
    const events = parseStdout(runCli(['config', 'events', '--data-dir', dir.path]))
    expect(events.events[0]).toMatchObject({ status: 'rejected', kind: 'config.reload' })
    expect(events.events[0].error).toContain('triage-missing')

    // Valid config reload changes prompt version and clears last_error.
    mkdirSync(join(dir.path, 'prompts'), { recursive: true, mode: 0o700 })
    writeFileSync(join(dir.path, 'prompts', 'triage-v2.md'), `${promptV1}\n<!-- v2 -->\n`)
    writeFileSync(
      join(dir.path, 'config', 'policy.json'),
      JSON.stringify({
        profile: 'replay',
        prompt_version: 'triage-v2',
        mode: 'detect',
        response_mode: 'notify',
        block: { enabled: false, confirmed: false, min_severity: 'high', min_confidence: 0.8 },
      }),
    )
    const reloaded = parseStdout(runCli(['config', 'reload', '--data-dir', dir.path]))
    expect(reloaded).toMatchObject({ ok: true, prompt_version: 'triage-v2', mode: 'detect', response_mode: 'notify' })
    const healthy = parseStdout(runCli(['status', '--json', '--data-dir', dir.path]))
    expect(healthy).toMatchObject({
      degraded: false,
      policy: { last_error: null },
      llm: { prompt_version: 'triage-v2' },
    })

    const doctor = runCli(['doctor', '--strict', '--data-dir', dir.path])
    expect(doctor.status, doctor.stderr).toBe(0)
    const doctorParsed = JSON.parse(doctor.stdout)
    expect(doctorParsed).toMatchObject({ ok: true, degraded: false, profile: 'replay' })
    expect(doctorParsed.status.schema).toBe('antibody.status.v1')

    // SIGTERM graceful shutdown: exit 0, socket removed, health.json stopped snapshot.
    const exited = await agent.stop()
    expect(exited.code).toBe(0)
    expect(existsSync(join(dir.path, 'run', 'agent.sock'))).toBe(false)
    const health = JSON.parse(readFileSync(join(dir.path, 'health.json'), 'utf8'))
    expect(statusSchema.safeParse(health).success).toBe(true)
    expect(health).toMatchObject({
      schema: 'antibody.status.v1',
      agent: { state: 'stopped', pid: null },
      mode: 'detect',
      response_mode: 'notify',
      llm: { prompt_version: 'triage-v2' },
    })

    // Read-only commands still work offline after the agent stopped.
    const offlineStatus = parseStdout(runCli(['status', '--json', '--data-dir', dir.path]))
    expect(offlineStatus.ok).toBe(true)
    expect(statusSchema.parse(offlineStatus).agent.state).toBe('stopped')
    expect(parseStdout(runCli(['mode', 'get', '--data-dir', dir.path]))).toMatchObject({ mode: 'detect', offline: true })
    expect(parseStdout(runCli(['prompts', 'list', '--data-dir', dir.path])).prompts.length).toBeGreaterThanOrEqual(1)
  })

  it('A7/A9: degraded agent makes doctor --strict exit 2; without an agent writes return E_NO_AGENT', async () => {
    const dir = tempDir()
    // No agent: read-only commands work, write commands return E_NO_AGENT.
    const offlineStatus = parseStdout(runCli(['status', '--json', '--data-dir', dir.path]))
    expect(statusSchema.safeParse(offlineStatus).success).toBe(true)
    expect(offlineStatus.agent.state).toBe('stopped')
    expect(parseStdout(runCli(['events', 'list', '--data-dir', dir.path])).total).toBe(0)
    for (const args of [
      ['mode', 'set', 'detect', '--data-dir', dir.path],
      ['response-mode', 'set', 'notify', '--data-dir', dir.path],
      ['config', 'reload', '--data-dir', dir.path],
      ['agent', 'shutdown', '--data-dir', dir.path],
    ]) {
      const result = runCli(args)
      expect(result.status, result.stderr).toBe(1)
      expect(parseStderrCode(result)).toBe('E_NO_AGENT')
    }

    // Agent started without a cassette: LLM adapter is degraded -> status.degraded and doctor --strict exit 2.
    const agent = await startAgentCli(dir.path)
    const status = parseStdout(runCli(['status', '--json', '--data-dir', dir.path]))
    expect(status).toMatchObject({
      degraded: true,
      llm: { state: 'degraded', reason: 'cassette_not_loaded' },
    })
    expect(status.degraded_reasons.join('\n')).toContain('llm:degraded:cassette_not_loaded')
    const doctor = runCli(['doctor', '--strict', '--data-dir', dir.path])
    expect(doctor.status).toBe(2)
    const doctorParsed = JSON.parse(doctor.stdout)
    expect(doctorParsed).toMatchObject({ ok: false, degraded: true })
    expect(doctorParsed.reasons.join('\n')).toContain('llm:degraded:cassette_not_loaded')
    expect(doctorParsed.checks.find((check: any) => check.name === 'llm')).toMatchObject({
      state: 'degraded',
      reason: 'cassette_not_loaded',
    })

    // Graceful shutdown via CLI agent shutdown.
    const shutdown = parseStdout(runCli(['agent', 'shutdown', '--data-dir', dir.path]))
    expect(shutdown).toMatchObject({ ok: true, state: 'stopping' })
    const exited = await new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolveExit) => {
      if (agent.child.exitCode !== null || agent.child.signalCode !== null) {
        resolveExit({ code: agent.child.exitCode, signal: agent.child.signalCode })
        return
      }
      agent.child.once('exit', (code, signal) => resolveExit({ code, signal }))
    })
    expect(exited.code).toBe(0)
    expect(existsSync(join(dir.path, 'run', 'agent.sock'))).toBe(false)
    // Wait briefly for the socket file cleanup to settle.
    for (let i = 0; i < 20 && existsSync(join(dir.path, 'run', 'agent.sock')); i += 1) await sleep(25)
    expect(existsSync(join(dir.path, 'run', 'agent.sock'))).toBe(false)
  })
})
