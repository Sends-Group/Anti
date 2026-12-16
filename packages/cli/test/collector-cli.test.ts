import { spawn, spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { statusSchema } from '@antibody/core'
import { createTempDataDir, repoRoot } from '@antibody/testkit'

const root = repoRoot()
const binTs = join(root, 'packages', 'cli', 'src', 'bin.ts')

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

const agents: Array<{ child: ReturnType<typeof spawn>; dir: ReturnType<typeof createTempDataDir> }> = []
const dirs: Array<ReturnType<typeof createTempDataDir>> = []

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

async function startLiveAgent(dir: string, extraArgs: string[] = []): Promise<{ ready: any; stop: () => Promise<number | null> }> {
  const child = spawn(
    process.execPath,
    ['--import', 'tsx', binTs, 'agent', 'run', '--profile', 'live', '--data-dir', dir, ...extraArgs],
    { cwd: root, stdio: ['ignore', 'pipe', 'pipe'] },
  )
  agents.push({ child, dir: tempDir() })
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
      rejectReady(new Error(`live agent not ready; stdout=${stdout} stderr=${stderr}`))
    }, 15_000)
    const check = () => {
      const trimmed = stdout.trim()
      if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
        try {
          const parsed = JSON.parse(trimmed) as Record<string, any>
          clearTimeout(timer)
          resolveReady(parsed)
        } catch {
          // wait for complete JSON
        }
      }
    }
    child.stdout?.on('data', check)
    child.once('exit', () => {
      clearTimeout(timer)
      rejectReady(new Error(`live agent exited early; stdout=${stdout} stderr=${stderr}`))
    })
    check()
  })
  return {
    ready,
    stop: () =>
      new Promise<number | null>((resolveExit) => {
        if (child.exitCode !== null) {
          resolveExit(child.exitCode)
          return
        }
        child.once('exit', (code) => resolveExit(code))
        child.kill('SIGTERM')
      }),
  }
}

describe('collector CLI diagnostics and live degradation (N10 / A1)', () => {
  it('collector probe reports per-source states, reasons, BTF/kernel/caps facts and disabled P1 placeholders', () => {
    const dir = tempDir()
    const missing = join(dir.path, 'missing-helper')
    const result = runCli(['collector', 'probe', '--data-dir', dir.path, '--collector-bin', missing])
    const probe = parseStdout(result)
    expect(probe).toMatchObject({
      ok: true,
      degraded: true,
      eligible: false,
      platform: process.platform,
      binary_path: missing,
    })
    expect(probe.reason).toEqual(expect.any(String))
    expect(probe.binary).toMatchObject({ path: missing, present: false, executable: false })
    expect(probe.sources.map((s: any) => s.name)).toEqual(['process', 'file', 'net', 'auth', 'persistence'])
    for (const name of ['process', 'file', 'net']) {
      const source = probe.sources.find((s: any) => s.name === name)
      expect(source.state).toBe('unavailable')
      expect(source.reason).toBe(probe.reason)
    }
    expect(probe.sources.find((s: any) => s.name === 'auth')).toMatchObject({
      state: 'disabled',
      reason: 'P1 reserved (disabled in V1)',
    })
    expect(probe.sources.find((s: any) => s.name === 'persistence')?.state).toBe('disabled')
  })

  it('agent run --profile live stays up when the collector is unavailable; status/doctor expose reasons and strict exits 2', async () => {
    const dir = tempDir()
    const missing = join(dir.path, 'missing-helper')
    const agent = await startLiveAgent(dir.path, ['--collector-bin', missing])
    expect(agent.ready).toMatchObject({ ok: true, agent: 'running', profile: 'live', data_dir: dir.path })

    const status = parseStdout(runCli(['status', '--json', '--data-dir', dir.path]))
    expect(statusSchema.safeParse(status).success).toBe(true)
    expect(status.degraded).toBe(true)
    expect(status.sources.map((s: any) => s.name)).toEqual(['process', 'file', 'net', 'auth', 'persistence'])
    for (const name of ['process', 'file', 'net']) {
      expect(status.sources.find((s: any) => s.name === name).state).toBe('unavailable')
    }
    expect(status.degraded_reasons.join('\n')).toContain('source:process:unavailable:')

    const doctor = runCli(['doctor', '--strict', '--data-dir', dir.path])
    expect(doctor.status).toBe(2)
    const doctorParsed = JSON.parse(doctor.stdout)
    expect(doctorParsed.degraded).toBe(true)
    expect(doctorParsed.reasons.join('\n')).toContain('source:process:unavailable:')
    expect(doctorParsed.checks.map((c: any) => c.name)).toEqual(
      expect.arrayContaining(['source:process', 'source:file', 'source:net', 'source:auth', 'source:persistence']),
    )

    const code = await agent.stop()
    expect(code).toBe(0)
    expect(existsSync(join(dir.path, 'run', 'agent.sock'))).toBe(false)
    const health = JSON.parse(readFileSync(join(dir.path, 'health.json'), 'utf8'))
    expect(statusSchema.safeParse(health).success).toBe(true)
    expect(health.agent.state).toBe('stopped')
    expect(health.sources.find((s: any) => s.name === 'process').state).toBe('unavailable')
    expect(readFileSync(join(dir.path, 'logs', 'collector.log'), 'utf8')).toContain('collector unavailable:')
  })

  it('collector capture records a replayable trace file header even when the collector is unavailable', () => {
    const dir = tempDir()
    const record = join(dir.path, 'captured.trace.ndjson')
    const result = runCli([
      'collector',
      'capture',
      '--record',
      record,
      '--duration-ms',
      '10',
      '--data-dir',
      join(dir.path, 'data'),
      '--collector-bin',
      join(dir.path, 'missing-helper'),
    ])
    const summary = parseStdout(result)
    expect(summary).toMatchObject({
      ok: true,
      profile: 'live',
      events_seen: 0,
      events_inserted: 0,
      degraded: true,
      recorded_to: record,
    })
    expect(summary.sources.find((s: any) => s.name === 'process').state).toBe('unavailable')
    expect(summary.probe.eligible).toBe(false)
    expect(existsSync(record)).toBe(true)
    const lines = readFileSync(record, 'utf8').trim().split('\n')
    expect(JSON.parse(lines[0]!)).toMatchObject({ schema: 'antibody.trace.v1', source: 'live' })

    const help = runCli(['--help'])
    expect(help.status).toBe(0)
    expect(help.stdout).toContain('collector')
  })
})
