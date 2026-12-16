import { chmodSync, existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { statusSchema } from '@antibody/core'
import { loadTraceFile } from '@antibody/source'
import { startAgentRuntime, type AgentRuntime } from '@antibody/control'
import { createTempDataDir } from '@antibody/testkit'

const ULIDS = [
  '01ARZ3NDEKTSV4RRFFQ69G5FA1',
  '01ARZ3NDEKTSV4RRFFQ69G5FA2',
  '01ARZ3NDEKTSV4RRFFQ69G5FA3',
]

const runtimes: AgentRuntime[] = []
const dirs: Array<{ path: string; cleanup(): void }> = []

function tempDir() {
  const dir = createTempDataDir()
  dirs.push(dir)
  return dir
}

afterEach(async () => {
  for (const runtime of runtimes.splice(0).reverse()) await runtime.stop().catch(() => undefined)
  for (const dir of dirs.splice(0)) dir.cleanup()
})

function liveMessages() {
  const proc = {
    pid: 7100,
    ppid: 1,
    uid: 1000,
    exe: '/usr/bin/node',
    exe_sha256: '8f6560a532b845e630252f2759aded93319ae3c2fb2d9882ffea2e0287e012c7',
    argv: ['/usr/bin/node', '/srv/app/worker.js'],
    cwd: '/srv/app',
    start_time_ticks: 4321,
  }
  const base = { schema: 'antibody.event.v1', source: 'live', host: 'host-live-01', collector: 'collector-linux' }
  const events = [
    { ...base, event_id: ULIDS[0], ts: '2026-12-16T05:00:00.000Z', kind: 'process.exec', process: proc },
    {
      ...base,
      event_id: ULIDS[1],
      ts: '2026-12-16T05:00:00.100Z',
      kind: 'file.access',
      process: proc,
      file: { path: '/var/log/worker.log', op: 'write', flags: ['O_WRONLY'] },
    },
    {
      ...base,
      event_id: ULIDS[2],
      ts: '2026-12-16T05:00:00.200Z',
      kind: 'net.connect',
      process: proc,
      net: { proto: 'tcp', local: { ip: '10.0.0.10', port: 52144 }, remote: { ip: '192.0.2.10', port: 443 }, direction: 'outbound' },
    },
  ]
  return [
    {
      schema: 'antibody.collector.v1',
      type: 'hello',
      collector_version: '0.1.0-test',
      host: 'host-live-01',
      capabilities: { process: true, file: true, net: true, auth: false, persistence: false },
      pid_namespace: 'pid:[4026531836]',
    },
    ...events.map((event) => ({ schema: 'antibody.collector.v1', type: 'event', event })),
    { schema: 'antibody.collector.v1', type: 'lost', source: 'net', count: 2, reason: 'ringbuf backpressure' },
  ]
}

function writeFakeCollector(dir: string, pidFile: string): string {
  const scriptPath = join(dir, 'fake-collector.cjs')
  const lines = liveMessages().map((m) => JSON.stringify(m)).join('\n')
  writeFileSync(
    scriptPath,
    `#!/usr/bin/env node
const fs = require('node:fs');
fs.appendFileSync(${JSON.stringify(pidFile)}, String(process.pid) + '\\n');
process.stderr.write('fake live collector stderr\\n');
process.stdout.write(${JSON.stringify(`${lines}\n`)});
const bye = () => process.exit(0);
process.on('SIGTERM', bye);
setInterval(() => {}, 1000);
`,
    { mode: 0o755 },
  )
  chmodSync(scriptPath, 0o755)
  return scriptPath
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

async function waitFor(check: () => boolean, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (check()) return
    await new Promise((resolve) => setTimeout(resolve, 15))
  }
  if (!check()) throw new Error('condition not met in time')
}

describe('live profile runtime integration (N10)', () => {
  it('spawns source-linux, aggregates status sources/lost counters and records a replayable trace on shutdown', async () => {
    const dir = tempDir()
    const btfPath = join(dir.path, 'vmlinux.btf')
    writeFileSync(btfPath, 'btf')
    const pidFile = join(dir.path, 'collector-pids.txt')
    const script = writeFakeCollector(dir.path, pidFile)
    const tracePath = join(dir.path, 'live-recorded.trace.ndjson')

    const runtime = await startAgentRuntime({
      profile: 'live',
      dataDir: dir.path,
      mode: 'learn',
      record: tracePath,
      liveSourceOptions: {
        binaryPath: script,
        fileCapture: 'all',
        probe: {
          platform: 'linux',
          euid: 0,
          kernelRelease: '6.8.0-45-generic',
          btfPath,
          capEff: '000001ffffffffff',
        },
        restarts: { initialDelayMs: 10, maxDelayMs: 20, maxRestarts: 2 },
        helloTimeoutMs: 1000,
        stopTimeoutMs: 500,
      },
    })
    runtimes.push(runtime)

    await waitFor(() => runtime.ctx.store.countEvents() >= 3)
    const status = await runtime.status()
    expect(statusSchema.safeParse(status).success).toBe(true)
    expect(status.degraded).toBe(true)
    expect(status.degraded_reasons.join('\n')).toContain('source:net:degraded:events_lost:2')
    expect(status.sources.find((s) => s.name === 'process')).toMatchObject({
      state: 'available',
      events_total: 1,
      events_lost: 0,
    })
    expect(status.sources.find((s) => s.name === 'file')).toMatchObject({ state: 'available', events_total: 1 })
    expect(status.sources.find((s) => s.name === 'net')).toMatchObject({
      state: 'degraded',
      events_total: 1,
      events_lost: 2,
    })
    expect(status.sources.find((s) => s.name === 'auth')?.state).toBe('disabled')
    expect(status.sources.find((s) => s.name === 'persistence')?.state).toBe('disabled')

    const pid = Number(readFileSync(pidFile, 'utf8').trim().split('\n')[0])
    expect(isAlive(pid)).toBe(true)
    await runtime.stop()
    await waitFor(() => !isAlive(pid))
    expect(isAlive(pid)).toBe(false)
    expect(existsSync(runtime.socketPath)).toBe(false)

    const loaded = loadTraceFile(tracePath)
    expect(loaded.header).toMatchObject({ source: 'live', host: 'host-live-01', collector: 'collector-linux' })
    expect(loaded.events.map((event) => event.event_id)).toEqual(ULIDS)
    expect(loaded.events.map((event) => event.kind)).toEqual(['process.exec', 'file.access', 'net.connect'])
    expect(JSON.stringify(loaded.events)).not.toMatch(/"content"|"file_content"|"body"/i)
    const logText = readFileSync(join(dir.path, 'logs', 'collector.log'), 'utf8')
    expect(logText).toContain('fake live collector stderr')
  })

  it('stays running and reports unavailable per-source reasons when the collector is ineligible', async () => {
    const dir = tempDir()
    const btfPath = join(dir.path, 'vmlinux.btf')
    writeFileSync(btfPath, 'btf')
    const runtime = await startAgentRuntime({
      profile: 'live',
      dataDir: dir.path,
      liveSourceOptions: {
        binaryPath: join(dir.path, 'missing-helper'),
        probe: {
          platform: 'linux',
          euid: 0,
          kernelRelease: '6.8.0-45-generic',
          btfPath,
          capEff: '000001ffffffffff',
        },
      },
    })
    runtimes.push(runtime)

    const status = await runtime.status()
    expect(statusSchema.safeParse(status).success).toBe(true)
    expect(status.degraded).toBe(true)
    for (const name of ['process', 'file', 'net']) {
      expect(status.sources.find((s) => s.name === name)).toMatchObject({
        state: 'unavailable',
        reason: `collector_binary_missing:${join(dir.path, 'missing-helper')}`,
      })
    }
    expect(status.degraded_reasons.join('\n')).toContain(`source:process:unavailable:collector_binary_missing:`)
    const doctor = await runtime.ctx.control.doctor()
    expect(doctor.degraded).toBe(true)
    expect(doctor.reasons.join('\n')).toContain('source:process:unavailable:collector_binary_missing:')
    await runtime.stop()
    expect(existsSync(runtime.socketPath)).toBe(false)
    const logText = readFileSync(join(dir.path, 'logs', 'collector.log'), 'utf8')
    expect(logText).toContain('collector unavailable: collector_binary_missing:')
  })
})
