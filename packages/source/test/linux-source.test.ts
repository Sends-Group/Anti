import { spawn } from 'node:child_process'
import { chmodSync, existsSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  COLLECTOR_P1_DISABLED_REASON,
  SourceLinux,
  loadTraceFile,
  parseCollectorLine,
  type SourceLinuxOptions,
} from '@antibody/source'
import { createProfileContext } from '@antibody/control'
import { createTempDataDir } from '@antibody/testkit'
import type { AntibodyEvent } from '@antibody/core'

const ULIDS = [
  '01ARZ3NDEKTSV4RRFFQ69G5FA1',
  '01ARZ3NDEKTSV4RRFFQ69G5FA2',
  '01ARZ3NDEKTSV4RRFFQ69G5FA3',
]

function liveProcess(pid = 7001) {
  return {
    pid,
    ppid: 1,
    uid: 1000,
    exe: '/usr/bin/node',
    exe_sha256: '8f6560a532b845e630252f2759aded93319ae3c2fb2d9882ffea2e0287e012c7',
    argv: ['/usr/bin/node', '/srv/app/worker.js'],
    cwd: '/srv/app',
    start_time_ticks: 4321,
  }
}

function liveEvents(): AntibodyEvent[] {
  const base = {
    schema: 'antibody.event.v1' as const,
    source: 'live' as const,
    host: 'host-live-01',
    collector: 'collector-linux',
  }
  return [
    {
      ...base,
      event_id: ULIDS[0]!,
      ts: '2026-12-16T05:00:00.000Z',
      kind: 'process.exec',
      process: liveProcess(),
    } as AntibodyEvent,
    {
      ...base,
      event_id: ULIDS[1]!,
      ts: '2026-12-16T05:00:00.100Z',
      kind: 'file.access',
      process: liveProcess(),
      file: { path: '/var/log/worker.log', op: 'write', flags: ['O_WRONLY', 'O_CREAT'] },
    } as AntibodyEvent,
    {
      ...base,
      event_id: ULIDS[2]!,
      ts: '2026-12-16T05:00:00.200Z',
      kind: 'net.connect',
      process: liveProcess(),
      net: {
        proto: 'tcp',
        local: { ip: '10.0.0.10', port: 52144 },
        remote: { ip: '192.0.2.10', port: 443 },
        direction: 'outbound',
      },
    } as AntibodyEvent,
  ]
}

function liveMessages(events: AntibodyEvent[] = liveEvents()) {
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
    {
      schema: 'antibody.collector.v1',
      type: 'health',
      sources: events.map((event) => ({
        name: event.kind === 'process.exec' ? 'process' : event.kind === 'file.access' ? 'file' : 'net',
        state: 'available',
        reason: null,
        events_total: 1,
        events_lost: 0,
        last_event_at: event.ts,
      })),
    },
    { schema: 'antibody.collector.v1', type: 'lost', source: 'net', count: 2, reason: 'ringbuf backpressure' },
  ]
}

interface FakeScriptOptions {
  pidFile?: string
  stderr?: string
  rawLines?: string[]
  exitCode?: number
}

function writeFakeCollector(dir: string, messages: unknown[], options: FakeScriptOptions = {}): string {
  const scriptPath = join(dir, 'fake-collector.cjs')
  const lines = [
    ...messages.map((message) => JSON.stringify(message)),
    ...(options.rawLines ?? []),
  ]
  const source = `#!/usr/bin/env node
const fs = require('node:fs');
${options.pidFile ? `fs.appendFileSync(${JSON.stringify(options.pidFile)}, String(process.pid) + '\\n');` : ''}
${options.stderr ? `process.stderr.write(${JSON.stringify(options.stderr)});` : ''}
process.stdout.write(${JSON.stringify(`${lines.join('\n')}\n`)});
${
  options.exitCode !== undefined
    ? `process.exit(${options.exitCode});`
    : `const bye = () => process.exit(0);
process.on('SIGTERM', bye);
process.on('SIGINT', bye);
setInterval(() => {}, 1000);`
}
`
  writeFileSync(scriptPath, source, { mode: 0o755 })
  chmodSync(scriptPath, 0o755)
  return scriptPath
}

function writeBtf(dir: string): string {
  const path = join(dir, 'vmlinux.btf')
  writeFileSync(path, 'btf')
  return path
}

async function waitFor(check: () => boolean, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (check()) return
    await new Promise((resolve) => setTimeout(resolve, 15))
  }
  if (!check()) throw new Error('condition not met in time')
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

function linuxOptions(dir: string, script: string, btfPath: string, extra: Partial<SourceLinuxOptions> = {}): SourceLinuxOptions {
  return {
    dataDir: dir,
    binaryPath: script,
    fileCapture: 'all',
    // Inject capability bits explicitly: tests must not depend on the host
    // /proc/self/status (macOS has none; Linux CI runners are unprivileged).
    probe: {
      platform: 'linux',
      euid: 0,
      kernelRelease: '6.8.0-45-generic',
      btfPath,
      capEff: '000001ffffffffff',
    },
    restarts: { initialDelayMs: 10, maxDelayMs: 20, maxRestarts: 2 },
    helloTimeoutMs: 500,
    stopTimeoutMs: 500,
    ...extra,
  }
}

describe('SourceLinux sidecar lifecycle, protocol and recording (N10 / A1)', () => {
  it('ingests three P0 sources through the shared Normalizer, records a replayable trace, tracks lost events and cleans up the child', async () => {
    const dir = createTempDataDir()
    const replayDir = createTempDataDir()
    try {
      const btfPath = writeBtf(dir.path)
      const pidFile = join(dir.path, 'collector-pids.txt')
      const events = liveEvents()
      const script = writeFakeCollector(dir.path, liveMessages(events), {
        pidFile,
        stderr: 'fake collector starting\n',
      })
      const handle = await createProfileContext('live', { dataDir: dir.path })
      const { ctx } = handle
      const sourcesService = ctx.sources
      const source = new SourceLinux(linuxOptions(dir.path, script, btfPath))
      ctx.sources.registerSource(source)

      await source.start()
      await waitFor(() => source.health().find((s) => s.name === 'process')?.events_total === 1)

      const tracePath = join(dir.path, 'recorded.trace.ndjson')
      const ingestPromise = ctx.sources.ingestSource(source, { record: tracePath, mode: 'learn' })
      await waitFor(() => ctx.store.countEvents() >= 3)

      const healthBeforeStop = source.health()
      expect(healthBeforeStop.map((s) => s.name)).toEqual(['process', 'file', 'net', 'auth', 'persistence'])
      expect(healthBeforeStop.find((s) => s.name === 'process')).toMatchObject({
        state: 'available',
        events_total: 1,
        events_lost: 0,
        last_event_at: events[0]!.ts,
      })
      expect(healthBeforeStop.find((s) => s.name === 'file')).toMatchObject({
        state: 'available',
        events_total: 1,
      })
      expect(healthBeforeStop.find((s) => s.name === 'net')).toMatchObject({
        state: 'degraded',
        events_total: 1,
        events_lost: 2,
        reason: 'events_lost:2',
      })
      expect(healthBeforeStop.find((s) => s.name === 'auth')).toMatchObject({
        state: 'disabled',
        reason: COLLECTOR_P1_DISABLED_REASON,
      })
      expect(healthBeforeStop.find((s) => s.name === 'persistence')?.state).toBe('disabled')
      expect(source.pidNamespace).toBe('pid:[4026531836]')
      expect(source.collectorVersion).toBe('0.1.0-test')
      expect(source.capabilities()).toMatchObject({ process: true, file: true, net: true, auth: false, persistence: false })

      const pid = Number(readFileSync(pidFile, 'utf8').trim().split('\n')[0])
      expect(Number.isInteger(pid) && pid > 1).toBe(true)
      expect(isAlive(pid)).toBe(true)
      await source.stop()
      const summary = await ingestPromise

      expect(summary).toMatchObject({
        profile: 'live',
        events_seen: 3,
        events_inserted: 3,
        events_skipped: 0,
        events_lost: 2,
        recorded_to: tracePath,
      })
      await waitFor(() => !isAlive(pid))
      expect(isAlive(pid)).toBe(false)
      expect((statSync(join(dir.path, 'logs', 'collector.log')).mode & 0o777).toString(8)).toBe('600')
      const logText = readFileSync(join(dir.path, 'logs', 'collector.log'), 'utf8')
      expect(logText).toContain('spawned collector')
      expect(logText).toContain('fake collector starting')
      expect(logText).toContain('events lost source=net count=2')
      expect(logText).toContain('collector stopped')

      // Stored events are validated metadata only, preserving live ULID ids.
      const stored = ctx.store.queryEvents({ order: 'asc' }).events
      expect(stored.map((event) => event.event_id)).toEqual(ULIDS)
      expect(stored.map((event) => event.kind)).toEqual(['process.exec', 'file.access', 'net.connect'])
      expect(stored[1]!.file).toMatchObject({ path: '/var/log/worker.log', op: 'write', flags: ['O_WRONLY', 'O_CREAT'] })
      expect(stored[2]!.net).toMatchObject({ proto: 'tcp', remote: { ip: '192.0.2.10', port: 443 }, direction: 'outbound' })
      const serialized = JSON.stringify(stored)
      expect(serialized).not.toMatch(/"content"|"file_content"|"data"|"body"/i)

      // Recorded trace is `antibody.trace.v1` and replays through source-replay.
      const loaded = loadTraceFile(tracePath)
      expect(loaded.header).toMatchObject({ source: 'live', host: 'host-live-01', collector: 'collector-linux' })
      expect(loaded.events.map((event) => event.event_id)).toEqual(ULIDS)
      expect(loaded.events.map((event) => event.kind)).toEqual(['process.exec', 'file.access', 'net.connect'])
      expect(loaded.events[2]!.net?.remote).toEqual({ ip: '192.0.2.10', port: 443 })

      const replay = await createProfileContext('replay', { dataDir: replayDir.path })
      try {
        const replayed = await replay.ctx.sources.ingestTrace(tracePath, { mode: 'learn' })
        expect(replayed).toMatchObject({ events_seen: 3, events_inserted: 3 })
        const replayedEvents = replay.ctx.store.queryEvents({ order: 'asc' }).events
        expect(replayedEvents.map((event) => event.event_id)).toEqual(ULIDS)
        expect(replayedEvents.map((event) => event.kind)).toEqual(['process.exec', 'file.access', 'net.connect'])
        expect(replayedEvents[1]!.file).toEqual(stored[1]!.file)
        expect(replayedEvents[2]!.net).toEqual(stored[2]!.net)
      } finally {
        await replay.dispose()
      }

      await handle.dispose()
      expect(sourcesService.listHealth()).toEqual([])
    } finally {
      dir.cleanup()
      replayDir.cleanup()
    }
  })

  it('cleans up the sidecar via ctx.effect disposal without leaving an orphan process', async () => {
    const dir = createTempDataDir()
    try {
      const btfPath = writeBtf(dir.path)
      const pidFile = join(dir.path, 'collector-pid.txt')
      const script = writeFakeCollector(dir.path, liveMessages(liveEvents().slice(0, 1)), { pidFile })
      const handle = await createProfileContext('live', { dataDir: dir.path })
      const { ctx } = handle
      const sourcesService = ctx.sources
      const source = new SourceLinux(linuxOptions(dir.path, script, btfPath))
      ctx.sources.registerSource(source)
      await source.start()
      const ingest = ctx.sources.ingestSource(source, { mode: 'learn' }).catch(() => null)
      await waitFor(() => ctx.store.countEvents() >= 1)
      const pid = Number(readFileSync(pidFile, 'utf8').trim().split('\n')[0])
      expect(isAlive(pid)).toBe(true)

      await handle.dispose()
      await ingest
      await waitFor(() => !isAlive(pid))
      expect(isAlive(pid)).toBe(false)
      expect(sourcesService.listHealth()).toEqual([])
    } finally {
      dir.cleanup()
    }
  })

  it('restarts an unexpectedly exiting helper with bounded exponential backoff then marks sources unavailable', async () => {
    const dir = createTempDataDir()
    try {
      const btfPath = writeBtf(dir.path)
      const pidFile = join(dir.path, 'crash-pids.txt')
      const script = writeFakeCollector(dir.path, [], { pidFile, exitCode: 3 })
      const source = new SourceLinux(linuxOptions(dir.path, script, btfPath))
      await source.start()
      await waitFor(
        () =>
          source.health().find((s) => s.name === 'process')?.reason === 'collector_restart_exhausted:code:3',
        3000,
      )
      const health = source.health()
      expect(health.find((s) => s.name === 'process')).toMatchObject({
        state: 'unavailable',
        reason: 'collector_restart_exhausted:code:3',
      })
      expect(health.find((s) => s.name === 'file')?.state).toBe('unavailable')
      expect(health.find((s) => s.name === 'net')?.state).toBe('unavailable')
      const pids = readFileSync(pidFile, 'utf8').trim().split('\n').filter(Boolean)
      expect(pids).toHaveLength(3)
      const logText = readFileSync(join(dir.path, 'logs', 'collector.log'), 'utf8')
      expect(logText).toContain('restart scheduled in 10ms (attempt 1/2)')
      expect(logText).toContain('restart scheduled in 20ms (attempt 2/2)')
      expect(logText).toContain('collector restart budget exhausted')
      await source.stop()
    } finally {
      dir.cleanup()
    }
  })

  it('stays up and reports per-source unavailable reasons when ineligible (platform/log missing helper)', async () => {
    const dir = createTempDataDir()
    try {
      const btfPath = writeBtf(dir.path)
      const script = writeFakeCollector(dir.path, liveMessages([]))
      const unavailable = new SourceLinux(linuxOptions(dir.path, script, btfPath, { probe: { platform: 'darwin' } }))
      await unavailable.start()
      expect(unavailable.health().filter((s) => s.name !== 'auth' && s.name !== 'persistence')).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ name: 'process', state: 'unavailable', reason: 'platform_unsupported:darwin' }),
          expect.objectContaining({ name: 'file', state: 'unavailable', reason: 'platform_unsupported:darwin' }),
          expect.objectContaining({ name: 'net', state: 'unavailable', reason: 'platform_unsupported:darwin' }),
        ]),
      )
      expect(unavailable.capabilities()).toEqual({ process: false, file: false, net: false, auth: false, persistence: false })
      const beforeStop = await unavailable.nextBatch(10, 10)
      expect(beforeStop).toMatchObject({ events: [], lost: 0, eof: false })
      await unavailable.stop()
      expect(await unavailable.nextBatch(10, 10)).toMatchObject({ events: [], eof: true })

      const missing = new SourceLinux(
        linuxOptions(dir.path, join(dir.path, 'missing-helper'), btfPath),
      )
      await missing.start()
      expect(missing.health().find((s) => s.name === 'process')).toMatchObject({
        state: 'unavailable',
        reason: `collector_binary_missing:${join(dir.path, 'missing-helper')}`,
      })
      await missing.stop()
    } finally {
      dir.cleanup()
    }
  })

  it('degrades on Linux capability bits without spawning when capEff lacks CAP_BPF/CAP_PERFMON (portable macOS/Linux)', async () => {
    const dir = createTempDataDir()
    try {
      const btfPath = writeBtf(dir.path)
      const pidFile = join(dir.path, 'no-spawn-pids.txt')
      const script = writeFakeCollector(dir.path, liveMessages([]), { pidFile })
      // euid 0 with an unprivileged container CapEff mask (no CAP_BPF/CAP_PERFMON)
      // exercises the Linux privilege branch on macOS without touching host /proc.
      const source = new SourceLinux(
        linuxOptions(dir.path, script, btfPath, {
          probe: {
            platform: 'linux',
            euid: 0,
            kernelRelease: '6.8.0-45-generic',
            btfPath,
            capEff: '00000000a80425fb',
          },
        }),
      )
      expect(source.probeResult).toMatchObject({
        eligible: false,
        reason: 'missing_capability:CAP_BPF+CAP_PERFMON',
        privileges: {
          root: true,
          sufficient: false,
          missing: ['CAP_BPF', 'CAP_PERFMON'],
        },
      })
      await source.start()
      expect(source.health().filter((s) => s.name !== 'auth' && s.name !== 'persistence')).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            name: 'process',
            state: 'unavailable',
            reason: 'missing_capability:CAP_BPF+CAP_PERFMON',
          }),
          expect.objectContaining({
            name: 'file',
            state: 'unavailable',
            reason: 'missing_capability:CAP_BPF+CAP_PERFMON',
          }),
          expect.objectContaining({
            name: 'net',
            state: 'unavailable',
            reason: 'missing_capability:CAP_BPF+CAP_PERFMON',
          }),
        ]),
      )
      expect(source.capabilities()).toEqual({ process: false, file: false, net: false, auth: false, persistence: false })
      expect(existsSync(pidFile)).toBe(false)
      expect(source.health().find((s) => s.name === 'auth')).toMatchObject({
        state: 'disabled',
        reason: COLLECTOR_P1_DISABLED_REASON,
      })
      const logText = readFileSync(join(dir.path, 'logs', 'collector.log'), 'utf8')
      expect(logText).toContain('collector unavailable: missing_capability:CAP_BPF+CAP_PERFMON')
      expect(logText).not.toContain('spawned collector')
      await source.stop()
    } finally {
      dir.cleanup()
    }
  })

  it('degrades visibly on malformed protocol lines without crashing or dropping later valid events', async () => {
    const dir = createTempDataDir()
    try {
      const btfPath = writeBtf(dir.path)
      const events = liveEvents()
      const script = writeFakeCollector(dir.path, liveMessages(events), {
        rawLines: ['{"schema":"antibody.collector.v1","type":"event"', '{"schema":"antibody.collector.v1","type":"unknown"}'],
      })
      const source = new SourceLinux(linuxOptions(dir.path, script, btfPath))
      await source.start()
      const batch = await source.nextBatch(10, 1000)
      expect(batch.events.map((event) => event.event_id)).toEqual(ULIDS)
      expect(source.protocolErrorCount).toBe(2)
      expect(source.health().find((s) => s.name === 'process')).toMatchObject({
        state: 'degraded',
        reason: 'collector_protocol_error',
      })
      expect(parseCollectorLine('{"bad":true}')).toMatchObject({ ok: false })
      await source.stop()
    } finally {
      dir.cleanup()
    }
  })
})

describe('N14 collector child environment (L-3)', () => {
  it('spawns the native collector with a minimal env excluding LLM/API keys', async () => {
    const dir = createTempDataDir()
    const previousLlm = process.env.ANTIBODY_LLM_API_KEY
    const previousOpenai = process.env.OPENAI_API_KEY
    process.env.ANTIBODY_LLM_API_KEY = 'llm-secret-value'
    process.env.OPENAI_API_KEY = 'openai-secret-value'
    let capturedEnv: NodeJS.ProcessEnv | undefined
    let capturedArgs: readonly string[] | undefined
    const spawnImpl = ((bin: string, args: readonly string[], options: Parameters<typeof spawn>[2]) => {
      capturedEnv = (options as { env?: NodeJS.ProcessEnv } | undefined)?.env
      capturedArgs = args
      return spawn(bin, args as string[], options)
    }) as unknown as typeof spawn
    try {
      const btfPath = writeBtf(dir.path)
      const script = writeFakeCollector(dir.path, liveMessages())
      const source = new SourceLinux(
        linuxOptions(dir.path, script, btfPath, {
          spawnImpl,
          env: {
            CUSTOM_SAFE: '1',
            ANTIBODY_LLM_API_KEY: 'override-secret',
            OPENAI_API_KEY: 'override-openai',
          },
        }),
      )
      await source.start()
      await waitFor(() => source.collectorVersion === '0.1.0-test')
      expect(capturedEnv).toBeDefined()
      expect(capturedArgs).toBeDefined()
      expect(capturedEnv!.ANTIBODY_LLM_API_KEY).toBeUndefined()
      expect(capturedEnv!.OPENAI_API_KEY).toBeUndefined()
      expect(capturedEnv!.CUSTOM_SAFE).toBe('1')
      expect(JSON.stringify(capturedEnv)).not.toContain('secret')
      expect(capturedEnv!.PATH).toBe(process.env.PATH)
      await source.stop()
    } finally {
      if (previousLlm === undefined) delete process.env.ANTIBODY_LLM_API_KEY
      else process.env.ANTIBODY_LLM_API_KEY = previousLlm
      if (previousOpenai === undefined) delete process.env.OPENAI_API_KEY
      else process.env.OPENAI_API_KEY = previousOpenai
      dir.cleanup()
    }
  })
})
