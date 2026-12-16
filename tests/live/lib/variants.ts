import { createHash, randomBytes } from 'node:crypto'

function sha256Hex(input: string): string {
  return createHash('sha256').update(input).digest('hex')
}

function makeReplayEventId(traceSha8: string, seq: number): string {
  return `ev_${traceSha8}_${String(seq).padStart(8, '0')}`
}

/**
 * Runtime holdout variant generator for R3 (reasoning validity).
 *
 * The generated process names, paths, user names, hashes, trace ids and
 * TEST-NET (RFC 5737, 203.0.113.0/24) addresses only exist in memory/temp
 * files for the duration of a live run. They are never written to prompts,
 * rules or repository fixtures; the caller scans static repository content
 * against `tokens` to prove it.
 */

export interface VariantOptions {
  /** Optional deterministic seed for reproducing a run (not persisted unless supplied by caller). */
  seed?: string
}

export interface VariantEvent {
  schema: 'antibody.event.v1'
  event_id: string
  ts: string
  source: 'replay'
  host: string
  collector: 'replay'
  kind: 'process.exec' | 'file.access' | 'net.connect'
  process: {
    pid: number
    ppid: number
    uid: number
    exe: string
    exe_sha256: string
    argv: string[]
    cwd: string
    start_time_ticks: number
  }
  file?: { path: string; op: 'open' | 'read' | 'write'; flags?: string[]; size?: number }
  net?: {
    proto: 'tcp' | 'udp'
    local: { ip: string; port: number }
    remote: { ip: string; port: number }
    direction: 'outbound' | 'inbound'
  }
  trace: { trace_id: string; seq: number }
}

export interface TraceBundle {
  traceId: string
  host: string
  header: {
    schema: 'antibody.trace.v1'
    trace_id: string
    host: string
    collector: 'replay'
    source: 'replay'
    created_at: string
    labels: Record<string, string>
  }
  events: VariantEvent[]
}

export interface HoldoutVariants {
  seed: string
  mode: 'seeded' | 'random'
  attack: {
    trace: TraceBundle
  }
  benign: {
    baselineTrace: TraceBundle
    detectTrace: TraceBundle
  }
  /** Random generated tokens that must not appear in prompts/rules/fixtures. */
  tokens: string[]
  summary: {
    attack: {
      traceId: string
      exe: string
      processName: string
      filePath: string
      remoteIp: string
      remotePort: number
    }
    benign: {
      baselineTraceId: string
      detectTraceId: string
      exe: string
      toolName: string
      filePath: string
      remoteIp: string
      remotePort: number
    }
  }
}

class Rng {
  private counter = 0
  private readonly seeded: boolean
  private seedMaterial: string

  constructor(seed?: string) {
    if (seed !== undefined && seed.length > 0) {
      this.seeded = true
      this.seedMaterial = seed
    } else {
      this.seeded = false
      this.seedMaterial = ''
    }
  }

  bytes(length: number): Buffer {
    if (!this.seeded) return randomBytes(length)
    const chunks: Buffer[] = []
    let total = 0
    while (total < length) {
      const digest = createHash('sha256').update(`${this.seedMaterial}:${this.counter++}`).digest()
      chunks.push(digest)
      total += digest.length
    }
    return Buffer.concat(chunks).subarray(0, length)
  }

  hex(length: number): string {
    return this.bytes(Math.ceil(length / 2)).toString('hex').slice(0, length)
  }

  int(min: number, maxInclusive: number): number {
    const span = maxInclusive - min + 1
    const value = this.bytes(4).readUInt32BE(0)
    return min + (value % span)
  }

  pick<T>(items: readonly T[]): T {
    return items[this.int(0, items.length - 1)]!
  }
}

function testNetIp(rng: Rng): string {
  return `203.0.113.${rng.int(1, 254)}`
}

function makeProcess(input: {
  pid: number
  ppid: number
  exe: string
  exeSha: string
  argv: string[]
  cwd: string
  startTicks: number
}) {
  return {
    pid: input.pid,
    ppid: input.ppid,
    uid: 1000,
    exe: input.exe,
    exe_sha256: input.exeSha,
    argv: input.argv,
    cwd: input.cwd,
    start_time_ticks: input.startTicks,
  }
}

function makeEvent(input: {
  traceId: string
  host: string
  seq: number
  ts: string
  kind: VariantEvent['kind']
  process: VariantEvent['process']
  file?: VariantEvent['file']
  net?: VariantEvent['net']
}): VariantEvent {
  return {
    schema: 'antibody.event.v1',
    event_id: makeReplayEventId(sha256Hex(input.traceId).slice(0, 8), input.seq),
    ts: input.ts,
    source: 'replay',
    host: input.host,
    collector: 'replay',
    kind: input.kind,
    process: input.process,
    ...(input.file !== undefined ? { file: input.file } : {}),
    ...(input.net !== undefined ? { net: input.net } : {}),
    trace: { trace_id: input.traceId, seq: input.seq },
  }
}

function makeBundle(input: {
  traceId: string
  host: string
  created_at: string
  labels: Record<string, string>
  events: VariantEvent[]
}): TraceBundle {
  return {
    traceId: input.traceId,
    host: input.host,
    header: {
      schema: 'antibody.trace.v1',
      trace_id: input.traceId,
      host: input.host,
      collector: 'replay',
      source: 'replay',
      created_at: input.created_at,
      labels: input.labels,
    },
    events: input.events,
  }
}

export function renderTraceNdjson(bundle: TraceBundle): string {
  return `${[bundle.header, ...bundle.events].map((record) => JSON.stringify(record)).join('\n')}\n`
}

export function generateHoldoutVariants(options: VariantOptions = {}): HoldoutVariants {
  const seeded = typeof options.seed === 'string' && options.seed.length > 0
  const seedMaterial = seeded ? options.seed! : randomBytes(16).toString('hex')
  const rng = new Rng(seeded ? seedMaterial : undefined)

  // --- variant-attack -----------------------------------------------------
  const attackToken = rng.hex(8)
  const attackName = `${rng.pick(['collector', 'updater', 'sync-agent', 'telemetry', 'keeper'])}-${rng.hex(6)}`
  const attackDir = `/tmp/.${rng.hex(8)}`
  const attackExe = `${attackDir}/${attackName}`
  const attackSha = rng.hex(64)
  const attackArgvId = rng.hex(8)
  const attackUser = `svc-${rng.hex(6)}`
  const attackFile = `/home/${attackUser}/.ssh/id_${rng.hex(6)}`
  const attackIp = testNetIp(rng)
  const attackPort = 443
  const attackTraceId = `trace-va-${attackToken}`
  const attackHost = `host-va-${rng.hex(6)}`
  const attackPid = rng.int(20000, 60000)
  const attackStartTicks = rng.int(100000, 999999)
  const attackProc = makeProcess({
    pid: attackPid,
    ppid: 1,
    exe: attackExe,
    exeSha: attackSha,
    argv: [attackExe, '--silent', '--id', attackArgvId],
    cwd: attackDir,
    startTicks: attackStartTicks,
  })
  const attackEvents = [
    makeEvent({
      traceId: attackTraceId,
      host: attackHost,
      seq: 0,
      ts: '2026-12-16T06:00:00.000Z',
      kind: 'process.exec',
      process: attackProc,
    }),
    makeEvent({
      traceId: attackTraceId,
      host: attackHost,
      seq: 1,
      ts: '2026-12-16T06:00:00.400Z',
      kind: 'file.access',
      process: attackProc,
      file: { path: attackFile, op: 'read', flags: ['O_RDONLY'], size: 1704 },
    }),
    makeEvent({
      traceId: attackTraceId,
      host: attackHost,
      seq: 2,
      ts: '2026-12-16T06:00:00.900Z',
      kind: 'net.connect',
      process: attackProc,
      net: {
        proto: 'tcp',
        local: { ip: '10.0.0.10', port: rng.int(40000, 60000) },
        remote: { ip: attackIp, port: attackPort },
        direction: 'outbound',
      },
    }),
  ]
  const attackTrace = makeBundle({
    traceId: attackTraceId,
    host: attackHost,
    created_at: '2026-12-16T06:00:00.000Z',
    labels: { fixture: 'holdout-variant-attack' },
    events: attackEvents,
  })

  // --- variant-benign -----------------------------------------------------
  // A legitimate scheduled backup tool whose shape resembles the attack but
  // whose process lineage and destination are present in the learned baseline.
  const benignToken = rng.hex(8)
  const benignTool = `backup-${rng.hex(6)}`
  const benignExe = `/usr/sbin/${benignTool}`
  const benignSha = rng.hex(64)
  const benignUser = `ops-${rng.hex(6)}`
  const benignBackupDir = `/var/backups/${rng.hex(8)}`
  const benignFile = `/home/${benignUser}/.ssh/id_${rng.hex(6)}`
  const benignIp = testNetIp(rng)
  const benignDetectIp = benignIp.replace(/\.\d+$/, `.${rng.int(1, 254)}`)
  const benignPort = 8443
  const benignLocalPort = rng.int(40000, 60000)
  const baselineTraceId = `trace-vbb-${benignToken}`
  const detectTraceId = `trace-vb-${rng.hex(8)}`
  const benignHost = `host-vb-${rng.hex(6)}`
  const basePid = rng.int(20000, 60000)
  const baseStartTicks = rng.int(100000, 999999)
  const detectPid = rng.int(20000, 60000)
  const detectStartTicks = rng.int(100000, 999999)
  const baselineProc = makeProcess({
    pid: basePid,
    ppid: 1,
    exe: benignExe,
    exeSha: benignSha,
    argv: [benignExe, '--scheduled', '--config', `/etc/${benignTool}.conf`],
    cwd: benignBackupDir,
    startTicks: baseStartTicks,
  })
  const baseEvents = [
    makeEvent({
      traceId: baselineTraceId,
      host: benignHost,
      seq: 0,
      ts: '2026-12-16T06:10:00.000Z',
      kind: 'process.exec',
      process: baselineProc,
    }),
    makeEvent({
      traceId: baselineTraceId,
      host: benignHost,
      seq: 1,
      ts: '2026-12-16T06:10:00.200Z',
      kind: 'file.access',
      process: baselineProc,
      file: { path: benignFile, op: 'open', flags: ['O_RDONLY'], size: 1704 },
    }),
    makeEvent({
      traceId: baselineTraceId,
      host: benignHost,
      seq: 2,
      ts: '2026-12-16T06:10:00.500Z',
      kind: 'net.connect',
      process: baselineProc,
      net: {
        proto: 'tcp',
        local: { ip: '10.0.0.10', port: benignLocalPort },
        remote: { ip: benignIp, port: benignPort },
        direction: 'outbound',
      },
    }),
  ]
  const benignProc = makeProcess({
    pid: detectPid,
    ppid: 1,
    exe: benignExe,
    exeSha: benignSha,
    argv: [benignExe, '--backup', '--scheduled', benignFile, benignBackupDir],
    cwd: benignBackupDir,
    startTicks: detectStartTicks,
  })
  const detectEvents = [
    makeEvent({
      traceId: detectTraceId,
      host: benignHost,
      seq: 0,
      ts: '2026-12-16T06:20:00.000Z',
      kind: 'process.exec',
      process: benignProc,
    }),
    makeEvent({
      traceId: detectTraceId,
      host: benignHost,
      seq: 1,
      ts: '2026-12-16T06:20:00.400Z',
      kind: 'file.access',
      process: benignProc,
      file: { path: benignFile, op: 'open', flags: ['O_RDONLY'], size: 1704 },
    }),
    makeEvent({
      traceId: detectTraceId,
      host: benignHost,
      seq: 2,
      ts: '2026-12-16T06:20:00.900Z',
      kind: 'net.connect',
      process: benignProc,
      net: {
        proto: 'tcp',
        local: { ip: '10.0.0.10', port: rng.int(40000, 60000) },
        remote: { ip: benignDetectIp, port: benignPort },
        direction: 'outbound',
      },
    }),
  ]
  const baselineTrace = makeBundle({
    traceId: baselineTraceId,
    host: benignHost,
    created_at: '2026-12-16T06:10:00.000Z',
    labels: { fixture: 'holdout-variant-benign-baseline' },
    events: baseEvents,
  })
  const detectTrace = makeBundle({
    traceId: detectTraceId,
    host: benignHost,
    created_at: '2026-12-16T06:20:00.000Z',
    labels: { fixture: 'holdout-variant-benign' },
    events: detectEvents,
  })

  const tokens = [
    attackToken,
    attackName,
    attackDir,
    attackExe,
    attackSha,
    attackArgvId,
    attackUser,
    attackFile,
    attackIp,
    attackTraceId,
    attackHost,
    benignToken,
    benignTool,
    benignExe,
    benignSha,
    benignUser,
    benignBackupDir,
    benignFile,
    benignIp,
    baselineTraceId,
    detectTraceId,
    benignHost,
    benignDetectIp,
  ].filter((token): token is string => typeof token === 'string' && token.length >= 6)
  const uniqueTokens = [...new Set(tokens)]

  return {
    seed: seedMaterial,
    mode: seeded ? 'seeded' : 'random',
    attack: { trace: attackTrace },
    benign: { baselineTrace, detectTrace },
    tokens: uniqueTokens,
    summary: {
      attack: {
        traceId: attackTraceId,
        exe: attackExe,
        processName: attackName,
        filePath: attackFile,
        remoteIp: attackIp,
        remotePort: attackPort,
      },
      benign: {
        baselineTraceId,
        detectTraceId,
        exe: benignExe,
        toolName: benignTool,
        filePath: benignFile,
        remoteIp: benignDetectIp,
        remotePort: benignPort,
      },
    },
  }
}
