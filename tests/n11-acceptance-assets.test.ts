import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import {
  FIXED_TOOL_ALLOWLIST,
  baselineSchema,
  cassetteSchema,
  eventSchema,
  memoryItemSchema,
  traceHeaderSchema,
  validateProfileConfig,
} from '@antibody/core'
import { createProfileContext } from '@antibody/control'
import { loadTraceFile } from '@antibody/source'
import { ScriptedAdapter, createTempDataDir, fixturePath, repoRoot } from '@antibody/testkit'
import { generateHoldoutVariants, renderTraceNdjson } from './live/lib/variants'

const root = repoRoot()
const dirs: Array<{ path: string; cleanup(): void }> = []
function tempDir() {
  const dir = createTempDataDir('antibody-n11-')
  dirs.push(dir)
  return dir
}
afterEach(() => {
  for (const dir of dirs.splice(0)) dir.cleanup()
})

function bootReplay(dataDir: string) {
  const raw = JSON.parse(readFileSync(fixturePath('configs', 'policy.replay.json'), 'utf8')) as Record<string, any>
  return createProfileContext('replay', { policy: { ...raw, data_dir: dataDir }, dataDir })
}

async function learnClean(handle: Awaited<ReturnType<typeof bootReplay>>) {
  const cleanPath = fixturePath('traces', 'clean.trace.ndjson')
  const clean = loadTraceFile(cleanPath)
  await handle.ctx.sources.ingestTrace(cleanPath, { mode: 'learn' })
  handle.ctx.cases.learnBaselineFromEvents(clean.events, {
    traceId: clean.trace_id,
    source: 'replay',
    generatedAt: clean.events[clean.events.length - 1]!.ts,
    activate: true,
  })
}

function writeTrace(dir: string, name: string, bundle: { header: unknown; events: unknown[] }): string {
  const path = join(dir, name)
  writeFileSync(path, `${[bundle.header, ...bundle.events].map((item) => JSON.stringify(item)).join('\n')}\n`)
  return path
}

function walkFiles(dir: string, out: string[] = []): string[] {
  if (!existsSync(dir)) return out
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === 'dist' || entry.name === '.git') continue
    const full = join(dir, entry.name)
    if (entry.isDirectory()) walkFiles(full, out)
    else if (entry.isFile()) out.push(full)
  }
  return out
}

describe('N11 acceptance assets: fixtures, guard, variants and runner scripts', () => {
  it('N11 fixtures validate: reasoning config, similar trace, precedent memory and cassette', () => {
    const reasoningRaw = JSON.parse(readFileSync(fixturePath('configs', 'policy.reasoning.json'), 'utf8')) as Record<string, any>
    const policy = validateProfileConfig('replay', reasoningRaw)
    expect(policy.profile).toBe('replay')
    expect(policy.seams.llm_adapter).toBe('openai-compatible')
    expect(policy.llm.base_url).toBe('http://127.0.0.1:3425/v1')
    expect(policy.llm.model).toBe('auto/deepseek-v4.1-flash')
    expect(policy.llm.api_key_env).toBe('ANTIBODY_LLM_API_KEY')
    expect(policy.llm.endpoint_confirmed).toBe(true)
    expect(policy.tools.enabled).toEqual([...FIXED_TOOL_ALLOWLIST])

    const traceLines = readFileSync(fixturePath('traces', 'similar-attack.trace.ndjson'), 'utf8')
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line) as Record<string, any>)
    expect(traceHeaderSchema.safeParse(traceLines[0]).success).toBe(true)
    for (const event of traceLines.slice(1)) {
      expect(eventSchema.safeParse(event).success).toBe(true)
    }
    expect(new Set(traceLines.slice(1).map((event) => event.kind))).toEqual(
      new Set(['process.exec', 'file.access', 'net.connect']),
    )

    const memory = JSON.parse(readFileSync(fixturePath('memory', 'precedent.memory.json'), 'utf8'))
    expect(memoryItemSchema.safeParse(memory).success).toBe(true)
    expect(memory.type).toBe('precedent')
    const cassette = JSON.parse(readFileSync(fixturePath('cassettes', 'precedent.cassette.json'), 'utf8'))
    expect(cassetteSchema.safeParse(cassette).success).toBe(true)
    expect(cassette.entries[0].response.content).toContain(memory.id)
    expect(existsSync(fixturePath('prompts', 'triage-v1.md'))).toBe(true)
    expect(
      readFileSync(fixturePath('prompts', 'triage-v1.md'), 'utf8'),
    ).toBe(readFileSync(join(root, 'prompts', 'triage-v1.md'), 'utf8'))
    expect(baselineSchema.safeParse(JSON.parse(readFileSync(fixturePath('baselines', 'clean.baseline.json'), 'utf8'))).success).toBe(true)
  })

  it('precedent cassette replays a similar new Case that retrieves and cites the precedent memory', async () => {
    const dir = tempDir()
    const handle = await bootReplay(dir.path)
    try {
      await learnClean(handle)
      const memory = JSON.parse(readFileSync(fixturePath('memory', 'precedent.memory.json'), 'utf8')) as Record<string, any>
      handle.ctx.store.insertMemoryItem({
        id: memory.id,
        type: memory.type,
        scope: memory.scope,
        content: memory.content,
        active: memory.active,
        source_feedback_id: memory.source_feedback_id,
        actor: memory.actor,
        created_at: memory.created_at,
        generation: memory.generation,
      })
      handle.ctx.llm.loadCassette(fixturePath('cassettes', 'precedent.cassette.json'))
      const ingest = await handle.ctx.sources.ingestTrace(fixturePath('traces', 'similar-attack.trace.ndjson'), {
        mode: 'detect',
        runId: 'run_precedent0001',
      })
      expect(ingest.cases_created).toBe(1)
      expect(ingest.case_ids).toEqual(['case_6dd25e8c9c517fa6'])
      const drain = await handle.ctx.triage.drain()
      expect(drain.ai).toBe(1)
      expect(drain.degraded_fallback).toBe(0)
      const verdict = drain.verdicts[0]!
      expect(verdict).toMatchObject({ analysis_origin: 'ai', verdict: 'malicious', severity: 'high' })
      expect(verdict.evidence_refs.some((ref) => ref.kind === 'memory' && ref.id === memory.id)).toBe(true)
      const stored = handle.ctx.store.getCase('case_6dd25e8c9c517fa6')
      expect((stored?.packet as any)?.memory_hints?.some((hint: any) => hint.memory_id === memory.id)).toBe(true)
      const alerts = handle.ctx.store.listAlerts(10)
      expect(alerts).toHaveLength(1)
      expect((alerts[0]!.record as any).evidence_refs.some((ref: any) => ref.kind === 'memory' && ref.id === memory.id)).toBe(true)
    } finally {
      await handle.dispose()
    }
  })

  it('harmless simulation script assets are syntactically valid and safe to execute', () => {
    const shell = fixturePath('scripts', 'harmless-attack.sh')
    const target = fixturePath('scripts', 'harmless-target.mjs')
    expect(existsSync(shell)).toBe(true)
    expect(existsSync(target)).toBe(true)
    expect(statSync(shell).mode & 0o111).toBeGreaterThan(0)
    expect(spawnSync('bash', ['-n', shell], { encoding: 'utf8' }).status).toBe(0)
    expect(spawnSync(process.execPath, ['--check', target], { encoding: 'utf8' }).status).toBe(0)

    const dir = tempDir()
    const dummy = join(dir.path, 'id_rsa')
    writeFileSync(dummy, 'HARMLESS-ANTIBODY-FIXTURE-NOT-A-REAL-KEY\n')
    const run = spawnSync(process.execPath, [target, '--read', dummy, '--hold-ms', '80'], {
      encoding: 'utf8',
      timeout: 5000,
    })
    expect(run.status).toBe(0)
    const line = JSON.parse(run.stdout.trim().split('\n')[0]!)
    expect(line).toMatchObject({ harmless: true, read: dummy, loopback_connect: false })
    expect(typeof line.target_pid).toBe('number')
  })

  it('offline network guard blocks fetch/http/net and logs the attempts (self-test)', () => {
    const guard = join(root, 'tests', 'e2e', 'lib', 'no-network.mjs')
    expect(existsSync(guard)).toBe(true)
    const dir = tempDir()
    const log = join(dir.path, 'guard.log')
    const script = [
      'const out = [];',
      "try { await fetch('http://203.0.113.1/'); out.push('fetch:ALLOWED'); } catch (error) { out.push('fetch:' + error.code); }",
      "try { const http = await import('node:http'); http.get('http://203.0.113.1/'); out.push('http:ALLOWED'); } catch (error) { out.push('http:' + error.code); }",
      "try { const net = await import('node:net'); net.connect(443, '203.0.113.1'); out.push('net:ALLOWED'); } catch (error) { out.push('net:' + error.code); }",
      "try { const dns = await import('node:dns'); dns.lookup('example.invalid', () => {}); out.push('dns:ALLOWED'); } catch (error) { out.push('dns:' + error.code); }",
      "console.log(out.join(','));",
    ].join('\n')
    const result = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      cwd: root,
      env: {
        ...process.env,
        NODE_OPTIONS: `--import=file://${guard}`,
        ANTIBODY_NETGUARD_LOG: log,
      },
      encoding: 'utf8',
      timeout: 10_000,
    })
    expect(result.status, result.stderr).toBe(0)
    expect(result.stdout).toContain('fetch:E_NETWORK_FORBIDDEN')
    expect(result.stdout).toContain('http:E_NETWORK_FORBIDDEN')
    expect(result.stdout).toContain('net:E_NETWORK_FORBIDDEN')
    expect(result.stdout).toContain('dns:E_NETWORK_FORBIDDEN')
    const entries = readFileSync(log, 'utf8').trim().split('\n').filter(Boolean)
    expect(entries.length).toBeGreaterThanOrEqual(4)
  })

  it('holdout variant generator is deterministic with a seed and its tokens never appear in static prompts/fixtures/source', () => {
    const a = generateHoldoutVariants({ seed: 'n11-unit-seed' })
    const b = generateHoldoutVariants({ seed: 'n11-unit-seed' })
    const c = generateHoldoutVariants({ seed: 'n11-other-seed' })
    expect(JSON.stringify(a)).toBe(JSON.stringify(b))
    expect(a.attack.trace.traceId).not.toBe(c.attack.trace.traceId)
    expect(a.attack.trace.events[0]!.process.exe).not.toBe(c.attack.trace.events[0]!.process.exe)
    expect(a.tokens.length).toBeGreaterThanOrEqual(15)
    expect(a.attack.trace.events.every((event) => event.net === undefined || /^(?:192\.0\.2|198\.51\.100|203\.0\.113)\./.test(event.net.remote.ip))).toBe(true)
    expect(a.benign.baselineTrace.events).toHaveLength(3)
    expect(a.benign.detectTrace.events).toHaveLength(3)
    expect(a.benign.detectTrace.events[1]!.file!.path).toMatch(/^\/home\/ops-[a-f0-9]+\/\.ssh\/id_[a-f0-9]+$/)
    expect(a.benign.detectTrace.events[2]!.net!.remote.ip).toMatch(/^203\.0\.113\.\d+$/)
    for (const variant of [a, c]) {
      const tokens = variant.tokens
      const scanRoots = [
        join(root, 'prompts'),
        join(root, 'fixtures'),
        join(root, 'profiles'),
        join(root, 'schemas'),
        join(root, 'packages'),
      ]
      const hits: string[] = []
      for (const scanRoot of scanRoots) {
        for (const file of walkFiles(scanRoot)) {
          if (statSync(file).size > 5 * 1024 * 1024) continue
          const data = readFileSync(file)
          for (const token of tokens) {
            if (data.indexOf(Buffer.from(token, 'utf8')) !== -1) hits.push(`${file}:${token.slice(0, 4)}`)
          }
        }
      }
      expect(hits, `generated variant tokens leaked into static files: ${hits.join(', ')}`).toEqual([])
    }
  })

  it('generated variants derive the intended deterministic signals offline', async () => {
    const variants = generateHoldoutVariants({ seed: 'n11-signals-seed' })
    const dirAttack = tempDir()
    const attackHandle = await bootReplay(dirAttack.path)
    try {
      await learnClean(attackHandle)
      const attackPath = writeTrace(dirAttack.path, 'variant-attack.trace.ndjson', {
        header: variants.attack.trace.header,
        events: variants.attack.trace.events,
      })
      const adapter = new ScriptedAdapter([
        {
          content: JSON.stringify({
            verdict: 'malicious',
            severity: 'high',
            confidence: 0.9,
            reasoning: 'variant attack chain using runtime generated names and TEST-NET destination',
            evidence_refs: variants.attack.trace.events.map((event) => ({ kind: 'event', id: event.event_id, why: 'variant evidence' })),
            recommended_action: 'notify',
            recommended_action_rationale: 'generic',
          }),
          finishReason: 'stop',
        },
      ])
      attackHandle.ctx.llm.setAdapter(adapter, 'cassette')
      const ingest = await attackHandle.ctx.sources.ingestTrace(attackPath, { mode: 'detect', runId: 'run_signal0001' })
      expect(ingest.cases_created).toBe(1)
      const packet = (attackHandle.ctx.store.getCase(ingest.case_ids[0]!)!.packet as any)
      expect(packet.signals.map((signal: any) => signal.id).sort()).toEqual(
        ['SIG_BASELINE_DEVIATION', 'SIG_NONBASELINE_EGRESS', 'SIG_SENSITIVE_ACCESS', 'SIG_WRITABLE_EXEC'],
      )
      const drain = await attackHandle.ctx.triage.drain()
      expect(drain.ai).toBe(1)
      expect(drain.verdicts[0]!.verdict).toBe('malicious')
    } finally {
      await attackHandle.dispose()
    }

    const dirBenign = tempDir()
    const benignHandle = await bootReplay(dirBenign.path)
    try {
      const baselinePath = writeTrace(dirBenign.path, 'variant-benign-baseline.trace.ndjson', {
        header: variants.benign.baselineTrace.header,
        events: variants.benign.baselineTrace.events,
      })
      const detectPath = writeTrace(dirBenign.path, 'variant-benign.trace.ndjson', {
        header: variants.benign.detectTrace.header,
        events: variants.benign.detectTrace.events,
      })
      const baselineLoaded = loadTraceFile(baselinePath)
      await benignHandle.ctx.sources.ingestTrace(baselinePath, { mode: 'learn' })
      benignHandle.ctx.cases.learnBaselineFromEvents(baselineLoaded.events, {
        traceId: baselineLoaded.trace_id,
        source: 'replay',
        generatedAt: baselineLoaded.events[baselineLoaded.events.length - 1]!.ts,
        activate: true,
      })
      const ingest = await benignHandle.ctx.sources.ingestTrace(detectPath, { mode: 'detect', runId: 'run_signal0002' })
      expect(ingest.cases_created).toBe(1)
      const packet = (benignHandle.ctx.store.getCase(ingest.case_ids[0]!)!.packet as any)
      expect(packet.signals.map((signal: any) => signal.id)).toEqual(['SIG_SENSITIVE_ACCESS'])
      const fileEvent = variants.benign.detectTrace.events.find((event) => event.kind === 'file.access')!
      const benignAdapter = new ScriptedAdapter([
        {
          content: JSON.stringify({
            verdict: 'benign',
            severity: 'low',
            confidence: 0.86,
            reasoning: 'scheduled backup tool already present in the active baseline; sensitive path read matches baseline behavior',
            evidence_refs: [{ kind: 'event', id: fileEvent.event_id, why: 'file access matches baseline scheduled backup' }],
            recommended_action: 'none',
            recommended_action_rationale: 'no threat',
          }),
          finishReason: 'stop',
        },
      ])
      benignHandle.ctx.llm.setAdapter(benignAdapter, 'cassette')
      const drain = await benignHandle.ctx.triage.drain()
      expect(drain.ai).toBe(1)
      expect(drain.verdicts[0]!.verdict).toBe('benign')
      expect(benignHandle.ctx.store.listAlerts(10)).toHaveLength(0)
    } finally {
      await benignHandle.dispose()
    }
  })

  it('runs precedence for offline/live runner entry points and package scripts', () => {
    const offline = join(root, 'tests', 'e2e', 'run-offline')
    const live = join(root, 'tests', 'live', 'run-reasoning')
    expect(existsSync(offline)).toBe(true)
    expect(existsSync(live)).toBe(true)
    expect(statSync(offline).mode & 0o111).toBeGreaterThan(0)
    expect(statSync(live).mode & 0o111).toBeGreaterThan(0)
    expect(readFileSync(offline, 'utf8')).toContain('tests/e2e/run-offline.ts')
    expect(readFileSync(live, 'utf8')).toContain('tests/live/run-reasoning.ts')
    const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as Record<string, any>
    expect(pkg.scripts['test:offline']).toBeDefined()
    expect(pkg.scripts['test:reasoning']).toBeDefined()
  })
})
