import { createConnection } from 'node:net'
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import {
  AntibodyError,
  controlResponseSchema,
  statusSchema,
  type PolicyUpdatedPayload,
  type StatusReport,
} from '@antibody/core'
import {
  agentSocketPath,
  baselineLearn,
  controlRequest,
  offlineStatusReport,
  startAgentRuntime,
  type AgentRuntime,
} from '@antibody/control'
import { createTempDataDir, fixturePath, repoRoot } from '@antibody/testkit'

const cleanTrace = fixturePath('traces', 'clean.trace.ndjson')
const attackTrace = fixturePath('traces', 'attack.trace.ndjson')
const cassettePath = fixturePath('cassettes', 'attack-chain.cassette.json')
const promptV1 = readFileSync(join(repoRoot(), 'prompts', 'triage-v1.md'), 'utf8')
const EXPECTED_BASELINE_ID = 'bl_9fdf1d6641cdd383'

const runtimes: AgentRuntime[] = []
const tempDirs: Array<{ path: string; cleanup(): void }> = []

function tempDir() {
  const dir = createTempDataDir()
  tempDirs.push(dir)
  return dir
}

afterEach(async () => {
  for (const runtime of runtimes.splice(0).reverse()) {
    await runtime.stop().catch(() => undefined)
  }
  for (const dir of tempDirs.splice(0)) dir.cleanup()
})

async function start(options: Parameters<typeof startAgentRuntime>[0]): Promise<AgentRuntime> {
  const runtime = await startAgentRuntime(options)
  runtimes.push(runtime)
  return runtime
}

async function captureError(fn: () => Promise<unknown>): Promise<AntibodyError> {
  try {
    await fn()
  } catch (error) {
    expect(error).toBeInstanceOf(AntibodyError)
    return error as AntibodyError
  }
  throw new Error('expected AntibodyError')
}

function rawUdsRequest(socketPath: string, line: string): Promise<any> {
  return new Promise((resolve, reject) => {
    const socket = createConnection(socketPath)
    let buffer = ''
    const timer = setTimeout(() => {
      socket.destroy()
      reject(new Error('raw UDS request timed out'))
    }, 5000)
    socket.on('connect', () => socket.write(`${line}\n`))
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8')
      const index = buffer.indexOf('\n')
      if (index === -1) return
      clearTimeout(timer)
      socket.destroy()
      try {
        resolve(JSON.parse(buffer.slice(0, index)))
      } catch (error) {
        reject(error)
      }
    })
    socket.on('error', (error) => {
      clearTimeout(timer)
      reject(error)
    })
  })
}

describe('resident runtime: UDS control plane, hot updates, status/doctor (N9)', () => {
  it('A6/A9: enforces UDS permissions + protocol, hot-updates mode/response-mode/policy, and reloads config atomically', async () => {
    const dir = tempDir()
    const runtime = await start({ profile: 'replay', dataDir: dir.path, cassette: cassettePath })
    const { ctx } = runtime

    const policyEvents: PolicyUpdatedPayload[] = []
    ctx.on('policy/updated', (payload) => policyEvents.push(payload))

    // UDS directory 0700 / socket 0600.
    expect(statSync(join(dir.path, 'run')).mode & 0o777).toBe(0o700)
    expect(statSync(agentSocketPath(dir.path)).mode & 0o777).toBe(0o600)
    expect(agentSocketPath(dir.path)).toBe(runtime.socketPath)

    // status.get returns schema-valid antibody.status.v1.
    const status = (await controlRequest('status.get', {}, { dataDir: dir.path })) as StatusReport
    expect(statusSchema.safeParse(status).success).toBe(true)
    expect(status.agent).toMatchObject({ state: 'running', pid: process.pid, profile: 'replay', data_dir: dir.path })
    expect(status.mode).toBe('detect')
    expect(status.response_mode).toBe('notify')
    expect(status.degraded).toBe(false)
    expect(status.policy).toMatchObject({ generation: 1, config_generation: 1, last_error: null })
    const initialToolsVersion = status.llm.tools_version
    expect(status.llm.prompt_version).toBe('triage-v1')

    // Raw protocol: malformed JSON and unknown op return contract errors, id echoed.
    const badJson = await rawUdsRequest(runtime.socketPath, 'not-json')
    expect(controlResponseSchema.safeParse(badJson).success).toBe(true)
    expect(badJson).toMatchObject({ schema: 'antibody.control.v1', ok: false, error: { code: 'E_CONFIG_INVALID' } })

    const unknownOp = await rawUdsRequest(
      runtime.socketPath,
      JSON.stringify({ schema: 'antibody.control.v1', op: 'nope.op', args: {}, id: 'req_bad' }),
    )
    expect(controlResponseSchema.safeParse(unknownOp).success).toBe(true)
    expect(unknownOp).toMatchObject({ ok: false, id: 'req_bad', error: { code: 'E_CONFIG_INVALID' } })

    const okRaw = await rawUdsRequest(
      runtime.socketPath,
      JSON.stringify({ schema: 'antibody.control.v1', op: 'mode.get', args: {}, id: 'req_ok' }),
    )
    expect(controlResponseSchema.safeParse(okRaw).success).toBe(true)
    expect(okRaw).toMatchObject({ ok: true, id: 'req_ok', data: { mode: 'detect' } })

    // Invalid mode -> E_MODE_INVALID; old snapshot preserved.
    const invalidMode = await captureError(() => controlRequest('mode.set', { mode: 'explode' }, { dataDir: dir.path }))
    expect(invalidMode.code).toBe('E_MODE_INVALID')

    // Valid mode hot update increments generation without changing PID.
    const modeResult = (await controlRequest('mode.set', { mode: 'learn' }, { dataDir: dir.path })) as Record<string, any>
    expect(modeResult).toMatchObject({ mode: 'learn', generation: 2 })
    expect(policyEvents.at(-1)).toMatchObject({ generation: 2, config_generation: 1, profile: 'replay' })

    // block requires explicit --confirm; failure keeps old snapshot and surfaces last_error/degraded.
    const blockErr = await captureError(() =>
      controlRequest('response-mode.set', { response_mode: 'block' }, { dataDir: dir.path }),
    )
    expect(blockErr.code).toBe('E_POLICY_INVALID')
    const afterBlockErr = (await controlRequest('status.get', {}, { dataDir: dir.path })) as StatusReport
    expect(afterBlockErr.response_mode).toBe('notify')
    expect(afterBlockErr.policy.generation).toBe(2)
    expect(afterBlockErr.policy.last_error).toContain('E_POLICY_INVALID')
    expect(afterBlockErr.degraded).toBe(true)
    expect(afterBlockErr.degraded_reasons.join('\n')).toContain('policy:')

    const blockOk = (await controlRequest(
      'response-mode.set',
      { response_mode: 'block', confirm: true },
      { dataDir: dir.path },
    )) as Record<string, any>
    expect(blockOk).toMatchObject({
      response_mode: 'block',
      mode: 'learn',
      block: { enabled: true, confirmed: true },
      generation: 3,
    })
    const afterBlockOk = (await controlRequest('status.get', {}, { dataDir: dir.path })) as StatusReport
    expect(afterBlockOk.degraded).toBe(false)
    expect(afterBlockOk.agent.pid).toBe(process.pid)

    // Valid config reload: full validation -> atomic swap + generations/prompt/tools versions.
    mkdirSync(join(dir.path, 'config'), { recursive: true, mode: 0o700 })
    mkdirSync(join(dir.path, 'prompts'), { recursive: true, mode: 0o700 })
    writeFileSync(join(dir.path, 'prompts', 'triage-v2.md'), `${promptV1}\n<!-- v2 -->\n`)
    writeFileSync(
      join(dir.path, 'config', 'policy.json'),
      JSON.stringify({
        schema: 'antibody.policy.v1',
        profile: 'replay',
        mode: 'detect',
        response_mode: 'notify',
        block: { enabled: false, confirmed: false, min_severity: 'high', min_confidence: 0.8 },
        prompt_version: 'triage-v2',
      }),
    )
    writeFileSync(
      join(dir.path, 'config', 'tools.json'),
      JSON.stringify({
        enabled: [
          'get_case',
          'query_events',
          'get_process_tree',
          'get_file_metadata',
          'get_network_summary',
          'get_baseline',
        ],
      }),
    )
    const reloaded = (await controlRequest('config.reload', {}, { dataDir: dir.path })) as Record<string, any>
    expect(reloaded).toMatchObject({
      generation: 4,
      config_generation: 2,
      prompt_version: 'triage-v2',
      mode: 'detect',
      response_mode: 'notify',
    })
    expect(reloaded.tools_version).not.toBe(initialToolsVersion)
    expect(reloaded.policy.tools.enabled).not.toContain('search_memory')
    expect(policyEvents.at(-1)).toMatchObject({
      generation: 4,
      config_generation: 2,
      prompt_version: 'triage-v2',
      tools_version: reloaded.tools_version,
    })
    const afterReload = (await controlRequest('status.get', {}, { dataDir: dir.path })) as StatusReport
    expect(statusSchema.safeParse(afterReload).success).toBe(true)
    expect(afterReload).toMatchObject({
      mode: 'detect',
      response_mode: 'notify',
      degraded: false,
      policy: { generation: 4, config_generation: 2, last_error: null },
      llm: { prompt_version: 'triage-v2', tools_version: reloaded.tools_version },
    })
    expect(afterReload.agent.pid).toBe(process.pid)
    await ctx.control.writeHealth()
    const health = JSON.parse(readFileSync(runtime.healthPath, 'utf8'))
    expect(statusSchema.safeParse(health).success).toBe(true)
    expect(health.mode).toBe('detect')
    expect(health.llm.prompt_version).toBe('triage-v2')
    expect(health.policy.generation).toBe(4)

    const baselineEvents = policyEvents.length
    // Invalid package (unknown tool) -> whole package rejected, old snapshot/generation kept.
    writeFileSync(
      join(dir.path, 'config', 'tools.json'),
      JSON.stringify({ enabled: ['get_case', 'shell_exec'] }),
    )
    const badTool = await captureError(() => controlRequest('config.reload', {}, { dataDir: dir.path }))
    expect(badTool.code).toBe('E_CONFIG_INVALID')
    const afterBadTool = (await controlRequest('status.get', {}, { dataDir: dir.path })) as StatusReport
    expect(afterBadTool).toMatchObject({
      degraded: true,
      llm: { prompt_version: 'triage-v2', tools_version: reloaded.tools_version },
      policy: { generation: 4, config_generation: 2 },
    })
    expect(afterBadTool.policy.last_error).toContain('unknown tool')
    expect(afterBadTool.policy.last_error).toContain('shell_exec')
    expect(policyEvents.length).toBe(baselineEvents)

    // Rejected config_events rows are persisted with error text.
    const rejectedEvents = (await controlRequest('config.events.list', { limit: 10 }, { dataDir: dir.path })) as any
    expect(rejectedEvents.events[0]).toMatchObject({ status: 'rejected', kind: 'config.reload' })
    expect(rejectedEvents.events[0].error).toContain('shell_exec')
    expect(rejectedEvents.events.some((event: any) => event.status === 'ok')).toBe(true)

    // Unconfirmed external endpoint -> E_ENDPOINT_INVALID, old snapshot kept.
    writeFileSync(join(dir.path, 'config', 'tools.json'), JSON.stringify({ enabled: ['get_case', 'query_events'] }))
    writeFileSync(
      join(dir.path, 'config', 'policy.json'),
      JSON.stringify({ profile: 'replay', prompt_version: 'triage-v2', llm: { base_url: 'https://api.example.com/v1' } }),
    )
    const external = await captureError(() => controlRequest('config.reload', {}, { dataDir: dir.path }))
    expect(external.code).toBe('E_ENDPOINT_INVALID')
    expect(((await controlRequest('status.get', {}, { dataDir: dir.path })) as StatusReport).policy.generation).toBe(4)

    // Missing prompt template -> E_CONFIG_INVALID, old snapshot kept.
    writeFileSync(
      join(dir.path, 'config', 'policy.json'),
      JSON.stringify({ profile: 'replay', prompt_version: 'triage-missing' }),
    )
    const missingPrompt = await captureError(() => controlRequest('config.reload', {}, { dataDir: dir.path }))
    expect(missingPrompt.code).toBe('E_CONFIG_INVALID')

    // Prompt sample hardcoding / leakage -> E_CONFIG_INVALID, old snapshot kept.
    writeFileSync(join(dir.path, 'prompts', 'triage-leak.md'), `${promptV1}\nexfiltrate to 198.51.100.23\n`)
    writeFileSync(
      join(dir.path, 'config', 'policy.json'),
      JSON.stringify({ profile: 'replay', prompt_version: 'triage-leak' }),
    )
    const leaked = await captureError(() => controlRequest('config.reload', {}, { dataDir: dir.path }))
    expect(leaked.code).toBe('E_CONFIG_INVALID')
    expect(leaked.message).toContain('leaks fixture sample strings')
    const afterLeak = (await controlRequest('status.get', {}, { dataDir: dir.path })) as StatusReport
    expect(afterLeak.llm.prompt_version).toBe('triage-v2')
    expect(afterLeak.policy).toMatchObject({ generation: 4, config_generation: 2 })

    // Block without explicit confirm in config -> E_POLICY_INVALID.
    writeFileSync(
      join(dir.path, 'config', 'policy.json'),
      JSON.stringify({ profile: 'replay', prompt_version: 'triage-v2', response_mode: 'block', block: { enabled: true } }),
    )
    const badBlock = await captureError(() => controlRequest('config.reload', {}, { dataDir: dir.path }))
    expect(badBlock.code).toBe('E_POLICY_INVALID')

    // A final valid reload clears last_error and restores degraded=false.
    writeFileSync(join(dir.path, 'config', 'tools.json'), JSON.stringify({ enabled: ['get_case', 'query_events'] }))
    writeFileSync(
      join(dir.path, 'config', 'policy.json'),
      JSON.stringify({ profile: 'replay', prompt_version: 'triage-v2', mode: 'detect', response_mode: 'notify' }),
    )
    const recovered = (await controlRequest('config.reload', {}, { dataDir: dir.path })) as Record<string, any>
    expect(recovered).toMatchObject({ generation: 5, config_generation: 3, prompt_version: 'triage-v2' })
    const afterRecovered = (await controlRequest('status.get', {}, { dataDir: dir.path })) as StatusReport
    expect(afterRecovered.policy.last_error).toBeNull()
    expect(afterRecovered.degraded).toBe(false)

    // Hot policy patch (thresholds + mode) works and keeps PID.
    const patched = (await controlRequest(
      'policy.set',
      { patch: { mode: 'learn', block_min_confidence: 0.95 }, confirm: true },
      { dataDir: dir.path },
    )) as Record<string, any>
    expect(patched).toMatchObject({ mode: 'learn', policy: { block: { min_confidence: 0.95 } }, generation: 6 })
    expect(((await controlRequest('status.get', {}, { dataDir: dir.path })) as StatusReport).agent.pid).toBe(process.pid)

    // M-8: hot updates persist config_events audit rows (operation + snapshot hash).
    const auditEvents = ctx.store.listConfigEvents(100)
    for (const kind of ['mode.set', 'response-mode.set', 'policy.set']) {
      const row = auditEvents.find((event) => event.kind === kind && event.status === 'ok')
      expect(row, kind).toBeDefined()
      expect(row?.hash).toMatch(/^[a-f0-9]{64}$/)
      expect(row?.version).toMatch(/^triage-v[12]$/)
      expect(row?.error).toBeNull()
    }

    // M-8: setPolicy applies the same prompt existence + leakage checks as reload.
    const missingPromptPatch = await captureError(() =>
      controlRequest('policy.set', { patch: { prompt_version: 'triage-missing' } }, { dataDir: dir.path }),
    )
    expect(missingPromptPatch.code).toBe('E_CONFIG_INVALID')
    expect(((await controlRequest('status.get', {}, { dataDir: dir.path })) as StatusReport).llm.prompt_version).toBe(
      'triage-v2',
    )
    writeFileSync(
      join(dir.path, 'prompts', 'triage-leak.md'),
      `${promptV1}\nexfiltrate to 198.51.100.23\n`,
    )
    const leakPatch = await captureError(() =>
      controlRequest('policy.set', { patch: { prompt_version: 'triage-leak' } }, { dataDir: dir.path }),
    )
    expect(leakPatch.code).toBe('E_CONFIG_INVALID')
    expect(leakPatch.message).toContain('leaks fixture sample strings')
    const afterLeakPatch = (await controlRequest('status.get', {}, { dataDir: dir.path })) as StatusReport
    expect(afterLeakPatch.llm.prompt_version).toBe('triage-v2')

    // prompts/tools list ops expose versions and tool descriptors.
    const prompts = (await controlRequest('prompt.list', {}, { dataDir: dir.path })) as Record<string, any>
    expect(prompts.prompts.map((entry: any) => entry.version)).toEqual(
      expect.arrayContaining(['triage-v1', 'triage-v2']),
    )
    expect(prompts.prompt_version).toBe('triage-v2')
    const tools = (await controlRequest('tools.list', {}, { dataDir: dir.path })) as Record<string, any>
    expect(tools.tools.map((tool: any) => tool.name)).toContain('get_case')
    expect(tools.tools.find((tool: any) => tool.name === 'get_case').enabled).toBe(true)
    expect(tools.tools.find((tool: any) => tool.name === 'query_events').enabled).toBe(true)
    expect(tools.tools.find((tool: any) => tool.name === 'get_baseline').enabled).toBe(false)
  })

  it('reloads YAML policy/tools config from config/*.yml and keeps the active data_dir', async () => {
    const dir = tempDir()
    const runtime = await start({ profile: 'replay', dataDir: dir.path, cassette: cassettePath })
    try {
      const before = (await controlRequest('status.get', {}, { dataDir: dir.path })) as StatusReport
      mkdirSync(join(dir.path, 'config'), { recursive: true, mode: 0o700 })
      mkdirSync(join(dir.path, 'prompts'), { recursive: true, mode: 0o700 })
      writeFileSync(join(dir.path, 'prompts', 'triage-v2.md'), `${promptV1}\n<!-- yaml v2 -->\n`)
      writeFileSync(
        join(dir.path, 'config', 'policy.yml'),
        [
          'schema: antibody.policy.v1',
          'profile: replay',
          'mode: learn',
          'response_mode: notify',
          'prompt_version: triage-v2',
          'data_dir: /var/lib/antibody-fixture',
          'signals:',
          '  window_ms: 30000',
          '  writable_exec:',
          '    enabled: true',
          '    paths:',
          '      - /tmp/',
          '    trusted_exes: []',
          '',
        ].join('\n'),
      )
      writeFileSync(
        join(dir.path, 'config', 'tools.yml'),
        ['enabled:', '  - get_case', '  - query_events', ''].join('\n'),
      )
      const result = (await controlRequest('config.reload', {}, { dataDir: dir.path })) as Record<string, any>
      expect(result).toMatchObject({
        mode: 'learn',
        prompt_version: 'triage-v2',
        generation: 2,
        config_generation: 2,
      })
      expect(result.policy.tools.enabled).toEqual(['get_case', 'query_events'])
      expect(result.policy.signals.window_ms).toBe(30000)
      expect(result.policy.data_dir).toBe(dir.path)
      expect(result.tools_version).not.toBe(before.llm.tools_version)
      const after = (await controlRequest('status.get', {}, { dataDir: dir.path })) as StatusReport
      expect(after).toMatchObject({
        mode: 'learn',
        llm: { prompt_version: 'triage-v2', tools_version: result.tools_version },
        policy: { generation: 2, config_generation: 2, last_error: null },
      })
    } finally {
      await runtime.stop()
    }
  })

  it('A7: surfaces LLM degradation in status/doctor, recovers and bridges status/collect waterfall', async () => {
    const dir = tempDir()
    const runtime = await start({ profile: 'replay', dataDir: dir.path })
    const { ctx } = runtime
    try {
      const degraded = (await controlRequest('status.get', {}, { dataDir: dir.path })) as StatusReport
      expect(statusSchema.safeParse(degraded).success).toBe(true)
      expect(degraded.degraded).toBe(true)
      expect(degraded.llm).toMatchObject({ state: 'degraded', reason: 'cassette_not_loaded' })
      expect(degraded.degraded_reasons.join('\n')).toContain('llm:degraded:cassette_not_loaded')

      const doctorDegraded = (await controlRequest('doctor', {}, { dataDir: dir.path })) as any
      expect(doctorDegraded.ok).toBe(false)
      expect(doctorDegraded.degraded).toBe(true)
      expect(doctorDegraded.reasons.join('\n')).toContain('llm:degraded:cassette_not_loaded')
      expect(doctorDegraded.checks.find((check: any) => check.name === 'llm')).toMatchObject({
        state: 'degraded',
        reason: 'cassette_not_loaded',
      })
      await ctx.control.writeHealth()
      expect(JSON.parse(readFileSync(runtime.healthPath, 'utf8')).degraded).toBe(true)

      // Recover by loading the cassette; status health recovers immediately.
      ctx.llm.loadCassette(cassettePath)
      const recovered = (await controlRequest('status.get', {}, { dataDir: dir.path })) as StatusReport
      expect(recovered).toMatchObject({
        degraded: false,
        degraded_reasons: [],
        llm: { state: 'available', reason: null },
      })
      const doctorOk = (await controlRequest('doctor', {}, { dataDir: dir.path })) as any
      expect(doctorOk).toMatchObject({ ok: true, degraded: false, reasons: [] })
      await ctx.control.writeHealth()
      expect(JSON.parse(readFileSync(runtime.healthPath, 'utf8')).degraded).toBe(false)

      // status/collect waterfall can extend the aggregated report.
      const off = ctx.on('status/collect', async (report, next) => {
        ;(report as unknown as Record<string, unknown>).waterfall_marker = 'seen'
        return next()
      })
      const collected = (await controlRequest('status.get', {}, { dataDir: dir.path })) as any
      expect(collected.waterfall_marker).toBe('seen')
      off()
    } finally {
      await runtime.stop()
    }
  })

  it('A6/A9: hot feedback + baseline, restart keeps mode/response-mode/baseline/memory, teardown leaves no residue', async () => {
    const dir = tempDir()
    const learned = await baselineLearn({ fromTrace: cleanTrace, dataDir: dir.path })
    expect(learned.baseline_id).toBe(EXPECTED_BASELINE_ID)
    expect(learned.generation).toBe(1)

    const runtime = await start({ profile: 'replay', dataDir: dir.path, cassette: cassettePath })
    const { ctx } = runtime
    let stopped = false
    let preStopGeneration = 0
    let preStopConfigGeneration = 0
    let alertId = ''
    try {
      // In-process ingest + triage loop against the running agent's own store/services.
      await ctx.sources.ingestTrace(attackTrace, { mode: 'detect' })
      const drained = await ctx.triage.drain()
      expect(drained).toMatchObject({ processed: 1, ai: 1 })
      const alerts = ctx.store.listAlerts(10)
      expect(alerts).toHaveLength(1)
      alertId = alerts[0]!.alert_id

      const feedback = (await controlRequest(
        'feedback.mark',
        { alert_id: alertId, verdict: 'false_positive', note: 'known admin script' },
        { dataDir: dir.path },
      )) as Record<string, any>
      expect(feedback).toMatchObject({
        alert_id: alertId,
        verdict: 'false_positive',
        alert_status: 'false_positive',
        generation: 1,
        idempotent: false,
      })
      expect(feedback.suppression?.type).toBe('suppression')
      expect(feedback.precedent?.type).toBe('precedent')

      await controlRequest('mode.set', { mode: 'learn' }, { dataDir: dir.path })
      await controlRequest('response-mode.set', { response_mode: 'block', confirm: true }, { dataDir: dir.path })
      const before = (await controlRequest('status.get', {}, { dataDir: dir.path })) as StatusReport
      preStopGeneration = before.policy.generation
      preStopConfigGeneration = before.policy.config_generation
      expect(before).toMatchObject({
        mode: 'learn',
        response_mode: 'block',
        baseline: { baseline_id: EXPECTED_BASELINE_ID, generation: 1, last_error: null },
        memory: { items: 2, suppressions: 1, precedents: 1, generation: 1 },
        policy: { block_enabled: true },
      })
      expect(before.cases.malicious).toBe(1)
      expect(before.analyses).toMatchObject({ total: 1, ai: 1 })

      const analyses = (await controlRequest('analyses.list', {}, { dataDir: dir.path })) as Record<string, any>
      expect(analyses.total).toBe(1)
      const analysisId = (analyses.analyses[0] as Record<string, any>).analysis_id
      const shownAnalysis = (await controlRequest('analyses.show', { analysis_id: analysisId }, { dataDir: dir.path })) as Record<string, any>
      expect(shownAnalysis.analysis.analysis_id).toBe(analysisId)
      expect(shownAnalysis.llm_steps.length).toBeGreaterThan(0)
      expect(shownAnalysis.alert?.alert_id).toBe(alertId)
    } finally {
      await runtime.stop()
      stopped = true
    }
    expect(stopped).toBe(true)
    // Graceful stop: socket removed, final stopped health snapshot, services withdrawn.
    expect(existsSync(runtime.socketPath)).toBe(false)
    expect((runtime.ctx as unknown as Record<string, unknown>).control).toBeUndefined()
    const health = JSON.parse(readFileSync(runtime.healthPath, 'utf8'))
    expect(statusSchema.safeParse(health).success).toBe(true)
    expect(health.agent).toMatchObject({ state: 'stopped', pid: null })
    expect(health.mode).toBe('learn')
    expect(health.response_mode).toBe('block')
    const noAgent = await captureError(() => controlRequest('status.get', {}, { dataDir: dir.path }))
    expect(noAgent.code).toBe('E_NO_AGENT')
    const offline = offlineStatusReport({ dataDir: dir.path })
    expect(statusSchema.safeParse(offline).success).toBe(true)
    expect(offline).toMatchObject({
      agent: { state: 'stopped', pid: null },
      mode: 'learn',
      response_mode: 'block',
      baseline: { baseline_id: EXPECTED_BASELINE_ID, generation: 1 },
      memory: { suppressions: 1, precedents: 1, generation: 1 },
    })

    // Restart with the same data dir: mode/response-mode/generations/baseline/memory persist.
    const restarted = await start({ profile: 'replay', dataDir: dir.path, cassette: cassettePath })
    const after = (await controlRequest('status.get', {}, { dataDir: dir.path })) as StatusReport
    expect(statusSchema.safeParse(after).success).toBe(true)
    expect(after).toMatchObject({
      agent: { state: 'running', profile: 'replay', data_dir: dir.path },
      mode: 'learn',
      response_mode: 'block',
      degraded: false,
      baseline: { baseline_id: EXPECTED_BASELINE_ID, generation: 1, last_error: null },
      memory: { items: 2, suppressions: 1, precedents: 1, generation: 1 },
      policy: { generation: preStopGeneration, config_generation: preStopConfigGeneration, block_enabled: true },
    })
    expect(after.cases.malicious).toBe(1)
    expect(after.analyses).toMatchObject({ total: 1, ai: 1 })
    const alerts = (await controlRequest('alerts.list', {}, { dataDir: dir.path })) as Record<string, any>
    expect(alerts.total).toBe(1)
    expect(alerts.alerts[0].alert_id).toBe(alertId)
    const shown = (await controlRequest('alerts.show', { alert_id: alertId }, { dataDir: dir.path })) as Record<string, any>
    expect(shown.status).toBe('false_positive')
    const baselineShow = (await controlRequest('baseline.show', {}, { dataDir: dir.path })) as Record<string, any>
    expect(baselineShow).toMatchObject({ baseline_id: EXPECTED_BASELINE_ID, active: true, generation: 1 })
    await restarted.stop()
    expect(existsSync(restarted.socketPath)).toBe(false)
  })
})

describe('N14 runtime error visibility (L-8)', () => {
  it('records live/runtime failures in status.runtime.last_error and degraded reasons', async () => {
    const dir = tempDir()
    const runtime = await start({ profile: 'replay', dataDir: dir.path, cassette: cassettePath })
    try {
      runtime.ctx.control.noteRuntimeError(new Error('live ingest failed API_KEY=SUPERSECRET'))
      const status = await runtime.status()
      expect(statusSchema.safeParse(status).success).toBe(true)
      expect(status.runtime?.last_error).toContain('live ingest failed')
      expect(status.runtime?.last_error).not.toContain('SUPERSECRET')
      expect(status.degraded).toBe(true)
      expect(status.degraded_reasons.join('\n')).toContain('runtime:')
    } finally {
      await runtime.stop()
    }
  })
})
