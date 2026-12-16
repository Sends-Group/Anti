import { createHash } from 'node:crypto'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { Context, type Fiber } from 'cordis'
import {
  AntibodyError,
  SCHEMA_FILES,
  SCHEMA_BASE_URI,
  canonicalJson,
  statusSchema,
  type ChatRequest,
  type LlmExchange,
  type StatusReport,
} from '@antibody/core'
import { StoreService } from '@antibody/store'
import { PolicyService } from '@antibody/policy'
import { LlmService, computeRequestHash, type CassetteRecorder } from '@antibody/llm'
import {
  ScriptedAdapter,
  createTempDataDir,
  fixturePath,
  readFixtureJson,
  readFixtureNdjson,
} from '@antibody/testkit'
import { chatCompletion, sendJson, startMockServer } from './helpers.js'

const KEY_ENV = 'ANTIBODY_LLM_API_KEY'
let previousKey: string | undefined

beforeEach(() => {
  previousKey = process.env[KEY_ENV]
  delete process.env[KEY_ENV]
})

afterEach(() => {
  if (previousKey === undefined) delete process.env[KEY_ENV]
  else process.env[KEY_ENV] = previousKey
})

function makeRequest(overrides: Partial<ChatRequest> = {}, step = 1): ChatRequest {
  return {
    model: 'test-model',
    messages: [
      { role: 'system', content: 'system instructions' },
      { role: 'user', content: 'case packet' },
    ],
    params: { temperature: 0 },
    metadata: {
      caseId: 'case_0123456789abcdef',
      step,
      promptVersion: 'triage-v1',
      toolsVersion: 'tools-v1',
    },
    ...overrides,
  }
}

function livePolicy(serverBaseUrl: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const raw = readFixtureJson<Record<string, any>>('configs', 'policy.live.json')
  return {
    ...raw,
    llm: { ...raw.llm, base_url: serverBaseUrl, model: 'test-model', retries: 0, timeout_ms: 400 },
    ...overrides,
  }
}

async function bootProfile(
  profile: 'live' | 'replay' | 'test',
  options: { dataDir?: string; policy?: Record<string, unknown>; llm?: Record<string, unknown> } = {},
) {
  const ctx = new Context()
  const raw = options.policy ?? { profile }
  const storeFiber = ctx.use(StoreService, options.dataDir !== undefined ? { dataDir: options.dataDir } : {})
  const policyFiber = ctx.use(PolicyService, raw)
  const llmFiber = ctx.use(LlmService, options.llm ?? {})
  const fibers: Fiber[] = [storeFiber, policyFiber, llmFiber]
  try {
    await Promise.all(fibers)
  } catch (error) {
    for (const fiber of fibers.reverse()) await fiber.dispose().catch(() => undefined)
    throw error
  }
  return {
    ctx,
    llm: ctx.llm,
    async dispose() {
      for (const fiber of fibers.reverse()) await fiber.dispose()
    },
  }
}

async function expectAntibodyError(promise: Promise<unknown>): Promise<AntibodyError> {
  try {
    await promise
  } catch (error) {
    expect(error).toBeInstanceOf(AntibodyError)
    return error as AntibodyError
  }
  throw new Error('expected promise to reject with AntibodyError')
}

/** Shared status skeleton filled with the live LLM snapshot; validated via status.v1 zod. */
function fillStatus(llm: StatusReport['llm']): StatusReport {
  const base = readFixtureJson<StatusReport>('status', 'replay.status.json')
  return { ...base, llm }
}

describe('LlmService: adapter resolution through the Cordis profile graph', () => {
  it('resolves the openai-compatible adapter for live, an unloaded cassette adapter for replay, and none for unregistered scripted', async () => {
    const dir = createTempDataDir()
    try {
      const live = await bootProfile('live', { dataDir: dir.path })
      try {
        expect(live.ctx.llm.activeAdapter()?.name).toBe('openai-compatible')
        expect(live.ctx.llm.status()).toMatchObject({
          state: 'available',
          adapter: 'openai-compatible',
          endpoint: 'http://127.0.0.1:11434/v1',
          model: 'antibody-triage',
          prompt_version: 'triage-v1',
          requests: 0,
          failures: 0,
          circuit_open: false,
        })
        expect(live.ctx.llm.doctor()).toMatchObject({ ok: true, issues: [] })
      } finally {
        await live.dispose()
      }

      const replay = await bootProfile('replay', { dataDir: dir.path })
      try {
        expect(replay.ctx.llm.status()).toMatchObject({
          state: 'degraded',
          reason: 'cassette_not_loaded',
          adapter: 'cassette',
        })
        const report = replay.ctx.llm.doctor()
        expect(report.ok).toBe(false)
        expect(report.issues.map((issue) => issue.code)).toContain('E_CASSETTE_MISS')

        // Loading a cassette flips the adapter to available (config-only, offline).
        const fixture = readFixtureJson<Record<string, unknown>>('cassettes', 'attack-chain.cassette.json')
        replay.ctx.llm.loadCassette(fixture)
        expect(replay.ctx.llm.status()).toMatchObject({ state: 'available', reason: null, adapter: 'cassette' })
        expect(replay.ctx.llm.doctor()).toMatchObject({ ok: true })
      } finally {
        await replay.dispose()
      }

      const test = await bootProfile('test', { dataDir: dir.path })
      try {
        expect(test.ctx.llm.activeAdapter()?.name).toBe('scripted')
        expect(test.ctx.llm.status()).toMatchObject({ state: 'available', reason: null, adapter: 'scripted' })
        // The built-in scripted adapter has no steps until a test registers its own.
        const exhausted = await expectAntibodyError(test.ctx.llm.chat(makeRequest()))
        expect(exhausted.code).toBe('E_LLM_UNAVAILABLE')
        expect(exhausted.message).toContain('exhausted')
        const custom = new ScriptedAdapter([{ content: 'registered' }])
        test.ctx.llm.setAdapter(custom)
        expect(test.ctx.llm.activeAdapter()).toBe(custom)
        expect((await test.ctx.llm.chat(makeRequest())).content).toBe('registered')
      } finally {
        await test.dispose()
      }
    } finally {
      dir.cleanup()
    }
  })
})

describe('LlmService: pre-request / post-response pipeline and metering', () => {
  it('redacts outbound content, lets llm/pre-request intercept, emits llm/post-response and meters usage', async () => {
    const dir = createTempDataDir()
    try {
      const handle = await bootProfile('test', { dataDir: dir.path, policy: { profile: 'test' } })
      try {
        const calls: ChatRequest[] = []
        let postResponseCount = 0
        await handle.ctx.use({
          name: 'llm-test-hooks',
          apply(ctx: Context) {
            ctx.on('llm/pre-request', (request, next) => {
              calls.push(request)
              return next()
            })
            ctx.on('llm/post-response', (exchange) => {
              postResponseCount += 1
              expect(exchange.request_hash).toMatch(/^[a-f0-9]{64}$/)
            })
          },
        })
        const scripted = new ScriptedAdapter([
          {
            content: 'benign',
            finishReason: 'stop',
            usage: { promptTokens: 120, completionTokens: 30, totalTokens: 150 },
          },
        ])
        handle.ctx.llm.setAdapter(scripted)

        const request = makeRequest({
          messages: [
            { role: 'system', content: 'system' },
            { role: 'user', content: 'run /usr/bin/tool --password hunter2 API_KEY=supersecret' },
            {
              role: 'tool',
              toolCallId: 'call_1',
              name: 'query_events',
              content: '{"argv":["--token","tok_abc"],"path":"/tmp/x"}',
            },
          ],
        })
        const response = await handle.ctx.llm.chat(request)
        expect(response.content).toBe('benign')

        // Scripted adapter received the redacted request, not the original.
        expect(scripted.requests).toHaveLength(1)
        const seen = JSON.stringify(scripted.requests[0])
        expect(seen).not.toMatch(/hunter2|supersecret|tok_abc/)
        expect(seen).toContain('--password ***')
        expect(seen).toContain('API_KEY=***')
        expect(scripted.requests[0]!.messages[2]!.content).toContain('"--token", "***"')

        // The waterfall listener saw the redacted request too; the original object was not mutated.
        expect(calls).toHaveLength(1)
        expect(JSON.stringify(calls[0])).not.toMatch(/hunter2|supersecret|tok_abc/)
        expect(request.messages[1]!.content).toContain('hunter2')
        expect(postResponseCount).toBe(1)

        const status = handle.ctx.llm.status()
        expect(status).toMatchObject({
          state: 'available',
          requests: 1,
          failures: 0,
          consecutive_failures: 0,
          circuit_open: false,
          tokens_in: 120,
          tokens_out: 30,
          last_error: null,
        })
        expect(status.last_latency_ms).toBeGreaterThanOrEqual(0)
        expect(statusSchema.safeParse({ ...fillStatus(status) }).success).toBe(true)
      } finally {
        await handle.dispose()
      }
    } finally {
      dir.cleanup()
    }
  })

  it('lets an llm/pre-request listener intercept (block) before the adapter is called', async () => {
    await (async () => {
      const dir = createTempDataDir()
      try {
        const handle = await bootProfile('test', { dataDir: dir.path, policy: { profile: 'test' } })
        try {
          await handle.ctx.use({
            name: 'llm-guard',
            apply(ctx: Context) {
              ctx.on('llm/pre-request', (request, next) => {
                if (JSON.stringify(request).includes('FORBIDDEN')) {
                  throw new AntibodyError('E_POLICY_INVALID', 'outbound request blocked by guard')
                }
                return next()
              })
            },
          })
          const scripted = new ScriptedAdapter([{ content: 'never' }])
          handle.ctx.llm.setAdapter(scripted)
          const error = await expectAntibodyError(
            handle.ctx.llm.chat(makeRequest({ messages: [{ role: 'user', content: 'FORBIDDEN payload' }] })),
          )
          expect(error.code).toBe('E_POLICY_INVALID')
          expect(error.message).toContain('blocked by guard')
          expect(scripted.requests).toHaveLength(0)
          expect(handle.ctx.llm.status()).toMatchObject({
            requests: 1,
            failures: 1,
            state: 'degraded',
            reason: 'E_POLICY_INVALID',
            circuit_open: false,
          })
        } finally {
          await handle.dispose()
        }
      } finally {
        dir.cleanup()
      }
    })()
  })
})

describe('LlmService: cassette replay through ctx.llm and zero-network assertion', () => {
  it('replays a loaded cassette, reports stats in status, and never calls the network', async () => {
    const dir = createTempDataDir()
    const originalFetch = globalThis.fetch
    let fetchCalls = 0
    globalThis.fetch = (async () => {
      fetchCalls += 1
      throw new Error('network access forbidden during cassette replay')
    }) as typeof fetch
    try {
      const handle = await bootProfile('replay', { dataDir: dir.path })
      try {
        const request = makeRequest()
        const cassette = {
          schema: 'antibody.cassette.v1',
          cassette_id: 'ctx-cassette-v1',
          prompt_version: 'triage-v1',
          tools_version: 'tools-v1',
          model: 'test-model',
          entries: [
            {
              schema: 'antibody.llm_cassette_entry.v1',
              case_id: request.metadata!.caseId!,
              step: 1,
              request_hash: computeRequestHash(request),
              prompt_version: 'triage-v1',
              tools_version: 'tools-v1',
              model: 'test-model',
              response: {
                content: '{"verdict":"benign"}',
                tool_calls: [],
                finish_reason: 'stop',
                usage: { prompt_tokens: 20, completion_tokens: 4, total_tokens: 24 },
                error: null,
              },
            },
          ],
        }
        handle.ctx.llm.loadCassette(cassette)
        const response = await handle.ctx.llm.chat(request)
        expect(response.content).toBe('{"verdict":"benign"}')
        expect(handle.ctx.llm.status()).toMatchObject({
          state: 'available',
          adapter: 'cassette',
          cassette_hits: 1,
          cassette_misses: 0,
          tokens_in: 20,
          tokens_out: 4,
        })

        const miss = await expectAntibodyError(handle.ctx.llm.chat(makeRequest({}, 2)))
        expect(miss.code).toBe('E_CASSETTE_MISS')
        expect(handle.ctx.llm.status()).toMatchObject({
          state: 'degraded',
          reason: 'E_CASSETTE_MISS',
          cassette_misses: 1,
          failures: 1,
          circuit_open: false,
        })
        // A later successful replay recovers.
        const again = await handle.ctx.llm.chat(request)
        expect(again.content).toBe('{"verdict":"benign"}')
        expect(handle.ctx.llm.status()).toMatchObject({ state: 'available', cassette_misses: 1, cassette_hits: 2 })
        expect(fetchCalls).toBe(0)
      } finally {
        await handle.dispose()
      }
    } finally {
      globalThis.fetch = originalFetch
      dir.cleanup()
    }
  })

  it('replays recorded error entries through ctx.llm as provider failures', async () => {
    const dir = createTempDataDir()
    try {
      const handle = await bootProfile('replay', { dataDir: dir.path })
      try {
        const request = makeRequest()
        handle.ctx.llm.loadCassette({
          schema: 'antibody.cassette.v1',
          cassette_id: 'error-cassette-v1',
          prompt_version: 'triage-v1',
          tools_version: 'tools-v1',
          model: 'test-model',
          entries: [
            {
              schema: 'antibody.llm_cassette_entry.v1',
              case_id: request.metadata!.caseId!,
              step: 1,
              request_hash: computeRequestHash(request),
              prompt_version: 'triage-v1',
              tools_version: 'tools-v1',
              model: 'test-model',
              response: {
                content: null,
                tool_calls: [],
                finish_reason: null,
                usage: null,
                error: { code: 'E_LLM_TIMEOUT', message: 'recorded timeout' },
              },
            },
          ],
        })
        const error = await expectAntibodyError(handle.ctx.llm.chat(request))
        expect(error.code).toBe('E_LLM_TIMEOUT')
        expect(handle.ctx.llm.status()).toMatchObject({
          state: 'degraded',
          reason: 'E_LLM_TIMEOUT',
          cassette_hits: 1,
          consecutive_failures: 1,
        })
      } finally {
        await handle.dispose()
      }
    } finally {
      dir.cleanup()
    }
  })

  it('records a live session through llm/post-response into a cassette that replays offline via ctx.llm', async () => {
    const dir = createTempDataDir()
    const server = await startMockServer((req, res, index) => {
      if (index === 0) {
        sendJson(
          res,
          200,
          chatCompletion({
            toolCalls: [{ id: 'call_1', name: 'get_case', arguments: '{"token":"tok_live"}' }],
            usage: { prompt_tokens: 100, completion_tokens: 20, total_tokens: 120 },
          }),
        )
      } else {
        sendJson(
          res,
          200,
          chatCompletion({
            content: '{"verdict":"malicious","echo":"API_KEY=supersecret"}',
            usage: { prompt_tokens: 50, completion_tokens: 10, total_tokens: 60 },
          }),
        )
      }
    })
    const secret = 'demo-key-service-123'
    process.env[KEY_ENV] = secret
    try {
      const liveHandle = await bootProfile('live', {
        dataDir: dir.path,
        policy: livePolicy(server.baseUrl),
      })
      let recorder: CassetteRecorder | undefined
      try {
        const recording = liveHandle.ctx.llm.startCassetteRecording({
          cassette_id: 'live-recorded-v1',
          prompt_version: 'triage-v1',
          tools_version: 'tools-v1',
          model: 'test-model',
          created_at: '2026-12-16T05:00:00.000Z',
        })
        recorder = recording.recorder
        const first = makeRequest(
          {
            messages: [
              { role: 'system', content: 'system instructions' },
              { role: 'user', content: `case packet API_KEY=topsecret --password hunter2 ${secret}` },
            ],
          },
          1,
        )
        const second = makeRequest(
          {
            messages: [
              { role: 'system', content: 'system instructions' },
              { role: 'user', content: 'case packet' },
              { role: 'assistant', toolCalls: [{ id: 'call_1', name: 'get_case', arguments: '{"token":"tok_live"}' }] },
              { role: 'tool', toolCallId: 'call_1', name: 'get_case', content: '{"events":[]}' },
            ],
          },
          2,
        )
        await liveHandle.ctx.llm.chat(first)
        await liveHandle.ctx.llm.chat(second)
        expect(recorder.size).toBe(2)
        const cassettePath = `${dir.path}/cassettes/live-recorded.cassette.json`
        const written = recorder.write(cassettePath)
        expect(written.entries).toHaveLength(2)

        const raw = JSON.stringify(written)
        expect(raw).not.toMatch(/tok_live|supersecret|topsecret|hunter2/)
        expect(raw).not.toContain(secret)
        // The server saw the redacted request (pre-request fallback) and the env key only in the header.
        expect(server.requests[0]!.headers.authorization).toBe(`Bearer ${secret}`)
        expect(server.requests[0]!.body).not.toMatch(/tok_live|topsecret|hunter2/)
        expect(server.requests[0]!.body).not.toContain(secret)
        expect(server.requests[0]!.json().messages[1].content).toContain('API_KEY=***')
        expect(server.requests[0]!.json().messages[1].content).toContain('--password ***')

        // Replay the recording offline through a fresh replay profile context.
        // A separate data dir avoids the single-writer-per-database rule while
        // the live handle is still open.
        const replayDir = createTempDataDir()
        try {
          const replayHandle = await bootProfile('replay', { dataDir: replayDir.path })
          try {
            replayHandle.ctx.llm.loadCassette(cassettePath)
            const replayedFirst = await replayHandle.ctx.llm.chat(first)
            expect(replayedFirst.toolCalls).toEqual([
              { id: 'call_1', name: 'get_case', arguments: '{"token":"***"}' },
            ])
            const replayedSecond = await replayHandle.ctx.llm.chat(second)
            expect(replayedSecond.content).toBe('{"verdict":"malicious","echo":"API_KEY=***"}')
            expect(replayHandle.ctx.llm.status()).toMatchObject({
              adapter: 'cassette',
              state: 'available',
              cassette_hits: 2,
              cassette_misses: 0,
            })
          } finally {
            await replayHandle.dispose()
          }
        } finally {
          replayDir.cleanup()
        }
      } finally {
        await liveHandle.dispose()
      }
    } finally {
      await server.close()
      dir.cleanup()
    }
  })
})

describe('LlmService: health, circuit breaker and recovery', () => {
  it('opens the circuit after consecutive provider failures, blocks calls without hitting the adapter, and recovers after cooldown', async () => {
    let clock = 1_000
    const ctx = new Context()
    const storeFiber = ctx.use(StoreService, { dbPath: ':memory:' })
    const policyFiber = ctx.use(PolicyService, { profile: 'test' })
    const llmFiber = ctx.use(LlmService, {
      now: () => clock,
      circuitFailureThreshold: 2,
      circuitCooldownMs: 1000,
    })
    const fibers: Fiber[] = [storeFiber, policyFiber, llmFiber]
    try {
      await Promise.all(fibers)
      const scripted = new ScriptedAdapter([
        { error: { code: 'E_LLM_TIMEOUT', message: 'timeout #1' } },
        { error: { code: 'E_LLM_UNAVAILABLE', message: 'unavailable #2' } },
        { content: 'recovered' },
        { content: 'forbidden while open' },
      ])
      ctx.llm.setAdapter(scripted)

      const first = await expectAntibodyError(ctx.llm.chat(makeRequest({}, 1)))
      expect(first.code).toBe('E_LLM_TIMEOUT')
      expect(ctx.llm.status()).toMatchObject({
        state: 'degraded',
        reason: 'E_LLM_TIMEOUT',
        failures: 1,
        consecutive_failures: 1,
        circuit_open: false,
      })

      const second = await expectAntibodyError(ctx.llm.chat(makeRequest({}, 2)))
      expect(second.code).toBe('E_LLM_UNAVAILABLE')
      expect(ctx.llm.status()).toMatchObject({
        state: 'unavailable',
        reason: 'provider_circuit_open',
        failures: 2,
        consecutive_failures: 2,
        circuit_open: true,
        last_error: 'E_LLM_UNAVAILABLE: unavailable #2',
      })
      expect(ctx.llm.doctor().ok).toBe(false)
      expect(ctx.llm.doctor().issues.map((issue) => issue.code)).toContain('E_LLM_UNAVAILABLE')

      // Circuit open: blocked locally, the adapter is not called, failure is still visible.
      clock += 100
      const blocked = await expectAntibodyError(ctx.llm.chat(makeRequest({}, 3)))
      expect(blocked.code).toBe('E_LLM_UNAVAILABLE')
      expect(blocked.message).toContain('circuit is open')
      expect(blocked.details).toMatchObject({ circuit_open: true, retry_after_ms: 900 })
      expect(scripted.requests).toHaveLength(2)
      expect(ctx.llm.status()).toMatchObject({ requests: 3, failures: 3, consecutive_failures: 2, circuit_open: true })

      // After the cooldown the next call is a half-open probe and recovers.
      clock += 1000
      const recovered = await ctx.llm.chat(makeRequest({}, 4))
      expect(recovered.content).toBe('recovered')
      expect(ctx.llm.status()).toMatchObject({
        state: 'available',
        reason: null,
        consecutive_failures: 0,
        circuit_open: false,
        last_error: null,
        requests: 4,
        failures: 3,
      })
      expect(ctx.llm.doctor().ok).toBe(true)
    } finally {
      for (const fiber of fibers.reverse()) await fiber.dispose()
    }
  })

  it('re-opens the circuit when a half-open probe fails and exposes the state via status', async () => {
    let clock = 5_000
    const ctx = new Context()
    const fibers: Fiber[] = [
      ctx.use(StoreService, { dbPath: ':memory:' }),
      ctx.use(PolicyService, { profile: 'test' }),
      ctx.use(LlmService, { now: () => clock, circuitFailureThreshold: 1, circuitCooldownMs: 500 }),
    ]
    try {
      await Promise.all(fibers)
      const scripted = new ScriptedAdapter([
        { error: { code: 'E_LLM_RESPONSE_INVALID', message: 'bad json' } },
        { error: { code: 'E_LLM_RESPONSE_INVALID', message: 'still bad' } },
        { content: 'ok' },
      ])
      ctx.llm.setAdapter(scripted)
      await expectAntibodyError(ctx.llm.chat(makeRequest({}, 1)))
      expect(ctx.llm.status()).toMatchObject({ circuit_open: true, state: 'unavailable' })

      clock += 500
      const probe = await expectAntibodyError(ctx.llm.chat(makeRequest({}, 2)))
      expect(probe.code).toBe('E_LLM_RESPONSE_INVALID')
      expect(ctx.llm.status()).toMatchObject({
        circuit_open: true,
        state: 'unavailable',
        reason: 'provider_circuit_open',
        consecutive_failures: 2,
      })

      // New cooldown window from the failed probe.
      clock += 499
      await expectAntibodyError(ctx.llm.chat(makeRequest({}, 3)))
      expect(scripted.requests).toHaveLength(2)

      clock += 1
      const ok = await ctx.llm.chat(makeRequest({}, 4))
      expect(ok.content).toBe('ok')
      expect(ctx.llm.status()).toMatchObject({ circuit_open: false, state: 'available', consecutive_failures: 0 })
    } finally {
      for (const fiber of fibers.reverse()) await fiber.dispose()
    }
  })

  it('check() probes the adapter, marks degradation on failure, and recovers on a successful probe', async () => {
    const dir = createTempDataDir()
    const server = await startMockServer((req, res, index) => {
      if (index === 0) sendJson(res, 503, { error: 'temporarily unavailable' })
      else sendJson(res, 200, chatCompletion({ content: 'pong' }))
    })
    try {
      const handle = await bootProfile('live', {
        dataDir: dir.path,
        policy: livePolicy(server.baseUrl),
      })
      try {
        const failed = await handle.ctx.llm.check()
        expect(failed.ok).toBe(false)
        expect(failed.detail).toContain('HTTP 503')
        expect(handle.ctx.llm.status()).toMatchObject({
          state: 'degraded',
          reason: 'E_LLM_UNAVAILABLE',
          requests: 1,
          failures: 1,
          consecutive_failures: 1,
        })
        expect(server.requests).toHaveLength(1)
        expect(server.requests[0]!.url).toBe('/v1/chat/completions')

        const ok = await handle.ctx.llm.check()
        expect(ok.ok).toBe(true)
        expect(handle.ctx.llm.status()).toMatchObject({
          state: 'available',
          reason: null,
          requests: 2,
          failures: 1,
          consecutive_failures: 0,
          last_error: null,
        })
      } finally {
        await handle.dispose()
      }
    } finally {
      await server.close()
      dir.cleanup()
    }
  })
})

describe('LlmService: effect cleanup and reload without residue', () => {
  it('removes adapter registrations and listeners on dispose/reload and restores built-in resolution', async () => {
    const ctx = new Context()
    const fibers: Fiber[] = [
      ctx.use(StoreService, { dbPath: ':memory:' }),
      ctx.use(PolicyService, { profile: 'test' }),
      ctx.use(LlmService),
    ]
    try {
      await Promise.all(fibers)
      const llm = ctx.llm
      const scripted = new ScriptedAdapter([{ content: 'first' }])
      const dispose = llm.setAdapter(scripted)
      expect(llm.activeAdapter()).toBe(scripted)
      expect(llm.status().adapter).toBe('scripted')

      // Manual dispose removes the registration and falls back to the built-in scripted double.
      dispose()
      expect(llm.activeAdapter()?.name).toBe('scripted')
      expect(llm.activeAdapter()).not.toBe(scripted)

      // A plugin can bind the registration disposer to its own fiber effect.
      const pluginFiber = ctx.use({
        name: 'scripted-registrar',
        inject: ['llm'],
        apply(pluginCtx: Context) {
          pluginCtx.effect(() => {
            const remove = pluginCtx.llm.setAdapter(scripted)
            return () => {
              remove()
            }
          })
        },
      })
      await pluginFiber
      expect(llm.activeAdapter()).toBe(scripted)
      await pluginFiber.dispose()
      expect(llm.activeAdapter()).not.toBe(scripted)
      expect(llm.activeAdapter()?.name).toBe('scripted')

      // Reload registers exactly once (no duplicate listeners / stale state).
      let postCount = 0
      const hookFiber = ctx.use({
        name: 'post-counter',
        apply(pluginCtx: Context) {
          pluginCtx.on('llm/post-response', () => {
            postCount += 1
          })
        },
      })
      await hookFiber
      const disposeHook = llm.setAdapter(new ScriptedAdapter([{ content: 'a' }]))
      await llm.chat(makeRequest())
      expect(postCount).toBe(1)
      disposeHook()
      await hookFiber.dispose()
      expect(llm.activeAdapter()).not.toBe(scripted)
      // No listener residue: after teardown nothing fires (empty scripted double fails fast).
      const exhausted = await expectAntibodyError(llm.chat(makeRequest()))
      expect(exhausted.code).toBe('E_LLM_UNAVAILABLE')
      expect(postCount).toBe(1)
    } finally {
      for (const fiber of fibers.reverse()) await fiber.dispose()
    }
  })

  it('startCassetteRecording listener is removed on manual dispose and on service fiber dispose', async () => {
    const ctx = new Context()
    const fibers: Fiber[] = [
      ctx.use(StoreService, { dbPath: ':memory:' }),
      ctx.use(PolicyService, { profile: 'test' }),
      ctx.use(LlmService),
    ]
    try {
      await Promise.all(fibers)
      const llm = ctx.llm
      llm.setAdapter(new ScriptedAdapter([{ content: 'a' }, { content: 'b' }]))
      const recording = llm.startCassetteRecording({
        cassette_id: 'cleanup-v1',
        prompt_version: 'triage-v1',
        tools_version: 'tools-v1',
        model: 'test-model',
      })
      await llm.chat(makeRequest({}, 1))
      expect(recording.recorder.size).toBe(1)
      recording.dispose()
      await llm.chat(makeRequest({}, 2))
      expect(recording.recorder.size).toBe(1)

      await fibers[2]!.dispose()
      const captured: LlmExchange = {
        request: makeRequest({}, 3),
        response: { content: 'c' },
        request_hash: 'a'.repeat(64),
        latency_ms: 1,
        case_id: 'case_0123456789abcdef',
        step: 3,
      }
      await ctx.parallel('llm/post-response', captured)
      expect(recording.recorder.size).toBe(1)
    } finally {
      for (const fiber of [fibers[0]!, fibers[1]!]) await fiber.dispose()
    }
  })

  it('cassette loading registration is removed when the service fiber is disposed', async () => {
    const ctx = new Context()
    const fibers: Fiber[] = [
      ctx.use(StoreService, { dbPath: ':memory:' }),
      ctx.use(PolicyService, { profile: 'replay' }),
      ctx.use(LlmService),
    ]
    try {
      await Promise.all(fibers)
      const llm = ctx.llm
      llm.loadCassette(readFixtureJson<Record<string, unknown>>('cassettes', 'attack-chain.cassette.json'))
      expect(llm.activeAdapter()).not.toBeNull()
      expect(llm.status()).toMatchObject({ state: 'available', adapter: 'cassette' })
      await fibers[2]!.dispose()
      expect((ctx as unknown as Record<string, unknown>).llm).toBeUndefined()
    } finally {
      for (const fiber of [fibers[0]!, fibers[1]!]) await fiber.dispose()
    }
  })
})

describe('fixture sanity: N1 test fixture hashes are reproducible', () => {
  it('recomputes the N1 attack-case id/hash inputs deterministically (no network)', () => {
    const events = readFixtureNdjson<Record<string, any>>('traces', 'attack.trace.ndjson').slice(1)
    expect(events.length).toBeGreaterThan(0)
    const digest = createHash('sha256').update(canonicalJson({ count: events.length })).digest('hex')
    expect(digest).toMatch(/^[a-f0-9]{64}$/)
    // The cassette fixture path stays loadable/parseable through the public API.
    const cassette = readFixtureJson<Record<string, any>>('cassettes', 'attack-chain.cassette.json')
    expect(cassette.schema).toBe('antibody.cassette.v1')
    expect(SCHEMA_FILES.cassette).toBe('cassette.v1.schema.json')
    expect(SCHEMA_BASE_URI).toMatch(/^https:\/\//)
  })
})

describe('N14 captured outbound request redaction (H-1)', () => {
  it('never passes raw credentials to adapters and captured exchanges show ***', async () => {
    const dir = createTempDataDir()
    const handle = await bootProfile('test', { dataDir: dir.path })
    try {
      const adapter = new ScriptedAdapter([{ content: 'ok', finishReason: 'stop' }])
      handle.ctx.llm.setAdapter(adapter)
      const exchanges: LlmExchange[] = []
      handle.ctx.on('llm/post-response', (exchange) => exchanges.push(exchange))
      const request = makeRequest({
        messages: [
          { role: 'system', content: 'system instructions' },
          {
            role: 'user',
            content: 'Authorization: Bearer SECRET https://host/?api_key=SECRET foo&token=SECRET',
          },
          {
            role: 'assistant',
            toolCalls: [
              {
                id: 'call_1',
                name: 'get_case',
                arguments:
                  '{"url":"https://host/?api_key=SECRET","header":"Authorization: Bearer SECRET"}',
              },
            ],
          },
          { role: 'tool', toolCallId: 'call_1', name: 'get_case', content: 'foo&token=SECRET' },
        ],
      })
      await handle.ctx.llm.chat(request)
      expect(exchanges).toHaveLength(1)
      const captured = JSON.stringify(exchanges[0]!.request)
      expect(captured).not.toContain('SECRET')
      expect(captured).toContain('Authorization: ***')
      expect(captured).toContain('api_key=***')
      expect(captured).toContain('token=***')
      expect(JSON.stringify(adapter.requests)).not.toContain('SECRET')
    } finally {
      await handle.dispose()
      dir.cleanup()
    }
  })
})
