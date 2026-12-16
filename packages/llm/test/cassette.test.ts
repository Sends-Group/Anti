import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { AntibodyError, type ChatRequest, type LlmExchange } from '@antibody/core'
import {
  CassetteAdapter,
  CassetteRecorder,
  computeRequestHash,
  loadCassette,
  parseCassette,
} from '@antibody/llm'
import { createTempDataDir, fixturePath } from '@antibody/testkit'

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

function makeCassette(request: ChatRequest, response: Record<string, unknown>, extra: Record<string, unknown> = {}) {
  return {
    schema: 'antibody.cassette.v1',
    cassette_id: 'unit-cassette-v1',
    prompt_version: 'triage-v1',
    tools_version: 'tools-v1',
    model: 'test-model',
    created_at: '2026-12-16T05:00:00.000Z',
    entries: [
      {
        schema: 'antibody.llm_cassette_entry.v1',
        case_id: request.metadata!.caseId!,
        step: request.metadata!.step!,
        request_hash: computeRequestHash(request),
        prompt_version: 'triage-v1',
        tools_version: 'tools-v1',
        model: 'test-model',
        response,
        latency_ms: 25,
        recorded_at: '2026-12-16T05:00:00.000Z',
      },
    ],
    ...extra,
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

describe('cassette loading and validation', () => {
  it('loads and validates the fixture cassettes', () => {
    const cassette = loadCassette(fixturePath('cassettes', 'attack-chain.cassette.json'))
    expect(cassette.cassette_id).toBe('attack-chain-v1')
    expect(cassette.entries).toHaveLength(2)
    const adapter = new CassetteAdapter({ path: fixturePath('cassettes', 'fallback-error.cassette.json') })
    expect(adapter.stats()).toMatchObject({ loaded: true, entries: 1, hits: 0, misses: 0 })
    expect(adapter.capabilities()).toMatchObject({ cassette: true, loaded: true, cassette_id: 'fallback-error-v1' })
  })

  it('rejects malformed cassettes with E_CONFIG_INVALID', () => {
    let thrown: unknown
    try {
      parseCassette({ schema: 'antibody.cassette.v1', cassette_id: 'x', prompt_version: 'triage-v1', tools_version: 'tools-v1', model: 'm', entries: [] })
    } catch (error) {
      thrown = error
    }
    expect(thrown).toBeInstanceOf(AntibodyError)
    expect((thrown as AntibodyError).code).toBe('E_CONFIG_INVALID')
    expect(() => loadCassette('/nonexistent/cassette.json')).toThrowError(AntibodyError)
  })
})

describe('CassetteAdapter replay', () => {
  it('replays tool_calls, content and usage for a matching (case_id, step) + request_hash', async () => {
    const request = makeRequest()
    const cassette = makeCassette(request, {
      content: null,
      tool_calls: [
        { id: 'call_1', name: 'get_case', arguments: '{}' },
        { id: 'call_2', name: 'query_events', arguments: '{"limit":100}' },
      ],
      finish_reason: 'tool_calls',
      usage: { prompt_tokens: 900, completion_tokens: 60, total_tokens: 960 },
      error: null,
    })
    const adapter = new CassetteAdapter({ cassette })
    const response = await adapter.chat(request)
    expect(response.toolCalls).toEqual([
      { id: 'call_1', name: 'get_case', arguments: '{}' },
      { id: 'call_2', name: 'query_events', arguments: '{"limit":100}' },
    ])
    expect(response.content).toBeUndefined()
    expect(response.finishReason).toBe('tool_calls')
    expect(response.usage).toEqual({ promptTokens: 900, completionTokens: 60, totalTokens: 960 })
    expect(response.rawMeta).toMatchObject({ cassette_id: 'unit-cassette-v1', recorded: true, recorded_latency_ms: 25 })
    expect(adapter.stats()).toMatchObject({ hits: 1, misses: 0 })
  })

  it('fails with E_CASSETTE_MISS / E_CASSETTE_MISMATCH and never touches the network', async () => {
    const request = makeRequest()
    const cassette = makeCassette(request, { content: '{"verdict":"benign"}', tool_calls: [], finish_reason: 'stop', usage: null, error: null })
    const adapter = new CassetteAdapter({ cassette })

    const originalFetch = globalThis.fetch
    let fetchCalls = 0
    globalThis.fetch = (async () => {
      fetchCalls += 1
      throw new Error('network forbidden in cassette replay')
    }) as typeof fetch
    try {
      // Missing entry for another step.
      const miss = await expectAntibodyError(adapter.chat(makeRequest({}, 9)))
      expect(miss.code).toBe('E_CASSETTE_MISS')
      expect(miss.details).toMatchObject({ case_id: 'case_0123456789abcdef', step: 9 })

      // Missing lookup metadata.
      const noMeta = await expectAntibodyError(
        adapter.chat({ model: 'test-model', messages: [{ role: 'user', content: 'x' }] }),
      )
      expect(noMeta.code).toBe('E_CASSETTE_MISS')

      // Changed request content -> hash mismatch.
      const changed = makeRequest({ messages: [{ role: 'system', content: 'changed' }] })
      const mismatch = await expectAntibodyError(adapter.chat(changed))
      expect(mismatch.code).toBe('E_CASSETTE_MISMATCH')
      expect(mismatch.details).toMatchObject({
        case_id: 'case_0123456789abcdef',
        step: 1,
        expected_hash: computeRequestHash(request),
        actual_hash: computeRequestHash(changed),
      })

      // Prompt/tools version drift is detected even if content is unchanged.
      const drift = makeRequest({ metadata: { ...request.metadata!, promptVersion: 'triage-v2' } })
      const driftError = await expectAntibodyError(adapter.chat(drift))
      expect(driftError.code).toBe('E_CASSETTE_MISMATCH')

      // Unloaded cassette.
      const unloaded = new CassetteAdapter()
      const unloadedError = await expectAntibodyError(unloaded.chat(request))
      expect(unloadedError.code).toBe('E_CASSETTE_MISS')
      expect((await unloaded.check()).ok).toBe(false)

      expect(fetchCalls).toBe(0)
      expect(adapter.stats()).toMatchObject({ hits: 0, misses: 4 })
    } finally {
      globalThis.fetch = originalFetch
    }
  })

  it('replays a recorded error entry as a classified non-retryable E_LLM_* failure', async () => {
    const request = makeRequest()
    const cassette = makeCassette(request, {
      content: null,
      tool_calls: [],
      finish_reason: null,
      usage: null,
      error: { code: 'E_LLM_TIMEOUT', message: 'simulated timeout for offline fallback' },
    })
    const adapter = new CassetteAdapter({ cassette })
    const error = await expectAntibodyError(adapter.chat(request))
    expect(error.code).toBe('E_LLM_TIMEOUT')
    expect(error.message).toContain('simulated timeout')
    expect(error.details).toMatchObject({ recorded: true, retryable: false, case_id: request.metadata!.caseId, step: 1 })
    expect(adapter.stats()).toMatchObject({ hits: 1, misses: 0 })
  })

  it('detects hash mismatch against the N1 fixture cassette instead of silently passing', async () => {
    const adapter = new CassetteAdapter({ path: fixturePath('cassettes', 'attack-chain.cassette.json') })
    const request = makeRequest({}, 1)
    request.metadata = { ...request.metadata!, caseId: 'case_2319a88aef29fa00' }
    const error = await expectAntibodyError(adapter.chat(request))
    expect(error.code).toBe('E_CASSETTE_MISMATCH')
    expect((await adapter.check()).ok).toBe(true)
  })
})

describe('CassetteRecorder', () => {
  it('records redacted responses via exchanges, dedupes by (case_id, step) and writes a valid cassette', async () => {
    const dir = createTempDataDir()
    try {
      const recorder = new CassetteRecorder(
        {
          cassette_id: 'recorded-v1',
          prompt_version: 'triage-v1',
          tools_version: 'tools-v1',
          model: 'test-model',
          created_at: '2026-12-16T05:00:00.000Z',
        },
        { now: () => Date.parse('2026-12-16T05:00:01.000Z') },
      )
      const request = makeRequest()
      const response = {
        content: 'echo API_KEY=supersecret',
        toolCalls: [{ id: 'call_1', name: 'get_case', arguments: '{"token":"tok_999","flag":"--password hunter2"}' }],
        finishReason: 'tool_calls',
        usage: { promptTokens: 10, completionTokens: 5, totalTokens: 15 },
      }
      const exchange: LlmExchange = {
        request,
        response,
        request_hash: computeRequestHash(request),
        latency_ms: 42,
        case_id: request.metadata!.caseId,
        step: 1,
      }
      recorder.recordExchange(exchange)
      // Same (case_id, step) overwrites the previous entry.
      recorder.recordExchange({ ...exchange, latency_ms: 50 })
      expect(recorder.size).toBe(1)
      expect(recorder.entries()).toHaveLength(1)
      expect(recorder.entries()[0]!.latency_ms).toBe(50)

      const cassette = recorder.toCassette()
      expect(cassette.schema).toBe('antibody.cassette.v1')
      expect(cassette.entries[0]!.response.content).toBe('echo API_KEY=***')
      expect(cassette.entries[0]!.response.tool_calls![0]!.arguments).toContain('"token":"***"')
      expect(cassette.entries[0]!.response.tool_calls![0]!.arguments).toContain('--password ***')
      expect(cassette.entries[0]!.response.usage).toEqual({
        prompt_tokens: 10,
        completion_tokens: 5,
        total_tokens: 15,
      })
      expect(cassette.entries[0]!.recorded_at).toBe('2026-12-16T05:00:01.000Z')

      const path = join(dir.path, 'nested', 'recorded.cassette.json')
      recorder.write(path)
      const text = readFileSync(path, 'utf8')
      expect(text).not.toMatch(/supersecret|tok_999|hunter2/)
      expect(text).not.toContain('local-demo-key')

      const replay = new CassetteAdapter({ path })
      const replayed = await replay.chat(request)
      expect(replayed.content).toBe('echo API_KEY=***')
      expect(replayed.toolCalls![0]!.arguments).toContain('"token":"***"')
      expect(replayed.usage).toEqual({ promptTokens: 10, completionTokens: 5, totalTokens: 15 })
      expect(replay.stats()).toMatchObject({ hits: 1, misses: 0 })
    } finally {
      dir.cleanup()
    }
  })

  it('records error exchanges (bounded to cassette error codes) and replays them as errors', async () => {
    const recorder = new CassetteRecorder(
      {
        cassette_id: 'error-v1',
        prompt_version: 'triage-v1',
        tools_version: 'tools-v1',
        model: 'test-model',
        created_at: '2026-12-16T05:00:00.000Z',
      },
      { now: () => 0 },
    )
    const request = makeRequest()
    recorder.recordExchange({
      request,
      error: { code: 'E_LLM_TIMEOUT', message: 'timeout with token=tok_secret' },
      request_hash: computeRequestHash(request),
      latency_ms: 30000,
      case_id: request.metadata!.caseId,
      step: 1,
    })
    const cassette = recorder.toCassette()
    expect(cassette.entries[0]!.response.error).toEqual({
      code: 'E_LLM_TIMEOUT',
      message: 'timeout with token=***',
    })
    const adapter = new CassetteAdapter({ cassette })
    const error = await expectAntibodyError(adapter.chat(request))
    expect(error.code).toBe('E_LLM_TIMEOUT')
    expect(error.details).toMatchObject({ recorded: true })
  })
})
