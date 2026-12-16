import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { AntibodyError, type ChatRequest } from '@antibody/core'
import { MAX_RESPONSE_BODY_BYTES, OpenAiCompatibleAdapter } from '@antibody/llm'
import { chatCompletion, delay, sendJson, startMockServer } from './helpers.js'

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

function request(overrides: Partial<ChatRequest> = {}): ChatRequest {
  return {
    model: 'test-model',
    messages: [
      { role: 'system', content: 'system instructions' },
      { role: 'user', content: 'untrusted event data' },
    ],
    params: { temperature: 0, maxTokens: 256 },
    ...overrides,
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

describe('OpenAiCompatibleAdapter: native tools / tool_calls', () => {
  it('POSTs /chat/completions with tools, tool_calls history, temperature 0 and maps the response', async () => {
    process.env[KEY_ENV] = 'local-demo-key'
    const server = await startMockServer((req, res) => {
      sendJson(
        res,
        200,
        chatCompletion({
          toolCalls: [
            { id: 'call_abc', name: 'get_case', arguments: '{"limit":5}' },
            { id: 'call_def', name: 'query_events', arguments: { limit: 100 } },
          ],
          usage: { prompt_tokens: 900, completion_tokens: 60, total_tokens: 960 },
        }),
      )
    })
    try {
      const adapter = new OpenAiCompatibleAdapter({
        base_url: server.baseUrl,
        model: 'test-model',
        retry_base_delay_ms: 1,
      })
      const chatRequest = request({
        messages: [
          { role: 'system', content: 'system instructions' },
          { role: 'user', content: 'case packet' },
          {
            role: 'assistant',
            toolCalls: [{ id: 'call_0', name: 'get_case', arguments: '{}' }],
          },
          { role: 'tool', toolCallId: 'call_0', name: 'get_case', content: '{"ok":true}' },
        ],
        tools: [
          {
            name: 'get_case',
            description: 'Fetch the case packet',
            parameters: { type: 'object', properties: {} },
          },
        ],
        toolChoice: 'auto',
        responseFormat: { type: 'json_object' },
      })
      const response = await adapter.chat(chatRequest)

      expect(server.requests).toHaveLength(1)
      const seen = server.requests[0]!
      expect(seen.method).toBe('POST')
      expect(seen.url).toBe('/v1/chat/completions')
      expect(seen.headers.authorization).toBe('Bearer local-demo-key')
      const body = seen.json()
      expect(body.model).toBe('test-model')
      expect(body.temperature).toBe(0)
      expect(body.max_tokens).toBe(256)
      expect(body.stream).toBe(false)
      expect(body.response_format).toEqual({ type: 'json_object' })
      expect(body.tool_choice).toBe('auto')
      expect(body.tools).toEqual([
        {
          type: 'function',
          function: {
            name: 'get_case',
            description: 'Fetch the case packet',
            parameters: { type: 'object', properties: {} },
          },
        },
      ])
      expect(body.messages[2].tool_calls).toEqual([
        { id: 'call_0', type: 'function', function: { name: 'get_case', arguments: '{}' } },
      ])
      expect(body.messages[3]).toMatchObject({
        role: 'tool',
        tool_call_id: 'call_0',
        content: '{"ok":true}',
      })

      expect(response.toolCalls).toEqual([
        { id: 'call_abc', name: 'get_case', arguments: '{"limit":5}' },
        { id: 'call_def', name: 'query_events', arguments: '{"limit":100}' },
      ])
      expect(response.finishReason).toBe('tool_calls')
      expect(response.usage).toEqual({ promptTokens: 900, completionTokens: 60, totalTokens: 960 })
      expect(response.rawMeta).toMatchObject({ adapter: 'openai-compatible', endpoint_local: true })
      expect(JSON.stringify(response)).not.toContain('local-demo-key')
    } finally {
      await server.close()
    }
  })

  it('returns plain content and omits the Authorization header when the key env is unset', async () => {
    const server = await startMockServer((req, res) => {
      sendJson(res, 200, chatCompletion({ content: '{"verdict":"benign"}', usage: { prompt_tokens: 5, completion_tokens: 2 } }))
    })
    try {
      const adapter = new OpenAiCompatibleAdapter({ base_url: server.baseUrl, model: 'test-model' })
      const response = await adapter.chat(request())
      expect(response.content).toBe('{"verdict":"benign"}')
      expect(response.finishReason).toBe('stop')
      expect(response.usage).toEqual({ promptTokens: 5, completionTokens: 2, totalTokens: 7 })
      expect(server.requests[0]!.headers.authorization).toBeUndefined()
    } finally {
      await server.close()
    }
  })
})

describe('OpenAiCompatibleAdapter: prompt-json tool mode', () => {
  it('injects the tool protocol, omits native tools and parses tool_calls envelopes', async () => {
    const server = await startMockServer((req, res, index) => {
      if (index === 0) {
        sendJson(
          res,
          200,
          chatCompletion({
            content: '```json\n{"tool_calls":[{"name":"get_case","arguments":{}},{"name":"query_events","arguments":"{\\"limit\\":50}"}]}\n```',
          }),
        )
      } else if (index === 1) {
        sendJson(res, 200, chatCompletion({ content: '{"verdict":"benign","confidence":0.9}' }))
      } else {
        sendJson(res, 200, chatCompletion({ content: 'plain model prose' }))
      }
    })
    try {
      const adapter = new OpenAiCompatibleAdapter({
        base_url: server.baseUrl,
        model: 'test-model',
        tool_mode: 'prompt-json',
      })
      const tools = [
        { name: 'get_case', description: 'case packet', parameters: { type: 'object', properties: {} } },
        { name: 'query_events', description: 'events', parameters: { type: 'object', properties: {} } },
      ]

      const first = await adapter.chat(request({ tools, toolChoice: 'auto' }))
      const body = server.requests[0]!.json()
      expect(body.tools).toBeUndefined()
      expect(body.tool_choice).toBeUndefined()
      expect(body.messages[0].role).toBe('system')
      expect(body.messages[0].content).toContain('Tool protocol')
      expect(body.messages[0].content).toContain('get_case')
      expect(body.messages[0].content).toContain('query_events')
      expect(first.toolCalls).toEqual([
        { id: 'call_1', name: 'get_case', arguments: '{}' },
        { id: 'call_2', name: 'query_events', arguments: '{"limit":50}' },
      ])
      expect(first.finishReason).toBe('tool_calls')
      expect(first.content).toBeUndefined()

      const second = await adapter.chat(request({ tools }))
      expect(second.content).toBe('{"verdict":"benign","confidence":0.9}')
      expect(second.toolCalls).toBeUndefined()

      const third = await adapter.chat(request({ tools }))
      expect(third.content).toBe('plain model prose')
    } finally {
      await server.close()
    }
  })
})

describe('OpenAiCompatibleAdapter: timeout, retry and error classification', () => {
  it('retries a timeout and succeeds on the next attempt', async () => {
    const server = await startMockServer(async (req, res, index) => {
      if (index === 0) {
        await delay(150)
        if (!res.destroyed) sendJson(res, 200, chatCompletion({ content: 'late' }))
        return
      }
      sendJson(res, 200, chatCompletion({ content: 'ok after timeout' }))
    })
    try {
      const adapter = new OpenAiCompatibleAdapter({
        base_url: server.baseUrl,
        model: 'test-model',
        timeout_ms: 40,
        retries: 1,
        retry_base_delay_ms: 1,
      })
      const response = await adapter.chat(request())
      expect(response.content).toBe('ok after timeout')
      expect(server.requests).toHaveLength(2)
    } finally {
      await server.close()
    }
  })

  it('classifies an exhausted timeout as E_LLM_TIMEOUT with bounded attempts', async () => {
    const server = await startMockServer(async (req, res) => {
      await delay(120)
      if (!res.destroyed) sendJson(res, 200, chatCompletion({ content: 'late' }))
    })
    try {
      const adapter = new OpenAiCompatibleAdapter({
        base_url: server.baseUrl,
        model: 'test-model',
        timeout_ms: 30,
        retries: 0,
      })
      const error = await expectAntibodyError(adapter.chat(request()))
      expect(error.code).toBe('E_LLM_TIMEOUT')
      expect(error.details).toMatchObject({ attempts: 1, retryable: false, timeout_ms: 30 })
    } finally {
      await server.close()
    }
  })

  it('retries 429/5xx with backoff up to the configured bound, then classifies', async () => {
    const server = await startMockServer((req, res, index) => {
      if (index === 0) sendJson(res, 500, { error: 'boom' })
      else if (index === 1) sendJson(res, 429, { error: 'slow down' })
      else sendJson(res, 200, chatCompletion({ content: 'recovered' }))
    })
    try {
      const adapter = new OpenAiCompatibleAdapter({
        base_url: server.baseUrl,
        model: 'test-model',
        retries: 2,
        retry_base_delay_ms: 1,
      })
      const response = await adapter.chat(request())
      expect(response.content).toBe('recovered')
      expect(server.requests).toHaveLength(3)

      const alwaysFail = await startMockServer((req, res) => sendJson(res, 503, { error: 'down' }))
      try {
        const failing = new OpenAiCompatibleAdapter({
          base_url: alwaysFail.baseUrl,
          model: 'test-model',
          retries: 2,
          retry_base_delay_ms: 1,
        })
        const error = await expectAntibodyError(failing.chat(request()))
        expect(error.code).toBe('E_LLM_UNAVAILABLE')
        expect(error.details).toMatchObject({ attempts: 3, status: 503, retryable: false })
        expect(alwaysFail.requests).toHaveLength(3)
      } finally {
        await alwaysFail.close()
      }
    } finally {
      await server.close()
    }
  })

  it('does not retry 4xx auth/model errors and classifies them as E_LLM_UNAVAILABLE', async () => {
    const server = await startMockServer((req, res) => sendJson(res, 401, { error: 'unauthorized' }))
    try {
      const adapter = new OpenAiCompatibleAdapter({
        base_url: server.baseUrl,
        model: 'test-model',
        retries: 2,
        retry_base_delay_ms: 1,
      })
      const error = await expectAntibodyError(adapter.chat(request()))
      expect(error.code).toBe('E_LLM_UNAVAILABLE')
      expect(error.details).toMatchObject({ attempts: 1, status: 401, retryable: false })
      expect(server.requests).toHaveLength(1)
    } finally {
      await server.close()
    }
  })

  it('classifies malformed JSON / missing choices as E_LLM_RESPONSE_INVALID and network failure as E_LLM_UNAVAILABLE', async () => {
    const badJson = await startMockServer((req, res) => {
      res.statusCode = 200
      res.setHeader('content-type', 'application/json')
      res.end('not json')
    })
    try {
      const adapter = new OpenAiCompatibleAdapter({
        base_url: badJson.baseUrl,
        model: 'test-model',
        retries: 1,
        retry_base_delay_ms: 1,
      })
      const error = await expectAntibodyError(adapter.chat(request()))
      expect(error.code).toBe('E_LLM_RESPONSE_INVALID')
      expect(error.details).toMatchObject({ attempts: 2, retryable: false })
      expect(badJson.requests).toHaveLength(2)
    } finally {
      await badJson.close()
    }

    const noChoices = await startMockServer((req, res) => sendJson(res, 200, { choices: [] }))
    try {
      const adapter = new OpenAiCompatibleAdapter({
        base_url: noChoices.baseUrl,
        model: 'test-model',
        retries: 0,
      })
      const error = await expectAntibodyError(adapter.chat(request()))
      expect(error.code).toBe('E_LLM_RESPONSE_INVALID')
    } finally {
      await noChoices.close()
    }

    // Connection refused on a closed loopback port.
    const closed = await startMockServer(() => undefined)
    const closedBaseUrl = closed.baseUrl
    await closed.close()
    const adapter = new OpenAiCompatibleAdapter({
      base_url: closedBaseUrl,
      model: 'test-model',
      retries: 1,
      retry_base_delay_ms: 1,
    })
    const networkError = await expectAntibodyError(adapter.chat(request()))
    expect(networkError.code).toBe('E_LLM_UNAVAILABLE')
    expect(networkError.details).toMatchObject({ network_error: true, attempts: 2, retryable: false })
  })

  it('honors a caller AbortSignal without retrying', async () => {
    const server = await startMockServer(async (req, res) => {
      await delay(200)
      if (!res.destroyed) sendJson(res, 200, chatCompletion({ content: 'late' }))
    })
    try {
      const adapter = new OpenAiCompatibleAdapter({
        base_url: server.baseUrl,
        model: 'test-model',
        timeout_ms: 5000,
        retries: 2,
      })
      const controller = new AbortController()
      setTimeout(() => controller.abort(), 15)
      const error = await expectAntibodyError(adapter.chat(request(), controller.signal))
      expect(error.code).toBe('E_LLM_TIMEOUT')
      expect(error.details).toMatchObject({ aborted: true, attempts: 1, retryable: false })
    } finally {
      await server.close()
    }
  })
})

describe('OpenAiCompatibleAdapter: endpoint and API key safety', () => {
  it('rejects unconfirmed external endpoints and invalid URLs with E_ENDPOINT_INVALID', () => {
    for (const config of [
      { base_url: 'https://api.example.com/v1', endpoint_confirmed: false },
      { base_url: 'not-a-url' },
      { base_url: 'http://user:pass@127.0.0.1:3425/v1' },
    ]) {
      let thrown: unknown
      try {
        new OpenAiCompatibleAdapter(config)
      } catch (error) {
        thrown = error
      }
      expect(thrown).toBeInstanceOf(AntibodyError)
      expect((thrown as AntibodyError).code).toBe('E_ENDPOINT_INVALID')
    }
    const confirmed = new OpenAiCompatibleAdapter({
      base_url: 'https://api.example.com/v1',
      endpoint_confirmed: true,
    })
    expect(confirmed.endpointInfo()).toEqual({ base_url: 'https://api.example.com/v1', local: false })
  })

  it('reads the key from the env var per request and never leaks it into responses or errors', async () => {
    const secret = 'demo-secret-key-98765'
    process.env[KEY_ENV] = secret
    const server = await startMockServer((req, res, index) => {
      if (index === 0) {
        sendJson(res, 200, chatCompletion({ content: `echo ${secret} back` }))
      } else {
        sendJson(res, 401, { error: `invalid api key ${secret}` })
      }
    })
    try {
      const adapter = new OpenAiCompatibleAdapter({
        base_url: server.baseUrl,
        model: 'test-model',
        retries: 0,
      })
      expect(adapter.capabilities()).toMatchObject({ tools: true, endpoint_local: true })
      const response = await adapter.chat(request())
      expect(server.requests[0]!.headers.authorization).toBe(`Bearer ${secret}`)
      expect(response.content).toBe('echo *** back')
      expect(JSON.stringify(response)).not.toContain(secret)

      const error = await expectAntibodyError(adapter.chat(request()))
      expect(error.code).toBe('E_LLM_UNAVAILABLE')
      expect(error.message).not.toContain(secret)
      expect(JSON.stringify(error)).not.toContain(secret)
      expect(JSON.stringify(error.details)).toContain('***')
    } finally {
      await server.close()
    }
  })

  it('probe check() reports ok for a valid chat/completions response and false for failures', async () => {
    const server = await startMockServer((req, res, index) => {
      if (index === 0) sendJson(res, 200, chatCompletion({ content: 'pong' }))
      else sendJson(res, 500, { error: 'down' })
    })
    try {
      const adapter = new OpenAiCompatibleAdapter({ base_url: server.baseUrl, model: 'test-model' })
      expect(await adapter.check()).toMatchObject({ ok: true })
      const failed = await adapter.check()
      expect(failed.ok).toBe(false)
      expect(failed.detail).toContain('HTTP 500')
      const body = server.requests[0]!.json()
      expect(body).toMatchObject({ model: 'test-model', max_tokens: 1, temperature: 0 })
    } finally {
      await server.close()
    }
  })
})

describe('N14 LLM response bounds and redirect policy (M-7)', () => {
  it('rejects oversized model responses with E_LLM_RESPONSE_INVALID without unbounded reads', async () => {
    const server = await startMockServer((req, res) => {
      const huge = chatCompletion({ content: 'x'.repeat(MAX_RESPONSE_BODY_BYTES + 4096) })
      sendJson(res, 200, huge)
    })
    try {
      const adapter = new OpenAiCompatibleAdapter({
        base_url: server.baseUrl,
        model: 'test-model',
        retries: 0,
      })
      const error = await expectAntibodyError(adapter.chat(request()))
      expect(error.code).toBe('E_LLM_RESPONSE_INVALID')
      expect(error.details).toMatchObject({ response_too_large: true, max_bytes: MAX_RESPONSE_BODY_BYTES })
    } finally {
      await server.close()
    }
  })

  it('refuses HTTP redirects instead of following them to another endpoint', async () => {
    let targetHits = 0
    const target = await startMockServer((req, res) => {
      targetHits += 1
      sendJson(res, 200, chatCompletion({ content: 'should not be reached' }))
    })
    const redirector = await startMockServer((req, res) => {
      res.statusCode = 307
      res.setHeader('location', `${target.baseUrl}/chat/completions`)
      res.end()
    })
    try {
      const adapter = new OpenAiCompatibleAdapter({
        base_url: redirector.baseUrl,
        model: 'test-model',
        retries: 0,
      })
      const error = await expectAntibodyError(adapter.chat(request()))
      expect(error.code).toBe('E_LLM_UNAVAILABLE')
      expect(targetHits).toBe(0)
      expect(redirector.requests.length).toBeGreaterThanOrEqual(1)
    } finally {
      await redirector.close()
      await target.close()
    }
  })
})
