import { describe, expect, it } from 'vitest'
import { AntibodyError, type ChatRequest } from '@antibody/core'
import {
  canonicalRequestForHash,
  computeRequestHash,
  redactChatRequest,
  redactOutboundText,
  validateModelEndpoint,
} from '@antibody/llm'

function baseRequest(): ChatRequest {
  return {
    model: 'test-model',
    messages: [
      { role: 'system', content: 'You are a triage agent.' },
      { role: 'user', content: 'Case packet: /tmp/tool --verbose' },
      {
        role: 'assistant',
        toolCalls: [{ id: 'call_1', name: 'get_case', arguments: '{"id":"x"}' }],
      },
      { role: 'tool', toolCallId: 'call_1', name: 'get_case', content: '{"events":[]}' },
    ],
    tools: [
      {
        name: 'get_case',
        description: 'Fetch the current case packet',
        parameters: { type: 'object', properties: {} },
      },
    ],
    toolChoice: 'auto',
    responseFormat: { type: 'json_object' },
    params: { temperature: 0, maxTokens: 512 },
    metadata: {
      caseId: 'case_0123456789abcdef',
      step: 1,
      promptVersion: 'triage-v1',
      toolsVersion: 'tools-v1',
    },
  }
}

describe('model endpoint validation', () => {
  it('accepts localhost endpoints by default', () => {
    for (const url of [
      'http://127.0.0.1:3425/v1',
      'http://localhost:11434/v1',
      'http://[::1]:8080/v1',
    ]) {
      const result = validateModelEndpoint(url, false)
      expect(result.local).toBe(true)
    }
  })

  it('rejects unconfirmed external endpoints and malformed URLs with E_ENDPOINT_INVALID', () => {
    const cases: Array<[string, boolean]> = [
      ['https://api.example.com/v1', false],
      ['not-a-url', true],
      ['ftp://127.0.0.1/v1', true],
      ['http://user:pass@127.0.0.1:3425/v1', true],
    ]
    for (const [url, confirmed] of cases) {
      let thrown: unknown
      try {
        validateModelEndpoint(url, confirmed)
      } catch (error) {
        thrown = error
      }
      expect(thrown, url).toBeInstanceOf(AntibodyError)
      expect((thrown as AntibodyError).code, url).toBe('E_ENDPOINT_INVALID')
    }
  })

  it('allows an explicitly confirmed external endpoint', () => {
    const result = validateModelEndpoint('https://api.example.com/v1', true)
    expect(result.local).toBe(false)
    expect(result.url.hostname).toBe('api.example.com')
  })
})

describe('outbound redaction (llm/pre-request fallback)', () => {
  it('scrubs sensitive KEY=VALUE, JSON values, flags and JSON argv arrays while keeping benign text', () => {
    const text = [
      'argv: /usr/bin/tool --password hunter2 --verbose --api-key=abc123',
      'env API_KEY=supersecret and NORMAL=keep',
      'json {"token":"tok_999","path":"/tmp/x"}',
      'argvjson ["--token","tok_777","--port","8080"]',
    ].join('\n')
    const out = redactOutboundText(text)
    expect(out).toContain('--password ***')
    expect(out).toContain('--api-key=***')
    expect(out).toContain('--verbose')
    expect(out).toContain('API_KEY=***')
    expect(out).toContain('NORMAL=keep')
    expect(out).toContain('"token":"***"')
    expect(out).toContain('"path":"/tmp/x"')
    expect(out).toContain('"--token", "***"')
    expect(out).toContain('"--port","8080"')
    for (const secret of ['hunter2', 'abc123', 'supersecret', 'tok_999', 'tok_777']) {
      expect(out, secret).not.toContain(secret)
    }
  })

  it('scrubs configured secret values verbatim from message content and tool arguments', () => {
    const request = baseRequest()
    request.messages[1]!.content = 'leaked demo-secret-key value'
    request.messages[2]!.toolCalls![0]!.arguments = '{"x":"demo-secret-key"}'
    const redacted = redactChatRequest(request, ['demo-secret-key'])
    expect(JSON.stringify(redacted)).not.toContain('demo-secret-key')
    expect(redacted.messages[1]!.content).toBe('leaked *** value')
    expect(redacted.messages[2]!.toolCalls![0]!.arguments).toBe('{"x":"***"}')
  })

  it('redactChatRequest scrubs message content and tool arguments and drops unknown/forbidden fields', () => {
    const request = baseRequest()
    request.messages[1]!.content = 'run --password hunter2 API_KEY=supersecret'
    request.messages[2]!.toolCalls![0]!.arguments = '{"token":"tok_999"}'
    request.tools![0]!.description = 'uses --secret topsecret'
    const withExtra = {
      ...request,
      apiKey: 'sk-forbidden',
      headers: { authorization: 'Bearer forbidden' },
    } as unknown as ChatRequest

    const redacted = redactChatRequest(withExtra)
    expect(JSON.stringify(redacted)).not.toMatch(/hunter2|supersecret|tok_999|topsecret|sk-forbidden|Bearer forbidden/)
    expect(redacted.messages[1]!.content).toContain('--password ***')
    expect(redacted.messages[1]!.content).toContain('API_KEY=***')
    expect(redacted.messages[2]!.toolCalls![0]!.arguments).toContain('"token":"***"')
    expect(redacted.tools![0]!.description).toContain('--secret ***')
    expect((redacted as unknown as Record<string, unknown>).apiKey).toBeUndefined()
    expect((redacted as unknown as Record<string, unknown>).headers).toBeUndefined()
    expect(redacted.metadata).toEqual(request.metadata)
    expect(redacted.params).toEqual(request.params)
    // Input is not mutated.
    expect(withExtra.messages[1]!.content).toContain('hunter2')
  })

  it('redacts URL query params, Authorization/-H headers and --url strings outbound (H-1)', () => {
    const secrets = ['SECRET', 'hunter2', 'topsecret']
    const payload = [
      'curl -H "Authorization: Bearer SECRET" --url=https://host/?api_key=SECRET',
      'https://host/?api_key=SECRET',
      'foo&token=SECRET',
      'Authorization: Bearer SECRET',
    ].join('\n')
    const out = redactOutboundText(payload)
    for (const secret of secrets) expect(out).not.toContain(secret)
    expect(out).toContain('Authorization: ***')
    expect(out).toContain('--url=https://host/?api_key=***')
    expect(out).toContain('foo&token=***')

    const request = baseRequest()
    request.messages[1]!.content = payload
    request.messages[2]!.toolCalls![0]!.arguments = JSON.stringify({
      header: 'Authorization: Bearer SECRET',
      url: 'https://host/?api_key=SECRET',
    })
    const redacted = redactChatRequest(request, ['SECRET'])
    const serialized = JSON.stringify(redacted)
    expect(serialized).not.toContain('SECRET')
    expect(serialized).not.toContain('hunter2')
    expect(serialized).not.toContain('topsecret')
    expect(redacted.messages[2]!.toolCalls![0]!.arguments).toContain('***')
  })
})

describe('canonical request hash', () => {
  it('is a stable sha256 over model/messages/tools/params/prompt_version/tools_version', () => {
    const request = baseRequest()
    const hash = computeRequestHash(request)
    expect(hash).toMatch(/^[a-f0-9]{64}$/)
    expect(computeRequestHash(baseRequest())).toBe(hash)

    // Case id / step are lookup keys, not part of the canonical request hash.
    const otherCase = baseRequest()
    otherCase.metadata = { ...otherCase.metadata, caseId: 'case_fedcba9876543210', step: 4 }
    expect(computeRequestHash(otherCase)).toBe(hash)

    // Every canonical field affects the hash.
    const mutations: Array<(draft: ChatRequest) => void> = [
      (d) => (d.model = 'other-model'),
      (d) => (d.messages[1]!.content = 'changed'),
      (d) => (d.tools = []),
      (d) => (d.params = { temperature: 0.5 }),
      (d) => (d.metadata!.promptVersion = 'triage-v2'),
      (d) => (d.metadata!.toolsVersion = 'tools-v2'),
    ]
    for (const mutate of mutations) {
      const draft = baseRequest()
      mutate(draft)
      expect(computeRequestHash(draft)).not.toBe(hash)
    }
    expect(canonicalRequestForHash(request).prompt_version).toBe('triage-v1')
    expect(canonicalRequestForHash(request).tools_version).toBe('tools-v1')
  })
})
