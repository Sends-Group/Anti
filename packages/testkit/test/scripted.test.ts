import { describe, expect, it } from 'vitest'
import { AntibodyError, type ChatRequest } from '@antibody/core'
import { ScriptedAdapter, createScriptedAdapter } from '@antibody/testkit'

function request(content = 'hello'): ChatRequest {
  return {
    model: 'test-model',
    messages: [{ role: 'user', content }],
    params: { temperature: 0 },
    metadata: {
      caseId: 'case_0123456789abcdef',
      step: 1,
      promptVersion: 'triage-v1',
      toolsVersion: 'tools-v1',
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

describe('testkit ScriptedAdapter', () => {
  it('plays scripted responses in order, records requests and reports capabilities/check', async () => {
    const adapter = createScriptedAdapter(
      { content: 'first', finishReason: 'stop', usage: { promptTokens: 3, completionTokens: 2 } },
      { content: null, toolCalls: [{ id: 'call_1', name: 'get_case', arguments: '{}' }], finishReason: 'tool_calls' },
    )
    expect(adapter.name).toBe('scripted')
    expect(adapter.remaining()).toBe(2)
    expect(adapter.capabilities()).toMatchObject({ scripted: true, remaining: 2, total: 2 })
    expect(await adapter.check()).toMatchObject({ ok: true })

    const first = await adapter.chat(request('one'))
    expect(first.content).toBe('first')
    expect(first.usage).toEqual({ promptTokens: 3, completionTokens: 2 })
    const second = await adapter.chat(request('two'))
    expect(second.toolCalls).toEqual([{ id: 'call_1', name: 'get_case', arguments: '{}' }])
    expect(adapter.requests.map((item) => item.messages[0]!.content)).toEqual(['one', 'two'])
    expect(adapter.remaining()).toBe(0)
    expect((await adapter.check()).ok).toBe(false)
  })

  it('supports callback steps, enqueue and returns cloned responses', async () => {
    const adapter = new ScriptedAdapter([
      (req, index) => ({ content: `${req.model}:${index}:${req.metadata?.step}` }),
    ])
    const first = await adapter.chat(request())
    expect(first.content).toBe('test-model:0:1')
    first.content = 'mutated'
    adapter.enqueue({ content: 'later' })
    expect(adapter.remaining()).toBe(1)
    expect((await adapter.chat(request())).content).toBe('later')
  })

  it('throws scripted errors with code/retryable and exhausts cleanly', async () => {
    const adapter = new ScriptedAdapter([
      { error: { code: 'E_LLM_TIMEOUT', message: 'scripted timeout', retryable: true } },
      { error: { code: 'E_LLM_RESPONSE_INVALID', message: 'bad output' } },
    ])
    const timeout = await expectAntibodyError(adapter.chat(request()))
    expect(timeout.code).toBe('E_LLM_TIMEOUT')
    expect(timeout.details).toMatchObject({ scripted: true, retryable: true })

    const invalid = await expectAntibodyError(adapter.chat(request()))
    expect(invalid.code).toBe('E_LLM_RESPONSE_INVALID')
    expect(invalid.details).toMatchObject({ scripted: true, retryable: false })

    const exhausted = await expectAntibodyError(adapter.chat(request()))
    expect(exhausted.code).toBe('E_LLM_UNAVAILABLE')
    expect(exhausted.message).toContain('exhausted')
    expect(adapter.requests).toHaveLength(3)
  })

  it('honors an aborted AbortSignal before consuming a step', async () => {
    const adapter = new ScriptedAdapter([{ content: 'never' }])
    const controller = new AbortController()
    controller.abort()
    const error = await expectAntibodyError(adapter.chat(request(), controller.signal))
    expect(error.code).toBe('E_LLM_TIMEOUT')
    expect(error.details).toMatchObject({ aborted: true, retryable: false })
    expect(adapter.remaining()).toBe(1)
    expect(adapter.requests).toHaveLength(0)
  })
})
