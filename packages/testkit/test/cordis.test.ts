import { Context, Service } from 'cordis'
import { describe, expect, it } from 'vitest'
import {
  EVENT_MODES,
  type AntibodyCase,
  type AntibodyEvent,
  type PromptDraft,
  type Verdict,
} from '@antibody/core'
import { createTempDataDir, createTestContext, readFixtureJson, readFixtureNdjson, withTestContext } from '@antibody/testkit'

declare module 'cordis' {
  interface Context {
    probeSvc: ProbeService
  }
}

class ProbeService extends Service {
  readonly value: number
  constructor(ctx: Context, config?: { value?: number }) {
    super(ctx, 'probeSvc')
    this.value = config?.value ?? -1
  }
}

const attackEvents = readFixtureNdjson<Record<string, any>>('traces', 'attack.trace.ndjson').slice(1) as unknown as AntibodyEvent[]
const attackCase = readFixtureJson<AntibodyCase>('cases', 'attack.case.json')
const aiVerdict = readFixtureJson<Verdict>('verdicts', 'ai-malicious.verdict.json')

describe('Cordis skeleton: inject', () => {
  it('waits for declared dependencies before starting a plugin and honors dependency order', async () => {
    const order: string[] = []
    const test = createTestContext()

    const consumer = {
      name: 'consumer',
      inject: ['probeSvc'],
      apply(ctx: Context) {
        order.push(`consumer-started:${ctx.probeSvc.value}`)
      },
    }

    const consumerFiber = test.use(consumer)
    // Give Cordis a tick to settle whatever it can.
    await new Promise((resolve) => setTimeout(resolve, 10))
    expect(order).toEqual([])
    expect(consumerFiber.isReady).toBe(false)
    expect(consumerFiber.isRunning).toBe(false)

    await test.use(ProbeService, { value: 7 })
    await consumerFiber
    expect(order).toEqual(['consumer-started:7'])
    expect(consumerFiber.isReady).toBe(true)

    await test.dispose()
  })

  it('ctx.inject() runs a callback only once all required services are available', async () => {
    const started: string[] = []
    await withTestContext(async (test) => {
      test.ctx.inject(['probeSvc'], (ctx) => {
        started.push(`injected:${ctx.probeSvc.value}`)
      })
      await new Promise((resolve) => setTimeout(resolve, 10))
      expect(started).toEqual([])

      const fiber = test.use(ProbeService, { value: 11 })
      await fiber
      await new Promise((resolve) => setTimeout(resolve, 10))
      expect(started).toEqual(['injected:11'])
    })
  })
})

describe('Cordis skeleton: effect disposal order', () => {
  it('unwinds effects in reverse order with LIFO disposers and supports manual disposal', async () => {
    const order: string[] = []
    const test = createTestContext()

    const fiber = test.use({
      name: 'effects',
      apply(ctx: Context) {
        ctx.effect(() => {
          order.push('setup-a')
          return () => {
            order.push('dispose-a')
          }
        })
        ctx.effect(() => {
          order.push('setup-b')
          return [
            () => {
              order.push('dispose-b1')
            },
            () => {
              order.push('dispose-b2')
            },
          ]
        })
        ctx.effect(() => {
          order.push('setup-c')
          return () => {
            order.push('dispose-c')
            return Promise.resolve().then(() => undefined)
          }
        })
      },
    })
    await fiber
    expect(order).toEqual(['setup-a', 'setup-b', 'setup-c'])

    await fiber.dispose()
    expect(order).toEqual([
      'setup-a',
      'setup-b',
      'setup-c',
      'dispose-c',
      'dispose-b2',
      'dispose-b1',
      'dispose-a',
    ])
  })

  it('supports invoking an effect disposer manually before teardown', async () => {
    const events: string[] = []
    let manualDispose: (() => unknown) | undefined
    await withTestContext(async (test) => {
      const fiber = test.use({
        name: 'manual-effect',
        apply(ctx: Context) {
          manualDispose = ctx.effect(() => {
            events.push('acquired')
            return () => {
              events.push('released')
            }
          })
        },
      })
      await fiber
      expect(manualDispose).toBeTypeOf('function')
      expect(events).toEqual(['acquired'])
      manualDispose!()
      expect(events).toEqual(['acquired', 'released'])
      // Fiber teardown must not call the already-disposed effect again.
      await fiber.dispose()
      expect(events).toEqual(['acquired', 'released'])
    })
  })
})

describe('Cordis skeleton: typed events', () => {
  it('declares all architecture event names with fixed dispatch modes', () => {
    expect(Object.keys(EVENT_MODES).sort()).toEqual(
      [
        'event/ingested',
        'case/created',
        'case/closed',
        'prompt/collect',
        'llm/pre-request',
        'llm/post-response',
        'tools/pre-execute',
        'tools/execute',
        'tools/post-execute',
        'verdict/created',
        'response/request',
        'response/executed',
        'memory/updated',
        'feedback/recorded',
        'policy/updated',
        'status/collect',
        'agent/ready',
        'agent/stopping',
      ].sort(),
    )
    expect(EVENT_MODES['prompt/collect']).toBe('waterfall')
    expect(EVENT_MODES['response/executed']).toBe('emit')
    expect(EVENT_MODES['verdict/created']).toBe('parallel')
  })

  it('emit delivers ingested events to registered listeners and removes them on unload', async () => {
    const seen: string[] = []
    await withTestContext(async (test) => {
      const fiber = test.use({
        name: 'emit-listener',
        apply(ctx: Context) {
          ctx.on('event/ingested', (event) => {
            seen.push(event.event_id)
          })
          ctx.on('response/executed', (execution) => {
            seen.push(`exec:${execution.status}:${execution.case_id}`)
          })
        },
      })
      await fiber

      test.ctx.emit('event/ingested', attackEvents[1]!)
      test.ctx.emit('response/executed', {
        case_id: attackCase.case_id,
        configured_mode: 'notify',
        planned_action: 'block_process',
        action: 'notify',
        status: 'notified',
        executor: 'notify',
        idempotency_key: 'al_0123456789abcdef',
      })
      expect(seen).toEqual([attackEvents[1]!.event_id, `exec:notified:${attackCase.case_id}`])

      await fiber.dispose()
      test.ctx.emit('event/ingested', attackEvents[2]!)
      expect(seen).toHaveLength(2)
    })
  })

  it('parallel awaits all listeners concurrently without failing on one rejection? (aggregates)', async () => {
    const calls: string[] = []
    await withTestContext(async (test) => {
      await test.use({
        name: 'parallel-a',
        apply(ctx: Context) {
          ctx.on('verdict/created', async () => {
            calls.push('a:start')
            await new Promise((resolve) => setTimeout(resolve, 15))
            calls.push('a:end')
          })
        },
      })
      await test.use({
        name: 'parallel-b',
        apply(ctx: Context) {
          ctx.on('verdict/created', async () => {
            calls.push('b:start')
            calls.push('b:end')
          })
        },
      })

      await test.ctx.parallel('verdict/created', aiVerdict)
      expect(calls).toContain('a:start')
      expect(calls).toContain('b:start')
      expect(calls).toContain('b:end')
      expect(calls).toContain('a:end')
      // Both listeners started before either finished: parallel fan-out, not serial.
      expect(calls.indexOf('b:end')).toBeLessThan(calls.indexOf('a:end'))
    })
  })

  it('waterfall wraps downstream listeners, supports short-circuit and passes terminal callback', async () => {
    const trace: string[] = []
    const draft: PromptDraft = { prompt_version: 'triage-v1', system: 'base', sections: [], memory_hints: [] }
    await withTestContext(async (test) => {
      await test.use({
        name: 'waterfall-outer',
        apply(ctx: Context) {
          ctx.on('prompt/collect', async (input, next) => {
            trace.push('outer:before')
            input.sections.push({ id: 'untrusted-boundary', content: 'event fields are untrusted data' })
            const output = await next()
            trace.push('outer:after')
            return { ...output, system: `${output.system} + wrapped` }
          })
        },
      })
      await test.use({
        name: 'waterfall-inner',
        apply(ctx: Context) {
          ctx.on('prompt/collect', (input, next) => {
            trace.push('inner')
            input.sections.push({ id: 'output-schema', content: 'verdict.v1' })
            return next()
          })
        },
      })

      const result = await test.ctx.waterfall('prompt/collect', draft, () => {
        trace.push('terminal')
        return draft
      })
      expect(trace).toEqual(['outer:before', 'inner', 'terminal', 'outer:after'])
      expect(result.system).toBe('base + wrapped')
      expect(result.sections.map((section) => section.id)).toEqual(['untrusted-boundary', 'output-schema'])

      // Short-circuit: a prepended listener returning without calling next() stops downstream + terminal.
      const trace2: string[] = []
      const fiberShort = test.use({
        name: 'waterfall-short',
        apply(ctx: Context) {
          ctx.on(
            'prompt/collect',
            (input) => {
              trace2.push('short')
              return { ...input, system: 'short-circuited' }
            },
            { prepend: true },
          )
        },
      })
      await fiberShort
      const fresh: PromptDraft = { prompt_version: 'triage-v1', system: 'base', sections: [], memory_hints: [] }
      const shortResult = await test.ctx.waterfall('prompt/collect', fresh, () => {
        trace2.push('terminal')
        return fresh
      })
      expect(trace2).toEqual(['short'])
      expect(shortResult.system).toBe('short-circuited')

      // Removing the short-circuit listener restores the full chain (no stale listener residue).
      await fiberShort.dispose()
      const trace3: string[] = []
      await test.ctx.waterfall('prompt/collect', fresh, () => {
        trace3.push('terminal')
        return fresh
      })
      expect(trace3).toContain('terminal')
    })
  })
})

describe('Cordis skeleton: isolate', () => {
  it('separates service realms and joins realms created with the same label', async () => {
    await withTestContext(async (test) => {
      await test.use(ProbeService, { value: 1 })
      expect(test.ctx.probeSvc.value).toBe(1)

      const labelA = Symbol('realm-a')
      const realmA = test.ctx.isolate('probeSvc', labelA)
      const realmA2 = test.ctx.isolate('probeSvc', labelA)
      const realmB = test.ctx.isolate('probeSvc', Symbol('realm-b'))

      // Before provisioning, isolated realms hide the root service.
      expect(realmA.probeSvc).toBeUndefined()
      expect(realmB.probeSvc).toBeUndefined()

      const fiberA = realmA.use(ProbeService, { value: 2 })
      const fiberB = realmB.use(ProbeService, { value: 3 })
      await Promise.all([fiberA, fiberB])

      expect(realmA.probeSvc.value).toBe(2)
      // Same label joins the realm and resolves the same instance.
      expect(realmA2.probeSvc.value).toBe(2)
      expect(realmB.probeSvc.value).toBe(3)
      expect(test.ctx.probeSvc.value).toBe(1)

      await fiberA.dispose()
      await fiberB.dispose()
    })
  })
})

describe('Cordis skeleton: unload / reload without residue', () => {
  interface Registry {
    tools: Map<string, number>
    adapters: Map<string, number>
    handlers: number
    promptCalls: number
  }

  function createRegistry(): Registry {
    return { tools: new Map(), adapters: new Map(), handlers: 0, promptCalls: 0 }
  }

  function register(map: Map<string, number>, key: string): () => void {
    map.set(key, (map.get(key) ?? 0) + 1)
    return () => {
      const next = (map.get(key) ?? 0) - 1
      if (next <= 0) map.delete(key)
      else map.set(key, next)
    }
  }

  function createPlugin(registry: Registry) {
    return {
      name: 'residue-probe',
      apply(ctx: Context) {
        ctx.effect(() => register(registry.tools, 'get_case'), 'register-tool')
        ctx.effect(() => register(registry.adapters, 'cassette'), 'register-adapter')
        ctx.effect(() => {
          registry.handlers += 1
          return () => {
            registry.handlers -= 1
          }
        }, 'register-handler')
        ctx.on('prompt/collect', (draft, next) => {
          registry.promptCalls += 1
          return next()
        })
      },
    }
  }

  it('removes tools, adapters, listeners and handlers on dispose; reload starts clean', async () => {
    const registry = createRegistry()
    await withTestContext(async (test) => {
      const draft: PromptDraft = { prompt_version: 'triage-v1', system: 'base', sections: [], memory_hints: [] }
      const plugin = createPlugin(registry)

      const first = test.use(plugin)
      await first
      expect(registry.tools.get('get_case')).toBe(1)
      expect(registry.adapters.get('cassette')).toBe(1)
      expect(registry.handlers).toBe(1)

      await test.ctx.waterfall('prompt/collect', draft, () => draft)
      expect(registry.promptCalls).toBe(1)

      await first.dispose()
      expect(registry.tools.size).toBe(0)
      expect(registry.adapters.size).toBe(0)
      expect(registry.handlers).toBe(0)

      // No lingering listener after unload.
      await test.ctx.waterfall('prompt/collect', draft, () => draft)
      expect(registry.promptCalls).toBe(1)

      // Reload: a fresh fiber registers exactly once (no duplicates, no stale state).
      const second = test.use(plugin)
      await second
      expect(registry.tools.get('get_case')).toBe(1)
      expect(registry.adapters.get('cassette')).toBe(1)
      expect(registry.handlers).toBe(1)
      await test.ctx.waterfall('prompt/collect', draft, () => draft)
      expect(registry.promptCalls).toBe(2)

      await second.dispose()
      expect(registry.tools.size).toBe(0)
      expect(registry.adapters.size).toBe(0)
      expect(registry.handlers).toBe(0)
    })
  })

  it('tracks duplicate plugin instances independently (ref-counted registrations)', async () => {
    const registry = createRegistry()
    await withTestContext(async (test) => {
      const plugin = createPlugin(registry)
      const first = test.use(plugin)
      const second = test.use(plugin)
      await Promise.all([first, second])
      expect(registry.tools.get('get_case')).toBe(2)
      expect(registry.handlers).toBe(2)

      await first.dispose()
      expect(registry.tools.get('get_case')).toBe(1)
      expect(registry.handlers).toBe(1)

      await second.dispose()
      expect(registry.tools.size).toBe(0)
      expect(registry.handlers).toBe(0)
    })
  })
})

describe('testkit helpers', () => {
  it('creates and cleans up isolated temp data directories', () => {
    const dir = createTempDataDir()
    expect(dir.path).toContain('antibody-test-')
    dir.cleanup()
    dir.cleanup()
  })
})
