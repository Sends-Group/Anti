import { describe, expect, it } from 'vitest'
import { Context, type Fiber } from 'cordis'
import {
  AntibodyError,
  FIXED_TOOL_ALLOWLIST,
  canonicalJson,
  sha256Hex,
  validatePolicy,
  type AntibodyCase,
  type AntibodyEvent,
  type ToolCallRequest,
} from '@antibody/core'
import { createProfileContext, type ProfileContext } from '@antibody/control'
import { StoreService } from '@antibody/store'
import { PolicyService } from '@antibody/policy'
import { SourcesService, loadTraceFile } from '@antibody/source'
import { CasesService } from '@antibody/cases'
import { LlmService } from '@antibody/llm'
import { ToolsService } from '@antibody/tools'
import { createTempDataDir, fixturePath, readFixtureJson } from '@antibody/testkit'
import {
  BUILTIN_TOOL_NAMES,
  QUERY_MAX_LIMIT,
  validateJsonSchema,
  type ToolDefinition,
  type ToolExecuteOptions,
} from '@antibody/tools'
import type { ToolResult } from '@antibody/core'

const cleanPath = fixturePath('traces', 'clean.trace.ndjson')
const attackPath = fixturePath('traces', 'attack.trace.ndjson')
const ATTACK_CASE_ID = 'case_2319a88aef29fa00'
const EXPECTED_BASELINE_ID = 'bl_9fdf1d6641cdd383'

async function expectAntibodyError(fn: () => unknown): Promise<AntibodyError> {
  try {
    await fn()
  } catch (error) {
    expect(error).toBeInstanceOf(AntibodyError)
    return error as AntibodyError
  }
  throw new Error('expected operation to throw AntibodyError')
}

interface AttackFixture {
  handle: ProfileContext
  caseRecord: AntibodyCase
  runId: string
  call(name: string, args: unknown, options?: { rawArguments?: string; caseId?: string; id?: string }): ToolCallRequest
  invoke(
    name: string,
    args: unknown,
    options?: ToolExecuteOptions & { rawArguments?: string; caseId?: string; id?: string },
  ): Promise<ToolResult>
}

/** Tools-only Cordis context (no MemoryService) so `search_memory` stays unregistered for pre-N8 guard tests. */
async function createNoMemoryContext(
  policyRaw: Record<string, unknown>,
  dataDir: string,
): Promise<{ ctx: Context; dispose(): Promise<void> }> {
  const ctx = new Context()
  const fibers: Fiber[] = []
  const add = async (service: unknown, config?: unknown): Promise<void> => {
    const fiber = ctx.use(service as never, config as never)
    fibers.push(fiber)
    await fiber
  }
  try {
    await add(StoreService, { dataDir })
    await add(PolicyService, validatePolicy({ ...policyRaw, profile: 'replay' }))
    await add(SourcesService)
    await add(CasesService)
    await add(LlmService)
    await add(ToolsService)
  } catch (error) {
    for (const fiber of [...fibers].reverse()) await fiber.dispose().catch(() => undefined)
    throw error
  }
  return {
    ctx,
    async dispose() {
      for (const fiber of [...fibers].reverse()) await fiber.dispose()
      fibers.length = 0
    },
  }
}

async function withAttackContext<T>(
  fn: (fixture: AttackFixture) => Promise<T>,
  policyOverrides: Record<string, unknown> = {},
  includeMemory = true,
): Promise<T> {
  const dir = createTempDataDir()
  const raw = readFixtureJson<Record<string, any>>('configs', 'policy.replay.json')
  const policy = { ...raw, ...policyOverrides, data_dir: dir.path }
  let handle: ProfileContext
  let dispose: () => Promise<void>
  if (includeMemory) {
    handle = await createProfileContext('replay', { policy, dataDir: dir.path })
    dispose = () => handle.dispose()
  } else {
    const noMemory = await createNoMemoryContext(policy, dir.path)
    handle = { ctx: noMemory.ctx } as unknown as ProfileContext
    dispose = noMemory.dispose
  }
  try {
    const clean = loadTraceFile(cleanPath)
    await handle.ctx.sources.ingestTrace(cleanPath, { mode: 'learn' })
    handle.ctx.cases.learnBaselineFromEvents(clean.events, {
      traceId: clean.trace_id,
      source: 'replay',
      generatedAt: clean.events[clean.events.length - 1]!.ts,
      activate: true,
    })
    const attack = loadTraceFile(attackPath)
    await handle.ctx.sources.ingestTrace(attackPath, { mode: 'detect' })
    const stored = handle.ctx.store.getCase(ATTACK_CASE_ID)
    if (!stored) throw new Error('attack Case fixture was not created')
    const caseRecord = stored.packet as AntibodyCase
    const runId = 'run_tools_test1'
    let counter = 0

    const call: AttackFixture['call'] = (name, args, options = {}) => ({
      id: options.id ?? `call_${++counter}`,
      name,
      arguments:
        options.rawArguments !== undefined ? options.rawArguments : JSON.stringify(args ?? {}),
      case_id: options.caseId ?? ATTACK_CASE_ID,
      run_id: runId,
    })

    const invoke: AttackFixture['invoke'] = (name, args, options = {}) => {
      const { rawArguments, caseId, id, ...rest } = options
      const request = call(name, args, {
        ...(rawArguments !== undefined ? { rawArguments } : {}),
        ...(caseId !== undefined ? { caseId } : {}),
        ...(id !== undefined ? { id } : {}),
      })
      return handle.ctx.tools.execute(request, {
        case: caseRecord,
        runId,
        ...rest,
      })
    }

    return await fn({ handle, caseRecord, runId, call, invoke })
  } finally {
    await dispose().catch(() => undefined)
    dir.cleanup()
  }
}

function parseContent<T = any>(content: string): T {
  return JSON.parse(content) as T
}

describe('fixed read-only tool registry and schemas (N5)', () => {
  it('registers the six built-in tools plus memory search_memory (N8) and exposes deterministic model schemas', async () => {
    await withAttackContext(async ({ handle }) => {
      const { ctx } = handle
      expect(ctx.tools.allowlist()).toEqual(FIXED_TOOL_ALLOWLIST)
      expect(BUILTIN_TOOL_NAMES).toHaveLength(6)
      expect(ctx.tools.registered()).toEqual([...FIXED_TOOL_ALLOWLIST])
      expect(ctx.tools.registered()).toContain('search_memory')

      const schemas = ctx.tools.modelSchemas('triage')
      expect(schemas.map((schema) => schema.name)).toEqual([...FIXED_TOOL_ALLOWLIST])
      for (const schema of schemas) {
        const definition = ctx.tools.getTool(schema.name)!
        expect(schema.description).toBe(definition.description)
        // The model-facing schema is the exact runtime validation schema.
        expect(schema.parameters).toEqual(definition.parameters)
        expect(schema.parameters).toMatchObject({ type: 'object', additionalProperties: false })
        expect(definition.readOnly).toBe(true)
      }

      const version = ctx.tools.toolsVersion()
      expect(version).toMatch(/^tools-[a-f0-9]{16}$/)
      expect(ctx.llm.status().tools_version).toBe(version)
      expect(ctx.tools.refresh()).toBe(version)

      // Same policy + registry in a fresh context yields the same fingerprint.
      const dir2 = createTempDataDir()
      const second = await createProfileContext('replay', { dataDir: dir2.path })
      try {
        expect(second.ctx.tools.toolsVersion()).toBe(version)
        expect(second.ctx.llm.status().tools_version).toBe(version)
      } finally {
        await second.dispose()
        dir2.cleanup()
      }
    })
  })

  it('changes tools_version when policy enables a different tool set and keeps it visible in ctx.llm.status()', async () => {
    let fullVersion = ''
    await withAttackContext(async ({ handle }) => {
      fullVersion = handle.ctx.tools.toolsVersion()
    })
    await withAttackContext(
      async ({ handle }) => {
        const { ctx } = handle
        const subsetVersion = ctx.tools.toolsVersion()
        expect(subsetVersion).not.toBe(fullVersion)
        expect(ctx.llm.status().tools_version).toBe(subsetVersion)
        expect(ctx.tools.modelSchemas().map((schema) => schema.name)).not.toContain('get_baseline')
        expect(ctx.tools.modelSchemas().map((schema) => schema.name)).toContain('get_case')

        const calls = await ctx.tools.execute(
          {
            id: 'call_denied',
            name: 'get_baseline',
            arguments: '{}',
            case_id: ATTACK_CASE_ID,
          },
          { case: ctx.store.getCase(ATTACK_CASE_ID)!.packet as AntibodyCase },
        )
        expect(calls.ok).toBe(false)
        expect(calls.error_code).toBe('E_TOOL_DENIED')
      },
      { tools: { enabled: ['get_case', 'query_events', 'get_process_tree', 'get_file_metadata', 'get_network_summary'] } },
    )
  })

  it('rejects unknown tools in configuration and registration with E_CONFIG_INVALID', async () => {
    const raw = readFixtureJson<Record<string, any>>('configs', 'policy.replay.json')
    const error = await expectAntibodyError(() =>
      createProfileContext('replay', {
        policy: { ...raw, tools: { enabled: ['get_case', 'shell_exec'] } },
      }),
    )
    expect(error.code).toBe('E_CONFIG_INVALID')

    await withAttackContext(async ({ handle }) => {
      const registerError = await expectAntibodyError(() =>
        handle.ctx.tools.registerTool({
          name: 'shell_exec',
          version: 'v1',
          description: 'not allowed',
          readOnly: true,
          parameters: { type: 'object', additionalProperties: false },
          execute: () => ({ ok: true }),
        }),
      )
      expect(registerError.code).toBe('E_CONFIG_INVALID')
      expect(handle.ctx.tools.registered()).toEqual([...FIXED_TOOL_ALLOWLIST])
    })
  })
})

describe('fixture tool calls: filtering, windows, limits, redaction and no file contents (N5)', () => {
  it('get_case returns the current Case packet with baseline summary and enforces case scope', async () => {
    await withAttackContext(async ({ handle, invoke, caseRecord }) => {
      const result = await invoke('get_case', {})
      expect(result.ok).toBe(true)
      expect(result.redacted).toBe(false)
      expect(result.tool_version).toBe('v1')
      const payload = parseContent(result.content)
      expect(payload.case).toMatchObject({
        schema: 'antibody.case.v1',
        case_id: ATTACK_CASE_ID,
        trace_id: caseRecord.trace_id,
        window: caseRecord.window,
        signals: caseRecord.signals,
        subject: caseRecord.subject,
        context: caseRecord.context,
        baseline: { baseline_id: EXPECTED_BASELINE_ID, generation: 1 },
        memory_hints: [],
        status: 'queued',
      })
      expect(payload.baseline_summary).toMatchObject({
        baseline_id: EXPECTED_BASELINE_ID,
        generation: 1,
        counts: {
          processes: 2,
          destinations: 1,
          sensitive_reads: 0,
          event_count: 4,
        },
      })

      // A different case_id (even if well-formed) is outside scope.
      const wrongCase = await invoke('get_case', { case_id: 'case_0000000000000000' })
      expect(wrongCase.ok).toBe(false)
      expect(wrongCase.error_code).toBe('E_TOOL_DENIED')

      // Invalid schema / unknown property -> E_TOOL_DENIED.
      const invalid = await invoke('get_case', { extra: true })
      expect(invalid.ok).toBe(false)
      expect(invalid.error_code).toBe('E_TOOL_DENIED')

      // Loads the persisted Case when no explicit Case context is supplied.
      const fromStore = await handle.ctx.tools.execute({
        id: 'call_store',
        name: 'get_case',
        arguments: '{}',
        case_id: ATTACK_CASE_ID,
      })
      expect(fromStore.ok).toBe(true)
    })
  })

  it('query_events filters by window/kind/pid/path glob/remote, paginates with a cursor and denies out-of-scope ranges', async () => {
    await withAttackContext(async ({ invoke }) => {
      const all = await invoke('query_events', {})
      expect(all.ok).toBe(true)
      const payload = parseContent(all.content)
      expect(payload.count).toBe(3)
      expect(payload.events.map((event: AntibodyEvent) => event.kind)).toEqual([
        'process.exec',
        'file.access',
        'net.connect',
      ])
      expect(payload.events.map((event: AntibodyEvent) => event.event_id)).toEqual([
        'ev_1f95cdbe_00000001',
        'ev_1f95cdbe_00000002',
        'ev_1f95cdbe_00000003',
      ])
      expect(payload.has_more).toBe(false)
      expect(payload.next_cursor).toBeNull()

      const byKind = parseContent((await invoke('query_events', { kind: 'file.access' })).content)
      expect(byKind.events).toHaveLength(1)
      expect(byKind.events[0].event_id).toBe('ev_1f95cdbe_00000002')

      const byPid = parseContent((await invoke('query_events', { pid: 4242 })).content)
      expect(byPid.events).toHaveLength(3)

      const byGlob = parseContent(
        (await invoke('query_events', { path_glob: '/home/*/.ssh/id_*' })).content,
      )
      expect(byGlob.events.map((event: AntibodyEvent) => event.event_id)).toEqual([
        'ev_1f95cdbe_00000002',
      ])

      for (const remote of ['198.51.100.23', '198.51.100.23:443', '198.51.100.0/24']) {
        const byRemote = parseContent((await invoke('query_events', { remote })).content)
        expect(byRemote.events.map((event: AntibodyEvent) => event.event_id)).toEqual([
          'ev_1f95cdbe_00000003',
        ])
      }

      // Window: narrowing inside the Case window and extending into the bounded
      // extension window (needs the earlier parent process event) both work.
      const narrowed = parseContent(
        (
          await invoke('query_events', {
            from: '2026-12-16T05:00:10.400Z',
            to: '2026-12-16T05:00:10.900Z',
          })
        ).content,
      )
      expect(narrowed.events.map((event: AntibodyEvent) => event.event_id)).toEqual([
        'ev_1f95cdbe_00000002',
        'ev_1f95cdbe_00000003',
      ])
      const extended = await invoke('query_events', {
        from: '2026-12-16T05:00:09.000Z',
        to: '2026-12-16T05:00:10.900Z',
      })
      expect(extended.ok).toBe(true)
      expect(parseContent(extended.content).events).toHaveLength(4)

      // Cursor pagination: 1 item per page over 3 events.
      const page1Result = await invoke('query_events', { limit: 1 })
      const page1 = parseContent(page1Result.content)
      expect(page1.count).toBe(1)
      expect(page1.has_more).toBe(true)
      expect(page1.next_cursor).toBe('2026-12-16T05:00:10.000Z|ev_1f95cdbe_00000001')
      const page2 = parseContent(
        (await invoke('query_events', { limit: 1, cursor: page1.next_cursor })).content,
      )
      expect(page2.events[0].event_id).toBe('ev_1f95cdbe_00000002')
      expect(page2.has_more).toBe(true)
      const page3 = parseContent(
        (await invoke('query_events', { limit: 1, cursor: page2.next_cursor })).content,
      )
      expect(page3.events[0].event_id).toBe('ev_1f95cdbe_00000003')
      expect(page3.has_more).toBe(false)
      expect(page3.next_cursor).toBeNull()

      // Limit/argument bounds are enforced via the model schema (E_TOOL_DENIED).
      const tooBig = await invoke('query_events', { limit: QUERY_MAX_LIMIT + 1 })
      expect(tooBig.ok).toBe(false)
      expect(tooBig.error_code).toBe('E_TOOL_DENIED')
      const zero = await invoke('query_events', { limit: 0 })
      expect(zero.ok).toBe(false)
      expect(zero.error_code).toBe('E_TOOL_DENIED')
      const extra = await invoke('query_events', { arbitrary: 'select * from events' })
      expect(extra.ok).toBe(false)
      expect(extra.error_code).toBe('E_TOOL_DENIED')
      const badCursor = await invoke('query_events', { cursor: 'not-a-cursor' })
      expect(badCursor.ok).toBe(false)
      expect(badCursor.error_code).toBe('E_TOOL_DENIED')

      // Time ranges beyond the bounded Case scope window are denied.
      const beforeScope = await invoke('query_events', {
        from: '2026-12-16T04:00:00.000Z',
        to: '2026-12-16T05:00:10.900Z',
      })
      expect(beforeScope.ok).toBe(false)
      expect(beforeScope.error_code).toBe('E_TOOL_DENIED')
      const afterScope = await invoke('query_events', {
        from: '2026-12-16T05:00:10.000Z',
        to: '2026-12-16T05:10:00.000Z',
      })
      expect(afterScope.ok).toBe(false)
      expect(afterScope.error_code).toBe('E_TOOL_DENIED')
      const reversed = await invoke('query_events', {
        from: '2026-12-16T05:00:10.900Z',
        to: '2026-12-16T05:00:10.000Z',
      })
      expect(reversed.ok).toBe(false)
      expect(reversed.error_code).toBe('E_TOOL_DENIED')
    })
  })

  it('get_process_tree returns bounded ancestor/descendant relationships within the Case scope only', async () => {
    await withAttackContext(async ({ invoke }) => {
      const result = await invoke('get_process_tree', {})
      expect(result.ok).toBe(true)
      const payload = parseContent(result.content)
      expect(payload.root).toEqual({ pid: 4242, start_time_ticks: 987654 })
      expect(payload.direction).toBe('both')
      expect(payload.nodes).toEqual([
        { pid: 4242, ppid: 4100, exe: '/tmp/.cache/updater', start_time_ticks: 987654, relation: 'self', depth: 0 },
        { pid: 4100, ppid: 1, exe: '/usr/bin/bash', start_time_ticks: 987000, relation: 'ancestor', depth: 1 },
      ])

      const fromParent = parseContent(
        (
          await invoke('get_process_tree', {
            pid: 4100,
            start_time_ticks: 987000,
            direction: 'descendants',
            depth: 2,
          })
        ).content,
      )
      expect(fromParent.root).toEqual({ pid: 4100, start_time_ticks: 987000 })
      expect(fromParent.nodes).toEqual([
        { pid: 4100, ppid: 1, exe: '/usr/bin/bash', start_time_ticks: 987000, relation: 'self', depth: 0 },
        { pid: 4242, ppid: 4100, exe: '/tmp/.cache/updater', start_time_ticks: 987654, relation: 'descendant', depth: 1 },
      ])

      const onlySelf = parseContent(
        (await invoke('get_process_tree', { direction: 'descendants' })).content,
      )
      expect(onlySelf.nodes).toHaveLength(1)
      expect(onlySelf.nodes[0].relation).toBe('self')

      const tooDeep = await invoke('get_process_tree', { depth: 9 })
      expect(tooDeep.ok).toBe(false)
      expect(tooDeep.error_code).toBe('E_TOOL_DENIED')

      const unknownPid = await invoke('get_process_tree', { pid: 999999 })
      expect(unknownPid.ok).toBe(false)
      expect(unknownPid.error_code).toBe('E_TOOL_DENIED')

      const mismatchedStart = await invoke('get_process_tree', {
        pid: 4100,
        start_time_ticks: 123,
      })
      expect(mismatchedStart.ok).toBe(false)
      expect(mismatchedStart.error_code).toBe('E_TOOL_DENIED')
    })
  })

  it('get_file_metadata summarizes operations by path/glob/pid without file contents', async () => {
    await withAttackContext(async ({ invoke }) => {
      const byPath = await invoke('get_file_metadata', { path: '/home/alice/.ssh/id_rsa' })
      expect(byPath.ok).toBe(true)
      const payload = parseContent(byPath.content)
      expect(payload.content_included).toBe(false)
      expect(payload.total_files).toBe(1)
      expect(payload.files).toEqual([
        {
          path: '/home/alice/.ssh/id_rsa',
          count: 1,
          ops: ['read'],
          op_counts: { read: 1 },
          pids: [4242],
          exes: ['/tmp/.cache/updater'],
          sizes: [1704],
          first_ts: '2026-12-16T05:00:10.400Z',
          last_ts: '2026-12-16T05:00:10.400Z',
        },
      ])
      expect(byPath.content).not.toContain('"content"')

      const byGlob = parseContent(
        (await invoke('get_file_metadata', { path_glob: '/home/*/.ssh/id_*' })).content,
      )
      expect(byGlob.files).toHaveLength(1)
      const byPid = parseContent((await invoke('get_file_metadata', { pid: 4242 })).content)
      expect(byPid.files).toHaveLength(1)
      const empty = parseContent(
        (await invoke('get_file_metadata', { path: '/no/such/file' })).content,
      )
      expect(empty.files).toEqual([])
      expect(empty.total_files).toBe(0)

      const noFilter = await invoke('get_file_metadata', {})
      expect(noFilter.ok).toBe(false)
      expect(noFilter.error_code).toBe('E_TOOL_DENIED')
      const tooMany = await invoke('get_file_metadata', { pid: 4242, limit: 201 })
      expect(tooMany.ok).toBe(false)
      expect(tooMany.error_code).toBe('E_TOOL_DENIED')
      const outOfScope = await invoke('get_file_metadata', {
        path: '/home/alice/.ssh/id_rsa',
        from: '2026-12-16T04:00:00.000Z',
      })
      expect(outOfScope.ok).toBe(false)
      expect(outOfScope.error_code).toBe('E_TOOL_DENIED')
    })
  })

  it('get_network_summary aggregates endpoint metadata and computes baseline differences', async () => {
    await withAttackContext(async ({ invoke }) => {
      const result = await invoke('get_network_summary', {})
      expect(result.ok).toBe(true)
      const payload = parseContent(result.content)
      expect(payload.baseline).toEqual({ baseline_id: EXPECTED_BASELINE_ID, generation: 1 })
      expect(payload.totals).toEqual({
        connections: 1,
        endpoints: 1,
        in_baseline_endpoints: 0,
        non_baseline_endpoints: 1,
      })
      expect(payload.endpoints).toEqual([
        {
          remote_ip: '198.51.100.23',
          remote_port: 443,
          remote: '198.51.100.23:443',
          proto: 'tcp',
          direction: 'outbound',
          count: 1,
          pids: [4242],
          exes: ['/tmp/.cache/updater'],
          in_baseline: false,
        },
      ])
      expect(payload.baseline_diff).toHaveLength(1)
      expect(payload.baseline_diff[0].remote).toBe('198.51.100.23:443')

      const noDiff = parseContent(
        (await invoke('get_network_summary', { include_baseline_diff: false })).content,
      )
      expect(noDiff.baseline_diff).toBeUndefined()
      expect(noDiff.endpoints).toHaveLength(1)

      const otherPid = parseContent((await invoke('get_network_summary', { pid: 4100 })).content)
      expect(otherPid.totals.connections).toBe(0)
      expect(otherPid.endpoints).toEqual([])

      const outOfScope = await invoke('get_network_summary', {
        to: '2026-12-16T05:10:00.000Z',
      })
      expect(outOfScope.ok).toBe(false)
      expect(outOfScope.error_code).toBe('E_TOOL_DENIED')
    })
  })

  it('get_baseline returns active baseline summary/collections filtered by exe/pid/signal', async () => {
    await withAttackContext(async ({ invoke, caseRecord }) => {
      const result = await invoke('get_baseline', {})
      expect(result.ok).toBe(true)
      const payload = parseContent(result.content)
      expect(payload.baseline).toMatchObject({
        baseline_id: EXPECTED_BASELINE_ID,
        generation: 1,
        counts: { processes: 2, destinations: 1, sensitive_reads: 0, event_count: 4 },
      })
      expect(payload.processes).toHaveLength(2)
      expect(payload.destinations).toHaveLength(1)
      expect(payload.sensitive_reads).toEqual([])
      expect(payload.deviations.map((item: any) => item.id)).toEqual(
        caseRecord.signals.map((signal) => signal.id),
      )

      const byExe = parseContent((await invoke('get_baseline', { exe: '/usr/bin/node' })).content)
      expect(byExe.processes.map((entry: any) => entry.exe)).toEqual(['/usr/bin/node'])
      expect(byExe.destinations.map((entry: any) => entry.exe)).toEqual(['/usr/bin/node'])
      expect(byExe.sensitive_reads).toEqual([])

      const byPid = parseContent((await invoke('get_baseline', { pid: 4242 })).content)
      expect(byPid.filters).toMatchObject({ pid: 4242, resolved_exe: '/tmp/.cache/updater' })
      expect(byPid.processes).toEqual([])
      expect(byPid.destinations).toEqual([])
      expect(byPid.deviations).toHaveLength(4)

      const bySignal = parseContent(
        (await invoke('get_baseline', { signal: 'SIG_SENSITIVE_ACCESS' })).content,
      )
      expect(bySignal.deviations).toEqual([
        {
          id: 'SIG_SENSITIVE_ACCESS',
          event_id: 'ev_1f95cdbe_00000002',
          detail: 'read of a configured sensitive path glob',
        },
      ])
      const unknownPid = await invoke('get_baseline', { pid: 999999 })
      expect(unknownPid.ok).toBe(false)
      expect(unknownPid.error_code).toBe('E_TOOL_DENIED')
      const badSignal = await invoke('get_baseline', { signal: 'SIG_NOT_REAL' })
      expect(badSignal.ok).toBe(false)
      expect(badSignal.error_code).toBe('E_TOOL_DENIED')
    })
  })

  it('get_baseline degrades to null baseline when none is active', async () => {
    const dir = createTempDataDir()
    const raw = readFixtureJson<Record<string, any>>('configs', 'policy.replay.json')
    const handle = await createProfileContext('replay', {
      policy: { ...raw, data_dir: dir.path },
      dataDir: dir.path,
    })
    try {
      await handle.ctx.sources.ingestTrace(attackPath, { mode: 'detect' })
      const caseId = handle.ctx.store.listCases('queued')[0]!.case_id
      const caseRecord = handle.ctx.store.getCase(caseId)!.packet as AntibodyCase
      const result = await handle.ctx.tools.execute(
        { id: 'call_1', name: 'get_baseline', arguments: '{}', case_id: caseId },
        { case: caseRecord },
      )
      expect(result.ok).toBe(true)
      const payload = parseContent(result.content)
      expect(payload.baseline).toBeNull()
      expect(payload.processes).toEqual([])
      expect(payload.deviations).toHaveLength(2)
      expect(caseRecord.signals.map((signal) => signal.id)).toEqual([
        'SIG_WRITABLE_EXEC',
        'SIG_SENSITIVE_ACCESS',
      ])
    } finally {
      await handle.dispose()
      dir.cleanup()
    }
  })
})

describe('pipeline guards, denials, timeouts, truncation and audit (N5)', () => {
  it('denies unknown, unregistered, policy-disabled and non-read-only tools with E_TOOL_DENIED and audits every call', async () => {
    await withAttackContext(async ({ handle, invoke }) => {
      const { ctx } = handle
      const unknown = await invoke('shell_exec', {})
      expect(unknown.ok).toBe(false)
      expect(unknown.error_code).toBe('E_TOOL_DENIED')

      const unregistered = await invoke('search_memory', {})
      expect(unregistered.ok).toBe(false)
      expect(unregistered.error_code).toBe('E_TOOL_DENIED')

      // Registering a non-read-only tool under an allowlisted name is denied at pre-execute.
      const disposeNonReadOnly = ctx.tools.registerTool({
        name: 'search_memory',
        version: 'v1',
        description: 'attempted write tool',
        readOnly: false,
        parameters: { type: 'object', additionalProperties: false },
        execute: () => ({ wrote: true }),
      })
      expect(ctx.tools.registered()).toContain('search_memory')
      expect(ctx.tools.modelSchemas().map((schema) => schema.name)).not.toContain('search_memory')
      const nonReadOnly = await invoke('search_memory', {})
      expect(nonReadOnly.ok).toBe(false)
      expect(nonReadOnly.error_code).toBe('E_TOOL_DENIED')
      disposeNonReadOnly()
      expect(ctx.tools.registered()).not.toContain('search_memory')

      // Malformed argument JSON is denied and still audited.
      const badJson = await invoke('query_events', {}, { rawArguments: '{not json' })
      expect(badJson.ok).toBe(false)
      expect(badJson.error_code).toBe('E_TOOL_DENIED')

      const rows = ctx.store.listLlmSteps(ATTACK_CASE_ID, 100)
      expect(rows).toHaveLength(4)
      const unknownRow = rows.find((row) => row.tool_name === 'shell_exec')!
      expect(unknownRow).toMatchObject({
        case_id: ATTACK_CASE_ID,
        run_id: 'run_tools_test1',
        kind: 'tool_call',
        prompt_version: 'triage-v1',
        tools_version: ctx.tools.toolsVersion(),
        tool_name: 'shell_exec',
        tool_version: null,
        tool_status: 'denied',
        error_code: 'E_TOOL_DENIED',
        finish_reason: null,
        request_hash: null,
      })
      expect(unknownRow.tool_args_digest).toBe(sha256Hex(canonicalJson({})))
      expect(unknownRow.latency_ms).toBeGreaterThanOrEqual(0)
      expect(unknownRow.usage).toMatchObject({ truncated: false, redacted: false })

      const unregisteredRow = rows.find((row) => row.tool_name === 'search_memory' && row.tool_version === null)!
      expect(unregisteredRow).toMatchObject({
        tool_status: 'denied',
        error_code: 'E_TOOL_DENIED',
      })
      const nonReadOnlyRow = rows.find((row) => row.tool_name === 'search_memory' && row.tool_version === 'v1')!
      expect(nonReadOnlyRow).toMatchObject({
        tool_status: 'denied',
        error_code: 'E_TOOL_DENIED',
      })
      const badJsonRow = rows.find((row) => row.tool_name === 'query_events')!
      expect(badJsonRow).toMatchObject({ tool_status: 'denied', error_code: 'E_TOOL_DENIED' })
      expect(badJsonRow.tool_args_digest).toMatch(/^[a-f0-9]{64}$/)

      // Successful call audit carries the complete field set.
      const ok = await invoke('get_case', {}, { step: 2, analysisId: 'an_0123456789abcdef' })
      expect(ok.ok).toBe(true)
      const auditRow = ctx.store
        .listLlmSteps(ATTACK_CASE_ID, 100)
        .find((row) => row.step === 2)!
      expect(auditRow).toMatchObject({
        case_id: ATTACK_CASE_ID,
        analysis_id: 'an_0123456789abcdef',
        run_id: 'run_tools_test1',
        step: 2,
        kind: 'tool_call',
        prompt_version: 'triage-v1',
        tools_version: ctx.tools.toolsVersion(),
        tool_name: 'get_case',
        tool_version: 'v1',
        tool_status: 'ok',
        error_code: null,
      })
      expect(auditRow.tool_args_digest).toBe(sha256Hex(canonicalJson({})))
      expect(auditRow.usage).toMatchObject({
        result_bytes: expect.any(Number),
        truncated: false,
        redacted: false,
      })
      expect((auditRow.usage as any).result_bytes).toBe(ok.bytes)
    }, {}, false)
  })

  it('enforces timeouts with E_TOOL_TIMEOUT and audits the outcome', async () => {
    await withAttackContext(async ({ handle, invoke }) => {
      const dispose = handle.ctx.tools.registerTool({
        name: 'search_memory',
        version: 'v1',
        description: 'slow test tool',
        readOnly: true,
        parameters: { type: 'object', additionalProperties: false },
        execute: async () => {
          await new Promise((resolve) => setTimeout(resolve, 80))
          return { memories: [] }
        },
      })
      try {
        const result = await invoke('search_memory', {}, { timeoutMs: 15 })
        expect(result.ok).toBe(false)
        expect(result.error_code).toBe('E_TOOL_TIMEOUT')
        expect(parseContent(result.content)).toMatchObject({
          error: { code: 'E_TOOL_TIMEOUT' },
        })
        const row = handle.ctx.store.listLlmSteps(ATTACK_CASE_ID, 100).at(-1)!
        expect(row).toMatchObject({
          kind: 'tool_call',
          tool_name: 'search_memory',
          tool_version: 'v1',
          tool_status: 'timeout',
          error_code: 'E_TOOL_TIMEOUT',
        })
        expect(row.tool_args_digest).toBe(sha256Hex(canonicalJson({})))
        expect(row.latency_ms).toBeGreaterThanOrEqual(0)
      } finally {
        dispose()
      }
    }, {}, false)
  })

  it('bounds oversized results (truncated valid JSON envelope) and audits result size/truncation', async () => {
    await withAttackContext(async ({ handle, invoke }) => {
      const result = await invoke('query_events', {}, { maxResultBytes: 256 })
      expect(result.ok).toBe(true)
      expect(result.truncated).toBe(true)
      expect(result.bytes).toBeLessThanOrEqual(256)
      expect(Buffer.byteLength(result.content, 'utf8')).toBeLessThanOrEqual(256)
      const envelope = parseContent(result.content)
      expect(envelope).toMatchObject({
        truncated: true,
        max_bytes: 256,
      })
      expect(envelope.original_bytes).toBeGreaterThan(256)
      expect(typeof envelope.preview).toBe('string')

      const row = handle.ctx.store.listLlmSteps(ATTACK_CASE_ID, 100).at(-1)!
      expect(row).toMatchObject({
        tool_name: 'query_events',
        tool_status: 'truncated',
        error_code: null,
      })
      expect(row.usage).toMatchObject({
        result_bytes: result.bytes,
        truncated: true,
      })
      expect((row.usage as any).result_bytes).toBeLessThanOrEqual(256)
    })
  })

  it('redacts sensitive tool result values and strips tampered file contents (no file content reaches the model)', async () => {
    await withAttackContext(async ({ handle, invoke }) => {
      const tampered = {
        schema: 'antibody.event.v1',
        event_id: 'ev_1f95cdbe_00000099',
        ts: '2026-12-16T05:00:10.500Z',
        source: 'replay',
        host: 'host-lab-01',
        collector: 'replay',
        kind: 'file.access',
        process: {
          pid: 4242,
          ppid: 4100,
          uid: 1000,
          exe: '/tmp/.cache/updater',
          exe_sha256: 'a'.repeat(64),
          argv: ['/usr/bin/helper', '--password=hunter2', '--token', 's3cr3t-value'],
          cwd: '/home/alice',
          start_time_ticks: 987654,
        },
        labels: { env_hint: 'API_TOKEN=abc123', password: 'raw-secret' },
        trace: { trace_id: 'trace-attack-v1', seq: 99 },
        file: {
          path: '/home/alice/notes.txt',
          op: 'read',
          flags: ['O_RDONLY'],
          size: 12,
          content: 'TOP_SECRET_FILE_BODY',
        },
      } as unknown as AntibodyEvent
      const inserted = handle.ctx.store.insertEvents([tampered])
      expect(inserted.inserted).toBe(1)

      const result = await invoke('query_events', { path_glob: '/home/alice/notes.txt' })
      expect(result.ok).toBe(true)
      expect(result.redacted).toBe(true)
      for (const secret of ['TOP_SECRET_FILE_BODY', 'hunter2', 's3cr3t-value', 'abc123', 'raw-secret']) {
        expect(result.content).not.toContain(secret)
      }
      expect(result.content).toContain('***')
      const payload = parseContent(result.content)
      expect(payload.events).toHaveLength(1)
      expect(payload.events[0].file).not.toHaveProperty('content')
      expect(payload.events[0].process.argv).toEqual([
        '/usr/bin/helper',
        '--password=***',
        '--token',
        '***',
      ])
      expect(payload.events[0].labels).toEqual({ env_hint: 'API_TOKEN=***', password: '***' })

      const fileMeta = await invoke('get_file_metadata', { path: '/home/alice/notes.txt' })
      expect(fileMeta.ok).toBe(true)
      expect(fileMeta.content).not.toContain('TOP_SECRET_FILE_BODY')
      expect(fileMeta.content).not.toContain('hunter2')
      expect(parseContent(fileMeta.content).content_included).toBe(false)

      const row = handle.ctx.store.listLlmSteps(ATTACK_CASE_ID, 100).filter((entry) => entry.tool_name === 'query_events').at(-1)!
      expect(row.usage).toMatchObject({ truncated: false, redacted: true })
      // The audit stores only a redacted argument digest, never raw arguments.
      expect(JSON.stringify(row)).not.toContain('inner')
    })
  })

  it('runs the tools/pre-execute, tools/execute and tools/post-execute waterfall with safe redaction before post hooks', async () => {
    await withAttackContext(async ({ handle, invoke }) => {
      const seen: string[] = []
      let postContent = ''
      const offPre = handle.ctx.on('tools/pre-execute', async (request, next) => {
        seen.push(`pre:${request.name}`)
        return next()
      })
      const offExec = handle.ctx.on('tools/execute', async (request, next) => {
        seen.push(`exec:${request.name}`)
        return next()
      })
      const offPost = handle.ctx.on('tools/post-execute', async (result, next) => {
        seen.push(`post:${result.name}`)
        postContent = result.content
        return next()
      })
      try {
        const ok = await invoke('get_case', {})
        expect(ok.ok).toBe(true)
        expect(seen).toEqual(['pre:get_case', 'exec:get_case', 'post:get_case'])
      } finally {
        offPre()
        offExec()
        offPost()
      }

      // A pre-execute guard can veto a call with E_TOOL_DENIED.
      const offGuard = handle.ctx.on('tools/pre-execute', async (request, next) => {
        if (request.name === 'get_baseline') {
          throw new AntibodyError('E_TOOL_DENIED', 'blocked by custom guard')
        }
        return next()
      })
      try {
        const vetoed = await invoke('get_baseline', {})
        expect(vetoed.ok).toBe(false)
        expect(vetoed.error_code).toBe('E_TOOL_DENIED')
        expect(parseContent(vetoed.content).error.message).toBe('blocked by custom guard')
      } finally {
        offGuard()
      }
      expect(postContent.length).toBeGreaterThan(0)
    })
  })

  it('cleans up tool registrations through disposers and Cordis effects (no residue)', async () => {
    await withAttackContext(async ({ handle }) => {
      const { ctx } = handle
      const baseVersion = ctx.tools.toolsVersion()
      const definition: ToolDefinition = {
        name: 'search_memory',
        version: 'v1',
        description: 'test memory tool',
        readOnly: true,
        parameters: { type: 'object', additionalProperties: false },
        execute: () => ({ memories: [] }),
      }

      // Direct disposer.
      const dispose = ctx.tools.registerTool(definition)
      expect(ctx.tools.registered()).toContain('search_memory')
      expect(ctx.tools.toolsVersion()).not.toBe(baseVersion)
      expect(ctx.llm.status().tools_version).toBe(ctx.tools.toolsVersion())
      dispose()
      expect(ctx.tools.registered()).not.toContain('search_memory')
      expect(ctx.tools.toolsVersion()).toBe(baseVersion)
      expect(ctx.llm.status().tools_version).toBe(baseVersion)

      // Cordis effect cleanup on fiber unload / reload.
      const toolsService = ctx.tools
      const plugin = {
        name: 'tools-effect-plugin',
        apply(c: any) {
          c.effect(() => toolsService.registerTool(definition))
        },
      }
      const fiber = ctx.use(plugin)
      await fiber
      expect(ctx.tools.registered()).toContain('search_memory')
      await fiber.dispose()
      expect(ctx.tools.registered()).not.toContain('search_memory')
      expect(ctx.tools.registered()).toEqual([...BUILTIN_TOOL_NAMES])
      expect(ctx.tools.toolsVersion()).toBe(baseVersion)
      expect(ctx.llm.status().tools_version).toBe(baseVersion)
    }, {}, false)
  })

  it('validates the model-facing schemas and runtime validation consistently', async () => {
    await withAttackContext(async ({ handle }) => {
      for (const schema of handle.ctx.tools.modelSchemas()) {
        const errors = validateJsonSchema(schema.parameters, {})
        if (schema.name === 'get_file_metadata') expect(errors.length).toBeGreaterThan(0)
        else expect(errors).toEqual([])
      }
      const query = handle.ctx.tools.getTool('query_events')!.parameters
      expect(validateJsonSchema(query, { limit: 500 })).toEqual([])
      expect(validateJsonSchema(query, { limit: 501 }).length).toBeGreaterThan(0)
      expect(validateJsonSchema(query, { kind: 'not.a.kind' }).length).toBeGreaterThan(0)
      expect(validateJsonSchema(query, { pid: -1 }).length).toBeGreaterThan(0)
      expect(validateJsonSchema(query, { from: 'not-a-timestamp' }).length).toBeGreaterThan(0)
      expect(validateJsonSchema(query, { unknown: true }).length).toBeGreaterThan(0)
    })
  })
})
