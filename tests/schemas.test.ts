import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import Ajv2020 from 'ajv/dist/2020.js'
import addFormats from 'ajv-formats'
import { describe, expect, it } from 'vitest'
import {
  SCHEMA_BASE_URI,
  SCHEMA_FILES,
  SCHEMA_IDS,
  SCHEMA_NAME_LIST,
  alertIdFor,
  alertSchema,
  baselineSchema,
  caseSchema,
  cassetteSchema,
  collectorMessageSchema,
  controlRequestSchema,
  controlResponseSchema,
  eventSchema,
  llmCassetteEntrySchema,
  memoryItemSchema,
  schemaUri,
  statusSchema,
  traceHeaderSchema,
  validatePolicy,
  validateProfileConfig,
  verdictSchema,
  type SchemaName,
} from '@antibody/core'
import { readFixtureJson, readFixtureNdjson, readFixtureText } from '@antibody/testkit'

const root = fileURLToPath(new URL('..', import.meta.url))
const schemasDir = join(root, 'schemas')

// ---------------------------------------------------------------------------
// Ajv setup: preload every schema (no remote $ref resolution, zero network)
// ---------------------------------------------------------------------------

const ajv = new Ajv2020({ allErrors: true, strict: false })
addFormats(ajv)

const schemaFiles = readdirSync(schemasDir).filter((file) => file.endsWith('.schema.json')).sort()
for (const file of schemaFiles) {
  const doc = JSON.parse(readFileSync(join(schemasDir, file), 'utf8')) as Record<string, unknown>
  ajv.addSchema(doc)
}

interface JsonResult {
  ok: boolean
  errors?: unknown
}

function validateJson(name: SchemaName, data: unknown): JsonResult {
  const fn = ajv.getSchema(schemaUri(name))
  if (!fn) throw new Error(`schema validator not registered: ${name}`)
  const ok = fn(data) as boolean
  return { ok, errors: fn.errors ?? undefined }
}

interface ZodLike {
  safeParse(value: unknown): { success: boolean; error?: { issues: unknown } }
}

function expectValid(name: SchemaName, data: unknown, zod: ZodLike, label: string): void {
  const json = validateJson(name, data)
  expect(json.ok, `${label}: JSON Schema rejected: ${JSON.stringify(json.errors)}`).toBe(true)
  const parsed = zod.safeParse(data)
  if (!parsed.success) {
    expect.fail(`${label}: zod rejected: ${JSON.stringify(parsed.error?.issues)}`)
  }
}

function expectInvalid(name: SchemaName, data: unknown, zod: ZodLike, label: string): void {
  const json = validateJson(name, data)
  expect(json.ok, `${label}: expected JSON Schema rejection but it passed`).toBe(false)
  const parsed = zod.safeParse(data)
  expect(parsed.success, `${label}: expected zod rejection but it passed`).toBe(false)
}

function expectPolicyRejected(raw: unknown, expectedCode: string, label: string): void {
  const json = validateJson('policy', raw)
  expect(json.ok, `${label}: expected JSON Schema rejection`).toBe(false)
  let thrown: unknown
  try {
    validatePolicy(raw)
  } catch (error) {
    thrown = error
  }
  expect(thrown, `${label}: expected validatePolicy rejection`).toBeDefined()
  expect((thrown as { code?: string }).code, `${label}: error code`).toBe(expectedCode)
}

function clone<T>(value: T): T {
  return structuredClone(value)
}

// ---------------------------------------------------------------------------
// Schema metadata
// ---------------------------------------------------------------------------

describe('schema files and ids', () => {
  it('ships exactly the 13 v1 schemas with matching $id, title and CHANGELOG entries', () => {
    expect(schemaFiles).toEqual(Object.values(SCHEMA_FILES).sort())
    const changelog = readFileSync(join(schemasDir, 'CHANGELOG.md'), 'utf8')
    for (const name of SCHEMA_NAME_LIST) {
      const file = SCHEMA_FILES[name]
      const doc = JSON.parse(readFileSync(join(schemasDir, file), 'utf8')) as Record<string, unknown>
      expect(doc.$schema).toBe('https://json-schema.org/draft/2020-12/schema')
      expect(doc.$id).toBe(`${SCHEMA_BASE_URI}${file}`)
      expect(doc.title).toBe(SCHEMA_IDS[name])
      expect(changelog).toContain(SCHEMA_IDS[name])
      expect(changelog).toContain(file)
      expect(validateJson(name, {})).toBeTruthy()
    }
  })
})

// ---------------------------------------------------------------------------
// Positive fixtures: every fixture satisfies both JSON Schema and zod
// ---------------------------------------------------------------------------

const cleanTrace = readFixtureNdjson<Record<string, any>>('traces', 'clean.trace.ndjson')
const attackTrace = readFixtureNdjson<Record<string, any>>('traces', 'attack.trace.ndjson')
const similarTrace = readFixtureNdjson<Record<string, any>>('traces', 'similar-attack.trace.ndjson')
const attackEvents = attackTrace.slice(1)
const baseline = readFixtureJson<Record<string, any>>('baselines', 'clean.baseline.json')
const caseFixture = readFixtureJson<Record<string, any>>('cases', 'attack.case.json')
const aiVerdict = readFixtureJson<Record<string, any>>('verdicts', 'ai-malicious.verdict.json')
const fallbackVerdict = readFixtureJson<Record<string, any>>('verdicts', 'degraded-fallback.verdict.json')
const suppressionVerdict = readFixtureJson<Record<string, any>>('verdicts', 'memory-suppression.verdict.json')
const aiAlert = readFixtureJson<Record<string, any>>('alerts', 'ai-malicious.alert.json')
const fallbackAlert = readFixtureJson<Record<string, any>>('alerts', 'degraded-fallback.alert.json')
const statusFixture = readFixtureJson<Record<string, any>>('status', 'replay.status.json')
const memoryFixture = readFixtureJson<Record<string, any>>('memory', 'suppression.memory.json')
const attackCassette = readFixtureJson<Record<string, any>>('cassettes', 'attack-chain.cassette.json')
const fallbackCassette = readFixtureJson<Record<string, any>>('cassettes', 'fallback-error.cassette.json')
const precedentCassette = readFixtureJson<Record<string, any>>('cassettes', 'precedent.cassette.json')
const precedentMemory = readFixtureJson<Record<string, any>>('memory', 'precedent.memory.json')

describe('fixtures validate against JSON Schema and zod', () => {
  it('traces: header + ordered events covering the three P0 kinds', () => {
    for (const [label, lines] of [
      ['clean', cleanTrace],
      ['attack', attackTrace],
      ['similar', similarTrace],
    ] as const) {
      expectValid('trace', lines[0], traceHeaderSchema, `${label} trace header`)
      let previous = ''
      for (const [index, event] of lines.slice(1).entries()) {
        expectValid('event', event, eventSchema, `${label} event #${index}`)
        expect(event.ts >= previous, `${label} trace timestamps must be non-decreasing`).toBe(true)
        previous = event.ts
      }
      const kinds = new Set(lines.slice(1).map((event) => event.kind))
      expect(kinds.has('process.exec')).toBe(true)
      expect(kinds.has('file.access')).toBe(true)
      expect(kinds.has('net.connect')).toBe(true)
    }
  })

  it('baseline, case, verdicts (all 3 origins), alerts (ai + fallback), status, memory', () => {
    expectValid('baseline', baseline, baselineSchema, 'clean baseline')
    expectValid('case', caseFixture, caseSchema, 'attack case')
    expect(caseFixture.signals.length).toBeGreaterThanOrEqual(4)
    expectValid('verdict', aiVerdict, verdictSchema, 'ai verdict')
    expectValid('verdict', fallbackVerdict, verdictSchema, 'degraded fallback verdict')
    expectValid('verdict', suppressionVerdict, verdictSchema, 'memory suppression verdict')
    expect(aiVerdict.evidence_refs.map((ref: any) => ref.kind)).toEqual(['event', 'event', 'event'])
    expectValid('alert', aiAlert, alertSchema, 'ai alert')
    expectValid('alert', fallbackAlert, alertSchema, 'degraded fallback alert')
    expect(aiAlert.alert_id).toBe(alertIdFor(aiAlert.case_id))
    expect(aiAlert.alert_id).toMatch(/^al_[a-f0-9]{16}$/)
    expectValid('status', statusFixture, statusSchema, 'replay status')
    expectValid('memory', memoryFixture, memoryItemSchema, 'suppression memory')
    expectValid('memory', precedentMemory, memoryItemSchema, 'precedent memory')
  })

  it('cassettes + cassette entries (including recorded error entry)', () => {
    for (const cassette of [attackCassette, fallbackCassette, precedentCassette]) {
      expectValid('cassette', cassette, cassetteSchema, `cassette ${cassette.cassette_id}`)
      expectValid('llm_cassette_entry', cassette.entries[0], llmCassetteEntrySchema, 'cassette entry schema')
    }
    expect(attackCassette.entries).toHaveLength(2)
    expect(attackCassette.entries[0].response.tool_calls.length).toBeGreaterThan(0)
    expect(fallbackCassette.entries[0].response.error.code).toBe('E_LLM_TIMEOUT')
  })

  it('control messages (request, success response, error response)', () => {
    const request = readFixtureJson<Record<string, unknown>>('control', 'request.status.json')
    const ok = readFixtureJson<Record<string, unknown>>('control', 'response.ok.json')
    const error = readFixtureJson<Record<string, unknown>>('control', 'response.error.json')
    expectValid('control', request, controlRequestSchema, 'control request')
    expectValid('control', ok, controlResponseSchema, 'control ok response')
    expectValid('control', error, controlResponseSchema, 'control error response')
  })

  it('collector NDJSON messages', () => {
    const messages = readFixtureNdjson<Record<string, any>>('collector', 'messages.ndjson')
    expect(messages.map((message) => message.type)).toEqual(['hello', 'event', 'health', 'lost', 'error'])
    for (const [index, message] of messages.entries()) {
      expectValid('collector', message, collectorMessageSchema, `collector message #${index}`)
    }
    // The wrapped event also validates as a standalone event.v1 record.
    expectValid('event', messages[1]!.event, eventSchema, 'collector wrapped event')
  })

  it('reference profile configs validate under both raw JSON Schema and normalized validatePolicy', () => {
    const expectedProfile: Record<string, string> = {
      'policy.live.json': 'live',
      'policy.replay.json': 'replay',
      'policy.test.json': 'test',
      'policy.reasoning.json': 'replay',
    }
    for (const [file, profile] of Object.entries(expectedProfile)) {
      const raw = readFixtureJson<Record<string, any>>('configs', file)
      expect(validateJson('policy', raw).ok, `${file}: raw JSON Schema`).toBe(true)
      const policy = validateProfileConfig(profile, raw)
      expect(policy.profile).toBe(profile)
      expect(policy.response_mode).toBe('notify')
      expect(policy.block.enabled).toBe(false)
      const normalized = clone(policy)
      expect(validateJson('policy', normalized).ok, `${file}: normalized JSON Schema`).toBe(true)
    }
  })
})

// ---------------------------------------------------------------------------
// Bidirectional negative samples: both validators reject with aligned semantics
// ---------------------------------------------------------------------------

describe('negative samples rejected by both JSON Schema and zod', () => {
  it('event.v1', () => {
    const valid = attackEvents[1]!
    expectValid('event', valid, eventSchema, 'positive event')
    const cases: Array<[string, (draft: Record<string, any>) => void]> = [
      ['wrong schema const', (e) => (e.schema = 'antibody.event.v2')],
      ['missing process', (e) => delete e.process],
      ['bad event_id', (e) => (e.event_id = 'not-an-id')],
      ['bad ts', (e) => (e.ts = '2026-12-16 05:00:00')],
      ['bad exe_sha256', (e) => (e.process.exe_sha256 = 'abc')],
      ['file.access without file', (e) => { e.kind = 'file.access'; delete e.file; delete e.net }],
      ['net.connect without net', (e) => { e.kind = 'net.connect'; delete e.net; delete e.file }],
      ['argv too many items', (e) => { e.process.argv = Array.from({ length: 257 }, () => 'x') }],
      ['argv item too long', (e) => { e.process.argv = ['x'.repeat(4097)] }],
      ['file path too long', (e) => { e.file = { path: `/${'a'.repeat(4096)}`, op: 'open', flags: [] } }],
      ['labels too many keys', (e) => { e.labels = Object.fromEntries(Array.from({ length: 65 }, (_, i) => [`k${i}`, 'v'])) }],
      ['label value too long', (e) => { e.labels = { note: 'x'.repeat(1025) } }],
    ]
    for (const [label, mutate] of cases) {
      const draft = clone(valid)
      mutate(draft)
      expectInvalid('event', draft, eventSchema, label)
    }
  })

  it('trace.v1, case.v1, status.v1, memory.v1, baseline.v1, cassette + entry', () => {
    const traceDraft = clone(cleanTrace[0]!)
    delete traceDraft.trace_id
    expectInvalid('trace', traceDraft, traceHeaderSchema, 'trace missing trace_id')

    const caseNeg: Array<[string, (draft: Record<string, any>) => void]> = [
      ['missing status', (c) => delete c.status],
      ['invalid signal id', (c) => (c.signals[0].id = 'SIG_UNKNOWN')],
      ['negative pid', (c) => (c.subject.pid = -1)],
      ['too many file paths', (c) => (c.context.file_paths = Array.from({ length: 65 }, (_, i) => `/f/${i}`))],
    ]
    for (const [label, mutate] of caseNeg) {
      const draft = clone(caseFixture)
      mutate(draft)
      expectInvalid('case', draft, caseSchema, label)
    }

    const statusDraft = clone(statusFixture)
    delete statusDraft.pipeline
    expectInvalid('status', statusDraft, statusSchema, 'status missing pipeline')
    statusDraft.pipeline = clone(statusFixture.pipeline)
    statusDraft.cases.malicious = -1
    expectInvalid('status', statusDraft, statusSchema, 'status negative count')
    statusDraft.cases.malicious = 1
    statusDraft.sources[0].state = 'broken'
    expectInvalid('status', statusDraft, statusSchema, 'status invalid source state')

    const memoryNoSignals = clone(memoryFixture)
    delete memoryNoSignals.scope.signals
    expectInvalid('memory', memoryNoSignals, memoryItemSchema, 'suppression memory missing signals')
    const memoryEmptySignals = clone(memoryFixture)
    memoryEmptySignals.scope.signals = []
    expectInvalid('memory', memoryEmptySignals, memoryItemSchema, 'suppression memory empty signals')

    const baselineNeg: Array<[string, (draft: Record<string, any>) => void]> = [
      ['count zero', (b) => (b.processes[0].count = 0)],
      ['invalid port', (b) => (b.destinations[0].port = 70000)],
      ['missing sensitive_reads', (b) => delete b.sensitive_reads],
    ]
    for (const [label, mutate] of baselineNeg) {
      const draft = clone(baseline)
      mutate(draft)
      expectInvalid('baseline', draft, baselineSchema, label)
    }

    const emptyCassette = clone(attackCassette)
    emptyCassette.entries = []
    expectInvalid('cassette', emptyCassette, cassetteSchema, 'cassette with empty entries')

    const entryDraft = clone(attackCassette.entries[0]!)
    delete entryDraft.response.content
    delete entryDraft.response.error
    entryDraft.response.tool_calls = []
    expectInvalid('llm_cassette_entry', entryDraft, llmCassetteEntrySchema, 'entry with empty response')

    const entryBadHash = clone(attackCassette.entries[0]!)
    entryBadHash.request_hash = 'short'
    expectInvalid('llm_cassette_entry', entryBadHash, llmCassetteEntrySchema, 'entry bad request hash')
  })

  it('verdict.v1 cross-field invariants', () => {
    expectValid('verdict', aiVerdict, verdictSchema, 'positive ai verdict')
    const negatives: Array<[string, Record<string, any>, (draft: Record<string, any>) => void]> = [
      ['ai with ai_generated=false', aiVerdict, (d) => (d.ai_generated = false)],
      ['ai without model_meta', aiVerdict, (d) => (d.model_meta = null)],
      ['ai with degraded_reason', aiVerdict, (d) => (d.degraded_reason = 'llm_timeout')],
      ['fallback with confidence 0.9', fallbackVerdict, (d) => (d.confidence = 0.9)],
      ['fallback recommending block_process', fallbackVerdict, (d) => (d.recommended_action = 'block_process')],
      ['fallback with ai_generated=true', fallbackVerdict, (d) => (d.ai_generated = true)],
      ['fallback without degraded_reason', fallbackVerdict, (d) => (d.degraded_reason = null)],
      ['fallback verdict malicious', fallbackVerdict, (d) => (d.verdict = 'malicious')],
      ['suppression without memory ref', suppressionVerdict, (d) => { d.evidence_refs = d.evidence_refs.filter((r: any) => r.kind !== 'memory') }],
      ['suppression with model_meta', suppressionVerdict, (d) => (d.model_meta = clone(aiVerdict.model_meta))],
      ['malicious without event refs', aiVerdict, (d) => { d.evidence_refs = [{ kind: 'memory', id: 'mem_0123456789abcdef', why: 'x' }] }],
      ['recommended none with malicious', aiVerdict, (d) => (d.recommended_action = 'none')],
      ['benign recommending block_process', aiVerdict, (d) => { d.verdict = 'benign'; d.recommended_action = 'block_process' }],
      ['confidence above 1', aiVerdict, (d) => (d.confidence = 1.5)],
      ['bad analysis_id', aiVerdict, (d) => (d.analysis_id = 'an_xyz')],
      ['bad evidence id pattern for kind=event', aiVerdict, (d) => (d.evidence_refs[0].id = 'mem_0123456789abcdef')],
    ]
    for (const [label, base, mutate] of negatives) {
      const draft = clone(base)
      mutate(draft)
      expectInvalid('verdict', draft, verdictSchema, label)
    }
  })

  it('alert.v1 cross-field invariants', () => {
    expectValid('alert', aiAlert, alertSchema, 'positive ai alert')
    const negatives: Array<[Record<string, any>, string, (draft: Record<string, any>) => void]> = [
      [aiAlert, 'ai alert with ai_generated=false', (d) => (d.ai_generated = false)],
      [aiAlert, 'ai alert without model_meta', (d) => (d.model_meta = null)],
      [fallbackAlert, 'fallback alert with os executor', (d) => (d.response.executor = 'os')],
      [fallbackAlert, 'fallback alert planning block_process', (d) => (d.response.planned_action = 'block_process')],
      [fallbackAlert, 'fallback alert executing block_process', (d) => (d.response.action = 'block_process')],
      [fallbackAlert, 'fallback alert with ai_generated=true', (d) => (d.ai_generated = true)],
      [fallbackAlert, 'fallback alert without degraded_reason', (d) => (d.degraded_reason = null)],
      [fallbackAlert, 'fallback alert recommending block_process', (d) => (d.recommended_action = 'block_process')],
      [aiAlert, 'bad alert_id', (d) => (d.alert_id = 'al_short')],
      [aiAlert, 'evidence missing why', (d) => delete d.evidence_refs[0].why],
      [aiAlert, 'invalid response status', (d) => (d.response.status = 'completed')],
      [aiAlert, 'benign verdict on alert', (d) => (d.verdict = 'benign')],
    ]
    for (const [base, label, mutate] of negatives) {
      const draft = clone(base)
      mutate(draft)
      expectInvalid('alert', draft, alertSchema, label)
    }
  })

  it('control.v1 and collector.v1', () => {
    const request = readFixtureJson<Record<string, any>>('control', 'request.status.json')
    const ok = readFixtureJson<Record<string, any>>('control', 'response.ok.json')
    const error = readFixtureJson<Record<string, any>>('control', 'response.error.json')
    const badRequest = clone(request)
    delete badRequest.op
    const badOk = clone(ok)
    badOk.ok = 'yes'
    const badError = clone(error)
    delete badError.error.code
    for (const [label, draft] of [
      ['control request missing op', badRequest],
      ['control response ok not boolean', badOk],
      ['control error missing code', badError],
    ] as const) {
      expect(validateJson('control', draft).ok, label).toBe(false)
    }
    expect(controlRequestSchema.safeParse(badRequest).success).toBe(false)
    expect(controlResponseSchema.safeParse(badOk).success).toBe(false)
    expect(controlResponseSchema.safeParse(badError).success).toBe(false)

    const messages = readFixtureNdjson<Record<string, any>>('collector', 'messages.ndjson')
    const badHello = clone(messages[0]!)
    delete badHello.capabilities
    const badEvent = clone(messages[1]!)
    delete badEvent.event
    const badHealth = clone(messages[2]!)
    badHealth.sources[0].state = 'broken'
    for (const [label, draft] of [
      ['collector hello missing capabilities', badHello],
      ['collector event missing event', badEvent],
      ['collector health invalid state', badHealth],
    ] as const) {
      expect(validateJson('collector', draft).ok, label).toBe(false)
      expect(collectorMessageSchema.safeParse(draft).success, label).toBe(false)
    }
  })

  it('policy.v1 invariants match validatePolicy error codes', () => {
    const negatives: Array<[string, unknown, string]> = [
      ['unknown profile', { profile: 'production' }, 'E_POLICY_INVALID'],
      ['invalid mode', { profile: 'replay', mode: 'observe' }, 'E_MODE_INVALID'],
      ['unknown tool', { profile: 'test', tools: { enabled: ['get_case', 'shell_exec'] } }, 'E_CONFIG_INVALID'],
      ['duplicate tool', { profile: 'test', tools: { enabled: ['get_case', 'get_case'] } }, 'E_CONFIG_INVALID'],
      [
        'external endpoint unconfirmed',
        { profile: 'live', llm: { base_url: 'https://model.example.com/v1' } },
        'E_ENDPOINT_INVALID',
      ],
      [
        'malformed endpoint url',
        { profile: 'live', llm: { base_url: 'not-a-url', endpoint_confirmed: true } },
        'E_ENDPOINT_INVALID',
      ],
      [
        'replay real endpoint unconfirmed',
        {
          profile: 'replay',
          seams: { llm_adapter: 'openai-compatible' },
          llm: { endpoint_confirmed: false },
        },
        'E_ENDPOINT_INVALID',
      ],
      ['live seam mismatch', { profile: 'live', seams: { source: 'replay' } }, 'E_POLICY_INVALID'],
      ['test seam mismatch', { profile: 'test', seams: { llm_adapter: 'openai-compatible' } }, 'E_POLICY_INVALID'],
      [
        'replay actions=os with simulated executor',
        { profile: 'replay', replay: { actions: 'os' }, seams: { response_executor: 'simulated' } },
        'E_POLICY_INVALID',
      ],
      ['live replay actions=os', { profile: 'live', replay: { actions: 'os' } }, 'E_POLICY_INVALID'],
      [
        'block enabled without confirmation',
        { profile: 'replay', response_mode: 'block', block: { enabled: true } },
        'E_POLICY_INVALID',
      ],
      [
        'block enabled outside block response mode',
        { profile: 'replay', response_mode: 'notify', block: { enabled: true, confirmed: true } },
        'E_POLICY_INVALID',
      ],
      ['response mode block without explicit block', { profile: 'replay', response_mode: 'block' }, 'E_POLICY_INVALID'],
    ]
    for (const [label, raw, code] of negatives) {
      expectPolicyRejected(raw, code, label)
    }
  })
})
