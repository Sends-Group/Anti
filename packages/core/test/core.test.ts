import { describe, expect, it } from 'vitest'
import {
  AntibodyError,
  ERROR_CODES,
  FIXED_TOOL_ALLOWLIST,
  PROFILE_PRESETS,
  SCHEMA_FILES,
  SCHEMA_IDS,
  SCHEMA_NAME_LIST,
  analysisIdFor,
  assertSupportedSchema,
  baselineIdFor,
  caseIdFor,
  alertIdFor,
  canonicalJson,
  isErrorCode,
  isSensitiveFlag,
  isSensitiveKey,
  isSupportedSchema,
  makeReplayEventId,
  memoryIdFor,
  parseSchemaId,
  redactArgv,
  redactMetadata,
  redactString,
  redactText,
  scanPromptLeakage,
  ulid,
  validatePolicy,
  validateProfileConfig,
  verdictHashFor,
  type ProfileName,
} from '@antibody/core'

describe('error code table', () => {
  it('contains the fixed architecture §4.4 codes and preserves code/message/details', () => {
    expect(ERROR_CODES).toContain('E_NO_AGENT')
    expect(ERROR_CODES).toContain('E_ENDPOINT_INVALID')
    expect(ERROR_CODES).toContain('E_CASSETTE_MISS')
    expect(ERROR_CODES).toContain('E_BLOCK_REFUSED')
    expect(ERROR_CODES).toContain('E_DB_BUSY')
    expect(new Set(ERROR_CODES).size).toBe(ERROR_CODES.length)
    expect(isErrorCode('E_TRACE_INVALID')).toBe(true)
    expect(isErrorCode('E_NOT_A_CODE')).toBe(false)

    const err = new AntibodyError('E_CONFIG_INVALID', 'bad config', { field: 'x' })
    expect(err).toBeInstanceOf(Error)
    expect(err.toJSON()).toEqual({ code: 'E_CONFIG_INVALID', message: 'bad config', details: { field: 'x' } })
  })
})

describe('schema identifiers', () => {
  it('maps every schema name to a file and a unique id', () => {
    expect(SCHEMA_NAME_LIST).toHaveLength(13)
    expect(new Set(Object.values(SCHEMA_IDS)).size).toBe(13)
    expect(new Set(Object.values(SCHEMA_FILES)).size).toBe(13)
    for (const name of SCHEMA_NAME_LIST) {
      expect(SCHEMA_IDS[name]).toMatch(/^antibody\.[a-z0-9_]+\.v1$/)
      expect(SCHEMA_FILES[name]).toMatch(/^[a-z0-9_]+\.v1\.schema\.json$/)
      expect(parseSchemaId(SCHEMA_IDS[name])).toEqual({ name, major: 1 })
      expect(assertSupportedSchema(SCHEMA_IDS[name])).toBe(SCHEMA_IDS[name])
      expect(isSupportedSchema(SCHEMA_IDS[name])).toBe(true)
    }
  })

  it('rejects unsupported majors, unknown names and malformed ids with E_SCHEMA_UNSUPPORTED', () => {
    for (const bad of ['antibody.event.v2', 'antibody.unknown.v1', 'event.v1', 'antibody.event']) {
      expect(() => assertSupportedSchema(bad)).toThrowError(AntibodyError)
      try {
        assertSupportedSchema(bad)
      } catch (error) {
        expect((error as AntibodyError).code).toBe('E_SCHEMA_UNSUPPORTED')
      }
      expect(isSupportedSchema(bad)).toBe(false)
    }
  })
})

describe('canonical JSON and deterministic ids', () => {
  it('sorts object keys recursively and drops undefined properties', () => {
    expect(canonicalJson({ b: 1, a: { d: [2, { z: true, y: null }], c: 'x' }, ignored: undefined })).toBe(
      '{"a":{"c":"x","d":[2,{"y":null,"z":true}]},"b":1}',
    )
    expect(canonicalJson({ a: 1, b: 2 })).toBe(canonicalJson({ b: 2, a: 1 }))
  })

  it('builds stable, pattern-compliant deterministic ids', () => {
    expect(makeReplayEventId('deadbeef', 7)).toBe('ev_deadbeef_00000007')
    expect(() => makeReplayEventId('DEADBEEF', 1)).toThrow(RangeError)
    expect(() => makeReplayEventId('deadbeef', -1)).toThrow(RangeError)

    const caseId = caseIdFor('trace-attack-v1', 4242, 987654, 'ev_0123abcd_00000001')
    expect(caseId).toMatch(/^case_[a-f0-9]{16}$/)
    expect(caseId).toBe(caseIdFor('trace-attack-v1', 4242, 987654, 'ev_0123abcd_00000001'))
    expect(caseId).not.toBe(caseIdFor('trace-attack-v1', 4242, 987655, 'ev_0123abcd_00000001'))

    const alertId = alertIdFor(caseId)
    expect(alertId).toMatch(/^al_[a-f0-9]{16}$/)
    expect(alertId).toBe(alertIdFor(caseId))

    const analysisId = analysisIdFor(caseId, 'ai', 'run_fixture0001')
    expect(analysisId).toMatch(/^an_[a-f0-9]{16}$/)
    expect(analysisId).not.toBe(analysisIdFor(caseId, 'degraded_fallback', 'run_fixture0001'))
    expect(analysisId).not.toBe(analysisIdFor(caseId, 'ai', 'run_fixture0002'))

    const baselineId = baselineIdFor({ processes: [], destinations: [], sensitive_reads: [] })
    expect(baselineId).toMatch(/^bl_[a-f0-9]{16}$/)
    expect(baselineId).toBe(baselineIdFor({ sensitive_reads: [], destinations: [], processes: [] }))
    expect(baselineId).not.toBe(baselineIdFor({ processes: [], destinations: [{ exe: '/x' }], sensitive_reads: [] }))

    expect(verdictHashFor({ a: 1, b: 'x' })).toBe(verdictHashFor({ b: 'x', a: 1 }))
    expect(memoryIdFor({ type: 'suppression', id: 1 })).toMatch(/^mem_[a-f0-9]{16}$/)

    const first = ulid(1_700_000_000_000)
    expect(first).toMatch(/^[0-9A-HJKMNP-TV-Z]{26}$/)
    expect(ulid(1_700_000_000_000)).not.toBe(first)
  })
})

describe('redaction', () => {
  it('redacts sensitive flag values and sensitive KEY=VALUE pairs while keeping benign tokens', () => {
    const input = [
      '/usr/bin/tool',
      '--password',
      'hunter2',
      '--api-key=abc123',
      '--verbose',
      '--token',
      'tok_999',
      'KEY=val',
      'MY_TOKEN=secret',
      'DB_PASSWORD=x',
      '--port=8080',
      '--auth=BearerToken',
    ]
    expect(redactArgv(input)).toEqual([
      '/usr/bin/tool',
      '--password',
      '***',
      '--api-key=***',
      '--verbose',
      '--token',
      '***',
      'KEY=val',
      'MY_TOKEN=***',
      'DB_PASSWORD=***',
      '--port=8080',
      '--auth=***',
    ])
    // Input must not be mutated.
    expect(input[2]).toBe('hunter2')
  })

  it('classifies flags/keys and scrubs embedded KEY=VALUE text', () => {
    expect(isSensitiveFlag('--password')).toBe(true)
    expect(isSensitiveFlag('--api-key')).toBe(true)
    expect(isSensitiveFlag('--verbose')).toBe(false)
    expect(isSensitiveKey('api_key')).toBe(true)
    expect(isSensitiveKey('password')).toBe(true)
    expect(isSensitiveKey('path')).toBe(false)

    expect(redactString('API_KEY=abc')).toBe('API_KEY=***')
    expect(redactString('--token=abc')).toBe('--token=***')
    expect(redactString('--port=8080')).toBe('--port=8080')
    expect(redactString('plain')).toBe('plain')

    const text = 'request failed TOKEN=abc123 while PASSWORD=xyz and NORMAL=keep'
    expect(redactText(text)).toBe('request failed TOKEN=*** while PASSWORD=*** and NORMAL=keep')
  })

  it('redacts query params, headers, --url query strings and arbitrary-prefix KEY=VALUE pairs (H-1)', () => {
    const table: Array<[string, string]> = [
      ['https://host/?api_key=SECRET', 'https://host/?api_key=***'],
      ['https://host/a?x=1&token=SECRET#frag', 'https://host/a?x=1&token=***#frag'],
      ['foo&token=SECRET', 'foo&token=***'],
      ['Authorization: Bearer SECRET', 'Authorization: ***'],
      ['Authorization: Basic dXNlcjpwYXNz', 'Authorization: ***'],
      ['curl -H "Authorization: Bearer SECRET" --url=https://host/?api_key=SECRET', 'curl -H "Authorization: ***" --url=https://host/?api_key=***'],
      ['--url=https://host/?api_key=SECRET', '--url=https://host/?api_key=***'],
      ['request --password hunter2', 'request --password ***'],
      ['payload=1&session_id=SECRET', 'payload=1&session_id=***'],
      ['{"api_key":["SECRET"],"note":"keep"}', '{"api_key":"***","note":"keep"}'],
      ['x=foo;DB_PASSWORD=SECRET', 'x=foo;DB_PASSWORD=***'],
    ]
    for (const [input, expected] of table) {
      const out = redactText(input)
      expect(out, input).toBe(expected)
      expect(out, input).not.toMatch(/SECRET|hunter2|dXNlcjpwYXNz/)
    }

    expect(
      redactArgv([
        'curl',
        '-H',
        'Authorization: Bearer SECRET',
        '--url=https://host/?api_key=SECRET',
      ]),
    ).toEqual(['curl', '-H', 'Authorization: ***', '--url=https://host/?api_key=***'])

    expect(
      redactMetadata({
        argv: ['tool', 'Authorization: Bearer SECRET', '--url=https://h/?token=SECRET'],
        endpoint: 'https://h/?api_key=SECRET',
        password: 'raw-secret',
      }),
    ).toEqual({
      argv: ['tool', 'Authorization: ***', '--url=https://h/?token=***'],
      endpoint: 'https://h/?api_key=***',
      password: '***',
    })
  })
})

describe('prompt leakage scanner', () => {
  it('detects forbidden sample strings case-insensitively and reports clean input', () => {
    const result = scanPromptLeakage('Example mentions /usr/bin/Bash and 198.51.100.23 here', [
      '/usr/bin/bash',
      '198.51.100.23',
      '/tmp/.cache/updater',
    ])
    expect(result.scanned).toBe(3)
    expect(result.leaked).toEqual(['/usr/bin/bash', '198.51.100.23'])
    expect(scanPromptLeakage('generic triage instructions only', ['/usr/bin/bash']).leaked).toEqual([])
  })
})

describe('profile validation (live / replay / test)', () => {
  it('applies safe defaults and profile-specific seam presets', () => {
    const expectedExecutor: Record<ProfileName, { source: string; llm_adapter: string; response_executor: string }> = {
      live: { source: 'live', llm_adapter: 'openai-compatible', response_executor: 'os' },
      replay: { source: 'replay', llm_adapter: 'cassette', response_executor: 'simulated' },
      test: { source: 'fake', llm_adapter: 'scripted', response_executor: 'simulated' },
    }
    for (const profile of ['live', 'replay', 'test'] as const) {
      const policy = validatePolicy({ profile })
      expect(policy.profile).toBe(profile)
      expect(policy.seams).toEqual(expectedExecutor[profile])
      expect(policy.mode).toBe('detect')
      expect(policy.response_mode).toBe('notify')
      expect(policy.block).toEqual({ enabled: false, confirmed: false, min_severity: 'high', min_confidence: 0.8 })
      expect(policy.replay.actions).toBe('simulated')
      expect(policy.llm.base_url).toMatch(/^http:\/\/(127\.0\.0\.1|localhost)/)
      expect(policy.llm.endpoint_confirmed).toBe(false)
      expect(policy.llm.timeout_ms).toBe(30000)
      expect(policy.prompt_version).toBe('triage-v1')
      expect(policy.tools.enabled).toEqual([...FIXED_TOOL_ALLOWLIST])
      expect(PROFILE_PRESETS[profile].seams).toEqual(expectedExecutor[profile])
    }
  })

  it('accepts replay real endpoint only with explicit endpoint confirmation', () => {
    const real = validatePolicy({
      profile: 'replay',
      seams: { llm_adapter: 'openai-compatible' },
      llm: { endpoint_confirmed: true, model: 'fixture-model' },
    })
    expect(real.seams.llm_adapter).toBe('openai-compatible')
    expect(real.seams.response_executor).toBe('simulated')

    expect(() => validatePolicy({ profile: 'replay', seams: { llm_adapter: 'openai-compatible' } })).toThrowError(
      AntibodyError,
    )
    try {
      validatePolicy({ profile: 'replay', seams: { llm_adapter: 'openai-compatible' } })
    } catch (error) {
      expect((error as AntibodyError).code).toBe('E_ENDPOINT_INVALID')
    }
  })

  it('defaults replay.actions=os to the os executor and rejects mismatched seams', () => {
    const osReplay = validatePolicy({ profile: 'replay', replay: { actions: 'os' } })
    expect(osReplay.seams.response_executor).toBe('os')

    const mismatched = { profile: 'replay', replay: { actions: 'os' }, seams: { response_executor: 'simulated' } }
    expectPolicyError(mismatched, 'E_POLICY_INVALID')

    const liveOsActions = { profile: 'live', replay: { actions: 'os' } }
    expectPolicyError(liveOsActions, 'E_POLICY_INVALID')
  })

  it('rejects invalid profiles, modes, tools and seam mismatches with precise codes', () => {
    expectPolicyError({ profile: 'production' }, 'E_POLICY_INVALID')
    expectPolicyError({ profile: 'replay', mode: 'observe' }, 'E_MODE_INVALID')
    expectPolicyError({ profile: 'test', tools: { enabled: ['get_case', 'run_shell'] } }, 'E_CONFIG_INVALID')
    expectPolicyError({ profile: 'test', tools: { enabled: ['get_case', 'get_case'] } }, 'E_CONFIG_INVALID')
    expectPolicyError({ profile: 'live', seams: { source: 'replay' } }, 'E_POLICY_INVALID')
    expectPolicyError({ profile: 'test', seams: { source: 'live' } }, 'E_POLICY_INVALID')
    expectPolicyError({ profile: 'replay', seams: { llm_adapter: 'scripted' } }, 'E_POLICY_INVALID')
    expectPolicyError({ profile: 'test', seams: { response_executor: 'os' } }, 'E_POLICY_INVALID')
    expect(() => validatePolicy('not-an-object')).toThrowError(AntibodyError)
  })

  it('requires explicit confirmation for external endpoints', () => {
    expectPolicyError(
      { profile: 'live', llm: { base_url: 'https://api.example.com/v1' } },
      'E_ENDPOINT_INVALID',
    )
    const confirmed = validatePolicy({
      profile: 'live',
      llm: { base_url: 'https://api.example.com/v1', endpoint_confirmed: true },
    })
    expect(confirmed.llm.endpoint_confirmed).toBe(true)

    expectPolicyError(
      { profile: 'live', llm: { base_url: 'https://api.example.com/v1', endpoint_confirmed: false } },
      'E_ENDPOINT_INVALID',
    )
    expectPolicyError({ profile: 'live', llm: { base_url: 'ftp://127.0.0.1/v1' } }, 'E_ENDPOINT_INVALID')
    expectPolicyError({ profile: 'live', llm: { base_url: 'not-a-url', endpoint_confirmed: true } }, 'E_ENDPOINT_INVALID')
  })

  it('enforces block safety: explicit enabled + confirmed, only in block response mode', () => {
    expectPolicyError(
      { profile: 'replay', response_mode: 'block', block: { enabled: true } },
      'E_POLICY_INVALID',
    )
    expectPolicyError(
      { profile: 'replay', response_mode: 'block', block: { enabled: false, confirmed: true } },
      'E_POLICY_INVALID',
    )
    expectPolicyError(
      { profile: 'replay', response_mode: 'notify', block: { enabled: true, confirmed: true } },
      'E_POLICY_INVALID',
    )
    const blocked = validatePolicy({
      profile: 'replay',
      response_mode: 'block',
      block: { enabled: true, confirmed: true },
    })
    expect(blocked.response_mode).toBe('block')
    expect(blocked.block.enabled).toBe(true)
    expect(blocked.block.confirmed).toBe(true)
  })

  it('validates configs against an expected profile', () => {
    const policy = validateProfileConfig('replay', { profile: 'replay' })
    expect(policy.profile).toBe('replay')
    expect(() => validateProfileConfig('live', { profile: 'replay' })).toThrowError(AntibodyError)
    expect(() => validateProfileConfig('nope', { profile: 'replay' })).toThrowError(AntibodyError)
    try {
      validateProfileConfig('live', { profile: 'replay' })
    } catch (error) {
      expect((error as AntibodyError).code).toBe('E_POLICY_INVALID')
    }
  })
})

function expectPolicyError(raw: unknown, code: string): void {
  let thrown: unknown
  try {
    validatePolicy(raw)
  } catch (error) {
    thrown = error
  }
  expect(thrown).toBeInstanceOf(AntibodyError)
  expect((thrown as AntibodyError).code).toBe(code)
}
