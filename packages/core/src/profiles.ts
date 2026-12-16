import {
  DEFAULT_API_KEY_ENV,
  DEFAULT_BASE_URL,
  DEFAULT_BLOCK_MIN_CONFIDENCE,
  DEFAULT_BLOCK_MIN_SEVERITY,
  DEFAULT_CASE_DEADLINE_MS,
  DEFAULT_CASE_WINDOW_MS,
  DEFAULT_LLM_RETRIES,
  DEFAULT_LLM_TIMEOUT_MS,
  DEFAULT_MAX_STEPS,
  DEFAULT_MAX_TOOL_ROUNDS,
  DEFAULT_MODEL,
  DEFAULT_MODE,
  DEFAULT_PROMPT_VERSION,
  DEFAULT_PROTECTED_EXES,
  DEFAULT_RESPONSE_MODE,
  DEFAULT_SENSITIVE_GLOBS,
  DEFAULT_TOKEN_BUDGET,
  DEFAULT_WRITABLE_PATHS,
  FIXED_TOOL_ALLOWLIST,
} from './constants.js'
import type { PolicySnapshot, RawPolicyInput, Seams } from './contracts/policy.js'
import { policySnapshotSchema, type BlockConfig, type LlmConfig, type SignalsConfig } from './contracts/policy.js'
import { PROFILE_NAMES, type ProfileName } from './contracts/common.js'
import { AntibodyError, type ErrorCode } from './errors.js'

export interface ProfilePreset {
  name: ProfileName
  description: string
  seams: Seams
  evidenceLayer: string
}

export const PROFILE_PRESETS: Record<ProfileName, ProfilePreset> = {
  live: {
    name: 'live',
    description:
      'Production daemon: live Linux collector sidecar + single OpenAI-compatible endpoint (localhost default) + OsExecutor (default notify; block requires explicit confirmation).',
    seams: { source: 'live', llm_adapter: 'openai-compatible', response_executor: 'os' },
    evidenceLayer: 'R1–R5 reasoning layer when a real model endpoint is configured',
  },
  replay: {
    name: 'replay',
    description:
      'Offline deterministic A1–A10 layer: trace replay source + cassette test double by default (real endpoint only when explicitly confirmed) + SimulatedExecutor unless replay.actions=os.',
    seams: { source: 'replay', llm_adapter: 'cassette', response_executor: 'simulated' },
    evidenceLayer: 'A1–A10 offline deterministic CI gate',
  },
  test: {
    name: 'test',
    description:
      'Unit/integration: testkit fake source + scripted or cassette double + Simulated/DryRun executor.',
    seams: { source: 'fake', llm_adapter: 'scripted', response_executor: 'simulated' },
    evidenceLayer: 'unit/integration tests',
  },
}

export const PROFILE_NAME_LIST = PROFILE_NAMES as readonly ProfileName[]

export function isProfileName(value: unknown): value is ProfileName {
  return typeof value === 'string' && (PROFILE_NAMES as readonly string[]).includes(value)
}

const LOCAL_HOSTNAMES = new Set(['localhost', '127.0.0.1', '::1', '[::1]'])

export interface ParsedEndpoint {
  url: URL
  local: boolean
}

export function parseEndpoint(baseUrl: string): ParsedEndpoint | null {
  let url: URL
  try {
    url = new URL(baseUrl)
  } catch {
    return null
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  if (!url.hostname) return null
  return { url, local: LOCAL_HOSTNAMES.has(url.hostname.toLowerCase()) }
}

type PolicyObject = Record<string, unknown>

function isPlainObject(value: unknown): value is PolicyObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** Fill every default, including profile-dependent seams, before schema parsing. */
export function applyPolicyDefaults(raw: unknown): unknown {
  if (!isPlainObject(raw)) return raw
  const input = raw as RawPolicyInput
  const profileName = isProfileName(input.profile) ? input.profile : undefined
  const preset = profileName ? PROFILE_PRESETS[profileName].seams : undefined

  const replayInput = isPlainObject(input.replay) ? (input.replay as PolicyObject) : {}
  const replayActions = replayInput.actions ?? 'simulated'

  let defaultExecutor: string | undefined = preset?.response_executor
  if (profileName === 'replay' && replayActions === 'os') defaultExecutor = 'os'

  const seamInput = isPlainObject(input.seams) ? (input.seams as PolicyObject) : {}
  const seams = {
    source: seamInput.source ?? preset?.source,
    llm_adapter: seamInput.llm_adapter ?? preset?.llm_adapter,
    response_executor: seamInput.response_executor ?? defaultExecutor,
  }

  const blockInput = isPlainObject(input.block) ? (input.block as PolicyObject) : {}
  const block: BlockConfig = {
    enabled: (blockInput.enabled ?? false) as boolean,
    confirmed: (blockInput.confirmed ?? false) as boolean,
    min_severity: (blockInput.min_severity ?? DEFAULT_BLOCK_MIN_SEVERITY) as BlockConfig['min_severity'],
    min_confidence: (blockInput.min_confidence ?? DEFAULT_BLOCK_MIN_CONFIDENCE) as number,
  }

  const signalsInput = isPlainObject(input.signals) ? (input.signals as PolicyObject) : {}
  const writableInput = isPlainObject(signalsInput.writable_exec)
    ? (signalsInput.writable_exec as PolicyObject)
    : {}
  const sensitiveInput = isPlainObject(signalsInput.sensitive_access)
    ? (signalsInput.sensitive_access as PolicyObject)
    : {}
  const egressInput = isPlainObject(signalsInput.nonbaseline_egress)
    ? (signalsInput.nonbaseline_egress as PolicyObject)
    : {}
  const deviationInput = isPlainObject(signalsInput.baseline_deviation)
    ? (signalsInput.baseline_deviation as PolicyObject)
    : {}
  const signals: SignalsConfig = {
    window_ms: (signalsInput.window_ms ?? DEFAULT_CASE_WINDOW_MS) as number,
    writable_exec: {
      enabled: (writableInput.enabled ?? true) as boolean,
      paths: (writableInput.paths ?? [...DEFAULT_WRITABLE_PATHS]) as string[],
      trusted_exes: (writableInput.trusted_exes ?? []) as string[],
    },
    sensitive_access: {
      enabled: (sensitiveInput.enabled ?? true) as boolean,
      globs: (sensitiveInput.globs ?? [...DEFAULT_SENSITIVE_GLOBS]) as string[],
    },
    nonbaseline_egress: { enabled: (egressInput.enabled ?? true) as boolean },
    baseline_deviation: { enabled: (deviationInput.enabled ?? true) as boolean },
  }

  const llmInput = isPlainObject(input.llm) ? (input.llm as PolicyObject) : {}
  const llm: LlmConfig = {
    provider: (llmInput.provider ?? 'openai-compatible') as string,
    base_url: (llmInput.base_url ?? DEFAULT_BASE_URL) as string,
    model: (llmInput.model ?? DEFAULT_MODEL) as string,
    api_key_env: (llmInput.api_key_env ?? DEFAULT_API_KEY_ENV) as string,
    endpoint_confirmed: (llmInput.endpoint_confirmed ?? false) as boolean,
    timeout_ms: (llmInput.timeout_ms ?? DEFAULT_LLM_TIMEOUT_MS) as number,
    max_steps: (llmInput.max_steps ?? DEFAULT_MAX_STEPS) as number,
    max_tool_rounds: (llmInput.max_tool_rounds ?? DEFAULT_MAX_TOOL_ROUNDS) as number,
    token_budget: (llmInput.token_budget ?? DEFAULT_TOKEN_BUDGET) as number,
    case_deadline_ms: (llmInput.case_deadline_ms ?? DEFAULT_CASE_DEADLINE_MS) as number,
    retries: (llmInput.retries ?? DEFAULT_LLM_RETRIES) as number,
    tool_mode: (llmInput.tool_mode ?? 'native') as LlmConfig['tool_mode'],
  }

  const toolsInput = isPlainObject(input.tools) ? (input.tools as PolicyObject) : {}
  const tools = {
    enabled:
      toolsInput.enabled === undefined ? [...FIXED_TOOL_ALLOWLIST] : toolsInput.enabled,
  }

  const normalized: PolicyObject = {
    schema: input.schema ?? 'antibody.policy.v1',
    profile: input.profile,
    seams,
    mode: input.mode ?? DEFAULT_MODE,
    response_mode: input.response_mode ?? DEFAULT_RESPONSE_MODE,
    block,
    replay: { actions: replayActions },
    protected_exes:
      input.protected_exes === undefined ? [...DEFAULT_PROTECTED_EXES] : input.protected_exes,
    signals,
    llm,
    prompt_version: input.prompt_version ?? DEFAULT_PROMPT_VERSION,
    tools,
  }
  if (input.data_dir !== undefined) normalized.data_dir = input.data_dir
  return normalized
}

export interface PolicyIssue {
  code: ErrorCode
  message: string
  path: string
}

/** Pure semantic checks shared by `validatePolicy` and the zod Standard Schema. */
export function checkPolicySemantics(policy: PolicySnapshot): PolicyIssue[] {
  const issues: PolicyIssue[] = []
  const push = (code: ErrorCode, message: string, path = '') => {
    issues.push({ code, message, path })
  }

  // Endpoint validation (single OpenAI-compatible endpoint; localhost first).
  const endpoint = parseEndpoint(policy.llm.base_url)
  if (!endpoint) {
    push('E_ENDPOINT_INVALID', `invalid model endpoint base_url: ${policy.llm.base_url}`, 'llm.base_url')
  } else if (!endpoint.local && !policy.llm.endpoint_confirmed) {
    push(
      'E_ENDPOINT_INVALID',
      `external model endpoint ${policy.llm.base_url} requires llm.endpoint_confirmed=true`,
      'llm.endpoint_confirmed',
    )
  }

  // Profile-specific seam compatibility (profile replaces capability seams only).
  if (policy.profile === 'live') {
    if (policy.seams.source !== 'live') {
      push('E_POLICY_INVALID', 'live profile requires seams.source=live', 'seams.source')
    }
    if (policy.seams.llm_adapter !== 'openai-compatible') {
      push('E_POLICY_INVALID', 'live profile requires seams.llm_adapter=openai-compatible', 'seams.llm_adapter')
    }
    if (policy.seams.response_executor !== 'os') {
      push('E_POLICY_INVALID', 'live profile requires seams.response_executor=os', 'seams.response_executor')
    }
    if (policy.replay.actions !== 'simulated') {
      push('E_POLICY_INVALID', 'replay.actions=os is only valid for the replay profile', 'replay.actions')
    }
  } else if (policy.profile === 'replay') {
    if (policy.seams.source !== 'replay') {
      push('E_POLICY_INVALID', 'replay profile requires seams.source=replay', 'seams.source')
    }
    if (policy.seams.llm_adapter !== 'cassette' && policy.seams.llm_adapter !== 'openai-compatible') {
      push('E_POLICY_INVALID', 'replay profile llm_adapter must be cassette or openai-compatible', 'seams.llm_adapter')
    }
    if (policy.seams.llm_adapter === 'openai-compatible' && !policy.llm.endpoint_confirmed) {
      push(
        'E_ENDPOINT_INVALID',
        'replay profile with a real model endpoint requires explicit llm.endpoint_confirmed=true',
        'llm.endpoint_confirmed',
      )
    }
    const expectedExecutor = policy.replay.actions === 'os' ? 'os' : 'simulated'
    if (policy.seams.response_executor !== expectedExecutor) {
      push(
        'E_POLICY_INVALID',
        `replay profile requires seams.response_executor=${expectedExecutor} for replay.actions=${policy.replay.actions}`,
        'seams.response_executor',
      )
    }
  } else if (policy.profile === 'test') {
    if (policy.seams.source !== 'fake') {
      push('E_POLICY_INVALID', 'test profile requires seams.source=fake', 'seams.source')
    }
    if (policy.seams.llm_adapter !== 'scripted' && policy.seams.llm_adapter !== 'cassette') {
      push('E_POLICY_INVALID', 'test profile llm_adapter must be scripted or cassette', 'seams.llm_adapter')
    }
    if (policy.seams.response_executor !== 'simulated' && policy.seams.response_executor !== 'dry-run') {
      push('E_POLICY_INVALID', 'test profile response_executor must be simulated or dry-run', 'seams.response_executor')
    }
    if (policy.replay.actions !== 'simulated') {
      push('E_POLICY_INVALID', 'replay.actions=os is only valid for the replay profile', 'replay.actions')
    }
  }

  // Block safety: default safe values; block must be explicitly enabled AND confirmed.
  if (policy.block.enabled && !policy.block.confirmed) {
    push('E_POLICY_INVALID', 'block.enabled=true requires block.confirmed=true (explicit --confirm)', 'block.confirmed')
  }
  if (policy.response_mode === 'block') {
    if (!policy.block.enabled || !policy.block.confirmed) {
      push('E_POLICY_INVALID', 'response_mode=block requires block.enabled=true and block.confirmed=true', 'response_mode')
    }
  } else if (policy.block.enabled) {
    push('E_POLICY_INVALID', 'block.enabled=true is only allowed when response_mode=block', 'block.enabled')
  }

  // Fixed read-only tool allowlist.
  const seen = new Set<string>()
  for (const tool of policy.tools.enabled) {
    if (seen.has(tool)) {
      push('E_CONFIG_INVALID', `duplicate tool in tools.enabled: ${tool}`, 'tools.enabled')
    }
    seen.add(tool)
    if (!(FIXED_TOOL_ALLOWLIST as readonly string[]).includes(tool)) {
      push('E_CONFIG_INVALID', `unknown tool not in fixed allowlist: ${tool}`, 'tools.enabled')
    }
  }

  return issues
}

/**
 * Standard Schema compatible validator for Cordis component configs. Accepts raw
 * policy input, applies profile-dependent defaults, validates structure/semantics
 * and yields a normalized PolicySnapshot (or contract-coded issues).
 */
export const policyStandardSchema = {
  '~standard': {
    version: 1 as const,
    vendor: 'antibody',
    validate(value: unknown) {
      try {
        return { value: validatePolicy(value) }
      } catch (error) {
        if (error instanceof AntibodyError) {
          const issues = Array.isArray((error.details as { issues?: unknown })?.issues)
            ? ((error.details as { issues: Array<{ path?: string; message?: string; code?: string }> }).issues).map(
                (issue) => ({
                  message: `${issue.path ? `${issue.path}: ` : ''}${issue.code ?? 'E_POLICY_INVALID'}: ${issue.message}`,
                }),
              )
            : [{ message: `${error.code}: ${error.message}` }]
          return { issues }
        }
        return { issues: [{ message: error instanceof Error ? error.message : String(error) }] }
      }
    },
  },
}

/** Zod Standard Schema variant (includes semantic checks) for Cordis component configs. */
export const policySchema = policySnapshotSchema.superRefine((policy, ctx) => {
  for (const issue of checkPolicySemantics(policy)) {
    ctx.addIssue({
      code: 'custom',
      message: `${issue.code}: ${issue.message}`,
      path: issue.path ? issue.path.split('.') : [],
    })
  }
})

/**
 * Validate and normalize a raw policy/config input into a full `antibody.policy.v1`
 * snapshot. Throws AntibodyError with a precise contract code on rejection.
 */
export function validatePolicy(raw: unknown): PolicySnapshot {
  if (!isPlainObject(raw)) {
    throw new AntibodyError('E_CONFIG_INVALID', 'policy config must be a JSON object')
  }
  const normalized = applyPolicyDefaults(raw)
  const parsed = policySnapshotSchema.safeParse(normalized)
  if (!parsed.success) {
    const issues = parsed.error.issues.map((issue) => ({
      path: issue.path.join('.'),
      message: issue.message,
    }))
    const first = parsed.error.issues[0]
    const firstPath = first?.path[0]
    let code: ErrorCode = 'E_POLICY_INVALID'
    if (firstPath === 'mode') code = 'E_MODE_INVALID'
    else if (firstPath === 'tools') code = 'E_CONFIG_INVALID'
    else if (firstPath === 'profile' || firstPath === 'seams') code = 'E_POLICY_INVALID'
    else if (firstPath === 'llm' && first?.path[1] === 'base_url') code = 'E_ENDPOINT_INVALID'
    const toolsArray = (normalized as { tools?: { enabled?: unknown } }).tools?.enabled
    const offendingTool =
      firstPath === 'tools' && first?.path[1] === 'enabled' && Array.isArray(toolsArray)
        ? toolsArray[Number(first.path[2])]
        : undefined
    const detail =
      firstPath === 'tools' && first?.path[1] === 'enabled'
        ? `unknown tool in tools.enabled${offendingTool !== undefined ? `: ${String(offendingTool)}` : ''} (fixed allowlist: ${FIXED_TOOL_ALLOWLIST.join('|')})`
        : (first?.message ?? 'schema validation failed')
    throw new AntibodyError(code, `invalid policy: ${detail}`, { issues })
  }
  const policy = parsed.data
  const issues = checkPolicySemantics(policy)
  if (issues.length > 0) {
    const first = issues[0]!
    throw new AntibodyError(first.code, first.message, { issues })
  }
  return policy
}

/** Validate a raw policy config against an expected profile (used by `antibody profile validate`). */
export function validateProfileConfig(profile: string, raw: unknown): PolicySnapshot {
  if (!isProfileName(profile)) {
    throw new AntibodyError('E_CONFIG_INVALID', `unknown profile: ${profile} (expected live|replay|test)`)
  }
  const policy = validatePolicy(raw)
  if (policy.profile !== profile) {
    throw new AntibodyError(
      'E_POLICY_INVALID',
      `policy profile is "${policy.profile}" but "${profile}" was expected`,
      { expected: profile, actual: policy.profile },
    )
  }
  return policy
}

export type { PolicySnapshot, RawPolicyInput }
