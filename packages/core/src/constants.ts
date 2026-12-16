/** Fixed read-only tool allowlist (architecture §5.2). Models cannot add tools. */
export const FIXED_TOOL_ALLOWLIST = [
  'get_case',
  'query_events',
  'get_process_tree',
  'get_file_metadata',
  'get_network_summary',
  'get_baseline',
  'search_memory',
] as const

export type ToolName = (typeof FIXED_TOOL_ALLOWLIST)[number]

export const SIGNAL_IDS = [
  'SIG_WRITABLE_EXEC',
  'SIG_SENSITIVE_ACCESS',
  'SIG_NONBASELINE_EGRESS',
  'SIG_BASELINE_DEVIATION',
] as const

export type SignalId = (typeof SIGNAL_IDS)[number]

export const EVENT_KINDS = [
  'process.exec',
  'file.access',
  'net.connect',
  'auth.session',
  'persistence.change',
] as const

export type EventKind = (typeof EVENT_KINDS)[number]

/** P0 kinds implemented in V1; P1 kinds are reserved placeholders (disabled). */
export const P0_EVENT_KINDS: readonly EventKind[] = ['process.exec', 'file.access', 'net.connect']
export const P1_RESERVED_EVENT_KINDS: readonly EventKind[] = ['auth.session', 'persistence.change']

export const FILE_OPS = ['open', 'read', 'write', 'rename', 'unlink', 'chmod', 'chown'] as const
export type FileOp = (typeof FILE_OPS)[number]

export const NET_PROTOS = ['tcp', 'udp'] as const
export const NET_DIRECTIONS = ['outbound', 'inbound'] as const

export const DEFAULT_MODE = 'detect' as const
export const DEFAULT_RESPONSE_MODE = 'notify' as const
export const DEFAULT_CASE_WINDOW_MS = 60_000
export const DEFAULT_MAX_STEPS = 6
export const DEFAULT_MAX_TOOL_ROUNDS = 8
export const DEFAULT_TOKEN_BUDGET = 16_000
export const DEFAULT_LLM_TIMEOUT_MS = 30_000
export const DEFAULT_CASE_DEADLINE_MS = 30_000
export const DEFAULT_LLM_RETRIES = 2
export const DEFAULT_BASE_URL = 'http://127.0.0.1:11434/v1'
export const DEFAULT_MODEL = 'antibody-triage'
export const DEFAULT_PROMPT_VERSION = 'triage-v1'
export const DEFAULT_API_KEY_ENV = 'ANTIBODY_LLM_API_KEY'
export const DEFAULT_BLOCK_MIN_SEVERITY = 'high' as const
export const DEFAULT_BLOCK_MIN_CONFIDENCE = 0.8

/** Attack-chain style secret path globs used by SIG_SENSITIVE_ACCESS (configurable). */
export const DEFAULT_SENSITIVE_GLOBS = [
  '/home/*/.ssh/id_*',
  '/home/*/.aws/credentials',
  '/etc/shadow',
  '/home/*/.gnupg/*',
  '/root/.ssh/id_*',
] as const

export const DEFAULT_WRITABLE_PATHS = ['/tmp/', '/var/tmp/', '/dev/shm/'] as const

export const DEFAULT_PROTECTED_EXES = ['/usr/bin/sshd', '/sbin/init', '/lib/systemd/systemd'] as const

/** Debug / audit redaction tags used by `redaction.rules` in alerts. */
export const REDACTION_RULES = ['sensitive_flag', 'sensitive_key_value'] as const

/** Architecture §3.3 typed event modes (documentation + cross-check in tests). */
export const EVENT_MODES = {
  'event/ingested': 'parallel',
  'case/created': 'parallel',
  'case/closed': 'parallel',
  'prompt/collect': 'waterfall',
  'llm/pre-request': 'waterfall',
  'llm/post-response': 'parallel',
  'tools/pre-execute': 'waterfall',
  'tools/execute': 'waterfall',
  'tools/post-execute': 'waterfall',
  'verdict/created': 'parallel',
  'response/request': 'waterfall',
  'response/executed': 'emit',
  'memory/updated': 'emit',
  'feedback/recorded': 'parallel',
  'policy/updated': 'emit',
  'status/collect': 'waterfall',
  'agent/ready': 'emit',
  'agent/stopping': 'emit',
} as const

export type AntibodyEventName = keyof typeof EVENT_MODES
