/**
 * Redaction helpers applied at Normalizer entry and again at `llm/pre-request`.
 * Rules (architecture §4.1 / §5):
 *   - sensitive flag values become `***` (`--password hunter2` -> `--password ***`,
 *     `--token=abc` -> `--token=***`);
 *   - sensitive `KEY=VALUE` pairs become `KEY=***` regardless of prefix
 *     (query strings `?api_key=...`, `&token=...`, `--url=...?...`, etc.);
 *   - sensitive HTTP headers (`Authorization: Bearer ...`, `-H` values, cookies)
 *     are scrubbed as a whole;
 *   - sensitive JSON values (strings, arrays and flat objects) become `***`;
 *   - file contents, environment variable values and plaintext credentials are
 *     never collected in the first place — these helpers only scrub metadata.
 */

export const REDACTED_VALUE = '***'

const SENSITIVE_KEY_SOURCE =
  '(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|credential|cookie|session[_-]?id)'

const SENSITIVE_KEY_PATTERN = new RegExp(SENSITIVE_KEY_SOURCE, 'i')

const SENSITIVE_FLAGS: ReadonlySet<string> = new Set([
  '--password',
  '--passwd',
  '--pass',
  '--passphrase',
  '--secret',
  '--token',
  '--access-token',
  '--refresh-token',
  '--api-key',
  '--apikey',
  '--auth',
  '--auth-token',
  '--authorization',
  '--credential',
  '--credentials',
  '--cookie',
  '--private-key',
  '--client-secret',
  '--key',
  '-p',
])

export function isSensitiveKey(key: string): boolean {
  return SENSITIVE_KEY_PATTERN.test(key)
}

export function isSensitiveFlag(flag: string): boolean {
  const normalized = flag.trim().toLowerCase()
  if (SENSITIVE_FLAGS.has(normalized)) return true
  if (normalized.startsWith('--') && isSensitiveKey(normalized.slice(2))) return true
  if (normalized.startsWith('-') && normalized.length <= 3 && isSensitiveKey(normalized.slice(1))) {
    return true
  }
  return false
}

// Sensitive KEY=VALUE pair with any prefix (`?`, `&`, `;`, `/`, whitespace, ...).
// The value class deliberately stops at URL query separators so nested secrets
// such as `--url=https://host/?api_key=SECRET` are still matched separately.
const KEY_VALUE_RE =
  /(^|[^A-Za-z0-9_.-])((?:--?)?[A-Za-z_][A-Za-z0-9_.-]*)=([^\s;&#?,"'()[\]{}<>]+)/g

// Sensitive header name followed by `: value` (`Authorization: Bearer ...`).
const HEADER_SOURCE = `(?:[A-Za-z0-9_-]*${SENSITIVE_KEY_SOURCE}[A-Za-z0-9_-]*)`
const HEADER_RE = new RegExp(
  `(^|[^A-Za-z0-9_-])(${HEADER_SOURCE})(\\s*:\\s*)([^\\r\\n"']+)`,
  'gi',
)

const JSON_DOUBLE_RE = /("([A-Za-z0-9_.-]+)"\s*:\s*)"((?:\\.|[^"\\])*)"/g
const JSON_SINGLE_RE = /('([A-Za-z0-9_.-]+)'\s*:\s*)'((?:\\.|[^'\\])*)'/g
const JSON_CONTAINER_RE =
  /(["'])([A-Za-z0-9_.-]+)\1(\s*:\s*)(\[[^\]]*\]|\{[^{}]*\})/g

const BEARER_RE = /\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{3,})/gi

const FLAG_VALUE_RE =
  /(^|[\s;,"'(\[{])(--?[A-Za-z][A-Za-z0-9_-]*)([ \t]+)([^\s;,"')\]}]+)/g

/** Redact an argv vector (or any string token list) without mutating the input. */
export function redactArgv(argv: readonly string[]): string[] {
  const out: string[] = []
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]!
    if (token.startsWith('-')) {
      const eq = token.indexOf('=')
      if (eq !== -1) {
        const flag = token.slice(0, eq)
        if (isSensitiveFlag(flag) || isSensitiveKey(flag.replace(/^-+/, ''))) {
          out.push(`${flag}=${REDACTED_VALUE}`)
        } else {
          out.push(`${flag}=${redactText(token.slice(eq + 1))}`)
        }
        continue
      }
      if (isSensitiveFlag(token)) {
        out.push(token)
        if (i + 1 < argv.length) {
          out.push(REDACTED_VALUE)
          i++
        }
        continue
      }
      out.push(redactText(token))
      continue
    }
    const eq = token.indexOf('=')
    if (eq > 0) {
      const key = token.slice(0, eq)
      if (isSensitiveKey(key)) {
        out.push(`${key}=${REDACTED_VALUE}`)
        continue
      }
    }
    out.push(redactText(token))
  }
  return out
}

/** Redact a single string token (`KEY=VALUE` pair, header, URL query or flag). */
export function redactString(value: string): string {
  return redactText(value)
}

function redactTextPatterns(text: string): string {
  if (text.length === 0) return text
  let out = text

  // 1) Sensitive headers (`Authorization: Bearer ...`, `-H "X-Api-Key: ..."`).
  out = out.replace(HEADER_RE, (match, prefix: string, name: string, sep: string) =>
    isSensitiveKey(name) ? `${prefix}${name}${sep}${REDACTED_VALUE}` : match,
  )

  // 2) Sensitive KEY=VALUE pairs with any prefix (query params, flags, env-like).
  out = out.replace(KEY_VALUE_RE, (match, prefix: string, key: string) =>
    isSensitiveKey(key) ? `${prefix}${key}=${REDACTED_VALUE}` : match,
  )

  // 3) Sensitive JSON string values.
  out = out.replace(JSON_DOUBLE_RE, (match, prefix: string, key: string) =>
    isSensitiveKey(key) ? `${prefix}"${REDACTED_VALUE}"` : match,
  )
  out = out.replace(JSON_SINGLE_RE, (match, prefix: string, key: string) =>
    isSensitiveKey(key) ? `${prefix}'${REDACTED_VALUE}'` : match,
  )

  // 4) Sensitive JSON array/object values (flat containers).
  out = out.replace(JSON_CONTAINER_RE, (match, quote: string, key: string, sep: string) =>
    isSensitiveKey(key) ? `${quote}${key}${quote}${sep}"${REDACTED_VALUE}"` : match,
  )

  // 5) Bare Bearer/Basic credentials not attached to a header name.
  out = out.replace(BEARER_RE, (match, scheme: string) => `${scheme} ${REDACTED_VALUE}`)

  // 6) Sensitive flags followed by a separate value token (`--password hunter2`).
  out = out.replace(
    FLAG_VALUE_RE,
    (match, prefix: string, flag: string, ws: string, value: string) => {
      if (!isSensitiveFlag(flag) || value.startsWith('-')) return match
      return `${prefix}${flag}${ws}${REDACTED_VALUE}`
    },
  )

  return out
}

function scrubJsonValue(value: unknown): unknown {
  if (typeof value === 'string') return redactTextPatterns(value)
  if (Array.isArray(value)) {
    if (value.every((item) => typeof item === 'string')) {
      return redactArgv(value as string[])
    }
    return value.map((item) => scrubJsonValue(item))
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      if (isSensitiveKey(key)) {
        out[key] = REDACTED_VALUE
      } else if (key === 'content' || key === 'file_content' || key === 'stdout' || key === 'stderr') {
        out[key] = typeof item === 'string' ? REDACTED_VALUE : item
      } else {
        out[key] = scrubJsonValue(item)
      }
    }
    return out
  }
  return value
}

/** Scrub sensitive values embedded in free-form text / arguments / metadata. */
export function redactText(text: string): string {
  if (text.length === 0) return text
  const trimmed = text.trim()
  if (
    (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
    (trimmed.startsWith('[') && trimmed.endsWith(']'))
  ) {
    try {
      const parsed = JSON.parse(trimmed) as unknown
      return JSON.stringify(scrubJsonValue(parsed))
    } catch {
      // Not pure JSON: fall through to pattern redaction on the raw text.
    }
  }
  return redactTextPatterns(text)
}

/** Deep-redact argv arrays and sensitive values inside an arbitrary metadata object (clone-on-write). */
export function redactMetadata<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((item) => redactMetadata(item)) as unknown as T
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      if (key === 'argv' && Array.isArray(item) && item.every((v) => typeof v === 'string')) {
        out[key] = redactArgv(item as string[])
      } else if (key === 'content' || key === 'file_content' || key === 'stdout' || key === 'stderr') {
        // File contents / secrets are never allowed in metadata payloads.
        out[key] = typeof item === 'string' ? REDACTED_VALUE : item
      } else if (isSensitiveKey(key) && (typeof item === 'string' || typeof item === 'number')) {
        out[key] = REDACTED_VALUE
      } else {
        out[key] = redactMetadata(item)
      }
    }
    return out as T
  }
  if (typeof value === 'string') {
    return redactText(value) as unknown as T
  }
  return value
}
