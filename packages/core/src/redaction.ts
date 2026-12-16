/**
 * Redaction helpers applied at Normalizer entry and again at `llm/pre-request`.
 * Rules (architecture §4.1 / §5):
 *   - sensitive flag values become `***` (`--password hunter2` -> `--password ***`,
 *     `--token=abc` -> `--token=***`);
 *   - sensitive `KEY=VALUE` pairs become `KEY=***`;
 *   - file contents, environment variable values and plaintext credentials are
 *     never collected in the first place — these helpers only scrub metadata.
 */

export const REDACTED_VALUE = '***'

const SENSITIVE_KEY_PATTERN =
  /(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|credential|cookie|session[_-]?id)/i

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

/** Redact an argv vector (or any string token list) without mutating the input. */
export function redactArgv(argv: readonly string[]): string[] {
  const out: string[] = []
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]!
    if (token.startsWith('-')) {
      const eq = token.indexOf('=')
      if (eq !== -1) {
        const flag = token.slice(0, eq)
        const value = token.slice(eq + 1)
        if (isSensitiveFlag(flag)) {
          out.push(`${flag}=${REDACTED_VALUE}`)
        } else if (isSensitiveKey(flag.replace(/^-+/, ''))) {
          out.push(`${flag}=${REDACTED_VALUE}`)
        } else {
          out.push(token)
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
      out.push(token)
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
    out.push(token)
  }
  return out
}

/** Redact a single string token (`KEY=VALUE` pair or `--flag=value`). */
export function redactString(value: string): string {
  const eq = value.indexOf('=')
  if (eq > 0) {
    const key = value.slice(0, eq)
    if (key.startsWith('-')) {
      const flag = key.replace(/^-+/, '')
      if (isSensitiveFlag(key) || isSensitiveKey(flag)) {
        return `${key}=${REDACTED_VALUE}`
      }
      return value
    }
    if (isSensitiveKey(key)) return `${key}=${REDACTED_VALUE}`
  }
  return value
}

/** Scrub sensitive `KEY=VALUE` occurrences embedded in free-form text. */
export function redactText(text: string): string {
  return text.replace(/(^|[\s;,"'])([A-Za-z_][A-Za-z0-9_.-]*)=([^\s;,"']+)/g, (match, prefix: string, key: string) => {
    if (!isSensitiveKey(key)) return match
    return `${prefix}${key}=${REDACTED_VALUE}`
  })
}

/** Deep-redact argv arrays inside an arbitrary metadata object (clone-on-write). */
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
      } else {
        out[key] = redactMetadata(item)
      }
    }
    return out as T
  }
  return value
}
