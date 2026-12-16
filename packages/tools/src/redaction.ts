import {
  REDACTED_VALUE,
  isSensitiveFlag,
  isSensitiveKey,
  redactArgv,
  redactText,
} from '@antibody/core'

/**
 * Keys that would carry file contents / raw file bytes if any caller or
 * tampered store record ever provided them. Tool results must stay metadata
 * only, so these are stripped recursively before the result reaches the model.
 */
export const FORBIDDEN_RESULT_KEYS: ReadonlySet<string> = new Set([
  'content',
  'contents',
  'file_content',
  'file_contents',
  'raw_content',
  'body',
  'buffer',
  'data',
  'raw',
])

const FLAG_ASSIGN = /(^|[\s;,"'(\[{])(--?[A-Za-z][A-Za-z0-9_-]*)=([^\s;,"')\]}]+)/g
const FLAG_VALUE = /(^|[\s;,"'(\[{])(--?[A-Za-z][A-Za-z0-9_-]*)([ \t]+)([^\s;,"')\]}]+)/g

/** Redact sensitive flags / `KEY=VALUE` secrets from a single output string. */
export function redactToolString(value: string): string {
  if (value.length === 0) return value
  let out = redactText(value)
  out = out.replace(FLAG_ASSIGN, (match, prefix: string, flag: string) =>
    isSensitiveFlag(flag) ? `${prefix}${flag}=${REDACTED_VALUE}` : match,
  )
  out = out.replace(
    FLAG_VALUE,
    (match, prefix: string, flag: string, ws: string, val: string) => {
      if (!isSensitiveFlag(flag) || val.startsWith('-')) return match
      return `${prefix}${flag}${ws}${REDACTED_VALUE}`
    },
  )
  return out
}

export interface SanitizeResult {
  value: unknown
  changed: boolean
  strippedKeys: string[]
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function sanitizeNode(value: unknown, stripped: string[]): { value: unknown; changed: boolean } {
  if (typeof value === 'string') {
    const redacted = redactToolString(value)
    return { value: redacted, changed: redacted !== value }
  }
  if (Array.isArray(value)) {
    if (value.every((item) => typeof item === 'string')) {
      const argv = value as string[]
      const redacted = redactArgv(argv).map((token) => redactToolString(token))
      const changed = redacted.some((token, index) => token !== argv[index])
      return { value: redacted, changed }
    }
    let changed = false
    const out = value.map((item) => {
      const nested = sanitizeNode(item, stripped)
      changed = changed || nested.changed
      return nested.value
    })
    return { value: out, changed }
  }
  if (isPlainObject(value)) {
    let changed = false
    const out: Record<string, unknown> = {}
    for (const [key, rawValue] of Object.entries(value)) {
      if (FORBIDDEN_RESULT_KEYS.has(key.toLowerCase())) {
        stripped.push(key)
        changed = true
        continue
      }
      if (isSensitiveKey(key) && (typeof rawValue === 'string' || typeof rawValue === 'number')) {
        const replacement = REDACTED_VALUE
        if (rawValue !== replacement) changed = true
        out[key] = replacement
        continue
      }
      const nested = sanitizeNode(rawValue, stripped)
      changed = changed || nested.changed
      out[key] = nested.value
    }
    return { value: out, changed }
  }
  return { value, changed: false }
}

/**
 * Recursively redact sensitive values and strip any content-like fields from a
 * tool result value. Never mutates the input.
 */
export function sanitizeToolValue(value: unknown): SanitizeResult {
  const stripped: string[] = []
  const node = sanitizeNode(value, stripped)
  return { value: node.value, changed: node.changed || stripped.length > 0, strippedKeys: stripped }
}

/** Redact a parsed argument object before hashing it for the audit digest. */
export function redactArgsForDigest(args: unknown): unknown {
  return sanitizeToolValue(args).value
}
