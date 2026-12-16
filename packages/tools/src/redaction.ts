import {
  REDACTED_VALUE,
  isSensitiveFlag,
  isSensitiveKey,
  redactArgv,
  redactText,
} from '@antibody/core'

/**
 * Keys that would carry file contents / raw file bytes / environment or
 * subprocess output if any caller or tampered store record ever provided
 * them. Tool results must stay metadata only, so these are stripped
 * recursively before the result reaches the model.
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
  'stdout',
  'stderr',
  'env',
  'payload',
  'text',
  '__proto__',
  'constructor',
  'prototype',
])

const FLAG_ASSIGN = /(^|[\s;,"'(\[{])(--?[A-Za-z][A-Za-z0-9_-]*)=([^\s;,"')\]}]+)/g

/** Redact sensitive flags / `KEY=VALUE` secrets / headers from a single output string. */
export function redactToolString(value: string): string {
  if (value.length === 0) return value
  let out = redactText(value)
  out = out.replace(FLAG_ASSIGN, (match, prefix: string, flag: string) =>
    isSensitiveFlag(flag) ? `${prefix}${flag}=${REDACTED_VALUE}` : match,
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

function setOwn(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  })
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
    const out: unknown[] = []
    for (const item of value) {
      const nested = sanitizeNode(item, stripped)
      changed = changed || nested.changed
      out.push(nested.value)
    }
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
      if (isSensitiveKey(key)) {
        // Sensitive keys are redacted regardless of value shape (string,
        // number, boolean, array or nested object) so secrets never leak.
        if (rawValue !== REDACTED_VALUE) changed = true
        setOwn(out, key, REDACTED_VALUE)
        continue
      }
      const nested = sanitizeNode(rawValue, stripped)
      changed = changed || nested.changed
      setOwn(out, key, nested.value)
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
