import { createHash, randomBytes, randomUUID } from 'node:crypto'

/**
 * Deterministic canonical JSON: object keys sorted lexicographically, `undefined`
 * object properties omitted, arrays keep order, no whitespace. Used for all
 * content-addressed ids and hashes.
 */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalize(value))
}

function canonicalize(value: unknown): unknown {
  if (value === null) return null
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError('canonicalJson cannot encode non-finite numbers')
    }
    return value
  }
  if (typeof value === 'string' || typeof value === 'boolean') return value
  if (Array.isArray(value)) {
    return value.map((item) => (item === undefined ? null : canonicalize(item)))
  }
  if (typeof value === 'object') {
    if (value instanceof Date) return value.toISOString()
    const source = value as Record<string, unknown>
    const out: Record<string, unknown> = {}
    for (const key of Object.keys(source).sort()) {
      const item = source[key]
      if (item === undefined) continue
      out[key] = canonicalize(item)
    }
    return out
  }
  throw new TypeError(`canonicalJson cannot encode value of type ${typeof value}`)
}

export function sha256Hex(input: string | Uint8Array): string {
  return createHash('sha256').update(input).digest('hex')
}

export function hex16(hashOrInput: string): string {
  return hashOrInput.slice(0, 16)
}

export function sha256Short8(input: string | Uint8Array): string {
  return sha256Hex(input).slice(0, 8)
}

const ULID_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'

function encodeTime(timeMs: number, length: number): string {
  let remaining = timeMs
  const chars = new Array<string>(length)
  for (let i = length - 1; i >= 0; i--) {
    chars[i] = ULID_ALPHABET[remaining % 32]!
    remaining = Math.floor(remaining / 32)
  }
  return chars.join('')
}

function encodeRandom(bytes: Uint8Array, length: number): string {
  let bits = 0
  let buffer = 0
  let out = ''
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte
    bits += 8
    while (bits >= 5 && out.length < length) {
      bits -= 5
      out += ULID_ALPHABET[(buffer >>> bits) & 31]!
    }
  }
  while (out.length < length) {
    out += ULID_ALPHABET[buffer & 31]!
    buffer >>= 5
  }
  return out
}

/** Generate a 26-char Crockford base32 ULID (used for live event ids). */
export function ulid(now: number = Date.now()): string {
  return `${encodeTime(now, 10)}` + encodeRandom(randomBytes(10), 16)
}

export function newRunId(): string {
  return `run_${randomUUID().replaceAll('-', '').slice(0, 16)}`
}

export function newTraceId(): string {
  return `trace_${randomUUID().replaceAll('-', '').slice(0, 12)}`
}

/**
 * Deterministic replay event id: `ev_<trace_sha8>_<seq:08d>` (architecture §4.2).
 * Missing event ids in a trace are completed using this rule.
 */
export function makeReplayEventId(traceSha8: string, seq: number): string {
  if (!/^[a-f0-9]{8}$/.test(traceSha8)) {
    throw new RangeError(`traceSha8 must be 8 lowercase hex chars, got: ${traceSha8}`)
  }
  if (!Number.isInteger(seq) || seq < 0 || seq > 99_999_999) {
    throw new RangeError(`seq must be an integer in [0, 99999999], got: ${seq}`)
  }
  return `ev_${traceSha8}_${String(seq).padStart(8, '0')}`
}

/**
 * Logical deterministic case id (architecture §4.3):
 * `case_` + hex16(sha256(`traceIdOrHostId|pid|start_time_ticks|firstEventId`)).
 */
export function caseIdFor(
  traceIdOrHostId: string,
  pid: number,
  startTimeTicks: number,
  firstTriggerEventId: string,
): string {
  return `case_${hex16(sha256Hex(`${traceIdOrHostId}|${pid}|${startTimeTicks}|${firstTriggerEventId}`))}`
}

/** `al_` + hex16(sha256(case_id)) */
export function alertIdFor(caseId: string): string {
  return `al_${hex16(sha256Hex(caseId))}`
}

/** `an_` + hex16(sha256(caseId + '|' + origin + '|' + runId)) */
export function analysisIdFor(caseId: string, origin: string, runId: string): string {
  return `an_${hex16(sha256Hex(`${caseId}|${origin}|${runId}`))}`
}

/**
 * Baseline id = `bl_` + hex16(sha256(canonical content)), where content excludes
 * `baseline_id` and `generated_at` so repeated learn runs are stable.
 */
export function baselineIdFor(content: unknown): string {
  return `bl_${hex16(sha256Hex(canonicalJson(content)))}`
}

/** Deterministic verdict hash over normalized (non-free-text, non-runtime) fields. */
export function verdictHashFor(normalized: unknown): string {
  return sha256Hex(canonicalJson(normalized))
}

export function feedbackIdFor(alertId: string, verdict: string): string {
  return `fb_${hex16(sha256Hex(`${alertId}|${verdict}`))}`
}

export function memoryIdFor(seed: unknown): string {
  return `mem_${hex16(sha256Hex(canonicalJson(seed)))}`
}
