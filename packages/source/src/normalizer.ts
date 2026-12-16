import { posix } from 'node:path'
import {
  AntibodyError,
  P1_RESERVED_EVENT_KINDS,
  SCHEMA_IDS,
  canonicalJson,
  eventSchema,
  isSensitiveKey,
  makeReplayEventId,
  parseSchemaId,
  redactArgv,
  redactText,
  sha256Short8,
  ulid,
  type AntibodyEvent,
  type SchemaName,
} from '@antibody/core'

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * Check the `schema` field before structural validation:
 *   - incompatible major / unknown / malformed `antibody.*` id -> `E_SCHEMA_UNSUPPORTED`
 *   - missing schema or a different supported v1 schema -> `E_TRACE_INVALID`
 */
export function assertEventSchemaSupported(raw: Record<string, unknown>): void {
  const schema = raw.schema
  if (schema === SCHEMA_IDS.event) return
  if (typeof schema !== 'string' || schema.length === 0) {
    throw new AntibodyError('E_TRACE_INVALID', `event is missing a schema field (expected ${SCHEMA_IDS.event})`)
  }
  const parsed = parseSchemaId(schema)
  if (!parsed) {
    throw new AntibodyError('E_SCHEMA_UNSUPPORTED', `malformed event schema identifier: ${schema}`, { schema })
  }
  if (parsed.major !== 1) {
    throw new AntibodyError(
      'E_SCHEMA_UNSUPPORTED',
      `unsupported event schema major version ${parsed.major} for ${schema} (supported: v1)`,
      { schema, major: parsed.major },
    )
  }
  if (!Object.hasOwn(SCHEMA_IDS, parsed.name)) {
    throw new AntibodyError('E_SCHEMA_UNSUPPORTED', `unknown event schema name: ${parsed.name}`, { schema })
  }
  throw new AntibodyError(
    'E_TRACE_INVALID',
    `unexpected event schema ${schema} (expected ${SCHEMA_IDS.event})`,
    { schema },
  )
}

/** Same check for the trace header line (`antibody.trace.v1`). */
export function assertTraceHeaderSchemaSupported(raw: Record<string, unknown>): void {
  const schema = raw.schema
  if (schema === SCHEMA_IDS.trace) return
  if (typeof schema !== 'string' || schema.length === 0) {
    throw new AntibodyError('E_TRACE_INVALID', `trace header is missing a schema field (expected ${SCHEMA_IDS.trace})`)
  }
  const parsed = parseSchemaId(schema)
  if (!parsed) {
    throw new AntibodyError('E_SCHEMA_UNSUPPORTED', `malformed trace schema identifier: ${schema}`, { schema })
  }
  if (parsed.major !== 1) {
    throw new AntibodyError(
      'E_SCHEMA_UNSUPPORTED',
      `unsupported trace schema major version ${parsed.major} for ${schema} (supported: v1)`,
      { schema, major: parsed.major },
    )
  }
  if (!Object.hasOwn(SCHEMA_IDS, parsed.name)) {
    throw new AntibodyError('E_SCHEMA_UNSUPPORTED', `unknown trace schema name: ${parsed.name}`, { schema })
  }
  throw new AntibodyError(
    'E_TRACE_INVALID',
    `unexpected trace schema ${schema} (expected ${SCHEMA_IDS.trace})`,
    { schema },
  )
}

/**
 * Normalize a path: absolute paths are collapsed (`a/../b` -> `b`), relative
 * paths are resolved against the process cwd when it is absolute.
 */
export function normalizeEventPath(input: string, cwd?: string): string {
  if (input.startsWith('/')) return posix.normalize(input)
  if (cwd !== undefined && cwd.startsWith('/')) return posix.resolve(cwd, input)
  return posix.normalize(input)
}

export interface NormalizeOptions {
  /** Trace id used to complete missing `trace` metadata / deterministic event ids. */
  traceId?: string
  /** Sequence used to complete missing `trace.seq` / deterministic event ids. */
  seq?: number
  /** Defaults applied when the event omits envelope fields (from trace header / source). */
  source?: 'live' | 'replay' | 'test'
  host?: string
  collector?: string
  /** Allow P1 reserved kinds (`auth.session`, `persistence.change`). Disabled in V1. */
  allowP1?: boolean
}

/**
 * Normalizer (architecture §4.2 / §6.1): schema check, deterministic event id
 * completion, trace metadata fill, path normalization, metadata redaction and
 * zod validation. Input is never mutated; output is deterministic and
 * idempotent (normalizing twice yields the same event).
 */
export function normalizeEvent(rawInput: unknown, options: NormalizeOptions = {}): AntibodyEvent {
  if (!isPlainObject(rawInput)) {
    throw new AntibodyError('E_TRACE_INVALID', 'event must be a JSON object')
  }
  assertEventSchemaSupported(rawInput)

  const raw = structuredClone(rawInput) as Record<string, any>

  // Envelope defaults derived from the trace header / source.
  if (raw.source === undefined && options.source !== undefined) raw.source = options.source
  if (raw.host === undefined && options.host !== undefined) raw.host = options.host
  if (raw.collector === undefined && options.collector !== undefined) raw.collector = options.collector

  // Trace metadata completion.
  if (isPlainObject(raw.trace)) {
    if (raw.trace.trace_id === undefined && options.traceId !== undefined) raw.trace.trace_id = options.traceId
    if (raw.trace.seq === undefined && options.seq !== undefined) raw.trace.seq = options.seq
  } else if (options.traceId !== undefined) {
    raw.trace = { trace_id: options.traceId, seq: options.seq ?? 0 }
  }

  // Deterministic event id completion.
  if (raw.event_id === undefined || raw.event_id === null || raw.event_id === '') {
    const traceId = typeof raw.trace?.trace_id === 'string' ? raw.trace.trace_id : options.traceId
    const seq = typeof raw.trace?.seq === 'number' ? raw.trace.seq : options.seq
    if (traceId !== undefined && seq !== undefined) {
      raw.event_id = makeReplayEventId(sha256Short8(traceId), seq)
    } else if (raw.source === 'live' || raw.source === 'test' || options.source === 'live' || options.source === 'test') {
      raw.event_id = ulid()
    } else {
      throw new AntibodyError('E_TRACE_INVALID', 'event is missing event_id and has no trace context to derive one')
    }
  }

  // Path normalization + metadata redaction (never file contents / env values).
  if (isPlainObject(raw.process)) {
    const proc = raw.process
    if (typeof proc.cwd === 'string' && proc.cwd.length > 0) {
      proc.cwd = redactText(normalizeEventPath(proc.cwd))
    }
    if (typeof proc.exe === 'string' && proc.exe.length > 0) {
      proc.exe = redactText(
        normalizeEventPath(proc.exe, typeof proc.cwd === 'string' ? proc.cwd : undefined),
      )
    }
    if (Array.isArray(proc.argv) && proc.argv.every((token: unknown) => typeof token === 'string')) {
      proc.argv = redactArgv(proc.argv as string[])
    }
  }
  if (isPlainObject(raw.file) && typeof raw.file.path === 'string' && raw.file.path.length > 0) {
    const cwd = isPlainObject(raw.process) && typeof raw.process.cwd === 'string' ? raw.process.cwd : undefined
    raw.file.path = redactText(normalizeEventPath(raw.file.path, cwd))
    if (Array.isArray(raw.file.flags) && raw.file.flags.every((flag: unknown) => typeof flag === 'string')) {
      raw.file.flags = raw.file.flags.map((flag: string) => redactText(flag))
    }
  }
  if (isPlainObject(raw.labels)) {
    for (const [key, value] of Object.entries(raw.labels)) {
      if (typeof value === 'string') {
        raw.labels[key] = isSensitiveKey(key) ? '***' : redactText(value)
      }
    }
  }

  const parsed = eventSchema.safeParse(raw)
  if (!parsed.success) {
    const first = parsed.error.issues[0]
    throw new AntibodyError(
      'E_TRACE_INVALID',
      `invalid event${first ? ` at ${first.path.join('.') || '(root)'}: ${first.message}` : ''}`,
      { issues: parsed.error.issues },
    )
  }
  const event = parsed.data

  if (!options.allowP1 && (P1_RESERVED_EVENT_KINDS as readonly string[]).includes(event.kind)) {
    throw new AntibodyError('E_TRACE_INVALID', `P1 event kind ${event.kind} is reserved and disabled in V1`, {
      kind: event.kind,
    })
  }

  return event
}

/** Canonical JSON serialization of a normalized event (stable across replays). */
export function serializeEvent(event: AntibodyEvent): string {
  return canonicalJson(event)
}

export type { SchemaName }
