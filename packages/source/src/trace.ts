import { existsSync, readFileSync } from 'node:fs'
import {
  AntibodyError,
  SCHEMA_IDS,
  sha256Short8,
  traceHeaderSchema,
  type AntibodyEvent,
  type TraceHeader,
} from '@antibody/core'
import {
  assertEventSchemaSupported,
  assertTraceHeaderSchemaSupported,
  normalizeEvent,
} from './normalizer.js'

export interface LoadedTrace {
  path: string
  header: TraceHeader
  trace_id: string
  trace_sha8: string
  events: AntibodyEvent[]
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function parseJsonLine(line: string, lineNumber: number): unknown {
  try {
    return JSON.parse(line) as unknown
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    throw new AntibodyError('E_TRACE_INVALID', `line ${lineNumber}: invalid JSON (${message})`, {
      line: lineNumber,
    })
  }
}

/**
 * Parse and validate a full NDJSON trace (`antibody.trace.v1` header + one
 * `antibody.event.v1` per line). The whole file is validated and normalized
 * before anything is returned, so callers never persist a partial trace.
 *
 * Rules enforced here (architecture §4.2 / §6.1):
 *   - header schema/fields; incompatible major -> `E_SCHEMA_UNSUPPORTED`
 *   - every event schema/fields (zod); P1 kinds rejected
 *   - `ts` non-decreasing in file order
 *   - `trace.trace_id` matches header; `trace.seq` unique, missing seq filled by line order
 *   - missing `event_id` completed deterministically as `ev_<sha256(trace_id)[:8]>_<seq:08d>`
 *   - metadata redaction + path normalization through the Normalizer
 */
export function parseTraceText(text: string, sourceLabel = '<trace>'): LoadedTrace {
  const cleaned = text.replace(/^\uFEFF/, '')
  const lines = cleaned.split(/\r?\n/)
  const nonEmpty: Array<{ lineNumber: number; text: string }> = []
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!
    const trimmed = line.trim()
    if (trimmed.length > 0) nonEmpty.push({ lineNumber: i + 1, text: trimmed })
  }
  if (nonEmpty.length === 0) {
    throw new AntibodyError('E_TRACE_INVALID', `trace file ${sourceLabel} is empty`, { source: sourceLabel })
  }

  const headerLine = nonEmpty[0]!
  const headerRaw = parseJsonLine(headerLine.text, headerLine.lineNumber)
  if (!isPlainObject(headerRaw)) {
    throw new AntibodyError('E_TRACE_INVALID', `line ${headerLine.lineNumber}: trace header must be a JSON object`)
  }
  assertTraceHeaderSchemaSupported(headerRaw)
  const parsedHeader = traceHeaderSchema.safeParse(headerRaw)
  if (!parsedHeader.success) {
    const first = parsedHeader.error.issues[0]
    throw new AntibodyError(
      'E_TRACE_INVALID',
      `invalid trace header${first ? ` at ${first.path.join('.') || '(root)'}: ${first.message}` : ''}`,
      { issues: parsedHeader.error.issues, source: sourceLabel },
    )
  }
  const header = parsedHeader.data
  const traceId = header.trace_id
  const traceSha8 = sha256Short8(traceId)

  const events: AntibodyEvent[] = []
  const seenSeq = new Set<number>()
  let previousTs: string | null = null

  for (let index = 1; index < nonEmpty.length; index++) {
    const { lineNumber, text: line } = nonEmpty[index]!
    const raw = parseJsonLine(line, lineNumber)
    if (!isPlainObject(raw)) {
      throw new AntibodyError('E_TRACE_INVALID', `line ${lineNumber}: event must be a JSON object`, {
        line: lineNumber,
      })
    }
    assertEventSchemaSupported(raw)

    let resolvedSeq = index - 1
    if (raw.trace !== undefined) {
      if (!isPlainObject(raw.trace)) {
        throw new AntibodyError('E_TRACE_INVALID', `line ${lineNumber}: trace must be an object`, { line: lineNumber })
      }
      if (raw.trace.trace_id !== undefined && raw.trace.trace_id !== traceId) {
        throw new AntibodyError(
          'E_TRACE_INVALID',
          `line ${lineNumber}: event trace_id "${String(raw.trace.trace_id)}" does not match trace header "${traceId}"`,
          { line: lineNumber, trace_id: raw.trace.trace_id, header_trace_id: traceId },
        )
      }
      if (raw.trace.seq !== undefined) {
        const seq = raw.trace.seq
        if (typeof seq !== 'number' || !Number.isInteger(seq) || seq < 0) {
          throw new AntibodyError('E_TRACE_INVALID', `line ${lineNumber}: trace.seq must be a non-negative integer`, {
            line: lineNumber,
            seq,
          })
        }
        resolvedSeq = seq
      }
    }
    if (seenSeq.has(resolvedSeq)) {
      throw new AntibodyError('E_TRACE_INVALID', `line ${lineNumber}: duplicate trace.seq ${resolvedSeq}`, {
        line: lineNumber,
        seq: resolvedSeq,
      })
    }
    seenSeq.add(resolvedSeq)

    const event = normalizeEvent(raw, {
      traceId,
      seq: resolvedSeq,
      source: header.source ?? 'replay',
      host: header.host,
      collector: header.collector,
    })

    if (event.trace === undefined) {
      // normalizeEvent attaches trace metadata when traceId is provided.
      throw new AntibodyError('E_INTERNAL', `line ${lineNumber}: normalized event is missing trace metadata`)
    }
    if (previousTs !== null && event.ts < previousTs) {
      throw new AntibodyError(
        'E_TRACE_INVALID',
        `line ${lineNumber}: timestamps must be non-decreasing (${event.ts} < ${previousTs})`,
        { line: lineNumber, ts: event.ts, previous_ts: previousTs },
      )
    }
    previousTs = event.ts
    events.push(event)
  }

  return { path: sourceLabel, header, trace_id: traceId, trace_sha8: traceSha8, events }
}

/** Read, validate and normalize a trace file. Missing file -> `E_TRACE_NOT_FOUND`. */
export function loadTraceFile(filePath: string): LoadedTrace {
  if (!existsSync(filePath)) {
    throw new AntibodyError('E_TRACE_NOT_FOUND', `trace file not found: ${filePath}`, { path: filePath })
  }
  let text: string
  try {
    text = readFileSync(filePath, 'utf8')
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    throw new AntibodyError('E_TRACE_INVALID', `failed to read trace file ${filePath}: ${message}`, {
      path: filePath,
    })
  }
  return parseTraceText(text, filePath)
}

export { SCHEMA_IDS }
