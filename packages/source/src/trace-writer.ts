import { closeSync, fsyncSync, mkdirSync, openSync, writeSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import {
  AntibodyError,
  SCHEMA_IDS,
  canonicalJson,
  newTraceId,
  traceHeaderSchema,
  ulid,
  type AntibodyEvent,
  type TraceHeader,
} from '@antibody/core'
import { normalizeEvent } from './normalizer.js'

export interface TraceWriterOptions {
  /** Output trace file path (`--record <trace>`). */
  file: string
  /** Trace id written to the header; a fresh id is generated when omitted. */
  traceId?: string
  /** Header metadata (host/collector/source/labels/created_at). */
  header?: Partial<Omit<TraceHeader, 'schema' | 'trace_id'>>
}

/**
 * TraceWriter (architecture §6.1): writes a replayable `antibody.trace.v1`
 * NDJSON file (header line + normalized, redacted events). Output can be fed
 * directly back into `source-replay`.
 */
export class TraceWriter {
  readonly file: string
  readonly traceId: string
  private readonly header: TraceHeader
  private fd: number | null = null
  private nextSeq = 0
  private written = 0
  private closed = false

  constructor(options: TraceWriterOptions) {
    this.file = resolve(options.file)
    this.traceId = options.traceId ?? newTraceId()
    const headerInput: Record<string, unknown> = {
      schema: SCHEMA_IDS.trace,
      trace_id: this.traceId,
    }
    for (const [key, value] of Object.entries(options.header ?? {})) {
      if (value !== undefined) headerInput[key] = value
    }
    if (headerInput.created_at === undefined) headerInput.created_at = new Date().toISOString()
    if (headerInput.source === undefined) headerInput.source = 'replay'
    if (headerInput.collector === undefined) headerInput.collector = 'antibody'
    const parsed = traceHeaderSchema.safeParse(headerInput)
    if (!parsed.success) {
      const first = parsed.error.issues[0]
      throw new AntibodyError(
        'E_CONFIG_INVALID',
        `invalid trace writer header${first ? ` at ${first.path.join('.') || '(root)'}: ${first.message}` : ''}`,
        { issues: parsed.error.issues },
      )
    }
    this.header = parsed.data
  }

  get headerRecord(): TraceHeader {
    return this.header
  }

  get eventsWritten(): number {
    return this.written
  }

  get isOpen(): boolean {
    return this.fd !== null
  }

  open(): void {
    if (this.closed) throw new AntibodyError('E_INTERNAL', `trace writer is closed: ${this.file}`)
    if (this.fd !== null) return
    try {
      mkdirSync(dirname(this.file), { recursive: true, mode: 0o700 })
      this.fd = openSync(this.file, 'w', 0o600)
      this.appendLine(canonicalJson(this.header))
    } catch (error) {
      if (error instanceof AntibodyError) throw error
      const message = error instanceof Error ? error.message : String(error)
      throw new AntibodyError('E_INTERNAL', `failed to open trace writer ${this.file}: ${message}`)
    }
  }

  private appendLine(line: string): void {
    if (this.fd === null) throw new AntibodyError('E_INTERNAL', 'trace writer is not open')
    writeSync(this.fd, `${line}\n`)
  }

  /**
   * Normalize + redact one event and append it. Events whose `trace.trace_id`
   * already matches this writer keep their `trace.seq`; otherwise a fresh
   * sequence is assigned so the output is directly replayable.
   */
  writeEvent(event: AntibodyEvent): AntibodyEvent {
    if (this.closed) throw new AntibodyError('E_INTERNAL', `trace writer is closed: ${this.file}`)
    this.open()
    const input = structuredClone(event) as AntibodyEvent
    const existing = input.trace
    let seq: number
    if (existing !== undefined && existing.trace_id === this.traceId && typeof existing.seq === 'number') {
      seq = existing.seq
      if (seq + 1 > this.nextSeq) this.nextSeq = seq + 1
    } else {
      seq = this.nextSeq++
      input.trace = { trace_id: this.traceId, seq }
      // Live/test-style events without a trace context get a fresh ULID; replay
      // events with a matching trace complete missing ids deterministically.
      if (input.event_id === undefined || input.event_id === '') {
        input.event_id = ulid()
      }
    }
    const normalized = normalizeEvent(input, {
      traceId: this.traceId,
      seq,
      source: this.header.source ?? 'replay',
      host: this.header.host,
      collector: this.header.collector,
    })
    this.appendLine(canonicalJson(normalized))
    this.written++
    return normalized
  }

  writeEvents(events: AntibodyEvent[]): AntibodyEvent[] {
    return events.map((event) => this.writeEvent(event))
  }

  close(): void {
    if (this.closed) return
    this.closed = true
    if (this.fd !== null) {
      try {
        fsyncSync(this.fd)
      } catch {
        // best-effort durability
      }
      try {
        closeSync(this.fd)
      } catch {
        // ignore close errors
      }
      this.fd = null
    }
  }
}

export default TraceWriter
