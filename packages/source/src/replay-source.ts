import {
  AntibodyError,
  type EventBatch,
  type EventSource,
  type SourceCapabilities,
  type SourceHealth,
  type TraceHeader,
} from '@antibody/core'
import { loadTraceFile, type LoadedTrace } from './trace.js'

/**
 * Replay EventSource (architecture §6.1): validates the whole trace file on
 * `start()` before any event is delivered, then streams normalized events in
 * file order and reports EOF. `events_lost` is 0 for file replay.
 */
export class ReplaySource implements EventSource {
  readonly name = 'replay'
  readonly filePath: string
  private loaded: LoadedTrace | null = null
  private cursor = 0
  private delivered = 0
  private lastEventAt: string | null = null

  constructor(filePath: string) {
    this.filePath = filePath
  }

  get traceId(): string | null {
    return this.loaded?.trace_id ?? null
  }

  get header(): TraceHeader | null {
    return this.loaded?.header ?? null
  }

  get loadedTrace(): LoadedTrace | null {
    return this.loaded
  }

  async start(): Promise<void> {
    this.loaded = loadTraceFile(this.filePath)
    this.cursor = 0
    this.delivered = 0
    this.lastEventAt = null
  }

  async nextBatch(max: number, _timeoutMs: number): Promise<EventBatch> {
    if (!this.loaded) {
      throw new AntibodyError('E_SOURCE_UNAVAILABLE', `replay source not started: ${this.filePath}`)
    }
    const limit = Number.isFinite(max) ? Math.max(1, Math.floor(max)) : 256
    const slice = this.loaded.events.slice(this.cursor, this.cursor + limit)
    this.cursor += slice.length
    this.delivered += slice.length
    if (slice.length > 0) this.lastEventAt = slice[slice.length - 1]!.ts
    return {
      events: slice,
      lost: 0,
      eof: this.cursor >= this.loaded.events.length,
    }
  }

  health(): SourceHealth[] {
    return [
      {
        name: 'replay',
        state: 'available',
        reason: null,
        events_total: this.delivered,
        events_lost: 0,
        last_event_at: this.lastEventAt,
      },
    ]
  }

  capabilities(): SourceCapabilities {
    return { process: true, file: true, net: true, auth: false, persistence: false }
  }

  async stop(): Promise<void> {
    // Replay is a finite file source; stop is idempotent and keeps counters for health().
  }
}

export default ReplaySource
