import { Service, type Context } from 'cordis'
import type {} from '@antibody/store'
import type {} from '@antibody/policy'
import {
  newRunId,
  newTraceId,
  type EventSource,
  type Mode,
  type ProfileName,
  type ResponseMode,
  type SourceHealth,
  type TraceHeader,
} from '@antibody/core'
import { normalizeEvent, type NormalizeOptions } from './normalizer.js'
import { ReplaySource } from './replay-source.js'
import { TraceWriter } from './trace-writer.js'

declare module 'cordis' {
  interface Context {
    sources: SourcesService
  }
}

export interface IngestOptions {
  runId?: string
  /** Record a replayable trace file (`--record <trace>`) or write to an existing TraceWriter. */
  record?: string | TraceWriter
  batchSize?: number
  profile?: ProfileName
  mode?: Mode
  responseMode?: ResponseMode
  normalizeOptions?: NormalizeOptions
}

export interface IngestSummary {
  run_id: string
  profile: string
  mode: string
  response_mode: string
  trace_id: string | null
  events_seen: number
  events_inserted: number
  events_skipped: number
  events_lost: number
  recorded_to: string | null
  started_at: string
  ended_at: string
  source_health: SourceHealth[]
  cases_created: number
  case_ids: string[]
  windows_evicted: number
  events_dropped: number
}

/**
 * Optional `ctx.cases` lifecycle hooks (duck-typed so `@antibody/source` does
 * not depend on `@antibody/cases`): begin a run before events flow, flush at
 * EOF, and expose per-run Case stats.
 */
interface CasesHooks {
  beginRun?(options: { runId: string; traceId?: string | null; mode?: Mode }): void
  endRun?(): Promise<unknown> | unknown
  flush?(): Promise<unknown> | unknown
  getRunStats?(): {
    cases_created: number
    case_ids: string[]
    windows_evicted?: number
    events_dropped?: number
  }
}

function writerHeader(header: Partial<TraceHeader> | null): Partial<Omit<TraceHeader, 'schema' | 'trace_id'>> | undefined {
  if (!header) return undefined
  const out: Partial<Omit<TraceHeader, 'schema' | 'trace_id'>> = {}
  if (header.host !== undefined) out.host = header.host
  if (header.collector !== undefined) out.collector = header.collector
  if (header.source !== undefined) out.source = header.source
  if (header.labels !== undefined) out.labels = header.labels
  if (header.created_at !== undefined) out.created_at = header.created_at
  return out
}

/**
 * `ctx.sources` service (architecture §3.2 / §6.1): EventSource registry,
 * Normalizer-driven ingest into `ctx.store`, TraceWriter recording, per-source
 * health and `event/ingested` publication. Ingest is independent from triage
 * (N6 wires the triage queue on `event/ingested`).
 */
export class SourcesService extends Service {
  static inject = ['store', 'policy']

  private readonly registered: EventSource[] = []
  private readonly scope: Context

  constructor(ctx: Context) {
    super(ctx, 'sources')
    // Keep the service fiber's own context: calls like `ctx.sources.registerSource`
    // rebind `this.ctx` to the caller's context, so effects created from there would
    // otherwise attach to the caller instead of this service's fiber.
    this.scope = ctx
  }

  /** Register a long-lived source; disposed with the fiber (stops the source). */
  registerSource(source: EventSource): () => void {
    const disposer = this.scope.effect(() => {
      this.registered.push(source)
      return async () => {
        const index = this.registered.indexOf(source)
        if (index >= 0) this.registered.splice(index, 1)
        await source.stop()
      }
    }, `source:${source.name}`)
    return () => {
      void disposer()
    }
  }

  listHealth(): SourceHealth[] {
    return this.registered.flatMap((source) => source.health())
  }

  createReplaySource(filePath: string): ReplaySource {
    return new ReplaySource(filePath)
  }

  /**
   * Consume an EventSource to EOF, normalizing and persisting every event.
   * Whole-file trace validation happens in `source.start()` before any run or
   * event write, so invalid traces never leave partial rows behind.
   */
  async ingestSource(source: EventSource, options: IngestOptions = {}): Promise<IngestSummary> {
    await source.start()

    const policy = this.ctx.policy?.get?.() ?? null
    const profile = options.profile ?? policy?.profile ?? 'replay'
    const mode = options.mode ?? policy?.mode ?? 'detect'
    const responseMode = options.responseMode ?? policy?.response_mode ?? 'notify'
    const runId = options.runId ?? newRunId()
    const startedAt = new Date().toISOString()

    const traceAware = source as EventSource & { traceId?: string | null; header?: Partial<TraceHeader> | null }
    const sourceTraceId = traceAware.traceId ?? null
    const sourceHeader = traceAware.header ?? null

    let writer: TraceWriter | null = null
    if (options.record !== undefined) {
      if (options.record instanceof TraceWriter) {
        writer = options.record
        writer.open()
      } else {
        writer = new TraceWriter({
          file: options.record,
          traceId: sourceTraceId ?? newTraceId(),
          header: writerHeader(sourceHeader),
        })
        writer.open()
      }
    }

    // For live capture with `--record`, the trace writer generates a trace id;
    // reuse it for the run/case correlation so the recorded trace and live run
    // share the same deterministic trace context.
    const operationalTraceId = sourceTraceId ?? writer?.traceId ?? null
    const store = this.ctx.store
    store.createRun({
      run_id: runId,
      profile,
      mode,
      response_mode: responseMode,
      trace_id: operationalTraceId,
      started_at: startedAt,
    })

    const casesHooks = this.ctx.get('cases') as CasesHooks | undefined
    casesHooks?.beginRun?.({ runId, traceId: operationalTraceId, mode: mode as Mode })

    let seen = 0
    let inserted = 0
    let skipped = 0
    let lost = 0
    let endedAt = startedAt
    const batchSize = options.batchSize ?? 256

    try {
      // Live capture with `--record` has no source trace id: the TraceWriter
      // assigns one (plus sequential `trace.seq`). Persist those same annotated
      // events so stored events, the Case trace binding, tool scans, verdict
      // evidence validation and the recorded trace share one trace context.
      const recordWithoutSourceTrace = sourceTraceId === null && writer !== null
      for (;;) {
        const batch = await source.nextBatch(batchSize, 1000)
        lost += batch.lost
        if (batch.events.length > 0) {
          const normalized = batch.events.map((event) => normalizeEvent(event, options.normalizeOptions))
          const storedEvents = recordWithoutSourceTrace && writer ? writer.writeEvents(normalized) : normalized
          const result = store.insertEvents(storedEvents)
          seen += storedEvents.length
          inserted += result.inserted
          skipped += result.skipped
          if (writer && !recordWithoutSourceTrace) writer.writeEvents(normalized)
          for (const event of storedEvents) {
            await this.ctx.parallel('event/ingested', event)
          }
        }
        if (batch.eof) break
      }
      // Replay EOF / end of source: flush open Case windows and emit case/created.
      if (casesHooks?.endRun) {
        await casesHooks.endRun()
      } else if (casesHooks?.flush) {
        await casesHooks.flush()
      }
    } finally {
      endedAt = new Date().toISOString()
      try {
        store.finishRun(runId, endedAt)
      } catch {
        // run bookkeeping must not mask the original ingest error
      }
      writer?.close()
      try {
        await source.stop()
      } catch {
        // best-effort source stop
      }
    }

    const caseStats =
      casesHooks?.getRunStats?.() ?? { cases_created: 0, case_ids: [], windows_evicted: 0, events_dropped: 0 }
    return {
      run_id: runId,
      profile,
      mode,
      response_mode: responseMode,
      trace_id: operationalTraceId,
      events_seen: seen,
      events_inserted: inserted,
      events_skipped: skipped,
      events_lost: lost + (caseStats.events_dropped ?? 0),
      recorded_to: writer ? writer.file : null,
      started_at: startedAt,
      ended_at: endedAt,
      source_health: source.health(),
      cases_created: caseStats.cases_created,
      case_ids: [...caseStats.case_ids],
      windows_evicted: caseStats.windows_evicted ?? 0,
      events_dropped: caseStats.events_dropped ?? 0,
    }
  }

  /** Convenience: replay (ingest-only) a trace file into the store. */
  async ingestTrace(filePath: string, options: IngestOptions = {}): Promise<IngestSummary> {
    return this.ingestSource(new ReplaySource(filePath), options)
  }
}

export default SourcesService
