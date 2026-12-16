export { SourcesService } from './service.js'
export type { IngestOptions, IngestSummary } from './service.js'
export {
  normalizeEvent,
  normalizeEventPath,
  serializeEvent,
  assertEventSchemaSupported,
  assertTraceHeaderSchemaSupported,
} from './normalizer.js'
export type { NormalizeOptions } from './normalizer.js'
export { ReplaySource } from './replay-source.js'
export { TraceWriter } from './trace-writer.js'
export type { TraceWriterOptions } from './trace-writer.js'
export { parseTraceText, loadTraceFile } from './trace.js'
export type { LoadedTrace } from './trace.js'

import { normalizeEvent, normalizeEventPath, serializeEvent } from './normalizer.js'
import type { NormalizeOptions } from './normalizer.js'
import type { AntibodyEvent } from '@antibody/core'

/** Convenience namespace wrapper around the pure Normalizer functions. */
export const Normalizer = {
  normalize: (raw: unknown, options?: NormalizeOptions): AntibodyEvent => normalizeEvent(raw, options),
  normalizePath: normalizeEventPath,
  serialize: serializeEvent,
}
