import { z } from 'zod'
import { NET_PROTOS } from '../constants.js'
import {
  baselineIdSchema,
  nonEmpty,
  nonNegInt,
  posInt,
  sha256Schema,
  timestampSchema,
  traceIdSchema,
} from './common.js'

export const baselineProcessSchema = z.object({
  exe: nonEmpty,
  exe_sha256: sha256Schema,
  uid: nonNegInt,
  argv0: nonEmpty,
  parent_exes: z.array(nonEmpty),
  count: posInt,
})

export const baselineDestinationSchema = z.object({
  exe: nonEmpty,
  remote_cidr: nonEmpty,
  port: z.number().int().min(0).max(65535),
  proto: z.enum(NET_PROTOS),
  count: posInt,
})

export const baselineSensitiveReadSchema = z.object({
  exe: nonEmpty,
  path: nonEmpty,
  uid: nonNegInt,
  count: posInt,
})

export const baselineSchema = z.object({
  schema: z.literal('antibody.baseline.v1'),
  baseline_id: baselineIdSchema,
  generated_at: timestampSchema,
  trace_id: traceIdSchema.nullable().optional(),
  source: z.enum(['live', 'replay', 'test']).optional(),
  processes: z.array(baselineProcessSchema),
  destinations: z.array(baselineDestinationSchema),
  sensitive_reads: z.array(baselineSensitiveReadSchema),
  stats: z
    .object({
      event_count: nonNegInt,
      window_start: timestampSchema,
      window_end: timestampSchema,
    })
    .optional(),
})
export type Baseline = z.infer<typeof baselineSchema>

/** Canonical baseline content covered by `baseline_id` (excludes id/generated_at/trace metadata). */
export function baselineContentForHash(baseline: Baseline): Pick<Baseline, 'processes' | 'destinations' | 'sensitive_reads'> {
  return {
    processes: baseline.processes,
    destinations: baseline.destinations,
    sensitive_reads: baseline.sensitive_reads,
  }
}
