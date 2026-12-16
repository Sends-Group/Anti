import { z } from 'zod'
import {
  CASE_STATUSES,
  DEGRADED_REASONS,
  MEMORY_TYPES,
  baselineIdSchema,
  caseIdSchema,
  memoryIdSchema,
  nonEmpty,
  nonNegInt,
  processSnapshotSchema,
  runIdSchema,
  signalSchema,
  timestampSchema,
  traceIdSchema,
} from './common.js'

export const baselineRefSchema = z.object({
  baseline_id: baselineIdSchema.nullable(),
  generation: nonNegInt,
})

export const memoryHintSchema = z.object({
  memory_id: memoryIdSchema,
  type: z.enum(MEMORY_TYPES),
  summary: nonEmpty,
})
export type MemoryHint = z.infer<typeof memoryHintSchema>

export const caseProcessNodeSchema = z.object({
  pid: nonNegInt,
  ppid: nonNegInt,
  exe: nonEmpty,
  start_time_ticks: nonNegInt.optional(),
})

export const caseSchema = z.object({
  schema: z.literal('antibody.case.v1'),
  case_id: caseIdSchema,
  run_id: runIdSchema,
  trace_id: traceIdSchema.nullable(),
  window: z.object({ start: timestampSchema, end: timestampSchema }),
  signals: z.array(signalSchema),
  subject: processSnapshotSchema,
  context: z.object({
    process_tree: z.array(caseProcessNodeSchema).max(64),
    file_paths: z.array(nonEmpty).max(64),
    remote_endpoints: z.array(nonEmpty).max(64),
    event_count: nonNegInt,
    event_time_start: timestampSchema,
    event_time_end: timestampSchema,
  }),
  baseline: baselineRefSchema.nullable(),
  memory_hints: z.array(memoryHintSchema).max(16),
  status: z.enum(CASE_STATUSES),
  suppressed_by: memoryIdSchema.nullable().optional(),
  degraded_reason: z.enum(DEGRADED_REASONS).nullable().optional(),
})
export type AntibodyCase = z.infer<typeof caseSchema>
