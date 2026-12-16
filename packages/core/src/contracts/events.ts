import { z } from 'zod'
import { EVENT_KINDS, FILE_OPS, NET_DIRECTIONS, NET_PROTOS } from '../constants.js'
import {
  hostIdSchema,
  nonEmpty,
  nonNegInt,
  sha256Schema,
  timestampSchema,
  traceIdSchema,
} from './common.js'

export const endpointSchema = z.object({
  ip: nonEmpty,
  port: z.number().int().min(0).max(65535),
})
export type NetworkEndpoint = z.infer<typeof endpointSchema>

export const EVENT_METADATA_LIMITS = {
  exe: 4096,
  cwd: 4096,
  path: 4096,
  argvItems: 256,
  argvItem: 4096,
  flagsItems: 64,
  flagItem: 64,
  labelKeys: 64,
  labelValue: 1024,
} as const

const eventProcessSnapshotSchema = z.object({
  pid: nonNegInt,
  ppid: nonNegInt,
  uid: nonNegInt,
  exe: nonEmpty.max(EVENT_METADATA_LIMITS.exe),
  exe_sha256: sha256Schema,
  argv: z
    .array(z.string().max(EVENT_METADATA_LIMITS.argvItem))
    .max(EVENT_METADATA_LIMITS.argvItems),
  cwd: nonEmpty.max(EVENT_METADATA_LIMITS.cwd),
  start_time_ticks: nonNegInt,
})

export const eventFileSchema = z.object({
  path: nonEmpty.max(EVENT_METADATA_LIMITS.path),
  op: z.enum(FILE_OPS),
  flags: z
    .array(z.string().max(EVENT_METADATA_LIMITS.flagItem))
    .max(EVENT_METADATA_LIMITS.flagsItems),
  file_sha256: sha256Schema.optional(),
  size: nonNegInt.optional(),
})
export type EventFilePayload = z.infer<typeof eventFileSchema>

export const eventNetSchema = z.object({
  proto: z.enum(NET_PROTOS),
  local: endpointSchema,
  remote: endpointSchema,
  direction: z.enum(NET_DIRECTIONS),
})
export type EventNetPayload = z.infer<typeof eventNetSchema>

export const eventSchema = z
  .object({
    schema: z.literal('antibody.event.v1'),
    event_id: z.string().min(1),
    ts: timestampSchema,
    source: z.enum(['live', 'replay', 'test']),
    host: hostIdSchema,
    collector: nonEmpty,
    kind: z.enum(EVENT_KINDS),
    process: eventProcessSnapshotSchema,
    file: eventFileSchema.optional(),
    net: eventNetSchema.optional(),
    labels: z
      .record(z.string(), z.string().max(EVENT_METADATA_LIMITS.labelValue))
      .refine((value) => Object.keys(value).length <= EVENT_METADATA_LIMITS.labelKeys, {
        message: `labels must have at most ${EVENT_METADATA_LIMITS.labelKeys} entries`,
      })
      .optional(),
    trace: z
      .object({
        trace_id: traceIdSchema,
        seq: nonNegInt,
      })
      .optional(),
  })
  .superRefine((event, ctx) => {
    if (!/^(?:[0-9A-HJKMNP-TV-Z]{26}|ev_[a-f0-9]{8}_\d{8})$/.test(event.event_id)) {
      ctx.addIssue({
        code: 'custom',
        message: 'event_id must be a 26-char ULID or ev_<trace_sha8>_<seq:08d>',
        path: ['event_id'],
      })
    }
    if (event.kind === 'file.access' && !event.file) {
      ctx.addIssue({ code: 'custom', message: 'file.access events require a file payload', path: ['file'] })
    }
    if (event.kind === 'net.connect' && !event.net) {
      ctx.addIssue({ code: 'custom', message: 'net.connect events require a net payload', path: ['net'] })
    }
  })
export type AntibodyEvent = z.infer<typeof eventSchema>

/** antibody.trace.v1 — first line header of a NDJSON trace file (subsequent lines are event.v1). */
export const traceHeaderSchema = z.object({
  schema: z.literal('antibody.trace.v1'),
  trace_id: traceIdSchema,
  host: hostIdSchema.optional(),
  collector: nonEmpty.optional(),
  source: z.enum(['live', 'replay', 'test']).optional(),
  created_at: timestampSchema.optional(),
  labels: z.record(z.string(), z.string()).optional(),
})
export type TraceHeader = z.infer<typeof traceHeaderSchema>
