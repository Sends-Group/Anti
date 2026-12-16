import { z } from 'zod'
import { SOURCE_STATES, nonEmpty, nonNegInt, timestampSchema } from './common.js'
import { eventSchema } from './events.js'

export const collectorSourceHealthSchema = z.object({
  name: nonEmpty,
  state: z.enum(SOURCE_STATES),
  reason: z.string().nullable(),
  events_total: nonNegInt,
  events_lost: nonNegInt,
  last_event_at: timestampSchema.nullable(),
})

export const collectorHelloSchema = z.object({
  schema: z.literal('antibody.collector.v1'),
  type: z.literal('hello'),
  collector_version: nonEmpty,
  host: nonEmpty,
  capabilities: z.object({
    process: z.boolean(),
    file: z.boolean(),
    net: z.boolean(),
    auth: z.boolean().optional(),
    persistence: z.boolean().optional(),
  }),
  pid_namespace: z.string().optional(),
})

export const collectorEventSchema = z.object({
  schema: z.literal('antibody.collector.v1'),
  type: z.literal('event'),
  event: eventSchema,
})

export const collectorHealthSchema = z.object({
  schema: z.literal('antibody.collector.v1'),
  type: z.literal('health'),
  sources: z.array(collectorSourceHealthSchema),
})

export const collectorLostSchema = z.object({
  schema: z.literal('antibody.collector.v1'),
  type: z.literal('lost'),
  source: nonEmpty,
  count: nonNegInt,
  reason: z.string().optional(),
})

export const collectorErrorSchema = z.object({
  schema: z.literal('antibody.collector.v1'),
  type: z.literal('error'),
  code: nonEmpty,
  message: nonEmpty,
})

export const collectorMessageSchema = z.union([
  collectorHelloSchema,
  collectorEventSchema,
  collectorHealthSchema,
  collectorLostSchema,
  collectorErrorSchema,
])
export type CollectorMessage = z.infer<typeof collectorMessageSchema>
