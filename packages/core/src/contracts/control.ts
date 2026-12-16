import { z } from 'zod'
import { nonEmpty } from './common.js'

export const controlRequestSchema = z.object({
  schema: z.literal('antibody.control.v1'),
  op: nonEmpty,
  args: z.record(z.string(), z.unknown()).optional(),
  id: nonEmpty.optional(),
})
export type ControlRequest = z.infer<typeof controlRequestSchema>

export const controlResponseSuccessSchema = z.object({
  schema: z.literal('antibody.control.v1'),
  ok: z.literal(true),
  data: z.unknown().optional(),
  id: nonEmpty.optional(),
})

export const controlResponseErrorSchema = z.object({
  schema: z.literal('antibody.control.v1'),
  ok: z.literal(false),
  error: z.object({
    code: nonEmpty,
    message: nonEmpty,
    details: z.unknown().optional(),
  }),
  id: nonEmpty.optional(),
})

export const controlResponseSchema = z.union([controlResponseSuccessSchema, controlResponseErrorSchema])
export type ControlResponse = z.infer<typeof controlResponseSchema>

export const controlMessageSchema = z.union([controlRequestSchema, controlResponseSchema])
export type ControlMessage = z.infer<typeof controlMessageSchema>
