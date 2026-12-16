/**
 * Fixed error code table for Antibody V1 (architecture doc §4.4).
 * Codes are part of the CLI / UDS control protocol contract.
 */
export const ERROR_CODES = [
  'E_NO_AGENT',
  'E_CONFIG_INVALID',
  'E_POLICY_INVALID',
  'E_SCHEMA_UNSUPPORTED',
  'E_TRACE_INVALID',
  'E_TRACE_NOT_FOUND',
  'E_SOURCE_UNAVAILABLE',
  'E_ENDPOINT_INVALID',
  'E_LLM_UNAVAILABLE',
  'E_LLM_TIMEOUT',
  'E_LLM_RESPONSE_INVALID',
  'E_VERDICT_INVALID',
  'E_CASSETTE_MISS',
  'E_CASSETTE_MISMATCH',
  'E_TOOL_DENIED',
  'E_TOOL_TIMEOUT',
  'E_ALERT_NOT_FOUND',
  'E_FEEDBACK_INVALID',
  'E_BASELINE_INVALID',
  'E_MODE_INVALID',
  'E_BLOCK_REFUSED',
  'E_BLOCK_FAILED',
  'E_DB_BUSY',
  'E_DB_ERROR',
  'E_INTERNAL',
] as const

export type ErrorCode = (typeof ERROR_CODES)[number]

const ERROR_CODE_SET: ReadonlySet<string> = new Set(ERROR_CODES)

export function isErrorCode(value: unknown): value is ErrorCode {
  return typeof value === 'string' && ERROR_CODE_SET.has(value)
}

export interface SerializedAntibodyError {
  code: ErrorCode
  message: string
  details?: unknown
}

/** Typed error carrying one of the fixed contract error codes. */
export class AntibodyError extends Error {
  readonly code: ErrorCode
  readonly details?: unknown

  constructor(code: ErrorCode, message: string, details?: unknown, options?: { cause?: unknown }) {
    super(message, options?.cause === undefined ? undefined : { cause: options.cause })
    this.name = 'AntibodyError'
    this.code = code
    if (details !== undefined) this.details = details
  }

  toJSON(): SerializedAntibodyError {
    const out: SerializedAntibodyError = { code: this.code, message: this.message }
    if (this.details !== undefined) out.details = this.details
    return out
  }
}

export function isAntibodyError(value: unknown): value is AntibodyError {
  return value instanceof AntibodyError
}

/** Convert any thrown value into a serializable contract error. */
export function toSerializedError(error: unknown): SerializedAntibodyError {
  if (error instanceof AntibodyError) return error.toJSON()
  if (error instanceof Error) return { code: 'E_INTERNAL', message: error.message }
  return { code: 'E_INTERNAL', message: String(error) }
}
