import { AntibodyError } from './errors.js'

/**
 * Machine-readable contract identifiers. Each `schema` field on persisted /
 * transmitted records carries one of these strings.
 */
export const SCHEMA_IDS = {
  event: 'antibody.event.v1',
  trace: 'antibody.trace.v1',
  case: 'antibody.case.v1',
  verdict: 'antibody.verdict.v1',
  alert: 'antibody.alert.v1',
  status: 'antibody.status.v1',
  cassette: 'antibody.cassette.v1',
  llm_cassette_entry: 'antibody.llm_cassette_entry.v1',
  baseline: 'antibody.baseline.v1',
  memory: 'antibody.memory.v1',
  policy: 'antibody.policy.v1',
  control: 'antibody.control.v1',
  collector: 'antibody.collector.v1',
} as const

export type SchemaName = keyof typeof SCHEMA_IDS
export type SchemaId = (typeof SCHEMA_IDS)[SchemaName]

/** Schema name -> JSON Schema file relative to repository `schemas/`. */
export const SCHEMA_FILES: Record<SchemaName, string> = {
  event: 'event.v1.schema.json',
  trace: 'trace.v1.schema.json',
  case: 'case.v1.schema.json',
  verdict: 'verdict.v1.schema.json',
  alert: 'alert.v1.schema.json',
  status: 'status.v1.schema.json',
  cassette: 'cassette.v1.schema.json',
  llm_cassette_entry: 'llm_cassette_entry.v1.schema.json',
  baseline: 'baseline.v1.schema.json',
  memory: 'memory.v1.schema.json',
  policy: 'policy.v1.schema.json',
  control: 'control.v1.schema.json',
  collector: 'collector.v1.schema.json',
}

/** Base URI for JSON Schema `$id` values (never fetched at runtime; Ajv preloads all schemas). */
export const SCHEMA_BASE_URI = 'https://antibody.dev/schemas/v1/'

export const SCHEMA_NAME_LIST = Object.keys(SCHEMA_IDS) as SchemaName[]

export const SUPPORTED_MAJOR = 1

export function schemaUri(name: SchemaName): string {
  return `${SCHEMA_BASE_URI}${SCHEMA_FILES[name]}`
}

/** Parse `antibody.<name>.v<major>` (tolerates suffix after `.v<major>`). Returns null when malformed. */
export function parseSchemaId(value: string): { name: string; major: number } | null {
  const match = /^antibody\.([a-z0-9_]+)\.v(\d+)$/.exec(value)
  if (!match) return null
  return { name: match[1]!, major: Number(match[2]!) }
}

/**
 * Reject malformed / unsupported-major schema ids with `E_SCHEMA_UNSUPPORTED`.
 * Unknown names are also unsupported for this build.
 */
export function assertSupportedSchema(value: string): SchemaId {
  const parsed = parseSchemaId(value)
  if (!parsed) {
    throw new AntibodyError('E_SCHEMA_UNSUPPORTED', `malformed schema identifier: ${value}`, { schema: value })
  }
  if (parsed.major !== SUPPORTED_MAJOR) {
    throw new AntibodyError(
      'E_SCHEMA_UNSUPPORTED',
      `unsupported schema major version ${parsed.major} for ${value} (supported: v${SUPPORTED_MAJOR})`,
      { schema: value, major: parsed.major },
    )
  }
  if (!Object.hasOwn(SCHEMA_IDS, parsed.name)) {
    throw new AntibodyError('E_SCHEMA_UNSUPPORTED', `unknown schema name: ${parsed.name}`, { schema: value })
  }
  return value as SchemaId
}

export function isSupportedSchema(value: string): value is SchemaId {
  try {
    assertSupportedSchema(value)
    return true
  } catch {
    return false
  }
}
