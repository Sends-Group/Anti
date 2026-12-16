/**
 * Minimal JSON Schema (draft 2020-12 subset) validator for tool arguments.
 * The model-facing schemas and the runtime validation use the exact same
 * schema objects, so they cannot drift. Supports the keywords used by the
 * fixed tool definitions: type, enum, const, pattern, minLength/maxLength,
 * minimum/maximum/exclusive*, properties, required, additionalProperties,
 * items, minItems/maxItems, anyOf, oneOf, allOf.
 */

export type SchemaValidationError = { path: string; message: string }

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function typeOf(value: unknown): string {
  if (value === null) return 'null'
  if (Array.isArray(value)) return 'array'
  if (typeof value === 'number') return Number.isInteger(value) ? 'integer' : 'number'
  return typeof value
}

function matchesType(expected: unknown, value: unknown): boolean {
  const types = Array.isArray(expected) ? expected : [expected]
  const actual = typeOf(value)
  return types.some((type) => {
    if (type === 'number') return actual === 'number' || actual === 'integer'
    if (type === 'integer') return actual === 'integer'
    return actual === type
  })
}

function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (typeof a !== typeof b) return false
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((item, i) => deepEqual(item, b[i]))
  }
  if (isPlainObject(a) && isPlainObject(b)) {
    const ak = Object.keys(a)
    const bk = Object.keys(b)
    if (ak.length !== bk.length) return false
    return ak.every((key) => Object.prototype.hasOwnProperty.call(b, key) && deepEqual(a[key], b[key]))
  }
  return false
}

function validateNode(
  schema: unknown,
  value: unknown,
  path: string,
  errors: SchemaValidationError[],
): void {
  if (schema === true || schema === undefined) return
  if (schema === false) {
    errors.push({ path, message: 'is not allowed' })
    return
  }
  if (!isPlainObject(schema)) return

  if (schema.type !== undefined && !matchesType(schema.type, value)) {
    errors.push({ path, message: `must be of type ${JSON.stringify(schema.type)}` })
    return
  }

  if (Object.prototype.hasOwnProperty.call(schema, 'const') && !deepEqual(value, schema.const)) {
    errors.push({ path, message: `must equal ${JSON.stringify(schema.const)}` })
  }

  if (Array.isArray(schema.enum) && !schema.enum.some((candidate) => deepEqual(value, candidate))) {
    errors.push({ path, message: `must be one of ${JSON.stringify(schema.enum)}` })
  }

  if (typeof value === 'string') {
    if (typeof schema.pattern === 'string') {
      let regex: RegExp | null = null
      try {
        regex = new RegExp(schema.pattern)
      } catch {
        regex = null
      }
      if (regex && !regex.test(value)) {
        errors.push({ path, message: `must match pattern ${schema.pattern}` })
      }
    }
    if (typeof schema.minLength === 'number' && value.length < schema.minLength) {
      errors.push({ path, message: `must have length >= ${schema.minLength}` })
    }
    if (typeof schema.maxLength === 'number' && value.length > schema.maxLength) {
      errors.push({ path, message: `must have length <= ${schema.maxLength}` })
    }
  }

  if (typeof value === 'number' && Number.isFinite(value)) {
    if (typeof schema.minimum === 'number' && value < schema.minimum) {
      errors.push({ path, message: `must be >= ${schema.minimum}` })
    }
    if (typeof schema.maximum === 'number' && value > schema.maximum) {
      errors.push({ path, message: `must be <= ${schema.maximum}` })
    }
    if (typeof schema.exclusiveMinimum === 'number' && value <= schema.exclusiveMinimum) {
      errors.push({ path, message: `must be > ${schema.exclusiveMinimum}` })
    }
    if (typeof schema.exclusiveMaximum === 'number' && value >= schema.exclusiveMaximum) {
      errors.push({ path, message: `must be < ${schema.exclusiveMaximum}` })
    }
  }

  if (Array.isArray(value)) {
    if (typeof schema.minItems === 'number' && value.length < schema.minItems) {
      errors.push({ path, message: `must have at least ${schema.minItems} item(s)` })
    }
    if (typeof schema.maxItems === 'number' && value.length > schema.maxItems) {
      errors.push({ path, message: `must have at most ${schema.maxItems} item(s)` })
    }
    if (schema.items !== undefined) {
      value.forEach((item, index) => validateNode(schema.items, item, `${path}[${index}]`, errors))
    }
  }

  if (isPlainObject(value)) {
    const properties = isPlainObject(schema.properties) ? schema.properties : {}
    const required = Array.isArray(schema.required)
      ? schema.required.filter((key): key is string => typeof key === 'string')
      : []
    for (const key of required) {
      if (!Object.prototype.hasOwnProperty.call(value, key)) {
        errors.push({ path: `${path}.${key}`, message: 'is required' })
      }
    }
    for (const [key, propertyValue] of Object.entries(value)) {
      if (Object.prototype.hasOwnProperty.call(properties, key)) {
        validateNode(properties[key], propertyValue, `${path}.${key}`, errors)
      } else if (schema.additionalProperties === false) {
        errors.push({ path: `${path}.${key}`, message: 'is not a permitted property' })
      } else if (schema.additionalProperties !== undefined && schema.additionalProperties !== true) {
        validateNode(schema.additionalProperties, propertyValue, `${path}.${key}`, errors)
      }
    }
  }

  if (Array.isArray(schema.allOf)) {
    for (const branch of schema.allOf) validateNode(branch, value, path, errors)
  }
  if (Array.isArray(schema.anyOf)) {
    const ok = schema.anyOf.some((branch) => {
      const branchErrors: SchemaValidationError[] = []
      validateNode(branch, value, path, branchErrors)
      return branchErrors.length === 0
    })
    if (!ok) errors.push({ path, message: 'must match one of the anyOf schemas' })
  }
  if (Array.isArray(schema.oneOf)) {
    let matches = 0
    for (const branch of schema.oneOf) {
      const branchErrors: SchemaValidationError[] = []
      validateNode(branch, value, path, branchErrors)
      if (branchErrors.length === 0) matches += 1
    }
    if (matches !== 1) errors.push({ path, message: 'must match exactly one of the oneOf schemas' })
  }
}

export function validateJsonSchema(schema: unknown, value: unknown): SchemaValidationError[] {
  const errors: SchemaValidationError[] = []
  validateNode(schema, value, '$', errors)
  return errors
}

/** True when `value` satisfies every keyword in `schema`. */
export function matchesJsonSchema(schema: unknown, value: unknown): boolean {
  return validateJsonSchema(schema, value).length === 0
}
