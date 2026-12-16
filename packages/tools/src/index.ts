export { ToolsService, markStableToolDefinition } from './service.js'
export type { ToolsServiceOptions, ToolCallStatus } from './service.js'
export { ToolsService as default } from './service.js'
export {
  BUILTIN_TOOL_DEFINITIONS,
  BUILTIN_TOOL_NAMES,
} from './definitions.js'
export { validateJsonSchema, matchesJsonSchema } from './schema.js'
export {
  matchesGlob,
  validateGlobPattern,
  checkGlobComplexity,
  globCacheSize,
} from '@antibody/cases'
export type { SchemaValidationError } from './schema.js'
export {
  redactToolString,
  sanitizeToolValue,
  redactArgsForDigest,
  FORBIDDEN_RESULT_KEYS,
} from './redaction.js'
export type { SanitizeResult } from './redaction.js'
export {
  DEFAULT_SCOPE_EXTENSION_MS,
  MAX_SCOPE_EXTENSION_MS,
  DEFAULT_TOOL_TIMEOUT_MS,
  MAX_TOOL_TIMEOUT_MS,
  DEFAULT_MAX_RESULT_BYTES,
  MIN_MAX_RESULT_BYTES,
  MAX_MAX_RESULT_BYTES,
  SCAN_MAX_EVENTS,
  QUERY_DEFAULT_LIMIT,
  QUERY_MAX_LIMIT,
  FILE_DEFAULT_LIMIT,
  FILE_MAX_LIMIT,
  PROCESS_TREE_MAX_DEPTH,
  PROCESS_TREE_DEFAULT_DEPTH,
} from './scope.js'
export type {
  JsonSchema,
  ToolDefinition,
  ToolDescriptor,
  ToolExecuteOptions,
  ToolRuntimeContext,
  ToolScopeWindow,
  PreparedToolCall,
} from './types.js'
