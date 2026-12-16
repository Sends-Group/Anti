export { CasesService, MAX_ACTOR_WINDOWS } from './service.js'
export type {
  ActiveBaseline,
  ActivationResult,
  BaselineStatus,
  BaselineSummary,
  CasesRunOptions,
  LearnBaselineResult,
  RunStats,
} from './service.js'
export { default } from './service.js'
export {
  buildBaselineFromEvents,
  baselineContentSha256,
  validateBaselineRecord,
  indexProcessSnapshots,
  addProcessSnapshot,
  selectProcessSnapshot,
  resolveParentExe,
} from './baseline.js'
export type { BuildBaselineOptions } from './baseline.js'
export {
  evaluateActorSignals,
  isLineageInBaseline,
  isDestinationInBaseline,
  isWritableExe,
  SIGNAL_DETAILS,
} from './signals.js'
export type { SignalEvaluationContext, SignalEvaluationResult } from './signals.js'
export {
  matchesGlob,
  globToRegExp,
  validateGlobPattern,
  checkGlobComplexity,
  globCacheSize,
  matchCidr,
  cidrForIp,
  MAX_GLOB_PATTERN_LENGTH,
  MAX_GLOB_WILDCARD_SEGMENTS,
  GLOB_CACHE_LIMIT,
} from './match.js'
export type { GlobComplexity } from './match.js'
