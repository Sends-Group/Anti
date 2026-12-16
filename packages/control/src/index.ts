export { ControlService } from './service.js'
export { createProfileContext } from './profile.js'
export type { ProfileContext, ProfileContextOptions } from './profile.js'
export {
  replayTrace,
  listEvents,
  getEvent,
  runDoctor,
} from './operations.js'
export type {
  ReplayRequest,
  ReplayResult,
  EventListRequest,
  EventListResult,
  DoctorRequest,
  DoctorResult,
  DoctorCheck,
} from './operations.js'
export { listCases, getCase } from './cases.js'
export type { CaseListRequest, CaseListResult } from './cases.js'
export {
  baselineLearn,
  baselineList,
  baselineShow,
  baselineExport,
  baselineImport,
  baselineActivate,
} from './baseline.js'
export type {
  BaselineLearnRequest,
  BaselineLearnResult,
  BaselineListResult,
  BaselineShowResult,
  BaselineExportRequest,
  BaselineExportResult,
  BaselineImportRequest,
  BaselineImportResult,
  BaselineActivateRequest,
  BaselineActivateResult,
} from './baseline.js'

export {
  listAlerts,
  showAlert,
  exportAlerts,
} from './alerts.js'
export type {
  AlertListRequest,
  AlertListResult,
  AlertShowResult,
  AlertEvidenceLookup,
  AlertExportRequest,
  AlertExportResult,
} from './alerts.js'

export { feedbackMark, listMemory, revokeMemory } from './memory.js'
export type {
  FeedbackMarkRequest,
  FeedbackMarkCliResult,
  MemoryListRequest,
  MemoryListCliResult,
  MemoryRevokeRequest,
  MemoryRevokeCliResult,
} from './memory.js'

export {
  collectStatusReport,
  offlineStatusReport,
  offlinePolicyInfo,
  buildDoctorFromStatus,
  offlineToolsList,
  offlineConfigEvents,
  resolveProfileOrThrow,
} from './status.js'
export type { AgentIdentity, OfflinePolicyInfo, OfflineToolsList } from './status.js'
export { listAnalyses, getAnalysis } from './analyses.js'
export type {
  AnalysisListRequest,
  AnalysisListResult,
  AnalysisShowResult,
} from './analyses.js'
export {
  agentSocketPath,
  agentHealthPath,
  controlRequest,
  isAgentReachable,
  readHealthFile,
  ControlUdsServer,
  writeJsonAtomic,
} from './uds.js'
export type {
  ControlClientOptions,
  ControlHandler,
  ControlHandlerOutput,
  UdsServerOptions,
} from './uds.js'
export { startAgentRuntime, resolveAgentPolicy } from './runtime.js'
export { collectorProbe, captureLiveTrace, probeCollectorForDataDir } from './collector.js'
export type {
  CollectorProbeRequest,
  CollectorCaptureRequest,
  CollectorCaptureResult,
  CollectorDoctorProbe,
} from './collector.js'
export type { AgentRuntime, AgentRuntimeOptions, ResolvedAgentPolicy } from './runtime.js'
