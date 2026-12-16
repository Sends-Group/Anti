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
