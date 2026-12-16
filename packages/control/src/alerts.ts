import { existsSync, mkdirSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { AntibodyError, alertSchema, type Alert } from '@antibody/core'
import {
  dbPathForDataDir,
  openStore,
  resolveDataDir,
  type AlertRow,
  type LlmStepRow,
  type ResponseActionRow,
  type Store,
} from '@antibody/store'

const ALERT_ORIGINS = ['ai', 'degraded_fallback'] as const
type AlertOrigin = (typeof ALERT_ORIGINS)[number]

export interface AlertListRequest {
  dataDir?: string
  limit?: number
  origin?: string
  caseId?: string
}

export interface AlertListResult {
  alerts: Alert[]
  total: number
  limit: number
  data_dir: string
}

function validateLimit(limit: number | undefined): number {
  if (limit === undefined) return 100
  if (!Number.isInteger(limit) || limit < 1 || limit > 1000) {
    throw new AntibodyError('E_CONFIG_INVALID', 'limit must be an integer between 1 and 1000', { limit })
  }
  return limit
}

function validateOrigin(origin: string | undefined): AlertOrigin | undefined {
  if (origin === undefined) return undefined
  if (!(ALERT_ORIGINS as readonly string[]).includes(origin)) {
    throw new AntibodyError('E_CONFIG_INVALID', `unknown alert origin: ${origin} (expected ai|degraded_fallback)`, {
      origin,
    })
  }
  return origin as AlertOrigin
}

function parseAlert(row: AlertRow): Alert {
  const parsed = alertSchema.safeParse(row.record)
  if (!parsed.success) {
    throw new AntibodyError('E_INTERNAL', `stored alert ${row.alert_id} failed alert.v1 validation`, {
      alert_id: row.alert_id,
      issues: parsed.error.issues.map((issue) => ({ path: issue.path.join('.'), message: issue.message })),
    })
  }
  return parsed.data
}

function readAlertRows(store: Store, origin?: AlertOrigin, caseId?: string): AlertRow[] {
  const rows = store.listAlerts(100_000)
  return rows.filter((row) => {
    if (origin !== undefined && row.analysis_origin !== origin) return false
    if (caseId !== undefined && row.case_id !== caseId) return false
    return true
  })
}

function openReadStore(dataDir: string): Store | null {
  if (!existsSync(dbPathForDataDir(dataDir))) return null
  return openStore({ dataDir, readOnly: true })
}

/** List generated alerts (read-only; no Agent required). */
export function listAlerts(request: AlertListRequest = {}): AlertListResult {
  const limit = validateLimit(request.limit)
  const origin = validateOrigin(request.origin)
  const dataDir = resolveDataDir(request.dataDir)
  const store = openReadStore(dataDir)
  if (!store) return { alerts: [], total: 0, limit, data_dir: dataDir }
  try {
    const rows = readAlertRows(store, origin, request.caseId)
    return {
      alerts: rows.slice(0, limit).map(parseAlert),
      total: rows.length,
      limit,
      data_dir: dataDir,
    }
  } finally {
    store.close()
  }
}

export interface AlertEvidenceLookup {
  ref: Alert['evidence_refs'][number]
  event?: unknown
  memory?: unknown
}

export interface AlertShowResult {
  alert: Alert
  status: string
  analysis: unknown
  response_actions: ResponseActionRow[]
  llm_steps: LlmStepRow[]
  evidence: AlertEvidenceLookup[]
  data_dir: string
}

/**
 * Show one alert with its traceability chain: analysis record, evidence events/
 * memory lookups, tool/LLM audit rows and response action audit rows.
 */
export function showAlert(alertId: string, dataDirRaw?: string): AlertShowResult {
  const dataDir = resolveDataDir(dataDirRaw)
  const store = openReadStore(dataDir)
  if (!store) {
    throw new AntibodyError('E_ALERT_NOT_FOUND', `alert not found: ${alertId}`, { alert_id: alertId })
  }
  try {
    const row = store.getAlert(alertId)
    if (!row) {
      throw new AntibodyError('E_ALERT_NOT_FOUND', `alert not found: ${alertId}`, { alert_id: alertId })
    }
    const alert = parseAlert(row)
    const analysisRow = store.getAnalysis(row.analysis_id)
    const responseActions = store.listResponseActions(alertId, 1000)
    const llmSteps = store.listLlmSteps(row.case_id, 1000)
    const evidence: AlertEvidenceLookup[] = alert.evidence_refs.map((ref) =>
      ref.kind === 'event'
        ? { ref, event: store.getEvent(ref.id) }
        : { ref, memory: store.getMemoryItem(ref.id) },
    )
    return {
      alert,
      status: row.status,
      analysis: analysisRow?.record ?? null,
      response_actions: responseActions,
      llm_steps: llmSteps,
      evidence,
      data_dir: dataDir,
    }
  } finally {
    store.close()
  }
}

export interface AlertExportRequest {
  dataDir?: string
  output?: string
  origin?: string
  caseId?: string
}

export interface AlertExportResult {
  alerts: Alert[]
  count: number
  exported_to: string | null
  data_dir: string
}

/** Export all matching alerts (optionally to a JSON array file). */
export function exportAlerts(request: AlertExportRequest = {}): AlertExportResult {
  const origin = validateOrigin(request.origin)
  const dataDir = resolveDataDir(request.dataDir)
  const store = openReadStore(dataDir)
  let alerts: Alert[] = []
  if (store) {
    try {
      alerts = readAlertRows(store, origin, request.caseId).map(parseAlert)
    } finally {
      store.close()
    }
  }
  let exportedTo: string | null = null
  if (request.output !== undefined) {
    exportedTo = resolve(request.output)
    try {
      mkdirSync(dirname(exportedTo), { recursive: true, mode: 0o700 })
      writeFileSync(exportedTo, `${JSON.stringify(alerts, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
    } catch (error) {
      throw new AntibodyError(
        'E_INTERNAL',
        `failed to write alerts export: ${error instanceof Error ? error.message : String(error)}`,
        { output: exportedTo },
      )
    }
  }
  return {
    alerts,
    count: alerts.length,
    exported_to: exportedTo,
    data_dir: dataDir,
  }
}
