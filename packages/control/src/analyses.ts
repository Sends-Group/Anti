import { existsSync } from 'node:fs'
import { AntibodyError } from '@antibody/core'
import { dbPathForDataDir, openStore, resolveDataDir, type AnalysisRow, type LlmStepRow } from '@antibody/store'

function openReadOnly(dataDir: string) {
  if (!existsSync(dbPathForDataDir(dataDir))) return null
  return openStore({ dataDir, readOnly: true })
}

export interface AnalysisListRequest {
  dataDir?: string
  caseId?: string
  limit?: number
}

export interface AnalysisListResult {
  analyses: unknown[]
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

export function listAnalyses(request: AnalysisListRequest = {}): AnalysisListResult {
  const limit = validateLimit(request.limit)
  const dataDir = resolveDataDir(request.dataDir)
  const store = openReadOnly(dataDir)
  if (!store) return { analyses: [], total: 0, limit, data_dir: dataDir }
  try {
    const rows = store.listAnalyses(request.caseId, 100_000)
    return {
      analyses: rows.slice(0, limit).map((row) => row.record),
      total: rows.length,
      limit,
      data_dir: dataDir,
    }
  } finally {
    store.close()
  }
}

export interface AnalysisShowResult {
  analysis: unknown
  llm_steps: LlmStepRow[]
  alert: unknown | null
  data_dir: string
}

export function getAnalysis(analysisId: string, dataDirRaw?: string): AnalysisShowResult {
  const dataDir = resolveDataDir(dataDirRaw)
  const store = openReadOnly(dataDir)
  if (!store) {
    throw new AntibodyError('E_CONFIG_INVALID', `analysis not found: ${analysisId}`, { analysis_id: analysisId })
  }
  try {
    const row: AnalysisRow | null = store.getAnalysis(analysisId)
    if (!row) {
      throw new AntibodyError('E_CONFIG_INVALID', `analysis not found: ${analysisId}`, { analysis_id: analysisId })
    }
    const steps = store.listLlmSteps(row.case_id, 1000)
    const alertRow = store.listAlerts(100_000).find((alert) => alert.analysis_id === analysisId) ?? null
    return {
      analysis: row.record,
      llm_steps: steps,
      alert: alertRow?.record ?? null,
      data_dir: dataDir,
    }
  } finally {
    store.close()
  }
}
