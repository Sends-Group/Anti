import { existsSync } from 'node:fs'
import {
  AntibodyError,
  CASE_STATUSES,
  type AntibodyCase,
} from '@antibody/core'
import {
  dbPathForDataDir,
  openStore,
  resolveDataDir,
  type CaseRow,
} from '@antibody/store'

function rowToCase(row: CaseRow): AntibodyCase {
  const packet =
    typeof row.packet === 'object' && row.packet !== null && !Array.isArray(row.packet)
      ? { ...(row.packet as Record<string, unknown>) }
      : {}
  const record: Record<string, unknown> = {
    ...packet,
    schema: 'antibody.case.v1',
    case_id: row.case_id,
    run_id: row.run_id,
    trace_id: row.trace_id,
    window: { start: row.window_start, end: row.window_end },
    signals: row.signals,
    status: row.status,
  }
  if (row.suppressed_by !== null) record.suppressed_by = row.suppressed_by
  if (row.degraded_reason !== null) record.degraded_reason = row.degraded_reason
  return record as unknown as AntibodyCase
}

export interface CaseListRequest {
  dataDir?: string
  status?: string
  limit?: number
}

export interface CaseListResult {
  cases: AntibodyCase[]
  total: number
  data_dir: string
}

/** Read queued / triaged Cases from a data dir (read-only; empty when DB absent). */
export function listCases(request: CaseListRequest = {}): CaseListResult {
  let status: string | undefined
  if (request.status !== undefined) {
    if (!(CASE_STATUSES as readonly string[]).includes(request.status)) {
      throw new AntibodyError(
        'E_CONFIG_INVALID',
        `unknown case status: ${request.status} (expected ${CASE_STATUSES.join('|')})`,
        { status: request.status },
      )
    }
    status = request.status
  }
  let limit = 100
  if (request.limit !== undefined) {
    if (!Number.isInteger(request.limit) || request.limit < 1 || request.limit > 1000) {
      throw new AntibodyError('E_CONFIG_INVALID', 'limit must be an integer between 1 and 1000', {
        limit: request.limit,
      })
    }
    limit = request.limit
  }
  const dataDir = resolveDataDir(request.dataDir)
  if (!existsSync(dbPathForDataDir(dataDir))) {
    return { cases: [], total: 0, data_dir: dataDir }
  }
  const store = openStore({ dataDir, readOnly: true })
  try {
    const rows = store.listCases(status, limit)
    return { cases: rows.map(rowToCase), total: rows.length, data_dir: dataDir }
  } finally {
    store.close()
  }
}

/** Read one Case by id (read-only); returns null when the DB or case is missing. */
export function getCase(caseId: string, dataDir?: string): AntibodyCase | null {
  const dir = resolveDataDir(dataDir)
  if (!existsSync(dbPathForDataDir(dir))) return null
  const store = openStore({ dataDir: dir, readOnly: true })
  try {
    const row = store.getCase(caseId)
    return row ? rowToCase(row) : null
  } finally {
    store.close()
  }
}
