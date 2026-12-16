import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import {
  AntibodyError,
  canonicalJson,
  type Baseline,
} from '@antibody/core'
import {
  baselineContentSha256,
  validateBaselineRecord,
  type BaselineSummary,
} from '@antibody/cases'
import {
  dbPathForDataDir,
  openStore,
  resolveDataDir,
  type BaselineRecord,
  type Store,
} from '@antibody/store'
import { loadTraceFile } from '@antibody/source'
import { createProfileContext } from './profile.js'

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function summarizeRecord(row: BaselineRecord): BaselineSummary {
  let valid = true
  let baseline: Baseline | null = null
  try {
    baseline = validateBaselineRecord(row.content)
    if (baseline.baseline_id !== row.baseline_id) {
      valid = false
      baseline = null
    }
  } catch {
    valid = false
  }
  return {
    baseline_id: row.baseline_id,
    generation: row.version,
    active: row.active,
    valid,
    generated_at: baseline?.generated_at ?? row.generated_at,
    trace_id: baseline?.trace_id ?? null,
    source: baseline?.source ?? null,
    processes: baseline?.processes.length ?? 0,
    destinations: baseline?.destinations.length ?? 0,
    sensitive_reads: baseline?.sensitive_reads.length ?? 0,
    event_count: baseline?.stats?.event_count ?? null,
  }
}

function openReadStore(dataDir: string): Store | null {
  if (!existsSync(dbPathForDataDir(dataDir))) return null
  return openStore({ dataDir, readOnly: true })
}

function storedBaseline(store: Store, baselineId: string): { row: BaselineRecord; baseline: Baseline } {
  const row = store.getBaseline(baselineId)
  if (!row) {
    throw new AntibodyError('E_BASELINE_INVALID', `unknown baseline: ${baselineId}`, {
      baseline_id: baselineId,
    })
  }
  const baseline = validateBaselineRecord(row.content)
  if (baseline.baseline_id !== row.baseline_id) {
    throw new AntibodyError(
      'E_BASELINE_INVALID',
      `baseline_id mismatch: row ${row.baseline_id}, content ${baseline.baseline_id}`,
      { row_id: row.baseline_id, content_id: baseline.baseline_id },
    )
  }
  return { row, baseline }
}

// ---------------------------------------------------------------------------
// baseline learn --from-trace <clean trace>
// ---------------------------------------------------------------------------

export interface BaselineLearnRequest {
  fromTrace: string
  dataDir?: string
  activate?: boolean
  batchSize?: number
}

export interface BaselineLearnResult {
  baseline_id: string
  generation: number
  active: boolean
  created: boolean
  baseline: Baseline
  trace_id: string
  events_seen: number
  events_inserted: number
  events_skipped: number
  cases_created: number
  run_id: string
  data_dir: string
}

/**
 * Learn a deterministic baseline from a clean trace (`antibody.baseline.v1`),
 * persisting ingested events and the hashed baseline. Trace validation happens
 * before any data dir/database is touched. Learning runs the replay profile in
 * `learn` mode so no Cases are created (architecture §6.3).
 */
export async function baselineLearn(request: BaselineLearnRequest): Promise<BaselineLearnResult> {
  const tracePath = resolve(request.fromTrace)
  const loaded = loadTraceFile(tracePath)

  const dataDir = resolveDataDir(request.dataDir)
  const handle = await createProfileContext('replay', {
    policy: { profile: 'replay', data_dir: dataDir, mode: 'learn' },
    dataDir,
  })
  try {
    const summary = await handle.ctx.sources.ingestTrace(tracePath, {
      mode: 'learn',
      ...(request.batchSize !== undefined ? { batchSize: request.batchSize } : {}),
    })
    const lastEventTs = loaded.events.length > 0 ? loaded.events[loaded.events.length - 1]!.ts : undefined
    const generatedAt = lastEventTs ?? loaded.header.created_at ?? '1970-01-01T00:00:00.000Z'
    const learned = handle.ctx.cases.learnBaselineFromEvents(loaded.events, {
      traceId: loaded.trace_id,
      source: loaded.header.source ?? 'replay',
      generatedAt,
      activate: request.activate !== false,
    })
    return {
      baseline_id: learned.baseline.baseline_id,
      generation: learned.generation,
      active: learned.active,
      created: learned.created,
      baseline: learned.baseline,
      trace_id: loaded.trace_id,
      events_seen: summary.events_seen,
      events_inserted: summary.events_inserted,
      events_skipped: summary.events_skipped,
      cases_created: summary.cases_created,
      run_id: summary.run_id,
      data_dir: dataDir,
    }
  } finally {
    await handle.dispose().catch(() => undefined)
  }
}

// ---------------------------------------------------------------------------
// baseline list / show / export / import / activate (offline, DB-backed)
// ---------------------------------------------------------------------------

export interface BaselineListResult {
  baselines: BaselineSummary[]
  active_baseline_id: string | null
  generation: number
  data_dir: string
}

export function baselineList(request: { dataDir?: string } = {}): BaselineListResult {
  const dataDir = resolveDataDir(request.dataDir)
  const store = openReadStore(dataDir)
  if (!store) {
    return { baselines: [], active_baseline_id: null, generation: 0, data_dir: dataDir }
  }
  try {
    const rows = store.listBaselines()
    const active = rows.find((row) => row.active) ?? null
    return {
      baselines: rows.map(summarizeRecord),
      active_baseline_id: active?.baseline_id ?? null,
      generation: active?.version ?? 0,
      data_dir: dataDir,
    }
  } finally {
    store.close()
  }
}

export interface BaselineShowResult {
  baseline_id: string
  generation: number
  active: boolean
  valid: boolean
  baseline: Baseline
  data_dir: string
}

export function baselineShow(request: { baselineId?: string; dataDir?: string } = {}): BaselineShowResult {
  const dataDir = resolveDataDir(request.dataDir)
  const store = openReadStore(dataDir)
  if (!store) {
    throw new AntibodyError('E_BASELINE_INVALID', 'no baseline database found in data dir', { data_dir: dataDir })
  }
  try {
    let row: BaselineRecord | null
    if (request.baselineId !== undefined) {
      row = store.getBaseline(request.baselineId)
    } else {
      row = store.listBaselines().find((item) => item.active) ?? null
    }
    if (!row) {
      throw new AntibodyError(
        'E_BASELINE_INVALID',
        request.baselineId === undefined ? 'no active baseline' : `unknown baseline: ${request.baselineId}`,
      )
    }
    const { baseline } = storedBaseline(store, row.baseline_id)
    return {
      baseline_id: baseline.baseline_id,
      generation: row.version,
      active: row.active,
      valid: true,
      baseline,
      data_dir: dataDir,
    }
  } finally {
    store.close()
  }
}

export interface BaselineExportRequest {
  baselineId?: string
  dataDir?: string
  output?: string
}

export interface BaselineExportResult {
  baseline_id: string
  generation: number
  active: boolean
  baseline: Baseline
  exported_to: string | null
  data_dir: string
}

export function baselineExport(request: BaselineExportRequest = {}): BaselineExportResult {
  const shown = baselineShow({
    ...(request.baselineId !== undefined ? { baselineId: request.baselineId } : {}),
    ...(request.dataDir !== undefined ? { dataDir: request.dataDir } : {}),
  })
  let exportedTo: string | null = null
  if (request.output !== undefined) {
    exportedTo = resolve(request.output)
    try {
      mkdirSync(dirname(exportedTo), { recursive: true, mode: 0o700 })
      writeFileSync(exportedTo, `${JSON.stringify(shown.baseline, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
    } catch (error) {
      throw new AntibodyError('E_INTERNAL', `failed to write baseline export: ${errorMessage(error)}`, {
        output: exportedTo,
      })
    }
  }
  return {
    baseline_id: shown.baseline_id,
    generation: shown.generation,
    active: shown.active,
    baseline: shown.baseline,
    exported_to: exportedTo,
    data_dir: shown.data_dir,
  }
}

export interface BaselineImportRequest {
  file?: string
  baseline?: unknown
  dataDir?: string
  activate?: boolean
}

export interface BaselineImportResult {
  baseline_id: string
  created: boolean
  active: boolean
  generation: number
  baseline: Baseline
  data_dir: string
}

export function baselineImport(request: BaselineImportRequest): BaselineImportResult {
  let raw: unknown
  if (request.baseline !== undefined) {
    raw = request.baseline
  } else if (request.file !== undefined) {
    let text: string
    try {
      text = readFileSync(resolve(request.file), 'utf8')
    } catch (error) {
      throw new AntibodyError('E_BASELINE_INVALID', `failed to read baseline file: ${errorMessage(error)}`, {
        file: request.file,
      })
    }
    try {
      raw = JSON.parse(text) as unknown
    } catch (error) {
      throw new AntibodyError('E_BASELINE_INVALID', `baseline file is not valid JSON: ${errorMessage(error)}`, {
        file: request.file,
      })
    }
  } else {
    throw new AntibodyError('E_CONFIG_INVALID', 'baseline import requires a file or baseline object')
  }

  const baseline = validateBaselineRecord(raw)
  const dataDir = resolveDataDir(request.dataDir)
  const store = openStore({ dataDir })
  try {
    let created = false
    const existing = store.getBaseline(baseline.baseline_id)
    if (!existing) {
      store.insertBaseline({
        baseline_id: baseline.baseline_id,
        version: 0,
        generated_at: baseline.generated_at,
        content_sha256: baselineContentSha256(baseline),
        content: baseline,
        active: false,
      })
      created = true
    } else {
      const stored = validateBaselineRecord(existing.content)
      if (canonicalJson(stored) !== canonicalJson(baseline)) {
        throw new AntibodyError(
          'E_BASELINE_INVALID',
          `baseline ${baseline.baseline_id} already exists with different content`,
        )
      }
    }

    let active = existing?.active ?? false
    let generation = active ? (existing?.version ?? 0) : 0
    if (request.activate === true && !active) {
      store.activateBaseline(baseline.baseline_id)
      const updated = storedBaseline(store, baseline.baseline_id)
      active = true
      generation = updated.row.version
    }
    return {
      baseline_id: baseline.baseline_id,
      created,
      active,
      generation,
      baseline,
      data_dir: dataDir,
    }
  } finally {
    store.close()
  }
}

export interface BaselineActivateRequest {
  baselineId: string
  dataDir?: string
}

export interface BaselineActivateResult {
  baseline_id: string
  generation: number
  active: true
  baseline: Baseline
  data_dir: string
}

/**
 * Offline `baseline activate`: validates the stored baseline, then atomically
 * flips the active pointer and bumps the persistent generation. Invalid or
 * unknown baselines fail with `E_BASELINE_INVALID` and keep the previous active
 * baseline/generation untouched. (In-process hot activation lives on
 * `ctx.cases.activateBaseline`, same validation semantics, PID unchanged.)
 */
export function baselineActivate(request: BaselineActivateRequest): BaselineActivateResult {
  const dataDir = resolveDataDir(request.dataDir)
  if (!existsSync(dbPathForDataDir(dataDir))) {
    throw new AntibodyError('E_BASELINE_INVALID', `unknown baseline: ${request.baselineId}`, {
      baseline_id: request.baselineId,
    })
  }
  const store = openStore({ dataDir })
  try {
    const { baseline } = storedBaseline(store, request.baselineId)
    store.activateBaseline(baseline.baseline_id)
    const updated = storedBaseline(store, baseline.baseline_id)
    return {
      baseline_id: baseline.baseline_id,
      generation: updated.row.version,
      active: true,
      baseline,
      data_dir: dataDir,
    }
  } finally {
    store.close()
  }
}
