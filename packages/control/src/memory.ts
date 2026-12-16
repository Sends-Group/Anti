import { existsSync } from 'node:fs'
import { AntibodyError, MEMORY_TYPES, type MemoryItem, type MemoryType } from '@antibody/core'
import {
  applyFeedback,
  listMemoryItems,
  revokeMemoryItem,
  type FeedbackMarkResult,
  type MemoryListResult,
  type RevokeMemoryResult,
} from '@antibody/memory'
import { dbPathForDataDir, openStore, resolveDataDir } from '@antibody/store'

// ---------------------------------------------------------------------------
// feedback mark <alert_id> --verdict false_positive|confirmed [--note ...]
// ---------------------------------------------------------------------------

export interface FeedbackMarkRequest {
  alertId: string
  verdict: string
  note?: string
  dataDir?: string
  /** Override actor only from human-controlled call sites (default human:cli). */
  actor?: string
}

export interface FeedbackMarkCliResult extends FeedbackMarkResult {
  data_dir: string
}

/**
 * Offline `feedback mark`: run the memory feedback transaction against the
 * local DB (unknown alert -> `E_ALERT_NOT_FOUND`, invalid verdict/source ->
 * `E_FEEDBACK_INVALID`). In-process hot feedback (emitting `memory/updated` /
 * `feedback/recorded`) lives on `ctx.memory.recordFeedback` for the Agent/UDS.
 */
export function feedbackMark(request: FeedbackMarkRequest): FeedbackMarkCliResult {
  const dataDir = resolveDataDir(request.dataDir)
  if (!existsSync(dbPathForDataDir(dataDir))) {
    throw new AntibodyError('E_ALERT_NOT_FOUND', `alert not found: ${request.alertId}`, {
      alert_id: request.alertId,
    })
  }
  const store = openStore({ dataDir })
  try {
    const result = applyFeedback(store, {
      alertId: request.alertId,
      verdict: request.verdict,
      ...(request.note !== undefined ? { note: request.note } : {}),
      ...(request.actor !== undefined ? { actor: request.actor } : {}),
      source: 'human',
    })
    return { ...result, data_dir: dataDir }
  } finally {
    store.close()
  }
}

// ---------------------------------------------------------------------------
// memory list / revoke (offline audit views)
// ---------------------------------------------------------------------------

export interface MemoryListRequest {
  dataDir?: string
  type?: string
  active?: boolean
  limit?: number
}

export interface MemoryListCliResult extends MemoryListResult {
  limit: number
  data_dir: string
}

function validateListOptions(request: MemoryListRequest): { type?: MemoryType; limit: number } {
  let type: MemoryType | undefined
  if (request.type !== undefined) {
    if (!(MEMORY_TYPES as readonly string[]).includes(request.type)) {
      throw new AntibodyError(
        'E_CONFIG_INVALID',
        `unknown memory type: ${request.type} (expected ${MEMORY_TYPES.join('|')})`,
        { type: request.type },
      )
    }
    type = request.type as MemoryType
  }
  let limit = 200
  if (request.limit !== undefined) {
    if (!Number.isInteger(request.limit) || request.limit < 1 || request.limit > 1000) {
      throw new AntibodyError('E_CONFIG_INVALID', 'limit must be an integer between 1 and 1000', {
        limit: request.limit,
      })
    }
    limit = request.limit
  }
  return { ...(type !== undefined ? { type } : {}), limit }
}

/** List persisted memory items with audit fields (actor/source_feedback_id/generation). Read-only. */
export function listMemory(request: MemoryListRequest = {}): MemoryListCliResult {
  const dataDir = resolveDataDir(request.dataDir)
  const { type, limit } = validateListOptions(request)
  if (!existsSync(dbPathForDataDir(dataDir))) {
    return { items: [], total: 0, generation: 0, limit, data_dir: dataDir }
  }
  const store = openStore({ dataDir, readOnly: true })
  try {
    const result = listMemoryItems(store, {
      ...(type !== undefined ? { type } : {}),
      ...(request.active !== undefined ? { active: request.active } : {}),
      limit,
    })
    return { ...result, limit, data_dir: dataDir }
  } finally {
    store.close()
  }
}

export interface MemoryRevokeRequest {
  memoryId: string
  dataDir?: string
  actor?: string
}

export interface MemoryRevokeCliResult extends RevokeMemoryResult {
  data_dir: string
}

/** Offline `memory revoke <id>`: human-only revocation that preserves the row for audit. */
export function revokeMemory(request: MemoryRevokeRequest): MemoryRevokeCliResult {
  const dataDir = resolveDataDir(request.dataDir)
  if (!existsSync(dbPathForDataDir(dataDir))) {
    throw new AntibodyError('E_FEEDBACK_INVALID', `memory item not found: ${request.memoryId}`, {
      memory_id: request.memoryId,
    })
  }
  const store = openStore({ dataDir })
  try {
    const result = revokeMemoryItem(store, {
      id: request.memoryId,
      ...(request.actor !== undefined ? { actor: request.actor } : {}),
      source: 'human',
    })
    return { ...result, data_dir: dataDir }
  } finally {
    store.close()
  }
}

export type { MemoryItem }
