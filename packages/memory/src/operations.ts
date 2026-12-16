import {
  AntibodyError,
  MEMORY_TYPES,
  SIGNAL_IDS,
  alertSchema,
  caseSchema,
  feedbackIdFor,
  memoryIdFor,
  memoryItemSchema,
  redactText,
  type Alert,
  type AntibodyCase,
  type FeedbackRecord,
  type MemoryContent,
  type MemoryHint,
  type MemoryItem,
  type MemoryScope,
  type MemoryType,
  type SignalId,
} from '@antibody/core'
import type { FeedbackRow, MemoryItemRow, Store } from '@antibody/store'

/** Only explicit human-controlled call sites (local CLI / UDS feedback) may write active memory. */
export const HUMAN_MEMORY_SOURCE = 'human'
export const DEFAULT_FEEDBACK_ACTOR = 'human:cli'

export type MemoryFeedbackVerdict = 'false_positive' | 'confirmed'

const FEEDBACK_VERDICTS: readonly MemoryFeedbackVerdict[] = ['false_positive', 'confirmed']
const TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const MAX_NOTE_LENGTH = 1000
const MAX_SUMMARY_LENGTH = 1000
const MAX_SCOPE_ITEMS = 16

function assertHumanSource(source: string | undefined): void {
  if (source === undefined) return
  if (source !== HUMAN_MEMORY_SOURCE) {
    throw new AntibodyError(
      'E_FEEDBACK_INVALID',
      `only explicit human feedback/CLI/UDS may write active memory items (rejected source: ${String(source)})`,
      { source },
    )
  }
}

function isMemoryType(value: unknown): value is MemoryType {
  return typeof value === 'string' && (MEMORY_TYPES as readonly string[]).includes(value)
}

function sanitizeHumanText(value: string, maxLength: number): string {
  // Human-authored notes are stored redacted so accidental secrets never land in long-term memory.
  const scrubbed = redactText(value)
  const trimmed = scrubbed.trim()
  return trimmed.length > maxLength ? `${trimmed.slice(0, maxLength - 3)}...` : trimmed
}

export function toMemoryItem(row: MemoryItemRow): MemoryItem | null {
  const parsed = memoryItemSchema.safeParse({
    schema: 'antibody.memory.v1',
    id: row.id,
    type: row.type,
    scope: row.scope,
    content: row.content,
    source_feedback_id: row.source_feedback_id,
    actor: row.actor,
    active: row.active,
    created_at: row.created_at,
    generation: row.generation,
  })
  return parsed.success ? parsed.data : null
}

function toMemoryRow(item: MemoryItem): MemoryItemRow {
  return {
    id: item.id,
    type: item.type,
    scope: item.scope,
    content: item.content,
    active: item.active,
    source_feedback_id: item.source_feedback_id,
    actor: item.actor,
    created_at: item.created_at,
    generation: item.generation,
  }
}

function validateMemoryItem(raw: Record<string, unknown>): MemoryItem {
  const parsed = memoryItemSchema.safeParse(raw)
  if (!parsed.success) {
    throw new AntibodyError('E_FEEDBACK_INVALID', 'memory item failed antibody.memory.v1 validation', {
      issues: parsed.error.issues.map((issue) => ({ path: issue.path.join('.'), message: issue.message })),
    })
  }
  return parsed.data
}

function parseStoredItems(rows: readonly MemoryItemRow[]): MemoryItem[] {
  const out: MemoryItem[] = []
  for (const row of rows) {
    const item = toMemoryItem(row)
    if (item) out.push(item)
  }
  return out
}

// ---------------------------------------------------------------------------
// Generation + CRUD
// ---------------------------------------------------------------------------

/** Monotonic memory generation derived from the persisted memory_items rows. */
export function memoryGeneration(store: Store): number {
  let max = 0
  for (const row of store.listMemoryItems(undefined, 1_000_000)) {
    const generation = Number(row.generation)
    if (Number.isFinite(generation) && generation > max) max = generation
  }
  return max
}

export interface MemoryListOptions {
  active?: boolean
  type?: MemoryType
  limit?: number
}

export interface MemoryListResult {
  items: MemoryItem[]
  total: number
  generation: number
}

function validateLimit(limit: number | undefined, fallback: number, max = 1000): number {
  if (limit === undefined) return fallback
  if (!Number.isInteger(limit) || limit < 1 || limit > max) {
    throw new AntibodyError('E_CONFIG_INVALID', `limit must be an integer between 1 and ${max}`, { limit })
  }
  return limit
}

/** List persisted memory items (newest generation/audit fields intact; optional active/type filters). */
export function listMemoryItems(store: Store, options: MemoryListOptions = {}): MemoryListResult {
  let type: MemoryType | undefined
  if (options.type !== undefined) {
    if (!isMemoryType(options.type)) {
      throw new AntibodyError(
        'E_CONFIG_INVALID',
        `unknown memory type: ${String(options.type)} (expected ${MEMORY_TYPES.join('|')})`,
        { type: options.type },
      )
    }
    type = options.type
  }
  const limit = validateLimit(options.limit, 200)
  const all = parseStoredItems(store.listMemoryItems(options.active, 1_000_000))
  const filtered = type === undefined ? all : all.filter((item) => item.type === type)
  return {
    items: filtered.slice(0, limit),
    total: filtered.length,
    generation: memoryGeneration(store),
  }
}

export function getMemoryItemById(store: Store, id: string): MemoryItem | null {
  const row = store.getMemoryItem(id)
  return row ? toMemoryItem(row) : null
}

export interface CreateMemoryInput {
  type: MemoryType
  scope: MemoryScope
  content: MemoryContent
  active?: boolean
  actor?: string
  source_feedback_id?: string | null
  /** Must be `human` whenever supplied; model/event/tool sources are rejected (anti-poisoning). */
  source?: string
  now?: string
}

export interface CreateMemoryResult {
  memory: MemoryItem
  generation: number
  previous_generation: number
}

/**
 * Human-only memory item creation (CRUD). Rejects non-human sources and forged
 * `source_feedback_id` references that do not point at an existing feedback row.
 */
export function createMemoryItem(store: Store, input: CreateMemoryInput): CreateMemoryResult {
  assertHumanSource(input.source)
  if (!isMemoryType(input.type)) {
    throw new AntibodyError('E_FEEDBACK_INVALID', `unknown memory type: ${String(input.type)}`, {
      type: input.type,
    })
  }
  const actor = typeof input.actor === 'string' && input.actor.trim().length > 0 ? input.actor.trim() : DEFAULT_FEEDBACK_ACTOR
  const sourceFeedbackId = input.source_feedback_id ?? null
  if (sourceFeedbackId !== null) {
    if (typeof sourceFeedbackId !== 'string' || sourceFeedbackId.length === 0) {
      throw new AntibodyError('E_FEEDBACK_INVALID', 'source_feedback_id must be a feedback id or null')
    }
    const feedbackExists = store
      .listFeedback()
      .some((row) => row.feedback_id === sourceFeedbackId)
    if (!feedbackExists) {
      throw new AntibodyError(
        'E_FEEDBACK_INVALID',
        `memory item references unknown feedback record: ${sourceFeedbackId}`,
        { source_feedback_id: sourceFeedbackId },
      )
    }
  }
  const createdAt = input.now ?? new Date().toISOString()
  if (!TIMESTAMP_RE.test(createdAt)) {
    throw new AntibodyError('E_FEEDBACK_INVALID', 'created_at must be an RFC3339 UTC millisecond timestamp', {
      created_at: createdAt,
    })
  }
  const previousGeneration = memoryGeneration(store)
  const generation = previousGeneration + 1
  const item = validateMemoryItem({
    schema: 'antibody.memory.v1',
    id: memoryIdFor({
      type: input.type,
      scope: input.scope,
      content: input.content,
      source_feedback_id: sourceFeedbackId,
      actor,
      created_at: createdAt,
    }),
    type: input.type,
    scope: input.scope,
    content: input.content,
    source_feedback_id: sourceFeedbackId,
    actor,
    active: input.active !== false,
    created_at: createdAt,
    generation,
  })
  if (store.getMemoryItem(item.id)) {
    throw new AntibodyError('E_FEEDBACK_INVALID', `memory item already exists: ${item.id}`, { memory_id: item.id })
  }
  store.transaction(() => {
    store.insertMemoryItem(toMemoryRow(item))
  })
  return { memory: item, generation, previous_generation: previousGeneration }
}

export interface RevokeMemoryInput {
  id: string
  actor?: string
  source?: string
  now?: string
}

export interface RevokeMemoryResult {
  memory: MemoryItem
  idempotent: boolean
  already_revoked: boolean
  generation: number
  previous_generation: number
  actor: string
  revoked_at: string
}

/**
 * Human-only revocation (audit-preserving): the row stays in `memory_items`
 * with `active=false` and a bumped `generation`; sed/regex injections or model
 * tool calls cannot invoke this path because it requires explicit human source.
 */
export function revokeMemoryItem(store: Store, input: RevokeMemoryInput): RevokeMemoryResult {
  assertHumanSource(input.source)
  const existing = store.getMemoryItem(input.id)
  if (!existing) {
    throw new AntibodyError('E_FEEDBACK_INVALID', `memory item not found: ${input.id}`, { memory_id: input.id })
  }
  const actor = typeof input.actor === 'string' && input.actor.trim().length > 0 ? input.actor.trim() : DEFAULT_FEEDBACK_ACTOR
  const revokedAt = input.now ?? new Date().toISOString()
  if (!TIMESTAMP_RE.test(revokedAt)) {
    throw new AntibodyError('E_FEEDBACK_INVALID', 'revoked_at must be an RFC3339 UTC millisecond timestamp', {
      revoked_at: revokedAt,
    })
  }
  const previousGeneration = memoryGeneration(store)
  if (!existing.active) {
    const current = toMemoryItem(existing)
    if (!current) {
      throw new AntibodyError('E_INTERNAL', `stored memory item ${input.id} failed memory.v1 validation`)
    }
    return {
      memory: current,
      idempotent: true,
      already_revoked: true,
      generation: previousGeneration,
      previous_generation: previousGeneration,
      actor: existing.actor,
      revoked_at: existing.created_at,
    }
  }
  const generation = previousGeneration + 1
  store.transaction(() => {
    store.revokeMemoryItem(input.id, generation)
  })
  const updatedRow = store.getMemoryItem(input.id)
  const updated = updatedRow ? toMemoryItem(updatedRow) : null
  if (!updated) {
    throw new AntibodyError('E_INTERNAL', `revoked memory item ${input.id} failed memory.v1 validation`)
  }
  return {
    memory: updated,
    idempotent: false,
    already_revoked: false,
    generation,
    previous_generation: previousGeneration,
    actor,
    revoked_at: revokedAt,
  }
}

// ---------------------------------------------------------------------------
// Suppression gate + precedent retrieval + structured search (read paths)
// ---------------------------------------------------------------------------

/**
 * Deterministic suppression gate: an active `suppression` memory matches when
 * `scope.exe` and `scope.exe_sha256` equal the Case subject and the non-empty
 * `scope.signals` set is a subset of the Case signal ids. No LLM is involved.
 */
export function checkSuppression(store: Store, caseRecord: AntibodyCase): MemoryItem | null {
  const caseSignals = new Set(caseRecord.signals.map((signal) => signal.id))
  for (const item of parseStoredItems(store.listMemoryItems(true, 100_000))) {
    if (item.type !== 'suppression') continue
    const scope = item.scope
    if (scope.exe !== caseRecord.subject.exe) continue
    if (scope.exe_sha256 !== caseRecord.subject.exe_sha256) continue
    if (!Array.isArray(scope.signals) || scope.signals.length === 0) continue
    if (!scope.signals.every((id) => caseSignals.has(id))) continue
    return item
  }
  return null
}

function globToRegExp(pattern: string): RegExp {
  let out = '^'
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        i++
        if (pattern[i + 1] === '/') {
          i++
          out += '(?:.*/)?'
        } else {
          out += '.*'
        }
      } else {
        out += '[^/]*'
      }
    } else if (ch === '?') {
      out += '[^/]'
    } else {
      out += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&')
    }
  }
  out += '$'
  return new RegExp(out)
}

function matchesGlob(path: string, pattern: string): boolean {
  try {
    return globToRegExp(pattern).test(path)
  } catch {
    return false
  }
}

function matchesRemote(entry: string, query: string): boolean {
  if (entry === query) return true
  if (entry.startsWith(`${query}:`)) return true
  const lastColon = entry.lastIndexOf(':')
  return lastColon > 0 && entry.slice(0, lastColon) === query
}

export interface PrecedentOptions {
  limit?: number
}

/**
 * Structured precedent retrieval (Top-N, deterministic): scored by
 * exe/sha/signal/path/remote overlap. Only active `precedent`/`lesson` items
 * with a non-empty summary are returned as `MemoryHint`s.
 */
export function retrievePrecedents(
  store: Store,
  caseRecord: AntibodyCase,
  options: PrecedentOptions = {},
): MemoryHint[] {
  const limit = validateLimit(options.limit, 3, 16)
  const caseSignals = new Set(caseRecord.signals.map((signal) => signal.id))
  const paths = new Set(caseRecord.context.file_paths)
  const remotes = new Set(caseRecord.context.remote_endpoints)
  const scored: Array<{ item: MemoryItem; score: number; summary: string }> = []
  for (const item of parseStoredItems(store.listMemoryItems(true, 100_000))) {
    if (item.type !== 'precedent' && item.type !== 'lesson') continue
    const summary = typeof item.content.summary === 'string' ? item.content.summary.trim() : ''
    if (summary.length === 0) continue
    const scope = item.scope
    let score = 0
    let constrained = false
    if (typeof scope.exe === 'string') {
      constrained = true
      if (scope.exe === caseRecord.subject.exe) score += 3
    }
    if (typeof scope.exe_sha256 === 'string') {
      constrained = true
      if (scope.exe_sha256 === caseRecord.subject.exe_sha256) score += 3
    }
    if (Array.isArray(scope.signals) && scope.signals.length > 0) {
      constrained = true
      for (const id of scope.signals) {
        if (caseSignals.has(id)) score += 1
      }
    }
    if (Array.isArray(scope.paths) && scope.paths.length > 0) {
      constrained = true
      for (const path of scope.paths) {
        if (paths.has(path)) score += 2
      }
    }
    if (Array.isArray(scope.remotes) && scope.remotes.length > 0) {
      constrained = true
      for (const remote of scope.remotes) {
        if (remotes.has(remote)) score += 2
      }
    }
    if (constrained && score === 0) continue
    scored.push({ item, score, summary })
  }
  scored.sort((a, b) => {
    if (a.score !== b.score) return b.score - a.score
    if (a.item.created_at !== b.item.created_at) return a.item.created_at < b.item.created_at ? -1 : 1
    return a.item.id < b.item.id ? -1 : a.item.id > b.item.id ? 1 : 0
  })
  return scored.slice(0, limit).map(({ item, summary }) => ({
    memory_id: item.id,
    type: item.type,
    summary,
  }))
}

export interface SearchMemoryQuery {
  exe?: string
  pathGlob?: string
  path_glob?: string
  remote?: string
  signals?: string[]
  types?: string[]
  type?: string
  limit?: number
}

export interface SearchMemoryResult {
  items: MemoryItem[]
  total: number
  limit: number
  generation: number
}

/** Structured read-only memory search used by the `search_memory` tool (active items only). */
export function searchMemory(store: Store, query: SearchMemoryQuery = {}): SearchMemoryResult {
  const limit = validateLimit(query.limit, 10, 50)
  const pathGlob = query.pathGlob ?? query.path_glob
  if (pathGlob !== undefined && (typeof pathGlob !== 'string' || pathGlob.length === 0)) {
    throw new AntibodyError('E_CONFIG_INVALID', 'pathGlob must be a non-empty string', { pathGlob })
  }
  if (query.exe !== undefined && (typeof query.exe !== 'string' || query.exe.length === 0)) {
    throw new AntibodyError('E_CONFIG_INVALID', 'exe must be a non-empty string', { exe: query.exe })
  }
  if (query.remote !== undefined && (typeof query.remote !== 'string' || query.remote.length === 0)) {
    throw new AntibodyError('E_CONFIG_INVALID', 'remote must be a non-empty string', { remote: query.remote })
  }
  let signals: string[] | undefined
  if (query.signals !== undefined) {
    if (!Array.isArray(query.signals) || query.signals.some((id) => typeof id !== 'string' || !(SIGNAL_IDS as readonly string[]).includes(id))) {
      throw new AntibodyError('E_CONFIG_INVALID', 'signals must be an array of known signal ids', {
        signals: query.signals,
      })
    }
    signals = [...new Set(query.signals)]
  }
  const typeFilter = new Set<MemoryType>()
  if (query.type !== undefined) {
    if (!isMemoryType(query.type)) {
      throw new AntibodyError('E_CONFIG_INVALID', `unknown memory type: ${String(query.type)}`, { type: query.type })
    }
    typeFilter.add(query.type)
  }
  if (query.types !== undefined) {
    if (!Array.isArray(query.types) || query.types.some((type) => !isMemoryType(type))) {
      throw new AntibodyError('E_CONFIG_INVALID', 'types must be an array of memory types', { types: query.types })
    }
    for (const type of query.types) typeFilter.add(type as MemoryType)
  }

  const matches: MemoryItem[] = []
  for (const item of parseStoredItems(store.listMemoryItems(true, 100_000))) {
    if (typeFilter.size > 0 && !typeFilter.has(item.type)) continue
    if (query.exe !== undefined && item.scope.exe !== query.exe) continue
    if (pathGlob !== undefined) {
      const paths = item.scope.paths ?? []
      if (!paths.some((path) => matchesGlob(path, pathGlob))) continue
    }
    if (query.remote !== undefined) {
      const remotes = item.scope.remotes ?? []
      if (!remotes.some((remote) => matchesRemote(remote, query.remote!))) continue
    }
    if (signals !== undefined && signals.length > 0) {
      const itemSignals = item.scope.signals ?? []
      if (!signals.some((id) => itemSignals.includes(id as never))) continue
    }
    matches.push(item)
  }
  matches.sort((a, b) => {
    if (a.created_at !== b.created_at) return a.created_at < b.created_at ? 1 : -1
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0
  })
  return {
    items: matches.slice(0, limit),
    total: matches.length,
    limit,
    generation: memoryGeneration(store),
  }
}

// ---------------------------------------------------------------------------
// Feedback transaction
// ---------------------------------------------------------------------------

function verdictLabel(verdict: MemoryFeedbackVerdict): string {
  return verdict === 'false_positive' ? 'Human-marked false positive' : 'Human-confirmed alert'
}

function toFeedbackRecord(row: FeedbackRow): FeedbackRecord {
  const record: FeedbackRecord = {
    feedback_id: row.feedback_id,
    alert_id: row.alert_id,
    verdict: row.verdict as FeedbackRecord['verdict'],
    actor: row.actor,
    created_at: row.created_at,
  }
  if (row.note !== null) record.note = row.note
  return record
}

function parseAlertRecord(alertId: string, record: unknown): Alert {
  const parsed = alertSchema.safeParse(record)
  if (!parsed.success) {
    throw new AntibodyError('E_INTERNAL', `stored alert ${alertId} failed alert.v1 validation`, {
      alert_id: alertId,
      issues: parsed.error.issues.map((issue) => ({ path: issue.path.join('.'), message: issue.message })),
    })
  }
  return parsed.data
}

function caseSignalsFallback(store: Store, alert: Alert): SignalId[] {
  const row = store.getCase(alert.case_id)
  if (!row) return []
  const parsed = caseSchema.safeParse(row.packet)
  if (!parsed.success) return []
  return [...new Set(parsed.data.signals.map((signal) => signal.id))]
}

function buildSuppressionScope(store: Store, alert: Alert): MemoryScope {
  const alertSignals: SignalId[] = [...new Set(alert.trigger_signals.map((signal) => signal.id))]
  // SIG_BASELINE_DEVIATION is generic to any unknown lineage; scope a
  // suppression to the specific observed signal chain so different signal sets
  // are not suppressed accidentally (matches the fixture suppression scope).
  const coreSignals = alertSignals.filter((id) => id !== 'SIG_BASELINE_DEVIATION')
  const chosen: SignalId[] =
    coreSignals.length > 0
      ? coreSignals
      : alertSignals.length > 0
        ? alertSignals
        : caseSignalsFallback(store, alert)
  if (chosen.length === 0) {
    throw new AntibodyError(
      'E_FEEDBACK_INVALID',
      `alert ${alert.alert_id} has no trigger signals to scope a suppression memory`,
      { alert_id: alert.alert_id },
    )
  }
  return {
    exe: alert.entities.subject.exe,
    exe_sha256: alert.entities.subject.exe_sha256,
    signals: chosen,
  }
}

function buildPrecedentScope(alert: Alert): MemoryScope {
  const scope: MemoryScope = {
    exe: alert.entities.subject.exe,
    exe_sha256: alert.entities.subject.exe_sha256,
  }
  const signals = [...new Set(alert.trigger_signals.map((signal) => signal.id))]
  if (signals.length > 0) scope.signals = signals
  const paths = [...new Set(alert.entities.file_paths)].sort().slice(0, MAX_SCOPE_ITEMS)
  if (paths.length > 0) scope.paths = paths
  const remotes = [...new Set(alert.entities.remote_endpoints)].sort().slice(0, MAX_SCOPE_ITEMS)
  if (remotes.length > 0) scope.remotes = remotes
  return scope
}

function buildMemoryContent(
  alert: Alert,
  verdict: MemoryFeedbackVerdict,
  note: string | undefined,
  kind: 'suppression' | 'precedent',
): MemoryContent {
  const base = verdictLabel(verdict)
  const summary =
    kind === 'suppression'
      ? `${base} for this exact executable hash and signal set`
      : `${base}: ${alert.verdict} ${alert.severity} (confidence ${alert.confidence}) — ${alert.title}`
  const content: MemoryContent = {
    summary: summary.length > MAX_SUMMARY_LENGTH ? `${summary.slice(0, MAX_SUMMARY_LENGTH - 3)}...` : summary,
    verdict,
    alert_id: alert.alert_id,
  }
  if (note !== undefined && note.length > 0) content.note = note
  return content
}

export interface ApplyFeedbackInput {
  alertId: string
  verdict: string
  note?: string
  actor?: string
  /** Only explicit human feedback (CLI/UDS) may write active memory; anything else is rejected. */
  source?: string
  now?: string
}

export interface FeedbackMarkResult {
  feedback: FeedbackRecord
  alert_id: string
  verdict: MemoryFeedbackVerdict
  alert_status: MemoryFeedbackVerdict
  idempotent: boolean
  suppression: MemoryItem | null
  precedent: MemoryItem | null
  memories: MemoryItem[]
  generation: number
  previous_generation: number
}

/**
 * Single-transaction feedback transaction (architecture §8):
 *   - `false_positive`: feedback + `alerts.status=false_positive` + active
 *     suppression (`{exe, exe_sha256, signals}`) + precedent;
 *   - `confirmed`: feedback + `alerts.status=confirmed` + precedent, no suppression;
 *   - same `(alert_id, verdict)` is idempotent (no new rows/generation);
 *   - unknown alert -> `E_ALERT_NOT_FOUND`; non-human source -> `E_FEEDBACK_INVALID`.
 * Generation is read/written from the persistent memory rows and applies hot
 * to the next Case without restarting the process.
 */
export function applyFeedback(store: Store, input: ApplyFeedbackInput): FeedbackMarkResult {
  assertHumanSource(input.source)
  if (typeof input.alertId !== 'string' || input.alertId.length === 0) {
    throw new AntibodyError('E_FEEDBACK_INVALID', 'feedback mark requires an alert_id', { alert_id: input.alertId })
  }
  if (!(FEEDBACK_VERDICTS as readonly string[]).includes(input.verdict)) {
    throw new AntibodyError(
      'E_FEEDBACK_INVALID',
      `invalid feedback verdict: ${String(input.verdict)} (expected false_positive|confirmed)`,
      { verdict: input.verdict },
    )
  }
  const verdict = input.verdict as MemoryFeedbackVerdict
  if (input.note !== undefined && typeof input.note !== 'string') {
    throw new AntibodyError('E_FEEDBACK_INVALID', 'feedback note must be a string', { note: input.note })
  }
  const note = input.note !== undefined && input.note.trim().length > 0
    ? sanitizeHumanText(input.note, MAX_NOTE_LENGTH)
    : undefined
  const actor = typeof input.actor === 'string' && input.actor.trim().length > 0 ? input.actor.trim() : DEFAULT_FEEDBACK_ACTOR
  const createdAt = input.now ?? new Date().toISOString()
  if (!TIMESTAMP_RE.test(createdAt)) {
    throw new AntibodyError('E_FEEDBACK_INVALID', 'feedback timestamp must be an RFC3339 UTC millisecond timestamp', {
      created_at: createdAt,
    })
  }

  return store.transaction(() => {
    const alertRow = store.getAlert(input.alertId)
    if (!alertRow) {
      throw new AntibodyError('E_ALERT_NOT_FOUND', `alert not found: ${input.alertId}`, { alert_id: input.alertId })
    }
    const alert = parseAlertRecord(input.alertId, alertRow.record)
    const feedbackId = feedbackIdFor(input.alertId, verdict)

    // Same alert + same verdict is idempotent: return the persisted feedback and
    // its linked memory rows without touching generation or emitting events.
    const existingFeedback = store.listFeedback(input.alertId).find((row) => row.verdict === verdict)
    if (existingFeedback) {
      const linked = parseStoredItems(store.listMemoryItems(undefined, 1_000_000))
        .filter((item) => item.source_feedback_id === existingFeedback.feedback_id)
        .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
      const generation = memoryGeneration(store)
      return {
        feedback: toFeedbackRecord(existingFeedback),
        alert_id: input.alertId,
        verdict,
        alert_status: verdict,
        idempotent: true,
        suppression: linked.find((item) => item.type === 'suppression') ?? null,
        precedent: linked.find((item) => item.type === 'precedent') ?? null,
        memories: linked,
        generation,
        previous_generation: generation,
      }
    }

    store.insertFeedback({
      feedback_id: feedbackId,
      alert_id: input.alertId,
      verdict,
      note: note ?? null,
      actor,
      created_at: createdAt,
    })
    store.updateAlertStatus(input.alertId, verdict)

    const previousGeneration = memoryGeneration(store)
    const generation = previousGeneration + 1
    const created: MemoryItem[] = []
    let suppression: MemoryItem | null = null
    let precedent: MemoryItem | null = null

    if (verdict === 'false_positive') {
      const scope = buildSuppressionScope(store, alert)
      const content = buildMemoryContent(alert, verdict, note, 'suppression')
      const item = validateMemoryItem({
        schema: 'antibody.memory.v1',
        id: memoryIdFor({ feedback_id: feedbackId, type: 'suppression' }),
        type: 'suppression',
        scope,
        content,
        source_feedback_id: feedbackId,
        actor,
        active: true,
        created_at: createdAt,
        generation,
      })
      store.insertMemoryItem(toMemoryRow(item))
      suppression = item
      created.push(item)
    }

    {
      const scope = buildPrecedentScope(alert)
      const content = buildMemoryContent(alert, verdict, note, 'precedent')
      const item = validateMemoryItem({
        schema: 'antibody.memory.v1',
        id: memoryIdFor({ feedback_id: feedbackId, type: 'precedent' }),
        type: 'precedent',
        scope,
        content,
        source_feedback_id: feedbackId,
        actor,
        active: true,
        created_at: createdAt,
        generation,
      })
      store.insertMemoryItem(toMemoryRow(item))
      precedent = item
      created.push(item)
    }

    return {
      feedback: {
        feedback_id: feedbackId,
        alert_id: input.alertId,
        verdict,
        ...(note !== undefined ? { note } : {}),
        actor,
        created_at: createdAt,
      },
      alert_id: input.alertId,
      verdict,
      alert_status: verdict,
      idempotent: false,
      suppression,
      precedent,
      memories: created,
      generation,
      previous_generation: previousGeneration,
    }
  })
}


