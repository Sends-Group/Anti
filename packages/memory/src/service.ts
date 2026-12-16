import { Service, type Context } from 'cordis'
import { MEMORY_TYPES, SIGNAL_IDS } from '@antibody/core'
import type { AntibodyCase, FeedbackRecord, MemoryHint, MemoryItem, MemoryType } from '@antibody/core'
import type {} from '@antibody/store'
import type {} from '@antibody/tools'
import { markStableToolDefinition, type ToolDefinition } from '@antibody/tools'
import {
  applyFeedback,
  checkSuppression,
  createMemoryItem,
  getMemoryItemById,
  listMemoryItems,
  memoryGeneration,
  retrievePrecedents,
  revokeMemoryItem,
  searchMemory,
  type ApplyFeedbackInput,
  type CreateMemoryInput,
  type CreateMemoryResult,
  type FeedbackMarkResult,
  type MemoryListOptions,
  type MemoryListResult,
  type RevokeMemoryInput,
  type RevokeMemoryResult,
  type SearchMemoryQuery,
  type SearchMemoryResult,
} from './operations.js'

declare module 'cordis' {
  interface Context {
    memory: MemoryService
  }
}

export interface MemoryServiceStatus {
  items: number
  suppressions: number
  precedents: number
  generation: number
}

type FeedbackInput = Omit<ApplyFeedbackInput, 'source'> & { source?: string }

function stringArg(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined
}

function signalArrayArg(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined
  const out = value.filter((item): item is string => typeof item === 'string')
  return out
}

function searchMemoryTool(service: MemoryService): ToolDefinition {
  return {
    name: 'search_memory',
    version: 'v1',
    description:
      'Search active human-authored long-term memory items (suppression, allowlist, precedent, lesson) by exe, pathGlob, remote, signals and type. Returns memory ids and summaries that can be cited as evidence_refs {kind:"memory"}. Read-only; never writes or modifies memory.',
    readOnly: true,
    parameters: {
      type: 'object',
      properties: {
        exe: { type: 'string', minLength: 1, maxLength: 1024 },
        pathGlob: { type: 'string', minLength: 1, maxLength: 512 },
        path_glob: { type: 'string', minLength: 1, maxLength: 512 },
        remote: { type: 'string', minLength: 1, maxLength: 256 },
        signals: {
          type: 'array',
          items: { type: 'string', enum: [...SIGNAL_IDS] },
          maxItems: SIGNAL_IDS.length,
        },
        types: {
          type: 'array',
          items: { type: 'string', enum: [...MEMORY_TYPES] },
          maxItems: MEMORY_TYPES.length,
        },
        type: { type: 'string', enum: [...MEMORY_TYPES] },
        limit: { type: 'integer', minimum: 1, maximum: 50 },
      },
      additionalProperties: false,
    },
    execute(args) {
      const query: SearchMemoryQuery = {}
      const exe = stringArg(args.exe)
      if (exe !== undefined) query.exe = exe
      const pathGlob = stringArg(args.pathGlob) ?? stringArg(args.path_glob)
      if (pathGlob !== undefined) query.pathGlob = pathGlob
      const remote = stringArg(args.remote)
      if (remote !== undefined) query.remote = remote
      const signals = signalArrayArg(args.signals)
      if (signals !== undefined) query.signals = signals
      const types = signalArrayArg(args.types)
      if (types !== undefined) query.types = types
      const type = stringArg(args.type)
      if (type !== undefined) query.type = type
      if (typeof args.limit === 'number') query.limit = args.limit

      const result = service.searchMemory(query)
      return {
        memories: result.items.map((item) => ({
          id: item.id,
          memory_id: item.id,
          type: item.type,
          summary: item.content.summary,
          ...(item.content.note !== undefined ? { note: item.content.note } : {}),
          ...(item.content.verdict !== undefined ? { verdict: item.content.verdict } : {}),
          scope: item.scope,
          active: item.active,
          created_at: item.created_at,
          generation: item.generation,
          source_feedback_id: item.source_feedback_id,
          actor: item.actor,
        })),
        count: result.items.length,
        total: result.total,
        limit: result.limit,
        generation: result.generation,
      }
    },
  }
}

/**
 * `ctx.memory` service (architecture §3.2 / §8, N8):
 *   - `memory_items` CRUD over ctx.store (memory.v1 validation; only explicit
 *     human feedback/CLI/UDS call sites may write active items; revocation is
 *     audit-preserving and bumps generation);
 *   - `feedback mark` transaction (`applyFeedback`) emitting `feedback/recorded`
 *     and `memory/updated` for hot effect without restart;
 *   - deterministic `checkSuppression` gate (no LLM) and `retrievePrecedents`
 *     Top-N hints for prompt/collect;
 *   - registers the fixed read-only `search_memory` tool through ctx.effect so
 *     fiber disposal removes it and restores `tools_version`.
 */
export class MemoryService extends Service {
  static inject = ['store', 'tools']

  constructor(ctx: Context) {
    super(ctx, 'memory')
    ctx.effect(() => {
      const definition = searchMemoryTool(this)
      markStableToolDefinition(definition)
      const dispose = ctx.tools.registerTool(definition)
      return () => {
        dispose()
      }
    }, 'memory-search-tool')
  }

  list(options: MemoryListOptions = {}): MemoryListResult {
    return listMemoryItems(this.ctx.store, options)
  }

  get(id: string): MemoryItem | null {
    return getMemoryItemById(this.ctx.store, id)
  }

  generation(): number {
    return memoryGeneration(this.ctx.store)
  }

  status(): MemoryServiceStatus {
    const allActive = listMemoryItems(this.ctx.store, { active: true, limit: 1000 })
    return {
      items: allActive.total,
      suppressions: allActive.items.filter((item) => item.type === 'suppression').length,
      precedents: allActive.items.filter((item) => item.type === 'precedent').length,
      generation: allActive.generation,
    }
  }

  /** Deterministic suppression gate invoked by triage before any LLM call. */
  checkSuppression(caseRecord: AntibodyCase): MemoryItem | null {
    return checkSuppression(this.ctx.store, caseRecord)
  }

  /** Structured precedent hints injected into prompt/collect (`memory_hints`). */
  retrievePrecedents(caseRecord: AntibodyCase, options: { limit?: number } = {}): MemoryHint[] {
    return retrievePrecedents(this.ctx.store, caseRecord, options)
  }

  /** Read-only structured memory search backing the `search_memory` tool. */
  searchMemory(query: SearchMemoryQuery = {}): SearchMemoryResult {
    return searchMemory(this.ctx.store, query)
  }

  createMemory(input: CreateMemoryInput): CreateMemoryResult {
    const result = createMemoryItem(this.ctx.store, input)
    this.emitMemoryUpdated(result.memory)
    return result
  }

  revokeMemory(input: RevokeMemoryInput): RevokeMemoryResult {
    const result = revokeMemoryItem(this.ctx.store, input)
    if (!result.idempotent) this.emitMemoryUpdated(result.memory)
    return result
  }

  /**
   * Apply `feedback mark <alert_id> --verdict false_positive|confirmed` in one
   * transaction. Emits `memory/updated` per created item and `feedback/recorded`
   * on first application; idempotent repeats emit nothing and keep generation.
   */
  async recordFeedback(input: FeedbackInput): Promise<FeedbackMarkResult> {
    const result = applyFeedback(this.ctx.store, input)
    if (!result.idempotent) {
      for (const item of result.memories) this.emitMemoryUpdated(item)
      const feedback: FeedbackRecord = result.feedback
      await this.ctx.parallel('feedback/recorded', feedback)
    }
    return result
  }

  private emitMemoryUpdated(item: MemoryItem): void {
    this.ctx.emit('memory/updated', {
      generation: item.generation,
      memory_id: item.id,
      type: item.type as MemoryType,
      active: item.active,
    })
  }
}

export default MemoryService
