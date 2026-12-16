import { Service, type Context } from 'cordis'

declare module 'cordis' {
  interface Context {
    memory: MemoryService
  }
}

/**
 * `ctx.memory` service skeleton (architecture §3.2 / §8). memory_items CRUD,
 * feedback transactions, the suppression gate and precedent retrieval land in N8.
 * Only explicit human feedback may write active memory items.
 */
export class MemoryService extends Service {
  static inject = ['store']

  constructor(ctx: Context) {
    super(ctx, 'memory')
  }
}

export default MemoryService
