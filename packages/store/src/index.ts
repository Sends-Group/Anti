import { Service, type Context } from 'cordis'

declare module 'cordis' {
  interface Context {
    store: StoreService
  }
}

/**
 * `ctx.store` seam (architecture §3.2). N1 ships a lifecycle-only skeleton; N2
 * replaces the implementation with the single-writer SQLite driver while keeping
 * this service key, config contract and Cordis dependency position.
 */
export class StoreService extends Service {
  constructor(ctx: Context) {
    super(ctx, 'store')
  }

  describe(): { driver: string; ready: boolean } {
    return { driver: 'skeleton', ready: false }
  }
}

export default StoreService
