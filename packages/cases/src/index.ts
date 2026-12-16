import { Service, type Context } from 'cordis'

declare module 'cordis' {
  interface Context {
    cases: CasesService
  }
}

/**
 * `ctx.cases` service skeleton (architecture §3.2 / §6.3). Process-correlation
 * table, attention signals, baseline learn/activate and deterministic case
 * windowing land in N3.
 */
export class CasesService extends Service {
  static inject = ['store', 'policy']

  constructor(ctx: Context) {
    super(ctx, 'cases')
  }

  pendingCount(): number {
    return 0
  }
}

export default CasesService
