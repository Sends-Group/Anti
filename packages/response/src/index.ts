import { Service, type Context } from 'cordis'

declare module 'cordis' {
  interface Context {
    response: ResponseService
  }
}

/**
 * `ctx.response` service skeleton (architecture §3.2 / §7). Alert generation,
 * `response/request` policy arbitration, DryRun/Notify/OsExecutor/Simulated
 * executors and OS guardrails land in N7.
 */
export class ResponseService extends Service {
  static inject = ['store', 'policy', 'memory']

  constructor(ctx: Context) {
    super(ctx, 'response')
  }
}

export default ResponseService
