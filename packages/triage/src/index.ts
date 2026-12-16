import { Service, type Context } from 'cordis'

declare module 'cordis' {
  interface Context {
    triage: TriageService
  }
}

/**
 * `ctx.triage` service skeleton (architecture §3.2 / §5.3). The persistent
 * triage queue worker, prompt/collect assembly, bounded agent loop, verdict
 * validation and degraded fallback land in N6.
 */
export class TriageService extends Service {
  static inject = ['llm', 'tools', 'store', 'cases', 'policy', 'memory']

  constructor(ctx: Context) {
    super(ctx, 'triage')
  }
}

export default TriageService
