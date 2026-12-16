import { Service, type Context } from 'cordis'
import type { SourceHealth } from '@antibody/core'

declare module 'cordis' {
  interface Context {
    sources: SourcesService
  }
}

/**
 * `ctx.sources` service skeleton (architecture §3.2 / §6.1). EventSource seam
 * types live in `@antibody/core`; N2 wires `source-replay`, Normalizer and
 * TraceWriter, N10 wires `source-live` and the Linux collector sidecar.
 */
export class SourcesService extends Service {
  static inject = ['store', 'policy']

  constructor(ctx: Context) {
    super(ctx, 'sources')
  }

  listHealth(): SourceHealth[] {
    return []
  }
}

export default SourcesService
