import { Service, type Context } from 'cordis'
import type { LlmAdapter } from '@antibody/core'

declare module 'cordis' {
  interface Context {
    llm: LlmService
  }
}

/**
 * `ctx.llm` service skeleton (architecture §3.2 / §5.1). A single active adapter
 * is resolved from policy seams: `openai-compatible` (live / explicit replay),
 * `cassette` or `scripted` test doubles. Adapter implementations land in N4 and
 * are installed as reversible Cordis effects.
 */
export class LlmService extends Service {
  static inject = ['policy']

  constructor(ctx: Context) {
    super(ctx, 'llm')
  }

  activeAdapter(): LlmAdapter | null {
    return null
  }
}

export default LlmService
