import { Service, type Context } from 'cordis'
import { FIXED_TOOL_ALLOWLIST } from '@antibody/core'

declare module 'cordis' {
  interface Context {
    tools: ToolsService
  }
}

/**
 * `ctx.tools` service skeleton (architecture §3.2 / §5.2). Tool registration,
 * model-facing schemas, `tools_version` fingerprinting and the
 * pre-execute/execute/post-execute waterfall pipeline land in N5. The fixed
 * allowlist itself is frozen in `@antibody/core`.
 */
export class ToolsService extends Service {
  static inject = ['store', 'cases']

  constructor(ctx: Context) {
    super(ctx, 'tools')
  }

  allowlist(): readonly string[] {
    return FIXED_TOOL_ALLOWLIST
  }

  registered(): string[] {
    return []
  }
}

export default ToolsService
