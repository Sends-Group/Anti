import { Service, type Context } from 'cordis'

declare module 'cordis' {
  interface Context {
    control: ControlService
  }
}

/**
 * `ctx.control` service skeleton (architecture §3.2 / §4.4). UDS control plane
 * (0700 directory / 0600 socket, NDJSON `antibody.control.v1`), status
 * aggregation, doctor --strict and CLI wiring land in N9.
 */
export class ControlService extends Service {
  static inject = ['policy', 'store']

  constructor(ctx: Context) {
    super(ctx, 'control')
  }
}

export default ControlService
