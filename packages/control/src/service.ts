import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { Service, type Context } from 'cordis'
import {
  AntibodyError,
  MEMORY_TYPES,
  isProfileName,
  redactText,
  statusSchema,
  type ControlRequest,
  type PolicySnapshot,
  type StatusReport,
} from '@antibody/core'
import { resolveDataDir } from '@antibody/store'
import { listAvailablePrompts } from '@antibody/policy'
import type {} from '@antibody/cases'
import type {} from '@antibody/llm'
import type {} from '@antibody/memory'
import type {} from '@antibody/tools'
import type {} from '@antibody/triage'
import type {} from '@antibody/response'
import { listAnalyses, getAnalysis } from './analyses.js'
import { listEvents, getEvent } from './events.js'
import { listCases, getCase } from './cases.js'
import { listAlerts, showAlert, exportAlerts } from './alerts.js'
import {
  buildDoctorFromStatus,
  collectStatusReport,
  offlineConfigEvents,
  type DoctorResult,
} from './status.js'
import { ControlUdsServer, agentHealthPath, agentSocketPath, writeJsonAtomic, type ControlHandlerOutput } from './uds.js'

declare module 'cordis' {
  interface Context {
    control: ControlService
  }
}

type AgentState = StatusReport['agent']['state']

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function strArg(args: Record<string, unknown>, ...keys: string[]): string | undefined {
  for (const key of keys) {
    const value = args[key]
    if (typeof value === 'string' && value.length > 0) return value
  }
  return undefined
}

function requireStr(args: Record<string, unknown>, ...keys: string[]): string {
  const value = strArg(args, ...keys)
  if (value === undefined) {
    throw new AntibodyError('E_CONFIG_INVALID', `missing required argument: ${keys[0]}`, { keys })
  }
  return value
}

function numArg(args: Record<string, unknown>, ...keys: string[]): number | undefined {
  for (const key of keys) {
    const value = args[key]
    if (typeof value === 'number' && Number.isFinite(value)) return value
    if (typeof value === 'string' && /^-?\d+$/.test(value.trim())) return Number.parseInt(value, 10)
  }
  return undefined
}

function boolArg(args: Record<string, unknown>, ...keys: string[]): boolean | undefined {
  for (const key of keys) {
    const value = args[key]
    if (typeof value === 'boolean') return value
    if (value === 'true') return true
    if (value === 'false') return false
  }
  return undefined
}

/**
 * `ctx.control` service (architecture §3.2 / §4.4 / §6.4, N9):
 *   - resident runtime lifecycle (`agent run`): UDS server, `agent/ready` /
 *     `agent/stopping`, atomic `health.json`, graceful stop;
 *   - `antibody.control.v1` NDJSON command dispatch (status/doctor/mode/
 *     response-mode/policy/config reload/reads/feedback/memory/baseline/
 *     model check/agent shutdown);
 *   - `status/collect` waterfall aggregation into a schema-valid
 *     `antibody.status.v1` report.
 *
 * The local socket lives at `<data_dir>/run/agent.sock` with run dir 0700 and
 * socket 0600. Read-only commands work without an agent by reading the DB /
 * `health.json`; write commands require the agent (`E_NO_AGENT` otherwise).
 */
export class ControlService extends Service {
  static inject = ['policy', 'store', 'sources', 'cases', 'llm', 'tools', 'memory', 'triage']

  readonly dataDir: string
  readonly socketPath: string
  readonly healthPath: string

  private agentState: AgentState = 'stopped'
  private agentPid: number | null = null
  private server: ControlUdsServer | null = null
  private running = false
  private disposed = false
  private healthChain: Promise<void> = Promise.resolve()
  private shutdownHandler: (() => void) | undefined
  private lastRuntimeError: string | null = null

  constructor(ctx: Context) {
    super(ctx, 'control')
    const policy = ctx.policy.get()
    this.dataDir = resolveDataDir(policy?.data_dir)
    this.socketPath = agentSocketPath(this.dataDir)
    this.healthPath = agentHealthPath(this.dataDir)

    ctx.effect(() => {
      const offs = [
        ctx.on('policy/updated', () => this.scheduleHealthWrite()),
        ctx.on('memory/updated', () => this.scheduleHealthWrite()),
        ctx.on('feedback/recorded', () => this.scheduleHealthWrite()),
        ctx.on('verdict/created', () => this.scheduleHealthWrite()),
        ctx.on('response/executed', () => this.scheduleHealthWrite()),
        ctx.on('llm/post-response', () => this.scheduleHealthWrite()),
      ]
      return async () => {
        const wasActive = this.agentState === 'running' || this.agentState === 'stopping' || this.agentState === 'starting'
        this.disposed = true
        this.running = false
        for (const off of offs) off()
        const server = this.server
        this.server = null
        if (server) await server.stop().catch(() => undefined)
        this.agentState = 'stopped'
        this.agentPid = null
        if (wasActive) {
          // Direct context disposal while running still leaves a stopped health snapshot.
          await this.writeHealthNow().catch(() => undefined)
        }
      }
    }, 'control-runtime')
  }

  /** Record a resident-runtime failure (e.g. live ingest loop rejection) visibly in status/doctor. */
  noteRuntimeError(error: unknown): void {
    const message = error instanceof Error ? error.message : String(error)
    const clean = redactText(message).slice(0, 500)
    this.lastRuntimeError = clean.length > 0 ? clean : 'unknown runtime error'
    this.scheduleHealthWrite()
  }

  getLastRuntimeError(): string | null {
    return this.lastRuntimeError
  }

  getState(): AgentState {
    return this.agentState
  }

  getPid(): number | null {
    return this.agentState === 'stopped' ? null : this.agentPid
  }

  setShutdownHandler(handler: (() => void) | undefined): void {
    this.shutdownHandler = handler
  }

  private policySnapshot(): PolicySnapshot {
    const policy = this.ctx.policy.get()
    if (!policy) throw new AntibodyError('E_POLICY_INVALID', 'policy snapshot is unavailable')
    return policy
  }

  private scheduleHealthWrite(): void {
    if (!this.running || this.disposed) return
    this.healthChain = this.healthChain.then(() => this.writeHealthNow()).catch(() => undefined)
  }

  private async writeHealthNow(): Promise<void> {
    const status = await this.collectStatus()
    const checked = statusSchema.safeParse(status)
    const payload = checked.success ? checked.data : status
    try {
      mkdirSync(this.dataDir, { recursive: true, mode: 0o700 })
      writeJsonAtomic(this.healthPath, payload, 0o600)
    } catch {
      // Health snapshot write failures never crash the agent; status via UDS stays authoritative.
    }
  }

  /** Persist the current status snapshot atomically to `<data_dir>/health.json`. */
  async writeHealth(): Promise<void> {
    await this.healthChain.catch(() => undefined)
    await this.writeHealthNow()
  }

  /** Aggregate `antibody.status.v1` through the `status/collect` waterfall. */
  async collectStatus(): Promise<StatusReport> {
    return collectStatusReport(this.ctx, { state: this.agentState, pid: this.agentPid })
  }

  /** Start the UDS control plane and mark the agent running (emits `agent/ready`). */
  async start(): Promise<StatusReport> {
    if (this.disposed) throw new AntibodyError('E_INTERNAL', 'control service is disposed')
    if (this.server) return this.collectStatus()
    const server = new ControlUdsServer({
      socketPath: this.socketPath,
      handler: (request) => this.handleRequest(request),
    })
    this.server = server
    this.agentState = 'starting'
    try {
      await server.start()
    } catch (error) {
      this.server = null
      this.agentState = 'stopped'
      this.agentPid = null
      throw error
    }
    this.agentPid = process.pid
    this.agentState = 'running'
    this.running = true
    await this.writeHealthNow()
    this.ctx.emit('agent/ready')
    return this.collectStatus()
  }

  /** Enter graceful stopping: visible state, health snapshot, `agent/stopping`. */
  async beginStop(): Promise<void> {
    if (this.agentState === 'stopping' || this.agentState === 'stopped') return
    this.agentState = 'stopping'
    await this.writeHealthNow().catch(() => undefined)
    this.ctx.emit('agent/stopping')
  }

  /** Close the UDS server and remove the socket (no more commands accepted). */
  async closeTransport(): Promise<void> {
    this.running = false
    const server = this.server
    this.server = null
    if (server) await server.stop().catch(() => undefined)
  }

  /** Mark stopped and write the final stopped status snapshot. */
  async finalizeStopped(): Promise<void> {
    this.agentState = 'stopped'
    this.agentPid = null
    await this.healthChain.catch(() => undefined)
    await this.writeHealthNow().catch(() => undefined)
  }

  /** Convenience full stop (without disposing the Cordis context). */
  async stop(): Promise<void> {
    await this.beginStop()
    await this.closeTransport()
    await this.finalizeStopped()
  }

  /** Full doctor report from the live status (used by CLI `doctor` via UDS). */
  async doctor(): Promise<DoctorResult> {
    return buildDoctorFromStatus(await this.collectStatus())
  }

  private requestShutdown(): void {
    if (this.shutdownHandler) {
      this.shutdownHandler()
      return
    }
    void this.stop()
  }

  private async handleRequest(request: ControlRequest): Promise<ControlHandlerOutput> {
    const result = await this.execute(request.op, request.args ?? {})
    return result
  }

  private async execute(opRaw: string, args: Record<string, unknown>): Promise<ControlHandlerOutput> {
    const op = opRaw.trim().toLowerCase()
    switch (op) {
      case 'status.get':
      case 'status':
      case 'agent.status':
      case 'status.collect':
        return { data: await this.collectStatus() }

      case 'doctor':
      case 'doctor.get':
        return { data: await this.doctor() }

      case 'mode.get': {
        const policy = this.policySnapshot()
        return { data: { mode: policy.mode } }
      }

      case 'mode.set': {
        const mode = requireStr(args, 'mode', 'value')
        const result = this.ctx.policy.setMode(mode)
        return {
          data: {
            mode: result.policy.mode,
            response_mode: result.policy.response_mode,
            generation: result.generation,
            config_generation: result.config_generation,
            prompt_version: result.prompt_version,
            tools_version: result.tools_version,
            policy: result.policy,
          },
        }
      }

      case 'response-mode.get':
      case 'response_mode.get': {
        const policy = this.policySnapshot()
        return {
          data: {
            response_mode: policy.response_mode,
            mode: policy.mode,
            block: policy.block,
          },
        }
      }

      case 'response-mode.set':
      case 'response_mode.set': {
        const responseMode = requireStr(args, 'response_mode', 'responseMode', 'value')
        const confirm = boolArg(args, 'confirm', 'confirm_block', 'confirmBlock') === true
        const result = this.ctx.policy.setResponseMode(responseMode, { confirm })
        return {
          data: {
            response_mode: result.policy.response_mode,
            mode: result.policy.mode,
            block: result.policy.block,
            generation: result.generation,
            config_generation: result.config_generation,
            prompt_version: result.prompt_version,
            tools_version: result.tools_version,
            policy: result.policy,
          },
        }
      }

      case 'policy.get': {
        const policy = this.policySnapshot()
        return {
          data: {
            policy,
            generation: this.ctx.policy.generationNumber(),
            config_generation: this.ctx.policy.configGenerationNumber(),
            last_error: this.ctx.policy.getLastError(),
          },
        }
      }

      case 'policy.set': {
        let patch: Record<string, unknown>
        if (isRecord(args.patch)) patch = { ...args.patch }
        else if (isRecord(args.policy)) patch = { ...args.policy }
        else {
          patch = { ...args }
          for (const key of ['confirm', 'confirm_block', 'confirmBlock']) delete patch[key]
        }
        const confirm = boolArg(args, 'confirm', 'confirm_block', 'confirmBlock') === true
        if (Object.keys(patch).length === 0) {
          throw new AntibodyError('E_CONFIG_INVALID', 'policy set requires a patch object or fields')
        }
        const result = this.ctx.policy.setPolicy(patch, { confirm })
        return {
          data: {
            policy: result.policy,
            mode: result.policy.mode,
            response_mode: result.policy.response_mode,
            generation: result.generation,
            config_generation: result.config_generation,
            prompt_version: result.prompt_version,
            tools_version: result.tools_version,
            last_error: this.ctx.policy.getLastError(),
          },
        }
      }

      case 'config.reload': {
        const result = this.ctx.policy.reloadConfig()
        return {
          data: {
            generation: result.generation,
            config_generation: result.config_generation,
            prompt_version: result.prompt_version,
            tools_version: result.tools_version,
            mode: result.policy.mode,
            response_mode: result.policy.response_mode,
            policy: result.policy,
            config_event: result.config_event,
          },
        }
      }

      case 'config.events.list':
      case 'config.events': {
        const limitRaw = numArg(args, 'limit')
        const limit = limitRaw ?? 100
        if (!Number.isInteger(limit) || limit < 1 || limit > 1000) {
          throw new AntibodyError('E_CONFIG_INVALID', 'limit must be an integer between 1 and 1000', { limit })
        }
        const events = this.ctx.store.listConfigEvents(limit)
        return { data: { events, total: events.length, limit, data_dir: this.dataDir } }
      }

      case 'prompt.list':
      case 'prompts.list':
      case 'prompt':
      case 'prompts': {
        const policy = this.policySnapshot()
        return {
          data: {
            prompts: listAvailablePrompts(this.dataDir),
            prompt_version: policy.prompt_version,
            data_dir: this.dataDir,
          },
        }
      }

      case 'tools.list':
      case 'tools.get':
      case 'tools': {
        const policy = this.policySnapshot()
        return {
          data: {
            tools: this.ctx.tools.describeTools(),
            tools_version: this.ctx.tools.toolsVersion(),
            prompt_version: policy.prompt_version,
            data_dir: this.dataDir,
          },
        }
      }

      case 'cases.list':
      case 'cases': {
        const status = strArg(args, 'status')
        const limit = numArg(args, 'limit')
        const result = listCases({
          dataDir: this.dataDir,
          ...(status !== undefined ? { status } : {}),
          ...(limit !== undefined ? { limit } : {}),
        })
        return { data: result }
      }

      case 'cases.show': {
        const caseId = requireStr(args, 'case_id', 'caseId', 'id')
        const found = getCase(caseId, this.dataDir)
        if (!found) {
          throw new AntibodyError('E_CONFIG_INVALID', `case not found: ${caseId}`, { case_id: caseId })
        }
        return { data: { case: found, data_dir: this.dataDir } }
      }

      case 'analyses.list':
      case 'analyses': {
        const caseId = strArg(args, 'case_id', 'caseId')
        const limit = numArg(args, 'limit')
        return {
          data: listAnalyses({
            dataDir: this.dataDir,
            ...(caseId !== undefined ? { caseId } : {}),
            ...(limit !== undefined ? { limit } : {}),
          }),
        }
      }

      case 'analyses.show': {
        const analysisId = requireStr(args, 'analysis_id', 'analysisId', 'id')
        return { data: getAnalysis(analysisId, this.dataDir) }
      }

      case 'alerts.list':
      case 'alerts': {
        const origin = strArg(args, 'origin')
        const caseId = strArg(args, 'case_id', 'caseId')
        const limit = numArg(args, 'limit')
        return {
          data: listAlerts({
            dataDir: this.dataDir,
            ...(origin !== undefined ? { origin } : {}),
            ...(caseId !== undefined ? { caseId } : {}),
            ...(limit !== undefined ? { limit } : {}),
          }),
        }
      }

      case 'alerts.show': {
        const alertId = requireStr(args, 'alert_id', 'alertId', 'id')
        return { data: showAlert(alertId, this.dataDir) }
      }

      case 'alerts.export': {
        const origin = strArg(args, 'origin')
        const caseId = strArg(args, 'case_id', 'caseId')
        const output = strArg(args, 'output')
        return {
          data: exportAlerts({
            dataDir: this.dataDir,
            ...(origin !== undefined ? { origin } : {}),
            ...(caseId !== undefined ? { caseId } : {}),
            ...(output !== undefined ? { output } : {}),
          }),
        }
      }

      case 'events.list':
      case 'events': {
        const pid = numArg(args, 'pid')
        const limit = numArg(args, 'limit')
        const offset = numArg(args, 'offset')
        const eventId = strArg(args, 'event_id', 'eventId')
        const traceId = strArg(args, 'trace_id', 'traceId')
        const kind = strArg(args, 'kind')
        const source = strArg(args, 'source')
        const from = strArg(args, 'from')
        const to = strArg(args, 'to')
        const order = strArg(args, 'order')
        return {
          data: listEvents({
            dataDir: this.dataDir,
            ...(eventId !== undefined ? { event_id: eventId } : {}),
            ...(traceId !== undefined ? { trace_id: traceId } : {}),
            ...(kind !== undefined ? { kind } : {}),
            ...(pid !== undefined ? { pid } : {}),
            ...(source !== undefined ? { source } : {}),
            ...(from !== undefined ? { from } : {}),
            ...(to !== undefined ? { to } : {}),
            ...(order !== undefined ? { order } : {}),
            ...(limit !== undefined ? { limit } : {}),
            ...(offset !== undefined ? { offset } : {}),
          }),
        }
      }

      case 'events.show': {
        const eventId = requireStr(args, 'event_id', 'eventId', 'id')
        const event = getEvent(eventId, this.dataDir)
        if (!event) {
          throw new AntibodyError('E_TRACE_NOT_FOUND', `event not found: ${eventId}`, { event_id: eventId })
        }
        return { data: { event } }
      }

      case 'feedback.mark': {
        const alertId = requireStr(args, 'alert_id', 'alertId')
        const verdict = requireStr(args, 'verdict')
        const note = strArg(args, 'note')
        const actor = strArg(args, 'actor')
        const result = await this.ctx.memory.recordFeedback({
          alertId,
          verdict,
          source: 'human',
          ...(note !== undefined ? { note } : {}),
          ...(actor !== undefined ? { actor } : {}),
        })
        return { data: { ...result, data_dir: this.dataDir } }
      }

      case 'memory.list':
      case 'memory': {
        const typeRaw = strArg(args, 'type')
        if (typeRaw !== undefined && !(MEMORY_TYPES as readonly string[]).includes(typeRaw)) {
          throw new AntibodyError(
            'E_CONFIG_INVALID',
            `unknown memory type: ${typeRaw} (expected ${MEMORY_TYPES.join('|')})`,
            { type: typeRaw },
          )
        }
        const type = typeRaw as (typeof MEMORY_TYPES)[number] | undefined
        const active = boolArg(args, 'active')
        const limit = numArg(args, 'limit')
        const result = this.ctx.memory.list({
          ...(type !== undefined ? { type } : {}),
          ...(active !== undefined ? { active } : {}),
          ...(limit !== undefined ? { limit } : {}),
        })
        const effectiveLimit = limit ?? 200
        return { data: { ...result, limit: effectiveLimit, data_dir: this.dataDir } }
      }

      case 'memory.revoke': {
        const memoryId = requireStr(args, 'memory_id', 'memoryId', 'id')
        const actor = strArg(args, 'actor')
        const result = this.ctx.memory.revokeMemory({
          id: memoryId,
          source: 'human',
          ...(actor !== undefined ? { actor } : {}),
        })
        return { data: { ...result, data_dir: this.dataDir } }
      }

      case 'baseline.list':
      case 'baseline': {
        const baselines = this.ctx.cases.listBaselines()
        const active = baselines.find((item) => item.active) ?? null
        return {
          data: {
            baselines,
            active_baseline_id: active?.baseline_id ?? null,
            generation: active?.generation ?? 0,
            data_dir: this.dataDir,
          },
        }
      }

      case 'baseline.show': {
        const baselineId = strArg(args, 'baseline_id', 'baselineId', 'id')
        const baseline = this.ctx.cases.getBaseline(baselineId)
        const row = this.ctx.store.getBaseline(baseline.baseline_id)
        return {
          data: {
            baseline_id: baseline.baseline_id,
            generation: row?.version ?? 0,
            active: row?.active ?? false,
            valid: true,
            baseline,
            data_dir: this.dataDir,
          },
        }
      }

      case 'baseline.export': {
        const baselineId = strArg(args, 'baseline_id', 'baselineId', 'id')
        const output = strArg(args, 'output')
        const baseline = this.ctx.cases.exportBaseline(baselineId)
        const row = this.ctx.store.getBaseline(baseline.baseline_id)
        let exportedTo: string | null = null
        if (output !== undefined) {
          exportedTo = resolve(output)
          try {
            mkdirSync(dirname(exportedTo), { recursive: true, mode: 0o700 })
            writeFileSync(exportedTo, `${JSON.stringify(baseline, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
          } catch (error) {
            throw new AntibodyError(
              'E_INTERNAL',
              `failed to write baseline export: ${error instanceof Error ? error.message : String(error)}`,
              { output: exportedTo },
            )
          }
        }
        return {
          data: {
            baseline_id: baseline.baseline_id,
            generation: row?.version ?? 0,
            active: row?.active ?? false,
            baseline,
            exported_to: exportedTo,
            data_dir: this.dataDir,
          },
        }
      }

      case 'baseline.import': {
        let raw: unknown
        if (args.baseline !== undefined) raw = args.baseline
        else {
          const file = strArg(args, 'file')
          if (file === undefined) {
            throw new AntibodyError('E_CONFIG_INVALID', 'baseline import requires a file or baseline object')
          }
          let text: string
          try {
            text = readFileSync(resolve(file), 'utf8')
          } catch (error) {
            throw new AntibodyError(
              'E_BASELINE_INVALID',
              `failed to read baseline file: ${error instanceof Error ? error.message : String(error)}`,
              { file },
            )
          }
          try {
            raw = JSON.parse(text) as unknown
          } catch (error) {
            throw new AntibodyError(
              'E_BASELINE_INVALID',
              `baseline file is not valid JSON: ${error instanceof Error ? error.message : String(error)}`,
              { file },
            )
          }
        }
        const activate = boolArg(args, 'activate') === true
        const result = this.ctx.cases.importBaseline(raw, { activate })
        return {
          data: {
            baseline_id: result.baseline.baseline_id,
            created: result.created,
            active: result.active,
            generation: result.generation,
            baseline: result.baseline,
            data_dir: this.dataDir,
          },
        }
      }

      case 'baseline.activate': {
        const baselineId = requireStr(args, 'baseline_id', 'baselineId', 'id')
        const result = this.ctx.cases.activateBaseline(baselineId)
        return {
          data: {
            baseline_id: result.baseline_id,
            generation: result.generation,
            active: true,
            baseline: result.baseline,
            data_dir: this.dataDir,
          },
        }
      }

      case 'model.check': {
        const check = await this.ctx.llm.check()
        this.scheduleHealthWrite()
        return {
          data: {
            ok: check.ok,
            detail: check.detail ?? null,
            status: this.ctx.llm.status(),
          },
        }
      }

      case 'agent.shutdown':
      case 'shutdown': {
        return {
          data: { state: 'stopping', pid: process.pid },
          afterResponse: () => this.requestShutdown(),
        }
      }

      default:
        throw new AntibodyError('E_CONFIG_INVALID', `unknown control op: ${opRaw}`, { op: opRaw })
    }
  }
}

export default ControlService
export type { DoctorResult, StatusReport }
export { isProfileName, offlineConfigEvents }
