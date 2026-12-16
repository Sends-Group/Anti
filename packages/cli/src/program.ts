import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { Command } from 'commander'
import {
  AntibodyError,
  PROFILE_NAME_LIST,
  PROFILE_PRESETS,
  isProfileName,
  parseEndpoint,
  toSerializedError,
  validatePolicy,
  validateProfileConfig,
  type PolicySnapshot,
  type ProfileName,
  type StatusReport,
} from '@antibody/core'
import { listAvailablePrompts, readConfigFile } from '@antibody/policy'
import {
  baselineActivate,
  baselineExport,
  exportAlerts,
  listAlerts,
  showAlert,
  baselineImport,
  baselineLearn,
  baselineList,
  baselineShow,
  buildDoctorFromStatus,
  captureLiveTrace,
  collectorProbe,
  controlRequest,
  createProfileContext,
  feedbackMark,
  getAnalysis,
  getCase,
  getEvent,
  listAnalyses,
  listCases,
  listEvents,
  listMemory,
  offlineConfigEvents,
  offlinePolicyInfo,
  offlineStatusReport,
  offlineToolsList,
  replayTrace,
  revokeMemory,
  runDoctor,
  startAgentRuntime,
  type ProfileContext,
} from '@antibody/control'
import type { LlmService } from '@antibody/llm'

export const CLI_NAME = 'antibody'
export const CLI_VERSION = '0.1.0'

function printJson(value: unknown, stream: NodeJS.WriteStream = process.stdout): void {
  stream.write(`${JSON.stringify(value, null, 2)}\n`)
}

function fail(error: unknown): void {
  printJson({ ok: false, error: toSerializedError(error) }, process.stderr)
  process.exitCode = 1
}

function parseIntOption(value: string | undefined, name: string, min: number, max: number): number | undefined {
  if (value === undefined) return undefined
  if (!/^-?\d+$/.test(value.trim())) {
    throw new AntibodyError('E_CONFIG_INVALID', `${name} must be an integer`, { [name]: value })
  }
  const parsed = Number.parseInt(value, 10)
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new AntibodyError('E_CONFIG_INVALID', `${name} must be between ${min} and ${max}`, { [name]: value })
  }
  return parsed
}

async function agentOrNull(
  op: string,
  args: Record<string, unknown>,
  dataDir?: string,
  timeoutMs?: number,
): Promise<unknown | null> {
  try {
    return await controlRequest(op, args, {
      ...(dataDir !== undefined ? { dataDir } : {}),
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    })
  } catch (error) {
    if (error instanceof AntibodyError && error.code === 'E_NO_AGENT') return null
    throw error
  }
}

function parseNumberOption(value: string | undefined, name: string, min: number, max: number): number | undefined {
  if (value === undefined) return undefined
  const parsed = Number(value)
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) {
    throw new AntibodyError('E_CONFIG_INVALID', `${name} must be a number between ${min} and ${max}`, {
      [name]: value,
    })
  }
  return parsed
}

function csvOption(value: string | undefined): string[] | undefined {
  if (value === undefined) return undefined
  return value
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0)
}

function readPolicyConfig(path: string): { raw: unknown; policy: PolicySnapshot } {
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    throw new AntibodyError('E_CONFIG_INVALID', `failed to read JSON config ${path}: ${message}`)
  }
  return { raw, policy: validatePolicy(raw) }
}

interface ModelFacts {
  profile: ProfileName
  adapter: string
  endpoint: string
  model: string
  endpoint_local: boolean
  key_env: string
  key_present: boolean
  prompt_version: string
  tools_version: string
}

function modelFacts(policy: PolicySnapshot, llm: LlmService): ModelFacts {
  const endpoint = parseEndpoint(policy.llm.base_url)
  const keyEnv = policy.llm.api_key_env
  const keyValue = process.env[keyEnv]
  return {
    profile: policy.profile,
    adapter: llm.activeAdapter()?.name ?? policy.seams.llm_adapter,
    endpoint: policy.llm.base_url,
    model: policy.llm.model,
    endpoint_local: endpoint?.local ?? false,
    key_env: keyEnv,
    key_present: typeof keyValue === 'string' && keyValue.length > 0,
    prompt_version: policy.prompt_version,
    tools_version: llm.status().tools_version,
  }
}

async function bootModelHandle(
  configPath: string,
  cassettePath: string | undefined,
): Promise<{ handle: ProfileContext; policy: PolicySnapshot; cleanup: () => void }> {
  const { raw, policy } = readPolicyConfig(configPath)
  // model check/doctor are diagnostics: use an ephemeral store dir so an
  // unwritable or shared policy data_dir never blocks the probe.
  const dataDir = mkdtempSync(join(tmpdir(), 'antibody-model-'))
  const cleanup = () => rmSync(dataDir, { recursive: true, force: true })
  let handle: ProfileContext | undefined
  try {
    handle = await createProfileContext(policy.profile, { policy: raw, dataDir })
    if (cassettePath !== undefined) handle.ctx.llm.loadCassette(cassettePath)
  } catch (error) {
    if (handle) await handle.dispose().catch(() => undefined)
    cleanup()
    throw error
  }
  return { handle, policy, cleanup }
}

async function runModelCheck(options: {
  config: string
  cassette?: string
  probe?: boolean
}): Promise<void> {
  let handle: ProfileContext | undefined
  let cleanup: (() => void) | undefined
  try {
    const booted = await bootModelHandle(options.config, options.cassette)
    handle = booted.handle
    cleanup = booted.cleanup
    const facts = modelFacts(booted.policy, handle.ctx.llm)

    if (options.probe === false) {
      const report = handle.ctx.llm.doctor()
      if (!report.ok) {
        const first = report.issues[0]
        throw new AntibodyError(
          first?.code ?? 'E_CONFIG_INVALID',
          report.issues.map((issue) => issue.message).join('; ') || 'model configuration is invalid',
          { issues: report.issues, status: report.status },
        )
      }
      printJson({ ok: true, mode: 'offline', ...facts, status: report.status })
      return
    }

    const check = await handle.ctx.llm.check()
    const status = handle.ctx.llm.status()
    if (!check.ok) {
      const code = facts.adapter === 'cassette' ? 'E_CASSETTE_MISS' : 'E_LLM_UNAVAILABLE'
      throw new AntibodyError(code, check.detail ?? 'model endpoint check failed', {
        check: { ok: false, detail: check.detail ?? null },
        status,
      })
    }
    printJson({
      ok: true,
      ...facts,
      check: { ok: true, detail: check.detail ?? null },
      status,
    })
  } catch (error) {
    printJson({ ok: false, error: toSerializedError(error) }, process.stderr)
    process.exitCode = 1
  } finally {
    if (handle) await handle.dispose()
    cleanup?.()
  }
}

async function runModelDoctor(options: {
  config: string
  cassette?: string
  probe?: boolean
}): Promise<void> {
  let handle: ProfileContext | undefined
  let cleanup: (() => void) | undefined
  try {
    const booted = await bootModelHandle(options.config, options.cassette)
    handle = booted.handle
    cleanup = booted.cleanup
    const facts = modelFacts(booted.policy, handle.ctx.llm)
    const check = options.probe === true ? await handle.ctx.llm.check() : null
    const report = handle.ctx.llm.doctor()
    const ok = report.ok && (check === null || check.ok)
    const payload = {
      ok,
      ...facts,
      check: check ? { ok: check.ok, detail: check.detail ?? null } : null,
      issues: report.issues,
      status: handle.ctx.llm.status(),
    }
    if (!ok) {
      const first = report.issues[0]
      printJson(
        {
          ...payload,
          error: {
            code: first?.code ?? 'E_LLM_UNAVAILABLE',
            message: first?.message ?? check?.detail ?? 'model doctor reported issues',
          },
        },
        process.stderr,
      )
      process.exitCode = 1
      return
    }
    printJson(payload)
  } catch (error) {
    printJson({ ok: false, error: toSerializedError(error) }, process.stderr)
    process.exitCode = 1
  } finally {
    if (handle) await handle.dispose()
    cleanup?.()
  }
}

/**
 * Antibody CLI. N1 exposed `--help`, `--version` and profile validation; N2
 * adds ingest-only replay (`--ephemeral`, `--record`), read-only `events`
 * queries and the `doctor` skeleton. Agent control (UDS), triage and feedback
 * commands are wired in N6–N9 without changing this entry point.
 */
export function createProgram(): Command {
  const program = new Command()
  program
    .name(CLI_NAME)
    .description(
      'Antibody V1 — LLM-agent-driven single-host security triage and response assistant (Cordis plugin architecture)',
    )
    .version(CLI_VERSION, '-V, --version', 'print version')

  // -------------------------------------------------------------------------
  // profile
  // -------------------------------------------------------------------------
  const profile = program
    .command('profile')
    .description('Inspect and validate live / replay / test profile configurations')

  profile
    .command('list')
    .description('list supported profiles and their capability seams')
    .action(() => {
      printJson({
        ok: true,
        data: PROFILE_NAME_LIST.map((name) => ({
          name,
          description: PROFILE_PRESETS[name].description,
          seams: PROFILE_PRESETS[name].seams,
          evidence_layer: PROFILE_PRESETS[name].evidenceLayer,
        })),
      })
    })

  profile
    .command('validate <profile>')
    .description('validate a policy.v1 JSON config file against a profile (defaults applied, safety invariants enforced)')
    .requiredOption('--config <file>', 'path to a policy.v1 JSON config file')
    .action((profileNameRaw: string, options: { config: string }) => {
      try {
        if (!(PROFILE_NAME_LIST as readonly string[]).includes(profileNameRaw)) {
          throw new AntibodyError(
            'E_CONFIG_INVALID',
            `unknown profile: ${profileNameRaw} (expected ${PROFILE_NAME_LIST.join('|')})`,
          )
        }
        let raw: unknown
        try {
          raw = JSON.parse(readFileSync(options.config, 'utf8'))
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error)
          throw new AntibodyError('E_CONFIG_INVALID', `failed to read JSON config ${options.config}: ${message}`)
        }
        const policy = validateProfileConfig(profileNameRaw, raw)
        printJson({
          ok: true,
          profile: policy.profile as ProfileName,
          seams: policy.seams,
          mode: policy.mode,
          response_mode: policy.response_mode,
          block: policy.block,
          replay: policy.replay,
          prompt_version: policy.prompt_version,
          llm: {
            provider: policy.llm.provider,
            base_url: policy.llm.base_url,
            model: policy.llm.model,
            endpoint_confirmed: policy.llm.endpoint_confirmed,
          },
          tools: policy.tools,
        })
      } catch (error) {
        fail(error)
      }
    })

  // -------------------------------------------------------------------------
  // replay (ingest-only, N2)
  // -------------------------------------------------------------------------
  program
    .command('replay <trace>')
    .description('validate a trace file and ingest its events into the local SQLite store (optionally drain triage)')
    .option('--data-dir <dir>', 'data directory (default ~/.local/share/antibody or $ANTIBODY_DATA_DIR)')
    .option('--ephemeral', 'use a temporary data directory that is removed after the run')
    .option('--record <file>', 'write the normalized events as a replayable trace file')
    .option('--batch-size <n>', 'events per ingest batch (default 256)')
    .option('--mode <mode>', 'learn (ingest only, no Cases) or detect (build queued Cases; default detect)')
    .option('--cassette <file>', 'load an offline antibody.cassette.v1 file for cassette replay')
    .option('--drain', 'after ingest, drain the persistent triage queue to completion (N6)')
    .option(
      '--response-mode <mode>',
      'response tier: dry-run, notify (default) or block (requires --confirm-block)',
    )
    .option(
      '--replay-actions <actions>',
      'replay response executor: simulated (default) or os (explicitly permits real OS block actions)',
    )
    .option('--confirm-block', 'explicitly confirm block response mode for this replay run')
    .option('--confirm', 'alias for --confirm-block (explicit block confirmation)')
    .action(
      async (
        traceFile: string,
        options: {
          dataDir?: string
          ephemeral?: boolean
          record?: string
          batchSize?: string
          mode?: string
          cassette?: string
          drain?: boolean
          responseMode?: string
          replayActions?: string
          confirmBlock?: boolean
          confirm?: boolean
        },
      ) => {
        try {
          const batchSize = parseIntOption(options.batchSize, 'batch-size', 1, 100000)
          const result = await replayTrace({
            traceFile,
            ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
            ephemeral: options.ephemeral === true,
            ...(options.record !== undefined ? { record: options.record } : {}),
            ...(batchSize !== undefined ? { batchSize } : {}),
            ...(options.mode !== undefined ? { mode: options.mode } : {}),
            ...(options.cassette !== undefined ? { cassette: options.cassette } : {}),
            drain: options.drain === true,
            ...(options.responseMode !== undefined ? { responseMode: options.responseMode } : {}),
            ...(options.replayActions !== undefined ? { replayActions: options.replayActions } : {}),
            ...(options.confirmBlock === true || options.confirm === true ? { confirmBlock: true } : {}),
          })
          printJson({ ok: true, ...result })
        } catch (error) {
          fail(error)
        }
      },
    )

  // -------------------------------------------------------------------------
  // baseline (learn / activate / list / show / export / import, N3)
  // -------------------------------------------------------------------------
  const baseline = program
    .command('baseline')
    .description('learn, inspect, export/import and activate deterministic baselines')

  baseline
    .command('learn')
    .description('learn a deterministic baseline from a clean trace (ingests events; activates by default)')
    .requiredOption('--from-trace <file>', 'clean trace file (antibody.trace.v1 NDJSON)')
    .option('--data-dir <dir>', 'data directory')
    .option('--no-activate', 'persist the baseline without activating it')
    .option('--batch-size <n>', 'events per ingest batch (default 256)')
    .action(
      async (options: { fromTrace: string; dataDir?: string; activate?: boolean; batchSize?: string }) => {
        try {
          const batchSize = parseIntOption(options.batchSize, 'batch-size', 1, 100000)
          const result = await baselineLearn({
            fromTrace: options.fromTrace,
            ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
            activate: options.activate !== false,
            ...(batchSize !== undefined ? { batchSize } : {}),
          })
          printJson({ ok: true, ...result })
        } catch (error) {
          fail(error)
        }
      },
    )

  baseline
    .command('activate <baseline_id>')
    .description('atomically activate a stored baseline (hot via agent UDS when running; generation increments)')
    .option('--data-dir <dir>', 'data directory')
    .action(async (baselineId: string, options: { dataDir?: string }) => {
      try {
        const remote = await agentOrNull('baseline.activate', { baseline_id: baselineId }, options.dataDir)
        if (remote !== null) {
          printJson({ ok: true, ...(remote as Record<string, unknown>) })
          return
        }
        const result = baselineActivate({
          baselineId,
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
        })
        printJson({ ok: true, ...result })
      } catch (error) {
        fail(error)
      }
    })

  baseline
    .command('list')
    .description('list stored baselines and the active pointer')
    .option('--data-dir <dir>', 'data directory')
    .action((options: { dataDir?: string }) => {
      try {
        const result = baselineList({
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
        })
        printJson({ ok: true, ...result })
      } catch (error) {
        fail(error)
      }
    })

  baseline
    .command('show [baseline_id]')
    .description('show one baseline (defaults to the active baseline)')
    .option('--data-dir <dir>', 'data directory')
    .action((baselineId: string | undefined, options: { dataDir?: string }) => {
      try {
        const result = baselineShow({
          ...(baselineId !== undefined ? { baselineId } : {}),
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
        })
        printJson({ ok: true, ...result })
      } catch (error) {
        fail(error)
      }
    })

  baseline
    .command('export [baseline_id]')
    .description('export a baseline (defaults to the active baseline) as antibody.baseline.v1 JSON')
    .option('--data-dir <dir>', 'data directory')
    .option('--output <file>', 'write the baseline JSON to a file')
    .action((baselineId: string | undefined, options: { dataDir?: string; output?: string }) => {
      try {
        const result = baselineExport({
          ...(baselineId !== undefined ? { baselineId } : {}),
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
          ...(options.output !== undefined ? { output: options.output } : {}),
        })
        printJson({ ok: true, ...result })
      } catch (error) {
        fail(error)
      }
    })

  baseline
    .command('import <file>')
    .description('validate and import a baseline JSON file (hot via agent UDS when running; invalid E_BASELINE_INVALID)')
    .option('--data-dir <dir>', 'data directory')
    .option('--activate', 'activate the imported baseline')
    .action(async (file: string, options: { dataDir?: string; activate?: boolean }) => {
      try {
        const remote = await agentOrNull(
          'baseline.import',
          { file: resolve(file), activate: options.activate === true },
          options.dataDir,
        )
        if (remote !== null) {
          printJson({ ok: true, ...(remote as Record<string, unknown>) })
          return
        }
        const result = baselineImport({
          file,
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
          activate: options.activate === true,
        })
        printJson({ ok: true, ...result })
      } catch (error) {
        fail(error)
      }
    })

  // -------------------------------------------------------------------------
  // cases (read-only queries, N3)
  // -------------------------------------------------------------------------
  const cases = program.command('cases').description('query deterministic candidate Cases (read-only; no agent required)')

  cases
    .command('list')
    .description('list Cases from the queued triage queue')
    .option('--data-dir <dir>', 'data directory')
    .option('--status <status>', 'filter by Case status (queued|triaging|benign|...)')
    .option('--limit <n>', 'max Cases to return (1-1000, default 100)')
    .action((options: { dataDir?: string; status?: string; limit?: string }) => {
      try {
        const limit = parseIntOption(options.limit, 'limit', 1, 1000)
        const result = listCases({
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
          ...(options.status !== undefined ? { status: options.status } : {}),
          ...(limit !== undefined ? { limit } : {}),
        })
        printJson({ ok: true, ...result })
      } catch (error) {
        fail(error)
      }
    })

  cases
    .command('show <case_id>')
    .description('show one Case by id')
    .option('--data-dir <dir>', 'data directory')
    .action((caseId: string, options: { dataDir?: string }) => {
      try {
        const found = getCase(caseId, options.dataDir)
        if (!found) {
          throw new AntibodyError('E_CONFIG_INVALID', `case not found: ${caseId}`, { case_id: caseId })
        }
        printJson({ ok: true, case: found })
      } catch (error) {
        fail(error)
      }
    })

  // -------------------------------------------------------------------------
  // alerts (read-only queries / export, N7)
  // -------------------------------------------------------------------------
  const alerts = program
    .command('alerts')
    .description('query and export generated antibody.alert.v1 records (read-only; no agent required)')

  alerts
    .command('list')
    .description('list generated alerts')
    .option('--data-dir <dir>', 'data directory')
    .option('--origin <origin>', 'filter by analysis origin (ai|degraded_fallback)')
    .option('--case-id <case_id>', 'filter by case id')
    .option('--limit <n>', 'max alerts to return (1-1000, default 100)')
    .action((options: { dataDir?: string; origin?: string; caseId?: string; limit?: string }) => {
      try {
        const limit = parseIntOption(options.limit, 'limit', 1, 1000)
        const result = listAlerts({
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
          ...(options.origin !== undefined ? { origin: options.origin } : {}),
          ...(options.caseId !== undefined ? { caseId: options.caseId } : {}),
          ...(limit !== undefined ? { limit } : {}),
        })
        printJson({ ok: true, ...result })
      } catch (error) {
        fail(error)
      }
    })

  alerts
    .command('show <alert_id>')
    .description('show one alert with its analysis, evidence, tool audit and response actions')
    .option('--data-dir <dir>', 'data directory')
    .action((alertId: string, options: { dataDir?: string }) => {
      try {
        printJson({ ok: true, ...showAlert(alertId, options.dataDir) })
      } catch (error) {
        fail(error)
      }
    })

  alerts
    .command('export')
    .description('export alerts as a JSON array (optionally to a file)')
    .option('--data-dir <dir>', 'data directory')
    .option('--origin <origin>', 'filter by analysis origin (ai|degraded_fallback)')
    .option('--case-id <case_id>', 'filter by case id')
    .option('--output <file>', 'write exported alerts JSON to a file')
    .action((options: { dataDir?: string; origin?: string; caseId?: string; output?: string }) => {
      try {
        const result = exportAlerts({
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
          ...(options.origin !== undefined ? { origin: options.origin } : {}),
          ...(options.caseId !== undefined ? { caseId: options.caseId } : {}),
          ...(options.output !== undefined ? { output: options.output } : {}),
        })
        printJson({ ok: true, ...result })
      } catch (error) {
        fail(error)
      }
    })

  // -------------------------------------------------------------------------
  // feedback (N8): human feedback transaction -> suppression + precedent
  // -------------------------------------------------------------------------
  const feedback = program
    .command('feedback')
    .description('record explicit human feedback for an alert (false_positive|confirmed)')

  feedback
    .command('mark <alert_id>')
    .description('mark an alert false_positive (writes suppression + precedent) or confirmed (precedent only); idempotent')
    .requiredOption('--verdict <verdict>', 'feedback verdict: false_positive or confirmed')
    .option('--note <note>', 'optional human note (redacted, stored with the feedback)')
    .option('--json', 'output JSON (the default machine-readable output)')
    .option('--data-dir <dir>', 'data directory')
    .action(
      async (alertId: string, options: { verdict: string; note?: string; dataDir?: string }) => {
        try {
          const remote = await agentOrNull(
            'feedback.mark',
            {
              alert_id: alertId,
              verdict: options.verdict,
              ...(options.note !== undefined ? { note: options.note } : {}),
            },
            options.dataDir,
          )
          if (remote !== null) {
            printJson({ ok: true, ...(remote as Record<string, unknown>) })
            return
          }
          const result = feedbackMark({
            alertId,
            verdict: options.verdict,
            ...(options.note !== undefined ? { note: options.note } : {}),
            ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
          })
          printJson({ ok: true, ...result })
        } catch (error) {
          fail(error)
        }
      },
    )

  // -------------------------------------------------------------------------
  // memory (N8): audit list + human-only revocation
  // -------------------------------------------------------------------------
  const memory = program
    .command('memory')
    .description('inspect and revoke human-authored long-term memory items (suppression/precedent/lesson)')

  memory
    .command('list')
    .description('list memory items with audit fields (actor/source_feedback_id/generation)')
    .option('--data-dir <dir>', 'data directory')
    .option('--type <type>', 'filter by memory type (suppression|allowlist|precedent|lesson)')
    .option('--active', 'only show active memory items')
    .option('--json', 'output JSON (the default machine-readable output)')
    .option('--limit <n>', 'max items to return (1-1000, default 200)')
    .action((options: { dataDir?: string; type?: string; active?: boolean; limit?: string }) => {
      try {
        const limit = parseIntOption(options.limit, 'limit', 1, 1000)
        const result = listMemory({
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
          ...(options.type !== undefined ? { type: options.type } : {}),
          ...(options.active === true ? { active: true } : {}),
          ...(limit !== undefined ? { limit } : {}),
        })
        printJson({ ok: true, ...result })
      } catch (error) {
        fail(error)
      }
    })

  memory
    .command('revoke <memory_id>')
    .description('revoke a memory item (hot via agent UDS when running; sets active=false, bumps generation)')
    .option('--json', 'output JSON (the default machine-readable output)')
    .option('--data-dir <dir>', 'data directory')
    .action(async (memoryId: string, options: { dataDir?: string }) => {
      try {
        const remote = await agentOrNull('memory.revoke', { memory_id: memoryId }, options.dataDir)
        if (remote !== null) {
          printJson({ ok: true, ...(remote as Record<string, unknown>) })
          return
        }
        const result = revokeMemory({
          memoryId,
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
        })
        printJson({ ok: true, ...result })
      } catch (error) {
        fail(error)
      }
    })

  // -------------------------------------------------------------------------
  // events (read-only queries, N2)
  // -------------------------------------------------------------------------
  const events = program.command('events').description('query ingested events (read-only; no agent required)')

  events
    .command('list')
    .description('list events with optional filters')
    .option('--data-dir <dir>', 'data directory')
    .option('--event-id <id>', 'filter by exact event id')
    .option('--trace-id <id>', 'filter by trace id')
    .option('--kind <kind>', 'filter by event kind (process.exec|file.access|net.connect|...)')
    .option('--pid <pid>', 'filter by process pid')
    .option('--source <source>', 'filter by event source (live|replay|test)')
    .option('--from <ts>', 'inclusive lower bound on ts (RFC3339 UTC ms)')
    .option('--to <ts>', 'inclusive upper bound on ts (RFC3339 UTC ms)')
    .option('--order <order>', 'asc or desc (default asc)')
    .option('--limit <n>', 'max events to return (1-1000, default 100)')
    .option('--offset <n>', 'offset for paging (default 0)')
    .action(
      (options: {
        dataDir?: string
        eventId?: string
        traceId?: string
        kind?: string
        pid?: string
        source?: string
        from?: string
        to?: string
        order?: string
        limit?: string
        offset?: string
      }) => {
        try {
          const pid = parseIntOption(options.pid, 'pid', 0, Number.MAX_SAFE_INTEGER)
          const limit = parseIntOption(options.limit, 'limit', 1, 1000)
          const offset = parseIntOption(options.offset, 'offset', 0, Number.MAX_SAFE_INTEGER)
          const result = listEvents({
            ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
            ...(options.eventId !== undefined ? { event_id: options.eventId } : {}),
            ...(options.traceId !== undefined ? { trace_id: options.traceId } : {}),
            ...(options.kind !== undefined ? { kind: options.kind } : {}),
            ...(pid !== undefined ? { pid } : {}),
            ...(options.source !== undefined ? { source: options.source } : {}),
            ...(options.from !== undefined ? { from: options.from } : {}),
            ...(options.to !== undefined ? { to: options.to } : {}),
            ...(options.order !== undefined ? { order: options.order } : {}),
            ...(limit !== undefined ? { limit } : {}),
            ...(offset !== undefined ? { offset } : {}),
          })
          printJson({ ok: true, ...result })
        } catch (error) {
          fail(error)
        }
      },
    )

  events
    .command('show <event_id>')
    .description('show one event by id')
    .option('--data-dir <dir>', 'data directory')
    .action((eventId: string, options: { dataDir?: string }) => {
      try {
        const event = getEvent(eventId, options.dataDir)
        if (!event) {
          throw new AntibodyError('E_TRACE_NOT_FOUND', `event not found: ${eventId}`, { event_id: eventId })
        }
        printJson({ ok: true, event })
      } catch (error) {
        fail(error)
      }
    })

  // -------------------------------------------------------------------------
  // doctor (skeleton, N2; full status.v1 aggregation lands in N9)
  // -------------------------------------------------------------------------
  program
    .command('doctor')
    .description('check agent/status.v1 health or offline store (--strict exits 2 when degraded)')
    .option('--data-dir <dir>', 'data directory')
    .option('--profile <profile>', 'profile to check offline (live|replay|test, default replay)')
    .option('--collector-bin <file>', 'live profile: explicit collector helper path for capability probing')
    .option('--strict', 'exit with code 2 when any check is degraded/unavailable')
    .action(async (options: { dataDir?: string; profile?: string; strict?: boolean; collectorBin?: string }) => {
      try {
        const remote = await agentOrNull('doctor', {}, options.dataDir)
        if (remote !== null) {
          const result = remote as { degraded: boolean }
          printJson(result)
          if (options.strict === true && result.degraded) process.exitCode = 2
          return
        }
        const result = runDoctor({
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
          ...(options.profile !== undefined ? { profile: options.profile } : {}),
          ...(options.collectorBin !== undefined ? { collectorBin: options.collectorBin } : {}),
          strict: options.strict === true,
        })
        printJson(result)
        if (options.strict === true && result.degraded) {
          process.exitCode = 2
        }
      } catch (error) {
        fail(error)
      }
    })

  const model = program
    .command('model')
    .description('Validate and probe the single OpenAI-compatible model endpoint / test double')

  model
    .command('check')
    .description('validate model config and probe the configured endpoint or test double')
    .requiredOption('--config <file>', 'path to a policy.v1 JSON config file')
    .option('--cassette <file>', 'cassette JSON file to load for the cassette adapter')
    .option('--no-probe', 'validate config and adapter only (no network probe)')
    .action(async (options: { config: string; cassette?: string; probe?: boolean }) => {
      await runModelCheck(options)
    })

  model
    .command('doctor')
    .description('offline model configuration/health diagnostics (optional --probe)')
    .requiredOption('--config <file>', 'path to a policy.v1 JSON config file')
    .option('--cassette <file>', 'cassette JSON file to load for the cassette adapter')
    .option('--probe', 'also probe the configured endpoint', false)
    .action(async (options: { config: string; cassette?: string; probe?: boolean }) => {
      await runModelDoctor(options)
    })

  // -------------------------------------------------------------------------
  // agent runtime + UDS control plane (N9)
  // -------------------------------------------------------------------------
  const agent = program
    .command('agent')
    .description('resident agent runtime (UDS control plane, health.json, graceful SIGTERM)')

  agent
    .command('run')
    .description('run the resident agent (default mode=detect, response_mode=notify; SIGTERM graceful stop)')
    .option('--profile <profile>', 'profile: live (default) | replay | test (or from --config)')
    .option('--config <file>', 'policy.v1 JSON/YAML config file')
    .option('--data-dir <dir>', 'data directory (default ~/.local/share/antibody or $ANTIBODY_DATA_DIR)')
    .option('--mode <mode>', 'startup mode override: learn | detect')
    .option(
      '--response-mode <mode>',
      'startup response tier override: dry-run | notify | block (block requires --confirm)',
    )
    .option('--confirm', 'explicitly confirm block response mode (alias: --confirm-block)')
    .option('--confirm-block', 'explicitly confirm block response mode')
    .option('--cassette <file>', 'load an offline antibody.cassette.v1 file into the cassette adapter')
    .option('--record <file>', 'live profile: record ingested events as a replayable antibody.trace.v1 file')
    .option('--collector-bin <file>', 'live profile: explicit collector helper path (default <data-dir>/bin/collector-linux)')
    .option('--file-capture <mode>', 'live profile: collector file filter: default | all (metadata only)')
    .option('--pid-ns <dev:ino>', 'live profile: target PID namespace (dev:ino) passed to the collector helper')
    .action(
      async (options: {
        profile?: string
        config?: string
        dataDir?: string
        mode?: string
        responseMode?: string
        confirm?: boolean
        confirmBlock?: boolean
        cassette?: string
        record?: string
        collectorBin?: string
        fileCapture?: string
        pidNs?: string
      }) => {
        try {
          if (options.fileCapture !== undefined && options.fileCapture !== 'default' && options.fileCapture !== 'all') {
            throw new AntibodyError('E_CONFIG_INVALID', 'file-capture must be default or all', {
              file_capture: options.fileCapture,
            })
          }
          const runtime = await startAgentRuntime({
            ...(options.profile !== undefined ? { profile: options.profile } : {}),
            ...(options.config !== undefined ? { config: options.config } : {}),
            ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
            ...(options.mode !== undefined ? { mode: options.mode } : {}),
            ...(options.responseMode !== undefined ? { responseMode: options.responseMode } : {}),
            ...(options.confirm === true || options.confirmBlock === true ? { confirmBlock: true } : {}),
            ...(options.cassette !== undefined ? { cassette: options.cassette } : {}),
            ...(options.record !== undefined ? { record: options.record } : {}),
            ...(options.collectorBin !== undefined ? { collectorBin: options.collectorBin } : {}),
            ...(options.fileCapture !== undefined ? { fileCapture: options.fileCapture as 'default' | 'all' } : {}),
            ...(options.pidNs !== undefined ? { collectorPidNamespace: options.pidNs } : {}),
          })
          printJson({
            ok: true,
            agent: 'running',
            pid: runtime.pid,
            profile: runtime.profile,
            data_dir: runtime.dataDir,
            socket_path: runtime.socketPath,
            health_path: runtime.healthPath,
            ...(options.record !== undefined ? { record: resolve(options.record) } : {}),
          })
          let stopping = false
          const shutdown = () => {
            if (stopping) return
            stopping = true
            void runtime.stop().catch(() => {
              process.exitCode = 1
            })
          }
          process.once('SIGTERM', shutdown)
          process.once('SIGINT', shutdown)
          await runtime.stopped
          process.removeListener('SIGTERM', shutdown)
          process.removeListener('SIGINT', shutdown)
        } catch (error) {
          fail(error)
        }
      },
    )

  agent
    .command('shutdown')
    .description('ask the running agent to stop gracefully via UDS (E_NO_AGENT when not running)')
    .option('--data-dir <dir>', 'data directory')
    .action(async (options: { dataDir?: string }) => {
      try {
        const result = await controlRequest('agent.shutdown', {}, {
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
        })
        printJson({ ok: true, ...(result as Record<string, unknown>) })
      } catch (error) {
        fail(error)
      }
    })

  // -------------------------------------------------------------------------
  // collector diagnostics + bounded live capture (N10)
  // -------------------------------------------------------------------------
  const collector = program
    .command('collector')
    .description('Linux live collector sidecar diagnostics (probe) and bounded trace capture')

  collector
    .command('probe')
    .description('probe platform/helper/BTF/kernel/capabilities and print per-source states + reasons')
    .option('--data-dir <dir>', 'data directory (default ~/.local/share/antibody or $ANTIBODY_DATA_DIR)')
    .option('--collector-bin <file>', 'explicit collector helper path')
    .option('--json', 'output JSON (the default machine-readable output)')
    .action((options: { dataDir?: string; collectorBin?: string }) => {
      try {
        const probe = collectorProbe({
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
          ...(options.collectorBin !== undefined ? { binaryPath: options.collectorBin } : {}),
        })
        printJson({ ok: true, degraded: !probe.eligible, ...probe })
      } catch (error) {
        fail(error)
      }
    })

  collector
    .command('capture')
    .description('run source-linux for a bounded duration and record a replayable trace (metadata only)')
    .requiredOption('--record <file>', 'output trace file (antibody.trace.v1 NDJSON, replayable via `antibody replay`)')
    .option('--duration-ms <ms>', 'capture duration in milliseconds (default 3000)')
    .option('--data-dir <dir>', 'data directory')
    .option('--ephemeral', 'use a temporary data directory that is removed after the run')
    .option('--collector-bin <file>', 'explicit collector helper path')
    .option('--file-capture <mode>', 'file metadata filter: default | all')
    .option('--pid-ns <dev:ino>', 'target PID namespace (dev:ino) passed to the collector helper')
    .option('--host <host>', 'host label passed to the collector helper')
    .option('--mode <mode>', 'case mode while capturing: learn | detect (default detect)')
    .action(
      async (options: {
        record: string
        durationMs?: string
        dataDir?: string
        ephemeral?: boolean
        collectorBin?: string
        fileCapture?: string
        pidNs?: string
        host?: string
        mode?: string
      }) => {
        try {
          const duration = parseIntOption(options.durationMs, 'duration-ms', 0, 3600000)
          if (options.fileCapture !== undefined && options.fileCapture !== 'default' && options.fileCapture !== 'all') {
            throw new AntibodyError('E_CONFIG_INVALID', 'file-capture must be default or all', {
              file_capture: options.fileCapture,
            })
          }
          const result = await captureLiveTrace({
            record: options.record,
            ...(duration !== undefined ? { durationMs: duration } : {}),
            ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
            ...(options.ephemeral === true ? { ephemeral: true } : {}),
            ...(options.collectorBin !== undefined ? { binaryPath: options.collectorBin } : {}),
            ...(options.fileCapture !== undefined ? { fileCapture: options.fileCapture as 'default' | 'all' } : {}),
            ...(options.pidNs !== undefined ? { pidNamespace: options.pidNs } : {}),
            ...(options.host !== undefined ? { host: options.host } : {}),
            ...(options.mode !== undefined ? { mode: options.mode } : {}),
          })
          printJson({ ok: true, ...result })
        } catch (error) {
          fail(error)
        }
      },
    )

  // -------------------------------------------------------------------------
  // status (status.v1 via UDS or offline DB/health.json)
  // -------------------------------------------------------------------------
  program
    .command('status')
    .description('print antibody.status.v1 (UDS when agent running; offline DB/health.json otherwise)')
    .option('--json', 'output JSON status.v1 (the default machine-readable output)')
    .option('--data-dir <dir>', 'data directory')
    .option('--profile <profile>', 'profile hint for offline status (live|replay|test)')
    .action(async (options: { json?: boolean; dataDir?: string; profile?: string }) => {
      try {
        const remote = await agentOrNull('status.get', {}, options.dataDir)
        const status = (remote ?? offlineStatusReport({
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
          ...(options.profile !== undefined ? { profile: options.profile } : {}),
        })) as StatusReport
        printJson({ ok: true, ...status })
      } catch (error) {
        fail(error)
      }
    })

  // -------------------------------------------------------------------------
  // mode / response-mode / policy / config / prompts / tools / analyses
  // -------------------------------------------------------------------------
  const mode = program.command('mode').description('get or hot-update the agent detection mode (learn|detect)')
  mode
    .command('get')
    .description('show current mode (offline reads health.json/state when no agent)')
    .option('--data-dir <dir>', 'data directory')
    .option('--profile <profile>', 'profile hint for offline status')
    .action(async (options: { dataDir?: string; profile?: string }) => {
      try {
        const remote = await agentOrNull('mode.get', {}, options.dataDir)
        if (remote !== null) {
          printJson({ ok: true, ...(remote as Record<string, unknown>) })
          return
        }
        const status = offlineStatusReport({
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
          ...(options.profile !== undefined ? { profile: options.profile } : {}),
        })
        printJson({ ok: true, mode: status.mode, offline: true })
      } catch (error) {
        fail(error)
      }
    })
  mode
    .command('set <mode>')
    .description('hot-update mode without restarting the agent (learn|detect; requires running agent)')
    .option('--data-dir <dir>', 'data directory')
    .action(async (modeValue: string, options: { dataDir?: string }) => {
      try {
        const result = await controlRequest('mode.set', { mode: modeValue }, {
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
        })
        printJson({ ok: true, ...(result as Record<string, unknown>) })
      } catch (error) {
        fail(error)
      }
    })

  const responseMode = program
    .command('response-mode')
    .description('get or hot-update the response tier (dry-run|notify|block; block requires --confirm)')
  responseMode
    .command('get')
    .description('show current response mode (offline reads health.json/state when no agent)')
    .option('--data-dir <dir>', 'data directory')
    .option('--profile <profile>', 'profile hint for offline status')
    .action(async (options: { dataDir?: string; profile?: string }) => {
      try {
        const remote = await agentOrNull('response-mode.get', {}, options.dataDir)
        if (remote !== null) {
          printJson({ ok: true, ...(remote as Record<string, unknown>) })
          return
        }
        const status = offlineStatusReport({
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
          ...(options.profile !== undefined ? { profile: options.profile } : {}),
        })
        printJson({ ok: true, response_mode: status.response_mode, offline: true })
      } catch (error) {
        fail(error)
      }
    })
  responseMode
    .command('set <mode>')
    .description('hot-update response mode without restarting the agent (block requires --confirm)')
    .option('--confirm', 'explicitly confirm block response mode (never enabled implicitly)')
    .option('--data-dir <dir>', 'data directory')
    .action(async (modeValue: string, options: { confirm?: boolean; dataDir?: string }) => {
      try {
        const result = await controlRequest(
          'response-mode.set',
          { response_mode: modeValue, confirm: options.confirm === true },
          { ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}) },
        )
        printJson({ ok: true, ...(result as Record<string, unknown>) })
      } catch (error) {
        fail(error)
      }
    })

  const policy = program.command('policy').description('get or hot-update the validated policy snapshot')
  policy
    .command('get')
    .description('show current policy.v1 snapshot and generations')
    .option('--data-dir <dir>', 'data directory')
    .option('--profile <profile>', 'profile hint for offline policy defaults')
    .action(async (options: { dataDir?: string; profile?: string }) => {
      try {
        const remote = await agentOrNull('policy.get', {}, options.dataDir)
        if (remote !== null) {
          printJson({ ok: true, ...(remote as Record<string, unknown>) })
          return
        }
        const info = offlinePolicyInfo(options.dataDir, {
          ...(options.profile !== undefined ? { profile: options.profile } : {}),
        })
        printJson({
          ok: true,
          policy: info.policy,
          generation: info.generation,
          config_generation: info.config_generation,
          last_error: info.last_error,
          offline: true,
        })
      } catch (error) {
        fail(error)
      }
    })
  policy
    .command('set')
    .description('hot-update policy fields (mode/response_mode/thresholds/tools/llm; block requires --confirm)')
    .option('--config <file>', 'JSON/YAML file with the patch object')
    .option('--mode <mode>', 'learn | detect')
    .option('--response-mode <mode>', 'dry-run | notify | block')
    .option('--block-min-severity <severity>', 'info | low | medium | high | critical')
    .option('--block-min-confidence <n>', 'block confidence threshold (0..1)')
    .option('--protected-exes <csv>', 'comma-separated protected executable paths')
    .option('--prompt-version <version>', 'prompt version slug (template must exist)')
    .option('--tools-enabled <csv>', 'comma-separated enabled tools (fixed allowlist only)')
    .option('--llm-base-url <url>', 'model endpoint base URL (external requires confirmation in config)')
    .option('--llm-model <model>', 'model name')
    .option('--llm-endpoint-confirmed', 'confirm a non-localhost model endpoint')
    .option('--confirm', 'explicitly confirm block response mode')
    .option('--data-dir <dir>', 'data directory')
    .action(
      async (options: {
        config?: string
        mode?: string
        responseMode?: string
        blockMinSeverity?: string
        blockMinConfidence?: string
        protectedExes?: string
        promptVersion?: string
        toolsEnabled?: string
        llmBaseUrl?: string
        llmModel?: string
        llmEndpointConfirmed?: boolean
        confirm?: boolean
        dataDir?: string
      }) => {
        try {
          const patch: Record<string, unknown> = {}
          if (options.config !== undefined) {
            let raw: unknown
            try {
              raw = readConfigFile(options.config)
            } catch (error) {
              throw error
            }
            if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
              throw new AntibodyError('E_CONFIG_INVALID', 'policy patch config must be an object')
            }
            Object.assign(patch, raw as Record<string, unknown>)
          }
          if (options.mode !== undefined) patch.mode = options.mode
          if (options.responseMode !== undefined) patch.response_mode = options.responseMode
          if (options.blockMinSeverity !== undefined) patch.block_min_severity = options.blockMinSeverity
          const confidence = parseNumberOption(options.blockMinConfidence, 'block-min-confidence', 0, 1)
          if (confidence !== undefined) patch.block_min_confidence = confidence
          const protectedExes = csvOption(options.protectedExes)
          if (protectedExes !== undefined) patch.protected_exes = protectedExes
          if (options.promptVersion !== undefined) patch.prompt_version = options.promptVersion
          const toolsEnabled = csvOption(options.toolsEnabled)
          if (toolsEnabled !== undefined) patch.tools = { enabled: toolsEnabled }
          if (
            options.llmBaseUrl !== undefined ||
            options.llmModel !== undefined ||
            options.llmEndpointConfirmed === true
          ) {
            const llm: Record<string, unknown> = {}
            if (options.llmBaseUrl !== undefined) llm.base_url = options.llmBaseUrl
            if (options.llmModel !== undefined) llm.model = options.llmModel
            if (options.llmEndpointConfirmed === true) llm.endpoint_confirmed = true
            patch.llm = llm
          }
          const result = await controlRequest(
            'policy.set',
            { patch, confirm: options.confirm === true },
            { ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}) },
          )
          printJson({ ok: true, ...(result as Record<string, unknown>) })
        } catch (error) {
          fail(error)
        }
      },
    )

  const config = program
    .command('config')
    .description('hot-reload policy/tools/prompt config and inspect config_events audit')

  config
    .command('reload')
    .description('validate and atomically reload config/policy.* + config/tools.* + prompts (invalid keeps old snapshot)')
    .option('--data-dir <dir>', 'data directory')
    .action(async (options: { dataDir?: string }) => {
      try {
        const result = await controlRequest('config.reload', {}, {
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
        })
        printJson({ ok: true, ...(result as Record<string, unknown>) })
      } catch (error) {
        fail(error)
      }
    })

  config
    .command('events')
    .description('list config_events audit rows (ok/rejected with error)')
    .option('--data-dir <dir>', 'data directory')
    .option('--limit <n>', 'max rows (1-1000, default 100)')
    .action(async (options: { dataDir?: string; limit?: string }) => {
      try {
        const limit = parseIntOption(options.limit, 'limit', 1, 1000)
        const remote = await agentOrNull(
          'config.events.list',
          { ...(limit !== undefined ? { limit } : {}) },
          options.dataDir,
        )
        if (remote !== null) {
          printJson({ ok: true, ...(remote as Record<string, unknown>) })
          return
        }
        const result = offlineConfigEvents(options.dataDir, limit ?? 100)
        printJson({ ok: true, ...result })
      } catch (error) {
        fail(error)
      }
    })

  const registerPrompts = (cmd: Command): void => {
    cmd
      .command('list')
      .description('list available prompt templates (data-dir prompts and repository prompts)')
      .option('--data-dir <dir>', 'data directory')
      .option('--profile <profile>', 'profile hint for offline policy defaults')
      .action(async (options: { dataDir?: string; profile?: string }) => {
        try {
          const remote = await agentOrNull('prompt.list', {}, options.dataDir)
          if (remote !== null) {
            printJson({ ok: true, ...(remote as Record<string, unknown>) })
            return
          }
          const info = offlinePolicyInfo(options.dataDir, {
            ...(options.profile !== undefined ? { profile: options.profile } : {}),
          })
          const dataDir = options.dataDir
          printJson({
            ok: true,
            prompts: listAvailablePrompts(dataDir),
            prompt_version: info.policy.prompt_version,
            ...(dataDir !== undefined ? { data_dir: dataDir } : {}),
            offline: true,
          })
        } catch (error) {
          fail(error)
        }
      })
  }
  registerPrompts(program.command('prompts').description('inspect prompt templates'))
  registerPrompts(program.command('prompt').description('alias for prompts'))

  program
    .command('tools')
    .description('inspecting the fixed read-only tool set')
    .command('list')
    .description('list fixed allowlist tools, enabled flags and tools_version')
    .option('--data-dir <dir>', 'data directory')
    .option('--profile <profile>', 'profile hint for offline policy defaults')
    .action(async (options: { dataDir?: string; profile?: string }) => {
      try {
        const remote = await agentOrNull('tools.list', {}, options.dataDir)
        if (remote !== null) {
          printJson({ ok: true, ...(remote as Record<string, unknown>) })
          return
        }
        const result = offlineToolsList(
          options.dataDir,
          options.profile,
        )
        printJson({ ok: true, ...result, offline: true })
      } catch (error) {
        fail(error)
      }
    })

  const analyses = program
    .command('analyses')
    .description('query triage analysis records and their tool audit (read-only; no agent required)')
  analyses
    .command('list')
    .description('list analysis records (verdict.v1)')
    .option('--data-dir <dir>', 'data directory')
    .option('--case-id <case_id>', 'filter by case id')
    .option('--limit <n>', 'max analyses to return (1-1000, default 100)')
    .action((options: { dataDir?: string; caseId?: string; limit?: string }) => {
      try {
        const limit = parseIntOption(options.limit, 'limit', 1, 1000)
        const result = listAnalyses({
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
          ...(options.caseId !== undefined ? { caseId: options.caseId } : {}),
          ...(limit !== undefined ? { limit } : {}),
        })
        printJson({ ok: true, ...result })
      } catch (error) {
        fail(error)
      }
    })
  analyses
    .command('show <analysis_id>')
    .description('show one analysis record with llm_steps audit and generated alert')
    .option('--data-dir <dir>', 'data directory')
    .action((analysisId: string, options: { dataDir?: string }) => {
      try {
        printJson({ ok: true, ...getAnalysis(analysisId, options.dataDir) })
      } catch (error) {
        fail(error)
      }
    })

  program.addHelpText(
    'after',
    [
      '',
      'Model endpoints default to localhost; external endpoints require llm.endpoint_confirmed=true.',
      'Response mode defaults to notify; block requires explicit confirmed policy (--response-mode block --confirm-block).',
      'Replay response actions default to the simulated executor; --replay-actions=os explicitly enables guarded OS block actions.',
      'Replay ingests events and, in detect mode, builds queued candidate Cases (learn mode builds none).',
      'Baselines are learned from clean traces and hot-activated with a monotonically increasing generation.',
      'feedback mark false_positive writes an active suppression + precedent transaction; confirmed writes a precedent only (never suppresses).',
      'Memory items are written only by explicit human feedback/CLI/UDS; memory revoke keeps the row for audit and bumps generation.',
      'agent run starts the resident runtime (UDS run/agent.sock 0600 in a 0700 dir, atomic health.json); SIGTERM stops gracefully.',
      'status --json prints antibody.status.v1; doctor --strict exits 2 when degraded; read-only commands work without an agent.',
      'mode/response-mode/policy/config reload write commands require the running agent (E_NO_AGENT otherwise); block requires --confirm.',
      'config reload validates policy/tools/prompts atomically; invalid packages keep the old snapshot, set last_error and log a rejected config_event.',
      'prompts list, tools list, analyses list|show query current config/DB; UDS routes hot feedback/baseline activation when an agent is running.',
      'collector probe reports live collector eligibility and per-source states/reasons; agent run --profile live --record <trace> records a replayable trace; collector capture is a bounded live capture.',
    ].join('\n'),
  )

  return program
}
