import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Command } from 'commander'
import {
  AntibodyError,
  PROFILE_NAME_LIST,
  PROFILE_PRESETS,
  parseEndpoint,
  toSerializedError,
  validatePolicy,
  validateProfileConfig,
  type PolicySnapshot,
  type ProfileName,
} from '@antibody/core'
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
  createProfileContext,
  feedbackMark,
  getCase,
  getEvent,
  listCases,
  listEvents,
  listMemory,
  replayTrace,
  revokeMemory,
  runDoctor,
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
    .description('atomically activate a stored baseline (generation increments; invalid keeps the old baseline)')
    .option('--data-dir <dir>', 'data directory')
    .action((baselineId: string, options: { dataDir?: string }) => {
      try {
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
    .description('validate and import a baseline JSON file (invalid records fail with E_BASELINE_INVALID)')
    .option('--data-dir <dir>', 'data directory')
    .option('--activate', 'activate the imported baseline')
    .action((file: string, options: { dataDir?: string; activate?: boolean }) => {
      try {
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
      (alertId: string, options: { verdict: string; note?: string; dataDir?: string }) => {
        try {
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
    .description('revoke a memory item (sets active=false, bumps generation, keeps the row for audit)')
    .option('--json', 'output JSON (the default machine-readable output)')
    .option('--data-dir <dir>', 'data directory')
    .action((memoryId: string, options: { dataDir?: string }) => {
      try {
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
    .description('check data dir, store schema and source availability (--strict exits 2 when degraded)')
    .option('--data-dir <dir>', 'data directory')
    .option('--profile <profile>', 'profile to check (live|replay|test, default replay)')
    .option('--strict', 'exit with code 2 when any check is degraded/unavailable')
    .action((options: { dataDir?: string; profile?: string; strict?: boolean }) => {
      try {
        const result = runDoctor({
          ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
          ...(options.profile !== undefined ? { profile: options.profile } : {}),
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
    ].join('\n'),
  )

  return program
}
