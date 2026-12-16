import { readFileSync } from 'node:fs'
import { Command } from 'commander'
import {
  AntibodyError,
  PROFILE_NAME_LIST,
  PROFILE_PRESETS,
  toSerializedError,
  validateProfileConfig,
  type ProfileName,
} from '@antibody/core'
import { getEvent, listEvents, replayTrace, runDoctor } from '@antibody/control'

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
    .description('validate a trace file and ingest its events into the local SQLite store (ingest-only)')
    .option('--data-dir <dir>', 'data directory (default ~/.local/share/antibody or $ANTIBODY_DATA_DIR)')
    .option('--ephemeral', 'use a temporary data directory that is removed after the run')
    .option('--record <file>', 'write the normalized events as a replayable trace file')
    .option('--batch-size <n>', 'events per ingest batch (default 256)')
    .action(
      async (
        traceFile: string,
        options: { dataDir?: string; ephemeral?: boolean; record?: string; batchSize?: string },
      ) => {
        try {
          const batchSize = parseIntOption(options.batchSize, 'batch-size', 1, 100000)
          const result = await replayTrace({
            traceFile,
            ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
            ephemeral: options.ephemeral === true,
            ...(options.record !== undefined ? { record: options.record } : {}),
            ...(batchSize !== undefined ? { batchSize } : {}),
          })
          printJson({ ok: true, ...result })
        } catch (error) {
          fail(error)
        }
      },
    )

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

  program.addHelpText(
    'after',
    [
      '',
      'Model endpoints default to localhost; external endpoints require llm.endpoint_confirmed=true.',
      'Response mode defaults to notify; block requires explicit enabled+confirmed policy values.',
      'Replay is ingest-only in N2; triage/response run via the agent runtime (N6–N9).',
    ].join('\n'),
  )

  return program
}
