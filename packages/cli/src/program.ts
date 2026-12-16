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

export const CLI_NAME = 'antibody'
export const CLI_VERSION = '0.1.0'

function printJson(value: unknown, stream: NodeJS.WriteStream = process.stdout): void {
  stream.write(`${JSON.stringify(value, null, 2)}\n`)
}

/**
 * Antibody CLI skeleton. N1 exposes `--help`, `--version` and profile/config
 * validation; trace replay, daemon control (UDS), alerts and feedback commands
 * are wired in N2–N9 without changing this entry point.
 */
export function createProgram(): Command {
  const program = new Command()
  program
    .name(CLI_NAME)
    .description(
      'Antibody V1 — LLM-agent-driven single-host security triage and response assistant (Cordis plugin architecture; N1 skeleton)',
    )
    .version(CLI_VERSION, '-V, --version', 'print version')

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
        printJson({ ok: false, error: toSerializedError(error) }, process.stderr)
        process.exitCode = 1
      }
    })

  program.addHelpText(
    'after',
    [
      '',
      'Model endpoints default to localhost; external endpoints require llm.endpoint_confirmed=true.',
      'Response mode defaults to notify; block requires explicit enabled+confirmed policy values.',
    ].join('\n'),
  )

  return program
}
