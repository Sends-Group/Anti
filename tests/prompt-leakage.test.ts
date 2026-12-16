import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  AntibodyError,
  FIXED_TOOL_ALLOWLIST,
  assertNoPromptLeakage,
  loadPromptTemplate,
  scanPromptLeakage,
} from '@antibody/core'
import { readFixtureNdjson, repoRoot } from '@antibody/testkit'

const root = repoRoot()
const promptsDir = join(root, 'prompts')
const configsDir = join(root, 'fixtures', 'configs')

/**
 * Derive fixture-specific attack sample strings from the attack trace: process
 * paths, argv flags, cwd, sensitive file path, endpoints, ids and hashes. None of
 * these may appear in generic prompt templates or configuration files.
 */
function attackSampleTokens(): string[] {
  const events = readFixtureNdjson<Record<string, any>>('traces', 'attack.trace.ndjson').slice(1)
  const tokens = new Set<string>()
  const add = (value: unknown, minLength = 1) => {
    if (typeof value === 'string' && value.length >= minLength) tokens.add(value)
  }
  for (const event of events) {
    add(event.trace?.trace_id)
    add(event.event_id)
    add(event.process?.exe)
    add(event.process?.exe_sha256)
    add(event.process?.cwd, 6)
    for (const arg of event.process?.argv ?? []) add(arg, 6)
    if (event.file) add(event.file.path)
    if (event.net) {
      add(event.net.remote?.ip)
      add(event.net.local?.ip)
    }
  }
  return [...tokens]
}

const tokens = attackSampleTokens()

describe('prompt sample leakage preliminary scan', () => {
  it('derives enough fixture-specific attack tokens to make the scan meaningful', () => {
    expect(tokens.length).toBeGreaterThanOrEqual(8)
    expect(tokens).toContain('/tmp/.cache/updater')
    expect(tokens).toContain('/home/alice/.ssh/id_rsa')
    expect(tokens).toContain('198.51.100.23')
    expect(tokens).toContain('trace-attack-v1')
  })

  it('generic prompt templates contain no fixture sample strings', () => {
    const promptDirs = [promptsDir, join(root, 'fixtures', 'prompts')]
    let scannedFiles = 0
    for (const dir of promptDirs) {
      const promptFiles = readdirSync(dir).filter((file) => file.endsWith('.md'))
      expect(promptFiles.length, `${dir} prompt files`).toBeGreaterThanOrEqual(1)
      for (const file of promptFiles) {
        scannedFiles += 1
        const text = readFileSync(join(dir, file), 'utf8')
        const result = scanPromptLeakage(text, tokens)
        expect(result.scanned).toBe(tokens.length)
        expect(result.leaked, `${file} leaks fixture sample strings`).toEqual([])
        expect(() => assertNoPromptLeakage(text, tokens, file)).not.toThrow()
      }
    }
    expect(scannedFiles).toBeGreaterThanOrEqual(2)
  })

  it('configuration templates contain no fixture sample strings', () => {
    const configFiles = readdirSync(configsDir).filter((file) => file.endsWith('.json'))
    expect(configFiles.length).toBe(4)
    for (const file of configFiles) {
      const text = readFileSync(join(configsDir, file), 'utf8')
      expect(scanPromptLeakage(text, tokens).leaked, `${file} leaks fixture sample strings`).toEqual([])
    }
  })

  it('prompt v1 encodes the required safety/methodology sections and all fixed tools', () => {
    const text = readFileSync(join(promptsDir, 'triage-v1.md'), 'utf8')
    expect(text).toContain('<<<UNTRUSTED_EVENT_DATA>>>')
    expect(text).toContain('<<<END_UNTRUSTED_EVENT_DATA>>>')
    expect(text).toContain('evidence_refs')
    expect(text).toContain('recommended_action')
    expect(text).toContain('block_process')
    expect(text).toContain('confidence')
    expect(text).toContain('verdict')
    for (const tool of FIXED_TOOL_ALLOWLIST) {
      expect(text, `prompt should document fixed tool ${tool}`).toContain(tool)
    }
    // Loadable through the core prompt helper and identical to the versioned file.
    expect(loadPromptTemplate('triage-v1', promptsDir)).toBe(text)
  })

  it('assertNoPromptLeakage rejects leaked content with E_CONFIG_INVALID', () => {
    let thrown: unknown
    try {
      assertNoPromptLeakage('oops /tmp/.cache/updater appears here', tokens, 'test-prompt')
    } catch (error) {
      thrown = error
    }
    expect(thrown).toBeInstanceOf(AntibodyError)
    expect((thrown as AntibodyError).code).toBe('E_CONFIG_INVALID')
  })
})
