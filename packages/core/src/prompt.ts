import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { AntibodyError } from './errors.js'

export const PROMPTS_DIR_NAME = 'prompts'

export function promptFilePath(promptVersion: string, promptsDir = PROMPTS_DIR_NAME): string {
  return join(promptsDir, `${promptVersion}.md`)
}

/** Load a versioned prompt template; missing templates are a configuration error. */
export function loadPromptTemplate(promptVersion: string, promptsDir = PROMPTS_DIR_NAME): string {
  const path = promptFilePath(promptVersion, promptsDir)
  try {
    return readFileSync(path, 'utf8')
  } catch (error) {
    throw new AntibodyError('E_CONFIG_INVALID', `prompt template not found: ${path}`, {
      prompt_version: promptVersion,
      path,
    })
  }
}

export interface PromptLeakageResult {
  scanned: number
  leaked: string[]
}

/**
 * Preliminary leakage scan for prompts/configs: fixture-specific attack sample
 * strings (process names, paths, IPs, ids) must never appear in generic prompts
 * or configuration templates. Matching is case-insensitive substring based.
 */
export function scanPromptLeakage(text: string, forbiddenSamples: readonly string[]): PromptLeakageResult {
  const haystack = text.toLowerCase()
  const leaked: string[] = []
  for (const sample of forbiddenSamples) {
    const needle = sample.trim().toLowerCase()
    if (needle.length === 0) continue
    if (haystack.includes(needle)) leaked.push(sample)
  }
  return { scanned: forbiddenSamples.length, leaked }
}

export function assertNoPromptLeakage(
  text: string,
  forbiddenSamples: readonly string[],
  sourceLabel = 'prompt',
): void {
  const result = scanPromptLeakage(text, forbiddenSamples)
  if (result.leaked.length > 0) {
    throw new AntibodyError('E_CONFIG_INVALID', `${sourceLabel} leaks fixture sample strings: ${result.leaked.join(', ')}`, {
      source: sourceLabel,
      leaked: result.leaked,
    })
  }
}
