import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { randomBytes } from 'node:crypto'
import {
  AntibodyError,
  promptFilePath,
  scanPromptLeakage,
  type PolicySnapshot,
} from '@antibody/core'

// ---------------------------------------------------------------------------
// Minimal YAML subset parser (JSON is always accepted too)
// ---------------------------------------------------------------------------

function stripYamlComment(line: string): string {
  let quote: '"' | "'" | null = null
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!
    if (quote !== null) {
      if (ch === '\\' && quote === '"') i += 1
      else if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]!))) {
      return line.slice(0, i)
    }
  }
  return line
}

function splitTopLevel(value: string, separator = ','): string[] {
  const out: string[] = []
  let quote: '"' | "'" | null = null
  let depth = 0
  let start = 0
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i]!
    if (quote !== null) {
      if (ch === '\\' && quote === '"') i += 1
      else if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '[' || ch === '{') depth += 1
    else if (ch === ']' || ch === '}') depth -= 1
    else if (ch === separator && depth === 0) {
      out.push(value.slice(start, i))
      start = i + 1
    }
  }
  out.push(value.slice(start))
  return out
}

function findTopLevelColon(value: string): number {
  let quote: '"' | "'" | null = null
  let depth = 0
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i]!
    if (quote !== null) {
      if (ch === '\\' && quote === '"') i += 1
      else if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '[' || ch === '{') depth += 1
    else if (ch === ']' || ch === '}') depth -= 1
    else if (ch === ':' && depth === 0) {
      const next = value[i + 1]
      if (next === undefined || /\s/.test(next)) return i
    }
  }
  return -1
}

function parseScalar(raw: string): unknown {
  const value = raw.trim()
  if (value.length === 0) return null
  if (value.startsWith('"') && value.endsWith('"') && value.length >= 2) {
    try {
      return JSON.parse(value) as unknown
    } catch {
      return value.slice(1, -1)
    }
  }
  if (value.startsWith("'") && value.endsWith("'") && value.length >= 2) {
    return value.slice(1, -1).replace(/''/g, "'")
  }
  if (value === '[]') return []
  if (value === '{}') return {}
  if (value.startsWith('[') && value.endsWith(']')) {
    const inner = value.slice(1, -1).trim()
    if (inner.length === 0) return []
    return splitTopLevel(inner).map((item) => parseScalar(item))
  }
  if (value.startsWith('{') && value.endsWith('}')) {
    try {
      return JSON.parse(value) as unknown
    } catch {
      const out: Record<string, unknown> = {}
      for (const part of splitTopLevel(value.slice(1, -1))) {
        const colon = findTopLevelColon(part)
        if (colon === -1) continue
        const key = String(parseScalar(part.slice(0, colon)))
        out[key] = parseScalar(part.slice(colon + 1))
      }
      return out
    }
  }
  const lower = value.toLowerCase()
  if (lower === 'null' || value === '~') return null
  if (lower === 'true') return true
  if (lower === 'false') return false
  if (/^-?\d+$/.test(value)) {
    const parsed = Number.parseInt(value, 10)
    if (Number.isSafeInteger(parsed)) return parsed
  }
  if (/^-?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?$/.test(value)) {
    const parsed = Number.parseFloat(value)
    if (Number.isFinite(parsed)) return parsed
  }
  return value
}

interface YamlLine {
  indent: number
  content: string
}

/** Parse a YAML subset sufficient for policy/tools configs (nested maps, scalar lists). */
export function parseYamlSubset(text: string): unknown {
  const lines: YamlLine[] = []
  for (const rawLine of text.split(/\r?\n/)) {
    const cleaned = stripYamlComment(rawLine).replace(/\s+$/, '')
    if (cleaned.trim().length === 0) continue
    if (cleaned.trim() === '---' || cleaned.trim() === '...') continue
    const indent = cleaned.length - cleaned.trimStart().length
    lines.push({ indent, content: cleaned.trim() })
  }
  if (lines.length === 0) return {}
  let index = 0

  const parseBlock = (minIndent: number): unknown => {
    const line = lines[index]
    if (!line) return null
    if (line.content.startsWith('- ') || line.content === '-') {
      return parseSequence(line.indent)
    }
    return parseMapping(line.indent)
  }

  const parseNested = (parentIndent: number): unknown => {
    const next = lines[index]
    if (!next || next.indent <= parentIndent) return null
    return parseBlock(next.indent)
  }

  const parseSequence = (indent: number): unknown[] => {
    const out: unknown[] = []
    while (index < lines.length) {
      const line = lines[index]!
      if (line.indent < indent) break
      if (line.indent > indent) break
      if (!(line.content.startsWith('- ') || line.content === '-')) break
      index += 1
      const rest = line.content === '-' ? '' : line.content.slice(2).trim()
      if (rest.length === 0) {
        const nested = parseNested(indent)
        out.push(nested === null ? null : nested)
        continue
      }
      const colon = findTopLevelColon(rest)
      if (colon !== -1) {
        const item: Record<string, unknown> = {}
        const key = String(parseScalar(rest.slice(0, colon)))
        const valueRaw = rest.slice(colon + 1).trim()
        if (valueRaw.length === 0) {
          const nested = parseNested(indent)
          item[key] = nested === null ? null : nested
        } else {
          item[key] = parseScalar(valueRaw)
        }
        // Additional mapping keys aligned under the sequence item.
        while (index < lines.length) {
          const next = lines[index]!
          if (next.indent <= indent) break
          if (next.content.startsWith('- ') || next.content === '-') break
          const nested = parseMapping(next.indent)
          if (nested && typeof nested === 'object' && !Array.isArray(nested)) {
            Object.assign(item, nested as Record<string, unknown>)
          }
          break
        }
        out.push(item)
      } else {
        out.push(parseScalar(rest))
      }
    }
    return out
  }

  const parseMapping = (indent: number): Record<string, unknown> => {
    const out: Record<string, unknown> = {}
    while (index < lines.length) {
      const line = lines[index]!
      if (line.indent < indent) break
      if (line.indent > indent) break
      if (line.content.startsWith('- ') || line.content === '-') break
      const colon = findTopLevelColon(line.content)
      if (colon === -1) {
        throw new AntibodyError('E_CONFIG_INVALID', `invalid YAML mapping line: ${line.content}`)
      }
      index += 1
      const key = String(parseScalar(line.content.slice(0, colon)))
      const valueRaw = line.content.slice(colon + 1).trim()
      if (valueRaw.length === 0) {
        const next = lines[index]
        if (next && next.indent > indent) {
          out[key] = parseBlock(next.indent)
        } else {
          out[key] = null
        }
      } else {
        out[key] = parseScalar(valueRaw)
      }
    }
    return out
  }

  const parsed = parseBlock(lines[0]!.indent)
  if (index < lines.length) {
    throw new AntibodyError('E_CONFIG_INVALID', `unexpected YAML content near: ${lines[index]!.content}`)
  }
  return parsed
}

/** Parse JSON or YAML text; format inferred from extension when provided. */
export function parseConfigText(text: string, filePath?: string): unknown {
  const trimmed = text.trim()
  if (trimmed.length === 0) {
    throw new AntibodyError('E_CONFIG_INVALID', `config file is empty${filePath ? `: ${filePath}` : ''}`)
  }
  const ext = filePath ? filePath.slice(filePath.lastIndexOf('.')).toLowerCase() : ''
  if (ext === '.json' || trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return JSON.parse(trimmed) as unknown
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      throw new AntibodyError('E_CONFIG_INVALID', `invalid JSON config${filePath ? ` ${filePath}` : ''}: ${message}`)
    }
  }
  try {
    return parseYamlSubset(text)
  } catch (error) {
    if (error instanceof AntibodyError) throw error
    const message = error instanceof Error ? error.message : String(error)
    throw new AntibodyError('E_CONFIG_INVALID', `invalid YAML config${filePath ? ` ${filePath}` : ''}: ${message}`)
  }
}

export function readConfigFile(filePath: string): unknown {
  const path = resolve(filePath)
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    throw new AntibodyError('E_CONFIG_INVALID', `failed to read config ${path}: ${message}`, { path })
  }
  return parseConfigText(text, path)
}

// ---------------------------------------------------------------------------
// Config paths & persisted policy state
// ---------------------------------------------------------------------------

export function findFirstExisting(paths: readonly string[]): string | null {
  for (const path of paths) {
    if (existsSync(path)) return path
  }
  return null
}

export function authoredPolicyConfigCandidates(dataDir: string): string[] {
  const dir = join(dataDir, 'config')
  return [join(dir, 'policy.json'), join(dir, 'policy.yml'), join(dir, 'policy.yaml')]
}

export function authoredToolsConfigCandidates(dataDir: string): string[] {
  const dir = join(dataDir, 'config')
  return [join(dir, 'tools.json'), join(dir, 'tools.yml'), join(dir, 'tools.yaml')]
}

export interface PersistedPolicyState {
  schema: 'antibody.policy_state.v1'
  generation: number
  config_generation: number
  policy: PolicySnapshot
}

export function policyStatePath(dataDir: string): string {
  return join(dataDir, 'state', 'policy.json')
}

export function readPolicyState(dataDir: string): PersistedPolicyState | null {
  const path = policyStatePath(dataDir)
  if (!existsSync(path)) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8')) as unknown
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    throw new AntibodyError('E_CONFIG_INVALID', `invalid persisted policy state ${path}: ${message}`, { path })
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new AntibodyError('E_CONFIG_INVALID', `persisted policy state is not an object: ${path}`, { path })
  }
  const record = parsed as Record<string, unknown>
  const generation = record.generation
  const configGeneration = record.config_generation
  if (
    record.schema !== 'antibody.policy_state.v1' ||
    typeof generation !== 'number' ||
    !Number.isInteger(generation) ||
    generation < 0 ||
    typeof configGeneration !== 'number' ||
    !Number.isInteger(configGeneration) ||
    configGeneration < 0 ||
    typeof record.policy !== 'object' ||
    record.policy === null
  ) {
    throw new AntibodyError('E_CONFIG_INVALID', `persisted policy state failed validation: ${path}`, { path })
  }
  return {
    schema: 'antibody.policy_state.v1',
    generation,
    config_generation: configGeneration,
    policy: record.policy as PolicySnapshot,
  }
}

export function writePolicyStateAtomic(state: PersistedPolicyState): void {
  const dataDir = state.policy.data_dir
  if (typeof dataDir !== 'string' || dataDir.length === 0) return
  const path = policyStatePath(dataDir)
  const dir = dirname(path)
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    const tmp = `${path}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
    try {
      writeFileSync(tmp, `${JSON.stringify(state, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
      renameSync(tmp, path)
    } catch (error) {
      rmSync(tmp, { force: true })
      throw error
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    throw new AntibodyError('E_INTERNAL', `failed to persist policy state to ${path}: ${message}`, { path })
  }
}

// ---------------------------------------------------------------------------
// Prompt & config leakage checks
// ---------------------------------------------------------------------------

export function promptCandidates(promptVersion: string, dataDir?: string): string[] {
  const out: string[] = []
  if (typeof dataDir === 'string' && dataDir.length > 0) {
    out.push(join(dataDir, 'prompts', `${promptVersion}.md`))
  }
  out.push(promptFilePath(promptVersion))
  return out
}

export function loadPromptForReload(promptVersion: string, dataDir?: string): { path: string; text: string } {
  const candidates = promptCandidates(promptVersion, dataDir)
  const found = findFirstExisting(candidates)
  if (!found) {
    throw new AntibodyError('E_CONFIG_INVALID', `prompt template not found: ${promptVersion}`, {
      prompt_version: promptVersion,
      candidates,
    })
  }
  try {
    return { path: found, text: readFileSync(found, 'utf8') }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    throw new AntibodyError('E_CONFIG_INVALID', `failed to read prompt template ${found}: ${message}`, {
      prompt_version: promptVersion,
      path: found,
    })
  }
}

export function listAvailablePrompts(dataDir?: string): Array<{ version: string; path: string }> {
  const seen = new Map<string, string>()
  const dirs: string[] = []
  if (typeof dataDir === 'string' && dataDir.length > 0) dirs.push(join(dataDir, 'prompts'))
  dirs.push('prompts')
  for (const dir of dirs) {
    if (!existsSync(dir)) continue
    let files: string[]
    try {
      files = readdirSync(dir).filter((file) => file.endsWith('.md')).sort()
    } catch {
      continue
    }
    for (const file of files) {
      const version = file.slice(0, -3)
      if (!seen.has(version)) seen.set(version, join(dir, file))
    }
  }
  return [...seen.entries()]
    .map(([version, path]) => ({ version, path }))
    .sort((a, b) => (a.version < b.version ? -1 : a.version > b.version ? 1 : 0))
}

function collectTraceTokensFromFile(filePath: string, tokens: Set<string>): void {
  let text: string
  try {
    text = readFileSync(filePath, 'utf8')
  } catch {
    return
  }
  const add = (value: unknown, minLength = 1) => {
    if (typeof value === 'string' && value.length >= minLength) tokens.add(value)
  }
  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim()
    if (line.length === 0) continue
    let parsed: unknown
    try {
      parsed = JSON.parse(line) as unknown
    } catch {
      continue
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) continue
    const event = parsed as Record<string, any>
    if (event.schema !== 'antibody.event.v1') continue
    add(event.event_id)
    add(event.trace?.trace_id)
    add(event.process?.exe)
    add(event.process?.exe_sha256)
    add(event.process?.cwd, 6)
    if (Array.isArray(event.process?.argv)) {
      for (const arg of event.process.argv) add(arg, 6)
    }
    if (event.file) add(event.file?.path)
    if (event.net) {
      add(event.net?.remote?.ip)
      add(event.net?.local?.ip)
    }
  }
}

/** Fixture/recorded attack sample tokens that must never be hardcoded into prompts/configs. */
export function collectForbiddenSamples(dataDir?: string): string[] {
  const tokens = new Set<string>()
  const traceDirs: string[] = []
  if (typeof dataDir === 'string' && dataDir.length > 0) traceDirs.push(join(dataDir, 'traces'))
  traceDirs.push(join('fixtures', 'traces'))
  for (const dir of traceDirs) {
    if (!existsSync(dir)) continue
    let files: string[]
    try {
      files = readdirSync(dir).filter((file) => file.endsWith('.ndjson')).sort()
    } catch {
      continue
    }
    for (const file of files) collectTraceTokensFromFile(join(dir, file), tokens)
  }
  return [...tokens]
}

export function assertNoConfigSampleLeakage(text: string, samples: readonly string[], label: string): void {
  const result = scanPromptLeakage(text, samples)
  if (result.leaked.length > 0) {
    throw new AntibodyError('E_CONFIG_INVALID', `${label} leaks fixture sample strings: ${result.leaked.join(', ')}`, {
      source: label,
      leaked: result.leaked,
    })
  }
}
