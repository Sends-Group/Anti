import { AntibodyError } from '@antibody/core'

/**
 * Deterministic path-glob and CIDR matching helpers used by attention signals
 * and baseline learning (architecture §6.3). No external dependencies and no
 * network access.
 *
 * Path globs are matched with a bounded dynamic-programming matcher instead of
 * a backtracking RegExp so model-controlled `path_glob` values cannot trigger
 * catastrophic backtracking (ReDoS). Pattern complexity is capped (wildcard
 * segments / length) and the compiled-token cache is LRU-bounded.
 */

export const MAX_GLOB_PATTERN_LENGTH = 512
export const MAX_GLOB_WILDCARD_SEGMENTS = 16

export const GLOB_CACHE_LIMIT = 256

type GlobToken =
  | { kind: 'lit'; text: string }
  | { kind: 'q' }
  | { kind: 'star' }
  | { kind: 'dstar' }
  | { kind: 'dird' }

interface CompiledGlob {
  tokens: GlobToken[]
  wildcardSegments: number
}

const GLOB_CACHE = new Map<string, CompiledGlob>()

export interface GlobComplexity {
  ok: boolean
  reason?: string
  pattern_length: number
  wildcard_segments: number
}

/** Static complexity/complexity pre-check shared by tool argument validation. */
export function checkGlobComplexity(pattern: string): GlobComplexity {
  if (typeof pattern !== 'string' || pattern.length === 0) {
    return { ok: false, reason: 'glob pattern must be a non-empty string', pattern_length: 0, wildcard_segments: 0 }
  }
  if (pattern.length > MAX_GLOB_PATTERN_LENGTH) {
    return {
      ok: false,
      reason: `glob pattern length ${pattern.length} exceeds ${MAX_GLOB_PATTERN_LENGTH}`,
      pattern_length: pattern.length,
      wildcard_segments: 0,
    }
  }
  let wildcardSegments = 0
  for (let i = 0; i < pattern.length; i++) {
    if (pattern[i] !== '*') continue
    // Count each star run (`*`, `**`, `**/`) once.
    wildcardSegments += 1
    while (i + 1 < pattern.length && pattern[i + 1] === '*') i++
  }
  if (wildcardSegments > MAX_GLOB_WILDCARD_SEGMENTS) {
    return {
      ok: false,
      reason: `glob pattern has ${wildcardSegments} wildcard segments (max ${MAX_GLOB_WILDCARD_SEGMENTS})`,
      pattern_length: pattern.length,
      wildcard_segments: wildcardSegments,
    }
  }
  return { ok: true, pattern_length: pattern.length, wildcard_segments: wildcardSegments }
}

/** Reject over-complex globs at tool boundaries with `E_TOOL_DENIED`. */
export function validateGlobPattern(pattern: unknown): void {
  if (typeof pattern !== 'string') {
    throw new AntibodyError('E_TOOL_DENIED', 'path_glob must be a string')
  }
  const check = checkGlobComplexity(pattern)
  if (!check.ok) {
    throw new AntibodyError('E_TOOL_DENIED', `path_glob rejected: ${check.reason}`, {
      max_pattern_length: MAX_GLOB_PATTERN_LENGTH,
      max_wildcard_segments: MAX_GLOB_WILDCARD_SEGMENTS,
      pattern_length: check.pattern_length,
      wildcard_segments: check.wildcard_segments,
    })
  }
}

function pushToken(tokens: GlobToken[], token: GlobToken): void {
  const prev = tokens[tokens.length - 1]
  if (token.kind === 'lit') {
    if (typeof token.text !== 'string' || token.text.length === 0) return
    if (prev && prev.kind === 'lit') {
      prev.text += token.text
      return
    }
    tokens.push({ kind: 'lit', text: token.text })
    return
  }
  if (token.kind === 'star') {
    if (prev && (prev.kind === 'star' || prev.kind === 'dstar')) return
    tokens.push(token)
    return
  }
  if (token.kind === 'dstar') {
    if (prev && prev.kind === 'dstar') return
    if (prev && prev.kind === 'star') {
      tokens[tokens.length - 1] = { kind: 'dstar' }
      return
    }
    if (prev && prev.kind === 'dird') {
      // `**/` followed by `**` is still a single any-char star.
      tokens[tokens.length - 1] = { kind: 'dstar' }
      return
    }
    tokens.push(token)
    return
  }
  if (token.kind === 'dird') {
    if (prev && (prev.kind === 'dird' || prev.kind === 'dstar')) return
    tokens.push(token)
    return
  }
  tokens.push(token)
}

function compileGlob(pattern: string): CompiledGlob | null {
  const check = checkGlobComplexity(pattern)
  if (!check.ok) return null
  const tokens: GlobToken[] = []
  let i = 0
  while (i < pattern.length) {
    const ch = pattern[i]!
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        i += 2
        if (pattern[i] === '/') {
          i += 1
          pushToken(tokens, { kind: 'dird' })
        } else {
          pushToken(tokens, { kind: 'dstar' })
        }
      } else {
        i += 1
        pushToken(tokens, { kind: 'star' })
      }
    } else if (ch === '?') {
      i += 1
      pushToken(tokens, { kind: 'q' })
    } else {
      i += 1
      pushToken(tokens, { kind: 'lit', text: ch })
    }
  }
  return { tokens, wildcardSegments: check.wildcard_segments }
}

function compiledFor(pattern: string): CompiledGlob | null {
  const cached = GLOB_CACHE.get(pattern)
  if (cached) {
    // Refresh LRU order.
    GLOB_CACHE.delete(pattern)
    GLOB_CACHE.set(pattern, cached)
    return cached
  }
  const compiled = compileGlob(pattern)
  if (!compiled) return null
  if (GLOB_CACHE.size >= GLOB_CACHE_LIMIT) {
    const oldest = GLOB_CACHE.keys().next().value
    if (oldest !== undefined) GLOB_CACHE.delete(oldest)
  }
  GLOB_CACHE.set(pattern, compiled)
  return compiled
}

/** Number of patterns currently held in the bounded glob compilation cache. */
export function globCacheSize(): number {
  return GLOB_CACHE.size
}

/**
 * Compile a path glob (`*` = non-slash chars, `**` = any chars, double-star-slash =
 * any directory prefix, `?` = one non-slash char) into an anchored RegExp. Kept for
 * API compatibility; runtime matching uses the bounded DP matcher below.
 */
export function globToRegExp(pattern: string): RegExp {
  if (!checkGlobComplexity(pattern).ok) {
    throw new AntibodyError('E_TOOL_DENIED', `glob pattern rejected: ${checkGlobComplexity(pattern).reason}`, {
      max_pattern_length: MAX_GLOB_PATTERN_LENGTH,
      max_wildcard_segments: MAX_GLOB_WILDCARD_SEGMENTS,
    })
  }
  let out = '^'
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        i++
        if (pattern[i + 1] === '/') {
          i++
          out += '(?:[^/]*/)*'
        } else {
          out += '.*'
        }
      } else {
        out += '[^/]*'
      }
    } else if (ch === '?') {
      out += '[^/]'
    } else {
      out += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&')
    }
  }
  out += '$'
  return new RegExp(out)
}

function matchTokens(path: string, tokens: readonly GlobToken[]): boolean {
  const n = path.length
  // Literal-only fast path.
  if (tokens.length === 0) return n === 0
  if (tokens.length === 1 && tokens[0]!.kind === 'lit') return path === tokens[0]!.text

  const m = tokens.length
  let next = new Uint8Array(n + 1)
  next[n] = 1
  for (let ti = m - 1; ti >= 0; ti--) {
    const token = tokens[ti]!
    const cur = new Uint8Array(n + 1)
    if (token.kind === 'lit') {
      const text = token.text
      const tlen = text.length
      for (let pi = 0; pi + tlen <= n; pi++) {
        if (next[pi + tlen] === 1 && path.startsWith(text, pi)) cur[pi] = 1
      }
    } else if (token.kind === 'q') {
      for (let pi = 0; pi < n; pi++) {
        if (next[pi + 1] === 1 && path[pi] !== '/') cur[pi] = 1
      }
    } else if (token.kind === 'star') {
      cur[n] = next[n]!
      for (let pi = n - 1; pi >= 0; pi--) {
        const consume = path[pi] !== '/' && cur[pi + 1] === 1
        cur[pi] = next[pi] === 1 || consume ? 1 : 0
      }
    } else if (token.kind === 'dstar') {
      cur[n] = next[n]!
      for (let pi = n - 1; pi >= 0; pi--) {
        cur[pi] = next[pi] === 1 || cur[pi + 1] === 1 ? 1 : 0
      }
    } else {
      // `**/` = optional any-chars directory prefix `(?:.*/)?`.
      cur[n] = next[n]!
      let best = false
      for (let pi = n - 1; pi >= 0; pi--) {
        if (path[pi] === '/' && next[pi + 1] === 1) best = true
        cur[pi] = next[pi] === 1 || best ? 1 : 0
      }
    }
    next = cur
  }
  return next[0] === 1
}

export function matchesGlob(path: string, pattern: string): boolean {
  const compiled = compiledFor(pattern)
  if (!compiled) return false
  return matchTokens(path, compiled.tokens)
}

function parseIpv4(input: string): number | null {
  const parts = input.split('.')
  if (parts.length !== 4) return null
  let value = 0
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null
    const n = Number(part)
    if (!Number.isInteger(n) || n < 0 || n > 255) return null
    value = value * 256 + n
  }
  return value >>> 0
}

function parseIpv6(input: string): bigint | null {
  let s = input.trim().toLowerCase()
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1)
  const zone = s.indexOf('%')
  if (zone >= 0) s = s.slice(0, zone)
  if (s.includes('.')) {
    const idx = s.lastIndexOf(':')
    if (idx < 0) return null
    const v4 = parseIpv4(s.slice(idx + 1))
    if (v4 === null) return null
    const hi = ((v4 >>> 16) & 0xffff).toString(16)
    const lo = (v4 & 0xffff).toString(16)
    s = `${s.slice(0, idx + 1)}${hi}:${lo}`
  }
  const halves = s.split('::')
  if (halves.length > 2) return null
  const head = halves[0] ? halves[0]!.split(':') : []
  const tail = halves.length === 2 && halves[1] ? halves[1]!.split(':') : []
  const groups =
    halves.length === 2
      ? [...head, ...Array<string>(Math.max(0, 8 - head.length - tail.length)).fill('0'), ...tail]
      : head
  if (groups.length !== 8) return null
  let value = 0n
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null
    value = (value << 16n) | BigInt(Number.parseInt(group, 16))
  }
  return value
}

/** True when `ip` falls inside `cidr` (IPv4/IPv6; bare IP = single-host match). */
export function matchCidr(ip: string, cidr: string): boolean {
  const slash = cidr.indexOf('/')
  const network = slash >= 0 ? cidr.slice(0, slash) : cidr
  const prefixRaw = slash >= 0 ? cidr.slice(slash + 1) : undefined
  const prefix = prefixRaw === undefined ? undefined : Number(prefixRaw)

  const v4ip = parseIpv4(ip)
  const v4net = parseIpv4(network)
  if (v4ip !== null && v4net !== null) {
    const p = prefix ?? 32
    if (!Number.isInteger(p) || p < 0 || p > 32) return false
    const mask = p === 0 ? 0 : (0xffffffff << (32 - p)) >>> 0
    return (v4ip & mask) === (v4net & mask)
  }

  const v6ip = parseIpv6(ip)
  const v6net = parseIpv6(network)
  if (v6ip !== null && v6net !== null) {
    const p = prefix ?? 128
    if (!Number.isInteger(p) || p < 0 || p > 128) return false
    const shift = BigInt(128 - p)
    return (v6ip >> shift) === (v6net >> shift)
  }

  return prefix === undefined && ip.toLowerCase() === network.toLowerCase()
}

/**
 * Baseline destination grouping: IPv4 addresses are grouped into their /24
 * network (e.g. 192.0.2.10 -> 192.0.2.0/24); IPv6 falls back to a /128 host
 * prefix so matching remains deterministic.
 */
export function cidrForIp(ip: string): string {
  const v4 = parseIpv4(ip)
  if (v4 !== null) {
    const octets = ip.split('.')
    return `${octets[0]}.${octets[1]}.${octets[2]}.0/24`
  }
  return `${ip.trim().toLowerCase()}/128`
}
