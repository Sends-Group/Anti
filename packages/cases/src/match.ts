/**
 * Deterministic path-glob and CIDR matching helpers used by attention signals
 * and baseline learning (architecture §6.3). No external dependencies and no
 * network access.
 */

const GLOB_CACHE = new Map<string, RegExp>()

/** Compile a path glob (`*` = non-slash chars, `**` = any chars, `?` = one non-slash char). */
export function globToRegExp(pattern: string): RegExp {
  const cached = GLOB_CACHE.get(pattern)
  if (cached) return cached
  let out = '^'
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        i++
        if (pattern[i + 1] === '/') {
          i++
          out += '(?:.*/)?'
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
  const compiled = new RegExp(out)
  GLOB_CACHE.set(pattern, compiled)
  return compiled
}

export function matchesGlob(path: string, pattern: string): boolean {
  return globToRegExp(pattern).test(path)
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
