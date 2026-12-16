// Offline acceptance network guard. Loaded via `node --import` (or NODE_OPTIONS)
// for the harness and every child CLI process it spawns.
//
// The offline A1-A10 layer must run with zero external (and zero loopback)
// network access: replay profile uses trace + cassette/scripted doubles only.
// Unix-domain sockets are allowed because the local agent control plane uses
// them (`run/agent.sock`). Any HTTP(S), fetch, DNS, TCP, TLS or datagram
// attempt is recorded and rejected with E_NETWORK_FORBIDDEN.
import { appendFileSync } from 'node:fs'
import { createRequire, syncBuiltinESMExports } from 'node:module'

const require = createRequire(import.meta.url)
const net = require('node:net')
const tls = require('node:tls')
const http = require('node:http')
const https = require('node:https')
const dns = require('node:dns')
const dgram = require('node:dgram')

const GLOBAL_KEY = '__ANTIBODY_OFFLINE_NETGUARD__'

function guardLogPath() {
  return process.env.ANTIBODY_NETGUARD_LOG
}

function describeArg(arg) {
  if (arg === undefined || arg === null) return null
  if (typeof arg === 'string') return arg
  if (typeof arg === 'number') return String(arg)
  if (arg instanceof URL) return arg.href
  if (typeof arg === 'object') {
    const out = {}
    if (arg.href !== undefined) out.href = String(arg.href)
    if (arg.host !== undefined) out.host = String(arg.host)
    if (arg.hostname !== undefined) out.hostname = String(arg.hostname)
    if (arg.port !== undefined) out.port = Number(arg.port)
    if (arg.path !== undefined) out.path = String(arg.path)
    if (arg.url !== undefined) out.url = typeof arg.url === 'string' ? arg.url : String(arg.url?.href ?? '')
    return JSON.stringify(out)
  }
  return String(arg)
}

function recordAndReject(api, args) {
  const detail = args.map((arg) => describeArg(arg)).filter((item) => item !== null).join(' ')
  const entry = {
    pid: process.pid,
    api,
    detail: detail.slice(0, 500),
    at: new Date().toISOString(),
  }
  const logPath = guardLogPath()
  if (typeof logPath === 'string' && logPath.length > 0) {
    try {
      appendFileSync(logPath, `${JSON.stringify(entry)}\n`, { encoding: 'utf8' })
    } catch {
      // Logging must never hide the blocked-network error below.
    }
  }
  const error = new Error(`network access blocked by offline acceptance guard: ${api}${detail ? ` ${detail}` : ''}`)
  error.code = 'E_NETWORK_FORBIDDEN'
  throw error
}

function unwrapOptions(arg) {
  // Node >= 24 may call Socket.prototype.connect with the normalized-args
  // array ([options, callback, Symbol(normalizedArgs)]) as a single argument.
  if (Array.isArray(arg)) return arg[0]
  return arg
}

function isUnixSocketArgs(args) {
  const first = unwrapOptions(args[0])
  if (typeof first === 'string') return first.startsWith('/')
  if (first && typeof first === 'object' && !(first instanceof URL)) {
    return typeof first.path === 'string' && first.path.length > 0 && first.port === undefined
  }
  return false
}

function wrapNet(original, api) {
  return function guardedConnect(...args) {
    if (isUnixSocketArgs(args)) return original.apply(this, args)
    return recordAndReject(api, args)
  }
}

const originalCreateConnection = net.createConnection
net.createConnection = wrapNet(originalCreateConnection, 'net.createConnection')
net.connect = wrapNet(originalCreateConnection, 'net.connect')

const originalSocketConnect = net.Socket.prototype.connect
net.Socket.prototype.connect = function guardedSocketConnect(...args) {
  if (isUnixSocketArgs(args)) return originalSocketConnect.apply(this, args)
  return recordAndReject('net.Socket.connect', args)
}

tls.connect = function guardedTlsConnect(...args) {
  return recordAndReject('tls.connect', args)
}
if (tls.TLSSocket && tls.TLSSocket.prototype && typeof tls.TLSSocket.prototype.connect === 'function') {
  tls.TLSSocket.prototype.connect = function guardedTlsSocketConnect(...args) {
    return recordAndReject('tls.TLSSocket.connect', args)
  }
}

for (const moduleName of ['request', 'get']) {
  http[moduleName] = function guardedHttp(...args) {
    return recordAndReject(`http.${moduleName}`, args)
  }
  https[moduleName] = function guardedHttps(...args) {
    return recordAndReject(`https.${moduleName}`, args)
  }
}

const dnsBlocked = ['lookup', 'lookupService', 'resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCname', 'resolveMx', 'resolveTxt', 'resolveSrv', 'resolveNaptr', 'resolveSoa', 'resolvePtr', 'resolveNs']
for (const name of dnsBlocked) {
  if (typeof dns[name] === 'function') {
    dns[name] = function guardedDns(...args) {
      return recordAndReject(`dns.${name}`, args)
    }
  }
  if (dns.promises && typeof dns.promises[name] === 'function') {
    dns.promises[name] = function guardedDnsPromises(...args) {
      return Promise.reject(recordAndReject(`dns.promises.${name}`, args))
    }
  }
}

dgram.createSocket = function guardedDgramCreateSocket(...args) {
  return recordAndReject('dgram.createSocket', args)
}

// Fetch is the single runtime network seam in production and must never be
// reachable in the offline deterministic layer.
globalThis.fetch = function guardedFetch(...args) {
  return Promise.reject(recordAndReject('fetch', args))
}
if (typeof globalThis.WebSocket === 'function') {
  globalThis.WebSocket = function guardedWebSocket(...args) {
    return recordAndReject('WebSocket', args)
  }
}

try {
  syncBuiltinESMExports()
} catch {
  // Older Node versions: the CJS objects are still patched for require()/fetch.
}

globalThis[GLOBAL_KEY] = {
  guarded: true,
  log: guardLogPath() ?? null,
  blocked: 0,
}
