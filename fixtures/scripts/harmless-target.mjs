#!/usr/bin/env node
// Harmless simulated target for A5 OS-block demos.
// It never touches real credentials and never contacts external networks:
// `--read` only opens a clearly fake fixture file, and `--connect` is limited
// to a loopback listener that this script itself starts when given `--self-listen`.
import { createServer } from 'node:net'
import { readFileSync } from 'node:fs'

function arg(name) {
  const index = process.argv.indexOf(name)
  return index >= 0 ? process.argv[index + 1] : undefined
}

const readPath = arg('--read')
const connectHost = arg('--connect')
const connectPort = Number(arg('--connect-port') ?? '0')
const holdMs = Number(arg('--hold-ms') ?? '15000')

if (readPath !== undefined) {
  // Metadata-only demo: read the harmless fixture file and discard its content.
  const content = readFileSync(readPath, 'utf8')
  if (!content.includes('HARMLESS')) {
    process.stderr.write(`unexpected non-harmless fixture content in ${readPath}\n`)
    process.exit(2)
  }
}

let server
let connected = false
async function maybeConnect() {
  if (connectHost === undefined || !Number.isInteger(connectPort) || connectPort <= 0) return
  if (connectHost !== '127.0.0.1' && connectHost !== 'localhost') {
    process.stderr.write('refusing non-loopback connect in harmless target\n')
    process.exit(2)
  }
  server = createServer()
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const port = server.address().port
  const { connect } = await import('node:net')
  const socket = connect({ host: '127.0.0.1', port })
  socket.on('connect', () => {
    connected = true
  })
  socket.on('error', () => {})
  void port
  void server
}

function stop() {
  try {
    server?.close()
  } catch {
    // ignore
  }
  process.exit(0)
}

process.on('SIGTERM', stop)
process.on('SIGINT', stop)

await maybeConnect()
process.stdout.write(
  `${JSON.stringify({ harmless: true, target_pid: process.pid, read: readPath ?? null, loopback_connect: connected, hold_ms: holdMs })}\n`,
)
setTimeout(stop, Math.max(50, Number.isFinite(holdMs) ? holdMs : 15000))
