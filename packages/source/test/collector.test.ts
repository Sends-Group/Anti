import { chmodSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  COLLECTOR_P1_DISABLED_REASON,
  parseCapEff,
  parseCollectorLine,
  probeCollectorCapabilities,
  resolveCollectorBinary,
  sanitizeHost,
} from '@antibody/source'
import { createTempDataDir, readFixtureNdjson } from '@antibody/testkit'

function setup() {
  const dir = createTempDataDir()
  const binary = join(dir.path, 'collector-linux')
  writeFileSync(binary, '#!/bin/sh\nexit 0\n', { mode: 0o755 })
  chmodSync(binary, 0o755)
  const btf = join(dir.path, 'vmlinux')
  writeFileSync(btf, 'btf')
  return { dir, binary, btf }
}

describe('collector capability probe (N10)', () => {
  it('reports missing capabilities per source with stable reasons and disabled P1 placeholders', () => {
    const { dir, binary, btf } = setup()
    try {
      const linux = {
        dataDir: dir.path,
        binaryPath: binary,
        platform: 'linux' as const,
        euid: 0,
        kernelRelease: '6.8.0-45-generic',
        btfPath: btf,
      }

      const unsupported = probeCollectorCapabilities({ ...linux, platform: 'darwin' })
      expect(unsupported).toMatchObject({
        platform: 'darwin',
        linux: false,
        eligible: false,
        reason: 'platform_unsupported:darwin',
      })
      expect(unsupported.sources.find((s) => s.name === 'process')).toMatchObject({
        state: 'unavailable',
        reason: 'platform_unsupported:darwin',
      })
      expect(unsupported.sources.find((s) => s.name === 'auth')).toMatchObject({
        state: 'disabled',
        reason: COLLECTOR_P1_DISABLED_REASON,
      })
      expect(unsupported.sources.find((s) => s.name === 'persistence')?.state).toBe('disabled')

      const missing = probeCollectorCapabilities({ ...linux, binaryPath: join(dir.path, 'nope') })
      expect(missing.eligible).toBe(false)
      expect(missing.reason).toBe(`collector_binary_missing:${join(dir.path, 'nope')}`)
      expect(missing.binary).toMatchObject({ present: false, executable: false })

      const nonExec = join(dir.path, 'not-exec')
      writeFileSync(nonExec, '#!/bin/sh\n', { mode: 0o644 })
      chmodSync(nonExec, 0o644)
      const notExecutable = probeCollectorCapabilities({ ...linux, binaryPath: nonExec })
      expect(notExecutable.reason).toBe(`collector_binary_not_executable:${nonExec}`)

      const noBtf = probeCollectorCapabilities({ ...linux, btfPath: join(dir.path, 'missing-btf') })
      expect(noBtf).toMatchObject({ eligible: false, reason: 'no_btf' })

      const oldKernel = probeCollectorCapabilities({ ...linux, kernelRelease: '5.4.0-200-generic' })
      expect(oldKernel).toMatchObject({ eligible: false, reason: 'kernel_too_old:5.4.0-200-generic' })
      expect(oldKernel.kernel.supported).toBe(false)

      const noCaps = probeCollectorCapabilities({
        ...linux,
        euid: 1000,
        capEff: '0000000000000000',
      })
      expect(noCaps.eligible).toBe(false)
      expect(noCaps.reason).toBe('missing_capability:CAP_BPF+CAP_PERFMON')
      expect(noCaps.privileges).toMatchObject({ root: false, sufficient: false, missing: ['CAP_BPF', 'CAP_PERFMON'] })

      const capHex = ((1n << 38n) | (1n << 39n)).toString(16).padStart(16, '0')
      const withCaps = probeCollectorCapabilities({ ...linux, euid: 1000, capEff: capHex })
      expect(withCaps).toMatchObject({ eligible: true, reason: null })
      expect(withCaps.privileges).toMatchObject({ root: false, sufficient: true, missing: [] })
      expect(withCaps.sources.filter((s) => ['process', 'file', 'net'].includes(s.name))).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ name: 'process', state: 'available', reason: null }),
          expect.objectContaining({ name: 'file', state: 'available', reason: null }),
          expect.objectContaining({ name: 'net', state: 'available', reason: null }),
        ]),
      )

      const allCapsHex = '000001ffffffffff'
      const rootNoCaps = probeCollectorCapabilities({ ...linux, euid: 0, capEff: '00000000a80425fb' })
      expect(rootNoCaps).toMatchObject({ eligible: false, reason: 'missing_capability:CAP_BPF+CAP_PERFMON' })

      const root = probeCollectorCapabilities({ ...linux, euid: 0, capEff: allCapsHex })
      expect(root).toMatchObject({ eligible: true, reason: null })
      expect(root.binary).toMatchObject({ present: true, executable: true })
      expect(root.btf.present).toBe(true)
      expect(root.kernel).toMatchObject({ release: '6.8.0-45-generic', minimum: '5.8.0', supported: true })
    } finally {
      dir.cleanup()
    }
  })

  it('resolves the helper binary precedence explicit > env > data-dir candidate > defaults', () => {
    const { dir, binary } = setup()
    try {
      expect(resolveCollectorBinary({ dataDir: dir.path, binaryPath: '/explicit/bin', env: { ANTIBODY_COLLECTOR_BIN: '/env/bin' } })).toBe('/explicit/bin')
      expect(resolveCollectorBinary({ dataDir: dir.path, env: { ANTIBODY_COLLECTOR_BIN: '/env/bin' } })).toBe('/env/bin')
      const inDataDir = join(dir.path, 'bin', 'collector-linux')
      expect(resolveCollectorBinary({ dataDir: dir.path, env: {}, exists: (p) => p === inDataDir })).toBe(inDataDir)
      expect(resolveCollectorBinary({ dataDir: dir.path, env: {}, exists: () => false })).toBe(inDataDir)
      expect(binary.endsWith('collector-linux')).toBe(true)
    } finally {
      dir.cleanup()
    }
  })

  it('parses/validates collector.v1 NDJSON lines and rejects malformed/untrusted input', () => {
    const messages = readFixtureNdjson<Record<string, any>>('collector', 'messages.ndjson')
    for (const message of messages) {
      const parsed = parseCollectorLine(JSON.stringify(message))
      expect(parsed.ok, JSON.stringify(message).slice(0, 80)).toBe(true)
    }
    expect(parseCollectorLine('not-json')).toMatchObject({ ok: false })
    expect(parseCollectorLine(JSON.stringify({ schema: 'antibody.collector.v1', type: 'hello' }))).toMatchObject({ ok: false })
    expect(
      parseCollectorLine(
        JSON.stringify({
          schema: 'antibody.collector.v1',
          type: 'health',
          sources: [{ name: 'process', state: 'nope', reason: null, events_total: 0, events_lost: 0, last_event_at: null }],
        }),
      ),
    ).toMatchObject({ ok: false })
    // Extra content fields are stripped by the contract schema, never forwarded.
    const eventMessage = messages.find((m) => m.type === 'event')!
    const withContent = parseCollectorLine(
      JSON.stringify({
        ...eventMessage,
        event: {
          ...eventMessage.event,
          kind: 'file.access',
          file: { path: '/etc/shadow', op: 'read', flags: ['O_RDONLY'], content: 'SECRET' },
        },
      }),
    )
    expect(withContent.ok).toBe(true)
    if (withContent.ok && withContent.message.type === 'event') {
      expect((withContent.message.event as any).file?.content).toBeUndefined()
      expect(JSON.stringify(withContent.message.event)).not.toContain('SECRET')
    }
  })

  it('sanitizes host labels and parses CapEff', () => {
    expect(sanitizeHost('host live/01!')).toBe('host-live-01-')
    expect(sanitizeHost('')).toBe('host-live-01')
    expect(sanitizeHost('a')).toBe('a01')
    expect(sanitizeHost('x'.repeat(100)).length).toBe(63)
    expect(parseCapEff('Name:\tfoo\nCapEff:\t000000c000000000\n')).toBe('000000c000000000')
    expect(parseCapEff('no caps')).toBeNull()
  })
})
