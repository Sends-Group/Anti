import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { repoRoot } from '@antibody/testkit'

const root = repoRoot()
const nativeDir = join(root, 'native', 'collector-linux')
const read = (...parts: string[]) => readFileSync(join(...parts), 'utf8')

function collectKeys(value: unknown, keys: Set<string> = new Set()): Set<string> {
  if (Array.isArray(value)) {
    for (const item of value) collectKeys(item, keys)
  } else if (typeof value === 'object' && value !== null) {
    for (const [key, child] of Object.entries(value)) {
      keys.add(key)
      collectKeys(child, keys)
    }
  }
  return keys
}

describe('native collector-linux helper (N10)', () => {
  it('ships the eBPF CO-RE helper, protocol wrapper, SHA-256 and build/distribution docs', () => {
    for (const file of [
      'Makefile',
      'README.md',
      'collector.h',
      'collector_types.h',
      'collector.bpf.c',
      'main.c',
      'sha256.c',
      'sha256.h',
    ]) {
      expect(existsSync(join(nativeDir, file)), file).toBe(true)
    }
    const makefile = read(nativeDir, 'Makefile')
    expect(makefile).toContain('-target bpf')
    expect(makefile).toContain('-lbpf')
    expect(makefile).toContain('ld -r -b binary')
    expect(makefile).toContain('install -D -m 0755')
    expect(makefile).not.toMatch(/btf dump/)
    expect(read(nativeDir, 'README.md')).toContain('docs/collector-linux.md')

    const docs = read(root, 'docs', 'collector-linux.md')
    for (const term of [
      'antibody.collector.v1',
      'bpf_get_ns_current_pid_tgid',
      'file_capture',
      'ANTIBODY_COLLECTOR_BIN',
      'collector_binary_missing',
      'missing_capability:CAP_BPF+CAP_PERFMON',
      'no_btf',
      'ringbuf',
      'events_lost',
      'P1 reserved',
      '4026532556',
      '4026532688',
      '--record',
    ]) {
      expect(docs, term).toContain(term)
    }
  })

  it('collects P0 process/file/net metadata only, keeps P1 disabled and supports filters/lost/PID namespace', () => {
    const bpf = read(nativeDir, 'collector.bpf.c')
    const types = read(nativeDir, 'collector_types.h')
    const header = read(nativeDir, 'collector.h')
    const main = read(nativeDir, 'main.c')

    for (const hook of [
      'tracepoint/sched/sched_process_exec',
      'tracepoint/syscalls/sys_enter_openat',
      'tracepoint/syscalls/sys_enter_unlinkat',
      'tracepoint/syscalls/sys_enter_renameat2',
      'tracepoint/syscalls/sys_enter_fchmodat',
      'tracepoint/syscalls/sys_enter_fchownat',
      'kprobe/tcp_connect',
      'kprobe/udp_sendmsg',
    ]) {
      expect(bpf, hook).toContain(hook)
    }
    expect(bpf).toContain('BPF_MAP_TYPE_RINGBUF')
    expect(bpf).toContain('bpf_ringbuf_reserve')
    expect(bpf).toContain('lost_counts')
    expect(bpf).toContain('bpf_get_ns_current_pid_tgid')
    expect(bpf).toContain('file_capture_all')
    expect(bpf).toContain('sensitive_path')
    expect(bpf).toContain('exclude_pid1')
    expect(bpf).toContain('exclude_pid2')
    expect(types).toContain('preserve_access_index')
    expect(header).toContain('struct collector_config')
    expect(header).toContain('COLLECTOR_PATH_MAX')
    expect(bpf).not.toMatch(/auth\.session|persistence\.change/)
    expect(main).toContain('P1 reserved (disabled in V1)')
    expect(main).toContain('--exclude-pid')
    expect(main).toContain('--file-capture')
    expect(main).toContain('--pid-ns')
    expect(main).toContain('bpf_object__open_mem')
    expect(main).toContain('P1_REASON')
    expect(main).toContain('"disabled"')
  })

  it('never emits or stores file content fields in the event contract or helper output', () => {
    const eventSchema = JSON.parse(read(root, 'schemas', 'event.v1.schema.json')) as Record<string, any>
    const keys = collectKeys(eventSchema)
    for (const forbidden of ['content', 'file_content', 'file_data', 'body', 'env']) {
      expect(keys.has(forbidden), `event.v1 must not carry field ${forbidden}`).toBe(false)
    }
    expect(eventSchema.$defs.file.properties).toMatchObject({
      path: expect.anything(),
      op: expect.anything(),
      flags: expect.anything(),
    })
    const main = read(nativeDir, 'main.c')
    // Emitted JSON keys contain no content/body/env payload fields.
    expect(main).not.toMatch(/"content"\s*:/)
    expect(main).not.toMatch(/"file_content"\s*:/)
    expect(main).not.toMatch(/"body"\s*:/)
    expect(main).not.toMatch(/"env"\s*:/)
    // Only executable hashing reads file bytes; file.access records path metadata only.
    expect(main).toContain('static bool sha256_file(const char *path, char hex[65])')
    expect(main).not.toMatch(/open\([^)]*event->path/)
  })
})
