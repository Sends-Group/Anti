# collector-linux (N10)

Native eBPF CO-RE metadata-only sidecar for the `source-linux` Cordis plugin.

- Sources: P0 `process.exec` (`sched_process_exec`), `file.access` (`sys_enter_openat`, `unlinkat`, `renameat2`, `fchmodat`, `fchownat`), `net.connect` (`tcp_connect`, `udp_sendmsg`). P1 (`auth`, `persistence`) disabled in V1.
- Protocol: `antibody.collector.v1` NDJSON on stdout (`hello`, `event`, `health`, `lost`, `error`).
- Privacy: metadata only. File events never contain file contents; only `/proc` metadata and executable SHA-256 are read.
- Lifecycle is owned by the Node plugin (`--stdio`, `--file-capture default|all`, `--exclude-pid <agent-pid>`, `--pid-ns <dev>:<ino>`, `--pid-ns-path <path>`, `--host <name>`).

Build (requires `clang llvm libbpf-dev libelf-dev zlib1g-dev binutils make gcc`):

```bash
make
make install DESTDIR=/
```

`bpftool` and a generated `vmlinux.h` are not required; `collector_types.h` declares only the CO-RE fields used by the BPF program with `preserve_access_index`.

See [docs/collector-linux.md](../../docs/collector-linux.md) for capability/degradation reasons, filtering rules, recording/replay commands, distribution, and container/VM PID namespace measurements.
