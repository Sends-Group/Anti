# Linux 实时采集插件与原生 sidecar（N10）

范围：`@antibody/source` 的 `source-linux` 插件 + `native/collector-linux` 原生 eBPF CO-RE sidecar，以及 `agent run --profile live`、`collector probe|capture` CLI。

## 1. 组件与数据流

```text
Linux kernel tracepoints/kprobes
  → collector.bpf.c（CO-RE，ringbuf，固定 raw_event；仅元数据）
  → antibody-collector-linux（/proc 进程快照补全 + exe SHA-256 + NDJSON `antibody.collector.v1`，stdio）
  → SourceLinux（ctx.effect 托管子进程/退避/日志/清理，NDJSON 校验，逐源健康，`lost` 计数）
  → Normalizer（event.v1 schema/脱敏/路径归一/确定性 ID）
  → SQLite + ctx.cases + triage（与回放完全相同的业务链路）
  → `--record <trace>`（antibody.trace.v1，可被 `antibody replay` 直接消费）
```

- **P0 源**：`process.exec`（`sched_process_exec` tracepoint + `/proc/<pid>` 快照）、`file.access`（`sys_enter_openat/unlinkat/renameat2/fchmodat/fchownat` tracepoint，仅路径/操作/标志元数据）、`net.connect`（`kprobe/tcp_connect`、`kprobe/udp_sendmsg`，本地/远端 IP:port、proto、outbound）。
- **P1 占位**：`auth`、`persistence` 恒为 `disabled`（reason `P1 reserved (disabled in V1)`），`hello.capabilities.auth/persistence=false`；V1 不挂载任何 P1 探针。
- **不采集内容**：文件事件只含路径、op、flags；不读取目标文件内容、环境变量或网络载荷。原生程序只读取 `/proc` 元数据并对可执行文件计算 `exe_sha256`。`event.v1` 中 `file` 仅允许 `path/op/flags/file_sha256/size`。
- **自身/管理进程排除**：`SourceLinux` 启动 sidecar 时传 `--exclude-pid <node-agent-pid>`，sidecar 同时排除自身 PID（`getpid()`）。BPF 对原始/目标命名空间 PID 都做比较，避免录制文件、SQLite/日志写入被采集造成自反馈循环。该排除只过滤事件，不计入 `events_lost`。

## 2. 事件源生命周期、退避、日志与清理

- `SourceLinux` 由 `ctx.sources.registerSource()` 通过 Cordis `ctx.effect` 注册；fiber 卸载/`handle.dispose()` 时执行清理并 `await source.stop()`（无孤儿进程）。
- `agent run --profile live` 启动时创建并注册 `SourceLinux` 并开始 `ingestSource` 后台流（`profile=live`，事件经同一 Normalizer 入库）；优雅关闭顺序：`beginStop` → `triage.stop` → 停止 sidecar 并等待流 flush/录制关闭 → 等待在途 triage → 关闭 UDS → 最终 `health.json`（`state=stopped`）→ 逆序卸载 fiber。
- **退出/崩溃退避**：sidecar 非预期退出时，P0 源先标 `degraded` + `collector_exited:...`，按 `initialDelayMs=250`、倍增、`maxDelayMs=5000`、`maxRestarts=5` 重启；耗尽后标 `unavailable` + `collector_restart_exhausted:<exit>`。`stop()`/卸载期间不重启。
- **hello 超时**：`helloTimeoutMs`（默认 3000ms）内未收到 `hello` 时源标 `degraded` + `collector_no_hello`，不阻塞 Agent 启动。
- **日志与子进程环境**：`<data-dir>/logs/collector.log`（目录 0700 / 文件 0600），记录 spawn 参数、hello、stderr、lost、重启/退出/停止；日志失败不影响主链路。N14（L-3）起 sidecar 子进程使用最小环境变量白名单，不再继承 `ANTIBODY_LLM_API_KEY` 等敏感环境变量。
- **停止**：`SIGTERM` → `stopTimeoutMs`（默认 1000ms）等待 → 仍存活则 `SIGKILL` 并回收；`stop()` 幂等。`nextBatch()` 在 `stop()` 后返回 EOF，驱动 `ingestSource` 正常 `endRun()` 并关闭 `TraceWriter`。
- **协议校验**：每行 NDJSON 经 `antibody.collector.v1` 联合 schema 校验；无法解析/非法消息只记日志并递增 `protocol_error`，将可用源标 `degraded` + `collector_protocol_error`，后续合法事件仍处理；P1 事件被丢弃。畸形事件不会进入 Normalizer/SQLite。

## 3. 能力探测与降级（逐源状态 + reason）

Node 侧 `probeCollectorCapabilities()` 同步探测，sidecar 自身加载前也会做同样的内核探测：

| 条件 | `eligible` | 逐源状态 / reason |
| --- | --- | --- |
| 非 Linux（如 macOS） | false | `process/file/net: unavailable`，`platform_unsupported:<platform>` |
| helper 不存在 | false | `unavailable`，`collector_binary_missing:<path>` |
| helper 不可执行 | false | `unavailable`，`collector_binary_not_executable:<path>` |
| 无 `/sys/kernel/btf/vmlinux` | false | `unavailable`，`no_btf` |
| 内核 < 5.8.0 | false | `unavailable`，`kernel_too_old:<release>` |
| 无 `CAP_BPF` 或 `CAP_PERFMON`（含无特权容器里的 uid 0） | false | `unavailable`，`missing_capability:CAP_BPF+CAP_PERFMON`（或缺少的单项） |
| BTF/内核/权限满足 | true | P0 源 `available`；P1 `disabled` |
| BPF open/load/attach/ringbuf/config 失败 | — | helper 输出 `hello` + `health` + `error(E_SOURCE_UNAVAILABLE)` 并保持存活等待停止；`unavailable`，`bpf_open_failed:...`/`bpf_load_failed:...`/`attach_failed:<prog>`/`attach_partial_failed:<prog>`/`ringbuf_create_failed:...` |

- `CAP_BPF`/`CAP_PERFMON` 从 `/proc/self/status` 的 `CapEff` 读取并检查 bit39/bit38；**即使 euid 0 也检查**（无特权容器常见 uid 0 但缺少能力）。仅当无法读取 `CapEff` 且 euid 0 时才按传统 root 处理。
- helper 路径解析优先级：`--collector-bin` / 运行时 `binaryPath` > `ANTIBODY_COLLECTOR_BIN` > 首个存在的候选：`<data-dir>/bin/collector-linux`、`/usr/local/libexec/antibody/collector-linux`、`/usr/libexec/antibody/collector-linux`、当前仓库 `native/collector-linux/antibody-collector-linux`；均不存在时报告第一个候选缺失。
- 探测/降级不会阻止 Agent 启动：`doctor --strict` 在 `degraded=true` 时退出码 2；`status --json` 中 `sources` 与 `degraded_reasons` 明示每个 P0 源状态与 reason；`agent run --profile live --collector-bin <missing>` 仍能启动并在 SIGTERM 下干净退出 0。
- **ringbuf 丢失可见**：`reserve_event()` 失败按源递增 `lost_counts`；sidecar 轮询差值并输出 `{"type":"lost","source":"file|net|process","count":N,"reason":"ringbuf backpressure"}`；`SourceLinux` 累加到对应源 `events_lost`，源标 `degraded` + reason `events_lost:<总数>`，`status`/`doctor` 可见。Node 接收队列上限 50,000 条事件也会按丢失计数而不是无限占用内存。

## 4. 文件过滤

内核默认过滤器（`--file-capture default`，`file_capture_all=0`）：
- `openat`：flags 含写/创建/截断/追加（`O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND`）→ 采集，op=`write`；
- 只读 `openat`：路径包含 `.ssh/`、`.aws/`、`.gnupg/` 或 `/etc/shadow` → 采集，op=`read`（覆盖架构默认敏感 glob 的常见路径；如自定义敏感路径不在其中，使用 `all`）；
- `unlinkat`/`renameat2`/`fchmodat`/`fchownat` 始终采集（op=`unlink`/`rename`/`chmod`/`chown`）。

`--file-capture all`（`file_capture_all=1`）解除 openat 过滤：所有 open 元数据都采集（op=`read`，写 open 仍为 `write`）。仅元数据，永不读取文件内容；高流量场景应评估 ringbuf/事件量并保留默认过滤。

## 5. 构建、分发与权限

依赖（Debian/Ubuntu）：`clang llvm libbpf-dev libelf-dev zlib1g-dev binutils make gcc`。**不需要 `bpftool`/完整 `vmlinux.h`**：只访问少量内核字段，`collector_types.h` 用 `preserve_access_index` 声明这些类型/字段，libbpf 加载时按内核 BTF 做 CO-RE 重定位；BPF ELF 通过 `ld -r -b binary` 嵌入 userspace 二进制。

```bash
cd native/collector-linux
make                     # 产出 antibody-collector-linux（需与目标内核架构匹配）
# Apple Silicon 上运行 x86_64 容器模拟时，uname 可能报告 x86_64 而内核为 arm64：
make ARCH=arm64          # 以实际内核架构为准（BTF/内核为 arm64）
make install DESTDIR=/   # 安装到 /usr/local/libexec/antibody/collector-linux
```

分发方式：
1. 离线 tarball 中附带按目标 kernel 架构构建的 `antibody-collector-linux`，安装到 `<data-dir>/bin/collector-linux`（默认首选候选）或 `/usr/local/libexec/antibody/collector-linux`；
2. 或通过 `ANTIBODY_COLLECTOR_BIN=/path/to/collector-linux`（环境变量）或 `agent run --profile live --collector-bin <path>` / `collector capture --collector-bin <path>` 指定；
3. 运行要求：内核 ≥ 5.8，启用 BTF（`/sys/kernel/btf/vmlinux`），进程具备 `CAP_BPF`+`CAP_PERFMON`（root 或 capability）。若在容器内运行，需允许访问 tracefs（例如挂载/挂载 `tracefs` 到 `/sys/kernel/tracing` 或 `/sys/kernel/debug/tracing`，特权/相应能力）以及 `bpf()` 系统调用；无权限时按上一节逐源降级，不崩溃。
4. 验证 helper：`./antibody-collector-linux --version`；`./antibody-collector-linux --help`；未加载 eBPF 前的探测/降级可通过 `antibody collector probe` 观察（见下）。

## 6. CLI 与录制/回放

```bash
# 能力探测（逐源状态 + reason；不可用也是 ok:true 的诊断结果）
antibody collector probe --data-dir <dir> [--collector-bin <path>]

# 有界实时采集并录制可回放 trace（metadata-only）
antibody collector capture --record <trace.ndjson> --duration-ms 2000 \
  --data-dir <dir> [--collector-bin <path>] [--file-capture default|all] [--pid-ns <dev>:<ino>] [--ephemeral]

# 常驻 Agent（live profile）；停止时自动 flush/关闭录制文件
antibody agent run --profile live --data-dir <dir> \
  [--record <trace.ndjson>] [--collector-bin <path>] [--file-capture default|all] [--pid-ns <dev>:<ino>]

# 回放录制文件（与 replay profile 相同链路；source=live 的事件 ID/字段保留）
antibody replay <trace.ndjson> --data-dir <dir> [--mode learn|detect]
```

录制产物为 `antibody.trace.v1`（header `source=live`、`collector=collector-linux`）+ 每行 `antibody.event.v1`（保留 live ULID `event_id`、`process`/`file`/`net` 元数据、`trace{seq}`）；写入文件权限 0600，可直接被 `source-replay`/`replay` 消费。`agent run --profile live` 的 `status --json` 展示 5 个逐源条目（3 P0 + 2 P1 disabled）及 `events_total/events_lost/last_event_at/reason`；`doctor --strict` 在任何源 `degraded/unavailable` 时退出 2。

## 7. 容器/VM PID 命名空间对齐（设计与实测）

- **设计**：sidecar 读取目标 PID 命名空间文件（默认 `/proc/self/ns/pid`，可用 `--pid-ns-path <path>` 指向任意 `/proc/<pid>/ns/pid`）的 `stat` `dev:ino`；也支持显式 `--pid-ns <dev>:<ino>`（CLI `--pid-ns`/`agent run --pid-ns` 透传）。配置经 BPF `config` ARRAY map 传入；采集时调用 `bpf_get_ns_current_pid_tgid(dev, ino, &ns, sizeof(ns))` 将当前任务 PID/TGID 转换到目标命名空间（P0 事件的 `process.pid` 使用转换后的 tgid；同时记录原始 tgid 用于 `/proc` 回退）。若 helper 返回失败（如进程不属于该命名空间、或旧内核不支持），回退到当前命名空间 PID。`hello.pid_namespace` 回显 `<dev>:<ino>`（未配置时为 `init`）。
- **对齐约定**：sidecar 与 Agent 应运行在同一 PID 命名空间（同一容器/同一 VM/宿主机），此时转换后的 PID 与本机 `/proc` 一致，Node 侧 `/proc/<pid>` 快照补全（ppid/uid/cwd/argv/start_time_ticks）与进程一致；若把 sidecar 放在宿主而 Agent 在容器内，需要让 sidecar 以 `--pid-ns-path /proc/<container-init>/ns/pid`（或显式 `dev:ino`）转换到 Agent 的命名空间，并确保 sidecar 的 `/proc` 能解析该命名空间 PID（否则事件 PID 已对齐但 `/proc` 元数据会回退到事件提供的 exe 路径/默认值，不缺失必填字段）。
- **实测（Docker Desktop LinuxKit VM 内核 `7.0.14-linuxkit`，arm64 内核 / x86_64 容器经 Rosetta；Kali 容器）**：

| 测试 | 实测结果 |
| --- | --- |
| 特权容器内 `collector probe` | `platform=linux`、BTF present=true、kernel supported=true、`CapEff=000001ffffffffff`、`eligible=true`、3 个 P0 源 `available`、P1 `disabled` |
| 非特权容器内 `collector probe` | `CapEff=00000000a80425fb`（缺 CAP_BPF/CAP_PERFMON），`eligible=false`、P0 三个源 `unavailable` + `missing_capability:CAP_BPF+CAP_PERFMON` |
| 非特权容器 `agent run --profile live --collector-bin /bin/sh` | 仍启动；`status` `degraded=true` 且 `degraded_reasons` 含 `source:process|file|net:unavailable:missing_capability:CAP_BPF+CAP_PERFMON`；`doctor --strict` 退出 2；SIGTERM 退出 0；`logs/collector.log` 记录 unavailable |
| 特权容器真实 eBPF 采集（`collector capture --record`，触发 `cat /root/.ssh/id_rsa_live`、写 `/tmp/...`、TCP/UDP 连接、exec `/bin/sleep`） | 录到 10 条事件：`process.exec` 6、`file.access` 3（写文件 op=write、敏感路径 `/root/.ssh/id_rsa_live` op=read、/dev/null 写）、`net.connect` 1（tcp 127.0.0.1:54330 → 127.0.0.1:45454 outbound）；字段完整（pid/ppid/uid/exe/exe_sha256/argv/cwd/start_time_ticks、file path/op/flags、net proto/local/remote/direction）；录制 trace 在宿主机 `replay`：`events_seen=10, events_inserted=10, skipped=0, lost=0`，事件 ID 保持 |
| 文件过滤对比 | `default`：只录到写打开与敏感路径读；对 `/etc/hostname` 的普通只读 open **未采集**。`all`：同一普通只读 `/etc/hostname` 被采集（op=read，`file_capture=all`） |
| 特权容器 `agent run --profile live --record` | 启动并 spawn helper（`--exclude-pid 11`），`status` 5 源：process/file/net `available`（`events_total=13/4/1`）、auth/persistence `disabled`，`degraded=false`；活动后录制 23 条事件（process.exec 15、file.access 7、net.connect 1）；SIGTERM 退出 0、socket 清理，录制 trace 宿主机 replay 成功（23 条全部入库） |
| IPv6 连接 | `::1 → ::1:45458` tcp outbound 正确输出 local/remote IPv6 地址与端口（local `::1:39066`） |
| PID 命名空间测量 | 外层容器：`/proc/self/ns/pid` = `pid:[4026532556]`，`stat -L -c '%d %i'` = `5 4026532556`；`hello.pid_namespace="5:4026532556"`；真实采集事件 PID（如 cat=21、node=22、sleep=29）与容器 `/proc` 一致；`--exclude-pid 11` 正确排除了 Node Agent（未转换/原始 PID 与目标 PID 比较均生效，证明转换路径生效） |
| 嵌套 PID 命名空间（`unshare --pid --fork --mount-proc`） | 内层 `/proc/self/ns/pid` = `pid:[4026532688]`，`stat` = `5 4026532688`；外层观察到 unshare shell 为 PID 11 时，内层看到自身 PID 为 1（即 `bpf_get_ns_current_pid_tgid(5, 4026532688, ...)` 这类目标命名空间转换的输入/预期输出关系） |
| 无 tracefs 容器（未挂载 tracefs） | tracepoint attach 返回 `attach_failed:sched_process_exec`/`attach_failed:on_openat,...`，kprobe 源仍可 attach；逐源 reason 可见、整体不崩溃（该场景下 process/file `unavailable`，net `available`） |

> 注：Docker Desktop 的 x86_64 容器在 Apple Silicon 上通过 Rosetta 运行，容器内 `uname -m` 可能报告 `x86_64`，但实际内核 BTF 为 arm64；BPF kprobe 上下文 `pt_regs` 必须按真实内核架构选择，因此在该容器构建/测试时使用 `make ARCH=arm64`。真实目标环境（Ubuntu x86_64 VM 或原生 arm64 Linux）按 `uname -m` 构建即可。上述容器实测中，Rosetta 将 `/proc/<pid>/exe` 显示为 `/run/rosetta/rosetta`（非 Rosetta 原生 Linux 上显示真实可执行文件路径并计算真实 `exe_sha256`；`process.exec` 的 `exe` 取自 exec tracepoint filename，已正确显示 `/usr/bin/cat` 等并计算其哈希）。容器内使用 tracepoints 需挂载 tracefs（`mount -t tracefs tracefs /sys/kernel/tracing`）；kprobe/ringbuf 在特权容器内实测可用。

## 8. 隐私红线与不做项

- 不采集文件内容、环境变量、命令行外的进程内存、网络载荷/解密流量、凭据明文；`exe_sha256` 是唯一读取的文件字节（可执行文件哈希，且有缓存）。
- 不默认抓取所有只读文件打开；只有敏感路径 token 命中或 `file_capture=all`。
- P1（`auth.session`、`persistence.change`）在 V1 明确 disabled，仅保留占位。
- 不监听网络、不依赖 auditd/inotify/ptrace；不把 eBPF 直接加载进 Node；非 Linux 平台不加载本插件的 native 代码（`source-linux` 仅在 live profile 的 Linux 上有意义，macOS 上默认是逐源 `unavailable` 降级且不影响 replay/test/CLI）。

## 9. 相关文档

- 仓库入口与快速开始：[README.md](../README.md)
- 运维手册（部署、profile、配置热更新、响应与记忆）：[operations.md](operations.md)
- CLI 参考（`collector probe|capture`、`agent run --profile live`）：[cli.md](cli.md)
- 安全默认与隐私红线：[security.md](security.md)
- 离线 A1–A10 / 实时 R1–R5 验收：[runbook-a1-a10.md](runbook-a1-a10.md)、[runbook-r1-r5.md](runbook-r1-r5.md)
- FAQ 与排障：[faq.md](faq.md)
- SEND-2 结论索引：[send2-index.md](send2-index.md)
