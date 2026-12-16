# Antibody V1 运维手册

适用版本：V1（`0.1.0`，实现 N1–N10 已合入 `main`；文档 N13 / SEND-27）。本文所有命令均在当前离线仓库实测（Node 26 / macOS 开发机；Linux 实时采集见 [collector-linux.md](collector-linux.md)）。CLI 参数完整清单见 [cli.md](cli.md)，字段契约见 [schemas.md](schemas.md)。

---

## 1. 运行形态与进程模型

- **单机常驻 Agent**：`antibody agent run` 启动 Cordis 服务图（`store → policy → sources → cases → llm → tools → memory → triage → response → control`），同时暴露本地 UDS 控制面与原子写出的 `health.json`。
- **CLI 控制面**：只读命令（`events/cases/alerts/analyses list|show`、`baseline list/show`、`memory list`、`status` 离线回退等）可直接读 SQLite / `health.json`，**无需 Agent 运行**；写命令（`mode set`、`response-mode set`、`policy set`、`config reload`、`agent shutdown`）必须经 UDS，Agent 未运行时返回 `E_NO_AGENT`。
- **热路径命令**：`baseline activate/import`、`feedback mark`、`memory revoke` 在 Agent 运行时自动走 UDS 热生效；Agent 未运行时回退为离线 DB 事务（下次启动/下次 Case 生效）。
- **单写者**：SQLite 为单写者模型（WAL）。运行 Agent 时不要用另一进程直接写同一个 `antibody.db`；离线 CLI 写命令若与运行中 Agent 冲突会得到 `E_DB_BUSY`/`E_DB_ERROR`。
- **N14 安全加固（SEND-30，PR #13 已合入）**：凭据脱敏、glob/工具边界、live 水位 flush、提示分隔符转义、DB 文件权限、热更新审计、记忆事务/来源守卫、响应 pending 占位与审计补齐均已生效；N12 复审通过。
- **优雅停止**：`Ctrl+C` / `SIGTERM` 或 `antibody agent shutdown` → 状态 `stopping` → 停止接收 UDS 命令 → 停止采集/等待少量在途 triage → 写最终 `stopped` 状态到 `health.json` → 移除 socket → 逆序卸载 Cordis fiber（无残留进程/socket）。

## 2. 数据目录布局与权限

数据目录解析优先级：`--data-dir` > `$ANTIBODY_DATA_DIR` > `~/.local/share/antibody`。

```text
<data-dir>/
  antibody.db            SQLite WAL 单文件库（events/cases/analyses/llm_steps/alerts/feedback/memory_items/
                         response_actions/baselines/config_events/runs + schema_migrations）
  health.json            最近一次 antibody.status.v1 快照（原子写，权限 0600）
  run/agent.sock         UDS 控制 socket（run/ 目录 0700，socket 0600）
  state/policy.json      已接受策略快照与 generation/config_generation（原子写，0600；重启恢复 mode/response-mode 等）
  config/policy.{json,yml,yaml}   供 `config reload` 热加载的策略配置（可选）
  config/tools.{json,yml,yaml}    供 `config reload` 热加载的工具开关配置（可选）
  prompts/<version>.md    数据目录内的提示词模板（优先于仓库 `prompts/`）
  logs/agent.jsonl        notify 模式的 JSON 日志（每个告警一行）
  logs/collector.log      Linux 采集 sidecar 生命周期日志（0700/0600）
  traces/                录制或归档的 trace（建议放这里，会被样本泄漏扫描纳入）
  cassettes/             离线 cassette 文件
  bin/collector-linux    Linux 采集 helper（可选安装位置）
```

- 权限要求：数据目录与 `run/` 应为 `0700`、socket 为 `0600`、`health.json` 与导出文件 `0600`；不要多用户共享同一数据目录。
- **权限收紧（N14 已实现）**：打开数据库后 best-effort 将数据目录 chmod `0700`、`antibody.db`/WAL/SHM chmod `0600`（新 data-dir 实测为 `700`/`600`）。仍建议使用专用低权限用户运行并定期核查权限。
- **路径长度**：Unix domain socket 路径有平台上限（macOS ~104 字节）。请使用短 data-dir（默认 `~/.local/share/antibody`）；放在深层构建目录下可能连接 socket 失败并报 `E_INTERNAL`（见 FAQ）。
- 首次运行任何写命令会自动创建库并执行 migrations（当前 `schema_version=1`）。

## 3. 配置：policy.v1 与默认值

配置为 `antibody.policy.v1`（JSON 或 YAML 子集）。`validatePolicy` 会先补默认值再做语义校验；不安全组合直接拒绝并返回契约错误码。

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `profile` | 必填（`live`/`replay`/`test`） | 决定 seam 预设与证据层；运行中不可修改 |
| `seams.source` | `live→live` / `replay→replay` / `test→fake` | 事件源 seam |
| `seams.llm_adapter` | `live→openai-compatible` / `replay→cassette` / `test→scripted` | 模型适配器 seam |
| `seams.response_executor` | `live→os` / `replay→simulated`（`replay.actions=os` 时 `os`）/ `test→simulated` | 响应执行器 seam |
| `mode` | `detect` | `learn` 只摄取/学习，不建 Case |
| `response_mode` | `notify` | `dry-run` / `notify` / `block` |
| `block.enabled` / `block.confirmed` | `false` / `false` | `block` 必须两者都为 `true` 且 `response_mode=block` |
| `block.min_severity` / `block.min_confidence` | `high` / `0.8` | block 仲裁阈值 |
| `replay.actions` | `simulated` | 回放响应执行器；`os` 才真实执行（仍全护栏） |
| `protected_exes` | `/usr/bin/sshd`, `/sbin/init`, `/lib/systemd/systemd` | 永不终止的受保护可执行路径 |
| `signals.window_ms` | `60000` | 按 actor 聚合的事件时间窗（毫秒） |
| `signals.writable_exec` | `enabled=true`，路径 `/tmp/`、`/var/tmp/`、`/dev/shm/`，`trusted_exes=[]` | `SIG_WRITABLE_EXEC` |
| `signals.sensitive_access` | `enabled=true`，glob：`/home/*/.ssh/id_*`、`/home/*/.aws/credentials`、`/etc/shadow`、`/home/*/.gnupg/*`、`/root/.ssh/id_*` | `SIG_SENSITIVE_ACCESS` |
| `signals.nonbaseline_egress` | `enabled=true` | `SIG_NONBASELINE_EGRESS` |
| `signals.baseline_deviation` | `enabled=true` | `SIG_BASELINE_DEVIATION` |
| `llm.provider` | `openai-compatible` | 单端点 provider |
| `llm.base_url` | `http://127.0.0.1:11434/v1` | OpenAI-compatible base URL；非 localhost 必须 `endpoint_confirmed=true` |
| `llm.model` | `antibody-triage` | 模型名；演示端点为 `auto/deepseek-v4.1-flash` |
| `llm.api_key_env` | `ANTIBODY_LLM_API_KEY` | 仅指定**环境变量名**，不保存 key |
| `llm.endpoint_confirmed` | `false` | 外部端点/回放使用真实端点必须显式 `true` |
| `llm.timeout_ms` | `30000` | 单请求超时 |
| `llm.max_steps` / `max_tool_rounds` | `6` / `8` | 单 Case 步数与工具轮次预算 |
| `llm.token_budget` | `16000` | 单 Case token 预算 |
| `llm.case_deadline_ms` | `30000` | 单 Case 墙钟时限（超过记 `budget_exhausted`） |
| `llm.retries` | `2` | 429/5xx/超时/网络错误的有界重试次数 |
| `llm.tool_mode` | `native` | 不支持原生 tools 的模型可设 `prompt-json` |
| `prompt_version` | `triage-v1` | 对应 `prompts/<version>.md` 或 `<data-dir>/prompts/<version>.md` |
| `tools.enabled` | 固定 7 个只读工具全开 | `get_case`/`query_events`/`get_process_tree`/`get_file_metadata`/`get_network_summary`/`get_baseline`/`search_memory`；出现 allowlist 之外的工具名 → `E_CONFIG_INVALID` |

安全不变量（`validatePolicy` 强制）：

- `response_mode=block` ⇔ `block.enabled=true` 且 `block.confirmed=true`；非 block 模式不允许 `block.enabled=true`。
- 非 localhost 的 `base_url` 必须 `llm.endpoint_confirmed=true`，否则 `E_ENDPOINT_INVALID`；`replay` 使用 `openai-compatible` 同样必须显式确认。
- `profile/seams` 在运行期固定（热更新只能换 snapshot 内字段，不能改变 profile 或 seam）；`data_dir` 运行中不可变。
- 工具名必须属于固定 allowlist，重复项拒绝。

校验配置（不启动 Agent）：

```bash
node packages/cli/dist/bin.js profile validate replay --config fixtures/configs/policy.replay.json
node packages/cli/dist/bin.js profile list
```

## 4. 单模型端点与密钥管理

- **单端点**：V1 只解析一个活动适配器，不做多模型路由/自动切换。
- **默认本地优先**：`http://127.0.0.1:11434/v1`（localhost/127.0.0.1/::1 免 `endpoint_confirmed`）。
- **外部端点**：必须显式同意的配置或 CLI 参数（`policy set --llm-base-url ... --llm-endpoint-confirmed` / 配置 `llm.endpoint_confirmed=true`），否则 `E_ENDPOINT_INVALID`。
- **本项目演示端点**（用户于 SEND-2 确认）：

| 项 | 值 |
| --- | --- |
| `llm.base_url` | `http://127.0.0.1:3425/v1`（本机 OpenAI-compatible 网关；localhost，无需显式外部确认） |
| `llm.model` | `auto/deepseek-v4.1-flash` |
| API key | 仅经环境变量 `ANTIBODY_LLM_API_KEY` 注入；**不得**写入仓库、配置明文、日志、审计、cassette。本地演示取值见 SEND-2 用户评论，不在此复写 |

诊断命令：

```bash
BIN="node packages/cli/dist/bin.js"

# 仅校验配置与适配器初始化，不发任何网络请求
$BIN model check --config fixtures/configs/policy.replay.json --no-probe

# 校验并探测端点（需要真实端点与本机网关；key 仅从环境变量读取）
ANTIBODY_LLM_API_KEY="<key>" $BIN model check --config /path/to/policy.live.demo.json

# 离线诊断（不探测；可选 --probe）
$BIN model doctor --config fixtures/configs/policy.replay.json --cassette fixtures/cassettes/attack-chain.cassette.json
```

- `model check` 输出含 `endpoint_local`、`key_env`、`key_present`（布尔）与 `status`，**从不回显 key 值**；key 拒绝/泄露测试见 `packages/cli/test/model.test.ts`、`packages/llm/test/openai.test.ts`。
- probe 失败时：非零退出，错误码 `E_LLM_UNAVAILABLE` / `E_LLM_TIMEOUT` / `E_LLM_RESPONSE_INVALID`（cassette 适配器为 `E_CASSETTE_MISS`），`status.llm` 标 `degraded`/`unavailable`。
- 每次请求从 `$api_key_env` 读取 key；未设置时不发送 `Authorization` 头（本机网关若不需要 key 可留空）。

## 5. Profile 与 Agent 启停

| Profile | 典型用途 | 关键 seam 与行为 |
| --- | --- | --- |
| `live` | 生产常驻 / R1–R5 | `source-live`（Linux sidecar，不可用逐源降级）+ `openai-compatible` 单端点 + `OsExecutor`（仍受默认 `notify` 约束） |
| `replay` | 离线 A1–A10 / 复现 | `source-replay`（trace）+ 默认 `cassette` 替身 + 默认 `SimulatedExecutor`（`--replay-actions=os` 才真动作） |
| `test` | 单测 / 集成 | testkit fake source + `scripted`/`cassette` + `simulated`/`dry-run` |

启动：

```bash
BIN="node packages/cli/dist/bin.js"

# 最常见的离线/回放常驻实例（需要 cassette 才能让 LLM 状态为 available）
$BIN agent run --profile replay --data-dir "$D" \
  --cassette fixtures/cassettes/attack-chain.cassette.json

# 生产/实时采集（Linux；需要 helper 与权限，无权限仍启动但 degraded=true）
$BIN agent run --profile live --data-dir /var/lib/antibody \
  --config /etc/antibody/policy.json \
  --record /var/lib/antibody/traces/live-$(date +%s).ndjson
```

`agent run` 选项：

| 选项 | 说明 |
| --- | --- |
| `--profile <live\|replay\|test>` | 缺省从配置/持久化状态/`live` 推断 |
| `--config <file>` | 启动策略 JSON/YAML（policy.v1）；**注意**：`config reload` 热加载读取的是 `<data-dir>/config/policy.*`，不是 `--config` 路径 |
| `--data-dir <dir>` | 数据目录 |
| `--mode <learn\|detect>` | 启动时覆盖 mode |
| `--response-mode <dry-run\|notify\|block>` | 启动时覆盖响应档位；`block` 需同时 `--confirm`（或 `--confirm-block`） |
| `--confirm` / `--confirm-block` | 显式确认 block |
| `--cassette <file>` | 给 replay/cassette 适配器加载离线 cassette |
| `--record <file>` | live profile：将采集/摄取事件录成可回放 `antibody.trace.v1` |
| `--collector-bin <file>` | live profile：指定 helper 路径 |
| `--file-capture <default\|all>` | live profile：文件元数据过滤策略（只元数据） |
| `--pid-ns <dev:ino>` | live profile：目标 PID 命名空间 |

启动成功输出（stdout）：

```json
{"ok":true,"agent":"running","pid":12345,"profile":"replay","data_dir":"/home/user/.local/share/antibody","socket_path":".../run/agent.sock","health_path":".../health.json"}
```

配置/状态优先级（`resolveAgentPolicy`）：同 profile 的持久化状态 `state/policy.json` > `--config` > `<data-dir>/config/policy.*` > profile 默认值；CLI 的 `--mode`/`--response-mode` 最后覆盖。这会保证重启后保留已热更新的 mode/response-mode/thresholds。

停止：

```bash
$BIN agent shutdown --data-dir "$D"    # 优雅停止（UDS）；返回 {"ok":true,"state":"stopping","pid":...}
# 或向 agent 进程发送 SIGTERM / Ctrl+C
```

停止后：`run/agent.sock` 移除，`health.json` 更新为 `agent.state=stopped, pid=null`，只读命令仍可离线查询。

无 Agent 时的行为：

- 只读：`status --json`、`doctor`、`doctor --strict`、`events/cases/alerts/analyses list|show`、`baseline list/show`、`memory list`、`config events`、`prompts list`、`tools list`、`mode get`、`response-mode get`、`policy get` 可用（读 DB / `health.json` / `state/policy.json`）。
- 写：`mode set`、`response-mode set`、`policy set`、`config reload`、`agent shutdown` 返回 `E_NO_AGENT`（退出码 1）。

## 6. learn→detect、注意力信号与基线

### 6.1 模式与流程

1. **learn**：用干净负载 trace 学习基线。`baseline learn --from-trace <clean trace>` 会摄取事件、计算确定性 `baseline_id` 并默认激活；`learn` 模式不建 Case。
2. **detect**（默认）：`replay` 摄取事件并实时喂给 `ctx.cases`；只有 `detect` 模式下命中确定性注意力信号才构建候选 Case（`learn` 模式不建 Case；`detect` 无信号不建 Case）。
3. 基线包含：`processes`（exe/exe_sha256/uid/argv0/parent_exes/count）、`destinations`（按 IPv4 /24 归并的 exe 出站目的地/端口/协议/计数）、`sensitive_reads`（命中敏感 glob 的读取）、`stats`。`baseline_id = bl_ + hex16(sha256(canonical(不含 baseline_id/generated_at/trace 元数据)))`，同 clean trace 两次 learn 结果相同。
4. 信号（候选触发，不是最终定性）：
   - `SIG_WRITABLE_EXEC`：exe 位于可写路径（默认 `/tmp/`、`/var/tmp/`、`/dev/shm/`）且不在 `trusted_exes`。
   - `SIG_SENSITIVE_ACCESS`：open/read 命中敏感路径 glob。
   - `SIG_NONBASELINE_EGRESS`：outbound 远端不在活动基线/该 exe 基线目的地。
   - `SIG_BASELINE_DEVIATION`：进程谱系不在活动基线。
5. Case 按 actor（`pid + start_time_ticks`）在事件时间窗（默认 60s）内聚合，水位超窗或 EOF flush；`case_id` 逻辑确定性，`context` 仅含脱敏元数据且有界；Case 先持久化为 `queued` 再由 `ctx.triage` 消费。

### 6.2 基线命令

```bash
BIN="node packages/cli/dist/bin.js"; D="$HOME/.local/share/antibody-prod"

# 学习并激活（默认激活）；加 --no-activate 只持久化
$BIN baseline learn --from-trace /path/clean.trace.ndjson --data-dir "$D"
$BIN baseline learn --from-trace /path/clean.trace.ndjson --data-dir "$D" --no-activate

# 查看/导出/导入/热激活（Agent 运行时 import/activate 自动走 UDS，PID 不变、generation 递增）
$BIN baseline list --data-dir "$D"
$BIN baseline show --data-dir "$D"
$BIN baseline export bl_9fdf1d6641cdd383 --output /path/baseline.json --data-dir "$D"
$BIN baseline import /path/baseline.json --data-dir "$D" --activate
$BIN baseline activate bl_9fdf1d6641cdd383 --data-dir "$D"
```

- 重复 learning 同一 trace：`created=false`、`generation` 不重复递增、`events_inserted=0`。
- 非法/被篡改/未知基线：`E_BASELINE_INVALID`，**保留旧活动基线与 generation**。
- 基线是 AI 研判的输入与工具（`get_baseline`），不替代 AI 定性。

### 6.3 回放与录制

```bash
# 回放 trace（detect 默认）；离线回放用 cassette + --drain 跑完 triage
$BIN replay fixtures/traces/attack.trace.ndjson --data-dir "$D" \
  --cassette fixtures/cassettes/attack-chain.cassette.json --drain

# learn 模式（只摄取/不建 Case）
$BIN replay fixtures/traces/clean.trace.ndjson --mode learn --data-dir "$D"

# 录制可回放 trace（--record）并用 --ephemeral 做无副作用试跑
$BIN replay fixtures/traces/attack.trace.ndjson --data-dir "$D" --record /path/recorded.ndjson
$BIN replay /path/recorded.ndjson --ephemeral
```

- `replay` 先整文件校验 trace（`E_TRACE_INVALID` / `E_SCHEMA_UNSUPPORTED` / `E_TRACE_NOT_FOUND`），失败**不产生部分写入**。
- 重叠事件按 `(trace_id, seq)` 幂等跳过（`events_skipped`）。
- `--ephemeral` 使用临时目录并在结束时清理。

## 7. Linux 实时采集（N10）

完整细节（字段、过滤、权限、能力探测、PID 命名空间实测）见 [collector-linux.md](collector-linux.md)。运维要点：

- helper 路径解析优先级：`--collector-bin` > `$ANTIBODY_COLLECTOR_BIN` > `<data-dir>/bin/collector-linux` > `/usr/local/libexec/antibody/collector-linux` > `/usr/libexec/antibody/collector-linux` > 仓库 `native/collector-linux/antibody-collector-linux`。
- 构建（Linux，需要 `clang llvm libbpf-dev libelf-dev zlib1g-dev binutils make gcc`）：

```bash
make -C native/collector-linux
make -C native/collector-linux install DESTDIR=/     # 安装到 /usr/local/libexec/antibody/collector-linux
```

- 运行要求：Linux 内核 ≥ 5.8、启用 BTF（`/sys/kernel/btf/vmlinux`）、进程具备 `CAP_BPF` + `CAP_PERFMON`（或 root 且有相应 capability；无权限容器中 uid 0 仍可能缺少能力）。容器内需挂载 tracefs 并允许 `bpf()` 系统调用。
- 探测与有界录制：

```bash
$BIN collector probe --data-dir "$D" [--collector-bin /path/collector-linux]

$BIN collector capture --record /path/live.trace.ndjson --duration-ms 2000 \
  --data-dir "$D" [--file-capture default|all] [--pid-ns <dev>:<ino>] [--ephemeral]
$BIN replay /path/live.trace.ndjson --data-dir "$D" --mode learn
```

- `agent run --profile live --record <trace>` 在优雅停止时自动 flush/关闭录制文件；录制的 `antibody.trace.v1` 可直接 `replay`。
- 逐源状态在 `status --json` 的 `sources[]` 与 `degraded_reasons[]` 中可见：P0 源 `process`/`file`/`net`；P1 `auth`/`persistence` 在 V1 固定 `disabled`。常见降级原因：`platform_unsupported:<os>`、`collector_binary_missing:<path>`、`no_btf`、`kernel_too_old:<release>`、`missing_capability:CAP_BPF+CAP_PERFMON`、`collector_exited:...`、`collector_restart_exhausted:<exit>`、`collector_no_hello`、`collector_protocol_error`、`events_lost:<n>`、`bpf_load_failed:...`、`attach_failed:<prog>`。
- 无权限/无 helper/非 Linux 时 **不崩溃**：Agent 仍启动，`degraded=true`，`doctor --strict` 退出 2；`collector capture` 仍写出 trace header 文件。
- **流式窗口与水位（N14 已实现）**：实例摄取按事件时间水位 flush 全部超窗 actor 窗口，并设墙钟保底定时器（无后续事件/无 EOF 也会在 `window_ms` 后 flush）；`actorWindows` 上限 2048，淘汰窗口/超量事件计入 `windows_evicted` / `events_dropped` 并汇总到 ingest 摘要与 `status.pipeline`（`cases_dropped`/`events_dropped`）。短生命周期 live 攻击进程在 source 停止前即可产出 queued Case 并继续 triage。
- 文件过滤：默认只采写/创建/截断/追加打开与敏感路径只读打开（`.ssh/`、`.aws/`、`.gnupg/`、`/etc/shadow`）+ unlink/rename/chmod/chown；`--file-capture all` 采全部 open 元数据。**永不读取文件内容**。
- PID 命名空间：默认与 Agent 同命名空间；跨命名空间时通过 `--pid-ns <dev>:<ino>` 或 helper `--pid-ns-path` 指到目标命名空间（实测见 collector-linux 文档第 7 节）。

## 8. 配置热更新与 Cordis 生命周期

### 8.1 运行期可热更新的内容

| 操作 | 生效方式 | 条件 |
| --- | --- | --- |
| `mode set <learn\|detect>` | 经 UDS 更新策略快照 + generation++，`policy/updated` | Agent 运行中 |
| `response-mode set <dry-run\|notify\|block> [--confirm]` | 同上；切换到 block 需 `--confirm`，切出 block 自动清除 block 启用/确认 | Agent 运行中 |
| `policy set ...` | 字段级 patch，全量校验后原子换快照；`--confirm` 用于 block | Agent 运行中 |
| `config reload` | 重读 `<data-dir>/config/policy.*` + `tools.*` + prompt，全量校验后原子换快照与 generation | Agent 运行中 |
| `baseline activate/import` | 热激活基线，generation++；非法保留旧基线 | Agent 运行中自动走 UDS |
| `feedback mark` / `memory revoke` | 写记忆并 `memory/updated`，下一 Case 生效 | Agent 运行时走 UDS；离线则写 DB 下次启动生效 |
| 提示词模板 | 放在 `<data-dir>/prompts/<version>.md`（优先）或仓库 `prompts/`；通过改 `prompt_version` + `config reload` 生效 | Agent 运行中 |

### 8.2 `config reload` 校验与失败语义

`config reload` 读取：

- `<data-dir>/config/policy.json` / `.yml` / `.yaml`（按顺序取第一个存在者，与当前快照做字段合并）
- `<data-dir>/config/tools.json` / `.yml` / `.yaml`（取 `{enabled:[...]}` 或数组）
- `<data-dir>/prompts/<prompt_version>.md`（不存在则用仓库 `prompts/`）

全量校验项：policy schema/语义、未知工具、未确认外部端点、block 未确认、profile/seams 不可变、prompt 文件存在、**提示词/配置样本泄漏扫描**（攻击样本 token 不得出现在 prompt/config）。任一失败：

- 整包拒绝，**保留旧快照与旧 generation**；
- `policy.last_error` 记录错误、`status.degraded=true`；
- 写入 `config_events(status=rejected, kind=config.reload, error=...)` 审计；
- CLI 返回非零退出与 `E_CONFIG_INVALID` / `E_POLICY_INVALID`。

成功后：`policy.generation` 与 `policy.config_generation` 递增、`prompt_version`/`tools_version` 更新、`policy/updated` 触发、`config_events(status=ok, hash=...)` 落库，`last_error` 清空；PID 不变（`mode/response-mode/policy set` 成功同样写入 `config_events`，见下方说明）。

> **热更新审计（N14 已实现）**：`mode set` / `response-mode set` / `policy set` 成功也会写 `config_events(status=ok, kind=mode.set|response-mode.set|policy.set, version/hash)`；`policy set --prompt-version` 同样做模板存在性与夹具样本泄漏校验（与 `config reload` 一致）。被拒绝的更新写入 `status=rejected` + `last_error`（`config.reload` 始终落审计）。

操作示例（两个终端）：

```bash
# 终端 A：启动常驻 Agent
D="$HOME/.local/share/antibody-hot"
$BIN agent run --profile replay --data-dir "$D" --cassette fixtures/cassettes/attack-chain.cassette.json

# 终端 B：写入非法配置 → 拒绝且旧版继续生效
mkdir -p "$D/config" "$D/prompts"
printf '%s\n' '{"profile":"replay","prompt_version":"triage-missing","mode":"learn"}' > "$D/config/policy.json"
$BIN config reload --data-dir "$D"      # 退出 1，E_CONFIG_INVALID；status.policy.last_error 可见
$BIN config events --data-dir "$D"      # 首行为 status=rejected 的 config.reload
$BIN status --json --data-dir "$D"      # degraded=true, policy.last_error 非空, 旧 prompt_version 仍生效

# 修正：增加新提示词并切换 prompt_version → 成功热加载
cp prompts/triage-v1.md "$D/prompts/triage-v2.md"
printf '%s\n' '{"profile":"replay","prompt_version":"triage-v2","mode":"detect","response_mode":"notify"}' > "$D/config/policy.json"
$BIN config reload --data-dir "$D"      # 退出 0，prompt_version=triage-v2，config_generation 递增
$BIN status --json --data-dir "$D"      # degraded=false, policy.last_error=null

# 完成后优雅停止
$BIN agent shutdown --data-dir "$D"
```

`policy set` 选项：`--config <file>`、`--mode`、`--response-mode`、`--block-min-severity`、`--block-min-confidence`、`--protected-exes <csv>`、`--prompt-version`、`--tools-enabled <csv>`、`--llm-base-url`、`--llm-model`、`--llm-endpoint-confirmed`、`--confirm`。它与配置文件合并后按同一校验逻辑生效。

Cordis 生命周期：工具、适配器、prompt 片段、监听器、watcher、采集子进程全部经 `ctx.effect()`/`ctx.on()` 安装并返回 disposer；Agent 停止或测试卸载时逆序撤销，无残留监听器/工具/子进程/socket。重启后 `state/policy.json`、`baselines`、`memory_items`、`alerts`、`analyses` 保持一致。

## 9. 响应档位与 block 确认

### 9.1 档位语义

| 档位 | 行为 | 告警/日志 | 执行器 |
| --- | --- | --- | --- |
| `dry-run` | 只预演，无通知输出、无 OS 动作 | 告警落库；`response={action:dry_run,status:would_execute\|simulated,executor:dry-run}`；不写 `logs/agent.jsonl` | `DryRunExecutor` |
| `notify`（默认） | 告警落库 + JSON 日志（`<data-dir>/logs/agent.jsonl`）；不外连、无 OS 动作；模型建议的 `block_process` 降级为 notify | `response={action:notify,status:notified,executor:notify}`，`planned_action` 保留原建议 | `NotifyExecutor` |
| `block`（显式确认） | 仅当策略/阈值/建议/目标全部满足且执行器为 `os` 时终止目标进程；失败/拒绝全部审计 | 告警 + 动作审计 + `response/executed` | `OsExecutor`（live）；`replay` 需 `--replay-actions=os`，否则 `SimulatedExecutor` 记 `simulated` |

### 9.2 block 仲裁（`response/request` waterfall）

必须**同时满足**：

1. `response_mode=block` 且 `block.enabled=true` 且 `block.confirmed=true`（配置校验 + 运行期二次断言；CLI 必须 `--confirm` / `--confirm-block`）。
2. `analysis_origin=ai`（`degraded_fallback` 与 `memory_suppression` 永不 block）。
3. `verdict` 为 `suspicious` 或 `malicious`。
4. `recommended_action=block_process`。
5. `severity ≥ block.min_severity`（默认 `high`）且 `confidence ≥ block.min_confidence`（默认 `0.8`）。
6. 目标必须是 Case subject。

任一不满足 → 走 notify 记录并写明 `detail`（不执行 OS 动作）。

### 9.3 OsExecutor 护栏

- 精确读取 `/proc/<pid>/stat` 并要求 `starttime` 等于 Case `subject.start_time_ticks`（防 PID 复用），不匹配记 `refused`（`E_BLOCK_REFUSED`），不发信号。
- 拒绝 `pid≤1`、Agent 自身/父进程、内核线程（pid 2 / kthreadd 子进程 / `PF_KTHREAD`）、`protected_exes`、活动基线保护进程、非 subject 目标。
- 幂等：`idempotency_key=alert_id` + `response_actions UNIQUE(alert_id, idempotency_key)`；同一告警重复处理返回首次结果（`executed`/`already_exited` 等），不重复发信号。
- 已不存在/僵尸目标 → `already_exited`；否则 `SIGTERM` → 等待 500ms → 仍存活再 `SIGKILL`；信号/OS 失败 → `failed`（`E_BLOCK_FAILED`）。
- 所有结果落 `response_actions` 并触发 `response/executed`；`alerts show <alert_id>` 可查。

### 9.4 回放下的响应演示

```bash
BIN="node packages/cli/dist/bin.js"
# dry-run：无 notify 日志、无 OS 动作
$BIN replay fixtures/traces/attack.trace.ndjson --data-dir /tmp/ab-demo --cassette fixtures/cassettes/attack-chain.cassette.json \
  --drain --response-mode dry-run

# block 未确认：启动前即拒绝，E_POLICY_INVALID
$BIN replay fixtures/traces/attack.trace.ndjson --data-dir /tmp/ab-demo --cassette fixtures/cassettes/attack-chain.cassette.json \
  --drain --response-mode block

# block 已确认 + 默认模拟执行器：动作记 simulated，无真实信号
$BIN replay fixtures/traces/attack.trace.ndjson --data-dir /tmp/ab-demo --cassette fixtures/cassettes/attack-chain.cassette.json \
  --drain --response-mode block --confirm-block

# block 已确认 + 显式 --replay-actions os：走真实 OsExecutor（仍全护栏）；夹具 pid 不存在时记 already_exited
$BIN replay fixtures/traces/attack.trace.ndjson --data-dir /tmp/ab-demo --cassette fixtures/cassettes/attack-chain.cassette.json \
  --drain --response-mode block --confirm-block --replay-actions os
```

真实无害目标终止与全部护栏拒绝路径由 `packages/response/test/response.test.ts` 覆盖（Linux `/proc` 实进程 `sleep` 测试）。运行中 Agent 切档：

```bash
$BIN response-mode get --data-dir "$D"
$BIN response-mode set block --confirm --data-dir "$D"    # 缺 --confirm 返回 E_POLICY_INVALID
$BIN response-mode set notify --data-dir "$D"
```

## 10. 记忆与反馈（防投毒 / 撤销）

- **仅人工反馈可写 active 记忆**：`feedback mark` 是唯一创建 active `suppression`/`precedent` 的路径（CLI/UDS，actor 默认 `human:cli`）；模型/事件/工具不能写记忆；服务端拒绝 `source != human` 与伪造的 `source_feedback_id`。
- **`feedback mark <alert_id> --verdict false_positive`**：单事务写 feedback + `alerts.status=false_positive` + active suppression（scope：`{exe, exe_sha256, signals[]}`）+ precedent → `memory/updated`、`feedback/recorded`；`generation` 递增；同 alert 同 verdict 重复标记幂等（不重复行、不递增 generation）。人工 `--note` 入库前脱敏。
- **`--verdict confirmed`**：写 feedback + `alerts.status=confirmed` + precedent，**不生成 suppression**（同 Case 复放不会被抑制）。
- **抑制闸门**：triage 在调用 LLM 之前先做确定性 `checkSuppression(case)`；命中条件为 exe 与 sha256 相等且 `scope.signals ⊆ case.signals` → 跳过 LLM（`llm_steps` 无新增）、不生成告警、写 `memory_suppression` 研判记录（`verdict=suppressed`、`severity=info`、`confidence=1`、`recommended_action=none`、`model_meta=null`、`evidence_refs` 引用 memory id + 触发事件）、Case `status=suppressed` 且 `suppressed_by=mem_...`。
- **判例注入**：非抑制 Case 检索结构化匹配的 precedent（exe/sha/路径/远端/信号重叠 Top-N）写入 `memory_hints` 与 prompt 判例区块；AI 可在 `evidence_refs` 引用 `{kind:"memory", id}`（校验存在）。`search_memory` 只读工具可检索抑制/白名单/判例/经验。
- **撤销**：`memory revoke <memory_id>` 将 `active=false` 并记录 `revoked_at`、`actor`，`generation` 递增；行保留用于审计；热生效（Agent 运行时走 UDS）。
- **持久化**：所有记忆在 SQLite，重启/新进程仍生效。

操作示例：

```bash
BIN="node packages/cli/dist/bin.js"; D="$HOME/.local/share/antibody-demo"
$BIN feedback mark al_876c90b4ef564b34 --verdict false_positive --note "known admin task" --data-dir "$D"
$BIN memory list --data-dir "$D" --type suppression --active
$BIN memory revoke mem_73ea19c201cd8bcd --data-dir "$D"
$BIN alerts show al_876c90b4ef564b34 --data-dir "$D"   # status 变为 false_positive
```

## 11. 离线验收与 cassette 刷新

### 11.1 离线确定性验收（A1–A10）

- 入口：`pnpm verify`（`tsc -b` + `vitest run`，零外网、无真实 key）+ `.github/workflows/ci.yml`。当前 `main`：**33 个测试文件 / 283 个用例**通过。
- 离线 A1–A10 单命令验收：`pnpm test:offline`（`tests/e2e/run-offline [--only A1,A2] [--report <file>]`；预加载零网络守卫；当前 `main` 实测 **10 PASS / 0 FAIL / 0 SKIP**，macOS 上 `A5.os-block` 子项显式 SKIP，Ubuntu CI 全量覆盖；报告见 `reports/N11-acceptance-report.md`）。
- 实时 R1–R5：`pnpm test:reasoning`（`tests/live/run-reasoning [--base-url] [--model] [--report] [--require-live] [--seed] [--timeout-ms]`；无端点显式 SKIP，退出 0，`--require-live` 时退出 1）；R4 仍须人工复核签署。详见 [runbook-a1-a10.md](runbook-a1-a10.md) 与 [runbook-r1-r5.md](runbook-r1-r5.md)。

### 11.2 测试替身与 cassette

- `cassette` 按 `(case_id, step)` 查找条目，并校验 `request_hash`、`model`、`prompt_version`、`tools_version` 与 cassette 头部字段；任一不一致 → `E_CASSETTE_MISMATCH`，缺条目 → `E_CASSETTE_MISS`，**绝不回退联网**。
- `fixtures/cassettes/attack-chain.cassette.json`：attack Case 2 步（工具调用 → 最终 malicious 研判），当前 `tools_version=tools-57a80e279b52716e`（N14 将 `execute` 纳入指纹后已刷新全部 fixture cassette/verdict）。
- `fixtures/cassettes/fallback-error.cassette.json`：step 1 录制 `E_LLM_TIMEOUT` 错误条目，用于离线验证降级兜底与非 AI 标注（A7）。
- cassette 中不含 API key、请求头或文件内容；只存规范化请求 hash 与脱敏后的响应/错误。
- 工具调用审计（`llm_steps`，N14）：`tool_status ∈ ok|truncated|denied|scope_denied|timeout|error`，`usage.denial_phase=pre|post` 区分预执行策略拒绝与执行后作用域拒绝；`tool_name` 截断 128；审计写入失败时结果携带 `audit_error` 并可用 `tools.getLastAuditError()` 查询；triage 异常路径补写合成 `tool_call`。

### 11.3 cassette 刷新（何时、如何）

**何时需要刷新**：

- 修改 `prompts/<prompt_version>.md` 内容/版本、工具定义（`tools_version`）或 `llm.model` 后，旧 cassette 的 `request_hash`/版本字段会失配（这是故意设计，防止静默漂移）。
- 更换 Case 事件或信号配置导致 `case_id` 变化。

**刷新原则**：必须通过模型端点重新录制（或由 `@antibody/llm` 的 `CassetteRecorder` 生成），不得手工编造 `request_hash`。当前 CLI **未暴露**录制开关；可用的编程方式：

```js
import { createProfileContext } from '@antibody/control'
import { loadTraceFile } from '@antibody/source'

// 1) 使用 replay profile + 已确认的真实端点（localhost 端点也需显式声明 seams）
const handle = await createProfileContext('replay', {
  policy: {
    profile: 'replay',
    seams: { source: 'replay', llm_adapter: 'openai-compatible', response_executor: 'simulated' },
    llm: {
      base_url: 'http://127.0.0.1:3425/v1',
      model: 'auto/deepseek-v4.1-flash',
      endpoint_confirmed: true,   // replay 使用真实端点必须显式确认
      api_key_env: 'ANTIBODY_LLM_API_KEY',
    },
  },
  dataDir: '/tmp/antibody-record',
})
// 2) 先 learn 基线（可用 CLI baseline learn 写同一 dataDir），再开录制
const rec = handle.ctx.llm.startCassetteRecording({
  cassette_id: 'attack-chain-v2',
  prompt_version: 'triage-v1',
  tools_version: handle.ctx.tools.toolsVersion(),   // tools list / status --json 可查
  model: 'auto/deepseek-v4.1-flash',
})
// 3) ingest attack.trace（mode=detect）并 drain，等录制完成
await handle.ctx.sources.ingestTrace('fixtures/traces/attack.trace.ndjson', { mode: 'detect' })
await handle.ctx.triage.drain()
rec.dispose()
rec.recorder.write('fixtures/cassettes/attack-chain.recorded.cassette.json')
await handle.dispose()
```

> 注意：录制前先通过 `baseline learn` 造好活动基线；录制完成后检查新 cassette 无密钥/敏感内容，再以 `pnpm vitest run packages/triage/test/triage.test.ts`（或 N11 runner）验证新 cassette 能离线回放并更新相关 fixture 引用。`request_hash` 失配时错误详情会给出 `expected_hash` 与 `actual_hash`，可用于核对是哪项版本变化。

### 11.4 回放 profile 使用真实端点的边界

- `replay` profile 默认 seam 为 `cassette`；仅当策略显式设置 `seams.llm_adapter=openai-compatible` 且 `llm.endpoint_confirmed=true` 才使用真实端点（用于 R1–R5 手工/自动化验证，见 [runbook-r1-r5.md](runbook-r1-r5.md)）。
- 离线 CI 始终不使用真实端点；R 结果不得作为 A 层通过依据，反之亦然。

## 12. 降级、熔断与兜底

| 场景 | 行为 | 可观测位置 |
| --- | --- | --- |
| 无 CAP_BPF/BTF/内核过旧/helper 缺失/非 Linux | 逐源 `unavailable`+reason；其余源继续；Agent 启动不崩溃；`degraded=true` | `status.sources[]`、`degraded_reasons`、`doctor --strict` 退出 2、`logs/collector.log` |
| ringbuf/接收队列丢失 | `events_lost` 递增并标记源 `degraded` + `events_lost:<n>` | `status.sources[].events_lost`、`pipeline.events_dropped` |
| 模型不可达/超时/非法输出 | 适配器有界重试（`llm.retries`，默认 2）→ triage 修复重试一次 → 仍失败进入降级 | `status.llm.state=degraded\|unavailable`、`reason`、`last_error`、`failures`、`consecutive_failures` |
| 连续失败熔断 | 连续 3 次 provider 失败熔断（默认 30s 冷却），请求直接分类为 `provider_circuit_open` | `status.llm.circuit_open=true` |
| 预算耗尽/墙钟超时 | 停止 agent loop，生成 `degraded_fallback`（`degraded_reason=budget_exhausted`） | `analyses.budget_exhausted`、`status.llm` |
| live 摄取后台异常 | 捕获并记录 `runtime.last_error`，进入 `degraded_reasons`（`runtime:...`），不再静默吞掉 | `status.runtime.last_error`、`degraded_reasons`、`doctor --strict` 退出 2 |
| 降级兜底研判 | `analysis_origin=degraded_fallback`、`ai_generated=false`、`model_meta=null`、`verdict=suspicious`、`confidence=0.3`、`severity` 默认 `high`（敏感访问+基线外外联）否则 `medium`、`recommended_action=notify`、`evidence_refs` 仅引用真实触发事件；**永不 block**；告警标题标注非 AI 与 `degraded_reason` | `analyses list/show`、`alerts list/show`、`alerts --origin degraded_fallback` |
| 恢复 | 下一次 LLM 调用成功（或 `model check` 成功探测）自动恢复 `available` 并关闭熔断，新 Case 回到 AI 路径；已生成的降级记录保持非 AI 标注 | `status.llm.state`、`doctor --strict` 退出码回到 0 |
| cassette 缺条目/哈希失配 | 视为回放配置错误，硬失败（`E_CASSETTE_MISS`/`E_CASSETTE_MISMATCH`，非零退出，Case 标 `error`）；录制的错误条目则按真实 provider 错误走兜底 | replay 输出/错误、`cases list --status error` |
| 配置/提示词/工具热更新非法 | 整包拒绝，旧快照继续，`last_error` + `config_events(rejected)`；`degraded=true` | `status.policy.last_error`、`config events` |
| 基线非法 | 拒绝激活，旧基线继续，`E_BASELINE_INVALID` | `baselineStatus.last_error`、`status.degraded_reasons` |
| UDS 不可达（无 Agent） | 写命令 `E_NO_AGENT`；只读回退 DB/`health.json` | CLI 错误 JSON 与非零退出 |
| DB 锁/写失败 | `E_DB_BUSY`/`E_DB_ERROR` | CLI 错误 JSON |
| block 被拒绝/失败 | `refused`（`E_BLOCK_REFUSED`）/`failed`（`E_BLOCK_FAILED`）落审计，不再重试该目标 | `alerts show` 的 `response_actions` |

健康检查：

```bash
$BIN status --json --data-dir "$D"     # antibody.status.v1：agent/mode/response_mode/degraded/degraded_reasons/sources/llm/cases/analyses/baseline/memory/policy/store/pipeline
$BIN doctor --data-dir "$D" --strict   # 健康退出 0；degraded=true 退出 2；错误退出 1
$BIN doctor --data-dir "$D" --profile live --strict   # 离线探测 live 采集能力（Linux 上有/无权限）
```

- `degraded=true` 条件：任一源 `degraded/unavailable`、`llm.state != available`、`policy.last_error` 非空、`baseline.last_error` 非空、store schema 异常、`runtime.last_error` 非空（live 摄取异常，N14 新增可选字段）等；原因汇总在 `degraded_reasons[]`。
- `agent run` 启动后若未加载 cassette（replay profile）会立即 `llm.state=degraded, reason=cassette_not_loaded`，`doctor --strict` 退出 2；用 `--cassette` 或配置修正。

## 13. 数据保留、备份、卸载与回滚

### 13.1 保留与清理

- SQLite 库包含全部事件、Case、研判、审计、告警、响应动作、记忆、基线、配置事件。事件保留目前通过库 API `store.pruneEvents({ olderThan?, keepLatest? })` 实现（按事件 `ts` 或保留最新 N 条）；**当前没有 CLI/自动保留策略**，请按磁盘占用规划人工清理。
- 清理前先停 Agent（或确认只读查询已结束）。不要直接删除 WAL 文件；备份使用 SQLite 一致性做法（见下）。

### 13.2 备份

```bash
# 停 Agent 后备份整个数据目录（保留权限）
D="$HOME/.local/share/antibody"
$BIN agent shutdown --data-dir "$D" || true
cp -a "$D" "$D.bak.$(date +%Y%m%d%H%M%S)"
```

运行中备份建议使用 SQLite 在线备份或先优雅停止；`antibody.db`、`state/policy.json`、`health.json`、`config/`、`prompts/` 与 `logs/` 建议一起归档。

### 13.3 升级与回滚

- 升级：停 Agent → 备份数据目录 → 替换程序目录（解压新 tarball）→ 启动 Agent（启动时自动执行向前 migrations）→ `doctor --strict` 检查。
- 回滚：停 Agent → 恢复旧程序目录 → 恢复备份的数据目录（migrations 仅向前，数据库不支持降级；回滚必须恢复对应版本备份）。旧版程序不要直接打开已被新版迁移过的库。
- 版本/兼容策略：schema 同 major 只增可选字段；破坏性变更升 `/v2` 并写 `schemas/CHANGELOG.md`；不兼容 major 记录被拒绝（`E_SCHEMA_UNSUPPORTED`）。

### 13.4 卸载

1. 停止正在运行的 Agent（`antibody agent shutdown` 或 `systemctl stop antibody`），确认 `run/agent.sock` 已移除。
2. 如使用 systemd：`systemctl disable --now antibody`，删除 unit 文件并 `systemctl daemon-reload`。
3. 删除程序目录（如 `/opt/antibody`）、可选的 helper（`/usr/local/libexec/antibody/collector-linux`）与环境文件（`/etc/antibody/antibody.env`，含 key，妥善销毁）。
4. 按合规要求删除或归档数据目录（含 `logs/`、`traces/`、`cassettes/`、`antibody.db`）。
5. 确认无残留进程：`pgrep -af 'antibody|collector-linux'`。

### 13.5 systemd 示例

```ini
[Unit]
Description=Antibody V1 agent
After=network.target

[Service]
Type=simple
User=antibody
Group=antibody
WorkingDirectory=/opt/antibody
# 仅放 ANTIBODY_LLM_API_KEY=...（chmod 600, chown root:antibody）；不要放其他秘密
EnvironmentFile=/etc/antibody/antibody.env
ExecStart=/usr/bin/node /opt/antibody/packages/cli/dist/bin.js agent run --profile live --data-dir /var/lib/antibody
KillSignal=SIGTERM
TimeoutStopSec=15
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

> 热更新配置请放在 `/var/lib/antibody/config/policy.json`（或 `.yml`）与 `/var/lib/antibody/prompts/`；`--config /etc/antibody/policy.json` 仅用于首次启动/默认值（重启时同 profile 的持久化状态优先）。

## 14. 性能与资源目标

架构目标与 N11 实测（macOS arm64 / Apple M4 / Node v26.4.0；Linux Ubuntu CI 实测见括号；完整表见 `reports/N11-acceptance-report.md` §1）：

| 指标 | 目标 |
| --- | --- |
| 离线确定性单场景端到端 | ≤ 60s（实测 330–332 ms；Ubuntu CI 699 ms；不含外网） |
| 采集/Case 构建不被模型阻塞 | 摄取与 triage 解耦；Case 构建目标 ≤ 1s（实测 0.65–0.73 ms；Ubuntu CI 1.311 ms） |
| live 单请求/单告警超时 | 默认 30s 可配；预算默认 ≤ 6 步、≤ 8 工具轮次、token 可配（R 运行器为 8 步/200k token/240s deadline，可按配置调整） |
| 常驻资源 | Node LTS + SQLite 空闲 CPU < 2%（实测 0.00%）、RSS < 250MB（实测 83.3 MB；Ubuntu CI 92.4 MB） |
| 回放确定性 | 同 trace + cassette + 配置两次运行：同逻辑 `case_id`/`alert_id`、同 `verdict_hash`/证据引用/动作断言 |
| live 推理耗时（N11 报告，N14 前构建） | R1–R3 单案约 25–31s、约 2.6–3.7 万 token（模型/网关性能相关，记录项） |

## 15. 运维速查命令卡

```bash
BIN="node packages/cli/dist/bin.js"; D="$HOME/.local/share/antibody"

$BIN --help                                            # 全部命令与安全提示
$BIN profile validate replay --config fixtures/configs/policy.replay.json
$BIN model check --config fixtures/configs/policy.replay.json --no-probe
$BIN status --json --data-dir "$D"
$BIN doctor --data-dir "$D" --strict
$BIN events list --data-dir "$D" --kind file.access --limit 20
$BIN cases list --data-dir "$D"
$BIN analyses list --data-dir "$D"
$BIN alerts list --data-dir "$D"
$BIN alerts show <alert_id> --data-dir "$D"
$BIN alerts export --data-dir "$D" --output /path/alerts.json
$BIN baseline list --data-dir "$D"
$BIN memory list --data-dir "$D" --active
$BIN tools list --data-dir "$D"
$BIN prompts list --data-dir "$D"
$BIN config events --data-dir "$D"
$BIN agent shutdown --data-dir "$D"
```
