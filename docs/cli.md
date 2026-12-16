# Antibody CLI 与协议参考

CLI 名称 `antibody`（版本 `0.1.0`）。本文与 `packages/cli/src/program.ts` 的实现一致；可用 `antibody <command> --help` 查看内置说明。字段定义见 [schemas.md](schemas.md)。

## 1. 调用方式与输出约定

```bash
node packages/cli/dist/bin.js <command> [subcommand] [options]
# 或（开发态，构建后等价）
pnpm cli <command> ...
```

- 构建产物入口：`packages/cli/dist/bin.js`；源码入口 `packages/cli/src/bin.ts`（测试用 `node --import tsx`）。
- **stdout**：成功为 JSON `{"ok":true, ...}`（`--version` / `--help` 为纯文本）。所有查询/变更命令默认输出 JSON，无需 `--json`。
- **stderr**：失败为 JSON `{"ok":false,"error":{"code":"E_...","message":"...","details":?}}`，退出码 `1`。
- **退出码**：`0` 成功；`1` 契约/运行错误；`2` 仅 `doctor --strict` 在 `degraded=true` 时。
- **全局默认数据目录**：`--data-dir <dir>` > `$ANTIBODY_DATA_DIR` > `~/.local/share/antibody`。
- **路径建议**：`--data-dir` 保持短路径（UDS 路径长度限制）；避免放在很深的临时目录下。

### 环境变量

| 变量 | 作用 |
| --- | --- |
| `ANTIBODY_DATA_DIR` | 默认数据目录 |
| `ANTIBODY_LLM_API_KEY` | 默认 `llm.api_key_env` 指向的 API key 环境变量（名称可配置；值只在运行时读取，绝不写入输出/日志/DB/cassette） |
| `ANTIBODY_COLLECTOR_BIN` | Linux collector helper 路径（优先级低于 `--collector-bin` / 配置） |

### 控制面协议

Agent 运行时暴露 UDS：`<data-dir>/run/agent.sock`（目录 `0700`、socket `0600`），协议 `antibody.control.v1`——每行一个 NDJSON：

```json
{"schema":"antibody.control.v1","op":"status.get","args":{}}
{"schema":"antibody.control.v1","ok":true,"data":{...}}
{"schema":"antibody.control.v1","ok":false,"error":{"code":"E_...","message":"..."}}
```

支持的 op（CLI 是其封装）：

| 类别 | op |
| --- | --- |
| 状态 | `status.get`（别名 `status`/`agent.status`/`status.collect`）、`doctor` |
| 策略 | `mode.get`、`mode.set{mode}`、`response-mode.get`、`response-mode.set{response_mode,confirm}`、`policy.get`、`policy.set{patch,confirm}` |
| 配置 | `config.reload`、`config.events.list{limit?}`、`prompt.list`、`tools.list` |
| 查询 | `cases.list/show`、`analyses.list/show`、`alerts.list/show/export`、`events.list/show` |
| 记忆/基线 | `feedback.mark{alert_id,verdict,note?,actor?}`、`memory.list/revoke{memory_id}`、`baseline.list/show/export/import/activate` |
| 模型/生命周期 | `model.check`、`agent.shutdown`（或 `shutdown`） |

写入类命令（`mode set`、`response-mode set`、`policy set`、`config reload`、`agent shutdown`）需要 Agent 运行；未运行时返回 `E_NO_AGENT`。

---

## 2. 命令参考

### 2.1 `profile`

```text
antibody profile list
antibody profile validate <live|replay|test> --config <policy.v1 JSON file>
```

- `list`：列出三个 profile 的 seams 与证据层。
- `validate`：应用默认值并做安全语义校验（端点/block/seams/工具 allowlist）；输出规范化摘要（`seams`、`mode`、`response_mode`、`block`、`replay`、`prompt_version`、`llm`、`tools`）。非法时退出 1，返回 `E_POLICY_INVALID`/`E_CONFIG_INVALID`/`E_ENDPOINT_INVALID`。

### 2.2 `replay <trace>`

校验并将 trace 事件摄取到 SQLite；可加载 cassette、运行 triage 队列与响应。

| 选项 | 说明 |
| --- | --- |
| `--data-dir <dir>` | 数据目录 |
| `--ephemeral` | 使用临时数据目录，结束后删除 |
| `--record <file>` | 将归一化后的脱敏事件写成可回放 `antibody.trace.v1` |
| `--batch-size <n>` | 每批摄取事件数（1–100000，默认 256） |
| `--mode <learn\|detect>` | 默认 `detect`；`learn` 只摄取/学习，不建 Case |
| `--cassette <file>` | 加载 `antibody.cassette.v1`（replay profile 默认 seam 为 cassette；不加载则 LLM 状态 `degraded: cassette_not_loaded`） |
| `--drain` | 摄取结束后排空持久化 triage 队列并执行响应 |
| `--response-mode <dry-run\|notify\|block>` | 默认 `notify`；`block` 需要 `--confirm-block`（或 `--confirm`） |
| `--replay-actions <simulated\|os>` | 回放执行器：默认 `simulated`；`os` 才调用真实 OsExecutor（仍全护栏） |
| `--confirm-block` / `--confirm` | 显式确认 block 响应档位 |

输出（摘要）：`ok`, `run_id`, `profile`, `mode`, `response_mode`, `trace_id`, `events_seen`, `events_inserted`, `events_skipped`, `events_lost`, `recorded_to`, `started_at`, `ended_at`, `source_health[]`, `cases_created`, `case_ids[]`, `data_dir`, `ephemeral`；带 `--drain` 时附加 `triage{processed,ai,degraded_fallback,memory_suppression,budget_exhausted,verdicts[]}`；始终附加 `response{alerts_generated,notified,dry_run,simulated,executed,already_exited,refused,failed,last_alert_id,last_error}`。

失败：`E_TRACE_INVALID`、`E_SCHEMA_UNSUPPORTED`、`E_TRACE_NOT_FOUND`、`E_MODE_INVALID`、`E_POLICY_INVALID`（如 block 未确认）、`E_CASSETTE_MISS`/`E_CASSETTE_MISMATCH`。

### 2.3 `baseline`

```text
antibody baseline learn --from-trace <file> [--data-dir <dir>] [--no-activate] [--batch-size <n>]
antibody baseline list [--data-dir <dir>]
antibody baseline show [baseline_id] [--data-dir <dir>]
antibody baseline export [baseline_id] [--output <file>] [--data-dir <dir>]
antibody baseline import <file> [--activate] [--data-dir <dir>]
antibody baseline activate <baseline_id> [--data-dir <dir>]
```

- `learn`：摄取 trace 事件并学习确定性基线（默认激活）。输出 `baseline_id`, `generation`, `active`, `created`, `baseline`, `trace_id`, `events_seen/inserted/skipped`, `cases_created`, `run_id`, `data_dir`。
- `show` 默认显示活动基线；无活动基线返回 `E_BASELINE_INVALID`。
- `import`/`activate` 在 Agent 运行时经 UDS 热生效；非法/被篡改基线返回 `E_BASELINE_INVALID` 且不替换现有活动基线。

### 2.4 `cases`

```text
antibody cases list [--status <status>] [--limit <1-1000>] [--data-dir <dir>]
antibody cases show <case_id> [--data-dir <dir>]
```

- `status` 枚举：`queued|triaging|benign|suspicious|malicious|suppressed|degraded_fallback|error`。
- 输出列表 `{ok,cases,total,limit,data_dir}`；`show` 输出 `{ok,case}`。只读、无需 Agent。

### 2.5 `alerts`

```text
antibody alerts list [--origin ai|degraded_fallback] [--case-id <id>] [--limit <1-1000>] [--data-dir <dir>]
antibody alerts show <alert_id> [--data-dir <dir>]
antibody alerts export [--origin ...] [--case-id <id>] [--output <file>] [--data-dir <dir>]
```

- `show` 输出：`alert`（`antibody.alert.v1`）、`status`（`open|confirmed|false_positive|suppressed`）、`analysis`（对应 `verdict.v1` 研判记录）、`response_actions[]`、`llm_steps[]`（工具/LLM 审计）、`evidence[]`（每条引用的事件或 memory 实时查询）、`data_dir`。
- `export`：输出 alerts JSON 数组；`--output` 写文件（0600，父目录 0700）。未知告警 `E_ALERT_NOT_FOUND`。

### 2.6 `feedback`

```text
antibody feedback mark <alert_id> --verdict false_positive|confirmed [--note <text>] [--json] [--data-dir <dir>]
```

- `false_positive`：单事务写 feedback + 更新 alert 状态 + 生成 active suppression（`scope={exe,exe_sha256,signals[]}`）与 precedent；`memory.generation` 递增；重复同 verdict 幂等。
- `confirmed`：写 feedback + 更新 alert 状态 + 生成 precedent；**不生成 suppression**。
- `--note` 入库前脱敏（截断至 1000 字符）。
- Agent 运行时经 UDS 热生效；否则离线 DB 写入（下次启动生效）。
- 输出：`ok`, `feedback`, `alert_id`, `verdict`, `alert_status`, `idempotent`, `suppression`, `precedent`, `memories[]`, `generation`, `previous_generation`, `data_dir`。
- 错误：未知 alert → `E_ALERT_NOT_FOUND`；非法 verdict/来源 → `E_FEEDBACK_INVALID`。

### 2.7 `memory`

```text
antibody memory list [--type suppression|allowlist|precedent|lesson] [--active] [--limit <1-1000>] [--json] [--data-dir <dir>]
antibody memory revoke <memory_id> [--json] [--data-dir <dir>]
```

- `list`：返回 `{ok,items,total,generation,limit,data_dir}`，每项含 `actor`、`source_feedback_id`、`generation`、`active` 等审计字段（默认 limit 200）。
- `revoke`：`active=false`、写 `revoked_at`/`actor`、`generation` 递增、保留行；Agent 运行时经 UDS 热生效。未知 id → `E_FEEDBACK_INVALID`。

### 2.8 `events`

```text
antibody events list [--event-id <id>] [--trace-id <id>] [--kind <kind>] [--pid <n>]
                     [--source <live|replay|test>] [--from <RFC3339ms>] [--to <RFC3339ms>]
                     [--order asc|desc] [--limit <1-1000>] [--offset <n>] [--data-dir <dir>]
antibody events show <event_id> [--data-dir <dir>]
```

- `kind` 枚举：`process.exec|file.access|net.connect|auth.session|persistence.change`（P1 后两类 V1 占位不采集）。
- 输出列表 `{ok,events,total,limit,offset,data_dir}`；`show` 输出 `{ok,event}`；未知事件 `E_TRACE_NOT_FOUND`。

### 2.9 `doctor`

```text
antibody doctor [--data-dir <dir>] [--profile live|replay|test] [--collector-bin <file>] [--strict]
```

- Agent 运行时通过 UDS 汇总实时 `status.v1`；否则离线检查 store/schema/事件计数与 profile 源（`live` 会探测 collector 能力与逐源状态）。
- 输出：`ok`, `degraded`, `reasons[]`, `profile`, `data_dir`, `store`, `events_total`, `checks[]`；UDS 模式还带 `status`。
- `--strict`：`degraded=true` 时退出码 `2`（如 live 无权限/非 Linux、replay 无 cassette、策略或基线 last_error、LLM 降级）。

### 2.10 `model`

```text
antibody model check --config <file> [--cassette <file>] [--no-probe]
antibody model doctor --config <file> [--cassette <file>] [--probe]
```

- `check`：校验配置与适配器初始化；默认探测端点（`/chat/completions` 或 cassette loaded）；`--no-probe` 只做离线校验。输出含 `ok`, `mode`, `profile`, `adapter`, `endpoint`, `model`, `endpoint_local`, `key_env`, `key_present`, `prompt_version`, `tools_version`, `check`, `status`。
- `doctor`：离线诊断配置/适配器问题；`--probe` 额外探测端点。失败输出 `ok:false` + `error`（`E_ENDPOINT_INVALID`、`E_LLM_UNAVAILABLE`、`E_CASSETTE_MISS` 等），退出码 1。
- key 值绝不出现在 stdout/stderr。

### 2.11 `agent`

```text
antibody agent run [--profile live|replay|test] [--config <file>] [--data-dir <dir>]
                   [--mode learn|detect] [--response-mode dry-run|notify|block]
                   [--confirm | --confirm-block] [--cassette <file>]
                   [--record <file>] [--collector-bin <file>]
                   [--file-capture default|all] [--pid-ns <dev:ino>]
antibody agent shutdown [--data-dir <dir>]
```

- `run`：启动常驻 Agent；打印一次启动 JSON（`agent:"running"`, `pid`, `profile`, `data_dir`, `socket_path`, `health_path`，live 录制时带 `record`），随后保持前台运行直到 `SIGTERM`/`SIGINT` 或 UDS `agent.shutdown`。优雅停止后退出码 0、socket 清理、`health.json` 更新为 stopped。live+`--record` 时存储事件会带上录制 `trace_id`/连续 `seq`（保留 live ULID `event_id`），与录制文件/Case/工具查询一致（N14 B-1）；live 后台摄取异常记入 `status.runtime.last_error`。
- `shutdown`：向运行中 Agent 发送优雅停止命令；未运行返回 `E_NO_AGENT`。

### 2.12 `status`

```text
antibody status [--json] [--data-dir <dir>] [--profile <profile>]
```

- 输出 `{ok:true, ...antibody.status.v1}`（`schema`, `agent`, `mode`, `response_mode`, `degraded`, `degraded_reasons`, `sources[]`, `llm`, `cases`, `analyses`, `baseline`, `memory`, `policy`, `store`, `pipeline`, 可选 `runtime{last_error}`；N14 新增 `runtime` 字段记录 live 摄取后台异常，非空时进入 `degraded_reasons`）。
- Agent 运行时读 UDS 实时状态；否则读 `health.json`/DB/持久化策略，并将 `agent.state` 归一为 `stopped`、`pid=null`（LLM 显示 `unavailable, reason=agent_not_running`）。

### 2.13 `mode`

```text
antibody mode get [--data-dir <dir>] [--profile <profile>]
antibody mode set <learn|detect> --data-dir <dir>
```

- `get`：Agent 运行走 UDS；否则读离线状态并带 `offline:true`。
- `set`：仅 Agent 运行时可热更新（无 Agent 返回 `E_NO_AGENT`）；非法值 `E_MODE_INVALID`。

### 2.14 `response-mode`

```text
antibody response-mode get [--data-dir <dir>] [--profile <profile>]
antibody response-mode set <dry-run|notify|block> [--confirm] [--data-dir <dir>]
```

- 切换到 `block` 必须 `--confirm`，否则 `E_POLICY_INVALID`；切到非 block 自动 `block.enabled=false, block.confirmed=false`。
- 仅 Agent 运行时可用（`E_NO_AGENT`）。

### 2.15 `policy`

```text
antibody policy get [--data-dir <dir>] [--profile <profile>]
antibody policy set [--config <file>] [--mode <learn|detect>] [--response-mode <dry-run|notify|block>]
                    [--block-min-severity <sev>] [--block-min-confidence <0..1>]
                    [--protected-exes <csv>] [--prompt-version <ver>] [--tools-enabled <csv>]
                    [--llm-base-url <url>] [--llm-model <model>] [--llm-endpoint-confirmed]
                    [--confirm] [--data-dir <dir>]
```

- `get`：Agent 运行经 UDS；否则回退持久化策略/默认值 + `offline:true`。
- `set`：Agent 运行经 UDS 热更新（需要运行中 Agent）；字段合并后全量校验；`response_mode=block` 需要 `--confirm`；`--tools-enabled` 只能列固定 allowlist；`--llm-endpoint-confirmed` 用于确认外部端点。返回新快照与 `generation`/`config_generation`/`prompt_version`/`tools_version`。

### 2.16 `config`

```text
antibody config reload --data-dir <dir>
antibody config events [--limit <1-1000>] [--data-dir <dir>]
```

- `reload`：仅 Agent 运行（UDS）；重读 `<data-dir>/config/policy.*`、`tools.*`、`prompts/<prompt_version>.md`，全量校验（含样本泄漏扫描）后原子替换快照与 generation；非法整包拒绝且保留旧版，写 `last_error` 与 rejected `config_events`。失败返回 `E_CONFIG_INVALID`/`E_POLICY_INVALID`。
- `events`：查 `config_events`（`ok`/`rejected`，`kind`、`version`、`hash`、`loaded_at`、`error`）；`kind` 含 `config.reload`、`mode.set`、`response-mode.set`、`policy.set`（N14 起 `mode/response-mode/policy set` 成功也落库）；Agent 运行经 UDS 或离线 DB 读取。

### 2.17 `prompts` / `prompt`（别名）与 `tools`

```text
antibody prompts list [--data-dir <dir>] [--profile <profile>]
antibody tools list [--data-dir <dir>] [--profile <profile>]
```

- `prompts list`：列出数据目录与仓库 `prompts/` 中的模板版本以及当前 `prompt_version`。
- `tools list`：列出固定 allowlist 工具描述、启用状态、`tools_version` 与当前 `prompt_version`；离线时若无 Agent 状态，`tools_version` 可能显示 `tools-unavailable`。

### 2.18 `analyses`

```text
antibody analyses list [--case-id <id>] [--limit <1-1000>] [--data-dir <dir>]
antibody analyses show <analysis_id> [--data-dir <dir>]
```

- 只读、无需 Agent。`show` 输出 `analysis`（`verdict.v1`）、`llm_steps[]`（LLM 请求/工具调用/校验重试/兜底审计）、`alert`（对应告警或 null）、`data_dir`。未知 analysis 返回 `E_CONFIG_INVALID`（`analysis not found`）。

### 2.19 `collector`（N10）

```text
antibody collector probe [--data-dir <dir>] [--collector-bin <file>] [--json]
antibody collector capture --record <file> [--duration-ms <n>] [--data-dir <dir>] [--ephemeral]
                           [--collector-bin <file>] [--file-capture default|all]
                           [--pid-ns <dev:ino>] [--host <host>] [--mode learn|detect]
```

- `probe`：探测平台/helper/BTF/内核版本/能力，输出 `ok`, `degraded`, `eligible`, 平台事实与逐源状态/reason（不可用也是正常诊断结果，`ok:true`）。
- `capture`：在给定时间内运行 `source-linux` 并录制可回放 trace（`--record` 必填，默认 3000ms）；无权限/非 Linux 时仍写出 trace header 并逐源降级，不崩溃。详细字段与限制见 [collector-linux.md](collector-linux.md)。

---

## 3. 错误码表

来自 `@antibody/core`（`ERROR_CODES`，与架构 §4.4 一致）：

| 错误码 | 典型场景 |
| --- | --- |
| `E_NO_AGENT` | 写命令/UDS 操作需要运行中的 Agent |
| `E_CONFIG_INVALID` | 配置/参数/未知工具/未知 profile/热更新校验失败 |
| `E_POLICY_INVALID` | 策略语义非法（profile/seam 冲突、block 未确认等） |
| `E_SCHEMA_UNSUPPORTED` | 记录/事件 schema major 不受支持 |
| `E_TRACE_INVALID` | trace 格式/时间戳/重复 seq 非法 |
| `E_TRACE_NOT_FOUND` | trace 或事件不存在 |
| `E_SOURCE_UNAVAILABLE` | 采集源不可用/collector 启动失败 |
| `E_ENDPOINT_INVALID` | 模型端点 URL 非法、外部端点未确认、replay 使用真实端点未确认 |
| `E_LLM_UNAVAILABLE` / `E_LLM_TIMEOUT` / `E_LLM_RESPONSE_INVALID` | 模型端点错误分类（有界重试后触发降级兜底） |
| `E_VERDICT_INVALID` | 研判输出校验失败（修复重试后转兜底） |
| `E_CASSETTE_MISS` / `E_CASSETTE_MISMATCH` | 回放 cassette 缺条目/哈希或版本失配（硬失败不联网） |
| `E_TOOL_DENIED` / `E_TOOL_TIMEOUT` | 工具白名单/参数/作用域拒绝或超时 |
| `E_ALERT_NOT_FOUND` / `E_FEEDBACK_INVALID` | 告警不存在 / 反馈或记忆操作非法 |
| `E_BASELINE_INVALID` | 基线校验/激活/导入失败 |
| `E_MODE_INVALID` | 非法 mode 值 |
| `E_BLOCK_REFUSED` / `E_BLOCK_FAILED` | OsExecutor 护栏拒绝（`refused`）/信号或 OS 失败（`failed`） |
| `E_DB_BUSY` / `E_DB_ERROR` | SQLite 单写者锁/写失败 |
| `E_INTERNAL` | 内部错误（如 UDS 连接异常） |
