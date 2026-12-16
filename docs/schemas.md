# Antibody V1 Schema 与字段参考

机器可读契约唯一来源：`schemas/*.schema.json`（JSON Schema draft 2020-12）。`@antibody/core` 用 zod 镜像同一契约，CI 对全部 fixtures 与负样本做双向校验（`tests/schemas.test.ts`、`packages/core/test/core.test.ts`）。本文件是人的阅读版；若与 `schemas/` 不一致，以 `schemas/` 与测试为准。

## 版本与兼容规则

- 契约 ID 形如 `antibody.<name>.v1`；同 major **只增可选字段**，消费方忽略未知字段。
- 必填字段、类型、枚举语义冻结；破坏性变更升 `/v2` 并更新 `schemas/CHANGELOG.md`（保留双读窗口）。
- 不支持 major/未知名称/格式错误 → `E_SCHEMA_UNSUPPORTED`，不静默降级。
- 持久化记录保留 `schema` 字段；所有时间戳为 RFC3339 UTC 毫秒（`YYYY-MM-DDTHH:MM:SS.sssZ`），时间窗/排序只用事件时间。
- 隐私是结构性的：契约只承载元数据，不含文件内容/环境变量值/凭据明文；API key 仅以环境变量名引用。

## 1. 契约清单

| 文件 | Schema ID | 用途 |
| --- | --- | --- |
| `event.v1.schema.json` | `antibody.event.v1` | 归一化主机事件信封（P0 三件套 + P1 占位） |
| `trace.v1.schema.json` | `antibody.trace.v1` | NDJSON trace 文件首行头；后续每行为 event.v1 |
| `case.v1.schema.json` | `antibody.case.v1` | 候选研判 Case（信号/窗口/上下文包/基线/状态） |
| `verdict.v1.schema.json` | `antibody.verdict.v1` | 研判记录（`ai` / `degraded_fallback` / `memory_suppression`） |
| `alert.v1.schema.json` | `antibody.alert.v1` | 告警（仅来自 `ai` 或 `degraded_fallback`） |
| `status.v1.schema.json` | `antibody.status.v1` | 聚合状态/健康（`status --json`、`doctor`、`health.json`） |
| `baseline.v1.schema.json` | `antibody.baseline.v1` | 学习得到的确定性基线 |
| `memory.v1.schema.json` | `antibody.memory.v1` | 长期记忆项（suppression/allowlist/precedent/lesson） |
| `policy.v1.schema.json` | `antibody.policy.v1` | 策略/配置快照与 profile seams |
| `cassette.v1.schema.json` | `antibody.cassette.v1` | 离线模型响应集（按 `(case_id, step)` + hash） |
| `llm_cassette_entry.v1.schema.json` | `antibody.llm_cassette_entry.v1` | cassette 单条目（响应或录制的错误） |
| `control.v1.schema.json` | `antibody.control.v1` | UDS 控制面 NDJSON 请求/响应（0700 目录 / 0600 socket） |
| `collector.v1.schema.json` | `antibody.collector.v1` | Linux 采集 sidecar NDJSON 协议（hello/event/health/lost/error） |

---

## 2. `antibody.event.v1`

必填：`schema`, `event_id`, `ts`, `source`, `host`, `collector`, `kind`, `process`。可选：`file`, `net`, `labels`, `trace`。

| 字段 | 说明 |
| --- | --- |
| `event_id` | live：26 字符 ULID；replay：保留 trace 中的 ID，缺失时确定性补齐 `ev_<trace_sha8>_<seq:08d>`（`trace_sha8 = sha256(trace_id)[:8]`） |
| `ts` | RFC3339 UTC 毫秒；同一 trace 内非递减 |
| `source` | `live` \| `replay` \| `test` |
| `host`, `collector` | 主机标识与采集器名（如 `collector-linux`、`replay`） |
| `kind` | `process.exec` \| `file.access` \| `net.connect` \| `auth.session`（P1 占位） \| `persistence.change`（P1 占位） |
| `process` | `{pid, ppid, uid, exe, exe_sha256, argv[], cwd, start_time_ticks}`，每条事件自带快照；`start_time_ticks` 用于防 PID 复用 |
| `file` | `file.access` 时：`{path, op, flags[], file_sha256?, size?}`；`op` ∈ `open\|read\|write\|rename\|unlink\|chmod\|chown`；**仅元数据** |
| `net` | `net.connect` 时：`{proto: tcp\|udp, local:{ip,port}, remote:{ip,port}, direction: outbound\|inbound}`；**仅端点元数据** |
| `trace` | `{trace_id, seq}`（trace 内序号） |

**元数据边界（N14 新增，L-5）**：`collector` ≤ 128 字符；`labels` ≤ 64 项且每个值 ≤ 1024 字符；`process.exe` / `cwd` / `file.path` / `argv` 单项 ≤ 4096 字符；`process.argv` ≤ 256 项；`file.flags` ≤ 64 项且单项 ≤ 64 字符。前后端（JSON Schema + zod）双向校验并在 Normalizer 丢失超界字段前拒绝非法 trace/事件。

- P0 采集类型：`process.exec`、`file.access`、`net.connect`；P1 `auth.session`/`persistence.change` 在 V1 不采集（collector 报 `disabled`）。
- Normalizer 在入口做 schema 校验、路径按 `cwd` 归一、敏感 flag/`KEY=VALUE` 脱敏（`***`）、丢弃未知字段（含文件内容字段）。

## 3. `antibody.trace.v1`

首行 header，必填 `schema`、`trace_id`；可选 `host`, `collector`, `source`（`live|replay|test`）, `created_at`, `labels{}`。后续每行为一个 `antibody.event.v1`，要求 `ts` 非递减、无重复 `seq`、trace_id 与 header 一致，否则整文件拒绝（`E_TRACE_INVALID` / `E_SCHEMA_UNSUPPORTED`）且不脏写。

## 4. `antibody.case.v1`

必填：`schema`, `case_id`, `run_id`, `trace_id`, `window{start,end}`, `signals[]`, `subject`（process 快照）, `context`, `baseline`, `memory_hints[]`, `status`。可选：`suppressed_by`, `degraded_reason`。

| 字段 | 说明 |
| --- | --- |
| `case_id` | 确定性：`case_` + hex16(sha256(`trace_id`（live 用 `host`）+ `\|` + `subject.pid` + `\|` + `start_time_ticks` + `\|` + 首个触发 `event_id`)) |
| `window` | 事件时间窗 `{start,end}`（按 actor 聚合，`signals.window_ms` 默认 60s；水位超窗或 EOF flush） |
| `signals[]` | `{id, event_id, detail}`；`id` ∈ `SIG_WRITABLE_EXEC` \| `SIG_SENSITIVE_ACCESS` \| `SIG_NONBASELINE_EGRESS` \| `SIG_BASELINE_DEVIATION` |
| `subject` | 触发主体进程快照（与 `process` 同结构） |
| `context` | `{process_tree[], file_paths[], remote_endpoints[], event_count, event_time_start, event_time_end}`；有界、仅脱敏元数据 |
| `baseline` | `{baseline_id, generation}`（活动基线；learn 后 detect 使用） |
| `memory_hints[]` | 供 prompt 注入的判例摘要（结构化匹配 Top-N） |
| `status` | `queued` \| `triaging` \| `benign` \| `suspicious` \| `malicious` \| `suppressed` \| `degraded_fallback` \| `error` |
| `suppressed_by` | 命中记忆抑制时的 memory id |
| `degraded_reason` | 降级原因（同 verdict `degraded_reason` 枚举） |

## 5. `antibody.verdict.v1`（研判记录）

必填：`schema`, `analysis_id`, `case_id`, `run_id`, `analysis_origin`, `ai_generated`, `degraded_reason`, `verdict`, `severity`, `confidence`, `reasoning`, `evidence_refs[]`, `recommended_action`, `model_meta`, `verdict_hash`。可选：`recommended_action_rationale`, `usage`, `latency_ms`, `steps`。

| 字段 | 取值/说明 |
| --- | --- |
| `analysis_id` | `an_` + hex16(sha256(`case_id\|analysis_origin\|run_id`)) |
| `analysis_origin` | `ai` \| `degraded_fallback` \| `memory_suppression` |
| `ai_generated` | `ai=true`；另两类必须 `false` |
| `degraded_reason` | `llm_unavailable` \| `llm_timeout` \| `llm_response_invalid` \| `budget_exhausted` \| `provider_circuit_open`；`ai` 时为 `null` |
| `verdict` | `benign` \| `suspicious` \| `malicious` \| `suppressed` |
| `severity` | `info` \| `low` \| `medium` \| `high` \| `critical` |
| `confidence` | 0–1 |
| `reasoning` | 非空、基于证据、不得含凭据/文件内容 |
| `evidence_refs[]` | `{kind: event\|memory, id, why}`；校验每条 id 真实存在且在 Case 允许范围内；`suspicious`/`malicious` 至少 1 条 event 引用 |
| `recommended_action` | `notify` \| `dry_run` \| `block_process` \| `needs_human` \| `none` |
| `model_meta` | `ai` 必填：`{adapter, provider, model, prompt_version, tools_version}`；非 AI 为 `null` |
| `usage` | `{prompt_tokens?, completion_tokens?, total_tokens?}` 或 null |
| `latency_ms`, `steps` | 本次研判耗时与步数（非 AI 可为 0） |
| `verdict_hash` | 归一化字段（case_id/origin/verdict/severity/confidence/排序后的 evidence ids/action/model 版本）canonical sha256；不含自由文本/时间/run/analysis |

跨字段不变量：

- `ai`：`ai_generated=true`、`model_meta` 非空、`degraded_reason=null`、`verdict ∈ {benign,suspicious,malicious}`。
- `degraded_fallback`：`ai_generated=false`、`model_meta=null`、`verdict=suspicious`、`confidence=0.3`、`recommended_action=notify`（**永不 `block_process`**）、`degraded_reason` 必填。
- `memory_suppression`：`ai_generated=false`、`model_meta=null`、`verdict=suppressed`、`severity=info`、`confidence=1`、`recommended_action=none`、`evidence_refs` 至少含一条 `kind=memory` 的真实记忆引用 + 触发事件。
- `none` 仅允许 `benign`/`suppressed`；`block_process` 目标只能是 Case subject（响应层还会二次仲裁）。
- 候选载荷边界（N14，M-7）：候选内容 ≤ 262,144 字符、`reasoning` ≤ 8000 字符；`evidence_refs` ≤ 32 条、`why` ≤ 500 字符、`recommended_action_rationale` ≤ 1000 字符；单次响应 `tool_calls` ≤ 8、单 Case 工具调用总数 ≤ 32；模型响应体流式上限 1 MiB 且禁用重定向。
- 工具调用审计（`llm_steps`，N14）：`tool_status ∈ ok|truncated|denied|scope_denied|timeout|error`，`usage.denial_phase=pre|post` 区分预执行策略拒绝与执行后作用域拒绝；`tool_name` 截断 128；审计写入失败时结果带 `audit_error`。事件/证据查询按 Case 的 `trace_id`/`host` 绑定（L-6）；live+record 时存储事件使用录制 `trace_id/seq`（B-1），保证工具与 Verdict 证据 scope 一致。

## 6. `antibody.alert.v1`

必填：`schema`, `alert_id`, `case_id`, `analysis_id`, `analysis_origin`, `ai_generated`, `degraded_reason`, `run_id`, `created_at`, `verdict`, `severity`, `confidence`, `title`, `reasoning`, `evidence_refs[]`, `entities`, `trigger_signals[]`, `recommended_action`, `response`, `model_meta`, `redaction`。

| 字段 | 说明 |
| --- | --- |
| `alert_id` | `al_` + hex16(sha256(case_id))；`alerts.case_id UNIQUE` 幂等 |
| `analysis_origin` | 仅 `ai` 或 `degraded_fallback`（benign/`memory_suppression` 不生成告警） |
| `verdict` | `suspicious` 或 `malicious` |
| `title` | 兜底告警会显式标注非 AI（如 `Degraded non-AI fallback alert (llm_timeout)`） |
| `evidence_refs[]` | `{kind, id, ts, event_kind, role?, why}`（事件元数据与引用；不内嵌内容） |
| `entities` | `{subject, file_paths[], remote_endpoints[], event_time_start, event_time_end}` |
| `trigger_signals[]` | Case 的确定性触发信号列表 |
| `response` | `{configured_mode: dry-run\|notify\|block, planned_action, action, status, executor: dry-run\|notify\|os\|simulated, idempotency_key, detail?}`；`status` ∈ `simulated\|would_execute\|skipped\|executed\|already_exited\|refused\|failed\|notified` |
| `redaction` | `{applied: bool, rules[]}`（`sensitive_flag`、`sensitive_key_value`） |

不变量：`degraded_fallback` 告警 `ai_generated=false`、`degraded_reason` 必填、`model_meta=null`、`response` 永不为 `block_process`/`os` 执行；同 trace 重复回放幂等（比较忽略 `created_at`/`run_id`/`analysis_id`）。

## 7. `antibody.status.v1`

`status --json`、`doctor`（UDS 模式）与 `health.json` 共用。顶层必填：`schema`, `agent`, `mode`, `response_mode`, `degraded`, `degraded_reasons[]`, `sources[]`, `llm`, `cases`, `analyses`, `baseline`, `memory`, `policy`, `store`, `pipeline`。

| 区块 | 字段 |
| --- | --- |
| `agent` | `{state: starting\|running\|stopping\|degraded\|stopped, pid, profile, data_dir}` |
| `mode` / `response_mode` | 当前检测模式与响应档位 |
| `degraded` / `degraded_reasons[]` | 任一源 `degraded/unavailable`、`llm.state != available`、`policy.last_error`、`baseline.last_error`、store/schema 异常等 → `true` 并列出原因字符串 |
| `sources[]` | `{name, state: available\|degraded\|unavailable\|disabled, reason, events_total, events_lost, last_event_at}` |
| `llm` | `{state: available\|degraded\|unavailable, reason, endpoint, model, adapter, prompt_version, tools_version, requests, failures, consecutive_failures, circuit_open, tokens_in, tokens_out, cassette_hits, cassette_misses, last_error, last_latency_ms}` |
| `cases` | 按 8 种状态计数（queued/triaging/benign/suspicious/malicious/suppressed/degraded_fallback/error） |
| `analyses` | `{total, ai, degraded_fallback, memory_suppression, budget_exhausted}` |
| `baseline` | `{baseline_id, generation, last_error}` |
| `memory` | `{items, suppressions, precedents, generation}` |
| `policy` | `{generation, config_generation, block_enabled, block_min_severity, block_min_confidence, last_error}` |
| `store` | `{driver, path, schema_version, ok}` |
| `pipeline` | `{ingest_queue_depth, triage_queue_depth, events_dropped, cases_dropped, case_build_latency_p95_ms}`；`events_dropped` 含源丢失 + Case 窗口溢出事件，`cases_dropped` 含被淘汰窗口数（N14 H-3） |
| `runtime`（可选，N14 新增） | `{last_error: string\|null}`：live 后台摄取异常；非空时进入 `degraded_reasons`（`runtime:...`） |

## 8. `antibody.memory.v1`

必填：`schema`, `id`, `type`, `scope`, `content`, `source_feedback_id`, `actor`, `active`, `created_at`, `generation`；可选 `revoked_at`。

- `type`：`suppression` | `allowlist` | `precedent` | `lesson`。
- `scope`：`{exe?, exe_sha256?, signals?[], paths?[], remotes?[]}`；suppression 必须含 `exe`、`exe_sha256` 且 `signals` 非空；抑制命中条件：exe 与 sha256 相等且 `scope.signals ⊆ case.signals`。
- `content`：`{summary, note?, verdict?, alert_id?}`（`summary` 必填；note 入库前脱敏截断）。
- `source_feedback_id`：来源 feedback id 或 null；引用必须真实存在。
- `actor`：`human:cli` 等；`generation` 单调递增；撤销置 `active=false` 并记录 `revoked_at`。

## 9. `antibody.baseline.v1`

必填：`schema`, `baseline_id`, `generated_at`, `processes[]`, `destinations[]`, `sensitive_reads[]`；可选 `trace_id`, `source`, `stats`。

- `processes[]`：`{exe, exe_sha256, uid, argv0, parent_exes[], count}`。
- `destinations[]`：`{exe, remote_cidr, port, proto: tcp\|udp, count}`（IPv4 /24 归并）。
- `sensitive_reads[]`：`{exe, path, uid, count}`。
- `stats`：`{event_count, window_start, window_end}`。
- `baseline_id = bl_` + hex16(sha256(canonical(content，排除 baseline_id/generated_at/trace 元数据)))；重复 learn 同一 clean trace 结果稳定。

## 10. `antibody.policy.v1`

必填 `schema`、`profile`；其余字段由 `validatePolicy` 套用默认值后补全（完整默认值表见 [operations.md](operations.md) §3）。

```json
{
  "schema": "antibody.policy.v1",
  "profile": "live",
  "seams": { "source": "live", "llm_adapter": "openai-compatible", "response_executor": "os" },
  "mode": "detect",
  "response_mode": "notify",
  "block": { "enabled": false, "confirmed": false, "min_severity": "high", "min_confidence": 0.8 },
  "replay": { "actions": "simulated" },
  "protected_exes": ["/usr/bin/sshd", "/sbin/init", "/lib/systemd/systemd"],
  "signals": {
    "window_ms": 60000,
    "writable_exec": { "enabled": true, "paths": ["/tmp/", "/var/tmp/", "/dev/shm/"], "trusted_exes": [] },
    "sensitive_access": { "enabled": true, "globs": ["/home/*/.ssh/id_*", "/home/*/.aws/credentials", "/etc/shadow", "/home/*/.gnupg/*", "/root/.ssh/id_*"] },
    "nonbaseline_egress": { "enabled": true },
    "baseline_deviation": { "enabled": true }
  },
  "llm": {
    "provider": "openai-compatible",
    "base_url": "http://127.0.0.1:11434/v1",
    "model": "antibody-triage",
    "api_key_env": "ANTIBODY_LLM_API_KEY",
    "endpoint_confirmed": false,
    "timeout_ms": 30000,
    "max_steps": 6,
    "max_tool_rounds": 8,
    "token_budget": 16000,
    "case_deadline_ms": 30000,
    "retries": 2,
    "tool_mode": "native"
  },
  "prompt_version": "triage-v1",
  "tools": { "enabled": ["get_case", "query_events", "get_process_tree", "get_file_metadata", "get_network_summary", "get_baseline", "search_memory"] },
  "data_dir": "/var/lib/antibody"
}
```

枚举：`profile` live/replay/test；`seams.source` live/replay/fake；`seams.llm_adapter` openai-compatible/cassette/scripted；`seams.response_executor` os/simulated/dry-run；`mode` learn/detect；`response_mode` dry-run/notify/block；`block.min_severity` info..critical；`replay.actions` simulated/os；`llm.tool_mode` native/prompt-json；`tools.enabled` 固定 7 工具。

语义规则：profile 与 seams 必须匹配（live 必须 live/openai-compatible/os；replay 必须 replay + cassette|openai-compatible + simulated|os 对应 `replay.actions`；test 必须 fake + scripted|cassette + simulated|dry-run）；外部端点/回放真实端点必须 `endpoint_confirmed=true`；block 必须 `enabled+confirmed` 且 `response_mode=block`；未知工具 `E_CONFIG_INVALID`。

## 11. `antibody.cassette.v1` 与 `antibody.llm_cassette_entry.v1`

- 顶层必填：`schema`, `cassette_id`, `prompt_version`, `tools_version`, `model`, `entries[]`；可选 `created_at`。
- 条目必填：`schema`（`antibody.llm_cassette_entry.v1`）, `case_id`, `step`, `request_hash`, `prompt_version`, `tools_version`, `model`, `response`；可选 `latency_ms`, `recorded_at`。
- `response`：`{content?, tool_calls[{id,name,arguments}], finish_reason?, usage?{prompt_tokens,completion_tokens,total_tokens}, error?{code,message}}`；`error.code` ∈ `E_LLM_UNAVAILABLE` \| `E_LLM_TIMEOUT` \| `E_LLM_RESPONSE_INVALID`。
- 查找键 `(case_id, step)`，并校验 `request_hash`（canonical：model/messages/tools/params/prompt_version/tools_version）、`model`、`prompt_version`、`tools_version` 与 cassette 头；失配 `E_CASSETTE_MISMATCH`，缺失 `E_CASSETTE_MISS`，不联网。
- 当前 `tools_version` 为 `tools-57a80e279b52716e`（N14 将 `execute` 实现指纹纳入后更新）；仓库内 `attack-chain` / `fallback-error` / `precedent` cassette 与 verdict fixtures 已同步刷新。

## 12. `antibody.control.v1`

UDS NDJSON，`oneOf` 三类消息：

- 请求：`{schema, op, args?{}, id?}`（`op` 非空字符串，`args` 对象）。
- 成功响应：`{schema, ok:true, data?, id?}`。
- 错误响应：`{schema, ok:false, error:{code, message, details?}, id?}`。

socket 路径 `<data-dir>/run/agent.sock`（目录 `0700`、socket `0600`，仅属主可访问）；无网络监听。op 列表见 [cli.md](cli.md) §1。

## 13. `antibody.collector.v1`

Linux sidecar 经 stdio 输出的 NDJSON，`oneOf` 五类：

| type | 必填字段 |
| --- | --- |
| `hello` | `schema`, `type`, `collector_version`, `host`, `capabilities{process, file, net, auth?, persistence?}`, 可选 `pid_namespace` |
| `event` | `schema`, `type`, `event`（完整 `antibody.event.v1`） |
| `health` | `schema`, `type`, `sources[{name, state: available\|degraded\|unavailable\|disabled, reason\|null, events_total, events_lost, last_event_at\|null}]` |
| `lost` | `schema`, `type`, `source`, `count`, 可选 `reason` |
| `error` | `schema`, `type`, `code`, `message` |

Node 插件对每行做 schema 校验后交同一 Normalizer；畸形消息只递增 `protocol_error` 并使可用源标记 `degraded:collector_protocol_error`，不进入 SQLite。缺失能力/权限时通过 `health` 显式报告（不静默）。详见 [collector-linux.md](collector-linux.md)。

## 14. 校验命令

```bash
pnpm vitest run tests/schemas.test.ts        # 全部 13 schema 与 fixtures 双向校验、负样本
pnpm vitest run packages/core/test/core.test.ts
node packages/cli/dist/bin.js profile validate replay --config fixtures/configs/policy.replay.json
node packages/cli/dist/bin.js alerts show <alert_id> --data-dir <dir>   # 读取存储记录并按 schema 校验
```
