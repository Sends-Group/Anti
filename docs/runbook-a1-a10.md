# 离线确定性验收 Runbook（A1–A10）

范围：**离线确定性层**——完全使用仓库 fixtures + 模型测试替身（`cassette`/`scripted`），**零外网、无真实 API key**。自动化验收入口为 N11 交付的 `tests/e2e/run-offline`（`pnpm test:offline`）；本文给出单命令验收、逐项覆盖/判定、手工抽查与证据模板。实时模型层 R1–R5 见 [runbook-r1-r5.md](runbook-r1-r5.md)。

> 约定：`BIN="node packages/cli/dist/bin.js"`；手工抽查使用新的短数据目录（如 `/tmp/ab-a1`），避免 UDS 路径过长。N14 后当前 `tools_version=tools-57a80e279b52716e`。

## 1. 一键离线验收（推荐入口）

前置（Node ≥ 22，pnpm 10.32.1；无需外网/key）：

```bash
cd <repo>
pnpm install --frozen-lockfile --offline   # 无 pnpm store 缓存时先联网安装一次
pnpm verify                                # tsc -b + Vitest：33 个测试文件 / 283 用例
pnpm test:offline                          # A1–A10 单命令离线验收（约 16s）
```

`pnpm test:offline` 等价于 `tests/e2e/run-offline`：

```bash
tests/e2e/run-offline [--only A1,A2] [--report offline-report.json]
```

- 预加载网络守卫 `tests/e2e/lib/no-network.mjs`（拦截 fetch/http(s)/tls/net/dns/dgram，仅放行 UDS），并继承给全部子 CLI 进程；主流程断言 `network_attempts_blocked=0`。
- 退出码仅在所选项目全部 PASS 时为 0；失败项输出精确命令、退出码与 stderr；`--report <file>` 写 JSON 报告（含每项 checks/assertions/logs、跳过子项、性能指标和网络守卫日志）。CI 上传 `offline-report.json` / `live-report.json` artifacts。
- 当前 `main` 实测（macOS arm64 / Apple M4 / Node v26.4.0）：

```text
[PASS] A1 ... (40 assertions)   [PASS] A2 ... (33)   [PASS] A3 ... (13)   [PASS] A4 ... (13)
[PASS] A5 ... (16 assertions, 1 skipped subcheck(s))   [PASS] A6 ... (43)   [PASS] A7 ... (20)
[PASS] A8 ... (19)   [PASS] A9 ... (23)   [PASS] A10 ... (21)
SUMMARY: 10 PASS / 0 FAIL / 0 SKIP in ~15.7s
```

  `A5` 在 macOS 上显式记录子项 `A5.os-block` SKIP（无 `/proc`，见 prompt 输出 `skipped=[...]`）；Linux Ubuntu CI 全量执行该子项。不得把子项 SKIP 描述为已执行。

## 2. 逐项覆盖与手工抽查

### A1 感知与回放一致

- **Runner 覆盖**：P0 事件 schema；`--record` 产物可直接 replay 且 ID/字段一致；同 trace 重复 replay 幂等；非法 trace（`E_TRACE_INVALID`/`E_SCHEMA_UNSUPPORTED`/`E_TRACE_NOT_FOUND`）不脏写；live 无权限/缺 helper 逐源 `unavailable`+reason、`doctor --strict` 退出 2；`--ephemeral`。
- **手工抽查**：

```bash
D=/tmp/ab-a1; rm -rf "$D"
$BIN baseline learn --from-trace fixtures/traces/clean.trace.ndjson --data-dir "$D"   # baseline_id=bl_9fdf1d6641cdd383, generation=1, cases_created=0
$BIN replay fixtures/traces/attack.trace.ndjson --data-dir "$D" --record /tmp/ab-a1-recorded.ndjson
$BIN replay /tmp/ab-a1-recorded.ndjson --data-dir /tmp/ab-a1b               # events_inserted=4，ID 保持一致
printf '%s\n%s\n' '{"schema":"antibody.trace.v1","trace_id":"trace-bad-v1"}' 'not json' > /tmp/ab-a1-bad.ndjson
$BIN replay /tmp/ab-a1-bad.ndjson --data-dir /tmp/ab-a1-bad-dir               # 退出 1，E_TRACE_INVALID，且目录未创建
$BIN collector probe --data-dir /tmp/ab-a1-live                               # macOS: unavailable+platform_unsupported:darwin；无权限 Linux: missing_capability:...
$BIN doctor --profile live --strict --data-dir /tmp/ab-a1-live; echo "exit=$?" # 降级时退出 2
```

- **断言数/耗时**：40 / ~1.5s；**测试**：`packages/cli/test/replay-cli.test.ts`、`packages/source/test/*`、`packages/cli/test/collector-cli.test.ts`、`packages/control/test/runtime-live.test.ts`。
- 特权 Linux 真实 eBPF 采集按 N10 说明在目标环境复跑（详见 [collector-linux.md](collector-linux.md)）；不满足权限时在报告记录 SKIP 原因。

### A2 AI 研判与结构化结论

- **Runner 覆盖**：attack trace → 1 个确定性 queued Case（`case_2319a88aef29fa00`）→ AI 研判 `malicious/high/confidence=0.86`、`verdict.v1`/`alert.v1` schema 合法、`alerts.case_id UNIQUE` 幂等、`evidence_refs` 全部真实且覆盖 process/file/net、确定性 `alert_id`/`verdict_hash`、编造引用/修复重试/越界动作被拒。
- **手工抽查**：

```bash
D=/tmp/ab-a2; rm -rf "$D"
$BIN baseline learn --from-trace fixtures/traces/clean.trace.ndjson --data-dir "$D" >/dev/null
$BIN replay fixtures/traces/attack.trace.ndjson --data-dir "$D" \
  --cassette fixtures/cassettes/attack-chain.cassette.json --drain
$BIN alerts show al_876c90b4ef564b34 --data-dir "$D"
```

**预期**：`cases_created=1`、`triage={processed:1, ai:1}`；研判 `analysis_origin=ai`、`ai_generated=true`、`verdict=malicious`、`severity=high`、`confidence=0.86`、`recommended_action=block_process`；`model_meta={adapter:cassette, provider:openai-compatible, model:antibody-triage, prompt_version:triage-v1, tools_version:tools-57a80e279b52716e}`；告警 `al_876c90b4ef564b34`，`evidence_refs` 3 条事件覆盖 `process.exec`/`file.access`/`net.connect`，`status=open`、`response={configured_mode:notify, action:notify, status:notified, executor:notify}`。

- **断言数/耗时**：33 / ~1.3s；**测试**：`packages/cli/test/alerts-cli.test.ts`、`packages/triage/test/triage.test.ts`、`packages/cases/test/cases.test.ts`。

### A3 动态调查（工具轨迹与预算）

- **Runner 覆盖**：`llm_steps` 可见 ≥1 次工具调用与结果摘要；结论引用工具证据；scripted 连续 tool_calls 触发 `maxToolRounds`/`max_steps`/token/deadline 预算停止并走兜底，无无限循环；工具审计含 `tool_name`/`tool_version`/`tool_status`/耗时/脱敏参数摘要。
- **手工抽查**：接 A2 的 `D`，执行 `$BIN analyses list --data-dir "$D"` 与 `alerts show`：`llm_steps[]` 含 `kind=llm_request` 与 `kind=tool_call`（`get_case`/`query_events` 等）。N14 后 `tool_status ∈ ok|truncated|denied|scope_denied|timeout|error`，`usage.denial_phase=pre|post` 区分预执行/执行后拒绝。
- **断言数/耗时**：13 / ~0.4s；**测试**：`packages/tools/test/tools.test.ts`（含 6000+ 事件 keyset 分页、慢 handler/慢钩子超时、故障注入、trace 绑定）、`packages/triage/test/triage.test.ts`、`packages/memory/test/memory.test.ts`（`search_memory` 复杂度拒绝）。

### A4 低误报（clean）

- **Runner 覆盖**：clean trace 0 Case / 0 告警 / 0 响应动作；若 Case 被判 benign 也不告警；无信号不建 Case。
- **手工抽查**：

```bash
D=/tmp/ab-a4; rm -rf "$D"
$BIN baseline learn --from-trace fixtures/traces/clean.trace.ndjson --data-dir "$D" >/dev/null
$BIN replay fixtures/traces/clean.trace.ndjson --data-dir "$D" \
  --cassette fixtures/cassettes/attack-chain.cassette.json --drain
$BIN cases list --data-dir "$D"; $BIN alerts list --data-dir "$D"
```

**预期**：`cases_created=0`、`triage.processed=0`、`response.alerts_generated=0`；`cases list` 与 `alerts list` 的 `total=0`。
- **断言数/耗时**：13 / ~0.5s；**测试**：`packages/cli/test/baseline-cli.test.ts`、`packages/cases/test/cases.test.ts`、`packages/triage/test/triage.test.ts`、`packages/response/test/response.test.ts`。

### A5 响应安全与 block 护栏

- **Runner 覆盖**：默认 notify 无 OS 动作/仅 JSON 日志；dry-run 无通知输出、动作 `dry_run/would_execute`；未显式确认 `block` 被拒（`E_POLICY_INVALID`）；回放默认 `simulated`；幂等；兜底仅 notify；OsExecutor 护栏（Linux `/proc`：无害目标终止、旁路进程存活、重复幂等、伪造 starttime `E_BLOCK_REFUSED`、`pid≤1`/自身/父进程/内核线程/protected_exes/非 subject 拒绝、信号失败 `E_BLOCK_FAILED`）。N14 起真实发信号前先落 `pending` `response_actions` 占位行，再更新最终状态（L-2）。
- **手工抽查**：

```bash
run5() { local d="$1"; shift; rm -rf "$d"
  $BIN baseline learn --from-trace fixtures/traces/clean.trace.ndjson --data-dir "$d" >/dev/null
  $BIN replay fixtures/traces/attack.trace.ndjson --data-dir "$d" \
    --cassette fixtures/cassettes/attack-chain.cassette.json --drain "$@"; }

run5 /tmp/ab-a5-notify  | python3 -c "import json,sys; print(json.load(sys.stdin)['response'])"
run5 /tmp/ab-a5-dry --response-mode dry-run | python3 -c "import json,sys; print(json.load(sys.stdin)['response'])"
run5 /tmp/ab-a5-unconf --response-mode block          # 预期退出 1，E_POLICY_INVALID（block 需 --confirm-block）
run5 /tmp/ab-a5-sim --response-mode block --confirm-block | python3 -c "import json,sys; print(json.load(sys.stdin)['response'])"
run5 /tmp/ab-a5-os  --response-mode block --confirm-block --replay-actions os | python3 -c "import json,sys; print(json.load(sys.stdin)['response'])"
```

**预期**：notify `{alerts_generated:1,notified:1,...}`；dry-run `{notified:0,dry_run:1}` 且无 `logs/agent.jsonl`；block 未确认 `E_POLICY_INVALID`；确认后默认 `simulated:1`；`--replay-actions os` 对夹具 pid 4242 在目标不存在时 `already_exited:1`（若 pid 恰好存在但 starttime 不匹配则为 `refused`，均不发信号）。真实无害进程终止与全部拒绝路径由 Linux/CI 的 runner 与 `packages/response/test/response.test.ts` 覆盖。
- **断言数/耗时**：16 / ~1.9s（macOS 上 `A5.os-block` 子项 SKIP；Ubuntu CI 全量）；**测试**：`packages/cli/test/alerts-cli.test.ts`、`packages/response/test/response.test.ts`。

### A6 反馈记忆、重启持久与热更新

- **Runner 覆盖**：`feedback mark false_positive` → suppression+precedent（事务内 generation，显式 `source=human`）；同 data-dir 复放无新告警 + 引用记忆的 `memory_suppression` 研判 + `suppressed_by` + 零 LLM；重启/新进程仍生效；`confirmed` 不抑制；不同 exe/sha/signals 不误伤（按 Case 队列顺序对齐 scripted 响应，trace 校验保持严格）；判例引用；`config reload` 合法生效 PID 不变、非法保留旧版 + `last_error` + `config_events(rejected)`；`mode/response-mode/policy set` 成功写 `config_events`（N14 M-8）；`policy set --prompt-version` 校验模板存在与泄漏。
- **手工抽查**：

```bash
D=/tmp/ab-a6; rm -rf "$D"
$BIN baseline learn --from-trace fixtures/traces/clean.trace.ndjson --data-dir "$D" >/dev/null
$BIN replay fixtures/traces/attack.trace.ndjson --data-dir "$D" \
  --cassette fixtures/cassettes/attack-chain.cassette.json --drain >/dev/null
$BIN feedback mark al_876c90b4ef564b34 --verdict false_positive --note "known admin task" --data-dir "$D"
$BIN replay fixtures/traces/attack.trace.ndjson --data-dir "$D" \
  --cassette fixtures/cassettes/attack-chain.cassette.json --drain
$BIN cases show case_2319a88aef29fa00 --data-dir "$D"
$BIN memory list --data-dir "$D" --active
$BIN memory revoke mem_73ea19c201cd8bcd --data-dir "$D"   # active=false，generation 1→2，行保留
```

**预期**：`feedback mark`：`feedback_id=fb_c656e10693ef8be6`、`alert_status=false_positive`、`generation=1`，生成 `suppression`（`mem_73ea19c201cd8bcd`）与 `precedent`（`mem_82c03494966c8633`）；重复同 verdict 幂等（`idempotent=true`，generation 不变）。复放：`cases_created=0`、`triage={processed:1, ai:0, memory_suppression:1}`、`verdict=suppressed/info/confidence:1/recommended_action:none/model_meta:null`、`evidence_refs[0]={kind:memory,id:mem_73ea19c201cd8bcd,...}`、`alerts_generated=0`，Case `status=suppressed`。

Agent 运行中热更新流程见 [operations.md](operations.md) §8.2（两个终端：`agent run --profile replay --data-dir "$D" --cassette ...` + `config reload` / `mode set` / `response-mode set block --confirm` / `agent shutdown`）。
- **断言数/耗时**：43 / ~2.9s；**测试**：`packages/cli/test/memory-cli.test.ts`、`packages/cli/test/runtime-cli.test.ts`、`packages/control/test/runtime.test.ts`、`packages/memory/test/memory.test.ts`、`packages/policy/test` 相关与 `packages/store/test/store.test.ts`（目录/DB 权限 0700/0600）。

### A7 模型接入与容错

- **Runner 覆盖**：单端点配置校验（外部未确认/非法 URL/内嵌凭据 → `E_ENDPOINT_INVALID`）；超时/端点错误 → 有界重试 → `degraded_fallback`（`ai_generated=false`、`degraded_reason`、仅 notify、永不 block、不阻塞采集）；随后成功调用恢复 AI 路径；API key 仅环境变量、随机 canary key 不进入输出/DB/日志/审计/cassette；`model doctor --config fixtures/configs/policy.reasoning.json` 校验本机演示端点配置。
- **手工抽查**：

```bash
D=/tmp/ab-a7; rm -rf "$D"
$BIN baseline learn --from-trace fixtures/traces/clean.trace.ndjson --data-dir "$D" >/dev/null
$BIN replay fixtures/traces/attack.trace.ndjson --data-dir "$D" \
  --cassette fixtures/cassettes/fallback-error.cassette.json --drain
$BIN alerts list --data-dir "$D" --origin degraded_fallback

# 外部端点未确认 → E_ENDPOINT_INVALID
cat > /tmp/ab-a7-ext.json <<'EOF'
{"schema":"antibody.policy.v1","profile":"live","llm":{"base_url":"https://model.example.com/v1","model":"demo"}}
EOF
$BIN profile validate live --config /tmp/ab-a7-ext.json

$BIN model check --config fixtures/configs/policy.reasoning.json --no-probe
$BIN mode set detect --data-dir /tmp/ab-a7-empty   # 无 Agent → E_NO_AGENT，退出 1
```

**预期**：fallback cassette：`triage={processed:1, ai:0, degraded_fallback:1}`，研判 `analysis_origin=degraded_fallback`、`ai_generated=false`、`degraded_reason=llm_timeout`、`verdict=suspicious`、`severity=high`、`confidence=0.3`、`recommended_action=notify`、`model_meta=null`；告警标题 `Degraded non-AI fallback alert (llm_timeout)`，`response={configured_mode:"notify",action:"notify",executor:"notify"}`，`alerts_generated=1,notified=1`。外部未确认配置退出 1 `E_ENDPOINT_INVALID`。`model doctor` 校验 reasoning 配置 `base_url=http://127.0.0.1:3425/v1`、`model=auto/deepseek-v4.1-flash`。N14 增加响应体 1 MiB 限制与 `redirect:'error'`（M-7）。
- **断言数/耗时**：20 / ~1.0s；**测试**：`packages/llm/test/*`、`packages/triage/test/triage.test.ts`、`packages/cli/test/model.test.ts`、`packages/control/test/runtime.test.ts`、`packages/cli/test/runtime-cli.test.ts`。

### A8 隐私与注入防护

- **Runner 覆盖**：出站模型请求与持久化数据不含文件内容/凭据（`--token=...`、`PASSWORD=...`、注入文本、canary key 均脱敏为 `***` 且无原始秘密子串）；事件字段中指令文本不改变工具权限/策略/诱发未护栏动作；工具 schema 严格等于固定 7 只读 allowlist，`shell_exec` 被 `E_TOOL_DENIED` 审计拒绝；静态样本泄漏扫描命中 0。
- **N14 补充（由产品单测覆盖；N11 runner 的 A8 尚未纳入这些形式，见 N12 复审备注）**：`redactText`/`redactOutboundText`/`redactArgv`/`sanitizeToolValue`/`normalizeEvent` 统一覆盖 URL query（`?api_key=SECRET`、`foo&token=SECRET`）、`Authorization: Bearer ...`、`-H` 头、`--url=...?...`、任意前缀 `KEY=VALUE`、敏感键数组/对象与 `__proto__`；Normalizer 对 `argv/exe/cwd/file.path/labels/flags` 全部脱敏（H-1）。
- **手工抽查**：

```bash
pnpm vitest run tests/prompt-leakage.test.ts packages/core/test/core.test.ts \
  packages/llm/test/request.test.ts packages/llm/test/service.test.ts \
  packages/source/test/normalizer.test.ts packages/tools/test/tools.test.ts \
  packages/triage/test/triage.test.ts
cat > /tmp/ab-a8-tools.json <<'EOF'
{"schema":"antibody.policy.v1","profile":"replay","tools":{"enabled":["get_case","shell_exec"]}}
EOF
$BIN profile validate replay --config /tmp/ab-a8-tools.json    # 退出 1，E_CONFIG_INVALID（固定 allowlist）
$BIN tools list --data-dir /tmp/ab-a2                          # 仅 7 个只读工具
```

- **断言数/耗时**：19 / 极快；**测试**：`tests/prompt-leakage.test.ts`、`packages/core/test/core.test.ts`、`packages/llm/test/request.test.ts`、`packages/llm/test/service.test.ts`、`packages/source/test/normalizer.test.ts`、`packages/tools/test/tools.test.ts`、`packages/triage/test/triage.test.ts`。

### A9 审计可观测

- **Runner 覆盖**：alert → analysis → evidence → 工具轨迹 → response action 全链路可回溯；`status.v1` 合法（含 N14 可选 `runtime.last_error`）；UDS 目录 `0700` / socket `0600`；降级/错误/预算可见；`analyses`/`alerts`/`events` CLI 查询与导出。
- **手工抽查**：

```bash
D=/tmp/ab-a2
$BIN alerts show al_876c90b4ef564b34 --data-dir "$D"
$BIN analyses show <analysis_id> --data-dir "$D"
$BIN alerts export --data-dir "$D" --output /tmp/ab-a9-alerts.json
$BIN status --json --data-dir "$D"
$BIN config events --data-dir "$D"
# Agent 运行中：
stat -c '%a %n' "$HOME/.local/share/antibody/run" "$HOME/.local/share/antibody/run/agent.sock" 2>/dev/null \
  || stat -f '%Lp %N' <data-dir>/run <data-dir>/run/agent.sock
```

**预期**：`alerts show` 返回 `alert`、`status`、`analysis`、`response_actions`、`llm_steps`、`evidence`（每条引用真实存在）；`status --json` 含 `agent/mode/response_mode/degraded/degraded_reasons/sources/llm/cases/analyses/baseline/memory/policy/store/pipeline` 与可选 `runtime{last_error}`；`pipeline.events_dropped` 聚合源丢失 + Case 窗口溢出事件，`cases_dropped` 为被淘汰窗口数；`logs/agent.jsonl` 有 notify JSON 且无 key。
- **断言数/耗时**：23 / ~1.6s；**测试**：`packages/control/test/runtime.test.ts`、`packages/cli/test/runtime-cli.test.ts`、`packages/cli/test/alerts-cli.test.ts`、`packages/store/test/store.test.ts`。

### A10 离线单命令复现

- **命令**：`pnpm install --frozen-lockfile --offline && pnpm verify && pnpm test:offline`（或 `pnpm test:offline --report offline-report.json`；CI 同时跑 live 无端点 SKIP 与 CLI smoke）。
- **预期**：退出码 0；Vitest **33 文件 / 283 用例**全部通过；`run-offline` 输出 `SUMMARY: 10 PASS / 0 FAIL / 0 SKIP`（macOS `A5.os-block` 子项显式 SKIP）；`network_attempts_blocked=0`；性能指标输出（本机：离线单场景约 330ms、Case 构建约 0.65ms、RSS 约 84MB、空闲 CPU 0%；Ubuntu CI 实测见 `reports/N11-acceptance-report.md`）。
- **证据**：`reports/N11-acceptance-report.md`（§1 离线与性能、§2 实时、§3 R4 人工复核、§4 跳过说明、§5 失败复现）；CI `.github/workflows/ci.yml` 上传报告 artifacts。
- **说明**：N11 报告中的 live 结果采集于 2026-12-16T12:13Z（N14 前，`tools_version=tools-c8cd332b6b919177`）；当前 `main` 已更新为 `tools-57a80e279b52716e`。离线 A1–A10 已在 N14 合入后复跑通过；发布前建议用当前构建重跑一次 live R1–R5 并更新 R4 复核记录。

## 3. 失败复现

```bash
tests/e2e/run-offline --only A2 --report /tmp/a2-report.json
# 报告保留每个 check 的 logs（精确 CLI 命令/退出码/stderr 摘要）与 assertions；失败项以非零退出。
```

## 4. 验收记录模板

每项记录：`验收项 | 命令/运行器 | 实际输出摘要（计数、ID、退出码、断言数）| PASS/FAIL/SKIP（子项 SKIP 附原因）| 证据（offline-report.json / 命令输出 / 测试名）| 验收人/时间`。SKIP 仅适用于环境不具备的子项（如 macOS 的 `A5.os-block` 或 Linux 无特权采集），必须写明缺失条件与原始输出，不得记为已执行 PASS。
