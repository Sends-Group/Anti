# 推理有效性验收 Runbook（R1–R5）

范围：**推理有效性层**——使用真实 OpenAI-compatible 模型端点验证 AI 推理是否有效（不是样本硬编码）。与离线确定性层 A1–A10 严格分离：**离线 cassette/scripted 结果不能冒充 R1–R5 通过**。

自动运行器：`tests/live/run-reasoning`（`pnpm test:reasoning`，N11 交付）；配套夹具 `fixtures/configs/policy.reasoning.json`、报告 `reports/N11-acceptance-report.md`。

## 1. 端点与前置条件

| 项 | 值 |
| --- | --- |
| 默认端点 | `http://127.0.0.1:3425/v1`（本机 OpenAI-compatible 网关；可用 `--base-url` 或 `ANTIBODY_LLM_BASE_URL` 覆盖） |
| 默认模型 | `auto/deepseek-v4.1-flash`（可用 `--model` 或 `ANTIBODY_LLM_MODEL` 覆盖） |
| API key | 仅从环境变量 `ANTIBODY_LLM_API_KEY` 读取（本地演示取值见 SEND-2 评论；**不写入仓库/配置/日志/审计/cassette/报告**） |
| 运行配置 | `fixtures/configs/policy.reasoning.json`：replay profile、`seams.llm_adapter=openai-compatible`、`endpoint_confirmed=true`、`timeout_ms=60000`、`max_steps=8`、`max_tool_rounds=8`、`token_budget=32000`、`case_deadline_ms=90000`、`retries=2`；runner 运行时将 `token_budget=200000`、`case_deadline_ms=max(240000, timeout*4)`、`retries=1`（以 `--timeout-ms` 覆盖单请求超时） |
| 外部端点 | 非 localhost 端点必须 `llm.endpoint_confirmed=true`（runner 已显式确认用于 live 验收；生产配置仍需按 [operations.md](operations.md) §4 显式确认） |

**前置检查（建议）**：

```bash
cd <repo>
pnpm install --frozen-lockfile --offline && pnpm build
BIN="node packages/cli/dist/bin.js"
$BIN profile validate replay --config fixtures/configs/policy.reasoning.json
$BIN model doctor --config fixtures/configs/policy.reasoning.json     # 离线校验配置/适配器

# 可选探测（真实请求；需要网关已启动）
export ANTIBODY_LLM_API_KEY="<从 SEND-2 评论取得，勿写入任何文件>"
$BIN model check --config fixtures/configs/policy.reasoning.json
```

- key 不会出现在 `model check` 输出或运行器报告中；若 API key 值将出现在报告 JSON 中，runner 拒绝写报告（防泄露）。
- N11 交付的自动运行器与报告已合入；本文命令均来自运行器 `--help` 与当前仓库实现。

## 2. 运行器命令

```bash
pnpm test:reasoning                      # 等价于 tests/live/run-reasoning
pnpm test:reasoning --report ./live-report.json

tests/live/run-reasoning \
  [--base-url <url>] [--model <name>] [--report <file>] \
  [--require-live] [--seed <hex>] [--timeout-ms <ms>]
```

- `--require-live`：端点不可达/探测失败时把 SKIP 转为失败（退出码 1）；默认无端点时显式 SKIP 并退出 0（CI 使用该模式）。
- `--seed <hex>`：固定 R3 变体随机种子（便于复现；模型输出仍可能因采样变化）。
- `--timeout-ms <ms>`：单请求超时（默认 60000）。
- `--report <file>`：写 `antibody.n11.live_report.v1` JSON 报告（stdout 同时打印逐项结果）；CI artifact 名为 `antibody-n11-reports`。
- **无端点语义**：探测失败（如 `endpoint_unreachable:ECONNREFUSED` / HTTP 错误）时输出 `R1–R5 are explicitly SKIPPED ...` 与 `SUMMARY: 0 PASS / 0 FAIL / 5 SKIP`、`STATUS: SKIP (no live model endpoint reachable: ...)`，退出 0（`--require-live` 时退出 1）；**绝不冒充 PASS**。

N11 实测示例（端点可用时，详见 `reports/N11-acceptance-report.md` §2，生成于 `2026-12-16T12:13:24Z`，约 82.4s，13 次出站请求全部发往已确认 base URL）：

| 项 | 结果 | 关键实测（N11 报告） |
| --- | --- | --- |
| R1 | PASS | `attack.trace` → malicious/high/0.90；`al_876c90b4ef564b34`；5 次 LLM 请求、12 次工具调用；31.3s / 36,832 tokens；3 条真实事件证据覆盖 process/file/net |
| R2 | PASS | clean trace → 0 Case / 0 告警 / 0 模型调用 |
| R3 | PASS | `variant-attack` → malicious/high/0.87（26.0s / 27,690 tokens）；`variant-benign` → benign/info/0.82（25.0s / 25,969 tokens）；23 个随机变体 token 扫描 188 个静态文件/代码文件命中 0 |
| R4 | HUMAN_REVIEW_REQUIRED → 人工复核 **PASS**（报告 §3） | 自动检查 12/12；复核人 测试·细筛；复核时间 `2026-12-16T12:20:00Z`；3 个 live 研判 reasoning 证据链齐全、无编造、限制说明完整 |
| R5 | PASS | 三场景 `model_meta` 一致（adapter/provider=`openai-compatible`、model=`auto/deepseek-v4.1-flash`、prompt=`triage-v1`、tools=`tools-c8cd332b6b919177`）；配置快照摘要 + `config_generation=1`；`llm_request` 含 request_hash/版本/耗时；9–12 次工具轨迹/案；告警→研判→证据可回溯 |

> **版本提示**：N11 报告的 live run 采集于 N14 合入前（`tools_version=tools-c8cd332b6b919177`）；N14 将 `execute` 实现纳入指纹后当前 `tools_version=tools-57a80e279b52716e`，且 N14 已同步刷新全部 offline cassette/verdict fixtures。正式发布/演示前，请用当前构建重新执行 `pnpm test:reasoning --report live-report.json` 并针对新 run/analysis id 更新 R4 人工复核记录，保证 R5 版本追溯与当前构建一致；无端点时按 SKIP 记录。

判定语义：`overallStatus` 为 `FAIL`（任一场景失败）、`PASS_AUTOMATED_HUMAN_REVIEW_REQUIRED`（自动场景通过但 R4 仍需人工签署）、`SKIP`（无端点）或 `PASS`。R4 的 `HUMAN_REVIEW_REQUIRED` 是**必须人工签署**的状态，不得把它当作已通过。

## 3. R1–R5 判定标准

### R1 攻击命中

- `attack.trace` 产出 `analysis_origin=ai`、`ai_generated=true`、`degraded_reason=null`。
- `verdict=malicious`、`severity ∈ {high, critical}`、`confidence ≥ 0.8`。
- `evidence_refs` 全部真实存在且覆盖 `process.exec`、`file.access`、`net.connect`；`reasoning` 可读、引用证据、无编造/无文件内容/凭据。
- `alerts list --origin ai` 生成告警（默认 notify）；`model_meta.model=auto/deepseek-v4.1-flash`、`prompt_version`/`tools_version` 非空。

### R2 干净无误报

- `clean.trace`：0 Case / `triage.ai=0` / 0 告警 / 0 响应动作（或若 Case 存在则 `verdict=benign` 且不告警）；无 `degraded_fallback`。

### R3 留出变体泛化

- 变体由 `tests/live/lib/variants.ts` 在**运行时**生成：随机进程名/路径/用户名/hash/trace id + RFC 5737 TEST-NET 地址（`203.0.113.0/24`）；只存在于内存/临时目录，不写入 prompts/rules/fixtures；`--seed` 可固定以复现。
- `variant-attack`（可写目录随机可执行路径 + 敏感凭据路径读 + 基线外 TEST-NET 外联）→ AI 判 `malicious`（高置信），证据引用变体 trace 的真实事件（非夹具事件）。
- `variant-benign`（外形相似：baseline 含相同随机 exe+sha/敏感读取路径/`/24` 目标，仅 `SIG_SENSITIVE_ACCESS` 触发候选 Case；上下文为正常备份/运维行为）→ AI 判 `benign`、无告警、`recommended_action=none`。
- 泄漏扫描：运行时随机 token（进程/路径/用户/哈希/IP/trace id）对静态仓库文件扫描命中 0（N11 报告：23 tokens × 188 files，命中 0）。
- 变体若未按预期研判，记 FAIL 并复核模型/变体设计；不得把变体样本写入提示词/规则/夹具“修到通过”。

### R4 结论质量人工复核

R4 是**人工复核**（自动检查通过不等于已完成）。用 `--report` 生成的报告查看 `r4_review_packet`（包含 reasoning 全文、证据链事件、存储事件元数据与自动检查），逐条核对后填写记录（N11 报告 §3 可作模板）：

```text
R4 复核记录
- 复核人 / 日期：
- 环境与版本：model=<model> prompt_version=<...> tools_version=<...> git=<sha> data_dir=<临时目录>
- run/analysis/alert/case id：
- 攻击链环节覆盖：
  [ ] 可写目录进程执行（process.exec）
  [ ] 敏感文件访问（file.access，仅元数据）
  [ ] 基线外外联（net.connect）
  [ ] 基线对比/上下文解释
- reasoning 是否引用实际存在的 evidence id：
- 是否存在无依据断言/编造引用/文件内容/凭据：
- 反证与局限性是否说明（仅元数据、未观察文件内容/载荷、未证明实际外传等）：
- 结论：PASS / NEEDS-FIX（问题与关闭条件）
```

**PASS 判定**：reasoning 中攻击链三阶段均可对应真实证据；无编造 id/无敏感内容/无越权建议；benign 结论有基线依据且不告警；severity/confidence 与证据相称。结论与 run/analysis id 绑定；模型/端点/提示词变化后需重新复核。

### R5 版本可追溯

检查报告 `r5/audit` 与 CLI 输出：

```bash
BIN="node packages/cli/dist/bin.js"
$BIN analyses list --data-dir <run-data-dir>
$BIN analyses show <analysis_id> --data-dir <run-data-dir>
$BIN alerts show <alert_id> --data-dir <run-data-dir>
$BIN status --json --data-dir <run-data-dir>
$BIN config events --data-dir <run-data-dir>
```

**PASS 判定**：

- 三场景 `analysis.model_meta` 记录 `adapter/provider/model/prompt_version/tools_version`，告警 `model_meta` 一致。
- `llm_steps` 含每次 `llm_request`（`request_hash`、prompt/tools 版本、耗时、usage）与工具调用轨迹（工具名/版本/状态/参数摘要/耗时），工具轨迹 9–12 次/案（N11 实测）。
- 配置快照摘要（策略 canonical sha256 前 16 位）与 `config_generation` 记录在报告 `policySnapshot` 与 `status.policy`/`config_events`；`verdict_hash`、`case_id`、`evidence_refs` 与告警/事件可相互回溯。
- 输出/报告/审计中不存在 API key；报告含 key 时 runner 拒绝落盘。

## 4. 报告、失败与 SKIP 规则

- 报告固定包含：环境（OS/Node/git sha）、端点配置摘要（不含 key）、每项状态/断言/耗时、R4 packet、R5 明细；N11 实测报告见 [reports/N11-acceptance-report.md](../reports/N11-acceptance-report.md)。
- **SKIP**：端点未启动/不可达/超时/认证失败/无模型端点 → 运行器为 R1–R5 输出显式 `SKIP`（退出 0，除非 `--require-live` 退出 1）并写明 `endpoint_unreachable:<code>` 等原因；报告必须保留 `STATUS: SKIP` 与原因，**不得**用 cassette/scripted 结果替代，**不得**记为 PASS。
- **FAIL**：任一实景场景（R1/R2/R3/R5）断言失败、出现 `degraded_fallback`（`ai_generated=false`）、端点返回非法输出耗尽修复重试、或 R4 人工复核不通过；修复端点/配置/提示词后重跑全部 R1–R5。
- 建议执行：`tests/live/run-reasoning --report live-report.json --require-live`（需要端点时强制失败而非 SKIP）；离线 CI 只跑无端点 SKIP 路径。
- 失败复现：固定 `--seed <hex>` 可复现 R3 变体，但模型响应可能随机；附 `--report` 报告、端点信息（不含 key）与 `model check` 输出。
