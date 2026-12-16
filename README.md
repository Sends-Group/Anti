# Antibody V1

> **LLM 智能体驱动的单机主机安全研判与响应助手**，基于 **Cordis**（TypeScript 插件框架）服务图实现。

Antibody 采集主机事件**元数据**（进程执行 / 文件访问 / 网络连接），用确定性注意力信号与事件时间窗构建候选 Case，由 **Triage Agent**（LLM + 固定只读工具集 + 单 OpenAI-compatible 模型端点）多轮取证并输出结构化 `verdict.v1`，再由确定性策略层按 `dry-run / notify（默认）/ block（显式确认）` 执行响应；人工反馈写入长期记忆并热生效。免疫系统只作产品隐喻，**不做逐项映射**。

- 当前实现进度：**N1–N14 均已合入 `main`**（PR #2–#13：N1–N10、N11 验收资产、N12 评审、N14 修复；本仓库文档对应 **N13 / SEND-27**）。
- **N12 评审（SEND-26）与 N14 返修（SEND-30）**：N12 首轮结论为不通过（H-1 凭据脱敏绕过、H-2 glob ReDoS、H-3 live 时间窗无水位 flush + M-1~M-9 中危项）；N14（PR #13）完成全部修复并由 N12 复审**通过**（H/M/L 项全部关闭，B-1/B-2/B-3 集成回归关闭；SEND-26 保持 `in_review` 待人工验收关闭）。
- 离线门禁：
  - `pnpm verify`（`tsc -b` + Vitest）在当前 `main` 通过 **33 个测试文件 / 283 个用例**，零外网、无真实 API key。
  - `pnpm test:offline`（`tests/e2e/run-offline`，离线 A1–A10 单命令）当前 `main` 通过 **10 PASS / 0 FAIL / 0 SKIP**（macOS 上 `A5.os-block` 子项显式 SKIP，Linux CI/容器全量覆盖；本机实测约 15.7s）。
  - `pnpm test:reasoning`（`tests/live/run-reasoning`，R1–R5 实时端点）无端点时显式 `5 SKIP`；N11 实测报告见 `reports/N11-acceptance-report.md`（R1/R2/R3/R5 PASS，R4 人工复核 PASS）。
- 安全默认：`mode=detect`、`response_mode=notify`、`block.enabled=false`、模型端点默认 localhost、固定 7 个只读工具；详见 [docs/security.md](docs/security.md)。
- **没有** 真实攻击样本、真实凭据或 API key 被写入仓库；所有演示为无害模拟 trace 与离线 cassette。

## 文档地图

| 文档 | 适用读者 | 内容 |
| --- | --- | --- |
| [docs/operations.md](docs/operations.md) | 运维 / 值班 | 部署、数据目录、单模型端点、profile 启停、learn→detect/基线、实时采集、配置热更新、响应档位与 block 确认、记忆反馈与撤销、降级/熔断/兜底、保留/备份/卸载回滚 |
| [docs/cli.md](docs/cli.md) | 使用者 / 自动化 | 全部 CLI 命令、参数、输出与退出码、环境变量、UDS 控制面 ops、错误码 |
| [docs/schemas.md](docs/schemas.md) | 开发者 / 评审 | 13 个 `antibody.*.v1` schema 的字段、枚举、不变量与版本策略（与 `schemas/` 一致） |
| [docs/runbook-a1-a10.md](docs/runbook-a1-a10.md) | 测试 / 验收 | 离线确定性层 A1–A10 的逐项复现命令、预期结果与自动化测试映射 |
| [docs/runbook-r1-r5.md](docs/runbook-r1-r5.md) | 验收 / 演示 | 推理有效性层 R1–R5：实时端点配置、留出变体、R4 人工复核、R5 版本追溯、无端点显式 SKIP |
| [docs/security.md](docs/security.md) | 全员 / 评审 | 安全默认、block 护栏、提示注入边界、隐私红线、防投毒与审计要求 |
| [docs/faq.md](docs/faq.md) | 全员 | 常见报错码、降级判读、cassette 失配、UDS 与数据目录问题排查 |
| [docs/collector-linux.md](docs/collector-linux.md) | Linux 运维 / 开发 | Linux eBPF CO-RE sidecar：构建、权限能力、逐源降级原因、文件过滤、PID 命名空间实测（N10） |
| [docs/send2-index.md](docs/send2-index.md) | 全员 | SEND-2 结论索引（N1–N14 / PR / 交付文档 / 工作区 SSOT 互链） |
| [reports/N11-acceptance-report.md](reports/N11-acceptance-report.md) | 验收 / 测试 | N11 离线 A1–A10 与实时 R1–R5 实测报告（含 R4 人工复核与性能基线） |
| [profiles/README.md](profiles/README.md) | 开发者 | `live` / `replay` / `test` 三个 profile 的 seam 与证据层 |
| [schemas/CHANGELOG.md](schemas/CHANGELOG.md) | 开发者 | 契约版本策略、兼容规则与 v1 初始清单 |

工作区知识库 SSOT（Multica 文档）：

- 需求：[Antibody V1 需求分析：范围界定、数据来源与 MVP 验收草案](mention://doc/f6c8b20f-5312-4475-befa-f283a528598b)（v2 rev 2）
- 架构：[Antibody V1 架构设计：AI 驱动、Cordis 插件化与 MVP 契约](mention://doc/99f3c87b-4c40-47e5-8827-59a3a9f20053)（v2 rev 4）
- 开发指南：[Cordis 开发指南（Antibody 开发者版）：核心概念、插件开发、热加载与测试](mention://doc/136c9895-ffdb-4efc-93fd-ce8f615dcd5a)

## 定位与 AI 闭环

**AI 是主决策者**：正常路径告警必须来自 LLM 研判记录（`analysis_origin=ai`），可回溯 `analysis_id`、模型标识、`prompt_version`、`tools_version`、工具轨迹、证据引用与耗时/token。确定性基线/信号只作候选触发、AI 输入与工具，不替代 AI 给出最终告警结论。

| 阶段 | AI（LLM Agent）职责 | 确定性支撑 | 验收锚点 |
| --- | --- | --- | --- |
| 感知 | 情境化事件窗口与候选线索，必要时用工具扩大上下文 | 采集/归一化/脱敏、SQLite、基线 learn、注意力信号、Case 窗口与持久化队列 | A1、A2、A3 |
| 研判 | 多轮工具取证，推理威胁与反证，输出 `verdict.v1` | 固定只读 allowlist、工具流水线、证据真实性校验、预算/超时/重试、审计、非 AI 降级兜底 | A2、A3、A4、A9、R1–R5 |
| 响应 | 只建议动作（`notify`/`dry_run`/`block_process`/`needs_human`/`none`） | 策略仲裁、默认 notify、block 显式确认+阈值+护栏、回放默认模拟、兜底永不 block | A5 |
| 记忆 | 检索并引用既往误报/确认判例（`evidence_refs.kind=memory`） | 人工反馈事务、抑制闸门（零 LLM、不告警）、判例注入、热生效、重启持久、防投毒 | A6 |

三种研判来源（`analysis_origin`）：

- `ai`：正常 AI 研判（`ai_generated=true`，`model_meta` 必填），可生成告警、可建议 block。
- `degraded_fallback`：模型不可用/超时/非法输出重试后/预算耗尽/熔断时的**非 AI 兜底**（`ai_generated=false`、`degraded_reason` 必填、`model_meta=null`），**仅 notify、永不 block**。
- `memory_suppression`：人工误报抑制命中（`verdict=suppressed`、零 LLM 调用、不告警，研判记录引用 memory id）。

### Cordis 服务图与数据流

```text
trace/replay 或 Linux sidecar
  → ctx.sources      EventSource → Normalizer（schema/脱敏/路径归一/确定性 event_id）→ SQLite
                     → ctx.cases（进程关联表 / 4 类 SIG_* / 事件时间窗 / 基线 learn+热激活）→ 候选 Case（queued 持久化队列）
  → ctx.triage       prompt/collect waterfall → 有界 agent loop（ctx.llm + ctx.tools 固定只读 allowlist + ctx.memory 抑制闸门/判例）
  → verdict/created  analysis_origin = ai | degraded_fallback | memory_suppression
  → ctx.response     response/request 策略仲裁 → Alert(alert.v1) + DryRun/Notify/Simulated/OsExecutor（护栏/幂等/审计）
  → ctx.control      UDS 控制面（0700 目录 / 0600 socket）+ status.v1 + health.json + config reload
  → CLI/JSON/日志；feedback mark → ctx.memory → memory/updated 热生效
```

| Cordis 服务 | 包 | 职责摘要 |
| --- | --- | --- |
| `ctx.store` | `@antibody/store` | SQLite（`node:sqlite`，WAL）单写者、版本化 migrations、全部 v1 表、查询/导出底座 |
| `ctx.policy` | `@antibody/policy` | 策略快照（profile/seams/mode/response_mode/block/signals/llm/prompt/tools）、generation、原子热更新与 `config_events` 审计 |
| `ctx.sources` | `@antibody/source` | EventSource 注册、Normalizer、摄取与 triage 解耦、TraceWriter 录制、逐源健康、`source-linux` + `source-replay` |
| `ctx.cases` | `@antibody/cases` | 基线 learn/激活/持久化、4 类注意力信号、确定性 `case_id`、窗口聚合与上下文包、持久化队列 |
| `ctx.llm` | `@antibody/llm` | 单端点 OpenAI-compatible 适配器、cassette/scripted 同接口替身、`llm/pre-request` 出站脱敏、超时/重试/熔断/健康/计量 |
| `ctx.tools` | `@antibody/tools` | 固定 7 个只读工具的 allowlist、模型侧 schema、`tools_version`、pre/execute/post waterfall、调用审计入 `llm_steps` |
| `ctx.triage` | `@antibody/triage` | 队列 worker（默认并发 1）、prompt 组装、有界 agent loop、verdict 校验+修复重试一次、降级兜底、全量审计 |
| `ctx.memory` | `@antibody/memory` | memory_items、`feedback mark` 事务、抑制闸门、判例检索、`search_memory` 工具、仅人工写 active、撤销审计 |
| `ctx.response` | `@antibody/response` | 由研判生成 `alert.v1`、策略仲裁、4 类执行器、OsExecutor 护栏、幂等与 `response_actions` 审计 |
| `ctx.control` | `@antibody/control` | 常驻运行时、UDS `antibody.control.v1`、status/doctor 聚合、health.json 原子写、优雅停止、CLI 后端 |

类型化事件（TS 声明合并，固定分发模式）：`event/ingested`、`case/created`、`case/closed`（parallel）；`prompt/collect`、`llm/pre-request`、`tools/pre-execute`、`tools/execute`、`tools/post-execute`、`response/request`、`status/collect`（waterfall）；`llm/post-response`、`verdict/created`、`feedback/recorded`（parallel）；`response/executed`、`memory/updated`、`policy/updated`、`agent/ready`、`agent/stopping`（emit）。所有注册经 `ctx.effect()`/`ctx.on()` 安装并返回 disposer，卸载/重载逆序撤销无残留。

### Profile：同一插件图，只换能力 seam

| Profile | `seams.source` | `seams.llm_adapter` | `seams.response_executor` | 用途 |
| --- | --- | --- | --- | --- |
| `live` | `live`（Linux collector sidecar；不可用显式降级） | `openai-compatible`（单端点，默认 localhost） | `os`（仍受策略/护栏约束；默认 `notify`） | 生产常驻、R1–R5 演示 |
| `replay` | `replay`（trace 文件） | 默认 `cassette`；显式 `llm.endpoint_confirmed=true` 才可用真实端点 | 默认 `simulated`；`replay.actions=os` / `--replay-actions=os` 才用 `OsExecutor`（仍全护栏） | 离线 A1–A10、CI、复现 |
| `test` | `fake`（testkit） | `scripted` 或 `cassette` | `simulated` 或 `dry-run` | 单测/集成（每测独立 Context） |

## V1 做什么 / 不做什么

**做什么**

- 主机侧 P0 事件采集：`process.exec`、`file.access`（仅路径/操作/flags 元数据）、`net.connect`（仅端点元数据）；离线 trace 回放与 `--record` 录制同接口；Linux 实时采集用 Node 管理的原生 eBPF sidecar。
- 归一化/脱敏/确定性 ID、SQLite 持久化、learn 基线、4 类确定性注意力信号（`SIG_WRITABLE_EXEC`、`SIG_SENSITIVE_ACCESS`、`SIG_NONBASELINE_EGRESS`、`SIG_BASELINE_DEVIATION`）、候选 Case 构建。
- 单 OpenAI-compatible 端点 + 固定只读工具 + 有界 agent loop + 结构化 verdict 校验 + 证据真实性校验 + 非 AI 降级兜底 + 全量审计。
- 三档响应 `dry-run / notify（默认）/ block（显式确认）` 与 OsExecutor 护栏；记忆/反馈闭环；提示词/策略/工具配置热更新；CLI+JSON+健康/降级。
- 离线确定性 A1–A10（测试替身，零外网/无真实 key，CI 门禁）与实时推理有效性 R1–R5（真实端点，可显式 SKIP 不冒充）。

**不做什么**

- 不做网络侧流量分析 / IDS / IPS / 包内容检查 / TLS 解密；不做代码供应链扫描（SCA、密钥扫描、依赖漏洞、CI 集成）。
- 不做多机管理、控制台 / SaaS、集群、跨主机关联、Windows；不做内核模块、内存取证、rootkit 对抗。
- 不做自动修复 / 文件回滚 / 主机网络隔离；不做无人值守跨系统高危动作。
- 不做在线训练 / 微调模型权重、自研模型、多模型路由 / 评测 / 计费；不做商业威胁情报云 / 云端规则分发。
- **不采集或外发文件内容、凭据明文、环境变量值、按键/截屏**；只采元数据。
- 不做纯规则/统计作为最终判定；不做逐项免疫组件映射或以其作为验收依据；不承诺 100% 检出或法律/取证级证据。
- V1 仅 CLI + JSON；不做 Web 控制台、Webhook/邮件/外网推送（`notify` = 告警落库 + JSON 日志 + CLI 查询/导出）。

## 快速开始（离线复现闭环）

前置：Node.js ≥ 22（CI 使用 Node 24；当前仓库在 Node 26 亦通过）、pnpm 10.32.1。**全程不需要外网，也不需要真实 API key。**

```bash
pnpm install --frozen-lockfile --offline   # 如本地无 pnpm store 缓存，去掉 --offline 先安装一次
pnpm verify                                # tsc -b + vitest：33 个测试文件 / 283 用例
pnpm test:offline                          # 离线 A1–A10 单命令验收（零外网/无真实 key；约 16s）
```

> 提示：Unix domain socket 路径有长度上限（macOS 约 104 字节）。`--data-dir` 请使用短路径（如 `$HOME/.local/share/antibody-demo`），不要放在很深的构建目录下，否则 UDS 连接可能报 `E_INTERNAL`。

使用仓库自带无害夹具 `fixtures/traces/clean.trace.ndjson`（正常负载）与 `fixtures/traces/attack.trace.ndjson`（可写目录执行 + 读敏感路径 + 基线外外联），配合离线 cassette `fixtures/cassettes/attack-chain.cassette.json`：

```bash
BIN="node packages/cli/dist/bin.js"
D="$HOME/.local/share/antibody-demo"
rm -rf "$D"

# 1) learn：从 clean trace 学习基线并激活（ingest 事件，不建 Case）
$BIN baseline learn --from-trace fixtures/traces/clean.trace.ndjson --data-dir "$D"

# 2) clean 回放（detect）：无信号、0 Case、0 告警
$BIN replay fixtures/traces/clean.trace.ndjson --data-dir "$D" \
  --cassette fixtures/cassettes/attack-chain.cassette.json --drain

# 3) attack 回放（detect + drain）：生成 1 个确定性 Case → TriageAgent 工具取证 → AI malicious/high 研判 → 默认 notify 告警
$BIN replay fixtures/traces/attack.trace.ndjson --data-dir "$D" \
  --cassette fixtures/cassettes/attack-chain.cassette.json --drain

# 4) 查看告警、研判/证据/工具轨迹/响应动作
$BIN alerts list --data-dir "$D"
$BIN alerts show al_876c90b4ef564b34 --data-dir "$D"

# 5) 人工误报反馈：写 suppression + precedent，热生效（零 LLM）
$BIN feedback mark al_876c90b4ef564b34 --verdict false_positive \
  --note "known admin task" --data-dir "$D"

# 6) 同 trace 复放：不新增告警，生成引用记忆的 memory_suppression 研判（AI 调用 0）
$BIN replay fixtures/traces/attack.trace.ndjson --data-dir "$D" \
  --cassette fixtures/cassettes/attack-chain.cassette.json --drain

# 7) 审计与健康
$BIN memory list --data-dir "$D" --active
$BIN doctor --data-dir "$D" --strict   # 健康时退出 0；degraded 时退出 2
```

预期关键值（夹具确定性，已实测）：

| 步骤 | 预期 |
| --- | --- |
| `baseline learn` | `baseline_id=bl_9fdf1d6641cdd383`，`generation=1`，`active=true`，`cases_created=0` |
| clean detect | `events_seen=4`，`cases_created=0`，`alerts_generated=0` |
| attack detect | `cases_created=1`，`case_ids=["case_2319a88aef29fa00"]`，`triage.processed=1`、`ai=1` |
| AI 研判 | `verdict=malicious`、`severity=high`、`confidence=0.86`、`recommended_action=block_process`，`evidence_refs` 覆盖 `process.exec`/`file.access`/`net.connect` 且真实存在 |
| 告警 | `alert_id=al_876c90b4ef564b34`，`analysis_origin=ai`，`response={configured_mode:notify, action:notify, status:notified, executor:notify}` |
| `feedback mark false_positive` | `alert_status=false_positive`，生成 `suppression` + `precedent`（`generation=1`），`feedback_id=fb_c656e10693ef8be6` |
| 复放 attack | `triage.memory_suppression=1`、`verdict=suppressed`、`recommended_action=none`、`model_meta=null`、`alerts_generated=0`，Case `status=suppressed` 且 `suppressed_by=mem_...` |
| `memory revoke` | `active=false`、`generation` 递增（2），行保留可审计 |

完整 A1–A10 逐项复现见 [docs/runbook-a1-a10.md](docs/runbook-a1-a10.md)；R1–R5 见 [docs/runbook-r1-r5.md](docs/runbook-r1-r5.md)。

## 模型接入（单端点）与 R1–R5

- V1 仅支持配置**一个** OpenAI-compatible Chat Completions 端点：`llm.base_url`、`llm.model`、`llm.api_key_env`、`timeout_ms`、`max_steps`、`max_tool_rounds`、`token_budget`、`case_deadline_ms`、`retries`、`tool_mode(native|prompt-json)`。不做多模型路由/自动切换。
- 默认本地优先：`base_url=http://127.0.0.1:11434/v1`、`model=antibody-triage`、`api_key_env=ANTIBODY_LLM_API_KEY`。**非 localhost 端点必须显式 `llm.endpoint_confirmed=true`**，否则 `E_ENDPOINT_INVALID`。
- **本项目演示端点（用户于 SEND-2 确认）**：`baseUrl=http://127.0.0.1:3425/v1`（本机 OpenAI-compatible 网关），`model=auto/deepseek-v4.1-flash`。API key **只**通过环境变量 `ANTIBODY_LLM_API_KEY` 注入（本地演示取值见 SEND-2 评论，**不写入仓库/配置明文/日志/审计/cassette**）。
- 离线确定性 A1–A10 用同接口测试替身：`cassette`（按 `(case_id, step)` + `request_hash` + `prompt_version`/`tools_version`/`model` 校验，缺条目 `E_CASSETTE_MISS` / 失配 `E_CASSETTE_MISMATCH`，不联网）与 `scripted`（单测）；**cassette 结果不能冒充 R1–R5**。
- R1–R5 用实时端点单独执行；无端点/不可达时报告显式 `SKIP`（退出 0，`--require-live` 时退出 1）并记录原因与命令输出，不得记为 PASS。运行器：

```bash
# 使用默认演示端点（http://127.0.0.1:3425/v1 + auto/deepseek-v4.1-flash），key 仅从 ANTIBODY_LLM_API_KEY 读取
ANTIBODY_LLM_API_KEY="<key>" pnpm test:reasoning --report ./live-report.json

# 无端点环境验证 SKIP 诚实性（exit 0；加 --require-live 则 exit 1）
pnpm test:reasoning --base-url http://127.0.0.1:9/v1
```

  N11 交付的自动运行器与实测报告见 `tests/live/run-reasoning`、`reports/N11-acceptance-report.md`；R4 仍需人工复核签署（runner 输出 `HUMAN_REVIEW_REQUIRED` 不等于完成）。注意：报告中 live run 采集于 2026-12-16T12:13Z（N14 之前，`tools_version=tools-c8cd332b6b919177`）；N14 将 `tools_version` 更新为 `tools-57a80e279b52716e`，发布前建议用当前构建重跑一次 R1–R5 以保留当前版本溯源与 R4 复核记录。详见 [docs/runbook-r1-r5.md](docs/runbook-r1-r5.md)。

## 部署（Node LTS + 离线 tarball）

- 运行时要求：Node.js ≥ 22（CI 使用 24）；Linux x86_64 为验收基线；macOS 可用于开发/回放（live 采集逐源 `unavailable` 降级，不影响 replay/test/CLI）。
- 仓库当前未提供一键打包脚本；以下是**已验证**的离线部署方式（在 `main`（含 N14）实测约 27 MB tarball 可在解压目录直接运行）：

```bash
# 在有依赖缓存/联网的构建机
pnpm install --frozen-lockfile
pnpm verify
tar --exclude=.git -czf antibody-v1-node.tar.gz .   # 含构建产物 dist/、node_modules/、schemas/、prompts/、fixtures/

# 目标离线主机（Node >= 22；无需 pnpm、无需外网）
mkdir -p /opt/antibody && tar -xzf antibody-v1-node.tar.gz -C /opt/antibody
node /opt/antibody/packages/cli/dist/bin.js --version
node /opt/antibody/packages/cli/dist/bin.js replay /opt/antibody/fixtures/traces/attack.trace.ndjson --ephemeral
```

- 需在目标 Linux 上启用真实采集时，额外按目标内核架构构建并安装 sidecar `antibody-collector-linux`（`native/collector-linux/Makefile`，需要内核 ≥ 5.8 + BTF + `CAP_BPF`/`CAP_PERFMON`）；详见 [docs/collector-linux.md](docs/collector-linux.md) 与 [docs/operations.md](docs/operations.md)。
- systemd 示例、数据目录布局、升级/回滚与 `config reload` 运维流程见 [docs/operations.md](docs/operations.md)。

## 安全默认与隐私红线（速览）

| 项 | 默认/约束 |
| --- | --- |
| 运行模式 | `mode=detect`；`learn` 只摄取/学习、不建 Case |
| 响应档位 | `response_mode=notify`（默认，无系统副作用）；`dry-run` 只预演；`block` 必须显式确认（`response_mode=block` + `block.enabled=true` + `block.confirmed=true`，CLI 需 `--confirm` / `--confirm-block`） |
| block 仲裁条件 | 仅 `analysis_origin=ai` + verdict `suspicious`/`malicious` + `recommended_action=block_process` + `severity≥block.min_severity(high)` + `confidence≥block.min_confidence(0.8)` + 目标是 Case subject；`degraded_fallback` 永不 block |
| OsExecutor 护栏 | 精确匹配 `/proc/<pid>/stat` starttime 与 `subject.start_time_ticks`；拒绝 `pid≤1`、Agent 自身/父进程、内核线程、`protected_exes`/基线保护进程、非 subject；幂等 `idempotency_key=alert_id`；`SIGTERM→500ms→SIGKILL`；结果审计落库 |
| 回放执行器 | 默认 `simulated`；仅 `--replay-actions=os` + `--response-mode block --confirm-block` 才调用真实 OsExecutor（仍全护栏） |
| 模型端点 | 单端点；默认 localhost；外部端点必须 `llm.endpoint_confirmed=true`；API key 仅环境变量，绝不入日志/审计/DB/cassette |
| 工具权限 | 固定 7 个只读 allowlist；模型不能增删/改写工具；配置未知工具名 `E_CONFIG_INVALID`；事件字段按不可信数据进入上下文 |
| 隐私红线 | 只采元数据；不采文件内容、凭据明文、环境变量值、按键/截屏；敏感 flag 值与敏感 `KEY=VALUE` 在 Normalizer 与 `llm/pre-request` 双层脱敏为 `***`；告警只引用事件/记忆 ID + 元数据 |
| 记忆防投毒 | 仅本地人工反馈（CLI/UDS）可写 active 记忆；模型/事件/工具不能写；撤销保留行并递增 generation；人工备注入库前脱敏 |
| 降级标注 | `degraded_fallback` 与 `memory_suppression` 均 `ai_generated=false`；`degraded_fallback` `model_meta=null`、`recommended_action=notify` |

完整清单与审计要求见 [docs/security.md](docs/security.md)。

## 仓库结构

```text
packages/          Cordis 服务与核心契约（core/store/policy/source/cases/llm/tools/triage/memory/response/control/cli/testkit）
schemas/           13 个 antibody.*.v1 JSON Schema（draft 2020-12）+ CHANGELOG.md
prompts/           版本化系统提示模板（triage-v1.md，无夹具样本字符串）
fixtures/          traces / baselines / cases / verdicts / alerts / status / memory / cassettes / configs / control / collector
profiles/          live / replay / test profile seam 说明
docs/              运维手册、CLI/schema 参考、A/R runbook、FAQ、安全与 SEND-2 索引
native/collector-linux/  Linux eBPF CO-RE sidecar 源码与 Makefile（N10）
tests/             跨包契约/泄露扫描/原生 helper 测试
.github/workflows/ 离线 CI（install + build + test，零外网、无 API key）
```

## 测试与 CI

```bash
pnpm verify                      # 等价于 pnpm build && pnpm test（当前 33 文件 / 283 用例）
pnpm test:offline                # A1–A10 离线单命令验收（10 PASS / 0 FAIL / 0 SKIP）
pnpm test:reasoning              # R1–R5 实时推理验收（默认本机端点；无端点显式 SKIP）
pnpm test:offline --only A2 --report /tmp/a2-report.json
pnpm test:offline --report /tmp/offline-report.json
pnpm test:reasoning --report /tmp/live-report.json --require-live
pnpm vitest run packages/triage/test/triage.test.ts
pnpm vitest run packages/response/test/response.test.ts
pnpm vitest run tests/prompt-leakage.test.ts tests/schemas.test.ts
```

- 所有离线测试不依赖外网、不读取真实 API key；模型与网络 seam 均为测试替身/loopback mock；`run-offline` 用预加载网络守卫拦截全部 fetch/http/net/dns 并断言主流程 0 次外连尝试。
- CI：`.github/workflows/ci.yml` 在 Ubuntu runner 跑 `pnpm install --frozen-lockfile`、`pnpm build`、`pnpm test`、`tests/e2e/run-offline`、`tests/live/run-reasoning`（无端点显式 SKIP）、报告 artifact 上传与 CLI smoke。
- Linux 特权采集相关测试在无权限环境自动降级/跳过；native helper 构建测试见 `tests/native-collector.test.ts`。
- 运行器与报告：`tests/e2e/run-offline`（`--only A1,A2` / `--report <file>`）、`tests/live/run-reasoning`（`--base-url` / `--model` / `--report` / `--seed` / `--timeout-ms` / `--require-live`）；报告与性能实测见 [reports/N11-acceptance-report.md](reports/N11-acceptance-report.md)。

## SEND-2 结论索引

完整的子 issue 索引、交付证据与工作区文档互链见 [docs/send2-index.md](docs/send2-index.md)。

- 方向结论：**AI 驱动 + Cordis 插件化**（用户于 SEND-2 纠偏）；免疫系统只作隐喻；原 Rust 方案与 S1–S11 作废。
- 实现拆分 N1–N14：N1–N10 实现、N11 验收资产、N12 评审、N14 安全返修均已合入 `main`；N13 为本次文档交付。验收编号严格使用需求 v2 的 **A1–A10（离线确定性）+ R1–R5（推理有效性）**。

## 已知限制与待确认

- **N14 修复已合入**：H-1（凭据脱敏覆盖 query/header/`--url`/任意前缀 `KEY=VALUE`/敏感数组对象与 Normalizer 全元数据）、H-2（glob 有界 DP + 复杂度上限 + 缓存上限 + 工具超时预算）、H-3（live 事件时间水位 + 墙钟保底 flush + actorWindows 2048 上限与丢弃计数）、M-1~M-9 与 L-1~L-6/L-8 均已修复并有回归测试（当前 283 用例）。N12 复审通过；N13 文档已按修复后行为更新。
- **live R1–R5 需在最终构建上复跑**：`reports/N11-acceptance-report.md` 的 live 结果采集于 N14 合入前（`tools_version=tools-c8cd332b6b919177`）；当前 `main` 的 `tools_version=tools-57a80e279b52716e`，发布/演示前请用当前构建重跑 `pnpm test:reasoning --report live-report.json` 并更新 R4 人工复核记录（无端点时显式 SKIP）。
- **N12 复审遗留非阻断建议**（列入后续 backlog）：内置工具 `execute` 使用 `builtin-v1` 稳定指纹（后续改内置实现需手工 bump `version`）；受信同步 post-hook 仍受事件循环限制；极端边界下 `scan_truncated` 无匹配时 `has_more=true` 且 `next_cursor=null`；N11 runner 的 A8 断言尚未覆盖 `?api_key=`/`Authorization`/`curl -H` 形式（产品单测已覆盖）。
- **cassette 刷新**：当前 CLI 未暴露录制开关；刷新需要通过 `@antibody/llm` 的 `CassetteRecorder`/`ctx.llm.startCassetteRecording` 编程接口对接已确认端点重录（步骤见 [docs/operations.md](docs/operations.md)），不能手工伪造 `request_hash`。
- **事件保留**：`Store.pruneEvents` 已提供 API（`olderThan` / `keepLatest`），但尚无 CLI/自动保留策略；当前以备份/人工清理 data-dir 为主。
- **离线打包**：无一键脚本，采用上方已验证的 tar 目录打包；如需产物化安装器可作为后续工程项。
- **数据目录路径**：UDS 受 Unix socket 路径长度限制；请使用短路径（默认 `~/.local/share/antibody` 即可）。
- **运行环境**：离线验收与性能基线在 macOS arm64（Apple M4 / Node v26.4.0）实测，Linux Ubuntu CI 复核（离线单场景 699ms、Case 构建 1.311ms、RSS 92.4MB、空闲 CPU 0%）；Linux 实时采集已在 N10 容器实测（见 `docs/collector-linux.md`），真实 eBPF 特权采集仍建议在目标 Linux 环境复跑。
