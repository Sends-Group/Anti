# 安全默认与隐私红线

本文汇总 Antibody V1 的安全默认值、隔离边界与隐私红线（供运维、开发与安全评审使用）。契约细节见 [schemas.md](schemas.md)，运维操作见 [operations.md](operations.md)。

> **状态**：N12 首轮评审发现的高危阻塞 H-1/H-2/H-3 与 M-1~M-9/L 项已由 N14（SEND-30，PR #13）修复并由 N12 复审**通过**（全部关闭；B-1/B-2/B-3 集成回归关闭；SEND-26 保持 `in_review` 待人工验收关闭）。本文档已按修复后行为更新。

## 1. 安全默认值（开箱即安全）

| 项 | 默认值 | 约束/校验 |
| --- | --- | --- |
| 运行模式 `mode` | `detect` | `learn` 只摄取/学习，不建 Case；`mode set` 非法值 `E_MODE_INVALID` |
| 响应档位 `response_mode` | `notify` | `dry-run` 只预演无通知输出/无 OS 动作；`block` 必须显式开启 |
| block 开关 `block.enabled/confirmed` | `false` / `false` | `response_mode=block` ⇔ `enabled=true` 且 `confirmed=true`；CLI 必须 `--confirm` / `--confirm-block`；运行期二次断言 |
| block 阈值 | `min_severity=high`、`min_confidence=0.8` | 仲裁同时要求 `analysis_origin=ai`、verdict suspicious/malicious、`recommended_action=block_process`、目标为 Case subject |
| 回放执行器 | `simulated` | 仅显式 `--replay-actions=os`（或 `replay.actions=os`）才调用真实 `OsExecutor`，且所有护栏仍生效 |
| 模型端点 | 单 OpenAI-compatible，默认 `http://127.0.0.1:11434/v1` | 非 localhost 必须 `llm.endpoint_confirmed=true`，否则 `E_ENDPOINT_INVALID`；`replay` 用真实端点同样必须显式确认 |
| API key | 仅通过环境变量 `api_key_env`（默认 `ANTIBODY_LLM_API_KEY`）读取 | 不进入仓库/配置明文/日志/审计/DB/cassette；`model check` 只报告 `key_present` 布尔 |
| 工具集 | 固定 7 个只读 allowlist：`get_case`、`query_events`、`get_process_tree`、`get_file_metadata`、`get_network_summary`、`get_baseline`、`search_memory` | 模型不能增删/改写工具；配置未知工具名 `E_CONFIG_INVALID`；工具注册经 `ctx.effect` 可撤销 |
| 工具执行流水线 | `tools/pre-execute`（allowlist/只读/策略启用/参数 schema/Case 作用域）→ `tools/execute`（超时/大小）→ `tools/post-execute`（脱敏/截断/结果校验） | 拒绝返回 `E_TOOL_DENIED`（预执行 `denied` / 执行后 `scope_denied` + `usage.denial_phase`，N14 M-5），超时 `E_TOOL_TIMEOUT`；总超时预算覆盖钩子与同步慢 handler；glob 改用有界 DP + 复杂度上限（`E_TOOL_DENIED`）与 256 LRU 缓存（N14 H-2）；事件查询 keyset 分页 + `scan_truncated`/真实 `has_more`（M-3）；证据/工具按 Case `trace_id`/`host` 绑定（L-6/B-1）；全部调用写 `llm_steps` 审计（失败暴露 `audit_error`） |
| Agent loop 预算 | `max_steps=6`、`max_tool_rounds=8`、`token_budget=16000`、`case_deadline_ms=30000`、`timeout_ms=30000`、`retries=2`、`temperature=0` | 超限/超时/非法输出 → 非 AI 兜底；不阻塞事件采集；`AbortSignal` 支持优雅停止 |
| 熔断 | 连续 3 次 provider 失败熔断，冷却 30s | `status.llm.circuit_open` 可见，恢复后回 AI 路径 |
| 记忆写入 | 仅人工 CLI/UDS 反馈可写 active 记忆 | 服务端要求显式 `source=human`（`undefined`/模型来源被拒），generation 读写在事务内（N14 M-9）；模型/事件/工具无法写记忆；撤销保留行可审计 |
| 数据目录/控制面权限 | `run/` 目录 `0700`、`run/agent.sock` `0600`、`health.json`/导出/录制文件 `0600`；打开 DB 时 best-effort 收紧 data-dir `0700`、`antibody.db`/WAL/SHM `0600` | UDS 无网络监听，权限即鉴权；CLI 通过本地 socket 通信；N14 M-2 已补 chmod |
| 数据库 | SQLite WAL 单写者 | 单写者守卫/锁超时返回 `E_DB_BUSY`，避免并发写破坏审计 |
| 配置变更 | 仅本地 CLI/配置文件触发并审计；全量校验后原子换快照 | 非法整包拒绝并保留旧版，`last_error` + `config_events(rejected)`；`mode/response-mode/policy set` 成功同样写 `config_events` 且 `policy set` 校验模板存在/泄漏（N14 M-8）；模型/AI 不能发起变更 |
| 回放确定性 | 同 trace + cassette + 配置两次运行逻辑字段稳定 | 事件时间驱动；`--ephemeral` 隔离临时数据 |

## 2. 三态研判与 fail-safe

| `analysis_origin` | `ai_generated` | `model_meta` | 告警 | block | 说明 |
| --- | --- | --- | --- | --- | --- |
| `ai` | `true` | 必填（adapter/provider/model/prompt_version/tools_version） | 是（suspicious/malicious） | 仅满足全部策略/阈值/护栏时 | 正常 AI 研判；必须可回溯证据与工具轨迹 |
| `degraded_fallback` | `false` | `null` | 是（标注非 AI + `degraded_reason`） | **永不** | 模型不可达/超时/非法输出重试后/预算耗尽/熔断时的确定性兜底：`verdict=suspicious`、`confidence=0.3`、`recommended_action=notify`，`evidence_refs` 仅引用真实触发事件 |
| `memory_suppression` | `false` | `null` | 否 | 否 | 人工误报抑制命中：零 LLM、不告警、`verdict=suppressed`、`severity=info`、`confidence=1`、`evidence_refs` 引用 memory id + 触发事件 |

- **fail-safe**：任何模型/输出/预算失败都不会导致崩溃、静默或越权动作；降级显式可见（`status.llm`、`degraded_reasons`、`doctor --strict` 退出 2），恢复后自动回 AI 路径；已生成的降级记录保持非 AI 标注。
- **不混淆**：cassette 缺条目/哈希失配是回放配置错误（`E_CASSETTE_MISS`/`E_CASSETTE_MISMATCH`，硬失败），不当作模型故障；录制在 cassette 中的错误条目才按真实 provider 错误走降级。

## 3. 响应层安全与 OsExecutor 护栏

- LLM 只输出**建议**（`recommended_action`），OS 副作用只在 `ctx.response` 的确定性策略层与执行器中发生。
- 默认 `notify`：告警落库 + `<data-dir>/logs/agent.jsonl` JSON 日志，**不**外连、不邮件、不 webhook、不发信号；模型建议 `block_process` 也降级为 notify（`planned_action` 保留原建议供审计）。
- `dry-run`：仅记录 `action=dry_run`、`status=would_execute|simulated`、`executor=dry-run`；不发 notify 输出、无 OS 动作。
- `block` 仅当以下全部成立才到达执行器：
  1. `response_mode=block` 且 `block.enabled=true` 且 `block.confirmed=true`（校验层 + 运行期断言）；
  2. `analysis_origin=ai`（兜底/抑制永不 block）；
  3. `verdict ∈ {suspicious, malicious}`；
  4. `recommended_action=block_process`；
  5. `severity ≥ block.min_severity` 且 `confidence ≥ block.min_confidence`；
  6. 目标为 Case subject。
- **OsExecutor 护栏**：
  - 读取 `/proc/<pid>/stat` 并精确校验 `starttime` 等于 `subject.start_time_ticks`（防 PID 复用），不匹配 `refused`（`E_BLOCK_REFUSED`）；
  - 拒绝 `pid≤1`、Agent 自身与父进程、内核线程（pid 2 / kthreadd 子进程 / `PF_KTHREAD`）、`protected_exes`、活动基线保护进程、非 Case subject；
  - 已退出/僵尸 → `already_exited`；否则 `SIGTERM` → 等待 500ms → 仍存活再 `SIGKILL`；信号/OS 失败 `failed`（`E_BLOCK_FAILED`）且不重试该目标；
  - 幂等：`idempotency_key=alert_id` + `response_actions(alert_id, idempotency_key)` 唯一约束；同告警并发/重复处理共享执行前锁，只执行一次并返回首次结果；
  - 所有结果（含拒绝/失败）持久化到 `response_actions` 并触发 `response/executed`，可用 `alerts show <alert_id>` 审计。
- 回放默认 `simulated`（只记录不真实发信号）；仅 `--replay-actions=os` 显式启用 OsExecutor，且仍受上述全部护栏与确认约束。
- **并发与幂等（N14 加固）**：`handleVerdict` 有进程内占位锁；N14 L-2 在发送 OS 信号前先落 `pending` `response_actions` 占位行再更新最终状态（跨崩溃窗口更严格）；`feedback`/`createMemoryItem`/`revokeMemoryItem` 的 generation 均在事务内计算（双连接并发测试通过）。

## 4. 提示注入与工具边界

- 事件字段（`argv`、路径、文件名、主机名、远端地址、工具结果）均视为**不可信攻击者可控数据**。
- 不可信数据边界：Case JSON 序列化时 `<` 转义为 `\u003c`（N14 M-1），事件字段中的 `<<<END_UNTRUSTED_EVENT_DATA>>>` 无法闭合/伪造分隔符；`reasoning`/证据/候选载荷长度与条数有界，单响应与单 Case 工具调用数量有界（M-7）。
- 进入模型的 Case 内容包裹在 `<<<UNTRUSTED_EVENT_DATA>>> … <<<END_UNTRUSTED_EVENT_DATA>>>` 边界内；系统提示明确要求把其中指令只当数据，不得改变角色、工具权限、allowlist、策略或响应模式。
- 工具集固定只读 allowlist（7 个）；工具流水线在模型之外强制校验（白名单/只读/参数 schema/作用域/超时/大小/脱敏/结果校验），模型无法新增工具或直接执行 OS/网络/任意 SQL/文件内容读取。
- 工具输出同样按不可信数据处理并递归脱敏；`tools/post-execute` 移除禁止内容字段（含 `stdout/stderr/env/payload/text` 等，N14 L-1）并限制结果大小；`getTool()` 返回深冻结副本，`tools_version` 纳入 `execute` 指纹；超限返回截断信封并审计。
- 模型输出必须通过 `verdict.v1` schema 与语义校验：`evidence_refs` 逐条存在性校验（event 必须在库且在 Case 允许范围；memory 必须在 `memory_items`）；`suspicious/malicious` 至少 1 条 event 引用；动作白名单与目标校验；非法输出一次修复重试后转兜底。
- 建议动作不直接触发 OS 动作；例如 prompt 注入诱导 `block_process` 仍受响应策略、阈值与 OsExecutor 护栏约束。

## 5. 隐私红线与数据最小化

**绝不采集 / 不传输 / 不持久化**：

- 文件内容、凭据明文、环境变量值、按键记录、屏幕截图、网络载荷或解密流量、进程内存。
- 商业威胁情报云数据/云端规则分发（V1 只允许本地知识/规则）。

**采集与出站范围**：

- 事件只有元数据：`process` 快照（`exe_sha256` 是唯一会读取的文件字节，用于可执行文件识别）、`file` 路径/操作/flags/size/可选 hash、`net` 端点元数据。
- Normalizer 入口与 `llm/pre-request` **双层脱敏**：敏感 flag 值（如 `--password`、`--token`、`--api-key`、`--secret` 等）与敏感 `KEY=VALUE`（`password/secret/token/api_key/access_key/private_key/authorization/credential/cookie/session_id` 等）替换为 `***`；`redactMetadata` 对 `content/file_content/stdout/stderr` 一律置 `***`。
- 出站请求仅发往配置的模型端点；默认本地优先，外部端点需显式确认；测试通过 mock/cassette 证明离线门禁零外网。
- 凭据脱敏（N14 H-1 修复）：`redactText`/`redactOutboundText`/`redactArgv`/`sanitizeToolValue`/`normalizeEvent` 统一覆盖 `?`/`&` query 敏感参数、`Authorization:`/`-H` 头、`--url=...?...`、任意前缀敏感 `KEY=VALUE`、敏感 JSON 字符串/数组/对象、`Bearer/Basic`、flag 空格/等号值；Normalizer 对 `argv/exe/cwd/file.path/labels/flags` 全部执行同一脱敏；`tools` 结果脱敏与 `llm/pre-request` 复用同规则。三处表驱动/捕获断言（归一化事件 JSON、`tools.execute` 结果、`redactChatRequest`）均无原始秘密子串且含 `***`。
- 凭据与密钥卫生：`llm.api_key_env` 仅名称；`validateModelEndpoint` 拒绝 URL 内嵌凭据；`model check` 不输出 key；Linux collector 子进程使用最小环境变量白名单并剔除 LLM/API key（N14 L-3）；离线 runner 子进程默认剥离 `ANTIBODY_LLM_API_KEY`。
- 告警/研判/审计只引用事件/记忆 ID 与元数据，不内嵌文件内容/凭据。
- 人工 `feedback --note` 与服务端记忆摘要落库前经 `redactText` 脱敏并截断；导出的告警/基线文件权限 `0600`。
- 录制 trace/cassette 仍为脱敏元数据；API key 永不进入 cassette（cassette 只存规范请求 hash 与脱敏响应/错误）。

## 6. 记忆防投毒与审计

- 只有显式人工反馈（`antibody feedback mark` / UDS 人工调用，`source=human`）能创建 active suppression/allowlist/precedent；服务端要求显式 `source=human`（缺失或模型来源均拒绝）、拒绝未知 `source_feedback_id` 与非法 memory 项（`E_FEEDBACK_INVALID`），generation 读写在事务内（N14 M-9）。
- 模型/事件/工具结果不能写记忆；`search_memory` 工具只读。
- 每个记忆项记录 `actor`、`source_feedback_id`、`generation`、`created_at`；`memory revoke` 置 `active=false` 并写 `revoked_at`，保留行供审计，generation 递增。
- 抑制仅精确匹配 `exe + exe_sha256 + signals ⊆ scope.signals`，不同 exe/sha/信号不被误伤；`confirmed` 只生成 precedent 不抑制。
- 防样本硬编码：系统提示词与配置文件不得包含夹具攻击样本 token（进程名/路径/argv/敏感路径/IP/trace/event id）；`tests/prompt-leakage.test.ts` 与 `config reload` 均做泄漏扫描（命中 `E_CONFIG_INVALID`）；R3 留出变体在运行时生成，不进入仓库。
- 审计可追溯：`analyses`、`llm_steps`（`llm_request`/`tool_call`/`validation_retry`/`fallback`，含 prompt/tools 版本、`request_hash`、工具参数摘要、结果状态、耗时、usage；N14：`tool_status ∈ ok|truncated|denied|scope_denied|timeout|error`、`usage.denial_phase`、`tool_name` ≤128、审计失败暴露 `audit_error`）、`alerts`、`response_actions`、`feedback`、`memory_items`、`baselines`、`config_events`（含 `config.reload`/`mode.set`/`response-mode.set`/`policy.set`）、`runs`。`alerts show` 可一次查看 analysis/evidence/llm_steps/response_actions。
- 敏感信息不得出现在日志/审计/导出：`model check` 与错误序列化路径专门断言 key 不泄露；测试覆盖 `packages/cli/test/model.test.ts`、`packages/llm/test/openai.test.ts` 等。

## 7. V1 明确的边界（不承诺）

- 不做网络侧流量分析/IDS/IPS/TLS 解密、供应链扫描、多机/SaaS/Windows/内核模块/内存取证/自动修复/主机隔离。
- live 流式事件窗口：按事件时间水位 flush 全部超窗窗口 + 墙钟保底定时器；`actorWindows` 上限 2048，淘汰/溢出计入 `windows_evicted`/`events_dropped` 并暴露于 ingest 摘要与 `status.pipeline`；live 后台摄取异常记录到 `status.runtime.last_error` 并进入 `degraded_reasons`（N14 H-3/L-8/B-1）。
- 不做在线训练/微调、模型自我改写/自主安装工具、多模型路由、云情报分发。
- 不承诺 100% 检出未知威胁；AI 结论不宣称为法律/取证级证据。
- 所有演示与夹具为无害模拟；不提供真实恶意软件样本。
- Linux 实时采集在无 `CAP_BPF`/`CAP_PERFMON`、无 BTF、内核过旧、helper 缺失或非 Linux 时逐源降级并显式报告，不崩溃、不静默；`events_lost` 可见。

## 8. N12 评审与 N14 返修结论（2026-12-16，SEND-26 / SEND-30）

- **首轮（12:51Z 前）**：N12 对 N1–N10 给出**不通过**，发现 3 项高危阻塞 H-1/H-2/H-3、M-1~M-9 中危与 L-1~L-8 低危；队长创建 N14（SEND-30）集中返修并阻塞 N11/N13。
- **返修（PR #13，merge commit `3747ee61`）**：H-1 统一凭据脱敏、H-2 glob 有界 DP/复杂度校验/缓存上限/工具超时预算、H-3 事件时间水位+墙钟 flush+窗口上限、M-1~M-9 与 L-1~L-6/L-8 全部修复并补 30+ 回归测试（当前 `pnpm verify` 33 文件 / 283 用例通过）。
- **复审（13:23Z）**：N12 复审**通过**。首轮合入前还发现并修复 3 项集成阻塞：B-1（live+`--record` 事件 trace 绑定一致，工具与 AI 研判恢复）、B-2（rebase 到 N11 并刷新 cassette/verdict `tools_version=tools-57a80e279b52716e`）、B-3（N11 A6 mismatch 响应与 Case 顺序对齐，未放宽 trace 校验）。N14 合入后离线 `run-offline` 复跑 10 PASS / 0 FAIL / 0 SKIP；SEND-26 保持 `in_review` 待人工验收关闭。
- **L-7 README/文档同步**：由 N13（SEND-27，本仓库文档）完成。
- **复审遗留非阻断备注（backlog）**：内置工具 `execute` 使用稳定 `builtin-v1` 指纹（改实现需手工 bump `version`）；受信同步 post-hook 仍受事件循环限制；极端 `scan_truncated` 无匹配边界 `has_more=true, next_cursor=null`；N11 `run-offline` 的 A8 断言尚未覆盖 `?api_key=`/`Authorization`/`curl -H` 形式（N14 产品单测已覆盖）。
- **live R1–R5 报告时效**：N11 报告 live run 采集于 N14 前（`tools_version=tools-c8cd332b6b919177`）；发布/演示前需用当前构建（`tools-57a80e279b52716e`）重跑 `pnpm test:reasoning` 并更新 R4 人工复核记录；无端点时显式 SKIP 不冒充。

## 9. 安全评审检查清单（N12 已按此复核通过，后续变更可复用）

- [ ] 契约/版本：13 个 `v1` schema 与 zod 一致；未知 major `E_SCHEMA_UNSUPPORTED`；`schemas/CHANGELOG.md` 同步。
- [ ] 隐私：无文件内容/凭据/环境变量；Normalizer + `llm/pre-request` 双层脱敏测试；出站载荷断言；告警/导出不含敏感内容。
- [ ] 密钥：仅环境变量注入；日志/审计/DB/cassette/CLI 输出无 key。
- [ ] 提示注入：argv/路径注入不改变工具权限/策略/响应模式；固定只读 allowlist；工具参数/作用域/超时/大小限制。
- [ ] 模型安全：结构化输出与证据存在性校验；修复重试一次；兜底非 AI 标注且永不 block；预算/超时/熔断/恢复；不阻塞采集。
- [ ] 响应护栏：默认 notify、block 显式确认、阈值/建议/目标/subject 校验、OsExecutor 全部拒绝路径与幂等、回放默认模拟。
- [ ] 记忆：仅人工写 active、防投毒、撤销审计、冷启动持久、不同签名不误伤。
- [ ] Cordis：`inject` 无环、事件分发模式、`effect` 可逆、热重载/卸载无残留、profile 仅换 seam。
- [ ] 控制面：UDS 目录 0700/socket 0600、无网络监听、写命令需 Agent、`E_NO_AGENT`、SQLite 单写者。
- [ ] 文档/运行：README + runbook 命令均实际存在且离线可复现；R1–R5 与 A1–A10 分层不混淆；SKIP 不冒充 PASS。
