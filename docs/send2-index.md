# SEND-2 结论索引与文档互链

本文是 SEND-2（Antibody V1 总体方案）的落地索引，连接需求/架构决策、N1–N14 子 issue、代码交付与仓库文档。对应 issue：SEND-27（N13 文档与知识库同步）。

## 1. 方案结论（用户纠偏后的 v2）

- **定位**：LLM 智能体驱动的单机主机安全研判与响应助手；**AI 是主决策者**（正常路径告警必须来自 `analysis_origin=ai` 研判并可回溯模型/提示词/工具版本/证据链）。
- **骨架**：TypeScript + Node LTS + `cordiverse/cordis`（Context/Service/`inject`/类型化事件/可逆 `effect`/profile 仅换能力 seam）；原 Rust 方案与旧 S1–S11 作废。
- **隐喻边界**：免疫系统仅作产品隐喻，**不做逐项组件映射**，不作验收依据。
- **验收分层**：离线确定性层 **A1–A10**（trace 回放 + cassette/scripted 替身，零外网/无真实 key，CI 门禁）与推理有效性层 **R1–R5**（实时模型端点，留出变体，R4 人工复核，R5 版本可追溯；无端点显式 SKIP 不冒充）。
- **安全基线**：默认 `detect` + `notify`；`block` 显式确认且仅 `ai` + 阈值 + 建议 + 护栏；兜底/抑制显式非 AI 且永不 block；单模型端点默认本地；固定只读工具 allowlist；仅元数据/隐私红线；记忆仅人工写入。
- **模型端点（用户于 SEND-2 确认）**：`base_url=http://127.0.0.1:3425/v1`、`model=auto/deepseek-v4.1-flash`；API key 仅环境变量 `ANTIBODY_LLM_API_KEY`（演示取值见 SEND-2 评论，不入仓库/配置/日志/审计/cassette）。

## 2. 工作区知识库 SSOT

- 需求：[Antibody V1 需求分析：范围界定、数据来源与 MVP 验收草案](mention://doc/f6c8b20f-5312-4475-befa-f283a528598b)（v2 rev 2，doc id `f6c8b20f-5312-4475-befa-f283a528598b`）
- 架构：[Antibody V1 架构设计：AI 驱动、Cordis 插件化与 MVP 契约](mention://doc/99f3c87b-4c40-47e5-8827-59a3a9f20053)（v2 rev 4，doc id `99f3c87b-4c40-47e5-8827-59a3a9f20053`）
- 开发指南：[Cordis 开发指南（Antibody 开发者版）：核心概念、插件开发、热加载与测试](mention://doc/136c9895-ffdb-4efc-93fd-ce8f615dcd5a)（doc id `136c9895-ffdb-4efc-93fd-ce8f615dcd5a`）

## 3. N1–N14 交付索引

| 编号 | 子 issue | 标题 | 负责 | 阶段 | 状态 / PR | 主要文档/证据 |
| --- | --- | --- | --- | --- | --- | --- |
| N1 | SEND-15 | Monorepo/Cordis 骨架、契约 Schema、配置与测试基线 | 开发·工匠 | 1 | done，PR #2 | `schemas/`、`profiles/README.md`、[schemas.md](schemas.md) |
| N2 | SEND-16 | 存储与事件链路：SQLite、Normalizer、trace replay/录制 | 开发·工匠 | 2 | done，PR #3 | [operations.md](operations.md) §6、[cli.md](cli.md) §2.2/2.8 |
| N4 | SEND-17 | LLM seam：单 OpenAI-compatible 端点 + cassette/scripted 替身 | 开发·工匠 | 2 | done，PR #4 | [operations.md](operations.md) §4/§11、[cli.md](cli.md) §2.10 |
| N3 | SEND-18 | 基线、注意力信号与 Case 构建 | 开发·工匠 | 3 | done，PR #5 | [operations.md](operations.md) §6、[schemas.md](schemas.md) §4/§9 |
| N5 | SEND-19 | 固定只读工具集与执行流水线 | 开发·工匠 | 4 | done，PR #6 | [operations.md](operations.md) §3/§11、[security.md](security.md) §4 |
| N6 | SEND-20 | Triage Agent：prompt、agent loop、Verdict 校验、降级兜底、审计 | 开发·工匠 | 5 | done，PR #7 | [runbook-a1-a10.md](runbook-a1-a10.md) A2/A3/A7、[schemas.md](schemas.md) §5 |
| N7 | SEND-21 | 响应与告警：Alert、dry-run/notify/block、OsExecutor 护栏 | 开发·工匠 | 6 | done，PR #8 | [operations.md](operations.md) §9、[security.md](security.md) §3、[schemas.md](schemas.md) §6 |
| N8 | SEND-22 | 记忆与反馈：抑制/判例、引用记忆、防投毒、热生效与重启持久 | 开发·工匠 | 7 | done，PR #9 | [operations.md](operations.md) §10、[schemas.md](schemas.md) §8 |
| N9 | SEND-23 | 常驻运行时：UDS 控制面、status/doctor、配置热重载、CLI | 开发·工匠 | 8 | done，PR #10 | [operations.md](operations.md) §5/§8/§12、[cli.md](cli.md) |
| N10 | SEND-24 | Linux 实时采集插件 + sidecar（权限/降级/录制/PID 命名空间） | 开发·工匠 | 9 | done，PR #11 | [collector-linux.md](collector-linux.md)、[operations.md](operations.md) §7 |
| N11 | SEND-25 | 离线 A1–A10 验收 + R1–R5 实时验收/变体/网络守卫/性能 CI | 测试·细筛 | 10 | done，PR #12（merge `4fba6c3`）；运行器/夹具/CI/报告已合入 | [reports/N11-acceptance-report.md](../reports/N11-acceptance-report.md)、`tests/e2e/run-offline`、`tests/live/run-reasoning`、[runbook-a1-a10.md](runbook-a1-a10.md)、[runbook-r1-r5.md](runbook-r1-r5.md) |
| N12 | SEND-26 | AI 安全、Cordis 契约与生命周期评审 | 评审·明镜 | 10 | in_review：首轮不通过 → N14 返修后**复审通过**（H-1/H-2/H-3、M-1~M-9、L-1~L-6/L-8 全部关闭；B-1/B-2/B-3 关闭；L-7 归 N13；待人工验收关闭） | [security.md](security.md) §8；评审与复审记录见 SEND-26 评论 |
| N14 | SEND-30 | N12 评审阻断项修复：凭据脱敏、glob ReDoS、live 水位 flush 与 M-1~M-9/L-1~L-8 加固 | 开发·工匠 | 10 | done，PR #13（merge `3747ee61`）；新增回归测试，33 文件/283 用例通过 | [security.md](security.md) §8、`docs/operations.md`、`docs/schemas.md` |
| N13 | SEND-27 | AI/Cordis 版文档与知识库同步（含 A/R 运行手册） | 文档·刻刀 | 10 | 本交付（PR 提交后置 in_review；基于 N1–N14 最终行为） | 本仓库 `README.md` + `docs/*`；工作区需求/架构/Cordis 文档已互链到本文档 |

> 旧 S1–S11（SEND-3–SEND-13）已在方向纠正时取消/关闭，不再沿用。

## 4. 仓库文档地图

| 文件 | 内容 |
| --- | --- |
| [README.md](../README.md) | 定位、AI 闭环、Cordis 服务图与数据流、范围与不做、快速开始、部署、安全默认、SEND-2 索引 |
| [operations.md](operations.md) | 运维手册（数据目录、配置、单端点、profile、基线、实时采集、热更新、响应、记忆、cassette 刷新、降级、备份/回滚/卸载、systemd） |
| [cli.md](cli.md) | CLI 全部命令/参数/输出/退出码、环境变量、UDS 控制协议与 op 列表、错误码 |
| [schemas.md](schemas.md) | 13 个 `antibody.*.v1` schema 字段、枚举、不变量、版本策略 |
| [runbook-a1-a10.md](runbook-a1-a10.md) | 离线 A1–A10 逐项复现与自动化测试映射 |
| [runbook-r1-r5.md](runbook-r1-r5.md) | 实时 R1–R5：端点、变体、R4 复核、R5 追溯、SKIP 规则 |
| [security.md](security.md) | 安全默认、响应护栏、注入边界、隐私红线、审计、N12/N14 评审与修复结论 |
| [../reports/N11-acceptance-report.md](../reports/N11-acceptance-report.md) | N11 验收与回归报告：A1–A10、R1–R5、R4 人工复核、性能基线 |
| [faq.md](faq.md) | 常见问题与错误排查 |
| [collector-linux.md](collector-linux.md) | Linux eBPF sidecar 构建、权限/降级、过滤、PID 命名空间实测（N10 交付） |
| [../profiles/README.md](../profiles/README.md) | live/replay/test profile seam 说明 |
| [../schemas/CHANGELOG.md](../schemas/CHANGELOG.md) | 契约版本策略与 v1 清单 |

## 5. 关键验证事实（当前 `main`）

- `pnpm verify`：构建通过；**33 个测试文件 / 283 个用例**通过（零外网、无真实 API key；N14 新增 30+ 回归用例）。
- `pnpm test:offline`（`tests/e2e/run-offline`）：当前 `main`（含 N14）实测 **10 PASS / 0 FAIL / 0 SKIP**（约 15.7s；macOS `A5.os-block` 子项显式 SKIP，Ubuntu CI 全量覆盖）；`network_attempts_blocked=0`。
- `reports/N11-acceptance-report.md`：离线 A1–A10 10 PASS；live R1/R2/R3/R5 PASS、R4 人工复核 PASS（测试·细筛）；性能：离线单场景 330ms、Case 构建 0.65ms、RSS 83.3MB、CPU 0%（Ubuntu CI：699ms / 1.311ms / 92.4MB / 0%）。live 报告采集于 N14 前（`tools_version=tools-c8cd332b6b919177`），当前为 `tools-57a80e279b52716e`，发布前需在当前构建上重跑 R1–R5 并更新 R4 记录。
- 夹具离线闭环实测（短 data-dir）：`baseline_id=bl_9fdf1d6641cdd383`、`case_id=case_2319a88aef29fa00`、`alert_id=al_876c90b4ef564b34`、`feedback_id=fb_c656e10693ef8be6`、`suppression id=mem_73ea19c201cd8bcd`；AI 研判 `malicious/high/0.86`；默认 notify 无副作用；反馈后复放 `memory_suppression`、零 LLM、无新告警；`memory revoke` 递增 generation 且保留审计行。
- 降级兜底实测（`fallback-error.cassette.json`）：`degraded_fallback`、`llm_timeout`、`confidence=0.3`、`recommended_action=notify`、`ai_generated=false`、告警标题标注非 AI。
- block 实测：未确认 `E_POLICY_INVALID`；确认后默认 `simulated`；`--replay-actions os` 对夹具 pid 记 `already_exited`（真实无害进程与护栏拒绝路径由 `packages/response/test/response.test.ts` 覆盖）。
- 离线部署实测：`pnpm verify` 后打包仓库目录（含 `node_modules`/`dist`，约 26MB），解压到新目录可离线运行 CLI 与 replay。
- N14 修复验证要点：脱敏覆盖 query/`Authorization`/`-H`/`--url`/任意前缀 `KEY=VALUE`/敏感数组对象（H-1）；glob 有界 DP + 复杂度拒绝 + 缓存上限 + 工具超时预算（H-2）；live 水位+墙钟 flush + actorWindows 2048 上限（H-3）；分隔符 `<` 转义（M-1）；DB/WAL 权限 0700/600（M-2）；keyset 分页/真实 `has_more`（M-3）；工具超时/钩子预算（M-4）；错误码保留/`scope_denied`（M-5）；审计缺口（M-6）；LLM 响应 1MiB/禁重定向/候选上限（M-7）；热更新 `config_events`/模板校验（M-8）；记忆事务 generation/显式 human（M-9）；live+record trace 绑定（B-1）。

## 6. 待收口事项

- N11 已在 PR #12 合入运行器/夹具/CI/报告；N14 已在 PR #13 合入并完成 N12 复审关闭项；N13（本交付）文档已按最终行为更新并重跑命令。
- **N11 最终产品行为复跑**：N11 报告 live R1–R5 采集于 N14 前（`tools_version=tools-c8cd332b6b919177`）；当前 `tools-57a80e279b52716e`。发布/演示前请用当前构建执行 `pnpm test:reasoning --report live-report.json` 并更新 R4 人工复核记录（无端点则显式 SKIP）；离线 `pnpm test:offline` 已在 N14 后复跑 10 PASS。
- N12 状态保持 `in_review`（复审通过，待队长/人工验收关闭）。
- 已知工程改进项（不阻塞 V1）：cassette 录制 CLI 开关、事件自动保留策略、离线打包脚本、超长 data-dir 路径下 UDS 错误码映射（`EINVAL` → 清晰提示/`E_NO_AGENT` 回退）；N12 复审列出的非阻断备注（内置工具 `execute` 指纹常量、受信同步 post-hook、`scan_truncated` 极端边界、N11 A8 对 query/header 脱敏形式的补充断言）。
- 已知工程改进项（不阻塞 V1）：cassette 录制 CLI 开关、事件自动保留策略、离线打包脚本、超长 data-dir 路径下 UDS 错误码映射（`EINVAL` → 清晰提示/`E_NO_AGENT` 回退）。
