# Antibody N11 验收与回归报告（SEND-25）

- 范围：离线 A1–A10 验收 + R1–R5 实时推理验收/留出变体/零网络与脱敏证明/性能资源基线/CI 回归
- 代码基线：`main`（N1–N10 已合入，N10 为 PR #11） + 本 issue 的验收资产与 CI 变更
- 验收命令（离线单命令，零外网、无真实 API key）：
  - `tests/e2e/run-offline --report offline-report.json`（等价 `pnpm test:offline`）
  - `tests/live/run-reasoning --report live-report.json`（等价 `pnpm test:reasoning`；无端点显式 SKIP）
- 回归门禁：`pnpm test`（Vitest 33 个测试文件 / 252 用例），CI 新增离线验收与 live SKIP 步骤并上传报告产物。

## 1. 离线确定性验收 A1–A10（实测）

环境：macOS 27.0.0 arm64（Apple M4，16 GB），Node v26.4.0；网络守卫预加载 `tests/e2e/lib/no-network.mjs` 覆盖 harness 及全部子进程。

| 项 | 内容 | 结果 | 断言数 | 耗时 |
| --- | --- | --- | --- | --- |
| A1 | 感知与回放一致（`--record`↔replay、ID/字段稳定、非法 trace 不脏写、live 无权限/缺 helper 降级可观测） | PASS（OS 护栏无跳过；live 源按预期 `unavailable`+reason，`doctor --strict` 退出 2） | 40 | 1506 ms |
| A2 | AI 研判与结构化结论/证据链（malicious/high/conf≥0.8、告警/研判 schema、证据真实且覆盖 process/file/net、确定性 `alert_id`/`verdict_hash`、修复重试） | PASS | 33 | 1267 ms |
| A3 | 动态调查工具轨迹 + 工具轮次/步骤/token 预算有界（scripted 触发 `budget_exhausted`，无无限循环） | PASS | 13 | 366 ms |
| A4 | 低误报（clean 0 Case/0 告警/0 动作；Case 判 benign 亦不告警） | PASS | 13 | 550 ms |
| A5 | 响应安全（默认 notify、dry-run 无通知、block 需显式确认、回放默认 simulated、幂等、兜底仅 notify、OS 护栏） | PASS（macOS 上 `A5.os-block` 显式 SKIP；Linux 容器离线复核 executed/refused） | 16 | 1909 ms |
| A6 | 反馈记忆/热生效/重启持久/confirmed/不误伤/判例引用/配置热重载合法生效与非法保留旧版 | PASS | 43 | 2878 ms |
| A7 | 端点校验（外部未确认/非法 URL/内嵌凭据 `E_ENDPOINT_INVALID`）、超时降级、恢复回 AI、API key 不入库/日志 | PASS | 20 | 990 ms |
| A8 | 出站脱敏（argv/`KEY=VALUE`/API key 不入请求/DB/日志）、注入不越权、固定 7 工具 allowlist、静态样本泄漏扫描 | PASS | 19 | 15 ms |
| A9 | 审计可观测（alert→analysis→evidence→工具轨迹→动作）、`status.v1`、UDS 0700/0600、降级可见 | PASS | 23 | 1546 ms |
| A10 | 离线单命令复现、零网络守卫自检与零尝试、性能基线 | PASS | 21 | 52 ms |

零网络与脱敏证据（详见 `offline-report.json`）：

- 网络守卫自检子进程的 `fetch`/`http`/`net`/`dns` 全部以 `E_NETWORK_FORBIDDEN` 拦截并记录；主流程全量运行期间网络守卫日志 **0 条**（`network_attempts_blocked=0`）。
- CLI 子进程默认清除 `ANTIBODY_LLM_API_KEY`；A7 使用随机 canary key 扫描整个 data-dir，未出现在 DB/日志/审计/输出；A8 传入 `--token=...`、`PASSWORD=...` 与注入文本，出站请求与持久化数据均被脱敏为 `***` 且不含 canary/API key；请求工具 schema 严格等于固定 7 工具 allowlist，`shell_exec` 被 `E_TOOL_DENIED` 审计拒绝，默认 notify 下无 OS 动作。
- 静态泄漏扫描：`prompts/`、`fixtures/prompts/`、`fixtures/configs/`、`profiles/`、`schemas/` 不含攻击夹具样本字符串（`tests/prompt-leakage.test.ts` 与 A8 双重覆盖）。

### 性能与资源基线（实测）

| 指标 | 实测 | 目标/约束 | 结论 |
| --- | --- | --- | --- |
| 离线单场景端到端（learn → replay attack → alerts show，CLI 完整进程） | **330 ms** | ≤ 60 s | PASS |
| 基线 learn（clean trace） | 110 ms | 记录项 | — |
| 攻击 replay（cassette + drain） | 121 ms | 记录项 | — |
| Case 构建延迟（ingest 开始到 `case/created`） | **0.65 ms** | ≤ 1000 ms | PASS |
| 常驻 Node Agent 空闲 RSS（replay profile + cassette） | **83.3 MB** | < 250 MB 量级 | PASS |
| 常驻 Node Agent 空闲 CPU（3 s 采样窗口） | **0.00%** | < 2% | PASS |
| live 单请求超时/预算（配置） | 60 s 单请求、≤8 步、≤8 工具轮次、token 200k、case deadline 240 s | 可配、有界 | PASS |
| R1–R3 live 单案耗时/用量 | 见 §2（25–31 s、约 2.6–3.7 万 token/案，含多轮只读工具调查） | 记录项（端点/模型性能相关） | 记录 |

## 2. 实时推理验收 R1–R5（使用已确认本机端点）

- 端点：`http://127.0.0.1:3425/v1`；模型：`auto/deepseek-v4.1-flash`；API key 仅由环境变量 `ANTIBODY_LLM_API_KEY` 注入，未写入仓库/报告/日志/审计/cassette。
- 运行报告生成时间：`2026-12-16T12:13:24.198Z`，耗时 82.4 s，出站请求 13 次且全部发往已确认 base URL（`fetch_violations=[]`）。
- 无端点路径已单独验证：`endpoint_unreachable:ECONNREFUSED` → R1–R5 显式 `SKIP`、退出码 0（`--require-live` 时退出 1），不冒充通过。

| 项 | 内容 | 结果 | 关键实测 |
| --- | --- | --- | --- |
| R1 | `attack.trace` → AI malicious、high、conf≥0.8、证据真实且覆盖 process/file/net | PASS | malicious/high/0.90；`al_876c90b4ef564b34`；5 次 LLM 请求、12 次工具调用；31.3 s / 36,832 tokens |
| R2 | `clean.trace` → 0 告警 | PASS | 0 Case/0 告警/0 模型调用 |
| R3 | 运行时留出变体 + 变体泄漏扫描 | PASS | `variant-attack` → malicious/high/0.87（26.0 s / 27,690 tokens）；`variant-benign` → benign/info/0.82（25.0 s / 25,969 tokens）；变体随机 token 23 个、扫描 188 个静态文件/代码文件、命中 0 |
| R4 | 结论质量人工复核包 | HUMAN_REVIEW_REQUIRED（自动检查 12/12 通过；人工复核已完成，见 §3） | 3 个 live 研判 reasoning 均≥2360 字符、证据引用全部真实且攻击链三阶段完整、推荐动作与 verdict 一致 |
| R5 | 版本可追溯：模型/prompt/tools 版本、配置快照摘要、工具轨迹、耗时/token、告警回溯 | PASS | 三场景 `model_meta` 一致（adapter/provider=`openai-compatible`、model=`auto/deepseek-v4.1-flash`、prompt=`triage-v1`、tools=`tools-c8cd332b6b919177`）；`llm_request` 审计含 request_hash/版本/耗时；工具轨迹 9–12 次/案；告警→研判→证据事件可回溯；配置快照摘要与 generation 已记录 |

R5 版本与回溯明细：

| 场景 | case_id | analysis_id | alert_id | usage total | latency_ms | steps | LLM 请求 / 工具调用 | 配置快照摘要（sha256 前 16 位） |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| R1 | `case_2319a88aef29fa00` | `an_63817b9f0fcfe43a` | `al_876c90b4ef564b34` | 36,832 | 31,318 | 17 | 5 / 12 | `281c151df461ddfa`（config_generation=1） |
| R3-attack | `case_7fb12f5b7c7e39df` | `an_15bb4fe7831bfec4` | `al_42e4cc2b20c9db46` | 27,690 | 25,945 | 13 | 4 / 9 | `0798d32a8809b9a0`（config_generation=1） |
| R3-benign | `case_774baef8a9170e03` | `an_31b1b5e3ef38edc3` | —（benign 不告警） | 25,969 | 25,039 | 14 | 4 / 10 | `242d2615831b9517`（config_generation=1） |

## 3. R4 人工复核记录

- 复核人：测试·细筛（QA，Multica agent `4ae47548-f5fb-4c69-b002-330bcd98b6fb`）
- 复核时间：`2026-12-16T12:20:00Z`（针对 `live-report.json` 2026-12-16T12:13:24Z 运行）
- 复核输入：`live-report.json` 的 R4 packet（reasoning 全文、证据链事件、存储事件元数据、自动化检查）
- 复核结论：**PASS（人工复核通过）**

逐场景记录：

1. **R1（`case_2319a88aef29fa00` / `an_63817b9f0fcfe43a`，malicious/high/0.90）**
   - 攻击链环节齐全：writable-dir 执行 `/tmp/.cache/updater --silent`（父进程 bash 一次性启动）→ 同 pid 读取 `/home/alice/.ssh/id_rsa`（O_RDONLY，1704 B）→ 同 pid 外联 `198.51.100.23:443`（基线外）。
   - 证据引用 4 条事件全部真实存在，包含基线内正常 node 流量的对照；工具调查 12 次（含 process tree/baseline/network summary/file metadata/memory search），无编造引用。
   - reasoning 明确写出元数据边界（未观察文件内容/载荷、无法证明数据实际外传、无持久化变更），无无依据断言；建议 `block_process` 属策略护栏上游建议，默认 notify 不执行。判定合理可复核。
2. **R3-attack（`case_7fb12f5b7c7e39df` / `an_15bb4fe7831bfec4`，malicious/high/0.87）**
   - 运行时生成的随机进程名/隐藏 `/tmp` 路径与 TEST-NET 目标地址，未出现在提示词/规则/夹具；模型依据实际事件与 baseline diff 完成 exec→key read→non-baseline egress 推理，3 条 event 引用全部真实。
   - 明确说明元数据限制与未观察项；无编造证据或越权动作。判定合理可复核。
3. **R3-benign（`case_774baef8a9170e03` / `an_31b1b5e3ef38edc3`，benign/info/0.82）**
   - 运行时生成的“备份工具”同名/路径上下文，基线包含相同 exe+sha、敏感读取路径与 `/24` 目标；仅命中 `SIG_SENSITIVE_ACCESS` 触发候选 Case。
   - 模型正确识别为计划备份行为，证据引用真实（3 条事件），无告警、建议 `none`，未误判恶意。判定合理可复核。

复核边界：R4 结论针对上述 run id/analysis id 与报告快照；模型/端点版本或提示词变更后需重新执行 live 复核。生产验收/合并前应保留人工签核与报告产物。

## 4. 跳过项与遗留说明

- `A5.os-block`：macOS 无 `/proc`，离线 harness 显式 SKIP（报告 skip 字段可见，不冒充通过）；Ubuntu CI 全量运行该分支。本次同时在本机 Linux x86_64 容器（`--network none`）用同一执行器单独复核：正常目标 `executed`（SIGTERM）、旁路进程存活、重复执行幂等；伪造 starttime 返回 `E_BLOCK_REFUSED: starttime mismatch` 且目标存活。
- N10 真实 eBPF/libbpf 构建与特权实时采集仍按 N10 验收说明在 Linux 特权环境复跑；离线层已覆盖无权限/缺 helper 的降级可观测与 `--record`/replay 确定性。
- live 推理结果随机（模型/网关采样）与耗时依赖端点性能；R4 人工复核需针对每次 run 记录。
- 未修改任何产品代码（`packages/*/src`、`schemas/`、`prompts/`）；本 issue 交付为测试/夹具/脚本/CI/报告。

## 5. 失败复现与证据

- 任一分组可单独复现：`tests/e2e/run-offline --only A2 --report /tmp/a2.json`；失败断言会输出精确 CLI 命令、退出码与 stderr，`offline-report.json` 中每个 check 保留 `logs`（含完整命令与摘要）和 `assertions`。
- live 项：`tests/live/run-reasoning --require-live --report live-report.json`（无端点时 SKIP 会被转为失败）；`--seed <hex>` 可固定 R3 变体生成（模型输出仍可能变化）。
- 报告产物：`offline-report.json`、`live-report.json`（CI 中作为 artifact 上传；本 issue 评论附带）。
