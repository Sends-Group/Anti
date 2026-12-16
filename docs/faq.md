# Antibody FAQ 与排障

## 1. 安装、构建与运行

**Q：需要什么 Node / pnpm？没有外网能构建吗？**
A：Node.js ≥ 22（CI 使用 24；当前在 26 亦通过），pnpm 10.32.1。离线构建需要预先填充的 pnpm store：`pnpm install --frozen-lockfile --offline && pnpm build`；若本地无缓存则先在联网环境 `pnpm install --frozen-lockfile` 一次。运行与离线验收不需要外网。

**Q：如何在没有 pnpm 的离线机器上部署？**
A：在有依赖的构建机执行 `pnpm verify` 后，把仓库目录（含 `node_modules/`、`packages/*/dist`、`schemas/`、`prompts/`、`fixtures/`）打 tar 包（排除 `.git`）；目标机解压后直接用 `node /opt/antibody/packages/cli/dist/bin.js ...`。已验证（见 README 部署章节）。

**Q：执行 `antibody` 命令提示找不到构建产物？**
A：先 `pnpm build`；或使用 `pnpm cli <args>`。测试中用 `node --import tsx packages/cli/src/bin.ts`。

## 2. 数据目录 / UDS

**Q：为什么写命令（`mode set`、`config reload` 等）报 `E_NO_AGENT`？**
A：这些命令必须通过运行中 Agent 的 UDS 热更新。先 `antibody agent run --profile replay --data-dir "$D" --cassette ...`。只读命令（`status --json`、`events/alerts/cases/analyses list|show`、`baseline list/show`、`memory list`、`doctor` 等）无需 Agent，可离线回退 DB/`health.json`。

**Q：运行 `feedback mark`/`memory revoke`/`baseline activate` 报 `E_INTERNAL` 且消息是 `control socket error: connect EINVAL .../run/agent.sock`？**
A：通常是 `--data-dir` 路径太长超过 Unix domain socket 路径上限（macOS ~104 字节），或路径中含异常字符/位于受限文件系统。把 `--data-dir` 改成短路径（如 `$HOME/.local/share/antibody` 或 `/tmp/ab-demo`）即可。注意：当 Agent 未运行时，`feedback mark` 等应回退离线 DB，但较长 socket 路径导致的 `EINVAL` 不是 `ENOENT`/`E_NO_AGENT`，当前会以 `E_INTERNAL` 暴露（已知限制，见 README）。

**Q：`run/agent.sock` 权限应该是多少？怎么检查？**
A：`run/` 目录 `0700`、socket `0600`。Linux：`stat -c '%a %n' <data-dir>/run <data-dir>/run/agent.sock`；macOS：`stat -f '%Lp %N' ...`。若残留旧 socket（异常崩溃）Agent 启动会清理；确认没有另一个 Agent 实例占用同一 `data-dir`（单写者）。

**Q：为什么 `status --json` 里 `agent.state=stopped` 且 `llm.state=unavailable`？**
A：Agent 未运行，使用了离线回退报告。启动 Agent 后通过 UDS 查询为实时状态。

**Q：Agent 重启后丢了我的 mode / response-mode 设置吗？**
A：不会。已接受的热更新会原子写入 `<data-dir>/state/policy.json`；重启时同 profile 的持久化状态优先于 `--config` 与默认值，CLI 启动参数最后覆盖。

## 3. 模型端点与密钥

**Q：外部模型端点为什么被拒（`E_ENDPOINT_INVALID`）？**
A：非 localhost 端点必须显式确认：配置 `llm.endpoint_confirmed=true` 或 `policy set --llm-endpoint-confirmed`；`replay` profile 若改用 `openai-compatible` 真实端点同样必须确认。localhost/127.0.0.1/::1 默认允许。同时检查 `base_url` 是合法 http/https URL。

**Q：`model check` 报 `key_present:false` 但本地网关要求 key？**
A：key 只从 `llm.api_key_env` 指定的环境变量读取（默认 `ANTIBODY_LLM_API_KEY`），且每次请求时读取。导出环境变量后重试；不要把 key 写进配置文件。key 值不会出现在任何输出/日志/审计/cassette 中。

**Q：演示用的本地网关地址和模型是什么？**
A：用户于 SEND-2 确认：`base_url=http://127.0.0.1:3425/v1`、`model=auto/deepseek-v4.1-flash`；API key 仅经 `ANTIBODY_LLM_API_KEY` 注入（本地演示取值见 SEND-2 评论）。示例配置见 [runbook-r1-r5.md](runbook-r1-r5.md) §0。

**Q：`model check` / probe 失败但离线测试都过，怎么办？**
A：离线测试使用 cassette/scripted，不访问端点。先确认本地网关已启动、端口可连、模型名正确、key 环境变量存在；查看 `model check` 的 `error.code`（`E_LLM_UNAVAILABLE`/`E_LLM_TIMEOUT`/`E_LLM_RESPONSE_INVALID`）与 `status.llm`。R1–R5 在端点不可用时记显式 `SKIP`，不要用 cassette 冒充。

**Q：`degraded_fallback` 告警是否说明系统坏了？**
A：表示模型端点/输出/预算在本次研判失败，系统按 fail-safe 生成非 AI 告警（`ai_generated=false`、`recommended_action=notify`、永不 block）。检查 `status.llm`（`state`/`reason`/`last_error`/`circuit_open`）、`degraded_reasons`、`alerts show`。恢复端点后下一次成功请求会自动恢复 `available` 并回 AI 路径。

**Q：为什么 replay 没有 `--cassette` 时 Agent 状态 degraded？**
A：replay profile 默认 `llm_adapter=cassette`，未加载 cassette 时 `llm.state=degraded, reason=cassette_not_loaded`，`doctor --strict` 退出 2。启动时加 `--cassette <file>` 或改配置。

## 4. 回放、cassette 与基线

**Q：`replay` 报 `E_CASSETTE_MISS` 或 `E_CASSETTE_MISMATCH`？**
A：cassette 按 `(case_id, step)` 查找并校验 `request_hash`、`model`、`prompt_version`、`tools_version` 与 cassette 头部。常见原因：改了 `prompts/*.md` 内容或 `prompt_version`、工具定义（`tools_version` 变化）、`llm.model` 变化、`case_id` 变化、加载了错误的 cassette 条目。这是防静默漂移的硬失败（不联网）。解决：用真实端点通过 `CassetteRecorder`/`startCassetteRecording` 重新录制（步骤见 [operations.md](operations.md) §11.3），不要手填 `request_hash`。错误详情含 `expected_hash`/`actual_hash`/`reasons`。

**Q：`--record` 产物能直接再 replay 吗？**
A：能。`--record <file>` 写出 `antibody.trace.v1`（header + 归一化脱敏事件），保留事件 ID/字段，可直接 `antibody replay <file>`；用新目录验证 `events_inserted` 数量一致。录制文件权限 0600。

**Q：非法 trace 会留下脏数据吗？**
A：不会。`replay` 先整文件校验（格式、schema major、时间非递减、重复 seq/trace id），失败返回 `E_TRACE_INVALID`/`E_SCHEMA_UNSUPPORTED`/`E_TRACE_NOT_FOUND` 且不创建数据目录/不写库。

**Q：`baseline show` 报 `E_BASELINE_INVALID`？**
A：尚未激活任何基线。先 `baseline learn --from-trace <clean trace>`（默认激活）或 `baseline activate <id>`。基线被篡改/未知 id/格式非法同样返回 `E_BASELINE_INVALID`，且保留原活动基线与 generation。`generation` 每次成功激活递增（重复激活同一 ID 也递增）。

**Q：为什么 clean trace 也有事件但 0 Case / 0 告警？**
A：detect 只在命中确定性注意力信号（可写目录执行/敏感访问/基线外外联/基线偏离）时建 Case；clean 设计为 0 信号 → 0 Case → 0 告警（A4）。`learn` 模式永远不建 Case。Attack trace 的 Case 与基线关联；若没有活动基线，依赖基线的信号（egress/deviation）不触发。

## 5. 响应与 block

**Q：`--response-mode block` 为什么被拒绝（`E_POLICY_INVALID`）？**
A：block 必须显式确认：`replay --response-mode block --confirm-block`（或 `--confirm`）；运行中 `response-mode set block --confirm`；配置中同时满足 `response_mode=block` + `block.enabled=true` + `block.confirmed=true`。缺任一 → `E_POLICY_INVALID`。非 block 模式不允许 `block.enabled=true`。

**Q：为什么确认 block 了响应还是 `notify`/`simulated`？**
A：检查：① `--replay-actions os`（replay 默认 simulated）；② `analysis_origin=ai`（fallback 永不 block）；③ verdict suspicious/malicious；④ `recommended_action=block_process`；⑤ `severity≥min_severity` 且 `confidence≥min_confidence`；⑥ 目标为 Case subject。`alerts show` 的 `response.detail` 会写明降级原因。

**Q：block 后目标没被杀 / 状态是 `refused` / `already_exited`？**
A：`already_exited`：目标进程在 `/proc` 已不存在（夹具 pid 4242 就是这种情况）。`refused`：护栏拒绝（starttime 与 `subject.start_time_ticks` 不匹配、`pid≤1`、Agent 自身/父进程、内核线程、`protected_exes`/基线保护进程、非 subject）。`failed`：信号/OS 错误。所有结果落 `response_actions`，不会被重试。确保 `/proc` 可读且 pid/starttime 精确对应 Case 主体。

**Q：回放 block 真会杀进程吗？**
A：只有同时 `--response-mode block --confirm-block --replay-actions os` 才走真实 OsExecutor，且全部护栏生效；默认 `simulated` 不发信号。演练请只用无害进程，勿对生产关键进程使用测试 trace。

## 6. 记忆与反馈

**Q：`feedback mark` 报 `E_ALERT_NOT_FOUND` 或 `E_FEEDBACK_INVALID`？**
A：`E_ALERT_NOT_FOUND`：告警 id 不存在或数据目录不对（先 `alerts list --data-dir` 核对）。`E_FEEDBACK_INVALID`：verdict 不是 `false_positive|confirmed`、未知 memory id、或试图非人工写入记忆（防投毒）。重复同 verdict 是幂等的，不报错也不递增 generation。

**Q：误报标记后复放仍出告警？**
A：确认复放使用同一 `data-dir`（或 Agent 运行中通过 UDS 反馈同一 data 目录）；确认 `false_positive` 而非 `confirmed`（confirmed 只写判例不抑制）；确认复放的 exe、exe_sha256 与 signals 满足 `scope.signals ⊆ case.signals`；用 `memory list --active` 检查 suppression 是否 active（被 `memory revoke` 后不再抑制）；Agent 运行时反馈会即时 `memory/updated`。

**Q：`memory revoke` 后为什么 `memory list` 里还看得到该项？**
A：撤销保留行用于审计（`active:false`、`revoked_at`、`actor`），默认 `memory list` 会列出；用 `--active` 只看生效项。generation 会递增。

## 7. 降级与 doctor

**Q：`doctor --strict` 退出码 2 表示什么？**
A：`degraded=true`。看 `reasons[]` 与 `checks[]`：常见 `source:*`（live 无权限/无 helper/非 Linux/BTF/内核）、`llm:*`（cassette_not_loaded、端点不可用、熔断）、`policy:*`（热更新被拒 last_error）、`baseline:*`、`runtime:*`（live 摄取后台异常）、`store:*`。修复后 `degraded=false` 退出 0。退出码 1 表示命令本身错误（参数/配置等）。

**Q：Linux 上 `agent run --profile live` 起来但采集不可用？**
A：看 `collector probe` 与 `status.sources[]` 的 `reason`：`missing_capability:CAP_BPF+CAP_PERFMON`（需 capabilities/root；无特权容器 uid 0 仍可能缺能力）、`no_btf`（内核未启用 BTF）、`kernel_too_old:<release>`（<5.8）、`collector_binary_missing:<path>`（按 `native/collector-linux/README.md` 构建并安装/指定 `--collector-bin`）、`platform_unsupported:darwin`（macOS 不支持 live 采集，仅 replay/test/CLI）。容器内还需挂载 tracefs 并允许 `bpf()`。无权限时 Agent 仍启动、`degraded=true`、`doctor --strict` 退出 2，不崩溃。

**Q：`events_lost` > 0 怎么办？**
A：ringbuf/接收队列背压丢失，计数已暴露且源标 `degraded`+`events_lost:<n>`。降低事件量（保持默认 `--file-capture default` 不要随意 `all`）、检查系统负载；丢失不为静默失败。详见 [collector-linux.md](collector-linux.md)。

**Q：配置热更新被拒且 `status.degraded=true`？**
A：`policy.last_error` 与 `config events` 会给出具体校验失败（常见：`prompt_version` 对应模板不存在、未知工具名、外部端点未确认、block 未确认、提示词/配置泄漏夹具样本、profile/seams 试图在运行中修改）。旧快照仍继续生效；修正 `<data-dir>/config/policy.json`（或 `.yml`）/`prompts/<ver>.md` 后再次 `config reload` 即可清空错误（generation 递增）。N14 起 `mode set`/`response-mode set`/`policy set` 成功也会写入 `config_events`（`kind`、`version`、快照 `hash`），`policy set --prompt-version` 同样校验模板存在与泄漏。

## 8. 审计、导出与其它

**Q：怎么给审计/复核看一条告警的完整证据链？**
A：`antibody alerts show <alert_id> --data-dir "$D"` 返回 alert、analysis、evidence（逐条事件/记忆查询）、llm_steps（LLM 请求/工具调用/校验重试/兜底）、response_actions。`analyses show <analysis_id>` 给出研判与 `llm_steps`；`alerts export --output file.json` 批量导出；`events list/show` 查原始事件元数据。

**Q：`analyses show` 未知 id 报什么码？**
A：当前实现返回 `E_CONFIG_INVALID`（消息 `analysis not found: ...`）；`events show` 未知 id 为 `E_TRACE_NOT_FOUND`；`alerts show` 未知 id 为 `E_ALERT_NOT_FOUND`。

**Q：R1–R5 为什么不能只用 `pnpm verify` 或 `pnpm test:offline` 通过就声称完成？**
A：`pnpm verify`/`pnpm test:offline` 走离线确定性层（测试替身）；R1–R5 必须用 `pnpm test:reasoning` 对接真实模型端点执行（含运行时留出变体与泄漏扫描）。无端点时 R 输出显式 `SKIP`，不得以 cassette 结果冒充；R4 仍需人工复核签署（runner 输出 `HUMAN_REVIEW_REQUIRED` 不等于通过）。N11 报告中的 live 结果采集于 N14 前（`tools_version` 已变为 `tools-57a80e279b52716e`），发布前应用当前构建重跑并更新 R4 记录。详见 [runbook-r1-r5.md](runbook-r1-r5.md)。

**Q：数据目录越来越大，如何清理？**
A：当前无自动保留/CLI prune；可停 Agent 后备份并重建数据目录，或使用库 API `store.pruneEvents({ olderThan, keepLatest })` 清理事件（保留审计/记忆/基线需要谨慎）。不要删除正在使用中的 SQLite WAL 文件；先停 Agent。

**Q：`tests/e2e/run-offline` / `tests/live/run-reasoning` 怎么用？**
A：均已合入 `main`（N11 / SEND-25，PR #12）：`pnpm test:offline`（等价 `tests/e2e/run-offline [--only A1,A2] [--report <file>]`，离线 A1–A10，约 16s，零外网/无真实 key）；`pnpm test:reasoning`（等价 `tests/live/run-reasoning [--base-url] [--model] [--report] [--require-live] [--seed] [--timeout-ms]`，实时 R1–R5，无端点显式 SKIP 退出 0，`--require-live` 退出 1）。完整说明见 [runbook-a1-a10.md](runbook-a1-a10.md)、[runbook-r1-r5.md](runbook-r1-r5.md) 与 `reports/N11-acceptance-report.md`。CI 会跑离线验收、live SKIP 路径并上传报告 artifact。

**Q：N14 合入后 cassette 报 `E_CASSETTE_MISMATCH`（`tools_version` 不一致）？**
A：N14 将工具 `execute` 实现纳入 `tools_version` 指纹，当前值为 `tools-57a80e279b52716e`；仓库内 cassette/verdict fixtures 已同步刷新。若你持有旧 cassette 或自定义录制，请用 `@antibody/llm` 的 `CassetteRecorder`/`startCassetteRecording` 按当前 `tools_version` 重新录制（见 [operations.md](operations.md) §11.3），不要手填 hash。

**Q：SQLite 文件/数据目录权限是多少？需要手动 chmod 吗？**
A：N14 起打开数据库时会 best-effort 将 data-dir 收紧为 `0700`、`antibody.db`/WAL/SHM 为 `0600`（新 data-dir 实测 700/600）。旧 data-dir 升级后首次打开也会收紧；仍建议专用低权限用户运行并核查权限。

**Q：live 模式短生命周期进程为什么现在能及时产生 Case/告警？**
A：N14 修复 H-3：CasesService 按事件时间水位 flush 所有超窗 actor 窗口，并有墙钟保底定时器；`actorWindows` 上限 2048，淘汰/超量事件计入 `windows_evicted`/`events_dropped` 并汇总到 `status.pipeline`。live 后台摄取异常会记录在 `status.runtime.last_error` 并进入 `degraded_reasons`。
