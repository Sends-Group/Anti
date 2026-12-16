# 开发说明（S1 骨架）

## 1. 工具链

- Rust stable（建议通过 rustup 安装），组件：`rustfmt`、`clippy`。
- 不需要 nightly 即可构建、测试整个 workspace：`antibody-collector-linux` 在 S1 只是隔离的跨平台空壳，`bpf` feature 默认关闭。
- 首次构建需要从 crates.io 拉取依赖（`serde`、`serde_json`、`sha2`、`clap`；测试额外使用 `jsonschema`）。拉取完成后，`cargo test` 本身**不访问网络**、不依赖外部服务或数据库。

```bash
rustup component add rustfmt clippy
cargo build --workspace
cargo run -p antibody-cli -- --help
```

## 2. 本地与 CI 检查

统一入口：

```bash
./scripts/ci.sh
```

脚本依次执行：

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets --locked -- -D warnings`
3. `cargo test --workspace --locked`
4. BPF 工具链检查：若缺少 `nightly` 或 `bpf-linker`，打印明确的 `SKIP` 并以 0 退出（S1 阶段 BPF feature 尚无实现）；存在时再执行 `cargo +nightly check -p antibody-collector-linux --features bpf`。

GitHub Actions 工作流 `.github/workflows/ci.yml` 在 Ubuntu + stable 上调用同一脚本，等价于离线可重复的核心检查。

## 3. Crate 边界

- 严格遵循架构文档 4.1 的依赖方向表（见 README）。新增内部依赖前先确认方向，`crates/antibody-cli/tests/workspace_boundaries.rs` 会断言实际依赖与允许集合一致且无环。
- `antibody-types` 不依赖任何内部 crate，且不做 I/O。
- `antibody-engine` 只通过 `antibody_store::Store` trait 访问持久化，不直接打开 SQLite、不直接 `kill`。
- `antibody-source` 不感知检测逻辑；`antibody-store` 不感知规则。
- 契约 trait 关键签名：
  - `antibody_source::EventSource`（`next_batch` / `health` / `capabilities`）
  - `antibody_store::Store`（`ingest_run` / `insert_events` / `record_decision` / `upsert_alert` / `insert_feedback` / `load_active_baseline` / `snapshot_health`）
  - `antibody_engine::RuleEngine`（`reload_rules` / `reload_baseline` / `reload_suppressions` / `process` / `flush`）
  - `antibody_response::ResponseExecutor`（`mode` / `execute`）
  - `antibody_agent::ControlHandler`（`handle`）
- 错误统一使用 `antibody_types::ErrorCode` 的固定集合（架构 5.5），各 crate 通过 `type XxxError = antibody_types::ApiError` 复用同一 wire 结构。

## 4. Schema 变更流程

1. 修改 `schemas/antibody.<name>.v1.schema.json`。
2. 在同一 major 内只允许**新增可选字段**；必填字段、类型与枚举语义冻结，消费者必须忽略未知字段（schema 默认不设置 `additionalProperties: false`）。
3. 破坏性变更必须升 `/v2`，并在 `schemas/CHANGELOG.md` 写明迁移方式与双读窗口；不支持的 major 入口返回 `E_SCHEMA_UNSUPPORTED`。
4. 同步更新 `antibody-types` 的类型/常量（schema JSON 通过 `include_str!` 编译进 `antibody_types::schema::schema_json`）与 `fixtures/` 样例。
5. 运行 `cargo test --workspace`：`schema_fixtures` 会校验所有 fixtures，`roundtrip` 会校验领域类型序列化与 fixture 值级一致。

## 5. Fixtures 约定

- `fixtures/traces/*.ndjson`：首行 `antibody.trace.v1` header，随后每行一个 `antibody.event.v1` 事件；`trace.seq` 从 1 连续递增，`ts` 非递减，header `event_count` 等于事件行数。
- `fixtures/events|alerts|status|rules|baselines/*.json`：各对应 schema 的样例，全部被测试自动发现并校验。
- `fixtures/baselines/baseline-v1.json` 的 `baseline_id` 由 canonical JSON 哈希计算；测试同时断言 `Baseline::compute_id()` 与其一致。
- `fixtures/alerts/sample-alert.json` 的 `dedupe_key`/`alert_id` 由 `antibody_types::id` 的 v1 算法复算并断言一致。
- 确定性 ID 算法：
  - `dedupe_key = sha256(rule_id + "|" + 按字典序排序、逗号连接的全部 evidence event_id)`
  - `alert_id = "al_" + first16hex(sha256(rule_id + "|" + dedupe_key))`
  - `baseline_id = "bl_" + first16hex(sha256(canonical_json(不含 baseline_id 与 generated_at 的 baseline)))`
  - canonical JSON：递归按对象 key 字典序排序后紧凑序列化（无多余空格）。

## 6. 后续阶段落点

| 阶段 | 主要落点 |
|---|---|
| S2 | `antibody-source` 的 `ReplaySource`/`Normalizer`/`TraceWriter`；`antibody-store` 的 `SqliteStore` 与迁移；`replay`/`events`/`doctor` 命令 |
| S3 | `antibody-engine::rules` 规则加载/编译/求值与告警生成；`alerts` 命令 |
| S4 | `antibody-engine::baseline`、`baseline learn` 与 R004 序列规则 |
| S5 | `antibody-agent` 常驻运行时、UDS 控制面、热加载与录制；`status`/`mode`/`response-mode`/`rules reload` |
| S6 | `antibody-response` 四类执行器与 block 护栏；`--replay-actions=os` |
| S7 | `feedback mark`、`suppressions list`、抑制热生效 |
| S8 | `antibody-collector-linux` eBPF 实现（`bpf` feature + nightly/bpf-linker） |
| S9/S10/S11 | 验收自动化（`tests/e2e/`）、契约评审、文档定稿 |

## 7. 已知契约待确认点（S1 发现）

- 架构文档 5.4 的 R004 置信度示例为 `0.9` 且带 2 个 deviation 维度，但 5.4 同时给出简化公式 `confidence = min(0.95, base_confidence + 0.05 × deviation_count)`（按该公式 2 维应为 `0.95`；第 8 节表格又写 `0.85 (+0.05/偏离维度，上限 0.95 → 0.90)`）。S1 只冻结 schema 为 `number [0,1]`，不实现计算；S3/S4 实现前需架构侧明确采用“维度个数”还是“权重和”公式，并统一示例数值。
