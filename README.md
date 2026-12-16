# Antibody

为网络安全搭建一套类免疫系统的动态防御体系：**单机主机侧、完全离线、可解释的行为检测与响应闭环**。

> 当前状态：**S1 仓库脚手架与 Schema 契约**。Cargo workspace、crate 边界骨架、JSON Schema、领域类型与 fixtures 已落地；CLI 子命令目前是显式返回“未实现”的骨架（不会伪装成功），具体能力按 S2–S8 逐步补齐。

## V1 范围（摘要）

- **做**：单机常驻 Agent + CLI 控制面；三类 P0 事件（`process.exec` / `file.access` / `net.connect`）的实时采集与**离线回放同一接口**；`learn` 基线、`detect` 检测（R001–R004 + B001 偏离）；带证据链与确定性置信度的告警；`dry-run` / `notify`（默认）/ `block`（显式开启）三档响应；反馈抑制与规则/基线热加载；本地 SQLite 持久化。
- **不做**：网络流量分析/IDS/TLS 解密、代码供应链扫描、多机管理/SaaS、Windows、内核模块/内存取证、自动修复、自研/在线 ML、云端情报或规则分发。

需求与架构 SSOT（知识库文档，对应 SEND-2）：

- 《Antibody V1 需求分析：范围界定、数据来源与 MVP 验收草案》
- 《Antibody V1 架构设计：免疫机制映射、技术选型与模块契约》（模块边界与 schema 契约以第 4/5 节为准）

## 仓库结构

```
Cargo.toml                      # workspace
crates/
  antibody-types/               # 领域类型、schema 常量、ID/哈希、canonical JSON、脱敏策略、错误码
  antibody-store/               # SQLite 持久化契约（S2 实现）
  antibody-source/              # EventSource / ReplaySource / TraceWriter / Normalizer 契约（S2 实现）
  antibody-collector-linux/     # Linux eBPF 采集器骨架（S8 实现，bpf feature 默认关闭）
  antibody-engine/              # 规则引擎 / 基线偏离 / 抑制契约（S3/S4/S7 实现）
  antibody-response/            # ResponseExecutor 契约与四类执行器骨架（S6 实现）
  antibody-agent/               # 常驻 Agent 装配与控制面（S5 实现）
  antibody-cli/                 # clap 子命令骨架，二进制名 `antibody`
schemas/                        # event/alert/status/trace/rule_pack/baseline v1 JSON Schema + CHANGELOG
fixtures/                       # clean/attack trace、规则包、基线、事件/告警/状态样例
docs/                           # 开发说明
scripts/                        # 本地/CI 检查脚本
packaging/                      # systemd/离线安装占位（后续阶段）
tests/e2e/                      # 端到端验收脚本占位（S9）
```

### Crate 依赖方向（架构 4.1）

| Crate | 依赖的内部 crate |
|---|---|
| `antibody-types` | 无 |
| `antibody-store` | `types` |
| `antibody-source` | `types` |
| `antibody-collector-linux` | `types`, `source` |
| `antibody-engine` | `types`, `store` |
| `antibody-response` | `types`, `store` |
| `antibody-agent` | `types`, `store`, `source`, `collector-linux`, `engine`, `response` |
| `antibody-cli` | `types`, `store`, `agent` |

依赖方向与无环性由 `cargo test` 中的 `workspace_boundaries` 测试锁定。

## 快速开始

前置：Rust **stable** 工具链（`rustfmt`、`clippy` 组件）。

```bash
# 查看 CLI 子命令骨架
cargo run -p antibody-cli -- --help

# 格式化 / lint / 测试（全部测试离线运行，不访问网络）
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 或使用统一脚本（BPF 工具链缺失时显式 SKIP）
./scripts/ci.sh
```

`antibody --help` 暴露的子命令骨架：`replay`、`agent run`、`status`、`doctor`、`events list`、`alerts list|show|export`、`rules list|validate|reload`、`baseline learn|list|show|activate|export|import`、`feedback mark`、`suppressions list`、`mode get|set`、`response-mode get|set`。除 `--help` / `--version` 外，各命令在 S1 中明确返回退出码 1 与“not implemented yet（计划阶段）”，不会静默成功。

## Schema 契约与 fixtures

- `schemas/antibody.{event,alert,status,trace,rule_pack,baseline}.v1.schema.json` 是唯一机器可读契约；版本兼容规则见 [`schemas/CHANGELOG.md`](schemas/CHANGELOG.md)。
- `fixtures/` 中的每份样例都在 `cargo test` 中同时经过：
  1. 对应 JSON Schema 校验（`jsonschema`）；
  2. `antibody-types` 领域类型反序列化 → 序列化 → 值级回比（lossless round-trip）；
  3. 确定性 ID 复算（`baseline_id`、`dedupe_key`、`alert_id`）。
- Trace fixtures 为 `antibody.trace.v1` NDJSON：首行 header，随后每行一个 `antibody.event.v1` 事件；`trace.seq` 为 1 起始行号，`ts` 非递减，`event_count` 与事件行数一致。

## 开发说明

见 [`docs/development.md`](docs/development.md)：工具链准备、离线 CI、schema 变更流程、fixture 增补、BPF crate 隔离策略与各阶段实现落点。

## 安全与隐私红线

- 事件与告警只记录元数据，不记录文件内容、凭据明文、环境变量值或网络载荷。
- argv 在 `Normalizer` 入口按 policy `v1` 脱敏（敏感 flag 值与 `KEY=VALUE` 项替换为 `***`），实现与单测在 `antibody-types::redaction`。
- 默认响应档位是 `notify`；`block` 必须显式开启；回放默认模拟执行（`--replay-actions=simulate`），不会触碰真实进程。
