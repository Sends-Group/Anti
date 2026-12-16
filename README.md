# Antibody V1

LLM-agent-driven single-host security triage and response assistant, built on a **Cordis**
(TypeScript plugin framework) service graph. Antibody collects host event metadata
(process / file / network connection), builds candidate cases from deterministic attention
signals, lets a **Triage Agent** investigate with a fixed read-only tool set and a single
OpenAI-compatible model endpoint, and applies policy-gated responses
(`dry-run` / `notify` / `block`, default `notify`).

- Architecture SSOT: workspace doc *Antibody V1 架构设计：AI 驱动、Cordis 插件化与 MVP 契约* (v2, rev 3)
- Requirements SSOT: workspace doc *Antibody V1 需求分析* (v2, rev 2)
- This repository is at **N7 (SEND-21)**: on top of the N1 skeleton (SEND-15), N2 store/event
  pipeline (SEND-16), N3 baselines/signals/Cases (SEND-18), N4 LLM seam (SEND-17), N5 fixed
  read-only tools (SEND-19) and N6 Triage Agent (SEND-20), it ships `antibody.alert.v1`
  generation, `response/request` policy arbitration, dry-run / notify / simulated / guarded OS
  response executors, `response/executed` audit and alert query/export commands.

## What N1 ships

- pnpm + TypeScript monorepo with package skeletons:
  `core`, `store`, `policy`, `source`, `cases`, `llm`, `tools`, `triage`, `memory`, `response`,
  `control`, `cli`, `testkit`.
- `@antibody/core`: zod validators + Typescript types mirroring every JSON Schema, fixed error
  codes, deterministic canonical JSON + id/hash helpers (`case_id`, `alert_id`, `analysis_id`,
  `baseline_id`, `verdict_hash`, replay `event_id`, ULID), argv/`KEY=VALUE` redaction,
  profile validation (`live` / `replay` / `test`), typed Cordis events, prompt leakage scanner.
- Cordis root Context + profile assembly (`createProfileContext`) loading the service graph via
  `inject`, reversible `ctx.effect()` lifecycles, typed events and `ctx.isolate()`.
- `schemas/` — all 13 `antibody.*.v1` JSON Schemas (draft 2020-12) plus `CHANGELOG.md` and
  compatibility rules. They are the sole machine-readable contract.
- `fixtures/` — clean/attack traces, baseline, case, verdicts for all three origins, alerts,
  status, memory suppression, cassettes (including a recorded error entry), control messages,
  collector messages and reference profile configs. Every fixture validates against both JSON
  Schema and zod.
- `prompts/triage-v1.md` — generic system prompt containing no fixture-specific sample strings.
- CLI: `antibody --help`, `antibody profile list`, `antibody profile validate <profile>
  --config <file>`, plus the N2 commands `antibody replay`, `antibody events list|show` and
  `antibody doctor`.
- Offline CI (`pnpm build && pnpm test`) with zero external network access and no API key.

## What N3 ships (SEND-18)

- **Deterministic baselines (`antibody.baseline.v1`)**: learn from a clean trace or normalized
  events — `processes` (exe/sha256/uid/argv0/parent_exes/count), `destinations` (outbound
  endpoints grouped to IPv4 /24 with proto/port/count) and `sensitive_reads` (open/read paths
  matching configured globs); canonical sorting; `baseline_id = bl_ + hex16(sha256(canonical
  content))` so repeated learn over the same trace yields the same id (A1). Replay learn uses the
  trace's last event time as `generated_at`. Persisted in `baselines` with a unique active pointer;
  `baseline activate` validates the record first, atomically bumps the persistent generation
  (`baselines.version`) and swaps the in-memory snapshot without restarting the process (PID
  unchanged). Invalid/unknown/tampered baselines fail with `E_BASELINE_INVALID` and keep the
  previous active baseline and generation.
- **`ctx.cases` service (`@antibody/cases`)**: in-memory process correlation table
  (`pid + start_time_ticks` snapshots/lineage); four deterministic candidate signals
  `SIG_WRITABLE_EXEC` (writable paths + `trusted_exes`), `SIG_SENSITIVE_ACCESS` (open/read globs),
  `SIG_NONBASELINE_EGRESS` (outbound destination outside the active baseline for that exe) and
  `SIG_BASELINE_DEVIATION` (lineage absent from the active baseline); actor event-time window
  aggregation (`signals.window_ms`, default 60s) with watermark and EOF flush; deterministic
  `case_id = case_ + hex16(sha256(trace_id|host + pid + start_time_ticks + first trigger event_id))`;
  bounded metadata-only context packet (`process_tree` max 64, sorted unique `file_paths` /
  `remote_endpoints`, event count/time range); Case persisted as `queued` and `case/created` emitted.
  `learn` mode never builds Cases; `detect` without signals builds none; no LLM is called while
  building Cases.
- **CLI**:
  - `antibody baseline learn --from-trace <clean trace> [--data-dir <dir>] [--no-activate]`
    (ingests the trace events and persists the baseline; activates by default)
  - `antibody baseline list|show [id]|export [id] [--output <file>]|import <file> [--activate]`
  - `antibody baseline activate <baseline_id>` (offline DB activation; same validation semantics)
  - `antibody replay <trace> --mode learn|detect` (default `detect`; attack trace detect creates
    one deterministic queued Case matching `fixtures/cases/attack.case.json`, clean creates none)
  - `antibody cases list [--status <status>] [--limit <n>]` and `antibody cases show <case_id>`
- **Tests**: `packages/cases/test/cases.test.ts` (baseline fixture match, hot activation/restart,
  invalid baseline preservation, attack Case/fixture match, signal switches/globs/`trusted_exes`,
  window split/EOF flush, redaction, no LLM audit rows) and
  `packages/cli/test/baseline-cli.test.ts` (A1/A2 flows through the CLI).

## What N6 ships (SEND-20)

- **Persistent queue worker (`ctx.triage`)**: consumes persisted `queued` Cases in order with
  default concurrency 1; `start()` enables the background worker (also triggered by `agent/ready`)
  and `drain()` processes the persistent queue plus scheduled work to completion for replay. The
  `case/created` listener only schedules work synchronously, so model latency never blocks event
  ingestion (`status()` exposes `running/active/pending/queued/max_active/processed/last_error`).
- **`prompt/collect` waterfall assembly**: loads `prompts/<prompt_version>.md` (generic, no fixture
  sample strings), appends the policy/action availability section, required output schema and a
  human-authored memory precedent section (when `retrievePrecedents(case)` returns hints), then
  lets `prompt/collect` listeners add/override sections. The user message wraps the model-visible
  Case projection (volatile `run_id` omitted for deterministic replay) between
  `<<<UNTRUSTED_EVENT_DATA>>>` and `<<<END_UNTRUSTED_EVENT_DATA>>>`.
- **Bounded agent loop**: `temperature: 0`, per-Case budgets from policy (`max_steps`,
  `max_tool_rounds`, `token_budget`, `case_deadline_ms`), `AbortSignal` wired to both LLM calls and
  tool execution, fixed read-only tools via `ctx.tools.modelSchemas('triage')` /
  `ctx.tools.execute(...)`. Tool denials (`E_TOOL_DENIED`) are returned to the model and audited;
  budget/step/tool-round/token/deadline limits stop the loop deterministically (no infinite loop).
- **Verdict.v1 validation + one repair retry**: validates candidate fields/enums, rejects
  model-supplied runtime metadata (`analysis_id`, `model_meta`, `verdict_hash`, target fields…),
  checks every `evidence_refs` event/memory exists and lies inside the bounded Case scope, enforces
  suspicious/malicious event evidence and action invariants (`none`/`block_process`), then fills
  runtime `model_meta`, usage/latency/steps and deterministic `verdict_hash` (normalized
  case/origin/verdict/severity/confidence/sorted evidence ids/action/model versions; ignores free
  text, time, run and analysis ids). Invalid output gets one repair turn; a second failure degrades.
- **Degraded fallback (`degraded_fallback`)**: model unavailable/timeout/invalid output after retry,
  budget exhaustion or open circuit produces a deterministic non-AI verdict (`ai_generated=false`,
  `model_meta=null`, `verdict=suspicious`, confidence `0.3`, severity high for sensitive access +
  non-baseline egress else medium, `recommended_action=notify` only, never `block_process`) citing
  only real trigger signal events. `status.llm` becomes degraded and the next successful call
  restores `available` (AI path). Cassette miss/mismatch and config/prompt errors stay hard failures
  (`case.status=error`, error rethrown) instead of degrading.
- **Memory integration hooks**: before any LLM call `ctx.memory.checkSuppression(case)` (when
  implemented by N8) is honored deterministically: `memory_suppression` verdict (`suppressed`,
  `info`, confidence `1`, action `none`, `model_meta=null`), `evidence_refs` citing the memory id,
  Case `suppressed`/`suppressed_by`, zero LLM calls and zero `llm_steps`. Non-suppressed Cases call
  `ctx.memory.retrievePrecedents(case)` and persist/attach `memory_hints` for prompt citation.
- **Full audit + events**: `llm_steps` rows for every `llm_request`, `tool_call` (via N5), one
  `validation_retry`, and `fallback`; `verdict/created` emitted for all three origins and typed
  `agent/step` progress events emitted for requests/tools/validation retries/fallback/verdict.
- **Replay drain + CLI**: `replayTrace` accepts optional `cassette` and `drain` options; CLI
  `antibody replay <trace> --cassette <file> --drain` loads an offline cassette and drains triage
  (`fixtures/cassettes/attack-chain.cassette.json` re-recorded with the real N5 `tools_version`
  and N6 request hashes).
- **Tests**: `packages/triage/test/triage.test.ts` (A2 cassette attack + tool trace + real evidence
  coverage, two-run hash/evidence stability, A3 step/tool/token/deadline budgets, repair retry,
  fabricated reference/unauthorized action rejection, A7 degraded fallback + recovery + non-blocking
  ingest, cassette miss hard failure, tool denial, memory suppression gate, prompt/collect waterfall
  + precedents + memory refs, worker concurrency, dispose cleanup, candidate validation and hash).

## What N7 ships (SEND-21)

- **`ctx.response` service (`@antibody/response`)**: listens to `verdict/created` and generates
  `antibody.alert.v1` only for `analysis_origin ∈ {ai, degraded_fallback}` verdicts of
  `suspicious`/`malicious` severity (benign and `memory_suppression` produce no alert or action).
  `alert_id = al_ + hex16(sha256(case_id))`, `alerts.case_id UNIQUE` and deterministic evidence/
  entity derivation make repeated replay idempotent; evidence refs are enriched with real event
  `ts`/`event_kind` from the store, entities come from the Case context, and redaction metadata
  records the applied rules. Degraded-fallback alerts are explicitly non-AI (`ai_generated=false`,
  `degraded_reason`, `model_meta=null`) and notify-only.
- **Policy arbitration (`response/request` waterfall)**: default `notify` records the alert and
  emits a JSON notify log line (`<data_dir>/logs/agent.jsonl`) with no OS side effects and
  downgrades any recommendation (including `block_process`); `dry-run` records a rehearsal
  (`dry_run`, `simulated`/`would_execute`) with neither notify output nor OS action; `block`
  requires explicit `enabled` + `confirmed` policy (config validation and runtime defense) and
  only reaches an executor when origin is `ai`, verdict is suspicious/malicious, action is
  `block_process`, severity/confidence meet thresholds, and the target is the Case subject.
  `degraded_fallback` is always forced to notify and can never block or use the OS executor.
- **Executors**: `DryRunExecutor`, `NotifyExecutor`, `SimulatedExecutor` (replay default) and
  `OsExecutor`. Replay uses the simulated executor unless `replay.actions=os` /
  `--replay-actions=os` is explicitly set (live uses `os` by default, still gated).
- **`OsExecutor` guardrails**: refuses pid ≤ 1, the agent process itself/parent, non-subject
  targets, `protected_exes`, active-baseline protected exes and kernel threads (pid 2 /
  `PF_KTHREAD` / kthreadd children); reads `/proc/<pid>/stat` and requires `starttime` to equal
  `subject.start_time_ticks` exactly (PID-reuse protection); missing/zombie targets are
  `already_exited`; otherwise `SIGTERM` → 500ms grace → `SIGKILL` only if the same process is
  alive. Guardrail rejections record `E_BLOCK_REFUSED` (`refused`) and signal/OS errors record
  `E_BLOCK_FAILED` (`failed`) without further signals; every outcome is persisted in
  `response_actions` and emitted as `response/executed`.
- **Idempotent response audit**: `response_actions UNIQUE(alert_id, idempotency_key)` with
  `idempotency_key=alert_id`; re-running an alert returns the first recorded result without
  signalling again. `alerts` + `response_actions` are committed in one transaction.
- **CLI**: `antibody replay` gains `--response-mode <dry-run|notify|block>`, `--confirm-block`
  (explicit confirmation required for block) and `--replay-actions <simulated|os>`; new
  `antibody alerts list [--origin|--case-id|--limit]`, `antibody alerts show <alert_id>`
  (analysis + evidence events/memories + `llm_steps` tool audit + response actions) and
  `antibody alerts export [--origin|--case-id|--output <file>]`.
- **Tests**: `packages/response/test/response.test.ts` (alert.v1 evidence/entities/idempotency,
  A4 no-alert paths, dry-run/notify/block/simulated/OS flows, thresholds, explicit confirmation,
  all guardrail refusals, signal failure audit, degraded fallback never blocks, waterfall
  override, `planResponse` units and Linux `/proc` harmless-target integration) and
  `packages/cli/test/alerts-cli.test.ts` (CLI replay modes, alerts list/show/export, idempotency
  and guarded OS path). The policy prompt section is now response-mode independent so the same
  cassette replays across dry-run/notify/block verification.

## What N5 ships (SEND-19)

- **Fixed read-only tool registry (`ctx.tools`, `@antibody/tools`)**: registers the six built-in
  tools `get_case`, `query_events`, `get_process_tree`, `get_file_metadata`,
  `get_network_summary`, `get_baseline` (`search_memory` stays reserved for N8 registration);
  registration is restricted to the frozen 7-name allowlist — any other tool name fails with
  `E_CONFIG_INVALID` (and policy config validation rejects unknown tools the same way).
  Registrations are reversible Cordis effects/disposers with no residue on unload.
- **Model-facing JSON Schemas & consistent runtime validation**: each tool's parameters schema
  is the exact schema used by the pre-execute validator (type/enum/pattern/range/required/
  additionalProperties/anyOf), so model schemas and runtime checks cannot drift.
  `ctx.tools.modelSchemas()` returns only policy-enabled, registered, read-only tools.
- **`tools_version` fingerprint**: deterministic `tools-<hex16(sha256(canonical(schema set)))>`
  over the enabled/registered model-facing schemas; propagated to `ctx.llm.status().tools_version`
  and recorded on every tool call audit row. Enabling/disabling a tool or changing a definition
  changes the version visibly.
- **Waterfall pipeline**: `tools/pre-execute` (allowlist → read-only → policy enable →
  argument schema → Case scope binding) → `tools/execute` (bounded timeout, around hooks) →
  tool handler → `tools/post-execute` (recursive redaction, forbidden content-key stripping,
  size-bounding, result validation). Denials return `ToolResult` with
  `error_code=E_TOOL_DENIED`; timeouts return `E_TOOL_TIMEOUT`; results larger than the
  configured cap (default 16 KiB) are replaced by a valid truncated JSON envelope.
- **Bounded read-only tools**: all queries are bound to the Case window (with a capped
  scope extension, default 5 min), return metadata only, and never read or return file
  contents. `query_events` supports kind/pid/path glob/remote filters, limit default 100 /
  max 500, opaque cursor pagination and scan caps; `get_process_tree` bounds depth ≤ 8;
  `get_file_metadata` aggregates operations/sizes/pids/exes for path/glob/pid;
  `get_network_summary` compares endpoints with active baseline destinations;
  `get_baseline` filters baseline collections by exe/pid and deviations by signal;
  `get_case` returns the current Case packet plus baseline count summary.
- **Call audit in `llm_steps`**: every call (ok / truncated / denied / timeout / error) writes
  `kind=tool_call` with `case_id`, `analysis_id`, `run_id`, `step`, `prompt_version`,
  `tools_version`, `tool_name`, `tool_version`, redacted `tool_args_digest`, `tool_status`,
  `error_code`, `latency_ms` and `usage_json` (`result_bytes`, `truncated`, `redacted`).
- **Tests**: `packages/tools/test/tools.test.ts` (fixture tool calls for filtering/windows/
  limits/redaction/no file contents; unknown/disabled/unregistered/non-read-only/out-of-scope
  `E_TOOL_DENIED`; timeout and large-result truncation audits; schema consistency;
  `tools_version` visibility; waterfall hooks; disposer/effect cleanup).

## What N2 ships (SEND-16)

- **`ctx.store` + SQLite (`@antibody/store`)**: `node:sqlite` driver (no new native dependency),
  WAL mode, versioned `schema_migrations` and all v1 tables (`events`, `cases`, `analyses`,
  `llm_steps`, `alerts`, `feedback`, `memory_items`, `response_actions`, `baselines`,
  `config_events`, `runs`), single-writer guard (`E_DB_BUSY`), read-only WAL readers, event
  retention (`pruneEvents`), and filtered event queries (trace/kind/pid/source/time range,
  order, paging).
- **Normalizer (`@antibody/source`)**: `antibody.event.v1` validation, deterministic replay
  `event_id` completion (`ev_<sha256(trace_id)[:8]>_<seq:08d>`), ULIDs for live/test, trace
  metadata fill, relative path normalization against `cwd`, sensitive flag/`KEY=VALUE` redaction
  at ingest, unknown fields (including file content) dropped.
- **`source-replay` + `TraceWriter`**: whole-file trace validation before any write
  (`E_TRACE_INVALID` / `E_SCHEMA_UNSUPPORTED` / `E_TRACE_NOT_FOUND`), non-decreasing `ts`,
  duplicate `seq`/trace-id mismatch rejection, EOF batching, `event/ingested` publication;
  `--record <trace>` writes a redacted `antibody.trace.v1` file directly consumable by replay.
- **CLI**: `antibody replay <trace> [--data-dir <dir>] [--ephemeral] [--record <file>]`,
  `antibody events list [--trace-id|--kind|--pid|--source|--from|--to|--order|--limit|--offset]`,
  `antibody events show <event_id>`, and `antibody doctor [--profile <p>] [--strict]` (exits 2
  when degraded). Replay is **ingest-only** in N2; triage/response wiring lands in N6–N9.

Not yet implemented (owned by N8–N10): feedback/memory service, UDS daemon/config hot
reload, Linux collector sidecar.

## Layout

```
packages/          workspace packages (Cordis services + core contracts + CLI + testkit)
schemas/           antibody.<name>.v1 JSON Schemas + CHANGELOG.md
profiles/          profile seam documentation (live / replay / test)
prompts/           versioned prompt templates (no fixture sample strings)
fixtures/          deterministic contract fixtures used by tests and downstream issues
.github/workflows/ offline CI
```

## Develop / verify offline

Requires Node >= 22 and pnpm 10.

```bash
pnpm install --frozen-lockfile   # locked Cordis version: cordis 4.0.0-rc.15 (exact)
pnpm build                       # tsc -b across workspace packages
pnpm test                        # vitest: contracts, fixtures, profiles, Cordis lifecycle, CLI
node packages/cli/dist/bin.js --help
node packages/cli/dist/bin.js profile validate replay --config fixtures/configs/policy.replay.json
node packages/cli/dist/bin.js baseline learn --from-trace fixtures/traces/clean.trace.ndjson --data-dir /tmp/antibody-demo
node packages/cli/dist/bin.js replay fixtures/traces/attack.trace.ndjson --data-dir /tmp/antibody-demo --cassette fixtures/cassettes/attack-chain.cassette.json --drain
node packages/cli/dist/bin.js cases list --data-dir /tmp/antibody-demo --status queued
node packages/cli/dist/bin.js events list --data-dir /tmp/antibody-demo --kind file.access
node packages/cli/dist/bin.js alerts list --data-dir /tmp/antibody-demo
node packages/cli/dist/bin.js alerts show al_876c90b4ef564b34 --data-dir /tmp/antibody-demo
node packages/cli/dist/bin.js doctor --data-dir /tmp/antibody-demo --strict
```

Tests never open a network connection and never read API keys; the model/network seams are pure
test doubles in `replay` / `test` profiles.

## Safety defaults (frozen in `policy.v1` and `validatePolicy`)

- `mode=detect`, `response_mode=notify`, `block.enabled=false` by default; `block` requires
  explicit `enabled` + `confirmed` and is gated by the response policy layer (N7).
- A single OpenAI-compatible endpoint, localhost by default; any non-localhost endpoint requires
  `llm.endpoint_confirmed=true`. Replay additionally requires explicit confirmation before using
  a real endpoint instead of the cassette double.
- Fixed read-only tool allowlist (7 tools) — models cannot add or modify tools.
- Events, cases, prompts, alerts and audits carry metadata only; file contents, environment
  values and plaintext credentials are never collected. Sensitive flags / `KEY=VALUE` pairs are
  redacted to `***`.
- Degraded fallback (`degraded_fallback`) and memory suppression (`memory_suppression`) records
  are explicitly non-AI (`ai_generated=false`, `model_meta=null`); fallback is notify-only and
  can never request or execute `block_process`.

## Cordis notes

- Pinned runtime dependency: `cordis@4.0.0-rc.15` (exact; see `pnpm-lock.yaml`).
- Plugin pattern used by skeletons: `Service` subclasses bound to stable `ctx.<key>` names with
  static `inject` dependency lists (`ctx.store`, `ctx.policy`, `ctx.sources`, `ctx.cases`,
  `ctx.llm`, `ctx.tools`, `ctx.triage`, `ctx.memory`, `ctx.response`, `ctx.control`).
- Typed events are declared via TypeScript declaration merging in `@antibody/core` (`event/ingested`,
  `case/created`, `prompt/collect`, `llm/pre-request`, `tools/*`, `verdict/created`,
  `response/*`, `memory/updated`, `feedback/recorded`, `policy/updated`, `status/collect`,
  `agent/ready`, `agent/stopping`), each with a fixed dispatch mode (`emit` / `parallel` /
  `waterfall`).
- Registrations and resources must go through `ctx.effect()`/`ctx.on()` and return disposers so
  reload/teardown unwinds in reverse order with no residue. Tests cover inject ordering, LIFO
  effect disposal, waterfall/emit/parallel dispatch, `ctx.isolate()` realms and reload without
  leftover listeners/tools/adapters.
