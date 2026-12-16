# Antibody V1

LLM-agent-driven single-host security triage and response assistant, built on a **Cordis**
(TypeScript plugin framework) service graph. Antibody collects host event metadata
(process / file / network connection), builds candidate cases from deterministic attention
signals, lets a **Triage Agent** investigate with a fixed read-only tool set and a single
OpenAI-compatible model endpoint, and applies policy-gated responses
(`dry-run` / `notify` / `block`, default `notify`).

- Architecture SSOT: workspace doc *Antibody V1 架构设计：AI 驱动、Cordis 插件化与 MVP 契约* (v2, rev 3)
- Requirements SSOT: workspace doc *Antibody V1 需求分析* (v2, rev 2)
- This repository is at **N1 (SEND-15)**: monorepo/Cordis skeleton, all `v1` contract schemas,
  fixtures, generic prompt, offline CI and test baseline.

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
- CLI skeleton: `antibody --help`, `antibody profile list`, `antibody profile validate <profile>
  --config <file>`.
- Offline CI (`pnpm build && pnpm test`) with zero external network access and no API key.

Not yet implemented (owned by N2–N10): SQLite store, replay/normalizer, baseline/signals/cases,
LLM adapters, tool pipeline, triage loop, alert/response executors, feedback/memory, UDS daemon,
Linux collector sidecar.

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
