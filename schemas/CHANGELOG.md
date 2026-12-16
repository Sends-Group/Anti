# Antibody Schema CHANGELOG

All contracts are versioned identifiers of the form `antibody.<name>.v<major>`.
The JSON Schemas in this directory (`schemas/<name>.v1.schema.json`, draft 2020-12) are
the single machine-readable contract; `@antibody/core` mirrors them with zod validators and
TypeScript types, and both sides are checked against the repository fixtures in CI.

## Compatibility rules (v1)

1. **Same major: additive only.** New fields must be optional. Consumers MUST ignore unknown
   fields (all schemas permit additional properties) so a v1 writer with newer optional fields
   stays readable by older v1 consumers.
2. **Frozen semantics.** Required field sets, value types, enum values and validation bounds
   (patterns, ranges, cross-field invariants) are frozen for the lifetime of v1. Changing any of
   them is a breaking change and requires `/v2`.
3. **Breaking changes bump the major.** A breaking change publishes `antibody.<name>.v2`,
   updates this changelog with migration notes, and keeps a dual-read window (both majors accepted
   by readers) as documented in the v2 entry.
4. **Unsupported majors are rejected.** A record whose `schema` identifier carries an unsupported
   major (or an unknown name/malformed identifier) is rejected with `E_SCHEMA_UNSUPPORTED` and
   never silently coerced.
5. **Persisted records carry `schema`.** Every stored event, case, analysis, alert, memory item,
   baseline and audit record keeps its schema identifier so exports remain self-describing.
6. **Privacy is structural.** Contracts carry metadata only: no file contents, environment
   values or plaintext credentials. Sensitive argv flags and sensitive `KEY=VALUE` pairs are
   redacted at Normalizer entry and again at `llm/pre-request` (`***`). API keys are referenced
   only by environment variable name (`llm.api_key_env`) and never persisted, logged, audited or
   written to cassettes.
7. **Non-AI origins are explicit.** `degraded_fallback` and `memory_suppression` records must set
   `ai_generated=false` and `model_meta=null`; fallback records are notify-only and can never
   request or execute `block_process`. Normal-path alerts require `analysis_origin=ai`.

## v1 — 2026-12-16

Initial V1 contract set (N1). 13 schemas:

| File | Schema identifier | Summary |
| --- | --- | --- |
| `event.v1.schema.json` | `antibody.event.v1` | Normalized host event envelope. P0 kinds `process.exec`, `file.access`, `net.connect`; P1 kinds `auth.session`, `persistence.change` are reserved placeholders and disabled in V1. Every event embeds a full process snapshot (`start_time_ticks` guards PID reuse). File payloads carry path/op/flags metadata only; net payloads carry endpoint metadata only. Replay event ids are preserved or deterministically completed as `ev_<trace_sha8>_<seq:08d>`; live events use 26-char ULIDs. |
| `trace.v1.schema.json` | `antibody.trace.v1` | First line header of a NDJSON trace file; each following line is an `antibody.event.v1` object. Trace timestamps are non-decreasing. `--record` output is directly replayable. |
| `case.v1.schema.json` | `antibody.case.v1` | Candidate triage case: deterministic `case_id`, event-time window, attention signals (`SIG_*`), subject snapshot, bounded metadata-only context, baseline reference, memory hints and queue status. |
| `verdict.v1.schema.json` | `antibody.verdict.v1` | Triage record for `ai`, `degraded_fallback` or `memory_suppression`. Cross-field invariants: `ai` requires `ai_generated=true` + `model_meta` + `degraded_reason=null`; fallback is `suspicious`, confidence `0.3`, `recommended_action=notify`; memory suppression is `suppressed`/`info`/confidence `1.0`/`none` and cites a memory item; suspicious/malicious verdicts require an event reference. |
| `alert.v1.schema.json` | `antibody.alert.v1` | Alert generated only from `ai` or `degraded_fallback` analyses. References analysis + evidence event/memory ids with metadata; carries entities, trigger signals, response info, model metadata and redaction tags. Fallback alerts are notify-only and never plan/execute `block_process` or use the OS executor. |
| `status.v1.schema.json` | `antibody.status.v1` | Aggregated status/health snapshot shared by `status --json`, `doctor` and `health.json`: agent, mode/response mode, degraded reasons, sources (with `events_lost`/reason), LLM health, case counts, analysis counts, baseline, memory, policy, store and pipeline counters. |
| `cassette.v1.schema.json` | `antibody.cassette.v1` | Recorded/scripted LLM response set for the cassette adapter, keyed by `(case_id, step)` + `request_hash`. Missing entries or hash mismatches fail hard and never touch the network. |
| `llm_cassette_entry.v1.schema.json` | `antibody.llm_cassette_entry.v1` | One cassette entry: case/step/request hash, prompt/tools/model versions, response (`content`, `tool_calls`, `finish_reason`, `usage`) or a recorded error (`E_LLM_UNAVAILABLE`/`E_LLM_TIMEOUT`/`E_LLM_RESPONSE_INVALID`) enabling offline verification of the degraded fallback path. |
| `baseline.v1.schema.json` | `antibody.baseline.v1` | Deterministic learned baseline (`processes`, `destinations`, `sensitive_reads`, optional stats). `baseline_id` hashes canonical content excluding `baseline_id`, `generated_at` and trace metadata so repeated learn runs over the same clean trace agree. |
| `memory.v1.schema.json` | `antibody.memory.v1` | Long-term memory item (`suppression`, `allowlist`, `precedent`, `lesson`) with scope, content, source feedback reference and actor. Suppression items require `scope.exe`, `scope.exe_sha256` and non-empty `scope.signals`. Only explicit human feedback writes active items. |
| `policy.v1.schema.json` | `antibody.policy.v1` | Policy/config snapshot and profile seam selection (`seams.source`, `seams.llm_adapter`, `seams.response_executor`). Defaults (`mode=detect`, `response_mode=notify`, block disabled, localhost endpoint, fixed tool allowlist) are applied by `core.validatePolicy` before semantic checks. Structural safety invariants: `block` requires explicit `enabled`+`confirmed` together with `response_mode=block`; non-localhost endpoints require `endpoint_confirmed=true`; replay with a real endpoint requires explicit confirmation; profile seams must match the profile; tool names must belong to the fixed allowlist. |
| `control.v1.schema.json` | `antibody.control.v1` | NDJSON control-plane messages over the local UDS (0700 directory / 0600 socket): requests `{op,args}` and responses `{ok,data|error{code,message,details}}`. The fixed error-code table lives in `@antibody/core`. |
| `collector.v1.schema.json` | `antibody.collector.v1` | NDJSON protocol emitted by the native Linux collector sidecar: `hello`, `event` (wraps `antibody.event.v1`), `health` (per-source state + reason + lost count), `lost` and `error`. Missing capabilities are reported explicitly; sidecar output is re-validated and normalized by the Node plugin. |

### Notes for implementers

- Numeric IDs (`pid`, `start_time_ticks`, `seq`) are JSON integers; JS consumers must ensure values
  stay within `Number.isSafeInteger` or transfer them losslessly if a collector reports larger
  kernels tick values.
- Timestamps are RFC3339 UTC with millisecond precision (`YYYY-MM-DDTHH:MM:SS.sssZ`). All ordering,
  windowing and replay logic uses event time, never wall-clock time.
- Cross-field invariants are expressed both in the JSON Schemas (`allOf`/`if`/`then`) and in the
  zod validators in `@antibody/core`; the contract tests assert both validators agree on all
  fixtures and on negative samples.
- P1 event kinds are present in the enum so they can be enabled later without a breaking enum
  change, but V1 collectors keep them `disabled` and the replay/normalizer path must not require
  them.
