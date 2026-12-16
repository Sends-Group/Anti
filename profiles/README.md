# Profiles: live / replay / test

Profiles replace **capability seams** only; the business plugin graph (sources → store → cases →
triage → tools → llm → memory → response → control) is shared and never duplicated.

| Profile | `seams.source` | `seams.llm_adapter` | `seams.response_executor` | Evidence layer |
| --- | --- | --- | --- | --- |
| `live` | `live` (Linux collector sidecar) | `openai-compatible` (single endpoint, localhost default) | `os` (still gated: default `notify`, `block` explicit) | R1–R5 reasoning layer with a real model endpoint |
| `replay` | `replay` (trace file) | `cassette` test double by default; `openai-compatible` only with explicit `llm.endpoint_confirmed=true` | `simulated`; `os` only when `replay.actions=os` | A1–A10 offline deterministic CI gate |
| `test` | `fake` (testkit) | `scripted` or `cassette` | `simulated` or `dry-run` | unit / integration tests |

- `@antibody/core` exports `PROFILE_PRESETS`, `validatePolicy`, `validateProfileConfig` and
  `checkPolicySemantics`, and enforces every seam/default/safety invariant with contract error
  codes (`E_ENDPOINT_INVALID`, `E_POLICY_INVALID`, `E_CONFIG_INVALID`, `E_MODE_INVALID`, ...).
- `@antibody/control` exports `createProfileContext(profile, { policy?, dataDir? })`, which boots a
  Cordis root Context with the profile's validated policy and disposes every plugin fiber in
  reverse order on shutdown.
- The live profile's Linux sidecar is implemented in `native/collector-linux` + `@antibody/source` `SourceLinux`; see `docs/collector-linux.md` for build, degradation, filtering and PID namespace details.
- Reference configs live in `fixtures/configs/policy.{live,replay,test}.json`; validate them with
  `antibody profile validate <profile> --config <file>`.

Defaults are safe by construction: `mode=detect`, `response_mode=notify`, `block.enabled=false`,
model endpoint on localhost, full fixed read-only tool allowlist. External endpoints and block
execution require explicit confirmation in config.
