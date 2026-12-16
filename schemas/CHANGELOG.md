# Schema Contract Changelog

All machine-readable contracts live in `schemas/` and are the single source of truth
for `antibody-types`, fixtures and downstream tooling.

## Versioning and compatibility rules (v1)

Contract identifiers use the form `antibody.<name>.v<major>`. V1 defines:

| Contract | File | Status |
|---|---|---|
| `antibody.event.v1` | `schemas/antibody.event.v1.schema.json` | frozen v1 |
| `antibody.alert.v1` | `schemas/antibody.alert.v1.schema.json` | frozen v1 |
| `antibody.status.v1` | `schemas/antibody.status.v1.schema.json` | frozen v1 |
| `antibody.trace.v1` | `schemas/antibody.trace.v1.schema.json` | frozen v1 (header) |
| `antibody.rule_pack.v1` | `schemas/antibody.rule_pack.v1.schema.json` | frozen v1 |
| `antibody.baseline.v1` | `schemas/antibody.baseline.v1.schema.json` | frozen v1 |
| `antibody.suppression.v1` | (reserved; added by S7) | reserved |
| `antibody.control.v1` | (newline-delimited JSON over UDS; added/validated by S5) | reserved |

Compatibility rules:

1. **Additive changes only within a major.** New optional fields may be added to a
   schema. Consumers MUST ignore unknown fields and MUST NOT reject a document
   because it contains an unknown optional field. Schemas therefore keep
   `additionalProperties` open unless a field is security-sensitive.
2. **Required fields, field types and enum semantics are frozen** within a major.
   Removing or renaming a field, tightening a type, or changing the meaning of an
   enum value is a breaking change.
3. **Breaking changes require a new major** (`/v2`), with a migration note here and
   a dual-read window. V1 does not implement v2; it only defines this rule.
4. **Unsupported major versions are rejected explicitly** with
   `E_SCHEMA_UNSUPPORTED`; parsers must not guess or silently coerce.
5. **Schema validation is part of CI**: every fixture under `fixtures/` is validated
   against its schema by `cargo test`, and Rust types in `antibody-types` must
   round-trip those fixtures losslessly.
6. **Trace files are NDJSON**: line 1 is a header matching `antibody.trace.v1`,
   every following line is an `antibody.event.v1` object. `trace.seq` is the
   1-based event line number and `ts` must be non-decreasing.
7. **Deterministic identifiers** are part of the v1 contract:
   - `dedupe_key = sha256(rule_id + "|" + comma-joined sorted evidence event_ids)`
     (lowercase hex).
   - `alert_id = "al_" + first16hex(sha256(rule_id + "|" + dedupe_key))`.
   - `baseline_id = "bl_" + first16hex(sha256(canonical_json(baseline without
     baseline_id and generated_at)))`.

## v1.0.0 — 2026-12-16

Initial v1 contracts delivered by S1 (repository scaffold and schema contract):

- Added JSON Schemas for `antibody.event.v1`, `antibody.alert.v1`,
  `antibody.status.v1`, `antibody.trace.v1`, `antibody.rule_pack.v1` and
  `antibody.baseline.v1`.
- Added Rust domain types in `antibody-types` with lossless fixture round-trip
  tests and JSON Schema fixture validation tests.
- Added initial fixtures: clean trace, attack-chain trace, default rule pack,
  baseline, plus event/alert/status samples.
- Reserved `antibody.suppression.v1` and `antibody.control.v1` names; their
  machine-readable contracts land with S7 and S5 respectively.

### Notes / open contract clarifications

- `antibody.alert.v1`: `response` is optional until a `ResponseExecutor` has run;
  `deviation` may be empty for single-event rules that produce no deviation
  dimensions.
- `antibody.status.v1`: `baseline` may be `null` before any baseline is active;
  `pipeline.detect_latency_p95_ms` and `pipeline.last_alert_at` may be `null` before
  samples exist.
- `antibody.event.v1`: `process.exe_sha256` is required but may be `null` for live
  events; acceptance fixtures provide a concrete 64-hex SHA-256.
