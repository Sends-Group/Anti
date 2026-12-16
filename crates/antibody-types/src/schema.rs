//! Contract identifiers and embedded JSON Schema documents.
//!
//! `schemas/*.schema.json` is the single machine-readable source of truth; these
//! constants let runtime code and tests refer to the exact same documents without
//! filesystem access.

pub const SCHEMA_EVENT_V1: &str = "antibody.event.v1";
pub const SCHEMA_ALERT_V1: &str = "antibody.alert.v1";
pub const SCHEMA_STATUS_V1: &str = "antibody.status.v1";
pub const SCHEMA_TRACE_V1: &str = "antibody.trace.v1";
pub const SCHEMA_RULE_PACK_V1: &str = "antibody.rule_pack.v1";
pub const SCHEMA_BASELINE_V1: &str = "antibody.baseline.v1";
/// Reserved for S7.
pub const SCHEMA_SUPPRESSION_V1: &str = "antibody.suppression.v1";
/// Reserved for S5 (newline-delimited JSON over UDS).
pub const SCHEMA_CONTROL_V1: &str = "antibody.control.v1";

pub const REDACTION_POLICY_V1: &str = "v1";

/// Embedded schema documents, validated against fixtures by `cargo test`.
pub mod schema_json {
    pub const EVENT_V1: &str = include_str!("../../../schemas/antibody.event.v1.schema.json");
    pub const ALERT_V1: &str = include_str!("../../../schemas/antibody.alert.v1.schema.json");
    pub const STATUS_V1: &str = include_str!("../../../schemas/antibody.status.v1.schema.json");
    pub const TRACE_V1: &str = include_str!("../../../schemas/antibody.trace.v1.schema.json");
    pub const RULE_PACK_V1: &str =
        include_str!("../../../schemas/antibody.rule_pack.v1.schema.json");
    pub const BASELINE_V1: &str = include_str!("../../../schemas/antibody.baseline.v1.schema.json");
}
