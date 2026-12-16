//! `antibody.alert.v1` domain types.

use serde::{Deserialize, Serialize};

use crate::event::EventKind;
use crate::rule_pack::{RecommendedAction, Severity};
use crate::status::ResponseMode;

/// Alert lifecycle status (updated by feedback in S7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AlertStatus {
    #[serde(rename = "open")]
    Open,
    #[serde(rename = "confirmed")]
    Confirmed,
    #[serde(rename = "false_positive")]
    FalsePositive,
    #[serde(rename = "suppressed")]
    Suppressed,
}

/// Response action status enumeration (architecture section 9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    Simulated,
    WouldExecute,
    Skipped,
    Executed,
    AlreadyExited,
    Refused,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExecutorKind {
    #[serde(rename = "dry-run")]
    DryRun,
    #[serde(rename = "notify")]
    Notify,
    #[serde(rename = "os")]
    Os,
    #[serde(rename = "simulated")]
    Simulated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub exe: String,
    pub exe_sha256: Option<String>,
    pub argv: Vec<String>,
    pub start_time_ticks: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessTreeEntry {
    pub pid: u32,
    pub exe: String,
    pub argv: Vec<String>,
    pub relationship: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entities {
    pub process_tree: Vec<ProcessTreeEntry>,
    pub file_paths: Vec<String>,
    pub remote_endpoints: Vec<String>,
    pub event_time_start: String,
    pub event_time_end: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub event_id: String,
    pub kind: EventKind,
    pub ts: String,
    pub role: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Deviation {
    pub dimension: String,
    pub observed: String,
    pub baseline: String,
    pub weight: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseInfo {
    pub configured_mode: ResponseMode,
    pub action: String,
    pub status: ActionStatus,
    pub executor: ExecutorKind,
    pub idempotency_key: String,
    pub target_pid: Option<u32>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    pub store: String,
    pub table: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionInfo {
    pub applied: bool,
    pub policy: String,
}

/// Explainable alert referencing events by ID; never embeds file content or secrets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub schema: String,
    pub alert_id: String,
    pub created_at: String,
    pub run_id: String,
    pub rule_id: String,
    pub rule_version: String,
    pub rule_pack_version: String,
    pub rule_generation: u64,
    pub title: String,
    pub severity: Severity,
    pub confidence: f64,
    pub dedupe_key: String,
    pub subject: Subject,
    pub entities: Entities,
    pub evidence: Vec<EvidenceItem>,
    pub deviation: Vec<Deviation>,
    pub explanation: String,
    pub recommended_actions: Vec<RecommendedAction>,
    /// Present once a response executor has produced an outcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<ResponseInfo>,
    pub status: AlertStatus,
    pub evidence_ref: EvidenceRef,
    pub redaction: RedactionInfo,
}
