//! Domain records passed across the `Store` trait boundary.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::status::{Mode, ResponseMode};

/// Metadata for one Agent start or replay invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunMeta {
    pub run_id: String,
    pub trace_id: Option<String>,
    pub mode: Mode,
    pub response_mode: ResponseMode,
    pub started_at: String,
    pub ended_at: Option<String>,
}

/// Audit record for every rule match, including suppressed hits (`suppressed_by`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionRecord {
    pub decision_id: String,
    pub run_id: String,
    pub trace_id: Option<String>,
    pub ts: String,
    pub rule_id: String,
    pub dedupe_key: Option<String>,
    pub matched: bool,
    pub suppressed_by: Option<String>,
    pub payload_json: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedbackVerdict {
    FalsePositive,
    Confirmed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Feedback {
    pub feedback_id: String,
    pub alert_id: String,
    pub verdict: FeedbackVerdict,
    pub note: Option<String>,
    pub actor: String,
    pub created_at: String,
}

/// Immunological memory entry: suppresses future matches for one alert's scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suppression {
    pub suppression_id: String,
    pub rule_id: String,
    pub subject_exe: String,
    pub subject_exe_sha256: Option<String>,
    pub active: bool,
    pub created_at: String,
    pub source_feedback_id: String,
}

/// Result of inserting an alert through the dedupe-key unique index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpsertOutcome {
    Inserted,
    AlreadyExists,
}
