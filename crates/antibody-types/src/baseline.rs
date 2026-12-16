//! `antibody.baseline.v1` domain types and deterministic baseline ID helper.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::event::NetProto;
use crate::id::{canonical_json_value, hex16};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineSource {
    pub trace_id: String,
    pub event_count: u64,
    pub host_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineProcess {
    pub exe: String,
    pub exe_sha256: Option<String>,
    pub uid: u32,
    pub argv0: String,
    pub parent_exes: Vec<String>,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineDestination {
    pub exe: String,
    pub remote: String,
    pub port: u16,
    pub proto: NetProto,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineSensitiveRead {
    pub exe: String,
    pub path: String,
    pub uid: u32,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineStats {
    pub window_start: String,
    pub window_end: String,
}

/// Learned "self" baseline. Collections are sorted by fixed keys for deterministic IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub schema: String,
    pub baseline_id: String,
    pub version: u64,
    pub generated_at: String,
    pub source: BaselineSource,
    pub processes: Vec<BaselineProcess>,
    pub destinations: Vec<BaselineDestination>,
    pub sensitive_reads: Vec<BaselineSensitiveRead>,
    pub stats: BaselineStats,
}

impl Baseline {
    /// Serializable content with `baseline_id` and `generated_at` removed.
    pub fn content_for_id(&self) -> Value {
        let mut value = serde_json::to_value(self).unwrap_or(Value::Null);
        if let Some(object) = value.as_object_mut() {
            object.remove("baseline_id");
            object.remove("generated_at");
        }
        value
    }

    /// Deterministic baseline ID over canonical JSON content.
    pub fn compute_id(&self) -> String {
        let content = self.content_for_id();
        let canonical = canonical_json_value(&content).unwrap_or_default();
        format!("bl_{}", hex16(&canonical))
    }
}
