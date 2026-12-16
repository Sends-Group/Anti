//! `antibody.status.v1` domain types shared by status, doctor, health.json and
//! source health reporting.

use serde::{Deserialize, Serialize};

/// Detection mode. `detect` is the V1 default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Learn,
    #[default]
    Detect,
}

impl Mode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Mode::Learn => "learn",
            Mode::Detect => "detect",
        }
    }
}

/// Response tier. `notify` is the V1 default and block requires explicit opt-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ResponseMode {
    #[serde(rename = "dry-run")]
    DryRun,
    #[default]
    #[serde(rename = "notify")]
    Notify,
    #[serde(rename = "block")]
    Block,
}

impl ResponseMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            ResponseMode::DryRun => "dry-run",
            ResponseMode::Notify => "notify",
            ResponseMode::Block => "block",
        }
    }
}

/// Source / collector health state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceState {
    Available,
    Degraded,
    Unavailable,
    Disabled,
}

impl SourceState {
    pub const fn as_str(self) -> &'static str {
        match self {
            SourceState::Available => "available",
            SourceState::Degraded => "degraded",
            SourceState::Unavailable => "unavailable",
            SourceState::Disabled => "disabled",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentState {
    Running,
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStatus {
    pub state: AgentState,
    pub pid: u32,
    pub started_at: String,
    pub uptime_ms: u64,
    pub data_dir: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceStatus {
    pub name: String,
    pub state: SourceState,
    pub reason: Option<String>,
    pub backend: Option<String>,
    pub last_event_at: Option<String>,
    pub events_total: u64,
    pub events_lost: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePackStatus {
    pub version: String,
    pub generation: u64,
    pub loaded_at: String,
    pub rules: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineStatus {
    pub baseline_id: String,
    pub version: u64,
    pub generation: u64,
    pub loaded_at: String,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionsStatus {
    pub count: u64,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreStatus {
    pub schema_version: u32,
    pub events: u64,
    pub alerts: u64,
    pub decisions: u64,
    pub db_size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineStatus {
    pub queue_depth: u64,
    pub events_dropped: u64,
    pub last_alert_at: Option<String>,
    pub detect_latency_p95_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemasInfo {
    pub event: String,
    pub alert: String,
    pub status: String,
}

/// Top-level `antibody.status.v1` snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub schema: String,
    pub agent: AgentStatus,
    pub mode: Mode,
    pub response_mode: ResponseMode,
    pub degraded: bool,
    pub sources: Vec<SourceStatus>,
    pub rule_pack: RulePackStatus,
    /// `null` until a baseline is active.
    pub baseline: Option<BaselineStatus>,
    pub suppressions: SuppressionsStatus,
    pub store: StoreStatus,
    pub pipeline: PipelineStatus,
    pub schemas: SchemasInfo,
}
