//! `antibody.event.v1` domain types.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::status::SourceState;

/// Origin of an event: live collector or offline replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventSourceKind {
    Live,
    Replay,
}

/// Event discriminator. P1 kinds are reserved and not emitted by V1 collectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventKind {
    #[serde(rename = "process.exec")]
    ProcessExec,
    #[serde(rename = "file.access")]
    FileAccess,
    #[serde(rename = "net.connect")]
    NetConnect,
    #[serde(rename = "auth.session")]
    AuthSession,
    #[serde(rename = "persistence.change")]
    PersistenceChange,
}

impl EventKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            EventKind::ProcessExec => "process.exec",
            EventKind::FileAccess => "file.access",
            EventKind::NetConnect => "net.connect",
            EventKind::AuthSession => "auth.session",
            EventKind::PersistenceChange => "persistence.change",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostOs {
    Linux,
    Macos,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInfo {
    pub host_id: String,
    pub hostname: String,
    pub os: HostOs,
    pub kernel: String,
    pub boot_id: String,
    pub arch: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorInfo {
    pub name: String,
    pub version: String,
    pub backend: Option<String>,
    pub capability: SourceState,
}

/// Process snapshot attached to every event; `start_time_ticks` disambiguates PID reuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub exe: String,
    /// Required field, `null` allowed when the live collector could not hash in time.
    pub exe_sha256: Option<String>,
    pub argv: Vec<String>,
    pub cwd: String,
    pub start_time_ticks: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileOp {
    Open,
    Read,
    Write,
    Rename,
    Unlink,
    Chmod,
    Chown,
    Exec,
}

/// File metadata only; file content is never captured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInfo {
    pub path: String,
    pub op: FileOp,
    pub flags: Option<String>,
    pub file_sha256: Option<String>,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetProto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetDirection {
    Inbound,
    Outbound,
}

/// Connection metadata only; no packet payload or TLS content is recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetInfo {
    pub proto: NetProto,
    pub local: String,
    pub remote: String,
    pub direction: NetDirection,
}

/// Trace coordinates carried by events that belong to a trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceRef {
    pub trace_id: String,
    pub seq: u64,
}

/// Unified event envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub schema: String,
    pub event_id: String,
    pub ts: String,
    pub source: EventSourceKind,
    pub host: HostInfo,
    pub collector: CollectorInfo,
    pub kind: EventKind,
    pub process: ProcessInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<NetInfo>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<TraceRef>,
}
