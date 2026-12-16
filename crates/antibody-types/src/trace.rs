//! `antibody.trace.v1` header types.
//!
//! A trace file is NDJSON: line 1 matches [`TraceHeader`], every following line is
//! an [`crate::event::Event`]. `event.trace.seq` is the 1-based event line number.

use serde::{Deserialize, Serialize};

use crate::event::HostOs;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceHost {
    pub hostname: String,
    pub os: HostOs,
    pub kernel: String,
    pub arch: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceHeader {
    pub schema: String,
    pub trace_id: String,
    pub recorded_at: String,
    pub host: TraceHost,
    pub event_count: u64,
}
