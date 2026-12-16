//! Event ingestion boundary for Antibody V1.
//!
//! Live collection and offline replay converge on [`EventSource`], [`Batch`] and
//! [`SourceHealth`]. S1 defines the contract; `ReplaySource`, `TraceWriter` and
//! `Normalizer` implementations land in S2, and the Linux eBPF source adapters in
//! S8.

use std::time::Duration;

use antibody_types::event::Event;
use antibody_types::status::SourceStatus;
use antibody_types::ApiError;

/// Source errors reuse the contract error-code envelope (`E_TRACE_INVALID`, ...).
pub type SourceError = ApiError;

pub type Result<T> = std::result::Result<T, SourceError>;

/// Health record for one data source (`process`, `file`, `net`, `auth`, `persistence`).
pub type SourceHealth = SourceStatus;

/// One batch of normalized events.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Batch {
    /// Redacted, schema-validated events in non-decreasing event-time order.
    pub events: Vec<Event>,
    /// Events lost by the collector (ring buffer / backpressure) during this batch.
    pub lost: u64,
    /// Replay reached EOF (or the live source terminated).
    pub eof: bool,
}

/// What the current backend can observe on this host.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Capabilities {
    pub process: bool,
    pub file: bool,
    pub net: bool,
    pub auth: bool,
    pub persistence: bool,
    pub backend: Option<String>,
}

/// Shared input abstraction for live and offline sources.
pub trait EventSource: Send {
    /// Pull the next batch in non-decreasing event-time order; return an empty
    /// batch on timeout.
    fn next_batch(&mut self, max: usize, timeout: Duration) -> Result<Batch>;

    /// Per-source status with explicit `available|degraded|unavailable|disabled`
    /// state and reason.
    fn health(&self) -> Vec<SourceHealth>;

    /// Capability probe result for this backend.
    fn capabilities(&self) -> Capabilities;
}

/// Replay source over an `antibody.trace.v1` NDJSON file (implemented in S2).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReplaySource;

/// Trace recorder tee writing normalized events to `antibody.trace.v1` (S2).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TraceWriter;

/// Normalizer: schema validation, redaction and cwd-relative path normalization (S2).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Normalizer;
