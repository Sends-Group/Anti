//! Resident Agent runtime shell.
//!
//! S5 wires sources, `Normalizer`, `Store`, `RuleEngine`, `ResponseExecutor`, the
//! UDS control server, status/health snapshots, rule directory watching and trace
//! recording. S1 freezes the control handler trait and protocol types.

use antibody_types::schema::SCHEMA_CONTROL_V1;

pub use antibody_collector_linux::LinuxCollector;
pub use antibody_engine::{BaselineInfo, BaselineModel, RuleEngine};
pub use antibody_response::{NotifyExecutor, ResponseExecutor};
pub use antibody_source::{Batch, EventSource, Normalizer, ReplaySource, TraceWriter};
pub use antibody_store::Store;
pub use antibody_types::control::{ControlRequest, ControlResponse};

/// Control protocol identifier (`antibody.control.v1`).
pub const CONTROL_PROTOCOL: &str = SCHEMA_CONTROL_V1;

/// Handler for newline-delimited JSON control requests received over the local UDS.
pub trait ControlHandler: Send + Sync {
    fn handle(&self, req: ControlRequest) -> ControlResponse;
}

/// Placeholder for the assembled Agent runtime (implemented in S5).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AgentRuntime {
    // S5: data-dir config, source, store, engine, response executor, control server.
}
