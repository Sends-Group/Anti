//! Response execution boundary for Antibody V1.
//!
//! S1 defines the `ResponseExecutor` trait and the four executor shells. S6 fills
//! the guardrails (PID identity check via `/proc/<pid>/stat` starttime, protected
//! process refusal, idempotency and audit) and concrete behavior. Default tier is
//! always `notify`; `block` requires explicit opt-in.

pub use antibody_store::Store;
use antibody_types::alert::{ActionStatus, Alert, ExecutorKind};
use antibody_types::status::ResponseMode;
use antibody_types::ApiError;

/// Response errors reuse the contract error-code envelope (`E_BLOCK_REFUSED`, ...).
pub type ResponseError = ApiError;

pub type Result<T> = std::result::Result<T, ResponseError>;

/// Outcome of one response execution, persisted to `response_actions` and folded
/// into `alert.response`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionOutcome {
    pub action: String,
    pub status: ActionStatus,
    pub executor: ExecutorKind,
    pub idempotency_key: String,
    pub target_pid: Option<u32>,
    pub detail: String,
}

/// Executes the configured response for an alert. Implementations must be
/// idempotent per `alert_id` and never block by default.
pub trait ResponseExecutor: Send {
    fn mode(&self) -> ResponseMode;

    /// Execute the response. Repeated calls for the same alert return the first
    /// recorded outcome (`already_exited` / `executed`) without repeating actions.
    fn execute(&self, alert: &Alert) -> Result<ActionOutcome>;
}

/// Dry-run tier: records what would be executed with no system side effects (S6).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DryRunExecutor;

impl ResponseExecutor for DryRunExecutor {
    fn mode(&self) -> ResponseMode {
        ResponseMode::DryRun
    }

    fn execute(&self, _alert: &Alert) -> Result<ActionOutcome> {
        Err(ResponseError::not_implemented(
            "S6",
            "DryRunExecutor::execute",
        ))
    }
}

/// Notify tier (V1 default): persist alert and emit JSON log only (S6).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NotifyExecutor;

impl ResponseExecutor for NotifyExecutor {
    fn mode(&self) -> ResponseMode {
        ResponseMode::Notify
    }

    fn execute(&self, _alert: &Alert) -> Result<ActionOutcome> {
        Err(ResponseError::not_implemented(
            "S6",
            "NotifyExecutor::execute",
        ))
    }
}

/// Block tier for replay simulations: records `simulated` without touching real
/// PIDs (S6).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SimulatedExecutor;

impl ResponseExecutor for SimulatedExecutor {
    fn mode(&self) -> ResponseMode {
        ResponseMode::Block
    }

    fn execute(&self, _alert: &Alert) -> Result<ActionOutcome> {
        Err(ResponseError::not_implemented(
            "S6",
            "SimulatedExecutor::execute",
        ))
    }
}

/// Block tier for live/replay-os execution with PID identity guardrails (S6).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OsExecutor;

impl ResponseExecutor for OsExecutor {
    fn mode(&self) -> ResponseMode {
        ResponseMode::Block
    }

    fn execute(&self, _alert: &Alert) -> Result<ActionOutcome> {
        Err(ResponseError::not_implemented("S6", "OsExecutor::execute"))
    }
}
