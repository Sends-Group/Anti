//! SQLite persistence boundary for Antibody V1.
//!
//! S1 freezes the `Store` trait and shared record types only. The SQLite
//! implementation (`SqliteStore`), migrations, WAL setup and retention policy land
//! in S2; alert/decision/baseline/suppression queries are extended by S3/S4/S7.

use antibody_types::alert::Alert;
use antibody_types::baseline::Baseline;
use antibody_types::event::Event;
use antibody_types::status::StatusSnapshot;
use antibody_types::store_types::{DecisionRecord, Feedback, RunMeta, Suppression, UpsertOutcome};
use antibody_types::ApiError;

/// Store errors reuse the contract error-code envelope (`E_DB_BUSY`, `E_DB_ERROR`, ...).
pub type StoreError = ApiError;

pub type Result<T> = std::result::Result<T, StoreError>;

/// SQLite schema version of the local store (architecture section 7.2).
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Single-writer persistence contract. Implementations must be safe to share
/// behind `Arc` from the Agent runtime.
pub trait Store: Send + Sync {
    /// Record one Agent start or replay invocation.
    fn ingest_run(&self, meta: &RunMeta) -> Result<()>;

    /// Insert normalized, already redacted events.
    fn insert_events(&self, events: &[Event]) -> Result<()>;

    /// Record one rule match decision (including suppressed hits).
    fn record_decision(&self, decision: &DecisionRecord) -> Result<()>;

    /// Insert an alert, deduplicating on `dedupe_key`.
    fn upsert_alert(&self, alert: &Alert) -> Result<UpsertOutcome>;

    /// Persist feedback and, for false positives, its suppression in one transaction.
    fn insert_feedback(&self, feedback: &Feedback, suppression: Option<&Suppression>)
        -> Result<()>;

    /// Load the single active baseline, if any.
    fn load_active_baseline(&self) -> Result<Option<Baseline>>;

    /// Atomically write the health/status snapshot.
    fn snapshot_health(&self, status: &StatusSnapshot) -> Result<()>;
}
