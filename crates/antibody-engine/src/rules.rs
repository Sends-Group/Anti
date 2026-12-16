//! Rule engine contract (implemented in S3/S4/S7).

use antibody_store::Store;
use antibody_types::alert::Alert;
use antibody_types::baseline::Baseline;
use antibody_types::event::Event;
use antibody_types::store_types::Suppression;

use crate::baseline::BaselineInfo;
use crate::EngineError;

/// One rule pack file supplied by the loader (path plus raw JSON text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleFile {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulePackInfo {
    pub pack_id: String,
    pub version: String,
    pub generation: u64,
    pub rules: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuppressionInfo {
    pub count: u64,
    pub generation: u64,
}

/// Deterministic rule engine shell.
///
/// S3 replaces the stub methods with validate/compile/atomically-replace logic;
/// `process`/`flush` drive event-time matching and alert generation. All methods
/// are synchronous and independent of wall-clock time.
#[derive(Debug, Default)]
pub struct RuleEngine {
    // S3: compiled rule pack snapshot + generation + baseline + suppressions.
}

impl RuleEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Validate, compile and atomically replace the active rule pack. On failure
    /// the old pack and generation are preserved and `E_RULE_INVALID` is returned.
    pub fn reload_rules(&mut self, _raw: &[RuleFile]) -> Result<RulePackInfo, EngineError> {
        Err(EngineError::not_implemented(
            "S3",
            "RuleEngine::reload_rules",
        ))
    }

    /// Validate and atomically activate a baseline snapshot (S4).
    pub fn reload_baseline(&mut self, _baseline: Baseline) -> Result<BaselineInfo, EngineError> {
        Err(EngineError::not_implemented(
            "S4",
            "RuleEngine::reload_baseline",
        ))
    }

    /// Atomically replace the active suppression list (S7).
    pub fn reload_suppressions(
        &mut self,
        _list: Vec<Suppression>,
    ) -> Result<SuppressionInfo, EngineError> {
        Err(EngineError::not_implemented(
            "S7",
            "RuleEngine::reload_suppressions",
        ))
    }

    /// Process one event in event-time order and return any alerts emitted.
    pub fn process(&mut self, _ev: &Event, _store: &dyn Store) -> Result<Vec<Alert>, EngineError> {
        Err(EngineError::not_implemented("S3", "RuleEngine::process"))
    }

    /// Flush unclosed sequence windows at EOF.
    pub fn flush(&mut self, _store: &dyn Store) -> Result<Vec<Alert>, EngineError> {
        Err(EngineError::not_implemented("S3", "RuleEngine::flush"))
    }
}
