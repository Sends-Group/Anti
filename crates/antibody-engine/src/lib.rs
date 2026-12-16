//! Deterministic detection engine for Antibody V1.
//!
//! S1 freezes module boundaries and key trait signatures only. S3 implements the
//! rule compiler/evaluator and alert generation; S4 implements `BaselineModel`
//! (process lineage and network destination deviation) and sequence rule R004; S7
//! wires suppression heat-reload semantics.

pub mod baseline;
pub mod rules;

pub use baseline::{BaselineInfo, BaselineModel};
pub use rules::{RuleEngine, RuleFile, RulePackInfo, SuppressionInfo};

/// Engine errors reuse the contract error-code envelope (`E_RULE_INVALID`, ...).
pub type EngineError = antibody_types::ApiError;

pub type Result<T> = std::result::Result<T, EngineError>;
