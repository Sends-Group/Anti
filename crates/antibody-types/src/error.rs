//! Fixed error-code set (architecture section 5.5) and shared error envelope.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Every error code defined by the V1 contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorCode {
    #[serde(rename = "E_NO_AGENT")]
    NoAgent,
    #[serde(rename = "E_CONFIG_INVALID")]
    ConfigInvalid,
    #[serde(rename = "E_SCHEMA_UNSUPPORTED")]
    SchemaUnsupported,
    #[serde(rename = "E_TRACE_INVALID")]
    TraceInvalid,
    #[serde(rename = "E_TRACE_NOT_FOUND")]
    TraceNotFound,
    #[serde(rename = "E_SOURCE_UNAVAILABLE")]
    SourceUnavailable,
    #[serde(rename = "E_RULE_INVALID")]
    RuleInvalid,
    #[serde(rename = "E_BASELINE_INVALID")]
    BaselineInvalid,
    #[serde(rename = "E_ALERT_NOT_FOUND")]
    AlertNotFound,
    #[serde(rename = "E_FEEDBACK_INVALID")]
    FeedbackInvalid,
    #[serde(rename = "E_MODE_INVALID")]
    ModeInvalid,
    #[serde(rename = "E_BLOCK_REFUSED")]
    BlockRefused,
    #[serde(rename = "E_BLOCK_FAILED")]
    BlockFailed,
    #[serde(rename = "E_DB_BUSY")]
    DbBusy,
    #[serde(rename = "E_DB_ERROR")]
    DbError,
    #[serde(rename = "E_INTERNAL")]
    Internal,
}

impl ErrorCode {
    /// All codes in contract order, useful for exhaustiveness tests and docs.
    pub const ALL: &'static [ErrorCode] = &[
        ErrorCode::NoAgent,
        ErrorCode::ConfigInvalid,
        ErrorCode::SchemaUnsupported,
        ErrorCode::TraceInvalid,
        ErrorCode::TraceNotFound,
        ErrorCode::SourceUnavailable,
        ErrorCode::RuleInvalid,
        ErrorCode::BaselineInvalid,
        ErrorCode::AlertNotFound,
        ErrorCode::FeedbackInvalid,
        ErrorCode::ModeInvalid,
        ErrorCode::BlockRefused,
        ErrorCode::BlockFailed,
        ErrorCode::DbBusy,
        ErrorCode::DbError,
        ErrorCode::Internal,
    ];

    /// Canonical wire representation (`E_*`).
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::NoAgent => "E_NO_AGENT",
            ErrorCode::ConfigInvalid => "E_CONFIG_INVALID",
            ErrorCode::SchemaUnsupported => "E_SCHEMA_UNSUPPORTED",
            ErrorCode::TraceInvalid => "E_TRACE_INVALID",
            ErrorCode::TraceNotFound => "E_TRACE_NOT_FOUND",
            ErrorCode::SourceUnavailable => "E_SOURCE_UNAVAILABLE",
            ErrorCode::RuleInvalid => "E_RULE_INVALID",
            ErrorCode::BaselineInvalid => "E_BASELINE_INVALID",
            ErrorCode::AlertNotFound => "E_ALERT_NOT_FOUND",
            ErrorCode::FeedbackInvalid => "E_FEEDBACK_INVALID",
            ErrorCode::ModeInvalid => "E_MODE_INVALID",
            ErrorCode::BlockRefused => "E_BLOCK_REFUSED",
            ErrorCode::BlockFailed => "E_BLOCK_FAILED",
            ErrorCode::DbBusy => "E_DB_BUSY",
            ErrorCode::DbError => "E_DB_ERROR",
            ErrorCode::Internal => "E_INTERNAL",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Shared error payload used by control responses and crate-specific error aliases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
}

impl ApiError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }

    pub fn not_implemented(stage: &str, item: &str) -> Self {
        Self::new(
            ErrorCode::Internal,
            format!("{item} is scaffolded in S1 and not implemented yet (planned for {stage})"),
        )
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ApiError {}

pub type Result<T> = std::result::Result<T, ApiError>;
