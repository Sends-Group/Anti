//! Domain types and shared contracts for Antibody V1.
//!
//! This crate owns the machine-readable schema constants, domain structs mirroring
//! `schemas/antibody.*.v1.schema.json`, deterministic ID helpers, argv redaction
//! policy and the fixed error-code set. It performs no I/O and has no internal
//! workspace dependencies (see architecture section 4.1).

pub mod alert;
pub mod baseline;
pub mod control;
pub mod error;
pub mod event;
pub mod id;
pub mod redaction;
pub mod rule_pack;
pub mod schema;
pub mod status;
pub mod store_types;
pub mod trace;

pub use error::{ApiError, ErrorCode, Result};
pub use event::Event;
pub use status::StatusSnapshot;
