//! Linux eBPF live collector skeleton.
//!
//! S1 keeps this crate as an isolated, cross-platform-compilable shell. The `bpf`
//! feature is off by default so stable toolchains without nightly or `bpf-linker`
//! can still run `cargo test --workspace`. S8 adds the `aya` CO-RE object, the
//! process/file/net source adapters, capability probing and ring-buffer loss
//! accounting behind `cfg(target_os = "linux")` / the `bpf` feature.

/// Source contract types this crate will implement as an `EventSource` in S8.
pub use antibody_source::{Batch, Capabilities, EventSource, SourceHealth};
/// Event model emitted by the Linux collector.
pub use antibody_types::event::Event;

/// Backend label used in `collector.backend` and `status.sources[].backend`.
pub const BACKEND_NAME: &str = "ebpf";

/// Placeholder for the Linux live collector (implemented in S8).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxCollector;
