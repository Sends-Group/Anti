//! Baseline model and deviation detector B001 (implemented in S4).

/// Immutable baseline snapshot consumed by the detection engine in `detect` mode.
///
/// S4 fills this with the learned process lineage set, per-exe destination set
/// and sensitive-read set used to compute `ctx.actor_in_baseline` and
/// `ctx.dest_in_baseline`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BaselineModel {
    // S4: learned process/destination/sensitive-read sets.
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineInfo {
    pub baseline_id: String,
    pub version: u64,
    pub generation: u64,
}
