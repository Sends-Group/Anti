//! `antibody.rule_pack.v1` domain types.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::event::EventKind;

/// Rule / alert severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// Actions a rule may recommend. Blocking is always gated by response mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecommendedAction {
    #[serde(rename = "notify")]
    Notify,
    #[serde(rename = "block_process")]
    BlockProcess,
}

/// Fixed V1 condition operator set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Operator {
    #[serde(rename = "eq")]
    Eq,
    #[serde(rename = "ne")]
    Ne,
    #[serde(rename = "in")]
    In,
    #[serde(rename = "glob_any")]
    GlobAny,
    #[serde(rename = "path_prefix_any")]
    PathPrefixAny,
    #[serde(rename = "not_in_allowlist")]
    NotInAllowlist,
}

/// A single field condition. `value` is a string, boolean or array of strings
/// depending on the operator; the engine validates the per-operator shape.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Condition {
    pub field: String,
    pub op: Operator,
    pub value: Value,
}

/// One ordered step of a sequence matcher.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SequenceStep {
    pub name: String,
    pub kind: EventKind,
    pub all: Vec<Condition>,
}

/// V1 matchers: single event or event-time sequence window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MatchSpec {
    Event {
        kind: EventKind,
        all: Vec<Condition>,
    },
    Sequence {
        window_ms: u64,
        by: Vec<String>,
        steps: Vec<SequenceStep>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub version: String,
    pub title: String,
    pub severity: Severity,
    pub base_confidence: f64,
    #[serde(rename = "match")]
    pub match_spec: MatchSpec,
    pub recommended_actions: Vec<RecommendedAction>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RulePack {
    pub schema: String,
    pub pack_id: String,
    pub version: String,
    pub rules: Vec<Rule>,
}
