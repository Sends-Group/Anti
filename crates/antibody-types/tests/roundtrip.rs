use std::fs;
use std::path::{Path, PathBuf};

use antibody_types::alert::Alert;
use antibody_types::baseline::Baseline;
use antibody_types::error::ErrorCode;
use antibody_types::event::Event;
use antibody_types::id::{alert_id, dedupe_key};
use antibody_types::rule_pack::RulePack;
use antibody_types::schema::{
    schema_json, SCHEMA_ALERT_V1, SCHEMA_BASELINE_V1, SCHEMA_EVENT_V1, SCHEMA_RULE_PACK_V1,
    SCHEMA_STATUS_V1, SCHEMA_TRACE_V1,
};
use antibody_types::status::StatusSnapshot;
use antibody_types::trace::TraceHeader;
use serde_json::Value;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load_json(path: &Path) -> Value {
    let text =
        fs::read_to_string(path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("parse {}: {err}", path.display()))
}

fn json_fixtures(subdir: &str) -> Vec<PathBuf> {
    let dir = workspace_root().join("fixtures").join(subdir);
    let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("read_dir {}: {err}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
        .collect();
    paths.sort();
    assert!(
        !paths.is_empty(),
        "no fixtures found under {}",
        dir.display()
    );
    paths
}

fn assert_roundtrip<T>(label: &str, original: &Value)
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let typed: T = serde_json::from_value(original.clone())
        .unwrap_or_else(|err| panic!("{label} deserialize: {err}"));
    let serialized =
        serde_json::to_value(&typed).unwrap_or_else(|err| panic!("{label} serialize: {err}"));
    assert_eq!(
        &serialized, original,
        "{label} serialized form diverged from the fixture"
    );
    let reparsed: T = serde_json::from_value(serialized)
        .unwrap_or_else(|err| panic!("{label} re-deserialize: {err}"));
    assert_eq!(typed, reparsed, "{label} did not survive a round trip");
}

#[test]
fn embedded_schema_documents_match_contract_constants() {
    assert!(schema_json::EVENT_V1.contains(SCHEMA_EVENT_V1));
    assert!(schema_json::ALERT_V1.contains(SCHEMA_ALERT_V1));
    assert!(schema_json::STATUS_V1.contains(SCHEMA_STATUS_V1));
    assert!(schema_json::TRACE_V1.contains(SCHEMA_TRACE_V1));
    assert!(schema_json::RULE_PACK_V1.contains(SCHEMA_RULE_PACK_V1));
    assert!(schema_json::BASELINE_V1.contains(SCHEMA_BASELINE_V1));
    for document in [
        schema_json::EVENT_V1,
        schema_json::ALERT_V1,
        schema_json::STATUS_V1,
        schema_json::TRACE_V1,
        schema_json::RULE_PACK_V1,
        schema_json::BASELINE_V1,
    ] {
        let parsed: Value = serde_json::from_str(document).expect("embedded schema is valid JSON");
        assert!(parsed.is_object());
    }
}

#[test]
fn event_fixtures_roundtrip_through_domain_types() {
    for path in json_fixtures("events") {
        let original = load_json(&path);
        assert_roundtrip::<Event>(&path.display().to_string(), &original);
    }
}

#[test]
fn alert_fixture_roundtrips_and_ids_are_reproducible() {
    for path in json_fixtures("alerts") {
        let original = load_json(&path);
        let typed: Alert = serde_json::from_value(original.clone()).expect("alert fixture");
        assert_roundtrip::<Alert>(&path.display().to_string(), &original);

        let evidence_ids: Vec<String> = typed
            .evidence
            .iter()
            .map(|item| item.event_id.clone())
            .collect();
        let computed_dedupe = dedupe_key(&typed.rule_id, &evidence_ids);
        assert_eq!(
            computed_dedupe, typed.dedupe_key,
            "fixture dedupe_key must match the v1 algorithm"
        );
        assert_eq!(
            alert_id(&typed.rule_id, &typed.dedupe_key),
            typed.alert_id,
            "fixture alert_id must match the v1 algorithm"
        );
    }
}

#[test]
fn status_fixture_roundtrips_through_domain_types() {
    for path in json_fixtures("status") {
        let original = load_json(&path);
        assert_roundtrip::<StatusSnapshot>(&path.display().to_string(), &original);
    }
}

#[test]
fn rule_pack_fixture_roundtrips_through_domain_types() {
    for path in json_fixtures("rules") {
        let original = load_json(&path);
        assert_roundtrip::<RulePack>(&path.display().to_string(), &original);
    }
}

#[test]
fn baseline_fixture_roundtrips_and_computed_id_matches() {
    for path in json_fixtures("baselines") {
        let original = load_json(&path);
        let typed: Baseline = serde_json::from_value(original.clone()).expect("baseline fixture");
        assert_roundtrip::<Baseline>(&path.display().to_string(), &original);
        assert_eq!(
            typed.compute_id(),
            typed.baseline_id,
            "fixture baseline_id must match the canonical content hash"
        );
    }
}

#[test]
fn trace_headers_roundtrip_through_domain_types() {
    let traces_dir = workspace_root().join("fixtures/traces");
    let mut count = 0;
    for entry in fs::read_dir(&traces_dir).expect("read traces dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("ndjson") {
            continue;
        }
        count += 1;
        let text = fs::read_to_string(&path).expect("read trace");
        let header_line = text
            .lines()
            .find(|line| !line.trim().is_empty())
            .expect("trace header line");
        let header: Value = serde_json::from_str(header_line).expect("trace header JSON");
        assert_roundtrip::<TraceHeader>(&path.display().to_string(), &header);
    }
    assert!(count >= 2, "expected clean and attack trace fixtures");
}

#[test]
fn error_codes_match_contract_strings() {
    assert_eq!(ErrorCode::ALL.len(), 16);
    let mut seen = std::collections::BTreeSet::new();
    for code in ErrorCode::ALL {
        let wire = serde_json::to_value(code).expect("serialize error code");
        assert_eq!(wire, Value::String(code.as_str().to_string()));
        let back: ErrorCode = serde_json::from_value(wire).expect("deserialize error code");
        assert_eq!(&back, code);
        assert!(code.as_str().starts_with("E_"));
        assert!(seen.insert(code.as_str()), "duplicate error code");
    }
}
