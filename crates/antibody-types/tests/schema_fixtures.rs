use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load_json(path: &Path) -> Value {
    let text =
        fs::read_to_string(path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("parse {}: {err}", path.display()))
}

fn load_schema(name: &str) -> Value {
    load_json(&workspace_root().join("schemas").join(name))
}

fn assert_valid(schema: &Value, instance: &Value, label: &str) {
    let validator = jsonschema::validator_for(schema).expect("schema should compile");
    let errors: Vec<String> = validator
        .iter_errors(instance)
        .map(|err| format!("{err} (at {})", err.instance_path()))
        .collect();
    assert!(
        errors.is_empty(),
        "{label} failed schema validation:\n{}",
        errors.join("\n")
    );
}

fn assert_invalid(schema: &Value, instance: &Value, label: &str) {
    let validator = jsonschema::validator_for(schema).expect("schema should compile");
    assert!(
        !validator.is_valid(instance),
        "{label} should have failed schema validation but did not"
    );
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

#[test]
fn all_schema_documents_compile_and_have_expected_id() {
    let cases = [
        ("antibody.event.v1.schema.json", "antibody.event.v1"),
        ("antibody.alert.v1.schema.json", "antibody.alert.v1"),
        ("antibody.status.v1.schema.json", "antibody.status.v1"),
        ("antibody.trace.v1.schema.json", "antibody.trace.v1"),
        ("antibody.rule_pack.v1.schema.json", "antibody.rule_pack.v1"),
        ("antibody.baseline.v1.schema.json", "antibody.baseline.v1"),
    ];
    for (file, contract) in cases {
        let schema = load_schema(file);
        jsonschema::validator_for(&schema).unwrap_or_else(|err| panic!("compile {file}: {err}"));
        let const_value = schema
            .pointer("/properties/schema/const")
            .and_then(Value::as_str);
        assert_eq!(const_value, Some(contract), "{file} schema const mismatch");
    }
}

#[test]
fn event_fixtures_validate_against_event_schema() {
    let schema = load_schema("antibody.event.v1.schema.json");
    for path in json_fixtures("events") {
        let instance = load_json(&path);
        assert_valid(&schema, &instance, &path.display().to_string());
    }
}

#[test]
fn alert_fixture_validates_against_alert_schema() {
    let schema = load_schema("antibody.alert.v1.schema.json");
    for path in json_fixtures("alerts") {
        let instance = load_json(&path);
        assert_valid(&schema, &instance, &path.display().to_string());
    }
}

#[test]
fn status_fixture_validates_against_status_schema() {
    let schema = load_schema("antibody.status.v1.schema.json");
    for path in json_fixtures("status") {
        let instance = load_json(&path);
        assert_valid(&schema, &instance, &path.display().to_string());
    }
}

#[test]
fn rule_pack_fixture_validates_against_rule_pack_schema() {
    let schema = load_schema("antibody.rule_pack.v1.schema.json");
    for path in json_fixtures("rules") {
        let instance = load_json(&path);
        assert_valid(&schema, &instance, &path.display().to_string());
    }
}

#[test]
fn baseline_fixture_validates_against_baseline_schema() {
    let schema = load_schema("antibody.baseline.v1.schema.json");
    for path in json_fixtures("baselines") {
        let instance = load_json(&path);
        assert_valid(&schema, &instance, &path.display().to_string());
    }
}

#[test]
fn trace_fixtures_validate_header_and_events() {
    let trace_schema = load_schema("antibody.trace.v1.schema.json");
    let event_schema = load_schema("antibody.event.v1.schema.json");
    let traces_dir = workspace_root().join("fixtures/traces");
    let mut trace_paths: Vec<PathBuf> = fs::read_dir(&traces_dir)
        .unwrap_or_else(|err| panic!("read_dir {}: {err}", traces_dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("ndjson"))
        .collect();
    trace_paths.sort();
    assert!(!trace_paths.is_empty(), "no trace fixtures found");

    for path in trace_paths {
        let label = path.display().to_string();
        let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {label}: {err}"));
        let mut lines = text.lines().filter(|line| !line.trim().is_empty());
        let header_line = lines.next().unwrap_or_else(|| panic!("{label} is empty"));
        let header: Value =
            serde_json::from_str(header_line).unwrap_or_else(|err| panic!("{label} header: {err}"));
        assert_valid(&trace_schema, &header, &format!("{label} header"));

        let trace_id = header
            .get("trace_id")
            .and_then(Value::as_str)
            .expect("header trace_id");
        let declared_count = header
            .get("event_count")
            .and_then(Value::as_u64)
            .expect("header event_count");

        let mut seq_expected: u64 = 0;
        let mut previous_ts = String::new();
        for (index, line) in lines.enumerate() {
            seq_expected += 1;
            let event: Value = serde_json::from_str(line)
                .unwrap_or_else(|err| panic!("{label} line {}: {err}", index + 2));
            assert_valid(
                &event_schema,
                &event,
                &format!("{label} event line {}", index + 2),
            );
            let event_trace_id = event
                .pointer("/trace/trace_id")
                .and_then(Value::as_str)
                .expect("event trace_id");
            assert_eq!(event_trace_id, trace_id, "{label} trace_id mismatch");
            let seq = event
                .pointer("/trace/seq")
                .and_then(Value::as_u64)
                .expect("event seq");
            assert_eq!(
                seq, seq_expected,
                "{label} seq must be the 1-based event line"
            );
            let ts = event
                .get("ts")
                .and_then(Value::as_str)
                .expect("event ts")
                .to_string();
            if !previous_ts.is_empty() {
                assert!(
                    ts.as_str() >= previous_ts.as_str(),
                    "{label} ts is not non-decreasing at seq {seq_expected}"
                );
            }
            previous_ts = ts;
        }
        assert_eq!(
            declared_count, seq_expected,
            "{label} header event_count does not match event lines"
        );
    }
}

#[test]
fn unknown_optional_fields_are_accepted_within_major_v1() {
    let schema = load_schema("antibody.event.v1.schema.json");
    let mut event = load_json(&json_fixtures("events")[0]);
    event.as_object_mut().expect("event object").insert(
        "future_optional_field".to_string(),
        serde_json::json!({"a": 1}),
    );
    assert_valid(&schema, &event, "event with unknown optional field");
}

#[test]
fn invalid_documents_are_rejected() {
    let event_schema = load_schema("antibody.event.v1.schema.json");
    let event = load_json(&json_fixtures("events")[0]);

    let mut missing_id = event.clone();
    missing_id.as_object_mut().unwrap().remove("event_id");
    assert_invalid(&event_schema, &missing_id, "event without event_id");

    let mut wrong_schema = event.clone();
    wrong_schema["schema"] = Value::String("antibody.event.v2".to_string());
    assert_invalid(&event_schema, &wrong_schema, "event with unsupported major");

    let mut missing_file = event.clone();
    missing_file["kind"] = Value::String("file.access".to_string());
    missing_file.as_object_mut().unwrap().remove("file");
    assert_invalid(
        &event_schema,
        &missing_file,
        "file.access event without file payload",
    );

    let alert_schema = load_schema("antibody.alert.v1.schema.json");
    let alert = load_json(&json_fixtures("alerts")[0]);
    let mut bad_confidence = alert.clone();
    bad_confidence["confidence"] = serde_json::json!(1.5);
    assert_invalid(&alert_schema, &bad_confidence, "alert confidence > 1");

    let mut no_evidence = alert;
    no_evidence["evidence"] = serde_json::json!([]);
    assert_invalid(&alert_schema, &no_evidence, "alert without evidence");
}
