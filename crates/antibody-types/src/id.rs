//! Deterministic hashing and ID helpers (architecture sections 5.1 and 5.4).
//!
//! All identifiers in V1 are derived from canonical content so replaying the same
//! input yields the same `event_id` / `dedupe_key` / `alert_id` / `baseline_id`.

use std::fmt::Write as _;

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Lowercase hex SHA-256 of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let mut out = String::with_capacity(64);
    for byte in hasher.finalize() {
        // Writing to a String cannot fail.
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Lowercase hex SHA-256 of a UTF-8 string.
pub fn sha256_hex_str(input: &str) -> String {
    sha256_hex(input.as_bytes())
}

/// First 16 lowercase hex characters of SHA-256(input).
pub fn hex16(input: &str) -> String {
    sha256_hex_str(input)[..16].to_string()
}

/// Recursively sorts JSON object keys so serialization is deterministic.
fn canonicalize(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for key in keys {
                out.insert(key.clone(), canonicalize(&map[key]));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize).collect()),
        other => other.clone(),
    }
}

/// Canonical compact JSON for a JSON value (object keys sorted recursively).
pub fn canonical_json_value(value: &Value) -> serde_json::Result<String> {
    serde_json::to_string(&canonicalize(value))
}

/// Canonical compact JSON for a serializable value.
pub fn canonical_json<T: Serialize>(value: &T) -> serde_json::Result<String> {
    let as_value = serde_json::to_value(value)?;
    canonical_json_value(&as_value)
}

/// `dedupe_key = sha256(rule_id + "|" + comma-joined sorted evidence event IDs)`.
///
/// Evidence IDs are sorted lexicographically so evidence order never affects the
/// key. Duplicate IDs are kept as supplied; callers should pass unique evidence.
pub fn dedupe_key(rule_id: &str, evidence_event_ids: &[String]) -> String {
    let mut ids: Vec<&str> = evidence_event_ids.iter().map(String::as_str).collect();
    ids.sort_unstable();
    sha256_hex_str(&format!("{rule_id}|{}", ids.join(",")))
}

/// `alert_id = "al_" + hex16(sha256(rule_id + "|" + dedupe_key))`.
pub fn alert_id(rule_id: &str, dedupe_key: &str) -> String {
    format!("al_{}", hex16(&format!("{rule_id}|{dedupe_key}")))
}

/// `baseline_id = "bl_" + hex16(sha256(canonical_json(content)))`.
pub fn baseline_id_from_value(content: &Value) -> serde_json::Result<String> {
    let canonical = canonical_json_value(content)?;
    Ok(format!("bl_{}", hex16(&canonical)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex_str("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn canonical_json_sorts_nested_keys() {
        let a = json!({"b": 1, "a": {"z": true, "y": [{"q": 2, "p": 1}]}});
        let b = json!({"a": {"y": [{"p": 1, "q": 2}], "z": true}, "b": 1});
        assert_eq!(
            canonical_json_value(&a).unwrap(),
            canonical_json_value(&b).unwrap()
        );
        assert_eq!(
            canonical_json_value(&a).unwrap(),
            r#"{"a":{"y":[{"p":1,"q":2}],"z":true},"b":1}"#
        );
    }

    #[test]
    fn dedupe_key_is_order_independent() {
        let ids_a = vec!["e2".to_string(), "e1".to_string(), "e3".to_string()];
        let ids_b = vec!["e1".to_string(), "e2".to_string(), "e3".to_string()];
        assert_eq!(dedupe_key("R004", &ids_a), dedupe_key("R004", &ids_b));
        assert_ne!(dedupe_key("R004", &ids_a), dedupe_key("R002", &ids_a));
    }

    #[test]
    fn alert_id_shape_is_stable() {
        let key = dedupe_key("R004", &["e1".to_string(), "e2".to_string()]);
        let id = alert_id("R004", &key);
        assert!(id.starts_with("al_"));
        assert_eq!(id.len(), 3 + 16);
        assert_eq!(id, alert_id("R004", &key));
    }
}
