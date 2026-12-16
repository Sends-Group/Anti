//! `antibody.control.v1` newline-delimited JSON control protocol messages.
//!
//! Requests are `{"op":"<name>","args":{...}}`; responses are either
//! `{"ok":true,"data":...}` or `{"ok":false,"error":{"code":"E_...","message":"..."}}`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ApiError;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlRequest {
    pub op: String,
    #[serde(default)]
    pub args: Value,
}

impl ControlRequest {
    pub fn new(op: impl Into<String>, args: Value) -> Self {
        Self {
            op: op.into(),
            args,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
}

impl ControlResponse {
    pub fn ok(data: Value) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(error: ApiError) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;
    use serde_json::json;

    #[test]
    fn ok_response_serializes_without_error_field() {
        let response = ControlResponse::ok(json!({"mode": "detect"}));
        assert_eq!(
            serde_json::to_string(&response).unwrap(),
            r#"{"ok":true,"data":{"mode":"detect"}}"#
        );
    }

    #[test]
    fn error_response_serializes_without_data_field() {
        let response = ControlResponse::err(ApiError::new(ErrorCode::NoAgent, "agent not running"));
        assert_eq!(
            serde_json::to_string(&response).unwrap(),
            r#"{"ok":false,"error":{"code":"E_NO_AGENT","message":"agent not running"}}"#
        );
    }

    #[test]
    fn control_request_roundtrips() {
        let raw = r#"{"op":"mode.set","args":{"mode":"detect"}}"#;
        let request: ControlRequest = serde_json::from_str(raw).unwrap();
        assert_eq!(request.op, "mode.set");
        assert_eq!(request.args, json!({"mode": "detect"}));
        assert_eq!(serde_json::to_string(&request).unwrap(), raw);
    }
}
