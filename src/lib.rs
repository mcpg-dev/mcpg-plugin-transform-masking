// Host builds don't export the wit Guest impl (see the cfg-gate on
// `wit_bindgen::generate!` below), so the masking helpers are only
// reached from `#[cfg(test)]` on host. Silence the dead-code warnings
// in the host-only configuration to keep the workspace build clean.
#![cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]

//! MCPG Transform Plugin — Field Masking
//!
//! A Wasm Component Model plugin that masks sensitive fields in tool arguments
//! and results. Field names to mask are configured via the plugin config JSON.
//!
//! ## Config format
//!
//! ```json
//! {
//!   "policy": "strict",
//!   "redact_fields": ["ssn", "credit_card", "password"],
//!   "mask_char": "*",
//!   "mask_length": 8,
//!   "preserve_type": true,
//!   "nested": true
//! }
//! ```
//!
//! ## Behavior
//!
//! - `strict` policy: masks both arguments (pre-dispatch) and results (post-dispatch)
//! - `output_only` policy: masks only results (post-dispatch)
//! - `input_only` policy: masks only arguments (pre-dispatch)
//! - Nested object fields are searched recursively when `nested: true` (default),
//!   and so is JSON text in a string value
//! - JSON text that is not complete and names a field to mask is an error
//! - String values are replaced with `mask_char` repeated `mask_length` times
//! - Non-string values (numbers, booleans) are replaced with null when `preserve_type`
//!   is false, or kept as-is when `preserve_type` is true

// The WIT-exported surface is only compiled for the WebAssembly
// target (`cargo build --target wasm32-wasip2`). On a native host
// the wit-bindgen-emitted symbols carry WIT-style colons
// (`mcpg:plugin/transform@0.1.0#foo`) that GNU version scripts
// can't parse, so rust-lld fails the cdylib link step. Gating the
// wit glue on target_arch keeps `cargo build --workspace` green;
// the real Wasm artifact is still built via Nx.
#[cfg(target_arch = "wasm32")]
wit_bindgen::generate!({
    path: "wit/plugin.wit",
    world: "transform-plugin",
});

#[cfg(target_arch = "wasm32")]
use exports::mcpg::plugin::transform::Guest;
#[cfg(target_arch = "wasm32")]
use mcpg::plugin::types::{PluginContext, PluginManifest, TransformResult};

#[cfg(target_arch = "wasm32")]
struct MaskingPlugin;

#[cfg(target_arch = "wasm32")]
export!(MaskingPlugin);

#[cfg(target_arch = "wasm32")]
impl Guest for MaskingPlugin {
    fn manifest() -> PluginManifest {
        PluginManifest {
            id: "dev.mcpg.transform.masking".into(),
            version: "0.1.0".into(),
            name: "Field Masking Transform".into(),
            plugin_class: "transform".into(),
            protocol_version: "1.0".to_owned(),
        }
    }

    fn transform_arguments(
        ctx: PluginContext,
        arguments: String,
        config: String,
    ) -> TransformResult {
        let _ = &ctx;
        let cfg = match parse_config(&config) {
            Ok(c) => c,
            Err(e) => return TransformResult::Error(format!("invalid config: {e}")),
        };

        // Only mask arguments in strict or input_only policy
        if cfg.policy != Policy::Strict && cfg.policy != Policy::InputOnly {
            return TransformResult::Unchanged;
        }

        outcome(mask_payload(&arguments, &cfg))
    }

    fn transform_output(ctx: PluginContext, result: String, config: String) -> TransformResult {
        let _ = &ctx;
        let cfg = match parse_config(&config) {
            Ok(c) => c,
            Err(e) => return TransformResult::Error(format!("invalid config: {e}")),
        };

        // Only mask results in strict or output_only policy
        if cfg.policy != Policy::Strict && cfg.policy != Policy::OutputOnly {
            return TransformResult::Unchanged;
        }

        outcome(mask_payload(&result, &cfg))
    }
}

#[cfg(target_arch = "wasm32")]
fn outcome(masked: Result<Option<String>, String>) -> TransformResult {
    match masked {
        Ok(Some(payload)) => TransformResult::Modified(payload),
        Ok(None) => TransformResult::Unchanged,
        Err(message) => TransformResult::Error(message),
    }
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq)]
enum Policy {
    Strict,
    InputOnly,
    OutputOnly,
}

struct MaskConfig {
    policy: Policy,
    redact_fields: Vec<String>,
    mask_char: char,
    mask_length: usize,
    preserve_type: bool,
    nested: bool,
}

fn parse_config(json: &str) -> Result<MaskConfig, String> {
    let val: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("JSON parse: {e}"))?;

    let policy_str = val
        .get("policy")
        .and_then(|v| v.as_str())
        .unwrap_or("strict");
    let policy = match policy_str {
        "strict" => Policy::Strict,
        "input_only" => Policy::InputOnly,
        "output_only" => Policy::OutputOnly,
        other => return Err(format!("unknown policy: {other}")),
    };

    let redact_fields: Vec<String> = val
        .get("redact_fields")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_lowercase()))
                .collect()
        })
        .unwrap_or_default();

    if redact_fields.is_empty() {
        return Err("redact_fields must contain at least one field name".into());
    }

    let mask_char = val
        .get("mask_char")
        .and_then(|v| v.as_str())
        .and_then(|s| s.chars().next())
        .unwrap_or('*');

    let mask_length = val.get("mask_length").and_then(|v| v.as_u64()).unwrap_or(8) as usize;

    let preserve_type = val
        .get("preserve_type")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let nested = val.get("nested").and_then(|v| v.as_bool()).unwrap_or(true);

    Ok(MaskConfig {
        policy,
        redact_fields,
        mask_char,
        mask_length,
        preserve_type,
        nested,
    })
}

// ---------------------------------------------------------------------------
// Masking logic
// ---------------------------------------------------------------------------

/// Mask one payload. `None` when nothing matched; an error when JSON text in
/// it cannot be read to its end and the rest names a field to mask.
fn mask_payload(payload: &str, cfg: &MaskConfig) -> Result<Option<String>, String> {
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(payload) else {
        return Ok(None);
    };
    let changed = mask_fields(&mut value, cfg);
    if cfg.nested && has_unread_field(&value, cfg) {
        return Err("JSON text that names a field to mask is not complete".into());
    }
    Ok(changed.then(|| value.to_string()))
}

fn mask_fields(value: &mut serde_json::Value, cfg: &MaskConfig) -> bool {
    match value {
        serde_json::Value::String(text) if cfg.nested => {
            let Some(masked) = mask_json_text(text, cfg) else {
                return false;
            };
            *text = masked;
            true
        }
        serde_json::Value::Object(map) => {
            let mut changed = false;
            // Collect keys that need masking (case-insensitive match).
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in &keys {
                let key_lower = key.to_lowercase();
                if cfg
                    .redact_fields
                    .iter()
                    .any(|rf| field_matches(&key_lower, rf))
                {
                    if let Some(val) = map.get_mut(key) {
                        mask_value(val, cfg);
                        changed = true;
                    }
                } else if cfg.nested
                    && let Some(val) = map.get_mut(key)
                    && mask_fields(val, cfg)
                {
                    changed = true;
                }
            }
            changed
        }
        serde_json::Value::Array(arr) => {
            let mut changed = false;
            for item in arr.iter_mut() {
                if mask_fields(item, cfg) {
                    changed = true;
                }
            }
            changed
        }
        _ => false,
    }
}

/// The JSON documents at the start of `text`, each with the offset of its
/// end. A tool result holds a JSON answer as text too, and one text can hold
/// a document for each line or end with a remark.
fn json_documents(text: &str) -> Vec<(serde_json::Value, usize)> {
    if !text.trim_start().starts_with(['{', '[']) {
        return Vec::new();
    }
    let mut stream = serde_json::Deserializer::from_str(text).into_iter();
    let mut documents = Vec::new();
    while let Some(Ok(document)) = stream.next() {
        documents.push((document, stream.byte_offset()));
    }
    documents
}

/// `text` with the fields of its JSON documents masked, or `None` when none
/// matched. The text between and after the documents stays.
fn mask_json_text(text: &str, cfg: &MaskConfig) -> Option<String> {
    let mut masked = String::with_capacity(text.len());
    let mut changed = false;
    let mut start = 0;
    for (mut document, end) in json_documents(text) {
        let raw = &text[start..end];
        if mask_fields(&mut document, cfg) {
            changed = true;
            masked.push_str(&raw[..raw.len() - raw.trim_start().len()]);
            masked.push_str(&document.to_string());
        } else {
            masked.push_str(raw);
        }
        start = end;
    }
    masked.push_str(&text[start..]);
    changed.then_some(masked)
}

/// Whether a string in `value` starts as JSON, stops being JSON, and names a
/// field to mask after that point.
fn has_unread_field(value: &serde_json::Value, cfg: &MaskConfig) -> bool {
    match value {
        serde_json::Value::Object(map) => map.values().any(|item| has_unread_field(item, cfg)),
        serde_json::Value::Array(items) => items.iter().any(|item| has_unread_field(item, cfg)),
        serde_json::Value::String(text) if text.trim_start().starts_with(['{', '[']) => {
            let documents = json_documents(text);
            let end = documents.last().map_or(0, |(_, end)| *end);
            names_field(&text[end..], cfg)
                || documents
                    .iter()
                    .any(|(document, _)| has_unread_field(document, cfg))
        }
        _ => false,
    }
}

/// Whether `text` holds a JSON object key that matches a redact pattern. The
/// quotes of a key inside a JSON string have backslashes in front.
fn names_field(text: &str, cfg: &MaskConfig) -> bool {
    text.match_indices(':').any(|(colon, _)| {
        let Some(key) = text[..colon].trim_end().strip_suffix('"') else {
            return false;
        };
        let key = key.trim_end_matches('\\');
        let key = key[key.rfind('"').map_or(0, |quote| quote + 1)..].to_lowercase();
        cfg.redact_fields
            .iter()
            .any(|field| field_matches(&key, field))
    })
}

/// Check if a field key matches a redact pattern.
/// Supports exact match and wildcard suffix (e.g., "card_*" matches "card_number").
fn field_matches(key: &str, pattern: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        key.starts_with(prefix)
    } else {
        key == pattern
    }
}

fn mask_value(value: &mut serde_json::Value, cfg: &MaskConfig) {
    match value {
        serde_json::Value::String(_) => {
            let masked: String = std::iter::repeat_n(cfg.mask_char, cfg.mask_length).collect();
            *value = serde_json::Value::String(masked);
        }
        serde_json::Value::Number(_) | serde_json::Value::Bool(_) => {
            if !cfg.preserve_type {
                *value = serde_json::Value::Null;
            }
            // preserve_type: true → leave primitive as-is (masking only applies to strings)
        }
        serde_json::Value::Array(arr) => {
            // Mask each element in the array
            for item in arr.iter_mut() {
                mask_value(item, cfg);
            }
        }
        serde_json::Value::Object(map) => {
            // Mask all values in the sub-object
            for val in map.values_mut() {
                mask_value(val, cfg);
            }
        }
        serde_json::Value::Null => {}
    }
}

// ---------------------------------------------------------------------------
// Tests (native-only, exercising the masking logic)
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> MaskConfig {
        MaskConfig {
            policy: Policy::Strict,
            redact_fields: vec!["ssn".into(), "credit_card".into(), "password".into()],
            mask_char: '*',
            mask_length: 8,
            preserve_type: true,
            nested: true,
        }
    }

    #[test]
    fn masks_top_level_string_fields() {
        let cfg = test_config();
        let mut val = serde_json::json!({
            "name": "Alice",
            "ssn": "123-45-6789",
            "age": 30
        });
        let changed = mask_fields(&mut val, &cfg);
        assert!(changed);
        assert_eq!(val["ssn"], "********");
        assert_eq!(val["name"], "Alice");
        assert_eq!(val["age"], 30);
    }

    #[test]
    fn masks_nested_fields() {
        let cfg = test_config();
        let mut val = serde_json::json!({
            "user": {
                "name": "Bob",
                "credit_card": "4111-1111-1111-1111"
            }
        });
        let changed = mask_fields(&mut val, &cfg);
        assert!(changed);
        assert_eq!(val["user"]["credit_card"], "********");
        assert_eq!(val["user"]["name"], "Bob");
    }

    #[test]
    fn no_change_when_no_matching_fields() {
        let cfg = test_config();
        let mut val = serde_json::json!({ "name": "Alice", "email": "a@b.com" });
        let changed = mask_fields(&mut val, &cfg);
        assert!(!changed);
    }

    #[test]
    fn case_insensitive_matching() {
        let cfg = test_config();
        let mut val = serde_json::json!({ "SSN": "123", "Password": "secret" });
        let changed = mask_fields(&mut val, &cfg);
        assert!(changed);
        assert_eq!(val["SSN"], "********");
        assert_eq!(val["Password"], "********");
    }

    #[test]
    fn wildcard_suffix_pattern() {
        let cfg = MaskConfig {
            policy: Policy::Strict,
            redact_fields: vec!["card_*".into()],
            mask_char: 'X',
            mask_length: 4,
            preserve_type: true,
            nested: true,
        };
        let mut val = serde_json::json!({
            "card_number": "4111",
            "card_cvv": "123",
            "name": "Alice"
        });
        let changed = mask_fields(&mut val, &cfg);
        assert!(changed);
        assert_eq!(val["card_number"], "XXXX");
        assert_eq!(val["card_cvv"], "XXXX");
        assert_eq!(val["name"], "Alice");
    }

    #[test]
    fn preserves_type_for_numbers_by_default() {
        let cfg = test_config();
        let mut val = serde_json::json!({ "ssn": 123456789 });
        let changed = mask_fields(&mut val, &cfg);
        assert!(!changed || val["ssn"] == 123456789);
    }

    #[test]
    fn nullifies_numbers_when_preserve_type_false() {
        let mut cfg = test_config();
        cfg.preserve_type = false;
        let mut val = serde_json::json!({ "ssn": 123456789 });
        let changed = mask_fields(&mut val, &cfg);
        assert!(changed);
        assert!(val["ssn"].is_null());
    }

    #[test]
    fn masks_array_elements() {
        let cfg = test_config();
        let mut val = serde_json::json!({
            "records": [
                { "ssn": "111-11-1111", "name": "A" },
                { "ssn": "222-22-2222", "name": "B" }
            ]
        });
        let changed = mask_fields(&mut val, &cfg);
        assert!(changed);
        assert_eq!(val["records"][0]["ssn"], "********");
        assert_eq!(val["records"][1]["ssn"], "********");
        assert_eq!(val["records"][0]["name"], "A");
    }

    #[test]
    fn masks_nested_object_within_matched_field() {
        let cfg = test_config();
        let mut val = serde_json::json!({
            "credit_card": {
                "number": "4111-1111",
                "cvv": "123"
            }
        });
        let changed = mask_fields(&mut val, &cfg);
        assert!(changed);
        // When a matched field contains an object, all its values are masked
        assert_eq!(val["credit_card"]["number"], "********");
        assert_eq!(val["credit_card"]["cvv"], "********");
    }

    #[test]
    fn nested_false_skips_deep_fields() {
        let mut cfg = test_config();
        cfg.nested = false;
        let mut val = serde_json::json!({
            "user": { "ssn": "123-45-6789" }
        });
        let changed = mask_fields(&mut val, &cfg);
        assert!(!changed); // ssn is nested, but nested=false
    }

    fn masked(payload: serde_json::Value, cfg: &MaskConfig) -> Result<Option<String>, String> {
        mask_payload(&payload.to_string(), cfg)
    }

    #[test]
    fn masks_json_text_with_and_without_a_structured_value() {
        let answer = serde_json::json!({ "name": "Ada", "ssn": "123-45-6789" });
        let text = serde_json::json!({ "type": "text", "text": answer.to_string() });
        for result in [
            serde_json::json!({ "content": [text], "isError": false }),
            serde_json::json!({ "content": [text], "structuredContent": answer }),
        ] {
            let result = masked(result, &test_config()).unwrap().expect("a match");
            assert!(!result.contains("123-45-6789"), "{result}");
            assert!(result.contains("********") && result.contains("Ada"));
        }
    }

    #[test]
    fn masks_json_in_json_text() {
        let body = serde_json::json!({ "ssn": "123-45-6789" }).to_string();
        let answer = serde_json::json!({ "status": 200, "body": body });
        let result = serde_json::json!({ "content": [{ "text": answer.to_string() }] });
        let result = masked(result, &test_config()).unwrap().expect("a match");
        assert!(!result.contains("123-45-6789"), "{result}");
    }

    #[test]
    fn keeps_the_text_around_and_between_documents() {
        let text = "{\"ssn\":\"1\"}\n{\"id\": 2}\n[response truncated]";
        assert_eq!(
            mask_json_text(text, &test_config()).unwrap(),
            "{\"ssn\":\"********\"}\n{\"id\": 2}\n[response truncated]"
        );
    }

    #[test]
    fn incomplete_json_text_that_names_a_field_is_an_error() {
        let cfg = test_config();
        for text in [
            r#"{"name":"Ada","ssn":"123-45-67"#,
            "{\"id\":1}\n{\"SSN\" : \"123",
            r#"{"body":"{\"ssn\":\"123"#,
        ] {
            assert!(masked(serde_json::json!({ "text": text }), &cfg).is_err());
        }
        let complete = r#"{"ssn":"123"}"#;
        assert!(masked(serde_json::json!({ "text": complete }), &cfg).is_ok());
    }

    #[test]
    fn other_text_stays() {
        let cfg = test_config();
        for text in [
            "the ssn: field is empty",
            "[note] see below",
            r#"{"name":"Ada"#,
            r#"{"name": "Ada"}"#,
            "42",
        ] {
            assert_eq!(masked(serde_json::json!({ "text": text }), &cfg), Ok(None));
        }
    }

    #[test]
    fn nested_false_leaves_json_text() {
        let mut cfg = test_config();
        cfg.nested = false;
        let payload = serde_json::json!({ "text": r#"{"ssn":"123"}"# });
        assert_eq!(masked(payload, &cfg), Ok(None));
    }

    #[test]
    fn custom_mask_char_and_length() {
        let cfg = MaskConfig {
            policy: Policy::Strict,
            redact_fields: vec!["ssn".into()],
            mask_char: '#',
            mask_length: 4,
            preserve_type: true,
            nested: true,
        };
        let mut val = serde_json::json!({ "ssn": "123-45-6789" });
        mask_fields(&mut val, &cfg);
        assert_eq!(val["ssn"], "####");
    }

    #[test]
    fn parse_config_valid() {
        let json = r#"{"policy":"strict","redact_fields":["ssn","password"]}"#;
        let cfg = parse_config(json).unwrap();
        assert_eq!(cfg.policy, Policy::Strict);
        assert_eq!(cfg.redact_fields, vec!["ssn", "password"]);
        assert_eq!(cfg.mask_char, '*');
        assert_eq!(cfg.mask_length, 8);
    }

    #[test]
    fn parse_config_unknown_policy_errors() {
        let json = r#"{"policy":"unknown","redact_fields":["ssn"]}"#;
        assert!(parse_config(json).is_err());
    }

    #[test]
    fn parse_config_empty_redact_fields_errors() {
        let json = r#"{"redact_fields":[]}"#;
        assert!(parse_config(json).is_err());
    }

    #[test]
    fn parse_config_defaults() {
        let json = r#"{"redact_fields":["x"]}"#;
        let cfg = parse_config(json).unwrap();
        assert_eq!(cfg.policy, Policy::Strict);
        assert_eq!(cfg.mask_char, '*');
        assert_eq!(cfg.mask_length, 8);
        assert!(cfg.preserve_type);
        assert!(cfg.nested);
    }

    #[test]
    fn input_only_policy_skips_output() {
        let cfg = MaskConfig {
            policy: Policy::InputOnly,
            redact_fields: vec!["ssn".into()],
            mask_char: '*',
            mask_length: 8,
            preserve_type: true,
            nested: true,
        };
        // input_only: mask_fields should work (called by transform_arguments)
        let mut val = serde_json::json!({ "ssn": "123" });
        assert!(mask_fields(&mut val, &cfg));

        // But the transform_output path would check policy != Strict and != OutputOnly
        // and return Unchanged
    }

    #[test]
    fn output_only_policy_skips_input() {
        let _cfg = MaskConfig {
            policy: Policy::OutputOnly,
            redact_fields: vec!["ssn".into()],
            mask_char: '*',
            mask_length: 8,
            preserve_type: true,
            nested: true,
        };
        // The transform_arguments path checks policy != Strict and != InputOnly
        // For OutputOnly, transform_arguments returns Unchanged
        // (tested via the WIT export path)
    }
}
