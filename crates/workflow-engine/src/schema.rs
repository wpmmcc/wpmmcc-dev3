use serde_json::Value;

use crate::error::WorkflowEngineError;

/// Parse raw model/agent text into JSON and strictly validate against `output_schema`
/// and optional allowed `route_keys`. Fails closed with `WorkflowEngineError::ValidationFailed`.
pub fn parse_and_validate_ai_json(
    raw_text: &str,
    output_schema: &Value,
    allowed_routes: Option<&[String]>,
) -> Result<Value, WorkflowEngineError> {
    let trimmed = raw_text.trim();
    if trimmed.is_empty() {
        return Err(WorkflowEngineError::ValidationFailed(
            "AI decision returned empty output; expected valid JSON".to_string(),
        ));
    }

    let candidate_json = extract_json_candidate(trimmed);
    let parsed: Value = serde_json::from_str(candidate_json).map_err(|e| {
        WorkflowEngineError::ValidationFailed(format!(
            "AI decision output is not valid JSON: {e}"
        ))
    })?;

    if !output_schema.is_null()
        && output_schema
            .as_object()
            .is_some_and(|o| !o.is_empty())
    {
        validate_json_against_schema(&parsed, output_schema).map_err(|reason| {
            WorkflowEngineError::ValidationFailed(format!(
                "AI decision JSON failed output_schema validation: {reason}"
            ))
        })?;
    }

    if let Some(routes) = allowed_routes.filter(|r| !r.is_empty()) {
        let route_key = parsed
            .get("route_key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(
                    "AI decision JSON missing non-empty string field 'route_key'".to_string(),
                )
            })?;
        if !routes.iter().any(|allowed| allowed == route_key) {
            return Err(WorkflowEngineError::ValidationFailed(format!(
                "AI decision route_key '{route_key}' not in allowed route_keys {routes:?}"
            )));
        }
    }

    Ok(parsed)
}

fn extract_json_candidate(trimmed: &str) -> &str {
    // Allow direct JSON first.
    if serde_json::from_str::<Value>(trimmed).is_ok() {
        return trimmed;
    }
    // Extract ```json ... ``` or ``` ... ``` block only if the entire payload is a fenced block.
    if let Some(rest) = trimmed.strip_prefix("```json").or_else(|| trimmed.strip_prefix("```JSON")) {
        let body = rest.trim_start_matches(['\r', '\n']);
        if let Some(end_idx) = body.rfind("```") {
            let inner = body[..end_idx].trim();
            if body[end_idx + 3..].trim().is_empty() {
                return inner;
            }
        }
    } else if let Some(rest) = trimmed.strip_prefix("```") {
        let body = rest.trim_start_matches(['\r', '\n']);
        if let Some(end_idx) = body.rfind("```") {
            let inner = body[..end_idx].trim();
            if body[end_idx + 3..].trim().is_empty() {
                return inner;
            }
        }
    }
    trimmed
}

/// Pure-Rust JSON Schema subset validator covering `type`, `required`, `properties`,
/// `additionalProperties`, `items`, `enum`, `minLength`, `maxLength`, `minimum`, `maximum`.
pub fn validate_json_against_schema(value: &Value, schema: &Value) -> Result<(), String> {
    let Some(schema_obj) = schema.as_object() else {
        return Ok(());
    };

    if let Some(expected_type) = schema_obj.get("type") {
        validate_type(value, expected_type)?;
    }

    if let Some(enum_vals) = schema_obj.get("enum").and_then(Value::as_array)
        && !enum_vals.iter().any(|candidate| candidate == value)
    {
        return Err(format!("value {value} is not one of enum {enum_vals:?}"));
    }

    if let Some(s) = value.as_str() {
        let char_len = s.chars().count();
        if let Some(min_len) = schema_obj.get("minLength").and_then(Value::as_u64)
            && (char_len as u64) < min_len
        {
            return Err(format!("string length {char_len} < minLength {min_len}"));
        }
        if let Some(max_len) = schema_obj.get("maxLength").and_then(Value::as_u64)
            && (char_len as u64) > max_len
        {
            return Err(format!("string length {char_len} > maxLength {max_len}"));
        }
    }

    if let Some(num) = value.as_f64() {
        if let Some(min) = schema_obj.get("minimum").and_then(Value::as_f64)
            && num < min
        {
            return Err(format!("number {num} < minimum {min}"));
        }
        if let Some(max) = schema_obj.get("maximum").and_then(Value::as_f64)
            && num > max
        {
            return Err(format!("number {num} > maximum {max}"));
        }
    }

    if let Some(obj) = value.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for req_key in required {
                if let Some(key) = req_key.as_str()
                    && !obj.contains_key(key)
                {
                    return Err(format!("missing required property '{key}'"));
                }
            }
        }
        if let Some(props) = schema_obj.get("properties").and_then(Value::as_object) {
            for (prop_key, prop_schema) in props {
                if let Some(prop_val) = obj.get(prop_key) {
                    validate_json_against_schema(prop_val, prop_schema)
                        .map_err(|e| format!("property '{prop_key}': {e}"))?;
                }
            }
            if schema_obj.get("additionalProperties").and_then(Value::as_bool) == Some(false) {
                for key in obj.keys() {
                    if !props.contains_key(key) {
                        return Err(format!("unexpected additional property '{key}'"));
                    }
                }
            }
        }
    }

    if let Some(arr) = value.as_array()
        && let Some(item_schema) = schema_obj.get("items")
    {
        for (idx, item) in arr.iter().enumerate() {
            validate_json_against_schema(item, item_schema)
                .map_err(|e| format!("item[{idx}]: {e}"))?;
        }
    }

    Ok(())
}

fn validate_type(value: &Value, expected: &Value) -> Result<(), String> {
    let matches_single = |ty: &str| -> bool {
        match ty {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "number" => value.is_number(),
            "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
            "boolean" => value.is_boolean(),
            "null" => value.is_null(),
            _ => true,
        }
    };

    if let Some(ty) = expected.as_str() {
        if !matches_single(ty) {
            return Err(format!("expected type '{ty}', got {value}"));
        }
        return Ok(());
    }
    if let Some(types) = expected.as_array() {
        if types
            .iter()
            .filter_map(Value::as_str)
            .any(matches_single)
        {
            return Ok(());
        }
        return Err(format!("expected one of types {types:?}, got {value}"));
    }
    Ok(())
}
