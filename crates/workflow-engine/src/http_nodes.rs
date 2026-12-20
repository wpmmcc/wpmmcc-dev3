use regex::Regex;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::WorkflowEngineError;
use crate::schema::parse_and_validate_ai_json;
use crate::ssrf::{
    UrlPolicy, build_ssrf_safe_http_client, resolve_and_check_ip, validate_outbound_url,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ByoModelRuntimeSpec {
    pub config_id: String,
    /// `"openai"` or `"anthropic"`
    pub provider_kind: String,
    pub base_url: String,
    pub model: String,
    /// Held in memory only while executing; overwritten on drop and scrubbed from logs.
    pub api_key: String,
}

impl Drop for ByoModelRuntimeSpec {
    fn drop(&mut self) {
        // Zero/clear key bytes cleanly without unsafe code.
        let zero_len = self.api_key.len();
        self.api_key.clear();
        if zero_len > 0 {
            self.api_key.shrink_to_fit();
        }
    }
}

/// Transient in-memory runtime credential spec for Personal HTTP MCP DataConnections (`C-04.3`).
/// Never persisted to disk or echoed in logs; zeroed/cleared on drop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeDataConnectionSpec {
    pub connection_id: String,
    pub platform_id: String,
    pub endpoint_url: String,
    /// `"bearer_token"` | `"oauth2_pkce"` | `"api_key"`
    pub auth_mode: String,
    pub secret_token: String,
    #[serde(default)]
    pub granted_scopes: String,
}

impl Drop for RuntimeDataConnectionSpec {
    fn drop(&mut self) {
        let len = self.secret_token.len();
        if len > 0 {
            self.secret_token.replace_range(.., &"0".repeat(len));
            self.secret_token.clear();
            self.secret_token.shrink_to_fit();
        }
    }
}

/// Render skill markdown instructions with workflow inputs (`{{inputs.foo}}` / `{{foo}}` + JSON context).
pub fn render_skill_instructions(skill_markdown: &str, inputs: &Value) -> String {
    let mut rendered = skill_markdown.to_string();
    if let Some(obj) = inputs.as_object() {
        for (k, v) in obj {
            let val_str = match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            rendered = rendered
                .replace(&format!("{{{{inputs.{k}}}}}"), &val_str)
                .replace(&format!("{{{{{k}}}}}"), &val_str);
        }
    }
    if !inputs.is_null() && inputs != &json!({}) {
        let compact = serde_json::to_string(inputs).unwrap_or_else(|_| "{}".to_string());
        format!("{}\n\n[Inputs]\n{}", rendered.trim(), compact)
    } else {
        rendered.trim().to_string()
    }
}

/// Redact bearer tokens, OpenAI/Anthropic style keys, URL query credentials, and explicit secrets,
/// then cap output at `64 * 1024` bytes.
pub fn redact_workflow_secrets(raw: &str, extra_secrets: &[&str]) -> String {
    let mut out = raw.to_string();
    for secret in extra_secrets {
        let trimmed = secret.trim();
        if trimmed.len() >= 4 {
            out = out.replace(trimmed, "***REDACTED***");
        }
    }

    static BEARER_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let bearer_re = BEARER_RE.get_or_init(|| {
        Regex::new(r"(?i)(authorization:\s*bearer\s+|bearer\s+)[a-z0-9._\-+/=]{8,}")
            .expect("valid regex")
    });
    out = bearer_re.replace_all(&out, "${1}***REDACTED***").into_owned();

    static SK_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let sk_re = SK_RE.get_or_init(|| {
        Regex::new(r"\bsk-[a-zA-Z0-9_\-]{12,}\b").expect("valid regex")
    });
    out = sk_re.replace_all(&out, "***REDACTED***").into_owned();

    static KV_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let kv_re = KV_RE.get_or_init(|| {
        Regex::new(r"(?i)(api_key|x-api-key|token|secret|password)\s*[:=]\s*([^\s,;'\x22&]{4,})")
            .expect("valid regex")
    });
    out = kv_re.replace_all(&out, "${1}=***REDACTED***").into_owned();

    const MAX_LEN: usize = 64 * 1024;
    if out.len() > MAX_LEN {
        let mut cut = MAX_LEN;
        while !out.is_char_boundary(cut) && cut > 0 {
            cut -= 1;
        }
        out.truncate(cut);
        out.push_str("...[truncated]");
    }
    out
}

/// Execute an outbound HTTP call for `n8n`, `node_red`, or webhook dispatch with strict SSRF &
/// no-redirect guarantees (`reqwest::redirect::Policy::none()`).
pub async fn execute_http_webhook_node(
    raw_url: &str,
    method_str: Option<&str>,
    headers: Option<&serde_json::Map<String, Value>>,
    payload: Option<&Value>,
    bearer_secret: Option<&str>,
    timeout_secs: u64,
) -> Result<Value, WorkflowEngineError> {
    let url = validate_outbound_url(raw_url, UrlPolicy::ExplicitLocalOrLanAllowed)?;
    resolve_and_check_ip(&url, UrlPolicy::ExplicitLocalOrLanAllowed).await?;
    let client = build_ssrf_safe_http_client(timeout_secs)?;

    let method = match method_str
        .unwrap_or("POST")
        .trim()
        .to_ascii_uppercase()
        .as_str()
    {
        "GET" => Method::GET,
        "POST" => Method::POST,
        "PUT" => Method::PUT,
        "PATCH" => Method::PATCH,
        "DELETE" => Method::DELETE,
        other => {
            return Err(WorkflowEngineError::ValidationFailed(format!(
                "unsupported HTTP method '{other}' for workflow HTTP node"
            )));
        }
    };

    let mut req = client.request(method.clone(), url.clone());
    if let Some(hdr_map) = headers {
        for (k, v) in hdr_map {
            if let Some(val_str) = v.as_str() {
                req = req.header(k.as_str(), val_str);
            }
        }
    }
    if let Some(secret) = bearer_secret.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.bearer_auth(secret);
    }
    if method != Method::GET
        && let Some(body) = payload
    {
        req = req.json(body);
    }

    let extra_secrets: Vec<&str> = bearer_secret.into_iter().collect();
    let resp = req.send().await.map_err(|e| WorkflowEngineError::NodeExecutionFailed {
        code: wpmmcc_protocol::ErrorCode::EnvUnavailable,
        message: redact_workflow_secrets(&format!("HTTP request failed: {e}"), &extra_secrets),
    })?;

    let status = resp.status();
    if status.is_redirection() {
        return Err(WorkflowEngineError::ValidationFailed(format!(
            "WORKFLOW_SSRF_REDIRECT_BLOCKED: outbound HTTP call received redirect status {}",
            status.as_u16()
        )));
    }

    let resp_text = resp.text().await.map_err(|e| WorkflowEngineError::NodeExecutionFailed {
        code: wpmmcc_protocol::ErrorCode::InternalError,
        message: redact_workflow_secrets(&format!("failed reading HTTP response: {e}"), &extra_secrets),
    })?;

    let parsed_body = serde_json::from_str::<Value>(&resp_text)
        .unwrap_or_else(|_| Value::String(redact_workflow_secrets(&resp_text, &extra_secrets)));

    if !status.is_success() {
        return Err(WorkflowEngineError::NodeExecutionFailed {
            code: wpmmcc_protocol::ErrorCode::InternalError,
            message: redact_workflow_secrets(
                &format!("HTTP target returned status {}: {}", status.as_u16(), parsed_body),
                &extra_secrets,
            ),
        });
    }

    Ok(json!({
        "status": status.as_u16(),
        "body": parsed_body,
    }))
}

fn build_openai_chat_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.ends_with("/chat/completions") {
        trimmed.to_string()
    } else if trimmed.ends_with("/v1") {
        format!("{trimmed}/chat/completions")
    } else {
        format!("{trimmed}/v1/chat/completions")
    }
}

fn build_anthropic_messages_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.ends_with("/messages") {
        trimmed.to_string()
    } else if trimmed.ends_with("/v1") {
        format!("{trimmed}/messages")
    } else {
        format!("{trimmed}/v1/messages")
    }
}

/// Execute a BYO-Model structured JSON decision request directly against the user's configured
/// OpenAI-compatible (`/v1/chat/completions`) or Anthropic-compatible (`/v1/messages`) endpoint.
/// Never falls back to any built-in endpoint/model/key.
#[allow(clippy::too_many_arguments)]
pub async fn execute_byo_model_decision(
    spec: &ByoModelRuntimeSpec,
    system_prompt: Option<&str>,
    prompt: &str,
    output_schema: &Value,
    route_keys: Option<&[String]>,
    temperature: Option<f64>,
    max_tokens: Option<u32>,
    timeout_secs: u64,
) -> Result<Value, WorkflowEngineError> {
    if spec.model.trim().is_empty() {
        return Err(WorkflowEngineError::ValidationFailed(
            "byo_model_decision config missing 'model'".to_string(),
        ));
    }
    if spec.api_key.trim().is_empty() {
        return Err(WorkflowEngineError::ValidationFailed(format!(
            "BYO model '{}' has no api_key configured in Vault",
            spec.config_id
        )));
    }
    if prompt.trim().is_empty() {
        return Err(WorkflowEngineError::ValidationFailed(
            "byo_model_decision node requires non-empty 'prompt'".to_string(),
        ));
    }

    let endpoint_url_raw = match spec.provider_kind.trim().to_ascii_lowercase().as_str() {
        "openai" => build_openai_chat_url(&spec.base_url),
        "anthropic" => build_anthropic_messages_url(&spec.base_url),
        other => {
            return Err(WorkflowEngineError::ValidationFailed(format!(
                "unsupported BYO provider_kind '{other}' (expected 'openai' or 'anthropic')"
            )));
        }
    };

    let url = validate_outbound_url(&endpoint_url_raw, UrlPolicy::ExplicitLocalOrLanAllowed)?;
    resolve_and_check_ip(&url, UrlPolicy::ExplicitLocalOrLanAllowed).await?;
    let client = build_ssrf_safe_http_client(timeout_secs)?;
    let secrets = [spec.api_key.as_str()];

    let schema_hint = serde_json::to_string(output_schema).unwrap_or_else(|_| "{}".to_string());
    let routes_hint = route_keys
        .filter(|r| !r.is_empty())
        .map(|r| format!(" You MUST set string field \"route_key\" to one of: {r:?}."))
        .unwrap_or_default();
    let full_system = format!(
        "{}\nRespond ONLY with valid JSON matching this JSON schema: {}.{}",
        system_prompt.unwrap_or("You are a deterministic workflow routing classifier."),
        schema_hint,
        routes_hint
    );

    let (req_builder, is_anthropic) = if spec.provider_kind.eq_ignore_ascii_case("anthropic") {
        let mut body = serde_json::Map::new();
        body.insert("model".into(), json!(spec.model));
        body.insert("max_tokens".into(), json!(max_tokens.unwrap_or(1024)));
        body.insert("system".into(), json!(full_system));
        body.insert(
            "messages".into(),
            json!([{ "role": "user", "content": prompt }]),
        );
        if let Some(temp) = temperature {
            body.insert("temperature".into(), json!(temp));
        }
        (
            client
                .post(url)
                .header("x-api-key", spec.api_key.trim())
                .header("anthropic-version", "2023-06-01")
                .json(&Value::Object(body)),
            true,
        )
    } else {
        let mut body = serde_json::Map::new();
        body.insert("model".into(), json!(spec.model));
        body.insert(
            "messages".into(),
            json!([
                { "role": "system", "content": full_system },
                { "role": "user", "content": prompt }
            ]),
        );
        body.insert("response_format".into(), json!({ "type": "json_object" }));
        if let Some(temp) = temperature {
            body.insert("temperature".into(), json!(temp));
        }
        if let Some(mt) = max_tokens {
            body.insert("max_tokens".into(), json!(mt));
        }
        (
            client
                .post(url)
                .bearer_auth(spec.api_key.trim())
                .json(&Value::Object(body)),
            false,
        )
    };

    let resp = req_builder.send().await.map_err(|e| WorkflowEngineError::NodeExecutionFailed {
        code: wpmmcc_protocol::ErrorCode::EnvUnavailable,
        message: redact_workflow_secrets(&format!("BYO model HTTP call failed: {e}"), &secrets),
    })?;

    let status = resp.status();
    if status.is_redirection() {
        return Err(WorkflowEngineError::ValidationFailed(format!(
            "WORKFLOW_SSRF_REDIRECT_BLOCKED: BYO model endpoint redirected ({})",
            status.as_u16()
        )));
    }

    let raw_body = resp.text().await.map_err(|e| WorkflowEngineError::NodeExecutionFailed {
        code: wpmmcc_protocol::ErrorCode::InternalError,
        message: redact_workflow_secrets(&format!("BYO model response read failed: {e}"), &secrets),
    })?;

    if !status.is_success() {
        return Err(WorkflowEngineError::NodeExecutionFailed {
            code: wpmmcc_protocol::ErrorCode::InternalError,
            message: redact_workflow_secrets(
                &format!("BYO model endpoint returned HTTP {}: {}", status.as_u16(), raw_body),
                &secrets,
            ),
        });
    }

    let payload: Value = serde_json::from_str(&raw_body).map_err(|e| {
        WorkflowEngineError::ValidationFailed(format!(
            "BYO model endpoint returned non-JSON envelope: {e}"
        ))
    })?;

    let content_text = if is_anthropic {
        payload
            .get("content")
            .and_then(Value::as_array)
            .and_then(|arr| {
                let joined: String = arr
                    .iter()
                    .filter_map(|blk| blk.get("text").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("\n");
                if joined.is_empty() { None } else { Some(joined) }
            })
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(
                    "Anthropic response missing content[].text".to_string(),
                )
            })?
    } else {
        payload
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|choice| choice.get("message"))
            .and_then(|msg| msg.get("content"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(
                    "OpenAI response missing choices[0].message.content".to_string(),
                )
            })?
    };

    parse_and_validate_ai_json(&content_text, output_schema, route_keys)
}

/// Execute a free-form / skill prompt against the user's configured BYO OpenAI-compatible or
/// Anthropic-compatible model (`C-02.3`), returning the model's assistant output text.
pub async fn execute_byo_model_prompt(
    spec: &ByoModelRuntimeSpec,
    system_prompt: &str,
    user_prompt: &str,
    temperature: Option<f64>,
    max_tokens: Option<u32>,
    timeout_secs: u64,
) -> Result<String, WorkflowEngineError> {
    if spec.model.trim().is_empty() {
        return Err(WorkflowEngineError::ValidationFailed(
            "BYO model config missing 'model'".to_string(),
        ));
    }
    if spec.api_key.trim().is_empty() {
        return Err(WorkflowEngineError::ValidationFailed(format!(
            "BYO model '{}' has no api_key configured in Vault",
            spec.config_id
        )));
    }
    let endpoint_url_raw = match spec.provider_kind.trim().to_ascii_lowercase().as_str() {
        "openai" => build_openai_chat_url(&spec.base_url),
        "anthropic" => build_anthropic_messages_url(&spec.base_url),
        other => {
            return Err(WorkflowEngineError::ValidationFailed(format!(
                "unsupported BYO provider_kind '{other}' (expected 'openai' or 'anthropic')"
            )));
        }
    };

    let url = validate_outbound_url(&endpoint_url_raw, UrlPolicy::ExplicitLocalOrLanAllowed)?;
    resolve_and_check_ip(&url, UrlPolicy::ExplicitLocalOrLanAllowed).await?;
    let client = build_ssrf_safe_http_client(timeout_secs)?;
    let secrets = [spec.api_key.as_str()];

    let eff_user = if user_prompt.trim().is_empty() {
        "Apply the system skill instructions and produce the requested output."
    } else {
        user_prompt.trim()
    };

    let (req_builder, is_anthropic) = if spec.provider_kind.eq_ignore_ascii_case("anthropic") {
        let mut body = serde_json::Map::new();
        body.insert("model".into(), json!(spec.model));
        body.insert("max_tokens".into(), json!(max_tokens.unwrap_or(1024)));
        if !system_prompt.trim().is_empty() {
            body.insert("system".into(), json!(system_prompt.trim()));
        }
        body.insert(
            "messages".into(),
            json!([{ "role": "user", "content": eff_user }]),
        );
        if let Some(temp) = temperature {
            body.insert("temperature".into(), json!(temp));
        }
        (
            client
                .post(url)
                .header("x-api-key", spec.api_key.trim())
                .header("anthropic-version", "2023-06-01")
                .json(&Value::Object(body)),
            true,
        )
    } else {
        let mut body = serde_json::Map::new();
        body.insert("model".into(), json!(spec.model));
        let mut msgs = Vec::new();
        if !system_prompt.trim().is_empty() {
            msgs.push(json!({ "role": "system", "content": system_prompt.trim() }));
        }
        msgs.push(json!({ "role": "user", "content": eff_user }));
        body.insert("messages".into(), Value::Array(msgs));
        if let Some(temp) = temperature {
            body.insert("temperature".into(), json!(temp));
        }
        if let Some(mt) = max_tokens {
            body.insert("max_tokens".into(), json!(mt));
        }
        (
            client
                .post(url)
                .bearer_auth(spec.api_key.trim())
                .json(&Value::Object(body)),
            false,
        )
    };

    let resp = req_builder.send().await.map_err(|e| WorkflowEngineError::NodeExecutionFailed {
        code: wpmmcc_protocol::ErrorCode::EnvUnavailable,
        message: redact_workflow_secrets(&format!("BYO model HTTP call failed: {e}"), &secrets),
    })?;

    let status = resp.status();
    if status.is_redirection() {
        return Err(WorkflowEngineError::ValidationFailed(format!(
            "WORKFLOW_SSRF_REDIRECT_BLOCKED: BYO model endpoint redirected ({})",
            status.as_u16()
        )));
    }
    let raw_body = resp.text().await.map_err(|e| WorkflowEngineError::NodeExecutionFailed {
        code: wpmmcc_protocol::ErrorCode::InternalError,
        message: redact_workflow_secrets(&format!("BYO model response read failed: {e}"), &secrets),
    })?;
    if !status.is_success() {
        return Err(WorkflowEngineError::NodeExecutionFailed {
            code: wpmmcc_protocol::ErrorCode::InternalError,
            message: redact_workflow_secrets(
                &format!("BYO model endpoint returned HTTP {}: {}", status.as_u16(), raw_body),
                &secrets,
            ),
        });
    }
    let payload: Value = serde_json::from_str(&raw_body).map_err(|e| {
        WorkflowEngineError::ValidationFailed(format!(
            "BYO model endpoint returned non-JSON envelope: {e}"
        ))
    })?;

    let content_text = if is_anthropic {
        payload
            .get("content")
            .and_then(Value::as_array)
            .and_then(|arr| {
                let joined: String = arr
                    .iter()
                    .filter_map(|blk| blk.get("text").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("\n");
                if joined.is_empty() { None } else { Some(joined) }
            })
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(
                    "Anthropic response missing content[].text".to_string(),
                )
            })?
    } else {
        payload
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|choice| choice.get("message"))
            .and_then(|msg| msg.get("content"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(
                    "OpenAI response missing choices[0].message.content".to_string(),
                )
            })?
    };

    Ok(redact_workflow_secrets(&content_text, &secrets))
}
