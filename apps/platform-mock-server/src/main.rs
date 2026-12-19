//! Standalone containerized 39-platform MCP + REST + S3/CF/Git mock service (`wpmmcc-platform-mock`).
//! Zero `unsafe_code`, zero OpenSSL/GPL — pure `axum` + `tokio` + `serde_json` + `ring` + `sha2` + `clap`.

mod platforms;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{any, get, post, put},
};
use chrono::Utc;
use clap::Parser;
use ring::hmac;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::platforms::{PlatformSpec, all_platforms, find_platform};

#[derive(Parser, Debug)]
#[command(
    name = "wpmmcc-platform-mock",
    about = "Standalone 39-platform MCP/REST + S3/CF/Git mock server for wpmmcc Simulation Mode"
)]
struct Cli {
    /// Listen address (e.g. 0.0.0.0:18977)
    #[arg(long, env = "WPMMCC_MOCK_LISTEN", default_value = "0.0.0.0:18977")]
    listen: String,

    /// Optional persistent data directory for S3 objects & CF tunnel routes
    #[arg(long, env = "WPMMCC_MOCK_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Optional expected HMAC secret for webhook/signature verification tests
    #[arg(long, env = "WPMMCC_MOCK_HMAC_SECRET")]
    hmac_secret: Option<String>,
}

#[derive(Clone)]
struct AppState {
    storage_root: PathBuf,
    hmac_secret: Option<String>,
    s3_secrets_by_ak: Arc<RwLock<HashMap<String, String>>>,
    platform_records: Arc<RwLock<BTreeMap<String, Vec<Value>>>>,
    cf_routes: Arc<RwLock<Vec<Value>>>,
    git_repos: Arc<RwLock<BTreeMap<String, Vec<Value>>>>,
}

impl AppState {
    fn new(storage_root: PathBuf, hmac_secret: Option<String>) -> Self {
        let mut ak_map = HashMap::new();
        ak_map.insert(
            "AKIA_MOCK_R2_2026".to_string(),
            "mock_r2_secret_key_sigv4_verified_2026".to_string(),
        );
        ak_map.insert(
            "LTAI_MOCK_OSS_2026".to_string(),
            "mock_oss_secret_key_sigv4_verified_2026".to_string(),
        );
        ak_map.insert("minioadmin".to_string(), "minioadmin123".to_string());
        if let Ok(extra) = std::env::var("WPMMCC_MOCK_S3_CREDENTIALS") {
            for pair in extra.split(',') {
                if let Some((ak, sk)) = pair.split_once(':') {
                    let ak_t = ak.trim();
                    let sk_t = sk.trim();
                    if !ak_t.is_empty() && !sk_t.is_empty() {
                        ak_map.insert(ak_t.to_string(), sk_t.to_string());
                    }
                }
            }
        }

        let mut records = BTreeMap::new();
        for p in all_platforms() {
            records.insert(p.platform_id.to_string(), p.sample_records);
        }

        Self {
            storage_root,
            hmac_secret,
            s3_secrets_by_ak: Arc::new(RwLock::new(ak_map)),
            platform_records: Arc::new(RwLock::new(records)),
            cf_routes: Arc::new(RwLock::new(Vec::new())),
            git_repos: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }
}

async fn apply_fault_injection(headers: &HeaderMap, rpc_id: Option<&Value>) -> Option<Response> {
    if let Some(lat_hdr) = headers.get("x-mock-latency-ms").and_then(|v| v.to_str().ok())
        && let Ok(ms) = lat_hdr.trim().parse::<u64>()
    {
        let bounded = ms.min(30_000);
        if bounded > 0 {
            tokio::time::sleep(Duration::from_millis(bounded)).await;
        }
    }

    let forced_code = headers
        .get("x-mock-status")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u16>().ok())?;
    let status = StatusCode::from_u16(forced_code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let (err_code, message) = match status.as_u16() {
        400 => ("BAD_REQUEST", "Fault-injected 400 Bad Request"),
        401 => ("UNAUTHORIZED", "Fault-injected 401 Unauthorized"),
        403 => ("FORBIDDEN", "Fault-injected 403 Forbidden"),
        429 => ("RATE_LIMIT_EXCEEDED", "Fault-injected 429 Too Many Requests"),
        500 => ("INTERNAL_ERROR", "Fault-injected 500 Internal Server Error"),
        _ => ("MOCK_FAULT_INJECTED", "Fault-injected HTTP error"),
    };
    let body = if let Some(id) = rpc_id {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -(status.as_u16() as i64),
                "message": message,
                "data": { "http_status": status.as_u16(), "error_code": err_code }
            }
        })
    } else {
        json!({
            "ok": false,
            "error": {
                "code": err_code,
                "http_status": status.as_u16(),
                "message": message
            }
        })
    };
    let mut resp = (status, Json(body)).into_response();
    if status == StatusCode::TOO_MANY_REQUESTS {
        resp.headers_mut()
            .insert("retry-after", HeaderValue::from_static("1"));
    }
    Some(resp)
}

#[derive(Debug)]
enum AuthValidationResult {
    Valid { read_only_token: bool },
    Unauthorized(String),
    Forbidden(String),
}

fn validate_platform_auth(
    headers: &HeaderMap,
    platform: &PlatformSpec,
    hmac_secret: Option<&str>,
    body: &[u8],
) -> AuthValidationResult {
    let bearer_tok = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let trimmed = v.trim();
            trimmed
                .strip_prefix("Bearer ")
                .or_else(|| trimmed.strip_prefix("bearer "))
                .or_else(|| trimmed.strip_prefix("token "))
                .or_else(|| trimmed.strip_prefix("OAuth "))
                .map(str::trim)
        });
    let api_key = headers
        .get("x-api-key")
        .or_else(|| headers.get("x-oauth-token"))
        .or_else(|| headers.get("x-access-token"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let sig_header = headers
        .get("x-mock-signature")
        .or_else(|| headers.get("x-hub-signature-256"))
        .or_else(|| headers.get("x-lark-signature"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim);

    if let Some(sig) = sig_header {
        if sig.is_empty() || sig.eq_ignore_ascii_case("invalid") {
            return AuthValidationResult::Unauthorized(format!(
                "Invalid signature header for `{}`",
                platform.platform_id
            ));
        }
        if let Some(secret) = hmac_secret {
            let expected_hex = hex_encode(&hmac_sha256(secret.as_bytes(), body));
            let normalized = sig.strip_prefix("sha256=").unwrap_or(sig);
            if !normalized.eq_ignore_ascii_case(&expected_hex) {
                return AuthValidationResult::Unauthorized(format!(
                    "HMAC signature mismatch for `{}`",
                    platform.platform_id
                ));
            }
        }
    }

    let credential = bearer_tok.or(api_key).unwrap_or("");
    if credential.is_empty() && sig_header.is_none() {
        return AuthValidationResult::Unauthorized(format!(
            "Missing {} credentials for platform `{}`",
            platform.auth_kind, platform.platform_id
        ));
    }

    let lower = credential.to_ascii_lowercase();
    if lower.starts_with("invalid")
        || lower.starts_with("expired")
        || lower.starts_with("bad")
        || lower.starts_with("revoked")
    {
        return AuthValidationResult::Unauthorized(format!(
            "Rejected invalid/expired token for `{}`",
            platform.platform_id
        ));
    }
    if lower.contains("forbidden") || lower.contains("insufficient_scope") {
        return AuthValidationResult::Forbidden(format!(
            "Insufficient OAuth scope for `{}`",
            platform.platform_id
        ));
    }

    AuthValidationResult::Valid {
        read_only_token: lower.contains("readonly"),
    }
}

fn auth_error_response(
    status: StatusCode,
    msg: String,
    rpc_id: Option<&Value>,
) -> Response {
    if let Some(id) = rpc_id {
        (
            status,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": if status == StatusCode::UNAUTHORIZED { -32001 } else { -32003 },
                    "message": msg,
                    "data": { "http_status": status.as_u16() }
                }
            })),
        )
            .into_response()
    } else {
        (
            status,
            Json(json!({
                "ok": false,
                "error": {
                    "code": if status == StatusCode::UNAUTHORIZED { "UNAUTHORIZED" } else { "FORBIDDEN" },
                    "http_status": status.as_u16(),
                    "message": msg
                }
            })),
        )
            .into_response()
    }
}

async fn healthz() -> impl IntoResponse {
    let all = all_platforms();
    Json(json!({
        "ok": true,
        "service": "wpmmcc-platform-mock",
        "platforms_count": all.len(),
        "services": [
            "mcp_39_platforms",
            "rest_39_platforms",
            "s3_sigv4",
            "cf_tunnel_v4",
            "git_platforms"
        ]
    }))
}

async fn list_platforms() -> impl IntoResponse {
    let all = all_platforms();
    let cn_count = all.iter().filter(|p| p.region == "cn").count();
    let global_count = all.iter().filter(|p| p.region == "global").count();
    let items: Vec<Value> = all
        .into_iter()
        .map(|p| {
            let tools = p.mcp_tools();
            json!({
                "platform_id": p.platform_id,
                "region": p.region,
                "display_name": p.display_name,
                "auth_kind": p.auth_kind,
                "transport_priority": p.transport_priority,
                "api_version": p.api_version,
                "mcp_endpoint": format!("/mcp/{}", p.platform_id),
                "rest_endpoint_prefix": format!("/api/{}", p.platform_id),
                "tools": tools,
            })
        })
        .collect();
    Json(json!({
        "ok": true,
        "total": items.len(),
        "cn_count": cn_count,
        "global_count": global_count,
        "platforms": items,
    }))
}

async fn mcp_platform_handler(
    State(state): State<AppState>,
    AxumPath(platform_id): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_val: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            if let Some(fault) = apply_fault_injection(&headers, Some(&Value::Null)).await {
                return fault;
            }
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                })),
            )
                .into_response();
        }
    };
    let rpc_id = req_val.get("id").cloned().unwrap_or(Value::Null);

    if let Some(fault) = apply_fault_injection(&headers, Some(&rpc_id)).await {
        return fault;
    }

    let Some(platform) = find_platform(&platform_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32004,
                    "message": format!("Unknown platform_id `{platform_id}`")
                }
            })),
        )
            .into_response();
    };

    let read_only_token = match validate_platform_auth(
        &headers,
        &platform,
        state.hmac_secret.as_deref(),
        &body,
    ) {
        AuthValidationResult::Valid { read_only_token } => read_only_token,
        AuthValidationResult::Unauthorized(msg) => {
            return auth_error_response(StatusCode::UNAUTHORIZED, msg, Some(&rpc_id));
        }
        AuthValidationResult::Forbidden(msg) => {
            return auth_error_response(StatusCode::FORBIDDEN, msg, Some(&rpc_id));
        }
    };

    let method = req_val
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let params = req_val.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => Json(json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": format!("wpmmcc-mock-{}", platform.platform_id),
                    "version": "1.0.0",
                    "platform_id": platform.platform_id,
                    "region": platform.region,
                }
            }
        }))
        .into_response(),
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "ping" => Json(json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {}
        }))
        .into_response(),
        "tools/list" => {
            let tools: Vec<Value> = platform
                .mcp_tools()
                .into_iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "inputSchema": t.input_schema,
                        "annotations": {
                            "readOnlyHint": t.read_only,
                            "destructiveHint": false,
                            "idempotentHint": t.read_only,
                        }
                    })
                })
                .collect();
            Json(json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": { "tools": tools }
            }))
            .into_response()
        }
        "tools/call" => {
            let tool_name = params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if tool_name.is_empty() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "error": { "code": -32602, "message": "Missing params.name in tools/call" }
                    })),
                )
                    .into_response();
            }
            let tools = platform.mcp_tools();
            let Some(tool_spec) = tools.iter().find(|t| t.name == tool_name) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "error": {
                            "code": -32601,
                            "message": format!("Tool `{tool_name}` is not registered on `{}`", platform.platform_id)
                        }
                    })),
                )
                    .into_response();
            };

            if read_only_token && !tool_spec.read_only {
                return auth_error_response(
                    StatusCode::FORBIDDEN,
                    format!(
                        "Read-only credentials cannot invoke mutating tool `{tool_name}` on `{}`",
                        platform.platform_id
                    ),
                    Some(&rpc_id),
                );
            }

            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            if !args.is_object() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "error": { "code": -32602, "message": "params.arguments must be a JSON object" }
                    })),
                )
                    .into_response();
            }

            let payload = if tool_spec.read_only {
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(20)
                    .clamp(1, 100) as usize;
                let query_filter = args
                    .get("query")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let recs = {
                    let guard = state.platform_records.read().expect("records read lock");
                    let all = guard
                        .get(platform.platform_id)
                        .cloned()
                        .unwrap_or_default();
                    all.into_iter()
                        .filter(|item| {
                            query_filter.is_empty()
                                || item.to_string().to_ascii_lowercase().contains(&query_filter)
                        })
                        .take(limit)
                        .collect::<Vec<_>>()
                };
                json!({
                    "ok": true,
                    "simulated": true,
                    "platform_id": platform.platform_id,
                    "region": platform.region,
                    "tool": tool_name,
                    "resource": platform.default_resource,
                    "count": recs.len(),
                    "items": recs,
                    "checked_at": Utc::now().to_rfc3339(),
                })
            } else {
                let title = args
                    .get("title")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        args.get("message")
                            .or_else(|| args.get("text"))
                            .or_else(|| args.get("name"))
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    });
                let Some(title_val) = title else {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "error": {
                                "code": -32602,
                                "message": format!("Write tool `{tool_name}` requires non-empty `title` (or `message`/`text`/`name`)")
                            }
                        })),
                    )
                        .into_response();
                };
                let new_id = format!(
                    "{}_{}",
                    platform.platform_id.replace('-', "_"),
                    &Uuid::new_v4().simple().to_string()[..8]
                );
                let created = json!({
                    "id": new_id,
                    "title": title_val,
                    "platform_id": platform.platform_id,
                    "payload": args.get("payload").cloned().unwrap_or_else(|| args.clone()),
                    "created_at": Utc::now().to_rfc3339(),
                    "simulated": true,
                });
                {
                    let mut guard = state.platform_records.write().expect("records write lock");
                    let list = guard
                        .entry(platform.platform_id.to_string())
                        .or_default();
                    list.push(created.clone());
                    if list.len() > 200 {
                        let drain_n = list.len() - 200;
                        list.drain(0..drain_n);
                    }
                }
                json!({
                    "ok": true,
                    "simulated": true,
                    "platform_id": platform.platform_id,
                    "tool": tool_name,
                    "created": created,
                })
            };

            let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
            Json(json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "content": [{ "type": "text", "text": text }],
                    "structuredContent": payload,
                    "isError": false
                }
            }))
            .into_response()
        }
        other => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32601,
                    "message": format!("Unsupported MCP method `{other}`")
                }
            })),
        )
            .into_response(),
    }
}

async fn rest_platform_root_handler(
    state: State<AppState>,
    method: Method,
    AxumPath(platform_id): AxumPath<String>,
    query: Query<BTreeMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    rest_platform_inner(state, method, platform_id, String::new(), query, headers, body).await
}

async fn rest_platform_handler(
    state: State<AppState>,
    method: Method,
    AxumPath((platform_id, rest)): AxumPath<(String, String)>,
    query: Query<BTreeMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    rest_platform_inner(state, method, platform_id, rest, query, headers, body).await
}

async fn rest_platform_inner(
    State(state): State<AppState>,
    method: Method,
    platform_id: String,
    rest: String,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(fault) = apply_fault_injection(&headers, None).await {
        return fault;
    }

    let Some(platform) = find_platform(&platform_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "ok": false,
                "error": { "code": "PLATFORM_NOT_FOUND", "message": format!("Unknown platform `{platform_id}`") }
            })),
        )
            .into_response();
    };

    let read_only_token = match validate_platform_auth(
        &headers,
        &platform,
        state.hmac_secret.as_deref(),
        &body,
    ) {
        AuthValidationResult::Valid { read_only_token } => read_only_token,
        AuthValidationResult::Unauthorized(msg) => {
            return auth_error_response(StatusCode::UNAUTHORIZED, msg, None);
        }
        AuthValidationResult::Forbidden(msg) => {
            return auth_error_response(StatusCode::FORBIDDEN, msg, None);
        }
    };

    let resource_path = if rest.trim().is_empty() {
        platform.default_resource.to_string()
    } else {
        rest.trim_start_matches('/').to_string()
    };

    match method {
        Method::GET => {
            let items = {
                let guard = state.platform_records.read().expect("records read lock");
                guard
                    .get(platform.platform_id)
                    .cloned()
                    .unwrap_or_default()
            };
            Json(json!({
                "ok": true,
                "simulated": true,
                "platform_id": platform.platform_id,
                "api_version": platform.api_version,
                "resource": resource_path,
                "query": query,
                "items": items,
            }))
            .into_response()
        }
        Method::POST | Method::PUT | Method::PATCH => {
            if read_only_token {
                return auth_error_response(
                    StatusCode::FORBIDDEN,
                    format!("Read-only credentials cannot mutate `{}`", platform.platform_id),
                    None,
                );
            }
            let payload: Value = match serde_json::from_slice::<Value>(&body) {
                Ok(v) if v.is_object() => v,
                _ => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({
                            "ok": false,
                            "error": {
                                "code": "INVALID_JSON_BODY",
                                "message": "REST write request requires a valid JSON object body"
                            }
                        })),
                    )
                        .into_response();
                }
            };
            let new_id = format!(
                "{}_{}",
                platform.platform_id.replace('-', "_"),
                &Uuid::new_v4().simple().to_string()[..8]
            );
            let record = json!({
                "id": new_id,
                "resource": resource_path,
                "data": payload,
                "created_at": Utc::now().to_rfc3339(),
                "simulated": true,
            });
            {
                let mut guard = state.platform_records.write().expect("records write lock");
                let list = guard
                    .entry(platform.platform_id.to_string())
                    .or_default();
                list.push(record.clone());
                if list.len() > 200 {
                    let drain_n = list.len() - 200;
                    list.drain(0..drain_n);
                }
            }
            let status = if method == Method::POST {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            };
            (
                status,
                Json(json!({
                    "ok": true,
                    "simulated": true,
                    "platform_id": platform.platform_id,
                    "record": record,
                })),
            )
                .into_response()
        }
        Method::DELETE => {
            if read_only_token {
                return auth_error_response(
                    StatusCode::FORBIDDEN,
                    format!("Read-only credentials cannot delete on `{}`", platform.platform_id),
                    None,
                );
            }
            Json(json!({
                "ok": true,
                "simulated": true,
                "platform_id": platform.platform_id,
                "deleted_resource": resource_path,
            }))
            .into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

// ============================================================================
// Pure-Rust SigV4 S3/R2/OSS Mock + CF Tunnel v4 + Git API
// ============================================================================

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn hmac_sha256(key_bytes: &[u8], msg: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key_bytes);
    hmac::sign(&key, msg).as_ref().to_vec()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn compute_sigv4_signature(
    method: &str,
    host_header: &str,
    canonical_uri_raw: &str,
    query_pairs: &[(String, String)],
    region: &str,
    secret_access_key: &str,
    payload: &[u8],
    amz_date: &str,
) -> String {
    let date_stamp = amz_date.get(..8).unwrap_or("20261214");
    let eff_region = if region.trim().is_empty() {
        "auto"
    } else {
        region.trim()
    };
    let payload_hash = sha256_hex(payload);

    let canonical_uri = if canonical_uri_raw.is_empty() {
        "/".to_string()
    } else if canonical_uri_raw.starts_with('/') {
        aws_uri_encode(canonical_uri_raw, false)
    } else {
        format!("/{}", aws_uri_encode(canonical_uri_raw, false))
    };

    let mut encoded_q: Vec<(String, String)> = query_pairs
        .iter()
        .map(|(k, v)| (aws_uri_encode(k, true), aws_uri_encode(v, true)))
        .collect();
    encoded_q.sort();
    let canonical_query = encoded_q
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_headers = format!(
        "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
        host_header.trim(),
        payload_hash,
        amz_date
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash
    );

    let credential_scope = format!("{date_stamp}/{eff_region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date,
        credential_scope,
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{}", secret_access_key.trim()).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, eff_region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()))
}

fn s3_xml_error(status: StatusCode, code: &str, message: &str) -> Response {
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{code}</Code><Message>{message}</Message></Error>"
    );
    let mut resp = (status, xml).into_response();
    resp.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    resp
}

#[allow(clippy::result_large_err)]
fn verify_incoming_sigv4(
    state: &AppState,
    method: &Method,
    uri_path: &str,
    query_map: &BTreeMap<String, String>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(), Response> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            s3_xml_error(
                StatusCode::FORBIDDEN,
                "AccessDenied",
                "Missing Authorization header",
            )
        })?;
    if !auth.starts_with("AWS4-HMAC-SHA256 ") {
        return Err(s3_xml_error(
            StatusCode::FORBIDDEN,
            "InvalidArgument",
            "Expected AWS4-HMAC-SHA256 Authorization",
        ));
    }
    let amz_date = headers
        .get("x-amz-date")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| s3_xml_error(StatusCode::FORBIDDEN, "AccessDenied", "Missing x-amz-date"))?;
    let content_sha = headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            s3_xml_error(
                StatusCode::FORBIDDEN,
                "AccessDenied",
                "Missing x-amz-content-sha256",
            )
        })?;
    let host_header = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1");

    let actual_sha = sha256_hex(body);
    if content_sha != "UNSIGNED-PAYLOAD" && !content_sha.eq_ignore_ascii_case(&actual_sha) {
        return Err(s3_xml_error(
            StatusCode::BAD_REQUEST,
            "XAmzContentSHA256Mismatch",
            "Computed payload SHA-256 did not match x-amz-content-sha256",
        ));
    }

    let mut cred_val = "";
    let mut sig_val = "";
    for part in auth["AWS4-HMAC-SHA256 ".len()..].split(',') {
        let p = part.trim();
        if let Some(c) = p.strip_prefix("Credential=") {
            cred_val = c.trim();
        } else if let Some(s) = p.strip_prefix("Signature=") {
            sig_val = s.trim();
        }
    }
    let cred_parts: Vec<&str> = cred_val.split('/').collect();
    if cred_parts.len() < 5 || sig_val.is_empty() {
        return Err(s3_xml_error(
            StatusCode::FORBIDDEN,
            "AuthorizationHeaderMalformed",
            "Malformed Credential scope in SigV4 header",
        ));
    }
    let ak = cred_parts[0];
    let region = cred_parts[2];

    let secret = {
        let map = state.s3_secrets_by_ak.read().expect("s3 ak lock");
        map.get(ak).cloned()
    }
    .ok_or_else(|| {
        s3_xml_error(
            StatusCode::FORBIDDEN,
            "InvalidAccessKeyId",
            "Unknown AccessKeyId",
        )
    })?;

    let q_vec: Vec<(String, String)> = query_map
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let expected_sig = compute_sigv4_signature(
        method.as_str(),
        host_header,
        uri_path,
        &q_vec,
        region,
        &secret,
        body,
        amz_date,
    );
    if !expected_sig.eq_ignore_ascii_case(sig_val) {
        return Err(s3_xml_error(
            StatusCode::FORBIDDEN,
            "SignatureDoesNotMatch",
            "The request signature we calculated does not match the signature you provided",
        ));
    }
    Ok(())
}

fn sanitize_rel_path(raw: &str) -> Option<PathBuf> {
    let mut clean = PathBuf::new();
    for seg in raw.trim_start_matches('/').split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains('\0') || seg.contains('\\') {
            return None;
        }
        clean.push(seg);
    }
    if clean.as_os_str().is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn atomic_write_file(dest: &PathBuf, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension(format!("tmp.{}", Uuid::new_v4().simple()));
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, dest)?;
    Ok(())
}

fn collect_bucket_keys(dir: &PathBuf, base: &PathBuf, prefix: &str, out: &mut String) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_bucket_keys(&p, base, prefix, out);
        } else if p.is_file() {
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname.ends_with(".wpmmcc_meta.json") || fname.contains(".tmp.") {
                continue;
            }
            if let Ok(rel) = p.strip_prefix(base) {
                let key_s = rel.to_string_lossy().replace('\\', "/");
                if !prefix.is_empty() && !key_s.starts_with(prefix) {
                    continue;
                }
                let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                out.push_str(&format!("<Contents><Key>{key_s}</Key><Size>{sz}</Size></Contents>"));
            }
        }
    }
}

async fn s3_list_bucket_inner(
    state: AppState,
    prefix_mount: &str,
    provider: String,
    bucket: String,
    query: BTreeMap<String, String>,
    headers: HeaderMap,
) -> Response {
    if let Some(fault) = apply_fault_injection(&headers, None).await {
        return fault;
    }
    let uri_path = format!("{prefix_mount}/{bucket}");
    if let Err(err_resp) =
        verify_incoming_sigv4(&state, &Method::GET, &uri_path, &query, &headers, b"")
    {
        return err_resp;
    }
    let (Some(safe_prov), Some(safe_bucket)) =
        (sanitize_rel_path(&provider), sanitize_rel_path(&bucket))
    else {
        return s3_xml_error(StatusCode::BAD_REQUEST, "InvalidBucketName", "Invalid bucket");
    };
    let bucket_dir = state
        .storage_root
        .join("s3")
        .join(safe_prov)
        .join(safe_bucket);
    let prefix = query.get("prefix").cloned().unwrap_or_default();
    let mut contents_xml = String::new();
    if bucket_dir.is_dir() {
        collect_bucket_keys(&bucket_dir, &bucket_dir, &prefix, &mut contents_xml);
    }
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListBucketResult><Name>{bucket}</Name><Prefix>{prefix}</Prefix>{contents_xml}</ListBucketResult>"
    );
    let mut resp = (StatusCode::OK, xml).into_response();
    resp.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    resp
}

#[allow(clippy::too_many_arguments)]
async fn s3_object_inner(
    state: AppState,
    method: Method,
    prefix_mount: &str,
    provider: String,
    bucket: String,
    key: String,
    query: BTreeMap<String, String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(fault) = apply_fault_injection(&headers, None).await {
        return fault;
    }
    let uri_path = format!("{prefix_mount}/{bucket}/{key}");
    if let Err(err_resp) =
        verify_incoming_sigv4(&state, &method, &uri_path, &query, &headers, &body)
    {
        return err_resp;
    }
    let (Some(safe_prov), Some(safe_bucket), Some(safe_key)) = (
        sanitize_rel_path(&provider),
        sanitize_rel_path(&bucket),
        sanitize_rel_path(&key),
    ) else {
        return s3_xml_error(StatusCode::BAD_REQUEST, "InvalidKey", "Invalid bucket or key");
    };
    let obj_path = state
        .storage_root
        .join("s3")
        .join(safe_prov)
        .join(safe_bucket)
        .join(safe_key);

    match method {
        Method::PUT => {
            let sha = sha256_hex(&body);
            let etag = sha[..32].to_string();
            if let Err(e) = atomic_write_file(&obj_path, &body) {
                return s3_xml_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalError",
                    &format!("write failed: {e}"),
                );
            }
            let mut resp = StatusCode::OK.into_response();
            if let Ok(hv) = HeaderValue::from_str(&format!("\"{etag}\"")) {
                resp.headers_mut().insert("etag", hv);
            }
            resp
        }
        Method::GET => {
            if !obj_path.is_file() {
                return s3_xml_error(StatusCode::NOT_FOUND, "NoSuchKey", "Object not found");
            }
            match fs::read(&obj_path) {
                Ok(data) => {
                    let etag = sha256_hex(&data)[..32].to_string();
                    let mut resp = (StatusCode::OK, data).into_response();
                    if let Ok(hv) = HeaderValue::from_str(&format!("\"{etag}\"")) {
                        resp.headers_mut().insert("etag", hv);
                    }
                    resp
                }
                Err(e) => s3_xml_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalError",
                    &format!("read failed: {e}"),
                ),
            }
        }
        Method::HEAD => {
            if !obj_path.is_file() {
                return StatusCode::NOT_FOUND.into_response();
            }
            let len = fs::metadata(&obj_path).map(|m| m.len()).unwrap_or(0);
            let mut resp = StatusCode::OK.into_response();
            if let Ok(hv) = HeaderValue::from_str(&len.to_string()) {
                resp.headers_mut().insert("content-length", hv);
            }
            resp
        }
        Method::DELETE => {
            let _ = fs::remove_file(&obj_path);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

async fn mock_s3_list_mount(
    State(state): State<AppState>,
    AxumPath((provider, bucket)): AxumPath<(String, String)>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let prefix = format!("/mock-s3/{provider}");
    s3_list_bucket_inner(state, &prefix, provider, bucket, query, headers).await
}

async fn mock_s3_obj_mount(
    State(state): State<AppState>,
    method: Method,
    AxumPath((provider, bucket, key)): AxumPath<(String, String, String)>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let prefix = format!("/mock-s3/{provider}");
    s3_object_inner(state, method, &prefix, provider, bucket, key, query, headers, body).await
}

async fn legacy_s3_list_mount(
    State(state): State<AppState>,
    AxumPath((provider, bucket)): AxumPath<(String, String)>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let prefix = format!("/s3-{provider}");
    s3_list_bucket_inner(state, &prefix, provider, bucket, query, headers).await
}

async fn legacy_s3_obj_mount(
    State(state): State<AppState>,
    method: Method,
    AxumPath((provider, bucket, key)): AxumPath<(String, String, String)>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let prefix = format!("/s3-{provider}");
    s3_object_inner(state, method, &prefix, provider, bucket, key, query, headers, body).await
}

#[allow(clippy::result_large_err)]
fn check_bearer(headers: &HeaderMap) -> Result<String, Response> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim();
    let tok = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .or_else(|| auth.strip_prefix("token "))
        .unwrap_or("")
        .trim();
    if tok.is_empty() || tok.starts_with("invalid") || tok.starts_with("expired") {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "success": false,
                "errors": [{"code": 10000, "message": "Missing or invalid Bearer token"}]
            })),
        )
            .into_response());
    }
    Ok(tok.to_string())
}

async fn mock_cf_get_tunnels(
    State(state): State<AppState>,
    AxumPath(account_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(fault) = apply_fault_injection(&headers, None).await {
        return fault;
    }
    if let Err(resp) = check_bearer(&headers) {
        return resp;
    }
    let routes = state.cf_routes.read().expect("cf routes lock").clone();
    Json(json!({
        "success": true,
        "account_id": account_id,
        "result": [{
            "id": "tun_mock_wpmmcc_01",
            "name": "wpmmcc-local-mock-tunnel",
            "status": "healthy",
            "ingress_count": routes.len(),
        }],
        "routes": routes,
    }))
    .into_response()
}

async fn mock_cf_routes_handler(
    State(state): State<AppState>,
    method: Method,
    AxumPath(account_id): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(fault) = apply_fault_injection(&headers, None).await {
        return fault;
    }
    if let Err(resp) = check_bearer(&headers) {
        return resp;
    }
    if method == Method::GET {
        let routes = state.cf_routes.read().expect("cf routes lock").clone();
        return Json(json!({
            "success": true,
            "account_id": account_id,
            "result": routes,
        }))
        .into_response();
    }
    let payload: Value = match serde_json::from_slice::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"success": false, "errors": [{"message": "Invalid JSON route payload"}]})),
            )
                .into_response();
        }
    };
    let hostname = payload["hostname"].as_str().unwrap_or("").trim().to_string();
    if hostname.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "errors": [{"message": "hostname is required"}]})),
        )
            .into_response();
    }
    let mut guard = state.cf_routes.write().expect("cf routes write lock");
    guard.retain(|r| r["hostname"].as_str() != Some(hostname.as_str()));
    guard.push(json!({
        "account_id": account_id,
        "hostname": hostname,
        "service": payload["service"],
        "project_id": payload["project_id"],
        "env_stage": payload["env_stage"],
        "updated_at": Utc::now().to_rfc3339(),
    }));
    Json(json!({
        "success": true,
        "result": {
            "hostname": hostname,
            "status": "active_mock_cf_ingress",
            "total_routes": guard.len(),
        }
    }))
    .into_response()
}

async fn mock_git_user(
    AxumPath(platform): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(fault) = apply_fault_injection(&headers, None).await {
        return fault;
    }
    if let Err(resp) = check_bearer(&headers) {
        return resp;
    }
    Json(json!({
        "authenticated": true,
        "platform": platform,
        "login": format!("wpmmcc-{platform}-bot"),
        "scopes": ["repo", "workflow", "read:packages"],
    }))
    .into_response()
}

async fn mock_git_repos(
    State(state): State<AppState>,
    method: Method,
    AxumPath(platform): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(fault) = apply_fault_injection(&headers, None).await {
        return fault;
    }
    if let Err(resp) = check_bearer(&headers) {
        return resp;
    }
    if method == Method::GET {
        let guard = state.git_repos.read().expect("git repos lock");
        let repos = guard.get(&platform).cloned().unwrap_or_else(|| {
            vec![json!({
                "id": 1001,
                "name": "wpmmcc-demo-repo",
                "full_name": format!("wpmmcc-{platform}-bot/wpmmcc-demo-repo"),
                "default_branch": "main",
                "private": true,
            })]
        });
        return Json(json!({ "ok": true, "platform": platform, "repos": repos })).into_response();
    }
    let payload: Value = match serde_json::from_slice::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"ok": false, "message": "Invalid JSON repo payload"})),
            )
                .into_response();
        }
    };
    let name = payload["name"].as_str().unwrap_or("").trim();
    if name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "message": "Repository name is required"})),
        )
            .into_response();
    }
    let repo = json!({
        "id": Uuid::new_v4().as_u128() as u64,
        "name": name,
        "full_name": format!("wpmmcc-{platform}-bot/{name}"),
        "default_branch": "main",
        "private": payload["private"].as_bool().unwrap_or(true),
        "created_at": Utc::now().to_rfc3339(),
    });
    let mut guard = state.git_repos.write().expect("git repos write lock");
    guard.entry(platform).or_default().push(repo.clone());
    (StatusCode::CREATED, Json(repo)).into_response()
}

fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/platforms", get(list_platforms))
        .route("/mcp/{platform_id}", post(mcp_platform_handler))
        .route("/api/{platform_id}", any(rest_platform_root_handler))
        .route("/api/{platform_id}/{*rest}", any(rest_platform_handler))
        .route("/mock-s3/{provider}/{bucket}", get(mock_s3_list_mount))
        .route(
            "/mock-s3/{provider}/{bucket}/{*key}",
            put(mock_s3_obj_mount)
                .get(mock_s3_obj_mount)
                .head(mock_s3_obj_mount)
                .delete(mock_s3_obj_mount),
        )
        .route("/s3-{provider}/{bucket}", get(legacy_s3_list_mount))
        .route(
            "/s3-{provider}/{bucket}/{*key}",
            put(legacy_s3_obj_mount)
                .get(legacy_s3_obj_mount)
                .head(legacy_s3_obj_mount)
                .delete(legacy_s3_obj_mount),
        )
        .route(
            "/mock-cf/client/v4/accounts/{account_id}/cfd_tunnel",
            get(mock_cf_get_tunnels),
        )
        .route(
            "/mock-cf/client/v4/accounts/{account_id}/cfd_tunnel/routes",
            put(mock_cf_routes_handler).get(mock_cf_routes_handler),
        )
        .route("/mock-git/{platform}/user", get(mock_git_user))
        .route(
            "/mock-git/{platform}/user/repos",
            get(mock_git_repos).post(mock_git_repos),
        )
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024))
        .with_state(state)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let storage_root = cli
        .data_dir
        .unwrap_or_else(|| std::env::temp_dir().join("wpmmcc-platform-mock-data"));
    fs::create_dir_all(&storage_root)?;

    let addr: SocketAddr = cli.listen.parse()?;
    let state = AppState::new(storage_root, cli.hmac_secret);
    let router = build_router(state);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(
        "wpmmcc-platform-mock listening on http://{} (39 platforms + /mock-s3 + /mock-cf/client/v4 + /mock-git)",
        listener.local_addr()?
    );
    axum::serve(listener, router).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn spawn_test_server() -> (String, PathBuf) {
        let tmp = std::env::temp_dir().join(format!("wpmmcc-mock-srv-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let state = AppState::new(tmp.clone(), Some("mock_hmac_secret_2026".to_string()));
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr.to_string(), tmp)
    }

    async fn http_raw(
        host_port: &str,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, HashMap<String, String>, Vec<u8>) {
        let mut stream = TcpStream::connect(host_port).await.unwrap();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        if !body.is_empty() {
            stream.write_all(body).await.unwrap();
        }
        stream.flush().await.unwrap();

        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let split_pos = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP response header separator");
        let hdr_text = String::from_utf8_lossy(&buf[..split_pos]);
        let resp_body = buf[split_pos + 4..].to_vec();
        let mut lines = hdr_text.lines();
        let status_line = lines.next().unwrap();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut resp_headers = HashMap::new();
        for ln in lines {
            if let Some((k, v)) = ln.split_once(':') {
                resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        (status, resp_headers, resp_body)
    }

    async fn http_json(
        host_port: &str,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        payload: Option<&Value>,
    ) -> (u16, HashMap<String, String>, Value) {
        let mut hdrs = headers.to_vec();
        let body_bytes = match payload {
            Some(v) => {
                hdrs.push(("Content-Type", "application/json"));
                serde_json::to_vec(v).unwrap()
            }
            None => Vec::new(),
        };
        let (st, rh, raw) = http_raw(host_port, method, path, &hdrs, &body_bytes).await;
        let json_v = serde_json::from_slice(&raw).unwrap_or_else(|_| {
            json!({ "_raw": String::from_utf8_lossy(&raw).to_string() })
        });
        (st, rh, json_v)
    }

    #[tokio::test]
    async fn healthz_and_all_39_platforms_mcp_and_rest_work() {
        let (host, tmp) = spawn_test_server().await;

        let (st_h, _, h) = http_json(&host, "GET", "/healthz", &[], None).await;
        assert_eq!(st_h, 200);
        assert_eq!(h["ok"], true);
        assert_eq!(h["platforms_count"], 39);

        let (st_p, _, p_list) = http_json(&host, "GET", "/v1/platforms", &[], None).await;
        assert_eq!(st_p, 200);
        assert_eq!(p_list["total"], 39);
        assert_eq!(p_list["cn_count"], 18);
        assert_eq!(p_list["global_count"], 21);

        let auth = [("Authorization", "Bearer valid_sim_token_2026")];
        for plat in p_list["platforms"].as_array().unwrap() {
            let pid = plat["platform_id"].as_str().unwrap();
            let mcp_path = format!("/mcp/{pid}");

            let (st_init, _, init_res) = http_json(
                &host,
                "POST",
                &mcp_path,
                &auth,
                Some(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})),
            )
            .await;
            assert_eq!(st_init, 200, "initialize failed for {pid}: {init_res}");
            assert_eq!(
                init_res["result"]["serverInfo"]["platform_id"],
                pid
            );

            let (st_list, _, list_res) = http_json(
                &host,
                "POST",
                &mcp_path,
                &auth,
                Some(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})),
            )
            .await;
            assert_eq!(st_list, 200, "tools/list failed for {pid}");
            let tools = list_res["result"]["tools"].as_array().unwrap();
            assert_eq!(tools.len(), 2, "expected read+write tools for {pid}");
            let read_tool = tools
                .iter()
                .find(|t| t["annotations"]["readOnlyHint"] == true)
                .unwrap()["name"]
                .as_str()
                .unwrap()
                .to_string();
            let write_tool = tools
                .iter()
                .find(|t| t["annotations"]["readOnlyHint"] == false)
                .unwrap()["name"]
                .as_str()
                .unwrap()
                .to_string();

            let (st_wr, _, wr_res) = http_json(
                &host,
                "POST",
                &mcp_path,
                &auth,
                Some(&json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": { "name": write_tool, "arguments": { "title": format!("Test-{pid}") } }
                })),
            )
            .await;
            assert_eq!(st_wr, 200, "write tools/call failed for {pid}: {wr_res}");
            assert_eq!(wr_res["result"]["structuredContent"]["created"]["title"], format!("Test-{pid}"));

            let (st_rd, _, rd_res) = http_json(
                &host,
                "POST",
                &mcp_path,
                &auth,
                Some(&json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": { "name": read_tool, "arguments": { "query": format!("Test-{pid}") } }
                })),
            )
            .await;
            assert_eq!(st_rd, 200, "read tools/call failed for {pid}: {rd_res}");
            assert_eq!(rd_res["result"]["structuredContent"]["count"], 1);

            let (st_api_get, _, api_get) = http_json(
                &host,
                "GET",
                &format!("/api/{pid}/items?q=1"),
                &auth,
                None,
            )
            .await;
            assert_eq!(st_api_get, 200, "REST GET failed for {pid}");
            assert_eq!(api_get["platform_id"], pid);

            let (st_api_post, _, api_post) = http_json(
                &host,
                "POST",
                &format!("/api/{pid}/items"),
                &auth,
                Some(&json!({"title": "rest-item"})),
            )
            .await;
            assert_eq!(st_api_post, 201, "REST POST failed for {pid}");
            assert_eq!(api_post["ok"], true);
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn auth_validation_and_fault_injection_work() {
        let (host, tmp) = spawn_test_server().await;

        // 401 missing auth
        let (st_noauth, _, noauth) = http_json(
            &host,
            "POST",
            "/mcp/feishu",
            &[],
            Some(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})),
        )
        .await;
        assert_eq!(st_noauth, 401);
        assert_eq!(noauth["error"]["code"], -32001);

        // 401 invalid bearer
        let (st_bad, _, _) = http_json(
            &host,
            "GET",
            "/api/github/issues",
            &[("Authorization", "Bearer invalid_expired_tok")],
            None,
        )
        .await;
        assert_eq!(st_bad, 401);

        // 403 readonly token on write tool vs 200 on read tool
        let ro_hdr = [("Authorization", "Bearer readonly_member_token")];
        let (st_ro_read, _, _) = http_json(
            &host,
            "POST",
            "/mcp/github",
            &ro_hdr,
            Some(&json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": { "name": "github_list_issues", "arguments": {} }
            })),
        )
        .await;
        assert_eq!(st_ro_read, 200);

        let (st_ro_write, _, ro_wr) = http_json(
            &host,
            "POST",
            "/mcp/github",
            &ro_hdr,
            Some(&json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": { "name": "github_create_issue", "arguments": { "title": "blocked" } }
            })),
        )
        .await;
        assert_eq!(st_ro_write, 403);
        assert_eq!(ro_wr["error"]["code"], -32003);

        // HMAC signature check
        let payload_bytes = br#"{"jsonrpc":"2.0","id":12,"method":"tools/list","params":{}}"#;
        let valid_sig = hex_encode(&hmac_sha256(b"mock_hmac_secret_2026", payload_bytes));
        let (st_hmac_ok, _, _) = http_raw(
            &host,
            "POST",
            "/mcp/feishu",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer valid_tok"),
                ("x-mock-signature", &format!("sha256={valid_sig}")),
            ],
            payload_bytes,
        )
        .await;
        assert_eq!(st_hmac_ok, 200);

        let (st_hmac_bad, _, _) = http_raw(
            &host,
            "POST",
            "/mcp/feishu",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer valid_tok"),
                ("x-mock-signature", "sha256=deadbeef"),
            ],
            payload_bytes,
        )
        .await;
        assert_eq!(st_hmac_bad, 401);

        // 429 fault injection + latency injection
        let t0 = Instant::now();
        let (st_429, rh_429, body_429) = http_json(
            &host,
            "POST",
            "/mcp/stripe",
            &[
                ("Authorization", "Bearer valid_tok"),
                ("x-mock-status", "429"),
                ("x-mock-latency-ms", "50"),
            ],
            Some(&json!({"jsonrpc": "2.0", "id": 13, "method": "tools/list", "params": {}})),
        )
        .await;
        assert_eq!(st_429, 429);
        assert_eq!(rh_429.get("retry-after").map(String::as_str), Some("1"));
        assert_eq!(body_429["error"]["data"]["error_code"], "RATE_LIMIT_EXCEEDED");
        assert!(t0.elapsed() >= Duration::from_millis(40));

        // 400 on invalid REST body
        let (st_400, _, _) = http_raw(
            &host,
            "POST",
            "/api/linear/issues",
            &[
                ("Authorization", "Bearer valid_tok"),
                ("Content-Type", "application/json"),
            ],
            b"not-json",
        )
        .await;
        assert_eq!(st_400, 400);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn s3_sigv4_cf_tunnel_and_git_endpoints_work() {
        let (host, tmp) = spawn_test_server().await;
        let payload = b"mock-s3-sigv4-payload";
        let amz_date = "20261219T000000Z";
        let payload_sha = sha256_hex(payload);
        let uri_path = "/mock-s3/r2/wpmmcc-r2-mock/backups/test.bin";
        let sig = compute_sigv4_signature(
            "PUT",
            &host,
            uri_path,
            &[],
            "auto",
            "mock_r2_secret_key_sigv4_verified_2026",
            payload,
            amz_date,
        );
        let auth_hdr = format!(
            "AWS4-HMAC-SHA256 Credential=AKIA_MOCK_R2_2026/20261219/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"
        );
        let (st_put, rh_put, _) = http_raw(
            &host,
            "PUT",
            uri_path,
            &[
                ("x-amz-date", amz_date),
                ("x-amz-content-sha256", &payload_sha),
                ("Authorization", &auth_hdr),
            ],
            payload,
        )
        .await;
        assert_eq!(st_put, 200);
        assert!(rh_put.contains_key("etag"));

        // Tampered signature must return 403 SignatureDoesNotMatch
        let bad_auth = auth_hdr.replace(&sig, "0000deadbeef");
        let (st_tamper, _, raw_tamper) = http_raw(
            &host,
            "PUT",
            uri_path,
            &[
                ("x-amz-date", amz_date),
                ("x-amz-content-sha256", &payload_sha),
                ("Authorization", &bad_auth),
            ],
            payload,
        )
        .await;
        assert_eq!(st_tamper, 403);
        assert!(String::from_utf8_lossy(&raw_tamper).contains("SignatureDoesNotMatch"));

        // GET object via SigV4
        let empty_sha = sha256_hex(b"");
        let get_sig = compute_sigv4_signature(
            "GET",
            &host,
            uri_path,
            &[],
            "auto",
            "mock_r2_secret_key_sigv4_verified_2026",
            b"",
            amz_date,
        );
        let get_auth = format!(
            "AWS4-HMAC-SHA256 Credential=AKIA_MOCK_R2_2026/20261219/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={get_sig}"
        );
        let (st_get, _, got_bytes) = http_raw(
            &host,
            "GET",
            uri_path,
            &[
                ("x-amz-date", amz_date),
                ("x-amz-content-sha256", &empty_sha),
                ("Authorization", &get_auth),
            ],
            b"",
        )
        .await;
        assert_eq!(st_get, 200);
        assert_eq!(got_bytes, payload);

        // CF Tunnel v4 & Git mock
        let (st_cf_noauth, _, _) = http_json(
            &host,
            "GET",
            "/mock-cf/client/v4/accounts/acct_1/cfd_tunnel",
            &[],
            None,
        )
        .await;
        assert_eq!(st_cf_noauth, 401);

        let (st_cf_put, _, cf_res) = http_json(
            &host,
            "PUT",
            "/mock-cf/client/v4/accounts/acct_1/cfd_tunnel/routes",
            &[("Authorization", "Bearer mock_cf_tok")],
            Some(&json!({"hostname": "app.preview.local", "service": "http://127.0.0.1:3000"})),
        )
        .await;
        assert_eq!(st_cf_put, 200);
        assert_eq!(cf_res["success"], true);

        let (st_git, _, git_res) = http_json(
            &host,
            "GET",
            "/mock-git/github/user",
            &[("Authorization", "Bearer mock_git_tok")],
            None,
        )
        .await;
        assert_eq!(st_git, 200);
        assert_eq!(git_res["authenticated"], true);

        let _ = fs::remove_dir_all(&tmp);
    }
}
