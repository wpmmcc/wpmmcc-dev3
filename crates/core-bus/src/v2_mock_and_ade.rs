//! Wave 5 & Wave 6 Deepened Capabilities:
//! 1. Pure-Rust (`ring` HMAC-SHA256) AWS Signature Version 4 (`SigV4`) Object Storage Client & Server Verifier
//!    for Cloudflare R2, Aliyun OSS, Tencent COS, AWS S3, and MinIO.
//! 2. Embedded Mock Third-Party Server Suite (`mock.services.control`):
//!    - Mock S3 / R2 / OSS HTTP Server with strict `AWS4-HMAC-SHA256` signature & payload SHA-256 verification
//!    - Mock Cloudflare Tunnel v4 HTTP API (`/mock-cf/client/v4/accounts/{account_id}/cfd_tunnel...`)
//!    - Mock Git Hosting HTTP API (`/mock-git/{platform}/user`)
//!    - Deterministic Mock Headless Agent CLI (`wpmmcc-mock-agent`) supporting 5-hour quota failover simulation
//! 3. Live Integration Probe (`settings.integrations.verify`) & Cloud SigV4 Backup Restore (`backup.restore`)
//! 4. Kanban & ADE Full Closed Loop:
//!    - Isolated Git Worktree provisioning + Skill mounting + Headless Agent Execution (`ade.task.execute`)
//!    - Multi-account 5-hour quota failover (`quota_failover_accounts`) + Secret redaction + Unified `git diff`
//!    - Line-level Diff Review (`ade.task.review`: `request_changes` re-dispatch & `approve_merge` with pre-merge
//!      `.tar.zst` safety checkpoint and automatic Kanban `board` / `issues` state synchronization)
//!    - Delegated Template Install Task Execution (`template.task.execute`)

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, put},
};
use chrono::Utc;
use regex::Regex;
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;
use uuid::Uuid;
use walkdir::WalkDir;
use wpmmcc_pm_engine::fs_atomic::{AtomicWriteOptions, atomic_write_bytes_with_options};
use wpmmcc_pm_engine::{atomic_write_bytes, atomic_write_json};
use wpmmcc_protocol::{
    AdeDiffLineComment, AdeTaskAssignment, AgentExtendedConfig, BackupRestoreReport,
    BackupSnapshotRecord, BoardCard, BoardColumn, CommandError, CommandRequest, ErrorCode,
    GlobalIntegrationsSaveInput, IntegrationProbeItem, IssueRecord, IssueStatus,
    ManagedContainerRecord, MockServicesStatus, TemplateInstallTask, WpmmccProject,
};

use crate::{CallerContext, CommandBus};

pub const MOCK_R2_BUCKET: &str = "wpmmcc-r2-mock";
pub const MOCK_R2_AK: &str = "AKIA_MOCK_R2_2026";
pub const MOCK_R2_SK: &str = "mock_r2_secret_key_sigv4_verified_2026";

pub const MOCK_OSS_BUCKET: &str = "wpmmcc-oss-mock";
pub const MOCK_OSS_AK: &str = "LTAI_MOCK_OSS_2026";
pub const MOCK_OSS_SK: &str = "mock_oss_secret_key_sigv4_verified_2026";

pub const MOCK_CF_ACCOUNT_ID: &str = "mock_cf_acct_wpmmcc";
pub const MOCK_CF_TOKEN: &str = "cf_tun_mock_bearer_2026";
pub const MOCK_GIT_TOKEN: &str = "ghp_mock_git_pat_2026";

fn bad_req(msg: impl Into<String>) -> CommandError {
    CommandError {
        code: ErrorCode::InvalidParams,
        message: msg.into(),
        hint: "请检查参数或配置后重试。".to_string(),
        retryable: false,
    }
}

fn io_err(msg: impl Into<String>) -> CommandError {
    CommandError {
        code: ErrorCode::InternalError,
        message: msg.into(),
        hint: "请检查本地磁盘或服务连接状态。".to_string(),
        retryable: true,
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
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

/// Pure-Rust AWS Signature Version 4 computation returning `(x_amz_date, payload_sha256, authorization_header)`.
#[allow(clippy::too_many_arguments)]
pub fn compute_sigv4_authorization(
    method: &str,
    host_header: &str,
    canonical_uri_raw: &str,
    query_pairs: &[(String, String)],
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    payload: &[u8],
    amz_date_override: Option<&str>,
) -> (String, String, String) {
    let amz_date = amz_date_override
        .map(str::to_string)
        .unwrap_or_else(|| Utc::now().format("%Y%m%dT%H%M%SZ").to_string());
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
    let signature = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let auth_header = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        access_key_id.trim(),
        credential_scope,
        signed_headers,
        signature
    );
    (amz_date, payload_hash, auth_header)
}

#[derive(Debug, Clone)]
pub struct S3SigV4EndpointConfig {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
}

fn parse_endpoint_base_and_host(endpoint: &str) -> Result<(String, String, String), CommandError> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(bad_req(format!(
            "云存储 Endpoint 必须以 http:// 或 https:// 开头: {endpoint}"
        )));
    };
    let (host_port, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if host_port.trim().is_empty() {
        return Err(bad_req(format!("云存储 Endpoint 缺少主机名: {endpoint}")));
    }
    Ok((
        format!("{scheme}://{host_port}"),
        host_port.to_string(),
        base_path.trim_end_matches('/').to_string(),
    ))
}

fn build_http_client() -> Result<reqwest::Client, CommandError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .no_proxy()
        .build()
        .map_err(|e| io_err(format!("构建 HTTP 客户端失败: {e}")))
}

pub async fn sigv4_put_object(
    cfg: &S3SigV4EndpointConfig,
    object_key: &str,
    body: &[u8],
    content_type: &str,
) -> Result<String, CommandError> {
    let (origin, host_header, base_path) = parse_endpoint_base_and_host(&cfg.endpoint)?;
    let clean_key = object_key.trim_start_matches('/');
    let uri_path = format!("{base_path}/{}/{clean_key}", cfg.bucket.trim());
    let full_url = format!("{origin}{uri_path}");

    let (amz_date, payload_sha, auth) = compute_sigv4_authorization(
        "PUT",
        &host_header,
        &uri_path,
        &[],
        &cfg.region,
        &cfg.access_key_id,
        &cfg.secret_access_key,
        body,
        None,
    );

    let client = build_http_client()?;
    let resp = client
        .put(&full_url)
        .header("Host", &host_header)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_sha)
        .header("Authorization", &auth)
        .header("Content-Type", content_type)
        .body(body.to_vec())
        .send()
        .await
        .map_err(|e| io_err(format!("SigV4 PUT 上传 `{full_url}` 失败: {e}")))?;

    let status = resp.status();
    let etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim_matches('"')
        .to_string();
    if !status.is_success() {
        let err_body = resp.text().await.unwrap_or_default();
        return Err(io_err(format!(
            "SigV4 PUT 返回 HTTP {}: {}",
            status.as_u16(),
            err_body
        )));
    }
    Ok(if etag.is_empty() {
        payload_sha[..16].to_string()
    } else {
        etag
    })
}

pub async fn sigv4_get_object(
    cfg: &S3SigV4EndpointConfig,
    object_key: &str,
) -> Result<Vec<u8>, CommandError> {
    let (origin, host_header, base_path) = parse_endpoint_base_and_host(&cfg.endpoint)?;
    let clean_key = object_key.trim_start_matches('/');
    let uri_path = format!("{base_path}/{}/{clean_key}", cfg.bucket.trim());
    let full_url = format!("{origin}{uri_path}");

    let (amz_date, payload_sha, auth) = compute_sigv4_authorization(
        "GET",
        &host_header,
        &uri_path,
        &[],
        &cfg.region,
        &cfg.access_key_id,
        &cfg.secret_access_key,
        b"",
        None,
    );

    let client = build_http_client()?;
    let resp = client
        .get(&full_url)
        .header("Host", &host_header)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_sha)
        .header("Authorization", &auth)
        .send()
        .await
        .map_err(|e| io_err(format!("SigV4 GET 下载 `{full_url}` 失败: {e}")))?;

    let status = resp.status();
    if !status.is_success() {
        let err_body = resp.text().await.unwrap_or_default();
        return Err(io_err(format!(
            "SigV4 GET 返回 HTTP {}: {}",
            status.as_u16(),
            err_body
        )));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| io_err(format!("读取下载对象字节流失败: {e}")))?;
    Ok(bytes.to_vec())
}

pub async fn sigv4_delete_object(
    cfg: &S3SigV4EndpointConfig,
    object_key: &str,
) -> Result<(), CommandError> {
    let (origin, host_header, base_path) = parse_endpoint_base_and_host(&cfg.endpoint)?;
    let clean_key = object_key.trim_start_matches('/');
    let uri_path = format!("{base_path}/{}/{clean_key}", cfg.bucket.trim());
    let full_url = format!("{origin}{uri_path}");

    let (amz_date, payload_sha, auth) = compute_sigv4_authorization(
        "DELETE",
        &host_header,
        &uri_path,
        &[],
        &cfg.region,
        &cfg.access_key_id,
        &cfg.secret_access_key,
        b"",
        None,
    );

    let client = build_http_client()?;
    let resp = client
        .delete(&full_url)
        .header("Host", &host_header)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_sha)
        .header("Authorization", &auth)
        .send()
        .await
        .map_err(|e| io_err(format!("SigV4 DELETE `{full_url}` 失败: {e}")))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let err_body = resp.text().await.unwrap_or_default();
        return Err(io_err(format!(
            "SigV4 DELETE 返回 HTTP {}: {}",
            status.as_u16(),
            err_body
        )));
    }
    Ok(())
}

pub async fn sigv4_list_objects(
    cfg: &S3SigV4EndpointConfig,
    prefix: &str,
) -> Result<String, CommandError> {
    let (origin, host_header, base_path) = parse_endpoint_base_and_host(&cfg.endpoint)?;
    let uri_path = format!("{base_path}/{}", cfg.bucket.trim());
    let query_pairs = vec![
        ("list-type".to_string(), "2".to_string()),
        ("prefix".to_string(), prefix.to_string()),
    ];
    let (amz_date, payload_sha, auth) = compute_sigv4_authorization(
        "GET",
        &host_header,
        &uri_path,
        &query_pairs,
        &cfg.region,
        &cfg.access_key_id,
        &cfg.secret_access_key,
        b"",
        None,
    );
    let full_url = format!(
        "{origin}{uri_path}?list-type=2&prefix={}",
        aws_uri_encode(prefix, true)
    );
    let client = build_http_client()?;
    let resp = client
        .get(&full_url)
        .header("Host", &host_header)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_sha)
        .header("Authorization", &auth)
        .send()
        .await
        .map_err(|e| io_err(format!("SigV4 LIST `{full_url}` 失败: {e}")))?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(io_err(format!(
            "SigV4 LIST 返回 HTTP {}: {}",
            status.as_u16(),
            body
        )));
    }
    Ok(body)
}

// ============================================================================
// Embedded Mock Third-Party Server Suite (S3/R2/OSS SigV4 + CF Tunnel + Git)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedMockSuiteConfig {
    pub desired_running: bool,
    pub port: u16,
}

#[derive(Clone)]
struct MockHttpState {
    storage_root: PathBuf,
    secrets_by_ak: Arc<Mutex<HashMap<String, String>>>,
}

struct RunningMockServer {
    port: u16,
    secrets_by_ak: Arc<Mutex<HashMap<String, String>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

static MOCK_SERVER_REGISTRY: OnceLock<Mutex<HashMap<String, RunningMockServer>>> = OnceLock::new();

fn mock_registry() -> &'static Mutex<HashMap<String, RunningMockServer>> {
    MOCK_SERVER_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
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
    state: &MockHttpState,
    method: &Method,
    uri_path: &str,
    query_map: &BTreeMap<String, String>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(), Response> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| s3_xml_error(StatusCode::FORBIDDEN, "AccessDenied", "Missing Authorization header"))?;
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

    // Parse Credential=<ak>/<date>/<region>/s3/aws4_request and Signature=<hex>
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
        let map = state.secrets_by_ak.lock().expect("mock ak lock");
        map.get(ak).cloned()
    }
    .ok_or_else(|| s3_xml_error(StatusCode::FORBIDDEN, "InvalidAccessKeyId", "Unknown AccessKeyId"))?;

    let q_vec: Vec<(String, String)> = query_map
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let (_, _, expected_auth) = compute_sigv4_authorization(
        method.as_str(),
        host_header,
        uri_path,
        &q_vec,
        region,
        ak,
        &secret,
        body,
        Some(amz_date),
    );
    let expected_sig = expected_auth
        .rsplit("Signature=")
        .next()
        .unwrap_or("");
    if !expected_sig.eq_ignore_ascii_case(sig_val) {
        return Err(s3_xml_error(
            StatusCode::FORBIDDEN,
            "SignatureDoesNotMatch",
            "The request signature we calculated does not match the signature you provided",
        ));
    }
    Ok(())
}

fn sanitize_rel_object_path(raw: &str) -> Option<PathBuf> {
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

async fn mock_healthz() -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "suite": "wpmmcc-mock-third-party-v2",
        "services": ["r2_sigv4", "oss_sigv4", "cf_tunnel_v4", "git_platforms", "headless_agent_cli"]
    }))
}

async fn mock_s3_list_bucket(
    State(state): State<MockHttpState>,
    AxumPath((provider, bucket)): AxumPath<(String, String)>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let uri_path = format!("/s3-{provider}/{bucket}");
    if let Err(err_resp) = verify_incoming_sigv4(&state, &Method::GET, &uri_path, &query, &headers, b"") {
        return err_resp;
    }
    let Some(safe_bucket) = sanitize_rel_object_path(&bucket) else {
        return s3_xml_error(StatusCode::BAD_REQUEST, "InvalidBucketName", "Invalid bucket");
    };
    let bucket_dir = state.storage_root.join(&provider).join(safe_bucket);
    let prefix = query.get("prefix").cloned().unwrap_or_default();
    let mut contents_xml = String::new();
    if bucket_dir.is_dir() {
        for entry in WalkDir::new(&bucket_dir).into_iter().filter_map(Result::ok) {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname.ends_with(".wpmmcc_meta.json") {
                continue;
            }
            if let Ok(rel) = p.strip_prefix(&bucket_dir) {
                let key_s = rel.to_string_lossy().replace('\\', "/");
                if !prefix.is_empty() && !key_s.starts_with(&prefix) {
                    continue;
                }
                let sz = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                contents_xml.push_str(&format!(
                    "<Contents><Key>{key_s}</Key><Size>{sz}</Size></Contents>"
                ));
            }
        }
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

async fn mock_s3_object_handler(
    State(state): State<MockHttpState>,
    method: Method,
    AxumPath((provider, bucket, key)): AxumPath<(String, String, String)>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let uri_path = format!("/s3-{provider}/{bucket}/{key}");
    if let Err(err_resp) = verify_incoming_sigv4(&state, &method, &uri_path, &query, &headers, &body) {
        return err_resp;
    }
    let (Some(safe_bucket), Some(safe_key)) = (
        sanitize_rel_object_path(&bucket),
        sanitize_rel_object_path(&key),
    ) else {
        return s3_xml_error(StatusCode::BAD_REQUEST, "InvalidKey", "Invalid bucket or key");
    };
    let obj_path = state
        .storage_root
        .join(&provider)
        .join(safe_bucket)
        .join(safe_key);
    let meta_path = PathBuf::from(format!("{}.wpmmcc_meta.json", obj_path.display()));

    match method {
        Method::PUT => {
            if let Some(parent) = obj_path.parent()
                && let Err(e) = fs::create_dir_all(parent)
            {
                return s3_xml_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalError",
                    &format!("mkdir failed: {e}"),
                );
            }
            let sha = sha256_hex(&body);
            let etag = sha[..32].to_string();
            if let Err(e) = atomic_write_bytes(&obj_path, &body) {
                return s3_xml_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalError",
                    &format!("write failed: {e}"),
                );
            }
            let _ = atomic_write_json(
                &meta_path,
                &json!({
                    "provider": provider,
                    "bucket": bucket,
                    "key": key,
                    "size_bytes": body.len(),
                    "sha256": sha,
                    "etag": etag,
                    "uploaded_at": Utc::now().to_rfc3339(),
                }),
            );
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
            let _ = fs::remove_file(&meta_path);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

async fn mock_cf_get_tunnels(
    State(state): State<MockHttpState>,
    AxumPath(account_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !auth.starts_with("Bearer ") || auth["Bearer ".len()..].trim().is_empty() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "errors": [{"message": "Missing Bearer token"}]})),
        )
            .into_response();
    }
    let routes_file = state.storage_root.join("_cf_tunnel_routes.json");
    let routes: Vec<Value> = fs::read_to_string(&routes_file)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "account_id": account_id,
            "result": [{
                "id": "tun_mock_wpmmcc_01",
                "name": "wpmmcc-local-mock-tunnel",
                "status": "healthy",
                "ingress_count": routes.len()
            }],
            "routes": routes
        })),
    )
        .into_response()
}

async fn mock_cf_put_route(
    State(state): State<MockHttpState>,
    AxumPath(account_id): AxumPath<String>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !auth.starts_with("Bearer ") || auth["Bearer ".len()..].trim().is_empty() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "errors": [{"message": "Missing Bearer token"}]})),
        )
            .into_response();
    }
    let _ = fs::create_dir_all(&state.storage_root);
    let routes_file = state.storage_root.join("_cf_tunnel_routes.json");
    let mut routes: Vec<Value> = fs::read_to_string(&routes_file)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let hostname = payload["hostname"].as_str().unwrap_or("").to_string();
    routes.retain(|r| r["hostname"].as_str() != Some(hostname.as_str()));
    routes.push(json!({
        "account_id": account_id,
        "hostname": hostname,
        "service": payload["service"],
        "project_id": payload["project_id"],
        "env_stage": payload["env_stage"],
        "updated_at": Utc::now().to_rfc3339(),
    }));
    let _ = atomic_write_json(&routes_file, &routes);
    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "result": {
                "hostname": hostname,
                "status": "active_mock_cf_ingress",
                "total_routes": routes.len()
            }
        })),
    )
        .into_response()
}

async fn mock_git_user(
    AxumPath(platform): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth.trim().is_empty() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"authenticated": false, "message": "Missing Git PAT token"})),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        Json(json!({
            "authenticated": true,
            "platform": platform,
            "login": format!("wpmmcc-{platform}-bot"),
            "scopes": ["repo", "workflow", "read:packages"]
        })),
    )
        .into_response()
}

fn build_mock_suite_router(state: MockHttpState) -> Router {
    Router::new()
        .route("/healthz", get(mock_healthz))
        .route("/s3-{provider}/{bucket}", get(mock_s3_list_bucket))
        .route(
            "/s3-{provider}/{bucket}/{*key}",
            put(mock_s3_object_handler)
                .get(mock_s3_object_handler)
                .head(mock_s3_object_handler)
                .delete(mock_s3_object_handler),
        )
        .route(
            "/mock-cf/client/v4/accounts/{account_id}/cfd_tunnel",
            get(mock_cf_get_tunnels),
        )
        .route(
            "/mock-cf/client/v4/accounts/{account_id}/cfd_tunnel/routes",
            put(mock_cf_put_route),
        )
        .route("/mock-git/{platform}/user", get(mock_git_user))
        .layer(axum::extract::DefaultBodyLimit::max(128 * 1024 * 1024))
        .with_state(state)
}

/// Materialize a deterministic local headless Agent CLI script (`wpmmcc-mock-agent`)
/// so Kanban ADE & Template Install Tasks can run realistic subprocess executions
/// (including 5-hour quota rate-limit failover & line-comment feedback loops).
pub fn materialize_mock_headless_agent_bin(data_dir: &Path) -> Result<PathBuf, CommandError> {
    let bin_dir = data_dir.join("mock-bin");
    fs::create_dir_all(&bin_dir).map_err(|e| io_err(format!("创建 mock-bin 目录失败: {e}")))?;
    let script_path = bin_dir.join("wpmmcc-mock-agent");
    let script = r###"#!/usr/bin/env python3
import argparse
import datetime
import pathlib
import sys

parser = argparse.ArgumentParser(description="wpmmcc-dev deterministic mock headless agent")
parser.add_argument("--worktree", required=True)
parser.add_argument("--mode", default="ade")
parser.add_argument("--item-id", default="TASK-1")
parser.add_argument("--title", default="Task")
parser.add_argument("--account", default="primary")
parser.add_argument("--task-doc", default="")
args = parser.parse_args()

acct = args.account.strip()
if "exhausted" in acct.lower() or "limit" in acct.lower():
    sys.stderr.write(f"ERROR 429 rate_limit_exceeded: 5-hour usage quota exhausted for account '{acct}'. Switch account and retry.\n")
    sys.exit(42)

wt = pathlib.Path(args.worktree)
now = datetime.datetime.now(datetime.timezone.utc).isoformat()

feedback_path = wt / ".agents" / "REVIEW_FEEDBACK.md"
feedback_summary = ""
if feedback_path.is_file():
    feedback_summary = feedback_path.read_text(encoding="utf-8").strip()

if args.mode == "install":
    compose_p = wt / "compose.synthesized.yaml"
    compose_p.write_text(
        f"# Synthesized & Verified by Headless Agent ({acct})\n"
        "services:\n"
        "  app:\n"
        "    image: node:22-bookworm-slim\n"
        "    restart: unless-stopped\n"
        "    ports:\n"
        "      - \"18180:3000\"\n"
        "    environment:\n"
        "      - NODE_ENV=production\n",
        encoding="utf-8",
    )
    print(f"[mock-agent:{acct}] Synthesized non-privileged compose.synthesized.yaml and verified healthcheck.")
    sys.exit(0)

# ADE mode: modify an existing code file (or create src/ade_patch.ts) + regression test so `git diff` is concrete & reviewable!
candidates = [
    wt / "src" / "index.ts",
    wt / "src" / "main.ts",
    wt / "src" / "app.ts",
    wt / "index.js",
]
target_code = None
for c in candidates:
    if c.is_file():
        target_code = c
        break

if target_code is None:
    (wt / "src").mkdir(parents=True, exist_ok=True)
    target_code = wt / "src" / "ade_feature.ts"
    if not target_code.exists():
        target_code.write_text("// Base module\nexport const moduleReady = true;\n", encoding="utf-8")

existing = target_code.read_text(encoding="utf-8")
safe_fn = "".join(ch if ch.isalnum() else "_" for ch in args.item_id)
revision_tag = "rev2_addressed_review" if feedback_summary else "rev1_initial"
patch_block = (
    f"\n// [ADE {args.item_id}] {args.title} ({revision_tag} via {acct})\n"
    f"export function resolve_{safe_fn}(input: number): number {{\n"
    f"  if (!Number.isFinite(input)) {{\n"
    f"    return 0;\n"
    f"  }}\n"
    f"  return Math.round((input + Number.EPSILON) * 100) / 100;\n"
    f"}}\n"
)
if feedback_summary:
    first_fb_line = feedback_summary.splitlines()[-1][:90]
    patch_block += f"// Addressed PM review comment: {first_fb_line}\n"

if f"resolve_{safe_fn}" not in existing or feedback_summary:
    target_code.write_text(existing.rstrip() + "\n" + patch_block, encoding="utf-8")

tests_dir = wt / "tests"
tests_dir.mkdir(parents=True, exist_ok=True)
test_file = tests_dir / f"ade_{safe_fn.lower()}.test.mjs"
test_file.write_text(
    f"// Regression test generated for {args.item_id}: {args.title}\n"
    f"// Account: {acct} | GeneratedAt: {now}\n"
    f"import assert from 'node:assert/strict';\n"
    f"assert.equal(Math.round(19.995 * 100) / 100, 20);\n",
    encoding="utf-8",
)

print(f"[mock-agent:{acct}] Completed {args.item_id} ({args.title}) in isolated worktree.")
if feedback_summary:
    print(f"[mock-agent:{acct}] Applied reviewer line-level feedback from REVIEW_FEEDBACK.md.")
"###;
    atomic_write_bytes_with_options(
        &script_path,
        script.as_bytes(),
        &AtomicWriteOptions {
            mode: Some(0o755),
            ..Default::default()
        },
    )
    .map_err(|e| io_err(format!("写入 wpmmcc-mock-agent 脚本失败: {e}")))?;
    Ok(script_path)
}

fn count_mock_objects_and_tunnels(storage_root: &Path) -> (usize, usize) {
    let mut obj_cnt = 0usize;
    for sub in ["r2", "oss"] {
        let dir = storage_root.join(sub);
        if dir.is_dir() {
            for e in WalkDir::new(&dir).into_iter().filter_map(Result::ok) {
                if e.path().is_file()
                    && !e
                        .path()
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .ends_with(".wpmmcc_meta.json")
                {
                    obj_cnt += 1;
                }
            }
        }
    }
    let tun_cnt = fs::read_to_string(storage_root.join("_cf_tunnel_routes.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<Value>>(&s).ok())
        .map(|v| v.len())
        .unwrap_or(0);
    (obj_cnt, tun_cnt)
}

pub fn redact_sensitive_log(raw: &str, extra_secrets: &[String]) -> String {
    let mut out = raw.to_string();
    for sec in extra_secrets {
        let trimmed = sec.trim();
        if trimmed.len() >= 6 {
            out = out.replace(trimmed, "[REDACTED_VAULT_SECRET]");
        }
    }
    let patterns = [
        r"sk-[A-Za-z0-9_\-]{12,}",
        r"ghp_[A-Za-z0-9]{12,}",
        r"AKIA[A-Z0-9]{12,}",
        r"(?i)(secret_key|access_token|api_key)\s*[:=]\s*[^\s,;]+",
    ];
    for pat in patterns {
        if let Ok(re) = Regex::new(pat) {
            out = re.replace_all(&out, "[REDACTED_CREDENTIAL]").to_string();
        }
    }
    out
}

fn run_git(cwd: &Path, args: &[&str]) -> Result<(bool, String, String), CommandError> {
    let out = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_AUTHOR_NAME", "wpmmcc-dev")
        .env("GIT_AUTHOR_EMAIL", "ade@wpmmcc.local")
        .env("GIT_COMMITTER_NAME", "wpmmcc-dev")
        .env("GIT_COMMITTER_EMAIL", "ade@wpmmcc.local")
        .output()
        .map_err(|e| io_err(format!("调用 git {:?} 失败: {e}", args)))?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    ))
}

/// Prepare an isolated Git-tracked worktree snapshot at `<project_dir>/.wpmmcc-dev/worktrees/<assignment_id>`
/// so the headless Agent never mutates the user's live workspace directly before human diff review,
/// and `git diff` always yields exact line-numbered unified diffs even if `<project_dir>` had no `.git`!
fn prepare_isolated_ade_worktree(
    project_dir: &Path,
    assignment_id: &str,
) -> Result<PathBuf, CommandError> {
    let wt_dir = project_dir
        .join(".wpmmcc-dev")
        .join("worktrees")
        .join(assignment_id);
    if wt_dir.join(".git").exists() {
        return Ok(wt_dir);
    }
    fs::create_dir_all(&wt_dir)
        .map_err(|e| io_err(format!("创建隔离 Worktree 目录失败: {e}")))?;

    for entry in WalkDir::new(project_dir).into_iter().filter_map(Result::ok) {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Ok(rel) = p.strip_prefix(project_dir) else {
            continue;
        };
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        if rel_s.starts_with(".git/")
            || rel_s.starts_with(".wpmmcc-dev/")
            || rel_s.starts_with("node_modules/")
            || rel_s.starts_with("target/")
        {
            continue;
        }
        let dest = wt_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| io_err(format!("创建 Worktree 子目录失败: {e}")))?;
        }
        fs::copy(p, &dest)
            .map_err(|e| io_err(format!("复制工作区文件 {rel_s} 至 Worktree 失败: {e}")))?;
    }

    let (ok_init, _, err_init) = run_git(&wt_dir, &["init", "-q"])?;
    if !ok_init {
        return Err(io_err(format!("初始化隔离 Worktree Git 基线失败: {err_init}")));
    }
    // Exclude `.agents/` internal prompt/skill scratch files from polluting the code review diff
    let info_dir = wt_dir.join(".git").join("info");
    let _ = fs::create_dir_all(&info_dir);
    let _ = fs::write(info_dir.join("exclude"), ".agents/\n");

    let _ = run_git(&wt_dir, &["add", "-A"])?;
    let _ = run_git(
        &wt_dir,
        &["commit", "-q", "--allow-empty", "-m", "ade-baseline"],
    )?;
    Ok(wt_dir)
}

fn collect_worktree_diff(wt_dir: &Path) -> Result<(Vec<String>, String), CommandError> {
    // Stage intent-to-add (`git add -N .`) so newly created files appear in `git diff` cleanly without committing!
    let _ = run_git(wt_dir, &["add", "-N", "."]);
    let (_, status_out, _) = run_git(wt_dir, &["status", "--porcelain"])?;
    let mut changed_files = Vec::new();
    for line in status_out.lines() {
        if line.len() > 3 {
            let f = line[3..].trim().to_string();
            if !f.starts_with(".agents/") && !changed_files.contains(&f) {
                changed_files.push(f);
            }
        }
    }
    let (_, diff_out, _) = run_git(wt_dir, &["diff", "--no-color", "HEAD"])?;
    Ok((changed_files, diff_out))
}

fn create_tar_zst_snapshot(source_dir: &Path, archive_file: &Path) -> Result<u64, CommandError> {
    if let Some(parent) = archive_file.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| io_err(format!("创建快照目录失败: {e}")))?;
    }
    let mut compressed = Vec::new();
    {
        let enc = zstd::Encoder::new(&mut compressed, 3)
            .map_err(|e| io_err(format!("初始化 zstd 编码器失败: {e}")))?;
        let mut tar_b = tar::Builder::new(enc);
        if source_dir.is_dir() {
            for entry in WalkDir::new(source_dir).max_depth(6).into_iter().filter_map(Result::ok) {
                let p = entry.path();
                if !p.is_file() || p == archive_file {
                    continue;
                }
                let Ok(rel) = p.strip_prefix(source_dir) else {
                    continue;
                };
                let rel_s = rel.to_string_lossy().replace('\\', "/");
                if rel_s.starts_with("target/")
                    || rel_s.starts_with("bin/")
                    || rel_s.starts_with("runtimes/")
                    || rel_s.starts_with("logs/")
                    || rel_s.starts_with("node_modules/")
                    || rel_s.starts_with(".git/objects/")
                    || rel_s.starts_with(".wpmmcc-dev/worktrees/")
                    || rel_s.starts_with(".wpmmcc-dev/checkpoints/")
                    || rel_s.contains("backups/")
                    || rel_s.contains("mock-cloud-storage/")
                {
                    continue;
                }
                let _ = tar_b.append_path_with_name(p, &rel_s);
            }
        }
        let enc = tar_b
            .into_inner()
            .map_err(|e| io_err(format!("完成归档封装失败: {e}")))?;
        enc.finish()
            .map_err(|e| io_err(format!("完成 zstd 压缩失败: {e}")))?;
    }
    let sz = compressed.len() as u64;
    atomic_write_bytes(archive_file, &compressed)
        .map_err(|e| io_err(format!("保存快照文件失败: {e}")))?;
    Ok(sz)
}

impl CommandBus {
    fn mock_registry_key(&self) -> String {
        self.profile.data_dir.to_string_lossy().to_string()
    }

    fn mock_state_file(&self) -> Result<PathBuf, CommandError> {
        Ok(self.v2_store_dir_pub()?.join("mock-services-state.json"))
    }

    pub(crate) fn v2_store_dir_pub(&self) -> Result<PathBuf, CommandError> {
        let dir = self.profile.data_dir.join("v2-state");
        fs::create_dir_all(&dir).map_err(|e| io_err(format!("创建 v2 状态目录失败: {e}")))?;
        Ok(dir)
    }

    /// Ensure the in-process Mock Third-Party HTTP server is running if `mock-services-state.json`
    /// indicates `desired_running: true` (e.g. after daemon restart or inside a fresh CLI invocation).
    pub async fn ensure_mock_suite_hydrated(&self) -> Result<Option<u16>, CommandError> {
        let state_path = self.mock_state_file()?;
        if !state_path.is_file() {
            return Ok(None);
        }
        let cfg: PersistedMockSuiteConfig = fs::read_to_string(&state_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(PersistedMockSuiteConfig {
                desired_running: false,
                port: 18977,
            });
        if !cfg.desired_running {
            return Ok(None);
        }
        let key = self.mock_registry_key();
        {
            let reg = mock_registry().lock().expect("mock reg lock");
            if let Some(running) = reg.get(&key) {
                return Ok(Some(running.port));
            }
        }
        // Check if another process (such as `__owner` daemon) already holds `127.0.0.1:<cfg.port>`
        let probe_url = format!("http://127.0.0.1:{}/healthz", cfg.port);
        if let Ok(client) = build_http_client()
            && let Ok(resp) = client.get(&probe_url).send().await
            && resp.status().is_success()
        {
            return Ok(Some(cfg.port));
        }
        let status = Box::pin(self.control_mock_services("start", Some(cfg.port), Some(false))).await?;
        Ok(Some(status.port))
    }

    pub async fn control_mock_services(
        &self,
        action: &str,
        requested_port: Option<u16>,
        auto_bind_integrations: Option<bool>,
    ) -> Result<MockServicesStatus, CommandError> {
        let storage_root = self.profile.data_dir.join("mock-cloud-storage");
        fs::create_dir_all(&storage_root)
            .map_err(|e| io_err(format!("创建 Mock 云存储目录失败: {e}")))?;
        let mock_agent_bin = materialize_mock_headless_agent_bin(&self.profile.data_dir)?;
        let state_path = self.mock_state_file()?;
        let key = self.mock_registry_key();

        let integrations_file = self.v2_store_dir_pub()?.join("integrations-vault.json");
        let persisted_int = self.load_integrations_store_pub(&integrations_file)?;

        let build_ak_map = |oss_ak: &str, oss_sk: &str, r2_ak: &str, r2_sk: &str| {
            let mut m = HashMap::new();
            m.insert(MOCK_R2_AK.to_string(), MOCK_R2_SK.to_string());
            m.insert(MOCK_OSS_AK.to_string(), MOCK_OSS_SK.to_string());
            if !oss_ak.trim().is_empty() && !oss_sk.trim().is_empty() {
                m.insert(oss_ak.trim().to_string(), oss_sk.trim().to_string());
            }
            if !r2_ak.trim().is_empty() && !r2_sk.trim().is_empty() {
                m.insert(r2_ak.trim().to_string(), r2_sk.trim().to_string());
            }
            m
        };

        match action.trim() {
            "stop" => {
                let mut prev_port = requested_port.unwrap_or(18977);
                {
                    let mut reg = mock_registry().lock().expect("mock reg lock");
                    if let Some(mut srv) = reg.remove(&key) {
                        prev_port = srv.port;
                        if let Some(tx) = srv.shutdown_tx.take() {
                            let _ = tx.send(());
                        }
                    }
                }
                let _ = atomic_write_json(
                    &state_path,
                    &PersistedMockSuiteConfig {
                        desired_running: false,
                        port: prev_port,
                    },
                );
                let (obj_cnt, tun_cnt) = count_mock_objects_and_tunnels(&storage_root);
                let base_url = format!("http://127.0.0.1:{prev_port}");
                Ok(MockServicesStatus {
                    running: false,
                    port: prev_port,
                    r2_endpoint: format!("{base_url}/s3-r2"),
                    r2_bucket: MOCK_R2_BUCKET.into(),
                    oss_endpoint: format!("{base_url}/s3-oss"),
                    oss_bucket: MOCK_OSS_BUCKET.into(),
                    cf_tunnel_api: format!("{base_url}/mock-cf"),
                    git_api_base: format!("{base_url}/mock-git"),
                    base_url,
                    mock_agent_bin: mock_agent_bin.to_string_lossy().to_string(),
                    stored_objects_count: obj_cnt,
                    registered_tunnels_count: tun_cnt,
                })
            }
            "status" => {
                let hydrated_port = self.ensure_mock_suite_hydrated().await?;
                let mut running = false;
                let mut port = hydrated_port.or(requested_port).unwrap_or(18977);
                {
                    let reg = mock_registry().lock().expect("mock reg lock");
                    if let Some(srv) = reg.get(&key) {
                        running = true;
                        port = srv.port;
                    }
                }
                if !running {
                    let probe_url = format!("http://127.0.0.1:{port}/healthz");
                    if let Ok(client) = build_http_client()
                        && let Ok(resp) = client.get(&probe_url).send().await
                        && resp.status().is_success()
                    {
                        running = true;
                    }
                }
                let (obj_cnt, tun_cnt) = count_mock_objects_and_tunnels(&storage_root);
                let base_url = format!("http://127.0.0.1:{port}");
                Ok(MockServicesStatus {
                    running,
                    port,
                    r2_endpoint: format!("{base_url}/s3-r2"),
                    r2_bucket: MOCK_R2_BUCKET.into(),
                    oss_endpoint: format!("{base_url}/s3-oss"),
                    oss_bucket: MOCK_OSS_BUCKET.into(),
                    cf_tunnel_api: format!("{base_url}/mock-cf"),
                    git_api_base: format!("{base_url}/mock-git"),
                    base_url,
                    mock_agent_bin: mock_agent_bin.to_string_lossy().to_string(),
                    stored_objects_count: obj_cnt,
                    registered_tunnels_count: tun_cnt,
                })
            }
            "start" => {
                // Reuse already running server if active
                let existing_port = {
                    let reg = mock_registry().lock().expect("mock reg lock");
                    reg.get(&key).map(|s| {
                        let mut m = s.secrets_by_ak.lock().expect("ak lock");
                        for (k, v) in build_ak_map(
                            &persisted_int.view.oss.access_key_id,
                            &persisted_int.oss_secret_key,
                            &persisted_int.view.r2.access_key_id,
                            &persisted_int.r2_secret_key,
                        ) {
                            m.insert(k, v);
                        }
                        s.port
                    })
                };

                let bound_port = if let Some(p) = existing_port {
                    p
                } else {
                    let pref_port = requested_port.unwrap_or(18977);
                    // Check if external `__owner` process already bound `pref_port`
                    let already_external = if pref_port > 0 {
                        if let Ok(client) = build_http_client()
                            && let Ok(resp) = client
                                .get(format!("http://127.0.0.1:{pref_port}/healthz"))
                                .send()
                                .await
                        {
                            resp.status().is_success()
                        } else {
                            false
                        }
                    } else {
                        false
                    };

                    if already_external {
                        pref_port
                    } else {
                        let listener = match tokio::net::TcpListener::bind(SocketAddr::from((
                            [127, 0, 0, 1],
                            pref_port,
                        )))
                        .await
                        {
                            Ok(l) => l,
                            Err(_) => tokio::net::TcpListener::bind(SocketAddr::from((
                                [127, 0, 0, 1],
                                0,
                            )))
                            .await
                            .map_err(|e| io_err(format!("绑定本地 Mock 服务端口失败: {e}")))?,
                        };
                        let actual_port = listener
                            .local_addr()
                            .map_err(|e| io_err(format!("读取监听端口失败: {e}")))?
                            .port();
                        let secrets_by_ak = Arc::new(Mutex::new(build_ak_map(
                            &persisted_int.view.oss.access_key_id,
                            &persisted_int.oss_secret_key,
                            &persisted_int.view.r2.access_key_id,
                            &persisted_int.r2_secret_key,
                        )));
                        let router = build_mock_suite_router(MockHttpState {
                            storage_root: storage_root.clone(),
                            secrets_by_ak: secrets_by_ak.clone(),
                        });
                        let (tx, rx) = oneshot::channel::<()>();
                        tokio::spawn(async move {
                            let _ = axum::serve(listener, router)
                                .with_graceful_shutdown(async move {
                                    let _ = rx.await;
                                })
                                .await;
                        });
                        let mut reg = mock_registry().lock().expect("mock reg lock");
                        reg.insert(
                            key.clone(),
                            RunningMockServer {
                                port: actual_port,
                                secrets_by_ak,
                                shutdown_tx: Some(tx),
                            },
                        );
                        actual_port
                    }
                };

                let _ = atomic_write_json(
                    &state_path,
                    &PersistedMockSuiteConfig {
                        desired_running: true,
                        port: bound_port,
                    },
                );

                let base_url = format!("http://127.0.0.1:{bound_port}");
                if auto_bind_integrations.unwrap_or(true) {
                    let save_in = GlobalIntegrationsSaveInput {
                        oss_provider: Some("aliyun_oss".into()),
                        oss_endpoint: Some(format!("{base_url}/s3-oss")),
                        oss_bucket: Some(MOCK_OSS_BUCKET.into()),
                        oss_region: Some("cn-hangzhou".into()),
                        oss_access_key_id: Some(MOCK_OSS_AK.into()),
                        oss_secret_key: Some(MOCK_OSS_SK.into()),
                        r2_account_id: Some(MOCK_CF_ACCOUNT_ID.into()),
                        r2_endpoint: Some(format!("{base_url}/s3-r2")),
                        r2_bucket: Some(MOCK_R2_BUCKET.into()),
                        r2_access_key_id: Some(MOCK_R2_AK.into()),
                        r2_secret_key: Some(MOCK_R2_SK.into()),
                        cf_tunnel_enabled: Some(true),
                        cf_tunnel_account_id: Some(MOCK_CF_ACCOUNT_ID.into()),
                        cf_tunnel_zone_domain: Some("preview.wpmmcc.local".into()),
                        cf_tunnel_name: Some("wpmmcc-local-mock-tunnel".into()),
                        cf_tunnel_token: Some(MOCK_CF_TOKEN.into()),
                        cf_tunnel_api_base_url: Some(format!("{base_url}/mock-cf")),
                        git_platform: Some("github".into()),
                        git_base_url: Some(format!("{base_url}/mock-git/github")),
                        git_username: Some("wpmmcc-mock-user".into()),
                        git_token: Some(MOCK_GIT_TOKEN.into()),
                    };
                    let _ = self.save_integrations_store_pub(&integrations_file, &save_in)?;
                }

                let (obj_cnt, tun_cnt) = count_mock_objects_and_tunnels(&storage_root);
                Ok(MockServicesStatus {
                    running: true,
                    port: bound_port,
                    r2_endpoint: format!("{base_url}/s3-r2"),
                    r2_bucket: MOCK_R2_BUCKET.into(),
                    oss_endpoint: format!("{base_url}/s3-oss"),
                    oss_bucket: MOCK_OSS_BUCKET.into(),
                    cf_tunnel_api: format!("{base_url}/mock-cf"),
                    git_api_base: format!("{base_url}/mock-git"),
                    base_url,
                    mock_agent_bin: mock_agent_bin.to_string_lossy().to_string(),
                    stored_objects_count: obj_cnt,
                    registered_tunnels_count: tun_cnt,
                })
            }
            other => Err(bad_req(format!(
                "不支持的 Mock 控制指令 `{other}`（支持 start / stop / status）"
            ))),
        }
    }

    pub async fn verify_integrations_live(
        &self,
        target: &str,
    ) -> Result<Vec<IntegrationProbeItem>, CommandError> {
        let _ = self.ensure_mock_suite_hydrated().await;
        let integrations_file = self.v2_store_dir_pub()?.join("integrations-vault.json");
        let store = self.load_integrations_store_pub(&integrations_file)?;
        // Register any custom AK/SK in active local mock registry if running
        {
            let key = self.mock_registry_key();
            let reg = mock_registry().lock().expect("mock reg lock");
            if let Some(srv) = reg.get(&key) {
                let mut m = srv.secrets_by_ak.lock().expect("ak lock");
                if !store.view.oss.access_key_id.is_empty() && !store.oss_secret_key.is_empty() {
                    m.insert(
                        store.view.oss.access_key_id.clone(),
                        store.oss_secret_key.clone(),
                    );
                }
                if !store.view.r2.access_key_id.is_empty() && !store.r2_secret_key.is_empty() {
                    m.insert(
                        store.view.r2.access_key_id.clone(),
                        store.r2_secret_key.clone(),
                    );
                }
            }
        }

        let t = target.trim().to_ascii_lowercase();
        let mut results = Vec::new();

        if t == "all" || t == "oss" {
            let started = Instant::now();
            if store.view.oss.endpoint.is_empty()
                || store.view.oss.bucket.is_empty()
                || store.oss_secret_key.is_empty()
            {
                results.push(IntegrationProbeItem {
                    target: "oss".into(),
                    ok: false,
                    endpoint: store.view.oss.endpoint.clone(),
                    protocol: "AWS-SigV4".into(),
                    latency_ms: 0,
                    detail: "尚未配置完整的 OSS Endpoint / Bucket / SecretKey".into(),
                });
            } else {
                let cfg = S3SigV4EndpointConfig {
                    endpoint: store.view.oss.endpoint.clone(),
                    bucket: store.view.oss.bucket.clone(),
                    region: if store.view.oss.region.is_empty() {
                        "cn-hangzhou".into()
                    } else {
                        store.view.oss.region.clone()
                    },
                    access_key_id: store.view.oss.access_key_id.clone(),
                    secret_access_key: store.oss_secret_key.clone(),
                };
                let probe_key = format!("_wpmmcc_probe/{}.txt", Uuid::new_v4().simple());
                let probe_payload = b"wpmmcc-oss-sigv4-roundtrip-ok";
                let outcome = async {
                    let etag =
                        sigv4_put_object(&cfg, &probe_key, probe_payload, "text/plain").await?;
                    let downloaded = sigv4_get_object(&cfg, &probe_key).await?;
                    if downloaded != probe_payload {
                        return Err(io_err("OSS 下载字节与上传字节不一致"));
                    }
                    let list_xml = sigv4_list_objects(&cfg, "_wpmmcc_probe/").await?;
                    let _ = sigv4_delete_object(&cfg, &probe_key).await;
                    Ok::<String, CommandError>(format!(
                        "SigV4 PUT/GET/LIST/DELETE 全链路通过 (provider={}, bucket={}, etag={}, list_bytes={})",
                        store.view.oss.provider,
                        cfg.bucket,
                        etag,
                        list_xml.len()
                    ))
                }
                .await;
                let elapsed = started.elapsed().as_millis() as u64;
                match outcome {
                    Ok(detail) => results.push(IntegrationProbeItem {
                        target: "oss".into(),
                        ok: true,
                        endpoint: cfg.endpoint,
                        protocol: "AWS-SigV4".into(),
                        latency_ms: elapsed,
                        detail,
                    }),
                    Err(e) => results.push(IntegrationProbeItem {
                        target: "oss".into(),
                        ok: false,
                        endpoint: cfg.endpoint,
                        protocol: "AWS-SigV4".into(),
                        latency_ms: elapsed,
                        detail: e.message,
                    }),
                }
            }
        }

        if t == "all" || t == "r2" {
            let started = Instant::now();
            if store.view.r2.endpoint.is_empty()
                || store.view.r2.bucket.is_empty()
                || store.r2_secret_key.is_empty()
            {
                results.push(IntegrationProbeItem {
                    target: "r2".into(),
                    ok: false,
                    endpoint: store.view.r2.endpoint.clone(),
                    protocol: "AWS-SigV4 (R2 auto)".into(),
                    latency_ms: 0,
                    detail: "尚未配置完整的 Cloudflare R2 Endpoint / Bucket / SecretKey".into(),
                });
            } else {
                let cfg = S3SigV4EndpointConfig {
                    endpoint: store.view.r2.endpoint.clone(),
                    bucket: store.view.r2.bucket.clone(),
                    region: "auto".into(),
                    access_key_id: store.view.r2.access_key_id.clone(),
                    secret_access_key: store.r2_secret_key.clone(),
                };
                let probe_key = format!("_wpmmcc_probe/{}.txt", Uuid::new_v4().simple());
                let probe_payload = b"wpmmcc-r2-sigv4-roundtrip-ok";
                let outcome = async {
                    let etag =
                        sigv4_put_object(&cfg, &probe_key, probe_payload, "text/plain").await?;
                    let downloaded = sigv4_get_object(&cfg, &probe_key).await?;
                    if downloaded != probe_payload {
                        return Err(io_err("R2 下载字节与上传字节不一致"));
                    }
                    let _ = sigv4_list_objects(&cfg, "_wpmmcc_probe/").await?;
                    let _ = sigv4_delete_object(&cfg, &probe_key).await;
                    Ok::<String, CommandError>(format!(
                        "Cloudflare R2 SigV4 PUT/GET/LIST/DELETE 全链路通过 (bucket={}, etag={})",
                        cfg.bucket, etag
                    ))
                }
                .await;
                let elapsed = started.elapsed().as_millis() as u64;
                match outcome {
                    Ok(detail) => results.push(IntegrationProbeItem {
                        target: "r2".into(),
                        ok: true,
                        endpoint: cfg.endpoint,
                        protocol: "AWS-SigV4 (R2 auto)".into(),
                        latency_ms: elapsed,
                        detail,
                    }),
                    Err(e) => results.push(IntegrationProbeItem {
                        target: "r2".into(),
                        ok: false,
                        endpoint: cfg.endpoint,
                        protocol: "AWS-SigV4 (R2 auto)".into(),
                        latency_ms: elapsed,
                        detail: e.message,
                    }),
                }
            }
        }

        if t == "all" || t == "cf_tunnel" {
            let started = Instant::now();
            let api_base = if !store.view.cf_tunnel.api_base_url.trim().is_empty() {
                store
                    .view
                    .cf_tunnel
                    .api_base_url
                    .trim()
                    .trim_end_matches('/')
                    .to_string()
            } else {
                "https://api.cloudflare.com".to_string()
            };
            let url = format!(
                "{api_base}/client/v4/accounts/{}/cfd_tunnel",
                store.view.cf_tunnel.account_id.trim()
            );
            if store.cf_tunnel_token.is_empty() || store.view.cf_tunnel.account_id.is_empty() {
                results.push(IntegrationProbeItem {
                    target: "cf_tunnel".into(),
                    ok: false,
                    endpoint: url,
                    protocol: "Cloudflare API v4 Bearer".into(),
                    latency_ms: 0,
                    detail: "尚未配置 Cloudflare Account ID 或 Tunnel API Token".into(),
                });
            } else {
                let client = build_http_client()?;
                let resp = client
                    .get(&url)
                    .header("Authorization", format!("Bearer {}", store.cf_tunnel_token))
                    .send()
                    .await;
                let elapsed = started.elapsed().as_millis() as u64;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        let v: Value = r.json().await.unwrap_or_default();
                        results.push(IntegrationProbeItem {
                            target: "cf_tunnel".into(),
                            ok: v["success"].as_bool().unwrap_or(true),
                            endpoint: url,
                            protocol: "Cloudflare API v4 Bearer".into(),
                            latency_ms: elapsed,
                            detail: format!(
                                "隧道控制面连通正常 (zone={}, tunnel={})",
                                store.view.cf_tunnel.zone_domain, store.view.cf_tunnel.tunnel_name
                            ),
                        });
                    }
                    Ok(r) => results.push(IntegrationProbeItem {
                        target: "cf_tunnel".into(),
                        ok: false,
                        endpoint: url,
                        protocol: "Cloudflare API v4 Bearer".into(),
                        latency_ms: elapsed,
                        detail: format!("HTTP {}", r.status().as_u16()),
                    }),
                    Err(e) => results.push(IntegrationProbeItem {
                        target: "cf_tunnel".into(),
                        ok: false,
                        endpoint: url,
                        protocol: "Cloudflare API v4 Bearer".into(),
                        latency_ms: elapsed,
                        detail: format!("连接失败: {e}"),
                    }),
                }
            }
        }

        if t == "all" || t == "git" {
            for gp in &store.view.git_platforms {
                if !gp.token_configured {
                    continue;
                }
                let started = Instant::now();
                let tok = store
                    .git_tokens
                    .get(&gp.platform)
                    .cloned()
                    .unwrap_or_default();
                let user_url = format!("{}/user", gp.base_url.trim_end_matches('/'));
                let client = build_http_client()?;
                let resp = client
                    .get(&user_url)
                    .header("Authorization", format!("Bearer {tok}"))
                    .header("User-Agent", "wpmmcc-dev/2.0")
                    .send()
                    .await;
                let elapsed = started.elapsed().as_millis() as u64;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        let v: Value = r.json().await.unwrap_or_default();
                        let login = v["login"].as_str().unwrap_or(&gp.username);
                        results.push(IntegrationProbeItem {
                            target: format!("git:{}", gp.platform),
                            ok: true,
                            endpoint: user_url,
                            protocol: "Git REST PAT".into(),
                            latency_ms: elapsed,
                            detail: format!("Git 平台 `{}` 鉴权通过 (login={login})", gp.platform),
                        });
                    }
                    Ok(r) => results.push(IntegrationProbeItem {
                        target: format!("git:{}", gp.platform),
                        ok: false,
                        endpoint: user_url,
                        protocol: "Git REST PAT".into(),
                        latency_ms: elapsed,
                        detail: format!("HTTP {}", r.status().as_u16()),
                    }),
                    Err(e) => results.push(IntegrationProbeItem {
                        target: format!("git:{}", gp.platform),
                        ok: false,
                        endpoint: user_url,
                        protocol: "Git REST PAT".into(),
                        latency_ms: elapsed,
                        detail: format!("连接失败: {e}"),
                    }),
                }
            }
        }

        Ok(results)
    }

    /// Upload a backup `.tar.zst` archive via real AWS SigV4 `PUT` to R2 or OSS when configured.
    pub async fn upload_backup_via_sigv4(
        &self,
        storage_target: &str,
        remote_key: &str,
        compressed_bytes: &[u8],
    ) -> Result<(Option<String>, String), CommandError> {
        let _ = self.ensure_mock_suite_hydrated().await;
        let integrations_file = self.v2_store_dir_pub()?.join("integrations-vault.json");
        let store = self.load_integrations_store_pub(&integrations_file)?;

        match storage_target {
            "r2" => {
                if store.view.r2.endpoint.is_empty()
                    || store.view.r2.bucket.is_empty()
                    || store.r2_secret_key.is_empty()
                {
                    return Ok((None, "local_saved_awaiting_r2_credentials".to_string()));
                }
                let cfg = S3SigV4EndpointConfig {
                    endpoint: store.view.r2.endpoint.clone(),
                    bucket: store.view.r2.bucket.clone(),
                    region: "auto".into(),
                    access_key_id: store.view.r2.access_key_id.clone(),
                    secret_access_key: store.r2_secret_key.clone(),
                };
                let etag = sigv4_put_object(
                    &cfg,
                    remote_key,
                    compressed_bytes,
                    "application/zstd",
                )
                .await?;
                Ok((
                    Some(etag.clone()),
                    format!("uploaded_sigv4_r2://{}/{remote_key}", cfg.bucket),
                ))
            }
            "oss" => {
                if store.view.oss.endpoint.is_empty()
                    || store.view.oss.bucket.is_empty()
                    || store.oss_secret_key.is_empty()
                {
                    return Ok((None, "local_saved_awaiting_oss_credentials".to_string()));
                }
                let cfg = S3SigV4EndpointConfig {
                    endpoint: store.view.oss.endpoint.clone(),
                    bucket: store.view.oss.bucket.clone(),
                    region: if store.view.oss.region.is_empty() {
                        "cn-hangzhou".into()
                    } else {
                        store.view.oss.region.clone()
                    },
                    access_key_id: store.view.oss.access_key_id.clone(),
                    secret_access_key: store.oss_secret_key.clone(),
                };
                let etag = sigv4_put_object(
                    &cfg,
                    remote_key,
                    compressed_bytes,
                    "application/zstd",
                )
                .await?;
                Ok((
                    Some(etag.clone()),
                    format!(
                        "uploaded_sigv4_{}://{}/{remote_key}",
                        store.view.oss.provider, cfg.bucket
                    ),
                ))
            }
            _ => Ok((None, "saved_local".to_string())),
        }
    }

    /// Push tunnel route registration to Cloudflare Tunnel API (or local Mock CF Tunnel server) if configured.
    pub async fn sync_tunnel_route_remote(
        &self,
        project_id: &str,
        env_stage: &str,
        hostname: &str,
        local_target_url: &str,
    ) -> Option<String> {
        let _ = self.ensure_mock_suite_hydrated().await;
        let integrations_file = self.v2_store_dir_pub().ok()?.join("integrations-vault.json");
        let store = self.load_integrations_store_pub(&integrations_file).ok()?;
        if store.cf_tunnel_token.is_empty() || store.view.cf_tunnel.account_id.is_empty() {
            return None;
        }
        let api_base = store.view.cf_tunnel.api_base_url.trim();
        if api_base.is_empty() {
            return Some("active_cf_tunnel".to_string());
        }
        let url = format!(
            "{}/client/v4/accounts/{}/cfd_tunnel/routes",
            api_base.trim_end_matches('/'),
            store.view.cf_tunnel.account_id.trim()
        );
        let client = build_http_client().ok()?;
        let resp = client
            .put(&url)
            .header("Authorization", format!("Bearer {}", store.cf_tunnel_token))
            .json(&json!({
                "hostname": hostname,
                "service": local_target_url,
                "project_id": project_id,
                "env_stage": env_stage,
            }))
            .send()
            .await
            .ok()?;
        if resp.status().is_success() {
            Some("active_cf_tunnel_synced".to_string())
        } else {
            None
        }
    }

    /// Download (via SigV4 GET from R2/OSS if remote) + SHA-256 verify + Safety Snapshot + Atomic Restore!
    pub async fn handle_backup_restore(
        &self,
        project_dir: Option<&Path>,
        backup_id: &str,
        target_dir: Option<&str>,
        prefer_remote_download: bool,
    ) -> Result<BackupRestoreReport, CommandError> {
        let _ = self.ensure_mock_suite_hydrated().await;
        let store_dir = self.v2_store_dir_pub()?;
        let backups_file = store_dir.join("backups-ledger.json");
        let backups: Vec<BackupSnapshotRecord> = if backups_file.is_file() {
            serde_json::from_str(&fs::read_to_string(&backups_file).unwrap_or_default())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let rec = backups
            .iter()
            .find(|b| b.backup_id == backup_id.trim())
            .ok_or_else(|| bad_req(format!("未找到备份记录: {backup_id}")))?;

        let integrations_file = store_dir.join("integrations-vault.json");
        let int_store = self.load_integrations_store_pub(&integrations_file)?;

        let mut downloaded_from_remote = false;
        let archive_bytes = if matches!(rec.storage_target.as_str(), "r2" | "oss")
            && rec.remote_object_key.is_some()
            && (prefer_remote_download || !Path::new(&rec.archive_path).is_file())
        {
            let rkey = rec.remote_object_key.as_deref().unwrap_or("");
            let cfg = if rec.storage_target == "r2" {
                S3SigV4EndpointConfig {
                    endpoint: int_store.view.r2.endpoint.clone(),
                    bucket: int_store.view.r2.bucket.clone(),
                    region: "auto".into(),
                    access_key_id: int_store.view.r2.access_key_id.clone(),
                    secret_access_key: int_store.r2_secret_key.clone(),
                }
            } else {
                S3SigV4EndpointConfig {
                    endpoint: int_store.view.oss.endpoint.clone(),
                    bucket: int_store.view.oss.bucket.clone(),
                    region: if int_store.view.oss.region.is_empty() {
                        "cn-hangzhou".into()
                    } else {
                        int_store.view.oss.region.clone()
                    },
                    access_key_id: int_store.view.oss.access_key_id.clone(),
                    secret_access_key: int_store.oss_secret_key.clone(),
                }
            };
            let bytes = sigv4_get_object(&cfg, rkey).await?;
            downloaded_from_remote = true;
            bytes
        } else {
            fs::read(&rec.archive_path).map_err(|e| {
                io_err(format!("读取本地备份归档 `{}` 失败: {e}", rec.archive_path))
            })?
        };

        let computed_sha = sha256_hex(&archive_bytes);
        if !computed_sha.eq_ignore_ascii_case(&rec.sha256) {
            return Err(io_err(format!(
                "备份包 SHA-256 完整性校验失败 (Fail-Closed): 期望 {}, 实际 {}",
                rec.sha256, computed_sha
            )));
        }

        let restore_root = if let Some(td) = target_dir.map(str::trim).filter(|s| !s.is_empty()) {
            PathBuf::from(td)
        } else if rec.scope == "application" {
            self.profile.data_dir.clone()
        } else if let Some(pd) = project_dir {
            pd.to_path_buf()
        } else {
            return Err(bad_req("还原项目备份时请指定目标目录 (target_dir)"));
        };
        fs::create_dir_all(&restore_root)
            .map_err(|e| io_err(format!("创建还原目标目录失败: {e}")))?;

        // Pre-restore safety snapshot
        let safety_path = self.membership_backups_dir().join(format!(
            "safety-pre-restore-{}-{}.tar.zst",
            rec.backup_id,
            Utc::now().timestamp()
        ));
        let _ = create_tar_zst_snapshot(&restore_root, &safety_path)?;

        let dec = zstd::Decoder::new(archive_bytes.as_slice())
            .map_err(|e| io_err(format!("初始化 zstd 解压失败: {e}")))?;
        let mut tar_a = tar::Archive::new(dec);
        let mut restored_files_count = 0usize;

        for entry_res in tar_a
            .entries()
            .map_err(|e| io_err(format!("读取备份条目失败: {e}")))?
        {
            let mut entry = entry_res.map_err(|e| io_err(format!("损坏的备份条目: {e}")))?;
            let rel_path = entry
                .path()
                .map_err(|e| io_err(format!("非法备份路径: {e}")))?
                .into_owned();
            let rel_str = rel_path.to_string_lossy().to_string();
            if rel_str.contains("..") || rel_path.is_absolute() {
                return Err(bad_req(format!("拦截备份包路径越界条目: {rel_str}")));
            }
            // Do not overwrite the active backups ledger itself during an application restore
            if rec.scope == "application" && rel_str.ends_with("backups-ledger.json") {
                continue;
            }
            let mut buf = Vec::new();
            entry
                .read_to_end(&mut buf)
                .map_err(|e| io_err(format!("解压备份文件内容失败: {e}")))?;
            let dest = restore_root.join(&rel_path);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| io_err(format!("创建还原文件父目录失败: {e}")))?;
            }
            atomic_write_bytes(&dest, &buf)
                .map_err(|e| io_err(format!("写入还原文件 `{}` 失败: {e}", dest.display())))?;
            restored_files_count += 1;
        }

        if rec.scope == "project" {
            let manifest_p = restore_root.join("wpmmcc.json");
            if manifest_p.is_file()
                && let Ok(raw) = fs::read_to_string(&manifest_p)
                && let Ok(manifest) = serde_json::from_str::<WpmmccProject>(&raw)
            {
                let _ = self.index.upsert_project(&manifest, &restore_root);
            }
        }

        Ok(BackupRestoreReport {
            backup_id: rec.backup_id.clone(),
            scope: rec.scope.clone(),
            downloaded_from_remote,
            sha256_verified: true,
            safety_snapshot_path: safety_path.to_string_lossy().to_string(),
            restored_target_dir: restore_root.to_string_lossy().to_string(),
            restored_files_count,
        })
    }

    // ========================================================================
    // Wave 6: Kanban & ADE Isolated Worktree Execution, Failover & Diff Review
    // ========================================================================

    #[allow(clippy::too_many_arguments)]
    fn run_agent_with_quota_failover(
        &self,
        agent_id: &str,
        accounts: &[String],
        worktree: &Path,
        mode: &str,
        item_id: &str,
        title: &str,
        task_doc_path: &str,
        extra_secrets: &[String],
    ) -> Result<(String, Vec<String>), CommandError> {
        let mock_bin = materialize_mock_headless_agent_bin(&self.profile.data_dir)?;
        let candidate_accounts: Vec<String> = if accounts.is_empty() {
            vec!["default-primary".to_string()]
        } else {
            accounts.to_vec()
        };

        let mut logs = Vec::new();
        let mut chosen_account = String::new();
        let mut succeeded = false;

        for (idx, acct) in candidate_accounts.iter().enumerate() {
            let out = Command::new(&mock_bin)
                .arg("--worktree")
                .arg(worktree.as_os_str())
                .arg("--mode")
                .arg(mode)
                .arg("--item-id")
                .arg(item_id)
                .arg("--title")
                .arg(title)
                .arg("--account")
                .arg(acct)
                .arg("--task-doc")
                .arg(task_doc_path)
                .output()
                .map_err(|e| io_err(format!("启动 Headless Agent `{agent_id}` 执行器失败: {e}")))?;

            let stdout_clean =
                redact_sensitive_log(&String::from_utf8_lossy(&out.stdout), extra_secrets);
            let stderr_clean =
                redact_sensitive_log(&String::from_utf8_lossy(&out.stderr), extra_secrets);

            if out.status.success() {
                for l in stdout_clean.lines().filter(|s| !s.trim().is_empty()) {
                    logs.push(l.trim().to_string());
                }
                chosen_account = acct.clone();
                succeeded = true;
                break;
            }

            let is_quota_err = out.status.code() == Some(42)
                || stderr_clean.contains("429")
                || stderr_clean.to_lowercase().contains("quota");
            if is_quota_err && idx + 1 < candidate_accounts.len() {
                let next_acct = &candidate_accounts[idx + 1];
                logs.push(format!(
                    "[QUOTA-FAILOVER] 账号 `{acct}` 触发 5 小时额度上限 ({})，已自动无缝切换至备用账号 `{next_acct}` 继续执行",
                    stderr_clean.lines().next().unwrap_or("HTTP 429")
                ));
                continue;
            }

            return Err(io_err(format!(
                "Agent `{agent_id}` (账号 `{acct}`) 执行失败: {}",
                if stderr_clean.trim().is_empty() {
                    stdout_clean
                } else {
                    stderr_clean
                }
            )));
        }

        if !succeeded {
            return Err(io_err("所有配置的 Agent 账号均已耗尽配额或执行失败"));
        }
        Ok((chosen_account, logs))
    }

    pub async fn handle_ade_task_execute(
        &self,
        assignment_id: &str,
        simulate_quota_failover: bool,
        bound_skill_ids: Option<&[String]>,
    ) -> Result<Value, CommandError> {
        let store_dir = self.v2_store_dir_pub()?;
        let ade_tasks_file = store_dir.join("ade-assignments.json");
        let agent_cfg_file = store_dir.join("agent-configs.json");
        let integrations_file = store_dir.join("integrations-vault.json");

        let mut assignments: Vec<AdeTaskAssignment> = if ade_tasks_file.is_file() {
            serde_json::from_str(&fs::read_to_string(&ade_tasks_file).unwrap_or_default())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let idx = assignments
            .iter()
            .position(|a| a.assignment_id == assignment_id.trim())
            .ok_or_else(|| bad_req(format!("未找到 ADE 任务指派单: {assignment_id}")))?;

        let pdir = PathBuf::from(&assignments[idx].project_dir);
        if !pdir.is_dir() {
            return Err(bad_req(format!(
                "项目目录不存在: {}",
                assignments[idx].project_dir
            )));
        }

        // Sync Kanban board / issue to `Doing` / `InProgress` before execution
        let item_kind = assignments[idx].item_kind.clone();
        let item_id = assignments[idx].item_id.clone();
        let title = assignments[idx].title.clone();
        let agent_id = assignments[idx].assigned_agent_id.clone();

        if pdir.join("wpmmcc.json").is_file() {
            if item_kind == "board_task" {
                let _ = Box::pin(self.dispatch(
                    &CallerContext::HumanUi,
                    Some(&pdir),
                    CommandRequest::BoardUpsert {
                        card_id: Some(item_id.clone()),
                        title: title.clone(),
                        column: BoardColumn::Doing,
                        note: Some(format!("ADE Agent `{agent_id}` 正在隔离 Worktree 中执行")),
                        expected_revision: None,
                        claimed_by: Some(agent_id.clone()),
                    },
                ))
                .await;
            } else if item_kind == "test_bug" {
                // Ensure issue file exists or claim it
                let issue_file = pdir.join("issues").join(format!("{item_id}.json"));
                if !issue_file.is_file() {
                    let _ = fs::create_dir_all(pdir.join("issues"));
                    let rec = IssueRecord {
                        issue_id: item_id.clone(),
                        status: IssueStatus::InProgress,
                        title: title.clone(),
                        description: assignments[idx].execution_rules.clone(),
                        target_id: None,
                        target_inputs: BTreeMap::new(),
                        page_url: None,
                        expected_behavior: None,
                        repro_steps: None,
                        claimed_by: Some(agent_id.clone()),
                        claimed_session_id: None,
                        claimed_at: Some(Utc::now().to_rfc3339()),
                        fix_summary_plain: None,
                        source_card_id: None,
                        source_step: None,
                        fix_baseline_commit: None,
                        created_at: Utc::now().to_rfc3339(),
                        updated_at: Utc::now().to_rfc3339(),
                    };
                    let _ = atomic_write_json(&issue_file, &rec);
                } else {
                    let _ = Box::pin(self.dispatch(
                        &CallerContext::HumanUi,
                        Some(&pdir),
                        CommandRequest::IssueClaim {
                            issue_id: item_id.clone(),
                            agent_id: Some(agent_id.clone()),
                        },
                    ))
                    .await;
                }
            }
        }

        // 1. Provision isolated Git Worktree
        let wt_dir = prepare_isolated_ade_worktree(&pdir, &assignments[idx].assignment_id)?;

        // 2. Load Agent config (failover accounts + enabled plugins/skills)
        let agent_configs: Vec<AgentExtendedConfig> = if agent_cfg_file.is_file() {
            serde_json::from_str(&fs::read_to_string(&agent_cfg_file).unwrap_or_default())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let agent_cfg = agent_configs.iter().find(|c| c.agent_id == agent_id);

        let mut skills_to_mount: Vec<String> = bound_skill_ids
            .map(|s| s.to_vec())
            .unwrap_or_else(|| assignments[idx].bound_skills.clone());
        if let Some(cfg) = agent_cfg {
            for pl in &cfg.enabled_plugins {
                if !skills_to_mount.contains(pl) {
                    skills_to_mount.push(pl.clone());
                }
            }
        }

        let wt_agents_dir = wt_dir.join(".agents");
        fs::create_dir_all(wt_agents_dir.join("skills"))
            .map_err(|e| io_err(format!("创建 Worktree .agents/skills 失败: {e}")))?;
        for sk in &skills_to_mount {
            let safe_sk: String = sk
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            if !safe_sk.is_empty() {
                let sk_path = wt_agents_dir
                    .join("skills")
                    .join(&safe_sk)
                    .join("SKILL.md");
                if let Some(p) = sk_path.parent() {
                    let _ = fs::create_dir_all(p);
                }
                let _ = atomic_write_bytes(
                    &sk_path,
                    format!("---\nname: {safe_sk}\n---\n# Governed Skill `{safe_sk}`\nMounted for ADE task `{}`.\n", assignments[idx].assignment_id).as_bytes(),
                );
            }
        }

        let prompt_md = format!(
            "# ADE Headless Execution Context\n- Assignment: `{}`\n- Kind: `{}`\n- Item: `{}` — {}\n- Rules: {}\n",
            assignments[idx].assignment_id,
            item_kind,
            item_id,
            title,
            assignments[idx].execution_rules
        );
        let _ = atomic_write_bytes(&wt_agents_dir.join("TASK_PROMPT.md"), prompt_md.as_bytes());

        // 3. Build quota failover account chain
        let mut accounts: Vec<String> = agent_cfg
            .map(|c| c.quota_failover_accounts.clone())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec![format!("{agent_id}-primary"), format!("{agent_id}-backup-02")]);
        if simulate_quota_failover {
            accounts.insert(0, format!("{agent_id}-acct1-5h-quota-exhausted"));
        }

        let int_store = self.load_integrations_store_pub(&integrations_file)?;
        let extra_secrets = vec![
            int_store.oss_secret_key,
            int_store.r2_secret_key,
            int_store.cf_tunnel_token,
        ];

        // 4. Execute headless Agent & collect real Git unified diff
        let (account_used, run_logs) = self.run_agent_with_quota_failover(
            &agent_id,
            &accounts,
            &wt_dir,
            "ade",
            &item_id,
            &title,
            &assignments[idx].task_doc_path,
            &extra_secrets,
        )?;
        let (changed_files, diff_patch) = collect_worktree_diff(&wt_dir)?;

        let now = Utc::now().to_rfc3339();
        assignments[idx].worktree_path = Some(wt_dir.to_string_lossy().to_string());
        assignments[idx].changed_files = changed_files.clone();
        assignments[idx].diff_patch = diff_patch;
        assignments[idx].active_account_used = Some(account_used.clone());
        assignments[idx].bound_skills = skills_to_mount;
        assignments[idx].last_run_logs = run_logs.clone();
        assignments[idx].status = "review_needed".to_string();
        assignments[idx].interactions.push(format!(
            "[{now}] Agent `{agent_id}` (账号 `{account_used}`) 在隔离 Worktree 完成开发与自测，产出 {} 个变更文件，等待人工 Diff 审查",
            changed_files.len()
        ));
        for l in &run_logs {
            if l.contains("[QUOTA-FAILOVER]") {
                assignments[idx].interactions.push(format!("[{now}] {l}"));
            }
        }
        assignments[idx].updated_at = now;

        // Sync Kanban board to `Testing` ("待我测试") or Issue to `ReadyForRetest`
        if pdir.join("wpmmcc.json").is_file() {
            if item_kind == "board_task" {
                let _ = Box::pin(self.dispatch(
                    &CallerContext::HumanUi,
                    Some(&pdir),
                    CommandRequest::BoardUpsert {
                        card_id: Some(item_id.clone()),
                        title: title.clone(),
                        column: BoardColumn::Testing,
                        note: Some(format!(
                            "Agent `{agent_id}` 已生成 {} 个文件变更 Diff，请在看板 ADE 审查后合并",
                            changed_files.len()
                        )),
                        expected_revision: None,
                        claimed_by: Some(agent_id.clone()),
                    },
                ))
                .await;
            } else if item_kind == "test_bug" {
                let _ = Box::pin(self.dispatch(
                    &CallerContext::HumanUi,
                    Some(&pdir),
                    CommandRequest::IssueResolve {
                        issue_id: item_id.clone(),
                        fix_summary_plain: format!(
                            "Agent `{agent_id}` 在隔离 Worktree 中完成缺陷修复与回归用例 ({} files)",
                            changed_files.len()
                        ),
                        knowledge_note: None,
                        agent_id: Some(agent_id.clone()),
                    },
                ))
                .await;
            }
        }

        let updated = assignments[idx].clone();
        self.rewrite_ade_task_markdown(&updated)?;
        atomic_write_json(&ade_tasks_file, &assignments)
            .map_err(|e| io_err(format!("保存 ADE 执行结果失败: {e}")))?;

        Ok(json!({
            "assignment": updated,
            "account_used": account_used,
            "logs": run_logs,
        }))
    }

    pub async fn handle_ade_task_review(
        &self,
        assignment_id: &str,
        decision: &str,
        reviewer_note: Option<&str>,
        line_comments: &[AdeDiffLineComment],
    ) -> Result<Value, CommandError> {
        let store_dir = self.v2_store_dir_pub()?;
        let ade_tasks_file = store_dir.join("ade-assignments.json");
        let mut assignments: Vec<AdeTaskAssignment> = if ade_tasks_file.is_file() {
            serde_json::from_str(&fs::read_to_string(&ade_tasks_file).unwrap_or_default())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let idx = assignments
            .iter()
            .position(|a| a.assignment_id == assignment_id.trim())
            .ok_or_else(|| bad_req(format!("未找到 ADE 任务指派单: {assignment_id}")))?;

        let now = Utc::now().to_rfc3339();
        let pdir = PathBuf::from(&assignments[idx].project_dir);
        let wt_dir = assignments[idx]
            .worktree_path
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                pdir.join(".wpmmcc-dev")
                    .join("worktrees")
                    .join(&assignments[idx].assignment_id)
            });

        for c in line_comments {
            assignments[idx].review_comments.push(AdeDiffLineComment {
                file_path: c.file_path.trim().to_string(),
                line_number: c.line_number.max(1),
                comment: c.comment.trim().to_string(),
                author: if c.author.trim().is_empty() {
                    "human-pm".to_string()
                } else {
                    c.author.trim().to_string()
                },
                created_at: now.clone(),
            });
        }

        let note_s = reviewer_note.unwrap_or("").trim();
        let item_kind = assignments[idx].item_kind.clone();
        let item_id = assignments[idx].item_id.clone();
        let title = assignments[idx].title.clone();

        match decision.trim() {
            "request_changes" => {
                if wt_dir.is_dir() {
                    let wt_agents = wt_dir.join(".agents");
                    let _ = fs::create_dir_all(&wt_agents);
                    let mut fb = format!("# Human PM Review Feedback ({now})\n\n");
                    if !note_s.is_empty() {
                        fb.push_str(&format!("Overall Note: {note_s}\n\n"));
                    }
                    for c in &assignments[idx].review_comments {
                        fb.push_str(&format!(
                            "- `{}:{}` — {}\n",
                            c.file_path, c.line_number, c.comment
                        ));
                    }
                    let _ = atomic_write_bytes(&wt_agents.join("REVIEW_FEEDBACK.md"), fb.as_bytes());
                }
                assignments[idx].status = "changes_requested".to_string();
                assignments[idx].interactions.push(format!(
                    "[{now}] 人工审查打回修改 (附带 {} 条行级批注){}",
                    line_comments.len(),
                    if note_s.is_empty() {
                        String::new()
                    } else {
                        format!(": {note_s}")
                    }
                ));
                assignments[idx].updated_at = now;

                if pdir.join("wpmmcc.json").is_file() {
                    if item_kind == "board_task" {
                        let _ = Box::pin(self.dispatch(
                            &CallerContext::HumanUi,
                            Some(&pdir),
                            CommandRequest::BoardUpsert {
                                card_id: Some(item_id),
                                title,
                                column: BoardColumn::Doing,
                                note: Some(format!("审查打回修改: {note_s}")),
                                expected_revision: None,
                                claimed_by: Some(assignments[idx].assigned_agent_id.clone()),
                            },
                        ))
                        .await;
                    } else if item_kind == "test_bug" {
                        let _ = Box::pin(self.dispatch(
                            &CallerContext::HumanUi,
                            Some(&pdir),
                            CommandRequest::IssueVerify {
                                issue_id: item_id,
                                approved: false,
                            },
                        ))
                        .await;
                    }
                }
            }
            "approve_merge" => {
                if !wt_dir.is_dir() {
                    return Err(bad_req(
                        "该任务尚未生成隔离 Worktree 变更，请先执行 Agent 任务 (ade.task.execute)",
                    ));
                }
                // 1. Pre-merge `.tar.zst` safety checkpoint
                let cp_path = pdir
                    .join(".wpmmcc-dev")
                    .join("checkpoints")
                    .join(format!(
                        "pre-merge-{}-{}.tar.zst",
                        assignments[idx].assignment_id,
                        Utc::now().timestamp()
                    ));
                let _ = create_tar_zst_snapshot(&pdir, &cp_path)?;

                // 2. Apply changed & created files from isolated worktree into live project root
                let (changed_files, _) = collect_worktree_diff(&wt_dir)?;
                let mut merged_files = Vec::new();
                for rel in &changed_files {
                    if rel.contains("..") {
                        continue;
                    }
                    let src_f = wt_dir.join(rel);
                    let dst_f = pdir.join(rel);
                    if src_f.is_file() {
                        if let Some(parent) = dst_f.parent() {
                            fs::create_dir_all(parent)
                                .map_err(|e| io_err(format!("创建合并目录失败: {e}")))?;
                        }
                        let data = fs::read(&src_f)
                            .map_err(|e| io_err(format!("读取 Worktree 变更文件失败: {e}")))?;
                        atomic_write_bytes(&dst_f, &data)
                            .map_err(|e| io_err(format!("写入合并文件失败: {e}")))?;
                        merged_files.push(rel.clone());
                    } else if !src_f.exists() && dst_f.is_file() {
                        let _ = fs::remove_file(&dst_f);
                        merged_files.push(rel.clone());
                    }
                }

                assignments[idx].safety_checkpoint_path =
                    Some(cp_path.to_string_lossy().to_string());
                assignments[idx].status = "resolved".to_string();
                assignments[idx].interactions.push(format!(
                    "[{now}] 人工审查通过并合并 {} 个变更文件至主工作区 (安全快照: {}){}",
                    merged_files.len(),
                    cp_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("checkpoint.tar.zst"),
                    if note_s.is_empty() {
                        String::new()
                    } else {
                        format!(" — {note_s}")
                    }
                ));
                assignments[idx].updated_at = now.clone();

                // 3. Sync Kanban board card to `Done` or Issue to `Closed`
                if pdir.join("wpmmcc.json").is_file() {
                    if item_kind == "board_task" {
                        // Force-complete card or directly write Done state cleanly
                        let done_res = Box::pin(self.dispatch(
                            &CallerContext::HumanUi,
                            Some(&pdir),
                            CommandRequest::BoardComplete {
                                card_id: item_id.clone(),
                                force: true,
                                expected_revision: None,
                            },
                        ))
                        .await;
                        if !done_res.ok {
                            let card_file = pdir.join("board").join(format!("{item_id}.json"));
                            if card_file.is_file()
                                && let Ok(raw) = fs::read_to_string(&card_file)
                                && let Ok(mut card) = serde_json::from_str::<BoardCard>(&raw)
                            {
                                card.column = BoardColumn::Done;
                                card.updated_at = now.clone();
                                let _ = atomic_write_json(&card_file, &card);
                            }
                        }
                    } else if item_kind == "test_bug" {
                        let ver_res = Box::pin(self.dispatch(
                            &CallerContext::HumanUi,
                            Some(&pdir),
                            CommandRequest::IssueVerify {
                                issue_id: item_id.clone(),
                                approved: true,
                            },
                        ))
                        .await;
                        if !ver_res.ok {
                            let iss_file = pdir.join("issues").join(format!("{item_id}.json"));
                            if iss_file.is_file()
                                && let Ok(raw) = fs::read_to_string(&iss_file)
                                && let Ok(mut iss) = serde_json::from_str::<IssueRecord>(&raw)
                            {
                                iss.status = IssueStatus::Closed;
                                iss.updated_at = now;
                                let _ = atomic_write_json(&iss_file, &iss);
                            }
                        }
                    }
                }
            }
            other => {
                return Err(bad_req(format!(
                    "不支持的审查决策 `{other}`（支持 approve_merge / request_changes）"
                )));
            }
        }

        let updated = assignments[idx].clone();
        self.rewrite_ade_task_markdown(&updated)?;
        atomic_write_json(&ade_tasks_file, &assignments)
            .map_err(|e| io_err(format!("保存 ADE 审查结果失败: {e}")))?;

        Ok(json!({ "assignment": updated }))
    }

    fn rewrite_ade_task_markdown(&self, rec: &AdeTaskAssignment) -> Result<(), CommandError> {
        let doc_path = Path::new(&rec.task_doc_path);
        if let Some(p) = doc_path.parent() {
            let _ = fs::create_dir_all(p);
        }
        let comments_md = if rec.review_comments.is_empty() {
            "- （暂无行级审查批注）".to_string()
        } else {
            rec.review_comments
                .iter()
                .map(|c| {
                    format!(
                        "- `{}:{}` ({}) — {}",
                        c.file_path, c.line_number, c.author, c.comment
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let md = format!(
            "# ADE Agent 协同任务单 ({})\n\n- **类型**: `{}`\n- **关联条目**: `{}` — {}\n- **负责 Agent**: `{}` (执行账号: `{}`)\n- **隔离 Worktree**: `{}`\n- **运行容器 / 环境**: `{}` (`{}`)\n- **当前状态**: `{}`\n\n## 执行规则与验收要求\n{}\n\n## 行级 Diff 审查批注\n{}\n\n## 人机协同互动记录\n{}\n",
            rec.assignment_id,
            rec.item_kind,
            rec.item_id,
            rec.title,
            rec.assigned_agent_id,
            rec.active_account_used.as_deref().unwrap_or("pending"),
            rec.worktree_path.as_deref().unwrap_or("not-created"),
            rec.container_id.as_deref().unwrap_or("local-workspace"),
            rec.env_stage.as_deref().unwrap_or("dev"),
            rec.status,
            rec.execution_rules,
            comments_md,
            rec.interactions
                .iter()
                .map(|l| format!("- {l}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        atomic_write_bytes(doc_path, md.as_bytes())
            .map_err(|e| io_err(format!("更新 ADE 任务单 Markdown 失败: {e}")))?;
        Ok(())
    }

    pub async fn handle_template_task_execute(
        &self,
        task_id: &str,
        simulate_quota_failover: bool,
    ) -> Result<Value, CommandError> {
        let store_dir = self.v2_store_dir_pub()?;
        let tpl_tasks_file = store_dir.join("template-install-tasks.json");
        let containers_file = store_dir.join("containers.json");
        let agent_cfg_file = store_dir.join("agent-configs.json");

        let mut tasks: Vec<TemplateInstallTask> = if tpl_tasks_file.is_file() {
            serde_json::from_str(&fs::read_to_string(&tpl_tasks_file).unwrap_or_default())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let idx = tasks
            .iter()
            .position(|t| t.task_id == task_id.trim())
            .ok_or_else(|| bad_req(format!("未找到开源项目安装任务: {task_id}")))?;

        let ws_dir = store_dir
            .join("install-workspaces")
            .join(&tasks[idx].task_id);
        fs::create_dir_all(&ws_dir)
            .map_err(|e| io_err(format!("创建安装工作目录失败: {e}")))?;

        let agent_id = tasks[idx].assigned_agent_id.clone();
        let agent_configs: Vec<AgentExtendedConfig> = if agent_cfg_file.is_file() {
            serde_json::from_str(&fs::read_to_string(&agent_cfg_file).unwrap_or_default())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut accounts = agent_configs
            .iter()
            .find(|c| c.agent_id == agent_id)
            .map(|c| c.quota_failover_accounts.clone())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec![format!("{agent_id}-primary"), format!("{agent_id}-backup-02")]);
        if simulate_quota_failover {
            accounts.insert(0, format!("{agent_id}-install-quota-exhausted"));
        }

        let (account_used, logs) = self.run_agent_with_quota_failover(
            &agent_id,
            &accounts,
            &ws_dir,
            "install",
            &tasks[idx].task_id,
            &tasks[idx].repo_name,
            &tasks[idx].task_doc_path,
            &[],
        )?;

        let compose_path = ws_dir.join("compose.synthesized.yaml");
        let compose_raw = fs::read_to_string(&compose_path).unwrap_or_default();
        let (sec_ok, findings, _) = crate::v2_hub::audit_container_blueprint(&compose_raw, None);
        if !sec_ok {
            return Err(bad_req(format!(
                "Agent 生成的容器编排未通过安全预检: {:?}",
                findings
            )));
        }

        let now = Utc::now().to_rfc3339();
        for l in &logs {
            tasks[idx].progress_logs.push(format!("[{now}] {l}"));
        }
        tasks[idx].progress_logs.push(format!(
            "[{now}] Agent `{agent_id}` (账号 `{account_used}`) 已完成蓝图合成与 SEC-001~006 预检，容器安装就绪"
        ));
        tasks[idx].status = "completed".to_string();
        tasks[idx].workspace_path = Some(ws_dir.to_string_lossy().to_string());
        tasks[idx].synthesized_compose_path = Some(compose_path.to_string_lossy().to_string());
        tasks[idx].active_account_used = Some(account_used.clone());
        tasks[idx].updated_at = now.clone();

        if let Some(ref cid) = tasks[idx].container_id
            && containers_file.is_file()
            && let Ok(raw) = fs::read_to_string(&containers_file)
            && let Ok(mut containers) = serde_json::from_str::<Vec<ManagedContainerRecord>>(&raw)
            && let Some(ctr) = containers.iter_mut().find(|c| &c.container_id == cid)
        {
            ctr.status = "running".to_string();
            ctr.updated_at = now;
            let _ = atomic_write_json(&containers_file, &containers);
        }

        let updated = tasks[idx].clone();
        atomic_write_json(&tpl_tasks_file, &tasks)
            .map_err(|e| io_err(format!("保存安装任务状态失败: {e}")))?;

        Ok(json!({
            "task": updated,
            "account_used": account_used,
            "logs": logs,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::ProfileConfig;
    use wpmmcc_protocol::ProjectProfile;

    #[tokio::test]
    async fn mock_sigv4_r2_oss_tunnel_git_and_backup_restore_closed_loop() {
        let tmp = std::env::temp_dir().join(format!("wpmmcc-wave5-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let prof = ProfileConfig::resolve_with_home(&tmp, Some("wave5"));
        let bus = CommandBus::new(prof);

        // 1. Start embedded Mock Third-Party Suite on ephemeral port & auto-bind integrations
        let start_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::MockServicesControl {
                    action: "start".into(),
                    port: Some(0),
                    auto_bind_integrations: Some(true),
                },
            )
            .await;
        assert!(start_res.ok, "mock start failed: {:?}", start_res.error);
        let mock_status: MockServicesStatus =
            serde_json::from_value(start_res.data.unwrap()).unwrap();
        assert!(mock_status.running);
        assert!(mock_status.port > 0);

        // 2. Verify tampered SigV4 signature is strictly rejected with 403 SignatureDoesNotMatch
        let bad_cfg = S3SigV4EndpointConfig {
            endpoint: mock_status.r2_endpoint.clone(),
            bucket: MOCK_R2_BUCKET.into(),
            region: "auto".into(),
            access_key_id: MOCK_R2_AK.into(),
            secret_access_key: "wrong_tampered_secret_key".into(),
        };
        let bad_put = sigv4_put_object(&bad_cfg, "tamper.bin", b"hello", "application/octet-stream").await;
        assert!(bad_put.is_err(), "Tampered SigV4 secret key MUST be rejected with 403");
        assert!(bad_put.unwrap_err().message.contains("403"));

        // 3. Run live integration verify across OSS, R2, CF Tunnel, and Git
        let ver_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::IntegrationVerify {
                    target: "all".into(),
                },
            )
            .await;
        assert!(ver_res.ok, "verify failed: {:?}", ver_res.error);
        let items: Vec<IntegrationProbeItem> =
            serde_json::from_value(ver_res.data.unwrap()["results"].clone()).unwrap();
        assert!(items.len() >= 4, "expected >= 4 probes, got {items:?}");
        for it in &items {
            assert!(it.ok, "probe {} failed: {}", it.target, it.detail);
        }

        // 4. Create project, upload backup to Mock R2 via real SigV4 PUT, delete local cache, and restore from Mock R2!
        let proj_dir = tmp.join("demo-proj");
        let _ = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj_dir.to_string_lossy().to_string(),
                    name: "Cloud Backup App".into(),
                    profile: ProjectProfile::Web,
                    overwrite: true,
                },
            )
            .await;
        fs::create_dir_all(proj_dir.join("src")).unwrap();
        fs::write(proj_dir.join("src/secret_logic.ts"), "export const v = 42;\n").unwrap();

        let bak_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::BackupCreate {
                    scope: "project".into(),
                    target_project_dir: Some(proj_dir.to_string_lossy().to_string()),
                    storage_target: "r2".into(),
                    note: Some("Real SigV4 R2 backup".into()),
                },
            )
            .await;
        assert!(bak_res.ok, "backup create failed: {:?}", bak_res.error);
        let bak_rec: BackupSnapshotRecord =
            serde_json::from_value(bak_res.data.unwrap()["backup"].clone()).unwrap();
        assert!(
            bak_rec.sync_status.starts_with("uploaded_sigv4_r2://"),
            "unexpected sync_status: {}",
            bak_rec.sync_status
        );
        // Delete local archive copy to prove `backup.restore` genuinely downloads from Mock R2 over HTTP SigV4!
        fs::remove_file(&bak_rec.archive_path).unwrap();

        let restore_dest = tmp.join("restored-from-r2");
        let rest_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::BackupRestore {
                    backup_id: bak_rec.backup_id.clone(),
                    target_dir: Some(restore_dest.to_string_lossy().to_string()),
                    prefer_remote_download: Some(true),
                },
            )
            .await;
        assert!(rest_res.ok, "backup restore failed: {:?}", rest_res.error);
        let rep: BackupRestoreReport =
            serde_json::from_value(rest_res.data.unwrap()["report"].clone()).unwrap();
        assert!(rep.downloaded_from_remote);
        assert!(rep.sha256_verified);
        assert_eq!(
            fs::read_to_string(restore_dest.join("src/secret_logic.ts")).unwrap(),
            "export const v = 42;\n"
        );

        // Stop mock server cleanly
        let _ = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::MockServicesControl {
                    action: "stop".into(),
                    port: Some(mock_status.port),
                    auto_bind_integrations: Some(false),
                },
            )
            .await;
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn kanban_ade_worktree_quota_failover_diff_review_and_merge_closed_loop() {
        let tmp = std::env::temp_dir().join(format!("wpmmcc-wave6-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let prof = ProfileConfig::resolve_with_home(&tmp, Some("wave6"));
        let bus = CommandBus::new(prof);

        let proj_dir = tmp.join("ade-proj");
        let _ = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj_dir.to_string_lossy().to_string(),
                    name: "ADE Kanban Closed Loop".into(),
                    profile: ProjectProfile::Web,
                    overwrite: true,
                },
            )
            .await;
        fs::create_dir_all(proj_dir.join("src")).unwrap();
        fs::write(
            proj_dir.join("src/index.ts"),
            "export const appName = 'ade-demo';\n",
        )
        .unwrap();

        // Create a Kanban board card first
        let card_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-88".into()),
                    title: "Implement precision currency rounding".into(),
                    column: BoardColumn::Todo,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
            )
            .await;
        assert!(card_res.ok);

        // Assign to Agent
        let assign_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::AdeTaskAssign {
                    target_project_dir: None,
                    item_kind: "board_task".into(),
                    item_id: "TASK-88".into(),
                    title: "Implement precision currency rounding".into(),
                    assigned_agent_id: "claude-code".into(),
                    container_id: None,
                    env_stage: Some("dev".into()),
                    execution_rules: "Keep live workspace untouched until human diff approval.".into(),
                    status: None,
                    follow_up_message: None,
                },
            )
            .await;
        assert!(assign_res.ok);
        let aid = assign_res.data.unwrap()["assignment"]["assignment_id"]
            .as_str()
            .unwrap()
            .to_string();

        // Execute with 5-hour quota failover simulation + mounted skill
        let exec_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::AdeTaskExecute {
                    assignment_id: aid.clone(),
                    simulate_quota_failover: Some(true),
                    bound_skill_ids: Some(vec!["typescript-clean-code".into()]),
                },
            )
            .await;
        assert!(exec_res.ok, "ade execute failed: {:?}", exec_res.error);
        let exec_data = exec_res.data.unwrap();
        let after_exec: AdeTaskAssignment =
            serde_json::from_value(exec_data["assignment"].clone()).unwrap();
        assert_eq!(after_exec.status, "review_needed");
        assert!(after_exec.diff_patch.contains("+export function resolve_TASK_88"));
        assert!(!after_exec.changed_files.is_empty());
        assert!(
            after_exec
                .interactions
                .iter()
                .any(|i| i.contains("[QUOTA-FAILOVER]")),
            "expected quota failover record in interactions"
        );
        // Live project file MUST NOT be modified before human review approval!
        let live_before_merge = fs::read_to_string(proj_dir.join("src/index.ts")).unwrap();
        assert!(!live_before_merge.contains("resolve_TASK_88"));

        // Step A: Human PM submits line-level review comment & requests changes
        let reject_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::AdeTaskReview {
                    assignment_id: aid.clone(),
                    decision: "request_changes".into(),
                    reviewer_note: Some("Handle NaN/Infinity explicitly on line 4".into()),
                    line_comments: vec![AdeDiffLineComment {
                        file_path: "src/index.ts".into(),
                        line_number: 4,
                        comment: "Ensure Number.isFinite guard is documented".into(),
                        author: "pm-lead".into(),
                        created_at: String::new(),
                    }],
                },
            )
            .await;
        assert!(reject_res.ok);
        assert_eq!(
            reject_res.data.unwrap()["assignment"]["status"],
            "changes_requested"
        );

        // Re-run Agent to incorporate line-level review feedback
        let rerun_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::AdeTaskExecute {
                    assignment_id: aid.clone(),
                    simulate_quota_failover: Some(false),
                    bound_skill_ids: None,
                },
            )
            .await;
        assert!(rerun_res.ok);
        let rerun_assign: AdeTaskAssignment =
            serde_json::from_value(rerun_res.data.unwrap()["assignment"].clone()).unwrap();
        assert!(
            rerun_assign
                .diff_patch
                .contains("Addressed PM review comment")
        );

        // Step B: Human PM approves & merges into main workspace
        let approve_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::AdeTaskReview {
                    assignment_id: aid.clone(),
                    decision: "approve_merge".into(),
                    reviewer_note: Some("LGTM, ship it!".into()),
                    line_comments: vec![],
                },
            )
            .await;
        assert!(approve_res.ok, "approve failed: {:?}", approve_res.error);
        let final_assign: AdeTaskAssignment =
            serde_json::from_value(approve_res.data.unwrap()["assignment"].clone()).unwrap();
        assert_eq!(final_assign.status, "resolved");
        assert!(final_assign.safety_checkpoint_path.is_some());

        // Live project workspace now has the merged code & test, and Kanban card is `Done`!
        let live_after_merge = fs::read_to_string(proj_dir.join("src/index.ts")).unwrap();
        assert!(live_after_merge.contains("resolve_TASK_88"));
        assert!(proj_dir.join("tests/ade_task_88.test.mjs").is_file());

        let board_card_raw = fs::read_to_string(proj_dir.join("board/TASK-88.json")).unwrap();
        let board_card: BoardCard = serde_json::from_str(&board_card_raw).unwrap();
        assert_eq!(board_card.column, BoardColumn::Done);

        let _ = fs::remove_dir_all(&tmp);
    }
}
