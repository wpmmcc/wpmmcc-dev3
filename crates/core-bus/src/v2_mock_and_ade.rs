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

use std::collections::{BTreeMap, BTreeSet};
#[cfg(any(test, feature = "mock-suite"))]
use std::collections::HashMap;
use std::fs;
use std::io::Read;
#[cfg(any(test, feature = "mock-suite"))]
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(any(test, feature = "mock-suite"))]
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use wpmmcc_agent_adapters::{
    canonical_agent_id, probe_agent_execution_preflight, resolve_cli_binary_path,
};
use wpmmcc_env_providers::process_mgr::sanitize_child_env;
#[cfg(not(any(test, feature = "mock-suite")))]
use wpmmcc_env_providers::process_mgr::sanitize_local_docker_child_env;
use wpmmcc_env_providers::redact_secrets;

#[cfg(any(test, feature = "mock-suite"))]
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
#[cfg(any(test, feature = "mock-suite"))]
use tokio::sync::oneshot;
use uuid::Uuid;
use walkdir::WalkDir;
#[cfg(any(test, feature = "mock-suite"))]
use wpmmcc_pm_engine::fs_atomic::{AtomicWriteOptions, atomic_write_bytes_with_options};
use wpmmcc_pm_engine::{atomic_write_bytes, atomic_write_json};
#[cfg(any(test, feature = "mock-suite"))]
use wpmmcc_protocol::GlobalIntegrationsSaveInput;
use wpmmcc_protocol::{
    AdeDiffLineComment, AdeTaskAssignment, AgentExtendedConfig, BackupRestoreReport,
    BackupSnapshotRecord, BoardCard, BoardColumn, CommandError, CommandRequest, ErrorCode,
    IntegrationProbeItem, IssueRecord, IssueStatus, ManagedContainerRecord, MockServicesStatus,
    TemplateInstallTask, WpmmccProject,
};

use crate::{CallerContext, CommandBus};

#[cfg(any(test, feature = "mock-suite"))]
pub const MOCK_R2_BUCKET: &str = "wpmmcc-r2-mock";
#[cfg(any(test, feature = "mock-suite"))]
pub const MOCK_R2_AK: &str = "AKIA_MOCK_R2_2026";
#[cfg(any(test, feature = "mock-suite"))]
pub const MOCK_R2_SK: &str = "mock_r2_secret_key_sigv4_verified_2026";

#[cfg(any(test, feature = "mock-suite"))]
pub const MOCK_OSS_BUCKET: &str = "wpmmcc-oss-mock";
#[cfg(any(test, feature = "mock-suite"))]
pub const MOCK_OSS_AK: &str = "LTAI_MOCK_OSS_2026";
#[cfg(any(test, feature = "mock-suite"))]
pub const MOCK_OSS_SK: &str = "mock_oss_secret_key_sigv4_verified_2026";

#[cfg(any(test, feature = "mock-suite"))]
pub const MOCK_CF_ACCOUNT_ID: &str = "mock_cf_acct_wpmmcc";
#[cfg(any(test, feature = "mock-suite"))]
pub const MOCK_CF_TOKEN: &str = "cf_tun_mock_bearer_2026";
#[cfg(any(test, feature = "mock-suite"))]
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
// Embedded Mock Third-Party Server Suite (Strictly gated for test / mock-suite)
// ============================================================================

#[cfg(any(test, feature = "mock-suite"))]
mod embedded_mock_suite {
    use super::*;

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub(super) struct PersistedMockSuiteConfig {
        pub desired_running: bool,
        pub port: u16,
    }

    #[derive(Clone)]
    pub(super) struct MockHttpState {
        pub storage_root: PathBuf,
        pub secrets_by_ak: Arc<Mutex<HashMap<String, String>>>,
    }

    pub(super) struct RunningMockServer {
        pub port: u16,
        pub secrets_by_ak: Arc<Mutex<HashMap<String, String>>>,
        pub shutdown_tx: Option<oneshot::Sender<()>>,
    }

    static MOCK_SERVER_REGISTRY: OnceLock<Mutex<HashMap<String, RunningMockServer>>> =
        OnceLock::new();

    pub(super) fn mock_registry() -> &'static Mutex<HashMap<String, RunningMockServer>> {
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

    pub(super) fn build_mock_suite_router(state: MockHttpState) -> Router {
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

    pub(super) fn count_mock_objects_and_tunnels(storage_root: &Path) -> (usize, usize) {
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
}

#[cfg(any(test, feature = "mock-suite"))]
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

if args.mode in ("stateless_business", "container_ops"):
    import json
    ctx_file = wt / "stateless_input.json"
    ctx = {}
    if ctx_file.is_file():
        ctx = json.loads(ctx_file.read_text(encoding="utf-8"))
    round_no = int(ctx.get("round", 1))
    health_snap = ctx.get("health_snapshot", "unknown")
    health_status = str(ctx.get("health_status", "")).strip().lower()
    scope_kind = ctx.get("scope_kind", "application")
    target_id = ctx.get("target_id", args.item_id)
    skills = ctx.get("mounted_skills", [])
    if health_status == "healthy":
        verdict = "healthy_nominal"
    elif health_status == "unknown":
        verdict = "probe_unknown"
    elif health_status == "unhealthy":
        verdict = "anomaly_alert"
    else:
        verdict = "healthy_nominal" if ("200" in health_snap or "http_ok=true" in health_snap) else "anomaly_alert"
    checkpoint = {
        "protocol": "wpmmcc.ade.stateless_checkpoint.v2",
        "round": round_no,
        "account": acct,
        "scope_kind": scope_kind,
        "target_id": target_id,
        "item_id": args.item_id,
        "title": args.title,
        "observed_health": health_snap,
        "health_status": health_status or ("healthy" if verdict == "healthy_nominal" else "unhealthy"),
        "verdict": verdict,
        "skills_active": skills,
        "recommended_action": "continue_stateless_watch" if verdict == "healthy_nominal" else "trigger_restart_or_oncall_escalation",
        "checked_at": now,
    }
    (wt / f"round_{round_no}_checkpoint.json").write_text(
        json.dumps(checkpoint, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"[mock-agent:{acct}] Stateless {scope_kind} round #{round_no} on {target_id}: verdict={verdict} ({health_snap})")
    sys.exit(0)

if args.mode == "doc_spec":
    docs_dir = wt / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)
    safe_fn = "".join(ch if ch.isalnum() else "_" for ch in args.item_id).lower()
    doc_file = docs_dir / f"ade_{safe_fn}_spec.md"
    rev_note = f"\n## Review Revision\nAddressed: {feedback_summary.splitlines()[-1][:90]}\n" if feedback_summary else ""
    doc_file.write_text(
        f"# Specification & Test Environment Plan: {args.title} ({args.item_id})\n\n"
        f"- Author Agent Account: `{acct}`\n"
        f"- Updated At: `{now}`\n\n"
        "## 1. Architecture & Acceptance Matrix\n"
        "- Verified against frozen baseline spec and test environment container binding.\n"
        f"{rev_note}",
        encoding="utf-8",
    )
    print(f"[mock-agent:{acct}] Authored project specification & test-env plan in {doc_file.name}.")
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

pub fn redact_sensitive_log(raw: &str, extra_secrets: &[String]) -> String {
    let mut out = redact_secrets(raw);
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

fn truncate_redacted_64k(redacted: &str) -> String {
    const MAX_BYTES: usize = 64 * 1024;
    if redacted.len() <= MAX_BYTES {
        return redacted.to_string();
    }
    let mut end = MAX_BYTES;
    while end > 0 && !redacted.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n...[TRUNCATED_AFTER_64KB_REDACTION]", &redacted[..end])
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WorktreeTestOutcome {
    command: Option<String>,
    executed: bool,
    passed: bool,
    exit_code: Option<i32>,
    output: String,
}

fn is_read_only_ade_task(item_kind: &str, mode: &str, rules: &str) -> bool {
    if mode == "deploy_continuation" || item_kind == "deploy_continuation" {
        return false;
    }
    if matches!(mode, "stateless_business" | "container_ops") {
        return true;
    }
    let lower = rules.to_ascii_lowercase();
    let scrubbed = lower
        .replace("read_only: true", "")
        .replace("read_only:true", "")
        .replace("read_only: false", "")
        .replace("read_only:false", "")
        .replace("--read-only", "");
    scrubbed.contains("read_only_mode")
        || scrubbed.contains("mode: read_only")
        || scrubbed.contains("mode: read-only")
        || scrubbed.contains("observation_only")
        || scrubbed.contains("只读模式")
        || scrubbed.contains("without mutating")
        || (item_kind == "doc_spec" && scrubbed.contains("audit only"))
}

fn discover_worktree_test_command(dir: &Path) -> Option<(String, Vec<String>, String)> {
    // 1. Declarative `run.json` target (`smoke_command` or `id == "test"`)
    let run_json_path = dir.join("run.json");
    if run_json_path.is_file()
        && let Ok(raw) = fs::read_to_string(&run_json_path)
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
        && let Some(targets) = val.get("targets").and_then(|v| v.as_array())
    {
        for t in targets {
            if let Some(smoke) = t.get("smoke_command").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                return Some(("sh".into(), vec!["-c".into(), smoke.to_string()], smoke.to_string()));
            }
            if t.get("id").and_then(|v| v.as_str()) == Some("test")
                && let Some(cmd) = t.get("command").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty())
            {
                return Some(("sh".into(), vec!["-c".into(), cmd.to_string()], cmd.to_string()));
            }
        }
    }

    // 2. Node `.test.mjs` regression tests under `tests/`
    let tests_dir = dir.join("tests");
    if tests_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&tests_dir)
    {
        let mut test_files: Vec<String> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("mjs") {
                    p.strip_prefix(dir).ok().map(|r| r.to_string_lossy().to_string())
                } else {
                    None
                }
            })
            .collect();
        test_files.sort();
        if !test_files.is_empty() && resolve_cli_binary_path("node", &dirs::home_dir().unwrap_or_default()).is_some() {
            let mut args = vec!["--test".to_string()];
            args.extend(test_files.clone());
            let label = format!("node --test {}", test_files.join(" "));
            return Some(("node".into(), args, label));
        }
    }

    // 3. `package.json` `scripts.test` when `node_modules` or standalone runner exists
    let pkg_json = dir.join("package.json");
    if pkg_json.is_file()
        && let Ok(raw) = fs::read_to_string(&pkg_json)
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
        && let Some(test_script) = val
            .get("scripts")
            .and_then(|s| s.get("test"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains("no test specified"))
    {
        return Some(("sh".into(), vec!["-c".into(), test_script.to_string()], test_script.to_string()));
    }

    // 4. `Cargo.toml`
    if dir.join("Cargo.toml").is_file() {
        return Some(("cargo".into(), vec!["test".into()], "cargo test".into()));
    }

    // 5. Python `tests/test_*.py`
    if tests_dir.is_dir()
        && fs::read_dir(&tests_dir).ok().is_some_and(|mut it| {
            it.any(|e| {
                e.ok().is_some_and(|ent| {
                    let n = ent.file_name().to_string_lossy().to_string();
                    n.starts_with("test_") && n.ends_with(".py")
                })
            })
        })
    {
        return Some((
            "python3".into(),
            vec!["-m".into(), "unittest".into(), "discover".into(), "-s".into(), "tests".into()],
            "python3 -m unittest discover -s tests".into(),
        ));
    }

    None
}

async fn run_worktree_verification_tests(
    dir: &Path,
    extra_secrets: &[String],
) -> WorktreeTestOutcome {
    let Some((bin, args, label)) = discover_worktree_test_command(dir) else {
        return WorktreeTestOutcome {
            command: None,
            executed: false,
            passed: true,
            exit_code: None,
            output: "未检测到 run.json smoke_command 或标准测试套件，跳过自动化测试".to_string(),
        };
    };

    let mut cmd = tokio::process::Command::new(&bin);
    sanitize_child_env(&mut cmd, &BTreeMap::new());
    cmd.args(&args)
        .current_dir(dir)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let timeout = Duration::from_secs(60);
    match tokio::time::timeout(timeout, cmd.output()).await {
        Ok(Ok(out)) => {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let redacted = truncate_redacted_64k(&redact_sensitive_log(&combined, extra_secrets));
            WorktreeTestOutcome {
                command: Some(label),
                executed: true,
                passed: out.status.success(),
                exit_code: out.status.code(),
                output: redacted.trim().to_string(),
            }
        }
        Ok(Err(e)) => WorktreeTestOutcome {
            command: Some(label),
            executed: true,
            passed: false,
            exit_code: None,
            output: format!("启动测试命令失败: {e}"),
        },
        Err(_) => WorktreeTestOutcome {
            command: Some(label),
            executed: true,
            passed: false,
            exit_code: None,
            output: "Worktree 验证测试执行超时 (60s)".to_string(),
        },
    }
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
    fs::create_dir_all(&info_dir)
        .map_err(|e| io_err(format!("创建 Worktree .git/info 目录失败: {e}")))?;
    atomic_write_bytes(&info_dir.join("exclude"), b".agents/\n")
        .map_err(|e| io_err(format!("写入 Worktree .git/info/exclude 失败: {e}")))?;

    let (ok_add, _, err_add) = run_git(&wt_dir, &["add", "-A"])?;
    if !ok_add {
        return Err(io_err(format!("暂存隔离 Worktree 基线文件失败: {err_add}")));
    }
    let (ok_commit, _, err_commit) = run_git(
        &wt_dir,
        &["commit", "-q", "--allow-empty", "-m", "ade-baseline"],
    )?;
    if !ok_commit {
        return Err(io_err(format!("提交隔离 Worktree 基线失败: {err_commit}")));
    }
    Ok(wt_dir)
}

fn collect_worktree_diff(wt_dir: &Path) -> Result<(Vec<String>, String), CommandError> {
    // Stage intent-to-add (`git add -N .`) so newly created files appear in `git diff` cleanly without committing!
    let _ = run_git(wt_dir, &["add", "-N", "."]);
    let (_, status_out, _) = run_git(wt_dir, &["-c", "core.quotepath=false", "status", "--porcelain"])?;
    let mut changed_files = Vec::new();
    for line in status_out.lines() {
        if line.len() > 3 && line.is_char_boundary(3) {
            let raw_path = line[3..].trim();
            let candidates: Vec<&str> = if let Some((old_p, new_p)) = raw_path.split_once(" -> ") {
                vec![old_p.trim(), new_p.trim()]
            } else {
                vec![raw_path]
            };
            for cand in candidates {
                let f = cand.trim_matches('"').replace('\\', "/");
                if !f.is_empty()
                    && !f.starts_with(".agents/")
                    && !f.contains("..")
                    && !Path::new(&f).is_absolute()
                    && !changed_files.contains(&f)
                {
                    changed_files.push(f);
                }
            }
        }
    }
    changed_files.sort();
    changed_files.dedup();
    let (_, diff_out, _) = run_git(wt_dir, &["diff", "--no-color", "HEAD"])?;
    Ok((changed_files, diff_out))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct AdeReviewLock {
    pub schema_version: u32,
    pub assignment_id: String,
    pub diff_sha256: String,
    pub base_head_sha: String,
    pub pdir_is_git: bool,
    pub changed_files: Vec<String>,
    #[serde(default)]
    pub target_file_hashes: BTreeMap<String, Option<String>>,
    pub recorded_at: String,
}

#[derive(Debug, Clone)]
struct WorktreeDiffSnapshot {
    pub changed_files: Vec<String>,
    pub diff_patch: String,
    pub diff_sha256: String,
    pub base_head_sha: String,
    pub pdir_is_git: bool,
    pub target_file_hashes: BTreeMap<String, Option<String>>,
    pub wt_head_files: BTreeSet<String>,
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn worktree_head_files(wt_dir: &Path) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Ok((true, out, _)) = run_git(
        wt_dir,
        &["-c", "core.quotepath=false", "ls-tree", "-r", "--name-only", "HEAD"],
    ) {
        for line in out.lines() {
            let p = line.trim().replace('\\', "/");
            if !p.is_empty() {
                set.insert(p);
            }
        }
    }
    set
}

fn worktree_head_file_sha256(
    wt_dir: &Path,
    rel: &str,
    head_files: &BTreeSet<String>,
) -> Result<Option<String>, CommandError> {
    if !head_files.contains(rel) {
        return Ok(None);
    }
    let out = Command::new("git")
        .current_dir(wt_dir)
        .args(["show", &format!("HEAD:{rel}")])
        .output()
        .map_err(|e| io_err(format!("读取 Worktree HEAD 基线文件 `{rel}` 失败: {e}")))?;
    if !out.status.success() {
        return Ok(None);
    }
    Ok(Some(sha256_bytes_hex(&out.stdout)))
}

fn pdir_file_sha256(pdir: &Path, rel: &str) -> Result<Option<String>, CommandError> {
    let dst = pdir.join(rel);
    if dst.is_file() {
        let bytes = fs::read(&dst)
            .map_err(|e| io_err(format!("读取主工作区目标文件 `{rel}` 失败: {e}")))?;
        Ok(Some(sha256_bytes_hex(&bytes)))
    } else if !dst.exists() {
        Ok(None)
    } else {
        Ok(Some("NON_REGULAR_FILE".to_string()))
    }
}

fn collect_worktree_diff_snapshot(
    wt_dir: &Path,
    pdir: &Path,
) -> Result<WorktreeDiffSnapshot, CommandError> {
    let (changed_files, diff_patch) = collect_worktree_diff(wt_dir)?;
    let wt_head_files = worktree_head_files(wt_dir);

    let mut diff_hasher = Sha256::new();
    let mut target_hasher = Sha256::new();
    let mut target_file_hashes: BTreeMap<String, Option<String>> = BTreeMap::new();

    for rel in &changed_files {
        let wt_file = wt_dir.join(rel);
        let (op_kind, content_sha256) = if wt_file.is_file() {
            let bytes = fs::read(&wt_file)
                .map_err(|e| io_err(format!("读取 Worktree 文件 `{rel}` 计算摘要失败: {e}")))?;
            let op = if wt_head_files.contains(rel) {
                "modify"
            } else {
                "add"
            };
            (op, sha256_bytes_hex(&bytes))
        } else if !wt_file.exists() {
            ("delete", "DELETED".to_string())
        } else {
            ("other", sha256_bytes_hex(rel.as_bytes()))
        };
        diff_hasher.update(rel.as_bytes());
        diff_hasher.update(b"\0");
        diff_hasher.update(op_kind.as_bytes());
        diff_hasher.update(b"\0");
        diff_hasher.update(content_sha256.as_bytes());
        diff_hasher.update(b"\n");

        let target_h = pdir_file_sha256(pdir, rel)?;
        target_hasher.update(rel.as_bytes());
        target_hasher.update(b"\0");
        target_hasher.update(target_h.as_deref().unwrap_or("ABSENT").as_bytes());
        target_hasher.update(b"\n");
        target_file_hashes.insert(rel.clone(), target_h);
    }

    let diff_sha256 = format!("{:x}", diff_hasher.finalize());
    let target_files_digest = format!("{:x}", target_hasher.finalize());

    let (pdir_is_git, base_head_sha) = if pdir.join(".git").exists() {
        match run_git(pdir, &["rev-parse", "HEAD"]) {
            Ok((true, head, _)) if !head.trim().is_empty() => (true, head.trim().to_string()),
            _ => (false, target_files_digest),
        }
    } else {
        (false, target_files_digest)
    };

    Ok(WorktreeDiffSnapshot {
        changed_files,
        diff_patch,
        diff_sha256,
        base_head_sha,
        pdir_is_git,
        target_file_hashes,
        wt_head_files,
    })
}

fn review_lock_path(wt_dir: &Path) -> PathBuf {
    wt_dir.join(".agents").join("review_lock.json")
}

fn write_ade_review_lock(
    wt_dir: &Path,
    assignment_id: &str,
    snap: &WorktreeDiffSnapshot,
) -> Result<AdeReviewLock, CommandError> {
    let lock = AdeReviewLock {
        schema_version: 1,
        assignment_id: assignment_id.to_string(),
        diff_sha256: snap.diff_sha256.clone(),
        base_head_sha: snap.base_head_sha.clone(),
        pdir_is_git: snap.pdir_is_git,
        changed_files: snap.changed_files.clone(),
        target_file_hashes: snap.target_file_hashes.clone(),
        recorded_at: Utc::now().to_rfc3339(),
    };
    let path = review_lock_path(wt_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| io_err(format!("创建 review_lock 目录失败: {e}")))?;
    }
    atomic_write_json(&path, &lock)
        .map_err(|e| io_err(format!("写入 review_lock.json 失败: {e}")))?;
    Ok(lock)
}

fn read_ade_review_lock(wt_dir: &Path) -> Option<AdeReviewLock> {
    let path = review_lock_path(wt_dir);
    if !path.is_file() {
        return None;
    }
    let raw = fs::read_to_string(&path).ok()?;
    serde_json::from_str::<AdeReviewLock>(&raw).ok()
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

#[cfg(not(any(test, feature = "mock-suite")))]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedSimulationMode {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mock_service_url: Option<String>,
}

#[cfg(not(any(test, feature = "mock-suite")))]
fn parse_port_from_url(url: &str, default_port: u16) -> u16 {
    let trimmed = url.trim();
    let without_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split('/').next().unwrap_or("");
    if let Some((_, port_str)) = authority.rsplit_once(':')
        && let Ok(p) = port_str.parse::<u16>()
        && p > 0
    {
        return p;
    }
    default_port
}

#[cfg(not(any(test, feature = "mock-suite")))]
async fn docker_platform_mock_running() -> bool {
    let mut cmd = tokio::process::Command::new("docker");
    sanitize_local_docker_child_env(&mut cmd, &BTreeMap::new());
    let Ok(out) = cmd
        .args([
            "ps",
            "--filter",
            "name=^/wpmmcc-platform-mock$",
            "--filter",
            "status=running",
            "-q",
        ])
        .output()
        .await
    else {
        return false;
    };
    out.status.success() && !String::from_utf8_lossy(&out.stdout).trim().is_empty()
}

#[cfg(not(any(test, feature = "mock-suite")))]
async fn docker_available_for_mock() -> bool {
    let mut cmd = tokio::process::Command::new("docker");
    sanitize_local_docker_child_env(&mut cmd, &BTreeMap::new());
    cmd.args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .await
        .is_ok_and(|o| o.status.success())
}

impl CommandBus {
    #[cfg(any(test, feature = "mock-suite"))]
    fn mock_registry_key(&self) -> String {
        self.profile.data_dir.to_string_lossy().to_string()
    }

    #[cfg(any(test, feature = "mock-suite"))]
    fn mock_state_file(&self) -> Result<PathBuf, CommandError> {
        let dir = self.profile.data_dir.join("v2-state");
        fs::create_dir_all(&dir).map_err(|e| io_err(format!("创建 v2 状态目录失败: {e}")))?;
        Ok(dir.join("mock-services-state.json"))
    }

    pub(crate) fn v2_store_dir_pub(&self) -> Result<PathBuf, CommandError> {
        self.v2_workspace_store_dir()
    }

    #[cfg(not(any(test, feature = "mock-suite")))]
    fn read_simulation_mode_file(&self) -> PersistedSimulationMode {
        let sim_path = self.profile.data_dir.join("simulation-mode.json");
        let Ok(meta) = fs::symlink_metadata(&sim_path) else {
            return PersistedSimulationMode::default();
        };
        if meta.file_type().is_symlink() {
            return PersistedSimulationMode::default();
        }
        fs::read_to_string(&sim_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<PersistedSimulationMode>(&raw).ok())
            .filter(|p| p.schema_version == 1)
            .unwrap_or_default()
    }

    #[cfg(not(any(test, feature = "mock-suite")))]
    pub async fn ensure_mock_suite_hydrated(&self) -> Result<Option<u16>, CommandError> {
        Ok(None)
    }

    /// Ensure the in-process Mock Third-Party HTTP server is running if `mock-services-state.json`
    /// indicates `desired_running: true` (e.g. after daemon restart or inside a fresh CLI invocation).
    #[cfg(any(test, feature = "mock-suite"))]
    pub async fn ensure_mock_suite_hydrated(&self) -> Result<Option<u16>, CommandError> {
        use embedded_mock_suite::{PersistedMockSuiteConfig, mock_registry};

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

    #[cfg(not(any(test, feature = "mock-suite")))]
    pub async fn control_mock_services(
        &self,
        action: &str,
        requested_port: Option<u16>,
        _auto_bind_integrations: Option<bool>,
    ) -> Result<MockServicesStatus, CommandError> {
        let sim = self.read_simulation_mode_file();
        let default_port = requested_port.filter(|p| *p > 0).unwrap_or(18977);
        let base_url = sim
            .mock_service_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_end_matches('/').to_string())
            .unwrap_or_else(|| format!("http://127.0.0.1:{default_port}"));
        let port = parse_port_from_url(&base_url, default_port);

        let build_status = |running: bool| MockServicesStatus {
            running,
            port,
            r2_endpoint: if running {
                format!("{base_url}/mock-s3/r2")
            } else {
                String::new()
            },
            r2_bucket: String::new(),
            oss_endpoint: if running {
                format!("{base_url}/mock-s3/oss")
            } else {
                String::new()
            },
            oss_bucket: String::new(),
            cf_tunnel_api: if running {
                format!("{base_url}/mock-cf")
            } else {
                String::new()
            },
            git_api_base: if running {
                format!("{base_url}/mock-git")
            } else {
                String::new()
            },
            base_url: base_url.clone(),
            mock_agent_bin: String::new(),
            stored_objects_count: 0,
            registered_tunnels_count: 0,
        };

        let probe_health = async |url: &str| -> bool {
            let Ok(client) = build_http_client() else {
                return false;
            };
            client
                .get(format!("{url}/healthz"))
                .timeout(Duration::from_secs(2))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
        };

        match action.trim() {
            "status" => {
                let reachable = probe_health(&base_url).await || docker_platform_mock_running().await;
                Ok(build_status(reachable))
            }
            "start" => {
                if !sim.enabled {
                    return Err(CommandError {
                        code: ErrorCode::EnvUnavailable,
                        message: "[FEATURE_DISABLED] 发布版未内置 Mock 服务：请先启用 Simulation Mode 后再连接或启动独立容器 wpmmcc-platform-mock".to_string(),
                        hint: "请先通过 simulation_mode.set 开启模拟模式。".to_string(),
                        retryable: false,
                    });
                }
                if probe_health(&base_url).await {
                    return Ok(build_status(true));
                }
                if !docker_available_for_mock().await {
                    return Err(CommandError {
                        code: ErrorCode::EnvUnavailable,
                        message: "本机 Docker 引擎不可用，无法启动独立容器 wpmmcc-platform-mock".to_string(),
                        hint: "请启动本机 Docker，或在 simulation_mode.set 中填写外部 platform-mock-server URL。".to_string(),
                        retryable: true,
                    });
                }
                let mut rm_cmd = tokio::process::Command::new("docker");
                sanitize_local_docker_child_env(&mut rm_cmd, &BTreeMap::new());
                let _ = rm_cmd.args(["rm", "-f", "wpmmcc-platform-mock"]).output().await;

                let image = std::env::var("WPMMCC_PLATFORM_MOCK_IMAGE")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "wpmmcc-platform-mock:latest".to_string());
                let port_map = format!("127.0.0.1:{port}:18977");
                let mut run_cmd = tokio::process::Command::new("docker");
                sanitize_local_docker_child_env(&mut run_cmd, &BTreeMap::new());
                let out = run_cmd
                    .args([
                        "run",
                        "-d",
                        "--name",
                        "wpmmcc-platform-mock",
                        "--add-host=host.docker.internal:host-gateway",
                        "-p",
                        &port_map,
                        &image,
                    ])
                    .output()
                    .await
                    .map_err(|e| CommandError {
                        code: ErrorCode::EnvUnavailable,
                        message: format!("启动 wpmmcc-platform-mock 容器失败: {e}"),
                        hint: "请先构建或拉取 wpmmcc-platform-mock 容器镜像。".to_string(),
                        retryable: true,
                    })?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    return Err(CommandError {
                        code: ErrorCode::EnvUnavailable,
                        message: format!("启动 wpmmcc-platform-mock 容器失败: {stderr}"),
                        hint: "请先构建镜像 (docker build -f deploy/Dockerfile.platform-mock -t wpmmcc-platform-mock:latest .) 或配置外部 mock_service_url。".to_string(),
                        retryable: true,
                    });
                }
                for _ in 0..10 {
                    if probe_health(&base_url).await {
                        return Ok(build_status(true));
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Ok(build_status(docker_platform_mock_running().await))
            }
            "stop" => {
                if !sim.enabled && !docker_platform_mock_running().await {
                    return Err(CommandError {
                        code: ErrorCode::EnvUnavailable,
                        message: "[FEATURE_DISABLED] 模拟模式未启用且无运行中的 wpmmcc-platform-mock 容器".to_string(),
                        hint: "请先开启 Simulation Mode。".to_string(),
                        retryable: false,
                    });
                }
                if docker_available_for_mock().await {
                    let mut rm_cmd = tokio::process::Command::new("docker");
                    sanitize_local_docker_child_env(&mut rm_cmd, &BTreeMap::new());
                    let _ = rm_cmd.args(["rm", "-f", "wpmmcc-platform-mock"]).output().await;
                }
                Ok(build_status(false))
            }
            other => Err(bad_req(format!(
                "不支持的 Mock 控制指令 `{other}`（支持 start / stop / status）"
            ))),
        }
    }

    #[cfg(any(test, feature = "mock-suite"))]
    pub async fn control_mock_services(
        &self,
        action: &str,
        requested_port: Option<u16>,
        auto_bind_integrations: Option<bool>,
    ) -> Result<MockServicesStatus, CommandError> {
        use embedded_mock_suite::{
            MockHttpState, PersistedMockSuiteConfig, RunningMockServer, build_mock_suite_router,
            count_mock_objects_and_tunnels, mock_registry,
        };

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
                        auto_handoff_deploy_failure: None,
                        default_handoff_agent_id: None,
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
        #[cfg(any(test, feature = "mock-suite"))]
        {
            let key = self.mock_registry_key();
            let reg = embedded_mock_suite::mock_registry()
                .lock()
                .expect("mock reg lock");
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
        match self
            .handle_backup_restore_inner(project_dir, backup_id, target_dir, prefer_remote_download)
            .await
        {
            Ok(report) => Ok(report),
            Err(err) => {
                let _ = self.record_fade_operational_task(
                    "backup_anomaly",
                    "restore",
                    &format!("备份恢复失败 ({})", backup_id.trim()),
                    backup_id.trim(),
                    "failed",
                    0,
                    Some(crate::error_code_str(err.code)),
                    Some(&err.message),
                    None,
                );
                Err(err)
            }
        }
    }

    async fn handle_backup_restore_inner(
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
    // Wave 6 + R11/R12: Real External Agent Worktree Execution, Failover & Diff Review
    // ========================================================================

    fn merge_private_no_proxy(existing_upper: Option<&str>, existing_lower: Option<&str>) -> String {
        const PRIVATE_NO_PROXY_ENTRIES: &[&str] = &[
            "127.0.0.1",
            "localhost",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
        ];
        let mut merged: Vec<String> = Vec::new();
        for raw in [existing_upper, existing_lower].into_iter().flatten() {
            for part in raw.split(',') {
                let item = part.trim();
                if !item.is_empty() && !merged.iter().any(|x| x.eq_ignore_ascii_case(item)) {
                    merged.push(item.to_string());
                }
            }
        }
        for req in PRIVATE_NO_PROXY_ENTRIES {
            if !merged.iter().any(|x| x.eq_ignore_ascii_case(req)) {
                merged.push((*req).to_string());
            }
        }
        merged.join(",")
    }

    fn apply_private_no_proxy(cmd: &mut tokio::process::Command) {
        let upper = std::env::var("NO_PROXY").ok();
        let lower = std::env::var("no_proxy").ok();
        let merged = Self::merge_private_no_proxy(upper.as_deref(), lower.as_deref());
        cmd.env("NO_PROXY", &merged).env("no_proxy", &merged);
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_agent_with_quota_failover(
        &self,
        agent_id: &str,
        accounts: &[String],
        worktree: &Path,
        mode: &str,
        item_id: &str,
        title: &str,
        task_doc_path: &str,
        execution_rules: &str,
        extra_secrets: &[String],
    ) -> Result<(String, Vec<String>), CommandError> {
        let candidate_accounts: Vec<String> = if accounts.is_empty() {
            vec!["default-primary".to_string()]
        } else {
            accounts.to_vec()
        };

        // R12: `wpmmcc-mock-agent` is strictly gated under `cfg(any(test, feature = "mock-suite"))` ONLY and NEVER allowed in formal builds!
        #[cfg(any(test, feature = "mock-suite"))]
        if agent_id == "wpmmcc-mock-agent" {
            if !cfg!(test) {
                return Err(CommandError {
                    code: ErrorCode::EnvUnavailable,
                    message: "[BLOCKED] 正式路径禁止使用 wpmmcc-mock-agent 模拟执行器".to_string(),
                    hint: "请指派本机已安装的真实外部 Agent CLI（例如 antigravity）。".to_string(),
                    retryable: false,
                });
            }
            let mock_bin = materialize_mock_headless_agent_bin(&self.profile.data_dir)?;
            let mut logs = Vec::new();
            let mut chosen_account = String::new();
            let mut succeeded = false;

            for (idx, acct) in candidate_accounts.iter().enumerate() {
                let mut cmd = if cfg!(windows) {
                    let mut c = tokio::process::Command::new("python");
                    c.arg(&mock_bin);
                    c
                } else {
                    tokio::process::Command::new(&mock_bin)
                };
                sanitize_child_env(&mut cmd, &BTreeMap::new());
                cmd.arg("--worktree")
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
                    .kill_on_drop(true)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                let out = cmd
                    .output()
                    .await
                    .map_err(|e| io_err(format!("启动 Mock Test Agent `{agent_id}` 失败: {e}")))?;

                let stdout_clean = truncate_redacted_64k(&redact_sensitive_log(
                    &String::from_utf8_lossy(&out.stdout),
                    extra_secrets,
                ));
                let stderr_clean = truncate_redacted_64k(&redact_sensitive_log(
                    &String::from_utf8_lossy(&out.stderr),
                    extra_secrets,
                ));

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
                    "Mock Test Agent `{agent_id}` (账号 `{acct}`) 执行失败: {}",
                    if stderr_clean.trim().is_empty() {
                        stdout_clean
                    } else {
                        stderr_clean
                    }
                )));
            }

            if !succeeded {
                return Err(io_err("所有配置的测试 Agent 账号均已耗尽配额或执行失败"));
            }
            return Ok((chosen_account, logs));
        }
        #[cfg(not(any(test, feature = "mock-suite")))]
        let _ = (&candidate_accounts, task_doc_path);

        // Real external Agent preflight & fail-closed gate (R11 / R12)
        let canonical_agent = canonical_agent_id(agent_id);
        let home_dir = dirs::home_dir().unwrap_or_else(|| self.profile.data_dir.clone());
        let adapters_override = self.profile.resolve_registry_asset("agent-adapters.json");
        let override_opt = adapters_override
            .is_file()
            .then_some(adapters_override.as_path());
        let preflight = probe_agent_execution_preflight(canonical_agent, &home_dir, override_opt);
        if !preflight.task_execution_supported {
            let reason = preflight
                .blocked_reason
                .unwrap_or_else(|| format!("外部 Agent `{agent_id}` 不支持非交互无头执行"));
            return Err(CommandError {
                code: ErrorCode::EnvUnavailable,
                message: format!("[BLOCKED] 外部 Agent `{agent_id}` 执行受阻: {reason}"),
                hint: "请安装并登录认证受支持的真实外部 Agent CLI（绝不静默回退到模拟执行）。".to_string(),
                retryable: false,
            });
        }
        let bin_path = preflight
            .cli_path
            .as_deref()
            .map(PathBuf::from)
            .ok_or_else(|| CommandError {
                code: ErrorCode::EnvUnavailable,
                message: format!("[BLOCKED] 未解析到外部 Agent `{agent_id}` 可执行文件路径"),
                hint: "请检查 PATH 后重试。".to_string(),
                retryable: false,
            })?;

        let canonical_wt = fs::canonicalize(worktree).unwrap_or_else(|_| worktree.to_path_buf());
        let read_only = is_read_only_ade_task(item_id, mode, execution_rules);
        let wt_agents = canonical_wt.join(".agents");
        fs::create_dir_all(&wt_agents)
            .map_err(|e| io_err(format!("创建 Worktree .agents 目录失败: {e}")))?;

        let task_prompt_raw = fs::read_to_string(wt_agents.join("TASK_PROMPT.md")).unwrap_or_default();
        let review_fb_raw = fs::read_to_string(wt_agents.join("REVIEW_FEEDBACK.md")).unwrap_or_default();
        let stateless_raw = if matches!(mode, "stateless_business" | "container_ops") {
            fs::read_to_string(canonical_wt.join("stateless_input.json")).unwrap_or_default()
        } else {
            String::new()
        };

        let mode_instruction = match mode {
            "stateless_business" | "container_ops" => {
                "Read-only observation task: inspect stateless_input.json and summarize health/status concisely without modifying source files."
            }
            "doc_spec" => {
                "Author or update the specification markdown under docs/ inside the isolated worktree. Do not run destructive commands."
            }
            "install" => {
                "Synthesize a non-privileged compose.synthesized.yaml inside the working directory based on the requirements."
            }
            "deploy_continuation" => {
                "Author or repair docker-compose.yml (hardened with security_opt: [no-new-privileges:true], cap_drop: [ALL], read_only: true), Dockerfile, and run.json strictly inside this writable isolated worktree directory, then submit via deploy_recipe_submit."
            }
            _ if read_only => {
                "Read-only task: analyze the workspace and print your findings to stdout without modifying repository files."
            }
            _ => {
                "Implement the requested changes strictly inside the isolated worktree directory using local file edits, address any REVIEW_FEEDBACK.md comments, and do not wait on external MCP servers."
            }
        };

        let mut prompt_text = format!(
            "Working directory (isolated worktree): {}\nTask ID: {} — {}\nMode: {}\nInstruction: {}\n\n{}\n",
            canonical_wt.display(),
            item_id,
            title,
            mode,
            mode_instruction,
            task_prompt_raw.trim(),
        );
        if !review_fb_raw.trim().is_empty() {
            prompt_text.push_str("\n## Reviewer Feedback to Address\n");
            prompt_text.push_str(review_fb_raw.trim());
            prompt_text.push('\n');
        }
        if !stateless_raw.trim().is_empty() {
            prompt_text.push_str("\n## Stateless Context\n");
            prompt_text.push_str(stateless_raw.trim());
            prompt_text.push('\n');
        }
        let exec_prompt_file = wt_agents.join("EXEC_PROMPT.md");
        atomic_write_bytes(&exec_prompt_file, prompt_text.as_bytes())
            .map_err(|e| io_err(format!("写入 EXEC_PROMPT.md 失败: {e}")))?;

        let timeout_secs: u64 = std::env::var("WPMMCC_ADE_AGENT_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(150)
            .clamp(10, 600);
        let model_override = std::env::var("WPMMCC_ADE_MODEL_OVERRIDE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let mut logs = Vec::new();
        let mut chosen_account = String::new();
        let mut succeeded = false;

        for (idx, acct) in candidate_accounts.iter().enumerate() {
            let mut cmd = build_agent_command(&bin_path);
            sanitize_child_env(&mut cmd, &BTreeMap::new());
            Self::apply_private_no_proxy(&mut cmd);
            cmd.current_dir(&canonical_wt)
                .env("HOME", &home_dir)
                .env("NO_COLOR", "1")
                .kill_on_drop(true)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            match canonical_agent {
                "antigravity" => {
                    let agy_mode = if read_only { "plan" } else { "auto" };
                    cmd.arg("--no-server")
                        .arg("--disable-slash-commands")
                        .arg("--mode")
                        .arg(agy_mode);
                    if !read_only {
                        cmd.arg("--dangerously-skip-permissions");
                    }
                    cmd.arg("--add-dir")
                        .arg(canonical_wt.as_os_str())
                        .arg("-p")
                        .arg(&prompt_text)
                        .arg("--output-format")
                        .arg("text")
                        .arg("--print-timeout")
                        .arg(format!("{timeout_secs}s"));
                }
                "factory-droid" => {
                    let auto_lvl = if read_only { "low" } else { "medium" };
                    cmd.arg("exec")
                        .arg("--auto")
                        .arg(auto_lvl)
                        .arg("--trust-folder");
                    if let Some(ref model) = model_override {
                        cmd.arg("--model").arg(model);
                    }
                    cmd.arg("--cwd")
                        .arg(canonical_wt.as_os_str())
                        .arg("-f")
                        .arg(exec_prompt_file.as_os_str());
                }
                "grok" => {
                    cmd.arg("-p")
                        .arg("--output-format")
                        .arg("plain");
                    if !read_only {
                        cmd.arg("--always-approve");
                    }
                    cmd.arg("--cwd")
                        .arg(canonical_wt.as_os_str())
                        .arg("--prompt-file")
                        .arg(exec_prompt_file.as_os_str());
                }
                "claude-code" => {
                    cmd.arg("-p")
                        .arg(&prompt_text)
                        .arg("--output-format")
                        .arg("text")
                        .arg("--permission-mode")
                        .arg(if read_only { "plan" } else { "acceptEdits" })
                        .arg("--add-dir")
                        .arg(canonical_wt.as_os_str());
                    if let Some(ref model) = model_override {
                        cmd.arg("--model").arg(model);
                    }
                }
                "codex" => {
                    cmd.arg("exec")
                        .arg("-s")
                        .arg(if read_only { "read-only" } else { "workspace-write" })
                        .arg("--skip-git-repo-check");
                    if !read_only {
                        cmd.arg("--trust");
                    }
                    if let Some(ref model) = model_override {
                        cmd.arg("-m").arg(model);
                    }
                    cmd.arg("-C").arg(canonical_wt.as_os_str()).arg(&prompt_text);
                }
                "opencode" => {
                    cmd.arg("run");
                    if !read_only {
                        cmd.arg("--auto");
                    }
                    cmd.arg("--dir").arg(canonical_wt.as_os_str());
                    if let Some(ref model) = model_override {
                        cmd.arg("-m").arg(model);
                    }
                    cmd.arg(&prompt_text);
                }
                "cursor" => {
                    cmd.arg("-p")
                        .arg("--output-format")
                        .arg("plain");
                    if !read_only {
                        cmd.arg("--always-approve");
                    }
                    cmd.arg("--workspace")
                        .arg(canonical_wt.as_os_str())
                        .arg("--prompt-file")
                        .arg(exec_prompt_file.as_os_str());
                }
                "gemini-cli" => {
                    cmd.arg("-p").arg(&prompt_text);
                    if !read_only {
                        cmd.arg("--yolo");
                    }
                    if let Some(ref model) = model_override {
                        cmd.arg("-m").arg(model);
                    }
                }
                other => {
                    return Err(CommandError {
                        code: ErrorCode::EnvUnavailable,
                        message: format!("[BLOCKED] 外部 Agent `{other}` 暂不支持非交互执行参数映射"),
                        hint: "请使用已适配的真实 Agent CLI。".to_string(),
                        retryable: false,
                    });
                }
            }

            let out = tokio::time::timeout(Duration::from_secs(timeout_secs + 5), cmd.output())
                .await
                .map_err(|_| {
                    io_err(format!(
                        "外部 Agent `{agent_id}` 执行超时 (>{timeout_secs}s)"
                    ))
                })?
                .map_err(|e| io_err(format!("启动外部 Agent `{agent_id}` 失败: {e}")))?;

            let stdout_clean = truncate_redacted_64k(&redact_sensitive_log(
                &String::from_utf8_lossy(&out.stdout),
                extra_secrets,
            ));
            let stderr_clean = truncate_redacted_64k(&redact_sensitive_log(
                &String::from_utf8_lossy(&out.stderr),
                extra_secrets,
            ));

            if out.status.success() {
                logs.push(format!(
                    "[REAL-AGENT:{agent_id}] binary={} account={acct} exit=0",
                    bin_path.display()
                ));
                for l in stdout_clean.lines().filter(|s| !s.trim().is_empty()) {
                    logs.push(l.trim().to_string());
                }
                chosen_account = acct.clone();
                succeeded = true;
                break;
            }

            let lower_err = stderr_clean.to_lowercase();
            let is_quota_err = out.status.code() == Some(42)
                || lower_err.contains("429")
                || lower_err.contains("rate_limit")
                || lower_err.contains("quota");
            if is_quota_err && idx + 1 < candidate_accounts.len() {
                let next_acct = &candidate_accounts[idx + 1];
                logs.push(format!(
                    "[QUOTA-FAILOVER] 账号 `{acct}` 触发额度上限 ({})，切换至 `{next_acct}`",
                    stderr_clean.lines().next().unwrap_or("HTTP 429")
                ));
                continue;
            }

            return Err(CommandError {
                code: ErrorCode::EnvUnavailable,
                message: format!(
                    "外部 Agent `{agent_id}` (账号 `{acct}`, exit={:?}) 执行失败: {}",
                    out.status.code(),
                    if stderr_clean.trim().is_empty() {
                        stdout_clean
                    } else {
                        stderr_clean
                    }
                ),
                hint: "请检查外部 Agent 认证状态、配额或提示词后重试。".to_string(),
                retryable: true,
            });
        }

        if !succeeded {
            return Err(io_err("所有配置的外部 Agent 账号均已耗尽配额或执行失败"));
        }
        Ok((chosen_account, logs))
    }

    pub async fn handle_ade_task_execute(
        &self,
        assignment_id: &str,
        simulate_quota_failover: bool,
        bound_skill_ids: Option<&[String]>,
    ) -> Result<Value, CommandError> {
        Box::pin(self.handle_ade_task_execute_inner(
            assignment_id,
            simulate_quota_failover,
            bound_skill_ids,
        ))
        .await
    }

    async fn handle_ade_task_execute_inner(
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

        let is_deploy_continuation = assignments[idx].item_kind == "deploy_continuation"
            || assignments[idx].task_category.as_deref() == Some("deploy_continuation")
            || assignments[idx].continuation_ticket.is_some();

        if is_deploy_continuation {
            let agent_id = assignments[idx].assigned_agent_id.clone();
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

            let raw_wt = assignments[idx]
                .worktree_path
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| {
                    store_dir
                        .join("worktrees")
                        .join(&assignments[idx].item_id)
                        .to_string_lossy()
                        .into_owned()
                });
            let env_ctrl_proj = if assignments[idx]
                .continuation_ticket
                .as_ref()
                .is_some_and(|tk| tk.stuck_step == "env_control_up")
            {
                Some(assignments[idx].project_dir.as_str())
            } else {
                None
            };
            let wt_dir = self.confine_sandbox_worktree_path(
                &raw_wt,
                &store_dir,
                Some(assignments[idx].project_dir.as_str()),
                env_ctrl_proj,
            )?;
            fs::create_dir_all(wt_dir.join(".agents").join("skills"))
                .map_err(|e| io_err(format!("创建部署续接可写工作区失败: {e}")))?;

            let ws_reg = self.load_fade_registry()?;
            let active_ws = ws_reg
                .workspaces
                .iter()
                .find(|w| w.workspace_id == ws_reg.active_workspace_id);
            let mounted_root = if active_ws
                .is_some_and(|w| w.workspace_type == wpmmcc_protocol::FadeWorkspaceType::Organization)
            {
                store_dir.join("mounted-skills")
            } else {
                self.membership_plugins_dir().join("mounted-skills")
            };
            for sk in &skills_to_mount {
                let safe_sk: String = sk
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
                if safe_sk.is_empty() {
                    continue;
                }
                let src_sk = mounted_root.join(&agent_id).join(&safe_sk).join("SKILL.md");
                let dst_sk = wt_dir
                    .join(".agents")
                    .join("skills")
                    .join(&safe_sk)
                    .join("SKILL.md");
                if let Some(p) = dst_sk.parent() {
                    let _ = fs::create_dir_all(p);
                }
                let content = if src_sk.is_file() {
                    fs::read(&src_sk).unwrap_or_default()
                } else {
                    format!(
                        "---\nname: {safe_sk}\n---\n# Governed Skill `{safe_sk}`\nActive for deploy continuation `{}`.\n",
                        assignments[idx].assignment_id
                    )
                    .into_bytes()
                };
                let _ = atomic_write_bytes(&dst_sk, &content);
            }
            let src_mcp = mounted_root.join(&agent_id).join("mcp_servers.json");
            if src_mcp.is_file()
                && let Ok(mcp_bytes) = fs::read(&src_mcp)
            {
                let _ = atomic_write_bytes(&wt_dir.join(".agents").join("mcp_servers.json"), &mcp_bytes);
            }

            let ticket_summary = assignments[idx]
                .continuation_ticket
                .as_ref()
                .map(|tk| {
                    format!(
                        "- Repo: `{}`\n- Target Host: `{}`\n- Stuck Step: `{}`\n- Acceptance Criteria:\n  - {}\n\n### Redacted Failure Log\n```\n{}\n```\n",
                        tk.repo_url,
                        tk.target_host_id,
                        tk.stuck_step,
                        tk.acceptance_criteria.join("\n  - "),
                        tk.redacted_log_summary
                    )
                })
                .unwrap_or_default();
            let prompt_md = format!(
                "# Deploy Continuation Writable Execution Context\n- Assignment: `{}`\n- Item: `{}` — {}\n- Writable Worktree: `{}`\n- Rules: {}\n\n{}\n",
                assignments[idx].assignment_id,
                assignments[idx].item_id,
                assignments[idx].title,
                wt_dir.display(),
                assignments[idx].execution_rules,
                ticket_summary,
            );
            atomic_write_bytes(&wt_dir.join(".agents").join("TASK_PROMPT.md"), prompt_md.as_bytes())
                .map_err(|e| io_err(format!("写入 deploy_continuation TASK_PROMPT.md 失败: {e}")))?;

            let mut accounts: Vec<String> = agent_cfg
                .map(|c| c.quota_failover_accounts.clone())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| vec![format!("{agent_id}-primary"), format!("{agent_id}-backup-02")]);
            if simulate_quota_failover && cfg!(test) {
                accounts.insert(0, format!("{agent_id}-acct1-5h-quota-exhausted"));
            }

            let int_store = self.load_integrations_store_pub(&integrations_file)?;
            let extra_secrets = vec![
                int_store.oss_secret_key,
                int_store.r2_secret_key,
                int_store.cf_tunnel_token,
            ];
            let item_id = assignments[idx].item_id.clone();
            let title = assignments[idx].title.clone();
            let rules_copy = assignments[idx].execution_rules.clone();
            let next_round = assignments[idx].followup_rounds + 1;

            let (account_used, run_logs) = Box::pin(self.run_agent_with_quota_failover(
                &agent_id,
                &accounts,
                &wt_dir,
                "deploy_continuation",
                &item_id,
                &title,
                &assignments[idx].task_doc_path,
                &rules_copy,
                &extra_secrets,
            ))
            .await?;

            let now = Utc::now().to_rfc3339();
            assignments[idx].followup_rounds = next_round;
            assignments[idx].active_account_used = Some(account_used.clone());
            assignments[idx].bound_skills = skills_to_mount;
            assignments[idx].last_run_logs = run_logs.clone();
            assignments[idx].worktree_path = Some(wt_dir.to_string_lossy().into_owned());
            assignments[idx].status = "running".to_string();
            assignments[idx].interactions.push(format!(
                "[{now}] [Round #{next_round}] 可写部署续接 Agent `{agent_id}` (`{account_used}`) 已在 `{}` 完成配方生成与测试",
                wt_dir.display()
            ));
            for l in &run_logs {
                if l.contains("[QUOTA-FAILOVER]") {
                    assignments[idx].interactions.push(format!("[{now}] {l}"));
                }
            }
            assignments[idx].updated_at = now;
            if let Ok(ftid) = self.upsert_linked_fade_task_from_ade(&assignments[idx]) {
                assignments[idx].linked_fade_task_id = Some(ftid);
            }
            let updated = assignments[idx].clone();
            self.rewrite_ade_task_markdown(&updated)?;
            atomic_write_json(&ade_tasks_file, &assignments)
                .map_err(|e| io_err(format!("保存可写部署续接 ADE 结果失败: {e}")))?;

            return Ok(json!({
                "assignment": updated,
                "account_used": account_used,
                "round": next_round,
                "read_only": false,
                "worktree_path": wt_dir.to_string_lossy(),
                "logs": run_logs,
            }));
        }

        let is_stateless_or_runtime = assignments[idx].scope_kind != "project"
            || assignments[idx].lifecycle_mode == "stateless_followup"
            || assignments[idx].lifecycle_mode == "one_shot_ops";

        if is_stateless_or_runtime {
            let agent_id = assignments[idx].assigned_agent_id.clone();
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

            // Resolve workspace & strictly bind target deployment/container BEFORE executing any probe (F04).
            let ws_reg = self.load_fade_registry()?;
            let mut health_snapshot = "unknown".to_string();
            let mut probe_evidence = crate::fade_runtime::DeploymentHealthProbeEvidence {
                health_status: "unknown".to_string(),
                probe_location: "unprobed".to_string(),
                probe_reachable: false,
                host_id: "unknown".to_string(),
                deployment_id: assignments[idx].deployment_id.clone(),
                observed_at: Utc::now().to_rfc3339(),
                detail: "no_probe_executed".to_string(),
                channel: "none".to_string(),
            };
            let mut resolved_app_id_for_ctx: Option<String> = None;

            if assignments[idx].scope_kind == "application" {
                let part = self.load_workspace_partition(&ws_reg.active_workspace_id)?;
                let aid = assignments[idx]
                    .app_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        assignments[idx]
                            .target_id
                            .strip_prefix("app:")
                            .and_then(|s| s.split(":dep:").next())
                            .unwrap_or(assignments[idx].target_id.as_str())
                            .to_string()
                    });
                resolved_app_id_for_ctx = Some(aid.clone());

                let app_deployments: Vec<&wpmmcc_protocol::FadeDeployment> = part
                    .deployments
                    .iter()
                    .filter(|d| d.app_id == aid)
                    .collect();
                let req_dep_id = assignments[idx]
                    .deployment_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());

                let dep = if let Some(did) = req_dep_id {
                    // STRICT match: deployment_id AND app_id must both match (NO `|| d.app_id == aid` fallback!)
                    app_deployments
                        .iter()
                        .copied()
                        .find(|d| d.deployment_id == did && d.app_id == aid)
                        .ok_or_else(|| CommandError {
                            code: ErrorCode::InvalidParams,
                            message: format!(
                                "DEPLOYMENT_NOT_FOUND: 工作空间 `{}` 应用 `{aid}` 不存在部署实例 `{did}`",
                                ws_reg.active_workspace_id
                            ),
                            hint: "请核对 deployment_id 是否属于目标应用且处于已部署状态。"
                                .to_string(),
                            retryable: false,
                        })?
                } else if app_deployments.len() == 1 {
                    app_deployments[0]
                } else if app_deployments.len() > 1 {
                    let choices: Vec<Value> = app_deployments
                        .iter()
                        .map(|d| {
                            json!({
                                "deployment_id": d.deployment_id,
                                "host_id": d.target_host_id,
                                "env_tier": self.infer_deployment_env_tier(d),
                                "host_port": d.host_port,
                            })
                        })
                        .collect();
                    return Err(CommandError {
                        code: ErrorCode::InvalidParams,
                        message: format!(
                            "AMBIGUOUS_DEPLOYMENT: 应用 `{aid}` 存在 {} 个部署实例，必须指定 deployment_id; choices={}",
                            app_deployments.len(),
                            serde_json::to_string(&choices).unwrap_or_else(|_| "[]".into())
                        ),
                        hint: "请从可用部署列表中明确选择一个 deployment_id 再执行巡检。"
                            .to_string(),
                        retryable: false,
                    });
                } else {
                    return Err(CommandError {
                        code: ErrorCode::InvalidParams,
                        message: format!(
                            "DEPLOYMENT_NOT_FOUND: 应用 `{aid}` 在工作空间 `{}` 中尚无部署实例",
                            ws_reg.active_workspace_id
                        ),
                        hint: "请先完成应用部署后再执行应用级巡检。".to_string(),
                        retryable: false,
                    });
                };

                assignments[idx].deployment_id = Some(dep.deployment_id.clone());
                if assignments[idx]
                    .env_stage
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none()
                {
                    assignments[idx].env_stage = Some(self.infer_deployment_env_tier(dep));
                }

                probe_evidence = Box::pin(self.probe_target_health_authorized(
                    &dep.target_host_id,
                    Some(&dep.driver_kind),
                    dep.host_port,
                    Some(&dep.deployment_id),
                    dep.container_id.as_deref(),
                ))
                .await;
                health_snapshot = format!(
                    "app={} dep={} host={} port={} runtime={} health_status={} probe_location={} probe_reachable={} ({})",
                    aid,
                    dep.deployment_id,
                    probe_evidence.host_id,
                    dep.host_port,
                    dep.runtime_state,
                    probe_evidence.health_status,
                    probe_evidence.probe_location,
                    probe_evidence.probe_reachable,
                    probe_evidence.detail
                );
            } else if assignments[idx].scope_kind == "container" {
                let containers_file = store_dir.join("containers.json");
                let ctrs: Vec<ManagedContainerRecord> = if containers_file.is_file() {
                    serde_json::from_str(&fs::read_to_string(&containers_file).unwrap_or_default())
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                let cid_lookup = assignments[idx]
                    .container_id
                    .as_deref()
                    .unwrap_or(assignments[idx].target_id.as_str());
                if let Some(c) = ctrs.iter().find(|c| c.container_id == cid_lookup) {
                    let host_for_ctr = if c.target_kind.trim() == "local" {
                        "local"
                    } else {
                        c.server_id
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("remote_unknown")
                    };
                    probe_evidence = Box::pin(self.probe_target_health_authorized(
                        host_for_ctr,
                        Some(&c.target_kind),
                        c.host_port,
                        c.deployment_id.as_deref(),
                        Some(&c.container_id),
                    ))
                    .await;
                    health_snapshot = format!(
                        "container={} host={} binding={} status={} port={} health_status={} probe_location={} probe_reachable={} ({})",
                        c.container_id,
                        probe_evidence.host_id,
                        c.binding_kind,
                        c.status,
                        c.host_port,
                        probe_evidence.health_status,
                        probe_evidence.probe_location,
                        probe_evidence.probe_reachable,
                        probe_evidence.detail
                    );
                } else {
                    probe_evidence = crate::fade_runtime::DeploymentHealthProbeEvidence {
                        health_status: "unknown".to_string(),
                        probe_location: format!("container:{cid_lookup}"),
                        probe_reachable: false,
                        host_id: "unknown".to_string(),
                        deployment_id: assignments[idx].deployment_id.clone(),
                        observed_at: Utc::now().to_rfc3339(),
                        detail: format!("container={cid_lookup} not_found"),
                        channel: "none".to_string(),
                    };
                    health_snapshot = format!("container={cid_lookup} not_found");
                }
            }

            // Ephemeral / stateless execution context directory (deployment-isolated for applications!)
            let ctx_dir = if let (Some(aid), Some(did)) = (
                resolved_app_id_for_ctx.as_deref(),
                assignments[idx].deployment_id.as_deref(),
            ) {
                store_dir
                    .join("ade-stateless-contexts")
                    .join("applications")
                    .join(aid)
                    .join(did)
                    .join(&assignments[idx].assignment_id)
            } else {
                store_dir
                    .join("ade-stateless-contexts")
                    .join(&assignments[idx].assignment_id)
            };
            fs::create_dir_all(ctx_dir.join(".agents").join("skills"))
                .map_err(|e| io_err(format!("创建无状态任务执行上下文目录失败: {e}")))?;

            // Copy real mounted skills & MCP config for this agent into the stateless runtime context
            let active_ws = ws_reg
                .workspaces
                .iter()
                .find(|w| w.workspace_id == ws_reg.active_workspace_id);
            let mounted_root = if active_ws
                .is_some_and(|w| w.workspace_type == wpmmcc_protocol::FadeWorkspaceType::Organization)
            {
                store_dir.join("mounted-skills")
            } else {
                self.membership_plugins_dir().join("mounted-skills")
            };
            for sk in &skills_to_mount {
                let safe_sk: String = sk
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
                if safe_sk.is_empty() {
                    continue;
                }
                let src_sk = mounted_root.join(&agent_id).join(&safe_sk).join("SKILL.md");
                let dst_sk = ctx_dir
                    .join(".agents")
                    .join("skills")
                    .join(&safe_sk)
                    .join("SKILL.md");
                if let Some(p) = dst_sk.parent() {
                    let _ = fs::create_dir_all(p);
                }
                let content = if src_sk.is_file() {
                    fs::read(&src_sk).unwrap_or_default()
                } else {
                    format!(
                        "---\nname: {safe_sk}\n---\n# Governed Skill `{safe_sk}`\nActive for stateless ADE task `{}`.\n",
                        assignments[idx].assignment_id
                    )
                    .into_bytes()
                };
                let _ = atomic_write_bytes(&dst_sk, &content);
            }
            let src_mcp = mounted_root.join(&agent_id).join("mcp_servers.json");
            if src_mcp.is_file()
                && let Ok(mcp_bytes) = fs::read(&src_mcp)
            {
                let _ = atomic_write_bytes(&ctx_dir.join(".agents").join("mcp_servers.json"), &mcp_bytes);
            }

            let next_round = assignments[idx].followup_rounds.saturating_add(1);
            atomic_write_json(
                &ctx_dir.join("stateless_input.json"),
                &json!({
                    "assignment_id": assignments[idx].assignment_id,
                    "scope_kind": assignments[idx].scope_kind,
                    "target_id": assignments[idx].target_id,
                    "deployment_id": probe_evidence.deployment_id,
                    "host_id": probe_evidence.host_id,
                    "lifecycle_mode": assignments[idx].lifecycle_mode,
                    "round": next_round,
                    "health_snapshot": health_snapshot,
                    "health_status": probe_evidence.health_status,
                    "probe_location": probe_evidence.probe_location,
                    "probe_reachable": probe_evidence.probe_reachable,
                    "probe_channel": probe_evidence.channel,
                    "probe_detail": probe_evidence.detail,
                    "observed_at": probe_evidence.observed_at,
                    "execution_rules": assignments[idx].execution_rules,
                    "recent_interactions": assignments[idx].interactions,
                    "mounted_skills": skills_to_mount,
                }),
            )
            .map_err(|e| io_err(format!("写入无状态执行上下文失败: {e}")))?;

            let mut accounts: Vec<String> = agent_cfg
                .map(|c| c.quota_failover_accounts.clone())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| vec![format!("{agent_id}-primary"), format!("{agent_id}-backup-02")]);
            if simulate_quota_failover && cfg!(test) {
                accounts.insert(0, format!("{agent_id}-acct1-5h-quota-exhausted"));
            }

            let int_store = self.load_integrations_store_pub(&integrations_file)?;
            let extra_secrets = vec![
                int_store.oss_secret_key,
                int_store.r2_secret_key,
                int_store.cf_tunnel_token,
            ];

            let run_mode = if assignments[idx].scope_kind == "container" {
                "container_ops"
            } else {
                "stateless_business"
            };
            let item_id = assignments[idx].item_id.clone();
            let title = assignments[idx].title.clone();
            let rules_copy = assignments[idx].execution_rules.clone();
            let cp_file = ctx_dir.join(format!("round_{next_round}_checkpoint.json"));
            let _ = fs::remove_file(&cp_file);

            let (account_used, run_logs, agent_executed, agent_block_reason) =
                match Box::pin(self.run_agent_with_quota_failover(
                    &agent_id,
                    &accounts,
                    &ctx_dir,
                    run_mode,
                    &item_id,
                    &title,
                    &assignments[idx].task_doc_path,
                    &rules_copy,
                    &extra_secrets,
                ))
                .await
            {
                Ok((acct, logs)) => {
                    let ran = !logs.is_empty();
                    (acct, logs, ran, None)
                }
                Err(err) => (
                    "probe_only".to_string(),
                    Vec::new(),
                    false,
                    Some(err.message),
                ),
            };

            // Honest Evidence Provenance (F04): ONLY claim `"agent_verified"` when a real Agent turn ran AND wrote `cp_file`!
            let cp_written_by_agent = agent_executed && cp_file.is_file();
            let conclusion_source = if cp_written_by_agent {
                "agent_verified"
            } else {
                "probe_only_unverified"
            };

            let cp_val: Value = if cp_written_by_agent {
                let mut parsed: Value =
                    serde_json::from_str(&fs::read_to_string(&cp_file).unwrap_or_default())
                        .unwrap_or_else(|_| json!({}));
                if let Some(obj) = parsed.as_object_mut() {
                    obj.insert("agent_executed".into(), json!(agent_executed));
                    obj.insert("conclusion_source".into(), json!(conclusion_source));
                    obj.insert("observed_at".into(), json!(probe_evidence.observed_at));
                    obj.insert("probe_location".into(), json!(probe_evidence.probe_location));
                    obj.insert("probe_reachable".into(), json!(probe_evidence.probe_reachable));
                    obj.insert("probe_channel".into(), json!(probe_evidence.channel));
                    obj.insert("probe_detail".into(), json!(probe_evidence.detail));
                    obj.insert("deployment_id".into(), json!(probe_evidence.deployment_id));
                    obj.insert("host_id".into(), json!(probe_evidence.host_id));
                    obj.insert("health_status".into(), json!(probe_evidence.health_status));
                }
                let _ = atomic_write_json(&cp_file, &parsed);
                parsed
            } else {
                // Do NOT fabricate a full Agent verdict pretending the Agent analyzed it!
                let probe_only_verdict = match probe_evidence.health_status.as_str() {
                    "healthy" => "probe_only_healthy",
                    "unhealthy" => "probe_only_unhealthy",
                    _ => "probe_only_unknown",
                };
                let synthesized = json!({
                    "protocol": "wpmmcc.ade.stateless_checkpoint.v2",
                    "round": next_round,
                    "account": account_used,
                    "agent_id": agent_id,
                    "scope_kind": assignments[idx].scope_kind,
                    "target_id": assignments[idx].target_id,
                    "deployment_id": probe_evidence.deployment_id,
                    "host_id": probe_evidence.host_id,
                    "item_id": item_id,
                    "title": title,
                    "observed_health": health_snapshot,
                    "health_status": probe_evidence.health_status,
                    "probe_location": probe_evidence.probe_location,
                    "probe_reachable": probe_evidence.probe_reachable,
                    "probe_channel": probe_evidence.channel,
                    "probe_detail": probe_evidence.detail,
                    "observed_at": probe_evidence.observed_at,
                    "agent_executed": agent_executed,
                    "conclusion_source": conclusion_source,
                    "agent_block_reason": agent_block_reason,
                    "verdict": probe_only_verdict,
                    "read_only": true,
                    "agent_output_lines": run_logs,
                    "checked_at": Utc::now().to_rfc3339(),
                });
                atomic_write_json(&cp_file, &synthesized)
                    .map_err(|e| io_err(format!("写入无状态检查点失败: {e}")))?;
                synthesized
            };

            let now = Utc::now().to_rfc3339();
            assignments[idx].followup_rounds = next_round;
            assignments[idx].last_health_snapshot = Some(health_snapshot.clone());
            assignments[idx].active_account_used = Some(account_used.clone());
            assignments[idx].bound_skills = skills_to_mount;
            assignments[idx].last_run_logs = run_logs.clone();
            assignments[idx].worktree_path = Some(ctx_dir.to_string_lossy().to_string());
            assignments[idx].status = if assignments[idx].lifecycle_mode == "one_shot_ops" {
                "resolved".to_string()
            } else {
                "following_up".to_string()
            };
            if agent_executed {
                assignments[idx].interactions.push(format!(
                    "[{now}] [Round #{next_round}] 无状态 Agent `{agent_id}` (`{account_used}`) 完成巡检跟进 [source={conclusion_source}]: {health_snapshot}"
                ));
            } else {
                assignments[idx].interactions.push(format!(
                    "[{now}] [Round #{next_round}] 仅探针观测 (未执行外部 Agent `{agent_id}`: {}) [source={conclusion_source}]: {health_snapshot}",
                    agent_block_reason.as_deref().unwrap_or("agent_unavailable")
                ));
            }
            for l in &run_logs {
                if l.contains("[QUOTA-FAILOVER]") {
                    assignments[idx].interactions.push(format!("[{now}] {l}"));
                }
            }
            assignments[idx].updated_at = now;

            if let Ok(ftid) = self.upsert_linked_fade_task_from_ade(&assignments[idx]) {
                assignments[idx].linked_fade_task_id = Some(ftid);
            }

            let updated = assignments[idx].clone();
            self.rewrite_ade_task_markdown(&updated)?;
            atomic_write_json(&ade_tasks_file, &assignments)
                .map_err(|e| io_err(format!("保存无状态 ADE 任务跟进结果失败: {e}")))?;

            return Ok(json!({
                "assignment": updated,
                "account_used": account_used,
                "round": next_round,
                "checkpoint": cp_val,
                "logs": run_logs,
                "health_status": probe_evidence.health_status,
                "probe_location": probe_evidence.probe_location,
                "probe_reachable": probe_evidence.probe_reachable,
                "probe_channel": probe_evidence.channel,
                "probe_detail": probe_evidence.detail,
                "deployment_id": probe_evidence.deployment_id,
                "host_id": probe_evidence.host_id,
                "observed_at": probe_evidence.observed_at,
                "agent_executed": agent_executed,
                "conclusion_source": conclusion_source,
            }));
        }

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
        let mounted_root = self.membership_plugins_dir().join("mounted-skills");
        let ws_mounted_root = store_dir.join("mounted-skills");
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
                let ws_candidate = ws_mounted_root.join(&agent_id).join(&safe_sk).join("SKILL.md");
                let user_candidate = mounted_root.join(&agent_id).join(&safe_sk).join("SKILL.md");
                let sk_bytes = if ws_candidate.is_file() {
                    fs::read(&ws_candidate).unwrap_or_default()
                } else if user_candidate.is_file() {
                    fs::read(&user_candidate).unwrap_or_default()
                } else {
                    format!(
                        "---\nname: {safe_sk}\n---\n# Governed Skill `{safe_sk}`\nMounted for ADE task `{}`.\n",
                        assignments[idx].assignment_id
                    )
                    .into_bytes()
                };
                let _ = atomic_write_bytes(&sk_path, &sk_bytes);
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
        atomic_write_bytes(&wt_agents_dir.join("TASK_PROMPT.md"), prompt_md.as_bytes())
            .map_err(|e| io_err(format!("写入 TASK_PROMPT.md 失败: {e}")))?;

        // 3. Build quota failover account chain
        let mut accounts: Vec<String> = agent_cfg
            .map(|c| c.quota_failover_accounts.clone())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec![format!("{agent_id}-primary"), format!("{agent_id}-backup-02")]);
        if simulate_quota_failover && cfg!(test) {
            accounts.insert(0, format!("{agent_id}-acct1-5h-quota-exhausted"));
        }

        let int_store = self.load_integrations_store_pub(&integrations_file)?;
        let extra_secrets = vec![
            int_store.oss_secret_key,
            int_store.r2_secret_key,
            int_store.cf_tunnel_token,
        ];

        // 4. Execute headless Agent & collect real Git unified diff + run worktree tests
        let exec_mode = if item_kind == "doc_spec" { "doc_spec" } else { "ade" };
        let rules_copy = assignments[idx].execution_rules.clone();
        let (account_used, mut run_logs) = Box::pin(self.run_agent_with_quota_failover(
            &agent_id,
            &accounts,
            &wt_dir,
            exec_mode,
            &item_id,
            &title,
            &assignments[idx].task_doc_path,
            &rules_copy,
            &extra_secrets,
        ))
        .await?;
        let diff_snap = collect_worktree_diff_snapshot(&wt_dir, &pdir)?;
        let changed_files = diff_snap.changed_files.clone();
        let diff_patch = diff_snap.diff_patch.clone();
        let read_only = is_read_only_ade_task(&item_kind, exec_mode, &rules_copy);

        if !read_only && changed_files.is_empty() {
            return Err(CommandError {
                code: ErrorCode::ValidationFailed,
                message: format!(
                    "外部 Agent `{agent_id}` 执行完成但未在隔离 Worktree 产出任何代码或文档变更 (empty diff)"
                ),
                hint: "请补充更具体的修改规则后重试，严禁空变更通过验收。".to_string(),
                retryable: true,
            });
        }

        let test_outcome = run_worktree_verification_tests(&wt_dir, &extra_secrets).await;
        if test_outcome.executed {
            run_logs.push(format!(
                "[WORKTREE-TEST] cmd=`{}` exit={:?} passed={}",
                test_outcome.command.as_deref().unwrap_or(""),
                test_outcome.exit_code,
                test_outcome.passed
            ));
            if !test_outcome.output.trim().is_empty() {
                run_logs.push(test_outcome.output.clone());
            }
        }

        let now = Utc::now().to_rfc3339();
        assignments[idx].worktree_path = Some(wt_dir.to_string_lossy().to_string());
        assignments[idx].changed_files = changed_files.clone();
        assignments[idx].diff_patch = diff_patch;
        assignments[idx].active_account_used = Some(account_used.clone());
        assignments[idx].bound_skills = skills_to_mount;
        assignments[idx].last_run_logs = run_logs.clone();
        assignments[idx].followup_rounds = assignments[idx].followup_rounds.saturating_add(1);
        assignments[idx].updated_at = now.clone();

        if test_outcome.executed && !test_outcome.passed {
            assignments[idx].status = "changes_requested".to_string();
            assignments[idx].interactions.push(format!(
                "[{now}] Agent `{agent_id}` 产出 {} 个变更文件，但 Worktree 测试 `{}` 失败 (exit={:?})，阻止进入待审查状态",
                changed_files.len(),
                test_outcome.command.as_deref().unwrap_or("test"),
                test_outcome.exit_code
            ));
            let fb = format!(
                "# Automated Worktree Test Failure ({now})\n\nCommand: `{}`\nExit Code: {:?}\n\n```\n{}\n```\n",
                test_outcome.command.as_deref().unwrap_or("test"),
                test_outcome.exit_code,
                test_outcome.output
            );
            atomic_write_bytes(&wt_agents_dir.join("REVIEW_FEEDBACK.md"), fb.as_bytes())
                .map_err(|e| io_err(format!("写入测试失败反馈 REVIEW_FEEDBACK.md 失败: {e}")))?;
            let updated = assignments[idx].clone();
            self.rewrite_ade_task_markdown(&updated)?;
            atomic_write_json(&ade_tasks_file, &assignments)
                .map_err(|e| io_err(format!("保存 ADE 测试失败状态失败: {e}")))?;
            return Err(CommandError {
                code: ErrorCode::ValidationFailed,
                message: format!(
                    "Worktree 验证测试 `{}` 失败 (exit={:?})，已阻止流转到 review_needed",
                    test_outcome.command.as_deref().unwrap_or("test"),
                    test_outcome.exit_code
                ),
                hint: "已将失败日志写入 REVIEW_FEEDBACK.md，请重新执行或调整代码。".to_string(),
                retryable: true,
            });
        }

        assignments[idx].status = "review_needed".to_string();
        assignments[idx].interactions.push(format!(
            "[{now}] Agent `{agent_id}` (账号 `{account_used}`) 在隔离 Worktree 完成{}，产出 {} 个变更文件，等待人工 Diff 审查",
            if test_outcome.executed {
                format!("开发与真实测试 (`{}` exit={:?})", test_outcome.command.as_deref().unwrap_or("test"), test_outcome.exit_code)
            } else if read_only {
                "只读核查".to_string()
            } else {
                "开发变更".to_string()
            },
            changed_files.len()
        ));
        for l in &run_logs {
            if l.contains("[QUOTA-FAILOVER]") {
                assignments[idx].interactions.push(format!("[{now}] {l}"));
            }
        }
        if let Ok(ftid) = self.upsert_linked_fade_task_from_ade(&assignments[idx]) {
            assignments[idx].linked_fade_task_id = Some(ftid);
        }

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

        let review_lock = write_ade_review_lock(&wt_dir, &assignments[idx].assignment_id, &diff_snap)?;

        let updated = assignments[idx].clone();
        self.rewrite_ade_task_markdown(&updated)?;
        atomic_write_json(&ade_tasks_file, &assignments)
            .map_err(|e| io_err(format!("保存 ADE 执行结果失败: {e}")))?;

        Ok(json!({
            "assignment": updated,
            "account_used": account_used,
            "logs": run_logs,
            "worktree_test": test_outcome,
            "diff_sha256": review_lock.diff_sha256,
            "base_sha": review_lock.base_head_sha,
        }))
    }

    /// Collect deterministic worktree diff + baseline snapshot and persist `review_lock.json` (`F03`).
    pub async fn handle_ade_task_diff(
        &self,
        assignment_id: &str,
    ) -> Result<Value, CommandError> {
        let store_dir = self.v2_store_dir_pub()?;
        let ade_tasks_file = store_dir.join("ade-assignments.json");
        let assignments: Vec<AdeTaskAssignment> = if ade_tasks_file.is_file() {
            serde_json::from_str(&fs::read_to_string(&ade_tasks_file).unwrap_or_default())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let rec = assignments
            .iter()
            .find(|a| a.assignment_id == assignment_id.trim())
            .ok_or_else(|| bad_req(format!("未找到 ADE 任务指派单: {assignment_id}")))?;
        let pdir = PathBuf::from(&rec.project_dir);
        let wt_dir = rec
            .worktree_path
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                pdir.join(".wpmmcc-dev")
                    .join("worktrees")
                    .join(&rec.assignment_id)
            });
        if !wt_dir.is_dir() {
            return Err(bad_req(
                "该任务尚未生成隔离 Worktree，无法计算差异摘要",
            ));
        }
        let snap = collect_worktree_diff_snapshot(&wt_dir, &pdir)?;
        let lock = write_ade_review_lock(&wt_dir, &rec.assignment_id, &snap)?;
        Ok(json!({
            "assignment_id": rec.assignment_id,
            "changed_files": snap.changed_files,
            "diff_patch": snap.diff_patch,
            "diff_sha256": lock.diff_sha256,
            "base_sha": lock.base_head_sha,
            "pdir_is_git": lock.pdir_is_git,
            "target_file_hashes": lock.target_file_hashes,
            "recorded_at": lock.recorded_at,
        }))
    }

    pub async fn handle_ade_task_review(
        &self,
        assignment_id: &str,
        decision: &str,
        reviewer_note: Option<&str>,
        line_comments: &[AdeDiffLineComment],
    ) -> Result<Value, CommandError> {
        Box::pin(self.handle_ade_task_review_with_lock(
            assignment_id,
            decision,
            reviewer_note,
            line_comments,
            None,
            None,
        ))
        .await
    }

    /// Review / approve_merge with F03 deterministic diff digest & main-dir baseline lock + safe delete handling.
    pub async fn handle_ade_task_review_with_lock(
        &self,
        assignment_id: &str,
        decision: &str,
        reviewer_note: Option<&str>,
        line_comments: &[AdeDiffLineComment],
        expected_diff_sha256: Option<&str>,
        expected_base_sha: Option<&str>,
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

        let mut merge_receipt: Option<Value> = None;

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
                    atomic_write_bytes(&wt_agents.join("REVIEW_FEEDBACK.md"), fb.as_bytes())
                        .map_err(|e| io_err(format!("写入 REVIEW_FEEDBACK.md 失败: {e}")))?;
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

                // 0. F03 Pre-merge Diff Digest & Main-Dir Baseline Lock (BEFORE touching pdir!)
                let current_snap = collect_worktree_diff_snapshot(&wt_dir, &pdir)?;
                let review_lock = read_ade_review_lock(&wt_dir);

                let effective_expected_diff = expected_diff_sha256
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| review_lock.as_ref().map(|l| l.diff_sha256.as_str()));
                if let Some(exp_diff) = effective_expected_diff
                    && current_snap.diff_sha256 != exp_diff
                {
                    return Err(CommandError {
                        code: ErrorCode::VersionConflict,
                        message: format!(
                            "ADE_REVIEW_DIFF_STALE: 工作副本在人工审阅后发生变更，请重新审阅最新差异再批准合并 (expected={exp_diff}, current={})",
                            current_snap.diff_sha256
                        ),
                        hint: "请重新审阅最新差异 (ade.task.diff) 并核对最新 diff_sha256 后再批准合并。"
                            .to_string(),
                        retryable: false,
                    });
                }

                let mut conflicting_paths: Vec<String> = Vec::new();
                for rel in &current_snap.changed_files {
                    let cur_pdir_hash = current_snap
                        .target_file_hashes
                        .get(rel)
                        .cloned()
                        .flatten();
                    if let Some(ref lock) = review_lock
                        && let Some(baseline_target_hash) = lock.target_file_hashes.get(rel)
                        && &cur_pdir_hash != baseline_target_hash
                        && !conflicting_paths.contains(rel)
                    {
                        conflicting_paths.push(rel.clone());
                    }
                    let wt_head_hash =
                        worktree_head_file_sha256(&wt_dir, rel, &current_snap.wt_head_files)?;
                    if cur_pdir_hash != wt_head_hash && !conflicting_paths.contains(rel) {
                        conflicting_paths.push(rel.clone());
                    }
                }
                let explicit_base_mismatch = expected_base_sha
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_some_and(|exp_base| current_snap.base_head_sha != exp_base);
                let git_head_moved = review_lock
                    .as_ref()
                    .is_some_and(|l| l.pdir_is_git && l.base_head_sha != current_snap.base_head_sha);

                if !conflicting_paths.is_empty() || explicit_base_mismatch || git_head_moved {
                    let detail_paths = if conflicting_paths.is_empty() {
                        format!(
                            "base_sha_changed(expected={}, current={})",
                            expected_base_sha
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .or_else(|| review_lock.as_ref().map(|l| l.base_head_sha.as_str()))
                                .unwrap_or("unknown"),
                            current_snap.base_head_sha
                        )
                    } else {
                        conflicting_paths.join(", ")
                    };
                    return Err(CommandError {
                        code: ErrorCode::VersionConflict,
                        message: format!(
                            "ADE_MAIN_DIRTY_CONFLICT: 主工作区目标文件在审阅/工作副本基线后已被修改，拒绝覆盖用户编辑: {detail_paths}"
                        ),
                        hint: "请先审阅主工作区本地修改并同步基线，再重新审批应用补丁。"
                            .to_string(),
                        retryable: false,
                    });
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

                // 2. Apply changed, created & deleted files from isolated worktree into live project root
                let mut merged_files: Vec<String> = Vec::new();
                let mut failed_ops: Vec<Value> = Vec::new();
                for rel in &current_snap.changed_files {
                    if rel.contains("..") || Path::new(rel).is_absolute() {
                        failed_ops.push(json!({
                            "path": rel,
                            "op": "reject_path",
                            "error": "invalid relative path",
                        }));
                        continue;
                    }
                    let src_f = wt_dir.join(rel);
                    let dst_f = pdir.join(rel);
                    if src_f.is_file() {
                        let apply_res: Result<(), String> = (|| {
                            if let Some(parent) = dst_f.parent() {
                                fs::create_dir_all(parent)
                                    .map_err(|e| format!("创建合并目录失败: {e}"))?;
                            }
                            let data = fs::read(&src_f)
                                .map_err(|e| format!("读取 Worktree 变更文件失败: {e}"))?;
                            atomic_write_bytes(&dst_f, &data)
                                .map_err(|e| format!("写入合并文件失败: {e}"))?;
                            Ok(())
                        })();
                        match apply_res {
                            Ok(()) => merged_files.push(rel.clone()),
                            Err(err) => failed_ops.push(json!({
                                "path": rel,
                                "op": "write",
                                "error": err,
                            })),
                        }
                    } else if !src_f.exists() && dst_f.exists() {
                        match fs::remove_file(&dst_f) {
                            Ok(()) => merged_files.push(rel.clone()),
                            Err(e) => failed_ops.push(json!({
                                "path": rel,
                                "op": "delete",
                                "error": e.to_string(),
                            })),
                        }
                    }
                }

                assignments[idx].safety_checkpoint_path =
                    Some(cp_path.to_string_lossy().to_string());

                if !failed_ops.is_empty() {
                    assignments[idx].status = "merge_partial_failed".to_string();
                    assignments[idx].interactions.push(format!(
                        "[{now}] 本地合并部分失败 (成功 {} 项 / 失败 {} 项)，已阻止发布并保留安全快照 `{}`",
                        merged_files.len(),
                        failed_ops.len(),
                        cp_path.display()
                    ));
                    assignments[idx].updated_at = now.clone();
                    if let Ok(ftid) = self.upsert_linked_fade_task_from_ade(&assignments[idx]) {
                        assignments[idx].linked_fade_task_id = Some(ftid);
                    }
                    let updated = assignments[idx].clone();
                    self.rewrite_ade_task_markdown(&updated)?;
                    atomic_write_json(&ade_tasks_file, &assignments)
                        .map_err(|e| io_err(format!("保存合并部分失败状态失败: {e}")))?;
                    let detail = json!({
                        "code": "ADE_MERGE_PARTIAL_FAILED",
                        "status": "merge_partial_failed",
                        "merged_files": merged_files,
                        "failed_ops": failed_ops,
                        "safety_checkpoint_path": cp_path.to_string_lossy(),
                        "diff_sha256": current_snap.diff_sha256,
                        "base_sha": current_snap.base_head_sha,
                        "applied_locally": false,
                        "remote_merged": false,
                    });
                    return Err(CommandError {
                        code: ErrorCode::InternalError,
                        message: format!(
                            "ADE_MERGE_PARTIAL_FAILED: 部分文件应用/删除失败，已阻止发布: {detail}"
                        ),
                        hint: format!(
                            "请修复文件权限或使用安全快照 `{}` 回滚后重试。",
                            cp_path.display()
                        ),
                        retryable: true,
                    });
                }

                // 2b. Post-merge verification inside live workspace root
                let post_merge_test = run_worktree_verification_tests(&pdir, &[]).await;
                if post_merge_test.executed && !post_merge_test.passed {
                    assignments[idx].status = "changes_requested".to_string();
                    assignments[idx].interactions.push(format!(
                        "[{now}] 合并 {} 个文件后主工作区验证测试 `{}` 失败 (exit={:?})，请使用安全快照 `{}` 回滚或修复",
                        merged_files.len(),
                        post_merge_test.command.as_deref().unwrap_or("test"),
                        post_merge_test.exit_code,
                        cp_path.display()
                    ));
                    assignments[idx].updated_at = now.clone();
                    let updated = assignments[idx].clone();
                    self.rewrite_ade_task_markdown(&updated)?;
                    atomic_write_json(&ade_tasks_file, &assignments)
                        .map_err(|e| io_err(format!("保存合并后测试失败状态失败: {e}")))?;
                    return Err(CommandError {
                        code: ErrorCode::ValidationFailed,
                        message: format!(
                            "合并后主工作区验证测试 `{}` 失败 (exit={:?})；安全快照已保存于 {}",
                            post_merge_test.command.as_deref().unwrap_or("test"),
                            post_merge_test.exit_code,
                            cp_path.display()
                        ),
                        hint: "可通过预合并安全快照回滚或继续打回修改。".to_string(),
                        retryable: true,
                    });
                }

                assignments[idx].status = "resolved".to_string();
                assignments[idx].interactions.push(format!(
                    "[{now}] 人工审查通过并在本地应用 {} 个变更文件至主工作区 (未执行远端 Git 合并 · 安全快照: {}){}{}",
                    merged_files.len(),
                    cp_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("checkpoint.tar.zst"),
                    if post_merge_test.executed {
                        format!(
                            " [合并后测试 `{}` 通过]",
                            post_merge_test.command.as_deref().unwrap_or("test")
                        )
                    } else {
                        String::new()
                    },
                    if note_s.is_empty() {
                        String::new()
                    } else {
                        format!(" — {note_s}")
                    }
                ));
                assignments[idx].updated_at = now.clone();

                merge_receipt = Some(json!({
                    "merged_files": merged_files,
                    "failed_ops": failed_ops,
                    "diff_sha256": current_snap.diff_sha256,
                    "base_sha": current_snap.base_head_sha,
                    "safety_checkpoint_path": cp_path.to_string_lossy(),
                    "applied_locally": true,
                    "remote_merged": false,
                }));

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
            "pause_followup" => {
                let rounds_now = assignments[idx].followup_rounds;
                assignments[idx].status = "paused".to_string();
                assignments[idx].interactions.push(format!(
                    "[{now}] 已暂停无状态持续跟进任务 (累计跟进 {rounds_now} 轮){}", 
                    if note_s.is_empty() {
                        String::new()
                    } else {
                        format!(": {note_s}")
                    }
                ));
                assignments[idx].updated_at = now;
            }
            "resolve_followup" => {
                let rounds_now = assignments[idx].followup_rounds;
                assignments[idx].status = "resolved".to_string();
                assignments[idx].interactions.push(format!(
                    "[{now}] 已结单归档无状态持续跟进任务 (累计跟进 {rounds_now} 轮){}", 
                    if note_s.is_empty() {
                        String::new()
                    } else {
                        format!(": {note_s}")
                    }
                ));
                assignments[idx].updated_at = now;
            }
            other => {
                return Err(bad_req(format!(
                    "不支持的审查决策 `{other}`（支持 approve_merge / request_changes / pause_followup / resolve_followup）"
                )));
            }
        }

        if let Ok(ftid) = self.upsert_linked_fade_task_from_ade(&assignments[idx]) {
            assignments[idx].linked_fade_task_id = Some(ftid);
        }

        let updated = assignments[idx].clone();
        self.rewrite_ade_task_markdown(&updated)?;
        atomic_write_json(&ade_tasks_file, &assignments)
            .map_err(|e| io_err(format!("保存 ADE 审查结果失败: {e}")))?;

        if let Some(mut receipt) = merge_receipt {
            if let Some(obj) = receipt.as_object_mut() {
                obj.insert("assignment".into(), json!(updated));
            }
            return Ok(receipt);
        }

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
            "# ADE 统一任务协议单 ({})\n\n- **协议版本**: `wpmmcc.ade.task.v2`\n- **作用域 (`scope_kind`)**: `{}` (Target: `{}`)\n- **生命周期 (`lifecycle_mode`)**: `{}` (已跟进轮次: `{}`)\n- **类型 (`item_kind`)**: `{}`\n- **关联条目**: `{}` — {}\n- **负责 Agent**: `{}` (执行账号: `{}`)\n- **执行上下文 / Worktree**: `{}`\n- **运行容器 / 环境**: `{}` (`{}`)\n- **关联 FADE 任务 ID**: `{}`\n- **最新健康快照**: `{}`\n- **当前状态**: `{}`\n\n## 执行规则与业务跟进策略\n{}\n\n## 行级 Diff 审查批注\n{}\n\n## 人机协同与持续跟进账本\n{}\n",
            rec.assignment_id,
            rec.scope_kind,
            rec.target_id,
            rec.lifecycle_mode,
            rec.followup_rounds,
            rec.item_kind,
            rec.item_id,
            rec.title,
            rec.assigned_agent_id,
            rec.active_account_used.as_deref().unwrap_or("pending"),
            rec.worktree_path.as_deref().unwrap_or("not-created"),
            rec.container_id.as_deref().unwrap_or("local-workspace"),
            rec.env_stage.as_deref().unwrap_or("dev"),
            rec.linked_fade_task_id.as_deref().unwrap_or("unlinked"),
            rec.last_health_snapshot.as_deref().unwrap_or("n/a"),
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
        if let Some(p) = doc_path.parent() {
            let proto_json = p.join(format!("{}.protocol.json", rec.assignment_id));
            let _ = atomic_write_json(
                &proto_json,
                &json!({
                    "protocol": "wpmmcc.ade.task.v2",
                    "assignment": rec,
                }),
            );
        }
        Ok(())
    }

    pub async fn handle_template_task_execute(
        &self,
        task_id: &str,
        simulate_quota_failover: bool,
    ) -> Result<Value, CommandError> {
        let store_dir = self.v2_store_dir_pub()?;
        let tpl_tasks_file = store_dir.join("template-install-tasks.json");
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

        let rules_copy = tasks[idx].rules_text.clone();
        let (account_used, logs) = self
            .run_agent_with_quota_failover(
                &agent_id,
                &accounts,
                &ws_dir,
                "install",
                &tasks[idx].task_id,
                &tasks[idx].repo_name,
                &tasks[idx].task_doc_path,
                &rules_copy,
                &[],
            )
            .await?;

        let compose_path = ws_dir.join("compose.synthesized.yaml");
        let compose_raw = fs::read_to_string(&compose_path).map_err(|_| bad_req("缺少合成的 Compose 蓝图"))?;
        if compose_raw.trim().is_empty() {
            return Err(bad_req("合成的 Compose 蓝图为空"));
        }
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
            "[{now}] Agent `{agent_id}` 已生成待审核蓝图，未执行安装"
        ));
        tasks[idx].status = "blueprint_ready".to_string();
        tasks[idx].workspace_path = Some(ws_dir.to_string_lossy().to_string());
        tasks[idx].synthesized_compose_path = Some(compose_path.to_string_lossy().to_string());
        tasks[idx].active_account_used = Some(account_used.clone());
        tasks[idx].updated_at = now.clone();

        let updated = tasks[idx].clone();
        atomic_write_json(&tpl_tasks_file, &tasks)
            .map_err(|e| io_err(format!("保存安装任务状态失败: {e}")))?;

        Ok(json!({
            "task": updated,
            "account_used": account_used,
            "logs": logs,
        }))
    }

    // ========================================================================
    // Phase 2A: Headless Agent Launch, ADE MCP Claim/Progress/Submit & Deploy Continuation
    // ========================================================================

    #[allow(clippy::too_many_arguments)]
    pub async fn handle_task_agent_launch(
        &self,
        project_dir: Option<&Path>,
        task_id: Option<&str>,
        assignment_id: Option<&str>,
        agent_id: &str,
        worktree_path: Option<&str>,
        prompt: Option<&str>,
        bound_skill_ids: &[String],
    ) -> Result<Value, CommandError> {
        let clean_agent = canonical_agent_id(agent_id);
        if clean_agent.is_empty() {
            return Err(bad_req("task.agent.launch 必须指定 agent_id"));
        }
        #[cfg(any(test, feature = "mock-suite"))]
        if clean_agent == "wpmmcc-mock-agent" && !cfg!(test) {
            return Err(CommandError {
                code: ErrorCode::EnvUnavailable,
                message: "[BLOCKED] 正式路径禁止使用 wpmmcc-mock-agent 模拟执行器".to_string(),
                hint: "请指定真实的外部 Agent CLI。".to_string(),
                retryable: false,
            });
        }

        let store_dir = self.v2_store_dir_pub()?;
        let ade_tasks_file = store_dir.join("ade-assignments.json");
        let tpl_tasks_file = store_dir.join("template-install-tasks.json");

        let mut assignments: Vec<AdeTaskAssignment> = if ade_tasks_file.is_file() {
            serde_json::from_str(&fs::read_to_string(&ade_tasks_file).unwrap_or_default())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let resolved_aid = assignment_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                task_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .and_then(|tid| {
                        assignments
                            .iter()
                            .find(|a| {
                                a.assignment_id == tid
                                    || a.linked_fade_task_id.as_deref() == Some(tid)
                                    || a.item_id == tid
                            })
                            .map(|a| a.assignment_id.clone())
                    })
            });

        if let Some(aid) = resolved_aid {
            if let Some(rec) = assignments.iter_mut().find(|a| a.assignment_id == aid) {
                if !clean_agent.is_empty() {
                    rec.assigned_agent_id = clean_agent.to_string();
                }
                if let Some(wt) = worktree_path.map(str::trim).filter(|s| !s.is_empty()) {
                    let pdir_str = project_dir
                        .map(|p| p.to_string_lossy().into_owned())
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| rec.project_dir.clone());
                    let confined_wt = self.confine_sandbox_worktree_path(
                        wt,
                        &store_dir,
                        Some(pdir_str.as_str()),
                        None,
                    )?;
                    rec.worktree_path = Some(confined_wt.to_string_lossy().into_owned());
                }
                if let Some(p) = prompt.map(str::trim).filter(|s| !s.is_empty()) {
                    rec.execution_rules = format!("{}\n\n[LAUNCH PROMPT]\n{p}", rec.execution_rules);
                }
                rec.updated_at = Utc::now().to_rfc3339();
                atomic_write_json(&ade_tasks_file, &assignments)
                    .map_err(|e| io_err(format!("更新 ADE 任务指派失败: {e}")))?;
            }
            let skills_opt = (!bound_skill_ids.is_empty()).then_some(bound_skill_ids);
            return self.handle_ade_task_execute(&aid, false, skills_opt).await;
        }

        if let Some(tid) = task_id.map(str::trim).filter(|s| !s.is_empty()) {
            let mut tasks: Vec<TemplateInstallTask> = if tpl_tasks_file.is_file() {
                serde_json::from_str(&fs::read_to_string(&tpl_tasks_file).unwrap_or_default())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            if let Some(tidx) = tasks.iter().position(|t| t.task_id == tid) {
                let raw_target = worktree_path
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| tasks[tidx].workspace_path.clone())
                    .unwrap_or_else(|| {
                        store_dir
                            .join("worktrees")
                            .join(tid)
                            .to_string_lossy()
                            .into_owned()
                    });
                let env_ctrl_proj = if tasks[tidx]
                    .continuation_ticket
                    .as_ref()
                    .is_some_and(|tk| tk.stuck_step == "env_control_up")
                    && worktree_path.is_none()
                {
                    tasks[tidx].workspace_path.as_deref()
                } else {
                    None
                };
                let proj_fallback = tasks[tidx]
                    .continuation_ticket
                    .as_ref()
                    .and_then(|tk| {
                        let r = tk.repo_url.trim();
                        (!r.is_empty() && Path::new(r).is_dir()).then_some(r.to_string())
                    })
                    .or_else(|| {
                        tasks[tidx].workspace_path.as_deref().and_then(|wt| {
                            let p = Path::new(wt);
                            let par = p.parent()?;
                            if par.file_name().and_then(|s| s.to_str()) == Some("worktrees") {
                                let gp = par.parent()?;
                                if gp.file_name().and_then(|s| s.to_str()) == Some(".wpmmcc-dev") {
                                    return gp.parent().map(|root| root.to_string_lossy().into_owned());
                                }
                            }
                            None
                        })
                    });
                let pdir_owned = project_dir
                    .map(|p| p.to_string_lossy().into_owned())
                    .filter(|s| !s.trim().is_empty())
                    .or(proj_fallback);
                let target_dir = self.confine_sandbox_worktree_path(
                    &raw_target,
                    &store_dir,
                    pdir_owned.as_deref(),
                    env_ctrl_proj,
                )?;
                fs::create_dir_all(&target_dir)
                    .map_err(|e| io_err(format!("创建部署续接可写工作区失败: {e}")))?;
                let extra_secrets = self.collect_integration_extra_secrets(&store_dir);
                let rules = prompt
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&tasks[tidx].rules_text)
                    .to_string();
                let run_mode = if tasks[tidx].continuation_ticket.is_some() {
                    "deploy_continuation"
                } else {
                    "ade"
                };
                let (acct, logs) = self
                    .run_agent_with_quota_failover(
                        clean_agent,
                        &[],
                        &target_dir,
                        run_mode,
                        tid,
                        &tasks[tidx].repo_name,
                        &tasks[tidx].task_doc_path,
                        &rules,
                        &extra_secrets,
                    )
                    .await?;
                tasks[tidx].assigned_agent_id = clean_agent.to_string();
                tasks[tidx].status = "in_progress".to_string();
                tasks[tidx].active_account_used = Some(acct.clone());
                tasks[tidx].workspace_path = Some(target_dir.to_string_lossy().to_string());
                tasks[tidx].progress_logs.extend(logs.iter().cloned());
                tasks[tidx].updated_at = Utc::now().to_rfc3339();
                let updated = tasks[tidx].clone();
                atomic_write_json(&tpl_tasks_file, &tasks)
                    .map_err(|e| io_err(format!("保存部署续接任务失败: {e}")))?;
                return Ok(json!({
                    "launched": true,
                    "task": updated,
                    "account_used": acct,
                    "logs": logs,
                }));
            }
        }

        if let Some(wt) = worktree_path.map(str::trim).filter(|s| !s.is_empty()) {
            let wt_path = PathBuf::from(wt);
            if !wt_path.is_dir() {
                return Err(bad_req(format!("指定的 worktree_path 不存在: {wt}")));
            }
            let ctx_doc = store_dir.join("launch-task.md");
            let prompt_txt = prompt.unwrap_or("Execute assigned workspace task headlessly.").trim();
            let _ = atomic_write_bytes(&ctx_doc, prompt_txt.as_bytes());
            let extra_secrets = self.collect_integration_extra_secrets(&store_dir);
            let launch_id = task_id.unwrap_or("standalone");
            let (acct, logs) = self
                .run_agent_with_quota_failover(
                    clean_agent,
                    &[],
                    &wt_path,
                    "ade",
                    launch_id,
                    "Task Launch",
                    &ctx_doc.to_string_lossy(),
                    prompt_txt,
                    &extra_secrets,
                )
                .await?;
            let _ = self.record_fade_operational_task(
                "agent_probe",
                "dev",
                &format!("Headless Agent Launch ({clean_agent})"),
                launch_id,
                "succeeded",
                100,
                None,
                None,
                Some(&format!("account={acct} logs={}", logs.len())),
            );
            return Ok(json!({
                "launched": true,
                "agent_id": clean_agent,
                "account_used": acct,
                "worktree_path": wt,
                "logs": logs,
            }));
        }

        Err(bad_req(
            "task.agent.launch 需要提供有效的 assignment_id、task_id 或 worktree_path",
        ))
    }

    pub async fn handle_ade_task_claim(
        &self,
        assignment_id: &str,
        agent_id: &str,
        note: Option<&str>,
    ) -> Result<Value, CommandError> {
        let clean_aid = assignment_id.trim();
        let clean_agent = agent_id.trim();
        if clean_aid.is_empty() || clean_agent.is_empty() {
            return Err(bad_req("assignment_id 和 agent_id 不能为空"));
        }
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
            .position(|a| a.assignment_id == clean_aid)
            .ok_or_else(|| bad_req(format!("未找到 ADE 任务指派单: {clean_aid}")))?;
        if assignments[idx].status == "resolved" {
            return Err(bad_req("已验收完成的任务不可再次认领"));
        }
        let now = Utc::now().to_rfc3339();
        assignments[idx].assigned_agent_id = clean_agent.to_string();
        assignments[idx].status = "running".to_string();
        assignments[idx].updated_at = now.clone();
        let note_str = note.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("claimed via MCP");
        assignments[idx].interactions.push(format!("[{now}] [MCP CLAIM] agent={clean_agent} {note_str}"));
        if let Ok(ftid) = self.upsert_linked_fade_task_from_ade(&assignments[idx]) {
            assignments[idx].linked_fade_task_id = Some(ftid);
        }
        let updated = assignments[idx].clone();
        self.rewrite_ade_task_markdown(&updated)?;
        atomic_write_json(&ade_tasks_file, &assignments)
            .map_err(|e| io_err(format!("保存 ADE 认领状态失败: {e}")))?;
        Ok(json!({ "assignment": updated }))
    }

    pub async fn handle_ade_task_progress(
        &self,
        assignment_id: &str,
        progress_note: &str,
        progress_pct: Option<u8>,
    ) -> Result<Value, CommandError> {
        let clean_aid = assignment_id.trim();
        let clean_note = progress_note.trim();
        if clean_aid.is_empty() || clean_note.is_empty() {
            return Err(bad_req("assignment_id 和 progress_note 不能为空"));
        }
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
            .position(|a| a.assignment_id == clean_aid)
            .ok_or_else(|| bad_req(format!("未找到 ADE 任务指派单: {clean_aid}")))?;
        let now = Utc::now().to_rfc3339();
        let redacted_note = redact_sensitive_log(clean_note, &self.collect_integration_extra_secrets(&store_dir));
        let pct_label = progress_pct.map(|p| format!(" ({}%)", p.min(99))).unwrap_or_default();
        let line = format!("[{now}] [MCP PROGRESS{pct_label}] {redacted_note}");
        assignments[idx].interactions.push(line.clone());
        assignments[idx].last_run_logs.push(line);
        if assignments[idx].status == "assigned" {
            assignments[idx].status = "running".to_string();
        }
        assignments[idx].updated_at = now;
        let _ = self.upsert_linked_fade_task_from_ade(&assignments[idx]);
        let updated = assignments[idx].clone();
        self.rewrite_ade_task_markdown(&updated)?;
        atomic_write_json(&ade_tasks_file, &assignments)
            .map_err(|e| io_err(format!("保存 ADE 进度失败: {e}")))?;
        Ok(json!({ "assignment": updated }))
    }

    fn confine_sandbox_worktree_path(
        &self,
        raw_wt: &str,
        store_dir: &Path,
        project_dir: Option<&str>,
        env_ctrl_project_root: Option<&str>,
    ) -> Result<PathBuf, CommandError> {
        let cand = PathBuf::from(raw_wt);
        if !cand.is_absolute()
            || cand
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(CommandError {
                code: ErrorCode::GuardrailPathOutOfSandbox,
                message: format!(
                    "拒绝越界或非绝对 worktree_path `{raw_wt}`（禁止相对路径或 `..` 遍历）"
                ),
                hint: "请仅传入当前任务或工作区 worktrees 沙箱内的绝对路径。".to_string(),
                retryable: false,
            });
        }
        if fs::symlink_metadata(&cand).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(CommandError {
                code: ErrorCode::GuardrailPathOutOfSandbox,
                message: format!("拒绝符号链接 worktree_path `{raw_wt}`"),
                hint: "请使用真实沙箱目录路径。".to_string(),
                retryable: false,
            });
        }
        let canon_cand = if cand.exists() {
            fs::canonicalize(&cand).map_err(|e| CommandError {
                code: ErrorCode::GuardrailPathOutOfSandbox,
                message: format!("无法解析 worktree_path `{raw_wt}`: {e}"),
                hint: "请确认目标工作区 worktree 目录存在。".to_string(),
                retryable: false,
            })?
        } else {
            let mut cur = cand.as_path();
            let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
            while !cur.exists() {
                if fs::symlink_metadata(cur).is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err(CommandError {
                        code: ErrorCode::GuardrailPathOutOfSandbox,
                        message: format!("拒绝符号链接路径 `{}`", cur.display()),
                        hint: "请使用真实沙箱目录路径。".to_string(),
                        retryable: false,
                    });
                }
                let Some(name) = cur.file_name() else {
                    return Err(CommandError {
                        code: ErrorCode::GuardrailPathOutOfSandbox,
                        message: format!("无效的 worktree_path `{raw_wt}`"),
                        hint: "请确认父目录位于允许的沙箱内。".to_string(),
                        retryable: false,
                    });
                };
                tail.push(name);
                cur = cur.parent().ok_or_else(|| CommandError {
                    code: ErrorCode::GuardrailPathOutOfSandbox,
                    message: format!("无效的 worktree_path `{raw_wt}`"),
                    hint: "请确认父目录位于允许的沙箱内。".to_string(),
                    retryable: false,
                })?;
            }
            if fs::symlink_metadata(cur).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(CommandError {
                    code: ErrorCode::GuardrailPathOutOfSandbox,
                    message: format!("拒绝符号链接父目录 `{}`", cur.display()),
                    hint: "请使用真实沙箱目录路径。".to_string(),
                    retryable: false,
                });
            }
            let mut resolved = fs::canonicalize(cur).map_err(|e| CommandError {
                code: ErrorCode::GuardrailPathOutOfSandbox,
                message: format!("worktree_path 祖先目录不可解析 `{}`: {e}", cur.display()),
                hint: "请确认目标 worktree 所在沙箱目录已就绪。".to_string(),
                retryable: false,
            })?;
            for seg in tail.into_iter().rev() {
                resolved.push(seg);
            }
            resolved
        };

        let mut allowed_roots: Vec<PathBuf> = Vec::new();
        for sub in ["worktrees", "deploy-staging"] {
            let p = store_dir.join(sub);
            if p.exists() {
                if let Ok(cp) = fs::canonicalize(&p) {
                    allowed_roots.push(cp);
                }
            } else if let Ok(cs) = fs::canonicalize(store_dir) {
                allowed_roots.push(cs.join(sub));
            }
        }
        if let Some(ws_dir) = store_dir.parent() {
            let apps_dir = ws_dir.join("apps");
            if apps_dir.exists() {
                if let Ok(cp) = fs::canonicalize(&apps_dir) {
                    allowed_roots.push(cp);
                }
            } else if let Ok(cws) = fs::canonicalize(ws_dir) {
                allowed_roots.push(cws.join("apps"));
            }
        }
        let active_ws_id = self
            .load_fade_registry()
            .ok()
            .map(|r| r.active_workspace_id)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "personal".to_string());
        for fade_ws in [self.fade_workspace_dir(&active_ws_id), self.fade_workspace_dir("personal")] {
            let fade_apps = fade_ws.join("apps");
            if fade_apps.exists() {
                if let Ok(cp) = fs::canonicalize(&fade_apps) {
                    allowed_roots.push(cp);
                }
            } else if fade_ws.exists() {
                if let Ok(cp) = fs::canonicalize(&fade_ws) {
                    allowed_roots.push(cp.join("apps"));
                }
            } else if let Ok(cp) = fs::canonicalize(&self.profile.data_dir) {
                let rel = fade_apps
                    .strip_prefix(&self.profile.data_dir)
                    .unwrap_or(Path::new("fade/workspaces/personal/apps"));
                allowed_roots.push(cp.join(rel));
            }
        }
        if let Some(pdir) = project_dir.map(str::trim).filter(|s| !s.is_empty())
            && Path::new(pdir) != store_dir
        {
            let wt_root = Path::new(pdir).join(".wpmmcc-dev").join("worktrees");
            if wt_root.exists() {
                if let Ok(cp) = fs::canonicalize(&wt_root) {
                    allowed_roots.push(cp);
                }
            } else if let Ok(cp) = fs::canonicalize(pdir) {
                allowed_roots.push(cp.join(".wpmmcc-dev").join("worktrees"));
            }
        }
        if let Some(env_proj) = env_ctrl_project_root.map(str::trim).filter(|s| !s.is_empty())
            && Path::new(env_proj) != store_dir
            && let Ok(cp) = fs::canonicalize(env_proj)
        {
            allowed_roots.push(cp);
        }

        if !allowed_roots
            .iter()
            .any(|root| canon_cand == *root || canon_cand.starts_with(root))
        {
            return Err(CommandError {
                code: ErrorCode::GuardrailPathOutOfSandbox,
                message: format!(
                    "拒绝沙箱外 worktree_path `{raw_wt}`（仅允许当前工作区 `.wpmmcc-dev/worktrees/`、`worktrees/`、`deploy-staging/` 或应用目录）"
                ),
                hint: "请勿传入宿主机任意目录路径。".to_string(),
                retryable: false,
            });
        }
        Ok(canon_cand)
    }

    pub async fn handle_ade_task_submit(
        &self,
        assignment_id: &str,
        summary: &str,
        changed_files: &[String],
        worktree_path: Option<&str>,
    ) -> Result<Value, CommandError> {
        let clean_aid = assignment_id.trim();
        let clean_summary = summary.trim();
        if clean_aid.is_empty() || clean_summary.is_empty() {
            return Err(bad_req("assignment_id 和 summary 不能为空"));
        }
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
            .position(|a| a.assignment_id == clean_aid)
            .ok_or_else(|| bad_req(format!("未找到 ADE 任务指派单: {clean_aid}")))?;
        let now = Utc::now().to_rfc3339();
        if !changed_files.is_empty() {
            assignments[idx].changed_files = changed_files.to_vec();
        }
        if let Some(wt) = worktree_path.map(str::trim).filter(|s| !s.is_empty()) {
            let confined_wt = self.confine_sandbox_worktree_path(
                wt,
                &store_dir,
                Some(assignments[idx].project_dir.as_str()),
                None,
            )?;
            assignments[idx].worktree_path = Some(confined_wt.to_string_lossy().into_owned());
        }
        // Strictly enter review_needed — MCP NEVER auto-merges or resolves critical mutations!
        assignments[idx].status = "review_needed".to_string();
        let safe_summary = redact_sensitive_log(clean_summary, &self.collect_integration_extra_secrets(&store_dir));
        assignments[idx]
            .interactions
            .push(format!("[{now}] [MCP SUBMIT -> REVIEW_NEEDED] {safe_summary}"));
        assignments[idx].updated_at = now;
        if let Ok(ftid) = self.upsert_linked_fade_task_from_ade(&assignments[idx]) {
            assignments[idx].linked_fade_task_id = Some(ftid);
        }
        // Persist F03 review lock snapshot when a valid Git worktree is attached on submit.
        let mut submit_diff_sha256: Option<String> = None;
        let mut submit_base_sha: Option<String> = None;
        if let Some(wt_s) = assignments[idx].worktree_path.as_deref() {
            let wt_p = Path::new(wt_s);
            let pdir_p = Path::new(&assignments[idx].project_dir);
            if wt_p.join(".git").exists()
                && pdir_p.is_dir()
                && let Ok(snap) = collect_worktree_diff_snapshot(wt_p, pdir_p)
                && let Ok(lock) = write_ade_review_lock(wt_p, &assignments[idx].assignment_id, &snap)
            {
                if assignments[idx].changed_files.is_empty() {
                    assignments[idx].changed_files = snap.changed_files;
                }
                if assignments[idx].diff_patch.is_empty() {
                    assignments[idx].diff_patch = snap.diff_patch;
                }
                submit_diff_sha256 = Some(lock.diff_sha256);
                submit_base_sha = Some(lock.base_head_sha);
            }
        }
        let updated = assignments[idx].clone();
        self.rewrite_ade_task_markdown(&updated)?;
        atomic_write_json(&ade_tasks_file, &assignments)
            .map_err(|e| io_err(format!("保存 ADE 提交状态失败: {e}")))?;

        let req_id = self.enqueue_l3_human_confirmation(
            "ade.task.review",
            Some(&updated.project_dir),
            &json!({
                "assignment_id": updated.assignment_id,
                "decision": "approve_merge",
                "reviewer_note": safe_summary,
                "line_comments": [],
                "expected_diff_sha256": submit_diff_sha256,
                "expected_base_sha": submit_base_sha,
            }),
        )?;

        Ok(json!({
            "assignment": updated,
            "review_needed": true,
            "l3_request_id": req_id,
            "diff_sha256": submit_diff_sha256,
            "base_sha": submit_base_sha,
        }))
    }

    pub async fn handle_deploy_recipe_submit(
        &self,
        task_id: &str,
        worktree_path: Option<&str>,
        compose_yaml: Option<&str>,
        dockerfile: Option<&str>,
        run_json: Option<&str>,
        summary: Option<&str>,
    ) -> Result<Value, CommandError> {
        let clean_tid = task_id.trim();
        if clean_tid.is_empty() {
            return Err(bad_req("deploy_recipe_submit 必须提供 task_id"));
        }
        let store_dir = self.v2_store_dir_pub()?;
        let tpl_tasks_file = store_dir.join("template-install-tasks.json");
        let ade_tasks_file = store_dir.join("ade-assignments.json");

        let mut tasks: Vec<TemplateInstallTask> = if tpl_tasks_file.is_file() {
            serde_json::from_str(&fs::read_to_string(&tpl_tasks_file).unwrap_or_default())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut assignments: Vec<AdeTaskAssignment> = if ade_tasks_file.is_file() {
            serde_json::from_str(&fs::read_to_string(&ade_tasks_file).unwrap_or_default())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let task_idx = tasks.iter().position(|t| t.task_id == clean_tid);
        let ade_idx = assignments.iter().position(|a| {
            a.assignment_id == clean_tid
                || a.item_id == clean_tid
                || a.continuation_ticket.as_ref().is_some_and(|t| t.task_id == clean_tid)
        });
        if task_idx.is_none() && ade_idx.is_none() {
            return Err(bad_req(format!("未找到部署续接任务 `{clean_tid}`")));
        }

        let raw_staging = worktree_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| task_idx.and_then(|i| tasks[i].workspace_path.clone()))
            .or_else(|| ade_idx.and_then(|i| assignments[i].worktree_path.clone()))
            .unwrap_or_else(|| {
                store_dir
                    .join("deploy-staging")
                    .join(clean_tid)
                    .to_string_lossy()
                    .into_owned()
            });
        let pdir_opt = ade_idx.map(|i| assignments[i].project_dir.as_str());
        let env_ctrl_proj = task_idx.and_then(|i| {
            let t = &tasks[i];
            if t.continuation_ticket
                .as_ref()
                .is_some_and(|tk| tk.stuck_step == "env_control_up")
                && worktree_path.is_none()
            {
                t.workspace_path.as_deref()
            } else {
                None
            }
        });
        let staging_dir = self.confine_sandbox_worktree_path(
            &raw_staging,
            &store_dir,
            pdir_opt,
            env_ctrl_proj,
        )?;
        fs::create_dir_all(&staging_dir)
            .map_err(|e| io_err(format!("创建部署配方暂存目录失败: {e}")))?;

        let resolved_compose = compose_yaml
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                for cand in ["docker-compose.yml", "docker-compose.yaml", "compose.yml"] {
                    let p = staging_dir.join(cand);
                    if p.is_file()
                        && let Ok(txt) = fs::read_to_string(&p)
                        && !txt.trim().is_empty()
                    {
                        return Some(txt);
                    }
                }
                None
            })
            .ok_or_else(|| bad_req("未提供 compose_yaml 且 worktree 中不存在 docker-compose.yml"))?;

        let (passed_sec, findings, _) =
            crate::v2_hub::audit_container_blueprint(&resolved_compose, dockerfile);
        if !passed_sec {
            let msgs: Vec<String> = findings
                .iter()
                .map(|f| format!("[{}] {}", f.rule_id, f.title))
                .collect();
            return Err(CommandError {
                code: ErrorCode::ValidationFailed,
                message: format!("部署配方未通过 Compose SEC-001~006 安全审计: {}", msgs.join("; ")),
                hint: "请移除 privileged / root / host 网络或敏感挂载后重新提交。".to_string(),
                retryable: false,
            });
        }
        wpmmcc_env_providers::validate_compose_yaml_least_privilege(&resolved_compose).map_err(
            |e| CommandError {
                code: ErrorCode::ValidationFailed,
                message: format!("部署配方最小权限校验失败: {e}"),
                hint: "请修复 Compose 配置后重试。".to_string(),
                retryable: false,
            },
        )?;

        let compose_path = staging_dir.join("docker-compose.yml");
        atomic_write_bytes(&compose_path, resolved_compose.as_bytes())
            .map_err(|e| io_err(format!("写入 docker-compose.yml 失败: {e}")))?;
        if let Some(df) = dockerfile.map(str::trim).filter(|s| !s.is_empty()) {
            let _ = atomic_write_bytes(&staging_dir.join("Dockerfile"), df.as_bytes());
        }
        if let Some(rj) = run_json.map(str::trim).filter(|s| !s.is_empty()) {
            let _ = atomic_write_bytes(&staging_dir.join("run.json"), rj.as_bytes());
        }

        // Execute real redeploy verification (Docker/Podman compose up + container running + port probe).
        let engine_bin = crate::v2_hub::local_engine_bin_for_driver("docker").ok_or_else(|| {
            CommandError {
                code: ErrorCode::EnvUnavailable,
                message: "本机 Docker/Podman 引擎不可达，无法执行部署配方实机重建验证".to_string(),
                hint: "请启动 Docker Engine 或 Colima 后重试。".to_string(),
                retryable: true,
            }
        })?;
        let verify_proj: String = format!(
            "wpmmcc-verify-{}",
            clean_tid
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect::<String>()
                .to_lowercase()
        );
        let cf_str = compose_path.to_string_lossy().to_string();
        let up_out = crate::v2_hub::run_local_engine_cmd(
            &engine_bin,
            &["compose", "-p", &verify_proj, "-f", &cf_str, "up", "-d"],
            Duration::from_secs(120),
        )
        .await?;
        if !up_out.status.success() {
            let err_log = redact_sensitive_log(
                &String::from_utf8_lossy(&up_out.stderr),
                &self.collect_integration_extra_secrets(&store_dir),
            );
            let _ = crate::v2_hub::run_local_engine_cmd(
                &engine_bin,
                &["compose", "-p", &verify_proj, "-f", &cf_str, "down"],
                Duration::from_secs(30),
            )
            .await;
            return Err(CommandError {
                code: ErrorCode::EnvUnavailable,
                message: format!(
                    "部署配方实机重建验证失败: {}",
                    truncate_redacted_64k(&err_log)
                ),
                hint: "请根据构建/启动日志修复后重新提交。".to_string(),
                retryable: true,
            });
        }
        let ps_out = crate::v2_hub::run_local_engine_cmd(
            &engine_bin,
            &["compose", "-p", &verify_proj, "-f", &cf_str, "ps", "-q"],
            Duration::from_secs(20),
        )
        .await?;
        let container_eid = String::from_utf8_lossy(&ps_out.stdout)
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("")
            .to_string();
        if container_eid.is_empty() {
            let _ = crate::v2_hub::run_local_engine_cmd(
                &engine_bin,
                &["compose", "-p", &verify_proj, "-f", &cf_str, "down"],
                Duration::from_secs(30),
            )
            .await;
            return Err(CommandError {
                code: ErrorCode::EnvUnavailable,
                message: "部署配方启动后未观测到运行中的容器实例".to_string(),
                hint: "请检查服务入口命令与健康检查配置。".to_string(),
                retryable: true,
            });
        }

        let probe_port = task_idx
            .and_then(|i| tasks[i].continuation_ticket.as_ref().and_then(|t| t.host_port))
            .or_else(|| {
                ade_idx.and_then(|i| {
                    assignments[i]
                        .continuation_ticket
                        .as_ref()
                        .and_then(|t| t.host_port)
                })
            });
        if let Some(port) = probe_port
            && port > 0
        {
            let mut ok_http = false;
            let mut detail = String::new();
            for _ in 0..15 {
                let (ok, d) = crate::fade_runtime::probe_local_http_health_pub(port);
                ok_http = ok;
                detail = d;
                if ok_http {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            if !ok_http {
                let _ = crate::v2_hub::run_local_engine_cmd(
                    &engine_bin,
                    &["compose", "-p", &verify_proj, "-f", &cf_str, "down"],
                    Duration::from_secs(30),
                )
                .await;
                return Err(CommandError {
                    code: ErrorCode::EnvUnavailable,
                    message: format!("部署配方端口 {port} 健康探活失败: {detail}"),
                    hint: "请确认服务监听地址为 0.0.0.0 且健康路径可访问。".to_string(),
                    retryable: true,
                });
            }
        }
        // Clean up ephemeral staging container so production confirm starts cleanly.
        let _ = crate::v2_hub::run_local_engine_cmd(
            &engine_bin,
            &["compose", "-p", &verify_proj, "-f", &cf_str, "down"],
            Duration::from_secs(30),
        )
        .await;

        let now = Utc::now().to_rfc3339();
        let app_name = task_idx
            .and_then(|i| tasks[i].continuation_ticket.as_ref().and_then(|t| t.app_name.clone()))
            .or_else(|| task_idx.map(|i| tasks[i].repo_name.clone()))
            .or_else(|| ade_idx.map(|i| assignments[i].title.clone()))
            .unwrap_or_else(|| clean_tid.to_string());
        let host_id = task_idx
            .and_then(|i| tasks[i].continuation_ticket.as_ref().map(|t| t.target_host_id.clone()))
            .or_else(|| {
                ade_idx.and_then(|i| {
                    assignments[i]
                        .continuation_ticket
                        .as_ref()
                        .map(|t| t.target_host_id.clone())
                })
            })
            .unwrap_or_else(|| "local".to_string());
        let host_port = probe_port.unwrap_or(8080);

        if let Some(i) = task_idx {
            tasks[i].status = "waiting_rules".to_string();
            tasks[i].synthesized_compose_path = Some(cf_str.clone());
            tasks[i].workspace_path = Some(staging_dir.to_string_lossy().to_string());
            tasks[i].progress_logs.push(format!(
                "[{now}] 部署配方已通过安全审计与实机探活，等待人类 L3 确认上线 ({})",
                summary.unwrap_or("verified")
            ));
            tasks[i].updated_at = now.clone();
            atomic_write_json(&tpl_tasks_file, &tasks)
                .map_err(|e| io_err(format!("保存部署配方验证结果失败: {e}")))?;
        }
        if let Some(i) = ade_idx {
            assignments[i].status = "review_needed".to_string();
            assignments[i].worktree_path = Some(staging_dir.to_string_lossy().to_string());
            assignments[i].interactions.push(format!(
                "[{now}] [DEPLOY RECIPE VERIFIED -> L3 APPROVAL] {}",
                summary.unwrap_or("Compose verified cleanly")
            ));
            assignments[i].updated_at = now.clone();
            let _ = self.upsert_linked_fade_task_from_ade(&assignments[i]);
            let _ = self.rewrite_ade_task_markdown(&assignments[i]);
            atomic_write_json(&ade_tasks_file, &assignments)
                .map_err(|e| io_err(format!("保存 ADE 续接状态失败: {e}")))?;
        }

        let reg = self.load_fade_registry()?;
        let req_id = self.enqueue_l3_human_confirmation(
            "deploy.continuation.confirm_app",
            Some(&staging_dir.to_string_lossy()),
            &json!({
                "workspace_id": reg.active_workspace_id,
                "task_id": clean_tid,
                "app_name": app_name,
                "target_host_id": host_id,
                "host_port": host_port,
                "worktree_path": staging_dir.to_string_lossy(),
                "compose_yaml": resolved_compose,
            }),
        )?;

        Ok(json!({
            "verified": true,
            "task_id": clean_tid,
            "compose_path": cf_str,
            "l3_request_id": req_id,
            "review_needed": true,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn handle_deploy_continuation_confirm_app(
        &self,
        caller: &CallerContext,
        workspace_id: &str,
        task_id: &str,
        app_name: &str,
        target_host_id: &str,
        host_port: u16,
        worktree_path: Option<&str>,
        compose_yaml: Option<&str>,
    ) -> Result<Value, CommandError> {
        let clean_name = app_name.trim();
        let clean_tid = task_id.trim();
        if clean_name.is_empty() || clean_tid.is_empty() {
            return Err(bad_req("app_name 和 task_id 不能为空"));
        }

        let reg = self.load_fade_registry()?;
        let ws_id = if workspace_id.trim().is_empty() {
            reg.active_workspace_id.clone()
        } else {
            workspace_id.trim().to_string()
        };
        let store_dir = self.v2_store_dir_for_ws(&ws_id)?;
        let tpl_tasks_file = store_dir.join("template-install-tasks.json");
        let ade_tasks_file = store_dir.join("ade-assignments.json");

        let mut loaded_tpl_tasks: Vec<TemplateInstallTask> = if tpl_tasks_file.is_file() {
            serde_json::from_str(&fs::read_to_string(&tpl_tasks_file).unwrap_or_default())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut loaded_ade_tasks: Vec<AdeTaskAssignment> = if ade_tasks_file.is_file() {
            serde_json::from_str(&fs::read_to_string(&ade_tasks_file).unwrap_or_default())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let matched_tpl = loaded_tpl_tasks.iter().find(|t| t.task_id == clean_tid);
        let matched_ade = loaded_ade_tasks.iter().find(|a| {
            a.assignment_id == clean_tid
                || a.item_id == clean_tid
                || a.continuation_ticket
                    .as_ref()
                    .is_some_and(|tk| tk.task_id == clean_tid)
        });
        let task_was_recipe_verified = matched_tpl
            .is_some_and(|t| t.status == "waiting_rules" || t.synthesized_compose_path.is_some())
            || matched_ade.is_some_and(|a| a.status == "review_needed");

        // 1. Resolve verified compose_yaml from explicit param, worktree_path, or continuation task record
        let mut resolved_compose_yaml: Option<String> = compose_yaml
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if resolved_compose_yaml.is_none()
            && let Some(wt) = worktree_path.map(str::trim).filter(|s| !s.is_empty())
        {
            let wt_dir = PathBuf::from(wt);
            for cand in ["deploy/docker-compose.yml", "docker-compose.yml", "compose.yml"] {
                let p = wt_dir.join(cand);
                if p.is_file()
                    && let Ok(txt) = fs::read_to_string(&p)
                    && !txt.trim().is_empty()
                {
                    resolved_compose_yaml = Some(txt);
                    break;
                }
            }
        }
        if resolved_compose_yaml.is_none()
            && let Some(t) = matched_tpl
        {
            if let Some(ref sp) = t.synthesized_compose_path
                && Path::new(sp).is_file()
                && let Ok(txt) = fs::read_to_string(sp)
                && !txt.trim().is_empty()
            {
                resolved_compose_yaml = Some(txt);
            } else if let Some(ref wp) = t.workspace_path {
                let wp_dir = PathBuf::from(wp);
                for cand in ["deploy/docker-compose.yml", "docker-compose.yml", "compose.yml"] {
                    let p = wp_dir.join(cand);
                    if p.is_file()
                        && let Ok(txt) = fs::read_to_string(&p)
                        && !txt.trim().is_empty()
                    {
                        resolved_compose_yaml = Some(txt);
                        break;
                    }
                }
            }
        }
        if resolved_compose_yaml.is_none()
            && let Some(a) = matched_ade
        {
            let candidate_dirs: Vec<String> = [
                a.worktree_path.clone(),
                a.continuation_ticket
                    .as_ref()
                    .and_then(|tk| tk.worktree_path.clone()),
            ]
            .into_iter()
            .flatten()
            .collect();
            'ade_outer: for d in candidate_dirs {
                let dir = PathBuf::from(d);
                for cand in ["deploy/docker-compose.yml", "docker-compose.yml", "compose.yml"] {
                    let p = dir.join(cand);
                    if p.is_file()
                        && let Ok(txt) = fs::read_to_string(&p)
                        && !txt.trim().is_empty()
                    {
                        resolved_compose_yaml = Some(txt);
                        break 'ade_outer;
                    }
                }
            }
        }

        if let Some(ref yaml) = resolved_compose_yaml {
            let (passed_sec, findings, _) = crate::v2_hub::audit_container_blueprint(yaml, None);
            if !passed_sec {
                let msgs: Vec<String> = findings
                    .iter()
                    .map(|f| format!("[{}] {}", f.rule_id, f.title))
                    .collect();
                return Err(CommandError {
                    code: ErrorCode::ValidationFailed,
                    message: format!("Compose 安全预检未通过: {}", msgs.join("; ")),
                    hint: "请修复 Compose 后再确认入库。".to_string(),
                    retryable: false,
                });
            }
        }

        let eff_host = if target_host_id.trim().is_empty() {
            matched_tpl
                .and_then(|t| t.continuation_ticket.as_ref().map(|tk| tk.target_host_id.clone()))
                .or_else(|| {
                    matched_ade.and_then(|a| {
                        a.continuation_ticket
                            .as_ref()
                            .map(|tk| tk.target_host_id.clone())
                    })
                })
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "local".to_string())
        } else {
            target_host_id.trim().to_string()
        };
        let eff_port = if host_port > 0 {
            host_port
        } else {
            matched_tpl
                .and_then(|t| t.continuation_ticket.as_ref().and_then(|tk| tk.host_port))
                .or_else(|| {
                    matched_ade.and_then(|a| a.continuation_ticket.as_ref().and_then(|tk| tk.host_port))
                })
                .filter(|&p| p > 0)
                .unwrap_or(8080)
        };

        let typed_res = self
            .handle_fade_command(
                caller,
                CommandRequest::FadeAppRegisterTyped {
                    workspace_id: ws_id.clone(),
                    app_id: None,
                    app_name: clean_name.to_string(),
                    app_type: wpmmcc_protocol::FadeAppType::ContainerService,
                    shortcut_spec: None,
                    data_connection_spec: None,
                    target_host_id: Some(eff_host.clone()),
                    host_port: Some(eff_port),
                    source_template_id: None,
                    source_project_id: None,
                    workflow_node_descriptor: None,
                },
            )
            .await?;

        let registered_app: wpmmcc_protocol::FadeApplication =
            serde_json::from_value(typed_res["application"].clone())
                .map_err(|e| io_err(format!("解析已注册应用记录失败: {e}")))?;
        let app_id = registered_app.app_id.clone();

        // 2. Materialize compose_yaml into managed app runtime directory (and worktree_path if requested)
        let runtime_dir = if let Some(wt) = worktree_path.map(str::trim).filter(|s| !s.is_empty()) {
            PathBuf::from(wt)
        } else {
            self.fade_workspace_dir(&ws_id).join("apps").join(&app_id)
        };
        fs::create_dir_all(runtime_dir.join("deploy"))
            .map_err(|e| io_err(format!("创建应用运行目录失败: {e}")))?;
        let managed_app_dir = self.fade_workspace_dir(&ws_id).join("apps").join(&app_id);
        fs::create_dir_all(managed_app_dir.join("deploy"))
            .map_err(|e| io_err(format!("创建受管应用目录失败: {e}")))?;

        let mut materialized_compose_path: Option<PathBuf> = None;
        if let Some(ref yaml) = resolved_compose_yaml {
            let p1 = runtime_dir.join("deploy").join("docker-compose.yml");
            atomic_write_bytes(&p1, yaml.as_bytes())
                .map_err(|e| io_err(format!("写入运行目录 Compose 文件失败: {e}")))?;
            if managed_app_dir != runtime_dir {
                let p2 = managed_app_dir.join("deploy").join("docker-compose.yml");
                let _ = atomic_write_bytes(&p2, yaml.as_bytes());
            }
            materialized_compose_path = Some(p1);
        }

        // 3. Start container stack (`ensure_local_docker_image_smart` + `compose up -d` for local; Bastion / SSH for remote)
        let rel_id = format!("frel_{}", &Uuid::new_v4().simple().to_string()[..10]);
        let dep_id = format!("fdep_{}", &Uuid::new_v4().simple().to_string()[..10]);
        let driver_kind = if eff_host == "local" {
            "docker_compose".to_string()
        } else {
            "remote_ssh_compose".to_string()
        };

        let mut runtime_state = "planned".to_string();
        let mut health_state = "unknown".to_string();
        let mut engine_cid: Option<String> = None;
        let mut start_error: Option<String> = None;

        if let Some(ref yaml) = resolved_compose_yaml {
            if eff_host == "local" {
                let port_bindable = std::net::TcpListener::bind(("127.0.0.1", eff_port)).is_ok();
                let should_attempt_live_unit_compose = !cfg!(test)
                    || task_was_recipe_verified
                    || std::env::var_os("WPMMCC_TEST_LIVE_DOCKER_CONFIRM").is_some();
                if let Some((bin, _)) = crate::fade_runtime::probe_live_container_engine() {
                    if should_attempt_live_unit_compose && port_bindable {
                        let cpath = materialized_compose_path
                            .as_ref()
                            .expect("materialized compose path");
                        let slug = format!("wpmmcc-{}", dep_id.replace('_', "-"));
                        match self
                            .start_custom_local_compose_stack(
                                &bin,
                                &runtime_dir,
                                cpath,
                                yaml,
                                &slug,
                                eff_port,
                            )
                            .await
                        {
                            Ok(cid) => {
                                runtime_state = "runtime_running".into();
                                health_state = "business_healthy".into();
                                engine_cid = Some(cid);
                            }
                            Err(e) => {
                                if !cfg!(test) && task_was_recipe_verified {
                                    return Err(e);
                                }
                                runtime_state = "stopped".into();
                                start_error = Some(e.message);
                            }
                        }
                    } else {
                        runtime_state = "stopped".into();
                        if !port_bindable {
                            start_error = Some(format!("local port {eff_port} busy during confirm"));
                        }
                    }
                } else {
                    runtime_state = "engine_unavailable".into();
                    start_error = Some("local container engine unavailable".into());
                }
            } else {
                let ws_is_org = reg
                    .workspaces
                    .iter()
                    .find(|w| w.workspace_id == ws_id)
                    .is_some_and(|w| w.workspace_type == wpmmcc_protocol::FadeWorkspaceType::Organization);
                if ws_is_org {
                    let bastion_req = wpmmcc_protocol::OrgBastionExecRequest {
                        host_id: eff_host.clone(),
                        action: "deploy".to_string(),
                        container_id: None,
                        compose_action: Some("up".to_string()),
                        compose_yaml: Some(yaml.clone()),
                        service_name: Some(app_id.clone()),
                        tail_lines: None,
                    };
                    match self.call_org_bastion(caller, "deploy", &bastion_req).await {
                        Ok(Some(resp)) if resp.ok => {
                            runtime_state = "runtime_running".into();
                            health_state = "business_healthy".into();
                            engine_cid = Some(format!("bastion_{dep_id}"));
                        }
                        Ok(Some(resp)) => {
                            runtime_state = "stopped".into();
                            start_error = Some(resp.stderr_redacted);
                        }
                        Ok(None) => {
                            runtime_state = "engine_unavailable".into();
                            start_error = Some("org bastion not configured".into());
                        }
                        Err(e) => {
                            return Err(e);
                        }
                    }
                } else {
                    runtime_state = "planned".into();
                }
            }
        }

        // 4. Persist active `FadeRelease` + `FadeDeployment` in `part` and `ManagedContainerRecord` in `containers.json`
        let now = Utc::now().to_rfc3339();
        let digest = resolved_compose_yaml
            .as_ref()
            .map(|y| {
                use sha2::{Digest, Sha256};
                format!("{:x}", Sha256::digest(y.as_bytes()))
            })
            .unwrap_or_else(|| "no_compose".to_string());

        let mut part = self.load_workspace_partition(&ws_id)?;
        let rel = wpmmcc_protocol::FadeRelease {
            envelope: wpmmcc_protocol::FadeAssetEnvelope {
                workspace_id: registered_app.envelope.workspace_id.clone(),
                workspace_type: registered_app.envelope.workspace_type,
                organization_id: registered_app.envelope.organization_id.clone(),
                asset_type: wpmmcc_protocol::FadeAssetType::Release,
                asset_id: rel_id.clone(),
                display_name: format!("{} v1.0.0", registered_app.name),
                owner_id: registered_app.envelope.owner_id.clone(),
                created_by: registered_app.envelope.created_by.clone(),
                policy_version: registered_app.envelope.policy_version,
                host_id: registered_app.envelope.host_id.clone(),
                remote_only: registered_app.envelope.remote_only,
                export_allowed: registered_app.envelope.export_allowed,
                created_at: now.clone(),
                updated_at: now.clone(),
            },
            release_id: rel_id.clone(),
            app_id: app_id.clone(),
            version: "1.0.0".into(),
            artifact_sha256: digest,
            source_project_id: None,
            source_checkpoint_id: None,
            entrypoint_spec: driver_kind.clone(),
            default_port: eff_port,
            notes: format!("Confirmed from deploy continuation task `{clean_tid}`"),
        };
        let access_url = if eff_host == "local" {
            format!("http://127.0.0.1:{eff_port}")
        } else {
            format!("http://{eff_host}:{eff_port}")
        };
        let mut dep = wpmmcc_protocol::FadeDeployment {
            envelope: wpmmcc_protocol::FadeAssetEnvelope {
                workspace_id: registered_app.envelope.workspace_id.clone(),
                workspace_type: registered_app.envelope.workspace_type,
                organization_id: registered_app.envelope.organization_id.clone(),
                asset_type: wpmmcc_protocol::FadeAssetType::Deployment,
                asset_id: dep_id.clone(),
                display_name: format!("{}@{eff_host}", registered_app.name),
                owner_id: registered_app.envelope.owner_id.clone(),
                created_by: registered_app.envelope.created_by.clone(),
                policy_version: registered_app.envelope.policy_version,
                host_id: Some(eff_host.clone()),
                remote_only: eff_host != "local",
                export_allowed: registered_app.envelope.export_allowed,
                created_at: now.clone(),
                updated_at: now.clone(),
            },
            deployment_id: dep_id.clone(),
            app_id: app_id.clone(),
            release_id: rel_id.clone(),
            previous_release_id: None,
            target_host_id: eff_host.clone(),
            host_port: eff_port,
            driver_kind,
            runtime_state,
            business_health_state: health_state,
            runtime_pid: None,
            access_url: Some(access_url),
            container_id: engine_cid,
            attached_volume_ids: vec![format!("fvol_{app_id}_data")],
            last_health_checked_at: Some(now.clone()),
            last_error: start_error,
        };

        let paired_cid =
            self.sync_app_deployment_container(&ws_id, &registered_app, &dep, "1.0.0")?;
        dep.container_id = Some(paired_cid.clone());

        let mut updated_app = registered_app;
        if let Some(a_mut) = part.applications.iter_mut().find(|a| a.app_id == app_id) {
            a_mut.active_release_id = Some(rel_id.clone());
            a_mut.envelope.updated_at = now.clone();
            a_mut.workflow_node_descriptor = Some(
                crate::fade_runtime::synthesize_workflow_node_descriptor(
                    a_mut,
                    std::slice::from_ref(&dep),
                ),
            );
            updated_app = a_mut.clone();
        }
        let wf_desc = updated_app.workflow_node_descriptor.clone();
        part.releases.push(rel.clone());
        part.deployments.push(dep.clone());
        self.save_workspace_partition(&ws_id, &part)?;

        if let Some(t) = loaded_tpl_tasks.iter_mut().find(|t| t.task_id == clean_tid) {
            t.status = "completed".to_string();
            if let Some(wt) = worktree_path {
                t.workspace_path = Some(wt.to_string());
            } else {
                t.workspace_path = Some(runtime_dir.to_string_lossy().to_string());
            }
            if let Some(ref cp) = materialized_compose_path {
                t.synthesized_compose_path = Some(cp.to_string_lossy().to_string());
            }
            t.progress_logs
                .push(format!("[{now}] 人类已 L3 确认并部署正式应用 `{clean_name}` (deployment={dep_id})"));
            t.updated_at = now.clone();
            let _ = atomic_write_json(&tpl_tasks_file, &loaded_tpl_tasks);
        }
        if let Some(a) = loaded_ade_tasks.iter_mut().find(|a| {
            a.assignment_id == clean_tid
                || a.item_id == clean_tid
                || a.continuation_ticket
                    .as_ref()
                    .is_some_and(|tk| tk.task_id == clean_tid)
        }) {
            a.status = "resolved".to_string();
            a.updated_at = now.clone();
            let _ = self.upsert_linked_fade_task_from_ade(a);
            let _ = self.rewrite_ade_task_markdown(a);
            let _ = atomic_write_json(&ade_tasks_file, &loaded_ade_tasks);
        }

        let _ = self.emit_scoped(
            wpmmcc_protocol::BusEvent::L3_APPROVAL_GRANTED,
            None,
            None,
            None,
            json!({
                "command_id": "deploy.continuation.confirm_app",
                "task_id": clean_tid,
                "app_id": app_id,
                "deployment_id": dep_id,
                "container_id": paired_cid,
                "app_name": clean_name,
            }),
        );

        Ok(json!({
            "confirmed": true,
            "workspace_id": ws_id,
            "task_id": clean_tid,
            "application": updated_app,
            "release": rel,
            "deployment": dep,
            "container_id": paired_cid,
            "compose_path": materialized_compose_path,
            "workflow_node_descriptor": wf_desc,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn capture_deploy_failure_continuation(
        &self,
        repo_url: &str,
        target_host_id: &str,
        app_name: Option<&str>,
        host_port: Option<u16>,
        completed_steps: Vec<String>,
        stuck_step: &str,
        raw_log: &str,
        worktree_path: Option<String>,
    ) -> Result<wpmmcc_protocol::DeployContinuationTicket, CommandError> {
        let store_dir = self.v2_store_dir_pub()?;
        let extra_secrets = self.collect_integration_extra_secrets(&store_dir);
        // MUST redact secrets BEFORE truncating to 64 KiB!
        let redacted = redact_sensitive_log(raw_log, &extra_secrets);
        let truncated_log = truncate_redacted_64k(&redacted);

        let tid = format!("ttask_{}", &Uuid::new_v4().simple().to_string()[..10]);
        let aid = format!("ade_{}", &Uuid::new_v4().simple().to_string()[..10]);
        let worktree_path = Some(match worktree_path.filter(|s| !s.trim().is_empty()) {
            Some(wt) => wt,
            None => {
                let default_wt = store_dir.join("worktrees").join(&tid);
                let _ = fs::create_dir_all(&default_wt);
                default_wt.to_string_lossy().into_owned()
            }
        });
        let derived_project_dir = worktree_path
            .as_deref()
            .and_then(|wt| {
                let wt_p = Path::new(wt);
                let parent = wt_p.parent()?;
                if parent.file_name().and_then(|s| s.to_str()) == Some("worktrees") {
                    let grand = parent.parent()?;
                    if grand.file_name().and_then(|s| s.to_str()) == Some(".wpmmcc-dev") {
                        return grand.parent().map(|p| p.to_string_lossy().into_owned());
                    }
                }
                None
            })
            .or_else(|| worktree_path.clone())
            .unwrap_or_else(|| store_dir.to_string_lossy().to_string());
        let now = Utc::now().to_rfc3339();
        let ticket = wpmmcc_protocol::DeployContinuationTicket {
            task_id: tid.clone(),
            completed_steps,
            stuck_step: stuck_step.to_string(),
            redacted_log_summary: truncated_log,
            acceptance_criteria: vec![
                "通过 Compose SEC-001~006 最小权限安全审计".to_string(),
                "容器成功启动并保持 running 状态".to_string(),
                "HTTP/TCP 健康探活返回 200/就绪".to_string(),
            ],
            repo_url: repo_url.to_string(),
            target_host_id: target_host_id.to_string(),
            worktree_path: worktree_path.clone(),
            assignment_id: Some(aid.clone()),
            app_name: app_name.map(str::to_string),
            host_port,
        };

        let tpl_tasks_file = store_dir.join("template-install-tasks.json");
        let docs_dir = store_dir.join("install-task-docs");
        let _ = fs::create_dir_all(&docs_dir);
        let doc_path = docs_dir.join(format!("{tid}.md"));
        let _ = atomic_write_bytes(
            &doc_path,
            format!(
                "# Git 部署续接任务单 ({tid})\n\n- Repo: `{repo_url}`\n- Stuck Step: `{stuck_step}`\n\n## Redacted Log Summary\n```\n{}\n```\n",
                ticket.redacted_log_summary
            )
            .as_bytes(),
        );
        let mut tpl_tasks: Vec<TemplateInstallTask> = if tpl_tasks_file.is_file() {
            serde_json::from_str(&fs::read_to_string(&tpl_tasks_file).unwrap_or_default())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let repo_label = app_name
            .map(str::to_string)
            .unwrap_or_else(|| repo_url.rsplit('/').next().unwrap_or("git-deploy").to_string());
        let integrations = self.load_integrations_store_pub(&store_dir.join("integrations-vault.json")).ok();
        let default_agent = integrations
            .as_ref()
            .and_then(|s| s.view.default_handoff_agent_id.clone())
            .unwrap_or_else(|| "claude-code".to_string());
        let auto_handoff = integrations
            .as_ref()
            .is_some_and(|s| s.view.auto_handoff_deploy_failure && s.view.default_handoff_agent_id.is_some());

        tpl_tasks.insert(
            0,
            TemplateInstallTask {
                task_id: tid.clone(),
                repo_name: repo_label.clone(),
                git_url: repo_url.to_string(),
                container_id: None,
                assigned_agent_id: default_agent.clone(),
                status: "pending".to_string(),
                rules_text: format!("在隔离工作树修复卡在 `{stuck_step}` 的 Git 部署配方，通过 SEC-001~006 审计并调用 deploy_recipe_submit 提交验证。"),
                requirements_text: ticket.acceptance_criteria.join("\n"),
                task_doc_path: doc_path.to_string_lossy().to_string(),
                progress_logs: vec![format!("[{now}] 自动捕获 Git 部署失败现场，生成续接工单 {tid}")],
                workspace_path: worktree_path.clone(),
                synthesized_compose_path: None,
                active_account_used: None,
                continuation_ticket: Some(ticket.clone()),
                created_at: now.clone(),
                updated_at: now.clone(),
            },
        );
        let _ = atomic_write_json(&tpl_tasks_file, &tpl_tasks);

        let ade_tasks_file = store_dir.join("ade-assignments.json");
        let task_docs_dir = store_dir.join("ade-task-docs");
        let _ = fs::create_dir_all(&task_docs_dir);
        let mut assignments: Vec<AdeTaskAssignment> = if ade_tasks_file.is_file() {
            serde_json::from_str(&fs::read_to_string(&ade_tasks_file).unwrap_or_default())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let derived_project_dir_for_launch = derived_project_dir.clone();
        let mut rec = AdeTaskAssignment {
            assignment_id: aid.clone(),
            scope_kind: "application".to_string(),
            target_id: target_host_id.to_string(),
            project_id: tid.clone(),
            project_dir: derived_project_dir,
            app_id: None,
            deployment_id: None,
            lifecycle_mode: "one_shot_ops".to_string(),
            item_kind: "deploy_continuation".to_string(),
            task_category: Some("deploy_continuation".to_string()),
            item_id: tid.clone(),
            title: format!("Deploy Continuation: {repo_label}"),
            assigned_agent_id: default_agent.clone(),
            container_id: None,
            env_stage: Some("staging".to_string()),
            execution_rules: format!("修复并提交 {repo_url} 的合法 Compose 配方 ({stuck_step})"),
            status: "assigned".to_string(),
            task_doc_path: task_docs_dir.join(format!("{aid}.md")).to_string_lossy().to_string(),
            interactions: vec![format!("[{now}] 部署失败续接工单 {tid} 已入队")],
            worktree_path,
            changed_files: vec![],
            diff_patch: String::new(),
            review_comments: vec![],
            active_account_used: None,
            safety_checkpoint_path: None,
            bound_skills: vec![],
            last_run_logs: vec![],
            followup_rounds: 0,
            last_health_snapshot: Some(stuck_step.to_string()),
            linked_fade_task_id: None,
            continuation_ticket: Some(ticket.clone()),
            updated_at: now,
        };
        if let Ok(ftid) = self.upsert_linked_fade_task_from_ade(&rec) {
            rec.linked_fade_task_id = Some(ftid);
        }
        let _ = self.rewrite_ade_task_markdown(&rec);
        assignments.insert(0, rec);
        let _ = atomic_write_json(&ade_tasks_file, &assignments);

        let _ = self.emit_scoped(
            wpmmcc_protocol::BusEvent::DEPLOY_CONTINUATION_SUGGESTED,
            None,
            None,
            None,
            serde_json::to_value(&ticket).unwrap_or_default(),
        );

        if auto_handoff {
            let _ = self
                .handle_task_agent_launch(
                    Some(Path::new(&derived_project_dir_for_launch)),
                    Some(&tid),
                    Some(&aid),
                    &default_agent,
                    None,
                    None,
                    &[],
                )
                .await;
        }

        Ok(ticket)
    }

    fn collect_integration_extra_secrets(&self, store_dir: &Path) -> Vec<String> {
        self.load_integrations_store_pub(&store_dir.join("integrations-vault.json"))
            .map(|int_store| {
                let mut out = vec![
                    int_store.oss_secret_key,
                    int_store.r2_secret_key,
                    int_store.cf_tunnel_token,
                ];
                out.extend(int_store.git_tokens.into_values());
                out
            })
            .unwrap_or_default()
    }

    fn enqueue_l3_human_confirmation(
        &self,
        command_id: &str,
        project_dir: Option<&str>,
        payload: &Value,
    ) -> Result<String, CommandError> {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let req_id = format!("l3_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let request_json = serde_json::to_string(payload)
            .map_err(|e| io_err(format!("序列化 L3 待审批载荷失败: {e}")))?;
        let params_sha = format!("{:x}", Sha256::digest(request_json.as_bytes()));
        let row = wpmmcc_pm_engine::index::L3PendingRequest {
            request_id: req_id.clone(),
            command_id: command_id.to_string(),
            project_dir: project_dir.map(str::to_string),
            project_scope: project_dir.unwrap_or("global").to_string(),
            params_sha256: params_sha,
            request_json,
            created_at_ms: now_ms,
            expires_at_ms: now_ms + 30 * 60 * 1000,
            status: "pending".to_string(),
        };
        let outcome = self
            .index
            .insert_pending_l3_request(&row)
            .map_err(crate::pm_err_to_cmd_err)?;
        let final_id = match outcome {
            wpmmcc_pm_engine::index::InsertPendingL3Outcome::Inserted { request_id }
            | wpmmcc_pm_engine::index::InsertPendingL3Outcome::Merged { request_id } => request_id,
        };
        let _ = self.emit_scoped(
            wpmmcc_protocol::BusEvent::L3_APPROVAL_REQUESTED,
            None,
            None,
            None,
            json!({
                "request_id": final_id,
                "command_id": command_id,
                "project_dir": project_dir,
            }),
        );
        Ok(final_id)
    }
}

fn build_agent_command(bin_path: &Path) -> tokio::process::Command {
    #[cfg(target_os = "windows")]
    if let Some(ext) = bin_path.extension().and_then(|s| s.to_str())
        && (ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat"))
    {
        let mut cmd = tokio::process::Command::new("cmd.exe");
        cmd.arg("/C").arg(bin_path);
        return cmd;
    }
    tokio::process::Command::new(bin_path)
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
        let bus = CommandBus::new_test_unlocked(prof);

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
                    passphrase: None,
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
                    scope_kind: None,
                    target_project_dir: None,
                    app_id: None,
                    deployment_id: None,
                    lifecycle_mode: None,
                    item_kind: "board_task".into(),
                    item_id: "TASK-88".into(),
                    title: "Implement precision currency rounding".into(),
                    assigned_agent_id: "wpmmcc-mock-agent".into(),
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

    #[tokio::test]
    async fn r11_r12_missing_and_unauth_agents_fail_closed_without_mock_fallback() {
        let tmp = std::env::temp_dir().join(format!("wpmmcc-r11-block-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let prof = ProfileConfig::resolve_with_home(&tmp, Some("r11block"));
        let bus = CommandBus::new(prof);
        let proj_dir = tmp.join("proj");
        let _ = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj_dir.to_string_lossy().to_string(),
                    name: "R11 Fail Closed".into(),
                    profile: ProjectProfile::Web,
                    overwrite: true,
                },
            )
            .await;

        let assign_missing = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::AdeTaskAssign {
                    scope_kind: Some("project".into()),
                    target_project_dir: None,
                    app_id: None,
                    deployment_id: None,
                    lifecycle_mode: None,
                    item_kind: "board_task".into(),
                    item_id: "TASK-BLOCK".into(),
                    title: "Missing agent must fail closed".into(),
                    assigned_agent_id: "claude-code".into(),
                    container_id: None,
                    env_stage: None,
                    execution_rules: "Must fail closed if claude CLI absent or unauth".into(),
                    status: None,
                    follow_up_message: None,
                },
            )
            .await;
        assert!(assign_missing.ok);
        let aid = assign_missing.data.unwrap()["assignment"]["assignment_id"]
            .as_str()
            .unwrap()
            .to_string();

        if resolve_cli_binary_path("claude", &dirs::home_dir().unwrap_or_default()).is_none() {
            let exec_missing = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&proj_dir),
                    CommandRequest::AdeTaskExecute {
                        assignment_id: aid,
                        simulate_quota_failover: Some(false),
                        bound_skill_ids: None,
                    },
                )
                .await;
            assert!(!exec_missing.ok, "absent claude CLI MUST fail closed");
            let err_msg = exec_missing.error.unwrap().message;
            assert!(err_msg.contains("[BLOCKED]"), "expected [BLOCKED] in {err_msg}");
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    #[ignore = "Requires live configured local antigravity CLI; run explicitly for live R11 verification"]
    async fn r11_real_agy_worktree_execute_test_and_merge_when_ready() {
        let home = dirs::home_dir().unwrap_or_default();
        let pf = probe_agent_execution_preflight("antigravity", &home, None);
        if !pf.task_execution_supported {
            return;
        }
        let tmp = std::env::temp_dir().join(format!("wpmmcc-r11-agy-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let prof = ProfileConfig::resolve_with_home(&tmp, Some("r11agy"));
        let bus = CommandBus::new(prof);
        let proj_dir = tmp.join("proj");
        let _ = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj_dir.to_string_lossy().to_string(),
                    name: "R11 Real Agy".into(),
                    profile: ProjectProfile::Web,
                    overwrite: true,
                },
            )
            .await;
        fs::create_dir_all(proj_dir.join("src")).unwrap();
        fs::create_dir_all(proj_dir.join("tests")).unwrap();
        fs::write(
            proj_dir.join("src/calc.mjs"),
            "export function sum(a, b) { return a - b; }\n",
        )
        .unwrap();
        fs::write(
            proj_dir.join("tests/calc.test.mjs"),
            "import assert from 'node:assert/strict';\nimport { sum } from '../src/calc.mjs';\nassert.equal(sum(2, 3), 5);\n",
        )
        .unwrap();

        let assign_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::AdeTaskAssign {
                    scope_kind: Some("project".into()),
                    target_project_dir: None,
                    app_id: None,
                    deployment_id: None,
                    lifecycle_mode: Some("stateful_worktree".into()),
                    item_kind: "board_task".into(),
                    item_id: "TASK-AGY-1".into(),
                    title: "Fix sum(a, b) in src/calc.mjs to return a + b".into(),
                    assigned_agent_id: "antigravity".into(),
                    container_id: None,
                    env_stage: Some("dev".into()),
                    execution_rules: "Edit src/calc.mjs so sum(a, b) returns a + b. Do not modify tests/calc.test.mjs.".into(),
                    status: None,
                    follow_up_message: None,
                },
            )
            .await;
        assert!(assign_res.ok, "assign failed: {:?}", assign_res.error);
        let aid = assign_res.data.unwrap()["assignment"]["assignment_id"]
            .as_str()
            .unwrap()
            .to_string();

        let exec_res = bus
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
        assert!(exec_res.ok, "real agy ade execute failed: {:?}", exec_res.error);
        let exec_data = exec_res.data.unwrap();
        assert_eq!(exec_data["assignment"]["status"], "review_needed");
        assert!(exec_data["assignment"]["diff_patch"].as_str().unwrap().contains("a + b"));
        assert_eq!(exec_data["worktree_test"]["executed"], true);
        assert_eq!(exec_data["worktree_test"]["passed"], true);

        let approve_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::AdeTaskReview {
                    assignment_id: aid,
                    decision: "approve_merge".into(),
                    reviewer_note: Some("Verified real agy diff and node --test".into()),
                    line_comments: vec![],
                },
            )
            .await;
        assert!(approve_res.ok, "approve_merge failed: {:?}", approve_res.error);
        let merged_src = fs::read_to_string(proj_dir.join("src/calc.mjs")).unwrap();
        assert!(merged_src.contains("a + b"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn merge_private_no_proxy_preserves_existing_and_adds_rfc1918_ranges() {
        let merged = CommandBus::merge_private_no_proxy(
            Some("corp.internal,127.0.0.1"),
            Some("LOCALHOST,.svc.cluster.local"),
        );
        let items: Vec<&str> = merged.split(',').collect();
        assert!(items.contains(&"corp.internal"));
        assert!(items.contains(&".svc.cluster.local"));
        assert!(items.contains(&"127.0.0.1"));
        assert!(items.iter().any(|x| x.eq_ignore_ascii_case("localhost")));
        assert!(items.contains(&"10.0.0.0/8"));
        assert!(items.contains(&"172.16.0.0/12"));
        assert!(items.contains(&"192.168.0.0/16"));
        // Deduplicated localhost & 127.0.0.1
        assert_eq!(items.iter().filter(|x| **x == "127.0.0.1").count(), 1);
        assert_eq!(
            items.iter().filter(|x| x.eq_ignore_ascii_case("localhost")).count(),
            1
        );
    }

    #[tokio::test]
    async fn unconfigured_or_unknown_external_agent_always_fails_closed() {
        let tmp = std::env::temp_dir().join(format!("wpmmcc-r11-unk-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let prof = ProfileConfig::resolve_with_home(&tmp, Some("r11unk"));
        let bus = CommandBus::new(prof);
        let proj_dir = tmp.join("proj");
        let _ = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj_dir.to_string_lossy().to_string(),
                    name: "R11 Unknown Agent".into(),
                    profile: ProjectProfile::Web,
                    overwrite: true,
                },
            )
            .await;

        let assign_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::AdeTaskAssign {
                    scope_kind: Some("project".into()),
                    target_project_dir: None,
                    app_id: None,
                    deployment_id: None,
                    lifecycle_mode: None,
                    item_kind: "board_task".into(),
                    item_id: "TASK-UNK-1".into(),
                    title: "Unknown agent fail closed".into(),
                    assigned_agent_id: "nonexistent-cli-agent".into(),
                    container_id: None,
                    env_stage: None,
                    execution_rules: "Must fail closed without fallback".into(),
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

        let exec_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::AdeTaskExecute {
                    assignment_id: aid,
                    simulate_quota_failover: Some(false),
                    bound_skill_ids: None,
                },
            )
            .await;
        assert!(!exec_res.ok);
        assert!(exec_res.error.unwrap().message.contains("[BLOCKED]"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    #[ignore = "Requires live configured local external CLIs (droid, codex, claude, opencode); run explicitly for R11/R12 live verification"]
    async fn r11_real_multi_cli_ade_worktree_execute_review_and_merge() {
        let home = dirs::home_dir().unwrap_or_default();
        let all_agents = ["factory-droid", "codex", "claude-code", "opencode"];
        let selected: Vec<String> = std::env::var("WPMMCC_LIVE_AGENTS")
            .ok()
            .map(|s| {
                s.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .filter(|v: &Vec<String>| !v.is_empty())
            .unwrap_or_else(|| all_agents.iter().map(|s| (*s).to_string()).collect());

        for (idx, agent_id) in selected.iter().enumerate() {
            let agent_id = agent_id.as_str();
            eprintln!("[live-r11] starting {agent_id} ...");
            let pf = probe_agent_execution_preflight(agent_id, &home, None);
            assert!(
                pf.task_execution_supported,
                "expected {agent_id} ready for live R11/R12 verification, got: {pf:?}"
            );

            let tmp = std::env::temp_dir().join(format!(
                "wpmmcc-r11-live-{}-{}",
                agent_id,
                Uuid::new_v4().simple()
            ));
            fs::create_dir_all(&tmp).unwrap();
            let prof = ProfileConfig::resolve_with_home(&tmp, Some("r11live"));
            let bus = CommandBus::new(prof);
            let proj_dir = tmp.join("proj");
            let init_res = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::ProjectInit {
                        dir: proj_dir.to_string_lossy().to_string(),
                        name: format!("R11 Live {agent_id}"),
                        profile: ProjectProfile::Web,
                        overwrite: true,
                    },
                )
                .await;
            assert!(init_res.ok, "init failed for {agent_id}: {:?}", init_res.error);

            fs::create_dir_all(proj_dir.join("src")).unwrap();
            fs::create_dir_all(proj_dir.join("tests")).unwrap();
            fs::write(
                proj_dir.join("src/calc.mjs"),
                "export function sum(a, b) { return a - b; }\n",
            )
            .unwrap();
            fs::write(
                proj_dir.join("tests/calc.test.mjs"),
                "import assert from 'node:assert/strict';\nimport { sum } from '../src/calc.mjs';\nassert.equal(sum(2, 3), 5);\n",
            )
            .unwrap();

            let assign_res = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&proj_dir),
                    CommandRequest::AdeTaskAssign {
                        scope_kind: Some("project".into()),
                        target_project_dir: None,
                        app_id: None,
                        deployment_id: None,
                        lifecycle_mode: Some("stateful_worktree".into()),
                        item_kind: "board_task".into(),
                        item_id: format!("TASK-LIVE-{}", idx + 1),
                        title: "Fix sum(a, b) in src/calc.mjs to return a + b".into(),
                        assigned_agent_id: agent_id.to_string(),
                        container_id: None,
                        env_stage: Some("dev".into()),
                        execution_rules: "Edit ONLY src/calc.mjs so sum(a, b) returns a + b. Do not modify tests/calc.test.mjs.".into(),
                        status: None,
                        follow_up_message: None,
                    },
                )
                .await;
            assert!(assign_res.ok, "assign failed for {agent_id}: {:?}", assign_res.error);
            let aid = assign_res.data.unwrap()["assignment"]["assignment_id"]
                .as_str()
                .unwrap()
                .to_string();

            let exec1 = bus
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
            assert!(exec1.ok, "round1 execute failed for {agent_id}: {:?}", exec1.error);
            let exec1_data = exec1.data.unwrap();
            assert_eq!(exec1_data["assignment"]["status"], "review_needed");
            assert_eq!(exec1_data["worktree_test"]["executed"], true);
            assert_eq!(exec1_data["worktree_test"]["passed"], true);
            assert!(exec1_data["assignment"]["diff_patch"]
                .as_str()
                .unwrap_or("")
                .contains("a + b"));

            // Exercise REVIEW_FEEDBACK.md round-trip on factory-droid
            if agent_id == "factory-droid" {
                let req_res = bus
                    .dispatch(
                        &CallerContext::HumanUi,
                        Some(&proj_dir),
                        CommandRequest::AdeTaskReview {
                            assignment_id: aid.clone(),
                            decision: "request_changes".into(),
                            reviewer_note: Some("Add a brief comment `// sum returns a + b` above return a + b.".into()),
                            line_comments: vec![],
                        },
                    )
                    .await;
                assert!(req_res.ok, "request_changes failed: {:?}", req_res.error);
                let exec2 = bus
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
                assert!(exec2.ok, "round2 execute failed for {agent_id}: {:?}", exec2.error);
            }

            let approve_res = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&proj_dir),
                    CommandRequest::AdeTaskReview {
                        assignment_id: aid,
                        decision: "approve_merge".into(),
                        reviewer_note: Some(format!("Verified real {agent_id} diff and node --test")),
                        line_comments: vec![],
                    },
                )
                .await;
            assert!(approve_res.ok, "approve_merge failed for {agent_id}: {:?}", approve_res.error);
            let merged_src = fs::read_to_string(proj_dir.join("src/calc.mjs")).unwrap();
            assert!(merged_src.contains("a + b"));

            let _ = fs::remove_dir_all(&tmp);
        }
    }

    #[tokio::test]
    async fn phase2a_ade_claim_progress_submit_creates_l3_pending_and_never_auto_merges() {
        let tmp = std::env::temp_dir().join(format!("wpmmcc-ade-mcp-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&tmp, Some("ademcp")));
        let proj_dir = tmp.join("demo-proj");
        fs::create_dir_all(&proj_dir).unwrap();
        let init_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj_dir.to_string_lossy().to_string(),
                    name: "ADE MCP Demo".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await;
        assert!(init_res.ok, "{:?}", init_res.error);
        let pid = init_res.project_id.clone().unwrap();

        let assign_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::AdeTaskAssign {
                    scope_kind: Some("project".into()),
                    target_project_dir: None,
                    app_id: None,
                    deployment_id: None,
                    lifecycle_mode: Some("stateful_worktree".into()),
                    item_kind: "board_task".into(),
                    item_id: "card_101".into(),
                    title: "Fix Login".into(),
                    assigned_agent_id: "claude-code".into(),
                    container_id: None,
                    env_stage: Some("dev".into()),
                    execution_rules: "Must not break existing auth".into(),
                    status: None,
                    follow_up_message: None,
                },
            )
            .await;
        assert!(assign_res.ok, "{:?}", assign_res.error);
        let aid = assign_res.data.unwrap()["assignment"]["assignment_id"]
            .as_str()
            .unwrap()
            .to_string();

        let mcp_caller = CallerContext::AgentMcp {
            session_project_id: Some(pid),
            session_id: "s1".into(),
        };

        let claim_res = bus
            .dispatch(
                &mcp_caller,
                None,
                CommandRequest::AdeTaskClaim {
                    assignment_id: aid.clone(),
                    agent_id: "codex".into(),
                    note: Some("picking up via MCP".into()),
                },
            )
            .await;
        assert!(claim_res.ok, "{:?}", claim_res.error);
        assert_eq!(claim_res.data.unwrap()["assignment"]["status"], "running");

        let prog_res = bus
            .dispatch(
                &mcp_caller,
                None,
                CommandRequest::AdeTaskProgress {
                    assignment_id: aid.clone(),
                    progress_note: "updated handler".into(),
                    progress_pct: Some(70),
                },
            )
            .await;
        assert!(prog_res.ok, "{:?}", prog_res.error);

        let sub_res = bus
            .dispatch(
                &mcp_caller,
                None,
                CommandRequest::AdeTaskSubmit {
                    assignment_id: aid.clone(),
                    summary: "Ready for human review".into(),
                    changed_files: vec!["src/login.ts".into()],
                    worktree_path: None,
                },
            )
            .await;
        assert!(sub_res.ok, "{:?}", sub_res.error);
        let sub_data = sub_res.data.unwrap();
        assert_eq!(sub_data["assignment"]["status"], "review_needed");
        assert_eq!(sub_data["review_needed"], true);

        // Adversarial: AdeTaskSubmit MUST reject out-of-sandbox worktree_path before persisting it
        let outside_wt = tmp.join("outside-ade-submit");
        fs::create_dir_all(&outside_wt).unwrap();
        let bad_sub = bus
            .dispatch(
                &mcp_caller,
                None,
                CommandRequest::AdeTaskSubmit {
                    assignment_id: aid.clone(),
                    summary: "Attempt sandbox escape".into(),
                    changed_files: vec![],
                    worktree_path: Some(outside_wt.to_string_lossy().to_string()),
                },
            )
            .await;
        assert!(!bad_sub.ok);
        assert_eq!(bad_sub.error.unwrap().code, ErrorCode::GuardrailPathOutOfSandbox);
        let l3_id = sub_data["l3_request_id"].as_str().unwrap();
        let pending = bus
            .index()
            .list_pending_l3_requests(chrono::Utc::now().timestamp_millis())
            .unwrap();
        assert!(pending.iter().any(|r| r.request_id == l3_id));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn phase2a_deploy_continuation_redacts_before_truncation_and_blocks_insecure_compose() {
        let tmp = std::env::temp_dir().join(format!("wpmmcc-cont-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&tmp, Some("cont")));

        // Build > 64 KiB log with an embedded secret AFTER 64 KiB to prove redaction happens BEFORE truncation!
        // Plus a secret right at the front so redacted summary also verifies scrubbing!
        let padding = "x".repeat(70_000);
        let raw_log = format!("Authorization: Bearer ghp_SecretTokenBeforeTrunc123456\n{padding}\nend");
        let ticket = bus
            .capture_deploy_failure_continuation(
                "https://github.com/example/demo.git",
                "local",
                Some("DemoApp"),
                Some(18080),
                vec!["git_clone".into()],
                "docker_compose_up",
                &raw_log,
                None,
            )
            .await
            .unwrap();
        assert!(!ticket.redacted_log_summary.contains("ghp_SecretTokenBeforeTrunc123456"));
        assert!(ticket.redacted_log_summary.contains("TRUNCATED_AFTER_64KB_REDACTION"));

        let mcp_caller = CallerContext::AgentMcp {
            session_project_id: None,
            session_id: "s1".into(),
        };

        // Adversarial path confinement checks on MCP-exposed DeployRecipeSubmit
        let outside_dir = tmp.join("outside-host-dir");
        fs::create_dir_all(&outside_dir).unwrap();
        for bad_wt in [
            "/etc",
            "../../../etc",
            outside_dir.to_string_lossy().as_ref(),
        ] {
            let escaped = bus
                .dispatch(
                    &mcp_caller,
                    None,
                    CommandRequest::DeployRecipeSubmit {
                        task_id: ticket.task_id.clone(),
                        worktree_path: Some(bad_wt.to_string()),
                        compose_yaml: Some(
                            "services:\n  web:\n    image: node:20-alpine\n    security_opt:\n      - no-new-privileges:true\n    cap_drop:\n      - ALL\n    read_only: true\n"
                                .into(),
                        ),
                        dockerfile: None,
                        run_json: None,
                        summary: Some("path escape attempt".into()),
                    },
                )
                .await;
            assert!(!escaped.ok, "expected path rejection for {bad_wt}");
            assert_eq!(
                escaped.error.unwrap().code,
                ErrorCode::GuardrailPathOutOfSandbox,
                "bad_wt={bad_wt}"
            );
        }
        assert!(!outside_dir.join("docker-compose.yml").exists());

        // Adversarial: even if an assignment or task had a poisoned worktree_path/workspace_path on disk,
        // DeployRecipeSubmit(worktree_path = None) MUST still reject writing outside allowed_roots.
        let store_dir = bus.v2_store_dir_pub().unwrap();
        let ade_file = store_dir.join("ade-assignments.json");
        let tpl_file = store_dir.join("template-install-tasks.json");
        let mut on_disk: Vec<AdeTaskAssignment> =
            serde_json::from_str(&fs::read_to_string(&ade_file).unwrap()).unwrap();
        if let Some(item) = on_disk.iter_mut().find(|a| {
            a.assignment_id == ticket.task_id
                || a.item_id == ticket.task_id
                || a.continuation_ticket
                    .as_ref()
                    .is_some_and(|t| t.task_id == ticket.task_id)
        }) {
            item.worktree_path = Some(outside_dir.to_string_lossy().to_string());
        }
        atomic_write_json(&ade_file, &on_disk).unwrap();
        let mut tpl_on_disk: Vec<TemplateInstallTask> =
            serde_json::from_str(&fs::read_to_string(&tpl_file).unwrap()).unwrap();
        if let Some(t) = tpl_on_disk.iter_mut().find(|t| t.task_id == ticket.task_id) {
            t.workspace_path = Some(outside_dir.to_string_lossy().to_string());
        }
        atomic_write_json(&tpl_file, &tpl_on_disk).unwrap();
        let poisoned_res = bus
            .dispatch(
                &mcp_caller,
                None,
                CommandRequest::DeployRecipeSubmit {
                    task_id: ticket.task_id.clone(),
                    worktree_path: None,
                    compose_yaml: Some(
                        "services:\n  web:\n    image: node:20-alpine\n    security_opt:\n      - no-new-privileges:true\n    cap_drop:\n      - ALL\n    read_only: true\n"
                            .into(),
                    ),
                    dockerfile: None,
                    run_json: None,
                    summary: Some("poisoned worktree_path test".into()),
                },
            )
            .await;
        assert!(!poisoned_res.ok);
        assert_eq!(
            poisoned_res.error.unwrap().code,
            ErrorCode::GuardrailPathOutOfSandbox
        );
        assert!(!outside_dir.join("docker-compose.yml").exists());
        // Restore clean worktree_path/workspace_path so remaining test assertions proceed cleanly
        let mut restored: Vec<AdeTaskAssignment> =
            serde_json::from_str(&fs::read_to_string(&ade_file).unwrap()).unwrap();
        if let Some(item) = restored.iter_mut().find(|a| {
            a.assignment_id == ticket.task_id
                || a.item_id == ticket.task_id
                || a.continuation_ticket
                    .as_ref()
                    .is_some_and(|t| t.task_id == ticket.task_id)
        }) {
            item.worktree_path = None;
        }
        atomic_write_json(&ade_file, &restored).unwrap();
        let mut tpl_restored: Vec<TemplateInstallTask> =
            serde_json::from_str(&fs::read_to_string(&tpl_file).unwrap()).unwrap();
        if let Some(t) = tpl_restored.iter_mut().find(|t| t.task_id == ticket.task_id) {
            t.workspace_path = None;
        }
        atomic_write_json(&tpl_file, &tpl_restored).unwrap();

        // Insecure Compose (privileged: true) MUST fail SEC-001~006 audit in DeployRecipeSubmit.
        let bad_res = bus
            .dispatch(
                &mcp_caller,
                None,
                CommandRequest::DeployRecipeSubmit {
                    task_id: ticket.task_id.clone(),
                    worktree_path: None,
                    compose_yaml: Some("services:\n  web:\n    image: node:20\n    privileged: true\n".into()),
                    dockerfile: None,
                    run_json: None,
                    summary: Some("bad compose".into()),
                },
            )
            .await;
        assert!(!bad_res.ok);
        assert_eq!(bad_res.error.unwrap().code, ErrorCode::ValidationFailed);

        // MCP caller cannot invoke DeployContinuationConfirmApp (L3HumanOnly).
        let mcp_l3 = bus
            .dispatch(
                &mcp_caller,
                None,
                CommandRequest::DeployContinuationConfirmApp {
                    workspace_id: "personal".into(),
                    task_id: ticket.task_id.clone(),
                    app_name: "DemoApp".into(),
                    target_host_id: "local".into(),
                    host_port: 18080,
                    worktree_path: None,
                    compose_yaml: None,
                },
            )
            .await;
        assert!(!mcp_l3.ok);
        assert_eq!(mcp_l3.error.unwrap().code, ErrorCode::AuthHumanApprovalRequired);

        // HumanUi caller CAN confirm and register the FadeApplication.
        let ok_l3 = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::DeployContinuationConfirmApp {
                    workspace_id: "personal".into(),
                    task_id: ticket.task_id,
                    app_name: "DemoApp".into(),
                    target_host_id: "local".into(),
                    host_port: 18080,
                    worktree_path: None,
                    compose_yaml: Some("services:\n  web:\n    image: node:20-alpine\n    ports:\n      - '127.0.0.1:18080:3000'\n".into()),
                },
            )
            .await;
        assert!(ok_l3.ok, "{:?}", ok_l3.error);
        assert_eq!(ok_l3.data.unwrap()["application"]["app_type"], "container_service");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn phase2a_fade_app_install_direct_continuation_deploy_recipe_submit_in_personal_workspace() {
        let tmp = std::env::temp_dir().join(format!(
            "wpmmcc-fade-inst-cont-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let bus = CommandBus::new_test_unlocked(ProfileConfig::resolve_with_home(&tmp, Some("fadecont")));

        // Bind a busy local port so FadeAppInstallDirect or simulated failure happens inside personal fade/workspaces/personal/apps/<app_id>
        let personal_app_dir = bus.fade_workspace_dir("personal").join("apps").join("fapp_deadbeef01");
        fs::create_dir_all(&personal_app_dir).unwrap();
        let ticket = bus
            .capture_deploy_failure_continuation(
                "tpl_official_wordpress_site",
                "local",
                Some("PersonalApp"),
                Some(18099),
                vec!["fade.app.install_direct:validate:tpl_official_wordpress_site".into()],
                "fade.app.install_direct.start",
                "Container start failed",
                Some(personal_app_dir.to_string_lossy().into_owned()),
            )
            .await
            .unwrap();

        let mcp_caller = CallerContext::AgentMcp {
            session_project_id: None,
            session_id: "s1".into(),
        };
        // Calling deploy_recipe_submit(worktree_path: None) in personal workspace MUST NOT reject
        // `<data_dir>/fade/workspaces/personal/apps/<app_id>` with GuardrailPathOutOfSandbox!
        let submit_res = bus
            .dispatch(
                &mcp_caller,
                None,
                CommandRequest::DeployRecipeSubmit {
                    task_id: ticket.task_id,
                    worktree_path: None,
                    compose_yaml: Some(
                        "services:\n  web:\n    image: node:20-alpine\n    security_opt:\n      - no-new-privileges:true\n    cap_drop:\n      - ALL\n    read_only: true\n"
                            .into(),
                    ),
                    dockerfile: None,
                    run_json: None,
                    summary: Some("personal fade app continuation recipe".into()),
                },
            )
            .await;
        if let Some(ref err) = submit_res.error {
            assert_ne!(
                err.code,
                ErrorCode::GuardrailPathOutOfSandbox,
                "personal workspace fade app_dir was wrongly blocked by sandbox: {err:?}"
            );
        }
        assert!(
            personal_app_dir.join("docker-compose.yml").is_file(),
            "deploy_recipe_submit should stage docker-compose.yml inside personal/apps/<app_id>"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn phase2a_deploy_continuation_uses_writable_worktree_and_ignores_compose_read_only_true() {
        assert!(!is_read_only_ade_task(
            "deploy_continuation",
            "deploy_continuation",
            "Hardening requires read_only: true and cap_drop: [ALL]."
        ));
        assert!(!is_read_only_ade_task(
            "ttask_123",
            "deploy_continuation",
            "Force read_only: true in docker-compose.yml"
        ));
        assert!(!is_read_only_ade_task(
            "board_task",
            "ade",
            "Ensure docker-compose uses read_only: true and no-new-privileges:true."
        ));
        assert!(is_read_only_ade_task(
            "board_task",
            "ade",
            "Run in read_only_mode without mutating files."
        ));

        let tmp = std::env::temp_dir().join(format!(
            "wpmmcc-cont-writable-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let bus = CommandBus::new_test_unlocked(ProfileConfig::resolve_with_home(&tmp, Some("contwr")));
        let proj_dir = tmp.join("demo-proj");
        fs::create_dir_all(&proj_dir).unwrap();
        let init_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj_dir.to_string_lossy().to_string(),
                    name: "Writable Continuation".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await;
        assert!(init_res.ok, "{:?}", init_res.error);

        // 1. Trigger ContainerCreate(git_repo) failure (remote without server_id) and confirm
        //    captured worktree_path sits inside `.wpmmcc-dev/worktrees/` and `deploy_recipe_submit(None)` accepts it.
        let ctr_fail = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::ContainerCreate {
                    name: "repo-svc".into(),
                    target_kind: "remote".into(),
                    server_id: None,
                    base_preset: "node-ts".into(),
                    binding_kind: "git_repo".into(),
                    git_url: Some("https://github.com/example/repo-svc.git".into()),
                    project_id: None,
                    project_dir: Some(proj_dir.to_string_lossy().to_string()),
                    env_stage: Some("staging".into()),
                    host_port: None,
                    container_port: None,
                    compose_yaml: None,
                },
            )
            .await;
        assert!(!ctr_fail.ok);
        let msg = ctr_fail.error.unwrap().message;
        let marker = "(continuation_task=";
        let idx = msg.find(marker).expect("expected continuation_task id in error");
        let tid = msg[idx + marker.len()..].trim_end_matches(')').to_string();

        let store_dir = bus.v2_store_dir_pub().unwrap();
        let tasks: Vec<TemplateInstallTask> =
            serde_json::from_str(&fs::read_to_string(store_dir.join("template-install-tasks.json")).unwrap())
                .unwrap();
        let t = tasks.iter().find(|t| t.task_id == tid).unwrap();
        let captured_wt = t.workspace_path.as_deref().unwrap();
        let captured_wt_norm = captured_wt.replace('\\', "/");
        assert!(
            captured_wt_norm.contains(".wpmmcc-dev/worktrees/")
                || captured_wt_norm.contains("/worktrees/"),
            "unexpected worktree_path from ContainerCreate(git_repo): {captured_wt}"
        );

        let mcp_caller = CallerContext::AgentMcp {
            session_project_id: None,
            session_id: "s1".into(),
        };
        let submit_res = bus
            .dispatch(
                &mcp_caller,
                None,
                CommandRequest::DeployRecipeSubmit {
                    task_id: tid.clone(),
                    worktree_path: None,
                    compose_yaml: Some(
                        "services:\n  web:\n    image: node:20-alpine\n    security_opt:\n      - no-new-privileges:true\n    cap_drop:\n      - ALL\n    read_only: true\n"
                            .into(),
                    ),
                    dockerfile: None,
                    run_json: None,
                    summary: Some("valid hardened recipe".into()),
                },
            )
            .await;
        if let Some(ref err) = submit_res.error {
            assert_ne!(
                err.code,
                ErrorCode::GuardrailPathOutOfSandbox,
                "ContainerCreate worktree_hint should be inside sandbox: {err:?}"
            );
        }

        // 2. TaskAgentLaunch on a deploy_continuation ticket whose prompt includes `read_only: true`
        //    with `project_dir = Some(&proj_dir)` and an explicit `proj_dir/.wpmmcc-dev/worktrees/<tid>`
        //    must confine/accept it and run with `read_only == false`.
        let explicit_proj_wt = proj_dir.join(".wpmmcc-dev").join("worktrees").join(&tid);
        let launch_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::TaskAgentLaunch {
                    task_id: Some(tid.clone()),
                    assignment_id: None,
                    agent_id: "wpmmcc-mock-agent".into(),
                    worktree_path: Some(explicit_proj_wt.to_string_lossy().into_owned()),
                    prompt: Some("Compose must set security_opt: [no-new-privileges:true] and read_only: true.".into()),
                    bound_skill_ids: vec![],
                },
            )
            .await;
        assert!(launch_res.ok, "{:?}", launch_res.error);
        let ldata = launch_res.data.unwrap();
        assert_eq!(ldata["read_only"], false);
        let used_wt = ldata["worktree_path"].as_str().unwrap();
        let used_wt_norm = used_wt.replace('\\', "/");
        assert!(
            used_wt_norm.contains(".wpmmcc-dev/worktrees/") || used_wt_norm.contains("/worktrees/"),
            "deploy_continuation must not use ade-stateless-contexts: {used_wt}"
        );
        assert!(Path::new(used_wt).join(".agents/TASK_PROMPT.md").is_file());

        // Also cover TemplateInstallTask fallback (no linked AdeTaskAssignment) with project_dir forwarded.
        let standalone_tid = "ttask_tpl_only_01";
        let mut tpl_only: Vec<TemplateInstallTask> =
            serde_json::from_str(&fs::read_to_string(store_dir.join("template-install-tasks.json")).unwrap())
                .unwrap();
        let doc_path = store_dir.join("install-task-docs").join(format!("{standalone_tid}.md"));
        let _ = fs::create_dir_all(doc_path.parent().unwrap());
        let _ = fs::write(&doc_path, "# Template only task\n");
        let tpl_wt = proj_dir.join(".wpmmcc-dev").join("worktrees").join(standalone_tid);
        tpl_only.push(TemplateInstallTask {
            task_id: standalone_tid.to_string(),
            repo_name: "tpl-only".to_string(),
            git_url: proj_dir.to_string_lossy().into_owned(),
            container_id: None,
            assigned_agent_id: "wpmmcc-mock-agent".to_string(),
            status: "pending".to_string(),
            rules_text: "Fix compose with read_only: true".to_string(),
            requirements_text: "Pass SEC-001~006".to_string(),
            task_doc_path: doc_path.to_string_lossy().into_owned(),
            progress_logs: vec![],
            workspace_path: None,
            synthesized_compose_path: None,
            active_account_used: None,
            continuation_ticket: None,
            created_at: Utc::now().to_rfc3339(),
            updated_at: Utc::now().to_rfc3339(),
        });
        atomic_write_json(&store_dir.join("template-install-tasks.json"), &tpl_only).unwrap();
        let tpl_launch = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::TaskAgentLaunch {
                    task_id: Some(standalone_tid.to_string()),
                    assignment_id: None,
                    agent_id: "wpmmcc-mock-agent".into(),
                    worktree_path: Some(tpl_wt.to_string_lossy().into_owned()),
                    prompt: None,
                    bound_skill_ids: vec![],
                },
            )
            .await;
        assert!(tpl_launch.ok, "tpl-only TaskAgentLaunch with project_dir failed: {:?}", tpl_launch.error);

        let _ = fs::remove_dir_all(&tmp);
    }
}
