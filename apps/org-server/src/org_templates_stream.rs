//! 2 GiB Streaming Organization Templates & Skills Pipeline (`Phase 2D-M2`, Decision #18).
//!
//! - Applies `DefaultBodyLimit::disable()` ONLY on `POST /v1/org/templates/upload`.
//! - Streams `BodyDataStream` directly into a `0o600` temp file with `BufWriter`, enforcing
//!   `org_singleton.max_template_bytes` (default `2_147_483_648` = 2 GiB -> immediate `413` on overflow)
//!   with zero 2 GiB in-memory buffering.
//! - Computes incremental SHA-256 and streamingly validates archive entries using
//!   `wpmmcc_protocol::archive_path::{normalize, collision_key}` (rejecting `..`, symlinks, hardlinks,
//!   and case-collisions) before promoting to org server disk or org S3/OSS.
//! - Supports member draft submission (`pending_review`) -> Admin / `template_admin` review &
//!   Ed25519 signature (`signing_key`) -> explicit visibility (`all_members` | `departments` | `members`)
//!   and `ReaderStream` download (`GET /v1/org/templates/{id}/download`).

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use axum::{
    Json,
    body::{Body, Bytes},
    extract::{Path as AxumPath, Query, Request, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use futures::StreamExt;
use ring::hmac;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, BufWriter};
use tokio_util::io::ReaderStream;
use uuid::Uuid;
use wpmmcc_protocol::{
    DEFAULT_MAX_ORG_TEMPLATE_BYTES, FadeAction, FadeOrgRole, OrgTemplatePolicyDto,
    archive_path::{collision_key, normalize},
};

use crate::vault::decrypt_secret_envelope;
use crate::{
    ApiResp, AuthedOrgCaller, OrgServerState, authenticate_caller, enforce_org_action, err_json,
    ok_json, sha256_context_hex,
};

struct TempFileGuard {
    path: PathBuf,
    disarmed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            disarmed: false,
        }
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct TemplateUploadQuery {
    #[serde(default)]
    pub template_id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub resource_kind: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub visibility_mode: Option<String>,
    #[serde(default)]
    pub visible_department_ids: Option<String>,
    #[serde(default)]
    pub visible_member_ids: Option<String>,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ReviewOrgTemplateReq {
    #[serde(default = "default_true")]
    pub approved: bool,
    #[serde(default)]
    pub review_note: Option<String>,
    #[serde(default)]
    pub visibility_mode: Option<String>,
    #[serde(default)]
    pub visible_department_ids: Vec<String>,
    #[serde(default)]
    pub visible_member_ids: Vec<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateTemplatePolicyReq {
    #[serde(default)]
    pub max_template_bytes: Option<u64>,
    #[serde(default)]
    pub storage_backend: Option<String>,
    #[serde(default)]
    pub s3_bucket: Option<String>,
    #[serde(default)]
    pub s3_prefix: Option<String>,
}

fn header_str(headers: &HeaderMap, key: &str) -> Option<String> {
    headers
        .get(key)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn parse_csv_ids(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn validate_safe_slug(raw: &str, label: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 128
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        || clean == "."
        || clean == ".."
    {
        return Err(format!("{label} 包含非法字符"));
    }
    Ok(clean.to_string())
}

fn normalize_visibility_mode(raw: Option<&str>) -> Result<String, String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok("all_members".to_string()),
        Some("all_members") | Some("private") => Ok("all_members".to_string()),
        Some("departments") => Ok("departments".to_string()),
        Some("members") => Ok("members".to_string()),
        Some(other) => Err(format!(
            "不支持的可见范围 `{other}`（仅支持 all_members, departments, members）"
        )),
    }
}

pub(crate) fn load_template_policy(conn: &Connection) -> Result<OrgTemplatePolicyDto, String> {
    let row: (i64, String, Option<String>, Option<String>) = conn
        .query_row(
            "SELECT max_template_bytes, storage_backend, s3_bucket, s3_prefix
             FROM org_singleton WHERE singleton_id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .map_err(|e| e.to_string())?;
    let max_bytes = u64::try_from(row.0)
        .ok()
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_MAX_ORG_TEMPLATE_BYTES);
    Ok(OrgTemplatePolicyDto {
        max_template_bytes: max_bytes,
        storage_backend: row.1,
        s3_bucket: row.2,
        s3_prefix: row.3,
    })
}

fn is_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn template_signing_message(
    org_instance_id: &str,
    template_id: &str,
    version: &str,
    archive_sha256: &str,
) -> Vec<u8> {
    format!("wpmmcc-org-template-v1:{org_instance_id}:{template_id}:{version}:{archive_sha256}")
        .into_bytes()
}

fn validate_tar_entries<R: Read>(mut archive: tar::Archive<R>) -> Result<usize, (StatusCode, &'static str, String)> {
    let mut seen_keys = HashSet::new();
    let mut file_count = 0usize;
    let entries = archive.entries().map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            "TEMPLATE_ARCHIVE_INVALID",
            format!("无法流式解析模板归档: {e}"),
        )
    })?;

    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                "TEMPLATE_ARCHIVE_INVALID",
                format!("归档条目损坏: {e}"),
            )
        })?;
        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            return Err((
                StatusCode::BAD_REQUEST,
                "TEMPLATE_SYMLINK_REJECTED",
                "安全策略拒绝模板归档中的符号链接或硬链接".to_string(),
            ));
        }
        if entry_type.is_character_special()
            || entry_type.is_block_special()
            || entry_type.is_fifo()
        {
            return Err((
                StatusCode::BAD_REQUEST,
                "TEMPLATE_ARCHIVE_INVALID",
                "模板归档包含非法设备或管道节点".to_string(),
            ));
        }

        let path_bytes = entry.path_bytes();
        let raw_path = std::str::from_utf8(&path_bytes).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "TEMPLATE_ARCHIVE_INVALID",
                "归档路径不是合法 UTF-8".to_string(),
            )
        })?;

        if entry_type.is_dir() && (raw_path == "." || raw_path == "./") {
            continue;
        }
        let norm = normalize(raw_path).map_err(|e| {
            let code = match e {
                wpmmcc_protocol::archive_path::ArchivePathError::ParentOrRoot
                | wpmmcc_protocol::archive_path::ArchivePathError::Absolute => "TEMPLATE_PATH_TRAVERSAL",
                _ => "TEMPLATE_ARCHIVE_INVALID",
            };
            (
                StatusCode::BAD_REQUEST,
                code,
                format!("归档路径 `{raw_path}` 未通过安全校验: {e}"),
            )
        })?;
        if !entry_type.is_dir() {
            let key = collision_key(&norm);
            if !seen_keys.insert(key) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "TEMPLATE_ARCHIVE_COLLISION",
                    format!("归档存在大小写/后缀冲突路径 `{}`", norm.posix),
                ));
            }
            file_count += 1;
        }
    }

    if file_count == 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            "TEMPLATE_ARCHIVE_EMPTY",
            "模板归档中不包含任何常规文件".to_string(),
        ));
    }
    Ok(file_count)
}

fn validate_uploaded_package_blocking(
    path: &Path,
    filename: Option<&str>,
) -> Result<(), (StatusCode, &'static str, String)> {
    let mut f = File::open(path).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            format!("无法打开上传临时文件: {e}"),
        )
    })?;
    let mut head = [0u8; 512];
    let n = f.read(&mut head).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            e.to_string(),
        )
    })?;
    if n == 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            "TEMPLATE_EMPTY",
            "上传模板文件不能为空".to_string(),
        ));
    }
    f.seek(SeekFrom::Start(0)).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            e.to_string(),
        )
    })?;

    let fname_lower = filename.unwrap_or("").trim().to_ascii_lowercase();
    let is_gzip_magic = n >= 2 && head[0] == 0x1f && head[1] == 0x8b;
    let is_zstd_magic = n >= 4 && head[0..4] == [0x28, 0xb5, 0x2f, 0xfd];
    let is_ustar_magic = n >= 263 && &head[257..262] == b"ustar";

    if is_gzip_magic || fname_lower.ends_with(".tar.gz") || fname_lower.ends_with(".tgz") {
        let dec = flate2::read::GzDecoder::new(f);
        validate_tar_entries(tar::Archive::new(dec))?;
        return Ok(());
    }
    if is_zstd_magic || fname_lower.ends_with(".tar.zst") {
        let dec = zstd::stream::read::Decoder::new(f).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                "TEMPLATE_ARCHIVE_INVALID",
                format!("无法解码 zstd 归档: {e}"),
            )
        })?;
        validate_tar_entries(tar::Archive::new(dec))?;
        return Ok(());
    }
    if is_ustar_magic || fname_lower.ends_with(".tar") {
        validate_tar_entries(tar::Archive::new(f))?;
        return Ok(());
    }
    if let Some(name) = filename.map(str::trim).filter(|s| !s.is_empty()) {
        normalize(name).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                "TEMPLATE_ARCHIVE_INVALID",
                format!("文件名非法: {e}"),
            )
        })?;
    }
    Ok(())
}

// ============================================================================
// Minimal SigV4 streaming helper for org_s3_oss backend
// ============================================================================

fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && b == b'/');
        if keep {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, data).as_ref().to_vec()
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

struct S3EndpointCreds {
    endpoint: String,
    bucket: String,
    region: String,
    access_key_id: String,
    secret_access_key: String,
}

fn load_org_s3_creds(
    state: &OrgServerState,
    conn: &Connection,
    policy: &OrgTemplatePolicyDto,
) -> Result<S3EndpointCreds, (StatusCode, &'static str, String)> {
    let row: Option<(String, String, String, String)> = conn
        .query_row(
            "SELECT secret_id, target_id, ciphertext_b64, nonce_b64
             FROM org_vault_secrets
             WHERE scope_kind = 'storage_s3'
             ORDER BY updated_at DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "VAULT_STORAGE", e.to_string()))?;

    let Some((secret_id, target_id, ct, nonce)) = row else {
        return Err((
            StatusCode::PRECONDITION_FAILED,
            "ORG_S3_NOT_CONFIGURED",
            "组织保险库未配置 storage_s3 对象存储凭据".to_string(),
        ));
    };
    let env = decrypt_secret_envelope(state, &secret_id, "storage_s3", &target_id, &ct, &nonce)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "VAULT_DECRYPT_FAILED", e))?;

    let endpoint = env
        .metadata
        .get("endpoint")
        .or_else(|| env.secret_fields.get("endpoint"))
        .cloned()
        .unwrap_or_default();
    let bucket = policy
        .s3_bucket
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env.metadata.get("bucket").cloned())
        .or_else(|| env.secret_fields.get("bucket").cloned())
        .unwrap_or_default();
    let region = env
        .metadata
        .get("region")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "us-east-1".to_string());
    let access_key_id = env
        .metadata
        .get("access_key_id")
        .or_else(|| env.secret_fields.get("access_key_id"))
        .cloned()
        .unwrap_or_default();
    let secret_access_key = env
        .secret_fields
        .get("secret_access_key")
        .or_else(|| env.secret_fields.get("api_token"))
        .cloned()
        .unwrap_or_default();

    if endpoint.trim().is_empty()
        || bucket.trim().is_empty()
        || access_key_id.trim().is_empty()
        || secret_access_key.trim().is_empty()
    {
        return Err((
            StatusCode::PRECONDITION_FAILED,
            "ORG_S3_NOT_CONFIGURED",
            "组织 storage_s3 凭据缺少 endpoint/bucket/access_key_id/secret_access_key".to_string(),
        ));
    }

    Ok(S3EndpointCreds {
        endpoint,
        bucket,
        region,
        access_key_id,
        secret_access_key,
    })
}

fn sign_sigv4_headers(
    method: &str,
    host_header: &str,
    uri_path: &str,
    payload_sha256: &str,
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
) -> (String, String) {
    let now = chrono::Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let canonical_uri = aws_uri_encode(uri_path, false);
    let canonical_headers = format!(
        "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
        host_header.trim(),
        payload_sha256,
        amz_date
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_req = format!(
        "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let req_hash = hex_lower(ring::digest::digest(&ring::digest::SHA256, canonical_req.as_bytes()).as_ref());
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");
    let k_date = hmac_sha256(format!("AWS4{}", secret_access_key.trim()).as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        access_key_id.trim(),
        scope,
        signed_headers,
        sig
    );
    (amz_date, auth)
}

async fn stream_file_to_s3(
    creds: &S3EndpointCreds,
    object_key: &str,
    file_path: &Path,
    file_len: u64,
    sha256_hex: &str,
) -> Result<String, (StatusCode, &'static str, String)> {
    let parsed = reqwest::Url::parse(creds.endpoint.trim()).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "ORG_S3_INVALID_ENDPOINT",
            "S3 endpoint URL 无效".to_string(),
        )
    })?;
    let host_header = match parsed.port() {
        Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("")),
        None => parsed.host_str().unwrap_or("").to_string(),
    };
    let origin = format!("{}://{host_header}", parsed.scheme());
    let base_path = parsed.path().trim_end_matches('/');
    let clean_key = object_key.trim_start_matches('/');
    let uri_path = format!("{base_path}/{}/{clean_key}", creds.bucket.trim());
    let full_url = format!("{origin}{uri_path}");

    let (amz_date, auth) = sign_sigv4_headers(
        "PUT",
        &host_header,
        &uri_path,
        sha256_hex,
        &creds.region,
        &creds.access_key_id,
        &creds.secret_access_key,
    );

    let file = tokio::fs::File::open(file_path).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            e.to_string(),
        )
    })?;
    let stream = ReaderStream::new(file);
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "HTTP_CLIENT", e.to_string()))?;

    let resp = client
        .put(&full_url)
        .header("Host", &host_header)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", sha256_hex)
        .header("Authorization", &auth)
        .header("Content-Length", file_len.to_string())
        .body(reqwest::Body::wrap_stream(stream))
        .send()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                "ORG_S3_UPLOAD_FAILED",
                format!("流式上传至组织 S3 失败: {e}"),
            )
        })?;

    if !resp.status().is_success() {
        let code = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        return Err((
            StatusCode::BAD_GATEWAY,
            "ORG_S3_UPLOAD_FAILED",
            format!("组织 S3 PUT 返回 HTTP {code}: {body}"),
        ));
    }

    Ok(format!("s3://{}/{clean_key}", creds.bucket.trim()))
}

// ============================================================================
// Route Handlers
// ============================================================================

pub(crate) async fn upload_org_template_stream(
    State(state): State<OrgServerState>,
    Query(q): Query<TemplateUploadQuery>,
    headers: HeaderMap,
    request: Request<Body>,
) -> ApiResp {
    let (caller, policy) = {
        let conn = state.conn.lock().expect("db");
        let caller = match authenticate_caller(&state, &conn, &headers) {
            Ok(c) => c,
            Err(r) => return r,
        };
        if let Err(r) = enforce_org_action(
            &state,
            &conn,
            &caller,
            FadeAction::TemplateAuthorInternal,
            false,
        ) {
            return r;
        }
        let policy = match load_template_policy(&conn) {
            Ok(p) => p,
            Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "POLICY_STORAGE", e),
        };
        (caller, policy)
    };

    let name = q
        .name
        .or_else(|| header_str(&headers, "x-template-name"))
        .unwrap_or_default()
        .trim()
        .to_string();
    let resource_kind = q
        .resource_kind
        .or_else(|| header_str(&headers, "x-template-kind"))
        .unwrap_or_else(|| "app_template".to_string())
        .trim()
        .to_string();
    let version = q
        .version
        .or_else(|| header_str(&headers, "x-template-version"))
        .unwrap_or_else(|| "1.0.0".to_string())
        .trim()
        .to_string();
    let summary = q
        .summary
        .or_else(|| header_str(&headers, "x-template-summary"))
        .unwrap_or_default()
        .trim()
        .to_string();
    let filename = q
        .filename
        .or_else(|| header_str(&headers, "x-template-filename"));
    let expected_sha = q
        .expected_sha256
        .or_else(|| header_str(&headers, "x-expected-sha256"))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if name.is_empty() || version.is_empty() {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_TEMPLATE_META",
            "模板名称 (name) 与版本号 (version) 不能为空",
        );
    }
    let clean_version = match validate_safe_slug(&version, "version") {
        Ok(v) => v,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_TEMPLATE_VERSION", msg),
    };
    if let Some(ref exp) = expected_sha
        && !is_sha256_hex(exp)
    {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_SHA256",
            "expected_sha256 必须为 64 位十六进制 SHA-256",
        );
    }
    let visibility_mode = match normalize_visibility_mode(
        q.visibility_mode
            .as_deref()
            .or(header_str(&headers, "x-visibility-mode").as_deref()),
    ) {
        Ok(v) => v,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_VISIBILITY", msg),
    };
    let visible_depts = parse_csv_ids(
        q.visible_department_ids
            .as_deref()
            .or(header_str(&headers, "x-visible-department-ids").as_deref()),
    );
    let visible_members = parse_csv_ids(
        q.visible_member_ids
            .as_deref()
            .or(header_str(&headers, "x-visible-member-ids").as_deref()),
    );

    let tid = match q
        .template_id
        .or_else(|| header_str(&headers, "x-template-id"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match validate_safe_slug(&raw, "template_id") {
            Ok(id) => id,
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_TEMPLATE_ID", msg),
        },
        None => format!("otpl_{}", &Uuid::new_v4().simple().to_string()[..10]),
    };

    // Fail fast on Content-Length header if it already exceeds policy limit
    if let Some(cl_raw) = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok())
        && let Ok(cl) = cl_raw.trim().parse::<u64>()
        && cl > policy.max_template_bytes
    {
        return err_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            "TEMPLATE_TOO_LARGE",
            format!(
                "模板大小 ({cl} 字节) 超过组织上限 ({} 字节)",
                policy.max_template_bytes
            ),
        );
    }

    let tmp_dir = state.data_dir.join("templates_tmp");
    if let Err(e) = tokio::fs::create_dir_all(&tmp_dir).await {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            format!("无法创建临时目录: {e}"),
        );
    }
    let tmp_path = tmp_dir.join(format!("upload_{}.pkg", Uuid::new_v4().simple()));
    let mut tmp_guard = TempFileGuard::new(tmp_path.clone());

    let mut open_opts = tokio::fs::OpenOptions::new();
    open_opts.create_new(true).write(true);
    #[cfg(unix)]
    open_opts.mode(0o600);
    let tmp_file = match open_opts.open(&tmp_path).await {
        Ok(f) => f,
        Err(e) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "TEMPLATE_STORAGE",
                format!("无法创建 0600 临时文件: {e}"),
            );
        }
    };

    let mut writer = BufWriter::with_capacity(64 * 1024, tmp_file);
    let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
    let mut written_bytes: u64 = 0;

    let mut stream = request.into_body().into_data_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = match chunk_res {
            Ok(c) => c,
            Err(e) => {
                return err_json(
                    StatusCode::BAD_REQUEST,
                    "TEMPLATE_STREAM_ERROR",
                    format!("读取上传流失败: {e}"),
                );
            }
        };
        let next_total = match written_bytes.checked_add(chunk.len() as u64) {
            Some(v) => v,
            None => {
                return err_json(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "TEMPLATE_TOO_LARGE",
                    "模板上传字节计数溢出",
                );
            }
        };
        if next_total > policy.max_template_bytes {
            drop(writer);
            return err_json(
                StatusCode::PAYLOAD_TOO_LARGE,
                "TEMPLATE_TOO_LARGE",
                format!(
                    "模板流式上传超过组织大小上限 ({} 字节)，已立即中止并清理临时文件",
                    policy.max_template_bytes
                ),
            );
        }
        if let Err(e) = writer.write_all(&chunk).await {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "TEMPLATE_STORAGE",
                format!("写入临时文件失败: {e}"),
            );
        }
        hasher.update(&chunk);
        written_bytes = next_total;
    }

    if let Err(e) = writer.flush().await {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            format!("刷新临时文件失败: {e}"),
        );
    }
    let inner_file = writer.into_inner();
    if let Err(e) = inner_file.sync_all().await {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            format!("落盘同步失败: {e}"),
        );
    }
    drop(inner_file);

    if written_bytes == 0 {
        return err_json(StatusCode::BAD_REQUEST, "TEMPLATE_EMPTY", "上传模板内容不能为空");
    }

    let actual_sha256 = sha256_context_hex(hasher);
    if let Some(ref exp) = expected_sha
        && exp != &actual_sha256
    {
        return err_json(
            StatusCode::BAD_REQUEST,
            "TEMPLATE_SHA256_MISMATCH",
            format!("模板 SHA-256 校验失败: expected={exp}, actual={actual_sha256}"),
        );
    }

    // Stream-validate archive entries (rejecting traversal, symlinks, hardlinks, case collisions)
    let validate_path = tmp_path.clone();
    let validate_fname = filename.clone();
    let validation_res = tokio::task::spawn_blocking(move || {
        validate_uploaded_package_blocking(&validate_path, validate_fname.as_deref())
    })
    .await;
    match validation_res {
        Ok(Ok(())) => {}
        Ok(Err((status, code, msg))) => return err_json(status, code, msg),
        Err(e) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "TEMPLATE_VALIDATION_TASK",
                e.to_string(),
            );
        }
    }

    // Promote validated package to configured storage_backend (`org_server` / `org_server_disk` vs `org_s3_oss`)
    let storage_location: String = if policy.storage_backend == "org_s3_oss" {
        let s3_creds = {
            let conn = state.conn.lock().expect("db");
            match load_org_s3_creds(&state, &conn, &policy) {
                Ok(c) => c,
                Err((st, code, msg)) => return err_json(st, code, msg),
            }
        };
        let prefix = policy
            .s3_prefix
            .as_deref()
            .unwrap_or("org-templates")
            .trim_matches('/');
        let obj_key = if prefix.is_empty() {
            format!("{tid}/{clean_version}.pkg")
        } else {
            format!("{prefix}/{tid}/{clean_version}.pkg")
        };
        match stream_file_to_s3(&s3_creds, &obj_key, &tmp_path, written_bytes, &actual_sha256).await {
            Ok(loc) => loc,
            Err((st, code, msg)) => return err_json(st, code, msg),
        }
    } else {
        let dest_dir = state.data_dir.join("templates").join(&tid);
        if let Err(e) = tokio::fs::create_dir_all(&dest_dir).await {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "TEMPLATE_STORAGE",
                e.to_string(),
            );
        }
        let dest_path = dest_dir.join(format!("{clean_version}.pkg"));
        if let Err(e) = tokio::fs::rename(&tmp_path, &dest_path).await {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "TEMPLATE_STORAGE",
                format!("归档文件提升落盘失败: {e}"),
            );
        }
        tmp_guard.disarm();
        dest_path.to_string_lossy().to_string()
    };

    // Persist metadata in SQLite inside an atomic transaction
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            "无法开启模板保存事务",
        );
    };
    let existing_revs: Option<String> = conn
        .query_row(
            "SELECT revisions_json FROM org_templates WHERE template_id = ?1",
            params![tid],
            |r| r.get(0),
        )
        .optional()
        .unwrap_or(None);
    let mut revs: Vec<Value> = existing_revs
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    if revs
        .iter()
        .any(|v| v.get("version").and_then(Value::as_str) == Some(clean_version.as_str()))
    {
        return err_json(StatusCode::CONFLICT, "VERSION_EXISTS", "组织模板版本号已存在");
    }
    let now = state.now_rfc3339();
    revs.push(json!({
        "version": clean_version,
        "summary": summary,
        "sha256": actual_sha256,
        "size_bytes": written_bytes,
        "author": caller.member.login_handle,
        "created_at": now,
    }));

    let vis_depts_json = serde_json::to_string(&visible_depts).unwrap();
    let vis_members_json = serde_json::to_string(&visible_members).unwrap();
    let revs_json = serde_json::to_string(&revs).unwrap();
    let size_i64 = i64::try_from(written_bytes).unwrap_or(i64::MAX);

    if let Err(e) = conn.execute(
        "INSERT INTO org_templates
            (template_id, name, resource_kind, visibility, latest_version, approved_internal, revisions_json, created_by, updated_at,
             review_status, visible_department_ids_json, visible_member_ids_json, archive_sha256, size_bytes, storage_backend, storage_location, summary, signature_b64, signer_public_key_b64, review_note)
         VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7, ?8, 'pending_review', ?9, ?10, ?11, ?12, ?13, ?14, ?15, NULL, NULL, NULL)
         ON CONFLICT(template_id) DO UPDATE SET
            name = excluded.name,
            resource_kind = excluded.resource_kind,
            visibility = excluded.visibility,
            latest_version = excluded.latest_version,
            approved_internal = 0,
            revisions_json = excluded.revisions_json,
            updated_at = excluded.updated_at,
            review_status = 'pending_review',
            visible_department_ids_json = excluded.visible_department_ids_json,
            visible_member_ids_json = excluded.visible_member_ids_json,
            archive_sha256 = excluded.archive_sha256,
            size_bytes = excluded.size_bytes,
            storage_backend = excluded.storage_backend,
            storage_location = excluded.storage_location,
            summary = excluded.summary,
            signature_b64 = NULL,
            signer_public_key_b64 = NULL,
            review_note = NULL",
        params![
            tid,
            name,
            resource_kind,
            visibility_mode,
            clean_version,
            revs_json,
            caller.member.member_id,
            now,
            vis_depts_json,
            vis_members_json,
            actual_sha256,
            size_i64,
            policy.storage_backend,
            storage_location,
            summary,
        ],
    ) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "TEMPLATE_STORAGE", e.to_string());
    }

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "template.upload_stream",
        &tid,
        "allow",
        format!(
            "Stream-uploaded org template `{name}` v{clean_version} ({written_bytes} bytes, sha256={actual_sha256}, backend={})",
            policy.storage_backend
        ),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            "提交模板上传事务失败",
        );
    }

    ok_json(json!({
        "ok": true,
        "template_id": tid,
        "name": name,
        "resource_kind": resource_kind,
        "version": clean_version,
        "review_status": "pending_review",
        "approved_internal": false,
        "visibility": visibility_mode,
        "visible_department_ids": visible_depts,
        "visible_member_ids": visible_members,
        "size_bytes": written_bytes,
        "archive_sha256": actual_sha256,
        "storage_backend": policy.storage_backend,
        "source_scope": "this_org",
    }))
}

pub(crate) fn caller_can_view_template(
    caller: &AuthedOrgCaller,
    approved_internal: bool,
    visibility: &str,
    visible_depts: &[String],
    visible_members: &[String],
    created_by: &str,
) -> bool {
    let is_gov = matches!(caller.member.role, FadeOrgRole::Owner | FadeOrgRole::Admin)
        || caller.member.has_action(FadeAction::TemplateApproveInternal);
    if is_gov {
        return true;
    }
    if !approved_internal {
        return created_by == caller.member.member_id
            && caller.member.has_action(FadeAction::TemplateAuthorInternal);
    }
    if !caller.member.has_action(FadeAction::TemplateUseOrgPrivate)
        && !caller.member.has_action(FadeAction::TemplateAuthorInternal)
    {
        return false;
    }
    match visibility {
        "all_members" | "private" => true,
        "departments" => caller
            .member
            .department_id
            .as_ref()
            .is_some_and(|d| visible_depts.contains(d)),
        "members" => visible_members.contains(&caller.member.member_id),
        _ => false,
    }
}

pub(crate) async fn review_org_template(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(template_id): AxumPath<String>,
    body: Option<Json<ReviewOrgTemplateReq>>,
) -> ApiResp {
    let req = body
        .map(|Json(v)| v)
        .unwrap_or(ReviewOrgTemplateReq {
            approved: true,
            review_note: None,
            visibility_mode: None,
            visible_department_ids: Vec::new(),
            visible_member_ids: Vec::new(),
        });

    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            "无法开启模板审核事务",
        );
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(
        &state,
        &conn,
        &caller,
        FadeAction::TemplateApproveInternal,
        false,
    ) {
        return r;
    }

    let existing: Option<(String, String, Option<String>, String, String, String)> = match conn
        .query_row(
            "SELECT latest_version, visibility, archive_sha256, visible_department_ids_json, visible_member_ids_json, name
             FROM org_templates WHERE template_id = ?1",
            params![template_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()
    {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "TEMPLATE_STORAGE", e.to_string()),
    };
    let Some((version, cur_vis, archive_sha, cur_depts_raw, cur_members_raw, tpl_name)) = existing
    else {
        return err_json(StatusCode::NOT_FOUND, "TEMPLATE_NOT_FOUND", "组织模板不存在");
    };

    let eff_visibility = match req.visibility_mode.as_deref() {
        Some(raw) => match normalize_visibility_mode(Some(raw)) {
            Ok(v) => v,
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_VISIBILITY", msg),
        },
        None => {
            if cur_vis == "private" {
                "all_members".to_string()
            } else {
                cur_vis
            }
        }
    };
    let eff_depts = if req.visibility_mode.is_some() || !req.visible_department_ids.is_empty() {
        req.visible_department_ids
    } else {
        serde_json::from_str(&cur_depts_raw).unwrap_or_default()
    };
    let eff_members = if req.visibility_mode.is_some() || !req.visible_member_ids.is_empty() {
        req.visible_member_ids
    } else {
        serde_json::from_str(&cur_members_raw).unwrap_or_default()
    };

    let review_status = if req.approved { "approved" } else { "rejected" };
    let approved_flag: i64 = if req.approved { 1 } else { 0 };
    let (sig_b64, pub_b64) = if req.approved {
        let msg = template_signing_message(
            &state.org_instance_id,
            &template_id,
            &version,
            archive_sha.as_deref().unwrap_or(""),
        );
        (
            Some(B64.encode(state.signing_key.sign(&msg).as_ref())),
            Some(state.public_key_b64()),
        )
    } else {
        (None, None)
    };

    let now = state.now_rfc3339();
    if let Err(e) = conn.execute(
        "UPDATE org_templates
         SET approved_internal = ?1,
             review_status = ?2,
             visibility = ?3,
             visible_department_ids_json = ?4,
             visible_member_ids_json = ?5,
             signature_b64 = ?6,
             signer_public_key_b64 = ?7,
             review_note = ?8,
             updated_at = ?9
         WHERE template_id = ?10",
        params![
            approved_flag,
            review_status,
            eff_visibility,
            serde_json::to_string(&eff_depts).unwrap(),
            serde_json::to_string(&eff_members).unwrap(),
            sig_b64,
            pub_b64,
            req.review_note,
            now,
            template_id,
        ],
    ) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "TEMPLATE_STORAGE", e.to_string());
    }

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        if req.approved {
            "template.approve_internal"
        } else {
            "template.reject_internal"
        },
        &template_id,
        "allow",
        format!(
            "Reviewed org template `{tpl_name}` v{version}: status={review_status}, visibility={eff_visibility}"
        ),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            "提交模板审核事务失败",
        );
    }

    ok_json(json!({
        "ok": true,
        "template_id": template_id,
        "version": version,
        "approved_internal": req.approved,
        "review_status": review_status,
        "visibility": eff_visibility,
        "visible_department_ids": eff_depts,
        "visible_member_ids": eff_members,
        "archive_sha256": archive_sha,
        "signature_b64": sig_b64,
        "signer_public_key_b64": pub_b64,
        "source_scope": "this_org",
    }))
}

pub(crate) async fn get_template_policy(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> ApiResp {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !caller.member.has_action(FadeAction::PolicyConfigure)
        && !caller.member.has_action(FadeAction::TemplateUseOrgPrivate)
        && !caller.member.has_action(FadeAction::TemplateAuthorInternal)
        && !caller.member.has_action(FadeAction::TemplateApproveInternal)
    {
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_PERMISSION_DENIED",
            "无权查看组织模板策略",
        );
    }
    match load_template_policy(&conn) {
        Ok(policy) => ok_json(json!({ "ok": true, "policy": policy })),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "POLICY_STORAGE", e),
    }
}

pub(crate) async fn update_template_policy(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<UpdateTemplatePolicyReq>,
) -> ApiResp {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "POLICY_STORAGE",
            "无法开启策略更新事务",
        );
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::PolicyConfigure, false) {
        return r;
    }

    let mut policy = match load_template_policy(&conn) {
        Ok(p) => p,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "POLICY_STORAGE", e),
    };

    if let Some(max_b) = req.max_template_bytes {
        if max_b == 0 || max_b > 100 * 1024 * 1024 * 1024 {
            return err_json(
                StatusCode::BAD_REQUEST,
                "INVALID_MAX_TEMPLATE_BYTES",
                "max_template_bytes 必须在 1 字节至 100 GiB 之间",
            );
        }
        policy.max_template_bytes = max_b;
    }
    if let Some(ref sb) = req.storage_backend {
        let norm = sb.trim().to_ascii_lowercase();
        match norm.as_str() {
            "org_server" | "org_server_disk" => policy.storage_backend = norm,
            "org_s3_oss" => policy.storage_backend = norm,
            _ => {
                return err_json(
                    StatusCode::BAD_REQUEST,
                    "INVALID_STORAGE_BACKEND",
                    "storage_backend 仅支持 org_server / org_server_disk / org_s3_oss",
                );
            }
        }
    }
    if let Some(b) = req.s3_bucket {
        policy.s3_bucket = Some(b.trim().to_string()).filter(|s| !s.is_empty());
    }
    if let Some(p) = req.s3_prefix {
        policy.s3_prefix = Some(p.trim().to_string()).filter(|s| !s.is_empty());
    }

    let now = state.now_rfc3339();
    if let Err(e) = conn.execute(
        "UPDATE org_singleton
         SET max_template_bytes = ?1,
             storage_backend = ?2,
             s3_bucket = ?3,
             s3_prefix = ?4,
             policy_version = policy_version + 1,
             updated_at = ?5
         WHERE singleton_id = 1",
        params![
            i64::try_from(policy.max_template_bytes).unwrap_or(i64::MAX),
            policy.storage_backend,
            policy.s3_bucket,
            policy.s3_prefix,
            now,
        ],
    ) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "POLICY_STORAGE", e.to_string());
    }

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "template.policy_update",
        &caller.organization_id,
        "allow",
        format!(
            "max_template_bytes={}, storage_backend={}",
            policy.max_template_bytes, policy.storage_backend
        ),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "POLICY_STORAGE",
            "提交模板策略失败",
        );
    }
    ok_json(json!({ "ok": true, "policy": policy }))
}

pub(crate) async fn download_org_template_stream(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(template_id): AxumPath<String>,
) -> Response {
    let (storage_loc, archive_sha, size_bytes, sig_b64, signer_pk, latest_ver, backend) = {
        let conn = state.conn.lock().expect("db");
        let caller = match authenticate_caller(&state, &conn, &headers) {
            Ok(c) => c,
            Err(r) => return r.into_response(),
        };
        struct TemplateDlRow {
            latest_ver: String,
            vis: String,
            approved: i64,
            depts_raw: String,
            members_raw: String,
            archive_sha: Option<String>,
            size_bytes: i64,
            backend: String,
            storage_loc: Option<String>,
            sig_b64: Option<String>,
            signer_pk: Option<String>,
            created_by: String,
        }
        let row: Option<TemplateDlRow> = match conn
            .query_row(
                "SELECT latest_version, visibility, approved_internal, visible_department_ids_json, visible_member_ids_json,
                        archive_sha256, size_bytes, storage_backend, storage_location, signature_b64, signer_public_key_b64, created_by
                 FROM org_templates WHERE template_id = ?1",
                params![template_id],
                |r| {
                    Ok(TemplateDlRow {
                        latest_ver: r.get(0)?,
                        vis: r.get(1)?,
                        approved: r.get(2)?,
                        depts_raw: r.get(3)?,
                        members_raw: r.get(4)?,
                        archive_sha: r.get(5)?,
                        size_bytes: r.get(6)?,
                        backend: r.get(7)?,
                        storage_loc: r.get(8)?,
                        sig_b64: r.get(9)?,
                        signer_pk: r.get(10)?,
                        created_by: r.get(11)?,
                    })
                },
            )
            .optional()
        {
            Ok(v) => v,
            Err(e) => {
                return err_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "TEMPLATE_STORAGE",
                    e.to_string(),
                )
                .into_response();
            }
        };
        let Some(TemplateDlRow {
            latest_ver,
            vis,
            approved,
            depts_raw,
            members_raw,
            archive_sha,
            size_bytes,
            backend,
            storage_loc,
            sig_b64,
            signer_pk,
            created_by,
        }) = row
        else {
            return err_json(StatusCode::NOT_FOUND, "TEMPLATE_NOT_FOUND", "组织模板不存在")
                .into_response();
        };

        let depts: Vec<String> = serde_json::from_str(&depts_raw).unwrap_or_default();
        let members: Vec<String> = serde_json::from_str(&members_raw).unwrap_or_default();
        if !caller_can_view_template(&caller, approved != 0, &vis, &depts, &members, &created_by) {
            return err_json(
                StatusCode::FORBIDDEN,
                "ORG_TEMPLATE_ACCESS_DENIED",
                "当前成员无权下载该组织模板",
            )
            .into_response();
        }
        let Some(loc) = storage_loc.filter(|s| !s.trim().is_empty()) else {
            return err_json(
                StatusCode::NOT_FOUND,
                "TEMPLATE_ARCHIVE_MISSING",
                "该模板仅包含元数据，尚未上传归档包",
            )
            .into_response();
        };

        state.write_audit(
            &conn,
            &caller.member.member_id,
            "template.download_stream",
            &template_id,
            "allow",
            format!("Streaming download v{latest_ver} ({size_bytes} bytes)"),
        );
        (
            loc,
            archive_sha.unwrap_or_default(),
            size_bytes.max(0) as u64,
            sig_b64,
            signer_pk,
            latest_ver,
            backend,
        )
    };

    if backend == "org_s3_oss" || storage_loc.starts_with("s3://") {
        let (policy, s3_creds) = {
            let conn = state.conn.lock().expect("db");
            let policy = match load_template_policy(&conn) {
                Ok(p) => p,
                Err(e) => {
                    return err_json(StatusCode::INTERNAL_SERVER_ERROR, "POLICY_STORAGE", e)
                        .into_response();
                }
            };
            let creds = match load_org_s3_creds(&state, &conn, &policy) {
                Ok(c) => c,
                Err((st, code, msg)) => return err_json(st, code, msg).into_response(),
            };
            (policy, creds)
        };
        let _ = policy;
        let rest = storage_loc.strip_prefix("s3://").unwrap_or(&storage_loc);
        let object_key = rest.split_once('/').map(|(_, k)| k).unwrap_or(rest);
        let Ok(parsed) = reqwest::Url::parse(s3_creds.endpoint.trim()) else {
            return err_json(StatusCode::BAD_REQUEST, "ORG_S3_INVALID_ENDPOINT", "S3 地址无效")
                .into_response();
        };
        let host_header = match parsed.port() {
            Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("")),
            None => parsed.host_str().unwrap_or("").to_string(),
        };
        let origin = format!("{}://{host_header}", parsed.scheme());
        let base_path = parsed.path().trim_end_matches('/');
        let uri_path = format!("{base_path}/{}/{}", s3_creds.bucket.trim(), object_key.trim_start_matches('/'));
        let full_url = format!("{origin}{uri_path}");
        let empty_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let (amz_date, auth) = sign_sigv4_headers(
            "GET",
            &host_header,
            &uri_path,
            empty_sha,
            &s3_creds.region,
            &s3_creds.access_key_id,
            &s3_creds.secret_access_key,
        );
        let Ok(client) = reqwest::Client::builder().no_proxy().build() else {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "HTTP_CLIENT", "HTTP 客户端不可用")
                .into_response();
        };
        let Ok(resp) = client
            .get(&full_url)
            .header("Host", &host_header)
            .header("x-amz-date", &amz_date)
            .header("x-amz-content-sha256", empty_sha)
            .header("Authorization", &auth)
            .send()
            .await
        else {
            return err_json(StatusCode::BAD_GATEWAY, "ORG_S3_DOWNLOAD_FAILED", "连接组织 S3 失败")
                .into_response();
        };
        if !resp.status().is_success() {
            return err_json(
                StatusCode::BAD_GATEWAY,
                "ORG_S3_DOWNLOAD_FAILED",
                format!("组织 S3 下载返回 HTTP {}", resp.status().as_u16()),
            )
            .into_response();
        }
        let body = Body::from_stream(resp.bytes_stream().map(|res| {
            res.map(|b| Bytes::from(b.to_vec()))
                .map_err(std::io::Error::other)
        }));
        let mut builder = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header("x-content-sha256", &archive_sha);
        if size_bytes > 0 {
            builder = builder.header(header::CONTENT_LENGTH, size_bytes.to_string());
        }
        if let Some(sig) = sig_b64 {
            builder = builder.header("x-template-signature-b64", sig);
        }
        if let Some(pk) = signer_pk {
            builder = builder.header("x-signer-public-key-b64", pk);
        }
        return builder
            .body(body)
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    let file = match tokio::fs::File::open(&storage_loc).await {
        Ok(f) => f,
        Err(e) => {
            return err_json(
                StatusCode::NOT_FOUND,
                "TEMPLATE_ARCHIVE_MISSING",
                format!("无法读取模板归档文件: {e}"),
            )
            .into_response();
        }
    };
    let stream = ReaderStream::new(file);
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{template_id}-{latest_ver}.pkg\""),
        )
        .header("x-content-sha256", &archive_sha);
    if size_bytes > 0 {
        builder = builder.header(header::CONTENT_LENGTH, size_bytes.to_string());
    }
    if let Some(sig) = sig_b64 {
        builder = builder.header("x-template-signature-b64", sig);
    }
    if let Some(pk) = signer_pk {
        builder = builder.header("x-signer-public-key-b64", pk);
    }
    builder
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
