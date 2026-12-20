//! 2 GiB Streaming Organization Templates & Skills Pipeline (`Phase 2D-M2`, Decision #18, Phase 3 T01/T02/T03/T06/T07).
//!
//! - Applies `DefaultBodyLimit::disable()` ONLY on `POST /v1/org/templates/upload` and
//!   `PUT /v1/org/templates/uploads/{upload_id}/content`.
//! - Streams `BodyDataStream` directly into an isolated `0o600` temp file with `BufWriter`, enforcing
//!   `org_singleton.max_template_bytes` (default `2_147_483_648` = 2 GiB -> immediate `413` on overflow)
//!   with zero 2 GiB in-memory buffering.
//! - Computes incremental SHA-256 and streamingly validates archive entries using
//!   `wpmmcc_protocol::archive_path::{normalize, collision_key}` (rejecting `..`, symlinks, hardlinks,
//!   and case-collisions).
//! - T01: Verifies `(template_id, version)` uniqueness in SQLite BEFORE storing to content-addressed
//!   immutable storage (`<data_dir>/templates/objects/<sha256>.pkg` / `<prefix>/objects/<sha256>.pkg`)
//!   with strict no-overwrite semantics (`hard_link` / `create_new` + digest verification on existing CAS object).
//! - T02: Revision & digest-locked template approvals (`expected_version`, `expected_sha256`,
//!   `expected_revision_id`, single decision per revision) with independent `published_*` pointer so
//!   uploading or rejecting a new pending version never alters an already-published version.
//! - T03: Preserves audience on review, rejects empty department/member targets (`400 INVALID_AUDIENCE`),
//!   and blocks scope widening unless `allow_scope_escalation: true` is explicitly supplied.
//! - T06: Supports two-step UTF-8 JSON upload init (`POST /v1/org/templates/uploads`) + raw stream content
//!   (`PUT /v1/org/templates/uploads/{upload_id}/content`) and percent-decoded UTF-8 headers on legacy upload.
//! - T07: Verifies on-disk artifact SHA-256 BEFORE serving `200` on download (`409 ARTIFACT_INTEGRITY_MISMATCH`
//!   if missing or tampered), supports `?version=<ver>`, and emits `Content-Disposition` + `X-Wpmmcc-Artifact-Sha256`.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use axum::{
    Json,
    body::{Body, Bytes},
    extract::{Path as AxumPath, Query, Request, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Duration, Utc};
use futures::StreamExt;
use ring::hmac;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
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

    #[allow(dead_code)]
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
    pub kind: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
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
pub(crate) struct InitTemplateUploadReq {
    #[serde(default)]
    pub template_id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub resource_kind: Option<String>,
    #[serde(default = "default_version_str")]
    pub version: String,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub visibility_mode: Option<String>,
    #[serde(default)]
    pub visible_department_ids: Option<Vec<String>>,
    #[serde(default)]
    pub visible_member_ids: Option<Vec<String>>,
    #[serde(default)]
    pub expected_sha256: Option<String>,
}

fn default_version_str() -> String {
    "1.0.0".to_string()
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct ReviewOrgTemplateReq {
    #[serde(default)]
    pub approved: Option<bool>,
    #[serde(default)]
    pub decision: Option<String>,
    #[serde(default)]
    pub review_note: Option<String>,
    #[serde(default)]
    pub expected_version: Option<String>,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub expected_revision_id: Option<String>,
    #[serde(default)]
    pub visibility_mode: Option<String>,
    #[serde(default)]
    pub visible_department_ids: Option<Vec<String>>,
    #[serde(default)]
    pub visible_member_ids: Option<Vec<String>>,
    #[serde(default)]
    pub allow_scope_escalation: bool,
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct TemplateDownloadQuery {
    #[serde(default)]
    pub version: Option<String>,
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

#[derive(Debug, Clone, Serialize)]
pub struct TemplateIntegrityMismatch {
    pub template_id: String,
    pub version: String,
    pub storage_location: String,
    pub expected_sha256: String,
    pub actual_sha256: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TemplateIntegrityReport {
    pub integrity_ok: bool,
    pub checked_count: usize,
    pub verified_count: usize,
    pub mismatched: Vec<TemplateIntegrityMismatch>,
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

fn percent_encode_rfc5987(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~');
        if keep {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn build_content_disposition(template_id: &str, version: &str, filename: Option<&str>) -> String {
    let clean_name = filename
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains('\\') && !s.contains('\0'));
    let Some(name) = clean_name else {
        return format!("attachment; filename=\"{template_id}-{version}.pkg\"");
    };
    let is_safe_ascii = name.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b' ')
    });
    if is_safe_ascii {
        return format!("attachment; filename=\"{name}\"");
    }
    let ext = if name.to_ascii_lowercase().ends_with(".tar.gz") {
        ".tar.gz"
    } else if name.to_ascii_lowercase().ends_with(".tar.zst") {
        ".tar.zst"
    } else if let Some((_, suffix)) = name.rsplit_once('.')
        && !suffix.is_empty()
        && suffix.len() <= 8
        && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        // Keep ASCII extension on fallback
        return format!(
            "attachment; filename=\"{template_id}-{version}.{suffix}\"; filename*=UTF-8''{}",
            percent_encode_rfc5987(name)
        );
    } else {
        ".pkg"
    };
    format!(
        "attachment; filename=\"{template_id}-{version}{ext}\"; filename*=UTF-8''{}",
        percent_encode_rfc5987(name)
    )
}

fn header_str(headers: &HeaderMap, key: &str) -> Option<String> {
    headers
        .get(key)
        .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
        .map(percent_decode_utf8)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_csv_ids(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub(crate) fn dedup_clean_ids(ids: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in ids {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

pub(crate) fn validate_safe_slug(raw: &str, label: &str) -> Result<String, String> {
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

pub(crate) fn normalize_visibility_mode(raw: Option<&str>) -> Result<String, String> {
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

pub(crate) type VisibilityAudienceResult =
    Result<(String, Vec<String>, Vec<String>), (StatusCode, &'static str, String)>;

pub(crate) fn validate_visibility_and_audience(
    raw_vis: Option<&str>,
    depts: &[String],
    members: &[String],
) -> VisibilityAudienceResult {
    let vis = normalize_visibility_mode(raw_vis)
        .map_err(|msg| (StatusCode::BAD_REQUEST, "INVALID_VISIBILITY", msg))?;
    let clean_depts = dedup_clean_ids(depts);
    let clean_members = dedup_clean_ids(members);
    match vis.as_str() {
        "departments" => {
            if clean_depts.is_empty() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "INVALID_AUDIENCE",
                    "可见范围为 departments 时，visible_department_ids 不能为空".to_string(),
                ));
            }
            Ok((vis, clean_depts, Vec::new()))
        }
        "members" => {
            if clean_members.is_empty() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "INVALID_AUDIENCE",
                    "可见范围为 members 时，visible_member_ids 不能为空".to_string(),
                ));
            }
            Ok((vis, Vec::new(), clean_members))
        }
        _ => Ok(("all_members".to_string(), Vec::new(), Vec::new())),
    }
}

fn is_scope_escalation(
    conn: &Connection,
    prev_vis_raw: &str,
    prev_depts: &[String],
    prev_members: &[String],
    next_vis: &str,
    next_depts: &[String],
    next_members: &[String],
) -> bool {
    let prev_vis = if prev_vis_raw == "private" || prev_vis_raw.is_empty() {
        "all_members"
    } else {
        prev_vis_raw
    };
    match prev_vis {
        "all_members" => false,
        "departments" => match next_vis {
            "all_members" => true,
            "departments" => next_depts.iter().any(|d| !prev_depts.contains(d)),
            "members" => {
                // Switching from departments to specific members is narrowing ONLY if every target member belongs to prev_depts.
                for m in next_members {
                    let dept: Option<Option<String>> = conn
                        .query_row(
                            "SELECT department_id FROM org_members WHERE member_id = ?1",
                            params![m],
                            |r| r.get(0),
                        )
                        .optional()
                        .unwrap_or(None);
                    let in_prev_dept = dept
                        .flatten()
                        .is_some_and(|d| prev_depts.contains(&d));
                    if !in_prev_dept {
                        return true;
                    }
                }
                false
            }
            _ => true,
        },
        "members" => match next_vis {
            "all_members" => true,
            "departments" => true,
            "members" => next_members.iter().any(|m| !prev_members.contains(m)),
            _ => true,
        },
        _ => true,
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

fn hash_file_streaming_blocking(path: &Path) -> Result<(String, u64), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("无法读取制品文件元数据: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err("安全策略拒绝符号链接制品文件".to_string());
    }
    if !meta.is_file() {
        return Err("制品路径不是常规文件".to_string());
    }
    let mut file = File::open(path).map_err(|e| format!("无法打开制品文件: {e}"))?;
    let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("读取制品文件失败: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| "制品文件字节计数溢出".to_string())?;
    }
    Ok((sha256_context_hex(hasher), total))
}

fn verify_existing_cas_object(
    dest_path: &Path,
    expected_sha256: &str,
    expected_size: u64,
) -> Result<(PathBuf, bool), (StatusCode, &'static str, String)> {
    let (existing_sha, existing_size) = hash_file_streaming_blocking(dest_path).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "ARTIFACT_STORAGE_CORRUPT",
            format!("已存在内容寻址对象校验失败，拒绝覆盖: {e}"),
        )
    })?;
    if existing_sha != expected_sha256 || existing_size != expected_size {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "ARTIFACT_STORAGE_CORRUPT",
            format!(
                "已存在内容寻址对象摘要或长度不匹配 (expected={expected_sha256}/{expected_size}, actual={existing_sha}/{existing_size})，拒绝覆盖"
            ),
        ));
    }
    Ok((dest_path.to_path_buf(), false))
}

/// Promote a validated temporary upload into `<data_dir>/templates/objects/<sha256>.pkg`
/// using strict no-overwrite content-addressed semantics (`hard_link` / `create_new`).
/// Returns `(dest_path, newly_created)`.
fn promote_temp_to_cas_blocking(
    tmp_path: &Path,
    objects_dir: &Path,
    actual_sha256: &str,
    expected_size: u64,
) -> Result<(PathBuf, bool), (StatusCode, &'static str, String)> {
    fs::create_dir_all(objects_dir).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            format!("无法创建对象存储目录: {e}"),
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(objects_dir, fs::Permissions::from_mode(0o700));
    }

    let dest_path = objects_dir.join(format!("{actual_sha256}.pkg"));
    if fs::symlink_metadata(&dest_path).is_ok() {
        return verify_existing_cas_object(&dest_path, actual_sha256, expected_size);
    }

    match fs::hard_link(tmp_path, &dest_path) {
        Ok(()) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&dest_path, fs::Permissions::from_mode(0o600));
            }
            Ok((dest_path, true))
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            verify_existing_cas_object(&dest_path, actual_sha256, expected_size)
        }
        Err(_) => {
            // Fallback when hard links are unsupported across devices: atomic O_EXCL create_new + sync_all.
            let mut open_opts = fs::OpenOptions::new();
            open_opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open_opts.mode(0o600);
            }
            match open_opts.open(&dest_path) {
                Ok(mut out) => {
                    let mut src = File::open(tmp_path).map_err(|e| {
                        let _ = fs::remove_file(&dest_path);
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "TEMPLATE_STORAGE",
                            format!("读取临时上传文件失败: {e}"),
                        )
                    })?;
                    if let Err(e) = std::io::copy(&mut src, &mut out) {
                        drop(out);
                        let _ = fs::remove_file(&dest_path);
                        return Err((
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "TEMPLATE_STORAGE",
                            format!("写入内容寻址对象失败: {e}"),
                        ));
                    }
                    if let Err(e) = out.sync_all() {
                        drop(out);
                        let _ = fs::remove_file(&dest_path);
                        return Err((
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "TEMPLATE_STORAGE",
                            format!("内容寻址对象落盘同步失败: {e}"),
                        ));
                    }
                    Ok((dest_path, true))
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    verify_existing_cas_object(&dest_path, actual_sha256, expected_size)
                }
                Err(e) => Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "TEMPLATE_STORAGE",
                    format!("创建内容寻址对象失败: {e}"),
                )),
            }
        }
    }
}

fn validate_tar_entries<R: Read>(
    mut archive: tar::Archive<R>,
) -> Result<usize, (StatusCode, &'static str, String)> {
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
                | wpmmcc_protocol::archive_path::ArchivePathError::Absolute => {
                    "TEMPLATE_PATH_TRAVERSAL"
                }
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

pub(crate) struct S3EndpointCreds {
    pub(crate) endpoint: String,
    pub(crate) bucket: String,
    pub(crate) region: String,
    pub(crate) access_key_id: String,
    pub(crate) secret_access_key: String,
}

impl Drop for S3EndpointCreds {
    fn drop(&mut self) {
        crate::vault::wipe_string_in_place(&mut self.access_key_id);
        crate::vault::wipe_string_in_place(&mut self.secret_access_key);
    }
}

pub(crate) fn try_load_org_s3_creds_any(
    state: &OrgServerState,
    conn: &Connection,
) -> Option<S3EndpointCreds> {
    let policy = load_template_policy(conn).ok()?;
    load_org_s3_creds(state, conn, &policy).ok()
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
    let req_hash =
        hex_lower(ring::digest::digest(&ring::digest::SHA256, canonical_req.as_bytes()).as_ref());
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");
    let k_date = hmac_sha256(
        format!("AWS4{}", secret_access_key.trim()).as_bytes(),
        date_stamp.as_bytes(),
    );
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

pub(crate) async fn stream_file_to_s3(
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

    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "HTTP_CLIENT", e.to_string()))?;

    // No-overwrite check for content-addressed S3 object: if HEAD succeeds with matching size, reuse without overwriting.
    let empty_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let (head_date, head_auth) = sign_sigv4_headers(
        "HEAD",
        &host_header,
        &uri_path,
        empty_sha,
        &creds.region,
        &creds.access_key_id,
        &creds.secret_access_key,
    );
    if let Ok(head_resp) = client
        .head(&full_url)
        .header("Host", &host_header)
        .header("x-amz-date", &head_date)
        .header("x-amz-content-sha256", empty_sha)
        .header("Authorization", &head_auth)
        .send()
        .await
        && head_resp.status().is_success()
        && head_resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            == Some(file_len)
    {
        return Ok(format!("s3://{}/{clean_key}", creds.bucket.trim()));
    }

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
// Shared Streaming Commit Pipeline (used by legacy upload & T06 two-step upload)
// ============================================================================

struct UploadTemplateMeta {
    template_id: String,
    name: String,
    resource_kind: String,
    version: String,
    summary: String,
    filename: Option<String>,
    expected_sha256: Option<String>,
    explicit_visibility: Option<String>,
    explicit_depts: Option<Vec<String>>,
    explicit_members: Option<Vec<String>>,
    upload_session_id: Option<String>,
}

fn check_version_conflict_in_revs(
    revs: &[Value],
    clean_version: &str,
    template_id: &str,
    uploaded_sha256: Option<&str>,
) -> Option<ApiResp> {
    let existing = revs
        .iter()
        .find(|v| v.get("version").and_then(Value::as_str) == Some(clean_version))?;
    let existing_sha = existing.get("sha256").and_then(Value::as_str);
    let same_digest = uploaded_sha256.is_some() && existing_sha == uploaded_sha256;
    Some((
        StatusCode::CONFLICT,
        Json(json!({
            "ok": false,
            "code": "VERSION_EXISTS",
            "error": "组织模板版本号已存在，禁止覆盖已存版本",
            "template_id": template_id,
            "version": clean_version,
            "existing_sha256": existing_sha,
            "uploaded_sha256": uploaded_sha256,
            "same_digest": same_digest,
        })),
    ))
}

fn is_sha_referenced_in_org_templates(conn: &Connection, sha256: &str) -> bool {
    let mut stmt = match conn.prepare(
        "SELECT archive_sha256, published_sha256, revisions_json FROM org_templates",
    ) {
        Ok(s) => s,
        Err(_) => return true, // fail safe: do not delete if unable to inspect
    };
    let rows = match stmt.query_map([], |r| {
        Ok((
            r.get::<_, Option<String>>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, String>(2)?,
        ))
    }) {
        Ok(r) => r,
        Err(_) => return true,
    };
    for row in rows.flatten() {
        if row.0.as_deref() == Some(sha256) || row.1.as_deref() == Some(sha256) {
            return true;
        }
        if let Ok(revs) = serde_json::from_str::<Vec<Value>>(&row.2)
            && revs
                .iter()
                .any(|v| v.get("sha256").and_then(Value::as_str) == Some(sha256))
        {
            return true;
        }
    }
    false
}

async fn stream_and_commit_org_template(
    state: OrgServerState,
    caller: AuthedOrgCaller,
    policy: OrgTemplatePolicyDto,
    meta: UploadTemplateMeta,
    content_length_hdr: Option<u64>,
    body: Body,
) -> ApiResp {
    // Fail fast on explicit invalid audience BEFORE writing any disk bytes.
    let prevalidated_explicit_audience = if meta.explicit_visibility.is_some() {
        match validate_visibility_and_audience(
            meta.explicit_visibility.as_deref(),
            meta.explicit_depts.as_deref().unwrap_or(&[]),
            meta.explicit_members.as_deref().unwrap_or(&[]),
        ) {
            Ok(v) => Some(v),
            Err((st, code, msg)) => return err_json(st, code, msg),
        }
    } else {
        None
    };

    // Fail fast on Content-Length header if it already exceeds policy limit.
    if let Some(cl) = content_length_hdr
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
    let _tmp_guard = TempFileGuard::new(tmp_path.clone());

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

    let mut stream = body.into_data_stream();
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
        return err_json(
            StatusCode::BAD_REQUEST,
            "TEMPLATE_EMPTY",
            "上传模板内容不能为空",
        );
    }

    let actual_sha256 = sha256_context_hex(hasher);
    if let Some(ref exp) = meta.expected_sha256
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
    let validate_fname = meta.filename.clone();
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

    // T01: Check `(template_id, version)` uniqueness in SQLite BEFORE moving/storing to any shared path!
    let (rev_vis, rev_depts, rev_members) = {
        let conn = state.conn.lock().expect("db");
        let existing_row: Option<(String, String, String, String)> = conn
            .query_row(
                "SELECT revisions_json, visibility, visible_department_ids_json, visible_member_ids_json
                 FROM org_templates WHERE template_id = ?1",
                params![meta.template_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .unwrap_or(None);

        if let Some((revs_raw, ex_vis, ex_depts_raw, ex_members_raw)) = existing_row {
            let revs: Vec<Value> = serde_json::from_str(&revs_raw).unwrap_or_default();
            if let Some(conflict_resp) = check_version_conflict_in_revs(
                &revs,
                &meta.version,
                &meta.template_id,
                Some(&actual_sha256),
            ) {
                return conflict_resp;
            }
            if let Some(explicit) = prevalidated_explicit_audience.clone() {
                explicit
            } else {
                // Inherit existing template audience when uploading a subsequent version without explicit visibility
                let norm_vis = normalize_visibility_mode(Some(&ex_vis))
                    .unwrap_or_else(|_| "all_members".to_string());
                let ex_depts: Vec<String> =
                    serde_json::from_str(&ex_depts_raw).unwrap_or_default();
                let ex_members: Vec<String> =
                    serde_json::from_str(&ex_members_raw).unwrap_or_default();
                (norm_vis, ex_depts, ex_members)
            }
        } else if let Some(explicit) = prevalidated_explicit_audience.clone() {
            explicit
        } else {
            ("all_members".to_string(), Vec::new(), Vec::new())
        }
    };

    // T01: Store content-addressed by digest (`<data_dir>/templates/objects/<actual_sha256>.pkg`
    // or `<prefix>/objects/<actual_sha256>.pkg` for S3) with strict no-overwrite semantics!
    let (storage_location, created_local_cas_path): (String, Option<PathBuf>) =
        if policy.storage_backend == "org_s3_oss" {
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
                format!("objects/{actual_sha256}.pkg")
            } else {
                format!("{prefix}/objects/{actual_sha256}.pkg")
            };
            match stream_file_to_s3(
                &s3_creds,
                &obj_key,
                &tmp_path,
                written_bytes,
                &actual_sha256,
            )
            .await
            {
                Ok(loc) => (loc, None),
                Err((st, code, msg)) => return err_json(st, code, msg),
            }
        } else {
            let objects_dir = state.data_dir.join("templates").join("objects");
            let tmp_clone = tmp_path.clone();
            let sha_clone = actual_sha256.clone();
            let res = tokio::task::spawn_blocking(move || {
                promote_temp_to_cas_blocking(&tmp_clone, &objects_dir, &sha_clone, written_bytes)
            })
            .await;
            match res {
                Ok(Ok((dest_path, newly_created))) => {
                    let loc = dest_path.to_string_lossy().to_string();
                    (loc, newly_created.then_some(dest_path))
                }
                Ok(Err((st, code, msg))) => return err_json(st, code, msg),
                Err(e) => {
                    return err_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "TEMPLATE_STORAGE",
                        e.to_string(),
                    );
                }
            }
        };

    // Persist metadata in SQLite inside an atomic immediate transaction
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            "无法开启模板保存事务",
        );
    };

    // If two-step upload session, verify and consume atomically inside transaction
    if let Some(ref uid) = meta.upload_session_id {
        let sess_status: Option<(String, String)> = conn
            .query_row(
                "SELECT status, expires_at FROM org_template_upload_sessions WHERE upload_id = ?1",
                params![uid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap_or(None);
        match sess_status {
            None => {
                return err_json(
                    StatusCode::NOT_FOUND,
                    "UPLOAD_SESSION_NOT_FOUND",
                    "上传会话不存在",
                );
            }
            Some((st, _)) if st != "pending" => {
                return err_json(
                    StatusCode::CONFLICT,
                    "UPLOAD_SESSION_ALREADY_USED",
                    "上传会话已使用或已关闭",
                );
            }
            Some((_, exp)) => {
                let now_str = state.now_rfc3339();
                if let (Ok(now_dt), Ok(exp_dt)) = (
                    DateTime::parse_from_rfc3339(&now_str),
                    DateTime::parse_from_rfc3339(&exp),
                ) && now_dt > exp_dt
                {
                    return err_json(
                        StatusCode::GONE,
                        "UPLOAD_SESSION_EXPIRED",
                        "上传会话已过期，请重新初始化上传",
                    );
                }
            }
        }
    }

    struct ExistingTplRow {
        revisions_json: String,
        approved_internal: i64,
        visibility: String,
        visible_department_ids_json: String,
        visible_member_ids_json: String,
        published_version: Option<String>,
        published_sha256: Option<String>,
        published_storage_location: Option<String>,
        published_size_bytes: i64,
        published_signature_b64: Option<String>,
        published_signer_public_key_b64: Option<String>,
        metadata_revision: i64,
    }
    let existing_row: Option<ExistingTplRow> = conn
        .query_row(
            "SELECT revisions_json, approved_internal, visibility, visible_department_ids_json,
                    visible_member_ids_json, published_version, published_sha256,
                    published_storage_location, published_size_bytes, published_signature_b64,
                    published_signer_public_key_b64, metadata_revision
             FROM org_templates WHERE template_id = ?1",
            params![meta.template_id],
            |r| {
                Ok(ExistingTplRow {
                    revisions_json: r.get(0)?,
                    approved_internal: r.get(1)?,
                    visibility: r.get(2)?,
                    visible_department_ids_json: r.get(3)?,
                    visible_member_ids_json: r.get(4)?,
                    published_version: r.get(5)?,
                    published_sha256: r.get(6)?,
                    published_storage_location: r.get(7)?,
                    published_size_bytes: r.get(8)?,
                    published_signature_b64: r.get(9)?,
                    published_signer_public_key_b64: r.get(10)?,
                    metadata_revision: r.get(11)?,
                })
            },
        )
        .optional()
        .unwrap_or(None);

    let mut revs: Vec<Value> = existing_row
        .as_ref()
        .and_then(|r| serde_json::from_str(&r.revisions_json).ok())
        .unwrap_or_default();

    // Authoritative race-condition check inside immediate transaction
    if let Some(conflict_resp) = check_version_conflict_in_revs(
        &revs,
        &meta.version,
        &meta.template_id,
        Some(&actual_sha256),
    ) {
        if let Some(cas_path) = created_local_cas_path
            && !is_sha_referenced_in_org_templates(&conn, &actual_sha256)
        {
            let _ = fs::remove_file(&cas_path);
        }
        return conflict_resp;
    }

    let now = state.now_rfc3339();
    let revision_id = format!("rev_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let next_meta_rev = existing_row
        .as_ref()
        .map(|r| r.metadata_revision.max(1))
        .unwrap_or(1);

    revs.push(json!({
        "revision_id": revision_id,
        "version": meta.version,
        "summary": meta.summary,
        "description": meta.summary,
        "sha256": actual_sha256,
        "size_bytes": written_bytes,
        "storage_backend": policy.storage_backend,
        "storage_location": storage_location,
        "filename": meta.filename,
        "author": caller.member.login_handle,
        "created_at": now,
        "review_status": "pending_review",
        "visibility": rev_vis,
        "visible_department_ids": rev_depts,
        "visible_member_ids": rev_members,
        "signature_b64": null,
        "signer_public_key_b64": null,
        "metadata_revision": next_meta_rev,
    }));

    let revs_json = serde_json::to_string(&revs).unwrap();
    let size_i64 = i64::try_from(written_bytes).unwrap_or(i64::MAX);

    // T02: If an already-published version exists, keep `approved_internal = 1`, `published_*` pointer,
    // and published row visibility untouched while storing the new pending revision!
    let has_published = existing_row
        .as_ref()
        .is_some_and(|r| r.published_version.is_some() || r.approved_internal != 0);
    let published_ver_preserved = existing_row
        .as_ref()
        .and_then(|r| r.published_version.clone());

    let (row_approved, row_vis, row_depts_json, row_members_json) = if has_published {
        let ex = existing_row.as_ref().expect("existing row");
        (
            1i64,
            ex.visibility.clone(),
            ex.visible_department_ids_json.clone(),
            ex.visible_member_ids_json.clone(),
        )
    } else {
        (
            0i64,
            rev_vis.clone(),
            serde_json::to_string(&rev_depts).unwrap(),
            serde_json::to_string(&rev_members).unwrap(),
        )
    };

    let (
        pub_ver,
        pub_sha,
        pub_loc,
        pub_sz,
        pub_sig,
        pub_pk,
    ) = if let Some(ref ex) = existing_row {
        (
            ex.published_version.clone(),
            ex.published_sha256.clone(),
            ex.published_storage_location.clone(),
            ex.published_size_bytes,
            ex.published_signature_b64.clone(),
            ex.published_signer_public_key_b64.clone(),
        )
    } else {
        (None, None, None, 0i64, None, None)
    };

    if let Err(e) = conn.execute(
        "INSERT INTO org_templates
            (template_id, name, resource_kind, visibility, latest_version, approved_internal, revisions_json, created_by, updated_at,
             review_status, visible_department_ids_json, visible_member_ids_json, archive_sha256, size_bytes, storage_backend,
             storage_location, summary, signature_b64, signer_public_key_b64, review_note,
             published_version, published_sha256, published_storage_location, published_size_bytes,
             published_signature_b64, published_signer_public_key_b64, metadata_revision, filename)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'pending_review', ?10, ?11, ?12, ?13, ?14, ?15, ?16, NULL, NULL, NULL,
                 ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24)
         ON CONFLICT(template_id) DO UPDATE SET
            name = excluded.name,
            resource_kind = excluded.resource_kind,
            visibility = excluded.visibility,
            latest_version = excluded.latest_version,
            approved_internal = excluded.approved_internal,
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
            review_note = NULL,
            published_version = excluded.published_version,
            published_sha256 = excluded.published_sha256,
            published_storage_location = excluded.published_storage_location,
            published_size_bytes = excluded.published_size_bytes,
            published_signature_b64 = excluded.published_signature_b64,
            published_signer_public_key_b64 = excluded.published_signer_public_key_b64,
            filename = excluded.filename",
        params![
            meta.template_id,
            meta.name,
            meta.resource_kind,
            row_vis,
            meta.version,
            row_approved,
            revs_json,
            caller.member.member_id,
            now,
            row_depts_json,
            row_members_json,
            actual_sha256,
            size_i64,
            policy.storage_backend,
            storage_location,
            meta.summary,
            pub_ver,
            pub_sha,
            pub_loc,
            pub_sz,
            pub_sig,
            pub_pk,
            next_meta_rev,
            meta.filename,
        ],
    ) {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            e.to_string(),
        );
    }

    if let Some(ref uid) = meta.upload_session_id {
        let updated = conn
            .execute(
                "UPDATE org_template_upload_sessions SET status = 'completed' WHERE upload_id = ?1 AND status = 'pending'",
                params![uid],
            )
            .unwrap_or(0);
        if updated != 1 {
            return err_json(
                StatusCode::CONFLICT,
                "UPLOAD_SESSION_ALREADY_USED",
                "上传会话已被并发消费",
            );
        }
    }

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "template.upload_stream",
        &meta.template_id,
        "allow",
        format!(
            "Stream-uploaded org template `{}` v{} ({written_bytes} bytes, sha256={actual_sha256}, backend={}, rev={revision_id})",
            meta.name, meta.version, policy.storage_backend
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
        "template_id": meta.template_id,
        "revision_id": revision_id,
        "name": meta.name,
        "description": meta.summary,
        "summary": meta.summary,
        "filename": meta.filename,
        "resource_kind": meta.resource_kind,
        "version": meta.version,
        "review_status": "pending_review",
        "approved_internal": has_published,
        "published_version": published_ver_preserved,
        "visibility": rev_vis,
        "audience_scope": rev_vis,
        "external_public": false,
        "visible_department_ids": rev_depts,
        "visible_member_ids": rev_members,
        "size_bytes": written_bytes,
        "archive_sha256": actual_sha256,
        "storage_backend": policy.storage_backend,
        "source_scope": "this_org",
    }))
}

// ============================================================================
// Route Handlers
// ============================================================================

/// T06: Two-step UTF-8 JSON upload init (`POST /v1/org/templates/uploads`).
pub(crate) async fn init_org_template_upload(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<InitTemplateUploadReq>,
) -> ApiResp {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            "无法开启上传初始化事务",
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
        FadeAction::TemplateAuthorInternal,
        false,
    ) {
        return r;
    }

    let name = req.name.trim().to_string();
    let version = req.version.trim().to_string();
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
    let resource_kind = req
        .resource_kind
        .or(req.kind)
        .unwrap_or_else(|| "app_template".to_string())
        .trim()
        .to_string();
    let description = req
        .description
        .or(req.summary)
        .unwrap_or_default()
        .trim()
        .to_string();
    let filename = req
        .filename
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref fname) = filename
        && let Err(e) = normalize(fname)
    {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_FILENAME",
            format!("文件名非法: {e}"),
        );
    }
    let expected_sha = req
        .expected_sha256
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if let Some(ref exp) = expected_sha
        && !is_sha256_hex(exp)
    {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_SHA256",
            "expected_sha256 必须为 64 位十六进制 SHA-256",
        );
    }

    let tid = match req
        .template_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match validate_safe_slug(&raw, "template_id") {
            Ok(id) => id,
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_TEMPLATE_ID", msg),
        },
        None => format!("otpl_{}", &Uuid::new_v4().simple().to_string()[..10]),
    };

    // Check existing template for T01 version uniqueness & inherited audience
    let existing_row: Option<(String, String, String, String)> = conn
        .query_row(
            "SELECT revisions_json, visibility, visible_department_ids_json, visible_member_ids_json
             FROM org_templates WHERE template_id = ?1",
            params![tid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .unwrap_or(None);

    if let Some((ref revs_raw, _, _, _)) = existing_row {
        let revs: Vec<Value> = serde_json::from_str(revs_raw).unwrap_or_default();
        if let Some(conflict) = check_version_conflict_in_revs(&revs, &clean_version, &tid, None) {
            return conflict;
        }
    }

    let (vis_mode, vis_depts, vis_members) = if req.visibility_mode.is_some() {
        match validate_visibility_and_audience(
            req.visibility_mode.as_deref(),
            req.visible_department_ids.as_deref().unwrap_or(&[]),
            req.visible_member_ids.as_deref().unwrap_or(&[]),
        ) {
            Ok(v) => v,
            Err((st, code, msg)) => return err_json(st, code, msg),
        }
    } else if let Some((_, ex_vis, ex_depts_raw, ex_members_raw)) = existing_row {
        let norm_vis =
            normalize_visibility_mode(Some(&ex_vis)).unwrap_or_else(|_| "all_members".to_string());
        let ex_depts: Vec<String> = serde_json::from_str(&ex_depts_raw).unwrap_or_default();
        let ex_members: Vec<String> = serde_json::from_str(&ex_members_raw).unwrap_or_default();
        (norm_vis, ex_depts, ex_members)
    } else {
        ("all_members".to_string(), Vec::new(), Vec::new())
    };

    let upload_id = format!("upl_{}", &Uuid::new_v4().simple().to_string()[..16]);
    let now_str = state.now_rfc3339();
    let expires_at = DateTime::parse_from_rfc3339(&now_str)
        .map(|dt| (dt.with_timezone(&Utc) + Duration::minutes(30)).to_rfc3339())
        .unwrap_or_else(|_| (Utc::now() + Duration::minutes(30)).to_rfc3339());

    if let Err(e) = conn.execute(
        "INSERT INTO org_template_upload_sessions
            (upload_id, template_id, name, description, resource_kind, version, filename,
             visibility_mode, visible_department_ids_json, visible_member_ids_json,
             expected_sha256, created_by, status, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'pending', ?13, ?14)",
        params![
            upload_id,
            tid,
            name,
            description,
            resource_kind,
            clean_version,
            filename,
            vis_mode,
            serde_json::to_string(&vis_depts).unwrap(),
            serde_json::to_string(&vis_members).unwrap(),
            expected_sha,
            caller.member.member_id,
            now_str,
            expires_at,
        ],
    ) {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            e.to_string(),
        );
    }

    if conn.commit().is_err() {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            "提交上传初始化事务失败",
        );
    }

    (
        StatusCode::CREATED,
        Json(json!({
            "ok": true,
            "upload_id": upload_id,
            "template_id": tid,
            "name": name,
            "description": description,
            "filename": filename,
            "version": clean_version,
            "resource_kind": resource_kind,
            "visibility": vis_mode,
            "audience_scope": vis_mode,
            "external_public": false,
            "visible_department_ids": vis_depts,
            "visible_member_ids": vis_members,
            "expires_at": expires_at,
        })),
    )
}

/// T06: Two-step raw binary stream upload (`PUT /v1/org/templates/uploads/{upload_id}/content`).
pub(crate) async fn upload_org_template_session_content(
    State(state): State<OrgServerState>,
    AxumPath(upload_id): AxumPath<String>,
    headers: HeaderMap,
    request: Request<Body>,
) -> ApiResp {
    let (caller, policy, meta) = {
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
        struct SessionRow {
            template_id: String,
            name: String,
            description: String,
            resource_kind: String,
            version: String,
            filename: Option<String>,
            visibility_mode: String,
            visible_department_ids_json: String,
            visible_member_ids_json: String,
            expected_sha256: Option<String>,
            created_by: String,
            status: String,
            expires_at: String,
        }
        let row: Option<SessionRow> = conn
            .query_row(
                "SELECT template_id, name, description, resource_kind, version, filename,
                        visibility_mode, visible_department_ids_json, visible_member_ids_json,
                        expected_sha256, created_by, status, expires_at
                 FROM org_template_upload_sessions WHERE upload_id = ?1",
                params![upload_id],
                |r| {
                    Ok(SessionRow {
                        template_id: r.get(0)?,
                        name: r.get(1)?,
                        description: r.get(2)?,
                        resource_kind: r.get(3)?,
                        version: r.get(4)?,
                        filename: r.get(5)?,
                        visibility_mode: r.get(6)?,
                        visible_department_ids_json: r.get(7)?,
                        visible_member_ids_json: r.get(8)?,
                        expected_sha256: r.get(9)?,
                        created_by: r.get(10)?,
                        status: r.get(11)?,
                        expires_at: r.get(12)?,
                    })
                },
            )
            .optional()
            .unwrap_or(None);

        let Some(sess) = row else {
            return err_json(
                StatusCode::NOT_FOUND,
                "UPLOAD_SESSION_NOT_FOUND",
                "上传会话不存在",
            );
        };
        if sess.created_by != caller.member.member_id
            && !matches!(caller.member.role, FadeOrgRole::Owner | FadeOrgRole::Admin)
        {
            return err_json(
                StatusCode::FORBIDDEN,
                "UPLOAD_SESSION_FORBIDDEN",
                "仅上传会话创建人或组织管理员可提交该会话内容",
            );
        }
        if sess.status != "pending" {
            return err_json(
                StatusCode::CONFLICT,
                "UPLOAD_SESSION_ALREADY_USED",
                "上传会话已完成或已关闭",
            );
        }
        let now_str = state.now_rfc3339();
        if let (Ok(now_dt), Ok(exp_dt)) = (
            DateTime::parse_from_rfc3339(&now_str),
            DateTime::parse_from_rfc3339(&sess.expires_at),
        ) && now_dt > exp_dt
        {
            return err_json(
                StatusCode::GONE,
                "UPLOAD_SESSION_EXPIRED",
                "上传会话已过期，请重新初始化",
            );
        }

        let depts: Vec<String> =
            serde_json::from_str(&sess.visible_department_ids_json).unwrap_or_default();
        let members: Vec<String> =
            serde_json::from_str(&sess.visible_member_ids_json).unwrap_or_default();
        let meta = UploadTemplateMeta {
            template_id: sess.template_id,
            name: sess.name,
            resource_kind: sess.resource_kind,
            version: sess.version,
            summary: sess.description,
            filename: sess.filename,
            expected_sha256: sess.expected_sha256,
            explicit_visibility: Some(sess.visibility_mode),
            explicit_depts: Some(depts),
            explicit_members: Some(members),
            upload_session_id: Some(upload_id),
        };
        (caller, policy, meta)
    };

    let content_length_hdr = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    stream_and_commit_org_template(
        state,
        caller,
        policy,
        meta,
        content_length_hdr,
        request.into_body(),
    )
    .await
}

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
        .or(q.kind)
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
        .description
        .or(q.summary)
        .or_else(|| header_str(&headers, "x-template-description"))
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

    let raw_vis = q
        .visibility_mode
        .or_else(|| header_str(&headers, "x-visibility-mode"));
    let raw_depts = q
        .visible_department_ids
        .or_else(|| header_str(&headers, "x-visible-department-ids"));
    let raw_members = q
        .visible_member_ids
        .or_else(|| header_str(&headers, "x-visible-member-ids"));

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

    let content_length_hdr = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    let meta = UploadTemplateMeta {
        template_id: tid,
        name,
        resource_kind,
        version: clean_version,
        summary,
        filename,
        expected_sha256: expected_sha,
        explicit_visibility: raw_vis,
        explicit_depts: raw_depts.as_deref().map(|s| parse_csv_ids(Some(s))),
        explicit_members: raw_members.as_deref().map(|s| parse_csv_ids(Some(s))),
        upload_session_id: None,
    };

    stream_and_commit_org_template(
        state,
        caller,
        policy,
        meta,
        content_length_hdr,
        request.into_body(),
    )
    .await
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

pub(crate) fn caller_is_template_governance(caller: &AuthedOrgCaller) -> bool {
    matches!(caller.member.role, FadeOrgRole::Owner | FadeOrgRole::Admin)
        || caller.member.has_action(FadeAction::TemplateApproveInternal)
}

/// Detail endpoint (`GET /v1/org/templates/{template_id}`) enforcing the exact same visibility rules as list & download.
pub(crate) async fn get_org_template_detail(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(template_id): AxumPath<String>,
) -> ApiResp {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !caller.member.has_action(FadeAction::TemplateUseOrgPrivate)
        && !caller.member.has_action(FadeAction::TemplateAuthorInternal)
        && !caller.member.has_action(FadeAction::TemplateApproveInternal)
    {
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_TEMPLATE_READ_DENIED",
            "无权查看组织私有模板详情",
        );
    }

    struct DetailRow {
        name: String,
        resource_kind: String,
        visibility: String,
        latest_version: String,
        approved_internal: i64,
        revisions_json: String,
        created_by: String,
        updated_at: String,
        review_status: String,
        visible_department_ids_json: String,
        visible_member_ids_json: String,
        archive_sha256: Option<String>,
        size_bytes: i64,
        storage_backend: String,
        signature_b64: Option<String>,
        signer_public_key_b64: Option<String>,
        summary: String,
        published_version: Option<String>,
        published_sha256: Option<String>,
        published_size_bytes: i64,
        published_signature_b64: Option<String>,
        published_signer_public_key_b64: Option<String>,
        metadata_revision: i64,
        filename: Option<String>,
    }
    let row: Option<DetailRow> = match conn
        .query_row(
            "SELECT name, resource_kind, visibility, latest_version, approved_internal,
                    revisions_json, created_by, updated_at, review_status, visible_department_ids_json,
                    visible_member_ids_json, archive_sha256, size_bytes, storage_backend, signature_b64,
                    signer_public_key_b64, summary, published_version, published_sha256,
                    published_size_bytes, published_signature_b64, published_signer_public_key_b64,
                    metadata_revision, filename
             FROM org_templates WHERE template_id = ?1",
            params![template_id],
            |r| {
                Ok(DetailRow {
                    name: r.get(0)?,
                    resource_kind: r.get(1)?,
                    visibility: r.get(2)?,
                    latest_version: r.get(3)?,
                    approved_internal: r.get(4)?,
                    revisions_json: r.get(5)?,
                    created_by: r.get(6)?,
                    updated_at: r.get(7)?,
                    review_status: r.get(8)?,
                    visible_department_ids_json: r.get(9)?,
                    visible_member_ids_json: r.get(10)?,
                    archive_sha256: r.get(11)?,
                    size_bytes: r.get(12)?,
                    storage_backend: r.get(13)?,
                    signature_b64: r.get(14)?,
                    signer_public_key_b64: r.get(15)?,
                    summary: r.get(16)?,
                    published_version: r.get(17)?,
                    published_sha256: r.get(18)?,
                    published_size_bytes: r.get(19)?,
                    published_signature_b64: r.get(20)?,
                    published_signer_public_key_b64: r.get(21)?,
                    metadata_revision: r.get(22)?,
                    filename: r.get(23)?,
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
            );
        }
    };
    let Some(r) = row else {
        return err_json(StatusCode::NOT_FOUND, "TEMPLATE_NOT_FOUND", "组织模板不存在");
    };
    let depts: Vec<String> = serde_json::from_str(&r.visible_department_ids_json).unwrap_or_default();
    let members: Vec<String> = serde_json::from_str(&r.visible_member_ids_json).unwrap_or_default();
    let norm_vis =
        normalize_visibility_mode(Some(&r.visibility)).unwrap_or_else(|_| "all_members".to_string());
    let is_approved = r.published_version.is_some() || r.approved_internal != 0;

    if !caller_can_view_template(&caller, is_approved, &norm_vis, &depts, &members, &r.created_by) {
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_TEMPLATE_ACCESS_DENIED",
            "当前成员无权查看该组织模板",
        );
    }

    let is_privileged = caller_is_template_governance(&caller) || r.created_by == caller.member.member_id;
    let all_revs: Vec<Value> = serde_json::from_str(&r.revisions_json).unwrap_or_default();
    let visible_revs: Vec<Value> = if is_privileged {
        all_revs
    } else {
        all_revs
            .into_iter()
            .filter(|rv| {
                rv.get("review_status").and_then(Value::as_str) == Some("approved")
                    || r.published_version
                        .as_deref()
                        .is_some_and(|pv| rv.get("version").and_then(Value::as_str) == Some(pv))
            })
            .collect()
    };

    let (eff_version, eff_sha, eff_size, eff_sig, eff_pk, eff_status) = if is_privileged {
        (
            r.latest_version.clone(),
            r.archive_sha256.clone(),
            r.size_bytes,
            r.signature_b64.clone(),
            r.signer_public_key_b64.clone(),
            r.review_status.clone(),
        )
    } else {
        (
            r.published_version
                .clone()
                .unwrap_or_else(|| r.latest_version.clone()),
            r.published_sha256
                .clone()
                .or_else(|| r.archive_sha256.clone()),
            if r.published_version.is_some() {
                r.published_size_bytes
            } else {
                r.size_bytes
            },
            r.published_signature_b64
                .clone()
                .or_else(|| r.signature_b64.clone()),
            r.published_signer_public_key_b64
                .clone()
                .or_else(|| r.signer_public_key_b64.clone()),
            "approved".to_string(),
        )
    };

    ok_json(json!({
        "ok": true,
        "template": {
            "template_id": template_id,
            "organization_id": caller.organization_id,
            "source_scope": "this_org",
            "name": r.name,
            "resource_kind": r.resource_kind,
            "visibility": norm_vis,
            "audience_scope": norm_vis,
            "external_public": false,
            "latest_version": eff_version,
            "published_version": r.published_version,
            "published_sha256": r.published_sha256,
            "published_size_bytes": r.published_size_bytes,
            "published_signature_b64": r.published_signature_b64,
            "published_signer_public_key_b64": r.published_signer_public_key_b64,
            "metadata_revision": r.metadata_revision,
            "filename": r.filename,
            "approved_internal": is_approved,
            "review_status": eff_status,
            "visible_department_ids": depts,
            "visible_member_ids": members,
            "archive_sha256": eff_sha,
            "size_bytes": eff_size,
            "storage_backend": r.storage_backend,
            "signature_b64": eff_sig,
            "signer_public_key_b64": eff_pk,
            "summary": r.summary,
            "description": r.summary,
            "revisions": visible_revs,
            "created_by": r.created_by,
            "updated_at": r.updated_at,
        }
    }))
}

pub(crate) async fn review_org_template(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(template_id): AxumPath<String>,
    body: Option<Json<ReviewOrgTemplateReq>>,
) -> ApiResp {
    let req = body.map(|Json(v)| v).unwrap_or_default();

    let decision_bool = match req.decision.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "approve" | "approved" => Some(true),
            "reject" | "rejected" => Some(false),
            other => {
                return err_json(
                    StatusCode::BAD_REQUEST,
                    "INVALID_REVIEW_DECISION",
                    format!("不支持的审核决策 `{other}`（仅支持 approve / reject）"),
                );
            }
        },
        None => None,
    };

    let approved_bool = match (decision_bool, req.approved) {
        (Some(a), Some(b)) if a != b => {
            return err_json(
                StatusCode::BAD_REQUEST,
                "INVALID_REVIEW_DECISION",
                "decision 与 approved 参数冲突",
            );
        }
        (Some(a), _) | (_, Some(a)) => a,
        (None, None) => true,
    };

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

    struct ReviewRow {
        latest_version: String,
        visibility: String,
        archive_sha256: Option<String>,
        size_bytes: i64,
        storage_location: Option<String>,
        visible_department_ids_json: String,
        visible_member_ids_json: String,
        name: String,
        revisions_json: String,
        review_status: String,
        published_version: Option<String>,
        published_sha256: Option<String>,
        published_storage_location: Option<String>,
        published_size_bytes: i64,
        published_signature_b64: Option<String>,
        published_signer_public_key_b64: Option<String>,
        approved_internal: i64,
    }
    let existing: Option<ReviewRow> = match conn
        .query_row(
            "SELECT latest_version, visibility, archive_sha256, size_bytes, storage_location,
                    visible_department_ids_json, visible_member_ids_json, name, revisions_json,
                    review_status, published_version, published_sha256, published_storage_location,
                    published_size_bytes, published_signature_b64, published_signer_public_key_b64,
                    approved_internal
             FROM org_templates WHERE template_id = ?1",
            params![template_id],
            |r| {
                Ok(ReviewRow {
                    latest_version: r.get(0)?,
                    visibility: r.get(1)?,
                    archive_sha256: r.get(2)?,
                    size_bytes: r.get(3)?,
                    storage_location: r.get(4)?,
                    visible_department_ids_json: r.get(5)?,
                    visible_member_ids_json: r.get(6)?,
                    name: r.get(7)?,
                    revisions_json: r.get(8)?,
                    review_status: r.get(9)?,
                    published_version: r.get(10)?,
                    published_sha256: r.get(11)?,
                    published_storage_location: r.get(12)?,
                    published_size_bytes: r.get(13)?,
                    published_signature_b64: r.get(14)?,
                    published_signer_public_key_b64: r.get(15)?,
                    approved_internal: r.get(16)?,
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
            );
        }
    };
    let Some(row) = existing else {
        return err_json(StatusCode::NOT_FOUND, "TEMPLATE_NOT_FOUND", "组织模板不存在");
    };

    let mut revs: Vec<Value> = serde_json::from_str(&row.revisions_json).unwrap_or_default();
    let target_rev_idx = revs
        .iter()
        .rposition(|v| v.get("version").and_then(Value::as_str) == Some(row.latest_version.as_str()));

    let actual_version = row.latest_version.clone();
    let actual_sha256 = target_rev_idx
        .and_then(|idx| revs[idx].get("sha256").and_then(Value::as_str).map(str::to_string))
        .or_else(|| row.archive_sha256.clone());
    let actual_revision_id = target_rev_idx.and_then(|idx| {
        revs[idx]
            .get("revision_id")
            .and_then(Value::as_str)
            .map(str::to_string)
    });
    let actual_rev_status = target_rev_idx
        .and_then(|idx| {
            revs[idx]
                .get("review_status")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| row.review_status.clone());

    let exp_ver = req
        .expected_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let exp_sha = req
        .expected_sha256
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let exp_rev_id = req
        .expected_revision_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // T02: If >1 revisions exist and caller omits expected_version/expected_sha256/expected_revision_id,
    // reject so an old review card from 1.0.0 can NEVER silently approve 2.0.0!
    if revs.len() > 1 && exp_ver.is_none() && exp_sha.is_none() && exp_rev_id.is_none() {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "ok": false,
                "code": "REVIEW_VERSION_REQUIRED",
                "error": "该模板存在多个版本，审核时必须显式提供 expected_version、expected_sha256 或 expected_revision_id",
                "actual_version": actual_version,
                "actual_sha256": actual_sha256,
                "actual_revision_id": actual_revision_id,
                "revisions_count": revs.len(),
            })),
        );
    }

    // T02: Check stale revision / digest lock
    let ver_mismatch = exp_ver.is_some_and(|v| v != actual_version);
    let sha_mismatch = exp_sha
        .as_deref()
        .is_some_and(|s| actual_sha256.as_deref() != Some(s));
    let rev_mismatch = exp_rev_id.is_some_and(|r| actual_revision_id.as_deref() != Some(r));
    if ver_mismatch || sha_mismatch || rev_mismatch {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "ok": false,
                "code": "REVIEW_STALE",
                "error": "审核目标版本或摘要已过期，请刷新后核对最新版本再提交",
                "expected_version": req.expected_version,
                "actual_version": actual_version,
                "expected_sha256": req.expected_sha256,
                "actual_sha256": actual_sha256,
                "expected_revision_id": req.expected_revision_id,
                "actual_revision_id": actual_revision_id,
            })),
        );
    }

    // T02: Single decision per revision — prevent silently re-deciding an already-approved/rejected revision
    if actual_rev_status != "pending_review" {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "ok": false,
                "code": "REVIEW_ALREADY_DECIDED",
                "error": "该版本已完成审核决策，不能重复审批或静默覆盖",
                "version": actual_version,
                "review_status": actual_rev_status,
            })),
        );
    }

    // T03: Resolve previous audience from target revision (fallback to row), preserve by default!
    let prev_vis_raw = target_rev_idx
        .and_then(|idx| {
            revs[idx]
                .get("visibility")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| row.visibility.clone());
    let prev_vis = normalize_visibility_mode(Some(&prev_vis_raw))
        .unwrap_or_else(|_| "all_members".to_string());
    let prev_depts: Vec<String> = target_rev_idx
        .and_then(|idx| revs[idx].get("visible_department_ids").cloned())
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_else(|| {
            serde_json::from_str(&row.visible_department_ids_json).unwrap_or_default()
        });
    let prev_members: Vec<String> = target_rev_idx
        .and_then(|idx| revs[idx].get("visible_member_ids").cloned())
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_else(|| serde_json::from_str(&row.visible_member_ids_json).unwrap_or_default());

    let (raw_next_vis, raw_next_depts, raw_next_members) = match req.visibility_mode.as_deref() {
        Some(raw) => {
            let next_v = match normalize_visibility_mode(Some(raw)) {
                Ok(v) => v,
                Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_VISIBILITY", msg),
            };
            let next_d = match req.visible_department_ids {
                Some(ref d) => d.clone(),
                None if next_v == prev_vis => prev_depts.clone(),
                None => Vec::new(),
            };
            let next_m = match req.visible_member_ids {
                Some(ref m) => m.clone(),
                None if next_v == prev_vis => prev_members.clone(),
                None => Vec::new(),
            };
            (next_v, next_d, next_m)
        }
        None => {
            let next_d = req
                .visible_department_ids
                .clone()
                .unwrap_or_else(|| prev_depts.clone());
            let next_m = req
                .visible_member_ids
                .clone()
                .unwrap_or_else(|| prev_members.clone());
            (prev_vis.clone(), next_d, next_m)
        }
    };

    let (eff_visibility, eff_depts, eff_members) = match validate_visibility_and_audience(
        Some(&raw_next_vis),
        &raw_next_depts,
        &raw_next_members,
    ) {
        Ok(v) => v,
        Err((st, code, msg)) => return err_json(st, code, msg),
    };

    // T03: Block silent scope widening unless `allow_scope_escalation: true` is explicitly passed!
    let escalated = is_scope_escalation(
        &conn,
        &prev_vis,
        &prev_depts,
        &prev_members,
        &eff_visibility,
        &eff_depts,
        &eff_members,
    );
    if escalated && !req.allow_scope_escalation {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "ok": false,
                "code": "SCOPE_ESCALATION_REQUIRES_EXPLICIT_FLAG",
                "error": "审核变更扩大了模板可见范围，必须显式传 allow_scope_escalation=true 确认授权",
                "previous_visibility": prev_vis,
                "requested_visibility": eff_visibility,
                "previous_department_ids": prev_depts,
                "requested_department_ids": eff_depts,
                "previous_member_ids": prev_members,
                "requested_member_ids": eff_members,
            })),
        );
    }

    let review_status = if approved_bool { "approved" } else { "rejected" };
    let (sig_b64, pub_b64) = if approved_bool {
        let msg = template_signing_message(
            &state.org_instance_id,
            &template_id,
            &actual_version,
            actual_sha256.as_deref().unwrap_or(""),
        );
        (
            Some(B64.encode(state.signing_key.sign(&msg).as_ref())),
            Some(state.public_key_b64()),
        )
    } else {
        (None, None)
    };

    let now = state.now_rfc3339();
    if let Some(idx) = target_rev_idx
        && let Some(obj) = revs[idx].as_object_mut()
    {
        obj.insert("review_status".into(), json!(review_status));
        obj.insert("reviewed_by".into(), json!(caller.member.member_id));
        obj.insert("reviewed_at".into(), json!(now));
        obj.insert("review_note".into(), json!(req.review_note));
        obj.insert("visibility".into(), json!(eff_visibility));
        obj.insert("visible_department_ids".into(), json!(eff_depts));
        obj.insert("visible_member_ids".into(), json!(eff_members));
        obj.insert("signature_b64".into(), json!(sig_b64));
        obj.insert("signer_public_key_b64".into(), json!(pub_b64));
    }
    let updated_revs_json = serde_json::to_string(&revs).unwrap();

    // T02: Advance published_* pointer ONLY on approval; preserve existing published_* pointer on rejection!
    let (
        next_approved_flag,
        next_row_vis,
        next_row_depts_json,
        next_row_members_json,
        next_pub_ver,
        next_pub_sha,
        next_pub_loc,
        next_pub_size,
        next_pub_sig,
        next_pub_pk,
    ) = if approved_bool {
        let target_loc = target_rev_idx
            .and_then(|idx| {
                revs[idx]
                    .get("storage_location")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .or_else(|| row.storage_location.clone());
        let target_size = target_rev_idx
            .and_then(|idx| revs[idx].get("size_bytes").and_then(Value::as_i64))
            .unwrap_or(row.size_bytes);
        (
            1i64,
            eff_visibility.clone(),
            serde_json::to_string(&eff_depts).unwrap(),
            serde_json::to_string(&eff_members).unwrap(),
            Some(actual_version.clone()),
            actual_sha256.clone(),
            target_loc,
            target_size,
            sig_b64.clone(),
            pub_b64.clone(),
        )
    } else if row.published_version.is_some() || row.approved_internal != 0 {
        (
            1i64,
            row.visibility.clone(),
            row.visible_department_ids_json.clone(),
            row.visible_member_ids_json.clone(),
            row.published_version.clone(),
            row.published_sha256.clone(),
            row.published_storage_location.clone(),
            row.published_size_bytes,
            row.published_signature_b64.clone(),
            row.published_signer_public_key_b64.clone(),
        )
    } else {
        (
            0i64,
            eff_visibility.clone(),
            serde_json::to_string(&eff_depts).unwrap(),
            serde_json::to_string(&eff_members).unwrap(),
            None,
            None,
            None,
            0i64,
            None,
            None,
        )
    };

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
             revisions_json = ?9,
             published_version = ?10,
             published_sha256 = ?11,
             published_storage_location = ?12,
             published_size_bytes = ?13,
             published_signature_b64 = ?14,
             published_signer_public_key_b64 = ?15,
             updated_at = ?16
         WHERE template_id = ?17",
        params![
            next_approved_flag,
            review_status,
            next_row_vis,
            next_row_depts_json,
            next_row_members_json,
            sig_b64,
            pub_b64,
            req.review_note,
            updated_revs_json,
            next_pub_ver,
            next_pub_sha,
            next_pub_loc,
            next_pub_size,
            next_pub_sig,
            next_pub_pk,
            now,
            template_id,
        ],
    ) {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            e.to_string(),
        );
    }

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        if approved_bool {
            "template.approve_internal"
        } else {
            "template.reject_internal"
        },
        &template_id,
        "allow",
        format!(
            "Reviewed org template `{}` v{actual_version}: status={review_status}, visibility={eff_visibility}, escalated={escalated}",
            row.name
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
        "version": actual_version,
        "revision_id": actual_revision_id,
        "approved_internal": approved_bool,
        "review_status": review_status,
        "published_version": next_pub_ver,
        "published_sha256": next_pub_sha,
        "visibility": eff_visibility,
        "audience_scope": eff_visibility,
        "external_public": false,
        "visible_department_ids": eff_depts,
        "visible_member_ids": eff_members,
        "scope_escalated": escalated,
        "archive_sha256": actual_sha256,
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
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "POLICY_STORAGE",
            e.to_string(),
        );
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

/// T01: Offline / admin read-only integrity check of all locally stored template artifacts against DB digests.
/// NEVER modifies or rewrites DB hashes from tampered files!
pub fn verify_org_template_artifacts(conn: &Connection) -> Result<TemplateIntegrityReport, String> {
    let mut stmt = conn
        .prepare(
            "SELECT template_id, latest_version, storage_backend, storage_location, archive_sha256,
                    published_version, published_storage_location, published_sha256, revisions_json
             FROM org_templates",
        )
        .map_err(|e| e.to_string())?;

    let mut targets: Vec<(String, String, String, String)> = Vec::new();
    let mut seen: HashSet<(String, String, String)> = HashSet::new();

    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, String>(8)?,
            ))
        })
        .map_err(|e| e.to_string())?;

    for row_res in rows {
        let (tid, latest_ver, backend, loc, sha, pub_ver, pub_loc, pub_sha, revs_raw) =
            row_res.map_err(|e| e.to_string())?;

        let mut push_target = |ver: &str, path: &str, expected_sha: &str| {
            if path.trim().is_empty() || path.starts_with("s3://") || expected_sha.trim().is_empty()
            {
                return;
            }
            let key = (tid.clone(), ver.to_string(), path.to_string());
            if seen.insert(key) {
                targets.push((
                    tid.clone(),
                    ver.to_string(),
                    path.to_string(),
                    expected_sha.to_string(),
                ));
            }
        };

        if let Ok(revs) = serde_json::from_str::<Vec<Value>>(&revs_raw) {
            for rv in &revs {
                let rv_backend = rv
                    .get("storage_backend")
                    .and_then(Value::as_str)
                    .unwrap_or(&backend);
                if rv_backend == "org_s3_oss" {
                    continue;
                }
                if let (Some(v), Some(p), Some(s)) = (
                    rv.get("version").and_then(Value::as_str),
                    rv.get("storage_location").and_then(Value::as_str),
                    rv.get("sha256").and_then(Value::as_str),
                ) {
                    push_target(v, p, s);
                }
            }
        }

        if backend != "org_s3_oss" {
            if let (Some(p), Some(s)) = (loc.as_deref(), sha.as_deref()) {
                push_target(&latest_ver, p, s);
            }
            if let (Some(pv), Some(p), Some(s)) =
                (pub_ver.as_deref(), pub_loc.as_deref(), pub_sha.as_deref())
            {
                push_target(pv, p, s);
            }
        }
    }

    let mut checked_count = 0usize;
    let mut verified_count = 0usize;
    let mut mismatched = Vec::new();

    for (tid, ver, path_str, expected_sha) in targets {
        checked_count += 1;
        let path = Path::new(&path_str);
        match fs::symlink_metadata(path) {
            Err(_) => {
                mismatched.push(TemplateIntegrityMismatch {
                    template_id: tid,
                    version: ver,
                    storage_location: path_str,
                    expected_sha256: expected_sha,
                    actual_sha256: None,
                    reason: "missing_file".to_string(),
                });
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                mismatched.push(TemplateIntegrityMismatch {
                    template_id: tid,
                    version: ver,
                    storage_location: path_str,
                    expected_sha256: expected_sha,
                    actual_sha256: None,
                    reason: "symlink_rejected".to_string(),
                });
            }
            Ok(meta) if !meta.is_file() => {
                mismatched.push(TemplateIntegrityMismatch {
                    template_id: tid,
                    version: ver,
                    storage_location: path_str,
                    expected_sha256: expected_sha,
                    actual_sha256: None,
                    reason: "not_regular_file".to_string(),
                });
            }
            Ok(_) => match hash_file_streaming_blocking(path) {
                Ok((actual_sha, _)) if actual_sha == expected_sha => {
                    verified_count += 1;
                }
                Ok((actual_sha, _)) => {
                    mismatched.push(TemplateIntegrityMismatch {
                        template_id: tid,
                        version: ver,
                        storage_location: path_str,
                        expected_sha256: expected_sha,
                        actual_sha256: Some(actual_sha),
                        reason: "sha256_mismatch".to_string(),
                    });
                }
                Err(e) => {
                    mismatched.push(TemplateIntegrityMismatch {
                        template_id: tid,
                        version: ver,
                        storage_location: path_str,
                        expected_sha256: expected_sha,
                        actual_sha256: None,
                        reason: format!("read_error: {e}"),
                    });
                }
            },
        }
    }

    Ok(TemplateIntegrityReport {
        integrity_ok: mismatched.is_empty(),
        checked_count,
        verified_count,
        mismatched,
    })
}

/// T01: Admin integrity verification endpoint (`GET /v1/org/templates/integrity`).
pub(crate) async fn check_org_template_integrity(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> ApiResp {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !caller_is_template_governance(&caller) && !caller.member.has_action(FadeAction::AuditRead) {
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_PERMISSION_DENIED",
            "仅组织管理员、模板审核员或审计角色可执行模板制品完整性核验",
        );
    }

    let report = match verify_org_template_artifacts(&conn) {
        Ok(r) => r,
        Err(e) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "TEMPLATE_INTEGRITY_ERROR",
                e,
            );
        }
    };
    state.write_audit(
        &conn,
        &caller.member.member_id,
        "template.integrity_check",
        &caller.organization_id,
        if report.integrity_ok { "allow" } else { "deny" },
        format!(
            "Checked {} template artifacts: verified={}, mismatched={}",
            report.checked_count,
            report.verified_count,
            report.mismatched.len()
        ),
    );
    ok_json(json!({
        "ok": true,
        "integrity_ok": report.integrity_ok,
        "checked_count": report.checked_count,
        "verified_count": report.verified_count,
        "mismatched": report.mismatched,
    }))
}

pub(crate) async fn download_org_template_stream(
    State(state): State<OrgServerState>,
    Query(q): Query<TemplateDownloadQuery>,
    headers: HeaderMap,
    AxumPath(template_id): AxumPath<String>,
) -> Response {
    struct ResolvedDownload {
        caller_member_id: String,
        storage_loc: String,
        archive_sha: String,
        size_bytes: u64,
        sig_b64: Option<String>,
        signer_pk: Option<String>,
        version: String,
        backend: String,
        filename: Option<String>,
    }

    let resolved: ResolvedDownload = {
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
            revisions_json: String,
            published_ver: Option<String>,
            published_sha: Option<String>,
            published_loc: Option<String>,
            published_size: i64,
            published_sig: Option<String>,
            published_pk: Option<String>,
            filename: Option<String>,
        }
        let row: Option<TemplateDlRow> = match conn
            .query_row(
                "SELECT latest_version, visibility, approved_internal, visible_department_ids_json, visible_member_ids_json,
                        archive_sha256, size_bytes, storage_backend, storage_location, signature_b64, signer_public_key_b64,
                        created_by, revisions_json, published_version, published_sha256, published_storage_location,
                        published_size_bytes, published_signature_b64, published_signer_public_key_b64, filename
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
                        revisions_json: r.get(12)?,
                        published_ver: r.get(13)?,
                        published_sha: r.get(14)?,
                        published_loc: r.get(15)?,
                        published_size: r.get(16)?,
                        published_sig: r.get(17)?,
                        published_pk: r.get(18)?,
                        filename: r.get(19)?,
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
        let Some(row) = row else {
            return err_json(StatusCode::NOT_FOUND, "TEMPLATE_NOT_FOUND", "组织模板不存在")
                .into_response();
        };

        let row_depts: Vec<String> = serde_json::from_str(&row.depts_raw).unwrap_or_default();
        let row_members: Vec<String> = serde_json::from_str(&row.members_raw).unwrap_or_default();
        let revs: Vec<Value> = serde_json::from_str(&row.revisions_json).unwrap_or_default();

        let requested_ver = q
            .version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (
            target_ver,
            target_approved,
            target_vis,
            target_depts,
            target_members,
            target_loc,
            target_sha,
            target_size,
            target_sig,
            target_pk,
            target_backend,
            target_filename,
        ) = if let Some(req_v) = requested_ver {
            if let Some(rv) = revs
                .iter()
                .rev()
                .find(|v| v.get("version").and_then(Value::as_str) == Some(req_v))
            {
                let rv_approved = rv.get("review_status").and_then(Value::as_str) == Some("approved")
                    || row.published_ver.as_deref() == Some(req_v)
                    || (row.approved != 0 && row.latest_ver == req_v && rv.get("review_status").is_none());
                let rv_vis = rv
                    .get("visibility")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| row.vis.clone());
                let rv_depts: Vec<String> = rv
                    .get("visible_department_ids")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_else(|| row_depts.clone());
                let rv_members: Vec<String> = rv
                    .get("visible_member_ids")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_else(|| row_members.clone());
                let rv_loc = rv
                    .get("storage_location")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| {
                        if row.published_ver.as_deref() == Some(req_v) {
                            row.published_loc.clone()
                        } else if row.latest_ver == req_v {
                            row.storage_loc.clone()
                        } else {
                            None
                        }
                    });
                let rv_sha = rv
                    .get("sha256")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| {
                        if row.published_ver.as_deref() == Some(req_v) {
                            row.published_sha.clone()
                        } else if row.latest_ver == req_v {
                            row.archive_sha.clone()
                        } else {
                            None
                        }
                    });
                let rv_size = rv
                    .get("size_bytes")
                    .and_then(Value::as_i64)
                    .unwrap_or_else(|| {
                        if row.published_ver.as_deref() == Some(req_v) {
                            row.published_size
                        } else {
                            row.size_bytes
                        }
                    });
                let rv_sig = rv
                    .get("signature_b64")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| {
                        if row.published_ver.as_deref() == Some(req_v) {
                            row.published_sig.clone()
                        } else if row.latest_ver == req_v {
                            row.sig_b64.clone()
                        } else {
                            None
                        }
                    });
                let rv_pk = rv
                    .get("signer_public_key_b64")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| {
                        if row.published_ver.as_deref() == Some(req_v) {
                            row.published_pk.clone()
                        } else if row.latest_ver == req_v {
                            row.signer_pk.clone()
                        } else {
                            None
                        }
                    });
                let rv_backend = rv
                    .get("storage_backend")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| row.backend.clone());
                let rv_fname = rv
                    .get("filename")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| row.filename.clone());
                (
                    req_v.to_string(),
                    rv_approved,
                    rv_vis,
                    rv_depts,
                    rv_members,
                    rv_loc,
                    rv_sha,
                    rv_size,
                    rv_sig,
                    rv_pk,
                    rv_backend,
                    rv_fname,
                )
            } else if row.published_ver.as_deref() == Some(req_v) {
                (
                    req_v.to_string(),
                    true,
                    row.vis.clone(),
                    row_depts.clone(),
                    row_members.clone(),
                    row.published_loc.clone().or_else(|| row.storage_loc.clone()),
                    row.published_sha.clone().or_else(|| row.archive_sha.clone()),
                    row.published_size,
                    row.published_sig.clone().or_else(|| row.sig_b64.clone()),
                    row.published_pk.clone().or_else(|| row.signer_pk.clone()),
                    row.backend.clone(),
                    row.filename.clone(),
                )
            } else if row.latest_ver == req_v {
                (
                    req_v.to_string(),
                    row.approved != 0,
                    row.vis.clone(),
                    row_depts.clone(),
                    row_members.clone(),
                    row.storage_loc.clone(),
                    row.archive_sha.clone(),
                    row.size_bytes,
                    row.sig_b64.clone(),
                    row.signer_pk.clone(),
                    row.backend.clone(),
                    row.filename.clone(),
                )
            } else {
                return err_json(
                    StatusCode::NOT_FOUND,
                    "TEMPLATE_VERSION_NOT_FOUND",
                    format!("组织模板不存在版本 `{req_v}`"),
                )
                .into_response();
            }
        } else if let Some(ref pub_v) = row.published_ver {
            // Default download ALWAYS resolves the approved/published version when one exists!
            let pub_rv = revs
                .iter()
                .rev()
                .find(|v| v.get("version").and_then(Value::as_str) == Some(pub_v.as_str()));
            let pub_fname = pub_rv
                .and_then(|rv| rv.get("filename").and_then(Value::as_str).map(str::to_string))
                .or_else(|| row.filename.clone());
            let pub_backend = pub_rv
                .and_then(|rv| {
                    rv.get("storage_backend")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .unwrap_or_else(|| row.backend.clone());
            (
                pub_v.clone(),
                true,
                row.vis.clone(),
                row_depts.clone(),
                row_members.clone(),
                row.published_loc.clone().or_else(|| row.storage_loc.clone()),
                row.published_sha.clone().or_else(|| row.archive_sha.clone()),
                if row.published_size > 0 {
                    row.published_size
                } else {
                    row.size_bytes
                },
                row.published_sig.clone().or_else(|| row.sig_b64.clone()),
                row.published_pk.clone().or_else(|| row.signer_pk.clone()),
                pub_backend,
                pub_fname,
            )
        } else {
            (
                row.latest_ver.clone(),
                row.approved != 0,
                row.vis.clone(),
                row_depts.clone(),
                row_members.clone(),
                row.storage_loc.clone(),
                row.archive_sha.clone(),
                row.size_bytes,
                row.sig_b64.clone(),
                row.signer_pk.clone(),
                row.backend.clone(),
                row.filename.clone(),
            )
        };

        if !caller_can_view_template(
            &caller,
            target_approved,
            &target_vis,
            &target_depts,
            &target_members,
            &row.created_by,
        ) {
            return err_json(
                StatusCode::FORBIDDEN,
                "ORG_TEMPLATE_ACCESS_DENIED",
                "当前成员无权下载该组织模板版本",
            )
            .into_response();
        }
        let Some(loc) = target_loc.filter(|s| !s.trim().is_empty()) else {
            return err_json(
                StatusCode::NOT_FOUND,
                "TEMPLATE_ARCHIVE_MISSING",
                "该模板版本仅包含元数据，尚未上传归档包",
            )
            .into_response();
        };

        ResolvedDownload {
            caller_member_id: caller.member.member_id,
            storage_loc: loc,
            archive_sha: target_sha.unwrap_or_default(),
            size_bytes: target_size.max(0) as u64,
            sig_b64: target_sig,
            signer_pk: target_pk,
            version: target_ver,
            backend: target_backend,
            filename: target_filename,
        }
    };

    let content_disp =
        build_content_disposition(&template_id, &resolved.version, resolved.filename.as_deref());

    if resolved.backend == "org_s3_oss" || resolved.storage_loc.starts_with("s3://") {
        let s3_creds = {
            let conn = state.conn.lock().expect("db");
            let policy = match load_template_policy(&conn) {
                Ok(p) => p,
                Err(e) => {
                    return err_json(StatusCode::INTERNAL_SERVER_ERROR, "POLICY_STORAGE", e)
                        .into_response();
                }
            };
            match load_org_s3_creds(&state, &conn, &policy) {
                Ok(c) => c,
                Err((st, code, msg)) => return err_json(st, code, msg).into_response(),
            }
        };
        let rest = resolved
            .storage_loc
            .strip_prefix("s3://")
            .unwrap_or(&resolved.storage_loc);
        let object_key = rest.split_once('/').map(|(_, k)| k).unwrap_or(rest);
        let Ok(parsed) = reqwest::Url::parse(s3_creds.endpoint.trim()) else {
            return err_json(
                StatusCode::BAD_REQUEST,
                "ORG_S3_INVALID_ENDPOINT",
                "S3 地址无效",
            )
            .into_response();
        };
        let host_header = match parsed.port() {
            Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("")),
            None => parsed.host_str().unwrap_or("").to_string(),
        };
        let origin = format!("{}://{host_header}", parsed.scheme());
        let base_path = parsed.path().trim_end_matches('/');
        let uri_path = format!(
            "{base_path}/{}/{}",
            s3_creds.bucket.trim(),
            object_key.trim_start_matches('/')
        );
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
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "HTTP_CLIENT",
                "HTTP 客户端不可用",
            )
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
            return err_json(
                StatusCode::BAD_GATEWAY,
                "ORG_S3_DOWNLOAD_FAILED",
                "连接组织 S3 失败",
            )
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
        {
            let conn = state.conn.lock().expect("db");
            state.write_audit(
                &conn,
                &resolved.caller_member_id,
                "template.download_stream",
                &template_id,
                "allow",
                format!(
                    "Streaming S3 download v{} ({} bytes)",
                    resolved.version, resolved.size_bytes
                ),
            );
        }
        let body = Body::from_stream(resp.bytes_stream().map(|res| {
            res.map(|b| Bytes::from(b.to_vec()))
                .map_err(std::io::Error::other)
        }));
        let mut builder = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CONTENT_DISPOSITION, &content_disp)
            .header("x-content-sha256", &resolved.archive_sha)
            .header("x-wpmmcc-artifact-sha256", &resolved.archive_sha)
            .header("x-template-version", &resolved.version);
        if resolved.size_bytes > 0 {
            builder = builder.header(header::CONTENT_LENGTH, resolved.size_bytes.to_string());
        }
        if let Some(sig) = resolved.sig_b64 {
            builder = builder.header("x-template-signature-b64", sig);
        }
        if let Some(pk) = resolved.signer_pk {
            builder = builder.header("x-signer-public-key-b64", pk);
        }
        return builder
            .body(body)
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    // T07: Verify on-disk bytes match expected_sha256 BEFORE returning 200!
    // If missing or tampered, return 409 ARTIFACT_INTEGRITY_MISMATCH!
    let verify_path = PathBuf::from(&resolved.storage_loc);
    let verify_res =
        tokio::task::spawn_blocking(move || hash_file_streaming_blocking(&verify_path)).await;
    let verified_size = match verify_res {
        Ok(Ok((actual_sha, actual_size))) => {
            if !resolved.archive_sha.is_empty() && actual_sha != resolved.archive_sha {
                let conn = state.conn.lock().expect("db");
                state.write_audit(
                    &conn,
                    &resolved.caller_member_id,
                    "template.download_integrity_failed",
                    &template_id,
                    "deny",
                    format!(
                        "Artifact SHA-256 mismatch for v{}: expected={}, actual={actual_sha}",
                        resolved.version, resolved.archive_sha
                    ),
                );
                return (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "ok": false,
                        "code": "ARTIFACT_INTEGRITY_MISMATCH",
                        "error": "磁盘上的模板制品摘要与登记值不一致，已拒绝交付",
                        "template_id": template_id,
                        "version": resolved.version,
                        "expected_sha256": resolved.archive_sha,
                        "actual_sha256": actual_sha,
                    })),
                )
                    .into_response();
            }
            actual_size
        }
        Ok(Err(reason)) => {
            let conn = state.conn.lock().expect("db");
            state.write_audit(
                &conn,
                &resolved.caller_member_id,
                "template.download_integrity_failed",
                &template_id,
                "deny",
                format!(
                    "Artifact missing or unreadable for v{}: {reason}",
                    resolved.version
                ),
            );
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "ok": false,
                    "code": "ARTIFACT_INTEGRITY_MISMATCH",
                    "error": format!("模板制品文件缺失或校验失败，已拒绝交付: {reason}"),
                    "template_id": template_id,
                    "version": resolved.version,
                    "expected_sha256": resolved.archive_sha,
                })),
            )
                .into_response();
        }
        Err(e) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "TEMPLATE_VERIFY_TASK",
                e.to_string(),
            )
            .into_response();
        }
    };

    let file = match tokio::fs::File::open(&resolved.storage_loc).await {
        Ok(f) => f,
        Err(e) => {
            return err_json(
                StatusCode::CONFLICT,
                "ARTIFACT_INTEGRITY_MISMATCH",
                format!("无法打开已核验模板制品文件: {e}"),
            )
            .into_response();
        }
    };

    {
        let conn = state.conn.lock().expect("db");
        state.write_audit(
            &conn,
            &resolved.caller_member_id,
            "template.download_stream",
            &template_id,
            "allow",
            format!(
                "Verified streaming download v{} ({verified_size} bytes, sha256={})",
                resolved.version, resolved.archive_sha
            ),
        );
    }

    let stream = ReaderStream::new(file);
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_DISPOSITION, &content_disp)
        .header("x-content-sha256", &resolved.archive_sha)
        .header("x-wpmmcc-artifact-sha256", &resolved.archive_sha)
        .header("x-template-version", &resolved.version)
        .header(header::CONTENT_LENGTH, verified_size.to_string());
    if let Some(sig) = resolved.sig_b64 {
        builder = builder.header("x-template-signature-b64", sig);
    }
    if let Some(pk) = resolved.signer_pk {
        builder = builder.header("x-signer-public-key-b64", pk);
    }
    builder
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
