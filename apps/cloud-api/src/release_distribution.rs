//! Phase 3 Batch 4 (`D01` / `D02` / `D04` / `O05` + `V14` / `V15` / `V17` / `V18`):
//! - Unified official release catalog (`software_releases`, `software_artifacts`, `software_channel_revisions`)
//! - Strict 3-role software publishing separation (`release_builder` -> `release_verifier` -> `release_publisher` + `super_admin`;
//!   `billing_admin` and template governance roles are strictly denied `403`, and `verifier != creator` is enforced)
//! - Atomic CAS channel promotion (`expected_previous_revision_seq` -> single winner, loser gets `409 REVISION_CONFLICT`)
//! - Single source of truth across Portal manifest (`/v1/releases/manifest.json`), Tauri updater
//!   (`/v1/releases/desktop/{target}/{arch}/{current_version}`), and FADE Org Release Catalog (`/v1/fade/releases/catalog`)
//! - Controlled artifact delivery (`/v1/releases/download/{artifact_id}` + `GET/HEAD /v1/releases/files/{artifact_id}/{filename}`)
//!   supporting both LocalDisk and S3/MinIO-compatible object storage with RFC 9110 `206` / `416` / `If-Range` / `304`
//! - Idempotent byte-range interval-merge delivery telemetry (`POST /v1/releases/telemetry/delivery-events`)
//! - Privacy-first opt-in personal telemetry (`POST /v1/releases/telemetry/personal-event`)

use std::cmp::Ordering;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use axum::{
    Json,
    body::Body,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use ring::signature::{ED25519, UnparsedPublicKey};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    CloudError, CloudState,
    admin::{self, AdminAccountItem, AdminRole, CreateAdminUserReq},
    auth,
    storage::{TemplateObjectStore, normalize_clean_object_key, sha256_hex, sign_s3_headers},
    templates,
};

pub const TELEMETRY_SCHEMA_VERSION: &str = "1.0";
const DEFAULT_PUBLISHER: &str = "wpmmcc-dev";
const DEFAULT_CHANNEL: &str = "stable";
const DEFAULT_MANIFEST_TTL_HOURS: i64 = 168;

// ============================================================================
// Explicit Target Mapping Table (D02)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetMapping {
    pub target_key: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub fade_platform_os: &'static str,
    pub dir_path: &'static str,
    pub tauri_target: &'static str,
    pub tauri_arch: &'static str,
    pub rust_target: &'static str,
    pub default_label: &'static str,
    pub default_filename: &'static str,
    pub default_package_kind: &'static str,
}

pub const TARGET_MAPPINGS: &[TargetMapping] = &[
    TargetMapping {
        target_key: "win-x64",
        os: "windows",
        arch: "x64",
        fade_platform_os: "windows",
        dir_path: "windows/x64",
        tauri_target: "windows",
        tauri_arch: "x86_64",
        rust_target: "x86_64-pc-windows-msvc",
        default_label: "Windows x64 (NSIS)",
        default_filename: "wpmmcc-dev_win-x64.exe",
        default_package_kind: "nsis_exe",
    },
    TargetMapping {
        target_key: "win-arm64",
        os: "windows",
        arch: "arm64",
        fade_platform_os: "windows",
        dir_path: "windows/arm64",
        tauri_target: "windows",
        tauri_arch: "aarch64",
        rust_target: "aarch64-pc-windows-msvc",
        default_label: "Windows ARM64 (NSIS)",
        default_filename: "wpmmcc-dev_win-arm64.exe",
        default_package_kind: "nsis_exe",
    },
    TargetMapping {
        target_key: "darwin-x64",
        os: "darwin",
        arch: "x64",
        fade_platform_os: "macos",
        dir_path: "darwin/x64",
        tauri_target: "darwin",
        tauri_arch: "x86_64",
        rust_target: "x86_64-apple-darwin",
        default_label: "macOS Intel (DMG)",
        default_filename: "wpmmcc-dev_darwin-x64.dmg",
        default_package_kind: "dmg",
    },
    TargetMapping {
        target_key: "darwin-arm64",
        os: "darwin",
        arch: "arm64",
        fade_platform_os: "macos",
        dir_path: "darwin/arm64",
        tauri_target: "darwin",
        tauri_arch: "aarch64",
        rust_target: "aarch64-apple-darwin",
        default_label: "macOS Apple Silicon (DMG)",
        default_filename: "wpmmcc-dev_darwin-arm64.dmg",
        default_package_kind: "dmg",
    },
    TargetMapping {
        target_key: "linux-x64",
        os: "linux",
        arch: "x64",
        fade_platform_os: "linux",
        dir_path: "linux/x64",
        tauri_target: "linux",
        tauri_arch: "x86_64",
        rust_target: "x86_64-unknown-linux-gnu",
        default_label: "Linux x64 (.deb)",
        default_filename: "wpmmcc-dev_linux-x64.deb",
        default_package_kind: "deb",
    },
    TargetMapping {
        target_key: "linux-arm64",
        os: "linux",
        arch: "arm64",
        fade_platform_os: "linux",
        dir_path: "linux/arm64",
        tauri_target: "linux",
        tauri_arch: "aarch64",
        rust_target: "aarch64-unknown-linux-gnu",
        default_label: "Linux ARM64 (.deb)",
        default_filename: "wpmmcc-dev_linux-arm64.deb",
        default_package_kind: "deb",
    },
];

pub fn resolve_target_by_portal_id(raw: &str) -> Result<&'static TargetMapping, CloudError> {
    let key = raw.trim().to_ascii_lowercase();
    TARGET_MAPPINGS
        .iter()
        .find(|m| m.target_key == key)
        .ok_or_else(|| CloudError::UnknownTarget(format!("未知的目标平台标识 `{raw}`")))
}

pub fn resolve_target_by_key_or_alias(raw: &str) -> Result<&'static TargetMapping, CloudError> {
    let norm = raw.trim().to_ascii_lowercase();
    TARGET_MAPPINGS
        .iter()
        .find(|m| {
            m.target_key == norm
                || m.dir_path == norm
                || format!("{}/{}", m.tauri_target, m.tauri_arch) == norm
                || format!("{}/{}", m.fade_platform_os, m.arch) == norm
                || m.rust_target == norm
        })
        .ok_or_else(|| CloudError::UnknownTarget(format!("未知的目标平台映射 `{raw}`")))
}

pub fn resolve_target_by_os_arch(
    os: &str,
    arch: &str,
) -> Result<&'static TargetMapping, CloudError> {
    let os_norm = match os.trim().to_ascii_lowercase().as_str() {
        "windows" => "windows",
        "darwin" | "macos" => "darwin",
        "linux" => "linux",
        other => {
            return Err(CloudError::UnknownTarget(format!(
                "不支持的目标操作系统 `{other}`"
            )));
        }
    };
    let arch_norm = match arch.trim().to_ascii_lowercase().as_str() {
        "x64" | "x86_64" => "x64",
        "arm64" | "aarch64" => "arm64",
        other => {
            return Err(CloudError::UnknownTarget(format!(
                "不支持的目标架构 `{other}`"
            )));
        }
    };
    TARGET_MAPPINGS
        .iter()
        .find(|m| m.os == os_norm && m.arch == arch_norm)
        .ok_or_else(|| {
            CloudError::UnknownTarget(format!("未知的目标组合 `{os}/{arch}`"))
        })
}

pub fn resolve_target_by_tauri(
    target: &str,
    arch: &str,
) -> Result<&'static TargetMapping, CloudError> {
    resolve_target_by_os_arch(target, arch)
}

fn validate_component(raw: &str) -> Result<&'static str, CloudError> {
    match raw.trim() {
        "desktop_client" => Ok("desktop_client"),
        "org_server" => Ok("org_server"),
        other => Err(CloudError::BadRequest(format!(
            "不支持的软件组件 `{other}`（仅允许 desktop_client / org_server）"
        ))),
    }
}

fn validate_channel(raw: &str) -> Result<&'static str, CloudError> {
    match raw.trim() {
        "stable" => Ok("stable"),
        "preview" | "beta" => Ok("preview"),
        "lts" => Ok("lts"),
        other => Err(CloudError::BadRequest(format!(
            "不支持的发布渠道 `{other}`（仅允许 stable / preview / beta / lts）"
        ))),
    }
}

fn validate_purpose(raw: &str) -> Result<&'static str, CloudError> {
    match raw.trim() {
        "installer" => Ok("installer"),
        "updater" => Ok("updater"),
        "offline_bundle" => Ok("offline_bundle"),
        other => Err(CloudError::BadRequest(format!(
            "不支持的制品用途 `{other}`（仅允许 installer / updater / offline_bundle）"
        ))),
    }
}

fn validate_source(raw: Option<&str>, default_src: &str) -> Result<String, CloudError> {
    let s = raw
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(default_src);
    match s {
        "portal"
        | "updater"
        | "mirror"
        | "offline"
        | "offline_bundle"
        | "direct"
        | "optin_personal" => Ok(s.to_string()),
        other => Err(CloudError::BadRequest(format!(
            "不支持的下载来源 `{other}`"
        ))),
    }
}

fn sanitize_object_key_segment(raw: &str) -> String {
    let out: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() || out == "." || out == ".." {
        "v".to_string()
    } else {
        out
    }
}

fn validate_safe_filename(raw: &str) -> Result<String, CloudError> {
    let name = raw.trim();
    if name.is_empty()
        || name.len() > 200
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
        || name.chars().any(|c| c.is_control() || c == '"')
    {
        return Err(CloudError::BadRequest(format!(
            "非法的文件名 `{raw}`（禁止路径穿越或控制字符）"
        )));
    }
    Ok(name.to_string())
}

fn infer_content_type(package_kind: &str) -> &'static str {
    match package_kind {
        "nsis_exe" | "exe" => "application/vnd.microsoft.portable-executable",
        "msi" => "application/x-msi",
        "dmg" => "application/x-apple-diskimage",
        "pkg" => "application/x-newton-compatible-pkg",
        "deb" => "application/vnd.debian.binary-package",
        "rpm" => "application/x-rpm",
        "tar_gz" | "oci_archive" | "offline_bundle" => "application/gzip",
        "zip" => "application/zip",
        "tauri_updater" => "application/octet-stream",
        _ => "application/octet-stream",
    }
}

// ============================================================================
// SemVer 2.0.0 Parsing & Precedence Comparison (never lexical string sort)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<String>,
}

fn parse_semver(raw: &str) -> Result<ParsedSemVer, CloudError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(CloudError::BadRequest("版本号不能为空或过长".to_string()));
    }
    let without_build = trimmed.split('+').next().unwrap_or(trimmed);
    let (core, pre_str) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return Err(CloudError::BadRequest(format!(
            "版本号 `{raw}` 必须符合 SemVer 格式 MAJOR.MINOR.PATCH"
        )));
    }
    let parse_num = |s: &str| -> Result<u64, CloudError> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CloudError::BadRequest(format!(
                "版本号 `{raw}` 包含非法数字段 `{s}`"
            )));
        }
        if s.len() > 1 && s.starts_with('0') {
            return Err(CloudError::BadRequest(format!(
                "版本号 `{raw}` 不允许前导零 `{s}`"
            )));
        }
        s.parse::<u64>()
            .map_err(|_| CloudError::BadRequest(format!("版本号 `{raw}` 数值溢出")))
    };
    let major = parse_num(parts[0])?;
    let minor = parse_num(parts[1])?;
    let patch = parse_num(parts[2])?;
    let mut pre = Vec::new();
    if let Some(p) = pre_str {
        if p.is_empty() {
            return Err(CloudError::BadRequest(format!(
                "版本号 `{raw}` 预发布标识不能为空"
            )));
        }
        for ident in p.split('.') {
            if ident.is_empty()
                || !ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(CloudError::BadRequest(format!(
                    "版本号 `{raw}` 预发布标识 `{ident}` 非法"
                )));
            }
            pre.push(ident.to_string());
        }
    }
    Ok(ParsedSemVer {
        major,
        minor,
        patch,
        pre,
    })
}

fn compare_semver(a: &ParsedSemVer, b: &ParsedSemVer) -> Ordering {
    (a.major, a.minor, a.patch)
        .cmp(&(b.major, b.minor, b.patch))
        .then_with(|| match (a.pre.is_empty(), b.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (ia, ib) in a.pre.iter().zip(b.pre.iter()) {
                    let na = ia.parse::<u64>().ok();
                    let nb = ib.parse::<u64>().ok();
                    let ord = match (na, nb) {
                        (Some(x), Some(y)) => x.cmp(&y),
                        (Some(_), None) => Ordering::Less,
                        (None, Some(_)) => Ordering::Greater,
                        (None, None) => ia.cmp(ib),
                    };
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                a.pre.len().cmp(&b.pre.len())
            }
        })
}

// ============================================================================
// Strict 3-Role Software Publishing Auth (D01 / V14)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseAdminRole {
    SuperAdmin,
    ReleaseBuilder,
    ReleaseVerifier,
    ReleasePublisher,
}

impl ReleaseAdminRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SuperAdmin => "super_admin",
            Self::ReleaseBuilder => "release_builder",
            Self::ReleaseVerifier => "release_verifier",
            Self::ReleasePublisher => "release_publisher",
        }
    }

    pub fn parse_release_only(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "release_builder" => Some(Self::ReleaseBuilder),
            "release_verifier" => Some(Self::ReleaseVerifier),
            "release_publisher" => Some(Self::ReleasePublisher),
            _ => None,
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "super_admin" => Some(Self::SuperAdmin),
            "release_builder" => Some(Self::ReleaseBuilder),
            "release_verifier" => Some(Self::ReleaseVerifier),
            "release_publisher" => Some(Self::ReleasePublisher),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthedReleaseAdmin {
    pub admin_id: String,
    pub actor: String,
    pub role: ReleaseAdminRole,
    pub auth_method: &'static str,
}

async fn lookup_admin_session_raw(
    state: &CloudState,
    token_hash: &str,
) -> Result<Option<(String, String, String, String)>, CloudError> {
    if let Some(pg) = &state.pg_store {
        pg.authenticate_admin_session(token_hash).await
    } else {
        let now = Utc::now().to_rfc3339();
        let conn = state.db.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT u.id, u.email, u.role, u.status
             FROM admin_sessions s
             JOIN admin_users u ON u.id = s.admin_user_id
             WHERE s.token_hash = ?1 AND s.expires_at > ?2",
            params![token_hash, now],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            },
        )
        .optional()
        .map_err(CloudError::from)
    }
}

pub async fn verify_release_admin_role(
    state: &CloudState,
    headers: &HeaderMap,
    allowed_roles: &[ReleaseAdminRole],
) -> Result<AuthedReleaseAdmin, CloudError> {
    if let Some(bearer) = auth::extract_bearer_token(headers)
        && bearer.starts_with("adm_")
    {
        let token_hash = sha256_hex(bearer.as_bytes());
        let Some((admin_id, email, role_raw, status)) =
            lookup_admin_session_raw(state, &token_hash).await?
        else {
            return Err(CloudError::Unauthorized(
                "管理员会话无效或已过期".to_string(),
            ));
        };
        if status != "active" {
            return Err(CloudError::Unauthorized("管理员账号已被禁用".to_string()));
        }
        let Some(role) = ReleaseAdminRole::parse(&role_raw) else {
            // billing_admin, template_reviewer, template_author, template_publisher -> 403 FORBIDDEN!
            return Err(CloudError::Forbidden(format!(
                "管理员角色 `{role_raw}` 无权访问软件版本发布接口（账务与模板审核权限不得发布软件）"
            )));
        };
        if !allowed_roles.contains(&role) {
            return Err(CloudError::Forbidden(format!(
                "当前发布角色 `{}` 无权执行此操作",
                role.as_str()
            )));
        }
        return Ok(AuthedReleaseAdmin {
            admin_id,
            actor: email,
            role,
            auth_method: "session",
        });
    }

    // Bootstrap X-Admin-Secret (+ optional TOTP) path grants SuperAdmin.
    let base = admin::verify_admin_role(state, headers, &[AdminRole::SuperAdmin]).await?;
    let role = ReleaseAdminRole::SuperAdmin;
    if !allowed_roles.contains(&role) {
        return Err(CloudError::Forbidden(
            "当前管理员角色无权执行此操作".to_string(),
        ));
    }
    Ok(AuthedReleaseAdmin {
        admin_id: base.admin_id,
        actor: base.actor,
        role,
        auth_method: base.auth_method,
    })
}

/// Wrapper for `POST /v1/admin/admin-users` supporting `release_builder` / `release_verifier` /
/// `release_publisher` while delegating all other roles cleanly to `templates::admin_create_admin_user_with_governance`.
pub async fn admin_create_admin_user_with_release_roles(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<CreateAdminUserReq>,
) -> Result<Response, CloudError> {
    let Some(rel_role) = ReleaseAdminRole::parse_release_only(&req.role) else {
        return templates::admin_create_admin_user_with_governance(State(state), headers, Json(req))
            .await;
    };

    let authed = admin::verify_admin_role(&state, &headers, &[AdminRole::SuperAdmin]).await?;
    let email = auth::normalize_email(&req.email)?;
    if req.password.len() < 6 {
        return Err(CloudError::BadRequest(
            "管理员密码长度至少需要 6 个字符".to_string(),
        ));
    }
    let pw_hash = auth::hash_password(&req.password)?;
    let totp = req
        .totp_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let admin_id = format!("adm_usr_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now_str = Utc::now().to_rfc3339();
    let role_str = rel_role.as_str();

    if let Some(pg) = &state.pg_store {
        let item = pg
            .create_admin_user(
                &admin_id,
                &email,
                &pw_hash,
                role_str,
                totp.as_deref(),
                &now_str,
                &authed.actor,
            )
            .await?;
        return Ok(Json(json!({ "ok": true, "admin_user": item })).into_response());
    }

    let mut conn = state.db.conn.lock().expect("db lock");
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let exists: bool = tx
        .query_row(
            "SELECT 1 FROM admin_users WHERE email = ?1",
            params![email],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if exists {
        return Err(CloudError::Conflict("该管理员邮箱已存在".to_string()));
    }
    tx.execute(
        "INSERT INTO admin_users (id, email, password_hash, role, totp_secret, status, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'active', ?6, ?6)",
        params![admin_id, email, pw_hash, role_str, totp, now_str],
    )?;
    admin::insert_sqlite_audit_log(
        &tx,
        &authed.actor,
        "admin_user.create",
        &admin_id,
        &json!({ "email": email, "role": role_str }),
    )?;
    tx.commit()?;

    let item = AdminAccountItem {
        id: admin_id,
        email,
        role: role_str.to_string(),
        status: "active".to_string(),
        has_totp: totp.is_some(),
        created_at: now_str.clone(),
        updated_at: now_str,
    };
    Ok(Json(json!({ "ok": true, "admin_user": item })).into_response())
}

/// Wrapper for `GET /v1/admin/auth/me` recognizing release publishing roles alongside template/billing roles.
pub async fn admin_me_with_release_roles(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<Response, CloudError> {
    if let Some(bearer) = auth::extract_bearer_token(&headers)
        && bearer.starts_with("adm_")
    {
        let token_hash = sha256_hex(bearer.as_bytes());
        if let Some((admin_id, email, role_raw, status)) =
            lookup_admin_session_raw(&state, &token_hash).await?
            && let Some(rel_role) = ReleaseAdminRole::parse_release_only(&role_raw)
        {
            if status != "active" {
                return Err(CloudError::Unauthorized("管理员账号已被禁用".to_string()));
            }
            return Ok(Json(json!({
                "ok": true,
                "admin_id": admin_id,
                "email": email,
                "role": rel_role.as_str(),
                "auth_method": "session"
            }))
            .into_response());
        }
    }
    templates::admin_me_with_governance(State(state), headers)
        .await
        .map(IntoResponse::into_response)
}

/// Wrapper for `POST /v1/admin/auth/logout` recognizing release publishing roles.
pub async fn admin_logout_with_release_roles(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<Response, CloudError> {
    if let Some(bearer) = auth::extract_bearer_token(&headers)
        && bearer.starts_with("adm_")
    {
        let token_hash = sha256_hex(bearer.as_bytes());
        if let Some((admin_id, email, role_raw, status)) =
            lookup_admin_session_raw(&state, &token_hash).await?
            && ReleaseAdminRole::parse_release_only(&role_raw).is_some()
        {
            if status != "active" {
                return Err(CloudError::Unauthorized("管理员账号已被禁用".to_string()));
            }
            if let Some(pg) = &state.pg_store {
                pg.revoke_admin_session(&token_hash, &email, &admin_id)
                    .await?;
            } else {
                let mut conn = state.db.conn.lock().expect("db lock");
                let tx = conn.transaction()?;
                tx.execute(
                    "DELETE FROM admin_sessions WHERE token_hash = ?1",
                    params![token_hash],
                )?;
                admin::insert_sqlite_audit_log(
                    &tx,
                    &email,
                    "admin.auth.logout",
                    &admin_id,
                    &json!({}),
                )?;
                tx.commit()?;
            }
            return Ok(Json(json!({ "ok": true, "logged_out": true })).into_response());
        }
    }
    admin::admin_logout(State(state), headers)
        .await
        .map(IntoResponse::into_response)
}

// ============================================================================
// Object Store Read Helpers (LocalDisk + S3/MinIO-Compatible)
// ============================================================================

fn extract_host(url: &str) -> String {
    let after_scheme = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(url);
    after_scheme
        .split('/')
        .next()
        .unwrap_or("localhost")
        .to_string()
}

async fn read_object_full(
    store: &TemplateObjectStore,
    object_key: &str,
) -> Result<Vec<u8>, CloudError> {
    match store {
        TemplateObjectStore::LocalDisk { base_dir } => {
            let clean = normalize_clean_object_key(object_key, None)?;
            let path = base_dir.join(&clean);
            if !path.is_file() {
                return Err(CloudError::NotFound(format!(
                    "对象文件不存在: {clean}"
                )));
            }
            std::fs::read(&path).map_err(CloudError::from)
        }
        TemplateObjectStore::S3Compatible { client, cfg } => {
            let clean = normalize_clean_object_key(object_key, Some(&cfg.bucket))?;
            let canonical_uri = format!("/{}/{}", cfg.bucket, clean);
            let host = extract_host(&cfg.endpoint);
            let empty_hash = sha256_hex(b"");
            let sig_headers = sign_s3_headers(cfg, "GET", &canonical_uri, &host, &empty_hash, Utc::now());
            let url = format!("{}{canonical_uri}", cfg.endpoint.trim_end_matches('/'));
            let mut req = client.get(&url);
            for (k, v) in sig_headers {
                req = req.header(&k, &v);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| CloudError::ServiceUnavailable(format!("对象存储读取失败: {e}")))?;
            if resp.status() == reqwest::StatusCode::NOT_FOUND {
                return Err(CloudError::NotFound(format!("对象不存在: {clean}")));
            }
            if !resp.status().is_success() {
                return Err(CloudError::ServiceUnavailable(format!(
                    "对象存储返回 HTTP {}",
                    resp.status()
                )));
            }
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| CloudError::ServiceUnavailable(format!("读取对象字节失败: {e}")))?;
            Ok(bytes.to_vec())
        }
    }
}

async fn read_object_range(
    store: &TemplateObjectStore,
    object_key: &str,
    range: Option<(u64, u64)>,
) -> Result<(Vec<u8>, u64), CloudError> {
    match store {
        TemplateObjectStore::LocalDisk { base_dir } => {
            let clean = normalize_clean_object_key(object_key, None)?;
            let path = base_dir.join(&clean);
            if !path.is_file() {
                return Err(CloudError::NotFound(format!(
                    "对象文件不存在: {clean}"
                )));
            }
            let mut file = File::open(&path)?;
            let total_bytes = file.metadata()?.len();
            if let Some((start, end)) = range {
                if start >= total_bytes || end >= total_bytes || start > end {
                    return Err(CloudError::ServiceUnavailable(
                        "对象实际长度与元数据不一致".to_string(),
                    ));
                }
                let len = (end - start + 1) as usize;
                file.seek(SeekFrom::Start(start))?;
                let mut buf = vec![0u8; len];
                file.read_exact(&mut buf)?;
                Ok((buf, total_bytes))
            } else {
                let mut buf = Vec::with_capacity(total_bytes as usize);
                file.read_to_end(&mut buf)?;
                Ok((buf, total_bytes))
            }
        }
        TemplateObjectStore::S3Compatible { client, cfg } => {
            let clean = normalize_clean_object_key(object_key, Some(&cfg.bucket))?;
            let canonical_uri = format!("/{}/{}", cfg.bucket, clean);
            let host = extract_host(&cfg.endpoint);
            let empty_hash = sha256_hex(b"");
            let sig_headers = sign_s3_headers(cfg, "GET", &canonical_uri, &host, &empty_hash, Utc::now());
            let url = format!("{}{canonical_uri}", cfg.endpoint.trim_end_matches('/'));
            let mut req = client.get(&url);
            for (k, v) in sig_headers {
                req = req.header(&k, &v);
            }
            if let Some((start, end)) = range {
                req = req.header("Range", format!("bytes={start}-{end}"));
            }
            let resp = req
                .send()
                .await
                .map_err(|e| CloudError::ServiceUnavailable(format!("对象存储读取失败: {e}")))?;
            let st = resp.status();
            if st == reqwest::StatusCode::NOT_FOUND {
                return Err(CloudError::NotFound(format!("对象不存在: {clean}")));
            }
            if !st.is_success() {
                return Err(CloudError::ServiceUnavailable(format!(
                    "对象存储返回 HTTP {st}"
                )));
            }
            let content_range_total = resp
                .headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.rsplit('/').next())
                .and_then(|t| t.parse::<u64>().ok());
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| CloudError::ServiceUnavailable(format!("读取对象字节失败: {e}")))?;
            if let Some((start, end)) = range {
                if st == reqwest::StatusCode::PARTIAL_CONTENT {
                    let total = content_range_total.unwrap_or(bytes.len() as u64);
                    Ok((bytes.to_vec(), total))
                } else {
                    // Upstream ignored Range and returned 200 full body -> slice cleanly.
                    let total = bytes.len() as u64;
                    if start >= total || end >= total || start > end {
                        return Err(CloudError::ServiceUnavailable(
                            "对象实际长度与元数据不一致".to_string(),
                        ));
                    }
                    Ok((bytes[start as usize..=end as usize].to_vec(), total))
                }
            } else {
                let total = bytes.len() as u64;
                Ok((bytes.to_vec(), total))
            }
        }
    }
}

async fn stat_object_size(
    store: &TemplateObjectStore,
    object_key: &str,
) -> Result<u64, CloudError> {
    match store {
        TemplateObjectStore::LocalDisk { base_dir } => {
            let clean = normalize_clean_object_key(object_key, None)?;
            let path = base_dir.join(&clean);
            if !path.is_file() {
                return Err(CloudError::NotFound(format!("对象文件不存在: {clean}")));
            }
            Ok(std::fs::metadata(&path)?.len())
        }
        TemplateObjectStore::S3Compatible { client, cfg } => {
            let clean = normalize_clean_object_key(object_key, Some(&cfg.bucket))?;
            let canonical_uri = format!("/{}/{}", cfg.bucket, clean);
            let host = extract_host(&cfg.endpoint);
            let empty_hash = sha256_hex(b"");
            let sig_headers = sign_s3_headers(cfg, "HEAD", &canonical_uri, &host, &empty_hash, Utc::now());
            let url = format!("{}{canonical_uri}", cfg.endpoint.trim_end_matches('/'));
            let mut req = client.head(&url);
            for (k, v) in sig_headers {
                req = req.header(&k, &v);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| CloudError::ServiceUnavailable(format!("对象存储 HEAD 失败: {e}")))?;
            if resp.status() == reqwest::StatusCode::NOT_FOUND {
                return Err(CloudError::NotFound(format!("对象不存在: {clean}")));
            }
            if !resp.status().is_success() {
                return Err(CloudError::ServiceUnavailable(format!(
                    "对象存储 HEAD 返回 HTTP {}",
                    resp.status()
                )));
            }
            resp.headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(|| {
                    CloudError::ServiceUnavailable("对象存储 HEAD 缺少 Content-Length".to_string())
                })
        }
    }
}

// ============================================================================
// Artifact Format / Magic Header / Integrity Validation (D01 / V14)
// ============================================================================

fn validate_artifact_format_and_magic(
    bytes: &[u8],
    package_kind: &str,
    os: &str,
    arch: &str,
    purpose: &str,
) -> Result<(), String> {
    if bytes.is_empty() {
        return Err("制品为 0 字节空文件，拒绝验收".to_string());
    }
    if bytes.len() < 16 {
        return Err(format!(
            "制品体积过小（{} 字节），不可能是有效安装包或更新制品",
            bytes.len()
        ));
    }

    let is_gzip = bytes.len() >= 2 && bytes[0] == 0x1F && bytes[1] == 0x8B;
    let is_zip = bytes.len() >= 4 && &bytes[0..4] == b"PK\x03\x04";
    let is_zstd = bytes.len() >= 4 && bytes[0..4] == [0x28, 0xB5, 0x2F, 0xFD];
    let is_xz = bytes.len() >= 6 && bytes[0..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
    let is_tar = bytes.len() >= 262 && &bytes[257..262] == b"ustar";
    let is_pe = bytes.len() >= 2 && &bytes[0..2] == b"MZ";

    match package_kind {
        "nsis_exe" | "exe" => {
            if os != "windows" {
                return Err(format!("包类型 `{package_kind}` 与目标系统 `{os}` 不匹配"));
            }
            if !is_pe {
                return Err("Windows 可执行安装包缺少 PE/MZ 魔数头".to_string());
            }
            // If full PE COFF header is present, also verify machine architecture!
            if bytes.len() >= 64 {
                let pe_off =
                    u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
                if pe_off >= 64
                    && pe_off + 6 <= bytes.len()
                    && &bytes[pe_off..pe_off + 4] == b"PE\0\0"
                {
                    let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
                    let expected = if arch == "x64" { 0x8664u16 } else { 0xAA64u16 };
                    if machine != expected {
                        return Err(format!(
                            "PE 机器架构 (0x{machine:04x}) 与目标 `{arch}` (0x{expected:04x}) 不符"
                        ));
                    }
                }
            }
            Ok(())
        }
        "msi" => {
            if os != "windows" {
                return Err(format!("包类型 `msi` 与目标系统 `{os}` 不匹配"));
            }
            let msi_magic = [0xD0u8, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
            if !bytes.starts_with(&msi_magic) {
                return Err("Windows MSI 安装包缺少 OLE 复合文档魔数头".to_string());
            }
            Ok(())
        }
        "dmg" => {
            if os != "darwin" {
                return Err(format!("包类型 `dmg` 与目标系统 `{os}` 不匹配"));
            }
            let has_koly_trailer = bytes.len() >= 512
                && &bytes[bytes.len() - 512..bytes.len() - 508] == b"koly";
            let has_dmg_magic = bytes.starts_with(b"koly")
                || bytes.starts_with(b"xar!")
                || bytes.starts_with(b"BZh")
                || bytes.starts_with(&[0x78, 0x01])
                || bytes.starts_with(&[0x78, 0x9C])
                || bytes.starts_with(&[0x78, 0xDA])
                || has_koly_trailer;
            if !has_dmg_magic {
                return Err("macOS DMG 镜像缺少有效的 UDIF/koly/zlib/xar 魔数".to_string());
            }
            Ok(())
        }
        "pkg" => {
            if os != "darwin" {
                return Err(format!("包类型 `pkg` 与目标系统 `{os}` 不匹配"));
            }
            if !bytes.starts_with(b"xar!") {
                return Err("macOS PKG 安装包缺少 xar! 魔数头".to_string());
            }
            Ok(())
        }
        "deb" => {
            if os != "linux" {
                return Err(format!("包类型 `deb` 与目标系统 `{os}` 不匹配"));
            }
            if !bytes.starts_with(b"!<arch>\n") {
                return Err("Linux DEB 安装包缺少 `!<arch>\\n` 魔数头".to_string());
            }
            Ok(())
        }
        "rpm" => {
            if os != "linux" {
                return Err(format!("包类型 `rpm` 与目标系统 `{os}` 不匹配"));
            }
            if !bytes.starts_with(&[0xED, 0xAB, 0xEE, 0xDB]) {
                return Err("Linux RPM 安装包缺少 RPM 魔数头".to_string());
            }
            Ok(())
        }
        "appimage" => {
            if os != "linux" {
                return Err(format!("包类型 `appimage` 与目标系统 `{os}` 不匹配"));
            }
            if !bytes.starts_with(&[0x7F, b'E', b'L', b'F']) {
                return Err("Linux AppImage 缺少 ELF 魔数头".to_string());
            }
            if bytes.len() >= 20 {
                let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
                if e_machine != 0 {
                    let expected = if arch == "x64" { 0x3Eu16 } else { 0xB7u16 };
                    if e_machine != expected {
                        return Err(format!(
                            "ELF 架构 (0x{e_machine:04x}) 与目标 `{arch}` (0x{expected:04x}) 不符"
                        ));
                    }
                }
            }
            Ok(())
        }
        "tauri_updater" => {
            if purpose != "updater" {
                return Err("`tauri_updater` 包类型仅可用于 `updater` 用途".to_string());
            }
            let valid = is_gzip || is_zip || is_zstd || is_xz || (os == "windows" && is_pe);
            if !valid {
                return Err(
                    "Tauri 更新制品缺少有效的压缩/归档魔数（gzip/zip/zstd/xz 或 Windows PE）"
                        .to_string(),
                );
            }
            Ok(())
        }
        "tar_gz" | "oci_archive" | "offline_bundle" => {
            if !(is_gzip || is_zstd || is_xz || is_zip || is_tar) {
                return Err(format!(
                    "归档包 `{package_kind}` 缺少有效压缩或 tar 魔数头"
                ));
            }
            Ok(())
        }
        "zip" => {
            if !is_zip {
                return Err("ZIP 包缺少 PK\\x03\\x04 魔数头".to_string());
            }
            Ok(())
        }
        other => Err(format!("不支持的制品包类型 `{other}`")),
    }
}

fn validate_signature_material(
    signature: &str,
    signing_key_id: &str,
    sha256_hex_str: &str,
    bytes: &[u8],
    public_key_b64: Option<&str>,
) -> Result<(), String> {
    let sig_trim = signature.trim();
    let kid_trim = signing_key_id.trim();
    if sig_trim.len() < 16 || sig_trim.chars().any(char::is_whitespace) {
        return Err("制品缺少有效签名（signature 不能为空或过短）".to_string());
    }
    if kid_trim.is_empty() {
        return Err("制品缺少签名密钥标识（signing_key_id 不能为空）".to_string());
    }
    if let Some(pk_b64) = public_key_b64.map(str::trim).filter(|s| !s.is_empty()) {
        let pk_bytes = B64
            .decode(pk_b64)
            .map_err(|_| "提供的 Ed25519 公钥不是有效 Base64".to_string())?;
        let raw_sig_str = sig_trim.strip_prefix("ed25519:").unwrap_or(sig_trim);
        let sig_bytes = B64
            .decode(raw_sig_str)
            .map_err(|_| "制品签名不是有效 Base64".to_string())?;
        let verifier = UnparsedPublicKey::new(&ED25519, &pk_bytes);
        let verified_digest = verifier
            .verify(sha256_hex_str.as_bytes(), &sig_bytes)
            .is_ok();
        let verified_raw = verifier.verify(bytes, &sig_bytes).is_ok();
        if !verified_digest && !verified_raw {
            return Err("制品 Ed25519 签名校验失败".to_string());
        }
    }
    Ok(())
}

// ============================================================================
// Byte-Range Interval Merge (D04 / V17) & RFC 9110 Range Parsing
// ============================================================================

pub fn merge_byte_intervals(existing: &[[i64; 2]], new_range: [i64; 2]) -> Vec<[i64; 2]> {
    let mut intervals: Vec<[i64; 2]> = existing.to_vec();
    intervals.push(new_range);
    intervals.sort_by(|a, b| a[0].cmp(&b[0]).then_with(|| a[1].cmp(&b[1])));
    let mut merged: Vec<[i64; 2]> = Vec::with_capacity(intervals.len());
    for iv in intervals {
        if let Some(last) = merged.last_mut()
            && iv[0] <= last[1].saturating_add(1)
        {
            last[1] = last[1].max(iv[1]);
            continue;
        }
        merged.push(iv);
    }
    merged
}

pub fn intervals_covered_bytes(merged: &[[i64; 2]]) -> i64 {
    merged
        .iter()
        .map(|iv| iv[1].saturating_sub(iv[0]).saturating_add(1).max(0))
        .sum()
}

pub fn intervals_cover_full_object(merged: &[[i64; 2]], total_bytes: i64) -> bool {
    total_bytes > 0
        && merged.len() == 1
        && merged[0][0] == 0
        && merged[0][1] == total_bytes - 1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedRange {
    Single(u64, u64),
    Unsatisfiable,
    Malformed,
}

fn parse_single_byte_range(header_val: &str, total_bytes: u64) -> ParsedRange {
    let trimmed = header_val.trim();
    let Some((unit, spec)) = trimmed.split_once('=') else {
        return ParsedRange::Malformed;
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return ParsedRange::Malformed;
    }
    let spec = spec.trim();
    // Explicitly reject multi-range requests (contains ',') cleanly.
    if spec.is_empty() || spec.contains(',') {
        return ParsedRange::Malformed;
    }
    let Some((start_raw, end_raw)) = spec.split_once('-') else {
        return ParsedRange::Malformed;
    };
    // Reject extra dashes
    if end_raw.contains('-') {
        return ParsedRange::Malformed;
    }
    let start_s = start_raw.trim();
    let end_s = end_raw.trim();
    if total_bytes == 0 {
        return ParsedRange::Unsatisfiable;
    }
    match (start_s.is_empty(), end_s.is_empty()) {
        (true, true) => ParsedRange::Malformed,
        (true, false) => {
            // Suffix range: bytes=-N
            let Ok(suffix) = end_s.parse::<u64>() else {
                return ParsedRange::Malformed;
            };
            if suffix == 0 {
                return ParsedRange::Unsatisfiable;
            }
            let start = total_bytes.saturating_sub(suffix);
            ParsedRange::Single(start, total_bytes - 1)
        }
        (false, true) => {
            // Open-ended range: bytes=N-
            let Ok(start) = start_s.parse::<u64>() else {
                return ParsedRange::Malformed;
            };
            if start >= total_bytes {
                return ParsedRange::Unsatisfiable;
            }
            ParsedRange::Single(start, total_bytes - 1)
        }
        (false, false) => {
            let (Ok(start), Ok(end)) = (start_s.parse::<u64>(), end_s.parse::<u64>()) else {
                return ParsedRange::Malformed;
            };
            if start > end || start >= total_bytes {
                return ParsedRange::Unsatisfiable;
            }
            ParsedRange::Single(start, end.min(total_bytes - 1))
        }
    }
}

fn etag_matches_if_none_match(header_val: &str, strong_etag: &str) -> bool {
    let trimmed = header_val.trim();
    if trimmed == "*" {
        return true;
    }
    trimmed.split(',').any(|part| {
        let candidate = part.trim();
        let unweak = candidate.strip_prefix("W/").unwrap_or(candidate).trim();
        unweak == strong_etag
    })
}

fn if_range_matches_strong_etag(header_val: &str, strong_etag: &str) -> bool {
    let trimmed = header_val.trim();
    // RFC 9110 §13.1.5: weak ETags never match If-Range strong comparison.
    if trimmed.starts_with("W/") {
        return false;
    }
    trimmed == strong_etag
}

fn is_prefetch_or_bot(headers: &HeaderMap) -> bool {
    for key in ["purpose", "sec-purpose", "x-purpose"] {
        if let Some(val) = headers.get(key).and_then(|v| v.to_str().ok()) {
            let lower = val.to_ascii_lowercase();
            if lower.contains("prefetch") || lower.contains("prerender") {
                return true;
            }
        }
    }
    if let Some(ua) = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
    {
        let lower = ua.to_ascii_lowercase();
        for needle in [
            "googlebot",
            "bingbot",
            "baiduspider",
            "yandexbot",
            "duckduckbot",
            "slurp",
            "crawler",
            "spider",
            "facebookexternalhit",
            "twitterbot",
            "uptime",
            "healthcheck",
            "probe",
        ] {
            if lower.contains(needle) {
                return true;
            }
        }
    }
    false
}

fn format_size_label(bytes: i64) -> String {
    if bytes <= 0 {
        return "—".to_string();
    }
    let b = bytes as f64;
    if b >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.2} GiB", b / (1024.0 * 1024.0 * 1024.0))
    } else if b >= 1024.0 * 1024.0 {
        format!("{:.2} MiB", b / (1024.0 * 1024.0))
    } else if b >= 1024.0 {
        format!("{:.1} KiB", b / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

// ============================================================================
// Data Models & Request/Response DTOs
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseRow {
    pub release_id: String,
    pub component: String,
    pub version: String,
    pub build_number: String,
    pub git_commit: String,
    pub release_notes: String,
    pub support_until: Option<String>,
    pub compatibility_json: String,
    pub approval_ref: String,
    pub created_by: String,
    pub created_by_admin_id: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactRow {
    pub artifact_id: String,
    pub release_id: String,
    pub purpose: String,
    pub os: String,
    pub arch: String,
    pub package_kind: String,
    pub object_key: String,
    pub filename: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub signature: String,
    pub signing_key_id: String,
    pub verification_report_json: String,
    pub status: String,
    pub created_by: String,
    pub created_by_admin_id: String,
    pub verified_by: Option<String>,
    pub verified_by_admin_id: Option<String>,
    pub verified_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChannelRevisionRow {
    pub revision_id: String,
    pub component: String,
    pub channel: String,
    pub target_key: String,
    pub revision_seq: i64,
    pub release_id: String,
    pub artifact_id: String,
    pub updater_artifact_id: Option<String>,
    pub manifest_sha256: String,
    pub expires_at: String,
    pub previous_revision_seq: i64,
    pub published_by: String,
    pub revoked_at: Option<String>,
    pub revoke_reason: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateReleaseReq {
    pub component: String,
    pub version: String,
    pub build_number: String,
    pub git_commit: String,
    #[serde(default)]
    pub release_notes: String,
    #[serde(default)]
    pub support_until: Option<String>,
    #[serde(default)]
    pub compatibility: Option<Value>,
    #[serde(default)]
    pub compatibility_json: Option<String>,
    #[serde(default)]
    pub approval_ref: String,
}

#[derive(Debug, Deserialize)]
pub struct UploadArtifactReq {
    pub purpose: String,
    #[serde(default)]
    pub target_key: Option<String>,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    pub package_kind: String,
    #[serde(default)]
    pub filename: Option<String>,
    pub content_base64: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub signing_key_id: String,
    #[serde(default)]
    pub content_type: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct VerifyArtifactReq {
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub verification_report: Option<Value>,
    #[serde(default)]
    pub public_key_b64: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PromoteChannelReq {
    pub component: String,
    #[serde(default = "default_channel_string")]
    pub channel: String,
    pub target_key: String,
    pub release_id: String,
    pub artifact_id: String,
    #[serde(default)]
    pub updater_artifact_id: Option<String>,
    pub expected_previous_revision_seq: i64,
    #[serde(default)]
    pub expires_in_hours: Option<i64>,
    #[serde(default)]
    pub expires_at: Option<String>,
}

fn default_channel_string() -> String {
    DEFAULT_CHANNEL.to_string()
}

#[derive(Debug, Deserialize)]
pub struct RevokeChannelReq {
    pub component: String,
    #[serde(default = "default_channel_string")]
    pub channel: String,
    pub target_key: String,
    #[serde(default)]
    pub revision_seq: Option<i64>,
    pub revoke_reason: String,
    #[serde(default = "default_true")]
    pub revoke_artifact: bool,
    #[serde(default)]
    pub fallback_revision_seq: Option<i64>,
    #[serde(default)]
    pub fallback_release_id: Option<String>,
    #[serde(default)]
    pub fallback_artifact_id: Option<String>,
    #[serde(default)]
    pub fallback_updater_artifact_id: Option<String>,
    #[serde(default)]
    pub expires_in_hours: Option<i64>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Default, Deserialize)]
pub struct AdminReleasesQuery {
    #[serde(default)]
    pub component: Option<String>,
    #[serde(default)]
    pub channel: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ManifestQuery {
    #[serde(default)]
    pub channel: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ChannelRevisionQuery {
    #[serde(default)]
    pub component: Option<String>,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct DownloadQuery {
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ServeFileQuery {
    #[serde(default)]
    pub sid: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DeliveryEventReq {
    pub event_id: String,
    #[serde(default)]
    pub session_id: Option<String>,
    pub artifact_id: String,
    pub entity_etag: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(alias = "status")]
    pub status_code: i32,
    #[serde(default = "default_neg_one")]
    pub range_start: i64,
    #[serde(default = "default_neg_one")]
    pub range_end: i64,
    #[serde(default)]
    pub total_bytes: i64,
    #[serde(default)]
    pub observed_at: Option<String>,
    #[serde(default)]
    pub day_utc: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub is_prefetch: bool,
    #[serde(default)]
    pub is_bot: bool,
}

fn default_neg_one() -> i64 {
    -1
}

#[derive(Debug, Default, Deserialize)]
pub struct AdminStatsQuery {
    #[serde(default)]
    pub day_utc: Option<String>,
    #[serde(default)]
    pub component: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub purpose: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub artifact_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DailyStatsRow {
    pub day_utc: String,
    pub component: String,
    pub version: String,
    pub platform: String,
    pub channel: String,
    pub purpose: String,
    pub source: String,
    pub download_requests: i64,
    pub delivery_started: i64,
    pub delivery_completed_estimated: i64,
    pub delivery_errors: i64,
    pub delivery_unknown: i64,
    pub optin_verified: i64,
    pub optin_installed: i64,
    pub optin_first_launch: i64,
    pub optin_upgraded: i64,
    pub telemetry_schema_version: String,
}

// ============================================================================
// DB Access Helpers (SQLite + PostgreSQL Parity)
// ============================================================================

async fn pg_begin_tx(
    pg: &crate::pg_store::PgMirrorStore,
) -> Result<sqlx::Transaction<'_, sqlx::Postgres>, CloudError> {
    pg.pool()
        .begin()
        .await
        .map_err(|e| CloudError::Internal(format!("开启 PostgreSQL 事务失败: {e}")))
}

async fn pg_insert_audit_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: &str,
    action: &str,
    target_id: &str,
    detail: &Value,
) -> Result<(), CloudError> {
    let id = format!("aud_{}", Uuid::new_v4().simple());
    let detail_json = serde_json::to_string(detail)?;
    sqlx::query(
        "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
         VALUES ($1, $2, $3, $4, $5, NOW())",
    )
    .bind(&id)
    .bind(actor)
    .bind(action)
    .bind(target_id)
    .bind(&detail_json)
    .execute(&mut **tx)
    .await
    .map_err(|e| CloudError::Internal(format!("写入发布审计日志失败: {e}")))?;
    Ok(())
}

fn map_release_sqlite(r: &rusqlite::Row<'_>) -> rusqlite::Result<ReleaseRow> {
    Ok(ReleaseRow {
        release_id: r.get(0)?,
        component: r.get(1)?,
        version: r.get(2)?,
        build_number: r.get(3)?,
        git_commit: r.get(4)?,
        release_notes: r.get(5)?,
        support_until: r.get(6)?,
        compatibility_json: r.get(7)?,
        approval_ref: r.get(8)?,
        created_by: r.get(9)?,
        created_by_admin_id: r.get(10)?,
        created_at: r.get(11)?,
    })
}

fn map_artifact_sqlite(r: &rusqlite::Row<'_>) -> rusqlite::Result<ArtifactRow> {
    Ok(ArtifactRow {
        artifact_id: r.get(0)?,
        release_id: r.get(1)?,
        purpose: r.get(2)?,
        os: r.get(3)?,
        arch: r.get(4)?,
        package_kind: r.get(5)?,
        object_key: r.get(6)?,
        filename: r.get(7)?,
        content_type: r.get(8)?,
        size_bytes: r.get(9)?,
        sha256: r.get(10)?,
        signature: r.get(11)?,
        signing_key_id: r.get(12)?,
        verification_report_json: r.get(13)?,
        status: r.get(14)?,
        created_by: r.get(15)?,
        created_by_admin_id: r.get(16)?,
        verified_by: r.get(17)?,
        verified_by_admin_id: r.get(18)?,
        verified_at: r.get(19)?,
        created_at: r.get(20)?,
    })
}

fn map_revision_sqlite(r: &rusqlite::Row<'_>) -> rusqlite::Result<ChannelRevisionRow> {
    Ok(ChannelRevisionRow {
        revision_id: r.get(0)?,
        component: r.get(1)?,
        channel: r.get(2)?,
        target_key: r.get(3)?,
        revision_seq: r.get(4)?,
        release_id: r.get(5)?,
        artifact_id: r.get(6)?,
        updater_artifact_id: r.get(7)?,
        manifest_sha256: r.get(8)?,
        expires_at: r.get(9)?,
        previous_revision_seq: r.get(10)?,
        published_by: r.get(11)?,
        revoked_at: r.get(12)?,
        revoke_reason: r.get(13)?,
        created_at: r.get(14)?,
    })
}

fn map_release_pg(r: &sqlx::postgres::PgRow) -> ReleaseRow {
    use sqlx::Row;
    ReleaseRow {
        release_id: r.get(0),
        component: r.get(1),
        version: r.get(2),
        build_number: r.get(3),
        git_commit: r.get(4),
        release_notes: r.get(5),
        support_until: r.get(6),
        compatibility_json: r.get(7),
        approval_ref: r.get(8),
        created_by: r.get(9),
        created_by_admin_id: r.get(10),
        created_at: r.get(11),
    }
}

fn map_artifact_pg(r: &sqlx::postgres::PgRow) -> ArtifactRow {
    use sqlx::Row;
    ArtifactRow {
        artifact_id: r.get(0),
        release_id: r.get(1),
        purpose: r.get(2),
        os: r.get(3),
        arch: r.get(4),
        package_kind: r.get(5),
        object_key: r.get(6),
        filename: r.get(7),
        content_type: r.get(8),
        size_bytes: r.get(9),
        sha256: r.get(10),
        signature: r.get(11),
        signing_key_id: r.get(12),
        verification_report_json: r.get(13),
        status: r.get(14),
        created_by: r.get(15),
        created_by_admin_id: r.get(16),
        verified_by: r.get(17),
        verified_by_admin_id: r.get(18),
        verified_at: r.get(19),
        created_at: r.get(20),
    }
}

fn map_revision_pg(r: &sqlx::postgres::PgRow) -> ChannelRevisionRow {
    use sqlx::Row;
    ChannelRevisionRow {
        revision_id: r.get(0),
        component: r.get(1),
        channel: r.get(2),
        target_key: r.get(3),
        revision_seq: r.get(4),
        release_id: r.get(5),
        artifact_id: r.get(6),
        updater_artifact_id: r.get(7),
        manifest_sha256: r.get(8),
        expires_at: r.get(9),
        previous_revision_seq: r.get(10),
        published_by: r.get(11),
        revoked_at: r.get(12),
        revoke_reason: r.get(13),
        created_at: r.get(14),
    }
}

macro_rules! select_release_cols {
    () => {
        "release_id, component, version, build_number, git_commit, release_notes, support_until, compatibility_json, approval_ref, created_by, created_by_admin_id, created_at"
    };
}
macro_rules! select_artifact_cols {
    () => {
        "artifact_id, release_id, purpose, os, arch, package_kind, object_key, filename, content_type, size_bytes, sha256, signature, signing_key_id, verification_report_json, status, created_by, created_by_admin_id, verified_by, verified_by_admin_id, verified_at, created_at"
    };
}
macro_rules! select_revision_cols {
    () => {
        "revision_id, component, channel, target_key, revision_seq, release_id, artifact_id, updater_artifact_id, manifest_sha256, expires_at, previous_revision_seq, published_by, revoked_at, revoke_reason, created_at"
    };
}

const SELECT_RELEASE_COLS: &str = select_release_cols!();
const SELECT_ARTIFACT_COLS: &str = select_artifact_cols!();
const SELECT_REVISION_COLS: &str = select_revision_cols!();

async fn load_release_by_id(
    state: &CloudState,
    release_id: &str,
) -> Result<Option<ReleaseRow>, CloudError> {
    if let Some(pg) = &state.pg_store {
        let row = sqlx::query(concat!(
            "SELECT ",
            select_release_cols!(),
            " FROM software_releases WHERE release_id = $1"
        ))
            .bind(release_id)
            .fetch_optional(pg.pool())
            .await
            .map_err(|e| CloudError::ServiceUnavailable(format!("查询版本目录失败: {e}")))?;
        Ok(row.as_ref().map(map_release_pg))
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let sql = format!("SELECT {SELECT_RELEASE_COLS} FROM software_releases WHERE release_id = ?1");
        conn.query_row(&sql, params![release_id], map_release_sqlite)
            .optional()
            .map_err(|e| CloudError::ServiceUnavailable(format!("查询版本目录失败: {e}")))
    }
}

async fn load_artifact_by_id(
    state: &CloudState,
    artifact_id: &str,
) -> Result<Option<ArtifactRow>, CloudError> {
    if let Some(pg) = &state.pg_store {
        let row = sqlx::query(concat!(
            "SELECT ",
            select_artifact_cols!(),
            " FROM software_artifacts WHERE artifact_id = $1"
        ))
            .bind(artifact_id)
            .fetch_optional(pg.pool())
            .await
            .map_err(|e| CloudError::ServiceUnavailable(format!("查询制品记录失败: {e}")))?;
        Ok(row.as_ref().map(map_artifact_pg))
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let sql = format!("SELECT {SELECT_ARTIFACT_COLS} FROM software_artifacts WHERE artifact_id = ?1");
        conn.query_row(&sql, params![artifact_id], map_artifact_sqlite)
            .optional()
            .map_err(|e| CloudError::ServiceUnavailable(format!("查询制品记录失败: {e}")))
    }
}

async fn load_latest_channel_revision(
    state: &CloudState,
    component: &str,
    channel: &str,
    target_key: &str,
) -> Result<Option<ChannelRevisionRow>, CloudError> {
    if let Some(pg) = &state.pg_store {
        let row = sqlx::query(concat!(
            "SELECT ",
            select_revision_cols!(),
            " FROM software_channel_revisions
             WHERE component = $1 AND channel = $2 AND target_key = $3
             ORDER BY revision_seq DESC LIMIT 1"
        ))
            .bind(component)
            .bind(channel)
            .bind(target_key)
            .fetch_optional(pg.pool())
            .await
            .map_err(|e| CloudError::ServiceUnavailable(format!("查询渠道修订失败: {e}")))?;
        Ok(row.as_ref().map(map_revision_pg))
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let sql = format!(
            "SELECT {SELECT_REVISION_COLS} FROM software_channel_revisions
             WHERE component = ?1 AND channel = ?2 AND target_key = ?3
             ORDER BY revision_seq DESC LIMIT 1"
        );
        conn.query_row(&sql, params![component, channel, target_key], map_revision_sqlite)
            .optional()
            .map_err(|e| CloudError::ServiceUnavailable(format!("查询渠道修订失败: {e}")))
    }
}

async fn find_artifact_for_release_purpose(
    state: &CloudState,
    release_id: &str,
    purpose: &str,
    os: &str,
    arch: &str,
    allowed_statuses: &[&str],
) -> Result<Option<ArtifactRow>, CloudError> {
    if let Some(pg) = &state.pg_store {
        let rows = sqlx::query(concat!(
            "SELECT ",
            select_artifact_cols!(),
            " FROM software_artifacts
             WHERE release_id = $1 AND purpose = $2 AND os = $3 AND arch = $4
             ORDER BY created_at DESC"
        ))
            .bind(release_id)
            .bind(purpose)
            .bind(os)
            .bind(arch)
            .fetch_all(pg.pool())
            .await
            .map_err(|e| CloudError::ServiceUnavailable(format!("查询版本制品失败: {e}")))?;
        Ok(rows
            .iter()
            .map(map_artifact_pg)
            .find(|a| allowed_statuses.contains(&a.status.as_str())))
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let sql = format!(
            "SELECT {SELECT_ARTIFACT_COLS} FROM software_artifacts
             WHERE release_id = ?1 AND purpose = ?2 AND os = ?3 AND arch = ?4
             ORDER BY created_at DESC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| CloudError::ServiceUnavailable(format!("查询版本制品失败: {e}")))?;
        let rows = stmt
            .query_map(params![release_id, purpose, os, arch], map_artifact_sqlite)
            .map_err(|e| CloudError::ServiceUnavailable(format!("查询版本制品失败: {e}")))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| CloudError::ServiceUnavailable(format!("查询版本制品失败: {e}")))?;
        Ok(rows
            .into_iter()
            .find(|a| allowed_statuses.contains(&a.status.as_str())))
    }
}

async fn invalidate_artifact_verification(
    state: &CloudState,
    artifact_id: &str,
    reason: &str,
) -> Result<(), CloudError> {
    let report = json!({
        "verification_invalidated": true,
        "reason": reason,
        "invalidated_at": Utc::now().to_rfc3339(),
    })
    .to_string();
    if let Some(pg) = &state.pg_store {
        sqlx::query(
            "UPDATE software_artifacts
             SET status = 'candidate', verified_by = NULL, verified_by_admin_id = NULL,
                 verified_at = NULL, verification_report_json = $2
             WHERE artifact_id = $1 AND status IN ('verified', 'published')",
        )
        .bind(artifact_id)
        .bind(&report)
        .execute(pg.pool())
        .await
        .map_err(|e| CloudError::Internal(format!("作废制品验收状态失败: {e}")))?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        conn.execute(
            "UPDATE software_artifacts
             SET status = 'candidate', verified_by = NULL, verified_by_admin_id = NULL,
                 verified_at = NULL, verification_report_json = ?2
             WHERE artifact_id = ?1 AND status IN ('verified', 'published')",
            params![artifact_id, report],
        )?;
    }
    Ok(())
}

async fn verify_stored_artifact_integrity_or_invalidate(
    state: &CloudState,
    artifact: &ArtifactRow,
) -> Result<(), CloudError> {
    let bytes = match read_object_full(&state.object_store, &artifact.object_key).await {
        Ok(b) => b,
        Err(_) => {
            invalidate_artifact_verification(state, &artifact.artifact_id, "对象存储中缺失制品文件")
                .await?;
            return Err(CloudError::VerificationInvalidated(
                "已验收制品在对象存储中缺失，验收审批已作废，禁止晋级发布".to_string(),
            ));
        }
    };
    let actual_sha = sha256_hex(&bytes);
    let actual_size = bytes.len() as i64;
    if actual_sha != artifact.sha256 || actual_size != artifact.size_bytes {
        invalidate_artifact_verification(
            state,
            &artifact.artifact_id,
            &format!(
                "存储对象内容已被篡改（expected sha256={} size={}, actual sha256={} size={}）",
                artifact.sha256, artifact.size_bytes, actual_sha, actual_size
            ),
        )
        .await?;
        return Err(CloudError::VerificationInvalidated(
            "已验收制品的存储字节与审批摘要不符，验收审批已作废".to_string(),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn compute_manifest_sha256(
    component: &str,
    channel: &str,
    target_key: &str,
    revision_seq: i64,
    release: &ReleaseRow,
    artifact: &ArtifactRow,
    updater: Option<&ArtifactRow>,
    expires_at: &str,
) -> String {
    let canonical = json!({
        "component": component,
        "channel": channel,
        "target_key": target_key,
        "revision_seq": revision_seq,
        "release_id": release.release_id,
        "version": release.version,
        "build_number": release.build_number,
        "artifact_id": artifact.artifact_id,
        "artifact_sha256": artifact.sha256,
        "updater_artifact_id": updater.map(|u| u.artifact_id.as_str()),
        "updater_sha256": updater.map(|u| u.sha256.as_str()),
        "expires_at": expires_at,
    })
    .to_string();
    sha256_hex(canonical.as_bytes())
}

// ============================================================================
// Admin Publishing Handlers (`/v1/admin/releases/*`)
// ============================================================================

/// `POST /v1/admin/releases` (`release_builder` | `super_admin`)
pub async fn admin_create_release(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<CreateReleaseReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = verify_release_admin_role(
        &state,
        &headers,
        &[ReleaseAdminRole::SuperAdmin, ReleaseAdminRole::ReleaseBuilder],
    )
    .await?;

    let component = validate_component(&req.component)?;
    let _parsed_ver = parse_semver(&req.version)?;
    let version = req.version.trim().to_string();
    let build_number = req.build_number.trim().to_string();
    let git_commit = req.git_commit.trim().to_string();
    if build_number.is_empty() || git_commit.is_empty() {
        return Err(CloudError::BadRequest(
            "build_number 和 git_commit 不能为空".to_string(),
        ));
    }
    let compatibility_json = if let Some(val) = req.compatibility {
        serde_json::to_string(&val)?
    } else if let Some(raw) = req.compatibility_json {
        let _: Value = serde_json::from_str(&raw)?;
        raw
    } else {
        "{}".to_string()
    };
    let release_id = format!("rel_{}", &Uuid::new_v4().simple().to_string()[..16]);
    let now_str = Utc::now().to_rfc3339();
    let release = ReleaseRow {
        release_id: release_id.clone(),
        component: component.to_string(),
        version: version.clone(),
        build_number: build_number.clone(),
        git_commit: git_commit.clone(),
        release_notes: req.release_notes.clone(),
        support_until: req.support_until.clone(),
        compatibility_json: compatibility_json.clone(),
        approval_ref: req.approval_ref.clone(),
        created_by: authed.actor.clone(),
        created_by_admin_id: authed.admin_id.clone(),
        created_at: now_str.clone(),
    };

    if let Some(pg) = &state.pg_store {
        let mut tx = pg_begin_tx(pg).await?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM software_releases WHERE component = $1 AND version = $2)",
        )
        .bind(component)
        .bind(&version)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| CloudError::Internal(format!("检查版本唯一性失败: {e}")))?;
        if exists {
            return Err(CloudError::ArtifactImmutable(format!(
                "组件 `{component}` 的版本 `{version}` 已存在，正式版本不可替换，请发布新版本号"
            )));
        }
        sqlx::query(
            "INSERT INTO software_releases (
                release_id, component, version, build_number, git_commit, release_notes,
                support_until, compatibility_json, approval_ref, created_by, created_by_admin_id, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(&release.release_id)
        .bind(&release.component)
        .bind(&release.version)
        .bind(&release.build_number)
        .bind(&release.git_commit)
        .bind(&release.release_notes)
        .bind(&release.support_until)
        .bind(&release.compatibility_json)
        .bind(&release.approval_ref)
        .bind(&release.created_by)
        .bind(&release.created_by_admin_id)
        .bind(&release.created_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if e.to_string().contains("duplicate key") || e.to_string().contains("unique") {
                CloudError::ArtifactImmutable(format!(
                    "组件 `{component}` 的版本 `{version}` 已存在，不可覆盖"
                ))
            } else {
                CloudError::Internal(format!("创建软件版本记录失败: {e}"))
            }
        })?;
        pg_insert_audit_tx(
            &mut tx,
            &authed.actor,
            "release.create",
            &release.release_id,
            &json!({ "component": component, "version": version, "build_number": build_number }),
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| CloudError::Internal(format!("提交版本事务失败: {e}")))?;
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM software_releases WHERE component = ?1 AND version = ?2",
                params![component, version],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if exists {
            return Err(CloudError::ArtifactImmutable(format!(
                "组件 `{component}` 的版本 `{version}` 已存在，正式版本不可替换，请发布新版本号"
            )));
        }
        tx.execute(
            "INSERT INTO software_releases (
                release_id, component, version, build_number, git_commit, release_notes,
                support_until, compatibility_json, approval_ref, created_by, created_by_admin_id, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                release.release_id,
                release.component,
                release.version,
                release.build_number,
                release.git_commit,
                release.release_notes,
                release.support_until,
                release.compatibility_json,
                release.approval_ref,
                release.created_by,
                release.created_by_admin_id,
                release.created_at,
            ],
        )?;
        admin::insert_sqlite_audit_log(
            &tx,
            &authed.actor,
            "release.create",
            &release.release_id,
            &json!({ "component": component, "version": version, "build_number": build_number }),
        )?;
        tx.commit()?;
    }

    Ok(Json(json!({
        "ok": true,
        "release": release
    })))
}

/// `GET /v1/admin/releases` (`release_builder` | `release_verifier` | `release_publisher` | `super_admin`)
pub async fn admin_list_releases(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Query(q): Query<AdminReleasesQuery>,
) -> Result<impl IntoResponse, CloudError> {
    let _authed = verify_release_admin_role(
        &state,
        &headers,
        &[
            ReleaseAdminRole::SuperAdmin,
            ReleaseAdminRole::ReleaseBuilder,
            ReleaseAdminRole::ReleaseVerifier,
            ReleaseAdminRole::ReleasePublisher,
        ],
    )
    .await?;

    let comp_filter = q
        .component
        .as_deref()
        .map(validate_component)
        .transpose()?;
    let chan_filter = q.channel.as_deref().map(validate_channel).transpose()?;

    let (releases, artifacts, revisions): (
        Vec<ReleaseRow>,
        Vec<ArtifactRow>,
        Vec<ChannelRevisionRow>,
    ) = if let Some(pg) = &state.pg_store {
        let rels: Vec<ReleaseRow> = sqlx::query(concat!(
            "SELECT ",
            select_release_cols!(),
            " FROM software_releases ORDER BY created_at DESC"
        ))
            .fetch_all(pg.pool())
            .await
            .map_err(|e| CloudError::Internal(format!("读取版本列表失败: {e}")))?
            .iter()
            .map(map_release_pg)
            .filter(|r| comp_filter.is_none_or(|c| r.component == c))
            .collect();
        let arts: Vec<ArtifactRow> = sqlx::query(concat!(
            "SELECT ",
            select_artifact_cols!(),
            " FROM software_artifacts ORDER BY created_at DESC"
        ))
            .fetch_all(pg.pool())
            .await
            .map_err(|e| CloudError::Internal(format!("读取制品列表失败: {e}")))?
            .iter()
            .map(map_artifact_pg)
            .collect();
        let revs: Vec<ChannelRevisionRow> = sqlx::query(concat!(
            "SELECT ",
            select_revision_cols!(),
            " FROM software_channel_revisions ORDER BY revision_seq DESC, created_at DESC"
        ))
            .fetch_all(pg.pool())
            .await
            .map_err(|e| CloudError::Internal(format!("读取渠道修订列表失败: {e}")))?
            .iter()
            .map(map_revision_pg)
            .filter(|rv| {
                comp_filter.is_none_or(|c| rv.component == c)
                    && chan_filter.is_none_or(|ch| rv.channel == ch)
            })
            .collect();
        (rels, arts, revs)
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let rel_sql = format!(
            "SELECT {SELECT_RELEASE_COLS} FROM software_releases ORDER BY created_at DESC"
        );
        let rels: Vec<ReleaseRow> = {
            let mut stmt = conn.prepare(&rel_sql)?;
            let rows = stmt
                .query_map([], map_release_sqlite)?
                .collect::<Result<Vec<_>, _>>()?;
            rows.into_iter()
                .filter(|r| comp_filter.is_none_or(|c| r.component == c))
                .collect()
        };
        let art_sql = format!(
            "SELECT {SELECT_ARTIFACT_COLS} FROM software_artifacts ORDER BY created_at DESC"
        );
        let arts: Vec<ArtifactRow> = {
            let mut stmt = conn.prepare(&art_sql)?;
            stmt.query_map([], map_artifact_sqlite)?
                .collect::<Result<Vec<_>, _>>()?
        };
        let rev_sql = format!(
            "SELECT {SELECT_REVISION_COLS} FROM software_channel_revisions ORDER BY revision_seq DESC, created_at DESC"
        );
        let revs: Vec<ChannelRevisionRow> = {
            let mut stmt = conn.prepare(&rev_sql)?;
            let rows = stmt
                .query_map([], map_revision_sqlite)?
                .collect::<Result<Vec<_>, _>>()?;
            rows.into_iter()
                .filter(|rv| {
                    comp_filter.is_none_or(|c| rv.component == c)
                        && chan_filter.is_none_or(|ch| rv.channel == ch)
                })
                .collect()
        };
        (rels, arts, revs)
    };

    Ok(Json(json!({
        "ok": true,
        "releases": releases,
        "artifacts": artifacts,
        "revisions": revisions
    })))
}

/// `POST /v1/admin/releases/{release_id}/artifacts` (`release_builder` | `super_admin`)
/// Uploads candidate bytes to candidate storage zone (`candidates/...`). Candidate artifacts are
/// NEVER publicly downloadable until independently verified and promoted to a channel revision.
pub async fn admin_upload_artifact(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(release_id): AxumPath<String>,
    Json(req): Json<UploadArtifactReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = verify_release_admin_role(
        &state,
        &headers,
        &[ReleaseAdminRole::SuperAdmin, ReleaseAdminRole::ReleaseBuilder],
    )
    .await?;

    let Some(release) = load_release_by_id(&state, &release_id).await? else {
        return Err(CloudError::NotFound(format!("版本 `{release_id}` 不存在")));
    };

    let purpose = validate_purpose(&req.purpose)?;
    let mapping = match (
        req.target_key.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        req.os.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        req.arch.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(tk), Some(os), Some(arch)) => {
            let m1 = resolve_target_by_key_or_alias(tk)?;
            let m2 = resolve_target_by_os_arch(os, arch)?;
            if m1.target_key != m2.target_key {
                return Err(CloudError::UnknownTarget(format!(
                    "target_key `{tk}` 与 os/arch `{os}/{arch}` 不一致"
                )));
            }
            m1
        }
        (Some(tk), _, _) => resolve_target_by_key_or_alias(tk)?,
        (None, Some(os), Some(arch)) => resolve_target_by_os_arch(os, arch)?,
        _ => {
            return Err(CloudError::UnknownTarget(
                "必须提供有效的 target_key 或 (os, arch)".to_string(),
            ));
        }
    };

    let package_kind = req.package_kind.trim().to_ascii_lowercase();
    if package_kind.is_empty() {
        return Err(CloudError::BadRequest("package_kind 不能为空".to_string()));
    }

    let bytes = B64
        .decode(req.content_base64.trim())
        .map_err(|_| CloudError::BadRequest("content_base64 不是有效的 Base64 编码".to_string()))?;

    let computed_sha256 = sha256_hex(&bytes);
    let recorded_sha256 = req
        .sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| computed_sha256.clone());

    let default_name = format!(
        "{}_{}_{}_{}.bin",
        release.component, release.version, mapping.target_key, purpose
    );
    let filename = validate_safe_filename(
        req.filename
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&default_name),
    )?;
    let content_type = req
        .content_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| infer_content_type(&package_kind))
        .to_string();

    // Check immutability / existing artifact for (release_id, purpose, os, arch, package_kind)
    let existing_status: Option<String> = if let Some(pg) = &state.pg_store {
        sqlx::query_scalar(
            "SELECT status FROM software_artifacts
             WHERE release_id = $1 AND purpose = $2 AND os = $3 AND arch = $4 AND package_kind = $5",
        )
        .bind(&release.release_id)
        .bind(purpose)
        .bind(mapping.os)
        .bind(mapping.arch)
        .bind(&package_kind)
        .fetch_optional(pg.pool())
        .await
        .map_err(|e| CloudError::Internal(format!("检查制品唯一性失败: {e}")))?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT status FROM software_artifacts
             WHERE release_id = ?1 AND purpose = ?2 AND os = ?3 AND arch = ?4 AND package_kind = ?5",
            params![release.release_id, purpose, mapping.os, mapping.arch, package_kind],
            |r| r.get(0),
        )
        .optional()?
    };

    if let Some(st) = existing_status {
        if st != "candidate" {
            return Err(CloudError::ArtifactImmutable(format!(
                "制品状态为 `{st}`，已验收/发布/撤回的制品不可替换或修改摘要（请发布新版本号）"
            )));
        }
        return Err(CloudError::ArtifactImmutable(
            "同版本同目标同包型的候选制品已存在，不可原地覆盖".to_string(),
        ));
    }

    let artifact_id = format!("art_{}", &Uuid::new_v4().simple().to_string()[..16]);
    let candidate_key = format!(
        "candidates/{}/{}/{}/{}/{}/{}/{}",
        release.component,
        release.release_id,
        mapping.os,
        mapping.arch,
        purpose,
        artifact_id,
        filename
    );
    // Atomic write (temp + fsync + rename on LocalDisk; signed PUT on S3/MinIO)
    state.object_store.put_object(&candidate_key, &bytes).await?;

    let now_str = Utc::now().to_rfc3339();
    let artifact = ArtifactRow {
        artifact_id: artifact_id.clone(),
        release_id: release.release_id.clone(),
        purpose: purpose.to_string(),
        os: mapping.os.to_string(),
        arch: mapping.arch.to_string(),
        package_kind: package_kind.clone(),
        object_key: candidate_key.clone(),
        filename: filename.clone(),
        content_type: content_type.clone(),
        size_bytes: bytes.len() as i64,
        sha256: recorded_sha256,
        signature: req.signature.trim().to_string(),
        signing_key_id: req.signing_key_id.trim().to_string(),
        verification_report_json: "{}".to_string(),
        status: "candidate".to_string(),
        created_by: authed.actor.clone(),
        created_by_admin_id: authed.admin_id.clone(),
        verified_by: None,
        verified_by_admin_id: None,
        verified_at: None,
        created_at: now_str.clone(),
    };

    let insert_res: Result<(), CloudError> = if let Some(pg) = &state.pg_store {
        let mut tx = pg_begin_tx(pg).await?;
        sqlx::query(
            "INSERT INTO software_artifacts (
                artifact_id, release_id, purpose, os, arch, package_kind, object_key, filename,
                content_type, size_bytes, sha256, signature, signing_key_id, verification_report_json,
                status, created_by, created_by_admin_id, verified_by, verified_by_admin_id, verified_at, created_at
             ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8,
                $9, $10, $11, $12, $13, $14,
                'candidate', $15, $16, NULL, NULL, NULL, $17
             )",
        )
        .bind(&artifact.artifact_id)
        .bind(&artifact.release_id)
        .bind(&artifact.purpose)
        .bind(&artifact.os)
        .bind(&artifact.arch)
        .bind(&artifact.package_kind)
        .bind(&artifact.object_key)
        .bind(&artifact.filename)
        .bind(&artifact.content_type)
        .bind(artifact.size_bytes)
        .bind(&artifact.sha256)
        .bind(&artifact.signature)
        .bind(&artifact.signing_key_id)
        .bind(&artifact.verification_report_json)
        .bind(&artifact.created_by)
        .bind(&artifact.created_by_admin_id)
        .bind(&artifact.created_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if e.to_string().contains("duplicate key") || e.to_string().contains("unique") {
                CloudError::ArtifactImmutable("同版本同目标制品已存在，不可替换".to_string())
            } else {
                CloudError::Internal(format!("写入候选制品记录失败: {e}"))
            }
        })?;
        pg_insert_audit_tx(
            &mut tx,
            &authed.actor,
            "release.artifact.upload_candidate",
            &artifact.artifact_id,
            &json!({
                "release_id": artifact.release_id,
                "target_key": mapping.target_key,
                "purpose": purpose,
                "sha256": artifact.sha256,
                "size_bytes": artifact.size_bytes
            }),
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| CloudError::Internal(format!("提交制品上传事务失败: {e}")))?;
        Ok(())
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO software_artifacts (
                artifact_id, release_id, purpose, os, arch, package_kind, object_key, filename,
                content_type, size_bytes, sha256, signature, signing_key_id, verification_report_json,
                status, created_by, created_by_admin_id, verified_by, verified_by_admin_id, verified_at, created_at
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                ?9, ?10, ?11, ?12, ?13, ?14,
                'candidate', ?15, ?16, NULL, NULL, NULL, ?17
             )",
            params![
                artifact.artifact_id,
                artifact.release_id,
                artifact.purpose,
                artifact.os,
                artifact.arch,
                artifact.package_kind,
                artifact.object_key,
                artifact.filename,
                artifact.content_type,
                artifact.size_bytes,
                artifact.sha256,
                artifact.signature,
                artifact.signing_key_id,
                artifact.verification_report_json,
                artifact.created_by,
                artifact.created_by_admin_id,
                artifact.created_at,
            ],
        )
        .map_err(|e| {
            if e.to_string().contains("UNIQUE") {
                CloudError::ArtifactImmutable("同版本同目标制品已存在，不可替换".to_string())
            } else {
                CloudError::from(e)
            }
        })?;
        admin::insert_sqlite_audit_log(
            &tx,
            &authed.actor,
            "release.artifact.upload_candidate",
            &artifact.artifact_id,
            &json!({
                "release_id": artifact.release_id,
                "target_key": mapping.target_key,
                "purpose": purpose,
                "sha256": artifact.sha256,
                "size_bytes": artifact.size_bytes
            }),
        )?;
        tx.commit()?;
        Ok(())
    };

    if let Err(err) = insert_res {
        let _ = state.object_store.delete_object(&candidate_key).await;
        return Err(err);
    }

    Ok(Json(json!({
        "ok": true,
        "target_key": mapping.target_key,
        "artifact": artifact
    })))
}

/// `POST /v1/admin/releases/artifacts/{artifact_id}/verify` (`release_verifier` | `super_admin`)
/// Enforces:
/// - `verifier != creator` (`403 SELF_VERIFY_FORBIDDEN`)
/// - Real non-empty object bytes read back from storage
/// - Valid format & magic header for `(package_kind, os, arch, purpose)`
/// - Exact SHA-256 & byte-length match (`409 VERIFICATION_INVALIDATED` on tamper/mismatch)
/// - Signature & signing_key_id presence (plus optional Ed25519 verification)
/// - Atomic promotion from candidate zone to immutable content-addressed official zone (`artifacts/.../{sha256}/...`)
pub async fn admin_verify_artifact(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(artifact_id): AxumPath<String>,
    body: Option<Json<VerifyArtifactReq>>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = verify_release_admin_role(
        &state,
        &headers,
        &[ReleaseAdminRole::SuperAdmin, ReleaseAdminRole::ReleaseVerifier],
    )
    .await?;
    let req = body.map(|Json(v)| v).unwrap_or_default();

    let Some(artifact) = load_artifact_by_id(&state, &artifact_id).await? else {
        return Err(CloudError::NotFound(format!("制品 `{artifact_id}` 不存在")));
    };
    let Some(release) = load_release_by_id(&state, &artifact.release_id).await? else {
        return Err(CloudError::NotFound(format!(
            "关联版本 `{}` 不存在",
            artifact.release_id
        )));
    };

    // Strict self-verify prohibition (`verifier != creator`)
    let same_creator = (!artifact.created_by_admin_id.is_empty()
        && artifact.created_by_admin_id == authed.admin_id)
        || (!artifact.created_by.is_empty() && artifact.created_by == authed.actor)
        || (!release.created_by_admin_id.is_empty()
            && release.created_by_admin_id == authed.admin_id)
        || (!release.created_by.is_empty() && release.created_by == authed.actor);
    if same_creator {
        return Err(CloudError::SelfVerifyForbidden(
            "构建/创建人不得自行验收同一版本或制品，必须由独立的 release_verifier 验收".to_string(),
        ));
    }

    if artifact.status == "revoked" {
        return Err(CloudError::ArtifactImmutable(
            "已撤回的制品不可重新验收".to_string(),
        ));
    }

    // Read actual stored bytes back from object storage (never trust upload metadata alone!)
    let bytes = read_object_full(&state.object_store, &artifact.object_key)
        .await
        .map_err(|_| {
            CloudError::VerificationInvalidated(
                "对象存储中缺少候选制品字节，无法验收".to_string(),
            )
        })?;
    let actual_sha = sha256_hex(&bytes);
    let actual_size = bytes.len() as i64;

    if actual_sha != artifact.sha256 || actual_size != artifact.size_bytes {
        let _ = invalidate_artifact_verification(
            &state,
            &artifact.artifact_id,
            "候选制品字节与登记摘要不匹配（疑似被篡改）",
        )
        .await;
        return Err(CloudError::VerificationInvalidated(format!(
            "制品 SHA-256 或字节长度与登记记录不符（recorded={} size={}, actual={} size={}）",
            artifact.sha256, artifact.size_bytes, actual_sha, actual_size
        )));
    }
    if let Some(ref exp_sha) = req.expected_sha256 {
        let exp = exp_sha.trim().to_ascii_lowercase();
        if !exp.is_empty() && exp != actual_sha {
            return Err(CloudError::VerificationInvalidated(format!(
                "制品 SHA-256 (`{actual_sha}`) 与期望摘要 (`{exp}`) 不一致"
            )));
        }
    }

    // Validate non-empty bytes, magic header, and OS/arch compatibility
    if let Err(reason) = validate_artifact_format_and_magic(
        &bytes,
        &artifact.package_kind,
        &artifact.os,
        &artifact.arch,
        &artifact.purpose,
    ) {
        let fail_report = json!({
            "passed": false,
            "reason": reason,
            "checked_by": authed.actor,
            "checked_at": Utc::now().to_rfc3339(),
        })
        .to_string();
        if let Some(pg) = &state.pg_store {
            let _ = sqlx::query(
                "UPDATE software_artifacts SET verification_report_json = $2 WHERE artifact_id = $1",
            )
            .bind(&artifact.artifact_id)
            .bind(&fail_report)
            .execute(pg.pool())
            .await;
        } else {
            let conn = state.db.conn.lock().expect("db lock");
            let _ = conn.execute(
                "UPDATE software_artifacts SET verification_report_json = ?2 WHERE artifact_id = ?1",
                params![artifact.artifact_id, fail_report],
            );
        }
        return Err(CloudError::BadRequest(format!("制品格式验收失败: {reason}")));
    }

    // Validate signature presence (and optional Ed25519 signature verification)
    if let Err(reason) = validate_signature_material(
        &artifact.signature,
        &artifact.signing_key_id,
        &actual_sha,
        &bytes,
        req.public_key_b64.as_deref(),
    ) {
        return Err(CloudError::BadRequest(format!("制品签名验收失败: {reason}")));
    }

    // Promote from candidate zone to immutable content-addressed official zone (no-overwrite check!)
    let official_key = format!(
        "artifacts/{}/{}/{}/{}/{}/{}/{}/{}",
        sanitize_object_key_segment(&release.component),
        sanitize_object_key_segment(&release.version),
        sanitize_object_key_segment(&release.build_number),
        sanitize_object_key_segment(&artifact.os),
        sanitize_object_key_segment(&artifact.arch),
        sanitize_object_key_segment(&artifact.purpose),
        actual_sha,
        artifact.filename
    );
    if artifact.object_key != official_key {
        if let Ok(existing_bytes) = read_object_full(&state.object_store, &official_key).await {
            if sha256_hex(&existing_bytes) != actual_sha {
                return Err(CloudError::ArtifactImmutable(
                    "正式对象键已存在不同字节内容，禁止覆盖".to_string(),
                ));
            }
        } else {
            state.object_store.put_object(&official_key, &bytes).await?;
        }
    }

    let now_str = Utc::now().to_rfc3339();
    let report_json = json!({
        "passed": true,
        "verified_by": authed.actor,
        "verified_at": now_str,
        "sha256": actual_sha,
        "size_bytes": actual_size,
        "magic_header_verified": true,
        "signature_present": true,
        "signing_key_id": artifact.signing_key_id,
        "official_object_key": official_key,
        "evidence": req.verification_report.unwrap_or_else(|| json!({})),
    })
    .to_string();

    if let Some(pg) = &state.pg_store {
        let mut tx = pg_begin_tx(pg).await?;
        sqlx::query(
            "UPDATE software_artifacts
             SET status = CASE WHEN status = 'published' THEN 'published' ELSE 'verified' END,
                 object_key = $2,
                 verification_report_json = $3,
                 verified_by = $4,
                 verified_by_admin_id = $5,
                 verified_at = $6
             WHERE artifact_id = $1 AND status != 'revoked'",
        )
        .bind(&artifact.artifact_id)
        .bind(&official_key)
        .bind(&report_json)
        .bind(&authed.actor)
        .bind(&authed.admin_id)
        .bind(&now_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| CloudError::Internal(format!("更新制品验收状态失败: {e}")))?;
        pg_insert_audit_tx(
            &mut tx,
            &authed.actor,
            "release.artifact.verify",
            &artifact.artifact_id,
            &json!({ "release_id": release.release_id, "sha256": actual_sha, "object_key": official_key }),
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| CloudError::Internal(format!("提交制品验收事务失败: {e}")))?;
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE software_artifacts
             SET status = CASE WHEN status = 'published' THEN 'published' ELSE 'verified' END,
                 object_key = ?2,
                 verification_report_json = ?3,
                 verified_by = ?4,
                 verified_by_admin_id = ?5,
                 verified_at = ?6
             WHERE artifact_id = ?1 AND status != 'revoked'",
            params![
                artifact.artifact_id,
                official_key,
                report_json,
                authed.actor,
                authed.admin_id,
                now_str,
            ],
        )?;
        admin::insert_sqlite_audit_log(
            &tx,
            &authed.actor,
            "release.artifact.verify",
            &artifact.artifact_id,
            &json!({ "release_id": release.release_id, "sha256": actual_sha, "object_key": official_key }),
        )?;
        tx.commit()?;
    }

    let updated = load_artifact_by_id(&state, &artifact.artifact_id)
        .await?
        .ok_or_else(|| CloudError::Internal("读取已验收制品失败".to_string()))?;

    Ok(Json(json!({
        "ok": true,
        "artifact": updated
    })))
}

/// `POST /v1/admin/releases/channels/promote` (`release_publisher` | `super_admin`)
/// Performs atomic CAS on `expected_previous_revision_seq`: under concurrent promotions,
/// ONLY ONE wins (`200 OK`) and losers strictly receive `409 REVISION_CONFLICT`.
pub async fn admin_promote_channel(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<PromoteChannelReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = verify_release_admin_role(
        &state,
        &headers,
        &[ReleaseAdminRole::SuperAdmin, ReleaseAdminRole::ReleasePublisher],
    )
    .await?;

    let component = validate_component(&req.component)?;
    let channel = validate_channel(&req.channel)?;
    let mapping = resolve_target_by_key_or_alias(&req.target_key)?;
    if req.expected_previous_revision_seq < 0 {
        return Err(CloudError::BadRequest(
            "expected_previous_revision_seq 不能为负数".to_string(),
        ));
    }

    let Some(release) = load_release_by_id(&state, &req.release_id).await? else {
        return Err(CloudError::NotFound(format!(
            "版本 `{}` 不存在",
            req.release_id
        )));
    };
    if release.component != component {
        return Err(CloudError::BadRequest(format!(
            "版本 `{}` 属于组件 `{}`，与请求的 `{component}` 不匹配",
            release.release_id, release.component
        )));
    }

    let Some(artifact) = load_artifact_by_id(&state, &req.artifact_id).await? else {
        return Err(CloudError::NotFound(format!(
            "制品 `{}` 不存在",
            req.artifact_id
        )));
    };
    if artifact.release_id != release.release_id {
        return Err(CloudError::BadRequest(
            "制品与指定的 release_id 不匹配".to_string(),
        ));
    }
    if artifact.os != mapping.os || artifact.arch != mapping.arch {
        return Err(CloudError::UnknownTarget(format!(
            "制品目标 `{}/{}` 与推广目标 `{}` 不匹配",
            artifact.os, artifact.arch, mapping.target_key
        )));
    }
    match artifact.status.as_str() {
        "verified" | "published" => {}
        "revoked" => {
            return Err(CloudError::ReleaseRevoked(
                "已撤回的制品禁止晋级发布".to_string(),
            ));
        }
        _ => {
            return Err(CloudError::Conflict(
                "仅已完成独立验收（verified）的制品允许晋级到发布渠道".to_string(),
            ));
        }
    }

    // Re-check stored bytes right before promotion: tampering invalidates approval immediately!
    verify_stored_artifact_integrity_or_invalidate(&state, &artifact).await?;
    ensure_promoted_object_key_prefix(&state, &release, &artifact).await?;

    // Resolve optional updater artifact bound to the exact same release & target
    let updater_artifact: Option<ArtifactRow> = if let Some(ref upd_id) = req.updater_artifact_id {
        let Some(upd) = load_artifact_by_id(&state, upd_id).await? else {
            return Err(CloudError::NotFound(format!(
                "更新制品 `{upd_id}` 不存在"
            )));
        };
        if upd.release_id != release.release_id
            || upd.purpose != "updater"
            || upd.os != mapping.os
            || upd.arch != mapping.arch
        {
            return Err(CloudError::BadRequest(
                "updater_artifact_id 与目标版本/平台或用途不匹配".to_string(),
            ));
        }
        if !matches!(upd.status.as_str(), "verified" | "published") {
            return Err(CloudError::Conflict(
                "更新制品尚未通过独立验收，禁止随渠道晋级".to_string(),
            ));
        }
        verify_stored_artifact_integrity_or_invalidate(&state, &upd).await?;
        ensure_promoted_object_key_prefix(&state, &release, &upd).await?;
        Some(upd)
    } else if artifact.purpose == "updater" {
        Some(artifact.clone())
    } else {
        let auto_upd = find_artifact_for_release_purpose(
            &state,
            &release.release_id,
            "updater",
            mapping.os,
            mapping.arch,
            &["verified", "published"],
        )
        .await?;
        if let Some(ref u) = auto_upd {
            verify_stored_artifact_integrity_or_invalidate(&state, u).await?;
            ensure_promoted_object_key_prefix(&state, &release, u).await?;
        }
        auto_upd
    };

    // For org_server, also verify & prepare any verified sibling delivery artifact (e.g. native installer alongside offline_bundle)
    let org_sibling_artifact: Option<ArtifactRow> = if component == "org_server" {
        let sibling_purpose = if artifact.purpose == "offline_bundle" {
            "installer"
        } else {
            "offline_bundle"
        };
        let sib = find_artifact_for_release_purpose(
            &state,
            &release.release_id,
            sibling_purpose,
            mapping.os,
            mapping.arch,
            &["verified", "published"],
        )
        .await?;
        if let Some(ref s) = sib {
            verify_stored_artifact_integrity_or_invalidate(&state, s).await?;
            ensure_promoted_object_key_prefix(&state, &release, s).await?;
        }
        sib
    } else {
        None
    };

    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let expires_at = if let Some(ref explicit_exp) = req.expires_at {
        let parsed = DateTime::parse_from_rfc3339(explicit_exp.trim())
            .map_err(|_| CloudError::BadRequest("expires_at 必须是合法 RFC3339 时间".to_string()))?;
        parsed.with_timezone(&Utc).to_rfc3339()
    } else {
        let ttl_hours = req
            .expires_in_hours
            .unwrap_or(DEFAULT_MANIFEST_TTL_HOURS)
            .clamp(1, 24 * 365);
        (now + Duration::hours(ttl_hours)).to_rfc3339()
    };

    let expected_seq = req.expected_previous_revision_seq;
    let next_seq = expected_seq + 1;
    let revision_id = format!("rev_{}", &Uuid::new_v4().simple().to_string()[..16]);
    let manifest_sha256 = compute_manifest_sha256(
        component,
        channel,
        mapping.target_key,
        next_seq,
        &release,
        &artifact,
        updater_artifact.as_ref(),
        &expires_at,
    );
    let updater_id_opt = updater_artifact
        .as_ref()
        .map(|u| u.artifact_id.clone());

    let revision = ChannelRevisionRow {
        revision_id: revision_id.clone(),
        component: component.to_string(),
        channel: channel.to_string(),
        target_key: mapping.target_key.to_string(),
        revision_seq: next_seq,
        release_id: release.release_id.clone(),
        artifact_id: artifact.artifact_id.clone(),
        updater_artifact_id: updater_id_opt.clone(),
        manifest_sha256: manifest_sha256.clone(),
        expires_at: expires_at.clone(),
        previous_revision_seq: expected_seq,
        published_by: authed.actor.clone(),
        revoked_at: None,
        revoke_reason: None,
        created_at: now_str.clone(),
    };

    if let Some(pg) = &state.pg_store {
        let mut tx = pg_begin_tx(pg).await?;
        let lock_key = format!("{component}:{channel}:{}", mapping.target_key);
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 2027))")
            .bind(&lock_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| CloudError::Internal(format!("获取渠道晋级事务锁失败: {e}")))?;

        let current_seq: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(revision_seq), 0)
             FROM software_channel_revisions
             WHERE component = $1 AND channel = $2 AND target_key = $3",
        )
        .bind(component)
        .bind(channel)
        .bind(mapping.target_key)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| CloudError::Internal(format!("读取当前渠道修订号失败: {e}")))?;

        if current_seq != expected_seq {
            return Err(CloudError::RevisionConflict(format!(
                "并发渠道切换冲突：期望上一修订序号 {expected_seq}，实际当前为 {current_seq}"
            )));
        }

        sqlx::query(
            "INSERT INTO software_channel_revisions (
                revision_id, component, channel, target_key, revision_seq, release_id, artifact_id,
                updater_artifact_id, manifest_sha256, expires_at, previous_revision_seq,
                published_by, revoked_at, revoke_reason, created_at
             ) VALUES (
                $1, $2, $3, $4, $5, $6, $7,
                $8, $9, $10, $11,
                $12, NULL, NULL, $13
             )",
        )
        .bind(&revision.revision_id)
        .bind(&revision.component)
        .bind(&revision.channel)
        .bind(&revision.target_key)
        .bind(revision.revision_seq)
        .bind(&revision.release_id)
        .bind(&revision.artifact_id)
        .bind(&revision.updater_artifact_id)
        .bind(&revision.manifest_sha256)
        .bind(&revision.expires_at)
        .bind(revision.previous_revision_seq)
        .bind(&revision.published_by)
        .bind(&revision.created_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if e.to_string().contains("duplicate key") || e.to_string().contains("unique") {
                CloudError::RevisionConflict("并发渠道切换冲突，请刷新最新修订号重试".to_string())
            } else {
                CloudError::Internal(format!("写入渠道修订失败: {e}"))
            }
        })?;

        sqlx::query(
            "UPDATE software_artifacts SET status = 'published'
             WHERE artifact_id = $1 AND status = 'verified'",
        )
        .bind(&artifact.artifact_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| CloudError::Internal(format!("更新制品发布状态失败: {e}")))?;

        if let Some(ref upd_id) = updater_id_opt {
            sqlx::query(
                "UPDATE software_artifacts SET status = 'published'
                 WHERE artifact_id = $1 AND status = 'verified'",
            )
            .bind(upd_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| CloudError::Internal(format!("更新更新制品发布状态失败: {e}")))?;
        }
        if let Some(ref sib) = org_sibling_artifact {
            sqlx::query(
                "UPDATE software_artifacts SET status = 'published'
                 WHERE artifact_id = $1 AND status = 'verified'",
            )
            .bind(&sib.artifact_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| CloudError::Internal(format!("更新组织配套制品发布状态失败: {e}")))?;
        }

        pg_insert_audit_tx(
            &mut tx,
            &authed.actor,
            "release.channel.promote",
            &revision.revision_id,
            &json!({
                "component": component,
                "channel": channel,
                "target_key": mapping.target_key,
                "previous_revision_seq": expected_seq,
                "revision_seq": next_seq,
                "release_id": release.release_id,
                "version": release.version,
                "artifact_id": artifact.artifact_id,
                "updater_artifact_id": updater_id_opt,
                "manifest_sha256": manifest_sha256,
            }),
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| CloudError::Internal(format!("提交渠道晋级事务失败: {e}")))?;
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current_seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(revision_seq), 0)
             FROM software_channel_revisions
             WHERE component = ?1 AND channel = ?2 AND target_key = ?3",
            params![component, channel, mapping.target_key],
            |r| r.get(0),
        )?;
        if current_seq != expected_seq {
            return Err(CloudError::RevisionConflict(format!(
                "并发渠道切换冲突：期望上一修订序号 {expected_seq}，实际当前为 {current_seq}"
            )));
        }

        tx.execute(
            "INSERT INTO software_channel_revisions (
                revision_id, component, channel, target_key, revision_seq, release_id, artifact_id,
                updater_artifact_id, manifest_sha256, expires_at, previous_revision_seq,
                published_by, revoked_at, revoke_reason, created_at
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                ?8, ?9, ?10, ?11,
                ?12, NULL, NULL, ?13
             )",
            params![
                revision.revision_id,
                revision.component,
                revision.channel,
                revision.target_key,
                revision.revision_seq,
                revision.release_id,
                revision.artifact_id,
                revision.updater_artifact_id,
                revision.manifest_sha256,
                revision.expires_at,
                revision.previous_revision_seq,
                revision.published_by,
                revision.created_at,
            ],
        )
        .map_err(|e| {
            if e.to_string().contains("UNIQUE") {
                CloudError::RevisionConflict("并发渠道切换冲突，请刷新最新修订号重试".to_string())
            } else {
                CloudError::from(e)
            }
        })?;

        tx.execute(
            "UPDATE software_artifacts SET status = 'published'
             WHERE artifact_id = ?1 AND status = 'verified'",
            params![artifact.artifact_id],
        )?;
        if let Some(ref upd_id) = updater_id_opt {
            tx.execute(
                "UPDATE software_artifacts SET status = 'published'
                 WHERE artifact_id = ?1 AND status = 'verified'",
                params![upd_id],
            )?;
        }
        if let Some(ref sib) = org_sibling_artifact {
            tx.execute(
                "UPDATE software_artifacts SET status = 'published'
                 WHERE artifact_id = ?1 AND status = 'verified'",
                params![sib.artifact_id],
            )?;
        }

        admin::insert_sqlite_audit_log(
            &tx,
            &authed.actor,
            "release.channel.promote",
            &revision.revision_id,
            &json!({
                "component": component,
                "channel": channel,
                "target_key": mapping.target_key,
                "previous_revision_seq": expected_seq,
                "revision_seq": next_seq,
                "release_id": release.release_id,
                "version": release.version,
                "artifact_id": artifact.artifact_id,
                "updater_artifact_id": updater_id_opt,
                "manifest_sha256": manifest_sha256,
            }),
        )?;
        tx.commit()?;
    }

    Ok(Json(json!({
        "ok": true,
        "revision": revision
    })))
}

/// `POST /v1/admin/releases/channels/revoke` (`release_publisher` | `super_admin`)
/// Marks the target revision (and by default its artifacts) as revoked so new download sessions
/// fail immediately with `410`. Optionally rolls the channel pointer forward with a strictly higher
/// `revision_seq` pointing to a safe non-revoked revision (never forcing client downgrade!).
pub async fn admin_revoke_channel(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<RevokeChannelReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = verify_release_admin_role(
        &state,
        &headers,
        &[ReleaseAdminRole::SuperAdmin, ReleaseAdminRole::ReleasePublisher],
    )
    .await?;

    let component = validate_component(&req.component)?;
    let channel = validate_channel(&req.channel)?;
    let mapping = resolve_target_by_key_or_alias(&req.target_key)?;
    let reason = req.revoke_reason.trim();
    if reason.is_empty() {
        return Err(CloudError::BadRequest("revoke_reason 不能为空".to_string()));
    }

    // Pre-validate optional fallback target outside the SQLite lock if specified by release/artifact IDs
    let fallback_explicit: Option<(ReleaseRow, ArtifactRow, Option<ArtifactRow>)> =
        if let (Some(fb_rel_id), Some(fb_art_id)) =
            (req.fallback_release_id.as_deref(), req.fallback_artifact_id.as_deref())
        {
            let Some(fb_rel) = load_release_by_id(&state, fb_rel_id).await? else {
                return Err(CloudError::NotFound(format!("回退安全版本 `{fb_rel_id}` 不存在")));
            };
            let Some(fb_art) = load_artifact_by_id(&state, fb_art_id).await? else {
                return Err(CloudError::NotFound(format!("回退安全制品 `{fb_art_id}` 不存在")));
            };
            if fb_rel.component != component
                || fb_art.release_id != fb_rel.release_id
                || fb_art.os != mapping.os
                || fb_art.arch != mapping.arch
            {
                return Err(CloudError::BadRequest(
                    "回退安全版本或制品与当前组件/目标不匹配".to_string(),
                ));
            }
            if !matches!(fb_art.status.as_str(), "verified" | "published") {
                return Err(CloudError::Conflict(
                    "回退目标制品必须处于 verified/published 且未撤回状态".to_string(),
                ));
            }
            verify_stored_artifact_integrity_or_invalidate(&state, &fb_art).await?;
            let fb_upd = if let Some(ref uid) = req.fallback_updater_artifact_id {
                let Some(u) = load_artifact_by_id(&state, uid).await? else {
                    return Err(CloudError::NotFound(format!("回退更新制品 `{uid}` 不存在")));
                };
                verify_stored_artifact_integrity_or_invalidate(&state, &u).await?;
                Some(u)
            } else {
                find_artifact_for_release_purpose(
                    &state,
                    &fb_rel.release_id,
                    "updater",
                    mapping.os,
                    mapping.arch,
                    &["verified", "published"],
                )
                .await?
            };
            Some((fb_rel, fb_art, fb_upd))
        } else {
            None
        };

    // If `fallback_revision_seq` is specified, resolve its release & artifacts before taking the write lock
    let fallback_from_seq: Option<(ReleaseRow, ArtifactRow, Option<ArtifactRow>)> =
        if fallback_explicit.is_none()
            && let Some(fb_seq) = req.fallback_revision_seq
        {
            let prev_rev: Option<ChannelRevisionRow> = if let Some(pg) = &state.pg_store {
                sqlx::query(concat!(
                    "SELECT ",
                    select_revision_cols!(),
                    " FROM software_channel_revisions
                     WHERE component = $1 AND channel = $2 AND target_key = $3 AND revision_seq = $4"
                ))
                    .bind(component)
                    .bind(channel)
                    .bind(mapping.target_key)
                    .bind(fb_seq)
                    .fetch_optional(pg.pool())
                    .await
                    .map_err(|e| CloudError::Internal(format!("查询回退修订失败: {e}")))?
                    .as_ref()
                    .map(map_revision_pg)
            } else {
                let conn = state.db.conn.lock().expect("db lock");
                let sql = format!(
                    "SELECT {SELECT_REVISION_COLS} FROM software_channel_revisions
                     WHERE component = ?1 AND channel = ?2 AND target_key = ?3 AND revision_seq = ?4"
                );
                conn.query_row(
                    &sql,
                    params![component, channel, mapping.target_key, fb_seq],
                    map_revision_sqlite,
                )
                .optional()?
            };
            let Some(fb_rev) = prev_rev else {
                return Err(CloudError::NotFound(format!(
                    "指定的回退修订序号 `{fb_seq}` 不存在"
                )));
            };
            if fb_rev.revoked_at.is_some() {
                return Err(CloudError::ReleaseRevoked(
                    "不能将渠道指回已撤回的历史修订".to_string(),
                ));
            }
            let fb_rel = load_release_by_id(&state, &fb_rev.release_id)
                .await?
                .ok_or_else(|| CloudError::NotFound("回退修订关联版本不存在".to_string()))?;
            let fb_art = load_artifact_by_id(&state, &fb_rev.artifact_id)
                .await?
                .ok_or_else(|| CloudError::NotFound("回退修订关联制品不存在".to_string()))?;
            if !matches!(fb_art.status.as_str(), "verified" | "published") {
                return Err(CloudError::ReleaseRevoked(
                    "回退修订关联制品已被撤回或未验收".to_string(),
                ));
            }
            verify_stored_artifact_integrity_or_invalidate(&state, &fb_art).await?;
            let fb_upd = if let Some(ref uid) = fb_rev.updater_artifact_id {
                let u = load_artifact_by_id(&state, uid).await?;
                if let Some(ref u_row) = u
                    && matches!(u_row.status.as_str(), "verified" | "published")
                {
                    verify_stored_artifact_integrity_or_invalidate(&state, u_row).await?;
                    Some(u_row.clone())
                } else {
                    None
                }
            } else {
                None
            };
            Some((fb_rel, fb_art, fb_upd))
        } else {
            None
        };

    let fallback_bundle = fallback_explicit.or(fallback_from_seq);
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let ttl_hours = req
        .expires_in_hours
        .unwrap_or(DEFAULT_MANIFEST_TTL_HOURS)
        .clamp(1, 24 * 365);
    let fallback_expires_at = (now + Duration::hours(ttl_hours)).to_rfc3339();

    let (revoked_rev, replacement_rev): (ChannelRevisionRow, Option<ChannelRevisionRow>) =
        if let Some(pg) = &state.pg_store {
            let mut tx = pg_begin_tx(pg).await?;
            let lock_key = format!("{component}:{channel}:{}", mapping.target_key);
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 2027))")
                .bind(&lock_key)
                .execute(&mut *tx)
                .await
                .map_err(|e| CloudError::Internal(format!("获取渠道撤回事务锁失败: {e}")))?;

            let target_rev_opt = if let Some(seq) = req.revision_seq {
                sqlx::query(concat!(
                    "SELECT ",
                    select_revision_cols!(),
                    " FROM software_channel_revisions
                     WHERE component = $1 AND channel = $2 AND target_key = $3 AND revision_seq = $4"
                ))
                    .bind(component)
                    .bind(channel)
                    .bind(mapping.target_key)
                    .bind(seq)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| CloudError::Internal(format!("读取目标修订失败: {e}")))?
                    .as_ref()
                    .map(map_revision_pg)
            } else {
                sqlx::query(concat!(
                    "SELECT ",
                    select_revision_cols!(),
                    " FROM software_channel_revisions
                     WHERE component = $1 AND channel = $2 AND target_key = $3
                     ORDER BY revision_seq DESC LIMIT 1"
                ))
                    .bind(component)
                    .bind(channel)
                    .bind(mapping.target_key)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| CloudError::Internal(format!("读取最新修订失败: {e}")))?
                    .as_ref()
                    .map(map_revision_pg)
            };

            let Some(mut target_rev) = target_rev_opt else {
                return Err(CloudError::NotFound("待撤回的渠道修订不存在".to_string()));
            };

            sqlx::query(
                "UPDATE software_channel_revisions
                 SET revoked_at = COALESCE(revoked_at, $2), revoke_reason = $3
                 WHERE revision_id = $1",
            )
            .bind(&target_rev.revision_id)
            .bind(&now_str)
            .bind(reason)
            .execute(&mut *tx)
            .await
            .map_err(|e| CloudError::Internal(format!("撤回渠道修订失败: {e}")))?;
            target_rev.revoked_at = Some(now_str.clone());
            target_rev.revoke_reason = Some(reason.to_string());

            if req.revoke_artifact {
                sqlx::query(
                    "UPDATE software_artifacts SET status = 'revoked' WHERE artifact_id = $1",
                )
                .bind(&target_rev.artifact_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| CloudError::Internal(format!("撤回制品失败: {e}")))?;
                if let Some(ref uid) = target_rev.updater_artifact_id {
                    sqlx::query(
                        "UPDATE software_artifacts SET status = 'revoked' WHERE artifact_id = $1",
                    )
                    .bind(uid)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| CloudError::Internal(format!("撤回更新制品失败: {e}")))?;
                }
            }

            let mut rep_opt = None;
            if let Some((fb_rel, fb_art, fb_upd)) = fallback_bundle {
                if fb_art.artifact_id == target_rev.artifact_id && req.revoke_artifact {
                    return Err(CloudError::Conflict(
                        "回退安全制品不能与刚被撤回的制品相同".to_string(),
                    ));
                }
                let max_seq: i64 = sqlx::query_scalar(
                    "SELECT COALESCE(MAX(revision_seq), 0)
                     FROM software_channel_revisions
                     WHERE component = $1 AND channel = $2 AND target_key = $3",
                )
                .bind(component)
                .bind(channel)
                .bind(mapping.target_key)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| CloudError::Internal(format!("读取最大修订号失败: {e}")))?;
                let next_seq = max_seq + 1;
                let rep_id = format!("rev_{}", &Uuid::new_v4().simple().to_string()[..16]);
                let m_sha = compute_manifest_sha256(
                    component,
                    channel,
                    mapping.target_key,
                    next_seq,
                    &fb_rel,
                    &fb_art,
                    fb_upd.as_ref(),
                    &fallback_expires_at,
                );
                let upd_id = fb_upd.as_ref().map(|u| u.artifact_id.clone());
                let rep = ChannelRevisionRow {
                    revision_id: rep_id,
                    component: component.to_string(),
                    channel: channel.to_string(),
                    target_key: mapping.target_key.to_string(),
                    revision_seq: next_seq,
                    release_id: fb_rel.release_id.clone(),
                    artifact_id: fb_art.artifact_id.clone(),
                    updater_artifact_id: upd_id.clone(),
                    manifest_sha256: m_sha,
                    expires_at: fallback_expires_at.clone(),
                    previous_revision_seq: max_seq,
                    published_by: authed.actor.clone(),
                    revoked_at: None,
                    revoke_reason: None,
                    created_at: now_str.clone(),
                };
                sqlx::query(
                    "INSERT INTO software_channel_revisions (
                        revision_id, component, channel, target_key, revision_seq, release_id, artifact_id,
                        updater_artifact_id, manifest_sha256, expires_at, previous_revision_seq,
                        published_by, revoked_at, revoke_reason, created_at
                     ) VALUES (
                        $1, $2, $3, $4, $5, $6, $7,
                        $8, $9, $10, $11,
                        $12, NULL, NULL, $13
                     )",
                )
                .bind(&rep.revision_id)
                .bind(&rep.component)
                .bind(&rep.channel)
                .bind(&rep.target_key)
                .bind(rep.revision_seq)
                .bind(&rep.release_id)
                .bind(&rep.artifact_id)
                .bind(&rep.updater_artifact_id)
                .bind(&rep.manifest_sha256)
                .bind(&rep.expires_at)
                .bind(rep.previous_revision_seq)
                .bind(&rep.published_by)
                .bind(&rep.created_at)
                .execute(&mut *tx)
                .await
                .map_err(|e| CloudError::Internal(format!("写入安全回指修订失败: {e}")))?;
                rep_opt = Some(rep);
            }

            pg_insert_audit_tx(
                &mut tx,
                &authed.actor,
                "release.channel.revoke",
                &target_rev.revision_id,
                &json!({
                    "component": component,
                    "channel": channel,
                    "target_key": mapping.target_key,
                    "revoked_revision_seq": target_rev.revision_seq,
                    "revoke_reason": reason,
                    "revoke_artifact": req.revoke_artifact,
                    "replacement_revision_seq": rep_opt.as_ref().map(|r| r.revision_seq),
                }),
            )
            .await?;
            tx.commit()
                .await
                .map_err(|e| CloudError::Internal(format!("提交撤回事务失败: {e}")))?;
            (target_rev, rep_opt)
        } else {
            let mut conn = state.db.conn.lock().expect("db lock");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let target_rev_opt = if let Some(seq) = req.revision_seq {
                let sql = format!(
                    "SELECT {SELECT_REVISION_COLS} FROM software_channel_revisions
                     WHERE component = ?1 AND channel = ?2 AND target_key = ?3 AND revision_seq = ?4"
                );
                tx.query_row(
                    &sql,
                    params![component, channel, mapping.target_key, seq],
                    map_revision_sqlite,
                )
                .optional()?
            } else {
                let sql = format!(
                    "SELECT {SELECT_REVISION_COLS} FROM software_channel_revisions
                     WHERE component = ?1 AND channel = ?2 AND target_key = ?3
                     ORDER BY revision_seq DESC LIMIT 1"
                );
                tx.query_row(
                    &sql,
                    params![component, channel, mapping.target_key],
                    map_revision_sqlite,
                )
                .optional()?
            };
            let Some(mut target_rev) = target_rev_opt else {
                return Err(CloudError::NotFound("待撤回的渠道修订不存在".to_string()));
            };

            tx.execute(
                "UPDATE software_channel_revisions
                 SET revoked_at = COALESCE(revoked_at, ?2), revoke_reason = ?3
                 WHERE revision_id = ?1",
                params![target_rev.revision_id, now_str, reason],
            )?;
            target_rev.revoked_at = Some(now_str.clone());
            target_rev.revoke_reason = Some(reason.to_string());

            if req.revoke_artifact {
                tx.execute(
                    "UPDATE software_artifacts SET status = 'revoked' WHERE artifact_id = ?1",
                    params![target_rev.artifact_id],
                )?;
                if let Some(ref uid) = target_rev.updater_artifact_id {
                    tx.execute(
                        "UPDATE software_artifacts SET status = 'revoked' WHERE artifact_id = ?1",
                        params![uid],
                    )?;
                }
            }

            let mut rep_opt = None;
            if let Some((fb_rel, fb_art, fb_upd)) = fallback_bundle {
                if fb_art.artifact_id == target_rev.artifact_id && req.revoke_artifact {
                    return Err(CloudError::Conflict(
                        "回退安全制品不能与刚被撤回的制品相同".to_string(),
                    ));
                }
                let max_seq: i64 = tx.query_row(
                    "SELECT COALESCE(MAX(revision_seq), 0)
                     FROM software_channel_revisions
                     WHERE component = ?1 AND channel = ?2 AND target_key = ?3",
                    params![component, channel, mapping.target_key],
                    |r| r.get(0),
                )?;
                let next_seq = max_seq + 1;
                let rep_id = format!("rev_{}", &Uuid::new_v4().simple().to_string()[..16]);
                let m_sha = compute_manifest_sha256(
                    component,
                    channel,
                    mapping.target_key,
                    next_seq,
                    &fb_rel,
                    &fb_art,
                    fb_upd.as_ref(),
                    &fallback_expires_at,
                );
                let upd_id = fb_upd.as_ref().map(|u| u.artifact_id.clone());
                let rep = ChannelRevisionRow {
                    revision_id: rep_id,
                    component: component.to_string(),
                    channel: channel.to_string(),
                    target_key: mapping.target_key.to_string(),
                    revision_seq: next_seq,
                    release_id: fb_rel.release_id.clone(),
                    artifact_id: fb_art.artifact_id.clone(),
                    updater_artifact_id: upd_id.clone(),
                    manifest_sha256: m_sha,
                    expires_at: fallback_expires_at.clone(),
                    previous_revision_seq: max_seq,
                    published_by: authed.actor.clone(),
                    revoked_at: None,
                    revoke_reason: None,
                    created_at: now_str.clone(),
                };
                tx.execute(
                    "INSERT INTO software_channel_revisions (
                        revision_id, component, channel, target_key, revision_seq, release_id, artifact_id,
                        updater_artifact_id, manifest_sha256, expires_at, previous_revision_seq,
                        published_by, revoked_at, revoke_reason, created_at
                     ) VALUES (
                        ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                        ?8, ?9, ?10, ?11,
                        ?12, NULL, NULL, ?13
                     )",
                    params![
                        rep.revision_id,
                        rep.component,
                        rep.channel,
                        rep.target_key,
                        rep.revision_seq,
                        rep.release_id,
                        rep.artifact_id,
                        rep.updater_artifact_id,
                        rep.manifest_sha256,
                        rep.expires_at,
                        rep.previous_revision_seq,
                        rep.published_by,
                        rep.created_at,
                    ],
                )?;
                rep_opt = Some(rep);
            }

            admin::insert_sqlite_audit_log(
                &tx,
                &authed.actor,
                "release.channel.revoke",
                &target_rev.revision_id,
                &json!({
                    "component": component,
                    "channel": channel,
                    "target_key": mapping.target_key,
                    "revoked_revision_seq": target_rev.revision_seq,
                    "revoke_reason": reason,
                    "revoke_artifact": req.revoke_artifact,
                    "replacement_revision_seq": rep_opt.as_ref().map(|r| r.revision_seq),
                }),
            )?;
            tx.commit()?;
            (target_rev, rep_opt)
        };

    Ok(Json(json!({
        "ok": true,
        "revoked_revision": revoked_rev,
        "replacement_revision": replacement_rev
    })))
}

// ============================================================================
// Single Source of Truth Public Consumers (D02 + O05)
// ============================================================================

/// `GET /v1/releases/manifest.json` (Portal Download Manifest)
/// Strictly derived from active non-revoked `software_channel_revisions` for `desktop_client` (`installer` purpose).
pub async fn get_public_manifest(
    State(state): State<CloudState>,
    Query(q): Query<ManifestQuery>,
) -> Result<Response, CloudError> {
    let channel = validate_channel(q.channel.as_deref().unwrap_or(DEFAULT_CHANNEL))?;
    let now_str = Utc::now().to_rfc3339();
    let mut artifacts_out = Vec::with_capacity(TARGET_MAPPINGS.len());
    let mut published_versions: Vec<String> = Vec::new();
    let mut available_count: usize = 0;

    for mapping in TARGET_MAPPINGS {
        let rev_opt =
            load_latest_channel_revision(&state, "desktop_client", channel, mapping.target_key)
                .await?;
        let Some(rev) = rev_opt else {
            artifacts_out.push(json!({
                "id": mapping.target_key,
                "label": mapping.default_label,
                "os": mapping.os,
                "arch": mapping.arch,
                "filename": mapping.default_filename,
                "sha256": "",
                "size_bytes": 0,
                "sizeLabel": "—",
                "available": false,
                "status": "unpublished",
                "revision_seq": 0,
                "version": Value::Null,
                "artifact_id": Value::Null,
                "download_url": Value::Null,
            }));
            continue;
        };

        let rel_opt = load_release_by_id(&state, &rev.release_id).await?;
        let art_opt = load_artifact_by_id(&state, &rev.artifact_id).await?;
        let installer_art = match art_opt {
            Some(ref a) if a.purpose == "installer" => Some(a.clone()),
            _ => {
                find_artifact_for_release_purpose(
                    &state,
                    &rev.release_id,
                    "installer",
                    mapping.os,
                    mapping.arch,
                    &["published", "revoked"],
                )
                .await?
            }
        };

        let is_revoked = rev.revoked_at.is_some()
            || installer_art
                .as_ref()
                .is_some_and(|a| a.status == "revoked");
        let is_expired = rev.expires_at <= now_str;

        if is_revoked {
            artifacts_out.push(json!({
                "id": mapping.target_key,
                "label": mapping.default_label,
                "os": mapping.os,
                "arch": mapping.arch,
                "filename": mapping.default_filename,
                "sha256": "",
                "size_bytes": 0,
                "sizeLabel": "—",
                "available": false,
                "status": "revoked",
                "revoke_reason": rev.revoke_reason,
                "revision_seq": rev.revision_seq,
                "version": rel_opt.as_ref().map(|r| r.version.as_str()),
                "artifact_id": Value::Null,
                "download_url": Value::Null,
            }));
            continue;
        }

        if let (Some(rel), Some(art)) = (rel_opt, installer_art)
            && !is_expired
            && art.status == "published"
        {
            available_count += 1;
            published_versions.push(rel.version.clone());
            let download_url = format!("/v1/releases/download/{}", art.artifact_id);
            artifacts_out.push(json!({
                "id": mapping.target_key,
                "label": mapping.default_label,
                "os": mapping.os,
                "arch": mapping.arch,
                "filename": format!("download/{}", art.artifact_id),
                "original_filename": art.filename,
                "sha256": art.sha256,
                "size_bytes": art.size_bytes,
                "sizeLabel": format_size_label(art.size_bytes),
                "available": true,
                "status": "published",
                "version": rel.version,
                "build_number": rel.build_number,
                "revision_seq": rev.revision_seq,
                "manifest_sha256": rev.manifest_sha256,
                "expires_at": rev.expires_at,
                "artifact_id": art.artifact_id,
                "package_kind": art.package_kind,
                "signature": art.signature,
                "signing_key_id": art.signing_key_id,
                "download_url": download_url,
            }));
        } else {
            artifacts_out.push(json!({
                "id": mapping.target_key,
                "label": mapping.default_label,
                "os": mapping.os,
                "arch": mapping.arch,
                "filename": mapping.default_filename,
                "sha256": "",
                "size_bytes": 0,
                "sizeLabel": "—",
                "available": false,
                "status": if is_expired { "expired" } else { "unpublished" },
                "revision_seq": rev.revision_seq,
                "version": Value::Null,
                "artifact_id": Value::Null,
                "download_url": Value::Null,
            }));
        }
    }

    // Also query published `org_server` channel revisions for the 4 org deployment package slots
    type OrgManifestSlot = (&'static str, &'static str, &'static str, &'static str, &'static str, &'static str, &'static str, &'static str);
    const ORG_SLOTS: &[OrgManifestSlot] = &[
        (
            "org-container-amd64",
            "linux-x64",
            "linux",
            "x64",
            "offline_bundle",
            "container_offline_bundle",
            "独立组织后台容器离线包 (linux/amd64 OCI)",
            "wpmmcc-org-server_oci-linux-amd64.tar.zst",
        ),
        (
            "org-container-arm64",
            "linux-arm64",
            "linux",
            "arm64",
            "offline_bundle",
            "container_offline_bundle",
            "独立组织后台容器离线包 (linux/arm64 OCI)",
            "wpmmcc-org-server_oci-linux-arm64.tar.zst",
        ),
        (
            "org-native-linux-x64",
            "linux-x64",
            "linux",
            "x64",
            "installer",
            "native_binary",
            "独立组织后台原生二进制包 (Linux x64)",
            "wpmmcc-org-server_linux-x64.tar.gz",
        ),
        (
            "org-native-linux-arm64",
            "linux-arm64",
            "linux",
            "arm64",
            "installer",
            "native_binary",
            "独立组织后台原生二进制包 (Linux ARM64)",
            "wpmmcc-org-server_linux-arm64.tar.gz",
        ),
    ];
    let mut org_artifacts_out = Vec::with_capacity(ORG_SLOTS.len());
    let mut org_available_count: usize = 0;

    for &(slot_id, target_key, os, arch, purpose_want, delivery_type, default_label, default_filename) in
        ORG_SLOTS
    {
        let rev_opt = load_latest_channel_revision(&state, "org_server", channel, target_key).await?;
        let Some(rev) = rev_opt else {
            org_artifacts_out.push(json!({
                "id": slot_id,
                "label": default_label,
                "deliveryType": delivery_type,
                "os": os,
                "arch": arch,
                "filename": default_filename,
                "original_filename": default_filename,
                "sha256": "",
                "size_bytes": 0,
                "sizeLabel": "—",
                "available": false,
                "status": "unpublished",
                "revision_seq": 0,
                "version": Value::Null,
                "artifact_id": Value::Null,
                "download_url": Value::Null,
            }));
            continue;
        };
        let rel_opt = load_release_by_id(&state, &rev.release_id).await?;
        let primary_opt = load_artifact_by_id(&state, &rev.artifact_id).await?;
        let slot_art = match primary_opt {
            Some(ref a) if a.purpose == purpose_want => Some(a.clone()),
            _ => {
                find_artifact_for_release_purpose(
                    &state,
                    &rev.release_id,
                    purpose_want,
                    os,
                    arch,
                    &["published", "revoked"],
                )
                .await?
            }
        };

        let is_revoked = rev.revoked_at.is_some()
            || slot_art.as_ref().is_some_and(|a| a.status == "revoked");
        let is_expired = rev.expires_at <= now_str;

        if is_revoked {
            org_artifacts_out.push(json!({
                "id": slot_id,
                "label": default_label,
                "deliveryType": delivery_type,
                "os": os,
                "arch": arch,
                "filename": default_filename,
                "original_filename": default_filename,
                "sha256": "",
                "size_bytes": 0,
                "sizeLabel": "—",
                "available": false,
                "status": "revoked",
                "revoke_reason": rev.revoke_reason,
                "revision_seq": rev.revision_seq,
                "version": rel_opt.as_ref().map(|r| r.version.as_str()),
                "artifact_id": Value::Null,
                "download_url": Value::Null,
            }));
            continue;
        }

        if let (Some(rel), Some(art)) = (rel_opt, slot_art)
            && !is_expired
            && art.status == "published"
        {
            org_available_count += 1;
            let download_url = format!("/v1/releases/download/{}", art.artifact_id);
            org_artifacts_out.push(json!({
                "id": slot_id,
                "label": default_label,
                "deliveryType": delivery_type,
                "os": os,
                "arch": arch,
                "filename": art.filename,
                "original_filename": art.filename,
                "sha256": art.sha256,
                "size_bytes": art.size_bytes,
                "sizeLabel": format_size_label(art.size_bytes),
                "available": true,
                "status": "published",
                "version": rel.version,
                "build_number": rel.build_number,
                "revision_seq": rev.revision_seq,
                "manifest_sha256": rev.manifest_sha256,
                "expires_at": rev.expires_at,
                "artifact_id": art.artifact_id,
                "package_kind": art.package_kind,
                "signature": art.signature,
                "signing_key_id": art.signing_key_id,
                "download_url": download_url,
            }));
        } else {
            org_artifacts_out.push(json!({
                "id": slot_id,
                "label": default_label,
                "deliveryType": delivery_type,
                "os": os,
                "arch": arch,
                "filename": default_filename,
                "original_filename": default_filename,
                "sha256": "",
                "size_bytes": 0,
                "sizeLabel": "—",
                "available": false,
                "status": if is_expired { "expired" } else { "unpublished" },
                "revision_seq": rev.revision_seq,
                "version": Value::Null,
                "artifact_id": Value::Null,
                "download_url": Value::Null,
            }));
        }
    }

    let top_version = published_versions
        .first()
        .cloned()
        .unwrap_or_else(|| "unpublished".to_string());
    let payload = json!({
        "ok": true,
        "version": top_version,
        "publisher": DEFAULT_PUBLISHER,
        "channel": channel,
        "available_count": available_count,
        "org_available_count": org_available_count,
        "generated_at": now_str,
        "artifacts": artifacts_out,
        "org_artifacts": org_artifacts_out,
    });

    let mut resp = Json(payload).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60, must-revalidate"),
    );
    Ok(resp)
}

async fn ensure_promoted_object_key_prefix(
    state: &CloudState,
    release: &ReleaseRow,
    artifact: &ArtifactRow,
) -> Result<String, CloudError> {
    let valid_worker_key = artifact.object_key.starts_with("artifacts/")
        && !artifact.object_key.contains("..")
        && artifact
            .object_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'));
    if valid_worker_key {
        return Ok(artifact.object_key.clone());
    }
    let bytes = read_object_full(&state.object_store, &artifact.object_key).await?;
    let actual_sha = sha256_hex(&bytes);
    let promoted_key = format!(
        "artifacts/{}/{}/{}/{}/{}/{}",
        sanitize_object_key_segment(&release.component),
        sanitize_object_key_segment(&release.release_id),
        sanitize_object_key_segment(&artifact.os),
        sanitize_object_key_segment(&artifact.arch),
        actual_sha,
        artifact.filename
    );
    if let Ok(existing) = read_object_full(&state.object_store, &promoted_key).await {
        if sha256_hex(&existing) != actual_sha {
            return Err(CloudError::ArtifactImmutable(
                "正式对象键已存在不同字节内容，禁止覆盖".to_string(),
            ));
        }
    } else {
        state.object_store.put_object(&promoted_key, &bytes).await?;
    }
    if let Some(pg) = &state.pg_store {
        sqlx::query("UPDATE software_artifacts SET object_key = $2 WHERE artifact_id = $1")
            .bind(&artifact.artifact_id)
            .bind(&promoted_key)
            .execute(pg.pool())
            .await
            .map_err(|e| CloudError::Internal(format!("更新制品正式对象键失败: {e}")))?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        conn.execute(
            "UPDATE software_artifacts SET object_key = ?2 WHERE artifact_id = ?1",
            params![artifact.artifact_id, promoted_key],
        )?;
    }
    Ok(promoted_key)
}

fn resolve_updater_download_url(headers: &HeaderMap, artifact_id: &str) -> String {
    for key in [
        "WPMMCC_PUBLIC_RELEASE_BASE_URL",
        "WPMMCC_PUBLIC_API_BASE_URL",
        "WPMMCC_PUBLIC_API_URL",
    ] {
        if let Ok(raw) = std::env::var(key) {
            let trimmed = raw.trim().trim_end_matches('/');
            if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
                if trimmed.ends_with("/v1/releases") {
                    return format!("{trimmed}/download/{artifact_id}?source=updater");
                }
                return format!("{trimmed}/v1/releases/download/{artifact_id}?source=updater");
            }
        }
    }
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|p| matches!(*p, "https" | "http"))
        .unwrap_or("http");
    let host_opt = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|h| {
            !h.is_empty()
                && h.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
        });
    let origin = match host_opt {
        Some(host) => format!("{proto}://{host}"),
        None => "http://127.0.0.1".to_string(),
    };
    format!("{origin}/v1/releases/download/{artifact_id}?source=updater")
}

/// `GET /v1/releases/channel-revision` — Control-plane channel revision manifest for R2 Release Worker (`handleManifest`).
pub async fn get_channel_revision_manifest(
    State(state): State<CloudState>,
    Query(q): Query<ChannelRevisionQuery>,
) -> Result<Response, CloudError> {
    let component = validate_component(q.component.as_deref().unwrap_or("desktop_client"))?;
    let raw_channel = q
        .channel
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_CHANNEL);
    let channel = validate_channel(raw_channel)?;
    let target_filter = match q.target.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(tk) => Some(resolve_target_by_portal_id(tk)?),
        None => None,
    };

    let now_str = Utc::now().to_rfc3339();
    let targets: Vec<&'static TargetMapping> = match target_filter {
        Some(m) => vec![m],
        None => TARGET_MAPPINGS.iter().collect(),
    };

    let mut active_artifacts: Vec<Value> = Vec::new();
    let mut max_active_seq: i64 = 0;
    let mut top_version: Option<String> = None;
    let mut any_revision_found = false;
    let mut revoked_seq: Option<i64> = None;
    let mut revoked_reason: Option<String> = None;
    let mut any_expired = false;

    for mapping in targets {
        let Some(rev) =
            load_latest_channel_revision(&state, component, channel, mapping.target_key).await?
        else {
            continue;
        };
        any_revision_found = true;
        let rel_opt = load_release_by_id(&state, &rev.release_id).await?;
        let art_opt = load_artifact_by_id(&state, &rev.artifact_id).await?;
        let is_revoked =
            rev.revoked_at.is_some() || art_opt.as_ref().is_some_and(|a| a.status == "revoked");
        if is_revoked {
            revoked_seq = Some(revoked_seq.unwrap_or(0).max(rev.revision_seq));
            if revoked_reason.is_none() {
                revoked_reason = rev.revoke_reason.clone();
            }
            continue;
        }
        if rev.expires_at <= now_str {
            any_expired = true;
            continue;
        }
        if let (Some(rel), Some(art)) = (rel_opt, art_opt)
            && art.status == "published"
        {
            max_active_seq = max_active_seq.max(rev.revision_seq);
            if top_version.is_none() {
                top_version = Some(rel.version.clone());
            }
            // Note: never expose raw `object_key` or `r2.dev` URLs in channel revision manifest.
            active_artifacts.push(json!({
                "id": mapping.target_key,
                "target_key": mapping.target_key,
                "label": mapping.default_label,
                "os": mapping.os,
                "arch": mapping.arch,
                "artifact_id": art.artifact_id,
                "filename": art.filename,
                "original_filename": art.filename,
                "sha256": art.sha256,
                "size_bytes": art.size_bytes,
                "sizeLabel": format_size_label(art.size_bytes),
                "available": true,
                "status": "published",
                "purpose": art.purpose,
                "package_kind": art.package_kind,
                "version": rel.version,
                "build_number": rel.build_number,
                "revision_seq": rev.revision_seq,
                "manifest_sha256": rev.manifest_sha256,
                "expires_at": rev.expires_at,
                "signature": art.signature,
                "signing_key_id": art.signing_key_id,
            }));
        }
    }

    if !any_revision_found {
        return Err(CloudError::NotFound(format!(
            "组件 `{component}` 渠道 `{raw_channel}` 尚无已发布修订"
        )));
    }
    if active_artifacts.is_empty() {
        if let Some(r_seq) = revoked_seq {
            let body = json!({
                "ok": false,
                "code": "RELEASE_REVOKED",
                "status": "revoked",
                "revoked": true,
                "revoked_reason": revoked_reason.unwrap_or_else(|| "已停止分发".to_string()),
                "channel_revision": r_seq,
            });
            return Ok((StatusCode::GONE, Json(body)).into_response());
        }
        if any_expired {
            return Err(CloudError::ServiceUnavailable(
                "当前渠道发布修订已超过有效期".to_string(),
            ));
        }
        return Err(CloudError::NotFound(format!(
            "组件 `{component}` 渠道 `{raw_channel}` 无有效已发布制品"
        )));
    }

    let payload = json!({
        "ok": true,
        "status": "published",
        "component": component,
        "channel": raw_channel,
        "channel_revision": max_active_seq,
        "version": top_version.unwrap_or_else(|| "0.0.0".to_string()),
        "publisher": DEFAULT_PUBLISHER,
        "generated_at": now_str,
        "artifacts": active_artifacts,
    });
    let mut resp = Json(payload).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60, must-revalidate"),
    );
    Ok(resp)
}

/// `GET /v1/releases/artifacts/{artifact_id}` — Control-plane artifact metadata lookup for R2 Release Worker (`fetchArtifactMetadata`).
pub async fn get_artifact_metadata(
    State(state): State<CloudState>,
    AxumPath(artifact_id): AxumPath<String>,
) -> Result<Response, CloudError> {
    let clean_id = artifact_id.trim();
    if clean_id.is_empty()
        || clean_id.len() > 128
        || clean_id == "."
        || clean_id == ".."
        || clean_id.contains("..")
        || !clean_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CloudError::BadRequest("无效的 artifact_id".to_string()));
    }

    let Some(mut artifact) = load_artifact_by_id(&state, clean_id).await? else {
        return Err(CloudError::NotFound(format!("制品 `{clean_id}` 不存在")));
    };

    let (active_published_at, revoked_reason): (Option<String>, Option<String>) =
        if let Some(pg) = &state.pg_store {
            let active_ts: Option<String> = sqlx::query_scalar(
                "SELECT created_at FROM software_channel_revisions
                 WHERE (artifact_id = $1 OR updater_artifact_id = $1) AND revoked_at IS NULL
                 ORDER BY revision_seq DESC LIMIT 1",
            )
            .bind(&artifact.artifact_id)
            .fetch_optional(pg.pool())
            .await
            .map_err(|e| CloudError::ServiceUnavailable(format!("检查制品渠道修订失败: {e}")))?;
            let rev_reason: Option<String> = sqlx::query_scalar(
                "SELECT COALESCE(revoke_reason, '已撤回') FROM software_channel_revisions
                 WHERE (artifact_id = $1 OR updater_artifact_id = $1) AND revoked_at IS NOT NULL
                 ORDER BY revision_seq DESC LIMIT 1",
            )
            .bind(&artifact.artifact_id)
            .fetch_optional(pg.pool())
            .await
            .map_err(|e| CloudError::ServiceUnavailable(format!("检查制品撤回原因失败: {e}")))?;
            (active_ts, rev_reason)
        } else {
            let conn = state.db.conn.lock().expect("db lock");
            let active_ts: Option<String> = conn
                .query_row(
                    "SELECT created_at FROM software_channel_revisions
                     WHERE (artifact_id = ?1 OR updater_artifact_id = ?1) AND revoked_at IS NULL
                     ORDER BY revision_seq DESC LIMIT 1",
                    params![artifact.artifact_id],
                    |r| r.get(0),
                )
                .optional()?;
            let rev_reason: Option<String> = conn
                .query_row(
                    "SELECT COALESCE(revoke_reason, '已撤回') FROM software_channel_revisions
                     WHERE (artifact_id = ?1 OR updater_artifact_id = ?1) AND revoked_at IS NOT NULL
                     ORDER BY revision_seq DESC LIMIT 1",
                    params![artifact.artifact_id],
                    |r| r.get(0),
                )
                .optional()?;
            (active_ts, rev_reason)
        };

    if artifact.status == "revoked"
        || (active_published_at.is_none() && revoked_reason.is_some())
    {
        let reason = revoked_reason.unwrap_or_else(|| "该制品已被撤回".to_string());
        let body = json!({
            "ok": false,
            "code": "RELEASE_REVOKED",
            "artifact_id": artifact.artifact_id,
            "status": "revoked",
            "revoked_reason": reason,
        });
        return Ok((StatusCode::GONE, Json(body)).into_response());
    }

    if artifact.status != "published" {
        return Err(CloudError::NotFound(
            "该制品尚未正式发布，禁止公网分发".to_string(),
        ));
    }

    let Some(release) = load_release_by_id(&state, &artifact.release_id).await? else {
        return Err(CloudError::ServiceUnavailable(
            "制品关联版本元数据缺失".to_string(),
        ));
    };

    if !artifact.object_key.starts_with("artifacts/") {
        artifact.object_key =
            ensure_promoted_object_key_prefix(&state, &release, &artifact).await?;
    }

    let published_at = active_published_at
        .or_else(|| artifact.verified_at.clone())
        .unwrap_or_else(|| artifact.created_at.clone());

    Ok(Json(json!({
        "ok": true,
        "artifact_id": artifact.artifact_id,
        "release_id": release.release_id,
        "component": release.component,
        "version": release.version,
        "purpose": artifact.purpose,
        "os": artifact.os,
        "arch": artifact.arch,
        "package_kind": artifact.package_kind,
        "status": "published",
        "sha256": artifact.sha256,
        "filename": artifact.filename,
        "object_key": artifact.object_key,
        "size_bytes": artifact.size_bytes,
        "content_type": artifact.content_type,
        "published_at": published_at,
        "revoked_reason": Value::Null,
        "visibility": "public",
        "restricted": false,
    }))
    .into_response())
}

/// `GET /v1/releases/desktop/{target}/{arch}/{current_version}` (Tauri Updater Endpoint)
/// Derived from the exact same active `software_channel_revisions` (`updater` purpose):
/// - `400 UNKNOWN_TARGET` for unknown target/arch combinations
/// - `410 RELEASE_REVOKED` when channel revision or updater artifact is revoked
/// - `503 SERVICE_UNAVAILABLE` when backing catalog is unavailable or manifest is expired
/// - `404 NOT_FOUND` when no published updater artifact exists on this channel
/// - `204 No Content` ONLY when the client is genuinely up-to-date on an active non-revoked channel
///   (including when channel rolled pointer forward to a lower safe version: never forces downgrade!)
/// - `200 OK` JSON `{ version, build_number, revision_seq, notes, pub_date, expires_at, url, signature, sha256 }`
pub async fn get_desktop_updater_check(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath((target, arch, current_version)): AxumPath<(String, String, String)>,
    Query(q): Query<ManifestQuery>,
) -> Result<Response, CloudError> {
    let mapping = resolve_target_by_tauri(&target, &arch)?;
    let channel = validate_channel(q.channel.as_deref().unwrap_or(DEFAULT_CHANNEL))?;
    let current_sv = parse_semver(&current_version)?;

    let rev_opt =
        load_latest_channel_revision(&state, "desktop_client", channel, mapping.target_key).await?;
    let Some(rev) = rev_opt else {
        return Err(CloudError::NotFound(format!(
            "渠道 `{channel}` 目标 `{}` 尚未发布任何版本",
            mapping.target_key
        )));
    };
    if rev.revoked_at.is_some() {
        return Err(CloudError::ReleaseRevoked(format!(
            "渠道 `{channel}` 目标 `{}` 当前修订已撤回: {}",
            mapping.target_key,
            rev.revoke_reason.as_deref().unwrap_or("已停止分发")
        )));
    }
    let now_str = Utc::now().to_rfc3339();
    if rev.expires_at <= now_str {
        return Err(CloudError::ServiceUnavailable(
            "当前渠道发布清单已超过有效期，已拒绝下发过期元数据".to_string(),
        ));
    }

    let Some(rel) = load_release_by_id(&state, &rev.release_id).await? else {
        return Err(CloudError::ServiceUnavailable(
            "渠道修订引用的版本元数据缺失".to_string(),
        ));
    };

    // Resolve updater-purpose artifact strictly (never silently serve an installer DMG/DEB as updater!)
    let updater_art = if let Some(ref uid) = rev.updater_artifact_id {
        load_artifact_by_id(&state, uid).await?
    } else {
        let primary = load_artifact_by_id(&state, &rev.artifact_id).await?;
        match primary {
            Some(a) if a.purpose == "updater" => Some(a),
            _ => {
                find_artifact_for_release_purpose(
                    &state,
                    &rev.release_id,
                    "updater",
                    mapping.os,
                    mapping.arch,
                    &["published", "revoked"],
                )
                .await?
            }
        }
    };

    let Some(upd) = updater_art else {
        return Err(CloudError::NotFound(format!(
            "版本 `{}` 目标 `{}` 未发布 Tauri updater 制品",
            rel.version, mapping.target_key
        )));
    };
    if upd.status == "revoked" {
        return Err(CloudError::ReleaseRevoked(
            "当前更新制品已被撤回，已停止签发更新".to_string(),
        ));
    }
    if upd.status != "published" {
        return Err(CloudError::NotFound(
            "更新制品尚未处于已发布状态".to_string(),
        ));
    }

    let latest_sv = parse_semver(&rel.version)?;
    // Genuine up-to-date check (also prevents forced downgrade when channel points to a lower safe release)
    if compare_semver(&latest_sv, &current_sv) != Ordering::Greater {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        return Ok(resp);
    }

    // Check explicit compatibility bounds (`min_from_version`) if declared
    if let Ok(compat) = serde_json::from_str::<Value>(&rel.compatibility_json)
        && let Some(min_from) = compat
            .get("min_from_version")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        && let Ok(min_sv) = parse_semver(min_from)
        && compare_semver(&current_sv, &min_sv) == Ordering::Less
    {
        return Err(CloudError::Conflict(format!(
            "当前版本 `{}` 低于直升最低要求 `{min_from}`，请先升级到必经版本",
            current_version.trim()
        )));
    }

    let url = resolve_updater_download_url(&headers, &upd.artifact_id);
    let body = json!({
        "version": rel.version,
        "build_number": rel.build_number,
        "revision_seq": rev.revision_seq,
        "notes": rel.release_notes,
        "pub_date": rev.created_at,
        "expires_at": rev.expires_at,
        "url": url,
        "signature": upd.signature,
        "signing_key_id": upd.signing_key_id,
        "sha256": upd.sha256,
        "size_bytes": upd.size_bytes,
        "artifact_id": upd.artifact_id,
        "manifest_sha256": rev.manifest_sha256,
        "channel": channel,
        "target_key": mapping.target_key,
    });
    let mut resp = Json(body).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60, must-revalidate"),
    );
    Ok(resp)
}

/// Live data backing `GET /v1/fade/releases/catalog` (`O05`):
/// Reads real entries from `software_releases`, `software_artifacts`, and `software_channel_revisions`
/// for both `desktop_client` and `org_server` across all 6 OS/arch targets.
pub async fn build_fade_release_catalog_response(
    state: &CloudState,
    component_filter: Option<&str>,
    platform_os_filter: Option<&str>,
    arch_filter: Option<&str>,
    channel_filter: Option<&str>,
) -> Result<Value, CloudError> {
    let channel = validate_channel(channel_filter.unwrap_or(DEFAULT_CHANNEL))?;
    let now_str = Utc::now().to_rfc3339();
    let mut items = Vec::new();
    let mut indexed_count: usize = 0;
    let mut downloadable_count: usize = 0;
    let mut revoked_count: usize = 0;

    for comp in ["desktop_client", "org_server"] {
        if let Some(cf) = component_filter.map(str::trim).filter(|s| !s.is_empty())
            && cf != comp
        {
            continue;
        }
        for mapping in TARGET_MAPPINGS {
            if let Some(pf) = platform_os_filter.map(str::trim).filter(|s| !s.is_empty())
                && pf != mapping.fade_platform_os
                && pf != mapping.os
            {
                continue;
            }
            if let Some(af) = arch_filter.map(str::trim).filter(|s| !s.is_empty())
                && af != mapping.arch
                && af != mapping.tauri_arch
            {
                continue;
            }

            let rev_opt =
                load_latest_channel_revision(state, comp, channel, mapping.target_key).await?;
            let (status, entry) = if let Some(rev) = rev_opt {
                let rel_opt = load_release_by_id(state, &rev.release_id).await?;
                let art_opt = load_artifact_by_id(state, &rev.artifact_id).await?;
                let is_revoked = rev.revoked_at.is_some()
                    || art_opt.as_ref().is_some_and(|a| a.status == "revoked");
                let is_expired = rev.expires_at <= now_str;
                let compat: Value = rel_opt
                    .as_ref()
                    .and_then(|r| serde_json::from_str(&r.compatibility_json).ok())
                    .unwrap_or_else(|| json!({}));
                let min_protocol = compat
                    .get("min_protocol")
                    .and_then(|v| v.as_str())
                    .unwrap_or("1.0");
                let min_counterpart = compat
                    .get("min_counterpart")
                    .and_then(|v| v.as_str())
                    .unwrap_or("0.1.0");
                let rollback_ver = compat
                    .get("rollback_to_version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("0.1.0");

                if is_revoked {
                    (
                        "revoked",
                        json!({
                            "component": comp,
                            "target_key": mapping.target_key,
                            "version": rel_opt.as_ref().map(|r| r.version.as_str()),
                            "build_number": rel_opt.as_ref().map(|r| r.build_number.as_str()),
                            "revision_seq": rev.revision_seq,
                            "channel": channel,
                            "platform_os": mapping.fade_platform_os,
                            "arch": mapping.arch,
                            "status": "revoked",
                            "revoke_reason": rev.revoke_reason,
                            "min_compatible_protocol": min_protocol,
                            "min_compatible_counterpart": min_counterpart,
                            "rollback_to_version": rollback_ver,
                            "signed_installer_available": false,
                            "download_url": Value::Null,
                            "depends_on_org_private_data": false,
                        }),
                    )
                } else if let (Some(rel), Some(art)) = (rel_opt, art_opt)
                    && !is_expired
                    && art.status == "published"
                {
                    (
                        "downloadable",
                        json!({
                            "component": comp,
                            "target_key": mapping.target_key,
                            "version": rel.version,
                            "build_number": rel.build_number,
                            "revision_seq": rev.revision_seq,
                            "channel": channel,
                            "platform_os": mapping.fade_platform_os,
                            "arch": mapping.arch,
                            "status": "downloadable",
                            "artifact_id": art.artifact_id,
                            "purpose": art.purpose,
                            "package_kind": art.package_kind,
                            "size_bytes": art.size_bytes,
                            "sha256": art.sha256,
                            "signature": art.signature,
                            "signing_key_id": art.signing_key_id,
                            "manifest_sha256": rev.manifest_sha256,
                            "expires_at": rev.expires_at,
                            "download_url": format!("/v1/releases/download/{}", art.artifact_id),
                            "min_compatible_protocol": min_protocol,
                            "min_compatible_counterpart": min_counterpart,
                            "rollback_to_version": rollback_ver,
                            "signed_installer_available": true,
                            "depends_on_org_private_data": false,
                        }),
                    )
                } else {
                    (
                        "indexed",
                        json!({
                            "component": comp,
                            "target_key": mapping.target_key,
                            "version": Value::Null,
                            "revision_seq": rev.revision_seq,
                            "channel": channel,
                            "platform_os": mapping.fade_platform_os,
                            "arch": mapping.arch,
                            "status": "indexed",
                            "min_compatible_protocol": min_protocol,
                            "min_compatible_counterpart": min_counterpart,
                            "rollback_to_version": rollback_ver,
                            "signed_installer_available": false,
                            "download_url": Value::Null,
                            "depends_on_org_private_data": false,
                        }),
                    )
                }
            } else {
                // No promoted revision yet: check if there is any candidate/verified artifact indexed for this slot
                let latest_indexed =
                    load_latest_indexed_artifact_for_slot(state, comp, mapping.os, mapping.arch)
                        .await?;
                let (indexed_ver, indexed_art_status) = match latest_indexed {
                    Some((ver, st)) => (Some(ver), Some(st)),
                    None => (None, None),
                };
                (
                    "indexed",
                    json!({
                        "component": comp,
                        "target_key": mapping.target_key,
                        "version": indexed_ver,
                        "artifact_status": indexed_art_status,
                        "revision_seq": 0,
                        "channel": channel,
                        "platform_os": mapping.fade_platform_os,
                        "arch": mapping.arch,
                        "status": "indexed",
                        "min_compatible_protocol": "1.0",
                        "min_compatible_counterpart": "0.1.0",
                        "rollback_to_version": "0.1.0",
                        "signed_installer_available": false,
                        "download_url": Value::Null,
                        "depends_on_org_private_data": false,
                    }),
                )
            };

            match status {
                "downloadable" => downloadable_count += 1,
                "revoked" => revoked_count += 1,
                _ => indexed_count += 1,
            }
            items.push(entry);
        }
    }

    Ok(json!({
        "ok": true,
        "mock_checkout_enabled": state.mock_checkout_enabled(),
        "channel": channel,
        "indexed_count": indexed_count,
        "downloadable_count": downloadable_count,
        "revoked_count": revoked_count,
        "total_targets": items.len(),
        "releases": items,
    }))
}

async fn load_latest_indexed_artifact_for_slot(
    state: &CloudState,
    component: &str,
    os: &str,
    arch: &str,
) -> Result<Option<(String, String)>, CloudError> {
    if let Some(pg) = &state.pg_store {
        sqlx::query_as::<_, (String, String)>(
            "SELECT r.version, a.status
             FROM software_artifacts a
             JOIN software_releases r ON r.release_id = a.release_id
             WHERE r.component = $1 AND a.os = $2 AND a.arch = $3
             ORDER BY a.created_at DESC
             LIMIT 1",
        )
        .bind(component)
        .bind(os)
        .bind(arch)
        .fetch_optional(pg.pool())
        .await
        .map_err(|e| CloudError::ServiceUnavailable(format!("查询收录版本失败: {e}")))
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT r.version, a.status
             FROM software_artifacts a
             JOIN software_releases r ON r.release_id = a.release_id
             WHERE r.component = ?1 AND a.os = ?2 AND a.arch = ?3
             ORDER BY a.created_at DESC
             LIMIT 1",
            params![component, os, arch],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|e| CloudError::ServiceUnavailable(format!("查询收录版本失败: {e}")))
    }
}

// ============================================================================
// Controlled Artifact Download Entry & RFC 9110 File Delivery (D04 / V17)
// ============================================================================

async fn check_artifact_downloadable(
    state: &CloudState,
    artifact_id: &str,
) -> Result<(ArtifactRow, ReleaseRow, String), CloudError> {
    let Some(artifact) = load_artifact_by_id(state, artifact_id).await? else {
        return Err(CloudError::NotFound(format!("制品 `{artifact_id}` 不存在")));
    };
    if artifact.status == "revoked" {
        return Err(CloudError::ReleaseRevoked(
            "该制品已被撤回，停止签发下载".to_string(),
        ));
    }
    if artifact.status != "published" {
        return Err(CloudError::NotFound(
            "该制品尚未正式发布，禁止公网下载".to_string(),
        ));
    }
    let Some(release) = load_release_by_id(state, &artifact.release_id).await? else {
        return Err(CloudError::ServiceUnavailable(
            "制品关联版本元数据缺失".to_string(),
        ));
    };

    // Determine channel & verify at least one referencing revision is active (or not all revoked)
    let (active_channel, any_revoked): (Option<String>, bool) = if let Some(pg) = &state.pg_store {
        let active_ch: Option<String> = sqlx::query_scalar(
            "SELECT channel FROM software_channel_revisions
             WHERE (artifact_id = $1 OR updater_artifact_id = $1) AND revoked_at IS NULL
             ORDER BY revision_seq DESC LIMIT 1",
        )
        .bind(&artifact.artifact_id)
        .fetch_optional(pg.pool())
        .await
        .map_err(|e| CloudError::ServiceUnavailable(format!("检查制品发布修订失败: {e}")))?;
        let revoked: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM software_channel_revisions
                WHERE (artifact_id = $1 OR updater_artifact_id = $1) AND revoked_at IS NOT NULL
             )",
        )
        .bind(&artifact.artifact_id)
        .fetch_one(pg.pool())
        .await
        .map_err(|e| CloudError::ServiceUnavailable(format!("检查制品撤回状态失败: {e}")))?;
        (active_ch, revoked)
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let active_ch: Option<String> = conn
            .query_row(
                "SELECT channel FROM software_channel_revisions
                 WHERE (artifact_id = ?1 OR updater_artifact_id = ?1) AND revoked_at IS NULL
                 ORDER BY revision_seq DESC LIMIT 1",
                params![artifact.artifact_id],
                |r| r.get(0),
            )
            .optional()?;
        let revoked: bool = conn
            .query_row(
                "SELECT 1 FROM software_channel_revisions
                 WHERE (artifact_id = ?1 OR updater_artifact_id = ?1) AND revoked_at IS NOT NULL
                 LIMIT 1",
                params![artifact.artifact_id],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        (active_ch, revoked)
    };

    if active_channel.is_none() && any_revoked {
        return Err(CloudError::ReleaseRevoked(
            "该制品所属渠道修订已撤回，停止签发下载".to_string(),
        ));
    }

    Ok((
        artifact,
        release,
        active_channel.unwrap_or_else(|| DEFAULT_CHANNEL.to_string()),
    ))
}

#[derive(Debug, Default, Clone, Copy)]
struct StatsDelta {
    download_requests: i64,
    delivery_started: i64,
    delivery_completed_estimated: i64,
    delivery_errors: i64,
    delivery_unknown: i64,
    optin_verified: i64,
    optin_installed: i64,
    optin_first_launch: i64,
    optin_upgraded: i64,
}

#[allow(clippy::too_many_arguments)]
fn apply_stats_delta_sqlite(
    tx: &rusqlite::Transaction<'_>,
    day_utc: &str,
    component: &str,
    version: &str,
    platform: &str,
    channel: &str,
    purpose: &str,
    source: &str,
    d: StatsDelta,
) -> Result<(), CloudError> {
    tx.execute(
        "INSERT INTO daily_distribution_stats (
            day_utc, component, version, platform, channel, purpose, source,
            download_requests, delivery_started, delivery_completed_estimated,
            delivery_errors, delivery_unknown,
            optin_verified, optin_installed, optin_first_launch, optin_upgraded,
            telemetry_schema_version
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11, ?12,
            ?13, ?14, ?15, ?16, ?17
         )
         ON CONFLICT (day_utc, component, version, platform, channel, purpose, source)
         DO UPDATE SET
            download_requests = download_requests + excluded.download_requests,
            delivery_started = delivery_started + excluded.delivery_started,
            delivery_completed_estimated = delivery_completed_estimated + excluded.delivery_completed_estimated,
            delivery_errors = delivery_errors + excluded.delivery_errors,
            delivery_unknown = delivery_unknown + excluded.delivery_unknown,
            optin_verified = optin_verified + excluded.optin_verified,
            optin_installed = optin_installed + excluded.optin_installed,
            optin_first_launch = optin_first_launch + excluded.optin_first_launch,
            optin_upgraded = optin_upgraded + excluded.optin_upgraded",
        params![
            day_utc,
            component,
            version,
            platform,
            channel,
            purpose,
            source,
            d.download_requests,
            d.delivery_started,
            d.delivery_completed_estimated,
            d.delivery_errors,
            d.delivery_unknown,
            d.optin_verified,
            d.optin_installed,
            d.optin_first_launch,
            d.optin_upgraded,
            TELEMETRY_SCHEMA_VERSION,
        ],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn apply_stats_delta_pg(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    day_utc: &str,
    component: &str,
    version: &str,
    platform: &str,
    channel: &str,
    purpose: &str,
    source: &str,
    d: StatsDelta,
) -> Result<(), CloudError> {
    sqlx::query(
        "INSERT INTO daily_distribution_stats (
            day_utc, component, version, platform, channel, purpose, source,
            download_requests, delivery_started, delivery_completed_estimated,
            delivery_errors, delivery_unknown,
            optin_verified, optin_installed, optin_first_launch, optin_upgraded,
            telemetry_schema_version
         ) VALUES (
            $1, $2, $3, $4, $5, $6, $7,
            $8, $9, $10, $11, $12,
            $13, $14, $15, $16, $17
         )
         ON CONFLICT (day_utc, component, version, platform, channel, purpose, source)
         DO UPDATE SET
            download_requests = daily_distribution_stats.download_requests + EXCLUDED.download_requests,
            delivery_started = daily_distribution_stats.delivery_started + EXCLUDED.delivery_started,
            delivery_completed_estimated = daily_distribution_stats.delivery_completed_estimated + EXCLUDED.delivery_completed_estimated,
            delivery_errors = daily_distribution_stats.delivery_errors + EXCLUDED.delivery_errors,
            delivery_unknown = daily_distribution_stats.delivery_unknown + EXCLUDED.delivery_unknown,
            optin_verified = daily_distribution_stats.optin_verified + EXCLUDED.optin_verified,
            optin_installed = daily_distribution_stats.optin_installed + EXCLUDED.optin_installed,
            optin_first_launch = daily_distribution_stats.optin_first_launch + EXCLUDED.optin_first_launch,
            optin_upgraded = daily_distribution_stats.optin_upgraded + EXCLUDED.optin_upgraded",
    )
    .bind(day_utc)
    .bind(component)
    .bind(version)
    .bind(platform)
    .bind(channel)
    .bind(purpose)
    .bind(source)
    .bind(d.download_requests)
    .bind(d.delivery_started)
    .bind(d.delivery_completed_estimated)
    .bind(d.delivery_errors)
    .bind(d.delivery_unknown)
    .bind(d.optin_verified)
    .bind(d.optin_installed)
    .bind(d.optin_first_launch)
    .bind(d.optin_upgraded)
    .bind(TELEMETRY_SCHEMA_VERSION)
    .execute(&mut **tx)
    .await
    .map_err(|e| CloudError::Internal(format!("更新分发日统计失败: {e}")))?;
    Ok(())
}

/// `GET /v1/releases/download/{artifact_id}`
/// Checks artifact is `published` and non-revoked, mints a short-lived random `session_id`
/// (never embedded in binary!), increments ONLY `download_requests`, and returns `302`
/// (`Cache-Control: no-store`) to `/v1/releases/files/{artifact_id}/{filename}?sid={session_id}&source={source}`.
pub async fn download_redirect(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(artifact_id): AxumPath<String>,
    Query(q): Query<DownloadQuery>,
) -> Result<Response, CloudError> {
    let source = validate_source(q.source.as_deref(), "portal")?;
    let (artifact, release, channel) = check_artifact_downloadable(&state, &artifact_id).await?;
    let mapping = resolve_target_by_os_arch(&artifact.os, &artifact.arch)?;

    let session_id = format!("dl_{}", Uuid::new_v4().simple());
    let day_utc = Utc::now().format("%Y-%m-%d").to_string();

    // Telemetry failure must never block downloading an approved public artifact!
    if !is_prefetch_or_bot(&headers) {
        let delta = StatsDelta {
            download_requests: 1,
            ..Default::default()
        };
        if let Some(pg) = &state.pg_store {
            if let Ok(mut tx) = pg_begin_tx(pg).await {
                let _ = apply_stats_delta_pg(
                    &mut tx,
                    &day_utc,
                    &release.component,
                    &release.version,
                    mapping.target_key,
                    &channel,
                    &artifact.purpose,
                    &source,
                    delta,
                )
                .await;
                let _ = tx.commit().await;
            }
        } else if let Ok(mut conn) = state.db.conn.lock()
            && let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate)
        {
            let _ = apply_stats_delta_sqlite(
                &tx,
                &day_utc,
                &release.component,
                &release.version,
                mapping.target_key,
                &channel,
                &artifact.purpose,
                &source,
                delta,
            );
            let _ = tx.commit();
        }
    }

    let location = format!(
        "/v1/releases/files/{}/{}?sid={}&source={}",
        artifact.artifact_id, artifact.filename, session_id, source
    );
    let mut resp = StatusCode::FOUND.into_response();
    resp.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(&location)
            .map_err(|_| CloudError::Internal("生成跳转地址失败".to_string()))?,
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    if let Ok(hv) = HeaderValue::from_str(&session_id) {
        resp.headers_mut().insert("x-download-session-id", hv);
    }
    Ok(resp)
}

/// `GET` / `HEAD /v1/releases/files/{artifact_id}/{filename}`
/// Strictly resolves object via DB `artifact_id` mapping (zero path traversal or arbitrary keys!),
/// supports LocalDisk + S3/MinIO, implements RFC 9110 `206` / `416` / `If-Range` / `304`,
/// and excludes `HEAD`, `304`, and prefetch/bot requests from delivery telemetry!
pub async fn serve_release_file(
    State(state): State<CloudState>,
    method: Method,
    headers: HeaderMap,
    AxumPath((artifact_id, filename)): AxumPath<(String, String)>,
    Query(q): Query<ServeFileQuery>,
) -> Result<Response, CloudError> {
    let safe_name = validate_safe_filename(&filename)?;
    let (artifact, release, channel) = check_artifact_downloadable(&state, &artifact_id).await?;
    if safe_name != artifact.filename {
        return Err(CloudError::NotFound(
            "请求文件名与发布清单映射不匹配".to_string(),
        ));
    }

    let total_u64 = artifact.size_bytes.max(0) as u64;
    let strong_etag = format!("\"{}\"", artifact.sha256);
    let content_disp = format!("attachment; filename=\"{}\"", artifact.filename);
    let is_head = method == Method::HEAD;

    // Verify backing object size matches DB metadata (fail closed if missing or truncated)
    let actual_size = stat_object_size(&state.object_store, &artifact.object_key).await?;
    if actual_size != total_u64 {
        return Err(CloudError::ServiceUnavailable(
            "对象存储文件长度与发布元数据不符，已拒绝交付".to_string(),
        ));
    }

    let set_common_headers = |h: &mut HeaderMap| {
        if let Ok(v) = HeaderValue::from_str(&strong_etag) {
            h.insert(header::ETAG, v);
        }
        h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=31536000, immutable"),
        );
        if let Ok(v) = HeaderValue::from_str(&artifact.content_type) {
            h.insert(header::CONTENT_TYPE, v);
        }
        if let Ok(v) = HeaderValue::from_str(&content_disp) {
            h.insert(header::CONTENT_DISPOSITION, v);
        }
        if let Ok(v) = HeaderValue::from_str(&artifact.sha256) {
            h.insert("x-content-sha256", v);
        }
    };

    // Conditional If-None-Match -> 304 Not Modified (STRICTLY excluded from delivery counting!)
    if let Some(inm) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        && etag_matches_if_none_match(inm, &strong_etag)
    {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        set_common_headers(resp.headers_mut());
        return Ok(resp);
    }

    // HEAD -> 200 OK with full headers & empty body (STRICTLY excluded from delivery counting!)
    if is_head {
        let mut resp = StatusCode::OK.into_response();
        set_common_headers(resp.headers_mut());
        if let Ok(v) = HeaderValue::from_str(&total_u64.to_string()) {
            resp.headers_mut().insert(header::CONTENT_LENGTH, v);
        }
        return Ok(resp);
    }

    // Determine effective Range honoring RFC 9110 If-Range strong comparison
    let effective_range: Option<ParsedRange> = if let Some(range_hdr) = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
    {
        let if_range_allows = match headers
            .get(header::IF_RANGE)
            .and_then(|v| v.to_str().ok())
        {
            Some(ir) => if_range_matches_strong_etag(ir, &strong_etag),
            None => true,
        };
        if if_range_allows {
            Some(parse_single_byte_range(range_hdr, total_u64))
        } else {
            // If-Range mismatch -> ignore Range and serve full 200 OK!
            None
        }
    } else {
        None
    };

    let (status, range_opt) = match effective_range {
        None => (StatusCode::OK, None),
        Some(ParsedRange::Single(start, end)) => (StatusCode::PARTIAL_CONTENT, Some((start, end))),
        Some(ParsedRange::Malformed) => {
            return Err(CloudError::BadRequest(
                "Range 请求头格式非法或包含不支持的多区间".to_string(),
            ));
        }
        Some(ParsedRange::Unsatisfiable) => {
            let mut resp = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            set_common_headers(resp.headers_mut());
            if let Ok(v) = HeaderValue::from_str(&format!("bytes */{total_u64}")) {
                resp.headers_mut().insert(header::CONTENT_RANGE, v);
            }
            resp.headers_mut()
                .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
            return Ok(resp);
        }
    };

    let (body_bytes, verified_total) =
        read_object_range(&state.object_store, &artifact.object_key, range_opt).await?;
    if verified_total != total_u64 {
        return Err(CloudError::ServiceUnavailable(
            "对象实际字节数在交付期间发生变化".to_string(),
        ));
    }

    // Direct server-side delivery telemetry hook (excludes HEAD, 304, prefetch, and bots; never fails download!)
    if !is_prefetch_or_bot(&headers) && total_u64 > 0 {
        let (r_start, r_end) = match range_opt {
            Some((s, e)) => (s as i64, e as i64),
            None => (0i64, (total_u64 - 1) as i64),
        };
        let (session_id, source) = match q.sid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(sid) => (
                sid.to_string(),
                validate_source(q.source.as_deref(), "portal")
                    .unwrap_or_else(|_| "portal".to_string()),
            ),
            None => (
                format!("direct_{}", Uuid::new_v4().simple()),
                validate_source(q.source.as_deref(), "mirror")
                    .unwrap_or_else(|_| "mirror".to_string()),
            ),
        };
        let now = Utc::now();
        let event_id = format!("srv_{}", Uuid::new_v4().simple());
        let _ = ingest_delivery_event_core(
            &state,
            &artifact,
            &release,
            &channel,
            DeliveryEventCore {
                event_id,
                session_id,
                entity_etag: strong_etag.clone(),
                source,
                status_code: status.as_u16() as i32,
                range_start: r_start,
                range_end: r_end,
                total_bytes: total_u64 as i64,
                observed_at: now.to_rfc3339(),
                day_utc: now.format("%Y-%m-%d").to_string(),
            },
        )
        .await;
    }

    let body_len = body_bytes.len();
    let mut resp = Response::builder()
        .status(status)
        .body(Body::from(body_bytes))
        .map_err(|e| CloudError::Internal(format!("构造文件下载响应失败: {e}")))?;
    set_common_headers(resp.headers_mut());
    if let Ok(v) = HeaderValue::from_str(&body_len.to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, v);
    }
    if let Some((start, end)) = range_opt
        && let Ok(v) = HeaderValue::from_str(&format!("bytes {start}-{end}/{total_u64}"))
    {
        resp.headers_mut().insert(header::CONTENT_RANGE, v);
    }
    Ok(resp)
}

// ============================================================================
// Delivery Telemetry Interval-Merge Ingestion (D04 / V17)
// ============================================================================

struct DeliveryEventCore {
    event_id: String,
    session_id: String,
    entity_etag: String,
    source: String,
    status_code: i32,
    range_start: i64,
    range_end: i64,
    total_bytes: i64,
    observed_at: String,
    day_utc: String,
}

#[derive(Debug, Serialize)]
struct DeliveryEventOutcome {
    idempotent_duplicate: bool,
    classification: &'static str,
    started_now: bool,
    completed_now: bool,
    covered_bytes: i64,
    total_bytes: i64,
    merged_ranges: Vec<[i64; 2]>,
}

async fn ingest_delivery_event_core(
    state: &CloudState,
    artifact: &ArtifactRow,
    release: &ReleaseRow,
    channel: &str,
    ev: DeliveryEventCore,
) -> Result<DeliveryEventOutcome, CloudError> {
    let mapping = resolve_target_by_os_arch(&artifact.os, &artifact.arch)?;
    let is_error = ev.status_code >= 400;
    let is_valid_range = !is_error
        && (ev.status_code == 200 || ev.status_code == 206)
        && ev.total_bytes > 0
        && ev.range_start >= 0
        && ev.range_end >= ev.range_start
        && ev.range_end < ev.total_bytes;

    if let Some(pg) = &state.pg_store {
        let mut tx = pg_begin_tx(pg).await?;
        let lock_key = format!("dl:{}:{}:{}", ev.session_id, artifact.artifact_id, ev.entity_etag);
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 2028))")
            .bind(&lock_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| CloudError::Internal(format!("获取交付统计锁失败: {e}")))?;

        let inserted = sqlx::query(
            "INSERT INTO download_delivery_events (
                event_id, session_id, artifact_id, entity_etag, source, status_code,
                range_start, range_end, total_bytes, observed_at, day_utc
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             ON CONFLICT (event_id) DO NOTHING",
        )
        .bind(&ev.event_id)
        .bind(&ev.session_id)
        .bind(&artifact.artifact_id)
        .bind(&ev.entity_etag)
        .bind(&ev.source)
        .bind(ev.status_code)
        .bind(ev.range_start)
        .bind(ev.range_end)
        .bind(ev.total_bytes)
        .bind(&ev.observed_at)
        .bind(&ev.day_utc)
        .execute(&mut *tx)
        .await
        .map_err(|e| CloudError::Internal(format!("写入交付事件失败: {e}")))?
        .rows_affected();

        if inserted == 0 {
            tx.commit()
                .await
                .map_err(|e| CloudError::Internal(format!("提交幂等交付事务失败: {e}")))?;
            return Ok(DeliveryEventOutcome {
                idempotent_duplicate: true,
                classification: "duplicate",
                started_now: false,
                completed_now: false,
                covered_bytes: 0,
                total_bytes: ev.total_bytes,
                merged_ranges: Vec::new(),
            });
        }

        if is_error {
            apply_stats_delta_pg(
                &mut tx,
                &ev.day_utc,
                &release.component,
                &release.version,
                mapping.target_key,
                channel,
                &artifact.purpose,
                &ev.source,
                StatsDelta {
                    delivery_errors: 1,
                    ..Default::default()
                },
            )
            .await?;
            tx.commit()
                .await
                .map_err(|e| CloudError::Internal(format!("提交错误交付统计事务失败: {e}")))?;
            return Ok(DeliveryEventOutcome {
                idempotent_duplicate: false,
                classification: "error",
                started_now: false,
                completed_now: false,
                covered_bytes: 0,
                total_bytes: ev.total_bytes,
                merged_ranges: Vec::new(),
            });
        }

        if !is_valid_range {
            apply_stats_delta_pg(
                &mut tx,
                &ev.day_utc,
                &release.component,
                &release.version,
                mapping.target_key,
                channel,
                &artifact.purpose,
                &ev.source,
                StatsDelta {
                    delivery_unknown: 1,
                    ..Default::default()
                },
            )
            .await?;
            tx.commit()
                .await
                .map_err(|e| CloudError::Internal(format!("提交未知交付统计事务失败: {e}")))?;
            return Ok(DeliveryEventOutcome {
                idempotent_duplicate: false,
                classification: "unknown",
                started_now: false,
                completed_now: false,
                covered_bytes: 0,
                total_bytes: ev.total_bytes,
                merged_ranges: Vec::new(),
            });
        }

        let existing: Option<(String, Option<String>)> =
            sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT ranges_json, completed_at
             FROM download_delivery_sessions
             WHERE session_id = $1 AND artifact_id = $2 AND entity_etag = $3",
        )
        .bind(&ev.session_id)
        .bind(&artifact.artifact_id)
        .bind(&ev.entity_etag)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| CloudError::Internal(format!("读取交付会话区间失败: {e}")))?;

        let (started_now, prev_ranges, was_completed) = match existing {
            None => (true, Vec::<[i64; 2]>::new(), false),
            Some((r_json, comp_at)) => {
                let parsed: Vec<[i64; 2]> = serde_json::from_str(&r_json).unwrap_or_default();
                (false, parsed, comp_at.is_some())
            }
        };

        let merged = merge_byte_intervals(&prev_ranges, [ev.range_start, ev.range_end]);
        let covered = intervals_covered_bytes(&merged);
        let now_complete = intervals_cover_full_object(&merged, ev.total_bytes);
        let completed_now = !was_completed && now_complete;
        let ranges_json = serde_json::to_string(&merged)?;

        if started_now {
            let (comp_at, comp_day) = if completed_now {
                (Some(ev.observed_at.as_str()), Some(ev.day_utc.as_str()))
            } else {
                (None, None)
            };
            sqlx::query(
                "INSERT INTO download_delivery_sessions (
                    session_id, artifact_id, entity_etag, total_bytes, ranges_json,
                    started_at, completed_at, completed_day_utc
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(&ev.session_id)
            .bind(&artifact.artifact_id)
            .bind(&ev.entity_etag)
            .bind(ev.total_bytes)
            .bind(&ranges_json)
            .bind(&ev.observed_at)
            .bind(comp_at)
            .bind(comp_day)
            .execute(&mut *tx)
            .await
            .map_err(|e| CloudError::Internal(format!("写入交付会话失败: {e}")))?;
        } else if completed_now {
            sqlx::query(
                "UPDATE download_delivery_sessions
                 SET ranges_json = $4, completed_at = $5, completed_day_utc = $6
                 WHERE session_id = $1 AND artifact_id = $2 AND entity_etag = $3",
            )
            .bind(&ev.session_id)
            .bind(&artifact.artifact_id)
            .bind(&ev.entity_etag)
            .bind(&ranges_json)
            .bind(&ev.observed_at)
            .bind(&ev.day_utc)
            .execute(&mut *tx)
            .await
            .map_err(|e| CloudError::Internal(format!("更新交付完成会话失败: {e}")))?;
        } else {
            sqlx::query(
                "UPDATE download_delivery_sessions
                 SET ranges_json = $4
                 WHERE session_id = $1 AND artifact_id = $2 AND entity_etag = $3",
            )
            .bind(&ev.session_id)
            .bind(&artifact.artifact_id)
            .bind(&ev.entity_etag)
            .bind(&ranges_json)
            .execute(&mut *tx)
            .await
            .map_err(|e| CloudError::Internal(format!("更新交付会话区间失败: {e}")))?;
        }

        if started_now || completed_now {
            apply_stats_delta_pg(
                &mut tx,
                &ev.day_utc,
                &release.component,
                &release.version,
                mapping.target_key,
                channel,
                &artifact.purpose,
                &ev.source,
                StatsDelta {
                    delivery_started: i64::from(started_now),
                    delivery_completed_estimated: i64::from(completed_now),
                    ..Default::default()
                },
            )
            .await?;
        }
        tx.commit()
            .await
            .map_err(|e| CloudError::Internal(format!("提交交付区间合并事务失败: {e}")))?;

        Ok(DeliveryEventOutcome {
            idempotent_duplicate: false,
            classification: if now_complete { "completed" } else { "partial" },
            started_now,
            completed_now,
            covered_bytes: covered,
            total_bytes: ev.total_bytes,
            merged_ranges: merged,
        })
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inserted = tx.execute(
            "INSERT INTO download_delivery_events (
                event_id, session_id, artifact_id, entity_etag, source, status_code,
                range_start, range_end, total_bytes, observed_at, day_utc
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT (event_id) DO NOTHING",
            params![
                ev.event_id,
                ev.session_id,
                artifact.artifact_id,
                ev.entity_etag,
                ev.source,
                ev.status_code,
                ev.range_start,
                ev.range_end,
                ev.total_bytes,
                ev.observed_at,
                ev.day_utc,
            ],
        )?;

        if inserted == 0 {
            tx.commit()?;
            return Ok(DeliveryEventOutcome {
                idempotent_duplicate: true,
                classification: "duplicate",
                started_now: false,
                completed_now: false,
                covered_bytes: 0,
                total_bytes: ev.total_bytes,
                merged_ranges: Vec::new(),
            });
        }

        if is_error {
            apply_stats_delta_sqlite(
                &tx,
                &ev.day_utc,
                &release.component,
                &release.version,
                mapping.target_key,
                channel,
                &artifact.purpose,
                &ev.source,
                StatsDelta {
                    delivery_errors: 1,
                    ..Default::default()
                },
            )?;
            tx.commit()?;
            return Ok(DeliveryEventOutcome {
                idempotent_duplicate: false,
                classification: "error",
                started_now: false,
                completed_now: false,
                covered_bytes: 0,
                total_bytes: ev.total_bytes,
                merged_ranges: Vec::new(),
            });
        }

        if !is_valid_range {
            apply_stats_delta_sqlite(
                &tx,
                &ev.day_utc,
                &release.component,
                &release.version,
                mapping.target_key,
                channel,
                &artifact.purpose,
                &ev.source,
                StatsDelta {
                    delivery_unknown: 1,
                    ..Default::default()
                },
            )?;
            tx.commit()?;
            return Ok(DeliveryEventOutcome {
                idempotent_duplicate: false,
                classification: "unknown",
                started_now: false,
                completed_now: false,
                covered_bytes: 0,
                total_bytes: ev.total_bytes,
                merged_ranges: Vec::new(),
            });
        }

        let existing: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT ranges_json, completed_at
                 FROM download_delivery_sessions
                 WHERE session_id = ?1 AND artifact_id = ?2 AND entity_etag = ?3",
                params![ev.session_id, artifact.artifact_id, ev.entity_etag],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
            )
            .optional()?;

        let (started_now, prev_ranges, was_completed) = match existing {
            None => (true, Vec::<[i64; 2]>::new(), false),
            Some((r_json, comp_at)) => {
                let parsed: Vec<[i64; 2]> = serde_json::from_str(&r_json).unwrap_or_default();
                (false, parsed, comp_at.is_some())
            }
        };

        let merged = merge_byte_intervals(&prev_ranges, [ev.range_start, ev.range_end]);
        let covered = intervals_covered_bytes(&merged);
        let now_complete = intervals_cover_full_object(&merged, ev.total_bytes);
        let completed_now = !was_completed && now_complete;
        let ranges_json = serde_json::to_string(&merged)?;

        if started_now {
            let (comp_at, comp_day) = if completed_now {
                (Some(ev.observed_at.as_str()), Some(ev.day_utc.as_str()))
            } else {
                (None, None)
            };
            tx.execute(
                "INSERT INTO download_delivery_sessions (
                    session_id, artifact_id, entity_etag, total_bytes, ranges_json,
                    started_at, completed_at, completed_day_utc
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    ev.session_id,
                    artifact.artifact_id,
                    ev.entity_etag,
                    ev.total_bytes,
                    ranges_json,
                    ev.observed_at,
                    comp_at,
                    comp_day,
                ],
            )?;
        } else if completed_now {
            tx.execute(
                "UPDATE download_delivery_sessions
                 SET ranges_json = ?4, completed_at = ?5, completed_day_utc = ?6
                 WHERE session_id = ?1 AND artifact_id = ?2 AND entity_etag = ?3",
                params![
                    ev.session_id,
                    artifact.artifact_id,
                    ev.entity_etag,
                    ranges_json,
                    ev.observed_at,
                    ev.day_utc,
                ],
            )?;
        } else {
            tx.execute(
                "UPDATE download_delivery_sessions
                 SET ranges_json = ?4
                 WHERE session_id = ?1 AND artifact_id = ?2 AND entity_etag = ?3",
                params![
                    ev.session_id,
                    artifact.artifact_id,
                    ev.entity_etag,
                    ranges_json,
                ],
            )?;
        }

        if started_now || completed_now {
            apply_stats_delta_sqlite(
                &tx,
                &ev.day_utc,
                &release.component,
                &release.version,
                mapping.target_key,
                channel,
                &artifact.purpose,
                &ev.source,
                StatsDelta {
                    delivery_started: i64::from(started_now),
                    delivery_completed_estimated: i64::from(completed_now),
                    ..Default::default()
                },
            )?;
        }
        tx.commit()?;

        Ok(DeliveryEventOutcome {
            idempotent_duplicate: false,
            classification: if now_complete { "completed" } else { "partial" },
            started_now,
            completed_now,
            covered_bytes: covered,
            total_bytes: ev.total_bytes,
            merged_ranges: merged,
        })
    }
}

/// `POST /v1/releases/telemetry/delivery-events` & `POST /v1/releases/telemetry/delivery`
/// Idempotent on `event_id`; atomically merges byte-range intervals per `(session_id, artifact_id, entity_etag)`.
pub async fn post_delivery_event(
    State(state): State<CloudState>,
    Json(req): Json<DeliveryEventReq>,
) -> Result<impl IntoResponse, CloudError> {
    let event_id = req.event_id.trim();
    let entity_etag = req.entity_etag.trim();
    if event_id.is_empty() || entity_etag.is_empty() {
        return Err(CloudError::BadRequest(
            "event_id 和 entity_etag 不能为空".to_string(),
        ));
    }
    let session_id_owned = req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("direct_{event_id}"));
    let session_id = session_id_owned.as_str();

    // Exclude HEAD, 304, prefetch, and bots strictly before counting!
    let is_head = req
        .method
        .as_deref()
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("HEAD"));
    if is_head || req.status_code == 304 || req.is_prefetch || req.is_bot {
        return Ok(Json(json!({
            "ok": true,
            "counted": false,
            "classification": "excluded",
            "idempotent_duplicate": false,
            "completed_now": false
        })));
    }

    let Some(artifact) = load_artifact_by_id(&state, req.artifact_id.trim()).await? else {
        return Err(CloudError::NotFound(format!(
            "制品 `{}` 不存在",
            req.artifact_id
        )));
    };
    let Some(release) = load_release_by_id(&state, &artifact.release_id).await? else {
        return Err(CloudError::NotFound("关联版本不存在".to_string()));
    };

    let source = validate_source(req.source.as_deref(), "portal")?;
    let now = Utc::now();
    let observed_at = req
        .observed_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| now.to_rfc3339());
    let day_utc = if let Some(d) = req.day_utc.as_deref().map(str::trim).filter(|s| !s.is_empty())
    {
        NaiveDate::parse_from_str(d, "%Y-%m-%d")
            .map_err(|_| CloudError::BadRequest("day_utc 必须为 YYYY-MM-DD 格式".to_string()))?;
        d.to_string()
    } else {
        DateTime::parse_from_rfc3339(&observed_at)
            .map(|dt| dt.with_timezone(&Utc).format("%Y-%m-%d").to_string())
            .unwrap_or_else(|_| now.format("%Y-%m-%d").to_string())
    };

    let channel: String = if let Some(pg) = &state.pg_store {
        sqlx::query_scalar(
            "SELECT channel FROM software_channel_revisions
             WHERE artifact_id = $1 OR updater_artifact_id = $1
             ORDER BY revision_seq DESC LIMIT 1",
        )
        .bind(&artifact.artifact_id)
        .fetch_optional(pg.pool())
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| DEFAULT_CHANNEL.to_string())
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT channel FROM software_channel_revisions
             WHERE artifact_id = ?1 OR updater_artifact_id = ?1
             ORDER BY revision_seq DESC LIMIT 1",
            params![artifact.artifact_id],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten()
        .unwrap_or_else(|| DEFAULT_CHANNEL.to_string())
    };

    let total_bytes = if req.total_bytes > 0 {
        req.total_bytes
    } else {
        artifact.size_bytes
    };

    let outcome = ingest_delivery_event_core(
        &state,
        &artifact,
        &release,
        &channel,
        DeliveryEventCore {
            event_id: event_id.to_string(),
            session_id: session_id.to_string(),
            entity_etag: entity_etag.to_string(),
            source,
            status_code: req.status_code,
            range_start: req.range_start,
            range_end: req.range_end,
            total_bytes,
            observed_at,
            day_utc,
        },
    )
    .await?;

    Ok(Json(json!({
        "ok": true,
        "counted": !outcome.idempotent_duplicate,
        "idempotent_duplicate": outcome.idempotent_duplicate,
        "classification": outcome.classification,
        "started_now": outcome.started_now,
        "completed_now": outcome.completed_now,
        "covered_bytes": outcome.covered_bytes,
        "total_bytes": outcome.total_bytes,
        "merged_ranges": outcome.merged_ranges,
    })))
}

// ============================================================================
// Privacy-First Opt-In Personal Telemetry (D04 / V18)
// ============================================================================

const FORBIDDEN_PRIVACY_FIELDS: &[&str] = &[
    "user_id",
    "account_id",
    "org_id",
    "org_instance_id",
    "device_id",
    "fingerprint",
    "ip",
    "client_ip",
    "remote_ip",
    "project_id",
    "hostname",
    "path",
    "email",
    "user_email",
    "machine_id",
    "mac_address",
    "session_id",
];

const ALLOWED_PERSONAL_TELEMETRY_FIELDS: &[&str] = &[
    "event_id",
    "event_type",
    "component",
    "version",
    "platform",
    "day_utc",
];

fn find_forbidden_privacy_field(val: &Value) -> Option<String> {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let lower = k.trim().to_ascii_lowercase();
                if FORBIDDEN_PRIVACY_FIELDS.contains(&lower.as_str()) {
                    return Some(k.clone());
                }
                if let Some(nested) = find_forbidden_privacy_field(v) {
                    return Some(nested);
                }
            }
            None
        }
        Value::Array(arr) => {
            for item in arr {
                if let Some(nested) = find_forbidden_privacy_field(item) {
                    return Some(nested);
                }
            }
            None
        }
        _ => None,
    }
}

/// `POST /v1/releases/telemetry/personal-event`
/// Accepts ONLY `{ event_id, event_type ("verified"|"installed"|"first_launch"|"upgraded"),
/// component ("desktop_client"), version, platform, day_utc }`.
/// Strictly rejects any forbidden privacy field (`user_id`, `account_id`, `org_id`, `device_id`,
/// `fingerprint`, `ip`, `project_id`, `hostname`, `path`, etc.) with `400 PRIVACY_FIELD_FORBIDDEN`.
/// Deduplicated by `event_id`; `upgraded` NEVER increments `optin_installed` or `optin_first_launch`.
pub async fn post_personal_telemetry_event(
    State(state): State<CloudState>,
    Json(raw): Json<Value>,
) -> Result<impl IntoResponse, CloudError> {
    let Some(map) = raw.as_object() else {
        return Err(CloudError::BadRequest("请求体必须是 JSON 对象".to_string()));
    };

    if let Some(bad_key) = find_forbidden_privacy_field(&raw) {
        return Err(CloudError::PrivacyFieldForbidden(format!(
            "遥测载荷禁止包含隐私或关联字段 `{bad_key}`"
        )));
    }

    for key in map.keys() {
        if !ALLOWED_PERSONAL_TELEMETRY_FIELDS.contains(&key.as_str()) {
            return Err(CloudError::PrivacyFieldForbidden(format!(
                "遥测载荷包含未在白名单内的字段 `{key}`，已拒绝上报"
            )));
        }
    }

    let get_str = |k: &str| -> Result<String, CloudError> {
        let s = map
            .get(k)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if s.is_empty() {
            return Err(CloudError::BadRequest(format!("缺少必填字段 `{k}`")));
        }
        Ok(s.to_string())
    };

    let event_id = get_str("event_id")?;
    if event_id.len() > 128 {
        return Err(CloudError::BadRequest("event_id 过长".to_string()));
    }
    let event_type = get_str("event_type")?;
    let delta = match event_type.as_str() {
        "verified" => StatsDelta {
            optin_verified: 1,
            ..Default::default()
        },
        "installed" => StatsDelta {
            optin_installed: 1,
            ..Default::default()
        },
        "first_launch" => StatsDelta {
            optin_first_launch: 1,
            ..Default::default()
        },
        "upgraded" => StatsDelta {
            // Strictly NEVER increments optin_installed or optin_first_launch!
            optin_upgraded: 1,
            ..Default::default()
        },
        other => {
            return Err(CloudError::BadRequest(format!(
                "不支持的个人遥测事件类型 `{other}`（仅允许 verified / installed / first_launch / upgraded）"
            )));
        }
    };

    let component = get_str("component")?;
    if component != "desktop_client" {
        return Err(CloudError::PrivacyFieldForbidden(
            "组织后台无安装遥测回调，个人自愿统计仅适用于 desktop_client".to_string(),
        ));
    }

    let version = get_str("version")?;
    let _ = parse_semver(&version)?;
    let platform_raw = get_str("platform")?;
    let mapping = resolve_target_by_portal_id(&platform_raw)?;
    let day_utc = get_str("day_utc")?;
    if day_utc.len() != 10 || NaiveDate::parse_from_str(&day_utc, "%Y-%m-%d").is_err() {
        return Err(CloudError::BadRequest(
            "day_utc 必须为 YYYY-MM-DD 日粒度格式（禁止上传精确时间戳）".to_string(),
        ));
    }

    let now_str = Utc::now().to_rfc3339();
    let inserted: u64 = if let Some(pg) = &state.pg_store {
        let mut tx = pg_begin_tx(pg).await?;
        let n = sqlx::query(
            "INSERT INTO optin_install_events (
                event_id, event_type, component, version, platform, day_utc, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (event_id) DO NOTHING",
        )
        .bind(&event_id)
        .bind(&event_type)
        .bind(&component)
        .bind(&version)
        .bind(mapping.target_key)
        .bind(&day_utc)
        .bind(&now_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| CloudError::Internal(format!("写入个人遥测事件失败: {e}")))?
        .rows_affected();
        if n > 0 {
            apply_stats_delta_pg(
                &mut tx,
                &day_utc,
                &component,
                &version,
                mapping.target_key,
                "optin",
                "personal_telemetry",
                "optin_personal",
                delta,
            )
            .await?;
        }
        tx.commit()
            .await
            .map_err(|e| CloudError::Internal(format!("提交个人遥测事务失败: {e}")))?;
        n
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute(
            "INSERT INTO optin_install_events (
                event_id, event_type, component, version, platform, day_utc, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (event_id) DO NOTHING",
            params![
                event_id,
                event_type,
                component,
                version,
                mapping.target_key,
                day_utc,
                now_str,
            ],
        )? as u64;
        if n > 0 {
            apply_stats_delta_sqlite(
                &tx,
                &day_utc,
                &component,
                &version,
                mapping.target_key,
                "optin",
                "personal_telemetry",
                "optin_personal",
                delta,
            )?;
        }
        tx.commit()?;
        n
    };

    Ok(Json(json!({
        "ok": true,
        "idempotent_duplicate": inserted == 0,
        "event_id": event_id,
        "event_type": event_type,
        "telemetry_schema_version": TELEMETRY_SCHEMA_VERSION,
    })))
}

// ============================================================================
// Admin Distribution Telemetry Stats (`GET /v1/admin/releases/stats`)
// ============================================================================

/// `GET /v1/admin/releases/stats` (`release_builder` | `release_verifier` | `release_publisher` | `super_admin`)
pub async fn admin_get_release_stats(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Query(mut q): Query<AdminStatsQuery>,
) -> Result<impl IntoResponse, CloudError> {
    let _authed = verify_release_admin_role(
        &state,
        &headers,
        &[
            ReleaseAdminRole::SuperAdmin,
            ReleaseAdminRole::ReleaseBuilder,
            ReleaseAdminRole::ReleaseVerifier,
            ReleaseAdminRole::ReleasePublisher,
        ],
    )
    .await?;

    // If `artifact_id` filter is provided, narrow query to that artifact's coordinates
    if let Some(ref art_id) = q.artifact_id.clone() {
        let Some(art) = load_artifact_by_id(&state, art_id.trim()).await? else {
            return Err(CloudError::NotFound(format!("制品 `{art_id}` 不存在")));
        };
        let Some(rel) = load_release_by_id(&state, &art.release_id).await? else {
            return Err(CloudError::NotFound("关联版本不存在".to_string()));
        };
        let mapping = resolve_target_by_os_arch(&art.os, &art.arch)?;
        q.component.get_or_insert(rel.component);
        q.version.get_or_insert(rel.version);
        q.platform.get_or_insert(mapping.target_key.to_string());
        q.purpose.get_or_insert(art.purpose);
    }

    let all_rows: Vec<DailyStatsRow> = if let Some(pg) = &state.pg_store {
        use sqlx::Row;
        let rows = sqlx::query(
            "SELECT day_utc, component, version, platform, channel, purpose, source,
                    download_requests, delivery_started, delivery_completed_estimated,
                    delivery_errors, delivery_unknown,
                    optin_verified, optin_installed, optin_first_launch, optin_upgraded,
                    telemetry_schema_version
             FROM daily_distribution_stats
             ORDER BY day_utc DESC, component, version, platform, channel, purpose, source",
        )
        .fetch_all(pg.pool())
        .await
        .map_err(|e| CloudError::Internal(format!("读取分发统计失败: {e}")))?;
        rows.into_iter()
            .map(|r| DailyStatsRow {
                day_utc: r.get(0),
                component: r.get(1),
                version: r.get(2),
                platform: r.get(3),
                channel: r.get(4),
                purpose: r.get(5),
                source: r.get(6),
                download_requests: r.get(7),
                delivery_started: r.get(8),
                delivery_completed_estimated: r.get(9),
                delivery_errors: r.get(10),
                delivery_unknown: r.get(11),
                optin_verified: r.get(12),
                optin_installed: r.get(13),
                optin_first_launch: r.get(14),
                optin_upgraded: r.get(15),
                telemetry_schema_version: r.get(16),
            })
            .collect()
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT day_utc, component, version, platform, channel, purpose, source,
                    download_requests, delivery_started, delivery_completed_estimated,
                    delivery_errors, delivery_unknown,
                    optin_verified, optin_installed, optin_first_launch, optin_upgraded,
                    telemetry_schema_version
             FROM daily_distribution_stats
             ORDER BY day_utc DESC, component, version, platform, channel, purpose, source",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(DailyStatsRow {
                day_utc: r.get(0)?,
                component: r.get(1)?,
                version: r.get(2)?,
                platform: r.get(3)?,
                channel: r.get(4)?,
                purpose: r.get(5)?,
                source: r.get(6)?,
                download_requests: r.get(7)?,
                delivery_started: r.get(8)?,
                delivery_completed_estimated: r.get(9)?,
                delivery_errors: r.get(10)?,
                delivery_unknown: r.get(11)?,
                optin_verified: r.get(12)?,
                optin_installed: r.get(13)?,
                optin_first_launch: r.get(14)?,
                optin_upgraded: r.get(15)?,
                telemetry_schema_version: r.get(16)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };

    let filtered: Vec<DailyStatsRow> = all_rows
        .into_iter()
        .filter(|r| q.day_utc.as_deref().is_none_or(|v| r.day_utc == v.trim()))
        .filter(|r| {
            q.component
                .as_deref()
                .is_none_or(|v| r.component == v.trim())
        })
        .filter(|r| q.version.as_deref().is_none_or(|v| r.version == v.trim()))
        .filter(|r| {
            q.platform
                .as_deref()
                .is_none_or(|v| r.platform == v.trim())
        })
        .filter(|r| q.channel.as_deref().is_none_or(|v| r.channel == v.trim()))
        .filter(|r| q.purpose.as_deref().is_none_or(|v| r.purpose == v.trim()))
        .filter(|r| q.source.as_deref().is_none_or(|v| r.source == v.trim()))
        .collect();

    let mut totals = StatsDelta::default();
    for r in &filtered {
        totals.download_requests += r.download_requests;
        totals.delivery_started += r.delivery_started;
        totals.delivery_completed_estimated += r.delivery_completed_estimated;
        totals.delivery_errors += r.delivery_errors;
        totals.delivery_unknown += r.delivery_unknown;
        totals.optin_verified += r.optin_verified;
        totals.optin_installed += r.optin_installed;
        totals.optin_first_launch += r.optin_first_launch;
        totals.optin_upgraded += r.optin_upgraded;
    }

    Ok(Json(json!({
        "ok": true,
        "telemetry_schema_version": TELEMETRY_SCHEMA_VERSION,
        "totals": {
            "download_requests": totals.download_requests,
            "delivery_started": totals.delivery_started,
            "delivery_completed_estimated": totals.delivery_completed_estimated,
            "delivery_errors": totals.delivery_errors,
            "delivery_unknown": totals.delivery_unknown,
            "optin_verified": totals.optin_verified,
            "optin_installed": totals.optin_installed,
            "optin_first_launch": totals.optin_first_launch,
            "optin_upgraded": totals.optin_upgraded,
        },
        "rows": filtered,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_merge_covers_v17_overlap_duplicate_and_partial_cases() {
        // 100-byte artifact: [0, 59] -> 60 bytes, incomplete
        let m1 = merge_byte_intervals(&[], [0, 59]);
        assert_eq!(m1, vec![[0, 59]]);
        assert_eq!(intervals_covered_bytes(&m1), 60);
        assert!(!intervals_cover_full_object(&m1, 100));

        // Duplicate [0, 59] -> still 60 bytes, incomplete
        let m2 = merge_byte_intervals(&m1, [0, 59]);
        assert_eq!(m2, vec![[0, 59]]);
        assert_eq!(intervals_covered_bytes(&m2), 60);
        assert!(!intervals_cover_full_object(&m2, 100));

        // Overlapping [50, 99] -> merges to [0, 99] (100/100 complete!)
        let m3 = merge_byte_intervals(&m2, [50, 99]);
        assert_eq!(m3, vec![[0, 99]]);
        assert_eq!(intervals_covered_bytes(&m3), 100);
        assert!(intervals_cover_full_object(&m3, 100));

        // Adjacent [0, 49] + [50, 99] -> [0, 99] complete
        let adj = merge_byte_intervals(&[[0, 49]], [50, 99]);
        assert_eq!(adj, vec![[0, 99]]);
        assert!(intervals_cover_full_object(&adj, 100));

        // Gap [0, 39] + [50, 99] -> 90/100 incomplete
        let gap = merge_byte_intervals(&[[0, 39]], [50, 99]);
        assert_eq!(gap, vec![[0, 39], [50, 99]]);
        assert_eq!(intervals_covered_bytes(&gap), 90);
        assert!(!intervals_cover_full_object(&gap, 100));
    }

    #[test]
    fn semver_ordering_is_numeric_not_lexical() {
        let v1_2 = parse_semver("1.2.0").unwrap();
        let v1_10 = parse_semver("1.10.0").unwrap();
        let v1_10_rc1 = parse_semver("1.10.0-rc.1").unwrap();
        assert_eq!(compare_semver(&v1_10, &v1_2), Ordering::Greater);
        assert_eq!(compare_semver(&v1_10, &v1_10_rc1), Ordering::Greater);
        assert!(parse_semver("1.2").is_err());
        assert!(parse_semver("01.2.3").is_err());
    }

    #[test]
    fn rfc9110_range_and_if_range_parsing() {
        assert_eq!(parse_single_byte_range("bytes=0-59", 100), ParsedRange::Single(0, 59));
        assert_eq!(parse_single_byte_range("bytes=50-999", 100), ParsedRange::Single(50, 99));
        assert_eq!(parse_single_byte_range("bytes=50-", 100), ParsedRange::Single(50, 99));
        assert_eq!(parse_single_byte_range("bytes=-20", 100), ParsedRange::Single(80, 99));
        assert_eq!(parse_single_byte_range("bytes=100-120", 100), ParsedRange::Unsatisfiable);
        assert_eq!(parse_single_byte_range("bytes=60-50", 100), ParsedRange::Unsatisfiable);
        assert_eq!(parse_single_byte_range("bytes=0-10, 20-30", 100), ParsedRange::Malformed);
        assert_eq!(parse_single_byte_range("items=0-10", 100), ParsedRange::Malformed);
        assert!(if_range_matches_strong_etag("\"abc\"", "\"abc\""));
        assert!(!if_range_matches_strong_etag("W/\"abc\"", "\"abc\""));
        assert!(!if_range_matches_strong_etag("\"other\"", "\"abc\""));
    }

    #[test]
    fn target_mapping_table_rejects_unknown_combinations() {
        assert_eq!(resolve_target_by_portal_id("win-x64").unwrap().tauri_arch, "x86_64");
        assert_eq!(resolve_target_by_tauri("darwin", "aarch64").unwrap().target_key, "darwin-arm64");
        assert!(resolve_target_by_tauri("windows", "i686").is_err());
        assert!(resolve_target_by_os_arch("freebsd", "x64").is_err());
        assert!(resolve_target_by_portal_id("solaris-sparc").is_err());
    }
}
