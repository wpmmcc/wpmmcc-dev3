//! Organization Git Governance, Vault Proxy & One-Click MIT Gitea Deploy (`Phase 2D-M2`, Decision #17).
//!
//! - Manages `org_git_repos`, `org_git_grants` (`read` | `write` | `maintainer`, `branch_protection`,
//!   `require_merge_approval`), `org_git_merge_requests`, and short-lived `org_git_proxy_tokens`
//!   (all revoked immediately on 5-step member revocation).
//! - `POST /v1/org/git/proxy/operate` enforces `FadeAction::GitManage`, active license (`B04`),
//!   `write` grant for `push`, and blocks direct push to protected branches (`main`/`master` or
//!   repo-configured `protected_branches`) when `branch_protection == true`.
//! - `POST /v1/org/git/gitea/deploy` deploys pinned MIT Gitea (`gitea/gitea:1.22.6`) via `russh` Bastion.

use std::io::Read;

use axum::{
    Json,
    body::{Body, Bytes},
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{Duration, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;
use wpmmcc_protocol::{
    FadeAction, FadeLicenseState, FadeOrgMemberGrant, FadeOrgRole, GitPlatformAuth,
    OrgGitGrantRecord, OrgGitMergeRequestRecord, OrgGitRepoRecord,
};
use wpmmcc_recipe_parser::validate_compose_file_text;
use wpmmcc_remote_deploy::ssh::{SshClientSession, shell_single_quote};

use crate::bastion::{load_host_ssh_target_and_auth_pub, scrub_and_truncate};
use crate::vault::{check_member_host_grant, decrypt_secret_envelope, wipe_string_in_place};
use crate::{
    ApiResp, OrgServerState, authenticate_caller, enforce_org_action, err_json, ok_json, sha256_hex,
};

pub const PINNED_GITEA_IMAGE: &str = "gitea/gitea:1.22.6";

pub const LEGACY_UNVERIFIED_NOTE: &str =
    "旧记录待核对（缺少上游合并提交证据，不可自动触发生产发布）";

const NO_UPSTREAM_MERGE_ERROR: &str =
    "未配置上游仓库合并执行器或 PR 编号：已批准，待仓库合并";

const NO_UPSTREAM_APPROVED_MSG: &str =
    "已批准，待仓库合并（未配置上游合并执行器）";

const MR_SELECT_COLS: &str = "mr_id, repo_id, title, description, source_branch, target_branch, \
    author_member_id, status, approved_by_member_id, merged_at, created_at, updated_at, \
    source_commit_sha, target_commit_sha, diff_sha256, COALESCE(policy_version, 1), \
    merged_commit_sha, merge_method, upstream_pr_number, COALESCE(upstream_merge_verified, 0), \
    merge_operation_id, COALESCE(legacy_unverified, 0), merge_error";

#[derive(Debug, Deserialize)]
pub(crate) struct UpsertOrgGitRepoReq {
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default = "default_provider_kind")]
    pub provider_kind: String,
    #[serde(default = "default_git_platform")]
    pub platform: String,
    pub repo_name: String,
    pub remote_url: String,
    #[serde(default)]
    pub upstream_url: Option<String>,
    #[serde(default = "default_branch_main")]
    pub default_branch: String,
    #[serde(default)]
    pub protected_branches: Option<Vec<String>>,
    #[serde(default = "default_true_bool")]
    pub require_merge_approval: bool,
    #[serde(default)]
    pub vault_secret_id: Option<String>,
    #[serde(default)]
    pub host_id: Option<String>,
}

fn default_provider_kind() -> String {
    "external_git".to_string()
}

fn default_git_platform() -> String {
    "gitea".to_string()
}

fn default_branch_main() -> String {
    "main".to_string()
}

fn default_true_bool() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub(crate) struct ListOrgGitGrantsQuery {
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub include_revoked: Option<u8>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpsertOrgGitGrantReq {
    #[serde(default)]
    pub grant_id: Option<String>,
    pub repo_id: String,
    #[serde(default)]
    pub subject_type: Option<String>,
    #[serde(default)]
    pub subject_id: Option<String>,
    #[serde(default)]
    pub member_id: Option<String>,
    #[serde(default)]
    pub department_id: Option<String>,
    /// `"read"` | `"write"` | `"maintainer"`
    pub access_mode: String,
    #[serde(default = "default_true_bool")]
    pub branch_protection: bool,
    #[serde(default = "default_true_bool")]
    pub require_merge_approval: bool,
    #[serde(default)]
    pub can_approve_merge: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitProxyOperateReq {
    pub repo_id: String,
    /// `"clone"` | `"fetch"` | `"push"` | `"branch_list"` | `"issue_token"`
    pub action: String,
    #[serde(default)]
    pub branch: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitProxyVerifyTokenReq {
    pub proxy_token: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ListMergeRequestsQuery {
    #[serde(default)]
    pub repo_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreateMergeRequestReq {
    pub repo_id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub source_branch: String,
    pub target_branch: String,
    #[serde(default)]
    pub source_commit_sha: Option<String>,
    #[serde(default)]
    pub target_commit_sha: Option<String>,
    #[serde(default)]
    pub diff_sha256: Option<String>,
    #[serde(default)]
    pub policy_version: Option<u64>,
    #[serde(default)]
    pub merge_method: Option<String>,
    #[serde(default)]
    pub upstream_pr_number: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ApproveMergeRequestReq {
    #[serde(default = "default_true_bool")]
    pub approve: bool,
    #[serde(default = "default_true_bool")]
    pub execute_merge: bool,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub expected_source_commit_sha: Option<String>,
    #[serde(default)]
    pub expected_target_commit_sha: Option<String>,
    #[serde(default)]
    pub expected_diff_sha256: Option<String>,
    #[serde(default)]
    pub expected_policy_version: Option<u64>,
    #[serde(default)]
    pub verify_upstream_head: bool,
    #[serde(default)]
    pub merge_method: Option<String>,
    #[serde(default)]
    pub upstream_pr_number: Option<u64>,
    #[serde(default)]
    pub merge_operation_id: Option<String>,
    #[serde(default)]
    pub reconcile_only: bool,
    #[serde(default)]
    pub emergency_override: bool,
    #[serde(default)]
    pub emergency_reason: Option<String>,
    #[serde(default)]
    pub upstream_timeout_ms: Option<u64>,
}

impl Default for ApproveMergeRequestReq {
    fn default() -> Self {
        Self {
            approve: true,
            execute_merge: true,
            note: None,
            expected_source_commit_sha: None,
            expected_target_commit_sha: None,
            expected_diff_sha256: None,
            expected_policy_version: None,
            verify_upstream_head: false,
            merge_method: None,
            upstream_pr_number: None,
            merge_operation_id: None,
            reconcile_only: false,
            emergency_override: false,
            emergency_reason: None,
            upstream_timeout_ms: None,
        }
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct DeployOrgGiteaReq {
    pub host_id: String,
    #[serde(default)]
    pub container_name: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub http_port: Option<u16>,
    #[serde(default)]
    pub ssh_port: Option<u16>,
    #[serde(default)]
    pub root_url: Option<String>,
    #[serde(default)]
    pub admin_username: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
}

fn validate_safe_id(raw: &str, label: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 128
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return Err(format!(
            "{label} 非法（仅允许 1..=128 位 ASCII 字母/数字及 - _ . :）"
        ));
    }
    Ok(clean.to_string())
}

fn validate_branch_name(raw: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 128
        || clean.starts_with('-')
        || clean.contains("..")
        || clean.contains(char::is_whitespace)
        || clean.contains(['\\', ':', '~', '^', '?', '*', '[', '\0'])
    {
        return Err(format!("分支名称 `{raw}` 非法"));
    }
    Ok(clean.to_string())
}

fn validate_git_remote_url(raw: &str) -> Result<String, String> {
    let clean = raw.trim().to_string();
    let parsed = reqwest::Url::parse(&clean).map_err(|_| "remote_url 不是合法 URL".to_string())?;
    let host = parsed.host_str().unwrap_or("");
    let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]");
    match parsed.scheme() {
        "https" => Ok(clean),
        "http" if is_loopback => Ok(clean),
        "http" => Err("组织 Git 远端地址必须使用 HTTPS（仅本机回环允许 HTTP）".into()),
        other => Err(format!("不支持的 Git 协议 `{other}`")),
    }
}

fn is_git_admin(role: FadeOrgRole) -> bool {
    matches!(role, FadeOrgRole::Owner | FadeOrgRole::Admin)
}

struct EffectiveGitGrant {
    access_mode: String,
    branch_protection: bool,
    require_merge_approval: bool,
    can_approve_merge: bool,
}

fn load_active_git_grants(
    conn: &Connection,
    repo_id: &str,
    member_id: &str,
    department_id: Option<&str>,
) -> Result<Vec<EffectiveGitGrant>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT access_mode, branch_protection, require_merge_approval, can_approve_merge
             FROM org_git_grants
             WHERE repo_id = ?1
               AND revoked_at IS NULL
               AND (
                   (subject_type = 'member' AND subject_id = ?2)
                   OR (?3 IS NOT NULL AND subject_type = 'department' AND subject_id = ?3)
               )
             ORDER BY updated_at DESC, grant_id ASC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![repo_id, member_id, department_id], |r| {
            Ok(EffectiveGitGrant {
                access_mode: r.get(0)?,
                branch_protection: r.get::<_, i64>(1)? != 0,
                require_merge_approval: r.get::<_, i64>(2)? != 0,
                can_approve_merge: r.get::<_, i64>(3)? != 0,
            })
        })
        .map_err(|e| e.to_string())?;
    Ok(rows.filter_map(Result::ok).collect())
}

fn row_to_git_repo(r: &rusqlite::Row<'_>) -> rusqlite::Result<OrgGitRepoRecord> {
    let prot_raw: String = r.get(7)?;
    let protected_branches: Vec<String> = serde_json::from_str(&prot_raw).unwrap_or_default();
    Ok(OrgGitRepoRecord {
        repo_id: r.get(0)?,
        organization_id: r.get(1)?,
        provider_kind: r.get(2)?,
        platform: r.get(3)?,
        repo_name: r.get(4)?,
        remote_url: r.get(5)?,
        default_branch: r.get(6)?,
        protected_branches,
        require_merge_approval: r.get::<_, i64>(8)? != 0,
        vault_secret_id: r.get(9)?,
        created_by: r.get(10)?,
        updated_at: r.get(11)?,
    })
}

fn row_to_git_grant(r: &rusqlite::Row<'_>) -> rusqlite::Result<(OrgGitGrantRecord, bool, bool)> {
    let pv: i64 = r.get(6)?;
    let branch_protection = r.get::<_, i64>(7)? != 0;
    let require_merge_approval = r.get::<_, i64>(8)? != 0;
    let rec = OrgGitGrantRecord {
        grant_id: r.get(0)?,
        repo_id: r.get(1)?,
        subject_type: r.get(2)?,
        subject_id: r.get(3)?,
        access_mode: r.get(4)?,
        can_approve_merge: r.get::<_, i64>(5)? != 0,
        policy_version: pv.max(1) as u64,
        revoked_at: r.get(9)?,
    };
    Ok((rec, branch_protection, require_merge_approval))
}

fn ensure_table_column(
    conn: &Connection,
    table: &str,
    col: &str,
    col_def: &str,
) -> Result<(), String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(|e| format!("failed to inspect {table}: {e}"))?;
    let exists = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| format!("failed to read columns of {table}: {e}"))?
        .filter_map(Result::ok)
        .any(|name| name == col);
    drop(stmt);
    if !exists {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col} {col_def};"))
            .map_err(|e| format!("failed to add column {table}.{col}: {e}"))?;
    }
    Ok(())
}

/// Idempotent F02 schema evolution for `org_git_merge_requests` and `org_git_repos`.
/// Expands the legacy `CHECK (status IN ('open', 'approved', 'merged', 'rejected'))` constraint
/// to support honest merge states while preserving all existing historical rows, and ensures all
/// additive F02 columns exist via idempotent `ALTER TABLE ... ADD COLUMN`.
pub(crate) fn init_git_proxy_tables(conn: &Connection) -> Result<(), String> {
    ensure_table_column(conn, "org_git_repos", "upstream_url", "TEXT")?;

    let ddl: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'org_git_merge_requests'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| format!("failed to inspect org_git_merge_requests DDL: {e}"))?;

    match ddl {
        None => {
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS org_git_merge_requests (
                     mr_id TEXT PRIMARY KEY,
                     repo_id TEXT NOT NULL REFERENCES org_git_repos(repo_id) ON DELETE CASCADE,
                     title TEXT NOT NULL,
                     description TEXT NOT NULL DEFAULT '',
                     source_branch TEXT NOT NULL,
                     target_branch TEXT NOT NULL,
                     author_member_id TEXT NOT NULL,
                     status TEXT NOT NULL CHECK (status IN (
                         'open', 'pending', 'approved', 'merging', 'merged',
                         'merged_verified', 'conflict', 'rejected', 'unverified_pending_reconcile'
                     )),
                     approved_by_member_id TEXT,
                     merged_at TEXT,
                     created_at TEXT NOT NULL,
                     updated_at TEXT NOT NULL,
                     source_commit_sha TEXT,
                     target_commit_sha TEXT,
                     diff_sha256 TEXT,
                     policy_version INTEGER DEFAULT 1,
                     merged_commit_sha TEXT,
                     merge_method TEXT,
                     upstream_pr_number INTEGER,
                     upstream_merge_verified INTEGER NOT NULL DEFAULT 0,
                     merge_operation_id TEXT,
                     legacy_unverified INTEGER NOT NULL DEFAULT 0,
                     merge_error TEXT
                 );",
            )
            .map_err(|e| format!("failed to create org_git_merge_requests: {e}"))?;
        }
        Some(sql) if !sql.contains("merged_verified") => {
            let mut stmt = conn
                .prepare("PRAGMA table_info(org_git_merge_requests)")
                .map_err(|e| format!("failed to read org_git_merge_requests columns: {e}"))?;
            let existing_cols: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(|e| format!("failed to map org_git_merge_requests columns: {e}"))?
                .filter_map(Result::ok)
                .collect();
            drop(stmt);

            let allowed_cols: &[&str] = &[
                "mr_id",
                "repo_id",
                "title",
                "description",
                "source_branch",
                "target_branch",
                "author_member_id",
                "status",
                "approved_by_member_id",
                "merged_at",
                "created_at",
                "updated_at",
                "source_commit_sha",
                "target_commit_sha",
                "diff_sha256",
                "policy_version",
                "merged_commit_sha",
                "merge_method",
                "upstream_pr_number",
                "upstream_merge_verified",
                "merge_operation_id",
                "legacy_unverified",
                "merge_error",
            ];
            let copy_cols: Vec<&str> = allowed_cols
                .iter()
                .copied()
                .filter(|c| existing_cols.iter().any(|ec| ec == c))
                .collect();
            let col_list = copy_cols.join(", ");

            conn.execute_batch("SAVEPOINT f02_mr_schema_migrate;")
                .map_err(|e| format!("failed to start savepoint f02_mr_schema_migrate: {e}"))?;
            let migrate_res = conn.execute_batch(&format!(
                "DROP TABLE IF EXISTS org_git_merge_requests_f02_new;
                 CREATE TABLE org_git_merge_requests_f02_new (
                     mr_id TEXT PRIMARY KEY,
                     repo_id TEXT NOT NULL REFERENCES org_git_repos(repo_id) ON DELETE CASCADE,
                     title TEXT NOT NULL,
                     description TEXT NOT NULL DEFAULT '',
                     source_branch TEXT NOT NULL,
                     target_branch TEXT NOT NULL,
                     author_member_id TEXT NOT NULL,
                     status TEXT NOT NULL CHECK (status IN (
                         'open', 'pending', 'approved', 'merging', 'merged',
                         'merged_verified', 'conflict', 'rejected', 'unverified_pending_reconcile'
                     )),
                     approved_by_member_id TEXT,
                     merged_at TEXT,
                     created_at TEXT NOT NULL,
                     updated_at TEXT NOT NULL,
                     source_commit_sha TEXT,
                     target_commit_sha TEXT,
                     diff_sha256 TEXT,
                     policy_version INTEGER DEFAULT 1,
                     merged_commit_sha TEXT,
                     merge_method TEXT,
                     upstream_pr_number INTEGER,
                     upstream_merge_verified INTEGER NOT NULL DEFAULT 0,
                     merge_operation_id TEXT,
                     legacy_unverified INTEGER NOT NULL DEFAULT 0,
                     merge_error TEXT
                 );
                 INSERT INTO org_git_merge_requests_f02_new ({col_list})
                 SELECT {col_list} FROM org_git_merge_requests;
                 DROP TABLE org_git_merge_requests;
                 ALTER TABLE org_git_merge_requests_f02_new RENAME TO org_git_merge_requests;"
            ));
            if let Err(e) = migrate_res {
                let _ = conn.execute_batch(
                    "ROLLBACK TO SAVEPOINT f02_mr_schema_migrate;
                     RELEASE SAVEPOINT f02_mr_schema_migrate;",
                );
                return Err(format!("failed to migrate org_git_merge_requests schema: {e}"));
            }
            conn.execute_batch("RELEASE SAVEPOINT f02_mr_schema_migrate;")
                .map_err(|e| format!("failed to release savepoint f02_mr_schema_migrate: {e}"))?;
        }
        Some(_) => {}
    }

    for (col, def) in [
        ("source_commit_sha", "TEXT"),
        ("target_commit_sha", "TEXT"),
        ("diff_sha256", "TEXT"),
        ("policy_version", "INTEGER DEFAULT 1"),
        ("merged_commit_sha", "TEXT"),
        ("merge_method", "TEXT"),
        ("upstream_pr_number", "INTEGER"),
        ("upstream_merge_verified", "INTEGER NOT NULL DEFAULT 0"),
        ("merge_operation_id", "TEXT"),
        ("legacy_unverified", "INTEGER NOT NULL DEFAULT 0"),
        ("merge_error", "TEXT"),
    ] {
        ensure_table_column(conn, "org_git_merge_requests", col, def)?;
    }

    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_org_git_mr_op_id
         ON org_git_merge_requests(merge_operation_id);",
    )
    .map_err(|e| format!("failed to create idx_org_git_mr_op_id: {e}"))?;

    Ok(())
}

fn normalize_merge_method(raw: Option<&str>) -> Result<String, String> {
    let m = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("merge")
        .to_ascii_lowercase();
    if matches!(m.as_str(), "merge" | "squash" | "rebase") {
        Ok(m)
    } else {
        Err(format!(
            "不支持的合并方式 `{m}`（仅支持 merge, squash, rebase）"
        ))
    }
}

fn validate_optional_token_id(raw: Option<&str>, label: &str) -> Result<Option<String>, String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(v) => validate_safe_id(v, label).map(Some),
    }
}

fn row_to_mr(r: &rusqlite::Row<'_>) -> rusqlite::Result<OrgGitMergeRequestRecord> {
    let status: String = r.get(7)?;
    let pv: i64 = r.get(15)?;
    let merged_commit_sha: Option<String> = r.get(16)?;
    let upstream_pr_number: Option<u64> = r
        .get::<_, Option<i64>>(18)?
        .and_then(|v| (v > 0).then_some(v as u64));
    let upstream_merge_verified: bool = r.get::<_, i64>(19)? != 0;
    let stored_legacy_unverified: bool = r.get::<_, i64>(21)? != 0;
    let has_merged_sha = merged_commit_sha
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let legacy_unverified = stored_legacy_unverified
        || (status == "merged" && !upstream_merge_verified && !has_merged_sha);
    let verification_note = if legacy_unverified {
        Some(LEGACY_UNVERIFIED_NOTE.to_string())
    } else {
        None
    };
    Ok(OrgGitMergeRequestRecord {
        mr_id: r.get(0)?,
        repo_id: r.get(1)?,
        title: r.get(2)?,
        description: r.get(3)?,
        source_branch: r.get(4)?,
        target_branch: r.get(5)?,
        author_member_id: r.get(6)?,
        status,
        approved_by_member_id: r.get(8)?,
        merged_at: r.get(9)?,
        created_at: r.get(10)?,
        updated_at: r.get(11)?,
        source_commit_sha: r.get(12)?,
        target_commit_sha: r.get(13)?,
        diff_sha256: r.get(14)?,
        policy_version: pv.max(1) as u64,
        merged_commit_sha,
        merge_method: r.get(17)?,
        upstream_pr_number,
        upstream_merge_verified,
        merge_operation_id: r.get(20)?,
        legacy_unverified,
        merge_error: r.get(22)?,
        verification_note,
    })
}

struct ZeroizingToken(String);

impl ZeroizingToken {
    fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for ZeroizingToken {
    fn drop(&mut self) {
        wipe_string_in_place(&mut self.0);
    }
}

#[derive(Debug, Clone)]
struct UpstreamRepoEndpoint {
    platform: String,
    api_base: String,
    owner: String,
    repo: String,
    project_path: String,
}

fn percent_encode_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn redact_upstream_error(raw: &str, token: &str) -> String {
    let mut s = raw.to_string();
    if !token.is_empty() {
        s = s.replace(token, "[REDACTED]");
    }
    for prefix in [
        "ghp_",
        "gho_",
        "glpat-",
        "Bearer ",
        "PRIVATE-TOKEN:",
        "token ",
    ] {
        let mut search_from = 0usize;
        while let Some(rel) = s[search_from..].find(prefix) {
            let start = search_from + rel + prefix.len();
            let end = s[start..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}'))
                .map(|off| start + off)
                .unwrap_or(s.len());
            s.replace_range(start..end, "[REDACTED]");
            search_from = start + "[REDACTED]".len();
            if search_from >= s.len() {
                break;
            }
        }
    }
    if s.len() > 512 {
        let mut cut = 512;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str("...[truncated]");
    }
    s
}

fn parse_upstream_repo_endpoint(
    platform: &str,
    repo_name: &str,
    remote_url: &str,
    explicit_upstream_url: Option<&str>,
    vault_api_base: Option<&str>,
) -> Option<UpstreamRepoEndpoint> {
    if !matches!(platform, "gitea" | "github" | "gitlab") {
        return None;
    }
    let effective_url = explicit_upstream_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(remote_url.trim());
    if effective_url.is_empty() {
        return None;
    }
    let parsed = reqwest::Url::parse(effective_url).ok()?;
    let host = parsed.host_str()?;
    let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]");
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback => {}
        _ => return None,
    }
    let origin = match parsed.port() {
        Some(p) => format!("{}://{host}:{p}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    };

    let clean_repo_name = repo_name
        .trim()
        .trim_matches('/')
        .trim_end_matches(".git");

    let remote_parsed = reqwest::Url::parse(remote_url.trim()).ok();
    let repo_source_path = remote_parsed
        .as_ref()
        .map(|u| u.path())
        .unwrap_or(parsed.path())
        .trim_matches('/')
        .trim_end_matches(".git");

    let is_api_path = |p: &str| {
        let lower = p.to_ascii_lowercase();
        lower == "api"
            || lower.ends_with("/api")
            || lower == "api/v1"
            || lower.ends_with("/api/v1")
            || lower == "api/v3"
            || lower.ends_with("/api/v3")
            || lower == "api/v4"
            || lower.ends_with("/api/v4")
    };

    let mut path_segments: Vec<&str> = repo_source_path
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if path_segments.len() < 2 || is_api_path(repo_source_path) {
        path_segments = clean_repo_name
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
    }
    if path_segments.len() < 2 {
        return None;
    }

    let (owner, repo, project_path, url_prefix) = if platform == "gitlab" {
        let name_segs: Vec<&str> = clean_repo_name
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        let (proj, prefix) = if name_segs.len() >= 2
            && path_segments.len() >= name_segs.len()
            && path_segments[path_segments.len() - name_segs.len()..] == name_segs[..]
        {
            let pref_len = path_segments.len() - name_segs.len();
            let pref = if pref_len > 0 {
                format!("/{}", path_segments[..pref_len].join("/"))
            } else {
                String::new()
            };
            (name_segs.join("/"), pref)
        } else {
            (path_segments.join("/"), String::new())
        };
        let r = path_segments.last().copied().unwrap_or("").to_string();
        let o = path_segments
            .get(path_segments.len().saturating_sub(2))
            .copied()
            .unwrap_or("")
            .to_string();
        (o, r, proj, prefix)
    } else {
        let len = path_segments.len();
        let r = path_segments[len - 1].to_string();
        let o = path_segments[len - 2].to_string();
        let pref = if len > 2 && !is_api_path(repo_source_path) {
            format!("/{}", path_segments[..len - 2].join("/"))
        } else {
            String::new()
        };
        let proj = format!("{o}/{r}");
        (o, r, proj, pref)
    };

    let api_base = if let Some(explicit_api) = vault_api_base
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_git_remote_url(explicit_api).ok()?;
        explicit_api.trim_end_matches('/').to_string()
    } else if let Some(up) = explicit_upstream_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && is_api_path(parsed.path().trim_matches('/'))
    {
        up.trim_end_matches('/').to_string()
    } else {
        match platform {
            "gitea" => format!("{origin}{url_prefix}/api/v1"),
            "github" => {
                if host.eq_ignore_ascii_case("github.com") {
                    "https://api.github.com".to_string()
                } else if is_loopback {
                    format!("{origin}{url_prefix}")
                } else {
                    format!("{origin}{url_prefix}/api/v3")
                }
            }
            "gitlab" => format!("{origin}{url_prefix}/api/v4"),
            _ => return None,
        }
    };

    Some(UpstreamRepoEndpoint {
        platform: platform.to_string(),
        api_base,
        owner,
        repo,
        project_path,
    })
}

fn load_git_vault_token(
    state: &OrgServerState,
    conn: &Connection,
    vault_secret_id: Option<&str>,
) -> Result<Option<(ZeroizingToken, Option<String>)>, String> {
    let Some(sid) = vault_secret_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let row: Option<(String, String, String)> = conn
        .query_row(
            "SELECT target_id, ciphertext_b64, nonce_b64
             FROM org_vault_secrets
             WHERE secret_id = ?1 AND scope_kind = 'git_platform'",
            params![sid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some((target_id, ct, nonce)) = row else {
        return Ok(None);
    };
    let env = decrypt_secret_envelope(state, sid, "git_platform", &target_id, &ct, &nonce)?;
    let token_val = ["api_token", "token", "access_token", "pat", "private_token", "password"]
        .iter()
        .find_map(|k| {
            env.secret_fields
                .get(*k)
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .or_else(|| {
            env.secret_fields
                .values()
                .map(String::as_str)
                .map(str::trim)
                .find(|s| !s.is_empty())
                .map(str::to_string)
        });
    let api_base_override = env
        .metadata
        .get("api_base_url")
        .or_else(|| env.metadata.get("base_url"))
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    drop(env);
    Ok(token_val.map(|t| (ZeroizingToken(t), api_base_override)))
}

fn build_git_http_client_with_timeout(timeout_ms: u64) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(timeout_ms.clamp(200, 300_000)))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    if let Some(ca_path) = std::env::var("WPMMCC_ORG_EXTRA_CA_CERT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        let pem = std::fs::read(&ca_path)
            .map_err(|e| format!("无法读取自定义组织 CA 证书 `{ca_path}`: {e}"))?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem)
            .map_err(|e| format!("解析自定义组织 CA 证书 `{ca_path}` 失败: {e}"))?;
        if certs.is_empty() {
            return Err(format!("自定义组织 CA 证书 `{ca_path}` 不包含有效 PEM 证书"));
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
        .build()
        .map_err(|e| format!("无法初始化上游 Git HTTP 客户端: {e}"))
}

pub(crate) fn build_git_api_http_client() -> Result<reqwest::Client, String> {
    build_git_http_client_with_timeout(120_000)
}

fn build_upstream_http_client(timeout_ms: u64) -> Result<reqwest::Client, String> {
    build_git_http_client_with_timeout(timeout_ms.clamp(200, 30_000))
}

fn apply_upstream_auth(
    req: reqwest::RequestBuilder,
    platform: &str,
    token: &ZeroizingToken,
) -> reqwest::RequestBuilder {
    match platform {
        "gitea" => req.header("Authorization", format!("token {}", token.as_str())),
        "github" => req
            .header("Authorization", format!("Bearer {}", token.as_str()))
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "wpmmcc-org-server"),
        "gitlab" => req.header("PRIVATE-TOKEN", token.as_str()),
        _ => req,
    }
}

async fn fetch_upstream_branch_head(
    client: &reqwest::Client,
    ep: &UpstreamRepoEndpoint,
    token: &ZeroizingToken,
    branch: &str,
) -> Result<String, String> {
    let enc_branch = percent_encode_segment(branch);
    let url = match ep.platform.as_str() {
        "gitea" | "github" => format!(
            "{}/repos/{}/{}/branches/{}",
            ep.api_base,
            percent_encode_segment(&ep.owner),
            percent_encode_segment(&ep.repo),
            enc_branch
        ),
        "gitlab" => format!(
            "{}/projects/{}/repository/branches/{}",
            ep.api_base,
            percent_encode_segment(&ep.project_path),
            enc_branch
        ),
        other => return Err(format!("unsupported platform {other}")),
    };
    let resp = apply_upstream_auth(client.get(&url), &ep.platform, token)
        .send()
        .await
        .map_err(|e| redact_upstream_error(&format!("查询上游分支 {branch} 失败: {e}"), token.as_str()))?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(redact_upstream_error(
            &format!("查询上游分支 {branch} 返回 HTTP {}: {body}", status.as_u16()),
            token.as_str(),
        ));
    }
    let val: Value = serde_json::from_str(&body)
        .map_err(|_| format!("上游分支 {branch} 响应不是合法 JSON"))?;
    let sha = val["commit"]["sha"]
        .as_str()
        .or_else(|| val["commit"]["id"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("上游分支 {branch} 响应缺少 commit sha"))?;
    Ok(sha)
}

enum UpstreamMergeCallResult {
    Accepted { merge_resp_sha: Option<String> },
    Conflict(String),
    AuthDenied(String),
    TimeoutOrTransport(String),
    OtherUnverified { status: u16, detail: String },
}

async fn execute_upstream_merge(
    client: &reqwest::Client,
    ep: &UpstreamRepoEndpoint,
    token: &ZeroizingToken,
    pr_number: u64,
    merge_method: &str,
    source_commit_sha: Option<&str>,
    title: &str,
) -> UpstreamMergeCallResult {
    let req_builder = match ep.platform.as_str() {
        "gitea" => {
            let url = format!(
                "{}/repos/{}/{}/pulls/{pr_number}/merge",
                ep.api_base,
                percent_encode_segment(&ep.owner),
                percent_encode_segment(&ep.repo)
            );
            let mut payload = json!({
                "Do": merge_method,
                "MergeTitleField": title,
            });
            if let Some(sha) = source_commit_sha.map(str::trim).filter(|s| !s.is_empty()) {
                payload["head_commit_id"] = json!(sha);
            }
            apply_upstream_auth(client.post(&url), &ep.platform, token).json(&payload)
        }
        "github" => {
            let url = format!(
                "{}/repos/{}/{}/pulls/{pr_number}/merge",
                ep.api_base,
                percent_encode_segment(&ep.owner),
                percent_encode_segment(&ep.repo)
            );
            let mut payload = json!({
                "merge_method": merge_method,
            });
            if let Some(sha) = source_commit_sha.map(str::trim).filter(|s| !s.is_empty()) {
                payload["sha"] = json!(sha);
            }
            apply_upstream_auth(client.put(&url), &ep.platform, token).json(&payload)
        }
        "gitlab" => {
            let url = format!(
                "{}/projects/{}/merge_requests/{pr_number}/merge",
                ep.api_base,
                percent_encode_segment(&ep.project_path)
            );
            let mut payload = json!({
                "squash": merge_method == "squash",
            });
            if let Some(sha) = source_commit_sha.map(str::trim).filter(|s| !s.is_empty()) {
                payload["sha"] = json!(sha);
            }
            apply_upstream_auth(client.put(&url), &ep.platform, token).json(&payload)
        }
        other => {
            return UpstreamMergeCallResult::OtherUnverified {
                status: 400,
                detail: format!("unsupported platform {other}"),
            };
        }
    };

    let resp = match req_builder.send().await {
        Ok(r) => r,
        Err(e) => {
            return UpstreamMergeCallResult::TimeoutOrTransport(redact_upstream_error(
                &format!("上游合并请求超时或网络异常: {e}"),
                token.as_str(),
            ));
        }
    };
    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    let redacted = redact_upstream_error(&body, token.as_str());

    if (200..300).contains(&status) {
        let merge_resp_sha = serde_json::from_str::<Value>(&body).ok().and_then(|v| {
            v["sha"]
                .as_str()
                .or_else(|| v["merge_commit_sha"].as_str())
                .or_else(|| v["squash_commit_sha"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
        UpstreamMergeCallResult::Accepted { merge_resp_sha }
    } else if matches!(status, 401 | 403) {
        UpstreamMergeCallResult::AuthDenied(format!(
            "上游拒绝合并鉴权 (HTTP {status}): {redacted}"
        ))
    } else if matches!(status, 405 | 409 | 422) {
        UpstreamMergeCallResult::Conflict(format!(
            "上游报告合并冲突或不可合并 (HTTP {status}): {redacted}"
        ))
    } else {
        UpstreamMergeCallResult::OtherUnverified {
            status,
            detail: format!("上游返回未确认状态 (HTTP {status}): {redacted}"),
        }
    }
}

enum UpstreamReadbackResult {
    Verified {
        merged_commit_sha: String,
        target_branch_head_sha: String,
    },
    NotMerged,
    UnverifiedError(String),
}

async fn readback_verify_upstream_merge(
    client: &reqwest::Client,
    ep: &UpstreamRepoEndpoint,
    token: &ZeroizingToken,
    pr_number: u64,
    target_branch: &str,
    merge_resp_sha: Option<&str>,
) -> UpstreamReadbackResult {
    let pr_url = match ep.platform.as_str() {
        "gitea" | "github" => format!(
            "{}/repos/{}/{}/pulls/{pr_number}",
            ep.api_base,
            percent_encode_segment(&ep.owner),
            percent_encode_segment(&ep.repo)
        ),
        "gitlab" => format!(
            "{}/projects/{}/merge_requests/{pr_number}",
            ep.api_base,
            percent_encode_segment(&ep.project_path)
        ),
        other => return UpstreamReadbackResult::UnverifiedError(format!("unsupported platform {other}")),
    };

    let pr_resp = match apply_upstream_auth(client.get(&pr_url), &ep.platform, token)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return UpstreamReadbackResult::UnverifiedError(redact_upstream_error(
                &format!("回读上游 PR #{pr_number} 失败: {e}"),
                token.as_str(),
            ));
        }
    };
    let pr_status = pr_resp.status();
    let pr_body = pr_resp.text().await.unwrap_or_default();
    if !pr_status.is_success() {
        return UpstreamReadbackResult::UnverifiedError(redact_upstream_error(
            &format!(
                "回读上游 PR #{pr_number} 返回 HTTP {}: {pr_body}",
                pr_status.as_u16()
            ),
            token.as_str(),
        ));
    }
    let pr_json: Value = match serde_json::from_str(&pr_body) {
        Ok(v) => v,
        Err(_) => {
            return UpstreamReadbackResult::UnverifiedError(
                "回读上游 PR 响应不是合法 JSON".to_string(),
            );
        }
    };

    let pr_is_merged = match ep.platform.as_str() {
        "gitlab" => pr_json["state"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("merged")),
        _ => pr_json["merged"].as_bool().unwrap_or(false),
    };
    if !pr_is_merged {
        return UpstreamReadbackResult::NotMerged;
    }

    let pr_merge_sha = pr_json["merge_commit_sha"]
        .as_str()
        .or_else(|| pr_json["squash_commit_sha"].as_str())
        .or_else(|| pr_json["sha"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let target_branch_head_sha = match fetch_upstream_branch_head(client, ep, token, target_branch).await {
        Ok(sha) => sha,
        Err(e) => return UpstreamReadbackResult::UnverifiedError(e),
    };

    let verified_sha = pr_merge_sha
        .or_else(|| {
            merge_resp_sha
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| target_branch_head_sha.clone());

    if verified_sha.trim().is_empty() {
        return UpstreamReadbackResult::UnverifiedError(
            "上游未返回有效的合并提交 SHA".to_string(),
        );
    }

    UpstreamReadbackResult::Verified {
        merged_commit_sha: verified_sha,
        target_branch_head_sha,
    }
}

pub(crate) async fn list_git_repos(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> ApiResp {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let is_priv = is_git_admin(caller.member.role);
    if !is_priv && !caller.member.has_action(FadeAction::GitManage) {
        return err_json(StatusCode::FORBIDDEN, "ORG_PERMISSION_DENIED", "无权查看组织 Git 仓库");
    }

    let Ok(mut stmt) = conn.prepare(
        "SELECT repo_id, organization_id, provider_kind, platform, repo_name, remote_url, default_branch,
                protected_branches_json, require_merge_approval, vault_secret_id, created_by, updated_at
         FROM org_git_repos
         ORDER BY updated_at DESC, repo_id ASC",
    ) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "无法查询组织 Git 仓库");
    };
    let all: Vec<OrgGitRepoRecord> = match stmt.query_map([], row_to_git_repo) {
        Ok(rows) => rows.filter_map(Result::ok).collect(),
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e.to_string()),
    };

    let repos: Vec<OrgGitRepoRecord> = if is_priv {
        all
    } else {
        all.into_iter()
            .filter(|repo| {
                load_active_git_grants(
                    &conn,
                    &repo.repo_id,
                    &caller.member.member_id,
                    caller.member.department_id.as_deref(),
                )
                .map(|g| !g.is_empty())
                .unwrap_or(false)
            })
            .collect()
    };

    ok_json(json!({ "ok": true, "repos": repos }))
}

pub(crate) async fn upsert_git_repo(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<UpsertOrgGitRepoReq>,
) -> ApiResp {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "无法开启 Git 仓库事务");
    };
    if let Err(e) = init_git_proxy_tables(&conn) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e);
    }
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !is_git_admin(caller.member.role) {
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_ADMIN_REQUIRED",
            "仅组织所有者或管理员可配置组织 Git 仓库",
        );
    }
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::PolicyConfigure, false) {
        return r;
    }

    let provider_kind = req.provider_kind.trim().to_ascii_lowercase();
    if !matches!(provider_kind.as_str(), "external_git" | "self_hosted_gitea") {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_PROVIDER_KIND",
            "provider_kind 仅支持 external_git 或 self_hosted_gitea",
        );
    }
    let Some(platform) = GitPlatformAuth::normalize_platform(&req.platform) else {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_GIT_PLATFORM",
            "platform 仅支持 github, gitlab, gitee, gitea",
        );
    };
    let repo_name = req.repo_name.trim().to_string();
    if repo_name.is_empty() || repo_name.len() > 160 {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_REPO_NAME", "repo_name 不能为空");
    }
    let remote_url = match validate_git_remote_url(&req.remote_url) {
        Ok(u) => u,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_REMOTE_URL", msg),
    };
    let upstream_url = match req
        .upstream_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match validate_git_remote_url(raw) {
            Ok(u) => Some(u),
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_UPSTREAM_URL", msg),
        },
        None => None,
    };
    let default_branch = match validate_branch_name(&req.default_branch) {
        Ok(b) => b,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_BRANCH", msg),
    };
    let protected_branches: Vec<String> = match req.protected_branches {
        Some(list) => {
            let mut out = Vec::new();
            for b in list {
                let norm = match validate_branch_name(&b) {
                    Ok(v) => v,
                    Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_BRANCH", msg),
                };
                if !out.contains(&norm) {
                    out.push(norm);
                }
            }
            out
        }
        None => vec!["main".to_string(), "master".to_string()],
    };

    let vault_secret_id = req
        .vault_secret_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref sid) = vault_secret_id {
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM org_vault_secrets WHERE secret_id = ?1)",
                params![sid],
                |r| r.get(0),
            )
            .unwrap_or(false);
        if !exists {
            return err_json(
                StatusCode::BAD_REQUEST,
                "VAULT_SECRET_NOT_FOUND",
                format!("组织保险库中未找到凭据 `{sid}`"),
            );
        }
    }

    let repo_id = match req
        .repo_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match validate_safe_id(raw, "repo_id") {
            Ok(id) => id,
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_REPO_ID", msg),
        },
        None => format!("ogit_{}", &Uuid::new_v4().simple().to_string()[..10]),
    };

    let now = state.now_rfc3339();
    let prot_json = serde_json::to_string(&protected_branches).unwrap();
    if let Err(e) = conn.execute(
        "INSERT INTO org_git_repos
            (repo_id, organization_id, provider_kind, platform, repo_name, remote_url, upstream_url, default_branch,
             protected_branches_json, require_merge_approval, vault_secret_id, host_id, created_by, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
         ON CONFLICT(repo_id) DO UPDATE SET
            provider_kind = excluded.provider_kind,
            platform = excluded.platform,
            repo_name = excluded.repo_name,
            remote_url = excluded.remote_url,
            upstream_url = excluded.upstream_url,
            default_branch = excluded.default_branch,
            protected_branches_json = excluded.protected_branches_json,
            require_merge_approval = excluded.require_merge_approval,
            vault_secret_id = excluded.vault_secret_id,
            host_id = excluded.host_id,
            updated_at = excluded.updated_at",
        params![
            repo_id,
            caller.organization_id,
            provider_kind,
            platform,
            repo_name,
            remote_url,
            upstream_url,
            default_branch,
            prot_json,
            i64::from(req.require_merge_approval),
            vault_secret_id,
            req.host_id,
            caller.member.member_id,
            now,
        ],
    ) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e.to_string());
    }

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "git.repo_upsert",
        &repo_id,
        "allow",
        format!("provider={provider_kind}, platform={platform}, repo={repo_name}"),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "提交 Git 仓库失败");
    }

    let repo = OrgGitRepoRecord {
        repo_id,
        organization_id: caller.organization_id,
        provider_kind,
        platform: platform.to_string(),
        repo_name,
        remote_url,
        default_branch,
        protected_branches,
        require_merge_approval: req.require_merge_approval,
        vault_secret_id,
        created_by: caller.member.member_id,
        updated_at: now,
    };
    ok_json(json!({ "ok": true, "repo": repo }))
}

pub(crate) async fn list_git_grants(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Query(q): Query<ListOrgGitGrantsQuery>,
) -> ApiResp {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let is_priv = is_git_admin(caller.member.role) || caller.member.has_action(FadeAction::AuditRead);
    if !is_priv && !caller.member.has_action(FadeAction::GitManage) {
        return err_json(StatusCode::FORBIDDEN, "ORG_PERMISSION_DENIED", "无权查看 Git 授权");
    }
    let include_revoked = is_priv && q.include_revoked.unwrap_or(0) != 0;
    let sql = if include_revoked {
        "SELECT grant_id, repo_id, subject_type, subject_id, access_mode, can_approve_merge,
                policy_version, branch_protection, require_merge_approval, revoked_at
         FROM org_git_grants ORDER BY updated_at DESC, grant_id ASC"
    } else {
        "SELECT grant_id, repo_id, subject_type, subject_id, access_mode, can_approve_merge,
                policy_version, branch_protection, require_merge_approval, revoked_at
         FROM org_git_grants WHERE revoked_at IS NULL ORDER BY updated_at DESC, grant_id ASC"
    };
    let Ok(mut stmt) = conn.prepare(sql) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "无法查询 Git 授权");
    };
    let rows: Vec<(OrgGitGrantRecord, bool, bool)> = match stmt.query_map([], row_to_git_grant) {
        Ok(r) => r.filter_map(Result::ok).collect(),
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e.to_string()),
    };

    let repo_filter = q.repo_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let mut grants = Vec::new();
    for (g, bp, rma) in rows {
        if repo_filter.is_some_and(|rid| g.repo_id != rid) {
            continue;
        }
        if !is_priv {
            let matches_mem = g.subject_type == "member" && g.subject_id == caller.member.member_id;
            let matches_dept = g.subject_type == "department"
                && caller.member.department_id.as_deref() == Some(g.subject_id.as_str());
            if !matches_mem && !matches_dept {
                continue;
            }
        }
        let mut val = serde_json::to_value(&g).unwrap_or_else(|_| json!({}));
        if let Some(obj) = val.as_object_mut() {
            obj.insert("branch_protection".into(), json!(bp));
            obj.insert("require_merge_approval".into(), json!(rma));
        }
        grants.push(val);
    }
    ok_json(json!({ "ok": true, "grants": grants }))
}

pub(crate) async fn upsert_git_grant(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<UpsertOrgGitGrantReq>,
) -> ApiResp {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "无法开启 Git 授权事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !is_git_admin(caller.member.role) {
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_ADMIN_REQUIRED",
            "仅组织所有者或管理员可配置 Git 授权",
        );
    }
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::PolicyConfigure, false) {
        return r;
    }

    let repo_id = match validate_safe_id(&req.repo_id, "repo_id") {
        Ok(id) => id,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_REPO_ID", msg),
    };
    let repo_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM org_git_repos WHERE repo_id = ?1)",
            params![repo_id],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if !repo_exists {
        return err_json(StatusCode::NOT_FOUND, "GIT_REPO_NOT_FOUND", "组织 Git 仓库不存在");
    }

    let (subject_type, subject_id) = if let Some(mid) = req.member_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        ("member".to_string(), mid.to_string())
    } else if let Some(did) = req.department_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        ("department".to_string(), did.to_string())
    } else if let (Some(st), Some(sid)) = (
        req.subject_type.as_deref().map(str::trim),
        req.subject_id.as_deref().map(str::trim),
    ) {
        (st.to_ascii_lowercase(), sid.to_string())
    } else {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_SUBJECT", "请指定 member_id 或 department_id");
    };

    if subject_type == "member" {
        let active: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM org_members WHERE member_id = ?1 AND status = 'active')",
                params![subject_id],
                |r| r.get(0),
            )
            .unwrap_or(false);
        if !active {
            return err_json(StatusCode::BAD_REQUEST, "INVALID_MEMBER_SUBJECT", "目标成员不存在或未活跃");
        }
    } else if subject_type == "department" {
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM org_departments WHERE department_id = ?1 AND organization_id = ?2)",
                params![subject_id, caller.organization_id],
                |r| r.get(0),
            )
            .unwrap_or(false);
        if !exists {
            return err_json(StatusCode::BAD_REQUEST, "INVALID_DEPARTMENT_SUBJECT", "目标部门不存在");
        }
    } else {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_SUBJECT", "subject_type 仅支持 member 或 department");
    }

    let access_mode = req.access_mode.trim().to_ascii_lowercase();
    if !matches!(access_mode.as_str(), "read" | "write" | "maintainer") {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_ACCESS_MODE",
            "access_mode 仅支持 read, write, maintainer",
        );
    }

    let grant_id = match req.grant_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => match validate_safe_id(raw, "grant_id") {
            Ok(id) => id,
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_GRANT_ID", msg),
        },
        None => format!("ogg_{}", &Uuid::new_v4().simple().to_string()[..12]),
    };

    let now = state.now_rfc3339();
    let can_approve = req.can_approve_merge || access_mode == "maintainer";
    if let Err(e) = conn.execute(
        "INSERT INTO org_git_grants
            (grant_id, repo_id, subject_type, subject_id, access_mode, branch_protection, require_merge_approval, can_approve_merge, policy_version, revoked_at, created_by, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, NULL, ?9, ?10)
         ON CONFLICT(grant_id) DO UPDATE SET
            access_mode = excluded.access_mode,
            branch_protection = excluded.branch_protection,
            require_merge_approval = excluded.require_merge_approval,
            can_approve_merge = excluded.can_approve_merge,
            policy_version = org_git_grants.policy_version + 1,
            revoked_at = NULL,
            updated_at = excluded.updated_at",
        params![
            grant_id,
            repo_id,
            subject_type,
            subject_id,
            access_mode,
            i64::from(req.branch_protection),
            i64::from(req.require_merge_approval),
            i64::from(can_approve),
            caller.member.member_id,
            now,
        ],
    ) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e.to_string());
    }

    let pv: i64 = conn
        .query_row(
            "SELECT policy_version FROM org_git_grants WHERE grant_id = ?1",
            params![grant_id],
            |r| r.get(0),
        )
        .unwrap_or(1);

    let _ = conn.execute(
        "UPDATE org_singleton SET policy_version = policy_version + 1, updated_at = ?1 WHERE singleton_id = 1",
        params![now],
    );

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "git.grant_upsert",
        &grant_id,
        "allow",
        format!(
            "repo={repo_id}, subject={subject_type}:{subject_id}, mode={access_mode}, branch_protection={}",
            req.branch_protection
        ),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "提交 Git 授权失败");
    }

    let record = OrgGitGrantRecord {
        grant_id,
        repo_id,
        subject_type,
        subject_id,
        access_mode,
        can_approve_merge: can_approve,
        policy_version: pv.max(1) as u64,
        revoked_at: None,
    };
    ok_json(json!({
        "ok": true,
        "grant": record,
        "branch_protection": req.branch_protection,
        "require_merge_approval": req.require_merge_approval,
    }))
}

pub(crate) async fn revoke_git_grant(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(grant_id): AxumPath<String>,
) -> ApiResp {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "无法开启撤权事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !is_git_admin(caller.member.role) {
        return err_json(StatusCode::FORBIDDEN, "ORG_ADMIN_REQUIRED", "仅组织管理员可撤销 Git 授权");
    }
    if let Err(r) = enforce_org_action(
        &state,
        &conn,
        &caller,
        FadeAction::RevokeMemberOrDevice,
        false,
    ) {
        return r;
    }
    let now = state.now_rfc3339();
    let updated = conn
        .execute(
            "UPDATE org_git_grants SET revoked_at = ?1, policy_version = policy_version + 1, updated_at = ?1 WHERE grant_id = ?2 AND revoked_at IS NULL",
            params![now, grant_id],
        )
        .unwrap_or(0);
    if updated == 0 {
        return err_json(StatusCode::NOT_FOUND, "GIT_GRANT_NOT_FOUND", "Git 授权不存在或已撤销");
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "git.grant_revoke",
        &grant_id,
        "allow",
        "Revoked org Git grant immediately",
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "提交 Git 撤权失败");
    }
    ok_json(json!({ "ok": true, "grant_id": grant_id, "revoked_at": now }))
}

pub(crate) async fn proxy_git_operate(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<GitProxyOperateReq>,
) -> ApiResp {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "无法开启 Git 代理事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::GitManage, false) {
        return r;
    }

    let action = req.action.trim().to_ascii_lowercase();
    if !matches!(
        action.as_str(),
        "clone" | "fetch" | "push" | "branch_list" | "issue_token"
    ) {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_GIT_ACTION",
            "action 仅支持 clone, fetch, push, branch_list, issue_token",
        );
    }

    let repo: Option<(String, String, Option<String>)> = conn
        .query_row(
            "SELECT remote_url, protected_branches_json, vault_secret_id
             FROM org_git_repos WHERE repo_id = ?1",
            params![req.repo_id.trim()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .unwrap_or(None);
    let Some((remote_url, prot_raw, vault_secret_id)) = repo else {
        return err_json(StatusCode::NOT_FOUND, "GIT_REPO_NOT_FOUND", "组织 Git 仓库不存在");
    };
    let protected_branches: Vec<String> = serde_json::from_str(&prot_raw).unwrap_or_else(|_| {
        vec!["main".to_string(), "master".to_string()]
    });

    let grants = match load_active_git_grants(
        &conn,
        req.repo_id.trim(),
        &caller.member.member_id,
        caller.member.department_id.as_deref(),
    ) {
        Ok(g) => g,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e),
    };
    if grants.is_empty() && !is_git_admin(caller.member.role) {
        state.write_audit(
            &conn,
            &caller.member.member_id,
            "git.proxy_operate",
            req.repo_id.trim(),
            "deny",
            format!("no active org_git_grants for action={action}"),
        );
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_GIT_GRANT_DENIED",
            "当前成员无权访问该组织 Git 仓库",
        );
    }

    let highest_mode = if grants.iter().any(|g| g.access_mode == "maintainer") || is_git_admin(caller.member.role) {
        "maintainer"
    } else if grants.iter().any(|g| g.access_mode == "write") {
        "write"
    } else {
        "read"
    };
    let branch_protection_active = if grants.is_empty() {
        true
    } else {
        grants.iter().any(|g| g.branch_protection)
    };

    if action == "push" {
        if highest_mode == "read" {
            let _ = state.write_audit_checked(
                &conn,
                &caller.member.member_id,
                "git.proxy_operate",
                req.repo_id.trim(),
                "deny",
                "read-only grant denied push",
            );
            let _ = conn.commit();
            return err_json(
                StatusCode::FORBIDDEN,
                "ORG_GIT_READONLY_DENIED",
                "只读 Git 授权禁止执行 push 操作",
            );
        }
        let target_branch = match req.branch.as_deref() {
            Some(b) => match validate_branch_name(b) {
                Ok(v) => v,
                Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_BRANCH", msg),
            },
            None => {
                return err_json(
                    StatusCode::BAD_REQUEST,
                    "BRANCH_REQUIRED",
                    "push 操作必须指定目标分支 branch",
                );
            }
        };
        let is_protected = protected_branches
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&target_branch))
            || matches!(target_branch.to_ascii_lowercase().as_str(), "main" | "master");
        if branch_protection_active && is_protected {
            let _ = state.write_audit_checked(
                &conn,
                &caller.member.member_id,
                "git.proxy_operate",
                req.repo_id.trim(),
                "deny",
                format!("blocked direct push to protected branch `{target_branch}`"),
            );
            let _ = conn.commit();
            return err_json(
                StatusCode::FORBIDDEN,
                "ORG_GIT_BRANCH_PROTECTED",
                format!(
                    "受保护分支 `{target_branch}` 禁止直接 push，请创建合并请求 (Merge Request) 审批合并"
                ),
            );
        }
    }

    // Decrypt upstream org git credential strictly in-memory inside org-server; NEVER return raw PAT!
    let mut upstream_brokered = false;
    if let Some(ref sid) = vault_secret_id {
        let row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT target_id, ciphertext_b64, nonce_b64 FROM org_vault_secrets WHERE secret_id = ?1 AND scope_kind = 'git_platform'",
                params![sid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .unwrap_or(None);
        if let Some((target_id, ct, nonce)) = row {
            match decrypt_secret_envelope(&state, sid, "git_platform", &target_id, &ct, &nonce) {
                Ok(mut env) => {
                    upstream_brokered = !env.secret_fields.is_empty();
                    for v in env.secret_fields.values_mut() {
                        wipe_string_in_place(v);
                    }
                }
                Err(e) => {
                    return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_DECRYPT_FAILED", e);
                }
            }
        }
    }

    // Issue short-lived scoped proxy token (revoked immediately on member revocation)
    let token_id = format!("ogpt_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let raw_proxy_token = format!(
        "fade_git_{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    );
    let token_sha256 = sha256_hex(raw_proxy_token.as_bytes());
    let now_dt = chrono::DateTime::parse_from_rfc3339(&state.now_rfc3339())
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let now_str = now_dt.to_rfc3339();
    let exp_str = (now_dt + Duration::minutes(15)).to_rfc3339();

    if let Err(e) = conn.execute(
        "INSERT INTO org_git_proxy_tokens (token_id, token_sha256, repo_id, member_id, access_mode, expires_at, revoked_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)",
        params![
            token_id,
            token_sha256,
            req.repo_id.trim(),
            caller.member.member_id,
            highest_mode,
            exp_str,
            now_str,
        ],
    ) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e.to_string());
    }

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "git.proxy_operate",
        req.repo_id.trim(),
        "allow",
        format!(
            "action={action}, branch={}, mode={highest_mode}, proxy_token_id={token_id}",
            req.branch.as_deref().unwrap_or("")
        ),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "提交 Git 代理记录失败");
    }

    let org_public_base = compute_org_public_base(&headers);
    let proxy_remote_url = format!(
        "{org_public_base}/v1/org/git/http-proxy/{}",
        req.repo_id.trim()
    );

    ok_json(json!({
        "ok": true,
        "repo_id": req.repo_id.trim(),
        "action": action,
        "branch": req.branch,
        "access_mode": highest_mode,
        "branch_protection": branch_protection_active,
        "proxy_token_id": token_id,
        "proxy_token": raw_proxy_token,
        "expires_at": exp_str,
        "remote_url": remote_url,
        "proxy_remote_url": proxy_remote_url,
        "upstream_credential_brokered": upstream_brokered,
    }))
}

fn compute_org_public_base(headers: &HeaderMap) -> String {
    let forwarded_proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| matches!(s.to_ascii_lowercase().as_str(), "http" | "https"))
        .map(|s| s.to_ascii_lowercase());
    let host_hdr = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let (Some(proto), Some(host)) = (&forwarded_proto, host_hdr) {
        return format!("{proto}://{host}");
    }
    if let Some(env_base) = std::env::var("WPMMCC_ORG_PUBLIC_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
    {
        return env_base;
    }
    if let Some(host) = host_hdr {
        let proto = forwarded_proto.unwrap_or_else(|| {
            if host.ends_with(":443") {
                "https".to_string()
            } else {
                "http".to_string()
            }
        });
        return format!("{proto}://{host}");
    }
    "http://127.0.0.1:8080".to_string()
}

fn git_proxy_unauth_resp(code: &str, msg: impl Into<String>) -> Response {
    let mut resp = err_json(StatusCode::UNAUTHORIZED, code, msg).into_response();
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        header::HeaderValue::from_static("Basic realm=\"FADE Org Git Proxy\""),
    );
    resp
}

fn extract_git_proxy_token_from_headers(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())?
        .trim();
    if raw.is_empty() {
        return None;
    }
    if let Some(rest) = raw
        .strip_prefix("Basic ")
        .or_else(|| raw.strip_prefix("basic "))
    {
        let clean_b64 = rest.trim();
        let decoded_bytes = B64
            .decode(clean_b64)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(clean_b64))
            .ok()?;
        let decoded = String::from_utf8(decoded_bytes).ok()?;
        if let Some((user, pass)) = decoded.split_once(':') {
            let p = pass.trim();
            let u = user.trim();
            if p.starts_with("fade_git_") || !p.is_empty() {
                return Some(p.to_string());
            }
            if !u.is_empty() {
                return Some(u.to_string());
            }
            return None;
        }
        let trimmed = decoded.trim();
        return (!trimmed.is_empty()).then(|| trimmed.to_string());
    }
    if let Some(rest) = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .or_else(|| raw.strip_prefix("token "))
        .or_else(|| raw.strip_prefix("Token "))
    {
        let t = rest.trim();
        return (!t.is_empty()).then(|| t.to_string());
    }
    None
}

fn is_branch_protected_rule(branch: &str, protected_branches: &[String]) -> bool {
    if protected_branches.is_empty() {
        return matches!(branch.to_ascii_lowercase().as_str(), "main" | "master");
    }
    protected_branches.iter().any(|pat| {
        let p = pat.trim();
        if let Some(prefix) = p.strip_suffix('*') {
            branch
                .to_ascii_lowercase()
                .starts_with(&prefix.to_ascii_lowercase())
        } else {
            p.eq_ignore_ascii_case(branch)
        }
    }) || matches!(branch.to_ascii_lowercase().as_str(), "main" | "master")
}

fn extract_receive_pack_updated_refs(
    body: &[u8],
    content_encoding: Option<&str>,
) -> Result<Vec<String>, String> {
    const MAX_HEADER_SCAN_BYTES: usize = 2 << 20;
    let decoded_buf: Vec<u8>;
    let buf: &[u8] = if content_encoding
        .map(|s| s.to_ascii_lowercase().contains("gzip"))
        .unwrap_or(false)
    {
        let mut dec = flate2::read::GzDecoder::new(body).take(MAX_HEADER_SCAN_BYTES as u64);
        let mut out = Vec::new();
        dec.read_to_end(&mut out)
            .map_err(|e| format!("无法解压 git-receive-pack 请求头: {e}"))?;
        decoded_buf = out;
        &decoded_buf
    } else {
        &body[..body.len().min(MAX_HEADER_SCAN_BYTES)]
    };

    if buf.is_empty() {
        return Ok(Vec::new());
    }

    let mut refs = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= buf.len() {
        let len_hex = std::str::from_utf8(&buf[pos..pos + 4])
            .map_err(|_| "无效的 Git pkt-line 长度前缀".to_string())?;
        let pkt_len = usize::from_str_radix(len_hex, 16)
            .map_err(|_| format!("非法的 Git pkt-line 十六进制长度 `{len_hex}`"))?;
        if pkt_len == 0 {
            // 0000 flush-pkt ends the ref-update command block
            break;
        }
        if pkt_len < 4 {
            // 0001 delim-pkt / 0002 response-end-pkt
            pos += 4;
            continue;
        }
        if pos + pkt_len > buf.len() {
            return Err("Git pkt-line 帧截断".to_string());
        }
        let payload = &buf[pos + 4..pos + pkt_len];
        pos += pkt_len;

        let cmd_bytes = match payload.iter().position(|&b| b == 0) {
            Some(idx) => &payload[..idx],
            None => payload,
        };
        let line = std::str::from_utf8(cmd_bytes)
            .map_err(|_| "Git 引用更新帧包含非 UTF-8 内容".to_string())?
            .trim_end_matches(['\r', '\n']);
        if line.is_empty() || line.starts_with("shallow ") || line.starts_with("version ") {
            continue;
        }
        let mut parts = line.splitn(3, ' ');
        let _old_oid = parts.next();
        let _new_oid = parts.next();
        if let Some(refname) = parts.next().map(str::trim).filter(|s| !s.is_empty()) {
            refs.push(refname.to_string());
        }
    }
    Ok(refs)
}

enum UpstreamSmartHttpAuth {
    None,
    Basic {
        username: String,
        token: ZeroizingToken,
    },
    Bearer(ZeroizingToken),
}

fn load_git_smart_http_auth(
    state: &OrgServerState,
    conn: &Connection,
    vault_secret_id: Option<&str>,
    platform: &str,
) -> Result<UpstreamSmartHttpAuth, String> {
    let Some(sid) = vault_secret_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(UpstreamSmartHttpAuth::None);
    };
    let row: Option<(String, String, String)> = conn
        .query_row(
            "SELECT target_id, ciphertext_b64, nonce_b64
             FROM org_vault_secrets
             WHERE secret_id = ?1 AND scope_kind = 'git_platform'",
            params![sid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some((target_id, ct, nonce)) = row else {
        return Ok(UpstreamSmartHttpAuth::None);
    };
    let env = decrypt_secret_envelope(state, sid, "git_platform", &target_id, &ct, &nonce)?;
    let token_val = [
        "api_token",
        "token",
        "access_token",
        "pat",
        "private_token",
        "password",
    ]
    .iter()
    .find_map(|k| {
        env.secret_fields
            .get(*k)
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    })
    .or_else(|| {
        env.secret_fields
            .values()
            .map(String::as_str)
            .map(str::trim)
            .find(|s| !s.is_empty())
            .map(str::to_string)
    });
    let Some(pat) = token_val else {
        return Ok(UpstreamSmartHttpAuth::None);
    };
    let scheme = env
        .metadata
        .get("http_auth_scheme")
        .or_else(|| env.metadata.get("auth_scheme"))
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if scheme == "bearer" {
        return Ok(UpstreamSmartHttpAuth::Bearer(ZeroizingToken(pat)));
    }
    let default_user = if platform.eq_ignore_ascii_case("gitlab") {
        "oauth2"
    } else {
        "x-access-token"
    };
    let username = env
        .metadata
        .get("username")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_user)
        .to_string();
    drop(env);
    Ok(UpstreamSmartHttpAuth::Basic {
        username,
        token: ZeroizingToken(pat),
    })
}

async fn forward_git_smart_http(
    state: OrgServerState,
    headers: HeaderMap,
    raw_repo_id: String,
    subpath: &'static str,
    method: reqwest::Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    let Some(mut raw_proxy_tok) = extract_git_proxy_token_from_headers(&headers) else {
        return git_proxy_unauth_resp(
            "ORG_GIT_PROXY_AUTH_REQUIRED",
            "需要提供 FADE Git 代理令牌 (Basic 或 Bearer fade_git_...)",
        );
    };
    let tok_sha = sha256_hex(raw_proxy_tok.as_bytes());
    wipe_string_in_place(&mut raw_proxy_tok);

    let query_str = uri.query().unwrap_or("").to_string();
    let is_receive_service = subpath == "git-receive-pack"
        || (subpath == "info/refs"
            && query_str
                .split('&')
                .any(|kv| kv.trim() == "service=git-receive-pack"));

    let content_encoding = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let (member_id, resolved_repo_id, remote_url, upstream_auth) = {
        let conn = state.conn.lock().expect("db");

        // Resolve repo_id (allowing optional `.git` suffix on proxy URL)
        let candidate_id = raw_repo_id.trim();
        let find_repo = |rid: &str| {
            conn.query_row(
                "SELECT repo_id, platform, remote_url, default_branch, protected_branches_json, vault_secret_id
                 FROM org_git_repos WHERE repo_id = ?1",
                params![rid],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<String>>(5)?,
                    ))
                },
            )
            .optional()
            .unwrap_or(None)
        };
        let repo_row = find_repo(candidate_id).or_else(|| {
            candidate_id
                .strip_suffix(".git")
                .and_then(find_repo)
        });
        let Some((
            resolved_repo_id,
            platform,
            remote_url,
            default_branch,
            prot_raw,
            vault_secret_id,
        )) = repo_row
        else {
            return err_json(StatusCode::NOT_FOUND, "GIT_REPO_NOT_FOUND", "组织 Git 仓库不存在")
                .into_response();
        };

        struct ProxyTokCheck {
            repo_id: String,
            member_id: String,
            access_mode: String,
            expires_at: String,
            revoked_at: Option<String>,
            mem_status: String,
            grant_json: String,
        }
        let tok_row: Option<ProxyTokCheck> = conn
            .query_row(
                "SELECT t.repo_id, t.member_id, t.access_mode, t.expires_at, t.revoked_at, m.status, m.grant_json
                 FROM org_git_proxy_tokens t
                 JOIN org_members m ON m.member_id = t.member_id
                 WHERE t.token_sha256 = ?1",
                params![tok_sha],
                |r| {
                    Ok(ProxyTokCheck {
                        repo_id: r.get(0)?,
                        member_id: r.get(1)?,
                        access_mode: r.get(2)?,
                        expires_at: r.get(3)?,
                        revoked_at: r.get(4)?,
                        mem_status: r.get(5)?,
                        grant_json: r.get(6)?,
                    })
                },
            )
            .optional()
            .unwrap_or(None);

        let Some(tok_info) = tok_row else {
            return git_proxy_unauth_resp(
                "ORG_GIT_PROXY_TOKEN_INVALID",
                "Git 代理令牌无效",
            );
        };

        if tok_info.revoked_at.is_some() || tok_info.mem_status != "active" {
            return git_proxy_unauth_resp(
                "ORG_GIT_PROXY_TOKEN_REVOKED",
                "Git 代理令牌已随成员撤权或停用立即失效",
            );
        }

        let now = state.now_rfc3339();
        if !matches!(
            (
                chrono::DateTime::parse_from_rfc3339(&tok_info.expires_at),
                chrono::DateTime::parse_from_rfc3339(&now),
            ),
            (Ok(exp), Ok(cur)) if cur < exp
        ) {
            return git_proxy_unauth_resp(
                "ORG_GIT_PROXY_TOKEN_EXPIRED",
                "Git 代理令牌已过期",
            );
        }

        if tok_info.repo_id != resolved_repo_id {
            state.write_audit(
                &conn,
                &tok_info.member_id,
                "git.http_proxy",
                &resolved_repo_id,
                "deny",
                format!("proxy token bound to repo `{}` used on `{resolved_repo_id}`", tok_info.repo_id),
            );
            return err_json(
                StatusCode::FORBIDDEN,
                "ORG_GIT_PROXY_REPO_MISMATCH",
                "Git 代理令牌与目标仓库不匹配",
            )
            .into_response();
        }

        let Ok(member) = serde_json::from_str::<FadeOrgMemberGrant>(&tok_info.grant_json) else {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "GRANT_INVALID",
                "成员授权记录解析失败",
            )
            .into_response();
        };
        if !member.has_action(FadeAction::GitManage) && !is_git_admin(member.role) {
            return err_json(
                StatusCode::FORBIDDEN,
                "ORG_PERMISSION_DENIED",
                "成员缺少 GitManage 权限",
            )
            .into_response();
        }

        let grants = match load_active_git_grants(
            &conn,
            &resolved_repo_id,
            &tok_info.member_id,
            member.department_id.as_deref(),
        ) {
            Ok(g) => g,
            Err(e) => {
                return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e)
                    .into_response();
            }
        };
        if grants.is_empty() && !is_git_admin(member.role) {
            state.write_audit(
                &conn,
                &tok_info.member_id,
                "git.http_proxy",
                &resolved_repo_id,
                "deny",
                "no active org_git_grants during Smart-HTTP access",
            );
            return err_json(
                StatusCode::FORBIDDEN,
                "ORG_GIT_GRANT_DENIED",
                "当前成员对该仓库的 Git 授权已被撤销",
            )
            .into_response();
        }

        if is_receive_service {
            let (lic_state, _) = state.current_license_state(&conn);
            if lic_state == FadeLicenseState::ExpiredRestricted {
                state.write_audit(
                    &conn,
                    &tok_info.member_id,
                    "git.http_proxy_push",
                    &resolved_repo_id,
                    "deny",
                    "B04: blocked git-receive-pack while instance license is expired",
                );
                return err_json(
                    StatusCode::FORBIDDEN,
                    "LICENSE_EXPIRED_MUTATION_RESTRICTED",
                    "B04: 组织实例授权已到期，禁止执行 Git 推送变更",
                )
                .into_response();
            }

            let tok_can_write = matches!(
                tok_info.access_mode.as_str(),
                "write" | "maintainer" | "read_write"
            );
            let grant_can_write = is_git_admin(member.role)
                || grants.iter().any(|g| {
                    matches!(
                        g.access_mode.as_str(),
                        "write" | "maintainer" | "read_write"
                    )
                });
            if !tok_can_write || !grant_can_write {
                state.write_audit(
                    &conn,
                    &tok_info.member_id,
                    "git.http_proxy_push",
                    &resolved_repo_id,
                    "deny",
                    "read-only token or grant denied git-receive-pack",
                );
                return err_json(
                    StatusCode::FORBIDDEN,
                    "ORG_GIT_READONLY_DENIED",
                    "只读 Git 授权禁止执行推送 (git-receive-pack)",
                )
                .into_response();
            }
        }

        if subpath == "git-receive-pack" {
            let protected_branches: Vec<String> =
                serde_json::from_str(&prot_raw).unwrap_or_else(|_| {
                    vec!["main".to_string(), "master".to_string()]
                });
            let branch_protection_active = if grants.is_empty() {
                true
            } else {
                grants.iter().any(|g| g.branch_protection)
            };
            let updated_refs =
                match extract_receive_pack_updated_refs(&body, content_encoding.as_deref()) {
                    Ok(r) => r,
                    Err(msg) => {
                        return err_json(StatusCode::BAD_REQUEST, "INVALID_GIT_PACK_HEADER", msg)
                            .into_response();
                    }
                };
            if branch_protection_active {
                for refname in &updated_refs {
                    let target_branch = if refname == "HEAD" {
                        default_branch.as_str()
                    } else if let Some(b) = refname.strip_prefix("refs/heads/") {
                        b
                    } else {
                        refname.as_str()
                    };
                    if is_branch_protected_rule(target_branch, &protected_branches) {
                        state.write_audit(
                            &conn,
                            &tok_info.member_id,
                            "git.http_proxy_push",
                            &resolved_repo_id,
                            "deny",
                            format!("blocked git-receive-pack push to protected branch `{target_branch}` ({refname})"),
                        );
                        return err_json(
                            StatusCode::FORBIDDEN,
                            "ORG_GIT_BRANCH_PROTECTED",
                            format!(
                                "受保护分支 `{target_branch}` 禁止直接 push，请创建合并请求 (Merge Request) 审批合并"
                            ),
                        )
                        .into_response();
                    }
                }
            }
            state.write_audit(
                &conn,
                &tok_info.member_id,
                "git.http_proxy_push",
                &resolved_repo_id,
                "allow",
                format!("refs={updated_refs:?}"),
            );
        }

        let upstream_auth =
            match load_git_smart_http_auth(&state, &conn, vault_secret_id.as_deref(), &platform) {
                Ok(a) => a,
                Err(e) => {
                    return err_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "VAULT_DECRYPT_FAILED",
                        e,
                    )
                    .into_response();
                }
            };

        (
            tok_info.member_id,
            resolved_repo_id,
            remote_url,
            upstream_auth,
        )
    };

    let client = match build_git_api_http_client() {
        Ok(c) => c,
        Err(e) => {
            drop(upstream_auth);
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_HTTP_CLIENT", e)
                .into_response();
        }
    };

    let clean_base = remote_url.trim().trim_end_matches('/');
    let target_url = if query_str.is_empty() {
        format!("{clean_base}/{subpath}")
    } else {
        format!("{clean_base}/{subpath}?{query_str}")
    };

    let mut req_builder = client
        .request(method, &target_url)
        .header(header::USER_AGENT, "git/2.45.0 (wpmmcc-org-git-proxy)");
    for hdr_name in [
        header::CONTENT_TYPE,
        header::ACCEPT,
        header::CONTENT_ENCODING,
    ] {
        if let Some(val) = headers.get(&hdr_name) {
            req_builder = req_builder.header(hdr_name, val);
        }
    }
    if let Some(gp) = headers.get("git-protocol") {
        req_builder = req_builder.header("Git-Protocol", gp);
    }
    if !body.is_empty() {
        req_builder = req_builder.body(body);
    }

    match &upstream_auth {
        UpstreamSmartHttpAuth::None => {}
        UpstreamSmartHttpAuth::Basic { username, token } => {
            req_builder = req_builder.basic_auth(username, Some(token.as_str()));
        }
        UpstreamSmartHttpAuth::Bearer(token) => {
            req_builder = req_builder.bearer_auth(token.as_str());
        }
    }

    let send_res = req_builder.send().await;

    let scrub_err = |raw: String, auth: &UpstreamSmartHttpAuth| -> String {
        match auth {
            UpstreamSmartHttpAuth::None => raw,
            UpstreamSmartHttpAuth::Basic { token, .. } | UpstreamSmartHttpAuth::Bearer(token) => {
                if token.as_str().is_empty() {
                    raw
                } else {
                    raw.replace(token.as_str(), "[REDACTED]")
                }
            }
        }
    };

    let upstream_resp = match send_res {
        Ok(r) => {
            // Zeroize decrypted PAT immediately after upstream HTTP request completes
            drop(upstream_auth);
            r
        }
        Err(e) => {
            let safe_msg = scrub_err(e.to_string(), &upstream_auth);
            drop(upstream_auth);
            if let Ok(conn) = state.conn.lock() {
                state.write_audit(
                    &conn,
                    &member_id,
                    "git.http_proxy",
                    &resolved_repo_id,
                    "deny",
                    format!("upstream unreachable on {subpath}: {safe_msg}"),
                );
            }
            return err_json(
                StatusCode::BAD_GATEWAY,
                "UPSTREAM_GIT_UNREACHABLE",
                format!("连接上游 Git 仓库失败: {safe_msg}"),
            )
            .into_response();
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::BAD_GATEWAY);
    let upstream_ct = upstream_resp.headers().get(header::CONTENT_TYPE).cloned();
    let upstream_cc = upstream_resp.headers().get(header::CACHE_CONTROL).cloned();
    let resp_bytes = match upstream_resp.bytes().await {
        Ok(b) => b,
        Err(e) => {
            return err_json(
                StatusCode::BAD_GATEWAY,
                "UPSTREAM_GIT_READ_FAILED",
                format!("读取上游 Git 响应失败: {e}"),
            )
            .into_response();
        }
    };

    let mut out = Response::new(Body::from(resp_bytes));
    *out.status_mut() = status;
    if let Some(ct) = upstream_ct {
        out.headers_mut().insert(header::CONTENT_TYPE, ct);
    }
    if let Some(cc) = upstream_cc {
        out.headers_mut().insert(header::CACHE_CONTROL, cc);
    }
    out
}

pub(crate) async fn git_http_proxy_info_refs(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(repo_id): AxumPath<String>,
    uri: Uri,
) -> Response {
    forward_git_smart_http(
        state,
        headers,
        repo_id,
        "info/refs",
        reqwest::Method::GET,
        uri,
        Bytes::new(),
    )
    .await
}

pub(crate) async fn git_http_proxy_upload_pack(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(repo_id): AxumPath<String>,
    uri: Uri,
    body: Bytes,
) -> Response {
    forward_git_smart_http(
        state,
        headers,
        repo_id,
        "git-upload-pack",
        reqwest::Method::POST,
        uri,
        body,
    )
    .await
}

pub(crate) async fn git_http_proxy_receive_pack(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(repo_id): AxumPath<String>,
    uri: Uri,
    body: Bytes,
) -> Response {
    forward_git_smart_http(
        state,
        headers,
        repo_id,
        "git-receive-pack",
        reqwest::Method::POST,
        uri,
        body,
    )
    .await
}

pub(crate) async fn verify_git_proxy_token(
    State(state): State<OrgServerState>,
    Json(req): Json<GitProxyVerifyTokenReq>,
) -> ApiResp {
    let conn = state.conn.lock().expect("db");
    let tok_sha = sha256_hex(req.proxy_token.trim().as_bytes());
    struct TokenRow {
        token_id: String,
        repo_id: String,
        member_id: String,
        access_mode: String,
        expires_at: String,
        revoked_at: Option<String>,
        mem_status: String,
    }
    let row: Option<TokenRow> = conn
        .query_row(
            "SELECT t.token_id, t.repo_id, t.member_id, t.access_mode, t.expires_at, t.revoked_at, m.status
             FROM org_git_proxy_tokens t
             JOIN org_members m ON m.member_id = t.member_id
             WHERE t.token_sha256 = ?1",
            params![tok_sha],
            |r| {
                Ok(TokenRow {
                    token_id: r.get(0)?,
                    repo_id: r.get(1)?,
                    member_id: r.get(2)?,
                    access_mode: r.get(3)?,
                    expires_at: r.get(4)?,
                    revoked_at: r.get(5)?,
                    mem_status: r.get(6)?,
                })
            },
        )
        .optional()
        .unwrap_or(None);

    let Some(TokenRow {
        token_id,
        repo_id,
        member_id,
        access_mode,
        expires_at,
        revoked_at,
        mem_status,
    }) = row
    else {
        return err_json(
            StatusCode::UNAUTHORIZED,
            "ORG_GIT_PROXY_TOKEN_INVALID",
            "Git 代理令牌无效",
        );
    };
    if revoked_at.is_some() || mem_status != "active" {
        return err_json(
            StatusCode::UNAUTHORIZED,
            "ORG_GIT_PROXY_TOKEN_REVOKED",
            "Git 代理令牌已随成员撤权立即失效",
        );
    }
    let now = state.now_rfc3339();
    if !matches!(
        (
            chrono::DateTime::parse_from_rfc3339(&expires_at),
            chrono::DateTime::parse_from_rfc3339(&now),
        ),
        (Ok(exp), Ok(cur)) if cur < exp
    ) {
        return err_json(
            StatusCode::UNAUTHORIZED,
            "ORG_GIT_PROXY_TOKEN_EXPIRED",
            "Git 代理令牌已过期",
        );
    }

    ok_json(json!({
        "ok": true,
        "valid": true,
        "token_id": token_id,
        "repo_id": repo_id,
        "member_id": member_id,
        "access_mode": access_mode,
        "expires_at": expires_at,
    }))
}

pub(crate) async fn list_git_merge_requests(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Query(q): Query<ListMergeRequestsQuery>,
) -> ApiResp {
    let conn = state.conn.lock().expect("db");
    if let Err(e) = init_git_proxy_tables(&conn) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e);
    }
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let is_priv = is_git_admin(caller.member.role);
    if !is_priv && !caller.member.has_action(FadeAction::GitManage) {
        return err_json(StatusCode::FORBIDDEN, "ORG_PERMISSION_DENIED", "无权查看合并请求");
    }

    let query = format!(
        "SELECT {MR_SELECT_COLS} FROM org_git_merge_requests ORDER BY updated_at DESC, mr_id ASC"
    );
    let Ok(mut stmt) = conn.prepare(&query) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "无法查询合并请求");
    };
    let rows: Vec<OrgGitMergeRequestRecord> = match stmt.query_map([], row_to_mr) {
        Ok(r) => r.filter_map(Result::ok).collect(),
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e.to_string()),
    };

    let repo_filter = q.repo_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let merge_requests: Vec<OrgGitMergeRequestRecord> = rows
        .into_iter()
        .filter(|mr| repo_filter.is_none_or(|rid| mr.repo_id == rid))
        .filter(|mr| {
            is_priv
                || load_active_git_grants(
                    &conn,
                    &mr.repo_id,
                    &caller.member.member_id,
                    caller.member.department_id.as_deref(),
                )
                .map(|g| !g.is_empty())
                .unwrap_or(false)
        })
        .collect();

    ok_json(json!({ "ok": true, "merge_requests": merge_requests }))
}

pub(crate) async fn create_git_merge_request(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<CreateMergeRequestReq>,
) -> ApiResp {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "无法开启 MR 事务");
    };
    if let Err(e) = init_git_proxy_tables(&conn) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e);
    }
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::GitManage, false) {
        return r;
    }

    let repo_id = req.repo_id.trim().to_string();
    let repo_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM org_git_repos WHERE repo_id = ?1)",
            params![repo_id],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if !repo_exists {
        return err_json(StatusCode::NOT_FOUND, "GIT_REPO_NOT_FOUND", "组织 Git 仓库不存在");
    }

    let grants = load_active_git_grants(
        &conn,
        &repo_id,
        &caller.member.member_id,
        caller.member.department_id.as_deref(),
    )
    .unwrap_or_default();
    let can_write = is_git_admin(caller.member.role)
        || grants
            .iter()
            .any(|g| matches!(g.access_mode.as_str(), "write" | "maintainer"));
    if !can_write {
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_GIT_READONLY_DENIED",
            "需要 write 或 maintainer 权限才能提交合并请求",
        );
    }

    let title = req.title.trim().to_string();
    if title.is_empty() || title.len() > 200 {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_MR_TITLE", "MR 标题不能为空");
    }
    let source_branch = match validate_branch_name(&req.source_branch) {
        Ok(b) => b,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_BRANCH", msg),
    };
    let target_branch = match validate_branch_name(&req.target_branch) {
        Ok(b) => b,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_BRANCH", msg),
    };
    if source_branch == target_branch {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_MR_BRANCHES",
            "源分支与目标分支不能相同",
        );
    }

    let source_commit_sha =
        match validate_optional_token_id(req.source_commit_sha.as_deref(), "source_commit_sha") {
            Ok(v) => v,
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_COMMIT_SHA", msg),
        };
    let target_commit_sha =
        match validate_optional_token_id(req.target_commit_sha.as_deref(), "target_commit_sha") {
            Ok(v) => v,
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_COMMIT_SHA", msg),
        };
    let diff_sha256 = match validate_optional_token_id(req.diff_sha256.as_deref(), "diff_sha256") {
        Ok(v) => v,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_DIFF_SHA256", msg),
    };
    let merge_method = if req.merge_method.as_deref().map(str::trim).is_some_and(|s| !s.is_empty()) {
        match normalize_merge_method(req.merge_method.as_deref()) {
            Ok(m) => Some(m),
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_MERGE_METHOD", msg),
        }
    } else {
        None
    };
    let upstream_pr_number = req.upstream_pr_number.filter(|&n| n > 0);
    let org_policy_version: u64 = conn
        .query_row(
            "SELECT COALESCE(policy_version, 1) FROM org_singleton WHERE singleton_id = 1",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(1)
        .max(1) as u64;
    let policy_version = req
        .policy_version
        .filter(|&v| v > 0)
        .unwrap_or(org_policy_version);

    let mr_id = format!("omr_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = state.now_rfc3339();
    if let Err(e) = conn.execute(
        "INSERT INTO org_git_merge_requests
            (mr_id, repo_id, title, description, source_branch, target_branch, author_member_id,
             status, approved_by_member_id, merged_at, created_at, updated_at,
             source_commit_sha, target_commit_sha, diff_sha256, policy_version,
             merged_commit_sha, merge_method, upstream_pr_number, upstream_merge_verified,
             merge_operation_id, legacy_unverified, merge_error)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', NULL, NULL, ?8, ?8,
                 ?9, ?10, ?11, ?12, NULL, ?13, ?14, 0, NULL, 0, NULL)",
        params![
            mr_id,
            repo_id,
            title,
            req.description.trim(),
            source_branch,
            target_branch,
            caller.member.member_id,
            now,
            source_commit_sha,
            target_commit_sha,
            diff_sha256,
            policy_version as i64,
            merge_method,
            upstream_pr_number.map(|n| n as i64),
        ],
    ) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e.to_string());
    }

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "git.mr_create",
        &mr_id,
        "allow",
        format!(
            "repo={repo_id}, {source_branch} -> {target_branch}, source_sha={}, pr={:?}",
            source_commit_sha.as_deref().unwrap_or(""),
            upstream_pr_number
        ),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "提交 MR 失败");
    }

    let mr = OrgGitMergeRequestRecord {
        mr_id,
        repo_id,
        title,
        description: req.description.trim().to_string(),
        source_branch,
        target_branch,
        author_member_id: caller.member.member_id,
        status: "pending".to_string(),
        approved_by_member_id: None,
        merged_at: None,
        created_at: now.clone(),
        updated_at: now,
        source_commit_sha,
        target_commit_sha,
        diff_sha256,
        policy_version,
        merged_commit_sha: None,
        merge_method,
        upstream_pr_number,
        upstream_merge_verified: false,
        merge_operation_id: None,
        legacy_unverified: false,
        merge_error: None,
        verification_note: None,
    };
    ok_json(json!({ "ok": true, "merge_request": mr }))
}

struct RepoMergeContext {
    platform: String,
    repo_name: String,
    remote_url: String,
    upstream_url: Option<String>,
    protected_branches: Vec<String>,
    require_merge_approval: bool,
    vault_secret_id: Option<String>,
}

fn load_mr_by_id(conn: &Connection, mr_id: &str) -> Result<Option<OrgGitMergeRequestRecord>, String> {
    let sql = format!("SELECT {MR_SELECT_COLS} FROM org_git_merge_requests WHERE mr_id = ?1");
    conn.query_row(&sql, params![mr_id], row_to_mr)
        .optional()
        .map_err(|e| e.to_string())
}

fn stale_review_err(field: &str, expected: Value, actual: Value) -> ApiResp {
    (
        StatusCode::CONFLICT,
        Json(json!({
            "ok": false,
            "code": "REVIEW_DIFF_STALE",
            "error": format!("审阅快照已过时（{field} 不匹配），请重新审阅最新差异后再批准"),
            "field": field,
            "expected": expected,
            "actual": actual,
        })),
    )
}

pub(crate) async fn approve_git_merge_request(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(mr_id): AxumPath<String>,
    body: Option<Json<ApproveMergeRequestReq>>,
) -> ApiResp {
    let req = body.map(|Json(v)| v).unwrap_or_default();

    let requested_merge_method =
        if req.merge_method.as_deref().map(str::trim).is_some_and(|s| !s.is_empty()) {
            match normalize_merge_method(req.merge_method.as_deref()) {
                Ok(m) => Some(m),
                Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_MERGE_METHOD", msg),
            }
        } else {
            None
        };
    let req_op_id =
        match validate_optional_token_id(req.merge_operation_id.as_deref(), "merge_operation_id") {
            Ok(v) => v,
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_MERGE_OPERATION_ID", msg),
        };
    let timeout_ms = req.upstream_timeout_ms.unwrap_or(15_000).clamp(200, 30_000);

    enum Phase1Plan {
        Immediate(ApiResp),
        VerifyHeadOnly {
            caller_id: String,
            mr: OrgGitMergeRequestRecord,
            endpoint: UpstreamRepoEndpoint,
            token: ZeroizingToken,
            expected_source_sha: Option<String>,
            expected_target_sha: Option<String>,
            emergency_reason: Option<String>,
        },
        ReconcileFirst {
            caller_id: String,
            mr: OrgGitMergeRequestRecord,
            endpoint: UpstreamRepoEndpoint,
            token: ZeroizingToken,
            pr_number: u64,
            op_id: String,
            merge_method: String,
            reconcile_only: bool,
            verify_head_before_retry: bool,
            expected_source_sha: Option<String>,
            expected_target_sha: Option<String>,
            emergency_reason: Option<String>,
        },
        ExecuteUpstreamMerge {
            caller_id: String,
            mr: OrgGitMergeRequestRecord,
            endpoint: UpstreamRepoEndpoint,
            token: ZeroizingToken,
            pr_number: u64,
            op_id: String,
            merge_method: String,
            verify_head_first: bool,
            expected_source_sha: Option<String>,
            expected_target_sha: Option<String>,
            emergency_reason: Option<String>,
        },
    }

    // Phase 1: Validate auth, permissions, self-approval, stale review lock & prepare state (DB lock dropped before any .await!).
    let plan = {
        let mut db = state.conn.lock().expect("db");
        let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "无法开启 MR 审批事务");
        };
        if let Err(e) = init_git_proxy_tables(&conn) {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e);
        }
        let caller = match authenticate_caller(&state, &conn, &headers) {
            Ok(c) => c,
            Err(r) => return r,
        };
        if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::GitManage, false) {
            return r;
        }

        let mut mr = match load_mr_by_id(&conn, &mr_id) {
            Ok(Some(m)) => m,
            Ok(None) => return err_json(StatusCode::NOT_FOUND, "MR_NOT_FOUND", "合并请求不存在"),
            Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e),
        };

        let repo_opt: Option<RepoMergeContext> = conn
            .query_row(
                "SELECT platform, repo_name, remote_url, upstream_url, protected_branches_json,
                        require_merge_approval, vault_secret_id
                 FROM org_git_repos WHERE repo_id = ?1",
                params![mr.repo_id],
                |r| {
                    let prot_raw: String = r.get(4)?;
                    let protected_branches: Vec<String> =
                        serde_json::from_str(&prot_raw).unwrap_or_else(|_| {
                            vec!["main".to_string(), "master".to_string()]
                        });
                    Ok(RepoMergeContext {
                        platform: r.get(0)?,
                        repo_name: r.get(1)?,
                        remote_url: r.get(2)?,
                        upstream_url: r.get(3)?,
                        protected_branches,
                        require_merge_approval: r.get::<_, i64>(5)? != 0,
                        vault_secret_id: r.get(6)?,
                    })
                },
            )
            .optional()
            .unwrap_or(None);
        let Some(repo_ctx) = repo_opt else {
            return err_json(StatusCode::NOT_FOUND, "GIT_REPO_NOT_FOUND", "关联的组织 Git 仓库不存在");
        };

        let grants = load_active_git_grants(
            &conn,
            &mr.repo_id,
            &caller.member.member_id,
            caller.member.department_id.as_deref(),
        )
        .unwrap_or_default();
        let is_reviewer = is_git_admin(caller.member.role)
            || grants
                .iter()
                .any(|g| g.can_approve_merge || g.access_mode == "maintainer");

        if !is_reviewer {
            let _ = state.write_audit_checked(
                &conn,
                &caller.member.member_id,
                "git.mr_approve",
                &mr_id,
                "deny",
                "member lacks merge approval permission",
            );
            let _ = conn.commit();
            return err_json(
                StatusCode::FORBIDDEN,
                "ORG_GIT_APPROVAL_DENIED",
                "仅仓库管理员或指定审阅人可审批并合并该请求",
            );
        }

        // Idempotent replay check: if already merged_verified with matching merge_operation_id (or reconcile_only), return without re-merging!
        if mr.status == "merged_verified" && mr.upstream_merge_verified {
            let same_op = req_op_id
                .as_deref()
                .is_some_and(|op| mr.merge_operation_id.as_deref() == Some(op));
            if same_op || req.reconcile_only {
                return ok_json(json!({
                    "ok": true,
                    "idempotent_replay": true,
                    "merged_verified": true,
                    "status": "merged_verified",
                    "merged_commit_sha": mr.merged_commit_sha,
                    "merge_operation_id": mr.merge_operation_id,
                    "message": "该合并操作已核实完成（幂等返回，未重复合并）",
                    "merge_request": mr,
                }));
            }
            return err_json(
                StatusCode::CONFLICT,
                "MR_ALREADY_FINAL",
                "合并请求已完成上游合并核验 (`merged_verified`)",
            );
        }
        if matches!(mr.status.as_str(), "merged" | "rejected") {
            return err_json(
                StatusCode::CONFLICT,
                "MR_ALREADY_FINAL",
                format!("合并请求已处于终态 `{}`", mr.status),
            );
        }
        if mr.status == "merging" && !req.reconcile_only {
            let same_op = req_op_id
                .as_deref()
                .is_some_and(|op| mr.merge_operation_id.as_deref() == Some(op));
            if !same_op {
                return err_json(
                    StatusCode::CONFLICT,
                    "MERGE_IN_PROGRESS",
                    "合并操作正在执行中，请携带原 merge_operation_id 或 reconcile_only=true 对账",
                );
            }
        }

        let effective_merge_method = requested_merge_method
            .clone()
            .or_else(|| mr.merge_method.clone())
            .unwrap_or_else(|| "merge".to_string());
        let effective_pr_number = req
            .upstream_pr_number
            .filter(|&n| n > 0)
            .or(mr.upstream_pr_number);

        // Protected branch self-approval guard + Owner/Admin emergency override
        let mut emergency_override_reason: Option<String> = None;
        if req.approve && !req.reconcile_only && mr.author_member_id == caller.member.member_id {
            let is_protected_target = repo_ctx
                .protected_branches
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&mr.target_branch))
                || matches!(mr.target_branch.to_ascii_lowercase().as_str(), "main" | "master");

            if is_protected_target {
                if req.emergency_override {
                    if !is_git_admin(caller.member.role) {
                        let _ = state.write_audit_checked(
                            &conn,
                            &caller.member.member_id,
                            "git.mr_approve",
                            &mr_id,
                            "deny",
                            "non-admin attempted emergency_override on protected branch",
                        );
                        let _ = conn.commit();
                        return err_json(
                            StatusCode::FORBIDDEN,
                            "ORG_GIT_SELF_APPROVAL_DENIED",
                            "仅组织所有者或管理员可在受保护分支使用 emergency_override 紧急例外",
                        );
                    }
                    let reason = req.emergency_reason.as_deref().map(str::trim).unwrap_or("");
                    if reason.len() < 4 {
                        return err_json(
                            StatusCode::BAD_REQUEST,
                            "EMERGENCY_REASON_REQUIRED",
                            "受保护分支紧急自审例外必须填写至少 4 字符的 emergency_reason",
                        );
                    }
                    emergency_override_reason = Some(reason.to_string());
                } else {
                    let _ = state.write_audit_checked(
                        &conn,
                        &caller.member.member_id,
                        "git.mr_approve",
                        &mr_id,
                        "deny",
                        format!(
                            "blocked self-approval on protected branch `{}`",
                            mr.target_branch
                        ),
                    );
                    let _ = conn.commit();
                    return err_json(
                        StatusCode::FORBIDDEN,
                        "ORG_GIT_SELF_APPROVAL_DENIED",
                        format!(
                            "受保护分支 `{}` 禁止作者自审自合；管理员紧急例外需显式提供 emergency_override=true 与 emergency_reason",
                            mr.target_branch
                        ),
                    );
                }
            } else if repo_ctx.require_merge_approval
                && !is_git_admin(caller.member.role)
                && grants.iter().any(|g| g.require_merge_approval)
            {
                let _ = state.write_audit_checked(
                    &conn,
                    &caller.member.member_id,
                    "git.mr_approve",
                    &mr_id,
                    "deny",
                    "self-approval denied by merge approval policy",
                );
                let _ = conn.commit();
                return err_json(
                    StatusCode::FORBIDDEN,
                    "ORG_GIT_SELF_APPROVAL_DENIED",
                    "合并审批策略禁止作者自审自合，请由其他审阅人或管理员审批",
                );
            }
        }

        // Handle explicit rejection
        if !req.approve && !req.reconcile_only {
            let now = state.now_rfc3339();
            mr.status = "rejected".to_string();
            mr.approved_by_member_id = Some(caller.member.member_id.clone());
            mr.upstream_merge_verified = false;
            mr.merge_error = req
                .note
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            mr.updated_at = now.clone();
            if let Err(e) = conn.execute(
                "UPDATE org_git_merge_requests
                 SET status = 'rejected', approved_by_member_id = ?1, upstream_merge_verified = 0,
                     merge_error = ?2, updated_at = ?3
                 WHERE mr_id = ?4",
                params![mr.approved_by_member_id, mr.merge_error, mr.updated_at, mr.mr_id],
            ) {
                return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e.to_string());
            }
            if let Err(r) = state.write_audit_checked(
                &conn,
                &caller.member.member_id,
                "git.mr_approve",
                &mr.mr_id,
                "allow",
                format!(
                    "repo={}, status=rejected, note={}",
                    mr.repo_id,
                    req.note.as_deref().unwrap_or("")
                ),
            ) {
                return r;
            }
            if conn.commit().is_err() {
                return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "提交 MR 拒绝失败");
            }
            return ok_json(json!({
                "ok": true,
                "merged_verified": false,
                "status": "rejected",
                "message": "已拒绝该合并请求",
                "merge_request": mr,
            }));
        }

        // Stale review diff / commit / policy version lock
        let is_reconcile_flow = req.reconcile_only
            || matches!(mr.status.as_str(), "unverified_pending_reconcile" | "merging");
        if !is_reconcile_flow {
            if let Some(exp_src) = req
                .expected_source_commit_sha
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && mr.source_commit_sha.as_deref().map(str::trim) != Some(exp_src)
            {
                let _ = state.write_audit_checked(
                    &conn,
                    &caller.member.member_id,
                    "git.mr_approve",
                    &mr.mr_id,
                    "deny",
                    format!(
                        "REVIEW_DIFF_STALE source_commit_sha expected={exp_src} actual={:?}",
                        mr.source_commit_sha
                    ),
                );
                let _ = conn.commit();
                return stale_review_err(
                    "source_commit_sha",
                    json!(exp_src),
                    json!(mr.source_commit_sha),
                );
            }
            if let Some(exp_tgt) = req
                .expected_target_commit_sha
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && mr.target_commit_sha.as_deref().map(str::trim) != Some(exp_tgt)
            {
                let _ = state.write_audit_checked(
                    &conn,
                    &caller.member.member_id,
                    "git.mr_approve",
                    &mr.mr_id,
                    "deny",
                    format!(
                        "REVIEW_DIFF_STALE target_commit_sha expected={exp_tgt} actual={:?}",
                        mr.target_commit_sha
                    ),
                );
                let _ = conn.commit();
                return stale_review_err(
                    "target_commit_sha",
                    json!(exp_tgt),
                    json!(mr.target_commit_sha),
                );
            }
            if let Some(exp_diff) = req
                .expected_diff_sha256
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && mr.diff_sha256.as_deref().map(str::trim) != Some(exp_diff)
            {
                let _ = state.write_audit_checked(
                    &conn,
                    &caller.member.member_id,
                    "git.mr_approve",
                    &mr.mr_id,
                    "deny",
                    format!(
                        "REVIEW_DIFF_STALE diff_sha256 expected={exp_diff} actual={:?}",
                        mr.diff_sha256
                    ),
                );
                let _ = conn.commit();
                return stale_review_err("diff_sha256", json!(exp_diff), json!(mr.diff_sha256));
            }
            if let Some(exp_pv) = req.expected_policy_version {
                let current_org_pv: u64 = conn
                    .query_row(
                        "SELECT COALESCE(policy_version, 1) FROM org_singleton WHERE singleton_id = 1",
                        [],
                        |r| r.get::<_, i64>(0),
                    )
                    .unwrap_or(1)
                    .max(1) as u64;
                if exp_pv != mr.policy_version || current_org_pv > mr.policy_version.max(exp_pv) {
                    let actual_pv = if exp_pv != mr.policy_version {
                        mr.policy_version
                    } else {
                        current_org_pv
                    };
                    let _ = state.write_audit_checked(
                        &conn,
                        &caller.member.member_id,
                        "git.mr_approve",
                        &mr.mr_id,
                        "deny",
                        format!(
                            "REVIEW_DIFF_STALE policy_version expected={exp_pv} actual={actual_pv}"
                        ),
                    );
                    let _ = conn.commit();
                    return stale_review_err("policy_version", json!(exp_pv), json!(actual_pv));
                }
            }
        }

        // Decrypt vault credential in-memory if configured
        let vault_cred = match load_git_vault_token(&state, &conn, repo_ctx.vault_secret_id.as_deref()) {
            Ok(v) => v,
            Err(e) => {
                return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_DECRYPT_FAILED", e);
            }
        };
        let upstream_endpoint_and_token = vault_cred.and_then(|(tok, api_override)| {
            parse_upstream_repo_endpoint(
                &repo_ctx.platform,
                &repo_ctx.repo_name,
                &repo_ctx.remote_url,
                repo_ctx.upstream_url.as_deref(),
                api_override.as_deref(),
            )
            .map(|ep| (ep, tok))
        });

        let expected_source_sha = req
            .expected_source_commit_sha
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| mr.source_commit_sha.clone());
        let expected_target_sha = req
            .expected_target_commit_sha
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| mr.target_commit_sha.clone());

        // Reconcile path when reconcile_only=true or MR is in unverified_pending_reconcile / merging
        if is_reconcile_flow {
            if !req.reconcile_only
                && let (Some(existing), Some(passed)) =
                    (mr.merge_operation_id.as_deref(), req_op_id.as_deref())
                && existing != passed
            {
                return err_json(
                    StatusCode::CONFLICT,
                    "MERGE_OPERATION_ID_MISMATCH",
                    format!(
                        "当前合并请求存在待对账操作 `{existing}`，请使用原 merge_operation_id 对账"
                    ),
                );
            }
            let Some((endpoint, token)) = upstream_endpoint_and_token else {
                return err_json(
                    StatusCode::CONFLICT,
                    "UPSTREAM_EXECUTOR_NOT_CONFIGURED",
                    "未配置上游仓库合并执行器，无法执行上游状态对账",
                );
            };
            let Some(pr_number) = effective_pr_number else {
                return err_json(
                    StatusCode::CONFLICT,
                    "UPSTREAM_PR_REQUIRED",
                    "缺少 upstream_pr_number，无法执行上游状态对账",
                );
            };
            let op_id = mr
                .merge_operation_id
                .clone()
                .or(req_op_id)
                .unwrap_or_else(|| format!("mop_{}", &Uuid::new_v4().simple().to_string()[..16]));
            Phase1Plan::ReconcileFirst {
                caller_id: caller.member.member_id,
                mr,
                endpoint,
                token,
                pr_number,
                op_id,
                merge_method: effective_merge_method,
                reconcile_only: req.reconcile_only,
                verify_head_before_retry: req.verify_upstream_head,
                expected_source_sha,
                expected_target_sha,
                emergency_reason: emergency_override_reason,
            }
        } else if !req.execute_merge {
            // Approve without executing upstream merge
            if req.verify_upstream_head
                && let Some((endpoint, token)) = upstream_endpoint_and_token
            {
                Phase1Plan::VerifyHeadOnly {
                    caller_id: caller.member.member_id,
                    mr,
                    endpoint,
                    token,
                    expected_source_sha,
                    expected_target_sha,
                    emergency_reason: emergency_override_reason,
                }
            } else {
                let now = state.now_rfc3339();
                mr.status = "approved".to_string();
                mr.approved_by_member_id = Some(caller.member.member_id.clone());
                mr.upstream_merge_verified = false;
                mr.merge_error = None;
                mr.updated_at = now.clone();
                if let Err(e) = conn.execute(
                    "UPDATE org_git_merge_requests
                     SET status = 'approved', approved_by_member_id = ?1, upstream_merge_verified = 0,
                         merge_error = NULL, updated_at = ?2
                     WHERE mr_id = ?3",
                    params![mr.approved_by_member_id, mr.updated_at, mr.mr_id],
                ) {
                    return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e.to_string());
                }
                if let Some(ref reason) = emergency_override_reason
                    && let Err(r) = state.write_audit_checked(
                        &conn,
                        &caller.member.member_id,
                        "git.mr_emergency_override",
                        &mr.mr_id,
                        "allow",
                        format!(
                            "repo={}, target_branch={}, reason={reason}",
                            mr.repo_id, mr.target_branch
                        ),
                    )
                {
                    return r;
                }
                if let Err(r) = state.write_audit_checked(
                    &conn,
                    &caller.member.member_id,
                    "git.mr_approve",
                    &mr.mr_id,
                    "allow",
                    format!(
                        "repo={}, status=approved, execute_merge=false, note={}",
                        mr.repo_id,
                        req.note.as_deref().unwrap_or("")
                    ),
                ) {
                    return r;
                }
                if conn.commit().is_err() {
                    return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "提交 MR 审批失败");
                }
                Phase1Plan::Immediate(ok_json(json!({
                    "ok": true,
                    "merged_verified": false,
                    "status": "approved",
                    "message": "已批准，待仓库合并",
                    "merge_request": mr,
                })))
            }
        } else {
            // req.execute_merge == true
            // CRITICAL F02 FIX: If NO real upstream Git host + PR + vault credential is configured,
            // NEVER set status="merged" or merged_at! Stay honestly in status="approved".
            match (upstream_endpoint_and_token, effective_pr_number) {
                (Some((endpoint, token)), Some(pr_number)) => {
                    let op_id = req_op_id
                        .or_else(|| mr.merge_operation_id.clone())
                        .unwrap_or_else(|| {
                            format!("mop_{}", &Uuid::new_v4().simple().to_string()[..16])
                        });
                    if !req.verify_upstream_head {
                        // Persist status='merging' BEFORE calling upstream API!
                        let now = state.now_rfc3339();
                        mr.status = "merging".to_string();
                        mr.approved_by_member_id = Some(caller.member.member_id.clone());
                        mr.merge_method = Some(effective_merge_method.clone());
                        mr.upstream_pr_number = Some(pr_number);
                        mr.merge_operation_id = Some(op_id.clone());
                        mr.upstream_merge_verified = false;
                        mr.merge_error = None;
                        mr.updated_at = now.clone();
                        if let Err(e) = conn.execute(
                            "UPDATE org_git_merge_requests
                             SET status = 'merging', approved_by_member_id = ?1, merge_method = ?2,
                                 upstream_pr_number = ?3, merge_operation_id = ?4,
                                 upstream_merge_verified = 0, merge_error = NULL, updated_at = ?5
                             WHERE mr_id = ?6",
                            params![
                                mr.approved_by_member_id,
                                mr.merge_method,
                                pr_number as i64,
                                op_id,
                                mr.updated_at,
                                mr.mr_id,
                            ],
                        ) {
                            return err_json(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "GIT_STORAGE",
                                e.to_string(),
                            );
                        }
                        if let Some(ref reason) = emergency_override_reason
                            && let Err(r) = state.write_audit_checked(
                                &conn,
                                &caller.member.member_id,
                                "git.mr_emergency_override",
                                &mr.mr_id,
                                "allow",
                                format!(
                                    "repo={}, target_branch={}, reason={reason}",
                                    mr.repo_id, mr.target_branch
                                ),
                            )
                        {
                            return r;
                        }
                        if let Err(r) = state.write_audit_checked(
                            &conn,
                            &caller.member.member_id,
                            "git.mr_merge_started",
                            &mr.mr_id,
                            "allow",
                            format!(
                                "repo={}, platform={}, pr=#{pr_number}, method={effective_merge_method}, op_id={op_id}",
                                mr.repo_id, endpoint.platform
                            ),
                        ) {
                            return r;
                        }
                        if conn.commit().is_err() {
                            return err_json(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "GIT_STORAGE",
                                "提交 MR merging 状态失败",
                            );
                        }
                    }
                    Phase1Plan::ExecuteUpstreamMerge {
                        caller_id: caller.member.member_id,
                        mr,
                        endpoint,
                        token,
                        pr_number,
                        op_id,
                        merge_method: effective_merge_method,
                        verify_head_first: req.verify_upstream_head,
                        expected_source_sha,
                        expected_target_sha,
                        emergency_reason: emergency_override_reason,
                    }
                }
                _ => {
                    let now = state.now_rfc3339();
                    mr.status = "approved".to_string();
                    mr.approved_by_member_id = Some(caller.member.member_id.clone());
                    mr.merged_at = None;
                    mr.upstream_merge_verified = false;
                    mr.merge_error = Some(NO_UPSTREAM_MERGE_ERROR.to_string());
                    mr.updated_at = now.clone();
                    if let Err(e) = conn.execute(
                        "UPDATE org_git_merge_requests
                         SET status = 'approved', approved_by_member_id = ?1, merged_at = NULL,
                             upstream_merge_verified = 0, merge_error = ?2, updated_at = ?3
                         WHERE mr_id = ?4",
                        params![
                            mr.approved_by_member_id,
                            mr.merge_error,
                            mr.updated_at,
                            mr.mr_id,
                        ],
                    ) {
                        return err_json(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "GIT_STORAGE",
                            e.to_string(),
                        );
                    }
                    if let Some(ref reason) = emergency_override_reason
                        && let Err(r) = state.write_audit_checked(
                            &conn,
                            &caller.member.member_id,
                            "git.mr_emergency_override",
                            &mr.mr_id,
                            "allow",
                            format!(
                                "repo={}, target_branch={}, reason={reason}",
                                mr.repo_id, mr.target_branch
                            ),
                        )
                    {
                        return r;
                    }
                    if let Err(r) = state.write_audit_checked(
                        &conn,
                        &caller.member.member_id,
                        "git.mr_approve",
                        &mr.mr_id,
                        "allow",
                        format!(
                            "repo={}, status=approved, merged_verified=false, reason=no_upstream_executor, note={}",
                            mr.repo_id,
                            req.note.as_deref().unwrap_or("")
                        ),
                    ) {
                        return r;
                    }
                    if conn.commit().is_err() {
                        return err_json(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "GIT_STORAGE",
                            "提交 MR 审批失败",
                        );
                    }
                    Phase1Plan::Immediate(ok_json(json!({
                        "ok": true,
                        "merged_verified": false,
                        "status": "approved",
                        "message": NO_UPSTREAM_APPROVED_MSG,
                        "merge_request": mr,
                    })))
                }
            }
        }
    };

    let client = match build_upstream_http_client(timeout_ms) {
        Ok(c) => c,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "UPSTREAM_HTTP_CLIENT", e),
    };

    match plan {
        Phase1Plan::Immediate(resp) => resp,
        Phase1Plan::VerifyHeadOnly {
            caller_id,
            mut mr,
            endpoint,
            token,
            expected_source_sha,
            expected_target_sha,
            emergency_reason,
        } => {
            if let Err(resp) = verify_live_upstream_heads(
                &state,
                &client,
                &caller_id,
                &mr,
                &endpoint,
                &token,
                expected_source_sha.as_deref(),
                expected_target_sha.as_deref(),
            )
            .await
            {
                return resp;
            }
            let mut db = state.conn.lock().expect("db");
            let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
                return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "无法开启审批提交事务");
            };
            let now = state.now_rfc3339();
            mr.status = "approved".to_string();
            mr.approved_by_member_id = Some(caller_id.clone());
            mr.upstream_merge_verified = false;
            mr.merge_error = None;
            mr.updated_at = now;
            if let Err(e) = conn.execute(
                "UPDATE org_git_merge_requests
                 SET status = 'approved', approved_by_member_id = ?1, upstream_merge_verified = 0,
                     merge_error = NULL, updated_at = ?2
                 WHERE mr_id = ?3",
                params![mr.approved_by_member_id, mr.updated_at, mr.mr_id],
            ) {
                return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e.to_string());
            }
            if let Some(ref reason) = emergency_reason
                && let Err(r) = state.write_audit_checked(
                    &conn,
                    &caller_id,
                    "git.mr_emergency_override",
                    &mr.mr_id,
                    "allow",
                    format!(
                        "repo={}, target_branch={}, reason={reason}",
                        mr.repo_id, mr.target_branch
                    ),
                )
            {
                return r;
            }
            if let Err(r) = state.write_audit_checked(
                &conn,
                &caller_id,
                "git.mr_approve",
                &mr.mr_id,
                "allow",
                format!("repo={}, status=approved, live_head_verified=true", mr.repo_id),
            ) {
                return r;
            }
            if conn.commit().is_err() {
                return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "提交 MR 审批失败");
            }
            ok_json(json!({
                "ok": true,
                "merged_verified": false,
                "status": "approved",
                "message": "已批准，待仓库合并",
                "merge_request": mr,
            }))
        }
        Phase1Plan::ReconcileFirst {
            caller_id,
            mr,
            endpoint,
            token,
            pr_number,
            op_id,
            merge_method,
            reconcile_only,
            verify_head_before_retry,
            expected_source_sha,
            expected_target_sha,
            emergency_reason,
        } => {
            match readback_verify_upstream_merge(
                &client,
                &endpoint,
                &token,
                pr_number,
                &mr.target_branch,
                None,
            )
            .await
            {
                UpstreamReadbackResult::Verified {
                    merged_commit_sha,
                    target_branch_head_sha,
                } => {
                    persist_verified_merge(
                        &state,
                        &caller_id,
                        mr,
                        &endpoint.platform,
                        pr_number,
                        &merge_method,
                        &op_id,
                        &merged_commit_sha,
                        &target_branch_head_sha,
                        true,
                    )
                }
                UpstreamReadbackResult::UnverifiedError(err_msg) => {
                    persist_unverified_timeout(
                        &state,
                        &caller_id,
                        mr,
                        &op_id,
                        &err_msg,
                        StatusCode::GATEWAY_TIMEOUT,
                        "MERGE_UNVERIFIED_TIMEOUT",
                    )
                }
                UpstreamReadbackResult::NotMerged => {
                    if reconcile_only {
                        return ok_json(json!({
                            "ok": true,
                            "reconciled": false,
                            "merged_verified": false,
                            "status": mr.status,
                            "merge_operation_id": op_id,
                            "message": "上游 PR 尚未合并，未触发重复合并",
                            "merge_request": mr,
                        }));
                    }
                    // Confirmed upstream did NOT merge; proceed safely with merge execution using the same merge_operation_id.
                    execute_merge_phase2(
                        &state,
                        &client,
                        &caller_id,
                        mr,
                        &endpoint,
                        &token,
                        pr_number,
                        &op_id,
                        &merge_method,
                        verify_head_before_retry,
                        true,
                        expected_source_sha.as_deref(),
                        expected_target_sha.as_deref(),
                        emergency_reason.as_deref(),
                    )
                    .await
                }
            }
        }
        Phase1Plan::ExecuteUpstreamMerge {
            caller_id,
            mr,
            endpoint,
            token,
            pr_number,
            op_id,
            merge_method,
            verify_head_first,
            expected_source_sha,
            expected_target_sha,
            emergency_reason,
        } => {
            execute_merge_phase2(
                &state,
                &client,
                &caller_id,
                mr,
                &endpoint,
                &token,
                pr_number,
                &op_id,
                &merge_method,
                verify_head_first,
                verify_head_first,
                expected_source_sha.as_deref(),
                expected_target_sha.as_deref(),
                emergency_reason.as_deref(),
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn verify_live_upstream_heads(
    state: &OrgServerState,
    client: &reqwest::Client,
    caller_id: &str,
    mr: &OrgGitMergeRequestRecord,
    endpoint: &UpstreamRepoEndpoint,
    token: &ZeroizingToken,
    expected_source_sha: Option<&str>,
    expected_target_sha: Option<&str>,
) -> Result<(), ApiResp> {
    if let Some(exp_src) = expected_source_sha.map(str::trim).filter(|s| !s.is_empty()) {
        let live_src = match fetch_upstream_branch_head(client, endpoint, token, &mr.source_branch).await {
            Ok(sha) => sha,
            Err(e) => {
                return Err(err_json(
                    StatusCode::BAD_GATEWAY,
                    "UPSTREAM_HEAD_CHECK_FAILED",
                    e,
                ));
            }
        };
        if live_src != exp_src {
            let conn = state.conn.lock().expect("db");
            state.write_audit(
                &conn,
                caller_id,
                "git.mr_approve",
                &mr.mr_id,
                "deny",
                format!("REVIEW_DIFF_STALE upstream_source_head expected={exp_src} actual={live_src}"),
            );
            return Err(stale_review_err(
                "upstream_source_head",
                json!(exp_src),
                json!(live_src),
            ));
        }
    }
    if let Some(exp_tgt) = expected_target_sha.map(str::trim).filter(|s| !s.is_empty()) {
        let live_tgt = match fetch_upstream_branch_head(client, endpoint, token, &mr.target_branch).await {
            Ok(sha) => sha,
            Err(e) => {
                return Err(err_json(
                    StatusCode::BAD_GATEWAY,
                    "UPSTREAM_HEAD_CHECK_FAILED",
                    e,
                ));
            }
        };
        if live_tgt != exp_tgt {
            let conn = state.conn.lock().expect("db");
            state.write_audit(
                &conn,
                caller_id,
                "git.mr_approve",
                &mr.mr_id,
                "deny",
                format!("REVIEW_DIFF_STALE upstream_target_head expected={exp_tgt} actual={live_tgt}"),
            );
            return Err(stale_review_err(
                "upstream_target_head",
                json!(exp_tgt),
                json!(live_tgt),
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn execute_merge_phase2(
    state: &OrgServerState,
    client: &reqwest::Client,
    caller_id: &str,
    mut mr: OrgGitMergeRequestRecord,
    endpoint: &UpstreamRepoEndpoint,
    token: &ZeroizingToken,
    pr_number: u64,
    op_id: &str,
    merge_method: &str,
    verify_head_first: bool,
    need_persist_merging: bool,
    expected_source_sha: Option<&str>,
    expected_target_sha: Option<&str>,
    emergency_reason: Option<&str>,
) -> ApiResp {
    if verify_head_first
        && let Err(resp) = verify_live_upstream_heads(
            state,
            client,
            caller_id,
            &mr,
            endpoint,
            token,
            expected_source_sha,
            expected_target_sha,
        )
        .await
    {
        return resp;
    }

    if need_persist_merging {
        let mut db = state.conn.lock().expect("db");
        let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "无法写入 merging 状态");
        };
        let now = state.now_rfc3339();
        mr.status = "merging".to_string();
        mr.approved_by_member_id = Some(caller_id.to_string());
        mr.merge_method = Some(merge_method.to_string());
        mr.upstream_pr_number = Some(pr_number);
        mr.merge_operation_id = Some(op_id.to_string());
        mr.upstream_merge_verified = false;
        mr.merge_error = None;
        mr.updated_at = now;
        if let Err(e) = conn.execute(
            "UPDATE org_git_merge_requests
             SET status = 'merging', approved_by_member_id = ?1, merge_method = ?2,
                 upstream_pr_number = ?3, merge_operation_id = ?4,
                 upstream_merge_verified = 0, merge_error = NULL, updated_at = ?5
             WHERE mr_id = ?6",
            params![
                mr.approved_by_member_id,
                mr.merge_method,
                pr_number as i64,
                op_id,
                mr.updated_at,
                mr.mr_id,
            ],
        ) {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e.to_string());
        }
        if let Some(reason) = emergency_reason
            && let Err(r) = state.write_audit_checked(
                &conn,
                caller_id,
                "git.mr_emergency_override",
                &mr.mr_id,
                "allow",
                format!(
                    "repo={}, target_branch={}, reason={reason}",
                    mr.repo_id, mr.target_branch
                ),
            )
        {
            return r;
        }
        if let Err(r) = state.write_audit_checked(
            &conn,
            caller_id,
            "git.mr_merge_started",
            &mr.mr_id,
            "allow",
            format!(
                "repo={}, platform={}, pr=#{pr_number}, method={merge_method}, op_id={op_id}",
                mr.repo_id, endpoint.platform
            ),
        ) {
            return r;
        }
        if conn.commit().is_err() {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "提交 merging 状态失败");
        }
    }

    match execute_upstream_merge(
        client,
        endpoint,
        token,
        pr_number,
        merge_method,
        mr.source_commit_sha.as_deref(),
        &mr.title,
    )
    .await
    {
        UpstreamMergeCallResult::Accepted { merge_resp_sha } => {
            match readback_verify_upstream_merge(
                client,
                endpoint,
                token,
                pr_number,
                &mr.target_branch,
                merge_resp_sha.as_deref(),
            )
            .await
            {
                UpstreamReadbackResult::Verified {
                    merged_commit_sha,
                    target_branch_head_sha,
                } => persist_verified_merge(
                    state,
                    caller_id,
                    mr,
                    &endpoint.platform,
                    pr_number,
                    merge_method,
                    op_id,
                    &merged_commit_sha,
                    &target_branch_head_sha,
                    false,
                ),
                UpstreamReadbackResult::NotMerged => persist_unverified_timeout(
                    state,
                    caller_id,
                    mr,
                    op_id,
                    "上游返回 2xx 但回读 PR 仍未显示已合并，请稍后使用原 merge_operation_id 对账",
                    StatusCode::GATEWAY_TIMEOUT,
                    "MERGE_UNVERIFIED_TIMEOUT",
                ),
                UpstreamReadbackResult::UnverifiedError(err_msg) => persist_unverified_timeout(
                    state,
                    caller_id,
                    mr,
                    op_id,
                    &err_msg,
                    StatusCode::GATEWAY_TIMEOUT,
                    "MERGE_UNVERIFIED_TIMEOUT",
                ),
            }
        }
        UpstreamMergeCallResult::Conflict(reason) => {
            let mut db = state.conn.lock().expect("db");
            let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
                return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "无法保存冲突状态");
            };
            let now = state.now_rfc3339();
            mr.status = "conflict".to_string();
            mr.upstream_merge_verified = false;
            mr.merge_error = Some(reason.clone());
            mr.updated_at = now;
            let _ = conn.execute(
                "UPDATE org_git_merge_requests
                 SET status = 'conflict', upstream_merge_verified = 0, merge_error = ?1, updated_at = ?2
                 WHERE mr_id = ?3",
                params![mr.merge_error, mr.updated_at, mr.mr_id],
            );
            let _ = state.write_audit_checked(
                &conn,
                caller_id,
                "git.mr_merge_conflict",
                &mr.mr_id,
                "deny",
                format!("repo={}, pr=#{pr_number}, detail={reason}", mr.repo_id),
            );
            let _ = conn.commit();
            (
                StatusCode::CONFLICT,
                Json(json!({
                    "ok": false,
                    "code": "MERGE_CONFLICT",
                    "error": reason,
                    "status": "conflict",
                    "merged_verified": false,
                    "merge_operation_id": op_id,
                    "merge_request": mr,
                })),
            )
        }
        UpstreamMergeCallResult::AuthDenied(reason) => {
            let mut db = state.conn.lock().expect("db");
            let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
                return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "无法保存鉴权拒绝状态");
            };
            let now = state.now_rfc3339();
            mr.status = "rejected".to_string();
            mr.upstream_merge_verified = false;
            mr.merge_error = Some(reason.clone());
            mr.updated_at = now;
            let _ = conn.execute(
                "UPDATE org_git_merge_requests
                 SET status = 'rejected', upstream_merge_verified = 0, merge_error = ?1, updated_at = ?2
                 WHERE mr_id = ?3",
                params![mr.merge_error, mr.updated_at, mr.mr_id],
            );
            let _ = state.write_audit_checked(
                &conn,
                caller_id,
                "git.mr_merge_auth_denied",
                &mr.mr_id,
                "deny",
                format!("repo={}, pr=#{pr_number}, detail={reason}", mr.repo_id),
            );
            let _ = conn.commit();
            (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "ok": false,
                    "code": "UPSTREAM_AUTH_DENIED",
                    "error": reason,
                    "status": "rejected",
                    "merged_verified": false,
                    "merge_operation_id": op_id,
                    "merge_request": mr,
                })),
            )
        }
        UpstreamMergeCallResult::TimeoutOrTransport(reason) => persist_unverified_timeout(
            state,
            caller_id,
            mr,
            op_id,
            &reason,
            StatusCode::GATEWAY_TIMEOUT,
            "MERGE_UNVERIFIED_TIMEOUT",
        ),
        UpstreamMergeCallResult::OtherUnverified { status, detail } => {
            let resp_status = if status == 504 {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            };
            let code = if status == 504 {
                "MERGE_UNVERIFIED_TIMEOUT"
            } else {
                "UPSTREAM_MERGE_UNVERIFIED"
            };
            persist_unverified_timeout(state, caller_id, mr, op_id, &detail, resp_status, code)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn persist_verified_merge(
    state: &OrgServerState,
    caller_id: &str,
    mut mr: OrgGitMergeRequestRecord,
    platform: &str,
    pr_number: u64,
    merge_method: &str,
    op_id: &str,
    merged_commit_sha: &str,
    target_branch_head_sha: &str,
    reconciled: bool,
) -> ApiResp {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "无法持久化合并核验结果");
    };
    let now = state.now_rfc3339();
    mr.status = "merged_verified".to_string();
    mr.approved_by_member_id = Some(caller_id.to_string());
    mr.merged_at = Some(now.clone());
    mr.merged_commit_sha = Some(merged_commit_sha.to_string());
    mr.merge_method = Some(merge_method.to_string());
    mr.upstream_pr_number = Some(pr_number);
    mr.upstream_merge_verified = true;
    mr.merge_operation_id = Some(op_id.to_string());
    mr.legacy_unverified = false;
    mr.merge_error = None;
    mr.verification_note = None;
    mr.updated_at = now;

    if let Err(e) = conn.execute(
        "UPDATE org_git_merge_requests
         SET status = 'merged_verified', approved_by_member_id = ?1, merged_at = ?2,
             merged_commit_sha = ?3, merge_method = ?4, upstream_pr_number = ?5,
             upstream_merge_verified = 1, merge_operation_id = ?6,
             legacy_unverified = 0, merge_error = NULL, updated_at = ?7
         WHERE mr_id = ?8",
        params![
            mr.approved_by_member_id,
            mr.merged_at,
            mr.merged_commit_sha,
            mr.merge_method,
            pr_number as i64,
            op_id,
            mr.updated_at,
            mr.mr_id,
        ],
    ) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", e.to_string());
    }

    let audit_action = if reconciled {
        "git.mr_merge_reconciled"
    } else {
        "git.mr_merge_verified"
    };
    if let Err(r) = state.write_audit_checked(
        &conn,
        caller_id,
        audit_action,
        &mr.mr_id,
        "allow",
        format!(
            "repo={}, platform={platform}, pr=#{pr_number}, method={merge_method}, merged_commit_sha={merged_commit_sha}, target_head={target_branch_head_sha}, op_id={op_id}",
            mr.repo_id
        ),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "提交合并核验事务失败");
    }

    ok_json(json!({
        "ok": true,
        "reconciled": reconciled,
        "merged_verified": true,
        "status": "merged_verified",
        "merged_commit_sha": merged_commit_sha,
        "target_branch_head_sha": target_branch_head_sha,
        "merge_operation_id": op_id,
        "message": if reconciled {
            "对账确认上游已完成合并并核验目标分支提交（未重复合并）"
        } else {
            "已在上游仓库完成合并并回读核验目标分支提交"
        },
        "merge_request": mr,
    }))
}

fn persist_unverified_timeout(
    state: &OrgServerState,
    caller_id: &str,
    mut mr: OrgGitMergeRequestRecord,
    op_id: &str,
    reason: &str,
    status_code: StatusCode,
    err_code: &str,
) -> ApiResp {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "无法持久化待对账状态");
    };
    let now = state.now_rfc3339();
    mr.status = "unverified_pending_reconcile".to_string();
    mr.upstream_merge_verified = false;
    mr.merge_operation_id = Some(op_id.to_string());
    mr.merge_error = Some(reason.to_string());
    mr.updated_at = now;
    let _ = conn.execute(
        "UPDATE org_git_merge_requests
         SET status = 'unverified_pending_reconcile', upstream_merge_verified = 0,
             merge_operation_id = ?1, merge_error = ?2, updated_at = ?3
         WHERE mr_id = ?4",
        params![op_id, mr.merge_error, mr.updated_at, mr.mr_id],
    );
    let _ = state.write_audit_checked(
        &conn,
        caller_id,
        "git.mr_merge_unverified_timeout",
        &mr.mr_id,
        "deny",
        format!("repo={}, op_id={op_id}, detail={reason}", mr.repo_id),
    );
    let _ = conn.commit();
    (
        status_code,
        Json(json!({
            "ok": false,
            "code": err_code,
            "error": reason,
            "status": "unverified_pending_reconcile",
            "merged_verified": false,
            "merge_operation_id": op_id,
            "merge_request": mr,
        })),
    )
}

pub(crate) async fn deploy_org_gitea(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<DeployOrgGiteaReq>,
) -> ApiResp {
    let image = req
        .image
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(PINNED_GITEA_IMAGE)
        .to_string();
    if image.ends_with(":latest") || !image.starts_with("gitea/gitea:") {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_GITEA_IMAGE",
            format!("自托管 Gitea 必须使用固定 MIT 镜像标签（默认 `{PINNED_GITEA_IMAGE}`，禁止 `:latest`）"),
        );
    }

    let container_name = req
        .container_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("wpmmcc-org-gitea")
        .to_string();
    let stack_slug = match validate_safe_id(&container_name, "container_name") {
        Ok(s) => s,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_CONTAINER_NAME", msg),
    };
    let http_port = req.http_port.unwrap_or(3000);
    let ssh_port = req.ssh_port.unwrap_or(2222);
    if http_port == 0 || ssh_port == 0 || http_port == ssh_port {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_GITEA_PORTS",
            "Gitea HTTP 与 SSH 端口必须非零且互不相同",
        );
    }
    let root_url = req
        .root_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("http://127.0.0.1:{http_port}"));

    let compose_yaml = format!(
        "services:\n  gitea:\n    image: {image}\n    container_name: {stack_slug}\n    restart: unless-stopped\n    environment:\n      - USER_UID=1000\n      - USER_GID=1000\n      - GITEA__server__ROOT_URL={root_url}\n      - GITEA__security__INSTALL_LOCK=true\n    ports:\n      - \"127.0.0.1:{http_port}:3000\"\n      - \"127.0.0.1:{ssh_port}:22\"\n    volumes:\n      - gitea_data:/data\nvolumes:\n  gitea_data:\n"
    );
    if let Err(err) = validate_compose_file_text(&compose_yaml, None) {
        return err_json(
            StatusCode::BAD_REQUEST,
            "COMPOSE_SECURITY_BLOCKED",
            format!("Gitea Compose 安全校验失败: {err}"),
        );
    }

    let (caller, target_auth_opt) = {
        let conn = state.conn.lock().expect("db");
        let caller = match authenticate_caller(&state, &conn, &headers) {
            Ok(c) => c,
            Err(r) => return r,
        };
        if !is_git_admin(caller.member.role) && !caller.member.has_action(FadeAction::HostManage) {
            return err_json(
                StatusCode::FORBIDDEN,
                "ORG_PERMISSION_DENIED",
                "仅管理员或主机运维人员可一键部署自托管 Gitea",
            );
        }
        if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::GitManage, false) {
            return r;
        }
        let host_id = req.host_id.trim();
        if !is_git_admin(caller.member.role) {
            let granted = check_member_host_grant(
                &conn,
                &caller.member.member_id,
                caller.member.department_id.as_deref(),
                host_id,
                "deploy",
            )
            .unwrap_or(false);
            if !granted {
                return err_json(
                    StatusCode::FORBIDDEN,
                    "ORG_HOST_GRANT_DENIED",
                    "当前成员无权在该主机部署 Gitea",
                );
            }
        }
        if req.dry_run {
            (caller, None)
        } else {
            let (target, auth) = match load_host_ssh_target_and_auth_pub(&state, &conn, host_id) {
                Ok(Ok(pair)) => pair,
                Ok(Err((st, code, msg))) => return err_json(st, code, msg),
                Err(r) => return r,
            };
            (caller, Some((target, auth)))
        }
    };

    let mut ssh_stdout = String::new();
    let mut ssh_stderr = String::new();
    if let Some((target, auth)) = target_auth_opt {
        let mut sess = match SshClientSession::connect(&target, &auth).await {
            Ok(s) => s,
            Err(e) => {
                return err_json(StatusCode::BAD_GATEWAY, "BASTION_SSH_FAILED", e.to_string());
            }
        };
        let stack_dir = format!("/opt/wpmmcc/bastion/{stack_slug}");
        if let Err(e) = sess.ensure_remote_dir(&stack_dir, Some(&auth)).await {
            sess.close().await;
            return err_json(StatusCode::BAD_GATEWAY, "BASTION_SSH_FAILED", e.to_string());
        }
        let compose_path = format!("{stack_dir}/docker-compose.yml");
        if let Err(e) = sess.sftp_write_file(&compose_path, compose_yaml.as_bytes()).await {
            sess.close().await;
            return err_json(StatusCode::BAD_GATEWAY, "BASTION_SFTP_FAILED", e.to_string());
        }
        let compose_images = wpmmcc_env_providers::extract_compose_images_from_yaml(&compose_yaml);
        if !compose_images.is_empty() {
            let intranet_mirror = std::env::var("WPMMCC_INTRANET_DOCKER_MIRROR").ok();
            if let Err(e) = wpmmcc_remote_deploy::image_pull::ensure_remote_images_smart(
                &mut sess,
                &target,
                &auth,
                &compose_images,
                "auto",
                None,
                intranet_mirror.as_deref(),
                false,
            )
            .await
            {
                sess.close().await;
                return err_json(StatusCode::BAD_GATEWAY, "GITEA_IMAGE_PULL_FAILED", e.to_string());
            }
        }
        let cmd = format!(
            "docker compose -f {} -p {} up -d --remove-orphans",
            shell_single_quote(&compose_path),
            shell_single_quote(&format!("wpmmcc-bastion-{stack_slug}")),
        );
        let out = sess.exec_redacted(&cmd, Some(&auth)).await;
        sess.close().await;
        match out {
            Ok(o) => {
                ssh_stdout = scrub_and_truncate(&o.stdout, Some(&auth), 16384);
                ssh_stderr = scrub_and_truncate(&o.stderr, Some(&auth), 16384);
                if o.exit_code != 0 {
                    return err_json(
                        StatusCode::BAD_GATEWAY,
                        "GITEA_DEPLOY_FAILED",
                        format!("Gitea 容器启动失败 (exit={}): {ssh_stderr}", o.exit_code),
                    );
                }
            }
            Err(e) => {
                return err_json(StatusCode::BAD_GATEWAY, "BASTION_SSH_FAILED", e.to_string());
            }
        }
    }

    let conn = state.conn.lock().expect("db");
    state.write_audit(
        &conn,
        &caller.member.member_id,
        "git.gitea_deploy",
        req.host_id.trim(),
        "allow",
        format!(
            "Deployed MIT Gitea `{image}` on host `{}` (http_port={http_port}, ssh_port={ssh_port}, dry_run={})",
            req.host_id.trim(),
            req.dry_run
        ),
    );

    ok_json(json!({
        "ok": true,
        "host_id": req.host_id.trim(),
        "container_name": stack_slug,
        "image": image,
        "license": "MIT",
        "http_port": http_port,
        "ssh_port": ssh_port,
        "root_url": root_url,
        "admin_username": req.admin_username.unwrap_or_else(|| "gitea_admin".to_string()),
        "compose_yaml": compose_yaml,
        "dry_run": req.dry_run,
        "stdout_redacted": ssh_stdout,
        "stderr_redacted": ssh_stderr,
    }))
}
