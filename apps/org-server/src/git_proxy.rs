//! Organization Git Governance, Vault Proxy & One-Click MIT Gitea Deploy (`Phase 2D-M2`, Decision #17).
//!
//! - Manages `org_git_repos`, `org_git_grants` (`read` | `write` | `maintainer`, `branch_protection`,
//!   `require_merge_approval`), `org_git_merge_requests`, and short-lived `org_git_proxy_tokens`
//!   (all revoked immediately on 5-step member revocation).
//! - `POST /v1/org/git/proxy/operate` enforces `FadeAction::GitManage`, active license (`B04`),
//!   `write` grant for `push`, and blocks direct push to protected branches (`main`/`master` or
//!   repo-configured `protected_branches`) when `branch_protection == true`.
//! - `POST /v1/org/git/gitea/deploy` deploys pinned MIT Gitea (`gitea/gitea:1.22.6`) via `russh` Bastion.

use axum::{
    Json,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode},
};
use chrono::{Duration, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;
use wpmmcc_protocol::{
    FadeAction, FadeOrgRole, GitPlatformAuth, OrgGitGrantRecord, OrgGitMergeRequestRecord,
    OrgGitRepoRecord,
};
use wpmmcc_recipe_parser::validate_compose_file_text;
use wpmmcc_remote_deploy::ssh::{SshClientSession, shell_single_quote};

use crate::bastion::{load_host_ssh_target_and_auth_pub, scrub_and_truncate};
use crate::vault::{check_member_host_grant, decrypt_secret_envelope, wipe_string_in_place};
use crate::{
    ApiResp, OrgServerState, authenticate_caller, enforce_org_action, err_json, ok_json, sha256_hex,
};

pub const PINNED_GITEA_IMAGE: &str = "gitea/gitea:1.22.6";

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
}

#[derive(Debug, Deserialize)]
pub(crate) struct ApproveMergeRequestReq {
    #[serde(default = "default_true_bool")]
    pub approve: bool,
    #[serde(default = "default_true_bool")]
    pub execute_merge: bool,
    #[serde(default)]
    pub note: Option<String>,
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

fn row_to_mr(r: &rusqlite::Row<'_>) -> rusqlite::Result<OrgGitMergeRequestRecord> {
    Ok(OrgGitMergeRequestRecord {
        mr_id: r.get(0)?,
        repo_id: r.get(1)?,
        title: r.get(2)?,
        description: r.get(3)?,
        source_branch: r.get(4)?,
        target_branch: r.get(5)?,
        author_member_id: r.get(6)?,
        status: r.get(7)?,
        approved_by_member_id: r.get(8)?,
        merged_at: r.get(9)?,
        created_at: r.get(10)?,
        updated_at: r.get(11)?,
    })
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
            (repo_id, organization_id, provider_kind, platform, repo_name, remote_url, default_branch,
             protected_branches_json, require_merge_approval, vault_secret_id, host_id, created_by, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
         ON CONFLICT(repo_id) DO UPDATE SET
            provider_kind = excluded.provider_kind,
            platform = excluded.platform,
            repo_name = excluded.repo_name,
            remote_url = excluded.remote_url,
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
        "upstream_credential_brokered": upstream_brokered,
    }))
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
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let is_priv = is_git_admin(caller.member.role);
    if !is_priv && !caller.member.has_action(FadeAction::GitManage) {
        return err_json(StatusCode::FORBIDDEN, "ORG_PERMISSION_DENIED", "无权查看合并请求");
    }

    let Ok(mut stmt) = conn.prepare(
        "SELECT mr_id, repo_id, title, description, source_branch, target_branch, author_member_id,
                status, approved_by_member_id, merged_at, created_at, updated_at
         FROM org_git_merge_requests ORDER BY updated_at DESC, mr_id ASC",
    ) else {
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

    let mr_id = format!("omr_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = state.now_rfc3339();
    if let Err(e) = conn.execute(
        "INSERT INTO org_git_merge_requests
            (mr_id, repo_id, title, description, source_branch, target_branch, author_member_id, status, approved_by_member_id, merged_at, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'open', NULL, NULL, ?8, ?8)",
        params![
            mr_id,
            repo_id,
            title,
            req.description.trim(),
            source_branch,
            target_branch,
            caller.member.member_id,
            now,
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
        format!("repo={repo_id}, {source_branch} -> {target_branch}"),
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
        status: "open".to_string(),
        approved_by_member_id: None,
        merged_at: None,
        created_at: now.clone(),
        updated_at: now,
    };
    ok_json(json!({ "ok": true, "merge_request": mr }))
}

pub(crate) async fn approve_git_merge_request(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(mr_id): AxumPath<String>,
    body: Option<Json<ApproveMergeRequestReq>>,
) -> ApiResp {
    let req = body
        .map(|Json(v)| v)
        .unwrap_or(ApproveMergeRequestReq {
            approve: true,
            execute_merge: true,
            note: None,
        });

    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "无法开启 MR 审批事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::GitManage, false) {
        return r;
    }

    let mr_opt: Option<OrgGitMergeRequestRecord> = conn
        .query_row(
            "SELECT mr_id, repo_id, title, description, source_branch, target_branch, author_member_id,
                    status, approved_by_member_id, merged_at, created_at, updated_at
             FROM org_git_merge_requests WHERE mr_id = ?1",
            params![mr_id],
            row_to_mr,
        )
        .optional()
        .unwrap_or(None);
    let Some(mut mr) = mr_opt else {
        return err_json(StatusCode::NOT_FOUND, "MR_NOT_FOUND", "合并请求不存在");
    };
    if mr.status == "merged" || mr.status == "rejected" {
        return err_json(
            StatusCode::CONFLICT,
            "MR_ALREADY_FINAL",
            format!("合并请求已处于终态 `{}`", mr.status),
        );
    }

    let repo_require_approval: bool = conn
        .query_row(
            "SELECT require_merge_approval FROM org_git_repos WHERE repo_id = ?1",
            params![mr.repo_id],
            |r| Ok(r.get::<_, i64>(0)? != 0),
        )
        .unwrap_or(true);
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
    if repo_require_approval
        && mr.author_member_id == caller.member.member_id
        && !is_git_admin(caller.member.role)
        && grants.iter().any(|g| g.require_merge_approval)
    {
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_GIT_SELF_APPROVAL_DENIED",
            "合并审批策略禁止作者自审自合，请由其他审阅人或管理员审批",
        );
    }

    let now = state.now_rfc3339();
    if !req.approve {
        mr.status = "rejected".to_string();
        mr.approved_by_member_id = Some(caller.member.member_id.clone());
        mr.updated_at = now.clone();
    } else if req.execute_merge {
        mr.status = "merged".to_string();
        mr.approved_by_member_id = Some(caller.member.member_id.clone());
        mr.merged_at = Some(now.clone());
        mr.updated_at = now.clone();
    } else {
        mr.status = "approved".to_string();
        mr.approved_by_member_id = Some(caller.member.member_id.clone());
        mr.updated_at = now.clone();
    }

    if let Err(e) = conn.execute(
        "UPDATE org_git_merge_requests
         SET status = ?1, approved_by_member_id = ?2, merged_at = ?3, updated_at = ?4
         WHERE mr_id = ?5",
        params![
            mr.status,
            mr.approved_by_member_id,
            mr.merged_at,
            mr.updated_at,
            mr.mr_id,
        ],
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
            "repo={}, status={}, note={}",
            mr.repo_id,
            mr.status,
            req.note.as_deref().unwrap_or("")
        ),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GIT_STORAGE", "提交 MR 审批失败");
    }

    ok_json(json!({ "ok": true, "merge_request": mr }))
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
