//! Personal & Organization Git integration + One-Click Self-Hosted MIT Gitea deployment (Phase 2D Decision #17).
//!
//! Security & Governance invariants:
//! - Personal Git supports `github`, `gitlab`, `gitee`, `gitea` (`"forgejo"` read alias normalized via
//!   `GitPlatformAuth::normalize_platform` // compat: since 2026-12-19, remove from v1.0-ga).
//! - Credentials live exclusively in `SecretBackend` (Personal Vault) or `org-server` Vault; ephemeral HTTPS headers
//!   (`GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_0` / `GIT_CONFIG_VALUE_0`) are injected into `git` child process env only,
//!   never persisted into `.git/config` or remote URLs on disk.
//! - Organization Git operations (`clone`, `fetch`, `push`, `branch_list`, `pr_create`, `pr_list`, `pr_merge`)
//!   enforce `FadeAction::GitManage` and proxy through `org-server` `/v1/org/git/*` (short-lived scoped tokens,
//!   read/write grants, branch protection, merge approval).
//! - Multi-Agent worktree isolation continues using `.wpmmcc-dev/worktrees/` untouched.
//! - `git.org_gitea.deploy` (`L3HumanOnly`) deploys pinned MIT `gitea/gitea:1.22.6` (rejecting `:latest`).

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::process::Command;
use wpmmcc_protocol::{
    CommandError, ErrorCode, FadeAction, FadeOrgRole, FadeWorkspaceType, GitOrgGiteaDeployReq,
    GitPlatformAuth, GitRepoOperateReq,
};
use wpmmcc_remote_deploy::ssh::{SshClientSession, shell_single_quote};

use crate::{CallerContext, CommandBus};

pub const PINNED_GITEA_IMAGE: &str = "gitea/gitea:1.22.6";

fn git_err(code: ErrorCode, msg: impl Into<String>) -> CommandError {
    CommandError {
        code,
        message: msg.into(),
        hint: "请检查 Git 仓库授权、分支保护策略与凭据保险箱配置。".into(),
        retryable: code == ErrorCode::EnvUnavailable,
    }
}

fn build_git_http_client() -> Result<reqwest::Client, CommandError> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    if let Ok(ca_path) = std::env::var("WPMMCC_ORG_EXTRA_CA_CERT") {
        let trimmed = ca_path.trim();
        if !trimmed.is_empty()
            && let Ok(pem_bytes) = std::fs::read(trimmed)
            && let Ok(cert) = reqwest::Certificate::from_pem(&pem_bytes)
        {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
        .build()
        .map_err(|e| git_err(ErrorCode::EnvUnavailable, format!("构建 Git HTTP 客户端失败: {e}")))
}

fn map_org_git_error(status: reqwest::StatusCode, val: &Value, fallback: &str) -> CommandError {
    let raw_msg = val["error"]
        .as_str()
        .or_else(|| val["message"].as_str())
        .unwrap_or(fallback);
    let msg = match val["code"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        Some(server_code) if !raw_msg.contains(server_code) => {
            format!("{server_code}: {raw_msg}")
        }
        _ => raw_msg.to_string(),
    };
    let code = if status.as_u16() == 400 {
        ErrorCode::ValidationFailed
    } else if status.as_u16() == 401 || status.as_u16() == 403 {
        ErrorCode::AuthScopeViolation
    } else if status.as_u16() == 409 {
        ErrorCode::VersionConflict
    } else {
        ErrorCode::EnvUnavailable
    };
    git_err(code, msg)
}

fn normalize_git_action(raw: &str) -> Result<&'static str, CommandError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "repo_list" | "repo.list" | "repos" => Ok("repo_list"),
        "clone" => Ok("clone"),
        "fetch" => Ok("fetch"),
        "push" => Ok("push"),
        "branch_list" => Ok("branch_list"),
        "pr_create" | "pr.create" => Ok("pr_create"),
        "pr_list" | "pr.list" => Ok("pr_list"),
        "pr_merge" | "pr.merge" | "merge_approve" | "approve_merge" => Ok("pr_merge"),
        other => Err(git_err(
            ErrorCode::InvalidParams,
            format!("不支持的 Git 操作 `{other}`"),
        )),
    }
}

fn validate_pinned_gitea_image(raw: Option<&str>) -> Result<String, CommandError> {
    let img = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(PINNED_GITEA_IMAGE);
    if img.chars().any(|c| {
        c.is_whitespace()
            || matches!(c, ';' | '&' | '|' | '$' | '`' | '\'' | '"' | '\\' | '<' | '>')
    }) {
        return Err(git_err(
            ErrorCode::ValidationFailed,
            "Gitea 容器镜像名称包含非法字符",
        ));
    }
    if img.ends_with(":latest") || !img.contains(':') {
        return Err(git_err(
            ErrorCode::ValidationFailed,
            format!("Gitea 镜像必须使用显式固定 MIT 版本标签（禁止 `:latest`），当前为 `{img}`"),
        ));
    }
    Ok(img.to_string())
}

fn validate_container_name(raw: Option<&str>) -> Result<String, CommandError> {
    let name = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("wpmmcc-org-gitea");
    if name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(git_err(
            ErrorCode::ValidationFailed,
            format!("非法的 Gitea 容器名称 `{name}`"),
        ));
    }
    Ok(name.to_string())
}

fn strip_url_userinfo(raw_url: &str) -> String {
    if let Some((scheme, rest)) = raw_url.split_once("://")
        && let Some((auth_or_host, tail)) = rest.split_once('/')
        && let Some((_, host)) = auth_or_host.rsplit_once('@')
    {
        return format!("{scheme}://{host}/{tail}");
    }
    raw_url.to_string()
}

async fn run_local_git_with_ephemeral_token(
    args: &[&str],
    cwd: Option<&Path>,
    bearer_token: Option<&str>,
    basic_user: Option<&str>,
) -> Result<String, CommandError> {
    let mut cmd = Command::new("git");
    if let Ok(ca_path) = std::env::var("WPMMCC_ORG_EXTRA_CA_CERT") {
        let trimmed = ca_path.trim();
        if !trimmed.is_empty() {
            cmd.arg("-c").arg(format!("http.sslCAInfo={trimmed}"));
        }
    }
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    if let Some(tok) = bearer_token.filter(|s| !s.is_empty()) {
        let header_val = if let Some(user) = basic_user.filter(|s| !s.is_empty()) {
            use base64::Engine as _;
            let enc = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{tok}"));
            format!("Authorization: Basic {enc}")
        } else {
            format!("Authorization: Bearer {tok}")
        };
        cmd.env("GIT_CONFIG_COUNT", "1");
        cmd.env("GIT_CONFIG_KEY_0", "http.extraHeader");
        cmd.env("GIT_CONFIG_VALUE_0", header_val);
    }
    let out = cmd
        .output()
        .await
        .map_err(|e| git_err(ErrorCode::EnvUnavailable, format!("启动 git 命令失败: {e}")))?;
    let mut stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let mut stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if let Some(tok) = bearer_token.filter(|s| !s.is_empty()) {
        stdout = stdout.replace(tok, "[REDACTED]");
        stderr = stderr.replace(tok, "[REDACTED]");
    }
    stdout = crate::redact_secrets(&stdout);
    stderr = crate::redact_secrets(&stderr);
    if !out.status.success() {
        return Err(git_err(
            ErrorCode::EnvUnavailable,
            format!(
                "git {:?} 执行失败: {}",
                args,
                if stderr.trim().is_empty() {
                    stdout.trim()
                } else {
                    stderr.trim()
                }
            ),
        ));
    }
    Ok(if stdout.trim().is_empty() {
        stderr.trim().to_string()
    } else {
        stdout.trim().to_string()
    })
}

impl CommandBus {
    pub(crate) async fn handle_git_repo_operate(
        &self,
        caller: &CallerContext,
        req: &GitRepoOperateReq,
    ) -> Result<Value, CommandError> {
        let reg = self.load_fade_registry()?;
        let ws = self.check_workspace_auth(
            &reg,
            &req.workspace_id,
            None,
            FadeAction::GitManage,
            caller,
            false,
        )?;
        let action = normalize_git_action(&req.action)?;

        let raw_platform = req
            .platform
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("github");
        let norm_platform = if raw_platform.eq_ignore_ascii_case("org_gitea") {
            "org_gitea"
        } else {
            GitPlatformAuth::normalize_platform(raw_platform).ok_or_else(|| {
                git_err(
                    ErrorCode::InvalidParams,
                    format!("不支持的 Git 平台 `{raw_platform}`（支持 github/gitlab/gitee/gitea/org_gitea）"),
                )
            })?
        };

        let is_org = ws.workspace_type == FadeWorkspaceType::Organization || norm_platform == "org_gitea";
        if is_org {
            let (Some(org_url), Some(tok)) = (
                ws.org_server_url.as_deref().filter(|s| !s.trim().is_empty()),
                reg.org_tokens.get(&ws.workspace_id),
            ) else {
                return Err(git_err(
                    ErrorCode::AuthScopeViolation,
                    "组织 Git 代理需要已连接的 org-server 会话",
                ));
            };
            let base = org_url.trim_end_matches('/');
            let client = build_git_http_client()?;

            match action {
                "repo_list" => {
                    let resp = client
                        .get(format!("{base}/v1/org/git/repos"))
                        .bearer_auth(tok)
                        .send()
                        .await
                        .map_err(|e| {
                            git_err(ErrorCode::EnvUnavailable, format!("查询组织 Git 仓库列表失败: {e}"))
                        })?;
                    let st = resp.status();
                    let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                    if !st.is_success() {
                        return Err(map_org_git_error(st, &val, "查询组织 Git 仓库列表失败"));
                    }
                    return Ok(json!({
                        "ok": true,
                        "mode": "org_proxy",
                        "platform": norm_platform,
                        "action": action,
                        "repos": val["repos"],
                    }));
                }
                "pr_list" => {
                    let repo_id = req.repo_id.as_deref().map(str::trim).unwrap_or("");
                    let url = if repo_id.is_empty() {
                        format!("{base}/v1/org/git/merge-requests")
                    } else {
                        format!("{base}/v1/org/git/merge-requests?repo_id={repo_id}")
                    };
                    let resp = client.get(&url).bearer_auth(tok).send().await.map_err(|e| {
                        git_err(ErrorCode::EnvUnavailable, format!("查询组织 MR 列表失败: {e}"))
                    })?;
                    let st = resp.status();
                    let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                    if !st.is_success() {
                        return Err(map_org_git_error(st, &val, "查询组织 MR 列表失败"));
                    }
                    return Ok(json!({
                        "ok": true,
                        "mode": "org_proxy",
                        "platform": norm_platform,
                        "action": action,
                        "merge_requests": val["merge_requests"],
                        "pull_requests": val["merge_requests"],
                    }));
                }
                "pr_create" => {
                    let repo_id = req
                        .repo_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| git_err(ErrorCode::InvalidParams, "pr_create 需要 repo_id"))?;
                    let title = req
                        .pr_title
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| git_err(ErrorCode::InvalidParams, "pr_create 需要 pr_title"))?;
                    let source_branch = req
                        .branch
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| git_err(ErrorCode::InvalidParams, "pr_create 需要源分支 branch"))?;
                    let target_branch = req
                        .target_branch
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("main");
                    let mut create_body = json!({
                        "repo_id": repo_id,
                        "title": title,
                        "description": req.pr_description.clone().unwrap_or_default(),
                        "source_branch": source_branch,
                        "target_branch": target_branch,
                    });
                    if let Some(ref v) = req
                        .source_head_sha
                        .as_ref()
                        .or(req.source_commit_sha.as_ref())
                    {
                        create_body["source_commit_sha"] = json!(v);
                        create_body["source_head_sha"] = json!(v);
                    }
                    if let Some(ref v) = req.target_commit_sha {
                        create_body["target_commit_sha"] = json!(v);
                    }
                    if let Some(ref v) = req
                        .diff_sha256
                        .as_ref()
                        .or(req.expected_diff_sha256.as_ref())
                    {
                        create_body["diff_sha256"] = json!(v);
                        create_body["expected_diff_sha256"] = json!(v);
                    }
                    if let Some(v) = req.upstream_pr_number {
                        create_body["upstream_pr_number"] = json!(v);
                    }
                    if let Some(ref v) = req.merge_method {
                        create_body["merge_method"] = json!(v);
                    }
                    let resp = client
                        .post(format!("{base}/v1/org/git/merge-requests"))
                        .bearer_auth(tok)
                        .json(&create_body)
                        .send()
                        .await
                        .map_err(|e| git_err(ErrorCode::EnvUnavailable, format!("创建组织 MR 失败: {e}")))?;
                    let st = resp.status();
                    let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                    if !st.is_success() {
                        return Err(map_org_git_error(st, &val, "创建组织合并请求失败"));
                    }
                    return Ok(json!({
                        "ok": true,
                        "mode": "org_proxy",
                        "platform": norm_platform,
                        "action": action,
                        "merge_request": val["merge_request"],
                    }));
                }
                "pr_merge" => {
                    let mr_id = req
                        .pr_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| git_err(ErrorCode::InvalidParams, "pr_merge 需要 pr_id / mr_id"))?;
                    let mut approve_body = json!({
                        "approve": true,
                        "execute_merge": req.execute_merge.unwrap_or(true),
                        "note": req.pr_description.clone().unwrap_or_default(),
                    });
                    if let Some(ref v) = req.merge_method {
                        approve_body["merge_method"] = json!(v);
                    }
                    if let Some(v) = req.upstream_pr_number {
                        approve_body["upstream_pr_number"] = json!(v);
                    }
                    if let Some(ref v) = req
                        .expected_source_commit_sha
                        .as_ref()
                        .or(req.source_head_sha.as_ref())
                        .or(req.source_commit_sha.as_ref())
                    {
                        approve_body["expected_source_commit_sha"] = json!(v);
                        approve_body["source_head_sha"] = json!(v);
                    }
                    if let Some(ref v) = req
                        .expected_target_commit_sha
                        .as_ref()
                        .or(req.target_commit_sha.as_ref())
                    {
                        approve_body["expected_target_commit_sha"] = json!(v);
                    }
                    if let Some(ref v) = req
                        .expected_diff_sha256
                        .as_ref()
                        .or(req.diff_sha256.as_ref())
                    {
                        approve_body["expected_diff_sha256"] = json!(v);
                    }
                    if let Some(v) = req.expected_policy_version {
                        approve_body["expected_policy_version"] = json!(v);
                    }
                    if let Some(ref v) = req.merge_operation_id {
                        approve_body["merge_operation_id"] = json!(v);
                    }
                    if let Some(v) = req.reconcile_only {
                        approve_body["reconcile_only"] = json!(v);
                    }
                    if let Some(v) = req.verify_upstream_head {
                        approve_body["verify_upstream_head"] = json!(v);
                    }
                    if let Some(v) = req.emergency_override {
                        approve_body["emergency_override"] = json!(v);
                    }
                    if let Some(ref v) = req.emergency_reason {
                        approve_body["emergency_reason"] = json!(v);
                    }
                    let resp = client
                        .post(format!("{base}/v1/org/git/merge-requests/{mr_id}/approve"))
                        .bearer_auth(tok)
                        .json(&approve_body)
                        .send()
                        .await
                        .map_err(|e| git_err(ErrorCode::EnvUnavailable, format!("审批/合并组织 MR 失败: {e}")))?;
                    let st = resp.status();
                    let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                    if !st.is_success() {
                        return Err(map_org_git_error(st, &val, "组织合并请求审批/合并被拒绝"));
                    }
                    let mr = &val["merge_request"];
                    let mr_status = val["status"]
                        .as_str()
                        .or_else(|| mr["status"].as_str())
                        .unwrap_or("approved");
                    let merged_commit_sha = val["merged_commit_sha"]
                        .as_str()
                        .or_else(|| mr["merged_commit_sha"].as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let merged_verified = val["merged_verified"]
                        .as_bool()
                        .or_else(|| mr["upstream_merge_verified"].as_bool())
                        .unwrap_or(false)
                        && mr_status == "merged_verified"
                        && merged_commit_sha.is_some();
                    let message = val["message"]
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| {
                            if merged_verified {
                                "已在上游仓库完成合并并回读核验目标分支提交".to_string()
                            } else if mr_status == "approved" {
                                "已批准，待仓库合并（未配置上游合并执行器）".to_string()
                            } else {
                                format!("合并请求当前状态：{mr_status}")
                            }
                        });
                    return Ok(json!({
                        "ok": true,
                        "mode": "org_proxy",
                        "platform": norm_platform,
                        "action": action,
                        "status": mr_status,
                        "merged_verified": merged_verified,
                        "merged_commit_sha": merged_commit_sha,
                        "merge_operation_id": val["merge_operation_id"]
                            .as_str()
                            .or_else(|| mr["merge_operation_id"].as_str()),
                        "message": message,
                        "merge_request": val["merge_request"],
                    }));
                }
                _ => {
                    // clone | fetch | push | branch_list
                    let repo_id = req
                        .repo_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| git_err(ErrorCode::InvalidParams, format!("{action} 在组织空间需要 repo_id")))?;
                    let resp = client
                        .post(format!("{base}/v1/org/git/proxy/operate"))
                        .bearer_auth(tok)
                        .json(&json!({
                            "repo_id": repo_id,
                            "action": action,
                            "branch": req.branch,
                        }))
                        .send()
                        .await
                        .map_err(|e| git_err(ErrorCode::EnvUnavailable, format!("调用组织 Git 代理失败: {e}")))?;
                    let st = resp.status();
                    let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                    if !st.is_success() {
                        return Err(map_org_git_error(st, &val, "组织 Git 代理操作被拒绝"));
                    }
                    let proxy_token = val["proxy_token"].as_str().unwrap_or("");
                    let proxy_remote_opt = val["proxy_remote_url"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let clean_remote = proxy_remote_opt
                        .or_else(|| val["remote_url"].as_str().map(str::trim).filter(|s| !s.is_empty()))
                        .or_else(|| req.repo_url.as_deref().map(str::trim).filter(|s| !s.is_empty()))
                        .map(strip_url_userinfo)
                        .unwrap_or_default();

                    let mut local_output = None;
                    let mut branches: Option<Vec<String>> = None;
                    if let Some(local_dir_raw) = req.local_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        let local_dir = PathBuf::from(local_dir_raw);
                        match action {
                            "clone" if !clean_remote.is_empty() => {
                                let out = run_local_git_with_ephemeral_token(
                                    &["clone", &clean_remote, local_dir_raw],
                                    None,
                                    Some(proxy_token),
                                    Some("x-access-token"),
                                )
                                .await?;
                                local_output = Some(out);
                            }
                            "fetch" if local_dir.exists() => {
                                let out = if proxy_remote_opt.is_some() && !clean_remote.is_empty() {
                                    run_local_git_with_ephemeral_token(
                                        &["fetch", "--prune", &clean_remote],
                                        Some(&local_dir),
                                        Some(proxy_token),
                                        Some("x-access-token"),
                                    )
                                    .await?
                                } else {
                                    run_local_git_with_ephemeral_token(
                                        &["fetch", "--all", "--prune"],
                                        Some(&local_dir),
                                        Some(proxy_token),
                                        Some("x-access-token"),
                                    )
                                    .await?
                                };
                                local_output = Some(out);
                            }
                            "push" if local_dir.exists() => {
                                let branch = req.branch.as_deref().unwrap_or("HEAD");
                                let push_remote = if proxy_remote_opt.is_some() && !clean_remote.is_empty() {
                                    clean_remote.as_str()
                                } else {
                                    "origin"
                                };
                                let out = run_local_git_with_ephemeral_token(
                                    &["push", push_remote, branch],
                                    Some(&local_dir),
                                    Some(proxy_token),
                                    Some("x-access-token"),
                                )
                                .await?;
                                local_output = Some(out);
                            }
                            "branch_list" if local_dir.exists() => {
                                let out = run_local_git_with_ephemeral_token(
                                    &["branch", "-a", "--format=%(refname:short)"],
                                    Some(&local_dir),
                                    None,
                                    None,
                                )
                                .await?;
                                branches = Some(
                                    out.lines()
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                        .map(str::to_string)
                                        .collect(),
                                );
                                local_output = Some(out);
                            }
                            _ => {}
                        }
                    }

                    // Never echo raw proxy_token back unless org-server returned it explicitly; redact in output.
                    return Ok(json!({
                        "ok": true,
                        "mode": "org_proxy",
                        "platform": norm_platform,
                        "action": action,
                        "repo_id": repo_id,
                        "branch": req.branch,
                        "access_mode": val["access_mode"],
                        "proxy_token_id": val["proxy_token_id"],
                        "expires_at": val["expires_at"],
                        "remote_url": clean_remote,
                        "proxy_remote_url": proxy_remote_opt,
                        "upstream_credential_brokered": val["upstream_credential_brokered"],
                        "local_dir": req.local_dir,
                        "branches": branches,
                        "output": local_output.unwrap_or_else(|| "org_proxy_authorized".into()),
                    }));
                }
            }
        }

        // Personal Workspace Git
        let store_dir = self.v2_store_dir_for_ws(&ws.workspace_id)?;
        let integrations_file = store_dir.join("integrations-vault.json");
        let int_store = self.load_integrations_store_pub(&integrations_file)?;
        let vault_key = format!("git_token_{norm_platform}");
        let token = self
            .effective_secrets()
            .get_integration_secret(&ws.workspace_id, &vault_key)
            .ok()
            .flatten()
            .filter(|s| !s.is_empty())
            .or_else(|| int_store.git_tokens.get(norm_platform).cloned())
            .or_else(|| {
                if norm_platform == "gitea" {
                    int_store.git_tokens.get("forgejo").cloned()
                } else {
                    None
                }
            });
        let git_entry = int_store.view.git_platforms.iter().find(|g| {
            GitPlatformAuth::normalize_platform(&g.platform) == Some(norm_platform)
        });
        let username = git_entry
            .map(|g| g.username.as_str())
            .filter(|s| !s.is_empty());

        match action {
            "clone" => {
                let raw_url = req
                    .repo_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| git_err(ErrorCode::InvalidParams, "clone 需要 repo_url"))?;
                let local_dir = req
                    .local_dir
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| git_err(ErrorCode::InvalidParams, "clone 需要 local_dir"))?;
                let clean_url = strip_url_userinfo(raw_url);
                let out = run_local_git_with_ephemeral_token(
                    &["clone", &clean_url, local_dir],
                    None,
                    token.as_deref(),
                    username,
                )
                .await?;
                Ok(json!({
                    "ok": true,
                    "mode": "personal",
                    "platform": norm_platform,
                    "action": action,
                    "local_dir": local_dir,
                    "output": out,
                }))
            }
            "fetch" => {
                let local_dir = req
                    .local_dir
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| git_err(ErrorCode::InvalidParams, "fetch 需要 local_dir"))?;
                let out = run_local_git_with_ephemeral_token(
                    &["fetch", "--all", "--prune"],
                    Some(Path::new(local_dir)),
                    token.as_deref(),
                    username,
                )
                .await?;
                Ok(json!({
                    "ok": true,
                    "mode": "personal",
                    "platform": norm_platform,
                    "action": action,
                    "local_dir": local_dir,
                    "output": out,
                }))
            }
            "push" => {
                let local_dir = req
                    .local_dir
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| git_err(ErrorCode::InvalidParams, "push 需要 local_dir"))?;
                let branch = req.branch.as_deref().unwrap_or("HEAD");
                let out = run_local_git_with_ephemeral_token(
                    &["push", "origin", branch],
                    Some(Path::new(local_dir)),
                    token.as_deref(),
                    username,
                )
                .await?;
                Ok(json!({
                    "ok": true,
                    "mode": "personal",
                    "platform": norm_platform,
                    "action": action,
                    "local_dir": local_dir,
                    "output": out,
                }))
            }
            "branch_list" => {
                let local_dir = req
                    .local_dir
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| git_err(ErrorCode::InvalidParams, "branch_list 需要 local_dir"))?;
                let out = run_local_git_with_ephemeral_token(
                    &["branch", "-a", "--format=%(refname:short)"],
                    Some(Path::new(local_dir)),
                    None,
                    None,
                )
                .await?;
                let branches: Vec<String> = out
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                Ok(json!({
                    "ok": true,
                    "mode": "personal",
                    "platform": norm_platform,
                    "action": action,
                    "local_dir": local_dir,
                    "branches": branches,
                    "output": out,
                }))
            }
            "pr_list" | "pr_create" | "pr_merge" => {
                let sim = self.load_simulation_mode().unwrap_or_default();
                let api_base = git_entry
                    .map(|g| g.base_url.trim())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| {
                        if sim.enabled {
                            sim.mock_service_url.clone()
                        } else {
                            None
                        }
                    })
                    .unwrap_or_else(|| match norm_platform {
                        "github" => "https://api.github.com".into(),
                        "gitlab" => "https://gitlab.com/api/v4".into(),
                        "gitee" => "https://gitee.com/api/v5".into(),
                        _ => "https://gitea.com/api/v1".into(),
                    });
                let tok = token.ok_or_else(|| {
                    git_err(
                        ErrorCode::ValidationFailed,
                        format!("个人 {norm_platform} 尚未在凭据保险箱配置 PAT Token"),
                    )
                })?;
                let client = build_git_http_client()?;
                let repo_slug = req
                    .repo_id
                    .as_deref()
                    .or(req.repo_url.as_deref())
                    .unwrap_or("owner/repo")
                    .trim_end_matches(".git");
                let endpoint = format!("{}/repos/{repo_slug}/pulls", api_base.trim_end_matches('/'));
                match action {
                    "pr_list" => {
                        let resp = client.get(&endpoint).bearer_auth(&tok).send().await.map_err(|e| {
                            git_err(ErrorCode::EnvUnavailable, format!("请求个人 PR 列表失败: {e}"))
                        })?;
                        let st = resp.status();
                        let val: Value = resp.json().await.unwrap_or_else(|_| json!([]));
                        if !st.is_success() {
                            return Err(git_err(
                                ErrorCode::EnvUnavailable,
                                format!("Git 平台返回 HTTP {}", st.as_u16()),
                            ));
                        }
                        Ok(json!({
                            "ok": true,
                            "mode": "personal",
                            "platform": norm_platform,
                            "action": action,
                            "pull_requests": val,
                        }))
                    }
                    "pr_create" => {
                        let resp = client
                            .post(&endpoint)
                            .bearer_auth(&tok)
                            .json(&json!({
                                "title": req.pr_title.clone().unwrap_or_else(|| "Automated PR".into()),
                                "body": req.pr_description.clone().unwrap_or_default(),
                                "head": req.branch.clone().unwrap_or_else(|| "feature".into()),
                                "base": req.target_branch.clone().unwrap_or_else(|| "main".into()),
                            }))
                            .send()
                            .await
                            .map_err(|e| git_err(ErrorCode::EnvUnavailable, format!("创建 PR 失败: {e}")))?;
                        let st = resp.status();
                        let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                        if !st.is_success() {
                            return Err(git_err(
                                ErrorCode::EnvUnavailable,
                                format!("创建 PR 返回 HTTP {}", st.as_u16()),
                            ));
                        }
                        Ok(json!({
                            "ok": true,
                            "mode": "personal",
                            "platform": norm_platform,
                            "action": action,
                            "pull_request": val,
                        }))
                    }
                    _ => {
                        let pr_id = req.pr_id.as_deref().unwrap_or("1").trim();
                        let merge_url = format!("{endpoint}/{pr_id}/merge");
                        let resp = client
                            .put(&merge_url)
                            .bearer_auth(&tok)
                            .json(&json!({ "merge_method": "merge" }))
                            .send()
                            .await
                            .map_err(|e| git_err(ErrorCode::EnvUnavailable, format!("合并 PR 失败: {e}")))?;
                        let st = resp.status();
                        let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                        if !st.is_success() {
                            return Err(git_err(
                                ErrorCode::EnvUnavailable,
                                format!("合并 PR 返回 HTTP {}", st.as_u16()),
                            ));
                        }
                        Ok(json!({
                            "ok": true,
                            "mode": "personal",
                            "platform": norm_platform,
                            "action": action,
                            "merge_result": val,
                        }))
                    }
                }
            }
            _ => unreachable!(),
        }
    }

    pub(crate) async fn handle_git_org_gitea_deploy(
        &self,
        caller: &CallerContext,
        req: &GitOrgGiteaDeployReq,
    ) -> Result<Value, CommandError> {
        let reg = self.load_fade_registry()?;
        let ws = self.check_workspace_auth(
            &reg,
            &req.workspace_id,
            None,
            FadeAction::GitManage,
            caller,
            false,
        )?;
        if ws.workspace_type == FadeWorkspaceType::Organization
            && let Some(mg) = reg.member_grants.get(&ws.workspace_id)
            && !matches!(mg.role, FadeOrgRole::Owner | FadeOrgRole::Admin)
        {
            return Err(git_err(
                ErrorCode::AuthScopeViolation,
                "部署组织自建 Gitea 服务需要 Owner 或 Admin 权限",
            ));
        }
        let image = validate_pinned_gitea_image(req.image.as_deref())?;
        let container_name = validate_container_name(req.container_name.as_deref())?;
        let http_port = req.http_port.unwrap_or(3000);
        let ssh_port = req.ssh_port.unwrap_or(2222);
        let root_url = req
            .root_url
            .clone()
            .unwrap_or_else(|| format!("http://127.0.0.1:{http_port}"));

        if ws.workspace_type == FadeWorkspaceType::Organization
            && let (Some(org_url), Some(tok)) = (
                ws.org_server_url.as_deref().filter(|s| !s.trim().is_empty()),
                reg.org_tokens.get(&ws.workspace_id),
            )
        {
            let client = build_git_http_client()?;
            let deploy_url = format!("{}/v1/org/git/gitea/deploy", org_url.trim_end_matches('/'));
            let resp = client
                .post(&deploy_url)
                .bearer_auth(tok)
                .json(&json!({
                    "host_id": req.target_host_id,
                    "container_name": container_name,
                    "image": image,
                    "http_port": http_port,
                    "ssh_port": ssh_port,
                    "root_url": root_url,
                    "admin_username": req.admin_username,
                }))
                .send()
                .await
                .map_err(|e| {
                    git_err(ErrorCode::EnvUnavailable, format!("调用 org-server Gitea 部署接口失败: {e}"))
                })?;
            let st = resp.status();
            let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            if !st.is_success() {
                return Err(map_org_git_error(st, &val, "org-server 部署 Gitea 失败"));
            }
            return Ok(json!({
                "deployed": true,
                "mode": "org_server",
                "license": "MIT",
                "image": val["image"].as_str().unwrap_or(&image),
                "target_host_id": req.target_host_id,
                "container_name": container_name,
                "http_port": http_port,
                "ssh_port": ssh_port,
                "root_url": root_url,
                "repo": val["repo"],
                "deployment": val["deployment"],
            }));
        }

        // Direct SSH host deployment (pinned MIT gitea/gitea:1.22.6 with SEC-001..006 flags)
        let host_id = req.target_host_id.trim();
        let store_dir = self.v2_store_dir_for_ws(&ws.workspace_id)?;
        let q_name = shell_single_quote(&container_name);
        let q_img = shell_single_quote(&image);
        let q_root = shell_single_quote(&root_url);
        let cmd = format!(
            r#"set -euo pipefail
mkdir -p "$HOME/.wpmmcc/gitea/{container_name}/data"
chmod 700 "$HOME/.wpmmcc" "$HOME/.wpmmcc/gitea"
if ! docker ps --format '{{{{.Names}}}}' | grep -qx {q_name}; then
  docker rm -f {q_name} >/dev/null 2>&1 || true
  docker run -d --name {q_name} \
    --restart unless-stopped \
    --security-opt=no-new-privileges:true \
    --memory=512m --cpus=1 \
    -p {http_port}:3000 -p {ssh_port}:22 \
    -e GITEA__server__ROOT_URL={q_root} \
    -e GITEA__security__INSTALL_LOCK=true \
    -v "$HOME/.wpmmcc/gitea/{container_name}/data:/data" \
    {q_img}
fi
echo "GITEA_READY=1"
"#
        );

        let (target, auth) =
            self.resolve_remote_container_target(&store_dir.join("servers.json"), host_id)?;
        let mirror_preset = self.profile.effective_mirror_preset();
        let mirrors_override = self.profile.mirrors_override_path();
        let intranet_mirror = std::env::var("WPMMCC_INTRANET_DOCKER_MIRROR").ok();
        let mut ssh = SshClientSession::connect(&target, &auth)
            .await
            .map_err(crate::remote_err_to_cmd_err)?;
        if let Err(e) = wpmmcc_remote_deploy::image_pull::ensure_remote_images_smart(
            &mut ssh,
            &target,
            &auth,
            std::slice::from_ref(&image),
            &mirror_preset,
            Some(&mirrors_override),
            intranet_mirror.as_deref(),
            true,
        )
        .await
        {
            ssh.close().await;
            return Err(crate::remote_err_to_cmd_err(e));
        }
        let out = ssh
            .exec_redacted(&cmd, None)
            .await
            .map_err(crate::remote_err_to_cmd_err)?;
        ssh.close().await;
        if out.exit_code != 0 {
            return Err(git_err(
                ErrorCode::EnvUnavailable,
                format!("远端 Gitea 容器启动失败 (exit {}): {}", out.exit_code, out.stderr),
            ));
        }
        Ok(json!({
            "deployed": true,
            "mode": "remote_ssh",
            "license": "MIT",
            "image": image,
            "target_host_id": host_id,
            "container_name": container_name,
            "http_port": http_port,
            "ssh_port": ssh_port,
            "root_url": root_url,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gitea_image_must_be_pinned_mit_tag() {
        assert_eq!(validate_pinned_gitea_image(None).unwrap(), PINNED_GITEA_IMAGE);
        assert!(validate_pinned_gitea_image(Some("gitea/gitea:latest")).is_err());
        assert!(validate_pinned_gitea_image(Some("gitea/gitea")).is_err());
        assert_eq!(
            validate_pinned_gitea_image(Some("gitea/gitea:1.22.6")).unwrap(),
            "gitea/gitea:1.22.6"
        );
    }

    #[test]
    fn strip_url_userinfo_removes_embedded_credentials() {
        assert_eq!(
            strip_url_userinfo("https://oauth2:ghp_secret@github.com/org/repo.git"),
            "https://github.com/org/repo.git"
        );
        assert_eq!(
            strip_url_userinfo("https://github.com/org/repo.git"),
            "https://github.com/org/repo.git"
        );
    }

    #[tokio::test]
    async fn org_git_proxy_branch_protection_mr_merge_and_gitea_deploy_work_end_to_end() {
        use axum::{Router, extract::Path as AxumPath, http::StatusCode, response::IntoResponse, routing::post};
        use chrono::Utc;
        use tokio::net::TcpListener;
        use uuid::Uuid;
        use wpmmcc_protocol::{
            CommandRequest, FadeConnectionState, FadeLicenseState, FadeOrgMemberGrant,
            FadeOrgRole, FadeWorkspace,
        };

        let dir = std::env::temp_dir().join(format!("git2d_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &dir,
            Some("git2d"),
        ));

        let app = Router::new()
            .route(
                "/v1/org/git/proxy/operate",
                post(|axum::Json(body): axum::Json<Value>| async move {
                    if body["action"] == "push" && body["branch"] == "main" {
                        return (
                            StatusCode::FORBIDDEN,
                            axum::Json(json!({ "error": "ORG_GIT_BRANCH_PROTECTED: main is protected" })),
                        )
                            .into_response();
                    }
                    (
                        StatusCode::OK,
                        axum::Json(json!({
                            "ok": true,
                            "repo_id": body["repo_id"],
                            "action": body["action"],
                            "access_mode": "write",
                            "proxy_token_id": "ptok_1",
                            "proxy_token": "scoped_secret_tok",
                            "expires_at": "2027-01-01T00:00:00Z",
                            "remote_url": "https://git.org.example/repo.git",
                            "upstream_credential_brokered": true,
                        })),
                    )
                        .into_response()
                }),
            )
            .route(
                "/v1/org/git/merge-requests",
                post(|axum::Json(body): axum::Json<Value>| async move {
                    axum::Json(json!({
                        "ok": true,
                        "merge_request": {
                            "mr_id": "mr_101",
                            "repo_id": body["repo_id"],
                            "title": body["title"],
                            "status": "pending",
                            "source_commit_sha": body["source_commit_sha"],
                            "target_commit_sha": body["target_commit_sha"],
                            "diff_sha256": body["diff_sha256"],
                            "upstream_pr_number": body["upstream_pr_number"],
                            "merge_method": body["merge_method"],
                        }
                    }))
                }),
            )
            .route(
                "/v1/org/git/merge-requests/{mr_id}/approve",
                post(|AxumPath(mr_id): AxumPath<String>, axum::Json(body): axum::Json<Value>| async move {
                    if body["upstream_pr_number"].as_u64().is_some() {
                        axum::Json(json!({
                            "ok": true,
                            "merged_verified": true,
                            "status": "merged_verified",
                            "merged_commit_sha": "deadbeef1234567890",
                            "merge_operation_id": body["merge_operation_id"],
                            "message": "已在上游仓库完成合并并回读核验目标分支提交",
                            "merge_request": {
                                "mr_id": mr_id,
                                "status": "merged_verified",
                                "upstream_merge_verified": true,
                                "merged_commit_sha": "deadbeef1234567890",
                                "merge_operation_id": body["merge_operation_id"],
                                "expected_source_commit_sha_seen": body["expected_source_commit_sha"],
                                "expected_diff_sha256_seen": body["expected_diff_sha256"],
                            }
                        }))
                    } else {
                        axum::Json(json!({
                            "ok": true,
                            "merged_verified": false,
                            "status": "approved",
                            "message": "已批准，待仓库合并（未配置上游合并执行器）",
                            "merge_request": {
                                "mr_id": mr_id,
                                "status": "approved",
                                "upstream_merge_verified": false,
                            }
                        }))
                    }
                }),
            )
            .route(
                "/v1/org/git/gitea/deploy",
                post(|axum::Json(body): axum::Json<Value>| async move {
                    axum::Json(json!({
                        "ok": true,
                        "image": body["image"],
                        "repo": { "repo_id": "repo_gitea_1" },
                        "deployment": { "status": "running" }
                    }))
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut reg = bus.load_fade_registry().unwrap();
        let ws_id = FadeWorkspace::canonical_org_workspace_id("inst_git", "org_git");
        let now = Utc::now().to_rfc3339();
        let mut ws = reg.workspaces[0].clone();
        ws.workspace_id = ws_id.clone();
        ws.workspace_type = FadeWorkspaceType::Organization;
        ws.organization_id = Some("org_git".into());
        ws.org_instance_id = Some("inst_git".into());
        ws.display_name = "Org Git".into();
        ws.org_server_url = Some(format!("http://{addr}"));
        ws.connection_state = FadeConnectionState::ActiveOnline;
        ws.license_state = FadeLicenseState::Active;
        ws.active_member_id = Some("m_admin".into());
        ws.device_id = reg.device_id.clone();
        ws.policy_version = 1;
        ws.updated_at = now.clone();
        reg.workspaces.push(ws);
        reg.org_tokens.insert(ws_id.clone(), "org_tok_git".into());
        reg.member_grants.insert(
            ws_id.clone(),
            FadeOrgMemberGrant {
                member_id: "m_admin".into(),
                org_instance_id: "inst_git".into(),
                organization_id: "org_git".into(),
                login_handle: "admin".into(),
                display_name: "Admin".into(),
                department_id: None,
                role: FadeOrgRole::Admin,
                status: "active".into(),
                extra_actions: vec![],
                denied_actions: vec![],
                granted_project_ids: vec![],
                export_authorized_project_ids: vec![],
                granted_host_ids: vec![],
                granted_app_ids: vec![],
                authorized_device_ids: vec![reg.device_id.clone()],
                policy_version: 1,
                updated_at: now.clone(),
            },
        );
        reg.device_records.insert(
            ws_id.clone(),
            wpmmcc_protocol::FadeDeviceRecord {
                device_id: reg.device_id.clone(),
                organization_id: "org_git".into(),
                member_id: "m_admin".into(),
                device_label: "test-device".into(),
                platform_os: "macos".into(),
                status: "active".into(),
                local_exec_authorized: true,
                offline_lease_allowed: false,
                offline_lease_ttl_hours: 24,
                last_seen_at: now,
            },
        );
        bus.save_fade_registry(&reg).unwrap();

        // 1. Direct push to protected branch `main` blocked
        let pushed_main = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::GitRepoOperate {
                    req: GitRepoOperateReq {
                        workspace_id: ws_id.clone(),
                        action: "push".into(),
                        repo_id: Some("repo_1".into()),
                        platform: Some("org_gitea".into()),
                        branch: Some("main".into()),
                        ..Default::default()
                    },
                },
            )
            .await;
        assert!(!pushed_main.ok);
        assert_eq!(pushed_main.error.unwrap().code, ErrorCode::AuthScopeViolation);

        // 2. PR create + approve/merge via org proxy (verifies F02 field forwarding + honest status)
        let pr_c = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::GitRepoOperate {
                    req: GitRepoOperateReq {
                        workspace_id: ws_id.clone(),
                        action: "pr_create".into(),
                        repo_id: Some("repo_1".into()),
                        platform: Some("forgejo".into()), // compat read alias
                        branch: Some("feat/2d".into()),
                        target_branch: Some("main".into()),
                        pr_title: Some("Add 2D".into()),
                        pr_description: Some("desc".into()),
                        source_commit_sha: Some("1111aaaa".into()),
                        target_commit_sha: Some("2222bbbb".into()),
                        diff_sha256: Some("diff_sha_01".into()),
                        upstream_pr_number: Some(42),
                        merge_method: Some("squash".into()),
                        ..Default::default()
                    },
                },
            )
            .await;
        assert!(pr_c.ok, "{:?}", pr_c.error);
        let pr_data = pr_c.data.unwrap();
        assert_eq!(pr_data["platform"], "gitea");
        assert_eq!(pr_data["merge_request"]["mr_id"], "mr_101");
        assert_eq!(pr_data["merge_request"]["source_commit_sha"], "1111aaaa");
        assert_eq!(pr_data["merge_request"]["upstream_pr_number"], 42);

        // 2a. Without upstream PR -> honest approved (merged_verified == false, never claims 已合并)
        let pr_approved_only = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::GitRepoOperate {
                    req: GitRepoOperateReq {
                        workspace_id: ws_id.clone(),
                        action: "pr_merge".into(),
                        repo_id: Some("repo_1".into()),
                        platform: Some("org_gitea".into()),
                        pr_id: Some("mr_101".into()),
                        ..Default::default()
                    },
                },
            )
            .await;
        assert!(pr_approved_only.ok, "{:?}", pr_approved_only.error);
        let approved_val = pr_approved_only.data.unwrap();
        assert_eq!(approved_val["status"], "approved");
        assert_eq!(approved_val["merged_verified"], false);
        assert!(approved_val["message"].as_str().unwrap().contains("待仓库合并"));

        // 2b. With upstream PR + commit/diff lock + operation id -> honest merged_verified
        let pr_m = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::GitRepoOperate {
                    req: GitRepoOperateReq {
                        workspace_id: ws_id.clone(),
                        action: "pr_merge".into(),
                        repo_id: Some("repo_1".into()),
                        platform: Some("org_gitea".into()),
                        pr_id: Some("mr_101".into()),
                        upstream_pr_number: Some(42),
                        merge_method: Some("squash".into()),
                        expected_source_commit_sha: Some("1111aaaa".into()),
                        expected_diff_sha256: Some("diff_sha_01".into()),
                        merge_operation_id: Some("mop_test_01".into()),
                        ..Default::default()
                    },
                },
            )
            .await;
        assert!(pr_m.ok, "{:?}", pr_m.error);
        let m_val = pr_m.data.unwrap();
        assert_eq!(m_val["status"], "merged_verified");
        assert_eq!(m_val["merged_verified"], true);
        assert_eq!(m_val["merged_commit_sha"], "deadbeef1234567890");
        assert_eq!(m_val["merge_operation_id"], "mop_test_01");
        assert_eq!(m_val["merge_request"]["expected_source_commit_sha_seen"], "1111aaaa");
        assert_eq!(m_val["merge_request"]["expected_diff_sha256_seen"], "diff_sha_01");

        // 3. Reject `:latest` Gitea image; accept pinned MIT `gitea/gitea:1.22.6`; reject AgentMcp L3
        let bad_gitea = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::GitOrgGiteaDeploy {
                    req: GitOrgGiteaDeployReq {
                        workspace_id: ws_id.clone(),
                        target_host_id: "srv-git".into(),
                        container_name: None,
                        image: Some("gitea/gitea:latest".into()),
                        http_port: None,
                        ssh_port: None,
                        root_url: None,
                        admin_username: None,
                    },
                },
            )
            .await;
        assert!(!bad_gitea.ok);

        let mcp_denied = bus
            .dispatch(
                &CallerContext::AgentMcp {
                    session_project_id: Some("proj_1".into()),
                    session_id: "sess_1".into(),
                },
                None,
                CommandRequest::GitOrgGiteaDeploy {
                    req: GitOrgGiteaDeployReq {
                        workspace_id: ws_id.clone(),
                        target_host_id: "srv-git".into(),
                        container_name: None,
                        image: None,
                        http_port: None,
                        ssh_port: None,
                        root_url: None,
                        admin_username: None,
                    },
                },
            )
            .await;
        assert!(!mcp_denied.ok);

        let ok_gitea = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::GitOrgGiteaDeploy {
                    req: GitOrgGiteaDeployReq {
                        workspace_id: ws_id,
                        target_host_id: "srv-git".into(),
                        container_name: Some("org-gitea".into()),
                        image: None,
                        http_port: Some(3000),
                        ssh_port: Some(2222),
                        root_url: None,
                        admin_username: Some("gitadmin".into()),
                    },
                },
            )
            .await;
        assert!(ok_gitea.ok, "{:?}", ok_gitea.error);
        assert_eq!(ok_gitea.data.unwrap()["image"], "gitea/gitea:1.22.6");

        let _ = std::fs::remove_dir_all(dir);
    }
}
