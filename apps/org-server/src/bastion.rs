//! SSH Bastion Proxy (`russh`, zero OpenSSL) for Organization Workspaces (`Phase 2A-M2`).
//!
//! Enforces on EVERY route (`/v1/org/bastion/{probe,exec,deploy,logs}`):
//! 1. Active member Bearer session (not revoked, device active).
//! 2. `FadeLicenseState::Active` / `CloudUnreachableGrace` (`B04`: `BastionUse` allowed during
//!    expiry ONLY if `emergency == true` admin emergency action).
//! 3. `org_host_grants` for the member or their `department_id` (`revoked_at IS NULL`) and
//!    `FadeAction::BastionUse`.
//! 4. In-memory decryption of `host_ssh` secret from `org_vault_secrets`, remote host key SHA-256
//!    pinning via `russh`, strict Docker/Compose allowlisting (zero shell escape), and
//!    `redact_secrets` + `scrub_remote_output` BEFORE truncation.
//! 5. Immutable row in `org_audit_logs` on BOTH allow and deny.

use std::collections::BTreeMap;

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use wpmmcc_protocol::{FadeAction, FadeLicenseState, FadeOrgRole, OrgBastionExecResponse};
use wpmmcc_recipe_parser::validate_compose_file_text;
use wpmmcc_remote_deploy::broker::{ResolvedTargetAuth, scrub_remote_output};
use wpmmcc_remote_deploy::config::{
    StoredRemoteTarget, StoredSshConfig, validate_host_key_sha256, validate_safe_host,
};
use wpmmcc_remote_deploy::ssh::{SshClientSession, probe_node_via_ssh, shell_single_quote};

use crate::vault::{check_member_host_grant, decrypt_secret_envelope, wipe_string_in_place};
use crate::{ApiResp, OrgServerState, authenticate_caller, err_json, ok_json};

const MAX_BASTION_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_COMPOSE_YAML_BYTES: usize = 256 * 1024;

#[derive(Debug, Deserialize)]
pub(crate) struct BastionRouteRequest {
    pub host_id: String,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub container_id: Option<String>,
    #[serde(default)]
    pub compose_action: Option<String>,
    #[serde(default)]
    pub compose_yaml: Option<String>,
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub compose_project: Option<String>,
    #[serde(default)]
    pub tail_lines: Option<u32>,
    #[serde(default)]
    pub emergency: bool,
}

enum BastionCommandPlan {
    Probe,
    Exec {
        remote_command: String,
        op_summary: String,
    },
    Deploy {
        stack_slug: String,
        compose_yaml: String,
    },
    Logs {
        remote_command: String,
        op_summary: String,
    },
}

struct PreparedBastionTarget {
    target: StoredRemoteTarget,
    auth: ResolvedTargetAuth,
    actor_id: String,
}

/// Scrub secrets BEFORE truncating so no partial secret leaks across a cut boundary.
pub(crate) fn scrub_and_truncate(
    raw: &str,
    auth: Option<&ResolvedTargetAuth>,
    max_bytes: usize,
) -> String {
    let scrubbed = scrub_remote_output(raw, auth);
    if scrubbed.len() <= max_bytes {
        return scrubbed;
    }
    let suffix = "\n... [truncated]";
    let budget = max_bytes.saturating_sub(suffix.len());
    let mut cut = budget.min(scrubbed.len());
    while cut > 0 && !scrubbed.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut out = scrubbed[..cut].to_string();
    out.push_str(suffix);
    out
}

fn validate_host_id_param(raw: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 128
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return Err("host_id 非法".into());
    }
    Ok(clean.to_string())
}

fn validate_docker_identifier(raw: &str, label: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 128
        || clean.starts_with('-')
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(format!(
            "{label} 包含非法字符（仅允许 1..=128 位字母/数字/下划线/连字符/点，且不能以 `-` 开头）"
        ));
    }
    Ok(clean.to_string())
}

fn validate_compose_project_slug(raw: &str, label: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 64
        || clean.starts_with('-')
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(format!(
            "{label} 非法（仅允许 1..=64 位 ASCII 字母/数字/下划线/连字符，且不能以 `-` 开头）"
        ));
    }
    Ok(clean.to_string())
}

fn write_bastion_audit_with_id(
    state: &OrgServerState,
    conn: &Connection,
    actor_id: &str,
    action: &str,
    target_id: &str,
    outcome: &str,
    detail: &str,
) -> Result<String, ApiResp> {
    let now = state.now_rfc3339();
    conn.execute(
        "INSERT INTO org_audit_logs (actor_id, action, target_id, outcome, detail, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![actor_id, action, target_id, outcome, detail, now],
    )
    .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, "AUDIT_STORAGE", e.to_string()))?;
    let seq = conn.last_insert_rowid();
    Ok(format!("aud_{seq}"))
}

struct BastionDeny<'a> {
    status: StatusCode,
    code: &'a str,
    msg: String,
}

fn deny_bastion(
    state: &OrgServerState,
    conn: &Connection,
    actor_id: &str,
    route_action: &str,
    host_id: &str,
    deny: BastionDeny<'_>,
) -> ApiResp {
    let scrubbed_detail = scrub_and_truncate(&format!("{}: {}", deny.code, deny.msg), None, 2048);
    if let Err(audit_err) = write_bastion_audit_with_id(
        state,
        conn,
        actor_id,
        &format!("bastion.{route_action}"),
        host_id,
        "deny",
        &scrubbed_detail,
    ) {
        return audit_err;
    }
    err_json(deny.status, deny.code, deny.msg)
}

fn derive_bastion_stack_slug(raw: &str, label: &str) -> Result<String, (&'static str, String)> {
    let trimmed = raw.trim();
    let without_prefix = trimmed.strip_prefix("wpmmcc-bastion-").unwrap_or(trimmed);
    validate_compose_project_slug(without_prefix, label)
        .map_err(|e| ("BASTION_COMMAND_NOT_ALLOWED", e))
}

fn compose_cmd_prefix(stack_slug: &str) -> String {
    let compose_path = format!("/opt/wpmmcc/bastion/{stack_slug}/docker-compose.yml");
    let proj_ns = format!("wpmmcc-bastion-{stack_slug}");
    format!(
        "docker compose -f {} -p {}",
        shell_single_quote(&compose_path),
        shell_single_quote(&proj_ns)
    )
}

fn build_command_plan(
    route_action: &str,
    req: &BastionRouteRequest,
) -> Result<BastionCommandPlan, (&'static str, String)> {
    if let Some(ref declared) = req.action {
        let norm = declared.trim().to_ascii_lowercase();
        if !norm.is_empty() && norm != route_action {
            return Err((
                "BASTION_ACTION_MISMATCH",
                format!("请求动作 `{norm}` 与路由 `/v1/org/bastion/{route_action}` 不匹配"),
            ));
        }
    }

    let compose_proj_opt = req
        .compose_project
        .as_deref()
        .or(req.service_name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match route_action {
        "probe" => Ok(BastionCommandPlan::Probe),
        "exec" => {
            let op = req
                .compose_action
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
                .ok_or_else(|| {
                    (
                        "BASTION_COMMAND_NOT_ALLOWED",
                        "exec 必须指定白名单 compose_action (ps|inspect|start|stop|restart|up|down|compose_ps|compose_up|compose_down|compose_restart|version|info)".to_string(),
                    )
                })?;

            match op.as_str() {
                "ps" => {
                    if let Some(proj) = compose_proj_opt {
                        let stack_slug = derive_bastion_stack_slug(proj, "service_name")?;
                        Ok(BastionCommandPlan::Exec {
                            remote_command: format!(
                                "{} ps --format '{{{{.Name}}}}\t{{{{.Service}}}}\t{{{{.Status}}}}\t{{{{.Ports}}}}'",
                                compose_cmd_prefix(&stack_slug)
                            ),
                            op_summary: format!("compose_ps:{stack_slug}"),
                        })
                    } else {
                        Ok(BastionCommandPlan::Exec {
                            remote_command: "docker ps --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'".to_string(),
                            op_summary: "docker_ps".to_string(),
                        })
                    }
                }
                "version" | "info" => Ok(BastionCommandPlan::Exec {
                    remote_command: "docker version --format '{{.Server.Version}}'".to_string(),
                    op_summary: format!("docker_{op}"),
                }),
                "inspect" => {
                    let cid = req
                        .container_id
                        .as_deref()
                        .ok_or_else(|| {
                            (
                                "INVALID_BASTION_PARAMS",
                                "inspect 需要提供 container_id".to_string(),
                            )
                        })
                        .and_then(|c| {
                            validate_docker_identifier(c, "container_id")
                                .map_err(|e| ("BASTION_COMMAND_NOT_ALLOWED", e))
                        })?;
                    Ok(BastionCommandPlan::Exec {
                        remote_command: format!("docker inspect {}", shell_single_quote(&cid)),
                        op_summary: format!("docker_inspect:{cid}"),
                    })
                }
                "start" | "stop" | "restart" => {
                    if let Some(proj_raw) = compose_proj_opt {
                        let stack_slug = derive_bastion_stack_slug(proj_raw, "service_name")?;
                        Ok(BastionCommandPlan::Exec {
                            remote_command: format!("{} {op}", compose_cmd_prefix(&stack_slug)),
                            op_summary: format!("compose_{op}:{stack_slug}"),
                        })
                    } else if let Some(cid_raw) = req
                        .container_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let cid = validate_docker_identifier(cid_raw, "container_id")
                            .map_err(|e| ("BASTION_COMMAND_NOT_ALLOWED", e))?;
                        Ok(BastionCommandPlan::Exec {
                            remote_command: format!("docker {op} {}", shell_single_quote(&cid)),
                            op_summary: format!("docker_{op}:{cid}"),
                        })
                    } else {
                        Err((
                            "INVALID_BASTION_PARAMS",
                            format!("{op} 需要提供 container_id 或 service_name"),
                        ))
                    }
                }
                "compose_ps" | "compose_up" | "compose_down" | "compose_restart" | "up" | "down" => {
                    let proj_raw = compose_proj_opt
                        .or(req.container_id.as_deref().map(str::trim).filter(|s| !s.is_empty()))
                        .ok_or_else(|| {
                            (
                                "INVALID_BASTION_PARAMS",
                                format!("{op} 需要提供 service_name"),
                            )
                        })?;
                    let stack_slug = derive_bastion_stack_slug(proj_raw, "service_name")?;
                    let sub = match op.as_str() {
                        "compose_ps" => "ps",
                        "compose_up" | "up" => "up -d",
                        "compose_down" | "down" => "down",
                        "compose_restart" => "restart",
                        _ => unreachable!(),
                    };
                    Ok(BastionCommandPlan::Exec {
                        remote_command: format!("{} {sub}", compose_cmd_prefix(&stack_slug)),
                        op_summary: format!("{op}:{stack_slug}"),
                    })
                }
                _ => Err((
                    "BASTION_COMMAND_NOT_ALLOWED",
                    format!("安全策略拒绝非白名单堡垒机命令 `{op}`（禁止任意 shell 执行）"),
                )),
            }
        }
        "deploy" => {
            let yaml = req
                .compose_yaml
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    (
                        "INVALID_BASTION_PARAMS",
                        "deploy 需要提供非空 compose_yaml".to_string(),
                    )
                })?;
            if yaml.len() > MAX_COMPOSE_YAML_BYTES {
                return Err((
                    "COMPOSE_TOO_LARGE",
                    format!("compose_yaml 大小超过上限 ({MAX_COMPOSE_YAML_BYTES} 字节)"),
                ));
            }
            if let Err(err) = validate_compose_file_text(yaml, None) {
                return Err((
                    "COMPOSE_SECURITY_BLOCKED",
                    format!("Compose 安全策略拒绝部署: {err}"),
                ));
            }
            let raw_slug = compose_proj_opt
                .or(req.container_id.as_deref().map(str::trim).filter(|s| !s.is_empty()))
                .unwrap_or("bastion-stack");
            let stack_slug = derive_bastion_stack_slug(raw_slug, "service_name")
                .map_err(|(_, msg)| ("INVALID_BASTION_PARAMS", msg))?;
            Ok(BastionCommandPlan::Deploy {
                stack_slug,
                compose_yaml: yaml.to_string(),
            })
        }
        "logs" => {
            let tail = req.tail_lines.unwrap_or(100).clamp(1, 1000);
            if let Some(proj_raw) = compose_proj_opt {
                let stack_slug = derive_bastion_stack_slug(proj_raw, "service_name")?;
                Ok(BastionCommandPlan::Logs {
                    remote_command: format!(
                        "{} logs --tail {tail}",
                        compose_cmd_prefix(&stack_slug)
                    ),
                    op_summary: format!("compose_logs:{stack_slug}:tail={tail}"),
                })
            } else if let Some(cid_raw) = req
                .container_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let cid = validate_docker_identifier(cid_raw, "container_id")
                    .map_err(|e| ("BASTION_COMMAND_NOT_ALLOWED", e))?;
                Ok(BastionCommandPlan::Logs {
                    remote_command: format!("docker logs --tail {tail} {}", shell_single_quote(&cid)),
                    op_summary: format!("docker_logs:{cid}:tail={tail}"),
                })
            } else {
                Err((
                    "INVALID_BASTION_PARAMS",
                    "logs 需要提供 container_id 或 service_name".to_string(),
                ))
            }
        }
        _ => Err(("INVALID_BASTION_ACTION", "未知堡垒机操作".to_string())),
    }
}

enum HostSshLookup {
    Ready(Box<StoredRemoteTarget>, ResolvedTargetAuth),
    Denied(StatusCode, &'static str, String),
}

fn load_host_ssh_target_and_auth(
    state: &OrgServerState,
    conn: &Connection,
    host_id: &str,
) -> Result<HostSshLookup, ApiResp> {
    let row: Option<(String, Option<String>, String, String)> = conn
        .query_row(
            "SELECT secret_id, host_key_sha256, ciphertext_b64, nonce_b64
             FROM org_vault_secrets
             WHERE scope_kind = 'host_ssh' AND target_id = ?1",
            params![host_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_STORAGE", e.to_string()))?;

    let Some((secret_id, col_fp, ct_b64, nonce_b64)) = row else {
        return Ok(HostSshLookup::Denied(
            StatusCode::NOT_FOUND,
            "VAULT_SECRET_NOT_FOUND",
            format!("组织保险库未配置主机 `{host_id}` 的 SSH 凭据"),
        ));
    };

    let mut env = match decrypt_secret_envelope(
        state,
        &secret_id,
        "host_ssh",
        host_id,
        &ct_b64,
        &nonce_b64,
    ) {
        Ok(e) => e,
        Err(err) => {
            return Ok(HostSshLookup::Denied(
                StatusCode::INTERNAL_SERVER_ERROR,
                "VAULT_DECRYPT_FAILED",
                err,
            ));
        }
    };

    // Fallback host/port/username from `org_assets` (`host_server`) if omitted in secret metadata
    let asset_meta: Value = conn
        .query_row(
            "SELECT meta_json FROM org_assets WHERE asset_id = ?1 AND asset_type = 'host_server'",
            params![host_id],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or_else(|| json!({}));

    let raw_host = env
        .metadata
        .get("host")
        .or_else(|| env.secret_fields.get("host"))
        .map(String::as_str)
        .or_else(|| asset_meta.get("host").and_then(Value::as_str))
        .unwrap_or("")
        .trim()
        .to_string();
    let host = match validate_safe_host(&raw_host) {
        Ok(h) => h,
        Err(e) => {
            return Ok(HostSshLookup::Denied(
                StatusCode::BAD_REQUEST,
                "INVALID_HOST_CONFIG",
                format!("主机 `{host_id}` 缺少有效的 SSH 主机地址: {e}"),
            ));
        }
    };

    let port: u16 = env
        .metadata
        .get("port")
        .or_else(|| env.secret_fields.get("port"))
        .and_then(|s| s.trim().parse::<u16>().ok())
        .or_else(|| {
            asset_meta
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
        })
        .filter(|&p| p > 0)
        .unwrap_or(22);

    let username = env
        .metadata
        .get("username")
        .or_else(|| env.secret_fields.get("username"))
        .map(String::as_str)
        .or_else(|| {
            asset_meta
                .get("username")
                .or_else(|| asset_meta.get("ssh_user"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("root")
        .to_string();

    let raw_fp = col_fp
        .as_deref()
        .or_else(|| env.metadata.get("host_key_sha256").map(String::as_str))
        .unwrap_or("");
    let pinned_fp = match validate_host_key_sha256(raw_fp) {
        Ok(fp) => fp,
        Err(e) => {
            return Ok(HostSshLookup::Denied(
                StatusCode::BAD_REQUEST,
                "HOST_KEY_NOT_PINNED",
                format!("主机 `{host_id}` 未钉扎有效的 host_key_sha256: {e}"),
            ));
        }
    };

    let auth = ResolvedTargetAuth {
        ssh_privkey: env.secret_fields.remove("ssh_privkey").map(|mut s| {
            let out = s.clone();
            wipe_string_in_place(&mut s);
            out
        }),
        ssh_passphrase: env.secret_fields.remove("ssh_passphrase").map(|mut s| {
            let out = s.clone();
            wipe_string_in_place(&mut s);
            out
        }),
        ssh_password: env.secret_fields.remove("ssh_password").map(|mut s| {
            let out = s.clone();
            wipe_string_in_place(&mut s);
            out
        }),
        panel_api_token: None,
    };
    drop(env);

    let target = StoredRemoteTarget {
        target_id: host_id.to_string(),
        display_name: host_id.to_string(),
        env_tier: "staging".to_string(),
        connection_kind: "ssh".to_string(),
        host,
        mesh_ip: None,
        port,
        os: None,
        arch: None,
        capabilities: vec![],
        labels: vec![],
        public_port_map: BTreeMap::new(),
        ssh_config: Some(StoredSshConfig {
            enabled: true,
            port,
            username,
            host_key_sha256: Some(pinned_fp),
            ssh_key_ref: None,
            passphrase_ref: None,
            password_ref: None,
        }),
        panel_config: None,
    };

    Ok(HostSshLookup::Ready(Box::new(target), auth))
}

async fn handle_bastion_request(
    state: OrgServerState,
    headers: HeaderMap,
    route_action: &'static str,
    req: BastionRouteRequest,
) -> ApiResp {
    let host_id = match validate_host_id_param(&req.host_id) {
        Ok(h) => h,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_HOST_ID", msg),
    };

    let (prepared, plan) = {
        let conn = state.conn.lock().expect("db");

        // 1. Authenticate active member Bearer session (verifies not revoked & device active).
        let caller = match authenticate_caller(&state, &conn, &headers) {
            Ok(c) => c,
            Err(r) => return r,
        };

        // 2. Enforce FadeLicenseState::Active (`B04`: BastionUse allowed during expiry ONLY if
        //    explicit `emergency == true` admin emergency action).
        if caller.license_state == FadeLicenseState::ExpiredRestricted {
            let is_admin_emergency = req.emergency
                && matches!(caller.member.role, FadeOrgRole::Owner | FadeOrgRole::Admin);
            if !is_admin_emergency
                || !FadeAction::BastionUse.allowed_during_license_expiry(true)
            {
                return deny_bastion(
                    &state,
                    &conn,
                    &caller.member.member_id,
                    route_action,
                    &host_id,
                    BastionDeny {
                        status: StatusCode::FORBIDDEN,
                        code: "LICENSE_EXPIRED_MUTATION_RESTRICTED",
                        msg: "B04: 组织实例授权已到期，仅管理员显式 emergency=true 应急恢复可使用堡垒机"
                            .into(),
                    },
                );
            }
        }

        if !caller.member.has_action(FadeAction::BastionUse) {
            return deny_bastion(
                &state,
                &conn,
                &caller.member.member_id,
                route_action,
                &host_id,
                BastionDeny {
                    status: StatusCode::FORBIDDEN,
                    code: "ORG_PERMISSION_DENIED",
                    msg: format!(
                        "当前成员角色 `{}` 无权执行 `BastionUse`",
                        caller.member.role.as_str()
                    ),
                },
            );
        }

        // 3. Check `org_host_grants` for the member or their `department_id` (`revoked_at IS NULL`).
        let granted = match check_member_host_grant(
            &conn,
            &caller.member.member_id,
            caller.member.department_id.as_deref(),
            &host_id,
            route_action,
        ) {
            Ok(v) => v,
            Err(e) => {
                return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GRANT_STORAGE", e);
            }
        };
        if !granted {
            return deny_bastion(
                &state,
                &conn,
                &caller.member.member_id,
                route_action,
                &host_id,
                BastionDeny {
                    status: StatusCode::FORBIDDEN,
                    code: "ORG_HOST_GRANT_DENIED",
                    msg: format!(
                        "成员 `{}` 未获主机 `{host_id}` 的堡垒机 `{route_action}` 授权或授权已被撤销",
                        caller.member.login_handle
                    ),
                },
            );
        }

        // Validate allowlisted command/payload before touching vault secrets or SSH.
        let plan = match build_command_plan(route_action, &req) {
            Ok(p) => p,
            Err((code, msg)) => {
                return deny_bastion(
                    &state,
                    &conn,
                    &caller.member.member_id,
                    route_action,
                    &host_id,
                    BastionDeny {
                        status: StatusCode::BAD_REQUEST,
                        code,
                        msg,
                    },
                );
            }
        };

        // 4a. Decrypt SSH secret strictly in-memory.
        let (target, auth) = match load_host_ssh_target_and_auth(&state, &conn, &host_id) {
            Ok(HostSshLookup::Ready(t, a)) => (*t, a),
            Ok(HostSshLookup::Denied(status, code, msg)) => {
                return deny_bastion(
                    &state,
                    &conn,
                    &caller.member.member_id,
                    route_action,
                    &host_id,
                    BastionDeny { status, code, msg },
                );
            }
            Err(resp) => return resp,
        };

        (
            PreparedBastionTarget {
                target,
                auth,
                actor_id: caller.member.member_id,
            },
            plan,
        )
    };

    // 4b. Execute over `russh` outside the SQLite mutex lock.
    let exec_result = execute_bastion_ssh(&prepared, plan).await;

    // 5. Write immutable audit log on both allow and deny/failure, scrub output before truncating.
    match exec_result {
        Ok(outcome) => {
            let audit_detail = scrub_and_truncate(
                &format!(
                    "op={}, exit_code={}, ok={}, emergency={}",
                    outcome.op_summary, outcome.exit_code, outcome.ok, req.emergency
                ),
                Some(&prepared.auth),
                2048,
            );
            let conn = state.conn.lock().expect("db");
            let audit_id = match write_bastion_audit_with_id(
                &state,
                &conn,
                &prepared.actor_id,
                &format!("bastion.{route_action}"),
                &host_id,
                "allow",
                &audit_detail,
            ) {
                Ok(id) => id,
                Err(r) => return r,
            };

            let resp = OrgBastionExecResponse {
                ok: outcome.ok,
                host_id: host_id.clone(),
                action: route_action.to_string(),
                exit_code: Some(outcome.exit_code),
                stdout_redacted: outcome.stdout_redacted,
                stderr_redacted: outcome.stderr_redacted,
                audit_log_id: Some(audit_id),
            };
            let mut val = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
            if let Some(probe) = outcome.probe_dto
                && let Some(obj) = val.as_object_mut()
            {
                obj.insert("probe".into(), serde_json::to_value(probe).unwrap_or(Value::Null));
            }
            ok_json(val)
        }
        Err((status, code, raw_err)) => {
            let scrubbed_err = scrub_and_truncate(&raw_err, Some(&prepared.auth), 4096);
            let conn = state.conn.lock().expect("db");
            if let Err(audit_err) = write_bastion_audit_with_id(
                &state,
                &conn,
                &prepared.actor_id,
                &format!("bastion.{route_action}"),
                &host_id,
                "deny",
                &format!("{code}: {scrubbed_err}"),
            ) {
                return audit_err;
            }
            err_json(status, code, scrubbed_err)
        }
    }
}

struct BastionSshOutcome {
    ok: bool,
    exit_code: i32,
    stdout_redacted: String,
    stderr_redacted: String,
    op_summary: String,
    probe_dto: Option<wpmmcc_protocol::RemoteNodeProbeDto>,
}

fn map_ssh_error(
    e: wpmmcc_remote_deploy::error::RemoteDeployError,
) -> (StatusCode, &'static str, String) {
    let code = match e {
        wpmmcc_remote_deploy::error::RemoteDeployError::HostKeyMismatch(_)
        | wpmmcc_remote_deploy::error::RemoteDeployError::HostKeyNotPinned { .. } => {
            "BASTION_HOST_KEY_MISMATCH"
        }
        wpmmcc_remote_deploy::error::RemoteDeployError::AuthFailed(_) => "BASTION_AUTH_FAILED",
        _ => "BASTION_SSH_FAILED",
    };
    (StatusCode::BAD_GATEWAY, code, e.to_string())
}

async fn execute_bastion_ssh(
    prepared: &PreparedBastionTarget,
    plan: BastionCommandPlan,
) -> Result<BastionSshOutcome, (StatusCode, &'static str, String)> {
    match plan {
        BastionCommandPlan::Probe => {
            let probe = probe_node_via_ssh(&prepared.target, &prepared.auth)
                .await
                .map_err(map_ssh_error)?;
            let raw_json = serde_json::to_string_pretty(&probe).unwrap_or_default();
            let stdout_redacted =
                scrub_and_truncate(&raw_json, Some(&prepared.auth), MAX_BASTION_OUTPUT_BYTES);
            Ok(BastionSshOutcome {
                ok: probe.reachable,
                exit_code: 0,
                stdout_redacted,
                stderr_redacted: String::new(),
                op_summary: "probe".to_string(),
                probe_dto: Some(probe),
            })
        }
        BastionCommandPlan::Exec {
            remote_command,
            op_summary,
        }
        | BastionCommandPlan::Logs {
            remote_command,
            op_summary,
        } => {
            let mut sess = SshClientSession::connect(&prepared.target, &prepared.auth)
                .await
                .map_err(map_ssh_error)?;
            let res = sess
                .exec_redacted(&remote_command, Some(&prepared.auth))
                .await;
            sess.close().await;
            let out = res.map_err(map_ssh_error)?;
            let exit_code = i32::try_from(out.exit_code).unwrap_or(1);
            Ok(BastionSshOutcome {
                ok: exit_code == 0,
                exit_code,
                stdout_redacted: scrub_and_truncate(
                    &out.stdout,
                    Some(&prepared.auth),
                    MAX_BASTION_OUTPUT_BYTES,
                ),
                stderr_redacted: scrub_and_truncate(
                    &out.stderr,
                    Some(&prepared.auth),
                    MAX_BASTION_OUTPUT_BYTES,
                ),
                op_summary,
                probe_dto: None,
            })
        }
        BastionCommandPlan::Deploy {
            stack_slug,
            compose_yaml,
        } => {
            let mut sess = SshClientSession::connect(&prepared.target, &prepared.auth)
                .await
                .map_err(map_ssh_error)?;
            let stack_dir = format!("/opt/wpmmcc/bastion/{stack_slug}");
            if let Err(e) = sess.ensure_remote_dir(&stack_dir, Some(&prepared.auth)).await {
                sess.close().await;
                return Err(map_ssh_error(e));
            }
            let compose_path = format!("{stack_dir}/docker-compose.yml");
            if let Err(e) = sess
                .sftp_write_file(&compose_path, compose_yaml.as_bytes())
                .await
            {
                sess.close().await;
                return Err((StatusCode::BAD_GATEWAY, "BASTION_SFTP_FAILED", e.to_string()));
            }
            let deploy_cmd = format!(
                "{} up -d --remove-orphans",
                compose_cmd_prefix(&stack_slug)
            );
            let res = sess.exec_redacted(&deploy_cmd, Some(&prepared.auth)).await;
            sess.close().await;
            let out = res.map_err(map_ssh_error)?;
            let exit_code = i32::try_from(out.exit_code).unwrap_or(1);
            Ok(BastionSshOutcome {
                ok: exit_code == 0,
                exit_code,
                stdout_redacted: scrub_and_truncate(
                    &out.stdout,
                    Some(&prepared.auth),
                    MAX_BASTION_OUTPUT_BYTES,
                ),
                stderr_redacted: scrub_and_truncate(
                    &out.stderr,
                    Some(&prepared.auth),
                    MAX_BASTION_OUTPUT_BYTES,
                ),
                op_summary: format!("deploy:{stack_slug}:{}", Utc::now().timestamp()),
                probe_dto: None,
            })
        }
    }
}

pub(crate) async fn bastion_probe(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<BastionRouteRequest>,
) -> impl IntoResponse {
    handle_bastion_request(state, headers, "probe", req).await
}

pub(crate) async fn bastion_exec(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<BastionRouteRequest>,
) -> impl IntoResponse {
    handle_bastion_request(state, headers, "exec", req).await
}

pub(crate) async fn bastion_deploy(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<BastionRouteRequest>,
) -> impl IntoResponse {
    handle_bastion_request(state, headers, "deploy", req).await
}

pub(crate) async fn bastion_logs(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<BastionRouteRequest>,
) -> impl IntoResponse {
    handle_bastion_request(state, headers, "logs", req).await
}
