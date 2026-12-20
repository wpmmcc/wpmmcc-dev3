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
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;
use wpmmcc_protocol::{
    FadeAction, FadeLicenseState, FadeOrgRole, OrgBastionExecResponse, validate_tunnel_domain,
};
use wpmmcc_recipe_parser::validate_compose_file_text;
use wpmmcc_remote_deploy::broker::{ResolvedTargetAuth, scrub_remote_output};
use wpmmcc_remote_deploy::config::{
    StoredRemoteTarget, StoredSshConfig, validate_host_key_sha256, validate_safe_host,
};
use wpmmcc_remote_deploy::ssh::{SshClientSession, probe_node_via_ssh, shell_single_quote};

use crate::vault::{
    check_member_host_grant, check_member_tunnel_grant, decrypt_secret_envelope,
    wipe_string_in_place,
};
use crate::{ApiResp, OrgServerState, authenticate_caller, enforce_org_action, err_json, ok_json};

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
            let compose_images = wpmmcc_env_providers::extract_compose_images_from_yaml(&compose_yaml);
            if !compose_images.is_empty() {
                let intranet_mirror = std::env::var("WPMMCC_INTRANET_DOCKER_MIRROR").ok();
                if let Err(e) = wpmmcc_remote_deploy::image_pull::ensure_remote_images_smart(
                    &mut sess,
                    &prepared.target,
                    &prepared.auth,
                    &compose_images,
                    "auto",
                    None,
                    intranet_mirror.as_deref(),
                    false,
                )
                .await
                {
                    sess.close().await;
                    return Err(map_ssh_error(e));
                }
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

pub(crate) type BastionTargetAuthResult =
    Result<(StoredRemoteTarget, ResolvedTargetAuth), (StatusCode, &'static str, String)>;

pub(crate) fn load_host_ssh_target_and_auth_pub(
    state: &OrgServerState,
    conn: &Connection,
    host_id: &str,
) -> Result<BastionTargetAuthResult, ApiResp> {
    match load_host_ssh_target_and_auth(state, conn, host_id)? {
        HostSshLookup::Ready(t, a) => Ok(Ok((*t, a))),
        HostSshLookup::Denied(st, code, msg) => Ok(Err((st, code, msg))),
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct BastionTunnelRouteReq {
    pub host_id: String,
    pub tunnel_domain: String,
    pub remote_bind_port: u16,
    #[serde(default)]
    pub local_target_url: Option<String>,
    #[serde(default)]
    pub admin_listen_addr: Option<String>,
    #[serde(default = "default_true_bool")]
    pub enable_https: bool,
    #[serde(default)]
    pub dry_run: bool,
}

fn default_true_bool() -> bool {
    true
}

fn validate_caddy_loopback_admin(raw: Option<&str>) -> Result<String, String> {
    let trimmed_opt = raw.map(str::trim).filter(|s| !s.is_empty());
    let stripped = match trimmed_opt {
        None => None,
        Some(s) => {
            if let Some(rest) = s.strip_prefix("http://") {
                if rest.trim().is_empty() {
                    return Err("Caddy Admin API 地址不能为空".to_string());
                }
                Some(rest)
            } else {
                Some(s)
            }
        }
    };
    wpmmcc_remote_deploy::caddy::validate_caddy_admin_listen_addr(stripped)
        .map_err(|e| e.to_string())
}

pub(crate) async fn authorize_bastion_tunnel(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<BastionTunnelRouteReq>,
) -> ApiResp {
    let host_id = match validate_host_id_param(&req.host_id) {
        Ok(h) => h,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_HOST_ID", msg),
    };
    let domain = req.tunnel_domain.trim().to_ascii_lowercase();
    if let Err(msg) = validate_tunnel_domain(&domain) {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_TUNNEL_DOMAIN", msg);
    }
    if let Err(msg) = validate_caddy_loopback_admin(req.admin_listen_addr.as_deref()) {
        return err_json(StatusCode::BAD_REQUEST, "CADDY_ADMIN_NON_LOOPBACK", msg);
    }

    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::TunnelManage, false) {
        return r;
    }
    if let Err((st, code, msg)) = check_member_tunnel_grant(
        &conn,
        &caller.member.member_id,
        caller.member.department_id.as_deref(),
        &host_id,
        req.remote_bind_port,
        &domain,
    ) {
        return deny_bastion(
            &state,
            &conn,
            &caller.member.member_id,
            "tunnel_authorize",
            &host_id,
            BastionDeny {
                status: st,
                code,
                msg,
            },
        );
    }

    state.write_audit(
        &conn,
        &caller.member.member_id,
        "bastion.tunnel_authorize",
        &host_id,
        "allow",
        format!("domain={domain}, port={}", req.remote_bind_port),
    );

    ok_json(json!({
        "ok": true,
        "authorized": true,
        "host_id": host_id,
        "tunnel_domain": domain,
        "remote_bind_port": req.remote_bind_port,
    }))
}

pub(crate) async fn create_bastion_tunnel_route(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<BastionTunnelRouteReq>,
) -> ApiResp {
    let host_id = match validate_host_id_param(&req.host_id) {
        Ok(h) => h,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_HOST_ID", msg),
    };
    let domain = req.tunnel_domain.trim().to_ascii_lowercase();
    if let Err(msg) = validate_tunnel_domain(&domain) {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_TUNNEL_DOMAIN", msg);
    }
    let caddy_admin_addr = match validate_caddy_loopback_admin(req.admin_listen_addr.as_deref()) {
        Ok(a) => a,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "CADDY_ADMIN_NON_LOOPBACK", msg),
    };
    let local_target = req
        .local_target_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("http://127.0.0.1:8080")
        .to_string();

    let (caller, ssh_opt) = {
        let conn = state.conn.lock().expect("db");
        let caller = match authenticate_caller(&state, &conn, &headers) {
            Ok(c) => c,
            Err(r) => return r,
        };
        if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::TunnelManage, false) {
            return r;
        }
        if let Err((st, code, msg)) = check_member_tunnel_grant(
            &conn,
            &caller.member.member_id,
            caller.member.department_id.as_deref(),
            &host_id,
            req.remote_bind_port,
            &domain,
        ) {
            return deny_bastion(
                &state,
                &conn,
                &caller.member.member_id,
                "tunnel",
                &host_id,
                BastionDeny {
                    status: st,
                    code,
                    msg,
                },
            );
        }
        if req.dry_run {
            (caller, None)
        } else {
            match load_host_ssh_target_and_auth(&state, &conn, &host_id) {
                Ok(HostSshLookup::Ready(t, a)) => (caller, Some((*t, a))),
                Ok(HostSshLookup::Denied(st, code, msg)) => {
                    return deny_bastion(
                        &state,
                        &conn,
                        &caller.member.member_id,
                        "tunnel",
                        &host_id,
                        BastionDeny {
                            status: st,
                            code,
                            msg,
                        },
                    );
                }
                Err(r) => return r,
            }
        }
    };

    let caddy_route_json = json!({
        "@id": wpmmcc_remote_deploy::caddy::caddy_route_id_for_domain(&domain),
        "match": [{ "host": [domain] }],
        "handle": [{
            "handler": "reverse_proxy",
            "upstreams": [{ "dial": format!("127.0.0.1:{}", req.remote_bind_port) }]
        }],
        "terminal": true
    });
    let caddy_payload_str = serde_json::to_string(&caddy_route_json).unwrap();

    if let Some((target, auth)) = ssh_opt {
        let mut sess = match SshClientSession::connect(&target, &auth).await {
            Ok(s) => s,
            Err(e) => {
                let (st, code, msg) = map_ssh_error(e);
                let conn = state.conn.lock().expect("db");
                return deny_bastion(
                    &state,
                    &conn,
                    &caller.member.member_id,
                    "tunnel",
                    &host_id,
                    BastionDeny {
                        status: st,
                        code,
                        msg,
                    },
                );
            }
        };
        let cmd = build_caddy_route_add_curl_cmd(&caddy_admin_addr, &caddy_payload_str);
        let res = sess.exec_redacted(&cmd, Some(&auth)).await;
        sess.close().await;
        match res {
            Ok(o) if o.exit_code == 0 => {}
            Ok(o) => {
                let err_msg = scrub_and_truncate(&o.stderr, Some(&auth), 2048);
                let conn = state.conn.lock().expect("db");
                return deny_bastion(
                    &state,
                    &conn,
                    &caller.member.member_id,
                    "tunnel",
                    &host_id,
                    BastionDeny {
                        status: StatusCode::BAD_GATEWAY,
                        code: "CADDY_ADMIN_API_FAILED",
                        msg: format!("更新回环 Caddy Admin API 失败 (exit={}): {err_msg}", o.exit_code),
                    },
                );
            }
            Err(e) => {
                let (st, code, msg) = map_ssh_error(e);
                let conn = state.conn.lock().expect("db");
                return deny_bastion(
                    &state,
                    &conn,
                    &caller.member.member_id,
                    "tunnel",
                    &host_id,
                    BastionDeny {
                        status: st,
                        code,
                        msg,
                    },
                );
            }
        }
    }

    let route_id = format!("otun_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = state.now_rfc3339();
    let conn = state.conn.lock().expect("db");
    if let Err(e) = conn.execute(
        "INSERT INTO org_tunnel_routes
            (route_id, host_id, member_id, tunnel_domain, remote_bind_port, local_target_url, enable_https, status, revoked_at, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active', NULL, ?8, ?8)",
        params![
            route_id,
            host_id,
            caller.member.member_id,
            domain,
            i64::from(req.remote_bind_port),
            local_target,
            i64::from(req.enable_https),
            now,
        ],
    ) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "TUNNEL_STORAGE", e.to_string());
    }

    state.write_audit(
        &conn,
        &caller.member.member_id,
        "bastion.tunnel_create",
        &route_id,
        "allow",
        format!(
            "host={host_id}, domain={domain}, port={}, caddy_admin={caddy_admin_addr}, dry_run={}",
            req.remote_bind_port, req.dry_run
        ),
    );

    ok_json(json!({
        "ok": true,
        "route": {
            "route_id": route_id,
            "host_id": host_id,
            "member_id": caller.member.member_id,
            "tunnel_domain": domain,
            "remote_bind_port": req.remote_bind_port,
            "local_target_url": local_target,
            "caddy_admin_addr": caddy_admin_addr,
            "enable_https": req.enable_https,
            "caddy_route_json": caddy_route_json,
            "status": "active",
            "created_at": now,
        }
    }))
}

pub(crate) async fn list_bastion_tunnel_routes(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> ApiResp {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let is_priv = matches!(
        caller.member.role,
        FadeOrgRole::Owner | FadeOrgRole::Admin | FadeOrgRole::Operator
    ) && (caller.member.has_action(FadeAction::PolicyConfigure)
        || caller.member.has_action(FadeAction::TunnelManage));
    if !is_priv && !caller.member.has_action(FadeAction::TunnelManage) {
        return err_json(StatusCode::FORBIDDEN, "ORG_PERMISSION_DENIED", "无权查看隧道路由");
    }
    let Ok(mut stmt) = conn.prepare(
        "SELECT route_id, host_id, member_id, tunnel_domain, remote_bind_port, local_target_url, enable_https, status, revoked_at, created_at, updated_at
         FROM org_tunnel_routes ORDER BY created_at DESC",
    ) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "TUNNEL_STORAGE", "无法查询隧道路由");
    };
    let rows = match stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(2)?,
            json!({
                "route_id": r.get::<_, String>(0)?,
                "host_id": r.get::<_, String>(1)?,
                "member_id": r.get::<_, String>(2)?,
                "tunnel_domain": r.get::<_, String>(3)?,
                "remote_bind_port": r.get::<_, i64>(4)?,
                "local_target_url": r.get::<_, String>(5)?,
                "enable_https": r.get::<_, i64>(6)? != 0,
                "status": r.get::<_, String>(7)?,
                "revoked_at": r.get::<_, Option<String>>(8)?,
                "created_at": r.get::<_, String>(9)?,
                "updated_at": r.get::<_, String>(10)?,
            }),
        ))
    }) {
        Ok(r) => r,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "TUNNEL_STORAGE", e.to_string()),
    };
    let routes: Vec<Value> = rows
        .filter_map(Result::ok)
        .filter(|(mid, _)| is_priv || mid == &caller.member.member_id)
        .map(|(_, v)| v)
        .collect();
    ok_json(json!({ "ok": true, "routes": routes }))
}

pub(crate) async fn revoke_bastion_tunnel_route(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(route_id): AxumPath<String>,
) -> ApiResp {
    let (now, tunnel_domain, ssh_cleanup_opt) = {
        let conn = state.conn.lock().expect("db");
        let caller = match authenticate_caller(&state, &conn, &headers) {
            Ok(c) => c,
            Err(r) => return r,
        };
        let is_admin = matches!(caller.member.role, FadeOrgRole::Owner | FadeOrgRole::Admin);
        if is_admin && caller.member.has_action(FadeAction::RevokeMemberOrDevice) {
            if let Err(r) = enforce_org_action(
                &state,
                &conn,
                &caller,
                FadeAction::RevokeMemberOrDevice,
                false,
            ) {
                return r;
            }
        } else if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::TunnelManage, false) {
            return r;
        }
        let route_row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT member_id, host_id, tunnel_domain FROM org_tunnel_routes WHERE route_id = ?1",
                params![route_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .unwrap_or(None);
        let Some((owner_id, host_id, tunnel_domain)) = route_row else {
            return err_json(StatusCode::NOT_FOUND, "TUNNEL_ROUTE_NOT_FOUND", "隧道路由不存在");
        };
        if owner_id != caller.member.member_id && !is_admin {
            return err_json(StatusCode::FORBIDDEN, "ORG_PERMISSION_DENIED", "无权撤销他人隧道路由");
        }
        let now = state.now_rfc3339();
        conn.execute(
            "UPDATE org_tunnel_routes SET status = 'revoked', revoked_at = ?1, updated_at = ?1 WHERE route_id = ?2",
            params![now, route_id],
        )
        .ok();
        let ssh_opt = match load_host_ssh_target_and_auth(&state, &conn, &host_id) {
            Ok(HostSshLookup::Ready(target, auth)) => Some((*target, auth)),
            _ => None,
        };
        state.write_audit(
            &conn,
            &caller.member.member_id,
            "bastion.tunnel_revoke",
            &route_id,
            "allow",
            format!("Revoked reverse tunnel & Caddy route for `{tunnel_domain}`"),
        );
        (now, tunnel_domain, ssh_opt)
    };

    // Best-effort loopback Caddy Admin API route removal over SSH without blocking revocation if host is offline
    let mut caddy_cleanup_attempted = false;
    let mut caddy_cleanup_ok = false;
    if let Some((target, auth)) = ssh_cleanup_opt {
        caddy_cleanup_attempted = true;
        let dom_copy = tunnel_domain.clone();
        let cleanup_fut = async move {
            let mut sess = SshClientSession::connect(&target, &auth).await.ok()?;
            let res = wpmmcc_remote_deploy::caddy::remove_caddy_routes_remote(
                &mut sess,
                None,
                std::slice::from_ref(&dom_copy),
            )
            .await;
            sess.close().await;
            res.ok()
        };
        if let Ok(Some(())) =
            tokio::time::timeout(std::time::Duration::from_secs(5), cleanup_fut).await
        {
            caddy_cleanup_ok = true;
        }
    }

    ok_json(json!({
        "ok": true,
        "route_id": route_id,
        "revoked_at": now,
        "caddy_cleanup_attempted": caddy_cleanup_attempted,
        "caddy_cleanup_ok": caddy_cleanup_ok,
    }))
}

fn build_caddy_route_add_curl_cmd(caddy_admin_addr: &str, caddy_payload_str: &str) -> String {
    format!(
        "curl -sf -X POST -H 'Content-Type: application/json' -H {} -d {} {}",
        shell_single_quote(&format!("Origin: http://{caddy_admin_addr}")),
        shell_single_quote(caddy_payload_str),
        shell_single_quote(&format!(
            "http://{caddy_admin_addr}/config/apps/http/servers/srv0/routes"
        ))
    )
}

#[cfg(test)]
mod tests {
    use super::{build_caddy_route_add_curl_cmd, validate_caddy_loopback_admin};

    #[test]
    fn caddy_loopback_validator_rejects_userinfo_bypass_and_non_loopback() {
        assert_eq!(
            validate_caddy_loopback_admin(None).unwrap(),
            "127.0.0.1:2019"
        );
        assert_eq!(
            validate_caddy_loopback_admin(Some("http://127.0.0.1:2019")).unwrap(),
            "127.0.0.1:2019"
        );
        assert_eq!(
            validate_caddy_loopback_admin(Some("localhost:2020")).unwrap(),
            "127.0.0.1:2020"
        );

        assert!(validate_caddy_loopback_admin(Some("127.0.0.1:2019@evil.example")).is_err());
        assert!(validate_caddy_loopback_admin(Some("http://127.0.0.1:2019@evil.example")).is_err());
        assert!(validate_caddy_loopback_admin(Some("127.0.0.1@evil.example:2019")).is_err());
        assert!(validate_caddy_loopback_admin(Some("0.0.0.0:2019")).is_err());
        assert!(validate_caddy_loopback_admin(Some("http://")).is_err());
    }

    #[test]
    fn caddy_route_add_curl_includes_loopback_origin_header() {
        let cmd = build_caddy_route_add_curl_cmd("127.0.0.1:2019", r#"{"@id":"wpmmcc_route_a"}"#);
        assert!(
            cmd.contains("-H 'Origin: http://127.0.0.1:2019'"),
            "missing enforce_origin header in cmd: {cmd}"
        );
        assert!(
            cmd.contains("'http://127.0.0.1:2019/config/apps/http/servers/srv0/routes'"),
            "missing Caddy routes endpoint in cmd: {cmd}"
        );
    }
}
