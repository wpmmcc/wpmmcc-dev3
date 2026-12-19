//! Organization-Managed MCP Gateway Proxy (`Phase 2B-M2`, Decision #8).
//!
//! Enforces on EVERY gateway management & RPC route:
//! 1. Active member Bearer session (`authenticate_caller`: not revoked, device active).
//! 2. `FadeLicenseState::Active` / `CloudUnreachableGrace` (`B04`: `FadeAction::McpGatewayUse`
//!    is blocked during license expiry).
//! 3. Active `org_mcp_grants` for the caller `member_id` or `department_id` (`revoked_at IS NULL`).
//! 4. Server-side `read_only` vs `read_write` tool-call classification: mutating RPC calls return
//!    `403 ORG_MCP_READONLY_DENIED` unless the matching active grant allows `read_write`.
//! 5. In-memory AEAD decryption of `org_vault_secrets` credentials, secret scrubbing before
//!    truncation or JSON return, and immutable `org_audit_logs` rows on BOTH allow and deny.

use std::time::Duration;

use axum::{
    Json,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;
use wpmmcc_env_providers::redact_secrets;
use wpmmcc_protocol::{
    FadeAction, FadeOrgRole, OrgMcpConnectionRecord, OrgMcpGrantRecord,
};

use crate::vault::{decrypt_secret_envelope, wipe_string_in_place};
use crate::{OrgServerState, authenticate_caller, enforce_org_action, err_json, ok_json};

const MAX_MCP_RPC_BODY_BYTES: usize = 512 * 1024;

#[derive(Debug, Deserialize)]
pub(crate) struct UpsertOrgMcpConnectionReq {
    #[serde(default)]
    pub conn_id: Option<String>,
    pub platform_id: String,
    pub display_name: String,
    #[serde(default = "default_transport_mode")]
    pub transport_mode: String,
    pub endpoint_url: String,
    #[serde(default)]
    pub vault_secret_id: Option<String>,
    #[serde(default = "default_active_status")]
    pub status: String,
}

fn default_transport_mode() -> String {
    "official_remote_http".to_string()
}

fn default_active_status() -> String {
    "active".to_string()
}

#[derive(Debug, Deserialize)]
pub(crate) struct ListOrgMcpGrantsQuery {
    #[serde(default)]
    pub include_revoked: Option<u8>,
    #[serde(default)]
    pub conn_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpsertOrgMcpGrantReq {
    #[serde(default)]
    pub grant_id: Option<String>,
    pub conn_id: String,
    #[serde(default)]
    pub subject_type: Option<String>,
    #[serde(default)]
    pub subject_id: Option<String>,
    #[serde(default)]
    pub member_id: Option<String>,
    #[serde(default)]
    pub department_id: Option<String>,
    /// `"read_only"` | `"read_write"`
    pub access_mode: String,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
}

fn validate_safe_id(raw: &str, label: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 128
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return Err(format!("{label} 非法（仅允许 1..=128 位 ASCII 字母/数字及 - _ . :）"));
    }
    Ok(clean.to_string())
}

fn validate_gateway_endpoint_url(raw: &str) -> Result<String, String> {
    let clean = raw.trim().trim_end_matches('/').to_string();
    let parsed = reqwest::Url::parse(&clean)
        .map_err(|_| "endpoint_url 不是合法的 URL".to_string())?;
    let host = parsed.host_str().unwrap_or("");
    let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]");
    match parsed.scheme() {
        "https" => Ok(clean),
        "http" if is_loopback => Ok(clean),
        "http" => Err("组织 MCP 网关远端端点必须使用 HTTPS（仅允许本机回环地址使用 HTTP）".into()),
        other => Err(format!("不支持的协议 `{other}`，仅支持 https 或本机回环 http")),
    }
}

fn is_privileged_mcp_manager(role: FadeOrgRole) -> bool {
    matches!(role, FadeOrgRole::Owner | FadeOrgRole::Admin | FadeOrgRole::Operator)
}

fn required_manage_action(role: FadeOrgRole) -> Option<FadeAction> {
    match role {
        FadeOrgRole::Owner | FadeOrgRole::Admin => Some(FadeAction::PolicyConfigure),
        FadeOrgRole::Operator => Some(FadeAction::HostManage),
        _ => None,
    }
}

fn scrub_mcp_text(raw: &str, secret_literals: &[String], max_bytes: usize) -> String {
    let mut scrubbed = redact_secrets(raw);
    for sec in secret_literals {
        if !sec.is_empty() {
            scrubbed = scrubbed.replace(sec, "[REDACTED]");
        }
    }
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

fn scrub_json_value(val: Value, secret_literals: &[String]) -> Value {
    match val {
        Value::String(s) => Value::String(scrub_mcp_text(&s, secret_literals, MAX_MCP_RPC_BODY_BYTES)),
        Value::Array(arr) => {
            Value::Array(arr.into_iter().map(|v| scrub_json_value(v, secret_literals)).collect())
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k, scrub_json_value(v, secret_literals));
            }
            Value::Object(out)
        }
        other => other,
    }
}

/// Deterministic classification of an MCP JSON-RPC method + tool call into `"read_only"` vs `"read_write"`.
pub(crate) fn classify_mcp_rpc_call(method: &str, params: &Value) -> (&'static str, Option<String>) {
    let m = method.trim().to_ascii_lowercase();
    if matches!(
        m.as_str(),
        "initialize"
            | "notifications/initialized"
            | "ping"
            | "tools/list"
            | "resources/list"
            | "resources/read"
            | "resources/templates/list"
            | "prompts/list"
            | "prompts/get"
    ) {
        return ("read_only", None);
    }

    if m == "tools/call" {
        let tool_name = params
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let lower = tool_name.to_ascii_lowercase();
        let is_mutating_verb = [
            "create", "write", "update", "delete", "remove", "put", "post", "patch", "upsert",
            "send", "reply", "publish", "merge", "close", "archive", "trigger", "execute", "run",
            "dispatch", "approve", "reject", "revoke", "invite", "set_", "add_", "assign",
            "deploy", "cancel", "destroy", "drop", "insert", "mutate", "transition", "comment",
            "modify", "edit", "upload", "import", "bind", "unbind", "grant", "sync", "push",
        ]
        .iter()
        .any(|kw| {
            lower == *kw
                || lower.starts_with(&format!("{kw}_"))
                || lower.starts_with(&format!("{kw}-"))
                || lower.contains(&format!("_{kw}"))
                || lower.contains(&format!("-{kw}"))
                || lower.contains(&format!(".{kw}"))
                || lower.contains(&format!("/{kw}"))
        });

        let is_pure_read = !is_mutating_verb
            && [
                "get", "list", "search", "find", "fetch", "read", "query", "lookup", "describe",
                "inspect", "status", "ping", "info", "preview", "verify", "health", "count",
                "view", "show", "whoami", "check", "select",
            ]
            .iter()
            .any(|kw| {
                lower == *kw
                    || lower.starts_with(&format!("{kw}_"))
                    || lower.starts_with(&format!("{kw}-"))
                    || lower.contains(&format!("_{kw}"))
                    || lower.contains(&format!("-{kw}"))
                    || lower.contains(&format!(".{kw}"))
            });

        let mode = if is_pure_read { "read_only" } else { "read_write" };
        return (mode, Some(tool_name));
    }

    // Fail closed for unknown/custom mutating RPC methods
    ("read_write", None)
}

fn tool_matches_allowlist(allowed_tools: &[String], tool_name: &str) -> bool {
    if allowed_tools.is_empty() {
        return true;
    }
    let clean = tool_name.trim().to_ascii_lowercase();
    allowed_tools.iter().any(|rule| {
        let r = rule.trim().to_ascii_lowercase();
        if r == "*" {
            true
        } else if let Some(prefix) = r.strip_suffix('*') {
            clean.starts_with(prefix)
        } else {
            clean == r
        }
    })
}

struct ActiveMcpGrantRow {
    access_mode: String,
    allowed_tools: Vec<String>,
}

fn load_active_grants_for_caller(
    conn: &Connection,
    conn_id: &str,
    member_id: &str,
    department_id: Option<&str>,
) -> Result<Vec<ActiveMcpGrantRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT access_mode, allowed_tools_json
             FROM org_mcp_grants
             WHERE conn_id = ?1
               AND revoked_at IS NULL
               AND (
                   (subject_type = 'member' AND subject_id = ?2)
                   OR (?3 IS NOT NULL AND subject_type = 'department' AND subject_id = ?3)
               )
             ORDER BY updated_at DESC, grant_id ASC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![conn_id, member_id, department_id], |r| {
            let mode: String = r.get(0)?;
            let tools_raw: String = r.get(1)?;
            let tools: Vec<String> = serde_json::from_str(&tools_raw).unwrap_or_default();
            Ok(ActiveMcpGrantRow {
                access_mode: mode,
                allowed_tools: tools,
            })
        })
        .map_err(|e| e.to_string())?;
    Ok(rows.filter_map(Result::ok).collect())
}

fn row_to_connection(r: &rusqlite::Row<'_>) -> rusqlite::Result<OrgMcpConnectionRecord> {
    let ep: Option<String> = r.get(4)?;
    let vs: Option<String> = r.get(5)?;
    Ok(OrgMcpConnectionRecord {
        conn_id: r.get(0)?,
        platform_id: r.get(1)?,
        display_name: r.get(2)?,
        transport_mode: r.get(3)?,
        endpoint_url: ep.filter(|s| !s.trim().is_empty()),
        vault_secret_id: vs.unwrap_or_default(),
        status: r.get(6)?,
        created_by: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

fn row_to_grant(r: &rusqlite::Row<'_>) -> rusqlite::Result<OrgMcpGrantRecord> {
    let tools_raw: String = r.get(5)?;
    let allowed_tools: Vec<String> = serde_json::from_str(&tools_raw).unwrap_or_default();
    let pv: i64 = r.get(6)?;
    Ok(OrgMcpGrantRecord {
        grant_id: r.get(0)?,
        conn_id: r.get(1)?,
        subject_type: r.get(2)?,
        subject_id: r.get(3)?,
        access_mode: r.get(4)?,
        allowed_tools,
        policy_version: pv.max(1) as u64,
        revoked_at: r.get(7)?,
    })
}

pub(crate) async fn list_mcp_connections(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let db = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &db, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };

    let is_priv = is_privileged_mcp_manager(caller.member.role);
    if !is_priv
        && let Err(r) = enforce_org_action(&state, &db, &caller, FadeAction::McpGatewayUse, false)
    {
        return r;
    }

    let Ok(mut stmt) = db.prepare(
        "SELECT conn_id, platform_id, display_name, transport_mode, endpoint_url, vault_secret_id, status, created_by, updated_at
         FROM org_mcp_connections
         ORDER BY updated_at DESC, conn_id ASC",
    ) else {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "MCP_GATEWAY_STORAGE",
            "无法查询组织 MCP 网关连接",
        );
    };

    let all: Vec<OrgMcpConnectionRecord> = match stmt.query_map([], row_to_connection) {
        Ok(rows) => rows.filter_map(Result::ok).collect(),
        Err(e) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "MCP_GATEWAY_STORAGE",
                e.to_string(),
            );
        }
    };

    let connections: Vec<OrgMcpConnectionRecord> = if is_priv {
        all
    } else {
        all.into_iter()
            .filter(|c| {
                c.status == "active"
                    && load_active_grants_for_caller(
                        &db,
                        &c.conn_id,
                        &caller.member.member_id,
                        caller.member.department_id.as_deref(),
                    )
                    .map(|g| !g.is_empty())
                    .unwrap_or(false)
            })
            .collect()
    };

    ok_json(json!({
        "ok": true,
        "connections": connections,
    }))
}

pub(crate) async fn upsert_mcp_connection(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<UpsertOrgMcpConnectionReq>,
) -> impl IntoResponse {
    let db = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &db, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };

    let Some(required) = required_manage_action(caller.member.role) else {
        state.write_audit(
            &db,
            &caller.member.member_id,
            "mcp_gateway.connection_upsert",
            &req.platform_id,
            "deny",
            format!(
                "role `{}` cannot configure org MCP gateway connections",
                caller.member.role.as_str()
            ),
        );
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_PERMISSION_DENIED",
            "仅组织管理员或运维人员可配置组织 MCP 网关连接",
        );
    };
    if let Err(r) = enforce_org_action(&state, &db, &caller, required, false) {
        return r;
    }

    let platform_id = match validate_safe_id(&req.platform_id, "platform_id") {
        Ok(p) => p,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_PLATFORM_ID", msg),
    };
    let display_name = req.display_name.trim().to_string();
    if display_name.is_empty() || display_name.len() > 160 {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_DISPLAY_NAME",
            "display_name 不能为空且不超过 160 字符",
        );
    }
    let transport_mode = req.transport_mode.trim().to_ascii_lowercase();
    if !matches!(
        transport_mode.as_str(),
        "official_remote_http" | "self_hosted_container" | "org_mcp_gateway" | "local_http"
    ) {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_TRANSPORT_MODE",
            format!("不支持的传输模式 `{}`", req.transport_mode),
        );
    }
    let endpoint_url = match validate_gateway_endpoint_url(&req.endpoint_url) {
        Ok(u) => u,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_ENDPOINT_URL", msg),
    };
    let status = req.status.trim().to_ascii_lowercase();
    if !matches!(status.as_str(), "active" | "disabled") {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_STATUS",
            "status 仅支持 active 或 disabled",
        );
    }

    let vault_secret_id = req
        .vault_secret_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref sid) = vault_secret_id {
        let exists: Option<String> = db
            .query_row(
                "SELECT secret_id FROM org_vault_secrets WHERE secret_id = ?1",
                params![sid],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        if exists.is_none() {
            return err_json(
                StatusCode::BAD_REQUEST,
                "VAULT_SECRET_NOT_FOUND",
                format!("组织 Vault 中未找到凭据 `{sid}`"),
            );
        }
    }

    let conn_id = match req
        .conn_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match validate_safe_id(raw, "conn_id") {
            Ok(id) => id,
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_CONN_ID", msg),
        },
        None => format!("mcpgw_{}", &Uuid::new_v4().simple().to_string()[..10]),
    };

    let now = state.now_rfc3339();
    if let Err(e) = db.execute(
        "INSERT INTO org_mcp_connections
         (conn_id, platform_id, display_name, transport_mode, endpoint_url, vault_secret_id, status, created_by, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(conn_id) DO UPDATE SET
             platform_id = excluded.platform_id,
             display_name = excluded.display_name,
             transport_mode = excluded.transport_mode,
             endpoint_url = excluded.endpoint_url,
             vault_secret_id = excluded.vault_secret_id,
             status = excluded.status,
             updated_at = excluded.updated_at",
        params![
            conn_id,
            platform_id,
            display_name,
            transport_mode,
            endpoint_url,
            vault_secret_id,
            status,
            caller.member.member_id,
            now
        ],
    ) {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "MCP_GATEWAY_STORAGE",
            e.to_string(),
        );
    }

    state.write_audit(
        &db,
        &caller.member.member_id,
        "mcp_gateway.connection_upsert",
        &conn_id,
        "allow",
        format!(
            "platform={platform_id} transport={transport_mode} status={status} vault_secret={}",
            vault_secret_id.as_deref().unwrap_or("none")
        ),
    );

    let record = OrgMcpConnectionRecord {
        conn_id,
        platform_id,
        display_name,
        transport_mode,
        endpoint_url: Some(endpoint_url),
        vault_secret_id: vault_secret_id.unwrap_or_default(),
        status,
        created_by: caller.member.member_id.clone(),
        updated_at: now,
    };

    ok_json(json!({
        "ok": true,
        "connection": record,
    }))
}

pub(crate) async fn delete_mcp_connection(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(conn_id): AxumPath<String>,
) -> impl IntoResponse {
    let db = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &db, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };

    let Some(required) = required_manage_action(caller.member.role) else {
        state.write_audit(
            &db,
            &caller.member.member_id,
            "mcp_gateway.connection_delete",
            &conn_id,
            "deny",
            "insufficient role to delete org MCP connection",
        );
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_PERMISSION_DENIED",
            "仅组织管理员或运维人员可删除组织 MCP 网关连接",
        );
    };
    if let Err(r) = enforce_org_action(&state, &db, &caller, required, false) {
        return r;
    }

    let now = state.now_rfc3339();
    let _ = db.execute(
        "UPDATE org_mcp_grants SET revoked_at = ?1, policy_version = policy_version + 1, updated_at = ?1 WHERE conn_id = ?2 AND revoked_at IS NULL",
        params![now, conn_id.trim()],
    );
    let affected = db
        .execute(
            "DELETE FROM org_mcp_connections WHERE conn_id = ?1",
            params![conn_id.trim()],
        )
        .unwrap_or(0);
    if affected == 0 {
        state.write_audit(
            &db,
            &caller.member.member_id,
            "mcp_gateway.connection_delete",
            conn_id.trim(),
            "deny",
            "connection not found",
        );
        return err_json(
            StatusCode::NOT_FOUND,
            "MCP_CONNECTION_NOT_FOUND",
            "未找到指定 MCP 网关连接",
        );
    }

    let _ = db.execute(
        "UPDATE org_singleton SET policy_version = policy_version + 1, updated_at = ?1 WHERE singleton_id = 1",
        params![now],
    );

    state.write_audit(
        &db,
        &caller.member.member_id,
        "mcp_gateway.connection_delete",
        conn_id.trim(),
        "allow",
        "deleted org MCP gateway connection and associated grants",
    );

    ok_json(json!({
        "ok": true,
        "deleted_conn_id": conn_id.trim(),
    }))
}

pub(crate) async fn list_mcp_grants(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Query(q): Query<ListOrgMcpGrantsQuery>,
) -> impl IntoResponse {
    let db = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &db, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };

    let is_priv = is_privileged_mcp_manager(caller.member.role)
        || caller.member.has_action(FadeAction::AuditRead);
    let include_revoked = is_priv && q.include_revoked.unwrap_or(0) != 0;

    let sql = if include_revoked {
        "SELECT grant_id, conn_id, subject_type, subject_id, access_mode, allowed_tools_json, policy_version, revoked_at, created_by, updated_at
         FROM org_mcp_grants
         ORDER BY updated_at DESC, grant_id ASC"
    } else {
        "SELECT grant_id, conn_id, subject_type, subject_id, access_mode, allowed_tools_json, policy_version, revoked_at, created_by, updated_at
         FROM org_mcp_grants
         WHERE revoked_at IS NULL
         ORDER BY updated_at DESC, grant_id ASC"
    };

    let Ok(mut stmt) = db.prepare(sql) else {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "MCP_GRANT_STORAGE",
            "无法查询组织 MCP 授权",
        );
    };
    let rows: Vec<OrgMcpGrantRecord> = match stmt.query_map([], row_to_grant) {
        Ok(r) => r.filter_map(Result::ok).collect(),
        Err(e) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "MCP_GRANT_STORAGE",
                e.to_string(),
            );
        }
    };

    let conn_filter = q.conn_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let grants: Vec<OrgMcpGrantRecord> = rows
        .into_iter()
        .filter(|g| conn_filter.map(|cid| g.conn_id == cid).unwrap_or(true))
        .filter(|g| {
            if is_priv {
                true
            } else {
                (g.subject_type == "member" && g.subject_id == caller.member.member_id)
                    || (g.subject_type == "department"
                        && caller.member.department_id.as_deref() == Some(g.subject_id.as_str()))
            }
        })
        .collect();

    ok_json(json!({
        "ok": true,
        "grants": grants,
    }))
}

pub(crate) async fn upsert_mcp_grant(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<UpsertOrgMcpGrantReq>,
) -> impl IntoResponse {
    let db = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &db, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };

    let Some(required) = required_manage_action(caller.member.role) else {
        state.write_audit(
            &db,
            &caller.member.member_id,
            "mcp_gateway.grant_upsert",
            &req.conn_id,
            "deny",
            format!(
                "role `{}` cannot manage org MCP grants",
                caller.member.role.as_str()
            ),
        );
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_PERMISSION_DENIED",
            "仅组织管理员或运维人员可配置组织 MCP 授权",
        );
    };
    if let Err(r) = enforce_org_action(&state, &db, &caller, required, false) {
        return r;
    }

    let conn_id = match validate_safe_id(&req.conn_id, "conn_id") {
        Ok(c) => c,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_CONN_ID", msg),
    };
    let conn_exists: Option<String> = db
        .query_row(
            "SELECT conn_id FROM org_mcp_connections WHERE conn_id = ?1",
            params![conn_id],
            |r| r.get(0),
        )
        .optional()
        .unwrap_or(None);
    if conn_exists.is_none() {
        return err_json(
            StatusCode::NOT_FOUND,
            "MCP_CONNECTION_NOT_FOUND",
            format!("未找到 MCP 连接 `{conn_id}`"),
        );
    }

    let (subject_type, subject_id) = if let Some(mid) = req
        .member_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ("member".to_string(), mid.to_string())
    } else if let Some(did) = req
        .department_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ("department".to_string(), did.to_string())
    } else if let (Some(st), Some(sid)) = (
        req.subject_type.as_deref().map(str::trim),
        req.subject_id.as_deref().map(str::trim),
    ) {
        (st.to_ascii_lowercase(), sid.to_string())
    } else {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_SUBJECT",
            "请指定授权主体 member_id 或 department_id",
        );
    };

    if !matches!(subject_type.as_str(), "member" | "department") || subject_id.is_empty() {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_SUBJECT",
            "subject_type 仅支持 member 或 department",
        );
    }
    if subject_type == "member" {
        let member_ok: Option<String> = db
            .query_row(
                "SELECT member_id FROM org_members WHERE member_id = ?1",
                params![subject_id],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        if member_ok.is_none() {
            return err_json(
                StatusCode::NOT_FOUND,
                "MEMBER_NOT_FOUND",
                format!("未找到组织成员 `{subject_id}`"),
            );
        }
    } else {
        let dept_ok: Option<String> = db
            .query_row(
                "SELECT department_id FROM org_departments WHERE department_id = ?1",
                params![subject_id],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        if dept_ok.is_none() {
            return err_json(
                StatusCode::NOT_FOUND,
                "DEPARTMENT_NOT_FOUND",
                format!("未找到组织部门 `{subject_id}`"),
            );
        }
    }

    let access_mode = req.access_mode.trim().to_ascii_lowercase();
    if !matches!(access_mode.as_str(), "read_only" | "read_write") {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_ACCESS_MODE",
            "access_mode 仅支持 read_only 或 read_write",
        );
    }

    let mut allowed_tools: Vec<String> = req
        .allowed_tools
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    allowed_tools.sort();
    allowed_tools.dedup();
    let tools_json = serde_json::to_string(&allowed_tools).unwrap_or_else(|_| "[]".into());

    let now = state.now_rfc3339();
    let existing_grant: Option<(String, i64)> = if let Some(ref gid) = req
        .grant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        db.query_row(
            "SELECT grant_id, policy_version FROM org_mcp_grants WHERE grant_id = ?1",
            params![gid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .unwrap_or(None)
    } else {
        db.query_row(
            "SELECT grant_id, policy_version FROM org_mcp_grants
             WHERE conn_id = ?1 AND subject_type = ?2 AND subject_id = ?3
             ORDER BY updated_at DESC LIMIT 1",
            params![conn_id, subject_type, subject_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .unwrap_or(None)
    };

    let (grant_id, policy_version) = match existing_grant {
        Some((gid, prev_pv)) => {
            let next_pv = prev_pv.max(0) + 1;
            if let Err(e) = db.execute(
                "UPDATE org_mcp_grants
                 SET conn_id = ?1, subject_type = ?2, subject_id = ?3, access_mode = ?4,
                     allowed_tools_json = ?5, policy_version = ?6, revoked_at = NULL, updated_at = ?7
                 WHERE grant_id = ?8",
                params![
                    conn_id,
                    subject_type,
                    subject_id,
                    access_mode,
                    tools_json,
                    next_pv,
                    now,
                    gid
                ],
            ) {
                return err_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "MCP_GRANT_STORAGE",
                    e.to_string(),
                );
            }
            (gid, next_pv as u64)
        }
        None => {
            let gid = req
                .grant_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    format!("mcpg_{}", &Uuid::new_v4().simple().to_string()[..10])
                });
            if let Err(e) = db.execute(
                "INSERT INTO org_mcp_grants
                 (grant_id, conn_id, subject_type, subject_id, access_mode, allowed_tools_json, policy_version, revoked_at, created_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, NULL, ?7, ?8)",
                params![
                    gid,
                    conn_id,
                    subject_type,
                    subject_id,
                    access_mode,
                    tools_json,
                    caller.member.member_id,
                    now
                ],
            ) {
                return err_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "MCP_GRANT_STORAGE",
                    e.to_string(),
                );
            }
            (gid, 1)
        }
    };

    let _ = db.execute(
        "UPDATE org_singleton SET policy_version = policy_version + 1, updated_at = ?1 WHERE singleton_id = 1",
        params![now],
    );

    state.write_audit(
        &db,
        &caller.member.member_id,
        "mcp_gateway.grant_upsert",
        &grant_id,
        "allow",
        format!(
            "conn={conn_id} subject={subject_type}:{subject_id} access_mode={access_mode} policy_version={policy_version}"
        ),
    );

    let grant = OrgMcpGrantRecord {
        grant_id,
        conn_id,
        subject_type,
        subject_id,
        access_mode,
        allowed_tools,
        policy_version,
        revoked_at: None,
    };

    ok_json(json!({
        "ok": true,
        "grant": grant,
    }))
}

pub(crate) async fn revoke_mcp_grant(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(grant_id): AxumPath<String>,
) -> impl IntoResponse {
    let db = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &db, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };

    let Some(required) = required_manage_action(caller.member.role) else {
        state.write_audit(
            &db,
            &caller.member.member_id,
            "mcp_gateway.grant_revoke",
            &grant_id,
            "deny",
            "insufficient role to revoke org MCP grant",
        );
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_PERMISSION_DENIED",
            "仅组织管理员或运维人员可撤销组织 MCP 授权",
        );
    };
    if let Err(r) = enforce_org_action(&state, &db, &caller, required, false) {
        return r;
    }

    let now = state.now_rfc3339();
    let affected = db
        .execute(
            "UPDATE org_mcp_grants
             SET revoked_at = ?1, policy_version = policy_version + 1, updated_at = ?1
             WHERE grant_id = ?2 AND revoked_at IS NULL",
            params![now, grant_id.trim()],
        )
        .unwrap_or(0);
    if affected == 0 {
        state.write_audit(
            &db,
            &caller.member.member_id,
            "mcp_gateway.grant_revoke",
            grant_id.trim(),
            "deny",
            "active MCP grant not found",
        );
        return err_json(
            StatusCode::NOT_FOUND,
            "MCP_GRANT_NOT_FOUND",
            "未找到有效组织 MCP 授权",
        );
    }

    let _ = db.execute(
        "UPDATE org_singleton SET policy_version = policy_version + 1, updated_at = ?1 WHERE singleton_id = 1",
        params![now],
    );

    state.write_audit(
        &db,
        &caller.member.member_id,
        "mcp_gateway.grant_revoke",
        grant_id.trim(),
        "allow",
        "revoked org MCP grant immediately",
    );

    ok_json(json!({
        "ok": true,
        "revoked_grant_id": grant_id.trim(),
    }))
}

pub(crate) async fn proxy_mcp_rpc(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(conn_id): AxumPath<String>,
    Json(rpc_body): Json<Value>,
) -> impl IntoResponse {
    let conn_id_clean = conn_id.trim().to_string();
    let method = rpc_body
        .get("method")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    if rpc_body.get("jsonrpc").and_then(Value::as_str) != Some("2.0") || method.is_empty() {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_JSONRPC_REQUEST",
            "MCP 网关仅接受合法的 JSON-RPC 2.0 请求",
        );
    }
    let rpc_params = rpc_body.get("params").cloned().unwrap_or_else(|| json!({}));
    let (call_mode, tool_name_opt) = classify_mcp_rpc_call(&method, &rpc_params);

    enum UpstreamAuth {
        None,
        Bearer(String),
        ApiKey { header_name: String, key: String },
    }

    let (
        actor_id,
        platform_id,
        endpoint_url,
        mut auth,
        mut secret_literals,
    ) = {
        let db = state.conn.lock().expect("db");
        let caller = match authenticate_caller(&state, &db, &headers) {
            Ok(c) => c,
            Err(r) => return r,
        };
        if let Err(r) = enforce_org_action(&state, &db, &caller, FadeAction::McpGatewayUse, false)
        {
            return r;
        }

        let conn_row: Option<(String, String, Option<String>, String)> = db
            .query_row(
                "SELECT platform_id, endpoint_url, vault_secret_id, status
                 FROM org_mcp_connections WHERE conn_id = ?1",
                params![conn_id_clean],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .unwrap_or(None);

        let Some((platform_id, endpoint_url, vault_secret_id, status)) = conn_row else {
            state.write_audit(
                &db,
                &caller.member.member_id,
                "mcp_gateway.rpc",
                &conn_id_clean,
                "deny",
                format!("connection not found method={method}"),
            );
            return err_json(
                StatusCode::NOT_FOUND,
                "MCP_CONNECTION_NOT_FOUND",
                "未找到组织 MCP 网关连接",
            );
        };
        if status != "active" {
            state.write_audit(
                &db,
                &caller.member.member_id,
                "mcp_gateway.rpc",
                &conn_id_clean,
                "deny",
                format!("connection disabled status={status} method={method}"),
            );
            return err_json(
                StatusCode::FORBIDDEN,
                "ORG_MCP_CONNECTION_DISABLED",
                "该组织 MCP 网关连接已被停用",
            );
        }

        let grants = match load_active_grants_for_caller(
            &db,
            &conn_id_clean,
            &caller.member.member_id,
            caller.member.department_id.as_deref(),
        ) {
            Ok(g) => g,
            Err(e) => {
                return err_json(StatusCode::INTERNAL_SERVER_ERROR, "MCP_GRANT_STORAGE", e);
            }
        };
        if grants.is_empty() {
            state.write_audit(
                &db,
                &caller.member.member_id,
                "mcp_gateway.rpc",
                &conn_id_clean,
                "deny",
                format!(
                    "no active MCP grant for caller method={method} tool={}",
                    tool_name_opt.as_deref().unwrap_or("-")
                ),
            );
            return err_json(
                StatusCode::FORBIDDEN,
                "ORG_MCP_GRANT_DENIED",
                "当前成员或部门未获得该组织 MCP 连接的授权，或授权已被撤销",
            );
        }

        // Verify tool allowlist across active grants
        let tool_allowed_grants: Vec<_> = if let Some(ref tool) = tool_name_opt {
            if tool.is_empty() {
                state.write_audit(
                    &db,
                    &caller.member.member_id,
                    "mcp_gateway.rpc",
                    &conn_id_clean,
                    "deny",
                    "tools/call missing tool name",
                );
                return err_json(
                    StatusCode::BAD_REQUEST,
                    "INVALID_MCP_TOOL_NAME",
                    "tools/call 缺少 tool name",
                );
            }
            grants
                .into_iter()
                .filter(|g| tool_matches_allowlist(&g.allowed_tools, tool))
                .collect()
        } else {
            grants
        };

        if tool_allowed_grants.is_empty() {
            state.write_audit(
                &db,
                &caller.member.member_id,
                "mcp_gateway.rpc",
                &conn_id_clean,
                "deny",
                format!(
                    "tool `{}` not in allowed_tools",
                    tool_name_opt.as_deref().unwrap_or("-")
                ),
            );
            return err_json(
                StatusCode::FORBIDDEN,
                "ORG_MCP_TOOL_DENIED",
                format!(
                    "工具 `{}` 不在当前组织授权的工具白名单内",
                    tool_name_opt.as_deref().unwrap_or("")
                ),
            );
        }

        let has_read_write = tool_allowed_grants
            .iter()
            .any(|g| g.access_mode == "read_write");
        if call_mode == "read_write" && !has_read_write {
            state.write_audit(
                &db,
                &caller.member.member_id,
                "mcp_gateway.rpc",
                &conn_id_clean,
                "deny",
                format!(
                    "read_only grant rejected mutating call method={method} tool={}",
                    tool_name_opt.as_deref().unwrap_or("-")
                ),
            );
            return err_json(
                StatusCode::FORBIDDEN,
                "ORG_MCP_READONLY_DENIED",
                format!(
                    "当前 MCP 授权仅允许只读操作 (read_only)，已拦截写操作 `{}`",
                    tool_name_opt.as_deref().unwrap_or(&method)
                ),
            );
        }

        let mut extracted_literals = Vec::new();
        let resolved_auth = if let Some(ref sid) = vault_secret_id {
            let sec_row: Option<(String, String, String, String, String)> = db
                .query_row(
                    "SELECT scope_kind, target_id, auth_kind, ciphertext_b64, nonce_b64
                     FROM org_vault_secrets WHERE secret_id = ?1",
                    params![sid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()
                .unwrap_or(None);
            let Some((scope_kind, target_id, auth_kind, ct_b64, nonce_b64)) = sec_row else {
                state.write_audit(
                    &db,
                    &caller.member.member_id,
                    "mcp_gateway.rpc",
                    &conn_id_clean,
                    "deny",
                    format!("linked vault secret `{sid}` missing"),
                );
                return err_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "ORG_VAULT_SECRET_MISSING",
                    "关联的组织凭据在保险库中不存在",
                );
            };
            let mut env = match decrypt_secret_envelope(
                &state,
                sid,
                &scope_kind,
                &target_id,
                &ct_b64,
                &nonce_b64,
            ) {
                Ok(e) => e,
                Err(e) => {
                    return err_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "ORG_VAULT_DECRYPT_FAILED",
                        e,
                    );
                }
            };
            for val in env.secret_fields.values() {
                if !val.trim().is_empty() {
                    extracted_literals.push(val.clone());
                }
            }
            let auth_out = if auth_kind == "api_key" || env.secret_fields.contains_key("api_key") {
                let header_name = env
                    .metadata
                    .get("header_name")
                    .cloned()
                    .unwrap_or_else(|| "x-api-key".to_string());
                let key = env
                    .secret_fields
                    .get("api_key")
                    .or_else(|| env.secret_fields.get("token"))
                    .or_else(|| env.secret_fields.values().next())
                    .cloned()
                    .unwrap_or_default();
                UpstreamAuth::ApiKey { header_name, key }
            } else {
                let tok = env
                    .secret_fields
                    .get("bearer_token")
                    .or_else(|| env.secret_fields.get("access_token"))
                    .or_else(|| env.secret_fields.get("token"))
                    .or_else(|| env.secret_fields.values().next())
                    .cloned()
                    .unwrap_or_default();
                UpstreamAuth::Bearer(tok)
            };
            for v in env.secret_fields.values_mut() {
                wipe_string_in_place(v);
            }
            auth_out
        } else {
            UpstreamAuth::None
        };

        (
            caller.member.member_id,
            platform_id,
            endpoint_url,
            resolved_auth,
            extracted_literals,
        )
    };

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "MCP_HTTP_CLIENT",
                format!("构建 HTTP 客户端失败: {e}"),
            );
        }
    };

    let mut req_builder = client.post(&endpoint_url).json(&rpc_body);
    match &auth {
        UpstreamAuth::None => {}
        UpstreamAuth::Bearer(tok) => {
            req_builder = req_builder.bearer_auth(tok);
        }
        UpstreamAuth::ApiKey { header_name, key } => {
            req_builder = req_builder.header(header_name.as_str(), key.as_str());
        }
    }

    let upstream_res = req_builder.send().await;

    // Immediately wipe temporary in-memory credentials after building/sending HTTP request
    match &mut auth {
        UpstreamAuth::None => {}
        UpstreamAuth::Bearer(tok) => wipe_string_in_place(tok),
        UpstreamAuth::ApiKey { key, .. } => wipe_string_in_place(key),
    }

    let resp = match upstream_res {
        Ok(r) => r,
        Err(e) => {
            let err_text = scrub_mcp_text(&e.to_string(), &secret_literals, 2048);
            for s in &mut secret_literals {
                wipe_string_in_place(s);
            }
            let db = state.conn.lock().expect("db");
            state.write_audit(
                &db,
                &actor_id,
                "mcp_gateway.rpc",
                &conn_id_clean,
                "error",
                format!(
                    "platform={platform_id} method={method} tool={} mode={call_mode} err={err_text}",
                    tool_name_opt.as_deref().unwrap_or("-")
                ),
            );
            return err_json(
                StatusCode::BAD_GATEWAY,
                "MCP_UPSTREAM_UNREACHABLE",
                format!("上游 MCP 网关请求失败: {err_text}"),
            );
        }
    };

    let status = resp.status();
    let raw_bytes = resp.bytes().await.unwrap_or_default();
    let raw_text = String::from_utf8_lossy(&raw_bytes).to_string();
    let scrubbed_text = scrub_mcp_text(&raw_text, &secret_literals, MAX_MCP_RPC_BODY_BYTES);
    let parsed_json = serde_json::from_str::<Value>(&raw_text)
        .ok()
        .map(|v| scrub_json_value(v, &secret_literals));

    for s in &mut secret_literals {
        wipe_string_in_place(s);
    }

    let outcome = if status.is_success() { "allow" } else { "error" };
    {
        let db = state.conn.lock().expect("db");
        state.write_audit(
            &db,
            &actor_id,
            "mcp_gateway.rpc",
            &conn_id_clean,
            outcome,
            format!(
                "platform={platform_id} method={method} tool={} mode={call_mode} http_status={}",
                tool_name_opt.as_deref().unwrap_or("-"),
                status.as_u16()
            ),
        );
    }

    if !status.is_success() {
        return err_json(
            StatusCode::BAD_GATEWAY,
            "MCP_UPSTREAM_ERROR",
            format!("上游 MCP 服务返回 HTTP {}: {}", status.as_u16(), scrubbed_text),
        );
    }

    let payload = parsed_json.unwrap_or_else(|| {
        json!({
            "jsonrpc": "2.0",
            "id": rpc_body.get("id").cloned().unwrap_or(Value::Null),
            "result": { "raw": scrubbed_text }
        })
    });

    (StatusCode::OK, Json(payload))
}
