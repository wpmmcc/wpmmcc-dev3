use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use clap::Parser;
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{error, info, warn};
use uuid::Uuid;
use wpmmcc_protocol::{ErrorCode, WorkflowDefinition, WorkflowNode, WorkflowNodeKind, WorkflowRunRecord};
use wpmmcc_workflow_engine::ssrf::{
    UrlPolicy, build_ssrf_safe_http_client, resolve_and_check_ip, validate_outbound_url,
};
use wpmmcc_workflow_engine::{
    ByoModelRuntimeSpec, NodeExecutionContext, RuntimeDataConnectionSpec, WorkflowEngineError,
    WorkflowNodeExecutor, execute_builtin_node, execute_byo_model_prompt,
    execute_http_webhook_node, execute_workflow, redact_workflow_secrets,
    render_skill_instructions, validate_host_placement, validate_workflow_dag,
    validate_workflow_urls,
};

#[derive(Debug, Parser)]
#[command(name = "wpmmcc-workflow-runner")]
#[command(about = "Standalone authenticated remote workflow runner")]
struct Cli {
    /// Socket address to bind (`127.0.0.1:19100` by default; pass `0.0.0.0:19100` inside container)
    #[arg(
        long,
        env = "WPMMCC_WORKFLOW_RUNNER_LISTEN",
        default_value = "127.0.0.1:19100"
    )]
    listen: String,

    /// Static Bearer token for control & webhook authentication
    #[arg(long, env = "WPMMCC_WORKFLOW_RUNNER_AUTH_TOKEN")]
    auth_token: Option<String>,

    /// HMAC-SHA256 shared secret for X-Wpmmcc-Timestamp + X-Wpmmcc-Signature authentication
    #[arg(long, env = "WPMMCC_WORKFLOW_RUNNER_HMAC_SECRET")]
    hmac_secret: Option<String>,

    /// Optional directory for non-secret workflow definitions and run status persistence
    #[arg(long, env = "WPMMCC_WORKFLOW_RUNNER_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Optional Org Server base URL for proxying org MCP gateway RPCs without local Vault secrets
    #[arg(long, env = "WPMMCC_ORG_SERVER_URL")]
    org_server_url: Option<String>,
}

const TERMINAL_PERSISTENCE_WARNING: &str = "terminal_state_write_failed_reconcile_required";

#[derive(Clone)]
struct ActiveRunHandle {
    cancel_tx: watch::Sender<bool>,
    done_rx: watch::Receiver<bool>,
}

#[derive(Debug, Clone, Default)]
struct RunRevisionMeta {
    definition_sha256: Option<String>,
    revision_id: Option<String>,
}

fn is_terminal_status(status: &str) -> bool {
    matches!(status, "succeeded" | "failed" | "cancelled")
}

fn run_record_json(
    rec: &WorkflowRunRecord,
    warning: Option<&str>,
    rev_meta: Option<&RunRevisionMeta>,
    extra: Option<serde_json::Map<String, Value>>,
) -> Value {
    let mut val = serde_json::to_value(rec).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        if let Some(meta) = rev_meta {
            if let Some(ref sha) = meta.definition_sha256 {
                obj.insert("definition_sha256".to_string(), json!(sha));
            }
            if let Some(ref rev) = meta.revision_id {
                obj.insert("revision_id".to_string(), json!(rev));
            }
        }
        if let Some(w) = warning {
            obj.insert("persistence_warning".to_string(), json!(w));
        }
        if let Some(extra_map) = extra {
            for (k, v) in extra_map {
                obj.insert(k, v);
            }
        }
    }
    val
}

fn persistence_failed_response(detail: impl Into<String>) -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({
            "error_code": "PERSISTENCE_FAILED",
            "error": "PERSISTENCE_FAILED",
            "message": detail.into(),
        })),
    )
        .into_response()
}

#[derive(Clone)]
struct RunnerState {
    auth_token: Option<String>,
    hmac_secret: Option<String>,
    data_dir: Option<PathBuf>,
    org_server_url: Option<String>,
    workflows: Arc<Mutex<HashMap<String, WorkflowDefinition>>>,
    runs: Arc<Mutex<HashMap<String, WorkflowRunRecord>>>,
    active_runs: Arc<Mutex<HashMap<String, ActiveRunHandle>>>,
    persistence_warnings: Arc<Mutex<HashMap<String, String>>>,
    run_revisions: Arc<Mutex<HashMap<String, RunRevisionMeta>>>,
}

impl RunnerState {
    fn new(
        auth_token: Option<String>,
        hmac_secret: Option<String>,
        data_dir: Option<PathBuf>,
        org_server_url: Option<String>,
    ) -> Self {
        let state = Self {
            auth_token: auth_token.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            hmac_secret: hmac_secret.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            data_dir,
            org_server_url: org_server_url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            workflows: Arc::new(Mutex::new(HashMap::new())),
            runs: Arc::new(Mutex::new(HashMap::new())),
            active_runs: Arc::new(Mutex::new(HashMap::new())),
            persistence_warnings: Arc::new(Mutex::new(HashMap::new())),
            run_revisions: Arc::new(Mutex::new(HashMap::new())),
        };
        state.load_and_reconcile_disk_state();
        state
    }

    fn load_and_reconcile_disk_state(&self) {
        let Some(dir) = &self.data_dir else {
            return;
        };
        let wf_dir = dir.join("workflows");
        let runs_dir = dir.join("runs");
        if let Err(e) = fs::create_dir_all(&wf_dir) {
            warn!(dir = %wf_dir.display(), error = %e, "could not initialize runner workflows directory");
        }
        if let Err(e) = fs::create_dir_all(&runs_dir) {
            warn!(dir = %runs_dir.display(), error = %e, "could not initialize runner runs directory");
        }

        if let Ok(entries) = fs::read_dir(&wf_dir) {
            let mut map = self.workflows.lock().unwrap();
            for entry in entries.flatten() {
                if entry.path().extension().and_then(|e| e.to_str()) == Some("json")
                    && let Ok(raw) = fs::read_to_string(entry.path())
                    && let Ok(wf) = serde_json::from_str::<WorkflowDefinition>(&raw)
                {
                    map.insert(wf.workflow_id.clone(), wf);
                }
            }
        }

        if let Ok(entries) = fs::read_dir(&runs_dir) {
            let mut map = self.runs.lock().unwrap();
            let now = Utc::now().to_rfc3339();
            for entry in entries.flatten() {
                if entry.path().extension().and_then(|e| e.to_str()) == Some("json")
                    && let Ok(raw) = fs::read_to_string(entry.path())
                    && let Ok(mut rec) = serde_json::from_str::<WorkflowRunRecord>(&raw)
                {
                    if matches!(rec.status.as_str(), "running" | "queued" | "cancelling") {
                        rec.status = "failed".to_string();
                        rec.error_code = Some("InterruptedByRestart".to_string());
                        rec.error_message = Some("runner restarted during execution".to_string());
                        rec.finished_at = Some(now.clone());
                        if let Err(e) = write_json_file_no_secrets(&entry.path(), &rec) {
                            warn!(
                                run_id = %rec.run_id,
                                error = %e,
                                "failed to rewrite reconciled interrupted run on startup"
                            );
                        }
                    }
                    map.insert(rec.run_id.clone(), rec);
                }
            }
        }
    }

    fn persist_workflow(&self, wf: &WorkflowDefinition) -> Result<(), String> {
        let Some(dir) = &self.data_dir else {
            return Ok(());
        };
        let safe_id = sanitize_file_id(&wf.workflow_id)
            .ok_or_else(|| format!("invalid workflow_id '{}' for disk persistence", wf.workflow_id))?;
        let path = dir.join("workflows").join(format!("{safe_id}.json"));
        write_json_file_no_secrets(&path, wf)
            .map_err(|e| format!("failed to persist workflow '{}' to {}: {e}", wf.workflow_id, path.display()))
    }

    fn persist_run(&self, run: &WorkflowRunRecord) -> Result<(), String> {
        let Some(dir) = &self.data_dir else {
            return Ok(());
        };
        let safe_id = sanitize_file_id(&run.run_id)
            .ok_or_else(|| format!("invalid run_id '{}' for disk persistence", run.run_id))?;
        let path = dir.join("runs").join(format!("{safe_id}.json"));
        write_json_file_no_secrets(&path, run)
            .map_err(|e| format!("failed to persist run '{}' to {}: {e}", run.run_id, path.display()))
    }

    fn record_terminal_run(&self, run_id: &str, final_rec: &WorkflowRunRecord) -> Option<String> {
        let warning = match self.persist_run(final_rec) {
            Ok(()) => {
                self.persistence_warnings.lock().unwrap().remove(run_id);
                None
            }
            Err(e) => {
                error!(
                    run_id = %run_id,
                    status = %final_rec.status,
                    error = %e,
                    "failed to persist terminal workflow run state"
                );
                let w = TERMINAL_PERSISTENCE_WARNING.to_string();
                self.persistence_warnings
                    .lock()
                    .unwrap()
                    .insert(run_id.to_string(), w.clone());
                Some(w)
            }
        };
        self.runs
            .lock()
            .unwrap()
            .insert(run_id.to_string(), final_rec.clone());
        warning
    }
}

fn sanitize_file_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn write_json_file_no_secrets<T: Serialize>(path: &Path, val: &T) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("json.tmp.{}", Uuid::new_v4().simple()));
    let body = serde_json::to_vec_pretty(val).map_err(std::io::Error::other)?;
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(&body)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

struct RemoteNodeExecutor {
    org_server_url: Option<String>,
    org_auth_bearer: Option<String>,
    data_dir: Option<PathBuf>,
    runtime_data_connections: Vec<RuntimeDataConnectionSpec>,
}

fn is_mutating_mcp_tool(tool_name: &str) -> bool {
    let lower = tool_name.trim().to_ascii_lowercase();
    let is_mutating = [
        "create", "write", "update", "delete", "remove", "put", "post", "patch", "upsert",
        "send", "reply", "publish", "merge", "close", "archive", "trigger", "execute", "run",
        "dispatch", "approve", "reject", "revoke", "invite", "set_", "add_", "assign", "deploy",
        "cancel", "destroy", "drop", "insert", "mutate", "transition", "comment", "modify",
        "edit", "upload", "import", "bind", "unbind", "grant", "sync", "push",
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
    if is_mutating {
        return true;
    }
    let is_pure_read = [
        "get", "list", "search", "find", "fetch", "read", "query", "lookup", "describe",
        "inspect", "status", "ping", "info", "preview", "verify", "health", "count", "view",
        "show", "whoami", "check", "select",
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
    !is_pure_read
}

#[async_trait]
impl WorkflowNodeExecutor for RemoteNodeExecutor {
    async fn execute_node(
        &self,
        node: &WorkflowNode,
        interpolated_config: &Value,
        ctx: &NodeExecutionContext<'_>,
    ) -> Result<Value, WorkflowEngineError> {
        if let Some(res) = execute_builtin_node(node, interpolated_config, ctx).await? {
            return Ok(res);
        }

        let timeout_secs = u64::from(node.timeout_secs.unwrap_or(30).clamp(1, 300));
        match node.kind {
            WorkflowNodeKind::AppShortcut => Err(WorkflowEngineError::HostIncompatible(format!(
                "app_shortcut node '{}' cannot execute inside remote workflow-runner",
                node.node_id
            ))),
            WorkflowNodeKind::Agent | WorkflowNodeKind::AgentDecision => {
                Err(WorkflowEngineError::HostIncompatible(format!(
                    "{:?} node '{}' requires local agent CLI and cannot execute inside remote workflow-runner",
                    node.kind, node.node_id
                )))
            }
            WorkflowNodeKind::AppDataConnection => {
                let raw_conn_id = interpolated_config
                    .get("connection_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let org_conn_id = interpolated_config
                    .get("org_connection_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if raw_conn_id.is_none() && org_conn_id.is_none() {
                    return Err(WorkflowEngineError::ValidationFailed(format!(
                        "app_data_connection node '{}' missing config.connection_id",
                        node.node_id
                    )));
                }
                let tool_name = interpolated_config
                    .get("tool_name")
                    .or_else(|| interpolated_config.get("operation"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("list");
                let params_val = interpolated_config
                    .get("params")
                    .or_else(|| interpolated_config.get("arguments"))
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let rpc_body = json!({
                    "jsonrpc": "2.0",
                    "id": format!("wf_{}_{}", ctx.run_id, node.node_id),
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": params_val,
                    }
                });

                // 1) Transient Personal HTTP MCP DataConnection execution (zero local Vault/org-server requirement)
                if org_conn_id.is_none()
                    && let Some(cid) = raw_conn_id
                    && let Some(rt_dc) = self
                        .runtime_data_connections
                        .iter()
                        .find(|d| d.connection_id == cid || d.platform_id == cid)
                {
                    if rt_dc.granted_scopes.eq_ignore_ascii_case("read_only")
                        && is_mutating_mcp_tool(tool_name)
                    {
                        return Err(WorkflowEngineError::NodeExecutionFailed {
                            code: ErrorCode::AuthScopeViolation,
                            message: format!(
                                "personal DataConnection '{}' is read_only and cannot execute mutating tool '{tool_name}'",
                                rt_dc.connection_id
                            ),
                        });
                    }
                    let url = validate_outbound_url(
                        &rt_dc.endpoint_url,
                        UrlPolicy::ExplicitLocalOrLanAllowed,
                    )?;
                    resolve_and_check_ip(&url, UrlPolicy::ExplicitLocalOrLanAllowed).await?;
                    let client = build_ssrf_safe_http_client(timeout_secs)?;
                    let mut req = client.post(url).json(&rpc_body);
                    let secrets = [rt_dc.secret_token.as_str()];
                    if !rt_dc.secret_token.trim().is_empty() {
                        if rt_dc.auth_mode.eq_ignore_ascii_case("api_key") {
                            req = req.header("x-api-key", rt_dc.secret_token.trim());
                        } else {
                            req = req.bearer_auth(rt_dc.secret_token.trim());
                        }
                    }
                    let resp = req.send().await.map_err(|e| WorkflowEngineError::NodeExecutionFailed {
                        code: ErrorCode::EnvUnavailable,
                        message: redact_workflow_secrets(
                            &format!("personal HTTP MCP DataConnection call failed: {e}"),
                            &secrets,
                        ),
                    })?;
                    let status = resp.status();
                    if status.is_redirection() {
                        return Err(WorkflowEngineError::ValidationFailed(
                            "WORKFLOW_SSRF_REDIRECT_BLOCKED: personal MCP endpoint redirected"
                                .to_string(),
                        ));
                    }
                    let resp_txt = resp.text().await.unwrap_or_default();
                    let scrubbed_txt = redact_workflow_secrets(&resp_txt, &secrets);
                    let body: Value =
                        serde_json::from_str(&scrubbed_txt).unwrap_or_else(|_| json!({ "raw": scrubbed_txt }));
                    if !status.is_success() {
                        return Err(WorkflowEngineError::NodeExecutionFailed {
                            code: ErrorCode::InternalError,
                            message: format!("personal MCP HTTP {}: {}", status.as_u16(), body),
                        });
                    }
                    return Ok(body);
                }

                // 2) Org MCP Gateway JSON-RPC 2.0 execution (prefer `org_connection_id` over `connection_id`)
                let eff_conn_id = org_conn_id.or(raw_conn_id).expect("checked non-empty above");
                let org_url = self
                    .org_server_url
                    .as_deref()
                    .or_else(|| {
                        interpolated_config
                            .get("org_server_url")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .ok_or_else(|| WorkflowEngineError::NodeExecutionFailed {
                        code: ErrorCode::EnvUnavailable,
                        message: "remote workflow-runner requires WPMMCC_ORG_SERVER_URL (or node config.org_server_url) to proxy app_data_connection via org-server MCP gateway".to_string(),
                    })?;
                let rpc_url_raw = format!(
                    "{}/v1/org/mcp-gateway/{}/rpc",
                    org_url.trim_end_matches('/'),
                    eff_conn_id
                );
                let rpc_url =
                    validate_outbound_url(&rpc_url_raw, UrlPolicy::ExplicitLocalOrLanAllowed)?;
                resolve_and_check_ip(&rpc_url, UrlPolicy::ExplicitLocalOrLanAllowed).await?;
                let client = build_ssrf_safe_http_client(timeout_secs)?;
                let mut req = client.post(rpc_url).json(&rpc_body);
                if let Some(tok) = self.org_auth_bearer.as_deref() {
                    req = req.bearer_auth(tok);
                }
                let resp = req.send().await.map_err(|e| WorkflowEngineError::NodeExecutionFailed {
                    code: ErrorCode::EnvUnavailable,
                    message: format!("org MCP gateway call failed: {e}"),
                })?;
                let status = resp.status();
                if status.is_redirection() {
                    return Err(WorkflowEngineError::ValidationFailed(
                        "WORKFLOW_SSRF_REDIRECT_BLOCKED: org MCP gateway redirected".to_string(),
                    ));
                }
                let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                if !status.is_success() {
                    return Err(WorkflowEngineError::NodeExecutionFailed {
                        code: ErrorCode::InternalError,
                        message: format!("org MCP gateway HTTP {}: {}", status.as_u16(), body),
                    });
                }
                Ok(body)
            }
            WorkflowNodeKind::Skill => {
                let skill_id = interpolated_config
                    .get("skill_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        WorkflowEngineError::ValidationFailed(format!(
                            "skill node '{}' missing config.skill_id",
                            node.node_id
                        ))
                    })?;
                let inputs_val = interpolated_config
                    .get("inputs")
                    .cloned()
                    .unwrap_or_else(|| ctx.inputs.clone());
                let inline_md = node
                    .config
                    .get("skill_markdown")
                    .or_else(|| node.config.get("skill_instructions"))
                    .or_else(|| interpolated_config.get("skill_markdown"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let disk_md = if inline_md.is_none() {
                    self.data_dir.as_ref().and_then(|dir| {
                        let safe = sanitize_file_id(skill_id)?;
                        let p1 = dir.join("skills").join(&safe).join("SKILL.md");
                        let p2 = dir.join("skills").join(format!("{safe}.md"));
                        fs::read_to_string(p1)
                            .ok()
                            .or_else(|| fs::read_to_string(p2).ok())
                    })
                } else {
                    None
                };
                let raw_md = inline_md.or(disk_md);
                let skill_loaded = raw_md.is_some();
                let skill_name = interpolated_config
                    .get("skill_name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(skill_id)
                    .to_string();
                let base_md = raw_md.unwrap_or_else(|| format!("Skill: {skill_name} ({skill_id})"));
                let rendered = render_skill_instructions(&base_md, &inputs_val);

                let model_id_opt = interpolated_config
                    .get("byo_model_id")
                    .or_else(|| interpolated_config.get("byo_model_config_id"))
                    .or_else(|| interpolated_config.get("model_id"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let output = if let Some(mid) = model_id_opt {
                    let spec = ctx
                        .byo_models
                        .iter()
                        .find(|m| m.config_id == mid || m.model == mid)
                        .ok_or_else(|| {
                            WorkflowEngineError::ValidationFailed(format!(
                                "skill node '{}' references BYO model '{}' which is not configured",
                                node.node_id, mid
                            ))
                        })?;
                    let user_prompt = interpolated_config
                        .get("prompt")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| {
                            serde_json::to_string(&inputs_val).unwrap_or_else(|_| "{}".to_string())
                        });
                    let txt = execute_byo_model_prompt(
                        spec,
                        &rendered,
                        &user_prompt,
                        interpolated_config.get("temperature").and_then(Value::as_f64),
                        interpolated_config
                            .get("max_tokens")
                            .and_then(Value::as_u64)
                            .and_then(|v| u32::try_from(v).ok()),
                        timeout_secs,
                    )
                    .await?;
                    Value::String(txt)
                } else {
                    json!({
                        "rendered": rendered,
                        "inputs": inputs_val,
                    })
                };

                Ok(json!({
                    "skill_id": skill_id,
                    "applied": true,
                    "skill_loaded": skill_loaded,
                    "skill_name": skill_name,
                    "rendered_instructions": rendered,
                    "inputs": interpolated_config.get("inputs").cloned().unwrap_or_else(|| json!({})),
                    "output": output,
                }))
            }
            WorkflowNodeKind::AppProjectOutput => {
                let inputs_val = interpolated_config
                    .get("inputs")
                    .or_else(|| interpolated_config.get("payload"))
                    .cloned()
                    .unwrap_or_else(|| ctx.inputs.clone());
                let endpoint_opt = interpolated_config
                    .get("endpoint_url")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| {
                        let port = interpolated_config
                            .get("host_port")
                            .and_then(Value::as_u64)
                            .and_then(|p| u16::try_from(p).ok())
                            .filter(|&p| p > 0)?;
                        let ep_path = interpolated_config
                            .get("endpoint_path")
                            .and_then(Value::as_str)
                            .unwrap_or("/");
                        let clean_path = ep_path.trim().trim_start_matches('/');
                        Some(if clean_path.is_empty() {
                            format!("http://127.0.0.1:{port}/")
                        } else {
                            format!("http://127.0.0.1:{port}/{clean_path}")
                        })
                    });

                if let Some(raw_url) = endpoint_opt {
                    let method = interpolated_config.get("method").and_then(Value::as_str);
                    let headers = interpolated_config.get("headers").and_then(Value::as_object);
                    let http_res = execute_http_webhook_node(
                        &raw_url,
                        method,
                        headers,
                        Some(&inputs_val),
                        None,
                        timeout_secs,
                    )
                    .await?;
                    return Ok(json!({
                        "app_id": interpolated_config.get("app_id").cloned().unwrap_or(Value::Null),
                        "project_id": interpolated_config.get("project_id").cloned().unwrap_or(Value::Null),
                        "endpoint_url": raw_url,
                        "invoked": "http",
                        "status": http_res["status"],
                        "content": http_res["body"],
                        "remote_runner": true,
                    }));
                }

                let output_path = interpolated_config
                    .get("output_path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                let mut resolved_content = interpolated_config
                    .get("content")
                    .cloned()
                    .unwrap_or(Value::Null);
                let mut file_exists = false;
                let mut size_bytes: Option<u64> = None;
                if !output_path.is_empty() && !output_path.contains("..") {
                    let candidate = PathBuf::from(output_path);
                    let path_to_read = if candidate.is_file() {
                        Some(candidate)
                    } else {
                        self.data_dir
                            .as_ref()
                            .map(|d| d.join(output_path))
                            .filter(|p| p.is_file())
                    };
                    if let Some(p) = path_to_read
                        && let Ok(meta) = fs::symlink_metadata(&p)
                        && meta.is_file()
                    {
                        file_exists = true;
                        size_bytes = Some(meta.len());
                        if meta.len() <= 256 * 1024
                            && let Ok(txt) = fs::read_to_string(&p)
                        {
                            resolved_content = serde_json::from_str::<Value>(&txt)
                                .unwrap_or(Value::String(txt));
                        }
                    }
                }
                Ok(json!({
                    "app_id": interpolated_config.get("app_id").cloned().unwrap_or(Value::Null),
                    "project_id": interpolated_config.get("project_id").cloned().unwrap_or(Value::Null),
                    "output_path": if output_path.is_empty() { Value::Null } else { json!(output_path) },
                    "file_exists": file_exists,
                    "size_bytes": size_bytes,
                    "format": interpolated_config.get("format").cloned().unwrap_or_else(|| json!("json")),
                    "content": resolved_content,
                    "remote_runner": true,
                }))
            }
            WorkflowNodeKind::AppContainer | WorkflowNodeKind::ContainerAction => {
                Err(WorkflowEngineError::HostIncompatible(format!(
                    "container node '{}' requires local/orchestrated core-bus Docker context",
                    node.node_id
                )))
            }
            _ => Err(WorkflowEngineError::NodeExecutionFailed {
                code: ErrorCode::InternalError,
                message: format!("unsupported node kind {:?} on remote runner", node.kind),
            }),
        }
    }
}

#[derive(Debug, Deserialize)]
struct RegisterWorkflowReq {
    workflow: WorkflowDefinition,
}

#[derive(Debug, Deserialize)]
struct ExecuteRunReq {
    workflow: WorkflowDefinition,
    #[serde(default)]
    inputs: Value,
    #[serde(default = "default_trigger_kind")]
    trigger_kind: String,
    #[serde(default)]
    byo_models: Vec<ByoModelRuntimeSpec>,
    #[serde(default)]
    runtime_data_connections: Vec<RuntimeDataConnectionSpec>,
    #[serde(default)]
    run_id: Option<String>,
    #[serde(default)]
    org_auth_bearer: Option<String>,
    #[serde(default)]
    definition_sha256: Option<String>,
    #[serde(default)]
    revision_id: Option<String>,
}

fn default_trigger_kind() -> String {
    "manual".to_string()
}

#[derive(Debug, Deserialize)]
struct ExecuteQuery {
    #[serde(default)]
    async_mode: bool,
    #[serde(default, rename = "async")]
    async_flag: bool,
}

impl ExecuteQuery {
    fn is_async(&self) -> bool {
        self.async_mode || self.async_flag
    }
}

fn verify_request_auth(
    state: &RunnerState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    raw_body: &[u8],
) -> Result<(), (StatusCode, Json<Value>)> {
    if state.auth_token.is_none() && state.hmac_secret.is_none() {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "UNAUTHORIZED",
                "message": "workflow-runner authentication credentials are not configured"
            })),
        ));
    }

    // 1) Try Bearer token constant-time match via keyed HMAC-SHA256 verification (zero deprecated API)
    if let Some(expected_tok) = state.auth_token.as_deref()
        && let Some(auth_hdr) = headers.get("authorization").and_then(|v| v.to_str().ok())
    {
        let trimmed = auth_hdr.trim();
        let supplied = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "));
        if let Some(tok) = supplied {
            let check_key = hmac::Key::new(hmac::HMAC_SHA256, b"wpmmcc-workflow-runner-bearer");
            let expected_tag = hmac::sign(&check_key, expected_tok.as_bytes());
            if hmac::verify(&check_key, tok.as_bytes(), expected_tag.as_ref()).is_ok() {
                return Ok(());
            }
        }
    }

    // 2) Try HMAC-SHA256 headers: X-Wpmmcc-Timestamp + X-Wpmmcc-Signature
    if let Some(secret) = state.hmac_secret.as_deref()
        && let (Some(ts_raw), Some(sig_raw)) = (
            headers.get("x-wpmmcc-timestamp").and_then(|v| v.to_str().ok()),
            headers.get("x-wpmmcc-signature").and_then(|v| v.to_str().ok()),
        )
        && let Ok(ts) = ts_raw.trim().parse::<i64>()
    {
        let now = Utc::now().timestamp();
        if (now - ts).abs() <= 300 {
            let hex_part = sig_raw
                .trim()
                .strip_prefix("sha256=")
                .unwrap_or(sig_raw.trim());
            if let Some(sig_bytes) = decode_hex(hex_part) {
                let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
                let mut signed_msg = format!("{ts}.{}.{path}.", method.as_str()).into_bytes();
                signed_msg.extend_from_slice(raw_body);
                if hmac::verify(&key, &signed_msg, &sig_bytes).is_ok() {
                    return Ok(());
                }
            }
        }
    }

    Err((
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "UNAUTHORIZED",
            "message": "missing or invalid Bearer / HMAC-SHA256 credentials"
        })),
    ))
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) || hex.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let s = std::str::from_utf8(pair).ok()?;
        let b = u8::from_str_radix(s, 16).ok()?;
        out.push(b);
    }
    Some(out)
}

async fn healthz() -> Json<Value> {
    Json(json!({
        "ok": true,
        "service": "wpmmcc-workflow-runner",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn register_workflow(
    State(state): State<RunnerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err_resp) = verify_request_auth(&state, &Method::POST, "/v1/workflows/register", &headers, &body) {
        return err_resp.into_response();
    }
    let req: RegisterWorkflowReq = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "ValidationFailed", "message": format!("invalid request JSON: {e}")})),
            )
                .into_response();
        }
    };
    if let Err(e) = validate_workflow_dag(&req.workflow)
        .and_then(|_| validate_workflow_urls(&req.workflow))
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!("{:?}", e.error_code()),
                "message": e.to_string(),
            })),
        )
            .into_response();
    }

    let wf_id = req.workflow.workflow_id.clone();
    if let Err(e) = state.persist_workflow(&req.workflow) {
        error!(workflow_id = %wf_id, error = %e, "fail-closed: workflow registration persistence failed");
        return persistence_failed_response(e);
    }
    state.workflows.lock().unwrap().insert(wf_id.clone(), req.workflow);
    (StatusCode::OK, Json(json!({ "registered": true, "workflow_id": wf_id }))).into_response()
}

async fn execute_run_handler(
    State(state): State<RunnerState>,
    Query(query): Query<ExecuteQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err_resp) = verify_request_auth(&state, &Method::POST, "/v1/runs/execute", &headers, &body) {
        return err_resp.into_response();
    }
    let req: ExecuteRunReq = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "ValidationFailed", "message": format!("invalid request JSON: {e}")})),
            )
                .into_response();
        }
    };

    if let Err(e) = validate_workflow_dag(&req.workflow)
        .and_then(|_| validate_workflow_urls(&req.workflow))
        .and_then(|_| validate_host_placement(&req.workflow))
    {
        let status = match e.error_code() {
            ErrorCode::EnvUnavailable => StatusCode::UNPROCESSABLE_ENTITY,
            _ => StatusCode::BAD_REQUEST,
        };
        return (
            status,
            Json(json!({
                "error_code": format!("{:?}", e.error_code()),
                "message": e.to_string(),
            })),
        )
            .into_response();
    }

    let run_id = req
        .run_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("wfrun_{}", Uuid::new_v4().simple()));

    let initial_rec = WorkflowRunRecord {
        run_id: run_id.clone(),
        workflow_id: req.workflow.workflow_id.clone(),
        workspace_id: req.workflow.workspace_id.clone(),
        trigger_kind: req.trigger_kind.clone(),
        target_execution_host: req.workflow.target_execution_host.clone(),
        status: "running".to_string(),
        node_logs: Vec::new(),
        final_output: None,
        error_code: None,
        error_message: None,
        started_at: Utc::now().to_rfc3339(),
        finished_at: None,
    };

    // F07 Fail-Closed: persist accepted run state BEFORE executing ANY node or side effect.
    if let Err(e) = state.persist_run(&initial_rec) {
        error!(run_id = %run_id, error = %e, "fail-closed: refusing to execute workflow because initial persistence failed");
        return persistence_failed_response(e);
    }

    let rev_meta = RunRevisionMeta {
        definition_sha256: req.definition_sha256.clone(),
        revision_id: req.revision_id.clone(),
    };
    if rev_meta.definition_sha256.is_some() || rev_meta.revision_id.is_some() {
        state
            .run_revisions
            .lock()
            .unwrap()
            .insert(run_id.clone(), rev_meta.clone());
    }

    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (done_tx, done_rx) = watch::channel(false);
    state.runs.lock().unwrap().insert(run_id.clone(), initial_rec.clone());
    state.active_runs.lock().unwrap().insert(
        run_id.clone(),
        ActiveRunHandle { cancel_tx, done_rx },
    );

    let executor = RemoteNodeExecutor {
        org_server_url: state.org_server_url.clone(),
        org_auth_bearer: req.org_auth_bearer.clone(),
        data_dir: state.data_dir.clone(),
        runtime_data_connections: req.runtime_data_connections.clone(),
    };

    if query.is_async() {
        let state_bg = state.clone();
        let run_id_bg = run_id.clone();
        let fallback_rec = initial_rec.clone();
        tokio::spawn(async move {
            let final_rec = match execute_workflow(
                &req.workflow,
                Some(run_id_bg.clone()),
                req.inputs,
                &req.trigger_kind,
                &executor,
                &req.byo_models,
                Some(cancel_rx),
            )
            .await
            {
                Ok(r) => r,
                Err(e) => WorkflowRunRecord {
                    status: "failed".to_string(),
                    error_code: Some(format!("{:?}", e.error_code())),
                    error_message: Some(e.to_string()),
                    finished_at: Some(Utc::now().to_rfc3339()),
                    ..fallback_rec
                },
            };
            let _ = state_bg.record_terminal_run(&run_id_bg, &final_rec);
            state_bg.active_runs.lock().unwrap().remove(&run_id_bg);
            let _ = done_tx.send(true);
        });
        let payload = run_record_json(&initial_rec, None, Some(&rev_meta), None);
        return (StatusCode::ACCEPTED, Json(payload)).into_response();
    }

    let final_rec = match execute_workflow(
        &req.workflow,
        Some(run_id.clone()),
        req.inputs,
        &req.trigger_kind,
        &executor,
        &req.byo_models,
        Some(cancel_rx),
    )
    .await
    {
        Ok(r) => r,
        Err(e) => WorkflowRunRecord {
            status: "failed".to_string(),
            error_code: Some(format!("{:?}", e.error_code())),
            error_message: Some(e.to_string()),
            finished_at: Some(Utc::now().to_rfc3339()),
            ..initial_rec
        },
    };
    let warning = state.record_terminal_run(&run_id, &final_rec);
    state.active_runs.lock().unwrap().remove(&run_id);
    let _ = done_tx.send(true);
    let payload = run_record_json(&final_rec, warning.as_deref(), Some(&rev_meta), None);
    (StatusCode::OK, Json(payload)).into_response()
}

async fn get_run_handler(
    State(state): State<RunnerState>,
    AxumPath(run_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/v1/runs/{run_id}");
    if let Err(err_resp) = verify_request_auth(&state, &Method::GET, &path, &headers, &[]) {
        return err_resp.into_response();
    }
    let found = state.runs.lock().unwrap().get(&run_id).cloned();
    match found {
        Some(rec) => {
            let warning = state.persistence_warnings.lock().unwrap().get(&run_id).cloned();
            let rev_meta = state.run_revisions.lock().unwrap().get(&run_id).cloned();
            let payload = run_record_json(&rec, warning.as_deref(), rev_meta.as_ref(), None);
            (StatusCode::OK, Json(payload)).into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "NotFound", "message": format!("run '{run_id}' not found")})),
        )
            .into_response(),
    }
}

async fn cancel_run_handler(
    State(state): State<RunnerState>,
    AxumPath(run_id): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = format!("/v1/runs/{run_id}/cancel");
    if let Err(err_resp) = verify_request_auth(&state, &Method::POST, &path, &headers, &body) {
        return err_resp.into_response();
    }

    let current = {
        let map = state.runs.lock().unwrap();
        let Some(rec) = map.get(&run_id) else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "NotFound", "message": format!("run '{run_id}' not found")})),
            )
                .into_response();
        };
        rec.clone()
    };

    // F06: Never clobber an already-terminal run (`succeeded` / `failed` / `cancelled`).
    if is_terminal_status(&current.status) {
        let warning = state.persistence_warnings.lock().unwrap().get(&run_id).cloned();
        let rev_meta = state.run_revisions.lock().unwrap().get(&run_id).cloned();
        let mut extra = serde_json::Map::new();
        extra.insert("ok".to_string(), json!(true));
        extra.insert("cancelled".to_string(), json!(current.status == "cancelled"));
        extra.insert("already_terminal".to_string(), json!(true));
        extra.insert("cancel_state".to_string(), json!(current.status));
        let payload = run_record_json(&current, warning.as_deref(), rev_meta.as_ref(), Some(extra));
        return (StatusCode::OK, Json(payload)).into_response();
    }

    let active_opt = state.active_runs.lock().unwrap().get(&run_id).cloned();
    if let Some(mut handle) = active_opt {
        let _ = handle.cancel_tx.send(true);
        // Mark `cancelling` in memory only if still non-terminal while awaiting real stop confirmation.
        let cancelling_snapshot = {
            let mut map = state.runs.lock().unwrap();
            if let Some(rec) = map.get_mut(&run_id)
                && !is_terminal_status(&rec.status)
            {
                rec.status = "cancelling".to_string();
                Some(rec.clone())
            } else {
                None
            }
        };
        if let Some(snap) = cancelling_snapshot
            && let Err(e) = state.persist_run(&snap)
        {
            warn!(run_id = %run_id, error = %e, "failed to persist cancelling transition");
        }

        let _ = tokio::time::timeout(Duration::from_secs(2), handle.done_rx.wait_for(|done| *done))
            .await;

        let latest = state
            .runs
            .lock()
            .unwrap()
            .get(&run_id)
            .cloned()
            .unwrap_or(current);
        let warning = state.persistence_warnings.lock().unwrap().get(&run_id).cloned();
        let rev_meta = state.run_revisions.lock().unwrap().get(&run_id).cloned();
        let mut extra = serde_json::Map::new();
        extra.insert("ok".to_string(), json!(true));
        if latest.status == "cancelled" {
            extra.insert("cancelled".to_string(), json!(true));
            extra.insert("already_terminal".to_string(), json!(false));
            extra.insert("cancel_state".to_string(), json!("cancelled"));
        } else if is_terminal_status(&latest.status) {
            extra.insert("cancelled".to_string(), json!(false));
            extra.insert("already_terminal".to_string(), json!(true));
            extra.insert("cancel_state".to_string(), json!(latest.status));
        } else {
            extra.insert("cancelled".to_string(), json!(false));
            extra.insert("already_terminal".to_string(), json!(false));
            extra.insert("cancel_state".to_string(), json!("cancelling"));
        }
        let payload = run_record_json(&latest, warning.as_deref(), rev_meta.as_ref(), Some(extra));
        return (StatusCode::OK, Json(payload)).into_response();
    }

    // No active handle found; re-check if it reached terminal state before falling back.
    let (latest, became_cancelled) = {
        let mut map = state.runs.lock().unwrap();
        let Some(rec) = map.get_mut(&run_id) else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "NotFound", "message": format!("run '{run_id}' not found")})),
            )
                .into_response();
        };
        if is_terminal_status(&rec.status) {
            (rec.clone(), false)
        } else if rec.status == "queued" {
            rec.status = "cancelled".to_string();
            rec.error_code = Some("ExecutionFailed".to_string());
            rec.error_message = Some("cancelled before execution started".to_string());
            rec.finished_at = Some(Utc::now().to_rfc3339());
            (rec.clone(), true)
        } else {
            rec.status = "cancelling".to_string();
            (rec.clone(), false)
        }
    };
    let warning = if became_cancelled {
        state.record_terminal_run(&run_id, &latest)
    } else {
        state.persistence_warnings.lock().unwrap().get(&run_id).cloned()
    };
    let rev_meta = state.run_revisions.lock().unwrap().get(&run_id).cloned();
    let mut extra = serde_json::Map::new();
    extra.insert("ok".to_string(), json!(true));
    extra.insert("cancelled".to_string(), json!(latest.status == "cancelled"));
    extra.insert(
        "already_terminal".to_string(),
        json!(!became_cancelled && is_terminal_status(&latest.status)),
    );
    extra.insert("cancel_state".to_string(), json!(latest.status));
    let payload = run_record_json(&latest, warning.as_deref(), rev_meta.as_ref(), Some(extra));
    (StatusCode::OK, Json(payload)).into_response()
}

async fn webhook_trigger_handler(
    State(state): State<RunnerState>,
    AxumPath(webhook_key): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let clean_key = webhook_key.trim_start_matches('/').to_string();
    let path = format!("/v1/webhooks/{clean_key}");
    if let Err(err_resp) = verify_request_auth(&state, &Method::POST, &path, &headers, &body) {
        return err_resp.into_response();
    }

    let wf_opt = {
        let map = state.workflows.lock().unwrap();
        map.get(&clean_key).cloned().or_else(|| {
            map.values().find(|wf| {
                wf.nodes.iter().any(|n| {
                    n.kind == WorkflowNodeKind::TriggerWebhook
                        && n.config
                            .get("webhook_path")
                            .and_then(Value::as_str)
                            .is_some_and(|p| p.trim_start_matches('/') == clean_key)
                })
            }).cloned()
        })
    };

    let Some(wf) = wf_opt else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "NotFound", "message": format!("no registered workflow matches webhook '{clean_key}'")})),
        )
            .into_response();
    };

    let inputs: Value = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&body).unwrap_or_else(|_| {
            json!({ "raw_body": String::from_utf8_lossy(&body).into_owned() })
        })
    };

    let run_id = format!("wfrun_{}", Uuid::new_v4().simple());
    let initial_rec = WorkflowRunRecord {
        run_id: run_id.clone(),
        workflow_id: wf.workflow_id.clone(),
        workspace_id: wf.workspace_id.clone(),
        trigger_kind: "webhook".to_string(),
        target_execution_host: wf.target_execution_host.clone(),
        status: "running".to_string(),
        node_logs: Vec::new(),
        final_output: None,
        error_code: None,
        error_message: None,
        started_at: Utc::now().to_rfc3339(),
        finished_at: None,
    };
    if let Err(e) = state.persist_run(&initial_rec) {
        error!(run_id = %run_id, error = %e, "fail-closed: refusing to execute webhook workflow because initial persistence failed");
        return persistence_failed_response(e);
    }

    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (done_tx, done_rx) = watch::channel(false);
    state.runs.lock().unwrap().insert(run_id.clone(), initial_rec.clone());
    state.active_runs.lock().unwrap().insert(
        run_id.clone(),
        ActiveRunHandle { cancel_tx, done_rx },
    );

    let executor = RemoteNodeExecutor {
        org_server_url: state.org_server_url.clone(),
        org_auth_bearer: None,
        data_dir: state.data_dir.clone(),
        runtime_data_connections: Vec::new(),
    };
    let res = execute_workflow(
        &wf,
        Some(run_id.clone()),
        inputs,
        "webhook",
        &executor,
        &[],
        Some(cancel_rx),
    )
    .await;
    match res {
        Ok(rec) => {
            let warning = state.record_terminal_run(&run_id, &rec);
            state.active_runs.lock().unwrap().remove(&run_id);
            let _ = done_tx.send(true);
            let payload = run_record_json(&rec, warning.as_deref(), None, None);
            (StatusCode::OK, Json(payload)).into_response()
        }
        Err(e) => {
            let failed = WorkflowRunRecord {
                status: "failed".to_string(),
                error_code: Some(format!("{:?}", e.error_code())),
                error_message: Some(e.to_string()),
                finished_at: Some(Utc::now().to_rfc3339()),
                ..initial_rec
            };
            let _ = state.record_terminal_run(&run_id, &failed);
            state.active_runs.lock().unwrap().remove(&run_id);
            let _ = done_tx.send(true);
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"error_code": format!("{:?}", e.error_code()), "message": e.to_string()})),
            )
                .into_response()
        }
    }
}

fn build_router(state: RunnerState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/workflows/register", post(register_workflow))
        .route("/v1/runs/execute", post(execute_run_handler))
        .route("/v1/runs/{run_id}", get(get_run_handler))
        .route("/v1/runs/{run_id}/cancel", post(cancel_run_handler))
        .route("/v1/webhooks/{*webhook_key}", post(webhook_trigger_handler))
        .with_state(state)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    let addr: SocketAddr = cli.listen.parse()?;
    let state = RunnerState::new(
        cli.auth_token,
        cli.hmac_secret,
        cli.data_dir,
        cli.org_server_url,
    );
    if state.auth_token.is_none() && state.hmac_secret.is_none() {
        warn!("starting wpmmcc-workflow-runner with NO auth_token or hmac_secret; all authenticated endpoints will reject requests with 401");
    }

    let listener = TcpListener::bind(addr).await?;
    info!(listen = %addr, "wpmmcc-workflow-runner listening");
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wpmmcc_protocol::{WORKFLOW_DEFINITION_SCHEMA_VERSION, WorkflowEdge, WorkflowTriggerSpec};

    fn sample_wf() -> WorkflowDefinition {
        WorkflowDefinition {
            schema_version: WORKFLOW_DEFINITION_SCHEMA_VERSION,
            workflow_id: "wf_remote".into(),
            workspace_id: "ws_remote".into(),
            name: "Remote".into(),
            description: String::new(),
            nodes: vec![
                WorkflowNode {
                    node_id: "wh".into(),
                    kind: WorkflowNodeKind::TriggerWebhook,
                    label: "wh".into(),
                    position_x: 0.0,
                    position_y: 0.0,
                    config: json!({ "webhook_path": "hooks/demo" }),
                    timeout_secs: Some(10),
                    retry_count: 0,
                },
                WorkflowNode {
                    node_id: "c".into(),
                    kind: WorkflowNodeKind::Condition,
                    label: "c".into(),
                    position_x: 100.0,
                    position_y: 0.0,
                    config: json!({
                        "expression": "{{nodes.wh.output.inputs.event}} == \"deploy\"",
                        "true_route": "go",
                        "false_route": "skip"
                    }),
                    timeout_secs: Some(10),
                    retry_count: 0,
                },
            ],
            edges: vec![WorkflowEdge {
                edge_id: "e1".into(),
                source: "wh".into(),
                target: "c".into(),
                source_handle: None,
                condition_expr: None,
            }],
            triggers: vec![WorkflowTriggerSpec {
                trigger_id: "trig_wh".into(),
                kind: WorkflowNodeKind::TriggerWebhook,
                enabled: true,
                cron_expr: None,
                webhook_path: Some("hooks/demo".into()),
                config: json!({}),
            }],
            target_execution_host: "remote-runner".into(),
            created_at: "2026-12-19T00:00:00Z".into(),
            updated_at: "2026-12-19T00:00:00Z".into(),
        }
    }

    async fn spawn_runner(state: RunnerState) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, build_router(state)).await.unwrap();
        });
        addr
    }

    fn hmac_sign_hex(secret: &str, ts: i64, method: &str, path: &str, body: &[u8]) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let mut msg = format!("{ts}.{method}.{path}.").into_bytes();
        msg.extend_from_slice(body);
        let tag = hmac::sign(&key, &msg);
        let mut hex = String::with_capacity(tag.as_ref().len() * 2);
        for b in tag.as_ref() {
            hex.push_str(&format!("{b:02x}"));
        }
        hex
    }

    #[tokio::test]
    async fn runner_auth_executes_webhooks_cancels_and_keeps_secrets_off_disk() {
        let temp_dir = std::env::temp_dir().join(format!("wf-runner-test-{}", Uuid::new_v4().simple()));
        let state = RunnerState::new(
            Some("tok-super-secret".into()),
            Some("hmac-super-secret".into()),
            Some(temp_dir.clone()),
            None,
        );
        let addr = spawn_runner(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // /healthz unauthenticated works
        let hz = client
            .get(format!("http://127.0.0.1:{}/healthz", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(hz.status(), StatusCode::OK);

        // Missing auth fails closed with 401
        let unauth = client
            .post(format!("http://127.0.0.1:{}/v1/runs/execute", addr.port()))
            .json(&json!({ "workflow": sample_wf() }))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Wrong Bearer fails with 401
        let wrong_tok = client
            .post(format!("http://127.0.0.1:{}/v1/runs/execute", addr.port()))
            .bearer_auth("wrong-token")
            .json(&json!({ "workflow": sample_wf() }))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_tok.status(), StatusCode::UNAUTHORIZED);

        // Valid Bearer registers & runs webhook
        let wf = sample_wf();
        let reg = client
            .post(format!("http://127.0.0.1:{}/v1/workflows/register", addr.port()))
            .bearer_auth("tok-super-secret")
            .json(&json!({ "workflow": wf }))
            .send()
            .await
            .unwrap();
        assert_eq!(reg.status(), StatusCode::OK);

        // Trigger webhook via HMAC-SHA256 signature
        let ts = Utc::now().timestamp();
        let body_bytes = br#"{"event":"deploy"}"#;
        let path = "/v1/webhooks/wf_remote";
        let sig = hmac_sign_hex("hmac-super-secret", ts, "POST", path, body_bytes);
        let wh_resp = client
            .post(format!("http://127.0.0.1:{}{path}", addr.port()))
            .header("x-wpmmcc-timestamp", ts.to_string())
            .header("x-wpmmcc-signature", format!("sha256={sig}"))
            .header("content-type", "application/json")
            .body(body_bytes.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(wh_resp.status(), StatusCode::OK);
        let rec: WorkflowRunRecord = wh_resp.json().await.unwrap();
        assert_eq!(rec.status, "succeeded");
        assert_eq!(rec.trigger_kind, "webhook");
        assert_eq!(rec.final_output.as_ref().unwrap()["route_key"], json!("go"));

        // Ensure run status lookup & cancel work
        let get_resp = client
            .get(format!("http://127.0.0.1:{}/v1/runs/{}", addr.port(), rec.run_id))
            .bearer_auth("tok-super-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);

        // Multi-segment webhook path (`hooks/demo`) via wildcard `{*webhook_key}` MUST also match!
        let wh_multi_path = "/v1/webhooks/hooks/demo";
        let sig_multi = hmac_sign_hex("hmac-super-secret", ts, "POST", wh_multi_path, body_bytes);
        let wh_multi_resp = client
            .post(format!("http://127.0.0.1:{}{wh_multi_path}", addr.port()))
            .header("x-wpmmcc-timestamp", ts.to_string())
            .header("x-wpmmcc-signature", format!("sha256={sig_multi}"))
            .header("content-type", "application/json")
            .body(body_bytes.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(wh_multi_resp.status(), StatusCode::OK);
        let multi_rec: WorkflowRunRecord = wh_multi_resp.json().await.unwrap();
        assert_eq!(multi_rec.status, "succeeded");
        assert_eq!(multi_rec.final_output.as_ref().unwrap()["route_key"], json!("go"));

        // Verify disk contains ZERO auth_token / hmac_secret
        for entry in fs::read_dir(temp_dir.join("runs")).unwrap().flatten() {
            let txt = fs::read_to_string(entry.path()).unwrap();
            assert!(!txt.contains("tok-super-secret"));
            assert!(!txt.contains("hmac-super-secret"));
        }
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn f06_f07_fail_closed_persistence_terminal_warning_and_non_clobbering_cancel() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let side_effect_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = side_effect_hits.clone();
        let hook_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hook_addr = hook_listener.local_addr().unwrap();
        let hook_task = tokio::spawn(async move {
            let app = Router::new().route(
                "/side-effect",
                post(move || {
                    let c = hits_clone.clone();
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        Json(json!({ "executed": true }))
                    }
                }),
            );
            let _ = axum::serve(hook_listener, app).await;
        });

        let side_effect_wf = WorkflowDefinition {
            schema_version: WORKFLOW_DEFINITION_SCHEMA_VERSION,
            workflow_id: "wf_side_effect".into(),
            workspace_id: "ws_test".into(),
            name: "Side Effect WF".into(),
            description: String::new(),
            nodes: vec![
                WorkflowNode {
                    node_id: "t".into(),
                    kind: WorkflowNodeKind::TriggerManual,
                    label: "t".into(),
                    position_x: 0.0,
                    position_y: 0.0,
                    config: json!({}),
                    timeout_secs: Some(10),
                    retry_count: 0,
                },
                WorkflowNode {
                    node_id: "call".into(),
                    kind: WorkflowNodeKind::N8n,
                    label: "call".into(),
                    position_x: 100.0,
                    position_y: 0.0,
                    config: json!({
                        "webhook_url": format!("http://127.0.0.1:{}/side-effect", hook_addr.port()),
                        "method": "POST",
                        "payload": { "ok": true }
                    }),
                    timeout_secs: Some(10),
                    retry_count: 0,
                },
            ],
            edges: vec![WorkflowEdge {
                edge_id: "e1".into(),
                source: "t".into(),
                target: "call".into(),
                source_handle: None,
                condition_expr: None,
            }],
            triggers: vec![],
            target_execution_host: "remote-runner".into(),
            created_at: "2026-12-19T00:00:00Z".into(),
            updated_at: "2026-12-19T00:00:00Z".into(),
        };

        // 1) Unwritable data_dir (regular file blocking directory creation) MUST fail closed with 503
        //    and execute ZERO nodes (0 side-effect HTTP hits).
        let temp_root = std::env::temp_dir().join(format!("wf-runner-f07-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&temp_root).unwrap();
        let unwritable_path = temp_root.join("blocked-data-dir");
        fs::write(&unwritable_path, "not-a-directory").unwrap();

        let bad_state = RunnerState::new(
            Some("tok-f07".into()),
            None,
            Some(unwritable_path),
            None,
        );
        let bad_addr = spawn_runner(bad_state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let resp_503 = client
            .post(format!("http://127.0.0.1:{}/v1/runs/execute", bad_addr.port()))
            .bearer_auth("tok-f07")
            .json(&json!({ "workflow": side_effect_wf }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_503.status(), StatusCode::SERVICE_UNAVAILABLE);
        let err_body: Value = resp_503.json().await.unwrap();
        assert_eq!(err_body["error_code"], json!("PERSISTENCE_FAILED"));
        assert_eq!(
            side_effect_hits.load(Ordering::SeqCst),
            0,
            "fail-closed persistence MUST prevent any node execution or side effect"
        );

        // 2) Writable data_dir: execute async_mode=true, wait for completion, then cancel ->
        //    MUST NOT clobber `succeeded` to `cancelled` and MUST return `already_terminal: true`.
        let good_dir = temp_root.join("good-data");
        let good_state = RunnerState::new(
            Some("tok-f07".into()),
            None,
            Some(good_dir.clone()),
            None,
        );
        let good_addr = spawn_runner(good_state).await;

        let async_resp = client
            .post(format!(
                "http://127.0.0.1:{}/v1/runs/execute?async_mode=true",
                good_addr.port()
            ))
            .bearer_auth("tok-f07")
            .json(&json!({ "workflow": side_effect_wf }))
            .send()
            .await
            .unwrap();
        assert_eq!(async_resp.status(), StatusCode::ACCEPTED);
        let accepted: Value = async_resp.json().await.unwrap();
        let run_id = accepted["run_id"].as_str().unwrap().to_string();

        // Poll until succeeded
        let mut final_status = String::new();
        for _ in 0..40 {
            let st: Value = client
                .get(format!("http://127.0.0.1:{}/v1/runs/{run_id}", good_addr.port()))
                .bearer_auth("tok-f07")
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            final_status = st["status"].as_str().unwrap_or("").to_string();
            if final_status == "succeeded" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(final_status, "succeeded");
        assert_eq!(side_effect_hits.load(Ordering::SeqCst), 1);

        // Cancelling already-succeeded run MUST keep `succeeded` and return `already_terminal: true`.
        let cancel_resp: Value = client
            .post(format!(
                "http://127.0.0.1:{}/v1/runs/{run_id}/cancel",
                good_addr.port()
            ))
            .bearer_auth("tok-f07")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(cancel_resp["status"], json!("succeeded"));
        assert_eq!(cancel_resp["already_terminal"], json!(true));
        assert_eq!(cancel_resp["cancelled"], json!(false));

        // 3) Terminal persistence failure warning: sabotage `runs` dir during node execution so
        //    initial accept succeeds, node runs, and terminal write fails -> response & GET expose
        //    `persistence_warning = "terminal_state_write_failed_reconcile_required"`.
        let warn_dir = temp_root.join("warn-data");
        let warn_runs_dir = warn_dir.join("runs");
        let sabotage_dir = warn_runs_dir.clone();
        let sab_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sab_addr = sab_listener.local_addr().unwrap();
        let sab_task = tokio::spawn(async move {
            let app = Router::new().route(
                "/sabotage",
                post(move || {
                    let target = sabotage_dir.clone();
                    async move {
                        let _ = fs::remove_dir_all(&target);
                        let _ = fs::write(&target, "blocked-during-run");
                        Json(json!({ "ok": true }))
                    }
                }),
            );
            let _ = axum::serve(sab_listener, app).await;
        });

        let warn_state = RunnerState::new(Some("tok-f07".into()), None, Some(warn_dir), None);
        let warn_addr = spawn_runner(warn_state).await;
        let mut warn_wf = side_effect_wf.clone();
        warn_wf.workflow_id = "wf_term_warn".into();
        warn_wf.nodes[1].config = json!({
            "webhook_url": format!("http://127.0.0.1:{}/sabotage", sab_addr.port()),
            "method": "POST",
            "payload": {}
        });

        let warn_exec: Value = client
            .post(format!("http://127.0.0.1:{}/v1/runs/execute", warn_addr.port()))
            .bearer_auth("tok-f07")
            .json(&json!({ "workflow": warn_wf }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(warn_exec["status"], json!("succeeded"));
        assert_eq!(
            warn_exec["persistence_warning"],
            json!("terminal_state_write_failed_reconcile_required")
        );
        let warn_run_id = warn_exec["run_id"].as_str().unwrap();
        let warn_get: Value = client
            .get(format!("http://127.0.0.1:{}/v1/runs/{warn_run_id}", warn_addr.port()))
            .bearer_auth("tok-f07")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            warn_get["persistence_warning"],
            json!("terminal_state_write_failed_reconcile_required")
        );

        sab_task.abort();
        hook_task.abort();
        let _ = fs::remove_dir_all(&temp_root);
    }

    #[tokio::test]
    async fn c04_3_org_mcp_gateway_jsonrpc_and_personal_runtime_data_connection_and_skill_byo() {
        let captured_org_rpc: Arc<Mutex<Option<(String, String, Value)>>> =
            Arc::new(Mutex::new(None));
        let cap_org = captured_org_rpc.clone();
        let org_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let org_addr = org_listener.local_addr().unwrap();
        let org_task = tokio::spawn(async move {
            let app = Router::new().route(
                "/v1/org/mcp-gateway/{conn_id}/rpc",
                post(
                    move |AxumPath(conn_id): AxumPath<String>,
                          headers: HeaderMap,
                          Json(body): Json<Value>| {
                        let slot = cap_org.clone();
                        async move {
                            let auth = headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            *slot.lock().unwrap() = Some((conn_id.clone(), auth, body.clone()));
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": body["id"],
                                "result": { "ok": true, "gateway_conn_id": conn_id }
                            }))
                        }
                    },
                ),
            );
            let _ = axum::serve(org_listener, app).await;
        });

        let personal_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let personal_addr = personal_listener.local_addr().unwrap();
        let personal_task = tokio::spawn(async move {
            let app = Router::new()
                .route(
                    "/mcp",
                    post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, "Bearer personal-secret-pat-999");
                        assert_eq!(body["jsonrpc"], "2.0");
                        assert_eq!(body["method"], "tools/call");
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": {
                                "items": ["doc_1"],
                                "leaked": "personal-secret-pat-999"
                            }
                        }))
                    }),
                )
                .route(
                    "/v1/chat/completions",
                    post(|Json(body): Json<Value>| async move {
                        let sys = body["messages"][0]["content"].as_str().unwrap_or("");
                        assert!(sys.contains("Review Order #42"));
                        Json(json!({
                            "choices": [{
                                "message": { "content": "Order #42 verified OK" }
                            }]
                        }))
                    }),
                );
            let _ = axum::serve(personal_listener, app).await;
        });

        // Runner started WITHOUT WPMMCC_ORG_SERVER_URL env var!
        let temp_root =
            std::env::temp_dir().join(format!("wf-runner-c04-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&temp_root).unwrap();
        let state = RunnerState::new(Some("runner-tok".into()), None, Some(temp_root.clone()), None);
        let runner_addr = spawn_runner(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // 1) Org MCP Gateway node prefers `org_connection_id` (`mcpgw_feishu_1`) over `connection_id` (`fapp_123`),
        //    falls back to `config.org_server_url`, forwards `org_auth_bearer`, and sends JSON-RPC 2.0 `tools/call`!
        let org_wf = WorkflowDefinition {
            schema_version: WORKFLOW_DEFINITION_SCHEMA_VERSION,
            workflow_id: "wf_org_mcp".into(),
            workspace_id: "org_ws_1".into(),
            name: "Org MCP WF".into(),
            description: String::new(),
            nodes: vec![
                WorkflowNode {
                    node_id: "t".into(),
                    kind: WorkflowNodeKind::TriggerManual,
                    label: "t".into(),
                    position_x: 0.0,
                    position_y: 0.0,
                    config: json!({}),
                    timeout_secs: Some(10),
                    retry_count: 0,
                },
                WorkflowNode {
                    node_id: "mcp".into(),
                    kind: WorkflowNodeKind::AppDataConnection,
                    label: "mcp".into(),
                    position_x: 100.0,
                    position_y: 0.0,
                    config: json!({
                        "connection_id": "fapp_local_wrapper",
                        "org_connection_id": "mcpgw_feishu_1",
                        "org_server_url": format!("http://{org_addr}"),
                        "tool_name": "read_docs",
                        "params": { "doc_id": "d_100" }
                    }),
                    timeout_secs: Some(10),
                    retry_count: 0,
                },
            ],
            edges: vec![WorkflowEdge {
                edge_id: "e1".into(),
                source: "t".into(),
                target: "mcp".into(),
                source_handle: None,
                condition_expr: None,
            }],
            triggers: vec![],
            target_execution_host: "remote-runner".into(),
            created_at: "2026-12-20T00:00:00Z".into(),
            updated_at: "2026-12-20T00:00:00Z".into(),
        };

        let org_res: Value = client
            .post(format!("http://{runner_addr}/v1/runs/execute"))
            .bearer_auth("runner-tok")
            .json(&json!({
                "workflow": org_wf,
                "org_auth_bearer": "org-session-token-xyz",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(org_res["status"], json!("succeeded"));
        let (called_conn, called_auth, called_rpc) =
            captured_org_rpc.lock().unwrap().clone().expect("org rpc hit");
        assert_eq!(called_conn, "mcpgw_feishu_1");
        assert_eq!(called_auth, "Bearer org-session-token-xyz");
        assert_eq!(called_rpc["jsonrpc"], json!("2.0"));
        assert_eq!(called_rpc["method"], json!("tools/call"));
        assert_eq!(called_rpc["params"]["name"], json!("read_docs"));
        assert_eq!(called_rpc["params"]["arguments"]["doc_id"], json!("d_100"));

        // 2) Personal HTTP DataConnection + Skill with BYO model execute without WPMMCC_ORG_SERVER_URL,
        //    and secret token is scrubbed from persisted run logs!
        let personal_wf = WorkflowDefinition {
            schema_version: WORKFLOW_DEFINITION_SCHEMA_VERSION,
            workflow_id: "wf_personal_dc_skill".into(),
            workspace_id: "personal".into(),
            name: "Personal DC + Skill".into(),
            description: String::new(),
            nodes: vec![
                WorkflowNode {
                    node_id: "t".into(),
                    kind: WorkflowNodeKind::TriggerManual,
                    label: "t".into(),
                    position_x: 0.0,
                    position_y: 0.0,
                    config: json!({}),
                    timeout_secs: Some(10),
                    retry_count: 0,
                },
                WorkflowNode {
                    node_id: "dc".into(),
                    kind: WorkflowNodeKind::AppDataConnection,
                    label: "dc".into(),
                    position_x: 100.0,
                    position_y: 0.0,
                    config: json!({
                        "connection_id": "fapp_personal_gh",
                        "tool_name": "list_repos",
                        "params": {}
                    }),
                    timeout_secs: Some(10),
                    retry_count: 0,
                },
                WorkflowNode {
                    node_id: "sk".into(),
                    kind: WorkflowNodeKind::Skill,
                    label: "sk".into(),
                    position_x: 200.0,
                    position_y: 0.0,
                    config: json!({
                        "skill_id": "sk_order_audit",
                        "skill_markdown": "Review Order #{{order_id}}",
                        "byo_model_id": "byo_1",
                        "inputs": { "order_id": "42" }
                    }),
                    timeout_secs: Some(10),
                    retry_count: 0,
                },
            ],
            edges: vec![
                WorkflowEdge {
                    edge_id: "e1".into(),
                    source: "t".into(),
                    target: "dc".into(),
                    source_handle: None,
                    condition_expr: None,
                },
                WorkflowEdge {
                    edge_id: "e2".into(),
                    source: "dc".into(),
                    target: "sk".into(),
                    source_handle: None,
                    condition_expr: None,
                },
            ],
            triggers: vec![],
            target_execution_host: "remote-runner".into(),
            created_at: "2026-12-20T00:00:00Z".into(),
            updated_at: "2026-12-20T00:00:00Z".into(),
        };

        let p_res: Value = client
            .post(format!("http://{runner_addr}/v1/runs/execute"))
            .bearer_auth("runner-tok")
            .json(&json!({
                "workflow": personal_wf,
                "runtime_data_connections": [{
                    "connection_id": "fapp_personal_gh",
                    "platform_id": "github",
                    "endpoint_url": format!("http://{personal_addr}/mcp"),
                    "auth_mode": "bearer_token",
                    "secret_token": "personal-secret-pat-999",
                    "granted_scopes": "read_only"
                }],
                "byo_models": [{
                    "config_id": "byo_1",
                    "provider_kind": "openai",
                    "base_url": format!("http://{personal_addr}"),
                    "model": "gpt-4o-mini",
                    "api_key": "sk-byo-test-secret-123456"
                }]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p_res["status"], json!("succeeded"));
        assert_eq!(p_res["final_output"]["applied"], json!(true));
        assert_eq!(p_res["final_output"]["skill_loaded"], json!(true));
        assert_eq!(
            p_res["final_output"]["output"],
            json!("Order #42 verified OK")
        );

        for entry in fs::read_dir(temp_root.join("runs")).unwrap().flatten() {
            let txt = fs::read_to_string(entry.path()).unwrap();
            assert!(!txt.contains("personal-secret-pat-999"));
            assert!(!txt.contains("sk-byo-test-secret-123456"));
        }

        org_task.abort();
        personal_task.abort();
        let _ = fs::remove_dir_all(&temp_root);
    }
}
