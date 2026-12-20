//! Phase 2C `CommandBus` bridge for workspace-isolated Workflows, BYO Model Vault config,
//! local DAG orchestration (`AgentDecision` via `agent-adapters`, `ByoModelDecision`, `DataConnection`,
//! `n8n`, `node_red`, `Condition`), FADE RBAC/B04 checks, and remote `workflow-runner` deployment.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use uuid::Uuid;
use wpmmcc_agent_adapters::{canonical_agent_id, probe_agent_execution_preflight};
use wpmmcc_env_providers::process_mgr::sanitize_child_env;
use wpmmcc_pm_engine::fs_atomic::{
    AtomicWriteOptions, SymlinkPolicy, atomic_write_json_with_options,
};
use wpmmcc_pm_engine::index::WorkflowRunRevisionMeta;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh::{Disconnect, client};
use wpmmcc_protocol::{
    ByoModelConfigUpsertReq, ByoModelProviderConfig, CommandError, CommandRequest, ErrorCode,
    FadeAction, FadeAssetEnvelope, FadeAssetType, FadeWorkspace, FadeWorkspaceType,
    PERSONAL_WORKSPACE_ID, RemoteServerRecord, WORKFLOW_DEFINITION_SCHEMA_VERSION,
    WorkflowDefinition, WorkflowNode, WorkflowNodeKind, WorkflowRunRecord,
    WorkflowRunnerDeployReq, WorkflowRunnerDeployResult,
};
use wpmmcc_remote_deploy::broker::{ResolvedTargetAuth, load_target_auth};
use wpmmcc_remote_deploy::config::{StoredRemoteTarget, load_targets_store};
use wpmmcc_remote_deploy::ssh::{SshClientSession, shell_single_quote};
use wpmmcc_workflow_engine::ssrf::build_ssrf_safe_http_client;
use wpmmcc_workflow_engine::{
    ByoModelRuntimeSpec, NodeExecutionContext, RuntimeDataConnectionSpec, UrlPolicy,
    WorkflowEngineError, WorkflowNodeExecutor, compatible_hosts_for_workflow,
    execute_builtin_node, execute_byo_model_prompt, execute_http_webhook_node, execute_workflow,
    parse_and_validate_ai_json, redact_workflow_secrets, render_skill_instructions,
    validate_host_placement, validate_outbound_url, validate_workflow_dag, validate_workflow_urls,
};

use crate::fade_runtime::PersistedFadeRegistry;
use crate::{CallerContext, CommandBus};

const BYO_MODELS_SECRET_NS: &str = "__byo_models__";
pub(crate) const WORKFLOW_RUNNERS_SECRET_NS: &str = "__workflow_runners__";
const DEFAULT_RUNNER_IMAGE: &str = "wpmmcc/workflow-runner:0.1.0";

#[derive(Clone)]
struct ActiveLocalWorkflowRun {
    cancel_tx: watch::Sender<bool>,
    done_rx: watch::Receiver<bool>,
}

enum RemoteCancelOutcome {
    ConfirmedCancelled(WorkflowRunRecord),
    AlreadyTerminal(WorkflowRunRecord),
    Cancelling(WorkflowRunRecord),
    UnreachablePendingReconcile(String),
}

fn active_workflow_runs() -> &'static Mutex<HashMap<String, ActiveLocalWorkflowRun>> {
    static MAP: OnceLock<Mutex<HashMap<String, ActiveLocalWorkflowRun>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WorkflowRevisionSnapshot {
    pub revision_number: u64,
    pub revision_id: String,
    pub definition_sha256: String,
    pub created_at: String,
    pub definition: WorkflowDefinition,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct WorkflowRevisionsFile {
    pub workflow_id: String,
    pub workspace_id: String,
    pub latest_revision_number: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_revision_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_definition_sha256: Option<String>,
    #[serde(default)]
    pub revisions: Vec<WorkflowRevisionSnapshot>,
}

fn is_terminal_workflow_status(status: &str) -> bool {
    matches!(status, "succeeded" | "failed" | "cancelled")
}

fn canonicalize_json_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), canonicalize_json_value(v)))
                .collect();
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json_value).collect()),
        other => other.clone(),
    }
}

fn compute_workflow_definition_sha256(wf: &WorkflowDefinition) -> Result<String, CommandError> {
    let canonical_payload = json!({
        "schema_version": wf.schema_version,
        "workflow_id": wf.workflow_id,
        "name": wf.name,
        "description": wf.description,
        "nodes": wf.nodes,
        "edges": wf.edges,
        "triggers": wf.triggers,
        "target_execution_host": wf.target_execution_host,
    });
    let canonical = canonicalize_json_value(&canonical_payload);
    let bytes = serde_json::to_vec(&canonical).map_err(|e| {
        wf_err(
            ErrorCode::InternalError,
            format!("序列化规范工作流定义摘要失败: {e}"),
            "",
        )
    })?;
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

fn enrich_run_json(rec: &WorkflowRunRecord, meta: &WorkflowRunRevisionMeta) -> Value {
    let mut val = serde_json::to_value(rec).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        if let Some(ref sha) = meta.definition_sha256 {
            obj.insert("definition_sha256".to_string(), json!(sha));
        }
        if let Some(ref rev) = meta.revision_id {
            obj.insert("revision_id".to_string(), json!(rev));
            obj.insert("published_revision_id".to_string(), json!(rev));
        }
    }
    val
}

fn workflow_run_response_json(
    rec: &WorkflowRunRecord,
    meta: &WorkflowRunRevisionMeta,
    extra: Option<serde_json::Map<String, Value>>,
) -> Value {
    let run_val = enrich_run_json(rec, meta);
    let mut top = run_val.clone();
    if let Some(obj) = top.as_object_mut() {
        obj.insert("run".to_string(), run_val);
        if let Some(extra_map) = extra {
            for (k, v) in extra_map {
                obj.insert(k, v);
            }
        }
    }
    top
}

fn revisions_summary_json(rev_file: Option<&WorkflowRevisionsFile>) -> Value {
    let items: Vec<Value> = rev_file
        .map(|f| {
            f.revisions
                .iter()
                .map(|snap| {
                    json!({
                        "revision_number": snap.revision_number,
                        "revision_id": snap.revision_id,
                        "definition_sha256": snap.definition_sha256,
                        "created_at": snap.created_at,
                        "target_execution_host": snap.definition.target_execution_host,
                        "node_count": snap.definition.nodes.len(),
                        "edge_count": snap.definition.edges.len(),
                        "definition": snap.definition,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Value::Array(items)
}

fn strip_internal_trigger_flags(inputs: &Value) -> Value {
    match inputs {
        Value::Object(map) => {
            let mut clean = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if k == "__async" || k == "__revision_id" {
                    continue;
                }
                clean.insert(k.clone(), v.clone());
            }
            Value::Object(clean)
        }
        other => other.clone(),
    }
}

struct ActiveSshRunnerTunnel {
    local_endpoint: String,
    local_addr: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for ActiveSshRunnerTunnel {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn active_runner_tunnels() -> &'static Mutex<HashMap<String, ActiveSshRunnerTunnel>> {
    static MAP: OnceLock<Mutex<HashMap<String, ActiveSshRunnerTunnel>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct WorkflowRunnerEndpointEntry {
    pub target_host: String,
    pub container_id: String,
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_target_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    pub auth_configured: bool,
    pub updated_at: String,
}

fn wf_err(code: ErrorCode, msg: impl Into<String>, hint: impl Into<String>) -> CommandError {
    CommandError {
        code,
        message: msg.into(),
        hint: hint.into(),
        retryable: false,
    }
}

fn engine_err_to_cmd(err: WorkflowEngineError) -> CommandError {
    CommandError {
        code: err.error_code(),
        message: err.to_string(),
        hint: "请检查工作流拓扑、节点配置、主机兼容性或外呼 URL 后重试。".to_string(),
        retryable: err.is_retryable(),
    }
}

fn validate_safe_id(raw: &str, label: &str) -> Result<String, CommandError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
        || trimmed.contains("..")
    {
        return Err(wf_err(
            ErrorCode::InvalidParams,
            format!("{label} 标识符 `{raw}` 非法（仅允许字母/数字/_/-/. 且禁止 ..）"),
            "请使用合法的安全标识符。",
        ));
    }
    Ok(trimmed.to_string())
}

fn atomic_opts_0600() -> AtomicWriteOptions {
    AtomicWriteOptions {
        mode: Some(0o600),
        inherit_existing_mode: false,
        symlink_policy: SymlinkPolicy::RejectSymlink,
        sync_all: true,
    }
}

fn generate_random_hex_token() -> Result<String, CommandError> {
    let mut bytes = [0u8; 24];
    let rng = SystemRandom::new();
    rng.fill(&mut bytes).map_err(|_| {
        wf_err(
            ErrorCode::InternalError,
            "系统安全随机数生成器不可用，无法生成 runner 鉴权令牌",
            "",
        )
    })?;
    let mut out = String::with_capacity(48);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

struct BusWorkflowNodeExecutor<'a> {
    bus: &'a CommandBus,
    caller: &'a CallerContext,
    ws_id: &'a str,
}

#[async_trait]
impl<'a> WorkflowNodeExecutor for BusWorkflowNodeExecutor<'a> {
    async fn execute_node(
        &self,
        node: &WorkflowNode,
        interpolated_config: &Value,
        ctx: &NodeExecutionContext<'_>,
    ) -> Result<Value, WorkflowEngineError> {
        if let Some(res) = execute_builtin_node(node, interpolated_config, ctx).await? {
            return Ok(res);
        }

        let timeout_secs = u64::from(node.timeout_secs.unwrap_or(60).clamp(1, 600));
        match node.kind {
            WorkflowNodeKind::AgentDecision => {
                self.execute_agent_decision_node(node, interpolated_config, timeout_secs)
                    .await
            }
            WorkflowNodeKind::Agent => {
                self.execute_local_agent_node(node, interpolated_config, timeout_secs)
                    .await
            }
            WorkflowNodeKind::AppDataConnection => {
                self.execute_data_connection_node(node, interpolated_config, ctx)
                    .await
            }
            WorkflowNodeKind::AppContainer | WorkflowNodeKind::ContainerAction => {
                self.execute_container_node(node, interpolated_config).await
            }
            WorkflowNodeKind::AppShortcut => {
                self.execute_shortcut_node(node, interpolated_config, timeout_secs)
                    .await
            }
            WorkflowNodeKind::Skill => {
                self.execute_skill_node(node, interpolated_config, ctx, timeout_secs)
                    .await
            }
            WorkflowNodeKind::AppProjectOutput => {
                self.execute_project_output_node(node, interpolated_config, ctx, timeout_secs)
                    .await
            }
            _ => Err(WorkflowEngineError::NodeExecutionFailed {
                code: ErrorCode::InternalError,
                message: format!("unhandled workflow node kind {:?}", node.kind),
            }),
        }
    }
}

impl BusWorkflowNodeExecutor<'_> {
    async fn execute_agent_decision_node(
        &self,
        node: &WorkflowNode,
        cfg: &Value,
        timeout_secs: u64,
    ) -> Result<Value, WorkflowEngineError> {
        let raw_agent_id = cfg
            .get("agent_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(format!(
                    "agent_decision node '{}' missing config.agent_id",
                    node.node_id
                ))
            })?;
        let prompt = cfg
            .get("prompt")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(format!(
                    "agent_decision node '{}' missing config.prompt",
                    node.node_id
                ))
            })?;
        let output_schema = cfg.get("output_schema").cloned().unwrap_or_else(|| json!({}));
        let route_keys: Option<Vec<String>> = cfg
            .get("route_keys")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            });

        let stdout = self
            .run_headless_agent_cli(
                raw_agent_id,
                prompt,
                cfg.get("working_dir").and_then(Value::as_str),
                true,
                timeout_secs,
            )
            .await?;
        parse_and_validate_ai_json(&stdout, &output_schema, route_keys.as_deref())
    }

    async fn execute_local_agent_node(
        &self,
        node: &WorkflowNode,
        cfg: &Value,
        timeout_secs: u64,
    ) -> Result<Value, WorkflowEngineError> {
        let raw_agent_id = cfg
            .get("agent_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(format!(
                    "agent node '{}' missing config.agent_id",
                    node.node_id
                ))
            })?;
        let prompt = cfg
            .get("prompt")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(format!(
                    "agent node '{}' missing config.prompt",
                    node.node_id
                ))
            })?;

        let stdout = self
            .run_headless_agent_cli(
                raw_agent_id,
                prompt,
                cfg.get("working_dir").and_then(Value::as_str),
                false,
                timeout_secs,
            )
            .await?;
        if cfg.get("output_format").and_then(Value::as_str) == Some("json") {
            let parsed: Value = serde_json::from_str(stdout.trim()).map_err(|e| {
                WorkflowEngineError::ValidationFailed(format!(
                    "agent node '{}' output_format=json failed parse: {e}",
                    node.node_id
                ))
            })?;
            return Ok(parsed);
        }
        Ok(json!({ "agent_id": raw_agent_id, "output": stdout }))
    }

    async fn run_headless_agent_cli(
        &self,
        raw_agent_id: &str,
        prompt: &str,
        working_dir: Option<&str>,
        json_decision_mode: bool,
        timeout_secs: u64,
    ) -> Result<String, WorkflowEngineError> {
        let canonical = canonical_agent_id(raw_agent_id);
        let home_dir = if cfg!(test) {
            self.bus.profile.data_dir.clone()
        } else {
            dirs::home_dir().unwrap_or_else(|| self.bus.profile.data_dir.clone())
        };
        let adapters_override = self.bus.profile.resolve_registry_asset("agent-adapters.json");
        let override_opt = adapters_override.is_file().then_some(adapters_override.as_path());
        let preflight = probe_agent_execution_preflight(canonical, &home_dir, override_opt);
        if !preflight.task_execution_supported {
            let reason = preflight
                .blocked_reason
                .unwrap_or_else(|| format!("agent '{raw_agent_id}' does not support headless execution"));
            return Err(WorkflowEngineError::NodeExecutionFailed {
                code: ErrorCode::EnvUnavailable,
                message: reason,
            });
        }
        let bin_path = preflight
            .cli_path
            .as_deref()
            .map(PathBuf::from)
            .ok_or_else(|| WorkflowEngineError::NodeExecutionFailed {
                code: ErrorCode::EnvUnavailable,
                message: format!("agent '{raw_agent_id}' executable not resolved"),
            })?;

        let mut cmd = build_tokio_agent_command(&bin_path);
        sanitize_child_env(&mut cmd, &BTreeMap::new());
        cmd.env("HOME", &home_dir)
            .env("NO_COLOR", "1")
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(dir) = working_dir.map(str::trim).filter(|s| !s.is_empty()) {
            let path = Path::new(dir);
            if path.is_dir() {
                cmd.current_dir(path);
            }
        }

        let effective_prompt = if json_decision_mode {
            format!("{prompt}\nRespond ONLY with valid JSON.")
        } else {
            prompt.to_string()
        };

        match canonical {
            "claude-code" | "claude" => {
                cmd.arg("-p").arg(&effective_prompt).arg("--output-format").arg("text");
            }
            "codex" => {
                cmd.arg("exec").arg(&effective_prompt);
            }
            "gemini-cli" | "gemini" => {
                cmd.arg("-p").arg(&effective_prompt);
            }
            "antigravity" => {
                cmd.arg("--no-server")
                    .arg("--disable-slash-commands")
                    .arg("--mode")
                    .arg("plan")
                    .arg("-p")
                    .arg(&effective_prompt)
                    .arg("--output-format")
                    .arg("text");
            }
            _ => {
                cmd.arg("-p").arg(&effective_prompt);
            }
        }

        let output = tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output())
            .await
            .map_err(|_| WorkflowEngineError::NodeExecutionFailed {
                code: ErrorCode::InternalError,
                message: format!("agent '{raw_agent_id}' timed out after {timeout_secs}s"),
            })?
            .map_err(|e| WorkflowEngineError::NodeExecutionFailed {
                code: ErrorCode::EnvUnavailable,
                message: format!("failed to launch agent '{raw_agent_id}': {e}"),
            })?;

        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        if !output.status.success() {
            return Err(WorkflowEngineError::NodeExecutionFailed {
                code: ErrorCode::InternalError,
                message: format!(
                    "agent '{raw_agent_id}' exited with {}: {}",
                    output.status.code().unwrap_or(-1),
                    if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() }
                ),
            });
        }
        Ok(stdout)
    }

    async fn execute_data_connection_node(
        &self,
        node: &WorkflowNode,
        cfg: &Value,
        ctx: &NodeExecutionContext<'_>,
    ) -> Result<Value, WorkflowEngineError> {
        let app_id = cfg
            .get("connection_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(format!(
                    "app_data_connection node '{}' missing config.connection_id",
                    node.node_id
                ))
            })?
            .to_string();
        let tool_name = cfg
            .get("tool_name")
            .or_else(|| cfg.get("operation"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("list")
            .to_string();
        let arguments = cfg
            .get("params")
            .cloned()
            .unwrap_or_else(|| json!({}));

        // Enforce explicit workflow DataConnection grants if configured in data-connection-grants.json
        if let Ok(ws_dir) = self.bus.v2_store_dir_for_ws(self.ws_id) {
            let grants_path = ws_dir.join("data-connection-grants.json");
            if grants_path.is_file()
                && let Ok(raw) = fs::read_to_string(&grants_path)
                && let Ok(grants) = serde_json::from_str::<Vec<wpmmcc_protocol::DataConnectionGrantRecord>>(&raw)
            {
                let wf_grants: Vec<_> = grants
                    .into_iter()
                    .filter(|g| g.app_id == app_id && g.subject_type.eq_ignore_ascii_case("workflow"))
                    .collect();
                if !wf_grants.is_empty() {
                    let allowed = wf_grants.iter().any(|g| {
                        (g.subject_id == ctx.workflow.workflow_id || g.subject_id == "*")
                            && (g.allowed_tools.is_empty()
                                || g.allowed_tools.iter().any(|t| t == &tool_name || t == "*"))
                    });
                    if !allowed {
                        return Err(WorkflowEngineError::NodeExecutionFailed {
                            code: ErrorCode::AuthScopeViolation,
                            message: format!(
                                "workflow '{}' lacks DataConnection grant for app '{app_id}' tool '{tool_name}'",
                                ctx.workflow.workflow_id
                            ),
                        });
                    }
                }
            }
        }

        let req = CommandRequest::DataConnectionInvoke {
            workspace_id: Some(self.ws_id.to_string()),
            app_id,
            tool_name,
            arguments,
        };
        self.bus
            .handle_data_connection_command(self.caller, &req)
            .await
            .map_err(|e| WorkflowEngineError::NodeExecutionFailed {
                code: e.code,
                message: e.message,
            })
    }

    async fn execute_container_node(
        &self,
        node: &WorkflowNode,
        cfg: &Value,
    ) -> Result<Value, WorkflowEngineError> {
        let container_id = cfg
            .get("container_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(format!(
                    "container node '{}' missing config.container_id",
                    node.node_id
                ))
            })?
            .to_string();
        let action = cfg
            .get("action")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("status")
            .to_string();

        if !matches!(
            action.as_str(),
            "start" | "stop" | "restart" | "status" | "inspect"
        ) {
            return Err(WorkflowEngineError::ValidationFailed(format!(
                "container node '{}' unsupported action '{action}'",
                node.node_id
            )));
        }

        if action == "status" || action == "inspect" {
            let list_req = CommandRequest::ContainerList {
                server_id: None,
                project_id: None,
                query: None,
                status: None,
                app_id: None,
            };
            let listed = self
                .bus
                .handle_v2_hub_command(self.caller, None, &list_req)
                .await
                .map_err(|e| WorkflowEngineError::NodeExecutionFailed {
                    code: e.code,
                    message: e.message,
                })?;
            return Ok(json!({ "container_id": container_id, "action": action, "data": listed }));
        }

        let req = CommandRequest::ContainerAction {
            container_id: container_id.clone(),
            action: action.clone(),
            project_id: None,
            env_stage: None,
            tunnel_domain: None,
        };
        self.bus
            .handle_v2_hub_command(self.caller, None, &req)
            .await
            .map_err(|e| WorkflowEngineError::NodeExecutionFailed {
                code: e.code,
                message: e.message,
            })
    }

    async fn execute_shortcut_node(
        &self,
        node: &WorkflowNode,
        cfg: &Value,
        timeout_secs: u64,
    ) -> Result<Value, WorkflowEngineError> {
        let shortcut_id = cfg
            .get("shortcut_id")
            .or_else(|| cfg.get("app_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(format!(
                    "app_shortcut node '{}' missing config.shortcut_id",
                    node.node_id
                ))
            })?;
        let part = self
            .bus
            .load_workspace_partition(self.ws_id)
            .map_err(|e| WorkflowEngineError::NodeExecutionFailed {
                code: e.code,
                message: e.message,
            })?;
        let app = part
            .applications
            .iter()
            .find(|a| a.app_id == shortcut_id || a.name == shortcut_id)
            .ok_or_else(|| WorkflowEngineError::NodeExecutionFailed {
                code: ErrorCode::ValidationFailed,
                message: format!("shortcut app '{shortcut_id}' not found in workspace"),
            })?;

        let extra_args: Vec<String> = cfg
            .get("args")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();

        if let Some(ref spec) = app.shortcut_spec {
            let tk = spec.target_kind.trim().to_ascii_lowercase();
            let target_trimmed = spec.target.trim();
            if tk == "external_url"
                || tk == "http_url"
                || target_trimmed.starts_with("http://")
                || target_trimmed.starts_with("https://")
            {
                let invoke_http = cfg
                    .get("invoke_http")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                if invoke_http {
                    let method = cfg.get("method").and_then(Value::as_str).or(Some("GET"));
                    let headers = cfg.get("headers").and_then(Value::as_object);
                    let payload = cfg.get("payload").or_else(|| cfg.get("inputs"));
                    let http_res = execute_http_webhook_node(
                        target_trimmed,
                        method,
                        headers,
                        payload,
                        None,
                        timeout_secs,
                    )
                    .await?;
                    return Ok(json!({
                        "shortcut_id": shortcut_id,
                        "app_id": app.app_id,
                        "resolved": true,
                        "target_kind": spec.target_kind,
                        "target": target_trimmed,
                        "invoked": "http",
                        "status": http_res["status"],
                        "output": http_res["body"],
                        "args": cfg.get("args").cloned().unwrap_or_else(|| json!([])),
                    }));
                } else {
                    validate_outbound_url(target_trimmed, UrlPolicy::ExplicitLocalOrLanAllowed)?;
                    return Ok(json!({
                        "shortcut_id": shortcut_id,
                        "app_id": app.app_id,
                        "resolved": true,
                        "target_kind": spec.target_kind,
                        "target": target_trimmed,
                        "invoked": "skipped",
                        "args": cfg.get("args").cloned().unwrap_or_else(|| json!([])),
                    }));
                }
            }

            if matches!(tk.as_str(), "local_binary" | "system_app")
                && cfg.get("execute").and_then(Value::as_bool) == Some(true)
            {
                let mut cmd = build_tokio_agent_command(Path::new(target_trimmed));
                sanitize_child_env(&mut cmd, &BTreeMap::new());
                cmd.kill_on_drop(true)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                for a in &spec.args {
                    cmd.arg(a);
                }
                for a in &extra_args {
                    cmd.arg(a);
                }
                if let Some(wdir) = cfg
                    .get("working_dir")
                    .and_then(Value::as_str)
                    .or(spec.working_dir.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let p = Path::new(wdir);
                    if p.is_dir() {
                        cmd.current_dir(p);
                    }
                }
                let out = tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output())
                    .await
                    .map_err(|_| WorkflowEngineError::NodeExecutionFailed {
                        code: ErrorCode::InternalError,
                        message: format!(
                            "shortcut '{}' execution timed out after {timeout_secs}s",
                            app.name
                        ),
                    })?
                    .map_err(|e| WorkflowEngineError::NodeExecutionFailed {
                        code: ErrorCode::EnvUnavailable,
                        message: format!("failed to spawn shortcut '{}': {e}", app.name),
                    })?;
                let stdout = redact_workflow_secrets(
                    &String::from_utf8_lossy(&out.stdout),
                    &[],
                );
                let stderr = redact_workflow_secrets(
                    &String::from_utf8_lossy(&out.stderr),
                    &[],
                );
                let code = out.status.code().unwrap_or(-1);
                if !out.status.success()
                    && cfg.get("allow_nonzero_exit").and_then(Value::as_bool) != Some(true)
                {
                    return Err(WorkflowEngineError::NodeExecutionFailed {
                        code: ErrorCode::InternalError,
                        message: format!(
                            "shortcut '{}' exited with {code}: {}",
                            app.name,
                            if stderr.trim().is_empty() {
                                stdout.trim()
                            } else {
                                stderr.trim()
                            }
                        ),
                    });
                }
                return Ok(json!({
                    "shortcut_id": shortcut_id,
                    "app_id": app.app_id,
                    "resolved": true,
                    "executed": true,
                    "target_kind": spec.target_kind,
                    "exit_code": code,
                    "stdout": stdout,
                    "stderr": stderr,
                    "args": cfg.get("args").cloned().unwrap_or_else(|| json!([])),
                }));
            }
        }

        Ok(json!({
            "shortcut_id": shortcut_id,
            "app_id": app.app_id,
            "resolved": true,
            "executed": false,
            "args": cfg.get("args").cloned().unwrap_or_else(|| json!([])),
        }))
    }

    async fn execute_skill_node(
        &self,
        node: &WorkflowNode,
        cfg: &Value,
        ctx: &NodeExecutionContext<'_>,
        timeout_secs: u64,
    ) -> Result<Value, WorkflowEngineError> {
        let skill_id = cfg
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
        let inputs_val = cfg
            .get("inputs")
            .cloned()
            .unwrap_or_else(|| ctx.inputs.clone());

        let inline_md = node
            .config
            .get("skill_markdown")
            .or_else(|| node.config.get("skill_instructions"))
            .or_else(|| cfg.get("skill_markdown"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|md| (skill_id.to_string(), md.to_string()));
        let resolved_skill = inline_md
            .or_else(|| self.bus.lookup_installed_skill_markdown(self.ws_id, skill_id));
        let skill_loaded = resolved_skill.is_some();
        let (skill_name, raw_md) = resolved_skill
            .unwrap_or_else(|| (skill_id.to_string(), format!("Skill: {skill_id}")));
        let rendered = render_skill_instructions(&raw_md, &inputs_val);

        let byo_id_opt = cfg
            .get("byo_model_id")
            .or_else(|| cfg.get("byo_model_config_id"))
            .or_else(|| cfg.get("model_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let output = if let Some(mid) = byo_id_opt {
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
            let user_prompt = cfg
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
                cfg.get("temperature").and_then(Value::as_f64),
                cfg.get("max_tokens")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok()),
                timeout_secs,
            )
            .await?;
            Value::String(txt)
        } else if let Some(agent_id) = cfg
            .get("agent_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let canonical = canonical_agent_id(agent_id);
            let home_dir = if cfg!(test) {
                self.bus.profile.data_dir.clone()
            } else {
                dirs::home_dir().unwrap_or_else(|| self.bus.profile.data_dir.clone())
            };
            let adapters_override = self.bus.profile.resolve_registry_asset("agent-adapters.json");
            let override_opt = adapters_override.is_file().then_some(adapters_override.as_path());
            let preflight = probe_agent_execution_preflight(canonical, &home_dir, override_opt);
            if cfg.get("invoke_agent").and_then(Value::as_bool) != Some(false)
                && preflight.task_execution_supported
                && preflight.cli_path.is_some()
            {
                let out = self
                    .run_headless_agent_cli(
                        agent_id,
                        &rendered,
                        cfg.get("working_dir").and_then(Value::as_str),
                        false,
                        timeout_secs,
                    )
                    .await?;
                Value::String(out)
            } else {
                json!({
                    "mode": "prepared_agent_prompt",
                    "agent_id": agent_id,
                    "prompt": rendered,
                })
            }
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
            "inputs": cfg.get("inputs").cloned().unwrap_or_else(|| json!({})),
            "output": output,
        }))
    }

    async fn execute_project_output_node(
        &self,
        _node: &WorkflowNode,
        cfg: &Value,
        ctx: &NodeExecutionContext<'_>,
        timeout_secs: u64,
    ) -> Result<Value, WorkflowEngineError> {
        let app_id_opt = cfg
            .get("app_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let project_id_opt = cfg
            .get("project_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let output_path_raw = cfg
            .get("output_path")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let inputs_val = cfg
            .get("inputs")
            .or_else(|| cfg.get("payload"))
            .cloned()
            .unwrap_or_else(|| ctx.inputs.clone());

        let part = self
            .bus
            .load_workspace_partition(self.ws_id)
            .ok();

        let matched_app = part.as_ref().and_then(|p| {
            p.applications.iter().find(|a| {
                (app_id_opt.is_some() && Some(a.app_id.as_str()) == app_id_opt)
                    || (project_id_opt.is_some()
                        && a.source_project_id.as_deref() == project_id_opt)
            })
        });

        let running_dep = matched_app.and_then(|app| {
            part.as_ref().and_then(|p| {
                p.deployments.iter().find(|d| {
                    d.app_id == app.app_id
                        && d.host_port > 0
                        && d.runtime_state == "runtime_running"
                })
            })
        });

        // 1) Running HTTP deployment invocation (SSRF-safe call to `http://127.0.0.1:{host_port}/{path}`)
        let explicit_url = cfg
            .get("endpoint_url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let port_for_http = cfg
            .get("host_port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0)
            .or_else(|| running_dep.map(|d| d.host_port));

        let wants_http = explicit_url.is_some()
            || cfg.get("endpoint_path").is_some()
            || cfg.get("invoke_http").and_then(Value::as_bool) == Some(true)
            || port_for_http.is_some_and(|port| {
                std::net::TcpStream::connect_timeout(
                    &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                    Duration::from_millis(200),
                )
                .is_ok()
            });

        if wants_http
            && let Some(target_url) = explicit_url.or_else(|| {
                let port = port_for_http?;
                let ep_path = cfg
                    .get("endpoint_path")
                    .and_then(Value::as_str)
                    .unwrap_or("/");
                let clean = ep_path.trim().trim_start_matches('/');
                Some(if clean.is_empty() {
                    format!("http://127.0.0.1:{port}/")
                } else {
                    format!("http://127.0.0.1:{port}/{clean}")
                })
            })
        {
            let default_method = if inputs_val.is_null() || inputs_val == json!({}) {
                "GET"
            } else {
                "POST"
            };
            let method = cfg
                .get("method")
                .and_then(Value::as_str)
                .or(Some(default_method));
            let headers = cfg.get("headers").and_then(Value::as_object);
            let http_res = execute_http_webhook_node(
                &target_url,
                method,
                headers,
                Some(&inputs_val),
                None,
                timeout_secs,
            )
            .await?;
            return Ok(json!({
                "app_id": matched_app.map(|a| json!(a.app_id)).unwrap_or_else(|| cfg.get("app_id").cloned().unwrap_or(Value::Null)),
                "project_id": matched_app.and_then(|a| a.source_project_id.clone()).map(|s| json!(s)).unwrap_or_else(|| cfg.get("project_id").cloned().unwrap_or(Value::Null)),
                "output_path": output_path_raw,
                "endpoint_url": target_url,
                "invoked": "http",
                "status": http_res["status"],
                "format": cfg.get("format").cloned().unwrap_or_else(|| json!("json")),
                "content": http_res["body"],
            }));
        }

        // 2) Disk output file or packaged `.tar.gz` release archive inspection
        let proj_root_opt: Option<PathBuf> = matched_app
            .and_then(|a| a.source_project_root_path.as_deref())
            .map(PathBuf::from)
            .or_else(|| {
                let pid = project_id_opt
                    .or_else(|| matched_app.and_then(|a| a.source_project_id.as_deref()))?;
                part.as_ref()?
                    .projects
                    .iter()
                    .find(|p| p.envelope.asset_id == pid)
                    .map(|p| PathBuf::from(&p.project_dir))
            });

        if !output_path_raw.is_empty() && !output_path_raw.contains("..") {
            let direct = PathBuf::from(output_path_raw);
            let candidate = if direct.is_file() {
                Some(direct)
            } else {
                proj_root_opt
                    .as_ref()
                    .map(|r| r.join(output_path_raw))
                    .filter(|p| p.is_file())
            };
            if let Some(file_path) = candidate
                && let Ok(meta) = fs::symlink_metadata(&file_path)
                && meta.is_file()
            {
                let bytes = fs::read(&file_path).unwrap_or_default();
                let mut hasher = Sha256::new();
                hasher.update(&bytes);
                let sha = format!("{:x}", hasher.finalize());
                let content_val = if bytes.len() <= 256 * 1024
                    && let Ok(txt) = String::from_utf8(bytes.clone())
                {
                    serde_json::from_str::<Value>(&txt).unwrap_or(Value::String(txt))
                } else {
                    cfg.get("content").cloned().unwrap_or(Value::Null)
                };
                return Ok(json!({
                    "app_id": matched_app.map(|a| json!(a.app_id)).unwrap_or_else(|| cfg.get("app_id").cloned().unwrap_or(Value::Null)),
                    "project_id": matched_app.and_then(|a| a.source_project_id.clone()).map(|s| json!(s)).unwrap_or_else(|| cfg.get("project_id").cloned().unwrap_or(Value::Null)),
                    "output_path": file_path.to_string_lossy(),
                    "format": cfg.get("format").cloned().unwrap_or_else(|| json!("json")),
                    "content": content_val,
                    "metadata": {
                        "source": "disk_file",
                        "size_bytes": meta.len(),
                        "sha256": sha,
                    }
                }));
            }
        }

        if let Some(app) = matched_app
            && let Some(archive_str) = app.source_archive_path.as_deref()
        {
            let archive_path = Path::new(archive_str);
            if archive_path.is_file()
                && let Ok(archive_bytes) = fs::read(archive_path)
            {
                let mut hasher = Sha256::new();
                hasher.update(&archive_bytes);
                let archive_sha = format!("{:x}", hasher.finalize());
                let gz = flate2::read::GzDecoder::new(archive_bytes.as_slice());
                let mut tar_a = tar::Archive::new(gz);
                let mut files = Vec::new();
                let mut extracted_content: Option<Value> = None;
                let wanted = output_path_raw.trim_start_matches("./");
                if let Ok(entries) = tar_a.entries() {
                    for entry in entries.flatten() {
                        let mut entry = entry;
                        if let Ok(p) = entry.path() {
                            let rel = p.to_string_lossy().to_string();
                            files.push(rel.clone());
                            if !wanted.is_empty() && rel == wanted {
                                use std::io::Read as _;
                                let mut buf = Vec::new();
                                if entry.read_to_end(&mut buf).is_ok()
                                    && buf.len() <= 256 * 1024
                                    && let Ok(txt) = String::from_utf8(buf)
                                {
                                    extracted_content = Some(
                                        serde_json::from_str::<Value>(&txt)
                                            .unwrap_or(Value::String(txt)),
                                    );
                                }
                            }
                        }
                    }
                }
                let active_rel = app.active_release_id.as_deref().and_then(|rid| {
                    part.as_ref().and_then(|p| {
                        p.releases
                            .iter()
                            .find(|r| r.release_id == rid)
                            .map(|r| r.version.clone())
                    })
                });
                return Ok(json!({
                    "app_id": app.app_id,
                    "project_id": app.source_project_id,
                    "output_path": output_path_raw,
                    "format": cfg.get("format").cloned().unwrap_or_else(|| json!("json")),
                    "content": extracted_content.unwrap_or_else(|| json!({ "files": files })),
                    "metadata": {
                        "source": "release_archive",
                        "archive_path": archive_str,
                        "archive_size_bytes": archive_bytes.len(),
                        "archive_sha256": archive_sha,
                        "active_version": active_rel,
                        "files_count": files.len(),
                    }
                }));
            }
        }

        Ok(json!({
            "app_id": cfg.get("app_id").cloned().unwrap_or(Value::Null),
            "project_id": cfg.get("project_id").cloned().unwrap_or(Value::Null),
            "output_path": output_path_raw,
            "format": cfg.get("format").cloned().unwrap_or_else(|| json!("json")),
            "content": cfg.get("content").cloned().unwrap_or(Value::Null),
        }))
    }
}

fn build_tokio_agent_command(bin_path: &Path) -> tokio::process::Command {
    #[cfg(windows)]
    {
        let ext = bin_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        if matches!(ext.as_deref(), Some("cmd") | Some("bat")) {
            let mut c = tokio::process::Command::new("cmd.exe");
            c.arg("/C").arg(bin_path);
            return c;
        }
    }
    tokio::process::Command::new(bin_path)
}

impl CommandBus {
    /// Resolve installed or built-in skill `(skill_name, skill_markdown)` for workflow `Skill` nodes (`C-02.3`).
    pub(crate) fn lookup_installed_skill_markdown(
        &self,
        ws_id: &str,
        skill_id: &str,
    ) -> Option<(String, String)> {
        let needle = skill_id.trim();
        if needle.is_empty() || needle.contains("..") {
            return None;
        }
        let slug_tail = needle.rsplit('/').next().unwrap_or(needle);

        // 1) Workspace-scoped and membership-scoped `mounted-skills` directories
        let mut search_roots = Vec::new();
        if let Ok(ws_store) = self.v2_store_dir_for_ws(ws_id) {
            search_roots.push(ws_store.join("mounted-skills"));
        }
        search_roots.push(self.membership_plugins_dir().join("mounted-skills"));
        search_roots.push(self.profile.data_dir.join(".agents").join("skills"));

        for root in search_roots {
            for cand_name in [needle, slug_tail] {
                let p1 = root.join(cand_name).join("SKILL.md");
                if p1.is_file()
                    && let Ok(md) = fs::read_to_string(&p1)
                    && !md.trim().is_empty()
                {
                    return Some((cand_name.to_string(), md));
                }
                let p2 = root.join(format!("{cand_name}.md"));
                if p2.is_file()
                    && let Ok(md) = fs::read_to_string(&p2)
                    && !md.trim().is_empty()
                {
                    return Some((cand_name.to_string(), md));
                }
            }
            let ledger_path = root.join("ledger.json");
            if ledger_path.is_file()
                && let Ok(raw) = fs::read_to_string(&ledger_path)
                && let Ok(val) = serde_json::from_str::<Value>(&raw)
                && let Some(exts) = val.get("extensions").and_then(Value::as_array)
            {
                for ext in exts {
                    let ext_id = ext.get("extension_id").and_then(Value::as_str).unwrap_or("");
                    let slug = ext.get("slug").and_then(Value::as_str).unwrap_or("");
                    if (ext_id == needle || slug == needle || slug == slug_tail)
                        && let Some(paths) = ext.get("mounted_paths").and_then(Value::as_array)
                    {
                        for mp in paths.iter().filter_map(Value::as_str) {
                            let p = Path::new(mp);
                            let md_file = if p.is_dir() {
                                p.join("SKILL.md")
                            } else {
                                p.to_path_buf()
                            };
                            if md_file.is_file()
                                && let Ok(md) = fs::read_to_string(&md_file)
                                && !md.trim().is_empty()
                            {
                                let name = if slug.is_empty() { needle } else { slug };
                                return Some((name.to_string(), md));
                            }
                        }
                    }
                }
            }
        }

        // 2) Built-in official skills catalog (`official_skills.rs`)
        if let Ok(official) = crate::official_skills::load_catalog()
            && let Some(item) = official
                .skills
                .iter()
                .find(|s| s.id == needle || s.id == slug_tail)
        {
            return Some((item.name.clone(), crate::official_skills::skill_markdown(item)));
        }

        // 3) Cached cloud-api skill catalog snapshot
        if let Some(snap) = self.load_cached_official_catalog()
            && let Some(sk) = snap
                .skill_items
                .iter()
                .find(|s| s.id == needle || s.slug == needle || s.slug == slug_tail)
            && !sk.skill_markdown.trim().is_empty()
        {
            return Some((sk.name.clone(), sk.skill_markdown.clone()));
        }

        None
    }

    fn workflow_store_dir(&self, ws_id: &str) -> Result<PathBuf, CommandError> {
        let dir = self.v2_store_dir_for_ws(ws_id)?.join("workflows");
        fs::create_dir_all(&dir).map_err(|e| {
            wf_err(
                ErrorCode::InternalError,
                format!("创建 workflows 目录失败: {e}"),
                "",
            )
        })?;
        Ok(dir)
    }

    fn workflow_file_path(&self, ws_id: &str, workflow_id: &str) -> Result<PathBuf, CommandError> {
        let safe_id = validate_safe_id(workflow_id, "workflow_id")?;
        Ok(self.workflow_store_dir(ws_id)?.join(format!("{safe_id}.json")))
    }

    fn workflow_revisions_file_path(
        &self,
        ws_id: &str,
        workflow_id: &str,
    ) -> Result<PathBuf, CommandError> {
        let safe_id = validate_safe_id(workflow_id, "workflow_id")?;
        Ok(self
            .workflow_store_dir(ws_id)?
            .join(format!("{safe_id}.revisions.json")))
    }

    fn load_workflow_revisions_file(
        &self,
        ws_id: &str,
        workflow_id: &str,
    ) -> Result<Option<WorkflowRevisionsFile>, CommandError> {
        let path = self.workflow_revisions_file_path(ws_id, workflow_id)?;
        if !path.is_file() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path).map_err(|e| {
            wf_err(
                ErrorCode::InternalError,
                format!("读取工作流修订历史文件失败: {e}"),
                "",
            )
        })?;
        let parsed: WorkflowRevisionsFile = serde_json::from_str(&raw).map_err(|e| {
            wf_err(
                ErrorCode::ValidationFailed,
                format!("工作流修订历史 JSON 解析失败: {e}"),
                "",
            )
        })?;
        Ok(Some(parsed))
    }

    fn record_workflow_revision_on_save(
        &self,
        ws_id: &str,
        wf: &WorkflowDefinition,
    ) -> Result<(WorkflowRevisionSnapshot, WorkflowRevisionsFile), CommandError> {
        let sha256 = compute_workflow_definition_sha256(wf)?;
        let rev_path = self.workflow_revisions_file_path(ws_id, &wf.workflow_id)?;
        let mut rev_file = self
            .load_workflow_revisions_file(ws_id, &wf.workflow_id)?
            .unwrap_or_else(|| WorkflowRevisionsFile {
                workflow_id: wf.workflow_id.clone(),
                workspace_id: ws_id.to_string(),
                latest_revision_number: 0,
                published_revision_id: None,
                published_definition_sha256: None,
                revisions: Vec::new(),
            });

        let active_snap = if let Some(last) = rev_file.revisions.last()
            && last.definition_sha256 == sha256
        {
            let reused = last.clone();
            rev_file.published_revision_id = Some(reused.revision_id.clone());
            rev_file.published_definition_sha256 = Some(sha256);
            reused
        } else {
            let next_num = rev_file.latest_revision_number.saturating_add(1);
            let rev_id = format!("rev_{next_num}_{}", &sha256[..8]);
            let snap = WorkflowRevisionSnapshot {
                revision_number: next_num,
                revision_id: rev_id.clone(),
                definition_sha256: sha256.clone(),
                created_at: wf.updated_at.clone(),
                definition: wf.clone(),
            };
            rev_file.latest_revision_number = next_num;
            rev_file.published_revision_id = Some(rev_id);
            rev_file.published_definition_sha256 = Some(sha256);
            rev_file.revisions.push(snap.clone());
            snap
        };

        atomic_write_json_with_options(&rev_path, &rev_file, &atomic_opts_0600()).map_err(|e| {
            wf_err(
                ErrorCode::InternalError,
                format!("写入工作流修订历史文件失败: {e}"),
                "",
            )
        })?;
        Ok((active_snap, rev_file))
    }

    fn resolve_workflow_revision_meta(
        &self,
        ws_id: &str,
        wf: &WorkflowDefinition,
    ) -> Result<(String, String, Option<WorkflowRevisionsFile>), CommandError> {
        let sha256 = compute_workflow_definition_sha256(wf)?;
        let rev_file = self.load_workflow_revisions_file(ws_id, &wf.workflow_id)?;
        if let Some(ref rf) = rev_file {
            if let Some(ref pub_id) = rf.published_revision_id
                && let Some(snap) = rf
                    .revisions
                    .iter()
                    .find(|s| &s.revision_id == pub_id && s.definition_sha256 == sha256)
            {
                return Ok((snap.revision_id.clone(), sha256, rev_file));
            }
            if let Some(snap) = rf
                .revisions
                .iter()
                .rev()
                .find(|s| s.definition_sha256 == sha256)
            {
                return Ok((snap.revision_id.clone(), sha256, rev_file));
            }
        }
        let fallback_rev_id = format!("rev_1_{}", &sha256[..8]);
        Ok((fallback_rev_id, sha256, rev_file))
    }

    fn lookup_workflow_revision_snapshot(
        &self,
        ws_id: &str,
        workflow_id: &str,
        revision_id: &str,
    ) -> Option<WorkflowRevisionSnapshot> {
        let rf = self
            .load_workflow_revisions_file(ws_id, workflow_id)
            .ok()
            .flatten()?;
        rf.revisions
            .into_iter()
            .find(|s| s.revision_id == revision_id)
    }

    fn byo_models_file_path(&self, ws_id: &str) -> Result<PathBuf, CommandError> {
        Ok(self.workflow_store_dir(ws_id)?.join("byo-models.json"))
    }

    fn runners_file_path(&self, ws_id: &str) -> Result<PathBuf, CommandError> {
        Ok(self.workflow_store_dir(ws_id)?.join("runners.json"))
    }

    fn load_workflow_definition(
        &self,
        ws_id: &str,
        workflow_id: &str,
    ) -> Result<WorkflowDefinition, CommandError> {
        let path = self.workflow_file_path(ws_id, workflow_id)?;
        if !path.is_file() {
            return Err(wf_err(
                ErrorCode::InvalidParams,
                format!("工作流 `{workflow_id}` 在工作空间 `{ws_id}` 中不存在"),
                "请先调用 workflow.save 创建或检查 workspace_id。",
            ));
        }
        let raw = fs::read_to_string(&path).map_err(|e| {
            wf_err(ErrorCode::InternalError, format!("读取工作流定义失败: {e}"), "")
        })?;
        let def = serde_json::from_str::<WorkflowDefinition>(&raw).map_err(|e| {
            wf_err(
                ErrorCode::ValidationFailed,
                format!("工作流 JSON 解析失败: {e}"),
                "",
            )
        })?;
        if def.schema_version == 0 || def.schema_version > WORKFLOW_DEFINITION_SCHEMA_VERSION {
            return Err(wf_err(
                ErrorCode::ValidationFailed,
                format!(
                    "工作流 `{workflow_id}` 的 schema_version={} 高于当前客户端支持的版本 {WORKFLOW_DEFINITION_SCHEMA_VERSION}（未来版本只拒不写）",
                    def.schema_version
                ),
                "请升级客户端后再打开或修改该工作流。",
            ));
        }
        Ok(def)
    }

    fn list_workflow_definitions(&self, ws_id: &str) -> Result<Vec<WorkflowDefinition>, CommandError> {
        let dir = self.workflow_store_dir(ws_id)?;
        let mut items = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|e| {
            wf_err(ErrorCode::InternalError, format!("读取 workflows 目录失败: {e}"), "")
        })? {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(file_name, "byo-models.json" | "runners.json")
                || file_name.ends_with(".revisions.json")
            {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&path)
                && let Ok(def) = serde_json::from_str::<WorkflowDefinition>(&raw)
                && def.schema_version >= 1
                && def.schema_version <= WORKFLOW_DEFINITION_SCHEMA_VERSION
            {
                items.push(def);
            }
        }
        items.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        Ok(items)
    }

    fn load_byo_model_configs(&self, ws_id: &str) -> Result<Vec<ByoModelProviderConfig>, CommandError> {
        let path = self.byo_models_file_path(ws_id)?;
        if !path.is_file() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&path).map_err(|e| {
            wf_err(ErrorCode::InternalError, format!("读取 BYO Model 配置失败: {e}"), "")
        })?;
        let mut items: Vec<ByoModelProviderConfig> = serde_json::from_str(&raw).map_err(|e| {
            wf_err(ErrorCode::ValidationFailed, format!("BYO Model JSON 解析失败: {e}"), "")
        })?;
        let secrets = self.effective_secrets();
        for item in &mut items {
            let has_key = secrets
                .get(BYO_MODELS_SECRET_NS, ws_id, &item.config_id)
                .ok()
                .flatten()
                .is_some_and(|v| !v.trim().is_empty());
            item.api_key_configured = has_key;
        }
        Ok(items)
    }

    fn load_runner_entries(&self, ws_id: &str) -> Result<Vec<WorkflowRunnerEndpointEntry>, CommandError> {
        let path = self.runners_file_path(ws_id)?;
        if !path.is_file() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&path).map_err(|e| {
            wf_err(ErrorCode::InternalError, format!("读取 runner 配置失败: {e}"), "")
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            wf_err(ErrorCode::ValidationFailed, format!("runner JSON 解析失败: {e}"), "")
        })
    }

    fn resolve_active_ws_id(
        &self,
        reg: &PersistedFadeRegistry,
        requested: Option<&str>,
    ) -> String {
        requested
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                if reg.active_workspace_id.trim().is_empty() {
                    PERSONAL_WORKSPACE_ID.to_string()
                } else {
                    reg.active_workspace_id.clone()
                }
            })
    }

    async fn authorize_workflow_ws(
        &self,
        caller: &CallerContext,
        requested_ws: Option<&str>,
        action: FadeAction,
    ) -> Result<(PersistedFadeRegistry, String), CommandError> {
        self.authorize_workflow_ws_any(caller, requested_ws, &[action], None)
            .await
    }

    async fn authorize_workflow_ws_any(
        &self,
        caller: &CallerContext,
        requested_ws: Option<&str>,
        actions: &[FadeAction],
        target_host_id: Option<&str>,
    ) -> Result<(PersistedFadeRegistry, String), CommandError> {
        let mut reg = self.load_fade_registry()?;
        let ws_id = self.resolve_active_ws_id(&reg, requested_ws);
        let is_org = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == ws_id)
            .is_some_and(|w| w.workspace_type == FadeWorkspaceType::Organization);
        if is_org {
            let sync = self.sync_org_workspace_pub(&mut reg, &ws_id).await?;
            if sync["revoked"] == true {
                return Err(wf_err(
                    ErrorCode::AuthScopeViolation,
                    "组织工作空间已撤权，拒绝工作流访问",
                    "请重新连接或切换至个人工作空间。",
                ));
            }
        }

        let ws_meta = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == ws_id)
            .cloned()
            .ok_or_else(|| {
                wf_err(
                    ErrorCode::AuthScopeViolation,
                    format!("工作空间 `{ws_id}` 不存在或未连接"),
                    "请先连接对应组织或切换至有效工作空间。",
                )
            })?;

        let host_clean = target_host_id
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "local");
        let host_envelope = host_clean.map(|hid| build_host_asset_envelope(&ws_meta, hid));

        let mut last_err: Option<CommandError> = None;
        let mut authorized = false;
        for &act in actions {
            match self.check_workspace_auth(
                &reg,
                &ws_id,
                host_envelope.clone(),
                act,
                caller,
                false,
            ) {
                Ok(_) => {
                    authorized = true;
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        if !authorized {
            return Err(last_err.unwrap_or_else(|| {
                wf_err(ErrorCode::AuthScopeViolation, "FADE 工作流权限校验未通过", "")
            }));
        }

        // Enforce Organization `granted_host_ids` whenever executing/saving/deploying against a non-local host.
        if let Some(hid) = host_clean
            && ws_meta.workspace_type == FadeWorkspaceType::Organization
        {
            let member = reg.member_grants.get(&ws_id).ok_or_else(|| {
                wf_err(
                    ErrorCode::AuthScopeViolation,
                    format!("ORG_HOST_SCOPE_DENIED: 缺少组织成员主机 `{hid}` 授权记录"),
                    "请联系组织管理员授予目标主机权限。",
                )
            })?;
            if !member
                .granted_host_ids
                .iter()
                .any(|granted| granted == hid || granted == "*")
            {
                return Err(wf_err(
                    ErrorCode::AuthScopeViolation,
                    format!(
                        "ORG_HOST_SCOPE_DENIED: member `{}` is not granted target host `{hid}`",
                        member.login_handle
                    ),
                    "请联系组织管理员在 granted_host_ids 中授予目标主机权限。",
                ));
            }
        }

        Ok((reg, ws_id))
    }

    fn collect_byo_specs_for_workflow(
        &self,
        ws_id: &str,
        def: &WorkflowDefinition,
    ) -> Result<Vec<ByoModelRuntimeSpec>, CommandError> {
        let needed_ids: Vec<String> = def
            .nodes
            .iter()
            .filter_map(|n| match n.kind {
                WorkflowNodeKind::ByoModelDecision => n
                    .config
                    .get("byo_model_config_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string),
                WorkflowNodeKind::Skill => n
                    .config
                    .get("byo_model_id")
                    .or_else(|| n.config.get("byo_model_config_id"))
                    .or_else(|| n.config.get("model_id"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string),
                _ => None,
            })
            .collect();
        if needed_ids.is_empty() {
            return Ok(Vec::new());
        }
        let configs = self.load_byo_model_configs(ws_id)?;
        let secrets = self.effective_secrets();
        let mut specs = Vec::new();
        for cid in needed_ids {
            if specs
                .iter()
                .any(|s: &ByoModelRuntimeSpec| s.config_id == cid || s.model == cid)
            {
                continue;
            }
            let cfg = configs
                .iter()
                .find(|c| c.config_id == cid || c.model == cid)
                .ok_or_else(|| {
                wf_err(
                    ErrorCode::ValidationFailed,
                    format!("BYO model config `{cid}` 不存在，请先配置自定义模型端点"),
                    "通过 workflow.byo_model.upsert 添加 OpenAI/Anthropic 兼容端点。",
                )
            })?;
            let api_key = secrets
                .get(BYO_MODELS_SECRET_NS, ws_id, &cfg.config_id)
                .map_err(|e| wf_err(ErrorCode::VaultLocked, e.to_string(), "请先解锁 Vault。"))?
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    wf_err(
                        ErrorCode::ValidationFailed,
                        format!("BYO model `{cid}` 尚未在凭据库中配置 api_key"),
                        "请重新保存 BYO model 配置并填入有效 api_key。",
                    )
                })?;
            specs.push(ByoModelRuntimeSpec {
                config_id: cfg.config_id.clone(),
                provider_kind: cfg.provider_kind.clone(),
                base_url: cfg.base_url.clone(),
                model: cfg.model.clone(),
                api_key,
            });
        }
        Ok(specs)
    }

    pub(crate) async fn handle_workflow_command(
        &self,
        caller: &CallerContext,
        _project_dir: Option<&Path>,
        req: &CommandRequest,
    ) -> Result<Value, CommandError> {
        match req {
            CommandRequest::WorkflowList { workspace_id } => {
                let (_reg, ws_id) = self
                    .authorize_workflow_ws_any(
                        caller,
                        workspace_id.as_deref(),
                        &[FadeAction::WorkflowManage, FadeAction::WorkflowRun],
                        None,
                    )
                    .await?;
                let workflows = self.list_workflow_definitions(&ws_id)?;
                let mut enriched_workflows = Vec::with_capacity(workflows.len());
                for wf in &workflows {
                    let (rev_id, sha256, _rf) = self.resolve_workflow_revision_meta(&ws_id, wf)?;
                    let mut wf_val = serde_json::to_value(wf).map_err(|e| {
                        wf_err(ErrorCode::InternalError, format!("序列化工作流失败: {e}"), "")
                    })?;
                    if let Some(obj) = wf_val.as_object_mut() {
                        obj.insert("definition_sha256".to_string(), json!(sha256));
                        obj.insert("revision_id".to_string(), json!(rev_id));
                        obj.insert("published_revision_id".to_string(), json!(rev_id));
                    }
                    enriched_workflows.push(wf_val);
                }
                let runs_page = self
                    .index
                    .list_workflow_runs_paged_with_revision(&ws_id, None, 20, 0)
                    .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?;
                let runs_json: Vec<Value> = runs_page
                    .runs
                    .iter()
                    .map(|(rec, meta)| enrich_run_json(rec, meta))
                    .collect();
                Ok(json!({
                    "workflows": enriched_workflows,
                    "runs": runs_json,
                    "has_more": runs_page.has_more,
                    "next_offset": runs_page.next_offset,
                    "next_cursor": runs_page.next_offset.map(|n| n.to_string()),
                }))
            }

            CommandRequest::WorkflowGet {
                workflow_id,
                workspace_id,
            } => {
                let (_reg, ws_id) = self
                    .authorize_workflow_ws_any(
                        caller,
                        workspace_id.as_deref(),
                        &[FadeAction::WorkflowManage, FadeAction::WorkflowRun],
                        None,
                    )
                    .await?;
                let wf = self.load_workflow_definition(&ws_id, workflow_id)?;
                let (revision_id, definition_sha256, rev_file) =
                    self.resolve_workflow_revision_meta(&ws_id, &wf)?;
                let runs_page = self
                    .index
                    .list_workflow_runs_paged_with_revision(&ws_id, Some(&wf.workflow_id), 20, 0)
                    .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?;
                let runs_json: Vec<Value> = runs_page
                    .runs
                    .iter()
                    .map(|(rec, meta)| enrich_run_json(rec, meta))
                    .collect();
                Ok(json!({
                    "workflow": wf,
                    "definition_sha256": definition_sha256,
                    "revision_id": revision_id,
                    "published_revision_id": revision_id,
                    "revisions": revisions_summary_json(rev_file.as_ref()),
                    "runs": runs_json,
                    "has_more": runs_page.has_more,
                    "next_offset": runs_page.next_offset,
                    "next_cursor": runs_page.next_offset.map(|n| n.to_string()),
                }))
            }

            CommandRequest::WorkflowInspect {
                workflow_id,
                workspace_id,
            } => {
                let (_reg, ws_id) = self
                    .authorize_workflow_ws_any(
                        caller,
                        workspace_id.as_deref(),
                        &[FadeAction::WorkflowManage, FadeAction::WorkflowRun],
                        None,
                    )
                    .await?;
                let wf = self.load_workflow_definition(&ws_id, workflow_id)?;
                let (revision_id, definition_sha256, rev_file) =
                    self.resolve_workflow_revision_meta(&ws_id, &wf)?;
                let runs_page = self
                    .index
                    .list_workflow_runs_paged_with_revision(&ws_id, Some(&wf.workflow_id), 20, 0)
                    .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?;
                let runs_json: Vec<Value> = runs_page
                    .runs
                    .iter()
                    .map(|(rec, meta)| enrich_run_json(rec, meta))
                    .collect();
                let compatible_hosts = compatible_hosts_for_workflow(&wf);
                Ok(json!({
                    "workflow": wf,
                    "definition_sha256": definition_sha256,
                    "revision_id": revision_id,
                    "published_revision_id": revision_id,
                    "revisions": revisions_summary_json(rev_file.as_ref()),
                    "recent_runs": runs_json,
                    "runs": runs_json,
                    "has_more": runs_page.has_more,
                    "next_offset": runs_page.next_offset,
                    "next_cursor": runs_page.next_offset.map(|n| n.to_string()),
                    "node_count": wf.nodes.len(),
                    "edge_count": wf.edges.len(),
                    "compatible_hosts": compatible_hosts,
                }))
            }

            CommandRequest::WorkflowSave { definition } => {
                // Fail closed on unsupported future/zero schema_version BEFORE mutating or writing.
                if definition.schema_version == 0
                    || definition.schema_version > WORKFLOW_DEFINITION_SCHEMA_VERSION
                {
                    return Err(wf_err(
                        ErrorCode::ValidationFailed,
                        format!(
                            "不支持的工作流 schema_version={}（当前支持 1..={WORKFLOW_DEFINITION_SCHEMA_VERSION}）",
                            definition.schema_version
                        ),
                        "请升级客户端或使用受支持的 schema_version。",
                    ));
                }
                let (_reg, ws_id) = self
                    .authorize_workflow_ws_any(
                        caller,
                        Some(&definition.workspace_id),
                        &[FadeAction::WorkflowManage],
                        Some(definition.target_execution_host.as_str()),
                    )
                    .await?;
                let mut wf = definition.clone();
                if wf.workflow_id.trim().is_empty() {
                    wf.workflow_id = format!("wf_{}", &Uuid::new_v4().simple().to_string()[..12]);
                }
                validate_safe_id(&wf.workflow_id, "workflow_id")?;
                wf.workspace_id = ws_id.clone();
                if wf.target_execution_host.trim().is_empty() {
                    wf.target_execution_host = "local".to_string();
                }
                let now = Utc::now().to_rfc3339();
                if wf.created_at.trim().is_empty() {
                    wf.created_at = now.clone();
                }
                wf.updated_at = now;

                // Refuse overwriting an existing on-disk workflow from a newer schema version.
                let path = self.workflow_file_path(&ws_id, &wf.workflow_id)?;
                if path.is_file() {
                    let _ = self.load_workflow_definition(&ws_id, &wf.workflow_id)?;
                }

                // Validate DAG acyclicity and SSRF safety BEFORE writing to disk.
                validate_workflow_dag(&wf).map_err(engine_err_to_cmd)?;
                validate_workflow_urls(&wf).map_err(engine_err_to_cmd)?;

                // F05: Persist immutable revision snapshot BEFORE updating live definition file.
                let (snap, rev_file) = self.record_workflow_revision_on_save(&ws_id, &wf)?;

                atomic_write_json_with_options(&path, &wf, &atomic_opts_0600()).map_err(|e| {
                    wf_err(ErrorCode::InternalError, format!("写入工作流文件失败: {e}"), "")
                })?;
                Ok(json!({
                    "workflow": wf,
                    "definition_sha256": snap.definition_sha256,
                    "revision_id": snap.revision_id,
                    "published_revision_id": snap.revision_id,
                    "revision_number": snap.revision_number,
                    "revisions_count": rev_file.revisions.len(),
                }))
            }

            CommandRequest::WorkflowDelete {
                workflow_id,
                workspace_id,
            } => {
                let (_reg, ws_id) = self
                    .authorize_workflow_ws(caller, workspace_id.as_deref(), FadeAction::WorkflowManage)
                    .await?;
                let path = self.workflow_file_path(&ws_id, workflow_id)?;
                if !path.is_file() {
                    return Err(wf_err(
                        ErrorCode::InvalidParams,
                        format!("工作流 `{workflow_id}` 不存在"),
                        "",
                    ));
                }
                fs::remove_file(&path).map_err(|e| {
                    wf_err(ErrorCode::InternalError, format!("删除工作流失败: {e}"), "")
                })?;
                Ok(json!({
                    "deleted": true,
                    "workflow_id": workflow_id,
                    "workspace_id": ws_id,
                }))
            }

            CommandRequest::WorkflowTrigger {
                workflow_id,
                workspace_id,
                inputs,
                trigger_kind,
            } => {
                // F05: Require ONLY `FadeAction::WorkflowRun` (NOT `WorkflowManage`), load saved/published
                // definition directly from disk without requiring any save step.
                let (_reg, ws_id) = self
                    .authorize_workflow_ws(caller, workspace_id.as_deref(), FadeAction::WorkflowRun)
                    .await?;
                let saved_wf = self.load_workflow_definition(&ws_id, workflow_id)?;
                let (wf, revision_id, definition_sha256) = if let Some(requested_rev) = inputs
                    .get("__revision_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let snap = self
                        .lookup_workflow_revision_snapshot(&ws_id, &saved_wf.workflow_id, requested_rev)
                        .ok_or_else(|| {
                            wf_err(
                                ErrorCode::InvalidParams,
                                format!(
                                    "工作流 `{}` 的修订 `{requested_rev}` 不存在",
                                    saved_wf.workflow_id
                                ),
                                "请通过 workflow.get 查询可用历史修订。",
                            )
                        })?;
                    (snap.definition, snap.revision_id, snap.definition_sha256)
                } else {
                    let (rev_id, sha, _rf) =
                        self.resolve_workflow_revision_meta(&ws_id, &saved_wf)?;
                    (saved_wf, rev_id, sha)
                };

                // Enforce target_execution_host `granted_host_ids` for non-local execution in Org workspaces.
                let (_reg2, _) = self
                    .authorize_workflow_ws_any(
                        caller,
                        Some(&ws_id),
                        &[FadeAction::WorkflowRun],
                        Some(wf.target_execution_host.as_str()),
                    )
                    .await?;

                validate_workflow_dag(&wf).map_err(engine_err_to_cmd)?;
                validate_workflow_urls(&wf).map_err(engine_err_to_cmd)?;
                validate_host_placement(&wf).map_err(engine_err_to_cmd)?;

                let effective_trigger = trigger_kind
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("manual")
                    .to_string();

                let run_id = format!("wfrun_{}", Uuid::new_v4().simple());
                let now = Utc::now();
                let now_rfc = now.to_rfc3339();

                // F07: Multi-workspace + trigger scoped cron lease dedup.
                if effective_trigger == "cron" {
                    let slot = inputs
                        .get("scheduled_slot_rfc3339")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .unwrap_or_else(|| now.format("%Y-%m-%dT%H:%M:00Z").to_string());
                    let trigger_id = inputs
                        .get("trigger_id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .or_else(|| {
                            wf.triggers
                                .iter()
                                .find(|t| t.kind == WorkflowNodeKind::TriggerCron && t.enabled)
                                .or_else(|| {
                                    wf.triggers
                                        .iter()
                                        .find(|t| t.kind == WorkflowNodeKind::TriggerCron)
                                })
                                .map(|t| t.trigger_id.clone())
                                .filter(|s| !s.trim().is_empty())
                        })
                        .unwrap_or_else(|| "default_cron".to_string());
                    let claimed = self
                        .index
                        .claim_workflow_cron_lease_scoped(
                            &ws_id,
                            &wf.workflow_id,
                            &trigger_id,
                            &slot,
                            &run_id,
                            &now_rfc,
                        )
                        .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?;
                    if !claimed {
                        return Err(wf_err(
                            ErrorCode::LeaseConflict,
                            format!(
                                "cron 时间槽 `{slot}`（workspace=`{ws_id}`, trigger=`{trigger_id}`）已被其他调度实例认领"
                            ),
                            "避免同一工作空间和触发器在同一 cron 槽位重复触发。",
                        ));
                    }
                }

                let byo_specs = self.collect_byo_specs_for_workflow(&ws_id, &wf)?;
                let async_requested = inputs
                    .get("__async")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let exec_inputs = strip_internal_trigger_flags(inputs);
                let rev_meta = WorkflowRunRevisionMeta {
                    definition_sha256: Some(definition_sha256.clone()),
                    revision_id: Some(revision_id.clone()),
                };

                // F06: Persist accepted initial run record with locked definition_sha256 & revision_id
                // BEFORE starting any node execution.
                let initial_rec = WorkflowRunRecord {
                    run_id: run_id.clone(),
                    workflow_id: wf.workflow_id.clone(),
                    workspace_id: ws_id.clone(),
                    trigger_kind: effective_trigger.clone(),
                    target_execution_host: wf.target_execution_host.clone(),
                    status: if async_requested {
                        "queued".to_string()
                    } else {
                        "running".to_string()
                    },
                    node_logs: Vec::new(),
                    final_output: None,
                    error_code: None,
                    error_message: None,
                    started_at: now_rfc,
                    finished_at: None,
                };
                self.index
                    .insert_workflow_run_with_revision(
                        &initial_rec,
                        Some(&definition_sha256),
                        Some(&revision_id),
                    )
                    .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?;

                let host = wf.target_execution_host.trim().to_string();
                if host.is_empty() || host == "local" {
                    let (cancel_tx, cancel_rx) = watch::channel(false);
                    let (done_tx, done_rx) = watch::channel(false);
                    if let Ok(mut map) = active_workflow_runs().lock() {
                        map.insert(
                            run_id.clone(),
                            ActiveLocalWorkflowRun { cancel_tx, done_rx },
                        );
                    }

                    if async_requested {
                        let bus_bg = self.clone();
                        let caller_bg = caller.clone();
                        let ws_bg = ws_id.clone();
                        let wf_bg = wf.clone();
                        let run_id_bg = run_id.clone();
                        let trigger_bg = effective_trigger.clone();
                        let initial_bg = initial_rec.clone();
                        tokio::spawn(async move {
                            let mut running_rec = initial_bg.clone();
                            running_rec.status = "running".to_string();
                            let _ = bus_bg
                                .index
                                .update_workflow_run_if_not_terminal(&running_rec);

                            let executor = BusWorkflowNodeExecutor {
                                bus: &bus_bg,
                                caller: &caller_bg,
                                ws_id: &ws_bg,
                            };
                            let res = execute_workflow(
                                &wf_bg,
                                Some(run_id_bg.clone()),
                                exec_inputs,
                                &trigger_bg,
                                &executor,
                                &byo_specs,
                                Some(cancel_rx),
                            )
                            .await;
                            let final_rec = match res {
                                Ok(mut rec) => {
                                    rec.workspace_id = ws_bg.clone();
                                    rec
                                }
                                Err(err) => WorkflowRunRecord {
                                    status: "failed".to_string(),
                                    error_code: Some(format!("{:?}", err.error_code())),
                                    error_message: Some(err.to_string()),
                                    finished_at: Some(Utc::now().to_rfc3339()),
                                    ..running_rec
                                },
                            };
                            let _ = bus_bg.index.update_workflow_run_if_not_terminal(&final_rec);
                            if let Ok(mut map) = active_workflow_runs().lock() {
                                map.remove(&run_id_bg);
                            }
                            let _ = done_tx.send(true);
                        });

                        let mut extra = serde_json::Map::new();
                        extra.insert("accepted".to_string(), json!(true));
                        extra.insert("async".to_string(), json!(true));
                        return Ok(workflow_run_response_json(&initial_rec, &rev_meta, Some(extra)));
                    }

                    let executor = BusWorkflowNodeExecutor {
                        bus: self,
                        caller,
                        ws_id: &ws_id,
                    };
                    let res = execute_workflow(
                        &wf,
                        Some(run_id.clone()),
                        exec_inputs,
                        &effective_trigger,
                        &executor,
                        &byo_specs,
                        Some(cancel_rx),
                    )
                    .await;
                    let final_rec = match res {
                        Ok(mut rec) => {
                            rec.workspace_id = ws_id.clone();
                            rec
                        }
                        Err(err) => WorkflowRunRecord {
                            status: "failed".to_string(),
                            error_code: Some(format!("{:?}", err.error_code())),
                            error_message: Some(err.to_string()),
                            finished_at: Some(Utc::now().to_rfc3339()),
                            ..initial_rec.clone()
                        },
                    };
                    let update_res = self.index.update_workflow_run(&final_rec);
                    if let Ok(mut map) = active_workflow_runs().lock() {
                        map.remove(&run_id);
                    }
                    let _ = done_tx.send(true);
                    update_res.map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?;
                    return Ok(workflow_run_response_json(&final_rec, &rev_meta, None));
                }

                // Remote runner dispatch (supports both `?async_mode=true` async acceptance & default sync).
                match self
                    .dispatch_run_to_remote_runner(
                        &ws_id,
                        &host,
                        &wf,
                        &exec_inputs,
                        &effective_trigger,
                        &byo_specs,
                        &run_id,
                        Some(&definition_sha256),
                        Some(&revision_id),
                        async_requested,
                    )
                    .await
                {
                    Ok((mut remote_rec, persistence_warning)) => {
                        remote_rec.workspace_id = ws_id.clone();
                        remote_rec.target_execution_host = host.clone();
                        if async_requested {
                            let _ = self.index.update_workflow_run_if_not_terminal(&remote_rec);
                            if !is_terminal_workflow_status(&remote_rec.status) {
                                let bus_bg = self.clone();
                                let ws_bg = ws_id.clone();
                                let host_bg = host.clone();
                                let run_id_bg = run_id.clone();
                                tokio::spawn(async move {
                                    bus_bg
                                        .poll_remote_workflow_run_until_terminal(
                                            &ws_bg,
                                            &host_bg,
                                            &run_id_bg,
                                        )
                                        .await;
                                });
                            }
                            let mut extra = serde_json::Map::new();
                            extra.insert("accepted".to_string(), json!(true));
                            extra.insert("async".to_string(), json!(true));
                            if let Some(w) = persistence_warning {
                                extra.insert("persistence_warning".to_string(), json!(w));
                            }
                            Ok(workflow_run_response_json(&remote_rec, &rev_meta, Some(extra)))
                        } else {
                            self.index
                                .update_workflow_run(&remote_rec)
                                .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?;
                            let extra = persistence_warning.map(|w| {
                                let mut m = serde_json::Map::new();
                                m.insert("persistence_warning".to_string(), json!(w));
                                m
                            });
                            Ok(workflow_run_response_json(&remote_rec, &rev_meta, extra))
                        }
                    }
                    Err(cmd_err) => {
                        let failed = WorkflowRunRecord {
                            status: "failed".to_string(),
                            error_code: Some(format!("{:?}", cmd_err.code)),
                            error_message: Some(cmd_err.message.clone()),
                            finished_at: Some(Utc::now().to_rfc3339()),
                            ..initial_rec
                        };
                        let _ = self.index.update_workflow_run(&failed);
                        Err(cmd_err)
                    }
                }
            }

            CommandRequest::WorkflowRunStatus {
                run_id,
                workspace_id,
            } => {
                let (_reg, ws_id) = self
                    .authorize_workflow_ws_any(
                        caller,
                        workspace_id.as_deref(),
                        &[FadeAction::WorkflowManage, FadeAction::WorkflowRun],
                        None,
                    )
                    .await?;
                let (mut rec, rev_meta) = self
                    .index
                    .get_workflow_run_with_revision(run_id)
                    .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?
                    .filter(|(r, _)| r.workspace_id == ws_id)
                    .ok_or_else(|| {
                        wf_err(
                            ErrorCode::InvalidParams,
                            format!("运行记录 `{run_id}` 在当前工作空间中不存在"),
                            "",
                        )
                    })?;

                let mut extra = serde_json::Map::new();
                // F06: Best-effort reconcile non-terminal remote run status against the remote runner.
                let host = rec.target_execution_host.trim().to_string();
                if !is_terminal_workflow_status(&rec.status) && !host.is_empty() && host != "local"
                    && let Ok((mut remote_rec, warning)) =
                        self.fetch_remote_run_status(&ws_id, &host, run_id).await
                {
                    remote_rec.workspace_id = ws_id.clone();
                    remote_rec.target_execution_host = host;
                    if let Some(w) = warning {
                        extra.insert("persistence_warning".to_string(), json!(w));
                    }
                    let should_reconcile = is_terminal_workflow_status(&remote_rec.status)
                        || rec.status != "cancel_pending_reconcile";
                    if should_reconcile {
                        let _ = self.index.update_workflow_run_if_not_terminal(&remote_rec);
                        if let Ok(Some((latest, _))) =
                            self.index.get_workflow_run_with_revision(run_id)
                        {
                            rec = latest;
                        }
                    }
                }

                if let Some(ref rev_id) = rev_meta.revision_id
                    && let Some(snap) =
                        self.lookup_workflow_revision_snapshot(&ws_id, &rec.workflow_id, rev_id)
                {
                    extra.insert(
                        "locked_revision".to_string(),
                        json!({
                            "revision_number": snap.revision_number,
                            "revision_id": snap.revision_id,
                            "definition_sha256": snap.definition_sha256,
                            "created_at": snap.created_at,
                            "definition": snap.definition,
                        }),
                    );
                }

                Ok(workflow_run_response_json(
                    &rec,
                    &rev_meta,
                    if extra.is_empty() { None } else { Some(extra) },
                ))
            }

            CommandRequest::WorkflowRunCancel {
                run_id,
                workspace_id,
            } => {
                let (_reg, ws_id) = self
                    .authorize_workflow_ws(caller, workspace_id.as_deref(), FadeAction::WorkflowRun)
                    .await?;
                let (mut rec, rev_meta) = self
                    .index
                    .get_workflow_run_with_revision(run_id)
                    .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?
                    .filter(|(r, _)| r.workspace_id == ws_id)
                    .ok_or_else(|| {
                        wf_err(
                            ErrorCode::InvalidParams,
                            format!("运行记录 `{run_id}` 在当前工作空间中不存在"),
                            "",
                        )
                    })?;

                // F06: Already-terminal runs (`succeeded` / `failed` / `cancelled`) MUST NEVER be overwritten!
                if is_terminal_workflow_status(&rec.status) {
                    let mut extra = serde_json::Map::new();
                    extra.insert("ok".to_string(), json!(true));
                    extra.insert("cancelled".to_string(), json!(rec.status == "cancelled"));
                    extra.insert("already_terminal".to_string(), json!(true));
                    extra.insert("cancel_state".to_string(), json!(rec.status));
                    return Ok(workflow_run_response_json(&rec, &rev_meta, Some(extra)));
                }

                let host = rec.target_execution_host.trim().to_string();
                if host.is_empty() || host == "local" {
                    let active_opt = active_workflow_runs()
                        .lock()
                        .ok()
                        .and_then(|map| map.get(run_id).cloned());
                    if let Some(mut handle) = active_opt {
                        let _ = handle.cancel_tx.send(true);
                        if rec.status != "cancelling" {
                            let mut cancelling_rec = rec.clone();
                            cancelling_rec.status = "cancelling".to_string();
                            let _ = self
                                .index
                                .update_workflow_run_if_not_terminal(&cancelling_rec);
                        }
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            handle.done_rx.wait_for(|done| *done),
                        )
                        .await;
                        let latest = self
                            .index
                            .get_workflow_run(run_id)
                            .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?
                            .unwrap_or(rec);
                        let mut extra = serde_json::Map::new();
                        extra.insert("ok".to_string(), json!(true));
                        if latest.status == "cancelled" {
                            extra.insert("cancelled".to_string(), json!(true));
                            extra.insert("already_terminal".to_string(), json!(false));
                            extra.insert("cancel_state".to_string(), json!("cancelled"));
                        } else if is_terminal_workflow_status(&latest.status) {
                            extra.insert("cancelled".to_string(), json!(false));
                            extra.insert("already_terminal".to_string(), json!(true));
                            extra.insert("cancel_state".to_string(), json!(latest.status));
                        } else {
                            let mut winding = latest.clone();
                            if winding.status != "cancelling" {
                                winding.status = "cancelling".to_string();
                                let _ = self.index.update_workflow_run_if_not_terminal(&winding);
                            }
                            let final_latest = self
                                .index
                                .get_workflow_run(run_id)
                                .ok()
                                .flatten()
                                .unwrap_or(winding);
                            if is_terminal_workflow_status(&final_latest.status) {
                                extra.insert(
                                    "cancelled".to_string(),
                                    json!(final_latest.status == "cancelled"),
                                );
                                extra.insert(
                                    "already_terminal".to_string(),
                                    json!(final_latest.status != "cancelled"),
                                );
                                extra.insert(
                                    "cancel_state".to_string(),
                                    json!(final_latest.status),
                                );
                                return Ok(workflow_run_response_json(
                                    &final_latest,
                                    &rev_meta,
                                    Some(extra),
                                ));
                            }
                            extra.insert("cancelled".to_string(), json!(false));
                            extra.insert("already_terminal".to_string(), json!(false));
                            extra.insert("cancel_state".to_string(), json!("cancelling"));
                            extra.insert(
                                "message".to_string(),
                                json!("本地执行仍在收尾，取消待确认"),
                            );
                            return Ok(workflow_run_response_json(
                                &final_latest,
                                &rev_meta,
                                Some(extra),
                            ));
                        }
                        return Ok(workflow_run_response_json(&latest, &rev_meta, Some(extra)));
                    }

                    // Local non-terminal run without an active in-process handle.
                    let latest_now = self
                        .index
                        .get_workflow_run(run_id)
                        .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?
                        .unwrap_or(rec);
                    if is_terminal_workflow_status(&latest_now.status) {
                        let mut extra = serde_json::Map::new();
                        extra.insert("ok".to_string(), json!(true));
                        extra.insert(
                            "cancelled".to_string(),
                            json!(latest_now.status == "cancelled"),
                        );
                        extra.insert("already_terminal".to_string(), json!(true));
                        extra.insert("cancel_state".to_string(), json!(latest_now.status));
                        return Ok(workflow_run_response_json(&latest_now, &rev_meta, Some(extra)));
                    }
                    let mut updated = latest_now;
                    let mut extra = serde_json::Map::new();
                    extra.insert("ok".to_string(), json!(true));
                    if updated.status == "queued" {
                        updated.status = "cancelled".to_string();
                        updated.error_code = Some("ExecutionFailed".to_string());
                        updated.error_message = Some("cancelled before execution started".to_string());
                        updated.finished_at = Some(Utc::now().to_rfc3339());
                        let _ = self.index.update_workflow_run_if_not_terminal(&updated);
                        let persisted = self
                            .index
                            .get_workflow_run(run_id)
                            .ok()
                            .flatten()
                            .unwrap_or(updated);
                        extra.insert(
                            "cancelled".to_string(),
                            json!(persisted.status == "cancelled"),
                        );
                        extra.insert(
                            "already_terminal".to_string(),
                            json!(persisted.status != "cancelled"),
                        );
                        extra.insert("cancel_state".to_string(), json!(persisted.status));
                        return Ok(workflow_run_response_json(&persisted, &rev_meta, Some(extra)));
                    }

                    updated.status = "cancel_pending_reconcile".to_string();
                    let _ = self.index.update_workflow_run_if_not_terminal(&updated);
                    let persisted = self
                        .index
                        .get_workflow_run(run_id)
                        .ok()
                        .flatten()
                        .unwrap_or(updated);
                    extra.insert("cancelled".to_string(), json!(false));
                    extra.insert(
                        "already_terminal".to_string(),
                        json!(is_terminal_workflow_status(&persisted.status)),
                    );
                    extra.insert("cancel_state".to_string(), json!(persisted.status));
                    extra.insert(
                        "message".to_string(),
                        json!("未找到活跃本地执行句柄，取消待对账"),
                    );
                    return Ok(workflow_run_response_json(&persisted, &rev_meta, Some(extra)));
                }

                // F06 Remote runner cancel: send authenticated POST /v1/runs/{run_id}/cancel and inspect response!
                let remote_cancel_outcome = self
                    .send_remote_cancel_request(&ws_id, &host, run_id)
                    .await;
                match remote_cancel_outcome {
                    RemoteCancelOutcome::ConfirmedCancelled(mut remote_rec) => {
                        remote_rec.workspace_id = ws_id.clone();
                        remote_rec.target_execution_host = host;
                        let _ = self.index.update_workflow_run_if_not_terminal(&remote_rec);
                        let persisted = self
                            .index
                            .get_workflow_run(run_id)
                            .ok()
                            .flatten()
                            .unwrap_or(remote_rec);
                        let mut extra = serde_json::Map::new();
                        extra.insert("ok".to_string(), json!(true));
                        extra.insert(
                            "cancelled".to_string(),
                            json!(persisted.status == "cancelled"),
                        );
                        extra.insert(
                            "already_terminal".to_string(),
                            json!(persisted.status != "cancelled"),
                        );
                        extra.insert("cancel_state".to_string(), json!(persisted.status));
                        Ok(workflow_run_response_json(&persisted, &rev_meta, Some(extra)))
                    }
                    RemoteCancelOutcome::AlreadyTerminal(mut remote_rec) => {
                        remote_rec.workspace_id = ws_id.clone();
                        remote_rec.target_execution_host = host;
                        let _ = self.index.update_workflow_run_if_not_terminal(&remote_rec);
                        let persisted = self
                            .index
                            .get_workflow_run(run_id)
                            .ok()
                            .flatten()
                            .unwrap_or(remote_rec);
                        let mut extra = serde_json::Map::new();
                        extra.insert("ok".to_string(), json!(true));
                        extra.insert(
                            "cancelled".to_string(),
                            json!(persisted.status == "cancelled"),
                        );
                        extra.insert("already_terminal".to_string(), json!(true));
                        extra.insert("cancel_state".to_string(), json!(persisted.status));
                        Ok(workflow_run_response_json(&persisted, &rev_meta, Some(extra)))
                    }
                    RemoteCancelOutcome::Cancelling(mut remote_rec) => {
                        remote_rec.workspace_id = ws_id.clone();
                        remote_rec.target_execution_host = host;
                        remote_rec.status = "cancelling".to_string();
                        let _ = self.index.update_workflow_run_if_not_terminal(&remote_rec);
                        let persisted = self
                            .index
                            .get_workflow_run(run_id)
                            .ok()
                            .flatten()
                            .unwrap_or(remote_rec);
                        let mut extra = serde_json::Map::new();
                        extra.insert("ok".to_string(), json!(true));
                        extra.insert("cancelled".to_string(), json!(false));
                        extra.insert(
                            "already_terminal".to_string(),
                            json!(is_terminal_workflow_status(&persisted.status)),
                        );
                        extra.insert("cancel_state".to_string(), json!(persisted.status));
                        extra.insert(
                            "message".to_string(),
                            json!("远端执行器正在停止中，取消待确认"),
                        );
                        Ok(workflow_run_response_json(&persisted, &rev_meta, Some(extra)))
                    }
                    RemoteCancelOutcome::UnreachablePendingReconcile(detail) => {
                        rec.status = "cancel_pending_reconcile".to_string();
                        rec.error_message = Some(detail);
                        let _ = self.index.update_workflow_run_if_not_terminal(&rec);
                        let persisted = self
                            .index
                            .get_workflow_run(run_id)
                            .ok()
                            .flatten()
                            .unwrap_or(rec);
                        let mut extra = serde_json::Map::new();
                        extra.insert("ok".to_string(), json!(true));
                        extra.insert(
                            "cancelled".to_string(),
                            json!(persisted.status == "cancelled"),
                        );
                        extra.insert(
                            "already_terminal".to_string(),
                            json!(is_terminal_workflow_status(&persisted.status)),
                        );
                        extra.insert("cancel_state".to_string(), json!(persisted.status));
                        extra.insert(
                            "message".to_string(),
                            json!("远端执行器暂不可达，取消待对账"),
                        );
                        Ok(workflow_run_response_json(&persisted, &rev_meta, Some(extra)))
                    }
                }
            }

            CommandRequest::WorkflowRunnerDeploy { req } => {
                let (_reg, ws_id) = self
                    .authorize_workflow_ws_any(
                        caller,
                        Some(&req.workspace_id),
                        &[FadeAction::WorkflowManage],
                        Some(req.target_host_id.as_str()),
                    )
                    .await?;
                let res = Box::pin(self.deploy_workflow_runner(&ws_id, req)).await?;
                serde_json::to_value(res).map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))
            }

            CommandRequest::ByoModelConfigList { workspace_id } => {
                let (_reg, ws_id) = self
                    .authorize_workflow_ws(caller, workspace_id.as_deref(), FadeAction::WorkflowManage)
                    .await?;
                let configs = self.load_byo_model_configs(&ws_id)?;
                Ok(json!({ "configs": configs }))
            }

            CommandRequest::ByoModelConfigUpsert { req } => {
                self.upsert_byo_model_config(caller, req).await
            }

            _ => Err(wf_err(
                ErrorCode::InvalidParams,
                "unsupported workflow command",
                "",
            )),
        }
    }

    async fn upsert_byo_model_config(
        &self,
        caller: &CallerContext,
        req: &ByoModelConfigUpsertReq,
    ) -> Result<Value, CommandError> {
        let (_reg, ws_id) = self
            .authorize_workflow_ws(caller, req.workspace_id.as_deref(), FadeAction::WorkflowManage)
            .await?;
        let name = req.name.trim();
        if name.is_empty() {
            return Err(wf_err(ErrorCode::ValidationFailed, "BYO model name 不能为空", ""));
        }
        let provider_kind = req.provider_kind.trim().to_ascii_lowercase();
        if !matches!(provider_kind.as_str(), "openai" | "anthropic") {
            return Err(wf_err(
                ErrorCode::ValidationFailed,
                format!("不支持的 BYO provider_kind `{provider_kind}`（仅支持 openai 或 anthropic）"),
                "",
            ));
        }
        let model = req.model.trim();
        if model.is_empty() {
            return Err(wf_err(ErrorCode::ValidationFailed, "BYO model 名称不能为空", ""));
        }
        // SSRF check on user-configured endpoint (allows explicit local/LAN CPA endpoints, blocks 169.254/metadata)
        validate_outbound_url(&req.base_url, UrlPolicy::ExplicitLocalOrLanAllowed)
            .map_err(engine_err_to_cmd)?;

        let config_id = match req
            .config_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(id) => validate_safe_id(id, "config_id")?,
            None => format!("byo_{}", &Uuid::new_v4().simple().to_string()[..12]),
        };

        let secrets = self.effective_secrets();
        if let Some(api_key) = req
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            secrets
                .set(BYO_MODELS_SECRET_NS, &ws_id, &config_id, api_key)
                .map_err(|e| wf_err(ErrorCode::VaultLocked, e.to_string(), "请先解锁凭据库。"))?;
        }
        let api_key_configured = secrets
            .get(BYO_MODELS_SECRET_NS, &ws_id, &config_id)
            .ok()
            .flatten()
            .is_some_and(|v| !v.trim().is_empty());

        let cfg = ByoModelProviderConfig {
            config_id: config_id.clone(),
            name: name.to_string(),
            provider_kind,
            base_url: req.base_url.trim().trim_end_matches('/').to_string(),
            model: model.to_string(),
            api_key_configured,
            credential_ref: Some(format!("vault://{BYO_MODELS_SECRET_NS}/{ws_id}/{config_id}")),
        };

        let mut list = self.load_byo_model_configs(&ws_id)?;
        list.retain(|item| item.config_id != config_id);
        list.push(cfg.clone());

        let path = self.byo_models_file_path(&ws_id)?;
        atomic_write_json_with_options(&path, &list, &atomic_opts_0600()).map_err(|e| {
            wf_err(ErrorCode::InternalError, format!("写入 BYO Model 配置失败: {e}"), "")
        })?;
        Ok(json!({ "config": cfg }))
    }

    async fn ensure_ssh_runner_tunnel(
        &self,
        ws_id: &str,
        target_host: &str,
        remote_port: u16,
    ) -> Result<String, CommandError> {
        let key = format!("{ws_id}::{target_host}");
        if let Ok(map) = active_runner_tunnels().lock()
            && let Some(existing) = map.get(&key)
            && !existing.task.is_finished()
            && std::net::TcpStream::connect_timeout(
                &existing.local_addr,
                Duration::from_millis(200),
            )
            .is_ok()
        {
            return Ok(existing.local_endpoint.clone());
        }

        let servers_file = self.v2_store_dir_for_ws(ws_id)?.join("servers.json");
        let (target, auth) = self.resolve_workflow_remote_target(&servers_file, target_host)?;
        let (local_endpoint, local_addr, task) =
            open_ssh_local_forward(&target, &auth, remote_port).await?;
        if let Ok(mut map) = active_runner_tunnels().lock() {
            map.insert(
                key,
                ActiveSshRunnerTunnel {
                    local_endpoint: local_endpoint.clone(),
                    local_addr,
                    task,
                },
            );
        }
        Ok(local_endpoint)
    }

    async fn resolve_runner_connection(
        &self,
        ws_id: &str,
        target_host: &str,
    ) -> Result<(String, Option<String>), CommandError> {
        if target_host.starts_with("http://") || target_host.starts_with("https://") {
            validate_outbound_url(target_host, UrlPolicy::ExplicitLocalOrLanAllowed)
                .map_err(engine_err_to_cmd)?;
            let tok = self
                .effective_secrets()
                .get(WORKFLOW_RUNNERS_SECRET_NS, ws_id, target_host)
                .ok()
                .flatten();
            return Ok((target_host.to_string(), tok));
        }
        let entries = self.load_runner_entries(ws_id)?;
        let entry = entries
            .into_iter()
            .find(|e| e.target_host == target_host || e.container_id == target_host)
            .ok_or_else(|| {
                wf_err(
                    ErrorCode::EnvUnavailable,
                    format!("未找到远程 workflow-runner `{target_host}` 部署记录"),
                    "请先执行 workflow.runner.deploy 部署远程执行器容器。",
                )
            })?;
        let endpoint = if let (Some(ssh_host), Some(remote_port)) =
            (entry.ssh_target_host.as_deref(), entry.remote_port)
        {
            self.ensure_ssh_runner_tunnel(ws_id, ssh_host, remote_port)
                .await?
        } else {
            validate_outbound_url(&entry.endpoint, UrlPolicy::ExplicitLocalOrLanAllowed)
                .map_err(engine_err_to_cmd)?;
            entry.endpoint
        };
        let tok = self
            .effective_secrets()
            .get(WORKFLOW_RUNNERS_SECRET_NS, ws_id, &entry.target_host)
            .ok()
            .flatten();
        Ok((endpoint, tok))
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_run_to_remote_runner(
        &self,
        ws_id: &str,
        target_host: &str,
        wf: &WorkflowDefinition,
        inputs: &Value,
        trigger_kind: &str,
        byo_specs: &[ByoModelRuntimeSpec],
        run_id: &str,
        definition_sha256: Option<&str>,
        revision_id: Option<&str>,
        async_mode: bool,
    ) -> Result<(WorkflowRunRecord, Option<String>), CommandError> {
        let (endpoint, token_opt) = self.resolve_runner_connection(ws_id, target_host).await?;
        let tok = token_opt.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
            wf_err(
                ErrorCode::AuthScopeViolation,
                format!("远程 workflow-runner `{target_host}` 缺少鉴权令牌"),
                "请重新部署并配置 auth_token。",
            )
        })?;
        let url_raw = if async_mode {
            format!("{}/v1/runs/execute?async_mode=true", endpoint.trim_end_matches('/'))
        } else {
            format!("{}/v1/runs/execute", endpoint.trim_end_matches('/'))
        };
        let url = validate_outbound_url(&url_raw, UrlPolicy::ExplicitLocalOrLanAllowed)
            .map_err(engine_err_to_cmd)?;
        let client = build_ssrf_safe_http_client(300).map_err(engine_err_to_cmd)?;

        // C-04.3: Resolve active workspace org bearer token + enrich AppDataConnection / Skill nodes
        // for remote runner execution without persisting secrets!
        let reg_opt = self.load_fade_registry().ok();
        let ws_opt = reg_opt
            .as_ref()
            .and_then(|r| r.workspaces.iter().find(|w| w.workspace_id == ws_id).cloned());
        let org_auth_bearer: Option<String> = if ws_opt
            .as_ref()
            .is_some_and(|w| w.workspace_type == FadeWorkspaceType::Organization)
        {
            reg_opt
                .as_ref()
                .and_then(|r| r.org_tokens.get(ws_id).cloned())
                .or_else(|| {
                    self.effective_secrets()
                        .get_membership_secret(ws_id, "org_bearer_token")
                        .ok()
                        .flatten()
                })
                .filter(|s| !s.trim().is_empty())
        } else {
            None
        };

        let part_opt = self.load_workspace_partition(ws_id).ok();
        let mut enriched_wf = wf.clone();
        let mut runtime_data_connections: Vec<RuntimeDataConnectionSpec> = Vec::new();

        for node in &mut enriched_wf.nodes {
            match node.kind {
                WorkflowNodeKind::AppDataConnection => {
                    let conn_id_opt = node
                        .config
                        .get("connection_id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    if let (Some(conn_id), Some(part)) = (conn_id_opt, part_opt.as_ref())
                        && let Some(app) = part.applications.iter().find(|a| {
                            a.app_id == conn_id
                                || a.data_connection_spec
                                    .as_ref()
                                    .and_then(|s| s.org_connection_id.as_deref())
                                    == Some(conn_id.as_str())
                        })
                        && let Some(ref spec) = app.data_connection_spec
                    {
                        if spec.source_scope == "org_gateway" || spec.org_connection_id.is_some() {
                            if let Some(obj) = node.config.as_object_mut() {
                                if let Some(ref org_cid) = spec.org_connection_id
                                    && !org_cid.trim().is_empty()
                                {
                                    obj.insert("org_connection_id".to_string(), json!(org_cid));
                                }
                                if !obj.contains_key("org_server_url")
                                    && let Some(org_url) = ws_opt
                                        .as_ref()
                                        .and_then(|w| w.org_server_url.as_deref())
                                        .filter(|s| !s.trim().is_empty())
                                {
                                    obj.insert("org_server_url".to_string(), json!(org_url));
                                }
                            }
                        } else if spec.transport_kind == "official_remote_http"
                            && let Some(ref ep) = spec.endpoint_url
                            && !ep.trim().is_empty()
                        {
                            let secret_tok = spec
                                .credential_ref
                                .as_deref()
                                .and_then(|cref| {
                                    self.effective_secrets()
                                        .get("__data_connections__", ws_id, cref)
                                        .ok()
                                        .flatten()
                                })
                                .unwrap_or_default();
                            if !runtime_data_connections
                                .iter()
                                .any(|d| d.connection_id == conn_id)
                            {
                                runtime_data_connections.push(RuntimeDataConnectionSpec {
                                    connection_id: conn_id,
                                    platform_id: spec.platform_id.clone(),
                                    endpoint_url: ep.trim().to_string(),
                                    auth_mode: spec.auth_mode.clone(),
                                    secret_token: secret_tok,
                                    granted_scopes: spec.granted_scopes.clone(),
                                });
                            }
                        }
                    }
                }
                WorkflowNodeKind::Skill => {
                    if node.config.get("skill_markdown").is_none()
                        && let Some(sid) = node
                            .config
                            .get("skill_id")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                        && let Some((sk_name, sk_md)) =
                            self.lookup_installed_skill_markdown(ws_id, &sid)
                        && let Some(obj) = node.config.as_object_mut()
                    {
                        obj.insert("skill_name".to_string(), json!(sk_name));
                        obj.insert("skill_markdown".to_string(), json!(sk_md));
                    }
                }
                _ => {}
            }
        }

        let body = json!({
            "workflow": enriched_wf,
            "inputs": inputs,
            "trigger_kind": trigger_kind,
            "byo_models": byo_specs,
            "runtime_data_connections": runtime_data_connections,
            "org_auth_bearer": org_auth_bearer,
            "run_id": run_id,
            "definition_sha256": definition_sha256,
            "revision_id": revision_id,
        });
        let resp = client
            .post(url)
            .bearer_auth(&tok)
            .json(&body)
            .send()
            .await
            .map_err(|e| wf_err(ErrorCode::EnvUnavailable, format!("连接远程 runner 失败: {e}"), ""))?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let err_txt = resp.text().await.unwrap_or_default();
            let code = if status == 503 {
                ErrorCode::EnvUnavailable
            } else {
                ErrorCode::InternalError
            };
            return Err(wf_err(
                code,
                format!("远程 workflow-runner 返回 HTTP {status}: {err_txt}"),
                "",
            ));
        }
        let body_val: Value = resp.json().await.map_err(|e| {
            wf_err(
                ErrorCode::ValidationFailed,
                format!("解析远程 runner 执行结果失败: {e}"),
                "",
            )
        })?;
        let warning = body_val
            .get("persistence_warning")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let rec: WorkflowRunRecord = serde_json::from_value(body_val).map_err(|e| {
            wf_err(
                ErrorCode::ValidationFailed,
                format!("解析远程 runner WorkflowRunRecord 失败: {e}"),
                "",
            )
        })?;
        Ok((rec, warning))
    }

    async fn fetch_remote_run_status(
        &self,
        ws_id: &str,
        target_host: &str,
        run_id: &str,
    ) -> Result<(WorkflowRunRecord, Option<String>), CommandError> {
        let (endpoint, token_opt) = self.resolve_runner_connection(ws_id, target_host).await?;
        let url_raw = format!("{}/v1/runs/{run_id}", endpoint.trim_end_matches('/'));
        let url = validate_outbound_url(&url_raw, UrlPolicy::ExplicitLocalOrLanAllowed)
            .map_err(engine_err_to_cmd)?;
        let client = build_ssrf_safe_http_client(5).map_err(engine_err_to_cmd)?;
        let mut req = client.get(url);
        if let Some(tok) = token_opt.filter(|s| !s.trim().is_empty()) {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| wf_err(ErrorCode::EnvUnavailable, format!("查询远端 runner 状态失败: {e}"), ""))?;
        if !resp.status().is_success() {
            return Err(wf_err(
                ErrorCode::EnvUnavailable,
                format!("远端 runner 返回 HTTP {}", resp.status().as_u16()),
                "",
            ));
        }
        let val: Value = resp.json().await.map_err(|e| {
            wf_err(ErrorCode::ValidationFailed, format!("解析远端状态失败: {e}"), "")
        })?;
        let warning = val
            .get("persistence_warning")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let rec: WorkflowRunRecord = serde_json::from_value(val).map_err(|e| {
            wf_err(ErrorCode::ValidationFailed, format!("解析远端记录失败: {e}"), "")
        })?;
        Ok((rec, warning))
    }

    async fn poll_remote_workflow_run_until_terminal(
        &self,
        ws_id: &str,
        target_host: &str,
        run_id: &str,
    ) {
        let mut delay_ms = 150u64;
        for _ in 0..1200 {
            if let Ok(Some(local_rec)) = self.index.get_workflow_run(run_id)
                && is_terminal_workflow_status(&local_rec.status)
            {
                return;
            }
            match self.fetch_remote_run_status(ws_id, target_host, run_id).await {
                Ok((mut remote_rec, _warning)) => {
                    remote_rec.workspace_id = ws_id.to_string();
                    remote_rec.target_execution_host = target_host.to_string();
                    let local_status = self
                        .index
                        .get_workflow_run(run_id)
                        .ok()
                        .flatten()
                        .map(|r| r.status)
                        .unwrap_or_default();
                    if is_terminal_workflow_status(&remote_rec.status) {
                        let _ = self.index.update_workflow_run_if_not_terminal(&remote_rec);
                        return;
                    }
                    if local_status != "cancel_pending_reconcile" {
                        let _ = self.index.update_workflow_run_if_not_terminal(&remote_rec);
                    }
                    delay_ms = 150;
                }
                Err(_) => {
                    delay_ms = (delay_ms * 2).min(1500);
                }
            }
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
    }

    async fn send_remote_cancel_request(
        &self,
        ws_id: &str,
        target_host: &str,
        run_id: &str,
    ) -> RemoteCancelOutcome {
        let (endpoint, token_opt) = match self.resolve_runner_connection(ws_id, target_host).await {
            Ok(conn) => conn,
            Err(e) => return RemoteCancelOutcome::UnreachablePendingReconcile(e.message),
        };
        let url_raw = format!("{}/v1/runs/{run_id}/cancel", endpoint.trim_end_matches('/'));
        let url = match validate_outbound_url(&url_raw, UrlPolicy::ExplicitLocalOrLanAllowed) {
            Ok(u) => u,
            Err(e) => return RemoteCancelOutcome::UnreachablePendingReconcile(e.to_string()),
        };
        let client = match build_ssrf_safe_http_client(5) {
            Ok(c) => c,
            Err(e) => return RemoteCancelOutcome::UnreachablePendingReconcile(e.to_string()),
        };
        let mut req = client.post(url);
        if let Some(tok) = token_opt.filter(|s| !s.trim().is_empty()) {
            req = req.bearer_auth(tok);
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                return RemoteCancelOutcome::UnreachablePendingReconcile(format!(
                    "remote runner cancel request failed: {e}"
                ));
            }
        };
        let status = resp.status();
        if status.is_server_error() || !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return RemoteCancelOutcome::UnreachablePendingReconcile(format!(
                "remote runner cancel returned HTTP {}: {}",
                status.as_u16(),
                txt
            ));
        }
        let body_val: Value = match resp.json().await {
            Ok(v) => v,
            Err(e) => {
                return RemoteCancelOutcome::UnreachablePendingReconcile(format!(
                    "remote runner cancel returned unreadable JSON: {e}"
                ));
            }
        };
        let remote_status = body_val
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let rec_opt: Option<WorkflowRunRecord> = serde_json::from_value(body_val).ok();
        let Some(rec) = rec_opt else {
            return RemoteCancelOutcome::UnreachablePendingReconcile(format!(
                "remote runner cancel response missing valid WorkflowRunRecord (status='{remote_status}')"
            ));
        };
        match remote_status.as_str() {
            "cancelled" => RemoteCancelOutcome::ConfirmedCancelled(rec),
            "succeeded" | "failed" => RemoteCancelOutcome::AlreadyTerminal(rec),
            "cancelling" => RemoteCancelOutcome::Cancelling(rec),
            _ => RemoteCancelOutcome::UnreachablePendingReconcile(format!(
                "remote runner cancel returned non-confirmed status '{remote_status}'"
            )),
        }
    }

    fn resolve_workflow_remote_target(
        &self,
        servers_file: &Path,
        server_id: &str,
    ) -> Result<(StoredRemoteTarget, ResolvedTargetAuth), CommandError> {
        let clean_sid = server_id.trim();
        let targets_store = load_targets_store(&self.profile.data_dir)
            .map_err(crate::remote_err_to_cmd_err)?;
        let is_pinned_ssh = |t: &StoredRemoteTarget| {
            t.connection_kind == "ssh"
                && t.ssh_config.as_ref().is_some_and(|s| {
                    s.enabled
                        && s.host_key_sha256
                            .as_deref()
                            .is_some_and(|fp| !fp.trim().is_empty())
                })
                && !t.host.trim().is_empty()
        };
        let target = if let Some(direct) = targets_store
            .targets
            .iter()
            .find(|t| t.target_id == clean_sid && is_pinned_ssh(t))
        {
            direct.clone()
        } else {
            let servers: Vec<RemoteServerRecord> = if servers_file.is_file() {
                fs::read_to_string(servers_file)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let srv = servers
                .iter()
                .find(|s| s.server_id == clean_sid)
                .ok_or_else(|| {
                    wf_err(
                        ErrorCode::InvalidParams,
                        format!("指定的远程服务器 `{clean_sid}` 不存在或未完成 SSH 指纹钉扎"),
                        "请先在服务器/远程目标管理中登记并完成 SSH host key 钉扎。",
                    )
                })?;
            let linked_id = srv
                .credential_ref
                .as_deref()
                .and_then(|r| r.strip_prefix("keyring:"))
                .map(str::trim)
                .filter(|s| !s.is_empty());
            targets_store
                .targets
                .iter()
                .find(|t| {
                    is_pinned_ssh(t)
                        && (linked_id == Some(t.target_id.as_str())
                            || (t.host.trim() == srv.host.trim()
                                && t.ssh_config
                                    .as_ref()
                                    .map(|s| if s.port > 0 { s.port } else { t.port })
                                    .unwrap_or(t.port)
                                    == srv.port))
                })
                .cloned()
                .ok_or_else(|| {
                    wf_err(
                        ErrorCode::RemoteHostKeyMismatch,
                        format!("服务器 `{clean_sid}` 未完成 SSH 指纹钉扎或钥匙串凭据登记"),
                        "请先完成 SSH host key 指纹确认。",
                    )
                })?
        };
        let auth = load_target_auth(&self.effective_secrets(), &target.target_id)
            .map_err(crate::remote_err_to_cmd_err)?;
        Ok((target, auth))
    }

    async fn deploy_workflow_runner(
        &self,
        ws_id: &str,
        req: &WorkflowRunnerDeployReq,
    ) -> Result<WorkflowRunnerDeployResult, CommandError> {
        let target_host = req.target_host_id.trim();
        if target_host.is_empty() {
            return Err(wf_err(ErrorCode::InvalidParams, "target_host_id 不能为空", ""));
        }
        let port = req.host_port.unwrap_or(19100);
        let image = DEFAULT_RUNNER_IMAGE;

        let token = generate_random_hex_token()?;
        self.effective_secrets()
            .set(WORKFLOW_RUNNERS_SECRET_NS, ws_id, target_host, &token)
            .map_err(|e| wf_err(ErrorCode::VaultLocked, e.to_string(), ""))?;

        let raw_name = req
            .runner_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                format!(
                    "wpmmcc-wf-runner-{}",
                    ws_id
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                        .take(20)
                        .collect::<String>()
                )
            });
        let container_name = validate_safe_id(&raw_name, "runner_name")?;

        let (container_id, endpoint, ssh_target_host, remote_port) =
            if target_host == "local" || target_host == "localhost" {
                let docker_bin =
                    wpmmcc_env_providers::process_mgr::detect_binary_in_path("docker", &BTreeMap::new())
                        .or_else(|| {
                            wpmmcc_env_providers::process_mgr::detect_binary_in_path(
                                "podman",
                                &BTreeMap::new(),
                            )
                        })
                        .ok_or_else(|| {
                            wf_err(
                                ErrorCode::RemoteDockerMissing,
                                "未检测到本机 docker 或 podman CLI",
                                "请安装并启动 Docker / OrbStack / Podman 后重试。",
                            )
                        })?;

                let runner_ctx = self.build_v2_env_context(
                    &self.profile.data_dir.join("workflow-runner"),
                    "workflow_runner",
                );
                wpmmcc_env_providers::ensure_local_docker_image_smart(
                    &docker_bin,
                    &runner_ctx,
                    image,
                    None,
                    Duration::from_secs(180),
                )
                .await
                .map_err(|e| wf_err(ErrorCode::EnvUnavailable, format!("本机智能拉取 runner 镜像失败: {e}"), ""))?;

                let port_map = format!("127.0.0.1:{port}:19100");
                let mut cmd = tokio::process::Command::new(&docker_bin);
                wpmmcc_env_providers::process_mgr::sanitize_local_docker_child_env(
                    &mut cmd,
                    &BTreeMap::new(),
                );
                cmd.args(["rm", "-f", &container_name]);
                let _ = cmd.output().await;

                let mut run_cmd = tokio::process::Command::new(&docker_bin);
                wpmmcc_env_providers::process_mgr::sanitize_local_docker_child_env(
                    &mut run_cmd,
                    &BTreeMap::new(),
                );
                run_cmd.args([
                    "run",
                    "-d",
                    "--name",
                    &container_name,
                    "--security-opt",
                    "no-new-privileges:true",
                    "--cap-drop",
                    "ALL",
                    "-p",
                    &port_map,
                    "-e",
                    &format!("WPMMCC_WORKFLOW_RUNNER_AUTH_TOKEN={token}"),
                    image,
                ]);
                let out = run_cmd.output().await.map_err(|e| {
                    wf_err(ErrorCode::EnvUnavailable, format!("启动本机 runner 容器失败: {e}"), "")
                })?;
                if !out.status.success() {
                    return Err(wf_err(
                        ErrorCode::EnvUnavailable,
                        format!(
                            "本机 runner 容器部署失败: {}",
                            String::from_utf8_lossy(&out.stderr).trim()
                        ),
                        "",
                    ));
                }
                let cid = String::from_utf8_lossy(&out.stdout).trim().to_string();
                (cid, format!("http://127.0.0.1:{port}"), None, None)
            } else {
                let servers_file = self.v2_store_dir_for_ws(ws_id)?.join("servers.json");
                let (target, auth) = self.resolve_workflow_remote_target(&servers_file, target_host)?;
                let mut sess = SshClientSession::connect(&target, &auth).await.map_err(|e| {
                    wf_err(ErrorCode::RemoteAuthFailed, format!("SSH 连接失败: {e}"), "")
                })?;
                let mirror_preset = self.profile.effective_mirror_preset();
                let mirrors_override = self.profile.mirrors_override_path();
                let intranet_mirror = std::env::var("WPMMCC_INTRANET_DOCKER_MIRROR").ok();
                wpmmcc_remote_deploy::image_pull::ensure_remote_images_smart(
                    &mut sess,
                    &target,
                    &auth,
                    &[image.to_string()],
                    &mirror_preset,
                    Some(&mirrors_override),
                    intranet_mirror.as_deref(),
                    true,
                )
                .await
                .map_err(|e| {
                    wf_err(ErrorCode::EnvUnavailable, format!("远程智能拉取 runner 镜像失败: {e}"), "")
                })?;
                let remote_cmd = format!(
                    "docker rm -f {name} >/dev/null 2>&1 || true; \
                     docker run -d --name {name} --security-opt no-new-privileges:true --cap-drop ALL \
                     -p 127.0.0.1:{port}:19100 -e WPMMCC_WORKFLOW_RUNNER_AUTH_TOKEN={tok} {img}",
                    name = shell_single_quote(&container_name),
                    tok = shell_single_quote(&token),
                    img = shell_single_quote(image),
                );
                let out = sess.exec_redacted(&remote_cmd, Some(&auth)).await.map_err(|e| {
                    wf_err(ErrorCode::EnvUnavailable, format!("远程部署 runner 失败: {e}"), "")
                })?;
                if out.exit_code != 0 {
                    return Err(wf_err(
                        ErrorCode::EnvUnavailable,
                        format!("远程 docker run 失败: {}", out.stderr.trim()),
                        "",
                    ));
                }
                let cid = out.stdout.trim().to_string();
                sess.close().await;
                // Establish pinned-host-key SSH local forward (`127.0.0.1:<ephemeral> -> 127.0.0.1:<port>`).
                let tunnel_ep = self.ensure_ssh_runner_tunnel(ws_id, target_host, port).await?;
                (cid, tunnel_ep, Some(target_host.to_string()), Some(port))
            };

        let healthy = if let Ok(url) =
            validate_outbound_url(&format!("{endpoint}/healthz"), UrlPolicy::ExplicitLocalOrLanAllowed)
            && let Ok(client) = build_ssrf_safe_http_client(5)
            && let Ok(resp) = client.get(url).send().await
        {
            resp.status().is_success()
        } else {
            false
        };

        let mut entries = self.load_runner_entries(ws_id)?;
        entries.retain(|e| e.target_host != target_host);
        entries.push(WorkflowRunnerEndpointEntry {
            target_host: target_host.to_string(),
            container_id: container_id.clone(),
            endpoint: endpoint.clone(),
            ssh_target_host,
            remote_port,
            auth_configured: true,
            updated_at: Utc::now().to_rfc3339(),
        });
        let path = self.runners_file_path(ws_id)?;
        atomic_write_json_with_options(&path, &entries, &atomic_opts_0600()).map_err(|e| {
            wf_err(ErrorCode::InternalError, format!("写入 runner 元数据失败: {e}"), "")
        })?;

        Ok(WorkflowRunnerDeployResult {
            ok: true,
            runner_id: container_name,
            target_host_id: target_host.to_string(),
            endpoint_url: endpoint,
            container_id: if container_id.is_empty() {
                None
            } else {
                Some(container_id)
            },
            status: if healthy {
                "healthy".to_string()
            } else {
                "deployed".to_string()
            },
        })
    }
}

fn build_host_asset_envelope(ws: &FadeWorkspace, host_id: &str) -> FadeAssetEnvelope {
    FadeAssetEnvelope {
        workspace_id: ws.workspace_id.clone(),
        workspace_type: ws.workspace_type,
        organization_id: ws.organization_id.clone(),
        asset_type: FadeAssetType::HostServer,
        asset_id: host_id.to_string(),
        display_name: host_id.to_string(),
        owner_id: ws
            .organization_id
            .clone()
            .unwrap_or_else(|| "local_owner".to_string()),
        created_by: ws
            .active_member_id
            .clone()
            .unwrap_or_else(|| "local_user".to_string()),
        policy_version: ws.policy_version,
        host_id: Some(host_id.to_string()),
        remote_only: false,
        export_allowed: false,
        created_at: ws.updated_at.clone(),
        updated_at: ws.updated_at.clone(),
    }
}

struct TunnelHostKeyHandler {
    expected_sha256: String,
    mismatched: std::sync::Arc<std::sync::Mutex<Option<(String, String)>>>,
}

impl client::Handler for TunnelHostKeyHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let fp = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string()
            }
            PublicKeyOrCertificate::Certificate(cert) => {
                cert.public_key().fingerprint(HashAlg::Sha256).to_string()
            }
        };
        if self.expected_sha256.trim() != fp {
            if let Ok(mut g) = self.mismatched.lock() {
                *g = Some((self.expected_sha256.clone(), fp));
            }
            return Ok(false);
        }
        Ok(true)
    }
}

async fn open_ssh_local_forward(
    target: &StoredRemoteTarget,
    auth: &ResolvedTargetAuth,
    remote_port: u16,
) -> Result<(String, std::net::SocketAddr, tokio::task::JoinHandle<()>), CommandError> {
    let ssh_cfg = target.ssh_config.as_ref().ok_or_else(|| {
        wf_err(
            ErrorCode::InvalidParams,
            format!("远程目标 `{}` 缺少 SSH 配置", target.target_id),
            "",
        )
    })?;
    let expected_pin = ssh_cfg
        .host_key_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            wf_err(
                ErrorCode::RemoteHostKeyMismatch,
                format!("远程目标 `{}` 未钉扎 SSH HostKey 指纹，拒绝建立隧道", target.target_id),
                "",
            )
        })?
        .to_string();
    let ssh_port = if ssh_cfg.port > 0 {
        ssh_cfg.port
    } else {
        target.port
    };
    let mismatched = std::sync::Arc::new(std::sync::Mutex::new(None));
    let handler = TunnelHostKeyHandler {
        expected_sha256: expected_pin,
        mismatched: std::sync::Arc::clone(&mismatched),
    };
    let cfg = std::sync::Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(300)),
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 6,
        ..Default::default()
    });
    let mut handle = tokio::time::timeout(
        Duration::from_secs(12),
        client::connect(cfg, (target.host.as_str(), ssh_port), handler),
    )
    .await
    .map_err(|_| wf_err(ErrorCode::EnvUnavailable, "SSH 隧道连接超时", ""))?
    .map_err(|e| {
        if let Ok(g) = mismatched.lock()
            && let Some((exp, got)) = g.as_ref()
        {
            return wf_err(
                ErrorCode::RemoteHostKeyMismatch,
                format!("SSH 指纹不匹配: 预期 {exp}，实际 {got}"),
                "",
            );
        }
        wf_err(ErrorCode::RemoteAuthFailed, format!("SSH 隧道连接失败: {e}"), "")
    })?;

    let mut authed = false;
    if let Some(ref pem) = auth.ssh_privkey {
        let kp = decode_secret_key(pem, auth.ssh_passphrase.as_deref()).map_err(|e| {
            wf_err(ErrorCode::RemoteAuthFailed, format!("解析 SSH 私钥失败: {e}"), "")
        })?;
        let rsa_hash = handle
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten();
        authed = handle
            .authenticate_publickey(
                &ssh_cfg.username,
                PrivateKeyWithHashAlg::new(std::sync::Arc::new(kp), rsa_hash),
            )
            .await
            .map_err(|e| wf_err(ErrorCode::RemoteAuthFailed, e.to_string(), ""))?
            .success();
    }
    if !authed && let Some(ref pw) = auth.ssh_password {
        authed = handle
            .authenticate_password(&ssh_cfg.username, pw)
            .await
            .map_err(|e| wf_err(ErrorCode::RemoteAuthFailed, e.to_string(), ""))?
            .success();
    }
    if !authed {
        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
        return Err(wf_err(ErrorCode::RemoteAuthFailed, "SSH 隧道认证失败", ""));
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.map_err(|e| {
        wf_err(ErrorCode::EnvUnavailable, format!("绑定本地隧道端口失败: {e}"), "")
    })?;
    let local_addr = listener.local_addr().map_err(|e| {
        wf_err(ErrorCode::EnvUnavailable, format!("获取本地隧道端口失败: {e}"), "")
    })?;
    let local_endpoint = format!("http://127.0.0.1:{}", local_addr.port());

    let shared_handle = std::sync::Arc::new(handle);
    let task = tokio::spawn(async move {
        while let Ok((mut tcp_stream, peer_addr)) = listener.accept().await {
            let h = std::sync::Arc::clone(&shared_handle);
            tokio::spawn(async move {
                if let Ok(ch) = h
                    .channel_open_direct_tcpip(
                        "127.0.0.1",
                        u32::from(remote_port),
                        "127.0.0.1",
                        u32::from(peer_addr.port()),
                    )
                    .await
                {
                    let mut ssh_stream = ch.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut tcp_stream, &mut ssh_stream).await;
                }
            });
        }
    });

    Ok((local_endpoint, local_addr, task))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::{Json, Router};
    use tokio::net::TcpListener;
    use wpmmcc_protocol::{
        FadeOrgMemberGrant, FadeOrgRole, FadeWorkspace, FadeWorkspaceType, WorkflowEdge,
        WorkflowTriggerSpec,
    };

    fn test_bus(label: &str) -> (CommandBus, PathBuf) {
        let dir = std::env::temp_dir().join(format!("wf-bus-{label}-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &dir,
            Some(label),
        ));
        (bus, dir)
    }

    fn human_caller() -> CallerContext {
        CallerContext::HumanUi
    }

    fn simple_def(id: &str, nodes: Vec<WorkflowNode>, edges: Vec<WorkflowEdge>) -> WorkflowDefinition {
        WorkflowDefinition {
            schema_version: WORKFLOW_DEFINITION_SCHEMA_VERSION,
            workflow_id: id.into(),
            workspace_id: PERSONAL_WORKSPACE_ID.into(),
            name: "Workflow".into(),
            description: String::new(),
            nodes,
            edges,
            triggers: vec![WorkflowTriggerSpec {
                trigger_id: "t1".into(),
                kind: WorkflowNodeKind::TriggerManual,
                enabled: true,
                cron_expr: None,
                webhook_path: None,
                config: json!({}),
            }],
            target_execution_host: "local".into(),
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[tokio::test]
    async fn workflow_crud_rejects_cycles_ssrf_and_enforces_workspace_isolation_and_fade_b04() {
        let (bus, dir) = test_bus("crud-fade");
        let caller = human_caller();

        // 1) Cycle rejected with TopologyCycleDetected
        let cyclic = simple_def(
            "wf_cycle",
            vec![
                WorkflowNode {
                    node_id: "a".into(),
                    kind: WorkflowNodeKind::TriggerManual,
                    label: "a".into(),
                    position_x: 0.0,
                    position_y: 0.0,
                    config: json!({}),
                    timeout_secs: None,
                    retry_count: 0,
                },
                WorkflowNode {
                    node_id: "b".into(),
                    kind: WorkflowNodeKind::Condition,
                    label: "b".into(),
                    position_x: 100.0,
                    position_y: 0.0,
                    config: json!({"expression": "true"}),
                    timeout_secs: None,
                    retry_count: 0,
                },
            ],
            vec![
                WorkflowEdge {
                    edge_id: "e1".into(),
                    source: "a".into(),
                    target: "b".into(),
                    source_handle: None,
                    condition_expr: None,
                },
                WorkflowEdge {
                    edge_id: "e2".into(),
                    source: "b".into(),
                    target: "a".into(),
                    source_handle: None,
                    condition_expr: None,
                },
            ],
        );
        let env = bus
            .dispatch(&caller, None, CommandRequest::WorkflowSave { definition: cyclic })
            .await;
        assert!(!env.ok);
        assert_eq!(env.error.unwrap().code, ErrorCode::TopologyCycleDetected);

        // 2) SSRF in BYO model rejected with ValidationFailed
        let ssrf_byo = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::ByoModelConfigUpsert {
                    req: ByoModelConfigUpsertReq {
                        config_id: Some("bad_byo".into()),
                        name: "Bad".into(),
                        provider_kind: "openai".into(),
                        base_url: "http://169.254.169.254/latest/meta-data".into(),
                        model: "x".into(),
                        api_key: Some("sk-test-secret-123456".into()),
                        workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                    },
                },
            )
            .await;
        assert!(!ssrf_byo.ok);
        assert_eq!(ssrf_byo.error.unwrap().code, ErrorCode::ValidationFailed);

        // 3) Valid workflow saves cleanly & enforces FADE B04 / Role checks
        let valid = simple_def(
            "wf_valid",
            vec![WorkflowNode {
                node_id: "start".into(),
                kind: WorkflowNodeKind::TriggerManual,
                label: "start".into(),
                position_x: 0.0,
                position_y: 0.0,
                config: json!({}),
                timeout_secs: None,
                retry_count: 0,
            }],
            vec![],
        );
        let saved = bus
            .dispatch(&caller, None, CommandRequest::WorkflowSave { definition: valid })
            .await;
        assert!(saved.ok, "unexpected err: {:?}", saved.error);

        // Inspect & List
        let inspected = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowInspect {
                    workflow_id: "wf_valid".into(),
                    workspace_id: None,
                },
            )
            .await;
        assert!(inspected.ok);
        assert_eq!(inspected.data.unwrap()["node_count"], json!(1));

        // Org workspace with Viewer role CANNOT manage workflows (FadeAction::WorkflowManage)
        let mut reg = bus.load_fade_registry().unwrap();
        let org_ws_id = "org_ws_ro";
        reg.workspaces.push(FadeWorkspace {
            workspace_id: org_ws_id.into(),
            workspace_type: FadeWorkspaceType::Organization,
            display_name: "Org RO".into(),
            organization_id: Some("org_1".into()),
            org_instance_id: Some("inst_1".into()),
            org_server_url: None,
            department_id: None,
            active_member_id: Some("m_viewer".into()),
            active_member_login: Some("viewer".into()),
            active_role: Some(FadeOrgRole::Viewer),
            device_id: reg.device_id.clone(),
            connection_state: wpmmcc_protocol::FadeConnectionState::OfflineLeaseValid,
            license_state: wpmmcc_protocol::FadeLicenseState::Active,
            offline_allowed: true,
            offline_lease_expires_at: Some((Utc::now() + chrono::Duration::hours(24)).to_rfc3339()),
            policy_version: 1,
            updated_at: Utc::now().to_rfc3339(),
        });
        reg.member_grants.insert(
            org_ws_id.into(),
            FadeOrgMemberGrant {
                member_id: "m_viewer".into(),
                org_instance_id: "inst_1".into(),
                organization_id: "org_1".into(),
                login_handle: "viewer".into(),
                display_name: "Viewer".into(),
                department_id: None,
                role: FadeOrgRole::Viewer,
                status: "active".into(),
                extra_actions: vec![],
                denied_actions: vec![],
                granted_project_ids: vec![],
                export_authorized_project_ids: vec![],
                granted_host_ids: vec![],
                granted_app_ids: vec![],
                authorized_device_ids: vec![reg.device_id.clone()],
                policy_version: 1,
                updated_at: Utc::now().to_rfc3339(),
            },
        );
        bus.save_fade_registry(&reg).unwrap();

        let denied = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowList {
                    workspace_id: Some(org_ws_id.into()),
                },
            )
            .await;
        assert!(!denied.ok);
        assert_eq!(denied.error.unwrap().code, ErrorCode::AuthScopeViolation);

        // 4) Future schema_version (> 1) MUST fail closed on save, get, and never overwrite existing v99 file
        let mut future_wf = simple_def(
            "wf_future_v99",
            vec![WorkflowNode {
                node_id: "start".into(),
                kind: WorkflowNodeKind::TriggerManual,
                label: "start".into(),
                position_x: 0.0,
                position_y: 0.0,
                config: json!({}),
                timeout_secs: None,
                retry_count: 0,
            }],
            vec![],
        );
        future_wf.schema_version = 99;
        let future_save = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowSave {
                    definition: future_wf.clone(),
                },
            )
            .await;
        assert!(!future_save.ok);
        assert_eq!(future_save.error.unwrap().code, ErrorCode::ValidationFailed);

        // Write a pre-existing v99 workflow on disk -> WorkflowGet and v1 WorkflowSave overwrite MUST fail closed!
        let future_path = bus
            .workflow_file_path(PERSONAL_WORKSPACE_ID, "wf_future_disk")
            .unwrap();
        future_wf.workflow_id = "wf_future_disk".into();
        atomic_write_json_with_options(&future_path, &future_wf, &atomic_opts_0600()).unwrap();
        let future_get = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowGet {
                    workflow_id: "wf_future_disk".into(),
                    workspace_id: None,
                },
            )
            .await;
        assert!(!future_get.ok);
        assert_eq!(future_get.error.unwrap().code, ErrorCode::ValidationFailed);

        let overwrite_v1 = simple_def(
            "wf_future_disk",
            vec![WorkflowNode {
                node_id: "start".into(),
                kind: WorkflowNodeKind::TriggerManual,
                label: "start".into(),
                position_x: 0.0,
                position_y: 0.0,
                config: json!({}),
                timeout_secs: None,
                retry_count: 0,
            }],
            vec![],
        );
        let overwrite_res = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowSave {
                    definition: overwrite_v1,
                },
            )
            .await;
        assert!(!overwrite_res.ok);
        assert_eq!(overwrite_res.error.unwrap().code, ErrorCode::ValidationFailed);
        let disk_raw = fs::read_to_string(&future_path).unwrap();
        assert!(disk_raw.contains("\"schema_version\": 99"));

        // 5) Org granted_host_ids + Operator inspection checks (with valid signed offline lease & device)
        use base64::Engine as _;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let org_op_ws = "org_ws_op";
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pubkey_b64 = base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());
        let now_rfc = Utc::now().to_rfc3339();
        let exp_rfc = (Utc::now() + chrono::Duration::hours(24)).to_rfc3339();
        let lease_payload = wpmmcc_protocol::OrgOfflineLeasePayload {
            lease_id: "lease_op_1".into(),
            org_instance_id: "inst_op".into(),
            organization_id: "org_op".into(),
            workspace_id: org_op_ws.into(),
            member_id: "m_op".into(),
            device_id: reg.device_id.clone(),
            allowed_actions: vec![FadeAction::WorkflowManage, FadeAction::WorkflowRun],
            granted_project_ids: vec![],
            granted_app_ids: vec![],
            policy_version: 1,
            issued_at: now_rfc.clone(),
            expires_at: exp_rfc.clone(),
        };
        let signed_lease =
            wpmmcc_protocol::SignedOrgOfflineLease::sign_with_keypair(lease_payload, &kp).unwrap();

        reg.workspaces.push(FadeWorkspace {
            workspace_id: org_op_ws.into(),
            workspace_type: FadeWorkspaceType::Organization,
            display_name: "Org Op".into(),
            organization_id: Some("org_op".into()),
            org_instance_id: Some("inst_op".into()),
            org_server_url: Some("offline://org-op.invalid".into()),
            department_id: None,
            active_member_id: Some("m_op".into()),
            active_member_login: Some("operator".into()),
            active_role: Some(FadeOrgRole::Operator),
            device_id: reg.device_id.clone(),
            connection_state: wpmmcc_protocol::FadeConnectionState::OfflineLeaseValid,
            license_state: wpmmcc_protocol::FadeLicenseState::Active,
            offline_allowed: true,
            offline_lease_expires_at: Some(exp_rfc),
            policy_version: 1,
            updated_at: now_rfc.clone(),
        });
        reg.org_tokens.insert(org_op_ws.into(), "tok_op".into());
        reg.org_pubkeys.insert(org_op_ws.into(), pubkey_b64);
        reg.offline_leases.insert(org_op_ws.into(), signed_lease);
        reg.device_records.insert(
            org_op_ws.into(),
            wpmmcc_protocol::FadeDeviceRecord {
                device_id: reg.device_id.clone(),
                organization_id: "org_op".into(),
                member_id: "m_op".into(),
                device_label: "test-dev".into(),
                platform_os: "macos-arm64".into(),
                status: "active".into(),
                local_exec_authorized: true,
                offline_lease_allowed: true,
                offline_lease_ttl_hours: 24,
                last_seen_at: now_rfc.clone(),
            },
        );
        reg.member_grants.insert(
            org_op_ws.into(),
            FadeOrgMemberGrant {
                member_id: "m_op".into(),
                org_instance_id: "inst_op".into(),
                organization_id: "org_op".into(),
                login_handle: "operator".into(),
                display_name: "Operator".into(),
                department_id: None,
                role: FadeOrgRole::Operator,
                status: "active".into(),
                extra_actions: vec![FadeAction::WorkflowManage],
                denied_actions: vec![],
                granted_project_ids: vec![],
                export_authorized_project_ids: vec![],
                granted_host_ids: vec!["srv_allowed".into()],
                granted_app_ids: vec![],
                authorized_device_ids: vec![reg.device_id.clone()],
                policy_version: 1,
                updated_at: now_rfc,
            },
        );
        bus.save_fade_registry(&reg).unwrap();

        let mut forbidden_host_wf = simple_def(
            "wf_host_denied",
            vec![WorkflowNode {
                node_id: "s".into(),
                kind: WorkflowNodeKind::TriggerManual,
                label: "s".into(),
                position_x: 0.0,
                position_y: 0.0,
                config: json!({}),
                timeout_secs: None,
                retry_count: 0,
            }],
            vec![],
        );
        forbidden_host_wf.workspace_id = org_op_ws.into();
        forbidden_host_wf.target_execution_host = "srv_forbidden".into();
        let host_denied = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowSave {
                    definition: forbidden_host_wf,
                },
            )
            .await;
        assert!(!host_denied.ok);
        let denied_err = host_denied.error.unwrap();
        assert_eq!(denied_err.code, ErrorCode::AuthScopeViolation);
        assert!(
            denied_err.message.contains("ORG_HOST_SCOPE_DENIED"),
            "expected ORG_HOST_SCOPE_DENIED, got: {}",
            denied_err.message
        );

        // With allowed host + Operator role, WorkflowSave + WorkflowInspect (WorkflowRun/Manage) succeed
        let mut allowed_host_wf = simple_def(
            "wf_host_ok",
            vec![WorkflowNode {
                node_id: "s".into(),
                kind: WorkflowNodeKind::TriggerManual,
                label: "s".into(),
                position_x: 0.0,
                position_y: 0.0,
                config: json!({}),
                timeout_secs: None,
                retry_count: 0,
            }],
            vec![],
        );
        allowed_host_wf.workspace_id = org_op_ws.into();
        allowed_host_wf.target_execution_host = "srv_allowed".into();
        let host_ok = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowSave {
                    definition: allowed_host_wf,
                },
            )
            .await;
        assert!(host_ok.ok, "expected allowed host save to pass: {:?}", host_ok.error);

        // Remove extra WorkflowManage from Operator and confirm Operator can STILL inspect via WorkflowRun!
        reg.member_grants.get_mut(org_op_ws).unwrap().extra_actions.clear();
        bus.save_fade_registry(&reg).unwrap();
        let op_inspect = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowInspect {
                    workflow_id: "wf_host_ok".into(),
                    workspace_id: Some(org_op_ws.into()),
                },
            )
            .await;
        assert!(op_inspect.ok, "Operator must be able to inspect workflows: {:?}", op_inspect.error);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn byo_model_vault_storage_end_to_end_run_and_agent_decision_fail_closed() {
        let (bus, dir) = test_bus("e2e-ai");
        let caller = human_caller();

        // Mock OpenAI-compatible + n8n HTTP server on loopback
        async fn mock_openai() -> (StatusCode, Json<Value>) {
            (
                StatusCode::OK,
                Json(json!({
                    "choices": [{"message": {"content": "{\"route_key\":\"notify\",\"summary\":\"ok\"}"}}]
                })),
            )
        }
        async fn mock_n8n(Json(body): Json<Value>) -> Json<Value> {
            Json(json!({"dispatched": body}))
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let app = Router::new()
                .route("/v1/chat/completions", post(mock_openai))
                .route("/webhook/notify", post(mock_n8n));
            axum::serve(listener, app).await.unwrap();
        });

        // 1) Upsert BYO model config and verify API key is NOT written in plaintext JSON!
        let upserted = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::ByoModelConfigUpsert {
                    req: ByoModelConfigUpsertReq {
                        config_id: Some("my_cpa".into()),
                        name: "My Custom Endpoint".into(),
                        provider_kind: "openai".into(),
                        base_url: format!("http://127.0.0.1:{}/v1", addr.port()),
                        model: "gpt-custom".into(),
                        api_key: Some("sk-vault-only-secret-xyz987".into()),
                        workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                    },
                },
            )
            .await;
        assert!(upserted.ok, "upsert err: {:?}", upserted.error);
        let byo_json_path = bus.byo_models_file_path(PERSONAL_WORKSPACE_ID).unwrap();
        let raw_disk = fs::read_to_string(&byo_json_path).unwrap();
        assert!(!raw_disk.contains("sk-vault-only-secret-xyz987"));
        assert!(raw_disk.contains("vault://__byo_models__"));

        // 2) Save & run workflow using ByoModelDecision -> n8n
        let wf = simple_def(
            "wf_byo_flow",
            vec![
                WorkflowNode {
                    node_id: "start".into(),
                    kind: WorkflowNodeKind::TriggerManual,
                    label: "Start".into(),
                    position_x: 0.0,
                    position_y: 0.0,
                    config: json!({}),
                    timeout_secs: None,
                    retry_count: 0,
                },
                WorkflowNode {
                    node_id: "decide".into(),
                    kind: WorkflowNodeKind::ByoModelDecision,
                    label: "Decide".into(),
                    position_x: 100.0,
                    position_y: 0.0,
                    config: json!({
                        "byo_model_config_id": "my_cpa",
                        "prompt": "Route {{inputs.topic}}",
                        "output_schema": {
                            "type": "object",
                            "required": ["route_key", "summary"],
                            "properties": {
                                "route_key": {"type": "string"},
                                "summary": {"type": "string"}
                            }
                        },
                        "route_keys": ["notify", "ignore"]
                    }),
                    timeout_secs: Some(15),
                    retry_count: 0,
                },
                WorkflowNode {
                    node_id: "send_n8n".into(),
                    kind: WorkflowNodeKind::N8n,
                    label: "n8n".into(),
                    position_x: 200.0,
                    position_y: 0.0,
                    config: json!({
                        "webhook_url": format!("http://127.0.0.1:{}/webhook/notify", addr.port()),
                        "payload": {"summary": "{{nodes.decide.output.summary}}"}
                    }),
                    timeout_secs: Some(15),
                    retry_count: 0,
                },
            ],
            vec![
                WorkflowEdge {
                    edge_id: "e1".into(),
                    source: "start".into(),
                    target: "decide".into(),
                    source_handle: None,
                    condition_expr: None,
                },
                WorkflowEdge {
                    edge_id: "e2".into(),
                    source: "decide".into(),
                    target: "send_n8n".into(),
                    source_handle: Some("notify".into()),
                    condition_expr: None,
                },
            ],
        );
        assert!(
            bus.dispatch(&caller, None, CommandRequest::WorkflowSave { definition: wf })
                .await
                .ok
        );

        let triggered = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowTrigger {
                    workflow_id: "wf_byo_flow".into(),
                    workspace_id: None,
                    inputs: json!({"topic": "release"}),
                    trigger_kind: Some("manual".into()),
                },
            )
            .await;
        assert!(triggered.ok, "trigger err: {:?}", triggered.error);
        let run_data = triggered.data.unwrap();
        assert_eq!(run_data["status"], json!("succeeded"));
        assert_eq!(
            run_data["final_output"]["body"]["dispatched"]["summary"],
            json!("ok")
        );

        // Status lookup via control.sqlite
        let run_id = run_data["run_id"].as_str().unwrap().to_string();
        let status_env = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowRunStatus {
                    run_id,
                    workspace_id: None,
                },
            )
            .await;
        assert!(status_env.ok);
        assert_eq!(status_env.data.unwrap()["status"], json!("succeeded"));

        // 3) AgentDecision with mock CLI registered in agent-adapters.json: invalid JSON fails closed!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bin_dir = dir.join("mock-bin");
            fs::create_dir_all(&bin_dir).unwrap();
            let mock_cli = bin_dir.join("codex");
            fs::write(
                &mock_cli,
                "#!/bin/sh\necho 'NOT_JSON_OUTPUT'\n",
            )
            .unwrap();
            fs::set_permissions(&mock_cli, fs::Permissions::from_mode(0o755)).unwrap();

            let codex_auth = bus.profile.data_dir.join(".codex/auth.json");
            fs::create_dir_all(codex_auth.parent().unwrap()).unwrap();
            fs::write(&codex_auth, r#"{"OPENAI_API_KEY":"mock-key"}"#).unwrap();

            let adapters_path = bus.profile.resolve_registry_asset("agent-adapters.json");
            fs::create_dir_all(adapters_path.parent().unwrap()).unwrap();
            fs::write(
                &adapters_path,
                json!({
                    "adapters": [{
                        "id": "codex",
                        "name": "Codex",
                        "region": "global",
                        "cli_names": [mock_cli.to_string_lossy()],
                        "config_dirs": [],
                        "mcp": {
                            "format": "toml",
                            "root_key": "mcp_servers",
                            "install_mode": "stdio"
                        }
                    }]
                })
                .to_string(),
            )
            .unwrap();

            let agent_wf = simple_def(
                "wf_agent_bad",
                vec![WorkflowNode {
                    node_id: "adec".into(),
                    kind: WorkflowNodeKind::AgentDecision,
                    label: "Agent Decide".into(),
                    position_x: 0.0,
                    position_y: 0.0,
                    config: json!({
                        "agent_id": "codex",
                        "prompt": "classify",
                        "output_schema": {
                            "type": "object",
                            "required": ["route_key"],
                            "properties": { "route_key": { "type": "string" } }
                        },
                        "route_keys": ["ok", "fail"]
                    }),
                    timeout_secs: Some(15),
                    retry_count: 0,
                }],
                vec![],
            );
            assert!(
                bus.dispatch(&caller, None, CommandRequest::WorkflowSave { definition: agent_wf })
                    .await
                    .ok
            );
            let run_env = bus
                .dispatch(
                    &caller,
                    None,
                    CommandRequest::WorkflowTrigger {
                        workflow_id: "wf_agent_bad".into(),
                        workspace_id: None,
                        inputs: json!({}),
                        trigger_kind: None,
                    },
                )
                .await;
            assert!(run_env.ok);
            let run_rec = run_env.data.unwrap();
            assert_eq!(run_rec["status"], json!("failed"));
            assert_eq!(run_rec["error_code"], json!("ValidationFailed"));
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
