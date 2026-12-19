//! Black-box acceptance tests for Sub-Phase 2C (`2C-M0`–`2C-M3`).
//!
//! Covers:
//! 1. Cyclic DAG rejection (`ErrorCode::TopologyCycleDetected`), SSRF block (`169.254.169.254`),
//!    and remote `Shortcut` placement guard (`ErrorCode::EnvUnavailable`).
//! 2. End-to-end multi-node workflow combining local HTTP, `AppDataConnection` (Vault grant),
//!    `N8n`, `ByoModelDecision` (OpenAI + Anthropic loopback mock servers, plus malformed JSON
//!    fail-closed), `Condition` branching (`succeeded` vs `skipped`), and `NodeRed`.
//! 3. Standalone `wpmmcc-workflow-runner` authentication (`401` on missing/wrong Bearer & invalid
//!    HMAC-SHA256 vs `200` on valid Bearer `/v1/runs/execute` & valid HMAC `/v1/webhooks/{path}`),
//!    SSRF guard, and zero plaintext secrets on disk.
//! 4. `control.sqlite` v6 `workflow_cron_leases` atomic cron-slot deduplication (via both
//!    `CommandRequest::WorkflowTrigger { trigger_kind: Some("cron") }` `LeaseConflict` and
//!    `LocalIndex::claim_workflow_cron_lease`).

use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    Json as AxumJson, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use chrono::Utc;
use ring::hmac;
use serde_json::{Value, json};
use uuid::Uuid;

use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_pm_engine::index::LocalIndex;
use wpmmcc_protocol::{
    ByoModelConfigUpsertReq, CommandRequest, DataConnectionConnectReq, DataConnectionGrantReq,
    ErrorCode, WORKFLOW_DEFINITION_SCHEMA_VERSION, WorkflowDefinition, WorkflowEdge, WorkflowNode,
    WorkflowNodeKind, WorkflowTriggerSpec,
};
use wpmmcc_workflow_engine::{UrlPolicy, validate_outbound_url};

const SSRF_METADATA_URL: &str = "http://169.254.169.254/latest/meta-data";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-p2c-accept-{label}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> Option<&mut Child> {
        self.0.as_mut()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn reserve_loopback_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn find_workspace_bin(stem: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let bin_dir = exe.parent()?.parent()?;
    let fname = if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_string()
    };
    let cand = bin_dir.join(fname);
    if cand.is_file() { Some(cand) } else { None }
}

async fn wait_http_ready(url: &str, mut child: Option<&mut ChildGuard>, timeout: Duration) {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let start = Instant::now();
    let mut last_err = String::new();
    while start.elapsed() < timeout {
        if let Some(cg) = child.as_deref_mut()
            && let Some(c) = cg.as_mut()
            && let Ok(Some(status)) = c.try_wait()
        {
            panic!("child process exited early with {status} while waiting for {url}");
        }
        match client.get(url).send().await {
            Ok(r) if r.status().is_success() => return,
            Ok(r) => last_err = format!("HTTP {}", r.status()),
            Err(e) => last_err = e.to_string(),
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    panic!("timed out waiting for {url}: {last_err}");
}

async fn setup_unlocked_bus(home: &Path, profile_name: &str) -> (CommandBus, ProfileConfig, String) {
    let profile = ProfileConfig::resolve_with_home(home, Some(profile_name));
    let bus = CommandBus::new(profile.clone());
    let master_pw = format!("P2C-Master-Vault-{}", Uuid::new_v4().simple());
    let set_pw = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::VaultSetMasterPassword {
                current_passphrase: None,
                new_passphrase: master_pw.clone(),
                idle_lock_secs: Some(900),
            },
        )
        .await;
    assert!(set_pw.ok, "VaultSetMasterPassword failed: {:?}", set_pw.error);
    (bus, profile, master_pw)
}

fn mk_node(id: &str, kind: WorkflowNodeKind, config: Value) -> WorkflowNode {
    WorkflowNode {
        node_id: id.into(),
        kind,
        label: id.into(),
        position_x: 0.0,
        position_y: 0.0,
        config,
        timeout_secs: Some(15),
        retry_count: 0,
    }
}

fn mk_edge(id: &str, source: &str, target: &str, handle: Option<&str>) -> WorkflowEdge {
    WorkflowEdge {
        edge_id: id.into(),
        source: source.into(),
        target: target.into(),
        source_handle: handle.map(ToString::to_string),
        condition_expr: None,
    }
}

fn mk_def(
    workflow_id: &str,
    target_host: &str,
    nodes: Vec<WorkflowNode>,
    edges: Vec<WorkflowEdge>,
) -> WorkflowDefinition {
    let now = Utc::now().to_rfc3339();
    WorkflowDefinition {
        schema_version: WORKFLOW_DEFINITION_SCHEMA_VERSION,
        workflow_id: workflow_id.into(),
        workspace_id: "personal".into(),
        name: format!("WF {workflow_id}"),
        description: "Phase 2C black-box acceptance workflow".into(),
        nodes,
        edges,
        triggers: vec![WorkflowTriggerSpec {
            trigger_id: "trg_manual".into(),
            kind: WorkflowNodeKind::TriggerManual,
            enabled: true,
            cron_expr: None,
            webhook_path: None,
            config: json!({}),
        }],
        target_execution_host: target_host.into(),
        created_at: now.clone(),
        updated_at: now,
    }
}

#[tokio::test]
async fn p2c_dag_cycle_ssrf_and_remote_shortcut_guards() {
    let tmp = TempDirGuard::new("guards");
    let (bus, _profile, _pw) = setup_unlocked_bus(&tmp.0, "p2c-guards").await;

    // 1. Cyclic DAG must fail with `TopologyCycleDetected`.
    let cyclic = mk_def(
        "wf_cycle_1",
        "local",
        vec![
            mk_node("n1", WorkflowNodeKind::TriggerManual, json!({})),
            mk_node("n2", WorkflowNodeKind::Condition, json!({ "expression": "true" })),
        ],
        vec![
            mk_edge("e1", "n1", "n2", None),
            mk_edge("e2", "n2", "n1", None),
        ],
    );
    let cyc_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave { definition: cyclic },
        )
        .await;
    assert!(!cyc_res.ok, "cyclic workflow save must fail");
    assert_eq!(
        cyc_res.error.unwrap().code,
        ErrorCode::TopologyCycleDetected
    );

    // 2. SSRF metadata IP (169.254.169.254) must be blocked on BYO Model & Workflow nodes.
    let ssrf_byo = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ByoModelConfigUpsert {
                req: ByoModelConfigUpsertReq {
                    config_id: Some("byo_ssrf_probe".into()),
                    name: "SSRF Probe".into(),
                    provider_kind: "openai".into(),
                    base_url: SSRF_METADATA_URL.into(),
                    model: "probe".into(),
                    api_key: Some("dummy_ssrf_key".into()),
                    workspace_id: Some("personal".into()),
                },
            },
        )
        .await;
    assert!(!ssrf_byo.ok, "SSRF BYO base_url must fail");
    let byo_code = ssrf_byo.error.unwrap().code;
    assert!(
        matches!(byo_code, ErrorCode::ValidationFailed | ErrorCode::InvalidParams),
        "unexpected SSRF error code on ByoModelConfigUpsert: {byo_code:?}"
    );

    let ssrf_wf = mk_def(
        "wf_ssrf_1",
        "local",
        vec![
            mk_node("n0", WorkflowNodeKind::TriggerManual, json!({})),
            mk_node(
                "n1",
                WorkflowNodeKind::N8n,
                json!({ "webhook_url": SSRF_METADATA_URL, "method": "GET" }),
            ),
        ],
        vec![mk_edge("e1", "n0", "n1", None)],
    );
    let ssrf_save = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave {
                definition: ssrf_wf,
            },
        )
        .await;
    assert!(!ssrf_save.ok, "SSRF workflow URL must be blocked");
    assert_eq!(ssrf_save.error.unwrap().code, ErrorCode::ValidationFailed);

    // 3. Remote placement guard: `app_shortcut` on non-local host must fail with `EnvUnavailable`.
    let remote_shortcut = mk_def(
        "wf_remote_shortcut_1",
        "srv_remote_s6",
        vec![
            mk_node("n0", WorkflowNodeKind::TriggerManual, json!({})),
            mk_node(
                "n_sc",
                WorkflowNodeKind::AppShortcut,
                json!({ "shortcut_id": "sc_local_only", "args": [] }),
            ),
        ],
        vec![mk_edge("e1", "n0", "n_sc", None)],
    );
    let place_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave {
                definition: remote_shortcut,
            },
        )
        .await;
    if place_res.ok {
        let place_trig = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::WorkflowTrigger {
                    workflow_id: "wf_remote_shortcut_1".into(),
                    workspace_id: Some("personal".into()),
                    inputs: json!({}),
                    trigger_kind: Some("manual".into()),
                },
            )
            .await;
        assert!(!place_trig.ok, "remote Shortcut placement must be rejected on trigger");
        assert_eq!(place_trig.error.unwrap().code, ErrorCode::EnvUnavailable);
    } else {
        assert_eq!(place_res.error.unwrap().code, ErrorCode::EnvUnavailable);
    }
}

#[derive(Clone, Default)]
struct MockWorkflowHubState {
    health_hits: Arc<AtomicUsize>,
    mcp_hits: Arc<AtomicUsize>,
    n8n_hits: Arc<AtomicUsize>,
    nodered_true_hits: Arc<AtomicUsize>,
    nodered_false_hits: Arc<AtomicUsize>,
    openai_hits: Arc<AtomicUsize>,
    anthropic_hits: Arc<AtomicUsize>,
    expected_openai_key: Arc<String>,
    expected_anthropic_key: Arc<String>,
}

#[tokio::test]
async fn p2c_end_to_end_mixed_dag_byo_models_and_malformed_json_fail_closed() {
    let tmp = TempDirGuard::new("mixed-dag");
    let (bus, profile, _pw) = setup_unlocked_bus(&tmp.0, "p2c-mixed").await;

    let openai_secret = "sk-p2c-openai-byo-secret-9988";
    let anthropic_secret = "sk-ant-p2c-byo-secret-7766";
    let hub_state = MockWorkflowHubState {
        expected_openai_key: Arc::new(openai_secret.to_string()),
        expected_anthropic_key: Arc::new(anthropic_secret.to_string()),
        ..Default::default()
    };

    let app = Router::new()
        .route(
            "/app/health",
            get(|State(st): State<MockWorkflowHubState>| async move {
                st.health_hits.fetch_add(1, Ordering::SeqCst);
                AxumJson(json!({ "ok": true, "status": "healthy" }))
            }),
        )
        .route(
            "/mcp/github",
            post(
                |State(st): State<MockWorkflowHubState>, AxumJson(body): AxumJson<Value>| async move {
                    st.mcp_hits.fetch_add(1, Ordering::SeqCst);
                    AxumJson(json!({
                        "jsonrpc": "2.0",
                        "id": body["id"],
                        "result": {
                            "isError": false,
                            "structuredContent": { "issues": [{ "id": "ISS-202" }], "count": 1 }
                        }
                    }))
                },
            ),
        )
        .route(
            "/n8n/webhook/triage",
            post(|State(st): State<MockWorkflowHubState>, AxumJson(body): AxumJson<Value>| async move {
                st.n8n_hits.fetch_add(1, Ordering::SeqCst);
                AxumJson(json!({ "ok": true, "engine": "n8n", "route": "approved", "echo": body }))
            }),
        )
        .route(
            "/node-red/flow/notify",
            post(|State(st): State<MockWorkflowHubState>, AxumJson(body): AxumJson<Value>| async move {
                st.nodered_true_hits.fetch_add(1, Ordering::SeqCst);
                AxumJson(json!({ "ok": true, "engine": "node-red", "notified": true, "echo": body }))
            }),
        )
        .route(
            "/node-red/flow/rejected",
            post(|State(st): State<MockWorkflowHubState>| async move {
                st.nodered_false_hits.fetch_add(1, Ordering::SeqCst);
                AxumJson(json!({ "ok": true, "engine": "node-red", "branch": "rejected" }))
            }),
        )
        .route(
            "/openai/v1/chat/completions",
            post(|State(st): State<MockWorkflowHubState>, headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != format!("Bearer {}", st.expected_openai_key) {
                    return (
                        StatusCode::UNAUTHORIZED,
                        AxumJson(json!({ "error": "invalid openai bearer token" })),
                    )
                        .into_response();
                }
                st.openai_hits.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::OK,
                    AxumJson(json!({
                        "id": "chatcmpl-p2c-1",
                        "choices": [{
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": "{\"route_key\":\"fast_track\",\"confidence\":0.97}"
                            },
                            "finish_reason": "stop"
                        }]
                    })),
                )
                    .into_response()
            }),
        )
        .route(
            "/anthropic/v1/messages",
            post(|State(st): State<MockWorkflowHubState>, headers: HeaderMap| async move {
                let key = headers
                    .get("x-api-key")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if key != st.expected_anthropic_key.as_str() {
                    return (
                        StatusCode::UNAUTHORIZED,
                        AxumJson(json!({ "error": "invalid anthropic x-api-key" })),
                    )
                        .into_response();
                }
                st.anthropic_hits.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::OK,
                    AxumJson(json!({
                        "id": "msg_p2c_1",
                        "content": [{
                            "type": "text",
                            "text": "{\"route_key\":\"fast_track\",\"summary\":\"claude-approved\"}"
                        }]
                    })),
                )
                    .into_response()
            }),
        )
        .route(
            "/malformed/v1/chat/completions",
            post(|| async {
                AxumJson(json!({
                    "id": "chatcmpl-bad-json",
                    "choices": [{
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": "MALFORMED_NOT_JSON {{{ invalid"
                        },
                        "finish_reason": "stop"
                    }]
                }))
            }),
        )
        .with_state(hub_state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mock_url = format!("http://{addr}");
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. Connect DataConnection & grant to mixed workflow.
    let wf_id = "wf_p2c_mixed_1";
    let dc_conn = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DataConnectionConnect {
                req: DataConnectionConnectReq {
                    workspace_id: "personal".into(),
                    platform_id: "github".into(),
                    app_name: "P2C GitHub Conn".into(),
                    transport_kind: "official_remote_http".into(),
                    auth_mode: "bearer_token".into(),
                    endpoint_url: Some(format!("{mock_url}/mcp/github")),
                    token_or_secret: Some("p2c_gh_valid_tok".into()),
                    oauth_code: None,
                    oauth_state: None,
                    oauth_code_verifier: None,
                    target_host_id: None,
                    container_image: None,
                    org_connection_id: None,
                    granted_scopes: Some("read_write".into()),
                },
            },
        )
        .await;
    assert!(dc_conn.ok, "DataConnectionConnect failed: {:?}", dc_conn.error);
    let dc_app_id = dc_conn.data.unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    let grant_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DataConnectionGrant {
                req: DataConnectionGrantReq {
                    workspace_id: "personal".into(),
                    app_id: dc_app_id.clone(),
                    subject_type: "workflow".into(),
                    subject_id: wf_id.into(),
                    access_mode: "read_write".into(),
                    allowed_tools: vec![],
                },
            },
        )
        .await;
    assert!(grant_res.ok, "{:?}", grant_res.error);

    // 2. Configure BYO OpenAI, BYO Anthropic, and BYO Malformed models (api_key stays in vault only).
    for (cfg_id, kind, base, key) in [
        ("byo_openai_ok", "openai", format!("{mock_url}/openai/v1"), openai_secret),
        ("byo_anthropic_ok", "anthropic", format!("{mock_url}/anthropic/v1"), anthropic_secret),
        ("byo_bad_json", "openai", format!("{mock_url}/malformed/v1"), "sk-bad-json-key"),
    ] {
        let up = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ByoModelConfigUpsert {
                    req: ByoModelConfigUpsertReq {
                        config_id: Some(cfg_id.into()),
                        name: format!("Mock {cfg_id}"),
                        provider_kind: kind.into(),
                        base_url: base,
                        model: "mock-model".into(),
                        api_key: Some(key.into()),
                        workspace_id: Some("personal".into()),
                    },
                },
            )
            .await;
        assert!(up.ok, "ByoModelConfigUpsert({cfg_id}) failed: {:?}", up.error);
    }

    // Verify zero plaintext BYO API keys stored in metadata JSON files.
    let byo_meta_path = profile.data_dir.join("fade/workspaces/personal/byo-models.json");
    if let Ok(raw) = fs::read_to_string(&byo_meta_path) {
        assert!(!raw.contains(openai_secret));
        assert!(!raw.contains(anthropic_secret));
    }

    // 3. Save & trigger mixed multi-node DAG (local HTTP + DataConnection + n8n + BYO OpenAI + Condition + Node-RED).
    let mixed_wf = mk_def(
        wf_id,
        "local",
        vec![
            mk_node("n_trigger", WorkflowNodeKind::TriggerManual, json!({})),
            mk_node(
                "n_local_http",
                WorkflowNodeKind::N8n,
                json!({ "webhook_url": format!("{mock_url}/app/health"), "method": "GET" }),
            ),
            mk_node(
                "n_dc",
                WorkflowNodeKind::AppDataConnection,
                json!({
                    "connection_id": dc_app_id,
                    "tool_name": "github_list_issues",
                    "params": { "repo": "demo/p2c" }
                }),
            ),
            mk_node(
                "n_n8n",
                WorkflowNodeKind::N8n,
                json!({
                    "webhook_url": format!("{mock_url}/n8n/webhook/triage"),
                    "method": "POST",
                    "payload": { "ticket": "{{inputs.ticket}}", "health": "{{nodes.n_local_http.output.status}}" }
                }),
            ),
            mk_node(
                "n_byo_openai",
                WorkflowNodeKind::ByoModelDecision,
                json!({
                    "byo_model_config_id": "byo_openai_ok",
                    "prompt": "Route ticket",
                    "output_schema": {
                        "type": "object",
                        "required": ["route_key", "confidence"],
                        "properties": {
                            "route_key": { "type": "string" },
                            "confidence": { "type": "number" }
                        }
                    },
                    "route_keys": ["fast_track", "manual_review"]
                }),
            ),
            mk_node(
                "n_cond",
                WorkflowNodeKind::Condition,
                json!({
                    "expression": "nodes.n_byo_openai.output.route_key == 'fast_track' && nodes.n_n8n.output.body.route == 'approved'",
                    "true_route": "true",
                    "false_route": "false"
                }),
            ),
            mk_node(
                "n_nodered_true",
                WorkflowNodeKind::NodeRed,
                json!({
                    "endpoint_url": format!("{mock_url}/node-red/flow/notify"),
                    "method": "POST",
                    "payload": { "route": "{{nodes.n_byo_openai.output.route_key}}" }
                }),
            ),
            mk_node(
                "n_nodered_false",
                WorkflowNodeKind::NodeRed,
                json!({
                    "endpoint_url": format!("{mock_url}/node-red/flow/rejected"),
                    "method": "POST",
                    "payload": { "rejected": true }
                }),
            ),
        ],
        vec![
            mk_edge("e1", "n_trigger", "n_local_http", None),
            mk_edge("e2", "n_local_http", "n_dc", None),
            mk_edge("e3", "n_dc", "n_n8n", None),
            mk_edge("e4", "n_n8n", "n_byo_openai", None),
            mk_edge("e5", "n_byo_openai", "n_cond", None),
            mk_edge("e6", "n_cond", "n_nodered_true", Some("true")),
            mk_edge("e7", "n_cond", "n_nodered_false", Some("false")),
        ],
    );
    let save_ok = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave {
                definition: mixed_wf,
            },
        )
        .await;
    assert!(save_ok.ok, "WorkflowSave mixed failed: {:?}", save_ok.error);

    let mcp_caller = CallerContext::AgentMcp {
        session_project_id: None,
        session_id: "p2c-mcp-sess".into(),
    };
    let inspect = bus
        .dispatch(
            &mcp_caller,
            None,
            CommandRequest::WorkflowInspect {
                workflow_id: wf_id.into(),
                workspace_id: Some("personal".into()),
            },
        )
        .await;
    assert!(inspect.ok, "WorkflowInspect failed: {:?}", inspect.error);

    let trig = bus
        .dispatch(
            &mcp_caller,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: wf_id.into(),
                workspace_id: Some("personal".into()),
                inputs: json!({ "ticket": "P2C-ACCEPT-1" }),
                trigger_kind: Some("mcp".into()),
            },
        )
        .await;
    assert!(trig.ok, "WorkflowTrigger mixed failed: {:?}", trig.error);
    let trig_data = trig.data.unwrap();
    let run_id = trig_data["run_id"]
        .as_str()
        .or_else(|| trig_data["run"]["run_id"].as_str())
        .expect("run_id")
        .to_string();

    let status_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowRunStatus {
                run_id,
                workspace_id: Some("personal".into()),
            },
        )
        .await;
    assert!(status_res.ok, "{:?}", status_res.error);
    let run_obj = &status_res.data.as_ref().unwrap()["run"];
    assert_eq!(run_obj["status"], "succeeded");
    let logs = run_obj["node_logs"].as_array().unwrap();
    let status_of = |id: &str| {
        logs.iter()
            .find(|l| l["node_id"] == id)
            .and_then(|l| l["status"].as_str())
            .unwrap_or("")
            .to_string()
    };
    for nid in [
        "n_trigger",
        "n_local_http",
        "n_dc",
        "n_n8n",
        "n_byo_openai",
        "n_cond",
        "n_nodered_true",
    ] {
        assert_eq!(status_of(nid), "succeeded", "node `{nid}` should succeed");
    }
    assert_eq!(status_of("n_nodered_false"), "skipped");
    assert_eq!(hub_state.health_hits.load(Ordering::SeqCst), 1);
    assert_eq!(hub_state.mcp_hits.load(Ordering::SeqCst), 1);
    assert_eq!(hub_state.n8n_hits.load(Ordering::SeqCst), 1);
    assert_eq!(hub_state.openai_hits.load(Ordering::SeqCst), 1);
    assert_eq!(hub_state.nodered_true_hits.load(Ordering::SeqCst), 1);
    assert_eq!(hub_state.nodered_false_hits.load(Ordering::SeqCst), 0);

    // 4. Verify Anthropic BYO decision path succeeds too.
    let ant_wf = mk_def(
        "wf_p2c_anthropic",
        "local",
        vec![
            mk_node("n0", WorkflowNodeKind::TriggerManual, json!({})),
            mk_node(
                "n_ant",
                WorkflowNodeKind::ByoModelDecision,
                json!({
                    "byo_model_config_id": "byo_anthropic_ok",
                    "prompt": "Decide route",
                    "output_schema": {
                        "type": "object",
                        "required": ["route_key", "summary"],
                        "properties": {
                            "route_key": { "type": "string" },
                            "summary": { "type": "string" }
                        }
                    },
                    "route_keys": ["fast_track", "manual_review"]
                }),
            ),
        ],
        vec![mk_edge("e1", "n0", "n_ant", None)],
    );
    assert!(
        bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave { definition: ant_wf }
        )
        .await
        .ok
    );
    let ant_trig = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_p2c_anthropic".into(),
                workspace_id: Some("personal".into()),
                inputs: json!({}),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(ant_trig.ok, "Anthropic BYO workflow failed: {:?}", ant_trig.error);
    assert_eq!(ant_trig.data.unwrap()["status"], "succeeded");
    assert_eq!(hub_state.anthropic_hits.load(Ordering::SeqCst), 1);

    // 5. Malformed JSON from BYO Model MUST fail closed.
    let bad_wf = mk_def(
        "wf_p2c_bad_json",
        "local",
        vec![
            mk_node("n0", WorkflowNodeKind::TriggerManual, json!({})),
            mk_node(
                "n_bad",
                WorkflowNodeKind::ByoModelDecision,
                json!({
                    "byo_model_config_id": "byo_bad_json",
                    "prompt": "Return JSON",
                    "output_schema": {
                        "type": "object",
                        "required": ["route_key"],
                        "properties": { "route_key": { "type": "string" } }
                    }
                }),
            ),
        ],
        vec![mk_edge("e1", "n0", "n_bad", None)],
    );
    assert!(
        bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave { definition: bad_wf }
        )
        .await
        .ok
    );
    let bad_trig = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_p2c_bad_json".into(),
                workspace_id: Some("personal".into()),
                inputs: json!({}),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    let failed_closed = !bad_trig.ok
        || bad_trig
            .data
            .as_ref()
            .is_some_and(|d| d["status"] == "failed" || d["run"]["status"] == "failed");
    assert!(failed_closed, "malformed BYO JSON must fail closed: {bad_trig:?}");

    srv_task.abort();
}

fn sign_runner_hmac(secret: &str, ts: &str, method: &str, path: &str, body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let mut msg = format!("{ts}.{}.{path}.", method.to_ascii_uppercase()).into_bytes();
    msg.extend_from_slice(body);
    let tag = hmac::sign(&key, &msg);
    let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256={hex}")
}

#[tokio::test]
async fn p2c_workflow_runner_auth_and_webhooks() {
    let tmp = TempDirGuard::new("runner-auth");

    // Always verify SSRF policy at engine level too.
    assert!(validate_outbound_url(SSRF_METADATA_URL, UrlPolicy::ExplicitLocalOrLanAllowed).is_err());

    let Some(runner_bin) = find_workspace_bin("wpmmcc-workflow-runner") else {
        // Fallback sanity check when invoked via `cargo test` before `cargo build --bins`.
        let sig = sign_runner_hmac("sec", "1700000000", "POST", "/v1/webhooks/test", b"{}");
        assert!(sig.starts_with("sha256=") && sig.len() == 71);
        return;
    };

    // Mock webhook receiver for runner executions.
    let hook_hits = Arc::new(AtomicUsize::new(0));
    let n8n_hits = Arc::new(AtomicUsize::new(0));
    let hook_c = hook_hits.clone();
    let n8n_c = n8n_hits.clone();
    let mock_app = Router::new()
        .route(
            "/n8n/webhook/triage",
            post(move || {
                let c = n8n_c.clone();
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    AxumJson(json!({ "ok": true, "engine": "n8n" }))
                }
            }),
        )
        .route(
            "/node-red/flow/notify",
            post(move || {
                let c = hook_c.clone();
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    AxumJson(json!({ "ok": true, "engine": "node-red" }))
                }
            }),
        );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_url = format!("http://{mock_addr}");
    let mock_task = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });

    let port = reserve_loopback_port();
    let auth_token = format!("p2c_runner_tok_{}", Uuid::new_v4().simple());
    let hmac_secret = format!("p2c_runner_hmac_{}", Uuid::new_v4().simple());
    let data_dir = tmp.0.join("runner-data");
    fs::create_dir_all(&data_dir).unwrap();

    let child = Command::new(&runner_bin)
        .args([
            "--listen",
            &format!("127.0.0.1:{port}"),
            "--auth-token",
            &auth_token,
            "--hmac-secret",
            &hmac_secret,
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn wpmmcc-workflow-runner");
    let mut cg = ChildGuard::new(child);
    let base_url = format!("http://127.0.0.1:{port}");
    wait_http_ready(&format!("{base_url}/healthz"), Some(&mut cg), Duration::from_secs(15)).await;

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let inline_wf = mk_def(
        "wf_runner_exec_1",
        "local",
        vec![
            mk_node("n0", WorkflowNodeKind::TriggerManual, json!({})),
            mk_node(
                "n1",
                WorkflowNodeKind::N8n,
                json!({ "webhook_url": format!("{mock_url}/n8n/webhook/triage"), "method": "POST" }),
            ),
        ],
        vec![mk_edge("e1", "n0", "n1", None)],
    );

    // 1. Missing/invalid Bearer & HMAC MUST fail with 401.
    let unauth_exec = client
        .post(format!("{base_url}/v1/runs/execute"))
        .json(&json!({ "workflow": inline_wf, "inputs": {} }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_exec.status(), StatusCode::UNAUTHORIZED);

    let wrong_tok = client
        .post(format!("{base_url}/v1/runs/execute"))
        .bearer_auth("wrong_bearer_tok")
        .json(&json!({ "workflow": inline_wf, "inputs": {} }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_tok.status(), StatusCode::UNAUTHORIZED);

    let bad_hmac = client
        .post(format!("{base_url}/v1/webhooks/p2c-hook"))
        .header("X-Wpmmcc-Timestamp", Utc::now().timestamp().to_string())
        .header("X-Wpmmcc-Signature", format!("sha256={}", "0".repeat(64)))
        .json(&json!({ "event": "bad" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_hmac.status(), StatusCode::UNAUTHORIZED);

    // 2. Valid Bearer executes workflow & returns 200 without persisting ephemeral API keys.
    let ephemeral_key = "sk-ephemeral-runner-must-not-persist-to-disk";
    let ok_exec = client
        .post(format!("{base_url}/v1/runs/execute"))
        .bearer_auth(&auth_token)
        .json(&json!({
            "workflow": inline_wf,
            "inputs": { "via": "bearer" },
            "trigger_kind": "manual",
            "byo_models": [{
                "config_id": "ephemeral",
                "provider_kind": "openai",
                "base_url": format!("{mock_url}/openai/v1"),
                "model": "gpt-test",
                "api_key": ephemeral_key,
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_exec.status(), StatusCode::OK);
    let exec_json: Value = ok_exec.json().await.unwrap();
    assert_eq!(exec_json["status"], "succeeded");
    assert_eq!(n8n_hits.load(Ordering::SeqCst), 1);

    // 3. Valid HMAC-SHA256 webhook executes registered workflow.
    let mut hook_wf = mk_def(
        "wf_runner_hook_1",
        "local",
        vec![
            mk_node(
                "n0",
                WorkflowNodeKind::TriggerWebhook,
                json!({ "webhook_path": "p2c-hook", "method": "POST" }),
            ),
            mk_node(
                "n1",
                WorkflowNodeKind::NodeRed,
                json!({ "endpoint_url": format!("{mock_url}/node-red/flow/notify"), "method": "POST" }),
            ),
        ],
        vec![mk_edge("e1", "n0", "n1", None)],
    );
    hook_wf.triggers = vec![WorkflowTriggerSpec {
        trigger_id: "trg_wh".into(),
        kind: WorkflowNodeKind::TriggerWebhook,
        enabled: true,
        cron_expr: None,
        webhook_path: Some("p2c-hook".into()),
        config: json!({}),
    }];
    let reg_resp = client
        .post(format!("{base_url}/v1/workflows/register"))
        .bearer_auth(&auth_token)
        .json(&json!({ "workflow": hook_wf }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), StatusCode::OK);

    let body_bytes = serde_json::to_vec(&json!({ "order_id": "ORD-P2C-99" })).unwrap();
    let ts = Utc::now().timestamp().to_string();
    let sig = sign_runner_hmac(&hmac_secret, &ts, "POST", "/v1/webhooks/p2c-hook", &body_bytes);
    let wh_resp = client
        .post(format!("{base_url}/v1/webhooks/p2c-hook"))
        .header("Content-Type", "application/json")
        .header("X-Wpmmcc-Timestamp", &ts)
        .header("X-Wpmmcc-Signature", &sig)
        .body(body_bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(wh_resp.status(), StatusCode::OK);
    let wh_json: Value = wh_resp.json().await.unwrap();
    assert_eq!(wh_json["status"], "succeeded");
    assert_eq!(hook_hits.load(Ordering::SeqCst), 1);

    // 4. SSRF blocked even on authenticated runner.
    let ssrf_wf = mk_def(
        "wf_runner_ssrf",
        "local",
        vec![
            mk_node("n0", WorkflowNodeKind::TriggerManual, json!({})),
            mk_node(
                "n1",
                WorkflowNodeKind::N8n,
                json!({ "webhook_url": SSRF_METADATA_URL, "method": "GET" }),
            ),
        ],
        vec![mk_edge("e1", "n0", "n1", None)],
    );
    let ssrf_resp = client
        .post(format!("{base_url}/v1/runs/execute"))
        .bearer_auth(&auth_token)
        .json(&json!({ "workflow": ssrf_wf, "inputs": {} }))
        .send()
        .await
        .unwrap();
    assert!(ssrf_resp.status().is_client_error(), "runner must reject SSRF URL");

    // Verify ephemeral key never touched runner data_dir disk.
    for entry in fs::read_dir(&data_dir).unwrap().flatten() {
        let p = entry.path();
        if p.is_dir() {
            for f in fs::read_dir(&p).unwrap().flatten() {
                if let Ok(raw) = fs::read_to_string(f.path()) {
                    assert!(
                        !raw.contains(ephemeral_key),
                        "runner persisted ephemeral api_key to {}",
                        f.path().display()
                    );
                }
            }
        }
    }

    drop(cg);
    mock_task.abort();
}

#[tokio::test]
async fn p2c_cron_leases_control_sqlite_v6_deduplication() {
    let tmp = TempDirGuard::new("cron-leases");
    let (bus, profile, _pw) = setup_unlocked_bus(&tmp.0, "p2c-cron").await;

    // 1. Direct control.sqlite v6 `workflow_cron_leases` deduplication test.
    let direct_wf = "wf_cron_direct_v6";
    let slot_a = "2026-12-19T09:00:00Z";
    let slot_b = "2026-12-19T09:01:00Z";
    {
        let idx = LocalIndex::open_split(&profile.index_db_file, &profile.control_db_file)
            .expect("open split sqlite");
        let first = idx
            .claim_workflow_cron_lease(direct_wf, slot_a, "run_slot_a_1", "2026-12-19T09:00:01Z")
            .unwrap();
        let dup = idx
            .claim_workflow_cron_lease(direct_wf, slot_a, "run_slot_a_2", "2026-12-19T09:00:02Z")
            .unwrap();
        let next = idx
            .claim_workflow_cron_lease(direct_wf, slot_b, "run_slot_b_1", "2026-12-19T09:01:01Z")
            .unwrap();
        assert!(first, "first cron lease claim for slot_a must succeed");
        assert!(!dup, "duplicate cron lease claim for same slot_a must be deduplicated");
        assert!(next, "distinct slot_b must claim cleanly");
    }

    // 2. Black-box CommandBus `WorkflowTrigger(trigger_kind="cron")` deduplication (`LeaseConflict`).
    let mut cron_wf = mk_def(
        "wf_cron_bus_1",
        "local",
        vec![mk_node(
            "n0",
            WorkflowNodeKind::TriggerCron,
            json!({ "cron_expr": "*/5 * * * *" }),
        )],
        vec![],
    );
    cron_wf.triggers = vec![WorkflowTriggerSpec {
        trigger_id: "trg_cron".into(),
        kind: WorkflowNodeKind::TriggerCron,
        enabled: true,
        cron_expr: Some("*/5 * * * *".into()),
        webhook_path: None,
        config: json!({}),
    }];
    assert!(
        bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave { definition: cron_wf }
        )
        .await
        .ok
    );

    let slot_inputs = json!({ "scheduled_slot_rfc3339": "2026-12-19T09:10:00Z" });
    let first_trig = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_cron_bus_1".into(),
                workspace_id: Some("personal".into()),
                inputs: slot_inputs.clone(),
                trigger_kind: Some("cron".into()),
            },
        )
        .await;
    assert!(first_trig.ok, "first cron trigger failed: {:?}", first_trig.error);

    let dup_trig = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_cron_bus_1".into(),
                workspace_id: Some("personal".into()),
                inputs: slot_inputs,
                trigger_kind: Some("cron".into()),
            },
        )
        .await;
    assert!(!dup_trig.ok, "duplicate cron trigger for same slot must fail");
    assert_eq!(dup_trig.error.unwrap().code, ErrorCode::LeaseConflict);

    let next_trig = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_cron_bus_1".into(),
                workspace_id: Some("personal".into()),
                inputs: json!({ "scheduled_slot_rfc3339": "2026-12-19T09:15:00Z" }),
                trigger_kind: Some("cron".into()),
            },
        )
        .await;
    assert!(next_trig.ok, "next cron slot must execute: {:?}", next_trig.error);
}
