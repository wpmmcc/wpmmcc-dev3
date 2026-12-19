//! Phase 3 Batch 2 Track 2B-Workflow acceptance tests (`F05`/`F06`/`F07` — `V26`/`V27`/`V28`).
//!
//! Covers:
//! - V26 (F05): Decoupled `WorkflowRun` vs `WorkflowManage` + Immutable Published Revisions:
//!   - Role with `WorkflowRun` ONLY (`FadeOrgRole::Tester`, no `WorkflowManage`) is DENIED
//!     `workflow.save` (`AuthScopeViolation`) while succeeding on `workflow.list`, `workflow.get`,
//!     and `workflow.trigger` on an already-saved workflow without any save step;
//!   - Every `workflow.save` computes deterministic `definition_sha256` and assigns/increments
//!     `revision_id` (`rev_<n>_<sha8>`);
//!   - Run records lock `definition_sha256` & `revision_id` in `control.sqlite`, and updating the
//!     workflow afterwards NEVER alters historical runs' recorded revision/digest or historical
//!     revision snapshot!
//! - V27 (F06): Async Durable Acceptance + Real Cancel Confirmation + Paginated Run History:
//!   - `workflow.trigger` with `{"__async": true}` persists initial run BEFORE node execution and
//!     returns `run_id` immediately;
//!   - Local in-flight cancel confirms stop (`status: "cancelled", cancelled: true`) and prevents
//!     downstream side effects;
//!   - Cancelling an already-`"succeeded"` run NEVER overwrites it to `"cancelled"` (returns
//!     `already_terminal: true, cancelled: false, status: "succeeded"`);
//!   - Cancelling a run on an unreachable or 5xx remote runner transitions to
//!     `"cancel_pending_reconcile"` (`cancelled: false`), NOT `"cancelled"`, and reconciles to
//!     the true terminal state once remote returns terminal;
//!   - Paginated run history (`list_workflow_runs_paged` + `workflow.list` / `workflow.get`
//!     `runs`, `has_more`, `next_offset`).
//! - V28 (F07): Multi-Workspace Scoped Cron Leases + Fail-Closed Runner Persistence:
//!   - Workspace A (`personal`) and Workspace B (`org` workspace) with identical
//!     `workflow_id = "wf_daily"` on the same cron slot BOTH claim their own scoped lease cleanly,
//!     while duplicate delivery in Workspace A (and Workspace B) is deduped (`LeaseConflict`);
//!   - Standalone `wpmmcc-workflow-runner` with an unwritable `data_dir` fails closed with HTTP
//!     `503 PERSISTENCE_FAILED` BEFORE executing nodes (0 side-effect HTTP hits!).

use std::collections::HashSet;
use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use axum::{
    Json as AxumJson, Router,
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::Utc;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use uuid::Uuid;

use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{
    CommandRequest, ErrorCode, FadeAction, FadeDeviceRecord, FadeLicenseState, FadeOrgMemberGrant,
    FadeOrgRole, PERSONAL_WORKSPACE_ID, WORKFLOW_DEFINITION_SCHEMA_VERSION, WorkflowDefinition,
    WorkflowEdge, WorkflowNode, WorkflowNodeKind, WorkflowRunRecord, WorkflowTriggerSpec,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-p3-b2-wf-{label}-{}",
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
    let fname = if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_string()
    };
    let locate = || -> Option<PathBuf> {
        if let Ok(exe) = std::env::current_exe() {
            for ancestor in exe.ancestors().skip(1) {
                let cand = ancestor.join(&fname);
                if cand.is_file() {
                    return Some(cand);
                }
                if ancestor.file_name().is_some_and(|n| n == "target") {
                    for sub in ["debug", "release"] {
                        let c = ancestor.join(sub).join(&fname);
                        if c.is_file() {
                            return Some(c);
                        }
                    }
                    break;
                }
            }
        }
        let ws_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent()?.parent()?;
        for sub in ["debug", "release"] {
            let c = ws_root.join("target").join(sub).join(&fname);
            if c.is_file() {
                return Some(c);
            }
        }
        None
    };
    if let Some(found) = locate() {
        return Some(found);
    }
    let cargo_bin = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let _ = Command::new(cargo_bin)
        .args(["build", "-p", stem, "--bin", stem])
        .status();
    locate()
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
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    panic!("timed out waiting for {url}: {last_err}");
}

async fn setup_unlocked_bus(home: &Path, profile_name: &str) -> (CommandBus, ProfileConfig) {
    let profile = ProfileConfig::resolve_with_home(home, Some(profile_name));
    let bus = CommandBus::new(profile.clone());
    let master_pw = format!("P3B2-Vault-{}", Uuid::new_v4().simple());
    let set_pw = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::VaultSetMasterPassword {
                current_passphrase: None,
                new_passphrase: master_pw,
                idle_lock_secs: Some(900),
            },
        )
        .await;
    assert!(
        set_pw.ok,
        "VaultSetMasterPassword failed: {:?}",
        set_pw.error
    );
    (bus, profile)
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
    workspace_id: &str,
    target_host: &str,
    nodes: Vec<WorkflowNode>,
    edges: Vec<WorkflowEdge>,
    triggers: Vec<WorkflowTriggerSpec>,
) -> WorkflowDefinition {
    let now = Utc::now().to_rfc3339();
    WorkflowDefinition {
        schema_version: WORKFLOW_DEFINITION_SCHEMA_VERSION,
        workflow_id: workflow_id.into(),
        workspace_id: workspace_id.into(),
        name: format!("Workflow {workflow_id}"),
        description: "Phase 3 Batch 2 workflow test".into(),
        nodes,
        edges,
        triggers,
        target_execution_host: target_host.into(),
        created_at: now.clone(),
        updated_at: now,
    }
}

#[derive(Clone)]
struct MockOrgServerState {
    org_id: String,
    inst_id: String,
    pubkey_b64: String,
    member: Arc<StdMutex<FadeOrgMemberGrant>>,
    device_id: Arc<StdMutex<String>>,
}

async fn spawn_mock_org_server(
    org_id: &str,
    inst_id: &str,
    initial_member: FadeOrgMemberGrant,
) -> (
    String,
    Arc<StdMutex<FadeOrgMemberGrant>>,
    tokio::task::JoinHandle<()>,
) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pubkey_b64 = B64.encode(kp.public_key().as_ref());

    let member_slot = Arc::new(StdMutex::new(initial_member));
    let state = MockOrgServerState {
        org_id: org_id.to_string(),
        inst_id: inst_id.to_string(),
        pubkey_b64,
        member: member_slot.clone(),
        device_id: Arc::new(StdMutex::new(String::new())),
    };

    let app = Router::new()
        .route(
            "/v1/org/auth/login",
            post(
                |State(st): State<MockOrgServerState>, AxumJson(body): AxumJson<Value>| async move {
                    let dev_id = body["device_id"].as_str().unwrap_or("").to_string();
                    *st.device_id.lock().unwrap() = dev_id.clone();
                    let mut m = st.member.lock().unwrap().clone();
                    m.authorized_device_ids = vec![dev_id];
                    AxumJson(json!({
                        "ok": true,
                        "access_token": "org_tok_p3_b2",
                        "organization_id": st.org_id,
                        "org_instance_id": st.inst_id,
                        "organization_name": "Phase3 Test Org",
                        "org_public_key_b64": st.pubkey_b64,
                        "license_state": FadeLicenseState::Active,
                        "member": m,
                    }))
                },
            ),
        )
        .route(
            "/v1/org/devices/register",
            post(
                |State(st): State<MockOrgServerState>, AxumJson(body): AxumJson<Value>| async move {
                    let dev_id = body["device_id"].as_str().unwrap_or("").to_string();
                    let member_id = st.member.lock().unwrap().member_id.clone();
                    let dev = FadeDeviceRecord {
                        device_id: dev_id,
                        organization_id: st.org_id.clone(),
                        member_id,
                        device_label: "P3B2 Desktop".into(),
                        platform_os: "macos-aarch64".into(),
                        status: "active".into(),
                        local_exec_authorized: true,
                        offline_lease_allowed: false,
                        offline_lease_ttl_hours: 24,
                        last_seen_at: Utc::now().to_rfc3339(),
                    };
                    AxumJson(json!({ "ok": true, "device": dev }))
                },
            ),
        )
        .route(
            "/v1/org/offline-leases/issue",
            post(|| async { AxumJson(json!({ "ok": false })) }),
        )
        .route(
            "/v1/org/revocations/poll",
            get(|| async { AxumJson(json!({ "ok": true, "revocations": [] })) }),
        )
        .route(
            "/v1/org/auth/me",
            get(|State(st): State<MockOrgServerState>| async move {
                let dev_id = st.device_id.lock().unwrap().clone();
                let mut m = st.member.lock().unwrap().clone();
                m.authorized_device_ids = vec![dev_id.clone()];
                AxumJson(json!({
                    "ok": true,
                    "org_instance_id": st.inst_id,
                    "organization_id": st.org_id,
                    "device_id": dev_id,
                    "member": m,
                    "license_state": FadeLicenseState::Active,
                    "offline_allowed": false,
                    "policy_version": m.policy_version,
                }))
            }),
        )
        .route(
            "/v1/org/projects",
            get(|| async { AxumJson(json!({ "ok": true, "projects": [] })) }),
        )
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), member_slot, handle)
}

#[tokio::test]
async fn v26_f05_workflow_run_decoupled_from_manage_and_immutable_revisions() {
    let tmp = TempDirGuard::new("v26-f05");
    let (bus, _profile) = setup_unlocked_bus(&tmp.0, "v26-f05").await;
    let now = Utc::now().to_rfc3339();

    let dev_member = FadeOrgMemberGrant {
        member_id: "mem_dev_v26".into(),
        org_instance_id: "inst_v26".into(),
        organization_id: "org_v26".into(),
        login_handle: "dev@example.invalid".into(),
        display_name: "Dev Author".into(),
        department_id: None,
        role: FadeOrgRole::Developer,
        status: "active".into(),
        extra_actions: vec![],
        denied_actions: vec![],
        granted_project_ids: vec![],
        export_authorized_project_ids: vec![],
        granted_host_ids: vec![],
        granted_app_ids: vec![],
        authorized_device_ids: vec![],
        policy_version: 1,
        updated_at: now.clone(),
    };

    let (org_url, member_slot, srv_handle) =
        spawn_mock_org_server("org_v26", "inst_v26", dev_member).await;

    let conn = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: org_url,
                login_handle: "dev@example.invalid".into(),
                password: "test-password".into(),
                device_label: Some("V26 Test Device".into()),
                request_offline_lease: Some(false),
            },
        )
        .await;
    assert!(conn.ok, "connect org failed: {:?}", conn.error);
    let org_ws_id = conn.data.unwrap()["workspace"]["workspace_id"]
        .as_str()
        .expect("workspace_id")
        .to_string();

    // 1) Developer saves v1 of `wf_v26_release`.
    let wf_v1 = mk_def(
        "wf_v26_release",
        &org_ws_id,
        "local",
        vec![
            mk_node("start", WorkflowNodeKind::TriggerManual, json!({})),
            mk_node(
                "check",
                WorkflowNodeKind::Condition,
                json!({
                    "expression": "inputs.stage == 'qa'",
                    "true_route": "qa_pass",
                    "false_route": "qa_skip"
                }),
            ),
        ],
        vec![mk_edge("e1", "start", "check", None)],
        vec![WorkflowTriggerSpec {
            trigger_id: "trg_manual".into(),
            kind: WorkflowNodeKind::TriggerManual,
            enabled: true,
            cron_expr: None,
            webhook_path: None,
            config: json!({}),
        }],
    );

    let save_v1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave {
                definition: wf_v1.clone(),
            },
        )
        .await;
    assert!(save_v1.ok, "Developer save v1 failed: {:?}", save_v1.error);
    let save_v1_data = save_v1.data.unwrap();
    let sha_v1 = save_v1_data["definition_sha256"]
        .as_str()
        .expect("definition_sha256 on save v1")
        .to_string();
    let rev_v1 = save_v1_data["revision_id"]
        .as_str()
        .expect("revision_id on save v1")
        .to_string();
    assert_eq!(sha_v1.len(), 64);
    assert!(
        rev_v1.starts_with("rev_1_") && rev_v1.ends_with(&sha_v1[..8]),
        "unexpected rev_v1 format: {rev_v1}"
    );

    // 2) Update active org member role to `FadeOrgRole::Tester` (has `WorkflowRun`, NO `WorkflowManage`).
    {
        let mut guard = member_slot.lock().unwrap();
        guard.role = FadeOrgRole::Tester;
        guard.extra_actions.clear();
        guard.denied_actions.clear();
        guard.policy_version = 2;
        assert!(guard.role.default_template_actions().contains(&FadeAction::WorkflowRun));
        assert!(
            !guard
                .role
                .default_template_actions()
                .contains(&FadeAction::WorkflowManage)
        );
    }

    // Tester MUST be denied `workflow.save`.
    let tester_save = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave {
                definition: wf_v1.clone(),
            },
        )
        .await;
    assert!(!tester_save.ok, "Tester without WorkflowManage must be denied workflow.save");
    assert_eq!(tester_save.error.unwrap().code, ErrorCode::AuthScopeViolation);

    // Tester CAN list & get the workflow with `definition_sha256` and `revision_id`.
    let listed = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowList {
                workspace_id: Some(org_ws_id.clone()),
            },
        )
        .await;
    assert!(listed.ok, "Tester workflow.list failed: {:?}", listed.error);
    let list_data = listed.data.unwrap();
    let list_wf = list_data["workflows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["workflow_id"] == "wf_v26_release")
        .expect("workflow in list");
    assert_eq!(list_wf["definition_sha256"], json!(sha_v1));
    assert_eq!(list_wf["revision_id"], json!(rev_v1));

    let got = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowGet {
                workflow_id: "wf_v26_release".into(),
                workspace_id: Some(org_ws_id.clone()),
            },
        )
        .await;
    assert!(got.ok, "Tester workflow.get failed: {:?}", got.error);
    let got_data = got.data.unwrap();
    assert_eq!(got_data["definition_sha256"], json!(sha_v1));
    assert_eq!(got_data["revision_id"], json!(rev_v1));

    // Tester SUCCEEDS at `workflow.trigger` directly from disk WITHOUT any save step!
    let trig_v1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_v26_release".into(),
                workspace_id: Some(org_ws_id.clone()),
                inputs: json!({ "stage": "qa" }),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(
        trig_v1.ok,
        "Tester with WorkflowRun-only must trigger saved workflow cleanly: {:?}",
        trig_v1.error
    );
    let trig_v1_data = trig_v1.data.unwrap();
    assert_eq!(trig_v1_data["status"], json!("succeeded"));
    assert_eq!(trig_v1_data["definition_sha256"], json!(sha_v1));
    assert_eq!(trig_v1_data["revision_id"], json!(rev_v1));
    assert_eq!(trig_v1_data["final_output"]["route_key"], json!("qa_pass"));
    let run_v1_id = trig_v1_data["run_id"].as_str().unwrap().to_string();

    // 3) Developer updates the workflow to v2 (different condition route!).
    {
        let mut guard = member_slot.lock().unwrap();
        guard.role = FadeOrgRole::Developer;
        guard.policy_version = 3;
    }

    let mut wf_v2 = wf_v1.clone();
    wf_v2.nodes[1].config = json!({
        "expression": "inputs.stage == 'prod'",
        "true_route": "prod_pass",
        "false_route": "prod_skip"
    });
    let save_v2 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave { definition: wf_v2 },
        )
        .await;
    assert!(save_v2.ok, "Developer save v2 failed: {:?}", save_v2.error);
    let save_v2_data = save_v2.data.unwrap();
    let sha_v2 = save_v2_data["definition_sha256"]
        .as_str()
        .expect("sha_v2")
        .to_string();
    let rev_v2 = save_v2_data["revision_id"]
        .as_str()
        .expect("rev_v2")
        .to_string();
    assert_ne!(sha_v2, sha_v1);
    assert_ne!(rev_v2, rev_v1);
    assert!(
        rev_v2.starts_with("rev_2_") && rev_v2.ends_with(&sha_v2[..8]),
        "unexpected rev_v2 format: {rev_v2}"
    );
    assert_eq!(save_v2_data["revisions_count"], json!(2));

    // 4) Historical run_v1 MUST still report sha_v1 & rev_v1 and preserve v1 definition snapshot!
    let status_v1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowRunStatus {
                run_id: run_v1_id.clone(),
                workspace_id: Some(org_ws_id.clone()),
            },
        )
        .await;
    assert!(status_v1.ok, "status v1 failed: {:?}", status_v1.error);
    let status_v1_data = status_v1.data.unwrap();
    assert_eq!(status_v1_data["definition_sha256"], json!(sha_v1));
    assert_eq!(status_v1_data["revision_id"], json!(rev_v1));
    assert_eq!(status_v1_data["run"]["definition_sha256"], json!(sha_v1));
    assert_eq!(status_v1_data["run"]["revision_id"], json!(rev_v1));
    assert_eq!(
        status_v1_data["locked_revision"]["definition"]["nodes"][1]["config"]["true_route"],
        json!("qa_pass"),
        "historical run must still inspect exact v1 definition after v2 publish"
    );

    // Triggering now locks to v2.
    let trig_v2 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_v26_release".into(),
                workspace_id: Some(org_ws_id.clone()),
                inputs: json!({ "stage": "prod" }),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(trig_v2.ok, "trigger v2 failed: {:?}", trig_v2.error);
    let trig_v2_data = trig_v2.data.unwrap();
    assert_eq!(trig_v2_data["definition_sha256"], json!(sha_v2));
    assert_eq!(trig_v2_data["revision_id"], json!(rev_v2));
    assert_eq!(trig_v2_data["final_output"]["route_key"], json!("prod_pass"));

    srv_handle.abort();
}

#[tokio::test]
async fn v27_f06_async_acceptance_real_cancel_confirmation_and_paginated_history() {
    let tmp = TempDirGuard::new("v27-f06");
    let (bus, _profile) = setup_unlocked_bus(&tmp.0, "v27-f06").await;

    let step1_hits = Arc::new(AtomicUsize::new(0));
    let step2_hits = Arc::new(AtomicUsize::new(0));
    let s1_c = step1_hits.clone();
    let s2_c = step2_hits.clone();
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_task = tokio::spawn(async move {
        let app = Router::new()
            .route(
                "/slow-step1",
                post(move || {
                    let c = s1_c.clone();
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(350)).await;
                        AxumJson(json!({ "step": 1 }))
                    }
                }),
            )
            .route(
                "/step2",
                post(move || {
                    let c = s2_c.clone();
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        AxumJson(json!({ "step": 2 }))
                    }
                }),
            );
        let _ = axum::serve(mock_listener, app).await;
    });

    // 1) Local async trigger + real in-flight cancel confirmation (step2 MUST NOT run).
    let two_step_wf = mk_def(
        "wf_v27_cancel",
        PERSONAL_WORKSPACE_ID,
        "local",
        vec![
            mk_node("t0", WorkflowNodeKind::TriggerManual, json!({})),
            mk_node(
                "s1",
                WorkflowNodeKind::N8n,
                json!({
                    "webhook_url": format!("http://{mock_addr}/slow-step1"),
                    "method": "POST",
                    "payload": {}
                }),
            ),
            mk_node(
                "s2",
                WorkflowNodeKind::N8n,
                json!({
                    "webhook_url": format!("http://{mock_addr}/step2"),
                    "method": "POST",
                    "payload": {}
                }),
            ),
        ],
        vec![
            mk_edge("e1", "t0", "s1", None),
            mk_edge("e2", "s1", "s2", None),
        ],
        vec![],
    );
    assert!(
        bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave {
                definition: two_step_wf
            }
        )
        .await
        .ok
    );

    let async_trig = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_v27_cancel".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                inputs: json!({ "__async": true }),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(async_trig.ok, "async trigger failed: {:?}", async_trig.error);
    let async_data = async_trig.data.unwrap();
    assert_eq!(async_data["accepted"], json!(true));
    assert_eq!(async_data["async"], json!(true));
    let cancel_run_id = async_data["run_id"].as_str().unwrap().to_string();

    // Wait briefly so step 1 starts, then cancel in-flight.
    tokio::time::sleep(Duration::from_millis(80)).await;
    let cancel_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowRunCancel {
                run_id: cancel_run_id.clone(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await;
    assert!(cancel_res.ok, "cancel in-flight failed: {:?}", cancel_res.error);
    let cancel_data = cancel_res.data.unwrap();
    assert_eq!(cancel_data["ok"], json!(true));
    assert_eq!(cancel_data["cancelled"], json!(true));
    assert_eq!(cancel_data["status"], json!("cancelled"));
    assert_eq!(step1_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        step2_hits.load(Ordering::SeqCst),
        0,
        "step2 MUST NOT execute after confirmed in-flight cancel"
    );

    // 2) Cancelling an already-`succeeded` run MUST NEVER change it to `cancelled`!
    let fast_wf = mk_def(
        "wf_v27_fast",
        PERSONAL_WORKSPACE_ID,
        "local",
        vec![mk_node("t0", WorkflowNodeKind::TriggerManual, json!({}))],
        vec![],
        vec![],
    );
    assert!(
        bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave {
                definition: fast_wf
            }
        )
        .await
        .ok
    );
    let fast_trig = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_v27_fast".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                inputs: json!({}),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(fast_trig.ok);
    let succeeded_run_id = fast_trig.data.unwrap()["run_id"]
        .as_str()
        .unwrap()
        .to_string();

    let cancel_done = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowRunCancel {
                run_id: succeeded_run_id.clone(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await;
    assert!(cancel_done.ok);
    let cancel_done_data = cancel_done.data.unwrap();
    assert_eq!(cancel_done_data["ok"], json!(true));
    assert_eq!(cancel_done_data["cancelled"], json!(false));
    assert_eq!(cancel_done_data["already_terminal"], json!(true));
    assert_eq!(cancel_done_data["status"], json!("succeeded"));
    assert_eq!(cancel_done_data["run"]["status"], json!("succeeded"));

    // Verify control.sqlite STILL has `succeeded`.
    let status_after = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowRunStatus {
                run_id: succeeded_run_id,
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await;
    assert_eq!(status_after.data.unwrap()["status"], json!("succeeded"));

    // 3) Cancelling a run on an unreachable remote runner MUST transition to
    //    `cancel_pending_reconcile` (`cancelled: false`), NEVER `cancelled`!
    let dead_port = reserve_loopback_port();
    let dead_host = format!("http://127.0.0.1:{dead_port}");
    let remote_unreachable_run = WorkflowRunRecord {
        run_id: "wfrun_remote_unreachable_1".into(),
        workflow_id: "wf_v27_fast".into(),
        workspace_id: PERSONAL_WORKSPACE_ID.into(),
        trigger_kind: "manual".into(),
        target_execution_host: dead_host,
        status: "running".into(),
        node_logs: vec![],
        final_output: None,
        error_code: None,
        error_message: None,
        started_at: Utc::now().to_rfc3339(),
        finished_at: None,
    };
    bus.index()
        .insert_workflow_run_with_revision(
            &remote_unreachable_run,
            Some("a".repeat(64).as_str()),
            Some("rev_1_aaaaaaaa"),
        )
        .unwrap();

    let unreachable_cancel = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowRunCancel {
                run_id: "wfrun_remote_unreachable_1".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await;
    assert!(
        unreachable_cancel.ok,
        "unreachable cancel returned err: {:?}",
        unreachable_cancel.error
    );
    let uc_data = unreachable_cancel.data.unwrap();
    assert_eq!(uc_data["ok"], json!(true));
    assert_eq!(uc_data["cancelled"], json!(false));
    assert_eq!(uc_data["cancel_state"], json!("cancel_pending_reconcile"));
    assert_eq!(uc_data["status"], json!("cancel_pending_reconcile"));
    assert!(
        uc_data["message"]
            .as_str()
            .unwrap_or("")
            .contains("远端执行器暂不可达"),
        "expected unreachable message, got: {uc_data}"
    );
    assert_eq!(
        bus.index()
            .get_workflow_run("wfrun_remote_unreachable_1")
            .unwrap()
            .unwrap()
            .status,
        "cancel_pending_reconcile"
    );

    // 4) Remote runner returning terminal `succeeded` on cancel reconciles DB to `succeeded`!
    let remote_finished_flag = Arc::new(AtomicBool::new(false));
    let rf_clone = remote_finished_flag.clone();
    let remote_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote_addr = remote_listener.local_addr().unwrap();
    let remote_host = format!("http://{remote_addr}");
    let remote_host_for_srv = remote_host.clone();
    let remote_task = tokio::spawn(async move {
        let app = Router::new()
            .route(
                "/v1/runs/{run_id}/cancel",
                post(move |axum::extract::Path(rid): axum::extract::Path<String>| {
                    let is_done = rf_clone.load(Ordering::SeqCst);
                    let h = remote_host_for_srv.clone();
                    async move {
                        if !is_done {
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                AxumJson(json!({ "error": "temporary 500" })),
                            )
                                .into_response();
                        }
                        let rec = WorkflowRunRecord {
                            run_id: rid,
                            workflow_id: "wf_v27_fast".into(),
                            workspace_id: PERSONAL_WORKSPACE_ID.into(),
                            trigger_kind: "manual".into(),
                            target_execution_host: h,
                            status: "succeeded".into(),
                            node_logs: vec![],
                            final_output: Some(json!({ "done": true })),
                            error_code: None,
                            error_message: None,
                            started_at: Utc::now().to_rfc3339(),
                            finished_at: Some(Utc::now().to_rfc3339()),
                        };
                        let mut val = serde_json::to_value(&rec).unwrap();
                        val["already_terminal"] = json!(true);
                        val["cancelled"] = json!(false);
                        (StatusCode::OK, AxumJson(val)).into_response()
                    }
                }),
            )
            .route(
                "/v1/runs/{run_id}",
                get(move |axum::extract::Path(rid): axum::extract::Path<String>| async move {
                    let rec = WorkflowRunRecord {
                        run_id: rid,
                        workflow_id: "wf_v27_fast".into(),
                        workspace_id: PERSONAL_WORKSPACE_ID.into(),
                        trigger_kind: "manual".into(),
                        target_execution_host: "remote".into(),
                        status: "succeeded".into(),
                        node_logs: vec![],
                        final_output: Some(json!({ "done": true })),
                        error_code: None,
                        error_message: None,
                        started_at: Utc::now().to_rfc3339(),
                        finished_at: Some(Utc::now().to_rfc3339()),
                    };
                    (StatusCode::OK, AxumJson(rec)).into_response()
                }),
            );
        let _ = axum::serve(remote_listener, app).await;
    });

    let remote_500_run = WorkflowRunRecord {
        run_id: "wfrun_remote_500_then_done".into(),
        workflow_id: "wf_v27_fast".into(),
        workspace_id: PERSONAL_WORKSPACE_ID.into(),
        trigger_kind: "manual".into(),
        target_execution_host: remote_host,
        status: "running".into(),
        node_logs: vec![],
        final_output: None,
        error_code: None,
        error_message: None,
        started_at: Utc::now().to_rfc3339(),
        finished_at: None,
    };
    bus.index().insert_workflow_run(&remote_500_run).unwrap();

    // While remote returns 500 -> `cancel_pending_reconcile` (NOT `cancelled`).
    let c_500 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowRunCancel {
                run_id: "wfrun_remote_500_then_done".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await
        .data
        .unwrap();
    assert_eq!(c_500["status"], json!("cancel_pending_reconcile"));
    assert_eq!(c_500["cancelled"], json!(false));

    // Once remote recovers and reports terminal `succeeded`, cancel reconciles DB to `succeeded`!
    remote_finished_flag.store(true, Ordering::SeqCst);
    let c_reconcile = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowRunCancel {
                run_id: "wfrun_remote_500_then_done".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await
        .data
        .unwrap();
    assert_eq!(c_reconcile["status"], json!("succeeded"));
    assert_eq!(c_reconcile["cancelled"], json!(false));
    assert_eq!(c_reconcile["already_terminal"], json!(true));
    assert_eq!(
        bus.index()
            .get_workflow_run("wfrun_remote_500_then_done")
            .unwrap()
            .unwrap()
            .status,
        "succeeded"
    );

    // 5) Paginated run history (`list_workflow_runs_paged` + `workflow.get` / `workflow.list`).
    for i in 0..5 {
        let tr = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::WorkflowTrigger {
                    workflow_id: "wf_v27_fast".into(),
                    workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                    inputs: json!({ "seq": i }),
                    trigger_kind: Some("manual".into()),
                },
            )
            .await;
        assert!(tr.ok);
    }

    let p1 = bus
        .index()
        .list_workflow_runs_paged(PERSONAL_WORKSPACE_ID, Some("wf_v27_fast"), 2, 0)
        .unwrap();
    assert_eq!(p1.runs.len(), 2);
    assert!(p1.has_more);
    assert_eq!(p1.next_offset, Some(2));

    let p2 = bus
        .index()
        .list_workflow_runs_paged(PERSONAL_WORKSPACE_ID, Some("wf_v27_fast"), 2, 2)
        .unwrap();
    assert_eq!(p2.runs.len(), 2);
    assert!(p2.has_more);
    assert_eq!(p2.next_offset, Some(4));

    let p3 = bus
        .index()
        .list_workflow_runs_paged(PERSONAL_WORKSPACE_ID, Some("wf_v27_fast"), 20, 4)
        .unwrap();
    assert!(!p3.has_more);
    assert_eq!(p3.next_offset, None);

    let mut seen_ids = HashSet::new();
    for r in p1.runs.iter().chain(p2.runs.iter()).chain(p3.runs.iter()) {
        assert!(seen_ids.insert(r.run_id.clone()), "duplicate run_id across pages");
    }
    assert!(seen_ids.len() >= 6);

    let wf_get = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowGet {
                workflow_id: "wf_v27_fast".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await
        .data
        .unwrap();
    assert!(wf_get["runs"].as_array().unwrap().len() >= 6);
    assert_eq!(wf_get["has_more"], json!(false));

    let wf_list = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowList {
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await
        .data
        .unwrap();
    assert!(wf_list["runs"].as_array().unwrap().len() >= 6);
    assert!(wf_list.get("has_more").is_some());

    remote_task.abort();
    mock_task.abort();
}

#[tokio::test]
async fn v28_f07_multi_workspace_scoped_cron_leases_and_runner_fail_closed_persistence() {
    let tmp = TempDirGuard::new("v28-f07");
    let (bus, _profile) = setup_unlocked_bus(&tmp.0, "v28-f07").await;
    let now = Utc::now().to_rfc3339();

    // 1) Set up Workspace A (`personal`) and Workspace B (`org_v28`).
    let dev_member = FadeOrgMemberGrant {
        member_id: "mem_v28".into(),
        org_instance_id: "inst_v28".into(),
        organization_id: "org_v28".into(),
        login_handle: "dev@v28.invalid".into(),
        display_name: "V28 Dev".into(),
        department_id: None,
        role: FadeOrgRole::Developer,
        status: "active".into(),
        extra_actions: vec![],
        denied_actions: vec![],
        granted_project_ids: vec![],
        export_authorized_project_ids: vec![],
        granted_host_ids: vec![],
        granted_app_ids: vec![],
        authorized_device_ids: vec![],
        policy_version: 1,
        updated_at: now,
    };
    let (org_url, _slot, org_srv) =
        spawn_mock_org_server("org_v28", "inst_v28", dev_member).await;
    let conn = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: org_url,
                login_handle: "dev@v28.invalid".into(),
                password: "pw".into(),
                device_label: Some("V28 Device".into()),
                request_offline_lease: Some(false),
            },
        )
        .await;
    assert!(conn.ok, "connect org failed: {:?}", conn.error);
    let ws_b = conn.data.unwrap()["workspace"]["workspace_id"]
        .as_str()
        .unwrap()
        .to_string();
    let ws_a = PERSONAL_WORKSPACE_ID.to_string();

    // Save IDENTICAL `workflow_id = "wf_daily"` in both Workspace A and Workspace B.
    let cron_triggers = vec![WorkflowTriggerSpec {
        trigger_id: "trg_daily".into(),
        kind: WorkflowNodeKind::TriggerCron,
        enabled: true,
        cron_expr: Some("0 9 * * *".into()),
        webhook_path: None,
        config: json!({}),
    }];
    for ws in [&ws_a, &ws_b] {
        let wf = mk_def(
            "wf_daily",
            ws,
            "local",
            vec![mk_node(
                "cron_start",
                WorkflowNodeKind::TriggerCron,
                json!({ "cron_expr": "0 9 * * *" }),
            )],
            vec![],
            cron_triggers.clone(),
        );
        let saved = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::WorkflowSave { definition: wf },
            )
            .await;
        assert!(saved.ok, "save wf_daily in {ws} failed: {:?}", saved.error);
    }

    // Trigger exact same cron slot in Workspace A -> SUCCEEDS.
    let slot_inputs = json!({ "scheduled_slot_rfc3339": "2026-12-19T09:00:00Z" });
    let run_a1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_daily".into(),
                workspace_id: Some(ws_a.clone()),
                inputs: slot_inputs.clone(),
                trigger_kind: Some("cron".into()),
            },
        )
        .await;
    assert!(run_a1.ok, "Workspace A first cron trigger must succeed: {:?}", run_a1.error);

    // Trigger exact same `wf_daily` & exact same cron slot in Workspace B -> ALSO SUCCEEDS!
    let run_b1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_daily".into(),
                workspace_id: Some(ws_b.clone()),
                inputs: slot_inputs.clone(),
                trigger_kind: Some("cron".into()),
            },
        )
        .await;
    assert!(
        run_b1.ok,
        "Workspace B MUST NOT collide with Workspace A on same workflow_id & cron slot: {:?}",
        run_b1.error
    );

    // Duplicate delivery in Workspace A -> deduped with `LeaseConflict`.
    let run_a_dup = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_daily".into(),
                workspace_id: Some(ws_a.clone()),
                inputs: slot_inputs.clone(),
                trigger_kind: Some("cron".into()),
            },
        )
        .await;
    assert!(!run_a_dup.ok, "duplicate cron delivery in Workspace A must be rejected");
    assert_eq!(run_a_dup.error.unwrap().code, ErrorCode::LeaseConflict);

    // Duplicate delivery in Workspace B -> deduped with `LeaseConflict`.
    let run_b_dup = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_daily".into(),
                workspace_id: Some(ws_b.clone()),
                inputs: slot_inputs,
                trigger_kind: Some("cron".into()),
            },
        )
        .await;
    assert!(!run_b_dup.ok, "duplicate cron delivery in Workspace B must be rejected");
    assert_eq!(run_b_dup.error.unwrap().code, ErrorCode::LeaseConflict);

    // Also verify distinct `trigger_id`s in the same workspace & workflow & slot are scoped cleanly.
    let idx = bus.index();
    assert!(
        idx.claim_workflow_cron_lease_scoped(
            &ws_a,
            "wf_daily",
            "trg_second",
            "2026-12-19T09:00:00Z",
            "run_trg_2",
            "2026-12-19T09:00:01Z"
        )
        .unwrap()
    );
    assert!(
        !idx.claim_workflow_cron_lease_scoped(
            &ws_a,
            "wf_daily",
            "trg_second",
            "2026-12-19T09:00:00Z",
            "run_trg_2_dup",
            "2026-12-19T09:00:02Z"
        )
        .unwrap()
    );

    // 2) Standalone `wpmmcc-workflow-runner` with unwritable `data_dir` fails closed with `503`
    //    before executing nodes (0 side-effect HTTP hits!).
    let runner_bin = find_workspace_bin("wpmmcc-workflow-runner")
        .expect("wpmmcc-workflow-runner binary must exist in target/debug (run cargo build -p wpmmcc-workflow-runner)");

    let side_effect_hits = Arc::new(AtomicUsize::new(0));
    let hits_c = side_effect_hits.clone();
    let hook_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_addr = hook_listener.local_addr().unwrap();
    let hook_task = tokio::spawn(async move {
        let app = Router::new().route(
            "/side-effect",
            post(move || {
                let c = hits_c.clone();
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    AxumJson(json!({ "ok": true }))
                }
            }),
        );
        let _ = axum::serve(hook_listener, app).await;
    });

    // Regular file as `--data-dir` guarantees directory/file creation fails closed even under root.
    let unwritable_data_dir = tmp.0.join("unwritable-data-file");
    fs::write(&unwritable_data_dir, "regular-file-blocks-dir").unwrap();

    let runner_port = reserve_loopback_port();
    let runner_tok = format!("v28_runner_tok_{}", Uuid::new_v4().simple());
    let child = Command::new(&runner_bin)
        .args([
            "--listen",
            &format!("127.0.0.1:{runner_port}"),
            "--auth-token",
            &runner_tok,
            "--data-dir",
            unwritable_data_dir.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn wpmmcc-workflow-runner");
    let mut cg = ChildGuard::new(child);
    let runner_url = format!("http://127.0.0.1:{runner_port}");
    wait_http_ready(
        &format!("{runner_url}/healthz"),
        Some(&mut cg),
        Duration::from_secs(15),
    )
    .await;

    let remote_wf = mk_def(
        "wf_v28_side_effect",
        PERSONAL_WORKSPACE_ID,
        "remote-runner",
        vec![
            mk_node("t0", WorkflowNodeKind::TriggerManual, json!({})),
            mk_node(
                "n_call",
                WorkflowNodeKind::N8n,
                json!({
                    "webhook_url": format!("http://{hook_addr}/side-effect"),
                    "method": "POST",
                    "payload": { "action": "deploy" }
                }),
            ),
        ],
        vec![mk_edge("e1", "t0", "n_call", None)],
        vec![],
    );

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = client
        .post(format!("{runner_url}/v1/runs/execute"))
        .bearer_auth(&runner_tok)
        .json(&json!({ "workflow": remote_wf, "inputs": {} }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "unwritable data_dir MUST fail closed with 503"
    );
    let err_json: Value = resp.json().await.unwrap();
    assert_eq!(err_json["error_code"], json!("PERSISTENCE_FAILED"));
    assert_eq!(
        side_effect_hits.load(Ordering::SeqCst),
        0,
        "fail-closed persistence MUST execute 0 nodes (0 side-effect HTTP hits)"
    );

    drop(cg);
    hook_task.abort();
    org_srv.abort();
}
