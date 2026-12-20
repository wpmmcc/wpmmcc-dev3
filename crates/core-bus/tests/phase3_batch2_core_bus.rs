//! Phase 3 Batch 2 Track 2C-CoreBus Integration Tests:
//! - C01 + C08: Unified workspace object search (`workspace_object_search`) across all 8 object types,
//!   scoring, disambiguation, zero cross-workspace leaks, and zero MCP exposure.
//! - T05 + T06: Cloud search forwarding (`q`, `tag`), org catalog degraded state surfacing,
//!   and accurate template `source_origin` taxonomy.
//! - C02: Real immutable `.tar.gz` project publish artifact with real byte SHA-256 (content-sensitive,
//!   directory-rename independent), real manifest license detection, multi-app support, and duplicate version rejection.
//! - C03 + C05: Generic validated Compose recipe executor (`tpl_official_wiki_experimental`) + security checks
//!   rejecting privileged/host-root/host-network YAML + honest per-app capabilities on `FadeAppList`.
//! - C04: Container list filtering (`query`, `status`, `app_id`), delete impact preview, and explicit action errors.
//! - U06 + U07: Unified `ServerUpsert` + 5-stage real `ServerProbe` (plain non-SSH TCP stops at `tcp_reachable`, never `ready` or fake `os_arch`).
//! - F01: Git import preview commit lock (`resolved_commit_sha`, `submodules_present`, `lfs_detected`,
//!   `detected_license`, `lockfiles`, and `GIT_PREVIEW_COMMIT_DRIFT` rejection when branch moves).
//! - F09: `project_doc_read`, `project_doc_list`, and `AssetUpsert` stale-SHA conflict payload (`current_sha256` + `current_content`).

use std::collections::HashMap;
use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::{Arc, Mutex as StdMutex};

use axum::{
    Json as AxumJson, Router,
    body::Bytes,
    extract::{Query, State},
    http::{HeaderValue, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use wpmmcc_core_bus::fade_runtime::validate_compose_recipe_security;
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{
    AppDataConnectionSpec, AppShortcutSpec, AssetType, CommandRequest, ErrorCode, FadeAction,
    FadeAppType, FadeDeviceRecord, FadeLicenseState, FadeOrgMemberGrant, FadeOrgRole,
    ManagedContainerRecord, PERSONAL_WORKSPACE_ID, ProjectProfile, WorkflowDefinition,
    WorkflowNode, WorkflowNodeKind, WORKFLOW_DEFINITION_SCHEMA_VERSION,
};
use wpmmcc_remote_deploy::config::load_targets_store;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-p3b2-{label}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn run_git_checked(cwd: &Path, args: &[&str]) -> String {
    let out = StdCommand::new("git")
        .current_dir(cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}: stdout={} stderr={}",
        cwd.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Spawn a lightweight mock org-server supporting login, device register, auth/me, revocations/poll,
/// projects, and `/v1/org/templates` (either serving filtered templates or returning an HTTP error status).
async fn spawn_mock_org_server(
    org_instance_id: &str,
    org_id: &str,
    templates: Vec<Value>,
    fail_templates_status: Option<StatusCode>,
) -> (String, String) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pub_b64 = B64.encode(kp.public_key().as_ref());

    #[derive(Clone)]
    struct MockOrgState {
        inst_id: String,
        org_id: String,
        pub_b64: String,
        templates: Arc<StdMutex<Vec<Value>>>,
        fail_templates_status: Option<StatusCode>,
        last_device_id: Arc<StdMutex<String>>,
    }

    let make_member = |inst_id: &str, org_id: &str, login: &str| {
        let now = Utc::now().to_rfc3339();
        FadeOrgMemberGrant {
            member_id: "mem_org_1".into(),
            org_instance_id: inst_id.into(),
            organization_id: org_id.into(),
            login_handle: login.into(),
            display_name: "Alice Org".into(),
            department_id: Some("dept_eng".into()),
            role: FadeOrgRole::Owner,
            status: "active".into(),
            extra_actions: vec![
                FadeAction::ProjectDevWrite,
                FadeAction::ProjectSourceRead,
                FadeAction::HostManage,
                FadeAction::AppOperate,
                FadeAction::LocalRuntimeExec,
            ],
            denied_actions: vec![],
            granted_project_ids: vec![],
            export_authorized_project_ids: vec![],
            granted_host_ids: vec!["srv_org_zephyr".into()],
            granted_app_ids: vec![],
            authorized_device_ids: vec![],
            policy_version: 1,
            updated_at: now,
        }
    };

    let state = MockOrgState {
        inst_id: org_instance_id.to_string(),
        org_id: org_id.to_string(),
        pub_b64: pub_b64.clone(),
        templates: Arc::new(StdMutex::new(templates)),
        fail_templates_status,
        last_device_id: Arc::new(StdMutex::new("dev_test_1".into())),
    };

    let router = Router::new()
        .route(
            "/v1/org/auth/login",
            post(move |State(st): State<MockOrgState>, AxumJson(body): AxumJson<Value>| async move {
                let now = Utc::now().to_rfc3339();
                let login = body["login_handle"]
                    .as_str()
                    .unwrap_or("alice@org.example")
                    .to_string();
                let member = make_member(&st.inst_id, &st.org_id, &login);
                let dev_id = st.last_device_id.lock().unwrap().clone();
                let device = FadeDeviceRecord {
                    device_id: dev_id,
                    organization_id: st.org_id.clone(),
                    member_id: "mem_org_1".into(),
                    device_label: "Test Device".into(),
                    platform_os: "macos-arm64".into(),
                    status: "active".into(),
                    local_exec_authorized: true,
                    offline_lease_allowed: true,
                    offline_lease_ttl_hours: 24,
                    last_seen_at: now,
                };
                AxumJson(json!({
                    "ok": true,
                    "access_token": "tok_mock_org_session",
                    "org_instance_id": st.inst_id,
                    "organization_id": st.org_id,
                    "organization_name": "Mock Org Alpha",
                    "org_public_key_b64": st.pub_b64,
                    "license_state": FadeLicenseState::Active,
                    "policy_version": 1,
                    "member": member,
                    "device": device,
                }))
            }),
        )
        .route(
            "/v1/org/devices/register",
            post(|State(st): State<MockOrgState>, AxumJson(body): AxumJson<Value>| async move {
                let dev_id = body["device_id"]
                    .as_str()
                    .unwrap_or("dev_test_1")
                    .to_string();
                *st.last_device_id.lock().unwrap() = dev_id.clone();
                let device = FadeDeviceRecord {
                    device_id: dev_id,
                    organization_id: st.org_id.clone(),
                    member_id: "mem_org_1".into(),
                    device_label: "Test Device".into(),
                    platform_os: "macos-arm64".into(),
                    status: "active".into(),
                    local_exec_authorized: true,
                    offline_lease_allowed: true,
                    offline_lease_ttl_hours: 24,
                    last_seen_at: Utc::now().to_rfc3339(),
                };
                AxumJson(json!({ "ok": true, "device": device }))
            }),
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
            get(move |State(st): State<MockOrgState>| async move {
                let dev_id = st.last_device_id.lock().unwrap().clone();
                let mut m = make_member(&st.inst_id, &st.org_id, "alice@org.example");
                m.authorized_device_ids = vec![dev_id.clone()];
                AxumJson(json!({
                    "ok": true,
                    "org_instance_id": st.inst_id,
                    "organization_id": st.org_id,
                    "device_id": dev_id,
                    "member": m,
                    "license_state": FadeLicenseState::Active,
                    "offline_allowed": false,
                    "policy_version": 1,
                }))
            }),
        )
        .route(
            "/v1/org/projects",
            get(|| async { AxumJson(json!({ "ok": true, "projects": [] })) }),
        )
        .route(
            "/v1/org/templates",
            get(
                |State(st): State<MockOrgState>, Query(params): Query<HashMap<String, String>>| async move {
                    if let Some(err_status) = st.fail_templates_status {
                        return (err_status, "org catalog offline").into_response();
                    }
                    let all = st.templates.lock().unwrap().clone();
                    let q = params
                        .get("q")
                        .map(|s| s.trim().to_lowercase())
                        .unwrap_or_default();
                    let filtered: Vec<Value> = if q.is_empty() {
                        all
                    } else {
                        all.into_iter()
                            .filter(|t| {
                                t["name"]
                                    .as_str()
                                    .unwrap_or("")
                                    .to_lowercase()
                                    .contains(&q)
                                    || t["template_id"]
                                        .as_str()
                                        .unwrap_or("")
                                        .to_lowercase()
                                        .contains(&q)
                                    || t["summary"]
                                        .as_str()
                                        .unwrap_or("")
                                        .to_lowercase()
                                        .contains(&q)
                            })
                            .collect()
                    };
                    let total_visible = filtered.len();
                    let limit = params
                        .get("limit")
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(50)
                        .clamp(1, 200);
                    let offset = params
                        .get("cursor")
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(0);
                    let start = offset.min(total_visible);
                    let end = start.saturating_add(limit).min(total_visible);
                    let page = filtered[start..end].to_vec();
                    let has_more = end < total_visible;
                    let next_cursor = has_more.then(|| end.to_string());
                    AxumJson(json!({
                        "ok": true,
                        "templates": page,
                        "total_visible": total_visible,
                        "next_cursor": next_cursor,
                        "has_more": has_more,
                    }))
                    .into_response()
                },
            ),
        )
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), pub_b64)
}

#[tokio::test]
async fn c01_c08_workspace_object_search_all_types_scoring_and_zero_cross_workspace_leaks() {
    let home = TempDirGuard::new("c01-home");
    let proj_dir = TempDirGuard::new("c01-proj");
    let bus = CommandBus::new(ProfileConfig::resolve_with_home(home.path(), Some("c01")));

    // 1. Project
    let init = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: proj_dir.path().to_string_lossy().to_string(),
                name: "Apollo".into(),
                profile: ProjectProfile::Web,
                overwrite: false,
            },
        )
        .await;
    assert!(init.ok, "{:?}", init.error);
    let proj_id = init.project_id.expect("project_id on ProjectInit envelope");

    // Also add a second project whose name only CONTAINS "apollo" to verify exact > contains scoring
    let proj_dir_2 = TempDirGuard::new("c01-proj2");
    let init2 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: proj_dir_2.path().to_string_lossy().to_string(),
                name: "Legacy Apollo Portal".into(),
                profile: ProjectProfile::Web,
                overwrite: false,
            },
        )
        .await;
    assert!(init2.ok, "{:?}", init2.error);

    // 2. Application
    let reg_app = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppRegisterTyped {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_id: None,
                app_name: "Apollo Console".into(),
                app_type: FadeAppType::Shortcut,
                shortcut_spec: Some(AppShortcutSpec {
                    target_kind: "external_url".into(),
                    target: "https://apollo.example.invalid".into(),
                    args: vec![],
                    working_dir: None,
                    open_in_browser: true,
                    icon: None,
                }),
                data_connection_spec: None,
                target_host_id: None,
                host_port: None,
                source_template_id: None,
                source_project_id: Some(proj_id.clone()),
                workflow_node_descriptor: None,
            },
        )
        .await;
    assert!(reg_app.ok, "{:?}", reg_app.error);

    // 3. Container + sidecar in personal v2-state
    let personal_v2 = home.path().join(".wpmmcc-dev-c01").join("v2-state");
    fs::create_dir_all(&personal_v2).unwrap();
    let now = Utc::now().to_rfc3339();
    let ctr = ManagedContainerRecord {
        container_id: "ctr_apollo_99".into(),
        name: "apollo-gateway".into(),
        target_kind: "local".into(),
        server_id: None,
        server_name: None,
        base_preset: "node-ts".into(),
        image: "node:20-alpine".into(),
        binding_kind: "project_env".into(),
        git_url: None,
        project_id: Some(proj_id.clone()),
        project_dir: Some(proj_dir.path().to_string_lossy().to_string()),
        app_id: None,
        deployment_id: None,
        env_stage: Some("dev".into()),
        host_port: 18080,
        container_port: 3000,
        status: "stopped".into(),
        runtime_driver: "docker".into(),
        tunnel_domain: None,
        auto_hardened_keys: vec![],
        created_at: now.clone(),
        updated_at: now.clone(),
    };
    fs::write(
        personal_v2.join("containers.json"),
        serde_json::to_vec_pretty(&vec![ctr]).unwrap(),
    )
    .unwrap();
    fs::write(
        personal_v2.join("container-runtime-state.json"),
        serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "entries": {
                "ctr_apollo_99": {
                    "container_id": "ctr_apollo_99",
                    "engine_container_id": "eng-apollo-runtime-1",
                    "engine_driver": "docker",
                    "compose_project_dir": null,
                    "compose_project_name": "apollo_compose_svc",
                    "target_kind": "local",
                    "server_id": null,
                    "last_observed_state": "stopped",
                    "updated_at": now,
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 4. Server
    let srv = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ServerUpsert {
                server_id: Some("srv_apollo_edge".into()),
                name: "Apollo Edge Host".into(),
                host: "apollo-edge.example.invalid".into(),
                port: 22,
                ssh_user: "ubuntu".into(),
                auth_mode: "ssh_key".into(),
                credential_ref: None,
                runtime_kind: "docker".into(),
                workspace_dir: None,
                host_key_sha256: None,
                ssh_password: None,
                ssh_privkey: None,
            },
        )
        .await;
    assert!(srv.ok, "{:?}", srv.error);

    // 5. Task (ADE task assignment in personal v2-state)
    let tsk = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(proj_dir.path()),
            CommandRequest::AdeTaskAssign {
                scope_kind: Some("project".into()),
                target_project_dir: Some(proj_dir.path().to_string_lossy().to_string()),
                app_id: None,
                deployment_id: None,
                lifecycle_mode: None,
                item_kind: "board_task".into(),
                item_id: "card_apollo_1".into(),
                title: "Apollo Nightly Verification".into(),
                assigned_agent_id: "claude-code".into(),
                container_id: None,
                env_stage: None,
                execution_rules: "Verify health endpoints".into(),
                status: None,
                follow_up_message: None,
            },
        )
        .await;
    assert!(tsk.ok, "{:?}", tsk.error);

    // 6. Workflow
    let wf_now = Utc::now().to_rfc3339();
    let wf = WorkflowDefinition {
        schema_version: WORKFLOW_DEFINITION_SCHEMA_VERSION,
        workflow_id: "wf_apollo_ci".into(),
        workspace_id: PERSONAL_WORKSPACE_ID.into(),
        name: "Apollo Deploy Workflow".into(),
        description: "Automated apollo pipeline".into(),
        nodes: vec![WorkflowNode {
            node_id: "n1".into(),
            kind: WorkflowNodeKind::TriggerManual,
            label: "Start".into(),
            position_x: 0.0,
            position_y: 0.0,
            config: json!({}),
            timeout_secs: None,
            retry_count: 0,
        }],
        edges: vec![],
        triggers: vec![],
        target_execution_host: "local".into(),
        created_at: wf_now.clone(),
        updated_at: wf_now,
    };
    let wf_save = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave { definition: wf },
        )
        .await;
    assert!(wf_save.ok, "{:?}", wf_save.error);

    // 7. Save secret-like token inside agent-configs.json — MUST NEVER be searchable!
    let save_agent_cfg = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::AgentConfigSave {
                agent_id: "claude-code".into(),
                mcp_enabled: true,
                mcp_extra_servers_json: r#"{"secret_marker":"SHOULD_NEVER_MATCH_APOLLO_SECRET"}"#.into(),
                acp_enabled: false,
                acp_endpoint_or_args: String::new(),
                quota_failover_accounts: vec!["SHOULD_NEVER_MATCH_APOLLO_SECRET".into()],
                enabled_plugins: vec![],
            },
        )
        .await;
    assert!(save_agent_cfg.ok, "{:?}", save_agent_cfg.error);

    // Query "  ApOlLo  " (whitespace + case folding!) across Personal workspace
    let res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkspaceObjectSearch {
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                query: "   ApOlLo  ".into(),
                types: None,
                limit: Some(10),
            },
        )
        .await;
    assert!(res.ok, "{:?}", res.error);
    let data = res.data.unwrap();
    assert_eq!(data["workspace_id"], PERSONAL_WORKSPACE_ID);
    let groups = data["groups"].as_array().unwrap();
    let hit_types: Vec<&str> = groups
        .iter()
        .filter_map(|g| g["object_type"].as_str())
        .collect();
    for expected_type in [
        "project",
        "application",
        "container",
        "server",
        "task",
        "workflow",
    ] {
        assert!(
            hit_types.contains(&expected_type),
            "expected `{expected_type}` in groups, got {hit_types:?}"
        );
    }

    // Verify exact project name "Apollo" ranks strictly above contains match "Legacy Apollo Portal"
    let proj_group = groups
        .iter()
        .find(|g| g["object_type"] == "project")
        .unwrap();
    let proj_hits = proj_group["hits"].as_array().unwrap();
    assert_eq!(proj_hits.len(), 2);
    assert_eq!(proj_hits[0]["display_name"], "Apollo");
    assert!(
        proj_hits[0]["score"].as_u64().unwrap() > proj_hits[1]["score"].as_u64().unwrap(),
        "exact match must score higher than contains match"
    );

    // Verify template + agent search hits work & agent secret config body NEVER matches!
    let tpl_agent_search = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkspaceObjectSearch {
                workspace_id: None,
                query: "WordPress".into(),
                types: Some(vec!["template".into()]),
                limit: Some(5),
            },
        )
        .await;
    assert!(tpl_agent_search.ok);
    assert!(
        tpl_agent_search.data.unwrap()["total_hits"].as_u64().unwrap() >= 1,
        "builtin WordPress template must match"
    );

    let agent_hit = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkspaceObjectSearch {
                workspace_id: None,
                query: "ripgrep".into(),
                types: Some(vec!["agent".into()]),
                limit: Some(5),
            },
        )
        .await;
    assert!(agent_hit.ok);
    assert!(agent_hit.data.unwrap()["total_hits"].as_u64().unwrap() >= 1);

    let secret_leak_check = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkspaceObjectSearch {
                workspace_id: None,
                query: "SHOULD_NEVER_MATCH_APOLLO_SECRET".into(),
                types: Some(vec!["agent".into()]),
                limit: Some(5),
            },
        )
        .await;
    assert!(secret_leak_check.ok);
    assert_eq!(
        secret_leak_check.data.unwrap()["total_hits"],
        0,
        "agent credentials/config bodies must NEVER be indexed or searched"
    );

    // Verify MCP caller is strictly blocked from calling WorkspaceObjectSearch!
    let mcp_blocked = bus
        .dispatch(
            &CallerContext::AgentMcp {
                session_project_id: Some(proj_id.clone()),
                session_id: "mcp-1".into(),
            },
            Some(proj_dir.path()),
            CommandRequest::WorkspaceObjectSearch {
                workspace_id: None,
                query: "Apollo".into(),
                types: None,
                limit: Some(5),
            },
        )
        .await;
    assert!(!mcp_blocked.ok, "WorkspaceObjectSearch must never be callable via MCP");

    // Cross-workspace isolation: connect an Organization workspace with its own org template & server
    let (org_url, _pub_b64) = spawn_mock_org_server(
        "oinst_iso_1",
        "org_iso_1",
        vec![json!({
            "template_id": "tpl_org_secret_zephyr",
            "name": "Org Zephyr Internal Kit",
            "resource_kind": "app_template",
            "latest_version": "1.0.0",
            "approved_internal": true,
            "summary": "Confidential org template",
        })],
        None,
    )
    .await;
    let conn = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: org_url,
                login_handle: "alice@org.example".into(),
                password: "Password123!".into(),
                device_label: Some("Mac".into()),
                request_offline_lease: None,
            },
        )
        .await;
    assert!(conn.ok, "{:?}", conn.error);
    let org_ws_id = conn.data.unwrap()["workspace"]["workspace_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Add an org-only server inside the active Org workspace
    let org_srv = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ServerUpsert {
                server_id: Some("srv_org_zephyr".into()),
                name: "Org Zephyr Host".into(),
                host: "zephyr.org.invalid".into(),
                port: 22,
                ssh_user: "ops".into(),
                auth_mode: "org_bastion".into(),
                credential_ref: None,
                runtime_kind: "docker".into(),
                workspace_dir: None,
                host_key_sha256: None,
                ssh_password: None,
                ssh_privkey: None,
            },
        )
        .await;
    assert!(org_srv.ok, "{:?}", org_srv.error);

    // Searching Org workspace for Personal "Apollo" MUST return 0 personal projects/apps/containers/servers/tasks/workflows!
    let org_search_personal = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkspaceObjectSearch {
                workspace_id: Some(org_ws_id.clone()),
                query: "Apollo".into(),
                types: Some(vec![
                    "project".into(),
                    "application".into(),
                    "container".into(),
                    "server".into(),
                    "task".into(),
                    "workflow".into(),
                ]),
                limit: Some(20),
            },
        )
        .await;
    assert!(org_search_personal.ok, "{:?}", org_search_personal.error);
    assert_eq!(
        org_search_personal.data.unwrap()["total_hits"],
        0,
        "Org workspace search MUST NOT leak Personal workspace objects"
    );

    // Searching Org workspace for "Zephyr" finds both the Org server AND the Org private template!
    let org_search_own = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkspaceObjectSearch {
                workspace_id: Some(org_ws_id),
                query: "Zephyr".into(),
                types: Some(vec!["server".into(), "template".into()]),
                limit: Some(10),
            },
        )
        .await;
    assert!(org_search_own.ok, "{:?}", org_search_own.error);
    let org_own_data = org_search_own.data.unwrap();
    assert_eq!(org_own_data["total_hits"], 2);

    // Searching Personal workspace for "Zephyr" MUST return 0 hits (zero Org -> Personal leak)!
    let personal_search_org = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkspaceObjectSearch {
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                query: "Zephyr".into(),
                types: None,
                limit: Some(20),
            },
        )
        .await;
    assert!(personal_search_org.ok, "{:?}", personal_search_org.error);
    assert_eq!(
        personal_search_org.data.unwrap()["total_hits"],
        0,
        "Personal workspace search MUST NOT leak Organization servers or private templates"
    );
}

#[tokio::test]
async fn t05_t06_cloud_search_forwarding_org_degraded_flag_and_source_origin_taxonomy() {
    let home = TempDirGuard::new("t05-home");
    let bus = CommandBus::new(ProfileConfig::resolve_with_home(home.path(), Some("t05")));

    // 1. Mock cloud-api capturing exact query params forwarded by CloudTemplatesList
    let captured_queries: Arc<StdMutex<Vec<HashMap<String, String>>>> =
        Arc::new(StdMutex::new(Vec::new()));
    let cap_clone = captured_queries.clone();
    let cloud_router = Router::new().route(
        "/v1/templates",
        get(move |Query(params): Query<HashMap<String, String>>| {
            let cap = cap_clone.clone();
            async move {
                cap.lock().unwrap().push(params);
                AxumJson(json!({
                    "templates": [],
                    "next_cursor": null,
                    "has_more": false,
                }))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cloud_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, cloud_router).await;
    });

    let list_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::CloudTemplatesList {
                api_base_url: Some(cloud_url),
                profile: Some("web".into()),
                primary_category: None,
                category: None,
                source: Some("official".into()),
                query: Some("invoice".into()),
                tag: Some("erp".into()),
                limit: Some(15),
                cursor: None,
            },
        )
        .await;
    assert!(list_res.ok, "{:?}", list_res.error);
    {
        let qs = captured_queries.lock().unwrap();
        assert_eq!(qs.len(), 1);
        assert_eq!(qs[0].get("q").map(String::as_str), Some("invoice"));
        assert_eq!(qs[0].get("tag").map(String::as_str), Some("erp"));
        assert_eq!(qs[0].get("limit").map(String::as_str), Some("15"));
    }

    // 2. FadeTemplateCatalogQuery distinguishes source_origin accurately AND exposes installability
    let cat_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeTemplateCatalogQuery {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                resource_kind: None,
                target_platform: None,
                direct_template_id: None,
            },
        )
        .await;
    assert!(cat_res.ok, "{:?}", cat_res.error);
    let cat_data = cat_res.data.unwrap();
    assert_eq!(cat_data["org_catalog_unavailable"], false);
    let tpls = cat_data["templates"].as_array().unwrap();
    let wp = tpls
        .iter()
        .find(|t| t["entry"]["template_id"] == "tpl_official_wordpress_site")
        .unwrap();
    assert_eq!(wp["source_origin"], "official_curated");
    assert_eq!(wp["source_scope"], "official");
    assert_eq!(wp["installable"], true);
    assert_eq!(wp["executor_kind"], "docker_compose_builtin");

    let wiki = tpls
        .iter()
        .find(|t| t["entry"]["template_id"] == "tpl_official_wiki_experimental")
        .unwrap();
    assert_eq!(wiki["source_origin"], "official_curated");
    assert_eq!(wiki["installable"], true);
    assert_eq!(wiki["executor_kind"], "docker_compose_generic");

    let t0 = tpls
        .iter()
        .find(|t| t["entry"]["template_id"] == "tpl_catalog_only_t0")
        .unwrap();
    assert_eq!(t0["source_origin"], "official_indexed");
    assert_eq!(t0["installable"], false);
    assert!(t0["unavailable_reason"].as_str().is_some());

    let comm = tpls
        .iter()
        .find(|t| t["entry"]["template_id"] == "tpl_closed_binary_appliance")
        .unwrap();
    assert_eq!(comm["source_origin"], "community");
    assert_eq!(comm["installable"], false);

    // 3. When org-server returns HTTP 503, FadeTemplateCatalogQuery surfaces `org_catalog_unavailable: true`!
    let (deg_url, _deg_pub) = spawn_mock_org_server(
        "oinst_deg",
        "org_deg",
        vec![],
        Some(StatusCode::SERVICE_UNAVAILABLE),
    )
    .await;

    let conn = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: deg_url,
                login_handle: "ops@deg.example".into(),
                password: "Password123!".into(),
                device_label: None,
                request_offline_lease: None,
            },
        )
        .await;
    assert!(conn.ok, "{:?}", conn.error);
    let deg_ws_id = conn.data.unwrap()["workspace"]["workspace_id"]
        .as_str()
        .unwrap()
        .to_string();

    let deg_cat = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeTemplateCatalogQuery {
                workspace_id: deg_ws_id,
                resource_kind: None,
                target_platform: None,
                direct_template_id: None,
            },
        )
        .await;
    assert!(deg_cat.ok, "{:?}", deg_cat.error);
    let deg_data = deg_cat.data.unwrap();
    assert_eq!(deg_data["org_catalog_unavailable"], true);
    assert!(
        deg_data["org_catalog_error"]
            .as_str()
            .is_some_and(|s| s.contains("503")),
        "expected HTTP 503 error note, got {:?}",
        deg_data["org_catalog_error"]
    );
}

#[tokio::test]
async fn c02_project_publish_release_real_byte_sha256_rename_invariance_license_and_conflict() {
    let home = TempDirGuard::new("c02-home");
    let bus = CommandBus::new(ProfileConfig::resolve_with_home(home.path(), Some("c02")));

    // Project A with MIT license in package.json and a `pkg/` subdirectory
    let proj_a = TempDirGuard::new("c02-proj-dir-alpha");
    let init_a = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: proj_a.path().to_string_lossy().to_string(),
                name: "MultiApp Suite".into(),
                profile: ProjectProfile::Web,
                overwrite: false,
            },
        )
        .await;
    assert!(init_a.ok, "{:?}", init_a.error);
    let pid_a = init_a.project_id.expect("project_id on ProjectInit envelope");
    fs::write(
        proj_a.path().join("package.json"),
        r#"{"name":"suite","license":"MIT"}"#,
    )
    .unwrap();
    fs::create_dir_all(proj_a.path().join("pkg")).unwrap();
    fs::write(proj_a.path().join("pkg/index.js"), "console.log('v1');\n").unwrap();

    // Publish Frontend v1.0.0 targeting `pkg/` with NO explicit license -> must detect MIT (never Apache-2.0!)
    let pub_v1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeProjectPublishRelease {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                project_id: pid_a.clone(),
                app_id: None,
                app_name: "Frontend Web".into(),
                version: "1.0.0".into(),
                default_port: 18100,
                license_spdx: None,
                license: None,
                build_target: Some("pkg".into()),
                notes: Some("Initial web release".into()),
            },
        )
        .await;
    assert!(pub_v1.ok, "{:?}", pub_v1.error);
    let d1 = pub_v1.data.unwrap();
    assert_eq!(d1["deployed"], false);
    assert_eq!(d1["artifact_verified"], true);
    assert_eq!(d1["license"], "MIT");
    let app_fe_id = d1["application_id"].as_str().unwrap().to_string();
    let sha_v1 = d1["artifact_sha256"].as_str().unwrap().to_string();
    let art_path = PathBuf::from(d1["artifact_path"].as_str().unwrap());
    assert!(art_path.is_file(), "artifact .tar.gz must exist on disk");
    let disk_bytes = fs::read(&art_path).unwrap();
    assert_eq!(sha256_hex(&disk_bytes), sha_v1, "artifact_sha256 must match real tar.gz bytes");
    assert_eq!(d1["artifact_size_bytes"].as_u64().unwrap(), disk_bytes.len() as u64);

    // Duplicate (app_id, version) MUST be rejected with VersionConflict ("VERSION_EXISTS")!
    let dup = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeProjectPublishRelease {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                project_id: pid_a.clone(),
                app_id: Some(app_fe_id.clone()),
                app_name: "Frontend Web".into(),
                version: "1.0.0".into(),
                default_port: 18100,
                license_spdx: None,
                license: None,
                build_target: Some("pkg".into()),
                notes: None,
            },
        )
        .await;
    assert!(!dup.ok);
    let dup_err = dup.error.unwrap();
    assert_eq!(dup_err.code, ErrorCode::VersionConflict);
    assert!(dup_err.message.contains("VERSION_EXISTS"));

    // Project B in a DIFFERENTLY-NAMED directory with IDENTICAL `pkg/index.js` content -> MUST yield IDENTICAL SHA-256!
    let proj_b = TempDirGuard::new("c02-renamed-directory-beta-xyz");
    let init_b = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: proj_b.path().to_string_lossy().to_string(),
                name: "Renamed Copy".into(),
                profile: ProjectProfile::Web,
                overwrite: false,
            },
        )
        .await;
    assert!(init_b.ok, "{:?}", init_b.error);
    let pid_b = init_b.project_id.expect("project_id on ProjectInit envelope");
    fs::create_dir_all(proj_b.path().join("pkg")).unwrap();
    fs::write(proj_b.path().join("pkg/index.js"), "console.log('v1');\n").unwrap();

    // No license file in proj_b -> MUST fall back to "UNLICENSED" (NEVER "Apache-2.0"!)
    let pub_b = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeProjectPublishRelease {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                project_id: pid_b,
                app_id: None,
                app_name: "Renamed Web".into(),
                version: "1.0.0".into(),
                default_port: 18101,
                license_spdx: None,
                license: None,
                build_target: Some("pkg".into()),
                notes: None,
            },
        )
        .await;
    assert!(pub_b.ok, "{:?}", pub_b.error);
    let db = pub_b.data.unwrap();
    assert_eq!(db["license"], "UNLICENSED");
    assert_eq!(
        db["artifact_sha256"].as_str().unwrap(),
        sha_v1,
        "identical packaged file bytes across differently-named directories must yield identical SHA-256"
    );

    // Mutate file content in proj_a -> SHA-256 MUST change!
    fs::write(proj_a.path().join("pkg/index.js"), "console.log('v2-changed');\n").unwrap();
    let pub_v2 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeProjectPublishRelease {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                project_id: pid_a.clone(),
                app_id: Some(app_fe_id.clone()),
                app_name: "Frontend Web".into(),
                version: "1.1.0".into(),
                default_port: 18100,
                license_spdx: None,
                license: None,
                build_target: Some("pkg".into()),
                notes: None,
            },
        )
        .await;
    assert!(pub_v2.ok, "{:?}", pub_v2.error);
    let sha_v2 = pub_v2.data.unwrap()["artifact_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(sha_v2, sha_v1, "artifact SHA-256 must change when source bytes change");

    // Multi-app from SAME project: publishing "API Service" creates a distinct app without overwriting "Frontend Web"!
    let pub_api = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeProjectPublishRelease {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                project_id: pid_a,
                app_id: None,
                app_name: "API Service".into(),
                version: "1.0.0".into(),
                default_port: 18102,
                license_spdx: None,
                license: None,
                build_target: Some("pkg".into()),
                notes: None,
            },
        )
        .await;
    assert!(pub_api.ok, "{:?}", pub_api.error);
    let app_api_id = pub_api.data.unwrap()["application_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(app_api_id, app_fe_id);
}

#[tokio::test]
async fn c03_c05_generic_compose_executor_security_checks_and_honest_app_capabilities() {
    let home = TempDirGuard::new("c03-home");
    let bus = CommandBus::new(ProfileConfig::resolve_with_home(home.path(), Some("c03")));

    // 1. Generic compose recipe executor prepares `tpl_official_wiki_experimental` cleanly!
    let wiki_root = home.path().join("wiki-managed");
    let digest = bus
        .prepare_validated_compose_recipe(
            &wiki_root,
            "tpl_official_wiki_experimental",
            "Team Wiki",
            "0.3.0",
            18321,
            None,
            None,
        )
        .expect("tpl_official_wiki_experimental must prepare cleanly");
    assert_eq!(digest.len(), 64);
    let compose_text = fs::read_to_string(wiki_root.join("deploy/docker-compose.yml")).unwrap();
    assert!(compose_text.contains("docker.io/requarks/wiki:2.5"));
    assert!(validate_compose_recipe_security(&compose_text).is_ok());

    // 2. Security checks reject privileged, host-root mount, host network, and bad port mappings!
    let privileged_yaml = r#"
services:
  bad:
    image: nginx:alpine
    privileged: true
    ports:
      - "127.0.0.1:18080:80"
"#;
    assert!(
        validate_compose_recipe_security(privileged_yaml)
            .unwrap_err()
            .message
            .contains("privileged")
    );

    let host_root_yaml = r#"
services:
  bad:
    image: nginx:alpine
    ports:
      - "127.0.0.1:18080:80"
    volumes:
      - /:/host
"#;
    assert!(
        validate_compose_recipe_security(host_root_yaml)
            .unwrap_err()
            .message
            .contains("宿主机根目录")
    );

    let host_net_yaml = r#"
services:
  bad:
    image: nginx:alpine
    network_mode: host
    ports:
      - "127.0.0.1:18080:80"
"#;
    assert!(
        validate_compose_recipe_security(host_net_yaml)
            .unwrap_err()
            .message
            .contains("network_mode: host")
    );

    let bad_port_yaml = r#"
services:
  bad:
    image: nginx:alpine
    ports:
      - "bad:notaport"
"#;
    assert!(validate_compose_recipe_security(bad_port_yaml).is_err());

    // Custom compose prepare also rejects insecure YAML without writing files
    let bad_root = home.path().join("bad-managed");
    assert!(
        bus.prepare_validated_compose_recipe(
            &bad_root,
            "custom_bad",
            "Bad",
            "1.0.0",
            18322,
            Some(privileged_yaml),
            None,
        )
        .is_err()
    );
    assert!(!bad_root.exists());

    // 3. Honest capabilities on FadeAppList: Shortcut & DataConnection apps report can_backup=false, can_derive_project=false!
    let sc = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppRegisterTyped {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_id: None,
                app_name: "Docs Portal Shortcut".into(),
                app_type: FadeAppType::Shortcut,
                shortcut_spec: Some(AppShortcutSpec {
                    target_kind: "external_url".into(),
                    target: "https://docs.example.invalid".into(),
                    args: vec![],
                    working_dir: None,
                    open_in_browser: true,
                    icon: None,
                }),
                data_connection_spec: None,
                target_host_id: None,
                host_port: None,
                source_template_id: None,
                source_project_id: None,
                workflow_node_descriptor: None,
            },
        )
        .await;
    assert!(sc.ok, "{:?}", sc.error);
    let sc_id = sc.data.unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    let dc = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppRegisterTyped {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_id: None,
                app_name: "GitHub Connector".into(),
                app_type: FadeAppType::DataConnection,
                shortcut_spec: None,
                data_connection_spec: Some(AppDataConnectionSpec {
                    platform_id: "github".into(),
                    transport_kind: "official_remote_http".into(),
                    credential_ref: None,
                    auth_mode: "bearer_token".into(),
                    granted_scopes: "read_only".into(),
                    source_scope: "personal".into(),
                    endpoint_url: Some("https://api.example.invalid/mcp".into()),
                    container_id: None,
                    org_connection_id: None,
                }),
                target_host_id: None,
                host_port: None,
                source_template_id: None,
                source_project_id: None,
                workflow_node_descriptor: None,
            },
        )
        .await;
    assert!(dc.ok, "{:?}", dc.error);
    let dc_id = dc.data.unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    let apps_list = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppList {
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await;
    assert!(apps_list.ok, "{:?}", apps_list.error);
    let caps = apps_list.data.unwrap()["app_capabilities"].clone();
    assert_eq!(caps[&sc_id]["can_backup"], false);
    assert_eq!(caps[&sc_id]["can_derive_project"], false);
    assert_eq!(caps[&dc_id]["can_backup"], false);
    assert_eq!(caps[&dc_id]["can_derive_project"], false);

    // Backup action against Shortcut app MUST fail honestly!
    let bad_backup = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                action: "backup".into(),
                app_id: sc_id,
                deployment_id: None,
                release_id: None,
                target_host_id: None,
                host_port: None,
                driver_kind: None,
                backup_id: None,
                delete_volumes: None,
                delete_project: None,
                is_emergency_recovery: None,
            },
        )
        .await;
    assert!(!bad_backup.ok);
    assert_eq!(bad_backup.error.unwrap().code, ErrorCode::InvalidParams);
}

#[tokio::test]
async fn c04_container_list_query_status_app_filters_delete_impact_and_action_errors() {
    let home = TempDirGuard::new("c04-home");
    let bus = CommandBus::new(ProfileConfig::resolve_with_home(home.path(), Some("c04")));
    let store_dir = home.path().join(".wpmmcc-dev-c04").join("v2-state");
    fs::create_dir_all(&store_dir).unwrap();
    let now = Utc::now().to_rfc3339();

    let c1 = ManagedContainerRecord {
        container_id: "ctr_alpha_111".into(),
        name: "billing-worker".into(),
        target_kind: "local".into(),
        server_id: None,
        server_name: None,
        base_preset: "node-ts".into(),
        image: "node:20-alpine".into(),
        binding_kind: "app_deployment".into(),
        git_url: None,
        project_id: Some("proj_bill".into()),
        project_dir: None,
        app_id: Some("fapp_bill".into()),
        deployment_id: Some("fdep_bill".into()),
        env_stage: Some("prod".into()),
        host_port: 18401,
        container_port: 3000,
        status: "stopped".into(),
        runtime_driver: "local_http_process (pid=none)".into(),
        tunnel_domain: None,
        auto_hardened_keys: vec![],
        created_at: now.clone(),
        updated_at: now.clone(),
    };
    let c2 = ManagedContainerRecord {
        container_id: "ctr_beta_222".into(),
        name: "cache-redis".into(),
        target_kind: "local".into(),
        server_id: None,
        server_name: None,
        base_preset: "node-ts".into(),
        image: "redis:7-alpine".into(),
        binding_kind: "project_env".into(),
        git_url: None,
        project_id: Some("proj_cache".into()),
        project_dir: None,
        app_id: None,
        deployment_id: None,
        env_stage: Some("dev".into()),
        host_port: 18402,
        container_port: 6379,
        status: "stopped".into(),
        runtime_driver: "docker".into(),
        tunnel_domain: None,
        auto_hardened_keys: vec![],
        created_at: now.clone(),
        updated_at: now.clone(),
    };
    fs::write(
        store_dir.join("containers.json"),
        serde_json::to_vec_pretty(&vec![c1, c2]).unwrap(),
    )
    .unwrap();
    fs::write(
        store_dir.join("container-runtime-state.json"),
        serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "entries": {
                "ctr_alpha_111": {
                    "container_id": "ctr_alpha_111",
                    "engine_container_id": "eng_9f8e7d6c",
                    "engine_driver": "docker",
                    "compose_project_dir": null,
                    "compose_project_name": "billing_compose_stack",
                    "target_kind": "local",
                    "server_id": null,
                    "last_observed_state": "stopped",
                    "updated_at": now,
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // Filter by engine name / compose service / short ID / app_id
    for q in ["billing-worker", "eng_9f8e", "billing_compose", "alpha_111"] {
        let res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ContainerList {
                    server_id: None,
                    project_id: None,
                    query: Some(q.into()),
                    status: None,
                    app_id: None,
                },
            )
            .await;
        assert!(res.ok, "{:?}", res.error);
        let rows = res.data.unwrap()["containers"].as_array().unwrap().clone();
        assert_eq!(rows.len(), 1, "query `{q}` should match exactly c1");
        assert_eq!(rows[0]["container_id"], "ctr_alpha_111");
        assert_eq!(rows[0]["delete_impact"]["can_delete_directly"], false);
        assert_eq!(rows[0]["delete_impact"]["associated_app_id"], "fapp_bill");
    }

    let by_app = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ContainerList {
                server_id: None,
                project_id: None,
                query: None,
                status: Some("stopped".into()),
                app_id: Some("fapp_bill".into()),
            },
        )
        .await;
    assert!(by_app.ok);
    assert_eq!(by_app.data.unwrap()["containers"].as_array().unwrap().len(), 1);

    // ContainerAction on container without engine instance MUST return structured error (`ok: false`)!
    let bad_start = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ContainerAction {
                container_id: "ctr_beta_222".into(),
                action: "start".into(),
                project_id: None,
                env_stage: None,
                tunnel_domain: None,
            },
        )
        .await;
    assert!(!bad_start.ok);
    assert!(bad_start.error.is_some());
}

#[tokio::test]
async fn u06_u07_server_probe_stops_at_tcp_reachable_for_plain_tcp_and_links_unified_target() {
    let home = TempDirGuard::new("u06-home");
    let bus = CommandBus::new(ProfileConfig::resolve_with_home(home.path(), Some("u06")));
    let unlock = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::VaultSetMasterPassword {
                current_passphrase: None,
                new_passphrase: "EphemeralTestVaultPass#2026".into(),
                idle_lock_secs: Some(900),
            },
        )
        .await;
    assert!(unlock.ok, "{:?}", unlock.error);

    // Plain local TCP listener (NOT an SSH server!)
    let tcp_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let plain_port = tcp_listener.local_addr().unwrap().port();
    let _accept_guard = std::thread::spawn(move || {
        while let Ok((_stream, _)) = tcp_listener.accept() {
            // Drop immediately without sending an SSH banner
        }
    });

    // 1. Server registered WITHOUT SSH credentials -> ServerProbe MUST stop at `tcp_reachable`, NEVER `ready`, and `os_arch == None`!
    let upsert_plain = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ServerUpsert {
                server_id: Some("srv_plain_tcp".into()),
                name: "Plain TCP Listener".into(),
                host: "127.0.0.1".into(),
                port: plain_port,
                ssh_user: "ubuntu".into(),
                auth_mode: "ssh_key".into(),
                credential_ref: None,
                runtime_kind: "docker".into(),
                workspace_dir: None,
                host_key_sha256: None,
                ssh_password: None,
                ssh_privkey: None,
            },
        )
        .await;
    assert!(upsert_plain.ok, "{:?}", upsert_plain.error);

    let probe_plain = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ServerProbe {
                server_id: "srv_plain_tcp".into(),
            },
        )
        .await;
    assert!(probe_plain.ok, "{:?}", probe_plain.error);
    let srv_plain = probe_plain.data.unwrap()["server"].clone();
    assert_eq!(srv_plain["status"], "tcp_reachable");
    assert_eq!(srv_plain["probe_stage"], "tcp_reachable");
    assert!(
        srv_plain["os_arch"].is_null(),
        "os_arch must be None when SSH auth has not completed, got {:?}",
        srv_plain["os_arch"]
    );
    assert_eq!(srv_plain["probe_stages"]["tcp_reachable"], true);
    assert_eq!(srv_plain["probe_stages"]["ssh_authenticated"], false);
    assert_eq!(srv_plain["probe_stages"]["deployable"], false);
    assert!(
        srv_plain["probe_note"]
            .as_str()
            .unwrap_or("")
            .contains("尚未完成 SSH 凭据/指纹认证")
    );

    // 2. U07: ServerUpsert WITH host_key_sha256 + ssh_password atomically links StoredRemoteTarget + Vault!
    let upsert_unified = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ServerUpsert {
                server_id: Some("srv_unified_1".into()),
                name: "Unified SSH Node".into(),
                host: "127.0.0.1".into(),
                port: plain_port,
                ssh_user: "ubuntu".into(),
                auth_mode: "vault_secret".into(),
                credential_ref: None,
                runtime_kind: "docker".into(),
                workspace_dir: None,
                host_key_sha256: Some("SHA256:testfingerprintplaceholder123456".into()),
                ssh_password: Some("ephemeral-test-pass-not-real".into()),
                ssh_privkey: None,
            },
        )
        .await;
    assert!(upsert_unified.ok, "{:?}", upsert_unified.error);
    let unified_srv = upsert_unified.data.unwrap()["server"].clone();
    assert_eq!(unified_srv["linked_target_id"], "srv_unified_1");
    assert_eq!(unified_srv["credential_ref"], "keyring:srv_unified_1");

    let targets_store =
        load_targets_store(&home.path().join(".wpmmcc-dev-u06")).expect("load targets store");
    assert!(
        targets_store
            .targets
            .iter()
            .any(|t| t.target_id == "srv_unified_1"),
        "ServerUpsert with credentials must atomically register unified StoredRemoteTarget"
    );

    // Probing that plain TCP port with credentials still fails SSH handshake -> stops at `tcp_reachable`, NEVER `ready`!
    let probe_bad_ssh = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ServerProbe {
                server_id: "srv_unified_1".into(),
            },
        )
        .await;
    assert!(probe_bad_ssh.ok, "{:?}", probe_bad_ssh.error);
    let srv_bad_ssh = probe_bad_ssh.data.unwrap()["server"].clone();
    assert_eq!(srv_bad_ssh["status"], "tcp_reachable");
    assert!(srv_bad_ssh["os_arch"].is_null());
}

#[tokio::test]
async fn f01_git_import_commit_lock_rejects_moved_branch_and_accepts_matching_sha() {
    let home = TempDirGuard::new("f01-home");
    let git_work = TempDirGuard::new("f01-git-work");
    let bare_repo = git_work.path().join("repo.git");
    let seed_repo = git_work.path().join("seed");
    fs::create_dir_all(&bare_repo).unwrap();
    fs::create_dir_all(&seed_repo).unwrap();

    run_git_checked(&bare_repo, &["init", "--bare", "--template="]);
    run_git_checked(&seed_repo, &["init", "--template="]);
    run_git_checked(&seed_repo, &["config", "user.name", "Tester"]);
    run_git_checked(&seed_repo, &["config", "user.email", "tester@example.invalid"]);
    run_git_checked(&seed_repo, &["checkout", "-b", "main"]);

    fs::write(
        seed_repo.join("package.json"),
        r#"{"name":"git-lock-demo","license":"ISC"}"#,
    )
    .unwrap();
    fs::write(seed_repo.join("Cargo.lock"), "# lock\n").unwrap();
    fs::write(
        seed_repo.join(".gitmodules"),
        "[submodule \"s\"]\n  path = s\n  url = https://example.invalid/s.git\n",
    )
    .unwrap();
    fs::write(
        seed_repo.join(".gitattributes"),
        "*.bin filter=lfs diff=lfs merge=lfs -text\n",
    )
    .unwrap();
    fs::write(seed_repo.join("Dockerfile"), "FROM alpine:3.20\nEXPOSE 8080\n").unwrap();
    run_git_checked(&seed_repo, &["add", "."]);
    run_git_checked(&seed_repo, &["commit", "-m", "v1"]);
    let commit_v1 = run_git_checked(&seed_repo, &["rev-parse", "HEAD"]);
    run_git_checked(
        &seed_repo,
        &["remote", "add", "origin", bare_repo.to_str().unwrap()],
    );
    run_git_checked(&seed_repo, &["push", "origin", "main"]);
    run_git_checked(&bare_repo, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    run_git_checked(&bare_repo, &["update-server-info"]);

    // Serve bare_repo over loopback Smart HTTP Git protocol (`git upload-pack --stateless-rpc`)
    let serve_root_refs = bare_repo.clone();
    let serve_root_pack = bare_repo.clone();
    let git_http_router = Router::new()
        .route(
            "/repo.git/info/refs",
            get(move |Query(params): Query<HashMap<String, String>>| {
                let root = serve_root_refs.clone();
                async move {
                    if params.get("service").map(String::as_str) != Some("git-upload-pack") {
                        return StatusCode::BAD_REQUEST.into_response();
                    }
                    let out = StdCommand::new("git")
                        .args(["upload-pack", "--stateless-rpc", "--advertise-refs"])
                        .arg(&root)
                        .output()
                        .unwrap();
                    let header_pkt = b"001e# service=git-upload-pack\n0000";
                    let mut body = Vec::with_capacity(header_pkt.len() + out.stdout.len());
                    body.extend_from_slice(header_pkt);
                    body.extend_from_slice(&out.stdout);
                    (
                        StatusCode::OK,
                        [(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("application/x-git-upload-pack-advertisement"),
                        )],
                        body,
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/repo.git/git-upload-pack",
            post(move |body: Bytes| {
                let root = serve_root_pack.clone();
                async move {
                    use std::io::Write;
                    use std::process::Stdio;
                    let mut child = StdCommand::new("git")
                        .args(["upload-pack", "--stateless-rpc"])
                        .arg(&root)
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null())
                        .spawn()
                        .unwrap();
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(&body);
                    }
                    let out = child.wait_with_output().unwrap();
                    (
                        StatusCode::OK,
                        [(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("application/x-git-upload-pack-result"),
                        )],
                        out.stdout,
                    )
                        .into_response()
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let repo_http_url = format!("http://{}/repo.git", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, git_http_router).await;
    });

    let bus = CommandBus::new(ProfileConfig::resolve_with_home(home.path(), Some("f01")));

    // 1. Preview captures resolved_commit_sha + submodules + lfs + license + lockfiles
    let preview = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::GithubSoftScan {
                repo_url: Some(repo_http_url.clone()),
                branch: Some("main".into()),
                base_dir: String::new(),
                local_path: None,
                dest_dir: None,
                ensure_governance: false,
                project_name: None,
                project_profile: None,
                expected_commit_sha: None,
            },
        )
        .await;
    assert!(preview.ok, "{:?}", preview.error);
    let det = preview.data.unwrap()["detection"].clone();
    assert_eq!(det["clone_ok"], true);
    assert_eq!(det["resolved_commit_sha"], commit_v1);
    assert_eq!(det["submodules_present"], true);
    assert_eq!(det["lfs_detected"], true);
    assert_eq!(det["detected_license"], "ISC");
    assert!(
        det["lockfiles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "Cargo.lock")
    );

    // 2. Branch moves to commit_v2 between preview and create!
    fs::write(seed_repo.join("README.md"), "branch moved to v2\n").unwrap();
    run_git_checked(&seed_repo, &["add", "README.md"]);
    run_git_checked(&seed_repo, &["commit", "-m", "v2"]);
    let commit_v2 = run_git_checked(&seed_repo, &["rev-parse", "HEAD"]);
    assert_ne!(commit_v1, commit_v2);
    run_git_checked(&seed_repo, &["push", "origin", "main"]);
    run_git_checked(&bare_repo, &["update-server-info"]);

    let dest_drift = home.path().join("projects-drift-test");
    let drift_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::GithubSoftScan {
                repo_url: Some(repo_http_url.clone()),
                branch: Some("main".into()),
                base_dir: String::new(),
                local_path: None,
                dest_dir: Some(dest_drift.to_string_lossy().to_string()),
                ensure_governance: true,
                project_name: Some("Drifted Import".into()),
                project_profile: Some(ProjectProfile::Web),
                expected_commit_sha: Some(commit_v1.clone()),
            },
        )
        .await;
    assert!(!drift_res.ok, "moved branch MUST be rejected by commit lock");
    let err = drift_res.error.unwrap();
    assert_eq!(err.code, ErrorCode::VersionConflict);
    assert!(err.message.contains("GIT_PREVIEW_COMMIT_DRIFT"));
    let drift_data = drift_res.data.unwrap();
    assert_eq!(drift_data["code"], "GIT_PREVIEW_COMMIT_DRIFT");
    assert_eq!(drift_data["expected_commit_sha"], commit_v1);
    assert_eq!(drift_data["actual_commit_sha"], commit_v2);
    assert!(
        !dest_drift.exists(),
        "cloned directory MUST be cleaned up on commit drift"
    );

    // 3. Re-import locked to commit_v2 SUCCEEDS!
    let dest_ok = home.path().join("projects-locked-ok");
    let ok_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::GithubSoftScan {
                repo_url: Some(repo_http_url),
                branch: Some("main".into()),
                base_dir: String::new(),
                local_path: None,
                dest_dir: Some(dest_ok.to_string_lossy().to_string()),
                ensure_governance: true,
                project_name: Some("Locked Import OK".into()),
                project_profile: Some(ProjectProfile::Web),
                expected_commit_sha: Some(commit_v2.clone()),
            },
        )
        .await;
    assert!(ok_res.ok, "{:?}", ok_res.error);
    assert!(dest_ok.join("wpmmcc.json").is_file());
    assert_eq!(
        ok_res.data.unwrap()["detection"]["resolved_commit_sha"],
        commit_v2
    );
}

#[tokio::test]
async fn f09_project_doc_read_list_and_stale_sha_conflict_returns_current_baseline() {
    let home = TempDirGuard::new("f09-home");
    let proj_dir = TempDirGuard::new("f09-proj");
    let bus = CommandBus::new(ProfileConfig::resolve_with_home(home.path(), Some("f09")));

    let init = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: proj_dir.path().to_string_lossy().to_string(),
                name: "Doc Readback".into(),
                profile: ProjectProfile::Script,
                overwrite: false,
            },
        )
        .await;
    assert!(init.ok, "{:?}", init.error);
    let pid = init.project_id.expect("project_id on ProjectInit envelope");

    // Create doc v1
    let v1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(proj_dir.path()),
            CommandRequest::AssetUpsert {
                asset_type: AssetType::Doc,
                id: "runbook".into(),
                title: "Operations Runbook".into(),
                content: "Step 1: check health.".into(),
                expected_sha256: None,
            },
        )
        .await;
    assert!(v1.ok, "{:?}", v1.error);
    let sha_v1 = v1.data.unwrap()["content_sha256"]
        .as_str()
        .unwrap()
        .to_string();

    // ProjectDocList returns the doc with its SHA-256 baseline
    let listed = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(proj_dir.path()),
            CommandRequest::ProjectDocList {
                doc_kind: Some("doc".into()),
            },
        )
        .await;
    assert!(listed.ok, "{:?}", listed.error);
    let docs = listed.data.unwrap()["docs"].as_array().unwrap().clone();
    assert!(docs
        .iter()
        .any(|d| d["doc_id"] == "runbook" && d["content_sha256"] == sha_v1));

    // ProjectDocRead returns full body + content_sha256 + updated_at
    let read_v1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(proj_dir.path()),
            CommandRequest::ProjectDocRead {
                doc_kind: "doc".into(),
                doc_id: "runbook".into(),
            },
        )
        .await;
    assert!(read_v1.ok, "{:?}", read_v1.error);
    let r1 = read_v1.data.unwrap();
    assert_eq!(r1["doc_id"], "runbook");
    assert_eq!(r1["doc_kind"], "doc");
    assert_eq!(r1["content_sha256"], sha_v1);
    assert!(r1["content"].as_str().unwrap().contains("Step 1: check health."));
    assert!(r1["updated_at"].as_str().is_some_and(|s| !s.is_empty()));

    // Update doc to v2 with matching baseline sha_v1
    let v2 = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(proj_dir.path()),
            CommandRequest::AssetUpsert {
                asset_type: AssetType::Doc,
                id: "runbook".into(),
                title: "Operations Runbook".into(),
                content: "Step 1: check health.\nStep 2: verify backups.".into(),
                expected_sha256: Some(sha_v1.clone()),
            },
        )
        .await;
    assert!(v2.ok, "{:?}", v2.error);
    let sha_v2 = v2.data.unwrap()["content_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(sha_v1, sha_v2);

    // Stale overwrite using sha_v1 MUST reject with VersionConflict AND return current_sha256 + current_content!
    let stale = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(proj_dir.path()),
            CommandRequest::AssetUpsert {
                asset_type: AssetType::Doc,
                id: "runbook".into(),
                title: "Operations Runbook".into(),
                content: "Stale edit that must not overwrite.".into(),
                expected_sha256: Some(sha_v1),
            },
        )
        .await;
    assert!(!stale.ok);
    assert_eq!(stale.error.unwrap().code, ErrorCode::VersionConflict);
    let conflict_data = stale.data.expect("conflict payload must be attached on VersionConflict");
    assert_eq!(conflict_data["conflict"], true);
    assert_eq!(conflict_data["current_sha256"], sha_v2);
    assert!(
        conflict_data["current_content"]
            .as_str()
            .unwrap()
            .contains("Step 2: verify backups.")
    );
    // Verify disk content was NOT overwritten
    let disk = fs::read_to_string(proj_dir.path().join("docs/runbook.md")).unwrap();
    assert!(disk.contains("Step 2: verify backups."));
    assert!(!disk.contains("Stale edit"));

    // Verify MCP cannot call ProjectDocRead or ProjectDocList (UI/CLI only)
    let mcp_read = bus
        .dispatch(
            &CallerContext::AgentMcp {
                session_project_id: Some(pid),
                session_id: "mcp-doc".into(),
            },
            Some(proj_dir.path()),
            CommandRequest::ProjectDocRead {
                doc_kind: "doc".into(),
                doc_id: "runbook".into(),
            },
        )
        .await;
    assert!(!mcp_read.ok);
}
