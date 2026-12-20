//! Phase 6.3 Backend Closure Integration Tests (`C-01`, `C-02`, `C-03`, `C-04.3`, `C-05`, `O-01`, `O-03`, `O-04`).
//!
//! Covers:
//! 1. `C-01`: `DeployContinuationConfirmApp` preserves `host_port`, materializes `deploy/docker-compose.yml`,
//!    registers `ManagedContainerRecord` in `containers.json`, and persists `FadeRelease` + `FadeDeployment`.
//! 2. `C-02`: Type-4 `ProjectOutput` `source_project_root_path` separation, real `.tar.gz` `FadeProjectExportGuard`,
//!    production (`!fixture`) `"deploy"` / `"probe_health"` / `"stop"` / `"start"` / `"uninstall"` lifecycle,
//!    and real `WorkflowNodeKind::Skill` (BYO LLM), `AppProjectOutput`, and `AppShortcut` DAG execution.
//! 3. `C-03`: Offline 18-solution built-in seed fallback and `CatalogIndustrySolutionsInstall` writing
//!    sample workflows directly to `<v2_store_dir>/workflows/<wf_id>.json` discoverable via `WorkflowList`.
//! 4. `C-05`: `TunnelRouteList` 2D route merge + `TunnelReverseUnbind` clearing `ManagedContainerRecord.tunnel_domain`,
//!    `DataConnectionTest` live JSON-RPC `tools/list` probe, `FadeAppRegisterTyped` in-place `app_id` edit +
//!    `FadeAppShortcutLaunch`, and `ProjectResourceBindingsSave` / `ProjectResourceBindingsGet`.
//! 5. `O-01`, `O-03`, `O-04`: Two-step UTF-8 Chinese org template upload (`/v1/org/templates/uploads` + `PUT .../content`),
//!    SHA-256 verified download & `OrgTemplateMaterialize` (`install_app`, `create_project`, `mount_skill`),
//!    empty-grant security + auto-sync of Org MCP Gateway (`mcpgw_...`) & Org Bastion hosts,
//!    Org Git `proxy_remote_url` + F02 PR fields, Org escrowed backup (`presign-upload` / `presign-download` +
//!    stray-passphrase escrow enforcement) + personal `WPMBAK1` `BackupRestore` with explicit `passphrase`,
//!    and HTTP revocation handoff upload (`POST /v1/org/revocations/{id}/handoff`) reaching `CleanedVerified` in one cycle.

use std::collections::HashMap;
use std::fs;
use std::io::Read as _;
use std::net::TcpListener as StdTcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};

use axum::{
    Json as AxumJson, Router,
    body::Bytes,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post, put},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{
    AppShortcutSpec, BackupPlanRunReq, BackupPlanUpsertReq, BackupProviderKind,
    ByoModelConfigUpsertReq, CommandRequest, DataConnectionConnectReq, ErrorCode, FadeAction,
    FadeAppType, FadeAssetEnvelope, FadeAssetType, FadeDeviceRecord, FadeHandoffManifest,
    FadeLicenseState, FadeOrgMemberGrant, FadeOrgRole, FadeRevocationOrder, FadeRevocationState,
    FadeRevocationTrigger, FadeWorkspace, FadeWorkspaceType, GitRepoOperateReq,
    IndustrySolutionInstallReq, OrgTemplateMaterializeReq, OrgTemplateSubmitReq,
    PERSONAL_WORKSPACE_ID, ProjectProfile, ProjectResourceBindingsDto,
    TunnelReverseBindReq, WORKFLOW_DEFINITION_SCHEMA_VERSION, WorkflowDefinition, WorkflowEdge,
    WorkflowNode, WorkflowNodeKind,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-p63-closures-{label}-{}",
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

fn pick_free_port() -> u16 {
    StdTcpListener::bind(("127.0.0.1", 0))
        .expect("bind ephemeral port")
        .local_addr()
        .expect("local_addr")
        .port()
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

async fn new_unlocked_bus(profile: ProfileConfig) -> CommandBus {
    let bus = CommandBus::new(profile);
    let set_pw = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::VaultSetMasterPassword {
                current_passphrase: None,
                new_passphrase: "Test-Master-Vault-Password-P63!".into(),
                idle_lock_secs: Some(3600),
            },
        )
        .await;
    assert!(set_pw.ok, "VaultSetMasterPassword failed: {:?}", set_pw.error);
    bus
}

fn empty_container_list_req() -> CommandRequest {
    CommandRequest::ContainerList {
        server_id: None,
        project_id: None,
        query: None,
        status: None,
        app_id: None,
    }
}

fn build_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let gz = flate2::GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), flate2::Compression::default());
    let mut tar_builder = tar::Builder::new(gz);
    tar_builder.mode(tar::HeaderMode::Deterministic);
    for (rel, content) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        tar_builder
            .append_data(&mut header, *rel, &content[..])
            .expect("append tar entry");
    }
    tar_builder
        .into_inner()
        .expect("finish tar")
        .finish()
        .expect("finish gz")
}

#[tokio::test]
async fn c01_deploy_continuation_confirm_app_materializes_compose_deployment_and_container() {
    let tmp = TempDirGuard::new("c01");
    let profile = ProfileConfig::resolve_with_home(&tmp.0, Some("p63-c01"));
    let bus = new_unlocked_bus(profile.clone()).await;

    let free_port = pick_free_port();
    let ticket = bus
        .capture_deploy_failure_continuation(
            "https://github.com/example/demo-service.git",
            "local",
            Some("C01ConfirmedService"),
            Some(free_port),
            vec!["clone".into()],
            "compose_up",
            "port busy during initial attempt",
            None,
        )
        .await
        .expect("capture continuation");

    let compose_yaml = format!(
        "services:\n  web:\n    image: nginx:1.27-alpine\n    read_only: false\n    security_opt:\n      - no-new-privileges:true\n    ports:\n      - '127.0.0.1:{free_port}:80'\n"
    );

    let confirm_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DeployContinuationConfirmApp {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                task_id: ticket.task_id.clone(),
                app_name: "C01ConfirmedService".into(),
                target_host_id: "local".into(),
                host_port: free_port,
                worktree_path: None,
                compose_yaml: Some(compose_yaml.clone()),
            },
        )
        .await;
    assert!(confirm_res.ok, "confirm_app failed: {:?}", confirm_res.error);
    let data = confirm_res.data.unwrap();
    let app_id = data["application"]["app_id"].as_str().unwrap().to_string();
    let dep_id = data["deployment"]["deployment_id"].as_str().unwrap().to_string();
    let cid = data["container_id"].as_str().unwrap().to_string();
    assert_eq!(data["deployment"]["host_port"], json!(free_port));
    assert_eq!(data["deployment"]["driver_kind"], json!("docker_compose"));
    assert_eq!(
        data["workflow_node_descriptor"]["entrypoint"],
        json!(format!("http://127.0.0.1:{free_port}"))
    );

    // Compose file materialized on disk
    let compose_path = PathBuf::from(data["compose_path"].as_str().unwrap());
    assert!(compose_path.is_file());
    assert!(fs::read_to_string(&compose_path).unwrap().contains("nginx:1.27-alpine"));

    // ManagedContainerRecord exists in ContainerList with matching host_port & deployment_id
    let ctrs = bus
        .dispatch(&CallerContext::HumanUi, None, empty_container_list_req())
        .await;
    assert!(ctrs.ok);
    let ctr_arr = ctrs.data.unwrap()["containers"].as_array().unwrap().clone();
    let matched_ctr = ctr_arr
        .iter()
        .find(|c| c["container_id"].as_str() == Some(cid.as_str()))
        .expect("ManagedContainerRecord must exist in containers.json");
    assert_eq!(matched_ctr["app_id"], json!(app_id));
    assert_eq!(matched_ctr["deployment_id"], json!(dep_id));
    assert_eq!(matched_ctr["host_port"], json!(free_port));

    // Clean up any started container
    let _ = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                action: "uninstall".into(),
                app_id,
                deployment_id: Some(dep_id),
                release_id: None,
                target_host_id: Some("local".into()),
                host_port: None,
                driver_kind: None,
                backup_id: None,
                delete_volumes: Some(true),
                delete_project: None,
                is_emergency_recovery: None,
            },
        )
        .await;
}

#[tokio::test]
async fn c02_type4_project_output_deploy_lifecycle_real_targz_export_and_workflow_nodes() {
    let tmp = TempDirGuard::new("c02");
    let profile = ProfileConfig::resolve_with_home(&tmp.0, Some("p63-c02"));
    let bus = new_unlocked_bus(profile.clone()).await;

    // 1. Create a real project with source files
    let proj_dir = tmp.0.join("c02-webapp");
    let init = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: proj_dir.to_string_lossy().into_owned(),
                name: "C02 WebApp".into(),
                profile: ProjectProfile::Web,
                overwrite: false,
            },
        )
        .await;
    assert!(init.ok, "ProjectInit failed: {:?}", init.error);
    let init_data = init.data.unwrap();
    let proj_id = init_data["project"]["project_id"]
        .as_str()
        .or_else(|| init_data["project_id"].as_str())
        .unwrap()
        .to_string();
    fs::write(
        proj_dir.join("index.html"),
        "<html><body>C02-LIVE-OUTPUT-OK</body></html>",
    )
    .unwrap();
    fs::write(proj_dir.join("LICENSE"), "MIT License\n").unwrap();

    // 2. Publish release -> verify source_project_root_path vs source_archive_path
    let port = pick_free_port();
    let pub_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_dir),
            CommandRequest::FadeProjectPublishRelease {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                project_id: proj_id.clone(),
                app_id: None,
                app_name: "C02 Output App".into(),
                version: "1.0.0".into(),
                default_port: port,
                license_spdx: Some("MIT".into()),
                license: None,
                build_target: None,
                notes: Some("Initial release".into()),
            },
        )
        .await;
    assert!(pub_res.ok, "PublishRelease failed: {:?}", pub_res.error);
    let pub_data = pub_res.data.unwrap();
    let app_id = pub_data["application_id"].as_str().unwrap().to_string();
    let rel_id = pub_data["release"]["release_id"].as_str().unwrap().to_string();

    let app_list = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppList {
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await
        .data
        .unwrap();
    let app_val = app_list["applications"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["app_id"].as_str() == Some(app_id.as_str()))
        .expect("published app");
    let canon_proj_dir = fs::canonicalize(&proj_dir).unwrap_or_else(|_| proj_dir.clone());
    let actual_root = PathBuf::from(app_val["source_project_root_path"].as_str().unwrap());
    let canon_actual_root = fs::canonicalize(&actual_root).unwrap_or(actual_root);
    assert_eq!(
        canon_actual_root,
        canon_proj_dir,
        "source_project_root_path must store the real project directory"
    );
    assert!(
        app_val["source_archive_path"]
            .as_str()
            .unwrap()
            .ends_with(".tar.gz"),
        "source_archive_path must point to the immutable .tar.gz archive"
    );

    // 3. FadeProjectExportGuard writes a REAL .tar.gz tarball of the project directory!
    let export_tar_gz = tmp.0.join("exported-c02.tar.gz");
    let exp_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_dir),
            CommandRequest::FadeProjectExportGuard {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                project_id: proj_id.clone(),
                output_path: export_tar_gz.to_string_lossy().into_owned(),
            },
        )
        .await;
    assert!(exp_res.ok, "ExportGuard failed: {:?}", exp_res.error);
    let raw_exported = fs::read(&export_tar_gz).unwrap();
    assert_eq!(
        &raw_exported[..2],
        &[0x1F, 0x8B],
        "exported .tar.gz must be real gzip bytes, not JSON"
    );
    let mut dec = flate2::read::GzDecoder::new(raw_exported.as_slice());
    let mut tar_bytes = Vec::new();
    dec.read_to_end(&mut tar_bytes).unwrap();
    let mut archive = tar::Archive::new(tar_bytes.as_slice());
    let entry_names: Vec<String> = archive
        .entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
        .collect();
    assert!(entry_names.iter().any(|n| n == "index.html"));
    assert!(entry_names.iter().any(|n| n == "wpmmcc.json"));

    // 4. Production (`!fixture`) Type-4 `"deploy"` -> `"probe_health"`
    let dep_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                action: "deploy".into(),
                app_id: app_id.clone(),
                deployment_id: None,
                release_id: Some(rel_id),
                target_host_id: Some("local".into()),
                host_port: Some(port),
                driver_kind: None,
                backup_id: None,
                delete_volumes: None,
                delete_project: None,
                is_emergency_recovery: None,
            },
        )
        .await;
    assert!(dep_res.ok, "Type-4 production deploy failed: {:?}", dep_res.error);
    let dep_data = dep_res.data.unwrap();
    let dep_id = dep_data["deployment"]["deployment_id"].as_str().unwrap().to_string();
    assert_eq!(dep_data["deployment"]["runtime_state"], "runtime_running");
    assert_eq!(dep_data["deployment"]["business_health_state"], "business_healthy");

    let probe_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                action: "probe_health".into(),
                app_id: app_id.clone(),
                deployment_id: Some(dep_id.clone()),
                release_id: None,
                target_host_id: Some("local".into()),
                host_port: None,
                driver_kind: None,
                backup_id: None,
                delete_volumes: None,
                delete_project: None,
                is_emergency_recovery: None,
            },
        )
        .await;
    assert!(probe_res.ok);
    assert_eq!(
        probe_res.data.unwrap()["deployment"]["business_health_state"],
        "business_healthy"
    );

    // 5. Real Workflow Execution of `Skill` (with BYO OpenAI LLM), `AppProjectOutput`, and `AppShortcut`
    let llm_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let llm_addr = llm_listener.local_addr().unwrap();
    let llm_app = Router::new().route(
        "/v1/chat/completions",
        post(|AxumJson(body): AxumJson<Value>| async move {
            let sys = body["messages"][0]["content"].as_str().unwrap_or("");
            AxumJson(json!({
                "choices": [{
                    "message": { "content": format!("SKILL_LLM_OK: {sys}") }
                }]
            }))
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(llm_listener, llm_app).await;
    });

    let byo_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ByoModelConfigUpsert {
                req: ByoModelConfigUpsertReq {
                    config_id: Some("byo_c02_llm".into()),
                    name: "Local Test LLM".into(),
                    provider_kind: "openai".into(),
                    base_url: format!("http://{llm_addr}/v1"),
                    model: "gpt-4o-mini".into(),
                    api_key: Some("sk-test-c02-key".into()),
                    workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                },
            },
        )
        .await;
    assert!(byo_res.ok, "ByoModelConfigUpsert failed: {:?}", byo_res.error);

    let sc_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppRegisterTyped {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_id: None,
                app_name: "Local Output Shortcut".into(),
                app_type: FadeAppType::Shortcut,
                shortcut_spec: Some(AppShortcutSpec {
                    target_kind: "http_url".into(),
                    target: format!("http://127.0.0.1:{port}/health"),
                    args: vec![],
                    working_dir: None,
                    open_in_browser: false,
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
    assert!(sc_res.ok);
    let sc_app_id = sc_res.data.unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    let wf_def = WorkflowDefinition {
        schema_version: WORKFLOW_DEFINITION_SCHEMA_VERSION,
        workflow_id: "wf_c02_real_nodes".into(),
        workspace_id: PERSONAL_WORKSPACE_ID.into(),
        name: "C02 Real Executors".into(),
        description: "Tests Skill, AppProjectOutput, and AppShortcut".into(),
        nodes: vec![
            WorkflowNode {
                node_id: "n_skill".into(),
                kind: WorkflowNodeKind::Skill,
                label: "Audit Skill".into(),
                position_x: 0.0,
                position_y: 0.0,
                config: json!({
                    "skill_id": "audit-helper",
                    "skill_markdown": "# Audit Skill\nInspect release {{tag}}",
                    "byo_model_id": "byo_c02_llm",
                    "allow_private_network": true,
                    "inputs": { "tag": "v1.0.0" }
                }),
                timeout_secs: Some(15),
                retry_count: 0,
            },
            WorkflowNode {
                node_id: "n_proj_out".into(),
                kind: WorkflowNodeKind::AppProjectOutput,
                label: "Invoke Type-4 App".into(),
                position_x: 200.0,
                position_y: 0.0,
                config: json!({
                    "app_id": app_id,
                    "endpoint_path": "/index.html",
                    "method": "GET",
                    "allow_private_network": true
                }),
                timeout_secs: Some(15),
                retry_count: 0,
            },
            WorkflowNode {
                node_id: "n_shortcut".into(),
                kind: WorkflowNodeKind::AppShortcut,
                label: "Invoke Shortcut".into(),
                position_x: 400.0,
                position_y: 0.0,
                config: json!({
                    "app_id": sc_app_id,
                    "invoke_http": true,
                    "allow_private_network": true
                }),
                timeout_secs: Some(15),
                retry_count: 0,
            },
        ],
        edges: vec![
            WorkflowEdge {
                edge_id: "e1".into(),
                source: "n_skill".into(),
                target: "n_proj_out".into(),
                source_handle: None,
                condition_expr: None,
            },
            WorkflowEdge {
                edge_id: "e2".into(),
                source: "n_proj_out".into(),
                target: "n_shortcut".into(),
                source_handle: None,
                condition_expr: None,
            },
        ],
        triggers: vec![],
        target_execution_host: "local".into(),
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
    };

    assert!(
        bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave { definition: wf_def }
        )
        .await
        .ok
    );

    let trig = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_c02_real_nodes".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                inputs: json!({}),
                trigger_kind: None,
            },
        )
        .await;
    assert!(trig.ok, "WorkflowTrigger failed: {:?}", trig.error);
    let run_val = &trig.data.unwrap()["run"];
    assert_eq!(run_val["status"], "succeeded", "run_val={run_val}");
    let logs = run_val["node_logs"].as_array().unwrap();
    let skill_out = &logs.iter().find(|l| l["node_id"] == "n_skill").unwrap()["output"];
    assert_eq!(skill_out["applied"], true);
    assert!(
        skill_out["output"]
            .as_str()
            .unwrap_or("")
            .contains("Inspect release v1.0.0"),
        "skill_out={skill_out}"
    );
    let proj_out = &logs.iter().find(|l| l["node_id"] == "n_proj_out").unwrap()["output"];
    assert_eq!(proj_out["invoked"], "http");
    assert!(
        proj_out["content"]
            .as_str()
            .unwrap_or("")
            .contains("C02-LIVE-OUTPUT-OK"),
        "proj_out={proj_out}"
    );
    let sc_out = &logs.iter().find(|l| l["node_id"] == "n_shortcut").unwrap()["output"];
    assert_eq!(sc_out["invoked"], "http");
    assert_eq!(sc_out["status"], 200);

    // 6. Stop -> Start -> Uninstall lifecycle
    for act in ["stop", "start", "uninstall"] {
        let r = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: act.into(),
                    app_id: app_id.clone(),
                    deployment_id: Some(dep_id.clone()),
                    release_id: None,
                    target_host_id: Some("local".into()),
                    host_port: None,
                    driver_kind: None,
                    backup_id: None,
                    delete_volumes: None,
                    delete_project: None,
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(r.ok, "Type-4 `{act}` failed: {:?}", r.error);
    }
}

#[tokio::test]
async fn c03_industry_solutions_offline_18_seed_and_workflow_materialization_into_workflows_dir() {
    let tmp = TempDirGuard::new("c03");
    let profile = ProfileConfig::resolve_with_home(&tmp.0, Some("p63-c03"));
    let bus = new_unlocked_bus(profile.clone()).await;

    let unreachable_api = "http://127.0.0.1:9";
    let list_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::CatalogIndustrySolutionsList {
                api_base_url: Some(unreachable_api.into()),
                industry_key: None,
                force_sync: Some(false),
            },
        )
        .await;
    assert!(list_res.ok, "offline solutions list failed: {:?}", list_res.error);
    let list_data = list_res.data.unwrap();
    assert_eq!(list_data["sync_source"], "builtin_seed");
    let solutions = list_data["items"].as_array().unwrap();
    assert_eq!(
        solutions.len(),
        18,
        "built-in offline fallback must embed all 18 official industry solutions"
    );
    let first_sol_id = solutions[0]["solution_id"]
        .as_str()
        .or_else(|| solutions[0]["slug"].as_str())
        .unwrap()
        .to_string();

    // Install sample workflow offline and verify it is written directly to `<v2_store_dir>/workflows/<wf_id>.json`
    // and immediately listed by `WorkflowList`!
    let inst_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::CatalogIndustrySolutionsInstall {
                req: IndustrySolutionInstallReq {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    solution_id: first_sol_id,
                    target_host_id: Some("local".into()),
                    target_agents: vec![],
                    install_sample_workflow: true,
                    api_base_url: Some(unreachable_api.into()),
                },
            },
        )
        .await;
    assert!(inst_res.ok, "solution install failed: {:?}", inst_res.error);
    let inst_data = inst_res.data.unwrap();
    let wf_id = inst_data["report"]["imported_workflow_id"]
        .as_str()
        .or_else(|| inst_data["imported_workflow_id"].as_str())
        .expect("imported_workflow_id must be returned")
        .to_string();

    let wf_file = profile
        .data_dir
        .join("v2-state")
        .join("workflows")
        .join(format!("{wf_id}.json"));
    assert!(
        wf_file.is_file(),
        "workflow definition must be written to workflows/<wf_id>.json"
    );

    let wf_list = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowList {
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await;
    assert!(wf_list.ok);
    let wf_arr = wf_list.data.unwrap()["workflows"].as_array().unwrap().clone();
    assert!(
        wf_arr.iter().any(|w| w["workflow_id"].as_str() == Some(wf_id.as_str())),
        "WorkflowList must discover installed industry solution workflow"
    );
}

#[tokio::test]
async fn c05_tunnel_2d_merge_unbind_dataconnection_test_shortcut_edit_launch_and_project_bindings() {
    let tmp = TempDirGuard::new("c05");
    let profile = ProfileConfig::resolve_with_home(&tmp.0, Some("p63-c05"));
    let bus = new_unlocked_bus(profile.clone()).await;

    // 1. Seed a container record, bind a 2D cf_tunnel route, verify TunnelRouteList merge & container.tunnel_domain, then unbind!
    let v2_dir = profile.data_dir.join("v2-state");
    fs::create_dir_all(&v2_dir).unwrap();
    fs::write(
        v2_dir.join("containers.json"),
        serde_json::to_vec_pretty(&json!([{
            "container_id": "ctr_c05_demo",
            "name": "c05-demo",
            "target_kind": "local",
            "base_preset": "node",
            "image": "node:20-alpine",
            "binding_kind": "standalone",
            "host_port": 18321,
            "container_port": 3000,
            "status": "running",
            "runtime_driver": "docker",
            "tunnel_domain": null,
            "auto_hardened_keys": [],
            "created_at": Utc::now().to_rfc3339(),
            "updated_at": Utc::now().to_rfc3339()
        }]))
        .unwrap(),
    )
    .unwrap();

    let bind_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::TunnelReverseBind {
                req: TunnelReverseBindReq {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    target_host_id: "local".into(),
                    tunnel_domain: "c05-app.example.com".into(),
                    local_target_url: "http://127.0.0.1:18321".into(),
                    remote_bind_port: None,
                    container_id: Some("ctr_c05_demo".into()),
                    project_id: None,
                    tunnel_mode: Some("cf_tunnel".into()),
                    enable_https: true,
                    enabled: true,
                },
            },
        )
        .await;
    assert!(bind_res.ok, "TunnelReverseBind failed: {:?}", bind_res.error);
    let route_id = bind_res.data.unwrap()["route"]["route_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Container's tunnel_domain updated!
    let ctrs = bus
        .dispatch(&CallerContext::HumanUi, None, empty_container_list_req())
        .await
        .data
        .unwrap();
    assert_eq!(
        ctrs["containers"][0]["tunnel_domain"],
        json!("c05-app.example.com")
    );

    // TunnelRouteList merges 2D route!
    let routes = bus
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::TunnelRouteList)
        .await
        .data
        .unwrap();
    assert!(
        routes["routes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["route_id"].as_str() == Some(route_id.as_str())),
        "TunnelRouteList must include 2D routes from tunnel-routes-2d.json"
    );

    // Unbind removes 2D route AND clears container.tunnel_domain!
    let unbind = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::TunnelReverseUnbind {
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                route_id: route_id.clone(),
            },
        )
        .await;
    assert!(unbind.ok, "TunnelReverseUnbind failed: {:?}", unbind.error);
    let routes_after = bus
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::TunnelRouteList)
        .await
        .data
        .unwrap();
    assert!(
        !routes_after["routes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["route_id"].as_str() == Some(route_id.as_str()))
    );
    let ctrs_after = bus
        .dispatch(&CallerContext::HumanUi, None, empty_container_list_req())
        .await
        .data
        .unwrap();
    assert!(ctrs_after["containers"][0]["tunnel_domain"].is_null());

    // 2. Real DataConnectionTest probe against a mock JSON-RPC MCP server
    let mcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mcp_addr = mcp_listener.local_addr().unwrap();
    let mcp_app = Router::new().route(
        "/mcp",
        post(|headers: HeaderMap, AxumJson(body): AxumJson<Value>| async move {
            assert_eq!(
                headers.get("authorization").and_then(|v| v.to_str().ok()),
                Some("Bearer mcp_secret_tok_123")
            );
            assert_eq!(body["method"], "tools/list");
            AxumJson(json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "tools": [
                        { "name": "list_issues" },
                        { "name": "create_comment" }
                    ]
                }
            }))
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(mcp_listener, mcp_app).await;
    });

    let dc_conn = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DataConnectionConnect {
                req: DataConnectionConnectReq {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    platform_id: "github".into(),
                    app_name: "C05 GitHub MCP".into(),
                    transport_kind: "official_remote_http".into(),
                    auth_mode: "bearer_token".into(),
                    endpoint_url: Some(format!("http://{mcp_addr}/mcp")),
                    token_or_secret: Some("mcp_secret_tok_123".into()),
                    oauth_code: None,
                    oauth_state: None,
                    oauth_code_verifier: None,
                    granted_scopes: Some("read_only".into()),
                    target_host_id: None,
                    container_image: None,
                    org_connection_id: None,
                },
            },
        )
        .await;
    assert!(dc_conn.ok, "DataConnectionConnect failed: {:?}", dc_conn.error);
    let dc_app_id = dc_conn.data.unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    let dc_test = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DataConnectionTest {
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                connection_id: dc_app_id.clone(),
            },
        )
        .await;
    assert!(dc_test.ok, "DataConnectionTest failed: {:?}", dc_test.error);
    let probe = dc_test.data.unwrap();
    assert_eq!(probe["ok"], true, "probe={probe}");
    assert_eq!(probe["tools_count"], 2);

    // 3. Type-2 Shortcut in-place edit (`app_id: Some(...)`) + `FadeAppShortcutLaunch`
    let sc1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppRegisterTyped {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_id: None,
                app_name: "Grafana v1".into(),
                app_type: FadeAppType::Shortcut,
                shortcut_spec: Some(AppShortcutSpec {
                    target_kind: "http_url".into(),
                    target: "https://grafana.example.com/v1".into(),
                    args: vec![],
                    working_dir: None,
                    open_in_browser: false,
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
    assert!(sc1.ok);
    let sc_id = sc1.data.unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    let sc2 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppRegisterTyped {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_id: Some(sc_id.clone()),
                app_name: "Grafana v2 Updated".into(),
                app_type: FadeAppType::Shortcut,
                shortcut_spec: Some(AppShortcutSpec {
                    target_kind: "http_url".into(),
                    target: "https://grafana.example.com/v2".into(),
                    args: vec![],
                    working_dir: None,
                    open_in_browser: false,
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
    assert!(sc2.ok);
    assert_eq!(sc2.data.unwrap()["updated"], true);

    let apps = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppList {
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await
        .data
        .unwrap();
    let shortcuts: Vec<&Value> = apps["applications"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["app_type"] == "shortcut")
        .collect();
    assert_eq!(shortcuts.len(), 1, "in-place shortcut edit must not duplicate");
    assert_eq!(shortcuts[0]["name"], "Grafana v2 Updated");

    let launch = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppShortcutLaunch {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_id: sc_id.clone(),
            },
        )
        .await;
    assert!(launch.ok, "FadeAppShortcutLaunch failed: {:?}", launch.error);
    assert_eq!(launch.data.unwrap()["target"], "https://grafana.example.com/v2");

    // 4. Project Resource Association Persistence
    let pdir = tmp.0.join("c05-proj");
    fs::create_dir_all(&pdir).unwrap();
    let save_b = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&pdir),
            CommandRequest::ProjectResourceBindingsSave {
                bindings: ProjectResourceBindingsDto {
                    project_dir: pdir.to_string_lossy().into_owned(),
                    project_id: Some("proj_c05".into()),
                    container_ids: vec!["ctr_c05_demo".into()],
                    app_ids: vec![sc_id],
                    data_connection_ids: vec![dc_app_id],
                    server_ids: vec!["srv_1".into()],
                    updated_at: String::new(),
                },
            },
        )
        .await;
    assert!(save_b.ok);
    let loaded_b = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&pdir),
            CommandRequest::ProjectResourceBindingsGet { project_dir: None },
        )
        .await;
    assert!(loaded_b.ok);
    let b_val = &loaded_b.data.unwrap()["bindings"];
    assert_eq!(b_val["container_ids"], json!(["ctr_c05_demo"]));
    assert_eq!(b_val["server_ids"], json!(["srv_1"]));
}

type MockTemplateMap = HashMap<String, (Value, Vec<u8>)>;

#[derive(Clone)]
struct MockOrg63State {
    base_url: Arc<StdMutex<String>>,
    keypair_pkcs8: Arc<Vec<u8>>,
    revoked: Arc<StdMutex<bool>>,
    device_id: Arc<StdMutex<String>>,
    uploads_init: Arc<StdMutex<HashMap<String, Value>>>,
    templates: Arc<StdMutex<MockTemplateMap>>,
    tamper_download_sha: Arc<StdMutex<bool>>,
    backup_blobs: Arc<StdMutex<HashMap<String, Vec<u8>>>>,
    escrow_keys: Arc<StdMutex<HashMap<String, String>>>,
    handoff_received: Arc<StdMutex<Option<FadeHandoffManifest>>>,
    last_pr_payload: Arc<StdMutex<Option<Value>>>,
}

#[tokio::test]
async fn o01_o03_o04_org_utf8_templates_materialize_autosync_git_proxy_escrow_backup_and_handoff() {
    let tmp = TempDirGuard::new("o01-o03-o04");
    let profile = ProfileConfig::resolve_with_home(&tmp.0, Some("p63-org"));
    let bus = new_unlocked_bus(profile.clone()).await;

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pubkey_b64 = B64.encode(kp.public_key().as_ref());

    // Pre-build an approved Skill template archive and App template archive
    let skill_tar_gz = build_tar_gz(&[(
        "SKILL.md",
        b"---\nname: org-fin-audit\ndescription: Org financial audit skill\n---\n# Org Financial Audit\nAlways check ledger totals.\n",
    )]);
    let app_tar_gz = build_tar_gz(&[("index.html", b"<h1>Approved Org App Running</h1>")]);
    let proj_tar_gz = build_tar_gz(&[("README.md", b"# Org Starter Project\n")]);

    let mut initial_templates = HashMap::new();
    initial_templates.insert(
        "otpl_app_1".to_string(),
        (
            json!({
                "template_id": "otpl_app_1",
                "name": "内部审批门户应用",
                "resource_kind": "app_template",
                "latest_version": "1.2.0",
                "approved_internal": true,
                "review_status": "approved",
                "summary": "已审批组织应用模板"
            }),
            app_tar_gz,
        ),
    );
    initial_templates.insert(
        "otpl_proj_1".to_string(),
        (
            json!({
                "template_id": "otpl_proj_1",
                "name": "组织标准工程脚手架",
                "resource_kind": "project_template",
                "latest_version": "2.0.0",
                "approved_internal": true,
                "review_status": "approved",
                "summary": "已审批组织开发项目模板"
            }),
            proj_tar_gz,
        ),
    );
    initial_templates.insert(
        "otpl_skill_1".to_string(),
        (
            json!({
                "template_id": "otpl_skill_1",
                "name": "组织财务合规审查技能",
                "resource_kind": "skill",
                "latest_version": "1.0.0",
                "approved_internal": true,
                "review_status": "approved",
                "summary": "已审批组织私有 Skill"
            }),
            skill_tar_gz,
        ),
    );

    let ws_id = FadeWorkspace::canonical_org_workspace_id("oinst_p63", "org_p63");
    let member_grant = FadeOrgMemberGrant {
        member_id: "mem_dev_63".into(),
        organization_id: "org_p63".into(),
        org_instance_id: "oinst_p63".into(),
        login_handle: "dev63@org.invalid".into(),
        display_name: "Dev 63".into(),
        department_id: Some("dept_eng".into()),
        // Non-Owner Developer with EMPTY granted_project_ids & granted_app_ids!
        role: FadeOrgRole::Developer,
        extra_actions: vec![
            FadeAction::TemplateAuthorInternal,
            FadeAction::TemplateUseOrgPrivate,
            FadeAction::AgentExtensionInstall,
            FadeAction::LocalRuntimeExec,
            FadeAction::ProjectCreate,
            FadeAction::McpGatewayUse,
            FadeAction::BastionUse,
            FadeAction::GitManage,
            FadeAction::BackupCreate,
            FadeAction::BackupRestore,
        ],
        denied_actions: vec![],
        granted_project_ids: vec![],
        granted_app_ids: vec![],
        granted_host_ids: vec!["host_bastion_01".into()],
        export_authorized_project_ids: vec![],
        authorized_device_ids: vec![],
        policy_version: 3,
        status: "active".into(),
        updated_at: Utc::now().to_rfc3339(),
    };

    // Create a local bare git repo to serve through our mock Git proxy URL check
    let bare_repo = tmp.0.join("org-proxy-bare.git");
    assert!(
        std::process::Command::new("git")
            .args(["init", "--bare", bare_repo.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );

    let state = MockOrg63State {
        base_url: Arc::new(StdMutex::new(String::new())),
        keypair_pkcs8: Arc::new(pkcs8.as_ref().to_vec()),
        revoked: Arc::new(StdMutex::new(false)),
        device_id: Arc::new(StdMutex::new(String::new())),
        uploads_init: Arc::new(StdMutex::new(HashMap::new())),
        templates: Arc::new(StdMutex::new(initial_templates)),
        tamper_download_sha: Arc::new(StdMutex::new(false)),
        backup_blobs: Arc::new(StdMutex::new(HashMap::new())),
        escrow_keys: Arc::new(StdMutex::new(HashMap::new())),
        handoff_received: Arc::new(StdMutex::new(None)),
        last_pr_payload: Arc::new(StdMutex::new(None)),
    };

    let mg_for_routes = member_grant.clone();
    let ws_id_for_routes = ws_id.clone();
    let bare_repo_str = bare_repo.to_string_lossy().into_owned();

    let router = Router::new()
        .route(
            "/v1/org/info",
            get({
                let pubkey = pubkey_b64.clone();
                move || {
                    let pk = pubkey.clone();
                    async move {
                        AxumJson(json!({
                            "ok": true,
                            "org_instance_id": "oinst_p63",
                            "organization_id": "org_p63",
                            "organization_name": "P63 Org",
                            "org_public_key_b64": pk,
                            "initialized": true,
                            "license_state": "active",
                            "license_active": true,
                            "member_backup_enabled": true
                        }))
                    }
                }
            }),
        )
        .route(
            "/v1/org/auth/login",
            post({
                let mg = mg_for_routes.clone();
                let pk = pubkey_b64.clone();
                move |State(st): State<MockOrg63State>, AxumJson(body): AxumJson<Value>| {
                    let mut m = mg.clone();
                    let dev = body["device_id"].as_str().unwrap_or("dev_1").to_string();
                    *st.device_id.lock().unwrap() = dev.clone();
                    m.authorized_device_ids = vec![dev];
                    let pk_c = pk.clone();
                    async move {
                        AxumJson(json!({
                            "ok": true,
                            "access_token": "tok_org_p63_dev",
                            "organization_id": "org_p63",
                            "org_instance_id": "oinst_p63",
                            "organization_name": "P63 Org",
                            "org_public_key_b64": pk_c,
                            "license_state": FadeLicenseState::Active,
                            "member": m
                        }))
                    }
                }
            }),
        )
        .route(
            "/v1/org/devices/register",
            post(|AxumJson(body): AxumJson<Value>| async move {
                let dev_id = body["device_id"].as_str().unwrap_or("dev_1").to_string();
                let rec = FadeDeviceRecord {
                    device_id: dev_id,
                    organization_id: "org_p63".into(),
                    member_id: "mem_dev_63".into(),
                    device_label: "P63 Test Mac".into(),
                    platform_os: "macos-aarch64".into(),
                    status: "active".into(),
                    local_exec_authorized: true,
                    offline_lease_allowed: false,
                    offline_lease_ttl_hours: 0,
                    last_seen_at: Utc::now().to_rfc3339(),
                };
                AxumJson(json!({ "ok": true, "device": rec }))
            }),
        )
        .route(
            "/v1/org/revocations/poll",
            get({
                let ws_c = ws_id_for_routes.clone();
                move |State(st): State<MockOrg63State>| {
                    let is_rev = *st.revoked.lock().unwrap();
                    let ws_inner = ws_c.clone();
                    async move {
                        let revs = if is_rev {
                            vec![FadeRevocationOrder {
                                revocation_id: "rev_p63_01".into(),
                                org_instance_id: "oinst_p63".into(),
                                organization_id: "org_p63".into(),
                                workspace_id: ws_inner,
                                member_id: "mem_dev_63".into(),
                                target_device_id: None,
                                trigger: FadeRevocationTrigger::AdminRemoveMember,
                                state: FadeRevocationState::PendingDelivery,
                                reason: "offboarding".into(),
                                quarantined_unsynced_bundle: None,
                                cleaned_asset_ids: vec![],
                                failed_asset_ids: vec![],
                                last_failure_reason: None,
                                issued_by: "owner".into(),
                                issued_at: Utc::now().to_rfc3339(),
                                updated_at: Utc::now().to_rfc3339(),
                            }]
                        } else {
                            vec![]
                        };
                        AxumJson(json!({ "ok": true, "revocations": revs }))
                    }
                }
            }),
        )
        .route(
            "/v1/org/auth/me",
            get({
                let mg = mg_for_routes.clone();
                move |State(st): State<MockOrg63State>| {
                    let dev = st.device_id.lock().unwrap().clone();
                    let mut m = mg.clone();
                    m.authorized_device_ids = vec![dev.clone()];
                    async move {
                        AxumJson(json!({
                            "ok": true,
                            "org_instance_id": "oinst_p63",
                            "organization_id": "org_p63",
                            "device_id": dev,
                            "member": m,
                            "license_state": FadeLicenseState::Active,
                            "offline_allowed": false,
                            "policy_version": 3
                        }))
                    }
                }
            }),
        )
        .route(
            "/v1/org/projects",
            get(|| async move { AxumJson(json!({ "ok": true, "projects": [] })) }),
        )
        .route(
            "/v1/org/mcp-gateway/connections",
            get(|| async move {
                AxumJson(json!({
                    "ok": true,
                    "connections": [{
                        "conn_id": "mcpgw_erp_prod",
                        "platform_id": "github",
                        "display_name": "Org ERP MCP Gateway",
                        "transport_mode": "remote_http",
                        "endpoint_url": "https://erp.internal/mcp",
                        "status": "active",
                        "created_by": "owner"
                    }]
                }))
            }),
        )
        .route(
            "/v1/org/bastion/grants",
            get(|| async move {
                AxumJson(json!({
                    "ok": true,
                    "grants": [{
                        "grant_id": "hgrant_1",
                        "subject_type": "member",
                        "subject_id": "mem_dev_63",
                        "host_id": "host_bastion_01",
                        "allowed_actions": ["probe", "deploy"],
                        "revoked_at": null
                    }]
                }))
            }),
        )
        .route(
            "/v1/org/assets",
            get(|| async move {
                AxumJson(json!({
                    "ok": true,
                    "assets": [{
                        "asset_type": "host",
                        "asset_id": "host_bastion_01",
                        "display_name": "Prod Bastion Node 01"
                    }]
                }))
            }),
        )
        // O-01.1: Two-step UTF-8 JSON init + binary PUT content
        .route(
            "/v1/org/templates/uploads",
            post(|State(st): State<MockOrg63State>, AxumJson(body): AxumJson<Value>| async move {
                let uid = format!("upl_{}", &Uuid::new_v4().simple().to_string()[..8]);
                st.uploads_init.lock().unwrap().insert(uid.clone(), body);
                AxumJson(json!({ "ok": true, "upload_id": uid }))
            }),
        )
        .route(
            "/v1/org/templates/uploads/{upload_id}/content",
            put(
                |State(st): State<MockOrg63State>,
                 AxumPath(upload_id): AxumPath<String>,
                 bytes: Bytes| async move {
                    let meta = st
                        .uploads_init
                        .lock()
                        .unwrap()
                        .remove(&upload_id)
                        .expect("upload session");
                    let tid = meta["template_id"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("otpl_cn_uploaded")
                        .to_string();
                    let tpl_json = json!({
                        "template_id": tid,
                        "name": meta["name"],
                        "resource_kind": meta["resource_kind"],
                        "latest_version": meta["version"],
                        "summary": meta["summary"],
                        "approved_internal": false,
                        "review_status": "pending_review"
                    });
                    st.templates
                        .lock()
                        .unwrap()
                        .insert(tid.clone(), (tpl_json.clone(), bytes.to_vec()));
                    AxumJson(json!({
                        "ok": true,
                        "template_id": tid,
                        "review_status": "pending_review",
                        "template": tpl_json
                    }))
                },
            ),
        )
        .route(
            "/v1/org/templates",
            get(|State(st): State<MockOrg63State>| async move {
                let list: Vec<Value> = st
                    .templates
                    .lock()
                    .unwrap()
                    .values()
                    .map(|(v, _)| v.clone())
                    .collect();
                AxumJson(json!({ "ok": true, "templates": list }))
            }),
        )
        .route(
            "/v1/org/templates/{template_id}/download",
            get(
                |State(st): State<MockOrg63State>, AxumPath(tid): AxumPath<String>| async move {
                    let Some((_, raw)) = st.templates.lock().unwrap().get(&tid).cloned() else {
                        return (StatusCode::NOT_FOUND, "not found").into_response();
                    };
                    let tamper = *st.tamper_download_sha.lock().unwrap();
                    let hdr_sha = if tamper {
                        "0000000000000000000000000000000000000000000000000000000000000000"
                            .to_string()
                    } else {
                        sha256_hex(&raw)
                    };
                    (
                        StatusCode::OK,
                        [("x-wpmmcc-artifact-sha256", hdr_sha)],
                        raw,
                    )
                        .into_response()
                },
            ),
        )
        // O-04: Org Git proxy endpoints
        .route(
            "/v1/org/git/repos",
            get(|| async move {
                AxumJson(json!({
                    "ok": true,
                    "repos": [{ "repo_id": "repo_fin_1", "name": "finance-core" }]
                }))
            }),
        )
        .route(
            "/v1/org/git/proxy/operate",
            post({
                let proxy_path = bare_repo_str.clone();
                move |AxumJson(_body): AxumJson<Value>| {
                    let pp = proxy_path.clone();
                    async move {
                        AxumJson(json!({
                            "ok": true,
                            "allowed": true,
                            "remote_url": "/nonexistent/legacy/remote.git",
                            "proxy_remote_url": pp,
                            "proxy_token": "org_git_ephemeral_tok"
                        }))
                    }
                }
            }),
        )
        .route(
            "/v1/org/git/merge-requests",
            get(|| async move {
                AxumJson(json!({ "ok": true, "merge_requests": [{ "mr_id": "mr_1" }] }))
            })
            .post(|State(st): State<MockOrg63State>, AxumJson(body): AxumJson<Value>| async move {
                *st.last_pr_payload.lock().unwrap() = Some(body);
                AxumJson(json!({ "ok": true, "merge_request": { "mr_id": "mr_63" } }))
            }),
        )
        // O-04: Org Backup Escrow + Presign Upload/Download
        .route(
            "/v1/org/backups/escrow-wrap",
            post(|State(st): State<MockOrg63State>, AxumJson(body): AxumJson<Value>| async move {
                let dek_b64 = body["dek_b64"].as_str().unwrap().to_string();
                let kid = format!("ekey_{}", &Uuid::new_v4().simple().to_string()[..8]);
                st.escrow_keys.lock().unwrap().insert(kid.clone(), dek_b64);
                AxumJson(json!({
                    "ok": true,
                    "key_id": kid,
                    "wrapped_dek_b64": B64.encode(b"mock_wrapped_dek"),
                    "dek_nonce_b64": B64.encode([7u8; 12])
                }))
            }),
        )
        .route(
            "/v1/org/backups/escrow-unwrap",
            post(|State(st): State<MockOrg63State>, AxumJson(body): AxumJson<Value>| async move {
                let kid = body["key_id"].as_str().unwrap_or("");
                let dek = st.escrow_keys.lock().unwrap().get(kid).cloned().unwrap();
                AxumJson(json!({ "ok": true, "dek_b64": dek }))
            }),
        )
        .route(
            "/v1/org/backups/presign-upload",
            post(|State(st): State<MockOrg63State>, AxumJson(body): AxumJson<Value>| async move {
                let base = st.base_url.lock().unwrap().clone();
                let key = body["object_key"].as_str().unwrap_or("obj.bin");
                let enc_key = B64.encode(key.as_bytes());
                AxumJson(json!({
                    "ok": true,
                    "upload_url": format!("{base}/mock-s3/{enc_key}")
                }))
            }),
        )
        .route(
            "/v1/org/backups/presign-download",
            post(|State(st): State<MockOrg63State>, AxumJson(body): AxumJson<Value>| async move {
                let base = st.base_url.lock().unwrap().clone();
                let key = body["object_key"].as_str().unwrap_or("obj.bin");
                let enc_key = B64.encode(key.as_bytes());
                AxumJson(json!({
                    "ok": true,
                    "download_url": format!("{base}/mock-s3/{enc_key}"),
                    "object_key": key,
                    "expires_in_secs": 900
                }))
            }),
        )
        .route(
            "/v1/org/backups/ledger",
            post(|AxumJson(body): AxumJson<Value>| async move {
                AxumJson(json!({ "ok": true, "record": body }))
            }),
        )
        .route(
            "/mock-s3/{*enc_key}",
            put(
                |State(st): State<MockOrg63State>,
                 AxumPath(enc_key): AxumPath<String>,
                 bytes: Bytes| async move {
                    st.backup_blobs
                        .lock()
                        .unwrap()
                        .insert(enc_key, bytes.to_vec());
                    StatusCode::OK
                },
            )
            .get(
                |State(st): State<MockOrg63State>, AxumPath(enc_key): AxumPath<String>| async move {
                    match st.backup_blobs.lock().unwrap().get(&enc_key).cloned() {
                        Some(b) => (StatusCode::OK, b).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                },
            ),
        )
        // O-03.3: HTTP Revocation Handoff Upload
        .route(
            "/v1/org/revocations/{revocation_id}/handoff",
            post(
                |State(st): State<MockOrg63State>,
                 AxumPath(rev_id): AxumPath<String>,
                 AxumJson(body): AxumJson<Value>| async move {
                    let manifest: FadeHandoffManifest =
                        serde_json::from_value(body["manifest"].clone()).unwrap();
                    let files_b64 = body["files_b64"].as_object().unwrap();
                    for (rel, exp_sha) in &manifest.files {
                        let b64_str = files_b64[rel].as_str().unwrap();
                        let decoded = B64.decode(b64_str).unwrap();
                        assert_eq!(&sha256_hex(&decoded), exp_sha);
                    }
                    let kp = Ed25519KeyPair::from_pkcs8(&st.keypair_pkcs8).unwrap();
                    let sig = B64.encode(kp.sign(&manifest.signing_bytes().unwrap()).as_ref());
                    *st.handoff_received.lock().unwrap() = Some(manifest);
                    AxumJson(json!({
                        "ok": true,
                        "revocation_id": rev_id,
                        "receipt_signature_b64": sig
                    }))
                },
            ),
        )
        .route(
            "/v1/org/revocations/{revocation_id}/receipt",
            post(
                |AxumPath(rev_id): AxumPath<String>, AxumJson(body): AxumJson<Value>| async move {
                    AxumJson(json!({
                        "ok": true,
                        "device_id": body["device_id"],
                        "revocation": {
                            "revocation_id": rev_id,
                            "state": body["state"]
                        }
                    }))
                },
            ),
        )
        .with_state(state.clone());

    let org_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let org_base = format!("http://{}", org_listener.local_addr().unwrap());
    *state.base_url.lock().unwrap() = org_base.clone();
    tokio::spawn(async move {
        let _ = axum::serve(org_listener, router).await;
    });

    // 1. Probe org info forwards `member_backup_enabled: true`
    let probe_info = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceProbeOrgInfo {
                org_server_url: org_base.clone(),
            },
        )
        .await;
    assert!(probe_info.ok);
    assert_eq!(probe_info.data.unwrap()["member_backup_enabled"], true);

    // 2. Connect Org Workspace -> triggers auto-sync of Org MCP Gateway (`mcpgw_erp_prod`) & Org Bastion (`host_bastion_01`)!
    let conn_org = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: org_base.clone(),
                login_handle: "dev63@org.invalid".into(),
                password: "secret".into(),
                device_label: Some("P63 Mac".into()),
                request_offline_lease: Some(false),
            },
        )
        .await;
    assert!(conn_org.ok, "ConnectOrg failed: {:?}", conn_org.error);

    // Verify O-03.2 Auto-Sync of Org MCP Gateway Connection (visible despite granted_app_ids == []!)
    let dc_list = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DataConnectionList {
                workspace_id: Some(ws_id.clone()),
            },
        )
        .await
        .data
        .unwrap();
    let dc_conns = dc_list["connections"].as_array().unwrap();
    assert_eq!(dc_conns.len(), 1, "mcpgw_erp_prod must auto-sync: {dc_list}");
    assert_eq!(
        dc_conns[0]["data_connection_spec"]["org_connection_id"],
        "mcpgw_erp_prod"
    );

    // Verify O-03.2 Auto-Sync of Org Bastion Host into ServerList
    let srv_list = bus
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::ServerList)
        .await
        .data
        .unwrap();
    assert!(
        srv_list["servers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["server_id"] == "host_bastion_01" && s["auth_mode"] == "org_bastion"),
        "Org Bastion host must auto-sync into ServerList: {srv_list}"
    );

    // Verify O-03.1 Empty-Grant Security: seed an ungranted org app & ungranted org project in partition_state.json -> non-Owner with `[]` MUST NOT see them!
    let part_path = profile
        .data_dir
        .join("fade")
        .join("workspaces")
        .join(&ws_id)
        .join("partition_state.json");
    let mut raw_part: Value = serde_json::from_slice(&fs::read(&part_path).unwrap()).unwrap();
    raw_part["projects"].as_array_mut().unwrap().push(json!({
        "envelope": FadeAssetEnvelope {
            workspace_id: ws_id.clone(),
            workspace_type: FadeWorkspaceType::Organization,
            organization_id: Some("org_p63".into()),
            asset_type: FadeAssetType::Project,
            asset_id: "proj_secret_ungranted".into(),
            display_name: "Secret Ungranted Project".into(),
            owner_id: "org_p63".into(),
            created_by: "owner".into(),
            policy_version: 3,
            host_id: None,
            remote_only: false,
            export_allowed: false,
            created_at: Utc::now().to_rfc3339(),
            updated_at: Utc::now().to_rfc3339(),
        },
        "project_dir": tmp.0.join("ungranted-proj").to_string_lossy(),
        "source_app_id": null,
        "source_version": null
    }));
    fs::write(&part_path, serde_json::to_vec_pretty(&raw_part).unwrap()).unwrap();

    let search_ungranted = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkspaceObjectSearch {
                workspace_id: Some(ws_id.clone()),
                query: "Secret Ungranted".into(),
                types: None,
                limit: Some(20),
            },
        )
        .await
        .data
        .unwrap();
    assert_eq!(
        search_ungranted["total_hits"], 0,
        "Non-Owner with granted_project_ids=[] must see ZERO ungranted org projects"
    );
    // Remove synthetic ungranted row before testing real OrgTemplateMaterialize & clean revocation
    raw_part["projects"]
        .as_array_mut()
        .unwrap()
        .retain(|p| p["envelope"]["asset_id"] != "proj_secret_ungranted");
    fs::write(&part_path, serde_json::to_vec_pretty(&raw_part).unwrap()).unwrap();

    // 3. O-01.1: Two-step Chinese UTF-8 Org Template Upload (no ASCII header panic!)
    let cn_archive_path = tmp.0.join("中文财务模板.tar.gz");
    fs::write(&cn_archive_path, build_tar_gz(&[("README.md", b"# CN Finance\n")])).unwrap();
    let sub_cn = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::OrgTemplateSubmit {
                req: OrgTemplateSubmitReq {
                    workspace_id: ws_id.clone(),
                    template_id: Some("otpl_cn_fin".into()),
                    name: "企业财务月度报表模板（中文 UTF-8）".into(),
                    resource_kind: "project_template".into(),
                    version: "1.0.0".into(),
                    summary: "验证双步 JSON 初始化 + 二进制流上传不会崩溃".into(),
                    archive_path: cn_archive_path.to_string_lossy().into_owned(),
                    visibility_mode: Some("all_members".into()),
                    visible_department_ids: vec![],
                    visible_member_ids: vec![],
                },
            },
        )
        .await;
    assert!(sub_cn.ok, "Chinese UTF-8 OrgTemplateSubmit failed: {:?}", sub_cn.error);
    assert_eq!(
        sub_cn.data.unwrap()["template"]["name"],
        "企业财务月度报表模板（中文 UTF-8）"
    );

    // 4. O-01.2: Approved Org templates report `installable == true` (T2) and `OrgTemplateMaterialize` works for all 3 modes + rejects tampered SHA-256!
    let cat_q = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeTemplateCatalogQuery {
                workspace_id: ws_id.clone(),
                resource_kind: None,
                target_platform: None,
                direct_template_id: Some("otpl_app_1".into()),
            },
        )
        .await;
    assert!(cat_q.ok);
    assert_eq!(cat_q.data.unwrap()["installable"], true);

    // Tampered SHA-256 MUST fail closed!
    *state.tamper_download_sha.lock().unwrap() = true;
    let bad_dl = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::OrgTemplateMaterialize {
                req: OrgTemplateMaterializeReq {
                    workspace_id: ws_id.clone(),
                    template_id: "otpl_app_1".into(),
                    mode: "install_app".into(),
                    version: None,
                    app_name: Some("Tampered App".into()),
                    target_host_id: Some("local".into()),
                    host_port: Some(pick_free_port()),
                    target_project_dir: None,
                    project_name: None,
                    target_agents: vec![],
                },
            },
        )
        .await;
    assert!(!bad_dl.ok);
    assert_eq!(bad_dl.error.unwrap().code, ErrorCode::CorruptTrustStore);
    *state.tamper_download_sha.lock().unwrap() = false;

    // Mode 1: install_app
    let org_app_port = pick_free_port();
    let mat_app = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::OrgTemplateMaterialize {
                req: OrgTemplateMaterializeReq {
                    workspace_id: ws_id.clone(),
                    template_id: "otpl_app_1".into(),
                    mode: "install_app".into(),
                    version: None,
                    app_name: Some("Org Portal Live".into()),
                    target_host_id: Some("local".into()),
                    host_port: Some(org_app_port),
                    target_project_dir: None,
                    project_name: None,
                    target_agents: vec![],
                },
            },
        )
        .await;
    assert!(mat_app.ok, "OrgTemplateMaterialize install_app failed: {:?}", mat_app.error);
    let installed_org_app_id = mat_app.data.as_ref().unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Mode 2: create_project (inside managed org workspace projects/ partition)
    let mat_proj = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::OrgTemplateMaterialize {
                req: OrgTemplateMaterializeReq {
                    workspace_id: ws_id.clone(),
                    template_id: "otpl_proj_1".into(),
                    mode: "create_project".into(),
                    version: None,
                    app_name: None,
                    target_host_id: None,
                    host_port: None,
                    target_project_dir: None,
                    project_name: Some("Org Starter Instance".into()),
                    target_agents: vec![],
                },
            },
        )
        .await;
    assert!(mat_proj.ok, "OrgTemplateMaterialize create_project failed: {:?}", mat_proj.error);
    let mat_proj_dir = PathBuf::from(
        mat_proj.data.as_ref().unwrap()["project_root"]
            .as_str()
            .unwrap(),
    );
    assert!(mat_proj_dir.join("wpmmcc.json").is_file());
    assert!(mat_proj_dir.join("README.md").is_file());

    // Mode 3: mount_skill (project-scoped into `mat_proj_dir` so host ~/.claude is untouched!)
    let mat_skill = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::OrgTemplateMaterialize {
                req: OrgTemplateMaterializeReq {
                    workspace_id: ws_id.clone(),
                    template_id: "otpl_skill_1".into(),
                    mode: "mount_skill".into(),
                    version: None,
                    app_name: None,
                    target_host_id: None,
                    host_port: None,
                    target_project_dir: Some(mat_proj_dir.to_string_lossy().into_owned()),
                    project_name: None,
                    target_agents: vec!["antigravity".into(), "claude-code".into()],
                },
            },
        )
        .await;
    assert!(mat_skill.ok, "OrgTemplateMaterialize mount_skill failed: {:?}", mat_skill.error);
    assert_eq!(mat_skill.data.unwrap()["mount_result"]["can_publish"], true);

    // 5. O-04: Org Git `repo_list`, `clone` via `proxy_remote_url` (falling back past broken `remote_url`), and F02 PR fields!
    let repo_list = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::GitRepoOperate {
                req: GitRepoOperateReq {
                    workspace_id: ws_id.clone(),
                    action: "repo_list".into(),
                    ..Default::default()
                },
            },
        )
        .await;
    assert!(repo_list.ok);
    assert_eq!(repo_list.data.unwrap()["repos"][0]["repo_id"], "repo_fin_1");

    let cloned_dir = tmp.0.join("org-proxy-cloned");
    let git_clone = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::GitRepoOperate {
                req: GitRepoOperateReq {
                    workspace_id: ws_id.clone(),
                    action: "clone".into(),
                    repo_id: Some("repo_fin_1".into()),
                    local_dir: Some(cloned_dir.to_string_lossy().into_owned()),
                    ..Default::default()
                },
            },
        )
        .await;
    assert!(git_clone.ok, "Org Git proxy clone failed: {:?}", git_clone.error);
    assert!(cloned_dir.join(".git").is_dir());

    let pr_create = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::GitRepoOperate {
                req: GitRepoOperateReq {
                    workspace_id: ws_id.clone(),
                    action: "pr_create".into(),
                    repo_id: Some("repo_fin_1".into()),
                    branch: Some("feat/x".into()),
                    target_branch: Some("main".into()),
                    pr_title: Some("Feat X".into()),
                    upstream_pr_number: Some(88),
                    source_head_sha: Some("deadbeef12345678".into()),
                    expected_diff_sha256: Some("cafebabe".into()),
                    ..Default::default()
                },
            },
        )
        .await;
    assert!(pr_create.ok);
    let captured_pr = state.last_pr_payload.lock().unwrap().clone().unwrap();
    assert_eq!(captured_pr["upstream_pr_number"], 88);
    assert_eq!(captured_pr["source_head_sha"], "deadbeef12345678");
    assert_eq!(captured_pr["expected_diff_sha256"], "cafebabe");

    // 6. O-04: Org Escrowed Backup (`storage_mode = "org_escrow"` ignores stray passphrase, uploads via `presign-upload`, restores via `presign-download` + `escrow-unwrap`!)
    fs::write(mat_proj_dir.join("ledger_secret.txt"), "ORG-ESCROW-DATA-999").unwrap();
    let org_bak_plan = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&mat_proj_dir),
            CommandRequest::BackupPlanUpsert {
                req: BackupPlanUpsertReq {
                    plan_id: None,
                    workspace_id: ws_id.clone(),
                    name: "Org Escrowed Plan".into(),
                    scope: "project".into(),
                    target_id: None,
                    project_dir: Some(mat_proj_dir.to_string_lossy().into_owned()),
                    target_provider: BackupProviderKind::S3,
                    addressing_style: None,
                    endpoint: None,
                    bucket_or_root: None,
                    region: None,
                    prefix: Some("org-p63".into()),
                    access_key_or_user: None,
                    secret_key_or_password: None,
                    encryption_passphrase: Some("Stray-Passphrase-Must-Not-Bypass-Escrow!".into()),
                    schedule_cron: None,
                    retention_count: Some(3),
                    encrypt: true,
                    enabled: true,
                    storage_mode: Some("org_escrow".into()),
                },
            },
        )
        .await;
    assert!(org_bak_plan.ok, "Org BackupPlanUpsert failed: {:?}", org_bak_plan.error);
    let org_plan_id = org_bak_plan.data.unwrap()["plan"]["plan_id"]
        .as_str()
        .unwrap()
        .to_string();

    let org_bak_run = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&mat_proj_dir),
            CommandRequest::BackupPlanRun {
                req: BackupPlanRunReq {
                    workspace_id: ws_id.clone(),
                    plan_id: org_plan_id,
                    note: Some("escrow-check".into()),
                    encryption_passphrase: Some("Stray-Run-Passphrase!".into()),
                },
            },
        )
        .await;
    assert!(org_bak_run.ok, "Org BackupPlanRun failed: {:?}", org_bak_run.error);
    let org_run_val = org_bak_run.data.unwrap();
    assert_eq!(
        org_run_val["encryption_meta"]["key_wrap_kind"],
        "org_escrow_wrapped",
        "Org escrow mode MUST NEVER let a stray passphrase bypass org escrow"
    );
    let org_bid = org_run_val["backup"]["backup_id"].as_str().unwrap().to_string();
    let org_local_arch = PathBuf::from(org_run_val["backup"]["archive_path"].as_str().unwrap());
    fs::remove_file(&org_local_arch).unwrap();

    let org_restored_dir = tmp.0.join("org-escrow-restored");
    let org_restore = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&mat_proj_dir),
            CommandRequest::BackupRestore {
                backup_id: org_bid,
                target_dir: Some(org_restored_dir.to_string_lossy().into_owned()),
                prefer_remote_download: Some(true),
                passphrase: None,
            },
        )
        .await;
    assert!(
        org_restore.ok,
        "Org BackupRestore via presign-download failed: {:?}",
        org_restore.error
    );
    assert_eq!(
        fs::read_to_string(org_restored_dir.join("ledger_secret.txt")).unwrap(),
        "ORG-ESCROW-DATA-999"
    );

    // Stop the installed org app before triggering revocation so its local server thread is released cleanly
    let _ = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: ws_id.clone(),
                action: "uninstall".into(),
                app_id: installed_org_app_id,
                deployment_id: None,
                release_id: None,
                target_host_id: Some("local".into()),
                host_port: None,
                driver_kind: None,
                backup_id: None,
                delete_volumes: None,
                delete_project: None,
                is_emergency_recovery: None,
            },
        )
        .await;

    // 7. O-03.3: Seed unsynced file in org workspace, flip `revoked = true`, run `FadeRevocationSync`,
    //    and verify `POST /v1/org/revocations/{id}/handoff` uploads bytes, verifies receipt signature, and reaches `CleanedVerified` in one cycle!
    let org_ws_root = profile.data_dir.join("fade").join("workspaces").join(&ws_id);
    let unsynced_file = org_ws_root.join("unsynced").join("draft_patch.diff");
    fs::create_dir_all(unsynced_file.parent().unwrap()).unwrap();
    fs::write(&unsynced_file, b"+Important unsynced org work\n").unwrap();

    *state.revoked.lock().unwrap() = true;
    let rev_sync = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeRevocationSync {
                workspace_id: ws_id.clone(),
                simulate_fail_asset_id: None,
            },
        )
        .await;
    assert!(rev_sync.ok, "FadeRevocationSync failed: {:?}", rev_sync.error);
    let rev_data = rev_sync.data.unwrap();
    assert!(
        state.handoff_received.lock().unwrap().is_some(),
        "org-server /handoff endpoint MUST receive uploaded unsynced files: rev_data={rev_data}"
    );
    assert_eq!(
        rev_data["revocation"]["state"],
        "cleaned_verified",
        "online revocation handoff must reach CleanedVerified in one cycle: {rev_data}"
    );
    assert!(
        !unsynced_file.exists(),
        "local unsynced org files must be purged after verified handoff receipt"
    );

    // 8. O-04: Personal `WPMBAK1` BackupRestore with explicit `passphrase` after Vault passphrase wipe!
    let _ = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceSwitch {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
            },
        )
        .await;
    let pers_proj = tmp.0.join("pers-bak-proj");
    fs::create_dir_all(&pers_proj).unwrap();
    fs::write(pers_proj.join("note.txt"), "PERSONAL-PASS-RESTORE-OK").unwrap();
    let pers_local_bucket = tmp.0.join("pers-local-bak");
    fs::create_dir_all(&pers_local_bucket).unwrap();

    let p_up = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&pers_proj),
            CommandRequest::BackupPlanUpsert {
                req: BackupPlanUpsertReq {
                    plan_id: None,
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    name: "Personal Portable Backup".into(),
                    scope: "project".into(),
                    target_id: None,
                    project_dir: Some(pers_proj.to_string_lossy().into_owned()),
                    target_provider: BackupProviderKind::Webdav,
                    addressing_style: Some("webdav".into()),
                    endpoint: Some(format!("{org_base}/mock-s3")),
                    bucket_or_root: Some("persbak".into()),
                    region: None,
                    prefix: None,
                    access_key_or_user: Some("u".into()),
                    secret_key_or_password: Some("p".into()),
                    encryption_passphrase: Some("My-Portable-Pass-2026!".into()),
                    schedule_cron: None,
                    retention_count: Some(2),
                    encrypt: true,
                    enabled: true,
                    storage_mode: Some("personal".into()),
                },
            },
        )
        .await;
    assert!(p_up.ok);
    let p_plan_id = p_up.data.unwrap()["plan"]["plan_id"].as_str().unwrap().to_string();

    let p_run = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&pers_proj),
            CommandRequest::BackupPlanRun {
                req: BackupPlanRunReq {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    plan_id: p_plan_id.clone(),
                    note: None,
                    encryption_passphrase: None,
                },
            },
        )
        .await;
    assert!(p_run.ok);
    let p_bid = p_run.data.unwrap()["backup"]["backup_id"].as_str().unwrap().to_string();

    // Overwrite stored Vault passphrase with a wrong passphrase to simulate new machine / reset Vault,
    // then restore using explicit `passphrase: Some("My-Portable-Pass-2026!")`!
    let _ = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&pers_proj),
            CommandRequest::BackupPlanUpsert {
                req: BackupPlanUpsertReq {
                    plan_id: Some(p_plan_id),
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    name: "Personal Portable Backup".into(),
                    scope: "project".into(),
                    target_id: None,
                    project_dir: Some(pers_proj.to_string_lossy().into_owned()),
                    target_provider: BackupProviderKind::Webdav,
                    addressing_style: Some("webdav".into()),
                    endpoint: Some(format!("{org_base}/mock-s3")),
                    bucket_or_root: Some("persbak".into()),
                    region: None,
                    prefix: None,
                    access_key_or_user: Some("u".into()),
                    secret_key_or_password: Some("p".into()),
                    encryption_passphrase: Some("Corrupted-Vault-Passphrase".into()),
                    schedule_cron: None,
                    retention_count: Some(2),
                    encrypt: true,
                    enabled: true,
                    storage_mode: Some("personal".into()),
                },
            },
        )
        .await;

    let pers_restored = tmp.0.join("pers-restored-explicit-pass");
    let p_rest = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&pers_proj),
            CommandRequest::BackupRestore {
                backup_id: p_bid,
                target_dir: Some(pers_restored.to_string_lossy().into_owned()),
                prefer_remote_download: Some(false),
                passphrase: Some("My-Portable-Pass-2026!".into()),
            },
        )
        .await;
    assert!(
        p_rest.ok,
        "Personal BackupRestore with explicit passphrase failed: {:?}",
        p_rest.error
    );
    assert_eq!(
        fs::read_to_string(pers_restored.join("note.txt")).unwrap(),
        "PERSONAL-PASS-RESTORE-OK"
    );
}
