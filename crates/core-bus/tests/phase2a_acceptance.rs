//! Black-box acceptance tests for Sub-Phase 2A (`2A.1`–`2A.6`).
//!
//! Covers:
//! 1. `ProfileFileVault` v2 encryption, `VaultLocked` fail-closed, `vault.unlock`/`vault.lock`,
//!    idle-lock expiration, corrupt vault fail-closed, and `integrations-vault.json` plaintext
//!    migration & disk scrubbing.
//! 2. 4-Type Application registration (`ContainerService`, `Shortcut`, `DataConnection`, `ProjectOutput`),
//!    uniform `WorkflowNodeDescriptor`, `data.connection.list`, and `fade.task.project_kanban_summary`.
//! 3. MCP v2.2 contract (`>= 17` tools, `0` L3 tools), Git deploy failure continuation ticket capture
//!    (secret redaction BEFORE 64 KiB truncation), `deploy.recipe.submit` SEC-001~006 gate, and L3
//!    human confirmation gate before `FadeApplication` creation.
//! 4. `Organization` workspace Bastion routing (`ServerProbe`, `ContainerCreate(remote)`) and strict
//!    rejection of local org SSH key storage (`RemoteTargetUpsert`).

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use axum::{
    Json as AxumJson, Router,
    extract::State,
    http::HeaderMap,
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use uuid::Uuid;

use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_pm_engine::PmError;
use wpmmcc_pm_engine::secrets::SecretBackend;
use wpmmcc_protocol::{
    ALL_COMMAND_DESCRIPTORS, AppDataConnectionSpec, AppShortcutSpec, BoardColumn, CommandRequest,
    CommandSurface, ErrorCode, FadeAction, FadeAppType, FadeDeviceRecord, FadeLicenseState,
    FadeOrgMemberGrant, FadeOrgRole, GlobalIntegrationsSaveInput,
    MCP_CONTRACT_VERSION, OrgBastionExecRequest, OrgBastionExecResponse, PermissionLevel,
    ProjectProfile,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-p2a-accept-{label}-{}",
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

#[tokio::test]
async fn p2a_vault_v2_encryption_idle_lock_and_integrations_migration() {
    let tmp = TempDirGuard::new("vault-v2");
    let profile = ProfileConfig::resolve_with_home(&tmp.0, Some("p2a-vault-accept"));

    // Seed legacy plaintext secrets in `integrations-vault.json` BEFORE first `IntegrationsGet`.
    let v2_dir = profile.data_dir.join("v2-state");
    fs::create_dir_all(&v2_dir).expect("create v2-state dir");
    let integrations_path = v2_dir.join("integrations-vault.json");
    let legacy_oss = "legacy_oss_secret_p2a_991";
    let legacy_r2 = "legacy_r2_secret_p2a_882";
    let legacy_cf = "legacy_cf_token_p2a_773";
    let legacy_git = "ghp_legacyGitTokenP2a664";
    fs::write(
        &integrations_path,
        serde_json::to_string_pretty(&json!({
            "view": {
                "oss": {
                    "provider": "minio-s3",
                    "endpoint": "https://oss.example.invalid",
                    "bucket": "p2a-bucket",
                    "region": "us-east-1",
                    "access_key_id": "ak_oss",
                    "secret_configured": false
                },
                "r2": {
                    "account_id": "acct_r2",
                    "endpoint": "https://r2.example.invalid",
                    "bucket": "p2a-r2",
                    "access_key_id": "ak_r2",
                    "secret_configured": false
                },
                "cf_tunnel": {
                    "enabled": true,
                    "account_id": "cf_acct",
                    "zone_domain": "example.invalid",
                    "tunnel_name": "p2a-tun",
                    "api_base_url": "",
                    "token_configured": false
                },
                "git_platforms": [{
                    "platform": "github",
                    "base_url": "https://api.github.com",
                    "username": "p2a-user",
                    "token_configured": true
                }]
            },
            "oss_secret_key": legacy_oss,
            "r2_secret_key": legacy_r2,
            "cf_tunnel_token": legacy_cf,
            "git_tokens": { "github": legacy_git }
        }))
        .unwrap(),
    )
    .expect("write legacy integrations-vault.json");

    let bus = CommandBus::new(profile.clone());

    let st0 = bus
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::VaultStatus)
        .await;
    assert!(st0.ok, "{:?}", st0.error);
    assert_eq!(st0.data.as_ref().unwrap()["backend"], "profile_file_vault");

    let master_pw = "Master-P2A-Acceptance-Passphrase!";
    let set_pw = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::VaultSetMasterPassword {
                current_passphrase: None,
                new_passphrase: master_pw.to_string(),
                idle_lock_secs: Some(900),
            },
        )
        .await;
    assert!(set_pw.ok, "{:?}", set_pw.error);
    assert_eq!(set_pw.data.as_ref().unwrap()["master_password_configured"], true);
    assert_eq!(set_pw.data.as_ref().unwrap()["unlocked"], true);

    // Trigger migration & scrubbing via `IntegrationsGet`.
    let mig_get = bus
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::IntegrationsGet)
        .await;
    assert!(mig_get.ok, "{:?}", mig_get.error);
    let view = mig_get.data.as_ref().unwrap();
    assert_eq!(view["oss"]["secret_configured"], true);
    assert_eq!(view["r2"]["secret_configured"], true);
    assert_eq!(view["cf_tunnel"]["token_configured"], true);

    let scrubbed_integrations = fs::read_to_string(&integrations_path).unwrap();
    for secret in [legacy_oss, legacy_r2, legacy_cf, legacy_git] {
        assert!(
            !scrubbed_integrations.contains(secret),
            "plaintext secret `{secret}` leaked in integrations-vault.json after migration"
        );
    }

    // Verify secrets-vault.json uses v2 ChaCha20-Poly1305 + PBKDF2 envelope and leaks zero plaintext.
    let vault_file = profile.data_dir.join("secrets-vault.json");
    let vault_raw = fs::read_to_string(&vault_file).unwrap();
    for secret in [legacy_oss, legacy_r2, legacy_cf, legacy_git] {
        assert!(
            !vault_raw.contains(secret),
            "plaintext secret `{secret}` leaked in secrets-vault.json"
        );
    }
    let vault_json: Value = serde_json::from_str(&vault_raw).unwrap();
    assert_eq!(vault_json["schema_version"], 2);
    assert_eq!(vault_json["kdf"], "pbkdf2_hmac_sha256");
    assert_eq!(vault_json["cipher"], "chacha20_poly1305");
    assert!(vault_json["iterations"].as_u64().unwrap_or(0) >= 210_000);
    assert!(!vault_json["salt_b64"].as_str().unwrap_or("").is_empty());
    assert!(!vault_json["nonce_b64"].as_str().unwrap_or("").is_empty());
    assert!(!vault_json["ciphertext_b64"].as_str().unwrap_or("").is_empty());

    // Lock vault -> mutations MUST fail closed with `ErrorCode::VaultLocked`.
    let lock_res = bus
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::VaultLock)
        .await;
    assert!(lock_res.ok, "{:?}", lock_res.error);
    assert_eq!(lock_res.data.as_ref().unwrap()["unlocked"], false);

    let locked_write = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::IntegrationsSave {
                input: GlobalIntegrationsSaveInput {
                    oss_provider: None,
                    oss_endpoint: None,
                    oss_bucket: None,
                    oss_region: None,
                    oss_access_key_id: None,
                    oss_secret_key: Some("should-fail-while-locked".into()),
                    r2_account_id: None,
                    r2_endpoint: None,
                    r2_bucket: None,
                    r2_access_key_id: None,
                    r2_secret_key: None,
                    cf_tunnel_enabled: None,
                    cf_tunnel_account_id: None,
                    cf_tunnel_zone_domain: None,
                    cf_tunnel_name: None,
                    cf_tunnel_token: None,
                    cf_tunnel_api_base_url: None,
                    git_platform: None,
                    git_base_url: None,
                    git_username: None,
                    git_token: None,
                    auto_handoff_deploy_failure: None,
                    default_handoff_agent_id: None,
                },
            },
        )
        .await;
    assert!(!locked_write.ok);
    assert_eq!(locked_write.error.unwrap().code, ErrorCode::VaultLocked);

    // Wrong passphrase -> fails closed and stays locked.
    let bad_unlock = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::VaultUnlock {
                passphrase: "wrong-passphrase-123".into(),
                idle_lock_secs: Some(900),
            },
        )
        .await;
    assert!(!bad_unlock.ok);
    assert_eq!(bad_unlock.error.unwrap().code, ErrorCode::VaultLocked);

    // Unlock with 1s idle_lock_secs -> unlocked immediately, auto-locks after >1s inactivity.
    let short_unlock = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::VaultUnlock {
                passphrase: master_pw.to_string(),
                idle_lock_secs: Some(1),
            },
        )
        .await;
    assert!(short_unlock.ok, "{:?}", short_unlock.error);
    assert_eq!(short_unlock.data.as_ref().unwrap()["unlocked"], true);

    tokio::time::sleep(Duration::from_millis(1200)).await;
    let after_idle = bus
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::VaultStatus)
        .await;
    assert!(after_idle.ok, "{:?}", after_idle.error);
    assert_eq!(
        after_idle.data.as_ref().unwrap()["unlocked"],
        false,
        "vault must auto-lock after idle_lock_secs elapses"
    );

    // Corrupt vault file must fail closed without overwriting.
    let corrupt_vault_path = tmp.0.join("corrupt-vault.json");
    let corrupt_payload = "{\"schema_version\": 2, \"broken\": ";
    fs::write(&corrupt_vault_path, corrupt_payload).unwrap();
    let corrupt_backend = SecretBackend::ProfileFileVault {
        vault_path: corrupt_vault_path.clone(),
    };
    let err = corrupt_backend
        .set("proj", "dev", "KEY", "val")
        .expect_err("corrupt vault must fail closed");
    assert!(matches!(err, PmError::Storage(_)));
    assert_eq!(
        fs::read_to_string(&corrupt_vault_path).unwrap(),
        corrupt_payload,
        "corrupt vault file must never be overwritten"
    );
}

#[tokio::test]
async fn p2a_four_app_types_workflow_descriptors_and_kanban_summary() {
    let tmp = TempDirGuard::new("apps-kanban");
    let profile = ProfileConfig::resolve_with_home(&tmp.0, Some("p2a-apps-accept"));
    let bus = CommandBus::new(profile);

    let proj_dir = tmp.0.join("sample-project");
    let init_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: proj_dir.to_string_lossy().to_string(),
                name: "P2A Kanban Project".into(),
                profile: ProjectProfile::Web,
                overwrite: true,
            },
        )
        .await;
    assert!(init_res.ok, "{:?}", init_res.error);
    let project_id = init_res
        .project_id
        .clone()
        .or_else(|| {
            init_res
                .data
                .as_ref()
                .and_then(|d| d["project_id"].as_str().map(str::to_string))
        })
        .expect("project_id from ProjectInit");

    let upsert_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_dir),
            CommandRequest::BoardUpsert {
                card_id: Some("CARD-P2A-1".into()),
                title: "Verify read-only Kanban summary".into(),
                column: BoardColumn::Doing,
                note: Some("kanban note".into()),
                expected_revision: None,
                claimed_by: Some("codex".into()),
            },
        )
        .await;
    assert!(upsert_res.ok, "{:?}", upsert_res.error);

    let regs = vec![
        CommandRequest::FadeAppRegisterTyped {
            workspace_id: "personal".into(),
            app_id: None,
            app_name: "Service App".into(),
            app_type: FadeAppType::ContainerService,
            shortcut_spec: None,
            data_connection_spec: None,
            target_host_id: Some("local".into()),
            host_port: Some(19101),
            source_template_id: None,
            source_project_id: None,
            workflow_node_descriptor: None,
        },
        CommandRequest::FadeAppRegisterTyped {
            workspace_id: "personal".into(),
            app_id: None,
            app_name: "Docs Shortcut".into(),
            app_type: FadeAppType::Shortcut,
            shortcut_spec: Some(AppShortcutSpec {
                target_kind: "external_url".into(),
                target: "https://example.invalid/docs".into(),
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
        CommandRequest::FadeAppRegisterTyped {
            workspace_id: "personal".into(),
            app_id: None,
            app_name: "GitHub Connector".into(),
            app_type: FadeAppType::DataConnection,
            shortcut_spec: None,
            data_connection_spec: Some(AppDataConnectionSpec {
                platform_id: "github".into(),
                transport_kind: "official_remote_http".into(),
                credential_ref: Some("vault:github_pat".into()),
                auth_mode: "bearer_token".into(),
                granted_scopes: "read_only".into(),
                source_scope: "personal".into(),
                endpoint_url: Some("https://api.github.com/mcp".into()),
                container_id: None,
                org_connection_id: None,
            }),
            target_host_id: None,
            host_port: None,
            source_template_id: None,
            source_project_id: None,
            workflow_node_descriptor: None,
        },
        CommandRequest::FadeAppRegisterTyped {
            workspace_id: "personal".into(),
            app_id: None,
            app_name: "Built Web Output".into(),
            app_type: FadeAppType::ProjectOutput,
            shortcut_spec: None,
            data_connection_spec: None,
            target_host_id: None,
            host_port: None,
            source_template_id: None,
            source_project_id: Some(project_id.clone()),
            workflow_node_descriptor: None,
        },
    ];

    for req in regs {
        let res = bus.dispatch(&CallerContext::HumanUi, None, req).await;
        assert!(res.ok, "FadeAppRegisterTyped failed: {:?}", res.error);
    }

    // Remote host registration via FadeAppRegisterTyped requires L3 human approval (blocked on MCP).
    let mcp_remote_reg = bus
        .dispatch(
            &CallerContext::AgentMcp {
                session_project_id: None,
                session_id: "mcp-s1".into(),
            },
            None,
            CommandRequest::FadeAppRegisterTyped {
                workspace_id: "personal".into(),
                app_id: None,
                app_name: "Remote Blocked".into(),
                app_type: FadeAppType::ContainerService,
                shortcut_spec: None,
                data_connection_spec: None,
                target_host_id: Some("srv_remote_1".into()),
                host_port: Some(19102),
                source_template_id: None,
                source_project_id: None,
                workflow_node_descriptor: None,
            },
        )
        .await;
    assert!(!mcp_remote_reg.ok);
    assert_eq!(
        mcp_remote_reg.error.unwrap().code,
        ErrorCode::AuthHumanApprovalRequired
    );

    let list_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppList {
                workspace_id: Some("personal".into()),
            },
        )
        .await;
    assert!(list_res.ok, "{:?}", list_res.error);
    let apps = list_res.data.as_ref().unwrap()["applications"]
        .as_array()
        .expect("applications array");
    for expected_type in [
        "container_service",
        "shortcut",
        "data_connection",
        "project_output",
    ] {
        let found = apps
            .iter()
            .find(|a| a["app_type"] == expected_type)
            .unwrap_or_else(|| panic!("missing app_type `{expected_type}` in {apps:?}"));
        assert_eq!(found["workflow_node_capable"], true);
        let desc = &found["workflow_node_descriptor"];
        assert_eq!(desc["app_id"], found["app_id"]);
        assert_eq!(desc["app_type"], expected_type);
        let kind = desc["invocation_kind"].as_str().unwrap_or("");
        assert!(
            matches!(
                kind,
                "http_endpoint" | "mcp_tool_call" | "local_exec" | "container_exec"
            ),
            "unexpected invocation_kind `{kind}`"
        );
    }

    // `data_connection_list` must list the DataConnection without leaking credentials.
    let dc_res = bus
        .dispatch(
            &CallerContext::AgentMcp {
                session_project_id: None,
                session_id: "mcp-s1".into(),
            },
            None,
            CommandRequest::DataConnectionList {
                workspace_id: Some("personal".into()),
            },
        )
        .await;
    assert!(dc_res.ok, "{:?}", dc_res.error);
    let dc_dump = serde_json::to_string(&dc_res.data).unwrap();
    assert!(dc_dump.contains("github"));

    // Read-only project Kanban summary across workspace projects.
    let kanban_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeTaskProjectKanbanSummary {
                workspace_id: Some("personal".into()),
            },
        )
        .await;
    assert!(kanban_res.ok, "{:?}", kanban_res.error);
    let items = kanban_res.data.as_ref().unwrap()["items"]
        .as_array()
        .expect("kanban summary items");
    let card = items
        .iter()
        .find(|i| i["card_id"] == "CARD-P2A-1")
        .expect("CARD-P2A-1 must appear in kanban summary");
    assert_eq!(card["project_id"], project_id);
    assert_eq!(card["column"], "doing");
    assert_eq!(card["assigned_agent_id"], "codex");
}

#[tokio::test]
async fn p2a_mcp_v22_contract_and_git_deploy_continuation_l3_gate() {
    // 1. Contract invariant: >= 17 MCP tools, contract >= 2.2, and strictly 0 L3 tools.
    assert_eq!(MCP_CONTRACT_VERSION, "2.2");
    let mcp_tools: BTreeSet<&str> = ALL_COMMAND_DESCRIPTORS
        .iter()
        .filter_map(|d| d.mcp_tool_name)
        .collect();
    assert!(
        mcp_tools.len() >= 17,
        "expected >= 17 MCP tools in contract v2.2, got {}",
        mcp_tools.len()
    );
    for required in [
        "ade_task_list",
        "ade_task_claim",
        "ade_task_progress",
        "ade_task_submit",
        "deploy_recipe_submit",
        "data_connection_list",
    ] {
        assert!(
            mcp_tools.contains(required),
            "missing required 2A MCP tool `{required}`"
        );
    }
    let l3_mcp_exposed: Vec<&str> = ALL_COMMAND_DESCRIPTORS
        .iter()
        .filter(|d| {
            d.permission == PermissionLevel::L3HumanOnly
                && (d.mcp_tool_name.is_some() || d.supported_surfaces.contains(&CommandSurface::Mcp))
        })
        .map(|d| d.command_id)
        .collect();
    assert!(
        l3_mcp_exposed.is_empty(),
        "L3 commands MUST NEVER be exposed to MCP: {l3_mcp_exposed:?}"
    );

    // 2. Continuation capture redacts secrets BEFORE 64 KiB truncation & emits BusEvent.
    let tmp = TempDirGuard::new("mcp-cont");
    let profile = ProfileConfig::resolve_with_home(&tmp.0, Some("p2a-cont-accept"));
    let bus = CommandBus::new(profile);
    let mut rx = bus.subscribe();

    let front_secret = "ghp_FrontSecretBeforeTrunc123456";
    let tail_secret = "sk-TailSecretBeyond64KiB987654321";
    let padding = "A".repeat(70_000);
    let raw_log = format!("Bearer {front_secret}\n{padding}\nAPI_KEY={tail_secret}");
    let free_port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        listener.local_addr().unwrap().port()
    };
    let ticket = bus
        .capture_deploy_failure_continuation(
            "https://github.com/example/p2a-demo.git",
            "local",
            Some("P2ADemoApp"),
            Some(free_port),
            vec!["git_clone".into()],
            "docker_compose_up",
            &raw_log,
            None,
        )
        .await
        .expect("capture continuation ticket");

    assert!(!ticket.redacted_log_summary.contains(front_secret));
    assert!(!ticket.redacted_log_summary.contains(tail_secret));
    assert!(
        ticket
            .redacted_log_summary
            .contains("TRUNCATED_AFTER_64KB_REDACTION")
    );

    let mut saw_suggested_evt = false;
    for _ in 0..8 {
        if let Ok(evt) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
            && let Ok(evt) = evt
            && evt.event == wpmmcc_protocol::BusEvent::DEPLOY_CONTINUATION_SUGGESTED
        {
            saw_suggested_evt = true;
            break;
        }
    }
    assert!(
        saw_suggested_evt,
        "expected deploy.continuation_suggested BusEvent"
    );

    let mcp_caller = CallerContext::AgentMcp {
        session_project_id: None,
        session_id: "p2a-mcp-sess".into(),
    };
    let aid = ticket
        .assignment_id
        .clone()
        .expect("continuation ticket must link ADE assignment");

    let list_res = bus
        .dispatch(
            &mcp_caller,
            None,
            CommandRequest::AdeTaskList {
                filter_project_id: None,
                filter_scope_kind: None,
                filter_target_id: None,
            },
        )
        .await;
    assert!(list_res.ok, "{:?}", list_res.error);

    let claim_res = bus
        .dispatch(
            &mcp_caller,
            None,
            CommandRequest::AdeTaskClaim {
                assignment_id: aid.clone(),
                agent_id: "claude".into(),
                note: Some("claimed in acceptance test".into()),
            },
        )
        .await;
    assert!(claim_res.ok, "{:?}", claim_res.error);

    let prog_res = bus
        .dispatch(
            &mcp_caller,
            None,
            CommandRequest::AdeTaskProgress {
                assignment_id: aid.clone(),
                progress_note: "repairing compose".into(),
                progress_pct: Some(50),
            },
        )
        .await;
    assert!(prog_res.ok, "{:?}", prog_res.error);

    // SEC-001~006 gate MUST reject insecure compose recipes.
    let bad_recipe = bus
        .dispatch(
            &mcp_caller,
            None,
            CommandRequest::DeployRecipeSubmit {
                task_id: ticket.task_id.clone(),
                worktree_path: None,
                compose_yaml: Some(
                    "services:\n  app:\n    image: node:20-alpine\n    privileged: true\n".into(),
                ),
                dockerfile: None,
                run_json: None,
                summary: Some("insecure".into()),
            },
        )
        .await;
    assert!(!bad_recipe.ok);
    assert_eq!(bad_recipe.error.unwrap().code, ErrorCode::ValidationFailed);

    let hardened_compose = format!(
        "services:\n  app:\n    image: node:20-alpine\n    command: [\"node\", \"-e\", \"require('http').createServer((_,res)=>{{res.writeHead(200);res.end('ok')}}).listen(3000,'0.0.0.0')\"]\n    read_only: true\n    cap_drop:\n      - ALL\n    security_opt:\n      - no-new-privileges:true\n    ports:\n      - '127.0.0.1:{free_port}:3000'\n"
    );
    let live_engine = wpmmcc_core_bus::fade_runtime::probe_live_container_engine();
    let has_live_linux_container_engine = live_engine.as_ref().is_some_and(|(bin, _)| {
        if !cfg!(windows) {
            return true;
        }
        std::process::Command::new(bin)
            .args(["info", "--format", "{{.OSType}}"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .is_some_and(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .eq_ignore_ascii_case("linux")
            })
    });
    let good_recipe = bus
        .dispatch(
            &mcp_caller,
            None,
            CommandRequest::DeployRecipeSubmit {
                task_id: ticket.task_id.clone(),
                worktree_path: None,
                compose_yaml: Some(hardened_compose.clone()),
                dockerfile: None,
                run_json: None,
                summary: Some("hardened".into()),
            },
        )
        .await;
    if !has_live_linux_container_engine {
        // On CI runners without a local Linux container daemon (e.g. macOS runners without Docker,
        // or Windows runners running Windows-container-only Docker Engine), DeployRecipeSubmit
        // MUST fail closed honestly with EnvUnavailable (R11).
        assert!(!good_recipe.ok, "expected fail-closed EnvUnavailable without Linux container engine");
        assert_eq!(good_recipe.error.unwrap().code, ErrorCode::EnvUnavailable);
        return;
    }
    assert!(good_recipe.ok, "{:?}", good_recipe.error);

    // App MUST NOT exist before human L3 confirmation.
    let apps_before = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppList {
                workspace_id: Some("personal".into()),
            },
        )
        .await;
    assert!(apps_before.ok);
    assert!(
        !apps_before.data.as_ref().unwrap()["applications"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["name"] == "P2ADemoApp"),
        "FadeApplication must not be created prior to L3 confirmation"
    );

    // AgentMcp CANNOT bypass L3 confirmation.
    let mcp_confirm = bus
        .dispatch(
            &mcp_caller,
            None,
            CommandRequest::DeployContinuationConfirmApp {
                workspace_id: "personal".into(),
                task_id: ticket.task_id.clone(),
                app_name: "P2ADemoApp".into(),
                target_host_id: "local".into(),
                host_port: free_port,
                worktree_path: None,
                compose_yaml: Some(hardened_compose.clone()),
            },
        )
        .await;
    assert!(!mcp_confirm.ok);
    assert_eq!(
        mcp_confirm.error.unwrap().code,
        ErrorCode::AuthHumanApprovalRequired
    );

    // HumanUi confirms -> FadeApplication is created.
    let human_confirm = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DeployContinuationConfirmApp {
                workspace_id: "personal".into(),
                task_id: ticket.task_id,
                app_name: "P2ADemoApp".into(),
                target_host_id: "local".into(),
                host_port: free_port,
                worktree_path: None,
                compose_yaml: Some(hardened_compose),
            },
        )
        .await;
    assert!(human_confirm.ok, "{:?}", human_confirm.error);
    let confirmed_data = human_confirm.data.as_ref().unwrap();
    assert_eq!(
        confirmed_data["application"]["app_type"],
        "container_service"
    );
    assert!(confirmed_data["deployment"]["deployment_id"].as_str().is_some());
    assert!(confirmed_data["container_id"].as_str().is_some());
    if let Some(confirmed_app_id) = confirmed_data["application"]["app_id"].as_str() {
        let _ = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: "personal".into(),
                    action: "uninstall".into(),
                    app_id: confirmed_app_id.to_string(),
                    deployment_id: None,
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
}

#[derive(Clone)]
struct MockOrgState {
    pubkey_b64: String,
    member: FadeOrgMemberGrant,
    bastion_calls: Arc<StdMutex<Vec<String>>>,
}

#[tokio::test]
async fn p2a_org_workspace_bastion_routing_rejects_local_org_ssh_keys() {
    let tmp = TempDirGuard::new("org-bastion");
    let profile = ProfileConfig::resolve_with_home(&tmp.0, Some("p2a-org-accept"));
    let bus = CommandBus::new(profile);

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pubkey_b64 = B64.encode(kp.public_key().as_ref());
    let now = Utc::now().to_rfc3339();

    let member = FadeOrgMemberGrant {
        member_id: "mem_ops_1".into(),
        org_instance_id: "inst_p2a".into(),
        organization_id: "org_p2a".into(),
        login_handle: "ops@example.invalid".into(),
        display_name: "Ops User".into(),
        department_id: None,
        role: FadeOrgRole::Operator,
        status: "active".into(),
        extra_actions: vec![FadeAction::BastionUse, FadeAction::HostManage],
        denied_actions: vec![],
        granted_project_ids: vec![],
        export_authorized_project_ids: vec![],
        granted_host_ids: vec!["srv_bastion_node".into()],
        granted_app_ids: vec![],
        authorized_device_ids: vec![],
        policy_version: 1,
        updated_at: now.clone(),
    };

    let state = MockOrgState {
        pubkey_b64,
        member,
        bastion_calls: Arc::new(StdMutex::new(Vec::new())),
    };

    let device_id_slot: Arc<StdMutex<String>> = Arc::new(StdMutex::new(String::new()));
    let dev_slot_login = device_id_slot.clone();
    let dev_slot_me = device_id_slot.clone();

    let app = Router::new()
        .route(
            "/v1/org/auth/login",
            post({
                let dev_slot = dev_slot_login;
                move |State(st): State<MockOrgState>, AxumJson(body): AxumJson<Value>| async move {
                    let dev_id = body["device_id"].as_str().unwrap_or("").to_string();
                    *dev_slot.lock().unwrap() = dev_id.clone();
                    let mut m = st.member.clone();
                    m.authorized_device_ids = vec![dev_id];
                    AxumJson(json!({
                        "ok": true,
                        "access_token": "org_tok_p2a",
                        "organization_id": "org_p2a",
                        "org_instance_id": "inst_p2a",
                        "organization_name": "P2A Org",
                        "org_public_key_b64": st.pubkey_b64,
                        "license_state": FadeLicenseState::Active,
                        "member": m,
                    }))
                }
            }),
        )
        .route(
            "/v1/org/devices/register",
            post(|State(st): State<MockOrgState>, AxumJson(body): AxumJson<Value>| async move {
                let dev_id = body["device_id"].as_str().unwrap_or("").to_string();
                let dev = FadeDeviceRecord {
                    device_id: dev_id,
                    organization_id: "org_p2a".into(),
                    member_id: st.member.member_id.clone(),
                    device_label: "P2A Desktop".into(),
                    platform_os: "macos-aarch64".into(),
                    status: "active".into(),
                    local_exec_authorized: true,
                    offline_lease_allowed: false,
                    offline_lease_ttl_hours: 24,
                    last_seen_at: Utc::now().to_rfc3339(),
                };
                AxumJson(json!({ "ok": true, "device": dev }))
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
            get({
                let dev_slot = dev_slot_me;
                move |State(st): State<MockOrgState>| async move {
                    let dev_id = dev_slot.lock().unwrap().clone();
                    let mut m = st.member.clone();
                    m.authorized_device_ids = vec![dev_id.clone()];
                    AxumJson(json!({
                        "ok": true,
                        "org_instance_id": "inst_p2a",
                        "organization_id": "org_p2a",
                        "device_id": dev_id,
                        "member": m,
                        "license_state": FadeLicenseState::Active,
                        "offline_allowed": false,
                        "policy_version": 1
                    }))
                }
            }),
        )
        .route(
            "/v1/org/projects",
            get(|| async { AxumJson(json!({ "ok": true, "projects": [] })) }),
        )
        .route(
            "/v1/org/bastion/probe",
            post(
                |State(st): State<MockOrgState>,
                 headers: HeaderMap,
                 AxumJson(req): AxumJson<OrgBastionExecRequest>| async move {
                    let auth_ok = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        == Some("Bearer org_tok_p2a");
                    st.bastion_calls
                        .lock()
                        .unwrap()
                        .push(format!("probe:{}:{auth_ok}", req.host_id));
                    AxumJson(OrgBastionExecResponse {
                        ok: auth_ok,
                        host_id: req.host_id,
                        action: req.action,
                        exit_code: Some(0),
                        stdout_redacted: "bastion probe ok".into(),
                        stderr_redacted: String::new(),
                        audit_log_id: Some("aud_probe_1".into()),
                    })
                },
            ),
        )
        .route(
            "/v1/org/bastion/deploy",
            post(
                |State(st): State<MockOrgState>,
                 headers: HeaderMap,
                 AxumJson(req): AxumJson<OrgBastionExecRequest>| async move {
                    let auth_ok = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        == Some("Bearer org_tok_p2a");
                    st.bastion_calls
                        .lock()
                        .unwrap()
                        .push(format!("deploy:{}:{auth_ok}", req.host_id));
                    AxumJson(OrgBastionExecResponse {
                        ok: auth_ok,
                        host_id: req.host_id,
                        action: req.action,
                        exit_code: Some(0),
                        stdout_redacted: "bastion deploy ok".into(),
                        stderr_redacted: String::new(),
                        audit_log_id: Some("aud_deploy_1".into()),
                    })
                },
            ),
        )
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Black-box connect to Organization workspace via `FadeWorkspaceConnectOrg`.
    let conn_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: format!("http://{addr}"),
                login_handle: "ops@example.invalid".into(),
                password: "member-pw".into(),
                device_label: Some("P2A Desktop".into()),
                request_offline_lease: Some(false),
            },
        )
        .await;
    assert!(conn_res.ok, "FadeWorkspaceConnectOrg failed: {:?}", conn_res.error);

    let srv_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ServerUpsert {
                server_id: Some("srv_bastion_node".into()),
                name: "Org Bastion Host".into(),
                host: "10.88.0.10".into(),
                port: 22,
                ssh_user: "root".into(),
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
    assert!(srv_res.ok, "{:?}", srv_res.error);

    // Local SSH private key / password storage MUST be rejected in Organization workspace.
    let local_ssh_rejected = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::RemoteTargetUpsert {
                target_id: "srv_bastion_node".into(),
                display_name: "Should Reject".into(),
                env_tier: "staging".into(),
                connection_kind: "ssh".into(),
                host: "10.88.0.10".into(),
                mesh_ip: None,
                port: 22,
                os: None,
                arch: None,
                ssh_username: Some("root".into()),
                host_key_sha256: Some(
                    "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                ),
                ssh_privkey: Some("-----BEGIN OPENSSH PRIVATE KEY-----\nfake".into()),
                ssh_passphrase: None,
                ssh_password: None,
                panel_api_base: None,
                panel_tls_insecure: false,
                panel_endpoint_id: None,
                panel_api_token: None,
                capabilities: vec![],
                labels: vec![],
                public_port_map: None,
            },
        )
        .await;
    assert!(!local_ssh_rejected.ok);
    assert_eq!(
        local_ssh_rejected.error.unwrap().code,
        ErrorCode::AuthScopeViolation
    );

    // Probe & remote ContainerCreate MUST route through org-server Bastion proxy.
    let probe_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ServerProbe {
                server_id: "srv_bastion_node".into(),
            },
        )
        .await;
    assert!(probe_res.ok, "{:?}", probe_res.error);
    assert_eq!(probe_res.data.as_ref().unwrap()["server"]["status"], "ready");

    let ctr_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ContainerCreate {
                name: "org-bastion-api".into(),
                target_kind: "remote".into(),
                server_id: Some("srv_bastion_node".into()),
                base_preset: "node-ts".into(),
                binding_kind: "project_env".into(),
                git_url: None,
                project_id: None,
                project_dir: None,
                env_stage: Some("staging".into()),
                host_port: Some(19210),
                container_port: Some(3000),
                compose_yaml: Some(
                    "services:\n  api:\n    image: node:20-alpine\n    security_opt:\n      - no-new-privileges:true\n    cap_drop:\n      - ALL\n    read_only: true\n"
                        .into(),
                ),
            },
        )
        .await;
    assert!(ctr_res.ok, "{:?}", ctr_res.error);
    assert_eq!(
        ctr_res.data.as_ref().unwrap()["container"]["runtime_driver"],
        "org_bastion (v2)"
    );

    let recorded = state.bastion_calls.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec![
            "probe:srv_bastion_node:true".to_string(),
            "deploy:srv_bastion_node:true".to_string()
        ]
    );

    srv_handle.abort();
}
