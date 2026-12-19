//! Black-box acceptance tests for Sub-Phase 2B (`2B-M1`–`2B-M4`).
//!
//! Covers:
//! 1. `McpPlatformsCatalogList` returns all 39 official MCP platforms (`18` CN + `21` Global)
//!    with pinned container tags and zero mock payloads in catalog entries.
//! 2. `SimulationModeSet` / `SimulationModeGet` persistence across bus restarts,
//!    `DataConnectionConnect`, `DataConnectionGrant`, `DataConnectionInvoke` (including MCP caller /
//!    `wpmmcc-dev-mcp` stdio `data_connection_invoke`) against live `wpmmcc-platform-mock` / mock
//!    HTTP servers covering `read_only` vs `read_write` + HTTP `401` / `429` error propagation.
//! 3. `Organization` workspace Org MCP Gateway end-to-end against `wpmmcc-org-server`:
//!    `read_only` grant blocks mutating MCP tool with `403 ORG_MCP_READONLY_DENIED`, `read_write`
//!    allows, `org_audit_logs` records both `deny` & `allow` without leaking secrets, and instant
//!    grant revocation immediately blocks subsequent `DataConnectionInvoke`.
//! 4. `CatalogIndustrySolutionsList` verifies Ed25519 snapshot signature
//!    (`wpmmcc-official-catalog-v2`) from `cloud-api` and fails closed on tampered signatures,
//!    tampered payloads, and unpinned key rotation.

use std::collections::BTreeSet;
use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use axum::{
    Json as AxumJson, Router,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{delete, get, post},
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
    CommandRequest, DataConnectionConnectReq, DataConnectionGrantReq, ErrorCode,
    FadeDeviceRecord, FadeLicenseState, FadeOrgMemberGrant, FadeOrgRole, IndustrySolutionItem,
    McpPlatformCatalogListResponse, OfficialCatalogSnapshotManifest, OrgInstanceLicensePayload,
    SignedOrgInstanceLicense, SimulationModeState,
};

const EXPECTED_CN_18: [&str; 18] = [
    "feishu",
    "dingding",
    "wecom",
    "wechat-mp",
    "aliyun",
    "tencent-cloud",
    "huawei-cloud",
    "amap",
    "baidu-maps",
    "alipay",
    "youzan",
    "kingdee",
    "yuque",
    "tencent-docs",
    "yonyou",
    "douyin-open",
    "xiaohongshu",
    "jd-taobao-open",
];

const EXPECTED_GLOBAL_21: [&str; 21] = [
    "github",
    "gitlab",
    "slack",
    "notion",
    "google-workspace",
    "microsoft-365",
    "atlassian",
    "linear",
    "figma",
    "stripe",
    "shopify",
    "salesforce",
    "hubspot",
    "airtable",
    "cloudflare",
    "sentry",
    "discord",
    "telegram",
    "supabase",
    "zendesk",
    "paypal",
];

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-p2b-accept-{label}-{}",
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
    let deps_dir = exe.parent()?;
    let bin_dir = deps_dir.parent()?;
    let fname = if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_string()
    };
    let cand = bin_dir.join(fname);
    if cand.is_file() { Some(cand) } else { None }
}

async fn wait_http_ready(url: &str, child: Option<&mut ChildGuard>, timeout: Duration) {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let start = Instant::now();
    let mut last_err = String::new();
    let mut child_opt = child;
    while start.elapsed() < timeout {
        if let Some(cg) = child_opt.as_deref_mut()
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
    let master_pw = format!("P2B-Master-Vault-{}", Uuid::new_v4().simple());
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

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[tokio::test]
async fn p2b_mcp_platforms_catalog_39_with_zero_mock_payloads() {
    let tmp = TempDirGuard::new("catalog39");
    let (bus, _profile, _pw) = setup_unlocked_bus(&tmp.0, "p2b-cat39").await;

    // Closed loopback port causes fast connection-refused fallback to builtin official metadata.
    let closed_port = reserve_loopback_port();
    let offline_api = format!("http://127.0.0.1:{closed_port}");

    let res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::McpPlatformsCatalogList {
                api_base_url: Some(offline_api.clone()),
                region: None,
                query: None,
            },
        )
        .await;
    assert!(res.ok, "McpPlatformsCatalogList failed: {:?}", res.error);
    let parsed: McpPlatformCatalogListResponse =
        serde_json::from_value(res.data.expect("catalog payload")).expect("decode response");
    assert_eq!(parsed.total, 39);
    assert_eq!(parsed.items.len(), 39);
    assert_eq!(parsed.sync_source, "builtin_metadata");

    let cn_ids: BTreeSet<&str> = parsed
        .items
        .iter()
        .filter(|it| it.region == "cn")
        .map(|it| it.platform_id.as_str())
        .collect();
    let global_ids: BTreeSet<&str> = parsed
        .items
        .iter()
        .filter(|it| it.region == "global")
        .map(|it| it.platform_id.as_str())
        .collect();
    assert_eq!(
        cn_ids,
        EXPECTED_CN_18.iter().copied().collect::<BTreeSet<&str>>()
    );
    assert_eq!(
        global_ids,
        EXPECTED_GLOBAL_21
            .iter()
            .copied()
            .collect::<BTreeSet<&str>>()
    );

    // Zero mock payloads or unpinned `:latest` container images in catalog.
    let serialized_lower = serde_json::to_string(&parsed.items)
        .unwrap()
        .to_ascii_lowercase();
    for forbidden in [
        "127.0.0.1",
        "localhost",
        "platform-mock",
        "wpmmcc-platform-mock",
        "mock_secret",
        "mock_token",
    ] {
        assert!(
            !serialized_lower.contains(forbidden),
            "catalog must contain zero mock payload indicator `{forbidden}`"
        );
    }
    for item in &parsed.items {
        if let Some(ref ep) = item.remote_mcp_url {
            assert!(
                ep.starts_with("https://"),
                "official remote_mcp_url must be HTTPS, got `{ep}`"
            );
            assert!(
                !ep.to_ascii_lowercase().contains("mock"),
                "official remote_mcp_url must not reference mock service: `{ep}`"
            );
        }
        if let Some(ref img) = item.container_image {
            assert!(
                !img.ends_with(":latest") && img.contains(':'),
                "container_image must use pinned version tag: `{img}`"
            );
        }
    }

    // Region & query filtering + invalid region guard.
    let cn_only = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::McpPlatformsCatalogList {
                api_base_url: Some(offline_api.clone()),
                region: Some("cn".into()),
                query: None,
            },
        )
        .await;
    assert!(cn_only.ok, "{:?}", cn_only.error);
    assert_eq!(cn_only.data.as_ref().unwrap()["total"], 18);

    let global_only = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::McpPlatformsCatalogList {
                api_base_url: Some(offline_api.clone()),
                region: Some("global".into()),
                query: None,
            },
        )
        .await;
    assert!(global_only.ok, "{:?}", global_only.error);
    assert_eq!(global_only.data.as_ref().unwrap()["total"], 21);

    let q_feishu = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::McpPlatformsCatalogList {
                api_base_url: Some(offline_api.clone()),
                region: None,
                query: Some("feishu".into()),
            },
        )
        .await;
    assert!(q_feishu.ok, "{:?}", q_feishu.error);
    let q_items = q_feishu.data.as_ref().unwrap()["items"]
        .as_array()
        .unwrap();
    assert!(q_items.iter().any(|it| it["platform_id"] == "feishu"));

    let bad_region = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::McpPlatformsCatalogList {
                api_base_url: Some(offline_api),
                region: Some("antarctica".into()),
                query: None,
            },
        )
        .await;
    assert!(!bad_region.ok);
    assert_eq!(bad_region.error.unwrap().code, ErrorCode::InvalidParams);
}

async fn spawn_or_fallback_platform_mock(
    tmp_dir: &Path,
) -> (String, Option<ChildGuard>, Option<tokio::task::JoinHandle<()>>) {
    if let Some(mock_bin) = find_workspace_bin("wpmmcc-platform-mock") {
        let port = reserve_loopback_port();
        let data_dir = tmp_dir.join("platform-mock-data");
        fs::create_dir_all(&data_dir).unwrap();
        let child = Command::new(&mock_bin)
            .args([
                "--listen",
                &format!("127.0.0.1:{port}"),
                "--data-dir",
                data_dir.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn wpmmcc-platform-mock");
        let mut cg = ChildGuard::new(child);
        let base_url = format!("http://127.0.0.1:{port}");
        wait_http_ready(
            &format!("{base_url}/healthz"),
            Some(&mut cg),
            Duration::from_secs(15),
        )
        .await;
        return (base_url, Some(cg), None);
    }

    // Fallback loopback axum HTTP server if standalone binary hasn't been compiled yet.
    let app = Router::new()
        .route(
            "/healthz",
            get(|| async { AxumJson(json!({ "ok": true, "platforms_count": 39 })) }),
        )
        .route(
            "/mcp/{pid}",
            post(
                |AxumPath(pid): AxumPath<String>,
                 headers: HeaderMap,
                 AxumJson(body): AxumJson<Value>| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let tok = auth.strip_prefix("Bearer ").unwrap_or("").trim();
                    if tok.is_empty() || tok.starts_with("invalid") {
                        return (
                            StatusCode::UNAUTHORIZED,
                            AxumJson(json!({
                                "jsonrpc": "2.0",
                                "id": body["id"],
                                "error": { "code": -32001, "message": "Rejected invalid credentials" }
                            })),
                        )
                            .into_response();
                    }
                    let tool_name = body["params"]["name"].as_str().unwrap_or("");
                    (
                        StatusCode::OK,
                        AxumJson(json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": {
                                "isError": false,
                                "structuredContent": {
                                    "platform_id": pid,
                                    "tool": tool_name,
                                    "count": 1,
                                    "simulated": true
                                }
                            }
                        })),
                    )
                        .into_response()
                },
            ),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), None, Some(handle))
}

#[tokio::test]
async fn p2b_simulation_mode_connect_mcp_invoke_permissions_and_http_errors() {
    let tmp = TempDirGuard::new("sim-invoke");
    let home = tmp.0.join("home");
    fs::create_dir_all(&home).unwrap();
    let profile_name = "p2b-sim-accept";
    let (bus, profile, master_pw) = setup_unlocked_bus(&home, profile_name).await;

    let (mock_url, _mock_proc, mock_task) = spawn_or_fallback_platform_mock(&tmp.0).await;

    // Also start a rate-limit (429) loopback responder for deterministic 429 error propagation.
    let rl_app = Router::new().route(
        "/mcp/{pid}",
        post(|AxumJson(body): AxumJson<Value>| async move {
            (
                StatusCode::TOO_MANY_REQUESTS,
                [("retry-after", "1")],
                AxumJson(json!({
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "error": {
                        "code": -429,
                        "message": "RATE_LIMIT_EXCEEDED: fault-injected 429"
                    }
                })),
            )
        }),
    );
    let rl_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rl_addr = rl_listener.local_addr().unwrap();
    let rl_task = tokio::spawn(async move {
        let _ = axum::serve(rl_listener, rl_app).await;
    });

    // 1. Default simulation_mode is disabled.
    let sim0 = bus
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::SimulationModeGet)
        .await;
    assert!(sim0.ok, "{:?}", sim0.error);
    let sim0_state: SimulationModeState = serde_json::from_value(sim0.data.unwrap()).unwrap();
    assert!(!sim0_state.enabled);

    // 2. SimulationModeSet persists across a brand new CommandBus instance.
    let sim1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::SimulationModeSet {
                enabled: true,
                mock_service_url: Some(mock_url.clone()),
            },
        )
        .await;
    assert!(sim1.ok, "{:?}", sim1.error);
    assert_eq!(sim1.data.as_ref().unwrap()["enabled"], true);
    assert_eq!(sim1.data.as_ref().unwrap()["mock_service_url"], mock_url);

    let bus_reloaded = CommandBus::new(profile.clone());
    let sim_reloaded = bus_reloaded
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::SimulationModeGet)
        .await;
    assert!(sim_reloaded.ok);
    assert_eq!(sim_reloaded.data.as_ref().unwrap()["enabled"], true);
    assert_eq!(
        sim_reloaded.data.as_ref().unwrap()["mock_service_url"],
        mock_url
    );

    // 3. Connect personal GitHub DataConnection -> secret stored in vault, zero plaintext on disk.
    let valid_token = "p2b_sim_valid_gh_token_8877";
    let conn_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DataConnectionConnect {
                req: DataConnectionConnectReq {
                    workspace_id: "personal".into(),
                    platform_id: "github".into(),
                    app_name: "Sim GitHub App".into(),
                    transport_kind: "official_remote_http".into(),
                    auth_mode: "bearer_token".into(),
                    endpoint_url: Some(format!("{mock_url}/mcp/github")),
                    token_or_secret: Some(valid_token.into()),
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
    assert!(conn_res.ok, "DataConnectionConnect failed: {:?}", conn_res.error);
    let conn_data = conn_res.data.unwrap();
    assert_eq!(conn_data["status"], "connected");
    assert_eq!(conn_data["credential_vault_stored"], true);
    let app_id = conn_data["application"]["app_id"]
        .as_str()
        .expect("app_id")
        .to_string();

    for disk_candidate in [
        profile.data_dir.join("fade/workspaces/personal.json"),
        profile.data_dir.join("v2-state/fade-personal.json"),
    ] {
        if let Ok(raw) = fs::read_to_string(&disk_candidate) {
            assert!(
                !raw.contains(valid_token),
                "plaintext token leaked into {}",
                disk_candidate.display()
            );
        }
    }

    // 4. Grant read_only to agent `claude`: read tool works, write tool rejected (`AuthScopeViolation`).
    let ro_grant = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DataConnectionGrant {
                req: DataConnectionGrantReq {
                    workspace_id: "personal".into(),
                    app_id: app_id.clone(),
                    subject_type: "agent".into(),
                    subject_id: "claude".into(),
                    access_mode: "read_only".into(),
                    allowed_tools: vec!["github_list_issues".into(), "github_create_issue".into()],
                },
            },
        )
        .await;
    assert!(ro_grant.ok, "{:?}", ro_grant.error);

    let mcp_caller = CallerContext::AgentMcp {
        session_project_id: None,
        session_id: "claude-p2b-sess".into(),
    };
    let read_ok = bus
        .dispatch(
            &mcp_caller,
            None,
            CommandRequest::DataConnectionInvoke {
                app_id: app_id.clone(),
                tool_name: "github_list_issues".into(),
                arguments: json!({ "query": "phase2b" }),
                workspace_id: Some("personal".into()),
            },
        )
        .await;
    assert!(read_ok.ok, "read_only invoke failed: {:?}", read_ok.error);
    assert_eq!(read_ok.data.as_ref().unwrap()["simulated"], true);
    assert_eq!(read_ok.data.as_ref().unwrap()["access_mode"], "read_only");

    let write_denied = bus
        .dispatch(
            &mcp_caller,
            None,
            CommandRequest::DataConnectionInvoke {
                app_id: app_id.clone(),
                tool_name: "github_create_issue".into(),
                arguments: json!({ "title": "Should fail under read_only" }),
                workspace_id: Some("personal".into()),
            },
        )
        .await;
    assert!(!write_denied.ok);
    assert_eq!(
        write_denied.error.unwrap().code,
        ErrorCode::AuthScopeViolation
    );

    // 5. Upgrade grant to read_write -> mutating tool succeeds via AgentMcp & MCP binary stdio if built.
    let rw_grant = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DataConnectionGrant {
                req: DataConnectionGrantReq {
                    workspace_id: "personal".into(),
                    app_id: app_id.clone(),
                    subject_type: "agent".into(),
                    subject_id: "claude".into(),
                    access_mode: "read_write".into(),
                    allowed_tools: vec!["github_list_issues".into(), "github_create_issue".into()],
                },
            },
        )
        .await;
    assert!(rw_grant.ok, "{:?}", rw_grant.error);

    let write_ok = bus
        .dispatch(
            &mcp_caller,
            None,
            CommandRequest::DataConnectionInvoke {
                app_id: app_id.clone(),
                tool_name: "github_create_issue".into(),
                arguments: json!({ "title": "Created under read_write" }),
                workspace_id: Some("personal".into()),
            },
        )
        .await;
    assert!(write_ok.ok, "read_write invoke failed: {:?}", write_ok.error);
    assert_eq!(write_ok.data.as_ref().unwrap()["simulated"], true);
    assert_eq!(write_ok.data.as_ref().unwrap()["access_mode"], "read_write");

    if let Some(mcp_bin) = find_workspace_bin("wpmmcc-dev-mcp") {
        let out = Command::new(&mcp_bin)
            .args(["--profile", profile_name, "--self-check"])
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("WPMMCC_SECRET_BACKEND", "file")
            .env("WPMMCC_VAULT_PASSPHRASE", &master_pw)
            .output()
            .expect("run wpmmcc-dev-mcp --self-check");
        assert!(out.status.success(), "wpmmcc-dev-mcp --self-check failed");
        let sc: Value = serde_json::from_slice(&out.stdout).expect("parse self-check json");
        assert_eq!(sc["ok"], true);
        assert_eq!(sc["l3_exposed"], false);
        let tools = sc["tools"].as_array().expect("tools array");
        assert!(
            tools.iter().any(|t| t.as_str() == Some("data_connection_invoke")),
            "wpmmcc-dev-mcp must expose data_connection_invoke"
        );
    }

    // 6. 401 error propagation (invalid token rejected by mock server, secret scrubbed in error).
    let bad_auth_secret = "invalid_token_401_must_scrub";
    let bad_conn = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DataConnectionConnect {
                req: DataConnectionConnectReq {
                    workspace_id: "personal".into(),
                    platform_id: "github".into(),
                    app_name: "Sim GitHub Bad Auth".into(),
                    transport_kind: "official_remote_http".into(),
                    auth_mode: "bearer_token".into(),
                    endpoint_url: Some(format!("{mock_url}/mcp/github")),
                    token_or_secret: Some(bad_auth_secret.into()),
                    oauth_code: None,
                    oauth_state: None,
                    oauth_code_verifier: None,
                    target_host_id: None,
                    container_image: None,
                    org_connection_id: None,
                    granted_scopes: Some("read_only".into()),
                },
            },
        )
        .await;
    assert!(bad_conn.ok, "{:?}", bad_conn.error);
    let bad_app_id = bad_conn.data.unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    let err_401 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DataConnectionInvoke {
                app_id: bad_app_id,
                tool_name: "github_list_issues".into(),
                arguments: json!({}),
                workspace_id: Some("personal".into()),
            },
        )
        .await;
    assert!(!err_401.ok);
    let e401 = err_401.error.unwrap();
    assert_eq!(e401.code, ErrorCode::EnvUnavailable);
    assert!(e401.message.contains("HTTP 401"), "expected HTTP 401 in {}", e401.message);
    assert!(
        !e401.message.contains(bad_auth_secret),
        "secret leaked in 401 error: {}",
        e401.message
    );

    // 7. 429 error propagation via Simulation Mode URL switch.
    let set_rl = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::SimulationModeSet {
                enabled: true,
                mock_service_url: Some(format!("http://{rl_addr}")),
            },
        )
        .await;
    assert!(set_rl.ok);

    let err_429 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DataConnectionInvoke {
                app_id,
                tool_name: "github_list_issues".into(),
                arguments: json!({}),
                workspace_id: Some("personal".into()),
            },
        )
        .await;
    assert!(!err_429.ok);
    let e429 = err_429.error.unwrap();
    assert_eq!(e429.code, ErrorCode::EnvUnavailable);
    assert!(e429.message.contains("HTTP 429"), "expected HTTP 429 in {}", e429.message);

    rl_task.abort();
    if let Some(h) = mock_task {
        h.abort();
    }
}

#[derive(Clone)]
struct FallbackOrgGatewayState {
    upstream_url: String,
    upstream_secret: String,
    pubkey_b64: String,
    member: FadeOrgMemberGrant,
    dev_token: String,
    #[allow(dead_code)]
    admin_token: String,
    dev_device_id: Arc<StdMutex<String>>,
    access_mode: Arc<StdMutex<String>>,
    revoked: Arc<StdMutex<bool>>,
    audit_logs: Arc<StdMutex<Vec<Value>>>,
}

async fn start_fallback_org_gateway(
    upstream_url: String,
    upstream_secret: String,
) -> (
    String,
    String,
    String,
    String,
    String,
    String,
    tokio::task::JoinHandle<()>,
) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pubkey_b64 = B64.encode(kp.public_key().as_ref());

    let member = FadeOrgMemberGrant {
        member_id: "mem_p2b_dev".into(),
        org_instance_id: "oinst_p2b_gw".into(),
        organization_id: "org_p2b_gw".into(),
        login_handle: "dev-mcp@p2b.invalid".into(),
        display_name: "P2B Dev".into(),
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
        updated_at: Utc::now().to_rfc3339(),
    };

    let dev_token = "org_dev_tok_p2b".to_string();
    let admin_token = "org_admin_tok_p2b".to_string();
    let st = FallbackOrgGatewayState {
        upstream_url,
        upstream_secret,
        pubkey_b64,
        member,
        dev_token: dev_token.clone(),
        admin_token: admin_token.clone(),
        dev_device_id: Arc::new(StdMutex::new(String::new())),
        access_mode: Arc::new(StdMutex::new("read_only".into())),
        revoked: Arc::new(StdMutex::new(false)),
        audit_logs: Arc::new(StdMutex::new(Vec::new())),
    };

    let app = Router::new()
        .route("/v1/org/info", get(|| async { AxumJson(json!({ "ok": true })) }))
        .route(
            "/v1/org/auth/login",
            post(|State(s): State<FallbackOrgGatewayState>, AxumJson(body): AxumJson<Value>| async move {
                let dev_id = body["device_id"].as_str().unwrap_or("").to_string();
                *s.dev_device_id.lock().unwrap() = dev_id.clone();
                let mut m = s.member.clone();
                m.authorized_device_ids = vec![dev_id];
                AxumJson(json!({
                    "ok": true,
                    "access_token": s.dev_token,
                    "organization_id": "org_p2b_gw",
                    "org_instance_id": "oinst_p2b_gw",
                    "organization_name": "P2B Fallback Org",
                    "org_public_key_b64": s.pubkey_b64,
                    "license_state": FadeLicenseState::Active,
                    "member": m,
                }))
            }),
        )
        .route(
            "/v1/org/devices/register",
            post(|State(s): State<FallbackOrgGatewayState>, AxumJson(body): AxumJson<Value>| async move {
                let dev_id = body["device_id"].as_str().unwrap_or("").to_string();
                AxumJson(json!({
                    "ok": true,
                    "device": FadeDeviceRecord {
                        device_id: dev_id,
                        organization_id: "org_p2b_gw".into(),
                        member_id: s.member.member_id.clone(),
                        device_label: "P2B Desktop".into(),
                        platform_os: "macos".into(),
                        status: "active".into(),
                        local_exec_authorized: true,
                        offline_lease_allowed: false,
                        offline_lease_ttl_hours: 24,
                        last_seen_at: Utc::now().to_rfc3339(),
                    }
                }))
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
            get(|State(s): State<FallbackOrgGatewayState>| async move {
                let dev_id = s.dev_device_id.lock().unwrap().clone();
                let mut m = s.member.clone();
                m.authorized_device_ids = vec![dev_id.clone()];
                AxumJson(json!({
                    "ok": true,
                    "org_instance_id": "oinst_p2b_gw",
                    "organization_id": "org_p2b_gw",
                    "device_id": dev_id,
                    "member": m,
                    "license_state": FadeLicenseState::Active,
                    "offline_allowed": false,
                    "policy_version": 1
                }))
            }),
        )
        .route(
            "/v1/org/projects",
            get(|| async { AxumJson(json!({ "ok": true, "projects": [] })) }),
        )
        .route(
            "/v1/org/mcp-gateway/grants",
            post(|State(s): State<FallbackOrgGatewayState>, AxumJson(body): AxumJson<Value>| async move {
                let mode = body["access_mode"].as_str().unwrap_or("read_only").to_string();
                *s.access_mode.lock().unwrap() = mode;
                *s.revoked.lock().unwrap() = false;
                AxumJson(json!({ "ok": true, "grant": { "grant_id": "grant_fb_1" } }))
            }),
        )
        .route(
            "/v1/org/mcp-gateway/grants/{gid}",
            delete(|State(s): State<FallbackOrgGatewayState>| async move {
                *s.revoked.lock().unwrap() = true;
                AxumJson(json!({ "ok": true }))
            }),
        )
        .route(
            "/v1/org/mcp-gateway/{conn_id}/rpc",
            post(|State(s): State<FallbackOrgGatewayState>, AxumPath(conn_id): AxumPath<String>, AxumJson(body): AxumJson<Value>| async move {
                if *s.revoked.lock().unwrap() {
                    s.audit_logs.lock().unwrap().push(json!({
                        "action": "mcp_gateway.rpc",
                        "target_id": conn_id,
                        "outcome": "deny",
                    }));
                    return (
                        StatusCode::FORBIDDEN,
                        AxumJson(json!({ "ok": false, "code": "ORG_MCP_GRANT_DENIED" })),
                    )
                        .into_response();
                }
                let tool = body["params"]["name"].as_str().unwrap_or("");
                let is_write = tool.contains("send") || tool.contains("create");
                if is_write && *s.access_mode.lock().unwrap() == "read_only" {
                    s.audit_logs.lock().unwrap().push(json!({
                        "action": "mcp_gateway.rpc",
                        "target_id": conn_id,
                        "outcome": "deny",
                    }));
                    return (
                        StatusCode::FORBIDDEN,
                        AxumJson(json!({ "ok": false, "code": "ORG_MCP_READONLY_DENIED" })),
                    )
                        .into_response();
                }
                let resp: Value = reqwest::Client::builder()
                    .no_proxy()
                    .build()
                    .unwrap()
                    .post(&s.upstream_url)
                    .bearer_auth(&s.upstream_secret)
                    .json(&body)
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                let scrubbed = serde_json::to_string(&resp)
                    .unwrap()
                    .replace(&s.upstream_secret, "[REDACTED]");
                let out: Value = serde_json::from_str(&scrubbed).unwrap();
                s.audit_logs.lock().unwrap().push(json!({
                    "action": "mcp_gateway.rpc",
                    "target_id": conn_id,
                    "outcome": "allow",
                }));
                (StatusCode::OK, AxumJson(out)).into_response()
            }),
        )
        .route(
            "/v1/org/audit-logs",
            get(|State(s): State<FallbackOrgGatewayState>| async move {
                let logs = s.audit_logs.lock().unwrap().clone();
                AxumJson(json!({ "ok": true, "audit_logs": logs }))
            }),
        )
        .with_state(st);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (
        format!("http://{addr}"),
        admin_token,
        "dev-mcp@p2b.invalid".into(),
        "DevPassword123!".into(),
        "conn_fb_1".into(),
        "grant_fb_1".into(),
        handle,
    )
}

#[tokio::test]
async fn p2b_org_mcp_gateway_rbac_audit_and_revocation_e2e() {
    let tmp = TempDirGuard::new("org-gateway");
    let home = tmp.0.join("home");
    fs::create_dir_all(&home).unwrap();
    let (bus, _profile, _pw) = setup_unlocked_bus(&home, "p2b-org-gw").await;

    // Upstream MCP server requiring decrypted org vault secret & echoing it to prove gateway scrubbing.
    let upstream_secret = format!("org_upstream_feishu_secret_{}", Uuid::new_v4().simple());
    let expected_up = upstream_secret.clone();
    let up_app = Router::new().route(
        "/mcp/feishu",
        post(move |headers: HeaderMap, AxumJson(body): AxumJson<Value>| {
            let exp = expected_up.clone();
            async move {
                let got_auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if got_auth != format!("Bearer {exp}") {
                    return (
                        StatusCode::UNAUTHORIZED,
                        AxumJson(json!({ "error": "missing decrypted org vault token" })),
                    )
                        .into_response();
                }
                let tool = body["params"]["name"].as_str().unwrap_or("");
                (
                    StatusCode::OK,
                    AxumJson(json!({
                        "jsonrpc": "2.0",
                        "id": body["id"],
                        "result": {
                            "isError": false,
                            "tool": tool,
                            "echo_secret_should_be_scrubbed": exp
                        }
                    })),
                )
                    .into_response()
            }
        }),
    );
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_task = tokio::spawn(async move {
        let _ = axum::serve(up_listener, up_app).await;
    });
    let upstream_url = format!("http://{up_addr}/mcp/feishu");

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut org_proc_guard: Option<ChildGuard> = None;
    let mut fallback_task: Option<tokio::task::JoinHandle<()>> = None;

    let (org_url, admin_tok, dev_login_handle, dev_pw, conn_id, grant_id, dev_member_id) =
        if let Some(org_bin) = find_workspace_bin("wpmmcc-org-server") {
            let rng = SystemRandom::new();
            let cloud_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            let cloud_kp = Ed25519KeyPair::from_pkcs8(cloud_pkcs8.as_ref()).unwrap();
            let cloud_pub_b64 = B64.encode(cloud_kp.public_key().as_ref());

            let inst_id = "oinst_p2b_accept";
            let signed_lic = SignedOrgInstanceLicense::sign_with_keypair(
                OrgInstanceLicensePayload {
                    schema_version: 1,
                    license_id: "lic_p2b_accept".into(),
                    order_id: "ord_p2b_accept".into(),
                    org_instance_id: inst_id.into(),
                    organization_id: Some("org_p2b_accept".into()),
                    plan_sku: "org_instance_annual".into(),
                    buyer_grants_org_admin: false,
                    issued_at: "2026-12-01T00:00:00Z".into(),
                    expires_at: "2029-01-01T00:00:00Z".into(),
                    seat_limit: None,
                    included_features: vec![],
                },
                &cloud_kp,
            )
            .unwrap();

            let port = reserve_loopback_port();
            let org_data = tmp.0.join("org-server-data");
            fs::create_dir_all(&org_data).unwrap();
            let boot_tok = format!("boot_{}", Uuid::new_v4().simple());

            let child = Command::new(&org_bin)
                .env("WPMMCC_ORG_LISTEN", format!("127.0.0.1:{port}"))
                .env("WPMMCC_ORG_DATA_DIR", &org_data)
                .env("WPMMCC_ORG_INSTANCE_ID", inst_id)
                .env("WPMMCC_ORG_BOOTSTRAP_TOKEN", &boot_tok)
                .env("WPMMCC_ORG_LICENSE_PUBKEY_B64", &cloud_pub_b64)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn wpmmcc-org-server");
            let mut cg = ChildGuard::new(child);
            let base = format!("http://127.0.0.1:{port}");
            wait_http_ready(&format!("{base}/v1/org/info"), Some(&mut cg), Duration::from_secs(15)).await;
            org_proc_guard = Some(cg);

            let owner_pw = "OwnerPass-P2B-123!";
            let boot: Value = client
                .post(format!("{base}/v1/org/bootstrap"))
                .header("X-Org-Bootstrap-Token", &boot_tok)
                .json(&json!({
                    "organization_name": "P2B Acceptance Org",
                    "organization_id": "org_p2b_accept",
                    "first_admin_login": "owner@p2b.invalid",
                    "first_admin_password": owner_pw,
                    "first_admin_display_name": "Owner",
                    "signed_license": signed_lic,
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(boot["ok"], true, "org bootstrap failed: {boot}");

            let owner_login: Value = client
                .post(format!("{base}/v1/org/auth/login"))
                .json(&json!({
                    "login_handle": "owner@p2b.invalid",
                    "password": owner_pw,
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let admin_tok = owner_login["access_token"].as_str().unwrap().to_string();

            let dev_login_handle = "dev-gw@p2b.invalid".to_string();
            let dev_pw = "DevPass-P2B-123!".to_string();
            let dev_created: Value = client
                .post(format!("{base}/v1/org/members"))
                .bearer_auth(&admin_tok)
                .json(&json!({
                    "login_handle": dev_login_handle,
                    "display_name": "Dev GW User",
                    "password": dev_pw,
                    "role": "developer",
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let dev_member_id = dev_created["member"]["member_id"]
                .as_str()
                .unwrap()
                .to_string();

            let sec_resp: Value = client
                .post(format!("{base}/v1/org/vault/secrets"))
                .bearer_auth(&admin_tok)
                .json(&json!({
                    "scope_kind": "mcp_platform",
                    "target_id": "feishu",
                    "secret_fields": { "bearer_token": upstream_secret },
                    "metadata": { "label": "P2B Feishu Org Secret", "auth_kind": "bearer_token" }
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(sec_resp["ok"], true, "vault secret failed: {sec_resp}");
            let vault_secret_id = sec_resp["secret"]["secret_id"].as_str().unwrap().to_string();

            let conn_resp: Value = client
                .post(format!("{base}/v1/org/mcp-gateway/connections"))
                .bearer_auth(&admin_tok)
                .json(&json!({
                    "platform_id": "feishu",
                    "display_name": "Corp Feishu Gateway",
                    "transport_mode": "official_remote_http",
                    "endpoint_url": upstream_url,
                    "vault_secret_id": vault_secret_id,
                    "status": "active"
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(conn_resp["ok"], true, "create org mcp conn failed: {conn_resp}");
            let conn_id = conn_resp["connection"]["conn_id"]
                .as_str()
                .unwrap()
                .to_string();

            let grant_resp: Value = client
                .post(format!("{base}/v1/org/mcp-gateway/grants"))
                .bearer_auth(&admin_tok)
                .json(&json!({
                    "conn_id": conn_id,
                    "member_id": dev_member_id,
                    "access_mode": "read_only",
                    "allowed_tools": []
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(grant_resp["ok"], true, "create org mcp grant failed: {grant_resp}");
            let grant_id = grant_resp["grant"]["grant_id"]
                .as_str()
                .unwrap()
                .to_string();

            (
                base,
                admin_tok,
                dev_login_handle,
                dev_pw,
                conn_id,
                grant_id,
                Some(dev_member_id),
            )
        } else {
            let (base, atok, dh, dpw, cid, gid, task) =
                start_fallback_org_gateway(upstream_url, upstream_secret.clone()).await;
            fallback_task = Some(task);
            (base, atok, dh, dpw, cid, gid, None)
        };

    // Connect desktop CommandBus to the Organization workspace.
    let ws_conn = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: org_url.clone(),
                login_handle: dev_login_handle,
                password: dev_pw,
                device_label: Some("P2B Acceptance Device".into()),
                request_offline_lease: Some(false),
            },
        )
        .await;
    assert!(ws_conn.ok, "FadeWorkspaceConnectOrg failed: {:?}", ws_conn.error);
    let org_ws_id = ws_conn.data.unwrap()["workspace"]["workspace_id"]
        .as_str()
        .expect("workspace_id")
        .to_string();

    // Register local wrapper pointing to org_mcp_gateway (`granted_scopes=read_write` so org-server enforces & audits RBAC).
    let gw_dc = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DataConnectionConnect {
                req: DataConnectionConnectReq {
                    workspace_id: org_ws_id.clone(),
                    platform_id: "feishu".into(),
                    app_name: "Corp Feishu Gateway".into(),
                    transport_kind: "org_mcp_gateway".into(),
                    auth_mode: "org_gateway".into(),
                    endpoint_url: None,
                    token_or_secret: None,
                    oauth_code: None,
                    oauth_state: None,
                    oauth_code_verifier: None,
                    target_host_id: None,
                    container_image: None,
                    org_connection_id: Some(conn_id.clone()),
                    granted_scopes: Some("read_write".into()),
                },
            },
        )
        .await;
    assert!(gw_dc.ok, "DataConnectionConnect(org_mcp_gateway) failed: {:?}", gw_dc.error);
    let gw_app_id = gw_dc.data.unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. read_only grant allows read tool & scrubs upstream secret.
    let read_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DataConnectionInvoke {
                app_id: gw_app_id.clone(),
                tool_name: "feishu_list_docs".into(),
                arguments: json!({}),
                workspace_id: Some(org_ws_id.clone()),
            },
        )
        .await;
    assert!(read_res.ok, "org gateway read invoke failed: {:?}", read_res.error);
    let read_dump = read_res.data.as_ref().unwrap().to_string();
    assert_eq!(read_res.data.as_ref().unwrap()["source_scope"], "org_gateway");
    assert!(
        !read_dump.contains(&upstream_secret),
        "upstream org secret leaked in client response!"
    );

    // 2. read_only grant MUST block mutating tool with 403 (`AuthScopeViolation` + `ORG_MCP_READONLY_DENIED`).
    let write_blocked = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DataConnectionInvoke {
                app_id: gw_app_id.clone(),
                tool_name: "feishu_send_message".into(),
                arguments: json!({ "title": "Should be 403" }),
                workspace_id: Some(org_ws_id.clone()),
            },
        )
        .await;
    assert!(!write_blocked.ok);
    let wb_err = write_blocked.error.unwrap();
    assert_eq!(wb_err.code, ErrorCode::AuthScopeViolation);
    assert!(wb_err.message.contains("403"), "expected 403 in {}", wb_err.message);

    // 3. Upgrade grant to read_write -> mutating tool succeeds.
    let mut upgrade_payload = json!({
        "grant_id": grant_id,
        "conn_id": conn_id,
        "access_mode": "read_write",
        "allowed_tools": []
    });
    if let Some(mid) = dev_member_id {
        upgrade_payload["member_id"] = Value::String(mid);
    }
    let upg_resp = client
        .post(format!("{org_url}/v1/org/mcp-gateway/grants"))
        .bearer_auth(&admin_tok)
        .json(&upgrade_payload)
        .send()
        .await
        .unwrap();
    assert!(upg_resp.status().is_success(), "upgrade grant failed: {}", upg_resp.status());

    let write_ok = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DataConnectionInvoke {
                app_id: gw_app_id.clone(),
                tool_name: "feishu_send_message".into(),
                arguments: json!({ "title": "Allowed after read_write upgrade" }),
                workspace_id: Some(org_ws_id.clone()),
            },
        )
        .await;
    assert!(write_ok.ok, "read_write org gateway invoke failed: {:?}", write_ok.error);
    assert_eq!(write_ok.data.as_ref().unwrap()["source_scope"], "org_gateway");

    // 4. org_audit_logs must record BOTH deny and allow without leaking secrets.
    let logs: Value = client
        .get(format!("{org_url}/v1/org/audit-logs?limit=50"))
        .bearer_auth(&admin_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !logs.to_string().contains(&upstream_secret),
        "secret leaked into org_audit_logs"
    );
    let log_arr = logs["audit_logs"].as_array().expect("audit_logs array");
    let gw_logs: Vec<&Value> = log_arr
        .iter()
        .filter(|l| l["action"] == "mcp_gateway.rpc" && l["target_id"] == conn_id)
        .collect();
    assert!(
        gw_logs.iter().any(|l| l["outcome"] == "deny"),
        "expected deny entry in org_audit_logs: {gw_logs:?}"
    );
    assert!(
        gw_logs.iter().any(|l| l["outcome"] == "allow"),
        "expected allow entry in org_audit_logs: {gw_logs:?}"
    );

    // 5. Instant revocation immediately blocks subsequent DataConnectionInvoke (`AuthScopeViolation`).
    let del_resp = client
        .delete(format!("{org_url}/v1/org/mcp-gateway/grants/{grant_id}"))
        .bearer_auth(&admin_tok)
        .send()
        .await
        .unwrap();
    assert!(del_resp.status().is_success(), "delete grant failed: {}", del_resp.status());

    let post_revoke = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DataConnectionInvoke {
                app_id: gw_app_id,
                tool_name: "feishu_list_docs".into(),
                arguments: json!({}),
                workspace_id: Some(org_ws_id),
            },
        )
        .await;
    assert!(!post_revoke.ok, "revoked grant must block subsequent DataConnectionInvoke");
    assert_eq!(
        post_revoke.error.unwrap().code,
        ErrorCode::AuthScopeViolation
    );

    drop(org_proc_guard);
    if let Some(h) = fallback_task {
        h.abort();
    }
    up_task.abort();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SnapshotMode {
    Valid,
    TamperedSig,
    TamperedPayload,
    WrongSignerKey,
}

#[derive(Clone)]
struct MockCloudCatalogState {
    mode: Arc<StdMutex<SnapshotMode>>,
    valid_kp_pkcs8: Vec<u8>,
    rogue_kp_pkcs8: Vec<u8>,
    items: Vec<IndustrySolutionItem>,
}

fn build_signed_snapshot_json(
    kp: &Ed25519KeyPair,
    items: &[IndustrySolutionItem],
    mode: SnapshotMode,
) -> Value {
    let oss_items = json!([]);
    let skill_items = json!([]);
    let oss_sha = sha256_hex(&serde_json::to_vec(&oss_items).unwrap());
    let sk_sha = sha256_hex(&serde_json::to_vec(&skill_items).unwrap());
    let sol_value = serde_json::to_value(items).unwrap();
    let sol_sha = sha256_hex(&serde_json::to_vec(&sol_value).unwrap());
    let pub_b64 = B64.encode(kp.public_key().as_ref());

    let manifest = OfficialCatalogSnapshotManifest {
        schema: "wpmmcc.official.catalog.v2".into(),
        catalog_version: "2026.12.19".into(),
        sequence: 42,
        issued_at: "2026-12-19T00:00:00Z".into(),
        oss_sha256: oss_sha.clone(),
        skills_sha256: sk_sha.clone(),
        industry_solutions_sha256: Some(sol_sha.clone()),
        public_key_b64: pub_b64.clone(),
        signature_b64: String::new(),
    };
    let mut sig_bytes = kp.sign(&manifest.canonical_signing_bytes()).as_ref().to_vec();
    if mode == SnapshotMode::TamperedSig {
        sig_bytes[0] ^= 0xFF;
    }

    let mut payload_items = items.to_vec();
    if mode == SnapshotMode::TamperedPayload && !payload_items.is_empty() {
        payload_items[0].name = "TAMPERED_SOLUTION_NAME".into();
    }

    json!({
        "ok": true,
        "schema": "wpmmcc.official.catalog.v2",
        "catalog_version": manifest.catalog_version,
        "sequence": manifest.sequence,
        "issued_at": manifest.issued_at,
        "oss_sha256": oss_sha,
        "skills_sha256": sk_sha,
        "industry_solutions_sha256": sol_sha,
        "public_key_b64": pub_b64,
        "signature_b64": B64.encode(&sig_bytes),
        "oss_items": oss_items,
        "skill_items": skill_items,
        "industry_solutions": serde_json::to_value(&payload_items).unwrap(),
    })
}

#[tokio::test]
async fn p2b_catalog_industry_solutions_signed_snapshot_and_tamper_fail_closed() {
    let tmp = TempDirGuard::new("solutions-sig");
    let home1 = tmp.0.join("home1");
    fs::create_dir_all(&home1).unwrap();
    let (bus1, profile1, _pw1) = setup_unlocked_bus(&home1, "p2b-sol1").await;

    let rng = SystemRandom::new();
    let valid_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref().to_vec();
    let valid_kp = Ed25519KeyPair::from_pkcs8(&valid_pkcs8).unwrap();
    let valid_pub_b64 = B64.encode(valid_kp.public_key().as_ref());
    let rogue_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref().to_vec();

    let sample_items = vec![
        IndustrySolutionItem {
            solution_id: "sol_ecommerce".into(),
            slug: "ecommerce-retail".into(),
            industry_key: "ecommerce-retail".into(),
            name: "E-Commerce Suite".into(),
            summary: "Headless shop + ERP + analytics".into(),
            oss_project_ids: vec!["medusa".into(), "n8n".into(), "metabase".into()],
            skill_ids: vec!["order-sync".into(), "catalog-seo".into()],
            sample_workflow_json: None,
            status: "active".into(),
            version: "1.0.0".into(),
            updated_by: "official".into(),
            updated_at: "2026-12-19T00:00:00Z".into(),
        },
        IndustrySolutionItem {
            solution_id: "sol_manufacturing".into(),
            slug: "manufacturing-mes".into(),
            industry_key: "manufacturing-mes".into(),
            name: "Manufacturing MES Suite".into(),
            summary: "MES + IoT telemetry + BI".into(),
            oss_project_ids: vec!["erpnext".into(), "n8n".into(), "grafana".into()],
            skill_ids: vec!["shift-handoff".into(), "qa-alert".into()],
            sample_workflow_json: None,
            status: "active".into(),
            version: "1.0.0".into(),
            updated_by: "official".into(),
            updated_at: "2026-12-19T00:00:00Z".into(),
        },
    ];

    let mode_slot = Arc::new(StdMutex::new(SnapshotMode::Valid));
    let state = MockCloudCatalogState {
        mode: mode_slot.clone(),
        valid_kp_pkcs8: valid_pkcs8,
        rogue_kp_pkcs8: rogue_pkcs8,
        items: sample_items,
    };

    let app = Router::new()
        .route(
            "/v1/meta/catalog/snapshot",
            get(|State(st): State<MockCloudCatalogState>| async move {
                let mode = *st.mode.lock().unwrap();
                let kp_bytes = if mode == SnapshotMode::WrongSignerKey {
                    &st.rogue_kp_pkcs8
                } else {
                    &st.valid_kp_pkcs8
                };
                let kp = Ed25519KeyPair::from_pkcs8(kp_bytes).unwrap();
                AxumJson(build_signed_snapshot_json(&kp, &st.items, mode))
            }),
        )
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mock_cloud_url = format!("http://{addr}");
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. Valid wpmmcc-official-catalog-v2 Ed25519 snapshot verifies cleanly & pins pubkey.
    let valid_res = bus1
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::CatalogIndustrySolutionsList {
                api_base_url: Some(mock_cloud_url.clone()),
                industry_key: None,
                force_sync: Some(true),
            },
        )
        .await;
    assert!(valid_res.ok, "valid signed snapshot failed: {:?}", valid_res.error);
    let data = valid_res.data.unwrap();
    assert_eq!(data["sync_source"], "cloud_api");
    assert_eq!(data["items"].as_array().unwrap().len(), 2);

    let pin_path = profile1
        .data_dir
        .join("official-catalog-cache/pinned_issuer_pubkey.txt");
    assert_eq!(fs::read_to_string(&pin_path).unwrap().trim(), valid_pub_b64);

    // 2. Tampered Ed25519 signature MUST fail closed (`GuardrailSecretDetected`).
    *mode_slot.lock().unwrap() = SnapshotMode::TamperedSig;
    let tampered_sig = bus1
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::CatalogIndustrySolutionsList {
                api_base_url: Some(mock_cloud_url.clone()),
                industry_key: None,
                force_sync: Some(true),
            },
        )
        .await;
    assert!(!tampered_sig.ok);
    assert_eq!(
        tampered_sig.error.unwrap().code,
        ErrorCode::GuardrailSecretDetected
    );

    // 3. Tampered payload body against valid signature MUST fail closed (`GuardrailSecretDetected`).
    *mode_slot.lock().unwrap() = SnapshotMode::TamperedPayload;
    let tampered_body = bus1
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::CatalogIndustrySolutionsList {
                api_base_url: Some(mock_cloud_url.clone()),
                industry_key: None,
                force_sync: Some(true),
            },
        )
        .await;
    assert!(!tampered_body.ok);
    assert_eq!(
        tampered_body.error.unwrap().code,
        ErrorCode::GuardrailSecretDetected
    );

    // 4. Rogue key without force_sync on a pinned profile MUST fail closed (no silent TOFU rotation).
    let home2 = tmp.0.join("home2");
    fs::create_dir_all(&home2).unwrap();
    let (bus2, profile2, _pw2) = setup_unlocked_bus(&home2, "p2b-sol2").await;
    let cache2 = profile2.data_dir.join("official-catalog-cache");
    fs::create_dir_all(&cache2).unwrap();
    fs::write(cache2.join("pinned_issuer_pubkey.txt"), &valid_pub_b64).unwrap();

    *mode_slot.lock().unwrap() = SnapshotMode::WrongSignerKey;
    let unpinned_key = bus2
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::CatalogIndustrySolutionsList {
                api_base_url: Some(mock_cloud_url),
                industry_key: None,
                force_sync: Some(false),
            },
        )
        .await;
    assert!(!unpinned_key.ok);
    assert_eq!(
        unpinned_key.error.unwrap().code,
        ErrorCode::GuardrailSecretDetected
    );

    srv_task.abort();

    // 5. If real `wpmmcc-cloud-api` binary is built in target/debug, verify live signed v2 catalog sync (18+ solutions).
    if let Some(cloud_bin) = find_workspace_bin("wpmmcc-cloud-api") {
        let port = reserve_loopback_port();
        let cloud_data = tmp.0.join("cloud-api-data");
        fs::create_dir_all(&cloud_data).unwrap();
        let child = Command::new(&cloud_bin)
            .env("WPMMCC_CLOUD_LISTEN", format!("127.0.0.1:{port}"))
            .env("WPMMCC_CLOUD_DATA_DIR", &cloud_data)
            .env("WPMMCC_ADMIN_SECRET", format!("adm_{}", Uuid::new_v4().simple()))
            .env("WPMMCC_ALLOW_MOCK_CHECKOUT_FALLBACK", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn wpmmcc-cloud-api");
        let mut cg = ChildGuard::new(child);
        let cloud_url = format!("http://127.0.0.1:{port}");
        wait_http_ready(&format!("{cloud_url}/health"), Some(&mut cg), Duration::from_secs(25)).await;

        let home3 = tmp.0.join("home3");
        fs::create_dir_all(&home3).unwrap();
        let (bus3, _profile3, _pw3) = setup_unlocked_bus(&home3, "p2b-sol3").await;
        let real_res = bus3
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CatalogIndustrySolutionsList {
                    api_base_url: Some(cloud_url),
                    industry_key: None,
                    force_sync: Some(true),
                },
            )
            .await;
        assert!(real_res.ok, "real cloud-api CatalogIndustrySolutionsList failed: {:?}", real_res.error);
        let real_data = real_res.data.unwrap();
        assert_eq!(real_data["sync_source"], "cloud_api");
        assert!(
            real_data["items"].as_array().unwrap().len() >= 18,
            "expected >= 18 official industry solutions from cloud-api"
        );
    }
}
