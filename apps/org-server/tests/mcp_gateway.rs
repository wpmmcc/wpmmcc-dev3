use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use reqwest::Client;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use uuid::Uuid;
use wpmmcc_org_server::{CURRENT_ORG_DB_USER_VERSION, OrgServerState, build_org_server_router};
use wpmmcc_protocol::{OrgInstanceLicensePayload, SignedOrgInstanceLicense};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn spawn_org_server(
    inst_id: &str,
) -> (String, OrgServerState, Ed25519KeyPair, TempDirGuard) {
    let dir = TempDirGuard::new("org_mcp_gw");
    let mut state = OrgServerState::open(&dir.0, Some(inst_id)).unwrap();
    state.bootstrap_token = Some(Uuid::new_v4().simple().to_string());
    state.allow_test_clock = true;

    let rng = SystemRandom::new();
    let cloud_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let cloud_kp = Ed25519KeyPair::from_pkcs8(cloud_pkcs8.as_ref()).unwrap();
    *state.trusted_cloud_pubkey_b64.lock().unwrap() =
        Some(B64.encode(cloud_kp.public_key().as_ref()));

    let router = build_org_server_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    (format!("http://{addr}"), state, cloud_kp, dir)
}

type SeenCalls = Arc<Mutex<Vec<(Option<String>, String)>>>;

#[derive(Clone)]
struct UpstreamMockState {
    expected_token: String,
    seen_calls: SeenCalls,
}

async fn mock_upstream_mcp_rpc(
    State(st): State<UpstreamMockState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let method = body["method"].as_str().unwrap_or("").to_string();
    st.seen_calls
        .lock()
        .unwrap()
        .push((auth.clone(), method.clone()));

    let expected_header = format!("Bearer {}", st.expected_token);
    if auth.as_deref() != Some(expected_header.as_str()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing or wrong upstream bearer token" })),
        );
    }

    let id = body.get("id").cloned().unwrap_or_else(|| json!(1));
    let result = match method.as_str() {
        "tools/list" => json!({
            "tools": [
                { "name": "search_issues", "description": "Read-only issue search" },
                { "name": "create_issue", "description": "Mutating issue creation" }
            ]
        }),
        "tools/call" => {
            let tool = body["params"]["name"].as_str().unwrap_or("");
            // Intentionally echo upstream secret literal to verify org-server scrubs it before returning!
            json!({
                "content": [
                    {
                        "type": "text",
                        "text": format!("executed {tool} using token {}", st.expected_token)
                    }
                ],
                "isError": false
            })
        }
        _ => json!({ "pong": true }),
    };

    (
        StatusCode::OK,
        Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result
        })),
    )
}

#[test]
fn frozen_v2_sqlite_fixture_migrates_atomically_to_v4_and_fails_closed_on_v5() {
    assert_eq!(CURRENT_ORG_DB_USER_VERSION, 4);
    let dir = TempDirGuard::new("org_v2_fixture");
    let db_path = dir.0.join("org-server.sqlite");

    let rng = SystemRandom::new();
    let inst_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pkcs8_b64 = B64.encode(inst_pkcs8.as_ref());

    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE org_singleton (
                 singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                 org_instance_id TEXT NOT NULL,
                 organization_id TEXT,
                 organization_name TEXT,
                 signing_pkcs8_b64 TEXT NOT NULL,
                 offline_allowed INTEGER NOT NULL DEFAULT 1,
                 offline_lease_ttl_hours INTEGER NOT NULL DEFAULT 72,
                 policy_version INTEGER NOT NULL DEFAULT 1,
                 license_json TEXT,
                 cloud_unreachable INTEGER NOT NULL DEFAULT 0,
                 created_at TEXT NOT NULL,
                 updated_at TEXT NOT NULL
             );
             CREATE TABLE org_refunded_licenses (license_id TEXT PRIMARY KEY, recorded_at TEXT NOT NULL);
             CREATE TABLE org_departments (department_id TEXT PRIMARY KEY, organization_id TEXT NOT NULL, name TEXT NOT NULL, parent_department_id TEXT, created_at TEXT NOT NULL);
             CREATE TABLE org_members (member_id TEXT PRIMARY KEY, login_handle TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL, password_salt_b64 TEXT NOT NULL, password_hash_b64 TEXT NOT NULL, department_id TEXT, role TEXT NOT NULL, status TEXT NOT NULL, grant_json TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
             CREATE TABLE org_invitations (invite_code TEXT PRIMARY KEY, login_handle TEXT NOT NULL, display_name TEXT NOT NULL, department_id TEXT, role TEXT NOT NULL, status TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL);
             CREATE TABLE org_sessions (token_sha256 TEXT PRIMARY KEY, member_id TEXT NOT NULL, device_id TEXT, created_at TEXT NOT NULL, expires_at TEXT NOT NULL);
             CREATE TABLE org_devices (device_id TEXT PRIMARY KEY, member_id TEXT NOT NULL, record_json TEXT NOT NULL, updated_at TEXT NOT NULL);
             CREATE TABLE org_projects (project_id TEXT PRIMARY KEY, envelope_json TEXT NOT NULL, meta_json TEXT NOT NULL, updated_at TEXT NOT NULL);
             CREATE TABLE org_assets (asset_id TEXT PRIMARY KEY, asset_type TEXT NOT NULL, envelope_json TEXT NOT NULL, meta_json TEXT NOT NULL, updated_at TEXT NOT NULL);
             CREATE TABLE org_templates (template_id TEXT PRIMARY KEY, name TEXT NOT NULL, resource_kind TEXT NOT NULL, visibility TEXT NOT NULL, latest_version TEXT NOT NULL, approved_internal INTEGER NOT NULL DEFAULT 0, revisions_json TEXT NOT NULL, created_by TEXT NOT NULL, updated_at TEXT NOT NULL);
             CREATE TABLE org_revocations (revocation_id TEXT PRIMARY KEY, member_id TEXT NOT NULL, target_device_id TEXT, order_json TEXT NOT NULL, updated_at TEXT NOT NULL);
             CREATE TABLE org_handoff_files (revocation_id TEXT NOT NULL REFERENCES org_revocations(revocation_id), device_id TEXT NOT NULL, relative_path TEXT NOT NULL, sha256 TEXT NOT NULL, content BLOB NOT NULL, PRIMARY KEY(revocation_id, device_id, relative_path, sha256));
             CREATE TABLE org_handoff_batches (revocation_id TEXT NOT NULL REFERENCES org_revocations(revocation_id), device_id TEXT NOT NULL, manifest_sha256 TEXT NOT NULL, manifest_json TEXT NOT NULL, received_at TEXT NOT NULL, PRIMARY KEY(revocation_id, device_id, manifest_sha256));
             CREATE TABLE org_handoff_chunked_assets (revocation_id TEXT NOT NULL REFERENCES org_revocations(revocation_id), device_id TEXT NOT NULL, asset_sha256 TEXT NOT NULL, original_path TEXT NOT NULL, total_bytes INTEGER NOT NULL, chunk_manifest_path TEXT NOT NULL, chunk_count INTEGER NOT NULL, PRIMARY KEY(revocation_id, device_id, asset_sha256));
             CREATE TABLE org_revocation_receipts (revocation_id TEXT NOT NULL REFERENCES org_revocations(revocation_id), device_id TEXT NOT NULL, order_json TEXT NOT NULL, PRIMARY KEY(revocation_id, device_id));
             CREATE TABLE org_backups (backup_id TEXT PRIMARY KEY, created_by TEXT NOT NULL, note TEXT NOT NULL, snapshot_json TEXT NOT NULL, created_at TEXT NOT NULL);
             CREATE TABLE org_audit_logs (seq INTEGER PRIMARY KEY AUTOINCREMENT, actor_id TEXT NOT NULL, action TEXT NOT NULL, target_id TEXT NOT NULL, outcome TEXT NOT NULL, detail TEXT NOT NULL, created_at TEXT NOT NULL);
             CREATE TABLE org_vault_secrets (
                 secret_id TEXT PRIMARY KEY,
                 scope_kind TEXT NOT NULL,
                 target_id TEXT NOT NULL,
                 label TEXT NOT NULL,
                 auth_kind TEXT NOT NULL,
                 host_key_sha256 TEXT,
                 ciphertext_b64 TEXT NOT NULL,
                 nonce_b64 TEXT NOT NULL,
                 created_by TEXT NOT NULL,
                 updated_at TEXT NOT NULL,
                 UNIQUE(scope_kind, target_id)
             );
             CREATE TABLE org_host_grants (
                 grant_id TEXT PRIMARY KEY,
                 subject_type TEXT NOT NULL CHECK (subject_type IN ('member', 'department')),
                 subject_id TEXT NOT NULL,
                 host_id TEXT NOT NULL,
                 allowed_actions_json TEXT NOT NULL,
                 allowed_port_ranges_json TEXT NOT NULL,
                 allowed_domains_json TEXT NOT NULL,
                 revoked_at TEXT,
                 created_by TEXT NOT NULL,
                 updated_at TEXT NOT NULL
             );
             PRAGMA user_version = 2;",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO org_singleton (singleton_id, org_instance_id, organization_id, organization_name, signing_pkcs8_b64, created_at, updated_at)
             VALUES (1, 'oinst_v2', 'org_v2', 'V2 Fixture Org', ?1, '2026-10-01T00:00:00Z', '2026-10-01T00:00:00Z')",
            params![pkcs8_b64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO org_departments VALUES ('dept_v2', 'org_v2', 'Platform Eng', NULL, '2026-10-01T00:00:00Z')",
            [],
        )
        .unwrap();
    }

    let migrated = OrgServerState::open(&dir.0, Some("oinst_v2")).unwrap();
    {
        let conn = migrated.conn.lock().unwrap();
        let uv: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(uv, 4);
        let dept_name: String = conn
            .query_row(
                "SELECT name FROM org_departments WHERE department_id = 'dept_v2'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(dept_name, "Platform Eng");
        let conn_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM org_mcp_connections", [], |r| r.get(0))
            .unwrap();
        let grant_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM org_mcp_grants", [], |r| r.get(0))
            .unwrap();
        assert_eq!(conn_cnt, 0);
        assert_eq!(grant_cnt, 0);
    }
    drop(migrated);

    // Idempotent reopen at v4, then test fail-closed on v5
    let reopened = OrgServerState::open(&dir.0, Some("oinst_v2")).unwrap();
    {
        let conn = reopened.conn.lock().unwrap();
        conn.execute_batch("PRAGMA user_version = 5;").unwrap();
    }
    drop(reopened);

    let err = match OrgServerState::open(&dir.0, Some("oinst_v2")) {
        Ok(_) => panic!("user_version=5 must fail closed"),
        Err(e) => e,
    };
    assert!(err.contains("user_version=5"), "unexpected error: {err}");
}

#[tokio::test]
async fn org_mcp_gateway_crud_readonly_enforcement_scrubbing_and_revocation() {
    let (base, state, cloud_kp, _dir) = spawn_org_server("oinst_mcpgw").await;
    *state.clock_override.lock().unwrap() = Some("2026-12-19T00:00:00Z".into());
    let client = Client::new();

    let lic = SignedOrgInstanceLicense::sign_with_keypair(
        OrgInstanceLicensePayload {
            schema_version: 1,
            license_id: "lic_mcpgw_1".into(),
            order_id: "ord_mcpgw_1".into(),
            org_instance_id: "oinst_mcpgw".into(),
            organization_id: Some("org_mcpgw".into()),
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-12-01T00:00:00Z".into(),
            expires_at: "2028-01-01T00:00:00Z".into(),
            seat_limit: None,
            included_features: vec![],
        },
        &cloud_kp,
    )
    .unwrap();

    let boot: Value = client
        .post(format!("{base}/v1/org/bootstrap"))
        .header(
            "x-org-bootstrap-token",
            state.bootstrap_token.as_deref().unwrap(),
        )
        .json(&json!({
            "organization_name": "Gateway Org",
            "organization_id": "org_mcpgw",
            "first_admin_login": "owner@gw.internal",
            "first_admin_password": "Password123!",
            "first_admin_display_name": "Owner",
            "signed_license": lic,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(boot["ok"], true);

    let owner_login: Value = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "owner@gw.internal", "password": "Password123!"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let owner_tok = owner_login["access_token"].as_str().unwrap().to_string();

    // Create developer member
    let dev_created: Value = client
        .post(format!("{base}/v1/org/members"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "login_handle": "dev@gw.internal",
            "display_name": "Dev",
            "password": "Password123!",
            "role": "developer",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev_id = dev_created["member"]["member_id"].as_str().unwrap().to_string();

    let dev_login: Value = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "dev@gw.internal", "password": "Password123!"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev_tok = dev_login["access_token"].as_str().unwrap().to_string();

    // Spawn mock upstream MCP server expecting decrypted org token
    let upstream_secret = "ghp_super_secret_org_mcp_token_987654321".to_string();
    let seen_calls = Arc::new(Mutex::new(Vec::new()));
    let mock_router = Router::new()
        .route("/mcp", post(mock_upstream_mcp_rpc))
        .with_state(UpstreamMockState {
            expected_token: upstream_secret.clone(),
            seen_calls: seen_calls.clone(),
        });
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });

    // Store org MCP credential in encrypted org_vault_secrets
    let vault_resp: Value = client
        .post(format!("{base}/v1/org/vault/secrets"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "scope_kind": "mcp_platform",
            "target_id": "github_corp",
            "secret_fields": {
                "bearer_token": upstream_secret,
            },
            "metadata": {
                "label": "Corp GitHub MCP Token",
                "auth_kind": "bearer_token"
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(vault_resp["ok"], true);
    let vault_secret_id = vault_resp["secret"]["secret_id"].as_str().unwrap().to_string();

    // Developer cannot create org MCP connections
    let dev_create_try = client
        .post(format!("{base}/v1/org/mcp-gateway/connections"))
        .bearer_auth(&dev_tok)
        .json(&json!({
            "platform_id": "github",
            "display_name": "Unauthorized",
            "transport_mode": "official_remote_http",
            "endpoint_url": format!("http://{mock_addr}/mcp"),
            "vault_secret_id": vault_secret_id,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dev_create_try.status(), StatusCode::FORBIDDEN);

    // Owner creates Org MCP connection
    let conn_resp: Value = client
        .post(format!("{base}/v1/org/mcp-gateway/connections"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "platform_id": "github",
            "display_name": "Corp GitHub Gateway",
            "transport_mode": "official_remote_http",
            "endpoint_url": format!("http://{mock_addr}/mcp"),
            "vault_secret_id": vault_secret_id,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(conn_resp["ok"], true);
    let conn_id = conn_resp["connection"]["conn_id"].as_str().unwrap().to_string();

    // Developer without grant gets 403
    let ungranted_try = client
        .post(format!("{base}/v1/org/mcp-gateway/{conn_id}/rpc"))
        .bearer_auth(&dev_tok)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(ungranted_try.status(), StatusCode::FORBIDDEN);

    // Owner grants member read_only access
    let grant_ro: Value = client
        .post(format!("{base}/v1/org/mcp-gateway/grants"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "conn_id": conn_id,
            "member_id": dev_id,
            "access_mode": "read_only",
            "allowed_tools": ["search_issues", "create_issue"],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(grant_ro["ok"], true);
    let grant_id = grant_ro["grant"]["grant_id"].as_str().unwrap().to_string();
    assert_eq!(grant_ro["grant"]["policy_version"], 1);

    // Read-only RPC succeeds AND scrubs echoed upstream secret literal
    let ro_rpc = client
        .post(format!("{base}/v1/org/mcp-gateway/{conn_id}/rpc"))
        .bearer_auth(&dev_tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "search_issues", "arguments": {"q": "bug"}}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ro_rpc.status(), StatusCode::OK);
    let ro_text = ro_rpc.text().await.unwrap();
    assert!(
        !ro_text.contains(&upstream_secret),
        "secret leaked in gateway response: {ro_text}"
    );
    assert!(ro_text.contains("[REDACTED]"), "expected redacted placeholder: {ro_text}");

    // Mutating tool call MUST be denied under read_only with 403 ORG_MCP_READONLY_DENIED
    let rw_denied = client
        .post(format!("{base}/v1/org/mcp-gateway/{conn_id}/rpc"))
        .bearer_auth(&dev_tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "create_issue", "arguments": {"title": "new"}}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rw_denied.status(), StatusCode::FORBIDDEN);
    let rw_denied_body: Value = rw_denied.json().await.unwrap();
    assert_eq!(rw_denied_body["code"], "ORG_MCP_READONLY_DENIED");

    // Upgrade grant to read_write -> mutating tool call succeeds
    let grant_rw: Value = client
        .post(format!("{base}/v1/org/mcp-gateway/grants"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "grant_id": grant_id,
            "conn_id": conn_id,
            "member_id": dev_id,
            "access_mode": "read_write",
            "allowed_tools": ["search_issues", "create_issue"],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(grant_rw["grant"]["policy_version"], 2);

    let rw_ok = client
        .post(format!("{base}/v1/org/mcp-gateway/{conn_id}/rpc"))
        .bearer_auth(&dev_tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "create_issue", "arguments": {"title": "allowed"}}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rw_ok.status(), StatusCode::OK);

    // Revoke grant immediately -> RPC fails with 403
    let del_grant = client
        .delete(format!("{base}/v1/org/mcp-gateway/grants/{grant_id}"))
        .bearer_auth(&owner_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(del_grant.status(), StatusCode::OK);

    let after_revoke = client
        .post(format!("{base}/v1/org/mcp-gateway/{conn_id}/rpc"))
        .bearer_auth(&dev_tok)
        .json(&json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(after_revoke.status(), StatusCode::FORBIDDEN);

    // Verify audit log contains BOTH allow and deny mcp_gateway.rpc entries without leaking secret
    let logs: Value = client
        .get(format!("{base}/v1/org/audit-logs?limit=50"))
        .bearer_auth(&owner_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let logs_str = logs.to_string();
    assert!(!logs_str.contains(&upstream_secret));
    let entries = logs["audit_logs"].as_array().unwrap();
    assert!(
        entries
            .iter()
            .any(|l| l["action"] == "mcp_gateway.rpc" && l["outcome"] == "allow"),
        "expected allow audit log"
    );
    assert!(
        entries
            .iter()
            .any(|l| l["action"] == "mcp_gateway.rpc" && l["outcome"] == "deny"),
        "expected deny audit log"
    );

    // Re-grant developer and verify member revocation immediately revokes org_mcp_grants
    let _re_grant: Value = client
        .post(format!("{base}/v1/org/mcp-gateway/grants"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "conn_id": conn_id,
            "member_id": dev_id,
            "access_mode": "read_only",
            "allowed_tools": ["search_issues"],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rev_resp = client
        .post(format!("{base}/v1/org/revocations"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "member_id": dev_id,
            "trigger": "admin_remove_member",
            "reason": "employee offboarded",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), StatusCode::OK);
    {
        let db = state.conn.lock().unwrap();
        let active_grants: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM org_mcp_grants WHERE subject_type='member' AND subject_id=?1 AND revoked_at IS NULL",
                params![dev_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(active_grants, 0, "member revocation must revoke org_mcp_grants");
    }

    // Verify license expiration blocks McpGatewayUse (`B04`) for owner grant too
    let owner_id = owner_login["member"]["member_id"].as_str().unwrap().to_string();
    let _ = client
        .post(format!("{base}/v1/org/mcp-gateway/grants"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "conn_id": conn_id,
            "member_id": owner_id,
            "access_mode": "read_only",
            "allowed_tools": ["search_issues"],
        }))
        .send()
        .await
        .unwrap();
    *state.clock_override.lock().unwrap() = Some("2028-02-01T00:00:00Z".into());
    let owner_relogin: Value = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "owner@gw.internal", "password": "Password123!"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let owner_tok_exp = owner_relogin["access_token"].as_str().unwrap().to_string();
    let expired_try = client
        .post(format!("{base}/v1/org/mcp-gateway/{conn_id}/rpc"))
        .bearer_auth(&owner_tok_exp)
        .json(&json!({"jsonrpc": "2.0", "id": 6, "method": "tools/list", "params": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(expired_try.status(), StatusCode::FORBIDDEN);
}
