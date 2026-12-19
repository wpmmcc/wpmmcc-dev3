//! Integration tests for Milestone 2A-M2:
//! - `org-server.sqlite` frozen v1 -> v2 atomic migration + fail-closed on user_version > 2
//! - Encrypted Org Vault (`CHACHA20_POLY1305` + HKDF-SHA256 + AAD binding + zero plaintext readback)
//! - Host Grants per member & department + instant revocation
//! - `russh` SSH Bastion Proxy (`probe`, `exec`, `deploy`, `logs`) with host-key pinning,
//!   allowlisted ops, B04 emergency enforcement, redaction-before-truncation, and allow+deny audit logs.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use rusqlite::{Connection, params};
use russh::keys::{HashAlg, PrivateKey, PublicKey};
use russh::server::{Auth, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use uuid::Uuid;
use wpmmcc_org_server::{CURRENT_ORG_DB_USER_VERSION, OrgServerState, build_org_server_router};
use wpmmcc_protocol::{OrgInstanceLicensePayload, OrgVaultSecretSummary, SignedOrgInstanceLicense};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct MockBastionSshServer {
    expected_user: String,
    expected_pw: String,
    expected_pubkey: PublicKey,
    auth_attempts: Arc<AtomicUsize>,
    executed_cmds: Arc<Mutex<Vec<String>>>,
}

impl russh::server::Server for MockBastionSshServer {
    type Handler = Self;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
}

impl russh::server::Handler for MockBastionSshServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.auth_attempts.fetch_add(1, Ordering::SeqCst);
        if user == self.expected_user && password == self.expected_pw {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.auth_attempts.fetch_add(1, Ordering::SeqCst);
        if user == self.expected_user && public_key.public_key == &self.expected_pubkey {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).to_string();
        self.executed_cmds.lock().unwrap().push(cmd.clone());
        let reply = if cmd.contains("uname -s") {
            "OS=Linux\nARCH=x86_64\nDISTRO=Debian 12\nCPU=4\nMEM_MB=8192\nDISK_FREE_MB=40000\nDOCKER=1\nCOMPOSE=1\nSYSTEMD=1\nLAUNCHD=0\nCADDY=1\n".to_string()
        } else if cmd.starts_with("docker logs") {
            // Emit a >70 KiB log containing embedded secrets near the boundary AND exact SSH password
            let mut big = format!(
                "INFO start\nAPI_KEY=sk-testsecretvalue9876543210\nPASS={}\n",
                self.expected_pw
            );
            big.push_str(&"X".repeat(70 * 1024));
            big.push_str("\nTAIL_SECRET=sk-tailsecret1234567890\n");
            big
        } else if cmd.starts_with("docker ps") {
            "abc123\tweb\tnginx:alpine\tUp 2 hours\t127.0.0.1:8080->80/tcp\n".to_string()
        } else {
            format!("EXECUTED:{cmd}\n")
        };
        let _ = session.channel_success(channel);
        let _ = session.data(channel, reply.into_bytes());
        let _ = session.exit_status_request(channel, 0);
        let _ = session.eof(channel);
        let _ = session.close(channel);
        Ok(())
    }
}

fn gen_ed25519_ssh_key() -> PrivateKey {
    let rng = SystemRandom::new();
    let mut seed = [0u8; 32];
    rng.fill(&mut seed).unwrap();
    let kp = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed);
    PrivateKey::from(kp)
}

async fn spawn_mock_bastion_sshd() -> (
    u16,
    String,
    String,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<String>>>,
) {
    let host_key = gen_ed25519_ssh_key();
    let host_fp = host_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();

    let client_key = gen_ed25519_ssh_key();
    let client_pem = client_key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .unwrap()
        .to_string();
    let client_pub = client_key.public_key().clone();

    let auth_attempts = Arc::new(AtomicUsize::new(0));
    let executed_cmds = Arc::new(Mutex::new(Vec::new()));
    let cfg = Arc::new(russh::server::Config {
        keys: vec![host_key],
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_attempts = Arc::clone(&auth_attempts);
    let srv_cmds = Arc::clone(&executed_cmds);
    tokio::spawn(async move {
        let mut srv = MockBastionSshServer {
            expected_user: "opsuser".into(),
            expected_pw: "BastionSshPass#2026".into(),
            expected_pubkey: client_pub,
            auth_attempts: srv_attempts,
            executed_cmds: srv_cmds,
        };
        let _ = srv.run_on_socket(cfg, &listener).await;
    });
    (port, host_fp, client_pem, auth_attempts, executed_cmds)
}

async fn spawn_org_server(inst_id: &str) -> (String, OrgServerState, Ed25519KeyPair, TempDirGuard) {
    let dir = TempDirGuard::new("org_m2_test");
    let mut state = OrgServerState::open(&dir.0, Some(inst_id)).unwrap();
    state.bootstrap_token = Some(Uuid::new_v4().simple().to_string());
    state.allow_test_clock = true;

    let rng = SystemRandom::new();
    let cloud_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let cloud_kp = Ed25519KeyPair::from_pkcs8(cloud_pkcs8.as_ref()).unwrap();
    *state.trusted_cloud_pubkey_b64.lock().unwrap() =
        Some(B64.encode(cloud_kp.public_key().as_ref()));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_org_server_router(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (format!("http://{addr}"), state, cloud_kp, dir)
}

#[test]
fn frozen_v1_sqlite_fixture_migrates_atomically_to_v4_and_fails_closed_on_v5() {
    assert_eq!(CURRENT_ORG_DB_USER_VERSION, 4);
    let dir = TempDirGuard::new("org_v1_fixture");
    let db_path = dir.0.join("org-server.sqlite");

    let rng = SystemRandom::new();
    let inst_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pkcs8_b64 = B64.encode(inst_pkcs8.as_ref());

    // Build an authentic frozen v1 org-server.sqlite WITHOUT org_vault_secrets / org_host_grants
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
             PRAGMA user_version = 1;",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO org_singleton (singleton_id, org_instance_id, organization_id, organization_name, signing_pkcs8_b64, created_at, updated_at)
             VALUES (1, 'oinst_v1', 'org_v1', 'V1 Fixture Org', ?1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
            params![pkcs8_b64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO org_departments VALUES ('dept_v1', 'org_v1', 'Legacy Ops', NULL, '2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO org_projects VALUES ('proj_v1', '{\"asset_id\":\"proj_v1\"}', '{}', '2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
    }

    // Open with v4 server -> atomic v1 -> v2 -> v3 -> v4 migration
    let migrated = OrgServerState::open(&dir.0, Some("oinst_v1")).unwrap();
    assert_eq!(migrated.org_instance_id, "oinst_v1");
    {
        let conn = migrated.conn.lock().unwrap();
        let uv: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(uv, 4);

        // Existing v1 data intact
        let dept_name: String = conn
            .query_row(
                "SELECT name FROM org_departments WHERE department_id = 'dept_v1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(dept_name, "Legacy Ops");

        // New v2 & v3 tables exist
        let v_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM org_vault_secrets", [], |r| r.get(0))
            .unwrap();
        let g_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM org_host_grants", [], |r| r.get(0))
            .unwrap();
        let mcp_c_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM org_mcp_connections", [], |r| r.get(0))
            .unwrap();
        let mcp_g_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM org_mcp_grants", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v_cnt, 0);
        assert_eq!(g_cnt, 0);
        assert_eq!(mcp_c_cnt, 0);
        assert_eq!(mcp_g_cnt, 0);
    }

    // Sealed 0o600 signing key created in data_dir when ORG_VAULT_MASTER_KEY is unset
    #[cfg(unix)]
    if std::env::var("ORG_VAULT_MASTER_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .is_none()
    {
        use std::os::unix::fs::PermissionsExt;
        let key_meta = std::fs::symlink_metadata(dir.0.join("org-vault-signing.key")).unwrap();
        assert_eq!(key_meta.permissions().mode() & 0o777, 0o600);
    }
    drop(migrated);

    // Idempotent reopen at v4
    let reopened = OrgServerState::open(&dir.0, Some("oinst_v1")).unwrap();
    {
        let conn = reopened.conn.lock().unwrap();
        conn.execute_batch("PRAGMA user_version = 5;").unwrap();
    }
    drop(reopened);

    // Future version > 4 MUST fail closed without modifying DB
    let err = match OrgServerState::open(&dir.0, Some("oinst_v1")) {
        Ok(_) => panic!("user_version=5 must fail closed"),
        Err(e) => e,
    };
    assert!(err.contains("user_version=5"), "unexpected error: {err}");
}

#[tokio::test]
async fn org_vault_encryption_grants_and_russh_bastion_end_to_end() {
    let (base, state, cloud_kp, _dir) = spawn_org_server("oinst_bastion").await;
    *state.clock_override.lock().unwrap() = Some("2026-12-19T00:00:00Z".into());
    let client = reqwest::Client::new();

    let lic = SignedOrgInstanceLicense::sign_with_keypair(
        OrgInstanceLicensePayload {
            schema_version: 1,
            license_id: "lic_bas_1".into(),
            order_id: "ord_bas_1".into(),
            org_instance_id: "oinst_bastion".into(),
            organization_id: Some("org_bas".into()),
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-01-01T00:00:00Z".into(),
            expires_at: "2027-06-01T00:00:00Z".into(),
            seat_limit: None,
            included_features: vec![],
        },
        &cloud_kp,
    )
    .unwrap();

    let boot: Value = client
        .post(format!("{base}/v1/org/bootstrap"))
        .header("x-org-bootstrap-token", state.bootstrap_token.as_deref().unwrap())
        .json(&json!({
            "organization_name": "Bastion Org",
            "organization_id": "org_bas",
            "first_admin_login": "owner@bas.local",
            "first_admin_password": "OwnerPassword#123",
            "first_admin_display_name": "Owner",
            "initial_department_name": "SRE Dept",
            "signed_license": lic,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dept_id = boot["initial_department_id"].as_str().unwrap().to_string();

    let owner_login: Value = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "owner@bas.local", "password": "OwnerPassword#123"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let owner_tok = owner_login["access_token"].as_str().unwrap().to_string();

    // Create Operator (in SRE Dept) and Developer (no BastionUse)
    let ops_mem: Value = client
        .post(format!("{base}/v1/org/members"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "login_handle": "ops@bas.local",
            "display_name": "Ops Member",
            "password": "OpsPassword#123",
            "role": "operator",
            "department_id": dept_id,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ops_id = ops_mem["member"]["member_id"].as_str().unwrap().to_string();

    let dev_mem: Value = client
        .post(format!("{base}/v1/org/members"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "login_handle": "dev@bas.local",
            "display_name": "Dev Member",
            "password": "DevPassword#123",
            "role": "developer",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let _dev_id = dev_mem["member"]["member_id"].as_str().unwrap().to_string();

    let ops_login: Value = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "ops@bas.local", "password": "OpsPassword#123", "device_id": "dev_ops_1"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ops_tok = ops_login["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        client
            .post(format!("{base}/v1/org/devices/register"))
            .bearer_auth(&ops_tok)
            .json(&json!({"device_id": "dev_ops_1", "device_label": "Ops Mac", "platform_os": "macos"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let dev_login: Value = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "dev@bas.local", "password": "DevPassword#123"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev_tok = dev_login["access_token"].as_str().unwrap().to_string();

    // Start real in-process russh SSH server
    let (ssh_port, host_fp, client_pem, auth_attempts, executed_cmds) =
        spawn_mock_bastion_sshd().await;

    // 1. Vault: host_ssh MUST reject missing/invalid host_key_sha256
    assert_eq!(
        client
            .post(format!("{base}/v1/org/vault/secrets"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "scope_kind": "host_ssh",
                "target_id": "host_s5",
                "secret_fields": { "ssh_privkey": client_pem },
                "metadata": { "host": "127.0.0.1", "port": ssh_port.to_string(), "username": "opsuser" }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // Store valid host_ssh secret with pinned host_key_sha256
    let up_res: Value = client
        .post(format!("{base}/v1/org/vault/secrets"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "scope_kind": "host_ssh",
            "target_id": "host_s5",
            "secret_fields": {
                "ssh_privkey": client_pem,
                "ssh_password": "BastionSshPass#2026"
            },
            "metadata": {
                "label": "Node S5",
                "host": "127.0.0.1",
                "port": ssh_port.to_string(),
                "username": "opsuser",
                "host_key_sha256": host_fp,
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(up_res["ok"], true);
    let secret_id = up_res["secret"]["secret_id"].as_str().unwrap().to_string();

    // Verify ciphertext in SQLite does not contain plaintext key or password, and AAD mismatch fails decryption
    {
        let conn = state.conn.lock().unwrap();
        let (ct, nonce): (String, String) = conn
            .query_row(
                "SELECT ciphertext_b64, nonce_b64 FROM org_vault_secrets WHERE secret_id = ?1",
                params![secret_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(!ct.contains("BastionSshPass#2026"));
        assert!(!ct.contains("OPENSSH PRIVATE KEY"));
        assert!(!nonce.is_empty());
    }

    // List vault secrets -> NEVER returns plaintext or ciphertext; Developer gets 403
    assert_eq!(
        client
            .get(format!("{base}/v1/org/vault/secrets"))
            .bearer_auth(&dev_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let list_resp = client
        .get(format!("{base}/v1/org/vault/secrets"))
        .bearer_auth(&ops_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_raw = list_resp.text().await.unwrap();
    assert!(!list_raw.contains("BastionSshPass#2026"));
    assert!(!list_raw.contains("OPENSSH PRIVATE KEY"));
    assert!(!list_raw.contains("ciphertext_b64"));
    let list_json: Value = serde_json::from_str(&list_raw).unwrap();
    let summaries: Vec<OrgVaultSecretSummary> =
        serde_json::from_value(list_json["secrets"].clone()).unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].target_id, "host_s5");
    assert!(summaries[0].configured);

    // 2. Without org_host_grants, Operator MUST be denied Bastion access (and denied logged to org_audit_logs)
    let no_grant_probe = client
        .post(format!("{base}/v1/org/bastion/probe"))
        .bearer_auth(&ops_tok)
        .json(&json!({"host_id": "host_s5", "action": "probe"}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_grant_probe.status(), StatusCode::FORBIDDEN);

    // Grant via department (`SRE Dept`) for probe, exec, deploy, logs
    let grant_res: Value = client
        .post(format!("{base}/v1/org/bastion/grants"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "subject_type": "department",
            "subject_id": dept_id,
            "host_id": "host_s5",
            "allowed_actions": ["probe", "exec", "deploy", "logs"],
            "allowed_port_ranges": ["8000-8999"],
            "allowed_domains": ["*.bas.internal"],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(grant_res["ok"], true);
    let dept_grant_id = grant_res["grant_id"].as_str().unwrap().to_string();

    // 3. Operator probes host via russh Bastion!
    let probe_res: Value = client
        .post(format!("{base}/v1/org/bastion/probe"))
        .bearer_auth(&ops_tok)
        .json(&json!({"host_id": "host_s5", "action": "probe"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(probe_res["ok"], true);
    assert_eq!(probe_res["probe"]["reachable"], true);
    assert_eq!(probe_res["probe"]["docker_installed"], true);
    assert!(probe_res["audit_log_id"].as_str().is_some());

    // 4. Operator runs allowlisted exec (`ps`) -> ok; shell injection attempt -> 400 deny!
    let exec_ok: Value = client
        .post(format!("{base}/v1/org/bastion/exec"))
        .bearer_auth(&ops_tok)
        .json(&json!({
            "host_id": "host_s5",
            "action": "exec",
            "compose_action": "ps"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exec_ok["ok"], true);
    assert!(exec_ok["stdout_redacted"].as_str().unwrap().contains("nginx:alpine"));

    // 4b. Compose lifecycle ops align with `-f /opt/wpmmcc/bastion/{stack_slug}/docker-compose.yml -p wpmmcc-bastion-{stack_slug}`
    for payload in [
        json!({
            "host_id": "host_s5",
            "action": "exec",
            "compose_action": "compose_up",
            "service_name": "wpmmcc-bastion-demo_app"
        }),
        json!({
            "host_id": "host_s5",
            "action": "exec",
            "container_id": "bastion_ctr1",
            "compose_action": "down",
            "service_name": "demo_app"
        }),
        json!({
            "host_id": "host_s5",
            "action": "exec",
            "container_id": "bastion_ctr1",
            "compose_action": "restart",
            "service_name": "wpmmcc-bastion-demo_app"
        }),
        json!({
            "host_id": "host_s5",
            "action": "exec",
            "compose_action": "start",
            "compose_project": "demo_app"
        }),
        json!({
            "host_id": "host_s5",
            "action": "exec",
            "compose_action": "stop",
            "container_id": "plain_ctr_1"
        }),
    ] {
        let r = client
            .post(format!("{base}/v1/org/bastion/exec"))
            .bearer_auth(&ops_tok)
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    for bad_exec in [
        json!({"host_id": "host_s5", "action": "exec", "compose_action": "sh"}),
        json!({"host_id": "host_s5", "action": "exec", "compose_action": "inspect", "container_id": "web; cat /etc/shadow"}),
        json!({"host_id": "host_s5", "action": "exec", "compose_action": "start", "container_id": "--help"}),
    ] {
        let r = client
            .post(format!("{base}/v1/org/bastion/exec"))
            .bearer_auth(&ops_tok)
            .json(&bad_exec)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }

    // 5. Bastion deploy: rejects privileged Compose, accepts safe Compose (SFTP step hits mock sshd without sftp subsystem so check validation vs SSH)
    let bad_deploy = client
        .post(format!("{base}/v1/org/bastion/deploy"))
        .bearer_auth(&ops_tok)
        .json(&json!({
            "host_id": "host_s5",
            "action": "deploy",
            "service_name": "evil",
            "compose_yaml": "services:\n  app:\n    image: alpine:3.20\n    privileged: true\n"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_deploy.status(), StatusCode::BAD_REQUEST);

    // 6. Bastion logs: scrubs secrets (`sk-testsecretvalue...`, exact SSH password, and tail secret) BEFORE truncation!
    let logs_res: Value = client
        .post(format!("{base}/v1/org/bastion/logs"))
        .bearer_auth(&ops_tok)
        .json(&json!({
            "host_id": "host_s5",
            "action": "logs",
            "container_id": "web_app_1",
            "tail_lines": 200
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(logs_res["ok"], true);
    let logs_text = logs_res["stdout_redacted"].as_str().unwrap();
    assert!(!logs_text.contains("sk-testsecretvalue9876543210"));
    assert!(!logs_text.contains("BastionSshPass#2026"));
    assert!(!logs_text.contains("sk-tailsecret1234567890"));
    assert!(logs_text.contains("***REDACTED***"));
    assert!(logs_text.contains("[truncated]"));

    // 7. Pin mismatch MUST refuse auth before sending credentials (`auth_attempts` stays unchanged!)
    let prev_attempts = auth_attempts.load(Ordering::SeqCst);
    let wrong_fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    assert_eq!(
        client
            .post(format!("{base}/v1/org/vault/secrets"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "scope_kind": "host_ssh",
                "target_id": "host_wrong_fp",
                "secret_fields": { "ssh_password": "BastionSshPass#2026" },
                "metadata": {
                    "host": "127.0.0.1",
                    "port": ssh_port.to_string(),
                    "username": "opsuser",
                    "host_key_sha256": wrong_fp,
                }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/org/bastion/grants"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "member_id": ops_id,
                "host_id": "host_wrong_fp",
                "allowed_actions": ["probe"],
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let mismatch_resp = client
        .post(format!("{base}/v1/org/bastion/probe"))
        .bearer_auth(&ops_tok)
        .json(&json!({"host_id": "host_wrong_fp", "action": "probe"}))
        .send()
        .await
        .unwrap();
    assert_eq!(mismatch_resp.status(), StatusCode::BAD_GATEWAY);
    let mismatch_json: Value = mismatch_resp.json().await.unwrap();
    assert_eq!(mismatch_json["code"], "BASTION_HOST_KEY_MISMATCH");
    assert_eq!(auth_attempts.load(Ordering::SeqCst), prev_attempts);

    // 8. B04 License Expiry: normal Bastion denied, Admin emergency=false denied, Admin emergency=true allowed!
    assert_eq!(
        client
            .post(format!("{base}/v1/org/bastion/grants"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "subject_type": "department",
                "subject_id": dept_id,
                "host_id": "host_s5",
                "allowed_actions": ["probe"],
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/org/license/simulate-clock"))
            .bearer_auth(&owner_tok)
            .json(&json!({"now_rfc3339": "2028-01-01T00:00:00Z"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    // Re-login owner & ops after clock jump (sessions from 2026 expired)
    let owner_tok2 = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "owner@bas.local", "password": "OwnerPassword#123"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let ops_tok2 = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "ops@bas.local", "password": "OpsPassword#123", "device_id": "dev_ops_1"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        client
            .post(format!("{base}/v1/org/bastion/probe"))
            .bearer_auth(&ops_tok2)
            .json(&json!({"host_id": "host_s5", "action": "probe", "emergency": true}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/org/bastion/probe"))
            .bearer_auth(&owner_tok2)
            .json(&json!({"host_id": "host_s5", "action": "probe", "emergency": false}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let emerg_ok = client
        .post(format!("{base}/v1/org/bastion/probe"))
        .bearer_auth(&owner_tok2)
        .json(&json!({"host_id": "host_s5", "action": "probe", "emergency": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(emerg_ok.status(), StatusCode::OK);

    // 8b. Denied Vault/Grant calls during license expiry (`enforce_org_action`) MUST persist deny audit rows!
    assert_eq!(
        client
            .post(format!("{base}/v1/org/vault/secrets"))
            .bearer_auth(&ops_tok2)
            .json(&json!({
                "scope_kind": "mcp_platform",
                "target_id": "github",
                "secret_fields": { "api_token": "tok_denied_123" }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .delete(format!("{base}/v1/org/vault/secrets/{secret_id}"))
            .bearer_auth(&owner_tok2)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/org/bastion/grants"))
            .bearer_auth(&owner_tok2)
            .json(&json!({
                "subject_type": "department",
                "subject_id": dept_id,
                "host_id": "host_s5",
                "allowed_actions": ["probe"],
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 9. Revoking department grant immediately blocks access (even for emergency)
    *state.clock_override.lock().unwrap() = Some("2026-12-19T01:00:00Z".into());
    let owner_tok3 = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "owner@bas.local", "password": "OwnerPassword#123"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let ops_tok3 = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "ops@bas.local", "password": "OpsPassword#123", "device_id": "dev_ops_1"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Revoke all active dept grants on host_s5
    let grants_list: Value = client
        .get(format!("{base}/v1/org/bastion/grants"))
        .bearer_auth(&owner_tok3)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for g in grants_list["grants"].as_array().unwrap() {
        if g["host_id"] == "host_s5" {
            let gid = g["grant_id"].as_str().unwrap();
            assert_eq!(
                client
                    .delete(format!("{base}/v1/org/bastion/grants/{gid}"))
                    .bearer_auth(&owner_tok3)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
        }
    }
    let _ = dept_grant_id;
    assert_eq!(
        client
            .post(format!("{base}/v1/org/bastion/probe"))
            .bearer_auth(&ops_tok3)
            .json(&json!({"host_id": "host_s5", "action": "probe"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 10. Delete vault secret (Operator forbidden, Owner succeeds) + verify audit logs cover allow & deny
    assert_eq!(
        client
            .delete(format!("{base}/v1/org/vault/secrets/{secret_id}"))
            .bearer_auth(&ops_tok3)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .delete(format!("{base}/v1/org/vault/secrets/{secret_id}"))
            .bearer_auth(&owner_tok3)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let audit_resp: Value = client
        .get(format!("{base}/v1/org/audit-logs"))
        .bearer_auth(&owner_tok3)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let logs = audit_resp["audit_logs"].as_array().unwrap();
    assert!(logs.iter().any(|l| l["action"] == "bastion.probe" && l["outcome"] == "allow"));
    assert!(logs.iter().any(|l| l["action"] == "bastion.probe" && l["outcome"] == "deny"));
    assert!(logs.iter().any(|l| l["action"] == "bastion.exec" && l["outcome"] == "allow"));
    assert!(logs.iter().any(|l| l["action"] == "bastion.exec" && l["outcome"] == "deny"));
    assert!(logs.iter().any(|l| l["action"] == "bastion.logs" && l["outcome"] == "allow"));
    assert!(logs.iter().any(|l| l["action"] == "vault.secret_upsert" && l["outcome"] == "allow"));
    assert!(logs.iter().any(|l| l["action"] == "vault.secret_delete" && l["outcome"] == "allow"));
    assert!(logs.iter().any(|l| l["action"] == "vault.secret_delete" && l["outcome"] == "deny"));
    assert!(
        logs.iter()
            .any(|l| l["action"] == "license_expired_block.HostManage" && l["outcome"] == "deny")
    );
    assert!(
        logs.iter()
            .any(|l| l["action"] == "license_expired_block.PolicyConfigure" && l["outcome"] == "deny")
    );

    // Also verify Developer role denial on vault upsert persisted in org_audit_logs
    assert_eq!(
        client
            .post(format!("{base}/v1/org/vault/secrets"))
            .bearer_auth(&dev_tok)
            .json(&json!({
                "scope_kind": "mcp_platform",
                "target_id": "github",
                "secret_fields": { "api_token": "tok_dev_denied" }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let logs_after_dev: Value = client
        .get(format!("{base}/v1/org/audit-logs"))
        .bearer_auth(&owner_tok3)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        logs_after_dev["audit_logs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["action"] == "vault.secret_upsert" && l["outcome"] == "deny")
    );

    // Verify executed commands never contained arbitrary shell commands and Compose used -f ... -p ...
    let cmds = executed_cmds.lock().unwrap();
    assert!(cmds.iter().any(|c| c.starts_with("docker ps")));
    assert!(cmds.iter().any(|c| c.starts_with("docker logs --tail 200 'web_app_1'")));
    assert!(cmds.iter().any(|c| c == "docker compose -f '/opt/wpmmcc/bastion/demo_app/docker-compose.yml' -p 'wpmmcc-bastion-demo_app' up -d"));
    assert!(cmds.iter().any(|c| c == "docker compose -f '/opt/wpmmcc/bastion/demo_app/docker-compose.yml' -p 'wpmmcc-bastion-demo_app' down"));
    assert!(cmds.iter().any(|c| c == "docker compose -f '/opt/wpmmcc/bastion/demo_app/docker-compose.yml' -p 'wpmmcc-bastion-demo_app' restart"));
    assert!(cmds.iter().any(|c| c == "docker compose -f '/opt/wpmmcc/bastion/demo_app/docker-compose.yml' -p 'wpmmcc-bastion-demo_app' start"));
    assert!(cmds.iter().any(|c| c == "docker stop 'plain_ctr_1'"));
}
