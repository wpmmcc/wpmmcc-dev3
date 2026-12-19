//! Integration tests for Milestone 2D-M2:
//! - Frozen v3 -> v4 atomic migration & fail-closed on user_version > 4
//! - License v2 & Seat Limit enforcement (`403 ORG_SEAT_LIMIT_REACHED`)
//! - 2 GiB Streaming Org Templates (413 overflow, traversal/symlink/collision guard, Ed25519 signing, dept visibility, ReaderStream download)
//! - Org Git Governance, Vault Proxy, Branch Protection, MR Approval, One-Click MIT Gitea & Revocation
//! - CF Grants/Routes, Bastion Tunnel/Caddy Port & Domain ACL, Injection Guard & Revocation
//! - Org Backup Escrow & Ownership Retention after Member Revocation.

use std::io::Write;
use std::path::PathBuf;

use axum::http::StatusCode;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use flate2::Compression;
use flate2::write::GzEncoder;
use reqwest::Client;
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use uuid::Uuid;
use wpmmcc_org_server::{CURRENT_ORG_DB_USER_VERSION, OrgServerState, build_org_server_router};
use wpmmcc_protocol::{
    ORG_LICENSE_V2_INCLUDED_FEATURES, OrgInstanceLicensePayload, SignedOrgInstanceLicense,
};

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
    let dir = TempDirGuard::new("org_2d_m2");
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
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), state, cloud_kp, dir)
}

fn build_tar_bytes(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (path, data, is_symlink) in entries {
        let mut header = tar::Header::new_gnu();
        if *is_symlink {
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_cksum();
            builder.append_link(&mut header, *path, "/etc/passwd").unwrap();
        } else {
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            // Use raw header write for arbitrary paths like `../escape.txt`
            let mut raw = header.as_mut_bytes().to_vec();
            let path_bytes = path.as_bytes();
            let copy_len = path_bytes.len().min(100);
            raw[..100].fill(0);
            raw[..copy_len].copy_from_slice(&path_bytes[..copy_len]);
            // Recompute tar header checksum (bytes 148..156)
            raw[148..156].fill(b' ');
            let sum: u32 = raw.iter().map(|&b| u32::from(b)).sum();
            let chk = format!("{sum:06o}\0 ");
            raw[148..156].copy_from_slice(chk.as_bytes());

            let out = builder.get_mut();
            out.extend_from_slice(&raw);
            out.extend_from_slice(data);
            let rem = data.len() % 512;
            if rem != 0 {
                out.extend_from_slice(&vec![0u8; 512 - rem]);
            }
        }
    }
    builder.finish().unwrap();
    builder.into_inner().unwrap()
}

fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw).unwrap();
    enc.finish().unwrap()
}

#[test]
fn frozen_v3_sqlite_fixture_migrates_atomically_to_v4_and_fails_closed_on_v5() {
    assert_eq!(CURRENT_ORG_DB_USER_VERSION, 4);
    let dir = TempDirGuard::new("org_v3_fixture");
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
             CREATE TABLE org_vault_secrets (secret_id TEXT PRIMARY KEY, scope_kind TEXT NOT NULL, target_id TEXT NOT NULL, label TEXT NOT NULL, auth_kind TEXT NOT NULL, host_key_sha256 TEXT, ciphertext_b64 TEXT NOT NULL, nonce_b64 TEXT NOT NULL, created_by TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(scope_kind, target_id));
             CREATE TABLE org_host_grants (grant_id TEXT PRIMARY KEY, subject_type TEXT NOT NULL CHECK (subject_type IN ('member', 'department')), subject_id TEXT NOT NULL, host_id TEXT NOT NULL, allowed_actions_json TEXT NOT NULL, allowed_port_ranges_json TEXT NOT NULL, allowed_domains_json TEXT NOT NULL, revoked_at TEXT, created_by TEXT NOT NULL, updated_at TEXT NOT NULL);
             CREATE TABLE org_mcp_connections (conn_id TEXT PRIMARY KEY, platform_id TEXT NOT NULL, display_name TEXT NOT NULL, transport_mode TEXT NOT NULL, endpoint_url TEXT NOT NULL, vault_secret_id TEXT, status TEXT NOT NULL DEFAULT 'active', created_by TEXT NOT NULL, updated_at TEXT NOT NULL);
             CREATE TABLE org_mcp_grants (grant_id TEXT PRIMARY KEY, conn_id TEXT NOT NULL REFERENCES org_mcp_connections(conn_id) ON DELETE CASCADE, subject_type TEXT NOT NULL CHECK (subject_type IN ('member', 'department')), subject_id TEXT NOT NULL, access_mode TEXT NOT NULL CHECK (access_mode IN ('read_only', 'read_write')), allowed_tools_json TEXT NOT NULL, policy_version INTEGER NOT NULL DEFAULT 1, revoked_at TEXT, created_by TEXT NOT NULL, updated_at TEXT NOT NULL);
             PRAGMA user_version = 3;",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO org_singleton (singleton_id, org_instance_id, organization_id, organization_name, signing_pkcs8_b64, created_at, updated_at)
             VALUES (1, 'oinst_v3', 'org_v3', 'V3 Fixture Org', ?1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
            params![pkcs8_b64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO org_templates VALUES ('otpl_legacy', 'Legacy Approved', 'app_template', 'private', '1.0.0', 1, '[]', 'mem_1', '2026-12-01T00:00:00Z')",
            [],
        )
        .unwrap();
    }

    let migrated = OrgServerState::open(&dir.0, Some("oinst_v3")).unwrap();
    {
        let conn = migrated.conn.lock().unwrap();
        let uv: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(uv, 4);

        let (max_bytes, seat_limit, backend): (i64, Option<i64>, String) = conn
            .query_row(
                "SELECT max_template_bytes, seat_limit, storage_backend FROM org_singleton WHERE singleton_id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(max_bytes, 2_147_483_648);
        assert_eq!(seat_limit, None);
        assert_eq!(backend, "org_server");

        let legacy_review_status: String = conn
            .query_row(
                "SELECT review_status FROM org_templates WHERE template_id = 'otpl_legacy'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(legacy_review_status, "approved");

        for tbl in [
            "org_cf_grants",
            "org_cf_routes",
            "org_tunnel_routes",
            "org_backup_ledger",
            "org_git_repos",
            "org_git_grants",
            "org_git_merge_requests",
            "org_git_proxy_tokens",
        ] {
            let cnt: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {tbl}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(cnt, 0, "expected empty table {tbl}");
        }
    }
    drop(migrated);

    // Reopen at v4 and verify user_version = 5 fails closed
    let reopened = OrgServerState::open(&dir.0, Some("oinst_v3")).unwrap();
    {
        let conn = reopened.conn.lock().unwrap();
        conn.execute_batch("PRAGMA user_version = 5;").unwrap();
    }
    drop(reopened);

    let err = match OrgServerState::open(&dir.0, Some("oinst_v3")) {
        Ok(_) => panic!("user_version=5 must fail closed"),
        Err(e) => e,
    };
    assert!(err.contains("user_version=5"), "unexpected error: {err}");
}

#[tokio::test]
async fn seat_limit_streaming_templates_git_proxy_cf_tunnel_and_backup_escrow_e2e() {
    let (base, state, cloud_kp, _dir) = spawn_org_server("oinst_2d").await;
    *state.clock_override.lock().unwrap() = Some("2026-12-19T12:00:00Z".into());
    let client = Client::new();

    // 1. License v2 with seat_limit = 2 and included_features
    let lic_v2 = SignedOrgInstanceLicense::sign_with_keypair(
        OrgInstanceLicensePayload {
            schema_version: 2,
            license_id: "lic_2d_v2".into(),
            order_id: "ord_2d_v2".into(),
            org_instance_id: "oinst_2d".into(),
            organization_id: Some("org_2d".into()),
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-12-01T00:00:00Z".into(),
            expires_at: "2028-01-01T00:00:00Z".into(),
            seat_limit: Some(2),
            included_features: ORG_LICENSE_V2_INCLUDED_FEATURES
                .iter()
                .map(|s| s.to_string())
                .collect(),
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
            "organization_name": "Phase 2D Corp",
            "organization_id": "org_2d",
            "first_admin_login": "owner@2d.internal",
            "first_admin_password": "Password123!",
            "first_admin_display_name": "Owner",
            "initial_department_name": "R&D",
            "signed_license": lic_v2,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(boot["ok"], true);
    let dept_rd = boot["initial_department_id"].as_str().unwrap().to_string();

    let info: Value = client
        .get(format!("{base}/v1/org/info"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["license_model"], "node_only");
    assert!(info["seat_limit"].is_null());
    assert_eq!(info["legacy_license_seat_limit"], 2);
    assert!(info["internal_member_soft_cap"].is_null());
    assert_eq!(info["active_members_count"], 1);
    assert_eq!(info["max_template_bytes"], 2_147_483_648i64);

    let owner_login: Value = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "owner@2d.internal", "password": "Password123!"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let owner_tok = owner_login["access_token"].as_str().unwrap().to_string();

    let dept2: Value = client
        .post(format!("{base}/v1/org/departments"))
        .bearer_auth(&owner_tok)
        .json(&json!({"name": "Sales"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dept_sales = dept2["department"]["department_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. O01 Node-Only Licensing + Optional Local Owner Soft Cap:
    // Legacy v2 cert's `seat_limit=2` is read-only historical metadata and NOT enforced.
    // Org Owner can optionally configure local `internal_member_soft_cap = 2` via local policy.
    let dev1: Value = client
        .post(format!("{base}/v1/org/members"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "login_handle": "dev1@2d.internal",
            "display_name": "Dev One",
            "password": "Password123!",
            "role": "developer",
            "department_id": dept_rd,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dev1["ok"], true);
    let dev1_id = dev1["member"]["member_id"].as_str().unwrap().to_string();

    // Configure optional local Owner internal_member_soft_cap = 2
    assert_eq!(
        client
            .put(format!("{base}/v1/org/policy/member-cap"))
            .bearer_auth(&owner_tok)
            .json(&json!({"internal_member_soft_cap": 2}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let over_cap = client
        .post(format!("{base}/v1/org/members"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "login_handle": "dev2@2d.internal",
            "display_name": "Dev Two",
            "password": "Password123!",
            "role": "developer",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(over_cap.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        over_cap.json::<Value>().await.unwrap()["code"],
        "ORG_INTERNAL_MEMBER_CAP_REACHED"
    );

    // Invitation accept also honors local Owner soft cap
    let inv: Value = client
        .post(format!("{base}/v1/org/invitations"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "login_handle": "sales1@2d.internal",
            "display_name": "Sales One",
            "role": "developer",
            "department_id": dept_sales,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let inv_code = inv["invite_code"].as_str().unwrap().to_string();
    let inv_over = client
        .post(format!("{base}/v1/org/invitations/accept"))
        .json(&json!({"invite_code": inv_code, "password": "Password123!"}))
        .send()
        .await
        .unwrap();
    assert_eq!(inv_over.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        inv_over.json::<Value>().await.unwrap()["code"],
        "ORG_INTERNAL_MEMBER_CAP_REACHED"
    );

    // Disable dev1 -> accept invitation succeeds -> re-enable dev1 fails with ORG_INTERNAL_MEMBER_CAP_REACHED
    assert_eq!(
        client
            .post(format!("{base}/v1/org/members/{dev1_id}/disable"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/org/invitations/accept"))
            .json(&json!({"invite_code": inv_code, "password": "Password123!"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let reenable_over = client
        .post(format!("{base}/v1/org/members/{dev1_id}/enable"))
        .bearer_auth(&owner_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(reenable_over.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        reenable_over.json::<Value>().await.unwrap()["code"],
        "ORG_INTERNAL_MEMBER_CAP_REACHED"
    );

    // Clear local soft cap + verify legacy v2 license renewal still verifies cleanly -> re-enable dev1 succeeds!
    assert_eq!(
        client
            .put(format!("{base}/v1/org/policy/member-cap"))
            .bearer_auth(&owner_tok)
            .json(&json!({"internal_member_soft_cap": null}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let lic_v2_5 = SignedOrgInstanceLicense::sign_with_keypair(
        OrgInstanceLicensePayload {
            schema_version: 2,
            license_id: "lic_2d_v2_5".into(),
            order_id: "ord_2d_v2_5".into(),
            org_instance_id: "oinst_2d".into(),
            organization_id: Some("org_2d".into()),
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-12-10T00:00:00Z".into(),
            expires_at: "2029-01-01T00:00:00Z".into(),
            seat_limit: Some(5),
            included_features: ORG_LICENSE_V2_INCLUDED_FEATURES
                .iter()
                .map(|s| s.to_string())
                .collect(),
        },
        &cloud_kp,
    )
    .unwrap();
    assert_eq!(
        client
            .post(format!("{base}/v1/org/license/renew"))
            .bearer_auth(&owner_tok)
            .json(&json!({"signed_license": lic_v2_5}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/org/members/{dev1_id}/enable"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Grant dev1 TunnelManage + Operator/Bastion/TemplateApprove as needed; first test as Developer!
    let dev1_login: Value = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "dev1@2d.internal", "password": "Password123!"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev1_tok = dev1_login["access_token"].as_str().unwrap().to_string();

    let sales_login: Value = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "sales1@2d.internal", "password": "Password123!"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sales_tok = sales_login["access_token"].as_str().unwrap().to_string();

    // 3. 2 GiB Streaming Org Templates: policy update, 413 overflow, traversal/symlink/collision rejection, review & visibility, ReaderStream download
    let pol_res: Value = client
        .put(format!("{base}/v1/org/templates/policy"))
        .bearer_auth(&owner_tok)
        .json(&json!({"max_template_bytes": 4096, "storage_backend": "org_server"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pol_res["policy"]["max_template_bytes"], 4096);

    // Overflow > 4096 bytes -> 413 Payload Too Large
    let big_body = vec![b'A'; 5000];
    let too_large = client
        .post(format!(
            "{base}/v1/org/templates/upload?name=TooBig&resource_kind=app_template&version=1.0.0"
        ))
        .bearer_auth(&owner_tok)
        .body(big_body)
        .send()
        .await
        .unwrap();
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        too_large.json::<Value>().await.unwrap()["code"],
        "TEMPLATE_TOO_LARGE"
    );

    // Traversal `../escape.txt` -> 400
    let trav_tar = gzip_bytes(&build_tar_bytes(&[("../escape.txt", b"evil", false)]));
    let trav_resp = client
        .post(format!(
            "{base}/v1/org/templates/upload?name=Trav&resource_kind=app_template&version=1.0.0&filename=bad.tar.gz"
        ))
        .bearer_auth(&owner_tok)
        .body(trav_tar)
        .send()
        .await
        .unwrap();
    assert_eq!(trav_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        trav_resp.json::<Value>().await.unwrap()["code"],
        "TEMPLATE_PATH_TRAVERSAL"
    );

    // Symlink -> 400
    let sym_tar = build_tar_bytes(&[("link", b"", true)]);
    let sym_resp = client
        .post(format!(
            "{base}/v1/org/templates/upload?name=Sym&resource_kind=skill&version=1.0.0&filename=sym.tar"
        ))
        .bearer_auth(&owner_tok)
        .body(sym_tar)
        .send()
        .await
        .unwrap();
    assert_eq!(sym_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        sym_resp.json::<Value>().await.unwrap()["code"],
        "TEMPLATE_SYMLINK_REJECTED"
    );

    // Case collision -> 400
    let col_tar = build_tar_bytes(&[("Dir/a.txt", b"1", false), ("dir/a.txt", b"2", false)]);
    let col_resp = client
        .post(format!(
            "{base}/v1/org/templates/upload?name=Col&resource_kind=skill&version=1.0.0&filename=col.tar"
        ))
        .bearer_auth(&owner_tok)
        .body(col_tar)
        .send()
        .await
        .unwrap();
    assert_eq!(col_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        col_resp.json::<Value>().await.unwrap()["code"],
        "TEMPLATE_ARCHIVE_COLLISION"
    );

    // Valid `.tar.gz` upload -> pending_review -> Admin approves for `dept_rd` ONLY & signs with Ed25519
    let valid_tar = gzip_bytes(&build_tar_bytes(&[
        ("SKILL.md", b"# Org R&D Skill\n", false),
        ("scripts/run.sh", b"echo ok\n", false),
    ]));
    let up_ok: Value = client
        .post(format!(
            "{base}/v1/org/templates/upload?name=RD%20Starter&resource_kind=skill&version=2.0.0&filename=rd.tar.gz"
        ))
        .bearer_auth(&owner_tok)
        .body(valid_tar.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(up_ok["ok"], true);
    assert_eq!(up_ok["review_status"], "pending_review");
    let tpl_id = up_ok["template_id"].as_str().unwrap().to_string();
    let tpl_sha = up_ok["archive_sha256"].as_str().unwrap().to_string();

    // Unapproved draft is NOT visible to dev1 or sales1
    let dev_list_pre: Value = client
        .get(format!("{base}/v1/org/templates"))
        .bearer_auth(&dev1_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dev_list_pre["templates"].as_array().unwrap().len(), 0);

    // Admin approves & signs with `visibility_mode: "departments"`, `visible_department_ids: [dept_rd]`
    let rev_tpl: Value = client
        .post(format!("{base}/v1/org/templates/{tpl_id}/review"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "approved": true,
            "visibility_mode": "departments",
            "visible_department_ids": [dept_rd],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rev_tpl["approved_internal"], true);
    assert_eq!(rev_tpl["review_status"], "approved");
    let sig_b64 = rev_tpl["signature_b64"].as_str().unwrap();
    let pk_b64 = rev_tpl["signer_public_key_b64"].as_str().unwrap();
    let sign_msg = format!("wpmmcc-org-template-v1:oinst_2d:{tpl_id}:2.0.0:{tpl_sha}");
    UnparsedPublicKey::new(&ED25519, &B64.decode(pk_b64).unwrap())
        .verify(sign_msg.as_bytes(), &B64.decode(sig_b64).unwrap())
        .expect("org template Ed25519 signature must verify");

    // R&D dev1 sees & downloads the template; Sales member does NOT!
    let dev_list_post: Value = client
        .get(format!("{base}/v1/org/templates"))
        .bearer_auth(&dev1_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dev_list_post["templates"].as_array().unwrap().len(), 1);
    assert_eq!(dev_list_post["templates"][0]["source_scope"], "this_org");

    let sales_list_post: Value = client
        .get(format!("{base}/v1/org/templates"))
        .bearer_auth(&sales_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sales_list_post["templates"].as_array().unwrap().len(), 0);
    assert_eq!(
        client
            .get(format!("{base}/v1/org/templates/{tpl_id}/download"))
            .bearer_auth(&sales_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    let dl_resp = client
        .get(format!("{base}/v1/org/templates/{tpl_id}/download"))
        .bearer_auth(&dev1_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(dl_resp.status(), StatusCode::OK);
    assert_eq!(
        dl_resp.headers().get("x-content-sha256").unwrap().to_str().unwrap(),
        tpl_sha
    );
    assert_eq!(dl_resp.bytes().await.unwrap().as_ref(), valid_tar.as_slice());

    // 4. Org Git Governance, Vault Proxy, Branch Protection, MR Approval & One-Click MIT Gitea
    let git_sec: Value = client
        .post(format!("{base}/v1/org/vault/secrets"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "scope_kind": "git_platform",
            "target_id": "org_gitea_pat",
            "secret_fields": { "api_token": "glpat-org-secret-999999" },
            "metadata": { "label": "Org Gitea Bot Token" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let git_sec_id = git_sec["secret"]["secret_id"].as_str().unwrap().to_string();

    let repo_res: Value = client
        .post(format!("{base}/v1/org/git/repos"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "provider_kind": "self_hosted_gitea",
            "platform": "gitea",
            "repo_name": "core/erp",
            "remote_url": "https://git.2d.internal/core/erp.git",
            "default_branch": "main",
            "protected_branches": ["main", "master"],
            "require_merge_approval": true,
            "vault_secret_id": git_sec_id,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let repo_id = repo_res["repo"]["repo_id"].as_str().unwrap().to_string();

    // Grant read -> push denied
    let g_read: Value = client
        .post(format!("{base}/v1/org/git/grants"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "repo_id": repo_id,
            "member_id": dev1_id,
            "access_mode": "read",
            "branch_protection": true,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let git_grant_id = g_read["grant"]["grant_id"].as_str().unwrap().to_string();
    let push_ro = client
        .post(format!("{base}/v1/org/git/proxy/operate"))
        .bearer_auth(&dev1_tok)
        .json(&json!({"repo_id": repo_id, "action": "push", "branch": "feat/a"}))
        .send()
        .await
        .unwrap();
    assert_eq!(push_ro.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        push_ro.json::<Value>().await.unwrap()["code"],
        "ORG_GIT_READONLY_DENIED"
    );

    // Upgrade to write with branch_protection=true -> push to main blocked, push to feat/a allowed
    assert_eq!(
        client
            .post(format!("{base}/v1/org/git/grants"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "grant_id": git_grant_id,
                "repo_id": repo_id,
                "member_id": dev1_id,
                "access_mode": "write",
                "branch_protection": true,
                "require_merge_approval": true,
                "can_approve_merge": false,
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let push_main = client
        .post(format!("{base}/v1/org/git/proxy/operate"))
        .bearer_auth(&dev1_tok)
        .json(&json!({"repo_id": repo_id, "action": "push", "branch": "main"}))
        .send()
        .await
        .unwrap();
    assert_eq!(push_main.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        push_main.json::<Value>().await.unwrap()["code"],
        "ORG_GIT_BRANCH_PROTECTED"
    );

    let push_feat: Value = client
        .post(format!("{base}/v1/org/git/proxy/operate"))
        .bearer_auth(&dev1_tok)
        .json(&json!({"repo_id": repo_id, "action": "push", "branch": "feat/a"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(push_feat["ok"], true);
    assert_eq!(push_feat["upstream_credential_brokered"], true);
    let proxy_token = push_feat["proxy_token"].as_str().unwrap().to_string();
    assert!(!push_feat.to_string().contains("glpat-org-secret-999999"));

    // MR create -> dev1 cannot approve -> owner approves & merges
    let mr: Value = client
        .post(format!("{base}/v1/org/git/merge-requests"))
        .bearer_auth(&dev1_tok)
        .json(&json!({
            "repo_id": repo_id,
            "title": "Feat A",
            "source_branch": "feat/a",
            "target_branch": "main",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mr_id = mr["merge_request"]["mr_id"].as_str().unwrap().to_string();
    assert_eq!(
        client
            .post(format!("{base}/v1/org/git/merge-requests/{mr_id}/approve"))
            .bearer_auth(&dev1_tok)
            .json(&json!({"approve": true}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let approved_resp: Value = client
        .post(format!("{base}/v1/org/git/merge-requests/{mr_id}/approve"))
        .bearer_auth(&owner_tok)
        .json(&json!({"approve": true, "execute_merge": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // F02 honest state machine: without a real upstream PR/executor, NEVER fake "merged"
    assert_eq!(approved_resp["status"], "approved");
    assert_eq!(approved_resp["merged_verified"], false);
    assert_eq!(approved_resp["merge_request"]["status"], "approved");
    assert_eq!(approved_resp["merge_request"]["upstream_merge_verified"], false);
    assert!(approved_resp["merge_request"]["merged_at"].is_null());

    // One-click Gitea deploy rejects :latest and generates pinned MIT gitea/gitea:1.22.6 compose
    assert_eq!(
        client
            .post(format!("{base}/v1/org/git/gitea/deploy"))
            .bearer_auth(&owner_tok)
            .json(&json!({"host_id": "host_1", "image": "gitea/gitea:latest", "dry_run": true}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let gitea_ok: Value = client
        .post(format!("{base}/v1/org/git/gitea/deploy"))
        .bearer_auth(&owner_tok)
        .json(&json!({"host_id": "host_1", "dry_run": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(gitea_ok["image"], "gitea/gitea:1.22.6");
    assert_eq!(gitea_ok["license"], "MIT");

    // 5. CF Grants + Bastion Tunnel/Caddy Port & Domain ACL
    assert_eq!(
        client
            .put(format!("{base}/v1/org/members/{dev1_id}/grants"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "extra_actions": ["tunnel_manage", "backup_create"]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/org/vault/secrets"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "scope_kind": "cf_tunnel",
                "target_id": "cf_main",
                "secret_fields": { "api_token": "cf_org_secret_token_888" },
                "metadata": { "label": "Org CF Token" }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let cf_grant: Value = client
        .post(format!("{base}/v1/org/cf/grants"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "member_id": dev1_id,
            "zone_domain": "2d.internal",
            "allowed_subdomains": ["*.app.2d.internal"],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cf_grant["ok"], true);
    assert_eq!(
        client
            .post(format!("{base}/v1/org/cf/routes"))
            .bearer_auth(&dev1_tok)
            .json(&json!({"hostname": "evil.other.com", "local_target_url": "http://127.0.0.1:8080"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let cf_route_ok = client
        .post(format!("{base}/v1/org/cf/routes"))
        .bearer_auth(&dev1_tok)
        .json(&json!({"hostname": "erp.app.2d.internal", "local_target_url": "http://127.0.0.1:8080"}))
        .send()
        .await
        .unwrap();
    assert_eq!(cf_route_ok.status(), StatusCode::OK);
    assert!(!cf_route_ok.text().await.unwrap().contains("cf_org_secret_token_888"));

    // Host grant for Bastion tunnel: port 8100-8199, domain *.tun.internal
    assert_eq!(
        client
            .post(format!("{base}/v1/org/bastion/grants"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "member_id": dev1_id,
                "host_id": "host_1",
                "allowed_actions": ["tunnel"],
                "allowed_port_ranges": ["8100-8199"],
                "allowed_domains": ["*.tun.internal"],
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/org/bastion/tunnel"))
            .bearer_auth(&dev1_tok)
            .json(&json!({"host_id": "host_1", "tunnel_domain": "api.tun.internal", "remote_bind_port": 9000, "dry_run": true}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/org/bastion/tunnel"))
            .bearer_auth(&dev1_tok)
            .json(&json!({"host_id": "host_1", "tunnel_domain": "api.other.internal", "remote_bind_port": 8150, "dry_run": true}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/org/bastion/tunnel"))
            .bearer_auth(&dev1_tok)
            .json(&json!({"host_id": "host_1", "tunnel_domain": "api.tun.internal;rm -rf /", "remote_bind_port": 8150, "dry_run": true}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/org/bastion/tunnel"))
            .bearer_auth(&dev1_tok)
            .json(&json!({"host_id": "host_1", "tunnel_domain": "api.tun.internal", "remote_bind_port": 8150, "admin_listen_addr": "0.0.0.0:2019", "dry_run": true}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/org/bastion/tunnel"))
            .bearer_auth(&dev1_tok)
            .json(&json!({"host_id": "host_1", "tunnel_domain": "api.tun.internal", "remote_bind_port": 8150, "admin_listen_addr": "127.0.0.1:2019@evil.example", "dry_run": true}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let tun_ok: Value = client
        .post(format!("{base}/v1/org/bastion/tunnel"))
        .bearer_auth(&dev1_tok)
        .json(&json!({"host_id": "host_1", "tunnel_domain": "api.tun.internal", "remote_bind_port": 8150, "dry_run": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tun_ok["ok"], true);
    assert_eq!(tun_ok["route"]["caddy_admin_addr"], "127.0.0.1:2019");
    assert_eq!(
        tun_ok["route"]["caddy_route_json"]["@id"],
        "wpmmcc_route_api_tun_internal"
    );

    // 6. Backup Escrow: storage-config hides S3 secret & blocks regular member; member creates escrowed backup; survives revocation!
    assert_eq!(
        client
            .post(format!("{base}/v1/org/vault/secrets"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "scope_kind": "storage_s3",
                "target_id": "org_minio",
                "secret_fields": {
                    "secret_access_key": "minio_super_secret_key_777"
                },
                "metadata": {
                    "provider": "minio",
                    "endpoint": "https://minio.2d.internal:9000",
                    "bucket": "org-escrow",
                    "region": "us-east-1",
                    "access_key_id": "AKIAORGESCROW1"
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
            .get(format!("{base}/v1/org/backups/storage-config"))
            .bearer_auth(&dev1_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let admin_cfg = client
        .get(format!("{base}/v1/org/backups/storage-config"))
        .bearer_auth(&owner_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(admin_cfg.status(), StatusCode::OK);
    assert!(!admin_cfg.text().await.unwrap().contains("minio_super_secret_key_777"));

    let wrapped: Value = client
        .post(format!("{base}/v1/org/backups/escrow-wrap"))
        .bearer_auth(&dev1_tok)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wrapped["key_wrap_kind"], "org_escrow_wrapped");
    let dek_orig = wrapped["dek_b64"].as_str().unwrap().to_string();
    let key_id = wrapped["key_id"].as_str().unwrap().to_string();
    let wrapped_dek = wrapped["wrapped_dek_b64"].as_str().unwrap().to_string();
    let dek_nonce = wrapped["dek_nonce_b64"].as_str().unwrap().to_string();

    let presign: Value = client
        .post(format!("{base}/v1/org/backups/presign-upload"))
        .bearer_auth(&dev1_tok)
        .json(&json!({"object_key": "proj_1/snap1.wpmbak", "size_bytes": 1024}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(presign["ownership_retained"], true);
    assert!(!presign.to_string().contains("minio_super_secret_key_777"));
    let bak_id = presign["backup_id"].as_str().unwrap().to_string();

    let ledger_rec: Value = client
        .post(format!("{base}/v1/org/backups/ledger"))
        .bearer_auth(&dev1_tok)
        .json(&json!({
            "backup_id": bak_id,
            "scope": "project",
            "target_id": "proj_1",
            "target_provider": "minio",
            "endpoint": "https://minio.2d.internal:9000",
            "bucket_or_root": "org-escrow",
            "remote_object_key": "proj_1/snap1.wpmbak",
            "plaintext_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "size_bytes": 1024,
            "encrypted": true,
            "encryption_meta": { "key_id": key_id, "wrapped_dek_b64": wrapped_dek, "dek_nonce_b64": dek_nonce },
            "note": "Dev1 org backup"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ledger_rec["record"]["ownership_retained"], true);

    // 7. 5-step Member Revocation: revokes Git proxy token, Git/CF/Tunnel grants, while retaining org_backup_ledger!
    assert_eq!(
        client
            .post(format!("{base}/v1/org/revocations"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "member_id": dev1_id,
                "trigger": "admin_remove_member",
                "reason": "Offboarded"
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let tok_after = client
        .post(format!("{base}/v1/org/git/proxy/verify-token"))
        .json(&json!({"proxy_token": proxy_token}))
        .send()
        .await
        .unwrap();
    assert_eq!(tok_after.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        tok_after.json::<Value>().await.unwrap()["code"],
        "ORG_GIT_PROXY_TOKEN_REVOKED"
    );

    {
        let db = state.conn.lock().unwrap();
        for sql in [
            "SELECT COUNT(*) FROM org_cf_grants WHERE subject_id=?1 AND revoked_at IS NULL",
            "SELECT COUNT(*) FROM org_cf_routes WHERE member_id=?1 AND revoked_at IS NULL",
            "SELECT COUNT(*) FROM org_tunnel_routes WHERE member_id=?1 AND revoked_at IS NULL",
            "SELECT COUNT(*) FROM org_git_grants WHERE subject_id=?1 AND revoked_at IS NULL",
            "SELECT COUNT(*) FROM org_git_proxy_tokens WHERE member_id=?1 AND revoked_at IS NULL",
        ] {
            let cnt: i64 = db.query_row(sql, params![dev1_id], |r| r.get(0)).unwrap();
            assert_eq!(cnt, 0, "expected 0 active rows for {sql}");
        }
    }

    // Org retains backup ownership & admin can unwrap DEK for restore!
    let owner_ledger: Value = client
        .get(format!("{base}/v1/org/backups/ledger"))
        .bearer_auth(&owner_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(owner_ledger["records"].as_array().unwrap().len(), 1);
    assert_eq!(owner_ledger["records"][0]["owner_org_id"], "org_2d");
    assert_eq!(owner_ledger["records"][0]["ownership_retained"], true);

    let unwrapped: Value = client
        .post(format!("{base}/v1/org/backups/escrow-unwrap"))
        .bearer_auth(&owner_tok)
        .json(&json!({"key_id": key_id, "wrapped_dek_b64": wrapped_dek, "dek_nonce_b64": dek_nonce}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unwrapped["dek_b64"], dek_orig);

    // 8. Cloud-API Seat-Addon re-signed license (same license_id, same order_id, same expires_at, newer issued_at, higher seat_limit)
    let stale_addon_lic = SignedOrgInstanceLicense::sign_with_keypair(
        OrgInstanceLicensePayload {
            schema_version: 2,
            license_id: "lic_2d_v2_5".into(),
            order_id: "ord_2d_v2_5".into(),
            org_instance_id: "oinst_2d".into(),
            organization_id: Some("org_2d".into()),
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-12-10T00:00:00Z".into(),
            expires_at: "2029-01-01T00:00:00Z".into(),
            seat_limit: Some(10),
            included_features: ORG_LICENSE_V2_INCLUDED_FEATURES
                .iter()
                .map(|s| s.to_string())
                .collect(),
        },
        &cloud_kp,
    )
    .unwrap();
    let stale_renew = client
        .post(format!("{base}/v1/org/license/renew"))
        .bearer_auth(&owner_tok)
        .json(&json!({ "signed_license": stale_addon_lic }))
        .send()
        .await
        .unwrap();
    assert_eq!(stale_renew.status(), StatusCode::CONFLICT);
    assert_eq!(
        stale_renew.json::<Value>().await.unwrap()["code"],
        "STALE_LICENSE"
    );

    let seat_addon_lic = SignedOrgInstanceLicense::sign_with_keypair(
        OrgInstanceLicensePayload {
            schema_version: 2,
            license_id: "lic_2d_v2_5".into(),
            order_id: "ord_2d_v2_5".into(),
            org_instance_id: "oinst_2d".into(),
            organization_id: Some("org_2d".into()),
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-12-15T00:00:00Z".into(),
            expires_at: "2029-01-01T00:00:00Z".into(),
            seat_limit: Some(10),
            included_features: ORG_LICENSE_V2_INCLUDED_FEATURES
                .iter()
                .map(|s| s.to_string())
                .collect(),
        },
        &cloud_kp,
    )
    .unwrap();
    let addon_renew = client
        .post(format!("{base}/v1/org/license/renew"))
        .bearer_auth(&owner_tok)
        .json(&json!({ "signed_license": seat_addon_lic }))
        .send()
        .await
        .unwrap();
    assert_eq!(addon_renew.status(), StatusCode::OK);

    let info_after_addon: Value = client
        .get(format!("{base}/v1/org/info"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info_after_addon["license_model"], "node_only");
    assert!(info_after_addon["seat_limit"].is_null());
    assert_eq!(info_after_addon["legacy_license_seat_limit"], 10);

    assert_eq!(
        client
            .post(format!("{base}/v1/org/members"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "login_handle": "dev3@2d.internal",
                "display_name": "Dev Three",
                "password": "Password123!",
                "role": "developer",
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
}
