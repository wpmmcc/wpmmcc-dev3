//! Phase 3 Batch 4 Track 4A-CloudReleaseAndTelemetry Integration Tests:
//! - `V14` (`D01`): 3-role software publishing separation (`release_builder` / `release_verifier` /
//!   `release_publisher`), billing/template admin denial (`403`), author self-verify denial (`403`),
//!   0-byte / bad-magic / missing-signature / tampered candidate rejection, verified immutability
//!   (`409 ARTIFACT_IMMUTABLE`), and storage-tamper invalidation (`409 VERIFICATION_INVALIDATED`).
//! - `V15` (`D02` + `O05`): Concurrent CAS channel promotion (`200` winner + `409 REVISION_CONFLICT` loser),
//!   single source of truth across `/v1/releases/manifest.json`, `/v1/releases/desktop/{target}/{arch}/{ver}`,
//!   and `/v1/fade/releases/catalog` (`indexed_count` / `downloadable_count` / `revoked_count`),
//!   revocation (`410`), higher-`revision_seq` safe rollback pointer (never forcing client downgrade),
//!   and expired metadata (`503`, never conflated with `204`).
//! - `V17` (`D04`): Controlled artifact delivery (`302` `Cache-Control: no-store` -> `/files/...`),
//!   RFC 9110 `HEAD` / `304` / `416` / `If-Range` mismatch -> `200` / single-range `206` / multi-range `400`,
//!   prefetch & bot exclusion, byte-range interval merge (`0-59` + dup `0-59` + `50-99` -> `delivery_completed_estimated == 1`),
//!   partial-only session stays `0`, duplicate `event_id` replay idempotency, and S3/MinIO-compatible delivery.
//! - `V18` (`D04`): Privacy-first opt-in personal telemetry (`400 PRIVACY_FIELD_FORBIDDEN` for
//!   `user_id`/`account_id`/`org_id`/`device_id`/`fingerprint`/`ip`/`project_id`/`hostname`/`path`,
//!   `event_id` deduplication, `upgraded` never counting as `installed`/`first_launch`, and org telemetry rejected).

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::{
    Router,
    body::Bytes,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, HeaderValue, StatusCode as AxumStatus, header},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use reqwest::{StatusCode, redirect::Policy};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use uuid::Uuid;

use wpmmcc_cloud_api::{
    CloudState, build_router,
    db::CloudDb,
    storage::{S3Config, TemplateObjectStore, sha256_hex},
};

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-phase3-batch4-{label}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TestServer {
    dir: TempTestDir,
    state: CloudState,
    base: String,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

const TEST_ADMIN_SECRET: &str = "test-admin-secret-batch4";

async fn spawn_server(label: &str) -> TestServer {
    let dir = TempTestDir::new(label);
    let db = CloudDb::open_in_memory().expect("open sqlite in-memory");
    let state = CloudState::new(
        db,
        dir.0.join("storage"),
        "test-billing-secret-batch4".to_string(),
        "test-internal-secret-batch4".to_string(),
        "test-cdn-secret-batch4".to_string(),
        TEST_ADMIN_SECRET.to_string(),
    )
    .expect("build cloud state")
    .with_rate_limit_per_min(10_000);
    spawn_with_state(dir, state).await
}

async fn spawn_with_state(dir: TempTestDir, state: CloudState) -> TestServer {
    let router = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    TestServer {
        dir,
        state,
        base: format!("http://{addr}"),
        handle,
    }
}

fn http_client_no_redirect() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .build()
        .expect("reqwest client")
}

async fn create_and_login_admin(
    client: &reqwest::Client,
    base: &str,
    email: &str,
    password: &str,
    role: &str,
) -> (String, String) {
    let created = client
        .post(format!("{base}/v1/admin/admin-users"))
        .header("X-Admin-Secret", TEST_ADMIN_SECRET)
        .json(&json!({
            "email": email,
            "password": password,
            "role": role,
        }))
        .send()
        .await
        .expect("create admin");
    assert_eq!(
        created.status(),
        StatusCode::OK,
        "create admin {email} ({role}): {}",
        created.text().await.unwrap_or_default()
    );

    let login = client
        .post(format!("{base}/v1/admin/auth/login"))
        .json(&json!({
            "email": email,
            "password": password,
        }))
        .send()
        .await
        .expect("login admin");
    assert_eq!(login.status(), StatusCode::OK, "login admin {email}");
    let body: Value = login.json().await.expect("login json");
    assert_eq!(body["role"], role);
    let token = body["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();
    let admin_id = body["admin_id"].as_str().expect("admin_id").to_string();

    // Verify `/v1/admin/auth/me` preserves the exact role for all release/governance roles
    let me = client
        .get(format!("{base}/v1/admin/auth/me"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("auth me");
    assert_eq!(me.status(), StatusCode::OK);
    let me_json: Value = me.json().await.expect("me json");
    assert_eq!(me_json["role"], role);

    (admin_id, token)
}

fn make_pe_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut b = vec![seed; len.max(16)];
    b[0] = b'M';
    b[1] = b'Z';
    b
}

fn make_dmg_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut b = vec![seed; len.max(16)];
    b[0..4].copy_from_slice(b"xar!");
    b
}

fn make_deb_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut b = vec![seed; len.max(16)];
    b[0..8].copy_from_slice(b"!<arch>\n");
    b
}

fn make_gzip_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut b = vec![seed; len.max(16)];
    b[0] = 0x1F;
    b[1] = 0x8B;
    b
}

async fn create_release(
    client: &reqwest::Client,
    base: &str,
    builder_tok: &str,
    component: &str,
    version: &str,
    build_number: &str,
) -> String {
    let resp = client
        .post(format!("{base}/v1/admin/releases"))
        .bearer_auth(builder_tok)
        .json(&json!({
            "component": component,
            "version": version,
            "build_number": build_number,
            "git_commit": format!("commit_{version}_{build_number}"),
            "release_notes": format!("Release notes for {component} {version}"),
            "support_until": "2028-12-31T00:00:00Z",
            "compatibility": {
                "min_protocol": "1.0",
                "min_counterpart": "0.1.0",
                "rollback_to_version": "0.1.0"
            },
            "approval_ref": format!("APR-{version}")
        }))
        .send()
        .await
        .expect("create release");
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.expect("release json");
    body["release"]["release_id"]
        .as_str()
        .expect("release_id")
        .to_string()
}

#[allow(clippy::too_many_arguments)]
async fn upload_artifact(
    client: &reqwest::Client,
    base: &str,
    builder_tok: &str,
    release_id: &str,
    purpose: &str,
    target_key: &str,
    package_kind: &str,
    filename: &str,
    bytes: &[u8],
    signature: &str,
    signing_key_id: &str,
) -> Value {
    let resp = client
        .post(format!("{base}/v1/admin/releases/{release_id}/artifacts"))
        .bearer_auth(builder_tok)
        .json(&json!({
            "purpose": purpose,
            "target_key": target_key,
            "package_kind": package_kind,
            "filename": filename,
            "content_base64": B64.encode(bytes),
            "signature": signature,
            "signing_key_id": signing_key_id,
        }))
        .send()
        .await
        .expect("upload artifact");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "upload artifact failed: {}",
        resp.text().await.unwrap_or_default()
    );
    resp.json().await.expect("artifact json")
}

#[tokio::test]
async fn v14_d01_role_separation_magic_verification_immutability_and_tamper_invalidation() {
    let srv = spawn_server("v14").await;
    let client = http_client_no_redirect();

    let (_, builder_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "builder@releases.example",
        "BuilderPass#2026",
        "release_builder",
    )
    .await;
    let (_, verifier_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "verifier@releases.example",
        "VerifierPass#2026",
        "release_verifier",
    )
    .await;
    let (_, publisher_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "publisher@releases.example",
        "PublisherPass#2026",
        "release_publisher",
    )
    .await;
    let (_, billing_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "billing@releases.example",
        "BillingPass#2026",
        "billing_admin",
    )
    .await;
    let (_, tpl_rev_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "tplrev@releases.example",
        "TplRevPass#2026",
        "template_reviewer",
    )
    .await;

    // 1. Billing admin & template reviewer are strictly denied (403) on ALL release admin routes
    for denied_tok in [&billing_tok, &tpl_rev_tok] {
        let r1 = client
            .post(format!("{}/v1/admin/releases", srv.base))
            .bearer_auth(denied_tok)
            .json(&json!({
                "component": "desktop_client",
                "version": "9.9.9",
                "build_number": "b1",
                "git_commit": "deadbeef"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::FORBIDDEN);

        let r2 = client
            .get(format!("{}/v1/admin/releases", srv.base))
            .bearer_auth(denied_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::FORBIDDEN);

        let r3 = client
            .get(format!("{}/v1/admin/releases/stats", srv.base))
            .bearer_auth(denied_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::FORBIDDEN);
    }

    // Verifier & publisher cannot create releases (403)
    for denied_tok in [&verifier_tok, &publisher_tok] {
        let r = client
            .post(format!("{}/v1/admin/releases", srv.base))
            .bearer_auth(denied_tok)
            .json(&json!({
                "component": "desktop_client",
                "version": "1.0.0",
                "build_number": "b1",
                "git_commit": "abc123"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
    }

    // 2. Builder creates release v1.0.0; duplicate (component, version) rejected with 409 ARTIFACT_IMMUTABLE
    let rel_id = create_release(
        &client,
        &srv.base,
        &builder_tok,
        "desktop_client",
        "1.0.0",
        "b10",
    )
    .await;
    let dup_rel = client
        .post(format!("{}/v1/admin/releases", srv.base))
        .bearer_auth(&builder_tok)
        .json(&json!({
            "component": "desktop_client",
            "version": "1.0.0",
            "build_number": "b11",
            "git_commit": "different_commit"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup_rel.status(), StatusCode::CONFLICT);
    let dup_body: Value = dup_rel.json().await.unwrap();
    assert_eq!(dup_body["code"], "ARTIFACT_IMMUTABLE");

    // 3. Unknown target rejected cleanly with 400 UNKNOWN_TARGET
    let bad_target = client
        .post(format!("{}/v1/admin/releases/{rel_id}/artifacts", srv.base))
        .bearer_auth(&builder_tok)
        .json(&json!({
            "purpose": "installer",
            "target_key": "freebsd-riscv64",
            "package_kind": "tar_gz",
            "filename": "bad.tar.gz",
            "content_base64": B64.encode(make_gzip_bytes(64, 1)),
            "signature": "sig_valid_length_0123456789abcdef",
            "signing_key_id": "rel-key-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_target.status(), StatusCode::BAD_REQUEST);
    let bad_target_json: Value = bad_target.json().await.unwrap();
    assert_eq!(bad_target_json["code"], "UNKNOWN_TARGET");

    // 4. Mix valid artifacts with 0-byte, bad-magic, missing-signature, and tampered candidates
    let zero_art = upload_artifact(
        &client,
        &srv.base,
        &builder_tok,
        &rel_id,
        "installer",
        "win-arm64",
        "nsis_exe",
        "wpmmcc_1.0.0_win-arm64.exe",
        b"",
        "sig_valid_length_0123456789abcdef",
        "rel-key-1",
    )
    .await;
    let zero_id = zero_art["artifact"]["artifact_id"].as_str().unwrap().to_string();

    let bad_magic_art = upload_artifact(
        &client,
        &srv.base,
        &builder_tok,
        &rel_id,
        "installer",
        "darwin-x64",
        "dmg",
        "wpmmcc_1.0.0_darwin-x64.dmg",
        b"xxxxxxxxxxxx_definitely_not_a_real_dmg_file",
        "sig_valid_length_0123456789abcdef",
        "rel-key-1",
    )
    .await;
    let bad_magic_id = bad_magic_art["artifact"]["artifact_id"]
        .as_str()
        .unwrap()
        .to_string();

    let missing_sig_art = upload_artifact(
        &client,
        &srv.base,
        &builder_tok,
        &rel_id,
        "installer",
        "linux-x64",
        "deb",
        "wpmmcc_1.0.0_linux-x64.deb",
        &make_deb_bytes(100, 0x22),
        "",
        "rel-key-1",
    )
    .await;
    let missing_sig_id = missing_sig_art["artifact"]["artifact_id"]
        .as_str()
        .unwrap()
        .to_string();

    let valid_win_bytes = make_pe_bytes(100, 0x41);
    let valid_win_art = upload_artifact(
        &client,
        &srv.base,
        &builder_tok,
        &rel_id,
        "installer",
        "win-x64",
        "nsis_exe",
        "wpmmcc_1.0.0_win-x64.exe",
        &valid_win_bytes,
        "sig_valid_win_x64_0123456789abcdef",
        "rel-key-1",
    )
    .await;
    let valid_win_id = valid_win_art["artifact"]["artifact_id"]
        .as_str()
        .unwrap()
        .to_string();

    let tamper_mac_bytes = make_dmg_bytes(100, 0x55);
    let tamper_mac_art = upload_artifact(
        &client,
        &srv.base,
        &builder_tok,
        &rel_id,
        "installer",
        "darwin-arm64",
        "dmg",
        "wpmmcc_1.0.0_darwin-arm64.dmg",
        &tamper_mac_bytes,
        "sig_valid_mac_arm64_0123456789abcdef",
        "rel-key-1",
    )
    .await;
    let tamper_mac_id = tamper_mac_art["artifact"]["artifact_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 5. Role & Self-Verify checks
    // Builder cannot verify (403)
    let builder_self = client
        .post(format!(
            "{}/v1/admin/releases/artifacts/{valid_win_id}/verify",
            srv.base
        ))
        .bearer_auth(&builder_tok)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(builder_self.status(), StatusCode::FORBIDDEN);

    // Super admin creating a release cannot self-verify their own artifact (`403 SELF_VERIFY_FORBIDDEN`)
    let sa_rel_resp = client
        .post(format!("{}/v1/admin/releases", srv.base))
        .header("X-Admin-Secret", TEST_ADMIN_SECRET)
        .json(&json!({
            "component": "desktop_client",
            "version": "0.9.9",
            "build_number": "b0",
            "git_commit": "selfcheck"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sa_rel_resp.status(), StatusCode::OK);
    let sa_rel_id = sa_rel_resp.json::<Value>().await.unwrap()["release"]["release_id"]
        .as_str()
        .unwrap()
        .to_string();
    let sa_art_resp = client
        .post(format!("{}/v1/admin/releases/{sa_rel_id}/artifacts", srv.base))
        .header("X-Admin-Secret", TEST_ADMIN_SECRET)
        .json(&json!({
            "purpose": "installer",
            "target_key": "win-x64",
            "package_kind": "nsis_exe",
            "filename": "self_0.9.9.exe",
            "content_base64": B64.encode(make_pe_bytes(64, 0x33)),
            "signature": "sig_self_check_0123456789abcdef",
            "signing_key_id": "rel-key-1"
        }))
        .send()
        .await
        .unwrap();
    let sa_art_id = sa_art_resp.json::<Value>().await.unwrap()["artifact"]["artifact_id"]
        .as_str()
        .unwrap()
        .to_string();
    let sa_self_verify = client
        .post(format!(
            "{}/v1/admin/releases/artifacts/{sa_art_id}/verify",
            srv.base
        ))
        .header("X-Admin-Secret", TEST_ADMIN_SECRET)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(sa_self_verify.status(), StatusCode::FORBIDDEN);
    let sa_self_body: Value = sa_self_verify.json().await.unwrap();
    assert_eq!(sa_self_body["code"], "SELF_VERIFY_FORBIDDEN");

    // 6. Independent verifier rejects 0-byte, bad-magic, and missing-signature candidates
    for bad_id in [&zero_id, &bad_magic_id, &missing_sig_id] {
        let v = client
            .post(format!(
                "{}/v1/admin/releases/artifacts/{bad_id}/verify",
                srv.base
            ))
            .bearer_auth(&verifier_tok)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            v.status(),
            StatusCode::BAD_REQUEST,
            "bad artifact {bad_id} must fail verification"
        );
    }

    // Independent verifier approves valid win-x64 and darwin-arm64
    let v_win = client
        .post(format!(
            "{}/v1/admin/releases/artifacts/{valid_win_id}/verify",
            srv.base
        ))
        .bearer_auth(&verifier_tok)
        .json(&json!({ "verification_report": { "smoke_install": "passed" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(v_win.status(), StatusCode::OK);
    let v_win_json: Value = v_win.json().await.unwrap();
    assert_eq!(v_win_json["artifact"]["status"], "verified");
    assert!(
        v_win_json["artifact"]["object_key"]
            .as_str()
            .unwrap()
            .starts_with("artifacts/desktop_client/1.0.0/b10/windows/x64/installer/")
    );

    let v_mac = client
        .post(format!(
            "{}/v1/admin/releases/artifacts/{tamper_mac_id}/verify",
            srv.base
        ))
        .bearer_auth(&verifier_tok)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(v_mac.status(), StatusCode::OK);
    let mac_official_key = v_mac.json::<Value>().await.unwrap()["artifact"]["object_key"]
        .as_str()
        .unwrap()
        .to_string();

    // 7. Replacing verified win-x64 artifact is strictly forbidden (`409 ARTIFACT_IMMUTABLE`)
    let replace_attempt = client
        .post(format!("{}/v1/admin/releases/{rel_id}/artifacts", srv.base))
        .bearer_auth(&builder_tok)
        .json(&json!({
            "purpose": "installer",
            "target_key": "win-x64",
            "package_kind": "nsis_exe",
            "filename": "wpmmcc_1.0.0_win-x64.exe",
            "content_base64": B64.encode(make_pe_bytes(100, 0x99)),
            "signature": "sig_replaced_0123456789abcdef",
            "signing_key_id": "rel-key-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replace_attempt.status(), StatusCode::CONFLICT);
    assert_eq!(
        replace_attempt.json::<Value>().await.unwrap()["code"],
        "ARTIFACT_IMMUTABLE"
    );

    // 8. Unverified candidates CANNOT be promoted (`409`)
    let promote_zero = client
        .post(format!("{}/v1/admin/releases/channels/promote", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&json!({
            "component": "desktop_client",
            "channel": "stable",
            "target_key": "win-arm64",
            "release_id": rel_id,
            "artifact_id": zero_id,
            "expected_previous_revision_seq": 0
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(promote_zero.status(), StatusCode::CONFLICT);

    // 9. Tampering with verified darwin-arm64 bytes on disk invalidates approval (`409 VERIFICATION_INVALIDATED`)!
    let mac_disk_path = srv.dir.0.join("storage").join(&mac_official_key);
    assert!(mac_disk_path.is_file());
    fs::write(&mac_disk_path, make_dmg_bytes(100, 0xEE)).expect("tamper verified artifact on disk");

    let promote_tampered = client
        .post(format!("{}/v1/admin/releases/channels/promote", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&json!({
            "component": "desktop_client",
            "channel": "stable",
            "target_key": "darwin-arm64",
            "release_id": rel_id,
            "artifact_id": tamper_mac_id,
            "expected_previous_revision_seq": 0
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(promote_tampered.status(), StatusCode::CONFLICT);
    assert_eq!(
        promote_tampered.json::<Value>().await.unwrap()["code"],
        "VERIFICATION_INVALIDATED"
    );

    // Verify tamper caused DB status to revert to candidate (verified_by cleared)
    let admin_list: Value = client
        .get(format!("{}/v1/admin/releases", srv.base))
        .bearer_auth(&publisher_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mac_row = admin_list["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["artifact_id"] == tamper_mac_id)
        .expect("darwin-arm64 row");
    assert_eq!(mac_row["status"], "candidate");
    assert!(mac_row["verified_by"].is_null());

    // 10. Valid verified win-x64 promotes cleanly; ONLY win-x64 appears available in public manifest!
    let promote_ok = client
        .post(format!("{}/v1/admin/releases/channels/promote", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&json!({
            "component": "desktop_client",
            "channel": "stable",
            "target_key": "win-x64",
            "release_id": rel_id,
            "artifact_id": valid_win_id,
            "expected_previous_revision_seq": 0
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(promote_ok.status(), StatusCode::OK);

    let manifest: Value = client
        .get(format!("{}/v1/releases/manifest.json", srv.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(manifest["available_count"], 1);
    let arts = manifest["artifacts"].as_array().unwrap();
    assert_eq!(arts.len(), 6);
    for row in arts {
        if row["id"] == "win-x64" {
            assert_eq!(row["available"], true);
            assert_eq!(row["status"], "published");
            assert_eq!(row["sha256"], sha256_hex(&valid_win_bytes));
        } else {
            assert_eq!(row["available"], false);
            assert_eq!(row["status"], "unpublished");
        }
    }
}

#[tokio::test]
async fn v15_d02_o05_concurrent_cas_single_source_of_truth_and_revoke_rollback() {
    let srv = spawn_server("v15").await;
    let client = http_client_no_redirect();

    let (_, builder_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "b15@releases.example",
        "BuilderPass#2026",
        "release_builder",
    )
    .await;
    let (_, verifier_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "v15@releases.example",
        "VerifierPass#2026",
        "release_verifier",
    )
    .await;
    let (_, publisher_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "p15@releases.example",
        "PublisherPass#2026",
        "release_publisher",
    )
    .await;

    // Helper to create + upload + verify desktop installer + updater pair
    let publish_desktop_pair = |ver: &'static str, build: &'static str, seed: u8| {
        let client = client.clone();
        let base = srv.base.clone();
        let builder_tok = builder_tok.clone();
        let verifier_tok = verifier_tok.clone();
        async move {
            let rel_id =
                create_release(&client, &base, &builder_tok, "desktop_client", ver, build).await;
            let inst_bytes = make_pe_bytes(100, seed);
            let upd_bytes = make_gzip_bytes(80, seed.wrapping_add(10));
            let inst_sha = sha256_hex(&inst_bytes);
            let upd_sha = sha256_hex(&upd_bytes);

            let inst = upload_artifact(
                &client,
                &base,
                &builder_tok,
                &rel_id,
                "installer",
                "win-x64",
                "nsis_exe",
                &format!("wpmmcc_{ver}_win-x64.exe"),
                &inst_bytes,
                &format!("sig_inst_{ver}_0123456789abcdef"),
                "rel-key-v15",
            )
            .await;
            let inst_id = inst["artifact"]["artifact_id"].as_str().unwrap().to_string();

            let upd = upload_artifact(
                &client,
                &base,
                &builder_tok,
                &rel_id,
                "updater",
                "win-x64",
                "tauri_updater",
                &format!("wpmmcc_{ver}_win-x64.nsis.zip"),
                &upd_bytes,
                &format!("sig_upd_{ver}_0123456789abcdef"),
                "rel-key-v15",
            )
            .await;
            let upd_id = upd["artifact"]["artifact_id"].as_str().unwrap().to_string();

            for aid in [&inst_id, &upd_id] {
                let vr = client
                    .post(format!("{base}/v1/admin/releases/artifacts/{aid}/verify"))
                    .bearer_auth(&verifier_tok)
                    .json(&json!({}))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(vr.status(), StatusCode::OK);
            }
            (rel_id, inst_id, upd_id, inst_sha, upd_sha)
        }
    };

    let (rel_100, inst_100, upd_100, inst_100_sha, upd_100_sha) =
        publish_desktop_pair("1.0.0", "b1", 0x11).await;
    let (rel_110, inst_110, upd_110, inst_110_sha, upd_110_sha) =
        publish_desktop_pair("1.1.0", "b2", 0x22).await;
    let (rel_111, inst_111, upd_111, inst_111_sha, upd_111_sha) =
        publish_desktop_pair("1.1.1", "b3", 0x33).await;

    // Also publish org_server v1.0.0 offline_bundle for linux-x64 (O05 unified catalog)
    let org_rel_id = create_release(
        &client,
        &srv.base,
        &builder_tok,
        "org_server",
        "1.0.0",
        "b1",
    )
    .await;
    let org_bytes = make_gzip_bytes(128, 0x77);
    let org_art = upload_artifact(
        &client,
        &srv.base,
        &builder_tok,
        &org_rel_id,
        "offline_bundle",
        "linux-x64",
        "offline_bundle",
        "wpmmcc-org-server_1.0.0_linux-x64.tar.gz",
        &org_bytes,
        "sig_org_1.0.0_0123456789abcdef",
        "rel-key-v15",
    )
    .await;
    let org_art_id = org_art["artifact"]["artifact_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        client
            .post(format!(
                "{}/v1/admin/releases/artifacts/{org_art_id}/verify",
                srv.base
            ))
            .bearer_auth(&verifier_tok)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Promote v1.0.0 (desktop win-x64 + org_server linux-x64)
    let p1 = client
        .post(format!("{}/v1/admin/releases/channels/promote", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&json!({
            "component": "desktop_client",
            "channel": "stable",
            "target_key": "win-x64",
            "release_id": rel_100,
            "artifact_id": inst_100,
            "updater_artifact_id": upd_100,
            "expected_previous_revision_seq": 0
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(p1.status(), StatusCode::OK);
    assert_eq!(p1.json::<Value>().await.unwrap()["revision"]["revision_seq"], 1);

    let p_org = client
        .post(format!("{}/v1/admin/releases/channels/promote", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&json!({
            "component": "org_server",
            "channel": "stable",
            "target_key": "linux-x64",
            "release_id": org_rel_id,
            "artifact_id": org_art_id,
            "expected_previous_revision_seq": 0
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(p_org.status(), StatusCode::OK);

    // Single source of truth check at v1.0.0 across all 3 consumers
    let manifest1: Value = client
        .get(format!("{}/v1/releases/manifest.json", srv.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let win_m1 = manifest1["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "win-x64")
        .unwrap();
    assert_eq!(win_m1["version"], "1.0.0");
    assert_eq!(win_m1["revision_seq"], 1);
    assert_eq!(win_m1["sha256"], inst_100_sha);

    let upd_resp_090 = client
        .get(format!("{}/v1/releases/desktop/windows/x86_64/0.9.0", srv.base))
        .send()
        .await
        .unwrap();
    assert_eq!(upd_resp_090.status(), StatusCode::OK);
    let upd_json_090: Value = upd_resp_090.json().await.unwrap();
    assert_eq!(upd_json_090["version"], "1.0.0");
    assert_eq!(upd_json_090["revision_seq"], 1);
    assert_eq!(upd_json_090["sha256"], upd_100_sha);
    assert_ne!(upd_json_090["sha256"], inst_100_sha);
    assert!(upd_json_090["url"].as_str().unwrap().contains(&upd_100));

    // Up-to-date returns 204 No Content
    let upd_resp_100 = client
        .get(format!("{}/v1/releases/desktop/windows/x86_64/1.0.0", srv.base))
        .send()
        .await
        .unwrap();
    assert_eq!(upd_resp_100.status(), StatusCode::NO_CONTENT);

    // Unknown Tauri target returns 400 UNKNOWN_TARGET
    let bad_tauri = client
        .get(format!("{}/v1/releases/desktop/windows/i686/0.9.0", srv.base))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_tauri.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_tauri.json::<Value>().await.unwrap()["code"],
        "UNKNOWN_TARGET"
    );

    // O05 FADE Release Catalog reads real live statuses (no hardcoded 0.2.0-fade!)
    let fade_cat1: Value = client
        .get(format!("{}/v1/fade/releases/catalog", srv.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fade_cat1["ok"], true);
    assert_eq!(fade_cat1["downloadable_count"], 2);
    assert_eq!(fade_cat1["indexed_count"], 10);
    assert_eq!(fade_cat1["revoked_count"], 0);
    assert_eq!(fade_cat1["releases"].as_array().unwrap().len(), 12);
    for item in fade_cat1["releases"].as_array().unwrap() {
        assert_ne!(item["version"], "0.2.0-fade");
    }

    // Concurrent CAS channel switch: v1.1.0 vs v1.1.1 both expecting previous_revision_seq == 1
    let fut_a = client
        .post(format!("{}/v1/admin/releases/channels/promote", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&json!({
            "component": "desktop_client",
            "channel": "stable",
            "target_key": "win-x64",
            "release_id": rel_110,
            "artifact_id": inst_110,
            "updater_artifact_id": upd_110,
            "expected_previous_revision_seq": 1
        }))
        .send();
    let fut_b = client
        .post(format!("{}/v1/admin/releases/channels/promote", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&json!({
            "component": "desktop_client",
            "channel": "stable",
            "target_key": "win-x64",
            "release_id": rel_111,
            "artifact_id": inst_111,
            "updater_artifact_id": upd_111,
            "expected_previous_revision_seq": 1
        }))
        .send();
    let (res_a, res_b) = tokio::join!(fut_a, fut_b);
    let resp_a = res_a.unwrap();
    let resp_b = res_b.unwrap();
    let st_a = resp_a.status();
    let st_b = resp_b.status();
    let body_a: Value = resp_a.json().await.unwrap();
    let body_b: Value = resp_b.json().await.unwrap();

    // EXACTLY ONE succeeds (200), loser receives 409 REVISION_CONFLICT!
    let (win_ver, win_inst_id, win_inst_sha, win_upd_sha) = if st_a == StatusCode::OK {
        assert_eq!(st_b, StatusCode::CONFLICT);
        assert_eq!(body_b["code"], "REVISION_CONFLICT");
        assert_eq!(body_a["revision"]["revision_seq"], 2);
        ("1.1.0", inst_110.clone(), inst_110_sha.clone(), upd_110_sha.clone())
    } else {
        assert_eq!(st_b, StatusCode::OK);
        assert_eq!(st_a, StatusCode::CONFLICT);
        assert_eq!(body_a["code"], "REVISION_CONFLICT");
        assert_eq!(body_b["revision"]["revision_seq"], 2);
        ("1.1.1", inst_111.clone(), inst_111_sha.clone(), upd_111_sha.clone())
    };

    // All 3 consumers reflect the exact same winning active revision (seq 2)
    let manifest2: Value = client
        .get(format!("{}/v1/releases/manifest.json", srv.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let win_m2 = manifest2["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "win-x64")
        .unwrap();
    assert_eq!(win_m2["version"], win_ver);
    assert_eq!(win_m2["revision_seq"], 2);
    assert_eq!(win_m2["sha256"], win_inst_sha);

    let upd_resp_after_cas: Value = client
        .get(format!("{}/v1/releases/desktop/windows/x86_64/1.0.0", srv.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(upd_resp_after_cas["version"], win_ver);
    assert_eq!(upd_resp_after_cas["revision_seq"], 2);
    assert_eq!(upd_resp_after_cas["sha256"], win_upd_sha);

    let fade_cat2: Value = client
        .get(format!(
            "{}/v1/fade/releases/catalog?component=desktop_client&platform_os=windows&arch=x64",
            srv.base
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fade_cat2["downloadable_count"], 1);
    assert_eq!(fade_cat2["releases"][0]["version"], win_ver);
    assert_eq!(fade_cat2["releases"][0]["revision_seq"], 2);
    assert_eq!(fade_cat2["releases"][0]["status"], "downloadable");

    // Revoke active seq=2 WITHOUT fallback first -> immediate 410 across download + updater + catalog!
    let revoke_stop = client
        .post(format!("{}/v1/admin/releases/channels/revoke", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&json!({
            "component": "desktop_client",
            "channel": "stable",
            "target_key": "win-x64",
            "revision_seq": 2,
            "revoke_reason": "Regression detected in canary",
            "revoke_artifact": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_stop.status(), StatusCode::OK);

    let dl_revoked = client
        .get(format!("{}/v1/releases/download/{win_inst_id}", srv.base))
        .send()
        .await
        .unwrap();
    assert_eq!(dl_revoked.status(), StatusCode::GONE);

    let upd_revoked = client
        .get(format!("{}/v1/releases/desktop/windows/x86_64/1.0.0", srv.base))
        .send()
        .await
        .unwrap();
    assert_eq!(
        upd_revoked.status(),
        StatusCode::GONE,
        "revoked channel MUST return 410, NEVER 204!"
    );

    let fade_revoked: Value = client
        .get(format!("{}/v1/fade/releases/catalog", srv.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fade_revoked["revoked_count"], 1);
    assert_eq!(fade_revoked["downloadable_count"], 1);
    assert_eq!(fade_revoked["indexed_count"], 10);

    // Roll channel pointer forward with strictly higher revision_seq (seq=3) pointing back to safe v1.0.0!
    let revoke_rollback = client
        .post(format!("{}/v1/admin/releases/channels/revoke", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&json!({
            "component": "desktop_client",
            "channel": "stable",
            "target_key": "win-x64",
            "revision_seq": 2,
            "revoke_reason": "Roll channel pointer forward to safe 1.0.0",
            "revoke_artifact": true,
            "fallback_revision_seq": 1
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_rollback.status(), StatusCode::OK);
    let rb_json: Value = revoke_rollback.json().await.unwrap();
    assert_eq!(rb_json["replacement_revision"]["revision_seq"], 3);
    assert_eq!(rb_json["replacement_revision"]["artifact_id"], inst_100);

    // Revoked artifact remains permanently 410
    assert_eq!(
        client
            .get(format!("{}/v1/releases/download/{win_inst_id}", srv.base))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::GONE
    );

    // Client on 0.9.0 receives safe 1.0.0 at revision_seq=3
    let upd_090_safe = client
        .get(format!("{}/v1/releases/desktop/windows/x86_64/0.9.0", srv.base))
        .send()
        .await
        .unwrap();
    assert_eq!(upd_090_safe.status(), StatusCode::OK);
    let upd_090_body: Value = upd_090_safe.json().await.unwrap();
    assert_eq!(upd_090_body["version"], "1.0.0");
    assert_eq!(upd_090_body["revision_seq"], 3);

    // Client already on higher version (1.1.0 / 1.1.1) receives 204 (NEVER forced to downgrade!)
    let upd_higher = client
        .get(format!(
            "{}/v1/releases/desktop/windows/x86_64/{win_ver}",
            srv.base
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(upd_higher.status(), StatusCode::NO_CONTENT);

    // Expired manifest returns 503 SERVICE_UNAVAILABLE (NEVER conflated with 204!)
    {
        let conn = srv.state.db.conn.lock().unwrap();
        conn.execute(
            "UPDATE software_channel_revisions
             SET expires_at = '2020-01-01T00:00:00Z'
             WHERE component = 'desktop_client' AND target_key = 'win-x64' AND revision_seq = 3",
            [],
        )
        .unwrap();
    }
    let upd_expired = client
        .get(format!("{}/v1/releases/desktop/windows/x86_64/0.9.0", srv.base))
        .send()
        .await
        .unwrap();
    assert_eq!(upd_expired.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn v17_d04_controlled_delivery_rfc9110_and_byte_range_interval_merge() {
    let srv = spawn_server("v17").await;
    let client = http_client_no_redirect();

    let (_, builder_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "b17@releases.example",
        "BuilderPass#2026",
        "release_builder",
    )
    .await;
    let (_, verifier_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "v17@releases.example",
        "VerifierPass#2026",
        "release_verifier",
    )
    .await;
    let (_, publisher_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "p17@releases.example",
        "PublisherPass#2026",
        "release_publisher",
    )
    .await;

    let rel_id = create_release(
        &client,
        &srv.base,
        &builder_tok,
        "desktop_client",
        "2.0.0",
        "b20",
    )
    .await;

    // Exact 100-byte artifact (`MZ` + 98 bytes of unique positional bytes)
    let mut payload = vec![0u8; 100];
    payload[0] = b'M';
    payload[1] = b'Z';
    for (i, byte) in payload.iter_mut().enumerate().skip(2) {
        *byte = (i as u8).wrapping_mul(3).wrapping_add(7);
    }
    let payload_sha = sha256_hex(&payload);
    let expected_etag = format!("\"{payload_sha}\"");

    let art = upload_artifact(
        &client,
        &srv.base,
        &builder_tok,
        &rel_id,
        "installer",
        "win-x64",
        "nsis_exe",
        "wpmmcc_2.0.0_win-x64.exe",
        &payload,
        "sig_v17_0123456789abcdef",
        "rel-key-v17",
    )
    .await;
    let art_id = art["artifact"]["artifact_id"].as_str().unwrap().to_string();

    assert_eq!(
        client
            .post(format!(
                "{}/v1/admin/releases/artifacts/{art_id}/verify",
                srv.base
            ))
            .bearer_auth(&verifier_tok)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{}/v1/admin/releases/channels/promote", srv.base))
            .bearer_auth(&publisher_tok)
            .json(&json!({
                "component": "desktop_client",
                "channel": "stable",
                "target_key": "win-x64",
                "release_id": rel_id,
                "artifact_id": art_id,
                "expected_previous_revision_seq": 0
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Path traversal / arbitrary filename rejected cleanly (400 / 404)
    let traversal = client
        .get(format!("{}/v1/releases/files/{art_id}/..%2Fsecret.txt", srv.base))
        .send()
        .await
        .unwrap();
    assert!(matches!(
        traversal.status(),
        StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND
    ));
    let wrong_name = client
        .get(format!("{}/v1/releases/files/{art_id}/other.exe", srv.base))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_name.status(), StatusCode::NOT_FOUND);

    // 1. Controlled download entrypoint: 302 + Cache-Control: no-store + random sid, increments ONLY download_requests!
    let dl_resp = client
        .get(format!("{}/v1/releases/download/{art_id}", srv.base))
        .send()
        .await
        .unwrap();
    assert_eq!(dl_resp.status(), StatusCode::FOUND);
    assert_eq!(
        dl_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap(),
        "no-store"
    );
    let redirect_loc = dl_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(redirect_loc.starts_with(&format!(
        "/v1/releases/files/{art_id}/wpmmcc_2.0.0_win-x64.exe?sid=dl_"
    )));
    let file_url_with_sid = format!("{}{redirect_loc}", srv.base);
    let file_url_base = format!(
        "{}/v1/releases/files/{art_id}/wpmmcc_2.0.0_win-x64.exe",
        srv.base
    );

    // Stats immediately after redirect: download_requests == 1, delivery_started == 0, delivery_completed_estimated == 0
    let stats_0: Value = client
        .get(format!(
            "{}/v1/admin/releases/stats?artifact_id={art_id}&source=portal",
            srv.base
        ))
        .bearer_auth(&publisher_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats_0["totals"]["download_requests"], 1);
    assert_eq!(stats_0["totals"]["delivery_started"], 0);
    assert_eq!(stats_0["totals"]["delivery_completed_estimated"], 0);

    // 2. Excluded requests: HEAD, 304, Purpose: prefetch, Sec-Purpose: prefetch, Bot UA, 416, multi-range 400
    let head_resp = client.head(&file_url_with_sid).send().await.unwrap();
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert_eq!(
        head_resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap(),
        "100"
    );
    assert_eq!(
        head_resp.headers().get(header::ETAG).unwrap().to_str().unwrap(),
        expected_etag
    );
    assert_eq!(
        head_resp
            .headers()
            .get(header::ACCEPT_RANGES)
            .unwrap()
            .to_str()
            .unwrap(),
        "bytes"
    );
    assert_eq!(
        head_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap(),
        "public, max-age=31536000, immutable"
    );

    let r304 = client
        .get(&file_url_with_sid)
        .header(header::IF_NONE_MATCH, &expected_etag)
        .send()
        .await
        .unwrap();
    assert_eq!(r304.status(), StatusCode::NOT_MODIFIED);

    let prefetch1 = client
        .get(&file_url_with_sid)
        .header("Purpose", "prefetch")
        .send()
        .await
        .unwrap();
    assert_eq!(prefetch1.status(), StatusCode::OK);

    let prefetch2 = client
        .get(&file_url_with_sid)
        .header("Sec-Purpose", "prefetch")
        .send()
        .await
        .unwrap();
    assert_eq!(prefetch2.status(), StatusCode::OK);

    let bot_req = client
        .get(&file_url_with_sid)
        .header(header::USER_AGENT, "Googlebot/2.1 (+http://www.google.com/bot.html)")
        .send()
        .await
        .unwrap();
    assert_eq!(bot_req.status(), StatusCode::OK);

    // 416 Range Not Satisfiable
    let r416 = client
        .get(&file_url_with_sid)
        .header(header::RANGE, "bytes=150-200")
        .send()
        .await
        .unwrap();
    assert_eq!(r416.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        r416.headers()
            .get(header::CONTENT_RANGE)
            .unwrap()
            .to_str()
            .unwrap(),
        "bytes */100"
    );

    // Multi-range cleanly rejected with 400
    let multi = client
        .get(&file_url_with_sid)
        .header(header::RANGE, "bytes=0-10, 20-30")
        .send()
        .await
        .unwrap();
    assert_eq!(multi.status(), StatusCode::BAD_REQUEST);

    // None of HEAD / 304 / prefetch / bot / 416 / 400 counted as started or completed!
    let stats_excluded: Value = client
        .get(format!(
            "{}/v1/admin/releases/stats?artifact_id={art_id}&source=portal",
            srv.base
        ))
        .bearer_auth(&publisher_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats_excluded["totals"]["delivery_started"], 0);
    assert_eq!(stats_excluded["totals"]["delivery_completed_estimated"], 0);

    // 3. If-Range mismatch -> fallback to full 200 OK (tested on source=mirror to stay separated)
    let if_range_mismatch = client
        .get(format!("{file_url_base}?source=mirror"))
        .header(header::RANGE, "bytes=0-59")
        .header(header::IF_RANGE, "\"stale-different-etag\"")
        .send()
        .await
        .unwrap();
    assert_eq!(if_range_mismatch.status(), StatusCode::OK);
    assert!(if_range_mismatch.headers().get(header::CONTENT_RANGE).is_none());
    let full_bytes = if_range_mismatch.bytes().await.unwrap();
    assert_eq!(full_bytes.as_ref(), payload.as_slice());

    // 4. V17 interval merge over HTTP on source=portal:
    //    `0-59` (with matching strong If-Range) -> duplicate `0-59` -> `50-99` -> EXACTLY 1 completion!
    let part1 = client
        .get(&file_url_with_sid)
        .header(header::RANGE, "bytes=0-59")
        .header(header::IF_RANGE, &expected_etag)
        .send()
        .await
        .unwrap();
    assert_eq!(part1.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        part1
            .headers()
            .get(header::CONTENT_RANGE)
            .unwrap()
            .to_str()
            .unwrap(),
        "bytes 0-59/100"
    );
    assert_eq!(part1.bytes().await.unwrap().as_ref(), &payload[0..=59]);

    let part1_dup = client
        .get(&file_url_with_sid)
        .header(header::RANGE, "bytes=0-59")
        .send()
        .await
        .unwrap();
    assert_eq!(part1_dup.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(part1_dup.bytes().await.unwrap().as_ref(), &payload[0..=59]);

    // After only 0-59 (+ dup 0-59): started == 1, completed_estimated == 0!
    let stats_mid: Value = client
        .get(format!(
            "{}/v1/admin/releases/stats?artifact_id={art_id}&source=portal",
            srv.base
        ))
        .bearer_auth(&publisher_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats_mid["totals"]["delivery_started"], 1);
    assert_eq!(stats_mid["totals"]["delivery_completed_estimated"], 0);

    // Overlapping tail 50-99 -> [0,59] U [50,99] = [0,99] (100/100) -> completed_estimated == 1!
    let part2 = client
        .get(&file_url_with_sid)
        .header(header::RANGE, "bytes=50-99")
        .send()
        .await
        .unwrap();
    assert_eq!(part2.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        part2
            .headers()
            .get(header::CONTENT_RANGE)
            .unwrap()
            .to_str()
            .unwrap(),
        "bytes 50-99/100"
    );
    assert_eq!(part2.bytes().await.unwrap().as_ref(), &payload[50..=99]);

    // Extra retry after completion on the same session must NOT increment completed_estimated again!
    let part_extra = client
        .get(&file_url_with_sid)
        .header(header::RANGE, "bytes=0-99")
        .send()
        .await
        .unwrap();
    assert_eq!(part_extra.status(), StatusCode::PARTIAL_CONTENT);

    // Separate partial-only session (`0-59` ONLY) must NEVER increment delivery_completed_estimated!
    let partial_only = client
        .get(format!("{file_url_base}?sid=dl_partial_only&source=portal"))
        .header(header::RANGE, "bytes=0-59")
        .send()
        .await
        .unwrap();
    assert_eq!(partial_only.status(), StatusCode::PARTIAL_CONTENT);

    let stats_portal: Value = client
        .get(format!(
            "{}/v1/admin/releases/stats?artifact_id={art_id}&source=portal",
            srv.base
        ))
        .bearer_auth(&publisher_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats_portal["totals"]["delivery_started"], 2);
    assert_eq!(stats_portal["totals"]["delivery_completed_estimated"], 1);

    // 5. Edge/Worker telemetry ingestion API (`POST /v1/releases/telemetry/delivery-events`):
    //    `0-59`, dup `0-59`, `50-99`, and duplicate `event_id` replay!
    let ev1: Value = client
        .post(format!("{}/v1/releases/telemetry/delivery-events", srv.base))
        .json(&json!({
            "event_id": "edge_evt_1",
            "session_id": "edge_sess_1",
            "artifact_id": art_id,
            "entity_etag": expected_etag,
            "source": "updater",
            "status_code": 206,
            "range_start": 0,
            "range_end": 59,
            "total_bytes": 100
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ev1["started_now"], true);
    assert_eq!(ev1["completed_now"], false);
    assert_eq!(ev1["covered_bytes"], 60);

    let ev2: Value = client
        .post(format!("{}/v1/releases/telemetry/delivery-events", srv.base))
        .json(&json!({
            "event_id": "edge_evt_2",
            "session_id": "edge_sess_1",
            "artifact_id": art_id,
            "entity_etag": expected_etag,
            "source": "updater",
            "status_code": 206,
            "range_start": 0,
            "range_end": 59,
            "total_bytes": 100
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ev2["started_now"], false);
    assert_eq!(ev2["completed_now"], false);
    assert_eq!(ev2["covered_bytes"], 60);

    let ev3: Value = client
        .post(format!("{}/v1/releases/telemetry/delivery-events", srv.base))
        .json(&json!({
            "event_id": "edge_evt_3",
            "session_id": "edge_sess_1",
            "artifact_id": art_id,
            "entity_etag": expected_etag,
            "source": "updater",
            "status_code": 206,
            "range_start": 50,
            "range_end": 99,
            "total_bytes": 100
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ev3["completed_now"], true);
    assert_eq!(ev3["covered_bytes"], 100);
    assert_eq!(ev3["merged_ranges"], json!([[0, 99]]));

    // Duplicate event_id replay -> idempotent_duplicate: true, completed_now: false!
    let ev3_replay: Value = client
        .post(format!("{}/v1/releases/telemetry/delivery-events", srv.base))
        .json(&json!({
            "event_id": "edge_evt_3",
            "session_id": "edge_sess_1",
            "artifact_id": art_id,
            "entity_etag": expected_etag,
            "source": "updater",
            "status_code": 206,
            "range_start": 50,
            "range_end": 99,
            "total_bytes": 100
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ev3_replay["idempotent_duplicate"], true);
    assert_eq!(ev3_replay["completed_now"], false);

    // Partial-only edge session stays 0 completions
    let ev_partial: Value = client
        .post(format!("{}/v1/releases/telemetry/delivery-events", srv.base))
        .json(&json!({
            "event_id": "edge_evt_partial_only",
            "session_id": "edge_sess_partial",
            "artifact_id": art_id,
            "entity_etag": expected_etag,
            "source": "updater",
            "status_code": 206,
            "range_start": 0,
            "range_end": 59,
            "total_bytes": 100
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ev_partial["completed_now"], false);

    let stats_updater: Value = client
        .get(format!(
            "{}/v1/admin/releases/stats?artifact_id={art_id}&source=updater",
            srv.base
        ))
        .bearer_auth(&publisher_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats_updater["totals"]["delivery_started"], 2);
    assert_eq!(stats_updater["totals"]["delivery_completed_estimated"], 1);
}

#[tokio::test]
async fn v17_s3_minio_compatible_object_store_delivery_with_206_range() {
    // Minimal loopback S3/MinIO-compatible mock server supporting PUT / HEAD / GET + Range
    type StoreMap = Arc<Mutex<HashMap<String, Vec<u8>>>>;
    let objects: StoreMap = Arc::new(Mutex::new(HashMap::new()));

    async fn s3_put(
        State(map): State<StoreMap>,
        AxumPath((bucket, key)): AxumPath<(String, String)>,
        body: Bytes,
    ) -> impl IntoResponse {
        map.lock()
            .unwrap()
            .insert(format!("{bucket}/{key}"), body.to_vec());
        AxumStatus::OK
    }

    async fn s3_head(
        State(map): State<StoreMap>,
        AxumPath((bucket, key)): AxumPath<(String, String)>,
    ) -> Response {
        let guard = map.lock().unwrap();
        let Some(bytes) = guard.get(&format!("{bucket}/{key}")) else {
            return AxumStatus::NOT_FOUND.into_response();
        };
        let mut resp = AxumStatus::OK.into_response();
        resp.headers_mut().insert(
            header::CONTENT_LENGTH,
            HeaderValue::from_str(&bytes.len().to_string()).unwrap(),
        );
        resp
    }

    async fn s3_get(
        State(map): State<StoreMap>,
        headers: HeaderMap,
        AxumPath((bucket, key)): AxumPath<(String, String)>,
    ) -> Response {
        let guard = map.lock().unwrap();
        let Some(bytes) = guard.get(&format!("{bucket}/{key}")) else {
            return AxumStatus::NOT_FOUND.into_response();
        };
        if let Some(rng) = headers.get(header::RANGE).and_then(|v| v.to_str().ok())
            && let Some(spec) = rng.strip_prefix("bytes=")
            && let Some((s_str, e_str)) = spec.split_once('-')
            && let (Ok(s), Ok(e)) = (s_str.parse::<usize>(), e_str.parse::<usize>())
            && s <= e
            && e < bytes.len()
        {
            let slice = bytes[s..=e].to_vec();
            let mut resp = (AxumStatus::PARTIAL_CONTENT, slice).into_response();
            resp.headers_mut().insert(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes {s}-{e}/{}", bytes.len())).unwrap(),
            );
            return resp;
        }
        (AxumStatus::OK, bytes.clone()).into_response()
    }

    let s3_app = Router::new()
        .route("/{bucket}/{*key}", get(s3_get).head(s3_head).put(s3_put))
        .with_state(objects);
    let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_addr = s3_listener.local_addr().unwrap();
    let s3_handle = tokio::spawn(async move {
        let _ = axum::serve(s3_listener, s3_app).await;
    });

    let dir = TempTestDir::new("s3");
    let db = CloudDb::open_in_memory().unwrap();
    let s3_store = TemplateObjectStore::s3(S3Config {
        endpoint: format!("http://{s3_addr}"),
        bucket: "official-releases".to_string(),
        region: "auto".to_string(),
        access_key: "test-access-key".to_string(),
        secret_key: "test-secret-key".to_string(),
        public_base_url: None,
    })
    .unwrap();
    let state = CloudState::with_object_store(
        db,
        dir.0.join("storage"),
        s3_store,
        "b".into(),
        "i".into(),
        "c".into(),
        TEST_ADMIN_SECRET.into(),
    )
    .unwrap()
    .with_rate_limit_per_min(10_000);
    let srv = spawn_with_state(dir, state).await;
    let client = http_client_no_redirect();

    let (_, builder_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "bs3@releases.example",
        "BuilderPass#2026",
        "release_builder",
    )
    .await;
    let (_, verifier_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "vs3@releases.example",
        "VerifierPass#2026",
        "release_verifier",
    )
    .await;
    let (_, publisher_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "ps3@releases.example",
        "PublisherPass#2026",
        "release_publisher",
    )
    .await;

    let rel_id = create_release(
        &client,
        &srv.base,
        &builder_tok,
        "desktop_client",
        "3.0.0",
        "b30",
    )
    .await;
    let payload = make_deb_bytes(100, 0x66);
    let art = upload_artifact(
        &client,
        &srv.base,
        &builder_tok,
        &rel_id,
        "installer",
        "linux-x64",
        "deb",
        "wpmmcc_3.0.0_linux-x64.deb",
        &payload,
        "sig_s3_0123456789abcdef",
        "rel-key-s3",
    )
    .await;
    let art_id = art["artifact"]["artifact_id"].as_str().unwrap().to_string();

    assert_eq!(
        client
            .post(format!(
                "{}/v1/admin/releases/artifacts/{art_id}/verify",
                srv.base
            ))
            .bearer_auth(&verifier_tok)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{}/v1/admin/releases/channels/promote", srv.base))
            .bearer_auth(&publisher_tok)
            .json(&json!({
                "component": "desktop_client",
                "channel": "stable",
                "target_key": "linux-x64",
                "release_id": rel_id,
                "artifact_id": art_id,
                "expected_previous_revision_seq": 0
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let dl = client
        .get(format!("{}/v1/releases/download/{art_id}", srv.base))
        .send()
        .await
        .unwrap();
    assert_eq!(dl.status(), StatusCode::FOUND);
    let loc = dl.headers().get(header::LOCATION).unwrap().to_str().unwrap();

    let p1 = client
        .get(format!("{}{loc}", srv.base))
        .header(header::RANGE, "bytes=0-49")
        .send()
        .await
        .unwrap();
    assert_eq!(p1.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(p1.bytes().await.unwrap().as_ref(), &payload[0..=49]);

    let p2 = client
        .get(format!("{}{loc}", srv.base))
        .header(header::RANGE, "bytes=50-99")
        .send()
        .await
        .unwrap();
    assert_eq!(p2.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(p2.bytes().await.unwrap().as_ref(), &payload[50..=99]);

    let stats: Value = client
        .get(format!(
            "{}/v1/admin/releases/stats?artifact_id={art_id}&source=portal",
            srv.base
        ))
        .bearer_auth(&publisher_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats["totals"]["delivery_started"], 1);
    assert_eq!(stats["totals"]["delivery_completed_estimated"], 1);

    s3_handle.abort();
}

#[tokio::test]
async fn v18_d04_privacy_first_optin_personal_telemetry() {
    let srv = spawn_server("v18").await;
    let client = http_client_no_redirect();

    let (_, publisher_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "p18@releases.example",
        "PublisherPass#2026",
        "release_publisher",
    )
    .await;

    // 1. Every forbidden privacy field is strictly rejected with 400 PRIVACY_FIELD_FORBIDDEN
    for forbidden in [
        "user_id",
        "account_id",
        "org_id",
        "device_id",
        "fingerprint",
        "ip",
        "project_id",
        "hostname",
        "path",
    ] {
        let mut payload = json!({
            "event_id": format!("bad_{forbidden}"),
            "event_type": "first_launch",
            "component": "desktop_client",
            "version": "1.0.0",
            "platform": "darwin-arm64",
            "day_utc": "2026-12-19"
        });
        payload
            .as_object_mut()
            .unwrap()
            .insert(forbidden.to_string(), json!("sensitive_value"));

        let resp = client
            .post(format!("{}/v1/releases/telemetry/personal-event", srv.base))
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "forbidden field `{forbidden}` must return 400"
        );
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["code"], "PRIVACY_FIELD_FORBIDDEN");
    }

    // Organization telemetry callback is strictly forbidden (D04 / V18)
    let org_cb = client
        .post(format!("{}/v1/releases/telemetry/personal-event", srv.base))
        .json(&json!({
            "event_id": "org_ev_1",
            "event_type": "installed",
            "component": "org_server",
            "version": "1.0.0",
            "platform": "linux-x64",
            "day_utc": "2026-12-19"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(org_cb.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        org_cb.json::<Value>().await.unwrap()["code"],
        "PRIVACY_FIELD_FORBIDDEN"
    );

    // Fine-grained timestamp rejected (day granularity only!)
    let bad_day = client
        .post(format!("{}/v1/releases/telemetry/personal-event", srv.base))
        .json(&json!({
            "event_id": "bad_day_1",
            "event_type": "installed",
            "component": "desktop_client",
            "version": "1.0.0",
            "platform": "darwin-arm64",
            "day_utc": "2026-12-19T12:34:56Z"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_day.status(), StatusCode::BAD_REQUEST);

    // 2. Valid opt-in events + idempotent retry on event_id + upgraded isolation
    let post_optin = |ev_id: &'static str, ev_type: &'static str| {
        let client = client.clone();
        let base = srv.base.clone();
        async move {
            let resp = client
                .post(format!("{base}/v1/releases/telemetry/personal-event"))
                .json(&json!({
                    "event_id": ev_id,
                    "event_type": ev_type,
                    "component": "desktop_client",
                    "version": "1.2.0",
                    "platform": "darwin-arm64",
                    "day_utc": "2026-12-19"
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            resp.json::<Value>().await.unwrap()
        }
    };

    let v1 = post_optin("opt_ver_1", "verified").await;
    assert_eq!(v1["idempotent_duplicate"], false);

    let i1 = post_optin("opt_inst_1", "installed").await;
    assert_eq!(i1["idempotent_duplicate"], false);

    let f1 = post_optin("opt_first_1", "first_launch").await;
    assert_eq!(f1["idempotent_duplicate"], false);
    // Retry exact same event_id -> idempotent duplicate, must NOT double count!
    let f1_dup = post_optin("opt_first_1", "first_launch").await;
    assert_eq!(f1_dup["idempotent_duplicate"], true);

    // Two distinct upgraded events: MUST ONLY increment optin_upgraded, NEVER optin_installed or optin_first_launch!
    let u1 = post_optin("opt_upg_1", "upgraded").await;
    assert_eq!(u1["idempotent_duplicate"], false);
    let u1_dup = post_optin("opt_upg_1", "upgraded").await;
    assert_eq!(u1_dup["idempotent_duplicate"], true);
    let u2 = post_optin("opt_upg_2", "upgraded").await;
    assert_eq!(u2["idempotent_duplicate"], false);

    let stats: Value = client
        .get(format!(
            "{}/v1/admin/releases/stats?day_utc=2026-12-19&version=1.2.0&platform=darwin-arm64",
            srv.base
        ))
        .bearer_auth(&publisher_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats["telemetry_schema_version"], "1.0");
    assert_eq!(stats["totals"]["optin_verified"], 1);
    assert_eq!(stats["totals"]["optin_installed"], 1);
    assert_eq!(stats["totals"]["optin_first_launch"], 1);
    assert_eq!(stats["totals"]["optin_upgraded"], 2);
}

#[tokio::test]
async fn w02_r2_worker_upstream_routes_absolute_updater_url_and_org_artifacts_manifest() {
    let srv = spawn_server("w02-r2-worker-alignment").await;
    let client = http_client_no_redirect();

    let (_b_id, builder_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "w02-builder@wpmmcc.dev",
        "BuilderPass!2026",
        "release_builder",
    )
    .await;
    let (_v_id, verifier_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "w02-verifier@wpmmcc.dev",
        "VerifierPass!2026",
        "release_verifier",
    )
    .await;
    let (_p_id, publisher_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "w02-publisher@wpmmcc.dev",
        "PublisherPass!2026",
        "release_publisher",
    )
    .await;

    // 1. Create & verify desktop_client 1.5.0 (installer + updater for darwin-arm64) + unpromoted candidate
    let desk_rel_id = create_release(
        &client,
        &srv.base,
        &builder_tok,
        "desktop_client",
        "1.5.0",
        "b150",
    )
    .await;
    let dmg_bytes = make_dmg_bytes(96, 0x42);
    let dmg_art = upload_artifact(
        &client,
        &srv.base,
        &builder_tok,
        &desk_rel_id,
        "installer",
        "darwin-arm64",
        "dmg",
        "wpmmcc-dev_1.5.0_darwin-arm64.dmg",
        &dmg_bytes,
        "sig_dmg_150_0123456789abcdef",
        "rel-key-w02",
    )
    .await;
    let dmg_id = dmg_art["artifact"]["artifact_id"].as_str().unwrap().to_string();

    let upd_bytes = make_gzip_bytes(64, 0x55);
    let upd_art = upload_artifact(
        &client,
        &srv.base,
        &builder_tok,
        &desk_rel_id,
        "updater",
        "darwin-arm64",
        "tauri_updater",
        "wpmmcc-dev_1.5.0_darwin-arm64.app.tar.gz",
        &upd_bytes,
        "sig_upd_150_0123456789abcdef",
        "rel-key-w02",
    )
    .await;
    let upd_id = upd_art["artifact"]["artifact_id"].as_str().unwrap().to_string();

    // Also upload an unverified candidate for linux-x64 to ensure /v1/releases/artifacts/{id} returns 404
    let cand_bytes = make_deb_bytes(48, 0x31);
    let cand_art = upload_artifact(
        &client,
        &srv.base,
        &builder_tok,
        &desk_rel_id,
        "installer",
        "linux-x64",
        "deb",
        "wpmmcc-dev_1.5.0_linux-x64.deb",
        &cand_bytes,
        "sig_cand_150_0123456789abcdef",
        "rel-key-w02",
    )
    .await;
    let cand_id = cand_art["artifact"]["artifact_id"].as_str().unwrap().to_string();

    for aid in [&dmg_id, &upd_id] {
        let vr = client
            .post(format!("{}/v1/admin/releases/artifacts/{aid}/verify", srv.base))
            .bearer_auth(&verifier_tok)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(vr.status(), StatusCode::OK);
    }

    // Candidate artifact MUST return 404 on public Worker metadata route
    let cand_meta_resp = client
        .get(format!("{}/v1/releases/artifacts/{cand_id}", srv.base))
        .send()
        .await
        .unwrap();
    assert_eq!(cand_meta_resp.status(), StatusCode::NOT_FOUND);

    // Promote desktop_client darwin-arm64 on BOTH stable and preview channels
    for ch in ["stable", "preview"] {
        let pr = client
            .post(format!("{}/v1/admin/releases/channels/promote", srv.base))
            .bearer_auth(&publisher_tok)
            .json(&json!({
                "component": "desktop_client",
                "channel": ch,
                "target_key": "darwin-arm64",
                "release_id": desk_rel_id,
                "artifact_id": dmg_id,
                "updater_artifact_id": upd_id,
                "expected_previous_revision_seq": 0
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(pr.status(), StatusCode::OK);
    }

    // 2. Create, verify, and promote org_server 1.5.0 (offline_bundle + native installer for linux-x64)
    let org_rel_id = create_release(
        &client,
        &srv.base,
        &builder_tok,
        "org_server",
        "1.5.0",
        "b150",
    )
    .await;
    let org_oci_bytes = make_gzip_bytes(112, 0x66);
    let org_oci_art = upload_artifact(
        &client,
        &srv.base,
        &builder_tok,
        &org_rel_id,
        "offline_bundle",
        "linux-x64",
        "offline_bundle",
        "wpmmcc-org-server_1.5.0_oci-amd64.tar.gz",
        &org_oci_bytes,
        "sig_org_oci_0123456789abcdef",
        "rel-key-w02",
    )
    .await;
    let org_oci_id = org_oci_art["artifact"]["artifact_id"].as_str().unwrap().to_string();

    let org_bin_bytes = make_gzip_bytes(88, 0x77);
    let org_bin_art = upload_artifact(
        &client,
        &srv.base,
        &builder_tok,
        &org_rel_id,
        "installer",
        "linux-x64",
        "tar_gz",
        "wpmmcc-org-server_1.5.0_linux-x64.tar.gz",
        &org_bin_bytes,
        "sig_org_bin_0123456789abcdef",
        "rel-key-w02",
    )
    .await;
    let org_bin_id = org_bin_art["artifact"]["artifact_id"].as_str().unwrap().to_string();

    for aid in [&org_oci_id, &org_bin_id] {
        let vr = client
            .post(format!("{}/v1/admin/releases/artifacts/{aid}/verify", srv.base))
            .bearer_auth(&verifier_tok)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(vr.status(), StatusCode::OK);
    }

    let pr_org = client
        .post(format!("{}/v1/admin/releases/channels/promote", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&json!({
            "component": "org_server",
            "channel": "stable",
            "target_key": "linux-x64",
            "release_id": org_rel_id,
            "artifact_id": org_oci_id,
            "expected_previous_revision_seq": 0
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(pr_org.status(), StatusCode::OK);

    // 3. Verify GET /v1/releases/channel-revision (stable + beta->preview alias, zero object_key leak)
    let ch_rev: Value = client
        .get(format!(
            "{}/v1/releases/channel-revision?component=desktop_client&channel=stable&target=darwin-arm64",
            srv.base
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ch_rev["status"], "published");
    assert_eq!(ch_rev["channel_revision"], 1);
    assert_eq!(ch_rev["version"], "1.5.0");
    assert!(
        !serde_json::to_string(&ch_rev).unwrap().contains("object_key"),
        "channel-revision manifest must never leak raw object_key"
    );

    let beta_rev = client
        .get(format!(
            "{}/v1/releases/channel-revision?component=desktop_client&channel=beta&target=darwin-arm64",
            srv.base
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(beta_rev.status(), StatusCode::OK);

    // 4. Verify GET /v1/releases/artifacts/{artifact_id} returns artifacts/... object_key
    let art_meta: Value = client
        .get(format!("{}/v1/releases/artifacts/{dmg_id}", srv.base))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(art_meta["status"], "published");
    assert_eq!(art_meta["filename"], "wpmmcc-dev_1.5.0_darwin-arm64.dmg");
    let obj_key = art_meta["object_key"].as_str().unwrap();
    assert!(
        obj_key.starts_with("artifacts/"),
        "expected promoted object_key under artifacts/, got {obj_key}"
    );

    // 5. Verify Worker updater alias `/v1/releases/updater/desktop/macos/arm64/1.0.0` returns ABSOLUTE URL
    let upd_check: Value = client
        .get(format!(
            "{}/v1/releases/updater/desktop/macos/arm64/1.0.0",
            srv.base
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(upd_check["version"], "1.5.0");
    let abs_url = upd_check["url"].as_str().unwrap();
    assert!(
        abs_url.starts_with("http://") || abs_url.starts_with("https://"),
        "updater url must be absolute for tauri-plugin-updater, got {abs_url}"
    );
    reqwest::Url::parse(abs_url).expect("valid absolute URL");

    // 6. Verify `/v1/releases/manifest.json` includes `org_artifacts` with both OCI bundle & native binary
    let pub_manifest: Value = client
        .get(format!("{}/v1/releases/manifest.json", srv.base))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pub_manifest["org_available_count"], 2);
    let org_arts = pub_manifest["org_artifacts"].as_array().unwrap();
    assert_eq!(org_arts.len(), 4);
    let oci_slot = org_arts.iter().find(|a| a["id"] == "org-container-amd64").unwrap();
    let bin_slot = org_arts.iter().find(|a| a["id"] == "org-native-linux-x64").unwrap();
    assert_eq!(oci_slot["available"], true);
    assert_eq!(oci_slot["original_filename"], "wpmmcc-org-server_1.5.0_oci-amd64.tar.gz");
    assert_eq!(bin_slot["available"], true);
    assert_eq!(bin_slot["original_filename"], "wpmmcc-org-server_1.5.0_linux-x64.tar.gz");

    // 7. Verify Worker telemetry alias `/v1/releases/telemetry/delivery` accepts `status` + null `session_id` + `offline_bundle`
    let entity_etag = format!("\"{}\"", sha256_hex(&org_oci_bytes));
    let tel_res = client
        .post(format!("{}/v1/releases/telemetry/delivery", srv.base))
        .bearer_auth("test-internal-secret-batch4")
        .json(&json!({
            "event_id": "evt_worker_direct_001",
            "session_id": Value::Null,
            "artifact_id": org_oci_id,
            "entity_etag": entity_etag,
            "source": "offline_bundle",
            "status": 200,
            "range_start": 0,
            "range_end": (org_oci_bytes.len() as i64) - 1,
            "total_bytes": org_oci_bytes.len() as i64,
            "observed_at": "2026-12-20T09:00:00Z"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(tel_res.status(), StatusCode::OK);
    let tel_json: Value = tel_res.json().await.unwrap();
    assert_eq!(tel_json["completed_now"], true);

    // 8. Revoking channel transitions BOTH `/v1/releases/channel-revision` AND `/v1/releases/artifacts/{id}` to 410 GONE
    let rev_res = client
        .post(format!("{}/v1/admin/releases/channels/revoke", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&json!({
            "component": "desktop_client",
            "channel": "stable",
            "target_key": "darwin-arm64",
            "revoke_reason": "w02 revocation test",
            "revoke_artifact": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_res.status(), StatusCode::OK);

    let ch_gone = client
        .get(format!(
            "{}/v1/releases/channel-revision?component=desktop_client&channel=stable&target=darwin-arm64",
            srv.base
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(ch_gone.status(), StatusCode::GONE);

    let art_gone = client
        .get(format!("{}/v1/releases/artifacts/{dmg_id}", srv.base))
        .send()
        .await
        .unwrap();
    assert_eq!(art_gone.status(), StatusCode::GONE);
}
