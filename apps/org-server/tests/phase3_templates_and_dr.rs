//! Phase 3 Integration Tests:
//! - T01: Immutable content-addressed storage, no overwrite on version conflict, & integrity audit
//! - T02: Revision & digest-locked template approvals + independent published pointer
//! - T03: Preserve audience on review, block silent scope escalation, & reject empty dept/member targets
//! - T06: UTF-8 JSON two-step upload init + streaming content & percent-decoded UTF-8 headers
//! - T07: Separate metadata revision from artifact version + pre-delivery SHA-256 verified download
//! - D06: Honest DB snapshot scope vs complete Disaster Recovery Restore Set (with path remapping & cutover hard-block)

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use axum::http::StatusCode;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use flate2::Compression;
use flate2::write::GzEncoder;
use reqwest::Client;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use uuid::Uuid;
use wpmmcc_org_server::{
    OrgServerState, RestoreSetIsolatedOptions, build_org_server_router,
};
use wpmmcc_protocol::{
    ORG_LICENSE_V2_INCLUDED_FEATURES, OrgInstanceLicensePayload, SignedOrgInstanceLicense,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), to).unwrap();
        }
    }
}

fn build_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (path, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, *path, *data).unwrap();
    }
    builder.finish().unwrap();
    let raw = builder.into_inner().unwrap();
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw).unwrap();
    enc.finish().unwrap()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = String::with_capacity(64);
    for b in d.as_ref() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

struct TestOrgHarness {
    base: String,
    state: OrgServerState,
    owner_tok: String,
    dev1_id: String,
    dev1_tok: String,
    sales1_id: String,
    sales1_tok: String,
    dept_rd: String,
    dept_sales: String,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    server_task: tokio::task::JoinHandle<()>,
    _dir: TempDirGuard,
}

impl TestOrgHarness {
    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.server_task.abort();
        let _ = self.server_task.await;
        drop(self.state);
    }
}

async fn spawn_bootstrapped_org(inst_id: &str, org_id: &str) -> TestOrgHarness {
    let dir = TempDirGuard::new("org_p3");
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
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });
    let base = format!("http://{addr}");
    let client = Client::builder().no_proxy().build().unwrap();

    let lic = SignedOrgInstanceLicense::sign_with_keypair(
        OrgInstanceLicensePayload {
            schema_version: 2,
            license_id: format!("lic_{inst_id}"),
            order_id: format!("ord_{inst_id}"),
            org_instance_id: inst_id.into(),
            organization_id: Some(org_id.into()),
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-01-01T00:00:00Z".into(),
            expires_at: "2029-01-01T00:00:00Z".into(),
            seat_limit: Some(20),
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
            "organization_name": "Phase 3 Corp",
            "organization_id": org_id,
            "first_admin_login": "owner@p3.internal",
            "first_admin_password": "Password123!",
            "first_admin_display_name": "Owner",
            "initial_department_name": "R&D",
            "signed_license": lic,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(boot["ok"], true);
    let dept_rd = boot["initial_department_id"].as_str().unwrap().to_string();

    let owner_login: Value = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "owner@p3.internal", "password": "Password123!"}))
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

    let dev1: Value = client
        .post(format!("{base}/v1/org/members"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "login_handle": "dev1@p3.internal",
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
    let dev1_id = dev1["member"]["member_id"].as_str().unwrap().to_string();

    let sales1: Value = client
        .post(format!("{base}/v1/org/members"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "login_handle": "sales1@p3.internal",
            "display_name": "Sales One",
            "password": "Password123!",
            "role": "developer",
            "department_id": dept_sales,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sales1_id = sales1["member"]["member_id"].as_str().unwrap().to_string();

    let dev1_tok = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "dev1@p3.internal", "password": "Password123!"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let sales1_tok = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "sales1@p3.internal", "password": "Password123!"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    TestOrgHarness {
        base,
        state,
        owner_tok,
        dev1_id,
        dev1_tok,
        sales1_id,
        sales1_tok,
        dept_rd,
        dept_sales,
        shutdown_tx: Some(shutdown_tx),
        server_task,
        _dir: dir,
    }
}

#[tokio::test]
async fn t01_immutable_cas_no_overwrite_on_version_conflict_and_integrity_check() {
    let h = spawn_bootstrapped_org("oinst_t01", "org_t01").await;
    let client = Client::builder().no_proxy().build().unwrap();

    let pkg_a = build_tar_gz(&[("README.md", b"Package A Original Content\n")]);
    let sha_a = sha256_hex(&pkg_a);
    let pkg_b = build_tar_gz(&[("README.md", b"Package B Conflicting Poison Payload\n")]);
    let sha_b = sha256_hex(&pkg_b);
    assert_ne!(sha_a, sha_b);

    // 1. Upload A as 1.0.0 and approve
    let up_a: Value = client
        .post(format!(
            "{}/v1/org/templates/upload?template_id=tpl_immutable&name=ImmutableTpl&version=1.0.0&filename=a.tar.gz",
            h.base
        ))
        .bearer_auth(&h.owner_tok)
        .body(pkg_a.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(up_a["ok"], true);
    assert_eq!(up_a["archive_sha256"], sha_a);

    // Verify stored under content-addressed path `<data_dir>/templates/objects/<sha_a>.pkg`
    let cas_a = h
        .state
        .data_dir
        .join("templates")
        .join("objects")
        .join(format!("{sha_a}.pkg"));
    assert!(cas_a.is_file(), "CAS object must exist at {}", cas_a.display());

    let rev_a = client
        .post(format!("{}/v1/org/templates/tpl_immutable/review", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "decision": "approve",
            "expected_version": "1.0.0",
            "expected_sha256": sha_a,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_a.status(), StatusCode::OK);

    // 2. Upload conflicting B for SAME (template_id, 1.0.0) -> 409 VERSION_EXISTS without touching A!
    let conflict_b = client
        .post(format!(
            "{}/v1/org/templates/upload?template_id=tpl_immutable&name=ImmutableTpl&version=1.0.0&filename=b.tar.gz",
            h.base
        ))
        .bearer_auth(&h.owner_tok)
        .body(pkg_b.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(conflict_b.status(), StatusCode::CONFLICT);
    let conflict_body: Value = conflict_b.json().await.unwrap();
    assert_eq!(conflict_body["code"], "VERSION_EXISTS");
    assert_eq!(conflict_body["existing_sha256"], sha_a);
    assert_eq!(conflict_body["uploaded_sha256"], sha_b);
    assert_eq!(conflict_body["same_digest"], false);

    // Ensure B was NOT even written to CAS!
    let cas_b = h
        .state
        .data_dir
        .join("templates")
        .join("objects")
        .join(format!("{sha_b}.pkg"));
    assert!(!cas_b.exists(), "conflicting upload must never write to CAS");

    // 3. Re-upload identical A for SAME (template_id, 1.0.0) -> 409 VERSION_EXISTS (same_digest=true)
    let conflict_same = client
        .post(format!(
            "{}/v1/org/templates/upload?template_id=tpl_immutable&name=ImmutableTpl&version=1.0.0&filename=a.tar.gz",
            h.base
        ))
        .bearer_auth(&h.owner_tok)
        .body(pkg_a.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(conflict_same.status(), StatusCode::CONFLICT);
    assert_eq!(conflict_same.json::<Value>().await.unwrap()["same_digest"], true);

    // Temp dir must have no leftover temp files
    let tmp_entries: Vec<_> = fs::read_dir(h.state.data_dir.join("templates_tmp"))
        .unwrap()
        .collect();
    assert!(tmp_entries.is_empty(), "temp files must be cleaned up on conflict");

    // 4. Re-downloading published 1.0.0 MUST return original bytes A & matching SHA-256!
    let dl = client
        .get(format!("{}/v1/org/templates/tpl_immutable/download", h.base))
        .bearer_auth(&h.dev1_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(dl.status(), StatusCode::OK);
    assert_eq!(
        dl.headers().get("x-content-sha256").unwrap().to_str().unwrap(),
        sha_a
    );
    assert_eq!(
        dl.headers()
            .get("x-wpmmcc-artifact-sha256")
            .unwrap()
            .to_str()
            .unwrap(),
        sha_a
    );
    let dl_bytes = dl.bytes().await.unwrap();
    assert_eq!(dl_bytes.as_ref(), pkg_a.as_slice());
    assert_eq!(sha256_hex(&dl_bytes), sha_a);

    // 5. Integrity check passes cleanly before tamper
    let integrity_ok: Value = client
        .get(format!("{}/v1/org/templates/integrity", h.base))
        .bearer_auth(&h.owner_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(integrity_ok["integrity_ok"], true);
    assert_eq!(integrity_ok["checked_count"], 1);
    assert_eq!(integrity_ok["mismatched"].as_array().unwrap().len(), 0);

    // 6. Tamper on-disk CAS file -> integrity reports mismatch WITHOUT rewriting DB hash!
    let mut tampered = fs::read(&cas_a).unwrap();
    tampered[0] ^= 0xff;
    fs::write(&cas_a, &tampered).unwrap();

    let integrity_bad: Value = client
        .get(format!("{}/v1/org/templates/integrity", h.base))
        .bearer_auth(&h.owner_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(integrity_bad["integrity_ok"], false);
    assert_eq!(integrity_bad["mismatched"].as_array().unwrap().len(), 1);
    assert_eq!(integrity_bad["mismatched"][0]["expected_sha256"], sha_a);
    assert_eq!(integrity_bad["mismatched"][0]["reason"], "sha256_mismatch");

    // Verify DB hash was NEVER overwritten with the tampered digest!
    let db_sha: String = h
        .state
        .conn
        .lock()
        .unwrap()
        .query_row(
            "SELECT published_sha256 FROM org_templates WHERE template_id = 'tpl_immutable'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(db_sha, sha_a);
}

#[tokio::test]
async fn t02_revision_digest_locked_approvals_and_independent_published_pointer() {
    let h = spawn_bootstrapped_org("oinst_t02", "org_t02").await;
    let client = Client::builder().no_proxy().build().unwrap();

    let pkg_v1 = build_tar_gz(&[("SKILL.md", b"# Version 1.0.0\n")]);
    let sha_v1 = sha256_hex(&pkg_v1);
    let pkg_v2 = build_tar_gz(&[("SKILL.md", b"# Version 2.0.0\n")]);
    let sha_v2 = sha256_hex(&pkg_v2);
    let pkg_v3 = build_tar_gz(&[("SKILL.md", b"# Version 3.0.0\n")]);
    let sha_v3 = sha256_hex(&pkg_v3);

    // 1. Upload 1.0.0 and approve
    let up1: Value = client
        .post(format!(
            "{}/v1/org/templates/upload?template_id=tpl_lock&name=LockedTpl&version=1.0.0&filename=v1.tar.gz",
            h.base
        ))
        .bearer_auth(&h.owner_tok)
        .body(pkg_v1.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rev1_id = up1["revision_id"].as_str().unwrap().to_string();

    let app1: Value = client
        .post(format!("{}/v1/org/templates/tpl_lock/review", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "decision": "approve",
            "expected_version": "1.0.0",
            "expected_sha256": sha_v1,
            "expected_revision_id": rev1_id,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(app1["ok"], true);
    assert_eq!(app1["published_version"], "1.0.0");

    // Re-approving 1.0.0 must be rejected with 409 REVIEW_ALREADY_DECIDED
    let dup_rev = client
        .post(format!("{}/v1/org/templates/tpl_lock/review", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "decision": "approve",
            "expected_version": "1.0.0",
            "expected_sha256": sha_v1,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup_rev.status(), StatusCode::CONFLICT);
    assert_eq!(
        dup_rev.json::<Value>().await.unwrap()["code"],
        "REVIEW_ALREADY_DECIDED"
    );

    // 2. Upload pending 2.0.0 -> 1.0.0 MUST stay published & downloadable for normal members!
    let up2: Value = client
        .post(format!(
            "{}/v1/org/templates/upload?template_id=tpl_lock&name=LockedTpl&version=2.0.0&filename=v2.tar.gz",
            h.base
        ))
        .bearer_auth(&h.owner_tok)
        .body(pkg_v2.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(up2["review_status"], "pending_review");
    assert_eq!(up2["published_version"], "1.0.0");
    let rev2_id = up2["revision_id"].as_str().unwrap().to_string();

    // Normal member dev1 still sees 1.0.0 and downloads 1.0.0, and CANNOT download pending 2.0.0!
    let dev_list: Value = client
        .get(format!("{}/v1/org/templates", h.base))
        .bearer_auth(&h.dev1_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dev_list["templates"][0]["published_version"], "1.0.0");
    assert_eq!(dev_list["templates"][0]["latest_version"], "1.0.0");

    let dl_while_v2_pending = client
        .get(format!("{}/v1/org/templates/tpl_lock/download", h.base))
        .bearer_auth(&h.dev1_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(dl_while_v2_pending.status(), StatusCode::OK);
    assert_eq!(
        dl_while_v2_pending
            .headers()
            .get("x-wpmmcc-artifact-sha256")
            .unwrap()
            .to_str()
            .unwrap(),
        sha_v1
    );
    assert_eq!(dl_while_v2_pending.bytes().await.unwrap().as_ref(), pkg_v1.as_slice());

    let dl_v2_unapproved = client
        .get(format!(
            "{}/v1/org/templates/tpl_lock/download?version=2.0.0",
            h.base
        ))
        .bearer_auth(&h.dev1_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(dl_v2_unapproved.status(), StatusCode::FORBIDDEN);

    // 3. Old review card omitting expected_version/sha on multi-revision template -> 409 REVIEW_VERSION_REQUIRED
    let no_ver_rev = client
        .post(format!("{}/v1/org/templates/tpl_lock/review", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_ver_rev.status(), StatusCode::CONFLICT);
    assert_eq!(
        no_ver_rev.json::<Value>().await.unwrap()["code"],
        "REVIEW_VERSION_REQUIRED"
    );

    // 4. Stale review card targeting 1.0.0 (or wrong sha256) -> 409 REVIEW_STALE with diff fields!
    let stale_ver = client
        .post(format!("{}/v1/org/templates/tpl_lock/review", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "decision": "approve",
            "expected_version": "1.0.0",
            "expected_sha256": sha_v1,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(stale_ver.status(), StatusCode::CONFLICT);
    let stale_body: Value = stale_ver.json().await.unwrap();
    assert_eq!(stale_body["code"], "REVIEW_STALE");
    assert_eq!(stale_body["expected_version"], "1.0.0");
    assert_eq!(stale_body["actual_version"], "2.0.0");
    assert_eq!(stale_body["expected_sha256"], sha_v1);
    assert_eq!(stale_body["actual_sha256"], sha_v2);

    // 5. Exact version + sha256 + revision_id review succeeds -> published pointer advances to 2.0.0!
    let app2: Value = client
        .post(format!("{}/v1/org/templates/tpl_lock/review", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "decision": "approve",
            "expected_version": "2.0.0",
            "expected_sha256": sha_v2,
            "expected_revision_id": rev2_id,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(app2["ok"], true);
    assert_eq!(app2["published_version"], "2.0.0");
    assert_eq!(app2["published_sha256"], sha_v2);

    // dev1 default download now serves 2.0.0; explicit ?version=1.0.0 still serves 1.0.0!
    let dl_v2 = client
        .get(format!("{}/v1/org/templates/tpl_lock/download", h.base))
        .bearer_auth(&h.dev1_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(dl_v2.status(), StatusCode::OK);
    assert_eq!(dl_v2.bytes().await.unwrap().as_ref(), pkg_v2.as_slice());

    let dl_v1_hist = client
        .get(format!(
            "{}/v1/org/templates/tpl_lock/download?version=1.0.0",
            h.base
        ))
        .bearer_auth(&h.dev1_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(dl_v1_hist.status(), StatusCode::OK);
    assert_eq!(dl_v1_hist.bytes().await.unwrap().as_ref(), pkg_v1.as_slice());

    // 6. Upload 3.0.0 and REJECT -> published pointer stays 2.0.0!
    let _up3: Value = client
        .post(format!(
            "{}/v1/org/templates/upload?template_id=tpl_lock&name=LockedTpl&version=3.0.0&filename=v3.tar.gz",
            h.base
        ))
        .bearer_auth(&h.owner_tok)
        .body(pkg_v3)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rej3: Value = client
        .post(format!("{}/v1/org/templates/tpl_lock/review", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "decision": "reject",
            "expected_version": "3.0.0",
            "expected_sha256": sha_v3,
            "review_note": "Needs docs",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rej3["review_status"], "rejected");
    assert_eq!(rej3["published_version"], "2.0.0");

    let dl_after_rej3 = client
        .get(format!("{}/v1/org/templates/tpl_lock/download", h.base))
        .bearer_auth(&h.dev1_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(dl_after_rej3.status(), StatusCode::OK);
    assert_eq!(dl_after_rej3.bytes().await.unwrap().as_ref(), pkg_v2.as_slice());
}

#[tokio::test]
async fn t03_preserve_audience_block_escalation_and_reject_empty_targets() {
    let h = spawn_bootstrapped_org("oinst_t03", "org_t03").await;
    let client = Client::builder().no_proxy().build().unwrap();
    let pkg = build_tar_gz(&[("SKILL.md", b"# Scoped Skill\n")]);

    // 1. Reject empty departments/members on upload & metadata upsert -> 400 INVALID_AUDIENCE
    let empty_dept_up = client
        .post(format!(
            "{}/v1/org/templates/upload?name=BadDept&version=1.0.0&visibility_mode=departments",
            h.base
        ))
        .bearer_auth(&h.owner_tok)
        .body(pkg.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(empty_dept_up.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        empty_dept_up.json::<Value>().await.unwrap()["code"],
        "INVALID_AUDIENCE"
    );

    let empty_mem_upsert = client
        .post(format!("{}/v1/org/templates", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "name": "BadMem",
            "resource_kind": "app_template",
            "version": "1.0.0",
            "summary": "empty",
            "visibility_mode": "members",
            "visible_member_ids": [],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(empty_mem_upsert.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        empty_mem_upsert.json::<Value>().await.unwrap()["code"],
        "INVALID_AUDIENCE"
    );

    // 2. Upload members-scoped template ONLY for dev1
    let up_mem: Value = client
        .post(format!(
            "{}/v1/org/templates/upload?template_id=tpl_mem_only&name=MemberOnly&version=1.0.0&visibility_mode=members&visible_member_ids={}",
            h.base, h.dev1_id
        ))
        .bearer_auth(&h.owner_tok)
        .body(pkg.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(up_mem["visibility"], "members");
    assert_eq!(up_mem["external_public"], false);

    // Approve WITHOUT passing visibility_mode -> MUST preserve `members: [dev1_id]`!
    let app_mem: Value = client
        .post(format!("{}/v1/org/templates/tpl_mem_only/review", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({"decision": "approve"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(app_mem["visibility"], "members");
    assert_eq!(app_mem["audience_scope"], "members");
    assert_eq!(app_mem["external_public"], false);
    assert_eq!(app_mem["visible_member_ids"], json!([h.dev1_id]));

    // dev1 sees in list, detail, assets, and can download; sales1 CANNOT in any of them!
    let dev_detail = client
        .get(format!("{}/v1/org/templates/tpl_mem_only", h.base))
        .bearer_auth(&h.dev1_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(dev_detail.status(), StatusCode::OK);
    assert_eq!(
        client
            .get(format!("{}/v1/org/templates/tpl_mem_only/download", h.base))
            .bearer_auth(&h.dev1_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let sales_list: Value = client
        .get(format!("{}/v1/org/templates", h.base))
        .bearer_auth(&h.sales1_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sales_list["templates"].as_array().unwrap().len(), 0);
    let sales_assets: Value = client
        .get(format!("{}/v1/org/assets", h.base))
        .bearer_auth(&h.sales1_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sales_assets["templates"].as_array().unwrap().len(), 0);
    assert_eq!(
        client
            .get(format!("{}/v1/org/templates/tpl_mem_only", h.base))
            .bearer_auth(&h.sales1_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(format!("{}/v1/org/templates/tpl_mem_only/download", h.base))
            .bearer_auth(&h.sales1_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 3. Upload another members-scoped template -> attempt widening to `all_members` without flag -> 409!
    let _up_esc: Value = client
        .post(format!(
            "{}/v1/org/templates/upload?template_id=tpl_esc&name=EscTest&version=1.0.0&visibility_mode=members&visible_member_ids={}",
            h.base, h.dev1_id
        ))
        .bearer_auth(&h.owner_tok)
        .body(pkg.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Empty departments on review -> 400 INVALID_AUDIENCE
    let rev_empty_dept = client
        .post(format!("{}/v1/org/templates/tpl_esc/review", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "decision": "approve",
            "visibility_mode": "departments",
            "visible_department_ids": [],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_empty_dept.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        rev_empty_dept.json::<Value>().await.unwrap()["code"],
        "INVALID_AUDIENCE"
    );

    // Widening from members -> all_members without allow_scope_escalation -> 409!
    let rev_widen_blocked = client
        .post(format!("{}/v1/org/templates/tpl_esc/review", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "decision": "approve",
            "visibility_mode": "all_members",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_widen_blocked.status(), StatusCode::CONFLICT);
    let widen_body: Value = rev_widen_blocked.json().await.unwrap();
    assert_eq!(widen_body["code"], "SCOPE_ESCALATION_REQUIRES_EXPLICIT_FLAG");
    assert_eq!(widen_body["previous_visibility"], "members");
    assert_eq!(widen_body["requested_visibility"], "all_members");

    // Adding a second member without allow_scope_escalation -> 409!
    let rev_add_mem_blocked = client
        .post(format!("{}/v1/org/templates/tpl_esc/review", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "decision": "approve",
            "visibility_mode": "members",
            "visible_member_ids": [h.dev1_id, h.sales1_id],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_add_mem_blocked.status(), StatusCode::CONFLICT);
    assert_eq!(
        rev_add_mem_blocked.json::<Value>().await.unwrap()["code"],
        "SCOPE_ESCALATION_REQUIRES_EXPLICIT_FLAG"
    );

    // Explicit `allow_scope_escalation: true` -> succeeds!
    let rev_widen_ok = client
        .post(format!("{}/v1/org/templates/tpl_esc/review", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "decision": "approve",
            "visibility_mode": "all_members",
            "allow_scope_escalation": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_widen_ok.status(), StatusCode::OK);
    let widen_ok_body: Value = rev_widen_ok.json().await.unwrap();
    assert_eq!(widen_ok_body["visibility"], "all_members");
    assert_eq!(widen_ok_body["scope_escalated"], true);

    // Now sales1 CAN download tpl_esc!
    assert_eq!(
        client
            .get(format!("{}/v1/org/templates/tpl_esc/download", h.base))
            .bearer_auth(&h.sales1_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 4. Department widening (`[dept_rd]` -> `[dept_rd, dept_sales]`) blocked without flag, allowed with flag!
    let _up_dept: Value = client
        .post(format!(
            "{}/v1/org/templates/upload?template_id=tpl_dept_esc&name=DeptEsc&version=1.0.0&visibility_mode=departments&visible_department_ids={}",
            h.base, h.dept_rd
        ))
        .bearer_auth(&h.owner_tok)
        .body(pkg)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dept_widen_blocked = client
        .post(format!("{}/v1/org/templates/tpl_dept_esc/review", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "decision": "approve",
            "visibility_mode": "departments",
            "visible_department_ids": [h.dept_rd, h.dept_sales],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dept_widen_blocked.status(), StatusCode::CONFLICT);
    assert_eq!(
        dept_widen_blocked.json::<Value>().await.unwrap()["code"],
        "SCOPE_ESCALATION_REQUIRES_EXPLICIT_FLAG"
    );
    let dept_widen_ok = client
        .post(format!("{}/v1/org/templates/tpl_dept_esc/review", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "decision": "approve",
            "visibility_mode": "departments",
            "visible_department_ids": [h.dept_rd, h.dept_sales],
            "allow_scope_escalation": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dept_widen_ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn t06_utf8_json_two_step_upload_and_percent_decoded_headers() {
    let h = spawn_bootstrapped_org("oinst_t06", "org_t06").await;
    let client = Client::builder().no_proxy().build().unwrap();

    let pkg_cn = build_tar_gz(&[("说明.md", "中文模板说明内容\n".as_bytes())]);
    let sha_cn = sha256_hex(&pkg_cn);

    // 1. Two-step JSON init with full Chinese UTF-8 metadata -> 201 Created
    let init_resp = client
        .post(format!("{}/v1/org/templates/uploads", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "template_id": "tpl_cn_two_step",
            "name": "团队知识库（PostgreSQL 版）",
            "description": "适合内网协作，含持久卷与自动迁移脚本",
            "filename": "团队知识库.tar.gz",
            "version": "1.0.0",
            "kind": "app_template",
            "visibility_mode": "departments",
            "visible_department_ids": [h.dept_rd],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::CREATED);
    let init_body: Value = init_resp.json().await.unwrap();
    let upload_id = init_body["upload_id"].as_str().unwrap().to_string();
    assert!(init_body["expires_at"].as_str().unwrap().contains('T'));

    // 2. Stream raw binary body to PUT /v1/org/templates/uploads/{upload_id}/content
    let put_resp = client
        .put(format!(
            "{}/v1/org/templates/uploads/{upload_id}/content",
            h.base
        ))
        .bearer_auth(&h.owner_tok)
        .body(pkg_cn.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);
    let put_body: Value = put_resp.json().await.unwrap();
    assert_eq!(put_body["name"], "团队知识库（PostgreSQL 版）");
    assert_eq!(put_body["description"], "适合内网协作，含持久卷与自动迁移脚本");
    assert_eq!(put_body["filename"], "团队知识库.tar.gz");
    assert_eq!(put_body["archive_sha256"], sha_cn);

    // Reusing completed upload_id -> 409 UPLOAD_SESSION_ALREADY_USED
    let reuse_resp = client
        .put(format!(
            "{}/v1/org/templates/uploads/{upload_id}/content",
            h.base
        ))
        .bearer_auth(&h.owner_tok)
        .body(pkg_cn.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(reuse_resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        reuse_resp.json::<Value>().await.unwrap()["code"],
        "UPLOAD_SESSION_ALREADY_USED"
    );

    // Approve & download -> verify UTF-8 metadata + RFC 5987 Content-Disposition + bytes!
    assert_eq!(
        client
            .post(format!("{}/v1/org/templates/tpl_cn_two_step/review", h.base))
            .bearer_auth(&h.owner_tok)
            .json(&json!({"decision": "approve", "expected_version": "1.0.0", "expected_sha256": sha_cn}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let detail: Value = client
        .get(format!("{}/v1/org/templates/tpl_cn_two_step", h.base))
        .bearer_auth(&h.dev1_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(detail["template"]["name"], "团队知识库（PostgreSQL 版）");
    assert_eq!(
        detail["template"]["description"],
        "适合内网协作，含持久卷与自动迁移脚本"
    );
    assert_eq!(detail["template"]["filename"], "团队知识库.tar.gz");

    let dl = client
        .get(format!(
            "{}/v1/org/templates/tpl_cn_two_step/download",
            h.base
        ))
        .bearer_auth(&h.dev1_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(dl.status(), StatusCode::OK);
    let cd = dl
        .headers()
        .get("content-disposition")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(cd.starts_with("attachment; filename="), "unexpected CD: {cd}");
    assert!(cd.contains("filename*=UTF-8''"), "expected RFC 5987 UTF-8 filename: {cd}");
    assert_eq!(dl.bytes().await.unwrap().as_ref(), pkg_cn.as_slice());

    // 3. Legacy upload endpoint with percent-encoded UTF-8 headers
    let legacy_resp = client
        .post(format!("{}/v1/org/templates/upload", h.base))
        .bearer_auth(&h.owner_tok)
        .header("x-template-id", "tpl_cn_hdr")
        .header("x-template-name", "%E8%B4%A2%E5%8A%A1%E6%8A%A5%E8%A1%A8") // 财务报表
        .header("x-template-description", "%E8%87%AA%E5%8A%A8%E5%8C%96%E6%A8%A1%E6%9D%BF") // 自动化模板
        .header("x-template-filename", "%E8%B4%A2%E5%8A%A1.tar.gz") // 财务.tar.gz
        .header("x-template-version", "1.0.0")
        .body(pkg_cn)
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_resp.status(), StatusCode::OK);
    let legacy_body: Value = legacy_resp.json().await.unwrap();
    assert_eq!(legacy_body["name"], "财务报表");
    assert_eq!(legacy_body["description"], "自动化模板");
    assert_eq!(legacy_body["filename"], "财务.tar.gz");
}

#[tokio::test]
async fn t07_separate_metadata_revision_from_artifact_version_and_verified_download() {
    let h = spawn_bootstrapped_org("oinst_t07", "org_t07").await;
    let client = Client::builder().no_proxy().build().unwrap();

    let pkg = build_tar_gz(&[("README.md", b"Verified Artifact 1.0.0\n")]);
    let sha = sha256_hex(&pkg);

    // Upload & approve 1.0.0
    let _up: Value = client
        .post(format!(
            "{}/v1/org/templates/upload?template_id=tpl_t07&name=T07App&version=1.0.0&filename=app.tar.gz",
            h.base
        ))
        .bearer_auth(&h.owner_tok)
        .body(pkg.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        client
            .post(format!("{}/v1/org/templates/tpl_t07/review", h.base))
            .bearer_auth(&h.owner_tok)
            .json(&json!({"decision": "approve"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 1. Attempt to bump version to 2.0.0 via metadata POST without uploading artifact or reuse_artifact_sha256 -> 400!
    let bad_bump = client
        .post(format!("{}/v1/org/templates", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "template_id": "tpl_t07",
            "name": "T07App Updated",
            "resource_kind": "app_template",
            "version": "2.0.0",
            "summary": "Tried bumping version without new artifact",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_bump.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_bump.json::<Value>().await.unwrap()["code"],
        "ARTIFACT_REQUIRED_FOR_NEW_VERSION"
    );

    // 2. Metadata-only edit (`metadata_only: true`) bumps `metadata_revision` without altering `published_version`!
    let meta_edit: Value = client
        .post(format!("{}/v1/org/templates", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "template_id": "tpl_t07",
            "name": "T07App Renamed",
            "resource_kind": "app_template",
            "version": "1.0.0",
            "summary": "Clarified docs only",
            "metadata_only": true,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(meta_edit["ok"], true);
    assert_eq!(meta_edit["metadata_revision"], 2);
    assert_eq!(meta_edit["published_version"], "1.0.0");
    assert_eq!(meta_edit["latest_version"], "1.0.0");

    // 3. Explicit `reuse_artifact_sha256` matching existing sha succeeds while keeping 1.0.0 published!
    let reuse_bump: Value = client
        .post(format!("{}/v1/org/templates", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "template_id": "tpl_t07",
            "name": "T07App Renamed",
            "resource_kind": "app_template",
            "version": "2.0.0",
            "summary": "Explicitly reusing verified 1.0.0 artifact",
            "reuse_artifact_sha256": sha,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reuse_bump["ok"], true);
    assert_eq!(reuse_bump["latest_version"], "2.0.0");
    assert_eq!(reuse_bump["published_version"], "1.0.0");

    // 4. Tamper on-disk artifact -> download MUST reject with 409 ARTIFACT_INTEGRITY_MISMATCH!
    let cas_path = h
        .state
        .data_dir
        .join("templates")
        .join("objects")
        .join(format!("{sha}.pkg"));
    let mut corrupted = fs::read(&cas_path).unwrap();
    corrupted[0] ^= 0x55;
    fs::write(&cas_path, &corrupted).unwrap();

    let dl_tampered = client
        .get(format!("{}/v1/org/templates/tpl_t07/download", h.base))
        .bearer_auth(&h.dev1_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(dl_tampered.status(), StatusCode::CONFLICT);
    assert_eq!(
        dl_tampered.json::<Value>().await.unwrap()["code"],
        "ARTIFACT_INTEGRITY_MISMATCH"
    );

    // 5. Delete on-disk artifact -> download MUST also reject with 409 ARTIFACT_INTEGRITY_MISMATCH!
    fs::remove_file(&cas_path).unwrap();
    let dl_missing = client
        .get(format!("{}/v1/org/templates/tpl_t07/download", h.base))
        .bearer_auth(&h.dev1_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(dl_missing.status(), StatusCode::CONFLICT);
    assert_eq!(
        dl_missing.json::<Value>().await.unwrap()["code"],
        "ARTIFACT_INTEGRITY_MISMATCH"
    );
}

#[tokio::test]
async fn d06_honest_db_snapshot_vs_complete_disaster_recovery_restore_set() {
    let h = spawn_bootstrapped_org("oinst_d06", "org_d06").await;
    let client = Client::builder().no_proxy().build().unwrap();

    // 1. Legacy DB snapshot must carry honest scope fields
    let snap_resp: Value = client
        .post(format!("{}/v1/org/backups", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({"note": "db-only check"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap_resp["backup_kind"], "database_snapshot");
    assert_eq!(snap_resp["includes_template_artifacts"], false);
    assert_eq!(snap_resp["includes_vault_unseal_material"], false);
    assert_eq!(snap_resp["disaster_recovery_complete"], false);
    assert_eq!(snap_resp["backup"]["backup_kind"], "database_snapshot");

    let snap_id = snap_resp["backup"]["backup_id"].as_str().unwrap().to_string();
    let snap_sha = snap_resp["backup"]["sha256"].as_str().unwrap().to_string();
    let snap_restore: Value = client
        .post(format!(
            "{}/v1/org/backups/{snap_id}/restore-isolated",
            h.base
        ))
        .bearer_auth(&h.owner_tok)
        .json(&json!({"sha256": snap_sha}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap_restore["ok"], true);
    assert_eq!(snap_restore["backup_kind"], "database_snapshot");
    assert_eq!(snap_restore["includes_template_artifacts"], false);
    assert_eq!(snap_restore["disaster_recovery_complete"], false);

    // 2. Upload & approve TWO templates + store an encrypted vault secret
    let pkg1 = build_tar_gz(&[("SKILL.md", b"# DR Template One\n")]);
    let sha1 = sha256_hex(&pkg1);
    let pkg2 = build_tar_gz(&[("SKILL.md", b"# DR Template Two\n")]);
    let sha2 = sha256_hex(&pkg2);

    for (tid, name, bytes) in [
        ("tpl_dr_1", "DR One", &pkg1),
        ("tpl_dr_2", "DR Two", &pkg2),
    ] {
        let up = client
            .post(format!(
                "{}/v1/org/templates/upload?template_id={tid}&name={name}&version=1.0.0&filename={tid}.tar.gz",
                h.base
            ))
            .bearer_auth(&h.owner_tok)
            .body(bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(up.status(), StatusCode::OK);
        let rev = client
            .post(format!("{}/v1/org/templates/{tid}/review", h.base))
            .bearer_auth(&h.owner_tok)
            .json(&json!({"decision": "approve"}))
            .send()
            .await
            .unwrap();
        assert_eq!(rev.status(), StatusCode::OK);
    }

    let sec_resp = client
        .post(format!("{}/v1/org/vault/secrets", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({
            "scope_kind": "git_platform",
            "target_id": "dr_git_bot",
            "secret_fields": { "api_token": "tok_dr_test_placeholder_001" },
            "metadata": { "label": "DR Bot" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sec_resp.status(), StatusCode::OK);

    // 3. Create Complete Disaster Recovery Restore Set!
    let rset_resp: Value = client
        .post(format!("{}/v1/org/backups/restore-sets", h.base))
        .bearer_auth(&h.owner_tok)
        .json(&json!({"note": "full DR restore set"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rset_resp["ok"], true);
    assert_eq!(rset_resp["backup_kind"], "disaster_recovery_restore_set");
    assert_eq!(rset_resp["includes_template_artifacts"], true);
    assert_eq!(rset_resp["includes_vault_unseal_material"], false);
    assert_eq!(rset_resp["disaster_recovery_complete"], true);

    let set_id = rset_resp["set_id"].as_str().unwrap().to_string();
    let orig_bundle_dir = PathBuf::from(rset_resp["bundle_dir"].as_str().unwrap());
    let manifest = &rset_resp["manifest"];
    assert_eq!(manifest["artifacts"].as_array().unwrap().len(), 2);
    assert_eq!(
        manifest["missing_source_artifacts"].as_array().unwrap().len(),
        0
    );
    assert_eq!(
        manifest["unseal_key_fingerprint"].as_str().unwrap().len(),
        64
    );

    // Security check: manifest.json must NEVER contain plaintext vault secret or signing key!
    let manifest_raw = fs::read_to_string(orig_bundle_dir.join("manifest.json")).unwrap();
    assert!(!manifest_raw.contains("tok_dr_test_placeholder_001"));
    assert!(!manifest_raw.contains("signing_pkcs8"));

    // 4. Copy restore-set bundle offsite and DELETE the ENTIRE original server data_dir!
    let offsite_guard = TempDirGuard::new("org_dr_offsite");
    let offsite_bundle = offsite_guard.0.join(&set_id);
    copy_dir_recursive(&orig_bundle_dir, &offsite_bundle);

    let orig_data_dir = h.state.data_dir.clone();
    let old_owner_tok = h.owner_tok.clone();
    let cloud_pubkey = h.state.trusted_cloud_pubkey_b64.lock().unwrap().clone();
    // Close pooled keep-alive sockets and stop the axum listener so Windows releases SQLite file locks.
    drop(client);
    h.shutdown().await;
    // Explicitly verify original data_dir is completely gone!
    for attempt in 0..40 {
        if !orig_data_dir.exists() {
            break;
        }
        match fs::remove_dir_all(&orig_data_dir) {
            Ok(()) => break,
            Err(err) if attempt + 1 < 40 => {
                let _ = err;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(err) => panic!("failed to remove original data_dir {}: {err}", orig_data_dir.display()),
        }
    }
    assert!(!orig_data_dir.exists());
    let client = Client::builder().no_proxy().build().unwrap();

    // 5. Restore from offsite bundle into a brand-new fresh directory!
    let fresh_root = TempDirGuard::new("org_dr_restored");
    let restored_dir = fresh_root.0.join("node_restored");
    let report = OrgServerState::restore_restore_set_isolated(
        &offsite_bundle,
        &restored_dir,
        &RestoreSetIsolatedOptions {
            expected_set_id: Some(set_id.clone()),
            expected_org_instance_id: Some("oinst_d06".into()),
            expected_organization_id: Some("org_d06".into()),
            unseal_key_verified: None,
            unseal_key_path: None,
        },
    )
    .unwrap();
    assert!(report.ok);
    assert!(report.db_ok);
    assert_eq!(report.artifacts_verified, 2);
    assert!(report.missing_artifacts.is_empty());
    assert!(report.integrity_errors.is_empty());
    assert!(report.unseal_ready);
    assert!(!report.cutover_blocked);
    assert!(report.cutover_block_reasons.is_empty());

    // 6. Boot a brand-new org-server directly from `restored_dir` and verify remapped template downloads succeed!
    let restored_state = OrgServerState::open(&restored_dir, None).unwrap();
    *restored_state.trusted_cloud_pubkey_b64.lock().unwrap() = cloud_pubkey;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_org_server_router(restored_state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let restored_base = format!("http://{addr}");

    // Old session token MUST NOT work on restored instance (sessions cleared)!
    assert_eq!(
        client
            .get(format!("{restored_base}/v1/org/auth/me"))
            .bearer_auth(&old_owner_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Fresh login on restored server works!
    let new_owner_tok = client
        .post(format!("{restored_base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "owner@p3.internal", "password": "Password123!"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let new_dev_tok = client
        .post(format!("{restored_base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "dev1@p3.internal", "password": "Password123!"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Verify every storage_location in restored DB was remapped inside `restored_dir` (ZERO old path references!)
    {
        let conn = restored_state.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT storage_location, published_storage_location, revisions_json FROM org_templates")
            .unwrap();
        let orig_str = orig_data_dir.to_string_lossy().to_string();
        let rows: Vec<(Option<String>, Option<String>, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rows.len(), 2);
        for (loc, pub_loc, revs_raw) in rows {
            assert!(!loc.as_deref().unwrap_or("").contains(&orig_str));
            assert!(!pub_loc.as_deref().unwrap_or("").contains(&orig_str));
            assert!(!revs_raw.contains(&orig_str));
        }
    }

    // Integrity check on restored server -> integrity_ok == true!
    let int_check: Value = client
        .get(format!("{restored_base}/v1/org/templates/integrity"))
        .bearer_auth(&new_owner_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(int_check["integrity_ok"], true);
    assert_eq!(int_check["verified_count"], 2);

    // Download BOTH templates from restored server while original data_dir is deleted -> 200 OK & exact bytes!
    for (tid, expected_bytes, expected_sha) in [
        ("tpl_dr_1", &pkg1, &sha1),
        ("tpl_dr_2", &pkg2, &sha2),
    ] {
        let dl = client
            .get(format!("{restored_base}/v1/org/templates/{tid}/download"))
            .bearer_auth(&new_dev_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(dl.status(), StatusCode::OK);
        assert_eq!(
            dl.headers()
                .get("x-wpmmcc-artifact-sha256")
                .unwrap()
                .to_str()
                .unwrap(),
            expected_sha
        );
        assert_eq!(dl.bytes().await.unwrap().as_ref(), expected_bytes.as_slice());
    }

    // 7. Test HTTP `/v1/org/backups/restore-sets/{set_id}/restore-isolated` hard-block conditions!
    // 7a. Remove 1 artifact from copied bundle -> HARD BLOCK (`409`, `cutover_blocked: true`)!
    let damaged_bundle = offsite_guard.0.join("bundle_missing_one");
    copy_dir_recursive(&offsite_bundle, &damaged_bundle);
    fs::remove_file(damaged_bundle.join("artifacts").join(format!("{sha1}.pkg"))).unwrap();

    let dest_missing = fresh_root.0.join("dest_missing_artifact");
    let resp_missing = client
        .post(format!(
            "{restored_base}/v1/org/backups/restore-sets/{set_id}/restore-isolated"
        ))
        .bearer_auth(&new_owner_tok)
        .json(&json!({
            "source_bundle_dir": damaged_bundle.to_string_lossy(),
            "destination_dir": dest_missing.to_string_lossy(),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_missing.status(), StatusCode::CONFLICT);
    let body_missing: Value = resp_missing.json().await.unwrap();
    assert_eq!(body_missing["ok"], false);
    assert_eq!(body_missing["cutover_blocked"], true);
    assert_eq!(body_missing["missing_artifacts"].as_array().unwrap().len(), 1);
    assert!(
        body_missing["cutover_block_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("missing_template_artifacts"))
    );

    // 7b. Tamper 1 byte of an artifact in copied bundle -> HARD BLOCK (`409`, `cutover_blocked: true`, `integrity_errors` non-empty)!
    let tampered_bundle = offsite_guard.0.join("bundle_tampered");
    copy_dir_recursive(&offsite_bundle, &tampered_bundle);
    let art2_path = tampered_bundle.join("artifacts").join(format!("{sha2}.pkg"));
    let mut bad_bytes = fs::read(&art2_path).unwrap();
    bad_bytes[0] ^= 0xff;
    fs::write(&art2_path, &bad_bytes).unwrap();

    let dest_tampered = fresh_root.0.join("dest_tampered");
    let resp_tampered = client
        .post(format!(
            "{restored_base}/v1/org/backups/restore-sets/{set_id}/restore-isolated"
        ))
        .bearer_auth(&new_owner_tok)
        .json(&json!({
            "source_bundle_dir": tampered_bundle.to_string_lossy(),
            "destination_dir": dest_tampered.to_string_lossy(),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_tampered.status(), StatusCode::CONFLICT);
    let body_tampered: Value = resp_tampered.json().await.unwrap();
    assert_eq!(body_tampered["cutover_blocked"], true);
    assert!(!body_tampered["integrity_errors"].as_array().unwrap().is_empty());

    // 7c. Unverified unseal key (`unseal_key_verified: false`) -> HARD BLOCK (`409`, `unseal_ready: false`, `cutover_blocked: true`)!
    let dest_unseal_false = fresh_root.0.join("dest_unseal_false");
    let resp_unseal = client
        .post(format!(
            "{restored_base}/v1/org/backups/restore-sets/{set_id}/restore-isolated"
        ))
        .bearer_auth(&new_owner_tok)
        .json(&json!({
            "source_bundle_dir": offsite_bundle.to_string_lossy(),
            "destination_dir": dest_unseal_false.to_string_lossy(),
            "unseal_key_verified": false,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_unseal.status(), StatusCode::CONFLICT);
    let body_unseal: Value = resp_unseal.json().await.unwrap();
    assert_eq!(body_unseal["unseal_ready"], false);
    assert_eq!(body_unseal["cutover_blocked"], true);

    // 7d. Wrong `unseal_key_path` -> HARD BLOCK (`409`, `unseal_ready: false`, `cutover_blocked: true`)!
    let wrong_key_path = offsite_guard.0.join("wrong.key");
    fs::write(&wrong_key_path, b"not-the-right-unseal-key").unwrap();
    let dest_wrong_key = fresh_root.0.join("dest_wrong_key");
    let resp_wrong_key = client
        .post(format!(
            "{restored_base}/v1/org/backups/restore-sets/{set_id}/restore-isolated"
        ))
        .bearer_auth(&new_owner_tok)
        .json(&json!({
            "source_bundle_dir": offsite_bundle.to_string_lossy(),
            "destination_dir": dest_wrong_key.to_string_lossy(),
            "unseal_key_path": wrong_key_path.to_string_lossy(),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_wrong_key.status(), StatusCode::CONFLICT);
    let body_wrong_key: Value = resp_wrong_key.json().await.unwrap();
    assert_eq!(body_wrong_key["unseal_ready"], false);
    assert_eq!(body_wrong_key["cutover_blocked"], true);

    // 7e. Valid HTTP restore-isolated with matching `unseal_key_path` -> 200 OK, `cutover_blocked: false`!
    let good_key_path = restored_dir.join("org-vault-signing.key");
    let dest_good_http = fresh_root.0.join("dest_good_http");
    let resp_good_http = client
        .post(format!(
            "{restored_base}/v1/org/backups/restore-sets/{set_id}/restore-isolated"
        ))
        .bearer_auth(&new_owner_tok)
        .json(&json!({
            "source_bundle_dir": offsite_bundle.to_string_lossy(),
            "destination_dir": dest_good_http.to_string_lossy(),
            "unseal_key_path": good_key_path.to_string_lossy(),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_good_http.status(), StatusCode::OK);
    let body_good_http: Value = resp_good_http.json().await.unwrap();
    assert_eq!(body_good_http["ok"], true);
    assert_eq!(body_good_http["db_ok"], true);
    assert_eq!(body_good_http["artifacts_verified"], 2);
    assert_eq!(body_good_http["unseal_ready"], true);
    assert_eq!(body_good_http["cutover_blocked"], false);
}
