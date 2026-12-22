//! Phase 3 Batch 3 Track 3A-CloudPortal integration tests:
//! - O01: Pure Node Licensing (flat node rate, `seat_limit: null`, `license_model: "node_only"`,
//!   `org_seat_addon` retired with `410 FADE_SEAT_SKU_RETIRED`, legacy v1/v2 certs verified read-only)
//! - T09: Org -> Official public template submission permanently disabled (`410 ORG_PUBLIC_SUBMISSION_DISABLED`),
//!   historical rows marked `historical_metadata_only: true`, `downloadable: false`
//! - T08: Official Public Catalog 3-Role Governance (`template_author` -> `template_reviewer` -> `template_publisher`),
//!   self-review forbidden (`403 SELF_REVIEW_FORBIDDEN`), reviewer never activates live catalog,
//!   publisher verifies digest/version before activating, billing role denied (`403`)
//! - O04: Legacy Cloud Organizations read-only migration (`POST /v1/organizations` -> `410 LEGACY_CLOUD_ORG_MIGRATED`,
//!   `GET` endpoints remain strictly read-only for historical migration visibility)

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{Duration, Utc};
use reqwest::StatusCode;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rusqlite::params;
use tokio::net::TcpListener;
use uuid::Uuid;

use wpmmcc_cloud_api::{CloudState, build_router, db::CloudDb, storage::sha256_hex};
use wpmmcc_protocol::{
    ORG_LICENSE_V2_INCLUDED_FEATURES, OrgInstanceLicensePayload, SignedOrgInstanceLicense,
    TemplateContainerEvidence, TemplateSmokeResult, TemplateValidationLevel, ValidationBundle,
    format_validation_attestation, validation_attestation_message,
};

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-phase3-batch3-{label}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TestServer {
    _dir: TempTestDir,
    state: CloudState,
    base: String,
    handle: tokio::task::JoinHandle<()>,
    validation_kp: Ed25519KeyPair,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_server(label: &str) -> TestServer {
    let dir = TempTestDir::new(label);
    let db = CloudDb::open_in_memory().expect("open in-memory db");
    let mut state = CloudState::new(
        db,
        dir.0.join("storage"),
        "test-billing-secret-batch3".to_string(),
        "test-internal-secret-batch3".to_string(),
        "test-cdn-secret-batch3".to_string(),
        "test-admin-secret-batch3".to_string(),
    )
    .expect("build cloud state")
    .with_allow_mock_checkout_fallback(true)
    .with_rate_limit_per_min(10_000);

    // Pin an Ed25519 validation verifier keypair so L-C signed ValidationBundles verify cleanly
    // in integration tests (where #[cfg(test)] inside the library crate is disabled).
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("generate kp");
    let validation_kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse kp");
    let pub_bytes = validation_kp.public_key().as_ref().to_vec();
    let key_id = sha256_hex(&pub_bytes);
    state.template_validation_public_keys = Arc::new(BTreeMap::from([(key_id, pub_bytes)]));

    let router = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    TestServer {
        _dir: dir,
        state,
        base: format!("http://{addr}"),
        handle,
        validation_kp,
    }
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client")
}

async fn register_user(client: &reqwest::Client, base: &str, email: &str) -> (String, String) {
    let resp = client
        .post(format!("{base}/v1/auth/register"))
        .json(&serde_json::json!({
            "email": email,
            "password": "Batch3StrongPassword!2026"
        }))
        .send()
        .await
        .expect("register request");
    assert_eq!(resp.status(), StatusCode::OK, "register {email}");
    let body: serde_json::Value = resp.json().await.expect("register json");
    (
        body["user_id"].as_str().expect("user_id").to_string(),
        body["access_token"]
            .as_str()
            .expect("access_token")
            .to_string(),
    )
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
        .header("X-Admin-Secret", "test-admin-secret-batch3")
        .json(&serde_json::json!({
            "email": email,
            "password": password,
            "role": role,
        }))
        .send()
        .await
        .expect("create admin user");
    assert_eq!(
        created.status(),
        StatusCode::OK,
        "create admin {email} ({role})"
    );
    let created_json: serde_json::Value = created.json().await.expect("create admin json");
    assert_eq!(created_json["admin_user"]["role"], role);

    let login = client
        .post(format!("{base}/v1/admin/auth/login"))
        .json(&serde_json::json!({
            "email": email,
            "password": password,
        }))
        .send()
        .await
        .expect("admin login");
    assert_eq!(login.status(), StatusCode::OK, "login admin {email}");
    let login_json: serde_json::Value = login.json().await.expect("login json");
    assert_eq!(login_json["role"], role);
    (
        login_json["admin_id"]
            .as_str()
            .expect("admin_id")
            .to_string(),
        login_json["access_token"]
            .as_str()
            .expect("admin access_token")
            .to_string(),
    )
}

fn make_spec_tplpkg(profile: &str, unique_tag: &str) -> Vec<u8> {
    let tpl_json = serde_json::json!({
        "schema_version": "1.0",
        "template_id": format!("tpl-{unique_tag}"),
        "name": format!("Template {unique_tag}"),
        "version": "1.0.0",
        "profile": profile
    })
    .to_string();
    let readme = format!("# {unique_tag}\nClean verified template payload.\n");
    let workspace_toml = format!(
        "schema_version = \"1.0\"\nprofile = \"{profile}\"\n\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"docker-compose\"\ncompose_file = \"docker-compose.yml\"\ncompose_service = \"web\"\n"
    );
    let compose = b"services:\n  web:\n    image: nginx:1.27-alpine\n";
    let entries: Vec<(&str, &[u8])> = vec![
        ("template.json", tpl_json.as_bytes()),
        ("wizard.schema.json", b"{}"),
        ("scaffold/wpmmcc.json", b"{\"schema_version\":\"1.0\"}"),
        ("scaffold/workspace.toml", workspace_toml.as_bytes()),
        ("scaffold/docker-compose.yml", compose),
        ("scaffold/AGENTS.md", b"# AGENTS"),
        ("scaffold/standards/constitution.md", b"# Constitution"),
        ("scaffold/README.md", readme.as_bytes()),
    ];
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        for (path, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, path, data).expect("tar append");
        }
        builder.finish().expect("tar finish");
    }
    zstd::stream::encode_all(tar_buf.as_slice(), 1).expect("zstd encode")
}

fn make_signed_lc_validation_bundle(
    kp: &Ed25519KeyPair,
    pkg_bytes: &[u8],
    template_id: &str,
    version: &str,
) -> ValidationBundle {
    let package_sha256 = sha256_hex(pkg_bytes);
    let image_ref = "nginx:1.27-alpine".to_string();
    let image_digest = format!("sha256:{}", "a".repeat(64));
    let mut bundle = ValidationBundle {
        schema_version: "1.0".to_string(),
        template_id: template_id.to_string(),
        version: version.to_string(),
        package_sha256,
        package_blake3: None,
        level: TemplateValidationLevel::EnvLive,
        recipe_valid: true,
        parser_contract_version: "1.1".to_string(),
        host: BTreeMap::from([
            ("os".to_string(), "macos".to_string()),
            ("arch".to_string(), "aarch64".to_string()),
            ("engine".to_string(), "docker".to_string()),
            ("engine_version".to_string(), "27.0.0".to_string()),
        ]),
        smoke_results: vec![TemplateSmokeResult {
            service_id: "web".to_string(),
            passed: true,
            detail: Some("verified live smoke".to_string()),
            image_ref: Some(image_ref.clone()),
            image_digest: Some(image_digest.clone()),
            containers: vec![TemplateContainerEvidence {
                container_id: "b".repeat(64),
                compose_service: "web".to_string(),
                image_ref,
                image_digest,
            }],
            readiness: Some("docker_container_healthy".to_string()),
        }],
        created_at: Utc::now().to_rfc3339(),
        client_attestation: None,
        warnings: Vec::new(),
    };
    let msg = validation_attestation_message(&bundle).expect("attestation message");
    let sig = kp.sign(&msg);
    let key_id = sha256_hex(kp.public_key().as_ref());
    bundle.client_attestation = Some(format_validation_attestation(
        &key_id,
        &B64.encode(sig.as_ref()),
    ));
    bundle
}

// ============================================================================
// O01: Pure Node Licensing + Retired Seat SKU + Legacy v1/v2 Read-Only Certs
// ============================================================================

#[tokio::test]
async fn o01_pure_node_checkout_omits_seats_and_issues_node_only_license() {
    let srv = spawn_server("o01-pure-node").await;
    let client = http_client();
    let (_uid, tok) = register_user(&client, &srv.base, "buyer-node@example.com").await;

    // 1. Pure node checkout omitting seats -> flat 1-year node rate, seat_limit: null, license_model: node_only
    let co_resp = client
        .post(format!("{}/v1/fade/org-instances/checkout", srv.base))
        .bearer_auth(&tok)
        .json(&serde_json::json!({
            "org_instance_id": "oinst_pure_node_01",
            "sku": "org_instance_annual",
            "provider": "sandbox"
        }))
        .send()
        .await
        .expect("node checkout");
    assert_eq!(co_resp.status(), StatusCode::OK);
    let co: serde_json::Value = co_resp.json().await.expect("checkout json");
    assert_eq!(co["ok"], true);
    assert_eq!(co["sku"], "org_instance_annual");
    assert_eq!(co["license_model"], "node_only");
    assert_eq!(co["period_years"], 1);
    assert_eq!(co["amount_cents"], 100);
    assert!(co["seat_limit"].is_null());
    assert_eq!(co["buyer_grants_org_admin"], false);
    let order_id = co["order_id"].as_str().expect("order_id").to_string();

    // 2. Settle -> issues v2 node-only signed license with seat_limit: null and full included features
    let settle_resp = client
        .post(format!(
            "{}/v1/fade/org-instances/orders/{order_id}/settle",
            srv.base
        ))
        .bearer_auth(&tok)
        .json(&serde_json::json!({ "notification_id": "notif_pure_node_1" }))
        .send()
        .await
        .expect("settle node order");
    assert_eq!(settle_resp.status(), StatusCode::OK);
    let settled: serde_json::Value = settle_resp.json().await.expect("settle json");
    assert_eq!(settled["ok"], true);
    assert_eq!(settled["license_model"], "node_only");
    assert!(settled["seat_limit"].is_null());
    assert_eq!(settled["org_member_created"], false);
    assert_eq!(settled["signed_license"]["payload"]["schema_version"], 2);
    assert!(settled["signed_license"]["payload"]["seat_limit"].is_null());
    assert_eq!(
        settled["signed_license"]["payload"]["included_features"]
            .as_array()
            .expect("included_features")
            .len(),
        ORG_LICENSE_V2_INCLUDED_FEATURES.len()
    );

    // Cryptographically verify the issued license envelope using official signing public key
    let issued_cert: SignedOrgInstanceLicense =
        serde_json::from_value(settled["signed_license"].clone()).expect("parse signed_license");
    issued_cert
        .verify_signature(Some(&srv.state.official_template_public_key_b64()))
        .expect("node_only v2 cert Ed25519 signature must verify");
    assert_eq!(issued_cert.payload.seat_limit, None);

    // 3. Multi-year renewal (2 years) + ignored legacy seat_count param -> strictly flat node pricing (2 * 100)
    let renew_resp = client
        .post(format!("{}/v1/fade/org-instances/checkout", srv.base))
        .bearer_auth(&tok)
        .json(&serde_json::json!({
            "org_instance_id": "oinst_pure_node_01",
            "sku": "org_node",
            "period_years": 2,
            "license_action": "renew",
            "seat_count": 250,
            "provider": "sandbox"
        }))
        .send()
        .await
        .expect("node renew checkout");
    assert_eq!(renew_resp.status(), StatusCode::OK);
    let renew: serde_json::Value = renew_resp.json().await.expect("renew json");
    assert_eq!(renew["amount_cents"], 200);
    assert_eq!(renew["period_years"], 2);
    assert_eq!(renew["license_model"], "node_only");
    assert!(renew["seat_limit"].is_null());

    // 4. List buyer instances -> verifies node_only model & null seat_limit
    let listed: serde_json::Value = client
        .get(format!("{}/v1/fade/org-instances", srv.base))
        .bearer_auth(&tok)
        .send()
        .await
        .expect("list instances")
        .json()
        .await
        .expect("list json");
    let instances = listed["instances"].as_array().expect("instances array");
    assert_eq!(instances.len(), 1);
    assert_eq!(instances[0]["org_instance_id"], "oinst_pure_node_01");
    assert_eq!(instances[0]["license_model"], "node_only");
    assert!(instances[0]["seat_limit"].is_null());
}

#[tokio::test]
async fn o01_seat_addon_sku_retired_with_410_across_all_checkout_endpoints() {
    let srv = spawn_server("o01-seat-retired").await;
    let client = http_client();
    let (_uid, tok) = register_user(&client, &srv.base, "buyer-seat@example.com").await;

    // 1. /v1/fade/org-instances/checkout with org_seat_addon -> 410 FADE_SEAT_SKU_RETIRED
    let r1 = client
        .post(format!("{}/v1/fade/org-instances/checkout", srv.base))
        .bearer_auth(&tok)
        .json(&serde_json::json!({
            "org_instance_id": "oinst_retired_01",
            "sku": "org_seat_addon",
            "provider": "sandbox"
        }))
        .send()
        .await
        .expect("checkout org_seat_addon");
    assert_eq!(r1.status(), StatusCode::GONE);
    let j1: serde_json::Value = r1.json().await.expect("j1");
    assert_eq!(j1["code"], "FADE_SEAT_SKU_RETIRED");
    assert!(
        j1["error"]
            .as_str()
            .unwrap_or("")
            .contains("官网仅按独立组织后台节点授权，不再售卖成员席位配额")
    );

    // 2. /v1/fade/org-instances/seats/checkout -> 410 FADE_SEAT_SKU_RETIRED
    let r2 = client
        .post(format!("{}/v1/fade/org-instances/seats/checkout", srv.base))
        .bearer_auth(&tok)
        .json(&serde_json::json!({
            "org_instance_id": "oinst_retired_01",
            "seat_count": 10,
            "sku": "org_seat_addon",
            "provider": "sandbox"
        }))
        .send()
        .await
        .expect("seats checkout");
    assert_eq!(r2.status(), StatusCode::GONE);
    let j2: serde_json::Value = r2.json().await.expect("j2");
    assert_eq!(j2["code"], "FADE_SEAT_SKU_RETIRED");

    // 3. /v1/billing/checkout with org_seat_addon -> 410 FADE_SEAT_SKU_RETIRED
    let r3 = client
        .post(format!("{}/v1/billing/checkout", srv.base))
        .bearer_auth(&tok)
        .json(&serde_json::json!({
            "sku": "org_seat_addon",
            "provider": "sandbox"
        }))
        .send()
        .await
        .expect("billing checkout org_seat_addon");
    assert_eq!(r3.status(), StatusCode::GONE);
    let j3: serde_json::Value = r3.json().await.expect("j3");
    assert_eq!(j3["code"], "FADE_SEAT_SKU_RETIRED");
}

#[tokio::test]
async fn o01_legacy_v1_and_v2_seat_bound_certs_remain_readonly_verifiable() {
    let srv = spawn_server("o01-legacy-certs").await;
    let client = http_client();
    let (uid, tok) = register_user(&client, &srv.base, "legacy-holder@example.com").await;

    let now = Utc::now();
    let exp = (now + Duration::days(180)).to_rfc3339();
    let issued = now.to_rfc3339();

    // Sign a legacy v1 certificate (schema_version = 1, seat_limit = None, empty included_features)
    let v1_payload = OrgInstanceLicensePayload {
        schema_version: 1,
        license_id: "lic_legacy_v1".to_string(),
        order_id: "ord_legacy_v1".to_string(),
        org_instance_id: "oinst_legacy_v1".to_string(),
        organization_id: None,
        plan_sku: "org_instance_annual".to_string(),
        buyer_grants_org_admin: false,
        issued_at: issued.clone(),
        expires_at: exp.clone(),
        seat_limit: None,
        included_features: Vec::new(),
    };
    let v1_cert = SignedOrgInstanceLicense::sign_with_keypair(
        v1_payload,
        &srv.state.official_template_signing_key,
    )
    .expect("sign legacy v1");
    let v1_json = serde_json::to_string(&v1_cert).expect("v1 json");

    // Sign a legacy v2 seat-bound certificate (schema_version = 2, seat_limit = Some(15))
    let v2_payload = OrgInstanceLicensePayload {
        schema_version: 2,
        license_id: "lic_legacy_v2_seats".to_string(),
        order_id: "ord_legacy_v2_seats".to_string(),
        org_instance_id: "oinst_legacy_v2_seats".to_string(),
        organization_id: None,
        plan_sku: "org_instance_annual".to_string(),
        buyer_grants_org_admin: false,
        issued_at: issued.clone(),
        expires_at: exp.clone(),
        seat_limit: Some(15),
        included_features: ORG_LICENSE_V2_INCLUDED_FEATURES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };
    let v2_cert = SignedOrgInstanceLicense::sign_with_keypair(
        v2_payload,
        &srv.state.official_template_signing_key,
    )
    .expect("sign legacy v2");
    let v2_json = serde_json::to_string(&v2_cert).expect("v2 json");

    {
        let conn = srv.state.db.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, status, provider, created_at)
             VALUES (?1, ?2, 'org_instance_annual:oinst_legacy_v1', 100, 'USD', 'paid', 'sandbox', ?3)",
            params!["ord_legacy_v1", &uid, &issued],
        )
        .expect("insert legacy v1 order");
        conn.execute(
            "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, status, provider, created_at)
             VALUES (?1, ?2, 'org_instance_annual:oinst_legacy_v2_seats', 100, 'USD', 'paid', 'sandbox', ?3)",
            params!["ord_legacy_v2_seats", &uid, &issued],
        )
        .expect("insert legacy v2 order");
        conn.execute(
            "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, status, provider, created_at)
             VALUES (?1, ?2, 'org_seat_addon:oinst_legacy_v2_seats:15', 150, 'USD', 'paid', 'sandbox', ?3)",
            params!["ord_legacy_seat_addon", &uid, &issued],
        )
        .expect("insert legacy seat addon order");
        conn.execute(
            "INSERT INTO fade_org_instance_licenses (
                license_id, order_id, buyer_user_id, org_instance_id, status,
                signed_license_json, expires_at, renewed_count, seat_limit, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, 'issued', ?5, ?6, 0, NULL, ?7, ?7)",
            params![
                "lic_legacy_v1",
                "ord_legacy_v1",
                &uid,
                "oinst_legacy_v1",
                &v1_json,
                &exp,
                &issued
            ],
        )
        .expect("insert legacy v1 license");
        conn.execute(
            "INSERT INTO fade_org_instance_licenses (
                license_id, order_id, buyer_user_id, org_instance_id, status,
                signed_license_json, expires_at, renewed_count, seat_limit, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, 'activated', ?5, ?6, 1, 15, ?7, ?7)",
            params![
                "lic_legacy_v2_seats",
                "ord_legacy_v2_seats",
                &uid,
                "oinst_legacy_v2_seats",
                &v2_json,
                &exp,
                &issued
            ],
        )
        .expect("insert legacy v2 license");
    }

    // Read-only verification via GET /v1/fade/org-instances
    let listed: serde_json::Value = client
        .get(format!("{}/v1/fade/org-instances", srv.base))
        .bearer_auth(&tok)
        .send()
        .await
        .expect("list legacy instances")
        .json()
        .await
        .expect("list json");
    let instances = listed["instances"].as_array().expect("instances");
    assert_eq!(instances.len(), 2);

    let v1_row = instances
        .iter()
        .find(|i| i["license_id"] == "lic_legacy_v1")
        .expect("legacy v1 row");
    assert_eq!(v1_row["license_model"], "legacy_v1_node");
    assert_eq!(v1_row["legacy_readonly_verified"], true);
    assert!(v1_row["signed_license"].is_object());

    let v2_row = instances
        .iter()
        .find(|i| i["license_id"] == "lic_legacy_v2_seats")
        .expect("legacy v2 row");
    assert_eq!(v2_row["license_model"], "legacy_seat_bound");
    assert_eq!(v2_row["legacy_readonly_verified"], true);
    assert_eq!(v2_row["seat_limit"], 15);
    assert!(v2_row["signed_license"].is_object());

    // Historical ledger preserved untouched in reconciliation
    let recon: serde_json::Value = client
        .get(format!("{}/v1/billing/legacy-reconciliation", srv.base))
        .bearer_auth(&tok)
        .send()
        .await
        .expect("legacy reconciliation")
        .json()
        .await
        .expect("recon json");
    assert_eq!(recon["historical_records_preserved"], true);
    assert!(
        recon["legacy_seat_or_module_orders"]
            .as_array()
            .expect("legacy orders")
            .iter()
            .any(|o| o["order_id"] == "ord_legacy_seat_addon")
    );
    assert!(
        recon["fade_org_instance_orders"]
            .as_array()
            .expect("node orders")
            .iter()
            .any(|o| o["order_id"] == "ord_legacy_v1")
    );
}

// ============================================================================
// T09: Cut Off Org -> Official Online Template Submission (User Decision D3)
// ============================================================================

#[tokio::test]
async fn t09_org_public_submission_permanently_disabled_and_historical_rows_metadata_only() {
    let srv = spawn_server("t09-org-isolation").await;
    let client = http_client();
    let (_uid, tok) = register_user(&client, &srv.base, "org-submitter@example.com").await;

    // 1. POST /v1/fade/public-submissions -> 410 ORG_PUBLIC_SUBMISSION_DISABLED
    let r1 = client
        .post(format!("{}/v1/fade/public-submissions", srv.base))
        .bearer_auth(&tok)
        .json(&serde_json::json!({
            "org_instance_id": "oinst_private_01",
            "resource_kind": "template",
            "name": "Org Internal Kit",
            "version": "1.0.0",
            "org_admin_confirmed": true
        }))
        .send()
        .await
        .expect("post fade public submission");
    assert_eq!(r1.status(), StatusCode::GONE);
    let j1: serde_json::Value = r1.json().await.expect("j1");
    assert_eq!(j1["code"], "ORG_PUBLIC_SUBMISSION_DISABLED");
    assert!(
        j1["error"]
            .as_str()
            .unwrap_or("")
            .contains("组织私库与官网公共目录严格隔离，已永久关闭组织联网投稿通道")
    );

    // 2. Legacy alias POST /v1/org-templates/public-submissions -> 410 ORG_PUBLIC_SUBMISSION_DISABLED
    let r2 = client
        .post(format!("{}/v1/org-templates/public-submissions", srv.base))
        .bearer_auth(&tok)
        .json(&serde_json::json!({
            "org_instance_id": "oinst_private_01",
            "resource_kind": "template",
            "name": "Org Internal Kit",
            "version": "1.0.0",
            "org_admin_confirmed": true
        }))
        .send()
        .await
        .expect("post legacy alias public submission");
    assert_eq!(r2.status(), StatusCode::GONE);
    let j2: serde_json::Value = r2.json().await.expect("j2");
    assert_eq!(j2["code"], "ORG_PUBLIC_SUBMISSION_DISABLED");

    // 3. Admin approve/decide endpoints also disabled with 410 ORG_PUBLIC_SUBMISSION_DISABLED
    for path in [
        "/v1/admin/fade/public-submissions/psub_old_1/decide",
        "/v1/admin/org-templates/public-submissions/psub_old_1/decide",
    ] {
        let r = client
            .post(format!("{}{path}", srv.base))
            .header("X-Admin-Secret", "test-admin-secret-batch3")
            .json(&serde_json::json!({ "decision": "approve" }))
            .send()
            .await
            .expect("decide submission");
        assert_eq!(r.status(), StatusCode::GONE, "{path}");
        let j: serde_json::Value = r.json().await.expect("decide json");
        assert_eq!(j["code"], "ORG_PUBLIC_SUBMISSION_DISABLED");
    }

    // 4. Seed a historical archive row in fade_public_template_submissions
    let now = Utc::now().to_rfc3339();
    {
        let conn = srv.state.db.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO fade_public_template_submissions (
                submission_id, org_instance_id, source_org_template_id, name, resource_kind, version,
                status, bundle_json, org_signature_b64, org_public_key_b64,
                reviewed_by, published_public_template_id, created_at, updated_at
             ) VALUES (
                'psub_hist_01', 'oinst_hist_01', 'otpl_hist_01', 'Historical Org Template', 'template', '0.9.0',
                'approved', '{}', 'sig_hist', 'pub_hist',
                'legacy-admin', 'pubtpl_hist_01', ?1, ?1
             )",
            params![&now],
        )
        .expect("seed historical submission");
    }

    // 5. GET /v1/fade/public-submissions returns strictly read-only historical metadata
    let archive: serde_json::Value = client
        .get(format!("{}/v1/fade/public-submissions", srv.base))
        .send()
        .await
        .expect("get fade public submissions")
        .json()
        .await
        .expect("archive json");
    assert_eq!(archive["ok"], true);
    assert_eq!(archive["submission_channel_disabled"], true);
    assert_eq!(archive["historical_archive_only"], true);
    let rows = archive["submissions"].as_array().expect("submissions");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["name"], "Historical Org Template");
    assert_eq!(rows[0]["historical_metadata_only"], true);
    assert_eq!(rows[0]["downloadable"], false);
    assert_eq!(rows[0]["installable"], false);

    // 6. Never surfaced in live installable template catalog GET /v1/templates
    let catalog: serde_json::Value = client
        .get(format!("{}/v1/templates", srv.base))
        .send()
        .await
        .expect("get public templates")
        .json()
        .await
        .expect("catalog json");
    let templates = catalog["templates"].as_array().expect("templates");
    assert!(
        !templates
            .iter()
            .any(|t| t["name"] == "Historical Org Template" || t["id"] == "pubtpl_hist_01")
    );
}

// ============================================================================
// T08: Official Public Catalog 3-Role Governance (author -> reviewer -> publisher)
// ============================================================================

#[tokio::test]
async fn t08_official_template_three_role_governance_enforced() {
    let srv = spawn_server("t08-template-gov").await;
    let client = http_client();

    let (_author_id, author_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "author@wpmmcc.dev",
        "AuthorPass!2026",
        "template_author",
    )
    .await;
    let (_reviewer_id, reviewer_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "reviewer@wpmmcc.dev",
        "ReviewerPass!2026",
        "template_reviewer",
    )
    .await;
    let (_publisher_id, publisher_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "publisher@wpmmcc.dev",
        "PublisherPass!2026",
        "template_publisher",
    )
    .await;
    let (_billing_id, billing_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "billing@wpmmcc.dev",
        "BillingPass!2026",
        "billing_admin",
    )
    .await;

    // Verify /v1/admin/auth/me exposes exact governance roles
    for (tok, expected_role) in [
        (&author_tok, "template_author"),
        (&reviewer_tok, "template_reviewer"),
        (&publisher_tok, "template_publisher"),
        (&billing_tok, "billing_admin"),
    ] {
        let me: serde_json::Value = client
            .get(format!("{}/v1/admin/auth/me", srv.base))
            .bearer_auth(tok)
            .send()
            .await
            .expect("admin me")
            .json()
            .await
            .expect("me json");
        assert_eq!(me["role"], expected_role);
    }

    let pkg_bytes = make_spec_tplpkg("web", "gov-starter");
    let pkg_sha256 = sha256_hex(&pkg_bytes);
    let validation_bundle = make_signed_lc_validation_bundle(
        &srv.validation_kp,
        &pkg_bytes,
        "tpl-gov-starter",
        "1.0.0",
    );

    // 1. Billing admin strictly denied (403) across template governance endpoints
    let billing_list = client
        .get(format!("{}/v1/admin/templates", srv.base))
        .bearer_auth(&billing_tok)
        .send()
        .await
        .expect("billing list templates");
    assert_eq!(billing_list.status(), StatusCode::FORBIDDEN);

    let billing_create = client
        .post(format!("{}/v1/admin/templates", srv.base))
        .bearer_auth(&billing_tok)
        .json(&serde_json::json!({
            "slug": "billing-blocked",
            "name": "Billing Blocked",
            "profile": "web",
            "version": "1.0.0",
            "tplpkg_b64": B64.encode(&pkg_bytes),
            "validation_bundle": validation_bundle,
        }))
        .send()
        .await
        .expect("billing create");
    assert_eq!(billing_create.status(), StatusCode::FORBIDDEN);

    // 2. Author CANNOT directly create status='active' (403)
    let author_active_attempt = client
        .post(format!("{}/v1/admin/templates", srv.base))
        .bearer_auth(&author_tok)
        .json(&serde_json::json!({
            "slug": "gov-direct-active",
            "name": "Should Not Activate",
            "profile": "web",
            "version": "1.0.0",
            "status": "active",
            "tplpkg_b64": B64.encode(&pkg_bytes),
            "validation_bundle": validation_bundle,
        }))
        .send()
        .await
        .expect("author direct active attempt");
    assert_eq!(author_active_attempt.status(), StatusCode::FORBIDDEN);

    // 3. Author creates draft (defaults to status='draft', NOT active!)
    let draft_resp = client
        .post(format!("{}/v1/admin/templates", srv.base))
        .bearer_auth(&author_tok)
        .json(&serde_json::json!({
            "slug": "gov-official-web",
            "name": "Governed Official Web Starter",
            "profile": "web",
            "version": "1.0.0",
            "primary_category": "app-backend",
            "category": "fullstack",
            "tplpkg_b64": B64.encode(&pkg_bytes),
            "validation_bundle": validation_bundle,
        }))
        .send()
        .await
        .expect("author create draft");
    let draft_status = draft_resp.status();
    let draft: serde_json::Value = draft_resp.json().await.expect("draft json");
    assert_eq!(draft_status, StatusCode::OK, "draft body: {draft}");
    let tpl_id = draft["template_id"].as_str().expect("template_id").to_string();
    assert_eq!(draft["status"], "draft");
    assert_eq!(draft["review_status"], "draft");
    assert_eq!(draft["submitted_by"], "author@wpmmcc.dev");

    // Draft is NOT visible in public catalog and NOT acquirable
    let pub_list_1: serde_json::Value = client
        .get(format!("{}/v1/templates", srv.base))
        .send()
        .await
        .expect("public list 1")
        .json()
        .await
        .expect("list 1 json");
    assert!(
        !pub_list_1["templates"]
            .as_array()
            .expect("templates")
            .iter()
            .any(|t| t["id"] == tpl_id)
    );
    let acq_draft = client
        .post(format!("{}/v1/templates/{tpl_id}/acquire", srv.base))
        .send()
        .await
        .expect("acquire draft");
    assert_eq!(acq_draft.status(), StatusCode::FORBIDDEN);

    // 4. Author submits draft for review -> pending_review
    let submit_resp = client
        .post(format!(
            "{}/v1/admin/templates/{tpl_id}/submit-review",
            srv.base
        ))
        .bearer_auth(&author_tok)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("submit for review");
    assert_eq!(submit_resp.status(), StatusCode::OK);
    let submit_json: serde_json::Value = submit_resp.json().await.expect("submit json");
    assert_eq!(submit_json["status"], "pending_review");

    // 5. Reviewer CANNOT author templates (403) and CANNOT publish directly (403)
    let rev_create = client
        .post(format!("{}/v1/admin/templates", srv.base))
        .bearer_auth(&reviewer_tok)
        .json(&serde_json::json!({
            "slug": "rev-blocked",
            "name": "Reviewer Cannot Author",
            "profile": "web",
            "version": "1.0.0",
            "tplpkg_b64": B64.encode(&pkg_bytes),
            "validation_bundle": validation_bundle,
        }))
        .send()
        .await
        .expect("reviewer create");
    assert_eq!(rev_create.status(), StatusCode::FORBIDDEN);

    let rev_publish = client
        .post(format!("{}/v1/admin/templates/{tpl_id}/publish", srv.base))
        .bearer_auth(&reviewer_tok)
        .json(&serde_json::json!({
            "expected_sha256": pkg_sha256,
            "expected_version": "1.0.0"
        }))
        .send()
        .await
        .expect("reviewer publish");
    assert_eq!(rev_publish.status(), StatusCode::FORBIDDEN);

    // 6. Self-review strictly blocked (403 SELF_REVIEW_FORBIDDEN)
    let self_pkg = make_spec_tplpkg("web", "self-review-check");
    let self_bundle = make_signed_lc_validation_bundle(
        &srv.validation_kp,
        &self_pkg,
        "tpl-self-review-check",
        "1.0.0",
    );
    let self_draft: serde_json::Value = client
        .post(format!("{}/v1/admin/templates", srv.base))
        .header("X-Admin-Secret", "test-admin-secret-batch3")
        .json(&serde_json::json!({
            "slug": "self-review-tpl",
            "name": "Self Review Test",
            "profile": "web",
            "version": "1.0.0",
            "status": "pending_review",
            "tplpkg_b64": B64.encode(&self_pkg),
            "validation_bundle": self_bundle,
        }))
        .send()
        .await
        .expect("super admin draft")
        .json()
        .await
        .expect("self draft json");
    let self_tpl_id = self_draft["template_id"].as_str().expect("self tpl id");
    let self_rev = client
        .post(format!(
            "{}/v1/admin/templates/{self_tpl_id}/review",
            srv.base
        ))
        .header("X-Admin-Secret", "test-admin-secret-batch3")
        .json(&serde_json::json!({ "action": "approve" }))
        .send()
        .await
        .expect("self review attempt");
    assert_eq!(self_rev.status(), StatusCode::FORBIDDEN);
    let self_rev_json: serde_json::Value = self_rev.json().await.expect("self rev json");
    assert_eq!(self_rev_json["code"], "SELF_REVIEW_FORBIDDEN");

    // 7. Reject requires non-empty reason (400), succeeds with reason -> rejected, author can resubmit
    let reject_empty = client
        .post(format!("{}/v1/admin/templates/{tpl_id}/review", srv.base))
        .bearer_auth(&reviewer_tok)
        .json(&serde_json::json!({ "action": "reject", "reason": "   " }))
        .send()
        .await
        .expect("reject empty");
    assert_eq!(reject_empty.status(), StatusCode::BAD_REQUEST);

    let reject_ok = client
        .post(format!("{}/v1/admin/templates/{tpl_id}/review", srv.base))
        .bearer_auth(&reviewer_tok)
        .json(&serde_json::json!({
            "action": "reject",
            "reason": "补充许可证说明后重新提交"
        }))
        .send()
        .await
        .expect("reject with reason");
    assert_eq!(reject_ok.status(), StatusCode::OK);
    let reject_json: serde_json::Value = reject_ok.json().await.expect("reject json");
    assert_eq!(reject_json["status"], "rejected");

    let resubmit = client
        .post(format!(
            "{}/v1/admin/templates/{tpl_id}/submit-review",
            srv.base
        ))
        .bearer_auth(&author_tok)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("resubmit");
    assert_eq!(resubmit.status(), StatusCode::OK);

    // 8. Independent reviewer approves -> approved_pending_publish (NOT active!)
    let approve_resp = client
        .post(format!("{}/v1/admin/templates/{tpl_id}/review", srv.base))
        .bearer_auth(&reviewer_tok)
        .json(&serde_json::json!({ "action": "approve" }))
        .send()
        .await
        .expect("reviewer approve");
    assert_eq!(approve_resp.status(), StatusCode::OK);
    let approve_json: serde_json::Value = approve_resp.json().await.expect("approve json");
    assert_eq!(approve_json["status"], "approved_pending_publish");
    assert_eq!(approve_json["requires_publisher_release"], true);
    assert_eq!(approve_json["reviewed_by"], "reviewer@wpmmcc.dev");
    assert_eq!(approve_json["approved_sha256"], pkg_sha256);
    assert_eq!(approve_json["approved_version"], "1.0.0");

    // Still NOT live in public catalog until Publisher explicitly releases!
    let pub_list_2: serde_json::Value = client
        .get(format!("{}/v1/templates", srv.base))
        .send()
        .await
        .expect("public list 2")
        .json()
        .await
        .expect("list 2 json");
    assert!(
        !pub_list_2["templates"]
            .as_array()
            .expect("templates")
            .iter()
            .any(|t| t["id"] == tpl_id)
    );
    let acq_pending_pub = client
        .post(format!("{}/v1/templates/{tpl_id}/acquire", srv.base))
        .send()
        .await
        .expect("acquire approved_pending_publish");
    assert_eq!(acq_pending_pub.status(), StatusCode::FORBIDDEN);

    // 9. Publisher rejects missing digest (400) and mismatched digest (409), publishes verified digest -> active
    let pub_missing = client
        .post(format!("{}/v1/admin/templates/{tpl_id}/publish", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("publish missing digest");
    assert_eq!(pub_missing.status(), StatusCode::BAD_REQUEST);

    let pub_wrong_sha = client
        .post(format!("{}/v1/admin/templates/{tpl_id}/publish", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&serde_json::json!({
            "expected_sha256": "0".repeat(64),
            "expected_version": "1.0.0"
        }))
        .send()
        .await
        .expect("publish wrong sha");
    assert_eq!(pub_wrong_sha.status(), StatusCode::CONFLICT);

    // Billing admin also strictly denied on publish
    let billing_pub = client
        .post(format!("{}/v1/admin/templates/{tpl_id}/publish", srv.base))
        .bearer_auth(&billing_tok)
        .json(&serde_json::json!({
            "expected_sha256": pkg_sha256,
            "expected_version": "1.0.0"
        }))
        .send()
        .await
        .expect("billing publish");
    assert_eq!(billing_pub.status(), StatusCode::FORBIDDEN);

    let pub_ok = client
        .post(format!("{}/v1/admin/templates/{tpl_id}/publish", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&serde_json::json!({
            "expected_sha256": pkg_sha256,
            "expected_version": "1.0.0",
            "reason": "核验 SHA256 通过，正式上架"
        }))
        .send()
        .await
        .expect("publisher release");
    assert_eq!(pub_ok.status(), StatusCode::OK);
    let pub_json: serde_json::Value = pub_ok.json().await.expect("pub json");
    assert_eq!(pub_json["status"], "active");
    assert_eq!(pub_json["published_by"], "publisher@wpmmcc.dev");

    // Now visible & acquirable in public catalog!
    let pub_list_3: serde_json::Value = client
        .get(format!("{}/v1/templates", srv.base))
        .send()
        .await
        .expect("public list 3")
        .json()
        .await
        .expect("list 3 json");
    assert!(
        pub_list_3["templates"]
            .as_array()
            .expect("templates")
            .iter()
            .any(|t| t["id"] == tpl_id)
    );
    let acq_live = client
        .post(format!("{}/v1/templates/{tpl_id}/acquire", srv.base))
        .send()
        .await
        .expect("acquire live");
    assert_eq!(acq_live.status(), StatusCode::OK);

    // 10. Publisher emergency delist/suspend hides template immediately
    let delist = client
        .post(format!("{}/v1/admin/templates/{tpl_id}/suspend", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&serde_json::json!({ "reason": "紧急安全下架演练" }))
        .send()
        .await
        .expect("publisher suspend");
    assert_eq!(delist.status(), StatusCode::OK);

    let pub_list_4: serde_json::Value = client
        .get(format!("{}/v1/templates", srv.base))
        .send()
        .await
        .expect("public list 4")
        .json()
        .await
        .expect("list 4 json");
    assert!(
        !pub_list_4["templates"]
            .as_array()
            .expect("templates")
            .iter()
            .any(|t| t["id"] == tpl_id)
    );
}

#[tokio::test]
async fn t08_official_catalog_oss_three_role_governance_enforced() {
    let srv = spawn_server("t08-catalog-gov").await;
    let client = http_client();

    let (_a_id, author_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "cat-author@wpmmcc.dev",
        "CatAuthor!2026",
        "template_author",
    )
    .await;
    let (_r_id, reviewer_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "cat-reviewer@wpmmcc.dev",
        "CatReviewer!2026",
        "template_reviewer",
    )
    .await;
    let (_p_id, publisher_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "cat-publisher@wpmmcc.dev",
        "CatPublisher!2026",
        "template_publisher",
    )
    .await;
    let (_b_id, billing_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "cat-billing@wpmmcc.dev",
        "CatBilling!2026",
        "billing_admin",
    )
    .await;

    let snap_before: serde_json::Value = client
        .get(format!("{}/v1/meta/catalog/snapshot", srv.base))
        .send()
        .await
        .expect("snapshot before")
        .json()
        .await
        .expect("snap before json");
    let seq_before = snap_before["sequence"].as_u64().expect("seq before");

    // Billing admin denied on catalog endpoints
    let billing_oss = client
        .get(format!("{}/v1/admin/catalog/oss", srv.base))
        .bearer_auth(&billing_tok)
        .send()
        .await
        .expect("billing oss");
    assert_eq!(billing_oss.status(), StatusCode::FORBIDDEN);

    // Author forbidden from passing status='active'
    let author_active = client
        .post(format!("{}/v1/admin/catalog/oss", srv.base))
        .bearer_auth(&author_tok)
        .json(&serde_json::json!({
            "name": "acme/governed-agent",
            "url": "https://github.com/acme/governed-agent",
            "primary_category": "ai-agents",
            "delivery_form": "deployable_service",
            "description": "Governed open-source agent runtime",
            "status": "active"
        }))
        .send()
        .await
        .expect("author active oss");
    assert_eq!(author_active.status(), StatusCode::FORBIDDEN);

    // Author creates draft OSS item
    let draft_oss: serde_json::Value = client
        .post(format!("{}/v1/admin/catalog/oss", srv.base))
        .bearer_auth(&author_tok)
        .json(&serde_json::json!({
            "name": "acme/governed-agent",
            "url": "https://github.com/acme/governed-agent",
            "primary_category": "ai-agents",
            "delivery_form": "deployable_service",
            "description": "Governed open-source agent runtime"
        }))
        .send()
        .await
        .expect("author draft oss")
        .json()
        .await
        .expect("draft oss json");
    assert_eq!(draft_oss["status"], "draft");
    let oss_id = draft_oss["id"].as_i64().expect("oss id");

    // Author submits for review
    let sub_oss = client
        .post(format!(
            "{}/v1/admin/official-catalog/oss/{oss_id}/submit-review",
            srv.base
        ))
        .bearer_auth(&author_tok)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("submit oss");
    assert_eq!(sub_oss.status(), StatusCode::OK);

    // Independent reviewer approves -> approved_pending_publish, snapshot sequence NOT bumped
    let rev_oss: serde_json::Value = client
        .post(format!(
            "{}/v1/admin/official-catalog/oss/{oss_id}/review",
            srv.base
        ))
        .bearer_auth(&reviewer_tok)
        .json(&serde_json::json!({ "action": "approve" }))
        .send()
        .await
        .expect("review oss")
        .json()
        .await
        .expect("review oss json");
    assert_eq!(rev_oss["status"], "approved_pending_publish");
    let approved_sha = rev_oss["approved_sha256"]
        .as_str()
        .expect("approved_sha256")
        .to_string();

    let snap_mid: serde_json::Value = client
        .get(format!("{}/v1/meta/catalog/snapshot", srv.base))
        .send()
        .await
        .expect("snapshot mid")
        .json()
        .await
        .expect("snap mid json");
    assert_eq!(snap_mid["sequence"].as_u64(), Some(seq_before));
    assert!(
        !snap_mid["oss_items"]
            .as_array()
            .expect("oss_items")
            .iter()
            .any(|it| it["id"] == oss_id)
    );

    // Reviewer cannot publish directly (403)
    let rev_pub = client
        .post(format!(
            "{}/v1/admin/official-catalog/oss/{oss_id}/publish",
            srv.base
        ))
        .bearer_auth(&reviewer_tok)
        .json(&serde_json::json!({ "expected_sha256": approved_sha }))
        .send()
        .await
        .expect("reviewer publish oss");
    assert_eq!(rev_pub.status(), StatusCode::FORBIDDEN);

    // Publisher fails on wrong digest (409), succeeds on exact digest -> active + sequence bump
    let bad_pub = client
        .post(format!(
            "{}/v1/admin/official-catalog/oss/{oss_id}/publish",
            srv.base
        ))
        .bearer_auth(&publisher_tok)
        .json(&serde_json::json!({ "expected_sha256": "f".repeat(64) }))
        .send()
        .await
        .expect("bad digest publish");
    assert_eq!(bad_pub.status(), StatusCode::CONFLICT);

    let ok_pub: serde_json::Value = client
        .post(format!(
            "{}/v1/admin/official-catalog/oss/{oss_id}/publish",
            srv.base
        ))
        .bearer_auth(&publisher_tok)
        .json(&serde_json::json!({ "expected_sha256": approved_sha }))
        .send()
        .await
        .expect("publisher release oss")
        .json()
        .await
        .expect("ok pub json");
    assert_eq!(ok_pub["status"], "active");
    assert!(ok_pub["sequence"].as_u64().unwrap_or(0) > seq_before);

    let snap_after: serde_json::Value = client
        .get(format!("{}/v1/meta/catalog/snapshot", srv.base))
        .send()
        .await
        .expect("snapshot after")
        .json()
        .await
        .expect("snap after json");
    assert!(
        snap_after["oss_items"]
            .as_array()
            .expect("oss_items")
            .iter()
            .any(|it| it["id"] == oss_id)
    );

    // Publisher emergency delist removes item from live snapshot
    let delist_oss: serde_json::Value = client
        .post(format!(
            "{}/v1/admin/official-catalog/oss/{oss_id}/publish",
            srv.base
        ))
        .bearer_auth(&publisher_tok)
        .json(&serde_json::json!({ "action": "delist", "reason": "上游仓库归档下架" }))
        .send()
        .await
        .expect("delist oss")
        .json()
        .await
        .expect("delist json");
    assert_eq!(delist_oss["status"], "delisted");

    let snap_delisted: serde_json::Value = client
        .get(format!("{}/v1/meta/catalog/snapshot", srv.base))
        .send()
        .await
        .expect("snapshot delisted")
        .json()
        .await
        .expect("snap delisted json");
    assert!(
        !snap_delisted["oss_items"]
            .as_array()
            .expect("oss_items")
            .iter()
            .any(|it| it["id"] == oss_id)
    );
}

// ============================================================================
// O04: Legacy Cloud Organization Read-Only Migration
// ============================================================================

#[tokio::test]
async fn o04_legacy_cloud_org_creation_retired_410_and_readonly_gets_preserved() {
    let srv = spawn_server("o04-legacy-org").await;
    let client = http_client();
    let (owner_uid, owner_tok) =
        register_user(&client, &srv.base, "legacy-org-owner@example.com").await;

    // 1. POST /v1/organizations -> 410 LEGACY_CLOUD_ORG_MIGRATED
    let create_resp = client
        .post(format!("{}/v1/organizations", srv.base))
        .bearer_auth(&owner_tok)
        .json(&serde_json::json!({ "name": "New Cloud Org", "slug": "new-cloud-org" }))
        .send()
        .await
        .expect("post legacy org");
    assert_eq!(create_resp.status(), StatusCode::GONE);
    let create_json: serde_json::Value = create_resp.json().await.expect("create org json");
    assert_eq!(create_json["code"], "LEGACY_CLOUD_ORG_MIGRATED");
    assert!(create_json["error"].as_str().unwrap_or("").contains("org-server"));

    // 2. Seed historical legacy cloud org + member and verify GET endpoints remain read-only
    let now = Utc::now().to_rfc3339();
    {
        let conn = srv.state.db.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO organizations (id, slug, name, owner_user_id, created_at)
             VALUES ('org_hist_01', 'hist-corp', 'Historical Corp', ?1, ?2)",
            params![&owner_uid, &now],
        )
        .expect("seed org");
        conn.execute(
            "INSERT INTO org_members (org_id, user_id, role, joined_at)
             VALUES ('org_hist_01', ?1, 'owner', ?2)",
            params![&owner_uid, &now],
        )
        .expect("seed member");
    }

    let orgs: serde_json::Value = client
        .get(format!("{}/v1/organizations", srv.base))
        .bearer_auth(&owner_tok)
        .send()
        .await
        .expect("get orgs")
        .json()
        .await
        .expect("orgs json");
    assert_eq!(orgs["ok"], true);
    assert_eq!(orgs["legacy_readonly_migration"], true);
    assert_eq!(orgs["organizations"].as_array().expect("orgs").len(), 1);
    assert_eq!(orgs["organizations"][0]["org_id"], "org_hist_01");

    let members: serde_json::Value = client
        .get(format!("{}/v1/organizations/org_hist_01/members", srv.base))
        .bearer_auth(&owner_tok)
        .send()
        .await
        .expect("get members")
        .json()
        .await
        .expect("members json");
    assert_eq!(members["ok"], true);
    assert_eq!(members["legacy_readonly_migration"], true);
    assert_eq!(members["members"].as_array().expect("members").len(), 1);
}

#[tokio::test]
async fn w01_purchase_alias_migrate_rebind_mock_third_party_and_unconditional_ed25519_activate() {
    let dir = TempTestDir::new("w01-mock-third-party");
    let db = CloudDb::open_in_memory().expect("open in-memory db");
    let state = CloudState::new(
        db,
        dir.0.join("storage"),
        "test-billing-secret-w01".to_string(),
        "test-internal-secret-w01".to_string(),
        "test-cdn-secret-w01".to_string(),
        "test-admin-secret-w01".to_string(),
    )
    .expect("build cloud state")
    .with_allow_mock_checkout_fallback(false)
    .with_allow_mock_third_party(true)
    .with_rate_limit_per_min(10_000);

    // Ensure strict prod-readiness flag `allow_mock_checkout_fallback` remains false while `mock_checkout_enabled()` is true!
    assert!(!state.allow_mock_checkout_fallback);
    assert!(state.allow_mock_third_party);
    assert!(state.mock_checkout_enabled());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = build_router(state.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = http_client();
    let (_uid, buyer_tok) = register_user(&client, &base, "w01-buyer@example.com").await;

    // 1. /health, /v1/fade/releases/catalog, and /v1/fade/org-instances expose mock_checkout_enabled: true
    let health: serde_json::Value = client
        .get(format!("{base}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["mock_checkout_enabled"], true);

    let rel_cat: serde_json::Value = client
        .get(format!("{base}/v1/fade/releases/catalog"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rel_cat["mock_checkout_enabled"], true);

    let inst_empty: serde_json::Value = client
        .get(format!("{base}/v1/fade/org-instances"))
        .bearer_auth(&buyer_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(inst_empty["mock_checkout_enabled"], true);

    // 2. license_action="purchase" normalized to "new" + mock "stripe" provider succeeds
    let co_old: serde_json::Value = client
        .post(format!("{base}/v1/fade/org-instances/checkout"))
        .bearer_auth(&buyer_tok)
        .json(&serde_json::json!({
            "org_instance_id": "oinst_old_01",
            "provider": "stripe",
            "license_action": "purchase",
            "period_years": 1
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(co_old["license_action"], "new");
    assert_eq!(co_old["provider"], "stripe");
    assert_eq!(co_old["currency"], "USD");
    let ord_old = co_old["order_id"].as_str().unwrap();

    let set_old: serde_json::Value = client
        .post(format!("{base}/v1/fade/org-instances/orders/{ord_old}/settle"))
        .bearer_auth(&buyer_tok)
        .json(&serde_json::json!({ "notification_id": "notif_w01_old" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let old_lic_id = set_old["license_id"].as_str().unwrap().to_string();

    // Activate oinst_old_01
    let rng = SystemRandom::new();
    let old_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let old_kp = Ed25519KeyPair::from_pkcs8(old_pkcs8.as_ref()).unwrap();
    let old_chal = format!("wpmmcc-activate-v1:{old_lic_id}:oinst_old_01");
    let act_old = client
        .post(format!("{base}/v1/fade/org-instances/activate"))
        .bearer_auth(&buyer_tok)
        .json(&serde_json::json!({
            "license_id": old_lic_id,
            "org_instance_id": "oinst_old_01",
            "org_public_key_b64": B64.encode(old_kp.public_key().as_ref()),
            "activation_signature_b64": B64.encode(old_kp.sign(old_chal.as_bytes()).as_ref())
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(act_old.status(), StatusCode::OK);

    // 3. Migrate rebind from oinst_old_01 -> oinst_new_02 using mock "alipay" (CNY)
    let co_mig: serde_json::Value = client
        .post(format!("{base}/v1/fade/org-instances/checkout"))
        .bearer_auth(&buyer_tok)
        .json(&serde_json::json!({
            "org_instance_id": "oinst_new_02",
            "source_org_instance_id": "oinst_old_01",
            "provider": "alipay",
            "license_action": "migrate",
            "period_years": 2
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(co_mig["license_action"], "migrate");
    assert_eq!(co_mig["source_org_instance_id"], "oinst_old_01");
    assert_eq!(co_mig["provider"], "alipay");
    assert_eq!(co_mig["currency"], "CNY");
    let ord_mig = co_mig["order_id"].as_str().unwrap();

    let set_mig: serde_json::Value = client
        .post(format!("{base}/v1/fade/org-instances/orders/{ord_mig}/settle"))
        .bearer_auth(&buyer_tok)
        .json(&serde_json::json!({ "notification_id": "notif_w01_mig" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(set_mig["event_kind"], "migrated");
    assert_eq!(set_mig["org_instance_id"], "oinst_new_02");
    assert_eq!(set_mig["source_org_instance_id"], "oinst_old_01");
    let new_lic: SignedOrgInstanceLicense =
        serde_json::from_value(set_mig["signed_license"].clone()).unwrap();
    new_lic
        .verify_signature(Some(&new_lic.issuer_public_key_b64))
        .expect("valid migrated Ed25519 license");
    assert_eq!(new_lic.payload.org_instance_id, "oinst_new_02");

    // Verify oinst_old_01 is now migrated_superseded and refund-status reports superseded
    let listed: serde_json::Value = client
        .get(format!("{base}/v1/fade/org-instances"))
        .bearer_auth(&buyer_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rows = listed["instances"].as_array().unwrap();
    let old_row = rows.iter().find(|r| r["org_instance_id"] == "oinst_old_01").unwrap();
    let new_row = rows.iter().find(|r| r["org_instance_id"] == "oinst_new_02").unwrap();
    assert_eq!(old_row["status"], "migrated_superseded");
    assert_eq!(new_row["status"], "issued");

    let old_status: wpmmcc_protocol::LicenseRefundStatus = client
        .post(format!("{base}/v1/fade/org-instances/refund-status"))
        .json(&serde_json::json!({
            "nonce": "0123456789abcdef0123456789abcdef",
            "signed_license": set_old["signed_license"]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(old_status.refunded);

    let new_status: wpmmcc_protocol::LicenseRefundStatus = client
        .post(format!("{base}/v1/fade/org-instances/refund-status"))
        .json(&serde_json::json!({
            "nonce": "fedcba9876543210fedcba9876543210",
            "signed_license": set_mig["signed_license"]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!new_status.refunded);

    // 4. Even when BOTH mock flags are disabled, cryptographic Ed25519 /activate MUST still succeed!
    let strict_state = state
        .clone()
        .with_allow_mock_checkout_fallback(false)
        .with_allow_mock_third_party(false);
    assert!(!strict_state.mock_checkout_enabled());
    let strict_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let strict_base = format!("http://{}", strict_listener.local_addr().unwrap());
    let strict_router = build_router(strict_state);
    let strict_handle = tokio::spawn(async move {
        let _ = axum::serve(strict_listener, strict_router).await;
    });

    let blocked_co = client
        .post(format!("{strict_base}/v1/fade/org-instances/checkout"))
        .bearer_auth(&buyer_tok)
        .json(&serde_json::json!({
            "org_instance_id": "oinst_blocked",
            "provider": "sandbox"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_co.status(), StatusCode::FORBIDDEN);

    let new_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let new_kp = Ed25519KeyPair::from_pkcs8(new_pkcs8.as_ref()).unwrap();
    let new_chal = format!(
        "wpmmcc-activate-v1:{}:oinst_new_02",
        new_lic.payload.license_id
    );
    let strict_act = client
        .post(format!("{strict_base}/v1/fade/org-instances/activate"))
        .bearer_auth(&buyer_tok)
        .json(&serde_json::json!({
            "license_id": new_lic.payload.license_id,
            "org_instance_id": "oinst_new_02",
            "org_public_key_b64": B64.encode(new_kp.public_key().as_ref()),
            "activation_signature_b64": B64.encode(new_kp.sign(new_chal.as_bytes()).as_ref())
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(strict_act.status(), StatusCode::OK);
    let strict_act_json: serde_json::Value = strict_act.json().await.unwrap();
    assert_eq!(strict_act_json["status"], "activated");

    handle.abort();
    strict_handle.abort();
}

#[tokio::test]
async fn w03_review_pool_three_role_promote_to_publish_no_409_and_status_bypass_blocked() {
    let srv = spawn_server("w03-review-pool-gov").await;
    let client = http_client();

    let (_author_id, author_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "w03-author@wpmmcc.dev",
        "AuthorPass!2026",
        "template_author",
    )
    .await;
    let (_reviewer_id, reviewer_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "w03-reviewer@wpmmcc.dev",
        "ReviewerPass!2026",
        "template_reviewer",
    )
    .await;
    let (_publisher_id, publisher_tok) = create_and_login_admin(
        &client,
        &srv.base,
        "w03-publisher@wpmmcc.dev",
        "PublisherPass!2026",
        "template_publisher",
    )
    .await;

    // Seed pending OSS & Skill rows in fade_catalog_review_v1
    {
        let conn = srv.state.db.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO fade_catalog_review_v1 (
                source, ordinal, original_id, name, kind, slug, canonical_url, disposition, reason, matched_source
             ) VALUES
                ('oss', 9001, 'oss_9001', 'acme/review-pool-crm', 'repo', 'acme-review-pool-crm', 'https://github.com/acme/review-pool-crm', 'pending', 'pending_manual_review', ''),
                ('skill', 9002, 'sk_9002', 'Acme Review Pool MCP', 'mcp_http', 'acme-review-pool-mcp', 'https://github.com/acme/review-pool-mcp', 'pending', 'pending_manual_review', '')",
            [],
        )
        .expect("seed review pool");
    }

    // 1. template_publisher CANNOT directly promote unapproved review-pool items (403 FORBIDDEN)
    let pub_promote_blocked = client
        .post(format!("{}/v1/admin/catalog/review-pool/oss/9001/promote", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&serde_json::json!({ "primary_category": "app-backend" }))
        .send()
        .await
        .unwrap();
    assert_eq!(pub_promote_blocked.status(), StatusCode::FORBIDDEN);

    // 2. A strict request must name everything the public card shows.
    let promote_oss = |body: serde_json::Value| {
        client
            .post(format!("{}/v1/admin/catalog/review-pool/oss/9001/promote", srv.base))
            .bearer_auth(&reviewer_tok)
            .json(&body)
            .send()
    };
    let incomplete = promote_oss(serde_json::json!({
        "primary_category": "app-backend",
        "require_complete": true
    }))
    .await
    .unwrap();
    assert_eq!(incomplete.status(), StatusCode::BAD_REQUEST);

    // A dry run validates and returns the digest, but writes nothing.
    let mut oss_body = serde_json::json!({
        "name": "Acme CRM",
        "description": "可自行部署的客户管理系统，支持线索、合同与回款跟踪。",
        "primary_category": "app-backend",
        "subcategory": "crm",
        "tags": ["crm", "self-hosted"],
        "license": "AGPL-3.0-or-later",
        "source_url": "https://github.com/acme/review-pool-crm",
        "delivery_form": "deployable_service",
        "homepage": "https://acme.dev/crm",
        "lang": "TypeScript",
        "tier": "L2",
        "recommended_preset": "web-fullstack",
        "default_port": 3010,
        "health_path": "/healthz",
        "review_note": "README 与 LICENSE 已核对",
        "require_complete": true,
        "dry_run": true
    });
    let dry_oss: serde_json::Value = promote_oss(oss_body.clone())
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dry_oss["status"], "dry_run");
    {
        let conn = srv.state.db.conn.lock().expect("db lock");
        let written: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM official_oss_catalog WHERE url='https://github.com/acme/review-pool-crm'",
                [],
                |r| r.get(0),
            )
            .expect("count promoted oss");
        assert_eq!(written, 0);
        let disposition: String = conn
            .query_row(
                "SELECT disposition FROM fade_catalog_review_v1 WHERE source='oss' AND ordinal=9001",
                [],
                |r| r.get(0),
            )
            .expect("read pool disposition");
        assert_eq!(disposition, "pending");
    }

    // template_reviewer promotes OSS & Skill -> approved_pending_publish with approved_version="1.0.0"
    oss_body["dry_run"] = serde_json::json!(false);
    let rev_oss: serde_json::Value = promote_oss(oss_body)
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rev_oss["status"], "approved_pending_publish");
    assert_eq!(rev_oss["approved_version"], "1.0.0");
    assert_eq!(rev_oss["digest_sha256"], dry_oss["digest_sha256"]);
    assert_eq!(rev_oss["defaulted_fields"], serde_json::json!([]));
    let promoted_oss_id = rev_oss["promoted_id"].as_str().unwrap();
    let promoted_oss_sha = rev_oss["digest_sha256"].as_str().unwrap();

    let rev_sk: serde_json::Value = client
        .post(format!("{}/v1/admin/catalog/review-pool/skill/9002/promote", srv.base))
        .bearer_auth(&reviewer_tok)
        .json(&serde_json::json!({
            "name": "Acme 商品接口",
            "description": "把 Acme 店铺的商品与订单数据提供给智能体查询。",
            "primary_category": "ai-agents",
            "subcategory": "mcp-server",
            "tags": ["mcp", "ecommerce"],
            "license": "MIT",
            "source_url": "https://github.com/acme/review-pool-mcp",
            "publisher": "Acme",
            "source_tier": "official_vendor",
            "install_cmd": "https://mcp.acme.dev/mcp",
            "compatible_agents": ["claude-code", "codex", "cursor"],
            "require_complete": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rev_sk["status"], "approved_pending_publish");
    assert_eq!(rev_sk["approved_version"], "1.0.0");
    let promoted_sk_id = rev_sk["promoted_id"].as_str().unwrap();
    let promoted_sk_sha = rev_sk["digest_sha256"].as_str().unwrap();

    // 3. template_publisher publishes BOTH with expected_version="1.0.0" -> 200 OK (NO 409 deadlock!)
    let pub_oss: serde_json::Value = client
        .post(format!(
            "{}/v1/admin/official-catalog/oss/{promoted_oss_id}/publish",
            srv.base
        ))
        .bearer_auth(&publisher_tok)
        .json(&serde_json::json!({
            "action": "publish",
            "expected_version": "1.0.0",
            "expected_sha256": promoted_oss_sha
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pub_oss["status"], "active");
    assert_eq!(pub_oss["id"], promoted_oss_id);
    assert_eq!(pub_oss["item_id"], promoted_oss_id);

    let pub_sk: serde_json::Value = client
        .post(format!(
            "{}/v1/admin/official-catalog/skill/{promoted_sk_id}/publish",
            srv.base
        ))
        .bearer_auth(&publisher_tok)
        .json(&serde_json::json!({
            "action": "publish",
            "expected_version": "1.0.0",
            "expected_sha256": promoted_sk_sha
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pub_sk["status"], "active");
    assert_eq!(pub_sk["id"], promoted_sk_id);
    assert_eq!(pub_sk["item_id"], promoted_sk_id);

    // What the reviewer entered is what the public catalog serves.
    let public_items = |path: &'static str| {
        let client = client.clone();
        let base = srv.base.clone();
        async move {
            client
                .get(format!("{base}{path}"))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()
        }
    };
    let oss_page = public_items("/v1/catalog/oss?query=Acme%20CRM").await;
    let oss_item = &oss_page["items"][0];
    assert_eq!(oss_item["name"], "Acme CRM", "{oss_page}");
    assert_eq!(oss_item["sub"], "客户关系管理");
    assert_eq!(oss_item["tags"], "crm,self-hosted");
    assert_eq!(oss_item["license"], "AGPL-3.0-or-later");
    assert_eq!(oss_item["lang"], "TypeScript");
    assert_eq!(oss_item["default_port"], 3010);
    assert_eq!(oss_item["health_path"], "/healthz");
    let sk_page = public_items("/v1/catalog/skills?query=ecommerce").await;
    let sk_item = &sk_page["items"][0];
    assert_eq!(sk_item["name"], "Acme 商品接口", "{sk_page}");
    assert_eq!(sk_item["tags"], "mcp,ecommerce");
    assert_eq!(sk_item["license"], "MIT");
    assert_eq!(sk_item["publisher"], "Acme");
    assert_eq!(sk_item["install_cmd"], "https://mcp.acme.dev/mcp");

    // 4. template_publisher CANNOT bypass 3-role review via /status or /industry-solutions/{id}/publish on drafts!
    let draft_oss: serde_json::Value = client
        .post(format!("{}/v1/admin/catalog/oss", srv.base))
        .bearer_auth(&author_tok)
        .json(&serde_json::json!({
            "name": "acme/unapproved-draft-oss",
            "url": "https://github.com/acme/unapproved-draft-oss",
            "primary_category": "app-backend",
            "delivery_form": "deployable_service",
            "description": "Unapproved draft OSS item"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let draft_oss_id = draft_oss["id"].as_i64().unwrap();

    let bypass_oss = client
        .post(format!("{}/v1/admin/catalog/oss/{draft_oss_id}/status", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&serde_json::json!({ "status": "active" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bypass_oss.status(), StatusCode::FORBIDDEN);

    let draft_sk: serde_json::Value = client
        .post(format!("{}/v1/admin/catalog/skills", srv.base))
        .bearer_auth(&author_tok)
        .json(&serde_json::json!({
            "slug": "unapproved-draft-skill",
            "name": "Unapproved Draft Skill",
            "kind": "skill_md",
            "primary_category": "ai-agents",
            "publisher": "Acme",
            "url": "https://github.com/acme/unapproved-draft-skill",
            "description": "Unapproved draft skill",
            "install_cmd": "wpmmcc-dev skill import --skill-id unapproved-draft-skill",
            "skill_markdown": "---\nname: unapproved-draft-skill\n---\n# Unapproved\nSafe content.\n"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let draft_sk_id = draft_sk["id"].as_str().unwrap();

    let bypass_sk = client
        .post(format!("{}/v1/admin/catalog/skills/{draft_sk_id}/status", srv.base))
        .bearer_auth(&publisher_tok)
        .json(&serde_json::json!({ "status": "active" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bypass_sk.status(), StatusCode::FORBIDDEN);
}
