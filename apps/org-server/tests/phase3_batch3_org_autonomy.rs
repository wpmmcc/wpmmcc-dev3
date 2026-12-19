//! Phase 3 Batch 3 Track 3B Integration Tests:
//! - O01: Pure Node Licensing (`license_model: "node_only"`, unlimited members, legacy v1/v2 cert verification, optional local Owner `internal_member_soft_cap`)
//! - T09: Permanent cutoff of Org -> Official Public Template Submission (`410 ORG_PUBLIC_SUBMISSION_DISABLED`)
//! - F08 (V29): Server-side filtered, keyset cursor-paginated, fail-closed Org Audit Logs (>200 rows, unauthorized 403 zero-count, audit failure aborts high-risk writes!)
//! - O03: Fine-grained member asset grants optimistic concurrency (`expected_policy_version`), audit `reason`, and read-back verification (`GET /v1/org/members/{id}`).

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use axum::http::StatusCode;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use flate2::Compression;
use flate2::write::GzEncoder;
use reqwest::Client;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rusqlite::params;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use uuid::Uuid;
use wpmmcc_org_server::{OrgServerState, build_org_server_router};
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

async fn spawn_org_server(
    inst_id: &str,
) -> (String, OrgServerState, Ed25519KeyPair, TempDirGuard) {
    let dir = TempDirGuard::new("org_p3_b3");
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

#[tokio::test]
async fn o01_node_only_license_unlimited_members_legacy_certs_and_local_soft_cap() {
    let (base, state, cloud_kp, _dir) = spawn_org_server("oinst_o01").await;
    *state.clock_override.lock().unwrap() = Some("2026-12-19T12:00:00Z".into());
    let client = Client::builder().no_proxy().build().unwrap();
    let boot_tok = state.bootstrap_token.clone().unwrap();

    // 1. Pre-bootstrap `/v1/org/info` exposes fields required by U15 Setup Wizard
    let pre_info: Value = client
        .get(format!("{base}/v1/org/info"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pre_info["initialized"], false);
    assert_eq!(pre_info["license_active"], false);
    assert_eq!(pre_info["license_model"], "node_only");
    assert_eq!(pre_info["org_instance_id"], "oinst_o01");
    assert!(!pre_info["public_key_b64"].as_str().unwrap().is_empty());
    assert!(pre_info["seat_limit"].is_null());

    // 2. Step 2: Activate node-only license (`seat_limit: None`, `org_node_annual`)
    let node_lic = SignedOrgInstanceLicense::sign_with_keypair(
        OrgInstanceLicensePayload {
            schema_version: 2,
            license_id: "lic_node_01".into(),
            order_id: "ord_node_01".into(),
            org_instance_id: "oinst_o01".into(),
            organization_id: None,
            plan_sku: "org_node_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-12-01T00:00:00Z".into(),
            expires_at: "2028-12-01T00:00:00Z".into(),
            seat_limit: None,
            included_features: ORG_LICENSE_V2_INCLUDED_FEATURES
                .iter()
                .map(|s| s.to_string())
                .collect(),
        },
        &cloud_kp,
    )
    .unwrap();

    let act: Value = client
        .post(format!("{base}/v1/org/license/activate"))
        .header("x-org-bootstrap-token", &boot_tok)
        .json(&json!({ "signed_license": node_lic }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(act["ok"], true);
    assert_eq!(act["license_model"], "node_only");
    assert!(!act["activation_signature_b64"].as_str().unwrap().is_empty());

    let mid_info: Value = client
        .get(format!("{base}/v1/org/info"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mid_info["initialized"], false);
    assert_eq!(mid_info["license_active"], true);
    assert_eq!(mid_info["license_installed"], true);

    // 3. Step 3: Bootstrap using already-activated license
    let boot: Value = client
        .post(format!("{base}/v1/org/bootstrap"))
        .header("x-org-bootstrap-token", &boot_tok)
        .json(&json!({
            "organization_name": "Node Only Corp",
            "organization_id": "org_o01",
            "first_admin_login": "owner@o01.local",
            "first_admin_password": "Password123!",
            "first_admin_display_name": "O01 Owner",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(boot["ok"], true);
    assert_eq!(boot["license_model"], "node_only");

    let owner_tok = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "owner@o01.local", "password": "Password123!"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 4. Add 8 members via direct create AND invitation accept + disable/enable -> ZERO seat cap 403!
    let mut created_ids = Vec::new();
    for i in 1..=5 {
        let resp = client
            .post(format!("{base}/v1/org/members"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "login_handle": format!("dev{i}@o01.local"),
                "display_name": format!("Dev {i}"),
                "password": "Password123!",
                "role": "developer",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        created_ids.push(body["member"]["member_id"].as_str().unwrap().to_string());
    }
    for i in 6..=8 {
        let inv: Value = client
            .post(format!("{base}/v1/org/invitations"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "login_handle": format!("inv{i}@o01.local"),
                "display_name": format!("Inv {i}"),
                "role": "developer",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let acc = client
            .post(format!("{base}/v1/org/invitations/accept"))
            .json(&json!({
                "invite_code": inv["invite_code"],
                "password": "Password123!",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(acc.status(), StatusCode::OK);
    }

    // Disable & re-enable member 1 freely
    assert_eq!(
        client
            .post(format!("{base}/v1/org/members/{}/disable", created_ids[0]))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/org/members/{}/enable", created_ids[0]))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 5. Legacy v2 cert with `seat_limit: Some(2)` remains strictly verifiable read-only,
    //    NEVER enforces official portal seat cap even when active_members_count == 9 > 2!
    let legacy_v2_lic = SignedOrgInstanceLicense::sign_with_keypair(
        OrgInstanceLicensePayload {
            schema_version: 2,
            license_id: "lic_legacy_v2".into(),
            order_id: "ord_legacy_v2".into(),
            org_instance_id: "oinst_o01".into(),
            organization_id: Some("org_o01".into()),
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-12-10T00:00:00Z".into(),
            expires_at: "2029-12-01T00:00:00Z".into(),
            seat_limit: Some(2),
            included_features: ORG_LICENSE_V2_INCLUDED_FEATURES
                .iter()
                .map(|s| s.to_string())
                .collect(),
        },
        &cloud_kp,
    )
    .unwrap();
    // Tampered legacy cert MUST still fail signature check!
    let mut tampered = legacy_v2_lic.clone();
    tampered.payload.seat_limit = Some(999);
    assert_eq!(
        client
            .post(format!("{base}/v1/org/license/renew"))
            .bearer_auth(&owner_tok)
            .json(&json!({ "signed_license": tampered }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    // Valid legacy v2 cert renews cleanly
    assert_eq!(
        client
            .post(format!("{base}/v1/org/license/renew"))
            .bearer_auth(&owner_tok)
            .json(&json!({ "signed_license": legacy_v2_lic }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let info_legacy: Value = client
        .get(format!("{base}/v1/org/info"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info_legacy["license_model"], "node_only");
    assert!(info_legacy["seat_limit"].is_null());
    assert_eq!(info_legacy["legacy_license_seat_limit"], 2);
    assert_eq!(info_legacy["active_members_count"], 9);

    // Still able to add a 10th member despite legacy v2 cert having `seat_limit: Some(2)`!
    assert_eq!(
        client
            .post(format!("{base}/v1/org/members"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "login_handle": "dev10@o01.local",
                "display_name": "Dev 10",
                "password": "Password123!",
                "role": "developer",
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 6. Legacy v1 cert (`schema_version: 1`, `seat_limit: None`) also verifies read-only cleanly
    let legacy_v1_lic = SignedOrgInstanceLicense::sign_with_keypair(
        OrgInstanceLicensePayload {
            schema_version: 1,
            license_id: "lic_legacy_v1".into(),
            order_id: "ord_legacy_v1".into(),
            org_instance_id: "oinst_o01".into(),
            organization_id: Some("org_o01".into()),
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-12-15T00:00:00Z".into(),
            expires_at: "2030-12-01T00:00:00Z".into(),
            seat_limit: None,
            included_features: vec![],
        },
        &cloud_kp,
    )
    .unwrap();
    assert_eq!(
        client
            .post(format!("{base}/v1/org/license/renew"))
            .bearer_auth(&owner_tok)
            .json(&json!({ "signed_license": legacy_v1_lic }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 7. Optional local Owner `internal_member_soft_cap` is enforced ONLY when Owner configures it
    let dev_tok = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "dev1@o01.local", "password": "Password123!"}))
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
            .put(format!("{base}/v1/org/policy/member-cap"))
            .bearer_auth(&dev_tok)
            .json(&json!({ "internal_member_soft_cap": 10 }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .put(format!("{base}/v1/org/policy/member-cap"))
            .bearer_auth(&owner_tok)
            .json(&json!({ "internal_member_soft_cap": 10 }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let cap_blocked = client
        .post(format!("{base}/v1/org/members"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "login_handle": "dev11@o01.local",
            "display_name": "Dev 11",
            "password": "Password123!",
            "role": "developer",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cap_blocked.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        cap_blocked.json::<Value>().await.unwrap()["code"],
        "ORG_INTERNAL_MEMBER_CAP_REACHED"
    );

    // Clear soft cap -> 11th member succeeds!
    assert_eq!(
        client
            .put(format!("{base}/v1/org/policy/member-cap"))
            .bearer_auth(&owner_tok)
            .json(&json!({ "internal_member_soft_cap": null }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/org/members"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "login_handle": "dev11@o01.local",
                "display_name": "Dev 11",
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

#[tokio::test]
async fn t09_org_public_template_submission_permanently_disabled() {
    let (base, state, cloud_kp, _dir) = spawn_org_server("oinst_t09").await;
    *state.clock_override.lock().unwrap() = Some("2026-12-19T12:00:00Z".into());
    let client = Client::builder().no_proxy().build().unwrap();

    let lic = SignedOrgInstanceLicense::sign_with_keypair(
        OrgInstanceLicensePayload {
            schema_version: 2,
            license_id: "lic_t09".into(),
            order_id: "ord_t09".into(),
            org_instance_id: "oinst_t09".into(),
            organization_id: Some("org_t09".into()),
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-12-01T00:00:00Z".into(),
            expires_at: "2029-12-01T00:00:00Z".into(),
            seat_limit: None,
            included_features: vec![],
        },
        &cloud_kp,
    )
    .unwrap();
    assert_eq!(
        client
            .post(format!("{base}/v1/org/bootstrap"))
            .header(
                "x-org-bootstrap-token",
                state.bootstrap_token.as_deref().unwrap(),
            )
            .json(&json!({
                "organization_name": "T09 Private Org",
                "organization_id": "org_t09",
                "first_admin_login": "owner@t09.local",
                "first_admin_password": "Password123!",
                "first_admin_display_name": "Owner",
                "signed_license": lic,
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let owner_tok = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "owner@t09.local", "password": "Password123!"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Verify `console_actions` no longer exposes `template_submit_public`
    let me: Value = client
        .get(format!("{base}/v1/org/auth/me"))
        .bearer_auth(&owner_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let actions = me["console_actions"].as_array().unwrap();
    assert!(
        !actions.iter().any(|a| a.as_str() == Some("template_submit_public")),
        "console_actions must not expose template_submit_public"
    );

    // Upload & approve internal template
    let pkg = build_tar_gz(&[("SKILL.md", b"# Strictly Internal Org Skill\n")]);
    let up: Value = client
        .post(format!(
            "{base}/v1/org/templates/upload?template_id=tpl_priv_only&name=PrivateOnly&version=1.0.0&filename=priv.tar.gz"
        ))
        .bearer_auth(&owner_tok)
        .body(pkg)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(up["ok"], true);
    assert_eq!(
        client
            .post(format!("{base}/v1/org/templates/tpl_priv_only/review"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "decision": "approve",
                "expected_version": "1.0.0",
                "expected_sha256": up["archive_sha256"],
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Both `/public-submission` AND legacy `/public-bundle` MUST return 410 ORG_PUBLIC_SUBMISSION_DISABLED!
    for suffix in ["public-submission", "public-bundle"] {
        let resp = client
            .post(format!("{base}/v1/org/templates/tpl_priv_only/{suffix}"))
            .bearer_auth(&owner_tok)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::GONE, "expected 410 for {suffix}");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["ok"], false);
        assert_eq!(body["code"], "ORG_PUBLIC_SUBMISSION_DISABLED");
        assert_eq!(
            body["error"],
            "已彻底切断组织向官网投稿出口，组织私有模板严格保留在本组织内部"
        );
    }
}

#[tokio::test]
async fn f08_v29_audit_server_side_filter_cursor_pagination_auth_and_fail_closed_writes() {
    let (base, state, cloud_kp, _dir) = spawn_org_server("oinst_f08").await;
    *state.clock_override.lock().unwrap() = Some("2026-12-19T12:00:00Z".into());
    let client = Client::builder().no_proxy().build().unwrap();

    let lic = SignedOrgInstanceLicense::sign_with_keypair(
        OrgInstanceLicensePayload {
            schema_version: 2,
            license_id: "lic_f08".into(),
            order_id: "ord_f08".into(),
            org_instance_id: "oinst_f08".into(),
            organization_id: Some("org_f08".into()),
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-12-01T00:00:00Z".into(),
            expires_at: "2029-12-01T00:00:00Z".into(),
            seat_limit: None,
            included_features: vec![],
        },
        &cloud_kp,
    )
    .unwrap();
    assert_eq!(
        client
            .post(format!("{base}/v1/org/bootstrap"))
            .header(
                "x-org-bootstrap-token",
                state.bootstrap_token.as_deref().unwrap(),
            )
            .json(&json!({
                "organization_name": "F08 Audit Org",
                "organization_id": "org_f08",
                "first_admin_login": "owner@f08.local",
                "first_admin_password": "Password123!",
                "first_admin_display_name": "Owner",
                "signed_license": lic,
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let owner_login: Value = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "owner@f08.local", "password": "Password123!"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let owner_tok = owner_login["access_token"].as_str().unwrap().to_string();
    let owner_id = owner_login["member"]["member_id"].as_str().unwrap().to_string();

    let dev_res: Value = client
        .post(format!("{base}/v1/org/members"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "login_handle": "dev_no_audit@f08.local",
            "display_name": "No Audit Dev",
            "password": "Password123!",
            "role": "developer",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev_id = dev_res["member"]["member_id"].as_str().unwrap().to_string();
    let dev_tok = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "dev_no_audit@f08.local", "password": "Password123!"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Seed 220 audit events with unique target event #205 from newest (index 15, so 205 newer rows sit above it!)
    {
        let conn = state.conn.lock().unwrap();
        for i in 1..=220 {
            let (actor, action, target, outcome, detail, ts) = if i == 15 {
                (
                    dev_id.as_str(),
                    "backup.create",
                    "obak_deep_target_205",
                    "deny",
                    "V29_UNIQUE_NEEDLE_EVENT_205 beyond newest 200 window",
                    "2026-12-18T08:15:00Z".to_string(),
                )
            } else if i % 2 == 0 {
                (
                    owner_id.as_str(),
                    "bastion.exec",
                    "host_prod_01",
                    "allow",
                    "routine maintenance command",
                    format!("2026-12-19T10:{:02}:{:02}Z", (i / 60) % 60, i % 60),
                )
            } else {
                (
                    owner_id.as_str(),
                    "template.upsert_private",
                    "tpl_bulk",
                    "allow",
                    "routine template update",
                    format!("2026-12-19T11:{:02}:{:02}Z", (i / 60) % 60, i % 60),
                )
            };
            conn.execute(
                "INSERT INTO org_audit_logs (actor_id, action, target_id, outcome, detail, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![actor, action, target, outcome, detail, ts],
            )
            .unwrap();
        }
    }

    // 1. Unauthorized caller MUST get 403 with ZERO rows & ZERO count!
    let unauth = client
        .get(format!(
            "{base}/v1/org/audit-logs?q=V29_UNIQUE_NEEDLE_EVENT_205&category=backup"
        ))
        .bearer_auth(&dev_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::FORBIDDEN);
    let unauth_body: Value = unauth.json().await.unwrap();
    assert_eq!(unauth_body["ok"], false);
    assert_eq!(unauth_body["code"], "ORG_PERMISSION_DENIED");
    assert!(unauth_body.get("logs").is_none());
    assert!(unauth_body.get("audit_logs").is_none());
    assert!(unauth_body.get("total_visible").is_none());

    // 2. Authorized caller finds event #205 (older than newest 200 rows!) IMMEDIATELY on page 1!
    let needle: Value = client
        .get(format!(
            "{base}/v1/org/audit-logs?q=V29_UNIQUE_NEEDLE_EVENT_205&category=backup&result=deny&actor=dev_no_audit@f08.local&target=obak_deep_target_205&since=2026-12-18T00:00:00Z&until=2026-12-18T23:59:59Z"
        ))
        .bearer_auth(&owner_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(needle["ok"], true);
    assert_eq!(needle["total_visible"], 1);
    assert_eq!(needle["has_more"], false);
    assert!(needle["next_cursor"].is_null());
    assert_eq!(needle["logs"].as_array().unwrap().len(), 1);
    assert_eq!(needle["audit_logs"].as_array().unwrap().len(), 1);
    assert_eq!(needle["logs"][0]["target_id"], "obak_deep_target_205");
    assert_eq!(needle["logs"][0]["actor_handle"], "dev_no_audit@f08.local");
    assert_eq!(needle["logs"][0]["outcome"], "deny");

    // 3. Keyset cursor pagination traverses ALL rows with ZERO duplicates and ZERO drops!
    let mut seen_seqs = HashSet::new();
    let mut prev_seq = i64::MAX;
    let mut cursor: Option<String> = None;
    let mut expected_total: Option<i64> = None;
    let mut pages = 0usize;
    loop {
        let url = match &cursor {
            Some(c) => format!("{base}/v1/org/audit-logs?limit=37&cursor={c}"),
            None => format!("{base}/v1/org/audit-logs?limit=37"),
        };
        let page: Value = client
            .get(&url)
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(page["ok"], true);
        let tv = page["total_visible"].as_i64().unwrap();
        if let Some(exp) = expected_total {
            assert_eq!(tv, exp);
        } else {
            assert!(tv >= 220, "expected >= 220 seeded rows, got {tv}");
            expected_total = Some(tv);
        }
        let rows = page["logs"].as_array().unwrap();
        assert!(rows.len() <= 37);
        for row in rows {
            let seq = row["seq"].as_i64().unwrap();
            assert_eq!(row["audit_seq"].as_i64().unwrap(), seq);
            assert!(seq < prev_seq, "cursor pagination must be strictly descending");
            assert!(seen_seqs.insert(seq), "duplicate audit seq {seq} detected!");
            prev_seq = seq;
        }
        pages += 1;
        if page["has_more"].as_bool().unwrap() {
            cursor = Some(page["next_cursor"].as_str().unwrap().to_string());
        } else {
            assert!(page["next_cursor"].is_null());
            break;
        }
    }
    assert!(pages >= 6, "expected multiple pages, got {pages}");
    assert_eq!(seen_seqs.len() as i64, expected_total.unwrap());

    // 4. Fail-closed writes: simulated audit write failure aborts high-risk writes atomically!
    {
        let conn = state.conn.lock().unwrap();
        conn.execute_batch(
            "CREATE TEMP TRIGGER block_high_risk_audit BEFORE INSERT ON org_audit_logs
             WHEN NEW.action IN ('backup.create', 'backup.restore_set.create', 'policy.offline_update', 'policy.member_soft_cap_update', 'member.grants_update')
             BEGIN SELECT RAISE(ABORT, 'simulated_audit_disk_full'); END;",
        )
        .unwrap();
    }

    // 4a. Backup creation aborts AND cleans up snapshot dir + DB row!
    let bak_fail = client
        .post(format!("{base}/v1/org/backups"))
        .bearer_auth(&owner_tok)
        .json(&json!({ "note": "must rollback on audit fail" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bak_fail.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        bak_fail.json::<Value>().await.unwrap()["code"],
        "AUDIT_STORAGE"
    );
    let backups_cnt: i64 = state
        .conn
        .lock()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM org_backups", [], |r| r.get(0))
        .unwrap();
    assert_eq!(backups_cnt, 0, "org_backups must roll back on audit failure");
    let snaps_dir = state.data_dir.join("snapshots");
    if snaps_dir.exists() {
        assert_eq!(
            fs::read_dir(&snaps_dir).unwrap().count(),
            0,
            "snapshot files must be cleaned up when backup audit fails"
        );
    }

    // 4b. DR Restore Set creation aborts AND cleans up bundle dir + DB row!
    let rset_fail = client
        .post(format!("{base}/v1/org/backups/restore-sets"))
        .bearer_auth(&owner_tok)
        .json(&json!({ "note": "must rollback restore set" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rset_fail.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        rset_fail.json::<Value>().await.unwrap()["code"],
        "AUDIT_STORAGE"
    );
    let rset_cnt: i64 = state
        .conn
        .lock()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM org_restore_sets", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rset_cnt, 0, "org_restore_sets must roll back on audit failure");

    // 4c. Offline policy update aborts AND rolls back!
    let pol_fail = client
        .post(format!("{base}/v1/org/policy/offline"))
        .bearer_auth(&owner_tok)
        .json(&json!({ "offline_allowed": false, "ttl_hours": 0 }))
        .send()
        .await
        .unwrap();
    assert_eq!(pol_fail.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let offline_still_true: i64 = state
        .conn
        .lock()
        .unwrap()
        .query_row(
            "SELECT offline_allowed FROM org_singleton WHERE singleton_id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(offline_still_true, 1, "offline_allowed must roll back on audit failure");

    // 4d. Member grants update aborts AND rolls back!
    let grant_fail = client
        .put(format!("{base}/v1/org/members/{dev_id}/grants"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "extra_actions": ["template_author_internal"],
            "expected_policy_version": 1,
            "reason": "should roll back"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(grant_fail.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let dev_check: Value = client
        .get(format!("{base}/v1/org/members/{dev_id}"))
        .bearer_auth(&owner_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dev_check["member"]["policy_version"], 1);
    assert!(dev_check["member"]["extra_actions"].as_array().unwrap().is_empty());

    // Drop trigger & verify O03 optimistic concurrency + reason audit + read-back!
    state
        .conn
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER block_high_risk_audit;")
        .unwrap();

    // Wrong expected_policy_version -> 409 POLICY_VERSION_CONFLICT
    let conflict = client
        .put(format!("{base}/v1/org/members/{dev_id}/grants"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "extra_actions": ["template_author_internal"],
            "expected_policy_version": 99,
            "reason": "stale editor"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert_eq!(
        conflict.json::<Value>().await.unwrap()["code"],
        "POLICY_VERSION_CONFLICT"
    );

    // Correct expected_policy_version -> 200 OK + read-back matches + audit contains reason!
    let ok_grant: Value = client
        .put(format!("{base}/v1/org/members/{dev_id}/grants"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "extra_actions": ["template_author_internal"],
            "denied_actions": ["project_export"],
            "granted_project_ids": ["proj_alpha"],
            "export_authorized_project_ids": [],
            "granted_host_ids": ["local", "host_staging"],
            "granted_app_ids": ["app_crm"],
            "expected_policy_version": 1,
            "reason": "TICKET-402 grant internal template authoring"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ok_grant["ok"], true);
    assert_eq!(ok_grant["member"]["policy_version"], 2);

    let readback: Value = client
        .get(format!("{base}/v1/org/members/{dev_id}"))
        .bearer_auth(&owner_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(readback["member"]["policy_version"], 2);
    assert_eq!(
        readback["member"]["extra_actions"],
        json!(["template_author_internal"])
    );
    assert_eq!(
        readback["member"]["denied_actions"],
        json!(["project_export"])
    );
    assert_eq!(
        readback["member"]["granted_project_ids"],
        json!(["proj_alpha"])
    );

    let reason_audit: Value = client
        .get(format!("{base}/v1/org/audit-logs?q=TICKET-402"))
        .bearer_auth(&owner_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reason_audit["total_visible"], 1);
    assert_eq!(reason_audit["logs"][0]["action"], "member.grants_update");
}
