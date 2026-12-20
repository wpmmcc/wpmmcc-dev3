//! Black-box acceptance tests for Sub-Phase 2D (`2D-M0`–`2D-M5`).
//!
//! Covers:
//! 1. `WPMBAK1` client-side ChaCha20-Poly1305 encrypted backup/restore (MinIO S3 & WebDAV),
//!    wrong-passphrase / tampered ciphertext fail-closed rejection, plaintext-secret-zero storage,
//!    and org backup escrow retention across member revocation.
//! 2. `validate_tunnel_domain` injection blocking + Caddy Admin API loopback-only (`127.0.0.1:2019`)
//!    enforcement through `TunnelCaddyDeploy` / `TunnelReverseBind`.
//! 3. `GitPlatformAuth` (`github` / `gitlab` / `gitee` / `gitea` + `"forgejo"` compat), personal
//!    `GitRepoOperate`, org Git branch protection (`403 ORG_GIT_BRANCH_PROTECTED`), merge approval,
//!    and `:latest` Gitea tag rejection.
//! 4. `org-server` v4 streaming template upload + `413 TEMPLATE_TOO_LARGE` size overflow, Ed25519
//!    signature verification, department visibility isolation, and `Official` vs `ThisOrg` catalog
//!    scope separation (`F05-01`).
//! 5. `SignedOrgInstanceLicense` v1 signature preservation (skipping `None` / empty v2 fields) and
//!    v2 `seat_limit` enforcement (`403 ORG_SEAT_LIMIT_REACHED`).

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use axum::{
    Router,
    body::Bytes,
    extract::Path as AxumPath,
    http::StatusCode,
    response::IntoResponse,
    routing::put,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use wpmmcc_core_bus::{
    CallerContext, CommandBus, ProfileConfig,
    backup_crypto::{decrypt_wpmbak1_passphrase, decrypt_wpmbak1_with_dek, is_wpmbak1_bytes},
};
use wpmmcc_protocol::{
    BackupPlanRunReq, BackupPlanUpsertReq, BackupProviderKind, CommandRequest, ErrorCode,
    FadeTemplateCatalogEntry, FadeTemplateSourceScope, GitOrgGiteaDeployReq, GitPlatformAuth,
    GitRepoOperateReq, GlobalIntegrationsSaveInput, GlobalIntegrationsView,
    ORG_LICENSE_V2_INCLUDED_FEATURES, OrgInstanceLicensePayload, OrgTemplatePolicyDto,
    OrgTemplateReviewReq, OrgTemplateSubmitReq, PERSONAL_WORKSPACE_ID, SignedOrgInstanceLicense,
    TunnelCaddyDeployReq, TunnelReverseBindReq, validate_tunnel_domain,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-p2d-accept-{label}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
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
    fn new(c: Child) -> Self {
        Self(Some(c))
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
    let l = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    l.local_addr().unwrap().port()
}

fn find_workspace_bin(name: &str) -> Option<PathBuf> {
    if let Ok(tdir) = std::env::var("CARGO_TARGET_DIR") {
        let cand = PathBuf::from(tdir).join("debug").join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    let exe = std::env::current_exe().ok()?;
    let target_debug = exe.parent()?.parent()?;
    let cand = target_debug.join(name);
    if cand.is_file() {
        return Some(cand);
    }
    None
}

async fn wait_http_ready(url: &str, mut child: Option<&mut ChildGuard>, timeout: Duration) {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(400))
        .build()
        .unwrap();
    let start = Instant::now();
    let mut last_err = String::new();
    while start.elapsed() < timeout {
        if let Some(cg) = child.as_deref_mut()
            && let Some(c) = cg.0.as_mut()
            && let Ok(Some(st)) = c.try_wait()
        {
            panic!("child process exited early with {st} while waiting for {url}");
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
    let master_pw = format!("P2D-Master-Vault-{}", Uuid::new_v4().simple());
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

fn build_min_tar_zst(filename: &str, content: &[u8]) -> Vec<u8> {
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(content.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        builder.append_data(&mut hdr, filename, content).unwrap();
        builder.finish().unwrap();
    }
    zstd::encode_all(tar_buf.as_slice(), 3).unwrap()
}

fn sign_v1_or_v2_license(
    kp: &Ed25519KeyPair,
    org_instance_id: &str,
    org_id: &str,
    seat_limit: Option<u32>,
) -> SignedOrgInstanceLicense {
    let schema_version = if seat_limit.is_some() { 2 } else { 1 };
    let included_features = if seat_limit.is_some() {
        ORG_LICENSE_V2_INCLUDED_FEATURES
            .iter()
            .map(|s| s.to_string())
            .collect()
    } else {
        vec![]
    };
    SignedOrgInstanceLicense::sign_with_keypair(
        OrgInstanceLicensePayload {
            schema_version,
            license_id: format!("lic_{}", Uuid::new_v4().simple()),
            order_id: format!("ord_{}", Uuid::new_v4().simple()),
            org_instance_id: org_instance_id.to_string(),
            organization_id: Some(org_id.to_string()),
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-12-01T00:00:00Z".into(),
            expires_at: "2029-01-01T00:00:00Z".into(),
            seat_limit,
            included_features,
        },
        kp,
    )
    .unwrap()
}

#[derive(Clone)]
struct RealOrgHandle {
    base_url: String,
    owner_token: String,
    owner_login: String,
    org_pub_b64: String,
    _guard: Arc<ChildGuard>,
}

async fn try_spawn_real_org_server(
    tmp_dir: &Path,
    inst_id: &str,
    org_id: &str,
    seat_limit: Option<u32>,
    initial_dept_name: &str,
) -> Option<(RealOrgHandle, String)> {
    let org_bin = find_workspace_bin("wpmmcc-org-server")?;
    let rng = SystemRandom::new();
    let cloud_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let cloud_kp = Ed25519KeyPair::from_pkcs8(cloud_pkcs8.as_ref()).unwrap();
    let cloud_pub_b64 = B64.encode(cloud_kp.public_key().as_ref());
    let signed_lic = sign_v1_or_v2_license(&cloud_kp, inst_id, org_id, seat_limit);

    let port = reserve_loopback_port();
    let org_data = tmp_dir.join(format!("org-data-{inst_id}"));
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
    let base_url = format!("http://127.0.0.1:{port}");
    wait_http_ready(
        &format!("{base_url}/v1/org/info"),
        Some(&mut cg),
        Duration::from_secs(15),
    )
    .await;

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let owner_login = format!("owner@{org_id}.invalid");
    let owner_pw = "OwnerPass-P2D-123!";
    let boot: Value = client
        .post(format!("{base_url}/v1/org/bootstrap"))
        .header("x-org-bootstrap-token", &boot_tok)
        .json(&json!({
            "organization_name": format!("Org {org_id}"),
            "organization_id": org_id,
            "first_admin_login": owner_login,
            "first_admin_password": owner_pw,
            "first_admin_display_name": "Owner",
            "initial_department_name": initial_dept_name,
            "signed_license": signed_lic,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(boot["ok"], true, "org bootstrap failed: {boot}");
    let init_dept_id = boot["initial_department_id"]
        .as_str()
        .unwrap_or("")
        .to_string();

    let login: Value = client
        .post(format!("{base_url}/v1/org/auth/login"))
        .json(&json!({
            "login_handle": owner_login,
            "password": owner_pw,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let owner_token = login["access_token"].as_str().unwrap().to_string();
    let info: Value = client
        .get(format!("{base_url}/v1/org/info"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let org_pub_b64 = info["org_signing_public_key_b64"]
        .as_str()
        .unwrap_or("")
        .to_string();

    Some((
        RealOrgHandle {
            base_url,
            owner_token,
            owner_login,
            org_pub_b64,
            _guard: Arc::new(cg),
        },
        init_dept_id,
    ))
}

#[tokio::test]
async fn p2d_encrypted_backup_wpmbak1_wrong_passphrase_and_org_escrow_retention() {
    let tmp = TempDirGuard::new("wpmbak1");
    let home = tmp.0.join("home");
    let proj_dir = tmp.0.join("proj-secret");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&proj_dir).unwrap();
    let secret_payload = b"SECRET_BACKUP_CONTENT_P2D_TOP_CONFIDENTIAL_42";
    fs::write(proj_dir.join("secrets.env"), secret_payload).unwrap();

    let (bus, profile, _pw) = setup_unlocked_bus(&home, "p2d-bak").await;

    // Loopback S3 + WebDAV mock storage server
    let stored_objects: Arc<StdMutex<HashMap<String, Vec<u8>>>> =
        Arc::new(StdMutex::new(HashMap::new()));
    let store_put = Arc::clone(&stored_objects);
    let store_get = Arc::clone(&stored_objects);
    let store_del = Arc::clone(&stored_objects);

    let storage_app = Router::new()
        .route(
            "/s3/{*key}",
            put(move |AxumPath(key): AxumPath<String>, body: Bytes| {
                let st = Arc::clone(&store_put);
                async move {
                    st.lock().unwrap().insert(key, body.to_vec());
                    (StatusCode::OK, [("etag", "\"p2d-etag\"")], "")
                }
            })
            .get(move |AxumPath(key): AxumPath<String>| {
                let st = Arc::clone(&store_get);
                async move {
                    match st.lock().unwrap().get(&key).cloned() {
                        Some(b) => (StatusCode::OK, b).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                }
            })
            .delete(move |AxumPath(key): AxumPath<String>| {
                let st = Arc::clone(&store_del);
                async move {
                    st.lock().unwrap().remove(&key);
                    StatusCode::OK
                }
            }),
        )
        .route("/webdav/{*key}", {
            let st_w_put = Arc::clone(&stored_objects);
            let st_w_get = Arc::clone(&stored_objects);
            put(move |AxumPath(key): AxumPath<String>, body: Bytes| {
                let st = Arc::clone(&st_w_put);
                async move {
                    st.lock()
                        .unwrap()
                        .insert(format!("dav/{key}"), body.to_vec());
                    StatusCode::CREATED
                }
            })
            .get(move |AxumPath(key): AxumPath<String>| {
                let st = Arc::clone(&st_w_get);
                async move {
                    match st.lock().unwrap().get(&format!("dav/{key}")).cloned() {
                        Some(b) => (StatusCode::OK, b).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                }
            })
        });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _srv = tokio::spawn(async move {
        let _ = axum::serve(listener, storage_app).await;
    });

    // 1. Personal S3 encrypted backup plan (`WPMBAK1` ChaCha20-Poly1305)
    let pass_ok = "Correct-P2D-Backup-Passphrase!99";
    let sk_secret = "minio-super-secret-key-xyz-2d";
    let upsert_s3 = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_dir),
            CommandRequest::BackupPlanUpsert {
                req: BackupPlanUpsertReq {
                    plan_id: None,
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    name: "p2d-minio-encrypted".into(),
                    scope: "project".into(),
                    target_id: None,
                    project_dir: Some(proj_dir.to_string_lossy().into_owned()),
                    target_provider: BackupProviderKind::Minio,
                    addressing_style: Some("path_style".into()),
                    endpoint: Some(format!("http://{addr}/s3")),
                    bucket_or_root: Some("bak-bucket".into()),
                    region: Some("us-east-1".into()),
                    prefix: Some("p2d".into()),
                    access_key_or_user: Some("minio_ak".into()),
                    secret_key_or_password: Some(sk_secret.into()),
                    encryption_passphrase: Some(pass_ok.into()),
                    schedule_cron: None,
                    retention_count: Some(3),
                    encrypt: true,
                    enabled: true,
                    storage_mode: None,
                },
            },
        )
        .await;
    assert!(upsert_s3.ok, "BackupPlanUpsert S3 failed: {:?}", upsert_s3.error);
    let plan_s3 = upsert_s3.data.unwrap()["plan"]["plan_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Ensure backup-plans.json contains ZERO plaintext secrets or passphrases
    let plans_raw = fs::read_to_string(
        profile
            .data_dir
            .join("v2-state")
            .join("backup-plans.json"),
    )
    .unwrap();
    assert!(!plans_raw.contains(pass_ok));
    assert!(!plans_raw.contains(sk_secret));

    let run_s3 = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_dir),
            CommandRequest::BackupPlanRun {
                req: BackupPlanRunReq {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    plan_id: plan_s3.clone(),
                    note: Some("p2d-run-1".into()),
                    encryption_passphrase: None,
                },
            },
        )
        .await;
    assert!(run_s3.ok, "BackupPlanRun S3 failed: {:?}", run_s3.error);
    let run_data = run_s3.data.unwrap();
    let backup_id = run_data["backup"]["backup_id"].as_str().unwrap().to_string();
    let archive_path = PathBuf::from(run_data["backup"]["archive_path"].as_str().unwrap());
    assert_eq!(run_data["encryption_format"], "WPMBAK1");
    assert_eq!(
        run_data["encryption_meta"]["key_wrap_kind"],
        "pbkdf2_hmac_sha256"
    );

    // Remote S3 object MUST be ciphertext starting with WPMBAK1 and zero plaintext leaked
    let remote_entries: Vec<(String, Vec<u8>)> = stored_objects
        .lock()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    assert_eq!(remote_entries.len(), 1);
    let remote_bytes = &remote_entries[0].1;
    assert!(is_wpmbak1_bytes(remote_bytes));
    assert!(
        !remote_bytes
            .windows(secret_payload.len())
            .any(|w| w == secret_payload),
        "remote encrypted object must not expose plaintext file content"
    );

    // Direct wrong passphrase & tampered ciphertext fail-closed checks
    let wrong_err = decrypt_wpmbak1_passphrase(remote_bytes, "Wrong-Passphrase-000").unwrap_err();
    assert_eq!(wrong_err.code, ErrorCode::ValidationFailed);

    let mut tampered = remote_bytes.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0x5A;
    assert!(decrypt_wpmbak1_passphrase(&tampered, pass_ok).is_err());

    // Remove local archive to force remote S3 download on BackupRestore
    fs::remove_file(&archive_path).unwrap();
    let restore_dir = tmp.0.join("restored-s3");
    let restore_ok = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_dir),
            CommandRequest::BackupRestore {
                backup_id: backup_id.clone(),
                target_dir: Some(restore_dir.to_string_lossy().into_owned()),
                prefer_remote_download: Some(true),
                passphrase: None,
            },
        )
        .await;
    assert!(
        restore_ok.ok,
        "BackupRestore from remote S3 failed: {:?}",
        restore_ok.error
    );
    let r_data = restore_ok.data.unwrap();
    assert_eq!(r_data["decrypted"], true);
    assert_eq!(r_data["report"]["downloaded_from_remote"], true);
    assert_eq!(
        fs::read(restore_dir.join("secrets.env")).unwrap(),
        secret_payload
    );

    // Corrupting vault passphrase triggers BackupRestore fail-closed!
    let _ = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_dir),
            CommandRequest::BackupPlanUpsert {
                req: BackupPlanUpsertReq {
                    plan_id: Some(plan_s3.clone()),
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    name: "p2d-minio-encrypted".into(),
                    scope: "project".into(),
                    target_id: None,
                    project_dir: Some(proj_dir.to_string_lossy().into_owned()),
                    target_provider: BackupProviderKind::Minio,
                    addressing_style: Some("path_style".into()),
                    endpoint: Some(format!("http://{addr}/s3")),
                    bucket_or_root: Some("bak-bucket".into()),
                    region: Some("us-east-1".into()),
                    prefix: Some("p2d".into()),
                    access_key_or_user: Some("minio_ak".into()),
                    secret_key_or_password: Some(sk_secret.into()),
                    encryption_passphrase: Some("Totally-Wrong-Passphrase".into()),
                    schedule_cron: None,
                    retention_count: Some(3),
                    encrypt: true,
                    enabled: true,
                    storage_mode: None,
                },
            },
        )
        .await;
    let restore_fail = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_dir),
            CommandRequest::BackupRestore {
                backup_id,
                target_dir: Some(tmp.0.join("restored-bad").to_string_lossy().into_owned()),
                prefer_remote_download: Some(true),
                passphrase: None,
            },
        )
        .await;
    assert!(!restore_fail.ok, "wrong passphrase restore must fail closed");

    // 2. WebDAV encrypted backup plan works identically
    let upsert_dav = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_dir),
            CommandRequest::BackupPlanUpsert {
                req: BackupPlanUpsertReq {
                    plan_id: None,
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    name: "p2d-webdav".into(),
                    scope: "project".into(),
                    target_id: None,
                    project_dir: Some(proj_dir.to_string_lossy().into_owned()),
                    target_provider: BackupProviderKind::Webdav,
                    addressing_style: Some("webdav".into()),
                    endpoint: Some(format!("http://{addr}/webdav")),
                    bucket_or_root: Some("team-dav".into()),
                    region: None,
                    prefix: Some("daily".into()),
                    access_key_or_user: Some("dav_user".into()),
                    secret_key_or_password: Some("dav_pass_secret".into()),
                    encryption_passphrase: Some(pass_ok.into()),
                    schedule_cron: None,
                    retention_count: Some(2),
                    encrypt: true,
                    enabled: true,
                    storage_mode: None,
                },
            },
        )
        .await;
    assert!(upsert_dav.ok, "BackupPlanUpsert WebDAV failed: {:?}", upsert_dav.error);
    let plan_dav = upsert_dav.data.unwrap()["plan"]["plan_id"]
        .as_str()
        .unwrap()
        .to_string();
    let run_dav = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_dir),
            CommandRequest::BackupPlanRun {
                req: BackupPlanRunReq {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    plan_id: plan_dav,
                    note: Some("dav-run".into()),
                    encryption_passphrase: None,
                },
            },
        )
        .await;
    assert!(run_dav.ok, "BackupPlanRun WebDAV failed: {:?}", run_dav.error);
    assert!(
        stored_objects
            .lock()
            .unwrap()
            .keys()
            .any(|k| k.starts_with("dav/")),
        "expected remote object uploaded via WebDAV"
    );

    // 3. Org Backup Escrow survives member revocation against real wpmmcc-org-server (if built)
    if let Some((org, init_dept)) =
        try_spawn_real_org_server(&tmp.0, "oinst_p2d_bak", "org_p2d_bak", None, "Ops").await
    {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let dev_create: Value = client
            .post(format!("{}/v1/org/members", org.base_url))
            .bearer_auth(&org.owner_token)
            .json(&json!({
                "login_handle": "bak_dev@org_p2d_bak.invalid",
                "display_name": "Bak Dev",
                "password": "DevPassword123!",
                "role": "developer",
                "department_id": init_dept,
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dev_id = dev_create["member"]["member_id"].as_str().unwrap().to_string();

        // Grant dev backup_create so dev can create an org-escrowed backup before revocation
        assert!(
            client
                .put(format!("{}/v1/org/members/{dev_id}/grants", org.base_url))
                .bearer_auth(&org.owner_token)
                .json(&json!({ "extra_actions": ["backup_create"] }))
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );

        let conn_dev = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeWorkspaceConnectOrg {
                    org_server_url: org.base_url.clone(),
                    login_handle: "bak_dev@org_p2d_bak.invalid".into(),
                    password: "DevPassword123!".into(),
                    device_label: Some("p2d-dev-laptop".into()),
                    request_offline_lease: Some(false),
                },
            )
            .await;
        assert!(conn_dev.ok, "connect org dev failed: {:?}", conn_dev.error);
        let org_ws_id = conn_dev.data.unwrap()["workspace"]["workspace_id"]
            .as_str()
            .unwrap()
            .to_string();

        let org_up = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::BackupPlanUpsert {
                    req: BackupPlanUpsertReq {
                        plan_id: None,
                        workspace_id: org_ws_id.clone(),
                        name: "org-escrow-s3".into(),
                        scope: "project".into(),
                        target_id: None,
                        project_dir: Some(proj_dir.to_string_lossy().into_owned()),
                        target_provider: BackupProviderKind::Minio,
                        addressing_style: Some("path_style".into()),
                        endpoint: Some(format!("http://{addr}/s3")),
                        bucket_or_root: Some("org-bak".into()),
                        region: Some("us-east-1".into()),
                        prefix: Some("escrow".into()),
                        access_key_or_user: Some("org_ak".into()),
                        secret_key_or_password: Some("org_sk".into()),
                        encryption_passphrase: None, // forces org_escrow_wrapped
                        schedule_cron: None,
                        retention_count: Some(5),
                        encrypt: true,
                        enabled: true,
                        storage_mode: None,
                    },
                },
            )
            .await;
        assert!(org_up.ok, "org BackupPlanUpsert failed: {:?}", org_up.error);
        let org_plan_id = org_up.data.unwrap()["plan"]["plan_id"]
            .as_str()
            .unwrap()
            .to_string();

        let org_run = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::BackupPlanRun {
                    req: BackupPlanRunReq {
                        workspace_id: org_ws_id,
                        plan_id: org_plan_id,
                        note: Some("escrow-backup".into()),
                        encryption_passphrase: None,
                    },
                },
            )
            .await;
        assert!(org_run.ok, "org BackupPlanRun failed: {:?}", org_run.error);
        let org_run_data = org_run.data.unwrap();
        assert_eq!(org_run_data["org_escrowed"], true);
        assert_eq!(
            org_run_data["encryption_meta"]["key_wrap_kind"],
            "org_escrow_wrapped"
        );
        let escrowed_bid = org_run_data["backup"]["backup_id"]
            .as_str()
            .unwrap()
            .to_string();
        let remote_key = org_run_data["backup"]["remote_object_key"]
            .as_str()
            .unwrap()
            .to_string();
        let esc_key_id = org_run_data["encryption_meta"]["key_id"]
            .as_str()
            .unwrap()
            .to_string();
        let esc_wrapped = org_run_data["encryption_meta"]["wrapped_dek_b64"]
            .as_str()
            .unwrap()
            .to_string();
        let esc_nonce = org_run_data["encryption_meta"]["dek_nonce_b64"]
            .as_str()
            .unwrap()
            .to_string();

        // Revoke dev on org-server
        let dev_login: Value = client
            .post(format!("{}/v1/org/auth/login", org.base_url))
            .json(&json!({
                "login_handle": "bak_dev@org_p2d_bak.invalid",
                "password": "DevPassword123!",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dev_tok = dev_login["access_token"].as_str().unwrap().to_string();

        let rev_resp = client
            .post(format!("{}/v1/org/revocations", org.base_url))
            .bearer_auth(&org.owner_token)
            .json(&json!({
                "member_id": dev_id,
                "trigger": "admin_remove_member",
                "reason": "offboarding escrow retention check",
            }))
            .send()
            .await
            .unwrap();
        assert!(rev_resp.status().is_success());

        // Revoked dev CANNOT unwrap or read ledger, while owner STILL retains ledger & can unwrap DEK!
        let dev_unwrap = client
            .post(format!("{}/v1/org/backups/escrow-unwrap", org.base_url))
            .bearer_auth(&dev_tok)
            .json(&json!({
                "key_id": esc_key_id,
                "wrapped_dek_b64": esc_wrapped,
                "dek_nonce_b64": esc_nonce,
            }))
            .send()
            .await
            .unwrap();
        assert!(
            matches!(
                dev_unwrap.status(),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ),
            "revoked member must not unwrap escrow DEK, got {}",
            dev_unwrap.status()
        );

        let owner_ledger: Value = client
            .get(format!("{}/v1/org/backups/ledger", org.base_url))
            .bearer_auth(&org.owner_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let entries = owner_ledger["records"]
            .as_array()
            .or_else(|| owner_ledger["backups"].as_array())
            .expect("ledger list");
        assert!(
            entries.iter().any(|r| r["backup_id"] == escrowed_bid),
            "org backup ledger entry must survive member revocation: {owner_ledger}"
        );

        let owner_unwrap: Value = client
            .post(format!("{}/v1/org/backups/escrow-unwrap", org.base_url))
            .bearer_auth(&org.owner_token)
            .json(&json!({
                "key_id": esc_key_id,
                "wrapped_dek_b64": esc_wrapped,
                "dek_nonce_b64": esc_nonce,
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dek_vec = B64
            .decode(owner_unwrap["dek_b64"].as_str().unwrap())
            .unwrap();
        let dek: [u8; 32] = dek_vec.try_into().unwrap();
        let cipher_bytes = stored_objects
            .lock()
            .unwrap()
            .iter()
            .find(|(k, _)| k.ends_with(&remote_key))
            .map(|(_, v)| v.clone())
            .expect("escrowed S3 ciphertext retained");
        let (decrypted_archive, meta) = decrypt_wpmbak1_with_dek(&cipher_bytes, &dek).unwrap();
        assert_eq!(meta.key_wrap_kind, "org_escrow_wrapped");
        assert!(!decrypted_archive.is_empty());
    }
}

#[tokio::test]
async fn p2d_tunnel_domain_injection_and_loopback_caddy_enforcement() {
    let tmp = TempDirGuard::new("tunnel");
    let (bus, _profile, _pw) = setup_unlocked_bus(&tmp.0, "p2d-tunnel").await;

    // Direct protocol validator blocks Caddyfile / shell injection & malformed hostnames
    assert!(validate_tunnel_domain("app-prod.example.com").is_ok());
    for bad in [
        "",
        "evil.com\nreverse_proxy 127.0.0.1:9999",
        "evil.com; rm -rf /",
        "evil.com { respond 200 }",
        "-leading.example.com",
        "*.*.double.example.com",
        "bad host.example.com",
    ] {
        assert!(
            validate_tunnel_domain(bad).is_err(),
            "expected validate_tunnel_domain to reject `{bad}`"
        );
    }

    // TunnelReverseBind rejects injected domain
    let bad_bind = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::TunnelReverseBind {
                req: TunnelReverseBindReq {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    target_host_id: "local".into(),
                    tunnel_domain: "evil.com\nreverse_proxy 127.0.0.1:9999".into(),
                    local_target_url: "http://127.0.0.1:8080".into(),
                    remote_bind_port: None,
                    container_id: None,
                    project_id: None,
                    tunnel_mode: Some("ssh_reverse_caddy".into()),
                    enable_https: true,
                    enabled: true,
                },
            },
        )
        .await;
    assert!(!bad_bind.ok, "injected domain must be rejected");
    assert_eq!(bad_bind.error.unwrap().code, ErrorCode::ValidationFailed);

    // TunnelCaddyDeploy MUST enforce loopback-only Caddy Admin API (reject 0.0.0.0:2019 / LAN IP)
    for non_loopback in ["0.0.0.0:2019", "192.168.1.50:2019", "caddy.internal:2019"] {
        let rej = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TunnelCaddyDeploy {
                    req: TunnelCaddyDeployReq {
                        workspace_id: PERSONAL_WORKSPACE_ID.into(),
                        target_host_id: "local".into(),
                        admin_listen_addr: Some(non_loopback.into()),
                        image: None,
                        domains: vec!["app.example.com".into()],
                        upstream_port: Some(8080),
                        enable_https: true,
                    },
                },
            )
            .await;
        assert!(
            !rej.ok,
            "non-loopback Caddy admin `{non_loopback}` must be rejected"
        );
        assert_eq!(rej.error.unwrap().code, ErrorCode::ValidationFailed);
    }

    // TunnelCaddyDeploy in Simulation Mode succeeds on 127.0.0.1:2019 with safe domains
    let sim_on = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::SimulationModeSet {
                enabled: true,
                mock_service_url: Some("http://127.0.0.1:9".into()),
            },
        )
        .await;
    assert!(sim_on.ok, "{:?}", sim_on.error);

    let ok_caddy = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::TunnelCaddyDeploy {
                req: TunnelCaddyDeployReq {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    target_host_id: "local".into(),
                    admin_listen_addr: Some("127.0.0.1:2019".into()),
                    image: None,
                    domains: vec!["app.example.com".into()],
                    upstream_port: Some(8080),
                    enable_https: true,
                },
            },
        )
        .await;
    assert!(ok_caddy.ok, "loopback TunnelCaddyDeploy failed: {:?}", ok_caddy.error);
    let caddy_data = ok_caddy.data.unwrap();
    assert_eq!(caddy_data["deployed"], true);
    assert_eq!(caddy_data["admin_listen_addr"], "127.0.0.1:2019");
    assert_eq!(
        caddy_data["caddy_config"]["admin"]["listen"],
        "127.0.0.1:2019"
    );
}

#[tokio::test]
async fn p2d_git_platform_compat_and_org_branch_protection_merge_approval() {
    let tmp = TempDirGuard::new("git");
    let home = tmp.0.join("home");
    fs::create_dir_all(&home).unwrap();
    let (bus, _profile, _pw) = setup_unlocked_bus(&home, "p2d-git").await;

    // 1. Platform normalization (`github`/`gitlab`/`gitee`/`gitea` + `"forgejo"` compat)
    assert_eq!(GitPlatformAuth::normalize_platform("github"), Some("github"));
    assert_eq!(GitPlatformAuth::normalize_platform("GitLab"), Some("gitlab"));
    assert_eq!(GitPlatformAuth::normalize_platform("gitee"), Some("gitee"));
    assert_eq!(GitPlatformAuth::normalize_platform("gitea"), Some("gitea"));
    assert_eq!(GitPlatformAuth::normalize_platform("forgejo"), Some("gitea"));
    assert_eq!(GitPlatformAuth::normalize_platform("bitbucket"), None);

    // Save Git auth via IntegrationsSave (including legacy `"forgejo"` normalized safely)
    for (plat, url) in [
        ("github", "https://github.com"),
        ("gitlab", "https://gitlab.example.com"),
        ("gitee", "https://gitee.com"),
        ("forgejo", "https://gitea.example.com"),
    ] {
        let save = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::IntegrationsSave {
                    input: GlobalIntegrationsSaveInput {
                        git_platform: Some(plat.into()),
                        git_base_url: Some(url.into()),
                        git_username: Some("p2d-user".into()),
                        git_token: Some(format!("tok_{plat}_secret_99")),
                        ..Default::default()
                    },
                },
            )
            .await;
        assert!(save.ok, "IntegrationsSave({plat}) failed: {:?}", save.error);
    }

    let get_res = bus
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::IntegrationsGet)
        .await;
    assert!(get_res.ok, "{:?}", get_res.error);
    let view: GlobalIntegrationsView = serde_json::from_value(get_res.data.unwrap()).unwrap();
    let saved_platforms: BTreeSet<&str> = view
        .git_platforms
        .iter()
        .filter_map(|g| GitPlatformAuth::normalize_platform(&g.platform))
        .collect();
    assert!(saved_platforms.contains("github"));
    assert!(saved_platforms.contains("gitlab"));
    assert!(saved_platforms.contains("gitee"));
    assert!(saved_platforms.contains("gitea"));
    assert!(view.git_platforms.iter().all(|g| g.token_configured));
    // Raw token must never appear in view JSON
    let view_str = serde_json::to_string(&view).unwrap();
    assert!(!view_str.contains("tok_github_secret_99"));

    // Personal GitRepoOperate on a local bare repo + clone
    let bare_repo = tmp.0.join("bare.git");
    let clone_dir = tmp.0.join("worktree");
    assert!(
        Command::new("git")
            .args(["init", "--bare", bare_repo.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    let op_clone = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::GitRepoOperate {
                req: GitRepoOperateReq {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: "clone".into(),
                    repo_id: None,
                    repo_url: Some(bare_repo.to_string_lossy().into_owned()),
                    local_dir: Some(clone_dir.to_string_lossy().into_owned()),
                    platform: Some("gitea".into()),
                    branch: None,
                    target_branch: None,
                    pr_id: None,
                    pr_title: None,
                    pr_description: None,
                    worktree_card_id: None,
                    ..Default::default()
                },
            },
        )
        .await;
    assert!(op_clone.ok, "personal Git clone failed: {:?}", op_clone.error);
    assert!(clone_dir.join(".git").is_dir());

    // 2. Org Git branch protection & merge approval against real wpmmcc-org-server (if built)
    if let Some((org, init_dept)) =
        try_spawn_real_org_server(&tmp.0, "oinst_p2d_git", "org_p2d_git", None, "Eng").await
    {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let dev: Value = client
            .post(format!("{}/v1/org/members", org.base_url))
            .bearer_auth(&org.owner_token)
            .json(&json!({
                "login_handle": "git_dev@org_p2d_git.invalid",
                "display_name": "Git Dev",
                "password": "DevPassword123!",
                "role": "developer",
                "department_id": init_dept,
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dev_id = dev["member"]["member_id"].as_str().unwrap().to_string();

        let dev_login: Value = client
            .post(format!("{}/v1/org/auth/login", org.base_url))
            .json(&json!({
                "login_handle": "git_dev@org_p2d_git.invalid",
                "password": "DevPassword123!",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dev_tok = dev_login["access_token"].as_str().unwrap().to_string();

        let repo: Value = client
            .post(format!("{}/v1/org/git/repos", org.base_url))
            .bearer_auth(&org.owner_token)
            .json(&json!({
                "provider_kind": "self_hosted_gitea",
                "platform": "gitea",
                "repo_name": "org/core-app",
                "remote_url": "https://gitea.2d.internal/org/core-app.git",
                "default_branch": "main",
                "protected_branches": ["main"],
                "require_merge_approval": true,
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let repo_id = repo["repo"]["repo_id"].as_str().unwrap().to_string();

        // Grant dev write access (not maintainer / not owner)
        assert!(
            client
                .post(format!("{}/v1/org/git/grants", org.base_url))
                .bearer_auth(&org.owner_token)
                .json(&json!({
                    "repo_id": repo_id,
                    "subject_type": "member",
                    "subject_id": dev_id,
                    "access_mode": "write",
                    "can_approve_merge": false,
                }))
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );

        // Dev direct push to protected branch `main` MUST return 403 ORG_GIT_BRANCH_PROTECTED
        let push_main = client
            .post(format!("{}/v1/org/git/proxy/operate", org.base_url))
            .bearer_auth(&dev_tok)
            .json(&json!({
                "repo_id": repo_id,
                "action": "push",
                "branch": "main",
                "dry_run": true,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(push_main.status(), StatusCode::FORBIDDEN);
        let push_body: Value = push_main.json().await.unwrap();
        assert_eq!(push_body["code"], "ORG_GIT_BRANCH_PROTECTED");

        // Dev opens Merge Request; dev cannot self-approve (403); owner approves & merges
        let mr: Value = client
            .post(format!("{}/v1/org/git/merge-requests", org.base_url))
            .bearer_auth(&dev_tok)
            .json(&json!({
                "repo_id": repo_id,
                "title": "feat: p2d protected merge",
                "source_branch": "feat/p2d",
                "target_branch": "main",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let mr_id = mr["merge_request"]["mr_id"].as_str().unwrap().to_string();

        let self_approve = client
            .post(format!(
                "{}/v1/org/git/merge-requests/{mr_id}/approve",
                org.base_url
            ))
            .bearer_auth(&dev_tok)
            .json(&json!({"approve": true, "execute_merge": true}))
            .send()
            .await
            .unwrap();
        assert_eq!(self_approve.status(), StatusCode::FORBIDDEN);

        let owner_approve: Value = client
            .post(format!(
                "{}/v1/org/git/merge-requests/{mr_id}/approve",
                org.base_url
            ))
            .bearer_auth(&org.owner_token)
            .json(&json!({"approve": true, "execute_merge": true}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(owner_approve["merge_request"]["status"], "approved");
        assert_eq!(owner_approve["merged_verified"], false);
        assert_eq!(owner_approve["merge_request"]["upstream_merge_verified"], false);

        // GitOrgGiteaDeploy rejects unpinned :latest image tag through CommandBus
        let conn_owner = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeWorkspaceConnectOrg {
                    org_server_url: org.base_url.clone(),
                    login_handle: org.owner_login.clone(),
                    password: "OwnerPass-P2D-123!".into(),
                    device_label: Some("p2d-owner-box".into()),
                    request_offline_lease: Some(false),
                },
            )
            .await;
        assert!(conn_owner.ok, "{:?}", conn_owner.error);
        let org_ws_id = conn_owner.data.unwrap()["workspace"]["workspace_id"]
            .as_str()
            .unwrap()
            .to_string();

        let bad_gitea = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::GitOrgGiteaDeploy {
                    req: GitOrgGiteaDeployReq {
                        workspace_id: org_ws_id,
                        target_host_id: "host_1".into(),
                        container_name: Some("gitea".into()),
                        image: Some("gitea/gitea:latest".into()),
                        http_port: Some(3000),
                        ssh_port: Some(2222),
                        root_url: None,
                        admin_username: None,
                    },
                },
            )
            .await;
        assert!(!bad_gitea.ok, "Gitea :latest tag must be rejected");
        assert_eq!(bad_gitea.error.unwrap().code, ErrorCode::ValidationFailed);
    }
}

#[tokio::test]
async fn p2d_org_v4_streaming_templates_413_sign_dept_visibility_and_official_vs_this_org() {
    let tmp = TempDirGuard::new("org-tpl");
    let home_owner = tmp.0.join("home-owner");
    let home_a = tmp.0.join("home-a");
    let home_b = tmp.0.join("home-b");
    fs::create_dir_all(&home_owner).unwrap();
    fs::create_dir_all(&home_a).unwrap();
    fs::create_dir_all(&home_b).unwrap();

    let (bus_owner, _, _) = setup_unlocked_bus(&home_owner, "p2d-tpl-owner").await;
    let (bus_a, _, _) = setup_unlocked_bus(&home_a, "p2d-tpl-a").await;
    let (bus_b, _, _) = setup_unlocked_bus(&home_b, "p2d-tpl-b").await;

    let Some((org, dept_a)) =
        try_spawn_real_org_server(&tmp.0, "oinst_p2d_tpl", "org_p2d_tpl", None, "DeptA").await
    else {
        // If `wpmmcc-org-server` binary isn't built yet, still verify Personal Official vs ThisOrg fail-closed & SkillCatalogSearch.
        let p_cat = bus_owner
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeTemplateCatalogQuery {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    resource_kind: None,
                    target_platform: None,
                    direct_template_id: Some("otpl_foreign_private".into()),
                },
            )
            .await;
        assert!(!p_cat.ok);
        assert_eq!(p_cat.error.unwrap().code, ErrorCode::AuthScopeViolation);
        return;
    };

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let dept_b_resp: Value = client
        .post(format!("{}/v1/org/departments", org.base_url))
        .bearer_auth(&org.owner_token)
        .json(&json!({"name": "DeptB"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dept_b = dept_b_resp["department"]["department_id"]
        .as_str()
        .unwrap()
        .to_string();

    for (login, name, dept) in [
        ("mema@org_p2d_tpl.invalid", "Member A", &dept_a),
        ("memb@org_p2d_tpl.invalid", "Member B", &dept_b),
    ] {
        let m: Value = client
            .post(format!("{}/v1/org/members", org.base_url))
            .bearer_auth(&org.owner_token)
            .json(&json!({
                "login_handle": login,
                "display_name": name,
                "password": "DevPassword123!",
                "role": "developer",
                "department_id": dept,
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(m["ok"], true, "create member {login} failed: {m}");
    }

    let conn_owner = bus_owner
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: org.base_url.clone(),
                login_handle: org.owner_login.clone(),
                password: "OwnerPass-P2D-123!".into(),
                device_label: Some("owner-dev".into()),
                request_offline_lease: Some(false),
            },
        )
        .await;
    assert!(conn_owner.ok, "{:?}", conn_owner.error);
    let org_ws_id = conn_owner.data.unwrap()["workspace"]["workspace_id"]
        .as_str()
        .unwrap()
        .to_string();

    let conn_a = bus_a
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: org.base_url.clone(),
                login_handle: "mema@org_p2d_tpl.invalid".into(),
                password: "DevPassword123!".into(),
                device_label: Some("dev-a".into()),
                request_offline_lease: Some(false),
            },
        )
        .await;
    assert!(conn_a.ok, "{:?}", conn_a.error);

    let conn_b = bus_b
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: org.base_url.clone(),
                login_handle: "memb@org_p2d_tpl.invalid".into(),
                password: "DevPassword123!".into(),
                device_label: Some("dev-b".into()),
                request_offline_lease: Some(false),
            },
        )
        .await;
    assert!(conn_b.ok, "{:?}", conn_b.error);

    // 1. Set tiny policy quota (256 bytes) -> streaming upload of >256 bytes rejects with 413 TEMPLATE_TOO_LARGE
    let set_small = bus_owner
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::OrgTemplatePolicyUpdate {
                workspace_id: org_ws_id.clone(),
                policy: OrgTemplatePolicyDto {
                    max_template_bytes: 256,
                    storage_backend: "org_server_disk".into(),
                    s3_bucket: None,
                    s3_prefix: None,
                },
            },
        )
        .await;
    assert!(set_small.ok, "OrgTemplatePolicyUpdate failed: {:?}", set_small.error);

    let oversized_path = tmp.0.join("oversized.tar.zst");
    let oversized_bytes = vec![0x41u8; 512];
    fs::write(&oversized_path, &oversized_bytes).unwrap();

    let submit_413 = bus_owner
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::OrgTemplateSubmit {
                req: OrgTemplateSubmitReq {
                    workspace_id: org_ws_id.clone(),
                    template_id: None,
                    name: "TooBigTpl".into(),
                    resource_kind: "app_template".into(),
                    version: "1.0.0".into(),
                    summary: "oversized test".into(),
                    archive_path: oversized_path.to_string_lossy().into_owned(),
                    visibility_mode: Some("all_members".into()),
                    visible_department_ids: vec![],
                    visible_member_ids: vec![],
                },
            },
        )
        .await;
    assert!(!submit_413.ok, "oversized template upload must fail");
    let err_413 = submit_413.error.unwrap();
    assert!(
        err_413.message.contains("413")
            || err_413.message.contains("TEMPLATE_TOO_LARGE")
            || err_413.message.contains("超过")
            || err_413.message.contains("超出"),
        "expected 413 / size limit error, got: {}",
        err_413.message
    );
    // Also verify org-server returns HTTP 413 TEMPLATE_TOO_LARGE directly on streaming upload
    let direct_413 = client
        .post(format!("{}/v1/org/templates/upload", org.base_url))
        .bearer_auth(&org.owner_token)
        .header("content-type", "application/octet-stream")
        .header("x-template-name", "DirectTooBig")
        .header("x-template-kind", "app_template")
        .header("x-template-version", "1.0.0")
        .header("x-template-summary", "oversized")
        .header("x-expected-sha256", sha256_hex(&oversized_bytes))
        .header("x-template-filename", "oversized.tar.zst")
        .body(oversized_bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(direct_413.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body_413: Value = direct_413.json().await.unwrap();
    assert_eq!(body_413["code"], "TEMPLATE_TOO_LARGE");

    // 2. Restore generous quota, upload valid .tar.zst template via CommandBus streaming upload
    let restore_pol = bus_owner
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::OrgTemplatePolicyUpdate {
                workspace_id: org_ws_id.clone(),
                policy: OrgTemplatePolicyDto {
                    max_template_bytes: 1_048_576,
                    storage_backend: "org_server_disk".into(),
                    s3_bucket: None,
                    s3_prefix: None,
                },
            },
        )
        .await;
    assert!(restore_pol.ok, "{:?}", restore_pol.error);

    let archive_bytes = build_min_tar_zst("README.md", b"# DeptA Private App Template\n");
    let archive_sha = sha256_hex(&archive_bytes);
    let tpl_path = tmp.0.join("dept-a-tpl.tar.zst");
    fs::write(&tpl_path, &archive_bytes).unwrap();

    let submit_ok = bus_owner
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::OrgTemplateSubmit {
                req: OrgTemplateSubmitReq {
                    workspace_id: org_ws_id.clone(),
                    template_id: None,
                    name: "DeptA-Private-Kit".into(),
                    resource_kind: "app_template".into(),
                    version: "1.2.0".into(),
                    summary: "DeptA scoped app kit".into(),
                    archive_path: tpl_path.to_string_lossy().into_owned(),
                    visibility_mode: Some("departments".into()),
                    visible_department_ids: vec![dept_a.clone()],
                    visible_member_ids: vec![],
                },
            },
        )
        .await;
    assert!(submit_ok.ok, "OrgTemplateSubmit failed: {:?}", submit_ok.error);
    let tpl_id = submit_ok.data.unwrap()["template_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Review & approve with Ed25519 signature + DeptA visibility only
    let review_ok = bus_owner
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::OrgTemplateReview {
                req: OrgTemplateReviewReq {
                    workspace_id: org_ws_id.clone(),
                    template_id: tpl_id.clone(),
                    approved: true,
                    review_note: Some("verified for DeptA".into()),
                    visibility_mode: Some("departments".into()),
                    visible_department_ids: vec![dept_a.clone()],
                    visible_member_ids: vec![],
                },
                decision: Some("approve".into()),
                expected_version: Some("1.2.0".into()),
                expected_sha256: Some(archive_sha.clone()),
                allow_scope_escalation: false,
            },
        )
        .await;
    assert!(review_ok.ok, "OrgTemplateReview failed: {:?}", review_ok.error);
    let rev_data = review_ok.data.unwrap();
    assert_eq!(rev_data["approved_internal"], true);
    assert_eq!(rev_data["source_scope"], "this_org");

    // Verify Ed25519 signature on canonical payload directly via UnparsedPublicKey
    let sig_b64 = rev_data["template"]["signature_b64"]
        .as_str()
        .expect("signature_b64");
    let pub_b64 = rev_data["template"]["signer_public_key_b64"]
        .as_str()
        .unwrap_or(&org.org_pub_b64);
    let canonical_msg = format!(
        "wpmmcc-org-template-v1:oinst_p2d_tpl:{tpl_id}:1.2.0:{archive_sha}"
    );
    let pub_bytes = B64.decode(pub_b64).unwrap();
    let sig_bytes = B64.decode(sig_b64).unwrap();
    UnparsedPublicKey::new(&ED25519, &pub_bytes)
        .verify(canonical_msg.as_bytes(), &sig_bytes)
        .expect("Ed25519 org template signature must verify");

    // 4. DeptA member sees it (`source_scope == "this_org"`), DeptB member does NOT
    let q_a = bus_a
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeTemplateCatalogQuery {
                workspace_id: org_ws_id.clone(),
                resource_kind: None,
                target_platform: None,
                direct_template_id: Some(tpl_id.clone()),
            },
        )
        .await;
    assert!(q_a.ok, "DeptA member must see DeptA org template: {:?}", q_a.error);
    let qa_val = q_a.data.unwrap();
    assert_eq!(qa_val["source_scope"], "this_org");
    assert_eq!(qa_val["template"]["catalog_scope"], "org_private");

    let q_b = bus_b
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeTemplateCatalogQuery {
                workspace_id: org_ws_id.clone(),
                resource_kind: None,
                target_platform: None,
                direct_template_id: Some(tpl_id.clone()),
            },
        )
        .await;
    assert!(!q_b.ok, "DeptB member must NOT see DeptA-only template");
    assert_eq!(q_b.error.unwrap().code, ErrorCode::AuthScopeViolation);

    // 5. Personal workspace (`Official` scope) never sees `ThisOrg` template (`F05-01`)
    let q_personal_direct = bus_owner
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeTemplateCatalogQuery {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                resource_kind: None,
                target_platform: None,
                direct_template_id: Some(tpl_id.clone()),
            },
        )
        .await;
    assert!(!q_personal_direct.ok, "Personal workspace must fail closed on org template");
    assert_eq!(
        q_personal_direct.error.unwrap().code,
        ErrorCode::AuthScopeViolation
    );

    let q_personal_list = bus_owner
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeTemplateCatalogQuery {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                resource_kind: None,
                target_platform: None,
                direct_template_id: None,
            },
        )
        .await;
    assert!(q_personal_list.ok, "{:?}", q_personal_list.error);
    let p_data = q_personal_list.data.unwrap();
    let p_rows = p_data["templates"].as_array().unwrap();
    assert!(!p_rows.is_empty());
    assert!(p_data["org_templates"].as_array().unwrap().is_empty());
    for row in p_rows {
        let entry: FadeTemplateCatalogEntry =
            serde_json::from_value(row["entry"].clone()).unwrap();
        assert_ne!(entry.catalog_scope, "org_private");
        assert_ne!(entry.template_id, tpl_id);
        assert_eq!(row["source_scope"], "official");
    }
    assert_eq!(
        serde_json::to_value(FadeTemplateSourceScope::Official).unwrap(),
        json!("official")
    );
    assert_eq!(
        serde_json::to_value(FadeTemplateSourceScope::ThisOrg).unwrap(),
        json!("this_org")
    );

    // Official SkillCatalogSearch never leaks org-private templates
    let sk_res = bus_owner
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::SkillCatalogSearch {
                query: None,
                category_id: None,
                kind: None,
                api_base_url: Some("http://127.0.0.1:9".into()),
                force_sync: Some(false),
                page: Some(1),
                page_size: Some(20),
            },
        )
        .await;
    assert!(sk_res.ok, "SkillCatalogSearch failed: {:?}", sk_res.error);
    let sk_str = serde_json::to_string(&sk_res.data.unwrap()).unwrap();
    assert!(!sk_str.contains(&tpl_id));
}

#[tokio::test]
async fn p2d_license_v1_signature_preservation_and_v2_seat_limit_enforcement() {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pub_b64 = B64.encode(kp.public_key().as_ref());

    // 1. v1 license skips `seat_limit: None` and empty `included_features` so signing bytes remain v1-identical
    let lic_v1 = sign_v1_or_v2_license(&kp, "oinst_v1_compat", "org_v1_compat", None);
    let v1_payload_json = serde_json::to_string(&lic_v1.payload).unwrap();
    assert!(!v1_payload_json.contains("seat_limit"));
    assert!(!v1_payload_json.contains("included_features"));
    assert!(lic_v1.verify_signature(Some(&pub_b64)).is_ok());

    // Tampering with seat_limit without re-signing fails signature verification
    let mut tampered = lic_v1.clone();
    tampered.payload.seat_limit = Some(999);
    assert!(tampered.verify_signature(Some(&pub_b64)).is_err());

    // 2. O01 node-only licensing: legacy v2 cert's `seat_limit = 2` is verified as historical
    // metadata and does NOT block member #3; optional local Owner `internal_member_soft_cap`
    // enforces `403 ORG_INTERNAL_MEMBER_CAP_REACHED` when configured.
    let tmp = TempDirGuard::new("seats");
    if let Some((org, init_dept)) =
        try_spawn_real_org_server(&tmp.0, "oinst_seats_2", "org_seats_2", Some(2), "Core").await
    {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        // Owner holds #1; member #2 and #3 both succeed under O01 node-only licensing
        for (idx, handle) in [
            (2, "seat2@org_seats_2.invalid"),
            (3, "seat3@org_seats_2.invalid"),
        ] {
            let m = client
                .post(format!("{}/v1/org/members", org.base_url))
                .bearer_auth(&org.owner_token)
                .json(&json!({
                    "login_handle": handle,
                    "display_name": format!("Member {idx}"),
                    "password": "sample-member-value-123",
                    "role": "developer",
                    "department_id": init_dept,
                }))
                .send()
                .await
                .unwrap();
            assert!(
                m.status().is_success(),
                "O01 node-only license must not block member #{idx} on legacy seat_limit=2, got {}",
                m.status()
            );
        }

        // Local Owner may optionally set `internal_member_soft_cap = 3` -> member #4 blocked
        let cap_resp = client
            .put(format!("{}/v1/org/policy/member-cap", org.base_url))
            .bearer_auth(&org.owner_token)
            .json(&json!({ "internal_member_soft_cap": 3 }))
            .send()
            .await
            .unwrap();
        assert_eq!(cap_resp.status(), StatusCode::OK);

        let m4 = client
            .post(format!("{}/v1/org/members", org.base_url))
            .bearer_auth(&org.owner_token)
            .json(&json!({
                "login_handle": "seat4@org_seats_2.invalid",
                "display_name": "Member 4",
                "password": "sample-member-value-123",
                "role": "developer",
                "department_id": init_dept,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(m4.status(), StatusCode::FORBIDDEN);
        let m4_body: Value = m4.json().await.unwrap();
        assert_eq!(m4_body["code"], "ORG_INTERNAL_MEMBER_CAP_REACHED");
    }
}
