//! Integration tests for Shared Wire Contracts (A, B, C) & O-02 Governance Controls:
//! - Contract A: `POST /v1/org/revocations/{revocation_id}/handoff` (post-revocation device auth,
//!   path-traversal rejection, Ed25519 receipt signature verification, asset recovery)
//! - Contract B: `POST /v1/org/git/proxy/operate` (`proxy_remote_url`) + `/v1/org/git/http-proxy/{repo_id}/*`
//!   real `git clone` / `git push` Smart-HTTP credential brokering, read-only & B04 push block,
//!   and pkt-line `protected_branches` push block (`403 ORG_GIT_BRANCH_PROTECTED`)
//! - Contract C: `member_backup_enabled` toggle (`GET/POST /v1/org/policy`, `GET /v1/org/info`),
//!   non-owner member personal-in-org escrow (`escrow-wrap`, `presign-upload`, `ledger`, `escrow-unwrap`,
//!   `POST /v1/org/backups/presign-download` with strict member scope), `storage_s3` Vault roundtrip
//!   across both `org_templates_stream` and `backup_escrow`, and Org Snapshot / DR Restore Set S3 sync
//! - O-02.3: All 30 `console_actions` on `GET /v1/org/auth/me` + Admin delegation, invitation revocation,
//!   member `department_id` update, device policy toggles, and CF/Bastion tunnel route revocation.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{Path as AxumPath, State},
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::{any, put},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use flate2::{Compression, write::GzEncoder};
use reqwest::Client;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use uuid::Uuid;
use wpmmcc_org_server::{ALL_CONSOLE_FADE_ACTIONS, OrgServerState, build_org_server_router};
use wpmmcc_protocol::{
    FadeHandoffManifest, FadeWorkspace, OrgInstanceLicensePayload, SignedOrgInstanceLicense,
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

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn build_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (path, data) in entries {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        builder.append_data(&mut hdr, *path, *data).unwrap();
    }
    builder.finish().unwrap();
    let raw = builder.into_inner().unwrap();
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw).unwrap();
    enc.finish().unwrap()
}

async fn spawn_bootstrapped_org(
    inst_id: &str,
    org_id: &str,
) -> (
    String,
    String,
    OrgServerState,
    Ed25519KeyPair,
    TempDirGuard,
) {
    let dir = TempDirGuard::new("org_contracts_test");
    let mut state = OrgServerState::open(&dir.0, Some(inst_id)).unwrap();
    let boot_tok = format!("boot_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    state.bootstrap_token = Some(boot_tok.clone());
    state.allow_test_clock = true;
    *state.clock_override.lock().unwrap() = Some("2026-12-20T00:00:00Z".into());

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
    let base = format!("http://{addr}");

    let lic = SignedOrgInstanceLicense::sign_with_keypair(
        OrgInstanceLicensePayload {
            schema_version: 2,
            license_id: "lic_contracts_1".into(),
            order_id: "ord_contracts_1".into(),
            org_instance_id: inst_id.into(),
            organization_id: Some(org_id.into()),
            plan_sku: "org_node_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-12-01T00:00:00Z".into(),
            expires_at: "2028-12-01T00:00:00Z".into(),
            seat_limit: None,
            included_features: vec![],
        },
        &cloud_kp,
    )
    .unwrap();

    let client = Client::builder().no_proxy().build().unwrap();
    let boot_resp = client
        .post(format!("{base}/v1/org/bootstrap"))
        .header("x-org-bootstrap-token", &boot_tok)
        .json(&json!({
            "organization_name": "Contracts Org",
            "organization_id": org_id,
            "first_admin_login": "owner@contracts.local",
            "first_admin_password": "OwnerPassword#2026",
            "first_admin_display_name": "Org Owner",
            "signed_license": lic,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(boot_resp.status(), StatusCode::OK);

    let login: Value = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({
            "login_handle": "owner@contracts.local",
            "password": "OwnerPassword#2026",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let owner_tok = login["access_token"].as_str().unwrap().to_string();

    (base, owner_tok, state, cloud_kp, dir)
}

#[tokio::test]
async fn contract_a_http_revocation_handoff_upload_verifies_sig_and_recovers_assets() {
    let (base, owner_tok, state, _cloud_kp, _dir) =
        spawn_bootstrapped_org("oinst_ca", "org_ca").await;
    let client = Client::builder().no_proxy().build().unwrap();

    // Create developer member, login with device, and register device
    let created: Value = client
        .post(format!("{base}/v1/org/members"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "login_handle": "dev-handoff@contracts.local",
            "display_name": "Dev Handoff",
            "password": "DevPassword#2026",
            "role": "developer",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev_id = created["member"]["member_id"].as_str().unwrap().to_string();

    let dev_login: Value = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({
            "login_handle": "dev-handoff@contracts.local",
            "password": "DevPassword#2026",
            "device_id": "dev_mac_01",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev_stale_tok = dev_login["access_token"].as_str().unwrap().to_string();

    let reg_dev = client
        .post(format!("{base}/v1/org/devices/register"))
        .bearer_auth(&dev_stale_tok)
        .json(&json!({
            "device_id": "dev_mac_01",
            "device_label": "Dev MacBook",
            "platform_os": "macos",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_dev.status(), StatusCode::OK);

    // Revoke member -> dev_stale_tok is immediately invalidated on normal endpoints
    let rev_res: Value = client
        .post(format!("{base}/v1/org/revocations"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "member_id": dev_id,
            "trigger": "admin_remove_member",
            "reason": "Contract A handoff test",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rev_id = rev_res["revocation"]["revocation_id"]
        .as_str()
        .unwrap()
        .to_string();
    let ws_id = FadeWorkspace::canonical_org_workspace_id("oinst_ca", "org_ca");

    // Normal authenticated endpoint rejects the revoked member's bearer token
    assert_eq!(
        client
            .get(format!("{base}/v1/org/auth/me"))
            .bearer_auth(&dev_stale_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Path traversal in handoff upload MUST be rejected
    let evil_bytes = b"traversal";
    let bad_manifest = FadeHandoffManifest {
        schema_version: 1,
        revocation_id: rev_id.clone(),
        workspace_id: ws_id.clone(),
        device_id: "dev_mac_01".into(),
        member_id: dev_id.clone(),
        files: BTreeMap::from([("unsynced/../evil.txt".into(), sha256_hex(evil_bytes))]),
    };
    let traversal_resp = client
        .post(format!("{base}/v1/org/revocations/{rev_id}/handoff"))
        .json(&json!({
            "manifest": bad_manifest,
            "files_b64": {
                "unsynced/../evil.txt": B64.encode(evil_bytes),
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(traversal_resp.status(), StatusCode::BAD_REQUEST);

    // Unknown device MUST be rejected (404)
    let f1 = b"# Unsynced ERP architecture notes\n";
    let f2 = b"const pendingPatch = 42;\n";
    let unknown_dev_manifest = FadeHandoffManifest {
        schema_version: 1,
        revocation_id: rev_id.clone(),
        workspace_id: ws_id.clone(),
        device_id: "dev_unknown_99".into(),
        member_id: dev_id.clone(),
        files: BTreeMap::from([("projects/erp/NOTES.md".into(), sha256_hex(f1))]),
    };
    let unknown_resp = client
        .post(format!("{base}/v1/org/revocations/{rev_id}/handoff"))
        .json(&json!({
            "manifest": unknown_dev_manifest,
            "files_b64": { "projects/erp/NOTES.md": B64.encode(f1) }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_resp.status(), StatusCode::NOT_FOUND);

    // Valid handoff upload succeeds even when carrying the invalidated bearer token + x-device-id header!
    let manifest = FadeHandoffManifest {
        schema_version: 1,
        revocation_id: rev_id.clone(),
        workspace_id: ws_id,
        device_id: "dev_mac_01".into(),
        member_id: dev_id.clone(),
        files: BTreeMap::from([
            ("projects/erp/NOTES.md".into(), sha256_hex(f1)),
            ("unsynced/patch.js".into(), sha256_hex(f2)),
        ]),
    };
    let upload_resp = client
        .post(format!("{base}/v1/org/revocations/{rev_id}/handoff"))
        .bearer_auth(&dev_stale_tok)
        .header("x-device-id", "dev_mac_01")
        .json(&json!({
            "manifest": manifest,
            "files_b64": {
                "projects/erp/NOTES.md": B64.encode(f1),
                "unsynced/patch.js": B64.encode(f2),
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(upload_resp.status(), StatusCode::OK);
    let upload_json: Value = upload_resp.json().await.unwrap();
    assert_eq!(upload_json["ok"], true);
    assert_eq!(upload_json["revocation_id"], rev_id);
    let sig_b64 = upload_json["receipt_signature_b64"].as_str().unwrap();
    assert!(
        manifest.verify_receipt(&state.public_key_b64(), sig_b64),
        "Ed25519 handoff receipt signature failed verification"
    );

    // Admin lists & downloads recovered handoff asset
    let assets_json: Value = client
        .get(format!("{base}/v1/org/revocations/{rev_id}/handoff/assets"))
        .bearer_auth(&owner_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(assets_json["assets"].as_array().unwrap().len(), 2);

    let dl_bytes = client
        .get(format!(
            "{base}/v1/org/revocations/{rev_id}/handoff/download?device_id=dev_mac_01&path=projects/erp/NOTES.md"
        ))
        .bearer_auth(&owner_tok)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(dl_bytes.as_ref(), f1);
}

#[derive(Clone)]
struct UpstreamGitCgiState {
    git_http_backend: PathBuf,
    project_root: PathBuf,
    expected_basic_auth: String,
    seen_auth_headers: Arc<Mutex<Vec<String>>>,
}

async fn handle_upstream_git_cgi(
    State(st): State<UpstreamGitCgiState>,
    method: Method,
    headers: HeaderMap,
    uri: Uri,
    AxumPath(tail): AxumPath<String>,
    body: Bytes,
) -> Response {
    let got_auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    st.seen_auth_headers.lock().unwrap().push(got_auth.clone());

    if got_auth != st.expected_basic_auth {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"Upstream Git\"")],
            "Upstream PAT mismatch",
        )
            .into_response();
    }

    let path_info = format!("/{}", tail.trim_start_matches('/'));
    let query = uri.query().unwrap_or("").to_string();
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let git_proto = headers
        .get("git-protocol")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let backend_bin = st.git_http_backend.clone();
    let project_root = st.project_root.clone();
    let body_vec = body.to_vec();
    let raw = tokio::task::spawn_blocking(move || {
        let project_root_env = if cfg!(windows) {
            project_root.to_string_lossy().replace('\\', "/")
        } else {
            project_root.to_string_lossy().into_owned()
        };
        let mut cmd = Command::new(&backend_bin);
        cmd.env("GIT_PROJECT_ROOT", &project_root_env)
            .env("GIT_HTTP_EXPORT_ALL", "1")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env(
                "GIT_CONFIG_GLOBAL",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .env("PATH_INFO", &path_info)
            .env("REQUEST_METHOD", method.as_str())
            .env("QUERY_STRING", &query)
            .env("REMOTE_USER", "org-vault-bot")
            .env("REMOTE_ADDR", "127.0.0.1")
            .env("CONTENT_LENGTH", body_vec.len().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !content_type.is_empty() {
            cmd.env("CONTENT_TYPE", &content_type);
        }
        if !git_proto.is_empty() {
            cmd.env("HTTP_GIT_PROTOCOL", &git_proto);
        }

        let mut child = cmd.spawn().expect("spawn git-http-backend");
        if let Some(mut stdin) = child.stdin.take()
            && !body_vec.is_empty()
        {
            let _ = stdin.write_all(&body_vec);
        }
        child.wait_with_output().expect("wait git-http-backend").stdout
    })
    .await
    .expect("join git-http-backend");

    let (hdr_bytes, body_bytes) = if let Some(idx) = raw.windows(4).position(|w| w == b"\r\n\r\n")
    {
        (&raw[..idx], &raw[idx + 4..])
    } else if let Some(idx) = raw.windows(2).position(|w| w == b"\n\n") {
        (&raw[..idx], &raw[idx + 2..])
    } else {
        (&[][..], raw.as_slice())
    };

    let mut status = StatusCode::OK;
    let mut resp_headers = Vec::new();
    for line in String::from_utf8_lossy(hdr_bytes).lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("status") {
                if let Some(code_s) = val.split_whitespace().next()
                    && let Ok(code_u16) = code_s.parse::<u16>()
                    && let Ok(sc) = StatusCode::from_u16(code_u16)
                {
                    status = sc;
                }
            } else if let (Ok(hn), Ok(hv)) = (
                header::HeaderName::from_bytes(key.as_bytes()),
                header::HeaderValue::from_str(val),
            ) {
                resp_headers.push((hn, hv));
            }
        }
    }

    let mut resp = Response::new(Body::from(body_bytes.to_vec()));
    *resp.status_mut() = status;
    for (hn, hv) in resp_headers {
        resp.headers_mut().insert(hn, hv);
    }
    resp
}

fn find_git_http_backend() -> PathBuf {
    let out = Command::new("git")
        .arg("--exec-path")
        .output()
        .expect("git --exec-path");
    assert!(out.status.success());
    let dir = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    let bin = if cfg!(windows) {
        let exe = dir.join("git-http-backend.exe");
        if exe.exists() {
            exe
        } else {
            dir.join("git-http-backend")
        }
    } else {
        dir.join("git-http-backend")
    };
    assert!(bin.exists(), "git-http-backend missing at {}", bin.display());
    bin
}

fn run_git(cwd: &Path, args: &[&str]) -> std::process::Output {
    let mut cmd = Command::new("git");
    cmd.current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("NO_PROXY", "*")
        .env("no_proxy", "*")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .args(["-c", "credential.helper=", "-c", "core.autocrlf=false"]);
    if !cfg!(windows) {
        cmd.env("GIT_ASKPASS", "/usr/bin/true");
    }
    cmd.args(args).output().expect("run git")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contract_b_git_smart_http_proxy_real_clone_push_and_protected_branch_block() {
    let (base, owner_tok, state, _cloud_kp, tmp) =
        spawn_bootstrapped_org("oinst_cb", "org_cb").await;
    let client = Client::builder().no_proxy().build().unwrap();

    // 1. Initialize real upstream bare repo + seed initial commit on `main`
    let git_root = tmp.0.join("upstream-git-root");
    fs::create_dir_all(&git_root).unwrap();
    let bare_repo = git_root.join("erp.git");
    assert!(
        run_git(&git_root, &["init", "--bare", "--initial-branch=main", "erp.git"])
            .status
            .success()
    );
    assert!(
        run_git(&bare_repo, &["config", "http.receivepack", "true"])
            .status
            .success()
    );

    let seed_dir = tmp.0.join("seed-work");
    fs::create_dir_all(&seed_dir).unwrap();
    assert!(run_git(&seed_dir, &["init", "-b", "main"]).status.success());
    assert!(run_git(&seed_dir, &["config", "user.email", "seed@org.local"]).status.success());
    assert!(run_git(&seed_dir, &["config", "user.name", "Seed"]).status.success());
    fs::write(seed_dir.join("README.md"), "# ERP Core\n").unwrap();
    assert!(run_git(&seed_dir, &["add", "README.md"]).status.success());
    assert!(run_git(&seed_dir, &["commit", "-m", "initial"]).status.success());
    assert!(
        run_git(
            &seed_dir,
            &["push", bare_repo.to_str().unwrap(), "main:main"]
        )
        .status
        .success()
    );

    // 2. Spawn upstream Git Smart-HTTP server gated by secret PAT `upstream_pat_never_leaks_777`
    let upstream_pat = "upstream_pat_never_leaks_777";
    let expected_basic = format!(
        "Basic {}",
        B64.encode(format!("x-access-token:{upstream_pat}"))
    );
    let seen_auth = Arc::new(Mutex::new(Vec::new()));
    let cgi_state = UpstreamGitCgiState {
        git_http_backend: find_git_http_backend(),
        project_root: git_root.clone(),
        expected_basic_auth: expected_basic,
        seen_auth_headers: seen_auth.clone(),
    };
    let upstream_app = Router::new()
        .route("/{*tail}", any(handle_upstream_git_cgi))
        .with_state(cgi_state);
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, upstream_app).await;
    });
    let upstream_repo_url = format!("http://{up_addr}/erp.git");

    // 3. Store upstream PAT in Org Vault & register Git repo + developer member
    let vault_res: Value = client
        .post(format!("{base}/v1/org/vault/secrets"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "scope_kind": "git_platform",
            "target_id": "gitea_erp",
            "secret_fields": { "api_token": upstream_pat },
            "metadata": { "auth_kind": "api_token" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let vault_sid = vault_res["secret"]["secret_id"].as_str().unwrap().to_string();

    let repo_res: Value = client
        .post(format!("{base}/v1/org/git/repos"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "repo_name": "core/erp",
            "platform": "gitea",
            "remote_url": upstream_repo_url,
            "default_branch": "main",
            "protected_branches": ["main"],
            "require_merge_approval": true,
            "vault_secret_id": vault_sid,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let repo_id = repo_res["repo"]["repo_id"].as_str().unwrap().to_string();

    let dev_res: Value = client
        .post(format!("{base}/v1/org/members"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "login_handle": "dev-git@contracts.local",
            "display_name": "Dev Git",
            "password": "DevPassword#2026",
            "role": "developer",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev_id = dev_res["member"]["member_id"].as_str().unwrap().to_string();
    let dev_tok: String = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({
            "login_handle": "dev-git@contracts.local",
            "password": "DevPassword#2026",
        }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 4. Read-only grant -> real `git clone` works via `proxy_remote_url`, push is 403!
    let grant_res: Value = client
        .post(format!("{base}/v1/org/git/grants"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "repo_id": repo_id,
            "member_id": dev_id,
            "access_mode": "read",
            "branch_protection": true,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let grant_id = grant_res["grant"]["grant_id"].as_str().unwrap().to_string();

    let op_clone: Value = client
        .post(format!("{base}/v1/org/git/proxy/operate"))
        .bearer_auth(&dev_tok)
        .json(&json!({ "repo_id": repo_id, "action": "clone" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!op_clone.to_string().contains(upstream_pat));
    let ro_proxy_tok = op_clone["proxy_token"].as_str().unwrap();
    let proxy_remote_url = op_clone["proxy_remote_url"].as_str().unwrap();
    assert_eq!(
        proxy_remote_url,
        format!("{base}/v1/org/git/http-proxy/{repo_id}")
    );

    // Also verify X-Forwarded-Proto + Host header resolution
    let op_fwd: Value = client
        .post(format!("{base}/v1/org/git/proxy/operate"))
        .bearer_auth(&dev_tok)
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "git-proxy.org.example")
        .json(&json!({ "repo_id": repo_id, "action": "fetch" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        op_fwd["proxy_remote_url"],
        format!("https://git-proxy.org.example/v1/org/git/http-proxy/{repo_id}")
    );

    let authed_ro_url = proxy_remote_url.replacen(
        "http://",
        &format!("http://x-access-token:{ro_proxy_tok}@"),
        1,
    );
    let clone_dir = tmp.0.join("dev-clone");
    let clone_out = run_git(
        &tmp.0,
        &["clone", &authed_ro_url, clone_dir.to_str().unwrap()],
    );
    assert!(
        clone_out.status.success(),
        "git clone through Smart-HTTP proxy failed: {}",
        String::from_utf8_lossy(&clone_out.stderr)
    );
    assert_eq!(
        fs::read_to_string(clone_dir.join("README.md")).unwrap(),
        "# ERP Core\n"
    );

    // Read-only token denied on info/refs?service=git-receive-pack (403)
    let ro_push_probe = client
        .get(format!(
            "{proxy_remote_url}/info/refs?service=git-receive-pack"
        ))
        .basic_auth("x-access-token", Some(ro_proxy_tok))
        .send()
        .await
        .unwrap();
    assert_eq!(ro_push_probe.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        ro_push_probe.json::<Value>().await.unwrap()["code"],
        "ORG_GIT_READONLY_DENIED"
    );

    // 5. Upgrade grant to `write` (`branch_protection: true`) -> push to `feat/smart-http` succeeds, push to `main` blocked 403!
    assert_eq!(
        client
            .post(format!("{base}/v1/org/git/grants"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "grant_id": grant_id,
                "repo_id": repo_id,
                "member_id": dev_id,
                "access_mode": "write",
                "branch_protection": true,
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let op_rw: Value = client
        .post(format!("{base}/v1/org/git/proxy/operate"))
        .bearer_auth(&dev_tok)
        .json(&json!({
            "repo_id": repo_id,
            "action": "push",
            "branch": "feat/smart-http",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rw_proxy_tok = op_rw["proxy_token"].as_str().unwrap();
    let authed_rw_url = proxy_remote_url.replacen(
        "http://",
        &format!("http://x-access-token:{rw_proxy_tok}@"),
        1,
    );
    assert!(
        run_git(&clone_dir, &["remote", "set-url", "origin", &authed_rw_url])
            .status
            .success()
    );
    assert!(run_git(&clone_dir, &["config", "user.email", "dev@org.local"]).status.success());
    assert!(run_git(&clone_dir, &["config", "user.name", "Dev"]).status.success());

    // Feature branch push succeeds!
    assert!(
        run_git(&clone_dir, &["checkout", "-b", "feat/smart-http"])
            .status
            .success()
    );
    fs::write(clone_dir.join("feature.txt"), "smart-http-brokered\n").unwrap();
    assert!(run_git(&clone_dir, &["add", "feature.txt"]).status.success());
    assert!(run_git(&clone_dir, &["commit", "-m", "feat commit"]).status.success());
    let push_feat_out = run_git(&clone_dir, &["push", "origin", "feat/smart-http"]);
    assert!(
        push_feat_out.status.success(),
        "git push to feature branch failed: {}",
        String::from_utf8_lossy(&push_feat_out.stderr)
    );

    // Verify upstream bare repo received `refs/heads/feat/smart-http` AND never saw `fade_git_...`!
    let verify_branch = run_git(&bare_repo, &["rev-parse", "--verify", "refs/heads/feat/smart-http"]);
    assert!(verify_branch.status.success());
    {
        let auths = seen_auth.lock().unwrap();
        assert!(!auths.is_empty());
        assert!(
            auths.iter().all(|a| !a.contains("fade_git_")),
            "proxy token leaked to upstream: {auths:?}"
        );
    }

    // Attempt real `git push origin HEAD:main` using the same RW token -> BLOCKED by pkt-line inspection!
    let push_main_cli = run_git(&clone_dir, &["push", "origin", "HEAD:main"]);
    assert!(
        !push_main_cli.status.success(),
        "push to protected main branch must fail!"
    );

    // Also verify HTTP JSON error code `ORG_GIT_BRANCH_PROTECTED` directly on pkt-line receive-pack POST
    let cmd_line = format!(
        "{} {} refs/heads/main\0 report-status side-band-64k\n",
        "0".repeat(40),
        "1".repeat(40)
    );
    let pkt_len = cmd_line.len() + 4;
    let pkt_body = format!("{pkt_len:04x}{cmd_line}0000");
    let direct_prot = client
        .post(format!("{proxy_remote_url}/git-receive-pack"))
        .bearer_auth(rw_proxy_tok)
        .header(
            header::CONTENT_TYPE,
            "application/x-git-receive-pack-request",
        )
        .body(pkt_body)
        .send()
        .await
        .unwrap();
    assert_eq!(direct_prot.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        direct_prot.json::<Value>().await.unwrap()["code"],
        "ORG_GIT_BRANCH_PROTECTED"
    );

    // B04 License expiry blocks git-receive-pack while keeping read clone/fetch working
    *state.clock_override.lock().unwrap() = Some("2029-06-01T00:00:00Z".into());
    // Extend proxy token expiry in DB so we isolate B04 license check
    {
        let conn = state.conn.lock().unwrap();
        conn.execute(
            "UPDATE org_git_proxy_tokens SET expires_at = '2030-01-01T00:00:00Z'",
            [],
        )
        .unwrap();
    }
    let expired_push = client
        .get(format!(
            "{proxy_remote_url}/info/refs?service=git-receive-pack"
        ))
        .bearer_auth(rw_proxy_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(expired_push.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        expired_push.json::<Value>().await.unwrap()["code"],
        "LICENSE_EXPIRED_MUTATION_RESTRICTED"
    );
}

#[derive(Clone, Default)]
struct MockS3State {
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

async fn mock_s3_handler(
    State(s3): State<MockS3State>,
    method: Method,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let query = uri.query().unwrap_or("");
    let has_sigv4 = query.contains("X-Amz-Signature=")
        || headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256"));
    if !has_sigv4 {
        return (StatusCode::FORBIDDEN, "Missing SigV4 auth").into_response();
    }
    let full_key = format!("{bucket}/{}", key.trim_start_matches('/'));
    match method {
        Method::PUT => {
            s3.objects.lock().unwrap().insert(full_key, body.to_vec());
            (StatusCode::OK, [("etag", "\"mock-etag-1\"")], "").into_response()
        }
        Method::HEAD => match s3.objects.lock().unwrap().get(&full_key) {
            Some(b) => (
                StatusCode::OK,
                [(header::CONTENT_LENGTH, b.len().to_string())],
                "",
            )
                .into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        },
        Method::GET => match s3.objects.lock().unwrap().get(&full_key).cloned() {
            Some(b) => (StatusCode::OK, b).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        },
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

#[tokio::test]
async fn contract_c_member_backup_toggle_presign_download_s3_roundtrip_and_dr_oss_sync() {
    let (base, owner_tok, _state, _cloud_kp, _tmp) =
        spawn_bootstrapped_org("oinst_cc", "org_cc").await;
    let client = Client::builder().no_proxy().build().unwrap();

    // 1. Spawn local mock S3 server
    let s3_state = MockS3State::default();
    let s3_app = Router::new()
        .route(
            "/{bucket}/{*key}",
            put(mock_s3_handler)
                .get(mock_s3_handler)
                .head(mock_s3_handler),
        )
        .with_state(s3_state.clone());
    let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_addr = s3_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(s3_listener, s3_app).await;
    });
    let s3_endpoint = format!("http://{s3_addr}");

    // 2. Verify snapshots succeed gracefully locally with `oss_uploaded: false` when S3 is NOT configured
    let local_snap: Value = client
        .post(format!("{base}/v1/org/backups"))
        .bearer_auth(&owner_tok)
        .json(&json!({ "note": "before s3 configured" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(local_snap["ok"], true);
    assert_eq!(local_snap["oss_uploaded"], false);
    assert!(local_snap["oss_object_key"].is_null());

    // 3. Configure `storage_s3` in Org Vault using O-02.1 schema -> verify BOTH templates S3 & backup escrow work with zero 412!
    let upsert_s3 = client
        .post(format!("{base}/v1/org/vault/secrets"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "scope_kind": "storage_s3",
            "target_id": "org_primary_s3",
            "secret_fields": {
                "access_key_id": "AKIAORGPRIMARY",
                "secret_access_key": "s3_secret_key_never_exposed_123",
                "api_token": "s3_secret_key_never_exposed_123"
            },
            "metadata": {
                "auth_kind": "s3_access_key",
                "endpoint": s3_endpoint,
                "region": "us-east-1",
                "bucket": "fade-org-store",
                "prefix": "org-cc",
                "addressing_style": "path_style",
                "access_key_id": "AKIAORGPRIMARY"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(upsert_s3.status(), StatusCode::OK);

    // Switch template policy to `org_s3_oss` and upload a template -> zero 412!
    assert_eq!(
        client
            .put(format!("{base}/v1/org/templates/policy"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "storage_backend": "org_s3_oss",
                "s3_bucket": "fade-org-store",
                "s3_prefix": "org-templates",
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .put(format!(
                "{base}/v1/org/members/{}/grants",
                client
                    .get(format!("{base}/v1/org/auth/me"))
                    .bearer_auth(&owner_tok)
                    .send()
                    .await
                    .unwrap()
                    .json::<Value>()
                    .await
                    .unwrap()["member"]["member_id"]
                    .as_str()
                    .unwrap()
            ))
            .bearer_auth(&owner_tok)
            .json(&json!({ "role": "owner" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN // owner self-edit guard works as expected; owner already has TemplateAuthorInternal
    );
    let tpl_archive = build_tar_gz(&[("SKILL.md", b"# S3 Skill\n")]);
    let init_up: Value = client
        .post(format!("{base}/v1/org/templates/uploads"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "name": "S3 Roundtrip Skill",
            "resource_kind": "skill",
            "version": "1.0.0",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let up_id = init_up["upload_id"].as_str().unwrap();
    let put_tpl = client
        .put(format!("{base}/v1/org/templates/uploads/{up_id}/content"))
        .bearer_auth(&owner_tok)
        .body(tpl_archive)
        .send()
        .await
        .unwrap();
    assert_eq!(put_tpl.status(), StatusCode::OK);

    // 4. Verify `GET /v1/org/info` and `GET /v1/org/policy` expose `member_backup_enabled: true`
    let info: Value = client
        .get(format!("{base}/v1/org/info"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["member_backup_enabled"], true);

    let pol: Value = client
        .get(format!("{base}/v1/org/policy"))
        .bearer_auth(&owner_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pol["member_backup_enabled"], true);

    // 5. Create regular `developer` member (WITHOUT BackupCreate / BackupRestore!)
    let dev_created: Value = client
        .post(format!("{base}/v1/org/members"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "login_handle": "dev-backup@contracts.local",
            "display_name": "Dev Backup",
            "password": "DevPassword#2026",
            "role": "developer",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev_id = dev_created["member"]["member_id"]
        .as_str()
        .unwrap()
        .to_string();
    let dev_tok = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({
            "login_handle": "dev-backup@contracts.local",
            "password": "DevPassword#2026",
        }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Regular developer performs full personal-in-org backup escrow roundtrip!
    let wrap_res: Value = client
        .post(format!("{base}/v1/org/backups/escrow-wrap"))
        .bearer_auth(&dev_tok)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wrap_res["ok"], true);
    let dek_b64 = wrap_res["dek_b64"].as_str().unwrap().to_string();
    let key_id = wrap_res["key_id"].as_str().unwrap().to_string();
    let wrapped_dek_b64 = wrap_res["wrapped_dek_b64"].as_str().unwrap().to_string();
    let dek_nonce_b64 = wrap_res["dek_nonce_b64"].as_str().unwrap().to_string();

    let dev_obj_key = format!("members/{dev_id}/personal-ws-1.wpmbak");
    let backup_payload = b"WPMBAK1-ENCRYPTED-ARCHIVE-BYTES";
    let presign_up: Value = client
        .post(format!("{base}/v1/org/backups/presign-upload"))
        .bearer_auth(&dev_tok)
        .json(&json!({
            "object_key": dev_obj_key,
            "size_bytes": backup_payload.len(),
            "plaintext_sha256": sha256_hex(backup_payload),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(presign_up["ok"], true);
    let put_url = presign_up["presigned_url"].as_str().unwrap();
    let bak_id = presign_up["backup_id"].as_str().unwrap().to_string();
    assert_eq!(
        client
            .put(put_url)
            .body(backup_payload.to_vec())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    assert_eq!(
        client
            .post(format!("{base}/v1/org/backups/ledger"))
            .bearer_auth(&dev_tok)
            .json(&json!({
                "backup_id": bak_id,
                "remote_object_key": dev_obj_key,
                "plaintext_sha256": sha256_hex(backup_payload),
                "size_bytes": backup_payload.len(),
                "encrypted": true,
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let dev_ledger: Value = client
        .get(format!("{base}/v1/org/backups/ledger"))
        .bearer_auth(&dev_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dev_ledger["records"].as_array().unwrap().len(), 1);

    // Regular developer unwraps DEK & presigns download for own object
    let unwrap_res: Value = client
        .post(format!("{base}/v1/org/backups/escrow-unwrap"))
        .bearer_auth(&dev_tok)
        .json(&json!({
            "key_id": key_id,
            "wrapped_dek_b64": wrapped_dek_b64,
            "dek_nonce_b64": dek_nonce_b64,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unwrap_res["dek_b64"], dek_b64);

    let presign_dl: Value = client
        .post(format!("{base}/v1/org/backups/presign-download"))
        .bearer_auth(&dev_tok)
        .json(&json!({
            "object_key": dev_obj_key,
            "backup_id": bak_id,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(presign_dl["ok"], true);
    assert_eq!(presign_dl["object_key"], dev_obj_key);
    assert_eq!(presign_dl["expires_in_secs"], 900);
    let dl_url = presign_dl["download_url"].as_str().unwrap();
    let downloaded = client.get(dl_url).send().await.unwrap().bytes().await.unwrap();
    assert_eq!(downloaded.as_ref(), backup_payload);

    // Scope isolation: developer CANNOT presign-download another member's object!
    let cross_member_dl = client
        .post(format!("{base}/v1/org/backups/presign-download"))
        .bearer_auth(&dev_tok)
        .json(&json!({ "object_key": "members/mem_someone_else/secret.wpmbak" }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_member_dl.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        cross_member_dl.json::<Value>().await.unwrap()["code"],
        "ORG_BACKUP_SCOPE_DENIED"
    );

    // 6. Disable `member_backup_enabled` via `POST /v1/org/policy` -> developer gets 403 `ORG_MEMBER_BACKUP_DISABLED`, Owner still allowed!
    let disable_pol: Value = client
        .post(format!("{base}/v1/org/policy"))
        .bearer_auth(&owner_tok)
        .json(&json!({ "member_backup_enabled": false }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(disable_pol["member_backup_enabled"], false);
    assert_eq!(
        client
            .get(format!("{base}/v1/org/info"))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["member_backup_enabled"],
        false
    );

    for (method, url, body) in [
        ("GET", format!("{base}/v1/org/backups/ledger"), None),
        (
            "POST",
            format!("{base}/v1/org/backups/escrow-wrap"),
            Some(json!({})),
        ),
        (
            "POST",
            format!("{base}/v1/org/backups/presign-upload"),
            Some(json!({ "object_key": dev_obj_key })),
        ),
        (
            "POST",
            format!("{base}/v1/org/backups/presign-download"),
            Some(json!({ "object_key": dev_obj_key })),
        ),
        (
            "POST",
            format!("{base}/v1/org/backups/escrow-unwrap"),
            Some(json!({
                "key_id": key_id,
                "wrapped_dek_b64": wrapped_dek_b64,
                "dek_nonce_b64": dek_nonce_b64,
            })),
        ),
    ] {
        let resp = if method == "GET" {
            client.get(&url).bearer_auth(&dev_tok).send().await.unwrap()
        } else {
            client
                .post(&url)
                .bearer_auth(&dev_tok)
                .json(&body.unwrap())
                .send()
                .await
                .unwrap()
        };
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "expected 403 on {url}");
        assert_eq!(
            resp.json::<Value>().await.unwrap()["code"],
            "ORG_MEMBER_BACKUP_DISABLED"
        );
    }

    // Owner still succeeds while `member_backup_enabled == false`
    assert_eq!(
        client
            .post(format!("{base}/v1/org/backups/presign-download"))
            .bearer_auth(&owner_tok)
            .json(&json!({ "object_key": dev_obj_key }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 7. Org SQLite Snapshot & DR Restore Set automatically sync to S3 when `storage_s3` is configured!
    let s3_snap: Value = client
        .post(format!("{base}/v1/org/backups"))
        .bearer_auth(&owner_tok)
        .json(&json!({ "note": "s3 synced snapshot" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let snap_id = s3_snap["backup"]["backup_id"].as_str().unwrap();
    let expected_snap_key = format!("org-system-snapshots/{snap_id}.db");
    assert_eq!(s3_snap["oss_uploaded"], true);
    assert_eq!(s3_snap["oss_object_key"], expected_snap_key);
    assert!(
        s3_state
            .objects
            .lock()
            .unwrap()
            .contains_key(&format!("fade-org-store/{expected_snap_key}"))
    );

    let s3_rset: Value = client
        .post(format!("{base}/v1/org/backups/restore-sets"))
        .bearer_auth(&owner_tok)
        .json(&json!({ "note": "s3 synced DR set" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rset_id = s3_rset["set_id"].as_str().unwrap();
    let expected_rset_key = format!("org-dr-restore-sets/{rset_id}.tar.gz");
    assert_eq!(s3_rset["oss_uploaded"], true);
    assert_eq!(s3_rset["oss_object_key"], expected_rset_key);
    assert!(
        s3_state
            .objects
            .lock()
            .unwrap()
            .contains_key(&format!("fade-org-store/{expected_rset_key}"))
    );

    let listed_rsets: Value = client
        .get(format!("{base}/v1/org/backups/restore-sets"))
        .bearer_auth(&owner_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed_rsets["restore_sets"][0]["oss_uploaded"], true);
    assert_eq!(
        listed_rsets["restore_sets"][0]["oss_object_key"],
        expected_rset_key
    );
}

#[tokio::test]
async fn o02_3_all_30_console_actions_invite_revoke_dept_update_device_policy_and_route_revoke() {
    let (base, owner_tok, _state, _cloud_kp, _tmp) =
        spawn_bootstrapped_org("oinst_o023", "org_o023").await;
    let client = Client::builder().no_proxy().build().unwrap();

    // 1. Create Admin granted ALL 30 console FadeActions -> verify `GET /v1/org/auth/me` returns all 30!
    assert_eq!(ALL_CONSOLE_FADE_ACTIONS.len(), 30);
    let admin_res: Value = client
        .post(format!("{base}/v1/org/members"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "login_handle": "admin@contracts.local",
            "display_name": "Full Admin",
            "password": "AdminPassword#2026",
            "role": "admin",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_id = admin_res["member"]["member_id"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        client
            .put(format!("{base}/v1/org/members/{admin_id}/grants"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "role": "admin",
                "extra_actions": ALL_CONSOLE_FADE_ACTIONS,
                "reason": "Grant all 30 console actions to admin",
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let admin_tok = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({
            "login_handle": "admin@contracts.local",
            "password": "AdminPassword#2026",
        }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let admin_me: Value = client
        .get(format!("{base}/v1/org/auth/me"))
        .bearer_auth(&admin_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let returned_actions: Vec<String> = admin_me["console_actions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    assert_eq!(returned_actions.len(), 30);
    for must_have in [
        "workflow_manage",
        "workflow_run",
        "project_export",
        "remote_deploy_prod",
        "agent_use",
        "agent_extension_install",
        "local_runtime_exec",
    ] {
        assert!(
            returned_actions.iter().any(|a| a == must_have),
            "missing `{must_have}` in console_actions"
        );
    }
    assert!(!returned_actions.iter().any(|a| a == "template_submit_public"));

    // 2. Non-owner Admin creates department, updates member's `department_id` & delegates `workflow_run` + `project_export`!
    let dept_res: Value = client
        .post(format!("{base}/v1/org/departments"))
        .bearer_auth(&admin_tok)
        .json(&json!({ "name": "Platform Dept" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dept_id = dept_res["department"]["department_id"]
        .as_str()
        .unwrap()
        .to_string();

    let viewer_res: Value = client
        .post(format!("{base}/v1/org/members"))
        .bearer_auth(&admin_tok)
        .json(&json!({
            "login_handle": "viewer@contracts.local",
            "display_name": "Viewer Member",
            "password": "ViewerPassword#2026",
            "role": "viewer",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let viewer_id = viewer_res["member"]["member_id"]
        .as_str()
        .unwrap()
        .to_string();

    let updated_viewer: Value = client
        .put(format!("{base}/v1/org/members/{viewer_id}/grants"))
        .bearer_auth(&admin_tok)
        .json(&json!({
            "department_id": dept_id,
            "extra_actions": ["workflow_run", "project_export", "agent_use"],
            "reason": "Admin delegation & department assignment",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(updated_viewer["member"]["department_id"], dept_id);

    // 3. Invitation revoke (`POST /v1/org/invitations/{invite_code}/revoke` via masked `invite_id` AND raw `invite_code`)
    let inv1: Value = client
        .post(format!("{base}/v1/org/invitations"))
        .bearer_auth(&admin_tok)
        .json(&json!({
            "login_handle": "inv1@contracts.local",
            "display_name": "Inv 1",
            "role": "developer",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let inv1_code = inv1["invite_code"].as_str().unwrap().to_string();
    let inv_list: Value = client
        .get(format!("{base}/v1/org/invitations"))
        .bearer_auth(&admin_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let inv1_masked_id = inv_list["invitations"][0]["invite_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(inv_list["invitations"][0]["invite_code"].is_null());

    assert_eq!(
        client
            .post(format!("{base}/v1/org/invitations/{inv1_masked_id}/revoke"))
            .bearer_auth(&admin_tok)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/org/invitations/accept"))
            .json(&json!({ "invite_code": inv1_code, "password": "Password#2026" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );

    // 4. Device policy toggle (`POST /v1/org/devices/{device_id}/policy`)
    let v_login: Value = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({
            "login_handle": "viewer@contracts.local",
            "password": "ViewerPassword#2026",
            "device_id": "dev_viewer_01",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let v_tok = v_login["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        client
            .post(format!("{base}/v1/org/devices/register"))
            .bearer_auth(&v_tok)
            .json(&json!({
                "device_id": "dev_viewer_01",
                "device_label": "Viewer Laptop",
                "platform_os": "linux",
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let dev_pol: Value = client
        .post(format!("{base}/v1/org/devices/dev_viewer_01/policy"))
        .bearer_auth(&admin_tok)
        .json(&json!({
            "local_exec_authorized": false,
            "offline_lease_allowed": false,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dev_pol["device"]["local_exec_authorized"], false);
    assert_eq!(dev_pol["device"]["offline_lease_allowed"], false);
    assert_eq!(
        client
            .post(format!("{base}/v1/org/offline-leases/issue"))
            .bearer_auth(&v_tok)
            .json(&json!({ "device_id": "dev_viewer_01" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 5. CF route creation & `DELETE /v1/org/cf/routes/{route_id}` revocation
    assert_eq!(
        client
            .post(format!("{base}/v1/org/cf/grants"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "member_id": admin_id,
                "zone_domain": "app.contracts.internal",
                "allowed_subdomains": ["*.app.contracts.internal"],
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let cf_route: Value = client
        .post(format!("{base}/v1/org/cf/routes"))
        .bearer_auth(&admin_tok)
        .json(&json!({
            "hostname": "demo.app.contracts.internal",
            "local_target_url": "http://127.0.0.1:3000",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cf_route_id = cf_route["route"]["route_id"].as_str().unwrap();
    assert_eq!(
        client
            .delete(format!("{base}/v1/org/cf/routes/{cf_route_id}"))
            .bearer_auth(&admin_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let cf_routes_after: Value = client
        .get(format!("{base}/v1/org/cf/routes"))
        .bearer_auth(&admin_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cf_routes_after["routes"][0]["status"], "revoked");
}
