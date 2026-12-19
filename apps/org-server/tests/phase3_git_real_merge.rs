//! Phase 3 F02 / V23 integration tests:
//! Real upstream Git merge execution (Gitea, GitHub, GitLab) + honest MR state machine +
//! commit/diff/policy review lock + protected branch self-approval guard +
//! timeout reconciliation without duplicate merge + legacy unverified record normalization.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post, put},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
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
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Debug)]
enum MockMergeBehavior {
    Succeed {
        merged_commit_sha: String,
    },
    Conflict {
        body: String,
    },
    AuthDenied {
        body: String,
    },
    /// Delays the HTTP response by `response_delay_ms`, while completing the merge in upstream
    /// state after `commit_after_ms` so the caller times out and must reconcile via read-back.
    TimeoutAfterCommit {
        commit_after_ms: u64,
        response_delay_ms: u64,
        merged_commit_sha: String,
    },
}

#[derive(Clone, Debug)]
struct MockPrRecord {
    merged: bool,
    merge_commit_sha: Option<String>,
    target_branch: String,
    behavior: MockMergeBehavior,
    last_merge_method: Option<String>,
    last_head_sha: Option<String>,
}

type BranchMap = Arc<Mutex<HashMap<(String, String, String), String>>>;
type PrMap = Arc<Mutex<HashMap<(String, String, u64), MockPrRecord>>>;

#[derive(Clone)]
struct FakeUpstreamState {
    expected_token: String,
    /// Map `(platform, repo_key, branch)` -> head commit SHA
    branches: BranchMap,
    /// Map `(platform, repo_key, pr_number)` -> PR state & merge behavior
    prs: PrMap,
    merge_calls: Arc<AtomicUsize>,
    pr_readback_calls: Arc<AtomicUsize>,
    branch_readback_calls: Arc<AtomicUsize>,
}

impl FakeUpstreamState {
    fn new(expected_token: impl Into<String>) -> Self {
        Self {
            expected_token: expected_token.into(),
            branches: Arc::new(Mutex::new(HashMap::new())),
            prs: Arc::new(Mutex::new(HashMap::new())),
            merge_calls: Arc::new(AtomicUsize::new(0)),
            pr_readback_calls: Arc::new(AtomicUsize::new(0)),
            branch_readback_calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn set_branch(&self, platform: &str, repo_key: &str, branch: &str, sha: &str) {
        self.branches.lock().unwrap().insert(
            (
                platform.to_string(),
                repo_key.to_string(),
                branch.to_string(),
            ),
            sha.to_string(),
        );
    }

    fn set_pr(
        &self,
        platform: &str,
        repo_key: &str,
        pr_number: u64,
        target_branch: &str,
        behavior: MockMergeBehavior,
    ) {
        self.prs.lock().unwrap().insert(
            (platform.to_string(), repo_key.to_string(), pr_number),
            MockPrRecord {
                merged: false,
                merge_commit_sha: None,
                target_branch: target_branch.to_string(),
                behavior,
                last_merge_method: None,
                last_head_sha: None,
            },
        );
    }

    fn merge_call_count(&self) -> usize {
        self.merge_calls.load(Ordering::SeqCst)
    }
}

fn check_auth(headers: &HeaderMap, platform: &str, expected: &str) -> bool {
    match platform {
        "gitea" => headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|h| h == format!("token {expected}")),
        "github" => headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|h| h == format!("Bearer {expected}")),
        "gitlab" => headers
            .get("private-token")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|h| h == expected),
        _ => false,
    }
}

async fn handle_fake_merge(
    st: FakeUpstreamState,
    platform: &str,
    repo_key: String,
    pr_number: u64,
    headers: HeaderMap,
    body: Value,
) -> axum::response::Response {
    st.merge_calls.fetch_add(1, Ordering::SeqCst);
    if !check_auth(&headers, platform, &st.expected_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "message": "bad upstream token" })),
        )
            .into_response();
    }

    let method = match platform {
        "gitea" => body["Do"].as_str().map(str::to_string),
        "github" => body["merge_method"].as_str().map(str::to_string),
        "gitlab" => Some(if body["squash"].as_bool().unwrap_or(false) {
            "squash".to_string()
        } else {
            "merge".to_string()
        }),
        _ => None,
    };
    let head_sha = match platform {
        "gitea" => body["head_commit_id"].as_str().map(str::to_string),
        _ => body["sha"].as_str().map(str::to_string),
    };

    let (behavior, target_branch) = {
        let mut prs = st.prs.lock().unwrap();
        let Some(pr) = prs.get_mut(&(platform.to_string(), repo_key.clone(), pr_number)) else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "message": "PR not found" })),
            )
                .into_response();
        };
        pr.last_merge_method = method;
        pr.last_head_sha = head_sha;
        (pr.behavior.clone(), pr.target_branch.clone())
    };

    match behavior {
        MockMergeBehavior::Succeed { merged_commit_sha } => {
            {
                let mut prs = st.prs.lock().unwrap();
                if let Some(pr) = prs.get_mut(&(platform.to_string(), repo_key.clone(), pr_number)) {
                    pr.merged = true;
                    pr.merge_commit_sha = Some(merged_commit_sha.clone());
                }
            }
            st.set_branch(platform, &repo_key, &target_branch, &merged_commit_sha);
            match platform {
                "gitea" => (
                    StatusCode::OK,
                    Json(json!({ "merged": true, "sha": merged_commit_sha })),
                )
                    .into_response(),
                "github" => (
                    StatusCode::OK,
                    Json(json!({
                        "sha": merged_commit_sha,
                        "merged": true,
                        "message": "Pull Request successfully merged"
                    })),
                )
                    .into_response(),
                "gitlab" => (
                    StatusCode::OK,
                    Json(json!({
                        "state": "merged",
                        "merge_commit_sha": merged_commit_sha,
                    })),
                )
                    .into_response(),
                _ => StatusCode::BAD_REQUEST.into_response(),
            }
        }
        MockMergeBehavior::Conflict { body } => (
            StatusCode::CONFLICT,
            Json(json!({ "message": body })),
        )
            .into_response(),
        MockMergeBehavior::AuthDenied { body } => (
            StatusCode::FORBIDDEN,
            Json(json!({ "message": body })),
        )
            .into_response(),
        MockMergeBehavior::TimeoutAfterCommit {
            commit_after_ms,
            response_delay_ms,
            merged_commit_sha,
        } => {
            let st_bg = st.clone();
            let plat_bg = platform.to_string();
            let repo_bg = repo_key.clone();
            let branch_bg = target_branch.clone();
            let sha_bg = merged_commit_sha.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(commit_after_ms)).await;
                {
                    let mut prs = st_bg.prs.lock().unwrap();
                    if let Some(pr) = prs.get_mut(&(plat_bg.clone(), repo_bg.clone(), pr_number)) {
                        pr.merged = true;
                        pr.merge_commit_sha = Some(sha_bg.clone());
                    }
                }
                st_bg.set_branch(&plat_bg, &repo_bg, &branch_bg, &sha_bg);
            });
            tokio::time::sleep(Duration::from_millis(response_delay_ms)).await;
            (
                StatusCode::OK,
                Json(json!({ "merged": true, "sha": merged_commit_sha })),
            )
                .into_response()
        }
    }
}

async fn spawn_fake_upstream(st: FakeUpstreamState) -> String {
    let app = Router::new()
        // --- Gitea (/api/v1/...) ---
        .route(
            "/api/v1/repos/{owner}/{repo}/pulls/{pr}/merge",
            post(
                |State(st): State<FakeUpstreamState>,
                 AxumPath((owner, repo, pr)): AxumPath<(String, String, u64)>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    handle_fake_merge(st, "gitea", format!("{owner}/{repo}"), pr, headers, body).await
                },
            ),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/pulls/{pr}",
            get(
                |State(st): State<FakeUpstreamState>,
                 AxumPath((owner, repo, pr)): AxumPath<(String, String, u64)>,
                 headers: HeaderMap| async move {
                    st.pr_readback_calls.fetch_add(1, Ordering::SeqCst);
                    if !check_auth(&headers, "gitea", &st.expected_token) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let prs = st.prs.lock().unwrap();
                    let Some(rec) = prs.get(&("gitea".to_string(), format!("{owner}/{repo}"), pr))
                    else {
                        return StatusCode::NOT_FOUND.into_response();
                    };
                    (
                        StatusCode::OK,
                        Json(json!({
                            "number": pr,
                            "merged": rec.merged,
                            "merge_commit_sha": rec.merge_commit_sha,
                        })),
                    )
                        .into_response()
                },
            ),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/branches/{branch}",
            get(
                |State(st): State<FakeUpstreamState>,
                 AxumPath((owner, repo, branch)): AxumPath<(String, String, String)>,
                 headers: HeaderMap| async move {
                    st.branch_readback_calls.fetch_add(1, Ordering::SeqCst);
                    if !check_auth(&headers, "gitea", &st.expected_token) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let branches = st.branches.lock().unwrap();
                    let Some(sha) =
                        branches.get(&("gitea".to_string(), format!("{owner}/{repo}"), branch.clone()))
                    else {
                        return StatusCode::NOT_FOUND.into_response();
                    };
                    (
                        StatusCode::OK,
                        Json(json!({
                            "name": branch,
                            "commit": { "id": sha },
                        })),
                    )
                        .into_response()
                },
            ),
        )
        // --- GitHub (/repos/...) ---
        .route(
            "/repos/{owner}/{repo}/pulls/{pr}/merge",
            put(
                |State(st): State<FakeUpstreamState>,
                 AxumPath((owner, repo, pr)): AxumPath<(String, String, u64)>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    handle_fake_merge(st, "github", format!("{owner}/{repo}"), pr, headers, body).await
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr}",
            get(
                |State(st): State<FakeUpstreamState>,
                 AxumPath((owner, repo, pr)): AxumPath<(String, String, u64)>,
                 headers: HeaderMap| async move {
                    st.pr_readback_calls.fetch_add(1, Ordering::SeqCst);
                    if !check_auth(&headers, "github", &st.expected_token) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let prs = st.prs.lock().unwrap();
                    let Some(rec) = prs.get(&("github".to_string(), format!("{owner}/{repo}"), pr))
                    else {
                        return StatusCode::NOT_FOUND.into_response();
                    };
                    (
                        StatusCode::OK,
                        Json(json!({
                            "number": pr,
                            "merged": rec.merged,
                            "merge_commit_sha": rec.merge_commit_sha,
                        })),
                    )
                        .into_response()
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/branches/{branch}",
            get(
                |State(st): State<FakeUpstreamState>,
                 AxumPath((owner, repo, branch)): AxumPath<(String, String, String)>,
                 headers: HeaderMap| async move {
                    st.branch_readback_calls.fetch_add(1, Ordering::SeqCst);
                    if !check_auth(&headers, "github", &st.expected_token) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let branches = st.branches.lock().unwrap();
                    let Some(sha) =
                        branches.get(&("github".to_string(), format!("{owner}/{repo}"), branch.clone()))
                    else {
                        return StatusCode::NOT_FOUND.into_response();
                    };
                    (
                        StatusCode::OK,
                        Json(json!({
                            "name": branch,
                            "commit": { "sha": sha },
                        })),
                    )
                        .into_response()
                },
            ),
        )
        // --- GitLab (/api/v4/projects/...) ---
        .route(
            "/api/v4/projects/{project}/merge_requests/{pr}/merge",
            put(
                |State(st): State<FakeUpstreamState>,
                 AxumPath((project, pr)): AxumPath<(String, u64)>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    handle_fake_merge(st, "gitlab", project, pr, headers, body).await
                },
            ),
        )
        .route(
            "/api/v4/projects/{project}/merge_requests/{pr}",
            get(
                |State(st): State<FakeUpstreamState>,
                 AxumPath((project, pr)): AxumPath<(String, u64)>,
                 headers: HeaderMap| async move {
                    st.pr_readback_calls.fetch_add(1, Ordering::SeqCst);
                    if !check_auth(&headers, "gitlab", &st.expected_token) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let prs = st.prs.lock().unwrap();
                    let Some(rec) = prs.get(&("gitlab".to_string(), project, pr)) else {
                        return StatusCode::NOT_FOUND.into_response();
                    };
                    (
                        StatusCode::OK,
                        Json(json!({
                            "iid": pr,
                            "state": if rec.merged { "merged" } else { "opened" },
                            "merge_commit_sha": rec.merge_commit_sha,
                        })),
                    )
                        .into_response()
                },
            ),
        )
        .route(
            "/api/v4/projects/{project}/repository/branches/{branch}",
            get(
                |State(st): State<FakeUpstreamState>,
                 AxumPath((project, branch)): AxumPath<(String, String)>,
                 headers: HeaderMap| async move {
                    st.branch_readback_calls.fetch_add(1, Ordering::SeqCst);
                    if !check_auth(&headers, "gitlab", &st.expected_token) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let branches = st.branches.lock().unwrap();
                    let Some(sha) =
                        branches.get(&("gitlab".to_string(), project, branch.clone()))
                    else {
                        return StatusCode::NOT_FOUND.into_response();
                    };
                    (
                        StatusCode::OK,
                        Json(json!({
                            "name": branch,
                            "commit": { "id": sha },
                        })),
                    )
                        .into_response()
                },
            ),
        )
        .with_state(st);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

struct OrgFixture {
    base: String,
    state: OrgServerState,
    client: Client,
    owner_tok: String,
    dev_id: String,
    dev_tok: String,
    maintainer_id: String,
    maintainer_tok: String,
    _dir: TempDirGuard,
}

async fn setup_org_fixture(suffix: &str) -> OrgFixture {
    let dir = TempDirGuard::new(&format!("org_f02_{suffix}"));
    let inst_id = format!("oinst_f02_{suffix}");
    let org_id = format!("org_f02_{suffix}");
    let mut state = OrgServerState::open(&dir.0, Some(&inst_id)).unwrap();
    state.bootstrap_token = Some(Uuid::new_v4().simple().to_string());
    state.allow_test_clock = true;
    *state.clock_override.lock().unwrap() = Some("2026-12-19T12:00:00Z".into());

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
    let client = Client::builder().no_proxy().build().unwrap();

    let lic = SignedOrgInstanceLicense::sign_with_keypair(
        OrgInstanceLicensePayload {
            schema_version: 2,
            license_id: format!("lic_f02_{suffix}"),
            order_id: format!("ord_f02_{suffix}"),
            org_instance_id: inst_id,
            organization_id: Some(org_id.clone()),
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-12-01T00:00:00Z".into(),
            expires_at: "2028-01-01T00:00:00Z".into(),
            seat_limit: Some(10),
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
            "organization_name": format!("F02 Test Org {suffix}"),
            "organization_id": org_id,
            "first_admin_login": "owner@f02.invalid",
            "first_admin_password": "TestPass-F02-Owner!",
            "first_admin_display_name": "Owner",
            "initial_department_name": "Eng",
            "signed_license": lic,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(boot["ok"], true, "bootstrap failed: {boot}");
    let dept_id = boot["initial_department_id"].as_str().unwrap().to_string();

    let owner_login: Value = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "owner@f02.invalid", "password": "TestPass-F02-Owner!"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let owner_tok = owner_login["access_token"].as_str().unwrap().to_string();

    let dev: Value = client
        .post(format!("{base}/v1/org/members"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "login_handle": "dev@f02.invalid",
            "display_name": "Dev",
            "password": "TestPass-F02-Dev!",
            "role": "developer",
            "department_id": dept_id,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev_id = dev["member"]["member_id"].as_str().unwrap().to_string();
    let dev_login: Value = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "dev@f02.invalid", "password": "TestPass-F02-Dev!"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev_tok = dev_login["access_token"].as_str().unwrap().to_string();

    let maint: Value = client
        .post(format!("{base}/v1/org/members"))
        .bearer_auth(&owner_tok)
        .json(&json!({
            "login_handle": "maint@f02.invalid",
            "display_name": "Maintainer",
            "password": "TestPass-F02-Maint!",
            "role": "developer",
            "department_id": dept_id,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let maintainer_id = maint["member"]["member_id"].as_str().unwrap().to_string();
    let maint_login: Value = client
        .post(format!("{base}/v1/org/auth/login"))
        .json(&json!({"login_handle": "maint@f02.invalid", "password": "TestPass-F02-Maint!"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let maintainer_tok = maint_login["access_token"].as_str().unwrap().to_string();

    OrgFixture {
        base,
        state,
        client,
        owner_tok,
        dev_id,
        dev_tok,
        maintainer_id,
        maintainer_tok,
        _dir: dir,
    }
}

async fn store_git_vault_secret(fx: &OrgFixture, target_id: &str, token: &str) -> String {
    let sec: Value = fx
        .client
        .post(format!("{}/v1/org/vault/secrets", fx.base))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({
            "scope_kind": "git_platform",
            "target_id": target_id,
            "secret_fields": { "api_token": token },
            "metadata": { "label": target_id }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    sec["secret"]["secret_id"].as_str().unwrap().to_string()
}

async fn setup_repo_and_grants(
    fx: &OrgFixture,
    platform: &str,
    repo_name: &str,
    remote_url: &str,
    vault_secret_id: Option<&str>,
) -> String {
    let repo: Value = fx
        .client
        .post(format!("{}/v1/org/git/repos", fx.base))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({
            "provider_kind": if platform == "gitea" { "self_hosted_gitea" } else { "external_git" },
            "platform": platform,
            "repo_name": repo_name,
            "remote_url": remote_url,
            "default_branch": "main",
            "protected_branches": ["main", "master"],
            "require_merge_approval": true,
            "vault_secret_id": vault_secret_id,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(repo["ok"], true, "upsert repo failed: {repo}");
    let repo_id = repo["repo"]["repo_id"].as_str().unwrap().to_string();

    // Dev gets write grant (not reviewer)
    assert_eq!(
        fx.client
            .post(format!("{}/v1/org/git/grants", fx.base))
            .bearer_auth(&fx.owner_tok)
            .json(&json!({
                "repo_id": repo_id,
                "member_id": fx.dev_id,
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

    // Maintainer gets maintainer grant (can_approve_merge=true, non-admin)
    assert_eq!(
        fx.client
            .post(format!("{}/v1/org/git/grants", fx.base))
            .bearer_auth(&fx.owner_tok)
            .json(&json!({
                "repo_id": repo_id,
                "member_id": fx.maintainer_id,
                "access_mode": "maintainer",
                "branch_protection": true,
                "require_merge_approval": true,
                "can_approve_merge": true,
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    repo_id
}

#[tokio::test]
async fn f02_no_upstream_executor_never_fakes_merged() {
    let fx = setup_org_fixture("no_upstream").await;

    // Case A: metadata-only repo with NO vault secret
    let repo_no_secret = setup_repo_and_grants(
        &fx,
        "gitea",
        "acme/meta-only",
        "https://git.meta.invalid/acme/meta-only.git",
        None,
    )
    .await;

    let mr_a: Value = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests", fx.base))
        .bearer_auth(&fx.dev_tok)
        .json(&json!({
            "repo_id": repo_no_secret,
            "title": "Metadata-only MR",
            "source_branch": "feat/meta",
            "target_branch": "main",
            "source_commit_sha": "aaa1111",
            "target_commit_sha": "bbb2222",
            "upstream_pr_number": 10,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mr_a["merge_request"]["status"], "pending");
    let mr_a_id = mr_a["merge_request"]["mr_id"].as_str().unwrap().to_string();

    let res_a: Value = fx
        .client
        .post(format!(
            "{}/v1/org/git/merge-requests/{mr_a_id}/approve",
            fx.base
        ))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({ "approve": true, "execute_merge": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(res_a["ok"], true);
    assert_eq!(res_a["merged_verified"], false);
    assert_eq!(res_a["status"], "approved");
    assert_eq!(res_a["merge_request"]["status"], "approved");
    assert_eq!(res_a["merge_request"]["upstream_merge_verified"], false);
    assert!(res_a["merge_request"]["merged_at"].is_null());
    assert!(res_a["merge_request"]["merged_commit_sha"].is_null());
    assert!(
        res_a["message"]
            .as_str()
            .unwrap()
            .contains("已批准，待仓库合并")
    );
    assert!(
        res_a["merge_request"]["merge_error"]
            .as_str()
            .unwrap()
            .contains("未配置上游仓库合并执行器")
    );

    // Case B: repo WITH vault secret, but MR has NO upstream_pr_number
    let sec_id = store_git_vault_secret(&fx, "gitea_no_pr", "fixture_tok_nopr").await;
    let repo_no_pr = setup_repo_and_grants(
        &fx,
        "gitea",
        "acme/no-pr",
        "https://git.meta.invalid/acme/no-pr.git",
        Some(&sec_id),
    )
    .await;
    let mr_b: Value = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests", fx.base))
        .bearer_auth(&fx.dev_tok)
        .json(&json!({
            "repo_id": repo_no_pr,
            "title": "No PR number MR",
            "source_branch": "feat/nopr",
            "target_branch": "main",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mr_b_id = mr_b["merge_request"]["mr_id"].as_str().unwrap().to_string();

    let res_b: Value = fx
        .client
        .post(format!(
            "{}/v1/org/git/merge-requests/{mr_b_id}/approve",
            fx.base
        ))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({ "approve": true, "execute_merge": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(res_b["status"], "approved");
    assert_eq!(res_b["merged_verified"], false);
    assert_eq!(res_b["merge_request"]["status"], "approved");
    assert!(res_b["merge_request"]["merged_at"].is_null());
}

#[tokio::test]
async fn f02_protected_branch_self_approval_and_emergency_override_audit() {
    let fx = setup_org_fixture("self_approve").await;
    let upstream_state = FakeUpstreamState::new("fixture_tok_self_01");
    upstream_state.set_branch("gitea", "acme/sec", "feat/hotfix", "aaaa1111");
    upstream_state.set_branch("gitea", "acme/sec", "main", "00001111");
    upstream_state.set_pr(
        "gitea",
        "acme/sec",
        77,
        "main",
        MockMergeBehavior::Succeed {
            merged_commit_sha: "ffff7777aaaa8888".into(),
        },
    );
    let upstream_base = spawn_fake_upstream(upstream_state.clone()).await;
    let sec_id = store_git_vault_secret(&fx, "gitea_self", "fixture_tok_self_01").await;
    let repo_id = setup_repo_and_grants(
        &fx,
        "gitea",
        "acme/sec",
        &format!("{upstream_base}/acme/sec.git"),
        Some(&sec_id),
    )
    .await;

    // 1. Maintainer opens MR targeting protected `main` -> cannot self-approve even with emergency_override
    let mr_maint: Value = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests", fx.base))
        .bearer_auth(&fx.maintainer_tok)
        .json(&json!({
            "repo_id": repo_id,
            "title": "Maintainer self PR",
            "source_branch": "feat/maint",
            "target_branch": "main",
            "upstream_pr_number": 77,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mr_maint_id = mr_maint["merge_request"]["mr_id"].as_str().unwrap().to_string();

    let maint_self = fx
        .client
        .post(format!(
            "{}/v1/org/git/merge-requests/{mr_maint_id}/approve",
            fx.base
        ))
        .bearer_auth(&fx.maintainer_tok)
        .json(&json!({ "approve": true, "execute_merge": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(maint_self.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        maint_self.json::<Value>().await.unwrap()["code"],
        "ORG_GIT_SELF_APPROVAL_DENIED"
    );

    let maint_override = fx
        .client
        .post(format!(
            "{}/v1/org/git/merge-requests/{mr_maint_id}/approve",
            fx.base
        ))
        .bearer_auth(&fx.maintainer_tok)
        .json(&json!({
            "approve": true,
            "execute_merge": true,
            "emergency_override": true,
            "emergency_reason": "non-admin attempt"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(maint_override.status(), StatusCode::FORBIDDEN);
    assert_eq!(upstream_state.merge_call_count(), 0);

    // 2. Owner opens MR targeting protected `main`:
    //    - Plain self-approval -> 403 ORG_GIT_SELF_APPROVAL_DENIED
    //    - emergency_override without reason -> 400 EMERGENCY_REASON_REQUIRED
    //    - emergency_override with reason -> 200 merged_verified + git.mr_emergency_override audit!
    let mr_owner: Value = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests", fx.base))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({
            "repo_id": repo_id,
            "title": "Owner emergency hotfix",
            "source_branch": "feat/hotfix",
            "target_branch": "main",
            "source_commit_sha": "aaaa1111",
            "target_commit_sha": "00001111",
            "upstream_pr_number": 77,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mr_owner_id = mr_owner["merge_request"]["mr_id"].as_str().unwrap().to_string();

    let owner_plain = fx
        .client
        .post(format!(
            "{}/v1/org/git/merge-requests/{mr_owner_id}/approve",
            fx.base
        ))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({ "approve": true, "execute_merge": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(owner_plain.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        owner_plain.json::<Value>().await.unwrap()["code"],
        "ORG_GIT_SELF_APPROVAL_DENIED"
    );

    let owner_no_reason = fx
        .client
        .post(format!(
            "{}/v1/org/git/merge-requests/{mr_owner_id}/approve",
            fx.base
        ))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({
            "approve": true,
            "execute_merge": true,
            "emergency_override": true,
            "emergency_reason": ""
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(owner_no_reason.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        owner_no_reason.json::<Value>().await.unwrap()["code"],
        "EMERGENCY_REASON_REQUIRED"
    );
    assert_eq!(upstream_state.merge_call_count(), 0);

    let owner_override: Value = fx
        .client
        .post(format!(
            "{}/v1/org/git/merge-requests/{mr_owner_id}/approve",
            fx.base
        ))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({
            "approve": true,
            "execute_merge": true,
            "emergency_override": true,
            "emergency_reason": "P0 hotfix production incident #42"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(owner_override["ok"], true);
    assert_eq!(owner_override["status"], "merged_verified");
    assert_eq!(owner_override["merged_verified"], true);
    assert_eq!(owner_override["merged_commit_sha"], "ffff7777aaaa8888");
    assert_eq!(upstream_state.merge_call_count(), 1);

    // Confirm explicit git.mr_emergency_override audit entry persisted
    let audits: Value = fx
        .client
        .get(format!("{}/v1/org/audit-logs", fx.base))
        .bearer_auth(&fx.owner_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let logs = audits["audit_logs"].as_array().unwrap();
    assert!(
        logs.iter().any(|l| {
            l["action"] == "git.mr_emergency_override"
                && l["target_id"] == mr_owner_id
                && l["detail"]
                    .as_str()
                    .unwrap_or("")
                    .contains("P0 hotfix production incident #42")
        }),
        "expected git.mr_emergency_override audit log, got: {logs:?}"
    );
}

#[tokio::test]
async fn f02_stale_commit_diff_policy_and_live_head_rejected_409() {
    let fx = setup_org_fixture("stale").await;
    let upstream_state = FakeUpstreamState::new("fixture_tok_stale_01");
    upstream_state.set_branch("gitea", "acme/app", "feat/lock", "1111aaaa");
    upstream_state.set_branch("gitea", "acme/app", "main", "2222bbbb");
    upstream_state.set_pr(
        "gitea",
        "acme/app",
        19,
        "main",
        MockMergeBehavior::Succeed {
            merged_commit_sha: "9999ffff".into(),
        },
    );
    let upstream_base = spawn_fake_upstream(upstream_state.clone()).await;
    let sec_id = store_git_vault_secret(&fx, "gitea_stale", "fixture_tok_stale_01").await;
    let repo_id = setup_repo_and_grants(
        &fx,
        "gitea",
        "acme/app",
        &format!("{upstream_base}/acme/app.git"),
        Some(&sec_id),
    )
    .await;

    let mr: Value = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests", fx.base))
        .bearer_auth(&fx.dev_tok)
        .json(&json!({
            "repo_id": repo_id,
            "title": "Locked diff PR",
            "source_branch": "feat/lock",
            "target_branch": "main",
            "source_commit_sha": "1111aaaa",
            "target_commit_sha": "2222bbbb",
            "diff_sha256": "diff_hash_expected_v1",
            "upstream_pr_number": 19,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mr_id = mr["merge_request"]["mr_id"].as_str().unwrap().to_string();
    let recorded_pv = mr["merge_request"]["policy_version"].as_u64().unwrap();

    // 1. Wrong expected_source_commit_sha -> 409 REVIEW_DIFF_STALE
    let r1 = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests/{mr_id}/approve", fx.base))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({
            "approve": true,
            "execute_merge": true,
            "expected_source_commit_sha": "old_sha_0000"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::CONFLICT);
    let b1: Value = r1.json().await.unwrap();
    assert_eq!(b1["code"], "REVIEW_DIFF_STALE");
    assert_eq!(b1["field"], "source_commit_sha");
    assert_eq!(b1["expected"], "old_sha_0000");
    assert_eq!(b1["actual"], "1111aaaa");

    // 2. Wrong expected_target_commit_sha -> 409 REVIEW_DIFF_STALE
    let r2 = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests/{mr_id}/approve", fx.base))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({
            "approve": true,
            "execute_merge": true,
            "expected_target_commit_sha": "old_target_0000"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::CONFLICT);
    let b2: Value = r2.json().await.unwrap();
    assert_eq!(b2["code"], "REVIEW_DIFF_STALE");
    assert_eq!(b2["field"], "target_commit_sha");
    assert_eq!(b2["actual"], "2222bbbb");

    // 3. Wrong expected_diff_sha256 -> 409 REVIEW_DIFF_STALE
    let r3 = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests/{mr_id}/approve", fx.base))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({
            "approve": true,
            "execute_merge": true,
            "expected_diff_sha256": "diff_hash_stale_v0"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::CONFLICT);
    let b3: Value = r3.json().await.unwrap();
    assert_eq!(b3["code"], "REVIEW_DIFF_STALE");
    assert_eq!(b3["field"], "diff_sha256");

    // 4. Wrong expected_policy_version -> 409 REVIEW_DIFF_STALE
    let r4 = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests/{mr_id}/approve", fx.base))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({
            "approve": true,
            "execute_merge": true,
            "expected_policy_version": recorded_pv + 99
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status(), StatusCode::CONFLICT);
    let b4: Value = r4.json().await.unwrap();
    assert_eq!(b4["code"], "REVIEW_DIFF_STALE");
    assert_eq!(b4["field"], "policy_version");

    // 5. Upstream source branch moves AFTER review -> verify_upstream_head=true rejects with 409 REVIEW_DIFF_STALE!
    upstream_state.set_branch("gitea", "acme/app", "feat/lock", "3333cccc_pushed_after_review");
    let r5 = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests/{mr_id}/approve", fx.base))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({
            "approve": true,
            "execute_merge": true,
            "expected_source_commit_sha": "1111aaaa",
            "expected_target_commit_sha": "2222bbbb",
            "expected_diff_sha256": "diff_hash_expected_v1",
            "expected_policy_version": recorded_pv,
            "verify_upstream_head": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r5.status(), StatusCode::CONFLICT);
    let b5: Value = r5.json().await.unwrap();
    assert_eq!(b5["code"], "REVIEW_DIFF_STALE");
    assert_eq!(b5["field"], "upstream_source_head");
    assert_eq!(b5["expected"], "1111aaaa");
    assert_eq!(b5["actual"], "3333cccc_pushed_after_review");

    // Zero upstream merges were executed across all 5 stale checks!
    assert_eq!(upstream_state.merge_call_count(), 0);
}

#[tokio::test]
async fn f02_upstream_conflict_409_and_auth_denied_403_redact_secrets() {
    let fx = setup_org_fixture("conflict_auth").await;
    let secret_tok = "fixture_super_secret_pat_987654";
    let upstream_state = FakeUpstreamState::new(secret_tok);
    upstream_state.set_branch("gitea", "acme/erp", "main", "base1111");
    upstream_state.set_pr(
        "gitea",
        "acme/erp",
        30,
        "main",
        MockMergeBehavior::Conflict {
            body: format!("merge conflict in src/lib.rs (echoed {secret_tok})"),
        },
    );
    upstream_state.set_pr(
        "gitea",
        "acme/erp",
        31,
        "main",
        MockMergeBehavior::AuthDenied {
            body: format!("protected branch push denied for {secret_tok}"),
        },
    );
    let upstream_base = spawn_fake_upstream(upstream_state.clone()).await;
    let sec_id = store_git_vault_secret(&fx, "gitea_conflict", secret_tok).await;
    let repo_id = setup_repo_and_grants(
        &fx,
        "gitea",
        "acme/erp",
        &format!("{upstream_base}/acme/erp.git"),
        Some(&sec_id),
    )
    .await;

    // 1. Upstream 409 conflict -> status="conflict", upstream_merge_verified=false, secret redacted
    let mr_conflict: Value = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests", fx.base))
        .bearer_auth(&fx.dev_tok)
        .json(&json!({
            "repo_id": repo_id,
            "title": "Conflicting PR",
            "source_branch": "feat/conflict",
            "target_branch": "main",
            "upstream_pr_number": 30,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mr_c_id = mr_conflict["merge_request"]["mr_id"].as_str().unwrap().to_string();

    let res_c = fx
        .client
        .post(format!(
            "{}/v1/org/git/merge-requests/{mr_c_id}/approve",
            fx.base
        ))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({ "approve": true, "execute_merge": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(res_c.status(), StatusCode::CONFLICT);
    let body_c: Value = res_c.json().await.unwrap();
    assert_eq!(body_c["code"], "MERGE_CONFLICT");
    assert_eq!(body_c["status"], "conflict");
    assert_eq!(body_c["merged_verified"], false);
    assert_eq!(body_c["merge_request"]["status"], "conflict");
    assert_eq!(body_c["merge_request"]["upstream_merge_verified"], false);
    assert!(!body_c.to_string().contains(secret_tok));

    // 2. Upstream 403 auth denied -> status="rejected", upstream_merge_verified=false, secret redacted
    let mr_auth: Value = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests", fx.base))
        .bearer_auth(&fx.dev_tok)
        .json(&json!({
            "repo_id": repo_id,
            "title": "Auth denied PR",
            "source_branch": "feat/auth",
            "target_branch": "main",
            "upstream_pr_number": 31,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mr_a_id = mr_auth["merge_request"]["mr_id"].as_str().unwrap().to_string();

    let res_a = fx
        .client
        .post(format!(
            "{}/v1/org/git/merge-requests/{mr_a_id}/approve",
            fx.base
        ))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({ "approve": true, "execute_merge": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(res_a.status(), StatusCode::FORBIDDEN);
    let body_a: Value = res_a.json().await.unwrap();
    assert_eq!(body_a["code"], "UPSTREAM_AUTH_DENIED");
    assert_eq!(body_a["status"], "rejected");
    assert_eq!(body_a["merged_verified"], false);
    assert_eq!(body_a["merge_request"]["status"], "rejected");
    assert!(!body_a.to_string().contains(secret_tok));

    // Verify audit logs also never leak the secret
    let audits: Value = fx
        .client
        .get(format!("{}/v1/org/audit-logs", fx.base))
        .bearer_auth(&fx.owner_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!audits.to_string().contains(secret_tok));
}

#[tokio::test]
async fn f02_upstream_timeout_reconciles_without_duplicate_merge() {
    let fx = setup_org_fixture("timeout_reconcile").await;
    let upstream_state = FakeUpstreamState::new("fixture_tok_timeout_01");
    upstream_state.set_branch("gitea", "acme/pay", "main", "base_0001");
    upstream_state.set_pr(
        "gitea",
        "acme/pay",
        55,
        "main",
        MockMergeBehavior::TimeoutAfterCommit {
            commit_after_ms: 300,
            response_delay_ms: 800,
            merged_commit_sha: "reconciled_sha_5555".into(),
        },
    );
    upstream_state.set_pr(
        "gitea",
        "acme/pay",
        56,
        "main",
        MockMergeBehavior::TimeoutAfterCommit {
            commit_after_ms: 300,
            response_delay_ms: 800,
            merged_commit_sha: "reconciled_sha_5656".into(),
        },
    );
    let upstream_base = spawn_fake_upstream(upstream_state.clone()).await;
    let sec_id = store_git_vault_secret(&fx, "gitea_timeout", "fixture_tok_timeout_01").await;
    let repo_id = setup_repo_and_grants(
        &fx,
        "gitea",
        "acme/pay",
        &format!("{upstream_base}/acme/pay.git"),
        Some(&sec_id),
    )
    .await;

    // --- Flow A: reconcile via explicit reconcile_only=true ---
    let mr1: Value = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests", fx.base))
        .bearer_auth(&fx.dev_tok)
        .json(&json!({
            "repo_id": repo_id,
            "title": "Timeout PR #55",
            "source_branch": "feat/timeout-55",
            "target_branch": "main",
            "upstream_pr_number": 55,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mr1_id = mr1["merge_request"]["mr_id"].as_str().unwrap().to_string();

    let t1 = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests/{mr1_id}/approve", fx.base))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({
            "approve": true,
            "execute_merge": true,
            "merge_operation_id": "mop_reconcile_55",
            "upstream_timeout_ms": 220,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(t1.status(), StatusCode::GATEWAY_TIMEOUT);
    let tb1: Value = t1.json().await.unwrap();
    assert_eq!(tb1["code"], "MERGE_UNVERIFIED_TIMEOUT");
    assert_eq!(tb1["status"], "unverified_pending_reconcile");
    assert_eq!(tb1["merged_verified"], false);
    assert_eq!(tb1["merge_operation_id"], "mop_reconcile_55");
    assert_eq!(tb1["merge_request"]["status"], "unverified_pending_reconcile");
    assert_eq!(upstream_state.merge_call_count(), 1);

    // Wait for upstream background commit to complete
    tokio::time::sleep(Duration::from_millis(450)).await;

    // Reconcile using reconcile_only=true -> reads back upstream and transitions to merged_verified!
    let rec1: Value = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests/{mr1_id}/approve", fx.base))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({
            "reconcile_only": true,
            "merge_operation_id": "mop_reconcile_55",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rec1["ok"], true);
    assert_eq!(rec1["reconciled"], true);
    assert_eq!(rec1["merged_verified"], true);
    assert_eq!(rec1["status"], "merged_verified");
    assert_eq!(rec1["merged_commit_sha"], "reconciled_sha_5555");
    assert_eq!(rec1["merge_request"]["upstream_merge_verified"], true);
    // Strictly 1 merge POST ever executed!
    assert_eq!(upstream_state.merge_call_count(), 1);

    // Idempotent replay with same merge_operation_id -> returns 200 without re-merging!
    let replay1: Value = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests/{mr1_id}/approve", fx.base))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({
            "approve": true,
            "execute_merge": true,
            "merge_operation_id": "mop_reconcile_55",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(replay1["ok"], true);
    assert_eq!(replay1["idempotent_replay"], true);
    assert_eq!(replay1["merged_verified"], true);
    assert_eq!(replay1["merged_commit_sha"], "reconciled_sha_5555");
    assert_eq!(upstream_state.merge_call_count(), 1);

    // --- Flow B: reconcile automatically when caller retries with same merge_operation_id ---
    let mr2: Value = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests", fx.base))
        .bearer_auth(&fx.dev_tok)
        .json(&json!({
            "repo_id": repo_id,
            "title": "Timeout PR #56",
            "source_branch": "feat/timeout-56",
            "target_branch": "main",
            "upstream_pr_number": 56,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mr2_id = mr2["merge_request"]["mr_id"].as_str().unwrap().to_string();

    let t2 = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests/{mr2_id}/approve", fx.base))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({
            "approve": true,
            "execute_merge": true,
            "merge_operation_id": "mop_reconcile_56",
            "upstream_timeout_ms": 220,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(t2.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(upstream_state.merge_call_count(), 2);

    tokio::time::sleep(Duration::from_millis(450)).await;

    // Retrying with same merge_operation_id reads back first and does NOT issue a 3rd merge POST!
    let rec2: Value = fx
        .client
        .post(format!("{}/v1/org/git/merge-requests/{mr2_id}/approve", fx.base))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({
            "approve": true,
            "execute_merge": true,
            "merge_operation_id": "mop_reconcile_56",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rec2["ok"], true);
    assert_eq!(rec2["reconciled"], true);
    assert_eq!(rec2["status"], "merged_verified");
    assert_eq!(rec2["merged_commit_sha"], "reconciled_sha_5656");
    assert_eq!(upstream_state.merge_call_count(), 2);
}

#[tokio::test]
async fn f02_happy_path_gitea_github_gitlab_real_merge_and_readback_verification() {
    let fx = setup_org_fixture("all_platforms").await;
    let tok = "fixture_multi_host_pat_2026";
    let upstream_state = FakeUpstreamState::new(tok);

    // Prepare Gitea (squash), GitHub (rebase), GitLab (merge)
    upstream_state.set_branch("gitea", "acme/gitea-svc", "feat/gitea", "gitea_src_111");
    upstream_state.set_branch("gitea", "acme/gitea-svc", "main", "gitea_base_000");
    upstream_state.set_pr(
        "gitea",
        "acme/gitea-svc",
        101,
        "main",
        MockMergeBehavior::Succeed {
            merged_commit_sha: "gitea_squash_sha_9001".into(),
        },
    );

    upstream_state.set_branch("github", "acme/gh-svc", "feat/gh", "gh_src_222");
    upstream_state.set_branch("github", "acme/gh-svc", "main", "gh_base_000");
    upstream_state.set_pr(
        "github",
        "acme/gh-svc",
        202,
        "main",
        MockMergeBehavior::Succeed {
            merged_commit_sha: "github_rebase_sha_9002".into(),
        },
    );

    upstream_state.set_branch("gitlab", "acme/gl-svc", "feat/gl", "gl_src_333");
    upstream_state.set_branch("gitlab", "acme/gl-svc", "main", "gl_base_000");
    upstream_state.set_pr(
        "gitlab",
        "acme/gl-svc",
        303,
        "main",
        MockMergeBehavior::Succeed {
            merged_commit_sha: "gitlab_merge_sha_9003".into(),
        },
    );

    let upstream_base = spawn_fake_upstream(upstream_state.clone()).await;
    let sec_id = store_git_vault_secret(&fx, "multi_git_pat", tok).await;

    let cases = [
        (
            "gitea",
            "acme/gitea-svc",
            "feat/gitea",
            "gitea_src_111",
            "gitea_base_000",
            101u64,
            "squash",
            "gitea_squash_sha_9001",
        ),
        (
            "github",
            "acme/gh-svc",
            "feat/gh",
            "gh_src_222",
            "gh_base_000",
            202u64,
            "rebase",
            "github_rebase_sha_9002",
        ),
        (
            "gitlab",
            "acme/gl-svc",
            "feat/gl",
            "gl_src_333",
            "gl_base_000",
            303u64,
            "merge",
            "gitlab_merge_sha_9003",
        ),
    ];

    for (platform, repo_name, src_br, src_sha, tgt_sha, pr_num, method, expected_merged_sha) in cases {
        let repo_id = setup_repo_and_grants(
            &fx,
            platform,
            repo_name,
            &format!("{upstream_base}/{repo_name}.git"),
            Some(&sec_id),
        )
        .await;

        let mr: Value = fx
            .client
            .post(format!("{}/v1/org/git/merge-requests", fx.base))
            .bearer_auth(&fx.dev_tok)
            .json(&json!({
                "repo_id": repo_id,
                "title": format!("Merge {platform} PR #{pr_num}"),
                "source_branch": src_br,
                "target_branch": "main",
                "source_commit_sha": src_sha,
                "target_commit_sha": tgt_sha,
                "diff_sha256": format!("diff_{platform}_{pr_num}"),
                "merge_method": method,
                "upstream_pr_number": pr_num,
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let mr_id = mr["merge_request"]["mr_id"].as_str().unwrap().to_string();
        let pv = mr["merge_request"]["policy_version"].as_u64().unwrap();

        let res: Value = fx
            .client
            .post(format!("{}/v1/org/git/merge-requests/{mr_id}/approve", fx.base))
            .bearer_auth(&fx.maintainer_tok)
            .json(&json!({
                "approve": true,
                "execute_merge": true,
                "merge_method": method,
                "expected_source_commit_sha": src_sha,
                "expected_target_commit_sha": tgt_sha,
                "expected_diff_sha256": format!("diff_{platform}_{pr_num}"),
                "expected_policy_version": pv,
                "verify_upstream_head": true,
                "merge_operation_id": format!("mop_{platform}_{pr_num}"),
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        assert_eq!(res["ok"], true, "{platform} merge failed: {res}");
        assert_eq!(res["status"], "merged_verified");
        assert_eq!(res["merged_verified"], true);
        assert_eq!(res["merged_commit_sha"], expected_merged_sha);
        assert_eq!(res["target_branch_head_sha"], expected_merged_sha);
        assert_eq!(res["merge_request"]["status"], "merged_verified");
        assert_eq!(res["merge_request"]["upstream_merge_verified"], true);
        assert_eq!(res["merge_request"]["merged_commit_sha"], expected_merged_sha);
        assert_eq!(res["merge_request"]["merge_method"], method);
        assert_eq!(res["merge_request"]["legacy_unverified"], false);
        assert!(res["merge_request"]["merged_at"].as_str().is_some());
        assert!(!res.to_string().contains(tok));

        // Verify upstream received exact merge method & source commit SHA
        let prs = upstream_state.prs.lock().unwrap();
        let pr_rec = prs
            .get(&(platform.to_string(), repo_name.to_string(), pr_num))
            .unwrap();
        assert!(pr_rec.merged);
        assert_eq!(pr_rec.last_head_sha.as_deref(), Some(src_sha));
        if platform != "gitlab" {
            assert_eq!(pr_rec.last_merge_method.as_deref(), Some(method));
        }
    }

    // Confirm all 3 executed merges + PR readbacks + branch readbacks happened
    assert_eq!(upstream_state.merge_call_count(), 3);
    assert!(upstream_state.pr_readback_calls.load(Ordering::SeqCst) >= 3);
    assert!(upstream_state.branch_readback_calls.load(Ordering::SeqCst) >= 3);

    // Confirm all 3 merged_commit_sha entries are audited with git.mr_merge_verified and zero secret leakage
    let audits: Value = fx
        .client
        .get(format!("{}/v1/org/audit-logs", fx.base))
        .bearer_auth(&fx.owner_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!audits.to_string().contains(tok));
    let logs = audits["audit_logs"].as_array().unwrap();
    for expected_sha in [
        "gitea_squash_sha_9001",
        "github_rebase_sha_9002",
        "gitlab_merge_sha_9003",
    ] {
        assert!(
            logs.iter().any(|l| {
                l["action"] == "git.mr_merge_verified"
                    && l["detail"].as_str().unwrap_or("").contains(expected_sha)
            }),
            "missing git.mr_merge_verified audit for {expected_sha}"
        );
    }
}

#[tokio::test]
async fn f02_historical_legacy_merged_row_surfaces_legacy_unverified_true() {
    let fx = setup_org_fixture("legacy_row").await;
    let repo_id = setup_repo_and_grants(
        &fx,
        "gitea",
        "acme/legacy",
        "https://git.legacy.invalid/acme/legacy.git",
        None,
    )
    .await;

    // Simulate a pre-F02 historical SQLite row where status='merged' was written without upstream evidence
    {
        let conn = fx.state.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO org_git_merge_requests
                (mr_id, repo_id, title, description, source_branch, target_branch, author_member_id,
                 status, approved_by_member_id, merged_at, created_at, updated_at)
             VALUES (?1, ?2, 'Legacy MR', 'pre-F02 row', 'feat/old', 'main', ?3,
                     'merged', 'm_owner', '2026-06-01T00:00:00Z', '2026-06-01T00:00:00Z', '2026-06-01T00:00:00Z')",
            params!["omr_legacy_0001", repo_id, fx.dev_id],
        )
        .unwrap();
    }

    let list: Value = fx
        .client
        .get(format!("{}/v1/org/git/merge-requests?repo_id={repo_id}", fx.base))
        .bearer_auth(&fx.owner_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["ok"], true);
    let mrs = list["merge_requests"].as_array().unwrap();
    assert_eq!(mrs.len(), 1);
    let legacy = &mrs[0];
    assert_eq!(legacy["mr_id"], "omr_legacy_0001");
    assert_eq!(legacy["status"], "merged");
    assert_eq!(legacy["upstream_merge_verified"], false);
    assert_eq!(legacy["legacy_unverified"], true);
    assert!(legacy["merged_commit_sha"].is_null());
    assert_eq!(
        legacy["verification_note"],
        "旧记录待核对（缺少上游合并提交证据，不可自动触发生产发布）"
    );

    // Attempting to re-approve historical merged row returns 409 MR_ALREADY_FINAL
    let retry = fx
        .client
        .post(format!(
            "{}/v1/org/git/merge-requests/omr_legacy_0001/approve",
            fx.base
        ))
        .bearer_auth(&fx.owner_tok)
        .json(&json!({ "approve": true, "execute_merge": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(retry.status(), StatusCode::CONFLICT);
    assert_eq!(retry.json::<Value>().await.unwrap()["code"], "MR_ALREADY_FINAL");
}
