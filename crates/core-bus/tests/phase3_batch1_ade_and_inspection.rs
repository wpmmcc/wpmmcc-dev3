//! Batch 1 Track 1C integration tests:
//! - F03: Local ADE `approve_merge` deterministic diff digest & main-dir baseline lock +
//!   safe file deletion error handling & honest local-vs-remote merge receipt.
//! - F04: Deployment-bound app/container inspection, strict `deployment_id` matching,
//!   `AMBIGUOUS_DEPLOYMENT` rejection, deployment-isolated task keys & docs dirs,
//!   authorized remote probing (NEVER falling back to `127.0.0.1`), and honest
//!   evidence provenance (`agent_executed`, `conclusion_source`, `probe_location`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::{Router, extract::State, routing::get};
use chrono::Utc;
use serde_json::{Value, json};
use uuid::Uuid;

use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{
    AdeTaskAssignment, CommandRequest, ErrorCode, FadeAppType, FadeApplication, FadeAssetEnvelope,
    FadeAssetType, FadeDeployment, FadeWorkspaceType, ManagedContainerRecord,
    PERSONAL_WORKSPACE_ID, ProjectProfile,
};

struct TempDirGuard {
    root: PathBuf,
    chmod_restore: Vec<PathBuf>,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-p3-b1-{label}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&root).expect("create temp test dir");
        Self {
            root,
            chmod_restore: Vec::new(),
        }
    }

    fn register_chmod_restore(&mut self, dir: PathBuf) {
        self.chmod_restore.push(dir);
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in &self.chmod_restore {
                let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o755));
            }
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn git_ok(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_AUTHOR_NAME", "wpmmcc-test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "wpmmcc-test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} in {} failed: {}",
        args,
        cwd.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

/// Create an isolated Git worktree snapshot at `<pdir>/.wpmmcc-dev/worktrees/<aid>`
/// mirroring `prepare_isolated_ade_worktree`, so integration tests exercise the real
/// F03 diff-digest, baseline-lock, and merge paths without needing any mock agent.
fn seed_isolated_worktree(pdir: &Path, aid: &str, files: &[(&str, &str)]) -> PathBuf {
    let wt_dir = pdir.join(".wpmmcc-dev").join("worktrees").join(aid);
    fs::create_dir_all(&wt_dir).expect("create wt_dir");
    for (rel, content) in files {
        let dst = wt_dir.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).expect("create wt parent");
        }
        fs::write(&dst, content).expect("seed wt file");
    }
    git_ok(&wt_dir, &["init", "-q"]);
    let info_dir = wt_dir.join(".git").join("info");
    fs::create_dir_all(&info_dir).expect("create .git/info");
    fs::write(info_dir.join("exclude"), ".agents/\n").expect("write git exclude");
    git_ok(&wt_dir, &["add", "-A"]);
    git_ok(
        &wt_dir,
        &["commit", "-q", "--allow-empty", "-m", "ade-baseline"],
    );
    wt_dir
}

fn sample_envelope(asset_type: FadeAssetType, asset_id: &str, display_name: &str, host_id: Option<&str>) -> FadeAssetEnvelope {
    let now = Utc::now().to_rfc3339();
    FadeAssetEnvelope {
        workspace_id: PERSONAL_WORKSPACE_ID.to_string(),
        workspace_type: FadeWorkspaceType::Personal,
        organization_id: None,
        asset_type,
        asset_id: asset_id.to_string(),
        display_name: display_name.to_string(),
        owner_id: "personal_owner".to_string(),
        created_by: "personal_owner".to_string(),
        policy_version: 1,
        host_id: host_id.map(str::to_string),
        remote_only: host_id.is_some_and(|h| h != "local"),
        export_allowed: true,
        created_at: now.clone(),
        updated_at: now,
    }
}

fn seed_personal_partition(
    profile: &ProfileConfig,
    applications: Vec<FadeApplication>,
    deployments: Vec<FadeDeployment>,
) {
    let part_path = profile
        .data_dir
        .join("fade")
        .join("workspaces")
        .join(PERSONAL_WORKSPACE_ID)
        .join("partition_state.json");
    if let Some(parent) = part_path.parent() {
        fs::create_dir_all(parent).expect("create fade partition dir");
    }
    let body = json!({
        "schema_version": 2,
        "projects": [],
        "applications": applications,
        "releases": [],
        "deployments": deployments,
        "tasks": [],
        "backups": [],
        "retained_app_data": [],
        "direct_moves": {},
        "installed_extensions": []
    });
    fs::write(&part_path, serde_json::to_string_pretty(&body).unwrap())
        .expect("write partition_state.json");
}

#[tokio::test]
async fn f03_diff_digest_lock_rejects_post_review_mutation_and_passes_when_matching() {
    let tmp = TempDirGuard::new("f03-digest");
    let profile = ProfileConfig::resolve_with_home(&tmp.root, Some("f03-digest"));
    let bus = CommandBus::new(profile);
    let pdir = tmp.root.join("proj");

    let init_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: pdir.to_string_lossy().to_string(),
                name: "F03 Digest Lock".into(),
                profile: ProjectProfile::Web,
                overwrite: true,
            },
        )
        .await;
    assert!(init_res.ok, "project init failed: {:?}", init_res.error);

    fs::create_dir_all(pdir.join("src")).unwrap();
    let v0_content = "export const version = 'v0';\n";
    fs::write(pdir.join("src/index.ts"), v0_content).unwrap();

    let assign_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&pdir),
            CommandRequest::AdeTaskAssign {
                scope_kind: Some("project".into()),
                target_project_dir: None,
                app_id: None,
                deployment_id: None,
                lifecycle_mode: Some("stateful_worktree".into()),
                item_kind: "board_task".into(),
                item_id: "TASK-F03-1".into(),
                title: "Verify diff digest lock".into(),
                assigned_agent_id: "claude-code".into(),
                container_id: None,
                env_stage: Some("dev".into()),
                execution_rules: "Apply reviewed patch only.".into(),
                status: None,
                follow_up_message: None,
            },
        )
        .await;
    assert!(assign_res.ok, "assign failed: {:?}", assign_res.error);
    let aid = assign_res.data.unwrap()["assignment"]["assignment_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Seed worktree baseline matching pdir, then apply Patch A
    let wt_dir = seed_isolated_worktree(&pdir, &aid, &[("src/index.ts", v0_content)]);
    let patch_a = "export const version = 'patch-A';\n";
    fs::write(wt_dir.join("src/index.ts"), patch_a).unwrap();
    fs::write(wt_dir.join("src/feature.ts"), "export const feat = 1;\n").unwrap();

    // Submit & collect diff snapshot (persists review_lock.json)
    let submit_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&pdir),
            CommandRequest::AdeTaskSubmit {
                assignment_id: aid.clone(),
                summary: "Patch A ready for human review".into(),
                changed_files: vec!["src/index.ts".into(), "src/feature.ts".into()],
                worktree_path: Some(wt_dir.to_string_lossy().into_owned()),
            },
        )
        .await;
    assert!(submit_res.ok, "submit failed: {:?}", submit_res.error);

    let diff_v1 = bus
        .handle_ade_task_diff(&aid)
        .await
        .expect("handle_ade_task_diff v1");
    let diff_sha_v1 = diff_v1["diff_sha256"].as_str().unwrap().to_string();
    let base_sha_v1 = diff_v1["base_sha"].as_str().unwrap().to_string();
    assert_eq!(diff_sha_v1.len(), 64);
    assert_eq!(base_sha_v1.len(), 64);
    assert!(wt_dir.join(".agents/review_lock.json").is_file());

    // Adversarial: Agent mutates worktree AFTER human reviewed Patch A -> Patch B
    let patch_b = "export const version = 'patch-B-unreviewed';\n";
    fs::write(wt_dir.join("src/index.ts"), patch_b).unwrap();

    // 1) CommandRequest::AdeTaskReview (using persisted review_lock.json) MUST fail closed
    let stale_dispatch = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&pdir),
            CommandRequest::AdeTaskReview {
                assignment_id: aid.clone(),
                decision: "approve_merge".into(),
                reviewer_note: Some("Approving Patch A".into()),
                line_comments: vec![],
            },
        )
        .await;
    assert!(!stale_dispatch.ok, "post-review worktree mutation must fail closed");
    let stale_err = stale_dispatch.error.unwrap();
    assert_eq!(stale_err.code, ErrorCode::VersionConflict);
    assert!(
        stale_err.message.contains("ADE_REVIEW_DIFF_STALE"),
        "expected ADE_REVIEW_DIFF_STALE, got: {}",
        stale_err.message
    );
    // Live project file must remain completely untouched
    assert_eq!(fs::read_to_string(pdir.join("src/index.ts")).unwrap(), v0_content);
    assert!(!pdir.join("src/feature.ts").exists());

    // 2) Explicit expected_diff_sha256 from v1 MUST also fail closed
    let stale_explicit = bus
        .handle_ade_task_review_with_lock(
            &aid,
            "approve_merge",
            Some("Trying stale v1 digest"),
            &[],
            Some(&diff_sha_v1),
            Some(&base_sha_v1),
        )
        .await
        .expect_err("explicit stale diff digest must fail closed");
    assert_eq!(stale_explicit.code, ErrorCode::VersionConflict);
    assert!(stale_explicit.message.contains("ADE_REVIEW_DIFF_STALE"));

    // 3) Re-review updated Patch B via handle_ade_task_diff -> digest changes & lock refreshes
    let diff_v2 = bus
        .handle_ade_task_diff(&aid)
        .await
        .expect("handle_ade_task_diff v2");
    let diff_sha_v2 = diff_v2["diff_sha256"].as_str().unwrap().to_string();
    let base_sha_v2 = diff_v2["base_sha"].as_str().unwrap().to_string();
    assert_ne!(diff_sha_v1, diff_sha_v2);
    assert_eq!(base_sha_v1, base_sha_v2);

    // 4) Approve with matching diff + baseline -> MUST succeed with honest local receipt
    let ok_receipt = bus
        .handle_ade_task_review_with_lock(
            &aid,
            "approve_merge",
            Some("Reviewed Patch B cleanly"),
            &[],
            Some(&diff_sha_v2),
            Some(&base_sha_v2),
        )
        .await
        .expect("approve_merge with matching digest & baseline must succeed");

    assert_eq!(ok_receipt["applied_locally"], json!(true));
    assert_eq!(ok_receipt["remote_merged"], json!(false));
    assert_eq!(ok_receipt["diff_sha256"], json!(diff_sha_v2));
    assert_eq!(ok_receipt["base_sha"], json!(base_sha_v2));
    assert_eq!(ok_receipt["failed_ops"], json!([]));
    let merged: Vec<String> = serde_json::from_value(ok_receipt["merged_files"].clone()).unwrap();
    assert!(merged.contains(&"src/index.ts".to_string()));
    assert!(merged.contains(&"src/feature.ts".to_string()));
    let cp_path = ok_receipt["safety_checkpoint_path"].as_str().unwrap();
    assert!(Path::new(cp_path).is_file(), "checkpoint must exist at {cp_path}");
    assert_eq!(fs::read_to_string(pdir.join("src/index.ts")).unwrap(), patch_b);
    assert_eq!(
        fs::read_to_string(pdir.join("src/feature.ts")).unwrap(),
        "export const feat = 1;\n"
    );
}

#[tokio::test]
async fn f03_main_dir_dirty_conflict_refuses_to_overwrite_user_edits_non_git_and_git() {
    let tmp = TempDirGuard::new("f03-dirty");
    let profile = ProfileConfig::resolve_with_home(&tmp.root, Some("f03-dirty"));
    let bus = CommandBus::new(profile);

    // --- Part A: Non-Git project dir where user edits target file after review ---
    let pdir = tmp.root.join("proj-nongit");
    let init_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: pdir.to_string_lossy().to_string(),
                name: "F03 Dirty NonGit".into(),
                profile: ProjectProfile::Web,
                overwrite: true,
            },
        )
        .await;
    assert!(init_res.ok);
    fs::create_dir_all(pdir.join("src")).unwrap();
    let baseline_src = "export const k = 1;\n";
    fs::write(pdir.join("src/app.ts"), baseline_src).unwrap();

    let assign_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&pdir),
            CommandRequest::AdeTaskAssign {
                scope_kind: Some("project".into()),
                target_project_dir: None,
                app_id: None,
                deployment_id: None,
                lifecycle_mode: Some("stateful_worktree".into()),
                item_kind: "board_task".into(),
                item_id: "TASK-DIRTY-1".into(),
                title: "Dirty main dir guard".into(),
                assigned_agent_id: "claude-code".into(),
                container_id: None,
                env_stage: Some("dev".into()),
                execution_rules: "Never overwrite user edits.".into(),
                status: None,
                follow_up_message: None,
            },
        )
        .await;
    assert!(assign_res.ok);
    let aid = assign_res.data.unwrap()["assignment"]["assignment_id"]
        .as_str()
        .unwrap()
        .to_string();

    let wt_dir = seed_isolated_worktree(&pdir, &aid, &[("src/app.ts", baseline_src)]);
    fs::write(wt_dir.join("src/app.ts"), "export const k = 2; // agent\n").unwrap();

    let diff_res = bus.handle_ade_task_diff(&aid).await.expect("diff snapshot");
    let diff_sha = diff_res["diff_sha256"].as_str().unwrap().to_string();
    let base_sha = diff_res["base_sha"].as_str().unwrap().to_string();

    // User modifies `pdir/src/app.ts` after review
    let user_edit = "export const k = 999; // user hotfix\n";
    fs::write(pdir.join("src/app.ts"), user_edit).unwrap();

    let dirty_err = bus
        .handle_ade_task_review_with_lock(
            &aid,
            "approve_merge",
            None,
            &[],
            Some(&diff_sha),
            Some(&base_sha),
        )
        .await
        .expect_err("dirty main dir edit must fail closed");
    assert_eq!(dirty_err.code, ErrorCode::VersionConflict);
    assert!(
        dirty_err.message.contains("ADE_MAIN_DIRTY_CONFLICT"),
        "expected ADE_MAIN_DIRTY_CONFLICT, got: {}",
        dirty_err.message
    );
    assert!(
        dirty_err.message.contains("src/app.ts"),
        "expected conflicting path src/app.ts in error: {}",
        dirty_err.message
    );
    // User's edit must stay intact!
    assert_eq!(fs::read_to_string(pdir.join("src/app.ts")).unwrap(), user_edit);

    // --- Part B: Git project dir where HEAD moves after review ---
    let git_pdir = tmp.root.join("proj-git");
    let init_git = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: git_pdir.to_string_lossy().to_string(),
                name: "F03 Dirty Git".into(),
                profile: ProjectProfile::Web,
                overwrite: true,
            },
        )
        .await;
    assert!(init_git.ok);
    fs::create_dir_all(git_pdir.join("src")).unwrap();
    fs::write(git_pdir.join("src/mod.ts"), "export const v = 1;\n").unwrap();
    git_ok(&git_pdir, &["init", "-q"]);
    fs::write(git_pdir.join(".gitignore"), ".wpmmcc-dev/\n").unwrap();
    git_ok(&git_pdir, &["add", "-A"]);
    git_ok(&git_pdir, &["commit", "-q", "-m", "initial"]);
    let head_before = git_ok(&git_pdir, &["rev-parse", "HEAD"]).trim().to_string();

    let assign_git = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&git_pdir),
            CommandRequest::AdeTaskAssign {
                scope_kind: Some("project".into()),
                target_project_dir: None,
                app_id: None,
                deployment_id: None,
                lifecycle_mode: Some("stateful_worktree".into()),
                item_kind: "board_task".into(),
                item_id: "TASK-DIRTY-GIT".into(),
                title: "Git HEAD drift guard".into(),
                assigned_agent_id: "claude-code".into(),
                container_id: None,
                env_stage: Some("dev".into()),
                execution_rules: "Track git HEAD.".into(),
                status: None,
                follow_up_message: None,
            },
        )
        .await;
    assert!(assign_git.ok);
    let aid_git = assign_git.data.unwrap()["assignment"]["assignment_id"]
        .as_str()
        .unwrap()
        .to_string();
    let wt_git = seed_isolated_worktree(&git_pdir, &aid_git, &[("src/mod.ts", "export const v = 1;\n")]);
    fs::write(wt_git.join("src/mod.ts"), "export const v = 2;\n").unwrap();

    let diff_git = bus.handle_ade_task_diff(&aid_git).await.expect("diff git");
    assert_eq!(diff_git["pdir_is_git"], json!(true));
    assert_eq!(diff_git["base_sha"].as_str().unwrap(), head_before);

    // User creates a new commit in git_pdir so HEAD advances
    fs::write(git_pdir.join("README_USER.md"), "user commit\n").unwrap();
    git_ok(&git_pdir, &["add", "README_USER.md"]);
    git_ok(&git_pdir, &["commit", "-q", "-m", "user advanced HEAD"]);

    let head_drift_err = bus
        .handle_ade_task_review(&aid_git, "approve_merge", None, &[])
        .await
        .expect_err("git HEAD drift after review must fail closed");
    assert_eq!(head_drift_err.code, ErrorCode::VersionConflict);
    assert!(head_drift_err.message.contains("ADE_MAIN_DIRTY_CONFLICT"));
}

#[cfg(unix)]
#[tokio::test]
async fn f03_failed_file_deletion_tracks_failed_ops_and_blocks_release() {
    use std::os::unix::fs::PermissionsExt;

    let mut tmp = TempDirGuard::new("f03-delfail");
    let profile = ProfileConfig::resolve_with_home(&tmp.root, Some("f03-delfail"));
    let bus = CommandBus::new(profile.clone());
    let pdir = tmp.root.join("proj");

    let init_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: pdir.to_string_lossy().to_string(),
                name: "F03 Delete Failure".into(),
                profile: ProjectProfile::Web,
                overwrite: true,
            },
        )
        .await;
    assert!(init_res.ok);

    let locked_dir = pdir.join("locked_dir");
    fs::create_dir_all(pdir.join("src")).unwrap();
    fs::create_dir_all(&locked_dir).unwrap();
    fs::write(pdir.join("src/keep.ts"), "export const keep = 1;\n").unwrap();
    fs::write(locked_dir.join("obsolete.txt"), "remove me\n").unwrap();

    let assign_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&pdir),
            CommandRequest::AdeTaskAssign {
                scope_kind: Some("project".into()),
                target_project_dir: None,
                app_id: None,
                deployment_id: None,
                lifecycle_mode: Some("stateful_worktree".into()),
                item_kind: "board_task".into(),
                item_id: "TASK-DEL-1".into(),
                title: "Delete obsolete file honestly".into(),
                assigned_agent_id: "claude-code".into(),
                container_id: None,
                env_stage: Some("dev".into()),
                execution_rules: "Delete locked_dir/obsolete.txt and update src/keep.ts.".into(),
                status: None,
                follow_up_message: None,
            },
        )
        .await;
    assert!(assign_res.ok);
    let aid = assign_res.data.unwrap()["assignment"]["assignment_id"]
        .as_str()
        .unwrap()
        .to_string();

    let wt_dir = seed_isolated_worktree(
        &pdir,
        &aid,
        &[
            ("src/keep.ts", "export const keep = 1;\n"),
            ("locked_dir/obsolete.txt", "remove me\n"),
        ],
    );
    fs::write(wt_dir.join("src/keep.ts"), "export const keep = 2;\n").unwrap();
    fs::remove_file(wt_dir.join("locked_dir/obsolete.txt")).unwrap();

    let diff_res = bus.handle_ade_task_diff(&aid).await.expect("diff with deletion");
    let diff_sha = diff_res["diff_sha256"].as_str().unwrap().to_string();
    let base_sha = diff_res["base_sha"].as_str().unwrap().to_string();

    // Lock parent directory read+exec only (0o555) so unlink fails with PermissionDenied
    tmp.register_chmod_restore(locked_dir.clone());
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o555)).unwrap();

    // Skip assertion if running as root (uid 0 bypasses 0o555 unlink checks on POSIX)
    if fs::remove_file(locked_dir.join("__probe_nonexistent")).is_err() {
        let err = bus
            .handle_ade_task_review_with_lock(
                &aid,
                "approve_merge",
                None,
                &[],
                Some(&diff_sha),
                Some(&base_sha),
            )
            .await
            .expect_err("failed file deletion MUST fail closed and block release");

        assert!(
            err.message.contains("ADE_MERGE_PARTIAL_FAILED"),
            "expected ADE_MERGE_PARTIAL_FAILED, got: {}",
            err.message
        );
        let json_start = err
            .message
            .find('{')
            .expect("structured JSON detail in partial failure error");
        let detail: Value = serde_json::from_str(&err.message[json_start..])
            .expect("parse structured partial-failure JSON");

        let merged_files: Vec<String> =
            serde_json::from_value(detail["merged_files"].clone()).unwrap();
        let failed_ops = detail["failed_ops"].as_array().unwrap();
        assert!(
            merged_files.contains(&"src/keep.ts".to_string()),
            "successful write should be listed in merged_files: {merged_files:?}"
        );
        assert!(
            !merged_files.contains(&"locked_dir/obsolete.txt".to_string()),
            "failed deletion MUST NOT be falsely reported in merged_files!"
        );
        assert!(
            failed_ops
                .iter()
                .any(|op| op["path"] == "locked_dir/obsolete.txt" && op["op"] == "delete"),
            "failed deletion must be reported in failed_ops: {failed_ops:?}"
        );
        let cp = detail["safety_checkpoint_path"].as_str().unwrap();
        assert!(Path::new(cp).is_file(), "safety checkpoint must remain preserved");
        assert!(locked_dir.join("obsolete.txt").is_file());

        // Persisted assignment must be blocked (NOT resolved!)
        let tasks_raw =
            fs::read_to_string(profile.data_dir.join("v2-state/ade-assignments.json")).unwrap();
        let tasks: Vec<AdeTaskAssignment> = serde_json::from_str(&tasks_raw).unwrap();
        let rec = tasks.iter().find(|t| t.assignment_id == aid).unwrap();
        assert_eq!(rec.status, "merge_partial_failed");
        assert!(rec.safety_checkpoint_path.is_some());
    }
}

#[tokio::test]
async fn f04_deployment_bound_inspection_rejects_mismatch_ambiguity_and_remote_never_probes_localhost() {
    let tmp = TempDirGuard::new("f04-inspect");
    let profile = ProfileConfig::resolve_with_home(&tmp.root, Some("f04-inspect"));
    let bus = CommandBus::new(profile.clone());

    // Start a real dummy local HTTP 200 `/health` server and count every single incoming hit!
    let local_hits = Arc::new(AtomicUsize::new(0));
    let app_router = Router::new()
        .route(
            "/health",
            get(|State(hits): State<Arc<AtomicUsize>>| async move {
                hits.fetch_add(1, Ordering::SeqCst);
                "ok"
            }),
        )
        .with_state(local_hits.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let shared_port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app_router).await;
    });

    // Seed remote target tiers so env_tier is resolved from target metadata (NOT hardcoded "prod")
    fs::create_dir_all(&profile.data_dir).unwrap();
    fs::write(
        profile.data_dir.join("remote-targets.json"),
        serde_json::to_string_pretty(&json!({
            "schema_version": 1,
            "targets": [
                {
                    "target_id": "srv_staging_01",
                    "name": "Staging Host",
                    "connection_kind": "ssh",
                    "host": "staging.example.invalid",
                    "port": 22,
                    "env_tier": "staging",
                    "ssh_config": {
                        "enabled": true,
                        "user": "ops",
                        "known_host_fingerprint": "SHA256:stub"
                    }
                },
                {
                    "target_id": "srv_prod_02",
                    "name": "Production Host",
                    "connection_kind": "ssh",
                    "host": "prod.example.invalid",
                    "port": 22,
                    "env_tier": "production",
                    "ssh_config": {
                        "enabled": true,
                        "user": "ops",
                        "known_host_fingerprint": "SHA256:stub"
                    }
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    // Seed two applications:
    // 1) `app_orders` with TWO deployments: staging FIRST, prod SECOND (exact F04 collision vector!),
    //    both using `shared_port` (the exact port our dummy local HTTP 200 server listens on!).
    // 2) `app_single_local` with ONE local deployment on `shared_port`.
    let app_orders = FadeApplication {
        envelope: sample_envelope(FadeAssetType::Application, "app_orders", "Orders App", None),
        app_id: "app_orders".into(),
        name: "Orders App".into(),
        app_type: FadeAppType::ContainerService,
        origin_kind: "direct_template".into(),
        source_template_id: None,
        source_project_id: None,
        source_project_root_path: None,
        source_archive_path: None,
        has_source_code: false,
        license_spdx: "MIT".into(),
        license_allows_modification: false,
        active_release_id: Some("rel_1".into()),
        shortcut_spec: None,
        data_connection_spec: None,
        workflow_node_capable: false,
        workflow_node_descriptor: None,
    };
    let app_single_local = FadeApplication {
        envelope: sample_envelope(
            FadeAssetType::Application,
            "app_single_local",
            "Local Billing App",
            Some("local"),
        ),
        app_id: "app_single_local".into(),
        name: "Local Billing App".into(),
        app_type: FadeAppType::ContainerService,
        origin_kind: "direct_template".into(),
        source_template_id: None,
        source_project_id: None,
        source_project_root_path: None,
        source_archive_path: None,
        has_source_code: false,
        license_spdx: "MIT".into(),
        license_allows_modification: false,
        active_release_id: Some("rel_local_1".into()),
        shortcut_spec: None,
        data_connection_spec: None,
        workflow_node_capable: false,
        workflow_node_descriptor: None,
    };

    let dep_staging = FadeDeployment {
        envelope: sample_envelope(
            FadeAssetType::Deployment,
            "dep_staging_01",
            "Orders Staging",
            Some("srv_staging_01"),
        ),
        deployment_id: "dep_staging_01".into(),
        app_id: "app_orders".into(),
        release_id: "rel_1".into(),
        previous_release_id: None,
        target_host_id: "srv_staging_01".into(),
        host_port: shared_port,
        driver_kind: "remote_ssh_compose".into(),
        runtime_state: "runtime_running".into(),
        business_health_state: "unknown".into(),
        runtime_pid: None,
        access_url: Some(format!("http://staging.example.invalid:{shared_port}")),
        container_id: None,
        attached_volume_ids: vec![],
        last_health_checked_at: None,
        last_error: None,
    };
    let dep_prod = FadeDeployment {
        envelope: sample_envelope(
            FadeAssetType::Deployment,
            "dep_prod_02",
            "Orders Production",
            Some("srv_prod_02"),
        ),
        deployment_id: "dep_prod_02".into(),
        app_id: "app_orders".into(),
        release_id: "rel_1".into(),
        previous_release_id: None,
        target_host_id: "srv_prod_02".into(),
        host_port: shared_port,
        driver_kind: "remote_ssh_compose".into(),
        runtime_state: "runtime_running".into(),
        business_health_state: "unknown".into(),
        runtime_pid: None,
        access_url: Some(format!("http://prod.example.invalid:{shared_port}")),
        container_id: None,
        attached_volume_ids: vec![],
        last_health_checked_at: None,
        last_error: None,
    };
    let dep_local = FadeDeployment {
        envelope: sample_envelope(
            FadeAssetType::Deployment,
            "dep_local_01",
            "Local Billing",
            Some("local"),
        ),
        deployment_id: "dep_local_01".into(),
        app_id: "app_single_local".into(),
        release_id: "rel_local_1".into(),
        previous_release_id: None,
        target_host_id: "local".into(),
        host_port: shared_port,
        driver_kind: "docker_compose".into(),
        runtime_state: "runtime_running".into(),
        business_health_state: "unknown".into(),
        runtime_pid: None,
        access_url: Some(format!("http://127.0.0.1:{shared_port}")),
        container_id: None,
        attached_volume_ids: vec![],
        last_health_checked_at: None,
        last_error: None,
    };

    seed_personal_partition(
        &profile,
        vec![app_orders, app_single_local],
        vec![dep_staging, dep_prod, dep_local],
    );

    // 1) Omitting `deployment_id` when 2 deployments exist MUST fail with AMBIGUOUS_DEPLOYMENT listing choices
    let ambig_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::AdeTaskAssign {
                scope_kind: Some("application".into()),
                target_project_dir: None,
                app_id: Some("app_orders".into()),
                deployment_id: None,
                lifecycle_mode: Some("stateless_followup".into()),
                item_kind: "app_business_monitor".into(),
                item_id: "MON-ORDERS".into(),
                title: "Ambiguous inspection".into(),
                assigned_agent_id: "uninstalled-inspector-cli".into(),
                container_id: None,
                env_stage: None,
                execution_rules: "Inspect app health.".into(),
                status: None,
                follow_up_message: None,
            },
        )
        .await;
    assert!(!ambig_res.ok, "omitting deployment_id with 2 deployments must fail");
    let ambig_msg = ambig_res.error.unwrap().message;
    assert!(
        ambig_msg.contains("AMBIGUOUS_DEPLOYMENT"),
        "expected AMBIGUOUS_DEPLOYMENT, got: {ambig_msg}"
    );
    assert!(ambig_msg.contains("dep_staging_01") && ambig_msg.contains("dep_prod_02"));
    assert!(ambig_msg.contains("srv_staging_01") && ambig_msg.contains("srv_prod_02"));
    assert!(ambig_msg.contains("staging") && ambig_msg.contains("production"));

    // 2) Specifying a non-existent deployment_id MUST return DEPLOYMENT_NOT_FOUND (no fallback to staging!)
    let not_found_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::AdeTaskAssign {
                scope_kind: Some("application".into()),
                target_project_dir: None,
                app_id: Some("app_orders".into()),
                deployment_id: Some("dep_does_not_exist".into()),
                lifecycle_mode: Some("stateless_followup".into()),
                item_kind: "app_business_monitor".into(),
                item_id: "MON-ORDERS".into(),
                title: "Missing deployment inspection".into(),
                assigned_agent_id: "uninstalled-inspector-cli".into(),
                container_id: None,
                env_stage: None,
                execution_rules: "Inspect app health.".into(),
                status: None,
                follow_up_message: None,
            },
        )
        .await;
    assert!(!not_found_res.ok);
    assert!(not_found_res.error.unwrap().message.contains("DEPLOYMENT_NOT_FOUND"));

    // 3) Specifying `dep_prod_02` (second in list) MUST strictly bind prod and NEVER match `dep_staging_01`
    let prod_assign = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::AdeTaskAssign {
                scope_kind: Some("application".into()),
                target_project_dir: None,
                app_id: Some("app_orders".into()),
                deployment_id: Some("dep_prod_02".into()),
                lifecycle_mode: Some("stateless_followup".into()),
                item_kind: "app_business_monitor".into(),
                item_id: "MON-ORDERS".into(),
                title: "Inspect Orders Production".into(),
                assigned_agent_id: "uninstalled-inspector-cli".into(),
                container_id: None,
                env_stage: None,
                execution_rules: "Read-only prod health check.".into(),
                status: None,
                follow_up_message: None,
            },
        )
        .await;
    assert!(prod_assign.ok, "prod assign failed: {:?}", prod_assign.error);
    let prod_rec: AdeTaskAssignment =
        serde_json::from_value(prod_assign.data.unwrap()["assignment"].clone()).unwrap();
    assert_eq!(prod_rec.deployment_id.as_deref(), Some("dep_prod_02"));
    assert_eq!(prod_rec.target_id, "app:app_orders:dep:dep_prod_02");
    assert_eq!(prod_rec.project_id, "app:app_orders:dep:dep_prod_02");
    assert_eq!(prod_rec.env_stage.as_deref(), Some("production"));
    assert!(
        prod_rec
            .task_doc_path
            .replace('\\', "/")
            .contains("ade-runtime-tasks/applications/app_orders/dep_prod_02/"),
        "docs_dir must be deployment-scoped: {}",
        prod_rec.task_doc_path
    );

    // 4) Assigning `dep_staging_01` with the SAME `item_id` creates an independent deployment-scoped task
    let stg_assign = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::AdeTaskAssign {
                scope_kind: Some("application".into()),
                target_project_dir: None,
                app_id: Some("app_orders".into()),
                deployment_id: Some("dep_staging_01".into()),
                lifecycle_mode: Some("stateless_followup".into()),
                item_kind: "app_business_monitor".into(),
                item_id: "MON-ORDERS".into(),
                title: "Inspect Orders Staging".into(),
                assigned_agent_id: "uninstalled-inspector-cli".into(),
                container_id: None,
                env_stage: None,
                execution_rules: "Read-only staging health check.".into(),
                status: None,
                follow_up_message: None,
            },
        )
        .await;
    assert!(stg_assign.ok, "staging assign failed: {:?}", stg_assign.error);
    let stg_rec: AdeTaskAssignment =
        serde_json::from_value(stg_assign.data.unwrap()["assignment"].clone()).unwrap();
    assert_ne!(stg_rec.assignment_id, prod_rec.assignment_id);
    assert_eq!(stg_rec.deployment_id.as_deref(), Some("dep_staging_01"));
    assert_eq!(stg_rec.target_id, "app:app_orders:dep:dep_staging_01");
    assert_eq!(stg_rec.env_stage.as_deref(), Some("staging"));
    assert!(stg_rec
        .task_doc_path
        .replace('\\', "/")
        .contains("ade-runtime-tasks/applications/app_orders/dep_staging_01/"));

    // 5) Execute remote `dep_prod_02` inspection:
    //    Even though a real HTTP 200 `/health` server is listening on `127.0.0.1:<shared_port>`,
    //    the remote deployment MUST NEVER touch `127.0.0.1` and MUST honestly report `health_status: "unknown"`!
    let remote_exec = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::AdeTaskExecute {
                assignment_id: prod_rec.assignment_id.clone(),
                simulate_quota_failover: Some(false),
                bound_skill_ids: None,
            },
        )
        .await;
    assert!(remote_exec.ok, "remote inspection exec failed: {:?}", remote_exec.error);
    let rdata = remote_exec.data.unwrap();
    assert_eq!(
        local_hits.load(Ordering::SeqCst),
        0,
        "REMOTE deployment MUST NEVER probe local 127.0.0.1 even when same port listens locally!"
    );
    assert_eq!(rdata["health_status"], json!("unknown"));
    assert_eq!(rdata["probe_location"], json!("remote:srv_prod_02"));
    assert_eq!(rdata["probe_reachable"], json!(false));
    assert_eq!(rdata["deployment_id"], json!("dep_prod_02"));
    assert_eq!(rdata["host_id"], json!("srv_prod_02"));
    assert_eq!(rdata["agent_executed"], json!(false));
    assert_eq!(rdata["conclusion_source"], json!("probe_only_unverified"));
    assert!(rdata["observed_at"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(rdata["checkpoint"]["health_status"], json!("unknown"));
    assert_eq!(rdata["checkpoint"]["probe_location"], json!("remote:srv_prod_02"));
    assert_eq!(rdata["checkpoint"]["agent_executed"], json!(false));
    assert_eq!(
        rdata["checkpoint"]["conclusion_source"],
        json!("probe_only_unverified")
    );
    assert_ne!(rdata["checkpoint"]["verdict"], json!("healthy_nominal"));

    // 6) Remote container inspection on the SAME port also MUST NEVER probe local `127.0.0.1`!
    let v2_dir = profile.data_dir.join("v2-state");
    fs::create_dir_all(&v2_dir).unwrap();
    let now = Utc::now().to_rfc3339();
    let remote_ctr = ManagedContainerRecord {
        container_id: "ctr_remote_01".into(),
        name: "remote-api".into(),
        target_kind: "remote".into(),
        server_id: Some("srv_prod_02".into()),
        server_name: Some("Production Host".into()),
        base_preset: "node-22".into(),
        image: "node:22-bookworm-slim".into(),
        binding_kind: "app_deployment".into(),
        git_url: None,
        project_id: None,
        project_dir: None,
        app_id: Some("app_orders".into()),
        deployment_id: Some("dep_prod_02".into()),
        env_stage: Some("production".into()),
        host_port: shared_port,
        container_port: 8080,
        status: "running".into(),
        runtime_driver: "ssh_docker".into(),
        tunnel_domain: None,
        auto_hardened_keys: vec![],
        created_at: now.clone(),
        updated_at: now,
    };
    fs::write(
        v2_dir.join("containers.json"),
        serde_json::to_string_pretty(&vec![remote_ctr]).unwrap(),
    )
    .unwrap();
    let ctr_assign = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::AdeTaskAssign {
                scope_kind: Some("container".into()),
                target_project_dir: None,
                app_id: None,
                deployment_id: None,
                lifecycle_mode: Some("stateless_followup".into()),
                item_kind: "container_ops".into(),
                item_id: "CTR-OPS-1".into(),
                title: "Inspect remote container".into(),
                assigned_agent_id: "uninstalled-inspector-cli".into(),
                container_id: Some("ctr_remote_01".into()),
                env_stage: None,
                execution_rules: "Read-only remote container check.".into(),
                status: None,
                follow_up_message: None,
            },
        )
        .await;
    assert!(ctr_assign.ok, "ctr assign failed: {:?}", ctr_assign.error);
    let ctr_aid = ctr_assign.data.unwrap()["assignment"]["assignment_id"]
        .as_str()
        .unwrap()
        .to_string();
    let ctr_exec = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::AdeTaskExecute {
                assignment_id: ctr_aid,
                simulate_quota_failover: Some(false),
                bound_skill_ids: None,
            },
        )
        .await;
    assert!(ctr_exec.ok, "ctr exec failed: {:?}", ctr_exec.error);
    let cdata = ctr_exec.data.unwrap();
    assert_eq!(
        local_hits.load(Ordering::SeqCst),
        0,
        "REMOTE container MUST NEVER probe local 127.0.0.1!"
    );
    assert_eq!(cdata["health_status"], json!("unknown"));
    assert_eq!(cdata["probe_location"], json!("remote:srv_prod_02"));
    assert_eq!(cdata["probe_reachable"], json!(false));
    assert_eq!(cdata["conclusion_source"], json!("probe_only_unverified"));

    // 7) Single-deployment LOCAL app omits `deployment_id` -> auto-binds to `dep_local_01`
    //    and legitimately probes `local:127.0.0.1:<shared_port>`, hitting our local HTTP 200 server!
    let local_assign = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::AdeTaskAssign {
                scope_kind: Some("application".into()),
                target_project_dir: None,
                app_id: Some("app_single_local".into()),
                deployment_id: None,
                lifecycle_mode: Some("stateless_followup".into()),
                item_kind: "app_business_monitor".into(),
                item_id: "MON-LOCAL".into(),
                title: "Inspect single local deployment".into(),
                assigned_agent_id: "uninstalled-inspector-cli".into(),
                container_id: None,
                env_stage: None,
                execution_rules: "Read-only local health check.".into(),
                status: None,
                follow_up_message: None,
            },
        )
        .await;
    assert!(local_assign.ok, "local assign failed: {:?}", local_assign.error);
    let local_rec: AdeTaskAssignment =
        serde_json::from_value(local_assign.data.unwrap()["assignment"].clone()).unwrap();
    assert_eq!(local_rec.deployment_id.as_deref(), Some("dep_local_01"));
    assert_eq!(local_rec.env_stage.as_deref(), Some("local"));

    let local_exec = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::AdeTaskExecute {
                assignment_id: local_rec.assignment_id,
                simulate_quota_failover: Some(false),
                bound_skill_ids: None,
            },
        )
        .await;
    assert!(local_exec.ok, "local exec failed: {:?}", local_exec.error);
    let ldata = local_exec.data.unwrap();
    assert!(
        local_hits.load(Ordering::SeqCst) >= 1,
        "genuinely local deployment must probe 127.0.0.1:<port>"
    );
    assert_eq!(ldata["health_status"], json!("healthy"));
    assert_eq!(
        ldata["probe_location"],
        json!(format!("local:127.0.0.1:{shared_port}"))
    );
    assert_eq!(ldata["probe_reachable"], json!(true));
    assert_eq!(ldata["host_id"], json!("local"));
    assert_eq!(ldata["deployment_id"], json!("dep_local_01"));
    assert_eq!(ldata["agent_executed"], json!(false));
    assert_eq!(ldata["conclusion_source"], json!("probe_only_unverified"));

    srv.abort();
}
