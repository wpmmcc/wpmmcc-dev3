use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use wpmmcc_pm_engine::template::{
    import_template_with_wizard, pack_template_with_options, preview_template,
    read_template_lock_summary, upgrade_template_with_options, TemplateImportOptions,
    TemplatePackOptions, TemplateUpgradeOptions,
};
use wpmmcc_protocol::{
    BoardCard, BoardColumn, DecisionCard, IssueRecord, IssueStatus, ProjectMode, ProjectProfile,
    TemplatePackContent, TemplateWizardField, WpmmccProject,
};

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "wpmmcc-pm-lineage-{label}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn seed_minimal_project(root: &Path, name: &str) {
    fs::create_dir_all(root.join("standards")).unwrap();
    let proj = WpmmccProject {
        schema_version: "1.0".to_string(),
        project_id: format!("proj_{}", uuid::Uuid::new_v4().simple()),
        name: name.to_string(),
        slug: "seed-proj".to_string(),
        profile: ProjectProfile::Web,
        mode: ProjectMode::DevLocal,
        governance_level: "soft_advisory".to_string(),
        created_at: "2026-12-06T00:00:00Z".to_string(),
        spec_frozen: false,
        code_baseline: None,
    };
    fs::write(
        root.join("wpmmcc.json"),
        serde_json::to_vec_pretty(&proj).unwrap(),
    )
    .unwrap();
    fs::write(
        root.join("workspace.toml"),
        "schema_version = \"1.0\"\nprofile = \"web\"\nservices = []\n",
    )
    .unwrap();
    fs::write(root.join("AGENTS.md"), "# Seed AGENTS {{PROJECT_NAME}}\n").unwrap();
    fs::write(
        root.join("standards/constitution.md"),
        "# Seed Constitution\n",
    )
    .unwrap();
    fs::write(
        root.join("run.json"),
        "{\"schema_version\":\"1.0\",\"targets\":[]}\n",
    )
    .unwrap();
}

#[test]
fn reusable_content_signed_roundtrip_keeps_four_combinations_independent() {
    let root = make_temp_dir("content-selection");
    let src = root.join("author");
    seed_minimal_project(&src, "AuthorApp");
    let put = |path: &str, body: &[u8]| {
        let path = src.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        wpmmcc_pm_engine::atomic_write_bytes(&path, body).unwrap();
    };
    put("src/app.ts", b"export const answer = 42;");
    put("LICENSE", b"Fixture license");
    put("README.md", b"Only include this document when selected.");
    put("docs/guide.md", b"Author fixture guide.");
    put("deploy/config.txt", b"Author deployment settings.");
    put(".env.local", b"FIXTURE_TOKEN=not-a-real-key");
    put(".wpmmcc-dev/worktrees/old/main", b"worktree state");
    put(".ssh/id_ed25519", b"key file fixture");
    put("cache.sqlite", b"database fixture");
    put("prior.tplpkg", b"old package fixture");
    put(
        "board/TASK-01.json",
        br#"{
            "card_id":"TASK-01","title":"Check the code","note":"Fixture task notes",
            "column":"done","updated_by":"author","updated_at":"2026-01-01T00:00:00Z",
            "checklist":[{"step":1,"action":"Open the page","expected":"Page is ready","passed":true}],
            "revision":14,"claimed_by":"agent","owner_session_id":"old-session",
            "lease_expires_at":"2030-01-01T00:00:00Z","baseline_commit":"old-commit",
            "changed_files":["old/path"],"attributed_files":["old/path"]
        }"#,
    );
    put(
        "issues/ISS-01.json",
        br#"{
            "issue_id":"ISS-01","title":"Fixture issue","description":"Verify the result",
            "status":"closed","claimed_by":"agent","claimed_session_id":"old-session",
            "created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-02T00:00:00Z",
            "page_url":"https://fixtures.invalid/old","fix_summary_plain":"Previously fixed",
            "target_inputs":{"token":"discarded-input"},"fix_baseline_commit":"old-commit"
        }"#,
    );
    put(
        "decisions/DEC-01.json",
        br#"{
            "decision_id":"DEC-01","status":"resolved","question_plain":"Choose a display mode",
            "context_plain":"A fixture choice","options":[{"id":"a","label":"Mode A","tradeoff":null}],
            "chosen_option_id":"a","created_at":"2026-01-01T00:00:00Z"
        }"#,
    );
    let original_id: WpmmccProject =
        serde_json::from_slice(&fs::read(src.join("wpmmcc.json")).unwrap()).unwrap();

    for (docs, tasks) in [(false, false), (true, false), (false, true), (true, true)] {
        let package = root.join(format!("{docs}-{tasks}.tplpkg"));
        let dest = root.join(format!("restored-{docs}-{tasks}"));
        let opts = TemplatePackOptions {
            clean_skeleton: true,
            content: Some(TemplatePackContent {
                include_docs_config: docs,
                include_task_data: tasks,
            }),
            ..Default::default()
        };
        pack_template_with_options(&src, &package, "sample", "Sample", "1.0.0", "", None, &opts)
            .unwrap();
        let preview = preview_template(&package).unwrap();
        assert!(preview.signature_verified && preview.safe_to_import, "{:?}", preview.safety_warnings);
        assert_eq!(preview.managed_paths.contains(&"workspace.toml".into()), docs);
        import_template_with_wizard(
            &package, &dest, "Restored fixture", &[],
            &TemplateImportOptions { require_signature: true, ..Default::default() },
        ).unwrap();
        for path in ["README.md", "docs/guide.md", "deploy/config.txt"] {
            assert_eq!(dest.join(path).exists(), docs, "{path}");
        }
        for path in ["board/TASK-01.json", "issues/ISS-01.json", "decisions/DEC-01.json"] {
            assert_eq!(dest.join(path).exists(), tasks, "{path}");
        }
        for path in [".env.local", ".ssh/id_ed25519", "cache.sqlite", "prior.tplpkg", ".wpmmcc-dev/worktrees/old/main"] {
            assert!(!dest.join(path).exists(), "{path}");
        }
        assert_eq!(fs::read(dest.join("src/app.ts")).unwrap(), b"export const answer = 42;");
        assert!(dest.join("LICENSE").is_file());
        assert!(dest.join("workspace.toml").is_file());
        let new_project: WpmmccProject =
            serde_json::from_slice(&fs::read(dest.join("wpmmcc.json")).unwrap()).unwrap();
        assert_ne!(new_project.project_id, original_id.project_id);
        if tasks {
            let card: BoardCard =
                serde_json::from_slice(&fs::read(dest.join("board/TASK-01.json")).unwrap()).unwrap();
            assert_eq!(card.column, BoardColumn::Todo);
            assert_eq!(card.note.as_deref(), Some("Fixture task notes"));
            assert!(!card.checklist[0].passed && card.claimed_by.is_none());
            assert!(card.owner_session_id.is_none() && card.lease_expires_at.is_none());
            assert!(card.baseline_commit.is_none() && card.changed_files.is_empty());
            let issue: IssueRecord =
                serde_json::from_slice(&fs::read(dest.join("issues/ISS-01.json")).unwrap()).unwrap();
            assert_eq!(issue.status, IssueStatus::Open);
            assert!(issue.claimed_session_id.is_none() && issue.fix_baseline_commit.is_none());
            assert!(issue.page_url.is_none() && issue.target_inputs.is_empty());
            let decision: DecisionCard =
                serde_json::from_slice(&fs::read(dest.join("decisions/DEC-01.json")).unwrap()).unwrap();
            assert_eq!(decision.status, "pending");
            assert_eq!(decision.options.len(), 1);
            assert!(decision.chosen_option_id.is_none());
        }
    }

    let task_path = src.join("board/TASK-01.json");
    let mut card: BoardCard = serde_json::from_slice(&fs::read(&task_path).unwrap()).unwrap();
    card.note = Some("A sample line\nTOKEN=fixture-synthetic-token\nend".into());
    put("board/TASK-01.json", &serde_json::to_vec(&card).unwrap());
    let opts = TemplatePackOptions {
        content: Some(TemplatePackContent { include_docs_config: false, include_task_data: true }),
        ..Default::default()
    };
    let blocked = root.join("blocked.tplpkg");
    assert!(matches!(
        pack_template_with_options(&src, &blocked, "sample", "Sample", "1.0.0", "", None, &opts),
        Err(wpmmcc_pm_engine::PmError::SecretDetected(_))
    ));
    assert!(!blocked.exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn pack_custom_wizard_fields_categories_lineage_and_signer_continuity() {
    let root = make_temp_dir("signer-lineage");
    let src = root.join("author");
    let dest = root.join("consumer");
    let pkg_v1 = root.join("v1.tplpkg");
    let pkg_v2 = root.join("v2.tplpkg");
    seed_minimal_project(&src, "AuthorApp");

    let rng = SystemRandom::new();
    let pkcs8_a = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp_a = Ed25519KeyPair::from_pkcs8(pkcs8_a.as_ref()).unwrap();
    let pub_a_b64 = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(kp_a.public_key().as_ref())
    };
    let pkcs8_b = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();

    let pack_opts_v1 = TemplatePackOptions {
        clean_skeleton: true,
        primary_category: Some("ai-agents".into()),
        category: Some("mcp-agent".into()),
        custom_wizard_fields: vec![TemplateWizardField {
            key: "model_provider".into(),
            title: "Model Provider".into(),
            field_type: "string".into(),
            default_value: Some("openai".into()),
            options: vec!["openai".into(), "anthropic".into()],
            required: true,
            pattern: None,
            min_length: None,
            max_length: None,
            minimum: None,
            maximum: None,
            visible_when: None,
        }],
        ..Default::default()
    };
    let man_v1 = pack_template_with_options(
        &src,
        &pkg_v1,
        "agent-kit",
        "Agent Kit",
        "1.0.0",
        "AI MCP starter",
        Some(pkcs8_a.as_ref()),
        &pack_opts_v1,
    )
    .unwrap();
    assert_eq!(man_v1.primary_category.as_deref(), Some("ai-agents"));
    assert_eq!(man_v1.category.as_deref(), Some("mcp-agent"));

    let prev = preview_template(&pkg_v1).unwrap();
    assert_eq!(prev.manifest.primary_category.as_deref(), Some("ai-agents"));
    assert_eq!(prev.manifest.category.as_deref(), Some("mcp-agent"));
    assert!(
        prev.wizard_fields
            .iter()
            .any(|f| f.key == "model_provider" && f.required && f.options.len() == 2),
        "custom_wizard_fields must materialize into preview wizard_fields: {:?}",
        prev.wizard_fields
    );

    let mut answers = BTreeMap::new();
    answers.insert("model_provider".into(), "anthropic".into());
    import_template_with_wizard(
        &pkg_v1,
        &dest,
        "ConsumerApp",
        &[],
        &TemplateImportOptions {
            overwrite: false,
            require_signature: false,
            wizard_answers: answers,
            origin_kind: Some("cloud_market".into()),
            logical_source: Some("cloud://tpl_agent_kit@1.0.0".into()),
            ..Default::default()
        },
    )
    .unwrap();

    let summary = read_template_lock_summary(&dest).expect("lock summary must exist");
    assert_eq!(summary.template_id, "agent-kit");
    assert_eq!(summary.template_version, "1.0.0");
    assert_eq!(summary.origin_kind.as_deref(), Some("cloud_market"));
    assert_eq!(
        summary.logical_source.as_deref(),
        Some("cloud://tpl_agent_kit@1.0.0")
    );
    assert_eq!(
        summary.signer_public_key_b64.as_deref(),
        Some(pub_a_b64.as_str())
    );

    // Pack v2 with DIFFERENT signer B
    let pack_opts_v2 = TemplatePackOptions {
        clean_skeleton: true,
        primary_category: Some("ai-agents".into()),
        category: Some("mcp-agent".into()),
        ..Default::default()
    };
    pack_template_with_options(
        &src,
        &pkg_v2,
        "agent-kit",
        "Agent Kit",
        "2.0.0",
        "AI MCP starter v2",
        Some(pkcs8_b.as_ref()),
        &pack_opts_v2,
    )
    .unwrap();

    // enforce_same_signer=true MUST fail closed when allow_signer_change=false
    let blocked = upgrade_template_with_options(
        &dest,
        &pkg_v2,
        &TemplateUpgradeOptions {
            enforce_same_signer: true,
            allow_signer_change: false,
            ..Default::default()
        },
    );
    assert!(
        blocked.is_err(),
        "signer rotation without allow_signer_change must be blocked"
    );

    // Opting into allow_signer_change=true MUST allow upgrade and record new signer
    let allowed = upgrade_template_with_options(
        &dest,
        &pkg_v2,
        &TemplateUpgradeOptions {
            enforce_same_signer: true,
            allow_signer_change: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(allowed.fully_applied);
    let updated_lock = read_template_lock_summary(&dest).unwrap();
    assert_eq!(updated_lock.template_version, "2.0.0");
    assert_ne!(
        updated_lock.signer_public_key_b64.as_deref(),
        Some(pub_a_b64.as_str())
    );

    let _ = fs::remove_dir_all(root);
}
