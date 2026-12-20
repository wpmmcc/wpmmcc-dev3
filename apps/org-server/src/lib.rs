//! Independent Single-Organization Server & Built-in Admin Console (`F02-01`..`F02-05`).
//!
//! Enforces FADE invariants (`docs/fade/README.md` & `docs/fade/access.md`):
//! - `Q02`: Strictly 1 `org-server` instance = 1 Organization (with internal Departments).
//! - `Q03`: 100% independent organization member accounts (PBKDF2-HMAC-SHA256); never accepts website tokens or buyer logins.
//! - `B01` / `Q01` / `B04`: Per-instance Ed25519 license activation & renewal; temporary cloud unreachability never shuts down business;
//!   license expiration keeps deployed business running while blocking new members/projects/dev-tasks/deploys/template-publishes.
//! - `Q04` / `F02-05`: Device authorization, admin-toggleable short-term offline leases, and 5-step revocation tracking
//!   (`pending_delivery` -> `locked_retry_pending` -> `cleaned_verified`), where renewal NEVER restores revoked members/devices.

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse},
    routing::{delete, get, post, put},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{Duration, Utc};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower_http::cors::CorsLayer;
use uuid::Uuid;
use wpmmcc_protocol::{
    DEFAULT_OFFLINE_LEASE_TTL_HOURS, FadeAction, FadeAssetEnvelope, FadeAssetType, FadeDepartment,
    FadeDeviceRecord, FadeLicenseState, FadeOrgMemberGrant, FadeOrgRole, FadeRevocationOrder,
    FadeRevocationState, FadeRevocationTrigger, FadeWorkspace, FadeWorkspaceType,
    MAX_OFFLINE_LEASE_TTL_HOURS, OrgOfflineLeasePayload, SignedOrgInstanceLicense,
    SignedOrgOfflineLease,
};

const PBKDF2_ITERS: NonZeroU32 = NonZeroU32::new(60_000).unwrap();
pub const CURRENT_ORG_DB_USER_VERSION: i64 = 4;
mod backup_escrow;
mod bastion;
mod git_proxy;
mod handoff;
mod mcp_gateway;
mod org_templates_stream;
mod refund_sync;
mod snapshot;
mod vault;

pub use org_templates_stream::{
    TemplateIntegrityMismatch, TemplateIntegrityReport, verify_org_template_artifacts,
};
pub use snapshot::{
    RestoreSetArtifactEntry, RestoreSetBundle, RestoreSetIsolatedOptions, RestoreSetManifest,
    RestoreSetMissingArtifact, RestoreSetVerificationReport,
};

#[derive(Clone)]
pub struct OrgServerState {
    pub data_dir: PathBuf,
    pub conn: Arc<Mutex<Connection>>,
    pub org_instance_id: String,
    pub signing_key: Arc<Ed25519KeyPair>,
    pub(crate) vault_signing_pkcs8: Arc<vault::ZeroizingBytes>,
    pub trusted_cloud_pubkey_b64: Arc<Mutex<Option<String>>>,
    pub bootstrap_token: Option<String>,
    pub allow_test_clock: bool,
    /// Optional clock override for deterministic expiration/offline-lease tests.
    pub clock_override: Arc<Mutex<Option<String>>>,
}

pub(crate) type ApiResp = (StatusCode, Json<Value>);

pub(crate) fn ok_json(v: Value) -> ApiResp {
    (StatusCode::OK, Json(v))
}

pub(crate) fn err_json(status: StatusCode, code: &str, msg: impl Into<String>) -> ApiResp {
    (
        status,
        Json(json!({
            "ok": false,
            "code": code,
            "error": msg.into(),
        })),
    )
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = String::with_capacity(64);
    for b in digest.as_ref() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub(crate) fn sha256_context_hex(ctx: ring::digest::Context) -> String {
    let digest = ctx.finish();
    let mut out = String::with_capacity(64);
    for b in digest.as_ref() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hash_password(password: &str, salt_b64: &str) -> String {
    let salt = B64.decode(salt_b64).unwrap_or_else(|_| salt_b64.as_bytes().to_vec());
    let mut out = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        PBKDF2_ITERS,
        &salt,
        password.as_bytes(),
        &mut out,
    );
    B64.encode(out)
}

fn generate_salt_b64() -> String {
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    rng.fill(&mut salt).expect("SecureRandom salt");
    B64.encode(salt)
}

impl OrgServerState {
    pub fn open(data_dir: &Path, instance_id_hint: Option<&str>) -> Result<Self, String> {
        std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
        let db_path = data_dir.join("org-server.sqlite");
        let mut conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(|e| e.to_string())?;
        let user_version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(|e| format!("failed to read org db user_version: {e}"))?;
        if !(0..=CURRENT_ORG_DB_USER_VERSION).contains(&user_version) {
            return Err(format!(
                "unsupported org-server database schema user_version={user_version} (max supported={CURRENT_ORG_DB_USER_VERSION})"
            ));
        }

        if user_version < 1 {
            // compat: sequential migration v0 -> v1 (additive schema baseline)
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| format!("failed to start v0->v1 migration tx: {e}"))?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS org_singleton (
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
                 CREATE TABLE IF NOT EXISTS org_refunded_licenses (
                     license_id TEXT PRIMARY KEY,
                     recorded_at TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS org_departments (
                     department_id TEXT PRIMARY KEY,
                     organization_id TEXT NOT NULL,
                     name TEXT NOT NULL,
                     parent_department_id TEXT,
                     created_at TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS org_members (
                     member_id TEXT PRIMARY KEY,
                     login_handle TEXT NOT NULL UNIQUE,
                     display_name TEXT NOT NULL,
                     password_salt_b64 TEXT NOT NULL,
                     password_hash_b64 TEXT NOT NULL,
                     department_id TEXT,
                     role TEXT NOT NULL,
                     status TEXT NOT NULL,
                     grant_json TEXT NOT NULL,
                     created_at TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS org_invitations (
                     invite_code TEXT PRIMARY KEY,
                     login_handle TEXT NOT NULL,
                     display_name TEXT NOT NULL,
                     department_id TEXT,
                     role TEXT NOT NULL,
                     status TEXT NOT NULL,
                     created_by TEXT NOT NULL,
                     created_at TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS org_sessions (
                     token_sha256 TEXT PRIMARY KEY,
                     member_id TEXT NOT NULL,
                     device_id TEXT,
                     created_at TEXT NOT NULL,
                     expires_at TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS org_devices (
                     device_id TEXT PRIMARY KEY,
                     member_id TEXT NOT NULL,
                     record_json TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS org_projects (
                     project_id TEXT PRIMARY KEY,
                     envelope_json TEXT NOT NULL,
                     meta_json TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS org_assets (
                     asset_id TEXT PRIMARY KEY,
                     asset_type TEXT NOT NULL,
                     envelope_json TEXT NOT NULL,
                     meta_json TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS org_templates (
                     template_id TEXT PRIMARY KEY,
                     name TEXT NOT NULL,
                     resource_kind TEXT NOT NULL,
                     visibility TEXT NOT NULL,
                     latest_version TEXT NOT NULL,
                     approved_internal INTEGER NOT NULL DEFAULT 0,
                     revisions_json TEXT NOT NULL,
                     created_by TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS org_revocations (
                     revocation_id TEXT PRIMARY KEY,
                     member_id TEXT NOT NULL,
                     target_device_id TEXT,
                     order_json TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS org_handoff_files (
                     revocation_id TEXT NOT NULL REFERENCES org_revocations(revocation_id),
                     device_id TEXT NOT NULL,
                     relative_path TEXT NOT NULL,
                     sha256 TEXT NOT NULL,
                     content BLOB NOT NULL,
                     PRIMARY KEY(revocation_id, device_id, relative_path, sha256)
                 );
                 CREATE TABLE IF NOT EXISTS org_handoff_batches (
                     revocation_id TEXT NOT NULL REFERENCES org_revocations(revocation_id),
                     device_id TEXT NOT NULL,
                     manifest_sha256 TEXT NOT NULL,
                     manifest_json TEXT NOT NULL,
                     received_at TEXT NOT NULL,
                     PRIMARY KEY(revocation_id, device_id, manifest_sha256)
                 );
                 CREATE TABLE IF NOT EXISTS org_handoff_chunked_assets (
                     revocation_id TEXT NOT NULL REFERENCES org_revocations(revocation_id),
                     device_id TEXT NOT NULL,
                     asset_sha256 TEXT NOT NULL,
                     original_path TEXT NOT NULL,
                     total_bytes INTEGER NOT NULL,
                     chunk_manifest_path TEXT NOT NULL,
                     chunk_count INTEGER NOT NULL,
                     PRIMARY KEY(revocation_id, device_id, asset_sha256)
                 );
                 CREATE TABLE IF NOT EXISTS org_revocation_receipts (
                     revocation_id TEXT NOT NULL REFERENCES org_revocations(revocation_id),
                     device_id TEXT NOT NULL,
                     order_json TEXT NOT NULL,
                     PRIMARY KEY(revocation_id, device_id)
                 );
                 CREATE TABLE IF NOT EXISTS org_backups (
                     backup_id TEXT PRIMARY KEY,
                     created_by TEXT NOT NULL,
                     note TEXT NOT NULL,
                     snapshot_json TEXT NOT NULL,
                     created_at TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS org_audit_logs (
                     seq INTEGER PRIMARY KEY AUTOINCREMENT,
                     actor_id TEXT NOT NULL,
                     action TEXT NOT NULL,
                     target_id TEXT NOT NULL,
                     outcome TEXT NOT NULL,
                     detail TEXT NOT NULL,
                     created_at TEXT NOT NULL
                 );
                 PRAGMA user_version = 1;",
            )
            .map_err(|e| format!("failed to execute org db v0->v1 migration: {e}"))?;
            tx.commit()
                .map_err(|e| format!("failed to commit org db v0->v1 migration: {e}"))?;
        }

        if user_version < 2 {
            // Sequential atomic migration v1 -> v2 (Org Encrypted Vault + Host Grants)
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| format!("failed to start v1->v2 migration tx: {e}"))?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS org_vault_secrets (
                     secret_id TEXT PRIMARY KEY,
                     scope_kind TEXT NOT NULL,
                     target_id TEXT NOT NULL,
                     label TEXT NOT NULL,
                     auth_kind TEXT NOT NULL,
                     host_key_sha256 TEXT,
                     ciphertext_b64 TEXT NOT NULL,
                     nonce_b64 TEXT NOT NULL,
                     created_by TEXT NOT NULL,
                     updated_at TEXT NOT NULL,
                     UNIQUE(scope_kind, target_id)
                 );
                 CREATE TABLE IF NOT EXISTS org_host_grants (
                     grant_id TEXT PRIMARY KEY,
                     subject_type TEXT NOT NULL CHECK (subject_type IN ('member', 'department')),
                     subject_id TEXT NOT NULL,
                     host_id TEXT NOT NULL,
                     allowed_actions_json TEXT NOT NULL,
                     allowed_port_ranges_json TEXT NOT NULL,
                     allowed_domains_json TEXT NOT NULL,
                     revoked_at TEXT,
                     created_by TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS idx_org_host_grants_subject
                     ON org_host_grants(subject_type, subject_id, host_id);
                 PRAGMA user_version = 2;",
            )
            .map_err(|e| format!("failed to execute org db v1->v2 migration: {e}"))?;
            tx.commit()
                .map_err(|e| format!("failed to commit org db v1->v2 migration: {e}"))?;
        }

        if user_version < 3 {
            // Sequential atomic migration v2 -> v3 (Org MCP Gateway connections & grants)
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| format!("failed to start v2->v3 migration tx: {e}"))?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS org_mcp_connections (
                     conn_id TEXT PRIMARY KEY,
                     platform_id TEXT NOT NULL,
                     display_name TEXT NOT NULL,
                     transport_mode TEXT NOT NULL,
                     endpoint_url TEXT NOT NULL,
                     vault_secret_id TEXT,
                     status TEXT NOT NULL DEFAULT 'active',
                     created_by TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS org_mcp_grants (
                     grant_id TEXT PRIMARY KEY,
                     conn_id TEXT NOT NULL REFERENCES org_mcp_connections(conn_id) ON DELETE CASCADE,
                     subject_type TEXT NOT NULL CHECK (subject_type IN ('member', 'department')),
                     subject_id TEXT NOT NULL,
                     access_mode TEXT NOT NULL CHECK (access_mode IN ('read_only', 'read_write')),
                     allowed_tools_json TEXT NOT NULL,
                     policy_version INTEGER NOT NULL DEFAULT 1,
                     revoked_at TEXT,
                     created_by TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS idx_org_mcp_grants_subject
                     ON org_mcp_grants(subject_type, subject_id, conn_id);
                 PRAGMA user_version = 3;",
            )
            .map_err(|e| format!("failed to execute org db v2->v3 migration: {e}"))?;
            tx.commit()
                .map_err(|e| format!("failed to commit org db v2->v3 migration: {e}"))?;
        }

        if user_version < 4 {
            // Sequential atomic migration v3 -> v4 (CF grants, Backup Escrow, Org Git Proxy, 2 GiB Streaming Templates, Seat Limit)
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| format!("failed to start v3->v4 migration tx: {e}"))?;

            fn ensure_column(
                tx: &rusqlite::Transaction<'_>,
                table: &str,
                col: &str,
                col_def: &str,
            ) -> Result<(), String> {
                let mut stmt = tx
                    .prepare(&format!("PRAGMA table_info({table})"))
                    .map_err(|e| format!("failed to inspect {table}: {e}"))?;
                let exists = stmt
                    .query_map([], |r| r.get::<_, String>(1))
                    .map_err(|e| format!("failed to read columns of {table}: {e}"))?
                    .filter_map(Result::ok)
                    .any(|name| name == col);
                drop(stmt);
                if !exists {
                    tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col} {col_def};"))
                        .map_err(|e| format!("failed to add column {table}.{col}: {e}"))?;
                }
                Ok(())
            }

            ensure_column(&tx, "org_singleton", "max_template_bytes", "INTEGER NOT NULL DEFAULT 2147483648")?;
            ensure_column(&tx, "org_singleton", "seat_limit", "INTEGER")?;
            ensure_column(&tx, "org_singleton", "storage_backend", "TEXT NOT NULL DEFAULT 'org_server'")?;
            ensure_column(&tx, "org_singleton", "s3_bucket", "TEXT")?;
            ensure_column(&tx, "org_singleton", "s3_prefix", "TEXT")?;

            ensure_column(&tx, "org_templates", "review_status", "TEXT NOT NULL DEFAULT 'pending_review'")?;
            ensure_column(&tx, "org_templates", "visible_department_ids_json", "TEXT NOT NULL DEFAULT '[]'")?;
            ensure_column(&tx, "org_templates", "visible_member_ids_json", "TEXT NOT NULL DEFAULT '[]'")?;
            ensure_column(&tx, "org_templates", "archive_sha256", "TEXT")?;
            ensure_column(&tx, "org_templates", "size_bytes", "INTEGER NOT NULL DEFAULT 0")?;
            ensure_column(&tx, "org_templates", "storage_backend", "TEXT NOT NULL DEFAULT 'org_server'")?;
            ensure_column(&tx, "org_templates", "storage_location", "TEXT")?;
            ensure_column(&tx, "org_templates", "signature_b64", "TEXT")?;
            ensure_column(&tx, "org_templates", "signer_public_key_b64", "TEXT")?;
            ensure_column(&tx, "org_templates", "summary", "TEXT NOT NULL DEFAULT ''")?;
            ensure_column(&tx, "org_templates", "review_note", "TEXT")?;

            tx.execute_batch(
                "UPDATE org_templates SET review_status = 'approved' WHERE approved_internal = 1 AND review_status = 'pending_review';

                 CREATE TABLE IF NOT EXISTS org_cf_grants (
                     grant_id TEXT PRIMARY KEY,
                     subject_type TEXT NOT NULL CHECK (subject_type IN ('member', 'department')),
                     subject_id TEXT NOT NULL,
                     zone_domain TEXT NOT NULL,
                     allowed_subdomains_json TEXT NOT NULL,
                     vault_secret_id TEXT,
                     tunnel_name TEXT,
                     revoked_at TEXT,
                     created_by TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS idx_org_cf_grants_subject
                     ON org_cf_grants(subject_type, subject_id);

                 CREATE TABLE IF NOT EXISTS org_cf_routes (
                     route_id TEXT PRIMARY KEY,
                     grant_id TEXT NOT NULL,
                     member_id TEXT NOT NULL,
                     hostname TEXT NOT NULL,
                     target_url TEXT NOT NULL,
                     tunnel_id TEXT,
                     status TEXT NOT NULL,
                     revoked_at TEXT,
                     created_at TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );

                 CREATE TABLE IF NOT EXISTS org_tunnel_routes (
                     route_id TEXT PRIMARY KEY,
                     host_id TEXT NOT NULL,
                     member_id TEXT NOT NULL,
                     tunnel_domain TEXT NOT NULL,
                     remote_bind_port INTEGER NOT NULL,
                     local_target_url TEXT NOT NULL,
                     enable_https INTEGER NOT NULL DEFAULT 1,
                     status TEXT NOT NULL,
                     revoked_at TEXT,
                     created_at TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );

                 CREATE TABLE IF NOT EXISTS org_backup_ledger (
                     backup_id TEXT PRIMARY KEY,
                     workspace_id TEXT NOT NULL,
                     owner_org_id TEXT NOT NULL,
                     created_by_member_id TEXT NOT NULL,
                     scope TEXT NOT NULL,
                     target_id TEXT,
                     target_provider TEXT NOT NULL,
                     endpoint TEXT NOT NULL,
                     bucket_or_root TEXT NOT NULL,
                     remote_object_key TEXT NOT NULL,
                     remote_etag TEXT,
                     plaintext_sha256 TEXT NOT NULL,
                     size_bytes INTEGER NOT NULL,
                     encrypted INTEGER NOT NULL DEFAULT 1,
                     encryption_meta_json TEXT,
                     ownership_retained INTEGER NOT NULL DEFAULT 1,
                     status TEXT NOT NULL DEFAULT 'escrowed',
                     note TEXT NOT NULL DEFAULT '',
                     created_at TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS idx_org_backup_ledger_org
                     ON org_backup_ledger(owner_org_id, created_by_member_id);

                 CREATE TABLE IF NOT EXISTS org_git_repos (
                     repo_id TEXT PRIMARY KEY,
                     organization_id TEXT NOT NULL,
                     provider_kind TEXT NOT NULL,
                     platform TEXT NOT NULL,
                     repo_name TEXT NOT NULL,
                     remote_url TEXT NOT NULL,
                     default_branch TEXT NOT NULL DEFAULT 'main',
                     protected_branches_json TEXT NOT NULL DEFAULT '[\"main\",\"master\"]',
                     require_merge_approval INTEGER NOT NULL DEFAULT 1,
                     vault_secret_id TEXT,
                     host_id TEXT,
                     created_by TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );

                 CREATE TABLE IF NOT EXISTS org_git_grants (
                     grant_id TEXT PRIMARY KEY,
                     repo_id TEXT NOT NULL REFERENCES org_git_repos(repo_id) ON DELETE CASCADE,
                     subject_type TEXT NOT NULL CHECK (subject_type IN ('member', 'department')),
                     subject_id TEXT NOT NULL,
                     access_mode TEXT NOT NULL CHECK (access_mode IN ('read', 'write', 'maintainer')),
                     branch_protection INTEGER NOT NULL DEFAULT 1,
                     require_merge_approval INTEGER NOT NULL DEFAULT 1,
                     can_approve_merge INTEGER NOT NULL DEFAULT 0,
                     policy_version INTEGER NOT NULL DEFAULT 1,
                     revoked_at TEXT,
                     created_by TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS idx_org_git_grants_subject
                     ON org_git_grants(subject_type, subject_id, repo_id);

                 CREATE TABLE IF NOT EXISTS org_git_merge_requests (
                     mr_id TEXT PRIMARY KEY,
                     repo_id TEXT NOT NULL REFERENCES org_git_repos(repo_id) ON DELETE CASCADE,
                     title TEXT NOT NULL,
                     description TEXT NOT NULL DEFAULT '',
                     source_branch TEXT NOT NULL,
                     target_branch TEXT NOT NULL,
                     author_member_id TEXT NOT NULL,
                     status TEXT NOT NULL CHECK (status IN ('open', 'approved', 'merged', 'rejected')),
                     approved_by_member_id TEXT,
                     merged_at TEXT,
                     created_at TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );

                 CREATE TABLE IF NOT EXISTS org_git_proxy_tokens (
                     token_id TEXT PRIMARY KEY,
                     token_sha256 TEXT NOT NULL UNIQUE,
                     repo_id TEXT NOT NULL REFERENCES org_git_repos(repo_id) ON DELETE CASCADE,
                     member_id TEXT NOT NULL,
                     access_mode TEXT NOT NULL,
                     expires_at TEXT NOT NULL,
                     revoked_at TEXT,
                     created_at TEXT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS idx_org_git_proxy_tokens_member
                     ON org_git_proxy_tokens(member_id, revoked_at);

                 PRAGMA user_version = 4;",
            )
            .map_err(|e| format!("failed to execute org db v3->v4 migration: {e}"))?;
            tx.commit()
                .map_err(|e| format!("failed to commit org db v3->v4 migration: {e}"))?;
        }

        // Phase 3 additive columns & tables (idempotent on v4 without breaking user_version=4 invariants)
        {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| format!("failed to start phase3 additive schema tx: {e}"))?;
            fn ensure_col(
                tx: &rusqlite::Transaction<'_>,
                table: &str,
                col: &str,
                col_def: &str,
            ) -> Result<(), String> {
                let mut stmt = tx
                    .prepare(&format!("PRAGMA table_info({table})"))
                    .map_err(|e| format!("failed to inspect {table}: {e}"))?;
                let exists = stmt
                    .query_map([], |r| r.get::<_, String>(1))
                    .map_err(|e| format!("failed to read columns of {table}: {e}"))?
                    .filter_map(Result::ok)
                    .any(|name| name == col);
                drop(stmt);
                if !exists {
                    tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col} {col_def};"))
                        .map_err(|e| format!("failed to add column {table}.{col}: {e}"))?;
                }
                Ok(())
            }
            ensure_col(&tx, "org_singleton", "internal_member_soft_cap", "INTEGER")?;
            ensure_col(&tx, "org_templates", "published_version", "TEXT")?;
            ensure_col(&tx, "org_templates", "published_sha256", "TEXT")?;
            ensure_col(&tx, "org_templates", "published_storage_location", "TEXT")?;
            ensure_col(&tx, "org_templates", "published_size_bytes", "INTEGER NOT NULL DEFAULT 0")?;
            ensure_col(&tx, "org_templates", "published_signature_b64", "TEXT")?;
            ensure_col(&tx, "org_templates", "published_signer_public_key_b64", "TEXT")?;
            ensure_col(&tx, "org_templates", "metadata_revision", "INTEGER NOT NULL DEFAULT 1")?;
            ensure_col(&tx, "org_singleton", "member_backup_enabled", "INTEGER NOT NULL DEFAULT 1")?;
            ensure_col(&tx, "org_templates", "filename", "TEXT")?;

            tx.execute_batch(
                "UPDATE org_templates
                 SET published_version = latest_version,
                     published_sha256 = archive_sha256,
                     published_storage_location = storage_location,
                     published_size_bytes = size_bytes,
                     published_signature_b64 = signature_b64,
                     published_signer_public_key_b64 = signer_public_key_b64
                 WHERE approved_internal = 1 AND published_version IS NULL;

                 CREATE INDEX IF NOT EXISTS idx_org_audit_logs_action_seq
                     ON org_audit_logs(action, seq DESC);
                 CREATE INDEX IF NOT EXISTS idx_org_audit_logs_actor_seq
                     ON org_audit_logs(actor_id, seq DESC);
                 CREATE INDEX IF NOT EXISTS idx_org_audit_logs_outcome_seq
                     ON org_audit_logs(outcome, seq DESC);
                 CREATE INDEX IF NOT EXISTS idx_org_audit_logs_created_seq
                     ON org_audit_logs(created_at, seq DESC);

                 CREATE TABLE IF NOT EXISTS org_template_upload_sessions (
                     upload_id TEXT PRIMARY KEY,
                     template_id TEXT NOT NULL,
                     name TEXT NOT NULL,
                     description TEXT NOT NULL DEFAULT '',
                     resource_kind TEXT NOT NULL,
                     version TEXT NOT NULL,
                     filename TEXT,
                     visibility_mode TEXT NOT NULL,
                     visible_department_ids_json TEXT NOT NULL DEFAULT '[]',
                     visible_member_ids_json TEXT NOT NULL DEFAULT '[]',
                     expected_sha256 TEXT,
                     created_by TEXT NOT NULL,
                     status TEXT NOT NULL DEFAULT 'pending',
                     created_at TEXT NOT NULL,
                     expires_at TEXT NOT NULL
                 );

                 CREATE TABLE IF NOT EXISTS org_restore_sets (
                     set_id TEXT PRIMARY KEY,
                     created_by TEXT NOT NULL,
                     note TEXT NOT NULL DEFAULT '',
                     bundle_dir TEXT NOT NULL,
                     manifest_json TEXT NOT NULL,
                     created_at TEXT NOT NULL
                 );",
            )
            .map_err(|e| format!("failed to apply phase3 additive schema: {e}"))?;
            ensure_col(&tx, "org_restore_sets", "oss_uploaded", "INTEGER NOT NULL DEFAULT 0")?;
            ensure_col(&tx, "org_restore_sets", "oss_object_key", "TEXT")?;
            tx.commit()
                .map_err(|e| format!("failed to commit phase3 additive schema: {e}"))?;
        }

        let existing: Option<(String, String)> = conn
            .query_row(
                "SELECT org_instance_id, signing_pkcs8_b64 FROM org_singleton WHERE singleton_id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;

        let (inst_id, keypair, pkcs8_bytes) = if let Some((id, mut pkcs8_b64)) = existing {
            let bytes = B64.decode(&pkcs8_b64).map_err(|e| e.to_string())?;
            vault::wipe_string_in_place(&mut pkcs8_b64);
            let kp = Ed25519KeyPair::from_pkcs8(&bytes).map_err(|e| e.to_string())?;
            (id, kp, vault::ZeroizingBytes::new(bytes))
        } else {
            let id = instance_id_hint
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("oinst_{}", &Uuid::new_v4().simple().to_string()[..12]));
            let rng = SystemRandom::new();
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|e| e.to_string())?;
            let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|e| e.to_string())?;
            let now = Utc::now().to_rfc3339();
            let mut pkcs8_b64 = B64.encode(pkcs8.as_ref());
            conn.execute(
                "INSERT INTO org_singleton (singleton_id, org_instance_id, signing_pkcs8_b64, offline_allowed, offline_lease_ttl_hours, policy_version, created_at, updated_at)
                 VALUES (1, ?1, ?2, 1, ?3, 1, ?4, ?4)",
                params![id, pkcs8_b64, DEFAULT_OFFLINE_LEASE_TTL_HOURS, now],
            )
            .map_err(|e| e.to_string())?;
            vault::wipe_string_in_place(&mut pkcs8_b64);
            (id, kp, vault::ZeroizingBytes::new(pkcs8.as_ref().to_vec()))
        };

        if std::env::var("ORG_VAULT_MASTER_KEY")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .is_none()
        {
            vault::ensure_sealed_signing_key_file(data_dir, pkcs8_bytes.as_slice())?;
        }

        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            conn: Arc::new(Mutex::new(conn)),
            org_instance_id: inst_id,
            signing_key: Arc::new(keypair),
            vault_signing_pkcs8: Arc::new(pkcs8_bytes),
            trusted_cloud_pubkey_b64: Arc::new(Mutex::new(None)),
            bootstrap_token: None,
            allow_test_clock: false,
            clock_override: Arc::new(Mutex::new(None)),
        })
    }

    pub fn now_rfc3339(&self) -> String {
        self.clock_override
            .lock()
            .expect("clock lock")
            .clone()
            .unwrap_or_else(|| Utc::now().to_rfc3339())
    }

    pub fn public_key_b64(&self) -> String {
        B64.encode(self.signing_key.public_key().as_ref())
    }

    fn activation_proof(&self, license: &SignedOrgInstanceLicense) -> String {
        let message = format!("wpmmcc-activate-v1:{}:{}", license.payload.license_id, self.org_instance_id);
        B64.encode(self.signing_key.sign(message.as_bytes()).as_ref())
    }

    fn verify_license(&self, lic: &SignedOrgInstanceLicense, org: Option<&str>) -> Result<(), String> {
        let trusted = self.trusted_cloud_pubkey_b64.lock().expect("pk").clone()
            .ok_or("未配置可信授权签发公钥")?;
        let payload = &lic.payload;
        let sku_valid = payload.plan_sku == "org_instance_annual"
            || payload.plan_sku.starts_with("org_instance_annual:")
            || payload.plan_sku == "org_node_annual"
            || payload.plan_sku.starts_with("org_node_annual:");
        if lic.issuer_public_key_b64 != trusted
            || !matches!(payload.schema_version, 1..=3)
            || !sku_valid
            || payload.seat_limit == Some(0)
            || payload.org_instance_id != self.org_instance_id
            || payload.organization_id.as_deref().is_some_and(|id| org != Some(id))
            || payload.license_id.trim().is_empty() || payload.order_id.trim().is_empty()
        {
            return Err("签发方、实例、组织或授权类型不匹配".into());
        }
        lic.verify_signature(Some(&trusted))?;
        let issued = chrono::DateTime::parse_from_rfc3339(&payload.issued_at).map_err(|_| "签发时间无效")?;
        let now = chrono::DateTime::parse_from_rfc3339(&self.now_rfc3339()).map_err(|_| "当前时间无效")?;
        if issued > now || lic.is_expired_at(&now.to_rfc3339()) {
            return Err("授权尚未生效或已到期".into());
        }
        Ok(())
    }

    fn setup_allowed(&self, headers: &HeaderMap) -> bool {
        self.bootstrap_token.as_deref().is_some_and(|token| {
            token.len() >= 32 && headers.get("x-org-bootstrap-token")
                .and_then(|v| v.to_str().ok()) == Some(token)
        })
    }

    fn write_audit(
        &self,
        conn: &Connection,
        actor_id: &str,
        action: &str,
        target_id: &str,
        outcome: &str,
        detail: impl Into<String>,
    ) {
        let now = self.now_rfc3339();
        if let Err(err) = conn.execute(
            "INSERT INTO org_audit_logs (actor_id, action, target_id, outcome, detail, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![actor_id, action, target_id, outcome, detail.into(), now],
        ) {
            tracing::error!("org audit write failed: {err}");
        }
    }

    fn write_audit_checked(
        &self,
        conn: &Connection,
        actor_id: &str,
        action: &str,
        target_id: &str,
        outcome: &str,
        detail: impl Into<String>,
    ) -> Result<(), ApiResp> {
        let now = self.now_rfc3339();
        conn.execute(
            "INSERT INTO org_audit_logs (actor_id, action, target_id, outcome, detail, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![actor_id, action, target_id, outcome, detail.into(), now],
        )
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, "AUDIT_STORAGE", e.to_string()))?;
        Ok(())
    }

    fn current_license_state(&self, conn: &Connection) -> (FadeLicenseState, Option<SignedOrgInstanceLicense>) {
        let row: Option<(Option<String>, i64, Option<String>)> = conn
            .query_row(
                "SELECT license_json, cloud_unreachable, organization_id FROM org_singleton WHERE singleton_id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .ok()
            .flatten();
        let Some((Some(lic_raw), cloud_unreach, org)) = row else {
            return (FadeLicenseState::ExpiredRestricted, None);
        };
        let Ok(lic) = serde_json::from_str::<SignedOrgInstanceLicense>(&lic_raw) else {
            return (FadeLicenseState::ExpiredRestricted, None);
        };
        if self.verify_license(&lic, org.as_deref()).is_err()
            || !matches!(refund_sync::is_refunded(conn, &lic.payload.license_id), Ok(false))
        {
            return (FadeLicenseState::ExpiredRestricted, Some(lic));
        }
        if cloud_unreach != 0 {
            (FadeLicenseState::CloudUnreachableGrace, Some(lic))
        } else {
            (FadeLicenseState::Active, Some(lic))
        }
    }
}

pub fn build_org_server_router(state: OrgServerState) -> Router {
    Router::new()
        .route("/health", get(get_org_info))
        .route("/console", get(serve_org_admin_console))
        .route("/console/app.js", get(|| async {
            ([("content-type", "text/javascript; charset=utf-8")], include_str!("../../org-console/app.js"))
        }))
        .route("/console/style.css", get(|| async {
            ([("content-type", "text/css; charset=utf-8")], include_str!("../../org-console/style.css"))
        }))
        .route("/v1/org/info", get(get_org_info))
        .route("/v1/org/bootstrap", post(bootstrap_organization))
        .route("/v1/org/license/activate", post(activate_instance_license))
        .route("/v1/org/license/renew", post(renew_instance_license))
        .route("/v1/org/license/cloud-reachability", post(set_cloud_reachability))
        .route("/v1/org/license/simulate-clock", post(set_simulated_clock))
        .route("/v1/org/auth/login", post(login_org_member))
        .route("/v1/org/auth/logout", post(logout_org_member))
        .route("/v1/org/auth/me", get(get_current_member))
        .route("/v1/org/departments", get(list_departments).post(create_department))
        .route("/v1/org/invitations", get(list_member_invitations).post(create_member_invitation))
        .route("/v1/org/invitations/accept", post(accept_member_invitation))
        .route("/v1/org/invitations/{invite_code}/revoke", post(revoke_member_invitation))
        .route("/v1/org/members", get(list_members).post(create_member_direct))
        .route("/v1/org/members/{member_id}", get(get_member_detail))
        .route("/v1/org/members/{member_id}/grants", put(update_member_grants))
        .route("/v1/org/members/{member_id}/enable", post(enable_org_member))
        .route("/v1/org/members/{member_id}/disable", post(disable_org_member))
        .route("/v1/org/members/{member_id}/reset-password", post(reset_member_password))
        .route("/v1/org/devices/register", post(register_device))
        .route("/v1/org/devices", get(list_devices))
        .route("/v1/org/devices/{device_id}/policy", post(update_device_policy).put(update_device_policy))
        .route("/v1/org/policy", get(get_org_policy).post(update_org_policy).put(update_org_policy))
        .route("/v1/org/policy/offline", post(configure_offline_policy))
        .route(
            "/v1/org/policy/member-cap",
            post(configure_member_soft_cap).put(configure_member_soft_cap),
        )
        .route("/v1/org/offline-leases/issue", post(issue_offline_lease))
        .route("/v1/org/projects", get(list_org_projects).post(register_org_project))
        .route("/v1/org/assets", get(list_org_assets).post(register_org_asset))
        .route("/v1/org/templates", get(list_org_templates).post(upsert_org_template))
        .route(
            "/v1/org/templates/upload",
            post(org_templates_stream::upload_org_template_stream)
                .layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/v1/org/templates/uploads",
            post(org_templates_stream::init_org_template_upload),
        )
        .route(
            "/v1/org/templates/uploads/{upload_id}/content",
            put(org_templates_stream::upload_org_template_session_content)
                .layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/v1/org/templates/policy",
            get(org_templates_stream::get_template_policy)
                .put(org_templates_stream::update_template_policy),
        )
        .route(
            "/v1/org/templates/integrity",
            get(org_templates_stream::check_org_template_integrity),
        )
        .route(
            "/v1/org/templates/{template_id}",
            get(org_templates_stream::get_org_template_detail),
        )
        .route("/v1/org/templates/{template_id}/approve", post(org_templates_stream::review_org_template))
        .route("/v1/org/templates/{template_id}/review", post(org_templates_stream::review_org_template))
        .route("/v1/org/templates/{template_id}/download", get(org_templates_stream::download_org_template_stream))
        .route(
            "/v1/org/templates/{template_id}/public-bundle",
            post(disable_org_public_template_submission),
        )
        .route(
            "/v1/org/templates/{template_id}/public-submission",
            post(disable_org_public_template_submission),
        )
        .route("/v1/org/revocations", get(list_revocations).post(issue_revocation))
        .route("/v1/org/revocations/poll", get(poll_device_revocations))
        .route("/v1/org/revocations/{revocation_id}/receipt", post(report_revocation_receipt))
        .route(
            "/v1/org/revocations/{revocation_id}/handoff",
            post(handoff::upload_handoff_http).layer(DefaultBodyLimit::max(128 << 20)),
        )
        .route("/v1/org/revocations/{revocation_id}/handoff/assets", get(handoff::list_handoff_assets))
        .route("/v1/org/revocations/{revocation_id}/handoff/download", get(handoff::download_handoff_asset))
        .route("/v1/org/backups", get(list_org_backups).post(create_org_backup))
        .route("/v1/org/backups/{id}/restore-isolated", post(restore_org_backup))
        .route(
            "/v1/org/backups/restore-sets",
            get(list_org_restore_sets).post(create_org_restore_set),
        )
        .route(
            "/v1/org/backups/restore-sets/{set_id}/restore-isolated",
            post(restore_org_restore_set_isolated),
        )
        .route(
            "/v1/org/backups/ledger",
            get(backup_escrow::list_backup_ledger).post(backup_escrow::record_backup_ledger),
        )
        .route("/v1/org/backups/storage-config", get(backup_escrow::get_backup_storage_config))
        .route("/v1/org/backups/presign-upload", post(backup_escrow::presign_backup_upload))
        .route("/v1/org/backups/presign-download", post(backup_escrow::presign_backup_download))
        .route("/v1/org/backups/escrow-wrap", post(backup_escrow::escrow_wrap_backup_dek))
        .route("/v1/org/backups/escrow-unwrap", post(backup_escrow::escrow_unwrap_backup_dek))
        .route("/v1/org/vault/secrets", get(vault::list_vault_secrets).post(vault::upsert_vault_secret))
        .route("/v1/org/vault/secrets/{secret_id}", delete(vault::delete_vault_secret))
        .route("/v1/org/cf/grants", get(vault::list_cf_grants).post(vault::create_cf_grant))
        .route("/v1/org/cf/grants/{grant_id}", delete(vault::revoke_cf_grant))
        .route("/v1/org/cf/routes", get(vault::list_cf_routes).post(vault::provision_cf_route))
        .route("/v1/org/cf/routes/{route_id}", delete(vault::revoke_cf_route))
        .route("/v1/org/bastion/grants", get(vault::list_host_grants).post(vault::create_host_grant))
        .route("/v1/org/bastion/grants/{grant_id}", delete(vault::revoke_host_grant))
        .route("/v1/org/bastion/probe", post(bastion::bastion_probe))
        .route("/v1/org/bastion/exec", post(bastion::bastion_exec))
        .route("/v1/org/bastion/deploy", post(bastion::bastion_deploy))
        .route("/v1/org/bastion/logs", post(bastion::bastion_logs))
        .route("/v1/org/bastion/tunnel", post(bastion::create_bastion_tunnel_route))
        .route("/v1/org/bastion/tunnels", get(bastion::list_bastion_tunnel_routes))
        .route("/v1/org/bastion/tunnels/authorize", post(bastion::authorize_bastion_tunnel))
        .route("/v1/org/bastion/tunnels/{route_id}", delete(bastion::revoke_bastion_tunnel_route))
        .route("/v1/org/git/repos", get(git_proxy::list_git_repos).post(git_proxy::upsert_git_repo))
        .route("/v1/org/git/grants", get(git_proxy::list_git_grants).post(git_proxy::upsert_git_grant))
        .route("/v1/org/git/grants/{grant_id}", delete(git_proxy::revoke_git_grant))
        .route("/v1/org/git/proxy/operate", post(git_proxy::proxy_git_operate))
        .route("/v1/org/git/proxy/verify-token", post(git_proxy::verify_git_proxy_token))
        .route(
            "/v1/org/git/http-proxy/{repo_id}/info/refs",
            get(git_proxy::git_http_proxy_info_refs),
        )
        .route(
            "/v1/org/git/http-proxy/{repo_id}/git-upload-pack",
            post(git_proxy::git_http_proxy_upload_pack).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/v1/org/git/http-proxy/{repo_id}/git-receive-pack",
            post(git_proxy::git_http_proxy_receive_pack).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/v1/org/git/merge-requests",
            get(git_proxy::list_git_merge_requests).post(git_proxy::create_git_merge_request),
        )
        .route(
            "/v1/org/git/merge-requests/{mr_id}/approve",
            post(git_proxy::approve_git_merge_request),
        )
        .route("/v1/org/git/gitea/deploy", post(git_proxy::deploy_org_gitea))
        .route(
            "/v1/org/mcp-gateway/connections",
            get(mcp_gateway::list_mcp_connections).post(mcp_gateway::upsert_mcp_connection),
        )
        .route(
            "/v1/org/mcp-gateway/connections/{conn_id}",
            delete(mcp_gateway::delete_mcp_connection),
        )
        .route(
            "/v1/org/mcp-gateway/grants",
            get(mcp_gateway::list_mcp_grants).post(mcp_gateway::upsert_mcp_grant),
        )
        .route(
            "/v1/org/mcp-gateway/grants/{grant_id}",
            delete(mcp_gateway::revoke_mcp_grant),
        )
        .route(
            "/v1/org/mcp-gateway/{conn_id}/rpc",
            post(mcp_gateway::proxy_mcp_rpc),
        )
        .route("/v1/org/audit-logs", get(list_org_audit_logs))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn serve_org_admin_console() -> impl IntoResponse {
    ([
        ("content-security-policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
    ], Html(include_str!("../../org-console/index.html")))
}

async fn restore_org_backup(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<Value>,
) -> ApiResp {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::BackupRestore, false) {
        return r;
    }
    let Some(suffix) = id.strip_prefix("obak_").filter(|s| s.len() == 12 && s.bytes().all(|b| b.is_ascii_hexdigit())) else {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_BACKUP", "无效备份编号");
    };
    let Ok(raw) = conn.query_row("SELECT snapshot_json FROM org_backups WHERE backup_id=?1",
        params![id], |row| row.get::<_, String>(0)) else {
        return err_json(StatusCode::NOT_FOUND, "BACKUP_NOT_FOUND", "未找到备份");
    };
    let Ok(snapshot) = serde_json::from_str::<Value>(&raw) else {
        return err_json(StatusCode::CONFLICT, "INVALID_BACKUP", "无法核对备份记录");
    };
    let Some(hash) = snapshot["sha256"].as_str().filter(|hash| body["sha256"].as_str() == Some(*hash)) else {
        return err_json(StatusCode::CONFLICT, "BACKUP_CHANGED", "请重新核对备份摘要");
    };
    let destination = format!("restore-{suffix}");
    let dest_path = state.data_dir.join(&destination);
    let root = state.data_dir.join("snapshots");
    let batch = root.join(&id);
    if ![&root, &batch].iter().all(|dir| std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()))
        || OrgServerState::restore_snapshot(&batch.join("org-server.sqlite"), &dest_path,
            hash, &state.org_instance_id, &caller.organization_id).is_err()
    {
        return err_json(StatusCode::CONFLICT, "RESTORE_FAILED", "备份校验失败或隔离恢复目录已存在，未切换运行实例");
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "backup.restore_isolated",
        &id,
        "allow",
        &destination,
    ) {
        let _ = std::fs::remove_dir_all(&dest_path);
        return r;
    }
    ok_json(json!({
        "ok": true,
        "directory": destination,
        "switched": false,
        "backup_kind": "database_snapshot",
        "includes_template_artifacts": false,
        "includes_vault_unseal_material": false,
        "disaster_recovery_complete": false,
    }))
}

pub(crate) struct AuthedOrgCaller {
    pub(crate) member: FadeOrgMemberGrant,
    pub(crate) device_id: Option<String>,
    pub(crate) token_sha256: String,
    pub(crate) organization_id: String,
    pub(crate) license_state: FadeLicenseState,
}

pub(crate) fn authenticate_caller(
    state: &OrgServerState,
    conn: &Connection,
    headers: &HeaderMap,
) -> Result<AuthedOrgCaller, ApiResp> {
    if headers.contains_key("x-cloud-buyer-token") {
        state.write_audit(
            conn,
            "anonymous_cloud_buyer",
            "auth.reject_cloud_token",
            &state.org_instance_id,
            "deny",
            "Q03: rejected official website buyer token attempting org-server access",
        );
        return Err(err_json(
            StatusCode::UNAUTHORIZED,
            "Q03_CLOUD_ACCOUNT_NOT_ACCEPTED",
            "组织后台与官网账号完全独立，官网购买者或官网会话不能代登录组织后台",
        ));
    }

    let raw_auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim();
    let Some(tok) = raw_auth.strip_prefix("Bearer ").map(str::trim) else {
        return Err(err_json(
            StatusCode::UNAUTHORIZED,
            "ORG_AUTH_REQUIRED",
            "需要组织后台独立成员会话 Bearer Token",
        ));
    };
    // Reject cloud-api token prefix (`wpm_` / `cloud_tok_`) explicitly (`Q03`)
    if tok.starts_with("wpm_") || tok.starts_with("cloud_tok_") {
        state.write_audit(
            conn,
            "cloud_token_attempt",
            "auth.reject_cloud_bearer",
            &state.org_instance_id,
            "deny",
            "Q03: rejected official website bearer token on org-server",
        );
        return Err(err_json(
            StatusCode::UNAUTHORIZED,
            "Q03_CLOUD_TOKEN_REJECTED",
            "官网 Token 不可在组织后台使用，请使用组织成员独立账号登录",
        ));
    }

    let tok_hash = sha256_hex(tok.as_bytes());
    let sess: Option<(String, Option<String>, String)> = conn
        .query_row(
            "SELECT member_id, device_id, expires_at FROM org_sessions WHERE token_sha256 = ?1",
            params![tok_hash],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR", e.to_string()))?;

    let Some((member_id, device_id, expires_at)) = sess else {
        return Err(err_json(
            StatusCode::UNAUTHORIZED,
            "ORG_SESSION_INVALID",
            "组织会话不存在或已被撤权失效",
        ));
    };

    let now = state.now_rfc3339();
    if !matches!((
        chrono::DateTime::parse_from_rfc3339(&expires_at),
        chrono::DateTime::parse_from_rfc3339(&now),
    ), (Ok(exp), Ok(cur)) if cur < exp)
    {
        return Err(err_json(
            StatusCode::UNAUTHORIZED,
            "ORG_SESSION_EXPIRED",
            "组织会话已过期，请重新登录",
        ));
    }

    let mem_row: Option<(String, String)> = conn
        .query_row(
            "SELECT status, grant_json FROM org_members WHERE member_id = ?1",
            params![member_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR", e.to_string()))?;

    let Some((status, grant_raw)) = mem_row else {
        return Err(err_json(
            StatusCode::UNAUTHORIZED,
            "ORG_MEMBER_NOT_FOUND",
            "组织成员不存在",
        ));
    };
    if status != "active" {
        return Err(err_json(
            StatusCode::UNAUTHORIZED,
            "ORG_MEMBER_REVOKED_OR_DISABLED",
            format!("组织成员状态为 `{status}`，已禁止访问"),
        ));
    }
    let member: FadeOrgMemberGrant = serde_json::from_str(&grant_raw)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, "PARSE_ERROR", e.to_string()))?;

    let org_id: Option<String> = conn
        .query_row(
            "SELECT organization_id FROM org_singleton WHERE singleton_id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap_or(None);
    let (license_state, _) = state.current_license_state(conn);

    if org_id.as_ref() != Some(&member.organization_id) || member.org_instance_id != state.org_instance_id
        || member.member_id != member_id || member.status != "active"
    {
        return Err(err_json(StatusCode::UNAUTHORIZED, "ORG_SCOPE_INVALID", "无法确认成员所属组织"));
    }
    if let Some(did) = &device_id
        && !device_permitted(conn, did, &member)
    {
        return Err(err_json(StatusCode::UNAUTHORIZED, "ORG_DEVICE_REVOKED", "当前设备未获授权"));
    }
    Ok(AuthedOrgCaller {
        organization_id: member.organization_id.clone(),
        member,
        device_id,
        token_sha256: tok_hash,
        license_state,
    })
}

pub(crate) fn enforce_org_action(
    state: &OrgServerState,
    conn: &Connection,
    caller: &AuthedOrgCaller,
    action: FadeAction,
    is_emergency_recovery: bool,
) -> Result<(), ApiResp> {
    if caller.license_state == FadeLicenseState::ExpiredRestricted
        && !action.allowed_during_license_expiry(is_emergency_recovery)
    {
        state.write_audit(
            conn,
            &caller.member.member_id,
            &format!("license_expired_block.{action:?}"),
            &caller.organization_id,
            "deny",
            "B04: blocked mutation while instance license is expired (existing business remains online)",
        );
        return Err(err_json(
            StatusCode::FORBIDDEN,
            "LICENSE_EXPIRED_MUTATION_RESTRICTED",
            format!("B04: 组织实例授权已到期（现有业务继续运行），当前变更操作 `{action:?}` 受限，请先续费"),
        ));
    }
    if !caller.member.has_action(action) {
        state.write_audit(
            conn,
            &caller.member.member_id,
            &format!("rbac_deny.{action:?}"),
            &caller.organization_id,
            "deny",
            format!("Role `{}` lacks `{action:?}`", caller.member.role.as_str()),
        );
        return Err(err_json(
            StatusCode::FORBIDDEN,
            "ORG_PERMISSION_DENIED",
            format!("当前成员角色 `{}` 无权执行 `{action:?}`", caller.member.role.as_str()),
        ));
    }
    Ok(())
}

/// O01: Official node-only licenses NEVER enforce a portal seat billing quota!
/// Honors ONLY an optional local `internal_member_soft_cap` configured by the org Owner.
pub(crate) fn enforce_internal_member_soft_cap(conn: &Connection) -> Result<(), ApiResp> {
    let soft_cap: Option<i64> = conn
        .query_row(
            "SELECT internal_member_soft_cap FROM org_singleton WHERE singleton_id = 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
        .flatten();
    if let Some(cap) = soft_cap {
        let active_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM org_members WHERE status = 'active'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if active_count >= cap {
            return Err(err_json(
                StatusCode::FORBIDDEN,
                "ORG_INTERNAL_MEMBER_CAP_REACHED",
                format!("已达到本组织管理员设置的内部成员软上限 ({active_count}/{cap})，组织所有者可在策略页调整或取消上限"),
            ));
        }
    }
    Ok(())
}

async fn get_org_info(State(state): State<OrgServerState>) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let Ok(row) = conn
        .query_row(
            "SELECT organization_id, organization_name, internal_member_soft_cap, max_template_bytes, storage_backend, COALESCE(member_backup_enabled, 1) != 0 FROM org_singleton WHERE singleton_id = 1",
            [],
            |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, bool>(5)?,
                ))
            },
        )
    else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法读取组织信息");
    };
    let Ok((offline_allowed, ttl, version)) = offline_policy(&conn) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "POLICY_INVALID", "无法核对离线策略");
    };
    let (lic_state, lic_opt) = state.current_license_state(&conn);
    let lic_active = matches!(
        lic_state,
        FadeLicenseState::Active | FadeLicenseState::CloudUnreachableGrace
    );
    let dept_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM org_departments", [], |r| r.get(0))
        .unwrap_or(0);
    let member_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM org_members WHERE status = 'active'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let legacy_seat_limit = lic_opt.as_ref().and_then(|l| l.payload.seat_limit.map(i64::from));
    let pk_b64 = state.public_key_b64();
    ok_json(json!({
        "ok": true,
        "service": "wpmmcc-org-server",
        "single_org_instance": true,
        "org_instance_id": state.org_instance_id,
        "initialized": row.0.is_some(),
        "organization_id": row.0,
        "organization_name": row.1,
        "public_key_b64": pk_b64,
        "org_public_key_b64": pk_b64,
        "license_model": "node_only",
        "license_active": lic_active,
        "license_installed": lic_opt.is_some(),
        "license_state": lic_state,
        "license_id": lic_opt.as_ref().map(|l| l.payload.license_id.clone()),
        "license_expires_at": lic_opt.as_ref().map(|l| l.payload.expires_at.clone()),
        "seat_limit": Value::Null,
        "legacy_license_seat_limit": legacy_seat_limit,
        "internal_member_soft_cap": row.2,
        "active_members_count": member_count,
        "max_template_bytes": row.3,
        "storage_backend": row.4,
        "member_backup_enabled": row.5,
        "offline_allowed": offline_allowed && lic_state != FadeLicenseState::ExpiredRestricted,
        "offline_lease_ttl_hours": ttl,
        "policy_version": version,
        "departments_count": dept_count,
        "console_url_path": "/console",
    }))
}

#[derive(Debug, Deserialize)]
pub struct BootstrapOrgReq {
    pub organization_name: String,
    #[serde(default)]
    pub organization_id: Option<String>,
    pub first_admin_login: String,
    pub first_admin_password: String,
    pub first_admin_display_name: String,
    #[serde(default)]
    pub initial_department_name: Option<String>,
    #[serde(default)]
    pub signed_license: Option<SignedOrgInstanceLicense>,
}

async fn bootstrap_organization(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<BootstrapOrgReq>,
) -> impl IntoResponse {
    if headers.contains_key("x-cloud-buyer-token") {
        return err_json(
            StatusCode::FORBIDDEN,
            "B01_BUYER_CANNOT_AUTO_BOOTSTRAP",
            "官网购买者会话不能直接替代独立组织管理员初始化",
        );
    }
    let mut db = state.conn.lock().expect("db");
    let failed = || err_json(StatusCode::INTERNAL_SERVER_ERROR, "BOOTSTRAP_STORAGE", "无法保存组织初始化记录");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return failed();
    };
    let Ok((existing_org, installed_raw)) = conn.query_row(
        "SELECT organization_id, license_json FROM org_singleton WHERE singleton_id = 1",
        [], |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?)),
    ) else {
        return failed();
    };
    if existing_org.is_some() {
        return err_json(
            StatusCode::CONFLICT,
            "Q02_ONE_INSTANCE_ONE_ORG",
            "一个组织后台实例仅对应一个组织，已完成初始化",
        );
    }
    if req.organization_name.trim().is_empty()
        || req.first_admin_login.trim().is_empty()
        || req.first_admin_password.len() < 8
    {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_BOOTSTRAP_PARAMS",
            "组织名称、首个独立管理员账号及至少 8 位密码不能为空",
        );
    }

    let org_id = req
        .organization_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("org_{}", &Uuid::new_v4().simple().to_string()[..10]));

    if !state.setup_allowed(&headers) {
        return err_json(StatusCode::FORBIDDEN, "SETUP_REQUIRED", "需要独立的组织初始化凭据");
    }
    let Ok(installed) = installed_raw.as_deref().map(serde_json::from_str::<SignedOrgInstanceLicense>).transpose() else {
        return failed();
    };
    let Some(lic) = req.signed_license.as_ref().or(installed.as_ref()) else {
        return err_json(StatusCode::FORBIDDEN, "LICENSE_REQUIRED", "需要有效的实例授权");
    };
    if !matches!(refund_sync::is_refunded(&conn, &lic.payload.license_id), Ok(false)) {
        return err_json(StatusCode::FORBIDDEN, "LICENSE_REQUIRED", "授权已退款或无法核对");
    }
    if let Some(old) = installed.as_ref().filter(|old| *old != lic) {
        let parse = chrono::DateTime::parse_from_rfc3339;
        if !matches!(refund_sync::is_refunded(&conn, &old.payload.license_id), Ok(true))
            || old.payload.order_id == lic.payload.order_id
            || !matches!((parse(&old.payload.issued_at), parse(&lic.payload.issued_at)), (Ok(a), Ok(b)) if b > a)
        {
            return err_json(StatusCode::CONFLICT, "LICENSE_CONFLICT", "初始化授权与已安装授权不一致");
        }
    }
    if let Err(e) = state.verify_license(lic, Some(&org_id)) {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_INSTANCE_LICENSE", e);
    }
    let lic_json = serde_json::to_string(lic).unwrap();

    let now = state.now_rfc3339();
    let dept_id = format!("dept_{}", &Uuid::new_v4().simple().to_string()[..8]);
    let dept_name = req
        .initial_department_name
        .unwrap_or_else(|| "总部研发与运维部".to_string());
    if !matches!(conn.execute(
        "INSERT INTO org_departments (department_id, organization_id, name, parent_department_id, created_at)
         VALUES (?1, ?2, ?3, NULL, ?4)",
        params![dept_id, org_id, dept_name, now],
    ), Ok(1)) {
        return failed();
    }

    let owner_member_id = format!("mem_{}", &Uuid::new_v4().simple().to_string()[..10]);
    let salt = generate_salt_b64();
    let pw_hash = hash_password(&req.first_admin_password, &salt);
    let owner_grant = FadeOrgMemberGrant {
        member_id: owner_member_id.clone(),
        org_instance_id: state.org_instance_id.clone(),
        organization_id: org_id.clone(),
        login_handle: req.first_admin_login.trim().to_string(),
        display_name: req.first_admin_display_name.trim().to_string(),
        department_id: Some(dept_id.clone()),
        role: FadeOrgRole::Owner,
        status: "active".into(),
        extra_actions: vec![
            FadeAction::HostManage,
            FadeAction::AppOperate,
            FadeAction::TemplateAuthorInternal,
        ],
        denied_actions: vec![],
        granted_project_ids: vec![],
        export_authorized_project_ids: vec![],
        granted_host_ids: vec!["local".into()],
        granted_app_ids: vec![],
        authorized_device_ids: vec![],
        policy_version: 1,
        updated_at: now.clone(),
    };
    if !matches!(conn.execute(
        "INSERT INTO org_members (member_id, login_handle, display_name, password_salt_b64, password_hash_b64, department_id, role, status, grant_json, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'owner', 'active', ?7, ?8, ?8)",
        params![
            owner_member_id,
            owner_grant.login_handle,
            owner_grant.display_name,
            salt,
            pw_hash,
            dept_id,
            serde_json::to_string(&owner_grant).unwrap(),
            now
        ],
    ), Ok(1)) {
        return failed();
    }
    if !matches!(conn.execute(
        "UPDATE org_singleton SET organization_id = ?1, organization_name = ?2, license_json = ?3, seat_limit = NULL, updated_at = ?4 WHERE singleton_id = 1 AND organization_id IS NULL",
        params![org_id, req.organization_name.trim(), lic_json, now],
    ), Ok(1)) {
        return failed();
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &owner_member_id,
        "org.bootstrap",
        &org_id,
        "allow",
        "Initialized single-org instance (node_only licensing)",
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return failed();
    }

    ok_json(json!({
        "ok": true,
        "org_instance_id": state.org_instance_id,
        "organization_id": org_id,
        "organization_name": req.organization_name.trim(),
        "workspace_id": FadeWorkspace::canonical_org_workspace_id(&state.org_instance_id, &org_id),
        "owner_member_id": owner_member_id,
        "initial_department_id": dept_id,
        "license_model": "node_only",
        "org_public_key_b64": state.public_key_b64(),
        "activation_signature_b64": state.activation_proof(lic),
    }))
}

#[derive(Debug, Deserialize)]
pub struct LicenseUpdateReq {
    pub signed_license: SignedOrgInstanceLicense,
}

async fn activate_instance_license(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<LicenseUpdateReq>,
) -> impl IntoResponse {
    if !state.setup_allowed(&headers) {
        return err_json(StatusCode::FORBIDDEN, "SETUP_REQUIRED", "需要独立的组织初始化凭据");
    }
    if let Err(e) = state.verify_license(&req.signed_license, None) {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_LICENSE_SIGNATURE", e);
    }
    let failed = || err_json(StatusCode::INTERNAL_SERVER_ERROR, "ACTIVATION_STORAGE", "无法保存授权和审计");
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return failed();
    };
    let now = state.now_rfc3339();
    let Ok(changed) = conn.execute(
        "UPDATE org_singleton SET license_json = ?1, seat_limit = NULL, updated_at = ?2 WHERE singleton_id = 1 AND organization_id IS NULL AND license_json IS NULL",
        params![serde_json::to_string(&req.signed_license).unwrap(), now],
    ) else {
        return failed();
    };
    if changed != 1 {
        return err_json(StatusCode::CONFLICT, "LICENSE_ALREADY_SET", "已安装授权，请通过组织管理员续费");
    }
    let (lic_state, _) = state.current_license_state(&conn);
    if lic_state == FadeLicenseState::ExpiredRestricted {
        return err_json(StatusCode::FORBIDDEN, "LICENSE_REQUIRED", "授权已失效或无法核对");
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        "license_activator",
        "license.activate",
        &req.signed_license.payload.license_id,
        "allow",
        &req.signed_license.payload.expires_at,
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return failed();
    }
    ok_json(json!({
        "ok": true,
        "license_id": req.signed_license.payload.license_id,
        "license_model": "node_only",
        "org_public_key_b64": state.public_key_b64(),
        "activation_signature_b64": state.activation_proof(&req.signed_license),
        "license_state": lic_state,
        "expires_at": req.signed_license.payload.expires_at,
    }))
}

/// `F02-02` & `access.md` §3: License renewal works even while expired, lifts `ExpiredRestricted`,
/// and strictly NEVER restores previously revoked members, devices, or old grants!
async fn renew_instance_license(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<LicenseUpdateReq>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let failed = || err_json(StatusCode::INTERNAL_SERVER_ERROR, "RENEW_STORAGE", "无法核对或保存授权");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return failed();
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::LicenseRenew, false) {
        return r;
    }
    if let Err(e) = state.verify_license(&req.signed_license, Some(&caller.member.organization_id)) {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_LICENSE_SIGNATURE", e);
    }
    let (_, old) = state.current_license_state(&conn);
    let Some(old) = old else {
        return err_json(StatusCode::CONFLICT, "LICENSE_REQUIRED", "无法核对原授权");
    };
    let next = &req.signed_license.payload;
    let Ok(refunded) = refund_sync::is_refunded(&conn, &old.payload.license_id) else {
        return failed();
    };
    match refund_sync::is_refunded(&conn, &next.license_id) {
        Ok(true) => return err_json(StatusCode::CONFLICT, "LICENSE_REFUNDED", "已退款授权不得重新启用"),
        Err(_) => return failed(),
        Ok(false) => {}
    }
    let parse = chrono::DateTime::parse_from_rfc3339;
    let issued_newer = matches!(
        (parse(&old.payload.issued_at), parse(&next.issued_at)),
        (Ok(a), Ok(b)) if b > a
    );
    let expires_extended = matches!(
        (parse(&old.payload.expires_at), parse(&next.expires_at)),
        (Ok(a), Ok(b)) if b > a
    );
    let expires_preserved_or_extended = matches!(
        (parse(&old.payload.expires_at), parse(&next.expires_at)),
        (Ok(a), Ok(b)) if b >= a
    );
    let is_legacy_resign = !refunded
        && next.license_id == old.payload.license_id
        && next.order_id == old.payload.order_id
        && (next.seat_limit != old.payload.seat_limit || next.schema_version != old.payload.schema_version)
        && issued_newer
        && expires_preserved_or_extended;
    let is_standard_renewal = old.payload.order_id != next.order_id
        && issued_newer
        && (refunded || expires_extended);
    if old != req.signed_license && !is_legacy_resign && !is_standard_renewal {
        return err_json(StatusCode::CONFLICT, "STALE_LICENSE", "续费必须提供更新且延长有效期的授权");
    }
    if old == req.signed_license {
        return ok_json(json!({
            "ok": true, "idempotent_duplicate": true, "license_model": "node_only", "license_state": caller.license_state,
            "expires_at": next.expires_at, "org_public_key_b64": state.public_key_b64(),
            "activation_signature_b64": state.activation_proof(&old),
        }));
    }
    let now = state.now_rfc3339();
    if !matches!(conn.execute(
        "UPDATE org_singleton SET license_json = ?1, seat_limit = NULL, policy_version = policy_version + 1, updated_at = ?2 WHERE singleton_id = 1",
        params![serde_json::to_string(&req.signed_license).unwrap(), now],
    ), Ok(1)) {
        return failed();
    }
    let Ok(revoked_members_still_revoked) = conn.query_row(
        "SELECT COUNT(*) FROM org_members WHERE status != 'active'", [], |r| r.get::<_, i64>(0),
    ) else {
        return failed();
    };
    let (lic_state, _) = state.current_license_state(&conn);
    if lic_state == FadeLicenseState::ExpiredRestricted {
        return failed();
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "license.renew",
        &next.license_id,
        "allow",
        &next.expires_at,
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return failed();
    }
    ok_json(json!({
        "ok": true,
        "license_model": "node_only",
        "license_state": lic_state,
        "expires_at": req.signed_license.payload.expires_at,
        "revoked_members_preserved": revoked_members_still_revoked,
        "org_public_key_b64": state.public_key_b64(),
        "activation_signature_b64": state.activation_proof(&req.signed_license),
    }))
}

#[derive(Debug, Deserialize)]
pub struct CloudReachabilityReq {
    pub cloud_unreachable: bool,
}

async fn set_cloud_reachability(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<CloudReachabilityReq>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法开启云端连通性事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !matches!(caller.member.role, FadeOrgRole::Owner | FadeOrgRole::Admin) {
        return err_json(StatusCode::FORBIDDEN, "ORG_ADMIN_REQUIRED", "仅组织所有者或管理员可变更云端连通性状态");
    }
    if conn
        .execute(
            "UPDATE org_singleton SET cloud_unreachable = ?1 WHERE singleton_id = 1",
            params![i64::from(req.cloud_unreachable)],
        )
        .is_err()
    {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法更新云端连通性状态");
    }
    let (lic_state, _) = state.current_license_state(&conn);
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "license.cloud_reachability",
        &state.org_instance_id,
        "allow",
        format!("cloud_unreachable={}", req.cloud_unreachable),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "提交云端连通性变更失败");
    }
    ok_json(json!({
        "ok": true,
        "cloud_unreachable": req.cloud_unreachable,
        "license_state": lic_state,
    }))
}

#[derive(Debug, Deserialize)]
pub struct SimulateClockReq {
    pub now_rfc3339: Option<String>,
}

async fn set_simulated_clock(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<SimulateClockReq>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法开启时钟演练事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !matches!(caller.member.role, FadeOrgRole::Owner | FadeOrgRole::Admin) {
        return err_json(StatusCode::FORBIDDEN, "ORG_ADMIN_REQUIRED", "仅组织所有者或管理员可执行授权时钟演练");
    }
    if !state.allow_test_clock {
        return err_json(StatusCode::FORBIDDEN, "TEST_CLOCK_DISABLED", "未开启测试时钟");
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "license.simulate_clock",
        &state.org_instance_id,
        "allow",
        format!("now_rfc3339={:?}", req.now_rfc3339),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "提交时钟演练审计失败");
    }
    *state.clock_override.lock().expect("clock") = req.now_rfc3339.clone();
    let (lic_state, _) = state.current_license_state(&db);
    ok_json(json!({
        "ok": true,
        "effective_now": state.now_rfc3339(),
        "license_state": lic_state,
    }))
}

#[derive(Debug, Deserialize)]
pub struct OrgLoginReq {
    pub login_handle: String,
    pub password: String,
    #[serde(default)]
    pub device_id: Option<String>,
}

async fn login_org_member(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<OrgLoginReq>,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    if headers.contains_key("x-cloud-buyer-token") {
        state.write_audit(
            &conn,
            &req.login_handle,
            "auth.login_cloud_buyer_blocked",
            &state.org_instance_id,
            "deny",
            "B01/Q03: website buyer cannot log in with cloud identity",
        );
        return err_json(
            StatusCode::UNAUTHORIZED,
            "Q03_CLOUD_IDENTITY_FORBIDDEN",
            "官网账号不能用于登录组织后台",
        );
    }

    let row: Option<(String, String, String, String, String)> = conn
        .query_row(
            "SELECT member_id, password_salt_b64, password_hash_b64, status, grant_json
             FROM org_members WHERE login_handle = ?1",
            params![req.login_handle.trim()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .unwrap();

    let Some((member_id, salt, expected_hash, status, grant_raw)) = row else {
        state.write_audit(
            &conn,
            req.login_handle.trim(),
            "auth.login_unknown_member",
            &state.org_instance_id,
            "deny",
            "Unknown independent org member handle (buyers without org member account cannot log in)",
        );
        return err_json(
            StatusCode::UNAUTHORIZED,
            "ORG_INVALID_CREDENTIALS",
            "组织成员账号或密码错误（官网购买者未创建组织成员前不可登录）",
        );
    };

    if status != "active" {
        return err_json(
            StatusCode::UNAUTHORIZED,
            "ORG_MEMBER_INACTIVE",
            format!("该组织成员处于 `{status}` 状态，禁止登录"),
        );
    }
    if hash_password(&req.password, &salt) != expected_hash {
        return err_json(
            StatusCode::UNAUTHORIZED,
            "ORG_INVALID_CREDENTIALS",
            "组织成员账号或密码错误",
        );
    }

    let Ok(grant) = serde_json::from_str::<FadeOrgMemberGrant>(&grant_raw) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GRANT_INVALID", "无法读取成员授权");
    };
    if grant.member_id != member_id || grant.status != "active" || grant.org_instance_id != state.org_instance_id
        || req.device_id.as_ref().is_some_and(|did| !device_permitted(&conn, did, &grant))
    {
        return err_json(StatusCode::FORBIDDEN, "ORG_DEVICE_REVOKED", "成员或当前设备未获授权");
    }

    let raw_tok = format!("fade_org_tok_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let tok_hash = sha256_hex(raw_tok.as_bytes());
    let now_dt = chrono::DateTime::parse_from_rfc3339(&state.now_rfc3339())
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let exp = (now_dt + Duration::hours(24)).to_rfc3339();
    conn.execute(
        "INSERT INTO org_sessions (token_sha256, member_id, device_id, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![tok_hash, member_id, req.device_id, now_dt.to_rfc3339(), exp],
    )
    .unwrap();

    let (lic_state, _) = state.current_license_state(&conn);
    let org_name: String = conn
        .query_row(
            "SELECT COALESCE(organization_name, 'Org') FROM org_singleton WHERE singleton_id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap_or_else(|_| "Org".into());

    ok_json(json!({
        "ok": true,
        "access_token": raw_tok,
        "expires_at": exp,
        "org_instance_id": state.org_instance_id,
        "organization_id": grant.organization_id,
        "organization_name": org_name,
        "workspace_id": FadeWorkspace::canonical_org_workspace_id(&state.org_instance_id, &grant.organization_id),
        "org_public_key_b64": state.public_key_b64(),
        "license_state": lic_state,
        "member": grant,
    }))
}

async fn logout_org_member(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !matches!(conn.execute(
        "DELETE FROM org_sessions WHERE token_sha256 = ?1",
        params![caller.token_sha256],
    ), Ok(1)) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "SESSION_STORAGE", "未能注销组织会话");
    }
    ok_json(json!({ "ok": true, "disconnected": true }))
}

pub const ALL_CONSOLE_FADE_ACTIONS: [FadeAction; 30] = [
    FadeAction::ProjectCreate,
    FadeAction::ProjectReadMeta,
    FadeAction::ProjectSourceRead,
    FadeAction::ProjectDevWrite,
    FadeAction::ProjectTestPreview,
    FadeAction::ProjectExport,
    FadeAction::LocalRuntimeExec,
    FadeAction::RemoteDeployStaging,
    FadeAction::RemoteDeployProd,
    FadeAction::HostManage,
    FadeAction::AppOperate,
    FadeAction::TemplateUsePublic,
    FadeAction::TemplateUseOrgPrivate,
    FadeAction::TemplateAuthorInternal,
    FadeAction::TemplateApproveInternal,
    FadeAction::AgentUse,
    FadeAction::AgentExtensionInstall,
    FadeAction::BackupCreate,
    FadeAction::BackupRestore,
    FadeAction::MemberAndDeviceManage,
    FadeAction::PolicyConfigure,
    FadeAction::LicenseRenew,
    FadeAction::RevokeMemberOrDevice,
    FadeAction::AuditRead,
    FadeAction::BastionUse,
    FadeAction::McpGatewayUse,
    FadeAction::WorkflowManage,
    FadeAction::WorkflowRun,
    FadeAction::TunnelManage,
    FadeAction::GitManage,
];

async fn get_current_member(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Ok((offline_allowed, ttl, pol_ver)) = offline_policy(&conn) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "POLICY_INVALID", "无法核对离线策略");
    };
    let console_actions: Vec<_> = ALL_CONSOLE_FADE_ACTIONS
        .into_iter()
        .filter(|action| caller.member.has_action(*action))
        .collect();
    let (_, lic_opt) = state.current_license_state(&conn);
    type OrgSingletonPolicyRow = (
        Option<String>,
        i64,
        Option<i64>,
        i64,
        String,
        Option<String>,
        Option<String>,
        bool,
    );
    let (
        org_name,
        cloud_unreach,
        internal_soft_cap,
        max_template_bytes,
        storage_backend,
        s3_bucket,
        s3_prefix,
        member_backup_enabled,
    ): OrgSingletonPolicyRow = conn
        .query_row(
            "SELECT organization_name, cloud_unreachable, internal_member_soft_cap, max_template_bytes, storage_backend, s3_bucket, s3_prefix, COALESCE(member_backup_enabled, 1) != 0 FROM org_singleton WHERE singleton_id = 1",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .unwrap_or((
            None,
            0,
            None,
            2_147_483_648,
            "org_server".to_string(),
            None,
            None,
            true,
        ));
    let active_members_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM org_members WHERE status = 'active'", [], |r| r.get(0))
        .unwrap_or(0);
    let pk_b64 = state.public_key_b64();
    ok_json(json!({
        "ok": true,
        "console_actions": console_actions,
        "org_instance_id": state.org_instance_id,
        "organization_id": caller.organization_id,
        "organization_name": org_name,
        "public_key_b64": pk_b64,
        "org_public_key_b64": pk_b64,
        "license_model": "node_only",
        "license_active": caller.license_state != FadeLicenseState::ExpiredRestricted,
        "license_state": caller.license_state,
        "license_id": lic_opt.as_ref().map(|l| l.payload.license_id.clone()),
        "license_expires_at": lic_opt.as_ref().map(|l| l.payload.expires_at.clone()),
        "seat_limit": Value::Null,
        "legacy_license_seat_limit": lic_opt.as_ref().and_then(|l| l.payload.seat_limit.map(i64::from)),
        "internal_member_soft_cap": internal_soft_cap,
        "active_members_count": active_members_count,
        "max_template_bytes": max_template_bytes,
        "storage_backend": storage_backend,
        "s3_bucket": s3_bucket,
        "s3_prefix": s3_prefix,
        "member_backup_enabled": member_backup_enabled,
        "cloud_unreachable": cloud_unreach != 0,
        "offline_allowed": offline_allowed && caller.license_state != FadeLicenseState::ExpiredRestricted,
        "offline_lease_ttl_hours": ttl,
        "policy_version": pol_ver,
        "device_id": caller.device_id,
        "member": caller.member,
    }))
}

#[derive(Debug, Deserialize)]
pub struct CreateDeptReq {
    pub name: String,
    #[serde(default)]
    pub parent_department_id: Option<String>,
}

async fn list_departments(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !caller.member.has_action(FadeAction::MemberAndDeviceManage) {
        return err_json(StatusCode::FORBIDDEN, "ORG_PERMISSION_DENIED", "需要成员与设备管理权限");
    }
    let mut stmt = conn
        .prepare("SELECT department_id, organization_id, name, parent_department_id, created_at FROM org_departments ORDER BY created_at ASC")
        .unwrap();
    let items: Vec<FadeDepartment> = stmt
        .query_map([], |r| {
            Ok(FadeDepartment {
                department_id: r.get(0)?,
                organization_id: r.get(1)?,
                name: r.get(2)?,
                parent_department_id: r.get(3)?,
                created_at: r.get(4)?,
            })
        })
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    ok_json(json!({ "ok": true, "departments": items }))
}

async fn create_department(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<CreateDeptReq>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法开启创建部门事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(
        &state,
        &conn,
        &caller,
        FadeAction::MemberAndDeviceManage,
        false,
    ) {
        return r;
    }
    let dept = FadeDepartment {
        department_id: format!("dept_{}", &Uuid::new_v4().simple().to_string()[..8]),
        organization_id: caller.organization_id.clone(),
        name: req.name.trim().to_string(),
        parent_department_id: req.parent_department_id,
        created_at: state.now_rfc3339(),
    };
    if conn
        .execute(
            "INSERT INTO org_departments (department_id, organization_id, name, parent_department_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                dept.department_id,
                dept.organization_id,
                dept.name,
                dept.parent_department_id,
                dept.created_at
            ],
        )
        .is_err()
    {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "创建部门失败");
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "dept.create",
        &dept.department_id,
        "allow",
        format!("Created department `{}`", dept.name),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "提交创建部门事务失败");
    }
    ok_json(json!({ "ok": true, "department": dept }))
}

#[derive(Debug, Deserialize)]
pub struct CreateInviteReq {
    pub login_handle: String,
    pub display_name: String,
    pub role: String,
    #[serde(default)]
    pub department_id: Option<String>,
}

async fn list_member_invitations(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !caller.member.has_action(FadeAction::MemberAndDeviceManage) {
        return err_json(StatusCode::FORBIDDEN, "ORG_PERMISSION_DENIED", "需要成员与设备管理权限");
    }
    let Ok(mut stmt) = conn.prepare(
        "SELECT invite_code, login_handle, display_name, department_id, role, status, created_by, created_at
         FROM org_invitations ORDER BY created_at DESC",
    ) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "INVITATION_STORAGE", "无法读取邀请记录");
    };
    let Ok(rows) = stmt.query_map([], |r| {
        let code: String = r.get(0)?;
        let prefix: String = code.chars().take(9).collect();
        let invite_id = format!("sha256:{}", sha256_hex(code.as_bytes()));
        Ok(json!({
            "invite_id": invite_id,
            "invite_code_preview": format!("{prefix}…"),
            "login_handle": r.get::<_, String>(1)?,
            "display_name": r.get::<_, String>(2)?,
            "department_id": r.get::<_, Option<String>>(3)?,
            "role": r.get::<_, String>(4)?,
            "status": r.get::<_, String>(5)?,
            "created_by": r.get::<_, String>(6)?,
            "created_at": r.get::<_, String>(7)?,
        }))
    }) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "INVITATION_STORAGE", "无法查询邀请记录");
    };
    let invitations: Vec<Value> = rows.filter_map(Result::ok).collect();
    ok_json(json!({ "ok": true, "invitations": invitations }))
}

async fn revoke_member_invitation(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(invite_ref): AxumPath<String>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "INVITATION_STORAGE", "无法开启撤销邀请事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if caller.member.has_action(FadeAction::RevokeMemberOrDevice) {
        if let Err(r) = enforce_org_action(
            &state,
            &conn,
            &caller,
            FadeAction::RevokeMemberOrDevice,
            false,
        ) {
            return r;
        }
    } else if let Err(r) = enforce_org_action(
        &state,
        &conn,
        &caller,
        FadeAction::MemberAndDeviceManage,
        false,
    ) {
        return r;
    }

    let clean_ref = invite_ref.trim();
    if clean_ref.is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_INVITATION", "邀请标识不能为空");
    }

    let matched: Option<(String, String, String)> = if let Some(expected_sha) =
        clean_ref.strip_prefix("sha256:")
    {
        let mut stmt = match conn.prepare(
            "SELECT invite_code, login_handle, status FROM org_invitations",
        ) {
            Ok(s) => s,
            Err(e) => {
                return err_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INVITATION_STORAGE",
                    e.to_string(),
                );
            }
        };
        let rows = match stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        }) {
            Ok(r) => r,
            Err(e) => {
                return err_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INVITATION_STORAGE",
                    e.to_string(),
                );
            }
        };
        rows.filter_map(Result::ok)
            .find(|(code, _, _)| sha256_hex(code.as_bytes()).eq_ignore_ascii_case(expected_sha))
    } else {
        conn.query_row(
            "SELECT invite_code, login_handle, status FROM org_invitations WHERE invite_code = ?1",
            params![clean_ref],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .unwrap_or(None)
    };

    let Some((actual_code, login_handle, cur_status)) = matched else {
        return err_json(StatusCode::NOT_FOUND, "INVITE_NOT_FOUND", "组织邀请不存在");
    };
    if cur_status != "pending" {
        return err_json(
            StatusCode::CONFLICT,
            "INVITE_NOT_PENDING",
            format!("该邀请当前状态为 `{cur_status}`，无需或不可撤销"),
        );
    }

    if !matches!(
        conn.execute(
            "UPDATE org_invitations SET status = 'revoked' WHERE invite_code = ?1 AND status = 'pending'",
            params![actual_code],
        ),
        Ok(1)
    ) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "INVITATION_STORAGE", "撤销邀请失败");
    }

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "member.invite_revoke",
        &login_handle,
        "allow",
        "Revoked pending member invitation",
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "INVITATION_STORAGE", "提交撤销邀请事务失败");
    }

    ok_json(json!({
        "ok": true,
        "revoked": true,
        "status": "revoked",
        "login_handle": login_handle,
    }))
}

async fn create_member_invitation(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<CreateInviteReq>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "INVITATION_STORAGE", "无法开启邀请事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(
        &state,
        &conn,
        &caller,
        FadeAction::MemberAndDeviceManage,
        false,
    ) {
        return r;
    }
    let Some(role) = FadeOrgRole::from_role_str(&req.role) else {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_ROLE", "不支持的组织角色");
    };
    if role == FadeOrgRole::Owner || (role == FadeOrgRole::Admin && caller.member.role != FadeOrgRole::Owner) {
        return err_json(StatusCode::FORBIDDEN, "ROLE_DENIED", "不可通过邀请授予该角色");
    }
    if req.login_handle.trim().is_empty() || req.display_name.trim().is_empty()
        || req.department_id.as_ref().is_some_and(|id| !matches!(conn.query_row(
            "SELECT 1 FROM org_departments WHERE department_id=?1 AND organization_id=?2",
            params![id, caller.organization_id], |_| Ok(())), Ok(())))
    {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_INVITATION", "成员或部门信息无效");
    }
    let code = format!("oinv_{}", Uuid::new_v4().simple());
    let now = state.now_rfc3339();
    if !matches!(conn.execute(
        "INSERT INTO org_invitations (invite_code, login_handle, display_name, department_id, role, status, created_by, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7)",
        params![
            code,
            req.login_handle.trim(),
            req.display_name.trim(),
            req.department_id,
            role.as_str(),
            caller.member.member_id,
            now
        ],
    ), Ok(1)) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "INVITATION_STORAGE", "无法保存邀请");
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "member.invite_create",
        req.login_handle.trim(),
        "allow",
        format!("role={}", role.as_str()),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "INVITATION_STORAGE", "提交邀请事务失败");
    }
    ok_json(json!({ "ok": true, "invite_code": code, "role": role.as_str() }))
}

#[derive(Debug, Deserialize)]
pub struct AcceptInviteReq {
    pub invite_code: String,
    pub password: String,
}

async fn accept_member_invitation(
    State(state): State<OrgServerState>,
    Json(req): Json<AcceptInviteReq>,
) -> impl IntoResponse {
    if req.password.len() < 8 {
        return err_json(StatusCode::BAD_REQUEST, "WEAK_PASSWORD", "密码长度至少 8 位");
    }
    let failed = || err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法保存组织变更及审计");
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return failed();
    };
    let (lic_state, _) = state.current_license_state(&conn);
    if lic_state == FadeLicenseState::ExpiredRestricted {
        return err_json(
            StatusCode::FORBIDDEN,
            "LICENSE_EXPIRED_MUTATION_RESTRICTED",
            "组织实例授权已到期，禁止新增成员加入",
        );
    }
    let inv: Option<(String, String, Option<String>, String, String)> = conn
        .query_row(
            "SELECT login_handle, display_name, department_id, role, status FROM org_invitations WHERE invite_code = ?1",
            params![req.invite_code.trim()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .unwrap();
    let Some((handle, disp, dept_id, role_s, status)) = inv else {
        return err_json(StatusCode::NOT_FOUND, "INVITE_NOT_FOUND", "组织邀请码不存在");
    };
    if status != "pending" {
        return err_json(StatusCode::CONFLICT, "INVITE_ALREADY_USED", "该组织邀请码已被使用或撤销");
    }
    let org_id: String = conn
        .query_row(
            "SELECT organization_id FROM org_singleton WHERE singleton_id = 1",
            [],
            |r| r.get::<_, Option<String>>(0),
        )
        .unwrap_or(None)
        .unwrap_or_else(|| "org_uninit".into());

    let member_id = format!("mem_{}", &Uuid::new_v4().simple().to_string()[..10]);
    let Some(role) = FadeOrgRole::from_role_str(&role_s) else { return failed() };
    let issuer = conn.query_row(
        "SELECT m.grant_json FROM org_invitations i JOIN org_members m ON m.member_id=i.created_by
         WHERE i.invite_code=?1 AND m.status='active'", params![req.invite_code.trim()],
        |r| r.get::<_, String>(0),
    ).ok().and_then(|raw| serde_json::from_str::<FadeOrgMemberGrant>(&raw).ok());
    if role == FadeOrgRole::Owner || !issuer.is_some_and(|member|
        member.organization_id == org_id && member.org_instance_id == state.org_instance_id
        && member.has_action(FadeAction::MemberAndDeviceManage)
        && (role != FadeOrgRole::Admin || member.role == FadeOrgRole::Owner))
    {
        return err_json(StatusCode::FORBIDDEN, "INVITATION_DENIED", "邀请人不再具有该授权");
    }
    if let Err(r) = enforce_internal_member_soft_cap(&conn) {
        return r;
    }
    let now = state.now_rfc3339();
    let grant = FadeOrgMemberGrant {
        member_id: member_id.clone(),
        org_instance_id: state.org_instance_id.clone(),
        organization_id: org_id.clone(),
        login_handle: handle.clone(),
        display_name: disp.clone(),
        department_id: dept_id.clone(),
        role,
        status: "active".into(),
        extra_actions: vec![],
        denied_actions: vec![],
        granted_project_ids: vec![],
        export_authorized_project_ids: vec![],
        granted_host_ids: vec![],
        granted_app_ids: vec![],
        authorized_device_ids: vec![],
        policy_version: 1,
        updated_at: now.clone(),
    };
    let salt = generate_salt_b64();
    let pw_hash = hash_password(&req.password, &salt);
    if let Err(e) = conn.execute(
        "INSERT INTO org_members (member_id, login_handle, display_name, password_salt_b64, password_hash_b64, department_id, role, status, grant_json, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active', ?8, ?9, ?9)",
        params![
            member_id,
            handle,
            disp,
            salt,
            pw_hash,
            dept_id,
            role.as_str(),
            serde_json::to_string(&grant).unwrap(),
            now
        ],
    ) {
        return err_json(StatusCode::CONFLICT, "MEMBER_ALREADY_EXISTS", e.to_string());
    }
    if !matches!(conn.execute(
        "UPDATE org_invitations SET status='accepted' WHERE invite_code=?1 AND status='pending'",
        params![req.invite_code.trim()],
    ), Ok(1)) {
        return failed();
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &member_id,
        "member.accept_invite",
        &member_id,
        "allow",
        role.as_str(),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return failed();
    }
    ok_json(json!({ "ok": true, "member": grant }))
}

#[derive(Debug, Deserialize)]
pub struct DirectCreateMemberReq {
    pub login_handle: String,
    pub display_name: String,
    pub password: String,
    pub role: String,
    #[serde(default)]
    pub department_id: Option<String>,
}

async fn list_members(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !caller.member.has_action(FadeAction::MemberAndDeviceManage) {
        return err_json(StatusCode::FORBIDDEN, "ORG_PERMISSION_DENIED", "需要成员与设备管理权限");
    }
    let mut stmt = conn
        .prepare("SELECT grant_json FROM org_members ORDER BY created_at ASC")
        .unwrap();
    let members: Vec<FadeOrgMemberGrant> = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|s| serde_json::from_str(&s).ok())
        .collect();
    ok_json(json!({ "ok": true, "members": members }))
}

async fn get_member_detail(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(target_member_id): AxumPath<String>,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !caller.member.has_action(FadeAction::MemberAndDeviceManage)
        && !caller.member.has_action(FadeAction::PolicyConfigure)
    {
        return err_json(StatusCode::FORBIDDEN, "ORG_PERMISSION_DENIED", "需要成员管理或策略配置权限");
    }
    let raw: Option<String> = match conn
        .query_row(
            "SELECT grant_json FROM org_members WHERE member_id = ?1",
            params![target_member_id],
            |r| r.get(0),
        )
        .optional()
    {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", e.to_string()),
    };
    let Some(raw) = raw else {
        return err_json(StatusCode::NOT_FOUND, "MEMBER_NOT_FOUND", "目标成员不存在");
    };
    let Ok(member) = serde_json::from_str::<FadeOrgMemberGrant>(&raw) else {
        return err_json(StatusCode::CONFLICT, "INVALID_GRANT", "成员权限记录异常");
    };
    ok_json(json!({ "ok": true, "member": member }))
}

async fn create_member_direct(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<DirectCreateMemberReq>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法开启成员创建事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(
        &state,
        &conn,
        &caller,
        FadeAction::MemberAndDeviceManage,
        false,
    ) {
        return r;
    }
    let Some(role) = FadeOrgRole::from_role_str(&req.role) else {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_ROLE", "不支持的组织角色");
    };
    if role == FadeOrgRole::Owner || (role == FadeOrgRole::Admin && caller.member.role != FadeOrgRole::Owner) {
        return err_json(StatusCode::FORBIDDEN, "ROLE_DENIED", "不能创建该角色");
    }
    if req.password.len() < 8 {
        return err_json(StatusCode::BAD_REQUEST, "WEAK_PASSWORD", "密码长度至少 8 位");
    }
    if let Err(r) = enforce_internal_member_soft_cap(&conn) {
        return r;
    }
    let member_id = format!("mem_{}", &Uuid::new_v4().simple().to_string()[..10]);
    let now = state.now_rfc3339();
    let grant = FadeOrgMemberGrant {
        member_id: member_id.clone(),
        org_instance_id: state.org_instance_id.clone(),
        organization_id: caller.organization_id.clone(),
        login_handle: req.login_handle.trim().to_string(),
        display_name: req.display_name.trim().to_string(),
        department_id: req.department_id.clone(),
        role,
        status: "active".into(),
        extra_actions: vec![],
        denied_actions: vec![],
        granted_project_ids: vec![],
        export_authorized_project_ids: vec![],
        granted_host_ids: vec![],
        granted_app_ids: vec![],
        authorized_device_ids: vec![],
        policy_version: 1,
        updated_at: now.clone(),
    };
    let salt = generate_salt_b64();
    let pw_hash = hash_password(&req.password, &salt);
    if let Err(e) = conn.execute(
        "INSERT INTO org_members (member_id, login_handle, display_name, password_salt_b64, password_hash_b64, department_id, role, status, grant_json, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active', ?8, ?9, ?9)",
        params![
            member_id,
            grant.login_handle,
            grant.display_name,
            salt,
            pw_hash,
            req.department_id,
            role.as_str(),
            serde_json::to_string(&grant).unwrap(),
            now
        ],
    ) {
        return err_json(StatusCode::CONFLICT, "MEMBER_ALREADY_EXISTS", e.to_string());
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "member.create",
        &member_id,
        "allow",
        format!("Created org member `{}` with role `{}`", grant.login_handle, role.as_str()),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "提交成员创建失败");
    }
    ok_json(json!({ "ok": true, "member": grant }))
}

fn deserialize_optional_nullable_string<'de, D>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize)]
pub struct UpdateMemberGrantsReq {
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable_string")]
    pub department_id: Option<Option<String>>,
    #[serde(default)]
    pub extra_actions: Option<Vec<FadeAction>>,
    #[serde(default)]
    pub denied_actions: Option<Vec<FadeAction>>,
    #[serde(default)]
    pub granted_project_ids: Option<Vec<String>>,
    #[serde(default)]
    pub export_authorized_project_ids: Option<Vec<String>>,
    #[serde(default)]
    pub granted_host_ids: Option<Vec<String>>,
    #[serde(default)]
    pub granted_app_ids: Option<Vec<String>>,
    #[serde(default)]
    pub authorized_device_ids: Option<Vec<String>>,
    #[serde(default)]
    pub expected_policy_version: Option<u64>,
    #[serde(default)]
    pub reason: Option<String>,
}

async fn update_member_grants(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(target_member_id): AxumPath<String>,
    Json(req): Json<UpdateMemberGrantsReq>,
) -> impl IntoResponse {
    let failed = || err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法保存组织变更及审计");
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return failed();
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::PolicyConfigure, false) {
        return r;
    }
    let Some(raw): Option<String> = conn
        .query_row(
            "SELECT grant_json FROM org_members WHERE member_id = ?1",
            params![target_member_id],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
    else {
        return err_json(StatusCode::NOT_FOUND, "MEMBER_NOT_FOUND", "目标成员不存在");
    };
    let Ok(mut grant) = serde_json::from_str::<FadeOrgMemberGrant>(&raw) else {
        return err_json(StatusCode::CONFLICT, "INVALID_GRANT", "成员权限记录异常");
    };
    if grant.status == "revoked" || (caller.member.role != FadeOrgRole::Owner
        && (matches!(grant.role, FadeOrgRole::Owner | FadeOrgRole::Admin)
            || target_member_id == caller.member.member_id))
    {
        return err_json(StatusCode::FORBIDDEN, "ROLE_DENIED", "不可修改该成员的权限");
    }
    if let Some(expected_ver) = req.expected_policy_version
        && expected_ver != grant.policy_version
    {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "ok": false,
                "code": "POLICY_VERSION_CONFLICT",
                "error": format!("成员权限已被其他会话更新（预期策略版本 v{expected_ver}，当前为 v{}），请刷新后重试", grant.policy_version),
                "expected_policy_version": expected_ver,
                "actual_policy_version": grant.policy_version,
            })),
        );
    }
    if let Some(ref next_status) = req.status {
        let norm_status = next_status.trim().to_ascii_lowercase();
        if !matches!(norm_status.as_str(), "active" | "disabled") {
            return err_json(StatusCode::BAD_REQUEST, "INVALID_STATUS", "status 仅支持 active 或 disabled");
        }
        if norm_status == "active" && grant.status == "disabled" {
            if let Err(r) = enforce_internal_member_soft_cap(&conn) {
                return r;
            }
        } else if norm_status == "disabled" && grant.role == FadeOrgRole::Owner {
            return err_json(StatusCode::FORBIDDEN, "ROLE_DENIED", "不可停用组织所有者");
        }
        grant.status = norm_status;
    } else if grant.status != "active" {
        return err_json(StatusCode::FORBIDDEN, "ROLE_DENIED", "不可修改非活跃成员的权限");
    }
    if let Some(ref r_str) = req.role {
        let Some(parsed) = FadeOrgRole::from_role_str(r_str) else {
            return err_json(StatusCode::BAD_REQUEST, "INVALID_ROLE", "无效角色");
        };
        if parsed == FadeOrgRole::Owner || grant.role == FadeOrgRole::Owner
            || (parsed == FadeOrgRole::Admin && caller.member.role != FadeOrgRole::Owner)
        {
            return err_json(StatusCode::FORBIDDEN, "ROLE_DENIED", "不可执行该角色变更");
        }
        grant.role = parsed;
    }
    if let Some(dept_update) = req.department_id {
        let clean_dept = dept_update
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(ref did) = clean_dept {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM org_departments WHERE department_id = ?1 AND organization_id = ?2)",
                    params![did, caller.organization_id],
                    |r| r.get(0),
                )
                .unwrap_or(false);
            if !exists {
                return err_json(StatusCode::BAD_REQUEST, "INVALID_DEPARTMENT", "目标部门不存在");
            }
        }
        grant.department_id = clean_dept;
    }
    if let Some(v) = req.extra_actions {
        if caller.member.role != FadeOrgRole::Owner && v.iter().any(|a| !caller.member.has_action(*a)) {
            return err_json(StatusCode::FORBIDDEN, "ROLE_DENIED", "不能转授本人不具备的操作权限");
        }
        grant.extra_actions = v;
    }
    if let Some(v) = req.denied_actions {
        grant.denied_actions = v;
    }
    if let Some(v) = req.granted_project_ids {
        grant.granted_project_ids = v;
    }
    if let Some(v) = req.export_authorized_project_ids {
        grant.export_authorized_project_ids = v;
    }
    if let Some(v) = req.granted_host_ids {
        grant.granted_host_ids = v;
    }
    if let Some(v) = req.granted_app_ids {
        grant.granted_app_ids = v;
    }
    if let Some(v) = req.authorized_device_ids {
        grant.authorized_device_ids = v;
    }
    grant.policy_version += 1;
    grant.updated_at = state.now_rfc3339();
    let audit_detail = match req.reason.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(reason) => format!(
            "role={}, policy_version=v{}, reason={reason}",
            grant.role.as_str(),
            grant.policy_version
        ),
        None => format!("role={}, policy_version=v{}", grant.role.as_str(), grant.policy_version),
    };

    if !matches!(conn.execute(
        "UPDATE org_members SET role=?1,status=?2,department_id=?3,grant_json=?4,updated_at=?5 WHERE member_id=?6",
        params![
            grant.role.as_str(),
            grant.status,
            grant.department_id,
            serde_json::to_string(&grant).unwrap(),
            grant.updated_at,
            target_member_id
        ],
    ), Ok(1)) || !matches!(conn.execute(
        "UPDATE org_singleton SET policy_version=policy_version+1 WHERE singleton_id=1", [],
    ), Ok(1)) {
        return failed();
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "member.grants_update",
        &target_member_id,
        "allow",
        audit_detail,
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return failed();
    }
    ok_json(json!({ "ok": true, "member": grant }))
}

async fn set_org_member_enabled(
    state: OrgServerState,
    headers: HeaderMap,
    target_member_id: String,
    enable: bool,
) -> ApiResp {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法开启成员状态事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::MemberAndDeviceManage, false) {
        return r;
    }
    let Some(raw): Option<String> = conn
        .query_row(
            "SELECT grant_json FROM org_members WHERE member_id = ?1",
            params![target_member_id],
            |r| r.get(0),
        )
        .optional()
        .unwrap_or(None)
    else {
        return err_json(StatusCode::NOT_FOUND, "MEMBER_NOT_FOUND", "目标成员不存在");
    };
    let Ok(mut grant) = serde_json::from_str::<FadeOrgMemberGrant>(&raw) else {
        return err_json(StatusCode::CONFLICT, "INVALID_GRANT", "成员权限记录异常");
    };
    if grant.status == "revoked" {
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_MEMBER_REVOKED",
            "已撤权成员不可重新启用",
        );
    }
    if grant.role == FadeOrgRole::Owner
        || (caller.member.role != FadeOrgRole::Owner && grant.role == FadeOrgRole::Admin)
        || target_member_id == caller.member.member_id
    {
        return err_json(StatusCode::FORBIDDEN, "ROLE_DENIED", "不可修改该成员状态");
    }
    if enable && grant.status != "active"
        && let Err(r) = enforce_internal_member_soft_cap(&conn)
    {
        return r;
    }
    grant.status = if enable { "active".into() } else { "disabled".into() };
    grant.policy_version += 1;
    grant.updated_at = state.now_rfc3339();
    if conn
        .execute(
            "UPDATE org_members SET status = ?1, grant_json = ?2, updated_at = ?3 WHERE member_id = ?4",
            params![grant.status, serde_json::to_string(&grant).unwrap(), grant.updated_at, target_member_id],
        )
        .is_err()
    {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "更新成员状态失败");
    }
    if !enable {
        let _ = conn.execute("DELETE FROM org_sessions WHERE member_id = ?1", params![target_member_id]);
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        if enable { "member.enable" } else { "member.disable" },
        &target_member_id,
        "allow",
        format!("status={}", grant.status),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "提交成员状态事务失败");
    }
    ok_json(json!({ "ok": true, "member": grant }))
}

async fn enable_org_member(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(member_id): AxumPath<String>,
) -> impl IntoResponse {
    set_org_member_enabled(state, headers, member_id, true).await
}

async fn disable_org_member(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(member_id): AxumPath<String>,
) -> impl IntoResponse {
    set_org_member_enabled(state, headers, member_id, false).await
}

#[derive(Debug, Deserialize)]
pub struct ResetPasswordReq {
    pub new_password: String,
}

async fn reset_member_password(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(target_member_id): AxumPath<String>,
    Json(req): Json<ResetPasswordReq>,
) -> impl IntoResponse {
    if req.new_password.len() < 8 {
        return err_json(StatusCode::BAD_REQUEST, "WEAK_PASSWORD", "新密码至少 8 位");
    }
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法开启密码重置事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if caller.member.member_id != target_member_id
        && let Err(r) = enforce_org_action(
            &state,
            &conn,
            &caller,
            FadeAction::MemberAndDeviceManage,
            false,
        )
    {
        return r;
    }
    let target_row: Option<(String, String)> = match conn
        .query_row(
            "SELECT role, status FROM org_members WHERE member_id = ?1",
            params![target_member_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
    {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", e.to_string()),
    };
    let Some((target_role, target_status)) = target_row else {
        return err_json(StatusCode::NOT_FOUND, "MEMBER_NOT_FOUND", "目标成员不存在");
    };
    if target_status != "active"
        || (caller.member.member_id != target_member_id
            && caller.member.role != FadeOrgRole::Owner
            && matches!(target_role.as_str(), "owner" | "admin"))
    {
        return err_json(StatusCode::FORBIDDEN, "ROLE_DENIED", "不可重置该账号");
    }
    let salt = generate_salt_b64();
    let pw_hash = hash_password(&req.new_password, &salt);
    let now = state.now_rfc3339();
    let Ok(updated) = conn.execute(
        "UPDATE org_members SET password_salt_b64 = ?1, password_hash_b64 = ?2, updated_at = ?3 WHERE member_id = ?4",
        params![salt, pw_hash, now, target_member_id],
    ) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "密码更新失败");
    };
    if updated != 1 {
        return err_json(StatusCode::NOT_FOUND, "MEMBER_NOT_FOUND", "目标成员不存在");
    }
    if conn
        .execute(
            "DELETE FROM org_sessions WHERE member_id = ?1",
            params![target_member_id],
        )
        .is_err()
    {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "SESSION_STORAGE", "清理旧会话失败");
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "member.reset_password",
        &target_member_id,
        "allow",
        "Reset password inside org-server and invalidated old sessions (Q03)",
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "提交密码重置事务失败");
    }
    ok_json(json!({ "ok": true, "member_id": target_member_id }))
}

#[derive(Debug, Deserialize)]
pub struct RegisterDeviceReq {
    pub device_id: String,
    pub device_label: String,
    pub platform_os: String,
    #[serde(default)]
    pub local_exec_authorized: Option<bool>,
    #[serde(default)]
    pub offline_lease_allowed: Option<bool>,
}

fn offline_policy(conn: &Connection) -> rusqlite::Result<(bool, u32, u64)> {
    conn.query_row(
        "SELECT offline_allowed, offline_lease_ttl_hours, policy_version FROM org_singleton
         WHERE singleton_id=1 AND offline_allowed IN (0,1) AND policy_version>0",
        [],
        |row| {
            let allowed: bool = row.get(0)?;
            let ttl_hours: u32 = row.get(1)?;
            let policy_version_i64: i64 = row.get(2)?;
            let policy_version = u64::try_from(policy_version_i64).map_err(|_| {
                rusqlite::Error::FromSqlConversionFailure(
                    2,
                    rusqlite::types::Type::Integer,
                    Box::new(std::io::Error::other("policy_version out of range")),
                )
            })?;
            Ok((allowed, ttl_hours, policy_version))
        },
    )
}

fn device_permitted(conn: &Connection, id: &str, member: &FadeOrgMemberGrant) -> bool {
    (member.authorized_device_ids.is_empty() || member.authorized_device_ids.iter().any(|v| v == id))
        && checked_device(conn, id, &member.member_id).is_ok()
}

fn checked_device(conn: &Connection, id: &str, member: &str) -> Result<Option<FadeDeviceRecord>, ()> {
    if id.is_empty() || id.trim() != id {
        return Err(());
    }
    let row: Option<(String, String, String)> = conn.query_row(
        "SELECT d.member_id,d.record_json,s.organization_id FROM org_devices d
         LEFT JOIN org_singleton s ON s.singleton_id=1 WHERE d.device_id=?1",
        params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ).optional().map_err(|_| ())?;
    let Some((owner, raw, org)) = row else { return Ok(None) };
    let record: FadeDeviceRecord = serde_json::from_str(&raw).map_err(|_| ())?;
    if owner != member || record.member_id != member || record.device_id != id
        || record.status != "active" || record.organization_id != org
    {
        return Err(());
    }
    Ok(Some(record))
}

async fn register_device(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<RegisterDeviceReq>,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if caller.license_state == FadeLicenseState::ExpiredRestricted {
        return err_json(
            StatusCode::FORBIDDEN,
            "LICENSE_EXPIRED_MUTATION_RESTRICTED",
            "组织授权已到期，禁止注册新设备",
        );
    }
    if caller.device_id.as_deref() != Some(req.device_id.as_str()) {
        return err_json(StatusCode::FORBIDDEN, "DEVICE_SCOPE_INVALID", "必须使用当前设备会话");
    }
    match checked_device(&conn, &req.device_id, &caller.member.member_id) {
        Ok(Some(existing)) => return ok_json(json!({"ok": true, "device": existing})),
        Ok(None) => {}
        Err(()) => return err_json(StatusCode::FORBIDDEN, "DEVICE_SCOPE_INVALID", "无法确认设备授权"),
    }
    let Ok((org_offline, ttl, _)) = offline_policy(&conn) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "POLICY_INVALID", "无法核对离线策略");
    };
    let now = state.now_rfc3339();
    let rec = FadeDeviceRecord {
        device_id: req.device_id.trim().to_string(),
        organization_id: caller.organization_id.clone(),
        member_id: caller.member.member_id.clone(),
        device_label: req.device_label.trim().to_string(),
        platform_os: req.platform_os.trim().to_string(),
        status: "active".into(),
        local_exec_authorized: req.local_exec_authorized.unwrap_or(true),
        offline_lease_allowed: org_offline && req.offline_lease_allowed.unwrap_or(true),
        offline_lease_ttl_hours: ttl,
        last_seen_at: now.clone(),
    };
    if !matches!(conn.execute(
        "INSERT INTO org_devices (device_id, member_id, record_json, updated_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![rec.device_id, rec.member_id, serde_json::to_string(&rec).unwrap(), now],
    ), Ok(1)) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "DEVICE_STORAGE", "设备注册未保存");
    }
    ok_json(json!({ "ok": true, "device": rec }))
}

async fn list_devices(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !caller.member.has_action(FadeAction::MemberAndDeviceManage) {
        return err_json(StatusCode::FORBIDDEN, "ORG_PERMISSION_DENIED", "需要成员与设备管理权限");
    }
    let mut stmt = conn
        .prepare("SELECT record_json FROM org_devices ORDER BY updated_at DESC")
        .unwrap();
    let devices: Vec<FadeDeviceRecord> = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|s| serde_json::from_str(&s).ok())
        .collect();
    ok_json(json!({ "ok": true, "devices": devices }))
}

#[derive(Debug, Deserialize)]
pub struct UpdateDevicePolicyReq {
    #[serde(default)]
    pub local_exec_authorized: Option<bool>,
    #[serde(default)]
    pub offline_lease_allowed: Option<bool>,
    #[serde(default)]
    pub offline_lease_ttl_hours: Option<u32>,
}

async fn update_device_policy(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(device_id): AxumPath<String>,
    Json(req): Json<UpdateDevicePolicyReq>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法开启设备策略事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let req_action = if caller.member.has_action(FadeAction::PolicyConfigure) {
        FadeAction::PolicyConfigure
    } else {
        FadeAction::MemberAndDeviceManage
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, req_action, false) {
        return r;
    }
    if let Some(ttl) = req.offline_lease_ttl_hours
        && ttl > MAX_OFFLINE_LEASE_TTL_HOURS
    {
        return err_json(
            StatusCode::BAD_REQUEST,
            "OFFLINE_TTL_TOO_LONG",
            format!("短期离线许可上限为 {MAX_OFFLINE_LEASE_TTL_HOURS} 小时"),
        );
    }

    let raw: Option<String> = conn
        .query_row(
            "SELECT record_json FROM org_devices WHERE device_id = ?1",
            params![device_id.trim()],
            |r| r.get(0),
        )
        .optional()
        .unwrap_or(None);
    let Some(raw) = raw else {
        return err_json(StatusCode::NOT_FOUND, "DEVICE_NOT_FOUND", "设备不存在");
    };
    let Ok(mut rec) = serde_json::from_str::<FadeDeviceRecord>(&raw) else {
        return err_json(StatusCode::CONFLICT, "DEVICE_CORRUPT", "设备记录格式异常");
    };
    if rec.status != "active" {
        return err_json(
            StatusCode::CONFLICT,
            "DEVICE_INACTIVE",
            format!("设备状态为 `{}`，不可更新策略", rec.status),
        );
    }
    if let Some(v) = req.local_exec_authorized {
        rec.local_exec_authorized = v;
    }
    if let Some(v) = req.offline_lease_allowed {
        rec.offline_lease_allowed = v;
    }
    if let Some(ttl) = req.offline_lease_ttl_hours {
        rec.offline_lease_ttl_hours = ttl;
    }
    let now = state.now_rfc3339();
    if !matches!(
        conn.execute(
            "UPDATE org_devices SET record_json = ?1, updated_at = ?2 WHERE device_id = ?3",
            params![serde_json::to_string(&rec).unwrap(), now, rec.device_id],
        ),
        Ok(1)
    ) || !matches!(
        conn.execute(
            "UPDATE org_singleton SET policy_version = policy_version + 1, updated_at = ?1 WHERE singleton_id = 1",
            params![now],
        ),
        Ok(1)
    ) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "DEVICE_STORAGE", "保存设备策略失败");
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "device.policy_update",
        &rec.device_id,
        "allow",
        format!(
            "local_exec_authorized={}, offline_lease_allowed={}, ttl_hours={}",
            rec.local_exec_authorized, rec.offline_lease_allowed, rec.offline_lease_ttl_hours
        ),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "DEVICE_STORAGE", "提交设备策略事务失败");
    }
    ok_json(json!({ "ok": true, "device": rec }))
}

async fn get_org_policy(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Ok((offline_allowed, ttl, policy_version)) = offline_policy(&conn) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "POLICY_INVALID", "无法核对离线策略");
    };
    let (
        internal_member_soft_cap,
        max_template_bytes,
        storage_backend,
        s3_bucket,
        s3_prefix,
        member_backup_enabled,
    ): (Option<i64>, i64, String, Option<String>, Option<String>, bool) = conn
        .query_row(
            "SELECT internal_member_soft_cap, max_template_bytes, storage_backend, s3_bucket, s3_prefix, COALESCE(member_backup_enabled, 1) != 0 FROM org_singleton WHERE singleton_id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .unwrap_or((None, 2_147_483_648, "org_server".to_string(), None, None, true));

    ok_json(json!({
        "ok": true,
        "org_instance_id": state.org_instance_id,
        "organization_id": caller.organization_id,
        "member_backup_enabled": member_backup_enabled,
        "offline_allowed": offline_allowed && caller.license_state != FadeLicenseState::ExpiredRestricted,
        "offline_lease_ttl_hours": ttl,
        "internal_member_soft_cap": internal_member_soft_cap,
        "max_template_bytes": max_template_bytes,
        "storage_backend": storage_backend,
        "s3_bucket": s3_bucket,
        "s3_prefix": s3_prefix,
        "policy_version": policy_version,
    }))
}

#[derive(Debug, Deserialize, Default)]
pub struct UpdateOrgPolicyReq {
    #[serde(default)]
    pub member_backup_enabled: Option<bool>,
    #[serde(default)]
    pub offline_allowed: Option<bool>,
    #[serde(default, alias = "ttl_hours")]
    pub offline_lease_ttl_hours: Option<u32>,
}

async fn update_org_policy(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<UpdateOrgPolicyReq>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法开启组织策略事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::PolicyConfigure, false) {
        return r;
    }

    let Ok((cur_offline, cur_ttl, _)) = offline_policy(&conn) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "POLICY_INVALID", "无法读取当前离线策略");
    };
    let cur_member_backup: bool = conn
        .query_row(
            "SELECT COALESCE(member_backup_enabled, 1) != 0 FROM org_singleton WHERE singleton_id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap_or(true);

    let next_ttl = req.offline_lease_ttl_hours.unwrap_or(cur_ttl);
    if next_ttl > MAX_OFFLINE_LEASE_TTL_HOURS {
        return err_json(
            StatusCode::BAD_REQUEST,
            "OFFLINE_TTL_TOO_LONG",
            format!("短期离线许可上限为 {MAX_OFFLINE_LEASE_TTL_HOURS} 小时，禁止永久离线授权"),
        );
    }
    let next_offline = req.offline_allowed.unwrap_or(cur_offline) && next_ttl > 0;
    let next_member_backup = req.member_backup_enabled.unwrap_or(cur_member_backup);
    let now = state.now_rfc3339();

    if conn
        .execute(
            "UPDATE org_singleton
             SET member_backup_enabled = ?1,
                 offline_allowed = ?2,
                 offline_lease_ttl_hours = ?3,
                 policy_version = policy_version + 1,
                 updated_at = ?4
             WHERE singleton_id = 1",
            params![
                i64::from(next_member_backup),
                i64::from(next_offline),
                next_ttl,
                now
            ],
        )
        .is_err()
    {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "保存组织策略失败");
    }

    let Ok((_, _, next_pol_ver)) = offline_policy(&conn) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "POLICY_INVALID", "核对策略版本失败");
    };

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "policy.update",
        &caller.organization_id,
        "allow",
        format!(
            "member_backup_enabled={next_member_backup}, offline_allowed={next_offline}, ttl_hours={next_ttl}"
        ),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "提交组织策略事务失败");
    }

    ok_json(json!({
        "ok": true,
        "member_backup_enabled": next_member_backup,
        "offline_allowed": next_offline,
        "offline_lease_ttl_hours": next_ttl,
        "policy_version": next_pol_ver,
    }))
}

#[derive(Debug, Deserialize)]
pub struct ConfigureOfflinePolicyReq {
    pub offline_allowed: bool,
    #[serde(alias = "offline_lease_ttl_hours")]
    pub ttl_hours: u32,
}

async fn configure_offline_policy(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<ConfigureOfflinePolicyReq>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法开启离线策略事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::PolicyConfigure, false) {
        return r;
    }
    if req.ttl_hours > MAX_OFFLINE_LEASE_TTL_HOURS {
        return err_json(
            StatusCode::BAD_REQUEST,
            "OFFLINE_TTL_TOO_LONG",
            format!("短期离线许可上限为 {MAX_OFFLINE_LEASE_TTL_HOURS} 小时，禁止永久离线授权"),
        );
    }
    let eff_allowed = req.offline_allowed && req.ttl_hours > 0;
    let now = state.now_rfc3339();
    if conn
        .execute(
            "UPDATE org_singleton SET offline_allowed = ?1, offline_lease_ttl_hours = ?2, policy_version = policy_version + 1, updated_at = ?3 WHERE singleton_id = 1",
            params![i64::from(eff_allowed), req.ttl_hours, now],
        )
        .is_err()
    {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "更新离线策略失败");
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "policy.offline_update",
        &caller.organization_id,
        "allow",
        format!("offline_allowed={eff_allowed}, ttl_hours={}", req.ttl_hours),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "提交离线策略事务失败");
    }
    ok_json(json!({
        "ok": true,
        "offline_allowed": eff_allowed,
        "offline_lease_ttl_hours": req.ttl_hours,
    }))
}

#[derive(Debug, Deserialize)]
pub struct ConfigureMemberSoftCapReq {
    #[serde(default)]
    pub internal_member_soft_cap: Option<u32>,
}

/// O01: Optional local Owner-configured internal member soft cap (NOT an official portal seat quota).
async fn configure_member_soft_cap(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<ConfigureMemberSoftCapReq>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法开启内部人数上限策略事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if caller.member.role != FadeOrgRole::Owner {
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_OWNER_REQUIRED",
            "仅组织所有者可配置本组织内部成员软上限",
        );
    }
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::PolicyConfigure, false) {
        return r;
    }
    if req.internal_member_soft_cap == Some(0) {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_MEMBER_SOFT_CAP",
            "内部成员软上限必须大于 0，或传 null 表示不限",
        );
    }
    let now = state.now_rfc3339();
    if conn
        .execute(
            "UPDATE org_singleton SET internal_member_soft_cap = ?1, policy_version = policy_version + 1, updated_at = ?2 WHERE singleton_id = 1",
            params![req.internal_member_soft_cap.map(i64::from), now],
        )
        .is_err()
    {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "保存内部成员软上限失败");
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "policy.member_soft_cap_update",
        &caller.organization_id,
        "allow",
        format!("internal_member_soft_cap={:?}", req.internal_member_soft_cap),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "提交内部成员软上限事务失败");
    }
    ok_json(json!({
        "ok": true,
        "license_model": "node_only",
        "internal_member_soft_cap": req.internal_member_soft_cap,
    }))
}

#[derive(Debug, Deserialize)]
pub struct IssueOfflineLeaseReq {
    pub device_id: String,
}

async fn issue_offline_lease(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<IssueOfflineLeaseReq>,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if caller.license_state == FadeLicenseState::ExpiredRestricted {
        return err_json(
            StatusCode::FORBIDDEN,
            "LICENSE_EXPIRED_NO_OFFLINE_LEASE",
            "组织实例授权已到期，禁止签发离线工作许可",
        );
    }
    let Ok((offline_allowed, ttl, pol_ver)) = offline_policy(&conn) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "POLICY_INVALID", "无法核对离线策略");
    };
    if !offline_allowed || ttl == 0 {
        return err_json(
            StatusCode::FORBIDDEN,
            "OFFLINE_DISABLED_BY_ORG_ADMIN",
            "Q04: 组织管理员已关闭短期离线工作能力",
        );
    }
    if caller.device_id.as_deref() != Some(req.device_id.as_str()) {
        return err_json(StatusCode::FORBIDDEN, "DEVICE_SCOPE_INVALID", "必须使用当前设备会话");
    }
    let Ok(Some(dev)) = checked_device(&conn, &req.device_id, &caller.member.member_id) else {
        return err_json(StatusCode::FORBIDDEN, "DEVICE_NOT_REGISTERED", "设备未注册在当前成员名下");
    };
    if !dev.offline_lease_allowed {
        return err_json(StatusCode::FORBIDDEN, "DEVICE_OFFLINE_DENIED", "当前设备未获离线许可权限");
    }

    let now_dt = chrono::DateTime::parse_from_rfc3339(&state.now_rfc3339())
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let eff_ttl = ttl.min(dev.offline_lease_ttl_hours).min(MAX_OFFLINE_LEASE_TTL_HOURS);
    let (_, license) = state.current_license_state(&conn);
    let Some(end) = license.and_then(|lic| chrono::DateTime::parse_from_rfc3339(&lic.payload.expires_at).ok()) else {
        return err_json(StatusCode::FORBIDDEN, "INVALID_LICENSE", "无法核对实例授权期限");
    };
    let exp_dt = (now_dt + Duration::hours(i64::from(eff_ttl))).min(end.with_timezone(&Utc));
    if exp_dt <= now_dt {
        return err_json(StatusCode::FORBIDDEN, "OFFLINE_DISABLED", "无可用离线期限");
    }

    // Offline lease NEVER expands permissions beyond member's existing non-export/non-prod actions (`access.md` §3)
    let mut allowed = Vec::new();
    for cand in [
        FadeAction::ProjectReadMeta,
        FadeAction::ProjectSourceRead,
        FadeAction::ProjectDevWrite,
        FadeAction::ProjectTestPreview,
        FadeAction::LocalRuntimeExec,
        FadeAction::AgentUse,
    ] {
        if caller.member.has_action(cand)
            && (cand != FadeAction::LocalRuntimeExec || dev.local_exec_authorized)
        {
            allowed.push(cand);
        }
    }

    let ws_id = FadeWorkspace::canonical_org_workspace_id(
        &state.org_instance_id,
        &caller.organization_id,
    );
    let lease = SignedOrgOfflineLease::sign_with_keypair(
        OrgOfflineLeasePayload {
            lease_id: format!("olse_{}", &Uuid::new_v4().simple().to_string()[..12]),
            org_instance_id: state.org_instance_id.clone(),
            organization_id: caller.organization_id.clone(),
            workspace_id: ws_id,
            member_id: caller.member.member_id.clone(),
            device_id: dev.device_id,
            allowed_actions: allowed,
            granted_project_ids: caller.member.granted_project_ids.clone(),
            granted_app_ids: caller.member.granted_app_ids.clone(),
            policy_version: pol_ver,
            issued_at: now_dt.to_rfc3339(),
            expires_at: exp_dt.to_rfc3339(),
        },
        &state.signing_key,
    )
    .unwrap();

    ok_json(json!({ "ok": true, "offline_lease": lease }))
}

#[derive(Debug, Deserialize)]
pub struct RegisterOrgProjectReq {
    #[serde(default)]
    pub project_id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub remote_only: bool,
    /// `Q05`: Defaults to `false`!
    #[serde(default)]
    pub export_allowed: bool,
}

async fn list_org_projects(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !caller.member.has_action(FadeAction::ProjectReadMeta) {
        return err_json(StatusCode::FORBIDDEN, "PROJECT_ACCESS_DENIED", "无项目元数据查看权限");
    }
    let is_gov = matches!(caller.member.role, FadeOrgRole::Owner | FadeOrgRole::Admin);
    let mut stmt = conn
        .prepare("SELECT envelope_json FROM org_projects ORDER BY updated_at DESC")
        .unwrap();
    let projects: Vec<FadeAssetEnvelope> = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|s| serde_json::from_str::<FadeAssetEnvelope>(&s).ok())
        .filter(|p| is_gov || caller.member.granted_project_ids.contains(&p.asset_id))
        .collect();
    ok_json(json!({ "ok": true, "projects": projects }))
}

async fn register_org_project(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<RegisterOrgProjectReq>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法开启项目登记事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::ProjectCreate, false) {
        return r;
    }
    let pid = req
        .project_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("proj_{}", &Uuid::new_v4().simple().to_string()[..10]));
    let ws_id = FadeWorkspace::canonical_org_workspace_id(
        &state.org_instance_id,
        &caller.organization_id,
    );
    let now = state.now_rfc3339();
    // `access.md` §1: Creator is NOT default owner -> organization owns org projects; `Q05` export defaults to false!
    let env = FadeAssetEnvelope {
        workspace_id: ws_id,
        workspace_type: FadeWorkspaceType::Organization,
        organization_id: Some(caller.organization_id.clone()),
        asset_type: FadeAssetType::Project,
        asset_id: pid.clone(),
        display_name: req.name.trim().to_string(),
        owner_id: caller.organization_id.clone(),
        created_by: caller.member.member_id.clone(),
        policy_version: caller.member.policy_version,
        host_id: None,
        remote_only: req.remote_only,
        export_allowed: req.export_allowed && !req.remote_only,
        created_at: now.clone(),
        updated_at: now.clone(),
    };
    if conn
        .execute(
            "INSERT INTO org_projects (project_id, envelope_json, meta_json, updated_at)
             VALUES (?1, ?2, '{}', ?3)
             ON CONFLICT(project_id) DO UPDATE SET envelope_json = excluded.envelope_json, updated_at = excluded.updated_at",
            params![pid, serde_json::to_string(&env).unwrap(), now],
        )
        .is_err()
    {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "保存组织项目失败");
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "project.register",
        &pid,
        "allow",
        format!(
            "Registered org project `{}` (remote_only={}, export_allowed={})",
            env.display_name, env.remote_only, env.export_allowed
        ),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "提交项目登记事务失败");
    }
    ok_json(json!({ "ok": true, "project": env }))
}

#[derive(Debug, Deserialize)]
pub struct RegisterOrgAssetReq {
    pub asset_type: String,
    #[serde(default)]
    pub asset_id: Option<String>,
    pub display_name: String,
    #[serde(default)]
    pub host_id: Option<String>,
    #[serde(default)]
    pub remote_only: bool,
    #[serde(default)]
    pub export_allowed: bool,
    #[serde(default)]
    pub metadata: Option<Value>,
}

async fn list_org_assets(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let is_gov = matches!(caller.member.role, FadeOrgRole::Owner | FadeOrgRole::Admin);
    if !is_gov && !caller.member.has_action(FadeAction::ProjectReadMeta) {
        return err_json(StatusCode::FORBIDDEN, "ASSET_ACCESS_DENIED", "无组织资产查看权限");
    }

    let mut proj_stmt = match conn.prepare("SELECT envelope_json, meta_json FROM org_projects ORDER BY updated_at DESC") {
        Ok(s) => s,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", e.to_string()),
    };
    let projects: Vec<FadeAssetEnvelope> = match proj_stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    }) {
        Ok(rows) => rows
            .filter_map(Result::ok)
            .filter_map(|(env_s, _)| serde_json::from_str::<FadeAssetEnvelope>(&env_s).ok())
            .filter(|p| is_gov || caller.member.granted_project_ids.contains(&p.asset_id))
            .collect(),
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", e.to_string()),
    };

    let mut asset_stmt = match conn.prepare(
        "SELECT asset_type, envelope_json, meta_json FROM org_assets ORDER BY updated_at DESC",
    ) {
        Ok(s) => s,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", e.to_string()),
    };
    let mut applications = Vec::new();
    let mut deployments = Vec::new();
    let mut hosts = Vec::new();
    let asset_rows = match asset_stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    }) {
        Ok(r) => r,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", e.to_string()),
    };
    for (kind, env_raw, meta_raw) in asset_rows.filter_map(Result::ok) {
        let Ok(env) = serde_json::from_str::<FadeAssetEnvelope>(&env_raw) else {
            continue;
        };
        let meta = serde_json::from_str::<Value>(&meta_raw).unwrap_or_else(|_| json!({}));
        match kind.as_str() {
            "application" => {
                let allowed = is_gov
                    || ((caller.member.has_action(FadeAction::AppOperate)
                        || caller.member.has_action(FadeAction::ProjectDevWrite))
                        && caller.member.granted_app_ids.contains(&env.asset_id));
                if allowed {
                    applications.push(json!({ "envelope": env, "metadata": meta }));
                }
            }
            "deployment" => {
                let app_granted = meta
                    .get("app_id")
                    .and_then(Value::as_str)
                    .is_some_and(|a| caller.member.granted_app_ids.iter().any(|g| g == a));
                let host_granted = env
                    .host_id
                    .as_ref()
                    .is_some_and(|h| caller.member.granted_host_ids.contains(h));
                let allowed = is_gov
                    || ((caller.member.has_action(FadeAction::AppOperate)
                        || caller.member.has_action(FadeAction::RemoteDeployStaging)
                        || caller.member.has_action(FadeAction::RemoteDeployProd))
                        && (app_granted || host_granted));
                if allowed {
                    deployments.push(json!({ "envelope": env, "metadata": meta }));
                }
            }
            "host_server" => {
                let allowed = is_gov
                    || (caller.member.has_action(FadeAction::HostManage)
                        && caller.member.granted_host_ids.contains(&env.asset_id));
                if allowed {
                    hosts.push(json!({ "envelope": env, "metadata": meta }));
                }
            }
            _ => {}
        }
    }

    let can_see_templates = caller.member.has_action(FadeAction::TemplateUseOrgPrivate)
        || caller.member.has_action(FadeAction::TemplateAuthorInternal)
        || caller.member.has_action(FadeAction::TemplateApproveInternal);
    let templates: Vec<Value> = if can_see_templates {
        let mut tpl_stmt = match conn.prepare(
            "SELECT template_id, name, resource_kind, visibility, latest_version, approved_internal,
                    created_by, updated_at, visible_department_ids_json, visible_member_ids_json,
                    published_version
             FROM org_templates ORDER BY updated_at DESC",
        ) {
            Ok(s) => s,
            Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", e.to_string()),
        };
        let is_gov = org_templates_stream::caller_is_template_governance(&caller);
        match tpl_stmt.query_map([], |r| {
            let approved: i64 = r.get(5)?;
            let vis_raw: String = r.get(3)?;
            let created_by: String = r.get(6)?;
            let depts_raw: String = r.get(8)?;
            let members_raw: String = r.get(9)?;
            let pub_ver: Option<String> = r.get(10)?;
            let depts: Vec<String> = serde_json::from_str(&depts_raw).unwrap_or_default();
            let members: Vec<String> = serde_json::from_str(&members_raw).unwrap_or_default();
            let norm_vis = org_templates_stream::normalize_visibility_mode(Some(&vis_raw))
                .unwrap_or_else(|_| "all_members".to_string());
            let is_approved = pub_ver.is_some() || approved != 0;
            let visible = org_templates_stream::caller_can_view_template(
                &caller,
                is_approved,
                &norm_vis,
                &depts,
                &members,
                &created_by,
            );
            let latest_ver: String = r.get(4)?;
            let eff_ver = if is_gov || created_by == caller.member.member_id {
                latest_ver
            } else {
                pub_ver.clone().unwrap_or(latest_ver)
            };
            Ok((
                visible,
                json!({
                    "template_id": r.get::<_, String>(0)?,
                    "organization_id": caller.organization_id,
                    "name": r.get::<_, String>(1)?,
                    "resource_kind": r.get::<_, String>(2)?,
                    "visibility": norm_vis,
                    "audience_scope": norm_vis,
                    "external_public": false,
                    "latest_version": eff_ver,
                    "published_version": pub_ver,
                    "approved_internal": is_approved,
                    "created_by": created_by,
                    "updated_at": r.get::<_, String>(7)?,
                }),
            ))
        }) {
            Ok(rows) => rows
                .filter_map(Result::ok)
                .filter(|(visible, _)| *visible)
                .map(|(_, v)| v)
                .collect(),
            Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", e.to_string()),
        }
    } else {
        Vec::new()
    };

    let mut unified = Vec::new();
    for p in &projects {
        unified.push(json!({
            "asset_type": "project",
            "asset_id": p.asset_id,
            "display_name": p.display_name,
            "host_id": p.host_id,
            "remote_only": p.remote_only,
            "export_allowed": p.export_allowed,
            "metadata": {},
            "updated_at": p.updated_at,
        }));
    }
    for (kind_label, list) in [
        ("application", &applications),
        ("deployment", &deployments),
        ("host_server", &hosts),
    ] {
        for item in list {
            let env = &item["envelope"];
            unified.push(json!({
                "asset_type": kind_label,
                "asset_id": env["asset_id"],
                "display_name": env["display_name"],
                "host_id": env["host_id"],
                "remote_only": env["remote_only"],
                "export_allowed": env["export_allowed"],
                "metadata": item["metadata"],
                "updated_at": env["updated_at"],
            }));
        }
    }
    for tpl in &templates {
        unified.push(json!({
            "asset_type": "template",
            "asset_id": tpl["template_id"],
            "display_name": tpl["name"],
            "host_id": null,
            "remote_only": false,
            "export_allowed": false,
            "metadata": {
                "resource_kind": tpl["resource_kind"],
                "latest_version": tpl["latest_version"],
                "visibility": tpl["visibility"],
                "approved_internal": tpl["approved_internal"],
            },
            "updated_at": tpl["updated_at"],
        }));
    }

    ok_json(json!({
        "ok": true,
        "projects": projects,
        "applications": applications,
        "deployments": deployments,
        "hosts": hosts,
        "templates": templates,
        "assets": unified,
    }))
}

async fn register_org_asset(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<RegisterOrgAssetReq>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法开启资产登记事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let display_name = req.display_name.trim();
    if display_name.is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_ASSET_NAME", "资产名称不能为空");
    }
    let kind_norm = req.asset_type.trim().to_ascii_lowercase();
    let (fade_type, required_action, default_prefix) = match kind_norm.as_str() {
        "project" => (FadeAssetType::Project, FadeAction::ProjectCreate, "proj_"),
        "application" => (FadeAssetType::Application, FadeAction::AppOperate, "app_"),
        "deployment" => {
            let act = if caller.member.has_action(FadeAction::RemoteDeployStaging) {
                FadeAction::RemoteDeployStaging
            } else {
                FadeAction::AppOperate
            };
            (FadeAssetType::Deployment, act, "dep_")
        }
        "host_server" | "host" => (FadeAssetType::HostServer, FadeAction::HostManage, "host_"),
        _ => return err_json(StatusCode::BAD_REQUEST, "INVALID_ASSET_TYPE", "不支持的组织资产类型"),
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, required_action, false) {
        return r;
    }

    let asset_id = req
        .asset_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{default_prefix}{}", &Uuid::new_v4().simple().to_string()[..10]));
    let host_id = req
        .host_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let ws_id = FadeWorkspace::canonical_org_workspace_id(
        &state.org_instance_id,
        &caller.organization_id,
    );
    let now = state.now_rfc3339();
    let env = FadeAssetEnvelope {
        workspace_id: ws_id,
        workspace_type: FadeWorkspaceType::Organization,
        organization_id: Some(caller.organization_id.clone()),
        asset_type: fade_type,
        asset_id: asset_id.clone(),
        display_name: display_name.to_string(),
        owner_id: caller.organization_id.clone(),
        created_by: caller.member.member_id.clone(),
        policy_version: caller.member.policy_version,
        host_id,
        remote_only: req.remote_only,
        export_allowed: req.export_allowed && !req.remote_only,
        created_at: now.clone(),
        updated_at: now.clone(),
    };
    if let Err(msg) = env.validate_invariants() {
        return err_json(StatusCode::BAD_REQUEST, "ASSET_INVARIANT_FAILED", msg);
    }
    let meta = match req.metadata {
        Some(v) if v.is_object() => v,
        Some(_) => return err_json(StatusCode::BAD_REQUEST, "INVALID_METADATA", "资产元数据必须为 JSON 对象"),
        None => json!({}),
    };
    let Ok(env_json) = serde_json::to_string(&env) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "SERIALIZE_ERROR", "资产序列化失败");
    };
    let meta_json = meta.to_string();

    if fade_type == FadeAssetType::Project {
        if conn
            .execute(
                "INSERT INTO org_projects (project_id, envelope_json, meta_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(project_id) DO UPDATE SET envelope_json = excluded.envelope_json, meta_json = excluded.meta_json, updated_at = excluded.updated_at",
                params![asset_id, env_json, meta_json, now],
            )
            .is_err()
        {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "保存项目资产失败");
        }
    } else {
        let db_type = match fade_type {
            FadeAssetType::Application => "application",
            FadeAssetType::Deployment => "deployment",
            FadeAssetType::HostServer => "host_server",
            _ => unreachable!(),
        };
        if conn
            .execute(
                "INSERT INTO org_assets (asset_id, asset_type, envelope_json, meta_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(asset_id) DO UPDATE SET asset_type = excluded.asset_type, envelope_json = excluded.envelope_json, meta_json = excluded.meta_json, updated_at = excluded.updated_at",
                params![asset_id, db_type, env_json, meta_json, now],
            )
            .is_err()
        {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "保存组织资产失败");
        }
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "asset.register",
        &asset_id,
        "allow",
        format!("Registered org asset `{}` ({kind_norm})", env.display_name),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "提交资产登记事务失败");
    }
    ok_json(json!({
        "ok": true,
        "asset": {
            "envelope": env,
            "metadata": meta,
        }
    }))
}

#[derive(Debug, Deserialize)]
pub struct UpsertOrgTemplateReq {
    #[serde(default)]
    pub template_id: Option<String>,
    pub name: String,
    pub resource_kind: String,
    pub version: String,
    pub summary: String,
    #[serde(default)]
    pub visibility_mode: Option<String>,
    #[serde(default)]
    pub visible_department_ids: Vec<String>,
    #[serde(default)]
    pub visible_member_ids: Vec<String>,
    #[serde(default)]
    pub metadata_only: bool,
    #[serde(default)]
    pub reuse_artifact_sha256: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct ListOrgTemplatesQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    resource_kind: Option<String>,
}

fn normalize_org_template_search(raw: &str) -> String {
    raw.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

async fn list_org_templates(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Query(query): Query<ListOrgTemplatesQuery>,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !caller.member.has_action(FadeAction::TemplateUseOrgPrivate)
        && !caller.member.has_action(FadeAction::TemplateAuthorInternal)
        && !caller.member.has_action(FadeAction::TemplateApproveInternal)
    {
        return err_json(StatusCode::FORBIDDEN, "ORG_TEMPLATE_READ_DENIED", "无权浏览组织私有模板库");
    }
    let is_gov = org_templates_stream::caller_is_template_governance(&caller);
    let mut stmt = conn
        .prepare(
            "SELECT template_id, name, resource_kind, visibility, latest_version, approved_internal,
                    revisions_json, created_by, updated_at, review_status, visible_department_ids_json,
                    visible_member_ids_json, archive_sha256, size_bytes, storage_backend, signature_b64,
                    signer_public_key_b64, summary, published_version, published_sha256,
                    published_size_bytes, published_signature_b64, published_signer_public_key_b64,
                    metadata_revision, filename
             FROM org_templates ORDER BY updated_at DESC, template_id ASC",
        )
        .unwrap();
    let mut visible_list: Vec<Value> = stmt
        .query_map([], |r| {
            let approved: i64 = r.get(5)?;
            let revs_raw: String = r.get(6)?;
            let vis_raw: String = r.get(3)?;
            let created_by: String = r.get(7)?;
            let review_status: String = r.get(9)?;
            let depts_raw: String = r.get(10)?;
            let members_raw: String = r.get(11)?;
            let archive_sha: Option<String> = r.get(12)?;
            let size_bytes: i64 = r.get(13)?;
            let storage_backend: String = r.get(14)?;
            let signature_b64: Option<String> = r.get(15)?;
            let signer_pk_b64: Option<String> = r.get(16)?;
            let summary: String = r.get(17)?;
            let published_ver: Option<String> = r.get(18)?;
            let published_sha: Option<String> = r.get(19)?;
            let published_size: i64 = r.get(20)?;
            let published_sig: Option<String> = r.get(21)?;
            let published_pk: Option<String> = r.get(22)?;
            let metadata_revision: i64 = r.get(23)?;
            let filename: Option<String> = r.get(24)?;
            let latest_version: String = r.get(4)?;

            let depts: Vec<String> = serde_json::from_str(&depts_raw).unwrap_or_default();
            let members: Vec<String> = serde_json::from_str(&members_raw).unwrap_or_default();
            let norm_vis = org_templates_stream::normalize_visibility_mode(Some(&vis_raw))
                .unwrap_or_else(|_| "all_members".to_string());
            let is_approved = published_ver.is_some() || approved != 0;
            let visible = org_templates_stream::caller_can_view_template(
                &caller,
                is_approved,
                &norm_vis,
                &depts,
                &members,
                &created_by,
            );
            let is_privileged = is_gov || created_by == caller.member.member_id;
            let all_revs: Vec<Value> = serde_json::from_str(&revs_raw).unwrap_or_default();
            let visible_revs: Vec<Value> = if is_privileged {
                all_revs
            } else {
                all_revs
                    .into_iter()
                    .filter(|rv| {
                        rv.get("review_status").and_then(Value::as_str) == Some("approved")
                            || published_ver
                                .as_deref()
                                .is_some_and(|pv| rv.get("version").and_then(Value::as_str) == Some(pv))
                    })
                    .collect()
            };
            let (eff_ver, eff_sha, eff_size, eff_sig, eff_pk, eff_status) = if is_privileged {
                (
                    latest_version,
                    archive_sha,
                    size_bytes,
                    signature_b64,
                    signer_pk_b64,
                    review_status,
                )
            } else {
                (
                    published_ver.clone().unwrap_or(latest_version),
                    published_sha.clone().or(archive_sha),
                    if published_ver.is_some() { published_size } else { size_bytes },
                    published_sig.clone().or(signature_b64),
                    published_pk.clone().or(signer_pk_b64),
                    "approved".to_string(),
                )
            };
            Ok((
                visible,
                json!({
                    "template_id": r.get::<_, String>(0)?,
                    "organization_id": caller.organization_id,
                    "source_scope": "this_org",
                    "name": r.get::<_, String>(1)?,
                    "resource_kind": r.get::<_, String>(2)?,
                    "visibility": norm_vis,
                    "audience_scope": norm_vis,
                    "external_public": false,
                    "latest_version": eff_ver,
                    "published_version": published_ver,
                    "published_sha256": published_sha,
                    "published_size_bytes": published_size,
                    "published_signature_b64": published_sig,
                    "published_signer_public_key_b64": published_pk,
                    "metadata_revision": metadata_revision,
                    "filename": filename,
                    "approved_internal": is_approved,
                    "review_status": eff_status,
                    "visible_department_ids": depts,
                    "visible_member_ids": members,
                    "archive_sha256": eff_sha,
                    "size_bytes": eff_size,
                    "storage_backend": storage_backend,
                    "signature_b64": eff_sig,
                    "signer_public_key_b64": eff_pk,
                    "summary": summary,
                    "description": summary,
                    "revisions": visible_revs,
                    "created_by": created_by,
                    "updated_at": r.get::<_, String>(8)?,
                }),
            ))
        })
        .unwrap()
        .filter_map(Result::ok)
        .filter(|(visible, _)| *visible)
        .map(|(_, v)| v)
        .collect();

    // T05: Optional resource_kind filter (applied strictly after permission filtering).
    if let Some(rk) = query
        .resource_kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        visible_list.retain(|item| item["resource_kind"].as_str().unwrap_or("") == rk);
    }

    // T05: Case-insensitive substring filter over name, description/summary, template_id, kind, filename, tags.
    let q_norm = query
        .q
        .as_deref()
        .map(normalize_org_template_search)
        .unwrap_or_default();
    if !q_norm.is_empty() {
        visible_list.retain(|item| {
            let fields = [
                item["name"].as_str().unwrap_or(""),
                item["description"].as_str().unwrap_or(""),
                item["summary"].as_str().unwrap_or(""),
                item["template_id"].as_str().unwrap_or(""),
                item["resource_kind"].as_str().unwrap_or(""),
                item["filename"].as_str().unwrap_or(""),
                item["tags_json"].as_str().unwrap_or(""),
            ];
            if fields
                .iter()
                .any(|f| normalize_org_template_search(f).contains(&q_norm))
            {
                return true;
            }
            if let Some(tags) = item.get("tags").and_then(Value::as_array)
                && tags.iter().any(|t| {
                    t.as_str()
                        .is_some_and(|s| normalize_org_template_search(s).contains(&q_norm))
                })
            {
                return true;
            }
            false
        });
    }

    // Stable deterministic ordering: updated_at DESC, template_id ASC.
    visible_list.sort_by(|a, b| {
        let a_ts = a["updated_at"].as_str().unwrap_or("");
        let b_ts = b["updated_at"].as_str().unwrap_or("");
        b_ts.cmp(a_ts).then_with(|| {
            let a_id = a["template_id"].as_str().unwrap_or("");
            let b_id = b["template_id"].as_str().unwrap_or("");
            a_id.cmp(b_id)
        })
    });

    let total_visible = visible_list.len();
    let offset = query
        .cursor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.strip_prefix("offset:").unwrap_or(s).parse::<usize>().ok())
        .unwrap_or(0);
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let start = offset.min(total_visible);
    let end = start.saturating_add(limit).min(total_visible);
    let page = visible_list[start..end].to_vec();
    let has_more = end < total_visible;
    let next_cursor = has_more.then(|| end.to_string());

    ok_json(json!({
        "ok": true,
        "templates": page,
        "total_visible": total_visible,
        "next_cursor": next_cursor,
        "has_more": has_more,
    }))
}

async fn upsert_org_template(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<UpsertOrgTemplateReq>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            "无法开启模板更新事务",
        );
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(
        &state,
        &conn,
        &caller,
        FadeAction::TemplateAuthorInternal,
        false,
    ) {
        return r;
    }

    let clean_name = req.name.trim();
    let clean_kind = req.resource_kind.trim();
    let clean_summary = req.summary.trim();
    let clean_ver = match org_templates_stream::validate_safe_slug(&req.version, "version") {
        Ok(v) => v,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_TEMPLATE_VERSION", msg),
    };
    if clean_name.is_empty() {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_TEMPLATE_META",
            "模板名称不能为空",
        );
    }

    let tid = match req
        .template_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match org_templates_stream::validate_safe_slug(&raw, "template_id") {
            Ok(id) => id,
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_TEMPLATE_ID", msg),
        },
        None => format!("otpl_{}", &Uuid::new_v4().simple().to_string()[..10]),
    };

    // T03: Reject empty department/member audiences on create/update!
    let explicit_audience = if req.visibility_mode.is_some() {
        match org_templates_stream::validate_visibility_and_audience(
            req.visibility_mode.as_deref(),
            &req.visible_department_ids,
            &req.visible_member_ids,
        ) {
            Ok(v) => Some(v),
            Err((st, code, msg)) => return err_json(st, code, msg),
        }
    } else {
        None
    };

    struct ExistingMetaRow {
        revisions_json: String,
        latest_version: String,
        visibility: String,
        visible_department_ids_json: String,
        visible_member_ids_json: String,
        archive_sha256: Option<String>,
        size_bytes: i64,
        storage_backend: String,
        storage_location: Option<String>,
        approved_internal: i64,
        review_status: String,
        published_version: Option<String>,
        published_sha256: Option<String>,
        published_storage_location: Option<String>,
        published_size_bytes: i64,
        metadata_revision: i64,
    }
    let existing: Option<ExistingMetaRow> = conn
        .query_row(
            "SELECT revisions_json, latest_version, visibility, visible_department_ids_json,
                    visible_member_ids_json, archive_sha256, size_bytes, storage_backend,
                    storage_location, approved_internal, review_status, published_version,
                    published_sha256, published_storage_location, published_size_bytes,
                    metadata_revision
             FROM org_templates WHERE template_id = ?1",
            params![tid],
            |r| {
                Ok(ExistingMetaRow {
                    revisions_json: r.get(0)?,
                    latest_version: r.get(1)?,
                    visibility: r.get(2)?,
                    visible_department_ids_json: r.get(3)?,
                    visible_member_ids_json: r.get(4)?,
                    archive_sha256: r.get(5)?,
                    size_bytes: r.get(6)?,
                    storage_backend: r.get(7)?,
                    storage_location: r.get(8)?,
                    approved_internal: r.get(9)?,
                    review_status: r.get(10)?,
                    published_version: r.get(11)?,
                    published_sha256: r.get(12)?,
                    published_storage_location: r.get(13)?,
                    published_size_bytes: r.get(14)?,
                    metadata_revision: r.get(15)?,
                })
            },
        )
        .optional()
        .unwrap_or(None);

    let now = state.now_rfc3339();

    if let Some(ex) = existing {
        // T07: Metadata-only edit (same version OR explicit `metadata_only: true`) bumps `metadata_revision`
        // WITHOUT altering `published_version`, `latest_version`, or artifact bytes!
        if req.metadata_only || clean_ver == ex.latest_version {
            let next_meta_rev = ex.metadata_revision.max(1) + 1;
            let norm_vis = org_templates_stream::normalize_visibility_mode(Some(&ex.visibility))
                .unwrap_or_else(|_| "all_members".to_string());
            if let Err(e) = conn.execute(
                "UPDATE org_templates
                 SET name = ?1,
                     summary = ?2,
                     metadata_revision = ?3,
                     updated_at = ?4
                 WHERE template_id = ?5",
                params![clean_name, clean_summary, next_meta_rev, now, tid],
            ) {
                return err_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "TEMPLATE_STORAGE",
                    e.to_string(),
                );
            }
            if let Err(r) = state.write_audit_checked(
                &conn,
                &caller.member.member_id,
                "template.metadata_update",
                &tid,
                "allow",
                format!(
                    "Updated metadata of org template `{clean_name}` (metadata_revision={next_meta_rev}, published_version={:?})",
                    ex.published_version
                ),
            ) {
                return r;
            }
            if conn.commit().is_err() {
                return err_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "TEMPLATE_STORAGE",
                    "提交模板元数据更新事务失败",
                );
            }
            return ok_json(json!({
                "ok": true,
                "template_id": tid,
                "visibility": norm_vis,
                "audience_scope": norm_vis,
                "external_public": false,
                "review_status": ex.review_status,
                "latest_version": ex.latest_version,
                "published_version": ex.published_version,
                "metadata_revision": next_meta_rev,
                "metadata_only_updated": true,
                "source_scope": "this_org",
            }));
        }

        // Bumping to a new version on an existing template
        let mut revs: Vec<Value> = serde_json::from_str(&ex.revisions_json).unwrap_or_default();
        if revs
            .iter()
            .any(|v| v.get("version").and_then(Value::as_str) == Some(clean_ver.as_str()))
        {
            return err_json(StatusCode::CONFLICT, "VERSION_EXISTS", "组织模板版本号已存在");
        }

        // T07: If template already has an uploaded artifact (`archive_sha256 IS NOT NULL`),
        // reject bumping `latest_version` without a new artifact UNLESS caller explicitly passes
        // `reuse_artifact_sha256` matching the existing `archive_sha256`!
        let existing_artifact_sha = ex
            .archive_sha256
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                ex.published_sha256
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
            });
        let (bound_sha, bound_size, bound_loc) = if let Some(ex_sha) = existing_artifact_sha {
            let reuse = req
                .reuse_artifact_sha256
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            if reuse.as_deref() != Some(ex_sha) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "ok": false,
                        "code": "ARTIFACT_REQUIRED_FOR_NEW_VERSION",
                        "error": "该模板已有制品包，推进新版本必须上传新制品或显式提供与现有制品一致的 reuse_artifact_sha256",
                        "template_id": tid,
                        "existing_sha256": ex_sha,
                        "requested_version": clean_ver,
                    })),
                );
            }
            let loc = ex
                .storage_location
                .clone()
                .or_else(|| ex.published_storage_location.clone());
            let sz = if ex.size_bytes > 0 {
                ex.size_bytes
            } else {
                ex.published_size_bytes
            };
            (Some(ex_sha.to_string()), sz, loc)
        } else {
            (None, 0i64, None)
        };

        let (rev_vis, rev_depts, rev_members) = if let Some(v) = explicit_audience {
            v
        } else {
            let norm_vis = org_templates_stream::normalize_visibility_mode(Some(&ex.visibility))
                .unwrap_or_else(|_| "all_members".to_string());
            let d: Vec<String> =
                serde_json::from_str(&ex.visible_department_ids_json).unwrap_or_default();
            let m: Vec<String> =
                serde_json::from_str(&ex.visible_member_ids_json).unwrap_or_default();
            (norm_vis, d, m)
        };

        let revision_id = format!("rev_{}", &Uuid::new_v4().simple().to_string()[..12]);
        revs.push(json!({
            "revision_id": revision_id,
            "version": clean_ver,
            "summary": clean_summary,
            "description": clean_summary,
            "sha256": bound_sha,
            "size_bytes": bound_size,
            "storage_backend": ex.storage_backend,
            "storage_location": bound_loc,
            "reused_artifact_sha256": bound_sha,
            "author": caller.member.login_handle,
            "created_at": now,
            "review_status": "pending_review",
            "visibility": rev_vis,
            "visible_department_ids": rev_depts,
            "visible_member_ids": rev_members,
            "metadata_revision": ex.metadata_revision.max(1),
        }));

        // Preserve published pointer & published audience if already published
        let has_published = ex.published_version.is_some() || ex.approved_internal != 0;
        let (row_approved, row_vis, row_depts_json, row_members_json) = if has_published {
            (
                1i64,
                ex.visibility.clone(),
                ex.visible_department_ids_json.clone(),
                ex.visible_member_ids_json.clone(),
            )
        } else {
            (
                0i64,
                rev_vis.clone(),
                serde_json::to_string(&rev_depts).unwrap(),
                serde_json::to_string(&rev_members).unwrap(),
            )
        };

        if let Err(e) = conn.execute(
            "UPDATE org_templates
             SET name = ?1,
                 resource_kind = ?2,
                 visibility = ?3,
                 latest_version = ?4,
                 approved_internal = ?5,
                 review_status = 'pending_review',
                 revisions_json = ?6,
                 visible_department_ids_json = ?7,
                 visible_member_ids_json = ?8,
                 archive_sha256 = ?9,
                 size_bytes = ?10,
                 storage_location = ?11,
                 summary = ?12,
                 signature_b64 = NULL,
                 signer_public_key_b64 = NULL,
                 review_note = NULL,
                 updated_at = ?13
             WHERE template_id = ?14",
            params![
                clean_name,
                clean_kind,
                row_vis,
                clean_ver,
                row_approved,
                serde_json::to_string(&revs).unwrap(),
                row_depts_json,
                row_members_json,
                bound_sha,
                bound_size,
                bound_loc,
                clean_summary,
                now,
                tid,
            ],
        ) {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "TEMPLATE_STORAGE",
                e.to_string(),
            );
        }

        if let Err(r) = state.write_audit_checked(
            &conn,
            &caller.member.member_id,
            "template.upsert_private",
            &tid,
            "allow",
            format!("Saved private org template `{clean_name}` v{clean_ver}"),
        ) {
            return r;
        }
        if conn.commit().is_err() {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "TEMPLATE_STORAGE",
                "提交模板版本更新事务失败",
            );
        }
        return ok_json(json!({
            "ok": true,
            "template_id": tid,
            "revision_id": revision_id,
            "visibility": rev_vis,
            "audience_scope": rev_vis,
            "external_public": false,
            "review_status": "pending_review",
            "latest_version": clean_ver,
            "published_version": ex.published_version,
            "metadata_revision": ex.metadata_revision.max(1),
            "revisions_count": revs.len(),
            "source_scope": "this_org",
        }));
    }

    // Brand new metadata-only template
    let (vis, vis_depts, vis_members) = explicit_audience
        .unwrap_or_else(|| ("all_members".to_string(), Vec::new(), Vec::new()));
    let revision_id = format!("rev_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let revs = vec![json!({
        "revision_id": revision_id,
        "version": clean_ver,
        "summary": clean_summary,
        "description": clean_summary,
        "sha256": null,
        "size_bytes": 0,
        "author": caller.member.login_handle,
        "created_at": now,
        "review_status": "pending_review",
        "visibility": vis,
        "visible_department_ids": vis_depts,
        "visible_member_ids": vis_members,
        "metadata_revision": 1,
    })];
    let vis_depts_json = serde_json::to_string(&vis_depts).unwrap();
    let vis_members_json = serde_json::to_string(&vis_members).unwrap();
    // `Q07`: Org templates ALWAYS stay inside `org-server`!
    if let Err(e) = conn.execute(
        "INSERT INTO org_templates
            (template_id, name, resource_kind, visibility, latest_version, approved_internal,
             revisions_json, created_by, updated_at, review_status, visible_department_ids_json,
             visible_member_ids_json, summary, metadata_revision)
         VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7, ?8, 'pending_review', ?9, ?10, ?11, 1)",
        params![
            tid,
            clean_name,
            clean_kind,
            vis,
            clean_ver,
            serde_json::to_string(&revs).unwrap(),
            caller.member.member_id,
            now,
            vis_depts_json,
            vis_members_json,
            clean_summary,
        ],
    ) {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            e.to_string(),
        );
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "template.upsert_private",
        &tid,
        "allow",
        format!("Saved private org template `{clean_name}` v{clean_ver}"),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TEMPLATE_STORAGE",
            "提交模板保存事务失败",
        );
    }
    ok_json(json!({
        "ok": true,
        "template_id": tid,
        "revision_id": revision_id,
        "visibility": vis,
        "audience_scope": vis,
        "external_public": false,
        "review_status": "pending_review",
        "latest_version": clean_ver,
        "metadata_revision": 1,
        "revisions_count": revs.len(),
        "source_scope": "this_org",
    }))
}

/// `T09` (User Decision D3): Permanently disable Org -> Official Public Template Submission!
/// Private org templates MUST stay strictly inside this organization.
async fn disable_org_public_template_submission(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(template_id): AxumPath<String>,
) -> impl IntoResponse {
    if headers.contains_key("authorization") {
        let conn = state.conn.lock().expect("db");
        if let Ok(caller) = authenticate_caller(&state, &conn, &headers) {
            state.write_audit(
                &conn,
                &caller.member.member_id,
                "template.public_submission_disabled",
                &template_id,
                "deny",
                "T09: permanently rejected org -> official public template submission",
            );
        }
    }
    err_json(
        StatusCode::GONE,
        "ORG_PUBLIC_SUBMISSION_DISABLED",
        "已彻底切断组织向官网投稿出口，组织私有模板严格保留在本组织内部",
    )
}

#[derive(Debug, Deserialize)]
pub struct IssueRevocationReq {
    pub member_id: String,
    #[serde(default)]
    pub target_device_id: Option<String>,
    pub trigger: FadeRevocationTrigger,
    pub reason: String,
}

/// `access.md` §3 Step 1: Revoke member or single device! Works even during license expiration (`B04`)!
async fn issue_revocation(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<IssueRevocationReq>,
) -> impl IntoResponse {
    let failed = || err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法保存组织变更及审计");
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return failed();
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let is_self_leave = req.trigger == FadeRevocationTrigger::MemberVoluntaryLeave
        && caller.member.member_id == req.member_id;
    if !is_self_leave
        && let Err(r) = enforce_org_action(
            &state,
            &conn,
            &caller,
            FadeAction::RevokeMemberOrDevice,
            false,
        )
    {
        return r;
    }

    if req.reason.trim().is_empty() || (req.trigger == FadeRevocationTrigger::DeviceRevoked) != req.target_device_id.is_some()
        || (req.trigger == FadeRevocationTrigger::MemberVoluntaryLeave && !is_self_leave)
    {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_REVOCATION", "请核对撤权类型、目标和原因");
    }
    let Ok(raw) = conn.query_row("SELECT grant_json FROM org_members WHERE member_id=?1 AND status='active'",
        params![req.member_id], |r| r.get::<_, String>(0)) else {
        return err_json(StatusCode::NOT_FOUND, "MEMBER_NOT_FOUND", "目标成员不存在或已撤权");
    };
    let Ok(mut member) = serde_json::from_str::<FadeOrgMemberGrant>(&raw) else { return failed() };
    if member.member_id != req.member_id || member.organization_id != caller.organization_id
        || member.org_instance_id != state.org_instance_id
        || (member.role == FadeOrgRole::Owner && req.target_device_id.is_none() && !is_self_leave)
        || (!is_self_leave && caller.member.role != FadeOrgRole::Owner
            && matches!(member.role, FadeOrgRole::Admin | FadeOrgRole::Owner))
    {
        return err_json(StatusCode::FORBIDDEN, "ROLE_DENIED", "不可撤销该成员或设备");
    }
    let now = state.now_rfc3339();
    if let Some(did) = &req.target_device_id {
        let Ok(Some(mut device)) = checked_device(&conn, did, &req.member_id) else {
            return err_json(StatusCode::NOT_FOUND, "DEVICE_NOT_FOUND", "目标设备不存在或已撤权");
        };
        device.status = "revoked".into();
        if !matches!(conn.execute(
            "UPDATE org_devices SET record_json=?1, updated_at=?2 WHERE device_id=?3 AND member_id=?4",
            params![serde_json::to_string(&device).unwrap(), now, did, req.member_id],
        ), Ok(1)) { return failed(); }
    } else {
        member.status = "revoked".into();
        member.policy_version += 1;
        member.updated_at = now.clone();
        if !matches!(conn.execute(
            "UPDATE org_members SET status='revoked',grant_json=?1,updated_at=?2 WHERE member_id=?3",
            params![serde_json::to_string(&member).unwrap(), now, req.member_id],
        ), Ok(1)) || conn.execute(
            "UPDATE org_devices SET record_json=json_set(record_json,'$.status','revoked'),updated_at=?1 WHERE member_id=?2",
            params![now, req.member_id],
        ).is_err() || conn.execute(
            "UPDATE org_host_grants SET revoked_at=?1,updated_at=?1 WHERE subject_type='member' AND subject_id=?2 AND revoked_at IS NULL",
            params![now, req.member_id],
        ).is_err() || conn.execute(
            "UPDATE org_mcp_grants SET revoked_at=?1,policy_version=policy_version+1,updated_at=?1 WHERE subject_type='member' AND subject_id=?2 AND revoked_at IS NULL",
            params![now, req.member_id],
        ).is_err() || conn.execute(
            "UPDATE org_cf_grants SET revoked_at=?1,updated_at=?1 WHERE subject_type='member' AND subject_id=?2 AND revoked_at IS NULL",
            params![now, req.member_id],
        ).is_err() || conn.execute(
            "UPDATE org_cf_routes SET status='revoked',revoked_at=?1,updated_at=?1 WHERE member_id=?2 AND revoked_at IS NULL",
            params![now, req.member_id],
        ).is_err() || conn.execute(
            "UPDATE org_tunnel_routes SET status='revoked',revoked_at=?1,updated_at=?1 WHERE member_id=?2 AND revoked_at IS NULL",
            params![now, req.member_id],
        ).is_err() || conn.execute(
            "UPDATE org_git_grants SET revoked_at=?1,policy_version=policy_version+1,updated_at=?1 WHERE subject_type='member' AND subject_id=?2 AND revoked_at IS NULL",
            params![now, req.member_id],
        ).is_err() || conn.execute(
            "UPDATE org_git_proxy_tokens SET revoked_at=?1 WHERE member_id=?2 AND revoked_at IS NULL",
            params![now, req.member_id],
        ).is_err() { return failed(); }
    }
    if conn.execute("DELETE FROM org_sessions WHERE member_id=?1 AND (?2 IS NULL OR device_id=?2)",
        params![req.member_id, req.target_device_id]).is_err() { return failed(); }
    let ws_id = FadeWorkspace::canonical_org_workspace_id(
        &state.org_instance_id,
        &caller.organization_id,
    );
    let rev_id = format!("rev_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let order = FadeRevocationOrder {
        revocation_id: rev_id.clone(),
        org_instance_id: state.org_instance_id.clone(),
        organization_id: caller.organization_id.clone(),
        workspace_id: ws_id,
        member_id: req.member_id.clone(),
        target_device_id: req.target_device_id.clone(),
        trigger: req.trigger,
        state: FadeRevocationState::PendingDelivery,
        reason: req.reason.trim().to_string(),
        quarantined_unsynced_bundle: None,
        cleaned_asset_ids: vec![],
        failed_asset_ids: vec![],
        last_failure_reason: None,
        issued_by: caller.member.member_id.clone(),
        issued_at: now.clone(),
        updated_at: now.clone(),
    };
    if !matches!(conn.execute(
        "INSERT INTO org_revocations (revocation_id,member_id,target_device_id,order_json,updated_at)
         VALUES (?1,?2,?3,?4,?5)",
        params![rev_id, req.member_id, req.target_device_id, serde_json::to_string(&order).unwrap(), now],
    ), Ok(1)) || !matches!(conn.execute(
        "UPDATE org_singleton SET policy_version=policy_version+1 WHERE singleton_id=1", [],
    ), Ok(1)) {
        return failed();
    }
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "revocation.issue",
        &rev_id,
        "allow",
        &req.member_id,
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return failed();
    }
    ok_json(json!({ "ok": true, "revocation": order }))
}

async fn list_revocations(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::AuditRead, false) {
        return r;
    }
    let Ok(mut stmt) = conn.prepare("SELECT order_json FROM org_revocations ORDER BY updated_at DESC") else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", "无法查询撤权记录");
    };
    let orders: Vec<FadeRevocationOrder> = match stmt.query_map([], |r| r.get::<_, String>(0)) {
        Ok(rows) => rows
            .filter_map(Result::ok)
            .filter_map(|s| serde_json::from_str(&s).ok())
            .collect(),
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", e.to_string()),
    };
    let mut list = Vec::with_capacity(orders.len());
    for order in orders {
        let mut val = match serde_json::to_value(&order) {
            Ok(v) => v,
            Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "SERIALIZE_ERROR", e.to_string()),
        };
        let device_receipts = match handoff::list_revocation_device_receipts(&conn, &order) {
            Ok(v) => v,
            Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", e.to_string()),
        };
        let (handoff_batch_count, handoff_batches) =
            match handoff::summarize_handoff_batches(&conn, &order.revocation_id) {
                Ok(v) => v,
                Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", e.to_string()),
            };
        let recoverable_assets = match handoff::list_recoverable_assets(&conn, &order.revocation_id) {
            Ok(v) => v,
            Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", e.to_string()),
        };
        if let Some(obj) = val.as_object_mut() {
            obj.insert("device_receipts".into(), json!(device_receipts));
            obj.insert("handoff_batch_count".into(), json!(handoff_batch_count));
            obj.insert("handoff_batches".into(), json!(handoff_batches));
            obj.insert("recoverable_assets".into(), json!(recoverable_assets));
        }
        list.push(val);
    }
    ok_json(json!({ "ok": true, "revocations": list }))
}

#[derive(Debug, Deserialize)]
pub struct PollRevocationQuery {
    pub member_id: String,
    pub device_id: String,
}

/// Unauthenticated-safe device revocation inbox poll (since revoked member's bearer token is already invalidated!).
async fn poll_device_revocations(
    State(state): State<OrgServerState>,
    Query(q): Query<PollRevocationQuery>,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let mut stmt = conn
        .prepare("SELECT r.order_json FROM org_revocations r
                  LEFT JOIN org_revocation_receipts d
                  ON r.revocation_id = d.revocation_id AND d.device_id = ?2
                  WHERE r.member_id = ?1
                  AND json_extract(r.order_json, '$.state') != 'cleaned_verified'
                  AND (r.target_device_id IS NULL OR r.target_device_id = ?2)
                  AND COALESCE(json_extract(d.order_json, '$.state'), '') != 'cleaned_verified'
                  ORDER BY r.updated_at DESC")
        .unwrap();
    let orders: Vec<FadeRevocationOrder> = stmt
        .query_map(params![q.member_id.trim(), q.device_id.trim()], |r| r.get::<_, String>(0))
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|s| serde_json::from_str::<FadeRevocationOrder>(&s).ok())
        .map(|mut o| {
            // An inbox item requests work, never trust another device's progress as local proof.
            o.state = FadeRevocationState::PendingDelivery;
            o.cleaned_asset_ids.clear();
            o.failed_asset_ids.clear();
            o.quarantined_unsynced_bundle = None;
            o.last_failure_reason = None;
            o
        })
        .collect();
    ok_json(json!({ "ok": true, "revocations": orders }))
}

#[derive(Debug, Deserialize)]
pub struct RevocationReceiptReq {
    pub device_id: String,
    pub state: FadeRevocationState,
    #[serde(default)]
    pub quarantined_unsynced_bundle: Option<String>,
    #[serde(default)]
    pub cleaned_asset_ids: Vec<String>,
    #[serde(default)]
    pub failed_asset_ids: Vec<String>,
    #[serde(default)]
    pub last_failure_reason: Option<String>,
}

async fn report_revocation_receipt(
    State(state): State<OrgServerState>,
    AxumPath(revocation_id): AxumPath<String>,
    Json(req): Json<RevocationReceiptReq>,
) -> impl IntoResponse {
    let mut conn = state.conn.lock().expect("db");
    let db_error = || err_json(StatusCode::INTERNAL_SERVER_ERROR, "RECEIPT_STORE", "回执存储失败");
    let Ok(tx) = conn.transaction() else { return db_error() };
    let raw = tx.query_row(
        "SELECT r.order_json FROM org_revocations r JOIN org_devices d ON r.member_id = d.member_id
         WHERE r.revocation_id = ?1 AND d.device_id = ?2
         AND (r.target_device_id IS NULL OR r.target_device_id = d.device_id)",
        params![revocation_id, req.device_id],
        |r| r.get::<_, String>(0),
    ).optional();
    let raw = match raw {
        Ok(Some(raw)) => raw,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, "REVOCATION_NOT_FOUND", "撤权单与设备不匹配"),
        Err(_) => return db_error(),
    };
    let Ok(mut order) = serde_json::from_str::<FadeRevocationOrder>(&raw) else {
        return db_error();
    };
    if !matches!(req.state, FadeRevocationState::CleanedVerified | FadeRevocationState::LockedRetryPending)
        || (req.state == FadeRevocationState::CleanedVerified
            && (!req.failed_asset_ids.is_empty() || req.last_failure_reason.is_some()))
    {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_RECEIPT", "回执结果不一致");
    }
    order.state = req.state;
    order.quarantined_unsynced_bundle = req.quarantined_unsynced_bundle;
    order.cleaned_asset_ids = req.cleaned_asset_ids;
    order.failed_asset_ids = req.failed_asset_ids;
    order.last_failure_reason = req.last_failure_reason;
    order.updated_at = state.now_rfc3339();
    let Ok(per_device) = serde_json::to_string(&order) else { return db_error() };
    let saved = tx.execute(
        "INSERT INTO org_revocation_receipts VALUES (?1, ?2, ?3)
         ON CONFLICT(revocation_id, device_id) DO UPDATE SET order_json = excluded.order_json
         WHERE json_extract(org_revocation_receipts.order_json, '$.state') != 'cleaned_verified'",
        params![revocation_id, req.device_id, per_device],
    );
    match saved {
        Ok(0) => {
            if req.state != FadeRevocationState::CleanedVerified {
                return err_json(StatusCode::CONFLICT, "RECEIPT_FINAL", "该设备已确认清理");
            }
            return ok_json(json!({"ok": true, "device_id": req.device_id, "revocation": order}));
        }
        Ok(_) => {}
        Err(_) => return db_error(),
    }
    let mut summary = order.clone();
    let Ok(remaining) = tx.query_row(
        "SELECT count(*) FROM org_devices d LEFT JOIN org_revocation_receipts r
         ON d.device_id = r.device_id AND r.revocation_id = ?1
         WHERE d.member_id = ?2 AND (?3 IS NULL OR d.device_id = ?3)
         AND COALESCE(json_extract(r.order_json, '$.state'), '') != 'cleaned_verified'",
        params![revocation_id, order.member_id, order.target_device_id],
        |r| r.get::<_, i64>(0),
    ) else { return db_error() };
    if remaining > 0 && order.state == FadeRevocationState::CleanedVerified {
        summary.state = FadeRevocationState::LockedRetryPending;
        summary.last_failure_reason = Some(format!("Awaiting {remaining} device receipts"));
    }
    let Ok(summary_json) = serde_json::to_string(&summary) else { return db_error() };
    if tx.execute(
        "UPDATE org_revocations SET order_json = ?1, updated_at = ?2 WHERE revocation_id = ?3",
        params![summary_json, order.updated_at, revocation_id],
    ).is_err() {
        return db_error();
    }
    if let Err(r) = state.write_audit_checked(
        &tx,
        &req.device_id,
        "revocation.client_receipt",
        &revocation_id,
        "allow",
        format!(
            "state={:?}, cleaned={}, failed={}",
            order.state,
            order.cleaned_asset_ids.len(),
            order.failed_asset_ids.len()
        ),
    ) {
        return r;
    }
    if tx.commit().is_err() {
        return db_error();
    }
    ok_json(json!({ "ok": true, "device_id": req.device_id, "revocation": order }))
}

#[derive(Debug, Deserialize)]
pub struct CreateOrgBackupReq {
    #[serde(default)]
    pub note: String,
}

async fn create_org_backup(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<CreateOrgBackupReq>,
) -> impl IntoResponse {
    let bid = format!("obak_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let snap_dir = state.data_dir.join("snapshots").join(&bid);

    let (caller, now, snapshot, s3_creds_opt) = {
        let db = state.conn.lock().expect("db");
        let caller = match authenticate_caller(&state, &db, &headers) {
            Ok(c) => c,
            Err(r) => return r,
        };
        // `B04`: Authorized admin backup IS permitted during license expiration!
        if let Err(r) = enforce_org_action(&state, &db, &caller, FadeAction::BackupCreate, false) {
            return r;
        }
        let now = state.now_rfc3339();
        let Ok(snapshot) = state.create_snapshot(&db, &bid, &caller.organization_id) else {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "BACKUP_FAILED", "组织快照创建或校验失败");
        };
        let s3_creds = org_templates_stream::try_load_org_s3_creds_any(&state, &db);
        (caller, now, snapshot, s3_creds)
    };

    let mut oss_uploaded = false;
    let mut oss_object_key: Option<String> = None;
    if let Some(s3_creds) = s3_creds_opt {
        let obj_key = format!("org-system-snapshots/{bid}.db");
        let db_path = snap_dir.join("org-server.sqlite");
        if org_templates_stream::stream_file_to_s3(
            &s3_creds,
            &obj_key,
            &db_path,
            snapshot.size,
            &snapshot.sha256,
        )
        .await
        .is_ok()
        {
            oss_uploaded = true;
            oss_object_key = Some(obj_key);
        }
    }

    let snap = json!({
        "schema_version": 1,
        "format": "sqlite",
        "backup_kind": "database_snapshot",
        "includes_template_artifacts": false,
        "includes_vault_unseal_material": false,
        "disaster_recovery_complete": false,
        "sha256": snapshot.sha256,
        "size_bytes": snapshot.size,
        "backup_id": bid,
        "org_instance_id": state.org_instance_id,
        "organization_id": caller.organization_id,
        "projects_count": snapshot.projects,
        "templates_count": snapshot.templates,
        "oss_uploaded": oss_uploaded,
        "oss_object_key": oss_object_key,
        "created_at": now,
    });
    let mut db = state.conn.lock().expect("db");
    let Ok(tx) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        let _ = std::fs::remove_dir_all(&snap_dir);
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "BACKUP_LEDGER_FAILED", "无法开启快照登记事务");
    };
    if tx.execute(
        "INSERT INTO org_backups (backup_id, created_by, note, snapshot_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![bid, caller.member.member_id, req.note.trim(), snap.to_string(), now],
    ).is_err() {
        let _ = std::fs::remove_dir_all(&snap_dir);
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "BACKUP_LEDGER_FAILED", "快照登记失败，请核对组织备份目录");
    }
    if let Err(r) = state.write_audit_checked(
        &tx,
        &caller.member.member_id,
        "backup.create",
        &bid,
        "allow",
        format!("Created org backup `{bid}` (oss_uploaded={oss_uploaded})"),
    ) {
        let _ = std::fs::remove_dir_all(&snap_dir);
        return r;
    }
    if tx.commit().is_err() {
        let _ = std::fs::remove_dir_all(&snap_dir);
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "BACKUP_LEDGER_FAILED", "提交快照登记事务失败");
    }
    ok_json(json!({
        "ok": true,
        "backup": snap,
        "oss_uploaded": oss_uploaded,
        "oss_object_key": oss_object_key,
        "backup_kind": "database_snapshot",
        "includes_template_artifacts": false,
        "includes_vault_unseal_material": false,
        "disaster_recovery_complete": false,
    }))
}

async fn list_org_backups(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::AuditRead, false) {
        return r;
    }
    let mut stmt = conn
        .prepare("SELECT snapshot_json FROM org_backups ORDER BY created_at DESC")
        .unwrap();
    let list: Vec<Value> = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|s| serde_json::from_str::<Value>(&s).ok())
        .map(|mut v| {
            if let Some(obj) = v.as_object_mut() {
                obj.entry("backup_kind".to_string())
                    .or_insert_with(|| json!("database_snapshot"));
                obj.entry("includes_template_artifacts".to_string())
                    .or_insert_with(|| json!(false));
                obj.entry("includes_vault_unseal_material".to_string())
                    .or_insert_with(|| json!(false));
                obj.entry("disaster_recovery_complete".to_string())
                    .or_insert_with(|| json!(false));
                obj.entry("oss_uploaded".to_string())
                    .or_insert_with(|| json!(false));
                obj.entry("oss_object_key".to_string())
                    .or_insert(Value::Null);
            }
            v
        })
        .collect();
    ok_json(json!({ "ok": true, "backups": list }))
}

#[derive(Debug, Deserialize, Default)]
pub struct CreateOrgRestoreSetReq {
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct RestoreOrgRestoreSetReq {
    #[serde(default)]
    pub destination_dir: Option<String>,
    #[serde(default)]
    pub source_bundle_dir: Option<String>,
    #[serde(default)]
    pub unseal_key_verified: Option<bool>,
    #[serde(default)]
    pub unseal_key_path: Option<String>,
}

async fn create_org_restore_set(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    body: Option<Json<CreateOrgRestoreSetReq>>,
) -> ApiResp {
    let req = body.map(|Json(v)| v).unwrap_or_default();
    let set_id = format!("orset_{}", &Uuid::new_v4().simple().to_string()[..12]);

    let (caller, bundle, now, s3_creds_opt) = {
        let db = state.conn.lock().expect("db");
        let caller = match authenticate_caller(&state, &db, &headers) {
            Ok(c) => c,
            Err(r) => return r,
        };
        if let Err(r) = enforce_org_action(&state, &db, &caller, FadeAction::BackupCreate, false) {
            return r;
        }
        let bundle = match state.create_restore_set(&db, &set_id, &caller.organization_id) {
            Ok(b) => b,
            Err(e) => {
                return err_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "RESTORE_SET_CREATE_FAILED",
                    format!("创建灾备恢复集失败: {e}"),
                );
            }
        };
        let now = state.now_rfc3339();
        let s3_creds = org_templates_stream::try_load_org_s3_creds_any(&state, &db);
        (caller, bundle, now, s3_creds)
    };

    let mut oss_uploaded = false;
    let mut oss_object_key: Option<String> = None;
    if let Some(s3_creds) = s3_creds_opt {
        let tar_tmp = state.data_dir.join(format!("tmp-rset-{set_id}.tar.gz"));
        let bdir_for_pack = bundle.bundle_dir.clone();
        let tar_for_pack = tar_tmp.clone();
        let pack_res = tokio::task::spawn_blocking(move || {
            OrgServerState::pack_restore_set_tar_gz(&bdir_for_pack, &tar_for_pack)
        })
        .await;
        if let Ok(Ok((tar_sha, tar_size))) = pack_res {
            let obj_key = format!("org-dr-restore-sets/{set_id}.tar.gz");
            if org_templates_stream::stream_file_to_s3(
                &s3_creds,
                &obj_key,
                &tar_tmp,
                tar_size,
                &tar_sha,
            )
            .await
            .is_ok()
            {
                oss_uploaded = true;
                oss_object_key = Some(obj_key);
            }
        }
        let _ = std::fs::remove_file(&tar_tmp);
    }

    let mut manifest_val = serde_json::to_value(&bundle.manifest).unwrap_or_else(|_| json!({}));
    if let Some(obj) = manifest_val.as_object_mut() {
        obj.insert("oss_uploaded".into(), json!(oss_uploaded));
        obj.insert("oss_object_key".into(), json!(oss_object_key));
    }
    let bundle_dir_str = bundle.bundle_dir.to_string_lossy().to_string();
    let mut db = state.conn.lock().expect("db");
    let Ok(tx) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        let _ = std::fs::remove_dir_all(&bundle.bundle_dir);
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "RESTORE_SET_LEDGER_FAILED",
            "无法开启灾备恢复集登记事务",
        );
    };
    if let Err(e) = tx.execute(
        "INSERT INTO org_restore_sets (set_id, created_by, note, bundle_dir, manifest_json, created_at, oss_uploaded, oss_object_key)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            set_id,
            caller.member.member_id,
            req.note.trim(),
            bundle_dir_str,
            manifest_val.to_string(),
            now,
            i64::from(oss_uploaded),
            oss_object_key,
        ],
    ) {
        let _ = std::fs::remove_dir_all(&bundle.bundle_dir);
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "RESTORE_SET_LEDGER_FAILED",
            e.to_string(),
        );
    }
    if let Err(r) = state.write_audit_checked(
        &tx,
        &caller.member.member_id,
        "backup.restore_set.create",
        &set_id,
        "allow",
        format!(
            "Created DR restore set `{set_id}` (artifacts={}, missing_source={}, oss_uploaded={oss_uploaded})",
            bundle.manifest.artifacts.len(),
            bundle.manifest.missing_source_artifacts.len()
        ),
    ) {
        let _ = std::fs::remove_dir_all(&bundle.bundle_dir);
        return r;
    }
    if tx.commit().is_err() {
        let _ = std::fs::remove_dir_all(&bundle.bundle_dir);
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "RESTORE_SET_LEDGER_FAILED",
            "提交灾备恢复集登记事务失败",
        );
    }
    ok_json(json!({
        "ok": true,
        "set_id": set_id,
        "bundle_dir": bundle_dir_str,
        "manifest": manifest_val,
        "oss_uploaded": oss_uploaded,
        "oss_object_key": oss_object_key,
        "backup_kind": "disaster_recovery_restore_set",
        "includes_template_artifacts": true,
        "includes_vault_unseal_material": false,
        "disaster_recovery_complete": bundle.manifest.disaster_recovery_complete,
    }))
}

async fn list_org_restore_sets(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> ApiResp {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !caller.member.has_action(FadeAction::AuditRead)
        && !caller.member.has_action(FadeAction::BackupCreate)
        && !caller.member.has_action(FadeAction::BackupRestore)
    {
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_PERMISSION_DENIED",
            "无权查看灾备恢复集清单",
        );
    }
    let mut stmt = match conn.prepare(
        "SELECT set_id, note, bundle_dir, manifest_json, created_at, COALESCE(oss_uploaded, 0), oss_object_key
         FROM org_restore_sets ORDER BY created_at DESC",
    ) {
        Ok(s) => s,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", e.to_string()),
    };
    let sets: Vec<Value> = stmt
        .query_map([], |r| {
            let manifest_raw: String = r.get(3)?;
            let oss_up: i64 = r.get(5)?;
            let oss_key: Option<String> = r.get(6)?;
            Ok(json!({
                "set_id": r.get::<_, String>(0)?,
                "note": r.get::<_, String>(1)?,
                "bundle_dir": r.get::<_, String>(2)?,
                "manifest": serde_json::from_str::<Value>(&manifest_raw).unwrap_or_else(|_| json!({})),
                "oss_uploaded": oss_up != 0,
                "oss_object_key": oss_key,
                "created_at": r.get::<_, String>(4)?,
            }))
        })
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    ok_json(json!({ "ok": true, "restore_sets": sets }))
}

async fn restore_org_restore_set_isolated(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(set_id): AxumPath<String>,
    body: Option<Json<RestoreOrgRestoreSetReq>>,
) -> ApiResp {
    let req = body.map(|Json(v)| v).unwrap_or_default();
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::BackupRestore, true) {
        return r;
    }

    let Some(clean_set_id) = set_id
        .strip_prefix("orset_")
        .filter(|s| s.len() == 12 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|_| set_id.clone())
    else {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_RESTORE_SET", "无效灾备恢复集编号");
    };

    let bundle_dir = if let Some(ref src_dir) = req
        .source_bundle_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if src_dir.contains('\0') {
            return err_json(StatusCode::BAD_REQUEST, "INVALID_PATH", "恢复集源路径非法");
        }
        PathBuf::from(src_dir)
    } else {
        let db_dir: Option<String> = conn
            .query_row(
                "SELECT bundle_dir FROM org_restore_sets WHERE set_id = ?1",
                params![clean_set_id],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        match db_dir {
            Some(d) => PathBuf::from(d),
            None => state.data_dir.join("restore-sets").join(&clean_set_id),
        }
    };

    let dest_dir = if let Some(ref dst) = req
        .destination_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if dst.contains('\0') {
            return err_json(StatusCode::BAD_REQUEST, "INVALID_PATH", "隔离恢复目标路径非法");
        }
        PathBuf::from(dst)
    } else {
        state.data_dir.join(format!(
            "restore-set-{}-{}",
            clean_set_id,
            &Uuid::new_v4().simple().to_string()[..6]
        ))
    };

    let unseal_path = match req
        .unseal_key_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(p) if p.contains('\0') => {
            return err_json(StatusCode::BAD_REQUEST, "INVALID_PATH", "解封密钥路径非法");
        }
        Some(p) => Some(PathBuf::from(p)),
        None => None,
    };

    let opts = RestoreSetIsolatedOptions {
        expected_set_id: Some(clean_set_id.clone()),
        expected_org_instance_id: Some(state.org_instance_id.clone()),
        expected_organization_id: Some(caller.organization_id.clone()),
        unseal_key_verified: req.unseal_key_verified,
        unseal_key_path: unseal_path,
    };

    let report = match OrgServerState::restore_restore_set_isolated(&bundle_dir, &dest_dir, &opts) {
        Ok(rep) => rep,
        Err(e) => {
            if let Err(r) = state.write_audit_checked(
                &conn,
                &caller.member.member_id,
                "backup.restore_set.restore_isolated",
                &clean_set_id,
                "deny",
                format!("Isolated restore set failed: {e}"),
            ) {
                return r;
            }
            return err_json(
                StatusCode::CONFLICT,
                "RESTORE_SET_FAILED",
                format!("灾备恢复集隔离恢复失败: {e}"),
            );
        }
    };

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "backup.restore_set.restore_isolated",
        &clean_set_id,
        if report.cutover_blocked { "deny" } else { "allow" },
        format!(
            "Isolated restore into `{}`: db_ok={}, artifacts_verified={}, missing={}, integrity_errors={}, unseal_ready={}, cutover_blocked={}",
            report.restore_dir,
            report.db_ok,
            report.artifacts_verified,
            report.missing_artifacts.len(),
            report.integrity_errors.len(),
            report.unseal_ready,
            report.cutover_blocked
        ),
    ) {
        let _ = std::fs::remove_dir_all(&dest_dir);
        return r;
    }

    let mut payload = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
    if report.cutover_blocked {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("code".into(), json!("RESTORE_CUTOVER_BLOCKED"));
            obj.insert(
                "error".into(),
                json!("灾备恢复集校验未通过，已硬阻断切换（详见 cutover_block_reasons）"),
            );
        }
        (StatusCode::CONFLICT, Json(payload))
    } else {
        ok_json(payload)
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct ListOrgAuditLogsQuery {
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default, alias = "outcome")]
    pub result: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub cursor: Option<String>,
}

fn audit_category_for_action(action: &str) -> &'static str {
    let lower = action.to_ascii_lowercase();
    if lower.starts_with("bastion.") {
        "bastion"
    } else if lower.starts_with("vault.") {
        "vault"
    } else if lower.starts_with("mcp_gateway.") {
        "mcp_gateway"
    } else if lower.starts_with("member.") || lower.starts_with("dept.") {
        "member"
    } else if lower.starts_with("revocation.") {
        "revocation"
    } else if lower.starts_with("template.") {
        "template"
    } else if lower.starts_with("backup.") {
        "backup"
    } else if lower.starts_with("license.") || lower.starts_with("license_expired_block.") || lower == "org.bootstrap" {
        "license"
    } else if lower.starts_with("policy.") {
        "policy"
    } else if lower.starts_with("git.") {
        "git"
    } else if lower.starts_with("cf.") {
        "tunnel"
    } else if lower.starts_with("project.") || lower.starts_with("asset.") {
        "asset"
    } else if lower.starts_with("auth.") || lower.starts_with("rbac_deny.") {
        "auth"
    } else {
        "other"
    }
}

fn parse_audit_timestamp_filter(raw: &str, is_until: bool) -> Result<String, &'static str> {
    let clean = raw.trim();
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(clean) {
        return Ok(dt.with_timezone(&Utc).to_rfc3339());
    }
    if let Ok(date) = chrono::NaiveDate::parse_from_str(clean, "%Y-%m-%d") {
        let suffix = if is_until { "T23:59:59.999Z" } else { "T00:00:00.000Z" };
        return Ok(format!("{date}{suffix}"));
    }
    Err("时间筛选参数必须为 RFC3339 或 YYYY-MM-DD 格式")
}

/// F08: Server-side filtered, descending `audit_seq` keyset-paginated, fail-closed org audit logs.
async fn list_org_audit_logs(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Query(query): Query<ListOrgAuditLogsQuery>,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::AuditRead, false) {
        return r;
    }

    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let cursor_seq: Option<i64> = match query
        .cursor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => {
            let num_str = raw.strip_prefix("seq:").unwrap_or(raw);
            match num_str.parse::<i64>() {
                Ok(n) if n > 0 => Some(n),
                _ => {
                    return err_json(
                        StatusCode::BAD_REQUEST,
                        "INVALID_AUDIT_CURSOR",
                        "cursor 必须为正整数 audit_seq",
                    );
                }
            }
        }
    };

    let mut filter_clauses: Vec<String> = Vec::new();
    let mut filter_vals: Vec<rusqlite::types::Value> = Vec::new();
    let push_text = |vals: &mut Vec<rusqlite::types::Value>, s: String| -> String {
        vals.push(rusqlite::types::Value::Text(s));
        format!("?{}", vals.len())
    };

    if let Some(cat) = query
        .category
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all")
    {
        match cat.as_str() {
            "bastion_vault" => {
                filter_clauses.push("(LOWER(a.action) LIKE 'bastion.%' OR LOWER(a.action) LIKE 'vault.%')".to_string());
            }
            "member_rev" | "members" => {
                filter_clauses.push("(LOWER(a.action) LIKE 'member.%' OR LOWER(a.action) LIKE 'revocation.%' OR LOWER(a.action) LIKE 'dept.%')".to_string());
            }
            "member" => {
                filter_clauses.push("(LOWER(a.action) LIKE 'member.%' OR LOWER(a.action) LIKE 'dept.%')".to_string());
            }
            "revocation" | "revocations" => {
                filter_clauses.push("LOWER(a.action) LIKE 'revocation.%'".to_string());
            }
            "bastion" => {
                filter_clauses.push("LOWER(a.action) LIKE 'bastion.%'".to_string());
            }
            "vault" => {
                filter_clauses.push("LOWER(a.action) LIKE 'vault.%'".to_string());
            }
            "template" | "templates" => {
                filter_clauses.push("LOWER(a.action) LIKE 'template.%'".to_string());
            }
            "backup" | "backups" => {
                filter_clauses.push("LOWER(a.action) LIKE 'backup.%'".to_string());
            }
            "license" => {
                filter_clauses.push("(LOWER(a.action) LIKE 'license.%' OR LOWER(a.action) LIKE 'license_expired_block.%' OR LOWER(a.action) = 'org.bootstrap')".to_string());
            }
            "policy" => {
                filter_clauses.push("LOWER(a.action) LIKE 'policy.%'".to_string());
            }
            "git" => {
                filter_clauses.push("LOWER(a.action) LIKE 'git.%'".to_string());
            }
            "mcp" | "mcp_gateway" => {
                filter_clauses.push("LOWER(a.action) LIKE 'mcp_gateway.%'".to_string());
            }
            "cf" | "tunnel" | "tunnels" => {
                filter_clauses.push("(LOWER(a.action) LIKE 'cf.%' OR LOWER(a.action) LIKE 'bastion.tunnel%')".to_string());
            }
            "asset" | "assets" | "project" | "projects" => {
                filter_clauses.push("(LOWER(a.action) LIKE 'project.%' OR LOWER(a.action) LIKE 'asset.%')".to_string());
            }
            "auth" => {
                filter_clauses.push("(LOWER(a.action) LIKE 'auth.%' OR LOWER(a.action) LIKE 'rbac_deny.%')".to_string());
            }
            other => {
                let p_eq = push_text(&mut filter_vals, other.to_string());
                let p_dot = push_text(&mut filter_vals, format!("{other}.%"));
                filter_clauses.push(format!("(LOWER(a.action) = {p_eq} OR LOWER(a.action) LIKE {p_dot})"));
            }
        }
    }

    if let Some(act) = query
        .action
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        let p_eq = push_text(&mut filter_vals, act.clone());
        let p_dot = push_text(&mut filter_vals, format!("{act}.%"));
        filter_clauses.push(format!("(LOWER(a.action) = {p_eq} OR LOWER(a.action) LIKE {p_dot})"));
    }

    if let Some(actor) = query
        .actor
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        let p = push_text(&mut filter_vals, actor);
        filter_clauses.push(format!(
            "(LOWER(a.actor_id) = {p} OR LOWER(COALESCE(m.login_handle, '')) = {p})"
        ));
    }

    if let Some(target) = query
        .target
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        let p = push_text(&mut filter_vals, target);
        filter_clauses.push(format!("LOWER(a.target_id) = {p}"));
    }

    if let Some(res) = query
        .result
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all")
    {
        if !matches!(res.as_str(), "allow" | "deny") {
            return err_json(
                StatusCode::BAD_REQUEST,
                "INVALID_AUDIT_RESULT",
                "result 仅支持 allow 或 deny",
            );
        }
        let p = push_text(&mut filter_vals, res);
        filter_clauses.push(format!("LOWER(a.outcome) = {p}"));
    }

    if let Some(kw) = query
        .q
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
    {
        let p = push_text(&mut filter_vals, kw);
        filter_clauses.push(format!(
            "(INSTR(LOWER(a.action), {p}) > 0 OR INSTR(LOWER(a.target_id), {p}) > 0 OR INSTR(LOWER(a.detail), {p}) > 0 OR INSTR(LOWER(a.actor_id), {p}) > 0 OR INSTR(LOWER(COALESCE(m.login_handle, '')), {p}) > 0)"
        ));
    }

    if let Some(since_raw) = query
        .since
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let since_iso = match parse_audit_timestamp_filter(since_raw, false) {
            Ok(v) => v,
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_AUDIT_TIME", msg),
        };
        let p = push_text(&mut filter_vals, since_iso);
        filter_clauses.push(format!(
            "strftime('%Y-%m-%dT%H:%M:%fZ', a.created_at) >= strftime('%Y-%m-%dT%H:%M:%fZ', {p})"
        ));
    }

    if let Some(until_raw) = query
        .until
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let until_iso = match parse_audit_timestamp_filter(until_raw, true) {
            Ok(v) => v,
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_AUDIT_TIME", msg),
        };
        let p = push_text(&mut filter_vals, until_iso);
        filter_clauses.push(format!(
            "strftime('%Y-%m-%dT%H:%M:%fZ', a.created_at) <= strftime('%Y-%m-%dT%H:%M:%fZ', {p})"
        ));
    }

    let filter_where = if filter_clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", filter_clauses.join(" AND "))
    };

    let count_sql = format!(
        "SELECT COUNT(*) FROM org_audit_logs a LEFT JOIN org_members m ON m.member_id = a.actor_id{filter_where}"
    );
    let total_visible: i64 = match conn.query_row(
        &count_sql,
        rusqlite::params_from_iter(filter_vals.iter()),
        |r| r.get(0),
    ) {
        Ok(c) => c,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "AUDIT_STORAGE", e.to_string()),
    };

    let mut page_clauses = filter_clauses;
    let mut page_vals = filter_vals;
    if let Some(seq) = cursor_seq {
        page_vals.push(rusqlite::types::Value::Integer(seq));
        page_clauses.push(format!("a.seq < ?{}", page_vals.len()));
    }
    page_vals.push(rusqlite::types::Value::Integer((limit + 1) as i64));
    let limit_placeholder = format!("?{}", page_vals.len());
    let page_where = if page_clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", page_clauses.join(" AND "))
    };
    let page_sql = format!(
        "SELECT a.seq, a.actor_id, m.login_handle, a.action, a.target_id, a.outcome, a.detail, a.created_at
         FROM org_audit_logs a
         LEFT JOIN org_members m ON m.member_id = a.actor_id
         {page_where}
         ORDER BY a.seq DESC
         LIMIT {limit_placeholder}"
    );

    let mut stmt = match conn.prepare(&page_sql) {
        Ok(s) => s,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "AUDIT_STORAGE", e.to_string()),
    };
    let mut rows: Vec<(i64, Value)> = match stmt.query_map(
        rusqlite::params_from_iter(page_vals.iter()),
        |r| {
            let seq: i64 = r.get(0)?;
            let actor_id: String = r.get(1)?;
            let actor_handle: Option<String> = r.get(2)?;
            let action: String = r.get(3)?;
            let target_id: String = r.get(4)?;
            let outcome: String = r.get(5)?;
            let detail: String = r.get(6)?;
            let created_at: String = r.get(7)?;
            let cat = audit_category_for_action(&action);
            Ok((
                seq,
                json!({
                    "seq": seq,
                    "audit_seq": seq,
                    "actor_id": actor_id,
                    "actor_handle": actor_handle,
                    "category": cat,
                    "action": action,
                    "target_id": target_id,
                    "outcome": outcome,
                    "result": outcome,
                    "detail": detail,
                    "created_at": created_at,
                }),
            ))
        },
    ) {
        Ok(iter) => iter.filter_map(Result::ok).collect(),
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "AUDIT_STORAGE", e.to_string()),
    };

    let has_more = rows.len() > limit;
    if has_more {
        rows.truncate(limit);
    }
    let next_cursor = if has_more {
        rows.last().map(|(seq, _)| seq.to_string())
    } else {
        None
    };
    let logs: Vec<Value> = rows.into_iter().map(|(_, v)| v).collect();

    ok_json(json!({
        "ok": true,
        "logs": logs,
        "audit_logs": logs,
        "total_visible": total_visible,
        "next_cursor": next_cursor,
        "has_more": has_more,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use wpmmcc_protocol::OrgInstanceLicensePayload;

    async fn spawn_test_org_server(inst_id: &str) -> (String, OrgServerState, PathBuf) {
        let tmp = std::env::temp_dir().join(format!("wpmmcc_org_srv_test_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp).unwrap();
        let mut state = OrgServerState::open(&tmp, Some(inst_id)).unwrap();
        state.bootstrap_token = Some(Uuid::new_v4().simple().to_string());
        state.allow_test_clock = true;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_org_server_router(state.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), state, tmp)
    }

    #[tokio::test]
    async fn revocation_import_requires_all_bytes_and_receipts_are_device_specific() {
        use std::fs;
        use wpmmcc_protocol::FadeHandoffManifest;

        let (base, state, tmp) = spawn_test_org_server("inst").await;
        let order = FadeRevocationOrder {
            revocation_id: "rev_test".into(),
            org_instance_id: "inst".into(),
            organization_id: "org".into(),
            workspace_id: FadeWorkspace::canonical_org_workspace_id("inst", "org"),
            member_id: "member".into(),
            target_device_id: None,
            trigger: FadeRevocationTrigger::AdminRemoveMember,
            state: FadeRevocationState::PendingDelivery,
            reason: String::new(),
            quarantined_unsynced_bundle: None,
            cleaned_asset_ids: vec![],
            failed_asset_ids: vec![],
            last_failure_reason: None,
            issued_by: "admin".into(),
            issued_at: state.now_rfc3339(),
            updated_at: state.now_rfc3339(),
        };
        {
            let conn = state.conn.lock().unwrap();
            conn.execute("INSERT INTO org_revocations VALUES ('rev_test','member',NULL,?1,'now')",
                params![serde_json::to_string(&order).unwrap()]).unwrap();
            for device in ["a", "b"] {
                conn.execute("INSERT INTO org_devices VALUES (?1,'member','{}','now')", params![device]).unwrap();
            }
        }
        let data = [0, 255, 19];
        let manifest = FadeHandoffManifest {
            schema_version: 1,
            revocation_id: order.revocation_id.clone(),
            workspace_id: order.workspace_id.clone(),
            device_id: "a".into(),
            member_id: order.member_id.clone(),
            files: [("projects/one/report".into(), sha256_hex(&[])),
                    ("unsynced/two/report".into(), sha256_hex(&data))].into(),
        };
        fs::create_dir_all(tmp.join("projects/one")).unwrap();
        fs::create_dir_all(tmp.join("unsynced/two")).unwrap();
        fs::write(tmp.join("handoff.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
        fs::write(tmp.join("projects/one/report"), []).unwrap();
        fs::write(tmp.join("unsynced/two/report"), b"truncated").unwrap();
        assert!(state.accept_handoff(&tmp).is_err());
        let count = || state.conn.lock().unwrap()
            .query_row("SELECT count(*) FROM org_handoff_files", [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(count(), 0);
        fs::File::create(tmp.join("unsynced/two/report")).unwrap()
            .set_len((64 << 20) + 1).unwrap();
        assert!(state.accept_handoff(&tmp).unwrap_err().to_string().contains("import limit"));
        assert_eq!(count(), 0);
        fs::write(tmp.join("unsynced/two/report"), data).unwrap();
        let signature = state.accept_handoff(&tmp).unwrap();
        assert!(manifest.verify_receipt(&state.public_key_b64(), &signature));
        assert_eq!(state.accept_handoff(&tmp).unwrap(), signature);
        assert_eq!(count(), 2);
        let batches: Vec<String> = {
            let conn = state.conn.lock().unwrap();
            let mut stmt = conn.prepare("SELECT manifest_json FROM org_handoff_batches").unwrap();
            stmt.query_map([], |row| row.get(0)).unwrap().collect::<Result<_, _>>().unwrap()
        };
        assert_eq!(batches, vec![serde_json::to_string(&manifest).unwrap()]);
        let recovered: Vec<u8> = state.conn.lock().unwrap().query_row(
            "SELECT content FROM org_handoff_files WHERE relative_path = 'unsynced/two/report'",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(recovered, data);

        let client = reqwest::Client::new();
        let post = |device: &str| client.post(format!("{base}/v1/org/revocations/rev_test/receipt"))
            .json(&json!({"device_id":device, "state":"cleaned_verified"}));
        assert_eq!(post("unknown").send().await.unwrap().status(), StatusCode::NOT_FOUND);
        for device in ["a", "a", "b"] {
            let result: Value = post(device).send().await.unwrap().json().await.unwrap();
            assert_eq!(result["device_id"], device);
            let summary: String = state.conn.lock().unwrap().query_row(
                "SELECT order_json FROM org_revocations WHERE revocation_id='rev_test'",
                [], |row| row.get(0),
            ).unwrap();
            let state_now = serde_json::from_str::<FadeRevocationOrder>(&summary).unwrap().state;
            assert_eq!(state_now == FadeRevocationState::CleanedVerified, device == "b");
            if device == "a" {
                let inbox: Value = client.get(format!("{base}/v1/org/revocations/poll?member_id=member&device_id=b"))
                    .send().await.unwrap().json().await.unwrap();
                assert_eq!(inbox["revocations"][0]["state"], "pending_delivery");
            }
        }
    }

    #[tokio::test]
    async fn f02_single_org_independent_login_expiry_non_disruptive_and_renewal_no_unrevoke() {
        let rng = SystemRandom::new();
        let cloud_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let cloud_kp = Ed25519KeyPair::from_pkcs8(cloud_pkcs8.as_ref()).unwrap();

        let (base, state, _tmp) = spawn_test_org_server("oinst_alpha").await;
        *state.clock_override.lock().unwrap() = Some("2026-12-18T00:00:00Z".into());
        let client = reqwest::Client::new();

        // 1. Bootstrap single org + independent owner
        let active_lic = SignedOrgInstanceLicense::sign_with_keypair(
            OrgInstanceLicensePayload {
                schema_version: 1,
                license_id: "lic_1".into(),
                order_id: "ord_1".into(),
                org_instance_id: "oinst_alpha".into(),
                organization_id: Some("org_alpha".into()),
                plan_sku: "org_instance_annual".into(),
                buyer_grants_org_admin: false,
                issued_at: "2026-12-17T00:00:00Z".into(),
                expires_at: "2027-12-17T00:00:00Z".into(),
                seat_limit: None,
                included_features: vec![],
            },
            &cloud_kp,
        )
        .unwrap();

        assert!(state.verify_license(&active_lic, Some("org_alpha")).is_err());
        *state.trusted_cloud_pubkey_b64.lock().unwrap() = Some(B64.encode(cloud_kp.public_key().as_ref()));
        let mut wrong = active_lic.payload.clone();
        wrong.org_instance_id = "oinst_beta".into();
        let wrong = SignedOrgInstanceLicense::sign_with_keypair(wrong, &cloud_kp).unwrap();
        assert!(state.verify_license(&wrong, Some("org_alpha")).is_err());
        assert!(active_lic.is_expired_at(&active_lic.payload.expires_at));
        let mut unbound = active_lic.payload.clone();
        unbound.organization_id = None;
        let unbound = SignedOrgInstanceLicense::sign_with_keypair(unbound, &cloud_kp).unwrap();
        state.conn.lock().unwrap().execute_batch(
            "CREATE TEMP TRIGGER reject_activation BEFORE INSERT ON org_audit_logs
             WHEN NEW.action='license.activate' BEGIN SELECT RAISE(ABORT,'fixture'); END;"
        ).unwrap();
        let failed = client.post(format!("{base}/v1/org/license/activate"))
            .header("x-org-bootstrap-token", state.bootstrap_token.as_deref().unwrap())
            .json(&json!({"signed_license": unbound})).send().await.unwrap();
        assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
        {
            let db = state.conn.lock().unwrap();
            assert!(db.query_row("SELECT license_json IS NULL FROM org_singleton WHERE singleton_id=1",
                [], |row| row.get::<_, bool>(0)).unwrap());
            db.execute_batch("DROP TRIGGER reject_activation").unwrap();
        }
        let boot = client
            .post(format!("{base}/v1/org/bootstrap"))
            .header("x-org-bootstrap-token", state.bootstrap_token.as_deref().unwrap())
            .json(&json!({
                "organization_name": "Alpha Manufacturing",
                "organization_id": "org_alpha",
                "first_admin_login": "owner@alpha.internal",
                "first_admin_password": "Password123!",
                "first_admin_display_name": "Alpha Owner",
                "signed_license": active_lic,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(boot.status(), StatusCode::OK);
        let created: Value = boot.json().await.unwrap();
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, state.signing_key.public_key().as_ref())
            .verify(b"wpmmcc-activate-v1:lic_1:oinst_alpha",
                &B64.decode(created["activation_signature_b64"].as_str().unwrap()).unwrap()).unwrap();

        // Second bootstrap MUST fail (`Q02`: 1 instance = 1 org)
        let boot2 = client
            .post(format!("{base}/v1/org/bootstrap"))
            .json(&json!({
                "organization_name": "Second Org",
                "first_admin_login": "x",
                "first_admin_password": "Password123!",
                "first_admin_display_name": "X",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(boot2.status(), StatusCode::CONFLICT);

        // 2. Website buyer without org member account & website cloud token MUST be rejected (`B01`, `Q03`)
        let buyer_try = client
            .post(format!("{base}/v1/org/auth/login"))
            .json(&json!({"login_handle": "buyer@website.com", "password": "Password123!"}))
            .send()
            .await
            .unwrap();
        assert_eq!(buyer_try.status(), StatusCode::UNAUTHORIZED);

        let cloud_tok_try = client
            .get(format!("{base}/v1/org/auth/me"))
            .header("Authorization", "Bearer wpm_cloud_website_token_123")
            .send()
            .await
            .unwrap();
        assert_eq!(cloud_tok_try.status(), StatusCode::UNAUTHORIZED);

        // 3. Independent org owner logs in & creates member `alice`
        let owner_login: Value = client
            .post(format!("{base}/v1/org/auth/login"))
            .json(&json!({"login_handle": "owner@alpha.internal", "password": "Password123!"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let owner_tok = owner_login["access_token"].as_str().unwrap().to_string();
        let unbound_registration = client.post(format!("{base}/v1/org/devices/register"))
            .bearer_auth(&owner_tok).json(&json!({
                "device_id": "other-device", "device_label": "Other", "platform_os": "test"
            })).send().await.unwrap();
        assert_eq!(unbound_registration.status(), StatusCode::FORBIDDEN);
        {
            let db = state.conn.lock().unwrap();
            db.execute("UPDATE org_singleton SET policy_version=0", []).unwrap();
        }
        let bad_policy = client.get(format!("{base}/v1/org/auth/me"))
            .bearer_auth(&owner_tok).send().await.unwrap();
        assert_eq!(bad_policy.status(), StatusCode::INTERNAL_SERVER_ERROR);
        state.conn.lock().unwrap().execute("UPDATE org_singleton SET policy_version=1", []).unwrap();

        let created_alice: Value = client
            .post(format!("{base}/v1/org/members"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "login_handle": "alice@team.local",
                "display_name": "Alice",
                "password": "Password123!",
                "role": "developer",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let alice_id = created_alice["member"]["member_id"].as_str().unwrap().to_string();

        // 4. Unauthenticated ops endpoints MUST return 401; authenticated Owner succeeds (`README.md` §2)
        let unauth_reach = client
            .post(format!("{base}/v1/org/license/cloud-reachability"))
            .json(&json!({"cloud_unreachable": true}))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_reach.status(), StatusCode::UNAUTHORIZED);
        let unauth_clock = client
            .post(format!("{base}/v1/org/license/simulate-clock"))
            .json(&json!({"now_rfc3339": "2028-02-01T00:00:00Z"}))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_clock.status(), StatusCode::UNAUTHORIZED);

        let unreach: Value = client
            .post(format!("{base}/v1/org/license/cloud-reachability"))
            .bearer_auth(&owner_tok)
            .json(&json!({"cloud_unreachable": true}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(unreach["license_state"], "cloud_unreachable_grace");

        // Project creation still works while cloud is unreachable!
        let proj_ok = client
            .post(format!("{base}/v1/org/projects"))
            .bearer_auth(&owner_tok)
            .json(&json!({"name": "order-hub"}))
            .send()
            .await
            .unwrap();
        assert_eq!(proj_ok.status(), StatusCode::OK);

        // 5. Simulate license expiration (`B04`): queries, backup, revocation, & renewal work; new member/project blocked!
        let clock_ok = client
            .post(format!("{base}/v1/org/license/simulate-clock"))
            .bearer_auth(&owner_tok)
            .json(&json!({"now_rfc3339": "2028-02-01T00:00:00Z"}))
            .send()
            .await
            .unwrap();
        assert_eq!(clock_ok.status(), StatusCode::OK);

        // Owner re-logs in after clock jump (proving admin login works during license expiry!)
        let owner_relogin: Value = client
            .post(format!("{base}/v1/org/auth/login"))
            .json(&json!({"login_handle": "owner@alpha.internal", "password": "Password123!"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let owner_tok = owner_relogin["access_token"].as_str().unwrap().to_string();

        let blocked_member = client
            .post(format!("{base}/v1/org/members"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "login_handle": "bob@team.local",
                "display_name": "Bob",
                "password": "Password123!",
                "role": "developer",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(blocked_member.status(), StatusCode::FORBIDDEN);

        // Admin backup & member revocation STILL SUCCEED during expiration!
        let bak_ok = client
            .post(format!("{base}/v1/org/backups"))
            .bearer_auth(&owner_tok)
            .json(&json!({"note": "expired safety backup"}))
            .send()
            .await
            .unwrap();
        assert_eq!(bak_ok.status(), StatusCode::OK);

        let rev_ok = client
            .post(format!("{base}/v1/org/revocations"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "member_id": alice_id,
                "trigger": "admin_remove_member",
                "reason": "Contract ended",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(rev_ok.status(), StatusCode::OK);

        // 6. Renew license -> mutations unlocked, AND revoked member `alice` MUST remain revoked (`access.md` §3)!
        let renewed_lic = SignedOrgInstanceLicense::sign_with_keypair(
            OrgInstanceLicensePayload {
                schema_version: 1,
                license_id: "lic_2".into(),
                order_id: "ord_2".into(),
                org_instance_id: "oinst_alpha".into(),
                organization_id: Some("org_alpha".into()),
                plan_sku: "org_instance_annual".into(),
                buyer_grants_org_admin: false,
                issued_at: "2028-02-01T00:00:00Z".into(),
                expires_at: "2029-02-01T00:00:00Z".into(),
                seat_limit: None,
                included_features: vec![],
            },
            &cloud_kp,
        )
        .unwrap();
        let ren_res: Value = client
            .post(format!("{base}/v1/org/license/renew"))
            .bearer_auth(&owner_tok)
            .json(&json!({ "signed_license": renewed_lic }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ren_res["license_state"], "cloud_unreachable_grace");
        assert_eq!(ren_res["revoked_members_preserved"], 1);
        let repeated: Value = client.post(format!("{base}/v1/org/license/renew"))
            .bearer_auth(&owner_tok).json(&json!({"signed_license":renewed_lic}))
            .send().await.unwrap().json().await.unwrap();
        assert_eq!(repeated["idempotent_duplicate"], true);
        let replay = client.post(format!("{base}/v1/org/license/renew"))
            .bearer_auth(&owner_tok).json(&json!({"signed_license":active_lic}))
            .send().await.unwrap();
        assert_eq!(replay.status(), StatusCode::BAD_REQUEST);

        let alice_after_renew = client
            .post(format!("{base}/v1/org/auth/login"))
            .json(&json!({"login_handle": "alice@team.local", "password": "Password123!"}))
            .send()
            .await
            .unwrap();
        assert_eq!(alice_after_renew.status(), StatusCode::UNAUTHORIZED);
        state.record_status(&active_lic, Some(true)).unwrap();
        state.record_status(&renewed_lic, Some(false)).unwrap();
        let current = || state.current_license_state(&state.conn.lock().unwrap()).0;
        assert_eq!(current(), FadeLicenseState::Active);
        state.record_status(&renewed_lic, None).unwrap();
        assert_eq!(current(), FadeLicenseState::CloudUnreachableGrace);
        for result in [Some(true), Some(true), None, Some(false)] {
            state.record_status(&renewed_lic, result).unwrap();
            assert_eq!(current(), FadeLicenseState::ExpiredRestricted);
        }
        let audit_count: i64 = state.conn.lock().unwrap().query_row(
            "SELECT COUNT(*) FROM org_audit_logs WHERE action='license.refunded'", [], |r| r.get(0),
        ).unwrap();
        assert_eq!(audit_count, 1);
        let retry = client.post(format!("{base}/v1/org/license/renew"))
            .bearer_auth(&owner_tok).json(&json!({"signed_license": renewed_lic}))
            .send().await.unwrap();
        assert_eq!(retry.status(), StatusCode::CONFLICT);
        let reopened = OrgServerState::open(&state.data_dir, Some("oinst_alpha")).unwrap();
        *reopened.trusted_cloud_pubkey_b64.lock().unwrap() = Some(B64.encode(cloud_kp.public_key().as_ref()));
        *reopened.clock_override.lock().unwrap() = Some("2028-02-02T00:00:00Z".into());
        assert_eq!(reopened.current_license_state(&reopened.conn.lock().unwrap()).0,
                   FadeLicenseState::ExpiredRestricted);
    }

    #[tokio::test]
    async fn r03_chunked_handoff_over_64mib_verifies_transactionally_and_streams_recovery() {
        use std::fs;
        use std::io::Write;
        use wpmmcc_protocol::FadeHandoffManifest;

        let rng = SystemRandom::new();
        let cloud_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let cloud_kp = Ed25519KeyPair::from_pkcs8(cloud_pkcs8.as_ref()).unwrap();

        let (base, state, tmp) = spawn_test_org_server("oinst_chunk").await;
        *state.trusted_cloud_pubkey_b64.lock().unwrap() = Some(B64.encode(cloud_kp.public_key().as_ref()));
        let client = reqwest::Client::new();

        let lic = SignedOrgInstanceLicense::sign_with_keypair(
            OrgInstanceLicensePayload {
                schema_version: 1,
                license_id: "lic_chunk".into(),
                order_id: "ord_chunk".into(),
                org_instance_id: "oinst_chunk".into(),
                organization_id: Some("org_chunk".into()),
                plan_sku: "org_instance_annual".into(),
                buyer_grants_org_admin: false,
                issued_at: "2025-01-01T00:00:00Z".into(),
                expires_at: "2030-01-01T00:00:00Z".into(),
                seat_limit: None,
                included_features: vec![],
            },
            &cloud_kp,
        )
        .unwrap();
        assert_eq!(
            client
                .post(format!("{base}/v1/org/bootstrap"))
                .header("x-org-bootstrap-token", state.bootstrap_token.as_deref().unwrap())
                .json(&json!({
                    "organization_name": "Chunk Org",
                    "organization_id": "org_chunk",
                    "first_admin_login": "owner@chunk.local",
                    "first_admin_password": "Password123!",
                    "first_admin_display_name": "Chunk Owner",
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
            .json(&json!({"login_handle": "owner@chunk.local", "password": "Password123!"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let owner_tok = owner_login["access_token"].as_str().unwrap().to_string();

        let dev_member: Value = client
            .post(format!("{base}/v1/org/members"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "login_handle": "dev@chunk.local",
                "display_name": "Dev",
                "password": "Password123!",
                "role": "developer",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dev_id = dev_member["member"]["member_id"].as_str().unwrap().to_string();

        let dev_login: Value = client
            .post(format!("{base}/v1/org/auth/login"))
            .json(&json!({
                "login_handle": "dev@chunk.local",
                "password": "Password123!",
                "device_id": "dev_chunk_1"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dev_tok = dev_login["access_token"].as_str().unwrap().to_string();
        assert_eq!(
            client
                .post(format!("{base}/v1/org/devices/register"))
                .bearer_auth(&dev_tok)
                .json(&json!({
                    "device_id": "dev_chunk_1",
                    "device_label": "Dev Laptop",
                    "platform_os": "linux"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        let rev_resp: Value = client
            .post(format!("{base}/v1/org/revocations"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "member_id": dev_id,
                "trigger": "admin_remove_member",
                "reason": "Chunked export verification"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let rev_id = rev_resp["revocation"]["revocation_id"].as_str().unwrap().to_string();
        let ws_id = rev_resp["revocation"]["workspace_id"].as_str().unwrap().to_string();

        // Build deterministic 65 MiB payload split into 32 MiB + 32 MiB + 1 MiB chunks
        let c1_len = 32usize * 1024 * 1024;
        let c2_len = 32usize * 1024 * 1024;
        let c3_len = 1024usize * 1024;
        let total_len = (c1_len + c2_len + c3_len) as u64;
        let mut c1 = vec![0xA1u8; c1_len];
        c1[0] = 0x11;
        c1[c1_len - 1] = 0x22;
        let mut c2 = vec![0xB2u8; c2_len];
        c2[0] = 0x33;
        c2[c2_len - 1] = 0x44;
        let mut c3 = vec![0xC3u8; c3_len];
        c3[0] = 0x55;
        c3[c3_len - 1] = 0x66;

        let mut full_hasher = ring::digest::Context::new(&ring::digest::SHA256);
        full_hasher.update(&c1);
        full_hasher.update(&c2);
        full_hasher.update(&c3);
        let full_sha = sha256_context_hex(full_hasher);

        let c1_sha = sha256_hex(&c1);
        let c2_sha = sha256_hex(&c2);
        let c3_sha = sha256_hex(&c3);

        let chunk_dir = tmp.join("handoff_bundle").join("unsynced/chunks").join(&full_sha);
        fs::create_dir_all(&chunk_dir).unwrap();
        fs::create_dir_all(tmp.join("handoff_bundle/unsynced/compose/dep1")).unwrap();
        let small_manifest = br#"{"deployment_id":"dep1","volume":"wp_data"}"#;
        let small_sha = sha256_hex(small_manifest);
        fs::write(tmp.join("handoff_bundle/unsynced/compose/dep1/manifest.json"), small_manifest).unwrap();

        fs::File::create(chunk_dir.join("part-0000")).unwrap().write_all(&c1).unwrap();
        fs::File::create(chunk_dir.join("part-0001")).unwrap().write_all(&c2).unwrap();
        fs::File::create(chunk_dir.join("part-0002")).unwrap().write_all(&c3).unwrap();

        let p0_rel = format!("unsynced/chunks/{full_sha}/part-0000");
        let p1_rel = format!("unsynced/chunks/{full_sha}/part-0001");
        let p2_rel = format!("unsynced/chunks/{full_sha}/part-0002");
        let cm_rel = format!("unsynced/chunks/{full_sha}/chunk-manifest.json");

        let chunk_manifest_json = serde_json::to_vec(&json!({
            "schema_version": 1,
            "original_path": "unsynced/volumes/wp_data.tar",
            "total_bytes": total_len,
            "sha256": full_sha,
            "chunks": [
                { "path": p0_rel, "bytes": c1_len as u64, "sha256": c1_sha },
                { "path": p1_rel, "bytes": c2_len as u64, "sha256": c2_sha },
                { "path": p2_rel, "bytes": c3_len as u64, "sha256": c3_sha },
            ]
        }))
        .unwrap();
        let cm_sha = sha256_hex(&chunk_manifest_json);
        fs::write(chunk_dir.join("chunk-manifest.json"), &chunk_manifest_json).unwrap();

        let mut files_map = std::collections::BTreeMap::new();
        files_map.insert("unsynced/compose/dep1/manifest.json".into(), small_sha);
        files_map.insert(cm_rel.clone(), cm_sha);
        files_map.insert(p0_rel.clone(), c1_sha.clone());
        files_map.insert(p1_rel.clone(), c2_sha.clone());
        files_map.insert(p2_rel.clone(), c3_sha.clone());

        let handoff = FadeHandoffManifest {
            schema_version: 1,
            revocation_id: rev_id.clone(),
            workspace_id: ws_id,
            device_id: "dev_chunk_1".into(),
            member_id: dev_id,
            files: files_map.clone(),
        };
        let bundle_dir = tmp.join("handoff_bundle");
        fs::write(bundle_dir.join("handoff.json"), serde_json::to_vec(&handoff).unwrap()).unwrap();

        // Corrupt full stream sha in chunk-manifest -> MUST fail and roll back completely!
        let bad_cm = serde_json::to_vec(&json!({
            "schema_version": 1,
            "original_path": "unsynced/volumes/wp_data.tar",
            "total_bytes": total_len + 1,
            "sha256": full_sha,
            "chunks": [
                { "path": p0_rel, "bytes": c1_len as u64, "sha256": c1_sha },
                { "path": p1_rel, "bytes": c2_len as u64, "sha256": c2_sha },
                { "path": p2_rel, "bytes": c3_len as u64, "sha256": c3_sha },
            ]
        }))
        .unwrap();
        let bad_cm_sha = sha256_hex(&bad_cm);
        fs::write(chunk_dir.join("chunk-manifest.json"), &bad_cm).unwrap();
        let mut bad_files = files_map.clone();
        bad_files.insert(cm_rel.clone(), bad_cm_sha);
        let bad_handoff = FadeHandoffManifest { files: bad_files, ..handoff.clone() };
        fs::write(bundle_dir.join("handoff.json"), serde_json::to_vec(&bad_handoff).unwrap()).unwrap();
        assert!(state.accept_handoff(&bundle_dir).is_err());
        assert_eq!(
            state.conn.lock().unwrap()
                .query_row("SELECT COUNT(*) FROM org_handoff_files", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );

        // Restore valid chunk-manifest + handoff.json and import!
        fs::write(chunk_dir.join("chunk-manifest.json"), &chunk_manifest_json).unwrap();
        fs::write(bundle_dir.join("handoff.json"), serde_json::to_vec(&handoff).unwrap()).unwrap();
        let sig = state.accept_handoff(&bundle_dir).unwrap();
        assert!(handoff.verify_receipt(&state.public_key_b64(), &sig));
        assert_eq!(state.accept_handoff(&bundle_dir).unwrap(), sig);

        // Verify direct writer recovery
        let mut recovered_sink = Vec::new();
        let rec_sha = state
            .recover_handoff_asset_to_writer(&rev_id, "dev_chunk_1", "unsynced/volumes/wp_data.tar", &mut recovered_sink)
            .unwrap();
        assert_eq!(rec_sha, full_sha);
        assert_eq!(recovered_sink.len() as u64, total_len);
        assert_eq!(recovered_sink[0], 0x11);
        assert_eq!(recovered_sink[c1_len], 0x33);
        assert_eq!(recovered_sink[c1_len + c2_len + c3_len - 1], 0x66);
        drop(recovered_sink);

        // Verify revocations list includes batch summary & recoverable assets
        let rev_list: Value = client
            .get(format!("{base}/v1/org/revocations"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rev_list["revocations"][0]["handoff_batch_count"], 1);
        assert_eq!(rev_list["revocations"][0]["recoverable_assets"].as_array().unwrap().len(), 2);

        // Verify HTTP streaming recovery endpoint & RBAC
        let assets_res: Value = client
            .get(format!("{base}/v1/org/revocations/{rev_id}/handoff/assets"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(assets_res["assets"].as_array().unwrap().len(), 2);

        let mut resp = client
            .get(format!(
                "{base}/v1/org/revocations/{rev_id}/handoff/download?device_id=dev_chunk_1&path=unsynced/volumes/wp_data.tar"
            ))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("x-handoff-kind").unwrap(), "chunked");
        assert_eq!(resp.headers().get("x-content-sha256").unwrap().to_str().unwrap(), full_sha);
        let mut dl_hasher = ring::digest::Context::new(&ring::digest::SHA256);
        let mut dl_bytes = 0u64;
        while let Some(chunk) = resp.chunk().await.unwrap() {
            dl_bytes += chunk.len() as u64;
            dl_hasher.update(&chunk);
        }
        assert_eq!(dl_bytes, total_len);
        assert_eq!(sha256_context_hex(dl_hasher), full_sha);
    }

    #[tokio::test]
    async fn r16_multi_asset_rbac_policy_password_reset_and_per_device_progress() {
        let rng = SystemRandom::new();
        let cloud_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let cloud_kp = Ed25519KeyPair::from_pkcs8(cloud_pkcs8.as_ref()).unwrap();

        let (base, state, _tmp) = spawn_test_org_server("oinst_r16").await;
        *state.trusted_cloud_pubkey_b64.lock().unwrap() = Some(B64.encode(cloud_kp.public_key().as_ref()));
        let client = reqwest::Client::new();

        let lic = SignedOrgInstanceLicense::sign_with_keypair(
            OrgInstanceLicensePayload {
                schema_version: 1,
                license_id: "lic_r16".into(),
                order_id: "ord_r16".into(),
                org_instance_id: "oinst_r16".into(),
                organization_id: Some("org_r16".into()),
                plan_sku: "org_instance_annual".into(),
                buyer_grants_org_admin: false,
                issued_at: "2025-01-01T00:00:00Z".into(),
                expires_at: "2030-01-01T00:00:00Z".into(),
                seat_limit: None,
                included_features: vec![],
            },
            &cloud_kp,
        )
        .unwrap();
        assert_eq!(
            client
                .post(format!("{base}/v1/org/bootstrap"))
                .header("x-org-bootstrap-token", state.bootstrap_token.as_deref().unwrap())
                .json(&json!({
                    "organization_name": "R16 Org",
                    "organization_id": "org_r16",
                    "first_admin_login": "owner@r16.local",
                    "first_admin_password": "Password123!",
                    "first_admin_display_name": "R16 Owner",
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
            .json(&json!({"login_handle": "owner@r16.local", "password": "Password123!"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let owner_tok = owner_login["access_token"].as_str().unwrap().to_string();

        // 1. Offline policy accepts both ttl_hours and offline_lease_ttl_hours, rejects > 168h
        let pol_ok = client
            .post(format!("{base}/v1/org/policy/offline"))
            .bearer_auth(&owner_tok)
            .json(&json!({ "offline_allowed": true, "offline_lease_ttl_hours": 24 }))
            .send()
            .await
            .unwrap();
        assert_eq!(pol_ok.status(), StatusCode::OK);
        assert_eq!(
            client
                .post(format!("{base}/v1/org/policy/offline"))
                .bearer_auth(&owner_tok)
                .json(&json!({ "offline_allowed": true, "offline_lease_ttl_hours": 999 }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );

        // 2. Multi-asset creation (project, application, host_server, deployment, template)
        for payload in [
            json!({"asset_type": "project", "asset_id": "proj_pub", "display_name": "Public Meta Project"}),
            json!({"asset_type": "project", "asset_id": "proj_priv", "display_name": "Secret Project"}),
            json!({"asset_type": "application", "asset_id": "app_erp", "display_name": "Org ERP App"}),
            json!({"asset_type": "host_server", "asset_id": "host_prod", "display_name": "Prod Host 1"}),
            json!({"asset_type": "deployment", "asset_id": "dep_erp", "display_name": "ERP Prod Deploy", "host_id": "host_prod", "metadata": {"app_id": "app_erp"}}),
        ] {
            assert_eq!(
                client
                    .post(format!("{base}/v1/org/assets"))
                    .bearer_auth(&owner_tok)
                    .json(&payload)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
        }
        // Deployment without host_id must fail validation!
        assert_eq!(
            client
                .post(format!("{base}/v1/org/assets"))
                .bearer_auth(&owner_tok)
                .json(&json!({"asset_type": "deployment", "display_name": "Missing Host"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );

        // 3. Create viewer + invite, grant ONLY proj_pub to viewer -> verify fail-closed RBAC!
        let inv: Value = client
            .post(format!("{base}/v1/org/invitations"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "login_handle": "viewer@r16.local",
                "display_name": "Viewer User",
                "role": "viewer"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let inv_code = inv["invite_code"].as_str().unwrap().to_string();

        // Invitations listing masks raw invite_code
        let inv_list: Value = client
            .get(format!("{base}/v1/org/invitations"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(inv_list["invitations"].as_array().unwrap().len(), 1);
        assert!(inv_list["invitations"][0]["invite_code"].is_null());
        assert!(!inv_list["invitations"][0]["invite_code_preview"].as_str().unwrap().contains(&inv_code));

        let acc: Value = client
            .post(format!("{base}/v1/org/invitations/accept"))
            .json(&json!({"invite_code": inv_code, "password": "Password123!"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let viewer_id = acc["member"]["member_id"].as_str().unwrap().to_string();

        assert_eq!(
            client
                .put(format!("{base}/v1/org/members/{viewer_id}/grants"))
                .bearer_auth(&owner_tok)
                .json(&json!({"granted_project_ids": ["proj_pub"]}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        let viewer_login: Value = client
            .post(format!("{base}/v1/org/auth/login"))
            .json(&json!({"login_handle": "viewer@r16.local", "password": "Password123!"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let viewer_tok = viewer_login["access_token"].as_str().unwrap().to_string();

        // Viewer cannot mutate assets, policy, or invitations
        for (method, path, body) in [
            ("POST", "assets", json!({"asset_type":"project","display_name":"Denied"})),
            ("POST", "policy/offline", json!({"offline_allowed":false,"ttl_hours":1})),
            ("GET", "invitations", json!(null)),
        ] {
            let req = if method == "POST" {
                client.post(format!("{base}/v1/org/{path}")).bearer_auth(&viewer_tok).json(&body)
            } else {
                client.get(format!("{base}/v1/org/{path}")).bearer_auth(&viewer_tok)
            };
            assert_eq!(req.send().await.unwrap().status(), StatusCode::FORBIDDEN);
        }

        // Viewer sees ONLY proj_pub and ZERO privileged hosts/deployments/apps/templates!
        let viewer_assets: Value = client
            .get(format!("{base}/v1/org/assets"))
            .bearer_auth(&viewer_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(viewer_assets["projects"].as_array().unwrap().len(), 1);
        assert_eq!(viewer_assets["projects"][0]["asset_id"], "proj_pub");
        assert_eq!(viewer_assets["applications"].as_array().unwrap().len(), 0);
        assert_eq!(viewer_assets["deployments"].as_array().unwrap().len(), 0);
        assert_eq!(viewer_assets["hosts"].as_array().unwrap().len(), 0);
        assert_eq!(viewer_assets["templates"].as_array().unwrap().len(), 0);

        // 4. Password reset invalidates old sessions and allows new password login; 404 on missing member
        assert_eq!(
            client
                .post(format!("{base}/v1/org/members/mem_nonexistent/reset-password"))
                .bearer_auth(&owner_tok)
                .json(&json!({"new_password": "NewPassword456!"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/org/members/{viewer_id}/reset-password"))
                .bearer_auth(&owner_tok)
                .json(&json!({"new_password": "NewPassword456!"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .get(format!("{base}/v1/org/auth/me"))
                .bearer_auth(&viewer_tok)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/org/auth/login"))
                .json(&json!({"login_handle": "viewer@r16.local", "password": "Password123!"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/org/auth/login"))
                .json(&json!({"login_handle": "viewer@r16.local", "password": "NewPassword456!"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // 5. Per-device revocation progress (`pending_delivery`, `locked_retry_pending`, `cleaned_verified`)
        let dev_mem: Value = client
            .post(format!("{base}/v1/org/members"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "login_handle": "multi@r16.local",
                "display_name": "Multi Device",
                "password": "Password123!",
                "role": "developer"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let multi_id = dev_mem["member"]["member_id"].as_str().unwrap().to_string();

        for did in ["dev_r16_1", "dev_r16_2"] {
            let dl: Value = client
                .post(format!("{base}/v1/org/auth/login"))
                .json(&json!({"login_handle": "multi@r16.local", "password": "Password123!", "device_id": did}))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(
                client
                    .post(format!("{base}/v1/org/devices/register"))
                    .bearer_auth(dl["access_token"].as_str().unwrap())
                    .json(&json!({"device_id": did, "device_label": did, "platform_os": "macos"}))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
        }

        let rev_res: Value = client
            .post(format!("{base}/v1/org/revocations"))
            .bearer_auth(&owner_tok)
            .json(&json!({"member_id": multi_id, "trigger": "admin_remove_member", "reason": "Offboard"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let rev_id = rev_res["revocation"]["revocation_id"].as_str().unwrap().to_string();

        let r1: Value = client
            .get(format!("{base}/v1/org/revocations"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let receipts_0 = r1["revocations"][0]["device_receipts"].as_array().unwrap();
        assert_eq!(receipts_0.len(), 2);
        assert_eq!(receipts_0[0]["state"], "pending_delivery");
        assert_eq!(receipts_0[1]["state"], "pending_delivery");

        // Device 1 reports locked_retry_pending, Device 2 still pending_delivery
        assert_eq!(
            client
                .post(format!("{base}/v1/org/revocations/{rev_id}/receipt"))
                .json(&json!({
                    "device_id": "dev_r16_1",
                    "state": "locked_retry_pending",
                    "failed_asset_ids": ["proj_1"],
                    "last_failure_reason": "file locked"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let r2: Value = client
            .get(format!("{base}/v1/org/revocations"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let receipts_1 = r2["revocations"][0]["device_receipts"].as_array().unwrap();
        assert_eq!(receipts_1[0]["state"], "locked_retry_pending");
        assert_eq!(receipts_1[1]["state"], "pending_delivery");

        // Device 1 finishes -> overall still locked_retry_pending awaiting dev_r16_2
        assert_eq!(
            client
                .post(format!("{base}/v1/org/revocations/{rev_id}/receipt"))
                .json(&json!({"device_id": "dev_r16_1", "state": "cleaned_verified"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let r3: Value = client
            .get(format!("{base}/v1/org/revocations"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r3["revocations"][0]["state"], "locked_retry_pending");
        assert_eq!(r3["revocations"][0]["device_receipts"][0]["state"], "cleaned_verified");
        assert_eq!(r3["revocations"][0]["device_receipts"][1]["state"], "pending_delivery");

        // Device 2 finishes -> overall becomes cleaned_verified
        assert_eq!(
            client
                .post(format!("{base}/v1/org/revocations/{rev_id}/receipt"))
                .json(&json!({"device_id": "dev_r16_2", "state": "cleaned_verified"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let r4: Value = client
            .get(format!("{base}/v1/org/revocations"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r4["revocations"][0]["state"], "cleaned_verified");
    }

    #[test]
    fn org_db_user_version_migrates_from_zero_and_fails_closed_on_future_version() {
        let root = std::env::temp_dir().join(format!("org_uv_{}", Uuid::new_v4().simple()));
        let state = OrgServerState::open(&root, Some("oinst_uv")).unwrap();
        {
            let conn = state.conn.lock().unwrap();
            let uv: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
            assert_eq!(uv, CURRENT_ORG_DB_USER_VERSION);
            // Simulate legacy v0 schema
            conn.execute_batch("PRAGMA user_version = 0;").unwrap();
        }
        drop(state);

        let migrated = OrgServerState::open(&root, Some("oinst_uv")).unwrap();
        {
            let conn = migrated.conn.lock().unwrap();
            let uv: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
            assert_eq!(uv, CURRENT_ORG_DB_USER_VERSION);
            // Set future unsupported schema version
            conn.execute_batch(&format!("PRAGMA user_version = {};", CURRENT_ORG_DB_USER_VERSION + 1))
                .unwrap();
        }
        drop(migrated);

        let err = match OrgServerState::open(&root, Some("oinst_uv")) {
            Ok(_) => panic!("future user_version must fail closed"),
            Err(e) => e,
        };
        assert!(err.contains("user_version"), "unexpected error: {err}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn list_revocations_propagates_sqlite_errors_as_500() {
        let rng = SystemRandom::new();
        let cloud_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let cloud_kp = Ed25519KeyPair::from_pkcs8(cloud_pkcs8.as_ref()).unwrap();

        let (base, state, _tmp) = spawn_test_org_server("oinst_err500").await;
        *state.trusted_cloud_pubkey_b64.lock().unwrap() = Some(B64.encode(cloud_kp.public_key().as_ref()));
        let client = reqwest::Client::new();

        let lic = SignedOrgInstanceLicense::sign_with_keypair(
            OrgInstanceLicensePayload {
                schema_version: 1,
                license_id: "lic_500".into(),
                order_id: "ord_500".into(),
                org_instance_id: "oinst_err500".into(),
                organization_id: Some("org_500".into()),
                plan_sku: "org_instance_annual".into(),
                buyer_grants_org_admin: false,
                issued_at: "2025-01-01T00:00:00Z".into(),
                expires_at: "2030-01-01T00:00:00Z".into(),
                seat_limit: None,
                included_features: vec![],
            },
            &cloud_kp,
        )
        .unwrap();
        assert_eq!(
            client
                .post(format!("{base}/v1/org/bootstrap"))
                .header("x-org-bootstrap-token", state.bootstrap_token.as_deref().unwrap())
                .json(&json!({
                    "organization_name": "Err500 Org",
                    "organization_id": "org_500",
                    "first_admin_login": "owner@err500.local",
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
            .json(&json!({"login_handle": "owner@err500.local", "password": "Password123!"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let owner_tok = owner_login["access_token"].as_str().unwrap().to_string();

        let dev_mem: Value = client
            .post(format!("{base}/v1/org/members"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "login_handle": "dev@err500.local",
                "display_name": "Dev",
                "password": "Password123!",
                "role": "developer"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dev_id = dev_mem["member"]["member_id"].as_str().unwrap().to_string();

        assert_eq!(
            client
                .post(format!("{base}/v1/org/revocations"))
                .bearer_auth(&owner_tok)
                .json(&json!({"member_id": dev_id, "trigger": "admin_remove_member", "reason": "test"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // Drop subordinate receipt table to force SQLite failure on list_revocations
        {
            let conn = state.conn.lock().unwrap();
            conn.execute_batch("DROP TABLE org_revocation_receipts;").unwrap();
        }
        let resp = client
            .get(format!("{base}/v1/org/revocations"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn reset_password_and_register_asset_roll_back_atomically_on_audit_failure() {
        let rng = SystemRandom::new();
        let cloud_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let cloud_kp = Ed25519KeyPair::from_pkcs8(cloud_pkcs8.as_ref()).unwrap();

        let (base, state, _tmp) = spawn_test_org_server("oinst_tx").await;
        *state.trusted_cloud_pubkey_b64.lock().unwrap() = Some(B64.encode(cloud_kp.public_key().as_ref()));
        let client = reqwest::Client::new();

        let lic = SignedOrgInstanceLicense::sign_with_keypair(
            OrgInstanceLicensePayload {
                schema_version: 1,
                license_id: "lic_tx".into(),
                order_id: "ord_tx".into(),
                org_instance_id: "oinst_tx".into(),
                organization_id: Some("org_tx".into()),
                plan_sku: "org_instance_annual".into(),
                buyer_grants_org_admin: false,
                issued_at: "2025-01-01T00:00:00Z".into(),
                expires_at: "2030-01-01T00:00:00Z".into(),
                seat_limit: None,
                included_features: vec![],
            },
            &cloud_kp,
        )
        .unwrap();
        assert_eq!(
            client
                .post(format!("{base}/v1/org/bootstrap"))
                .header("x-org-bootstrap-token", state.bootstrap_token.as_deref().unwrap())
                .json(&json!({
                    "organization_name": "Tx Org",
                    "organization_id": "org_tx",
                    "first_admin_login": "owner@tx.local",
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
            .json(&json!({"login_handle": "owner@tx.local", "password": "Password123!"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let owner_tok = owner_login["access_token"].as_str().unwrap().to_string();

        let mem: Value = client
            .post(format!("{base}/v1/org/members"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "login_handle": "user@tx.local",
                "display_name": "User",
                "password": "OldPassword#123",
                "role": "developer"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let user_id = mem["member"]["member_id"].as_str().unwrap().to_string();
        let user_login: Value = client
            .post(format!("{base}/v1/org/auth/login"))
            .json(&json!({"login_handle": "user@tx.local", "password": "OldPassword#123"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let user_tok = user_login["access_token"].as_str().unwrap().to_string();

        {
            let conn = state.conn.lock().unwrap();
            conn.execute_batch(
                "CREATE TEMP TRIGGER reject_pw_audit BEFORE INSERT ON org_audit_logs
                 WHEN NEW.action='member.reset_password' BEGIN SELECT RAISE(ABORT,'audit_fail'); END;
                 CREATE TEMP TRIGGER reject_asset_audit BEFORE INSERT ON org_audit_logs
                 WHEN NEW.action='asset.register' BEGIN SELECT RAISE(ABORT,'audit_fail'); END;"
            )
            .unwrap();
        }

        // Password reset fails at audit -> password and existing session MUST remain rolled back!
        assert_eq!(
            client
                .post(format!("{base}/v1/org/members/{user_id}/reset-password"))
                .bearer_auth(&owner_tok)
                .json(&json!({"new_password": "NewPassword#456"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            client
                .get(format!("{base}/v1/org/auth/me"))
                .bearer_auth(&user_tok)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/org/auth/login"))
                .json(&json!({"login_handle": "user@tx.local", "password": "OldPassword#123"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // Asset registration fails at audit -> org_projects & org_assets MUST have 0 rows!
        assert_eq!(
            client
                .post(format!("{base}/v1/org/assets"))
                .bearer_auth(&owner_tok)
                .json(&json!({"asset_type": "project", "asset_id": "proj_tx", "display_name": "Rollback Proj"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/org/assets"))
                .bearer_auth(&owner_tok)
                .json(&json!({"asset_type": "application", "asset_id": "app_tx", "display_name": "Rollback App"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        let (proj_cnt, asset_cnt): (i64, i64) = {
            let conn = state.conn.lock().unwrap();
            (
                conn.query_row("SELECT COUNT(*) FROM org_projects", [], |r| r.get(0)).unwrap(),
                conn.query_row("SELECT COUNT(*) FROM org_assets", [], |r| r.get(0)).unwrap(),
            )
        };
        assert_eq!(proj_cnt, 0);
        assert_eq!(asset_cnt, 0);
    }

    #[tokio::test]
    async fn duplicate_relative_path_across_batches_recovers_by_sha256_and_latest_default() {
        use std::fs;
        use wpmmcc_protocol::FadeHandoffManifest;

        let rng = SystemRandom::new();
        let cloud_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let cloud_kp = Ed25519KeyPair::from_pkcs8(cloud_pkcs8.as_ref()).unwrap();

        let (base, state, tmp) = spawn_test_org_server("oinst_dup").await;
        *state.trusted_cloud_pubkey_b64.lock().unwrap() = Some(B64.encode(cloud_kp.public_key().as_ref()));
        let client = reqwest::Client::new();

        let lic = SignedOrgInstanceLicense::sign_with_keypair(
            OrgInstanceLicensePayload {
                schema_version: 1,
                license_id: "lic_dup".into(),
                order_id: "ord_dup".into(),
                org_instance_id: "oinst_dup".into(),
                organization_id: Some("org_dup".into()),
                plan_sku: "org_instance_annual".into(),
                buyer_grants_org_admin: false,
                issued_at: "2025-01-01T00:00:00Z".into(),
                expires_at: "2030-01-01T00:00:00Z".into(),
                seat_limit: None,
                included_features: vec![],
            },
            &cloud_kp,
        )
        .unwrap();
        assert_eq!(
            client
                .post(format!("{base}/v1/org/bootstrap"))
                .header("x-org-bootstrap-token", state.bootstrap_token.as_deref().unwrap())
                .json(&json!({
                    "organization_name": "Dup Org",
                    "organization_id": "org_dup",
                    "first_admin_login": "owner@dup.local",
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
            .json(&json!({"login_handle": "owner@dup.local", "password": "Password123!"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let owner_tok = owner_login["access_token"].as_str().unwrap().to_string();

        let dev_mem: Value = client
            .post(format!("{base}/v1/org/members"))
            .bearer_auth(&owner_tok)
            .json(&json!({
                "login_handle": "dev@dup.local",
                "display_name": "Dev",
                "password": "Password123!",
                "role": "developer"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dev_id = dev_mem["member"]["member_id"].as_str().unwrap().to_string();
        let dev_login: Value = client
            .post(format!("{base}/v1/org/auth/login"))
            .json(&json!({"login_handle": "dev@dup.local", "password": "Password123!", "device_id": "dev_dup_1"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            client
                .post(format!("{base}/v1/org/devices/register"))
                .bearer_auth(dev_login["access_token"].as_str().unwrap())
                .json(&json!({"device_id": "dev_dup_1", "device_label": "Dup", "platform_os": "macos"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let rev_res: Value = client
            .post(format!("{base}/v1/org/revocations"))
            .bearer_auth(&owner_tok)
            .json(&json!({"member_id": dev_id, "trigger": "admin_remove_member", "reason": "dup batches"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let rev_id = rev_res["revocation"]["revocation_id"].as_str().unwrap().to_string();
        let ws_id = rev_res["revocation"]["workspace_id"].as_str().unwrap().to_string();

        // Batch 1: direct file v1 + chunked asset v1 at unsynced/shared.bin
        let b1_dir = tmp.join("b1");
        let v1_direct = b"direct-v1-content";
        let v1_direct_sha = sha256_hex(v1_direct);
        let v1_chunk_bytes = b"chunked-v1-archive-payload";
        let v1_chunk_sha = sha256_hex(v1_chunk_bytes);
        let v1_cm = serde_json::to_vec(&json!({
            "schema_version": 1,
            "original_path": "unsynced/shared.tar",
            "total_bytes": v1_chunk_bytes.len() as u64,
            "sha256": v1_chunk_sha,
            "chunks": [{"path": format!("unsynced/chunks/{v1_chunk_sha}/part-0000"), "bytes": v1_chunk_bytes.len() as u64, "sha256": v1_chunk_sha}]
        })).unwrap();
        let v1_cm_sha = sha256_hex(&v1_cm);
        fs::create_dir_all(b1_dir.join(format!("unsynced/chunks/{v1_chunk_sha}"))).unwrap();
        fs::write(b1_dir.join("unsynced/report.bin"), v1_direct).unwrap();
        fs::write(b1_dir.join(format!("unsynced/chunks/{v1_chunk_sha}/part-0000")), v1_chunk_bytes).unwrap();
        fs::write(b1_dir.join(format!("unsynced/chunks/{v1_chunk_sha}/chunk-manifest.json")), &v1_cm).unwrap();
        let m1 = FadeHandoffManifest {
            schema_version: 1,
            revocation_id: rev_id.clone(),
            workspace_id: ws_id.clone(),
            device_id: "dev_dup_1".into(),
            member_id: dev_id.clone(),
            files: [
                ("unsynced/report.bin".into(), v1_direct_sha.clone()),
                (format!("unsynced/chunks/{v1_chunk_sha}/part-0000"), v1_chunk_sha.clone()),
                (format!("unsynced/chunks/{v1_chunk_sha}/chunk-manifest.json"), v1_cm_sha),
            ].into(),
        };
        fs::write(b1_dir.join("handoff.json"), serde_json::to_vec(&m1).unwrap()).unwrap();
        state.accept_handoff(&b1_dir).unwrap();

        // Batch 2: direct file v2 at unsynced/report.bin + direct file v2 overriding unsynced/shared.tar (direct->chunked reversal!)
        let b2_dir = tmp.join("b2");
        let v2_direct = b"direct-v2-updated-content";
        let v2_direct_sha = sha256_hex(v2_direct);
        let v2_shared_direct = b"shared-v2-now-small-direct";
        let v2_shared_sha = sha256_hex(v2_shared_direct);
        fs::create_dir_all(b2_dir.join("unsynced")).unwrap();
        fs::write(b2_dir.join("unsynced/report.bin"), v2_direct).unwrap();
        fs::write(b2_dir.join("unsynced/shared.tar"), v2_shared_direct).unwrap();
        let m2 = FadeHandoffManifest {
            schema_version: 1,
            revocation_id: rev_id.clone(),
            workspace_id: ws_id,
            device_id: "dev_dup_1".into(),
            member_id: dev_id,
            files: [
                ("unsynced/report.bin".into(), v2_direct_sha.clone()),
                ("unsynced/shared.tar".into(), v2_shared_sha.clone()),
            ].into(),
        };
        fs::write(b2_dir.join("handoff.json"), serde_json::to_vec(&m2).unwrap()).unwrap();
        state.accept_handoff(&b2_dir).unwrap();

        // Default download without sha256 MUST deterministically return latest (v2)!
        let latest_report = client
            .get(format!("{base}/v1/org/revocations/{rev_id}/handoff/download?device_id=dev_dup_1&path=unsynced/report.bin"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(latest_report.status(), StatusCode::OK);
        assert_eq!(latest_report.headers().get("x-content-sha256").unwrap().to_str().unwrap(), v2_direct_sha);
        assert_eq!(latest_report.bytes().await.unwrap().as_ref(), v2_direct);

        let latest_shared = client
            .get(format!("{base}/v1/org/revocations/{rev_id}/handoff/download?device_id=dev_dup_1&path=unsynced/shared.tar"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(latest_shared.status(), StatusCode::OK);
        assert_eq!(latest_shared.headers().get("x-handoff-kind").unwrap(), "direct");
        assert_eq!(latest_shared.bytes().await.unwrap().as_ref(), v2_shared_direct);

        // Explicit sha256 filter MUST recover exact historical v1 (both direct and chunked)!
        let old_report = client
            .get(format!("{base}/v1/org/revocations/{rev_id}/handoff/download?device_id=dev_dup_1&path=unsynced/report.bin&sha256={v1_direct_sha}"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(old_report.status(), StatusCode::OK);
        assert_eq!(old_report.bytes().await.unwrap().as_ref(), v1_direct);

        let old_shared = client
            .get(format!("{base}/v1/org/revocations/{rev_id}/handoff/download?device_id=dev_dup_1&path=unsynced/shared.tar&sha256={v1_chunk_sha}"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(old_shared.status(), StatusCode::OK);
        assert_eq!(old_shared.headers().get("x-handoff-kind").unwrap(), "chunked");
        assert_eq!(old_shared.bytes().await.unwrap().as_ref(), v1_chunk_bytes);
    }

    #[tokio::test]
    async fn t05_org_templates_query_filtering_pagination_and_total_visible() {
        let rng = SystemRandom::new();
        let cloud_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let cloud_kp = Ed25519KeyPair::from_pkcs8(cloud_pkcs8.as_ref()).unwrap();

        let (base, state, _tmp) = spawn_test_org_server("oinst_t05").await;
        *state.trusted_cloud_pubkey_b64.lock().unwrap() =
            Some(B64.encode(cloud_kp.public_key().as_ref()));
        let client = reqwest::Client::new();

        let lic = SignedOrgInstanceLicense::sign_with_keypair(
            OrgInstanceLicensePayload {
                schema_version: 1,
                license_id: "lic_t05".into(),
                order_id: "ord_t05".into(),
                org_instance_id: "oinst_t05".into(),
                organization_id: Some("org_t05".into()),
                plan_sku: "org_instance_annual".into(),
                buyer_grants_org_admin: false,
                issued_at: "2025-01-01T00:00:00Z".into(),
                expires_at: "2030-01-01T00:00:00Z".into(),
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
                    state.bootstrap_token.as_deref().unwrap()
                )
                .json(&json!({
                    "organization_name": "T05 Org",
                    "organization_id": "org_t05",
                    "first_admin_login": "owner@t05.local",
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
            .json(&json!({"login_handle": "owner@t05.local", "password": "Password123!"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let owner_tok = owner_login["access_token"].as_str().unwrap().to_string();

        for (tid, name, summary) in [
            ("tpl_t05_alpha", "Alpha Billing Starter", "Internal billing kit"),
            ("tpl_t05_beta", "Beta Analytics Pack", "BI dashboard starter"),
        ] {
            let resp = client
                .post(format!("{base}/v1/org/templates"))
                .bearer_auth(&owner_tok)
                .json(&json!({
                    "template_id": tid,
                    "name": name,
                    "resource_kind": "app_template",
                    "version": "1.0.0",
                    "summary": summary,
                    "visibility": "all_members",
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }

        // 1. Unmatched query + limit=1 MUST return 0 items!
        let miss: Value = client
            .get(format!("{base}/v1/org/templates?q=NoSuchTitle&limit=1"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(miss["templates"].as_array().unwrap().len(), 0);
        assert_eq!(miss["total_visible"], 0);
        assert_eq!(miss["has_more"], false);
        assert!(miss["next_cursor"].is_null());

        // 2. limit=1 MUST return at most 1 template with total_visible=2, has_more=true, next_cursor="1"!
        let page1: Value = client
            .get(format!("{base}/v1/org/templates?limit=1"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(page1["templates"].as_array().unwrap().len(), 1);
        assert_eq!(page1["total_visible"], 2);
        assert_eq!(page1["has_more"], true);
        let cur = page1["next_cursor"].as_str().unwrap().to_string();
        assert_eq!(cur, "1");
        let first_id = page1["templates"][0]["template_id"].as_str().unwrap().to_string();

        // 3. Follow cursor to page 2 -> returns remaining item with has_more=false
        let page2: Value = client
            .get(format!("{base}/v1/org/templates?limit=1&cursor={cur}"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(page2["templates"].as_array().unwrap().len(), 1);
        assert_eq!(page2["total_visible"], 2);
        assert_eq!(page2["has_more"], false);
        assert!(page2["next_cursor"].is_null());
        let second_id = page2["templates"][0]["template_id"].as_str().unwrap().to_string();
        assert_ne!(first_id, second_id);

        // 4. Case-insensitive substring query matches exact subset
        let hit: Value = client
            .get(format!("{base}/v1/org/templates?q=BILLING"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(hit["total_visible"], 1);
        assert_eq!(hit["templates"][0]["template_id"], "tpl_t05_alpha");
    }
}
