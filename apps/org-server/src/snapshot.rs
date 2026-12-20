use super::*;
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::time::Instant;
use serde::{Deserialize, Serialize};
use wpmmcc_pm_engine::fs_atomic::{
    AtomicWriteOptions, SymlinkPolicy, atomic_write_bytes_with_options,
};

type SnapshotResult<T> = Result<T, Box<dyn std::error::Error>>;

pub(super) struct Snapshot {
    pub sha256: String,
    pub size: u64,
    pub projects: i64,
    pub templates: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreSetArtifactEntry {
    pub template_id: String,
    pub version: String,
    pub logical_key: String,
    pub bundle_rel_path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreSetMissingArtifact {
    pub template_id: String,
    pub version: String,
    pub storage_location: String,
    pub expected_sha256: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreSetManifest {
    pub schema_version: u32,
    pub backup_kind: String,
    pub set_id: String,
    pub org_instance_id: String,
    pub organization_id: String,
    pub created_at: String,
    pub db_filename: String,
    pub db_sha256: String,
    pub db_size_bytes: u64,
    pub projects_count: i64,
    pub templates_count: i64,
    pub artifacts: Vec<RestoreSetArtifactEntry>,
    pub missing_source_artifacts: Vec<RestoreSetMissingArtifact>,
    pub includes_template_artifacts: bool,
    pub includes_vault_unseal_material: bool,
    pub unseal_key_source: String,
    pub unseal_key_fingerprint: String,
    pub disaster_recovery_complete: bool,
}

#[derive(Debug, Clone)]
pub struct RestoreSetBundle {
    pub bundle_dir: PathBuf,
    pub manifest: RestoreSetManifest,
}

#[derive(Debug, Clone, Default)]
pub struct RestoreSetIsolatedOptions {
    pub expected_set_id: Option<String>,
    pub expected_org_instance_id: Option<String>,
    pub expected_organization_id: Option<String>,
    pub unseal_key_verified: Option<bool>,
    pub unseal_key_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreSetVerificationReport {
    pub ok: bool,
    pub set_id: String,
    pub restore_dir: String,
    pub db_ok: bool,
    pub artifacts_verified: usize,
    pub missing_artifacts: Vec<Value>,
    pub integrity_errors: Vec<Value>,
    pub unseal_ready: bool,
    pub cutover_blocked: bool,
    pub cutover_block_reasons: Vec<String>,
    pub restore_duration_ms: u64,
    pub switched: bool,
    pub backup_kind: String,
    pub includes_template_artifacts: bool,
    pub includes_vault_unseal_material: bool,
    pub disaster_recovery_complete: bool,
}

fn private_directory(path: &Path) -> SnapshotResult<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    Ok(())
}

fn ensure_private_dir_all(path: &Path) -> SnapshotResult<()> {
    if !path.try_exists()? {
        fs::create_dir_all(path)?;
    }
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!("invalid private directory: {}", path.display()).into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn digest(path: &Path) -> SnapshotResult<String> {
    let mut file = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn copy_and_hash_atomic(src: &Path, dst: &Path) -> Result<(String, u64), String> {
    let src_meta = fs::symlink_metadata(src).map_err(|e| format!("stat source failed: {e}"))?;
    if src_meta.file_type().is_symlink() || !src_meta.is_file() {
        return Err("source artifact must be a regular non-symlink file".to_string());
    }
    let parent = dst
        .parent()
        .ok_or_else(|| "destination artifact path has no parent".to_string())?;
    let tmp_path = parent.join(format!(".tmp_{}", Uuid::new_v4().simple()));
    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let mut out = open_opts
        .open(&tmp_path)
        .map_err(|e| format!("create temp artifact copy failed: {e}"))?;
    let mut input = fs::File::open(src).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("open source artifact failed: {e}")
    })?;
    let mut hash = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total: u64 = 0;
    loop {
        let n = match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                drop(out);
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("read source artifact failed: {e}"));
            }
        };
        if let Err(e) = out.write_all(&buf[..n]) {
            drop(out);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("write artifact copy failed: {e}"));
        }
        hash.update(&buf[..n]);
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| "artifact byte count overflow".to_string())?;
    }
    if let Err(e) = out.sync_all() {
        drop(out);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("sync artifact copy failed: {e}"));
    }
    drop(out);

    let sha = format!("{:x}", hash.finalize());
    if dst.exists() || fs::hard_link(&tmp_path, dst).is_ok() {
        let _ = fs::remove_file(&tmp_path);
    } else if let Err(e) = fs::rename(&tmp_path, dst) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("promote artifact copy failed: {e}"));
    }
    Ok((sha, total))
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn unseal_fp_from_env_str(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"wpmmcc-unseal-fp-v1:env:");
    hasher.update(raw.trim().as_bytes());
    format!("{:x}", hasher.finalize())
}

fn unseal_fp_from_file_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"wpmmcc-unseal-fp-v1:file:");
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn compute_unseal_key_fingerprint(state: &OrgServerState) -> (String, String) {
    if let Ok(raw_env) = std::env::var("ORG_VAULT_MASTER_KEY") {
        let trimmed = raw_env.trim();
        if !trimmed.is_empty() {
            return (
                "env_master_key".to_string(),
                unseal_fp_from_env_str(trimmed),
            );
        }
    }
    let key_path = state.data_dir.join("org-vault-signing.key");
    if let Ok(meta) = fs::symlink_metadata(&key_path)
        && !meta.file_type().is_symlink()
        && meta.is_file()
        && let Ok(bytes) = fs::read(&key_path)
    {
        let zeroized = vault::ZeroizingBytes::new(bytes);
        return (
            "sealed_signing_key_file".to_string(),
            unseal_fp_from_file_bytes(zeroized.as_slice()),
        );
    }
    (
        "instance_signing_key".to_string(),
        unseal_fp_from_file_bytes(state.vault_signing_pkcs8.as_slice()),
    )
}

fn check(db: &Connection, instance: &str, organization: &str) -> SnapshotResult<()> {
    let integrity: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    let violations: i64 =
        db.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r.get(0))?;
    let matching: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM org_singleton WHERE singleton_id=1
         AND org_instance_id=?1 AND organization_id=?2)",
        params![instance, organization],
        |r| r.get(0),
    )?;
    if integrity != "ok" || violations != 0 || !matching {
        return Err("snapshot database integrity or organization mismatch".into());
    }
    Ok(())
}

fn ensure_template_additive_columns_on_db(db: &Connection) -> Result<(), String> {
    let ensure_col = |col: &str, def: &str| -> Result<(), String> {
        let mut stmt = db
            .prepare("PRAGMA table_info(org_templates)")
            .map_err(|e| e.to_string())?;
        let exists = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .any(|n| n == col);
        drop(stmt);
        if !exists {
            db.execute_batch(&format!("ALTER TABLE org_templates ADD COLUMN {col} {def};"))
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    };
    ensure_col("published_version", "TEXT")?;
    ensure_col("published_sha256", "TEXT")?;
    ensure_col("published_storage_location", "TEXT")?;
    ensure_col("published_size_bytes", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_col("published_signature_b64", "TEXT")?;
    ensure_col("published_signer_public_key_b64", "TEXT")?;
    ensure_col("metadata_revision", "INTEGER NOT NULL DEFAULT 1")?;
    ensure_col("filename", "TEXT")?;
    Ok(())
}

impl OrgServerState {
    pub(super) fn create_snapshot(
        &self,
        conn: &Connection,
        id: &str,
        organization: &str,
    ) -> SnapshotResult<Snapshot> {
        let dir = self.data_dir.join("snapshots");
        if !dir.try_exists()? {
            private_directory(&dir)?;
        }
        if !fs::symlink_metadata(&dir)?.is_dir() {
            return Err("invalid snapshot directory".into());
        }
        let batch = dir.join(id);
        private_directory(&batch)?;
        let db_path = batch.join("org-server.sqlite");
        // VACUUM INTO includes committed WAL pages; copying the open main file alone would not.
        conn.execute(
            "VACUUM INTO ?1",
            [db_path.to_str().ok_or("invalid snapshot path")?],
        )?;
        let db = Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA secure_delete=ON; DELETE FROM org_sessions;",
        )?;
        check(&db, &self.org_instance_id, organization)?;
        let projects = db.query_row("SELECT COUNT(*) FROM org_projects", [], |r| r.get(0))?;
        let templates = db.query_row("SELECT COUNT(*) FROM org_templates", [], |r| r.get(0))?;
        db.close().map_err(|(_, err)| err)?;
        let file = fs::OpenOptions::new().write(true).open(&db_path)?;
        file.sync_all()?;
        Ok(Snapshot {
            sha256: digest(&db_path)?,
            size: file.metadata()?.len(),
            projects,
            templates,
        })
    }

    pub fn restore_snapshot(
        source: &Path,
        destination: &Path,
        expected_hash: &str,
        instance: &str,
        organization: &str,
    ) -> SnapshotResult<()> {
        if !fs::symlink_metadata(source)?.is_file()
            || expected_hash.len() != 64
            || digest(source)? != expected_hash
            || instance.trim().is_empty()
            || organization.trim().is_empty()
        {
            return Err("invalid backup or missing identity".into());
        }
        // Never open or replace an existing server directory, even if it looks empty.
        private_directory(destination)?;
        let pending = destination.join("restore.pending");
        let mut input = fs::File::open(source)?;
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&pending)?;
        std::io::copy(&mut input, &mut output)?;
        output.sync_all()?;
        drop(output);
        if digest(&pending)? != expected_hash {
            return Err("restored bytes do not match backup".into());
        }
        let db = Connection::open_with_flags(&pending, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        check(&db, instance, organization)?;
        let sessions: i64 = db.query_row("SELECT count(*) FROM org_sessions", [], |r| r.get(0))?;
        if sessions != 0 {
            return Err("snapshot contains active sessions".into());
        }
        db.close().map_err(|(_, err)| err)?;
        fs::hard_link(&pending, destination.join("org-server.sqlite"))?;
        fs::remove_file(pending)?;
        Ok(())
    }

    /// D06: Create a complete Disaster Recovery Restore Set bundle under
    /// `<data_dir>/restore-sets/<set_id>/` containing:
    /// - `org-server.sqlite` (`VACUUM INTO`, sessions cleared)
    /// - `artifacts/<sha256>.pkg` (independent verified copies of all locally stored template archives)
    /// - `manifest.json` (digests, artifact list, missing source list, salted `unseal_key_fingerprint`,
    ///   strictly ZERO plaintext master keys or signing private keys!)
    pub fn create_restore_set(
        &self,
        conn: &Connection,
        set_id: &str,
        organization: &str,
    ) -> Result<RestoreSetBundle, String> {
        let root = self.data_dir.join("restore-sets");
        ensure_private_dir_all(&root).map_err(|e| e.to_string())?;
        let bundle_dir = root.join(set_id);
        private_directory(&bundle_dir).map_err(|e| e.to_string())?;
        let artifacts_dir = bundle_dir.join("artifacts");
        private_directory(&artifacts_dir).map_err(|e| e.to_string())?;

        // 1. Consistent SQLite snapshot with sessions cleared
        let db_path = bundle_dir.join("org-server.sqlite");
        conn.execute(
            "VACUUM INTO ?1",
            [db_path.to_str().ok_or("invalid restore-set db path")?],
        )
        .map_err(|e| format!("VACUUM INTO failed: {e}"))?;
        let db = Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(|e| e.to_string())?;
        db.execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA secure_delete=ON; DELETE FROM org_sessions;",
        )
        .map_err(|e| e.to_string())?;
        check(&db, &self.org_instance_id, organization).map_err(|e| e.to_string())?;
        ensure_template_additive_columns_on_db(&db)?;

        let projects_count: i64 = db
            .query_row("SELECT COUNT(*) FROM org_projects", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let templates_count: i64 = db
            .query_row("SELECT COUNT(*) FROM org_templates", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;

        // 2. Collect ALL locally stored template artifacts referenced in the snapshot DB
        let mut refs: Vec<(String, String, String, String)> = Vec::new();
        let mut seen_refs: HashSet<(String, String, String)> = HashSet::new();
        {
            let mut stmt = db
                .prepare(
                    "SELECT template_id, latest_version, storage_backend, storage_location, archive_sha256,
                            published_version, published_storage_location, published_sha256, revisions_json
                     FROM org_templates",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, String>(8)?,
                    ))
                })
                .map_err(|e| e.to_string())?;

            for row_res in rows {
                let (tid, latest_ver, backend, loc, sha, pub_ver, pub_loc, pub_sha, revs_raw) =
                    row_res.map_err(|e| e.to_string())?;

                let mut push_ref = |ver: &str, path: &str, expected_sha: &str| {
                    if path.trim().is_empty()
                        || path.starts_with("s3://")
                        || expected_sha.trim().is_empty()
                    {
                        return;
                    }
                    let key = (tid.clone(), ver.to_string(), expected_sha.to_string());
                    if seen_refs.insert(key) {
                        refs.push((
                            tid.clone(),
                            ver.to_string(),
                            path.to_string(),
                            expected_sha.to_string(),
                        ));
                    }
                };

                if let Ok(revs) = serde_json::from_str::<Vec<Value>>(&revs_raw) {
                    for rv in &revs {
                        let rv_backend = rv
                            .get("storage_backend")
                            .and_then(Value::as_str)
                            .unwrap_or(&backend);
                        if rv_backend == "org_s3_oss" {
                            continue;
                        }
                        if let (Some(v), Some(p), Some(s)) = (
                            rv.get("version").and_then(Value::as_str),
                            rv.get("storage_location").and_then(Value::as_str),
                            rv.get("sha256").and_then(Value::as_str),
                        ) {
                            push_ref(v, p, s);
                        }
                    }
                }
                if backend != "org_s3_oss" {
                    if let (Some(p), Some(s)) = (loc.as_deref(), sha.as_deref()) {
                        push_ref(&latest_ver, p, s);
                    }
                    if let (Some(pv), Some(p), Some(s)) =
                        (pub_ver.as_deref(), pub_loc.as_deref(), pub_sha.as_deref())
                    {
                        push_ref(pv, p, s);
                    }
                }
            }
        }

        db.close().map_err(|(_, e)| e.to_string())?;
        let db_file = fs::OpenOptions::new()
            .write(true)
            .open(&db_path)
            .map_err(|e| e.to_string())?;
        db_file.sync_all().map_err(|e| e.to_string())?;
        let db_size_bytes = db_file.metadata().map_err(|e| e.to_string())?.len();
        drop(db_file);
        let db_sha256 = digest(&db_path).map_err(|e| e.to_string())?;

        // 3. Independently copy & SHA-256 verify each artifact into `<bundle_dir>/artifacts/<sha256>.pkg`
        let mut artifacts = Vec::new();
        let mut missing_source_artifacts = Vec::new();
        let mut copied_shas: std::collections::HashMap<String, u64> =
            std::collections::HashMap::new();

        for (tid, ver, src_loc, expected_sha) in refs {
            if !is_valid_sha256_hex(&expected_sha) {
                missing_source_artifacts.push(RestoreSetMissingArtifact {
                    template_id: tid,
                    version: ver,
                    storage_location: src_loc,
                    expected_sha256: expected_sha,
                    reason: "invalid_expected_sha256".to_string(),
                });
                continue;
            }
            if let Some(&already_size) = copied_shas.get(&expected_sha) {
                artifacts.push(RestoreSetArtifactEntry {
                    template_id: tid,
                    version: ver,
                    logical_key: format!("templates/objects/{expected_sha}.pkg"),
                    bundle_rel_path: format!("artifacts/{expected_sha}.pkg"),
                    sha256: expected_sha,
                    size_bytes: already_size,
                });
                continue;
            }
            let src_path = Path::new(&src_loc);
            if !src_path.exists() {
                missing_source_artifacts.push(RestoreSetMissingArtifact {
                    template_id: tid,
                    version: ver,
                    storage_location: src_loc,
                    expected_sha256: expected_sha,
                    reason: "missing_source_file".to_string(),
                });
                continue;
            }
            let dst_path = artifacts_dir.join(format!("{expected_sha}.pkg"));
            match copy_and_hash_atomic(src_path, &dst_path) {
                Ok((actual_sha, actual_size)) if actual_sha == expected_sha => {
                    copied_shas.insert(expected_sha.clone(), actual_size);
                    artifacts.push(RestoreSetArtifactEntry {
                        template_id: tid,
                        version: ver,
                        logical_key: format!("templates/objects/{expected_sha}.pkg"),
                        bundle_rel_path: format!("artifacts/{expected_sha}.pkg"),
                        sha256: expected_sha,
                        size_bytes: actual_size,
                    });
                }
                Ok((actual_sha, _)) => {
                    let _ = fs::remove_file(&dst_path);
                    missing_source_artifacts.push(RestoreSetMissingArtifact {
                        template_id: tid,
                        version: ver,
                        storage_location: src_loc,
                        expected_sha256: expected_sha,
                        reason: format!("source_sha256_mismatch:{actual_sha}"),
                    });
                }
                Err(reason) => {
                    missing_source_artifacts.push(RestoreSetMissingArtifact {
                        template_id: tid,
                        version: ver,
                        storage_location: src_loc,
                        expected_sha256: expected_sha,
                        reason,
                    });
                }
            }
        }

        // 4. Compute salted unseal key fingerprint (NEVER writes plaintext master key or private key!)
        let (unseal_key_source, unseal_key_fingerprint) = compute_unseal_key_fingerprint(self);
        let now = self.now_rfc3339();
        let manifest = RestoreSetManifest {
            schema_version: 1,
            backup_kind: "disaster_recovery_restore_set".to_string(),
            set_id: set_id.to_string(),
            org_instance_id: self.org_instance_id.clone(),
            organization_id: organization.to_string(),
            created_at: now,
            db_filename: "org-server.sqlite".to_string(),
            db_sha256,
            db_size_bytes,
            projects_count,
            templates_count,
            artifacts,
            disaster_recovery_complete: missing_source_artifacts.is_empty(),
            missing_source_artifacts,
            includes_template_artifacts: true,
            includes_vault_unseal_material: false,
            unseal_key_source,
            unseal_key_fingerprint,
        };

        // 5. Atomic write `manifest.json` (`0o600`, temp + fsync + rename)
        let manifest_bytes =
            serde_json::to_vec_pretty(&manifest).map_err(|e| format!("serialize manifest: {e}"))?;
        let manifest_path = bundle_dir.join("manifest.json");
        let write_opts = AtomicWriteOptions {
            mode: Some(0o600),
            inherit_existing_mode: false,
            symlink_policy: SymlinkPolicy::RejectSymlink,
            sync_all: true,
        };
        atomic_write_bytes_with_options(&manifest_path, &manifest_bytes, &write_opts)
            .map_err(|e| format!("atomic write manifest.json failed: {e}"))?;

        Ok(RestoreSetBundle {
            bundle_dir,
            manifest,
        })
    }

    pub(super) fn pack_restore_set_tar_gz(
        bundle_dir: &Path,
        dest_tar_gz: &Path,
    ) -> Result<(String, u64), String> {
        let mut open_opts = fs::OpenOptions::new();
        open_opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.mode(0o600);
        }
        let out_file = open_opts
            .open(dest_tar_gz)
            .map_err(|e| format!("create restore-set tar.gz failed: {e}"))?;
        let enc = flate2::write::GzEncoder::new(out_file, flate2::Compression::default());
        let mut builder = tar::Builder::new(enc);

        for name in ["manifest.json", "org-server.sqlite"] {
            let p = bundle_dir.join(name);
            if p.is_file() {
                builder
                    .append_path_with_name(&p, name)
                    .map_err(|e| format!("pack {name} into tar.gz failed: {e}"))?;
            }
        }
        let artifacts_dir = bundle_dir.join("artifacts");
        if artifacts_dir.is_dir() {
            let mut entries: Vec<PathBuf> = fs::read_dir(&artifacts_dir)
                .map_err(|e| format!("read artifacts dir failed: {e}"))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect();
            entries.sort();
            for art_path in entries {
                if let Some(fname) = art_path.file_name().and_then(|s| s.to_str()) {
                    builder
                        .append_path_with_name(&art_path, format!("artifacts/{fname}"))
                        .map_err(|e| format!("pack artifact {fname} failed: {e}"))?;
                }
            }
        }
        let enc = builder
            .into_inner()
            .map_err(|e| format!("finalize tar stream failed: {e}"))?;
        let out_file = enc
            .finish()
            .map_err(|e| format!("finalize gzip stream failed: {e}"))?;
        out_file
            .sync_all()
            .map_err(|e| format!("sync tar.gz failed: {e}"))?;
        let size = out_file
            .metadata()
            .map_err(|e| format!("stat tar.gz failed: {e}"))?
            .len();
        drop(out_file);
        let sha = digest(dest_tar_gz).map_err(|e| format!("hash tar.gz failed: {e}"))?;
        Ok((sha, size))
    }

    /// D06: Restore a Disaster Recovery Restore Set into a brand-new isolated directory,
    /// independently restoring `org-server.sqlite` + ALL `artifacts/<sha256>.pkg` into
    /// `<dest>/templates/objects/<sha256>.pkg`, remapping EVERY `storage_location` inside the
    /// restored SQLite DB, verifying every artifact & unseal key fingerprint, and HARD-BLOCKING
    /// cutover (`cutover_blocked: true`) on any missing artifact, integrity error, DB failure,
    /// or unverified unseal key!
    pub fn restore_restore_set_isolated(
        bundle_dir: &Path,
        destination: &Path,
        opts: &RestoreSetIsolatedOptions,
    ) -> Result<RestoreSetVerificationReport, String> {
        let started = Instant::now();

        let bundle_meta = fs::symlink_metadata(bundle_dir)
            .map_err(|e| format!("restore-set bundle directory not accessible: {e}"))?;
        if bundle_meta.file_type().is_symlink() || !bundle_meta.is_dir() {
            return Err("restore-set bundle path must be a non-symlink directory".to_string());
        }

        let manifest_path = bundle_dir.join("manifest.json");
        let manifest_meta = fs::symlink_metadata(&manifest_path)
            .map_err(|e| format!("restore-set manifest.json missing: {e}"))?;
        if manifest_meta.file_type().is_symlink() || !manifest_meta.is_file() {
            return Err("restore-set manifest.json must be a regular non-symlink file".to_string());
        }
        let manifest_raw =
            fs::read_to_string(&manifest_path).map_err(|e| format!("read manifest.json: {e}"))?;
        let manifest: RestoreSetManifest = serde_json::from_str(&manifest_raw)
            .map_err(|e| format!("invalid manifest.json: {e}"))?;

        if manifest.org_instance_id.trim().is_empty()
            || manifest.organization_id.trim().is_empty()
            || manifest.set_id.trim().is_empty()
        {
            return Err("manifest.json missing required org identity fields".to_string());
        }
        if let Some(ref exp_id) = opts.expected_set_id
            && manifest.set_id != *exp_id
        {
            return Err(format!(
                "restore set_id mismatch: expected={exp_id}, manifest={}",
                manifest.set_id
            ));
        }
        if let Some(ref exp_inst) = opts.expected_org_instance_id
            && manifest.org_instance_id != *exp_inst
        {
            return Err(format!(
                "org_instance_id mismatch: expected={exp_inst}, manifest={}",
                manifest.org_instance_id
            ));
        }
        if let Some(ref exp_org) = opts.expected_organization_id
            && manifest.organization_id != *exp_org
        {
            return Err(format!(
                "organization_id mismatch: expected={exp_org}, manifest={}",
                manifest.organization_id
            ));
        }

        // Never open or replace an existing server directory!
        private_directory(destination)
            .map_err(|e| format!("failed to create isolated destination directory: {e}"))?;
        let dest_abs = fs::canonicalize(destination).unwrap_or_else(|_| destination.to_path_buf());

        let mut missing_artifacts: Vec<Value> = Vec::new();
        let mut integrity_errors: Vec<Value> = Vec::new();
        let mut cutover_block_reasons: Vec<String> = Vec::new();

        for m in &manifest.missing_source_artifacts {
            missing_artifacts.push(json!({
                "template_id": m.template_id,
                "version": m.version,
                "expected_sha256": m.expected_sha256,
                "reason": format!("missing_at_backup_time:{}", m.reason),
            }));
        }

        // 1. Restore & verify SQLite database
        let src_db = bundle_dir.join(&manifest.db_filename);
        let restored_db_path = dest_abs.join("org-server.sqlite");
        let mut db_ok = true;
        if !is_valid_sha256_hex(&manifest.db_sha256) {
            db_ok = false;
            integrity_errors.push(json!({
                "component": "database",
                "reason": "invalid_manifest_db_sha256",
            }));
        } else {
            match copy_and_hash_atomic(&src_db, &restored_db_path) {
                Ok((actual_db_sha, _)) if actual_db_sha == manifest.db_sha256 => {
                    match Connection::open_with_flags(
                        &restored_db_path,
                        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
                    ) {
                        Ok(db) => {
                            if let Err(e) =
                                check(&db, &manifest.org_instance_id, &manifest.organization_id)
                            {
                                db_ok = false;
                                integrity_errors.push(json!({
                                    "component": "database",
                                    "reason": format!("db_check_failed: {e}"),
                                }));
                            } else {
                                let sessions: i64 = db
                                    .query_row("SELECT count(*) FROM org_sessions", [], |r| {
                                        r.get(0)
                                    })
                                    .unwrap_or(1);
                                if sessions != 0 {
                                    db_ok = false;
                                    integrity_errors.push(json!({
                                        "component": "database",
                                        "reason": "snapshot_contains_active_sessions",
                                    }));
                                }
                            }
                            let _ = db.close();
                        }
                        Err(e) => {
                            db_ok = false;
                            integrity_errors.push(json!({
                                "component": "database",
                                "reason": format!("open_restored_db_failed: {e}"),
                            }));
                        }
                    }
                }
                Ok((actual_db_sha, _)) => {
                    db_ok = false;
                    let _ = fs::remove_file(&restored_db_path);
                    integrity_errors.push(json!({
                        "component": "database",
                        "expected_sha256": manifest.db_sha256,
                        "actual_sha256": actual_db_sha,
                        "reason": "db_sha256_mismatch",
                    }));
                }
                Err(reason) => {
                    db_ok = false;
                    integrity_errors.push(json!({
                        "component": "database",
                        "reason": reason,
                    }));
                }
            }
        }

        // 2. Restore & verify EVERY template artifact into `<dest>/templates/objects/<sha256>.pkg`
        let dest_objects_dir = dest_abs.join("templates").join("objects");
        ensure_private_dir_all(&dest_objects_dir).map_err(|e| e.to_string())?;
        let mut verified_shas: HashSet<String> = HashSet::new();
        let mut artifacts_verified = 0usize;

        for art in &manifest.artifacts {
            if !is_valid_sha256_hex(&art.sha256) {
                integrity_errors.push(json!({
                    "template_id": art.template_id,
                    "version": art.version,
                    "expected_sha256": art.sha256,
                    "reason": "invalid_manifest_artifact_sha256",
                }));
                continue;
            }
            let src_art = bundle_dir.join("artifacts").join(format!("{}.pkg", art.sha256));
            let dst_art = dest_objects_dir.join(format!("{}.pkg", art.sha256));

            if verified_shas.contains(&art.sha256) && dst_art.is_file() {
                artifacts_verified += 1;
                continue;
            }
            match fs::symlink_metadata(&src_art) {
                Err(_) => {
                    missing_artifacts.push(json!({
                        "template_id": art.template_id,
                        "version": art.version,
                        "sha256": art.sha256,
                        "logical_key": art.logical_key,
                        "reason": "missing_in_bundle",
                    }));
                    continue;
                }
                Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
                    integrity_errors.push(json!({
                        "template_id": art.template_id,
                        "version": art.version,
                        "sha256": art.sha256,
                        "reason": "bundle_artifact_not_regular_file",
                    }));
                    continue;
                }
                Ok(_) => {}
            }

            match copy_and_hash_atomic(&src_art, &dst_art) {
                Ok((actual_sha, actual_size))
                    if actual_sha == art.sha256 && actual_size == art.size_bytes =>
                {
                    verified_shas.insert(art.sha256.clone());
                    artifacts_verified += 1;
                }
                Ok((actual_sha, actual_size)) => {
                    let _ = fs::remove_file(&dst_art);
                    integrity_errors.push(json!({
                        "template_id": art.template_id,
                        "version": art.version,
                        "expected_sha256": art.sha256,
                        "actual_sha256": actual_sha,
                        "expected_size": art.size_bytes,
                        "actual_size": actual_size,
                        "reason": "artifact_sha256_or_size_mismatch",
                    }));
                }
                Err(reason) => {
                    integrity_errors.push(json!({
                        "template_id": art.template_id,
                        "version": art.version,
                        "expected_sha256": art.sha256,
                        "reason": reason,
                    }));
                }
            }
        }

        // 3. Remap EVERY `storage_location` in `org_templates` & `revisions_json` inside restored SQLite!
        let mut restored_signing_pkcs8: Option<vault::ZeroizingBytes> = None;
        if db_ok {
            let mut db = Connection::open_with_flags(
                &restored_db_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
            )
            .map_err(|e| format!("open restored db for remap: {e}"))?;
            ensure_template_additive_columns_on_db(&db)?;

            // Capture signing_pkcs8 from restored org_singleton for unseal fingerprint check
            if let Ok(mut pkcs8_b64) = db.query_row(
                "SELECT signing_pkcs8_b64 FROM org_singleton WHERE singleton_id = 1",
                [],
                |r| r.get::<_, String>(0),
            ) {
                if let Ok(bytes) = B64.decode(&pkcs8_b64) {
                    restored_signing_pkcs8 = Some(vault::ZeroizingBytes::new(bytes));
                }
                vault::wipe_string_in_place(&mut pkcs8_b64);
            }

            let tx = db
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| format!("start remap tx: {e}"))?;
            struct RemapRow {
                template_id: String,
                storage_backend: String,
                storage_location: Option<String>,
                archive_sha256: Option<String>,
                published_storage_location: Option<String>,
                published_sha256: Option<String>,
                revisions_json: String,
            }
            let rows: Vec<RemapRow> = {
                let mut stmt = tx
                    .prepare(
                        "SELECT template_id, storage_backend, storage_location, archive_sha256,
                                published_storage_location, published_sha256, revisions_json
                         FROM org_templates",
                    )
                    .map_err(|e| e.to_string())?;
                stmt.query_map([], |r| {
                    Ok(RemapRow {
                        template_id: r.get(0)?,
                        storage_backend: r.get(1)?,
                        storage_location: r.get(2)?,
                        archive_sha256: r.get(3)?,
                        published_storage_location: r.get(4)?,
                        published_sha256: r.get(5)?,
                        revisions_json: r.get(6)?,
                    })
                })
                .map_err(|e| e.to_string())?
                .filter_map(Result::ok)
                .collect()
            };

            let map_local_loc = |cur_loc: Option<&str>, sha: Option<&str>, backend: &str| -> Option<String> {
                if backend == "org_s3_oss" {
                    return cur_loc.map(str::to_string);
                }
                if let Some(loc) = cur_loc
                    && loc.starts_with("s3://")
                {
                    return Some(loc.to_string());
                }
                if let Some(s) = sha.filter(|s| is_valid_sha256_hex(s)) {
                    let mapped = dest_objects_dir.join(format!("{s}.pkg"));
                    return Some(mapped.to_string_lossy().to_string());
                }
                cur_loc.map(str::to_string)
            };

            for row in rows {
                let new_loc = map_local_loc(
                    row.storage_location.as_deref(),
                    row.archive_sha256.as_deref(),
                    &row.storage_backend,
                );
                let new_pub_loc = map_local_loc(
                    row.published_storage_location.as_deref(),
                    row.published_sha256.as_deref(),
                    &row.storage_backend,
                );
                let mut revs: Vec<Value> =
                    serde_json::from_str(&row.revisions_json).unwrap_or_default();
                for rv in &mut revs {
                    if let Some(obj) = rv.as_object_mut() {
                        let rv_backend = obj
                            .get("storage_backend")
                            .and_then(Value::as_str)
                            .unwrap_or(&row.storage_backend)
                            .to_string();
                        let cur_rv_loc = obj
                            .get("storage_location")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        let rv_sha = obj
                            .get("sha256")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        if let Some(mapped) =
                            map_local_loc(cur_rv_loc.as_deref(), rv_sha.as_deref(), &rv_backend)
                        {
                            obj.insert("storage_location".into(), json!(mapped));
                        }
                    }
                }
                let new_revs_json = serde_json::to_string(&revs).unwrap();
                tx.execute(
                    "UPDATE org_templates
                     SET storage_location = ?1,
                         published_storage_location = ?2,
                         revisions_json = ?3
                     WHERE template_id = ?4",
                    params![new_loc, new_pub_loc, new_revs_json, row.template_id],
                )
                .map_err(|e| format!("remap update failed: {e}"))?;
            }
            tx.commit().map_err(|e| format!("commit remap tx: {e}"))?;

            // Post-remap end-to-end DB vs disk verification!
            if let Ok(int_rep) = org_templates_stream::verify_org_template_artifacts(&db) {
                for mm in int_rep.mismatched {
                    let already_listed = missing_artifacts.iter().any(|v| {
                        v.get("template_id").and_then(Value::as_str) == Some(&mm.template_id)
                            && v.get("version").and_then(Value::as_str) == Some(&mm.version)
                    }) || integrity_errors.iter().any(|v| {
                        v.get("template_id").and_then(Value::as_str) == Some(&mm.template_id)
                            && v.get("version").and_then(Value::as_str) == Some(&mm.version)
                    });
                    if !already_listed {
                        if mm.reason == "missing_file" {
                            missing_artifacts.push(json!({
                                "template_id": mm.template_id,
                                "version": mm.version,
                                "expected_sha256": mm.expected_sha256,
                                "storage_location": mm.storage_location,
                                "reason": "missing_after_remap",
                            }));
                        } else {
                            integrity_errors.push(json!({
                                "template_id": mm.template_id,
                                "version": mm.version,
                                "expected_sha256": mm.expected_sha256,
                                "actual_sha256": mm.actual_sha256,
                                "storage_location": mm.storage_location,
                                "reason": mm.reason,
                            }));
                        }
                    }
                }
            }
            db.close().map_err(|(_, e)| e.to_string())?;
            if let Ok(f) = fs::OpenOptions::new().write(true).open(&restored_db_path) {
                let _ = f.sync_all();
            }
        }

        // 4. Verify Vault unseal readiness
        let unseal_ready = if opts.unseal_key_verified == Some(false) {
            cutover_block_reasons.push("unseal_key_not_verified".to_string());
            false
        } else if let Some(ref key_path) = opts.unseal_key_path {
            match fs::symlink_metadata(key_path) {
                Ok(m) if !m.file_type().is_symlink() && m.is_file() => match fs::read(key_path) {
                    Ok(bytes) => {
                        let zeroized = vault::ZeroizingBytes::new(bytes);
                        let fp_file = unseal_fp_from_file_bytes(zeroized.as_slice());
                        let as_text = String::from_utf8_lossy(zeroized.as_slice());
                        let fp_env = unseal_fp_from_env_str(&as_text);
                        if fp_file == manifest.unseal_key_fingerprint
                            || fp_env == manifest.unseal_key_fingerprint
                        {
                            if fp_file == manifest.unseal_key_fingerprint
                                && manifest.unseal_key_source != "env_master_key"
                            {
                                let _ = vault::ensure_sealed_signing_key_file(
                                    &dest_abs,
                                    zeroized.as_slice(),
                                );
                            }
                            true
                        } else {
                            cutover_block_reasons.push("unseal_key_fingerprint_mismatch".to_string());
                            false
                        }
                    }
                    Err(_) => {
                        cutover_block_reasons.push("unseal_key_path_unreadable".to_string());
                        false
                    }
                },
                _ => {
                    cutover_block_reasons.push("unseal_key_path_unreadable".to_string());
                    false
                }
            }
        } else if opts.unseal_key_verified == Some(true) {
            true
        } else if manifest.unseal_key_source == "env_master_key" {
            let env_matches = std::env::var("ORG_VAULT_MASTER_KEY")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .is_some_and(|v| unseal_fp_from_env_str(&v) == manifest.unseal_key_fingerprint);
            if !env_matches {
                cutover_block_reasons.push("vault_master_key_required".to_string());
            }
            env_matches
        } else if let Some(ref pkcs8) = restored_signing_pkcs8 {
            let matches = unseal_fp_from_file_bytes(pkcs8.as_slice())
                == manifest.unseal_key_fingerprint;
            if matches {
                let _ = vault::ensure_sealed_signing_key_file(&dest_abs, pkcs8.as_slice());
                true
            } else {
                cutover_block_reasons.push("unseal_key_fingerprint_mismatch".to_string());
                false
            }
        } else {
            cutover_block_reasons.push("vault_unseal_key_unavailable".to_string());
            false
        };

        // 5. Hard-block cutover on ANY missing artifact, integrity error, DB failure, or unseal failure!
        if !db_ok {
            cutover_block_reasons.push("database_verification_failed".to_string());
        }
        if !missing_artifacts.is_empty() {
            cutover_block_reasons.push("missing_template_artifacts".to_string());
        }
        if !integrity_errors.is_empty() {
            cutover_block_reasons.push("artifact_integrity_errors".to_string());
        }
        if !unseal_ready
            && !cutover_block_reasons
                .iter()
                .any(|r| r.contains("unseal") || r.contains("master_key"))
        {
            cutover_block_reasons.push("vault_unseal_not_ready".to_string());
        }

        let cutover_blocked =
            !db_ok || !missing_artifacts.is_empty() || !integrity_errors.is_empty() || !unseal_ready;
        let restore_duration_ms = started.elapsed().as_millis() as u64;

        Ok(RestoreSetVerificationReport {
            ok: !cutover_blocked,
            set_id: manifest.set_id,
            restore_dir: dest_abs.to_string_lossy().to_string(),
            db_ok,
            artifacts_verified,
            missing_artifacts,
            integrity_errors,
            unseal_ready,
            cutover_blocked,
            cutover_block_reasons,
            restore_duration_ms,
            switched: false,
            backup_kind: "disaster_recovery_restore_set".to_string(),
            includes_template_artifacts: true,
            includes_vault_unseal_material: false,
            disaster_recovery_complete: !cutover_blocked,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_restores_wal_content_but_not_sessions_or_other_organizations() {
        let root = std::env::temp_dir().join(format!("org-backup-{}", Uuid::new_v4()));
        let server = OrgServerState::open(&root, Some("instance")).unwrap();
        let conn = server.conn.lock().unwrap();
        conn.execute_batch(
            "UPDATE org_singleton SET organization_id='org';
            INSERT INTO org_projects VALUES ('p1','{}','{}','now');
            INSERT INTO org_sessions VALUES ('test','m',NULL,'now','later');",
        )
        .unwrap();
        let snap = server.create_snapshot(&conn, "backup", "org").unwrap();
        assert_eq!(snap.projects, 1);
        conn.execute("DELETE FROM org_projects", []).unwrap();
        let source = root.join("snapshots/backup/org-server.sqlite");
        let restore = |dest: &str, org: &str| {
            OrgServerState::restore_snapshot(
                &source,
                &root.join(dest),
                &snap.sha256,
                "instance",
                org,
            )
        };
        assert!(restore("wrong", "other").is_err());
        assert!(!root.join("wrong/org-server.sqlite").exists());
        restore("restored", "org").unwrap();
        assert!(restore("restored", "org").is_err());
        let restored = OrgServerState::open(&root.join("restored"), None).unwrap();
        assert_eq!(restored.public_key_b64(), server.public_key_b64());
        let count = |db: &Connection, sql| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(count(&conn, "SELECT count(*) FROM org_sessions"), 1);
        assert_eq!(
            count(
                &restored.conn.lock().unwrap(),
                "SELECT count(*) FROM org_sessions"
            ),
            0
        );
        assert_eq!(
            count(
                &restored.conn.lock().unwrap(),
                "SELECT count(*) FROM org_projects WHERE project_id='p1'"
            ),
            1
        );
        fs::OpenOptions::new()
            .write(true)
            .open(source.as_path())
            .unwrap()
            .set_len(10)
            .unwrap();
        assert!(restore("damaged", "org").is_err());
        drop(conn);
        drop(server);
        drop(restored);
        fs::remove_dir_all(root).unwrap();
    }
}
