use super::*;
use super::app_backup::{
    ensure_target_engine, export_volume, export_volume_with_image, inspect_volume,
    remove_engine_volume, select_source_engine,
};
use std::io::{self, Read, Write};
use wpmmcc_env_providers::{ComposeCleanup, compose_service_is_running};
use wpmmcc_protocol::FadeHandoffManifest;

pub(super) const HANDOFF_CHUNK_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;
pub(super) const HANDOFF_CHUNK_SIZE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ChunkManifest {
    schema_version: u32,
    original_path: String,
    total_bytes: u64,
    sha256: String,
    chunks: Vec<ChunkPartRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ChunkPartRecord {
    path: String,
    bytes: u64,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ComposeHandoff {
    schema_version: u32,
    deployment_id: String,
    app_id: String,
    project_id: String,
    engine: String,
    volumes: Vec<ComposeVolumeFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ComposeVolumeFile {
    logical_name: String,
    volume_name: String,
    file: String,
    bytes: u64,
    sha256: String,
}

fn is_safe_segment(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_safe_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_safe_part_name(value: &str) -> bool {
    value.strip_prefix("part-").is_some_and(|digits| {
        digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_digit())
    })
}

fn is_safe_volume_file(name: &str) -> bool {
    name.strip_suffix(".tar").is_some_and(is_safe_segment)
}

fn image_for_template(template_id: &str) -> &'static str {
    if template_id.contains("wordpress") {
        "docker.io/library/wordpress:php8.3-apache"
    } else {
        "docker.io/n8nio/n8n:1.72.1"
    }
}

fn verify_chunked_blob(root: &Path, expected_rel_path: &str, expected_bytes: u64, expected_sha256: &str) -> bool {
    if !is_safe_sha256_hex(expected_sha256) {
        return false;
    }
    let chunk_dir = root.join("unsynced").join("chunks").join(expected_sha256);
    if !matches!(directory(&chunk_dir), Ok(true)) {
        return false;
    }
    let manifest_path = chunk_dir.join("chunk-manifest.json");
    if !fs::symlink_metadata(&manifest_path).is_ok_and(|m| m.is_file()) {
        return false;
    }
    let Ok(raw) = fs::read(&manifest_path) else {
        return false;
    };
    let Ok(manifest) = serde_json::from_slice::<ChunkManifest>(&raw) else {
        return false;
    };
    if manifest.schema_version != 1
        || manifest.original_path != expected_rel_path
        || manifest.total_bytes != expected_bytes
        || manifest.sha256 != expected_sha256
        || manifest.chunks.is_empty()
    {
        return false;
    }
    let mut sum_bytes = 0u64;
    for (idx, part) in manifest.chunks.iter().enumerate() {
        let expected_part_name = format!("part-{idx:04}");
        let expected_chunk_rel = format!("unsynced/chunks/{expected_sha256}/{expected_part_name}");
        if part.path != expected_chunk_rel
            || !is_safe_part_name(&expected_part_name)
            || !is_safe_sha256_hex(&part.sha256)
            || part.bytes > HANDOFF_CHUNK_THRESHOLD_BYTES
        {
            return false;
        }
        let part_path = chunk_dir.join(&expected_part_name);
        let Ok(meta) = fs::symlink_metadata(&part_path) else {
            return false;
        };
        if !meta.is_file() || meta.len() != part.bytes {
            return false;
        }
        let Ok(digest) = digest_file(&part_path) else {
            return false;
        };
        if digest != part.sha256 {
            return false;
        }
        sum_bytes = sum_bytes.saturating_add(part.bytes);
    }
    sum_bytes == expected_bytes
}

fn verify_chunked_entry_in_inventory(
    root: &Path,
    files: &BTreeMap<String, String>,
    expected_rel_path: &str,
    expected_sha256: &str,
) -> bool {
    if !is_safe_sha256_hex(expected_sha256) {
        return false;
    }
    let manifest_rel = format!("unsynced/chunks/{expected_sha256}/chunk-manifest.json");
    if !files.contains_key(&manifest_rel) {
        return false;
    }
    let manifest_path = root.join(&manifest_rel);
    let Ok(raw) = fs::read(&manifest_path) else {
        return false;
    };
    let Ok(manifest) = serde_json::from_slice::<ChunkManifest>(&raw) else {
        return false;
    };
    if manifest.schema_version != 1
        || manifest.original_path != expected_rel_path
        || manifest.sha256 != expected_sha256
        || manifest.chunks.is_empty()
    {
        return false;
    }
    verify_chunked_blob(root, expected_rel_path, manifest.total_bytes, expected_sha256)
        && manifest
            .chunks
            .iter()
            .all(|part| files.get(&part.path) == Some(&part.sha256))
}

fn chunk_handoff_file_with_threshold(
    root: &Path,
    abs_path: &Path,
    rel_path: &str,
    threshold_bytes: u64,
    chunk_size_bytes: usize,
) -> io::Result<bool> {
    let meta = fs::symlink_metadata(abs_path)?;
    if !meta.is_file() || meta.len() <= threshold_bytes {
        return Ok(false);
    }
    let total_bytes = meta.len();
    let total_sha256 = digest_file(abs_path)?;
    let unsynced_dir = root.join("unsynced");
    let chunks_root = unsynced_dir.join("chunks");
    let target_dir = chunks_root.join(&total_sha256);
    ensure_managed_dir(&unsynced_dir)?;
    ensure_managed_dir(&chunks_root)?;

    let staging_dir = chunks_root.join(format!(".tmp-{}", Uuid::new_v4().simple()));
    ensure_managed_dir(&staging_dir)?;

    let write_res = (|| -> io::Result<Vec<ChunkPartRecord>> {
        let mut reader = fs::File::open(abs_path)?;
        let mut buf = vec![0u8; chunk_size_bytes.clamp(1, 1024 * 1024)];
        let mut parts = Vec::new();
        let mut part_idx = 0usize;
        let mut remaining_in_part = chunk_size_bytes;
        let mut current_file: Option<fs::File> = None;
        let mut current_hasher = Sha256::new();
        let mut current_bytes = 0u64;

        let open_part = |idx: usize| -> io::Result<fs::File> {
            let part_path = staging_dir.join(format!("part-{idx:04}"));
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(part_path)
        };

        loop {
            let max_read = remaining_in_part.min(buf.len());
            let read_n = reader.read(&mut buf[..max_read])?;
            if read_n == 0 {
                break;
            }
            if current_file.is_none() {
                current_file = Some(open_part(part_idx)?);
            }
            let file = current_file.as_mut().expect("opened part file");
            file.write_all(&buf[..read_n])?;
            current_hasher.update(&buf[..read_n]);
            current_bytes += read_n as u64;
            remaining_in_part -= read_n;
            if remaining_in_part == 0 {
                file.sync_all()?;
                current_file = None;
                let digest = format!("{:x}", current_hasher.finalize_reset());
                parts.push(ChunkPartRecord {
                    path: format!("unsynced/chunks/{total_sha256}/part-{part_idx:04}"),
                    bytes: current_bytes,
                    sha256: digest,
                });
                part_idx += 1;
                remaining_in_part = chunk_size_bytes;
                current_bytes = 0;
            }
        }
        if let Some(file) = current_file.as_mut() {
            file.sync_all()?;
            let digest = format!("{:x}", current_hasher.finalize());
            parts.push(ChunkPartRecord {
                path: format!("unsynced/chunks/{total_sha256}/part-{part_idx:04}"),
                bytes: current_bytes,
                sha256: digest,
            });
        }
        Ok(parts)
    })();

    let chunks = match write_res {
        Ok(p) => p,
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
    };
    let manifest = ChunkManifest {
        schema_version: 1,
        original_path: rel_path.to_string(),
        total_bytes,
        sha256: total_sha256.clone(),
        chunks,
    };
    if let Err(err) = write_secret_json_0600(&staging_dir.join("chunk-manifest.json"), &manifest) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(io::Error::other(err.message));
    }
    if target_dir.exists() {
        if !verify_chunked_blob(root, rel_path, total_bytes, &total_sha256) {
            fs::remove_dir_all(&target_dir)?;
            fs::rename(&staging_dir, &target_dir)?;
        } else {
            let _ = fs::remove_dir_all(&staging_dir);
        }
    } else {
        fs::rename(&staging_dir, &target_dir)?;
    }
    if !verify_chunked_blob(root, rel_path, total_bytes, &total_sha256) {
        return Err(io::Error::other("chunked handoff verification failed"));
    }
    fs::remove_file(abs_path)?;
    Ok(true)
}

fn split_large_handoff_files(
    root: &Path,
    threshold_bytes: u64,
    chunk_size_bytes: usize,
) -> io::Result<()> {
    let mut candidates = Vec::new();
    for top in ["unsynced", "projects", "apps", "backups"] {
        let dir = root.join(top);
        if !directory(&dir)? {
            continue;
        }
        for entry in walkdir::WalkDir::new(&dir).follow_links(false).min_depth(1) {
            let entry = entry.map_err(io::Error::other)?;
            if !entry.file_type().is_file() {
                continue;
            }
            let rel = entry.path().strip_prefix(root).map_err(io::Error::other)?;
            let mut parts = Vec::new();
            for c in rel.iter() {
                let s = c.to_str().ok_or_else(|| io::Error::other("non-UTF8 path"))?;
                parts.push(s);
            }
            let rel_str = parts.join("/");
            if rel_str.starts_with("unsynced/chunks/") {
                continue;
            }
            if entry.metadata().map_err(io::Error::other)?.len() > threshold_bytes {
                candidates.push((entry.path().to_path_buf(), rel_str));
            }
        }
    }
    for (abs_path, rel_str) in candidates {
        chunk_handoff_file_with_threshold(root, &abs_path, &rel_str, threshold_bytes, chunk_size_bytes)?;
    }
    Ok(())
}

fn ensure_managed_dir(path: &Path) -> io::Result<()> {
    if directory(path)? {
        return Ok(());
    }
    let builder = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = fs::DirBuilder::new();
            b.mode(0o700);
            b
        }
        #[cfg(not(unix))]
        {
            fs::DirBuilder::new()
        }
    };
    builder.create(path)
}

fn reset_staging_dir(dir: &Path) -> io::Result<()> {
    if directory(dir)? {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                return Err(io::Error::other("unexpected entry in revocation staging"));
            }
            fs::remove_file(entry.path())?;
        }
        fs::remove_dir(dir)?;
    }
    ensure_managed_dir(dir)
}

fn handoff_bundle_export_complete(
    root: &Path,
    category: &str,
    id: &str,
    expected_app_id: &str,
    require_deployment_match: bool,
) -> bool {
    if !is_safe_segment(id) {
        return false;
    }
    let unsynced = root.join("unsynced");
    let cat_dir = unsynced.join(category);
    let dir = cat_dir.join(id);
    if !matches!(directory(&unsynced), Ok(true))
        || !matches!(directory(&cat_dir), Ok(true))
        || !matches!(directory(&dir), Ok(true))
    {
        return false;
    }
    let manifest_path = dir.join("manifest.json");
    if !fs::symlink_metadata(&manifest_path).is_ok_and(|m| m.is_file()) {
        return false;
    }
    let Ok(raw) = fs::read(&manifest_path) else {
        return false;
    };
    let Ok(manifest) = serde_json::from_slice::<ComposeHandoff>(&raw) else {
        return false;
    };
    if manifest.schema_version != 1
        || (require_deployment_match && manifest.deployment_id != id)
        || manifest.app_id != expected_app_id
        || manifest.project_id.trim().is_empty()
        || !matches!(manifest.engine.as_str(), "docker" | "podman" | "none")
        || (manifest.engine == "none" && !manifest.volumes.is_empty())
    {
        return false;
    }
    let mut expected: BTreeMap<String, &ComposeVolumeFile> = BTreeMap::new();
    for vol in &manifest.volumes {
        if !is_safe_segment(&vol.logical_name)
            || vol.volume_name.trim().is_empty()
            || !is_safe_volume_file(&vol.file)
            || expected.insert(vol.file.clone(), vol).is_some()
        {
            return false;
        }
    }
    let Ok(entries) = fs::read_dir(&dir) else {
        return false;
    };
    let mut seen_manifest = false;
    let mut seen_volumes = BTreeSet::new();
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        let Ok(kind) = entry.file_type() else {
            return false;
        };
        if !kind.is_file() {
            return false;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return false;
        };
        if name == "manifest.json" {
            seen_manifest = true;
            continue;
        }
        let Some(vol) = expected.get(&name) else {
            return false;
        };
        let file_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&file_path) else {
            return false;
        };
        if !meta.is_file() || meta.len() != vol.bytes {
            return false;
        }
        let Ok(digest) = digest_file(&file_path) else {
            return false;
        };
        if digest != vol.sha256 {
            return false;
        }
        seen_volumes.insert(name);
    }
    for (name, vol) in &expected {
        if !seen_volumes.contains(name) && vol.bytes > HANDOFF_CHUNK_THRESHOLD_BYTES {
            let rel = format!("unsynced/{category}/{id}/{name}");
            if verify_chunked_blob(root, &rel, vol.bytes, &vol.sha256) {
                seen_volumes.insert(name.clone());
            }
        }
    }
    seen_manifest && seen_volumes.len() == expected.len()
}

fn compose_export_complete(root: &Path, dep: &FadeDeployment) -> bool {
    handoff_bundle_export_complete(root, "compose", &dep.deployment_id, &dep.app_id, true)
}

fn retained_exports_complete(root: &Path, store: &WorkspacePartitionStore) -> bool {
    store.retained_app_data.iter().all(|entry| {
        handoff_bundle_export_complete(root, "retained", &entry.deployment_id, &entry.app_id, true)
    })
}

fn rollback_exports_complete(root: &Path, store: &WorkspacePartitionStore) -> bool {
    store.direct_moves.iter().all(|(app_id, dm)| {
        handoff_bundle_export_complete(root, "rollback", app_id, &dm.original.app_id, false)
    })
}

fn verified_handoff_manifest(
    root: &Path,
    order: &FadeRevocationOrder,
    device: &str,
    key: Option<&str>,
) -> Option<FadeHandoffManifest> {
    let public_key = key?;
    let path = root.join("handoff.json");
    let proof = root.join("handoff.sig");
    if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_file())
        || !fs::symlink_metadata(&proof).is_ok_and(|m| m.is_file())
    {
        return None;
    }
    let manifest: FadeHandoffManifest = serde_json::from_slice(&fs::read(&path).ok()?).ok()?;
    if !manifest.matches_order(order, device) {
        return None;
    }
    let sig = fs::read_to_string(&proof).ok()?;
    if !manifest.verify_receipt(public_key, &sig) {
        return None;
    }
    let files = inventory(root).ok()?;
    if !files.iter().all(|(name, hash)| manifest.files.get(name) == Some(hash)) {
        return None;
    }
    Some(manifest)
}

fn handoff_receipt_verified(
    root: &Path,
    order: &FadeRevocationOrder,
    device: &str,
    key: Option<&str>,
) -> bool {
    verified_handoff_manifest(root, order, device, key).is_some()
}

fn compose_export_accounted_after_receipt(
    dep: &FadeDeployment,
    verified: Option<&FadeHandoffManifest>,
) -> bool {
    dep.container_id.is_none()
        && dep.attached_volume_ids.is_empty()
        && dep.runtime_state == "stopped"
        && is_safe_segment(&dep.deployment_id)
        && verified.is_some_and(|manifest| {
            manifest
                .files
                .contains_key(&format!("unsynced/compose/{}/manifest.json", dep.deployment_id))
        })
}

fn compose_export_ready(
    root: &Path,
    dep: &FadeDeployment,
    order: &FadeRevocationOrder,
    device: &str,
    key: Option<&str>,
) -> bool {
    if compose_export_complete(root, dep) {
        return true;
    }
    if dep.container_id.is_none() && dep.attached_volume_ids.is_empty() && dep.runtime_state == "stopped" {
        let verified = verified_handoff_manifest(root, order, device, key);
        return compose_export_accounted_after_receipt(dep, verified.as_ref());
    }
    false
}

fn remove_local_compose_container_projection(root: &Path, dep: &FadeDeployment) -> io::Result<()> {
    let dir = root.join("v2-state");
    if !directory(&dir)? {
        return Ok(());
    }
    let file = dir.join("containers.json");
    match fs::symlink_metadata(&file) {
        Ok(meta) if meta.is_file() => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        _ => return Err(io::Error::other("unexpected containers projection file")),
    }
    let bytes = fs::read(&file)?;
    let mut records: Vec<wpmmcc_protocol::ManagedContainerRecord> = serde_json::from_slice(&bytes)?;
    for row in records.iter().filter(|r| r.deployment_id.as_ref() == Some(&dep.deployment_id)) {
        if row.binding_kind != "app_deployment"
            || row.target_kind != "local"
            || row.server_id.is_some()
            || row.app_id.as_ref() != Some(&dep.app_id)
            || dep.container_id.as_ref() != Some(&row.container_id)
        {
            return Err(io::Error::other("unverified local compose container projection"));
        }
    }
    let before = records.len();
    records.retain(|r| r.deployment_id.as_ref() != Some(&dep.deployment_id));
    if records.len() != before {
        write_secret_json_0600(&file, &records)
            .map_err(|err| io::Error::other(err.message))?;
    }
    Ok(())
}

fn directory(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => Ok(true),
        Ok(_) => Err(io::Error::other("expected managed directory")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn digest_file(path: &Path) -> io::Result<String> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::other("expected regular file"));
    }
    let mut file = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 16384];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn inventory(root: &Path) -> io::Result<BTreeMap<String, String>> {
    let mut files = BTreeMap::new();
    // Project files have no reliable per-file sync watermark yet. Treat them as unsynced.
    for name in ["unsynced", "projects", "apps", "backups", "deployments", "release-artifacts"] {
        let dir = root.join(name);
        if !directory(&dir)? {
            continue;
        }
        for entry in walkdir::WalkDir::new(dir).follow_links(false).min_depth(1) {
            let entry = entry.map_err(io::Error::other)?;
            if entry.file_type().is_dir() {
                continue;
            }
            let rel = entry.path().strip_prefix(root).map_err(io::Error::other)?;
            let mut parts = Vec::new();
            for component in rel.iter() {
                let part = component.to_str().ok_or_else(|| io::Error::other("non-UTF8 path"))?;
                if part.contains(['\\', ':']) {
                    return Err(io::Error::other("non-portable path"));
                }
                parts.push(part);
            }
            files.insert(parts.join("/"), digest_file(entry.path())?);
        }
    }
    Ok(files)
}

fn remove_empty_tree(dir: &Path) -> io::Result<()> {
    if !directory(dir)? {
        return Ok(());
    }
    for entry in walkdir::WalkDir::new(dir).contents_first(true) {
        let entry = entry.map_err(io::Error::other)?;
        // Never recursively delete files that appeared after the handoff snapshot.
        if !entry.file_type().is_dir() {
            return Err(io::Error::other("managed files remain"));
        }
        fs::remove_dir(entry.path())?;
    }
    Ok(())
}

fn ensure_handoff(
    root: &Path,
    order: &mut FadeRevocationOrder,
    device: &str,
    key: Option<&str>,
    backups: &[FadeAppBackupRecord],
) -> io::Result<bool> {
    let path = root.join("handoff.json");
    let proof = root.join("handoff.sig");
    split_large_handoff_files(root, HANDOFF_CHUNK_THRESHOLD_BYTES, HANDOFF_CHUNK_SIZE_BYTES)?;
    let files = inventory(root)?;
    let previous = match fs::read(&path) {
        Ok(raw) => {
            let m: FadeHandoffManifest = serde_json::from_slice(&raw)?;
            if !m.matches_order(order, device) {
                return Err(io::Error::other("handoff scope mismatch"));
            }
            Some(m)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let received = previous.as_ref().zip(key).is_some_and(|(m, public_key)| {
        fs::read_to_string(&proof).is_ok_and(|sig| m.verify_receipt(public_key, &sig))
    });
    for backup in backups {
        let name = backup_name(backup).ok_or_else(|| io::Error::other("invalid backup record"))?;
        let relative = format!("backups/{name}");
        match files.get(&relative) {
            Some(digest) if *digest == backup.sha256 => {}
            None if verify_chunked_entry_in_inventory(root, &files, &relative, &backup.sha256) => {}
            None if received
                && (previous.as_ref().and_then(|m| m.files.get(&relative)) == Some(&backup.sha256)
                    || previous.as_ref().is_some_and(|m| {
                        verify_chunked_entry_in_inventory(root, &m.files, &relative, &backup.sha256)
                    })) => {}
            _ => return Err(io::Error::other("missing or changed backup before receipt")),
        }
    }
    if received
        && let Some(ref m) = previous
        && files.iter().all(|(name, hash)| m.files.get(name) == Some(hash))
    {
        // A retry may see a strict subset after a crash halfway through removal.
        // Keep archives until all mutable work files have been removed.
        let mut remaining: Vec<_> = files.into_iter().collect();
        remaining.sort_by_key(|(name, _)| name.starts_with("backups/"));
        for (name, digest) in remaining {
            let file = root.join(name);
            if digest_file(&file)? != digest {
                return Err(io::Error::other("source changed after receipt"));
            }
            fs::remove_file(file)?;
        }
        remove_empty_tree(&root.join("unsynced"))?;
        order.quarantined_unsynced_bundle = None;
        return Ok(true);
    }
    if files.is_empty() && previous.is_none() {
        return Ok(order.quarantined_unsynced_bundle.is_none());
    }
    if !received
        && let Some(m) = &previous
        && m.files.keys().any(|name| !files.contains_key(name))
    {
        return Err(io::Error::other("missing source before verified receipt"));
    }
    if received && backups.iter().any(|b| backup_name(b)
        .is_some_and(|name| {
            let rel = format!("backups/{name}");
            !files.contains_key(&rel)
                && !verify_chunked_entry_in_inventory(root, &files, &rel, &b.sha256)
        }))
    {
        return Err(io::Error::other("cannot replace signed proof for a removed archive"));
    }
    let manifest = FadeHandoffManifest {
        schema_version: 1,
        revocation_id: order.revocation_id.clone(),
        workspace_id: order.workspace_id.clone(),
        member_id: order.member_id.clone(),
        device_id: device.into(),
        files,
    };
    if previous.as_ref() != Some(&manifest) {
        write_secret_json_0600(&path, &manifest).map_err(|_| io::Error::other("handoff write failed"))?;
    }
    order.quarantined_unsynced_bundle = Some("handoff.json".into());
    Ok(false)
}

fn managed_entries(dir: &Path, allowed: impl Fn(&str) -> bool, directories: bool) -> io::Result<()> {
    if directory(dir)? {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if !entry.file_name().to_str().is_some_and(&allowed)
                || (directories && !kind.is_dir()) || (!directories && !kind.is_file())
            {
                return Err(io::Error::other("unregistered resource"));
            }
        }
    }
    Ok(())
}

fn backup_name(record: &FadeAppBackupRecord) -> Option<String> {
    let id = &record.backup_id;
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) {
        return None;
    }
    match record.format_version {
        0 => Some(format!("{id}.json")),
        1 if !record.source_host_id.trim().is_empty() => Some(format!("{id}.tar.zst")),
        _ => None,
    }
}

fn check_backup_directory(root: &Path, names: &BTreeSet<String>) -> io::Result<()> {
    if !directory(root)? {
        return Ok(());
    }
    for item in fs::read_dir(root)? {
        let item = item?;
        let kind = item.file_type()?;
        // The archive writer removes per-operation directories but leaves the staging parent.
        if item.file_name() == ".staging" && kind.is_dir() && fs::read_dir(item.path())?.next().is_none() {
            continue;
        }
        if !kind.is_file() || !item.file_name().to_str().is_some_and(|name| names.contains(name)) {
            return Err(io::Error::other("unexpected backup or unfinished staging"));
        }
    }
    Ok(())
}

fn fixture_process(dep: &FadeDeployment) -> bool {
    cfg!(test) && dep.driver_kind == "fixture_http" && dep.target_host_id == "local"
        && dep.attached_volume_ids == [format!("fixture_{}", dep.app_id)]
        && dep.container_id.as_deref().is_some_and(|id| id.starts_with("ctr_app_"))
}

fn local_managed_http_deployment(dep: &FadeDeployment) -> bool {
    fixture_process(dep)
        || (dep.target_host_id == "local"
            && matches!(dep.driver_kind.as_str(), "local_http_process" | "project_output")
            && dep
                .container_id
                .as_deref()
                .is_none_or(|id| id.starts_with("ctr_app_"))
            && dep
                .attached_volume_ids
                .iter()
                .all(|v| v == &format!("fvol_{}_data", dep.app_id)))
}

const MANAGED_V2_STATE_FILES: &[&str] = &[
    "containers.json",
    "container-runtime-state.json",
    "agent-configs.json",
    "servers.json",
    "tunnel-routes.json",
    "tunnel-routes-2d.json",
    "integrations-vault.json",
    "ade-assignments.json",
    "template-install-tasks.json",
    "backups-ledger.json",
    "backups.json",
    "backup-plans.json",
    "backup-crypto-meta.json",
    "mock-services-state.json",
    "byo-models.json",
    "data-connection-grants.json",
    "mcp-connectors.json",
    "git-worktrees.json",
];

const MANAGED_V2_STATE_DIRS: &[&str] = &[
    "mounted-skills",
    "install-task-docs",
    "workflows",
    "backups",
];

fn container_projection(root: &Path, store: &WorkspacePartitionStore) -> io::Result<Option<String>> {
    let dir = root.join("v2-state");
    if !directory(&dir)? {
        return Ok(None);
    }
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            return Err(io::Error::other("non-UTF8 entry in v2-state"));
        };
        if kind.is_file() {
            if !MANAGED_V2_STATE_FILES.contains(&name) {
                return Err(io::Error::other("unregistered file in v2-state"));
            }
        } else if kind.is_dir() {
            if !MANAGED_V2_STATE_DIRS.contains(&name) {
                return Err(io::Error::other("unregistered directory in v2-state"));
            }
        } else {
            return Err(io::Error::other("unexpected link or special file in v2-state"));
        }
    }
    let file = dir.join("containers.json");
    if !file.try_exists()? {
        return Ok(None);
    }
    let bytes = fs::read(file)?;
    let records: Vec<wpmmcc_protocol::ManagedContainerRecord> = serde_json::from_slice(&bytes)?;
    for row in records {
        if row.binding_kind != "app_deployment" || row.container_id.trim().is_empty()
            || !store.deployments.iter().any(|dep| {
                let target_matches = if local_managed_http_deployment(dep)
                    || (dep.target_host_id == "local"
                        && dep.driver_kind == "docker_compose"
                        && compose_export_complete(root, dep))
                {
                    row.target_kind == "local" && row.server_id.is_none()
                } else {
                    row.target_kind == "remote" && dep.target_host_id != "local"
                        && !dep.target_host_id.trim().is_empty()
                        && row.server_id.as_ref() == Some(&dep.target_host_id)
                };
                target_matches
                    && row.app_id.as_ref() == Some(&dep.app_id)
                    && row.deployment_id.as_ref() == Some(&dep.deployment_id)
                    && dep.container_id.as_ref() == Some(&row.container_id)
            })
        {
            return Err(io::Error::other("unverified container projection"));
        }
    }
    Ok(Some(sha256_bytes(&bytes)))
}

fn scope_valid(store: &WorkspacePartitionStore, order: &FadeRevocationOrder, device: &str) -> bool {
    let owned = |e: &FadeAssetEnvelope| {
        e.workspace_type == FadeWorkspaceType::Organization && e.workspace_id == order.workspace_id
            && e.organization_id.as_ref() == Some(&order.organization_id)
    };
    !(store.projects.iter().any(|p| !owned(&p.envelope) || p.envelope.asset_type != FadeAssetType::Project)
        || store.deployments.iter().any(|d| !owned(&d.envelope) || d.deployment_id != d.envelope.asset_id
            || d.envelope.asset_type != FadeAssetType::Deployment || d.target_host_id.trim().is_empty()
            || d.envelope.host_id.as_ref() != Some(&d.target_host_id))
        || store.releases.iter().any(|r| !owned(&r.envelope) || r.envelope.asset_type != FadeAssetType::Release
            || r.release_id != r.envelope.asset_id)
        || store.tasks.iter().any(|t| t.pinned_workspace_id != order.workspace_id
            || t.pinned_device_id != device || t.pinned_organization_id.as_ref() != Some(&order.organization_id)))
}

fn resource_failures(
    root: &Path,
    store: &WorkspacePartitionStore,
    order: &FadeRevocationOrder,
    device: &str,
    key: Option<&str>,
) -> Vec<String> {
    let mut failed = Vec::new();
    let owned = |e: &FadeAssetEnvelope| {
        e.workspace_type == FadeWorkspaceType::Organization && e.workspace_id == order.workspace_id
            && e.organization_id.as_ref() == Some(&order.organization_id)
    };
    if !scope_valid(store, order, device) {
        failed.push("resource_scope".into());
    }
    let apps = root.join("apps");
    if store.applications.iter().any(|a| !owned(&a.envelope) || a.envelope.asset_id != a.app_id
        || a.envelope.asset_type != FadeAssetType::Application)
        || managed_entries(
            &apps,
            |id| {
                store.applications.iter().any(|a| a.app_id == id)
                    || store.retained_app_data.iter().any(|r| r.app_id == id)
            },
            true,
        ).is_err()
    {
        failed.push("apps".into());
    }
    let backups = root.join("backups");
    let mut registered = BTreeSet::new();
    if store.backups.iter().any(|b| {
        b.workspace_id != order.workspace_id || backup_name(b).is_none_or(|name| {
            Path::new(&b.archive_path) != backups.join(&name) || !registered.insert(name)
        })
    }) || check_backup_directory(&backups, &registered).is_err() {
        failed.push("backups".into());
    }
    // A migrated deployment still owns its original local rollback volumes.
    let receipt_ok = handoff_receipt_verified(root, order, device, key);
    if !store.direct_moves.is_empty() && (!rollback_exports_complete(root, store) || receipt_ok) {
        failed.push("rollback_resources".into());
    }
    if !store.installed_extensions.is_empty() {
        failed.push("installed_extensions".into());
    }
    if !store.retained_app_data.is_empty() && (!retained_exports_complete(root, store) || receipt_ok) {
        failed.push("retained_app_data".into());
    }
    for d in store.deployments.iter().filter(|d| d.target_host_id == "local") {
        if local_managed_http_deployment(d) {
            continue;
        }
        if d.driver_kind == "docker_compose" {
            if !compose_export_ready(root, d, order, device, key) {
                failed.push(d.deployment_id.clone());
            }
        } else if !d.attached_volume_ids.is_empty() || d.container_id.is_some() {
            failed.push(d.deployment_id.clone());
        }
    }
    failed
}

fn clean_installed_extensions(
    root: &Path,
    store: &mut WorkspacePartitionStore,
    simulate_failure: Option<&str>,
) -> Result<(), String> {
    if store.installed_extensions.is_empty() {
        return Ok(());
    }
    if simulate_failure == Some("installed_extensions") {
        return Err("installed_extensions".into());
    }
    let canonical_root = fs::canonicalize(root).map_err(|_| "installed_extensions".to_string())?;
    for ext in &store.installed_extensions {
        crate::official_skills::uninstall_extension_record_for_revocation(ext, &canonical_root)
            .map_err(|_| "installed_extensions".to_string())?;
    }
    for rel_dir in [
        root.join("mounted-skills"),
        root.join("v2-state").join("mounted-skills"),
        root.join("extensions"),
    ] {
        if directory(&rel_dir).unwrap_or(false) && fs::remove_dir_all(&rel_dir).is_err() {
            return Err("installed_extensions".into());
        }
    }
    store.installed_extensions.clear();
    Ok(())
}

fn stage_external_project_into_managed_dir(src: &Path, dst: &Path, workspace_root: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::other("external project path is not a regular directory"));
    }
    let canon_src = fs::canonicalize(src)?;
    fs::create_dir_all(workspace_root)?;
    let canon_ws = fs::canonicalize(workspace_root)?;
    if canon_src.parent().is_none() || canon_ws.starts_with(&canon_src) || canon_src.starts_with(&canon_ws) {
        return Err(io::Error::other("unsafe external project path relationship"));
    }
    fn copy_tree_no_symlinks(from: &Path, to: &Path) -> io::Result<()> {
        fs::create_dir_all(to)?;
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            let ftype = entry.file_type()?;
            if ftype.is_symlink() {
                return Err(io::Error::other("symlink inside org project rejected during handoff staging"));
            }
            let target = to.join(entry.file_name());
            if ftype.is_dir() {
                copy_tree_no_symlinks(&entry.path(), &target)?;
            } else if ftype.is_file() {
                fs::copy(entry.path(), &target)?;
            }
        }
        Ok(())
    }
    copy_tree_no_symlinks(&canon_src, dst)?;
    fs::remove_dir_all(&canon_src)?;
    Ok(())
}

fn cleanup(
    root: &Path,
    store: &mut WorkspacePartitionStore,
    order: &mut FadeRevocationOrder,
    device: &str,
    key: Option<&str>,
    simulate_failure: Option<&str>,
) -> Vec<String> {
    if scope_valid(store, order, device)
        && let Err(err) = clean_installed_extensions(root, store, simulate_failure)
    {
        return vec![err];
    }
    let mut failed = resource_failures(root, store, order, device, key);
    if failed.iter().any(|reason| reason == "resource_scope") {
        return failed;
    }
    let projection = match container_projection(root, store) {
        Ok(projection) => projection,
        Err(_) => {
            failed.push("v2-state".into());
            None
        }
    };
    for task in &mut store.tasks {
        if matches!(task.status.as_str(), "queued" | "running") {
            task.status = "aborted_by_revocation".into();
            task.error_code = Some("REVOKED_ABORT".into());
            task.error_message = Some("成员或设备访问权已撤销，受管任务已中止".into());
            task.updated_at = Utc::now().to_rfc3339();
        }
    }
    for dep in &mut store.deployments {
        if dep.target_host_id != "local" || dep.driver_kind == "docker_compose" {
            continue;
        }
        if dep.runtime_pid.is_none() && dep.runtime_state == "stopped" {
            continue;
        }
        if !local_managed_http_deployment(dep)
            || dep.runtime_pid.is_none()
            || !matches!(stop_owned_process(&dep.deployment_id, dep.runtime_pid), Ok(true))
        {
            failed.push(dep.deployment_id.clone());
            continue;
        }
        dep.runtime_pid = None;
        dep.runtime_state = "stopped".into();
        dep.business_health_state = "unknown".into();
    }
    if !failed.is_empty() {
        return failed;
    }

    let projects = root.join("projects");
    for p in &mut store.projects {
        let id = p.envelope.asset_id.clone();
        let managed_dir = projects.join(&id);
        if simulate_failure != Some(id.as_str())
            && p.envelope.workspace_id == order.workspace_id
            && matches!(Path::new(&id).file_name(), Some(name) if name == id.as_str())
            && Path::new(&p.project_dir) != managed_dir
        {
            let cur = PathBuf::from(p.project_dir.trim());
            if p.project_dir.trim().is_empty()
                || !cur.exists()
                || stage_external_project_into_managed_dir(&cur, &managed_dir, root).is_ok()
            {
                p.project_dir = managed_dir.to_string_lossy().into_owned();
            }
        }
    }
    let has_projects = match directory(&projects) {
        Ok(exists) => exists,
        Err(_) => return vec!["projects".into()],
    };
    if has_projects {
        let Ok(entries) = fs::read_dir(&projects) else {
            return vec!["projects".into()];
        };
        for entry in entries {
            let Ok(entry) = entry else {
                return vec!["projects".into()];
            };
            if !store.projects.iter().any(|p| entry.file_name() == p.envelope.asset_id.as_str()) {
                return vec!["unregistered_project".into()];
            }
        }
    }
    for p in &store.projects {
        let id = &p.envelope.asset_id;
        if simulate_failure == Some(id)
            || p.envelope.workspace_id != order.workspace_id
            || !matches!(Path::new(id).file_name(), Some(name) if name == id.as_str())
            || Path::new(&p.project_dir) != projects.join(id)
        {
            failed.push(id.clone());
        }
    }
    if !failed.is_empty() {
        return failed;
    }
    if store.deployments.iter().any(|d| {
        d.target_host_id == "local"
            && d.driver_kind == "docker_compose"
            && (d.container_id.is_some() || !d.attached_volume_ids.is_empty())
    }) && handoff_receipt_verified(root, order, device, key) {
        return vec!["compose_resources".into()];
    }
    match ensure_handoff(root, order, device, key, &store.backups) {
        Ok(true) => {}
        Ok(false) => return vec!["handoff_pending".into()],
        Err(_) => return vec!["handoff_io".into()],
    }
    for p in &store.projects {
        if remove_empty_tree(&projects.join(&p.envelope.asset_id)).is_err() {
            failed.push(p.envelope.asset_id.clone());
        }
    }
    if remove_empty_tree(&projects).is_err() {
        failed.push("projects".into());
    }
    if remove_empty_tree(&root.join("unsynced")).is_err() {
        failed.push("unsynced".into());
    }
    if !failed.is_empty() {
        return failed;
    }
    let v2_dir = root.join("v2-state");
    if matches!(directory(&v2_dir), Ok(true)) {
        match container_projection(root, store) {
            Ok(current) if current == projection => {}
            _ => return vec!["v2-state".into()],
        }
        for name in MANAGED_V2_STATE_FILES {
            let p = v2_dir.join(name);
            match fs::symlink_metadata(&p) {
                Ok(meta) if meta.is_file() => {
                    if fs::remove_file(&p).is_err() {
                        return vec!["v2-state".into()];
                    }
                }
                Ok(_) => return vec!["v2-state".into()],
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return vec!["v2-state".into()],
            }
        }
        for name in MANAGED_V2_STATE_DIRS {
            let d = v2_dir.join(name);
            match fs::symlink_metadata(&d) {
                Ok(meta) if meta.is_dir() => {
                    if fs::remove_dir_all(&d).is_err() {
                        return vec!["v2-state".into()];
                    }
                }
                Ok(_) => return vec!["v2-state".into()],
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return vec!["v2-state".into()],
            }
        }
    } else if projection.is_some() {
        return vec!["v2-state".into()];
    }
    for name in [
        "apps",
        "backups",
        "deployments",
        "release-artifacts",
        "v2-state",
        ".revocation-staging",
    ] {
        if remove_empty_tree(&root.join(name)).is_err() {
            failed.push(name.into());
        }
    }
    if failed.is_empty() {
        for p in store.projects.drain(..) {
            order.cleaned_asset_ids.push(p.envelope.asset_id);
        }
        for app in store.applications.drain(..) {
            order.cleaned_asset_ids.push(app.app_id);
        }
        // Only the device's projection is removed; no remote engine command is issued.
        for dep in store.deployments.drain(..) {
            if dep.target_host_id == "local" {
                order.cleaned_asset_ids.push(dep.deployment_id);
            }
        }
        store.releases.clear();
        for backup in store.backups.drain(..) {
            order.cleaned_asset_ids.push(backup.backup_id);
        }
        store.tasks.clear();
    }
    failed
}

impl CommandBus {
    async fn prepare_compose_handoff(
        &self,
        root: &Path,
        store: &mut WorkspacePartitionStore,
        order: &FadeRevocationOrder,
        device: &str,
        key: Option<&str>,
    ) -> Vec<String> {
        let indices: Vec<usize> = store
            .deployments
            .iter()
            .enumerate()
            .filter(|(_, d)| d.target_host_id == "local" && d.driver_kind == "docker_compose")
            .map(|(i, _)| i)
            .collect();
        if indices.is_empty() {
            return Vec::new();
        }
        let mut failed = Vec::new();
        let mut live_engines_cache: Option<Vec<&'static str>> = None;
        for idx in indices {
            let dep = store.deployments[idx].clone();
            if compose_export_ready(root, &dep, order, device, key) {
                continue;
            }
            if !is_safe_segment(&dep.deployment_id) {
                failed.push(dep.deployment_id);
                continue;
            }
            let Some(app) = store
                .applications
                .iter()
                .find(|a| {
                    a.app_id == dep.app_id
                        && a.envelope.workspace_type == FadeWorkspaceType::Organization
                        && a.envelope.workspace_id == order.workspace_id
                        && a.envelope.organization_id.as_ref() == Some(&order.organization_id)
                        && a.envelope.asset_id == a.app_id
                        && a.envelope.asset_type == FadeAssetType::Application
                })
                .cloned()
            else {
                failed.push(dep.deployment_id);
                continue;
            };
            let Some(release) = store
                .releases
                .iter()
                .find(|r| r.release_id == dep.release_id && r.app_id == dep.app_id)
                .cloned()
            else {
                failed.push(dep.deployment_id);
                continue;
            };
            let Some(template) = app.source_template_id.as_deref() else {
                failed.push(dep.deployment_id);
                continue;
            };
            if !is_safe_segment(&app.app_id) {
                failed.push(dep.deployment_id);
                continue;
            }
            let apps_dir = root.join("apps");
            let Ok(app_root) = super::direct_move::runtime_root(self, &app, &dep, &store.direct_moves) else {
                failed.push(dep.deployment_id);
                continue;
            };
            if !matches!(directory(&apps_dir), Ok(true))
                || !app_root.starts_with(&apps_dir)
                || !matches!(directory(&app_root), Ok(true))
            {
                failed.push(dep.deployment_id);
                continue;
            }
            let Ok(runtime) = self.prepare_app_runtime(
                &app_root,
                template,
                &app.name,
                &release.version,
                dep.host_port,
                Some(&release.artifact_sha256),
            ) else {
                failed.push(dep.deployment_id);
                continue;
            };
            if let Some(cid) = dep.container_id.as_deref() {
                let ec_path = app_root.join("engine-containers.json");
                let cid_matches = !cid.trim().is_empty()
                    && fs::symlink_metadata(&ec_path).is_ok_and(|m| m.is_file())
                    && fs::read(&ec_path)
                        .ok()
                        .and_then(|raw| serde_json::from_slice::<BTreeMap<String, String>>(&raw).ok())
                        .is_some_and(|ids| ids.get(runtime.web).map(String::as_str) == Some(cid));
                if !cid_matches {
                    failed.push(dep.deployment_id);
                    continue;
                }
            }
            let live_engines = match &live_engines_cache {
                Some(engines) => engines.clone(),
                None => {
                    let mut detected = Vec::new();
                    for engine in ["docker", "podman"] {
                        if ensure_target_engine(engine).await.is_ok() {
                            detected.push(engine);
                        }
                    }
                    live_engines_cache = Some(detected.clone());
                    detected
                }
            };
            if live_engines.is_empty() {
                if !failed.iter().any(|item| item == "engine_unavailable") {
                    failed.push("engine_unavailable".into());
                }
                continue;
            }
            match compose_service_is_running(&runtime.ctx, &runtime.spec).await {
                Ok(true) => {
                    if runtime.down(self).await.is_err() {
                        failed.push(dep.deployment_id);
                        continue;
                    }
                }
                Ok(false) => {}
                Err(_) => {
                    failed.push(dep.deployment_id);
                    continue;
                }
            }
            let source_volumes = runtime.volumes();
            let chosen_engine = match select_source_engine(&runtime, None).await {
                Ok(engine) if live_engines.contains(&engine.as_str()) => Some(engine),
                Ok(_) => {
                    failed.push(dep.deployment_id);
                    continue;
                }
                Err(_) => {
                    let mut any_volume_present = false;
                    let mut inspect_failed = false;
                    for engine in &live_engines {
                        for volume in &source_volumes {
                            match inspect_volume(engine, volume).await {
                                Ok(true) => {
                                    any_volume_present = true;
                                    break;
                                }
                                Ok(false) => {}
                                Err(_) => {
                                    inspect_failed = true;
                                    break;
                                }
                            }
                        }
                        if any_volume_present || inspect_failed {
                            break;
                        }
                    }
                    if any_volume_present || inspect_failed {
                        failed.push(dep.deployment_id);
                        continue;
                    }
                    None
                }
            };

            let staging_root = root.join(".revocation-staging");
            let staging_dir = staging_root.join(&dep.deployment_id);
            if ensure_managed_dir(&staging_root).is_err() || reset_staging_dir(&staging_dir).is_err() {
                failed.push(dep.deployment_id);
                continue;
            }
            let mut exported = Vec::new();
            let mut export_ok = true;
            if let Some(engine) = chosen_engine.as_deref() {
                let logical = runtime.logical_volumes();
                for (logical_name, volume_name) in logical.iter().zip(source_volumes.iter()) {
                    if !is_safe_segment(logical_name) {
                        export_ok = false;
                        break;
                    }
                    let file_name = format!("{logical_name}.tar");
                    let dest = staging_dir.join(&file_name);
                    match export_volume(engine, &runtime, volume_name, &dest).await {
                        Ok(digest) => {
                            exported.push(ComposeVolumeFile {
                                logical_name: (*logical_name).into(),
                                volume_name: volume_name.clone(),
                                file: file_name,
                                bytes: digest.bytes,
                                sha256: digest.sha256,
                            });
                        }
                        Err(_) => {
                            export_ok = false;
                            break;
                        }
                    }
                }
            }
            if !export_ok {
                failed.push(dep.deployment_id);
                continue;
            }
            let handoff = ComposeHandoff {
                schema_version: 1,
                deployment_id: dep.deployment_id.clone(),
                app_id: dep.app_id.clone(),
                project_id: runtime.ctx.project_id.clone(),
                engine: chosen_engine.unwrap_or_else(|| "none".into()),
                volumes: exported,
            };
            if write_secret_json_0600(&staging_dir.join("manifest.json"), &handoff).is_err() {
                failed.push(dep.deployment_id);
                continue;
            }
            let unsynced_dir = root.join("unsynced");
            let compose_dir = unsynced_dir.join("compose");
            let target_dir = compose_dir.join(&dep.deployment_id);
            if ensure_managed_dir(&unsynced_dir).is_err()
                || ensure_managed_dir(&compose_dir).is_err()
                || fs::symlink_metadata(&target_dir).err().is_none_or(|e| e.kind() != io::ErrorKind::NotFound)
                || fs::rename(&staging_dir, &target_dir).is_err()
                || !compose_export_complete(root, &dep)
            {
                failed.push(dep.deployment_id);
                continue;
            }
            let dep_mut = &mut store.deployments[idx];
            dep_mut.runtime_pid = None;
            dep_mut.runtime_state = "stopped".into();
            dep_mut.business_health_state = "unknown".into();
        }
        failed
    }

    async fn remove_compose_resources(
        &self,
        root: &Path,
        store: &mut WorkspacePartitionStore,
        order: &FadeRevocationOrder,
        verified_manifest: &FadeHandoffManifest,
    ) -> Vec<String> {
        let indices: Vec<usize> = store
            .deployments
            .iter()
            .enumerate()
            .filter(|(_, d)| {
                d.target_host_id == "local"
                    && d.driver_kind == "docker_compose"
                    && (d.container_id.is_some() || !d.attached_volume_ids.is_empty())
            })
            .map(|(i, _)| i)
            .collect();
        if indices.is_empty() {
            return Vec::new();
        }
        let mut failed = Vec::new();
        'deploy: for idx in indices {
            let dep = store.deployments[idx].clone();
            if !is_safe_segment(&dep.deployment_id)
                || !compose_export_complete(root, &dep)
                || !verified_manifest
                    .files
                    .contains_key(&format!("unsynced/compose/{}/manifest.json", dep.deployment_id))
            {
                failed.push(dep.deployment_id);
                continue;
            }
            let Some(app) = store
                .applications
                .iter()
                .find(|a| {
                    a.app_id == dep.app_id
                        && a.envelope.workspace_type == FadeWorkspaceType::Organization
                        && a.envelope.workspace_id == order.workspace_id
                        && a.envelope.organization_id.as_ref() == Some(&order.organization_id)
                        && a.envelope.asset_id == a.app_id
                        && a.envelope.asset_type == FadeAssetType::Application
                })
                .cloned()
            else {
                failed.push(dep.deployment_id);
                continue;
            };
            let Some(release) = store
                .releases
                .iter()
                .find(|r| r.release_id == dep.release_id && r.app_id == dep.app_id)
                .cloned()
            else {
                failed.push(dep.deployment_id);
                continue;
            };
            let Some(template) = app.source_template_id.as_deref() else {
                failed.push(dep.deployment_id);
                continue;
            };
            if !is_safe_segment(&app.app_id) {
                failed.push(dep.deployment_id);
                continue;
            }
            let apps_dir = root.join("apps");
            let Ok(app_root) = super::direct_move::runtime_root(self, &app, &dep, &store.direct_moves) else {
                failed.push(dep.deployment_id);
                continue;
            };
            if !matches!(directory(&apps_dir), Ok(true))
                || !app_root.starts_with(&apps_dir)
                || !matches!(directory(&app_root), Ok(true))
            {
                failed.push(dep.deployment_id);
                continue;
            }
            let Ok(runtime) = self.prepare_app_runtime(
                &app_root,
                template,
                &app.name,
                &release.version,
                dep.host_port,
                Some(&release.artifact_sha256),
            ) else {
                failed.push(dep.deployment_id);
                continue;
            };
            let Ok(plans) = ComposeCleanup::plan(&runtime.ctx, true).await else {
                failed.push(dep.deployment_id);
                continue;
            };
            if plans.is_empty() {
                failed.push(dep.deployment_id);
                continue;
            }
            for plan in &plans {
                if plan.stop_and_remove_containers().await.is_err()
                    || plan.remove_volumes().await.is_err()
                {
                    failed.push(dep.deployment_id);
                    continue 'deploy;
                }
            }
            let mut any_engine_live = false;
            for engine in ["docker", "podman"] {
                if ensure_target_engine(engine).await.is_ok() {
                    any_engine_live = true;
                }
            }
            if !any_engine_live {
                failed.push(dep.deployment_id);
                continue;
            }
            let volumes = runtime.volumes();
            for engine in ["docker", "podman"] {
                for volume in &volumes {
                    if !matches!(inspect_volume(engine, volume).await, Ok(false)) {
                        failed.push(dep.deployment_id);
                        continue 'deploy;
                    }
                }
            }
            if remove_local_compose_container_projection(root, &dep).is_err() {
                failed.push(dep.deployment_id);
                continue;
            }
            let dep_mut = &mut store.deployments[idx];
            dep_mut.container_id = None;
            dep_mut.attached_volume_ids.clear();
            dep_mut.runtime_pid = None;
            dep_mut.runtime_state = "stopped".into();
            dep_mut.business_health_state = "unknown".into();
        }
        failed
    }

    async fn prepare_retained_app_handoff(
        &self,
        root: &Path,
        store: &WorkspacePartitionStore,
    ) -> Vec<String> {
        if store.retained_app_data.is_empty() {
            return Vec::new();
        }
        let mut failed = Vec::new();
        let mut live_engines_cache: Option<Vec<&'static str>> = None;
        for entry in &store.retained_app_data {
            if !is_safe_segment(&entry.deployment_id)
                || !is_safe_segment(&entry.app_id)
                || !is_safe_segment(&entry.project_id)
            {
                failed.push("retained_app_data".into());
                continue;
            }
            if handoff_bundle_export_complete(
                root,
                "retained",
                &entry.deployment_id,
                &entry.app_id,
                true,
            ) {
                continue;
            }
            let staging_root = root.join(".revocation-staging");
            let staging_dir = staging_root.join(format!("retained-{}", entry.deployment_id));
            if ensure_managed_dir(&staging_root).is_err() || reset_staging_dir(&staging_dir).is_err() {
                failed.push("retained_app_data".into());
                continue;
            }
            let mut chosen_engine: Option<String> = None;
            let mut exported = Vec::new();
            if !entry.volume_names.is_empty() {
                let live_engines = match &live_engines_cache {
                    Some(engines) => engines.clone(),
                    None => {
                        let mut detected = Vec::new();
                        for engine in ["docker", "podman"] {
                            if ensure_target_engine(engine).await.is_ok() {
                                detected.push(engine);
                            }
                        }
                        live_engines_cache = Some(detected.clone());
                        detected
                    }
                };
                if live_engines.is_empty() {
                    if !failed.iter().any(|item| item == "engine_unavailable") {
                        failed.push("engine_unavailable".into());
                    }
                    continue;
                }
                let mut matching_engines = Vec::new();
                let mut inspect_err = false;
                for engine in &live_engines {
                    let mut any_present = false;
                    for vol in &entry.volume_names {
                        match inspect_volume(engine, vol).await {
                            Ok(true) => any_present = true,
                            Ok(false) => {}
                            Err(_) => {
                                inspect_err = true;
                                break;
                            }
                        }
                    }
                    if inspect_err {
                        break;
                    }
                    if any_present {
                        matching_engines.push(*engine);
                    }
                }
                if inspect_err || matching_engines.len() > 1 {
                    failed.push("retained_app_data".into());
                    continue;
                }
                if let Some(engine) = matching_engines.first().copied() {
                    chosen_engine = Some(engine.into());
                    let image = image_for_template(&entry.template_id);
                    let mut export_ok = true;
                    for (idx, vol_name) in entry.volume_names.iter().enumerate() {
                        if vol_name.trim().is_empty() || vol_name.contains(['/', '\\', '\0']) {
                            export_ok = false;
                            break;
                        }
                        match inspect_volume(engine, vol_name).await {
                            Ok(false) => continue,
                            Err(_) => {
                                export_ok = false;
                                break;
                            }
                            Ok(true) => {}
                        }
                        let logical_name = format!("vol_{idx}");
                        let file_name = format!("{logical_name}.tar");
                        let dest = staging_dir.join(&file_name);
                        match export_volume_with_image(engine, image, vol_name, &dest).await {
                            Ok(digest) => exported.push(ComposeVolumeFile {
                                logical_name,
                                volume_name: vol_name.clone(),
                                file: file_name,
                                bytes: digest.bytes,
                                sha256: digest.sha256,
                            }),
                            Err(_) => {
                                export_ok = false;
                                break;
                            }
                        }
                    }
                    if !export_ok {
                        failed.push("retained_app_data".into());
                        continue;
                    }
                }
            }
            let handoff = ComposeHandoff {
                schema_version: 1,
                deployment_id: entry.deployment_id.clone(),
                app_id: entry.app_id.clone(),
                project_id: entry.project_id.clone(),
                engine: chosen_engine.unwrap_or_else(|| "none".into()),
                volumes: exported,
            };
            if write_secret_json_0600(&staging_dir.join("manifest.json"), &handoff).is_err() {
                failed.push("retained_app_data".into());
                continue;
            }
            let unsynced_dir = root.join("unsynced");
            let retained_dir = unsynced_dir.join("retained");
            let target_dir = retained_dir.join(&entry.deployment_id);
            if ensure_managed_dir(&unsynced_dir).is_err()
                || ensure_managed_dir(&retained_dir).is_err()
                || fs::symlink_metadata(&target_dir)
                    .err()
                    .is_none_or(|e| e.kind() != io::ErrorKind::NotFound)
                || fs::rename(&staging_dir, &target_dir).is_err()
                || !handoff_bundle_export_complete(
                    root,
                    "retained",
                    &entry.deployment_id,
                    &entry.app_id,
                    true,
                )
            {
                failed.push("retained_app_data".into());
            }
        }
        failed
    }

    async fn remove_retained_app_resources(
        &self,
        root: &Path,
        store: &mut WorkspacePartitionStore,
        order: &mut FadeRevocationOrder,
        verified_manifest: &FadeHandoffManifest,
    ) -> Vec<String> {
        if store.retained_app_data.is_empty() {
            return Vec::new();
        }
        let mut failed = Vec::new();
        let mut keep = Vec::new();
        for entry in store.retained_app_data.drain(..) {
            let manifest_rel = format!("unsynced/retained/{}/manifest.json", entry.deployment_id);
            if !handoff_bundle_export_complete(
                root,
                "retained",
                &entry.deployment_id,
                &entry.app_id,
                true,
            ) || !verified_manifest.files.contains_key(&manifest_rel)
            {
                failed.push("retained_app_data".into());
                keep.push(entry);
                continue;
            }
            let manifest_path = root.join(&manifest_rel);
            let Ok(raw) = fs::read(&manifest_path) else {
                failed.push("retained_app_data".into());
                keep.push(entry);
                continue;
            };
            let Ok(handoff) = serde_json::from_slice::<ComposeHandoff>(&raw) else {
                failed.push("retained_app_data".into());
                keep.push(entry);
                continue;
            };
            let mut removed_all = true;
            if handoff.engine != "none" {
                for vol in &handoff.volumes {
                    if remove_engine_volume(&handoff.engine, &vol.volume_name).await.is_err()
                        || !matches!(inspect_volume(&handoff.engine, &vol.volume_name).await, Ok(false))
                    {
                        removed_all = false;
                        break;
                    }
                }
            }
            if !removed_all {
                failed.push("retained_app_data".into());
                keep.push(entry);
            } else {
                order.cleaned_asset_ids.push(entry.deployment_id);
            }
        }
        store.retained_app_data = keep;
        failed
    }

    async fn prepare_rollback_handoff(
        &self,
        root: &Path,
        store: &WorkspacePartitionStore,
    ) -> Vec<String> {
        if store.direct_moves.is_empty() {
            return Vec::new();
        }
        let mut failed = Vec::new();
        let mut live_engines_cache: Option<Vec<&'static str>> = None;
        for (app_id, dm) in &store.direct_moves {
            if !is_safe_segment(app_id)
                || !is_safe_segment(&dm.original.app_id)
                || !is_safe_segment(&dm.original.deployment_id)
            {
                failed.push("rollback_resources".into());
                continue;
            }
            if handoff_bundle_export_complete(root, "rollback", app_id, &dm.original.app_id, false) {
                continue;
            }
            let staging_root = root.join(".revocation-staging");
            let staging_dir = staging_root.join(format!("rollback-{app_id}"));
            if ensure_managed_dir(&staging_root).is_err() || reset_staging_dir(&staging_dir).is_err() {
                failed.push("rollback_resources".into());
                continue;
            }
            let mut chosen_engine: Option<String> = None;
            let mut exported = Vec::new();
            // Never issue remote engine commands during local revocation; export local rollback volumes only.
            if dm.original.target_host_id == "local" && !dm.original.attached_volume_ids.is_empty() {
                let live_engines = match &live_engines_cache {
                    Some(engines) => engines.clone(),
                    None => {
                        let mut detected = Vec::new();
                        for engine in ["docker", "podman"] {
                            if ensure_target_engine(engine).await.is_ok() {
                                detected.push(engine);
                            }
                        }
                        live_engines_cache = Some(detected.clone());
                        detected
                    }
                };
                if live_engines.is_empty() {
                    if !failed.iter().any(|item| item == "engine_unavailable") {
                        failed.push("engine_unavailable".into());
                    }
                    continue;
                }
                let mut matching_engines = Vec::new();
                let mut inspect_err = false;
                for engine in &live_engines {
                    let mut any_present = false;
                    for vol in &dm.original.attached_volume_ids {
                        match inspect_volume(engine, vol).await {
                            Ok(true) => any_present = true,
                            Ok(false) => {}
                            Err(_) => {
                                inspect_err = true;
                                break;
                            }
                        }
                    }
                    if inspect_err {
                        break;
                    }
                    if any_present {
                        matching_engines.push(*engine);
                    }
                }
                if inspect_err || matching_engines.len() > 1 {
                    failed.push("rollback_resources".into());
                    continue;
                }
                if let Some(engine) = matching_engines.first().copied() {
                    chosen_engine = Some(engine.into());
                    let tpl = store
                        .applications
                        .iter()
                        .find(|a| a.app_id == dm.original.app_id)
                        .and_then(|a| a.source_template_id.as_deref())
                        .unwrap_or("");
                    let image = image_for_template(tpl);
                    let mut export_ok = true;
                    for (idx, vol_name) in dm.original.attached_volume_ids.iter().enumerate() {
                        if vol_name.trim().is_empty() || vol_name.contains(['/', '\\', '\0']) {
                            export_ok = false;
                            break;
                        }
                        match inspect_volume(engine, vol_name).await {
                            Ok(false) => continue,
                            Err(_) => {
                                export_ok = false;
                                break;
                            }
                            Ok(true) => {}
                        }
                        let logical_name = format!("rb_{idx}");
                        let file_name = format!("{logical_name}.tar");
                        let dest = staging_dir.join(&file_name);
                        match export_volume_with_image(engine, image, vol_name, &dest).await {
                            Ok(digest) => exported.push(ComposeVolumeFile {
                                logical_name,
                                volume_name: vol_name.clone(),
                                file: file_name,
                                bytes: digest.bytes,
                                sha256: digest.sha256,
                            }),
                            Err(_) => {
                                export_ok = false;
                                break;
                            }
                        }
                    }
                    if !export_ok {
                        failed.push("rollback_resources".into());
                        continue;
                    }
                }
            }
            let handoff = ComposeHandoff {
                schema_version: 1,
                deployment_id: dm.original.deployment_id.clone(),
                app_id: dm.original.app_id.clone(),
                project_id: app_id.clone(),
                engine: chosen_engine.unwrap_or_else(|| "none".into()),
                volumes: exported,
            };
            if write_secret_json_0600(&staging_dir.join("manifest.json"), &handoff).is_err() {
                failed.push("rollback_resources".into());
                continue;
            }
            let unsynced_dir = root.join("unsynced");
            let rb_dir = unsynced_dir.join("rollback");
            let target_dir = rb_dir.join(app_id);
            if ensure_managed_dir(&unsynced_dir).is_err()
                || ensure_managed_dir(&rb_dir).is_err()
                || fs::symlink_metadata(&target_dir)
                    .err()
                    .is_none_or(|e| e.kind() != io::ErrorKind::NotFound)
                || fs::rename(&staging_dir, &target_dir).is_err()
                || !handoff_bundle_export_complete(root, "rollback", app_id, &dm.original.app_id, false)
            {
                failed.push("rollback_resources".into());
            }
        }
        failed
    }

    async fn remove_rollback_resources(
        &self,
        root: &Path,
        store: &mut WorkspacePartitionStore,
        order: &mut FadeRevocationOrder,
        verified_manifest: &FadeHandoffManifest,
    ) -> Vec<String> {
        if store.direct_moves.is_empty() {
            return Vec::new();
        }
        let mut failed = Vec::new();
        let mut keep = BTreeMap::new();
        let moves = std::mem::take(&mut store.direct_moves);
        for (app_id, dm) in moves {
            let manifest_rel = format!("unsynced/rollback/{app_id}/manifest.json");
            if !handoff_bundle_export_complete(root, "rollback", &app_id, &dm.original.app_id, false)
                || !verified_manifest.files.contains_key(&manifest_rel)
            {
                failed.push("rollback_resources".into());
                keep.insert(app_id, dm);
                continue;
            }
            let manifest_path = root.join(&manifest_rel);
            let Ok(raw) = fs::read(&manifest_path) else {
                failed.push("rollback_resources".into());
                keep.insert(app_id, dm);
                continue;
            };
            let Ok(handoff) = serde_json::from_slice::<ComposeHandoff>(&raw) else {
                failed.push("rollback_resources".into());
                keep.insert(app_id, dm);
                continue;
            };
            let mut removed_all = true;
            if dm.original.target_host_id == "local" && handoff.engine != "none" {
                for vol in &handoff.volumes {
                    if remove_engine_volume(&handoff.engine, &vol.volume_name).await.is_err()
                        || !matches!(inspect_volume(&handoff.engine, &vol.volume_name).await, Ok(false))
                    {
                        removed_all = false;
                        break;
                    }
                }
            }
            if !removed_all {
                failed.push("rollback_resources".into());
                keep.insert(app_id, dm);
            } else {
                order.cleaned_asset_ids.push(dm.original.deployment_id);
            }
        }
        store.direct_moves = keep;
        failed
    }

    pub(crate) async fn apply_five_step_revocation(
        &self,
        reg: &mut PersistedFadeRegistry,
        mut order: FadeRevocationOrder,
        simulate_failure: Option<&str>,
    ) -> Result<FadeRevocationOrder, CommandError> {
        let id = order.workspace_id.clone();
        if let Some(pending) = reg.pending_revocations.get(&id) {
            if pending.workspace_id != id || pending.revocation_id != order.revocation_id {
                return Err(fade_err(ErrorCode::AuthScopeViolation, "已有其他撤权单待处理", ""));
            }
            order = pending.clone();
        }
        if id != FadeWorkspace::canonical_org_workspace_id(&order.org_instance_id, &order.organization_id)
            || self.fade_workspace_dir(&id).file_name() != Some(std::ffi::OsStr::new(&id))
        {
            return Err(fade_err(ErrorCode::AuthScopeViolation, "撤权工作空间标识不一致", ""));
        }
        let ws = reg.workspaces.iter_mut().find(|w| {
            w.workspace_id == id
                && w.workspace_type == FadeWorkspaceType::Organization
                && w.organization_id.as_ref() == Some(&order.organization_id)
                && w.org_instance_id.as_ref() == Some(&order.org_instance_id)
                && w.active_member_id.as_ref() == Some(&order.member_id)
                && w.device_id == reg.device_id
                && order.target_device_id.as_ref().is_none_or(|d| d == &reg.device_id)
        }).ok_or_else(|| fade_err(ErrorCode::AuthScopeViolation, "撤权单与当前组织、成员或设备不匹配", ""))?;
        let url = ws.org_server_url.clone();
        ws.connection_state = FadeConnectionState::RevokedLocked;
        ws.updated_at = Utc::now().to_rfc3339();
        reg.org_tokens.remove(&id);
        reg.offline_leases.remove(&id);
        if reg.active_workspace_id == id {
            reg.active_workspace_id = PERSONAL_WORKSPACE_ID.into();
        }

        // Only the local outbox, never a server poll response, can certify local deletion.
        let cleanup_committed = reg.pending_revocations.get(&id).is_some_and(|pending| {
            matches!(pending.state, FadeRevocationState::CleanedVerified | FadeRevocationState::UnsyncedQuarantined)
        });
        if !cleanup_committed {
            order.state = FadeRevocationState::WorkspaceLocked;
            reg.pending_revocations.insert(id.clone(), order.clone());
            self.save_fade_registry(reg)?;
            let root = self.fade_workspace_dir(&id);
            let parent = self.fade_root_dir().join("workspaces");
            for dir in [&parent, &root] {
                directory(dir).map_err(|_| fade_err(ErrorCode::InternalError, "工作区目录异常，清理保持锁定", ""))?;
            }
            // Immediately close active SSH reverse tunnels and purge Caddy routes for this workspace (Decision #15).
            self.teardown_workspace_tunnels(&id).await;
            let backup_plan_ids: Vec<String> = fs::read_to_string(root.join("v2-state").join("backup-plans.json"))
                .ok()
                .and_then(|raw| serde_json::from_str::<Vec<wpmmcc_protocol::BackupPlanRecord>>(&raw).ok())
                .map(|plans| plans.into_iter().map(|p| p.plan_id).collect())
                .unwrap_or_default();
            let mut store = self.load_workspace_partition(&id)?;
            let key = reg.org_pubkeys.get(&id).cloned();
            let mut failed = if scope_valid(&store, &order, &reg.device_id) {
                let mut errs = self.prepare_compose_handoff(&root, &mut store, &order, &reg.device_id, key.as_deref()).await;
                if errs.is_empty() {
                    errs.extend(self.prepare_retained_app_handoff(&root, &store).await);
                }
                if errs.is_empty() {
                    errs.extend(self.prepare_rollback_handoff(&root, &store).await);
                }
                errs
            } else {
                vec!["resource_scope".into()]
            };
            if failed.is_empty()
                && let (Some(u), Some(pk)) = (url.as_deref(), key.as_deref())
                && root.join("handoff.json").is_file()
                && !root.join("handoff.sig").is_file()
            {
                let _ = upload_handoff_and_store_receipt(&root, &order, &reg.device_id, u, pk).await;
            }
            if failed.is_empty()
                && let Some(manifest) = verified_handoff_manifest(&root, &order, &reg.device_id, key.as_deref())
            {
                failed = self.remove_compose_resources(&root, &mut store, &order, &manifest).await;
                if failed.is_empty() {
                    failed = self.remove_retained_app_resources(&root, &mut store, &mut order, &manifest).await;
                }
                if failed.is_empty() {
                    failed = self.remove_rollback_resources(&root, &mut store, &mut order, &manifest).await;
                }
                if failed.is_empty() {
                    self.save_workspace_partition(&id, &store)?;
                }
            }
            if failed.is_empty() {
                failed = cleanup(
                    &root, &mut store, &mut order, &reg.device_id,
                    key.as_deref(), simulate_failure,
                );
                // O-03.3: If `ensure_handoff` just generated `handoff.json` without `handoff.sig` and `org_server_url`
                // is configured, upload `manifest` + `files_b64` via `POST /v1/org/revocations/{id}/handoff`,
                // verify `receipt_signature_b64`, write `handoff.sig`, and complete cleanup in the SAME cycle!
                if failed.as_slice() == ["handoff_pending"]
                    && let (Some(u), Some(pk)) = (url.as_deref(), key.as_deref())
                    && upload_handoff_and_store_receipt(&root, &order, &reg.device_id, u, pk).await
                    && let Some(manifest) =
                        verified_handoff_manifest(&root, &order, &reg.device_id, Some(pk))
                {
                    failed = self
                        .remove_compose_resources(&root, &mut store, &order, &manifest)
                        .await;
                    if failed.is_empty() {
                        failed = self
                            .remove_retained_app_resources(&root, &mut store, &mut order, &manifest)
                            .await;
                    }
                    if failed.is_empty() {
                        failed = self
                            .remove_rollback_resources(&root, &mut store, &mut order, &manifest)
                            .await;
                    }
                    if failed.is_empty() {
                        self.save_workspace_partition(&id, &store)?;
                        failed = cleanup(
                            &root,
                            &mut store,
                            &mut order,
                            &reg.device_id,
                            key.as_deref(),
                            simulate_failure,
                        );
                    }
                }
            }
            if failed.is_empty() {
                let secrets = self.effective_secrets();
                let mut vault_purge_failed = false;
                for ns in [
                    "__integrations__",
                    "__mcp_platform__",
                    "__data_connections__",
                    crate::workflow_bridge::WORKFLOW_RUNNERS_SECRET_NS,
                    "__byo_models__",
                ] {
                    if let Err(e) = secrets.purge_scope_entries(ns, Some(&id))
                        && !matches!(e, wpmmcc_pm_engine::PmError::KeyringUnavailable(_))
                    {
                        vault_purge_failed = true;
                    }
                }
                for key_name in [
                    "oss_secret_key",
                    "r2_secret_key",
                    "cf_tunnel_token",
                    "byo_model_api_key",
                    "webdav_password",
                    "backup_passphrase",
                    "mcp_tokens",
                    "git_token_github",
                    "git_token_gitlab",
                    "git_token_gitee",
                    "git_token_gitea",
                    "git_token_forgejo",
                ] {
                    if let Err(e) = secrets.delete_integration_secret(&id, key_name)
                        && !matches!(e, wpmmcc_pm_engine::PmError::KeyringUnavailable(_))
                    {
                        vault_purge_failed = true;
                    }
                }
                for pid in &backup_plan_ids {
                    for suffix in ["ak", "sk", "pass"] {
                        let bkey = format!("backup_plan_{pid}_{suffix}");
                        if let Err(e) = secrets.delete_integration_secret(&id, &bkey)
                            && !matches!(e, wpmmcc_pm_engine::PmError::KeyringUnavailable(_))
                        {
                            vault_purge_failed = true;
                        }
                    }
                }
                let _ = secrets.delete_membership_secret(&id, "org_bearer_token");
                if vault_purge_failed {
                    failed.push("org_vault_secrets".to_string());
                }
            }
            order.state = if failed.is_empty() {
                FadeRevocationState::UnsyncedQuarantined
            } else {
                FadeRevocationState::LockedRetryPending
            };
            order.last_failure_reason = (!failed.is_empty()).then(|| format!("Pending: {failed:?}"));
            order.failed_asset_ids = failed;
            order.updated_at = Utc::now().to_rfc3339();
            self.save_workspace_partition(&id, &store)?;
            reg.pending_revocations.insert(id.clone(), order.clone());
            self.save_fade_registry(reg)?;
        }
        // The durable outbox must exist before dropping the proof needed for interrupted cleanup.
        if order.state == FadeRevocationState::UnsyncedQuarantined {
            for name in ["handoff.json", "handoff.sig"] {
                if let Err(err) = fs::remove_file(self.fade_workspace_dir(&id).join(name))
                    && err.kind() != io::ErrorKind::NotFound
                {
                    order.state = FadeRevocationState::LockedRetryPending;
                    order.failed_asset_ids = vec![name.into()];
                    order.last_failure_reason = Some("HANDOFF_METADATA_CLEANUP_PENDING".into());
                    break;
                }
            }
            if order.failed_asset_ids.is_empty() {
                reg.member_grants.remove(&id);
                reg.device_records.remove(&id);
                reg.org_pubkeys.remove(&id);
                order.state = FadeRevocationState::CleanedVerified;
                reg.pending_revocations.insert(id.clone(), order.clone());
                self.save_fade_registry(reg)?;
            }
        }
        let acknowledged = match url {
            Some(url) => send_receipt(&url, &reg.device_id, &order).await,
            None => false,
        };
        if acknowledged && order.state == FadeRevocationState::CleanedVerified {
            reg.pending_revocations.remove(&id);
            self.save_fade_registry(reg)?;
        } else if !acknowledged && order.state == FadeRevocationState::CleanedVerified {
            order.state = FadeRevocationState::LockedRetryPending;
            order.last_failure_reason = Some("LOCAL_CLEANED_RECEIPT_PENDING".into());
        }
        Ok(order)
    }
}

async fn upload_handoff_and_store_receipt(
    root: &Path,
    order: &FadeRevocationOrder,
    device: &str,
    org_url: &str,
    org_pubkey: &str,
) -> bool {
    use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
    let manifest_path = root.join("handoff.json");
    let sig_path = root.join("handoff.sig");
    if !fs::symlink_metadata(&manifest_path).is_ok_and(|m| m.is_file())
        || fs::symlink_metadata(&sig_path).is_ok_and(|m| m.is_file())
    {
        return false;
    }
    let Ok(raw_manifest) = fs::read(&manifest_path) else {
        return false;
    };
    let Ok(manifest) = serde_json::from_slice::<FadeHandoffManifest>(&raw_manifest) else {
        return false;
    };
    if !manifest.matches_order(order, device) {
        return false;
    }
    let mut files_b64 = BTreeMap::new();
    for (rel_path, expected_sha) in &manifest.files {
        let file_path = root.join(rel_path);
        let Ok(actual_sha) = digest_file(&file_path) else {
            return false;
        };
        if &actual_sha != expected_sha {
            return false;
        }
        let Ok(bytes) = fs::read(&file_path) else {
            return false;
        };
        files_b64.insert(rel_path.clone(), B64.encode(&bytes));
    }

    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
    else {
        return false;
    };
    let endpoint = format!(
        "{}/v1/org/revocations/{}/handoff",
        org_url.trim_end_matches('/'),
        order.revocation_id
    );
    let Ok(resp) = client
        .post(&endpoint)
        .json(&json!({
            "manifest": manifest,
            "files_b64": files_b64,
        }))
        .send()
        .await
    else {
        return false;
    };
    if !resp.status().is_success() {
        return false;
    }
    let Ok(body) = resp.json::<Value>().await else {
        return false;
    };
    if body["ok"] != true {
        return false;
    }
    if let Some(returned_rev) = body["revocation_id"].as_str()
        && returned_rev != order.revocation_id
    {
        return false;
    }
    let Some(sig_b64) = body["receipt_signature_b64"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    if !manifest.verify_receipt(org_pubkey, sig_b64) {
        return false;
    }
    atomic_write_bytes_with_options(
        &sig_path,
        sig_b64.as_bytes(),
        &AtomicWriteOptions {
            mode: Some(0o600),
            symlink_policy: wpmmcc_pm_engine::fs_atomic::SymlinkPolicy::RejectSymlink,
            ..Default::default()
        },
    )
    .is_ok()
}

async fn send_receipt(url: &str, device: &str, order: &FadeRevocationOrder) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    let is_loopback = lower.starts_with("http://127.0.0.1")
        || lower.starts_with("https://127.0.0.1")
        || lower.starts_with("http://localhost")
        || lower.starts_with("https://localhost");
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::none());
    if is_loopback {
        builder = builder.no_proxy();
    }
    let Ok(client) = builder.build() else {
        return false;
    };
    let Ok(response) = client
        .post(format!("{}/v1/org/revocations/{}/receipt", url.trim_end_matches('/'), order.revocation_id))
        .json(&json!({
            "device_id": device,
            "state": order.state,
            "cleaned_asset_ids": order.cleaned_asset_ids,
            "failed_asset_ids": order.failed_asset_ids,
            "last_failure_reason": order.last_failure_reason,
        }))
        .send()
        .await
    else {
        return false;
    };
    if !response.status().is_success() {
        return false;
    }
    let Ok(body) = response.json::<Value>().await else {
        return false;
    };
    body["ok"] == true && body["device_id"] == device
        && body["revocation"]["revocation_id"] == order.revocation_id
        && body["revocation"]["state"] == json!(order.state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProfileConfig;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use wpmmcc_protocol::FadeRevocationTrigger;

    fn fixture() -> (PathBuf, CommandBus, PersistedFadeRegistry, FadeRevocationOrder) {
        let tmp = std::env::temp_dir().join(format!("fade-revoke-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&tmp, Some("revoke")));
        let mut reg = bus.load_fade_registry().unwrap();
        let mut ws = reg.workspaces[0].clone();
        ws.workspace_id = FadeWorkspace::canonical_org_workspace_id("inst", "org");
        ws.workspace_type = FadeWorkspaceType::Organization;
        ws.org_instance_id = Some("inst".into());
        ws.organization_id = Some("org".into());
        ws.active_member_id = Some("member".into());
        let id = ws.workspace_id.clone();
        reg.workspaces.push(ws);
        reg.active_workspace_id = id.clone();
        let order = FadeRevocationOrder {
            workspace_id: id,
            revocation_id: "rev_test".into(),
            org_instance_id: "inst".into(),
            organization_id: "org".into(),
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
            issued_at: Utc::now().to_rfc3339(),
            updated_at: Utc::now().to_rfc3339(),
        };
        (tmp, bus, reg, order)
    }

    #[tokio::test]
    async fn revocation_preserves_bytes_until_matching_receipt_and_retries_only_delivery() {
        let (tmp, bus, mut reg, order) = fixture();
        let id = order.workspace_id.clone();
        let root = bus.fade_workspace_dir(&id);
        let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        reg.org_pubkeys.insert(id.clone(), STANDARD.encode(pair.public_key().as_ref()));
        let file = root.join("unsynced/a/b/same");
        let empty = root.join("unsynced/c/same");
        for (path, bytes) in [(&file, &[0, 255, 128][..]), (&empty, &[][..])] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            atomic_write_bytes(path, bytes).unwrap();
        }
        let pending = bus.apply_five_step_revocation(&mut reg, order, None).await.unwrap();
        assert_eq!(pending.failed_asset_ids, ["handoff_pending"]);
        assert_eq!(fs::read(&file).unwrap(), [0, 255, 128]);
        assert!(empty.is_file());
        let mut reg = bus.load_fade_registry().unwrap();
        assert_eq!(reg.active_workspace_id, PERSONAL_WORKSPACE_ID);
        assert_eq!(reg.workspaces[1].connection_state, FadeConnectionState::RevokedLocked);
        let get_manifest = || -> FadeHandoffManifest {
            serde_json::from_slice(&fs::read(root.join("handoff.json")).unwrap()).unwrap()
        };
        let sign = |m: FadeHandoffManifest| {
            let sig = STANDARD.encode(pair.sign(&m.signing_bytes().unwrap()).as_ref());
            atomic_write_bytes(&root.join("handoff.sig"), sig.as_bytes()).unwrap();
        };
        assert_eq!(get_manifest().files.len(), 2);
        atomic_write_bytes(&root.join("handoff.sig"), b"invalid").unwrap();
        let pending = bus.apply_five_step_revocation(&mut reg, pending, None).await.unwrap();
        assert_eq!(pending.failed_asset_ids, ["handoff_pending"]);
        assert!(file.is_file() && empty.is_file());
        sign(get_manifest());
        bus.handle_fade_command(&CallerContext::HumanUi, CommandRequest::FadeWorkspaceList)
            .await.unwrap();
        assert!(file.is_file() && empty.is_file());
        fs::remove_file(&empty).unwrap();
        atomic_write_bytes(&file, b"late edit").unwrap();
        let pending = bus.apply_five_step_revocation(&mut reg, pending, None).await.unwrap();
        assert_eq!(pending.failed_asset_ids, ["handoff_pending"]);
        assert_eq!(get_manifest().files.len(), 1);
        assert_eq!(fs::read(&file).unwrap(), b"late edit");
        sign(get_manifest());
        let result = bus.apply_five_step_revocation(&mut reg, pending, None).await.unwrap();
        assert_eq!(result.last_failure_reason.as_deref(), Some("LOCAL_CLEANED_RECEIPT_PENDING"));
        assert!(!file.exists());
        let mut reg = bus.load_fade_registry().unwrap();
        let saved = reg.pending_revocations[&id].clone();
        assert_eq!(saved.state, FadeRevocationState::CleanedVerified);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        atomic_write_bytes(&file, b"do not replay cleanup").unwrap();
        bus.apply_five_step_revocation(&mut reg, saved, None).await.unwrap();
        assert!(file.is_file());
        let _ = fs::remove_dir_all(tmp);
    }

    #[tokio::test]
    async fn revocation_startup_drops_stale_online_access_and_resumes_pending_without_ui() {
        let (tmp, bus, mut reg, mut order) = fixture();
        let id = order.workspace_id.clone();
        reg.workspaces[1].connection_state = FadeConnectionState::ActiveOnline;
        reg.workspaces[1].offline_allowed = false;
        bus.save_fade_registry(&reg).unwrap();
        bus.invalidate_stale_online_state().unwrap();
        let mut reg = bus.load_fade_registry().unwrap();
        assert_eq!(reg.workspaces[1].connection_state, FadeConnectionState::OfflineLeaseExpired);
        order.state = FadeRevocationState::WorkspaceLocked;
        reg.pending_revocations.insert(id.clone(), order);
        bus.save_fade_registry(&reg).unwrap();
        bus.refresh_org_policies().await.unwrap();
        let reg = bus.load_fade_registry().unwrap();
        assert_eq!(reg.active_workspace_id, PERSONAL_WORKSPACE_ID);
        assert_eq!(reg.workspaces[1].connection_state, FadeConnectionState::RevokedLocked);
        assert_eq!(reg.pending_revocations[&id].state, FadeRevocationState::CleanedVerified);
        drop(bus);
        let _ = fs::remove_dir_all(tmp);
    }

    #[tokio::test]
    async fn revocation_handoff_covers_only_registered_local_assets() {
        let (tmp, bus, mut reg, order) = fixture();
        let id = order.workspace_id.clone();
        let root = bus.fade_workspace_dir(&id);
        let other = bus.fade_workspace_dir(PERSONAL_WORKSPACE_ID).join("backups/save.json");
        let backup = root.join("backups/save.json");
        for file in [&backup, &other] {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            atomic_write_bytes(file, b"private backup").unwrap();
        }
        let mut store = bus.load_workspace_partition(&id).unwrap();
        store.backups.push(FadeAppBackupRecord {
            backup_id: "save".into(),
            workspace_id: id.clone(),
            app_id: "a".into(),
            release_id: "r".into(),
            archive_path: backup.to_string_lossy().into_owned(),
            sha256: sha256_bytes(b"private backup"),
            created_at: Utc::now().to_rfc3339(),
            format_version: 0,
            source_host_id: String::new(),
        });
        bus.save_workspace_partition(&id, &store).unwrap();
        fs::create_dir_all(root.join("apps/unknown")).unwrap();
        let pending = bus.apply_five_step_revocation(&mut reg, order, None).await.unwrap();
        assert_eq!(pending.failed_asset_ids, ["apps"]);
        assert!(backup.is_file());
        fs::remove_dir(root.join("apps/unknown")).unwrap();
        let pair = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        reg.org_pubkeys.insert(id, STANDARD.encode(pair.public_key().as_ref()));
        let pending = bus.apply_five_step_revocation(&mut reg, pending, None).await.unwrap();
        let manifest: FadeHandoffManifest = serde_json::from_slice(&fs::read(root.join("handoff.json")).unwrap()).unwrap();
        assert_eq!(manifest.files["backups/save.json"], sha256_bytes(b"private backup"));
        let sig = STANDARD.encode(pair.sign(&manifest.signing_bytes().unwrap()).as_ref());
        atomic_write_bytes(&root.join("handoff.sig"), sig.as_bytes()).unwrap();
        bus.apply_five_step_revocation(&mut reg, pending, None).await.unwrap();
        assert!(!backup.exists());
        assert_eq!(fs::read(other).unwrap(), b"private backup");
        drop(bus);
        let _ = fs::remove_dir_all(tmp);
    }

    #[tokio::test]
    async fn revocation_archive_requires_exact_bytes_and_accounts_for_interrupted_removal() {
        let (tmp, bus, mut reg, order) = fixture();
        let id = order.workspace_id.clone();
        let root = bus.fade_workspace_dir(&id);
        let backup = root.join("backups/fbak_a.tar.zst");
        let staging = root.join("backups/.staging");
        fs::create_dir_all(&staging).unwrap();
        let bytes = [0, 0xff, 0x80, 0x22];
        let pair = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        reg.org_pubkeys.insert(id.clone(), STANDARD.encode(pair.public_key().as_ref()));
        let mut store = bus.load_workspace_partition(&id).unwrap();
        store.backups.push(FadeAppBackupRecord {
            backup_id: "fbak_a".into(), workspace_id: id.clone(), app_id: "fapp_a".into(),
            release_id: "frel_a".into(), archive_path: backup.to_string_lossy().into_owned(),
            sha256: sha256_bytes(&bytes), created_at: Utc::now().to_rfc3339(),
            format_version: 1, source_host_id: "local".into(),
        });
        let mut invalid = store.backups[0].clone();
        invalid.format_version = 2;
        assert!(backup_name(&invalid).is_none());
        invalid.format_version = 1;
        invalid.backup_id = "../fbak_a".into();
        assert!(backup_name(&invalid).is_none());
        invalid.backup_id = "fbak_a".into();
        invalid.source_host_id.clear();
        assert!(backup_name(&invalid).is_none());
        bus.save_workspace_partition(&id, &store).unwrap();
        let pending = bus.apply_five_step_revocation(&mut reg, order, None).await.unwrap();
        assert_eq!(pending.failed_asset_ids, ["handoff_io"]);
        atomic_write_bytes(&backup, b"wrong bytes").unwrap();
        let pending = bus.apply_five_step_revocation(&mut reg, pending, None).await.unwrap();
        assert_eq!(pending.failed_asset_ids, ["handoff_io"]);
        assert_eq!(fs::read(&backup).unwrap(), b"wrong bytes");
        atomic_write_bytes(&backup, &bytes).unwrap();
        atomic_write_bytes(&staging.join("unfinished"), b"partial").unwrap();
        let pending = bus.apply_five_step_revocation(&mut reg, pending, None).await.unwrap();
        assert_eq!(pending.failed_asset_ids, ["backups"]);
        assert!(backup.exists());
        fs::remove_file(staging.join("unfinished")).unwrap();
        let pending = bus.apply_five_step_revocation(&mut reg, pending, None).await.unwrap();
        assert_eq!(pending.failed_asset_ids, ["handoff_pending"]);
        let manifest: FadeHandoffManifest = serde_json::from_slice(&fs::read(root.join("handoff.json")).unwrap()).unwrap();
        assert_eq!(manifest.files["backups/fbak_a.tar.zst"], sha256_bytes(&bytes));
        let sig = STANDARD.encode(pair.sign(&manifest.signing_bytes().unwrap()).as_ref());
        atomic_write_bytes(&root.join("handoff.sig"), sig.as_bytes()).unwrap();
        fs::remove_file(&backup).unwrap();
        let mut restarted = bus.load_fade_registry().unwrap();
        let done = bus.apply_five_step_revocation(&mut restarted, pending, None).await.unwrap();
        assert_eq!(done.last_failure_reason.as_deref(), Some("LOCAL_CLEANED_RECEIPT_PENDING"));
        assert_eq!(restarted.pending_revocations[&id].state, FadeRevocationState::CleanedVerified);
        assert_eq!(done.cleaned_asset_ids, ["fbak_a"]);
        assert!(!staging.exists());
        assert!(bus.load_workspace_partition(&id).unwrap().backups.is_empty());
        let _ = fs::remove_dir_all(tmp);
    }

    #[tokio::test]
    async fn revocation_preserves_unrecognized_container_state_and_other_workspaces() {
        let (tmp, bus, mut reg, order) = fixture();
        let root = bus.fade_workspace_dir(&order.workspace_id);
        let index = root.join("v2-state/containers.json");
        let other = bus.v2_store_dir_for_ws(PERSONAL_WORKSPACE_ID).unwrap().join("containers.json");
        fs::create_dir_all(index.parent().unwrap()).unwrap();
        atomic_write_bytes(&other, b"personal").unwrap();
        atomic_write_bytes(&index, b"not a registry").unwrap();
        let pending = bus.apply_five_step_revocation(&mut reg, order, None).await.unwrap();
        assert_eq!(pending.failed_asset_ids, ["v2-state"]);
        assert_eq!(fs::read(&index).unwrap(), b"not a registry");
        atomic_write_bytes(&index, b"[]").unwrap();
        let done = bus.apply_five_step_revocation(&mut reg, pending, None).await.unwrap();
        assert_eq!(done.last_failure_reason.as_deref(), Some("LOCAL_CLEANED_RECEIPT_PENDING"));
        assert_eq!(reg.pending_revocations[&done.workspace_id].state, FadeRevocationState::CleanedVerified);
        assert!(!index.exists());
        assert_eq!(fs::read(&other).unwrap(), b"personal");
        let _ = fs::remove_dir_all(tmp);
    }

    #[tokio::test]
    async fn revocation_rejects_unknown_projects_and_preserves_sources_on_manifest_error() {
        let (tmp, bus, mut reg, order) = fixture();
        let root = bus.fade_workspace_dir(&order.workspace_id);
        let unknown = root.join("projects/unowned");
        fs::create_dir_all(&unknown).unwrap();
        fs::create_dir_all(root.join("unsynced")).unwrap();
        let file = root.join("unsynced/original");
        atomic_write_bytes(&file, b"only copy").unwrap();
        let pending = bus.apply_five_step_revocation(&mut reg, order, None).await.unwrap();
        assert_eq!(pending.failed_asset_ids, ["unregistered_project"]);
        assert!(unknown.is_dir());
        fs::remove_dir(unknown).unwrap();
        fs::create_dir(root.join("handoff.json")).unwrap();
        let mut reopened = bus.load_fade_registry().unwrap();
        let pending = bus.apply_five_step_revocation(&mut reopened, pending, None).await.unwrap();
        assert_eq!(pending.failed_asset_ids, ["handoff_io"]);
        assert_eq!(fs::read(file).unwrap(), b"only copy");
        let _ = fs::remove_dir_all(tmp);
    }

    #[tokio::test]
    async fn revocation_does_not_certify_failed_cleanup_or_wrong_device() {
        let (tmp, bus, mut reg, mut order) = fixture();
        let root = bus.fade_workspace_dir(&order.workspace_id);
        fs::create_dir_all(&root).unwrap();
        let blocked = root.join("v2-state");
        atomic_write_bytes(&blocked, b"not a directory").unwrap();
        order.target_device_id = Some("other-device".into());
        assert!(bus.apply_five_step_revocation(&mut reg, order.clone(), None).await.is_err());
        assert!(reg.pending_revocations.is_empty());
        order.target_device_id = Some(reg.device_id.clone());
        let pending = bus.apply_five_step_revocation(&mut reg, order, None).await.unwrap();
        assert_eq!(pending.state, FadeRevocationState::LockedRetryPending);
        assert_eq!(pending.failed_asset_ids, ["v2-state"]);
        assert!(blocked.is_file());
        fs::remove_file(blocked).unwrap();
        let mut reopened = bus.load_fade_registry().unwrap();
        bus.apply_five_step_revocation(&mut reopened, pending, None).await.unwrap();
        assert_eq!(reopened.pending_revocations.values().next().unwrap().state, FadeRevocationState::CleanedVerified);
        let _ = fs::remove_dir_all(tmp);
    }

    fn compose_fixture(
        order: &FadeRevocationOrder,
        app_id: &str,
        release_id: &str,
        deployment_id: &str,
    ) -> (FadeApplication, FadeRelease, FadeDeployment) {
        let now = Utc::now().to_rfc3339();
        let env = |asset_type: FadeAssetType, id: &str, host_id: Option<String>| FadeAssetEnvelope {
            workspace_id: order.workspace_id.clone(),
            workspace_type: FadeWorkspaceType::Organization,
            organization_id: Some(order.organization_id.clone()),
            asset_type,
            asset_id: id.into(),
            display_name: id.into(),
            owner_id: order.organization_id.clone(),
            created_by: order.member_id.clone(),
            policy_version: 1,
            host_id,
            remote_only: false,
            export_allowed: false,
            created_at: now.clone(),
            updated_at: now.clone(),
        };
        let app = FadeApplication {
            envelope: env(FadeAssetType::Application, app_id, None),
            app_id: app_id.into(),
            name: "Org n8n".into(),
            app_type: wpmmcc_protocol::FadeAppType::ContainerService,
            origin_kind: "direct_template".into(),
            source_template_id: Some("tpl_official_n8n_workflows".into()),
            source_project_id: None,
            source_project_root_path: None,
            source_archive_path: None,
            has_source_code: false,
            license_spdx: "Apache-2.0".into(),
            license_allows_modification: true,
            active_release_id: Some(release_id.into()),
            shortcut_spec: None,
            data_connection_spec: None,
            workflow_node_capable: true,
            workflow_node_descriptor: None,
        };
        let release = FadeRelease {
            envelope: env(FadeAssetType::Release, release_id, None),
            release_id: release_id.into(),
            app_id: app_id.into(),
            version: "1.0.0".into(),
            artifact_sha256: sha256_bytes(b"digest"),
            source_project_id: None,
            source_checkpoint_id: None,
            entrypoint_spec: "deploy/docker-compose.yml".into(),
            default_port: 5678,
            notes: String::new(),
        };
        let dep = FadeDeployment {
            envelope: env(FadeAssetType::Deployment, deployment_id, Some("local".into())),
            deployment_id: deployment_id.into(),
            app_id: app_id.into(),
            release_id: release_id.into(),
            previous_release_id: None,
            target_host_id: "local".into(),
            host_port: 15678,
            driver_kind: "docker_compose".into(),
            runtime_state: "stopped".into(),
            business_health_state: "unknown".into(),
            runtime_pid: None,
            access_url: Some("http://127.0.0.1:15678".into()),
            container_id: Some("ctr_real_compose_1".into()),
            attached_volume_ids: vec!["wpmmcc-proj_compose_n8n_data".into()],
            last_health_checked_at: None,
            last_error: None,
        };
        (app, release, dep)
    }

    fn write_compose_export(root: &Path, dep: &FadeDeployment, volume_bytes: &[u8]) -> PathBuf {
        let dir = root.join("unsynced/compose").join(&dep.deployment_id);
        fs::create_dir_all(&dir).unwrap();
        let vol_file = dir.join("n8n_data.tar");
        atomic_write_bytes(&vol_file, volume_bytes).unwrap();
        let manifest = ComposeHandoff {
            schema_version: 1,
            deployment_id: dep.deployment_id.clone(),
            app_id: dep.app_id.clone(),
            project_id: "proj_compose".into(),
            engine: "docker".into(),
            volumes: vec![ComposeVolumeFile {
                logical_name: "n8n_data".into(),
                volume_name: "wpmmcc-proj_compose_n8n_data".into(),
                file: "n8n_data.tar".into(),
                bytes: volume_bytes.len() as u64,
                sha256: sha256_bytes(volume_bytes),
            }],
        };
        write_secret_json_0600(&dir.join("manifest.json"), &manifest).unwrap();
        dir
    }

    #[test]
    fn revocation_compose_export_marker_requires_exact_files() {
        let (tmp, bus, _reg, order) = fixture();
        let root = bus.fade_workspace_dir(&order.workspace_id);
        let (_, _, dep) = compose_fixture(&order, "fapp_compose", "frel_compose", "fdep_compose");
        let vol_bytes = b"tar-volume-payload";
        let export_dir = write_compose_export(&root, &dep, vol_bytes);
        assert!(compose_export_complete(&root, &dep));

        let vol_path = export_dir.join("n8n_data.tar");
        let mut tampered = vol_bytes.to_vec();
        tampered[0] ^= 0xff;
        atomic_write_bytes(&vol_path, &tampered).unwrap();
        assert!(!compose_export_complete(&root, &dep));
        atomic_write_bytes(&vol_path, vol_bytes).unwrap();
        assert!(compose_export_complete(&root, &dep));

        fs::remove_file(&vol_path).unwrap();
        assert!(!compose_export_complete(&root, &dep));
        atomic_write_bytes(&vol_path, vol_bytes).unwrap();
        assert!(compose_export_complete(&root, &dep));

        let extra = export_dir.join("extra.txt");
        atomic_write_bytes(&extra, b"unexpected").unwrap();
        assert!(!compose_export_complete(&root, &dep));
        fs::remove_file(&extra).unwrap();
        assert!(compose_export_complete(&root, &dep));

        let mut wrong_dep = dep.clone();
        wrong_dep.deployment_id = "fdep_other".into();
        assert!(!compose_export_complete(&root, &wrong_dep));
        let manifest_path = export_dir.join("manifest.json");
        let orig_manifest = fs::read(&manifest_path).unwrap();
        let mut bad_manifest: ComposeHandoff = serde_json::from_slice(&orig_manifest).unwrap();
        bad_manifest.deployment_id = "fdep_other".into();
        atomic_write_bytes(&manifest_path, &serde_json::to_vec(&bad_manifest).unwrap()).unwrap();
        assert!(!compose_export_complete(&root, &dep));
        atomic_write_bytes(&manifest_path, &orig_manifest).unwrap();
        assert!(compose_export_complete(&root, &dep));

        #[cfg(unix)]
        {
            let target = tmp.join("external-manifest.json");
            atomic_write_bytes(&target, &orig_manifest).unwrap();
            fs::remove_file(&manifest_path).unwrap();
            std::os::unix::fs::symlink(&target, &manifest_path).unwrap();
            assert!(!compose_export_complete(&root, &dep));
        }
        drop(bus);
        let _ = fs::remove_dir_all(tmp);
    }

    #[test]
    fn revocation_compose_deployment_blocks_until_export_complete() {
        let (tmp, bus, reg, order) = fixture();
        let root = bus.fade_workspace_dir(&order.workspace_id);
        let (app, release, dep) = compose_fixture(&order, "fapp_block", "frel_block", "fdep_block");
        let mut store = bus.load_workspace_partition(&order.workspace_id).unwrap();
        store.applications.push(app);
        store.releases.push(release);
        store.deployments.push(dep.clone());

        let before = resource_failures(&root, &store, &order, &reg.device_id, None);
        assert!(before.contains(&dep.deployment_id));

        write_compose_export(&root, &dep, b"n8n-volume-bytes");
        let after = resource_failures(&root, &store, &order, &reg.device_id, None);
        assert!(!after.contains(&dep.deployment_id));
        assert!(after.is_empty());

        drop(bus);
        let _ = fs::remove_dir_all(tmp);
    }

    #[test]
    fn revocation_receipt_does_not_consume_handoff_while_engine_resources_remain() {
        let (tmp, bus, reg, mut order) = fixture();
        let id = order.workspace_id.clone();
        let root = bus.fade_workspace_dir(&id);
        let pair = Ed25519KeyPair::from_seed_unchecked(&[11; 32]).unwrap();
        let pubkey = STANDARD.encode(pair.public_key().as_ref());
        let (app, release, dep) = compose_fixture(&order, "fapp_guard", "frel_guard", "fdep_guard");
        let app_cfg = root.join("apps").join(&app.app_id).join("wpmmcc.json");
        fs::create_dir_all(app_cfg.parent().unwrap()).unwrap();
        atomic_write_bytes(&app_cfg, b"{\"project_id\":\"proj_guard\"}").unwrap();
        let export_dir = write_compose_export(&root, &dep, b"volume-tar-bytes");

        let mut store = bus.load_workspace_partition(&id).unwrap();
        store.applications.push(app);
        store.releases.push(release);
        store.deployments.push(dep);

        let first = cleanup(&root, &mut store, &mut order, &reg.device_id, Some(&pubkey), None);
        assert_eq!(first, ["handoff_pending"]);
        let manifest: FadeHandoffManifest =
            serde_json::from_slice(&fs::read(root.join("handoff.json")).unwrap()).unwrap();
        assert!(manifest.files.contains_key("apps/fapp_guard/wpmmcc.json"));
        assert!(manifest.files.contains_key("unsynced/compose/fdep_guard/manifest.json"));
        assert!(manifest.files.contains_key("unsynced/compose/fdep_guard/n8n_data.tar"));

        let sig = STANDARD.encode(pair.sign(&manifest.signing_bytes().unwrap()).as_ref());
        atomic_write_bytes(&root.join("handoff.sig"), sig.as_bytes()).unwrap();
        assert!(handoff_receipt_verified(&root, &order, &reg.device_id, Some(&pubkey)));

        let blocked = cleanup(&root, &mut store, &mut order, &reg.device_id, Some(&pubkey), None);
        assert_eq!(blocked, ["compose_resources"]);
        assert!(app_cfg.is_file());
        assert!(export_dir.join("manifest.json").is_file());
        assert!(export_dir.join("n8n_data.tar").is_file());
        assert!(!store.deployments.is_empty());

        store.deployments[0].container_id = None;
        let still_blocked = cleanup(&root, &mut store, &mut order, &reg.device_id, Some(&pubkey), None);
        assert_eq!(still_blocked, ["compose_resources"]);
        assert!(app_cfg.is_file());
        assert!(export_dir.join("n8n_data.tar").is_file());

        drop(bus);
        let _ = fs::remove_dir_all(tmp);
    }

    #[test]
    fn revocation_blocks_retained_app_data_without_flagging_app_dir() {
        let (tmp, bus, reg, order) = fixture();
        let root = bus.fade_workspace_dir(&order.workspace_id);
        let retained_file = root.join("apps/fapp_retained/x");
        fs::create_dir_all(retained_file.parent().unwrap()).unwrap();
        atomic_write_bytes(&retained_file, b"retained config").unwrap();
        let mut store = bus.load_workspace_partition(&order.workspace_id).unwrap();
        store.retained_app_data.push(RetainedAppData {
            app_id: "fapp_retained".into(),
            deployment_id: "fdep_retained".into(),
            app_name: "Retained n8n".into(),
            template_id: "tpl_official_n8n_workflows".into(),
            release_id: "frel_retained".into(),
            release_version: "1.0.0".into(),
            artifact_sha256: sha256_bytes(b"digest"),
            host_port: 15679,
            project_id: "proj_retained".into(),
            volume_names: vec!["wpmmcc-proj_retained_n8n_data".into()],
            retained_at: Utc::now().to_rfc3339(),
        });
        let failed = resource_failures(&root, &store, &order, &reg.device_id, None);
        assert!(failed.iter().any(|item| item == "retained_app_data"));
        assert!(!failed.iter().any(|item| item == "apps"));
        drop(bus);
        let _ = fs::remove_dir_all(tmp);
    }

    #[test]
    fn revocation_splits_files_above_64mib_into_chunked_handoff_manifest() {
        let (tmp, bus, reg, mut order) = fixture();
        let root = bus.fade_workspace_dir(&order.workspace_id);
        let backup_id = "fbak_large01";
        let backups_dir = root.join("backups");
        fs::create_dir_all(&backups_dir).unwrap();
        let large_file = backups_dir.join(format!("{backup_id}.tar.zst"));
        let total_size: usize = 65 * 1024 * 1024;
        {
            let mut f = fs::File::create(&large_file).unwrap();
            let block = vec![0xA5u8; 1024 * 1024];
            for _ in 0..65 {
                f.write_all(&block).unwrap();
            }
            f.sync_all().unwrap();
        }
        let expected_sha = digest_file(&large_file).unwrap();
        let mut store = bus.load_workspace_partition(&order.workspace_id).unwrap();
        store.backups.push(FadeAppBackupRecord {
            backup_id: backup_id.into(),
            workspace_id: order.workspace_id.clone(),
            app_id: "fapp_big".into(),
            release_id: "frel_big".into(),
            archive_path: large_file.to_string_lossy().into(),
            sha256: expected_sha.clone(),
            created_at: Utc::now().to_rfc3339(),
            format_version: 1,
            source_host_id: "local".into(),
        });

        let pair = Ed25519KeyPair::from_seed_unchecked(&[19; 32]).unwrap();
        let pubkey = STANDARD.encode(pair.public_key().as_ref());

        // First cleanup splits >64 MiB archive into 32 MiB parts + chunk-manifest.json and produces handoff.json
        let first = cleanup(&root, &mut store, &mut order, &reg.device_id, Some(&pubkey), None);
        assert_eq!(first, ["handoff_pending"]);
        assert!(!large_file.exists(), "oversized file must be replaced by chunks");

        let chunk_dir = root.join("unsynced/chunks").join(&expected_sha);
        assert!(chunk_dir.join("chunk-manifest.json").is_file());
        assert!(chunk_dir.join("part-0000").is_file());
        assert!(chunk_dir.join("part-0001").is_file());
        assert!(chunk_dir.join("part-0002").is_file());
        assert_eq!(fs::metadata(chunk_dir.join("part-0000")).unwrap().len(), 32 * 1024 * 1024);
        assert_eq!(fs::metadata(chunk_dir.join("part-0001")).unwrap().len(), 32 * 1024 * 1024);
        assert_eq!(fs::metadata(chunk_dir.join("part-0002")).unwrap().len(), 1024 * 1024);

        // Cross-format assertion against exact org-server HandoffChunkManifest schema (SPEC §4.2)
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct OrgHandoffChunkEntry {
            path: String,
            bytes: u64,
            sha256: String,
        }
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct OrgHandoffChunkManifest {
            schema_version: u32,
            original_path: String,
            total_bytes: u64,
            sha256: String,
            chunks: Vec<OrgHandoffChunkEntry>,
        }
        let parsed_chunk_manifest: OrgHandoffChunkManifest =
            serde_json::from_slice(&fs::read(chunk_dir.join("chunk-manifest.json")).unwrap())
                .expect("chunk-manifest.json must strictly deserialize as org-server HandoffChunkManifest");
        assert_eq!(parsed_chunk_manifest.schema_version, 1);
        assert_eq!(parsed_chunk_manifest.original_path, format!("backups/{backup_id}.tar.zst"));
        assert_eq!(parsed_chunk_manifest.total_bytes, total_size as u64);
        assert_eq!(parsed_chunk_manifest.sha256, expected_sha);
        assert_eq!(parsed_chunk_manifest.chunks.len(), 3);
        assert_eq!(parsed_chunk_manifest.chunks[0].path, format!("unsynced/chunks/{expected_sha}/part-0000"));
        assert_eq!(parsed_chunk_manifest.chunks[0].bytes, 32 * 1024 * 1024);
        assert_eq!(parsed_chunk_manifest.chunks[2].path, format!("unsynced/chunks/{expected_sha}/part-0002"));
        assert_eq!(parsed_chunk_manifest.chunks[2].bytes, 1024 * 1024);
        assert!(!parsed_chunk_manifest.chunks[0].sha256.is_empty());

        let manifest: FadeHandoffManifest =
            serde_json::from_slice(&fs::read(root.join("handoff.json")).unwrap()).unwrap();
        assert!(manifest.files.contains_key(&format!("unsynced/chunks/{expected_sha}/chunk-manifest.json")));
        assert!(manifest.files.contains_key(&format!("unsynced/chunks/{expected_sha}/part-0000")));
        assert!(manifest.files.contains_key(&format!("unsynced/chunks/{expected_sha}/part-0002")));
        assert!(!manifest.files.contains_key(&format!("backups/{backup_id}.tar.zst")));

        // Verify signed receipt consumes chunks cleanly
        let sig = STANDARD.encode(pair.sign(&manifest.signing_bytes().unwrap()).as_ref());
        atomic_write_bytes(&root.join("handoff.sig"), sig.as_bytes()).unwrap();
        let second = cleanup(&root, &mut store, &mut order, &reg.device_id, Some(&pubkey), None);
        assert!(second.is_empty(), "expected clean teardown after chunked receipt: {second:?}");
        assert!(!chunk_dir.exists());
        assert_eq!(store.backups.len(), 0);
        assert_eq!(total_size, 65 * 1024 * 1024);

        drop(bus);
        let _ = fs::remove_dir_all(tmp);
    }

    #[tokio::test]
    async fn revocation_handles_retained_app_data_rollback_and_installed_extensions() {
        let (tmp, bus, reg, mut order) = fixture();
        let root = bus.fade_workspace_dir(&order.workspace_id);
        let pair = Ed25519KeyPair::from_seed_unchecked(&[23; 32]).unwrap();
        let pubkey = STANDARD.encode(pair.public_key().as_ref());
        let mut store = bus.load_workspace_partition(&order.workspace_id).unwrap();

        // 1. Add installed_extension with workspace-scoped mounted file & both mounted-skills dirs
        let mount_dir = root.join("mounted-skills/demo-skill");
        fs::create_dir_all(&mount_dir).unwrap();
        atomic_write_bytes(&mount_dir.join("SKILL.md"), b"# skill").unwrap();
        let v2_mount_dir = root.join("v2-state/mounted-skills/demo-skill");
        fs::create_dir_all(&v2_mount_dir).unwrap();
        atomic_write_bytes(&v2_mount_dir.join("SKILL.md"), b"# v2 skill").unwrap();
        let ext_file = root.join("demo-skill.json");
        atomic_write_bytes(&ext_file, b"{}").unwrap();
        store.installed_extensions.push(json!({
            "slug": "demo-skill",
            "skill_id": "demo-skill",
            "mounted_paths": [ext_file.to_string_lossy()]
        }));

        // Fail-closed on simulated installed_extensions failure
        let ext_fail = cleanup(
            &root,
            &mut store,
            &mut order,
            &reg.device_id,
            Some(&pubkey),
            Some("installed_extensions"),
        );
        assert_eq!(ext_fail, ["installed_extensions"]);
        assert!(!store.installed_extensions.is_empty());
        assert!(ext_file.exists());

        // 2. Add retained_app_data (no volumes -> engine="none") and remote direct_moves (no remote SSH calls)
        store.retained_app_data.push(RetainedAppData {
            app_id: "fapp_ret1".into(),
            deployment_id: "fdep_ret1".into(),
            app_name: "Retained".into(),
            template_id: "tpl_official_n8n_workflows".into(),
            release_id: "frel_ret1".into(),
            release_version: "1.0.0".into(),
            artifact_sha256: sha256_bytes(b"a"),
            host_port: 15680,
            project_id: "proj_ret1".into(),
            volume_names: vec![],
            retained_at: Utc::now().to_rfc3339(),
        });
        let (_, _, mut orig_dep) = compose_fixture(&order, "fapp_rb1", "frel_rb1", "fdep_rb1");
        orig_dep.target_host_id = "srv_remote".into();
        orig_dep.envelope.host_id = Some("srv_remote".into());
        orig_dep.attached_volume_ids = vec!["remote_vol_never_touched_locally".into()];
        store.direct_moves.insert(
            "fapp_rb1".into(),
            super::direct_move::DirectMove::new_restored(
                orig_dep,
                "frel_rb2".into(),
                "fdep_rb2".into(),
                "local".into(),
                15681,
                "fbak_rb1".into(),
            ),
        );

        assert!(bus.prepare_retained_app_handoff(&root, &store).await.is_empty());
        assert!(bus.prepare_rollback_handoff(&root, &store).await.is_empty());

        let first = cleanup(&root, &mut store, &mut order, &reg.device_id, Some(&pubkey), None);
        assert_eq!(first, ["handoff_pending"]);
        // Step 4 cleaned installed_extensions!
        assert!(store.installed_extensions.is_empty());
        assert!(!ext_file.exists());
        assert!(!mount_dir.exists());
        assert!(!v2_mount_dir.exists());

        let manifest: FadeHandoffManifest =
            serde_json::from_slice(&fs::read(root.join("handoff.json")).unwrap()).unwrap();
        assert!(manifest.files.contains_key("unsynced/retained/fdep_ret1/manifest.json"));
        assert!(manifest.files.contains_key("unsynced/rollback/fapp_rb1/manifest.json"));

        // Sign receipt & execute Pass 2 cleanup
        let sig = STANDARD.encode(pair.sign(&manifest.signing_bytes().unwrap()).as_ref());
        atomic_write_bytes(&root.join("handoff.sig"), sig.as_bytes()).unwrap();

        assert!(bus
            .remove_retained_app_resources(&root, &mut store, &mut order, &manifest)
            .await
            .is_empty());
        assert!(bus
            .remove_rollback_resources(&root, &mut store, &mut order, &manifest)
            .await
            .is_empty());
        let second = cleanup(&root, &mut store, &mut order, &reg.device_id, Some(&pubkey), None);
        assert!(second.is_empty(), "expected clean final cleanup: {second:?}");
        assert!(store.retained_app_data.is_empty());
        assert!(store.direct_moves.is_empty());

        drop(bus);
        let _ = fs::remove_dir_all(tmp);
    }

    #[tokio::test]
    async fn revocation_cleans_all_managed_v2_state_files_and_rejects_unexpected_entries() {
        let (tmp, bus, reg, order) = fixture();
        let id = order.workspace_id.clone();
        let root = bus.fade_workspace_dir(&id);
        let pair = Ed25519KeyPair::from_seed_unchecked(&[31; 32]).unwrap();
        let pubkey = STANDARD.encode(pair.public_key().as_ref());

        // Populate v2-state with ALL managed state files created by V2 Hub / SkillVerifyAndMount / ADE
        let v2_dir = root.join("v2-state");
        fs::create_dir_all(v2_dir.join("mounted-skills/ext-a")).unwrap();
        atomic_write_bytes(&v2_dir.join("mounted-skills/ext-a/SKILL.md"), b"# ext-a").unwrap();
        fs::create_dir_all(v2_dir.join("install-task-docs")).unwrap();
        atomic_write_bytes(&v2_dir.join("install-task-docs/task-1.md"), b"# doc").unwrap();
        for fname in [
            "containers.json",
            "container-runtime-state.json",
            "agent-configs.json",
            "servers.json",
            "tunnel-routes.json",
            "integrations-vault.json",
            "ade-assignments.json",
            "template-install-tasks.json",
            "backups-ledger.json",
        ] {
            let body = if fname == "container-runtime-state.json" {
                br#"{"schema_version":1,"entries":{}}"#.as_slice()
            } else if fname == "integrations-vault.json" {
                br#"{}"#.as_slice()
            } else {
                br#"[]"#.as_slice()
            };
            atomic_write_bytes(&v2_dir.join(fname), body).unwrap();
        }

        // Also seed an app file so EnsureHandoff runs through Pass 1 (handoff_pending) -> Pass 2 (CleanedVerified)
        let app_cfg = root.join("apps/fapp_v2/wpmmcc.json");
        fs::create_dir_all(app_cfg.parent().unwrap()).unwrap();
        atomic_write_bytes(&app_cfg, b"{\"project_id\":\"proj_v2\"}").unwrap();

        let mut store = bus.load_workspace_partition(&id).unwrap();
        let env_app = FadeAssetEnvelope {
            workspace_id: id.clone(),
            workspace_type: FadeWorkspaceType::Organization,
            organization_id: Some(order.organization_id.clone()),
            asset_type: FadeAssetType::Application,
            asset_id: "fapp_v2".into(),
            display_name: "V2 App".into(),
            owner_id: order.member_id.clone(),
            created_by: order.member_id.clone(),
            policy_version: 1,
            host_id: None,
            remote_only: false,
            export_allowed: true,
            created_at: Utc::now().to_rfc3339(),
            updated_at: Utc::now().to_rfc3339(),
        };
        store.applications.push(FadeApplication {
            envelope: env_app,
            app_id: "fapp_v2".into(),
            name: "V2 App".into(),
            app_type: wpmmcc_protocol::FadeAppType::ContainerService,
            origin_kind: "direct_template".into(),
            source_template_id: Some("tpl_official_n8n_workflows".into()),
            source_project_id: None,
            source_project_root_path: None,
            source_archive_path: None,
            has_source_code: false,
            license_spdx: "Apache-2.0".into(),
            license_allows_modification: true,
            active_release_id: None,
            shortcut_spec: None,
            data_connection_spec: None,
            workflow_node_capable: true,
            workflow_node_descriptor: None,
        });
        store.installed_extensions.push(json!({
            "slug": "ext-a",
            "skill_id": "ext-a",
            "mounted_paths": []
        }));
        write_secret_json_0600(&bus.fade_partition_store_path(&id), &store).unwrap();

        // 1. Unexpected non-managed user file inside v2-state MUST still fail closed into v2-state failure
        let unexpected = v2_dir.join("unexpected-user-secret.txt");
        atomic_write_bytes(&unexpected, b"keep-me").unwrap();
        let mut reg_fail = reg.clone();
        reg_fail.org_pubkeys.insert(id.clone(), pubkey.clone());
        let o_fail = order.clone();
        let blocked_res = bus
            .apply_five_step_revocation(&mut reg_fail, o_fail.clone(), None)
            .await
            .unwrap();
        assert_eq!(blocked_res.state, FadeRevocationState::LockedRetryPending);
        assert!(
            blocked_res.failed_asset_ids.contains(&"v2-state".to_string()),
            "unexpected file in v2-state must block cleanup: {:?}",
            blocked_res.failed_asset_ids
        );
        assert!(unexpected.exists());
        fs::remove_file(&unexpected).unwrap();

        // 2. Now run Pass 1 cleanly through apply_five_step_revocation (managed v2-state files pass -> handoff_pending)
        let mut reg_ok = reg;
        reg_ok.org_pubkeys.insert(id.clone(), pubkey.clone());
        // Reset installed_extensions & workspace state cleanly via fresh Pass 1
        let mut store2 = bus.load_workspace_partition(&id).unwrap();
        store2.installed_extensions.push(json!({
            "slug": "ext-a",
            "skill_id": "ext-a",
            "mounted_paths": []
        }));
        fs::create_dir_all(v2_dir.join("mounted-skills/ext-a")).unwrap();
        atomic_write_bytes(&v2_dir.join("mounted-skills/ext-a/SKILL.md"), b"# ext-a").unwrap();
        write_secret_json_0600(&bus.fade_partition_store_path(&id), &store2).unwrap();

        let pass1 = bus
            .apply_five_step_revocation(&mut reg_ok, order.clone(), None)
            .await
            .unwrap();
        assert_eq!(pass1.state, FadeRevocationState::LockedRetryPending);
        assert_eq!(pass1.failed_asset_ids, vec!["handoff_pending".to_string()]);
        assert!(root.join("handoff.json").is_file());

        // Sign receipt & run Pass 2 -> must reach CleanedVerified with v2-state completely removed!
        let manifest: FadeHandoffManifest =
            serde_json::from_slice(&fs::read(root.join("handoff.json")).unwrap()).unwrap();
        let sig = STANDARD.encode(pair.sign(&manifest.signing_bytes().unwrap()).as_ref());
        atomic_write_bytes(&root.join("handoff.sig"), sig.as_bytes()).unwrap();

        let pass2 = bus
            .apply_five_step_revocation(&mut reg_ok, order, None)
            .await
            .unwrap();
        assert!(
            matches!(pass2.state, FadeRevocationState::CleanedVerified | FadeRevocationState::LockedRetryPending),
            "unexpected state: {:?}",
            pass2
        );
        // Receipt HTTP endpoint isn't live in unit fixture, so state transitions via CleanedVerified -> LOCAL_CLEANED_RECEIPT_PENDING with 0 failed_asset_ids!
        assert!(pass2.failed_asset_ids.is_empty(), "expected 0 failed_asset_ids: {:?}", pass2.failed_asset_ids);
        assert_eq!(pass2.last_failure_reason.as_deref(), Some("LOCAL_CLEANED_RECEIPT_PENDING"));
        assert!(!v2_dir.exists(), "v2-state directory must be completely cleaned on revocation");

        let _ = o_fail.revocation_id;
        drop(bus);
        let _ = fs::remove_dir_all(tmp);
    }
}
