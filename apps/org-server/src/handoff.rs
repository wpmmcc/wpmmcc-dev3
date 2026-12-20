use super::*;
use axum::body::{Body, Bytes};
use axum::http::header;
use axum::response::Response;
use futures::stream;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use tokio::sync::mpsc;
use wpmmcc_protocol::FadeHandoffManifest;

const MAX_HANDOFF_MANIFEST_BYTES: u64 = 8 << 20;
const MAX_HANDOFF_FILE_BYTES: u64 = 64 << 20;
const STREAM_SLICE_BYTES: usize = 1 << 20;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HandoffChunkManifest {
    pub schema_version: u32,
    pub original_path: String,
    pub total_bytes: u64,
    pub sha256: String,
    pub chunks: Vec<HandoffChunkEntry>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HandoffChunkEntry {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn validate_handoff_rel_path(name: &str) -> Result<(), &'static str> {
    if !matches!(
        name.split_once('/'),
        Some(("unsynced" | "projects" | "apps" | "backups", _))
    ) {
        return Err("unexpected handoff root");
    }
    for component in name.split('/') {
        if component.is_empty() || matches!(component, "." | "..") || component.contains(['\\', ':']) {
            return Err("invalid handoff path");
        }
    }
    Ok(())
}

fn parse_chunk_manifest_asset_hash(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("unsynced/chunks/")?;
    let (asset_hash, suffix) = rest.split_once('/')?;
    if suffix == "chunk-manifest.json" && is_sha256_hex(asset_hash) {
        Some(asset_hash)
    } else {
        None
    }
}

fn sanitize_download_filename(rel_path: &str) -> String {
    let raw = Path::new(rel_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("recovered-asset.bin");
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "recovered-asset.bin".to_string()
    } else {
        cleaned
    }
}

impl OrgServerState {
    pub fn accept_handoff(&self, dir: &Path) -> Result<String, Box<dyn std::error::Error>> {
        // SQLite stores individual blobs <= 64 MiB; larger files MUST use unsynced/chunks/<sha256>/part-NNNN + chunk-manifest.json.
        fn bounded_read(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
            let file = fs::File::open(path)?;
            if file.metadata()?.len() > limit {
                return Err(std::io::Error::other("handoff file exceeds import limit"));
            }
            let mut bytes = Vec::new();
            file.take(limit + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > limit {
                return Err(std::io::Error::other("handoff file exceeds import limit"));
            }
            Ok(bytes)
        }

        let path = dir.join("handoff.json");
        if !fs::symlink_metadata(dir)?.is_dir() || !fs::symlink_metadata(&path)?.is_file() {
            return Err("expected handoff directory and regular manifest".into());
        }
        let manifest: FadeHandoffManifest =
            serde_json::from_slice(&bounded_read(&path, MAX_HANDOFF_MANIFEST_BYTES)?)?;
        let mut conn = self.conn.lock().map_err(|_| "organization database unavailable")?;
        let tx = conn.transaction()?;
        let raw: String = tx.query_row(
            "SELECT r.order_json FROM org_revocations r JOIN org_devices d
             ON r.member_id = d.member_id WHERE r.revocation_id = ?1 AND d.device_id = ?2",
            params![manifest.revocation_id, manifest.device_id],
            |row| row.get(0),
        )?;
        let order: FadeRevocationOrder = serde_json::from_str(&raw)?;
        if order.org_instance_id != self.org_instance_id
            || !manifest.matches_order(&order, &manifest.device_id)
        {
            return Err("handoff does not match organization, device or order".into());
        }

        for (name, digest) in &manifest.files {
            validate_handoff_rel_path(name)?;
            if !is_sha256_hex(digest) {
                return Err("invalid sha256 digest in handoff manifest".into());
            }
            let mut file = dir.to_path_buf();
            for component in name.split('/') {
                file.push(component);
                if fs::symlink_metadata(&file)?.is_symlink() {
                    return Err("unexpected link in handoff".into());
                }
            }
            if !fs::symlink_metadata(&file)?.is_file() {
                return Err("expected regular handoff file".into());
            }
            let bytes = bounded_read(&file, MAX_HANDOFF_FILE_BYTES)?;
            if sha256_hex(&bytes) != *digest {
                return Err("handoff content mismatch".into());
            }
            tx.execute(
                "INSERT INTO org_handoff_files VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING",
                params![order.revocation_id, manifest.device_id, name, digest, bytes],
            )?;
            let stored: Vec<u8> = tx.query_row(
                "SELECT content FROM org_handoff_files WHERE revocation_id = ?1
                 AND device_id = ?2 AND relative_path = ?3 AND sha256 = ?4",
                params![order.revocation_id, manifest.device_id, name, digest],
                |row| row.get(0),
            )?;
            if stored != bytes {
                return Err("handoff readback mismatch".into());
            }
        }

        // R03 chunked handoff verification: detect unsynced/chunks/<asset_sha256>/chunk-manifest.json
        // and stream-verify each chunk + full concatenated stream SHA-256 without buffering >64 MiB in RAM.
        let mut accounted_chunk_paths: HashSet<String> = HashSet::new();
        for (name, manifest_digest) in &manifest.files {
            let Some(asset_hash) = parse_chunk_manifest_asset_hash(name) else {
                continue;
            };
            accounted_chunk_paths.insert(name.clone());
            let cm_bytes: Vec<u8> = tx.query_row(
                "SELECT content FROM org_handoff_files WHERE revocation_id = ?1
                 AND device_id = ?2 AND relative_path = ?3 AND sha256 = ?4",
                params![order.revocation_id, manifest.device_id, name, manifest_digest],
                |row| row.get(0),
            )?;
            if cm_bytes.len() as u64 > MAX_HANDOFF_MANIFEST_BYTES {
                return Err("chunk manifest exceeds import limit".into());
            }
            let cm: HandoffChunkManifest = serde_json::from_slice(&cm_bytes)?;
            if cm.schema_version != 1
                || cm.sha256 != asset_hash
                || cm.total_bytes == 0
                || cm.chunks.is_empty()
            {
                return Err("invalid chunk manifest metadata".into());
            }
            validate_handoff_rel_path(&cm.original_path)?;
            if cm.original_path.starts_with("unsynced/chunks/") {
                return Err("chunked asset original_path cannot point inside unsynced/chunks".into());
            }

            let expected_prefix = format!("unsynced/chunks/{asset_hash}/part-");
            let mut stream_hasher = ring::digest::Context::new(&ring::digest::SHA256);
            let mut accumulated_bytes: u64 = 0;
            let mut seen_parts: HashSet<String> = HashSet::new();

            for chunk in &cm.chunks {
                if !chunk.path.starts_with(&expected_prefix)
                    || !seen_parts.insert(chunk.path.clone())
                    || !is_sha256_hex(&chunk.sha256)
                {
                    return Err("invalid or duplicate chunk path in chunk manifest".into());
                }
                validate_handoff_rel_path(&chunk.path)?;
                let Some(top_digest) = manifest.files.get(&chunk.path) else {
                    return Err("chunk file missing from top-level handoff manifest".into());
                };
                if top_digest != &chunk.sha256 {
                    return Err("chunk sha256 mismatch between chunk manifest and handoff manifest".into());
                }

                // Read and drop one chunk at a time (<= 32/64 MiB) to avoid buffering >64 MiB in RAM.
                let chunk_bytes: Vec<u8> = tx.query_row(
                    "SELECT content FROM org_handoff_files WHERE revocation_id = ?1
                     AND device_id = ?2 AND relative_path = ?3 AND sha256 = ?4",
                    params![order.revocation_id, manifest.device_id, chunk.path, chunk.sha256],
                    |row| row.get(0),
                )?;
                if chunk_bytes.len() as u64 != chunk.bytes {
                    return Err("chunk byte length mismatch".into());
                }
                if sha256_hex(&chunk_bytes) != chunk.sha256 {
                    return Err("chunk sha256 content mismatch".into());
                }
                accumulated_bytes = accumulated_bytes
                    .checked_add(chunk_bytes.len() as u64)
                    .ok_or("chunked asset byte count overflow")?;
                stream_hasher.update(&chunk_bytes);
                accounted_chunk_paths.insert(chunk.path.clone());
            }

            if accumulated_bytes != cm.total_bytes {
                return Err("chunked asset total_bytes mismatch".into());
            }
            let stream_sha = sha256_context_hex(stream_hasher);
            if stream_sha != cm.sha256 {
                return Err("chunked asset full stream sha256 mismatch".into());
            }

            let total_bytes_i64 = i64::try_from(cm.total_bytes)?;
            let chunk_count_i64 = i64::try_from(cm.chunks.len())?;
            tx.execute(
                "INSERT INTO org_handoff_chunked_assets
                 (revocation_id, device_id, asset_sha256, original_path, total_bytes, chunk_manifest_path, chunk_count)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(revocation_id, device_id, asset_sha256) DO NOTHING",
                params![
                    order.revocation_id,
                    manifest.device_id,
                    cm.sha256,
                    cm.original_path,
                    total_bytes_i64,
                    name,
                    chunk_count_i64,
                ],
            )?;
            let (stored_orig, stored_bytes, stored_count): (String, i64, i64) = tx.query_row(
                "SELECT original_path, total_bytes, chunk_count FROM org_handoff_chunked_assets
                 WHERE revocation_id = ?1 AND device_id = ?2 AND asset_sha256 = ?3",
                params![order.revocation_id, manifest.device_id, cm.sha256],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            if stored_orig != cm.original_path
                || stored_bytes != total_bytes_i64
                || stored_count != chunk_count_i64
            {
                return Err("chunked asset metadata conflict".into());
            }
        }

        // Reject any orphan or unrecognized files under unsynced/chunks/.
        for name in manifest.files.keys() {
            if name.starts_with("unsynced/chunks/") && !accounted_chunk_paths.contains(name) {
                return Err("unreferenced or malformed entry under unsynced/chunks".into());
            }
        }

        let batch = serde_json::to_string(&manifest)?;
        tx.execute(
            "INSERT INTO org_handoff_batches VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING",
            params![
                order.revocation_id,
                manifest.device_id,
                sha256_hex(batch.as_bytes()),
                batch,
                self.now_rfc3339()
            ],
        )?;
        tx.commit()?;
        Ok(B64.encode(self.signing_key.sign(&manifest.signing_bytes()?).as_ref()))
    }
}

enum SelectedHandoffAsset {
    Chunked {
        asset_sha256: String,
        total_bytes: u64,
        manifest: HandoffChunkManifest,
    },
    Direct {
        sha256: String,
        total_bytes: u64,
    },
}

fn resolve_handoff_asset_plan(
    conn: &Connection,
    revocation_id: &str,
    device_id: &str,
    original_path: &str,
    expected_sha256: Option<&str>,
) -> Result<Option<SelectedHandoffAsset>, (StatusCode, &'static str, String)> {
    let chunk_row: Option<(String, i64, String, i64)> = conn
        .query_row(
            "SELECT c.asset_sha256, c.total_bytes, c.chunk_manifest_path, f.rowid
             FROM org_handoff_chunked_assets c
             JOIN org_handoff_files f
               ON f.revocation_id = c.revocation_id
              AND f.device_id = c.device_id
              AND f.relative_path = c.chunk_manifest_path
             WHERE c.revocation_id = ?1
               AND c.device_id = ?2
               AND c.original_path = ?3
               AND (?4 IS NULL OR c.asset_sha256 = ?4)
             ORDER BY f.rowid DESC, c.rowid DESC
             LIMIT 1",
            params![revocation_id, device_id, original_path, expected_sha256],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "HANDOFF_STORAGE", format!("无法读取分块移交记录: {e}")))?;

    let direct_row: Option<(String, i64, i64)> = conn
        .query_row(
            "SELECT sha256, length(content), rowid
             FROM org_handoff_files
             WHERE revocation_id = ?1
               AND device_id = ?2
               AND relative_path = ?3
               AND relative_path NOT LIKE 'unsynced/chunks/%'
               AND (?4 IS NULL OR sha256 = ?4)
             ORDER BY rowid DESC
             LIMIT 1",
            params![revocation_id, device_id, original_path, expected_sha256],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "HANDOFF_STORAGE", format!("无法读取移交文件: {e}")))?;

    let pick_chunked = match (&chunk_row, &direct_row) {
        (Some((_, _, _, c_rowid)), Some((_, _, d_rowid))) => c_rowid >= d_rowid,
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (None, None) => return Ok(None),
    };

    if pick_chunked {
        let (asset_sha256, total_i64, manifest_path, _) = chunk_row.expect("chunk row");
        let total_bytes = u64::try_from(total_i64).map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "HANDOFF_STORAGE",
                "无效分块长度".to_string(),
            )
        })?;
        let cm_bytes: Vec<u8> = conn
            .query_row(
                "SELECT content FROM org_handoff_files
                 WHERE revocation_id = ?1 AND device_id = ?2 AND relative_path = ?3
                 ORDER BY rowid DESC LIMIT 1",
                params![revocation_id, device_id, manifest_path],
                |r| r.get(0),
            )
            .map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "HANDOFF_MANIFEST_MISSING",
                    "缺少分块清单".to_string(),
                )
            })?;
        let manifest: HandoffChunkManifest = serde_json::from_slice(&cm_bytes).map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "HANDOFF_MANIFEST_INVALID",
                "分块清单格式无效".to_string(),
            )
        })?;
        return Ok(Some(SelectedHandoffAsset::Chunked {
            asset_sha256,
            total_bytes,
            manifest,
        }));
    }

    let (sha256, total_i64, _) = direct_row.expect("direct row");
    let total_bytes = u64::try_from(total_i64).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "HANDOFF_STORAGE",
            "无效文件长度".to_string(),
        )
    })?;
    Ok(Some(SelectedHandoffAsset::Direct { sha256, total_bytes }))
}

impl OrgServerState {
    pub fn recover_handoff_asset_to_writer(
        &self,
        revocation_id: &str,
        device_id: &str,
        original_path: &str,
        writer: &mut dyn Write,
    ) -> Result<String, Box<dyn std::error::Error>> {
        self.recover_handoff_asset_by_sha_to_writer(
            revocation_id,
            device_id,
            original_path,
            None,
            writer,
        )
    }

    pub fn recover_handoff_asset_by_sha_to_writer(
        &self,
        revocation_id: &str,
        device_id: &str,
        original_path: &str,
        expected_sha256: Option<&str>,
        writer: &mut dyn Write,
    ) -> Result<String, Box<dyn std::error::Error>> {
        if let Some(sha) = expected_sha256
            && !is_sha256_hex(sha)
        {
            return Err("invalid sha256 filter".into());
        }
        let selected = {
            let conn = self.conn.lock().map_err(|_| "organization database unavailable")?;
            resolve_handoff_asset_plan(&conn, revocation_id, device_id, original_path, expected_sha256)
                .map_err(|(_, _, msg)| std::io::Error::other(msg))?
        };
        let Some(selected) = selected else {
            return Err("handoff asset not found".into());
        };

        match selected {
            SelectedHandoffAsset::Chunked {
                asset_sha256,
                total_bytes,
                manifest,
            } => {
                let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
                let mut total_written: u64 = 0;
                for chunk in &manifest.chunks {
                    let bytes: Vec<u8> = {
                        let conn = self.conn.lock().map_err(|_| "organization database unavailable")?;
                        conn.query_row(
                            "SELECT content FROM org_handoff_files
                             WHERE revocation_id = ?1 AND device_id = ?2 AND relative_path = ?3 AND sha256 = ?4",
                            params![revocation_id, device_id, chunk.path, chunk.sha256],
                            |r| r.get(0),
                        )?
                    };
                    if bytes.len() as u64 != chunk.bytes || sha256_hex(&bytes) != chunk.sha256 {
                        return Err("stored handoff chunk failed verification".into());
                    }
                    hasher.update(&bytes);
                    total_written += bytes.len() as u64;
                    writer.write_all(&bytes)?;
                }
                let actual_sha = sha256_context_hex(hasher);
                if total_written != total_bytes || actual_sha != asset_sha256 {
                    return Err("reassembled chunked handoff sha256 mismatch".into());
                }
                writer.flush()?;
                Ok(actual_sha)
            }
            SelectedHandoffAsset::Direct { sha256, total_bytes } => {
                let bytes: Vec<u8> = {
                    let conn = self.conn.lock().map_err(|_| "organization database unavailable")?;
                    conn.query_row(
                        "SELECT content FROM org_handoff_files
                         WHERE revocation_id = ?1 AND device_id = ?2 AND relative_path = ?3 AND sha256 = ?4",
                        params![revocation_id, device_id, original_path, sha256],
                        |r| r.get(0),
                    )?
                };
                if bytes.len() as u64 != total_bytes || sha256_hex(&bytes) != sha256 {
                    return Err("stored direct handoff file failed verification".into());
                }
                writer.write_all(&bytes)?;
                writer.flush()?;
                Ok(sha256)
            }
        }
    }
}

pub(super) fn summarize_handoff_batches(
    conn: &Connection,
    revocation_id: &str,
) -> rusqlite::Result<(i64, Vec<Value>)> {
    let mut stmt = conn.prepare(
        "SELECT device_id, manifest_sha256, manifest_json, received_at
         FROM org_handoff_batches WHERE revocation_id = ?1 ORDER BY received_at DESC",
    )?;
    let rows = stmt.query_map(params![revocation_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;
    let mut batches = Vec::new();
    for row in rows {
        let (device_id, manifest_sha256, manifest_raw, received_at) = row?;
        let parsed: Option<FadeHandoffManifest> = serde_json::from_str(&manifest_raw).ok();
        let file_paths: Vec<String> = parsed
            .as_ref()
            .map(|m| {
                m.files
                    .keys()
                    .filter(|p| !p.starts_with("unsynced/chunks/") || p.ends_with("/chunk-manifest.json"))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let total_entries = parsed.as_ref().map(|m| m.files.len()).unwrap_or(0);
        let chunked_manifests = file_paths
            .iter()
            .filter(|p| p.starts_with("unsynced/chunks/") && p.ends_with("/chunk-manifest.json"))
            .count();
        batches.push(json!({
            "device_id": device_id,
            "manifest_sha256": manifest_sha256,
            "received_at": received_at,
            "entries_count": total_entries,
            "chunked_assets_count": chunked_manifests,
            "paths_summary": file_paths,
        }));
    }
    let count = i64::try_from(batches.len()).unwrap_or(i64::MAX);
    Ok((count, batches))
}

pub(super) fn list_revocation_device_receipts(
    conn: &Connection,
    order: &FadeRevocationOrder,
) -> rusqlite::Result<Vec<Value>> {
    let mut by_device: BTreeMap<String, Value> = BTreeMap::new();
    let mut dev_stmt = conn.prepare(
        "SELECT device_id, updated_at FROM org_devices
         WHERE member_id = ?1 AND (?2 IS NULL OR device_id = ?2)
         ORDER BY device_id ASC",
    )?;
    let dev_rows = dev_stmt.query_map(params![order.member_id, order.target_device_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for row in dev_rows {
        let (device_id, updated_at) = row?;
        by_device.insert(
            device_id.clone(),
            json!({
                "device_id": device_id,
                "state": FadeRevocationState::PendingDelivery,
                "cleaned_asset_ids": [],
                "failed_asset_ids": [],
                "last_failure_reason": null,
                "quarantined_unsynced_bundle": null,
                "updated_at": updated_at,
            }),
        );
    }

    let mut rec_stmt = conn.prepare(
        "SELECT device_id, order_json FROM org_revocation_receipts WHERE revocation_id = ?1 ORDER BY device_id ASC",
    )?;
    let rec_rows = rec_stmt.query_map(params![order.revocation_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for row in rec_rows {
        let (device_id, raw) = row?;
        if let Ok(rec) = serde_json::from_str::<FadeRevocationOrder>(&raw) {
            by_device.insert(
                device_id.clone(),
                json!({
                    "device_id": device_id,
                    "state": rec.state,
                    "cleaned_asset_ids": rec.cleaned_asset_ids,
                    "failed_asset_ids": rec.failed_asset_ids,
                    "last_failure_reason": rec.last_failure_reason,
                    "quarantined_unsynced_bundle": rec.quarantined_unsynced_bundle,
                    "updated_at": rec.updated_at,
                }),
            );
        }
    }
    Ok(by_device.into_values().collect())
}

pub(super) fn list_recoverable_assets(
    conn: &Connection,
    revocation_id: &str,
) -> rusqlite::Result<Vec<Value>> {
    let mut assets = Vec::new();
    let mut chunked_stmt = conn.prepare(
        "SELECT device_id, asset_sha256, original_path, total_bytes, chunk_count
         FROM org_handoff_chunked_assets WHERE revocation_id = ?1
         ORDER BY device_id ASC, original_path ASC",
    )?;
    let chunked_rows = chunked_stmt.query_map(params![revocation_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, i64>(4)?,
        ))
    })?;
    for row in chunked_rows {
        let (device_id, sha256, original_path, total_bytes, chunk_count) = row?;
        assets.push(json!({
            "kind": "chunked",
            "device_id": device_id,
            "original_path": original_path,
            "sha256": sha256,
            "total_bytes": total_bytes,
            "chunk_count": chunk_count,
        }));
    }

    let mut direct_stmt = conn.prepare(
        "SELECT device_id, relative_path, sha256, length(content)
         FROM org_handoff_files
         WHERE revocation_id = ?1 AND relative_path NOT LIKE 'unsynced/chunks/%'
         ORDER BY device_id ASC, relative_path ASC",
    )?;
    let direct_rows = direct_stmt.query_map(params![revocation_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
        ))
    })?;
    for row in direct_rows {
        let (device_id, original_path, sha256, total_bytes) = row?;
        assets.push(json!({
            "kind": "direct",
            "device_id": device_id,
            "original_path": original_path,
            "sha256": sha256,
            "total_bytes": total_bytes,
            "chunk_count": 1,
        }));
    }
    Ok(assets)
}

pub(super) async fn list_handoff_assets(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(revocation_id): AxumPath<String>,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::AuditRead, false) {
        return r;
    }
    if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::RevokeMemberOrDevice, false) {
        return r;
    }
    let exists: bool = match conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM org_revocations WHERE revocation_id = ?1)",
        params![revocation_id],
        |r| r.get(0),
    ) {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ORG_STORAGE", e.to_string()),
    };
    if !exists {
        return err_json(StatusCode::NOT_FOUND, "REVOCATION_NOT_FOUND", "撤权单不存在");
    }
    let Ok(assets) = list_recoverable_assets(&conn, &revocation_id) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "HANDOFF_STORAGE", "无法读取移交资产清单");
    };
    ok_json(json!({
        "ok": true,
        "revocation_id": revocation_id,
        "assets": assets,
    }))
}

#[derive(Debug, Deserialize)]
pub struct UploadHandoffReq {
    pub manifest: FadeHandoffManifest,
    #[serde(default)]
    pub files_b64: BTreeMap<String, String>,
}

struct StagingDirGuard(PathBuf);

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) async fn upload_handoff_http(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(revocation_id): AxumPath<String>,
    Json(req): Json<UploadHandoffReq>,
) -> ApiResp {
    if headers.contains_key("x-cloud-buyer-token") {
        return err_json(
            StatusCode::UNAUTHORIZED,
            "Q03_CLOUD_ACCOUNT_NOT_ACCEPTED",
            "官网会话不可用于组织撤权移交",
        );
    }
    if let Some(raw_auth) = headers.get("authorization").and_then(|v| v.to_str().ok())
        && let Some(tok) = raw_auth.trim().strip_prefix("Bearer ").map(str::trim)
        && (tok.starts_with("wpm_") || tok.starts_with("cloud_tok_"))
    {
        return err_json(
            StatusCode::UNAUTHORIZED,
            "Q03_CLOUD_TOKEN_REJECTED",
            "官网 Token 不可在组织后台使用",
        );
    }

    if let Some(hdr_dev) = headers
        .get("x-device-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && hdr_dev != req.manifest.device_id
    {
        return err_json(
            StatusCode::FORBIDDEN,
            "HANDOFF_DEVICE_MISMATCH",
            "请求头 x-device-id 与移交清单设备编号不匹配",
        );
    }

    let clean_rev_id = revocation_id.trim().to_string();
    if clean_rev_id.is_empty() || req.manifest.revocation_id != clean_rev_id {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_HANDOFF",
            "路径 revocation_id 与移交清单不一致",
        );
    }

    // Authenticate against (revocation_id, manifest.member_id, manifest.device_id) in org_revocations + org_devices
    // (revoked member's session token is already invalidated; if a live bearer session is still present, verify it matches!).
    {
        let conn = state.conn.lock().expect("db");
        if let Some(raw_auth) = headers.get("authorization").and_then(|v| v.to_str().ok())
            && let Some(tok) = raw_auth.trim().strip_prefix("Bearer ").map(str::trim)
            && !tok.is_empty()
        {
            let tok_hash = sha256_hex(tok.as_bytes());
            if let Ok(Some((sess_mid, sess_did))) = conn
                .query_row(
                    "SELECT member_id, device_id FROM org_sessions WHERE token_sha256 = ?1",
                    params![tok_hash],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
                )
                .optional()
                && (sess_mid != req.manifest.member_id
                    || sess_did
                        .as_deref()
                        .is_some_and(|d| d != req.manifest.device_id))
            {
                return err_json(
                    StatusCode::FORBIDDEN,
                    "HANDOFF_IDENTITY_MISMATCH",
                    "会话身份与移交清单成员或设备不匹配",
                );
            }
        }

        let order_raw: Option<String> = match conn
            .query_row(
                "SELECT r.order_json FROM org_revocations r
                 JOIN org_devices d ON r.member_id = d.member_id
                 WHERE r.revocation_id = ?1
                   AND r.member_id = ?2
                   AND d.device_id = ?3
                   AND (r.target_device_id IS NULL OR r.target_device_id = d.device_id)",
                params![clean_rev_id, req.manifest.member_id, req.manifest.device_id],
                |r| r.get(0),
            )
            .optional()
        {
            Ok(v) => v,
            Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "HANDOFF_STORAGE", e.to_string()),
        };
        let Some(order_raw) = order_raw else {
            return err_json(
                StatusCode::NOT_FOUND,
                "REVOCATION_NOT_FOUND",
                "撤权单、成员与设备不匹配",
            );
        };
        let Ok(order) = serde_json::from_str::<FadeRevocationOrder>(&order_raw) else {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "HANDOFF_STORAGE",
                "撤权单记录格式异常",
            );
        };
        if order.org_instance_id != state.org_instance_id
            || !req.manifest.matches_order(&order, &req.manifest.device_id)
        {
            return err_json(
                StatusCode::BAD_REQUEST,
                "INVALID_HANDOFF",
                "移交清单与撤权单、组织实例或设备不匹配",
            );
        }
    }

    for rel_path in req.manifest.files.keys() {
        if validate_handoff_rel_path(rel_path).is_err() {
            return err_json(
                StatusCode::BAD_REQUEST,
                "INVALID_HANDOFF_PATH",
                format!("非法移交路径 `{rel_path}`"),
            );
        }
        if !req.files_b64.contains_key(rel_path) {
            return err_json(
                StatusCode::BAD_REQUEST,
                "MISSING_HANDOFF_FILE",
                format!("移交请求缺少清单文件 `{rel_path}`"),
            );
        }
    }
    for rel_path in req.files_b64.keys() {
        if validate_handoff_rel_path(rel_path).is_err() {
            return err_json(
                StatusCode::BAD_REQUEST,
                "INVALID_HANDOFF_PATH",
                format!("非法移交文件路径 `{rel_path}`"),
            );
        }
        if !req.manifest.files.contains_key(rel_path) {
            return err_json(
                StatusCode::BAD_REQUEST,
                "UNEXPECTED_HANDOFF_FILE",
                format!("文件 `{rel_path}` 未在移交清单中声明"),
            );
        }
    }

    let manifest_bytes = match serde_json::to_vec(&req.manifest) {
        Ok(b) if (b.len() as u64) <= MAX_HANDOFF_MANIFEST_BYTES => b,
        Ok(_) => {
            return err_json(
                StatusCode::PAYLOAD_TOO_LARGE,
                "HANDOFF_LIMIT_EXCEEDED",
                "移交清单体积超出上限",
            );
        }
        Err(e) => return err_json(StatusCode::BAD_REQUEST, "INVALID_HANDOFF", e.to_string()),
    };

    let state_clone = state.clone();
    let rev_for_task = clean_rev_id.clone();
    let dev_for_audit = req.manifest.device_id.clone();
    let mem_for_audit = req.manifest.member_id.clone();
    let files_count = req.files_b64.len();

    let res = tokio::task::spawn_blocking(move || -> Result<String, (StatusCode, &'static str, String)> {
        let staging_path = state_clone
            .data_dir
            .join(format!("handoff-staging-{}", Uuid::new_v4().simple()));
        let mut dir_builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir_builder.mode(0o700);
        }
        dir_builder.create(&staging_path).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "HANDOFF_STAGING_FAILED",
                format!("创建临时移交目录失败: {e}"),
            )
        })?;
        let _guard = StagingDirGuard(staging_path.clone());

        fs::write(staging_path.join("handoff.json"), &manifest_bytes).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "HANDOFF_STAGING_FAILED",
                format!("写入临时移交清单失败: {e}"),
            )
        })?;

        for (rel_path, b64_val) in &req.files_b64 {
            validate_handoff_rel_path(rel_path).map_err(|msg| {
                (
                    StatusCode::BAD_REQUEST,
                    "INVALID_HANDOFF_PATH",
                    format!("非法移交路径 `{rel_path}`: {msg}"),
                )
            })?;
            let decoded = B64.decode(b64_val.trim()).map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    "INVALID_HANDOFF_BASE64",
                    format!("文件 `{rel_path}` 的 Base64 编码无效"),
                )
            })?;
            if (decoded.len() as u64) > MAX_HANDOFF_FILE_BYTES {
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "HANDOFF_LIMIT_EXCEEDED",
                    format!("文件 `{rel_path}` 超出单文件上限"),
                ));
            }
            let comps: Vec<&str> = rel_path.split('/').collect();
            let mut cur = staging_path.clone();
            for dir_comp in &comps[..comps.len() - 1] {
                cur.push(dir_comp);
                if !cur.exists() {
                    fs::create_dir(&cur).map_err(|e| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "HANDOFF_STAGING_FAILED",
                            format!("创建移交子目录失败: {e}"),
                        )
                    })?;
                }
                let meta = fs::symlink_metadata(&cur).map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "HANDOFF_STAGING_FAILED",
                        e.to_string(),
                    )
                })?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "INVALID_HANDOFF_PATH",
                        "移交目录检测到非法符号链接".to_string(),
                    ));
                }
            }
            cur.push(comps[comps.len() - 1]);
            if cur.exists() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "INVALID_HANDOFF_PATH",
                    format!("移交文件冲突 `{rel_path}`"),
                ));
            }
            let mut open_opts = fs::OpenOptions::new();
            open_opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open_opts.mode(0o600);
            }
            let mut out = open_opts.open(&cur).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "HANDOFF_STAGING_FAILED",
                    format!("写入移交文件失败: {e}"),
                )
            })?;
            out.write_all(&decoded).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "HANDOFF_STAGING_FAILED",
                    e.to_string(),
                )
            })?;
            out.sync_all().map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "HANDOFF_STAGING_FAILED",
                    e.to_string(),
                )
            })?;
        }

        let sig = state_clone.accept_handoff(&staging_path).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                "HANDOFF_VERIFICATION_FAILED",
                format!("移交包校验未通过: {e}"),
            )
        })?;

        if let Ok(conn) = state_clone.conn.lock() {
            state_clone.write_audit(
                &conn,
                &dev_for_audit,
                "revocation.handoff_upload",
                &rev_for_task,
                "allow",
                format!("member={mem_for_audit}, files={files_count}"),
            );
        }
        Ok(sig)
    })
    .await;

    match res {
        Ok(Ok(receipt_sig)) => ok_json(json!({
            "ok": true,
            "revocation_id": clean_rev_id,
            "receipt_signature_b64": receipt_sig,
        })),
        Ok(Err((status, code, msg))) => err_json(status, code, msg),
        Err(e) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "HANDOFF_TASK_FAILED",
            e.to_string(),
        ),
    }
}

#[derive(Debug, Deserialize)]
pub struct DownloadHandoffQuery {
    pub device_id: String,
    pub path: String,
    #[serde(default)]
    pub sha256: Option<String>,
}

pub(super) async fn download_handoff_asset(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(revocation_id): AxumPath<String>,
    Query(q): Query<DownloadHandoffQuery>,
) -> Response {
    let device_id = q.device_id.trim().to_string();
    let rel_path = q.path.trim().to_string();
    let expected_sha_filter = q.sha256.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if device_id.is_empty() || validate_handoff_rel_path(&rel_path).is_err() {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_HANDOFF_PATH", "无效的设备或文件路径").into_response();
    }
    if let Some(ref sha) = expected_sha_filter
        && !is_sha256_hex(sha)
    {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_HANDOFF_SHA256", "无效的文件摘要参数").into_response();
    }

    let plan = {
        let conn = state.conn.lock().expect("db");
        let caller = match authenticate_caller(&state, &conn, &headers) {
            Ok(c) => c,
            Err(r) => return r.into_response(),
        };
        if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::AuditRead, false) {
            return r.into_response();
        }
        if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::RevokeMemberOrDevice, false) {
            return r.into_response();
        }

        let selected = match resolve_handoff_asset_plan(
            &conn,
            &revocation_id,
            &device_id,
            &rel_path,
            expected_sha_filter.as_deref(),
        ) {
            Ok(Some(v)) => v,
            Ok(None) => {
                return err_json(StatusCode::NOT_FOUND, "HANDOFF_ASSET_NOT_FOUND", "未找到可恢复的移交文件")
                    .into_response();
            }
            Err((status, code, msg)) => return err_json(status, code, msg).into_response(),
        };

        let kind_tag = match &selected {
            SelectedHandoffAsset::Chunked { .. } => "chunked",
            SelectedHandoffAsset::Direct { .. } => "direct",
        };
        if let Err(r) = state.write_audit_checked(
            &conn,
            &caller.member.member_id,
            "handoff.recover_download",
            &revocation_id,
            "allow",
            format!("Streaming {kind_tag} handoff recovery device={device_id} path={rel_path}"),
        ) {
            return r.into_response();
        }
        selected
    };

    let (expected_sha, total_bytes, kind_label) = match &plan {
        SelectedHandoffAsset::Chunked {
            asset_sha256,
            total_bytes,
            ..
        } => (asset_sha256.clone(), *total_bytes, "chunked"),
        SelectedHandoffAsset::Direct {
            sha256,
            total_bytes,
        } => (sha256.clone(), *total_bytes, "direct"),
    };

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(2);
    let stream_state = state.clone();
    let rev_id = revocation_id.clone();
    let dev_id = device_id.clone();
    let path_copy = rel_path.clone();

    tokio::task::spawn_blocking(move || {
        let send_slices = |bytes: Vec<u8>, tx: &mpsc::Sender<Result<Bytes, std::io::Error>>| -> bool {
            if bytes.is_empty() {
                return true;
            }
            for slice in bytes.chunks(STREAM_SLICE_BYTES) {
                if tx.blocking_send(Ok(Bytes::copy_from_slice(slice))).is_err() {
                    return false;
                }
            }
            true
        };

        match plan {
            SelectedHandoffAsset::Chunked {
                asset_sha256,
                total_bytes,
                manifest,
            } => {
                let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
                let mut sent_total: u64 = 0;
                for chunk in &manifest.chunks {
                    let chunk_bytes: Vec<u8> = {
                        let Ok(conn) = stream_state.conn.lock() else {
                            let _ = tx.blocking_send(Err(std::io::Error::other("database lock failed")));
                            return;
                        };
                        match conn.query_row(
                            "SELECT content FROM org_handoff_files
                             WHERE revocation_id = ?1 AND device_id = ?2 AND relative_path = ?3 AND sha256 = ?4",
                            params![rev_id, dev_id, chunk.path, chunk.sha256],
                            |r| r.get(0),
                        ) {
                            Ok(b) => b,
                            Err(e) => {
                                let _ = tx.blocking_send(Err(std::io::Error::other(format!(
                                    "missing handoff chunk: {e}"
                                ))));
                                return;
                            }
                        }
                    };
                    if chunk_bytes.len() as u64 != chunk.bytes || sha256_hex(&chunk_bytes) != chunk.sha256 {
                        let _ = tx.blocking_send(Err(std::io::Error::other(
                            "handoff chunk sha256 verification failed",
                        )));
                        return;
                    }
                    hasher.update(&chunk_bytes);
                    sent_total += chunk_bytes.len() as u64;
                    if !send_slices(chunk_bytes, &tx) {
                        return;
                    }
                }
                let final_sha = sha256_context_hex(hasher);
                if sent_total != total_bytes || final_sha != asset_sha256 {
                    let _ = tx.blocking_send(Err(std::io::Error::other(
                        "handoff full stream sha256 mismatch",
                    )));
                }
            }
            SelectedHandoffAsset::Direct { sha256, total_bytes } => {
                let bytes: Vec<u8> = {
                    let Ok(conn) = stream_state.conn.lock() else {
                        let _ = tx.blocking_send(Err(std::io::Error::other("database lock failed")));
                        return;
                    };
                    match conn.query_row(
                        "SELECT content FROM org_handoff_files
                         WHERE revocation_id = ?1 AND device_id = ?2 AND relative_path = ?3 AND sha256 = ?4",
                        params![rev_id, dev_id, path_copy, sha256],
                        |r| r.get(0),
                    ) {
                        Ok(b) => b,
                        Err(e) => {
                            let _ = tx.blocking_send(Err(std::io::Error::other(format!(
                                "missing handoff file: {e}"
                            ))));
                            return;
                        }
                    }
                };
                if bytes.len() as u64 != total_bytes || sha256_hex(&bytes) != sha256 {
                    let _ = tx.blocking_send(Err(std::io::Error::other(
                        "handoff direct file sha256 verification failed",
                    )));
                    return;
                }
                let _ = send_slices(bytes, &tx);
            }
        }
    });

    let body_stream = stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let filename = sanitize_download_filename(&rel_path);
    let mut resp = Response::new(Body::from_stream(body_stream));
    *resp.status_mut() = StatusCode::OK;
    let headers_mut = resp.headers_mut();
    if let Ok(v) = header::HeaderValue::from_str("application/octet-stream") {
        headers_mut.insert(header::CONTENT_TYPE, v);
    }
    if let Ok(v) = header::HeaderValue::from_str(&total_bytes.to_string()) {
        headers_mut.insert(header::CONTENT_LENGTH, v);
    }
    if let Ok(v) = header::HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        headers_mut.insert(header::CONTENT_DISPOSITION, v);
    }
    if let Ok(v) = header::HeaderValue::from_str(&expected_sha) {
        headers_mut.insert(header::HeaderName::from_static("x-content-sha256"), v);
    }
    headers_mut.insert(
        header::HeaderName::from_static("x-handoff-kind"),
        header::HeaderValue::from_static(kind_label),
    );
    resp
}
