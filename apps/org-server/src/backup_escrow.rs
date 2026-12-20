//! Organization Backup Escrow & Ownership Retention (`Phase 2D-M2`, Decision #16).
//!
//! - Manages `org_backup_ledger`: backups uploaded during org membership stay owned by the
//!   organization (`owner_org_id`, `ownership_retained = 1`) even after member revocation.
//! - `GET /v1/org/backups/storage-config`: admin-only non-secret S3/storage metadata; never exposes
//!   raw S3 secret keys to members.
//! - `POST /v1/org/backups/presign-upload`: generates short-lived SigV4 query-presigned PUT URLs
//!   using `storage_s3` credentials decrypted strictly in-memory inside `org-server`.
//! - `POST /v1/org/backups/escrow-wrap` & `POST /v1/org/backups/escrow-unwrap`: server-side DEK
//!   wrapping/unwrapping (`org_escrow_wrapped`) for `WPMBAK1` client-side encrypted archives so
//!   org admins can always restore escrowed backups after a member leaves.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;
use wpmmcc_protocol::{FadeAction, FadeOrgRole};

use crate::vault::{ZeroizingBytes, decrypt_secret_envelope, derive_vault_key};
use crate::{
    ApiResp, AuthedOrgCaller, OrgServerState, authenticate_caller, err_json, ok_json,
};

struct EscrowKeyLen32;
impl KeyType for EscrowKeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct RecordBackupLedgerReq {
    #[serde(default)]
    pub backup_id: Option<String>,
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default = "default_backup_scope")]
    pub scope: String,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default = "default_provider")]
    pub target_provider: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub bucket_or_root: String,
    pub remote_object_key: String,
    #[serde(default)]
    pub remote_etag: Option<String>,
    pub plaintext_sha256: String,
    pub size_bytes: u64,
    #[serde(default = "default_true_bool")]
    pub encrypted: bool,
    #[serde(default)]
    pub encryption_meta: Option<Value>,
    #[serde(default)]
    pub note: String,
}

fn default_backup_scope() -> String {
    "project".to_string()
}

fn default_provider() -> String {
    "minio".to_string()
}

fn default_true_bool() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub(crate) struct PresignBackupUploadReq {
    #[serde(default)]
    pub backup_id: Option<String>,
    #[serde(default = "default_backup_scope")]
    pub scope: String,
    #[serde(default)]
    pub target_id: Option<String>,
    pub object_key: String,
    #[serde(default)]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub plaintext_sha256: Option<String>,
    #[serde(default)]
    pub vault_secret_id: Option<String>,
    #[serde(default)]
    pub expires_in_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct EscrowWrapReq {
    #[serde(default)]
    pub dek_b64: Option<String>,
    #[serde(default)]
    pub key_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct EscrowUnwrapReq {
    pub key_id: String,
    pub wrapped_dek_b64: String,
    pub dek_nonce_b64: String,
    #[serde(default)]
    pub emergency: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PresignBackupDownloadReq {
    pub object_key: String,
    #[serde(default)]
    pub backup_id: Option<String>,
    #[serde(default)]
    pub vault_secret_id: Option<String>,
    #[serde(default)]
    pub expires_in_secs: Option<u64>,
}

fn check_member_backup_enabled(
    state: &OrgServerState,
    conn: &rusqlite::Connection,
    caller: &AuthedOrgCaller,
    audit_action: &str,
) -> Result<(), ApiResp> {
    let member_backup_enabled: bool = conn
        .query_row(
            "SELECT COALESCE(member_backup_enabled, 1) != 0 FROM org_singleton WHERE singleton_id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap_or(true);
    let is_priv_backup_admin = matches!(
        caller.member.role,
        FadeOrgRole::Owner | FadeOrgRole::Admin
    ) && (caller.member.has_action(FadeAction::BackupCreate)
        || caller.member.has_action(FadeAction::BackupRestore));
    if !member_backup_enabled && !is_priv_backup_admin {
        state.write_audit(
            conn,
            &caller.member.member_id,
            audit_action,
            &caller.organization_id,
            "deny",
            "member_backup_enabled is false",
        );
        return Err(err_json(
            StatusCode::FORBIDDEN,
            "ORG_MEMBER_BACKUP_DISABLED",
            "组织管理员尚未开启成员个人数据备份至组织存储",
        ));
    }
    Ok(())
}

fn derive_escrow_kek_bytes(state: &OrgServerState, org_id: &str) -> Result<ZeroizingBytes, String> {
    let vault_key = derive_vault_key(
        &state.data_dir,
        &state.org_instance_id,
        state.vault_signing_pkcs8.as_slice(),
    )?;
    let salt = Salt::new(HKDF_SHA256, org_id.as_bytes());
    let prk = salt.extract(vault_key.as_bytes());
    let info = [b"wpmmcc-org-backup-escrow-v1".as_slice()];
    let okm = prk
        .expand(&info, EscrowKeyLen32)
        .map_err(|_| "HKDF expand failed for backup escrow key".to_string())?;
    let mut out = vec![0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| "HKDF fill failed for backup escrow key".to_string())?;
    Ok(ZeroizingBytes::new(out))
}

fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && b == b'/');
        if keep {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, data).as_ref().to_vec()
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_presigned_sigv4_url(
    method: &str,
    endpoint: &str,
    bucket: &str,
    region: &str,
    addressing_style: Option<&str>,
    access_key_id: &str,
    secret_access_key: &str,
    object_key: &str,
    expires_secs: u64,
) -> Result<String, String> {
    let parsed = reqwest::Url::parse(endpoint.trim()).map_err(|_| "无效的 S3 endpoint URL".to_string())?;
    let raw_host = parsed.host_str().unwrap_or("");
    if raw_host.trim().is_empty() {
        return Err("S3 endpoint 缺少主机名".to_string());
    }
    let is_ip_or_local = raw_host == "localhost"
        || raw_host.parse::<std::net::IpAddr>().is_ok()
        || raw_host.starts_with('[');
    let use_virtual_hosted = addressing_style
        .map(|s| s.trim().eq_ignore_ascii_case("virtual_hosted"))
        .unwrap_or(false)
        && !is_ip_or_local;

    let base_path = parsed.path().trim_end_matches('/');
    let clean_key = object_key.trim_start_matches('/');
    let (host_header, uri_path) = if use_virtual_hosted {
        let vh_host = format!("{}.{raw_host}", bucket.trim());
        let hh = match parsed.port() {
            Some(p) => format!("{vh_host}:{p}"),
            None => vh_host,
        };
        (hh, format!("{base_path}/{clean_key}"))
    } else {
        let hh = match parsed.port() {
            Some(p) => format!("{raw_host}:{p}"),
            None => raw_host.to_string(),
        };
        (hh, format!("{base_path}/{}/{clean_key}", bucket.trim()))
    };
    let origin = format!("{}://{host_header}", parsed.scheme());
    let canonical_uri = aws_uri_encode(&uri_path, false);

    let now = chrono::Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let eff_region = if region.trim().is_empty() {
        "us-east-1"
    } else {
        region.trim()
    };
    let scope = format!("{date_stamp}/{eff_region}/s3/aws4_request");
    let credential = format!("{}/{}", access_key_id.trim(), scope);

    let mut q_pairs = [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_string()),
        ("X-Amz-Credential", credential),
        ("X-Amz-Date", amz_date.clone()),
        ("X-Amz-Expires", expires_secs.to_string()),
        ("X-Amz-SignedHeaders", "host".to_string()),
    ];
    q_pairs.sort_by(|a, b| a.0.cmp(b.0));
    let canonical_query = q_pairs
        .iter()
        .map(|(k, v)| format!("{}={}", aws_uri_encode(k, true), aws_uri_encode(v, true)))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_headers = format!("host:{}\n", host_header.trim());
    let canonical_req = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\nhost\nUNSIGNED-PAYLOAD"
    );
    let req_hash = hex_lower(ring::digest::digest(&ring::digest::SHA256, canonical_req.as_bytes()).as_ref());
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");

    let k_date = hmac_sha256(format!("AWS4{}", secret_access_key.trim()).as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, eff_region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    Ok(format!(
        "{origin}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}"
    ))
}

pub(crate) async fn list_backup_ledger(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> ApiResp {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = check_member_backup_enabled(&state, &conn, &caller, "backup.ledger_list") {
        return r;
    }
    let is_priv = matches!(caller.member.role, FadeOrgRole::Owner | FadeOrgRole::Admin)
        || caller.member.has_action(FadeAction::AuditRead);

    let Ok(mut stmt) = conn.prepare(
        "SELECT backup_id, workspace_id, owner_org_id, created_by_member_id, scope, target_id,
                target_provider, endpoint, bucket_or_root, remote_object_key, remote_etag,
                plaintext_sha256, size_bytes, encrypted, encryption_meta_json, ownership_retained,
                status, note, created_at, updated_at
         FROM org_backup_ledger
         WHERE owner_org_id = ?1
         ORDER BY created_at DESC, backup_id ASC",
    ) else {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "BACKUP_LEDGER_STORAGE",
            "无法查询组织备份台账",
        );
    };

    let rows = match stmt.query_map(params![caller.organization_id], |r| {
        let enc_meta_raw: Option<String> = r.get(14)?;
        let enc_meta: Option<Value> = enc_meta_raw
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok());
        Ok((
            r.get::<_, String>(3)?,
            json!({
                "backup_id": r.get::<_, String>(0)?,
                "workspace_id": r.get::<_, String>(1)?,
                "owner_org_id": r.get::<_, String>(2)?,
                "created_by_member_id": r.get::<_, String>(3)?,
                "scope": r.get::<_, String>(4)?,
                "target_id": r.get::<_, Option<String>>(5)?,
                "target_provider": r.get::<_, String>(6)?,
                "endpoint": r.get::<_, String>(7)?,
                "bucket_or_root": r.get::<_, String>(8)?,
                "remote_object_key": r.get::<_, String>(9)?,
                "remote_etag": r.get::<_, Option<String>>(10)?,
                "plaintext_sha256": r.get::<_, String>(11)?,
                "size_bytes": r.get::<_, i64>(12)?,
                "encrypted": r.get::<_, i64>(13)? != 0,
                "encryption_meta": enc_meta,
                "ownership_retained": r.get::<_, i64>(15)? != 0,
                "ownership_scope": "org_escrowed",
                "status": r.get::<_, String>(16)?,
                "note": r.get::<_, String>(17)?,
                "created_at": r.get::<_, String>(18)?,
                "updated_at": r.get::<_, String>(19)?,
            }),
        ))
    }) {
        Ok(r) => r,
        Err(e) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "BACKUP_LEDGER_STORAGE",
                e.to_string(),
            );
        }
    };

    let records: Vec<Value> = rows
        .filter_map(Result::ok)
        .filter(|(creator, _)| is_priv || creator == &caller.member.member_id)
        .map(|(_, val)| val)
        .collect();

    ok_json(json!({ "ok": true, "records": records }))
}

pub(crate) async fn record_backup_ledger(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<RecordBackupLedgerReq>,
) -> ApiResp {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "BACKUP_LEDGER_STORAGE",
            "无法开启备份台账事务",
        );
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    // `B04`: Member personal-in-org backup is allowed during license expiry when member_backup_enabled is true.
    if let Err(r) = check_member_backup_enabled(&state, &conn, &caller, "backup.ledger_escrow") {
        return r;
    }

    if req.remote_object_key.trim().is_empty() || req.plaintext_sha256.trim().is_empty() {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_BACKUP_LEDGER_ENTRY",
            "remote_object_key 与 plaintext_sha256 不能为空",
        );
    }

    let backup_id = req
        .backup_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("obak_{}", &Uuid::new_v4().simple().to_string()[..12]));
    let ws_id = req
        .workspace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            wpmmcc_protocol::FadeWorkspace::canonical_org_workspace_id(
                &state.org_instance_id,
                &caller.organization_id,
            )
        });
    let enc_meta_json = req
        .encryption_meta
        .as_ref()
        .and_then(|v| serde_json::to_string(v).ok());
    let now = state.now_rfc3339();
    let size_i64 = i64::try_from(req.size_bytes).unwrap_or(i64::MAX);

    if let Err(e) = conn.execute(
        "INSERT INTO org_backup_ledger
            (backup_id, workspace_id, owner_org_id, created_by_member_id, scope, target_id,
             target_provider, endpoint, bucket_or_root, remote_object_key, remote_etag,
             plaintext_sha256, size_bytes, encrypted, encryption_meta_json, ownership_retained,
             status, note, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, 1, 'escrowed', ?16, ?17, ?17)
         ON CONFLICT(backup_id) DO UPDATE SET
             remote_etag = excluded.remote_etag,
             plaintext_sha256 = excluded.plaintext_sha256,
             size_bytes = excluded.size_bytes,
             encryption_meta_json = COALESCE(excluded.encryption_meta_json, org_backup_ledger.encryption_meta_json),
             ownership_retained = 1,
             status = 'escrowed',
             note = excluded.note,
             updated_at = excluded.updated_at",
        params![
            backup_id,
            ws_id,
            caller.organization_id,
            caller.member.member_id,
            req.scope.trim(),
            req.target_id,
            req.target_provider.trim(),
            req.endpoint.trim(),
            req.bucket_or_root.trim(),
            req.remote_object_key.trim(),
            req.remote_etag,
            req.plaintext_sha256.trim(),
            size_i64,
            i64::from(req.encrypted),
            enc_meta_json,
            req.note.trim(),
            now,
        ],
    ) {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "BACKUP_LEDGER_STORAGE",
            e.to_string(),
        );
    }

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "backup.ledger_escrow",
        &backup_id,
        "allow",
        format!(
            "Escrowed org-owned backup `{}` ({} bytes, provider={})",
            req.remote_object_key.trim(),
            req.size_bytes,
            req.target_provider.trim()
        ),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "BACKUP_LEDGER_STORAGE",
            "提交备份台账失败",
        );
    }

    ok_json(json!({
        "ok": true,
        "record": {
            "backup_id": backup_id,
            "workspace_id": ws_id,
            "owner_org_id": caller.organization_id,
            "created_by_member_id": caller.member.member_id,
            "scope": req.scope.trim(),
            "target_id": req.target_id,
            "target_provider": req.target_provider.trim(),
            "endpoint": req.endpoint.trim(),
            "bucket_or_root": req.bucket_or_root.trim(),
            "remote_object_key": req.remote_object_key.trim(),
            "remote_etag": req.remote_etag,
            "plaintext_sha256": req.plaintext_sha256.trim(),
            "size_bytes": req.size_bytes,
            "encrypted": req.encrypted,
            "encryption_meta": req.encryption_meta,
            "ownership_retained": true,
            "ownership_scope": "org_escrowed",
            "status": "escrowed",
            "note": req.note.trim(),
            "created_at": now,
            "updated_at": now,
        }
    }))
}

pub(crate) async fn get_backup_storage_config(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> ApiResp {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let is_admin = matches!(
        caller.member.role,
        FadeOrgRole::Owner | FadeOrgRole::Admin | FadeOrgRole::Operator
    ) && (caller.member.has_action(FadeAction::PolicyConfigure)
        || caller.member.has_action(FadeAction::HostManage));
    if !is_admin {
        state.write_audit(
            &conn,
            &caller.member.member_id,
            "backup.storage_config_read",
            &caller.organization_id,
            "deny",
            format!(
                "Role `{}` denied reading org S3 storage metadata",
                caller.member.role.as_str()
            ),
        );
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_ADMIN_REQUIRED",
            "仅组织管理员或运维人员可查看组织备份存储配置",
        );
    }

    let Ok(mut stmt) = conn.prepare(
        "SELECT secret_id, target_id, label, ciphertext_b64, nonce_b64, updated_at
         FROM org_vault_secrets
         WHERE scope_kind = 'storage_s3'
         ORDER BY updated_at DESC, secret_id ASC",
    ) else {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "VAULT_STORAGE",
            "无法查询组织存储配置",
        );
    };
    let rows = match stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
        ))
    }) {
        Ok(r) => r,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_STORAGE", e.to_string()),
    };

    let mut configs = Vec::new();
    for (secret_id, target_id, label, ct, nonce, updated_at) in rows.filter_map(Result::ok) {
        if let Ok(env) = decrypt_secret_envelope(&state, &secret_id, "storage_s3", &target_id, &ct, &nonce) {
            let ak_raw = env
                .metadata
                .get("access_key_id")
                .or_else(|| env.secret_fields.get("access_key_id"))
                .map(String::as_str)
                .unwrap_or("");
            let ak_preview = if ak_raw.len() > 4 {
                format!("{}***", &ak_raw[..4])
            } else if !ak_raw.is_empty() {
                "***".to_string()
            } else {
                String::new()
            };
            configs.push(json!({
                "secret_id": secret_id,
                "target_id": target_id,
                "label": label,
                "provider": env.metadata.get("provider").cloned().unwrap_or_else(|| "s3".into()),
                "endpoint": env.metadata.get("endpoint").cloned().unwrap_or_default(),
                "bucket": env.metadata.get("bucket").cloned().unwrap_or_default(),
                "prefix": env.metadata.get("prefix").cloned().unwrap_or_default(),
                "addressing_style": env.metadata.get("addressing_style").cloned().unwrap_or_else(|| "path_style".into()),
                "region": env.metadata.get("region").cloned().unwrap_or_else(|| "us-east-1".into()),
                "access_key_id_preview": ak_preview,
                "configured": true,
                "updated_at": updated_at,
            }));
        }
    }

    ok_json(json!({
        "ok": true,
        "ownership_policy": "org_escrowed",
        "storage_configs": configs,
    }))
}

pub(crate) async fn presign_backup_upload(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<PresignBackupUploadReq>,
) -> ApiResp {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "BACKUP_LEDGER_STORAGE",
            "无法开启预签名事务",
        );
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = check_member_backup_enabled(&state, &conn, &caller, "backup.presign_upload") {
        return r;
    }

    let object_key = req.object_key.trim().trim_start_matches('/').to_string();
    if object_key.is_empty() || object_key.contains("..") {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_OBJECT_KEY", "object_key 非法");
    }

    let secret_row: Option<(String, String, String, String)> = if let Some(ref sid) = req.vault_secret_id {
        conn.query_row(
            "SELECT secret_id, target_id, ciphertext_b64, nonce_b64 FROM org_vault_secrets WHERE secret_id = ?1 AND scope_kind = 'storage_s3'",
            params![sid.trim()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .unwrap_or(None)
    } else {
        conn.query_row(
            "SELECT secret_id, target_id, ciphertext_b64, nonce_b64 FROM org_vault_secrets WHERE scope_kind = 'storage_s3' ORDER BY updated_at DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .unwrap_or(None)
    };

    let Some((secret_id, target_id, ct, nonce)) = secret_row else {
        return err_json(
            StatusCode::PRECONDITION_FAILED,
            "ORG_S3_NOT_CONFIGURED",
            "组织保险库未配置 storage_s3 存储凭据",
        );
    };
    let env = match decrypt_secret_envelope(&state, &secret_id, "storage_s3", &target_id, &ct, &nonce) {
        Ok(e) => e,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_DECRYPT_FAILED", e),
    };

    let endpoint = env
        .metadata
        .get("endpoint")
        .or_else(|| env.secret_fields.get("endpoint"))
        .cloned()
        .unwrap_or_default();
    let bucket = env
        .metadata
        .get("bucket")
        .or_else(|| env.secret_fields.get("bucket"))
        .cloned()
        .unwrap_or_default();
    let region = env
        .metadata
        .get("region")
        .cloned()
        .unwrap_or_else(|| "us-east-1".into());
    let provider = env
        .metadata
        .get("provider")
        .cloned()
        .unwrap_or_else(|| "s3".into());
    let access_key_id = env
        .metadata
        .get("access_key_id")
        .or_else(|| env.secret_fields.get("access_key_id"))
        .cloned()
        .unwrap_or_default();
    let secret_access_key = env
        .secret_fields
        .get("secret_access_key")
        .or_else(|| env.secret_fields.get("api_token"))
        .cloned()
        .unwrap_or_default();

    if endpoint.trim().is_empty()
        || bucket.trim().is_empty()
        || access_key_id.trim().is_empty()
        || secret_access_key.trim().is_empty()
    {
        return err_json(
            StatusCode::PRECONDITION_FAILED,
            "ORG_S3_NOT_CONFIGURED",
            "storage_s3 凭据不完整",
        );
    }

    let addressing_style = env.metadata.get("addressing_style").cloned();
    let expires_in_secs = req.expires_in_secs.unwrap_or(900).clamp(60, 3600);
    let presigned_url = match build_presigned_sigv4_url(
        "PUT",
        &endpoint,
        &bucket,
        &region,
        addressing_style.as_deref(),
        &access_key_id,
        &secret_access_key,
        &object_key,
        expires_in_secs,
    ) {
        Ok(u) => u,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "PRESIGN_FAILED", msg),
    };
    drop(env);

    let backup_id = req
        .backup_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("obak_{}", &Uuid::new_v4().simple().to_string()[..12]));
    let ws_id = wpmmcc_protocol::FadeWorkspace::canonical_org_workspace_id(
        &state.org_instance_id,
        &caller.organization_id,
    );
    let now = state.now_rfc3339();
    let size_i64 = i64::try_from(req.size_bytes.unwrap_or(0)).unwrap_or(i64::MAX);
    let sha = req.plaintext_sha256.clone().unwrap_or_default();

    if let Err(e) = conn.execute(
        "INSERT INTO org_backup_ledger
            (backup_id, workspace_id, owner_org_id, created_by_member_id, scope, target_id,
             target_provider, endpoint, bucket_or_root, remote_object_key, remote_etag,
             plaintext_sha256, size_bytes, encrypted, encryption_meta_json, ownership_retained,
             status, note, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11, ?12, 1, NULL, 1, 'presigned', '', ?13, ?13)
         ON CONFLICT(backup_id) DO UPDATE SET
             remote_object_key = excluded.remote_object_key,
             ownership_retained = 1,
             updated_at = excluded.updated_at",
        params![
            backup_id,
            ws_id,
            caller.organization_id,
            caller.member.member_id,
            req.scope.trim(),
            req.target_id,
            provider,
            endpoint,
            bucket,
            object_key,
            sha,
            size_i64,
            now,
        ],
    ) {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "BACKUP_LEDGER_STORAGE",
            e.to_string(),
        );
    }

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "backup.presign_upload",
        &backup_id,
        "allow",
        format!("Issued {expires_in_secs}s SigV4 presigned PUT for `{object_key}`"),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "BACKUP_LEDGER_STORAGE",
            "提交预签名记录失败",
        );
    }

    ok_json(json!({
        "ok": true,
        "backup_id": backup_id,
        "object_key": object_key,
        "bucket": bucket,
        "provider": provider,
        "presigned_url": presigned_url,
        "expires_in_secs": expires_in_secs,
        "ownership_scope": "org_escrowed",
        "ownership_retained": true,
    }))
}

pub(crate) async fn escrow_wrap_backup_dek(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<EscrowWrapReq>,
) -> ApiResp {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = check_member_backup_enabled(&state, &conn, &caller, "backup.escrow_wrap") {
        return r;
    }

    let rng = SystemRandom::new();
    let dek_bytes = if let Some(ref b64) = req.dek_b64 {
        let Ok(raw) = B64.decode(b64.trim()) else {
            return err_json(StatusCode::BAD_REQUEST, "INVALID_DEK", "dek_b64 不是合法 base64");
        };
        if raw.len() != 32 {
            return err_json(StatusCode::BAD_REQUEST, "INVALID_DEK", "DEK 必须为 32 字节");
        }
        ZeroizingBytes::new(raw)
    } else {
        let mut buf = vec![0u8; 32];
        if rng.fill(&mut buf).is_err() {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "RNG_FAILED", "随机数生成失败");
        }
        ZeroizingBytes::new(buf)
    };

    let key_id = req
        .key_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("orgbak_k1_{}", state.org_instance_id));

    let kek = match derive_escrow_kek_bytes(&state, &caller.organization_id) {
        Ok(k) => k,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ESCROW_KEY_ERROR", e),
    };
    let unbound = match UnboundKey::new(&CHACHA20_POLY1305, kek.as_slice()) {
        Ok(u) => u,
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ESCROW_KEY_ERROR", "无效托管密钥"),
    };
    let aead = LessSafeKey::new(unbound);
    let mut nonce_bytes = [0u8; 12];
    if rng.fill(&mut nonce_bytes).is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "RNG_FAILED", "生成 nonce 失败");
    }
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let aad_bytes = serde_json::to_vec(&("wpmmcc-org-backup-escrow-v1", &caller.organization_id, &key_id))
        .unwrap();
    let mut wrapped = dek_bytes.as_slice().to_vec();
    if aead
        .seal_in_place_append_tag(nonce, Aad::from(&aad_bytes), &mut wrapped)
        .is_err()
    {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ESCROW_WRAP_FAILED", "DEK 托管加密失败");
    }

    state.write_audit(
        &conn,
        &caller.member.member_id,
        "backup.escrow_wrap",
        &key_id,
        "allow",
        "Wrapped client-side backup DEK under org escrow key",
    );

    ok_json(json!({
        "ok": true,
        "key_id": key_id,
        "key_wrap_kind": "org_escrow_wrapped",
        "dek_b64": B64.encode(dek_bytes.as_slice()),
        "wrapped_dek_b64": B64.encode(&wrapped),
        "dek_nonce_b64": B64.encode(nonce_bytes),
    }))
}

pub(crate) async fn escrow_unwrap_backup_dek(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<EscrowUnwrapReq>,
) -> ApiResp {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = check_member_backup_enabled(&state, &conn, &caller, "backup.escrow_unwrap") {
        return r;
    }

    let kek = match derive_escrow_kek_bytes(&state, &caller.organization_id) {
        Ok(k) => k,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ESCROW_KEY_ERROR", e),
    };
    let unbound = match UnboundKey::new(&CHACHA20_POLY1305, kek.as_slice()) {
        Ok(u) => u,
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "ESCROW_KEY_ERROR", "无效托管密钥"),
    };
    let aead = LessSafeKey::new(unbound);
    let Ok(nonce_vec) = B64.decode(req.dek_nonce_b64.trim()) else {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_NONCE", "dek_nonce_b64 无效");
    };
    let Ok(nonce_arr) = <[u8; 12]>::try_from(nonce_vec.as_slice()) else {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_NONCE", "nonce 必须为 12 字节");
    };
    let Ok(mut ct) = B64.decode(req.wrapped_dek_b64.trim()) else {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_WRAPPED_DEK", "wrapped_dek_b64 无效");
    };
    let aad_bytes = serde_json::to_vec(&(
        "wpmmcc-org-backup-escrow-v1",
        &caller.organization_id,
        req.key_id.trim(),
    ))
    .unwrap();
    let Ok(plain) = aead.open_in_place(Nonce::assume_unique_for_key(nonce_arr), Aad::from(&aad_bytes), &mut ct) else {
        return err_json(
            StatusCode::BAD_REQUEST,
            "ESCROW_UNWRAP_FAILED",
            "无法解封托管备份密钥（密文或密钥标识不匹配）",
        );
    };
    let plain_len = plain.len();
    ct.truncate(plain_len);
    let dek_b64 = B64.encode(&ct);

    state.write_audit(
        &conn,
        &caller.member.member_id,
        "backup.escrow_unwrap",
        req.key_id.trim(),
        "allow",
        format!(
            "Unwrapped org escrowed backup DEK for restore (emergency={})",
            req.emergency
        ),
    );

    ok_json(json!({
        "ok": true,
        "key_id": req.key_id.trim(),
        "dek_b64": dek_b64,
    }))
}

pub(crate) async fn presign_backup_download(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<PresignBackupDownloadReq>,
) -> ApiResp {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = check_member_backup_enabled(&state, &conn, &caller, "backup.presign_download") {
        return r;
    }

    let clean_key = req.object_key.trim().trim_start_matches('/').to_string();
    if clean_key.is_empty() || clean_key.contains("..") {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_OBJECT_KEY", "object_key 非法");
    }

    let secret_row: Option<(String, String, String, String)> = if let Some(ref sid) = req.vault_secret_id {
        conn.query_row(
            "SELECT secret_id, target_id, ciphertext_b64, nonce_b64 FROM org_vault_secrets WHERE secret_id = ?1 AND scope_kind = 'storage_s3'",
            params![sid.trim()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .unwrap_or(None)
    } else {
        conn.query_row(
            "SELECT secret_id, target_id, ciphertext_b64, nonce_b64 FROM org_vault_secrets WHERE scope_kind = 'storage_s3' ORDER BY updated_at DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .unwrap_or(None)
    };

    let Some((secret_id, target_id, ct, nonce)) = secret_row else {
        return err_json(
            StatusCode::PRECONDITION_FAILED,
            "ORG_S3_NOT_CONFIGURED",
            "组织保险库未配置 storage_s3 存储凭据",
        );
    };
    let env = match decrypt_secret_envelope(&state, &secret_id, "storage_s3", &target_id, &ct, &nonce) {
        Ok(e) => e,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_DECRYPT_FAILED", e),
    };

    let endpoint = env
        .metadata
        .get("endpoint")
        .or_else(|| env.secret_fields.get("endpoint"))
        .cloned()
        .unwrap_or_default();
    let bucket = env
        .metadata
        .get("bucket")
        .or_else(|| env.secret_fields.get("bucket"))
        .cloned()
        .unwrap_or_default();
    let region = env
        .metadata
        .get("region")
        .cloned()
        .unwrap_or_else(|| "us-east-1".into());
    let vault_prefix = env
        .metadata
        .get("prefix")
        .map(|s| s.trim().trim_matches('/').to_string())
        .filter(|s| !s.is_empty());
    let addressing_style = env.metadata.get("addressing_style").cloned();
    let access_key_id = env
        .metadata
        .get("access_key_id")
        .or_else(|| env.secret_fields.get("access_key_id"))
        .cloned()
        .unwrap_or_default();
    let secret_access_key = env
        .secret_fields
        .get("secret_access_key")
        .or_else(|| env.secret_fields.get("api_token"))
        .cloned()
        .unwrap_or_default();
    drop(env);

    if endpoint.trim().is_empty()
        || bucket.trim().is_empty()
        || access_key_id.trim().is_empty()
        || secret_access_key.trim().is_empty()
    {
        return err_json(
            StatusCode::PRECONDITION_FAILED,
            "ORG_S3_NOT_CONFIGURED",
            "storage_s3 凭据不完整",
        );
    }

    let is_admin_restore = matches!(
        caller.member.role,
        FadeOrgRole::Owner | FadeOrgRole::Admin
    ) && caller.member.has_action(FadeAction::BackupRestore);

    if !is_admin_restore {
        let member_dir = format!("members/{}/", caller.member.member_id);
        let singleton_prefix: Option<String> = conn
            .query_row(
                "SELECT s3_prefix FROM org_singleton WHERE singleton_id = 1",
                [],
                |r| r.get::<_, Option<String>>(0),
            )
            .ok()
            .flatten()
            .map(|s| s.trim().trim_matches('/').to_string())
            .filter(|s| !s.is_empty());

        let matches_member_prefix = clean_key.starts_with(&member_dir)
            || vault_prefix
                .as_deref()
                .is_some_and(|p| clean_key.starts_with(&format!("{p}/{member_dir}")))
            || singleton_prefix
                .as_deref()
                .is_some_and(|p| clean_key.starts_with(&format!("{p}/{member_dir}")));

        let clean_backup_id = req
            .backup_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let matches_ledger: bool = conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM org_backup_ledger
                    WHERE owner_org_id = ?1
                      AND created_by_member_id = ?2
                      AND remote_object_key = ?3
                      AND (?4 IS NULL OR backup_id = ?4)
                )",
                params![
                    caller.organization_id,
                    caller.member.member_id,
                    clean_key,
                    clean_backup_id
                ],
                |r| r.get(0),
            )
            .unwrap_or(false);

        if !matches_member_prefix && !matches_ledger {
            state.write_audit(
                &conn,
                &caller.member.member_id,
                "backup.presign_download",
                &clean_key,
                "deny",
                "object_key outside member scope",
            );
            return err_json(
                StatusCode::FORBIDDEN,
                "ORG_BACKUP_SCOPE_DENIED",
                "无权下载其他成员或组织级备份对象",
            );
        }
    }

    let expires_in_secs = req.expires_in_secs.unwrap_or(900).clamp(60, 3600);
    let download_url = match build_presigned_sigv4_url(
        "GET",
        &endpoint,
        &bucket,
        &region,
        addressing_style.as_deref(),
        &access_key_id,
        &secret_access_key,
        &clean_key,
        expires_in_secs,
    ) {
        Ok(u) => u,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "PRESIGN_FAILED", msg),
    };

    let mut ak = access_key_id;
    let mut sk = secret_access_key;
    crate::vault::wipe_string_in_place(&mut ak);
    crate::vault::wipe_string_in_place(&mut sk);

    state.write_audit(
        &conn,
        &caller.member.member_id,
        "backup.presign_download",
        &clean_key,
        "allow",
        format!("Issued {expires_in_secs}s SigV4 presigned GET for `{clean_key}`"),
    );

    ok_json(json!({
        "ok": true,
        "download_url": download_url,
        "object_key": clean_key,
        "expires_in_secs": expires_in_secs,
    }))
}
