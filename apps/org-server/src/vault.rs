//! Encrypted Organization Credential Vault & Host Grant Management (`org-server.sqlite` v2).
//!
//! - Secrets at rest are encrypted with `ring::aead::CHACHA20_POLY1305` (random 96-bit nonce + AAD
//!   binding `(secret_id, scope_kind, target_id)`).
//! - Key derivation uses HKDF-SHA256 from `ORG_VAULT_MASTER_KEY` env var when set, or a sealed
//!   `0o600` instance `signing_pkcs8` key stored in `data_dir` (`org-vault-signing.key`).
//! - Read endpoints (`GET /v1/org/vault/secrets`) NEVER return plaintext secrets, ciphertext, or nonces.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use axum::{
    Json,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;
use wpmmcc_pm_engine::fs_atomic::{AtomicWriteOptions, SymlinkPolicy, atomic_write_bytes_with_options};
use wpmmcc_protocol::{
    FadeAction, FadeOrgRole, OrgHostGrantRecord, OrgVaultSecretSummary,
    OrgVaultSecretUpsertRequest, validate_tunnel_domain,
};
use wpmmcc_remote_deploy::config::{validate_host_key_sha256, validate_safe_host};

use crate::{
    ApiResp, OrgServerState, authenticate_caller, enforce_org_action, err_json, ok_json,
};

pub const VALID_SCOPE_KINDS: &[&str] = &[
    "host_ssh",
    "mcp_platform",
    "git_platform",
    "storage_s3",
    "cf_tunnel",
    "byo_model",
];

pub const VALID_GRANT_ACTIONS: &[&str] = &["probe", "exec", "deploy", "logs", "tunnel", "*"];

const VAULT_SEALED_KEY_FILENAME: &str = "org-vault-signing.key";

struct HkdfKeyLen32;
impl KeyType for HkdfKeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

/// Fixed 32-byte key buffer wiped on drop (safe Rust, `unsafe_code = "forbid"`).
pub struct ZeroizingKey([u8; 32]);

impl ZeroizingKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

/// Heap byte buffer wiped on drop (safe Rust, `unsafe_code = "forbid"`).
pub struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(self.0.as_ptr());
    }
}

/// Decrypted secret envelope held briefly in memory only during Bastion/Vault operations.
#[derive(Serialize, Deserialize)]
pub struct VaultPlaintextEnvelope {
    #[serde(default)]
    pub secret_fields: BTreeMap<String, String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

impl Drop for VaultPlaintextEnvelope {
    fn drop(&mut self) {
        for v in self.secret_fields.values_mut() {
            wipe_string_in_place(v);
        }
        self.secret_fields.clear();
        for v in self.metadata.values_mut() {
            wipe_string_in_place(v);
        }
        self.metadata.clear();
    }
}

pub fn wipe_string_in_place(s: &mut String) {
    let len = s.len();
    if len > 0 {
        s.clear();
        s.push_str(&"\0".repeat(len));
        std::hint::black_box(s.as_bytes());
        s.clear();
    }
}

/// Seal the instance's `signing_pkcs8` key at `0o600` in `data_dir` (rejecting symlinks).
pub fn ensure_sealed_signing_key_file(data_dir: &Path, pkcs8_bytes: &[u8]) -> Result<(), String> {
    let path = data_dir.join(VAULT_SEALED_KEY_FILENAME);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "SECURITY_BLOCKED: vault signing key path `{}` must not be a symlink",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "SECURITY_BLOCKED: vault signing key path `{}` is not a regular file",
                path.display()
            ));
        }
        if let Ok(existing) = fs::read(&path)
            && existing == pkcs8_bytes
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode != 0o600 {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                        .map_err(|e| format!("failed to enforce 0o600 on vault key: {e}"))?;
                }
            }
            return Ok(());
        }
    }
    let opts = AtomicWriteOptions {
        mode: Some(0o600),
        inherit_existing_mode: false,
        symlink_policy: SymlinkPolicy::RejectSymlink,
        sync_all: true,
    };
    atomic_write_bytes_with_options(&path, pkcs8_bytes, &opts)
        .map_err(|e| format!("failed to seal vault signing key: {e}"))?;
    Ok(())
}

/// Derive the 256-bit ChaCha20-Poly1305 vault key via HKDF-SHA256 from `ORG_VAULT_MASTER_KEY`
/// or from the sealed `0o600` instance `signing_pkcs8` key in `data_dir`.
pub fn derive_vault_key(
    data_dir: &Path,
    org_instance_id: &str,
    fallback_signing_pkcs8: &[u8],
) -> Result<ZeroizingKey, String> {
    if let Ok(raw_env) = std::env::var("ORG_VAULT_MASTER_KEY") {
        let trimmed = raw_env.trim();
        if !trimmed.is_empty() {
            let salt = Salt::new(HKDF_SHA256, org_instance_id.as_bytes());
            let prk = salt.extract(trimmed.as_bytes());
            let info = [b"wpmmcc-org-vault-v2-env".as_slice()];
            let okm = prk
                .expand(&info, HkdfKeyLen32)
                .map_err(|_| "HKDF expand failed for ORG_VAULT_MASTER_KEY".to_string())?;
            let mut key = [0u8; 32];
            okm.fill(&mut key)
                .map_err(|_| "HKDF fill failed for ORG_VAULT_MASTER_KEY".to_string())?;
            return Ok(ZeroizingKey(key));
        }
    }

    let key_path = data_dir.join(VAULT_SEALED_KEY_FILENAME);
    let sealed = if key_path.exists() {
        let meta = fs::symlink_metadata(&key_path)
            .map_err(|e| format!("failed to stat sealed vault key: {e}"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("SECURITY_BLOCKED: sealed vault key must be a regular non-symlink file".into());
        }
        ZeroizingBytes::new(
            fs::read(&key_path).map_err(|e| format!("failed to read sealed vault key: {e}"))?,
        )
    } else {
        ensure_sealed_signing_key_file(data_dir, fallback_signing_pkcs8)?;
        ZeroizingBytes::new(fallback_signing_pkcs8.to_vec())
    };

    let salt = Salt::new(HKDF_SHA256, org_instance_id.as_bytes());
    let prk = salt.extract(sealed.as_slice());
    let info = [b"wpmmcc-org-vault-v2-sealed".as_slice()];
    let okm = prk
        .expand(&info, HkdfKeyLen32)
        .map_err(|_| "HKDF expand failed for sealed signing key".to_string())?;
    let mut key = [0u8; 32];
    okm.fill(&mut key)
        .map_err(|_| "HKDF fill failed for sealed signing key".to_string())?;
    Ok(ZeroizingKey(key))
}

fn build_aad_bytes(secret_id: &str, scope_kind: &str, target_id: &str) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&("wpmmcc-org-vault-v2", secret_id, scope_kind, target_id))
        .map_err(|e| format!("failed to encode vault AAD: {e}"))
}

pub fn encrypt_vault_payload(
    key: &ZeroizingKey,
    secret_id: &str,
    scope_kind: &str,
    target_id: &str,
    plaintext: &[u8],
) -> Result<(String, String), String> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key.as_bytes())
        .map_err(|_| "invalid vault AEAD key".to_string())?;
    let aead_key = LessSafeKey::new(unbound);

    let rng = SystemRandom::new();
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| "failed to generate 96-bit vault nonce".to_string())?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let aad_bytes = build_aad_bytes(secret_id, scope_kind, target_id)?;
    let mut buf = ZeroizingBytes::new(plaintext.to_vec());
    aead_key
        .seal_in_place_append_tag(nonce, Aad::from(&aad_bytes), &mut buf.0)
        .map_err(|_| "vault AEAD encryption failed".to_string())?;

    Ok((B64.encode(buf.as_slice()), B64.encode(nonce_bytes)))
}

pub fn decrypt_vault_payload(
    key: &ZeroizingKey,
    secret_id: &str,
    scope_kind: &str,
    target_id: &str,
    ciphertext_b64: &str,
    nonce_b64: &str,
) -> Result<ZeroizingBytes, String> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key.as_bytes())
        .map_err(|_| "invalid vault AEAD key".to_string())?;
    let aead_key = LessSafeKey::new(unbound);

    let nonce_vec = B64
        .decode(nonce_b64.trim())
        .map_err(|_| "invalid vault nonce base64".to_string())?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| "invalid vault nonce length (expected 12 bytes)".to_string())?;
    let nonce = Nonce::assume_unique_for_key(nonce_arr);

    let ct = B64
        .decode(ciphertext_b64.trim())
        .map_err(|_| "invalid vault ciphertext base64".to_string())?;
    let aad_bytes = build_aad_bytes(secret_id, scope_kind, target_id)?;
    let mut buf = ZeroizingBytes::new(ct);
    let plain_len = aead_key
        .open_in_place(nonce, Aad::from(&aad_bytes), &mut buf.0)
        .map_err(|_| "VAULT_DECRYPT_FAILED: authentication tag mismatch".to_string())?
        .len();
    buf.0.truncate(plain_len);
    Ok(buf)
}

pub fn decrypt_secret_envelope(
    state: &OrgServerState,
    secret_id: &str,
    scope_kind: &str,
    target_id: &str,
    ciphertext_b64: &str,
    nonce_b64: &str,
) -> Result<VaultPlaintextEnvelope, String> {
    let key = derive_vault_key(
        &state.data_dir,
        &state.org_instance_id,
        state.vault_signing_pkcs8.as_slice(),
    )?;
    let plain = decrypt_vault_payload(
        &key,
        secret_id,
        scope_kind,
        target_id,
        ciphertext_b64,
        nonce_b64,
    )?;
    serde_json::from_slice::<VaultPlaintextEnvelope>(plain.as_slice())
        .map_err(|e| format!("corrupt vault secret payload: {e}"))
}

fn validate_target_id(raw: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 128
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return Err("target_id 非法（仅允许 1..=128 位 ASCII 字母/数字及 - _ . :）".into());
    }
    Ok(clean.to_string())
}

fn validate_port_range(raw: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty() {
        return Err("端口范围不能为空".into());
    }
    if let Some((start_s, end_s)) = clean.split_once('-') {
        let start: u16 = start_s
            .trim()
            .parse()
            .map_err(|_| format!("无效起始端口: `{clean}`"))?;
        let end: u16 = end_s
            .trim()
            .parse()
            .map_err(|_| format!("无效结束端口: `{clean}`"))?;
        if start == 0 || end == 0 || start > end {
            return Err(format!("端口区间非法: `{clean}`"));
        }
        Ok(format!("{start}-{end}"))
    } else {
        let port: u16 = clean
            .parse()
            .map_err(|_| format!("无效端口: `{clean}`"))?;
        if port == 0 {
            return Err("端口不能为 0".into());
        }
        Ok(port.to_string())
    }
}

fn validate_domain_pattern(raw: &str) -> Result<String, String> {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.is_empty()
        || clean.len() > 253
        || clean.contains(char::is_whitespace)
        || clean.contains([';', '{', '}', '#', ':', '/', '\\', '\'', '"', '\0'])
    {
        return Err(format!("域名规则包含非法字符: `{raw}`"));
    }
    let body = clean.strip_prefix("*.").unwrap_or(&clean);
    if body.is_empty()
        || !body
            .split('.')
            .all(|lbl| !lbl.is_empty() && lbl.len() <= 63 && lbl.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
    {
        return Err(format!("域名格式无效: `{raw}`"));
    }
    Ok(clean)
}

fn vault_read_allowed(role: FadeOrgRole, member: &wpmmcc_protocol::FadeOrgMemberGrant) -> bool {
    matches!(role, FadeOrgRole::Owner | FadeOrgRole::Admin | FadeOrgRole::Operator)
        && (member.has_action(FadeAction::PolicyConfigure) || member.has_action(FadeAction::HostManage))
}

pub(crate) async fn list_vault_secrets(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !vault_read_allowed(caller.member.role, &caller.member) {
        state.write_audit(
            &conn,
            &caller.member.member_id,
            "vault.secrets_list",
            &caller.organization_id,
            "deny",
            format!("Role `{}` denied listing org vault secrets", caller.member.role.as_str()),
        );
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_PERMISSION_DENIED",
            "仅组织管理员或运维人员可查看保险库元数据",
        );
    }
    let Ok(mut stmt) = conn.prepare(
        "SELECT secret_id, scope_kind, target_id, label, auth_kind, host_key_sha256, created_by, updated_at
         FROM org_vault_secrets
         ORDER BY updated_at DESC, secret_id ASC",
    ) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_STORAGE", "无法查询保险库");
    };
    let rows = match stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
        ))
    }) {
        Ok(r) => r,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_STORAGE", e.to_string()),
    };

    let mut secrets: Vec<OrgVaultSecretSummary> = Vec::new();
    let mut details: Vec<Value> = Vec::new();
    for row in rows.filter_map(Result::ok) {
        let (secret_id, scope_kind, target_id, label, auth_kind, host_key_sha256, created_by, updated_at) = row;
        secrets.push(OrgVaultSecretSummary {
            secret_id: secret_id.clone(),
            scope_kind: scope_kind.clone(),
            target_id: target_id.clone(),
            created_by: created_by.clone(),
            updated_at: updated_at.clone(),
            configured: true,
        });
        details.push(json!({
            "secret_id": secret_id,
            "scope_kind": scope_kind,
            "target_id": target_id,
            "label": label,
            "auth_kind": auth_kind,
            "host_key_sha256": host_key_sha256,
            "created_by": created_by,
            "updated_at": updated_at,
            "configured": true,
        }));
    }
    ok_json(json!({
        "ok": true,
        "secrets": secrets,
        "secret_details": details,
    }))
}

pub(crate) async fn upsert_vault_secret(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(mut req): Json<OrgVaultSecretUpsertRequest>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &db, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };

    let required_action = match caller.member.role {
        FadeOrgRole::Owner | FadeOrgRole::Admin => FadeAction::PolicyConfigure,
        FadeOrgRole::Operator => FadeAction::HostManage,
        _ => {
            state.write_audit(
                &db,
                &caller.member.member_id,
                "vault.secret_upsert",
                &req.target_id,
                "deny",
                format!("Role `{}` cannot store org vault secrets", caller.member.role.as_str()),
            );
            return err_json(
                StatusCode::FORBIDDEN,
                "ORG_PERMISSION_DENIED",
                "仅组织管理员或运维人员可写入组织凭据保险库",
            );
        }
    };
    if let Err(r) = enforce_org_action(&state, &db, &caller, required_action, false) {
        return r;
    }

    let scope_kind = req.scope_kind.trim().to_ascii_lowercase();
    if !VALID_SCOPE_KINDS.contains(&scope_kind.as_str()) {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_SCOPE_KIND",
            format!("不支持的凭据域 `{}`", req.scope_kind),
        );
    }
    let target_id = match validate_target_id(&req.target_id) {
        Ok(t) => t,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_TARGET_ID", msg),
    };

    // Strip whitespace-only secret fields; reject completely empty secret writes.
    let mut clean_secrets = BTreeMap::new();
    for (k, mut v) in std::mem::take(&mut req.secret_fields) {
        let trimmed_key = k.trim().to_string();
        let trimmed_val = v.trim().to_string();
        wipe_string_in_place(&mut v);
        if !trimmed_key.is_empty() && !trimmed_val.is_empty() {
            clean_secrets.insert(trimmed_key, trimmed_val);
        }
    }
    if clean_secrets.is_empty() {
        return err_json(
            StatusCode::BAD_REQUEST,
            "EMPTY_SECRET_FIELDS",
            "必须至少提供一项非空凭据字段",
        );
    }

    let mut clean_meta = BTreeMap::new();
    for (k, v) in std::mem::take(&mut req.metadata) {
        let tk = k.trim().to_string();
        let tv = v.trim().to_string();
        if !tk.is_empty() && !tv.is_empty() {
            clean_meta.insert(tk, tv);
        }
    }

    let mut host_key_sha256: Option<String> = None;
    if scope_kind == "host_ssh" {
        let raw_fp = clean_meta
            .get("host_key_sha256")
            .or_else(|| clean_secrets.get("host_key_sha256"))
            .map(String::as_str)
            .unwrap_or("");
        let validated_fp = match validate_host_key_sha256(raw_fp) {
            Ok(fp) => fp,
            Err(e) => {
                return err_json(
                    StatusCode::BAD_REQUEST,
                    "INVALID_HOST_KEY_PIN",
                    e.to_string(),
                );
            }
        };
        host_key_sha256 = Some(validated_fp.clone());
        clean_meta.insert("host_key_sha256".into(), validated_fp);

        let has_key = clean_secrets.contains_key("ssh_privkey");
        let has_pw = clean_secrets.contains_key("ssh_password");
        if !has_key && !has_pw {
            return err_json(
                StatusCode::BAD_REQUEST,
                "MISSING_SSH_CREDENTIAL",
                "host_ssh 凭据必须包含 `ssh_privkey` 或 `ssh_password`",
            );
        }
        if let Some(host) = clean_meta.get("host")
            && let Err(e) = validate_safe_host(host)
        {
            return err_json(StatusCode::BAD_REQUEST, "INVALID_HOST", e.to_string());
        }
        if let Some(port_s) = clean_meta.get("port") {
            let Ok(port) = port_s.parse::<u16>() else {
                return err_json(StatusCode::BAD_REQUEST, "INVALID_PORT", "SSH 端口非法");
            };
            if port == 0 {
                return err_json(StatusCode::BAD_REQUEST, "INVALID_PORT", "SSH 端口不能为 0");
            }
        }
    } else if let Some(raw_fp) = clean_meta.get("host_key_sha256") {
        let validated_fp = match validate_host_key_sha256(raw_fp) {
            Ok(fp) => fp,
            Err(e) => {
                return err_json(StatusCode::BAD_REQUEST, "INVALID_HOST_KEY_PIN", e.to_string());
            }
        };
        host_key_sha256 = Some(validated_fp);
    }

    let label = clean_meta
        .get("label")
        .cloned()
        .unwrap_or_else(|| format!("{scope_kind}:{target_id}"));
    let auth_kind = clean_meta.get("auth_kind").cloned().unwrap_or_else(|| {
        if clean_secrets.contains_key("ssh_privkey") && clean_secrets.contains_key("ssh_password") {
            "ssh_key_and_password".to_string()
        } else if clean_secrets.contains_key("ssh_privkey") {
            "ssh_privkey".to_string()
        } else if clean_secrets.contains_key("ssh_password") {
            "ssh_password".to_string()
        } else {
            "secret".to_string()
        }
    });

    let existing_id: Option<String> = match db
        .query_row(
            "SELECT secret_id FROM org_vault_secrets WHERE scope_kind = ?1 AND target_id = ?2",
            params![scope_kind, target_id],
            |r| r.get(0),
        )
        .optional()
    {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_STORAGE", e.to_string()),
    };
    let secret_id = existing_id
        .unwrap_or_else(|| format!("ovsec_{}", &Uuid::new_v4().simple().to_string()[..12]));

    let envelope = VaultPlaintextEnvelope {
        secret_fields: clean_secrets,
        metadata: clean_meta,
    };
    let plaintext_bytes = match serde_json::to_vec(&envelope) {
        Ok(b) => ZeroizingBytes::new(b),
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_ENCODE", e.to_string()),
    };
    drop(envelope);

    let vault_key = match derive_vault_key(
        &state.data_dir,
        &state.org_instance_id,
        state.vault_signing_pkcs8.as_slice(),
    ) {
        Ok(k) => k,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_KEY_ERROR", e),
    };
    let (ciphertext_b64, nonce_b64) = match encrypt_vault_payload(
        &vault_key,
        &secret_id,
        &scope_kind,
        &target_id,
        plaintext_bytes.as_slice(),
    ) {
        Ok(pair) => pair,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_ENCRYPT_ERROR", e),
    };
    drop(plaintext_bytes);
    drop(vault_key);

    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_STORAGE", "无法开启保险库事务");
    };
    let now = state.now_rfc3339();
    if let Err(e) = conn.execute(
        "INSERT INTO org_vault_secrets
            (secret_id, scope_kind, target_id, label, auth_kind, host_key_sha256, ciphertext_b64, nonce_b64, created_by, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(scope_kind, target_id) DO UPDATE SET
            label = excluded.label,
            auth_kind = excluded.auth_kind,
            host_key_sha256 = excluded.host_key_sha256,
            ciphertext_b64 = excluded.ciphertext_b64,
            nonce_b64 = excluded.nonce_b64,
            updated_at = excluded.updated_at",
        params![
            secret_id,
            scope_kind,
            target_id,
            label,
            auth_kind,
            host_key_sha256,
            ciphertext_b64,
            nonce_b64,
            caller.member.member_id,
            now
        ],
    ) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_STORAGE", e.to_string());
    }

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "vault.secret_upsert",
        &secret_id,
        "allow",
        format!("scope_kind={scope_kind}, target_id={target_id}, auth_kind={auth_kind}"),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_STORAGE", "提交保险库写入失败");
    }

    let summary = OrgVaultSecretSummary {
        secret_id,
        scope_kind,
        target_id,
        created_by: caller.member.member_id,
        updated_at: now,
        configured: true,
    };
    ok_json(json!({
        "ok": true,
        "secret": summary,
        "label": label,
        "auth_kind": auth_kind,
        "host_key_sha256": host_key_sha256,
    }))
}

pub(crate) async fn delete_vault_secret(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(secret_id): AxumPath<String>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &db, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !matches!(caller.member.role, FadeOrgRole::Owner | FadeOrgRole::Admin) {
        state.write_audit(
            &db,
            &caller.member.member_id,
            "vault.secret_delete",
            &secret_id,
            "deny",
            format!("Role `{}` cannot delete org vault secrets", caller.member.role.as_str()),
        );
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_ADMIN_REQUIRED",
            "仅组织所有者或管理员可删除保险库凭据",
        );
    }
    if let Err(r) = enforce_org_action(&state, &db, &caller, FadeAction::PolicyConfigure, false) {
        return r;
    }

    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_STORAGE", "无法开启保险库事务");
    };

    let meta_row: Option<(String, String)> = match conn
        .query_row(
            "SELECT scope_kind, target_id FROM org_vault_secrets WHERE secret_id = ?1",
            params![secret_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
    {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_STORAGE", e.to_string()),
    };
    let Some((scope_kind, target_id)) = meta_row else {
        return err_json(StatusCode::NOT_FOUND, "VAULT_SECRET_NOT_FOUND", "保险库凭据不存在");
    };

    if let Err(e) = conn.execute(
        "DELETE FROM org_vault_secrets WHERE secret_id = ?1",
        params![secret_id],
    ) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_STORAGE", e.to_string());
    }

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "vault.secret_delete",
        &secret_id,
        "allow",
        format!("Deleted vault secret scope_kind={scope_kind}, target_id={target_id}"),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_STORAGE", "提交删除事务失败");
    }

    ok_json(json!({
        "ok": true,
        "secret_id": secret_id,
        "deleted": true,
    }))
}

#[derive(Debug, Deserialize)]
pub(crate) struct ListHostGrantsQuery {
    #[serde(default)]
    pub include_revoked: Option<bool>,
}

pub(crate) async fn list_host_grants(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Query(q): Query<ListHostGrantsQuery>,
) -> impl IntoResponse {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let is_priv = matches!(
        caller.member.role,
        FadeOrgRole::Owner | FadeOrgRole::Admin | FadeOrgRole::Operator
    ) && (caller.member.has_action(FadeAction::PolicyConfigure)
        || caller.member.has_action(FadeAction::HostManage));

    if !is_priv && !caller.member.has_action(FadeAction::BastionUse) {
        return err_json(StatusCode::FORBIDDEN, "ORG_PERMISSION_DENIED", "无权查看主机授权记录");
    }

    let include_revoked = q.include_revoked.unwrap_or(false) && is_priv;
    let sql = if include_revoked {
        "SELECT grant_id, subject_type, subject_id, host_id, allowed_actions_json, allowed_port_ranges_json, allowed_domains_json, revoked_at, created_by, updated_at
         FROM org_host_grants ORDER BY updated_at DESC, grant_id ASC"
    } else {
        "SELECT grant_id, subject_type, subject_id, host_id, allowed_actions_json, allowed_port_ranges_json, allowed_domains_json, revoked_at, created_by, updated_at
         FROM org_host_grants WHERE revoked_at IS NULL ORDER BY updated_at DESC, grant_id ASC"
    };

    let Ok(mut stmt) = conn.prepare(sql) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GRANT_STORAGE", "无法查询主机授权");
    };
    let rows = match stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, Option<String>>(7)?,
            r.get::<_, String>(8)?,
            r.get::<_, String>(9)?,
        ))
    }) {
        Ok(r) => r,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GRANT_STORAGE", e.to_string()),
    };

    let mut grants = Vec::new();
    for row in rows.filter_map(Result::ok) {
        let (
            grant_id,
            subject_type,
            subject_id,
            host_id,
            actions_raw,
            ports_raw,
            domains_raw,
            revoked_at,
            created_by,
            updated_at,
        ) = row;

        if !is_priv {
            let matches_member = subject_type == "member" && subject_id == caller.member.member_id;
            let matches_dept = subject_type == "department"
                && caller.member.department_id.as_deref() == Some(subject_id.as_str());
            if !matches_member && !matches_dept {
                continue;
            }
        }

        let allowed_actions: Vec<String> = serde_json::from_str(&actions_raw).unwrap_or_default();
        let allowed_port_ranges: Vec<String> = serde_json::from_str(&ports_raw).unwrap_or_default();
        let allowed_domains: Vec<String> = serde_json::from_str(&domains_raw).unwrap_or_default();

        grants.push(json!({
            "grant_id": grant_id,
            "subject_type": subject_type,
            "subject_id": subject_id,
            "member_id": if subject_type == "member" { Some(subject_id.clone()) } else { None },
            "department_id": if subject_type == "department" { Some(subject_id.clone()) } else { None },
            "host_id": host_id,
            "allowed_actions": allowed_actions,
            "allowed_port_ranges": allowed_port_ranges,
            "allowed_domains": allowed_domains,
            "revoked_at": revoked_at,
            "created_by": created_by,
            "updated_at": updated_at,
        }));
    }

    ok_json(json!({
        "ok": true,
        "grants": grants,
    }))
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpsertHostGrantReq {
    #[serde(default)]
    pub subject_type: Option<String>,
    #[serde(default)]
    pub subject_id: Option<String>,
    #[serde(default)]
    pub member_id: Option<String>,
    #[serde(default)]
    pub department_id: Option<String>,
    pub host_id: String,
    #[serde(default)]
    pub allowed_actions: Vec<String>,
    #[serde(default)]
    pub allowed_port_ranges: Vec<String>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
}

pub(crate) async fn create_host_grant(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<UpsertHostGrantReq>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &db, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !matches!(caller.member.role, FadeOrgRole::Owner | FadeOrgRole::Admin) {
        state.write_audit(
            &db,
            &caller.member.member_id,
            "bastion.grant_create",
            &req.host_id,
            "deny",
            format!("Role `{}` cannot create host grants", caller.member.role.as_str()),
        );
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_ADMIN_REQUIRED",
            "仅组织所有者或管理员可配置主机堡垒机授权",
        );
    }
    if let Err(r) = enforce_org_action(&state, &db, &caller, FadeAction::PolicyConfigure, false) {
        return r;
    }

    let (subject_type, subject_id) = match (
        req.subject_type.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        req.subject_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        req.member_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        req.department_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(st), Some(sid), _, _) => (st.to_ascii_lowercase(), sid.to_string()),
        (None, None, Some(mid), None) => ("member".to_string(), mid.to_string()),
        (None, None, None, Some(did)) => ("department".to_string(), did.to_string()),
        _ => {
            return err_json(
                StatusCode::BAD_REQUEST,
                "INVALID_GRANT_SUBJECT",
                "必须明确指定 subject_type/subject_id 或 member_id / department_id 之一",
            );
        }
    };

    if subject_type == "member" {
        let active: Option<String> = db
            .query_row(
                "SELECT status FROM org_members WHERE member_id = ?1",
                params![subject_id],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        if active.as_deref() != Some("active") {
            return err_json(
                StatusCode::BAD_REQUEST,
                "INVALID_MEMBER_SUBJECT",
                "授权目标成员不存在或未处于活跃状态",
            );
        }
    } else if subject_type == "department" {
        let exists: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM org_departments WHERE department_id = ?1 AND organization_id = ?2)",
                params![subject_id, caller.organization_id],
                |r| r.get(0),
            )
            .unwrap_or(false);
        if !exists {
            return err_json(
                StatusCode::BAD_REQUEST,
                "INVALID_DEPARTMENT_SUBJECT",
                "授权目标部门不存在",
            );
        }
    } else {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_SUBJECT_TYPE",
            "subject_type 仅支持 `member` 或 `department`",
        );
    }

    let host_id = if req.host_id.trim() == "*" {
        "*".to_string()
    } else {
        match validate_target_id(&req.host_id) {
            Ok(h) => h,
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_HOST_ID", msg),
        }
    };

    if req.allowed_actions.is_empty() {
        return err_json(
            StatusCode::BAD_REQUEST,
            "EMPTY_ALLOWED_ACTIONS",
            "allowed_actions 不能为空（支持 probe, exec, deploy, logs, tunnel, *）",
        );
    }
    let mut actions = Vec::new();
    for raw_act in &req.allowed_actions {
        let act = raw_act.trim().to_ascii_lowercase();
        if !VALID_GRANT_ACTIONS.contains(&act.as_str()) {
            return err_json(
                StatusCode::BAD_REQUEST,
                "INVALID_GRANT_ACTION",
                format!("不支持的堡垒机授权动作 `{raw_act}`"),
            );
        }
        if !actions.contains(&act) {
            actions.push(act);
        }
    }

    let mut ports = Vec::new();
    for p in &req.allowed_port_ranges {
        match validate_port_range(p) {
            Ok(norm) => {
                if !ports.contains(&norm) {
                    ports.push(norm);
                }
            }
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_PORT_RANGE", msg),
        }
    }

    let mut domains = Vec::new();
    for d in &req.allowed_domains {
        match validate_domain_pattern(d) {
            Ok(norm) => {
                if !domains.contains(&norm) {
                    domains.push(norm);
                }
            }
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_DOMAIN_RULE", msg),
        }
    }

    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GRANT_STORAGE", "无法开启主机授权事务");
    };

    let grant_id = format!("ohg_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = state.now_rfc3339();
    let actions_json = serde_json::to_string(&actions).unwrap();
    let ports_json = serde_json::to_string(&ports).unwrap();
    let domains_json = serde_json::to_string(&domains).unwrap();

    if let Err(e) = conn.execute(
        "INSERT INTO org_host_grants
            (grant_id, subject_type, subject_id, host_id, allowed_actions_json, allowed_port_ranges_json, allowed_domains_json, revoked_at, created_by, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?9)",
        params![
            grant_id,
            subject_type,
            subject_id,
            host_id,
            actions_json,
            ports_json,
            domains_json,
            caller.member.member_id,
            now
        ],
    ) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GRANT_STORAGE", e.to_string());
    }

    if conn
        .execute(
            "UPDATE org_singleton SET policy_version = policy_version + 1, updated_at = ?1 WHERE singleton_id = 1",
            params![now],
        )
        .is_err()
    {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GRANT_STORAGE", "更新策略版本失败");
    }

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "bastion.grant_create",
        &grant_id,
        "allow",
        format!("subject={subject_type}:{subject_id}, host_id={host_id}, actions={actions_json}"),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GRANT_STORAGE", "提交授权事务失败");
    }

    let record = OrgHostGrantRecord {
        member_id: (subject_type == "member").then(|| subject_id.clone()),
        department_id: (subject_type == "department").then(|| subject_id.clone()),
        host_id,
        allowed_actions: actions,
        allowed_port_ranges: ports,
        allowed_domains: domains,
    };

    ok_json(json!({
        "ok": true,
        "grant_id": grant_id,
        "subject_type": subject_type,
        "subject_id": subject_id,
        "grant": record,
        "created_by": caller.member.member_id,
        "updated_at": now,
    }))
}

pub(crate) async fn revoke_host_grant(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(grant_id): AxumPath<String>,
) -> impl IntoResponse {
    let mut db = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &db, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !matches!(caller.member.role, FadeOrgRole::Owner | FadeOrgRole::Admin) {
        state.write_audit(
            &db,
            &caller.member.member_id,
            "bastion.grant_revoke",
            &grant_id,
            "deny",
            format!("Role `{}` cannot revoke host grants", caller.member.role.as_str()),
        );
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_ADMIN_REQUIRED",
            "仅组织所有者或管理员可撤销主机授权",
        );
    }
    if let Err(r) = enforce_org_action(
        &state,
        &db,
        &caller,
        FadeAction::RevokeMemberOrDevice,
        false,
    ) {
        return r;
    }

    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GRANT_STORAGE", "无法开启撤权事务");
    };

    let existing: Option<(String, String, String, Option<String>)> = match conn
        .query_row(
            "SELECT subject_type, subject_id, host_id, revoked_at FROM org_host_grants WHERE grant_id = ?1",
            params![grant_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
    {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GRANT_STORAGE", e.to_string()),
    };

    let Some((subject_type, subject_id, host_id, already_revoked)) = existing else {
        return err_json(StatusCode::NOT_FOUND, "HOST_GRANT_NOT_FOUND", "主机授权记录不存在");
    };

    if let Some(rev_at) = already_revoked {
        return ok_json(json!({
            "ok": true,
            "grant_id": grant_id,
            "revoked_at": rev_at,
            "idempotent": true,
        }));
    }

    let now = state.now_rfc3339();
    if let Err(e) = conn.execute(
        "UPDATE org_host_grants SET revoked_at = ?1, updated_at = ?1 WHERE grant_id = ?2",
        params![now, grant_id],
    ) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GRANT_STORAGE", e.to_string());
    }
    if conn
        .execute(
            "UPDATE org_singleton SET policy_version = policy_version + 1, updated_at = ?1 WHERE singleton_id = 1",
            params![now],
        )
        .is_err()
    {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GRANT_STORAGE", "更新策略版本失败");
    }

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "bastion.grant_revoke",
        &grant_id,
        "allow",
        format!("Revoked grant for {subject_type}:{subject_id} on host_id={host_id}"),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "GRANT_STORAGE", "提交撤权事务失败");
    }

    ok_json(json!({
        "ok": true,
        "grant_id": grant_id,
        "revoked_at": now,
    }))
}

/// Check whether `member` (or their `department_id`) holds an active non-revoked grant in
/// `org_host_grants` permitting `required_action` on `host_id`.
pub fn check_member_host_grant(
    conn: &Connection,
    member_id: &str,
    department_id: Option<&str>,
    host_id: &str,
    required_action: &str,
) -> Result<bool, String> {
    let mut stmt = conn
        .prepare(
            "SELECT subject_type, subject_id, host_id, allowed_actions_json
             FROM org_host_grants
             WHERE revoked_at IS NULL AND (host_id = ?1 OR host_id = '*')",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![host_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
        .map_err(|e| e.to_string())?;

    for row in rows.filter_map(Result::ok) {
        let (subj_type, subj_id, _hid, actions_raw) = row;
        let subj_matches = (subj_type == "member" && subj_id == member_id)
            || (subj_type == "department" && department_id == Some(subj_id.as_str()));
        if !subj_matches {
            continue;
        }
        let actions: Vec<String> = serde_json::from_str(&actions_raw).unwrap_or_default();
        if actions.iter().any(|a| a == "*" || a == required_action) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn port_in_allowed_ranges(port: u16, ranges: &[String]) -> bool {
    if port == 0 {
        return false;
    }
    ranges.iter().any(|raw| {
        let clean = raw.trim();
        if let Some((s_str, e_str)) = clean.split_once('-') {
            if let (Ok(s), Ok(e)) = (s_str.trim().parse::<u16>(), e_str.trim().parse::<u16>()) {
                port >= s && port <= e
            } else {
                false
            }
        } else if let Ok(single) = clean.parse::<u16>() {
            port == single
        } else {
            false
        }
    })
}

pub(crate) fn domain_matches_rule(domain: &str, rule: &str) -> bool {
    let d = domain.trim().to_ascii_lowercase();
    let r = rule.trim().to_ascii_lowercase();
    if d.is_empty() || r.is_empty() {
        return false;
    }
    if let Some(suffix) = r.strip_prefix("*.") {
        // Matches `sub.example.com` or `a.b.example.com`, not bare `example.com`
        d.ends_with(&format!(".{suffix}")) && d.len() > suffix.len() + 1
    } else {
        d == r
    }
}

/// Enforce `org_host_grants` action (`tunnel`|`*`), `allowed_port_ranges_json`, and `allowed_domains_json`.
pub(crate) fn check_member_tunnel_grant(
    conn: &Connection,
    member_id: &str,
    department_id: Option<&str>,
    host_id: &str,
    port: u16,
    domain: &str,
) -> Result<(), (StatusCode, &'static str, String)> {
    let mut stmt = conn
        .prepare(
            "SELECT subject_type, subject_id, allowed_actions_json, allowed_port_ranges_json, allowed_domains_json
             FROM org_host_grants
             WHERE revoked_at IS NULL AND (host_id = ?1 OR host_id = '*')",
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "GRANT_STORAGE", e.to_string()))?;
    let rows = stmt
        .query_map(params![host_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "GRANT_STORAGE", e.to_string()))?;

    let mut matched_action_grant = false;
    let mut port_allowed = false;

    for row in rows.filter_map(Result::ok) {
        let (subj_type, subj_id, actions_raw, ports_raw, domains_raw) = row;
        let subj_matches = (subj_type == "member" && subj_id == member_id)
            || (subj_type == "department" && department_id == Some(subj_id.as_str()));
        if !subj_matches {
            continue;
        }
        let actions: Vec<String> = serde_json::from_str(&actions_raw).unwrap_or_default();
        if !actions.iter().any(|a| a == "*" || a == "tunnel") {
            continue;
        }
        matched_action_grant = true;
        let ports: Vec<String> = serde_json::from_str(&ports_raw).unwrap_or_default();
        let domains: Vec<String> = serde_json::from_str(&domains_raw).unwrap_or_default();
        let p_ok = port_in_allowed_ranges(port, &ports);
        let d_ok = domains.iter().any(|pat| domain_matches_rule(domain, pat));
        if p_ok {
            port_allowed = true;
        }
        if p_ok && d_ok {
            return Ok(());
        }
    }

    if !matched_action_grant {
        return Err((
            StatusCode::FORBIDDEN,
            "ORG_HOST_GRANT_DENIED",
            format!("成员无权在主机 `{host_id}` 创建反向隧道"),
        ));
    }
    if !port_allowed {
        return Err((
            StatusCode::FORBIDDEN,
            "ORG_PORT_NOT_ALLOWED",
            format!("端口 `{port}` 不在主机 `{host_id}` 的 allowed_port_ranges 授权范围内"),
        ));
    }
    Err((
        StatusCode::FORBIDDEN,
        "ORG_DOMAIN_NOT_ALLOWED",
        format!("域名 `{domain}` 不在主机 `{host_id}` 的 allowed_domains 授权范围内"),
    ))
}

#[derive(Debug, Deserialize)]
pub(crate) struct ListCfGrantsQuery {
    #[serde(default)]
    pub include_revoked: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreateCfGrantReq {
    #[serde(default)]
    pub subject_type: Option<String>,
    #[serde(default)]
    pub subject_id: Option<String>,
    #[serde(default)]
    pub member_id: Option<String>,
    #[serde(default)]
    pub department_id: Option<String>,
    pub zone_domain: String,
    #[serde(default)]
    pub allowed_subdomains: Vec<String>,
    #[serde(default)]
    pub vault_secret_id: Option<String>,
    #[serde(default)]
    pub tunnel_name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ProvisionCfRouteReq {
    pub hostname: String,
    pub local_target_url: String,
    #[serde(default)]
    pub grant_id: Option<String>,
}

pub(crate) async fn list_cf_grants(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Query(q): Query<ListCfGrantsQuery>,
) -> ApiResp {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let is_priv = matches!(
        caller.member.role,
        FadeOrgRole::Owner | FadeOrgRole::Admin | FadeOrgRole::Operator
    ) && (caller.member.has_action(FadeAction::PolicyConfigure)
        || caller.member.has_action(FadeAction::TunnelManage));
    if !is_priv && !caller.member.has_action(FadeAction::TunnelManage) {
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_PERMISSION_DENIED",
            "无权查看组织 Cloudflare 授权",
        );
    }

    let include_revoked = q.include_revoked.unwrap_or(false) && is_priv;
    let sql = if include_revoked {
        "SELECT grant_id, subject_type, subject_id, zone_domain, allowed_subdomains_json, vault_secret_id, tunnel_name, revoked_at, created_by, updated_at
         FROM org_cf_grants ORDER BY updated_at DESC, grant_id ASC"
    } else {
        "SELECT grant_id, subject_type, subject_id, zone_domain, allowed_subdomains_json, vault_secret_id, tunnel_name, revoked_at, created_by, updated_at
         FROM org_cf_grants WHERE revoked_at IS NULL ORDER BY updated_at DESC, grant_id ASC"
    };
    let Ok(mut stmt) = conn.prepare(sql) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "CF_STORAGE", "无法查询 CF 授权");
    };
    let rows = match stmt.query_map([], |r| {
        let sub_raw: String = r.get(4)?;
        let allowed_subdomains: Vec<String> = serde_json::from_str(&sub_raw).unwrap_or_default();
        Ok((
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            json!({
                "grant_id": r.get::<_, String>(0)?,
                "subject_type": r.get::<_, String>(1)?,
                "subject_id": r.get::<_, String>(2)?,
                "zone_domain": r.get::<_, String>(3)?,
                "allowed_subdomains": allowed_subdomains,
                "vault_secret_id": r.get::<_, Option<String>>(5)?,
                "tunnel_name": r.get::<_, Option<String>>(6)?,
                "revoked_at": r.get::<_, Option<String>>(7)?,
                "created_by": r.get::<_, String>(8)?,
                "updated_at": r.get::<_, String>(9)?,
            }),
        ))
    }) {
        Ok(r) => r,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "CF_STORAGE", e.to_string()),
    };

    let grants: Vec<Value> = rows
        .filter_map(Result::ok)
        .filter(|(st, sid, _)| {
            is_priv
                || (st == "member" && sid == &caller.member.member_id)
                || (st == "department" && caller.member.department_id.as_deref() == Some(sid.as_str()))
        })
        .map(|(_, _, v)| v)
        .collect();

    ok_json(json!({ "ok": true, "grants": grants }))
}

pub(crate) async fn create_cf_grant(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<CreateCfGrantReq>,
) -> ApiResp {
    let mut db = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &db, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !matches!(caller.member.role, FadeOrgRole::Owner | FadeOrgRole::Admin) {
        return err_json(
            StatusCode::FORBIDDEN,
            "ORG_ADMIN_REQUIRED",
            "仅组织所有者或管理员可分配 Cloudflare Tunnel 授权",
        );
    }
    if let Err(r) = enforce_org_action(&state, &db, &caller, FadeAction::PolicyConfigure, false) {
        return r;
    }

    let (subject_type, subject_id) = match (
        req.subject_type.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        req.subject_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        req.member_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        req.department_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(st), Some(sid), _, _) => (st.to_ascii_lowercase(), sid.to_string()),
        (None, None, Some(mid), None) => ("member".to_string(), mid.to_string()),
        (None, None, None, Some(did)) => ("department".to_string(), did.to_string()),
        _ => {
            return err_json(
                StatusCode::BAD_REQUEST,
                "INVALID_GRANT_SUBJECT",
                "请指定 member_id 或 department_id",
            );
        }
    };
    if subject_type == "member" {
        let active: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM org_members WHERE member_id = ?1 AND status = 'active')",
                params![subject_id],
                |r| r.get(0),
            )
            .unwrap_or(false);
        if !active {
            return err_json(StatusCode::BAD_REQUEST, "INVALID_MEMBER_SUBJECT", "成员不存在或未活跃");
        }
    } else if subject_type == "department" {
        let exists: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM org_departments WHERE department_id = ?1 AND organization_id = ?2)",
                params![subject_id, caller.organization_id],
                |r| r.get(0),
            )
            .unwrap_or(false);
        if !exists {
            return err_json(StatusCode::BAD_REQUEST, "INVALID_DEPARTMENT_SUBJECT", "部门不存在");
        }
    } else {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_SUBJECT_TYPE",
            "subject_type 仅支持 member 或 department",
        );
    }

    let zone_domain = req.zone_domain.trim().to_ascii_lowercase();
    if let Err(msg) = validate_tunnel_domain(&zone_domain) {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_ZONE_DOMAIN", msg);
    }
    let mut allowed_subdomains = Vec::new();
    for raw_pat in &req.allowed_subdomains {
        match validate_domain_pattern(raw_pat) {
            Ok(norm) => {
                if !allowed_subdomains.contains(&norm) {
                    allowed_subdomains.push(norm);
                }
            }
            Err(msg) => return err_json(StatusCode::BAD_REQUEST, "INVALID_DOMAIN_RULE", msg),
        }
    }
    if allowed_subdomains.is_empty() {
        allowed_subdomains.push(format!("*.{zone_domain}"));
    }

    let vault_secret_id = req
        .vault_secret_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref sid) = vault_secret_id {
        let exists: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM org_vault_secrets WHERE secret_id = ?1 AND scope_kind = 'cf_tunnel')",
                params![sid],
                |r| r.get(0),
            )
            .unwrap_or(false);
        if !exists {
            return err_json(
                StatusCode::BAD_REQUEST,
                "VAULT_SECRET_NOT_FOUND",
                format!("保险库未找到 cf_tunnel 凭据 `{sid}`"),
            );
        }
    }

    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "CF_STORAGE", "无法开启 CF 授权事务");
    };
    let grant_id = format!("ocfg_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = state.now_rfc3339();
    let subs_json = serde_json::to_string(&allowed_subdomains).unwrap();
    if let Err(e) = conn.execute(
        "INSERT INTO org_cf_grants
            (grant_id, subject_type, subject_id, zone_domain, allowed_subdomains_json, vault_secret_id, tunnel_name, revoked_at, created_by, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?9)",
        params![
            grant_id,
            subject_type,
            subject_id,
            zone_domain,
            subs_json,
            vault_secret_id,
            req.tunnel_name.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            caller.member.member_id,
            now,
        ],
    ) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "CF_STORAGE", e.to_string());
    }

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "cf.grant_create",
        &grant_id,
        "allow",
        format!("subject={subject_type}:{subject_id}, zone={zone_domain}, rules={subs_json}"),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "CF_STORAGE", "提交 CF 授权失败");
    }

    ok_json(json!({
        "ok": true,
        "grant": {
            "grant_id": grant_id,
            "subject_type": subject_type,
            "subject_id": subject_id,
            "zone_domain": zone_domain,
            "allowed_subdomains": allowed_subdomains,
            "vault_secret_id": vault_secret_id,
            "tunnel_name": req.tunnel_name,
            "revoked_at": null,
            "created_by": caller.member.member_id,
            "updated_at": now,
        }
    }))
}

pub(crate) async fn revoke_cf_grant(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(grant_id): AxumPath<String>,
) -> ApiResp {
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "CF_STORAGE", "无法开启撤权事务");
    };
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !matches!(caller.member.role, FadeOrgRole::Owner | FadeOrgRole::Admin) {
        return err_json(StatusCode::FORBIDDEN, "ORG_ADMIN_REQUIRED", "仅组织管理员可撤销 CF 授权");
    }
    if let Err(r) = enforce_org_action(
        &state,
        &conn,
        &caller,
        FadeAction::RevokeMemberOrDevice,
        false,
    ) {
        return r;
    }
    let now = state.now_rfc3339();
    let updated = conn
        .execute(
            "UPDATE org_cf_grants SET revoked_at = ?1, updated_at = ?1 WHERE grant_id = ?2 AND revoked_at IS NULL",
            params![now, grant_id],
        )
        .unwrap_or(0);
    if updated == 0 {
        return err_json(StatusCode::NOT_FOUND, "CF_GRANT_NOT_FOUND", "CF 授权不存在或已撤销");
    }
    let _ = conn.execute(
        "UPDATE org_cf_routes SET status = 'revoked', revoked_at = ?1, updated_at = ?1 WHERE grant_id = ?2 AND revoked_at IS NULL",
        params![now, grant_id],
    );
    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "cf.grant_revoke",
        &grant_id,
        "allow",
        "Revoked CF tunnel grant and associated routes",
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "CF_STORAGE", "提交 CF 撤权失败");
    }
    ok_json(json!({ "ok": true, "grant_id": grant_id, "revoked_at": now }))
}

pub(crate) async fn list_cf_routes(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
) -> ApiResp {
    let conn = state.conn.lock().expect("db");
    let caller = match authenticate_caller(&state, &conn, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let is_priv = matches!(
        caller.member.role,
        FadeOrgRole::Owner | FadeOrgRole::Admin | FadeOrgRole::Operator
    ) && (caller.member.has_action(FadeAction::PolicyConfigure)
        || caller.member.has_action(FadeAction::TunnelManage));
    if !is_priv && !caller.member.has_action(FadeAction::TunnelManage) {
        return err_json(StatusCode::FORBIDDEN, "ORG_PERMISSION_DENIED", "无权查看 CF 路由");
    }
    let Ok(mut stmt) = conn.prepare(
        "SELECT route_id, grant_id, member_id, hostname, target_url, tunnel_id, status, revoked_at, created_at, updated_at
         FROM org_cf_routes ORDER BY created_at DESC",
    ) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "CF_STORAGE", "无法查询 CF 路由");
    };
    let rows = match stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(2)?,
            json!({
                "route_id": r.get::<_, String>(0)?,
                "grant_id": r.get::<_, String>(1)?,
                "member_id": r.get::<_, String>(2)?,
                "hostname": r.get::<_, String>(3)?,
                "target_url": r.get::<_, String>(4)?,
                "tunnel_id": r.get::<_, Option<String>>(5)?,
                "status": r.get::<_, String>(6)?,
                "revoked_at": r.get::<_, Option<String>>(7)?,
                "created_at": r.get::<_, String>(8)?,
                "updated_at": r.get::<_, String>(9)?,
            }),
        ))
    }) {
        Ok(r) => r,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "CF_STORAGE", e.to_string()),
    };
    let routes: Vec<Value> = rows
        .filter_map(Result::ok)
        .filter(|(mid, _)| is_priv || mid == &caller.member.member_id)
        .map(|(_, v)| v)
        .collect();
    ok_json(json!({ "ok": true, "routes": routes }))
}

pub(crate) async fn provision_cf_route(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    Json(req): Json<ProvisionCfRouteReq>,
) -> ApiResp {
    let hostname = req.hostname.trim().to_ascii_lowercase();
    if let Err(msg) = validate_tunnel_domain(&hostname) {
        return err_json(StatusCode::BAD_REQUEST, "INVALID_TUNNEL_DOMAIN", msg);
    }
    let target_url = req.local_target_url.trim().to_string();
    let Ok(parsed_target) = reqwest::Url::parse(&target_url) else {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_TARGET_URL",
            "local_target_url 不是合法的 URL",
        );
    };
    if !matches!(parsed_target.scheme(), "http" | "https") {
        return err_json(
            StatusCode::BAD_REQUEST,
            "INVALID_TARGET_URL",
            "local_target_url 仅支持 http 或 https",
        );
    }

    let (caller, grant_id, cf_call_plan) = {
        let conn = state.conn.lock().expect("db");
        let caller = match authenticate_caller(&state, &conn, &headers) {
            Ok(c) => c,
            Err(r) => return r,
        };
        if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::TunnelManage, false) {
            return r;
        }

        let mut stmt = match conn.prepare(
            "SELECT grant_id, subject_type, subject_id, zone_domain, allowed_subdomains_json, vault_secret_id
             FROM org_cf_grants WHERE revoked_at IS NULL",
        ) {
            Ok(s) => s,
            Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "CF_STORAGE", e.to_string()),
        };
        let rows = match stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
            ))
        }) {
            Ok(r) => r,
            Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "CF_STORAGE", e.to_string()),
        };

        let mut matched: Option<(String, Option<String>)> = None;
        for (gid, st, sid, _zone, subs_raw, vsid) in rows.filter_map(Result::ok) {
            if let Some(ref req_gid) = req.grant_id
                && req_gid.trim() != gid
            {
                continue;
            }
            let subj_ok = (st == "member" && sid == caller.member.member_id)
                || (st == "department" && caller.member.department_id.as_deref() == Some(sid.as_str()));
            if !subj_ok {
                continue;
            }
            let patterns: Vec<String> = serde_json::from_str(&subs_raw).unwrap_or_default();
            if patterns.iter().any(|p| domain_matches_rule(&hostname, p)) {
                matched = Some((gid, vsid));
                break;
            }
        }
        let Some((grant_id, vault_secret_id)) = matched else {
            state.write_audit(
                &conn,
                &caller.member.member_id,
                "cf.route_provision",
                &hostname,
                "deny",
                "missing active org_cf_grants matching hostname",
            );
            return err_json(
                StatusCode::FORBIDDEN,
                "ORG_CF_GRANT_DENIED",
                format!("成员未获 Cloudflare 域名 `{hostname}` 的隧道授权"),
            );
        };

        // Decrypt `cf_tunnel` secret from org_vault_secrets in-memory (NEVER return plaintext to caller)
        let sec_row: Option<(String, String, String, String)> = if let Some(ref sid) = vault_secret_id {
            conn.query_row(
                "SELECT secret_id, target_id, ciphertext_b64, nonce_b64 FROM org_vault_secrets WHERE secret_id = ?1 AND scope_kind = 'cf_tunnel'",
                params![sid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .unwrap_or(None)
        } else {
            conn.query_row(
                "SELECT secret_id, target_id, ciphertext_b64, nonce_b64 FROM org_vault_secrets WHERE scope_kind = 'cf_tunnel' ORDER BY updated_at DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .unwrap_or(None)
        };

        let plan = if let Some((sid, tid, ct, nonce)) = sec_row {
            match decrypt_secret_envelope(&state, &sid, "cf_tunnel", &tid, &ct, &nonce) {
                Ok(mut env) => {
                    let api_base = env.metadata.get("api_base_url").cloned().unwrap_or_default();
                    let account_id = env.metadata.get("account_id").cloned().unwrap_or_default();
                    let tunnel_id = env.metadata.get("tunnel_id").cloned().unwrap_or_default();
                    let mut token = env
                        .secret_fields
                        .remove("api_token")
                        .or_else(|| env.secret_fields.remove("cf_tunnel_token"))
                        .unwrap_or_default();
                    if !api_base.trim().is_empty() && !account_id.trim().is_empty() && !token.trim().is_empty() {
                        Some((api_base, account_id, tunnel_id, token))
                    } else {
                        wipe_string_in_place(&mut token);
                        None
                    }
                }
                Err(e) => {
                    return err_json(StatusCode::INTERNAL_SERVER_ERROR, "VAULT_DECRYPT_FAILED", e);
                }
            }
        } else {
            None
        };

        (caller, grant_id, plan)
    };

    let mut status = "provisioned_pending_connector".to_string();
    let mut tunnel_id_out: Option<String> = None;
    if let Some((api_base, account_id, tunnel_id, mut cf_token)) = cf_call_plan {
        let eff_tid = if tunnel_id.trim().is_empty() {
            "default".to_string()
        } else {
            tunnel_id.trim().to_string()
        };
        tunnel_id_out = Some(eff_tid.clone());
        let url = format!(
            "{}/accounts/{}/cfd_tunnel/{}/configurations",
            api_base.trim().trim_end_matches('/'),
            account_id.trim(),
            eff_tid
        );
        let client = reqwest::Client::builder().no_proxy().build();
        if let Ok(cli) = client {
            let res = cli
                .put(&url)
                .bearer_auth(&cf_token)
                .json(&json!({
                    "config": {
                        "ingress": [
                            { "hostname": hostname, "service": target_url },
                            { "service": "http_status:404" }
                        ]
                    }
                }))
                .send()
                .await;
            match res {
                Ok(resp) if resp.status().is_success() => {
                    status = "active".to_string();
                }
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    let raw_body = resp.text().await.unwrap_or_default().replace(&cf_token, "[REDACTED]");
                    wipe_string_in_place(&mut cf_token);
                    return err_json(
                        StatusCode::BAD_GATEWAY,
                        "CF_API_FAILED",
                        format!("Cloudflare API 返回 HTTP {code}: {raw_body}"),
                    );
                }
                Err(e) => {
                    let msg = e.to_string().replace(&cf_token, "[REDACTED]");
                    wipe_string_in_place(&mut cf_token);
                    return err_json(
                        StatusCode::BAD_GATEWAY,
                        "CF_API_UNREACHABLE",
                        format!("连接 Cloudflare API 失败: {msg}"),
                    );
                }
            }
        }
        wipe_string_in_place(&mut cf_token);
    }

    let route_id = format!("ocfr_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = state.now_rfc3339();
    let mut db = state.conn.lock().expect("db");
    let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "CF_STORAGE", "无法开启 CF 路由写入事务");
    };
    if let Err(e) = conn.execute(
        "INSERT INTO org_cf_routes (route_id, grant_id, member_id, hostname, target_url, tunnel_id, status, revoked_at, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?8)",
        params![
            route_id,
            grant_id,
            caller.member.member_id,
            hostname,
            target_url,
            tunnel_id_out,
            status,
            now,
        ],
    ) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "CF_STORAGE", e.to_string());
    }

    if let Err(r) = state.write_audit_checked(
        &conn,
        &caller.member.member_id,
        "cf.route_provision",
        &route_id,
        "allow",
        format!("hostname={hostname}, target={target_url}, status={status}"),
    ) {
        return r;
    }
    if conn.commit().is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "CF_STORAGE", "提交 CF 路由事务失败");
    }

    ok_json(json!({
        "ok": true,
        "route": {
            "route_id": route_id,
            "grant_id": grant_id,
            "member_id": caller.member.member_id,
            "hostname": hostname,
            "target_url": target_url,
            "tunnel_id": tunnel_id_out,
            "status": status,
            "created_at": now,
        }
    }))
}

pub(crate) async fn revoke_cf_route(
    State(state): State<OrgServerState>,
    headers: HeaderMap,
    AxumPath(route_id): AxumPath<String>,
) -> ApiResp {
    let (now, cf_cleanup_plan) = {
        let mut db = state.conn.lock().expect("db");
        let Ok(conn) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "CF_STORAGE", "无法开启撤销 CF 路由事务");
        };
        let caller = match authenticate_caller(&state, &conn, &headers) {
            Ok(c) => c,
            Err(r) => return r,
        };
        let is_admin = matches!(caller.member.role, FadeOrgRole::Owner | FadeOrgRole::Admin);
        if is_admin && caller.member.has_action(FadeAction::RevokeMemberOrDevice) {
            if let Err(r) = enforce_org_action(
                &state,
                &conn,
                &caller,
                FadeAction::RevokeMemberOrDevice,
                false,
            ) {
                return r;
            }
        } else if let Err(r) = enforce_org_action(&state, &conn, &caller, FadeAction::TunnelManage, false) {
            return r;
        }

        let row: Option<(String, String, Option<String>)> = conn
            .query_row(
                "SELECT member_id, grant_id, tunnel_id FROM org_cf_routes WHERE route_id = ?1",
                params![route_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .unwrap_or(None);
        let Some((owner_id, grant_id, tunnel_id)) = row else {
            return err_json(StatusCode::NOT_FOUND, "CF_ROUTE_NOT_FOUND", "CF 路由不存在");
        };
        if owner_id != caller.member.member_id && !is_admin {
            return err_json(StatusCode::FORBIDDEN, "ORG_PERMISSION_DENIED", "无权撤销他人 CF 路由");
        }

        let now = state.now_rfc3339();
        let _ = conn.execute(
            "UPDATE org_cf_routes SET status = 'revoked', revoked_at = ?1, updated_at = ?1 WHERE route_id = ?2",
            params![now, route_id],
        );

        let vault_secret_id: Option<String> = conn
            .query_row(
                "SELECT vault_secret_id FROM org_cf_grants WHERE grant_id = ?1",
                params![grant_id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
            .flatten();

        let sec_row: Option<(String, String, String, String)> = if let Some(ref sid) = vault_secret_id {
            conn.query_row(
                "SELECT secret_id, target_id, ciphertext_b64, nonce_b64 FROM org_vault_secrets WHERE secret_id = ?1 AND scope_kind = 'cf_tunnel'",
                params![sid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .unwrap_or(None)
        } else {
            conn.query_row(
                "SELECT secret_id, target_id, ciphertext_b64, nonce_b64 FROM org_vault_secrets WHERE scope_kind = 'cf_tunnel' ORDER BY updated_at DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .unwrap_or(None)
        };

        let mut remaining_ingress = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT hostname, target_url FROM org_cf_routes
             WHERE status != 'revoked' AND revoked_at IS NULL AND (?1 IS NULL OR tunnel_id = ?1)
             ORDER BY created_at ASC",
        ) && let Ok(rows) = stmt.query_map(params![tunnel_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        }) {
            for (h, t) in rows.filter_map(Result::ok) {
                remaining_ingress.push(json!({ "hostname": h, "service": t }));
            }
        }
        remaining_ingress.push(json!({ "service": "http_status:404" }));

        let cleanup_plan = sec_row.and_then(|(sid, tid, ct, nonce)| {
            let mut env = decrypt_secret_envelope(&state, &sid, "cf_tunnel", &tid, &ct, &nonce).ok()?;
            let api_base = env.metadata.get("api_base_url").cloned().unwrap_or_default();
            let account_id = env.metadata.get("account_id").cloned().unwrap_or_default();
            let eff_tid = tunnel_id
                .clone()
                .or_else(|| env.metadata.get("tunnel_id").cloned())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "default".to_string());
            let mut tok = env
                .secret_fields
                .remove("api_token")
                .or_else(|| env.secret_fields.remove("cf_tunnel_token"))
                .unwrap_or_default();
            if !api_base.trim().is_empty() && !account_id.trim().is_empty() && !tok.trim().is_empty() {
                Some((api_base, account_id, eff_tid, tok, remaining_ingress))
            } else {
                wipe_string_in_place(&mut tok);
                None
            }
        });

        if let Err(r) = state.write_audit_checked(
            &conn,
            &caller.member.member_id,
            "cf.route_revoke",
            &route_id,
            "allow",
            "Revoked CF tunnel route",
        ) {
            if let Some((_, _, _, mut tok, _)) = cleanup_plan {
                wipe_string_in_place(&mut tok);
            }
            return r;
        }
        if conn.commit().is_err() {
            if let Some((_, _, _, mut tok, _)) = cleanup_plan {
                wipe_string_in_place(&mut tok);
            }
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "CF_STORAGE", "提交撤销 CF 路由失败");
        }
        (now, cleanup_plan)
    };

    if let Some((api_base, account_id, eff_tid, mut cf_token, ingress)) = cf_cleanup_plan {
        let url = format!(
            "{}/accounts/{}/cfd_tunnel/{}/configurations",
            api_base.trim().trim_end_matches('/'),
            account_id.trim(),
            eff_tid.trim()
        );
        if let Ok(cli) = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .no_proxy()
            .build()
        {
            let _ = cli
                .put(&url)
                .bearer_auth(&cf_token)
                .json(&json!({ "config": { "ingress": ingress } }))
                .send()
                .await;
        }
        wipe_string_in_place(&mut cf_token);
    }

    ok_json(json!({ "ok": true, "route_id": route_id, "revoked_at": now }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_aead_round_trip_enforces_aad_binding_and_rejects_tampering() {
        let dir = std::env::temp_dir().join(format!("org_vault_unit_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let key = derive_vault_key(&dir, "oinst_unit", b"pkcs8-test-material-0001").unwrap();

        let (ct, nonce) = encrypt_vault_payload(
            &key,
            "ovsec_1",
            "host_ssh",
            "host_a",
            br#"{"secret":"s3cr3t"}"#,
        )
        .unwrap();

        let plain = decrypt_vault_payload(&key, "ovsec_1", "host_ssh", "host_a", &ct, &nonce).unwrap();
        assert_eq!(plain.as_slice(), br#"{"secret":"s3cr3t"}"#);

        // AAD mismatch on secret_id / scope_kind / target_id MUST fail closed
        assert!(decrypt_vault_payload(&key, "ovsec_2", "host_ssh", "host_a", &ct, &nonce).is_err());
        assert!(decrypt_vault_payload(&key, "ovsec_1", "mcp_platform", "host_a", &ct, &nonce).is_err());
        assert!(decrypt_vault_payload(&key, "ovsec_1", "host_ssh", "host_b", &ct, &nonce).is_err());

        // Sealed key file has 0o600 permissions
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::symlink_metadata(dir.join(VAULT_SEALED_KEY_FILENAME)).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        fs::remove_dir_all(&dir).unwrap();
    }
}
