//! Client-side AEAD (`WPMBAK1`) encryption/decryption & unified S3-compatible (OSS, COS, OBS, R2, S3, MinIO)
//! + WebDAV backup transport & plan management (`backup.plan.*`, Phase 2D Decision #16).
//!
//! Format `WPMBAK1`:
//! ```text
//! [7B magic "WPMBAK1"]
//! [4B u32 BE json_header_len]
//! [json_header_len B canonical UTF-8 JSON BackupEncryptionMeta]
//! chunk_count * (
//!     [4B u32 BE frame_len (12 + ciphertext_plus_tag.len())]
//!     [12B chunk_nonce]
//!     [ciphertext + 16B Poly1305 tag]   // AAD = b"WPMBAK1-CHUNK-{index}"
//! )
//! ```
//!
//! Security invariants:
//! - Uses `ring::aead::CHACHA20_POLY1305` and `ring::pbkdf2::PBKDF2_HMAC_SHA256` (100,000 iterations), zero `unsafe`, zero OpenSSL.
//! - Passphrases, S3 secret keys, and WebDAV passwords are stored ONLY in `SecretBackend` (Vault) or brokered by `org-server` escrow; never written to `backup-plans.json` or `backups-ledger.json`.
//! - Restoration verifies AEAD tags on every chunk, exact chunk count, zero trailing bytes, and `plaintext_sha256` before writing any files.

use std::fs;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::Utc;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hmac;
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use walkdir::WalkDir;
use wpmmcc_pm_engine::{atomic_write_bytes, atomic_write_json};
use wpmmcc_protocol::{
    BackupEncryptionMeta, BackupPlanRecord, BackupPlanRunReq, BackupPlanUpsertReq,
    BackupProviderKind, BackupRestoreReport, BackupSnapshotRecord, CommandError, ErrorCode,
    FadeAction, FadeWorkspaceType, WPMBAK1_MAGIC,
};

use crate::v2_hub::read_json_vec;
use crate::{CallerContext, CommandBus};

pub const WPMBAK1_CHUNK_SIZE: usize = 1024 * 1024;
const PBKDF2_ITERATIONS: NonZeroU32 = NonZeroU32::new(100_000).unwrap();
const DEK_WRAP_AAD: &[u8] = b"WPMBAK1-DEK-WRAP";

fn err_validation(msg: impl Into<String>) -> CommandError {
    CommandError {
        code: ErrorCode::ValidationFailed,
        message: msg.into(),
        hint: "请核对备份加密口令或备份文件完整性。".into(),
        retryable: false,
    }
}

fn err_bad(msg: impl Into<String>) -> CommandError {
    CommandError {
        code: ErrorCode::InvalidParams,
        message: msg.into(),
        hint: "请检查备份计划或存储配置参数。".into(),
        retryable: false,
    }
}

fn err_io(msg: impl Into<String>) -> CommandError {
    CommandError {
        code: ErrorCode::EnvUnavailable,
        message: msg.into(),
        hint: "请检查本地磁盘权限或远端对象存储/WebDAV连通性。".into(),
        retryable: true,
    }
}

pub fn is_wpmbak1_bytes(data: &[u8]) -> bool {
    data.starts_with(WPMBAK1_MAGIC)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex_lower(&h.finalize())
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Derive a 256-bit Key Encryption Key (KEK) from user passphrase + salt using PBKDF2-HMAC-SHA256.
fn derive_kek(passphrase: &str, salt: &[u8]) -> [u8; 32] {
    let mut kek = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        PBKDF2_ITERATIONS,
        salt,
        passphrase.as_bytes(),
        &mut kek,
    );
    kek
}

fn chacha_seal(key_bytes: &[u8; 32], nonce_bytes: &[u8; 12], aad: &[u8], data: &[u8]) -> Result<Vec<u8>, CommandError> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_bytes)
        .map_err(|_| err_validation("初始化 ChaCha20-Poly1305 密钥失败"))?;
    let key = LessSafeKey::new(unbound);
    let mut in_out = data.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(*nonce_bytes),
        Aad::from(aad),
        &mut in_out,
    )
    .map_err(|_| err_validation("ChaCha20-Poly1305 AEAD 加密失败"))?;
    Ok(in_out)
}

fn chacha_open(key_bytes: &[u8; 32], nonce_bytes: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CommandError> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_bytes)
        .map_err(|_| err_validation("初始化 ChaCha20-Poly1305 解密密钥失败"))?;
    let key = LessSafeKey::new(unbound);
    let mut in_out = ciphertext.to_vec();
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce_bytes),
            Aad::from(aad),
            &mut in_out,
        )
        .map_err(|_| err_validation("WPMBAK1 AEAD 校验失败：口令错误或备份数据已被篡改"))?;
    Ok(plain.to_vec())
}

/// Encrypt plaintext `.tar.zst` archive bytes into `WPMBAK1` format using a passphrase.
pub fn encrypt_wpmbak1_passphrase(
    plaintext: &[u8],
    passphrase: &str,
) -> Result<(Vec<u8>, BackupEncryptionMeta), CommandError> {
    if passphrase.is_empty() {
        return Err(err_validation("加密备份口令不能为空"));
    }
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut dek = [0u8; 32];
    let mut dek_nonce = [0u8; 12];
    rng.fill(&mut salt)
        .map_err(|_| err_validation("生成加密盐失败"))?;
    rng.fill(&mut dek)
        .map_err(|_| err_validation("生成随机 DEK 失败"))?;
    rng.fill(&mut dek_nonce)
        .map_err(|_| err_validation("生成 DEK nonce 失败"))?;

    let kek = derive_kek(passphrase, &salt);
    let wrapped_dek = chacha_seal(&kek, &dek_nonce, DEK_WRAP_AAD, &dek)?;

    encrypt_wpmbak1_with_dek(
        plaintext,
        &dek,
        "pbkdf2_hmac_sha256",
        None,
        BASE64_STANDARD.encode(salt),
        BASE64_STANDARD.encode(&wrapped_dek),
        BASE64_STANDARD.encode(dek_nonce),
    )
}

/// Encrypt plaintext bytes into `WPMBAK1` using an already-generated & wrapped 256-bit DEK
/// (supports both PBKDF2-wrapped personal DEKs and `org_escrow_wrapped` DEKs).
pub fn encrypt_wpmbak1_with_dek(
    plaintext: &[u8],
    dek: &[u8; 32],
    key_wrap_kind: &str,
    key_id: Option<&str>,
    salt_b64: String,
    wrapped_dek_b64: String,
    dek_nonce_b64: String,
) -> Result<(Vec<u8>, BackupEncryptionMeta), CommandError> {
    let rng = SystemRandom::new();
    let chunks: Vec<&[u8]> = if plaintext.is_empty() {
        vec![&[]]
    } else {
        plaintext.chunks(WPMBAK1_CHUNK_SIZE).collect()
    };
    let meta = BackupEncryptionMeta {
        magic: "WPMBAK1".to_string(),
        cipher: "chacha20_poly1305".to_string(),
        key_wrap_kind: key_wrap_kind.to_string(),
        key_id: key_id.map(str::to_string),
        chunk_size_bytes: WPMBAK1_CHUNK_SIZE as u32,
        chunk_count: u32::try_from(chunks.len())
            .map_err(|_| err_validation("备份分片数量超出限制"))?,
        salt_b64,
        wrapped_dek_b64,
        dek_nonce_b64,
        plaintext_sha256: sha256_hex(plaintext),
        plaintext_bytes: plaintext.len() as u64,
    };

    let meta_json =
        serde_json::to_vec(&meta).map_err(|e| err_validation(format!("序列化加密头失败: {e}")))?;
    let meta_len = u32::try_from(meta_json.len())
        .map_err(|_| err_validation("加密头元数据过长"))?;

    let mut out = Vec::with_capacity(
        WPMBAK1_MAGIC.len() + 4 + meta_json.len() + plaintext.len() + chunks.len() * 32,
    );
    out.extend_from_slice(WPMBAK1_MAGIC);
    out.extend_from_slice(&meta_len.to_be_bytes());
    out.extend_from_slice(&meta_json);

    for (idx, chunk) in chunks.iter().enumerate() {
        let mut nonce = [0u8; 12];
        rng.fill(&mut nonce)
            .map_err(|_| err_validation("生成分片 nonce 失败"))?;
        let aad = format!("WPMBAK1-CHUNK-{idx}");
        let sealed = chacha_seal(dek, &nonce, aad.as_bytes(), chunk)?;
        let frame_len = u32::try_from(12 + sealed.len())
            .map_err(|_| err_validation("加密分片长度溢出"))?;
        out.extend_from_slice(&frame_len.to_be_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
    }

    Ok((out, meta))
}

/// Parse the `WPMBAK1` header and return `(BackupEncryptionMeta, payload_start_offset)`.
pub fn parse_wpmbak1_header(data: &[u8]) -> Result<(BackupEncryptionMeta, usize), CommandError> {
    if data.len() < WPMBAK1_MAGIC.len() + 4 || !data.starts_with(WPMBAK1_MAGIC) {
        return Err(err_validation("不是有效的 WPMBAK1 加密备份文件头"));
    }
    let len_start = WPMBAK1_MAGIC.len();
    let meta_len = u32::from_be_bytes([
        data[len_start],
        data[len_start + 1],
        data[len_start + 2],
        data[len_start + 3],
    ]) as usize;
    let meta_start = len_start + 4;
    let meta_end = meta_start.saturating_add(meta_len);
    if meta_len == 0 || meta_len > 1024 * 1024 || meta_end > data.len() {
        return Err(err_validation("WPMBAK1 加密头长度越界或已损坏"));
    }
    let meta: BackupEncryptionMeta = serde_json::from_slice(&data[meta_start..meta_end])
        .map_err(|e| err_validation(format!("解析 WPMBAK1 加密头失败: {e}")))?;
    if meta.magic != "WPMBAK1" || meta.cipher != "chacha20_poly1305" {
        return Err(err_validation(format!(
            "不支持的 WPMBAK1 算法或魔数: {}/{}",
            meta.magic, meta.cipher
        )));
    }
    Ok((meta, meta_end))
}

/// Unwrap DEK using passphrase (`pbkdf2_hmac_sha256`), then decrypt & verify `WPMBAK1`.
pub fn decrypt_wpmbak1_passphrase(
    data: &[u8],
    passphrase: &str,
) -> Result<(Vec<u8>, BackupEncryptionMeta), CommandError> {
    if passphrase.is_empty() {
        return Err(err_validation("缺少解密备份所需的加密口令"));
    }
    let (meta, _) = parse_wpmbak1_header(data)?;
    if meta.key_wrap_kind != "pbkdf2_hmac_sha256" {
        return Err(err_validation(format!(
            "该备份使用 `{}` 托管密钥包装，需通过托管密钥解封后解密",
            meta.key_wrap_kind
        )));
    }
    let salt = BASE64_STANDARD
        .decode(meta.salt_b64.trim())
        .map_err(|_| err_validation("WPMBAK1 salt Base64 无效"))?;
    let wrapped_dek = BASE64_STANDARD
        .decode(meta.wrapped_dek_b64.trim())
        .map_err(|_| err_validation("WPMBAK1 wrapped_dek Base64 无效"))?;
    let dek_nonce_vec = BASE64_STANDARD
        .decode(meta.dek_nonce_b64.trim())
        .map_err(|_| err_validation("WPMBAK1 dek_nonce Base64 无效"))?;
    let dek_nonce: [u8; 12] = dek_nonce_vec
        .try_into()
        .map_err(|_| err_validation("WPMBAK1 dek_nonce 长度必须为 12 字节"))?;

    let kek = derive_kek(passphrase, &salt);
    let dek_vec = chacha_open(&kek, &dek_nonce, DEK_WRAP_AAD, &wrapped_dek)?;
    let dek: [u8; 32] = dek_vec
        .try_into()
        .map_err(|_| err_validation("解封后的 DEK 长度必须为 32 字节"))?;

    decrypt_wpmbak1_with_dek(data, &dek)
}

/// Decrypt and verify `WPMBAK1` payload using an unwrapped 256-bit DEK.
pub fn decrypt_wpmbak1_with_dek(
    data: &[u8],
    dek: &[u8; 32],
) -> Result<(Vec<u8>, BackupEncryptionMeta), CommandError> {
    let (meta, mut cursor) = parse_wpmbak1_header(data)?;
    let mut plaintext = Vec::with_capacity(meta.plaintext_bytes as usize);

    for idx in 0..meta.chunk_count {
        if cursor + 4 > data.len() {
            return Err(err_validation("WPMBAK1 分片被截断"));
        }
        let frame_len = u32::from_be_bytes([
            data[cursor],
            data[cursor + 1],
            data[cursor + 2],
            data[cursor + 3],
        ]) as usize;
        cursor += 4;
        if frame_len < 12 + 16 || cursor.saturating_add(frame_len) > data.len() {
            return Err(err_validation("WPMBAK1 分片帧长度无效或越界"));
        }
        let nonce: [u8; 12] = data[cursor..cursor + 12]
            .try_into()
            .map_err(|_| err_validation("分片 nonce 无效"))?;
        let ct = &data[cursor + 12..cursor + frame_len];
        cursor += frame_len;
        let aad = format!("WPMBAK1-CHUNK-{idx}");
        let chunk_plain = chacha_open(dek, &nonce, aad.as_bytes(), ct)?;
        plaintext.extend_from_slice(&chunk_plain);
    }

    if cursor != data.len() {
        return Err(err_validation("WPMBAK1 文件尾部存在未认证的额外字节"));
    }
    if plaintext.len() as u64 != meta.plaintext_bytes {
        return Err(err_validation(format!(
            "WPMBAK1 明文长度不匹配：期望 {}, 实际 {}",
            meta.plaintext_bytes,
            plaintext.len()
        )));
    }
    let actual_sha = sha256_hex(&plaintext);
    if !actual_sha.eq_ignore_ascii_case(&meta.plaintext_sha256) {
        return Err(err_validation(format!(
            "WPMBAK1 明文 SHA-256 校验失败：期望 {}, 实际 {}",
            meta.plaintext_sha256, actual_sha
        )));
    }
    Ok((plaintext, meta))
}

// =============================================================================
// Unified S3-Compatible (OSS, COS, OBS, R2, S3, MinIO) & WebDAV Client
// =============================================================================

#[derive(Debug, Clone)]
pub struct BackupTransportConfig {
    pub provider: BackupProviderKind,
    /// `"virtual_hosted"` | `"path_style"` | `"webdav"`
    pub addressing_style: String,
    pub endpoint: String,
    pub bucket_or_root: String,
    pub region: String,
    pub access_key_or_user: String,
    pub secret_key_or_password: String,
}

fn default_region_for_provider(provider: BackupProviderKind) -> &'static str {
    match provider {
        BackupProviderKind::Oss => "cn-hangzhou",
        BackupProviderKind::Cos => "ap-guangzhou",
        BackupProviderKind::Obs => "cn-north-4",
        BackupProviderKind::R2 => "auto",
        BackupProviderKind::S3 | BackupProviderKind::Minio => "us-east-1",
        BackupProviderKind::Webdav => "webdav",
    }
}

pub fn default_addressing_style(provider: BackupProviderKind) -> &'static str {
    match provider {
        BackupProviderKind::Webdav => "webdav",
        BackupProviderKind::Minio | BackupProviderKind::R2 => "path_style",
        BackupProviderKind::Oss | BackupProviderKind::Cos | BackupProviderKind::Obs | BackupProviderKind::S3 => {
            "virtual_hosted"
        }
    }
}

fn is_ip_or_localhost(host_port: &str) -> bool {
    let host = host_port
        .strip_prefix('[')
        .and_then(|s| s.split(']').next())
        .unwrap_or_else(|| host_port.split(':').next().unwrap_or(host_port));
    host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok()
}

/// Resolve S3 request `(full_url, host_header, canonical_uri_path)` honoring `virtual_hosted` vs `path_style`.
/// Note: IP/localhost endpoints (e.g. local MinIO/mock servers) automatically keep path-style even if
/// `virtual_hosted` is selected, avoiding unresolvable `<bucket>.127.0.0.1` DNS lookups.
pub fn resolve_s3_url_and_host(
    endpoint: &str,
    bucket: &str,
    object_key: &str,
    addressing_style: &str,
) -> Result<(String, String, String), CommandError> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(err_bad(format!(
            "对象存储 Endpoint 必须以 http:// 或 https:// 开头: {endpoint}"
        )));
    };
    let (host_port, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/')),
        None => (rest, ""),
    };
    if host_port.trim().is_empty() {
        return Err(err_bad(format!("对象存储 Endpoint 缺少主机名: {endpoint}")));
    }
    let clean_bucket = bucket.trim().trim_matches('/');
    if clean_bucket.is_empty() {
        return Err(err_bad("对象存储 Bucket 名称不能为空"));
    }
    let clean_key = object_key.trim_start_matches('/');
    let use_virtual = addressing_style.trim().eq_ignore_ascii_case("virtual_hosted")
        && !is_ip_or_localhost(host_port)
        && base_path.is_empty()
        && !host_port.starts_with(&format!("{clean_bucket}."));

    if use_virtual {
        let vhost = format!("{clean_bucket}.{host_port}");
        let uri_path = if clean_key.is_empty() {
            "/".to_string()
        } else {
            format!("/{clean_key}")
        };
        Ok((format!("{scheme}://{vhost}{uri_path}"), vhost, uri_path))
    } else {
        let uri_path = if clean_key.is_empty() {
            format!("{base_path}/{clean_bucket}")
        } else {
            format!("{base_path}/{clean_bucket}/{clean_key}")
        };
        Ok((
            format!("{scheme}://{host_port}{uri_path}"),
            host_port.to_string(),
            uri_path,
        ))
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let s_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&s_key, data).as_ref().to_vec()
}

#[allow(clippy::too_many_arguments)]
fn sign_s3_sigv4(
    method: &str,
    host_header: &str,
    uri_path: &str,
    query_params: &[(&str, &str)],
    region: &str,
    access_key: &str,
    secret_key: &str,
    payload: &[u8],
) -> (String, String, String) {
    let now = Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(payload);

    let mut qp: Vec<(&str, &str)> = query_params.to_vec();
    qp.sort_by(|a, b| a.0.cmp(b.0).then(a.1.cmp(b.1)));
    let canonical_qs = qp
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_headers = format!(
        "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
        host_header.trim(),
        payload_hash,
        amz_date
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{uri_path}\n{canonical_qs}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let auth_header = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    (amz_date, payload_hash, auth_header)
}

fn build_backup_http_client() -> Result<reqwest::Client, CommandError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| err_io(format!("构建备份传输 HTTP 客户端失败: {e}")))
}

fn webdav_object_url(endpoint: &str, root: &str, object_key: &str) -> Result<String, CommandError> {
    let base = endpoint.trim().trim_end_matches('/');
    if !base.starts_with("http://") && !base.starts_with("https://") {
        return Err(err_bad(format!(
            "WebDAV Endpoint 必须以 http:// 或 https:// 开头: {endpoint}"
        )));
    }
    let clean_root = root.trim().trim_matches('/');
    let clean_key = object_key.trim_start_matches('/');
    let mut url = base.to_string();
    if !clean_root.is_empty() {
        url.push('/');
        url.push_str(clean_root);
    }
    if !clean_key.is_empty() {
        url.push('/');
        url.push_str(clean_key);
    }
    Ok(url)
}

async fn webdav_ensure_collections(
    client: &reqwest::Client,
    endpoint: &str,
    root: &str,
    object_key: &str,
    user: &str,
    pass: &str,
) {
    let clean_root = root.trim().trim_matches('/');
    let clean_key = object_key.trim_start_matches('/');
    let mut parts: Vec<&str> = Vec::new();
    if !clean_root.is_empty() {
        parts.extend(clean_root.split('/').filter(|s| !s.is_empty()));
    }
    let key_segs: Vec<&str> = clean_key.split('/').filter(|s| !s.is_empty()).collect();
    if key_segs.len() > 1 {
        parts.extend(&key_segs[..key_segs.len() - 1]);
    }
    let mut cur = endpoint.trim().trim_end_matches('/').to_string();
    let mkcol = reqwest::Method::from_bytes(b"MKCOL").unwrap();
    for seg in parts {
        cur.push('/');
        cur.push_str(seg);
        let _ = client
            .request(mkcol.clone(), &cur)
            .basic_auth(user, Some(pass))
            .send()
            .await;
    }
}

/// Upload object bytes to S3-compatible provider (OSS/COS/OBS/R2/S3/MinIO) or WebDAV.
pub async fn transport_put_object(
    cfg: &BackupTransportConfig,
    object_key: &str,
    bytes: &[u8],
    content_type: &str,
) -> Result<String, CommandError> {
    let client = build_backup_http_client()?;
    if cfg.provider == BackupProviderKind::Webdav {
        webdav_ensure_collections(
            &client,
            &cfg.endpoint,
            &cfg.bucket_or_root,
            object_key,
            &cfg.access_key_or_user,
            &cfg.secret_key_or_password,
        )
        .await;
        let url = webdav_object_url(&cfg.endpoint, &cfg.bucket_or_root, object_key)?;
        let resp = client
            .put(&url)
            .basic_auth(&cfg.access_key_or_user, Some(&cfg.secret_key_or_password))
            .header("Content-Type", content_type)
            .body(bytes.to_vec())
            .send()
            .await
            .map_err(|e| err_io(format!("WebDAV PUT `{url}` 失败: {e}")))?;
        let st = resp.status();
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim_matches('"')
            .to_string();
        if !st.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(err_io(format!(
                "WebDAV PUT `{url}` 返回 HTTP {}: {}",
                st.as_u16(),
                crate::redact_secrets(&body)
            )));
        }
        return Ok(if etag.is_empty() {
            sha256_hex(bytes)[..16].to_string()
        } else {
            etag
        });
    }

    let style = if cfg.addressing_style.trim().is_empty() {
        default_addressing_style(cfg.provider)
    } else {
        cfg.addressing_style.as_str()
    };
    let region = if cfg.region.trim().is_empty() {
        default_region_for_provider(cfg.provider)
    } else {
        cfg.region.trim()
    };
    let (full_url, host_header, uri_path) =
        resolve_s3_url_and_host(&cfg.endpoint, &cfg.bucket_or_root, object_key, style)?;
    let (amz_date, payload_sha, auth) = sign_s3_sigv4(
        "PUT",
        &host_header,
        &uri_path,
        &[],
        region,
        &cfg.access_key_or_user,
        &cfg.secret_key_or_password,
        bytes,
    );
    let resp = client
        .put(&full_url)
        .header("Host", &host_header)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_sha)
        .header("Authorization", &auth)
        .header("Content-Type", content_type)
        .body(bytes.to_vec())
        .send()
        .await
        .map_err(|e| err_io(format!("S3 SigV4 PUT `{full_url}` 失败: {e}")))?;
    let st = resp.status();
    let etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim_matches('"')
        .to_string();
    if !st.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(err_io(format!(
            "S3 SigV4 PUT `{full_url}` 返回 HTTP {}: {}",
            st.as_u16(),
            crate::redact_secrets(&body)
        )));
    }
    Ok(if etag.is_empty() {
        payload_sha[..16].to_string()
    } else {
        etag
    })
}

/// Download object bytes from S3-compatible provider or WebDAV.
pub async fn transport_get_object(
    cfg: &BackupTransportConfig,
    object_key: &str,
) -> Result<Vec<u8>, CommandError> {
    let client = build_backup_http_client()?;
    if cfg.provider == BackupProviderKind::Webdav {
        let url = webdav_object_url(&cfg.endpoint, &cfg.bucket_or_root, object_key)?;
        let resp = client
            .get(&url)
            .basic_auth(&cfg.access_key_or_user, Some(&cfg.secret_key_or_password))
            .send()
            .await
            .map_err(|e| err_io(format!("WebDAV GET `{url}` 失败: {e}")))?;
        if !resp.status().is_success() {
            let st = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(err_io(format!(
                "WebDAV GET `{url}` 返回 HTTP {st}: {}",
                crate::redact_secrets(&body)
            )));
        }
        return resp
            .bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|e| err_io(format!("读取 WebDAV 响应失败: {e}")));
    }

    let style = if cfg.addressing_style.trim().is_empty() {
        default_addressing_style(cfg.provider)
    } else {
        cfg.addressing_style.as_str()
    };
    let region = if cfg.region.trim().is_empty() {
        default_region_for_provider(cfg.provider)
    } else {
        cfg.region.trim()
    };
    let (full_url, host_header, uri_path) =
        resolve_s3_url_and_host(&cfg.endpoint, &cfg.bucket_or_root, object_key, style)?;
    let (amz_date, payload_sha, auth) = sign_s3_sigv4(
        "GET",
        &host_header,
        &uri_path,
        &[],
        region,
        &cfg.access_key_or_user,
        &cfg.secret_key_or_password,
        b"",
    );
    let resp = client
        .get(&full_url)
        .header("Host", &host_header)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_sha)
        .header("Authorization", &auth)
        .send()
        .await
        .map_err(|e| err_io(format!("S3 SigV4 GET `{full_url}` 失败: {e}")))?;
    if !resp.status().is_success() {
        let st = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        return Err(err_io(format!(
            "S3 SigV4 GET `{full_url}` 返回 HTTP {st}: {}",
            crate::redact_secrets(&body)
        )));
    }
    resp.bytes()
        .await
        .map(|b| b.to_vec())
        .map_err(|e| err_io(format!("读取 S3 响应字节失败: {e}")))
}

/// Delete object from S3-compatible provider or WebDAV (e.g. retention pruning).
pub async fn transport_delete_object(
    cfg: &BackupTransportConfig,
    object_key: &str,
) -> Result<(), CommandError> {
    let client = build_backup_http_client()?;
    if cfg.provider == BackupProviderKind::Webdav {
        let url = webdav_object_url(&cfg.endpoint, &cfg.bucket_or_root, object_key)?;
        let resp = client
            .delete(&url)
            .basic_auth(&cfg.access_key_or_user, Some(&cfg.secret_key_or_password))
            .send()
            .await
            .map_err(|e| err_io(format!("WebDAV DELETE `{url}` 失败: {e}")))?;
        if !resp.status().is_success() && resp.status().as_u16() != 404 {
            return Err(err_io(format!(
                "WebDAV DELETE `{url}` 返回 HTTP {}",
                resp.status().as_u16()
            )));
        }
        return Ok(());
    }

    let style = if cfg.addressing_style.trim().is_empty() {
        default_addressing_style(cfg.provider)
    } else {
        cfg.addressing_style.as_str()
    };
    let region = if cfg.region.trim().is_empty() {
        default_region_for_provider(cfg.provider)
    } else {
        cfg.region.trim()
    };
    let (full_url, host_header, uri_path) =
        resolve_s3_url_and_host(&cfg.endpoint, &cfg.bucket_or_root, object_key, style)?;
    let (amz_date, payload_sha, auth) = sign_s3_sigv4(
        "DELETE",
        &host_header,
        &uri_path,
        &[],
        region,
        &cfg.access_key_or_user,
        &cfg.secret_key_or_password,
        b"",
    );
    let resp = client
        .delete(&full_url)
        .header("Host", &host_header)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_sha)
        .header("Authorization", &auth)
        .send()
        .await
        .map_err(|e| err_io(format!("S3 SigV4 DELETE `{full_url}` 失败: {e}")))?;
    if !resp.status().is_success() && resp.status().as_u16() != 404 {
        return Err(err_io(format!(
            "S3 SigV4 DELETE `{full_url}` 返回 HTTP {}",
            resp.status().as_u16()
        )));
    }
    Ok(())
}

/// Probe remote listing (`PROPFIND` Depth: 1 on WebDAV or `ListObjectsV2` on S3).
pub async fn transport_list_prefix(
    cfg: &BackupTransportConfig,
    prefix: &str,
) -> Result<String, CommandError> {
    let client = build_backup_http_client()?;
    if cfg.provider == BackupProviderKind::Webdav {
        let url = webdav_object_url(&cfg.endpoint, &cfg.bucket_or_root, prefix)?;
        let propfind = reqwest::Method::from_bytes(b"PROPFIND").unwrap();
        let resp = client
            .request(propfind, &url)
            .basic_auth(&cfg.access_key_or_user, Some(&cfg.secret_key_or_password))
            .header("Depth", "1")
            .send()
            .await
            .map_err(|e| err_io(format!("WebDAV PROPFIND `{url}` 失败: {e}")))?;
        let st = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            return Err(err_io(format!(
                "WebDAV PROPFIND 返回 HTTP {}: {}",
                st.as_u16(),
                crate::redact_secrets(&body)
            )));
        }
        return Ok(body);
    }

    let style = if cfg.addressing_style.trim().is_empty() {
        default_addressing_style(cfg.provider)
    } else {
        cfg.addressing_style.as_str()
    };
    let region = if cfg.region.trim().is_empty() {
        default_region_for_provider(cfg.provider)
    } else {
        cfg.region.trim()
    };
    let (base_url, host_header, uri_path) =
        resolve_s3_url_and_host(&cfg.endpoint, &cfg.bucket_or_root, "", style)?;
    let clean_prefix = prefix.trim_start_matches('/');
    let q_params = [("list-type", "2"), ("prefix", clean_prefix)];
    let (amz_date, payload_sha, auth) = sign_s3_sigv4(
        "GET",
        &host_header,
        &uri_path,
        &q_params,
        region,
        &cfg.access_key_or_user,
        &cfg.secret_key_or_password,
        b"",
    );
    let full_url = format!("{base_url}?list-type=2&prefix={clean_prefix}");
    let resp = client
        .get(&full_url)
        .header("Host", &host_header)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_sha)
        .header("Authorization", &auth)
        .send()
        .await
        .map_err(|e| err_io(format!("S3 ListObjectsV2 `{full_url}` 失败: {e}")))?;
    let st = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if !st.is_success() {
        return Err(err_io(format!(
            "S3 ListObjectsV2 返回 HTTP {}: {}",
            st.as_u16(),
            crate::redact_secrets(&body)
        )));
    }
    Ok(body)
}

// =============================================================================
// CommandBus Backup Plan & Encrypted Restore Orchestration
// =============================================================================

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct BackupPlanSidecarMeta {
    pub backup_id: String,
    pub plan_id: Option<String>,
    pub provider: BackupProviderKind,
    pub addressing_style: String,
    pub endpoint: String,
    pub bucket_or_root: String,
    pub region: String,
    pub org_escrowed: bool,
    pub encryption_meta: Option<BackupEncryptionMeta>,
}

fn provider_storage_target_tag(p: BackupProviderKind) -> &'static str {
    match p {
        BackupProviderKind::Oss => "oss",
        BackupProviderKind::Cos => "cos",
        BackupProviderKind::Obs => "obs",
        BackupProviderKind::R2 => "r2",
        BackupProviderKind::S3 => "s3",
        BackupProviderKind::Minio => "minio",
        BackupProviderKind::Webdav => "webdav",
    }
}

fn archive_tar_zst_directory(source_root: &Path, skip_file: &Path) -> Result<Vec<u8>, CommandError> {
    let mut compressed = Vec::new();
    {
        let enc = zstd::Encoder::new(&mut compressed, 3)
            .map_err(|e| err_io(format!("初始化备份压缩失败: {e}")))?;
        let mut tar_b = tar::Builder::new(enc);
        for entry in WalkDir::new(source_root)
            .max_depth(6)
            .into_iter()
            .filter_map(Result::ok)
        {
            let p = entry.path();
            if !p.is_file() || p == skip_file {
                continue;
            }
            let Ok(rel) = p.strip_prefix(source_root) else {
                continue;
            };
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            if rel_s.starts_with("target/")
                || rel_s.starts_with("node_modules/")
                || rel_s.starts_with(".git/objects/")
                || rel_s.starts_with("bin/")
                || rel_s.starts_with("runtimes/")
                || rel_s.starts_with("mock-cloud-storage/")
                || rel_s.starts_with("logs/")
                || rel_s.contains("backups/")
            {
                continue;
            }
            let _ = tar_b.append_path_with_name(p, &rel_s);
        }
        let enc = tar_b
            .into_inner()
            .map_err(|e| err_io(format!("封装备份包失败: {e}")))?;
        enc.finish()
            .map_err(|e| err_io(format!("完成备份压缩失败: {e}")))?;
    }
    Ok(compressed)
}

struct ResolvedWorkspaceStore {
    ws_id: String,
    store_dir: PathBuf,
    ws_type: FadeWorkspaceType,
    org_url: Option<String>,
    org_tok: Option<String>,
}

impl CommandBus {
    fn resolve_workspace_store_dir(&self, requested_ws: Option<&str>) -> Result<ResolvedWorkspaceStore, CommandError> {
        let reg = self.load_fade_registry()?;
        let ws_id = requested_ws
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| reg.active_workspace_id.clone());
        let ws = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == ws_id)
            .cloned()
            .ok_or_else(|| err_bad(format!("未找到工作空间 `{ws_id}`")))?;
        let store_dir = self.v2_store_dir_for_ws(&ws_id)?;
        let org_tok = reg.org_tokens.get(&ws_id).cloned();
        Ok(ResolvedWorkspaceStore {
            ws_id,
            store_dir,
            ws_type: ws.workspace_type,
            org_url: ws.org_server_url,
            org_tok,
        })
    }

    pub(crate) async fn handle_backup_plan_upsert(
        &self,
        caller: &CallerContext,
        req: &BackupPlanUpsertReq,
    ) -> Result<Value, CommandError> {
        let reg = self.load_fade_registry()?;
        let ws = self.check_workspace_auth(
            &reg,
            &req.workspace_id,
            None,
            FadeAction::BackupCreate,
            caller,
            false,
        )?;
        if req.name.trim().is_empty() {
            return Err(err_bad("备份计划名称不能为空"));
        }
        let scope = match req.scope.trim() {
            "application" => "application",
            "workspace" => "workspace",
            _ => "project",
        };
        let store_dir = self.v2_store_dir_for_ws(&ws.workspace_id)?;
        let plans_file = store_dir.join("backup-plans.json");
        let mut plans: Vec<BackupPlanRecord> = read_json_vec(&plans_file)?;

        let plan_id = req
            .plan_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("bplan_{}", &Uuid::new_v4().simple().to_string()[..12]));

        let mode_norm = req
            .storage_mode
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        if ws.workspace_type != FadeWorkspaceType::Organization
            && matches!(mode_norm.as_deref(), Some("org_escrow" | "org_escrowed"))
        {
            return Err(CommandError {
                code: ErrorCode::AuthScopeViolation,
                message: "个人工作空间不支持 org_escrow 组织托管备份模式".into(),
                hint: "请切换至组织工作空间或使用 personal 模式。".into(),
                retryable: false,
            });
        }
        let has_explicit_s3_keys = req
            .access_key_or_user
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            && req
                .secret_key_or_password
                .as_deref()
                .is_some_and(|s| !s.is_empty());
        let ownership_scope = if ws.workspace_type == FadeWorkspaceType::Organization {
            if mode_norm.as_deref() == Some("personal") && has_explicit_s3_keys {
                "personal".to_string()
            } else {
                "org_escrowed".to_string()
            }
        } else {
            "personal".to_string()
        };

        let secrets = self.effective_secrets();
        if let Some(ref ak) = req.access_key_or_user
            && !ak.trim().is_empty()
        {
            secrets
                .set_integration_secret(&ws.workspace_id, &format!("backup_plan_{plan_id}_ak"), ak.trim())
                .map_err(crate::pm_err_to_cmd_err)?;
        }
        if let Some(ref sk) = req.secret_key_or_password
            && !sk.is_empty()
        {
            secrets
                .set_integration_secret(&ws.workspace_id, &format!("backup_plan_{plan_id}_sk"), sk)
                .map_err(crate::pm_err_to_cmd_err)?;
        }
        if ownership_scope != "org_escrowed"
            && let Some(ref pass) = req.encryption_passphrase
            && !pass.is_empty()
        {
            secrets
                .set_integration_secret(&ws.workspace_id, &format!("backup_plan_{plan_id}_pass"), pass)
                .map_err(crate::pm_err_to_cmd_err)?;
        }

        let existing = plans.iter().find(|p| p.plan_id == plan_id).cloned();
        let now = Utc::now().to_rfc3339();
        let addressing_style = req
            .addressing_style
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_addressing_style(req.target_provider))
            .to_string();

        let rec = BackupPlanRecord {
            plan_id: plan_id.clone(),
            workspace_id: ws.workspace_id.clone(),
            name: req.name.trim().to_string(),
            scope: scope.to_string(),
            target_id: req.target_id.clone(),
            project_dir: req.project_dir.clone(),
            target_provider: req.target_provider,
            addressing_style,
            endpoint: req.endpoint.clone().unwrap_or_default().trim().to_string(),
            bucket_or_root: req.bucket_or_root.clone().unwrap_or_default().trim().to_string(),
            region: req
                .region
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| default_region_for_provider(req.target_provider))
                .to_string(),
            prefix: req
                .prefix
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("wpmmcc-backups")
                .trim_matches('/')
                .to_string(),
            credential_ref: Some(format!("vault://{}/backup_plan_{plan_id}", ws.workspace_id)),
            schedule_cron: req.schedule_cron.clone(),
            retention_count: req.retention_count.unwrap_or(10).max(1),
            encrypt: req.encrypt,
            enabled: req.enabled,
            ownership_scope,
            last_run_at: existing.as_ref().and_then(|e| e.last_run_at.clone()),
            last_backup_id: existing.as_ref().and_then(|e| e.last_backup_id.clone()),
            created_at: existing
                .map(|e| e.created_at)
                .unwrap_or_else(|| now.clone()),
            updated_at: now,
        };

        if let Some(slot) = plans.iter_mut().find(|p| p.plan_id == plan_id) {
            *slot = rec.clone();
        } else {
            plans.insert(0, rec.clone());
        }
        atomic_write_json(&plans_file, &plans)
            .map_err(|e| err_io(format!("保存备份计划失败: {e}")))?;
        Ok(json!({ "plan": rec }))
    }

    pub(crate) fn handle_backup_plan_list(
        &self,
        caller: &CallerContext,
        workspace_id: Option<&str>,
    ) -> Result<Value, CommandError> {
        let reg = self.load_fade_registry()?;
        let ws_id = workspace_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| reg.active_workspace_id.clone());
        self.check_workspace_auth(
            &reg,
            &ws_id,
            None,
            FadeAction::ProjectReadMeta,
            caller,
            false,
        )?;
        let store_dir = self.v2_store_dir_for_ws(&ws_id)?;
        let plans_file = store_dir.join("backup-plans.json");
        let plans: Vec<BackupPlanRecord> = read_json_vec(&plans_file)?;
        Ok(json!({
            "workspace_id": ws_id,
            "plans": plans,
        }))
    }

    fn resolve_plan_transport(
        &self,
        ws_id: &str,
        store_dir: &Path,
        plan: &BackupPlanRecord,
    ) -> Result<BackupTransportConfig, CommandError> {
        let secrets = self.effective_secrets();
        let integrations_file = store_dir.join("integrations-vault.json");
        let int_store = self.load_integrations_store_pub(&integrations_file)?;

        let ak_plan = secrets
            .get_integration_secret(ws_id, &format!("backup_plan_{}_ak", plan.plan_id))
            .ok()
            .flatten()
            .filter(|s| !s.is_empty());
        let sk_plan = secrets
            .get_integration_secret(ws_id, &format!("backup_plan_{}_sk", plan.plan_id))
            .ok()
            .flatten()
            .filter(|s| !s.is_empty());

        let (fallback_ep, fallback_bucket, fallback_region, fallback_ak, fallback_sk) =
            match plan.target_provider {
                BackupProviderKind::R2 => (
                    int_store.view.r2.endpoint.clone(),
                    int_store.view.r2.bucket.clone(),
                    "auto".to_string(),
                    int_store.view.r2.access_key_id.clone(),
                    int_store.r2_secret_key.clone(),
                ),
                BackupProviderKind::Webdav => (
                    String::new(),
                    String::new(),
                    "webdav".to_string(),
                    String::new(),
                    secrets
                        .get_integration_secret(ws_id, "webdav_password")
                        .ok()
                        .flatten()
                        .unwrap_or_default(),
                ),
                _ => (
                    int_store.view.oss.endpoint.clone(),
                    int_store.view.oss.bucket.clone(),
                    if int_store.view.oss.region.is_empty() {
                        default_region_for_provider(plan.target_provider).to_string()
                    } else {
                        int_store.view.oss.region.clone()
                    },
                    int_store.view.oss.access_key_id.clone(),
                    int_store.oss_secret_key.clone(),
                ),
            };

        let endpoint = if !plan.endpoint.is_empty() {
            plan.endpoint.clone()
        } else {
            fallback_ep
        };
        let bucket_or_root = if !plan.bucket_or_root.is_empty() {
            plan.bucket_or_root.clone()
        } else {
            fallback_bucket
        };
        let region = if !plan.region.is_empty() {
            plan.region.clone()
        } else {
            fallback_region
        };
        let access_key_or_user = ak_plan.unwrap_or(fallback_ak);
        let secret_key_or_password = sk_plan.unwrap_or(fallback_sk);

        if endpoint.trim().is_empty() {
            return Err(CommandError {
                code: ErrorCode::ValidationFailed,
                message: format!("备份计划 `{}` 未配置存储 Endpoint", plan.name),
                hint: "请在备份计划或集成设置中填写有效的对象存储/WebDAV Endpoint。".into(),
                retryable: false,
            });
        }
        if secret_key_or_password.is_empty() {
            return Err(CommandError {
                code: ErrorCode::ValidationFailed,
                message: format!("备份计划 `{}` 缺少访问密钥 (Secret/Password)", plan.name),
                hint: "请在备份计划中配置访问密钥并存入凭据保险箱。".into(),
                retryable: false,
            });
        }

        Ok(BackupTransportConfig {
            provider: plan.target_provider,
            addressing_style: plan.addressing_style.clone(),
            endpoint,
            bucket_or_root,
            region,
            access_key_or_user,
            secret_key_or_password,
        })
    }

    pub(crate) async fn handle_backup_plan_run(
        &self,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        req: &BackupPlanRunReq,
    ) -> Result<Value, CommandError> {
        let reg = self.load_fade_registry()?;
        let ws = self.check_workspace_auth(
            &reg,
            &req.workspace_id,
            None,
            FadeAction::BackupCreate,
            caller,
            false,
        )?;
        let store_dir = self.v2_store_dir_for_ws(&ws.workspace_id)?;
        let plans_file = store_dir.join("backup-plans.json");
        let mut plans: Vec<BackupPlanRecord> = read_json_vec(&plans_file)?;
        let plan = plans
            .iter()
            .find(|p| p.plan_id == req.plan_id.trim())
            .cloned()
            .ok_or_else(|| err_bad(format!("未找到备份计划 `{}`", req.plan_id)))?;

        let source_root = if plan.scope == "application" {
            self.profile.data_dir.clone()
        } else if plan.scope == "workspace" {
            store_dir.clone()
        } else if let Some(ref pd) = plan.project_dir {
            PathBuf::from(pd)
        } else if let Some(pd) = project_dir {
            pd.to_path_buf()
        } else {
            return Err(err_bad("执行项目备份计划需要提供 project_dir"));
        };
        if !source_root.exists() {
            return Err(err_bad(format!(
                "备份源目录不存在: {}",
                source_root.display()
            )));
        }
        if plan.scope == "project" {
            self.enforce_project_dir_export_guard(caller, &source_root, FadeAction::BackupCreate)?;
        }

        let bid = format!("bak_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let backups_dir = self.membership_backups_dir();
        fs::create_dir_all(&backups_dir)
            .map_err(|e| err_io(format!("创建本地备份归档目录失败: {e}")))?;
        let ext = if plan.encrypt { "wpmbak1" } else { "tar.zst" };
        let archive_file = backups_dir.join(format!("{bid}-{}.{ext}", plan.scope));

        let plain_tar_zst = archive_tar_zst_directory(&source_root, &archive_file)?;
        let plaintext_sha256 = sha256_hex(&plain_tar_zst);

        let secrets = self.effective_secrets();
        let is_org = ws.workspace_type == FadeWorkspaceType::Organization;
        let use_org_escrow = is_org && plan.ownership_scope != "personal";
        let org_url = ws.org_server_url.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let org_tok = reg.org_tokens.get(&ws.workspace_id).cloned();

        let (payload_bytes, encryption_meta, encryption_format) = if plan.encrypt {
            // O-04: In `org_escrow` mode (or in Org workspace unless explicit personal S3 keys + personal mode chosen),
            // ALWAYS wrap DEK via `POST /v1/org/backups/escrow-wrap` — NEVER let a stray passphrase bypass org escrow!
            if use_org_escrow {
                let (Some(u), Some(tok)) = (org_url, org_tok.as_ref()) else {
                    return Err(CommandError {
                        code: ErrorCode::AuthScopeViolation,
                        message: "组织托管备份需要已连接的 org-server 会话以执行密钥托管包装".into(),
                        hint: "请先连接组织服务端。".into(),
                        retryable: false,
                    });
                };
                let rng = SystemRandom::new();
                let mut dek = [0u8; 32];
                rng.fill(&mut dek)
                    .map_err(|_| err_validation("生成组织托管备份 DEK 失败"))?;
                let client = build_backup_http_client()?;
                let escrow_url = format!("{}/v1/org/backups/escrow-wrap", u.trim_end_matches('/'));
                let resp = client
                    .post(&escrow_url)
                    .bearer_auth(tok)
                    .json(&json!({ "dek_b64": BASE64_STANDARD.encode(dek) }))
                    .send()
                    .await
                    .map_err(|e| err_io(format!("请求 org-server 托管密钥包装失败: {e}")))?;
                if !resp.status().is_success() {
                    let st = resp.status().as_u16();
                    return Err(err_io(format!("org-server 托管包装返回 HTTP {st}")));
                }
                let ev: Value = resp.json().await.map_err(|_| err_io("org-server 托管响应无效"))?;
                let key_id = ev["key_id"].as_str().unwrap_or("org_escrow_v1");
                let wrapped = ev["wrapped_dek_b64"].as_str().unwrap_or("").to_string();
                let nonce = ev["dek_nonce_b64"].as_str().unwrap_or("").to_string();
                if wrapped.is_empty() || nonce.is_empty() {
                    return Err(err_io("org-server 未返回有效 wrapped_dek_b64/dek_nonce_b64"));
                }
                let (enc_bytes, meta) = encrypt_wpmbak1_with_dek(
                    &plain_tar_zst,
                    &dek,
                    "org_escrow_wrapped",
                    Some(key_id),
                    String::new(),
                    wrapped,
                    nonce,
                )?;
                (enc_bytes, Some(meta), "WPMBAK1")
            } else if let Some(pass) = req
                .encryption_passphrase
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    secrets
                        .get_integration_secret(&ws.workspace_id, &format!("backup_plan_{}_pass", plan.plan_id))
                        .ok()
                        .flatten()
                        .filter(|s| !s.is_empty())
                })
                .or_else(|| {
                    secrets
                        .get_integration_secret(&ws.workspace_id, "backup_passphrase")
                        .ok()
                        .flatten()
                        .filter(|s| !s.is_empty())
                })
                .or_else(|| std::env::var("WPMMCC_BACKUP_PASSPHRASE").ok().filter(|s| !s.is_empty()))
            {
                let (enc_bytes, meta) = encrypt_wpmbak1_passphrase(&plain_tar_zst, &pass)?;
                (enc_bytes, Some(meta), "WPMBAK1")
            } else {
                return Err(CommandError {
                    code: ErrorCode::ValidationFailed,
                    message: format!("备份计划 `{}` 启用了客户端加密，但未配置加密口令", plan.name),
                    hint: "请传入 encryption_passphrase 或在凭据保险箱中保存备份口令。".into(),
                    retryable: false,
                });
            }
        } else {
            (plain_tar_zst, None, "plaintext")
        };

        let archive_sha256 = sha256_hex(&payload_bytes);
        atomic_write_bytes(&archive_file, &payload_bytes)
            .map_err(|e| err_io(format!("写入本地加密备份归档失败: {e}")))?;

        let prefix = if plan.prefix.is_empty() {
            "wpmmcc-backups"
        } else {
            plan.prefix.as_str()
        };
        let remote_key = format!("{prefix}/{}/{bid}.{ext}", plan.scope);

        let local_transport_opt = match self.resolve_plan_transport(&ws.workspace_id, &store_dir, &plan) {
            Ok(tr) => Some(tr),
            Err(local_err) => {
                if is_org && org_url.is_some() && org_tok.is_some() {
                    None
                } else {
                    return Err(local_err);
                }
            }
        };

        let (etag, used_endpoint, used_bucket, used_region, used_style, used_provider, transport_for_retention) =
            if let Some(transport) = local_transport_opt {
                let etag = transport_put_object(
                    &transport,
                    &remote_key,
                    &payload_bytes,
                    "application/octet-stream",
                )
                .await?;
                let ep = transport.endpoint.clone();
                let bkt = transport.bucket_or_root.clone();
                let reg_s = transport.region.clone();
                let st_s = transport.addressing_style.clone();
                let prov = transport.provider;
                (etag, ep, bkt, reg_s, st_s, prov, Some(transport))
            } else {
                let u = org_url.expect("checked above");
                let tok = org_tok.as_ref().expect("checked above");
                let client = build_backup_http_client()?;
                let presign_url = format!("{}/v1/org/backups/presign-upload", u.trim_end_matches('/'));
                let presign_resp = client
                    .post(&presign_url)
                    .bearer_auth(tok)
                    .json(&json!({
                        "backup_id": bid,
                        "scope": plan.scope,
                        "target_id": plan.target_id,
                        "object_key": remote_key,
                        "size_bytes": payload_bytes.len() as u64,
                        "plaintext_sha256": plaintext_sha256,
                    }))
                    .send()
                    .await
                    .map_err(|e| err_io(format!("请求组织备份预签名上传失败: {e}")))?;
                if !presign_resp.status().is_success() {
                    let st = presign_resp.status().as_u16();
                    let body = presign_resp.text().await.unwrap_or_default();
                    return Err(err_io(format!(
                        "org-server 备份预签名返回 HTTP {st}: {}",
                        crate::redact_secrets(&body)
                    )));
                }
                let pv: Value = presign_resp
                    .json()
                    .await
                    .map_err(|_| err_io("org-server 预签名响应无效"))?;
                let put_url = pv["presigned_url"]
                    .as_str()
                    .or_else(|| pv["upload_url"].as_str())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| err_io("org-server 未返回有效 presigned_url"))?;
                let bucket = pv["bucket"]
                    .as_str()
                    .unwrap_or(plan.bucket_or_root.as_str())
                    .to_string();
                let put_resp = client
                    .put(put_url)
                    .header("Content-Type", "application/octet-stream")
                    .body(payload_bytes.clone())
                    .send()
                    .await
                    .map_err(|e| err_io(format!("预签名 PUT 上传组织备份失败: {e}")))?;
                let put_st = put_resp.status();
                let etag = put_resp
                    .headers()
                    .get("etag")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .trim_matches('"')
                    .to_string();
                if !put_st.is_success() {
                    let body = put_resp.text().await.unwrap_or_default();
                    return Err(err_io(format!(
                        "预签名 PUT 返回 HTTP {}: {}",
                        put_st.as_u16(),
                        crate::redact_secrets(&body)
                    )));
                }
                let eff_etag = if etag.is_empty() {
                    archive_sha256[..16].to_string()
                } else {
                    etag
                };
                (
                    eff_etag,
                    plan.endpoint.clone(),
                    bucket,
                    plan.region.clone(),
                    plan.addressing_style.clone(),
                    plan.target_provider,
                    None,
                )
            };

        let mut org_escrowed = false;
        let mut org_ledger_id: Option<String> = None;
        if use_org_escrow
            && let (Some(u), Some(tok)) = (org_url, org_tok.as_ref())
        {
            let client = build_backup_http_client()?;
            let ledger_url = format!("{}/v1/org/backups/ledger", u.trim_end_matches('/'));
            let resp = client
                .post(&ledger_url)
                .bearer_auth(tok)
                .json(&json!({
                    "backup_id": bid,
                    "workspace_id": ws.workspace_id,
                    "scope": plan.scope,
                    "target_id": plan.target_id,
                    "target_provider": provider_storage_target_tag(used_provider),
                    "endpoint": used_endpoint,
                    "bucket_or_root": used_bucket,
                    "remote_object_key": remote_key,
                    "remote_etag": etag,
                    "plaintext_sha256": plaintext_sha256,
                    "size_bytes": payload_bytes.len() as u64,
                    "encrypted": plan.encrypt,
                    "encryption_meta": encryption_meta,
                    "note": req.note.clone().unwrap_or_default(),
                }))
                .send()
                .await
                .map_err(|e| err_io(format!("登记组织备份账本失败: {e}")))?;
            if !resp.status().is_success() {
                let st = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();
                return Err(err_io(format!(
                    "org-server 备份账本登记返回 HTTP {st}: {}",
                    crate::redact_secrets(&body)
                )));
            }
            let lv: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            org_escrowed = true;
            org_ledger_id = lv["record"]["backup_id"]
                .as_str()
                .map(str::to_string)
                .or_else(|| Some(bid.clone()));
        }

        let now = Utc::now().to_rfc3339();
        let rec = BackupSnapshotRecord {
            backup_id: bid.clone(),
            scope: plan.scope.clone(),
            project_name: source_root
                .file_name()
                .map(|n| n.to_string_lossy().to_string()),
            storage_target: provider_storage_target_tag(used_provider).to_string(),
            archive_path: archive_file.to_string_lossy().to_string(),
            remote_object_key: Some(remote_key.clone()),
            remote_etag: Some(etag),
            size_bytes: payload_bytes.len() as u64,
            sha256: archive_sha256,
            sync_status: if org_escrowed {
                "synced_org_escrowed".to_string()
            } else {
                format!("synced_{}", provider_storage_target_tag(used_provider))
            },
            note: req.note.clone().unwrap_or_default(),
            created_at: now.clone(),
        };

        let backups_file = store_dir.join("backups-ledger.json");
        let mut backups: Vec<BackupSnapshotRecord> = read_json_vec(&backups_file)?;
        backups.insert(0, rec.clone());

        let sidecar_file = store_dir.join("backup-crypto-meta.json");
        let mut sidecars: Vec<BackupPlanSidecarMeta> = read_json_vec(&sidecar_file).unwrap_or_default();
        sidecars.insert(
            0,
            BackupPlanSidecarMeta {
                backup_id: bid.clone(),
                plan_id: Some(plan.plan_id.clone()),
                provider: used_provider,
                addressing_style: used_style,
                endpoint: used_endpoint,
                bucket_or_root: used_bucket.clone(),
                region: used_region,
                org_escrowed,
                encryption_meta: encryption_meta.clone(),
            },
        );

        // Enforce retention_count best-effort for personal plans ONLY (never delete org-escrowed backups!)
        if !is_org && !org_escrowed && plan.retention_count > 0 {
            let keep = plan.retention_count as usize;
            let plan_backup_ids: Vec<String> = sidecars
                .iter()
                .filter(|s| s.plan_id.as_deref() == Some(plan.plan_id.as_str()) && !s.org_escrowed)
                .map(|s| s.backup_id.clone())
                .collect();
            if plan_backup_ids.len() > keep {
                let drop_ids: std::collections::HashSet<String> =
                    plan_backup_ids.into_iter().skip(keep).collect();
                for old in backups.iter().filter(|b| drop_ids.contains(&b.backup_id)) {
                    let _ = fs::remove_file(&old.archive_path);
                    if let (Some(tr), Some(rkey)) =
                        (transport_for_retention.as_ref(), old.remote_object_key.as_deref())
                    {
                        let _ = transport_delete_object(tr, rkey).await;
                    }
                }
                backups.retain(|b| !drop_ids.contains(&b.backup_id));
                sidecars.retain(|s| !drop_ids.contains(&s.backup_id));
            }
        }

        atomic_write_json(&backups_file, &backups)
            .map_err(|e| err_io(format!("更新备份账本失败: {e}")))?;
        atomic_write_json(&sidecar_file, &sidecars)
            .map_err(|e| err_io(format!("保存加密备份元数据失败: {e}")))?;

        let mut updated_plan = plan.clone();
        updated_plan.last_run_at = Some(now);
        updated_plan.last_backup_id = Some(bid.clone());
        updated_plan.updated_at = Utc::now().to_rfc3339();
        if let Some(slot) = plans.iter_mut().find(|p| p.plan_id == plan.plan_id) {
            *slot = updated_plan.clone();
        }
        atomic_write_json(&plans_file, &plans)
            .map_err(|e| err_io(format!("更新备份计划运行记录失败: {e}")))?;

        Ok(json!({
            "plan": updated_plan,
            "backup": rec,
            "encryption_format": encryption_format,
            "encryption_meta": encryption_meta,
            "remote_bucket": used_bucket,
            "remote_object_key": remote_key,
            "org_escrowed": org_escrowed,
            "org_ledger_id": org_ledger_id,
        }))
    }

    /// Decrypt `WPMBAK1` (if encrypted) + verify SHA-256 + restore `.tar.zst` archive atomically.
    /// Supports all Phase 2D providers (`oss`, `cos`, `obs`, `r2`, `s3`, `minio`, `webdav`),
    /// `org-server` `POST /v1/org/backups/presign-download`, and explicit personal `passphrase` (`O-04`).
    pub(crate) async fn restore_backup_phase2d_aware(
        &self,
        project_dir: Option<&Path>,
        backup_id: &str,
        target_dir: Option<&str>,
        prefer_remote_download: bool,
        explicit_passphrase: Option<&str>,
    ) -> Result<(BackupRestoreReport, &'static str, bool), CommandError> {
        let ResolvedWorkspaceStore {
            ws_id,
            store_dir,
            ws_type,
            org_url,
            org_tok,
        } = self.resolve_workspace_store_dir(None)?;
        let backups_file = store_dir.join("backups-ledger.json");
        let backups: Vec<BackupSnapshotRecord> = read_json_vec(&backups_file)?;
        let rec = backups
            .iter()
            .find(|b| b.backup_id == backup_id.trim())
            .cloned()
            .ok_or_else(|| err_bad(format!("未找到备份记录: {backup_id}")))?;

        let sidecar_file = store_dir.join("backup-crypto-meta.json");
        let sidecars: Vec<BackupPlanSidecarMeta> =
            read_json_vec(&sidecar_file).unwrap_or_default();
        let sidecar = sidecars.iter().find(|s| s.backup_id == rec.backup_id).cloned();

        let is_org_escrow_backup = sidecar.as_ref().is_some_and(|sc| {
            sc.org_escrowed
                || sc
                    .encryption_meta
                    .as_ref()
                    .is_some_and(|m| m.key_wrap_kind == "org_escrow_wrapped")
        }) || rec.sync_status == "synced_org_escrowed";

        // If no sidecar & not WPMBAK1 & not org_escrowed & legacy r2/oss/local, delegate cleanly to legacy restore handler.
        let local_is_wpmbak1 = Path::new(&rec.archive_path).is_file()
            && fs::read(&rec.archive_path)
                .map(|b| is_wpmbak1_bytes(&b))
                .unwrap_or(false);
        if sidecar.is_none() && !local_is_wpmbak1 && !is_org_escrow_backup {
            let report = self
                .handle_backup_restore(project_dir, backup_id, target_dir, prefer_remote_download)
                .await?;
            return Ok((report, "plaintext", false));
        }

        let mut downloaded_from_remote = false;
        let raw_bytes = if let Some(rkey) = rec.remote_object_key.as_deref()
            && (prefer_remote_download || !Path::new(&rec.archive_path).is_file())
        {
            let plans_file = store_dir.join("backup-plans.json");
            let plans: Vec<BackupPlanRecord> = read_json_vec(&plans_file).unwrap_or_default();
            let secrets = self.effective_secrets();
            let local_cfg_opt: Option<BackupTransportConfig> = if let Some(ref sc) = sidecar {
                let (ak, sk) = if let Some(ref pid) = sc.plan_id {
                    let ak = secrets
                        .get_integration_secret(&ws_id, &format!("backup_plan_{pid}_ak"))
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                    let sk = secrets
                        .get_integration_secret(&ws_id, &format!("backup_plan_{pid}_sk"))
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                    (ak, sk)
                } else {
                    (String::new(), String::new())
                };
                let resolved_pair = if !sk.is_empty() && !sc.endpoint.trim().is_empty() {
                    Some((ak, sk))
                } else if let Some(plan) = plans.iter().find(|p| Some(&p.plan_id) == sc.plan_id.as_ref()) {
                    self.resolve_plan_transport(&ws_id, &store_dir, plan)
                        .ok()
                        .map(|tr| (tr.access_key_or_user, tr.secret_key_or_password))
                } else {
                    None
                };
                resolved_pair.map(|(ak_val, sk_val)| BackupTransportConfig {
                    provider: sc.provider,
                    addressing_style: sc.addressing_style.clone(),
                    endpoint: sc.endpoint.clone(),
                    bucket_or_root: sc.bucket_or_root.clone(),
                    region: sc.region.clone(),
                    access_key_or_user: ak_val,
                    secret_key_or_password: sk_val,
                })
            } else {
                None
            };

            if !is_org_escrow_backup
                && let Some(cfg) = local_cfg_opt.as_ref()
            {
                let bytes = transport_get_object(cfg, rkey).await?;
                downloaded_from_remote = true;
                bytes
            } else if ws_type == FadeWorkspaceType::Organization
                && let (Some(u), Some(tok)) = (
                    org_url.as_deref().filter(|s| !s.trim().is_empty()),
                    org_tok.as_ref(),
                )
            {
                let client = build_backup_http_client()?;
                let presign_dl_url = format!(
                    "{}/v1/org/backups/presign-download",
                    u.trim_end_matches('/')
                );
                let presign_resp = client
                    .post(&presign_dl_url)
                    .bearer_auth(tok)
                    .json(&json!({
                        "object_key": rkey,
                        "backup_id": rec.backup_id,
                    }))
                    .send()
                    .await
                    .map_err(|e| err_io(format!("请求 org-server 预签名下载链接失败: {e}")))?;
                if presign_resp.status().is_success() {
                    let pv: Value = presign_resp
                        .json()
                        .await
                        .map_err(|_| err_io("org-server presign-download 响应 JSON 无效"))?;
                    let dl_url = pv["download_url"]
                        .as_str()
                        .or_else(|| pv["presigned_url"].as_str())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| err_io("org-server 未返回有效 download_url"))?;
                    let get_resp = client
                        .get(dl_url)
                        .send()
                        .await
                        .map_err(|e| err_io(format!("通过预签名链接下载组织备份包失败: {e}")))?;
                    if !get_resp.status().is_success() {
                        return Err(err_io(format!(
                            "预签名 GET 下载返回 HTTP {}",
                            get_resp.status().as_u16()
                        )));
                    }
                    let bytes = get_resp
                        .bytes()
                        .await
                        .map(|b| b.to_vec())
                        .map_err(|e| err_io(format!("读取预签名下载字节失败: {e}")))?;
                    downloaded_from_remote = true;
                    bytes
                } else if let Some(cfg) = local_cfg_opt.as_ref() {
                    let bytes = transport_get_object(cfg, rkey).await?;
                    downloaded_from_remote = true;
                    bytes
                } else {
                    let st = presign_resp.status().as_u16();
                    let body = presign_resp.text().await.unwrap_or_default();
                    return Err(err_io(format!(
                        "org-server presign-download 返回 HTTP {st}: {}",
                        crate::redact_secrets(&body)
                    )));
                }
            } else if let Some(cfg) = local_cfg_opt.as_ref() {
                let bytes = transport_get_object(cfg, rkey).await?;
                downloaded_from_remote = true;
                bytes
            } else {
                fs::read(&rec.archive_path).map_err(|e| {
                    err_io(format!("读取本地备份归档 `{}` 失败: {e}", rec.archive_path))
                })?
            }
        } else {
            fs::read(&rec.archive_path).map_err(|e| {
                err_io(format!("读取本地备份归档 `{}` 失败: {e}", rec.archive_path))
            })?
        };

        let computed_sha = sha256_hex(&raw_bytes);
        if !computed_sha.eq_ignore_ascii_case(&rec.sha256) {
            return Err(err_validation(format!(
                "备份包 SHA-256 完整性校验失败 (Fail-Closed): 期望 {}, 实际 {}",
                rec.sha256, computed_sha
            )));
        }

        let (tar_zst_bytes, encryption_format, decrypted) = if is_wpmbak1_bytes(&raw_bytes) {
            let (meta, _) = parse_wpmbak1_header(&raw_bytes)?;
            let plain = if meta.key_wrap_kind == "org_escrow_wrapped" {
                let (Some(u), Some(tok)) = (
                    org_url.as_deref().filter(|s| !s.trim().is_empty()),
                    org_tok.as_ref(),
                ) else {
                    return Err(err_validation(
                        "该备份采用组织托管密钥包装，但当前未连接组织服务端",
                    ));
                };
                if ws_type != FadeWorkspaceType::Organization {
                    return Err(err_validation("非组织工作空间无权解封组织托管备份"));
                }
                let client = build_backup_http_client()?;
                let unwrap_url = format!("{}/v1/org/backups/escrow-unwrap", u.trim_end_matches('/'));
                let resp = client
                    .post(&unwrap_url)
                    .bearer_auth(tok)
                    .json(&json!({
                        "key_id": meta.key_id.clone().unwrap_or_default(),
                        "wrapped_dek_b64": meta.wrapped_dek_b64,
                        "dek_nonce_b64": meta.dek_nonce_b64,
                    }))
                    .send()
                    .await
                    .map_err(|e| err_io(format!("请求 org-server 解封备份密钥失败: {e}")))?;
                if !resp.status().is_success() {
                    return Err(err_validation(format!(
                        "org-server 拒绝解封备份密钥 (HTTP {})",
                        resp.status().as_u16()
                    )));
                }
                let uv: Value = resp.json().await.map_err(|_| err_io("解封响应无效"))?;
                let dek_b64 = uv["dek_b64"].as_str().unwrap_or("");
                let dek_vec = BASE64_STANDARD
                    .decode(dek_b64.trim())
                    .map_err(|_| err_validation("解封返回的 dek_b64 无效"))?;
                let dek: [u8; 32] = dek_vec
                    .try_into()
                    .map_err(|_| err_validation("解封返回的 DEK 长度无效"))?;
                let (p, _) = decrypt_wpmbak1_with_dek(&raw_bytes, &dek)?;
                p
            } else {
                let secrets = self.effective_secrets();
                let plan_pass = sidecar
                    .as_ref()
                    .and_then(|s| s.plan_id.as_deref())
                    .and_then(|pid| {
                        secrets
                            .get_integration_secret(&ws_id, &format!("backup_plan_{pid}_pass"))
                            .ok()
                            .flatten()
                    })
                    .filter(|s| !s.is_empty());
                let pass = explicit_passphrase
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or(plan_pass)
                    .or_else(|| {
                        secrets
                            .get_integration_secret(&ws_id, "backup_passphrase")
                            .ok()
                            .flatten()
                            .filter(|s| !s.is_empty())
                    })
                    .or_else(|| {
                        std::env::var("WPMMCC_BACKUP_PASSPHRASE")
                            .ok()
                            .filter(|s| !s.is_empty())
                    })
                    .ok_or_else(|| CommandError {
                        code: ErrorCode::ValidationFailed,
                        message: "缺少解密 WPMBAK1 备份所需的加密口令".into(),
                        hint: "请传入 passphrase、解锁凭据保险箱或设置 WPMMCC_BACKUP_PASSPHRASE。".into(),
                        retryable: false,
                    })?;
                let (p, _) = decrypt_wpmbak1_passphrase(&raw_bytes, &pass)?;
                p
            };
            (plain, "WPMBAK1", true)
        } else {
            (raw_bytes, "plaintext", false)
        };

        let restore_root = if let Some(td) = target_dir.map(str::trim).filter(|s| !s.is_empty()) {
            PathBuf::from(td)
        } else if rec.scope == "application" {
            self.profile.data_dir.clone()
        } else if let Some(pd) = project_dir {
            pd.to_path_buf()
        } else {
            return Err(err_bad("还原项目备份时请指定目标目录 (target_dir)"));
        };
        fs::create_dir_all(&restore_root)
            .map_err(|e| err_io(format!("创建还原目标目录失败: {e}")))?;

        let safety_path = self.membership_backups_dir().join(format!(
            "safety-pre-restore-{}-{}.tar.zst",
            rec.backup_id,
            Utc::now().timestamp()
        ));
        let safety_bytes = archive_tar_zst_directory(&restore_root, &safety_path)?;
        atomic_write_bytes(&safety_path, &safety_bytes)
            .map_err(|e| err_io(format!("写入还原前安全快照失败: {e}")))?;

        let dec = zstd::Decoder::new(tar_zst_bytes.as_slice())
            .map_err(|e| err_io(format!("初始化 zstd 解压失败: {e}")))?;
        let mut tar_a = tar::Archive::new(dec);
        let mut restored_files_count = 0usize;

        for entry_res in tar_a
            .entries()
            .map_err(|e| err_io(format!("读取备份条目失败: {e}")))?
        {
            let mut entry = entry_res.map_err(|e| err_io(format!("损坏的备份条目: {e}")))?;
            let rel_path = entry
                .path()
                .map_err(|e| err_io(format!("非法备份路径: {e}")))?
                .into_owned();
            let rel_str = rel_path.to_string_lossy().to_string();
            if rel_str.contains("..") || rel_path.is_absolute() {
                return Err(err_bad(format!("拦截备份包路径越界条目: {rel_str}")));
            }
            if rec.scope == "application" && rel_str.ends_with("backups-ledger.json") {
                continue;
            }
            use std::io::Read as _;
            let mut buf = Vec::new();
            entry
                .read_to_end(&mut buf)
                .map_err(|e| err_io(format!("解压备份文件内容失败: {e}")))?;
            let dest = restore_root.join(&rel_path);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| err_io(format!("创建还原文件父目录失败: {e}")))?;
            }
            atomic_write_bytes(&dest, &buf)
                .map_err(|e| err_io(format!("写入还原文件 `{}` 失败: {e}", dest.display())))?;
            restored_files_count += 1;
        }

        let report = BackupRestoreReport {
            backup_id: rec.backup_id,
            scope: rec.scope,
            downloaded_from_remote,
            sha256_verified: true,
            safety_snapshot_path: safety_path.to_string_lossy().to_string(),
            restored_target_dir: restore_root.to_string_lossy().to_string(),
            restored_files_count,
        };
        Ok((report, encryption_format, decrypted))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wpmbak1_round_trip_verifies_aead_and_rejects_tamper_or_wrong_passphrase() {
        let payload = vec![0x5Au8; WPMBAK1_CHUNK_SIZE + 777];
        let (cipher, meta) = encrypt_wpmbak1_passphrase(&payload, "s3cr3t-pass-2d").unwrap();
        assert!(is_wpmbak1_bytes(&cipher));
        assert_eq!(meta.magic, "WPMBAK1");
        assert_eq!(meta.cipher, "chacha20_poly1305");
        assert_eq!(meta.chunk_count, 2);
        assert_eq!(meta.plaintext_bytes as usize, payload.len());

        let (plain, parsed_meta) = decrypt_wpmbak1_passphrase(&cipher, "s3cr3t-pass-2d").unwrap();
        assert_eq!(plain, payload);
        assert_eq!(parsed_meta.plaintext_sha256, meta.plaintext_sha256);

        // Wrong passphrase must fail closed
        assert!(decrypt_wpmbak1_passphrase(&cipher, "wrong-pass").is_err());

        // Single bit flip in ciphertext must fail AEAD Poly1305 tag verification
        let mut tampered = cipher.clone();
        let last = tampered.len() - 5;
        tampered[last] ^= 0x01;
        assert!(decrypt_wpmbak1_passphrase(&tampered, "s3cr3t-pass-2d").is_err());
    }

    #[test]
    fn s3_addressing_style_supports_virtual_hosted_and_path_style_across_providers() {
        let (vh_url, vh_host, vh_path) = resolve_s3_url_and_host(
            "https://oss-cn-hangzhou.aliyuncs.com",
            "wpm-bak",
            "proj/a.wpmbak1",
            "virtual_hosted",
        )
        .unwrap();
        assert_eq!(vh_url, "https://wpm-bak.oss-cn-hangzhou.aliyuncs.com/proj/a.wpmbak1");
        assert_eq!(vh_host, "wpm-bak.oss-cn-hangzhou.aliyuncs.com");
        assert_eq!(vh_path, "/proj/a.wpmbak1");

        let (ps_url, ps_host, ps_path) = resolve_s3_url_and_host(
            "https://cos.ap-guangzhou.myqcloud.com",
            "wpm-bak",
            "proj/a.wpmbak1",
            "path_style",
        )
        .unwrap();
        assert_eq!(ps_url, "https://cos.ap-guangzhou.myqcloud.com/wpm-bak/proj/a.wpmbak1");
        assert_eq!(ps_host, "cos.ap-guangzhou.myqcloud.com");
        assert_eq!(ps_path, "/wpm-bak/proj/a.wpmbak1");

        // Local MinIO / IP endpoints fall back cleanly to path-style even if virtual_hosted requested
        let (ip_url, _, _) = resolve_s3_url_and_host(
            "http://127.0.0.1:9000",
            "wpm-bak",
            "proj/a.wpmbak1",
            "virtual_hosted",
        )
        .unwrap();
        assert_eq!(ip_url, "http://127.0.0.1:9000/wpm-bak/proj/a.wpmbak1");
    }

    #[tokio::test]
    async fn backup_plan_run_encrypts_wpmbak1_and_restores_across_s3_and_webdav() {
        use axum::{
            Router,
            body::Bytes,
            extract::Path as AxumPath,
            http::StatusCode,
            routing::put,
        };
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;
        use wpmmcc_protocol::{CommandRequest, PERSONAL_WORKSPACE_ID};

        let dir = std::env::temp_dir().join(format!("bak2d_{}", Uuid::new_v4().simple()));
        let proj_dir = dir.join("proj");
        let restore_dir = dir.join("restored");
        fs::create_dir_all(&proj_dir).unwrap();
        fs::write(proj_dir.join("hello.txt"), b"encrypted-backup-payload-v2d").unwrap();
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &dir,
            Some("bak2d"),
        ));

        let store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let s_put = Arc::clone(&store);
        let s_get = Arc::clone(&store);
        let app = Router::new()
            .route(
                "/{*key}",
                put(move |AxumPath(key): AxumPath<String>, body: Bytes| {
                    let st = Arc::clone(&s_put);
                    async move {
                        st.lock().unwrap().insert(key, body.to_vec());
                        (StatusCode::OK, [("etag", "\"etag2d\"")], "")
                    }
                })
                .get(move |AxumPath(key): AxumPath<String>| {
                    let st = Arc::clone(&s_get);
                    async move {
                        match st.lock().unwrap().get(&key).cloned() {
                            Some(bytes) => (StatusCode::OK, bytes).into_response(),
                            None => (StatusCode::NOT_FOUND, Vec::new()).into_response(),
                        }
                    }
                }),
            )
            .with_state(());
        use axum::response::IntoResponse as _;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        for (provider, ep, style) in [
            (BackupProviderKind::Minio, format!("http://{addr}"), "path_style"),
            (BackupProviderKind::Webdav, format!("http://{addr}/dav"), "webdav"),
        ] {
            let up = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&proj_dir),
                    CommandRequest::BackupPlanUpsert {
                        req: BackupPlanUpsertReq {
                            plan_id: None,
                            workspace_id: PERSONAL_WORKSPACE_ID.into(),
                            name: format!("plan-{style}"),
                            scope: "project".into(),
                            target_id: None,
                            project_dir: Some(proj_dir.to_string_lossy().to_string()),
                            target_provider: provider,
                            addressing_style: Some(style.into()),
                            endpoint: Some(ep),
                            bucket_or_root: Some("wpm-bucket".into()),
                            region: Some("us-east-1".into()),
                            prefix: Some("nightly".into()),
                            access_key_or_user: Some("ak_test".into()),
                            secret_key_or_password: Some("sk_super_secret".into()),
                            encryption_passphrase: Some("vault_pass_2d".into()),
                            schedule_cron: None,
                            retention_count: Some(5),
                            encrypt: true,
                            enabled: true,
                            storage_mode: None,
                        },
                    },
                )
                .await;
            assert!(up.ok, "{:?}", up.error);
            let plan_id = up.data.unwrap()["plan"]["plan_id"].as_str().unwrap().to_string();

            // Zero plaintext secrets written to backup-plans.json
            let plans_raw = fs::read_to_string(
                bus.v2_store_dir_for_ws(PERSONAL_WORKSPACE_ID)
                    .unwrap()
                    .join("backup-plans.json"),
            )
            .unwrap();
            assert!(!plans_raw.contains("sk_super_secret"));
            assert!(!plans_raw.contains("vault_pass_2d"));

            let run = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&proj_dir),
                    CommandRequest::BackupPlanRun {
                        req: BackupPlanRunReq {
                            workspace_id: PERSONAL_WORKSPACE_ID.into(),
                            plan_id: plan_id.clone(),
                            note: Some("test-run".into()),
                            encryption_passphrase: None,
                        },
                    },
                )
                .await;
            assert!(run.ok, "{:?}", run.error);
            let run_data = run.data.unwrap();
            assert_eq!(run_data["encryption_format"], "WPMBAK1");
            let backup_id = run_data["backup"]["backup_id"].as_str().unwrap().to_string();
            let archive_path = run_data["backup"]["archive_path"].as_str().unwrap().to_string();

            // Uploaded object must start with WPMBAK1 magic (client-side encrypted)
            let remote_obj = {
                let g = store.lock().unwrap();
                g.values().next().unwrap().clone()
            };
            assert!(is_wpmbak1_bytes(&remote_obj));
            // Remove local archive to force remote download + decryption on restore
            let _ = fs::remove_file(&archive_path);
            let _ = fs::remove_dir_all(&restore_dir);

            let res = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&proj_dir),
                    CommandRequest::BackupRestore {
                        backup_id,
                        target_dir: Some(restore_dir.to_string_lossy().to_string()),
                        prefer_remote_download: Some(true),
                        passphrase: None,
                    },
                )
                .await;
            assert!(res.ok, "{:?}", res.error);
            let r_data = res.data.unwrap();
            assert_eq!(r_data["encryption_format"], "WPMBAK1");
            assert_eq!(r_data["decrypted"], true);
            assert_eq!(r_data["report"]["downloaded_from_remote"], true);
            assert_eq!(
                fs::read(restore_dir.join("hello.txt")).unwrap(),
                b"encrypted-backup-payload-v2d"
            );
            store.lock().unwrap().clear();
        }

        let list = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::BackupPlanList {
                    workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                },
            )
            .await;
        assert!(list.ok, "{:?}", list.error);
        assert_eq!(list.data.unwrap()["plans"].as_array().unwrap().len(), 2);

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn org_backup_retained_on_org_server_while_local_state_purged_on_revocation() {
        use axum::{Router, body::Bytes, extract::Path as AxumPath, http::StatusCode, routing::{post, put}};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use std::sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}};
        use tokio::net::TcpListener;
        use wpmmcc_protocol::{
            CommandRequest, FadeConnectionState, FadeLicenseState, FadeOrgMemberGrant,
            FadeOrgRole, FadeRevocationOrder, FadeRevocationState, FadeRevocationTrigger,
            FadeWorkspace,
        };

        let dir = std::env::temp_dir().join(format!("bak2d_org_{}", Uuid::new_v4().simple()));
        let proj_dir = dir.join("proj");
        fs::create_dir_all(&proj_dir).unwrap();
        fs::write(proj_dir.join("org-data.txt"), b"org-owned-secret-payload").unwrap();
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &dir,
            Some("bak2d_org"),
        ));

        let s3_deleted = Arc::new(AtomicBool::new(false));
        let s3_deleted_flag = Arc::clone(&s3_deleted);
        let ledger_records = Arc::new(Mutex::new(Vec::<Value>::new()));
        let lr_clone = Arc::clone(&ledger_records);

        let app = Router::new()
            .route(
                "/v1/org/backups/escrow-wrap",
                post(|axum::Json(body): axum::Json<Value>| async move {
                    let dek = body["dek_b64"].as_str().unwrap().to_string();
                    axum::Json(json!({
                        "ok": true,
                        "key_id": "org_escrow_k1",
                        "dek_b64": dek,
                        "wrapped_dek_b64": "wrapped_mock",
                        "dek_nonce_b64": "nonce_mock",
                        "key_wrap_kind": "org_escrow_wrapped"
                    }))
                }),
            )
            .route(
                "/v1/org/backups/ledger",
                post(move |axum::Json(body): axum::Json<Value>| {
                    let lr = Arc::clone(&lr_clone);
                    async move {
                        lr.lock().unwrap().push(body.clone());
                        axum::Json(json!({
                            "ok": true,
                            "record": { "backup_id": body["backup_id"], "ownership_retained": true }
                        }))
                    }
                }),
            )
            .route(
                "/s3/{*key}",
                put(|AxumPath(_key): AxumPath<String>, _body: Bytes| async move {
                    (StatusCode::OK, [("etag", "\"s3etag\"")], "")
                })
                .delete(move |AxumPath(_key): AxumPath<String>| {
                    let flag = Arc::clone(&s3_deleted_flag);
                    async move {
                        flag.store(true, Ordering::SeqCst);
                        StatusCode::OK
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut reg = bus.load_fade_registry().unwrap();
        let ws_id = FadeWorkspace::canonical_org_workspace_id("inst_b", "org_b");
        let now = Utc::now().to_rfc3339();
        let pair = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        reg.org_pubkeys
            .insert(ws_id.clone(), BASE64_STANDARD.encode(pair.public_key().as_ref()));
        let mut ws = reg.workspaces[0].clone();
        ws.workspace_id = ws_id.clone();
        ws.workspace_type = FadeWorkspaceType::Organization;
        ws.organization_id = Some("org_b".into());
        ws.org_instance_id = Some("inst_b".into());
        ws.display_name = "Org Backup".into();
        ws.org_server_url = Some(format!("http://{addr}"));
        ws.connection_state = FadeConnectionState::ActiveOnline;
        ws.license_state = FadeLicenseState::Active;
        ws.active_member_id = Some("m_b".into());
        ws.device_id = reg.device_id.clone();
        ws.policy_version = 1;
        ws.updated_at = now.clone();
        reg.workspaces.push(ws);
        reg.org_tokens.insert(ws_id.clone(), "tok_b".into());
        reg.member_grants.insert(
            ws_id.clone(),
            FadeOrgMemberGrant {
                member_id: "m_b".into(),
                org_instance_id: "inst_b".into(),
                organization_id: "org_b".into(),
                login_handle: "mem_b".into(),
                display_name: "Member B".into(),
                department_id: None,
                role: FadeOrgRole::Owner,
                status: "active".into(),
                extra_actions: vec![],
                denied_actions: vec![],
                granted_project_ids: vec![],
                export_authorized_project_ids: vec![],
                granted_host_ids: vec![],
                granted_app_ids: vec![],
                authorized_device_ids: vec![reg.device_id.clone()],
                policy_version: 1,
                updated_at: now.clone(),
            },
        );
        reg.device_records.insert(
            ws_id.clone(),
            wpmmcc_protocol::FadeDeviceRecord {
                device_id: reg.device_id.clone(),
                organization_id: "org_b".into(),
                member_id: "m_b".into(),
                device_label: "test-device".into(),
                platform_os: "macos".into(),
                status: "active".into(),
                local_exec_authorized: true,
                offline_lease_allowed: false,
                offline_lease_ttl_hours: 24,
                last_seen_at: now.clone(),
            },
        );
        reg.active_workspace_id = ws_id.clone();
        bus.save_fade_registry(&reg).unwrap();

        let up = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::BackupPlanUpsert {
                    req: BackupPlanUpsertReq {
                        plan_id: None,
                        workspace_id: ws_id.clone(),
                        name: "org-minio".into(),
                        scope: "workspace".into(),
                        target_id: None,
                        project_dir: None,
                        target_provider: BackupProviderKind::Minio,
                        addressing_style: Some("path_style".into()),
                        endpoint: Some(format!("http://{addr}/s3")),
                        bucket_or_root: Some("org-bak".into()),
                        region: Some("us-east-1".into()),
                        prefix: Some("org".into()),
                        access_key_or_user: Some("org_ak".into()),
                        secret_key_or_password: Some("org_sk".into()),
                        encryption_passphrase: None, // forces org_escrow_wrapped!
                        schedule_cron: None,
                        retention_count: Some(5),
                        encrypt: true,
                        enabled: true,
                        storage_mode: None,
                    },
                },
            )
            .await;
        assert!(up.ok, "{:?}", up.error);
        let plan_id = up.data.unwrap()["plan"]["plan_id"].as_str().unwrap().to_string();

        let run = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_dir),
                CommandRequest::BackupPlanRun {
                    req: BackupPlanRunReq {
                        workspace_id: ws_id.clone(),
                        plan_id,
                        note: Some("org-run".into()),
                        encryption_passphrase: None,
                    },
                },
            )
            .await;
        assert!(run.ok, "{:?}", run.error);
        let rdata = run.data.unwrap();
        assert_eq!(rdata["org_escrowed"], true);
        assert_eq!(rdata["encryption_meta"]["key_wrap_kind"], "org_escrow_wrapped");
        assert_eq!(ledger_records.lock().unwrap().len(), 1);

        // Execute 5-step revocation: local v2-state backup-plans.json purged, org backups retained!
        let mut reg_rev = bus.load_fade_registry().unwrap();
        let order = FadeRevocationOrder {
            workspace_id: ws_id.clone(),
            revocation_id: "rev_org_bak".into(),
            org_instance_id: "inst_b".into(),
            organization_id: "org_b".into(),
            member_id: "m_b".into(),
            target_device_id: None,
            trigger: FadeRevocationTrigger::AdminRemoveMember,
            state: FadeRevocationState::PendingDelivery,
            reason: String::new(),
            quarantined_unsynced_bundle: None,
            cleaned_asset_ids: vec![],
            failed_asset_ids: vec![],
            last_failure_reason: None,
            issued_by: "admin".into(),
            issued_at: now.clone(),
            updated_at: now,
        };
        let rev_res = bus.apply_five_step_revocation(&mut reg_rev, order, None).await.unwrap();
        assert_eq!(rev_res.failed_asset_ids, Vec::<String>::new());
        assert!(!s3_deleted.load(Ordering::SeqCst), "revocation must NEVER delete org S3 backups");
        assert_eq!(ledger_records.lock().unwrap().len(), 1);
        assert!(!bus.v2_store_dir_for_ws(&ws_id).unwrap().join("backup-plans.json").exists());

        let _ = fs::remove_dir_all(dir);
    }
}
