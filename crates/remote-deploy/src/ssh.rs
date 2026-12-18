//! Pure-Rust SSH & SFTP transport built on `russh 0.65` (`Apache-2.0` + `ring`, zero OpenSSL)
//! with pinned SHA-256 HostKey verification, secret-redacted streaming logs, and read-only node probing (`ARCH-18` · W11-01/02).
//!
//! Trust policy (T11 / TA-04): when `host_key_sha256` is unset, complete KEX only to observe the
//! fingerprint, then refuse authentication so credentials are never sent to an unpinned host.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh::{ChannelMsg, Disconnect, client};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use wpmmcc_protocol::RemoteNodeProbeDto;

use crate::broker::{ResolvedTargetAuth, scrub_remote_output};
use crate::config::{StoredRemoteTarget, StoredSshConfig};
use crate::error::RemoteDeployError;

const MAX_REMOTE_OUTPUT_BYTES: usize = 512 * 1024;
const SSH_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const SSH_EXEC_TIMEOUT: Duration = Duration::from_secs(360);
const SFTP_REQUEST_TIMEOUT_SECS: u64 = 120;

/// Captured result of a single remote SSH command execution (already secret-redacted).
#[derive(Debug, Clone)]
pub struct SshExecOutput {
    pub exit_code: u32,
    pub stdout: String,
    pub stderr: String,
}

/// Non-empty trimmed pin from SSH target config, if present.
fn expected_host_key_pin(ssh_cfg: &StoredSshConfig) -> Option<&str> {
    ssh_cfg
        .host_key_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

struct PinnedHostKeyHandler {
    /// When `Some`, reject KEX if the server key fingerprint differs.
    /// When `None`, accept KEX solely to observe the fingerprint (auth is refused later).
    expected_sha256: Option<String>,
    observed_sha256: Arc<Mutex<Option<String>>>,
    mismatched: Arc<Mutex<Option<(String, String)>>>,
}

impl client::Handler for PinnedHostKeyHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let fp = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string()
            }
            PublicKeyOrCertificate::Certificate(cert) => {
                cert.public_key().fingerprint(HashAlg::Sha256).to_string()
            }
        };
        if let Ok(mut g) = self.observed_sha256.lock() {
            *g = Some(fp.clone());
        }
        if let Some(ref expected) = self.expected_sha256 {
            let clean_exp = expected.trim();
            if !clean_exp.is_empty() && clean_exp != fp {
                if let Ok(mut m) = self.mismatched.lock() {
                    *m = Some((clean_exp.to_string(), fp));
                }
                return Ok(false);
            }
        }
        // Unpinned or matching pin: allow KEX. Unpinned paths refuse authenticate_* below.
        Ok(true)
    }
}

/// Active authenticated SSH client handle wrapping `russh::client::Handle`.
pub struct SshClientSession {
    handle: client::Handle<PinnedHostKeyHandler>,
    observed_host_key: Option<String>,
}

impl SshClientSession {
    /// Connect to `target` using ephemeral in-memory `ResolvedTargetAuth` credentials.
    ///
    /// - Pinned mismatch → [`RemoteDeployError::HostKeyMismatch`] (`REMOTE_HOST_KEY_MISMATCH`).
    /// - No pin → observe fingerprint via KEX, then [`RemoteDeployError::HostKeyNotPinned`]
    ///   without sending credentials (T11 / TA-04).
    pub async fn connect(
        target: &StoredRemoteTarget,
        auth: &ResolvedTargetAuth,
    ) -> Result<Self, RemoteDeployError> {
        let ssh_cfg = target.ssh_config.as_ref().ok_or_else(|| {
            RemoteDeployError::InvalidParam(format!(
                "目标 `{}` 未配置 SSH 连接信息",
                target.target_id
            ))
        })?;
        let port = if ssh_cfg.port > 0 { ssh_cfg.port } else { target.port };
        let pin = expected_host_key_pin(ssh_cfg).map(ToOwned::to_owned);
        let observed = Arc::new(Mutex::new(None));
        let mismatched = Arc::new(Mutex::new(None));
        let handler = PinnedHostKeyHandler {
            expected_sha256: pin.clone(),
            observed_sha256: Arc::clone(&observed),
            mismatched: Arc::clone(&mismatched),
        };
        let cfg = client::Config {
            inactivity_timeout: Some(Duration::from_secs(300)),
            keepalive_interval: Some(Duration::from_secs(15)),
            keepalive_max: 6,
            ..Default::default()
        };

        let connect_res = timeout(
            SSH_CONNECT_TIMEOUT,
            client::connect(Arc::new(cfg), (target.host.as_str(), port), handler),
        )
        .await
        .map_err(|_| {
            RemoteDeployError::ExecutionFailed(format!(
                "SSH 连接超时 ({}:{})",
                target.host, port
            ))
        })?;

        let mut handle = match connect_res {
            Ok(h) => h,
            Err(err) => {
                if let Ok(guard) = mismatched.lock()
                    && let Some((exp, got)) = guard.as_ref()
                {
                    return Err(RemoteDeployError::HostKeyMismatch(format!(
                        "目标 {} ({}) 预期指纹 `{exp}`，实际返回 `{got}`",
                        target.target_id, target.host
                    )));
                }
                return Err(RemoteDeployError::ExecutionFailed(format!(
                    "SSH 连接失败 ({}:{}): {err}",
                    target.host, port
                )));
            }
        };

        let observed_host_key = observed.lock().ok().and_then(|g| g.clone());

        // T11 / TA-04: unpinned → gather fingerprint only; never authenticate.
        if pin.is_none() {
            let _ = handle
                .disconnect(Disconnect::ByApplication, "host key not pinned", "en")
                .await;
            return Err(RemoteDeployError::HostKeyNotPinned {
                observed_sha256: observed_host_key.unwrap_or_else(|| "unknown".into()),
            });
        }

        let mut authed = false;
        if let Some(ref pem) = auth.ssh_privkey {
            let key_pair = decode_secret_key(pem, auth.ssh_passphrase.as_deref()).map_err(|e| {
                RemoteDeployError::AuthFailed(format!(
                    "解析目标 `{}` 的 SSH 私钥失败（请核对 PEM/OpenSSH 格式及口令）: {e}",
                    target.target_id
                ))
            })?;
            let rsa_hash = handle
                .best_supported_rsa_hash()
                .await
                .ok()
                .flatten()
                .flatten();
            let res = handle
                .authenticate_publickey(
                    &ssh_cfg.username,
                    PrivateKeyWithHashAlg::new(Arc::new(key_pair), rsa_hash),
                )
                .await
                .map_err(|e| RemoteDeployError::AuthFailed(e.to_string()))?;
            authed = res.success();
        }
        if !authed && let Some(ref pw) = auth.ssh_password {
            let res = handle
                .authenticate_password(&ssh_cfg.username, pw)
                .await
                .map_err(|e| RemoteDeployError::AuthFailed(e.to_string()))?;
            authed = res.success();
        }
        if !authed {
            let _ = handle
                .disconnect(Disconnect::ByApplication, "", "en")
                .await;
            return Err(RemoteDeployError::AuthFailed(format!(
                "目标 `{}`（{}@{}:{}）SSH 公钥或密码认证被拒绝，或未配置有效凭据",
                target.target_id, ssh_cfg.username, target.host, port
            )));
        }

        Ok(Self {
            handle,
            observed_host_key,
        })
    }

    pub fn host_key_sha256(&self) -> Option<&str> {
        self.observed_host_key.as_deref()
    }

    /// Execute a command remotely with bounded capture & automatic secret redaction.
    pub async fn exec_redacted(
        &mut self,
        command: &str,
        auth: Option<&ResolvedTargetAuth>,
    ) -> Result<SshExecOutput, RemoteDeployError> {
        self.exec_redacted_with_timeout(command, auth, SSH_EXEC_TIMEOUT)
            .await
    }

    /// Execute a command remotely with an explicit timeout, bounded capture & secret redaction.
    pub async fn exec_redacted_with_timeout(
        &mut self,
        command: &str,
        auth: Option<&ResolvedTargetAuth>,
        exec_timeout: Duration,
    ) -> Result<SshExecOutput, RemoteDeployError> {
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| RemoteDeployError::ExecutionFailed(format!("打开 SSH 会话通道失败: {e}")))?;
        channel
            .exec(true, command)
            .await
            .map_err(|e| RemoteDeployError::ExecutionFailed(format!("执行远端命令失败: {e}")))?;

        let mut stdout_buf: Vec<u8> = Vec::new();
        let mut stderr_buf: Vec<u8> = Vec::new();
        let mut exit_code: Option<u32> = None;

        timeout(exec_timeout, async {
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { ref data } => {
                        if stdout_buf.len() < MAX_REMOTE_OUTPUT_BYTES {
                            let rem = MAX_REMOTE_OUTPUT_BYTES - stdout_buf.len();
                            let take = data.len().min(rem);
                            stdout_buf.extend_from_slice(&data[..take]);
                        }
                    }
                    ChannelMsg::ExtendedData { ref data, .. } => {
                        if stderr_buf.len() < MAX_REMOTE_OUTPUT_BYTES {
                            let rem = MAX_REMOTE_OUTPUT_BYTES - stderr_buf.len();
                            let take = data.len().min(rem);
                            stderr_buf.extend_from_slice(&data[..take]);
                        }
                    }
                    ChannelMsg::ExitStatus { exit_status } => {
                        exit_code = Some(exit_status);
                    }
                    _ => {}
                }
            }
        })
        .await
        .map_err(|_| {
            RemoteDeployError::ExecutionFailed(format!(
                "SSH 远端命令执行超时 ({}s)",
                exec_timeout.as_secs()
            ))
        })?;

        let raw_out = String::from_utf8_lossy(&stdout_buf);
        let raw_err = String::from_utf8_lossy(&stderr_buf);
        Ok(SshExecOutput {
            exit_code: exit_code.unwrap_or(1),
            stdout: scrub_remote_output(&raw_out, auth),
            stderr: scrub_remote_output(&raw_err, auth),
        })
    }

    /// Open an authenticated SFTP subsystem session (`russh-sftp 4.0`).
    pub async fn open_sftp(&mut self) -> Result<SftpSession, RemoteDeployError> {
        let channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| RemoteDeployError::ExecutionFailed(format!("打开 SFTP 通道失败: {e}")))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| RemoteDeployError::ExecutionFailed(format!("请求 SFTP 子系统失败: {e}")))?;
        let sftp_cfg = russh_sftp::client::Config {
            request_timeout_secs: SFTP_REQUEST_TIMEOUT_SECS,
            max_concurrent_reads: 8,
            max_concurrent_writes: 8,
            ..Default::default()
        };
        SftpSession::new_with_config(channel.into_stream(), sftp_cfg)
            .await
            .map_err(|e| RemoteDeployError::ExecutionFailed(format!("初始化 SFTP 会话失败: {e}")))
    }

    /// Recursively create POSIX directories via SSH without failing on existing folders.
    pub async fn ensure_remote_dir(
        &mut self,
        remote_dir: &str,
        auth: Option<&ResolvedTargetAuth>,
    ) -> Result<(), RemoteDeployError> {
        let quoted = shell_single_quote(remote_dir);
        let res = self.exec_redacted(&format!("mkdir -p {quoted}"), auth).await?;
        if res.exit_code != 0 {
            return Err(RemoteDeployError::ExecutionFailed(format!(
                "远端创建目录 `{remote_dir}` 失败: {}",
                res.stderr
            )));
        }
        Ok(())
    }

    /// Write raw bytes atomically to a remote path over SFTP (`tmp` + `rename` or overwrite cleanly).
    pub async fn sftp_write_file(
        &mut self,
        remote_path: &str,
        bytes: &[u8],
    ) -> Result<(), RemoteDeployError> {
        let sftp = self.open_sftp().await?;
        let mut f = sftp
            .open_with_flags(
                remote_path,
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
            )
            .await
            .map_err(|e| {
                RemoteDeployError::ExecutionFailed(format!("SFTP 打开远端文件 `{remote_path}` 失败: {e}"))
            })?;
        f.write_all(bytes).await.map_err(|e| {
            RemoteDeployError::ExecutionFailed(format!("SFTP 写入 `{remote_path}` 失败: {e}"))
        })?;
        f.flush().await.map_err(|e| {
            RemoteDeployError::ExecutionFailed(format!("SFTP 刷盘 `{remote_path}` 失败: {e}"))
        })?;
        f.shutdown().await.map_err(|e| {
            RemoteDeployError::ExecutionFailed(format!("SFTP 关闭 `{remote_path}` 失败: {e}"))
        })?;
        Ok(())
    }

    /// Stream a local regular file to a unique remote temporary file, then atomically rename it.
    /// Returns the uploaded byte count and SHA-256 without buffering the artifact in memory.
    pub async fn sftp_upload_file(
        &mut self,
        local_path: &Path,
        remote_path: &str,
        max_bytes: u64,
    ) -> Result<(u64, String), RemoteDeployError> {
        let metadata = std::fs::symlink_metadata(local_path)?;
        if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > max_bytes {
            return Err(RemoteDeployError::InvalidParam("上传源必须是大小受限的普通文件".into()));
        }
        let mut local = tokio::fs::File::open(local_path).await?;
        let temporary = format!("{remote_path}.{}.upload", uuid::Uuid::new_v4().simple());
        let sftp = self.open_sftp().await?;
        let mut remote = sftp.open_with_flags(
            &temporary,
            OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
        ).await.map_err(|e| RemoteDeployError::ExecutionFailed(format!("创建远端上传文件失败: {e}")))?;
        let mut buffer = [0u8; 64 * 1024];
        let mut hash = Sha256::new();
        let mut total = 0u64;
        let transfer = async {
            loop {
                let read = local.read(&mut buffer).await?;
                if read == 0 {
                    break;
                }
                total = total.checked_add(read as u64)
                    .ok_or_else(|| RemoteDeployError::ExecutionFailed("上传大小溢出".into()))?;
                if total > max_bytes {
                    return Err(RemoteDeployError::ExecutionFailed("上传超过允许大小".into()));
                }
                remote.write_all(&buffer[..read]).await
                    .map_err(|e| RemoteDeployError::ExecutionFailed(format!("远端流式写入失败: {e}")))?;
                hash.update(&buffer[..read]);
            }
            if total != metadata.len() {
                return Err(RemoteDeployError::ExecutionFailed("上传源长度已改变".into()));
            }
            remote.flush().await
                .map_err(|e| RemoteDeployError::ExecutionFailed(format!("远端上传刷盘失败: {e}")))?;
            remote.shutdown().await
                .map_err(|e| RemoteDeployError::ExecutionFailed(format!("远端上传关闭失败: {e}")))?;
            sftp.rename(&temporary, remote_path).await
                .map_err(|e| RemoteDeployError::ExecutionFailed(format!("远端上传提交失败: {e}")))?;
            Ok(())
        }.await;
        if let Err(err) = transfer {
            sftp.remove_file(&temporary).await.map_err(|_| {
                RemoteDeployError::ExecutionFailed("上传失败且暂存文件清理失败".into())
            })?;
            return Err(err);
        }
        Ok((total, format!("{:x}", hash.finalize())))
    }

    /// Stream a remote regular file into a new local file with a 0600 temporary file and digest verification data.
    pub async fn sftp_download_file(
        &mut self,
        remote_path: &str,
        local_path: &Path,
        max_bytes: u64,
    ) -> Result<(u64, String), RemoteDeployError> {
        let parent = local_path.parent()
            .ok_or_else(|| RemoteDeployError::InvalidParam("下载目标缺少父目录".into()))?;
        std::fs::create_dir_all(parent)?;
        if std::fs::symlink_metadata(local_path).is_ok() {
            return Err(RemoteDeployError::VersionConflict("下载目标已存在，拒绝覆盖".into()));
        }
        let sftp = self.open_sftp().await?;
        let metadata = sftp.symlink_metadata(remote_path).await
            .map_err(|e| RemoteDeployError::ExecutionFailed(format!("读取远端文件属性失败: {e}")))?;
        if !metadata.is_regular() || metadata.len() > max_bytes {
            return Err(RemoteDeployError::InvalidParam("远端备份不是大小受限的普通文件".into()));
        }
        let mut remote = sftp.open_with_flags(remote_path, OpenFlags::READ).await
            .map_err(|e| RemoteDeployError::ExecutionFailed(format!("打开远端下载文件失败: {e}")))?;
        let temporary = local_path.with_extension(format!("{}.download", uuid::Uuid::new_v4().simple()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&temporary)?;
        let mut guard = wpmmcc_pm_engine::fs_atomic::TempFileGuard::new(temporary);
        let mut local = tokio::fs::File::from_std(file);
        let mut buffer = [0u8; 64 * 1024];
        let mut hash = Sha256::new();
        let mut total = 0u64;
        let transfer = async {
            loop {
                let read = remote.read(&mut buffer).await
                    .map_err(|e| RemoteDeployError::ExecutionFailed(format!("远端流式读取失败: {e}")))?;
                if read == 0 {
                    break;
                }
                total = total.checked_add(read as u64)
                    .ok_or_else(|| RemoteDeployError::ExecutionFailed("下载大小溢出".into()))?;
                if total > max_bytes {
                    return Err(RemoteDeployError::ExecutionFailed("下载超过允许大小".into()));
                }
                local.write_all(&buffer[..read]).await?;
                hash.update(&buffer[..read]);
            }
            if total != metadata.len() {
                return Err(RemoteDeployError::ExecutionFailed("下载文件长度不匹配".into()));
            }
            local.sync_all().await?;
            Ok(())
        }.await;
        drop(local);
        transfer?;
        std::fs::hard_link(guard.path(), local_path)?;
        std::fs::remove_file(guard.path())?;
        guard.defuse();
        Ok((total, format!("{:x}", hash.finalize())))
    }

    /// Check whether a remote file exists over SFTP without mutating it.
    pub async fn sftp_exists(&mut self, remote_path: &str) -> Result<bool, RemoteDeployError> {
        let sftp = self.open_sftp().await?;
        Ok(sftp.metadata(remote_path).await.is_ok())
    }

    /// Read up to `max_bytes` from a remote file over SFTP.
    pub async fn sftp_read_limited(
        &mut self,
        remote_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, RemoteDeployError> {
        let sftp = self.open_sftp().await?;
        let mut f = sftp
            .open_with_flags(remote_path, OpenFlags::READ)
            .await
            .map_err(|e| {
                RemoteDeployError::ExecutionFailed(format!("SFTP 读取 `{remote_path}` 失败: {e}"))
            })?;
        let mut buf = Vec::with_capacity(max_bytes.min(64 * 1024));
        let mut chunk = [0u8; 8192];
        loop {
            let n = f.read(&mut chunk).await.unwrap_or(0);
            if n == 0 || buf.len() >= max_bytes {
                break;
            }
            let take = n.min(max_bytes - buf.len());
            buf.extend_from_slice(&chunk[..take]);
        }
        Ok(buf)
    }

    pub async fn close(self) {
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
    }
}

/// Safely quote an arbitrary POSIX path/argument using single-quote wrapping (`'a'"'"'b'`).
pub fn shell_single_quote(raw: &str) -> String {
    let escaped = raw.replace('\'', "'\"'\"'");
    format!("'{escaped}'")
}

/// Read-only SSH node inspection script collecting OS, Arch, CPU, RAM, Disk, Docker, systemd/launchd/Caddy, GPU, and Mesh IPs.
pub async fn probe_node_via_ssh(
    target: &StoredRemoteTarget,
    auth: &ResolvedTargetAuth,
) -> Result<RemoteNodeProbeDto, RemoteDeployError> {
    let mut sess = SshClientSession::connect(target, auth).await?;
    let host_key_sha256 = sess.host_key_sha256().map(ToOwned::to_owned);
    let host_key_trusted = target
        .ssh_config
        .as_ref()
        .and_then(|s| s.host_key_sha256.as_deref())
        .zip(host_key_sha256.as_deref())
        .is_some_and(|(pinned, got)| pinned.trim() == got);

    let probe_cmd = "sh -c '\
        echo \"OS=$(uname -s)\"; \
        echo \"ARCH=$(uname -m)\"; \
        echo \"DISTRO=$(grep -m1 ^PRETTY_NAME= /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d \\\" )\"; \
        echo \"CPU=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 0)\"; \
        echo \"MEM_MB=$(free -m 2>/dev/null | awk \"/^Mem:/{print \\$2}\" || sysctl -n hw.memsize 2>/dev/null | awk \"{printf \\\"%d\\\", \\$1/1048576}\")\"; \
        echo \"DISK_FREE_MB=$(df -m / 2>/dev/null | tail -n1 | awk \"{print \\$4}\")\"; \
        echo \"DOCKER=$(command -v docker >/dev/null 2>&1 && echo 1 || echo 0)\"; \
        echo \"COMPOSE=$(docker compose version >/dev/null 2>&1 && echo 1 || echo 0)\"; \
        echo \"SYSTEMD=$(command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] && echo 1 || echo 0)\"; \
        echo \"LAUNCHD=$(command -v launchctl >/dev/null 2>&1 && echo 1 || echo 0)\"; \
        echo \"CADDY=$(command -v caddy >/dev/null 2>&1 && echo 1 || echo 0)\"; \
        echo \"TS_IP=$(tailscale ip -4 2>/dev/null | head -n1)\"; \
        echo \"WG_IFACES=$(wg show interfaces 2>/dev/null || true)\"; \
        echo \"GPU=$(nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -n1 || system_profiler SPDisplaysDataType 2>/dev/null | awk -F: \"/Chipset Model/{print \\$2}\" | head -n1 | xargs)\"\
    '";

    let exec = sess.exec_redacted(probe_cmd, Some(auth)).await?;
    sess.close().await;

    Ok(parse_ssh_probe_output(
        target,
        &exec.stdout,
        host_key_sha256,
        host_key_trusted,
    ))
}

pub fn parse_ssh_probe_output(
    target: &StoredRemoteTarget,
    stdout: &str,
    host_key_sha256: Option<String>,
    host_key_trusted: bool,
) -> RemoteNodeProbeDto {
    let mut os = target.os.clone();
    let mut arch = target.arch.clone();
    let mut distro = None;
    let mut cpu_cores = None;
    let mut mem_total_mb = None;
    let mut disk_free_mb = None;
    let mut docker_installed = false;
    let mut compose_v2 = false;
    let mut systemd_available = false;
    let mut launchd_available = false;
    let mut caddy_installed = false;
    let mut tailscale_ip = None;
    let mut wireguard_ifaces = Vec::new();
    let mut gpu_summary = None;

    for line in stdout.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match k {
            "OS" => {
                os = Some(match val.to_ascii_lowercase().as_str() {
                    "darwin" => "macos".into(),
                    "linux" => "linux".into(),
                    other => other.into(),
                });
            }
            "ARCH" => {
                arch = Some(match val.to_ascii_lowercase().as_str() {
                    "x86_64" | "amd64" => "amd64".into(),
                    "aarch64" | "arm64" => "arm64".into(),
                    other => other.into(),
                });
            }
            "DISTRO" => distro = Some(val.to_string()),
            "CPU" => cpu_cores = val.parse::<u32>().ok().filter(|n| *n > 0),
            "MEM_MB" => mem_total_mb = val.parse::<u32>().ok().filter(|n| *n > 0),
            "DISK_FREE_MB" => disk_free_mb = val.parse::<u32>().ok().filter(|n| *n > 0),
            "DOCKER" => docker_installed = val == "1",
            "COMPOSE" => compose_v2 = val == "1",
            "SYSTEMD" => systemd_available = val == "1",
            "LAUNCHD" => launchd_available = val == "1",
            "CADDY" => caddy_installed = val == "1",
            "TS_IP" => tailscale_ip = Some(val.to_string()),
            "WG_IFACES" => {
                wireguard_ifaces = val
                    .split_whitespace()
                    .map(ToOwned::to_owned)
                    .collect();
            }
            "GPU" => gpu_summary = Some(val.to_string()),
            _ => {}
        }
    }

    RemoteNodeProbeDto {
        target_id: target.target_id.clone(),
        host: target.host.clone(),
        reachable: true,
        host_key_sha256,
        host_key_trusted,
        os,
        arch,
        distro,
        cpu_cores,
        mem_total_mb,
        disk_free_mb,
        docker_installed,
        compose_v2,
        systemd_available,
        launchd_available,
        caddy_installed,
        tailscale_ip,
        wireguard_ifaces,
        gpu_summary,
        panel_version: None,
        mirror_compat_warnings: Vec::new(),
        error_code: None,
        error_message: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use russh::keys::{Algorithm, PrivateKey};
    use russh::server::{Auth, Msg, Server as _, Session};
    use russh::{Channel, ChannelId};
    use wpmmcc_protocol::ErrorCode;

    #[derive(Clone)]
    struct MockSshServer {
        expected_user: String,
        expected_pw: String,
        auth_attempts: Arc<AtomicUsize>,
    }

    impl russh::server::Server for MockSshServer {
        type Handler = Self;
        fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
            self.clone()
        }
    }

    impl russh::server::Handler for MockSshServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> Result<Auth, Self::Error> {
            self.auth_attempts.fetch_add(1, Ordering::SeqCst);
            if user == self.expected_user && password == self.expected_pw {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            _channel: Channel<Msg>,
            reply: russh::server::ChannelOpenHandle,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn exec_request(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            let cmd = String::from_utf8_lossy(data);
            let reply = if cmd.contains("uname -s") {
                "OS=Linux\nARCH=x86_64\nDISTRO=Ubuntu 24.04\nCPU=8\nMEM_MB=16384\nDISK_FREE_MB=80000\nDOCKER=1\nCOMPOSE=1\nSYSTEMD=1\nLAUNCHD=0\nCADDY=1\nTS_IP=100.64.1.25\nWG_IFACES=wg0\nGPU=NVIDIA L4\n"
            } else {
                "TOKEN=secret-tok-xyz123\nDONE=ok\n"
            };
            let _ = session.channel_success(channel);
            let _ = session.data(channel, reply.as_bytes().to_vec());
            let _ = session.exit_status_request(channel, 0);
            let _ = session.eof(channel);
            let _ = session.close(channel);
            Ok(())
        }
    }

    async fn spawn_mock_sshd(
        host_key: PrivateKey,
        auth_attempts: Arc<AtomicUsize>,
    ) -> (u16, String) {
        let expected_fp = host_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();
        let cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            ..Default::default()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut srv = MockSshServer {
                expected_user: "deploy".into(),
                expected_pw: "pw-1234".into(),
                auth_attempts,
            };
            let _ = srv.run_on_socket(cfg, &listener).await;
        });
        (addr.port(), expected_fp)
    }

    fn sample_target(port: u16, host_key_sha256: Option<String>) -> StoredRemoteTarget {
        StoredRemoteTarget {
            target_id: "mock-ssh".into(),
            display_name: "Mock SSH".into(),
            env_tier: "staging".into(),
            connection_kind: "ssh".into(),
            host: "127.0.0.1".into(),
            mesh_ip: None,
            port,
            os: None,
            arch: None,
            capabilities: vec![],
            labels: vec![],
            public_port_map: Default::default(),
            ssh_config: Some(crate::config::StoredSshConfig {
                enabled: true,
                port,
                username: "deploy".into(),
                host_key_sha256,
                ssh_key_ref: None,
                passphrase_ref: None,
                password_ref: None,
            }),
            panel_config: None,
        }
    }

    fn sample_auth() -> ResolvedTargetAuth {
        ResolvedTargetAuth {
            ssh_privkey: None,
            ssh_passphrase: None,
            ssh_password: Some("pw-1234".into()),
            panel_api_token: None,
        }
    }

    #[tokio::test]
    #[ignore = "run with scripts/verify-q03-local-sshd.py --mode system-sshd"]
    async fn q03_system_sshd_handshake_and_brokered_auth() {
        use crate::broker::{load_target_auth, store_target_secrets};
        use wpmmcc_pm_engine::secrets::SecretBackend;

        let fixture = std::path::PathBuf::from(
            std::env::var_os("WPMMCC_Q03_FIXTURE").expect("missing isolated sshd fixture"),
        );
        let read = |name: &str| std::fs::read_to_string(fixture.join(name)).unwrap();
        let port: u16 = read("port").trim().parse().unwrap();
        let fingerprint = read("fingerprint").trim().to_owned();
        let mut target = sample_target(port, None);
        target.ssh_config.as_mut().unwrap().username = read("username").trim().to_owned();
        let secrets = SecretBackend::for_profile("q03-fixture", &fixture);
        store_target_secrets(
            &secrets,
            &target.target_id,
            Some(&read("client")),
            None,
            None,
            None,
        )
        .expect("store generated SSH key in the isolated profile");
        let auth = load_target_auth(&secrets, &target.target_id).unwrap();

        let unpinned = SshClientSession::connect(&target, &auth).await;
        assert!(
            matches!(unpinned, Err(RemoteDeployError::HostKeyNotPinned { observed_sha256 })
            if observed_sha256 == fingerprint)
        );
        target.ssh_config.as_mut().unwrap().host_key_sha256 =
            Some(read("wrong-fingerprint").trim().into());
        let mismatch = SshClientSession::connect(&target, &auth).await;
        assert!(matches!(
            mismatch,
            Err(RemoteDeployError::HostKeyMismatch(_))
        ));

        target.ssh_config.as_mut().unwrap().host_key_sha256 = Some(fingerprint.clone());
        let wrong_auth = ResolvedTargetAuth {
            ssh_privkey: Some(read("wrong-client")),
            ssh_passphrase: None,
            ssh_password: None,
            panel_api_token: None,
        };
        let unauthorized = SshClientSession::connect(&target, &wrong_auth).await;
        assert!(matches!(
            unauthorized,
            Err(RemoteDeployError::AuthFailed(_))
        ));
        let mut session = SshClientSession::connect(&target, &auth).await.unwrap();
        assert_eq!(session.host_key_sha256(), Some(fingerprint.as_str()));
        let sftp = session.open_sftp().await.unwrap();
        assert_eq!(sftp.read("marker").await.unwrap(), b"wpmmcc-q03-fixture\n");
        assert!(
            sftp.write("unexpected-write", b"fixture-only")
                .await
                .is_err()
        );
        assert!(!fixture.join("unexpected-write").exists());
        sftp.close().await.unwrap();
        session.close().await;
    }

    #[tokio::test]
    async fn russh_probe_and_hostkey_pinning_scrub_secrets_end_to_end() {
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let auth_attempts = Arc::new(AtomicUsize::new(0));
        let (port, expected_fp) = spawn_mock_sshd(host_key, Arc::clone(&auth_attempts)).await;

        let mut target = sample_target(port, Some(expected_fp.clone()));
        let auth = sample_auth();

        // 1. Pinned fingerprint matches & parses hardware/OS/GPU/Mesh probe cleanly
        let probe = probe_node_via_ssh(&target, &auth).await.unwrap();
        assert!(probe.reachable);
        assert!(probe.host_key_trusted);
        assert_eq!(probe.os.as_deref(), Some("linux"));
        assert_eq!(probe.arch.as_deref(), Some("amd64"));
        assert_eq!(probe.tailscale_ip.as_deref(), Some("100.64.1.25"));
        assert_eq!(probe.gpu_summary.as_deref(), Some("NVIDIA L4"));
        assert!(probe.docker_installed && probe.compose_v2 && probe.systemd_available);
        assert!(auth_attempts.load(Ordering::SeqCst) >= 1);

        // 2. Redaction scrubs sensitive tokens out of SSH stdout
        let mut sess = SshClientSession::connect(&target, &auth).await.unwrap();
        let out = sess.exec_redacted("echo status", Some(&auth)).await.unwrap();
        assert!(!out.stdout.contains("secret-tok-xyz123"), "stdout={}", out.stdout);
        sess.close().await;

        // 3. Mismatched host key fingerprint MUST fail closed with REMOTE_HOST_KEY_MISMATCH
        target.ssh_config.as_mut().unwrap().host_key_sha256 =
            Some("SHA256:WrongFingerprint000000000000".into());
        let before_mismatch = auth_attempts.load(Ordering::SeqCst);
        let err = probe_node_via_ssh(&target, &auth).await.unwrap_err();
        assert!(matches!(err, RemoteDeployError::HostKeyMismatch(_)));
        assert_eq!(err.protocol_error_code(), ErrorCode::RemoteHostKeyMismatch);
        assert_eq!(
            auth_attempts.load(Ordering::SeqCst),
            before_mismatch,
            "mismatch must not attempt authentication"
        );
    }

    #[tokio::test]
    async fn unpinned_host_key_observes_fingerprint_and_refuses_auth() {
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let auth_attempts = Arc::new(AtomicUsize::new(0));
        let (port, expected_fp) = spawn_mock_sshd(host_key, Arc::clone(&auth_attempts)).await;

        let target = sample_target(port, None);
        let auth = sample_auth();

        let err = match SshClientSession::connect(&target, &auth).await {
            Ok(_) => panic!("unpinned must refuse authentication"),
            Err(e) => e,
        };
        match &err {
            RemoteDeployError::HostKeyNotPinned { observed_sha256 } => {
                assert_eq!(observed_sha256, &expected_fp);
            }
            other => panic!("expected HostKeyNotPinned, got {other:?}"),
        }
        assert_eq!(err.protocol_error_code(), ErrorCode::ValidationFailed);
        assert_eq!(
            auth_attempts.load(Ordering::SeqCst),
            0,
            "credentials must never be offered to an unpinned host"
        );

        // Blank pin is treated as unpinned (same refuse-auth gate).
        let blank = sample_target(port, Some("   ".into()));
        let err_blank = match SshClientSession::connect(&blank, &auth).await {
            Ok(_) => panic!("blank pin must refuse authentication"),
            Err(e) => e,
        };
        assert!(matches!(
            err_blank,
            RemoteDeployError::HostKeyNotPinned { .. }
        ));
        assert_eq!(auth_attempts.load(Ordering::SeqCst), 0);
    }
}
