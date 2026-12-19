//! Pure-Rust SSH reverse tunnel (`russh` `tcpip_forward`) & Cloudflare `cloudflared` helper (Phase 2D Decision #15).
//!
//! Security & Lifecycle invariants:
//! - Every SSH reverse tunnel verifies `host_key_sha256` against the pinned fingerprint before authentication.
//! - Unpinned or mismatched hosts fail closed (`HostKeyNotPinned` / `HostKeyMismatch`) with zero credential leakage.
//! - Active reverse tunnels are tracked in `ReverseTunnelRegistry` keyed by `route_id` & `workspace_id`,
//!   enabling immediate `cancel_tcpip_forward` + session disconnect upon member/device revocation.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh::{Channel, Disconnect, client};
use tokio::io::copy_bidirectional;
use tokio::net::TcpStream;
use tokio::sync::{Mutex, RwLock, oneshot};
use tokio::time::timeout;

use crate::broker::ResolvedTargetAuth;
use crate::config::{StoredRemoteTarget, StoredSshConfig};
use crate::error::RemoteDeployError;

const SSH_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);

fn expected_host_key_pin(ssh_cfg: &StoredSshConfig) -> Option<&str> {
    ssh_cfg
        .host_key_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Parse `http(s)://host:port[/...]` or `host:port` into `(host, port)`.
pub fn parse_local_target_host_port(raw: &str) -> Result<(String, u16), RemoteDeployError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RemoteDeployError::InvalidParam(
            "本地目标服务地址不能为空".into(),
        ));
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("ws://"))
        .or_else(|| trimmed.strip_prefix("wss://"))
        .unwrap_or(trimmed);
    let host_port = without_scheme
        .split('/')
        .next()
        .unwrap_or(without_scheme)
        .trim();
    if let Some((host, port_str)) = host_port.rsplit_once(':') {
        let port: u16 = port_str.parse().map_err(|_| {
            RemoteDeployError::InvalidParam(format!(
                "无法解析本地目标端口 `{port_str}` (来自 `{raw}`)"
            ))
        })?;
        if host.is_empty() || port == 0 {
            return Err(RemoteDeployError::InvalidParam(format!(
                "非法的本地目标地址 `{raw}`"
            )));
        }
        return Ok((host.to_string(), port));
    }
    if trimmed.starts_with("https://") {
        Ok((host_port.to_string(), 443))
    } else if trimmed.starts_with("http://") {
        Ok((host_port.to_string(), 80))
    } else {
        Err(RemoteDeployError::InvalidParam(format!(
            "本地目标地址缺少端口: `{raw}`"
        )))
    }
}

/// Locate a host-installed `cloudflared` binary on `PATH` (if present).
pub fn cloudflared_available() -> Option<PathBuf> {
    let bin_name = if cfg!(windows) {
        "cloudflared.exe"
    } else {
        "cloudflared"
    };
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

type ForwardTargetMap = Arc<RwLock<HashMap<u32, (String, u16)>>>;

struct ReverseTunnelHandler {
    expected_sha256: Option<String>,
    observed_sha256: Arc<StdMutex<Option<String>>>,
    mismatched: Arc<StdMutex<Option<(String, String)>>>,
    forwards: ForwardTargetMap,
    fallback_target: (String, u16),
}

impl client::Handler for ReverseTunnelHandler {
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
        Ok(true)
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        _connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        let target = {
            let guard = self.forwards.read().await;
            guard
                .get(&connected_port)
                .cloned()
                .unwrap_or_else(|| self.fallback_target.clone())
        };
        tokio::spawn(async move {
            if let Ok(mut local_tcp) = TcpStream::connect((target.0.as_str(), target.1)).await {
                let mut ch_stream = channel.into_stream();
                let _ = copy_bidirectional(&mut ch_stream, &mut local_tcp).await;
            }
        });
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct ReverseTunnelInfo {
    pub route_id: String,
    pub workspace_id: String,
    pub target_host_id: String,
    pub tunnel_domain: String,
    pub remote_bind_port: u16,
    pub local_target: String,
}

struct ActiveReverseTunnel {
    info: ReverseTunnelInfo,
    handle: Arc<Mutex<Option<client::Handle<ReverseTunnelHandler>>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

/// Process-local registry of active `russh` reverse tunnels for clean management & revocation teardown.
#[derive(Clone, Default)]
pub struct ReverseTunnelRegistry {
    inner: Arc<RwLock<HashMap<String, ActiveReverseTunnel>>>,
}

impl ReverseTunnelRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Open a pinned SSH reverse tunnel (`tcpip_forward` on `127.0.0.1:<requested_port>`) forwarding
    /// incoming remote connections to `local_target_url`. Returns the bound remote port.
    #[allow(clippy::too_many_arguments)]
    pub async fn open_reverse_tunnel(
        &self,
        route_id: &str,
        workspace_id: &str,
        target: &StoredRemoteTarget,
        auth: &ResolvedTargetAuth,
        tunnel_domain: &str,
        requested_remote_port: u16,
        local_target_url: &str,
    ) -> Result<ReverseTunnelInfo, RemoteDeployError> {
        let (local_host, local_port) = parse_local_target_host_port(local_target_url)?;
        let ssh_cfg = target.ssh_config.as_ref().ok_or_else(|| {
            RemoteDeployError::InvalidParam(format!(
                "目标 `{}` 未配置 SSH 连接信息",
                target.target_id
            ))
        })?;
        let ssh_port = if ssh_cfg.port > 0 {
            ssh_cfg.port
        } else {
            target.port
        };
        let pin = expected_host_key_pin(ssh_cfg).map(ToOwned::to_owned);
        let observed = Arc::new(StdMutex::new(None));
        let mismatched = Arc::new(StdMutex::new(None));
        let forwards: ForwardTargetMap = Arc::new(RwLock::new(HashMap::new()));

        let handler = ReverseTunnelHandler {
            expected_sha256: pin.clone(),
            observed_sha256: Arc::clone(&observed),
            mismatched: Arc::clone(&mismatched),
            forwards: Arc::clone(&forwards),
            fallback_target: (local_host.clone(), local_port),
        };
        let cfg = client::Config {
            inactivity_timeout: Some(Duration::from_secs(3600)),
            keepalive_interval: Some(Duration::from_secs(15)),
            keepalive_max: 6,
            ..Default::default()
        };

        let connect_res = timeout(
            SSH_CONNECT_TIMEOUT,
            client::connect(Arc::new(cfg), (target.host.as_str(), ssh_port), handler),
        )
        .await
        .map_err(|_| {
            RemoteDeployError::ExecutionFailed(format!(
                "SSH 反向隧道连接超时 ({}:{})",
                target.host, ssh_port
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
                    "SSH 反向隧道连接失败 ({}:{}): {err}",
                    target.host, ssh_port
                )));
            }
        };

        if pin.is_none() {
            let observed_fp = observed
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or_else(|| "unknown".into());
            let _ = handle
                .disconnect(Disconnect::ByApplication, "host key not pinned", "en")
                .await;
            return Err(RemoteDeployError::HostKeyNotPinned {
                observed_sha256: observed_fp,
            });
        }

        let mut authed = false;
        if let Some(ref pem) = auth.ssh_privkey {
            let key_pair = decode_secret_key(pem, auth.ssh_passphrase.as_deref()).map_err(|e| {
                RemoteDeployError::AuthFailed(format!(
                    "解析目标 `{}` 的 SSH 私钥失败: {e}",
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
            let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
            return Err(RemoteDeployError::AuthFailed(format!(
                "目标 `{}`（{}@{}:{}）SSH 认证被拒绝",
                target.target_id, ssh_cfg.username, target.host, ssh_port
            )));
        }

        let bound_port_u32 = handle
            .tcpip_forward("127.0.0.1", u32::from(requested_remote_port))
            .await
            .map_err(|e| {
                RemoteDeployError::ExecutionFailed(format!(
                    "远端主机拒绝建立 SSH 反向转发端口 (127.0.0.1:{requested_remote_port}): {e}"
                ))
            })?;
        // Per RFC 4254 §7.1, OpenSSH sshd replies with an empty SSH_MSG_REQUEST_SUCCESS
        // when `requested_remote_port != 0`, causing `russh` to return `Ok(0)`.
        let effective_port = if bound_port_u32 == 0 && requested_remote_port != 0 {
            u32::from(requested_remote_port)
        } else {
            bound_port_u32
        };
        let bound_port = u16::try_from(effective_port).map_err(|_| {
            RemoteDeployError::ExecutionFailed(format!(
                "远端返回超出 u16 范围的转发端口: {effective_port}"
            ))
        })?;
        if bound_port == 0 {
            let _ = handle
                .disconnect(Disconnect::ByApplication, "invalid remote bind port 0", "en")
                .await;
            return Err(RemoteDeployError::ExecutionFailed(
                "远端主机未能分配有效的 SSH 反向转发端口 (port=0)".into(),
            ));
        }
        forwards
            .write()
            .await
            .insert(effective_port, (local_host, local_port));

        // Tear down any previous handle for the same `route_id`.
        let _ = self.close_route(route_id).await;

        let info = ReverseTunnelInfo {
            route_id: route_id.to_string(),
            workspace_id: workspace_id.to_string(),
            target_host_id: target.target_id.clone(),
            tunnel_domain: tunnel_domain.to_string(),
            remote_bind_port: bound_port,
            local_target: local_target_url.to_string(),
        };

        let shared_handle = Arc::new(Mutex::new(Some(handle)));
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let watch_handle = Arc::clone(&shared_handle);
        let port_copy = effective_port;
        tokio::spawn(async move {
            let _ = shutdown_rx.await;
            if let Some(h) = watch_handle.lock().await.take() {
                let _ = h.cancel_tcpip_forward("127.0.0.1", port_copy).await;
                let _ = h
                    .disconnect(Disconnect::ByApplication, "tunnel closed", "en")
                    .await;
            }
        });

        self.inner.write().await.insert(
            route_id.to_string(),
            ActiveReverseTunnel {
                info: info.clone(),
                handle: shared_handle,
                shutdown_tx: Some(shutdown_tx),
            },
        );
        Ok(info)
    }

    /// Close a specific reverse tunnel by `route_id`, cancelling `tcpip_forward` and disconnecting SSH.
    pub async fn close_route(&self, route_id: &str) -> bool {
        let entry = self.inner.write().await.remove(route_id);
        if let Some(mut active) = entry {
            if let Some(tx) = active.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(h) = active.handle.lock().await.take() {
                let _ = h
                    .cancel_tcpip_forward("127.0.0.1", u32::from(active.info.remote_bind_port))
                    .await;
                let _ = h
                    .disconnect(Disconnect::ByApplication, "route closed", "en")
                    .await;
            }
            true
        } else {
            false
        }
    }

    /// Immediately tear down every active SSH reverse tunnel belonging to `workspace_id` (revocation cleanup).
    pub async fn close_workspace_tunnels(&self, workspace_id: &str) -> Vec<ReverseTunnelInfo> {
        let route_ids: Vec<String> = {
            let guard = self.inner.read().await;
            guard
                .iter()
                .filter(|(_, v)| v.info.workspace_id == workspace_id)
                .map(|(k, _)| k.clone())
                .collect()
        };
        let mut closed = Vec::with_capacity(route_ids.len());
        for rid in route_ids {
            if let Some(mut active) = self.inner.write().await.remove(&rid) {
                let info = active.info.clone();
                if let Some(tx) = active.shutdown_tx.take() {
                    let _ = tx.send(());
                }
                if let Some(h) = active.handle.lock().await.take() {
                    let _ = h
                        .cancel_tcpip_forward("127.0.0.1", u32::from(info.remote_bind_port))
                        .await;
                    let _ = h
                        .disconnect(Disconnect::ByApplication, "workspace revoked", "en")
                        .await;
                }
                closed.push(info);
            }
        }
        closed
    }

    /// List all currently active reverse tunnels (safe metadata only).
    pub async fn list_active(&self) -> Vec<ReverseTunnelInfo> {
        self.inner
            .read()
            .await
            .values()
            .map(|v| v.info.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use russh::keys::{Algorithm, PrivateKey};
    use russh::server::{Auth, Server as _, Session};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    type BoundPortSender = Arc<StdMutex<Option<oneshot::Sender<(russh::server::Handle, u32)>>>>;

    #[derive(Clone)]
    struct ReverseMockSshServer {
        forward_requested: Arc<AtomicBool>,
        forward_cancelled: Arc<AtomicBool>,
        cancelled_port: Arc<StdMutex<Option<u32>>>,
        return_zero_for_nonzero_port: bool,
        bound_port_tx: BoundPortSender,
    }

    impl russh::server::Handler for ReverseMockSshServer {
        type Error = russh::Error;

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
            if user == "deploy" && password == "pw-rev" {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn tcpip_forward(
            &mut self,
            address: &str,
            port: &mut u32,
            session: &mut Session,
        ) -> Result<bool, Self::Error> {
            if address != "127.0.0.1" {
                return Ok(false);
            }
            let chosen = if *port == 0 {
                *port = 28443;
                28443
            } else {
                let req = *port;
                if self.return_zero_for_nonzero_port {
                    *port = 0;
                }
                req
            };
            self.forward_requested.store(true, Ordering::SeqCst);
            let handle = session.handle();
            if let Ok(mut g) = self.bound_port_tx.lock()
                && let Some(tx) = g.take()
            {
                let _ = tx.send((handle, chosen));
            }
            Ok(true)
        }

        async fn cancel_tcpip_forward(
            &mut self,
            _address: &str,
            port: u32,
            _session: &mut Session,
        ) -> Result<bool, Self::Error> {
            if let Ok(mut g) = self.cancelled_port.lock() {
                *g = Some(port);
            }
            self.forward_cancelled.store(true, Ordering::SeqCst);
            Ok(true)
        }
    }

    impl russh::server::Server for ReverseMockSshServer {
        type Handler = Self;

        fn new_client(&mut self, _peer_addr: Option<std::net::SocketAddr>) -> Self::Handler {
            self.clone()
        }
    }

    #[tokio::test]
    async fn reverse_tunnel_opens_forwards_bytes_and_tears_down_on_workspace_revoke() {
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = sock.read(&mut buf).await {
                    let _ = sock.write_all(&buf[..n]).await;
                }
            }
        });

        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let fp = host_key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let ssh_cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            ..Default::default()
        });
        let ssh_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_port = ssh_listener.local_addr().unwrap().port();

        let forward_requested = Arc::new(AtomicBool::new(false));
        let forward_cancelled = Arc::new(AtomicBool::new(false));
        let cancelled_port = Arc::new(StdMutex::new(None));
        let (srv_handle_tx, srv_handle_rx) = oneshot::channel();
        let mut srv = ReverseMockSshServer {
            forward_requested: Arc::clone(&forward_requested),
            forward_cancelled: Arc::clone(&forward_cancelled),
            cancelled_port: Arc::clone(&cancelled_port),
            return_zero_for_nonzero_port: false,
            bound_port_tx: Arc::new(StdMutex::new(Some(srv_handle_tx))),
        };
        tokio::spawn(async move {
            let _ = srv.run_on_socket(ssh_cfg, &ssh_listener).await;
        });

        let target = StoredRemoteTarget {
            target_id: "srv-rev".into(),
            display_name: "Rev SSH".into(),
            env_tier: "staging".into(),
            connection_kind: "ssh".into(),
            host: "127.0.0.1".into(),
            mesh_ip: None,
            port: ssh_port,
            os: None,
            arch: None,
            capabilities: vec![],
            labels: vec![],
            public_port_map: Default::default(),
            ssh_config: Some(StoredSshConfig {
                enabled: true,
                port: ssh_port,
                username: "deploy".into(),
                host_key_sha256: Some(fp),
                ssh_key_ref: None,
                passphrase_ref: None,
                password_ref: None,
            }),
            panel_config: None,
        };
        let auth = ResolvedTargetAuth {
            ssh_privkey: None,
            ssh_passphrase: None,
            ssh_password: Some("pw-rev".into()),
            panel_api_token: None,
        };

        let reg = ReverseTunnelRegistry::new();
        let info = reg
            .open_reverse_tunnel(
                "tun_1",
                "org_ws_1",
                &target,
                &auth,
                "svc.example.com",
                0,
                &format!("http://127.0.0.1:{echo_port}"),
            )
            .await
            .expect("reverse tunnel must establish cleanly");
        assert!(forward_requested.load(Ordering::SeqCst));
        assert_eq!(info.remote_bind_port, 28443);

        let (srv_handle, bound_port) = srv_handle_rx.await.unwrap();
        let fwd_ch = srv_handle
            .channel_open_forwarded_tcpip("127.0.0.1", bound_port, "127.0.0.1", 51234)
            .await
            .expect("server forwarded-tcpip channel must open");
        let mut stream = fwd_ch.into_stream();
        stream.write_all(b"ping-2d-tunnel").await.unwrap();
        let mut resp = [0u8; 14];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ping-2d-tunnel");

        let closed = reg.close_workspace_tunnels("org_ws_1").await;
        assert_eq!(closed.len(), 1);
        assert!(reg.list_active().await.is_empty());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(forward_cancelled.load(Ordering::SeqCst));
        assert_eq!(*cancelled_port.lock().unwrap(), Some(28443));
    }

    #[tokio::test]
    async fn reverse_tunnel_uses_requested_port_when_server_returns_zero_per_rfc4254() {
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = sock.read(&mut buf).await {
                    let _ = sock.write_all(&buf[..n]).await;
                }
            }
        });

        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let fp = host_key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let ssh_cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            ..Default::default()
        });
        let ssh_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_port = ssh_listener.local_addr().unwrap().port();

        let forward_requested = Arc::new(AtomicBool::new(false));
        let forward_cancelled = Arc::new(AtomicBool::new(false));
        let cancelled_port = Arc::new(StdMutex::new(None));
        let (srv_handle_tx, srv_handle_rx) = oneshot::channel();
        let mut srv = ReverseMockSshServer {
            forward_requested: Arc::clone(&forward_requested),
            forward_cancelled: Arc::clone(&forward_cancelled),
            cancelled_port: Arc::clone(&cancelled_port),
            return_zero_for_nonzero_port: true,
            bound_port_tx: Arc::new(StdMutex::new(Some(srv_handle_tx))),
        };
        tokio::spawn(async move {
            let _ = srv.run_on_socket(ssh_cfg, &ssh_listener).await;
        });

        let target = StoredRemoteTarget {
            target_id: "srv-rev-rfc".into(),
            display_name: "Rev SSH RFC4254".into(),
            env_tier: "staging".into(),
            connection_kind: "ssh".into(),
            host: "127.0.0.1".into(),
            mesh_ip: None,
            port: ssh_port,
            os: None,
            arch: None,
            capabilities: vec![],
            labels: vec![],
            public_port_map: Default::default(),
            ssh_config: Some(StoredSshConfig {
                enabled: true,
                port: ssh_port,
                username: "deploy".into(),
                host_key_sha256: Some(fp),
                ssh_key_ref: None,
                passphrase_ref: None,
                password_ref: None,
            }),
            panel_config: None,
        };
        let auth = ResolvedTargetAuth {
            ssh_privkey: None,
            ssh_passphrase: None,
            ssh_password: Some("pw-rev".into()),
            panel_api_token: None,
        };

        let reg = ReverseTunnelRegistry::new();
        let info = reg
            .open_reverse_tunnel(
                "tun_rfc",
                "org_ws_rfc",
                &target,
                &auth,
                "svc-rfc.example.com",
                19305,
                &format!("http://127.0.0.1:{echo_port}"),
            )
            .await
            .expect("reverse tunnel must establish cleanly when sshd replies with 0");
        assert!(forward_requested.load(Ordering::SeqCst));
        assert_eq!(info.remote_bind_port, 19305);
        assert_eq!(
            reg.list_active().await.first().map(|r| r.remote_bind_port),
            Some(19305)
        );

        let (srv_handle, chosen_port) = srv_handle_rx.await.unwrap();
        assert_eq!(chosen_port, 19305);
        let fwd_ch = srv_handle
            .channel_open_forwarded_tcpip("127.0.0.1", 19305, "127.0.0.1", 51235)
            .await
            .expect("server forwarded-tcpip channel must open");
        let mut stream = fwd_ch.into_stream();
        stream.write_all(b"ping-rfc-19305").await.unwrap();
        let mut resp = [0u8; 14];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ping-rfc-19305");

        assert!(reg.close_route("tun_rfc").await);
        assert!(reg.list_active().await.is_empty());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(forward_cancelled.load(Ordering::SeqCst));
        assert_eq!(*cancelled_port.lock().unwrap(), Some(19305));
    }

    #[test]
    fn parse_local_target_handles_urls_and_host_port() {
        assert_eq!(
            parse_local_target_host_port("http://127.0.0.1:8080/api").unwrap(),
            ("127.0.0.1".into(), 8080)
        );
        assert_eq!(
            parse_local_target_host_port("localhost:3000").unwrap(),
            ("localhost".into(), 3000)
        );
        assert!(parse_local_target_host_port("invalid-no-port").is_err());
    }
}
