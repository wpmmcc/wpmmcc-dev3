//! Mainland-first smart remote container image pull & client-assisted SSH/SFTP cross-arch relay (`R1` / `R08`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use wpmmcc_env_providers::process_mgr::{detect_binary_in_path, sanitize_std_child_env};
use wpmmcc_pm_engine::fs_atomic::TempFileGuard;
use wpmmcc_runtime_mgr::{
    ContainerImagePullCandidate, MirrorHealthState, MirrorOutcome, MirrorsManifest,
    classify_container_pull_failure_is_not_found, load_mirror_health, load_mirrors_manifest,
    normalize_mirror_preset, record_mirror_outcome, resolve_container_image_pull_candidates,
    resolve_effective_region_with_source,
};

use crate::broker::ResolvedTargetAuth;
use crate::config::StoredRemoteTarget;
use crate::error::RemoteDeployError;
use crate::ssh::{SshClientSession, shell_single_quote};

/// Maximum relay archive size uploaded to remote target over SFTP (2 GiB).
pub const MAX_RELAY_IMAGE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Bounded timeout (>= 900s) for large remote `docker pull` and `docker load` transfers.
pub const REMOTE_IMAGE_PULL_TIMEOUT: Duration = Duration::from_secs(900);
const REMOTE_INSPECT_TIMEOUT: Duration = Duration::from_secs(20);
const LOCAL_RELAY_PULL_TIMEOUT: Duration = Duration::from_secs(900);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteImagePullOutcome {
    pub image: String,
    pub cached: bool,
    pub source: String,
    pub pulled_from: Option<String>,
    pub mirror_host: Option<String>,
    pub relayed_from_client: bool,
}

fn normalize_oci_platform(raw: &str) -> String {
    let clean = raw.trim().to_ascii_lowercase();
    let (os, arch) = match clean.split_once('/') {
        Some((o, a)) => (o.trim(), a.trim()),
        None => ("linux", clean.as_str()),
    };
    let norm_os = match os {
        "darwin" => "darwin",
        _ => "linux",
    };
    let norm_arch = match arch {
        "x86_64" | "amd64" => "amd64",
        "aarch64" | "arm64" | "arm64/v8" => "arm64",
        other => other,
    };
    format!("{norm_os}/{norm_arch}")
}

fn validate_image_ref_safe(raw: &str) -> Result<String, RemoteDeployError> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 256
        || clean.bytes().any(|b| {
            !(b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'-' | b'_' | b'/' | b':' | b'@'))
        })
    {
        return Err(RemoteDeployError::InvalidParam(format!(
            "容器镜像引用包含非法字符或超长: `{raw}`"
        )));
    }
    Ok(clean.to_string())
}

fn parse_registry_and_repo(canonical: &str) -> (String, String) {
    let without_digest = canonical.split_once('@').map(|(a, _)| a).unwrap_or(canonical);
    let (name_part, suffix) = match without_digest.rsplit_once('/') {
        Some((dir, last)) => match last.split_once(':') {
            Some((n, t)) => (format!("{dir}/{n}"), format!(":{t}")),
            None => (without_digest.to_string(), ":latest".to_string()),
        },
        None => match without_digest.split_once(':') {
            Some((n, t)) => (n.to_string(), format!(":{t}")),
            None => (without_digest.to_string(), ":latest".to_string()),
        },
    };
    let digest_part = canonical
        .split_once('@')
        .map(|(_, d)| format!("@{d}"))
        .unwrap_or_default();
    let full_suffix = if digest_part.is_empty() {
        suffix
    } else if without_digest == canonical {
        digest_part
    } else {
        format!("{suffix}{digest_part}")
    };

    match name_part.split_once('/') {
        None => ("docker.io".to_string(), format!("library/{name_part}{full_suffix}")),
        Some((first, rest)) => {
            if first.contains('.') || first.contains(':') || first.eq_ignore_ascii_case("localhost")
            {
                let lower = first.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "docker.io" | "index.docker.io" | "registry-1.docker.io"
                ) {
                    if !rest.contains('/') {
                        ("docker.io".to_string(), format!("library/{rest}{full_suffix}"))
                    } else {
                        ("docker.io".to_string(), format!("{rest}{full_suffix}"))
                    }
                } else {
                    (lower, format!("{rest}{full_suffix}"))
                }
            } else {
                ("docker.io".to_string(), format!("{name_part}{full_suffix}"))
            }
        }
    }
}

fn sanitize_mirror_endpoint(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains(char::is_whitespace)
        || trimmed.contains([';', '|', '&', '$', '`', '\'', '"', '<', '>', '\\', '\0'])
    {
        return None;
    }
    let (scheme, host) = if let Some(rest) = trimmed.strip_prefix("http://") {
        ("http", rest)
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        ("https", rest)
    } else {
        let guess = if trimmed.starts_with("127.")
            || trimmed.starts_with("10.")
            || trimmed.starts_with("192.168.")
            || trimmed.starts_with("172.")
            || trimmed.starts_with("localhost")
            || trimmed.contains(':')
        {
            "http"
        } else {
            "https"
        };
        (guess, trimmed)
    };
    let host_clean = host.trim_end_matches('/');
    if host_clean.is_empty() || host_clean.contains('/') {
        return None;
    }
    Some((format!("{scheme}://{host_clean}"), host_clean.to_string()))
}

async fn resolve_remote_oci_platform(
    session: &mut SshClientSession,
    target: &StoredRemoteTarget,
    auth: &ResolvedTargetAuth,
) -> Result<String, RemoteDeployError> {
    if let (Some(os), Some(arch)) = (
        target.os.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        target.arch.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        return Ok(normalize_oci_platform(&format!("{os}/{arch}")));
    }
    let out = session
        .exec_redacted_with_timeout(
            "sh -c 'echo \"$(uname -s)/$(uname -m)\"'",
            Some(auth),
            REMOTE_INSPECT_TIMEOUT,
        )
        .await?;
    if out.exit_code != 0 || out.stdout.trim().is_empty() {
        return Err(RemoteDeployError::ExecutionFailed(format!(
            "探测远端目标 `{}` OS/架构失败: {}",
            target.target_id,
            out.stderr.trim()
        )));
    }
    Ok(normalize_oci_platform(&out.stdout))
}

async fn remote_image_cached_for_platform(
    session: &mut SshClientSession,
    auth: &ResolvedTargetAuth,
    image: &str,
    expected_platform: &str,
) -> Result<bool, RemoteDeployError> {
    let cmd = format!(
        "docker image inspect --format '{{{{.Os}}}}/{{{{.Architecture}}}}' {}",
        shell_single_quote(image)
    );
    let out = session
        .exec_redacted_with_timeout(&cmd, Some(auth), REMOTE_INSPECT_TIMEOUT)
        .await?;
    if out.exit_code == 0 {
        let observed = normalize_oci_platform(&out.stdout);
        return Ok(observed == expected_platform);
    }
    let combined = format!("{}{}", out.stdout, out.stderr).to_ascii_lowercase();
    if combined.contains("cannot connect to the docker daemon")
        || combined.contains("is the docker daemon running")
        || combined.contains("docker: not found")
        || combined.contains("command not found")
    {
        return Err(RemoteDeployError::DockerMissing(format!(
            "远端 Docker daemon 不可用，无法检查镜像 `{image}`: {}",
            out.stderr.trim()
        )));
    }
    Ok(false)
}

async fn remote_has_curl(session: &mut SshClientSession, auth: &ResolvedTargetAuth) -> bool {
    session
        .exec_redacted_with_timeout("command -v curl >/dev/null 2>&1", Some(auth), REMOTE_INSPECT_TIMEOUT)
        .await
        .is_ok_and(|o| o.exit_code == 0)
}

async fn remote_probe_v2(
    session: &mut SshClientSession,
    auth: &ResolvedTargetAuth,
    base_url: &str,
) -> bool {
    let v2 = format!("{}/v2/", base_url.trim_end_matches('/'));
    let cmd = format!(
        "curl -sS -4 --connect-timeout 3 --max-time 4 -o /dev/null -w '%{{http_code}}' {} || curl -sS --connect-timeout 3 --max-time 4 -o /dev/null -w '%{{http_code}}' {} || true",
        shell_single_quote(&v2),
        shell_single_quote(&v2)
    );
    let Ok(out) = session
        .exec_redacted_with_timeout(&cmd, Some(auth), REMOTE_INSPECT_TIMEOUT)
        .await
    else {
        return false;
    };
    let code = out.stdout.trim();
    // HTTP 200 (open / mirror) and HTTP 401 (bearer auth challenge) both prove registry /v2/ reachability.
    code == "200" || code == "401"
}

fn mirror_v2_base_url(host: &str, intranet_scheme_map: &BTreeMap<String, String>) -> String {
    if let Some(base) = intranet_scheme_map.get(host) {
        return base.clone();
    }
    if host.starts_with("127.")
        || host.starts_with("10.")
        || host.starts_with("192.168.")
        || host.starts_with("172.")
        || host.starts_with("localhost")
        || host.contains(':')
    {
        format!("http://{host}")
    } else {
        format!("https://{host}")
    }
}

async fn remote_detect_daemon_intranet_mirrors(
    session: &mut SshClientSession,
    auth: &ResolvedTargetAuth,
) -> Vec<(String, String)> {
    let Ok(out) = session
        .exec_redacted_with_timeout(
            "docker info --format '{{json .RegistryConfig.Mirrors}}' 2>/dev/null || true",
            Some(auth),
            REMOTE_INSPECT_TIMEOUT,
        )
        .await
    else {
        return Vec::new();
    };
    let raw = out.stdout.trim();
    let Ok(urls) = serde_json::from_str::<Vec<String>>(raw) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for u in urls {
        if let Some((base, host)) = sanitize_mirror_endpoint(&u) {
            let is_private = host.starts_with("127.")
                || host.starts_with("10.")
                || host.starts_with("192.168.")
                || host.starts_with("172.")
                || host.starts_with("localhost")
                || host.contains(':');
            if is_private && !found.iter().any(|(_, h)| h == &host) {
                found.push((base, host));
            }
        }
    }
    found
}

fn build_remote_candidates(
    canonical: &str,
    effective_region: &str,
    mirror_preset: &str,
    manifest: &MirrorsManifest,
    health: Option<&MirrorHealthState>,
    intranet_mirrors: &[(String, String)],
) -> Vec<ContainerImagePullCandidate> {
    let mut candidates = Vec::new();
    let mut seen = BTreeSet::new();
    let (registry, repo_and_tag) = parse_registry_and_repo(canonical);

    if registry == "docker.io" {
        for (_, host) in intranet_mirrors {
            let pull_ref = format!("{host}/{repo_and_tag}");
            if seen.insert(pull_ref.clone()) {
                candidates.push(ContainerImagePullCandidate {
                    pull_ref,
                    mirror_host: Some(host.clone()),
                    cache_miss_tolerated: true,
                });
            }
        }
    }

    let resolved = resolve_container_image_pull_candidates(
        canonical,
        effective_region,
        mirror_preset,
        manifest,
        health,
    );
    for c in resolved {
        if seen.insert(c.pull_ref.clone()) {
            candidates.push(c);
        }
    }
    candidates
}

fn safe_relay_ref_for_image(canonical: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    let digest = format!("{:x}", hasher.finalize());
    format!("wpmmcc-relay/img:{}", &digest[..24])
}

fn local_container_bin(extra_env: &BTreeMap<String, String>) -> Result<PathBuf, RemoteDeployError> {
    detect_binary_in_path("docker", extra_env)
        .or_else(|| detect_binary_in_path("podman", extra_env))
        .ok_or_else(|| {
            RemoteDeployError::DockerMissing(
                "本机未找到 Docker / Podman CLI，无法执行跨架构中继传输".into(),
            )
        })
}

fn run_local_docker(bin: &Path, args: &[&str]) -> Result<std::process::Output, RemoteDeployError> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    sanitize_std_child_env(&mut cmd, &BTreeMap::new());
    cmd.output().map_err(|e| {
        RemoteDeployError::ExecutionFailed(format!("执行本机 `{}` {:?} 失败: {e}", bin.display(), args))
    })
}

fn local_inspect_id(bin: &Path, image: &str) -> Option<String> {
    let out = run_local_docker(bin, &["image", "inspect", "--format", "{{.Id}}", image]).ok()?;
    if !out.status.success() {
        return None;
    }
    let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!id.is_empty()).then_some(id)
}

fn local_inspect_platform(bin: &Path, image: &str) -> Option<String> {
    let out = run_local_docker(
        bin,
        &["image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", image],
    )
    .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(normalize_oci_platform(&String::from_utf8_lossy(&out.stdout)))
}

struct LocalRelayGuard {
    bin: PathBuf,
    relay_ref: String,
    temp_refs: Vec<String>,
}

impl Drop for LocalRelayGuard {
    fn drop(&mut self) {
        let _ = run_local_docker(&self.bin, &["rmi", &self.relay_ref]);
        for r in &self.temp_refs {
            let _ = run_local_docker(&self.bin, &["rmi", r]);
        }
    }
}

async fn local_pull_and_save_relay_gz(
    bin: &Path,
    canonical: &str,
    remote_platform: &str,
    candidates: &[ContainerImagePullCandidate],
    relay_ref: &str,
) -> Result<(TempFileGuard, u64), RemoteDeployError> {
    let mut guard = LocalRelayGuard {
        bin: bin.to_path_buf(),
        relay_ref: relay_ref.to_string(),
        temp_refs: Vec::new(),
    };

    let mut pulled_ok = false;
    let mut last_err = String::new();
    for cand in candidates {
        // Cross-arch tag collision prevention:
        // Never leave local arm64 <canonical> overwritten! If pulling <canonical> directly,
        // snapshot any existing local <canonical> image ID first and restore it immediately after tagging <relay_ref>.
        let is_direct = cand.pull_ref == canonical;
        let prior_canonical_id = if is_direct {
            local_inspect_id(bin, canonical)
        } else {
            None
        };

        let mut cmd = tokio::process::Command::new(bin);
        cmd.args(["pull", "--platform", remote_platform, &cand.pull_ref])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        wpmmcc_env_providers::process_mgr::sanitize_local_docker_child_env(&mut cmd, &BTreeMap::new());
        let pull_res = tokio::time::timeout(LOCAL_RELAY_PULL_TIMEOUT, cmd.output()).await;
        match pull_res {
            Ok(Ok(out)) if out.status.success() => {
                let tag_out = run_local_docker(bin, &["tag", &cand.pull_ref, relay_ref])?;
                if is_direct {
                    if let Some(ref old_id) = prior_canonical_id {
                        let new_id = local_inspect_id(bin, relay_ref);
                        if new_id.as_deref() != Some(old_id.as_str()) {
                            let _ = run_local_docker(bin, &["tag", old_id, canonical]);
                        }
                    } else {
                        let _ = run_local_docker(bin, &["rmi", canonical]);
                    }
                } else {
                    guard.temp_refs.push(cand.pull_ref.clone());
                }
                if !tag_out.status.success() {
                    last_err = String::from_utf8_lossy(&tag_out.stderr).trim().to_string();
                    continue;
                }
                let observed = local_inspect_platform(bin, relay_ref);
                if observed.as_deref() != Some(remote_platform) {
                    last_err = format!(
                        "本机中继拉取平台不匹配: 预期 `{remote_platform}`, 实际 `{}`",
                        observed.unwrap_or_default()
                    );
                    continue;
                }
                pulled_ok = true;
                break;
            }
            Ok(Ok(out)) => {
                if is_direct && let Some(ref old_id) = prior_canonical_id {
                    let _ = run_local_docker(bin, &["tag", old_id, canonical]);
                }
                last_err = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                )
                .trim()
                .to_string();
            }
            Ok(Err(e)) => {
                return Err(RemoteDeployError::DockerMissing(format!(
                    "启动本机 docker pull 失败: {e}"
                )));
            }
            Err(_) => {
                if is_direct && let Some(ref old_id) = prior_canonical_id {
                    let _ = run_local_docker(bin, &["tag", old_id, canonical]);
                }
                last_err = format!(
                    "local cross-arch pull timeout after {}s",
                    LOCAL_RELAY_PULL_TIMEOUT.as_secs()
                );
            }
        }
    }

    if !pulled_ok {
        return Err(RemoteDeployError::ExecutionFailed(format!(
            "本机跨架构中继拉取 `{canonical}` ({remote_platform}) 失败: {last_err}"
        )));
    }

    // Stream `docker save <relay_ref>` through gzip into a 0600 TempFileGuard file (bounded <= MAX_RELAY_IMAGE_BYTES)
    let bin_owned = bin.to_path_buf();
    let relay_owned = relay_ref.to_string();
    let saved = tokio::task::spawn_blocking(move || -> Result<(TempFileGuard, u64), RemoteDeployError> {
        let tmp_path = std::env::temp_dir().join(format!(
            "wpmmcc-relay-{}.tar.gz",
            Uuid::new_v4().simple()
        ));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&tmp_path)?;
        let temp_guard = TempFileGuard::new(tmp_path);

        let mut save_cmd = Command::new(&bin_owned);
        save_cmd
            .args(["save", &relay_owned])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        sanitize_std_child_env(&mut save_cmd, &BTreeMap::new());
        let mut child = save_cmd.spawn().map_err(|e| {
            RemoteDeployError::ExecutionFailed(format!("启动 docker save 失败: {e}"))
        })?;
        let mut stdout = child.stdout.take().ok_or_else(|| {
            RemoteDeployError::ExecutionFailed("无法读取 docker save stdout".into())
        })?;

        let mut encoder = GzEncoder::new(file, Compression::fast());
        let copy_res = io::copy(&mut stdout, &mut encoder);
        let wait_out = child.wait_with_output();
        copy_res.map_err(|e| RemoteDeployError::ExecutionFailed(format!("压缩镜像流失败: {e}")))?;
        let mut out_file = encoder.finish().map_err(|e| {
            RemoteDeployError::ExecutionFailed(format!("完成镜像 gzip 归档失败: {e}"))
        })?;
        out_file.flush()?;
        out_file.sync_all()?;
        let gz_bytes = out_file.metadata()?.len();

        let status_out = wait_out.map_err(|e| {
            RemoteDeployError::ExecutionFailed(format!("等待 docker save 结束失败: {e}"))
        })?;
        if !status_out.status.success() {
            return Err(RemoteDeployError::ExecutionFailed(format!(
                "docker save `{relay_owned}` 失败: {}",
                String::from_utf8_lossy(&status_out.stderr).trim()
            )));
        }
        if gz_bytes == 0 || gz_bytes > MAX_RELAY_IMAGE_BYTES {
            return Err(RemoteDeployError::InvalidParam(format!(
                "中继镜像归档大小 `{gz_bytes}` 超出允许范围 (1..={MAX_RELAY_IMAGE_BYTES} 字节)"
            )));
        }
        Ok((temp_guard, gz_bytes))
    })
    .await
    .map_err(|e| RemoteDeployError::ExecutionFailed(format!("镜像中继打包任务异常: {e}")))??;

    drop(guard);
    Ok(saved)
}

async fn run_remote_relay_load_with_cleanup(
    session: &mut SshClientSession,
    auth: &ResolvedTargetAuth,
    canonical: &str,
    remote_platform: &str,
    relay_ref: &str,
    remote_tmp_gz: &str,
    upload_res: Result<(u64, String), RemoteDeployError>,
) -> Result<(), RemoteDeployError> {
    match upload_res {
        Ok((_bytes, _sha)) => {
            let load_cmd = format!(
                "gzip -dc {gz} | docker load && docker tag {relay} {canon} && (docker rmi {relay} >/dev/null 2>&1 || true)",
                gz = shell_single_quote(remote_tmp_gz),
                relay = shell_single_quote(relay_ref),
                canon = shell_single_quote(canonical),
            );
            let res = session
                .exec_redacted_with_timeout(&load_cmd, Some(auth), REMOTE_IMAGE_PULL_TIMEOUT)
                .await;
            let cleanup_cmd = format!("rm -f -- {}", shell_single_quote(remote_tmp_gz));
            let _ = session
                .exec_redacted_with_timeout(&cleanup_cmd, Some(auth), REMOTE_INSPECT_TIMEOUT)
                .await;
            let out = res?;
            if out.exit_code != 0 {
                Err(RemoteDeployError::ExecutionFailed(format!(
                    "远端加载中继镜像 `{canonical}` 失败: {}{}",
                    out.stdout.trim(),
                    out.stderr.trim()
                )))
            } else if !remote_image_cached_for_platform(session, auth, canonical, remote_platform).await? {
                Err(RemoteDeployError::ExecutionFailed(format!(
                    "远端加载中继镜像 `{canonical}` 后平台校验未匹配 `{remote_platform}`"
                )))
            } else {
                Ok(())
            }
        }
        Err(err) => {
            let cleanup_cmd = format!("rm -f -- {}", shell_single_quote(remote_tmp_gz));
            let _ = session
                .exec_redacted_with_timeout(&cleanup_cmd, Some(auth), REMOTE_INSPECT_TIMEOUT)
                .await;
            Err(err)
        }
    }
}

/// Ensure all canonical container `images` exist on the remote host with matching OCI platform,
/// using a 3-tier strategy:
/// - Tier 1: Remote `docker image inspect` platform cache check.
/// - Tier 2: Remote Mainland-first mirror pull (intranet cache -> SWR DDN -> CN proxies -> direct),
///   with 3s `/v2/` curl preflight (200/401 reachable; fallback to direct `docker pull` if `curl` absent)
///   and `docker tag <pulled_ref> <canonical>`.
/// - Tier 3 (when `allow_client_relay` is true): Client-assisted cross-arch `docker pull --platform`
///   under an isolated relay ref (never clobbering local arm64 tags), streamed to a `0600` `TempFileGuard`
///   gzip archive (`<= 2 GiB`), uploaded via SFTP, loaded remotely (`>= 900s` timeout), tagged, and
///   unconditionally cleaned up (`rm -f`).
#[allow(clippy::too_many_arguments)]
pub async fn ensure_remote_images_smart(
    session: &mut SshClientSession,
    target: &StoredRemoteTarget,
    auth: &ResolvedTargetAuth,
    images: &[String],
    mirror_preset: &str,
    mirrors_override_path: Option<&Path>,
    intranet_registry_mirror: Option<&str>,
    allow_client_relay: bool,
) -> Result<Vec<RemoteImagePullOutcome>, RemoteDeployError> {
    Box::pin(ensure_remote_images_smart_inner(
        session,
        target,
        auth,
        images,
        mirror_preset,
        mirrors_override_path,
        intranet_registry_mirror,
        allow_client_relay,
    ))
    .await
}

#[allow(clippy::too_many_arguments)]
async fn ensure_remote_images_smart_inner(
    session: &mut SshClientSession,
    target: &StoredRemoteTarget,
    auth: &ResolvedTargetAuth,
    images: &[String],
    mirror_preset: &str,
    mirrors_override_path: Option<&Path>,
    intranet_registry_mirror: Option<&str>,
    allow_client_relay: bool,
) -> Result<Vec<RemoteImagePullOutcome>, RemoteDeployError> {
    let mut clean_images = Vec::new();
    let mut seen_imgs = BTreeSet::new();
    for raw in images {
        let valid = validate_image_ref_safe(raw)?;
        if seen_imgs.insert(valid.clone()) {
            clean_images.push(valid);
        }
    }
    if clean_images.is_empty() {
        return Ok(Vec::new());
    }

    let remote_platform = resolve_remote_oci_platform(session, target, auth).await?;
    let manifest = load_mirrors_manifest(mirrors_override_path)
        .map_err(|e| RemoteDeployError::ExecutionFailed(format!("加载镜像清单失败: {e}")))?;
    let health_path = std::env::var("WPMMCC_MIRROR_HEALTH_PATH")
        .ok()
        .map(|s| PathBuf::from(s.trim().to_string()))
        .filter(|p| !p.as_os_str().is_empty());
    let health = load_mirror_health(health_path.as_deref());

    let norm_preset = normalize_mirror_preset(mirror_preset);
    let mut effective_region = resolve_effective_region_with_source(norm_preset, mirrors_override_path).0;

    let mut intranet_mirrors = Vec::new();
    let env_intranet = std::env::var("WPMMCC_INTRANET_DOCKER_MIRROR").ok();
    for raw in [intranet_registry_mirror, env_intranet.as_deref()]
        .into_iter()
        .flatten()
    {
        if let Some((base, host)) = sanitize_mirror_endpoint(raw)
            && !intranet_mirrors.iter().any(|(_, h)| h == &host)
        {
            intranet_mirrors.push((base, host));
        }
    }
    for (base, host) in remote_detect_daemon_intranet_mirrors(session, auth).await {
        if !intranet_mirrors.iter().any(|(_, h)| h == &host) {
            intranet_mirrors.push((base, host));
        }
    }
    let intranet_scheme_map: BTreeMap<String, String> = intranet_mirrors
        .iter()
        .map(|(base, host)| (host.clone(), base.clone()))
        .collect();

    let mut curl_checked: Option<bool> = None;
    let mut host_v2_reachable: BTreeMap<String, bool> = BTreeMap::new();
    let mut failed_hosts: BTreeSet<String> = BTreeSet::new();
    let mut outcomes = Vec::with_capacity(clean_images.len());

    for canonical in clean_images {
        // Tier 1: Remote Local Cache
        if remote_image_cached_for_platform(session, auth, &canonical, &remote_platform).await? {
            outcomes.push(RemoteImagePullOutcome {
                image: canonical,
                cached: true,
                source: "remote_cache".to_string(),
                pulled_from: None,
                mirror_host: None,
                relayed_from_client: false,
            });
            continue;
        }

        // Lazy probe whether `curl` exists on remote host
        let has_curl = match curl_checked {
            Some(v) => v,
            None => {
                let v = remote_has_curl(session, auth).await;
                curl_checked = Some(v);
                v
            }
        };

        // If preset is "auto" and resolved non-CN, probe direct upstream once; if blocked, promote to CN mirrors.
        if norm_preset != "global" && effective_region != "china_mainland" && has_curl {
            let (reg, _) = parse_registry_and_repo(&canonical);
            let probe_host = if reg == "docker.io" {
                "registry-1.docker.io".to_string()
            } else {
                reg
            };
            let direct_ok = match host_v2_reachable.get(&probe_host).copied() {
                Some(v) => v,
                None => {
                    let ok = remote_probe_v2(session, auth, &format!("https://{probe_host}")).await;
                    host_v2_reachable.insert(probe_host, ok);
                    ok
                }
            };
            if !direct_ok {
                effective_region = "china_mainland".to_string();
            }
        }

        // Tier 2: Remote Mainland-First Mirror Pull (with automatic CN fallback promotion if direct pull fails)
        let mut tier2_outcome: Option<RemoteImagePullOutcome> = None;
        let mut last_err = String::new();
        let mut seen_pull_refs: BTreeSet<String> = BTreeSet::new();
        let mut promoted_cn = effective_region == "china_mainland";

        loop {
            let candidates = build_remote_candidates(
                &canonical,
                &effective_region,
                if promoted_cn { "china_mainland" } else { norm_preset },
                &manifest,
                Some(&health),
                &intranet_mirrors,
            );

            for cand in &candidates {
                if !seen_pull_refs.insert(cand.pull_ref.clone()) {
                    continue;
                }
                if let Some(ref host) = cand.mirror_host
                    && failed_hosts.contains(host)
                {
                    continue;
                }
                if has_curl {
                    let probe_host = cand.mirror_host.clone().unwrap_or_else(|| {
                        let (reg, _) = parse_registry_and_repo(&canonical);
                        if reg == "docker.io" {
                            "registry-1.docker.io".to_string()
                        } else {
                            reg
                        }
                    });
                    let reachable = match host_v2_reachable.get(&probe_host).copied() {
                        Some(v) => v,
                        None => {
                            let base = mirror_v2_base_url(&probe_host, &intranet_scheme_map);
                            let ok = remote_probe_v2(session, auth, &base).await;
                            host_v2_reachable.insert(probe_host.clone(), ok);
                            ok
                        }
                    };
                    if !reachable {
                        if let Some(ref host) = cand.mirror_host {
                            failed_hosts.insert(host.clone());
                        }
                        last_err = format!("mirror `{probe_host}` /v2/ preflight unreachable");
                        continue;
                    }
                }

                let started = Instant::now();
                let pull_cmd = format!(
                    "docker pull {} 2>&1",
                    shell_single_quote(&cand.pull_ref)
                );
                let pull_res = session
                    .exec_redacted_with_timeout(&pull_cmd, Some(auth), REMOTE_IMAGE_PULL_TIMEOUT)
                    .await;
                let elapsed_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;

                match pull_res {
                    Ok(out) if out.exit_code == 0 => {
                        if cand.pull_ref != canonical {
                            let tag_cmd = format!(
                                "docker tag {} {}",
                                shell_single_quote(&cand.pull_ref),
                                shell_single_quote(&canonical)
                            );
                            let tag_out = session
                                .exec_redacted_with_timeout(&tag_cmd, Some(auth), REMOTE_INSPECT_TIMEOUT)
                                .await?;
                            if tag_out.exit_code != 0 {
                                return Err(RemoteDeployError::ExecutionFailed(format!(
                                    "远端镜像重打标签 `{}` -> `{canonical}` 失败: {}",
                                    cand.pull_ref,
                                    tag_out.stderr.trim()
                                )));
                            }
                        }
                        if !remote_image_cached_for_platform(session, auth, &canonical, &remote_platform).await? {
                            return Err(RemoteDeployError::ExecutionFailed(format!(
                                "远端拉取镜像 `{canonical}` 后平台校验未匹配 `{remote_platform}`"
                            )));
                        }
                        if let Some(ref host) = cand.mirror_host {
                            record_mirror_outcome(
                                health_path.as_deref(),
                                &MirrorOutcome {
                                    url: host,
                                    layer: "containers",
                                    region: &effective_region,
                                    ok: true,
                                    latency_ms: elapsed_ms,
                                    error: None,
                                },
                            );
                        }
                        let source = cand
                            .mirror_host
                            .as_ref()
                            .map(|h| {
                                if intranet_scheme_map.contains_key(h) {
                                    format!("remote_intranet:{h}")
                                } else {
                                    format!("remote_mirror:{h}")
                                }
                            })
                            .unwrap_or_else(|| "remote_direct".to_string());
                        tier2_outcome = Some(RemoteImagePullOutcome {
                            image: canonical.clone(),
                            cached: false,
                            source,
                            pulled_from: Some(cand.pull_ref.clone()),
                            mirror_host: cand.mirror_host.clone(),
                            relayed_from_client: false,
                        });
                        break;
                    }
                    Ok(out) => {
                        let combined = format!("{}\n{}", out.stdout, out.stderr);
                        let snippet = combined
                            .lines()
                            .rev()
                            .take(6)
                            .collect::<Vec<_>>()
                            .into_iter()
                            .rev()
                            .collect::<Vec<_>>()
                            .join(" | ");
                        if let Some(ref host) = cand.mirror_host {
                            let is_not_found = cand.cache_miss_tolerated
                                && classify_container_pull_failure_is_not_found(&combined);
                            if !is_not_found {
                                record_mirror_outcome(
                                    health_path.as_deref(),
                                    &MirrorOutcome {
                                        url: host,
                                        layer: "containers",
                                        region: &effective_region,
                                        ok: false,
                                        latency_ms: elapsed_ms,
                                        error: Some(&snippet),
                                    },
                                );
                                failed_hosts.insert(host.clone());
                            }
                        }
                        last_err = snippet;
                    }
                    Err(err) => {
                        if let Some(ref host) = cand.mirror_host {
                            failed_hosts.insert(host.clone());
                        }
                        last_err = err.to_string();
                    }
                }
            }

            if tier2_outcome.is_some() {
                break;
            }
            if norm_preset != "global" && !promoted_cn {
                promoted_cn = true;
                effective_region = "china_mainland".to_string();
                continue;
            }
            break;
        }

        if let Some(outcome) = tier2_outcome {
            outcomes.push(outcome);
            continue;
        }

        if !allow_client_relay {
            return Err(RemoteDeployError::ExecutionFailed(format!(
                "远端拉取镜像 `{canonical}` 失败（且未启用客户端跨架构中继）: {last_err}"
            )));
        }

        // Tier 3: Client-Assisted Cross-Arch SSH/SFTP Relay
        let local_bin = local_container_bin(&BTreeMap::new())?;
        let local_region = if norm_preset == "global" {
            "na_global".to_string()
        } else {
            resolve_effective_region_with_source("china_mainland", mirrors_override_path).0
        };
        let local_candidates = resolve_container_image_pull_candidates(
            &canonical,
            &local_region,
            if norm_preset == "global" { "global" } else { "china_mainland" },
            &manifest,
            Some(&health),
        );
        let relay_ref = safe_relay_ref_for_image(&canonical);
        let (local_gz_guard, _gz_bytes) = local_pull_and_save_relay_gz(
            &local_bin,
            &canonical,
            &remote_platform,
            &local_candidates,
            &relay_ref,
        )
        .await?;

        let remote_tmp_gz = format!("/tmp/wpmmcc-relay-{}.tar.gz", Uuid::new_v4().simple());
        let upload_res = session
            .sftp_upload_file(local_gz_guard.path(), &remote_tmp_gz, MAX_RELAY_IMAGE_BYTES)
            .await;
        drop(local_gz_guard);

        let load_result = run_remote_relay_load_with_cleanup(
            session,
            auth,
            &canonical,
            &remote_platform,
            &relay_ref,
            &remote_tmp_gz,
            upload_res,
        )
        .await;
        load_result?;

        outcomes.push(RemoteImagePullOutcome {
            image: canonical,
            cached: false,
            source: "client_sftp_relay".to_string(),
            pulled_from: Some(relay_ref),
            mirror_host: None,
            relayed_from_client: true,
        });
    }

    Ok(outcomes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use russh::keys::{Algorithm, PrivateKey};
    use russh::server::{Auth, Msg, Server as _, Session};
    use russh::{Channel, ChannelId};
    use crate::config::StoredSshConfig;

    #[derive(Clone)]
    struct ScriptedSshServer {
        expected_pw: String,
        commands: Arc<Mutex<Vec<String>>>,
        curl_present: bool,
        cached_platform: Option<String>,
        curl_status_map: BTreeMap<String, String>,
        pull_behavior: BTreeMap<String, (u32, String)>,
        loaded_images: Arc<Mutex<BTreeSet<String>>>,
    }

    impl russh::server::Server for ScriptedSshServer {
        type Handler = Self;
        fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
            self.clone()
        }
    }

    impl russh::server::Handler for ScriptedSshServer {
        type Error = russh::Error;

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
            if user == "deploy" && password == self.expected_pw {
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
            let cmd = String::from_utf8_lossy(data).to_string();
            self.commands.lock().unwrap().push(cmd.clone());

            let (code, stdout, stderr) = if cmd.starts_with("docker info --format") {
                (0u32, "[]\n".to_string(), String::new())
            } else if cmd.starts_with("command -v curl") {
                if self.curl_present { (0, String::new(), String::new()) } else { (1, String::new(), String::new()) }
            } else if cmd.starts_with("curl -sS") {
                let mut status = "000".to_string();
                for (needle, code_str) in &self.curl_status_map {
                    if cmd.contains(needle) {
                        status = code_str.clone();
                        break;
                    }
                }
                (0, status, String::new())
            } else if cmd.starts_with("docker image inspect") {
                if let Some(ref plat) = self.cached_platform {
                    (0, format!("{plat}\n"), String::new())
                } else {
                    let loaded = self.loaded_images.lock().unwrap();
                    if loaded.iter().any(|img| cmd.contains(img)) {
                        (0, "linux/amd64\n".to_string(), String::new())
                    } else {
                        (1, String::new(), "Error: No such image".to_string())
                    }
                }
            } else if cmd.starts_with("docker pull ") {
                let mut matched = None;
                for (needle, res) in &self.pull_behavior {
                    if cmd.contains(needle) {
                        matched = Some(res.clone());
                        break;
                    }
                }
                match matched {
                    Some((0, msg)) => (0, msg, String::new()),
                    Some((c, msg)) => (c, String::new(), msg),
                    None => (1, String::new(), "pull failed".to_string()),
                }
            } else if cmd.starts_with("gzip -dc ") && cmd.contains("docker load") {
                if let Some((c, msg)) = self.pull_behavior.get("docker_load") {
                    (*c, String::new(), msg.clone())
                } else {
                    (0, String::new(), String::new())
                }
            } else if cmd.starts_with("docker tag ") {
                if let Some(last) = cmd.split('\'').rfind(|s| !s.trim().is_empty()) {
                    self.loaded_images.lock().unwrap().insert(last.to_string());
                }
                (0, String::new(), String::new())
            } else {
                (0, String::new(), String::new())
            };

            let _ = session.channel_success(channel);
            if !stdout.is_empty() {
                let _ = session.data(channel, stdout.into_bytes());
            }
            if !stderr.is_empty() {
                let _ = session.extended_data(channel, 1, stderr.into_bytes());
            }
            let _ = session.exit_status_request(channel, code);
            let _ = session.eof(channel);
            let _ = session.close(channel);
            Ok(())
        }
    }

    async fn spawn_scripted_sshd(server: ScriptedSshServer) -> (u16, String) {
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let fp = host_key.public_key().fingerprint(russh::keys::HashAlg::Sha256).to_string();
        let cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            ..Default::default()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut srv = server;
            let _ = srv.run_on_socket(cfg, &listener).await;
        });
        (port, fp)
    }

    fn test_target(port: u16, fp: String) -> (StoredRemoteTarget, ResolvedTargetAuth) {
        let target = StoredRemoteTarget {
            target_id: "test-s5".into(),
            display_name: "Test S5".into(),
            env_tier: "staging".into(),
            connection_kind: "ssh".into(),
            host: "127.0.0.1".into(),
            mesh_ip: None,
            port,
            os: Some("linux".into()),
            arch: Some("amd64".into()),
            capabilities: vec!["docker".into()],
            labels: vec![],
            public_port_map: Default::default(),
            ssh_config: Some(StoredSshConfig {
                enabled: true,
                port,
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
            ssh_password: Some("pw-test".into()),
            panel_api_token: None,
        };
        (target, auth)
    }

    #[tokio::test]
    async fn tier1_cache_hit_skips_pull() {
        let cmds = Arc::new(Mutex::new(Vec::new()));
        let srv = ScriptedSshServer {
            expected_pw: "pw-test".into(),
            commands: Arc::clone(&cmds),
            curl_present: true,
            cached_platform: Some("linux/amd64".into()),
            curl_status_map: BTreeMap::new(),
            pull_behavior: BTreeMap::new(),
            loaded_images: Arc::new(Mutex::new(BTreeSet::new())),
        };
        let (port, fp) = spawn_scripted_sshd(srv).await;
        let (target, auth) = test_target(port, fp);
        let mut sess = SshClientSession::connect(&target, &auth).await.unwrap();
        let outcomes = ensure_remote_images_smart(
            &mut sess,
            &target,
            &auth,
            &["docker.io/n8nio/n8n:1.72.1".into()],
            "china_mainland",
            None,
            None,
            false,
        )
        .await
        .unwrap();
        sess.close().await;
        assert_eq!(outcomes.len(), 1);
        assert!(outcomes[0].cached);
        assert_eq!(outcomes[0].source, "remote_cache");
        assert!(!cmds.lock().unwrap().iter().any(|c| c.starts_with("docker pull")));
    }

    #[tokio::test]
    async fn tier2_preflight_401_reachable_000_skipped_and_missing_curl_falls_back_to_pull() {
        wpmmcc_runtime_mgr::allow_unsigned_mirrors_override_for_tests();
        let tmp = std::env::temp_dir().join(format!("wpmmcc-rpull-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let manifest_path = tmp.join("mirrors.json");
        fs::write(
            &manifest_path,
            serde_json::json!({
                "schema_version": "2.2",
                "layers": {
                    "binaries": {},
                    "containers": {
                        "ddn_mirror_prefixes_cn": ["swr.cn-north-4.myhuaweicloud.com/ddn-k8s"],
                        "registries_cn": ["docker.m.daocloud.io", "docker.1ms.run"]
                    },
                    "package_managers": {}
                }
            })
            .to_string(),
        )
        .unwrap();

        // Case A: curl present; SWR returns 200 (but 404 manifest unknown on pull), daocloud returns 000 (skipped without docker pull!), 1ms.run returns 401 (reachable -> pull succeeds -> docker tag!)
        let cmds_a = Arc::new(Mutex::new(Vec::new()));
        let srv_a = ScriptedSshServer {
            expected_pw: "pw-test".into(),
            commands: Arc::clone(&cmds_a),
            curl_present: true,
            cached_platform: None,
            curl_status_map: BTreeMap::from([
                ("198.51.100.10:5000".into(), "502".into()),
                ("swr.cn-north-4.myhuaweicloud.com".into(), "200".into()),
                ("docker.m.daocloud.io".into(), "000".into()),
                ("docker.1ms.run".into(), "401".into()),
            ]),
            pull_behavior: BTreeMap::from([
                ("swr.cn-north-4.myhuaweicloud.com".into(), (1, "manifest unknown".into())),
                ("docker.1ms.run".into(), (0, "Downloaded newer image".into())),
            ]),
            loaded_images: Arc::new(Mutex::new(BTreeSet::new())),
        };
        let (port_a, fp_a) = spawn_scripted_sshd(srv_a).await;
        let (target_a, auth_a) = test_target(port_a, fp_a);
        let mut sess_a = SshClientSession::connect(&target_a, &auth_a).await.unwrap();
        let res_a = ensure_remote_images_smart(
            &mut sess_a,
            &target_a,
            &auth_a,
            &["docker.io/n8nio/n8n:1.72.1".into()],
            "china_mainland",
            Some(&manifest_path),
            Some("http://198.51.100.10:5000"),
            false,
        )
        .await
        .unwrap();
        sess_a.close().await;
        assert_eq!(res_a[0].mirror_host.as_deref(), Some("docker.1ms.run"));
        assert!(!res_a[0].relayed_from_client);
        {
            let logged_a = cmds_a.lock().unwrap();
            assert!(!logged_a.iter().any(|c| c.contains("docker pull") && c.contains("docker.m.daocloud.io")));
            assert!(logged_a.iter().any(|c| c.contains("docker tag 'docker.1ms.run/n8nio/n8n:1.72.1' 'docker.io/n8nio/n8n:1.72.1'")));
        }

        // Case B: curl absent -> skips preflight and pulls intranet mirror directly!
        let cmds_b = Arc::new(Mutex::new(Vec::new()));
        let srv_b = ScriptedSshServer {
            expected_pw: "pw-test".into(),
            commands: Arc::clone(&cmds_b),
            curl_present: false,
            cached_platform: None,
            curl_status_map: BTreeMap::new(),
            pull_behavior: BTreeMap::from([
                ("198.51.100.10:5000".into(), (0, "Downloaded from intranet cache".into())),
            ]),
            loaded_images: Arc::new(Mutex::new(BTreeSet::new())),
        };
        let (port_b, fp_b) = spawn_scripted_sshd(srv_b).await;
        let (target_b, auth_b) = test_target(port_b, fp_b);
        let mut sess_b = SshClientSession::connect(&target_b, &auth_b).await.unwrap();
        let res_b = ensure_remote_images_smart(
            &mut sess_b,
            &target_b,
            &auth_b,
            &["docker.io/n8nio/n8n:1.72.1".into()],
            "china_mainland",
            Some(&manifest_path),
            Some("http://198.51.100.10:5000"),
            false,
        )
        .await
        .unwrap();
        sess_b.close().await;
        assert_eq!(res_b[0].source, "remote_intranet:198.51.100.10:5000");
        assert!(!cmds_b.lock().unwrap().iter().any(|c| c.starts_with("curl ")));

        // Case C: curl absent + preset="auto" (non-CN default) + direct upstream blocked -> MUST auto-promote to CN SWR mirror!
        let cmds_c = Arc::new(Mutex::new(Vec::new()));
        let srv_c = ScriptedSshServer {
            expected_pw: "pw-test".into(),
            commands: Arc::clone(&cmds_c),
            curl_present: false,
            cached_platform: None,
            curl_status_map: BTreeMap::new(),
            pull_behavior: BTreeMap::from([
                ("swr.cn-north-4.myhuaweicloud.com".into(), (0, "Downloaded from SWR".into())),
                ("pull 'caddy:2-alpine'".into(), (1, "context deadline exceeded".into())),
            ]),
            loaded_images: Arc::new(Mutex::new(BTreeSet::new())),
        };
        let (port_c, fp_c) = spawn_scripted_sshd(srv_c).await;
        let (target_c, auth_c) = test_target(port_c, fp_c);
        let mut sess_c = SshClientSession::connect(&target_c, &auth_c).await.unwrap();
        let res_c = ensure_remote_images_smart(
            &mut sess_c,
            &target_c,
            &auth_c,
            &["caddy:2-alpine".into()],
            "auto",
            Some(&manifest_path),
            None,
            false,
        )
        .await
        .unwrap();
        sess_c.close().await;
        assert_eq!(res_c[0].mirror_host.as_deref(), Some("swr.cn-north-4.myhuaweicloud.com"));
        assert!(cmds_c.lock().unwrap().iter().any(|c| c.contains("docker tag 'swr.cn-north-4.myhuaweicloud.com/ddn-k8s/docker.io/library/caddy:2-alpine' 'caddy:2-alpine'")));

        let _ = fs::remove_dir_all(tmp);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tier3_relay_preserves_local_tag_and_cleans_remote_tmp_on_failure() {
        use std::os::unix::fs::PermissionsExt;
        wpmmcc_runtime_mgr::allow_unsigned_mirrors_override_for_tests();

        let tmp = std::env::temp_dir().join(format!("wpmmcc-tier3-{}", Uuid::new_v4()));
        let fake_bin = tmp.join("bin");
        fs::create_dir_all(&fake_bin).unwrap();
        let log_file = tmp.join("local_docker.log");
        let docker_bin = fake_bin.join("docker");
        let script = format!(
            r#"#!/bin/sh
echo "$*" >> "{log}"
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  if echo "$*" | grep -q "Id"; then
    if echo "$*" | grep -q "wpmmcc-relay/img:"; then
      echo "sha256:amd64new"
    else
      echo "sha256:arm64local"
    fi
    exit 0
  fi
  if echo "$*" | grep -q "Architecture"; then
    echo "linux/amd64"
    exit 0
  fi
fi
if [ "$1" = "save" ]; then
  printf "fake-tar-payload"
  exit 0
fi
exit 0
"#,
            log = log_file.display()
        );
        fs::write(&docker_bin, script).unwrap();
        fs::set_permissions(&docker_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let canonical = "docker.io/n8nio/n8n:1.72.1";
        let relay_ref = safe_relay_ref_for_image(canonical);
        let cands = vec![ContainerImagePullCandidate {
            pull_ref: canonical.to_string(),
            mirror_host: None,
            cache_miss_tolerated: false,
        }];
        let (gz_guard, bytes) = local_pull_and_save_relay_gz(
            &docker_bin,
            canonical,
            "linux/amd64",
            &cands,
            &relay_ref,
        )
        .await
        .unwrap();
        assert!(bytes > 0);
        assert!(gz_guard.path().is_file());
        let calls = fs::read_to_string(&log_file).unwrap();
        assert!(calls.contains("pull --platform linux/amd64 docker.io/n8nio/n8n:1.72.1"));
        assert!(calls.contains(&format!("tag {canonical} {relay_ref}")));
        assert!(calls.contains(&format!("tag sha256:arm64local {canonical}")));
        assert!(calls.contains(&format!("save {relay_ref}")));
        assert!(calls.contains(&format!("rmi {relay_ref}")));
        drop(gz_guard);

        // Verify remote /tmp/wpmmcc-relay-* is cleaned via `rm -f --` when `docker load` fails OR upload fails
        let cmds_load_fail = Arc::new(Mutex::new(Vec::new()));
        let srv_load_fail = ScriptedSshServer {
            expected_pw: "pw-test".into(),
            commands: Arc::clone(&cmds_load_fail),
            curl_present: false,
            cached_platform: None,
            curl_status_map: BTreeMap::new(),
            pull_behavior: BTreeMap::from([("docker_load".into(), (1, "unexpected EOF".into()))]),
            loaded_images: Arc::new(Mutex::new(BTreeSet::new())),
        };
        let (port_lf, fp_lf) = spawn_scripted_sshd(srv_load_fail).await;
        let (target_lf, auth_lf) = test_target(port_lf, fp_lf);
        let mut sess_lf = SshClientSession::connect(&target_lf, &auth_lf).await.unwrap();
        let remote_tmp = "/tmp/wpmmcc-relay-failurecheck.tar.gz";
        let err_load = run_remote_relay_load_with_cleanup(
            &mut sess_lf,
            &auth_lf,
            canonical,
            "linux/amd64",
            &relay_ref,
            remote_tmp,
            Ok((128, "sha256:dummy".into())),
        )
        .await
        .unwrap_err();
        assert!(err_load.to_string().contains("远端加载中继镜像"));
        let err_upload = run_remote_relay_load_with_cleanup(
            &mut sess_lf,
            &auth_lf,
            canonical,
            "linux/amd64",
            &relay_ref,
            remote_tmp,
            Err(RemoteDeployError::ExecutionFailed("sftp broken".into())),
        )
        .await
        .unwrap_err();
        assert!(err_upload.to_string().contains("sftp broken"));
        sess_lf.close().await;
        let logged_lf = cmds_load_fail.lock().unwrap();
        let rm_count = logged_lf
            .iter()
            .filter(|c| *c == &format!("rm -f -- '{remote_tmp}'"))
            .count();
        assert_eq!(rm_count, 2, "expected unconditional rm -f cleanup on both load failure and upload failure: {logged_lf:?}");

        let _ = fs::remove_dir_all(tmp);
    }
}
