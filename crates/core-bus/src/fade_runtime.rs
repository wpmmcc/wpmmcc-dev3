//! FADE (`F01`–`F07`) Owner Runtime Engine inside `crates/core-bus`:
//! - Multi-Workspace Partitioned Persistence (`Personal` + multiple independent `Organization` instances)
//! - Unified 6-Step Owner Authorization & Pinned Background Task Queue (`(workspace, member, device, asset, policy_v)`)
//! - 5-Step Revocation, Unsynced Data Quarantine & Interrupted-Cleanup Restart Recovery (`access.md` §3)
//! - Transactional Legacy Profile Migration, Ambiguous-Ownership Quarantine & Rollback (`F01-05`)
//! - Real Execution Layer (`F03`) + Application / Release / Deployment Lifecycle, Live HTTP Health Probe,
//!   Upgrade/Rollback/Backup/Restore/Migrate, Uninstall Retention Manifest & `Q08` App-to-Project Conversion (`F04`)
//! - Workspace-Scoped `T0`–`T4` Template Center, Org Private Template Dual-Approval Submission (`F05`) & Formal/Mock Separation (`F06`)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener as StdTcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use wpmmcc_pm_engine::fs_atomic::{AtomicWriteOptions, atomic_write_bytes_with_options};
use wpmmcc_pm_engine::{atomic_write_bytes, atomic_write_json};
use wpmmcc_protocol::{
    CommandError, CommandRequest, ErrorCode, FadeAction, FadeAppUninstallPreview, FadeApplication,
    FadeAssetEnvelope, FadeAssetType, FadeAuthorizationCheckInput, FadeConnectionState,
    FadeDeployment, FadeDeviceRecord, FadeLegacyMigrationReport, FadeLicenseState, FadeOrgRole,
    FadeOrgMemberGrant, FadeQueuedTask, FadeRelease, FadeRevocationOrder, FadeRevocationState,
    FadeTemplateCatalogEntry, FadeTemplateSourceScope, FadeWorkspace, FadeWorkspaceType,
    OrgTemplatePolicyDto, OrgTemplateReviewReq, OrgTemplateSubmitReq, PERSONAL_WORKSPACE_ID,
    ProjectMode, ProjectProfile, SignedOrgOfflineLease, WpmmccProject, evaluate_fade_authorization,
    evaluate_q08_app_to_project_conversion,
};

use crate::{CallerContext, CommandBus};

/// Process table tracking live local HTTP application deployments spawned by `FadeAppInstallDirect` / `FadeAppDeployManage`.
static LIVE_APP_PROCESSES: OnceLock<Mutex<BTreeMap<String, Child>>> = OnceLock::new();

fn app_proc_map() -> &'static Mutex<BTreeMap<String, Child>> {
    LIVE_APP_PROCESSES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

mod revocation;
mod ownership;
mod policy_sync;
mod compose_app;
mod app_backup;
mod remote_app;
mod direct_move;

pub use compose_app::validate_compose_recipe_security;

struct EmbeddedHttpServerHandle {
    port: u16,
    stop_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    join_handle: Option<std::thread::JoinHandle<()>>,
}

static LIVE_PROJECT_OUTPUT_SERVERS: OnceLock<Mutex<BTreeMap<String, EmbeddedHttpServerHandle>>> =
    OnceLock::new();

fn embedded_http_map() -> &'static Mutex<BTreeMap<String, EmbeddedHttpServerHandle>> {
    LIVE_PROJECT_OUTPUT_SERVERS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn stop_embedded_project_output_server(deployment_id: &str) -> bool {
    let removed = embedded_http_map()
        .lock()
        .ok()
        .and_then(|mut g| g.remove(deployment_id));
    if let Some(mut handle) = removed {
        handle
            .stop_flag
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], handle.port)),
            Duration::from_millis(80),
        );
        if let Some(jh) = handle.join_handle.take() {
            let _ = jh.join();
        }
        return true;
    }
    false
}

/// Pure-Rust embedded HTTP/1.1 runtime server for Type-4 `ProjectOutput` / unpacked org template deployments (`C-02.2`, `O-01`).
/// Works identically in both production (`#[cfg(not(test))]`) and unit tests without Python or Docker dependencies.
pub(crate) fn spawn_project_output_local_server(
    deployment_id: &str,
    extracted_dir: &Path,
    port: u16,
    version: &str,
) -> Result<u32, CommandError> {
    stop_embedded_project_output_server(deployment_id);
    fs::create_dir_all(extracted_dir).map_err(|e| {
        fade_err(
            ErrorCode::InternalError,
            format!("创建部署运行目录失败: {e}"),
            "",
        )
    })?;
    let listener = StdTcpListener::bind(("127.0.0.1", port)).map_err(|_| {
        fade_err(
            ErrorCode::ResourceBusy,
            format!("本地端口 127.0.0.1:{port} 已被占用，部署启动被拒绝 (F03-05)"),
            "请更换空闲端口或停止冲突实例。",
        )
    })?;
    listener
        .set_nonblocking(true)
        .map_err(|e| fade_err(ErrorCode::InternalError, format!("配置监听套接字失败: {e}"), ""))?;

    let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_clone = std::sync::Arc::clone(&stop_flag);
    let root_dir = extracted_dir.to_path_buf();
    let dep_id_owned = deployment_id.to_string();
    let ver_owned = version.to_string();

    let jh = std::thread::spawn(move || {
        while !stop_clone.load(std::sync::atomic::Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    if stop_clone.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                    let mut req_buf = vec![0u8; 32 * 1024];
                    let n = stream.read(&mut req_buf).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let req_str = String::from_utf8_lossy(&req_buf[..n]);
                    let mut first_parts = req_str.lines().next().unwrap_or("").split_whitespace();
                    let method = first_parts.next().unwrap_or("GET").to_ascii_uppercase();
                    let raw_target = first_parts.next().unwrap_or("/");
                    let clean_path = raw_target
                        .split('?')
                        .next()
                        .unwrap_or("/")
                        .trim_start_matches('/');
                    let req_body_str = req_str
                        .split_once("\r\n\r\n")
                        .map(|(_, b)| b)
                        .unwrap_or("");

                    let (status_line, content_type, body_bytes) = if clean_path == "health"
                        || clean_path == "healthz"
                    {
                        let b = serde_json::to_vec(&json!({
                            "ok": true,
                            "deployment_id": dep_id_owned,
                            "version": ver_owned,
                            "driver": "project_output",
                        }))
                        .unwrap_or_default();
                        ("HTTP/1.1 200 OK", "application/json; charset=utf-8", b)
                    } else if clean_path.contains("..") || clean_path.contains('\\') {
                        let b = b"{\"ok\":false,\"error\":\"PATH_OUT_OF_SANDBOX\"}".to_vec();
                        (
                            "HTTP/1.1 400 Bad Request",
                            "application/json; charset=utf-8",
                            b,
                        )
                    } else {
                        let rel = if clean_path.is_empty() {
                            "index.html"
                        } else {
                            clean_path
                        };
                        let candidate = root_dir.join(rel);
                        if method == "GET"
                            && fs::symlink_metadata(&candidate).is_ok_and(|m| m.is_file())
                            && let Ok(file_bytes) = fs::read(&candidate)
                        {
                            let ct = if rel.ends_with(".json") {
                                "application/json; charset=utf-8"
                            } else if rel.ends_with(".html") || rel.ends_with(".htm") {
                                "text/html; charset=utf-8"
                            } else if rel.ends_with(".txt") || rel.ends_with(".md") {
                                "text/plain; charset=utf-8"
                            } else {
                                "application/octet-stream"
                            };
                            ("HTTP/1.1 200 OK", ct, file_bytes)
                        } else {
                            let parsed_in = serde_json::from_str::<Value>(req_body_str.trim())
                                .unwrap_or_else(|_| {
                                    if req_body_str.trim().is_empty() {
                                        Value::Null
                                    } else {
                                        Value::String(req_body_str.to_string())
                                    }
                                });
                            let file_json = if fs::symlink_metadata(&candidate)
                                .is_ok_and(|m| m.is_file())
                                && let Ok(txt) = fs::read_to_string(&candidate)
                            {
                                Some(
                                    serde_json::from_str::<Value>(&txt)
                                        .unwrap_or(Value::String(txt)),
                                )
                            } else {
                                None
                            };
                            let mut files = Vec::new();
                            if let Ok(entries) = fs::read_dir(&root_dir) {
                                for e in entries.flatten() {
                                    if let Some(name) = e.file_name().to_str() {
                                        files.push(name.to_string());
                                    }
                                }
                            }
                            files.sort();
                            let b = serde_json::to_vec(&json!({
                                "ok": true,
                                "deployment_id": dep_id_owned,
                                "version": ver_owned,
                                "method": method,
                                "path": format!("/{clean_path}"),
                                "inputs": parsed_in,
                                "file_content": file_json,
                                "files": files,
                            }))
                            .unwrap_or_default();
                            ("HTTP/1.1 200 OK", "application/json; charset=utf-8", b)
                        }
                    };

                    let header = format!(
                        "{status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body_bytes.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(&body_bytes);
                    let _ = stream.flush();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }
    });

    embedded_http_map()
        .lock()
        .map_err(|_| fade_err(ErrorCode::InternalError, "应用服务表锁定失败", ""))?
        .insert(
            deployment_id.to_string(),
            EmbeddedHttpServerHandle {
                port,
                stop_flag,
                join_handle: Some(jh),
            },
        );
    Ok(std::process::id())
}

/// Safely unpack `.tar.gz` or `.tar.zst` archive bytes into `dest_dir`, rejecting symlinks, absolute paths, and `..`.
pub(crate) fn extract_archive_bytes_into_dir(
    archive_bytes: &[u8],
    dest_dir: &Path,
) -> Result<Vec<String>, CommandError> {
    fs::create_dir_all(dest_dir).map_err(|e| {
        fade_err(
            ErrorCode::InternalError,
            format!("创建解压目录 `{}` 失败: {e}", dest_dir.display()),
            "",
        )
    })?;
    let is_zstd = archive_bytes.len() >= 4 && archive_bytes[..4] == [0x28, 0xB5, 0x2F, 0xFD];
    let is_gzip = archive_bytes.len() >= 2 && archive_bytes[..2] == [0x1F, 0x8B];

    let raw_tar_bytes: Vec<u8> = if is_gzip {
        let mut dec = flate2::read::GzDecoder::new(archive_bytes);
        let mut out = Vec::new();
        dec.read_to_end(&mut out)
            .map_err(|e| fade_err(ErrorCode::ValidationFailed, format!("解压 .tar.gz 失败: {e}"), ""))?;
        out
    } else if is_zstd {
        let mut dec = zstd::Decoder::new(archive_bytes)
            .map_err(|e| fade_err(ErrorCode::ValidationFailed, format!("初始化 zstd 解压失败: {e}"), ""))?;
        let mut out = Vec::new();
        dec.read_to_end(&mut out)
            .map_err(|e| fade_err(ErrorCode::ValidationFailed, format!("解压 .tar.zst 失败: {e}"), ""))?;
        out
    } else {
        archive_bytes.to_vec()
    };

    let mut archive = tar::Archive::new(raw_tar_bytes.as_slice());
    let entries = archive
        .entries()
        .map_err(|e| fade_err(ErrorCode::ValidationFailed, format!("读取 tar 归档条目失败: {e}"), ""))?;
    let mut unpacked = Vec::new();
    for entry_res in entries {
        let mut entry = entry_res
            .map_err(|e| fade_err(ErrorCode::ValidationFailed, format!("损坏的 tar 归档条目: {e}"), ""))?;
        let etype = entry.header().entry_type();
        if etype.is_symlink() || etype.is_hard_link() {
            return Err(fade_err(
                ErrorCode::GuardrailPathOutOfSandbox,
                "归档包中包含禁止的符号链接或硬链接条目",
                "",
            ));
        }
        let rel_path = entry
            .path()
            .map_err(|e| fade_err(ErrorCode::ValidationFailed, format!("非法归档路径: {e}"), ""))?
            .into_owned();
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(fade_err(
                ErrorCode::GuardrailPathOutOfSandbox,
                format!("拦截归档路径越界条目: {}", rel_path.display()),
                "",
            ));
        }
        let rel_clean: PathBuf = rel_path
            .components()
            .filter(|c| matches!(c, std::path::Component::Normal(_)))
            .collect();
        if rel_clean.as_os_str().is_empty() {
            continue;
        }
        let target = dest_dir.join(&rel_clean);
        if etype.is_dir() {
            fs::create_dir_all(&target)
                .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
            continue;
        }
        if !etype.is_file() {
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
        }
        let mut buf = Vec::new();
        entry
            .read_to_end(&mut buf)
            .map_err(|e| fade_err(ErrorCode::ValidationFailed, format!("读取归档文件内容失败: {e}"), ""))?;
        atomic_write_bytes(&target, &buf)
            .map_err(|e| fade_err(ErrorCode::InternalError, format!("写入解压文件失败: {e}"), ""))?;
        unpacked.push(rel_clean.to_string_lossy().replace('\\', "/"));
    }
    Ok(unpacked)
}

fn stop_live_deployment_process(deployment_id: &str) -> Result<bool, CommandError> {
    let stopped_embedded = stop_embedded_project_output_server(deployment_id);
    let stopped_proc = stop_owned_process(deployment_id, None)?;
    Ok(stopped_embedded || stopped_proc)
}

fn stop_owned_process(deployment_id: &str, expected_pid: Option<u32>) -> Result<bool, CommandError> {
    if stop_embedded_project_output_server(deployment_id) {
        return Ok(true);
    }
    let mut guard = app_proc_map().lock().map_err(|_| {
        fade_err(ErrorCode::InternalError, "应用进程表不可用", "")
    })?;
    let Some(child) = guard.get_mut(deployment_id) else {
        return Ok(false);
    };
    if expected_pid.is_some_and(|pid| child.id() != pid) {
        return Err(fade_err(ErrorCode::AuthScopeViolation, "部署进程与受管记录不符", ""));
    }
    let failure = |e: std::io::Error| {
        fade_err(ErrorCode::InternalError, format!("停止应用进程失败: {e}"), "请重试")
    };
    if child.try_wait().map_err(failure)?.is_none() {
        child.kill().map_err(failure)?;
        child.wait().map_err(failure)?;
    }
    guard.remove(deployment_id);
    Ok(true)
}

/// `F03-01`: Probe whether a REAL local container engine daemon (`docker` or `podman`) is connected and responsive.
pub fn probe_live_container_engine() -> Option<(String, String)> {
    for bin in ["docker", "podman"] {
        if let Ok(out) = Command::new(bin)
            .arg("info")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            && out.status.success()
        {
            let first = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("connected")
                .trim()
                .to_string();
            return Some((bin.to_string(), first));
        }
    }
    None
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct PersistedFadeRegistry {
    pub schema_version: u32,
    pub device_id: String,
    pub active_workspace_id: String,
    pub workspaces: Vec<FadeWorkspace>,
    #[serde(default)]
    pub org_tokens: BTreeMap<String, String>,
    #[serde(default)]
    pub org_pubkeys: BTreeMap<String, String>,
    #[serde(default)]
    pub member_grants: BTreeMap<String, FadeOrgMemberGrant>,
    #[serde(default)]
    pub device_records: BTreeMap<String, FadeDeviceRecord>,
    #[serde(default)]
    pub offline_leases: BTreeMap<String, SignedOrgOfflineLease>,
    #[serde(default)]
    pub pending_revocations: BTreeMap<String, FadeRevocationOrder>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RetainedAppData {
    pub app_id: String,
    pub deployment_id: String,
    pub app_name: String,
    pub template_id: String,
    pub release_id: String,
    pub release_version: String,
    pub artifact_sha256: String,
    pub host_port: u16,
    pub project_id: String,
    pub volume_names: Vec<String>,
    pub retained_at: String,
}

pub(crate) const FADE_REGISTRY_SCHEMA_VERSION: u32 = 1;
pub(crate) const WORKSPACE_PARTITION_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct WorkspacePartitionStore {
    pub schema_version: u32,
    #[serde(default)]
    pub projects: Vec<FadeProjectRecord>,
    #[serde(default)]
    pub applications: Vec<FadeApplication>,
    #[serde(default)]
    pub releases: Vec<FadeRelease>,
    #[serde(default)]
    pub deployments: Vec<FadeDeployment>,
    #[serde(default)]
    pub tasks: Vec<FadeQueuedTask>,
    #[serde(default)]
    pub backups: Vec<FadeAppBackupRecord>,
    #[serde(default)]
    pub retained_app_data: Vec<RetainedAppData>,
    #[serde(default)]
    direct_moves: BTreeMap<String, direct_move::DirectMove>,
    #[serde(default)]
    pub installed_extensions: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FadeProjectRecord {
    pub envelope: FadeAssetEnvelope,
    pub project_dir: String,
    #[serde(default)]
    pub source_app_id: Option<String>,
    #[serde(default)]
    pub source_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FadeAppBackupRecord {
    pub backup_id: String,
    pub workspace_id: String,
    pub app_id: String,
    pub release_id: String,
    pub archive_path: String,
    pub sha256: String,
    pub created_at: String,
    #[serde(default)]
    pub format_version: u32,
    #[serde(default)]
    pub source_host_id: String,
}

fn git_probe_version(stdout: &[u8]) -> Option<&str> {
    let version = std::str::from_utf8(stdout).ok()?.strip_prefix("git version ")?
        .split_ascii_whitespace().next()?;
    let mut parts = version.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    if major.parse::<u32>().is_err() || minor.parse::<u32>().is_err() || version.len() > 64
        || !version.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return None;
    }
    Some(version)
}

async fn probe_git_tool(root: &Path) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    let binary = std::env::split_paths(&path).filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(if cfg!(windows) { "git.exe" } else { "git" }))
        .find(|file| file.is_file())?;
    let mut command = tokio::process::Command::new(binary);
    wpmmcc_env_providers::process_mgr::sanitize_child_env(&mut command, &BTreeMap::new());
    command.arg("--version").current_dir(root).kill_on_drop(true)
        .stdin(Stdio::null()).stderr(Stdio::null()).stdout(Stdio::piped());
    let output = tokio::time::timeout(Duration::from_secs(5), command.output()).await.ok()?.ok()?;
    if !output.status.success() {
        return None;
    }
    git_probe_version(&output.stdout).map(str::to_owned)
}

fn fade_err(code: ErrorCode, msg: impl Into<String>, hint: impl Into<String>) -> CommandError {
    CommandError {
        code,
        message: msg.into(),
        hint: hint.into(),
        retryable: false,
    }
}

fn write_secret_json_0600<T: Serialize>(path: &Path, val: &T) -> Result<(), CommandError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("创建安全目录失败: {e}"),
                "请检查本地数据目录权限。",
            )
        })?;
    }
    let bytes = serde_json::to_vec_pretty(val).map_err(|e| {
        fade_err(
            ErrorCode::InternalError,
            format!("序列化状态失败: {e}"),
            "请检查数据结构。",
        )
    })?;
    atomic_write_bytes_with_options(
        path,
        &bytes,
        &AtomicWriteOptions {
            mode: Some(0o600),
            ..Default::default()
        },
    )
    .map_err(|e| {
        fade_err(
            ErrorCode::InternalError,
            format!("原子写入安全文件失败 ({}): {e}", path.display()),
            "请检查磁盘空间与权限。",
        )
    })
}

fn sha256_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    format!("{:x}", h.finalize())
}

/// Perform a real TCP + HTTP `GET /health` probe against `127.0.0.1:<port>` (`F04-04`).
pub(crate) fn probe_local_http_health_pub(port: u16) -> (bool, String) {
    probe_local_http_health(port)
}

fn probe_local_http_health(port: u16) -> (bool, String) {
    let addr = format!("127.0.0.1:{port}");
    let Ok(sock_addr) = addr.parse() else {
        return (false, "invalid socket addr".into());
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(800)) else {
        return (false, "tcp_unreachable".into());
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
    if stream
        .write_all(
            format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .is_err()
    {
        return (false, "http_write_failed".into());
    }
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let resp = String::from_utf8_lossy(&buf);
    let first_line = resp.lines().next().unwrap_or("").trim().to_string();
    let healthy = first_line.contains(" 200 ");
    (healthy, first_line)
}

/// Structured, location-pinned deployment/container health observation (`F04`).
/// Ensures remote targets NEVER silently fall back to probing local `127.0.0.1`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DeploymentHealthProbeEvidence {
    /// `"healthy"` | `"unhealthy"` | `"unknown"`
    pub health_status: String,
    /// `"local:127.0.0.1:<port>"` | `"remote:<host_id>"`
    pub probe_location: String,
    pub probe_reachable: bool,
    pub host_id: String,
    pub deployment_id: Option<String>,
    pub observed_at: String,
    pub detail: String,
    pub channel: String,
}

/// Strictly distinguish local bindings from remote hosts (`F04`).
/// Only returns `true` when the deployment/container is genuinely local.
pub(crate) fn is_local_host_binding(host_id: &str, driver_or_target_kind: Option<&str>) -> bool {
    let kind = driver_or_target_kind.map(str::trim).unwrap_or("");
    if matches!(kind, "remote" | "remote_ssh_compose" | "org_bastion") {
        return false;
    }
    let clean_host = host_id.trim();
    if clean_host == "local" {
        return true;
    }
    clean_host.is_empty() && matches!(kind, "local" | "docker_compose" | "local_http_process")
}

impl CommandBus {
    /// Infer the environment tier of a deployment from its pinned remote target config,
    /// managed container record, or host/deployment naming instead of hardcoding `"prod"` (`F04`).
    pub(crate) fn infer_deployment_env_tier(&self, dep: &FadeDeployment) -> String {
        let host = dep.target_host_id.trim();
        if !host.is_empty()
            && host != "local"
            && let Ok(store) = wpmmcc_remote_deploy::config::load_targets_store(&self.profile.data_dir)
            && let Some(target) = store.targets.iter().find(|t| t.target_id == host)
        {
            let tier = target.env_tier.trim();
            if !tier.is_empty() {
                return tier.to_string();
            }
        }
        if let Ok(v2_dir) = self.v2_store_dir_pub() {
            let containers_file = v2_dir.join("containers.json");
            if containers_file.is_file()
                && let Ok(raw) = fs::read_to_string(&containers_file)
                && let Ok(ctrs) = serde_json::from_str::<Vec<wpmmcc_protocol::ManagedContainerRecord>>(&raw)
                && let Some(c) = ctrs.iter().find(|c| {
                    dep.container_id
                        .as_deref()
                        .is_some_and(|cid| c.container_id == cid)
                        || c.deployment_id.as_deref() == Some(dep.deployment_id.as_str())
                })
                && let Some(stage) = c.env_stage.as_deref().map(str::trim).filter(|s| !s.is_empty())
            {
                return stage.to_string();
            }
        }
        if host == "local" {
            return "local".to_string();
        }
        let lower_host = host.to_ascii_lowercase();
        let lower_dep = dep.deployment_id.to_ascii_lowercase();
        if lower_host.contains("staging")
            || lower_host.contains("stage")
            || lower_host.contains("test")
            || lower_dep.contains("staging")
            || lower_dep.contains("stage")
            || lower_dep.contains("test")
        {
            "staging".to_string()
        } else if lower_host.contains("prod") || lower_dep.contains("prod") {
            "production".to_string()
        } else if lower_host.contains("dev") || lower_dep.contains("dev") {
            "dev".to_string()
        } else {
            "unknown".to_string()
        }
    }

    /// Execute a location-aware health probe (`F04`):
    /// - Genuinely local bindings probe `127.0.0.1:<port>`.
    /// - Remote bindings NEVER probe local `127.0.0.1`; they attempt an authorized
    ///   Org Bastion or pinned SSH remote probe, and fail honestly to `health_status: "unknown"`
    ///   when no authorized remote probe channel is reachable.
    pub(crate) async fn probe_target_health_authorized(
        &self,
        host_id: &str,
        driver_or_target_kind: Option<&str>,
        port: u16,
        deployment_id: Option<&str>,
        container_id: Option<&str>,
    ) -> DeploymentHealthProbeEvidence {
        let observed_at = Utc::now().to_rfc3339();
        if is_local_host_binding(host_id, driver_or_target_kind) {
            let (ok, detail) = tokio::task::spawn_blocking(move || probe_local_http_health(port))
                .await
                .unwrap_or_else(|e| (false, format!("probe_task_join_error: {e}")));
            let reachable = ok
                || (!detail.is_empty()
                    && detail != "tcp_unreachable"
                    && detail != "invalid socket addr");
            return DeploymentHealthProbeEvidence {
                health_status: if ok { "healthy" } else { "unhealthy" }.to_string(),
                probe_location: format!("local:127.0.0.1:{port}"),
                probe_reachable: reachable,
                host_id: "local".to_string(),
                deployment_id: deployment_id.map(str::to_string),
                observed_at,
                detail,
                channel: "local_loopback_http".to_string(),
            };
        }

        let clean_host = if host_id.trim().is_empty() {
            "unknown"
        } else {
            host_id.trim()
        };
        let probe_location = format!("remote:{clean_host}");

        let reg = match self.load_fade_registry() {
            Ok(r) => r,
            Err(err) => {
                return DeploymentHealthProbeEvidence {
                    health_status: "unknown".to_string(),
                    probe_location,
                    probe_reachable: false,
                    host_id: clean_host.to_string(),
                    deployment_id: deployment_id.map(str::to_string),
                    observed_at,
                    detail: format!("workspace registry unavailable for remote probe: {}", err.message),
                    channel: "remote_probe_unavailable".to_string(),
                };
            }
        };

        let is_org_ws = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == reg.active_workspace_id)
            .is_some_and(|w| w.workspace_type == FadeWorkspaceType::Organization);

        if is_org_ws {
            // Organization workspace MUST route exclusively via authorized Org Bastion (never local SSH keys or 127.0.0.1).
            if let Err(err) = self.enforce_v2_active_workspace_auth(
                &CallerContext::HumanUi,
                FadeAction::BastionUse,
                Some(clean_host),
            ) {
                return DeploymentHealthProbeEvidence {
                    health_status: "unknown".to_string(),
                    probe_location,
                    probe_reachable: false,
                    host_id: clean_host.to_string(),
                    deployment_id: deployment_id.map(str::to_string),
                    observed_at,
                    detail: format!("org bastion probe unauthorized or revoked: {}", err.message),
                    channel: "org_bastion_denied".to_string(),
                };
            }
            let bastion_req = wpmmcc_protocol::OrgBastionExecRequest {
                host_id: clean_host.to_string(),
                action: "probe".to_string(),
                container_id: container_id.map(str::to_string),
                compose_action: None,
                compose_yaml: None,
                service_name: deployment_id.map(str::to_string),
                tail_lines: None,
            };
            return match Box::pin(self.call_org_bastion(
                &CallerContext::HumanUi,
                "probe",
                &bastion_req,
            ))
            .await
            {
                Ok(Some(resp)) => {
                    if resp.ok && resp.exit_code == Some(0) {
                        DeploymentHealthProbeEvidence {
                            health_status: "healthy".to_string(),
                            probe_location,
                            probe_reachable: true,
                            host_id: clean_host.to_string(),
                            deployment_id: deployment_id.map(str::to_string),
                            observed_at,
                            detail: resp.stdout_redacted.trim().to_string(),
                            channel: "org_bastion".to_string(),
                        }
                    } else if resp.exit_code.is_some() {
                        DeploymentHealthProbeEvidence {
                            health_status: "unhealthy".to_string(),
                            probe_location,
                            probe_reachable: true,
                            host_id: clean_host.to_string(),
                            deployment_id: deployment_id.map(str::to_string),
                            observed_at,
                            detail: format!(
                                "bastion_exit={:?} {}",
                                resp.exit_code,
                                resp.stderr_redacted.trim()
                            ),
                            channel: "org_bastion".to_string(),
                        }
                    } else {
                        DeploymentHealthProbeEvidence {
                            health_status: "unknown".to_string(),
                            probe_location,
                            probe_reachable: false,
                            host_id: clean_host.to_string(),
                            deployment_id: deployment_id.map(str::to_string),
                            observed_at,
                            detail: format!("bastion probe failed: {}", resp.stderr_redacted.trim()),
                            channel: "org_bastion".to_string(),
                        }
                    }
                }
                Ok(None) => DeploymentHealthProbeEvidence {
                    health_status: "unknown".to_string(),
                    probe_location,
                    probe_reachable: false,
                    host_id: clean_host.to_string(),
                    deployment_id: deployment_id.map(str::to_string),
                    observed_at,
                    detail: "org bastion endpoint not configured for remote probe".to_string(),
                    channel: "org_bastion_unavailable".to_string(),
                },
                Err(err) => DeploymentHealthProbeEvidence {
                    health_status: "unknown".to_string(),
                    probe_location,
                    probe_reachable: false,
                    host_id: clean_host.to_string(),
                    deployment_id: deployment_id.map(str::to_string),
                    observed_at,
                    detail: format!("org bastion probe unreachable: {}", err.message),
                    channel: "org_bastion_unavailable".to_string(),
                },
            };
        }

        // Personal workspace remote host: attempt authorized probe via pinned SSH target only.
        if let Err(err) = self.require_remote_app_host(
            &reg,
            &reg.active_workspace_id,
            clean_host,
            &CallerContext::HumanUi,
        ) {
            return DeploymentHealthProbeEvidence {
                health_status: "unknown".to_string(),
                probe_location,
                probe_reachable: false,
                host_id: clean_host.to_string(),
                deployment_id: deployment_id.map(str::to_string),
                observed_at,
                detail: format!("authorized remote SSH probe unavailable: {}", err.message),
                channel: "remote_ssh_unavailable".to_string(),
            };
        }

        match Box::pin(self.connect_remote(clean_host)).await {
            Err(err) => DeploymentHealthProbeEvidence {
                health_status: "unknown".to_string(),
                probe_location,
                probe_reachable: false,
                host_id: clean_host.to_string(),
                deployment_id: deployment_id.map(str::to_string),
                observed_at,
                detail: format!("remote SSH probe unreachable: {}", err.message),
                channel: "remote_ssh_unreachable".to_string(),
            },
            Ok((target, mut session)) => {
                let probe_cmd = format!(
                    "if command -v curl >/dev/null 2>&1; then curl -sS --max-time 3 -o /dev/null -w '%{{http_code}}' http://127.0.0.1:{port}/health; elif command -v wget >/dev/null 2>&1; then wget -q -T 3 -O /dev/null -S http://127.0.0.1:{port}/health 2>&1 | head -n 1; else echo NO_HTTP_PROBE_TOOL; fi"
                );
                match session.exec_redacted(&probe_cmd, Some(&target.auth)).await {
                    Ok(out) => {
                        let text = out.stdout.trim().to_string();
                        if text == "NO_HTTP_PROBE_TOOL" {
                            DeploymentHealthProbeEvidence {
                                health_status: "unknown".to_string(),
                                probe_location,
                                probe_reachable: true,
                                host_id: clean_host.to_string(),
                                deployment_id: deployment_id.map(str::to_string),
                                observed_at,
                                detail: "remote host reachable via SSH but lacks curl/wget for HTTP health probe".to_string(),
                                channel: "remote_ssh_pinned".to_string(),
                            }
                        } else if out.exit_code == 0 && (text == "200" || text.contains(" 200 ")) {
                            DeploymentHealthProbeEvidence {
                                health_status: "healthy".to_string(),
                                probe_location,
                                probe_reachable: true,
                                host_id: clean_host.to_string(),
                                deployment_id: deployment_id.map(str::to_string),
                                observed_at,
                                detail: format!("remote_http_status={text}"),
                                channel: "remote_ssh_pinned".to_string(),
                            }
                        } else {
                            DeploymentHealthProbeEvidence {
                                health_status: "unhealthy".to_string(),
                                probe_location,
                                probe_reachable: true,
                                host_id: clean_host.to_string(),
                                deployment_id: deployment_id.map(str::to_string),
                                observed_at,
                                detail: format!(
                                    "remote_http_exit={} stdout={} stderr={}",
                                    out.exit_code,
                                    text,
                                    out.stderr.trim()
                                ),
                                channel: "remote_ssh_pinned".to_string(),
                            }
                        }
                    }
                    Err(e) => DeploymentHealthProbeEvidence {
                        health_status: "unknown".to_string(),
                        probe_location,
                        probe_reachable: false,
                        host_id: clean_host.to_string(),
                        deployment_id: deployment_id.map(str::to_string),
                        observed_at,
                        detail: format!("remote SSH exec failed: {e}"),
                        channel: "remote_ssh_exec_error".to_string(),
                    },
                }
            }
        }
    }
}

#[cfg(not(test))]
fn spawn_real_local_http_app(
    _: &str, _: &Path, _: u16, _: &str, _: bool,
) -> Result<u32, CommandError> {
    Err(fade_err(ErrorCode::EnvUnavailable, "HTTP 测试驱动不可用于正式部署", ""))
}

#[cfg(test)]
fn spawn_real_local_http_app(
    deployment_id: &str,
    app_root: &Path,
    port: u16,
    version: &str,
    simulate_unhealthy_http: bool,
) -> Result<u32, CommandError> {
    fs::create_dir_all(app_root).map_err(|e| {
        fade_err(
            ErrorCode::InternalError,
            format!("创建应用运行目录失败: {e}"),
            "请检查目录权限。",
        )
    })?;
    // Pre-check port availability on loopback
    if StdTcpListener::bind(("127.0.0.1", port)).is_err() {
        return Err(fade_err(
            ErrorCode::ResourceBusy,
            format!("本地端口 {port} 已被占用，部署启动被拒绝 (F03-05)"),
            "请更换空闲端口或停止冲突实例。",
        ));
    }

    let status_code = if simulate_unhealthy_http { 503 } else { 200 };
    let server_py = app_root.join("_fade_http_runner.py");
    let script = format!(
        r#"import http.server, json, socketserver, sys
PORT = {port}
VER = {ver:?}
CODE = {status_code}
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args): pass
    def do_GET(self):
        if self.path.startswith("/health"):
            body = json.dumps({{"ok": CODE == 200, "version": VER}}).encode()
            self.send_response(CODE)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            body = f"<html><body><h1>FADE App {{VER}}</h1></body></html>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True
with ReusableTCPServer(("127.0.0.1", PORT), Handler) as httpd:
    httpd.serve_forever()
"#,
        port = port,
        ver = version,
        status_code = status_code
    );
    atomic_write_bytes(&server_py, script.as_bytes()).map_err(|e| {
        fade_err(
            ErrorCode::InternalError,
            format!("写入应用启动引导失败: {e}"),
            "请检查磁盘空间。",
        )
    })?;

    let mut child = Command::new("python3")
        .arg(&server_py)
        .current_dir(app_root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            fade_err(
                ErrorCode::EnvUnavailable,
                format!("启动本地业务进程失败: {e}"),
                "请确认 python3 运行时可用。",
            )
        })?;
    let pid = child.id();

    // Wait up to 2.5s for TCP port to accept connections
    let mut listening = false;
    for _ in 0..25 {
        if let Ok(Some(_)) = child.try_wait() {
            return Err(fade_err(
                ErrorCode::EnvUnavailable,
                "应用进程启动后立即退出",
                "请检查应用配置与端口冲突。",
            ));
        }
        if TcpStream::connect_timeout(
            &format!("127.0.0.1:{port}").parse().unwrap(),
            Duration::from_millis(100),
        )
        .is_ok()
        {
            listening = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !listening {
        let _ = child.kill();
        let _ = child.wait();
        return Err(fade_err(
            ErrorCode::EnvUnavailable,
            format!("应用未能在预期时间内监听端口 127.0.0.1:{port}"),
            "请检查启动日志。",
        ));
    }

    app_proc_map()
        .lock()
        .expect("proc lock")
        .insert(deployment_id.to_string(), child);
    Ok(pid)
}

pub(crate) fn native_platform() -> String {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{}-{arch}", std::env::consts::OS)
}

pub(crate) fn builtin_fade_public_templates() -> Vec<FadeTemplateCatalogEntry> {
    vec![
        FadeTemplateCatalogEntry {
            template_id: "tpl_official_wordpress_site".into(),
            catalog_scope: "public_official".into(),
            organization_id: None,
            resource_kind: "app_template".into(),
            name: "WordPress Content Site (FADE Direct App)".into(),
            version: "1.0.0".into(),
            license_spdx: "GPL-2.0-or-later".into(),
            has_stack_detected: true,
            has_generated_deploy_config: true,
            official_maintained: true,
            verifications: vec![],
            summary: "WordPress + MariaDB Compose，尚无平台实装证明".into(),
        },
        FadeTemplateCatalogEntry {
            template_id: "tpl_official_n8n_workflows".into(),
            catalog_scope: "public_official".into(),
            organization_id: None,
            resource_kind: "app_template".into(),
            name: "n8n Workflows".into(),
            version: "1.0.0".into(),
            license_spdx: "LicenseRef-n8n-Sustainable-Use".into(),
            has_stack_detected: true,
            has_generated_deploy_config: true,
            official_maintained: true,
            verifications: vec![],
            summary: "n8n Compose，尚无平台实装证明".into(),
        },
        FadeTemplateCatalogEntry {
            template_id: "tpl_official_wiki_experimental".into(),
            catalog_scope: "public_official".into(),
            organization_id: None,
            resource_kind: "app_template".into(),
            name: "Official Experimental Wiki (T2 Generic Compose)".into(),
            version: "0.3.0".into(),
            license_spdx: "MIT".into(),
            has_stack_detected: true,
            has_generated_deploy_config: true,
            official_maintained: true,
            verifications: vec![],
            summary: "通用安全校验 Compose 配方示例（T2：显式确认可尝试安装）".into(),
        },
        FadeTemplateCatalogEntry {
            template_id: "tpl_closed_binary_appliance".into(),
            catalog_scope: "public_community".into(),
            organization_id: None,
            resource_kind: "app_template".into(),
            name: "Closed-License Binary Appliance (No Source)".into(),
            version: "1.0.0".into(),
            license_spdx: "Proprietary-No-Modify".into(),
            has_stack_detected: true,
            has_generated_deploy_config: true,
            official_maintained: false,
            verifications: vec![],
            summary: "仅运行产物无源码且许可证禁止二开（用于验证 Q08 拒绝转开发）".into(),
        },
        FadeTemplateCatalogEntry {
            template_id: "tpl_experimental_unverified_t2".into(),
            catalog_scope: "oss_catalog".into(),
            organization_id: None,
            resource_kind: "app_template".into(),
            name: "Experimental Wiki Blueprint (T2 Try-Install Only)".into(),
            version: "0.3.0".into(),
            license_spdx: "MIT".into(),
            has_stack_detected: true,
            has_generated_deploy_config: true,
            official_maintained: false,
            verifications: vec![],
            summary: "已生成可检查部署配置但未经真实安装探活（T2：仅允许显式确认尝试安装）".into(),
        },
        FadeTemplateCatalogEntry {
            template_id: "tpl_official_dev_starter_t1".into(),
            catalog_scope: "public_official".into(),
            organization_id: None,
            resource_kind: "dev_template".into(),
            name: "Rust + Web Fullstack Dev Starter (T1 Dev Import)".into(),
            version: "1.0.0".into(),
            license_spdx: "Apache-2.0".into(),
            has_stack_detected: true,
            has_generated_deploy_config: false,
            official_maintained: true,
            verifications: vec![],
            summary: "已识别技术栈的开发模板（T1：仅支持导入开发，禁止伪装一键直装应用）".into(),
        },
        FadeTemplateCatalogEntry {
            template_id: "tpl_catalog_only_t0".into(),
            catalog_scope: "oss_catalog".into(),
            organization_id: None,
            resource_kind: "oss_project".into(),
            name: "Raw Directory Entry (T0 View Only)".into(),
            version: "0.1.0".into(),
            license_spdx: "Apache-2.0".into(),
            has_stack_detected: false,
            has_generated_deploy_config: false,
            official_maintained: false,
            verifications: vec![],
            summary: "仅有目录索引资料（T0：仅可查看分析，不可一键安装）".into(),
        },
    ]
}

/// T06: Fine-grained template source taxonomy (`official_curated` | `official_indexed` | `community` | `this_org`).
pub(crate) fn compute_template_source_origin(entry: &FadeTemplateCatalogEntry) -> &'static str {
    match entry.catalog_scope.as_str() {
        "org_private" => "this_org",
        "public_official" if entry.official_maintained => "official_curated",
        "oss_catalog" => "official_indexed",
        "public" if entry.template_id.starts_with("oss_tpl_") => "official_indexed",
        "public_community" => "community",
        _ if entry.official_maintained => "official_curated",
        _ => "community",
    }
}

/// C03: Honest per-app capability metadata for `FadeAppsCenter` (`fade_app_list`).
pub(crate) fn compute_fade_app_capabilities(
    app: &FadeApplication,
    deployments: &[FadeDeployment],
    projects: &[FadeProjectRecord],
) -> Value {
    let app_deps: Vec<&FadeDeployment> = deployments
        .iter()
        .filter(|d| d.app_id == app.app_id)
        .collect();
    let deployment_count = app_deps.len();
    let requires_deployment_selection = deployment_count > 1;
    let mut notes: Vec<String> = Vec::new();

    let can_backup = match app.app_type {
        wpmmcc_protocol::FadeAppType::Shortcut => {
            notes.push("快捷方式应用不含受管容器与数据卷，不支持容器备份。".into());
            false
        }
        wpmmcc_protocol::FadeAppType::DataConnection => {
            notes.push("数据连接应用仅保存受控连接配置，不支持容器数据卷备份。".into());
            false
        }
        wpmmcc_protocol::FadeAppType::ContainerService
        | wpmmcc_protocol::FadeAppType::ProjectOutput => {
            if deployment_count == 0 {
                notes.push("当前应用尚未生成部署实例，无可备份的运行数据。".into());
                false
            } else {
                if requires_deployment_selection {
                    notes.push(format!(
                        "当前应用共有 {deployment_count} 个部署实例，备份时必须显式指定 deployment_id。"
                    ));
                }
                true
            }
        }
    };

    let can_open_source_project = app
        .source_project_id
        .as_deref()
        .is_some_and(|pid| projects.iter().any(|p| p.envelope.asset_id == pid));

    let can_derive_project = match app.app_type {
        wpmmcc_protocol::FadeAppType::Shortcut | wpmmcc_protocol::FadeAppType::DataConnection => {
            notes.push("快捷方式与数据连接应用不支持派生为开发项目。".into());
            false
        }
        wpmmcc_protocol::FadeAppType::ContainerService
        | wpmmcc_protocol::FadeAppType::ProjectOutput => {
            if !app.has_source_code
                || app
                    .source_archive_path
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .is_empty()
            {
                notes.push("该应用缺少可编辑源码包，不支持从运行态派生开发项目 (Q08)。".into());
                false
            } else if !app.license_allows_modification {
                notes.push(format!(
                    "当前许可证 `{}` 不允许二次修改或派生开发项目 (Q08)。",
                    app.license_spdx
                ));
                false
            } else {
                true
            }
        }
    };

    json!({
        "can_backup": can_backup,
        "can_open_source_project": can_open_source_project,
        "can_derive_project": can_derive_project,
        "requires_deployment_selection": requires_deployment_selection,
        "deployment_count": deployment_count,
        "capability_notes": notes,
    })
}

fn license_allows_modification(lic: &str) -> bool {
    let lower = lic.trim().to_ascii_lowercase();
    !(lower.is_empty()
        || lower == "unlicensed"
        || lower.contains("no-modify")
        || lower.contains("proprietary"))
}

fn resolve_project_publish_license(
    explicit_license: Option<&str>,
    explicit_license_spdx: Option<&str>,
    proj_root: &Path,
    package_root: &Path,
) -> String {
    if let Some(lic) = explicit_license
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return lic.to_string();
    }
    if let Some(lic) = explicit_license_spdx
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return lic.to_string();
    }
    if let Ok(raw) = fs::read_to_string(proj_root.join("wpmmcc.json"))
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
        && let Some(lic) = val
            .get("license")
            .or_else(|| val.get("license_spdx"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return lic.to_string();
    }
    if let Some(detected) =
        wpmmcc_pm_engine::github_scan::detect_repo_license(proj_root, package_root)
    {
        return detected;
    }
    "UNLICENSED".to_string()
}

fn should_skip_release_entry_name(name: &str) -> bool {
    matches!(
        name,
        ".git" | "target" | "node_modules" | ".wpmmcc-dev" | ".DS_Store"
    )
}

fn build_deterministic_release_tar_gz(package_root: &Path) -> Result<(Vec<u8>, String), CommandError> {
    let mut files: Vec<(String, PathBuf, bool)> = Vec::new();
    let walker = walkdir::WalkDir::new(package_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let name = entry.file_name().to_string_lossy();
            !should_skip_release_entry_name(&name)
        });

    for entry_res in walker {
        let entry = entry_res.map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("扫描项目发布目录失败: {e}"),
                "",
            )
        })?;
        if entry.depth() == 0 || entry.path_is_symlink() || !entry.file_type().is_file() {
            continue;
        }
        let rel = entry.path().strip_prefix(package_root).map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("计算项目相对路径失败: {e}"),
                "",
            )
        })?;
        let rel_posix = rel
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");
        if rel_posix.is_empty() {
            continue;
        }
        #[cfg(unix)]
        let is_exec = {
            use std::os::unix::fs::PermissionsExt;
            entry
                .metadata()
                .map(|m| m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        };
        #[cfg(not(unix))]
        let is_exec = false;
        files.push((rel_posix, entry.path().to_path_buf(), is_exec));
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut tree_hasher = Sha256::new();
    let gz = flate2::GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), flate2::Compression::default());
    let mut tar_builder = tar::Builder::new(gz);
    tar_builder.mode(tar::HeaderMode::Deterministic);

    for (rel_posix, abs_path, is_exec) in &files {
        let bytes = fs::read(abs_path).map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("读取项目发布文件 `{rel_posix}` 失败: {e}"),
                "",
            )
        })?;
        tree_hasher.update((rel_posix.len() as u64).to_be_bytes());
        tree_hasher.update(rel_posix.as_bytes());
        tree_hasher.update((bytes.len() as u64).to_be_bytes());
        tree_hasher.update(&bytes);

        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(if *is_exec { 0o755 } else { 0o644 });
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        tar_builder
            .append_data(&mut header, rel_posix, &bytes[..])
            .map_err(|e| {
                fade_err(
                    ErrorCode::InternalError,
                    format!("写入发布归档条目 `{rel_posix}` 失败: {e}"),
                    "",
                )
            })?;
    }

    let gz_encoder = tar_builder.into_inner().map_err(|e| {
        fade_err(
            ErrorCode::InternalError,
            format!("完成 tar 归档失败: {e}"),
            "",
        )
    })?;
    let tar_gz_bytes = gz_encoder.finish().map_err(|e| {
        fade_err(
            ErrorCode::InternalError,
            format!("完成 gzip 压缩失败: {e}"),
            "",
        )
    })?;
    let tree_sha = format!("{:x}", tree_hasher.finalize());
    Ok((tar_gz_bytes, tree_sha))
}

impl CommandBus {
    pub(crate) fn compute_template_installability(
        &self,
        entry: &FadeTemplateCatalogEntry,
        tier: wpmmcc_protocol::TemplateMaturityTier,
    ) -> (bool, Option<String>, Option<String>) {
        match tier {
            wpmmcc_protocol::TemplateMaturityTier::T0 => (
                false,
                None,
                Some("该模板为 T0 仅资料索引，尚无技术栈与部署配置，仅支持查看分析。".into()),
            ),
            wpmmcc_protocol::TemplateMaturityTier::T1 => (
                false,
                Some("dev_import".into()),
                Some("该模板为 T1 开发起点模板，仅支持导入开发项目，不可一键直装为应用。".into()),
            ),
            _ if entry.resource_kind == "dev_template" => (
                false,
                Some("dev_import".into()),
                Some("开发模板仅支持导入为开发项目，不可一键直装。".into()),
            ),
            _ if entry.template_id == "tpl_closed_binary_appliance" => (
                false,
                None,
                Some("闭源二进制示例缺少受校验的 Compose 执行器。".into()),
            ),
            _ => {
                if entry.catalog_scope == "org_private" {
                    let exec = match entry.resource_kind.as_str() {
                        "skill" => "org_skill_mount",
                        "project_template" | "dev_template" => "org_project_import",
                        _ => "org_approved",
                    };
                    (true, Some(exec.to_string()), None)
                } else if let Some(recipe) = self.resolve_template_compose_recipe(&entry.template_id) {
                    (true, Some(recipe.executor_kind.to_string()), None)
                } else {
                    (
                        false,
                        None,
                        Some("该模板尚未提供通过安全校验的 Compose 执行配方。".into()),
                    )
                }
            }
        }
    }
    pub fn is_fade_command(req: &CommandRequest) -> bool {
        matches!(
            req,
            CommandRequest::FadeWorkspaceList
                | CommandRequest::FadeWorkspaceProbeOrgInfo { .. }
                | CommandRequest::FadeWorkspaceConnectOrg { .. }
                | CommandRequest::FadeWorkspaceAcceptInviteAndConnect { .. }
                | CommandRequest::FadeWorkspaceSwitch { .. }
                | CommandRequest::FadeWorkspaceDisconnect { .. }
                | CommandRequest::FadeRevocationSync { .. }
                | CommandRequest::FadeLegacyMigrate { .. }
                | CommandRequest::FadeAppList { .. }
                | CommandRequest::FadeAppRegisterTyped { .. }
                | CommandRequest::FadeAppInstallDirect { .. }
                | CommandRequest::FadeProjectPublishRelease { .. }
                | CommandRequest::FadeAppDeployManage { .. }
                | CommandRequest::FadeAppConvertToProject { .. }
                | CommandRequest::FadeTemplateCatalogQuery { .. }
                | CommandRequest::FadeOrgTemplateManage { .. }
                | CommandRequest::OrgTemplateSubmit { .. }
                | CommandRequest::OrgTemplateReview { .. }
                | CommandRequest::OrgTemplatePolicyUpdate { .. }
                | CommandRequest::OrgTemplateMaterialize { .. }
                | CommandRequest::FadeAppShortcutLaunch { .. }
                | CommandRequest::FadeTaskQueueList { .. }
                | CommandRequest::FadeTaskQueueManage { .. }
                | CommandRequest::FadeTaskProjectKanbanSummary { .. }
                | CommandRequest::DataConnectionList { .. }
                | CommandRequest::FadeProjectExportGuard { .. }
        )
    }

    fn fade_root_dir(&self) -> PathBuf {
        self.profile.data_dir.join("fade")
    }

    fn fade_registry_path(&self) -> PathBuf {
        self.fade_root_dir().join("workspaces_registry.json")
    }

    pub(crate) fn fade_workspace_dir(&self, workspace_id: &str) -> PathBuf {
        let safe: String = workspace_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.fade_root_dir().join("workspaces").join(safe)
    }

    fn fade_partition_store_path(&self, workspace_id: &str) -> PathBuf {
        self.fade_workspace_dir(workspace_id)
            .join("partition_state.json")
    }

    /// Resolve workspace-isolated `v2-state` storage directory (`personal` -> `<data_dir>/v2-state`,
    /// organization workspaces -> `<data_dir>/fade/workspaces/<ws_id>/v2-state`).
    pub(crate) fn v2_workspace_store_dir(&self) -> Result<PathBuf, CommandError> {
        let active_ws = self
            .load_fade_registry()
            .map(|r| r.active_workspace_id)
            .unwrap_or_else(|_| PERSONAL_WORKSPACE_ID.to_string());
        let dir = if active_ws == PERSONAL_WORKSPACE_ID || active_ws.trim().is_empty() {
            self.profile.data_dir.join("v2-state")
        } else {
            self.fade_workspace_dir(&active_ws).join("v2-state")
        };
        fs::create_dir_all(&dir).map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("创建空间隔离 v2 状态目录失败: {e}"),
                "请检查本地磁盘权限。",
            )
        })?;
        Ok(dir)
    }

    pub(crate) fn v2_store_dir_for_ws(&self, ws_id: &str) -> Result<PathBuf, CommandError> {
        let dir = if ws_id.trim() == PERSONAL_WORKSPACE_ID || ws_id.trim().is_empty() {
            self.profile.data_dir.join("v2-state")
        } else {
            self.fade_workspace_dir(ws_id.trim()).join("v2-state")
        };
        fs::create_dir_all(&dir).map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("创建工作空间 `{ws_id}` v2-state 目录失败: {e}"),
                "",
            )
        })?;
        Ok(dir)
    }

    /// Project synced official `deployable_service` OSS items (`oss_tpl_<slug>`) into FADE template entries.
    pub(crate) fn project_synced_oss_into_fade_templates(
        &self,
        _plat: &str,
    ) -> Vec<FadeTemplateCatalogEntry> {
        let Some(cached) = self.load_cached_official_catalog() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for it in &cached.oss_items {
            if !(it.status.is_empty() || it.status == "active") {
                continue;
            }
            if !it.delivery_form.is_empty() && it.delivery_form != "deployable_service" {
                continue;
            }
            let slug_part = if it.slug.trim().is_empty() {
                format!("item-{}", it.id)
            } else {
                format!("{}-{}", it.slug.trim(), it.id)
            };
            // Catalog discovery does not identify an installable release or platform test.
            let ver = String::new();
            let lic = it.license.trim().to_owned();
            // Push canonical `oss_tpl_<slug>-<id>` (and alias `oss_tpl_<slug>` if unique)
            out.push(FadeTemplateCatalogEntry {
                template_id: format!("oss_tpl_{slug_part}"),
                catalog_scope: "public".into(),
                organization_id: None,
                resource_kind: "app_template".into(),
                name: it.name.clone(),
                version: ver.clone(),
                license_spdx: lic.clone(),
                has_stack_detected: false,
                has_generated_deploy_config: false,
                official_maintained: false,
                verifications: vec![],
                summary: format!("[Official OSS {}] {} ({})", it.tier, it.desc, it.url),
            });
            if !it.slug.trim().is_empty() {
                let short_id = format!("oss_tpl_{}", it.slug.trim());
                if !out.iter().any(|e| e.template_id == short_id) {
                    out.push(FadeTemplateCatalogEntry {
                        template_id: short_id,
                        catalog_scope: "public".into(),
                        organization_id: None,
                        resource_kind: "app_template".into(),
                        name: it.name.clone(),
                        version: ver,
                        license_spdx: lic,
                        has_stack_detected: false,
                        has_generated_deploy_config: false,
                        official_maintained: false,
                        verifications: vec![],
                        summary: format!("[Official OSS {}] {} ({})", it.tier, it.desc, it.url),
                    });
                }
            }
        }
        out
    }

    /// Ensure a 1:1 paired `ManagedContainerRecord` (`binding_kind = "app_deployment"`) exists and stays in sync with `FadeDeployment`.
    pub(crate) fn sync_app_deployment_container(
        &self,
        ws_id: &str,
        app: &FadeApplication,
        dep: &FadeDeployment,
        release_ver: &str,
    ) -> Result<String, CommandError> {
        let store = self.v2_store_dir_for_ws(ws_id)?;
        let containers_file = store.join("containers.json");
        let mut containers = load_container_records(&containers_file)?;

        let existing_idx = containers.iter().position(|c| {
            dep.container_id
                .as_deref()
                .is_some_and(|cid| c.container_id == cid)
                || (c.binding_kind == "app_deployment"
                    && c.deployment_id.as_deref() == Some(dep.deployment_id.as_str()))
        });
        let now = Utc::now().to_rfc3339();
        let cid = dep.container_id.clone()
            .or_else(|| existing_idx.map(|i| containers[i].container_id.clone()))
            .unwrap_or_else(|| format!("ctr_app_{}", &Uuid::new_v4().simple().to_string()[..10]));
        let created_at = existing_idx
            .map(|i| containers[i].created_at.clone())
            .unwrap_or_else(|| now.clone());

        let t_kind = if dep.target_host_id == "local" {
            "local".to_string()
        } else {
            "remote".to_string()
        };
        let status = match dep.runtime_state.as_str() {
            "runtime_running" => "running".to_string(),
            "stopped" => "stopped".to_string(),
            other => other.to_string(),
        };
        let driver_desc = format!(
            "{} (pid={})",
            dep.driver_kind,
            dep.runtime_pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "none".into())
        );
        let safe_name = app
            .name
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                    ch.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect::<String>()
            .trim_matches('-')
            .to_string();
        let ctr_name = if safe_name.is_empty() {
            format!("app-{}", app.app_id)
        } else {
            format!("app-{safe_name}-{}", dep.host_port)
        };

        let resolved_recipe = app
            .source_template_id
            .as_deref()
            .and_then(|tid| self.resolve_template_compose_recipe(tid));
        let rec = wpmmcc_protocol::ManagedContainerRecord {
            container_id: cid.clone(),
            name: ctr_name,
            target_kind: t_kind.clone(),
            server_id: if t_kind == "remote" {
                Some(dep.target_host_id.clone())
            } else {
                None
            },
            server_name: if t_kind == "remote" {
                Some(dep.target_host_id.clone())
            } else {
                None
            },
            base_preset: "app-runtime".into(),
            image: if matches!(dep.driver_kind.as_str(), "docker_compose" | "remote_ssh_compose")
                && let Some(ref r) = resolved_recipe
            {
                r.image.clone()
            } else {
                format!("wpmmcc-app/{}:{release_ver}", app.app_id)
            },
            binding_kind: "app_deployment".into(),
            git_url: None,
            project_id: app.source_project_id.clone(),
            project_dir: None,
            app_id: Some(app.app_id.clone()),
            deployment_id: Some(dep.deployment_id.clone()),
            env_stage: Some("prod".into()),
            host_port: dep.host_port,
            container_port: if matches!(dep.driver_kind.as_str(), "docker_compose" | "remote_ssh_compose") {
                resolved_recipe.as_ref().map(|r| r.container_port).unwrap_or(80)
            } else { dep.host_port },
            status,
            runtime_driver: driver_desc,
            tunnel_domain: existing_idx.and_then(|i| containers[i].tunnel_domain.clone()),
            auto_hardened_keys: vec![],
            created_at,
            updated_at: now,
        };
        if let Some(i) = existing_idx {
            containers[i] = rec;
        } else {
            containers.push(rec);
        }
        atomic_write_json(&containers_file, &containers)
            .map_err(|e| fade_err(ErrorCode::InternalError, format!("同步应用容器记录失败: {e}"), ""))?;
        Ok(cid)
    }

    /// Remove paired `app_deployment` container(s) when an application is uninstalled.
    pub(crate) fn remove_app_deployment_containers(
        &self,
        ws_id: &str,
        app_id: &str,
        dep_ids: &[String],
    ) -> Result<Vec<String>, CommandError> {
        let store = self.v2_store_dir_for_ws(ws_id)?;
        let containers_file = store.join("containers.json");
        let mut containers = load_container_records(&containers_file)?;
        let mut removed = Vec::new();
        containers.retain(|c| {
            let should_remove = c.binding_kind == "app_deployment"
                && c.app_id.as_deref() == Some(app_id)
                    && c.deployment_id
                        .as_ref()
                        .is_some_and(|did| dep_ids.contains(did));
            if should_remove {
                removed.push(c.container_id.clone());
            }
            !should_remove
        });
        if !removed.is_empty() {
            write_secret_json_0600(&containers_file, &containers)?;
        }
        Ok(removed)
    }

    /// Synchronize an `AdeTaskAssignment` (stateful project worktree OR stateless business follow-up OR container ops)
    /// into the active workspace's FADE task ledger (`FadeQueuedTask`) with 5-tuple workspace pinning (`Q06`).
    pub(crate) fn upsert_linked_fade_task_from_ade(
        &self,
        rec: &wpmmcc_protocol::AdeTaskAssignment,
    ) -> Result<String, CommandError> {
        let reg = self.load_fade_registry()?;
        let ws_id = reg.active_workspace_id.clone();
        let ws = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == ws_id)
            .cloned()
            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "活跃工作空间不存在", ""))?;
        let mut part = self.load_workspace_partition(&ws_id)?;
        let tid = rec
            .linked_fade_task_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("ftsk_ade_{}", &rec.assignment_id[4.min(rec.assignment_id.len())..]));
        let now = Utc::now().to_rfc3339();
        let (f_status, pct) = match rec.status.as_str() {
            "assigned" => ("queued", 15),
            "running" => ("running", 50),
            "following_up" => ("running", 75),
            "review_needed" | "changes_requested" => ("running", 85),
            "paused" => ("paused", 80),
            "resolved" => ("succeeded", 100),
            _ => ("running", 50),
        };
        let task_kind = format!("ade:{}:{}", rec.scope_kind, rec.lifecycle_mode);
        let summary = if rec.lifecycle_mode == "stateless_followup" {
            Some(format!(
                "[Stateless Round #{}] agent={} health={}",
                rec.followup_rounds,
                rec.assigned_agent_id,
                rec.last_health_snapshot.as_deref().unwrap_or("pending")
            ))
        } else {
            Some(format!(
                "[ADE {}] agent={} status={} files={}",
                rec.item_kind,
                rec.assigned_agent_id,
                rec.status,
                rec.changed_files.len()
            ))
        };
        let target_asset = if !rec.target_id.trim().is_empty() {
            rec.target_id.clone()
        } else if let Some(ref aid) = rec.app_id {
            aid.clone()
        } else if let Some(ref cid) = rec.container_id {
            cid.clone()
        } else {
            rec.project_id.clone()
        };

        let task_cat = rec
            .task_category
            .clone()
            .unwrap_or_else(|| match rec.item_kind.as_str() {
                "deploy_continuation" => "deploy_continuation".to_string(),
                "container_ops" => "container_ops".to_string(),
                "app_business_ops" | "app_business_monitor" => "app_ops".to_string(),
                _ => "agent_probe".to_string(),
            });
        if let Some(existing) = part.tasks.iter_mut().find(|t| t.task_id == tid) {
            existing.status = f_status.into();
            existing.progress_pct = pct;
            existing.task_kind = task_kind;
            existing.task_category = Some(task_cat);
            existing.result_summary = summary;
            existing.updated_at = now;
        } else {
            part.tasks.insert(
                0,
                FadeQueuedTask {
                    task_id: tid.clone(),
                    pinned_workspace_id: ws.workspace_id.clone(),
                    pinned_organization_id: ws.organization_id.clone(),
                    pinned_member_id: ws.active_member_id.clone(),
                    pinned_device_id: reg.device_id.clone(),
                    pinned_target_asset_id: target_asset,
                    pinned_policy_version: ws.policy_version,
                    task_kind,
                    task_category: Some(task_cat),
                    execution_mode: rec.lifecycle_mode.clone(),
                    title: format!("[ADE/{}] {}", rec.scope_kind, rec.title),
                    status: f_status.into(),
                    progress_pct: pct,
                    error_code: None,
                    error_message: None,
                    result_summary: summary,
                    created_at: now.clone(),
                    updated_at: now,
                },
            );
        }
        self.save_workspace_partition(&ws_id, &part)?;
        Ok(tid)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_fade_operational_task(
        &self,
        task_category: &str,
        task_kind: &str,
        title: &str,
        target_asset_id: &str,
        status: &str,
        progress_pct: u8,
        error_code: Option<&str>,
        error_message: Option<&str>,
        result_summary: Option<&str>,
    ) -> Result<String, CommandError> {
        let reg = self.load_fade_registry()?;
        let ws_id = if reg.active_workspace_id.trim().is_empty() {
            PERSONAL_WORKSPACE_ID.to_string()
        } else {
            reg.active_workspace_id.clone()
        };
        let ws = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == ws_id)
            .cloned()
            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "工作空间未找到", ""))?;
        let mut part = self.load_workspace_partition(&ws_id)?;
        let tid = format!("ftsk_{}", &Uuid::new_v4().simple().to_string()[..10]);
        let now = Utc::now().to_rfc3339();
        part.tasks.insert(
            0,
            FadeQueuedTask {
                task_id: tid.clone(),
                pinned_workspace_id: ws.workspace_id,
                pinned_organization_id: ws.organization_id,
                pinned_member_id: ws.active_member_id,
                pinned_device_id: reg.device_id,
                pinned_target_asset_id: target_asset_id.to_string(),
                pinned_policy_version: ws.policy_version,
                task_kind: task_kind.to_string(),
                task_category: Some(task_category.to_string()),
                execution_mode: "formal".to_string(),
                title: title.to_string(),
                status: status.to_string(),
                progress_pct,
                error_code: error_code.map(str::to_string),
                error_message: error_message.map(str::to_string),
                result_summary: result_summary.map(str::to_string),
                created_at: now.clone(),
                updated_at: now,
            },
        );
        self.save_workspace_partition(&ws_id, &part)?;
        Ok(tid)
    }

    /// Enforce FADE 6-step authorization for `v2_hub` commands (`Server*`, `Container*`, `OssRepoInstall`)
    /// in the active workspace, including `granted_host_ids` scope for remote/local hosts.
    pub(crate) fn enforce_v2_active_workspace_auth(
        &self,
        caller: &CallerContext,
        action: FadeAction,
        host_id: Option<&str>,
    ) -> Result<FadeWorkspace, CommandError> {
        let reg = self.load_fade_registry()?;
        let ws_id = reg.active_workspace_id.clone();
        let ws_opt = reg.workspaces.iter().find(|w| w.workspace_id == ws_id);
        let target_asset = match (ws_opt, host_id.map(str::trim).filter(|s| !s.is_empty())) {
            (Some(w), Some(hid)) if w.workspace_type == FadeWorkspaceType::Organization => {
                let now = Utc::now().to_rfc3339();
                let org_id = w.organization_id.clone().unwrap_or_default();
                Some(FadeAssetEnvelope {
                    workspace_id: w.workspace_id.clone(),
                    workspace_type: FadeWorkspaceType::Organization,
                    organization_id: Some(org_id.clone()),
                    asset_type: FadeAssetType::HostServer,
                    asset_id: format!("host_{hid}"),
                    display_name: format!("Host {hid}"),
                    owner_id: org_id,
                    created_by: w.active_member_id.clone().unwrap_or_else(|| "member".into()),
                    policy_version: w.policy_version,
                    host_id: Some(hid.to_string()),
                    remote_only: false,
                    export_allowed: false,
                    created_at: now.clone(),
                    updated_at: now,
                })
            }
            _ => None,
        };
        self.check_workspace_auth(&reg, &ws_id, target_asset, action, caller, false)
    }

    /// Grant a newly created server host ID locally to the creating member in an active Org workspace.
    pub(crate) fn grant_created_host_in_active_org_workspace(&self, server_id: &str) {
        if let Ok(mut reg) = self.load_fade_registry() {
            let ws_id = reg.active_workspace_id.clone();
            if ws_id != PERSONAL_WORKSPACE_ID
                && let Some(mg) = reg.member_grants.get_mut(&ws_id)
                && !mg.granted_host_ids.iter().any(|h| h == server_id)
            {
                mg.granted_host_ids.push(server_id.to_string());
                let _ = self.save_fade_registry(&reg);
            }
        }
    }

    /// Enforce `Q05` & cross-workspace boundary when exporting/packing a project directory (`ProjectTemplateExport` / `BackupCreate`).
    /// Prevents exfiltrating an Organization project directory even if the caller switched foreground workspace to `personal`!
    pub(crate) fn enforce_project_dir_export_guard(
        &self,
        caller: &CallerContext,
        target_dir: &Path,
        action: FadeAction,
    ) -> Result<(), CommandError> {
        let reg = self.load_fade_registry()?;
        let canonical_target = fs::canonicalize(target_dir).unwrap_or_else(|_| target_dir.to_path_buf());

        // 1. Check whether target_dir belongs to ANY organization workspace partition on disk
        for w in &reg.workspaces {
            if w.workspace_type == FadeWorkspaceType::Organization {
                let ws_root = self.fade_workspace_dir(&w.workspace_id);
                let canon_ws_root = fs::canonicalize(&ws_root).unwrap_or(ws_root);
                let part = self.load_workspace_partition(&w.workspace_id).unwrap_or_default();
                let matched_proj = part.projects.iter().find(|p| {
                    let p_path = PathBuf::from(&p.project_dir);
                    let canon_p = fs::canonicalize(&p_path).unwrap_or(p_path);
                    canonical_target.starts_with(&canon_p)
                });
                if let Some(pr) = matched_proj {
                    if reg.active_workspace_id != w.workspace_id {
                        return Err(fade_err(
                            ErrorCode::AuthScopeViolation,
                            format!(
                                "跨工作空间导出拦截: 目标项目属于组织空间 `{}`，禁止从 `{}` 空间越界打包或备份",
                                w.workspace_id, reg.active_workspace_id
                            ),
                            "请先切换至所属组织空间并确认具备显式项目导出授权 (Q05)。",
                        ));
                    }
                    self.check_workspace_auth(
                        &reg,
                        &w.workspace_id,
                        Some(pr.envelope.clone()),
                        action,
                        caller,
                        false,
                    )?;
                    return Ok(());
                } else if canonical_target.starts_with(&canon_ws_root) {
                    return Err(fade_err(
                        ErrorCode::AuthScopeViolation,
                        format!(
                            "组织受管目录导出默认拒绝 (Q05): 目录位于组织空间 `{}` 内且未获显式项目导出授权",
                            w.workspace_id
                        ),
                        "请联系组织管理员对具体项目开启导出授权。",
                    ));
                }
            }
        }

        // 2. If active workspace is an Organization workspace, forbid exporting arbitrary unmanaged paths unless authorized
        if reg.active_workspace_id != PERSONAL_WORKSPACE_ID {
            let act_ws = reg.active_workspace_id.clone();
            // Require action permission on the active org workspace, AND require explicit project envelope for ProjectExport
            self.check_workspace_auth(&reg, &act_ws, None, action, caller, false)?;
            if action == FadeAction::ProjectExport {
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    "ORG_PROJECT_EXPORT_DEFAULT_DENIED: 组织空间仅允许导出已登记且显式开启 export_allowed 的受权项目 (Q05)",
                    "请检查目标项目是否已纳入组织项目授权清单。",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn load_fade_registry(&self) -> Result<PersistedFadeRegistry, CommandError> {
        let path = self.fade_registry_path();
        if path.is_file() {
            let raw = fs::read_to_string(&path).map_err(|e| {
                fade_err(
                    ErrorCode::InternalError,
                    format!("读取 FADE 空间注册表失败: {e}"),
                    "请检查数据目录权限。",
                )
            })?;
            let mut reg: PersistedFadeRegistry = serde_json::from_str(&raw).map_err(|e| {
                fade_err(
                    ErrorCode::CorruptTrustStore,
                    format!("FADE 空间注册表损坏，已拒绝静默覆盖 (Fail-Closed): {e}"),
                    "请从备份恢复 workspaces_registry.json。",
                )
            })?;
            if reg.schema_version == 0 || reg.schema_version > FADE_REGISTRY_SCHEMA_VERSION {
                return Err(fade_err(
                    ErrorCode::CorruptTrustStore,
                    format!(
                        "FADE 空间注册表 schema_version={} 不受支持 (Fail-Closed, expected 1..={FADE_REGISTRY_SCHEMA_VERSION})",
                        reg.schema_version
                    ),
                    "请升级应用或从备份恢复 workspaces_registry.json。",
                ));
            }
            if !reg
                .workspaces
                .iter()
                .any(|w| w.workspace_id == PERSONAL_WORKSPACE_ID)
            {
                reg.workspaces.insert(
                    0,
                    FadeWorkspace::personal_default(&reg.device_id, &Utc::now().to_rfc3339()),
                );
            }
            return Ok(reg);
        }

        let dev_id = format!("fdev_{}", &self.identity.node_id[..12.min(self.identity.node_id.len())]);
        let now = Utc::now().to_rfc3339();
        let reg = PersistedFadeRegistry {
            schema_version: FADE_REGISTRY_SCHEMA_VERSION,
            device_id: dev_id.clone(),
            active_workspace_id: PERSONAL_WORKSPACE_ID.to_string(),
            workspaces: vec![FadeWorkspace::personal_default(&dev_id, &now)],
            ..Default::default()
        };
        write_secret_json_0600(&path, &reg)?;
        Ok(reg)
    }

    pub(crate) fn save_fade_registry(&self, reg: &PersistedFadeRegistry) -> Result<(), CommandError> {
        write_secret_json_0600(&self.fade_registry_path(), reg)
    }

    pub(crate) fn load_workspace_partition(
        &self,
        workspace_id: &str,
    ) -> Result<WorkspacePartitionStore, CommandError> {
        let path = self.fade_partition_store_path(workspace_id);
        if !path.try_exists().map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))? {
            return Ok(WorkspacePartitionStore {
                schema_version: WORKSPACE_PARTITION_SCHEMA_VERSION,
                ..Default::default()
            });
        }
        let raw = fs::read_to_string(&path).map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("读取空间 `{workspace_id}` 分区状态失败: {e}"),
                "请检查本地存储。",
            )
        })?;
        let mut store: WorkspacePartitionStore = serde_json::from_str(&raw).map_err(|e| {
            fade_err(
                ErrorCode::CorruptTrustStore,
                format!("空间 `{workspace_id}` 分区数据损坏 (Fail-Closed): {e}"),
                "请执行空间状态恢复。",
            )
        })?;
        if store.schema_version == 0 || store.schema_version > WORKSPACE_PARTITION_SCHEMA_VERSION {
            return Err(fade_err(
                ErrorCode::CorruptTrustStore,
                format!(
                    "空间 `{workspace_id}` schema_version={} 不受支持 (Fail-Closed, expected 1..={WORKSPACE_PARTITION_SCHEMA_VERSION})",
                    store.schema_version
                ),
                "请升级应用或从备份恢复空间分区数据。",
            ));
        }
        // compat: since 2026-12-18 (R10 cutover journal v2), remove from v3
        if store.schema_version == 1 {
            migrate_workspace_partition_v1_to_v2(&mut store);
        }
        Ok(store)
    }

    pub(crate) fn save_workspace_partition(
        &self,
        workspace_id: &str,
        store: &WorkspacePartitionStore,
    ) -> Result<(), CommandError> {
        write_secret_json_0600(&self.fade_partition_store_path(workspace_id), store)
    }

    pub(crate) async fn sync_org_workspace_pub(
        &self,
        reg: &mut PersistedFadeRegistry,
        workspace_id: &str,
    ) -> Result<Value, CommandError> {
        self.sync_org_workspace(reg, workspace_id, None).await
    }

    fn local_start_port_conflict(
        &self,
        reg: &PersistedFadeRegistry,
        dep: &FadeDeployment,
    ) -> Result<(), CommandError> {
        for other_ws in &reg.workspaces {
            let other_part = self.load_workspace_partition(&other_ws.workspace_id)?;
            if let Some(conf) = other_part.deployments.iter().find(|d| {
                d.deployment_id != dep.deployment_id
                    && d.target_host_id == "local"
                    && d.host_port == dep.host_port
                    && d.runtime_state == "runtime_running"
            }) {
                return Err(fade_err(
                    ErrorCode::ResourceBusy,
                    format!(
                        "同机端口冲突 (F03-05): 主机 `local` 端口 `{}` 已被空间 `{}` 部署实例 `{}` 占用",
                        dep.host_port, other_ws.workspace_id, conf.deployment_id
                    ),
                    "请先停止冲突实例或调整端口，严禁接管或误停其他空间业务实例。",
                ));
            }
        }
        if dep.host_port == 0 || StdTcpListener::bind(("127.0.0.1", dep.host_port)).is_err() {
            return Err(fade_err(
                ErrorCode::ResourceBusy,
                format!("本机端口 `{}` 已被其他进程占用，未启动应用", dep.host_port),
                "请释放该端口或调整应用端口后再启动。",
            ));
        }
        Ok(())
    }

    pub(crate) fn check_workspace_auth(
        &self,
        reg: &PersistedFadeRegistry,
        workspace_id: &str,
        target_asset: Option<FadeAssetEnvelope>,
        action: FadeAction,
        caller: &CallerContext,
        is_emergency_recovery: bool,
    ) -> Result<FadeWorkspace, CommandError> {
        let ws = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == workspace_id.trim())
            .cloned()
            .ok_or_else(|| {
                fade_err(
                    ErrorCode::AuthScopeViolation,
                    format!("工作空间 `{workspace_id}` 不存在或未连接"),
                    "请先连接对应组织或切换至有效工作空间。",
                )
            })?;

        let l3_approved = matches!(caller, CallerContext::HumanUi);
        let input = FadeAuthorizationCheckInput {
            workspace: ws.clone(),
            target_asset,
            action,
            member_grant: reg.member_grants.get(workspace_id).cloned(),
            device_record: reg.device_records.get(workspace_id).cloned(),
            offline_lease: reg.offline_leases.get(workspace_id).cloned(),
            expected_org_pubkey_b64: reg.org_pubkeys.get(workspace_id).cloned(),
            l3_human_approved: l3_approved,
            is_emergency_recovery,
            now_rfc3339: Utc::now().to_rfc3339(),
        };

        evaluate_fade_authorization(&input).map_err(|reason| {
            let code = if reason.contains("L3_HUMAN_APPROVAL_REQUIRED") {
                ErrorCode::AuthHumanApprovalRequired
            } else {
                ErrorCode::AuthScopeViolation
            };
            fade_err(
                code,
                format!("FADE 权限与空间边界拦截: {reason}"),
                "请核对当前工作空间、成员/设备授权、离线租约及实例许可证状态。",
            )
        })?;
        Ok(ws)
    }

    pub async fn handle_fade_command(
        &self,
        caller: &CallerContext,
        req: CommandRequest,
    ) -> Result<Value, CommandError> {
        let _writer = self.acquire_resource_lock("fade:registry").await.lock_owned().await;
        let mut reg = self.load_fade_registry()?;

        match req {
            CommandRequest::FadeWorkspaceList => {
                let mut assets: Vec<FadeAssetEnvelope> = Vec::new();
                let claims = self.unique_project_claims(&reg)?;
                for w in &reg.workspaces {
                    let unlocked = matches!(
                        w.connection_state,
                        FadeConnectionState::ActiveOnline | FadeConnectionState::OfflineLeaseValid
                    );
                    if unlocked
                        && let Ok(part) = self.load_workspace_partition(&w.workspace_id)
                    {
                        for pr in part.projects {
                            if claims.contains_key(&pr.envelope.asset_id)
                                && (w.workspace_type == FadeWorkspaceType::Personal
                                    || reg.member_grants.get(&w.workspace_id).is_some_and(|grant| {
                                        grant.granted_project_ids.contains(&pr.envelope.asset_id)
                                    }))
                                && self.check_workspace_auth(&reg, &w.workspace_id, Some(pr.envelope.clone()),
                                    FadeAction::ProjectReadMeta, caller, false).is_ok()
                            {
                                assets.push(pr.envelope);
                            }
                        }
                        for ap in part.applications {
                            assets.push(ap.envelope);
                        }
                    }
                }
                let enriched_grants: BTreeMap<String, Value> = reg
                    .member_grants
                    .iter()
                    .map(|(ws_id, grant)| {
                        let mut val = serde_json::to_value(grant).unwrap_or_else(|_| json!({}));
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert(
                                "effective_actions".to_string(),
                                json!(Self::compute_effective_actions(grant)),
                            );
                        }
                        (ws_id.clone(), val)
                    })
                    .collect();
                Ok(json!({
                    "device_id": reg.device_id,
                    "active_workspace_id": reg.active_workspace_id,
                    "workspaces": reg.workspaces,
                    "member_grants": enriched_grants,
                    "assets": assets,
                }))
            }

            CommandRequest::FadeWorkspaceProbeOrgInfo { org_server_url } => {
                self.probe_org_server_info(&org_server_url).await
            }

            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url,
                login_handle,
                password,
                device_label,
                request_offline_lease,
            } => {
                self.connect_org_workspace_inner(
                    &mut reg,
                    &org_server_url,
                    &login_handle,
                    &password,
                    device_label,
                    request_offline_lease,
                )
                .await
            }

            CommandRequest::FadeWorkspaceAcceptInviteAndConnect {
                org_server_url,
                invite_code,
                login_handle,
                display_name,
                password,
                device_label,
                request_offline_lease,
            } => {
                let base = Self::normalize_org_server_url(&org_server_url)?;
                let code = invite_code.trim();
                if code.is_empty() {
                    return Err(fade_err(
                        ErrorCode::InvalidParams,
                        "邀请码不能为空",
                        "请填写组织管理员发放的一次性邀请码。",
                    ));
                }
                if password.len() < 8 {
                    return Err(fade_err(
                        ErrorCode::InvalidParams,
                        "新成员密码长度至少为 8 位",
                        "请设置不少于 8 位的独立组织成员密码。",
                    ));
                }
                let client = Self::build_org_http_client(&base, 8)?;
                let mut accept_body = json!({
                    "invite_code": code,
                    "password": password,
                });
                if !login_handle.trim().is_empty() {
                    accept_body["login_handle"] = json!(login_handle.trim());
                }
                if let Some(dn) = display_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    accept_body["display_name"] = json!(dn);
                }
                let accept_resp = client
                    .post(format!("{base}/v1/org/invitations/accept"))
                    .json(&accept_body)
                    .send()
                    .await
                    .map_err(|e| {
                        fade_err(
                            ErrorCode::EnvUnavailable,
                            format!("连接组织后台 `{base}` 接受邀请失败: {e}"),
                            "请确认组织后台地址可达且网络畅通。",
                        )
                    })?;
                let st = accept_resp.status();
                let body: Value = accept_resp.json().await.unwrap_or_else(|_| json!({}));
                if !st.is_success() {
                    let srv_code = body.get("code").and_then(Value::as_str).unwrap_or("");
                    let srv_msg = body
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("接受组织邀请失败");
                    let err_code = match st.as_u16() {
                        400 => ErrorCode::InvalidParams,
                        401 | 403 => ErrorCode::AuthScopeViolation,
                        409 => ErrorCode::VersionConflict,
                        404 => ErrorCode::ValidationFailed,
                        _ => ErrorCode::EnvUnavailable,
                    };
                    let msg = if srv_code.is_empty() {
                        srv_msg.to_string()
                    } else {
                        format!("{srv_code}: {srv_msg}")
                    };
                    return Err(fade_err(
                        err_code,
                        msg,
                        "请核对一次性邀请码是否有效、未过期或未被使用。",
                    ));
                }
                let accepted_handle = body["member"]["login_handle"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| login_handle.trim());
                if accepted_handle.is_empty() {
                    return Err(fade_err(
                        ErrorCode::InvalidParams,
                        "组织邀请接受后缺少成员登录账号",
                        "请填写组织成员账号并重试。",
                    ));
                }
                let connected = self
                    .connect_org_workspace_inner(
                        &mut reg,
                        &base,
                        accepted_handle,
                        &password,
                        device_label,
                        request_offline_lease,
                    )
                    .await?;
                Ok(json!({
                    "ok": true,
                    "member": body["member"],
                    "workspace": connected["workspace"],
                }))
            }

            CommandRequest::FadeWorkspaceSwitch { workspace_id } => {
                let Some(ws) = reg
                    .workspaces
                    .iter()
                    .find(|w| w.workspace_id == workspace_id.trim())
                    .cloned()
                else {
                    return Err(fade_err(
                        ErrorCode::InvalidParams,
                        format!("目标工作空间 `{workspace_id}` 不存在"),
                        "请先连接目标组织或切换至 personal 空间。",
                    ));
                };
                // `Q06`: Switching foreground workspace does NOT stop background apps/tasks in other workspaces!
                if ws.connection_state == FadeConnectionState::RevokedLocked {
                    return Err(fade_err(ErrorCode::AuthScopeViolation, "工作空间已撤权锁定", ""));
                }
                reg.active_workspace_id = ws.workspace_id.clone();
                self.save_fade_registry(&reg)?;
                let part = self.load_workspace_partition(&ws.workspace_id)?;
                Ok(json!({
                    "active_workspace": ws,
                    "scoped_projects_count": part.projects.len(),
                    "scoped_apps_count": part.applications.len(),
                    "scoped_tasks_count": part.tasks.len(),
                }))
            }

            CommandRequest::FadeWorkspaceDisconnect { workspace_id, mode } => {
                if workspace_id.trim() == PERSONAL_WORKSPACE_ID {
                    return Err(fade_err(
                        ErrorCode::InvalidParams,
                        "个人免费空间无需登录，不支持注销或退组 (B03)",
                        "",
                    ));
                }
                let Some(ws_idx) = reg
                    .workspaces
                    .iter()
                    .position(|w| w.workspace_id == workspace_id.trim())
                else {
                    return Err(fade_err(ErrorCode::InvalidParams, "工作空间不存在", ""));
                };

                if mode.trim() == "leave_org"
                    && let Some(pending) = reg.pending_revocations.get(workspace_id.trim()).cloned()
                {
                    let order = Box::pin(self.apply_five_step_revocation(&mut reg, pending, None)).await?;
                    return Ok(json!({
                        "mode": mode, "revocation": order, "active_workspace_id": reg.active_workspace_id,
                    }));
                }
                if reg.workspaces[ws_idx].connection_state == FadeConnectionState::RevokedLocked {
                    return Err(fade_err(ErrorCode::AuthScopeViolation, "工作空间已撤权锁定", "请同步撤权状态。"));
                }
                if mode.trim() == "leave_org" {
                    // Active voluntary leave -> notify org-server & run full 5-step revocation cleanup (`access.md` §3)!
                    let ws_clone = reg.workspaces[ws_idx].clone();
                    let member_id = ws_clone.active_member_id.clone().unwrap_or_default();
                    let mut rev_order = None;
                    if let (Some(url), Some(tok)) = (
                        ws_clone.org_server_url.as_ref(),
                        reg.org_tokens.get(&ws_clone.workspace_id),
                    ) {
                        let client = reqwest::Client::new();
                        if let Ok(resp) = client
                            .post(format!("{}/v1/org/revocations", url))
                            .bearer_auth(tok)
                            .json(&json!({
                                "member_id": member_id,
                                "trigger": "member_voluntary_leave",
                                "reason": "Voluntary leave",
                            }))
                            .send()
                            .await
                            && resp.status().is_success()
                            && let Ok(v) = resp.json::<Value>().await
                            && let Ok(srv_ord) =
                                serde_json::from_value::<FadeRevocationOrder>(v["revocation"].clone())
                        {
                            rev_order = Some(srv_ord);
                        }
                    }
                    let rev_order = rev_order.filter(|o| o.workspace_id == ws_clone.workspace_id)
                        .ok_or_else(|| fade_err(
                            ErrorCode::EnvUnavailable,
                            "组织后台未确认退组，不执行本地删除",
                            "请联网同步撤权状态后重试。",
                        ))?;
                    let final_ord = Box::pin(self.apply_five_step_revocation(&mut reg, rev_order, None))
                        .await?;
                    return Ok(json!({
                        "mode": "leave_org",
                        "revocation": final_ord,
                        "active_workspace_id": reg.active_workspace_id,
                    }));
                }

                // Normal disconnect/logout: end session & lock managed content without permanent leave (`access.md` §3)
                let token = reg.org_tokens.remove(workspace_id.trim());
                reg.offline_leases.remove(workspace_id.trim());
                reg.workspaces[ws_idx].offline_allowed = false;
                reg.workspaces[ws_idx].offline_lease_expires_at = None;
                reg.workspaces[ws_idx].connection_state = FadeConnectionState::DisconnectedLocked;
                reg.workspaces[ws_idx].updated_at = Utc::now().to_rfc3339();
                let updated_ws = reg.workspaces[ws_idx].clone();
                if reg.active_workspace_id == workspace_id.trim() {
                    reg.active_workspace_id = PERSONAL_WORKSPACE_ID.to_string();
                }
                self.save_fade_registry(&reg)?;
                if let Some(tok) = token {
                    let failed = || fade_err(ErrorCode::EnvUnavailable,
                        "本机已锁定，但组织后台未确认注销", "请在组织后台核对并撤销该设备会话。");
                    let url = updated_ws.org_server_url.as_deref().ok_or_else(failed)?;
                    let client = reqwest::Client::builder().timeout(Duration::from_secs(4))
                        .redirect(reqwest::redirect::Policy::none()).build().map_err(|_| failed())?;
                    let response = client.post(format!("{}/v1/org/auth/logout", url.trim_end_matches('/')))
                        .bearer_auth(tok).send().await.map_err(|_| failed())?;
                    if !response.status().is_success() {
                        return Err(failed());
                    }
                    let body: Value = response.json().await.map_err(|_| failed())?;
                    if body["ok"] != true || body["disconnected"] != true {
                        return Err(failed());
                    }
                }
                Ok(json!({
                    "mode": "disconnect",
                    "workspace": updated_ws,
                    "active_workspace_id": reg.active_workspace_id,
                }))
            }

            CommandRequest::FadeRevocationSync {
                workspace_id,
                simulate_fail_asset_id,
            } => {
                self.sync_org_workspace(&mut reg, workspace_id.trim(), simulate_fail_asset_id.as_deref()).await
            }

            CommandRequest::FadeLegacyMigrate {
                action,
                migration_id,
            } => {
                let mig_dir = self.fade_root_dir().join("legacy_migrations");
                fs::create_dir_all(&mig_dir).map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                let marker_path = mig_dir.join("latest_migration.json");

                if action.trim() == "rollback" {
                    let Some(mid) = migration_id
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| {
                            fs::read_to_string(&marker_path)
                                .ok()
                                .and_then(|s| serde_json::from_str::<FadeLegacyMigrationReport>(&s).ok())
                                .map(|r| r.migration_id)
                        })
                    else {
                        return Err(fade_err(ErrorCode::InvalidParams, "未找到可回滚的迁移记录", ""));
                    };
                    let bak = mig_dir.join(format!("{mid}_personal_backup.json"));
                    if bak.is_file() {
                        let raw = fs::read(&bak)
                            .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                        atomic_write_bytes(&self.fade_partition_store_path(PERSONAL_WORKSPACE_ID), &raw)
                            .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                    }
                    fs::remove_file(&marker_path).map_err(|_| {
                        fade_err(ErrorCode::InternalError, "未能移除迁移标记，仍保持隔离", "")
                    })?;
                    return Ok(json!({ "rolled_back": true, "migration_id": mid }));
                }

                // Idempotent re-run check (`F01-05`)
                if marker_path.try_exists().map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))? {
                    let raw = fs::read(&marker_path).map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                    let mut prev: FadeLegacyMigrationReport = serde_json::from_slice(&raw)
                        .map_err(|_| fade_err(ErrorCode::CorruptTrustStore, "旧迁移记录损坏", ""))?;
                    prev.idempotent_rerun = true;
                    return Ok(json!({ "report": prev }));
                }

                let mid = format!("fmig_{}", &Uuid::new_v4().simple().to_string()[..10]);
                let mut personal_part = self.load_workspace_partition(PERSONAL_WORKSPACE_ID)?;
                let bak_path = mig_dir.join(format!("{mid}_personal_backup.json"));
                write_secret_json_0600(&bak_path, &personal_part)?;

                // Inspect legacy `legacy_profile_assets.json` if present + indexed projects
                let legacy_seed_path = self.profile.data_dir.join("legacy_profile_assets.json");
                let mut migrated_personal = 0usize;
                let mut migrated_org = 0usize;
                let mut quarantined_ambiguous = Vec::new();
                let mut total_input = 0usize;
                let claims = self.project_claims(&reg)?;
                let indexed = self.index.list_projects().map_err(crate::pm_err_to_cmd_err)?;
                let mut seed_ids = BTreeSet::new();

                if legacy_seed_path.is_file() {
                    let raw = fs::read_to_string(&legacy_seed_path)
                        .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                    let items: Vec<Value> = serde_json::from_str(&raw).map_err(|e| {
                        fade_err(
                            ErrorCode::CorruptTrustStore,
                            format!("旧 Profile 资产清单损坏: {e}"),
                            "",
                        )
                    })?;
                    total_input = items.len();
                    let mut duplicates = BTreeSet::new();
                    let mut roots = BTreeMap::new();
                    for item in &items {
                        let id = item["asset_id"].as_str().unwrap_or("unknown_id").to_string();
                        if !seed_ids.insert(id.clone()) {
                            duplicates.insert(id.clone());
                        }
                        if let Some(root) = item["path"].as_str().and_then(ownership::root_key)
                            && let Some(other) = roots.insert(root, id.clone())
                        {
                            duplicates.insert(other);
                            duplicates.insert(id);
                        }
                    }
                    for item in items {
                        let id = item["asset_id"].as_str().unwrap_or("unknown_id").to_string();
                        let name = item["name"].as_str().unwrap_or(&id).to_string();
                        let owner_kind = item["proven_scope"].as_str().unwrap_or("ambiguous");
                        let root = item["path"].as_str().and_then(ownership::root_key);
                        let expected_ws = match owner_kind {
                            "personal" => PERSONAL_WORKSPACE_ID.to_string(),
                            "organization" => FadeWorkspace::canonical_org_workspace_id(
                                item["org_instance_id"].as_str().unwrap_or(""),
                                item["organization_id"].as_str().unwrap_or(""),
                            ),
                            _ => String::new(),
                        };
                        let conflicts = claims.iter().any(|p| {
                            let same_root = ownership::root_key(&p.project_dir) == root;
                            let same_id = p.envelope.asset_id == id;
                            same_root != same_id || (same_id && p.envelope.workspace_id != expected_ws)
                        }) || indexed.iter().any(|p| {
                            (p.project_id == id) != (ownership::root_key(&p.root_path) == root)
                        });
                        if id.trim().is_empty() || id == "unknown_id" || root.is_none()
                            || duplicates.contains(&id) || conflicts
                        {
                            if !quarantined_ambiguous.contains(&id) {
                                quarantined_ambiguous.push(id);
                            }
                            continue;
                        }
                        match owner_kind {
                            "personal" => {
                                if !personal_part
                                    .projects
                                    .iter()
                                    .any(|p| p.envelope.asset_id == id)
                                {
                                    let now = Utc::now().to_rfc3339();
                                    personal_part.projects.push(FadeProjectRecord {
                                        envelope: FadeAssetEnvelope {
                                            workspace_id: PERSONAL_WORKSPACE_ID.into(),
                                            workspace_type: FadeWorkspaceType::Personal,
                                            organization_id: None,
                                            asset_type: FadeAssetType::Project,
                                            asset_id: id.clone(),
                                            display_name: name,
                                            owner_id: "local_personal".into(),
                                            created_by: "legacy_migration".into(),
                                            policy_version: 1,
                                            host_id: None,
                                            remote_only: false,
                                            export_allowed: true,
                                            created_at: now.clone(),
                                            updated_at: now,
                                        },
                                        project_dir: item["path"]
                                            .as_str()
                                            .unwrap_or("")
                                            .to_string(),
                                        source_app_id: None,
                                        source_version: None,
                                    });
                                }
                                migrated_personal += 1;
                            }
                            "organization" => {
                                let org_id = item["organization_id"].as_str().unwrap_or("");
                                let inst_id = item["org_instance_id"].as_str().unwrap_or("");
                                if org_id.is_empty() || inst_id.is_empty() {
                                    quarantined_ambiguous.push(id);
                                } else {
                                    let ws_id = FadeWorkspace::canonical_org_workspace_id(
                                        inst_id, org_id,
                                    );
                                    let mut org_part = self.load_workspace_partition(&ws_id)?;
                                    if !org_part
                                        .projects
                                        .iter()
                                        .any(|p| p.envelope.asset_id == id)
                                    {
                                        let now = Utc::now().to_rfc3339();
                                        org_part.projects.push(FadeProjectRecord {
                                            envelope: FadeAssetEnvelope {
                                                workspace_id: ws_id.clone(),
                                                workspace_type: FadeWorkspaceType::Organization,
                                                organization_id: Some(org_id.to_string()),
                                                asset_type: FadeAssetType::Project,
                                                asset_id: id,
                                                display_name: name,
                                                owner_id: org_id.to_string(),
                                                created_by: "legacy_migration".into(),
                                                policy_version: 1,
                                                host_id: None,
                                                remote_only: false,
                                                export_allowed: false,
                                                created_at: now.clone(),
                                                updated_at: now,
                                            },
                                            project_dir: item["path"]
                                                .as_str()
                                                .unwrap_or("")
                                                .to_string(),
                                            source_app_id: None,
                                            source_version: None,
                                        });
                                        self.save_workspace_partition(&ws_id, &org_part)?;
                                    }
                                    migrated_org += 1;
                                }
                            }
                            _ => {
                                // `access.md` §1: Ambiguous ownership MUST be quarantined, NEVER auto-assigned to Personal!
                                quarantined_ambiguous.push(id);
                            }
                        }
                    }
                }

                for project in indexed {
                    if seed_ids.contains(&project.project_id) {
                        continue;
                    }
                    let root = ownership::root_key(&project.root_path);
                    let mut matches = claims.iter().filter(|p| {
                        p.envelope.asset_id == project.project_id || ownership::root_key(&p.project_dir) == root
                    });
                    if root.is_some() && matches.next().is_some_and(|p| {
                        p.envelope.asset_id == project.project_id && ownership::root_key(&p.project_dir) == root
                    }) && matches.next().is_none() {
                        continue;
                    }
                    total_input += 1;
                    quarantined_ambiguous.push(project.project_id);
                }
                self.save_workspace_partition(PERSONAL_WORKSPACE_ID, &personal_part)?;
                if !quarantined_ambiguous.is_empty() {
                    write_secret_json_0600(
                        &mig_dir.join(format!("{mid}_quarantined_ambiguous.json")),
                        &quarantined_ambiguous,
                    )?;
                }

                let report = FadeLegacyMigrationReport {
                    migration_id: mid,
                    backup_checkpoint_path: bak_path.to_string_lossy().to_string(),
                    migrated_personal_count: migrated_personal,
                    migrated_org_count: migrated_org,
                    quarantined_ambiguous_ids: quarantined_ambiguous,
                    total_input_assets: total_input,
                    idempotent_rerun: false,
                    completed_at: Utc::now().to_rfc3339(),
                };
                write_secret_json_0600(&marker_path, &report)?;
                Ok(json!({ "report": report }))
            }

            CommandRequest::FadeAppList { workspace_id } => {
                let ws_id = workspace_id
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| reg.active_workspace_id.clone());
                let ws = self.check_workspace_auth(
                    &reg,
                    &ws_id,
                    None,
                    FadeAction::ProjectReadMeta,
                    caller,
                    false,
                )?;
                if ws.workspace_type == FadeWorkspaceType::Organization
                    && ws.connection_state == FadeConnectionState::ActiveOnline
                {
                    let _ = self.sync_org_mcp_gateway_connections_for_ws(&ws_id).await;
                }
                let mut part = self.load_workspace_partition(&ws_id)?;
                if ws.workspace_type == FadeWorkspaceType::Organization
                    && let Some(mg) = reg.member_grants.get(&ws_id)
                {
                    part.applications
                        .retain(|a| wpmmcc_protocol::member_can_view_org_app(mg, a));
                    let visible_app_ids: std::collections::BTreeSet<String> =
                        part.applications.iter().map(|a| a.app_id.clone()).collect();
                    part.releases
                        .retain(|r| visible_app_ids.contains(&r.app_id));
                    part.deployments
                        .retain(|d| visible_app_ids.contains(&d.app_id));
                    part.backups
                        .retain(|b| visible_app_ids.contains(&b.app_id));
                    part.retained_app_data
                        .retain(|r| visible_app_ids.contains(&r.app_id));
                    part.projects.retain(|p| {
                        wpmmcc_protocol::member_can_view_org_project(mg, &p.envelope.asset_id)
                    });
                }
                let local_compose_targets: Vec<(usize, FadeApplication, FadeDeployment)> = part
                    .deployments
                    .iter()
                    .enumerate()
                    .filter(|(_, d)| {
                        d.target_host_id == "local" && d.driver_kind == "docker_compose"
                    })
                    .filter_map(|(i, d)| {
                        part.applications
                            .iter()
                            .find(|a| a.app_id == d.app_id)
                            .map(|a| (i, a.clone(), d.clone()))
                    })
                    .collect();
                let mut observed_updates = Vec::with_capacity(local_compose_targets.len());
                for (idx, app, dep) in local_compose_targets {
                    let obs = self.observe_local_compose(&part, &app, &dep).await;
                    observed_updates.push((idx, obs));
                }
                if !observed_updates.is_empty() {
                    let now = Utc::now().to_rfc3339();
                    for (idx, obs) in observed_updates {
                        let dep = &mut part.deployments[idx];
                        dep.runtime_state = obs.runtime_state.into();
                        dep.business_health_state = obs.business_health_state.into();
                        if obs.last_error.is_some() {
                            dep.last_error = obs.last_error;
                        } else if obs.runtime_state == "runtime_running"
                            && obs.business_health_state == "business_healthy"
                        {
                            dep.last_error = None;
                        }
                        dep.last_health_checked_at = Some(now.clone());
                    }
                }
                for app in &mut part.applications {
                    if app.workflow_node_descriptor.is_none() {
                        app.workflow_node_descriptor = Some(synthesize_workflow_node_descriptor(
                            app,
                            &part.deployments,
                        ));
                    }
                }
                let mut app_capabilities = serde_json::Map::new();
                for app in &part.applications {
                    let cap = compute_fade_app_capabilities(app, &part.deployments, &part.projects);
                    app_capabilities.insert(app.app_id.clone(), cap);
                }
                let targets = self.app_target_choices(&reg, &ws_id, caller);
                Ok(json!({
                    "workspace_id": ws_id,
                    "remote_targets_available": targets.is_ok(),
                    "remote_targets": targets.unwrap_or_default(),
                    "applications": part.applications,
                    "app_capabilities": Value::Object(app_capabilities),
                    "releases": part.releases,
                    "deployments": part.deployments,
                    "projects": part.projects,
                    "backups": part.backups,
                    "retained_app_data": part.retained_app_data,
                }))
            }

            CommandRequest::FadeAppRegisterTyped {
                app_id: req_app_id,
                workspace_id,
                app_name,
                app_type,
                shortcut_spec,
                data_connection_spec,
                target_host_id,
                host_port,
                source_template_id,
                source_project_id,
                workflow_node_descriptor,
            } => {
                let clean_name = app_name.trim();
                if clean_name.is_empty() {
                    return Err(fade_err(ErrorCode::InvalidParams, "应用名称不能为空", ""));
                }
                let ws_id = if workspace_id.trim().is_empty() {
                    reg.active_workspace_id.clone()
                } else {
                    workspace_id.trim().to_string()
                };
                let needed_action = match app_type {
                    wpmmcc_protocol::FadeAppType::ContainerService => {
                        let host = target_host_id.as_deref().map(str::trim).unwrap_or("local");
                        if host.is_empty() || host == "local" {
                            FadeAction::LocalRuntimeExec
                        } else {
                            self.remote_action_for_target(host)?
                        }
                    }
                    _ => FadeAction::ProjectDevWrite,
                };
                let ws = self.check_workspace_auth(
                    &reg,
                    &ws_id,
                    None,
                    needed_action,
                    caller,
                    false,
                )?;
                match app_type {
                    wpmmcc_protocol::FadeAppType::Shortcut => {
                        let spec = shortcut_spec.as_ref().ok_or_else(|| {
                            fade_err(ErrorCode::InvalidParams, "Shortcut 应用必须提供 shortcut_spec", "")
                        })?;
                        if spec.target.trim().is_empty()
                            || !matches!(
                                spec.target_kind.as_str(),
                                "local_binary" | "external_url" | "http_url" | "system_app"
                            )
                        {
                            return Err(fade_err(
                                ErrorCode::InvalidParams,
                                "shortcut_spec.target 不能为空且 target_kind 须为 local_binary / external_url / http_url / system_app",
                                "",
                            ));
                        }
                    }
                    wpmmcc_protocol::FadeAppType::DataConnection => {
                        let spec = data_connection_spec.as_ref().ok_or_else(|| {
                            fade_err(ErrorCode::InvalidParams, "DataConnection 应用必须提供 data_connection_spec", "")
                        })?;
                        if spec.platform_id.trim().is_empty()
                            || !matches!(
                                spec.transport_kind.as_str(),
                                "official_remote_http" | "self_hosted_container" | "org_mcp_gateway"
                            )
                            || !matches!(spec.granted_scopes.as_str(), "read_only" | "read_write")
                        {
                            return Err(fade_err(
                                ErrorCode::InvalidParams,
                                "data_connection_spec 参数非法",
                                "",
                            ));
                        }
                    }
                    wpmmcc_protocol::FadeAppType::ProjectOutput
                    | wpmmcc_protocol::FadeAppType::ContainerService => {}
                }

                let mut part = self.load_workspace_partition(&ws_id)?;
                let now = Utc::now().to_rfc3339();
                let explicit_id = req_app_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());

                // C-05: Update existing typed app (e.g. Type-2 Shortcut edit) in place when `app_id` matches!
                if let Some(target_id) = explicit_id
                    && let Some(existing) = part.applications.iter_mut().find(|a| a.app_id == target_id)
                {
                    existing.name = clean_name.to_string();
                    existing.app_type = app_type;
                    existing.envelope.display_name = clean_name.to_string();
                    existing.envelope.updated_at = now;
                    if target_host_id.is_some() {
                        existing.envelope.host_id = target_host_id.clone();
                        existing.envelope.remote_only = target_host_id
                            .as_deref()
                            .is_some_and(|h| !h.trim().is_empty() && h.trim() != "local");
                    }
                    if shortcut_spec.is_some() {
                        existing.shortcut_spec = shortcut_spec;
                    }
                    if data_connection_spec.is_some() {
                        existing.data_connection_spec = data_connection_spec;
                    }
                    if source_template_id.is_some() {
                        existing.source_template_id = source_template_id;
                    }
                    if source_project_id.is_some() {
                        existing.source_project_id = source_project_id;
                    }
                    existing.workflow_node_descriptor = match workflow_node_descriptor {
                        Some(mut d) => {
                            d.app_id = existing.app_id.clone();
                            d.app_type = app_type;
                            Some(d)
                        }
                        None => {
                            let mut d = synthesize_workflow_node_descriptor(existing, &part.deployments);
                            if d.entrypoint.is_none()
                                && let Some(p) = host_port.filter(|&p| p > 0)
                            {
                                d.entrypoint = Some(format!("http://127.0.0.1:{p}"));
                            }
                            Some(d)
                        }
                    };
                    let updated_app = existing.clone();
                    self.save_workspace_partition(&ws_id, &part)?;
                    return Ok(json!({
                        "workspace_id": ws_id,
                        "updated": true,
                        "host_port": host_port,
                        "application": updated_app,
                        "workflow_node_descriptor": updated_app.workflow_node_descriptor,
                    }));
                }

                let app_id = explicit_id
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("fapp_{}", &Uuid::new_v4().simple().to_string()[..10]));
                let owner_id = ws
                    .organization_id
                    .clone()
                    .unwrap_or_else(|| "local_personal".into());
                let created_by = ws
                    .active_member_id
                    .clone()
                    .unwrap_or_else(|| "local_personal".into());
                let origin_kind = match app_type {
                    wpmmcc_protocol::FadeAppType::ContainerService => {
                        if source_project_id.is_some() { "project_release" } else { "direct_template" }
                    }
                    wpmmcc_protocol::FadeAppType::Shortcut => "shortcut",
                    wpmmcc_protocol::FadeAppType::DataConnection => "data_connection",
                    wpmmcc_protocol::FadeAppType::ProjectOutput => "project_release",
                };
                let mut app = FadeApplication {
                    envelope: FadeAssetEnvelope {
                        workspace_id: ws.workspace_id.clone(),
                        workspace_type: ws.workspace_type,
                        organization_id: ws.organization_id.clone(),
                        asset_type: FadeAssetType::Application,
                        asset_id: app_id.clone(),
                        display_name: clean_name.to_string(),
                        owner_id,
                        created_by,
                        policy_version: ws.policy_version,
                        host_id: target_host_id.clone(),
                        remote_only: target_host_id.as_deref().is_some_and(|h| !h.trim().is_empty() && h.trim() != "local"),
                        export_allowed: ws.workspace_type == FadeWorkspaceType::Personal,
                        created_at: now.clone(),
                        updated_at: now,
                    },
                    app_id: app_id.clone(),
                    name: clean_name.to_string(),
                    app_type,
                    origin_kind: origin_kind.to_string(),
                    source_template_id,
                    source_project_id,
                    source_project_root_path: None,
                    source_archive_path: None,
                    has_source_code: false,
                    license_spdx: "Proprietary-Internal".to_string(),
                    license_allows_modification: true,
                    active_release_id: None,
                    shortcut_spec,
                    data_connection_spec,
                    workflow_node_capable: true,
                    workflow_node_descriptor: workflow_node_descriptor.map(|mut d| {
                        d.app_id = app_id.clone();
                        d.app_type = app_type;
                        d
                    }),
                };
                if app.workflow_node_descriptor.is_none() {
                    let mut desc = synthesize_workflow_node_descriptor(&app, &part.deployments);
                    // C-01: Preserve `host_port` instead of discarding it!
                    if desc.entrypoint.is_none()
                        && let Some(p) = host_port.filter(|&p| p > 0)
                    {
                        desc.entrypoint = Some(format!("http://127.0.0.1:{p}"));
                    }
                    app.workflow_node_descriptor = Some(desc);
                }
                part.applications.push(app.clone());
                self.save_workspace_partition(&ws_id, &part)?;
                Ok(json!({
                    "workspace_id": ws_id,
                    "host_port": host_port,
                    "application": app,
                    "workflow_node_descriptor": app.workflow_node_descriptor,
                }))
            }

            CommandRequest::FadeAppShortcutLaunch {
                workspace_id,
                app_id,
            } => {
                self.launch_shortcut_application(&reg, caller, &workspace_id, &app_id)
            }

            CommandRequest::FadeAppInstallDirect {
                workspace_id,
                template_id,
                app_name,
                target_host_id,
                host_port,
                driver_kind,
                allow_try_install_t2,
            } => {
                let action_needed = if target_host_id.trim() == "local" {
                    FadeAction::LocalRuntimeExec
                } else {
                    self.remote_action_for_target(target_host_id.trim())?
                };
                if target_host_id.trim() != "local" {
                    self.require_remote_app_host(&reg, &workspace_id, target_host_id.trim(), caller)?;
                }
                let ws = self.check_workspace_auth(
                    &reg,
                    &workspace_id,
                    None,
                    action_needed,
                    caller,
                    false,
                )?;

                // Check template maturity (`F05-02`: T0/T1 blocked; T2 requires explicit `allow_try_install_t2`)
                let plat = native_platform();
                if template_id.trim().starts_with("oss_tpl_") && self.load_cached_official_catalog().is_none() {
                    let _ = self.resolve_official_catalog_for_read(None, false).await;
                }
                let mut pub_tpls = builtin_fade_public_templates();
                pub_tpls.extend(self.project_synced_oss_into_fade_templates(&plat));
                if ws.workspace_type == FadeWorkspaceType::Organization
                    && let (Some(url), Some(tok)) = (
                        ws.org_server_url.as_ref(),
                        reg.org_tokens.get(&ws.workspace_id),
                    )
                    && let Ok(client) = Self::build_org_http_client(url, 10)
                    && let Ok(resp) = client
                        .get(format!("{}/v1/org/templates", url.trim_end_matches('/')))
                        .bearer_auth(tok)
                        .send()
                        .await
                    && resp.status().is_success()
                    && let Ok(val) = resp.json::<Value>().await
                    && let Some(arr) = val["templates"].as_array()
                {
                    for item in arr {
                        let is_approved = item["approved_internal"] == json!(true)
                            || item["review_status"] == json!("approved");
                        if is_approved {
                            let ver = item["latest_version"]
                                .as_str()
                                .filter(|s| !s.trim().is_empty())
                                .unwrap_or("1.0.0")
                                .to_string();
                            pub_tpls.push(FadeTemplateCatalogEntry {
                                template_id: item["template_id"].as_str().unwrap_or("").to_string(),
                                catalog_scope: "org_private".into(),
                                organization_id: ws.organization_id.clone(),
                                resource_kind: item["resource_kind"]
                                    .as_str()
                                    .unwrap_or("app_template")
                                    .to_string(),
                                name: item["name"].as_str().unwrap_or("").to_string(),
                                version: ver,
                                license_spdx: String::new(),
                                has_stack_detected: true,
                                has_generated_deploy_config: true,
                                official_maintained: false,
                                verifications: vec![],
                                summary: item["summary"]
                                    .as_str()
                                    .filter(|s| !s.trim().is_empty())
                                    .unwrap_or("组织内部已审批私有模板")
                                    .to_string(),
                            });
                        }
                    }
                }
                let tpl = pub_tpls
                    .iter()
                    .find(|t| t.template_id == template_id.trim())
                    .ok_or_else(|| {
                        fade_err(
                            ErrorCode::InvalidParams,
                            format!("模板 `{template_id}` 不存在或当前空间无权安装"),
                            "",
                        )
                    })?
                    .clone();
                if tpl.catalog_scope == "org_private" {
                    let mat_req = wpmmcc_protocol::OrgTemplateMaterializeReq {
                        workspace_id: ws.workspace_id.clone(),
                        template_id: tpl.template_id.clone(),
                        mode: "install_app".into(),
                        version: Some(tpl.version.clone()),
                        app_name: Some(app_name.trim().to_string()),
                        target_host_id: Some(target_host_id.trim().to_string()),
                        host_port: Some(host_port),
                        target_project_dir: None,
                        project_name: None,
                        target_agents: vec![],
                    };
                    return self
                        .handle_org_template_materialize(&reg, caller, &mat_req, driver_kind.as_deref())
                        .await;
                }
                let tier = tpl.effective_maturity_for(&tpl.version, &plat);
                match tier {
                    wpmmcc_protocol::TemplateMaturityTier::T0
                    | wpmmcc_protocol::TemplateMaturityTier::T1 => {
                        return Err(fade_err(
                            ErrorCode::ValidationFailed,
                            format!(
                                "模板 `{}` 当前成熟度为 {:?}，无部署配置或探活证据，禁止直接安装应用 (F05-02)",
                                tpl.name, tier
                            ),
                            "T0 仅支持查看分析，T1 仅支持导入开发。",
                        ));
                    }
                    wpmmcc_protocol::TemplateMaturityTier::T2
                        if !allow_try_install_t2.unwrap_or(false) =>
                    {
                        return Err(fade_err(
                            ErrorCode::ValidationFailed,
                            format!(
                                "模板 `{}` 在平台 `{plat}` 成熟度为 T2（未验证一键安装），须显式确认“尝试安装”",
                                tpl.name
                            ),
                            "请设置 allow_try_install_t2=true 后重试。",
                        ));
                    }
                    _ => {}
                }

                // Multi-workspace port collision check across ALL workspaces on same host (`F03-05`)
                for other_ws in &reg.workspaces {
                    let other_part = self.load_workspace_partition(&other_ws.workspace_id)?;
                    if let Some(conf) = other_part.deployments.iter().find(|d| {
                        d.target_host_id == target_host_id.trim()
                            && d.host_port == host_port
                            && d.runtime_state == "runtime_running"
                    }) {
                        return Err(fade_err(
                            ErrorCode::ResourceBusy,
                            format!(
                                "同机端口冲突 (F03-05): 主机 `{}` 端口 `{host_port}` 已被空间 `{}` 部署实例 `{}` 占用",
                                target_host_id.trim(),
                                other_ws.workspace_id,
                                conf.deployment_id
                            ),
                            "请分配不冲突的端口，严禁接管或误停其他空间业务实例。",
                        ));
                    }
                }

                let remote_install = target_host_id.trim() != "local";
                let default_driver = if remote_install { "remote_ssh_compose" } else { "docker_compose" };
                let driver = driver_kind.as_deref().unwrap_or(default_driver).trim().to_string();
                let fixture = cfg!(test) && !remote_install && driver == "fixture_http";
                if (!remote_install && !fixture && driver != "docker_compose")
                    || (remote_install && driver != "remote_ssh_compose")
                {
                    return Err(fade_err(
                        ErrorCode::EnvUnavailable,
                        "直装驱动与目标不匹配，不会回退到示例服务或其他主机", "",
                    ));
                }
                if app_name.trim().is_empty() || host_port == 0
                    || (!remote_install && StdTcpListener::bind(("127.0.0.1", host_port)).is_err())
                {
                    return Err(fade_err(ErrorCode::InvalidParams, "请提供应用名称和可用端口", ""));
                }

                let now = Utc::now().to_rfc3339();
                let app_id = format!("fapp_{}", &Uuid::new_v4().simple().to_string()[..10]);
                let rel_id = format!("frel_{}", &Uuid::new_v4().simple().to_string()[..10]);
                let dep_id = format!("fdep_{}", &Uuid::new_v4().simple().to_string()[..10]);

                let app_dir = self
                    .fade_workspace_dir(&ws.workspace_id)
                    .join("apps")
                    .join(&app_id);
                let runtime_start_res = async {
                    let runtime = if fixture {
                        None
                    } else {
                        Some(self.prepare_app_runtime(&app_dir, &tpl.template_id, app_name.trim(), &tpl.version, host_port, None)?)
                    };
                    let mut runtime_access_url = format!("http://127.0.0.1:{host_port}");
                    let (pid, engine_id, volumes, digest) = if let Some(rt) = &runtime {
                        if remote_install {
                            let observed = Box::pin(self.deploy_remote_app(rt, &app_id, &rel_id, target_host_id.trim(), None)).await?;
                            runtime_access_url = observed.access_url.clone();
                            (None, Some(observed.web_container_id), rt.volumes(), observed.artifact_digest)
                        } else {
                            let cid = rt.up(self).await?;
                            (None, Some(cid), rt.volumes(), rt.digest.clone())
                        }
                    } else {
                        let pid = spawn_real_local_http_app(&dep_id, &app_dir, host_port, &tpl.version, false)?;
                        if !probe_local_http_health(host_port).0 {
                            stop_live_deployment_process(&dep_id)?;
                            return Err(fade_err(ErrorCode::EnvUnavailable, "测试进程启动失败", ""));
                        }
                        (Some(pid), None, vec![format!("fixture_{app_id}")], sha256_bytes(b"fixture"))
                    };
                    Ok::<_, CommandError>((runtime, pid, engine_id, volumes, digest, runtime_access_url))
                }
                .await;
                let (runtime, pid, engine_id, volumes, digest, runtime_access_url) = match runtime_start_res {
                    Ok(v) => v,
                    Err(err) => {
                        let raw_log = format!(
                            "{}: {} ({})",
                            crate::error_code_str(err.code),
                            err.message,
                            err.hint
                        );
                        if let Ok(ticket) = self
                            .capture_deploy_failure_continuation(
                                &tpl.template_id,
                                target_host_id.trim(),
                                Some(app_name.trim()),
                                Some(host_port),
                                vec![format!("fade.app.install_direct:validate:{}", tpl.template_id)],
                                "fade.app.install_direct.start",
                                &raw_log,
                                Some(app_dir.to_string_lossy().into_owned()),
                            )
                            .await
                        {
                            return Err(CommandError {
                                message: format!(
                                    "{} (continuation_task={})",
                                    err.message, ticket.task_id
                                ),
                                ..err
                            });
                        }
                        return Err(err);
                    }
                };
                let has_source = fixture && tpl.template_id != "tpl_closed_binary_appliance";
                let src_archive_opt = has_source.then(|| app_dir.join("_fade_http_runner.py").to_string_lossy().into_owned());
                let owner_id = ws
                    .organization_id
                    .clone()
                    .unwrap_or_else(|| "local_personal".into());
                let created_by = ws
                    .active_member_id
                    .clone()
                    .unwrap_or_else(|| "local_personal".into());
                let export_ok = ws.workspace_type == FadeWorkspaceType::Personal;

                let mut app = FadeApplication {
                    envelope: FadeAssetEnvelope {
                        workspace_id: ws.workspace_id.clone(),
                        workspace_type: ws.workspace_type,
                        organization_id: ws.organization_id.clone(),
                        asset_type: FadeAssetType::Application,
                        asset_id: app_id.clone(),
                        display_name: app_name.trim().to_string(),
                        owner_id: owner_id.clone(),
                        created_by: created_by.clone(),
                        policy_version: ws.policy_version,
                        host_id: None,
                        remote_only: false,
                        export_allowed: export_ok,
                        created_at: now.clone(),
                        updated_at: now.clone(),
                    },
                    app_id: app_id.clone(),
                    name: app_name.trim().to_string(),
                    app_type: wpmmcc_protocol::FadeAppType::ContainerService,
                    origin_kind: "direct_template".into(),
                    source_template_id: Some(tpl.template_id.clone()),
                    source_project_id: None,
                    source_project_root_path: None,
                    source_archive_path: src_archive_opt,
                    has_source_code: has_source,
                    license_spdx: tpl.license_spdx.clone(),
                    license_allows_modification: has_source && tpl.template_id == "tpl_official_wordpress_site",
                    active_release_id: Some(rel_id.clone()),
                    shortcut_spec: None,
                    data_connection_spec: None,
                    workflow_node_capable: true,
                    workflow_node_descriptor: None,
                };
                app.workflow_node_descriptor = Some(synthesize_workflow_node_descriptor(
                    &app,
                    &[],
                ));

                let rel = FadeRelease {
                    envelope: FadeAssetEnvelope {
                        workspace_id: ws.workspace_id.clone(),
                        workspace_type: ws.workspace_type,
                        organization_id: ws.organization_id.clone(),
                        asset_type: FadeAssetType::Release,
                        asset_id: rel_id.clone(),
                        display_name: format!("{} v{}", app.name, tpl.version),
                        owner_id: owner_id.clone(),
                        created_by: created_by.clone(),
                        policy_version: ws.policy_version,
                        host_id: None,
                        remote_only: false,
                        export_allowed: export_ok,
                        created_at: now.clone(),
                        updated_at: now.clone(),
                    },
                    release_id: rel_id.clone(),
                    app_id: app_id.clone(),
                    version: tpl.version.clone(),
                    artifact_sha256: digest,
                    source_project_id: None,
                    source_checkpoint_id: None,
                    entrypoint_spec: driver.clone(),
                    default_port: host_port,
                    notes: format!("Direct install from template `{}`", tpl.template_id),
                };

                let mut dep = FadeDeployment {
                    envelope: FadeAssetEnvelope {
                        workspace_id: ws.workspace_id.clone(),
                        workspace_type: ws.workspace_type,
                        organization_id: ws.organization_id.clone(),
                        asset_type: FadeAssetType::Deployment,
                        asset_id: dep_id.clone(),
                        display_name: format!("{}@{}", app.name, target_host_id.trim()),
                        owner_id,
                        created_by,
                        policy_version: ws.policy_version,
                        host_id: Some(target_host_id.trim().to_string()),
                        remote_only: false,
                        export_allowed: export_ok,
                        created_at: now.clone(),
                        updated_at: now.clone(),
                    },
                    deployment_id: dep_id,
                    app_id: app_id.clone(),
                    release_id: rel_id,
                    previous_release_id: None,
                    target_host_id: target_host_id.trim().to_string(),
                    host_port,
                    driver_kind: driver,
                    runtime_state: "runtime_running".into(),
                    business_health_state: "business_healthy".into(),
                    runtime_pid: pid,
                    access_url: Some(runtime_access_url),
                    container_id: engine_id,
                    attached_volume_ids: volumes,
                    last_health_checked_at: Some(now),
                    last_error: None,
                };
                let result = (|| -> Result<String, CommandError> {
                    let mut part = self.load_workspace_partition(&ws.workspace_id)?;
                    let cid = self.sync_app_deployment_container(&ws.workspace_id, &app, &dep, &rel.version)?;
                    dep.container_id = Some(cid.clone());
                    part.applications.push(app.clone());
                    part.releases.push(rel.clone());
                    part.deployments.push(dep.clone());
                    self.save_workspace_partition(&ws.workspace_id, &part)?;
                    Ok(cid)
                })();
                let paired_cid = match result {
                    Ok(cid) => cid,
                    Err(original) => {
                        let cleanup = if let Some(rt) = &runtime {
                            if remote_install {
                                self.manage_remote_app(rt, &app_id, target_host_id.trim(), &dep.release_id, "uninstall").await.map(|_| ())
                            } else {
                                rt.down(self).await
                            }
                        } else {
                            stop_live_deployment_process(&dep.deployment_id).map(|_| ())
                        };
                        if let Err(cleanup) = cleanup {
                            return Err(fade_err(
                                original.code,
                                format!("{}；运行实例清理失败: {}", original.message, cleanup.message),
                                "原实例可能仍在运行，请先按目标主机和部署 ID 核查，不要重复创建。",
                            ));
                        }
                        return Err(original);
                    }
                };

                Ok(json!({
                    "application": app,
                    "release": rel,
                    "deployment": dep,
                    "container_id": paired_cid,
                    "maturity_tier_verified": tier,
                }))
            }

            CommandRequest::FadeProjectPublishRelease {
                workspace_id,
                project_id,
                app_id: req_app_id,
                app_name,
                version,
                default_port,
                license_spdx,
                license,
                build_target,
                notes,
            } => {
                let clean_ver = version.trim();
                if clean_ver.is_empty()
                    || clean_ver.contains('/')
                    || clean_ver.contains('\\')
                    || clean_ver.contains("..")
                    || clean_ver.chars().any(char::is_control)
                {
                    return Err(fade_err(
                        ErrorCode::InvalidParams,
                        format!("非法的发布版本号 `{version}`"),
                        "请提供不含路径分隔符的有效版本号（如 1.0.0）。",
                    ));
                }

                let mut part = self.load_workspace_partition(&workspace_id)?;
                self.require_project_claim(&reg, &workspace_id, project_id.trim())?;
                let proj_env = part
                    .projects
                    .iter()
                    .find(|p| p.envelope.asset_id == project_id.trim())
                    .map(|p| p.envelope.clone());
                let ws = self.check_workspace_auth(
                    &reg,
                    &workspace_id,
                    proj_env.clone(),
                    FadeAction::ProjectDevWrite,
                    caller,
                    false,
                )?;
                let proj_rec = part
                    .projects
                    .iter()
                    .find(|p| p.envelope.asset_id == project_id.trim())
                    .cloned()
                    .ok_or_else(|| {
                        fade_err(
                            ErrorCode::ProjectNotFound,
                            format!("当前工作空间 `{workspace_id}` 中不存在项目 `{project_id}`"),
                            "",
                        )
                    })?;

                let proj_root = PathBuf::from(&proj_rec.project_dir);
                if !proj_root.is_dir() {
                    return Err(fade_err(
                        ErrorCode::ProjectNotFound,
                        format!("项目源码目录不存在或不可读取: {}", proj_rec.project_dir),
                        "请确认项目本地目录存在后再执行发布打包。",
                    ));
                }

                // Resolve optional relative build_target strictly inside proj_root
                let clean_target = build_target
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.replace('\\', "/"));
                let package_root = if let Some(ref bt) = clean_target {
                    if bt.starts_with('/')
                        || bt.contains(':')
                        || Path::new(bt)
                            .components()
                            .any(|c| matches!(c, std::path::Component::ParentDir))
                    {
                        return Err(fade_err(
                            ErrorCode::GuardrailPathOutOfSandbox,
                            format!("build_target `{bt}` 必须位于项目目录内部"),
                            "",
                        ));
                    }
                    let joined = proj_root.join(bt);
                    let canon_root = fs::canonicalize(&proj_root).map_err(|e| {
                        fade_err(ErrorCode::InternalError, format!("解析项目路径失败: {e}"), "")
                    })?;
                    let canon_target = fs::canonicalize(&joined).map_err(|_| {
                        fade_err(
                            ErrorCode::InvalidParams,
                            format!("build_target `{bt}` 不存在"),
                            "",
                        )
                    })?;
                    if !canon_target.starts_with(&canon_root) || !canon_target.is_dir() {
                        return Err(fade_err(
                            ErrorCode::GuardrailPathOutOfSandbox,
                            format!("build_target `{bt}` 越出项目目录边界或不是目录"),
                            "",
                        ));
                    }
                    canon_target
                } else {
                    proj_root.clone()
                };

                // C02: Resolve real license from explicit param or project manifests (`wpmmcc.json`, `package.json`, `Cargo.toml`, `LICENSE`).
                // Never silently stamp "Apache-2.0"! Only fall back to "UNLICENSED".
                let lic = resolve_project_publish_license(
                    license.as_deref(),
                    license_spdx.as_deref(),
                    &proj_root,
                    &package_root,
                );

                // C02: Select explicit target app (`app_id` or `app_name`), supporting multi-app projects without overwriting first app.
                let req_app_id_clean = req_app_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let req_app_name_clean = app_name.trim();

                let existing_app_idx = if let Some(aid) = req_app_id_clean {
                    let idx = part
                        .applications
                        .iter()
                        .position(|a| a.app_id == aid)
                        .ok_or_else(|| {
                            fade_err(
                                ErrorCode::InvalidParams,
                                format!("指定的应用 `{aid}` 不存在于当前工作空间"),
                                "请选择已有应用 ID，或留空 app_id 并提供 app_name 以新建应用。",
                            )
                        })?;
                    if let Some(spid) = part.applications[idx].source_project_id.as_deref()
                        && spid != project_id.trim()
                    {
                        return Err(fade_err(
                            ErrorCode::AuthScopeViolation,
                            format!("应用 `{aid}` 已绑定至其他项目 `{spid}`，禁止跨项目覆盖发布"),
                            "",
                        ));
                    }
                    Some(idx)
                } else if !req_app_name_clean.is_empty() {
                    part.applications.iter().position(|a| {
                        a.source_project_id.as_deref() == Some(project_id.trim())
                            && a.name.eq_ignore_ascii_case(req_app_name_clean)
                    })
                } else {
                    let linked: Vec<usize> = part
                        .applications
                        .iter()
                        .enumerate()
                        .filter(|(_, a)| a.source_project_id.as_deref() == Some(project_id.trim()))
                        .map(|(i, _)| i)
                        .collect();
                    if linked.len() > 1 {
                        return Err(fade_err(
                            ErrorCode::InvalidParams,
                            "该项目已产出多个应用，请显式传入 app_id 或 app_name 指定发布目标",
                            "",
                        ));
                    }
                    linked.first().copied()
                };

                let effective_app_name = if !req_app_name_clean.is_empty() {
                    req_app_name_clean.to_string()
                } else if let Some(idx) = existing_app_idx {
                    part.applications[idx].name.clone()
                } else {
                    proj_rec.envelope.display_name.clone()
                };

                // Reject duplicate `(app_id, version)` BEFORE creating/writing artifact!
                if let Some(idx) = existing_app_idx {
                    let aid = &part.applications[idx].app_id;
                    if part
                        .releases
                        .iter()
                        .any(|r| r.app_id == *aid && r.version.trim() == clean_ver)
                    {
                        return Err(fade_err(
                            ErrorCode::VersionConflict,
                            format!(
                                "VERSION_EXISTS: 应用 `{aid}` 已存在版本 `{clean_ver}`，不可变发布制品禁止覆盖"
                            ),
                            "请使用新的版本号重新发布。",
                        ));
                    }
                }

                // Package real project files into deterministic immutable `.tar.gz` and compute byte SHA-256!
                let (tar_gz_bytes, content_tree_sha) =
                    build_deterministic_release_tar_gz(&package_root)?;
                let artifact_sha256 = sha256_bytes(&tar_gz_bytes);
                let artifact_size_bytes = tar_gz_bytes.len() as u64;
                let source_commit_sha =
                    wpmmcc_pm_engine::github_scan::resolve_git_head_sha(&proj_root)
                        .unwrap_or_else(|| format!("tree:{content_tree_sha}"));

                let now = Utc::now().to_rfc3339();
                let owner_id = ws
                    .organization_id
                    .clone()
                    .unwrap_or_else(|| "local_personal".into());
                let created_by = ws
                    .active_member_id
                    .clone()
                    .unwrap_or_else(|| "local_personal".into());
                let export_ok = proj_rec.envelope.export_allowed;

                let app_id = if let Some(idx) = existing_app_idx {
                    part.applications[idx].app_id.clone()
                } else {
                    format!("fapp_{}", &Uuid::new_v4().simple().to_string()[..10])
                };

                // Write immutable artifact atomically under `<workspace_data>/release-artifacts/<app_id>/<version>/<sha256>.tar.gz`
                let artifact_dir = self
                    .fade_workspace_dir(&ws.workspace_id)
                    .join("release-artifacts")
                    .join(&app_id)
                    .join(clean_ver);
                fs::create_dir_all(&artifact_dir).map_err(|e| {
                    fade_err(
                        ErrorCode::InternalError,
                        format!("创建发布制品目录失败: {e}"),
                        "",
                    )
                })?;
                let artifact_path = artifact_dir.join(format!("{artifact_sha256}.tar.gz"));
                atomic_write_bytes(&artifact_path, &tar_gz_bytes).map_err(|e| {
                    fade_err(
                        ErrorCode::InternalError,
                        format!("写入不可变发布制品失败: {e}"),
                        "",
                    )
                })?;
                let artifact_path_str = artifact_path.to_string_lossy().to_string();

                let proj_root_str = proj_root.to_string_lossy().to_string();
                if let Some(idx) = existing_app_idx {
                    part.applications[idx].source_project_root_path = Some(proj_root_str);
                    part.applications[idx].source_archive_path = Some(artifact_path_str.clone());
                    part.applications[idx].has_source_code = true;
                    part.applications[idx].license_spdx = lic.clone();
                    part.applications[idx].license_allows_modification =
                        license_allows_modification(&lic);
                    part.applications[idx].envelope.updated_at = now.clone();
                } else {
                    part.applications.push(FadeApplication {
                        envelope: FadeAssetEnvelope {
                            workspace_id: ws.workspace_id.clone(),
                            workspace_type: ws.workspace_type,
                            organization_id: ws.organization_id.clone(),
                            asset_type: FadeAssetType::Application,
                            asset_id: app_id.clone(),
                            display_name: effective_app_name.clone(),
                            owner_id: owner_id.clone(),
                            created_by: created_by.clone(),
                            policy_version: ws.policy_version,
                            host_id: None,
                            remote_only: proj_rec.envelope.remote_only,
                            export_allowed: export_ok,
                            created_at: now.clone(),
                            updated_at: now.clone(),
                        },
                        app_id: app_id.clone(),
                        name: effective_app_name.clone(),
                        app_type: wpmmcc_protocol::FadeAppType::ProjectOutput,
                        origin_kind: "project_release".into(),
                        source_template_id: None,
                        source_project_id: Some(project_id.trim().to_string()),
                        source_project_root_path: Some(proj_root_str),
                        source_archive_path: Some(artifact_path_str.clone()),
                        has_source_code: true,
                        license_spdx: lic.clone(),
                        license_allows_modification: license_allows_modification(&lic),
                        active_release_id: None,
                        shortcut_spec: None,
                        data_connection_spec: None,
                        workflow_node_capable: true,
                        workflow_node_descriptor: None,
                    });
                }

                let rel_id = format!("frel_{}", &Uuid::new_v4().simple().to_string()[..10]);
                let rel = FadeRelease {
                    envelope: FadeAssetEnvelope {
                        workspace_id: ws.workspace_id.clone(),
                        workspace_type: ws.workspace_type,
                        organization_id: ws.organization_id.clone(),
                        asset_type: FadeAssetType::Release,
                        asset_id: rel_id.clone(),
                        display_name: format!("{} v{}", effective_app_name, clean_ver),
                        owner_id,
                        created_by,
                        policy_version: ws.policy_version,
                        host_id: None,
                        remote_only: proj_rec.envelope.remote_only,
                        export_allowed: export_ok,
                        created_at: now.clone(),
                        updated_at: now,
                    },
                    release_id: rel_id.clone(),
                    app_id: app_id.clone(),
                    version: clean_ver.to_string(),
                    artifact_sha256: artifact_sha256.clone(),
                    source_project_id: Some(project_id.trim().to_string()),
                    source_checkpoint_id: Some(source_commit_sha.clone()),
                    entrypoint_spec: clean_target.unwrap_or_else(|| "project_source".into()),
                    default_port,
                    notes: notes.unwrap_or_else(|| "Release built from project".into()),
                };
                part.releases.push(rel.clone());
                self.save_workspace_partition(&ws.workspace_id, &part)?;

                Ok(json!({
                    "application_id": app_id,
                    "release": rel,
                    "license": lic,
                    "artifact_path": artifact_path_str,
                    "artifact_sha256": artifact_sha256,
                    "artifact_size_bytes": artifact_size_bytes,
                    "source_commit_sha": source_commit_sha,
                    "artifact_verified": true,
                    "deployed": false,
                }))
            }

            CommandRequest::FadeAppDeployManage {
                workspace_id,
                action,
                app_id,
                deployment_id,
                release_id,
                target_host_id,
                host_port,
                driver_kind,
                backup_id,
                delete_volumes,
                delete_project,
                is_emergency_recovery,
            } => {
                let manage_res = Box::pin(async {
                let emergency = is_emergency_recovery.unwrap_or(false);
                let action_trimmed = action.trim();
                if action_trimmed == "launch_shortcut" {
                    return self.launch_shortcut_application(&reg, caller, &workspace_id, app_id.trim());
                }
                let mut part = self.load_workspace_partition(&workspace_id)?;
                let app_opt = part
                    .applications
                    .iter()
                    .find(|a| a.app_id == app_id.trim())
                    .cloned();
                if app_opt.is_none() && action_trimmed != "restore" {
                    return Err(fade_err(ErrorCode::InvalidParams, "应用不存在", ""));
                }

                let req_action = match action_trimmed {
                    "probe_health" | "uninstall_preview" => FadeAction::ProjectReadMeta,
                    "backup" => FadeAction::BackupCreate,
                    "restore" => FadeAction::BackupRestore,
                    "deploy" | "upgrade" | "migrate" | "rollback" => {
                        match target_host_id.as_deref().unwrap_or("local") {
                            "local" => FadeAction::LocalRuntimeExec,
                            target => self.remote_action_for_target(target)?,
                        }
                    }
                    _ => FadeAction::AppOperate,
                };
                let asset_env = app_opt.as_ref().map(|a| a.envelope.clone());
                let ws = self.check_workspace_auth(
                    &reg,
                    &workspace_id,
                    asset_env.clone(),
                    req_action,
                    caller,
                    emergency,
                )?;

                let now = Utc::now().to_rfc3339();
                let fixture = cfg!(test)
                    && app_opt.as_ref().is_some_and(|app| {
                        part.deployments
                            .iter()
                            .any(|d| d.app_id == app.app_id && d.driver_kind.starts_with("fixture_"))
                    });
                if !fixture && matches!(action_trimmed, "migrate" | "rollback") {
                    let app = app_opt
                        .clone()
                        .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "应用不存在", ""))?;
                    if delete_project.unwrap_or(false) || delete_volumes.unwrap_or(false) || emergency {
                        return Err(fade_err(ErrorCode::InvalidParams, "直连切换不允许删除数据或绕过部署审批", ""));
                    }
                    let target = target_host_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|id| !id.is_empty())
                        .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "必须指定目标主机 (local 或已批准远程主机) 并确认地址变化", ""))?;
                    let did = deployment_id.as_deref().ok_or_else(|| fade_err(ErrorCode::InvalidParams, "缺少 deployment_id", ""))?;
                    if target == "local" {
                        self.check_workspace_auth(&reg, &workspace_id, Some(app.envelope.clone()), FadeAction::LocalRuntimeExec, caller, false)?;
                    } else {
                        self.require_remote_app_host(&reg, &workspace_id, target, caller)?;
                    }
                    if let Some(src_dep) = part.deployments.iter().find(|d| d.app_id == app.app_id && d.target_host_id != "local")
                        && src_dep.target_host_id != target
                    {
                        self.require_remote_app_host(&reg, &workspace_id, &src_dep.target_host_id, caller)?;
                    }
                    for required in [FadeAction::AppOperate, FadeAction::LocalRuntimeExec, FadeAction::BackupCreate, FadeAction::BackupRestore] {
                        self.check_workspace_auth(&reg, &workspace_id, Some(app.envelope.clone()), required, caller, false)?;
                    }
                    let request = direct_move::MoveRequest {
                        target, deployment: did, port: host_port, rollback: action_trimmed == "rollback",
                    };
                    return Box::pin(self.move_direct_app(&mut part, &app, request)).await;
                }
                if !fixture && action_trimmed == "restore" {
                    let target = target_host_id.as_deref().unwrap_or("local");
                    if target == "local" {
                        self.check_workspace_auth(&reg, &workspace_id, asset_env,
                            FadeAction::LocalRuntimeExec, caller, emergency)?;
                    } else {
                        self.require_remote_app_host(&reg, &workspace_id, target, caller)?;
                    }
                    let bid = backup_id.as_deref().ok_or_else(|| fade_err(ErrorCode::InvalidParams, "缺少 backup_id", ""))?;
                    if app_opt.is_none() && !app_id.trim().is_empty()
                        && !part.backups.iter().any(|b| b.backup_id == bid && b.app_id == app_id.trim())
                    {
                        return Err(fade_err(ErrorCode::InvalidParams, "备份与指定 app_id 不匹配或应用已彻底不存在", ""));
                    }
                    let port = host_port.ok_or_else(|| fade_err(
                        ErrorCode::InvalidParams,
                        "独立恢复必须提供新的 host_port，避免覆盖源应用",
                        "请使用未被源实例或其他空间占用的端口。",
                    ))?;
                    return Box::pin(self.restore_backup_independent(
                        &mut part,
                        &workspace_id,
                        app_opt.as_ref(),
                        app_backup::RestoreSpec {
                            backup_id: bid,
                            target_host: target,
                            host_port: port,
                            migration: None,
                        },
                    ))
                    .await;
                }
                let app = app_opt.ok_or_else(|| fade_err(ErrorCode::InvalidParams, "应用不存在", ""))?;
                if action_trimmed == "backup"
                    && matches!(
                        app.app_type,
                        wpmmcc_protocol::FadeAppType::Shortcut
                            | wpmmcc_protocol::FadeAppType::DataConnection
                    )
                {
                    return Err(fade_err(
                        ErrorCode::InvalidParams,
                        "快捷方式或数据连接应用不含受管容器/数据卷，不支持容器备份",
                        "",
                    ));
                }
                if !fixture && matches!(action_trimmed, "backup" | "start" | "stop" | "uninstall" | "probe_health") {
                    for dep in part.deployments.iter().filter(|dep| dep.app_id == app.app_id && dep.target_host_id != "local") {
                        if action_trimmed != "probe_health" && target_host_id.as_deref() != Some(dep.target_host_id.as_str()) {
                            return Err(fade_err(ErrorCode::AuthScopeViolation, "远端写操作必须明确指定部署登记的目标主机", ""));
                        }
                        self.require_remote_app_host(&reg, &workspace_id, &dep.target_host_id, caller)?;
                    }
                }
                if !fixture && action_trimmed == "backup" {
                    let candidates: Vec<&FadeDeployment> = part.deployments.iter().filter(|dep| {
                        dep.app_id == app.app_id && deployment_id.as_deref().is_none_or(|id| id == dep.deployment_id)
                    }).collect();
                    if candidates.len() != 1 {
                        return Err(fade_err(ErrorCode::InvalidParams, "备份必须指定唯一的 deployment_id", ""));
                    }
                    let dep = candidates[0].clone();
                    let rec = if dep.target_host_id == "local" {
                        Box::pin(self.backup_local_application(&mut part, &app, Some(&dep.deployment_id))).await?
                    } else {
                        Box::pin(self.backup_remote_application(&mut part, &app, Some(&dep.deployment_id))).await?
                    };
                    return Ok(json!({ "backup": rec }));
                }
                if !fixture
                    && !matches!(
                        action.trim(),
                        "deploy"
                            | "upgrade"
                            | "uninstall_preview"
                            | "uninstall"
                            | "probe_health"
                            | "start"
                            | "stop"
                    )
                {
                    return Err(fade_err(ErrorCode::EnvUnavailable, "尚无该操作的真实部署或迁移执行器，未更改应用", ""));
                }
                if !fixture && matches!(action.trim(), "deploy" | "upgrade") {
                    return self
                        .deploy_or_upgrade_production_app(
                            &reg,
                            &ws,
                            &mut part,
                            &app,
                            deployment_id.as_deref(),
                            release_id.as_deref(),
                            target_host_id.as_deref(),
                            host_port,
                            driver_kind.as_deref(),
                        )
                        .await;
                }
                if !fixture && matches!(action.trim(), "probe_health" | "start" | "stop" | "uninstall") {
                    let uses_bundled_compose = app
                        .source_template_id
                        .as_deref()
                        .and_then(|tid| self.resolve_template_compose_recipe(tid))
                        .is_some()
                        && part.deployments.iter().any(|d| {
                            d.app_id == app.app_id
                                && matches!(
                                    d.driver_kind.as_str(),
                                    "docker_compose" | "remote_ssh_compose"
                                )
                        });
                    if uses_bundled_compose {
                        if delete_volumes.unwrap_or(false) || delete_project.unwrap_or(false) {
                            return Err(fade_err(ErrorCode::InvalidParams, "该操作只保留数据卷和项目", ""));
                        }
                        if action.trim() == "start"
                            && let Some(target_dep) = part.deployments.iter().find(|d| {
                                d.app_id == app.app_id
                                    && deployment_id.as_deref() == Some(d.deployment_id.as_str())
                                    && d.target_host_id == "local"
                                    && d.driver_kind == "docker_compose"
                                    && d.runtime_state != "runtime_running"
                            })
                        {
                            self.local_start_port_conflict(&reg, target_dep)?;
                        }
                        Box::pin(self.manage_compose_app(&mut part, &app, action.trim(), deployment_id.as_deref())).await?;
                        if action.trim() != "uninstall" {
                            let dep = part.deployments.iter().find(|d| Some(d.deployment_id.as_str()) == deployment_id.as_deref());
                            self.save_workspace_partition(&workspace_id, &part)?;
                            return Ok(json!({"deployment": dep}));
                        }
                    } else if action.trim() != "uninstall" {
                        return self
                            .manage_non_template_production_deployment(
                                &reg,
                                &ws,
                                &mut part,
                                &app,
                                action.trim(),
                                deployment_id.as_deref(),
                            )
                            .await;
                    } else {
                        for dep in part.deployments.iter().filter(|d| d.app_id == app.app_id) {
                            if dep.driver_kind == "docker_compose" && dep.target_host_id == "local" {
                                let _ = self
                                    .stop_custom_local_compose_stack(&ws.workspace_id, &app.app_id, &dep.deployment_id)
                                    .await;
                            }
                        }
                    }
                }
                match action.trim() {
                    "deploy" | "upgrade" => {
                        let rel_id = release_id
                            .or_else(|| app.active_release_id.clone())
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "缺少 release_id", ""))?;
                        let rel = part
                            .releases
                            .iter()
                            .find(|r| r.release_id == rel_id && r.app_id == app.app_id)
                            .cloned()
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "版本不存在", ""))?;
                        let host = target_host_id.unwrap_or_else(|| "local".into());
                        let port = host_port.unwrap_or(rel.default_port);
                        let drv = driver_kind.unwrap_or_else(|| "fixture_http".into());
                        let sim_unhealthy = drv == "fixture_unhealthy";

                        if drv == "docker_compose" && probe_live_container_engine().is_none() {
                            return Err(fade_err(
                                ErrorCode::EnvUnavailable,
                                "本地容器引擎不可达，部署被诚实阻断 (F03-01)",
                                "",
                            ));
                        }

                        let dep_idx = deployment_id
                            .as_ref()
                            .and_then(|did| part.deployments.iter().position(|d| &d.deployment_id == did));
                        let dep_id = dep_idx
                            .map(|i| part.deployments[i].deployment_id.clone())
                            .unwrap_or_else(|| {
                                format!("fdep_{}", &Uuid::new_v4().simple().to_string()[..10])
                            });
                        let prev_rel = dep_idx.map(|i| part.deployments[i].release_id.clone());
                        stop_live_deployment_process(&dep_id)?;

                        let app_dir = self
                            .fade_workspace_dir(&ws.workspace_id)
                            .join("apps")
                            .join(&app.app_id);
                        let pid = spawn_real_local_http_app(
                            &dep_id,
                            &app_dir,
                            port,
                            &rel.version,
                            sim_unhealthy,
                        )?;
                        let (healthy, _) = probe_local_http_health(port);
                        let health_state = if healthy {
                            "business_healthy"
                        } else {
                            "business_unhealthy"
                        };

                        if let Some(i) = dep_idx {
                            part.deployments[i].previous_release_id = prev_rel;
                            part.deployments[i].release_id = rel.release_id.clone();
                            part.deployments[i].host_port = port;
                            part.deployments[i].runtime_pid = Some(pid);
                            part.deployments[i].runtime_state = "runtime_running".into();
                            part.deployments[i].business_health_state = health_state.into();
                            part.deployments[i].last_health_checked_at = Some(now.clone());
                        } else {
                            part.deployments.push(FadeDeployment {
                                envelope: FadeAssetEnvelope {
                                    workspace_id: ws.workspace_id.clone(),
                                    workspace_type: ws.workspace_type,
                                    organization_id: ws.organization_id.clone(),
                                    asset_type: FadeAssetType::Deployment,
                                    asset_id: dep_id.clone(),
                                    display_name: format!("{}@{host}", app.name),
                                    owner_id: app.envelope.owner_id.clone(),
                                    created_by: app.envelope.created_by.clone(),
                                    policy_version: ws.policy_version,
                                    host_id: Some(host.clone()),
                                    remote_only: app.envelope.remote_only,
                                    export_allowed: app.envelope.export_allowed,
                                    created_at: now.clone(),
                                    updated_at: now.clone(),
                                },
                                deployment_id: dep_id.clone(),
                                app_id: app.app_id.clone(),
                                release_id: rel.release_id.clone(),
                                previous_release_id: None,
                                target_host_id: host,
                                host_port: port,
                                driver_kind: drv,
                                runtime_state: "runtime_running".into(),
                                business_health_state: health_state.into(),
                                runtime_pid: Some(pid),
                                access_url: Some(format!("http://127.0.0.1:{port}")),
                                container_id: None,
                                attached_volume_ids: vec![format!("fvol_{}_data", app.app_id)],
                                last_health_checked_at: Some(now.clone()),
                                last_error: if healthy {
                                    None
                                } else {
                                    Some("HTTP /health returned non-200".into())
                                },
                            });
                        }
                        let rel_ver_for_ctr = rel.version.clone();
                        if healthy
                            && let Some(a_mut) = part
                                .applications
                                .iter_mut()
                                .find(|a| a.app_id == app.app_id)
                        {
                            a_mut.active_release_id = Some(rel.release_id);
                        }
                        if let Some(d_mut) = part
                            .deployments
                            .iter_mut()
                            .find(|d| d.deployment_id == dep_id)
                        {
                            let cid = self.sync_app_deployment_container(
                                &ws.workspace_id,
                                &app,
                                d_mut,
                                &rel_ver_for_ctr,
                            )?;
                            d_mut.container_id = Some(cid);
                        }
                        let dep_out = part
                            .deployments
                            .iter()
                            .find(|d| d.deployment_id == dep_id)
                            .cloned()
                            .unwrap();
                        self.save_workspace_partition(&ws.workspace_id, &part)?;
                        Ok(json!({ "deployment": dep_out, "container_id": dep_out.container_id }))
                    }

                    "rollback" => {
                        let did = deployment_id
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "缺少 deployment_id", ""))?;
                        let idx = part
                            .deployments
                            .iter()
                            .position(|d| d.deployment_id == did && d.app_id == app.app_id)
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "部署实例不存在", ""))?;
                        let prev_rel_id = release_id
                            .or_else(|| part.deployments[idx].previous_release_id.clone())
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "无历史版本可回滚", ""))?;
                        let prev_rel = part
                            .releases
                            .iter()
                            .find(|r| r.release_id == prev_rel_id)
                            .cloned()
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "目标回滚版本不存在", ""))?;

                        let port = part.deployments[idx].host_port;
                        stop_live_deployment_process(&did)?;
                        let app_dir = self
                            .fade_workspace_dir(&ws.workspace_id)
                            .join("apps")
                            .join(&app.app_id);
                        let pid = spawn_real_local_http_app(&did, &app_dir, port, &prev_rel.version, false)?;
                        let (healthy, _) = probe_local_http_health(port);
                        part.deployments[idx].release_id = prev_rel.release_id.clone();
                        part.deployments[idx].runtime_pid = Some(pid);
                        part.deployments[idx].runtime_state = "runtime_running".into();
                        part.deployments[idx].business_health_state = if healthy {
                            "business_healthy".into()
                        } else {
                            "business_unhealthy".into()
                        };
                        part.deployments[idx].last_error = None;
                        let prev_ver = prev_rel.version.clone();
                        if let Some(a_mut) = part
                            .applications
                            .iter_mut()
                            .find(|a| a.app_id == app.app_id)
                        {
                            a_mut.active_release_id = Some(prev_rel.release_id);
                        }
                        let cid = self.sync_app_deployment_container(
                            &ws.workspace_id,
                            &app,
                            &part.deployments[idx],
                            &prev_ver,
                        )?;
                        part.deployments[idx].container_id = Some(cid);
                        let dep_out = part.deployments[idx].clone();
                        self.save_workspace_partition(&ws.workspace_id, &part)?;
                        Ok(json!({ "rolled_back": true, "deployment": dep_out }))
                    }

                    "probe_health" => {
                        let did = deployment_id
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "缺少 deployment_id", ""))?;
                        let idx = part
                            .deployments
                            .iter()
                            .position(|d| d.deployment_id == did)
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "部署实例不存在", ""))?;
                        let port = part.deployments[idx].host_port;
                        let proc_alive = app_proc_map()
                            .lock()
                            .ok()
                            .and_then(|mut m| {
                                m.get_mut(&did)
                                    .map(|c| matches!(c.try_wait(), Ok(None)))
                            })
                            .unwrap_or(false);
                        let (http_ok, http_line) = probe_local_http_health(port);
                        part.deployments[idx].runtime_state = if proc_alive {
                            "runtime_running".into()
                        } else {
                            "stopped".into()
                        };
                        part.deployments[idx].business_health_state = if proc_alive && http_ok {
                            "business_healthy".into()
                        } else {
                            "business_unhealthy".into()
                        };
                        part.deployments[idx].last_health_checked_at = Some(now);
                        let dep_out = part.deployments[idx].clone();
                        self.save_workspace_partition(&ws.workspace_id, &part)?;
                        Ok(json!({
                            "deployment": dep_out,
                            "http_status_line": http_line,
                        }))
                    }

                    "stop" | "start" => {
                        let did = deployment_id
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "缺少 deployment_id", ""))?;
                        let idx = part
                            .deployments
                            .iter()
                            .position(|d| d.deployment_id == did)
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "部署实例不存在", ""))?;
                        if action.trim() == "stop" {
                            stop_live_deployment_process(&did)?;
                            part.deployments[idx].runtime_state = "stopped".into();
                            part.deployments[idx].business_health_state = "unknown".into();
                            part.deployments[idx].runtime_pid = None;
                        } else {
                            let rel_ver = part
                                .releases
                                .iter()
                                .find(|r| r.release_id == part.deployments[idx].release_id)
                                .map(|r| r.version.clone())
                                .unwrap_or_else(|| "1.0.0".into());
                            let app_dir = self
                                .fade_workspace_dir(&ws.workspace_id)
                                .join("apps")
                                .join(&app.app_id);
                            let port = part.deployments[idx].host_port;
                            let pid = spawn_real_local_http_app(&did, &app_dir, port, &rel_ver, false)?;
                            let (healthy, _) = probe_local_http_health(port);
                            part.deployments[idx].runtime_pid = Some(pid);
                            part.deployments[idx].runtime_state = "runtime_running".into();
                            part.deployments[idx].business_health_state = if healthy {
                                "business_healthy".into()
                            } else {
                                "business_unhealthy".into()
                            };
                        }
                        let rel_ver_sync = part
                            .releases
                            .iter()
                            .find(|r| r.release_id == part.deployments[idx].release_id)
                            .map(|r| r.version.clone())
                            .unwrap_or_else(|| "1.0.0".into());
                        let cid = self.sync_app_deployment_container(
                            &ws.workspace_id,
                            &app,
                            &part.deployments[idx],
                            &rel_ver_sync,
                        )?;
                        part.deployments[idx].container_id = Some(cid);
                        let dep_out = part.deployments[idx].clone();
                        self.save_workspace_partition(&ws.workspace_id, &part)?;
                        Ok(json!({ "deployment": dep_out }))
                    }

                    "backup" => {
                        let matching_deps = part
                            .deployments
                            .iter()
                            .filter(|d| {
                                d.app_id == app.app_id
                                    && deployment_id
                                        .as_deref()
                                        .is_none_or(|id| id == d.deployment_id)
                            })
                            .count();
                        if matching_deps > 1 {
                            return Err(fade_err(
                                ErrorCode::InvalidParams,
                                "多实例应用备份必须显式指定唯一的 deployment_id",
                                "",
                            ));
                        }
                        // `Q05`: Backup stays strictly inside the managed workspace directory (never an unguarded export bypass!)
                        let bid = format!("fbak_{}", &Uuid::new_v4().simple().to_string()[..10]);
                        let rel_id = app.active_release_id.clone().unwrap_or_default();
                        let bak_file = self
                            .fade_workspace_dir(&ws.workspace_id)
                            .join("backups")
                            .join(format!("{bid}.json"));
                        let payload = json!({
                            "backup_id": bid,
                            "workspace_id": ws.workspace_id,
                            "application": app,
                            "created_at": now,
                        });
                        write_secret_json_0600(&bak_file, &payload)?;
                        let raw = fs::read(&bak_file).unwrap_or_default();
                        let rec = FadeAppBackupRecord {
                            backup_id: bid,
                            workspace_id: ws.workspace_id.clone(),
                            app_id: app.app_id,
                            release_id: rel_id,
                            archive_path: bak_file.to_string_lossy().to_string(),
                            sha256: sha256_bytes(&raw),
                            created_at: now,
                            format_version: 0,
                            source_host_id: "fixture".into(),
                        };
                        part.backups.push(rec.clone());
                        self.save_workspace_partition(&ws.workspace_id, &part)?;
                        Ok(json!({ "backup": rec }))
                    }

                    "restore" => {
                        let bid = backup_id
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "缺少 backup_id", ""))?;
                        let rec = part
                            .backups
                            .iter()
                            .find(|b| b.backup_id == bid && b.app_id == app.app_id)
                            .cloned()
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "应用备份不存在", ""))?;
                        let raw = fs::read(&rec.archive_path)
                            .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                        if sha256_bytes(&raw) != rec.sha256 {
                            return Err(fade_err(
                                ErrorCode::CorruptTrustStore,
                                "备份校验和不一致，已拒绝还原",
                                "",
                            ));
                        }
                        if let Some(a_mut) = part
                            .applications
                            .iter_mut()
                            .find(|a| a.app_id == app.app_id)
                        {
                            a_mut.active_release_id = Some(rec.release_id.clone());
                        }
                        self.save_workspace_partition(&ws.workspace_id, &part)?;
                        Ok(json!({ "restored": true, "backup": rec }))
                    }

                    "migrate" => {
                        let did = deployment_id
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "缺少 deployment_id", ""))?;
                        let next_host = target_host_id
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "缺少迁移目标主机", ""))?;
                        let idx = part
                            .deployments
                            .iter()
                            .position(|d| d.deployment_id == did)
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "部署实例不存在", ""))?;
                        part.deployments[idx].target_host_id = next_host.clone();
                        part.deployments[idx].envelope.host_id = Some(next_host);
                        if let Some(p) = host_port {
                            stop_live_deployment_process(&did)?;
                            let rel_ver = part
                                .releases
                                .iter()
                                .find(|r| r.release_id == part.deployments[idx].release_id)
                                .map(|r| r.version.clone())
                                .unwrap_or_else(|| "1.0.0".into());
                            let app_dir = self
                                .fade_workspace_dir(&ws.workspace_id)
                                .join("apps")
                                .join(&app.app_id);
                            let pid = spawn_real_local_http_app(&did, &app_dir, p, &rel_ver, false)?;
                            part.deployments[idx].host_port = p;
                            part.deployments[idx].runtime_pid = Some(pid);
                            part.deployments[idx].access_url = Some(format!("http://127.0.0.1:{p}"));
                        }
                        let rel_ver_mig = part
                            .releases
                            .iter()
                            .find(|r| r.release_id == part.deployments[idx].release_id)
                            .map(|r| r.version.clone())
                            .unwrap_or_else(|| "1.0.0".into());
                        let cid = self.sync_app_deployment_container(
                            &ws.workspace_id,
                            &app,
                            &part.deployments[idx],
                            &rel_ver_mig,
                        )?;
                        part.deployments[idx].container_id = Some(cid);
                        let dep_out = part.deployments[idx].clone();
                        self.save_workspace_partition(&ws.workspace_id, &part)?;
                        Ok(json!({ "migrated": true, "deployment": dep_out }))
                    }

                    "uninstall_preview" | "uninstall" => {
                        let deps: Vec<FadeDeployment> = part
                            .deployments
                            .iter()
                            .filter(|d| d.app_id == app.app_id)
                            .cloned()
                            .collect();
                        let dep_ids: Vec<String> =
                            deps.iter().map(|d| d.deployment_id.clone()).collect();
                        let ports: Vec<u16> = deps.iter().map(|d| d.host_port).collect();
                        let vols: Vec<String> = deps
                            .iter()
                            .flat_map(|d| d.attached_volume_ids.clone())
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect();
                        let preview = FadeAppUninstallPreview {
                            app_id: app.app_id.clone(),
                            workspace_id: ws.workspace_id.clone(),
                            deployment_ids_to_remove: dep_ids.clone(),
                            host_ports_to_release: ports,
                            retained_source_project_id: if delete_project.unwrap_or(false) {
                                None
                            } else {
                                app.source_project_id.clone()
                            },
                            retained_data_volume_ids: if delete_volumes.unwrap_or(false) {
                                vec![]
                            } else {
                                vols
                            },
                            impact_summary: "卸载应用默认不删除关联开发项目与持久化数据卷 (README.md §3 / F04-05)".into(),
                        };
                        if action.trim() == "uninstall_preview" {
                            return Ok(json!({ "uninstall_preview": preview }));
                        }

                        for did in &dep_ids {
                            stop_live_deployment_process(did)?;
                            let dep_dir = self
                                .fade_workspace_dir(&ws.workspace_id)
                                .join("deployments")
                                .join(did);
                            if dep_dir.exists() {
                                let _ = fs::remove_dir_all(&dep_dir);
                            }
                        }
                        let removed_containers = self.remove_app_deployment_containers(
                            &ws.workspace_id,
                            &app.app_id,
                            &dep_ids,
                        )?;
                        part.deployments.retain(|d| d.app_id != app.app_id);
                        part.applications.retain(|a| a.app_id != app.app_id);
                        if !part.retained_app_data.iter().any(|r| r.app_id == app.app_id) {
                            let app_dir = self
                                .fade_workspace_dir(&ws.workspace_id)
                                .join("apps")
                                .join(&app.app_id);
                            if app_dir.exists() {
                                let _ = fs::remove_dir_all(&app_dir);
                            }
                        }
                        if delete_project.unwrap_or(false)
                            && let Some(ref pid) = app.source_project_id
                        {
                            part.projects.retain(|p| &p.envelope.asset_id != pid);
                        }
                        self.save_workspace_partition(&ws.workspace_id, &part)?;
                        Ok(json!({
                            "uninstalled": true,
                            "manifest": preview,
                            "removed_container_ids": removed_containers,
                        }))
                    }

                    other => Err(fade_err(
                        ErrorCode::InvalidParams,
                        format!("不支持的应用部署管理操作: {other}"),
                        "",
                    )),
                }
            })
            .await;
                if let Err(ref err) = manage_res {
                    let act_clean = action.trim();
                    let category = if matches!(act_clean, "backup" | "restore") {
                        "backup_anomaly"
                    } else {
                        "app_ops"
                    };
                    let _ = self.record_fade_operational_task(
                        category,
                        act_clean,
                        &format!("应用操作失败 ({}/{})", app_id.trim(), act_clean),
                        app_id.trim(),
                        "failed",
                        0,
                        Some(crate::error_code_str(err.code)),
                        Some(&err.message),
                        None,
                    );
                }
                manage_res
            }

            CommandRequest::FadeAppConvertToProject {
                workspace_id,
                app_id,
                new_project_name,
            } => {
                let mut part = self.load_workspace_partition(&workspace_id)?;
                let app = part
                    .applications
                    .iter()
                    .find(|a| a.app_id == app_id.trim())
                    .cloned()
                    .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "应用不存在", ""))?;

                let auth_res = self
                    .check_workspace_auth(
                        &reg,
                        &workspace_id,
                        None,
                        FadeAction::ProjectCreate,
                        caller,
                        false,
                    )
                    .map(|_| ())
                    .map_err(|e| e.message);

                if let Err(q08_reason) = evaluate_q08_app_to_project_conversion(&app, auth_res) {
                    return Err(fade_err(
                        ErrorCode::AuthScopeViolation,
                        q08_reason,
                        "Q08: 应用转开发必须同时具备源码、允许修改的许可证与当前空间创建/研发权限。",
                    ));
                }

                let ws = reg
                    .workspaces
                    .iter()
                    .find(|w| w.workspace_id == workspace_id.trim())
                    .cloned()
                    .unwrap();
                if !cfg!(test) || !part.deployments.iter().any(|d| d.app_id == app.app_id && d.driver_kind == "fixture_http") {
                    return Err(fade_err(ErrorCode::ValidationFailed, "缺少可核验的源码包，不能生成替代项目", ""));
                }
                let pid = format!("proj_from_{}", &app.app_id[5.min(app.app_id.len())..]);
                let pdir = self
                    .fade_workspace_dir(&ws.workspace_id)
                    .join("projects")
                    .join(&pid);
                fs::create_dir_all(pdir.join("src"))
                    .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;

                let now = Utc::now().to_rfc3339();
                let wpmmcc_proj = WpmmccProject {
                    schema_version: "1.0".into(),
                    project_id: pid.clone(),
                    slug: pid.replace('_', "-"),
                    name: new_project_name.trim().to_string(),
                    profile: ProjectProfile::Web,
                    mode: ProjectMode::DevLocal,
                    governance_level: "soft".into(),
                    created_at: now.clone(),
                    spec_frozen: false,
                    code_baseline: None,
                };
                atomic_write_json(&pdir.join("wpmmcc.json"), &wpmmcc_proj)
                    .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;

                let rel_ver = app
                    .active_release_id
                    .as_ref()
                    .and_then(|rid| part.releases.iter().find(|r| &r.release_id == rid))
                    .map(|r| r.version.clone())
                    .unwrap_or_else(|| "1.0.0".into());

                // `Q05` & `Q08`: Stays strictly inside `ws.workspace_id` and inherits org default export=false!
                let proj_rec = FadeProjectRecord {
                    envelope: FadeAssetEnvelope {
                        workspace_id: ws.workspace_id.clone(),
                        workspace_type: ws.workspace_type,
                        organization_id: ws.organization_id.clone(),
                        asset_type: FadeAssetType::Project,
                        asset_id: pid.clone(),
                        display_name: new_project_name.trim().to_string(),
                        owner_id: ws
                            .organization_id
                            .clone()
                            .unwrap_or_else(|| "local_personal".into()),
                        created_by: ws
                            .active_member_id
                            .clone()
                            .unwrap_or_else(|| "local_personal".into()),
                        policy_version: ws.policy_version,
                        host_id: None,
                        remote_only: app.envelope.remote_only,
                        export_allowed: ws.workspace_type == FadeWorkspaceType::Personal,
                        created_at: now.clone(),
                        updated_at: now,
                    },
                    project_dir: pdir.to_string_lossy().to_string(),
                    source_app_id: Some(app.app_id.clone()),
                    source_version: Some(rel_ver),
                };

                if let Some(a_mut) = part
                    .applications
                    .iter_mut()
                    .find(|a| a.app_id == app.app_id)
                {
                    a_mut.source_project_id = Some(pid.clone());
                }
                part.projects.push(proj_rec.clone());
                self.save_workspace_partition(&ws.workspace_id, &part)?;

                Ok(json!({ "project": proj_rec, "project_root": proj_rec.project_dir }))
            }

            CommandRequest::FadeTemplateCatalogQuery {
                workspace_id,
                resource_kind,
                target_platform,
                direct_template_id,
            } => {
                let ws = self.check_workspace_auth(
                    &reg,
                    &workspace_id,
                    None,
                    FadeAction::ProjectReadMeta,
                    caller,
                    false,
                )?;
                let plat = target_platform.unwrap_or_else(native_platform);
                let mut entries = builtin_fade_public_templates();
                entries.extend(self.project_synced_oss_into_fade_templates(&plat));

                // Load org private templates ONLY if `ws` is an Organization workspace and caller has permission (`Q07`, `F05-01`)
                let mut org_templates_raw: Vec<Value> = Vec::new();
                let mut org_catalog_unavailable = false;
                let mut org_catalog_error: Option<String> = None;
                if ws.workspace_type == FadeWorkspaceType::Organization {
                    match (
                        ws.org_server_url.as_ref(),
                        reg.org_tokens.get(&ws.workspace_id),
                    ) {
                        (Some(url), Some(tok)) => {
                            let req_url = format!("{}/v1/org/templates", url.trim_end_matches('/'));
                            match reqwest::Client::builder()
                                .timeout(Duration::from_secs(8))
                                .build()
                                .unwrap_or_else(|_| reqwest::Client::new())
                                .get(&req_url)
                                .bearer_auth(tok)
                                .send()
                                .await
                            {
                                Ok(resp) if resp.status().is_success() => {
                                    match resp.json::<Value>().await {
                                        Ok(val) => {
                                            if let Some(arr) = val["templates"].as_array() {
                                                for item in arr {
                                                    let mut tagged = item.clone();
                                                    if let Some(obj) = tagged.as_object_mut() {
                                                        obj.insert(
                                                            "source_scope".into(),
                                                            serde_json::to_value(
                                                                FadeTemplateSourceScope::ThisOrg,
                                                            )
                                                            .unwrap_or_else(|_| json!("this_org")),
                                                        );
                                                        obj.insert(
                                                            "source_origin".into(),
                                                            json!("this_org"),
                                                        );
                                                    }
                                                    org_templates_raw.push(tagged);
                                                    let is_approved = item["approved_internal"] == json!(true)
                                                        || item["review_status"] == json!("approved");
                                                    entries.push(FadeTemplateCatalogEntry {
                                                        template_id: item["template_id"]
                                                            .as_str()
                                                            .unwrap_or("")
                                                            .to_string(),
                                                        catalog_scope: "org_private".into(),
                                                        organization_id: ws.organization_id.clone(),
                                                        resource_kind: item["resource_kind"]
                                                            .as_str()
                                                            .unwrap_or("app_template")
                                                            .to_string(),
                                                        name: item["name"]
                                                            .as_str()
                                                            .unwrap_or("")
                                                            .to_string(),
                                                        version: item["latest_version"]
                                                            .as_str()
                                                            .filter(|s| !s.trim().is_empty())
                                                            .unwrap_or("1.0.0")
                                                            .to_string(),
                                                        license_spdx: String::new(),
                                                        has_stack_detected: is_approved,
                                                        has_generated_deploy_config: is_approved,
                                                        official_maintained: false,
                                                        verifications: vec![],
                                                        summary: item["summary"]
                                                            .as_str()
                                                            .filter(|s| !s.trim().is_empty())
                                                            .unwrap_or("组织私有受控模板")
                                                            .to_string(),
                                                    });
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            org_catalog_unavailable = true;
                                            org_catalog_error = Some(format!(
                                                "解析组织私有模板库响应失败: {err}"
                                            ));
                                        }
                                    }
                                }
                                Ok(resp) => {
                                    org_catalog_unavailable = true;
                                    org_catalog_error = Some(format!(
                                        "组织私有模板库返回异常状态码 HTTP {}",
                                        resp.status().as_u16()
                                    ));
                                }
                                Err(err) => {
                                    org_catalog_unavailable = true;
                                    org_catalog_error = Some(format!(
                                        "无法连接组织私有模板库: {err}"
                                    ));
                                }
                            }
                        }
                        _ => {
                            org_catalog_unavailable = true;
                            org_catalog_error =
                                Some("组织工作空间缺少服务地址或有效登录令牌，私库暂不可用".into());
                        }
                    }
                }

                // `F05-01`: Stale/saved link to a private org template MUST fail closed if not visible in this workspace!
                if let Some(ref wanted_id) = direct_template_id {
                    let found = entries.iter().find(|e| e.template_id == wanted_id.trim());
                    let Some(entry) = found else {
                        return Err(fade_err(
                            ErrorCode::AuthScopeViolation,
                            format!(
                                "模板 `{wanted_id}` 在当前工作空间 `{workspace_id}` 不可见或无权访问（旧链接越权已被拒绝, F05-01）"
                            ),
                            "个人空间及未授权组织无法访问其他组织的私有模板库。",
                        ));
                    };
                    let eff = entry.effective_maturity_for(&entry.version, &plat);
                    let source_scope = if entry.catalog_scope == "org_private" {
                        FadeTemplateSourceScope::ThisOrg
                    } else {
                        FadeTemplateSourceScope::Official
                    };
                    let source_origin = compute_template_source_origin(entry);
                    let (installable, executor_kind, unavailable_reason) =
                        self.compute_template_installability(entry, eff);
                    return Ok(json!({
                        "template": entry,
                        "source_scope": source_scope,
                        "source_origin": source_origin,
                        "effective_maturity": eff,
                        "allows_verified_one_click": entry.allows_verified_one_click_install(&entry.version, &plat),
                        "installable": installable,
                        "executor_kind": executor_kind,
                        "unavailable_reason": unavailable_reason,
                        "org_catalog_unavailable": org_catalog_unavailable,
                        "org_catalog_error": org_catalog_error,
                    }));
                }

                if let Some(ref rk) = resource_kind {
                    entries.retain(|e| e.resource_kind == rk.trim());
                    org_templates_raw.retain(|item| {
                        item["resource_kind"].as_str().unwrap_or("") == rk.trim()
                    });
                }
                let enriched: Vec<Value> = entries
                    .into_iter()
                    .map(|e| {
                        let tier = e.effective_maturity_for(&e.version, &plat);
                        let one_click = e.allows_verified_one_click_install(&e.version, &plat);
                        let source_scope = if e.catalog_scope == "org_private" {
                            FadeTemplateSourceScope::ThisOrg
                        } else {
                            FadeTemplateSourceScope::Official
                        };
                        let source_origin = compute_template_source_origin(&e);
                        let (installable, executor_kind, unavailable_reason) =
                            self.compute_template_installability(&e, tier);
                        json!({
                            "entry": e,
                            "source_scope": source_scope,
                            "source_origin": source_origin,
                            "target_platform": plat,
                            "effective_maturity": tier,
                            "allows_verified_one_click": one_click,
                            "installable": installable,
                            "executor_kind": executor_kind,
                            "unavailable_reason": unavailable_reason,
                        })
                    })
                    .collect();

                Ok(json!({
                    "workspace_id": ws.workspace_id,
                    "templates": enriched,
                    "org_templates": org_templates_raw,
                    "org_catalog_unavailable": org_catalog_unavailable,
                    "org_catalog_error": org_catalog_error,
                }))
            }

            CommandRequest::FadeOrgTemplateManage {
                workspace_id,
                action,
                template_id,
                name,
                version,
                resource_kind,
                summary,
                cloud_api_url: _,
            } => {
                // `B03` & `README.md` §4: Personal workspace strictly does NOT provide custom private template authoring/publishing!
                if workspace_id.trim() == PERSONAL_WORKSPACE_ID {
                    return Err(fade_err(
                        ErrorCode::AuthScopeViolation,
                        "B03: 个人免费空间不提供自定义私有模板制作与发布能力",
                        "请连接并切换至具备模板权限的组织工作空间。",
                    ));
                }
                // User Decision D3 (T09): Permanently disable org-to-official online public template submission!
                if action.trim() == "submit_public_package" {
                    return Self::fade_org_template_submit_public();
                }
                let needed = match action.trim() {
                    "approve_internal" => FadeAction::TemplateApproveInternal,
                    _ => FadeAction::TemplateAuthorInternal,
                };
                let ws =
                    self.check_workspace_auth(&reg, &workspace_id, None, needed, caller, false)?;
                let url = ws
                    .org_server_url
                    .ok_or_else(|| fade_err(ErrorCode::EnvUnavailable, "缺少组织服务地址", ""))?;
                let tok = reg
                    .org_tokens
                    .get(&ws.workspace_id)
                    .cloned()
                    .ok_or_else(|| fade_err(ErrorCode::AuthScopeViolation, "未登录组织会话", ""))?;
                let client = Self::build_org_http_client(&url, 15)?;

                match action.trim() {
                    "create" | "update_version" => {
                        let resp = client
                            .post(format!("{}/v1/org/templates", url.trim_end_matches('/')))
                            .bearer_auth(&tok)
                            .json(&json!({
                                "template_id": template_id,
                                "name": name.unwrap_or_else(|| "Org Template".into()),
                                "resource_kind": resource_kind.unwrap_or_else(|| "app_template".into()),
                                "version": version.unwrap_or_else(|| "1.0.0".into()),
                                "summary": summary.unwrap_or_default(),
                            }))
                            .send()
                            .await
                            .map_err(|e| fade_err(ErrorCode::EnvUnavailable, e.to_string(), ""))?;
                        let st = resp.status();
                        let v: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                        if !st.is_success() {
                            return Err(fade_err(
                                ErrorCode::AuthScopeViolation,
                                v["error"].as_str().unwrap_or("组织模板保存失败").to_string(),
                                "",
                            ));
                        }
                        Ok(v)
                    }
                    "approve_internal" => {
                        let tid = template_id
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "缺少 template_id", ""))?;
                        let resp = client
                            .post(format!(
                                "{}/v1/org/templates/{tid}/approve",
                                url.trim_end_matches('/')
                            ))
                            .bearer_auth(&tok)
                            .send()
                            .await
                            .map_err(|e| fade_err(ErrorCode::EnvUnavailable, e.to_string(), ""))?;
                        let st = resp.status();
                        let v: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                        if !st.is_success() {
                            return Err(fade_err(
                                ErrorCode::AuthScopeViolation,
                                v["error"].as_str().unwrap_or("组织模板审核失败").to_string(),
                                "",
                            ));
                        }
                        Ok(v)
                    }
                    other => Err(fade_err(
                        ErrorCode::InvalidParams,
                        format!("不支持的组织模板操作: {other}"),
                        "",
                    )),
                }
            }

            CommandRequest::OrgTemplateSubmit { req } => {
                self.handle_org_template_submit(&reg, caller, &req).await
            }
            CommandRequest::OrgTemplateReview {
                req,
                decision,
                expected_version,
                expected_sha256,
                allow_scope_escalation,
            } => {
                self.handle_org_template_review(
                    &reg,
                    caller,
                    &req,
                    decision.as_deref(),
                    expected_version.as_deref(),
                    expected_sha256.as_deref(),
                    allow_scope_escalation,
                )
                .await
            }
            CommandRequest::OrgTemplatePolicyUpdate {
                workspace_id,
                policy,
            } => {
                self.handle_org_template_policy_update(&reg, caller, &workspace_id, &policy)
                    .await
            }
            CommandRequest::OrgTemplateMaterialize { req } => {
                self.handle_org_template_materialize(&reg, caller, &req, None).await
            }

            CommandRequest::FadeTaskQueueList { workspace_id } => {
                let ws_id = workspace_id
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| reg.active_workspace_id.clone());
                self.check_workspace_auth(
                    &reg,
                    &ws_id,
                    None,
                    FadeAction::ProjectReadMeta,
                    caller,
                    false,
                )?;
                let part = self.load_workspace_partition(&ws_id)?;
                Ok(json!({
                    "workspace_id": ws_id,
                    "tasks": part.tasks,
                }))
            }

            CommandRequest::FadeTaskQueueManage {
                workspace_id,
                action,
                task_id,
                task_kind,
                target_asset_id,
                title,
                execution_mode,
                external_agent_bin,
            } => {
                // `F01-02` & `Q06`: Queue pins `(workspace_id, member_id, device_id, target_asset_id, policy_version)`!
                let status = self.sync_org_workspace(&mut reg, &workspace_id, None).await?;
                if status["revoked"] == true {
                    return Err(fade_err(ErrorCode::AuthScopeViolation, "任务所属空间已撤权", ""));
                }
                let mut part = self.load_workspace_partition(&workspace_id)?;

                match action.trim() {
                    "enqueue_and_run" => {
                        let kind = task_kind.unwrap_or_else(|| "dev".into());
                        let probe = kind == "dev_agent_probe";
                        let needed = if probe {
                            FadeAction::AgentUse
                        } else if kind == "backup" {
                            FadeAction::BackupCreate
                        } else {
                            FadeAction::ProjectDevWrite
                        };
                        let asset_id = target_asset_id.unwrap_or_else(|| "workspace_root".into());
                        if probe && asset_id != "workspace_root" {
                            return Err(fade_err(ErrorCode::InvalidParams, "工具检查不接受项目目标", ""));
                        }
                        let asset_env = part
                            .projects
                            .iter()
                            .find(|p| p.envelope.asset_id == asset_id)
                            .map(|p| p.envelope.clone());
                        if needed == FadeAction::ProjectDevWrite {
                            self.require_project_claim(&reg, &workspace_id, &asset_id)?;
                        }

                        // Check 1: Enqueue-time authorization
                        let ws = self.check_workspace_auth(
                            &reg,
                            &workspace_id,
                            asset_env.clone(),
                            needed,
                            caller,
                            false,
                        )?;

                        let mode = execution_mode.unwrap_or_else(|| "formal".into());
                        let tid = format!("ftsk_{}", &Uuid::new_v4().simple().to_string()[..10]);
                        let now = Utc::now().to_rfc3339();
                        let mut task = FadeQueuedTask {
                            task_id: tid.clone(),
                            pinned_workspace_id: ws.workspace_id.clone(),
                            pinned_organization_id: ws.organization_id.clone(),
                            pinned_member_id: ws.active_member_id.clone(),
                            pinned_device_id: reg.device_id.clone(),
                            pinned_target_asset_id: asset_id,
                            pinned_policy_version: ws.policy_version,
                            task_kind: kind.clone(),
                            task_category: Some(match kind.as_str() {
                                "backup" | "restore" => "backup_anomaly".into(),
                                "deploy" | "install" => "deploy_continuation".into(),
                                "revocation_cleanup" => "revocation_cleanup".into(),
                                _ => "agent_probe".into(),
                            }),
                            execution_mode: mode.clone(),
                            title: title.unwrap_or_else(|| "FADE Queued Task".into()),
                            status: "running".into(),
                            progress_pct: 50,
                            error_code: None,
                            error_message: None,
                            result_summary: None,
                            created_at: now.clone(),
                            updated_at: now,
                        };

                        if mode == "formal" && probe {
                            let version = match external_agent_bin.as_deref() {
                                Some("git") => probe_git_tool(&self.profile.data_dir).await,
                                _ => None,
                            };
                            if let Some(version) = version {
                                task.status = "tool_available".into();
                                task.progress_pct = 100;
                                task.result_summary = Some(format!("git version {version}"));
                            } else {
                                task.status = "failed".into();
                                task.progress_pct = 0;
                                task.error_code = Some("FORMAL_TOOL_UNAVAILABLE".into());
                                task.error_message = Some("仅支持检查 Git，未获取有效版本".into());
                            }
                        } else if mode == "formal" {
                            task.status = "failed".into();
                            task.progress_pct = 0;
                            let tool_selected = external_agent_bin.as_deref().is_some_and(|bin| !bin.trim().is_empty());
                            task.error_code = Some(if tool_selected {
                                "FORMAL_EXECUTION_UNVERIFIED"
                            } else {
                                "FORMAL_TOOL_UNAVAILABLE"
                            }.into());
                            task.error_message = Some("尚无授权执行器返回的任务产物或验收结果，不能标记完成".into());
                        } else if cfg!(test) && mode == "mock_test" {
                            task.status = "simulated".into();
                            task.progress_pct = 0;
                            task.result_summary = Some("[MOCK_TEST_MODE] Simulation only".into());
                        } else {
                            return Err(fade_err(
                                ErrorCode::InvalidParams,
                                format!("不支持的 execution_mode: {mode}"),
                                "",
                            ));
                        }

                        // Check 2: Commit-time re-verification against `pinned_workspace_id` (NEVER active foreground workspace!)
                        let mut fresh_reg = self.load_fade_registry()?;
                        let status = self.sync_org_workspace(&mut fresh_reg, &task.pinned_workspace_id, None).await?;
                        if status["revoked"] == true || !fresh_reg.workspaces.iter().any(|w| {
                            w.workspace_id == task.pinned_workspace_id && w.device_id == task.pinned_device_id
                                && w.active_member_id == task.pinned_member_id
                                && w.organization_id == task.pinned_organization_id
                                && w.policy_version == task.pinned_policy_version
                        }) || self
                            .check_workspace_auth(
                                &fresh_reg,
                                &task.pinned_workspace_id,
                                asset_env,
                                needed,
                                caller,
                                false,
                            )
                            .is_err()
                        {
                            return Err(fade_err(ErrorCode::AuthScopeViolation,
                                "提交前身份或权限已变化，任务结果已丢弃", ""));
                        }

                        task.updated_at = Utc::now().to_rfc3339();
                        // Commit strictly into `task.pinned_workspace_id` even if foreground workspace changed!
                        let mut pinned_part =
                            self.load_workspace_partition(&task.pinned_workspace_id)?;
                        pinned_part.tasks.push(task.clone());
                        self.save_workspace_partition(&task.pinned_workspace_id, &pinned_part)?;

                        if task.status == "failed" {
                            return Err(fade_err(
                                ErrorCode::EnvUnavailable,
                                task.error_message.clone().unwrap_or_default(),
                                "请通过已授权的执行器提交真实任务并核对产物。",
                            ));
                        }
                        Ok(json!({ "task": task }))
                    }

                    "cancel" | "retry" | "recover" => {
                        let tid = task_id
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "缺少 task_id", ""))?;
                        let idx = part
                            .tasks
                            .iter()
                            .position(|t| t.task_id == tid)
                            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "任务不存在", ""))?;

                        if action.trim() == "cancel" {
                            if !matches!(part.tasks[idx].status.as_str(), "running" | "queued") {
                                return Err(fade_err(ErrorCode::InvalidParams, "已结束的任务不能取消", ""));
                            }
                            part.tasks[idx].status = "cancelled".into();
                            part.tasks[idx].updated_at = Utc::now().to_rfc3339();
                            let out = part.tasks[idx].clone();
                            self.save_workspace_partition(&workspace_id, &part)?;
                            return Ok(json!({ "task": out }));
                        }

                        // `access.md` §1: Retry / recovery MUST re-verify current authorization! Revoked members CANNOT retry old tasks!
                        let asset_id = part.tasks[idx].pinned_target_asset_id.clone();
                        let asset_env = part
                            .projects
                            .iter()
                            .find(|p| p.envelope.asset_id == asset_id)
                            .map(|p| p.envelope.clone());
                        self.check_workspace_auth(
                            &reg,
                            &workspace_id,
                            asset_env,
                            FadeAction::ProjectDevWrite,
                            caller,
                            false,
                        )?;
                        self.require_project_claim(&reg, &workspace_id, &asset_id)?;
                        Err(fade_err(ErrorCode::EnvUnavailable,
                            "没有已验证的任务重试结果，保留原任务状态", ""))
                    }

                    other => Err(fade_err(
                        ErrorCode::InvalidParams,
                        format!("不支持的任务队列操作: {other}"),
                        "",
                    )),
                }
            }

            CommandRequest::FadeTaskProjectKanbanSummary { workspace_id } => {
                let ws_id = workspace_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| reg.active_workspace_id.clone());
                let ws = self.check_workspace_auth(
                    &reg,
                    &ws_id,
                    None,
                    FadeAction::ProjectReadMeta,
                    caller,
                    false,
                )?;
                let mut part = self.load_workspace_partition(&ws_id)?;
                if ws.workspace_type == FadeWorkspaceType::Organization
                    && let Some(mg) = reg.member_grants.get(&ws_id)
                {
                    part.projects.retain(|p| {
                        wpmmcc_protocol::member_can_view_org_project(mg, &p.envelope.asset_id)
                    });
                }

                let mut seen_dirs: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
                let mut project_roots: Vec<(String, String, PathBuf)> = Vec::new();
                for p in &part.projects {
                    let pdir = PathBuf::from(&p.project_dir);
                    let canon = fs::canonicalize(&pdir).unwrap_or_else(|_| pdir.clone());
                    if seen_dirs.insert(canon) {
                        project_roots.push((
                            p.envelope.asset_id.clone(),
                            p.envelope.display_name.clone(),
                            pdir,
                        ));
                    }
                }
                if ws.workspace_type == FadeWorkspaceType::Personal
                    && let Ok(indexed) = self.index.list_projects()
                {
                    for p in indexed {
                        let pdir = PathBuf::from(&p.root_path);
                        let canon = fs::canonicalize(&pdir).unwrap_or_else(|_| pdir.clone());
                        if seen_dirs.insert(canon) {
                            project_roots.push((p.project_id, p.name, pdir));
                        }
                    }
                }

                let mut items: Vec<wpmmcc_protocol::ProjectKanbanSummaryItem> = Vec::new();
                for (pid, pname, pdir) in project_roots {
                    let board_dir = if pdir.join("board").is_dir() {
                        pdir.join("board")
                    } else {
                        pdir.join(".wpmmcc-dev/board")
                    };
                    if !board_dir.is_dir() {
                        continue;
                    }
                    let Ok(entries) = fs::read_dir(&board_dir) else {
                        continue;
                    };
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.extension().and_then(|s| s.to_str()) != Some("json") {
                            continue;
                        }
                        if let Ok(bytes) = fs::read(&path)
                            && let Ok(card) = serde_json::from_slice::<wpmmcc_protocol::BoardCard>(&bytes)
                        {
                            let col_str = serde_json::to_value(card.column)
                                .ok()
                                .and_then(|v| v.as_str().map(str::to_string))
                                .unwrap_or_else(|| "todo".to_string());
                            items.push(wpmmcc_protocol::ProjectKanbanSummaryItem {
                                project_id: pid.clone(),
                                project_name: pname.clone(),
                                project_dir: pdir.to_string_lossy().to_string(),
                                card_id: card.card_id,
                                title: card.title,
                                column: col_str,
                                assigned_agent_id: card.claimed_by,
                                updated_at: card.updated_at,
                            });
                        }
                    }
                }
                items.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
                Ok(json!({
                    "workspace_id": ws_id,
                    "items": items,
                }))
            }

            CommandRequest::DataConnectionList { workspace_id } => {
                let ws_id = workspace_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| reg.active_workspace_id.clone());
                let ws = self.check_workspace_auth(
                    &reg,
                    &ws_id,
                    None,
                    FadeAction::ProjectReadMeta,
                    caller,
                    false,
                )?;
                if ws.workspace_type == FadeWorkspaceType::Organization
                    && ws.connection_state == FadeConnectionState::ActiveOnline
                {
                    let _ = self.sync_org_mcp_gateway_connections_for_ws(&ws_id).await;
                }
                let mut part = self.load_workspace_partition(&ws_id)?;
                if ws.workspace_type == FadeWorkspaceType::Organization
                    && let Some(mg) = reg.member_grants.get(&ws_id)
                {
                    part.applications
                        .retain(|a| wpmmcc_protocol::member_can_view_org_app(mg, a));
                }
                let connections: Vec<Value> = part
                    .applications
                    .iter()
                    .filter(|a| a.app_type == wpmmcc_protocol::FadeAppType::DataConnection)
                    .map(|a| {
                        let desc = a
                            .workflow_node_descriptor
                            .clone()
                            .unwrap_or_else(|| synthesize_workflow_node_descriptor(a, &part.deployments));
                        let safe_spec = a.data_connection_spec.as_ref().map(|s| json!({
                            "platform_id": s.platform_id,
                            "transport_kind": s.transport_kind,
                            "credential_ref": s.credential_ref,
                            "auth_mode": s.auth_mode,
                            "granted_scopes": s.granted_scopes,
                            "source_scope": s.source_scope,
                            "endpoint_url": s.endpoint_url.as_deref().map(crate::redact_secrets),
                            "container_id": s.container_id,
                            "org_connection_id": s.org_connection_id,
                        }));
                        json!({
                            "app_id": a.app_id,
                            "name": a.name,
                            "data_connection_spec": safe_spec,
                            "workflow_node_descriptor": desc,
                        })
                    })
                    .collect();
                Ok(json!({
                    "workspace_id": ws_id,
                    "connections": connections,
                }))
            }

            CommandRequest::FadeProjectExportGuard {
                workspace_id,
                project_id,
                output_path,
            } => {
                self.require_project_claim(&reg, &workspace_id, project_id.trim())?;
                let part = self.load_workspace_partition(&workspace_id)?;
                let proj = part
                    .projects
                    .iter()
                    .find(|p| p.envelope.asset_id == project_id.trim())
                    .cloned()
                    .ok_or_else(|| {
                        fade_err(ErrorCode::ProjectNotFound, "当前空间中未找到该项目", "")
                    })?;
                self.check_workspace_auth(
                    &reg,
                    &workspace_id,
                    Some(proj.envelope.clone()),
                    FadeAction::ProjectExport,
                    caller,
                    false,
                )?;
                let out = PathBuf::from(output_path.trim());
                if let Some(p) = out.parent() {
                    fs::create_dir_all(p)
                        .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                }
                let proj_dir = PathBuf::from(&proj.project_dir);
                let (tar_gz_bytes, tree_sha) = if proj_dir.is_dir() {
                    build_deterministic_release_tar_gz(&proj_dir)?
                } else {
                    let manifest_bytes = serde_json::to_vec_pretty(&json!({
                        "exported_project": proj.envelope,
                        "exported_at": Utc::now().to_rfc3339(),
                    }))
                    .unwrap_or_default();
                    let gz = flate2::GzBuilder::new()
                        .mtime(0)
                        .write(Vec::new(), flate2::Compression::default());
                    let mut tar_builder = tar::Builder::new(gz);
                    tar_builder.mode(tar::HeaderMode::Deterministic);
                    let mut header = tar::Header::new_gnu();
                    header.set_size(manifest_bytes.len() as u64);
                    header.set_mode(0o644);
                    header.set_mtime(0);
                    header.set_uid(0);
                    header.set_gid(0);
                    header.set_entry_type(tar::EntryType::Regular);
                    header.set_cksum();
                    tar_builder
                        .append_data(&mut header, "wpmmcc-export-manifest.json", &manifest_bytes[..])
                        .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                    let gz_enc = tar_builder
                        .into_inner()
                        .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                    let bytes = gz_enc
                        .finish()
                        .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                    (bytes, sha256_bytes(&manifest_bytes))
                };
                let archive_sha256 = sha256_bytes(&tar_gz_bytes);
                let size_bytes = tar_gz_bytes.len() as u64;
                wpmmcc_pm_engine::fs_atomic::atomic_write_bytes_with_options(
                    &out,
                    &tar_gz_bytes,
                    &wpmmcc_pm_engine::fs_atomic::AtomicWriteOptions {
                        mode: Some(0o600),
                        symlink_policy: wpmmcc_pm_engine::fs_atomic::SymlinkPolicy::RejectSymlink,
                        ..Default::default()
                    },
                )
                .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                Ok(json!({
                    "exported": true,
                    "format": "tar.gz",
                    "project_id": proj.envelope.asset_id,
                    "output_path": out.to_string_lossy(),
                    "sha256": archive_sha256,
                    "tree_sha256": tree_sha,
                    "size_bytes": size_bytes,
                }))
            }

            _ => unreachable!("non-fade command routed to handle_fade_command"),
        }
    }

    async fn handle_org_template_submit(
        &self,
        reg: &PersistedFadeRegistry,
        caller: &CallerContext,
        req: &OrgTemplateSubmitReq,
    ) -> Result<Value, CommandError> {
        if req.workspace_id.trim() == PERSONAL_WORKSPACE_ID {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "B03: 个人免费空间不支持提交组织私有模板",
                "请连接并切换至组织工作空间。",
            ));
        }
        let ws = self.check_workspace_auth(
            reg,
            &req.workspace_id,
            None,
            FadeAction::TemplateAuthorInternal,
            caller,
            false,
        )?;
        let org_url = ws
            .org_server_url
            .ok_or_else(|| fade_err(ErrorCode::EnvUnavailable, "缺少组织服务地址", ""))?;
        let tok = reg
            .org_tokens
            .get(&ws.workspace_id)
            .cloned()
            .ok_or_else(|| fade_err(ErrorCode::AuthScopeViolation, "未登录组织会话", ""))?;

        let archive_path = PathBuf::from(req.archive_path.trim());
        let meta = tokio::fs::symlink_metadata(&archive_path).await.map_err(|e| {
            fade_err(
                ErrorCode::ValidationFailed,
                format!("无法访问模板归档 `{}`: {e}", archive_path.display()),
                "请确认模板归档文件存在且可读。",
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(fade_err(
                ErrorCode::ValidationFailed,
                "模板归档必须为普通文件，禁止符号链接或目录",
                "",
            ));
        }
        let file_len = meta.len();
        let expected_sha256 = wpmmcc_pm_engine::fs_atomic::sha256_file_streaming(&archive_path)
            .map_err(|e| fade_err(ErrorCode::ValidationFailed, format!("计算模板流式 SHA-256 失败: {e}"), ""))?;

        let file = tokio::fs::File::open(&archive_path).await.map_err(|e| {
            fade_err(
                ErrorCode::EnvUnavailable,
                format!("打开模板文件失败: {e}"),
                "",
            )
        })?;
        let filename = archive_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("template.tar.zst")
            .to_string();

        let client = Self::build_org_http_client(&org_url, 600)?;

        // O-01.1: Prefer Phase 3 two-step UTF-8 JSON init (`POST /v1/org/templates/uploads`) + binary stream `PUT .../content`
        // so Chinese / non-ASCII template names & summaries never crash HTTP ASCII header encoding!
        let init_url = format!("{}/v1/org/templates/uploads", org_url.trim_end_matches('/'));
        let init_payload = json!({
            "template_id": req.template_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            "name": req.name.trim(),
            "resource_kind": req.resource_kind.trim(),
            "version": req.version.trim(),
            "summary": req.summary.trim(),
            "filename": filename,
            "expected_sha256": expected_sha256,
            "size_bytes": file_len,
            "visibility_mode": req.visibility_mode.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            "visible_department_ids": req.visible_department_ids,
            "visible_member_ids": req.visible_member_ids,
        });
        let init_resp = client
            .post(&init_url)
            .bearer_auth(&tok)
            .json(&init_payload)
            .send()
            .await
            .map_err(|e| fade_err(ErrorCode::EnvUnavailable, format!("初始化组织模板上传会话失败: {e}"), ""))?;

        let (st, val) = if init_resp.status() == reqwest::StatusCode::NOT_FOUND {
            drop(file);
            let file_fallback = tokio::fs::File::open(&archive_path).await.map_err(|e| {
                fade_err(
                    ErrorCode::EnvUnavailable,
                    format!("打开模板文件失败: {e}"),
                    "",
                )
            })?;
            let stream = futures::stream::try_unfold(file_fallback, |mut f| async move {
                use tokio::io::AsyncReadExt as _;
                let mut buf = vec![0u8; 64 * 1024];
                let n = f.read(&mut buf).await?;
                if n == 0 {
                    Ok::<_, std::io::Error>(None)
                } else {
                    buf.truncate(n);
                    Ok(Some((bytes_from_vec(buf), f)))
                }
            });
            let body = reqwest::Body::wrap_stream(stream);
            let pct_encode = |raw: &str| -> String {
                let mut out = String::with_capacity(raw.len());
                for &b in raw.as_bytes() {
                    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                        out.push(b as char);
                    } else {
                        out.push_str(&format!("%{b:02X}"));
                    }
                }
                out
            };
            let upload_url = format!("{}/v1/org/templates/upload", org_url.trim_end_matches('/'));
            let mut builder = client
                .post(&upload_url)
                .bearer_auth(&tok)
                .header("Content-Type", "application/octet-stream")
                .header("Content-Length", file_len.to_string())
                .header("x-template-name", pct_encode(req.name.trim()))
                .header("x-template-kind", pct_encode(req.resource_kind.trim()))
                .header("x-template-version", pct_encode(req.version.trim()))
                .header("x-template-summary", pct_encode(req.summary.trim()))
                .header("x-expected-sha256", &expected_sha256)
                .header("x-template-filename", pct_encode(&filename));
            if let Some(ref tid) = req.template_id
                && !tid.trim().is_empty()
            {
                builder = builder.header("x-template-id", pct_encode(tid.trim()));
            }
            if let Some(ref vis) = req.visibility_mode
                && !vis.trim().is_empty()
            {
                builder = builder.header("x-visibility-mode", pct_encode(vis.trim()));
            }
            if !req.visible_department_ids.is_empty() {
                builder = builder.header(
                    "x-visible-department-ids",
                    pct_encode(&req.visible_department_ids.join(",")),
                );
            }
            if !req.visible_member_ids.is_empty() {
                builder = builder.header(
                    "x-visible-member-ids",
                    pct_encode(&req.visible_member_ids.join(",")),
                );
            }
            let resp = builder
                .body(body)
                .send()
                .await
                .map_err(|e| fade_err(ErrorCode::EnvUnavailable, format!("流式上传组织模板失败: {e}"), ""))?;
            let st = resp.status();
            let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            (st, val)
        } else {
            let init_st = init_resp.status();
            let init_val: Value = init_resp.json().await.unwrap_or_else(|_| json!({}));
            if !init_st.is_success() {
                let err_msg = init_val["error"]
                    .as_str()
                    .or_else(|| init_val["message"].as_str())
                    .unwrap_or("组织模板上传初始化被拒绝")
                    .to_string();
                let code = if init_st.as_u16() == 413 || init_st.as_u16() == 400 {
                    ErrorCode::ValidationFailed
                } else if init_st.as_u16() == 401 || init_st.as_u16() == 403 {
                    ErrorCode::AuthScopeViolation
                } else {
                    ErrorCode::EnvUnavailable
                };
                return Err(fade_err(code, err_msg, ""));
            }
            let upload_id = init_val["upload_id"]
                .as_str()
                .or_else(|| init_val["session"]["upload_id"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    fade_err(
                        ErrorCode::ValidationFailed,
                        "组织服务端未返回有效的 upload_id",
                        "",
                    )
                })?
                .to_string();

            let stream = futures::stream::try_unfold(file, |mut f| async move {
                use tokio::io::AsyncReadExt as _;
                let mut buf = vec![0u8; 64 * 1024];
                let n = f.read(&mut buf).await?;
                if n == 0 {
                    Ok::<_, std::io::Error>(None)
                } else {
                    buf.truncate(n);
                    Ok(Some((bytes_from_vec(buf), f)))
                }
            });
            let body = reqwest::Body::wrap_stream(stream);
            let put_url = format!(
                "{}/v1/org/templates/uploads/{upload_id}/content",
                org_url.trim_end_matches('/')
            );
            let put_resp = client
                .put(&put_url)
                .bearer_auth(&tok)
                .header("Content-Type", "application/octet-stream")
                .header("Content-Length", file_len.to_string())
                .header("x-expected-sha256", &expected_sha256)
                .body(body)
                .send()
                .await
                .map_err(|e| {
                    fade_err(
                        ErrorCode::EnvUnavailable,
                        format!("上传组织模板归档内容失败: {e}"),
                        "",
                    )
                })?;
            let st = put_resp.status();
            let val: Value = put_resp.json().await.unwrap_or_else(|_| json!({}));
            (st, val)
        };
        if !st.is_success() {
            let err_msg = val["error"]
                .as_str()
                .or_else(|| val["message"].as_str())
                .unwrap_or("组织模板流式上传被拒绝")
                .to_string();
            let code = if st.as_u16() == 413 || st.as_u16() == 400 {
                ErrorCode::ValidationFailed
            } else if st.as_u16() == 401 || st.as_u16() == 403 {
                ErrorCode::AuthScopeViolation
            } else {
                ErrorCode::EnvUnavailable
            };
            return Err(fade_err(code, err_msg, ""));
        }
        let tpl = if val["template"].is_object() {
            val["template"].clone()
        } else {
            val.clone()
        };
        Ok(json!({
            "ok": true,
            "template": tpl,
            "template_id": val["template_id"].as_str().or_else(|| val["template"]["template_id"].as_str()),
            "review_status": val["review_status"].as_str().or_else(|| val["template"]["review_status"].as_str()).unwrap_or("pending_review"),
            "source_scope": FadeTemplateSourceScope::ThisOrg,
            "sha256": expected_sha256,
            "size_bytes": file_len,
        }))
    }

    /// User Decision D3 (`T09`): Org-to-official online public template submission is permanently disabled.
    fn fade_org_template_submit_public() -> Result<Value, CommandError> {
        Err(fade_err(
            ErrorCode::AuthScopeViolation,
            "410 ORG_PUBLIC_SUBMISSION_DISABLED: 组织私有模板已禁用向官网联网公开投稿（D3 边界策略）",
            "组织私有模板仅限本组织内部使用；如需向官方目录贡献，请人工导出脱敏独立副本并在官方审核渠道单独提交。",
        ))
    }

    fn compute_effective_actions(grant: &FadeOrgMemberGrant) -> Vec<FadeAction> {
        const ALL_ACTIONS: &[FadeAction] = &[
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
            FadeAction::TemplateSubmitPublic,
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
        ALL_ACTIONS
            .iter()
            .copied()
            .filter(|a| grant.has_action(*a))
            .collect()
    }

    fn normalize_org_server_url(raw: &str) -> Result<String, CommandError> {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty()
            || (!trimmed.starts_with("http://") && !trimmed.starts_with("https://"))
        {
            return Err(fade_err(
                ErrorCode::InvalidParams,
                "组织后台地址格式无效（须以 http:// 或 https:// 开头）",
                "请输入组织管理员提供的组织后台地址（例如 https://org.example.com）。",
            ));
        }
        Ok(trimmed.to_string())
    }

    fn build_org_http_client(base_url: &str, timeout_secs: u64) -> Result<reqwest::Client, CommandError> {
        let lower = base_url.to_ascii_lowercase();
        let is_loopback = lower.starts_with("http://127.0.0.1")
            || lower.starts_with("https://127.0.0.1")
            || lower.starts_with("http://localhost")
            || lower.starts_with("https://localhost")
            || lower.starts_with("http://[::1]")
            || lower.starts_with("https://[::1]");
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .redirect(reqwest::redirect::Policy::none());
        if is_loopback {
            builder = builder.no_proxy();
        }
        builder
            .build()
            .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))
    }

    async fn probe_org_server_info(&self, org_server_url: &str) -> Result<Value, CommandError> {
        let base = Self::normalize_org_server_url(org_server_url)?;
        let client = Self::build_org_http_client(&base, 6)?;
        let resp = client
            .get(format!("{base}/v1/org/info"))
            .send()
            .await
            .map_err(|e| {
                fade_err(
                    ErrorCode::EnvUnavailable,
                    format!("探测组织后台 `{base}` 身份信息失败: {e}"),
                    "请检查组织后台地址是否可达，或联系组织管理员确认节点状态。",
                )
            })?;
        let st = resp.status();
        let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !st.is_success() {
            return Err(fade_err(
                ErrorCode::EnvUnavailable,
                body.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("无法读取组织节点身份信息")
                    .to_string(),
                "请确认地址指向有效的 wpmmcc 独立组织后台。",
            ));
        }
        let org_instance_id = body
            .get("org_instance_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let public_key_b64 = body
            .get("org_public_key_b64")
            .or_else(|| body.get("public_key_b64"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if org_instance_id.is_empty() || public_key_b64.is_empty() {
            return Err(fade_err(
                ErrorCode::ValidationFailed,
                "目标节点未返回有效的组织实例标识或公钥，已拒绝信任",
                "请核对地址是否为独立组织后台（org-server）。",
            ));
        }
        let organization_id = body
            .get("organization_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let organization_name = body
            .get("organization_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let initialized = body
            .get("initialized")
            .and_then(Value::as_bool)
            .unwrap_or(organization_id.is_some());
        let license_state = body
            .get("license_state")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let license_active = body
            .get("license_active")
            .and_then(Value::as_bool)
            .unwrap_or(matches!(license_state.as_str(), "active" | "cloud_unreachable_grace"));
        let member_backup_enabled = body
            .get("member_backup_enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let fp_hex = sha256_bytes(public_key_b64.as_bytes());
        let public_key_fingerprint = format!("sha256:{}", &fp_hex[..16]);

        Ok(json!({
            "ok": true,
            "org_server_url": base,
            "organization_id": organization_id,
            "organization_name": organization_name,
            "org_instance_id": org_instance_id,
            "public_key_b64": public_key_b64,
            "public_key_fingerprint": public_key_fingerprint,
            "initialized": initialized,
            "license_state": license_state,
            "license_active": license_active,
            "member_backup_enabled": member_backup_enabled,
        }))
    }

    async fn connect_org_workspace_inner(
        &self,
        reg: &mut PersistedFadeRegistry,
        org_server_url: &str,
        login_handle: &str,
        password: &str,
        device_label: Option<String>,
        request_offline_lease: Option<bool>,
    ) -> Result<Value, CommandError> {
        let base = Self::normalize_org_server_url(org_server_url)?;
        let client = Self::build_org_http_client(&base, 6)?;

        let login_resp = client
            .post(format!("{base}/v1/org/auth/login"))
            .json(&json!({
                "login_handle": login_handle.trim(),
                "password": password,
                "device_id": reg.device_id,
            }))
            .send()
            .await
            .map_err(|e| {
                fade_err(
                    ErrorCode::EnvUnavailable,
                    format!("连接组织后台 `{base}` 失败: {e}"),
                    "请确认组织后台地址可达。",
                )
            })?;

        let status = login_resp.status();
        let body: Value = login_resp.json().await.unwrap_or_else(|_| json!({}));
        if !status.is_success() {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                body.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("组织独立成员登录失败")
                    .to_string(),
                "官网购买者账号不可直接登录组织后台，请使用组织管理员创建的独立成员账号。",
            ));
        }

        let tok = body["access_token"].as_str().unwrap_or("").to_string();
        let org_id = body["organization_id"].as_str().unwrap_or("").to_string();
        let inst_id = body["org_instance_id"].as_str().unwrap_or("").to_string();
        let org_name = body["organization_name"]
            .as_str()
            .unwrap_or("Organization")
            .to_string();
        let org_pubkey = body["org_public_key_b64"].as_str().unwrap_or("").to_string();
        let lic_state: FadeLicenseState =
            serde_json::from_value(body["license_state"].clone())
                .map_err(|_| fade_err(ErrorCode::AuthScopeViolation, "缺少有效的实例授权状态", ""))?;
        let member: FadeOrgMemberGrant = serde_json::from_value(body["member"].clone())
            .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
        let ws_id = FadeWorkspace::canonical_org_workspace_id(&inst_id, &org_id);
        if body["ok"] != true
            || tok.trim().is_empty()
            || inst_id.trim().is_empty()
            || org_id.trim().is_empty()
            || member.member_id.trim().is_empty()
            || member.organization_id != org_id
            || member.org_instance_id != inst_id
            || member.status != "active"
            || org_pubkey.trim().is_empty()
            || reg.org_pubkeys.get(&ws_id).is_some_and(|key| key != &org_pubkey)
            || reg
                .member_grants
                .get(&ws_id)
                .is_some_and(|old| old.member_id != member.member_id)
        {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "组织登录身份或已绑定的公钥不匹配",
                "",
            ));
        }
        if reg.pending_revocations.contains_key(&ws_id) {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "工作空间撤权未完成，禁止重新绑定",
                "",
            ));
        }

        // Register device on org-server (`F02-05`)
        let dev_resp = client
            .post(format!("{base}/v1/org/devices/register"))
            .bearer_auth(&tok)
            .json(&json!({
                "device_id": reg.device_id,
                "device_label": device_label.unwrap_or_else(|| "FADE Desktop Client".into()),
                "platform_os": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            }))
            .send()
            .await
            .map_err(|e| fade_err(ErrorCode::EnvUnavailable, e.to_string(), ""))?;
        if !dev_resp.status().is_success() {
            let err_b: Value = dev_resp.json().await.unwrap_or_else(|_| json!({}));
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                err_b["error"]
                    .as_str()
                    .unwrap_or("设备注册被组织后台拒绝")
                    .to_string(),
                "请联系组织管理员检查设备授权或实例许可证状态。",
            ));
        }
        let invalid_device =
            || fade_err(ErrorCode::AuthScopeViolation, "组织设备信息不完整", "");
        let dev_json: Value = dev_resp.json().await.map_err(|_| invalid_device())?;
        let dev_rec: FadeDeviceRecord =
            serde_json::from_value(dev_json["device"].clone()).map_err(|_| invalid_device())?;
        if dev_rec.device_id != reg.device_id
            || dev_rec.member_id != member.member_id
            || dev_rec.organization_id != org_id
            || dev_rec.status != "active"
            || dev_json["ok"] != true
        {
            return Err(invalid_device());
        }

        reg.offline_leases.remove(&ws_id);
        let mut lease_exp: Option<String> = None;
        let mut offline_ok = false;
        if request_offline_lease.unwrap_or(true)
            && let Ok(l_resp) = client
                .post(format!("{base}/v1/org/offline-leases/issue"))
                .bearer_auth(&tok)
                .json(&json!({ "device_id": reg.device_id }))
                .send()
                .await
            && l_resp.status().is_success()
            && let Ok(l_val) = l_resp.json::<Value>().await
            && let Ok(lease) =
                serde_json::from_value::<SignedOrgOfflineLease>(l_val["offline_lease"].clone())
            && dev_rec.offline_lease_allowed
            && lease
                .verify_active_at(
                    &org_pubkey,
                    &ws_id,
                    &member.member_id,
                    &reg.device_id,
                    &Utc::now().to_rfc3339(),
                )
                .is_ok()
        {
            lease_exp = Some(lease.payload.expires_at.clone());
            offline_ok = true;
            reg.offline_leases.insert(ws_id.clone(), lease);
        }

        let ws = FadeWorkspace {
            workspace_id: ws_id.clone(),
            workspace_type: FadeWorkspaceType::Organization,
            display_name: org_name,
            organization_id: Some(org_id),
            org_instance_id: Some(inst_id),
            org_server_url: Some(base),
            department_id: member.department_id.clone(),
            active_member_id: Some(member.member_id.clone()),
            active_member_login: Some(member.login_handle.clone()),
            active_role: Some(member.role),
            device_id: reg.device_id.clone(),
            connection_state: FadeConnectionState::ActiveOnline,
            license_state: lic_state,
            offline_allowed: offline_ok,
            offline_lease_expires_at: lease_exp,
            policy_version: reg
                .workspaces
                .iter()
                .find(|w| w.workspace_id == ws_id)
                .map_or(0, |w| w.policy_version),
            updated_at: Utc::now().to_rfc3339(),
        };

        reg.workspaces.retain(|w| w.workspace_id != ws_id);
        reg.workspaces.push(ws.clone());
        reg.org_tokens.insert(ws_id.clone(), tok);
        reg.org_pubkeys.insert(ws_id.clone(), org_pubkey);
        reg.member_grants.insert(ws_id.clone(), member);
        reg.device_records.insert(ws_id.clone(), dev_rec);
        reg.active_workspace_id = ws_id.clone();
        let status = self.sync_org_workspace(reg, &ws_id, None).await?;
        if status["revoked"] == true
            || !matches!(
                reg.workspaces.last().map(|w| w.connection_state),
                Some(FadeConnectionState::ActiveOnline | FadeConnectionState::OfflineLeaseValid)
            )
        {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "组织登录后未通过权限复核",
                "",
            ));
        }

        // Sync authorized org projects metadata into this workspace partition
        let mut part = self.load_workspace_partition(&ws_id)?;
        if let Some(org_url) = ws.org_server_url.as_ref()
            && let Some(t) = reg.org_tokens.get(&ws_id)
            && let Ok(p_resp) = client
                .get(format!("{}/v1/org/projects", org_url))
                .bearer_auth(t)
                .send()
                .await
            && p_resp.status().is_success()
            && let Ok(p_val) = p_resp.json::<Value>().await
            && let Some(arr) = p_val["projects"].as_array()
        {
            for item in arr {
                if let Ok(env) = serde_json::from_value::<FadeAssetEnvelope>(item.clone())
                    && env.workspace_id == ws_id
                    && env.organization_id == ws.organization_id
                    && env.workspace_type == FadeWorkspaceType::Organization
                    && env.asset_type == FadeAssetType::Project
                    && Path::new(&env.asset_id).file_name()
                        == Some(std::ffi::OsStr::new(&env.asset_id))
                    && !part
                        .projects
                        .iter()
                        .any(|p| p.envelope.asset_id == env.asset_id)
                {
                    let pdir = self
                        .fade_workspace_dir(&ws_id)
                        .join("projects")
                        .join(&env.asset_id);
                    if !env.remote_only {
                        fs::create_dir_all(&pdir).map_err(|_| {
                            fade_err(ErrorCode::InternalError, "无法建立组织项目目录", "")
                        })?;
                    }
                    part.projects.push(FadeProjectRecord {
                        envelope: env,
                        project_dir: pdir.to_string_lossy().to_string(),
                        source_app_id: None,
                        source_version: None,
                    });
                }
            }
            self.save_workspace_partition(&ws_id, &part)?;
        }

        Ok(json!({ "workspace": status["workspace"] }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_org_template_review(
        &self,
        reg: &PersistedFadeRegistry,
        caller: &CallerContext,
        req: &OrgTemplateReviewReq,
        decision: Option<&str>,
        expected_version: Option<&str>,
        expected_sha256: Option<&str>,
        allow_scope_escalation: bool,
    ) -> Result<Value, CommandError> {
        if req.workspace_id.trim() == PERSONAL_WORKSPACE_ID {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "个人免费空间不支持组织模板审核",
                "",
            ));
        }
        let ws = self.check_workspace_auth(
            reg,
            &req.workspace_id,
            None,
            FadeAction::TemplateApproveInternal,
            caller,
            false,
        )?;
        let org_url = ws
            .org_server_url
            .ok_or_else(|| fade_err(ErrorCode::EnvUnavailable, "缺少组织服务地址", ""))?;
        let tok = reg
            .org_tokens
            .get(&ws.workspace_id)
            .cloned()
            .ok_or_else(|| fade_err(ErrorCode::AuthScopeViolation, "未登录组织会话", ""))?;
        let tid = req.template_id.trim();
        if tid.is_empty() {
            return Err(fade_err(ErrorCode::InvalidParams, "缺少 template_id", ""));
        }

        let effective_decision = match decision.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "approve" | "approved" => {
                    if !req.approved {
                        return Err(fade_err(
                            ErrorCode::InvalidParams,
                            "decision 与 approved 参数冲突",
                            "",
                        ));
                    }
                    "approve"
                }
                "reject" | "rejected" => {
                    if req.approved {
                        return Err(fade_err(
                            ErrorCode::InvalidParams,
                            "decision 与 approved 参数冲突",
                            "",
                        ));
                    }
                    "reject"
                }
                other => {
                    return Err(fade_err(
                        ErrorCode::InvalidParams,
                        format!("不支持的审核决策 `{other}`（仅支持 approve / reject）"),
                        "",
                    ));
                }
            },
            None => {
                if req.approved {
                    "approve"
                } else {
                    "reject"
                }
            }
        };

        let client = Self::build_org_http_client(&org_url, 20)?;

        let review_url = format!(
            "{}/v1/org/templates/{tid}/review",
            org_url.trim_end_matches('/')
        );
        let mut payload = serde_json::Map::new();
        payload.insert("approved".to_string(), json!(req.approved));
        payload.insert("decision".to_string(), json!(effective_decision));
        payload.insert("review_note".to_string(), json!(req.review_note));
        payload.insert(
            "allow_scope_escalation".to_string(),
            json!(allow_scope_escalation),
        );
        if let Some(ev) = expected_version.map(str::trim).filter(|s| !s.is_empty()) {
            payload.insert("expected_version".to_string(), json!(ev));
        }
        if let Some(es) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
            payload.insert("expected_sha256".to_string(), json!(es));
        }
        // T03 audience preservation: ONLY send visibility_mode / audience IDs when explicitly overriding;
        // when `visibility_mode` is None, omit empty arrays so org-server preserves the original row's audience!
        if let Some(vm) = req
            .visibility_mode
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            payload.insert("visibility_mode".to_string(), json!(vm));
            if vm == "departments" || !req.visible_department_ids.is_empty() {
                payload.insert(
                    "visible_department_ids".to_string(),
                    json!(req.visible_department_ids),
                );
            }
            if vm == "members" || !req.visible_member_ids.is_empty() {
                payload.insert(
                    "visible_member_ids".to_string(),
                    json!(req.visible_member_ids),
                );
            }
        } else {
            if !req.visible_department_ids.is_empty() {
                payload.insert(
                    "visible_department_ids".to_string(),
                    json!(req.visible_department_ids),
                );
            }
            if !req.visible_member_ids.is_empty() {
                payload.insert(
                    "visible_member_ids".to_string(),
                    json!(req.visible_member_ids),
                );
            }
        }

        let resp = client
            .post(&review_url)
            .bearer_auth(&tok)
            .json(&Value::Object(payload))
            .send()
            .await
            .map_err(|e| fade_err(ErrorCode::EnvUnavailable, format!("组织模板审核请求失败: {e}"), ""))?;
        let st = resp.status();
        let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !st.is_success() {
            let code = match st.as_u16() {
                400 => ErrorCode::ValidationFailed,
                401 | 403 => ErrorCode::AuthScopeViolation,
                409 => ErrorCode::VersionConflict,
                _ => ErrorCode::EnvUnavailable,
            };
            let srv_code = val.get("code").and_then(Value::as_str).unwrap_or("");
            let srv_err = val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("组织模板审核失败");
            let msg = if srv_code.is_empty() {
                srv_err.to_string()
            } else {
                format!("{srv_code}: {srv_err}")
            };
            return Err(fade_err(code, msg, ""));
        }
        let tpl = if val["template"].is_object() {
            val["template"].clone()
        } else {
            val.clone()
        };
        Ok(json!({
            "ok": true,
            "template": tpl,
            "template_id": val["template_id"].as_str().unwrap_or(tid),
            "approved_internal": val["approved_internal"],
            "review_status": val["review_status"],
            "source_scope": FadeTemplateSourceScope::ThisOrg,
        }))
    }

    async fn handle_org_template_policy_update(
        &self,
        reg: &PersistedFadeRegistry,
        caller: &CallerContext,
        workspace_id: &str,
        policy: &OrgTemplatePolicyDto,
    ) -> Result<Value, CommandError> {
        if workspace_id.trim() == PERSONAL_WORKSPACE_ID {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "个人免费空间不支持组织模板策略配置",
                "",
            ));
        }
        let ws = match self.check_workspace_auth(
            reg,
            workspace_id,
            None,
            FadeAction::PolicyConfigure,
            caller,
            false,
        ) {
            Ok(w) => w,
            Err(_) => self.check_workspace_auth(
                reg,
                workspace_id,
                None,
                FadeAction::TemplateApproveInternal,
                caller,
                false,
            )?,
        };
        if let Some(mg) = reg.member_grants.get(&ws.workspace_id)
            && !matches!(mg.role, FadeOrgRole::Owner | FadeOrgRole::Admin)
        {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "更新组织模板存储与体积策略需要 Owner 或 Admin 权限",
                "",
            ));
        }
        let org_url = ws
            .org_server_url
            .ok_or_else(|| fade_err(ErrorCode::EnvUnavailable, "缺少组织服务地址", ""))?;
        let tok = reg
            .org_tokens
            .get(&ws.workspace_id)
            .cloned()
            .ok_or_else(|| fade_err(ErrorCode::AuthScopeViolation, "未登录组织会话", ""))?;

        let mut normalized_policy = policy.clone();
        normalized_policy.storage_backend = match policy.storage_backend.trim().to_ascii_lowercase().as_str() {
            "org_server" | "org_server_disk" => "org_server_disk".to_string(),
            "org_s3_oss" => "org_s3_oss".to_string(),
            other => other.to_string(),
        };

        let client = Self::build_org_http_client(&org_url, 20)?;
        let policy_url = format!("{}/v1/org/templates/policy", org_url.trim_end_matches('/'));
        let resp = client
            .put(&policy_url)
            .bearer_auth(&tok)
            .json(&normalized_policy)
            .send()
            .await
            .map_err(|e| fade_err(ErrorCode::EnvUnavailable, format!("更新组织模板策略失败: {e}"), ""))?;
        let st = resp.status();
        let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !st.is_success() {
            let code = if st.as_u16() == 400 {
                ErrorCode::ValidationFailed
            } else if st.as_u16() == 401 || st.as_u16() == 403 {
                ErrorCode::AuthScopeViolation
            } else {
                ErrorCode::EnvUnavailable
            };
            return Err(fade_err(
                code,
                val["error"].as_str().unwrap_or("更新组织模板策略失败").to_string(),
                "",
            ));
        }
        let mut pol = if val["policy"].is_object() {
            val["policy"].clone()
        } else {
            val
        };
        if let Some(obj) = pol.as_object_mut()
            && obj.get("storage_backend").and_then(Value::as_str) == Some("org_server")
        {
            obj.insert("storage_backend".into(), json!("org_server_disk"));
        }
        Ok(json!({
            "ok": true,
            "policy": pol,
        }))
    }

    pub(crate) fn launch_shortcut_application(
        &self,
        reg: &PersistedFadeRegistry,
        caller: &CallerContext,
        workspace_id: &str,
        app_id: &str,
    ) -> Result<Value, CommandError> {
        let ws_id = if workspace_id.trim().is_empty() {
            reg.active_workspace_id.clone()
        } else {
            workspace_id.trim().to_string()
        };
        let part = self.load_workspace_partition(&ws_id)?;
        let app = part
            .applications
            .iter()
            .find(|a| a.app_id == app_id.trim())
            .cloned()
            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, format!("快捷方式应用 `{app_id}` 不存在"), ""))?;
        self.check_workspace_auth(
            reg,
            &ws_id,
            Some(app.envelope.clone()),
            FadeAction::AppOperate,
            caller,
            false,
        )?;
        if app.app_type != wpmmcc_protocol::FadeAppType::Shortcut {
            return Err(fade_err(
                ErrorCode::InvalidParams,
                format!("应用 `{}` 不是 Type-2 快捷方式应用", app.name),
                "",
            ));
        }
        let spec = app
            .shortcut_spec
            .as_ref()
            .ok_or_else(|| fade_err(ErrorCode::ValidationFailed, "快捷方式应用缺少 shortcut_spec", ""))?;
        let target = spec.target.trim();
        if target.is_empty() {
            return Err(fade_err(ErrorCode::ValidationFailed, "快捷方式 target 为空", ""));
        }

        let is_rfc2606_example_url = (target.starts_with("http://") || target.starts_with("https://"))
            && reqwest::Url::parse(target)
                .ok()
                .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
                .is_some_and(|h| {
                    h == "example.com"
                        || h.ends_with(".example.com")
                        || h == "example.org"
                        || h.ends_with(".example.org")
                        || h == "example.net"
                        || h.ends_with(".example.net")
                        || h.ends_with(".invalid")
                        || h.ends_with(".test")
                });
        let headless_no_spawn = cfg!(test)
            || is_rfc2606_example_url
            || std::env::var_os("WPMMCC_SHORTCUT_DRY_RUN").is_some()
            || std::env::var_os("WPMMCC_UI_BRIDGE_SECRET").is_some();

        match spec.target_kind.trim() {
            "http_url" | "external_url" => {
                if !target.starts_with("http://") && !target.starts_with("https://") {
                    return Err(fade_err(
                        ErrorCode::ValidationFailed,
                        "HTTP 快捷方式 URL 必须以 http:// 或 https:// 开头",
                        "",
                    ));
                }
                let mut launched_external = false;
                if spec.open_in_browser && !headless_no_spawn {
                    #[cfg(target_os = "macos")]
                    {
                        launched_external = Command::new("open")
                            .arg(target)
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .spawn()
                            .is_ok();
                    }
                    #[cfg(target_os = "linux")]
                    {
                        launched_external = Command::new("xdg-open")
                            .arg(target)
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .spawn()
                            .is_ok();
                    }
                    #[cfg(target_os = "windows")]
                    {
                        launched_external = Command::new("cmd")
                            .args(["/C", "start", "", target])
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .spawn()
                            .is_ok();
                    }
                }
                Ok(json!({
                    "ok": true,
                    "app_id": app.app_id,
                    "target_kind": spec.target_kind,
                    "target": target,
                    "open_in_browser": spec.open_in_browser,
                    "launched": true,
                    "spawned_external": launched_external,
                }))
            }
            "local_binary" | "system_app" => {
                let mut pid_opt: Option<u32> = None;
                if !headless_no_spawn {
                    if spec.target_kind.trim() == "system_app" && cfg!(target_os = "macos") && !Path::new(target).is_file() {
                        let mut cmd = Command::new("open");
                        cmd.arg("-a").arg(target);
                        if !spec.args.is_empty() {
                            cmd.arg("--args").args(&spec.args);
                        }
                        let child = cmd
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .spawn()
                            .map_err(|e| fade_err(ErrorCode::EnvUnavailable, format!("启动系统应用 `{target}` 失败: {e}"), ""))?;
                        pid_opt = Some(child.id());
                    } else {
                        let mut cmd = Command::new(target);
                        cmd.args(&spec.args);
                        if let Some(ref wd) = spec.working_dir
                            && !wd.trim().is_empty()
                        {
                            cmd.current_dir(wd.trim());
                        }
                        let child = cmd
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .spawn()
                            .map_err(|e| fade_err(ErrorCode::EnvUnavailable, format!("启动本地程序 `{target}` 失败: {e}"), ""))?;
                        pid_opt = Some(child.id());
                    }
                } else if spec.target_kind.trim() == "local_binary"
                    && target.starts_with('/')
                    && !Path::new(target).exists()
                {
                    return Err(fade_err(
                        ErrorCode::ValidationFailed,
                        format!("本地可执行文件 `{target}` 不存在"),
                        "",
                    ));
                }
                Ok(json!({
                    "ok": true,
                    "app_id": app.app_id,
                    "target_kind": spec.target_kind,
                    "target": target,
                    "launched": true,
                    "pid": pid_opt,
                }))
            }
            other => Err(fade_err(
                ErrorCode::ValidationFailed,
                format!("不支持的快捷方式类型 `{other}`"),
                "",
            )),
        }
    }

    pub(crate) async fn start_custom_local_compose_stack(
        &self,
        bin: &str,
        runtime_dir: &Path,
        compose_path: &Path,
        compose_yaml: &str,
        project_slug: &str,
        host_port: u16,
    ) -> Result<String, CommandError> {
        let bin_path = PathBuf::from(bin);
        let mut ctx = self.build_v2_env_context(runtime_dir, project_slug);
        ctx.scoped_env.insert("PORT".into(), host_port.to_string());
        ctx.scoped_env.insert("HOST_PORT".into(), host_port.to_string());
        ctx.scoped_env
            .insert("WPMMCC_PORT_STACK".into(), host_port.to_string());
        for img in wpmmcc_env_providers::extract_compose_images_from_yaml(compose_yaml) {
            wpmmcc_env_providers::ensure_local_docker_image_smart(
                &bin_path,
                &ctx,
                &img,
                None,
                Duration::from_secs(180),
            )
            .await
            .map_err(crate::env_err_to_cmd_err)?;
        }
        let compose_str = compose_path.to_string_lossy().into_owned();
        let empty_env = BTreeMap::new();
        let mut up_cmd = tokio::process::Command::new(bin);
        wpmmcc_env_providers::process_mgr::sanitize_local_docker_child_env(&mut up_cmd, &empty_env);
        up_cmd
            .args(["compose", "-p", project_slug, "-f", &compose_str, "up", "-d"])
            .current_dir(runtime_dir)
            .env("PORT", host_port.to_string())
            .env("HOST_PORT", host_port.to_string())
            .env("WPMMCC_PORT_STACK", host_port.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let up_out = tokio::time::timeout(Duration::from_secs(180), up_cmd.output())
            .await
            .map_err(|_| fade_err(ErrorCode::EnvUnavailable, "Compose 启动超时", ""))?
            .map_err(|e| fade_err(ErrorCode::EnvUnavailable, format!("执行 Compose 启动失败: {e}"), ""))?;
        if !up_out.status.success() {
            return Err(fade_err(
                ErrorCode::EnvUnavailable,
                format!(
                    "Compose 启动失败: {}",
                    String::from_utf8_lossy(&up_out.stderr).trim()
                ),
                "",
            ));
        }
        let mut ps_cmd = tokio::process::Command::new(bin);
        wpmmcc_env_providers::process_mgr::sanitize_local_docker_child_env(&mut ps_cmd, &empty_env);
        ps_cmd
            .args(["compose", "-p", project_slug, "-f", &compose_str, "ps", "-q"])
            .current_dir(runtime_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let ps_out = tokio::time::timeout(Duration::from_secs(15), ps_cmd.output())
            .await
            .map_err(|_| fade_err(ErrorCode::EnvUnavailable, "Compose 状态查询超时", ""))?
            .map_err(|e| fade_err(ErrorCode::EnvUnavailable, format!("Compose 状态查询失败: {e}"), ""))?;
        let cid = String::from_utf8_lossy(&ps_out.stdout)
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("")
            .to_string();
        if cid.is_empty() {
            return Err(fade_err(
                ErrorCode::EnvUnavailable,
                "Compose 启动后未发现运行中的容器 ID",
                "",
            ));
        }
        Ok(cid)
    }

    pub(crate) async fn stop_custom_local_compose_stack(
        &self,
        workspace_id: &str,
        app_id: &str,
        deployment_id: &str,
    ) -> Result<(), CommandError> {
        let Some((bin, _)) = probe_live_container_engine() else {
            return Ok(());
        };
        let empty_env = BTreeMap::new();
        let candidates = [
            self.fade_workspace_dir(workspace_id)
                .join("deployments")
                .join(deployment_id),
            self.fade_workspace_dir(workspace_id)
                .join("apps")
                .join(app_id),
        ];
        for dir in &candidates {
            for rel in ["deploy/docker-compose.yml", "docker-compose.yml", "compose.yml"] {
                let p = dir.join(rel);
                if p.is_file() {
                    let project_slug = format!("wpmmcc-{}", deployment_id.replace('_', "-"));
                    let p_str = p.to_string_lossy().into_owned();
                    let mut cmd = tokio::process::Command::new(&bin);
                    wpmmcc_env_providers::process_mgr::sanitize_local_docker_child_env(&mut cmd, &empty_env);
                    cmd.args(["compose", "-p", &project_slug, "-f", &p_str, "down"])
                        .current_dir(dir)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .kill_on_drop(true);
                    let _ = tokio::time::timeout(Duration::from_secs(30), cmd.output()).await;
                    let alt_slug = format!("wpmmcc-{}", app_id.replace('_', "-"));
                    let mut cmd2 = tokio::process::Command::new(&bin);
                    wpmmcc_env_providers::process_mgr::sanitize_local_docker_child_env(&mut cmd2, &empty_env);
                    cmd2.args(["compose", "-p", &alt_slug, "-f", &p_str, "down"])
                        .current_dir(dir)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .kill_on_drop(true);
                    let _ = tokio::time::timeout(Duration::from_secs(30), cmd2.output()).await;
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn deploy_or_upgrade_production_app(
        &self,
        reg: &PersistedFadeRegistry,
        ws: &FadeWorkspace,
        part: &mut WorkspacePartitionStore,
        app: &FadeApplication,
        deployment_id: Option<&str>,
        release_id: Option<&str>,
        target_host_id: Option<&str>,
        host_port: Option<u16>,
        driver_kind: Option<&str>,
    ) -> Result<Value, CommandError> {
        let rel_id = release_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| app.active_release_id.clone())
            .or_else(|| {
                part.releases
                    .iter()
                    .rev()
                    .find(|r| r.app_id == app.app_id)
                    .map(|r| r.release_id.clone())
            })
            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "缺少可部署的 release_id", ""))?;
        let rel = part
            .releases
            .iter()
            .find(|r| r.release_id == rel_id && r.app_id == app.app_id)
            .cloned()
            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "指定发布版本不存在", ""))?;
        let host = target_host_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("local")
            .to_string();
        if host != "local" {
            return Err(fade_err(
                ErrorCode::EnvUnavailable,
                "Type-4 项目产出物当前仅支持本机解压部署或 Compose 容器部署",
                "",
            ));
        }
        let port = host_port.unwrap_or(rel.default_port);
        if port == 0 {
            return Err(fade_err(ErrorCode::InvalidParams, "必须提供有效的 host_port (1..=65535)", ""));
        }
        if driver_kind == Some("docker_compose") && probe_live_container_engine().is_none()
        {
            return Err(fade_err(
                ErrorCode::EnvUnavailable,
                "本地容器引擎不可达，部署被诚实阻断 (F03-01)",
                "",
            ));
        }

        let dep_idx = deployment_id
            .and_then(|did| part.deployments.iter().position(|d| d.deployment_id == did && d.app_id == app.app_id))
            .or_else(|| {
                part.deployments
                    .iter()
                    .position(|d| d.app_id == app.app_id && d.target_host_id == host)
            });
        let dep_id = dep_idx
            .map(|i| part.deployments[i].deployment_id.clone())
            .unwrap_or_else(|| format!("fdep_{}", &Uuid::new_v4().simple().to_string()[..10]));

        // F03-05 cross-workspace port collision check (excluding this deployment_id on upgrade)
        for other_ws in &reg.workspaces {
            let other_part = if other_ws.workspace_id == ws.workspace_id {
                part.clone()
            } else {
                self.load_workspace_partition(&other_ws.workspace_id)?
            };
            if let Some(conf) = other_part.deployments.iter().find(|d| {
                d.deployment_id != dep_id
                    && d.target_host_id == host
                    && d.host_port == port
                    && d.runtime_state == "runtime_running"
            }) {
                return Err(fade_err(
                    ErrorCode::ResourceBusy,
                    format!(
                        "同机端口冲突 (F03-05): 主机 `{host}` 端口 `{port}` 已被空间 `{}` 部署实例 `{}` 占用",
                        other_ws.workspace_id, conf.deployment_id
                    ),
                    "请更换空闲端口。",
                ));
            }
        }

        // Locate immutable `.tar.gz` release archive
        let canonical_artifact = self
            .fade_workspace_dir(&ws.workspace_id)
            .join("release-artifacts")
            .join(&app.app_id)
            .join(&rel.version)
            .join(format!("{}.tar.gz", rel.artifact_sha256));
        let archive_path = if canonical_artifact.is_file() {
            canonical_artifact
        } else if let Some(ref p) = app.source_archive_path
            && Path::new(p).is_file()
        {
            PathBuf::from(p)
        } else {
            return Err(fade_err(
                ErrorCode::ValidationFailed,
                format!("未找到发布制品归档文件 ({})", canonical_artifact.display()),
                "请先执行项目发布构建不可变 .tar.gz 制品。",
            ));
        };
        let archive_bytes = fs::read(&archive_path)
            .map_err(|e| fade_err(ErrorCode::InternalError, format!("读取发布制品失败: {e}"), ""))?;
        if rel.artifact_sha256.len() == 64 && sha256_bytes(&archive_bytes) != rel.artifact_sha256 {
            return Err(fade_err(
                ErrorCode::CorruptTrustStore,
                "发布制品 SHA-256 校验失败，拒绝部署被篡改的归档包",
                "",
            ));
        }

        let prev_rel = dep_idx.map(|i| part.deployments[i].release_id.clone());
        stop_live_deployment_process(&dep_id)?;
        let _ = self
            .stop_custom_local_compose_stack(&ws.workspace_id, &app.app_id, &dep_id)
            .await;

        let deploy_dir = self
            .fade_workspace_dir(&ws.workspace_id)
            .join("deployments")
            .join(&dep_id);
        if deploy_dir.exists() {
            let _ = fs::remove_dir_all(&deploy_dir);
        }
        extract_archive_bytes_into_dir(&archive_bytes, &deploy_dir)?;

        let compose_candidate = ["deploy/docker-compose.yml", "docker-compose.yml", "compose.yml"]
            .into_iter()
            .map(|rel_p| deploy_dir.join(rel_p))
            .find(|p| p.is_file());

        let (effective_driver, pid_opt, engine_cid_opt) = if let Some(ref cpath) = compose_candidate
            && driver_kind != Some("project_output")
            && driver_kind != Some("local_http_process")
        {
            let yaml = fs::read_to_string(cpath)
                .map_err(|e| fade_err(ErrorCode::InternalError, format!("读取 Compose 文件失败: {e}"), ""))?;
            compose_app::validate_compose_recipe_security(&yaml)?;
            if let Some((bin, _)) = probe_live_container_engine() {
                let slug = format!("wpmmcc-{}", dep_id.replace('_', "-"));
                let cid = self
                    .start_custom_local_compose_stack(&bin, &deploy_dir, cpath, &yaml, &slug, port)
                    .await?;
                ("docker_compose".to_string(), None, Some(cid))
            } else if driver_kind == Some("docker_compose") {
                return Err(fade_err(
                    ErrorCode::EnvUnavailable,
                    "归档包含 Compose 配方但本地容器引擎不可达 (F03-01)",
                    "",
                ));
            } else {
                let pid = spawn_project_output_local_server(&dep_id, &deploy_dir, port, &rel.version)?;
                ("project_output".to_string(), Some(pid), None)
            }
        } else {
            if driver_kind == Some("docker_compose") {
                return Err(fade_err(
                    ErrorCode::ValidationFailed,
                    "发布归档中不包含 docker-compose.yml / compose.yml，无法使用 docker_compose 驱动",
                    "",
                ));
            }
            let pid = spawn_project_output_local_server(&dep_id, &deploy_dir, port, &rel.version)?;
            ("project_output".to_string(), Some(pid), None)
        };

        let (healthy, _) = probe_local_http_health(port);
        let health_state = if healthy || effective_driver == "docker_compose" {
            "business_healthy"
        } else {
            "business_unhealthy"
        };
        let now = Utc::now().to_rfc3339();
        let access_url = format!("http://127.0.0.1:{port}");

        if let Some(i) = dep_idx {
            part.deployments[i].previous_release_id = prev_rel;
            part.deployments[i].release_id = rel.release_id.clone();
            part.deployments[i].host_port = port;
            part.deployments[i].driver_kind = effective_driver.clone();
            part.deployments[i].runtime_pid = pid_opt;
            if let Some(ref ecid) = engine_cid_opt {
                part.deployments[i].container_id = Some(ecid.clone());
            }
            part.deployments[i].access_url = Some(access_url);
            part.deployments[i].runtime_state = "runtime_running".into();
            part.deployments[i].business_health_state = health_state.into();
            part.deployments[i].last_health_checked_at = Some(now.clone());
            part.deployments[i].last_error = None;
            part.deployments[i].envelope.updated_at = now.clone();
        } else {
            part.deployments.push(FadeDeployment {
                envelope: FadeAssetEnvelope {
                    workspace_id: ws.workspace_id.clone(),
                    workspace_type: ws.workspace_type,
                    organization_id: ws.organization_id.clone(),
                    asset_type: FadeAssetType::Deployment,
                    asset_id: dep_id.clone(),
                    display_name: format!("{}@{host}", app.name),
                    owner_id: app.envelope.owner_id.clone(),
                    created_by: app.envelope.created_by.clone(),
                    policy_version: ws.policy_version,
                    host_id: Some(host.clone()),
                    remote_only: app.envelope.remote_only,
                    export_allowed: app.envelope.export_allowed,
                    created_at: now.clone(),
                    updated_at: now.clone(),
                },
                deployment_id: dep_id.clone(),
                app_id: app.app_id.clone(),
                release_id: rel.release_id.clone(),
                previous_release_id: None,
                target_host_id: host,
                host_port: port,
                driver_kind: effective_driver,
                runtime_state: "runtime_running".into(),
                business_health_state: health_state.into(),
                runtime_pid: pid_opt,
                access_url: Some(access_url),
                container_id: engine_cid_opt,
                attached_volume_ids: vec![format!("fvol_{}_data", app.app_id)],
                last_health_checked_at: Some(now.clone()),
                last_error: None,
            });
        }

        let deployments_snapshot = part.deployments.clone();
        if let Some(a_mut) = part.applications.iter_mut().find(|a| a.app_id == app.app_id) {
            a_mut.active_release_id = Some(rel.release_id.clone());
            a_mut.envelope.updated_at = now;
            a_mut.workflow_node_descriptor =
                Some(synthesize_workflow_node_descriptor(a_mut, &deployments_snapshot));
        }
        let app_ref = part
            .applications
            .iter()
            .find(|a| a.app_id == app.app_id)
            .cloned()
            .unwrap_or_else(|| app.clone());
        if let Some(d_mut) = part.deployments.iter_mut().find(|d| d.deployment_id == dep_id) {
            let cid = self.sync_app_deployment_container(
                &ws.workspace_id,
                &app_ref,
                d_mut,
                &rel.version,
            )?;
            d_mut.container_id = Some(cid);
        }
        let dep_out = part
            .deployments
            .iter()
            .find(|d| d.deployment_id == dep_id)
            .cloned()
            .ok_or_else(|| fade_err(ErrorCode::InternalError, "部署记录持久化失败", ""))?;
        self.save_workspace_partition(&ws.workspace_id, part)?;
        Ok(json!({
            "deployment": dep_out,
            "container_id": dep_out.container_id,
            "deployment_dir": deploy_dir,
        }))
    }

    async fn manage_non_template_production_deployment(
        &self,
        reg: &PersistedFadeRegistry,
        ws: &FadeWorkspace,
        part: &mut WorkspacePartitionStore,
        app: &FadeApplication,
        action: &str,
        deployment_id: Option<&str>,
    ) -> Result<Value, CommandError> {
        let did = deployment_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                part.deployments
                    .iter()
                    .find(|d| d.app_id == app.app_id)
                    .map(|d| d.deployment_id.clone())
            })
            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "缺少 deployment_id", ""))?;
        let idx = part
            .deployments
            .iter()
            .position(|d| d.deployment_id == did && d.app_id == app.app_id)
            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "部署实例不存在", ""))?;
        let port = part.deployments[idx].host_port;
        let now = Utc::now().to_rfc3339();
        let rel_ver = part
            .releases
            .iter()
            .find(|r| r.release_id == part.deployments[idx].release_id)
            .map(|r| r.version.clone())
            .unwrap_or_else(|| "1.0.0".into());

        match action {
            "probe_health" => {
                let embedded_alive = embedded_http_map()
                    .lock()
                    .ok()
                    .is_some_and(|g| g.contains_key(&did));
                let (http_ok, http_line) = probe_local_http_health(port);
                let running = embedded_alive || http_ok;
                part.deployments[idx].runtime_state = if running {
                    "runtime_running".into()
                } else {
                    "stopped".into()
                };
                part.deployments[idx].business_health_state = if http_ok {
                    "business_healthy".into()
                } else if running {
                    "business_unhealthy".into()
                } else {
                    "unknown".into()
                };
                part.deployments[idx].last_health_checked_at = Some(now);
                let cid = self.sync_app_deployment_container(
                    &ws.workspace_id,
                    app,
                    &part.deployments[idx],
                    &rel_ver,
                )?;
                part.deployments[idx].container_id = Some(cid);
                let dep_out = part.deployments[idx].clone();
                self.save_workspace_partition(&ws.workspace_id, part)?;
                Ok(json!({
                    "deployment": dep_out,
                    "http_status_line": http_line,
                }))
            }
            "stop" => {
                stop_live_deployment_process(&did)?;
                if part.deployments[idx].driver_kind == "docker_compose" {
                    let _ = self
                        .stop_custom_local_compose_stack(&ws.workspace_id, &app.app_id, &did)
                        .await;
                }
                part.deployments[idx].runtime_state = "stopped".into();
                part.deployments[idx].business_health_state = "unknown".into();
                part.deployments[idx].runtime_pid = None;
                part.deployments[idx].envelope.updated_at = now;
                let cid = self.sync_app_deployment_container(
                    &ws.workspace_id,
                    app,
                    &part.deployments[idx],
                    &rel_ver,
                )?;
                part.deployments[idx].container_id = Some(cid);
                let dep_out = part.deployments[idx].clone();
                self.save_workspace_partition(&ws.workspace_id, part)?;
                Ok(json!({ "deployment": dep_out }))
            }
            "start" => {
                if part.deployments[idx].target_host_id == "local"
                    && part.deployments[idx].runtime_state != "runtime_running"
                {
                    self.local_start_port_conflict(reg, &part.deployments[idx])?;
                }
                let deploy_dir = {
                    let d1 = self
                        .fade_workspace_dir(&ws.workspace_id)
                        .join("deployments")
                        .join(&did);
                    if d1.is_dir() {
                        d1
                    } else {
                        self.fade_workspace_dir(&ws.workspace_id)
                            .join("apps")
                            .join(&app.app_id)
                    }
                };
                if part.deployments[idx].driver_kind == "docker_compose" {
                    let cpath = ["deploy/docker-compose.yml", "docker-compose.yml", "compose.yml"]
                        .into_iter()
                        .map(|r| deploy_dir.join(r))
                        .find(|p| p.is_file())
                        .ok_or_else(|| fade_err(ErrorCode::ValidationFailed, "未找到部署 Compose 文件", ""))?;
                    let yaml = fs::read_to_string(&cpath)
                        .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                    let (bin, _) = probe_live_container_engine()
                        .ok_or_else(|| fade_err(ErrorCode::EnvUnavailable, "本机容器引擎不可达 (F03-01)", ""))?;
                    let slug = format!("wpmmcc-{}", did.replace('_', "-"));
                    let ecid = self
                        .start_custom_local_compose_stack(&bin, &deploy_dir, &cpath, &yaml, &slug, port)
                        .await?;
                    part.deployments[idx].container_id = Some(ecid);
                } else {
                    let pid = spawn_project_output_local_server(&did, &deploy_dir, port, &rel_ver)?;
                    part.deployments[idx].runtime_pid = Some(pid);
                }
                let (healthy, _) = probe_local_http_health(port);
                part.deployments[idx].runtime_state = "runtime_running".into();
                part.deployments[idx].business_health_state =
                    if healthy || part.deployments[idx].driver_kind == "docker_compose" {
                        "business_healthy".into()
                    } else {
                        "business_unhealthy".into()
                    };
                part.deployments[idx].last_health_checked_at = Some(now.clone());
                part.deployments[idx].envelope.updated_at = now;
                let cid = self.sync_app_deployment_container(
                    &ws.workspace_id,
                    app,
                    &part.deployments[idx],
                    &rel_ver,
                )?;
                part.deployments[idx].container_id = Some(cid);
                let dep_out = part.deployments[idx].clone();
                self.save_workspace_partition(&ws.workspace_id, part)?;
                Ok(json!({ "deployment": dep_out }))
            }
            other => Err(fade_err(
                ErrorCode::InvalidParams,
                format!("不支持的部署操作: {other}"),
                "",
            )),
        }
    }

    pub(crate) async fn download_and_verify_org_template_package(
        &self,
        org_url: &str,
        bearer_tok: &str,
        template_id: &str,
    ) -> Result<(Vec<u8>, String, Option<String>), CommandError> {
        let tid = template_id.trim();
        if tid.is_empty() || tid.contains('/') || tid.contains("..") {
            return Err(fade_err(ErrorCode::InvalidParams, "非法的组织模板 template_id", ""));
        }
        let client = Self::build_org_http_client(org_url, 300)?;
        let dl_url = format!("{}/v1/org/templates/{tid}/download", org_url.trim_end_matches('/'));
        let resp = client
            .get(&dl_url)
            .bearer_auth(bearer_tok)
            .send()
            .await
            .map_err(|e| fade_err(ErrorCode::EnvUnavailable, format!("下载组织私有模板 `{tid}` 失败: {e}"), ""))?;
        let st = resp.status();
        if !st.is_success() {
            let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            let msg = body["error"]
                .as_str()
                .unwrap_or("下载组织私有模板被拒绝或模板未审批")
                .to_string();
            let code = if st.as_u16() == 401 || st.as_u16() == 403 {
                ErrorCode::AuthScopeViolation
            } else if st.as_u16() == 404 {
                ErrorCode::InvalidParams
            } else {
                ErrorCode::EnvUnavailable
            };
            return Err(fade_err(code, msg, ""));
        }
        let expected_sha = resp
            .headers()
            .get("x-wpmmcc-artifact-sha256")
            .or_else(|| resp.headers().get("x-artifact-sha256"))
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let filename = resp
            .headers()
            .get("x-wpmmcc-artifact-filename")
            .or_else(|| resp.headers().get("x-template-filename"))
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string());
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| fade_err(ErrorCode::EnvUnavailable, format!("读取组织模板包字节流失败: {e}"), ""))?
            .to_vec();
        if bytes.is_empty() {
            return Err(fade_err(ErrorCode::ValidationFailed, "下载的组织模板归档为空", ""));
        }
        let actual_sha = sha256_bytes(&bytes);
        if let Some(ref exp) = expected_sha
            && exp != &actual_sha
        {
            return Err(fade_err(
                ErrorCode::CorruptTrustStore,
                format!("ARTIFACT_SHA256_MISMATCH: 组织模板 `{tid}` 传输校验失败 (expected={exp}, actual={actual_sha})"),
                "已拒绝落盘并丢弃损坏归档。",
            ));
        }
        Ok((bytes, actual_sha, filename))
    }

    async fn handle_org_template_materialize(
        &self,
        reg: &PersistedFadeRegistry,
        caller: &CallerContext,
        req: &wpmmcc_protocol::OrgTemplateMaterializeReq,
        driver_kind_override: Option<&str>,
    ) -> Result<Value, CommandError> {
        let ws_id = if req.workspace_id.trim().is_empty() {
            reg.active_workspace_id.clone()
        } else {
            req.workspace_id.trim().to_string()
        };
        if ws_id == PERSONAL_WORKSPACE_ID {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "个人空间不支持安装或挂载组织私有模板",
                "请切换至对应的组织工作空间。",
            ));
        }
        let ws = self.check_workspace_auth(
            reg,
            &ws_id,
            None,
            FadeAction::TemplateUseOrgPrivate,
            caller,
            false,
        )?;
        let org_url = ws
            .org_server_url
            .clone()
            .ok_or_else(|| fade_err(ErrorCode::EnvUnavailable, "缺少组织服务地址", ""))?;
        let tok = reg
            .org_tokens
            .get(&ws.workspace_id)
            .cloned()
            .ok_or_else(|| fade_err(ErrorCode::AuthScopeViolation, "未登录组织会话", ""))?;

        // Fetch template metadata to check approval & defaults
        let client = Self::build_org_http_client(&org_url, 15)?;
        let mut tpl_name = req.template_id.trim().to_string();
        let mut tpl_ver = "1.0.0".to_string();
        let mut tpl_kind = "app_template".to_string();
        if let Ok(list_resp) = client
            .get(format!("{}/v1/org/templates", org_url.trim_end_matches('/')))
            .bearer_auth(&tok)
            .send()
            .await
            && list_resp.status().is_success()
            && let Ok(list_val) = list_resp.json::<Value>().await
            && let Some(arr) = list_val["templates"].as_array()
            && let Some(item) = arr.iter().find(|it| it["template_id"].as_str() == Some(req.template_id.trim()))
        {
            let approved = item["approved_internal"] == json!(true)
                || item["review_status"] == json!("approved");
            if !approved {
                return Err(fade_err(
                    ErrorCode::ValidationFailed,
                    format!("组织模板 `{}` 尚未通过内部审批，禁止安装或挂载", req.template_id.trim()),
                    "",
                ));
            }
            if let Some(n) = item["name"].as_str().filter(|s| !s.trim().is_empty()) {
                tpl_name = n.trim().to_string();
            }
            if let Some(v) = item["latest_version"].as_str().filter(|s| !s.trim().is_empty()) {
                tpl_ver = v.trim().to_string();
            }
            if let Some(k) = item["resource_kind"].as_str().filter(|s| !s.trim().is_empty()) {
                tpl_kind = k.trim().to_string();
            }
        }

        let (pkg_bytes, pkg_sha256, _pkg_filename) = self
            .download_and_verify_org_template_package(&org_url, &tok, req.template_id.trim())
            .await?;

        match req.mode.trim() {
            "install_app" => {
                let target_host = req
                    .target_host_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("local");
                let needed = if target_host == "local" {
                    FadeAction::LocalRuntimeExec
                } else {
                    self.require_remote_app_host(reg, &ws_id, target_host, caller)?;
                    self.remote_action_for_target(target_host)?
                };
                self.check_workspace_auth(reg, &ws_id, None, needed, caller, false)?;

                let port = req.host_port.unwrap_or_else(|| {
                    StdTcpListener::bind(("127.0.0.1", 0))
                        .ok()
                        .and_then(|l| l.local_addr().ok().map(|a| a.port()))
                        .unwrap_or(18180)
                });
                if port == 0 {
                    return Err(fade_err(ErrorCode::InvalidParams, "请提供有效的 host_port", ""));
                }
                for other_ws in &reg.workspaces {
                    let other_part = self.load_workspace_partition(&other_ws.workspace_id)?;
                    if let Some(conf) = other_part.deployments.iter().find(|d| {
                        d.target_host_id == target_host
                            && d.host_port == port
                            && d.runtime_state == "runtime_running"
                    }) {
                        return Err(fade_err(
                            ErrorCode::ResourceBusy,
                            format!(
                                "同机端口冲突 (F03-05): 主机 `{target_host}` 端口 `{port}` 已被空间 `{}` 部署 `{}` 占用",
                                other_ws.workspace_id, conf.deployment_id
                            ),
                            "",
                        ));
                    }
                }

                let app_id = format!("fapp_{}", &Uuid::new_v4().simple().to_string()[..10]);
                let rel_id = format!("frel_{}", &Uuid::new_v4().simple().to_string()[..10]);
                let dep_id = format!("fdep_{}", &Uuid::new_v4().simple().to_string()[..10]);
                let app_dir = self.fade_workspace_dir(&ws_id).join("apps").join(&app_id);
                extract_archive_bytes_into_dir(&pkg_bytes, &app_dir)?;

                let compose_candidate = ["deploy/docker-compose.yml", "docker-compose.yml", "compose.yml"]
                    .into_iter()
                    .map(|r| app_dir.join(r))
                    .find(|p| p.is_file());

                let (drv, pid_opt, engine_cid_opt) = if target_host != "local" {
                    let cpath = compose_candidate.ok_or_else(|| {
                        fade_err(ErrorCode::ValidationFailed, "远端安装组织模板需要包内包含 docker-compose.yml / compose.yml", "")
                    })?;
                    let yaml = fs::read_to_string(&cpath)
                        .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                    compose_app::validate_compose_recipe_security(&yaml)?;
                    let bastion_req = wpmmcc_protocol::OrgBastionExecRequest {
                        host_id: target_host.to_string(),
                        action: "deploy".to_string(),
                        container_id: None,
                        compose_action: Some("up".to_string()),
                        compose_yaml: Some(yaml),
                        service_name: Some(app_id.clone()),
                        tail_lines: None,
                    };
                    let b_resp = self
                        .call_org_bastion(caller, "deploy", &bastion_req)
                        .await?
                        .ok_or_else(|| fade_err(ErrorCode::EnvUnavailable, "组织堡垒机未配置，无法执行远端部署", ""))?;
                    if !b_resp.ok {
                        return Err(fade_err(ErrorCode::EnvUnavailable, format!("组织堡垒机部署失败: {}", b_resp.stderr_redacted), ""));
                    }
                    ("remote_ssh_compose".to_string(), None, Some(format!("bastion_{dep_id}")))
                } else if let Some(ref cpath) = compose_candidate
                    && driver_kind_override != Some("local_http_process")
                {
                    let yaml = fs::read_to_string(cpath)
                        .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                    compose_app::validate_compose_recipe_security(&yaml)?;
                    if let Some((bin, _)) = probe_live_container_engine() {
                        let slug = format!("wpmmcc-{}", dep_id.replace('_', "-"));
                        let ecid = self
                            .start_custom_local_compose_stack(&bin, &app_dir, cpath, &yaml, &slug, port)
                            .await?;
                        ("docker_compose".to_string(), None, Some(ecid))
                    } else if driver_kind_override == Some("docker_compose") {
                        return Err(fade_err(ErrorCode::EnvUnavailable, "本机容器引擎不可达 (F03-01)", ""));
                    } else {
                        let pid = spawn_project_output_local_server(&dep_id, &app_dir, port, &tpl_ver)?;
                        ("local_http_process".to_string(), Some(pid), None)
                    }
                } else {
                    let pid = spawn_project_output_local_server(&dep_id, &app_dir, port, &tpl_ver)?;
                    ("local_http_process".to_string(), Some(pid), None)
                };

                let eff_name = req
                    .app_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&tpl_name)
                    .to_string();
                let now = Utc::now().to_rfc3339();
                let owner_id = ws.organization_id.clone().unwrap_or_else(|| "org".into());
                let created_by = ws.active_member_id.clone().unwrap_or_else(|| "member".into());

                let mut app = FadeApplication {
                    envelope: FadeAssetEnvelope {
                        workspace_id: ws.workspace_id.clone(),
                        workspace_type: ws.workspace_type,
                        organization_id: ws.organization_id.clone(),
                        asset_type: FadeAssetType::Application,
                        asset_id: app_id.clone(),
                        display_name: eff_name.clone(),
                        owner_id: owner_id.clone(),
                        created_by: created_by.clone(),
                        policy_version: ws.policy_version,
                        host_id: (target_host != "local").then(|| target_host.to_string()),
                        remote_only: target_host != "local",
                        export_allowed: false,
                        created_at: now.clone(),
                        updated_at: now.clone(),
                    },
                    app_id: app_id.clone(),
                    name: eff_name,
                    app_type: wpmmcc_protocol::FadeAppType::ContainerService,
                    origin_kind: "org_private_template".into(),
                    source_template_id: Some(req.template_id.trim().to_string()),
                    source_project_id: None,
                    source_project_root_path: None,
                    source_archive_path: None,
                    has_source_code: false,
                    license_spdx: "Proprietary-Internal".into(),
                    license_allows_modification: false,
                    active_release_id: Some(rel_id.clone()),
                    shortcut_spec: None,
                    data_connection_spec: None,
                    workflow_node_capable: true,
                    workflow_node_descriptor: None,
                };
                let rel = FadeRelease {
                    envelope: FadeAssetEnvelope {
                        workspace_id: ws.workspace_id.clone(),
                        workspace_type: ws.workspace_type,
                        organization_id: ws.organization_id.clone(),
                        asset_type: FadeAssetType::Release,
                        asset_id: rel_id.clone(),
                        display_name: format!("{} v{}", app.name, tpl_ver),
                        owner_id: owner_id.clone(),
                        created_by: created_by.clone(),
                        policy_version: ws.policy_version,
                        host_id: None,
                        remote_only: target_host != "local",
                        export_allowed: false,
                        created_at: now.clone(),
                        updated_at: now.clone(),
                    },
                    release_id: rel_id.clone(),
                    app_id: app_id.clone(),
                    version: tpl_ver.clone(),
                    artifact_sha256: pkg_sha256.clone(),
                    source_project_id: None,
                    source_checkpoint_id: None,
                    entrypoint_spec: drv.clone(),
                    default_port: port,
                    notes: format!("Installed from approved org template `{}`", req.template_id.trim()),
                };
                let mut dep = FadeDeployment {
                    envelope: FadeAssetEnvelope {
                        workspace_id: ws.workspace_id.clone(),
                        workspace_type: ws.workspace_type,
                        organization_id: ws.organization_id.clone(),
                        asset_type: FadeAssetType::Deployment,
                        asset_id: dep_id.clone(),
                        display_name: format!("{}@{target_host}", app.name),
                        owner_id,
                        created_by,
                        policy_version: ws.policy_version,
                        host_id: Some(target_host.to_string()),
                        remote_only: target_host != "local",
                        export_allowed: false,
                        created_at: now.clone(),
                        updated_at: now.clone(),
                    },
                    deployment_id: dep_id,
                    app_id: app_id.clone(),
                    release_id: rel_id,
                    previous_release_id: None,
                    target_host_id: target_host.to_string(),
                    host_port: port,
                    driver_kind: drv,
                    runtime_state: "runtime_running".into(),
                    business_health_state: "business_healthy".into(),
                    runtime_pid: pid_opt,
                    access_url: Some(if target_host == "local" {
                        format!("http://127.0.0.1:{port}")
                    } else {
                        format!("http://{target_host}:{port}")
                    }),
                    container_id: engine_cid_opt,
                    attached_volume_ids: vec![format!("fvol_{app_id}_data")],
                    last_health_checked_at: Some(now),
                    last_error: None,
                };
                app.workflow_node_descriptor =
                    Some(synthesize_workflow_node_descriptor(&app, std::slice::from_ref(&dep)));

                let mut part = self.load_workspace_partition(&ws_id)?;
                let cid = self.sync_app_deployment_container(&ws_id, &app, &dep, &rel.version)?;
                dep.container_id = Some(cid.clone());
                part.applications.push(app.clone());
                part.releases.push(rel.clone());
                part.deployments.push(dep.clone());
                self.save_workspace_partition(&ws_id, &part)?;

                // Grant immediate creator visibility in local member_grants if non-owner
                let mut reg_mut = self.load_fade_registry()?;
                if let Some(mg) = reg_mut.member_grants.get_mut(&ws_id)
                    && !mg.granted_app_ids.contains(&app.app_id)
                {
                    mg.granted_app_ids.push(app.app_id.clone());
                    self.save_fade_registry(&reg_mut)?;
                }

                Ok(json!({
                    "ok": true,
                    "mode": "install_app",
                    "application": app,
                    "release": rel,
                    "deployment": dep,
                    "container_id": cid,
                    "artifact_sha256": pkg_sha256,
                }))
            }
            "create_project" => {
                self.check_workspace_auth(reg, &ws_id, None, FadeAction::ProjectCreate, caller, false)?;
                let pid = format!("proj_org_{}", &Uuid::new_v4().simple().to_string()[..10]);
                let target_dir = req
                    .target_project_dir
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.fade_workspace_dir(&ws_id).join("projects").join(&pid));
                extract_archive_bytes_into_dir(&pkg_bytes, &target_dir)?;

                let proj_name = req
                    .project_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&tpl_name)
                    .to_string();
                let now = Utc::now().to_rfc3339();
                let wpmmcc_json_path = target_dir.join("wpmmcc.json");
                let final_pid = if wpmmcc_json_path.is_file()
                    && let Ok(existing) = crate::load_project(&target_dir)
                {
                    existing.project_id
                } else {
                    let slug: String = proj_name
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
                        .collect::<String>()
                        .trim_matches('-')
                        .to_string();
                    let wpmmcc_proj = WpmmccProject {
                        schema_version: "1.0".into(),
                        project_id: pid.clone(),
                        slug: if slug.is_empty() { pid.replace('_', "-") } else { slug },
                        name: proj_name.clone(),
                        profile: ProjectProfile::Web,
                        mode: ProjectMode::DevLocal,
                        governance_level: "soft_advisory".into(),
                        created_at: now.clone(),
                        spec_frozen: false,
                        code_baseline: None,
                    };
                    atomic_write_json(&wpmmcc_json_path, &wpmmcc_proj)
                        .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                    pid
                };
                if let Ok(loaded_proj) = crate::load_project(&target_dir) {
                    let _ = self.index.upsert_project(&loaded_proj, &target_dir);
                }
                let proj_rec = FadeProjectRecord {
                    envelope: FadeAssetEnvelope {
                        workspace_id: ws.workspace_id.clone(),
                        workspace_type: ws.workspace_type,
                        organization_id: ws.organization_id.clone(),
                        asset_type: FadeAssetType::Project,
                        asset_id: final_pid.clone(),
                        display_name: proj_name,
                        owner_id: ws.organization_id.clone().unwrap_or_else(|| "org".into()),
                        created_by: ws.active_member_id.clone().unwrap_or_else(|| "member".into()),
                        policy_version: ws.policy_version,
                        host_id: None,
                        remote_only: false,
                        export_allowed: false,
                        created_at: now.clone(),
                        updated_at: now,
                    },
                    project_dir: target_dir.to_string_lossy().to_string(),
                    source_app_id: None,
                    source_version: Some(tpl_ver),
                };
                let mut part = self.load_workspace_partition(&ws_id)?;
                part.projects.retain(|p| p.envelope.asset_id != final_pid);
                part.projects.push(proj_rec.clone());
                self.save_workspace_partition(&ws_id, &part)?;

                let mut reg_mut = self.load_fade_registry()?;
                if let Some(mg) = reg_mut.member_grants.get_mut(&ws_id)
                    && !mg.granted_project_ids.contains(&final_pid)
                {
                    mg.granted_project_ids.push(final_pid.clone());
                    self.save_fade_registry(&reg_mut)?;
                }

                Ok(json!({
                    "ok": true,
                    "mode": "create_project",
                    "project": proj_rec,
                    "project_id": final_pid,
                    "project_root": target_dir,
                    "artifact_sha256": pkg_sha256,
                }))
            }
            "mount_skill" => {
                self.check_workspace_auth(
                    reg,
                    &ws_id,
                    None,
                    FadeAction::AgentExtensionInstall,
                    caller,
                    false,
                )?;
                // Extract SKILL.md from archive (or direct UTF-8 markdown if uploaded as raw markdown)
                let is_archive = (pkg_bytes.len() >= 2 && pkg_bytes[..2] == [0x1F, 0x8B])
                    || (pkg_bytes.len() >= 4 && pkg_bytes[..4] == [0x28, 0xB5, 0x2F, 0xFD]);
                let skill_md = if !is_archive
                    && let Ok(txt) = std::str::from_utf8(&pkg_bytes)
                    && txt.contains('#')
                {
                    txt.to_string()
                } else {
                    let tmp_dir = self
                        .fade_workspace_dir(&ws_id)
                        .join(format!(".tmp_skill_{}", Uuid::new_v4().simple()));
                    let unpacked = extract_archive_bytes_into_dir(&pkg_bytes, &tmp_dir)?;
                    let md_rel = unpacked
                        .iter()
                        .find(|p| p.ends_with("SKILL.md") || p.eq_ignore_ascii_case("skill.md"))
                        .or_else(|| unpacked.iter().find(|p| p.ends_with(".md")))
                        .cloned();
                    let content = match md_rel {
                        Some(rel) => fs::read_to_string(tmp_dir.join(rel)).map_err(|e| {
                            let _ = fs::remove_dir_all(&tmp_dir);
                            fade_err(ErrorCode::ValidationFailed, format!("读取技能包 SKILL.md 失败: {e}"), "")
                        })?,
                        None => {
                            let _ = fs::remove_dir_all(&tmp_dir);
                            return Err(fade_err(
                                ErrorCode::ValidationFailed,
                                "组织 Skill 归档包中未找到 SKILL.md 或 Markdown 技能定义文件",
                                "",
                            ));
                        }
                    };
                    let _ = fs::remove_dir_all(&tmp_dir);
                    content
                };
                // Ensure frontmatter / heading passes skill quality gates cleanly
                let normalized_md = if skill_md.trim_start().starts_with("---") {
                    skill_md
                } else {
                    format!(
                        "---\nname: {}\ndescription: Organization approved private skill ({})\n---\n\n{}",
                        tpl_name,
                        req.template_id.trim(),
                        skill_md
                    )
                };
                let agents: Vec<String> = if !req.target_agents.is_empty() {
                    req.target_agents.clone()
                } else {
                    vec![
                        "claude-code".into(),
                        "codex".into(),
                        "cursor".into(),
                        "gemini-cli".into(),
                    ]
                };
                let pdir_opt = req
                    .target_project_dir
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let skill_scope = pdir_opt.map(|_| "project");
                let mount_val = crate::official_skills::handle_skill_install_or_upgrade_for_workspace(
                    self,
                    caller,
                    Some(&ws_id),
                    pdir_opt.map(Path::new),
                    req.template_id.trim(),
                    &agents,
                    Some(&normalized_md),
                    pdir_opt,
                    skill_scope,
                    false,
                )
                .await?;
                Ok(json!({
                    "ok": true,
                    "mode": "mount_skill",
                    "template_id": req.template_id.trim(),
                    "resource_kind": tpl_kind,
                    "artifact_sha256": pkg_sha256,
                    "mount_result": mount_val,
                }))
            }
            other => Err(fade_err(
                ErrorCode::InvalidParams,
                format!("不支持的组织模板物化模式 `{other}`（仅支持 install_app / create_project / mount_skill）"),
                "",
            )),
        }
    }

    /// O-03.2: Re-sync authorized Org Projects from `GET /v1/org/projects` and prune revoked projects.
    pub(crate) async fn sync_org_projects_for_ws(
        &self,
        ws: &FadeWorkspace,
        bearer_tok: Option<&str>,
        member: &FadeOrgMemberGrant,
    ) -> Result<(), CommandError> {
        if ws.workspace_type != FadeWorkspaceType::Organization {
            return Ok(());
        }
        let (Some(org_url), Some(tok)) = (ws.org_server_url.as_deref(), bearer_tok) else {
            return Ok(());
        };
        let client = Self::build_org_http_client(org_url, 8)?;
        let Ok(resp) = client
            .get(format!("{}/v1/org/projects", org_url.trim_end_matches('/')))
            .bearer_auth(tok)
            .send()
            .await
        else {
            return Ok(());
        };
        if !resp.status().is_success() {
            return Ok(());
        }
        let Ok(val) = resp.json::<Value>().await else {
            return Ok(());
        };
        let Some(arr) = val["projects"].as_array() else {
            return Ok(());
        };

        let mut part = self.load_workspace_partition(&ws.workspace_id)?;
        let mut remote_ids: BTreeSet<String> = BTreeSet::new();
        for item in arr {
            if let Ok(env) = serde_json::from_value::<FadeAssetEnvelope>(item.clone())
                && env.workspace_id == ws.workspace_id
                && env.organization_id == ws.organization_id
                && env.workspace_type == FadeWorkspaceType::Organization
                && env.asset_type == FadeAssetType::Project
                && Path::new(&env.asset_id).file_name() == Some(std::ffi::OsStr::new(&env.asset_id))
            {
                remote_ids.insert(env.asset_id.clone());
                if let Some(existing) = part.projects.iter_mut().find(|p| p.envelope.asset_id == env.asset_id) {
                    existing.envelope = env;
                } else {
                    let pdir = self
                        .fade_workspace_dir(&ws.workspace_id)
                        .join("projects")
                        .join(&env.asset_id);
                    if !env.remote_only {
                        let _ = fs::create_dir_all(&pdir);
                    }
                    part.projects.push(FadeProjectRecord {
                        envelope: env,
                        project_dir: pdir.to_string_lossy().to_string(),
                        source_app_id: None,
                        source_version: None,
                    });
                }
            }
        }
        // Prune projects that the member is no longer granted (unless local uncommitted project explicitly granted or Owner)
        part.projects.retain(|p| {
            remote_ids.contains(&p.envelope.asset_id)
                || wpmmcc_protocol::member_can_view_org_project(member, &p.envelope.asset_id)
        });
        self.save_workspace_partition(&ws.workspace_id, &part)?;
        Ok(())
    }

    /// O-03.2: Auto-sync authorized Org MCP Gateway connections (`mcpgw_...`) into `part.applications` as `source_scope = "org_gateway"` Type-3 `DataConnection` apps.
    pub(crate) async fn sync_org_mcp_gateway_connections_for_ws(
        &self,
        ws_id: &str,
    ) -> Result<(), CommandError> {
        let reg = self.load_fade_registry()?;
        let Some(ws) = reg.workspaces.iter().find(|w| w.workspace_id == ws_id.trim()).cloned() else {
            return Ok(());
        };
        if ws.workspace_type != FadeWorkspaceType::Organization {
            return Ok(());
        }
        let (Some(org_url), Some(tok)) = (
            ws.org_server_url.as_deref(),
            reg.org_tokens.get(&ws.workspace_id),
        ) else {
            return Ok(());
        };
        let client = Self::build_org_http_client(org_url, 8)?;
        let Ok(resp) = client
            .get(format!(
                "{}/v1/org/mcp-gateway/connections",
                org_url.trim_end_matches('/')
            ))
            .bearer_auth(tok)
            .send()
            .await
        else {
            return Ok(());
        };
        if resp.status().as_u16() == 403 {
            // Caller no longer holds McpGatewayUse -> prune auto-synced gateway apps
            let mut part = self.load_workspace_partition(&ws.workspace_id)?;
            let before = part.applications.len();
            part.applications.retain(|a| a.origin_kind != "org_mcp_gateway");
            if part.applications.len() != before {
                self.save_workspace_partition(&ws.workspace_id, &part)?;
            }
            return Ok(());
        }
        if !resp.status().is_success() {
            return Ok(());
        }
        let Ok(val) = resp.json::<Value>().await else {
            return Ok(());
        };
        let Some(arr) = val["connections"].as_array() else {
            return Ok(());
        };

        let mut part = self.load_workspace_partition(&ws.workspace_id)?;
        let now = Utc::now().to_rfc3339();
        let mut active_conn_ids: BTreeSet<String> = BTreeSet::new();

        for item in arr {
            let conn_id = item["conn_id"]
                .as_str()
                .or_else(|| item["connection_id"].as_str())
                .map(str::trim)
                .unwrap_or("");
            if conn_id.is_empty() {
                continue;
            }
            let status = item["status"].as_str().unwrap_or("active");
            if status != "active" {
                continue;
            }
            active_conn_ids.insert(conn_id.to_string());
            let platform_id = item["platform_id"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("org_mcp")
                .to_string();
            let display_name = item["display_name"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(conn_id)
                .to_string();
            let rpc_url = format!(
                "{}/v1/org/mcp-gateway/{conn_id}/rpc",
                org_url.trim_end_matches('/')
            );

            let spec = wpmmcc_protocol::AppDataConnectionSpec {
                platform_id: platform_id.clone(),
                transport_kind: "org_mcp_gateway".into(),
                credential_ref: None,
                auth_mode: "org_gateway_proxy".into(),
                granted_scopes: "org_gateway_granted".into(),
                source_scope: "org_gateway".into(),
                endpoint_url: Some(rpc_url.clone()),
                container_id: None,
                org_connection_id: Some(conn_id.to_string()),
            };

            if let Some(existing) = part.applications.iter_mut().find(|a| {
                a.app_type == wpmmcc_protocol::FadeAppType::DataConnection
                    && a.data_connection_spec
                        .as_ref()
                        .and_then(|s| s.org_connection_id.as_deref())
                        == Some(conn_id)
            }) {
                existing.name = display_name.clone();
                existing.envelope.display_name = display_name;
                existing.envelope.updated_at = now.clone();
                existing.data_connection_spec = Some(spec);
                existing.workflow_node_descriptor =
                    Some(synthesize_workflow_node_descriptor(existing, &[]));
            } else {
                let suffix: String = conn_id
                    .trim_start_matches("mcpgw_")
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .take(16)
                    .collect();
                let app_id = if suffix.is_empty() {
                    format!("fapp_mcpgw_{}", &Uuid::new_v4().simple().to_string()[..8])
                } else {
                    format!("fapp_mcpgw_{suffix}")
                };
                let mut app = FadeApplication {
                    envelope: FadeAssetEnvelope {
                        workspace_id: ws.workspace_id.clone(),
                        workspace_type: ws.workspace_type,
                        organization_id: ws.organization_id.clone(),
                        asset_type: FadeAssetType::Application,
                        asset_id: app_id.clone(),
                        display_name: display_name.clone(),
                        owner_id: ws.organization_id.clone().unwrap_or_else(|| "org".into()),
                        created_by: item["created_by"]
                            .as_str()
                            .unwrap_or("org_admin")
                            .to_string(),
                        policy_version: ws.policy_version,
                        host_id: None,
                        remote_only: true,
                        export_allowed: false,
                        created_at: now.clone(),
                        updated_at: now.clone(),
                    },
                    app_id,
                    name: display_name,
                    app_type: wpmmcc_protocol::FadeAppType::DataConnection,
                    origin_kind: "org_mcp_gateway".into(),
                    source_template_id: None,
                    source_project_id: None,
                    source_project_root_path: None,
                    source_archive_path: None,
                    has_source_code: false,
                    license_spdx: "Proprietary-Internal".into(),
                    license_allows_modification: false,
                    active_release_id: None,
                    shortcut_spec: None,
                    data_connection_spec: Some(spec),
                    workflow_node_capable: true,
                    workflow_node_descriptor: None,
                };
                app.workflow_node_descriptor = Some(synthesize_workflow_node_descriptor(&app, &[]));
                part.applications.push(app);
            }
        }

        // Prune auto-synced org_mcp_gateway applications whose connection was revoked/deleted
        part.applications.retain(|a| {
            if a.origin_kind != "org_mcp_gateway" {
                return true;
            }
            a.data_connection_spec
                .as_ref()
                .and_then(|s| s.org_connection_id.as_deref())
                .is_some_and(|cid| active_conn_ids.contains(cid))
        });
        self.save_workspace_partition(&ws.workspace_id, &part)?;
        Ok(())
    }

    /// O-03.2: Auto-sync authorized Org Bastion hosts from `GET /v1/org/bastion/grants` (and `/v1/org/assets`) into `servers.json`.
    pub(crate) async fn sync_org_bastion_servers_for_ws(
        &self,
        ws_id: &str,
    ) -> Result<(), CommandError> {
        let reg = self.load_fade_registry()?;
        let Some(ws) = reg.workspaces.iter().find(|w| w.workspace_id == ws_id.trim()).cloned() else {
            return Ok(());
        };
        if ws.workspace_type != FadeWorkspaceType::Organization
            || ws.connection_state != FadeConnectionState::ActiveOnline
        {
            return Ok(());
        }
        let (Some(org_url), Some(tok)) = (
            ws.org_server_url.as_deref(),
            reg.org_tokens.get(&ws.workspace_id),
        ) else {
            return Ok(());
        };
        let client = Self::build_org_http_client(org_url, 8)?;
        let mut authorized_hosts: BTreeMap<String, String> = BTreeMap::new();
        let mut got_grants_ok = false;

        if let Ok(resp) = client
            .get(format!(
                "{}/v1/org/bastion/grants",
                org_url.trim_end_matches('/')
            ))
            .bearer_auth(tok)
            .send()
            .await
        {
            let st = resp.status();
            if st.is_success()
                && let Ok(val) = resp.json::<Value>().await
                && let Some(arr) = val["grants"].as_array()
            {
                got_grants_ok = true;
                for g in arr {
                    if !g["revoked_at"].is_null() && g.get("revoked_at").is_some() {
                        continue;
                    }
                    if let Some(hid) = g["host_id"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        authorized_hosts
                            .entry(hid.to_string())
                            .or_insert_with(|| format!("Org Bastion ({hid})"));
                    }
                }
            } else if st.as_u16() == 403 {
                got_grants_ok = true;
            }
        }

        // Enrich host display names (and Owner full host visibility) from `GET /v1/org/assets`
        let is_owner = reg
            .member_grants
            .get(&ws.workspace_id)
            .is_some_and(|mg| mg.role == FadeOrgRole::Owner);
        let member_host_ids: BTreeSet<String> = reg
            .member_grants
            .get(&ws.workspace_id)
            .map(|mg| mg.granted_host_ids.iter().cloned().collect())
            .unwrap_or_default();
        for hid in &member_host_ids {
            if !hid.trim().is_empty() {
                authorized_hosts
                    .entry(hid.trim().to_string())
                    .or_insert_with(|| format!("Org Bastion ({})", hid.trim()));
            }
        }

        if let Ok(a_resp) = client
            .get(format!("{}/v1/org/assets", org_url.trim_end_matches('/')))
            .bearer_auth(tok)
            .send()
            .await
            && a_resp.status().is_success()
            && let Ok(a_val) = a_resp.json::<Value>().await
            && let Some(arr) = a_val["assets"].as_array()
        {
            for item in arr {
                let atype = item["asset_type"].as_str().unwrap_or("");
                let aid = item["asset_id"].as_str().map(str::trim).unwrap_or("");
                if atype.eq_ignore_ascii_case("host") && !aid.is_empty() {
                    let dname = item["display_name"]
                        .as_str()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(aid)
                        .to_string();
                    if is_owner || authorized_hosts.contains_key(aid) || member_host_ids.contains(aid) {
                        authorized_hosts.insert(aid.to_string(), dname);
                    }
                }
            }
        }

        if !got_grants_ok && authorized_hosts.is_empty() {
            return Ok(());
        }

        let store = self.v2_store_dir_for_ws(&ws.workspace_id)?;
        let servers_file = store.join("servers.json");
        let mut servers: Vec<wpmmcc_protocol::RemoteServerRecord> = if servers_file.is_file() {
            fs::read(&servers_file)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let now = Utc::now().to_rfc3339();
        for (hid, dname) in &authorized_hosts {
            if let Some(existing) = servers.iter_mut().find(|s| s.server_id == *hid) {
                existing.auth_mode = "org_bastion".into();
                if existing.name.trim().is_empty() || existing.name.starts_with("Org Bastion (") {
                    existing.name = dname.clone();
                }
            } else {
                servers.push(wpmmcc_protocol::RemoteServerRecord {
                    server_id: hid.clone(),
                    name: dname.clone(),
                    host: format!("bastion://{hid}"),
                    port: 22,
                    ssh_user: "org-bastion".into(),
                    auth_mode: "org_bastion".into(),
                    credential_ref: None,
                    runtime_kind: "docker".into(),
                    workspace_dir: "/opt/wpmmcc".into(),
                    status: "deployable".into(),
                    os_arch: None,
                    cpu_cores: None,
                    memory_mb: None,
                    last_probed_at: Some(now.clone()),
                    probe_note: Some("[org_bastion_auto_sync] Managed via Org Bastion".into()),
                    probe_stage: Some("deployable".into()),
                    probe_stages: None,
                    linked_target_id: None,
                });
            }
        }

        if got_grants_ok && !is_owner {
            servers.retain(|s| {
                if s.probe_note
                    .as_deref()
                    .is_some_and(|n| n.contains("[org_bastion_auto_sync]"))
                {
                    authorized_hosts.contains_key(&s.server_id)
                } else {
                    true
                }
            });
        }

        write_secret_json_0600(&servers_file, &servers)?;
        Ok(())
    }
}

fn bytes_from_vec(v: Vec<u8>) -> Vec<u8> {
    v
}

pub(crate) fn synthesize_workflow_node_descriptor(
    app: &FadeApplication,
    deployments: &[FadeDeployment],
) -> wpmmcc_protocol::WorkflowNodeDescriptor {
    let (invocation_kind, entrypoint, input_schema, output_schema) = match app.app_type {
        wpmmcc_protocol::FadeAppType::ContainerService => {
            let ep = deployments
                .iter()
                .find(|d| d.app_id == app.app_id)
                .and_then(|d| d.access_url.clone())
                .or_else(|| Some(format!("container://{}", app.app_id)));
            (
                "http_endpoint".to_string(),
                ep,
                json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "method": { "type": "string" },
                        "payload": { "type": "object" }
                    }
                }),
                json!({
                    "type": "object",
                    "properties": {
                        "status": { "type": "integer" },
                        "body": {}
                    }
                }),
            )
        }
        wpmmcc_protocol::FadeAppType::Shortcut => {
            let is_url = app
                .shortcut_spec
                .as_ref()
                .is_some_and(|s| s.target_kind == "external_url");
            (
                if is_url { "http_endpoint" } else { "local_exec" }.to_string(),
                app.shortcut_spec.as_ref().map(|s| s.target.clone()),
                json!({
                    "type": "object",
                    "properties": {
                        "args": { "type": "array", "items": { "type": "string" } }
                    }
                }),
                json!({
                    "type": "object",
                    "properties": {
                        "exit_code": { "type": "integer" },
                        "stdout": { "type": "string" }
                    }
                }),
            )
        }
        wpmmcc_protocol::FadeAppType::DataConnection => (
            "mcp_tool_call".to_string(),
            app.data_connection_spec
                .as_ref()
                .and_then(|d| d.endpoint_url.clone().or_else(|| Some(d.platform_id.clone()))),
            json!({
                "type": "object",
                "properties": {
                    "tool": { "type": "string" },
                    "arguments": { "type": "object" }
                }
            }),
            json!({
                "type": "object",
                "properties": {
                    "result": {}
                }
            }),
        ),
        wpmmcc_protocol::FadeAppType::ProjectOutput => (
            "http_endpoint".to_string(),
            app.source_archive_path
                .clone()
                .or_else(|| app.source_project_id.clone()),
            json!({
                "type": "object",
                "properties": {
                    "input": {}
                }
            }),
            json!({
                "type": "object",
                "properties": {
                    "artifact_path": { "type": "string" }
                }
            }),
        ),
    };
    wpmmcc_protocol::WorkflowNodeDescriptor {
        app_id: app.app_id.clone(),
        app_type: app.app_type,
        input_schema,
        output_schema,
        invocation_kind,
        entrypoint,
    }
}

fn load_container_records(path: &Path) -> Result<Vec<wpmmcc_protocol::ManagedContainerRecord>, CommandError> {
    match fs::read(path) {
        Ok(raw) => serde_json::from_slice(&raw).map_err(|_| {
            fade_err(ErrorCode::CorruptTrustStore, "容器登记数据损坏，拒绝覆盖", "")
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err(fade_err(ErrorCode::InternalError, "无法读取容器登记数据", "")),
    }
}

// compat: since 2026-12-18 (R10 cutover journal v2), remove from v3
fn migrate_workspace_partition_v1_to_v2(store: &mut WorkspacePartitionStore) {
    for (app_id, dm) in &mut store.direct_moves {
        if dm.schema_version < direct_move::DIRECT_MOVE_SCHEMA_VERSION {
            dm.schema_version = direct_move::DIRECT_MOVE_SCHEMA_VERSION;
            if let Some(dep) = store
                .deployments
                .iter()
                .find(|d| d.app_id == *app_id && d.release_id == dm.target_release)
            {
                if dm.target_deployment_id.is_none() {
                    dm.target_deployment_id = Some(dep.deployment_id.clone());
                }
                if dm.target_host_id.is_none() {
                    dm.target_host_id = Some(dep.target_host_id.clone());
                }
                if dm.target_port.is_none() {
                    dm.target_port = Some(dep.host_port);
                }
            }
            if dm.updated_at.is_empty() {
                dm.updated_at = dm.original.envelope.updated_at.clone();
            }
        }
    }
    store.schema_version = WORKSPACE_PARTITION_SCHEMA_VERSION;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProfileConfig;
    use std::net::TcpListener;

    fn pick_free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[test]
    fn formal_tool_probe_requires_git_version_output() {
        assert_eq!(git_probe_version(b"git version 2.48.1.windows.1\r\n"), Some("2.48.1.windows.1"));
        assert_eq!(git_probe_version(b"git version 2.39.5 (Apple Git-154)\n"), Some("2.39.5"));
        for invalid in ["", "succeeded", "git version ", "git version unknown", "git version 2.4/path"] {
            assert!(git_probe_version(invalid.as_bytes()).is_none());
        }
    }

    #[tokio::test]
    async fn compose_app_no_implicit_one_click_or_http_fallback() {
        let home = std::env::temp_dir().join(format!("fade-install-{}", Uuid::new_v4()));
        fs::create_dir_all(&home).unwrap();
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("trial")));
        for entry in builtin_fade_public_templates() {
            assert!(!entry.allows_verified_one_click_install(&entry.version, &native_platform()));
        }
        for (driver, target, confirm) in [
            ("docker_compose", "local", false),
            ("local_http_process", "local", true),
            ("docker_compose", "unregistered-host", true),
        ] {
            let result = bus.dispatch(&CallerContext::HumanUi, None, CommandRequest::FadeAppInstallDirect {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                template_id: "tpl_official_wordpress_site".into(),
                app_name: "Test".into(),
                target_host_id: target.into(),
                host_port: 18777,
                driver_kind: Some(driver.into()),
                allow_try_install_t2: Some(confirm),
            }).await;
            assert!(!result.ok);
            assert!(bus.load_workspace_partition(PERSONAL_WORKSPACE_ID).unwrap().deployments.is_empty());
        }
        drop(bus);
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn f01_f03_f04_f05_f06_owner_runtime_full_lifecycle_and_isolation() {
        let tmp = std::env::temp_dir().join(format!("wpmmcc_fade_rt_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let profile = ProfileConfig::resolve_with_home(&tmp, Some("fade_test"));
        let bus = CommandBus::new(profile);

        // 1. First launch enters Personal workspace with zero login (`B03`, `F07-01`)
        let ws_list = bus
            .dispatch(&CallerContext::HumanUi, None, CommandRequest::FadeWorkspaceList)
            .await;
        assert!(ws_list.ok);
        let ws_data = ws_list.data.unwrap();
        assert_eq!(ws_data["active_workspace_id"], "personal");

        // 2. Personal workspace rejects custom private template authoring (`B03`)
        let personal_priv_tpl = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeOrgTemplateManage {
                    workspace_id: "personal".into(),
                    action: "create".into(),
                    template_id: None,
                    name: Some("Illegal Personal Private Tpl".into()),
                    version: Some("1.0.0".into()),
                    resource_kind: Some("app_template".into()),
                    summary: None,
                    cloud_api_url: None,
                },
            )
            .await;
        assert!(!personal_priv_tpl.ok);

        // 3. F05-02: T0 blocked from direct install; T2 blocked unless `allow_try_install_t2 = Some(true)`
        let p_t0 = pick_free_port();
        let t0_try = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppInstallDirect {
                    workspace_id: "personal".into(),
                    template_id: "tpl_catalog_only_t0".into(),
                    app_name: "T0".into(),
                    target_host_id: "local".into(),
                    host_port: p_t0,
                    driver_kind: None,
                    allow_try_install_t2: Some(true),
                },
            )
            .await;
        assert!(!t0_try.ok, "T0 catalog entry must never install");

        let p_t2 = pick_free_port();
        let t2_unguarded = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppInstallDirect {
                    workspace_id: "personal".into(),
                    template_id: "tpl_experimental_unverified_t2".into(),
                    app_name: "T2".into(),
                    target_host_id: "local".into(),
                    host_port: p_t2,
                    driver_kind: None,
                    allow_try_install_t2: Some(false),
                },
            )
            .await;
        assert!(!t2_unguarded.ok, "T2 without explicit try-install confirmation must block");

        // 4. F03-01: When Docker/Podman daemon is down, `docker_compose` driver MUST fail honestly!
        if probe_live_container_engine().is_none() {
            let p_dk = pick_free_port();
            let dk_try = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::FadeAppInstallDirect {
                        workspace_id: "personal".into(),
                        template_id: "tpl_official_wordpress_site".into(),
                        app_name: "DockerWP".into(),
                        target_host_id: "local".into(),
                        host_port: p_dk,
                        driver_kind: Some("docker_compose".into()),
                        allow_try_install_t2: Some(true),
                    },
                )
                .await;
            assert!(!dk_try.ok, "Disconnected container engine must not fake running");
        }

        // Explicit test fixture exercises state transitions, not a WordPress installation.
        let wp_port = pick_free_port();
        let wp_inst = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppInstallDirect {
                    workspace_id: "personal".into(),
                    template_id: "tpl_official_wordpress_site".into(),
                    app_name: "My WordPress".into(),
                    target_host_id: "local".into(),
                    host_port: wp_port,
                    driver_kind: Some("fixture_http".into()),
                    allow_try_install_t2: Some(true),
                },
            )
            .await;
        assert!(wp_inst.ok, "wp_inst err={:?}", wp_inst.error);
        let wp_val = wp_inst.data.unwrap();
        let wp_app_id = wp_val["application"]["app_id"].as_str().unwrap().to_string();
        let wp_dep_id = wp_val["deployment"]["deployment_id"].as_str().unwrap().to_string();
        assert_eq!(wp_val["deployment"]["business_health_state"], "business_healthy");

        // Port collision check (`F03-05`)
        let port_clash = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppInstallDirect {
                    workspace_id: "personal".into(),
                    template_id: "tpl_official_wordpress_site".into(),
                    app_name: "Clash WP".into(),
                    target_host_id: "local".into(),
                    host_port: wp_port,
                    driver_kind: Some("fixture_http".into()),
                    allow_try_install_t2: Some(true),
                },
            )
            .await;
        assert!(!port_clash.ok, "Duplicate host port must be blocked");

        // 6. Q08 App -> Dev Project conversion: succeeds for GPL WordPress with source, fails for closed binary without source!
        let q08_ok = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppConvertToProject {
                    workspace_id: "personal".into(),
                    app_id: wp_app_id.clone(),
                    new_project_name: "My WordPress Custom Theme".into(),
                },
            )
            .await;
        assert!(q08_ok.ok);
        let converted_pid = q08_ok.data.unwrap()["project"]["envelope"]["asset_id"]
            .as_str()
            .unwrap()
            .to_string();

        let closed_port = pick_free_port();
        let closed_inst = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppInstallDirect {
                    workspace_id: "personal".into(),
                    template_id: "tpl_closed_binary_appliance".into(),
                    app_name: "Closed Appliance".into(),
                    target_host_id: "local".into(),
                    host_port: closed_port,
                    driver_kind: Some("fixture_http".into()),
                    allow_try_install_t2: Some(true),
                },
            )
            .await;
        assert!(closed_inst.ok);
        let closed_data = closed_inst.data.unwrap();
        let closed_app_id = closed_data["application"]["app_id"].as_str().unwrap().to_string();
        let closed_dep_id = closed_data["deployment"]["deployment_id"].as_str().unwrap().to_string();

        let q08_denied = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppConvertToProject {
                    workspace_id: "personal".into(),
                    app_id: closed_app_id.clone(),
                    new_project_name: "Illegal Convert".into(),
                },
            )
            .await;
        assert!(!q08_denied.ok);

        // 7. Publish v2.0.0 release from converted project -> upgrade to unhealthy -> distinguish `runtime_running` vs `business_unhealthy` -> rollback to v1.0.0!
        let pub_v2 = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeProjectPublishRelease {
                    workspace_id: "personal".into(),
                    project_id: converted_pid.clone(),
                    app_id: None,
                    app_name: "My WordPress".into(),
                    version: "2.0.0".into(),
                    default_port: wp_port,
                    license_spdx: Some("GPL-2.0-or-later".into()),
                    license: None,
                    build_target: None,
                    notes: Some("Broken v2".into()),
                },
            )
            .await;
        assert!(pub_v2.ok);
        let rel_v2_id = pub_v2.data.unwrap()["release"]["release_id"]
            .as_str()
            .unwrap()
            .to_string();

        let upg_bad = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: "personal".into(),
                    action: "upgrade".into(),
                    app_id: wp_app_id.clone(),
                    deployment_id: Some(wp_dep_id.clone()),
                    release_id: Some(rel_v2_id),
                    target_host_id: Some("local".into()),
                    host_port: Some(wp_port),
                    driver_kind: Some("fixture_unhealthy".into()),
                    backup_id: None,
                    delete_volumes: None,
                    delete_project: None,
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(upg_bad.ok);
        let bad_dep = upg_bad.data.unwrap()["deployment"].clone();
        assert_eq!(bad_dep["runtime_state"], "runtime_running");
        assert_eq!(bad_dep["business_health_state"], "business_unhealthy");

        let rb_ok = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: "personal".into(),
                    action: "rollback".into(),
                    app_id: wp_app_id.clone(),
                    deployment_id: Some(wp_dep_id.clone()),
                    release_id: None,
                    target_host_id: None,
                    host_port: None,
                    driver_kind: None,
                    backup_id: None,
                    delete_volumes: None,
                    delete_project: None,
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(rb_ok.ok);
        assert_eq!(rb_ok.data.unwrap()["deployment"]["business_health_state"], "business_healthy");

        // Uninstall preview & default retention of linked project + volumes (`F04-05`)
        let uninst = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: "personal".into(),
                    action: "uninstall".into(),
                    app_id: wp_app_id,
                    deployment_id: None,
                    release_id: None,
                    target_host_id: None,
                    host_port: None,
                    driver_kind: None,
                    backup_id: None,
                    delete_volumes: Some(false),
                    delete_project: Some(false),
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(uninst.ok);
        let manifest = uninst.data.unwrap()["manifest"].clone();
        assert_eq!(manifest["retained_source_project_id"], converted_pid);
        assert_eq!(manifest["retained_data_volume_ids"].as_array().unwrap().len(), 1);
        stop_live_deployment_process(&closed_dep_id).unwrap();

        // A binary that implements --version is not proof of task execution.
        let missing_bin = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeTaskQueueManage {
                    workspace_id: "personal".into(),
                    action: "enqueue_and_run".into(),
                    task_id: None,
                    task_kind: Some("dev".into()),
                    target_asset_id: Some(converted_pid.clone()),
                    title: Some("Formal task with missing agent".into()),
                    execution_mode: Some("formal".into()),
                    external_agent_bin: Some("nonexistent-fade-agent-xyz".into()),
                },
            )
            .await;
        assert!(!missing_bin.ok);

        let real_git_bin = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeTaskQueueManage {
                    workspace_id: "personal".into(),
                    action: "enqueue_and_run".into(),
                    task_id: None,
                    task_kind: Some("dev".into()),
                    target_asset_id: Some(converted_pid),
                    title: Some("Formal task with real git".into()),
                    execution_mode: Some("formal".into()),
                    external_agent_bin: Some("git".into()),
                },
            )
            .await;
        assert!(!real_git_bin.ok);

        // 9. F01-05: Legacy migration quarantines ambiguous assets instead of dumping them into Personal!
        atomic_write_json(
            &bus.profile.data_dir.join("legacy_profile_assets.json"),
            &json!([
                {"asset_id": "leg_p1", "name": "My Local Demo", "proven_scope": "personal", "path": tmp.join("p1")},
                {"asset_id": "leg_o1", "name": "Org ERP", "proven_scope": "organization", "organization_id": "org_a", "org_instance_id": "inst_a", "path": tmp.join("o1")},
                {"asset_id": "leg_unknown_99", "name": "Mystery Repo", "proven_scope": "ambiguous", "path": tmp.join("u99")}
            ]),
        )
        .unwrap();
        let mig = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeLegacyMigrate {
                    action: "migrate".into(),
                    migration_id: None,
                },
            )
            .await;
        assert!(mig.ok);
        let rep = mig.data.unwrap()["report"].clone();
        assert_eq!(rep["migrated_personal_count"], 1);
        assert_eq!(rep["migrated_org_count"], 1);
        assert_eq!(rep["quarantined_ambiguous_ids"], json!(["leg_unknown_99"]));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn local_start_port_conflict_rejects_bound_port() {
        let tmp = std::env::temp_dir().join(format!("fade-port-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&tmp, Some("port")));
        let reg = bus.load_fade_registry().unwrap();
        let listener = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let now = Utc::now().to_rfc3339();
        let dep = FadeDeployment {
            envelope: FadeAssetEnvelope {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                workspace_type: FadeWorkspaceType::Personal,
                organization_id: None,
                asset_type: FadeAssetType::Deployment,
                asset_id: "fdep_port_check".into(),
                display_name: "port-check@local".into(),
                owner_id: "local_personal".into(),
                created_by: "local_personal".into(),
                policy_version: 1,
                host_id: Some("local".into()),
                remote_only: false,
                export_allowed: true,
                created_at: now.clone(),
                updated_at: now,
            },
            deployment_id: "fdep_port_check".into(),
            app_id: "fapp_port_check".into(),
            release_id: "frel_port_check".into(),
            previous_release_id: None,
            target_host_id: "local".into(),
            host_port: port,
            driver_kind: "docker_compose".into(),
            runtime_state: "stopped".into(),
            business_health_state: "unknown".into(),
            runtime_pid: None,
            access_url: Some(format!("http://127.0.0.1:{port}")),
            container_id: None,
            attached_volume_ids: vec![],
            last_health_checked_at: None,
            last_error: None,
        };
        let err = bus.local_start_port_conflict(&reg, &dep).unwrap_err();
        assert_eq!(err.code, ErrorCode::ResourceBusy);
        drop(listener);
        assert!(bus.local_start_port_conflict(&reg, &dep).is_ok());
        drop(bus);
        let _ = fs::remove_dir_all(tmp);
    }

    #[tokio::test]
    #[ignore = "requires local Docker Engine with docker.io/n8nio/n8n:1.72.1 cached"]
    async fn real_docker_n8n_lifecycle_backup_restore_uninstall() {
        use std::time::Instant;

        struct RealDockerGuard {
            home: PathBuf,
            apps_dir: PathBuf,
            containers: BTreeSet<String>,
            volumes: BTreeSet<String>,
            networks: BTreeSet<String>,
        }

        impl RealDockerGuard {
            fn track_container(&mut self, id: Option<&str>) {
                if let Some(cid) = id.filter(|s| !s.trim().is_empty()) {
                    self.containers.insert(cid.trim().to_string());
                }
            }

            fn track_volumes_from_json(&mut self, arr: Option<&Vec<Value>>) {
                if let Some(items) = arr {
                    for v in items {
                        if let Some(name) = v.as_str().filter(|s| s.starts_with("wpmmcc-")) {
                            self.volumes.insert(name.to_string());
                            if let Some((proj, _)) = name.rsplit_once("_n8n_data") {
                                self.networks.insert(format!("{proj}_default"));
                            }
                        }
                    }
                }
            }

            fn collect_from_home(&mut self) {
                if let Ok(entries) = fs::read_dir(&self.apps_dir) {
                    for entry in entries.flatten() {
                        let ec = entry.path().join("engine-containers.json");
                        if let Ok(raw) = fs::read(&ec)
                            && let Ok(map) = serde_json::from_slice::<BTreeMap<String, String>>(&raw)
                        {
                            for cid in map.values() {
                                self.track_container(Some(cid));
                            }
                        }
                        let wpm = entry.path().join("wpmmcc.json");
                        if let Ok(raw) = fs::read(&wpm)
                            && let Ok(val) = serde_json::from_slice::<Value>(&raw)
                            && let Some(pid) = val["project_id"].as_str()
                        {
                            let project = format!("wpmmcc-{pid}");
                            if let Ok(out) = Command::new("docker")
                                .args(["ps", "-aq", "--filter", &format!("label=com.docker.compose.project={project}")])
                                .output()
                                && out.status.success()
                            {
                                for line in String::from_utf8_lossy(&out.stdout).lines() {
                                    self.track_container(Some(line));
                                }
                            }
                            self.volumes.insert(format!("{project}_n8n_data"));
                            self.networks.insert(format!("{project}_default"));
                        }
                    }
                }
            }
        }

        impl Drop for RealDockerGuard {
            fn drop(&mut self) {
                self.collect_from_home();
                for cid in &self.containers {
                    let _ = Command::new("docker")
                        .args(["rm", "-f", cid])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
                for vol in &self.volumes {
                    let _ = Command::new("docker")
                        .args(["volume", "rm", vol])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
                for net in &self.networks {
                    let _ = Command::new("docker")
                        .args(["network", "rm", net])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
                let _ = fs::remove_dir_all(&self.home);
            }
        }

        let total_start = Instant::now();
        let home = std::env::temp_dir().join(format!("fade-real-docker-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&home).unwrap();
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("real_docker")));
        let mut guard = RealDockerGuard {
            home: home.clone(),
            apps_dir: bus.fade_workspace_dir(PERSONAL_WORKSPACE_ID).join("apps"),
            containers: BTreeSet::new(),
            volumes: BTreeSet::new(),
            networks: BTreeSet::new(),
        };

        // 1. Direct install n8n locally
        let t1 = Instant::now();
        let port1 = pick_free_port();
        let inst = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppInstallDirect {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    template_id: "tpl_official_n8n_workflows".into(),
                    app_name: "Real Docker n8n".into(),
                    target_host_id: "local".into(),
                    host_port: port1,
                    driver_kind: None,
                    allow_try_install_t2: Some(true),
                },
            )
            .await;
        assert!(inst.ok, "step 1 install failed: {:?}", inst.error);
        let inst_data = inst.data.unwrap();
        let app1_id = inst_data["application"]["app_id"].as_str().unwrap().to_string();
        let dep1_id = inst_data["deployment"]["deployment_id"].as_str().unwrap().to_string();
        let cid1 = inst_data["deployment"]["container_id"].as_str().unwrap().to_string();
        guard.track_container(Some(&cid1));
        guard.track_volumes_from_json(inst_data["deployment"]["attached_volume_ids"].as_array());
        assert_eq!(inst_data["deployment"]["runtime_state"], "runtime_running");
        assert_eq!(inst_data["deployment"]["business_health_state"], "business_healthy");
        let inspect = Command::new("docker")
            .args(["inspect", "-f", "{{.Id}}", &cid1])
            .output()
            .expect("docker inspect");
        assert!(inspect.status.success(), "docker inspect failed for {cid1}");
        let full_id = String::from_utf8_lossy(&inspect.stdout).trim().to_string();
        assert!(
            full_id.starts_with(&cid1) || cid1.starts_with(&full_id),
            "container id mismatch: full={full_id}, recorded={cid1}"
        );
        println!("STEP1_INSTALL_OK app={app1_id} dep={dep1_id} port={port1} cid={cid1} elapsed={:.2}s", t1.elapsed().as_secs_f64());

        // 2. FadeAppList live observe healthy
        let t2 = Instant::now();
        let list1 = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppList {
                    workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                },
            )
            .await;
        assert!(list1.ok, "step 2 list failed: {:?}", list1.error);
        let list1_data = list1.data.unwrap();
        let dep1_live = list1_data["deployments"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["deployment_id"] == dep1_id)
            .expect("dep1 in list");
        assert_eq!(dep1_live["runtime_state"], "runtime_running");
        assert_eq!(dep1_live["business_health_state"], "business_healthy");
        println!("STEP2_LIST_HEALTHY_OK elapsed={:.2}s", t2.elapsed().as_secs_f64());

        // 3. External docker stop -> FadeAppList sees stopped -> probe_health persists -> start recovers
        let t3 = Instant::now();
        let stop_status = Command::new("docker")
            .args(["stop", &cid1])
            .status()
            .expect("docker stop");
        assert!(stop_status.success(), "docker stop failed for {cid1}");

        let list_stopped = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppList {
                    workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                },
            )
            .await;
        assert!(list_stopped.ok, "step 3 list after external stop failed: {:?}", list_stopped.error);
        let dep1_stopped = list_stopped.data.unwrap()["deployments"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["deployment_id"] == dep1_id)
            .cloned()
            .expect("dep1 in list after stop");
        assert_eq!(dep1_stopped["runtime_state"], "stopped");

        let probe_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: "probe_health".into(),
                    app_id: app1_id.clone(),
                    deployment_id: Some(dep1_id.clone()),
                    release_id: None,
                    target_host_id: Some("local".into()),
                    host_port: None,
                    driver_kind: None,
                    backup_id: None,
                    delete_volumes: None,
                    delete_project: None,
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(probe_res.ok, "step 3 probe_health failed: {:?}", probe_res.error);
        assert_eq!(probe_res.data.unwrap()["deployment"]["runtime_state"], "stopped");

        let start_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: "start".into(),
                    app_id: app1_id.clone(),
                    deployment_id: Some(dep1_id.clone()),
                    release_id: None,
                    target_host_id: Some("local".into()),
                    host_port: None,
                    driver_kind: None,
                    backup_id: None,
                    delete_volumes: None,
                    delete_project: None,
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(start_res.ok, "step 3 start failed: {:?}", start_res.error);
        let start_dep = start_res.data.unwrap()["deployment"].clone();
        assert_eq!(start_dep["runtime_state"], "runtime_running");
        assert_eq!(start_dep["business_health_state"], "business_healthy");
        guard.track_container(start_dep["container_id"].as_str());
        println!("STEP3_EXTERNAL_STOP_AND_RESTART_OK elapsed={:.2}s", t3.elapsed().as_secs_f64());

        // 4. Backup local app (format_version=1 archive)
        let t4 = Instant::now();
        let backup_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: "backup".into(),
                    app_id: app1_id.clone(),
                    deployment_id: Some(dep1_id.clone()),
                    release_id: None,
                    target_host_id: Some("local".into()),
                    host_port: None,
                    driver_kind: None,
                    backup_id: None,
                    delete_volumes: None,
                    delete_project: None,
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(backup_res.ok, "step 4 backup failed: {:?}", backup_res.error);
        let backup = backup_res.data.unwrap()["backup"].clone();
        assert_eq!(backup["format_version"], 1);
        let backup_id = backup["backup_id"].as_str().unwrap().to_string();
        let archive_path = PathBuf::from(backup["archive_path"].as_str().unwrap());
        let archive_meta = fs::metadata(&archive_path).expect("backup archive exists");
        assert!(archive_meta.is_file() && archive_meta.len() > 0, "backup archive non-empty");
        println!("STEP4_BACKUP_OK backup_id={backup_id} bytes={} elapsed={:.2}s", archive_meta.len(), t4.elapsed().as_secs_f64());

        // 5. Independent restore to a new free port; both restored & original stay healthy
        let t5 = Instant::now();
        let port2 = loop {
            let p = pick_free_port();
            if p != port1 {
                break p;
            }
        };
        let restore_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: "restore".into(),
                    app_id: app1_id.clone(),
                    deployment_id: None,
                    release_id: None,
                    target_host_id: Some("local".into()),
                    host_port: Some(port2),
                    driver_kind: None,
                    backup_id: Some(backup_id.clone()),
                    delete_volumes: None,
                    delete_project: None,
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(restore_res.ok, "step 5 restore failed: {:?}", restore_res.error);
        let restore_data = restore_res.data.unwrap();
        assert_eq!(restore_data["restored"], true);
        assert_eq!(restore_data["independent_target"], true);
        let app2_id = restore_data["application"]["app_id"].as_str().unwrap().to_string();
        let dep2_id = restore_data["deployment"]["deployment_id"].as_str().unwrap().to_string();
        guard.track_container(restore_data["deployment"]["container_id"].as_str());
        guard.track_volumes_from_json(restore_data["deployment"]["attached_volume_ids"].as_array());
        assert_ne!(app1_id, app2_id);

        let list_both = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppList {
                    workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                },
            )
            .await;
        assert!(list_both.ok, "step 5 list both failed: {:?}", list_both.error);
        let both_deps = list_both.data.unwrap()["deployments"].as_array().unwrap().clone();
        for expected_dep in [&dep1_id, &dep2_id] {
            let row = both_deps
                .iter()
                .find(|d| d["deployment_id"] == *expected_dep)
                .unwrap_or_else(|| panic!("missing dep {expected_dep}"));
            guard.track_container(row["container_id"].as_str());
            assert_eq!(row["runtime_state"], "runtime_running", "dep {expected_dep} not running");
            assert_eq!(row["business_health_state"], "business_healthy", "dep {expected_dep} not healthy");
        }
        println!("STEP5_RESTORE_BOTH_HEALTHY_OK app2={app2_id} dep2={dep2_id} port2={port2} elapsed={:.2}s", t5.elapsed().as_secs_f64());

        // 6. Uninstall both apps -> retained_app_data has both & volumes survive
        let t6 = Instant::now();
        for aid in [&app1_id, &app2_id] {
            let uninst = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::FadeAppDeployManage {
                        workspace_id: PERSONAL_WORKSPACE_ID.into(),
                        action: "uninstall".into(),
                        app_id: aid.clone(),
                        deployment_id: None,
                        release_id: None,
                        target_host_id: Some("local".into()),
                        host_port: None,
                        driver_kind: None,
                        backup_id: None,
                        delete_volumes: Some(false),
                        delete_project: Some(false),
                        is_emergency_recovery: None,
                    },
                )
                .await;
            assert!(uninst.ok, "step 6 uninstall {aid} failed: {:?}", uninst.error);
        }

        let list_after = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppList {
                    workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                },
            )
            .await;
        assert!(list_after.ok, "step 6 list after uninstall failed: {:?}", list_after.error);
        let after_data = list_after.data.unwrap();
        assert!(after_data["applications"].as_array().unwrap().is_empty());
        assert!(after_data["deployments"].as_array().unwrap().is_empty());
        let retained = after_data["retained_app_data"].as_array().unwrap();
        assert_eq!(retained.len(), 2, "expected 2 retained_app_data entries");
        for aid in [&app1_id, &app2_id] {
            let entry = retained
                .iter()
                .find(|r| r["app_id"] == *aid)
                .unwrap_or_else(|| panic!("missing retained_app_data for {aid}"));
            let vols = entry["volume_names"].as_array().unwrap();
            assert!(!vols.is_empty(), "retained volumes must not be empty for {aid}");
            guard.track_volumes_from_json(Some(vols));
            for v in vols {
                let vname = v.as_str().unwrap();
                let vinspect = Command::new("docker")
                    .args(["volume", "inspect", vname])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .expect("docker volume inspect");
                assert!(vinspect.success(), "volume {vname} must survive uninstall");
            }
        }
        println!("STEP6_UNINSTALL_RETAINED_OK retained={} elapsed={:.2}s total={:.2}s", retained.len(), t6.elapsed().as_secs_f64(), total_start.elapsed().as_secs_f64());

        drop(bus);
        drop(guard);
    }

    struct RemoteLabConfig {
        host: String,
        ssh_port: u16,
        host_key: String,
        ssh_key_file: PathBuf,
        known_hosts: PathBuf,
        app_port: u16,
        app_public_port: u16,
        restore_port: u16,
        restore_public_port: u16,
    }

    impl RemoteLabConfig {
        fn from_env() -> Self {
            let need = |key: &str| -> String {
                std::env::var(key)
                    .ok()
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| panic!("missing required lab env var: {key}"))
            };
            let need_u16 = |key: &str| -> u16 {
                let raw = need(key);
                raw.parse::<u16>()
                    .unwrap_or_else(|e| panic!("invalid u16 for {key}={raw:?}: {e}"))
            };
            let known_hosts = std::env::var("WPMMCC_LAB_KNOWN_HOSTS")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    let home = std::env::var("HOME").expect("HOME env var for default known_hosts");
                    PathBuf::from(home).join(".ssh/wpmmcc_lab_known_hosts")
                });
            Self {
                host: need("WPMMCC_LAB_HOST"),
                ssh_port: need_u16("WPMMCC_LAB_SSH_PORT"),
                host_key: need("WPMMCC_LAB_HOST_KEY"),
                ssh_key_file: PathBuf::from(need("WPMMCC_LAB_SSH_KEY_FILE")),
                known_hosts,
                app_port: need_u16("WPMMCC_LAB_APP_PORT"),
                app_public_port: need_u16("WPMMCC_LAB_APP_PUBLIC_PORT"),
                restore_port: need_u16("WPMMCC_LAB_RESTORE_PORT"),
                restore_public_port: need_u16("WPMMCC_LAB_RESTORE_PUBLIC_PORT"),
            }
        }
    }

    struct RealRemoteGuard {
        host: String,
        ssh_port: u16,
        ssh_key_file: PathBuf,
        known_hosts: PathBuf,
        home: PathBuf,
        apps_dir: PathBuf,
        app_ids: BTreeSet<String>,
        project_ids: BTreeSet<String>,
        volumes: BTreeSet<String>,
    }

    impl RealRemoteGuard {
        fn new(cfg: &RemoteLabConfig, home: PathBuf, apps_dir: PathBuf) -> Self {
            Self {
                host: cfg.host.clone(),
                ssh_port: cfg.ssh_port,
                ssh_key_file: cfg.ssh_key_file.clone(),
                known_hosts: cfg.known_hosts.clone(),
                home,
                apps_dir,
                app_ids: BTreeSet::new(),
                project_ids: BTreeSet::new(),
                volumes: BTreeSet::new(),
            }
        }

        fn ssh_exec(&self, remote_cmd: &str) -> (bool, String, String) {
            let target = format!("root@{}", self.host);
            let out = Command::new("ssh")
                .args([
                    "-i",
                    self.ssh_key_file.to_string_lossy().as_ref(),
                    "-p",
                    &self.ssh_port.to_string(),
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "StrictHostKeyChecking=yes",
                    "-o",
                    &format!("UserKnownHostsFile={}", self.known_hosts.to_string_lossy()),
                    "-o",
                    "ConnectTimeout=10",
                    &target,
                    remote_cmd,
                ])
                .stdin(Stdio::null())
                .output();
            match out {
                Ok(o) => (
                    o.status.success(),
                    String::from_utf8_lossy(&o.stdout).into_owned(),
                    String::from_utf8_lossy(&o.stderr).into_owned(),
                ),
                Err(e) => (false, String::new(), format!("ssh spawn error: {e}")),
            }
        }

        fn track_app(&mut self, app_id: &str) {
            if !app_id.trim().is_empty() {
                self.app_ids.insert(app_id.trim().to_string());
            }
        }

        fn track_volumes_from_json(&mut self, arr: Option<&Vec<Value>>) {
            if let Some(items) = arr {
                for v in items {
                    if let Some(name) = v.as_str().filter(|s| s.starts_with("wpmmcc-")) {
                        self.volumes.insert(name.to_string());
                    }
                }
            }
        }

        fn collect_from_home(&mut self) {
            if let Ok(entries) = fs::read_dir(&self.apps_dir) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str()
                        && name.starts_with("fapp_")
                    {
                        self.app_ids.insert(name.to_string());
                    }
                    let wpm = entry.path().join("wpmmcc.json");
                    if let Ok(raw) = fs::read(&wpm)
                        && let Ok(val) = serde_json::from_slice::<Value>(&raw)
                        && let Some(pid) = val["project_id"].as_str()
                    {
                        self.project_ids.insert(pid.to_string());
                    }
                }
            }
        }
    }

    impl Drop for RealRemoteGuard {
        fn drop(&mut self) {
            self.collect_from_home();
            let mut cmds = Vec::new();
            for pid in &self.project_ids {
                let project = format!("wpmmcc-{pid}");
                cmds.push(format!(
                    "cids=$(docker ps -aq --filter label=com.docker.compose.project={project}); [ -n \"$cids\" ] && docker rm -f $cids || true"
                ));
                cmds.push(format!(
                    "vols=$(docker volume ls -q --filter label=com.docker.compose.project={project}); [ -n \"$vols\" ] && docker volume rm $vols || true"
                ));
                cmds.push(format!("docker network rm {project}_default 2>/dev/null || true"));
            }
            for vol in &self.volumes {
                cmds.push(format!("docker volume rm {vol} 2>/dev/null || true"));
            }
            for app_id in &self.app_ids {
                if let Ok(root) = remote_app::remote_root(app_id) {
                    cmds.push(format!("rm -rf -- '{root}'"));
                }
            }
            if !cmds.is_empty() {
                let joined = cmds.join("; ");
                let _ = self.ssh_exec(&joined);
            }
            let _ = fs::remove_dir_all(&self.home);
        }
    }

    async fn register_and_probe_lab_target(
        bus: &CommandBus,
        home: &Path,
        target_id: &str,
        cfg: &RemoteLabConfig,
    ) {
        let privkey = fs::read_to_string(&cfg.ssh_key_file)
            .unwrap_or_else(|e| panic!("failed to read ssh key {:?}: {e}", cfg.ssh_key_file));
        let mut port_map = BTreeMap::new();
        port_map.insert(cfg.app_port, cfg.app_public_port);
        port_map.insert(cfg.restore_port, cfg.restore_public_port);
        let upsert = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::RemoteTargetUpsert {
                    target_id: target_id.into(),
                    display_name: format!("Lab {target_id}"),
                    env_tier: "staging".into(),
                    connection_kind: "ssh".into(),
                    host: cfg.host.clone(),
                    mesh_ip: None,
                    port: cfg.ssh_port,
                    os: Some("linux".into()),
                    arch: Some("amd64".into()),
                    ssh_username: Some("root".into()),
                    host_key_sha256: Some(cfg.host_key.clone()),
                    ssh_privkey: Some(privkey),
                    ssh_passphrase: None,
                    ssh_password: None,
                    panel_api_base: None,
                    panel_tls_insecure: false,
                    panel_endpoint_id: None,
                    panel_api_token: None,
                    capabilities: vec!["docker".into()],
                    labels: vec!["lab".into()],
                    public_port_map: Some(port_map),
                },
            )
            .await;
        assert!(upsert.ok, "RemoteTargetUpsert({target_id}) failed: {:?}", upsert.error);

        let probe_proj = home.join(format!("probe-proj-{target_id}"));
        fs::create_dir_all(&probe_proj).unwrap();
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: probe_proj.to_string_lossy().into_owned(),
                    name: format!("Probe {target_id}"),
                    profile: wpmmcc_protocol::ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok, "probe ProjectInit failed: {:?}", init.error);

        let stg_prof = wpmmcc_protocol::RemotePlanProfileDto {
            profile_name: "stg".into(),
            env_tier: "staging".into(),
            strategy: "direct_ssh_container".into(),
            domain: None,
            tls_mode: "none".into(),
            preserve_volumes: true,
            preserve_remote_env: true,
            interconnect: "direct".into(),
            mirror_preset_override: None,
            bindings: vec![wpmmcc_protocol::RemoteServiceBindingDto {
                service_id: "web".into(),
                target_id: target_id.into(),
                runtime_mode: "docker_compose".into(),
                panel_driver: None,
                domain: None,
                public_route: None,
                tls_mode: None,
                expose_policy: "direct".into(),
                depends_on: vec![],
                cross_node_env_map: BTreeMap::new(),
            }],
            cluster_spec: None,
        };
        let apply = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&probe_proj),
                CommandRequest::RemotePlanApply {
                    proposal_id: None,
                    expected_revision: None,
                    plan_profile: Some(stg_prof),
                    activate_profile: Some("stg".into()),
                },
            )
            .await;
        assert!(apply.ok, "probe RemotePlanApply failed: {:?}", apply.error);

        let probe = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&probe_proj),
                CommandRequest::RemoteProbe {
                    profile_name: Some("stg".into()),
                },
            )
            .await;
        assert!(probe.ok, "RemoteProbe({target_id}) failed: {:?}", probe.error);
        let probe_data = probe.data.unwrap();
        let node = probe_data["nodes"]
            .as_array()
            .and_then(|arr| arr.iter().find(|n| n["target_id"] == target_id))
            .unwrap_or_else(|| panic!("missing probe node for {target_id} in {probe_data}"));
        assert_eq!(node["reachable"], true, "node not reachable: {node}");
        assert_eq!(node["host_key_trusted"], true, "host_key_trusted false: {node}");
        assert_eq!(node["docker_installed"], true, "docker_installed false: {node}");
        assert_eq!(node["compose_v2"], true, "compose_v2 false: {node}");
    }

    async fn check_public_n8n_healthz(base_url: &str) -> Result<(), String> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(6))
            .build()
            .map_err(|e| format!("reqwest build: {e}"))?;
        let resp = client
            .get(format!("{base_url}/healthz"))
            .send()
            .await
            .map_err(|e| format!("http get: {e}"))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("json parse (status={status}): {e}"))?;
        if status.is_success() && body["status"] == "ok" {
            Ok(())
        } else {
            Err(format!("unexpected status={status} body={body}"))
        }
    }

    async fn check_public_wordpress_login(base_url: &str) -> Result<String, String> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .build()
            .map_err(|e| format!("reqwest build: {e}"))?;
        let resp = client
            .get(format!("{base_url}/wp-login.php"))
            .send()
            .await
            .map_err(|e| format!("http get: {e}"))?;
        let status = resp.status();
        if status.is_redirection() {
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            if loc.contains("/wp-admin/install.php") {
                return Ok(format!("redirect:{loc}"));
            }
            return Err(format!("unexpected redirect status={status} location={loc}"));
        }
        let text = resp.text().await.map_err(|e| format!("body read: {e}"))?;
        if status.is_success() && text.contains("wp-login.php") && text.contains("loginform") {
            Ok(format!("http:{status}"))
        } else {
            Err(format!("unexpected status={status} len={}", text.len()))
        }
    }

    #[tokio::test]
    #[ignore = "requires env vars for live remote SSH Docker host (lab-s6)"]
    async fn real_remote_n8n_deploy_backup_restore_uninstall() {
        use std::time::Instant;

        let total_start = Instant::now();
        let cfg = RemoteLabConfig::from_env();
        let target_id = "lab-s6";
        let home = std::env::temp_dir().join(format!("fade-real-remote-n8n-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&home).unwrap();
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("real_remote")));
        let apps_dir = bus.fade_workspace_dir(PERSONAL_WORKSPACE_ID).join("apps");
        let mut guard = RealRemoteGuard::new(&cfg, home.clone(), apps_dir);

        // 0. Register & probe lab-s6
        let t0 = Instant::now();
        register_and_probe_lab_target(&bus, &home, target_id, &cfg).await;
        println!("STEP0_PROBE_OK target={target_id} elapsed={:.2}s", t0.elapsed().as_secs_f64());

        // 1. Direct install n8n on lab-s6
        let t1 = Instant::now();
        let expected_url1 = format!("http://{}:{}", cfg.host, cfg.app_public_port);
        let inst = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppInstallDirect {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    template_id: "tpl_official_n8n_workflows".into(),
                    app_name: "Real Remote n8n".into(),
                    target_host_id: target_id.into(),
                    host_port: cfg.app_port,
                    driver_kind: None,
                    allow_try_install_t2: Some(true),
                },
            )
            .await;
        assert!(inst.ok, "step 1 remote n8n install failed: {:?}", inst.error);
        let inst_data = inst.data.unwrap();
        let app1_id = inst_data["application"]["app_id"].as_str().unwrap().to_string();
        let dep1_id = inst_data["deployment"]["deployment_id"].as_str().unwrap().to_string();
        guard.track_app(&app1_id);
        guard.track_volumes_from_json(inst_data["deployment"]["attached_volume_ids"].as_array());
        assert_eq!(inst_data["deployment"]["runtime_state"], "runtime_running");
        assert_eq!(inst_data["deployment"]["business_health_state"], "business_healthy");
        assert_eq!(inst_data["deployment"]["access_url"].as_str(), Some(expected_url1.as_str()));
        check_public_n8n_healthz(&expected_url1)
            .await
            .expect("independent public /healthz check failed after install");
        println!(
            "STEP1_INSTALL_OK app={app1_id} dep={dep1_id} url={expected_url1} elapsed={:.2}s",
            t1.elapsed().as_secs_f64()
        );

        // 2. FadeAppList shows running and healthy
        let t2 = Instant::now();
        let list1 = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppList {
                    workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                },
            )
            .await;
        assert!(list1.ok, "step 2 list failed: {:?}", list1.error);
        let dep1_row = list1.data.unwrap()["deployments"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["deployment_id"] == dep1_id)
            .cloned()
            .expect("dep1 in FadeAppList");
        assert_eq!(dep1_row["runtime_state"], "runtime_running");
        assert_eq!(dep1_row["business_health_state"], "business_healthy");
        assert_eq!(dep1_row["access_url"].as_str(), Some(expected_url1.as_str()));
        println!("STEP2_LIST_HEALTHY_OK elapsed={:.2}s", t2.elapsed().as_secs_f64());

        // 3. Stop -> /healthz fails; Start -> healthy again
        let t3 = Instant::now();
        let stop_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: "stop".into(),
                    app_id: app1_id.clone(),
                    deployment_id: Some(dep1_id.clone()),
                    release_id: None,
                    target_host_id: Some(target_id.into()),
                    host_port: None,
                    driver_kind: None,
                    backup_id: None,
                    delete_volumes: None,
                    delete_project: None,
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(stop_res.ok, "step 3 stop failed: {:?}", stop_res.error);
        assert!(
            check_public_n8n_healthz(&expected_url1).await.is_err(),
            "/healthz must fail after stop"
        );

        let start_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: "start".into(),
                    app_id: app1_id.clone(),
                    deployment_id: Some(dep1_id.clone()),
                    release_id: None,
                    target_host_id: Some(target_id.into()),
                    host_port: None,
                    driver_kind: None,
                    backup_id: None,
                    delete_volumes: None,
                    delete_project: None,
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(start_res.ok, "step 3 start failed: {:?}", start_res.error);
        let start_dep = start_res.data.unwrap()["deployment"].clone();
        assert_eq!(start_dep["runtime_state"], "runtime_running");
        assert_eq!(start_dep["business_health_state"], "business_healthy");
        check_public_n8n_healthz(&expected_url1)
            .await
            .expect("public /healthz failed after start");
        println!("STEP3_STOP_START_OK elapsed={:.2}s", t3.elapsed().as_secs_f64());

        // 4. Backup remote app
        let t4 = Instant::now();
        let backup_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: "backup".into(),
                    app_id: app1_id.clone(),
                    deployment_id: Some(dep1_id.clone()),
                    release_id: None,
                    target_host_id: Some(target_id.into()),
                    host_port: None,
                    driver_kind: None,
                    backup_id: None,
                    delete_volumes: None,
                    delete_project: None,
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(backup_res.ok, "step 4 remote backup failed: {:?}", backup_res.error);
        let backup = backup_res.data.unwrap()["backup"].clone();
        assert_eq!(backup["format_version"], 1);
        assert_eq!(backup["source_host_id"], target_id);
        let backup_id = backup["backup_id"].as_str().unwrap().to_string();
        let archive_path = PathBuf::from(backup["archive_path"].as_str().unwrap());
        let archive_meta = fs::metadata(&archive_path).expect("remote backup archive exists");
        assert!(archive_meta.is_file() && archive_meta.len() > 0, "backup archive empty");
        println!(
            "STEP4_BACKUP_OK backup_id={backup_id} bytes={} elapsed={:.2}s",
            archive_meta.len(),
            t4.elapsed().as_secs_f64()
        );

        // 5. Independent restore to restore_port on lab-s6; both public URLs healthy
        let t5 = Instant::now();
        let expected_url2 = format!("http://{}:{}", cfg.host, cfg.restore_public_port);
        let restore_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: "restore".into(),
                    app_id: app1_id.clone(),
                    deployment_id: None,
                    release_id: None,
                    target_host_id: Some(target_id.into()),
                    host_port: Some(cfg.restore_port),
                    driver_kind: None,
                    backup_id: Some(backup_id.clone()),
                    delete_volumes: None,
                    delete_project: None,
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(restore_res.ok, "step 5 remote restore failed: {:?}", restore_res.error);
        let restore_data = restore_res.data.unwrap();
        assert_eq!(restore_data["restored"], true);
        assert_eq!(restore_data["independent_target"], true);
        let app2_id = restore_data["application"]["app_id"].as_str().unwrap().to_string();
        let dep2_id = restore_data["deployment"]["deployment_id"].as_str().unwrap().to_string();
        guard.track_app(&app2_id);
        guard.track_volumes_from_json(restore_data["deployment"]["attached_volume_ids"].as_array());
        assert_ne!(app1_id, app2_id);
        assert_eq!(restore_data["deployment"]["access_url"].as_str(), Some(expected_url2.as_str()));
        check_public_n8n_healthz(&expected_url1)
            .await
            .expect("original public /healthz failed after restore");
        check_public_n8n_healthz(&expected_url2)
            .await
            .expect("restored public /healthz failed after restore");
        println!(
            "STEP5_RESTORE_BOTH_HEALTHY_OK app2={app2_id} dep2={dep2_id} url2={expected_url2} elapsed={:.2}s",
            t5.elapsed().as_secs_f64()
        );

        // Collect project IDs and volume names before uninstall for SSH verification
        guard.collect_from_home();
        let tracked_projects: Vec<String> = guard.project_ids.iter().cloned().collect();
        let tracked_volumes: Vec<String> = guard.volumes.iter().cloned().collect();

        // 6. Uninstall both apps & inspect remote state via SSH
        let t6 = Instant::now();
        for aid in [&app1_id, &app2_id] {
            let uninst = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::FadeAppDeployManage {
                        workspace_id: PERSONAL_WORKSPACE_ID.into(),
                        action: "uninstall".into(),
                        app_id: aid.clone(),
                        deployment_id: None,
                        release_id: None,
                        target_host_id: Some(target_id.into()),
                        host_port: None,
                        driver_kind: None,
                        backup_id: None,
                        delete_volumes: Some(false),
                        delete_project: Some(false),
                        is_emergency_recovery: None,
                    },
                )
                .await;
            assert!(uninst.ok, "step 6 uninstall {aid} failed: {:?}", uninst.error);
        }
        for pid in &tracked_projects {
            let (ok, stdout, stderr) = guard.ssh_exec(&format!(
                "docker ps -aq --filter label=com.docker.compose.project=wpmmcc-{pid}"
            ));
            assert!(ok, "ssh docker ps failed: {stderr}");
            assert!(
                stdout.trim().is_empty(),
                "containers remained after uninstall for wpmmcc-{pid}: {stdout}"
            );
        }
        let mut retained_remote_vols = 0usize;
        let mut removed_remote_vols = 0usize;
        for vol in &tracked_volumes {
            let (ok, _, _) = guard.ssh_exec(&format!("docker volume inspect '{vol}' >/dev/null 2>&1"));
            if ok {
                retained_remote_vols += 1;
            } else {
                removed_remote_vols += 1;
            }
        }
        let list_after = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppList {
                    workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                },
            )
            .await;
        assert!(list_after.ok, "list after uninstall failed: {:?}", list_after.error);
        let after_data = list_after.data.unwrap();
        let retained_entries = after_data["retained_app_data"].as_array().map(|a| a.len()).unwrap_or(0);
        assert!(after_data["applications"].as_array().unwrap().is_empty());
        assert!(after_data["deployments"].as_array().unwrap().is_empty());
        println!(
            "STEP6_UNINSTALL_OK containers_remaining=0 remote_volumes_retained={retained_remote_vols} remote_volumes_removed={removed_remote_vols} retained_app_data_entries={retained_entries} elapsed={:.2}s",
            t6.elapsed().as_secs_f64()
        );

        // 7. Negative check: unreachable lab-dead (SSH port 1) must fail and NOT fall back locally
        let t7 = Instant::now();
        let privkey = fs::read_to_string(&cfg.ssh_key_file).unwrap();
        let dead_upsert = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::RemoteTargetUpsert {
                    target_id: "lab-dead".into(),
                    display_name: "Lab Dead".into(),
                    env_tier: "staging".into(),
                    connection_kind: "ssh".into(),
                    host: cfg.host.clone(),
                    mesh_ip: None,
                    port: 1,
                    os: Some("linux".into()),
                    arch: Some("amd64".into()),
                    ssh_username: Some("root".into()),
                    host_key_sha256: Some(cfg.host_key.clone()),
                    ssh_privkey: Some(privkey),
                    ssh_passphrase: None,
                    ssh_password: None,
                    panel_api_base: None,
                    panel_tls_insecure: false,
                    panel_endpoint_id: None,
                    panel_api_token: None,
                    capabilities: vec!["docker".into()],
                    labels: vec![],
                    public_port_map: None,
                },
            )
            .await;
        assert!(dead_upsert.ok, "lab-dead upsert failed: {:?}", dead_upsert.error);

        let local_ps_before = Command::new("docker")
            .args(["ps", "-aq"])
            .stdin(Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());

        let dead_inst = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppInstallDirect {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    template_id: "tpl_official_n8n_workflows".into(),
                    app_name: "Should Fail Dead".into(),
                    target_host_id: "lab-dead".into(),
                    host_port: cfg.app_port,
                    driver_kind: None,
                    allow_try_install_t2: Some(true),
                },
            )
            .await;
        assert!(!dead_inst.ok, "install to lab-dead must fail, got: {:?}", dead_inst.data);

        let list_dead = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppList {
                    workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                },
            )
            .await;
        assert!(list_dead.ok);
        let dead_data = list_dead.data.unwrap();
        assert!(dead_data["applications"].as_array().unwrap().is_empty(), "lab-dead created app record!");
        assert!(dead_data["deployments"].as_array().unwrap().is_empty(), "lab-dead created deployment!");

        if let Some(before) = local_ps_before {
            let after = Command::new("docker")
                .args(["ps", "-aq"])
                .stdin(Stdio::null())
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default();
            assert_eq!(before, after, "lab-dead failure must not create any local container");
        }
        println!(
            "STEP7_NEGATIVE_NO_FALLBACK_OK err={:?} elapsed={:.2}s total={:.2}s",
            dead_inst.error.as_ref().map(|e| &e.code),
            t7.elapsed().as_secs_f64(),
            total_start.elapsed().as_secs_f64()
        );

        drop(bus);
        drop(guard);
    }

    #[tokio::test]
    #[ignore = "requires env vars for live remote SSH Docker host (lab-s9)"]
    async fn real_remote_wordpress_deploy_backup_restore() {
        use std::time::Instant;

        let total_start = Instant::now();
        let cfg = RemoteLabConfig::from_env();
        let target_id = "lab-s9";
        let home = std::env::temp_dir().join(format!("fade-real-remote-wp-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&home).unwrap();
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("real_remote")));
        let apps_dir = bus.fade_workspace_dir(PERSONAL_WORKSPACE_ID).join("apps");
        let mut guard = RealRemoteGuard::new(&cfg, home.clone(), apps_dir);

        // 0. Register & probe lab-s9
        let t0 = Instant::now();
        register_and_probe_lab_target(&bus, &home, target_id, &cfg).await;
        println!("STEP0_WP_PROBE_OK target={target_id} elapsed={:.2}s", t0.elapsed().as_secs_f64());

        // 1. Direct install WordPress on lab-s9
        let t1 = Instant::now();
        let expected_url1 = format!("http://{}:{}", cfg.host, cfg.app_public_port);
        let inst = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppInstallDirect {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    template_id: "tpl_official_wordpress_site".into(),
                    app_name: "Real Remote WordPress".into(),
                    target_host_id: target_id.into(),
                    host_port: cfg.app_port,
                    driver_kind: None,
                    allow_try_install_t2: Some(true),
                },
            )
            .await;
        assert!(inst.ok, "step 1 remote WordPress install failed: {:?}", inst.error);
        let inst_data = inst.data.unwrap();
        let app1_id = inst_data["application"]["app_id"].as_str().unwrap().to_string();
        let dep1_id = inst_data["deployment"]["deployment_id"].as_str().unwrap().to_string();
        let wp_cid1 = inst_data["deployment"]["container_id"].as_str().unwrap().to_string();
        guard.track_app(&app1_id);
        guard.track_volumes_from_json(inst_data["deployment"]["attached_volume_ids"].as_array());
        assert_eq!(inst_data["deployment"]["runtime_state"], "runtime_running");
        assert_eq!(inst_data["deployment"]["business_health_state"], "business_healthy");
        assert_eq!(inst_data["deployment"]["access_url"].as_str(), Some(expected_url1.as_str()));
        let wp_probe1 = check_public_wordpress_login(&expected_url1)
            .await
            .expect("independent public WordPress /wp-login.php check failed");
        println!(
            "STEP1_WP_INSTALL_OK app={app1_id} dep={dep1_id} url={expected_url1} probe={wp_probe1} elapsed={:.2}s",
            t1.elapsed().as_secs_f64()
        );

        // Write sentinels inside WordPress container: one in named volume (wp_content), one in bind-mount (plugins)
        let (s_ok, _, s_err) = guard.ssh_exec(&format!(
            "docker exec '{wp_cid1}' sh -c 'printf vol-sentinel-ok > /var/www/html/wp-content/wpmmcc-vol-sentinel.txt && printf bind-sentinel-ok > /var/www/html/wp-content/plugins/wpmmcc-bind-sentinel.txt'"
        ));
        assert!(s_ok, "failed to write WordPress sentinels: {s_err}");

        // 2. Backup remote WordPress
        let t2 = Instant::now();
        let backup_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: "backup".into(),
                    app_id: app1_id.clone(),
                    deployment_id: Some(dep1_id.clone()),
                    release_id: None,
                    target_host_id: Some(target_id.into()),
                    host_port: None,
                    driver_kind: None,
                    backup_id: None,
                    delete_volumes: None,
                    delete_project: None,
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(backup_res.ok, "step 2 remote WordPress backup failed: {:?}", backup_res.error);
        let backup = backup_res.data.unwrap()["backup"].clone();
        assert_eq!(backup["format_version"], 1);
        assert_eq!(backup["source_host_id"], target_id);
        let backup_id = backup["backup_id"].as_str().unwrap().to_string();
        let archive_path = PathBuf::from(backup["archive_path"].as_str().unwrap());
        let archive_meta = fs::metadata(&archive_path).expect("WordPress backup archive exists");
        assert!(archive_meta.is_file() && archive_meta.len() > 0, "WordPress backup archive empty");
        println!(
            "STEP2_WP_BACKUP_OK backup_id={backup_id} bytes={} elapsed={:.2}s",
            archive_meta.len(),
            t2.elapsed().as_secs_f64()
        );

        // 3. Independent restore to restore_port on lab-s9
        let t3 = Instant::now();
        let expected_url2 = format!("http://{}:{}", cfg.host, cfg.restore_public_port);
        let restore_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: "restore".into(),
                    app_id: app1_id.clone(),
                    deployment_id: None,
                    release_id: None,
                    target_host_id: Some(target_id.into()),
                    host_port: Some(cfg.restore_port),
                    driver_kind: None,
                    backup_id: Some(backup_id.clone()),
                    delete_volumes: None,
                    delete_project: None,
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(restore_res.ok, "step 3 remote WordPress restore failed: {:?}", restore_res.error);
        let restore_data = restore_res.data.unwrap();
        let app2_id = restore_data["application"]["app_id"].as_str().unwrap().to_string();
        let dep2_id = restore_data["deployment"]["deployment_id"].as_str().unwrap().to_string();
        let wp_cid2 = restore_data["deployment"]["container_id"].as_str().unwrap().to_string();
        guard.track_app(&app2_id);
        guard.track_volumes_from_json(restore_data["deployment"]["attached_volume_ids"].as_array());
        assert_eq!(restore_data["deployment"]["access_url"].as_str(), Some(expected_url2.as_str()));
        let wp_probe1_after = check_public_wordpress_login(&expected_url1)
            .await
            .expect("original WordPress failed after restore");
        let wp_probe2 = check_public_wordpress_login(&expected_url2)
            .await
            .expect("restored WordPress failed after restore");

        // Inspect named-volume sentinel vs bind-mount sentinel on restored container
        let (vol_ok, vol_out, _) = guard.ssh_exec(&format!(
            "docker exec '{wp_cid2}' cat /var/www/html/wp-content/wpmmcc-vol-sentinel.txt 2>/dev/null"
        ));
        let (bind_ok, bind_out, _) = guard.ssh_exec(&format!(
            "docker exec '{wp_cid2}' cat /var/www/html/wp-content/plugins/wpmmcc-bind-sentinel.txt 2>/dev/null"
        ));
        let vol_preserved = vol_ok && vol_out.trim() == "vol-sentinel-ok";
        let bind_preserved = bind_ok && bind_out.trim() == "bind-sentinel-ok";
        assert!(vol_preserved, "named volume wp_content sentinel was not restored (ok={vol_ok}, out={vol_out:?})");
        assert!(bind_preserved, "remote WordPress bind-mount wp-content/plugins sentinel was not restored (ok={bind_ok}, out={bind_out:?})");
        println!(
            "STEP3_WP_RESTORE_OK app2={app2_id} dep2={dep2_id} url2={expected_url2} orig={wp_probe1_after} restored={wp_probe2} vol_sentinel_preserved={vol_preserved} bind_mount_sentinel_preserved={bind_preserved} elapsed={:.2}s",
            t3.elapsed().as_secs_f64()
        );

        // 4. Uninstall both & inspect remote state via SSH
        guard.collect_from_home();
        let tracked_projects: Vec<String> = guard.project_ids.iter().cloned().collect();
        let tracked_volumes: Vec<String> = guard.volumes.iter().cloned().collect();
        let t4 = Instant::now();
        for aid in [&app1_id, &app2_id] {
            let uninst = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::FadeAppDeployManage {
                        workspace_id: PERSONAL_WORKSPACE_ID.into(),
                        action: "uninstall".into(),
                        app_id: aid.clone(),
                        deployment_id: None,
                        release_id: None,
                        target_host_id: Some(target_id.into()),
                        host_port: None,
                        driver_kind: None,
                        backup_id: None,
                        delete_volumes: Some(false),
                        delete_project: Some(false),
                        is_emergency_recovery: None,
                    },
                )
                .await;
            assert!(uninst.ok, "step 4 WordPress uninstall {aid} failed: {:?}", uninst.error);
        }
        for pid in &tracked_projects {
            let (ok, stdout, stderr) = guard.ssh_exec(&format!(
                "docker ps -aq --filter label=com.docker.compose.project=wpmmcc-{pid}"
            ));
            assert!(ok, "ssh docker ps failed: {stderr}");
            assert!(
                stdout.trim().is_empty(),
                "WordPress containers remained after uninstall for wpmmcc-{pid}: {stdout}"
            );
        }
        let mut retained_remote_vols = 0usize;
        let mut removed_remote_vols = 0usize;
        for vol in &tracked_volumes {
            let (ok, _, _) = guard.ssh_exec(&format!("docker volume inspect '{vol}' >/dev/null 2>&1"));
            if ok {
                retained_remote_vols += 1;
            } else {
                removed_remote_vols += 1;
            }
        }
        println!(
            "STEP4_WP_UNINSTALL_OK containers_remaining=0 remote_volumes_retained={retained_remote_vols} remote_volumes_removed={removed_remote_vols} elapsed={:.2}s total={:.2}s",
            t4.elapsed().as_secs_f64(),
            total_start.elapsed().as_secs_f64()
        );

        // 5. R09 Standalone restore AFTER uninstalling source application
        let t5 = Instant::now();
        let post_uninstall_restore = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: "restore".into(),
                    app_id: app1_id.clone(),
                    deployment_id: None,
                    release_id: None,
                    target_host_id: Some(target_id.into()),
                    host_port: Some(cfg.app_port),
                    driver_kind: None,
                    backup_id: Some(backup_id.clone()),
                    delete_volumes: None,
                    delete_project: None,
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(
            post_uninstall_restore.ok,
            "step 5 R09 standalone post-uninstall restore failed: {:?}",
            post_uninstall_restore.error
        );
        let r5_data = post_uninstall_restore.data.unwrap();
        let app3_id = r5_data["application"]["app_id"].as_str().unwrap().to_string();
        let wp_cid3 = r5_data["deployment"]["container_id"].as_str().unwrap().to_string();
        guard.track_app(&app3_id);
        guard.track_volumes_from_json(r5_data["deployment"]["attached_volume_ids"].as_array());
        let wp_probe3 = check_public_wordpress_login(&expected_url1)
            .await
            .expect("R09 standalone restored WordPress failed");
        let (vol3_ok, vol3_out, _) = guard.ssh_exec(&format!(
            "docker exec '{wp_cid3}' cat /var/www/html/wp-content/wpmmcc-vol-sentinel.txt 2>/dev/null"
        ));
        let (bind3_ok, bind3_out, _) = guard.ssh_exec(&format!(
            "docker exec '{wp_cid3}' cat /var/www/html/wp-content/plugins/wpmmcc-bind-sentinel.txt 2>/dev/null"
        ));
        assert!(vol3_ok && vol3_out.trim() == "vol-sentinel-ok");
        assert!(bind3_ok && bind3_out.trim() == "bind-sentinel-ok");
        println!(
            "STEP5_R09_POST_UNINSTALL_RESTORE_OK app3={app3_id} probe={wp_probe3} elapsed={:.2}s",
            t5.elapsed().as_secs_f64()
        );
        let uninst3 = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: "uninstall".into(),
                    app_id: app3_id.clone(),
                    deployment_id: None,
                    release_id: None,
                    target_host_id: Some(target_id.into()),
                    host_port: None,
                    driver_kind: None,
                    backup_id: None,
                    delete_volumes: Some(false),
                    delete_project: Some(false),
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(uninst3.ok, "step 5 uninstall app3 failed: {:?}", uninst3.error);
        guard.collect_from_home();

        drop(bus);
        drop(guard);
    }

    #[tokio::test]
    #[ignore = "requires local Docker Engine and live lab-s6 SSH host"]
    async fn real_r07_local_wordpress_and_r10_bidirectional_cutover() {
        use std::time::Instant;

        let t_all = Instant::now();
        let s6_pub: u16 = std::env::var("WPMMCC_LAB_S6_PUBLIC_PORT").expect("WPMMCC_LAB_S6_PUBLIC_PORT").parse().unwrap();
        let cfg_s6 = RemoteLabConfig {
            host: std::env::var("WPMMCC_LAB_HOST").expect("WPMMCC_LAB_HOST"),
            ssh_port: std::env::var("WPMMCC_LAB_S6_SSH_PORT").expect("WPMMCC_LAB_S6_SSH_PORT").parse().unwrap(),
            host_key: std::env::var("WPMMCC_LAB_S6_HOST_KEY").expect("WPMMCC_LAB_S6_HOST_KEY"),
            ssh_key_file: PathBuf::from(std::env::var("WPMMCC_LAB_SSH_KEY_FILE").expect("WPMMCC_LAB_SSH_KEY_FILE")),
            known_hosts: PathBuf::from(
                std::env::var("WPMMCC_LAB_KNOWN_HOSTS")
                    .unwrap_or_else(|_| format!("{}/.ssh/wpmmcc_lab_known_hosts", std::env::var("HOME").unwrap())),
            ),
            app_port: 25080,
            app_public_port: s6_pub,
            restore_port: 25080,
            restore_public_port: s6_pub,
        };

        let home = PathBuf::from(std::env::var("HOME").unwrap())
            .join(".wpmmcc-live-test-tmp")
            .join(format!("fade-r10-live-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&home).unwrap();
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("r10_live")));
        let apps_dir = bus.fade_workspace_dir(PERSONAL_WORKSPACE_ID).join("apps");
        let mut guard_s6 = RealRemoteGuard::new(&cfg_s6, home.clone(), apps_dir.clone());

        register_and_probe_lab_target(&bus, &home, "lab-s6", &cfg_s6).await;

        let pick_free_port = || -> u16 {
            let l = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let local_port1 = pick_free_port();
        let local_port2 = pick_free_port();

        // 1. R07 Local WordPress install
        let inst = Box::pin(bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppInstallDirect {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                template_id: "tpl_official_wordpress_site".into(),
                app_name: "R07 Local WordPress".into(),
                target_host_id: "local".into(),
                host_port: local_port1,
                driver_kind: None,
                allow_try_install_t2: Some(true),
            },
        ))
        .await;
        assert!(inst.ok, "R07 local WordPress install failed: {:?}", inst.error);
        let inst_data = inst.data.unwrap();
        let app_id = inst_data["application"]["app_id"].as_str().unwrap().to_string();
        let dep_local = inst_data["deployment"]["deployment_id"].as_str().unwrap().to_string();
        let local_cid = inst_data["deployment"]["container_id"].as_str().unwrap().to_string();
        guard_s6.track_app(&app_id);
        check_public_wordpress_login(&format!("http://127.0.0.1:{local_port1}"))
            .await
            .expect("R07 local WordPress HTTP probe failed");

        // Write sentinel inside local WordPress named volume and bind-mounted plugins dir
        let s_out = Command::new("docker")
            .args([
                "exec",
                &local_cid,
                "sh",
                "-c",
                "printf r10-cutover-sentinel > /var/www/html/wp-content/wpmmcc-r10.txt && printf r09-bind-sentinel > /var/www/html/wp-content/plugins/wpmmcc-bind-sentinel.txt",
            ])
            .output()
            .unwrap();
        assert!(s_out.status.success(), "local sentinel write failed");

        // Register a TunnelDomainRoute pointing at the local WP container so cutover updates it atomically
        let store_dir = bus.v2_store_dir_for_ws(PERSONAL_WORKSPACE_ID).unwrap();
        let routes = vec![wpmmcc_protocol::TunnelDomainRoute {
            route_id: "tun_r10_wp".into(),
            project_id: app_id.clone(),
            env_stage: "prod".into(),
            container_id: Some(local_cid.clone()),
            public_hostname: "wp-r10.example.invalid".into(),
            local_target_url: format!("http://127.0.0.1:{local_port1}"),
            enabled: true,
            status: "configured_awaiting_cf_token".into(),
            updated_at: Utc::now().to_rfc3339(),
        }];
        atomic_write_bytes(
            &store_dir.join("tunnel-routes.json"),
            &serde_json::to_vec_pretty(&routes).unwrap(),
        )
        .unwrap();
        let mut ctrs = load_container_records(&store_dir.join("containers.json")).unwrap();
        for row in &mut ctrs {
            if row.container_id == local_cid {
                row.tunnel_domain = Some("wp-r10.example.invalid".into());
            }
        }
        atomic_write_bytes(
            &store_dir.join("containers.json"),
            &serde_json::to_vec_pretty(&ctrs).unwrap(),
        )
        .unwrap();
        println!("STEP1_R07_LOCAL_WP_OK app={app_id} port={local_port1}");

        // 2. R10 local -> lab-s6
        let m1 = Box::pin(bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                action: "migrate".into(),
                app_id: app_id.clone(),
                deployment_id: Some(dep_local.clone()),
                release_id: None,
                target_host_id: Some("lab-s6".into()),
                host_port: Some(cfg_s6.app_port),
                driver_kind: None,
                backup_id: None,
                delete_volumes: None,
                delete_project: None,
                is_emergency_recovery: None,
            },
        ))
        .await;
        assert!(m1.ok, "R10 local->s6 migrate failed: {:?}", m1.error);
        let m1_data = m1.data.unwrap();
        assert_eq!(m1_data["routes_switched"], 1);
        let dep_s6 = m1_data["deployment"]["deployment_id"].as_str().unwrap().to_string();
        let cid_s6 = m1_data["deployment"]["container_id"].as_str().unwrap().to_string();
        let url_s6 = format!("http://{}:{}", cfg_s6.host, cfg_s6.app_public_port);
        assert_eq!(m1_data["deployment"]["access_url"].as_str(), Some(url_s6.as_str()));
        guard_s6.track_volumes_from_json(m1_data["deployment"]["attached_volume_ids"].as_array());
        let saved_routes: Vec<wpmmcc_protocol::TunnelDomainRoute> =
            serde_json::from_slice(&fs::read(store_dir.join("tunnel-routes.json")).unwrap()).unwrap();
        assert_eq!(saved_routes[0].local_target_url, url_s6);
        check_public_wordpress_login(&url_s6).await.expect("s6 WordPress failed");

        // Edit bind-mounted plugin on s6 directly (R09 remote bind-mount edit!) and verify both sentinels
        let (s6_edit_ok, _, s6_edit_err) = guard_s6.ssh_exec(&format!(
            "docker exec '{cid_s6}' sh -c 'printf r09-remote-bind-edited > /var/www/html/wp-content/plugins/wpmmcc-bind-sentinel.txt'"
        ));
        assert!(s6_edit_ok, "remote bind sentinel edit on s6 failed: {s6_edit_err}");
        println!("STEP2_R10_LOCAL_TO_S6_OK dep={dep_s6} url={url_s6}");

        // 3. R10 lab-s6 -> local (remote -> local bidirectional migration!)
        let m2 = Box::pin(bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                action: "migrate".into(),
                app_id: app_id.clone(),
                deployment_id: Some(dep_s6.clone()),
                release_id: None,
                target_host_id: Some("local".into()),
                host_port: Some(local_port2),
                driver_kind: None,
                backup_id: None,
                delete_volumes: None,
                delete_project: None,
                is_emergency_recovery: None,
            },
        ))
        .await;
        assert!(m2.ok, "R10 s6->local migrate failed: {:?}", m2.error);
        let m2_data = m2.data.unwrap();
        assert_eq!(m2_data["routes_switched"], 1);
        let dep_local2 = m2_data["deployment"]["deployment_id"].as_str().unwrap().to_string();
        let cid_local2 = m2_data["deployment"]["container_id"].as_str().unwrap().to_string();
        let url_local2 = format!("http://127.0.0.1:{local_port2}");
        let saved_routes2: Vec<wpmmcc_protocol::TunnelDomainRoute> =
            serde_json::from_slice(&fs::read(store_dir.join("tunnel-routes.json")).unwrap()).unwrap();
        assert_eq!(saved_routes2[0].local_target_url, url_local2);
        check_public_wordpress_login(&url_local2).await.expect("local2 WordPress failed");
        let sent_out = Command::new("docker")
            .args(["exec", &cid_local2, "cat", "/var/www/html/wp-content/wpmmcc-r10.txt"])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&sent_out.stdout).trim(), "r10-cutover-sentinel");
        let bind_local_out = Command::new("docker")
            .args(["exec", &cid_local2, "cat", "/var/www/html/wp-content/plugins/wpmmcc-bind-sentinel.txt"])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&bind_local_out.stdout).trim(),
            "r09-remote-bind-edited",
            "remote bind-mount edit must transfer during s6->local backup+restore!"
        );
        println!("STEP3_R10_S6_TO_LOCAL_OK dep={dep_local2} url={url_local2}");

        // 4. R10 Rollback local2 -> lab-s6 and verify route restores cleanly!
        let rb = Box::pin(bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                action: "rollback".into(),
                app_id: app_id.clone(),
                deployment_id: Some(dep_local2.clone()),
                release_id: None,
                target_host_id: Some("lab-s6".into()),
                host_port: None,
                driver_kind: None,
                backup_id: None,
                delete_volumes: None,
                delete_project: None,
                is_emergency_recovery: None,
            },
        ))
        .await;
        assert!(rb.ok, "R10 rollback local->s6 failed: {:?}", rb.error);
        let rb_data = rb.data.unwrap();
        assert_eq!(rb_data["routes_restored"], 1);
        let saved_routes3: Vec<wpmmcc_protocol::TunnelDomainRoute> =
            serde_json::from_slice(&fs::read(store_dir.join("tunnel-routes.json")).unwrap()).unwrap();
        assert_eq!(saved_routes3[0].local_target_url, url_s6);
        check_public_wordpress_login(&url_s6).await.expect("s6 after rollback failed");
        println!("STEP4_R10_ROLLBACK_TO_S6_OK url={url_s6}");

        // Capture a backup_id already recorded during s6->local migration (or list backups)
        let part_before_uninst = bus.load_workspace_partition(PERSONAL_WORKSPACE_ID).unwrap();
        let saved_backup_id = part_before_uninst
            .backups
            .iter()
            .rev()
            .find(|b| b.source_host_id == "lab-s6")
            .expect("missing lab-s6 backup")
            .backup_id
            .clone();

        // 5. Uninstall on lab-s6, then perform R09 Standalone Post-Uninstall Restore back onto lab-s6!
        let uninst = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: "uninstall".into(),
                    app_id: app_id.clone(),
                    deployment_id: None,
                    release_id: None,
                    target_host_id: Some("lab-s6".into()),
                    host_port: None,
                    driver_kind: None,
                    backup_id: None,
                    delete_volumes: Some(false),
                    delete_project: Some(false),
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(uninst.ok, "uninstall s6 failed: {:?}", uninst.error);

        let r09_restore = Box::pin(bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                action: "restore".into(),
                app_id: app_id.clone(),
                deployment_id: None,
                release_id: None,
                target_host_id: Some("lab-s6".into()),
                host_port: Some(cfg_s6.app_port),
                driver_kind: None,
                backup_id: Some(saved_backup_id),
                delete_volumes: None,
                delete_project: None,
                is_emergency_recovery: None,
            },
        ))
        .await;
        assert!(
            r09_restore.ok,
            "STEP5 R09 post-uninstall standalone restore on s6 failed: {:?}",
            r09_restore.error
        );
        let r09_data = r09_restore.data.unwrap();
        let app_restored = r09_data["application"]["app_id"].as_str().unwrap().to_string();
        let cid_restored = r09_data["deployment"]["container_id"].as_str().unwrap().to_string();
        guard_s6.track_app(&app_restored);
        guard_s6.track_volumes_from_json(r09_data["deployment"]["attached_volume_ids"].as_array());
        check_public_wordpress_login(&url_s6).await.expect("s6 post-uninstall standalone restored WordPress failed");
        let (r09_vol_ok, r09_vol_out, _) = guard_s6.ssh_exec(&format!(
            "docker exec '{cid_restored}' cat /var/www/html/wp-content/wpmmcc-r10.txt 2>/dev/null"
        ));
        let (r09_bind_ok, r09_bind_out, _) = guard_s6.ssh_exec(&format!(
            "docker exec '{cid_restored}' cat /var/www/html/wp-content/plugins/wpmmcc-bind-sentinel.txt 2>/dev/null"
        ));
        assert!(r09_vol_ok && r09_vol_out.trim() == "r10-cutover-sentinel");
        assert!(r09_bind_ok && r09_bind_out.trim() == "r09-remote-bind-edited");
        println!(
            "STEP5_R09_POST_UNINSTALL_STAND_ALONE_RESTORE_OK app={app_restored} total={:.2}s",
            t_all.elapsed().as_secs_f64()
        );

        let uninst_restored = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: "uninstall".into(),
                    app_id: app_restored,
                    deployment_id: None,
                    release_id: None,
                    target_host_id: Some("lab-s6".into()),
                    host_port: None,
                    driver_kind: None,
                    backup_id: None,
                    delete_volumes: Some(false),
                    delete_project: Some(false),
                    is_emergency_recovery: None,
                },
            )
            .await;
        assert!(uninst_restored.ok, "final uninstall restored s6 failed: {:?}", uninst_restored.error);

        // Clean all local compose stacks/volumes created in apps_dir (root + .fade-releases)
        for entry in walkdir::WalkDir::new(&apps_dir).follow_links(false).into_iter().flatten() {
            if entry.file_name() == "wpmmcc.json"
                && let Ok(bytes) = fs::read(entry.path())
                && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
                && let Some(pid) = val["project_id"].as_str()
            {
                let _ = Command::new("docker")
                    .args(["compose", "-p", &format!("wpmmcc-{pid}"), "down", "-v", "--remove-orphans"])
                    .output();
            }
        }
        guard_s6.collect_from_home();
        drop(bus);
        drop(guard_s6);
    }

    #[tokio::test]
    #[ignore = "requires local Docker Engine with wordpress:php8.3-apache and mariadb:11 cached"]
    async fn real_local_wordpress_backup_restore_and_r10_snapshot_check() {
        let home = PathBuf::from(std::env::var("HOME").unwrap())
            .join(".wpmmcc-live-test-tmp")
            .join(format!("fade-local-wp-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&home).unwrap();
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("local_wp")));
        let pick_free_port = || -> u16 {
            StdTcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port()
        };
        let p1 = pick_free_port();
        let p2 = pick_free_port();
        let inst = Box::pin(bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppInstallDirect {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                template_id: "tpl_official_wordpress_site".into(),
                app_name: "Local WP Test".into(),
                target_host_id: "local".into(),
                host_port: p1,
                driver_kind: None,
                allow_try_install_t2: Some(true),
            },
        ))
        .await;
        assert!(inst.ok, "install failed: {:?}", inst.error);
        let d1 = inst.data.unwrap();
        let app_id = d1["application"]["app_id"].as_str().unwrap().to_string();
        let dep1 = d1["deployment"]["deployment_id"].as_str().unwrap().to_string();
        let cid1 = d1["deployment"]["container_id"].as_str().unwrap().to_string();
        assert!(Command::new("docker")
            .args(["exec", &cid1, "sh", "-c", "printf local-bind-ok > /var/www/html/wp-content/plugins/wpmmcc-bind-sentinel.txt"])
            .status()
            .unwrap()
            .success());
        let bak = Box::pin(bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                action: "backup".into(),
                app_id: app_id.clone(),
                deployment_id: Some(dep1),
                release_id: None,
                target_host_id: Some("local".into()),
                host_port: None,
                driver_kind: None,
                backup_id: None,
                delete_volumes: None,
                delete_project: None,
                is_emergency_recovery: None,
            },
        ))
        .await;
        assert!(bak.ok, "backup failed: {:?}", bak.error);
        let bid = bak.data.unwrap()["backup"]["backup_id"].as_str().unwrap().to_string();
        let rest = Box::pin(bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                action: "restore".into(),
                app_id: app_id.clone(),
                deployment_id: None,
                release_id: None,
                target_host_id: Some("local".into()),
                host_port: Some(p2),
                driver_kind: None,
                backup_id: Some(bid),
                delete_volumes: None,
                delete_project: None,
                is_emergency_recovery: None,
            },
        ))
        .await;
        assert!(rest.ok, "restore failed: {:?}", rest.error);
        let d2 = rest.data.unwrap();
        let app2 = d2["application"]["app_id"].as_str().unwrap().to_string();
        let cid2 = d2["deployment"]["container_id"].as_str().unwrap().to_string();
        let out = Command::new("docker")
            .args(["exec", &cid2, "cat", "/var/www/html/wp-content/plugins/wpmmcc-bind-sentinel.txt"])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "local-bind-ok");
        for aid in [app_id, app2] {
            let _ = Box::pin(bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: "uninstall".into(),
                    app_id: aid,
                    deployment_id: None,
                    release_id: None,
                    target_host_id: Some("local".into()),
                    host_port: None,
                    driver_kind: None,
                    backup_id: None,
                    delete_volumes: Some(true),
                    delete_project: Some(false),
                    is_emergency_recovery: None,
                },
            ))
            .await;
        }
        let apps_dir = bus.fade_workspace_dir(PERSONAL_WORKSPACE_ID).join("apps");
        for entry in walkdir::WalkDir::new(&apps_dir).follow_links(false).into_iter().flatten() {
            if entry.file_name() == "wpmmcc.json"
                && let Ok(bytes) = fs::read(entry.path())
                && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
                && let Some(pid) = val["project_id"].as_str()
            {
                let _ = Command::new("docker")
                    .args(["compose", "-p", &format!("wpmmcc-{pid}"), "down", "-v", "--remove-orphans"])
                    .output();
            }
        }
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn schema_governance_migrates_frozen_v1_partition_and_rejects_unsupported_versions() {
        let base = std::env::temp_dir().join(format!("fade-schema-gov-{}", Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&base, Some("schema-gov")));

        // Frozen v1 WorkspacePartitionStore fixture (including v1 DirectMove without v2 fields)
        let v1_json = r#"{
            "schema_version": 1,
            "deployments": [{
                "envelope": {
                    "workspace_id": "personal",
                    "workspace_type": "personal",
                    "organization_id": null,
                    "asset_type": "deployment",
                    "asset_id": "fdep_target",
                    "display_name": "demo",
                    "owner_id": "local",
                    "created_by": "local",
                    "policy_version": 1,
                    "host_id": "srv_s6",
                    "remote_only": false,
                    "export_allowed": true,
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-01T00:00:00Z"
                },
                "deployment_id": "fdep_target",
                "app_id": "fapp_1",
                "release_id": "frel_2",
                "target_host_id": "srv_s6",
                "driver_kind": "remote_ssh_compose",
                "host_port": 18080,
                "access_url": "http://198.51.100.10:18080",
                "container_id": "ctr_target",
                "runtime_state": "runtime_running",
                "business_health_state": "business_healthy",
                "runtime_pid": null,
                "last_health_checked_at": null,
                "previous_release_id": "frel_1",
                "attached_volume_ids": [],
                "last_error": null
            }],
            "direct_moves": {
                "fapp_1": {
                    "original": {
                        "envelope": {
                            "workspace_id": "personal",
                            "workspace_type": "personal",
                            "organization_id": null,
                            "asset_type": "deployment",
                            "asset_id": "fdep_orig",
                            "display_name": "demo",
                            "owner_id": "local",
                            "created_by": "local",
                            "policy_version": 1,
                            "host_id": "local",
                            "remote_only": false,
                            "export_allowed": true,
                            "created_at": "2026-01-01T00:00:00Z",
                            "updated_at": "2026-01-01T00:00:00Z"
                        },
                        "deployment_id": "fdep_orig",
                        "app_id": "fapp_1",
                        "release_id": "frel_1",
                        "target_host_id": "local",
                        "driver_kind": "docker_compose",
                        "host_port": 18080,
                        "access_url": "http://127.0.0.1:18080",
                        "container_id": "ctr_orig",
                        "runtime_state": "stopped",
                        "business_health_state": "unknown",
                        "runtime_pid": null,
                        "last_health_checked_at": null,
                        "previous_release_id": null,
                        "attached_volume_ids": [],
                        "last_error": null
                    },
                    "target_release": "frel_2",
                    "backup_id": "fbak_1"
                }
            }
        }"#;
        let part_path = bus.fade_partition_store_path("personal");
        write_secret_json_0600(&part_path, &serde_json::from_str::<Value>(v1_json).unwrap()).unwrap();
        let migrated = bus.load_workspace_partition("personal").unwrap();
        assert_eq!(migrated.schema_version, WORKSPACE_PARTITION_SCHEMA_VERSION);
        let dm = migrated.direct_moves.get("fapp_1").unwrap();
        assert_eq!(dm.schema_version, direct_move::DIRECT_MOVE_SCHEMA_VERSION);
        assert_eq!(dm.target_deployment_id.as_deref(), Some("fdep_target"));
        assert_eq!(dm.target_host_id.as_deref(), Some("srv_s6"));
        assert_eq!(dm.target_port, Some(18080));

        // Fail-closed on unsupported partition schema_version (0 and 99)
        for bad_ver in [0u32, 99u32] {
            let bad = json!({ "schema_version": bad_ver });
            write_secret_json_0600(&part_path, &bad).unwrap();
            let err = bus.load_workspace_partition("personal").unwrap_err();
            assert_eq!(err.code, ErrorCode::CorruptTrustStore);
        }

        // Fail-closed on unsupported registry schema_version (0 and 99)
        let reg_path = bus.fade_registry_path();
        for bad_ver in [0u32, 99u32] {
            let bad_reg = json!({
                "schema_version": bad_ver,
                "device_id": "fdev_test",
                "active_workspace_id": "personal",
                "workspaces": []
            });
            write_secret_json_0600(&reg_path, &bad_reg).unwrap();
            let err = bus.load_fade_registry().unwrap_err();
            assert_eq!(err.code, ErrorCode::CorruptTrustStore);
        }

        let _ = fs::remove_dir_all(base);
    }

    #[tokio::test]
    async fn phase2a_four_type_apps_workflow_descriptors_and_kanban_summary() {
        let base = std::env::temp_dir().join(format!("fade-2a-types-{}", Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&base, Some("phase2a")));

        let shortcut_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppRegisterTyped {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    app_id: None,
                    app_name: "Docs Portal".into(),
                    app_type: wpmmcc_protocol::FadeAppType::Shortcut,
                    shortcut_spec: Some(wpmmcc_protocol::AppShortcutSpec {
                        target_kind: "external_url".into(),
                        target: "https://example.invalid/docs".into(),
                        args: vec![],
                        working_dir: None,
                        open_in_browser: true,
                        icon: None,
                    }),
                    data_connection_spec: None,
                    target_host_id: None,
                    host_port: None,
                    source_template_id: None,
                    source_project_id: None,
                    workflow_node_descriptor: None,
                },
            )
            .await;
        assert!(shortcut_res.ok, "{:?}", shortcut_res.error);
        let d1 = shortcut_res.data.unwrap();
        assert_eq!(d1["application"]["app_type"], "shortcut");
        assert_eq!(d1["workflow_node_descriptor"]["invocation_kind"], "http_endpoint");

        let conn_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppRegisterTyped {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    app_id: None,
                    app_name: "GitHub MCP".into(),
                    app_type: wpmmcc_protocol::FadeAppType::DataConnection,
                    shortcut_spec: None,
                    data_connection_spec: Some(wpmmcc_protocol::AppDataConnectionSpec {
                        platform_id: "github".into(),
                        transport_kind: "official_remote_http".into(),
                        credential_ref: Some("vault://__integrations__/default/git_token_github".into()),
                        auth_mode: "bearer_token".into(),
                        granted_scopes: "read_only".into(),
                        source_scope: "personal".into(),
                        endpoint_url: Some("https://api.github.com/mcp".into()),
                        container_id: None,
                        org_connection_id: None,
                    }),
                    target_host_id: None,
                    host_port: None,
                    source_template_id: None,
                    source_project_id: None,
                    workflow_node_descriptor: None,
                },
            )
            .await;
        assert!(conn_res.ok, "{:?}", conn_res.error);

        let conns = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::DataConnectionList { workspace_id: None },
            )
            .await;
        assert!(conns.ok, "{:?}", conns.error);
        let arr = conns.data.unwrap()["connections"].as_array().unwrap().clone();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["data_connection_spec"]["platform_id"], "github");

        // Project Kanban Summary read-only check on a real board card file.
        let proj_dir = base.join("sample-proj");
        fs::create_dir_all(proj_dir.join("board")).unwrap();
        let card = wpmmcc_protocol::BoardCard {
            card_id: "card_01".into(),
            title: "Build Feature".into(),
            column: wpmmcc_protocol::BoardColumn::Todo,
            note: None,
            updated_by: "human".into(),
            updated_at: "2026-12-19T00:00:00Z".into(),
            checklist: vec![],
            claimed_by: Some("codex".into()),
            revision: 1,
            created_at: None,
            owner_session_id: None,
            lease_expires_at: None,
            baseline_commit: None,
            changed_files: vec![],
            unattributed_dirty_count: 0,
            attributed_files: vec![],
            heuristic_mtime_files: vec![],
            unattributed_dirty_files: vec![],
        };
        fs::write(
            proj_dir.join("board/card_01.json"),
            serde_json::to_vec_pretty(&card).unwrap(),
        )
        .unwrap();
        let mut reg = bus.load_fade_registry().unwrap();
        let mut part = bus.load_workspace_partition(PERSONAL_WORKSPACE_ID).unwrap();
        part.projects.push(FadeProjectRecord {
            envelope: FadeAssetEnvelope {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                workspace_type: FadeWorkspaceType::Personal,
                organization_id: None,
                asset_type: FadeAssetType::Project,
                asset_id: "proj_sample".into(),
                display_name: "Sample Project".into(),
                owner_id: "local".into(),
                created_by: "local".into(),
                policy_version: 1,
                host_id: None,
                remote_only: false,
                export_allowed: true,
                created_at: "2026-12-19T00:00:00Z".into(),
                updated_at: "2026-12-19T00:00:00Z".into(),
            },
            project_dir: proj_dir.to_string_lossy().to_string(),
            source_app_id: None,
            source_version: None,
        });
        bus.save_workspace_partition(PERSONAL_WORKSPACE_ID, &part).unwrap();
        let _ = &mut reg;

        let summary = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeTaskProjectKanbanSummary { workspace_id: None },
            )
            .await;
        assert!(summary.ok, "{:?}", summary.error);
        let items = summary.data.unwrap()["items"].as_array().unwrap().clone();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["card_id"], "card_01");
        assert_eq!(items[0]["assigned_agent_id"], "codex");

        let _ = fs::remove_dir_all(base);
    }

    #[tokio::test]
    async fn phase2d_org_template_streaming_upload_review_policy_and_source_scope() {
        use axum::{
            Router,
            body::Bytes,
            extract::Path as AxumPath,
            http::HeaderMap,
            routing::{get, post, put},
        };
        use std::sync::Arc;
        use tokio::net::TcpListener;

        let base = std::env::temp_dir().join(format!("tpl2d_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&base).unwrap();
        let archive_file = base.join("org-app.tar.zst");
        fs::write(&archive_file, b"zstd-streamed-org-template-payload-v2d").unwrap();
        let expected_sha = wpmmcc_pm_engine::fs_atomic::sha256_file_streaming(&archive_file).unwrap();

        let captured_sha = Arc::new(std::sync::Mutex::new(String::new()));
        let cap_sha_clone = Arc::clone(&captured_sha);
        let app = Router::new()
            .route(
                "/v1/org/templates/upload",
                post(move |headers: HeaderMap, body: Bytes| {
                    let cs = Arc::clone(&cap_sha_clone);
                    async move {
                        let sha = headers
                            .get("x-expected-sha256")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        *cs.lock().unwrap() = sha.clone();
                        axum::Json(json!({
                            "ok": true,
                            "template_id": "tpl_org_2d",
                            "review_status": "pending_review",
                            "size_bytes": body.len(),
                            "archive_sha256": sha,
                            "source_scope": "this_org",
                        }))
                    }
                }),
            )
            .route(
                "/v1/org/templates/{id}/review",
                post(|AxumPath(id): AxumPath<String>, axum::Json(body): axum::Json<Value>| async move {
                    axum::Json(json!({
                        "ok": true,
                        "template_id": id,
                        "approved_internal": body["approved"],
                        "review_status": "approved",
                        "source_scope": "this_org",
                    }))
                }),
            )
            .route(
                "/v1/org/templates/policy",
                put(|axum::Json(body): axum::Json<Value>| async move {
                    axum::Json(json!({ "ok": true, "policy": body }))
                }),
            )
            .route(
                "/v1/org/templates",
                get(|| async {
                    axum::Json(json!({
                        "templates": [{
                            "template_id": "tpl_org_2d",
                            "name": "Org Internal Stack",
                            "resource_kind": "app_template",
                            "latest_version": "1.0.0",
                            "summary": "Org private template",
                        }]
                    }))
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &base,
            Some("tpl2d"),
        ));
        let mut reg = bus.load_fade_registry().unwrap();
        let ws_id = FadeWorkspace::canonical_org_workspace_id("inst_tpl", "org_tpl");
        let now = Utc::now().to_rfc3339();
        let mut ws = reg.workspaces[0].clone();
        ws.workspace_id = ws_id.clone();
        ws.workspace_type = FadeWorkspaceType::Organization;
        ws.organization_id = Some("org_tpl".into());
        ws.org_instance_id = Some("inst_tpl".into());
        ws.display_name = "Org Tpl".into();
        ws.org_server_url = Some(format!("http://{addr}"));
        ws.connection_state = FadeConnectionState::ActiveOnline;
        ws.license_state = FadeLicenseState::Active;
        ws.active_member_id = Some("m_admin".into());
        ws.device_id = reg.device_id.clone();
        ws.policy_version = 1;
        ws.updated_at = now.clone();
        reg.workspaces.push(ws);
        reg.org_tokens.insert(ws_id.clone(), "tok_tpl".into());
        reg.member_grants.insert(
            ws_id.clone(),
            FadeOrgMemberGrant {
                member_id: "m_admin".into(),
                org_instance_id: "inst_tpl".into(),
                organization_id: "org_tpl".into(),
                login_handle: "admin".into(),
                display_name: "Admin".into(),
                department_id: None,
                role: FadeOrgRole::Owner,
                status: "active".into(),
                extra_actions: vec![FadeAction::TemplateAuthorInternal],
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
                organization_id: "org_tpl".into(),
                member_id: "m_admin".into(),
                device_label: "test-device".into(),
                platform_os: "macos".into(),
                status: "active".into(),
                local_exec_authorized: true,
                offline_lease_allowed: false,
                offline_lease_ttl_hours: 24,
                last_seen_at: now,
            },
        );
        bus.save_fade_registry(&reg).unwrap();

        let sub = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::OrgTemplateSubmit {
                    req: OrgTemplateSubmitReq {
                        workspace_id: ws_id.clone(),
                        template_id: None,
                        name: "Org Internal Stack".into(),
                        resource_kind: "app_template".into(),
                        version: "1.0.0".into(),
                        summary: "Org private template".into(),
                        archive_path: archive_file.to_string_lossy().to_string(),
                        visibility_mode: Some("all_members".into()),
                        visible_department_ids: vec![],
                        visible_member_ids: vec![],
                    },
                },
            )
            .await;
        assert!(sub.ok, "{:?}", sub.error);
        assert_eq!(*captured_sha.lock().unwrap(), expected_sha);

        let rev = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::OrgTemplateReview {
                    req: OrgTemplateReviewReq {
                        workspace_id: ws_id.clone(),
                        template_id: "tpl_org_2d".into(),
                        approved: true,
                        review_note: Some("LGTM".into()),
                        visibility_mode: Some("all_members".into()),
                        visible_department_ids: vec![],
                        visible_member_ids: vec![],
                    },
                    decision: Some("approve".into()),
                    expected_version: Some("1.0.0".into()),
                    expected_sha256: Some(expected_sha.clone()),
                    allow_scope_escalation: false,
                },
            )
            .await;
        assert!(rev.ok, "{:?}", rev.error);
        assert_eq!(rev.data.unwrap()["review_status"], "approved");

        let pol = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::OrgTemplatePolicyUpdate {
                    workspace_id: ws_id.clone(),
                    policy: OrgTemplatePolicyDto {
                        max_template_bytes: 2_147_483_648,
                        storage_backend: "org_server_disk".into(),
                        s3_bucket: None,
                        s3_prefix: None,
                    },
                },
            )
            .await;
        assert!(pol.ok, "{:?}", pol.error);
        assert_eq!(pol.data.unwrap()["policy"]["max_template_bytes"], 2_147_483_648u64);

        let cat = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeTemplateCatalogQuery {
                    workspace_id: ws_id,
                    resource_kind: None,
                    target_platform: None,
                    direct_template_id: None,
                },
            )
            .await;
        assert!(cat.ok, "{:?}", cat.error);
        let cdata = cat.data.unwrap();
        let tpls = cdata["templates"].as_array().unwrap();
        assert!(tpls.iter().any(|t| t["entry"]["template_id"] == "tpl_org_2d" && t["source_scope"] == "this_org"));
        assert!(tpls.iter().any(|t| t["entry"]["catalog_scope"] == "public_official" && t["source_scope"] == "official"));

        let _ = fs::remove_dir_all(base);
    }

    #[tokio::test]
    async fn phase3_batch3_org_probe_invite_review_and_d3_disabled() {
        use axum::{
            Router,
            extract::Path as AxumPath,
            routing::{get, post},
        };
        use std::sync::Arc;
        use tokio::net::TcpListener;

        let base = std::env::temp_dir().join(format!("p3b3_org_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&base).unwrap();
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &base,
            Some("p3b3_org"),
        ));
        let bus_device_id = bus.load_fade_registry().unwrap().device_id;
        let captured_review = Arc::new(std::sync::Mutex::new(Value::Null));
        let cap_rev = Arc::clone(&captured_review);
        let now = Utc::now().to_rfc3339();
        let member_grant = FadeOrgMemberGrant {
            member_id: "mem_invited_1".into(),
            org_instance_id: "inst_b3_demo".into(),
            organization_id: "org_b3_demo".into(),
            login_handle: "invited_dev".into(),
            display_name: "Invited Dev".into(),
            department_id: Some("dept_eng".into()),
            role: FadeOrgRole::Admin,
            status: "active".into(),
            extra_actions: vec![FadeAction::TemplateAuthorInternal],
            denied_actions: vec![],
            granted_project_ids: vec![],
            export_authorized_project_ids: vec![],
            granted_host_ids: vec![],
            granted_app_ids: vec![],
            authorized_device_ids: vec![bus_device_id.clone()],
            policy_version: 2,
            updated_at: now.clone(),
        };
        let member_for_accept = member_grant.clone();
        let member_for_login = member_grant.clone();
        let member_for_me = member_grant.clone();
        let dev_id_for_reg = bus_device_id.clone();
        let dev_id_for_me = bus_device_id.clone();
        let now_for_dev = now.clone();

        let app = Router::new()
            .route(
                "/v1/org/info",
                get(|| async {
                    axum::Json(json!({
                        "ok": true,
                        "service": "wpmmcc-org-server",
                        "org_instance_id": "inst_b3_demo",
                        "initialized": true,
                        "organization_id": "org_b3_demo",
                        "organization_name": "Acme Independent Org",
                        "org_public_key_b64": "bW9ja19vcmdfcHVibGljX2tleV9iNjQ=",
                        "license_state": "active",
                    }))
                }),
            )
            .route(
                "/v1/org/invitations/accept",
                post(move |axum::Json(body): axum::Json<Value>| {
                    let m = member_for_accept.clone();
                    async move {
                        assert_eq!(body["invite_code"], "inv_sample_code_123");
                        axum::Json(json!({ "ok": true, "member": m }))
                    }
                }),
            )
            .route(
                "/v1/org/auth/login",
                post(move |axum::Json(body): axum::Json<Value>| {
                    let m = member_for_login.clone();
                    async move {
                        assert_eq!(body["login_handle"], "invited_dev");
                        axum::Json(json!({
                            "ok": true,
                            "access_token": "tok_b3_session",
                            "organization_id": "org_b3_demo",
                            "org_instance_id": "inst_b3_demo",
                            "organization_name": "Acme Independent Org",
                            "org_public_key_b64": "bW9ja19vcmdfcHVibGljX2tleV9iNjQ=",
                            "license_state": "active",
                            "member": m,
                        }))
                    }
                }),
            )
            .route(
                "/v1/org/devices/register",
                post(move || {
                    let did = dev_id_for_reg.clone();
                    let ts = now_for_dev.clone();
                    async move {
                        axum::Json(json!({
                            "ok": true,
                            "device": {
                                "device_id": did,
                                "organization_id": "org_b3_demo",
                                "member_id": "mem_invited_1",
                                "device_label": "Desktop",
                                "platform_os": "macos-aarch64",
                                "status": "active",
                                "local_exec_authorized": true,
                                "offline_lease_allowed": false,
                                "offline_lease_ttl_hours": 24,
                                "last_seen_at": ts,
                            }
                        }))
                    }
                }),
            )
            .route(
                "/v1/org/revocations/poll",
                get(|| async { axum::Json(json!({ "ok": true, "revocations": [] })) }),
            )
            .route(
                "/v1/org/auth/me",
                get(move || {
                    let m = member_for_me.clone();
                    let did = dev_id_for_me.clone();
                    async move {
                        axum::Json(json!({
                            "ok": true,
                            "org_instance_id": "inst_b3_demo",
                            "organization_id": "org_b3_demo",
                            "device_id": did,
                            "member": m,
                            "license_state": "active",
                            "offline_allowed": false,
                            "policy_version": 2,
                        }))
                    }
                }),
            )
            .route(
                "/v1/org/projects",
                get(|| async { axum::Json(json!({ "ok": true, "projects": [] })) }),
            )
            .route(
                "/v1/org/templates/{id}/review",
                post(move |AxumPath(id): AxumPath<String>, axum::Json(body): axum::Json<Value>| {
                    let cap = Arc::clone(&cap_rev);
                    async move {
                        *cap.lock().unwrap() = body.clone();
                        axum::Json(json!({
                            "ok": true,
                            "template_id": id,
                            "approved_internal": body["approved"],
                            "review_status": "approved",
                        }))
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let org_url = format!("http://{addr}");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. U14 Probe Org Info
        let probe = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeWorkspaceProbeOrgInfo {
                    org_server_url: org_url.clone(),
                },
            )
            .await;
        assert!(probe.ok, "{:?}", probe.error);
        let pdata = probe.data.unwrap();
        assert_eq!(pdata["organization_name"], "Acme Independent Org");
        assert_eq!(pdata["org_instance_id"], "inst_b3_demo");
        assert_eq!(pdata["initialized"], true);
        assert_eq!(pdata["license_active"], true);
        assert!(pdata["public_key_fingerprint"].as_str().unwrap().starts_with("sha256:"));

        // 2. U14 Accept Invite & Connect in one step
        let accepted = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeWorkspaceAcceptInviteAndConnect {
                    org_server_url: org_url.clone(),
                    invite_code: "inv_sample_code_123".into(),
                    login_handle: "invited_dev".into(),
                    display_name: Some("Invited Dev".into()),
                    password: "sample-invite-value".into(),
                    device_label: Some("Desktop".into()),
                    request_offline_lease: Some(false),
                },
            )
            .await;
        assert!(accepted.ok, "{:?}", accepted.error);
        let ws_id = accepted.data.unwrap()["workspace"]["workspace_id"]
            .as_str()
            .unwrap()
            .to_string();

        // 3. O03 FadeWorkspaceList exposes computed effective_actions on member_grants
        let listed = bus
            .dispatch(&CallerContext::HumanUi, None, CommandRequest::FadeWorkspaceList)
            .await;
        assert!(listed.ok);
        let eff = listed.data.unwrap()["member_grants"][&ws_id]["effective_actions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect::<Vec<_>>();
        assert!(eff.contains(&"template_approve_internal".to_string()));
        assert!(eff.contains(&"template_author_internal".to_string()));
        assert!(!eff.contains(&"backup_create".to_string()));

        // 4. D3/T09 submit_public_package is disabled with 410 ORG_PUBLIC_SUBMISSION_DISABLED
        let pub_sub = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeOrgTemplateManage {
                    workspace_id: ws_id.clone(),
                    action: "submit_public_package".into(),
                    template_id: Some("tpl_1".into()),
                    name: None,
                    version: None,
                    resource_kind: None,
                    summary: None,
                    cloud_api_url: Some("https://api.example.com".into()),
                },
            )
            .await;
        assert!(!pub_sub.ok);
        let pub_err = pub_sub.error.unwrap().message;
        assert!(pub_err.contains("410") && pub_err.contains("ORG_PUBLIC_SUBMISSION_DISABLED"));

        // 5. T02/T03 OrgTemplateReview passes expected_version/expected_sha256/decision and preserves audience when visibility_mode is None
        let rev = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::OrgTemplateReview {
                    req: OrgTemplateReviewReq {
                        workspace_id: ws_id,
                        template_id: "tpl_preserve".into(),
                        approved: true,
                        review_note: Some("checked".into()),
                        visibility_mode: None,
                        visible_department_ids: vec![],
                        visible_member_ids: vec![],
                    },
                    decision: Some("approve".into()),
                    expected_version: Some("2.1.0".into()),
                    expected_sha256: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
                    allow_scope_escalation: false,
                },
            )
            .await;
        assert!(rev.ok, "{:?}", rev.error);
        let sent = captured_review.lock().unwrap().clone();
        assert_eq!(sent["decision"], "approve");
        assert_eq!(sent["expected_version"], "2.1.0");
        assert_eq!(sent["expected_sha256"], "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(sent["allow_scope_escalation"], false);
        assert!(sent.get("visibility_mode").is_none(), "must preserve original audience");
        assert!(sent.get("visible_department_ids").is_none(), "must not overwrite with empty array");
        assert!(sent.get("visible_member_ids").is_none(), "must not overwrite with empty array");

        let _ = fs::remove_dir_all(base);
    }
}
