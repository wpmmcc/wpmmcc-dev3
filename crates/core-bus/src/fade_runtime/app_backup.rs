use super::*;
use super::compose_app::{Runtime, app_source_digest};
use wpmmcc_env_providers::process_mgr::sanitize_child_env;
use wpmmcc_pm_engine::fs_atomic::{TempFileGuard, sha256_and_len_streaming, sha256_file_streaming};
use wpmmcc_pm_engine::secrets::{list_secret_keys, resolve_runtime_secrets, set_secret};
use wpmmcc_remote_deploy::ssh::shell_single_quote;

const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_CONFIG_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_CONFIG_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
pub(super) const MAX_BACKUP_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const ENGINE_IO_TIMEOUT: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct BackupFileDigest {
    pub(super) bytes: u64,
    pub(super) sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BackupVolume {
    logical_name: String,
    source_name: String,
    member: String,
    bytes: u64,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct AppBackupManifest {
    schema_version: u32,
    backup_id: String,
    workspace_id: String,
    app_id: String,
    app_name: String,
    release_id: String,
    template_id: String,
    version: String,
    project_id: String,
    source_digest: String,
    artifact_digest: String,
    engine: String,
    created_at: String,
    config_files: BTreeMap<String, BackupFileDigest>,
    volumes: Vec<BackupVolume>,
}

#[derive(Debug)]
struct ConfigEntry {
    relative: String,
    absolute: PathBuf,
    directory: bool,
}

struct StagingGuard(PathBuf);

impl Drop for StagingGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ExtractedBackup {
    manifest: AppBackupManifest,
    config_dir: PathBuf,
    staging_dir: PathBuf,
    _guard: StagingGuard,
}

fn backup_error(message: impl Into<String>) -> CommandError {
    fade_err(ErrorCode::EnvUnavailable, message, "备份或恢复未完成，不要把元数据变化当作数据恢复。")
}

fn corrupt_backup(message: impl Into<String>) -> CommandError {
    fade_err(ErrorCode::CorruptTrustStore, message, "请使用完整、未修改且属于当前空间的备份。")
}

fn secure_dir_builder() -> fs::DirBuilder {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    }
    #[cfg(not(unix))]
    {
        fs::DirBuilder::new()
    }
}

fn secure_directory(path: &Path) -> Result<(), CommandError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        return if meta.is_dir() { Ok(()) } else { Err(backup_error("备份目录不能为链接或文件")) };
    }
    secure_dir_builder().create(path).map_err(|e| backup_error(format!("创建备份目录失败: {e}")))?;
    Ok(())
}

fn new_staging(path: &Path) -> Result<StagingGuard, CommandError> {
    let parent = path.parent().ok_or_else(|| backup_error("暂存路径无效"))?;
    secure_directory(parent.parent().ok_or_else(|| backup_error("备份路径无效"))?)?;
    secure_directory(parent)?;
    secure_dir_builder().create(path).map_err(|e| backup_error(format!("无法独占创建暂存目录: {e}")))?;
    Ok(StagingGuard(path.to_owned()))
}

pub(super) fn engine_image(runtime: &Runtime) -> &'static str {
    if runtime.web == "wordpress" {
        "docker.io/library/wordpress:php8.3-apache"
    } else {
        "docker.io/n8nio/n8n:1.72.1"
    }
}

fn build_engine_command(
    engine: &str,
    args: &[String],
    stdin_file: Option<fs::File>,
    stdout_file: Option<fs::File>,
) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(engine);
    command.args(args).kill_on_drop(true);
    sanitize_child_env(&mut command, &BTreeMap::new());
    command.stdin(stdin_file.map(Stdio::from).unwrap_or_else(Stdio::null));
    command.stdout(stdout_file.map(Stdio::from).unwrap_or_else(Stdio::piped));
    command.stderr(Stdio::piped());
    command
}

async fn engine_command(
    engine: &str,
    args: &[String],
    stdin_file: Option<fs::File>,
    stdout_file: Option<fs::File>,
) -> Result<std::process::Output, CommandError> {
    let mut command = build_engine_command(engine, args, stdin_file, stdout_file);
    let child = command.spawn()
        .map_err(|e| backup_error(format!("无法启动容器卷操作: {e}")))?;
    let output = tokio::time::timeout(ENGINE_IO_TIMEOUT, child.wait_with_output()).await
        .map_err(|_| backup_error("容器卷操作超时"))?
        .map_err(|e| backup_error(format!("无法执行容器卷操作: {e}")))?;
    if !output.status.success() {
        return Err(backup_error(format!(
            "容器卷操作失败 ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(output)
}

pub(super) async fn inspect_volume(engine: &str, volume: &str) -> Result<bool, CommandError> {
    let args = vec!["volume".into(), "inspect".into(), volume.into()];
    Ok(engine_command(engine, &args, None, None).await.is_ok())
}

pub(super) async fn select_source_engine(runtime: &Runtime, container_id: Option<&str>) -> Result<String, CommandError> {
    let volumes = runtime.volumes();
    let mut volume_candidates = Vec::new();
    let mut container_candidates = Vec::new();
    for engine in ["docker", "podman"] {
        let container_matches = if let Some(id) = container_id.filter(|id| !id.is_empty()) {
            let args = vec!["inspect".into(), "--format".into(), "{{.Id}}".into(), id.into()];
            match engine_command(engine, &args, None, None).await {
                Ok(output) => {
                    let observed = String::from_utf8_lossy(&output.stdout);
                    let observed = observed.trim();
                    !observed.is_empty() && (observed.starts_with(id) || id.starts_with(observed))
                }
                Err(_) => false,
            }
        } else {
            false
        };
        let mut volumes_match = true;
        for volume in &volumes {
            if !inspect_volume(engine, volume).await? {
                volumes_match = false;
                break;
            }
        }
        if volumes_match {
            volume_candidates.push(engine);
            if container_matches {
                container_candidates.push(engine);
            }
        }
    }
    let candidates = if container_id.is_none_or(str::is_empty) { volume_candidates } else { container_candidates };
    if candidates.len() != 1 {
        return Err(backup_error("无法唯一确认应用所属容器引擎和卷，已停止备份"));
    }
    Ok(candidates[0].into())
}

pub(super) async fn ensure_target_engine(engine: &str) -> Result<(), CommandError> {
    if !matches!(engine, "docker" | "podman") {
        return Err(corrupt_backup("备份中的容器引擎标识无效"));
    }
    engine_command(engine, &["info".into(), "--format".into(), "{{.ServerVersion}}".into()], None, None).await?;
    Ok(())
}

pub(super) async fn export_volume(
    engine: &str,
    runtime: &Runtime,
    volume: &str,
    destination: &Path,
) -> Result<BackupFileDigest, CommandError> {
    export_volume_with_image(engine, engine_image(runtime), volume, destination).await
}

pub(super) async fn export_volume_with_image(
    engine: &str,
    image: &str,
    volume: &str,
    destination: &Path,
) -> Result<BackupFileDigest, CommandError> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(destination).map_err(|e| backup_error(format!("创建卷归档失败: {e}")))?;
    let args = vec![
        "run".into(), "--rm".into(), "--pull".into(), "never".into(), "--network".into(), "none".into(),
        "--cap-drop".into(), "ALL".into(), "--cap-add".into(), "DAC_OVERRIDE".into(), "--security-opt".into(), "no-new-privileges".into(),
        "--user".into(), "0:0".into(), "--volume".into(), format!("{volume}:/source:ro"),
        "--entrypoint".into(), "tar".into(), image.into(),
        "-cf".into(), "-".into(), "-C".into(), "/source".into(), ".".into(),
    ];
    engine_command(engine, &args, None, Some(file)).await?;
    let (bytes, sha256) = sha256_and_len_streaming(destination).map_err(pm_err_to_backup)?;
    Ok(BackupFileDigest { bytes, sha256 })
}

pub(super) async fn remove_engine_volume(engine: &str, volume: &str) -> Result<(), CommandError> {
    let args = vec!["volume".into(), "rm".into(), volume.into()];
    engine_command(engine, &args, None, None).await?;
    Ok(())
}

async fn import_volume(
    engine: &str,
    runtime: &Runtime,
    volume: &str,
    archive: &Path,
    nonce: &str,
) -> Result<(), CommandError> {
    let input = fs::File::open(archive).map_err(|e| backup_error(format!("读取卷归档失败: {e}")))?;
    let project = format!("wpmmcc-{}", runtime.ctx.project_id);
    let logical = volume.strip_prefix(&format!("{project}_"))
        .filter(|name| runtime.logical_volumes().contains(name))
        .ok_or_else(|| backup_error("恢复卷不属于目标项目"))?;
    let create = [
        "volume".into(), "create".into(), "--label".into(), format!("wpmmcc.restore={nonce}"),
        "--label".into(), format!("com.docker.compose.project={project}"),
        "--label".into(), format!("com.docker.compose.volume={logical}"), volume.into(),
    ];
    engine_command(engine, &create, None, None).await?;
    verify_created_volume(engine, volume, nonce).await?;
    let args = vec![
        "run".into(), "--rm".into(), "--pull".into(), "never".into(), "--network".into(), "none".into(),
        "--cap-drop".into(), "ALL".into(), "--cap-add".into(), "CHOWN".into(),
        "--cap-add".into(), "DAC_OVERRIDE".into(), "--cap-add".into(), "FOWNER".into(),
        "--security-opt".into(), "no-new-privileges".into(),
        "--user".into(), "0:0".into(), "-i".into(), "--volume".into(), format!("{volume}:/target"),
        "--entrypoint".into(), "tar".into(), engine_image(runtime).into(), "-xf".into(), "-".into(), "-C".into(), "/target".into(),
    ];
    if let Err(original) = engine_command(engine, &args, Some(input), None).await {
        if let Err(cleanup) = remove_created_volume(engine, volume, nonce).await {
            return Err(backup_error(format!("{}；新建目标卷清理失败: {}", original.message, cleanup.message)));
        }
        return Err(original);
    }
    Ok(())
}

async fn verify_created_volume(engine: &str, volume: &str, nonce: &str) -> Result<(), CommandError> {
    let args = ["volume".into(), "inspect".into(), "--format".into(),
        "{{index .Labels \"wpmmcc.restore\"}}".into(), volume.into()];
    let output = engine_command(engine, &args, None, None).await?;
    if String::from_utf8_lossy(&output.stdout).trim() != nonce {
        return Err(backup_error("目标卷非本次恢复创建，拒绝写入或清理"));
    }
    Ok(())
}

async fn remove_created_volume(engine: &str, volume: &str, nonce: &str) -> Result<(), CommandError> {
    verify_created_volume(engine, volume, nonce).await?;
    engine_command(engine, &["volume".into(), "rm".into(), volume.into()], None, None).await?;
    Ok(())
}

fn pm_err_to_backup(err: wpmmcc_pm_engine::PmError) -> CommandError {
    backup_error(format!("备份文件校验失败: {err}"))
}

fn relative_utf8(root: &Path, path: &Path) -> Result<String, CommandError> {
    let relative = path.strip_prefix(root).map_err(|_| corrupt_backup("备份路径越界"))?;
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            std::path::Component::Normal(value) => {
                let part = value.to_str().ok_or_else(|| corrupt_backup("备份包含非 UTF-8 路径"))?;
                if part.contains(['\\', ':']) || part.ends_with([' ', '.']) {
                    return Err(corrupt_backup("备份路径无法跨平台安全还原"));
                }
                parts.push(part.to_owned());
            }
            _ => return Err(corrupt_backup("备份包含非法相对路径")),
        }
    }
    Ok(parts.join("/"))
}

fn excluded_config(relative: &str) -> bool {
    let first = relative.split('/').next().unwrap_or_default();
    matches!(first, ".git" | "target" | "backups" | ".fade-releases")
        || relative.split('/').any(|part| part == ".env" || part.starts_with(".env."))
        || matches!(relative, "engine-containers.json" | "remote-runtime.json" | "remote-engine-containers.json")
        || relative.starts_with(".wpmmcc-dev/checkpoints/")
}

fn collect_config(root: &Path) -> Result<(Vec<ConfigEntry>, BTreeMap<String, BackupFileDigest>), CommandError> {
    let mut entries = Vec::new();
    let mut digests = BTreeMap::new();
    let mut total = 0u64;
    let mut walker = walkdir::WalkDir::new(root).follow_links(false).sort_by_file_name().into_iter();
    while let Some(entry) = walker.next() {
        let entry = entry.map_err(|e| backup_error(format!("遍历应用配置失败: {e}")))?;
        let path = entry.path();
        if path == root {
            continue;
        }
        let relative = relative_utf8(root, path)?;
        if excluded_config(&relative) {
            if entry.file_type().is_dir() {
                walker.skip_current_dir();
            }
            continue;
        }
        let metadata = fs::symlink_metadata(path).map_err(|e| backup_error(format!("检查应用配置失败: {e}")))?;
        if metadata.file_type().is_symlink() || (!metadata.is_file() && !metadata.is_dir()) {
            return Err(backup_error("应用配置包含链接或特殊文件，拒绝备份"));
        }
        if metadata.is_file() {
            if metadata.len() > MAX_CONFIG_FILE_BYTES {
                return Err(backup_error("单个应用配置文件超过备份上限"));
            }
            total = total.checked_add(metadata.len()).ok_or_else(|| backup_error("配置大小溢出"))?;
            if total > MAX_CONFIG_TOTAL_BYTES {
                return Err(backup_error("应用配置超过备份总上限"));
            }
            let (bytes, sha256) = sha256_and_len_streaming(path).map_err(pm_err_to_backup)?;
            digests.insert(relative.clone(), BackupFileDigest { bytes, sha256 });
        }
        entries.push(ConfigEntry { relative, absolute: path.to_path_buf(), directory: metadata.is_dir() });
    }
    Ok((entries, digests))
}

fn package_backup(
    root: PathBuf,
    mut manifest: AppBackupManifest,
    volume_files: Vec<PathBuf>,
    staging: PathBuf,
    final_archive: PathBuf,
) -> Result<String, CommandError> {
    if app_source_digest(&root)? != manifest.source_digest {
        return Err(backup_error("备份期间应用源配置发生变化，已放弃不一致的归档"));
    }
    let (entries, digests) = collect_config(&root)?;
    manifest.config_files = digests;
    validate_manifest_paths(&manifest)?;
    if volume_files.len() != manifest.volumes.len() {
        return Err(backup_error("导出卷数量与清单不符"));
    }
    for file in &volume_files {
        validate_volume_tar(file)?;
    }
    let manifest_path = staging.join("manifest.json");
    write_secret_json_0600(&manifest_path, &manifest)?;
    let manifest_size = fs::metadata(&manifest_path).map_err(|_| backup_error("无法读取清单大小"))?.len();
    let total = manifest.config_files.values().map(|item| item.bytes)
        .chain(manifest.volumes.iter().map(|item| item.bytes))
        .fold(manifest_size, u64::saturating_add);
    if manifest_size > MAX_MANIFEST_BYTES || total > MAX_BACKUP_BYTES
        || entries.len() + volume_files.len() + 1 > 100_000
    {
        return Err(backup_error("备份超过恢复上限，未提交归档"));
    }
    let temporary = final_archive.with_extension(format!("{}.tmp", Uuid::new_v4().simple()));
    let guard = TempFileGuard::new(temporary);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let output = options.open(guard.path()).map_err(|e| backup_error(format!("创建备份归档失败: {e}")))?;
    let encoder = zstd::stream::Encoder::new(output, 3).map_err(|e| backup_error(format!("初始化备份压缩失败: {e}")))?;
    let mut tar = tar::Builder::new(encoder);
    tar.append_path_with_name(&manifest_path, "manifest.json").map_err(|e| backup_error(format!("写入备份清单失败: {e}")))?;
    for entry in entries {
        let member = format!("config/{}", entry.relative);
        if entry.directory {
            tar.append_dir(&member, &entry.absolute).map_err(|e| backup_error(format!("写入配置目录失败: {e}")))?;
        } else {
            tar.append_path_with_name(&entry.absolute, &member).map_err(|e| backup_error(format!("写入配置文件失败: {e}")))?;
        }
    }
    for (volume, path) in manifest.volumes.iter().zip(volume_files) {
        tar.append_path_with_name(&path, &volume.member).map_err(|e| backup_error(format!("写入卷归档失败: {e}")))?;
    }
    let encoder = tar.into_inner().map_err(|e| backup_error(format!("完成备份 tar 失败: {e}")))?;
    let output = encoder.finish().map_err(|e| backup_error(format!("完成备份压缩失败: {e}")))?;
    output.sync_all().map_err(|e| backup_error(format!("备份刷盘失败: {e}")))?;
    drop(output);
    let sha = sha256_file_streaming(guard.path()).map_err(pm_err_to_backup)?;
    fs::hard_link(guard.path(), &final_archive).map_err(|e| backup_error(format!("提交备份归档失败: {e}")))?;
    Ok(sha)
}

fn extract_backup(archive: PathBuf, staging: PathBuf) -> Result<ExtractedBackup, CommandError> {
    let guard = new_staging(&staging)?;
    let mut seen = BTreeSet::new();
    let mut config_bytes = 0u64;
    let input = fs::File::open(&archive).map_err(|e| corrupt_backup(format!("打开备份失败: {e}")))?;
    let decoder = zstd::stream::Decoder::new(input).map_err(|_| corrupt_backup("备份压缩格式无效"))?;
    let mut tar = tar::Archive::new(decoder);
    let mut total = 0u64;
    let entries = tar.entries().map_err(|_| corrupt_backup("备份 tar 目录损坏"))?;
    for entry in entries {
        let mut entry = entry.map_err(|_| corrupt_backup("备份成员损坏"))?;
        let path = entry.path().map_err(|_| corrupt_backup("备份成员路径损坏"))?.into_owned();
        let relative = relative_utf8(Path::new(""), &path)?;
        let top = relative.split('/').next().unwrap_or_default();
        if !seen.insert(relative.clone()) || seen.len() > 100_000 {
            return Err(corrupt_backup("重复归档成员或成员过多"));
        }
        if relative != "manifest.json" && !matches!(top, "config" | "volumes") {
            return Err(corrupt_backup("备份包含未声明的顶层成员"));
        }
        let is_wp_content = relative.starts_with("config/wp-content/");
        let destination = staging.join(&relative);
        let mut parent = staging.clone();
        for component in relative.split('/').take(relative.matches('/').count()) {
            parent.push(component);
            secure_directory(&parent)?;
            #[cfg(unix)]
            if is_wp_content && parent.starts_with(staging.join("config/wp-content")) {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&parent, fs::Permissions::from_mode(0o755));
            }
        }
        if entry.header().entry_type().is_dir() {
            secure_directory(&destination)?;
            #[cfg(unix)]
            if is_wp_content {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&destination, fs::Permissions::from_mode(0o755));
            }
            continue;
        }
        if !entry.header().entry_type().is_file() {
            return Err(corrupt_backup("备份包含链接或特殊文件"));
        }
        let size = entry.size();
        if top == "config" {
            config_bytes = config_bytes.saturating_add(size);
            if size > MAX_CONFIG_FILE_BYTES || config_bytes > MAX_CONFIG_TOTAL_BYTES {
                return Err(corrupt_backup("配置文件超过恢复大小限制"));
            }
        }
        total = total.checked_add(size).ok_or_else(|| corrupt_backup("备份大小溢出"))?;
        if total > MAX_BACKUP_BYTES || (relative == "manifest.json" && size > MAX_MANIFEST_BYTES) {
            return Err(corrupt_backup("备份超过允许大小"));
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(if is_wp_content { 0o644 } else { 0o600 });
        }
        let mut output = options.open(&destination).map_err(|e| corrupt_backup(format!("恢复暂存文件失败: {e}")))?;
        let copied = std::io::copy(&mut entry, &mut output).map_err(|e| corrupt_backup(format!("解包备份失败: {e}")))?;
        if copied != size {
            return Err(corrupt_backup("备份成员长度不完整"));
        }
        output.sync_all().map_err(|e| backup_error(format!("恢复暂存刷盘失败: {e}")))?;
    }
    let manifest_path = staging.join("manifest.json");
    let manifest: AppBackupManifest = serde_json::from_slice(&fs::read(&manifest_path).map_err(|_| corrupt_backup("备份缺少清单"))?)
        .map_err(|_| corrupt_backup("备份清单格式无效"))?;
    validate_manifest_paths(&manifest)?;
    for (relative, expected) in &manifest.config_files {
        let path = staging.join("config").join(relative);
        let (bytes, sha256) = sha256_and_len_streaming(&path).map_err(|_| corrupt_backup("备份配置文件缺失或不可读"))?;
        if expected.bytes != bytes || expected.sha256 != sha256 {
            return Err(corrupt_backup("备份配置文件摘要不匹配"));
        }
    }
    for volume in &manifest.volumes {
        let path = staging.join(&volume.member);
        let (bytes, sha256) = sha256_and_len_streaming(&path).map_err(|_| corrupt_backup("备份卷成员缺失或不可读"))?;
        if volume.bytes != bytes || volume.sha256 != sha256 {
            return Err(corrupt_backup("备份卷摘要不匹配"));
        }
        validate_volume_tar(&path)?;
    }
    validate_extracted_members(&staging, &manifest)?;
    let config_dir = staging.join("config");
    if app_source_digest(&config_dir)? != manifest.source_digest {
        return Err(corrupt_backup("归档配置与源摘要不一致"));
    }
    let project: Value = serde_json::from_slice(&fs::read(config_dir.join("wpmmcc.json"))
        .map_err(|_| corrupt_backup("项目配置不可读"))?).map_err(|_| corrupt_backup("项目配置损坏"))?;
    if project.get("project_id").and_then(Value::as_str) != Some(manifest.project_id.as_str()) {
        return Err(corrupt_backup("项目配置与备份身份不符"));
    }
    Ok(ExtractedBackup { manifest, config_dir, staging_dir: staging, _guard: guard })
}

fn validate_manifest_paths(manifest: &AppBackupManifest) -> Result<(), CommandError> {
    let expected: &[&str] = match manifest.template_id.as_str() {
        "tpl_official_wordpress_site" => &["wp_content", "mariadb_data"],
        "tpl_official_n8n_workflows" => &["n8n_data"],
        _ => return Err(corrupt_backup("未知应用模板")),
    };
    if manifest.volumes.len() != expected.len() || manifest.volumes.iter().zip(expected).enumerate().any(|(index, (volume, logical))| {
        volume.logical_name != *logical || volume.member != format!("volumes/volume-{index}.tar")
            || volume.source_name != format!("wpmmcc-{}_{logical}", manifest.project_id)
    }) {
        return Err(corrupt_backup("卷清单与模板、项目或归档成员不匹配"));
    }
    for relative in manifest.config_files.keys() {
        if relative.is_empty() || relative_utf8(Path::new(""), Path::new(relative)).ok().as_deref() != Some(relative.as_str()) {
            return Err(corrupt_backup("备份清单包含非法配置文件路径"));
        }
    }
    for volume in &manifest.volumes {
        if !volume.member.starts_with("volumes/")
            || relative_utf8(Path::new(""), Path::new(&volume.member)).ok().as_deref() != Some(volume.member.as_str())
            || volume.logical_name.is_empty()
            || !volume.logical_name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(corrupt_backup("备份清单包含非法卷路径或逻辑卷名"));
        }
    }
    Ok(())
}

fn validate_extracted_members(staging: &Path, manifest: &AppBackupManifest) -> Result<(), CommandError> {
    for required in ["wpmmcc.json", "workspace.toml", "deploy/docker-compose.yml"] {
        if !manifest.config_files.contains_key(required) {
            return Err(corrupt_backup("备份缺少必需的版本或 Compose 配置"));
        }
    }
    let config_root = staging.join("config");
    let mut actual_config = BTreeSet::new();
    for entry in walkdir::WalkDir::new(&config_root).follow_links(false) {
        let entry = entry.map_err(|_| corrupt_backup("恢复配置目录不可读"))?;
        if entry.file_type().is_file() {
            actual_config.insert(relative_utf8(&config_root, entry.path())?);
        }
    }
    let expected_config: BTreeSet<String> = manifest.config_files.keys().cloned().collect();
    if actual_config != expected_config {
        return Err(corrupt_backup("备份配置文件集合与清单不一致"));
    }
    let volume_root = staging.join("volumes");
    let mut actual_volumes = BTreeSet::new();
    for entry in walkdir::WalkDir::new(&volume_root).follow_links(false) {
        let entry = entry.map_err(|_| corrupt_backup("恢复卷目录不可读"))?;
        if entry.file_type().is_file() {
            actual_volumes.insert(relative_utf8(staging, entry.path())?);
        }
    }
    let expected_volumes: BTreeSet<String> = manifest.volumes.iter().map(|volume| volume.member.clone()).collect();
    if actual_volumes != expected_volumes || expected_volumes.len() != manifest.volumes.len() {
        return Err(corrupt_backup("备份卷成员集合与清单不一致"));
    }
    Ok(())
}

fn validate_volume_tar(path: &Path) -> Result<(), CommandError> {
    let mut archive = tar::Archive::new(fs::File::open(path).map_err(|_| corrupt_backup("卷归档不可读"))?);
    let mut count = 0usize;
    for entry in archive.entries().map_err(|_| corrupt_backup("卷归档目录损坏"))? {
        let entry = entry.map_err(|_| corrupt_backup("卷归档成员损坏"))?;
        let path = entry.path().map_err(|_| corrupt_backup("卷成员路径损坏"))?;
        if path.is_absolute() || path.components().any(|part| !matches!(part, std::path::Component::Normal(_) | std::path::Component::CurDir)) {
            return Err(corrupt_backup("卷归档包含越界路径"));
        }
        if !entry.header().entry_type().is_file() && !entry.header().entry_type().is_dir() {
            return Err(corrupt_backup("卷归档包含链接或特殊文件"));
        }
        count += 1;
        if count > 2_000_000 {
            return Err(corrupt_backup("卷归档成员数量超过上限"));
        }
    }
    if count == 0 {
        return Err(corrupt_backup("卷归档为空"));
    }
    Ok(())
}

fn validate_manifest(
    manifest: &AppBackupManifest,
    record: &FadeAppBackupRecord,
    workspace_id: &str,
    app: Option<&FadeApplication>,
) -> Result<(), CommandError> {
    let logical: BTreeSet<&str> = manifest.volumes.iter().map(|volume| volume.logical_name.as_str()).collect();
    if manifest.schema_version != 1 || manifest.backup_id != record.backup_id
        || manifest.workspace_id != workspace_id
        || record.workspace_id != workspace_id
        || manifest.app_id != record.app_id
        || app.is_some_and(|a| {
            a.envelope.workspace_id != workspace_id
                || a.app_id != manifest.app_id
                || a.source_template_id.as_ref() != Some(&manifest.template_id)
        })
        || manifest.release_id != record.release_id || manifest.config_files.is_empty() || manifest.volumes.is_empty()
        || logical.len() != manifest.volumes.len()
        || record.format_version != 1 || record.source_host_id.trim().is_empty()
    {
        return Err(corrupt_backup("备份身份、空间、版本或格式不匹配"));
    }
    Ok(())
}

fn prepare_remote_config_snapshot(
    local_root: &Path,
    snapshot_dir: &Path,
    wp_bind_tar: Option<&Path>,
) -> Result<(), CommandError> {
    secure_directory(snapshot_dir)?;
    let (entries, _) = collect_config(local_root)?;
    for entry in entries {
        let dest = snapshot_dir.join(&entry.relative);
        if entry.directory {
            secure_directory(&dest)?;
        } else {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| backup_error(format!("创建配置快照目录失败: {e}")))?;
            }
            fs::copy(&entry.absolute, &dest).map_err(|e| backup_error(format!("复制应用配置快照失败: {e}")))?;
        }
    }
    if let Some(tar_path) = wp_bind_tar {
        for sub in ["wp-content/themes", "wp-content/plugins"] {
            let target_sub = snapshot_dir.join(sub);
            if target_sub.exists() {
                fs::remove_dir_all(&target_sub).map_err(|e| backup_error(format!("清理旧 wp-content 快照失败: {e}")))?;
            }
            fs::create_dir_all(&target_sub).map_err(|e| backup_error(format!("重建 wp-content 快照目录失败: {e}")))?;
        }
        let mut archive = tar::Archive::new(
            fs::File::open(tar_path).map_err(|_| corrupt_backup("远端 wp-content 归档不可读"))?,
        );
        let mut count = 0usize;
        let mut total_bytes = 0u64;
        for item in archive.entries().map_err(|_| corrupt_backup("远端 wp-content 归档损坏"))? {
            let mut item = item.map_err(|_| corrupt_backup("远端 wp-content 归档成员损坏"))?;
            let path = item.path().map_err(|_| corrupt_backup("远端 wp-content 路径损坏"))?.into_owned();
            let rel = relative_utf8(Path::new(""), &path)?;
            if !(rel == "wp-content/themes"
                || rel == "wp-content/plugins"
                || rel.starts_with("wp-content/themes/")
                || rel.starts_with("wp-content/plugins/"))
            {
                return Err(corrupt_backup("远端 wp-content 归档包含越界路径"));
            }
            count += 1;
            if count > 10_000 {
                return Err(corrupt_backup("远端 wp-content 文件数量超过上限"));
            }
            let dest = snapshot_dir.join(&rel);
            if item.header().entry_type().is_dir() {
                fs::create_dir_all(&dest).map_err(|e| backup_error(format!("创建 wp-content 目录失败: {e}")))?;
                continue;
            }
            if !item.header().entry_type().is_file() {
                return Err(corrupt_backup("远端 wp-content 包含符号链接或特殊文件，已拒绝"));
            }
            let size = item.size();
            total_bytes = total_bytes.saturating_add(size);
            if size > MAX_CONFIG_FILE_BYTES || total_bytes > MAX_CONFIG_TOTAL_BYTES {
                return Err(corrupt_backup("远端 wp-content 大小超过恢复限制"));
            }
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| backup_error(format!("创建 wp-content 父目录失败: {e}")))?;
            }
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o644);
            }
            let mut out = opts.open(&dest).map_err(|e| backup_error(format!("写入 wp-content 快照失败: {e}")))?;
            let copied = std::io::copy(&mut item, &mut out).map_err(|e| corrupt_backup(format!("解包 wp-content 失败: {e}")))?;
            if copied != size {
                return Err(corrupt_backup("远端 wp-content 成员长度不完整"));
            }
            out.sync_all().map_err(|e| backup_error(format!("wp-content 刷盘失败: {e}")))?;
        }
    }
    Ok(())
}

pub(super) struct RestoreSpec<'a> {
    pub backup_id: &'a str,
    pub target_host: &'a str,
    pub host_port: u16,
    pub migration: Option<&'a FadeDeployment>,
}

impl CommandBus {
    pub(super) async fn backup_local_application(
        &self,
        store: &mut WorkspacePartitionStore,
        app: &FadeApplication,
        deployment_id: Option<&str>,
    ) -> Result<FadeAppBackupRecord, CommandError> {
        let dep = store.deployments.iter().find(|dep| {
            dep.app_id == app.app_id && dep.target_host_id == "local"
                && deployment_id.is_none_or(|id| id == dep.deployment_id)
        }).cloned().ok_or_else(|| backup_error("未找到唯一的本地应用部署"))?;
        if dep.driver_kind != "docker_compose" {
            return Err(backup_error("只有真实本地 Compose 部署可以备份"));
        }
        let release = store.releases.iter().find(|release| release.release_id == dep.release_id && release.app_id == app.app_id)
            .cloned().ok_or_else(|| backup_error("应用版本记录缺失"))?;
        let root = super::direct_move::runtime_root(self, app, &dep, &store.direct_moves)?;
        let runtime = self.prepare_app_runtime(&root, app.source_template_id.as_deref().ok_or_else(|| backup_error("应用模板缺失"))?,
            &app.name, &release.version, dep.host_port, Some(&release.artifact_sha256))?;
        let was_running = wpmmcc_env_providers::compose_service_is_running(&runtime.ctx, &runtime.spec).await
            .map_err(crate::env_err_to_cmd_err)?;
        let engine = select_source_engine(&runtime, if was_running { dep.container_id.as_deref() } else { None }).await?;
        if was_running && !runtime.probe(dep.container_id.as_deref()).await {
            return Err(backup_error("运行中应用未通过容器身份与健康检查，未停机"));
        }
        let backup_id = format!("fbak_{}", &Uuid::new_v4().simple().to_string()[..16]);
        let backups = self.fade_workspace_dir(&app.envelope.workspace_id).join("backups");
        let staging = backups.join(".staging").join(format!("{backup_id}-{}", Uuid::new_v4().simple()));
        let staging_guard = new_staging(&staging)?;
        if was_running && let Err(err) = runtime.down(self).await {
            self.mark_deployment_unknown(store, &dep.deployment_id, &err.message)?;
            return Err(err);
        }

        let created_at = Utc::now().to_rfc3339();
        let logical = runtime.logical_volumes();
        let source_volumes = runtime.volumes();
        let mut volumes = Vec::new();
        let mut volume_files = Vec::new();
        let mut package_result: Result<String, CommandError> = Ok(String::new());
        for (index, (logical_name, source_name)) in logical.iter().zip(source_volumes.iter()).enumerate() {
            let path = staging.join(format!("volume-{index}.tar"));
            match export_volume(&engine, &runtime, source_name, &path).await {
                Ok(digest) => {
                    volumes.push(BackupVolume {
                        logical_name: (*logical_name).into(), source_name: source_name.clone(),
                        member: format!("volumes/volume-{index}.tar"), bytes: digest.bytes, sha256: digest.sha256,
                    });
                    volume_files.push(path);
                }
                Err(err) => {
                    package_result = Err(err);
                    break;
                }
            }
        }
        let final_archive = backups.join(format!("{backup_id}.tar.zst"));
        let mut record = FadeAppBackupRecord {
            backup_id: backup_id.clone(), workspace_id: app.envelope.workspace_id.clone(), app_id: app.app_id.clone(),
            release_id: release.release_id.clone(), archive_path: final_archive.to_string_lossy().into_owned(),
            sha256: String::new(), created_at: created_at.clone(), format_version: 1, source_host_id: "local".into(),
        };
        if package_result.is_ok() {
            let manifest = AppBackupManifest {
                schema_version: 1, backup_id: backup_id.clone(), workspace_id: app.envelope.workspace_id.clone(),
                app_id: app.app_id.clone(), app_name: app.name.clone(), release_id: release.release_id.clone(),
                template_id: app.source_template_id.clone().unwrap_or_default(), version: release.version.clone(),
                project_id: runtime.ctx.project_id.clone(), source_digest: runtime.digest.clone(),
                artifact_digest: release.artifact_sha256.clone(), engine: engine.clone(),
                created_at, config_files: BTreeMap::new(), volumes,
            };
            let root_clone = root.clone();
            let staging_clone = staging.clone();
            package_result = match tokio::task::spawn_blocking(move || {
                package_backup(root_clone, manifest, volume_files, staging_clone, final_archive)
            }).await {
                Ok(result) => result,
                Err(err) => Err(backup_error(format!("备份打包任务失败: {err}"))),
            };
            if let Ok(sha) = &package_result {
                record.sha256 = sha.clone();
            }
        }
        drop(staging_guard);

        let restart = if was_running { runtime.up(self).await.map(Some) } else { Ok(None) };
        if let Some(dep_mut) = store.deployments.iter_mut().find(|item| item.deployment_id == dep.deployment_id) {
            match &restart {
                Ok(Some(container)) => {
                    dep_mut.container_id = Some(container.clone());
                    dep_mut.runtime_state = "runtime_running".into();
                    dep_mut.business_health_state = "business_healthy".into();
                    dep_mut.last_error = None;
                }
                Ok(None) => {
                    dep_mut.runtime_state = "stopped".into();
                    dep_mut.business_health_state = "unknown".into();
                }
                Err(err) => {
                    dep_mut.runtime_state = "unknown".into();
                    dep_mut.business_health_state = "unknown".into();
                    dep_mut.last_error = Some(err.message.clone());
                }
            }
            dep_mut.last_health_checked_at = Some(Utc::now().to_rfc3339());
        }
        match package_result {
            Ok(_) => {
                store.backups.push(record.clone());
                self.save_backup_state(store, app, &dep, &release)?;
                if let Err(err) = restart {
                    return Err(backup_error(format!("备份 `{}` 已保留，但原应用未能恢复运行: {}", record.backup_id, err.message)));
                }
                Ok(record)
            }
            Err(original) => {
                self.save_backup_state(store, app, &dep, &release)?;
                if let Err(restart) = restart {
                    Err(backup_error(format!("{}；原应用也未能恢复运行: {}", original.message, restart.message)))
                } else {
                    Err(original)
                }
            }
        }
    }

    fn save_backup_state(
        &self,
        store: &WorkspacePartitionStore,
        app: &FadeApplication,
        dep: &FadeDeployment,
        release: &FadeRelease,
    ) -> Result<(), CommandError> {
        let workspace = &app.envelope.workspace_id;
        self.save_workspace_partition(workspace, store)?;
        let current = store.deployments.iter().find(|item| item.deployment_id == dep.deployment_id)
            .ok_or_else(|| backup_error("备份后找不到源部署"))?;
        self.sync_app_deployment_container(workspace, app, current, &release.version)?;
        Ok(())
    }

    fn mark_deployment_unknown(&self, store: &mut WorkspacePartitionStore, deployment_id: &str, message: &str) -> Result<(), CommandError> {
        let workspace = store.deployments.iter().find(|dep| dep.deployment_id == deployment_id)
            .map(|dep| dep.envelope.workspace_id.clone()).ok_or_else(|| backup_error("部署记录缺失"))?;
        if let Some(dep) = store.deployments.iter_mut().find(|dep| dep.deployment_id == deployment_id) {
            dep.runtime_state = "unknown".into();
            dep.business_health_state = "unknown".into();
            dep.last_error = Some(message.into());
        }
        self.save_workspace_partition(&workspace, store)
    }

    pub(super) async fn backup_remote_application(
        &self,
        store: &mut WorkspacePartitionStore,
        app: &FadeApplication,
        deployment_id: Option<&str>,
    ) -> Result<FadeAppBackupRecord, CommandError> {
        let dep = store.deployments.iter().find(|dep| {
            dep.app_id == app.app_id && dep.target_host_id != "local"
                && deployment_id.is_none_or(|id| id == dep.deployment_id)
        }).cloned().ok_or_else(|| backup_error("未找到唯一的远程应用部署"))?;
        if dep.driver_kind != "remote_ssh_compose" {
            return Err(backup_error("只有真实远程 SSH Compose 部署可以备份"));
        }
        let release = store.releases.iter().find(|release| release.release_id == dep.release_id && release.app_id == app.app_id)
            .cloned().ok_or_else(|| backup_error("应用版本记录缺失"))?;
        let root = super::direct_move::runtime_root(self, app, &dep, &store.direct_moves)?;
        let expected = self.remote_source_digest(&root, &app.app_id, &dep.target_host_id, &dep.release_id)?;
        let runtime = self.prepare_app_runtime(&root, app.source_template_id.as_deref().ok_or_else(|| backup_error("应用模板缺失"))?,
            &app.name, &release.version, dep.host_port, Some(&expected))?;
        let state = self.load_remote_runtime_state(&runtime, &app.app_id, &dep.target_host_id, &dep.release_id)?;
        let (target, mut session) = self.connect_remote(&dep.target_host_id).await?;
        let dir = super::remote_app::release_dir(&app.app_id, &dep.release_id)?;
        super::remote_app::verify_remote_digests(&mut session, &dir, &target.auth, &state.file_digests).await?;
        let running = super::remote_app::check_remote_containers(&mut session, &dir, &target, &state).await?;
        let backup_id = format!("fbak_{}", &Uuid::new_v4().simple().to_string()[..16]);
        let nonce = Uuid::new_v4().simple().to_string();
        let remote_staging = format!("{}/backups/.staging/{backup_id}-{nonce}", super::remote_app::remote_root(&app.app_id)?);
        let backups = self.fade_workspace_dir(&app.envelope.workspace_id).join("backups");
        let staging = backups.join(".staging").join(format!("{backup_id}-{nonce}"));
        let staging_guard = new_staging(&staging)?;
        if running && let Err(err) = super::remote_app::remote_down(&mut session, &dir, &runtime.ctx.project_id, &target.auth).await {
            session.close().await;
            self.mark_deployment_unknown(store, &dep.deployment_id, &err.message)?;
            return Err(err);
        }

        let created_at = Utc::now().to_rfc3339();
        let logical = runtime.logical_volumes();
        let source_volumes = runtime.volumes();
        let export_result = async {
            session.ensure_remote_dir(&remote_staging, Some(&target.auth)).await.map_err(crate::remote_err_to_cmd_err)?;
            super::remote_app::exec_ok(&mut session, &format!("chmod 700 {}", shell_single_quote(&remote_staging)), &target.auth).await?;
            let mut volumes = Vec::new();
            let mut volume_files = Vec::new();
            for (index, (logical_name, source_name)) in logical.iter().zip(source_volumes.iter()).enumerate() {
                super::remote_app::exec_ok(&mut session, &format!("docker volume inspect {}", shell_single_quote(source_name)), &target.auth).await?;
                let remote_file = format!("{remote_staging}/volume-{index}.tar");
                let command = format!(
                    "umask 077; docker run --rm --pull never --network none --cap-drop ALL --cap-add DAC_OVERRIDE --security-opt no-new-privileges --user 0:0 --volume {} --entrypoint tar {} -c -C /source . > {}",
                    shell_single_quote(&format!("{source_name}:/source:ro")),
                    shell_single_quote(engine_image(&runtime)),
                    shell_single_quote(&remote_file),
                );
                super::remote_app::exec_ok(&mut session, &command, &target.auth).await?;
                let digest_output = super::remote_app::exec_ok(&mut session, &format!(
                    "(sha256sum {0} 2>/dev/null || shasum -a 256 {0})", shell_single_quote(&remote_file)
                ), &target.auth).await?;
                let remote_sha = digest_output.split_whitespace().next().unwrap_or_default().to_string();
                let local_file = staging.join(format!("volume-{index}.tar"));
                let (bytes, downloaded_sha) = session.sftp_download_file(&remote_file, &local_file, MAX_BACKUP_BYTES).await
                    .map_err(crate::remote_err_to_cmd_err)?;
                if downloaded_sha != remote_sha {
                    return Err(corrupt_backup("远程卷归档传输摘要不匹配"));
                }
                volumes.push(BackupVolume {
                    logical_name: (*logical_name).into(), source_name: source_name.clone(),
                    member: format!("volumes/volume-{index}.tar"), bytes, sha256: downloaded_sha,
                });
                volume_files.push(local_file);
            }
            let mut wp_bind_local: Option<PathBuf> = None;
            if runtime.web == "wordpress" {
                let sym_chk = super::remote_app::exec_ok(
                    &mut session,
                    &format!(
                        "cd {} && if [ -n \"$(find wp-content/themes wp-content/plugins -type l 2>/dev/null)\" ]; then echo SYMLINK_FOUND; fi",
                        shell_single_quote(&dir)
                    ),
                    &target.auth,
                )
                .await?;
                if sym_chk.contains("SYMLINK_FOUND") {
                    return Err(corrupt_backup("远端 WordPress wp-content 包含符号链接，拒绝备份"));
                }
                let remote_wp_tar = format!("{remote_staging}/wp-bind-content.tar");
                super::remote_app::exec_ok(
                    &mut session,
                    &format!(
                        "umask 077; tar -cf {} -C {} wp-content/themes wp-content/plugins",
                        shell_single_quote(&remote_wp_tar),
                        shell_single_quote(&dir),
                    ),
                    &target.auth,
                )
                .await?;
                let digest_out = super::remote_app::exec_ok(
                    &mut session,
                    &format!(
                        "(sha256sum {0} 2>/dev/null || shasum -a 256 {0})",
                        shell_single_quote(&remote_wp_tar)
                    ),
                    &target.auth,
                )
                .await?;
                let remote_wp_sha = digest_out.split_whitespace().next().unwrap_or_default().to_string();
                let local_wp_tar = staging.join("wp-bind-content.tar");
                let (_wp_bytes, dl_wp_sha) = session
                    .sftp_download_file(&remote_wp_tar, &local_wp_tar, MAX_CONFIG_TOTAL_BYTES)
                    .await
                    .map_err(crate::remote_err_to_cmd_err)?;
                if dl_wp_sha != remote_wp_sha {
                    return Err(corrupt_backup("远端 WordPress wp-content 传输摘要不匹配"));
                }
                wp_bind_local = Some(local_wp_tar);
            }
            Ok((volumes, volume_files, wp_bind_local))
        }.await;
        let cleanup_remote = super::remote_app::exec_ok(&mut session, &format!(
            "rm -rf -- {} && test ! -e {}", shell_single_quote(&remote_staging), shell_single_quote(&remote_staging)
        ), &target.auth).await;
        session.close().await;
        let package_result: Result<String, CommandError> = match (export_result, cleanup_remote) {
            (Ok((volumes, volume_files, wp_bind_local)), Ok(_)) => {
                let manifest = AppBackupManifest {
                    schema_version: 1, backup_id: backup_id.clone(), workspace_id: app.envelope.workspace_id.clone(),
                    app_id: app.app_id.clone(), app_name: app.name.clone(), release_id: release.release_id.clone(),
                    template_id: app.source_template_id.clone().unwrap_or_default(), version: release.version.clone(),
                    project_id: runtime.ctx.project_id.clone(), source_digest: runtime.digest.clone(),
                    artifact_digest: state.artifact_digest.clone(), engine: "docker".into(), created_at: created_at.clone(),
                    config_files: BTreeMap::new(), volumes,
                };
                let final_archive = backups.join(format!("{backup_id}.tar.zst"));
                let root_clone = root.clone();
                let staging_clone = staging.clone();
                match tokio::task::spawn_blocking(move || {
                    let config_src = if let Some(wp_tar) = wp_bind_local.as_deref() {
                        let snap = staging_clone.join("config-snapshot");
                        prepare_remote_config_snapshot(&root_clone, &snap, Some(wp_tar))?;
                        snap
                    } else {
                        root_clone
                    };
                    package_backup(config_src, manifest, volume_files, staging_clone, final_archive)
                }).await {
                    Ok(result) => result,
                    Err(err) => Err(backup_error(format!("远程备份打包任务失败: {err}"))),
                }
            }
            (Err(original), Ok(_)) => Err(original),
            (Ok(_), Err(cleanup)) => Err(cleanup),
            (Err(original), Err(cleanup)) => Err(backup_error(format!("{}；远端暂存清理失败: {}", original.message, cleanup.message))),
        };
        drop(staging_guard);

        let restart = if running {
            self.manage_remote_app(&runtime, &app.app_id, &dep.target_host_id, &dep.release_id, "start").await
        } else {
            Ok(None)
        };
        if let Some(dep_mut) = store.deployments.iter_mut().find(|item| item.deployment_id == dep.deployment_id) {
            match &restart {
                Ok(Some(observed)) => {
                    dep_mut.container_id = Some(observed.web_container_id.clone());
                    dep_mut.access_url = Some(observed.access_url.clone());
                    dep_mut.runtime_state = "runtime_running".into();
                    dep_mut.business_health_state = "business_healthy".into();
                    dep_mut.last_error = None;
                }
                Ok(None) => {
                    dep_mut.runtime_state = "stopped".into();
                    dep_mut.business_health_state = "unknown".into();
                }
                Err(err) => {
                    dep_mut.runtime_state = "unknown".into();
                    dep_mut.business_health_state = "unknown".into();
                    dep_mut.last_error = Some(err.message.clone());
                }
            }
            dep_mut.last_health_checked_at = Some(Utc::now().to_rfc3339());
        }
        match package_result {
            Ok(sha) => {
                let record = FadeAppBackupRecord {
                    backup_id: backup_id.clone(), workspace_id: app.envelope.workspace_id.clone(), app_id: app.app_id.clone(),
                    release_id: release.release_id.clone(), archive_path: backups.join(format!("{backup_id}.tar.zst")).to_string_lossy().into_owned(),
                    sha256: sha, created_at, format_version: 1, source_host_id: dep.target_host_id.clone(),
                };
                store.backups.push(record.clone());
                self.save_backup_state(store, app, &dep, &release)?;
                if let Err(err) = restart {
                    return Err(backup_error(format!("备份 `{}` 已保留，但原远程应用未能恢复运行: {}", record.backup_id, err.message)));
                }
                Ok(record)
            }
            Err(original) => {
                self.save_backup_state(store, app, &dep, &release)?;
                if let Err(restart) = restart {
                    Err(backup_error(format!("{}；原远程应用也未能恢复运行: {}", original.message, restart.message)))
                } else {
                    Err(original)
                }
            }
        }
    }
    pub(super) async fn restore_backup_independent(
        &self,
        store: &mut WorkspacePartitionStore,
        workspace_id: &str,
        source_app: Option<&FadeApplication>,
        spec: RestoreSpec<'_>,
    ) -> Result<Value, CommandError> {
        let backup_id = spec.backup_id;
        let target_host = spec.target_host;
        let host_port = spec.host_port;
        let migration = spec.migration;
        if host_port == 0 || (target_host == "local" && StdTcpListener::bind(("127.0.0.1", host_port)).is_err()) {
            return Err(fade_err(ErrorCode::ResourceBusy, "独立恢复需要一个新的可用本机端口", ""));
        }
        let record = store
            .backups
            .iter()
            .find(|record| {
                record.backup_id == backup_id
                    && record.workspace_id == workspace_id
                    && source_app.is_none_or(|app| record.app_id == app.app_id)
            })
            .cloned()
            .ok_or_else(|| corrupt_backup("应用备份不存在"))?;
        let backups = self.fade_workspace_dir(workspace_id).join("backups");
        let archive = self.verify_backup_path(&record, &backups)?;
        let staging = backups.join(".staging").join(format!("restore-{}-{}", record.backup_id, Uuid::new_v4().simple()));
        let extracted = tokio::task::spawn_blocking(move || extract_backup(archive, staging)).await
            .map_err(|e| backup_error(format!("恢复校验任务失败: {e}")))??;
        validate_manifest(&extracted.manifest, &record, workspace_id, source_app)?;
        let tpl_entry = super::builtin_fade_public_templates()
            .into_iter()
            .find(|t| t.template_id == extracted.manifest.template_id)
            .ok_or_else(|| corrupt_backup("备份引用的官方应用模板未知"))?;
        if let Some(source_release) = store.releases.iter().find(|release| {
            release.release_id == record.release_id && release.app_id == record.app_id
        }) {
            if extracted.manifest.version != source_release.version
                || extracted.manifest.artifact_digest != source_release.artifact_sha256
            {
                return Err(corrupt_backup("备份模板、版本或源摘要与当前记录不一致"));
            }
        } else {
            if migration.is_some() {
                return Err(corrupt_backup("热迁移要求源版本记录存在"));
            }
            if extracted.manifest.version != tpl_entry.version {
                return Err(corrupt_backup("备份版本与官方模板不匹配"));
            }
            // Standalone post-uninstall restore: verify extracted config against bundled official template
            self.prepare_app_runtime(
                &extracted.config_dir,
                &extracted.manifest.template_id,
                &extracted.manifest.app_name,
                &extracted.manifest.version,
                host_port,
                Some(&extracted.manifest.source_digest),
            )
            .map_err(|_| corrupt_backup("独立恢复配置未通过官方模板校验"))?;
        }

        let new_app_id = if let Some(app) = source_app.filter(|_| migration.is_some()) {
            app.app_id.clone()
        } else {
            format!("fapp_{}", &Uuid::new_v4().simple().to_string()[..16])
        };
        let new_release_id = format!("frel_{}", &Uuid::new_v4().simple().to_string()[..16]);
        let new_deployment_id = format!("fdep_{}", &Uuid::new_v4().simple().to_string()[..16]);
        let new_project_id = format!("proj_{}", Uuid::new_v4().simple());
        let new_name = if let Some(app) = source_app.filter(|_| migration.is_some()) {
            app.name.clone()
        } else {
            format!("{} · 恢复演练", extracted.manifest.app_name)
        };
        let mut new_root = self.fade_workspace_dir(workspace_id).join("apps").join(&new_app_id);
        if migration.is_some() {
            let releases = new_root.join(".fade-releases");
            secure_directory(&releases)?;
            new_root = releases.join(&new_release_id);
        }
        if new_root.exists() {
            return Err(backup_error("独立恢复目标目录意外存在"));
        }
        rewrite_restored_project(&extracted.config_dir, &new_project_id, &new_name)?;
        fs::rename(&extracted.config_dir, &new_root).map_err(|e| backup_error(format!("创建独立恢复目录失败: {e}")))?;
        let copied_secrets = match self.copy_backup_secrets(&new_root, &extracted.manifest.project_id, &new_root, &new_project_id) {
            Ok(keys) => keys,
            Err(err) => {
                fs::remove_dir_all(&new_root).map_err(|cleanup| backup_error(format!("{}；清理恢复目录失败: {cleanup}", err.message)))?;
                return Err(err);
            }
        };
        let mut created_volumes = Vec::new();
        let prepared: Result<(Runtime, String, String, String), CommandError> = async {
            let new_digest = app_source_digest(&new_root)?;
            let runtime = self.prepare_app_runtime(&new_root, &extracted.manifest.template_id, &new_name,
                &extracted.manifest.version, host_port, Some(&new_digest))?;
            if runtime.ctx.project_id != new_project_id {
                return Err(backup_error("恢复后的项目身份不一致"));
            }
            if target_host != "local" {
                let imports: Vec<_> = extracted.manifest.volumes.iter().map(|volume| super::remote_app::RemoteVolumeImport {
                    logical_name: volume.logical_name.clone(),
                    archive: extracted.staging_dir.join(&volume.member),
                    sha256: volume.sha256.clone(),
                }).collect();
                let observed = Box::pin(self.deploy_remote_app(&runtime, &new_app_id, &new_release_id, target_host, Some(&imports))).await?;
                return Ok((runtime, observed.artifact_digest, observed.web_container_id, observed.access_url));
            }
            ensure_target_engine(&extracted.manifest.engine).await?;
            for (source, target) in extracted.manifest.volumes.iter().zip(runtime.volumes()) {
                let archive = extracted.staging_dir.join(&source.member);
                let nonce = Uuid::new_v4().simple().to_string();
                import_volume(&extracted.manifest.engine, &runtime, &target, &archive, &nonce).await?;
                created_volumes.push((target, nonce));
            }
            let container = runtime.up(self).await?;
            Ok((runtime, new_digest, container, format!("http://127.0.0.1:{host_port}")))
        }.await;
        let (runtime, new_digest, container, access_url) = match prepared {
            Ok(prepared) => prepared,
            Err(original) => {
                let cleanup = self.cleanup_failed_restore(&new_root, &new_project_id, &copied_secrets, &extracted.manifest.engine, &created_volumes).await;
                if let Err(cleanup) = cleanup {
                    return Err(backup_error(format!("{}；{}", original.message, cleanup.message)));
                }
                return Err(original);
            }
        };
        let driver = if target_host == "local" { "docker_compose" } else { "remote_ssh_compose" };
        let now = Utc::now().to_rfc3339();
        let (ws_type, org_id, owner_id, created_by, policy_version, export_allowed, license_spdx) =
            if let Some(app) = source_app {
                (
                    app.envelope.workspace_type,
                    app.envelope.organization_id.clone(),
                    app.envelope.owner_id.clone(),
                    app.envelope.created_by.clone(),
                    app.envelope.policy_version,
                    app.envelope.export_allowed,
                    app.license_spdx.clone(),
                )
            } else {
                let reg = self.load_fade_registry()?;
                let ws = reg
                    .workspaces
                    .iter()
                    .find(|w| w.workspace_id == workspace_id)
                    .ok_or_else(|| corrupt_backup("备份所属工作空间不存在"))?;
                let owner = ws
                    .organization_id
                    .clone()
                    .unwrap_or_else(|| "local_personal".into());
                let member = ws
                    .active_member_id
                    .clone()
                    .unwrap_or_else(|| "local_personal".into());
                (
                    ws.workspace_type,
                    ws.organization_id.clone(),
                    owner,
                    member,
                    ws.policy_version,
                    ws.workspace_type == FadeWorkspaceType::Personal,
                    tpl_entry.license_spdx.clone(),
                )
            };
        let envelope = |asset_type: FadeAssetType, id: &str, name: String, host: Option<String>| FadeAssetEnvelope {
            workspace_id: workspace_id.to_string(),
            workspace_type: ws_type,
            organization_id: org_id.clone(),
            asset_type,
            asset_id: id.into(),
            display_name: name,
            owner_id: owner_id.clone(),
            created_by: created_by.clone(),
            policy_version,
            host_id: host,
            remote_only: false,
            export_allowed,
            created_at: now.clone(),
            updated_at: now.clone(),
        };
        let mut application = FadeApplication {
            envelope: envelope(FadeAssetType::Application, &new_app_id, new_name.clone(), None),
            app_id: new_app_id.clone(), name: new_name, app_type: wpmmcc_protocol::FadeAppType::ContainerService, origin_kind: "direct_template".into(),
            source_template_id: Some(extracted.manifest.template_id.clone()), source_project_id: None, source_project_root_path: None, source_archive_path: None,
            has_source_code: false, license_spdx,
            license_allows_modification: false, active_release_id: Some(new_release_id.clone()),
            shortcut_spec: None, data_connection_spec: None, workflow_node_capable: true, workflow_node_descriptor: None,
        };
        let release = FadeRelease {
            envelope: envelope(FadeAssetType::Release, &new_release_id, format!("{}@{}", application.name, release_version(&extracted.manifest)), None),
            release_id: new_release_id.clone(), app_id: new_app_id.clone(), version: extracted.manifest.version.clone(),
            artifact_sha256: new_digest, source_project_id: None, source_checkpoint_id: Some(record.backup_id.clone()),
            entrypoint_spec: driver.into(), default_port: host_port,
            notes: format!("Independent restore from backup `{}`", record.backup_id),
        };
        let mut deployment = FadeDeployment {
            envelope: envelope(FadeAssetType::Deployment, &new_deployment_id, format!("{}@{target_host}", application.name), Some(target_host.into())),
            deployment_id: new_deployment_id.clone(), app_id: new_app_id.clone(), release_id: new_release_id.clone(),
            previous_release_id: None, target_host_id: target_host.into(), host_port, driver_kind: driver.into(),
            runtime_state: "runtime_running".into(), business_health_state: "business_healthy".into(), runtime_pid: None,
            access_url: Some(access_url), container_id: Some(container.clone()),
            attached_volume_ids: runtime.volumes(), last_health_checked_at: Some(now), last_error: None,
        };
        let before = store.clone();
        if let Some(source) = migration {
            let src_app = source_app.ok_or_else(|| backup_error("迁移要求源应用记录存在"))?;
            application = src_app.clone();
            application.active_release_id = Some(new_release_id.clone());
            deployment.previous_release_id = Some(source.release_id.clone());
            store.direct_moves.insert(new_app_id.clone(), super::direct_move::DirectMove::new_restored(
                source.clone(),
                new_release_id.clone(),
                new_deployment_id.clone(),
                target_host.to_string(),
                host_port,
                record.backup_id.clone(),
            ));
            store.applications.retain(|item| item.app_id != new_app_id);
            store.deployments.retain(|item| item.deployment_id != source.deployment_id);
        }
        let persist = (|| -> Result<String, CommandError> {
            let cid = self.sync_app_deployment_container(workspace_id, &application, &deployment, &release.version)?;
            deployment.container_id = Some(cid.clone());
            store.applications.push(application.clone());
            store.releases.push(release.clone());
            store.deployments.push(deployment.clone());
            self.save_workspace_partition(workspace_id, store)?;
            Ok(cid)
        })();
        let paired = match persist {
            Ok(cid) => cid,
            Err(original) => {
                *store = before;
                let down = if target_host == "local" {
                    runtime.down(self).await
                } else {
                    self.manage_remote_app(&runtime, &new_app_id, target_host, &new_release_id, "stop").await.map(|_| ())
                };
                if let Err(err) = down {
                    return Err(backup_error(format!("{}；目标 {new_app_id} 停止失败，已保留恢复材料: {}", original.message, err.message)));
                }
                self.remove_app_deployment_containers(workspace_id, &new_app_id, &[new_deployment_id])?;
                if target_host != "local" {
                    return Err(backup_error(format!("{}；远端目标 {new_app_id} 已停止，保留卷及配置待核查", original.message)));
                }
                self.cleanup_failed_restore(&new_root, &new_project_id, &copied_secrets, &extracted.manifest.engine, &created_volumes).await?;
                return Err(original);
            }
        };
        Ok(json!({
            "restored": true,
            "independent_target": migration.is_none(),
            "migrated": migration.is_some(),
            "backup": record,
            "application": application,
            "release": release,
            "deployment": deployment,
            "container_id": paired,
        }))
    }

    fn verify_backup_path(&self, record: &FadeAppBackupRecord, backups: &Path) -> Result<PathBuf, CommandError> {
        if record.format_version != 1 || record.source_host_id.trim().is_empty() {
            return Err(corrupt_backup("旧 JSON 元数据备份不含可恢复数据，已拒绝"));
        }
        let expected_name = format!("{}.tar.zst", record.backup_id);
        let candidate = PathBuf::from(&record.archive_path);
        if candidate != backups.join(&expected_name) || !fs::symlink_metadata(&candidate).is_ok_and(|m| m.is_file()) {
            return Err(corrupt_backup("备份必须是当前空间中的普通文件"));
        }
        let canonical_root = fs::canonicalize(backups).map_err(|_| corrupt_backup("备份目录不存在"))?;
        let canonical = fs::canonicalize(&candidate).map_err(|_| corrupt_backup("备份归档不存在"))?;
        if !canonical.starts_with(&canonical_root) || canonical.file_name().and_then(|v| v.to_str()) != Some(expected_name.as_str())
            || !fs::metadata(&canonical).map(|m| m.is_file()).unwrap_or(false)
        {
            return Err(corrupt_backup("备份路径越界或文件名不匹配"));
        }
        if sha256_file_streaming(&canonical).map_err(pm_err_to_backup)? != record.sha256 {
            return Err(corrupt_backup("备份归档摘要不匹配"));
        }
        Ok(canonical)
    }

    fn copy_backup_secrets(
        &self,
        source_root: &Path,
        source_project_id: &str,
        target_root: &Path,
        target_project_id: &str,
    ) -> Result<Vec<String>, CommandError> {
        let secrets = self.effective_secrets();
        let statuses = list_secret_keys(&secrets, source_root, source_project_id, Some("dev")).map_err(pm_err_to_backup)?;
        if statuses.iter().any(|status| !status.configured) {
            return Err(backup_error("原项目的密钥托管项不完整，无法独立恢复"));
        }
        let values = resolve_runtime_secrets(&secrets, source_root, source_project_id, "dev");
        if statuses.iter().any(|status| !values.contains_key(&status.key)) {
            return Err(backup_error("原项目密钥无法读取"));
        }
        let mut copied = Vec::new();
        for status in statuses {
            let value = values.get(&status.key).ok_or_else(|| backup_error("原项目密钥无法读取"))?;
            if let Err(err) = set_secret(&secrets, target_root, target_project_id, "dev", &status.key, value) {
                let mut cleanup_errors = Vec::new();
                let mut cleanup_keys = copied;
                cleanup_keys.push(status.key.clone());
                cleanup_keys.sort();
                cleanup_keys.dedup();
                for key in cleanup_keys {
                    if let Err(cleanup) = secrets.delete(target_project_id, "dev", &key) {
                        cleanup_errors.push(cleanup.to_string());
                    }
                }
                if !cleanup_errors.is_empty() {
                    return Err(backup_error(format!("{err}；新项目密钥清理失败")));
                }
                return Err(pm_err_to_backup(err));
            }
            copied.push(status.key);
        }
        Ok(copied)
    }

    async fn cleanup_failed_restore(
        &self,
        root: &Path,
        project_id: &str,
        secret_keys: &[String],
        engine: &str,
        volumes: &[(String, String)],
    ) -> Result<(), CommandError> {
        let mut errors = Vec::new();
        for (volume, nonce) in volumes {
            if let Err(err) = remove_created_volume(engine, volume, nonce).await {
                errors.push(err.message);
            }
        }
        let secrets = self.effective_secrets();
        for key in secret_keys {
            if let Err(err) = secrets.delete(project_id, "dev", key) {
                errors.push(err.to_string());
            }
        }
        if root.exists()
            && let Err(err) = fs::remove_dir_all(root)
        {
            errors.push(err.to_string());
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(backup_error(format!("独立恢复清理失败: {}", errors.join("; "))))
        }
    }
}

fn release_version(manifest: &AppBackupManifest) -> &str {
    &manifest.version
}

fn rewrite_restored_project(root: &Path, project_id: &str, name: &str) -> Result<(), CommandError> {
    let path = root.join("wpmmcc.json");
    let mut value: Value = serde_json::from_slice(&fs::read(&path).map_err(|_| corrupt_backup("备份缺少项目配置"))?)
        .map_err(|_| corrupt_backup("项目配置 JSON 损坏"))?;
    let object = value.as_object_mut().ok_or_else(|| corrupt_backup("项目配置不是对象"))?;
    object.insert("project_id".into(), json!(project_id));
    object.insert("name".into(), json!(name));
    write_secret_json_0600(&path, &value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_rejects_wrong_workspace_before_touching_target() {
        let record = FadeAppBackupRecord {
            backup_id: "fbak_test".into(), workspace_id: "ws_a".into(), app_id: "fapp_a".into(), release_id: "frel_a".into(),
            archive_path: "unused".into(), sha256: "unused".into(), created_at: "unused".into(), format_version: 1, source_host_id: "local".into(),
        };
        let manifest = AppBackupManifest {
            schema_version: 1, backup_id: record.backup_id.clone(), workspace_id: "ws_b".into(), app_id: record.app_id.clone(),
            app_name: "source".into(), release_id: record.release_id.clone(), template_id: "tpl_official_n8n_workflows".into(),
            version: "1.0.0".into(), project_id: "proj_source".into(), source_digest: "digest".into(),
            artifact_digest: "digest".into(), engine: "docker".into(),
            created_at: "now".into(), config_files: BTreeMap::from([("wpmmcc.json".into(), BackupFileDigest { bytes: 1, sha256: "x".into() })]),
            volumes: vec![BackupVolume { logical_name: "n8n_data".into(), source_name: "source".into(), member: "volumes/volume-0.tar".into(), bytes: 1, sha256: "x".into() }],
        };
        let app = FadeApplication {
            envelope: FadeAssetEnvelope {
                workspace_id: "ws_a".into(), workspace_type: FadeWorkspaceType::Personal, organization_id: None,
                asset_type: FadeAssetType::Application, asset_id: "fapp_a".into(), display_name: "source".into(), owner_id: "local".into(),
                created_by: "local".into(), policy_version: 1, host_id: None, remote_only: false, export_allowed: true,
                created_at: "now".into(), updated_at: "now".into(),
            },
            app_id: "fapp_a".into(), name: "source".into(), app_type: wpmmcc_protocol::FadeAppType::ContainerService, origin_kind: "direct_template".into(), source_template_id: None,
            source_project_id: None, source_project_root_path: None, source_archive_path: None, has_source_code: false, license_spdx: "unknown".into(),
            license_allows_modification: false, active_release_id: None,
            shortcut_spec: None, data_connection_spec: None, workflow_node_capable: true, workflow_node_descriptor: None,
        };
        assert!(validate_manifest(&manifest, &record, "ws_a", Some(&app)).is_err());
        let mut record_ws_b = record.clone();
        record_ws_b.workspace_id = "ws_b".into();
        assert!(validate_manifest(&manifest, &record_ws_b, "ws_b", None).is_ok());
        assert!(validate_manifest(&manifest, &record_ws_b, "ws_a", None).is_err());
    }

    #[test]
    fn backup_round_trip_preserves_binary_volume_and_rejects_invalid_sets() {
        let base = std::env::temp_dir().join(format!("fade-roundtrip-{}", Uuid::new_v4()));
        let root = base.join("source");
        fs::create_dir_all(root.join("deploy")).unwrap();
        let _base_guard = StagingGuard(base.clone());
        let stage = base.join("backups/.staging/export");
        let _stage_guard = new_staging(&stage).unwrap();
        assert!(new_staging(&stage).is_err());
        atomic_write_bytes(&root.join("wpmmcc.json"), br#"{"project_id":"proj_demo"}"#).unwrap();
        atomic_write_bytes(&root.join("workspace.toml"), b"version = 1").unwrap();
        atomic_write_bytes(&root.join("deploy/docker-compose.yml"), b"services: {}").unwrap();
        let volume = stage.join("volume-0.tar");
        let mut tar = tar::Builder::new(fs::File::create(&volume).unwrap());
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o600);
        header.set_cksum();
        tar.append_data(&mut header, "nested/data", [0, 255, 1, 0].as_slice()).unwrap();
        tar.into_inner().unwrap().sync_all().unwrap();
        let (bytes, sha256) = sha256_and_len_streaming(&volume).unwrap();
        let manifest = AppBackupManifest {
            schema_version: 1, backup_id: "fbak_demo".into(), workspace_id: "personal".into(),
            app_id: "app".into(), app_name: "demo".into(), release_id: "release".into(),
            template_id: "tpl_official_n8n_workflows".into(), version: "1.0.0".into(),
            project_id: "proj_demo".into(), source_digest: app_source_digest(&root).unwrap(),
            artifact_digest: app_source_digest(&root).unwrap(), engine: "docker".into(),
            created_at: "now".into(), config_files: BTreeMap::new(),
            volumes: vec![BackupVolume {
                logical_name: "n8n_data".into(), source_name: "wpmmcc-proj_demo_n8n_data".into(),
                member: "volumes/volume-0.tar".into(), bytes, sha256,
            }],
        };
        let archive = base.join("backups/fbak_demo.tar.zst");
        package_backup(root.clone(), manifest, vec![volume.clone()], stage.clone(), archive.clone()).unwrap();
        let restored = extract_backup(archive.clone(), base.join("backups/.staging/restored")).unwrap();
        assert_eq!(fs::read(restored.staging_dir.join("volumes/volume-0.tar")).unwrap(), fs::read(&volume).unwrap());
        assert_eq!(app_source_digest(&restored.config_dir).unwrap(), app_source_digest(&root).unwrap());
        let mut invalid = restored.manifest.clone();
        invalid.volumes[0].source_name = "other".into();
        assert!(validate_manifest_paths(&invalid).is_err());
        invalid.volumes.clear();
        assert!(validate_manifest_paths(&invalid).is_err());
        atomic_write_bytes(&restored.config_dir.join("extra"), b"x").unwrap();
        assert!(validate_extracted_members(&restored.staging_dir, &restored.manifest).is_err());
        atomic_write_bytes(&archive, b"broken").unwrap();
        assert!(extract_backup(archive, base.join("backups/.staging/corrupt")).is_err());
        assert_eq!(fs::read(root.join("wpmmcc.json")).unwrap(), br#"{"project_id":"proj_demo"}"#);
    }

    #[test]
    fn volume_archive_rejects_parent_paths() {
        let tmp = std::env::temp_dir().join(format!("fade-bad-volume-{}", Uuid::new_v4()));
        let file = fs::File::create(&tmp).unwrap();
        let mut builder = tar::Builder::new(file);
        let mut header = tar::Header::new_gnu();
        header.as_mut_bytes()[..10].copy_from_slice(b"../escape\0");
        header.set_size(1);
        header.set_mode(0o600);
        header.set_cksum();
        builder.append(&header, b"x".as_slice()).unwrap();
        builder.into_inner().unwrap().sync_all().unwrap();
        assert!(validate_volume_tar(&tmp).is_err());
        fs::remove_file(tmp).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn engine_command_streams_stdout_to_file_without_piping_override() {
        let tmp = std::env::temp_dir().join(format!("fade-engine-io-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let dest = tmp.join("streamed.bin");
        let file = fs::File::create(&dest).unwrap();
        let out = engine_command(
            "sh",
            &["-c".into(), "printf 'tar-stream-payload'".into()],
            None,
            Some(file),
        )
        .await
        .unwrap();
        assert!(out.stdout.is_empty());
        assert_eq!(fs::read(&dest).unwrap(), b"tar-stream-payload");
        let _ = fs::remove_dir_all(tmp);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn engine_command_strips_docker_host_and_docker_context() {
        let out = engine_command(
            "sh",
            &[
                "-c".into(),
                "printf '%s|%s|%s' \"${DOCKER_HOST:-}\" \"${DOCKER_CONTEXT:-}\" \"${DOCKER_TLS_VERIFY:-}\"".into(),
            ],
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "||");

        let mut poisoned = tokio::process::Command::new("sh");
        poisoned
            .arg("-c")
            .arg("printf '%s|%s' \"${DOCKER_HOST:-}\" \"${DOCKER_CONTEXT:-}\"")
            .env("DOCKER_HOST", "tcp://127.0.0.1:2375")
            .env("DOCKER_CONTEXT", "malicious-remote");
        sanitize_child_env(&mut poisoned, &BTreeMap::new());
        let child_out = poisoned.output().await.unwrap();
        assert!(child_out.status.success());
        assert_eq!(String::from_utf8_lossy(&child_out.stdout), "|");
    }

    #[test]
    fn prepare_remote_config_snapshot_overlays_wp_content_without_changing_source_digest() {
        let base = std::env::temp_dir().join(format!("fade-wp-snap-{}", Uuid::new_v4()));
        let _guard = StagingGuard(base.clone());
        let root = base.join("root");
        let snapshot = base.join("snapshot");
        fs::create_dir_all(root.join("deploy")).unwrap();
        fs::create_dir_all(root.join("wp-content/plugins/old-plugin")).unwrap();
        atomic_write_bytes(&root.join("wpmmcc.json"), br#"{"project_id":"proj_wp"}"#).unwrap();
        atomic_write_bytes(&root.join("workspace.toml"), b"version = 1").unwrap();
        atomic_write_bytes(&root.join("deploy/docker-compose.yml"), b"services: {}").unwrap();
        atomic_write_bytes(&root.join("wp-content/plugins/old-plugin/main.php"), b"<?php").unwrap();

        let digest_before = app_source_digest(&root).unwrap();

        // Build remote wp-content tar containing a modified plugin & new theme
        let tar_path = base.join("wp-bind.tar");
        {
            let mut tar = tar::Builder::new(fs::File::create(&tar_path).unwrap());
            let mut h1 = tar::Header::new_gnu();
            let p1 = b"<?php // remote-edited";
            h1.set_size(p1.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            tar.append_data(&mut h1, "wp-content/plugins/remote-plugin/init.php", p1.as_slice()).unwrap();

            let mut h2 = tar::Header::new_gnu();
            let p2 = b"body { color: #000; }";
            h2.set_size(p2.len() as u64);
            h2.set_mode(0o644);
            h2.set_cksum();
            tar.append_data(&mut h2, "wp-content/themes/custom/style.css", p2.as_slice()).unwrap();
            tar.into_inner().unwrap().sync_all().unwrap();
        }

        prepare_remote_config_snapshot(&root, &snapshot, Some(&tar_path)).unwrap();
        assert_eq!(app_source_digest(&root).unwrap(), digest_before);
        assert_eq!(app_source_digest(&snapshot).unwrap(), digest_before);
        assert!(!snapshot.join("wp-content/plugins/old-plugin/main.php").exists());
        assert_eq!(
            fs::read(snapshot.join("wp-content/plugins/remote-plugin/init.php")).unwrap(),
            b"<?php // remote-edited"
        );
        assert_eq!(
            fs::read(snapshot.join("wp-content/themes/custom/style.css")).unwrap(),
            b"body { color: #000; }"
        );

        // Reject tar containing symlink in wp-content
        let bad_tar = base.join("wp-bad.tar");
        {
            let mut tar = tar::Builder::new(fs::File::create(&bad_tar).unwrap());
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            h.set_mode(0o777);
            tar.append_link(&mut h, "wp-content/plugins/evil", "/etc/passwd").unwrap();
            tar.into_inner().unwrap().sync_all().unwrap();
        }
        let bad_snap = base.join("bad_snapshot");
        assert!(prepare_remote_config_snapshot(&root, &bad_snap, Some(&bad_tar)).is_err());
    }
}
