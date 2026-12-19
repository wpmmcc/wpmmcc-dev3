use super::*;
use super::compose_app::Runtime;
use wpmmcc_remote_deploy::broker::{ResolvedTargetAuth, load_target_auth};
use wpmmcc_remote_deploy::config::{StoredRemoteTarget, load_targets_store, validate_identifier};
use wpmmcc_remote_deploy::drivers::ssh_container::format_env_lines;
use wpmmcc_remote_deploy::error::RemoteDeployError;
use wpmmcc_remote_deploy::ssh::{SshClientSession, probe_node_via_ssh, shell_single_quote};

const REMOTE_STATE_FILE: &str = "remote-runtime.json";
const MAX_REMOTE_CONFIG_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct RemoteRuntimeState {
    pub schema_version: u32,
    pub target_id: String,
    pub app_id: String,
    pub release_id: String,
    pub project_id: String,
    pub source_digest: String,
    pub artifact_digest: String,
    pub file_digests: BTreeMap<String, String>,
    pub container_ids: BTreeMap<String, String>,
    pub access_url: String,
}

pub(super) struct RemoteTarget {
    pub(super) record: StoredRemoteTarget,
    pub(super) auth: ResolvedTargetAuth,
}

#[derive(Debug)]
pub(super) struct RemoteVolumeImport {
    pub logical_name: String,
    pub archive: PathBuf,
    pub sha256: String,
}

#[derive(Debug)]
pub(super) struct RemoteObservation {
    pub container_ids: BTreeMap<String, String>,
    pub web_container_id: String,
    pub access_url: String,
    pub artifact_digest: String,
}

fn remote_error(err: RemoteDeployError) -> CommandError {
    crate::remote_err_to_cmd_err(err)
}

fn invalid_remote(message: impl Into<String>) -> CommandError {
    fade_err(ErrorCode::EnvUnavailable, message, "远程操作失败，未回退到本地执行。")
}

fn safe_component(value: &str, label: &str) -> Result<String, CommandError> {
    validate_identifier(value, label).map_err(remote_error)
}

fn state_path(runtime: &Runtime) -> PathBuf {
    runtime.ctx.project_root.join(REMOTE_STATE_FILE)
}

pub(super) fn remote_root(app_id: &str) -> Result<String, CommandError> {
    Ok(format!("/opt/wpmmcc/fade-apps/{}", safe_component(app_id, "app_id")?))
}

pub(super) fn release_dir(app_id: &str, release_id: &str) -> Result<String, CommandError> {
    Ok(format!("{}/releases/{}", remote_root(app_id)?, safe_component(release_id, "release_id")?))
}

fn access_url(target: &StoredRemoteTarget, port: u16) -> String {
    let public_port = target.public_port_map.get(&port).copied().unwrap_or(port);
    if target.host.contains(':') {
        format!("http://[{}]:{public_port}", target.host)
    } else {
        format!("http://{}:{public_port}", target.host)
    }
}

pub(super) fn remote_compose(dir: &str, project_id: &str) -> Result<String, CommandError> {
    let project = format!("wpmmcc-{}", safe_component(project_id, "project_id")?);
    Ok(format!(
        "cd {} && docker compose -p {} -f deploy/docker-compose.yml --env-file .wpmmcc/remote-runtime.env",
        shell_single_quote(dir),
        shell_single_quote(&project),
    ))
}

pub(super) async fn exec_ok(
    session: &mut SshClientSession,
    command: &str,
    auth: &ResolvedTargetAuth,
) -> Result<String, CommandError> {
    let output = session.exec_redacted(command, Some(auth)).await.map_err(remote_error)?;
    if output.exit_code != 0 {
        return Err(invalid_remote(format!(
            "远端命令失败 (exit={}): {}",
            output.exit_code,
            output.stderr.trim()
        )));
    }
    Ok(output.stdout)
}

fn remote_tier_action(tier: &str) -> Result<FadeAction, CommandError> {
    match wpmmcc_remote_deploy::config::validate_env_tier(tier).map_err(remote_error)?.as_str() {
        "production" => Ok(FadeAction::RemoteDeployProd),
        "staging" => Ok(FadeAction::RemoteDeployStaging),
        _ => Err(invalid_remote("目标环境层级未知")),
    }
}

struct RestoredVolume {
    name: String,
    nonce: String,
}

impl RestoredVolume {
    fn ownership_check(&self) -> String {
        format!(
            "test \"$(docker volume inspect --format '{{{{index .Labels \"wpmmcc.restore\"}}}}' {})\" = {}",
            shell_single_quote(&self.name), shell_single_quote(&self.nonce)
        )
    }
}

fn validate_imports(expected: &[&str], imports: &[RemoteVolumeImport]) -> Result<(), CommandError> {
    if imports.len() != expected.len() || !expected.iter().all(|name| {
        imports.iter().filter(|item| item.logical_name == *name).count() == 1
    }) || imports.iter().any(|item| item.sha256.len() != 64 || !item.sha256.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(invalid_remote("恢复卷集合或摘要与模板不一致"));
    }
    Ok(())
}

async fn import_remote_volumes(
    session: &mut SshClientSession,
    runtime: &Runtime,
    dir: &str,
    target: &RemoteTarget,
    imports: &[RemoteVolumeImport],
    created: &mut Vec<RestoredVolume>,
) -> Result<(), CommandError> {
    validate_imports(runtime.logical_volumes(), imports)?;
    let project = format!("wpmmcc-{}", runtime.ctx.project_id);
    for item in imports {
        let name = format!("{project}_{}", item.logical_name);
        let path = format!("{dir}/.wpmmcc/{}.tar", item.logical_name);
        let quoted = shell_single_quote(&path);
        let (_, digest) = session.sftp_upload_file(&item.archive, &path, super::app_backup::MAX_BACKUP_BYTES)
            .await.map_err(remote_error)?;
        let output = exec_ok(session, &format!("sha256sum {quoted}"), &target.auth).await?;
        if digest != item.sha256 || output.split_whitespace().next() != Some(digest.as_str()) {
            return Err(invalid_remote("远程卷归档传输摘要不匹配"));
        }
        // Docker create can return an existing volume without applying new labels.
        let volume = RestoredVolume { name, nonce: Uuid::new_v4().simple().to_string() };
        let check = volume.ownership_check();
        let create = format!(
            "docker volume create --label wpmmcc.restore={} --label com.docker.compose.project={} --label com.docker.compose.volume={} {} && {check}",
            volume.nonce, shell_single_quote(&project), shell_single_quote(&item.logical_name), shell_single_quote(&volume.name)
        );
        exec_ok(session, &create, &target.auth).await?;
        let mount = shell_single_quote(&format!("{}:/target", volume.name));
        created.push(volume);
        let image = shell_single_quote(super::app_backup::engine_image(runtime));
        let import = format!(
            "{check} && docker run --rm -i --network none --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --security-opt no-new-privileges --user 0:0 --volume {mount} --entrypoint tar {image} -xf - -C /target < {quoted} && rm -- {quoted}"
        );
        exec_ok(session, &import, &target.auth).await?;
    }
    Ok(())
}

async fn cleanup_failed_remote_release(
    session: &mut SshClientSession,
    dir: &str,
    auth: &ResolvedTargetAuth,
    volumes: &[RestoredVolume],
) -> Result<(), CommandError> {
    let mut errors = Vec::new();
    for volume in volumes.iter().rev() {
        let command = format!("{} && docker volume rm {}", volume.ownership_check(), shell_single_quote(&volume.name));
        if let Err(err) = exec_ok(session, &command, auth).await {
            errors.push(err.message);
        }
    }
    if let Err(err) = exec_ok(session, &format!("rm -rf -- {}", shell_single_quote(dir)), auth).await {
        errors.push(err.message);
    }
    if errors.is_empty() { Ok(()) } else { Err(invalid_remote(errors.join("; "))) }
}

impl CommandBus {
    pub(super) fn app_target_choices(
        &self,
        reg: &PersistedFadeRegistry,
        workspace_id: &str,
        caller: &CallerContext,
    ) -> Result<Vec<Value>, CommandError> {
        let mut choices = Vec::new();
        if workspace_id != reg.active_workspace_id {
            return Ok(choices);
        }
        let store = load_targets_store(&self.profile.data_dir).map_err(remote_error)?;
        for target in store.targets {
            if target.connection_kind != "ssh" || !target.ssh_config.as_ref().is_some_and(|ssh| ssh.enabled)
                || matches!(target.target_id.as_str(), "local" | "prod") || target.host.trim().is_empty()
            {
                continue;
            }
            let action = remote_tier_action(&target.env_tier)?;
            if self.enforce_v2_active_workspace_auth(caller, action, Some(&target.target_id)).is_ok() {
                choices.push(json!({
                    "target_id": target.target_id,
                    "env_tier": wpmmcc_remote_deploy::config::validate_env_tier(&target.env_tier).map_err(remote_error)?,
                }));
            }
        }
        Ok(choices)
    }

    pub(super) fn require_remote_app_host(
        &self,
        reg: &PersistedFadeRegistry,
        workspace_id: &str,
        target_id: &str,
        caller: &CallerContext,
    ) -> Result<(), CommandError> {
        if reg.active_workspace_id != workspace_id || target_id.trim() != target_id {
            return Err(fade_err(ErrorCode::AuthScopeViolation, "远程操作必须绑定当前工作空间与准确主机 ID", ""));
        }
        let action = self.remote_action_for_target(target_id)?;
        self.enforce_v2_active_workspace_auth(caller, action, Some(target_id))?;
        Ok(())
    }
    pub(super) fn registered_remote_target(&self, target_id: &str) -> Result<StoredRemoteTarget, CommandError> {
        let clean = safe_component(target_id, "target_host_id")?;
        if clean == "local" || clean == "prod" {
            return Err(fade_err(ErrorCode::InvalidParams, "远程部署必须使用已登记的真实目标 ID", ""));
        }
        let store = load_targets_store(&self.profile.data_dir).map_err(remote_error)?;
        let target = store.targets.into_iter().find(|item| item.target_id == clean)
            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "目标主机未登记或不属于当前 Owner 配置", ""))?;
        if target.connection_kind != "ssh"
            || !target.ssh_config.as_ref().is_some_and(|ssh| ssh.enabled)
            || target.host.trim().is_empty()
        {
            return Err(fade_err(ErrorCode::ValidationFailed, "目标必须启用受控 SSH，并完成主机指纹登记", ""));
        }
        Ok(target)
    }

    pub(super) fn remote_action_for_target(&self, target_id: &str) -> Result<FadeAction, CommandError> {
        let target = self.registered_remote_target(target_id)?;
        remote_tier_action(&target.env_tier)
    }

    fn remote_target(&self, target_id: &str) -> Result<RemoteTarget, CommandError> {
        let record = self.registered_remote_target(target_id)?;
        let auth = load_target_auth(&self.effective_secrets(), &record.target_id).map_err(remote_error)?;
        Ok(RemoteTarget { record, auth })
    }

    pub(super) async fn connect_remote(&self, target_id: &str) -> Result<(RemoteTarget, SshClientSession), CommandError> {
        let target = self.remote_target(target_id)?;
        let probe = probe_node_via_ssh(&target.record, &target.auth).await.map_err(remote_error)?;
        if !probe.reachable || !probe.host_key_trusted || !probe.docker_installed || !probe.compose_v2 {
            return Err(invalid_remote("目标未通过连通性、主机指纹、Docker 或 Compose v2 检查"));
        }
        let session = SshClientSession::connect(&target.record, &target.auth).await.map_err(remote_error)?;
        Ok((target, session))
    }

    pub(super) fn remote_source_digest(
        &self,
        root: &Path,
        app_id: &str,
        target_id: &str,
        release_id: &str,
    ) -> Result<String, CommandError> {
        let raw = fs::read(root.join(REMOTE_STATE_FILE)).map_err(|_| invalid_remote("缺少受管远程运行状态"))?;
        let state: RemoteRuntimeState = serde_json::from_slice(&raw)
            .map_err(|_| fade_err(ErrorCode::CorruptTrustStore, "远程运行状态损坏，拒绝操作", ""))?;
        if state.schema_version != 1 || state.app_id != app_id || state.target_id != target_id
            || state.release_id != release_id || state.file_digests.len() != 3
        {
            return Err(invalid_remote("远程运行状态与当前应用、版本或目标不一致"));
        }
        Ok(state.source_digest)
    }

    pub(super) fn load_remote_runtime_state(
        &self,
        runtime: &Runtime,
        app_id: &str,
        target_id: &str,
        release_id: &str,
    ) -> Result<RemoteRuntimeState, CommandError> {
        let raw = fs::read(state_path(runtime)).map_err(|_| invalid_remote("缺少受管远程运行状态"))?;
        let state: RemoteRuntimeState = serde_json::from_slice(&raw)
            .map_err(|_| fade_err(ErrorCode::CorruptTrustStore, "远程运行状态损坏，拒绝操作", ""))?;
        if state.schema_version != 1 || state.app_id != app_id || state.target_id != target_id
            || state.release_id != release_id
            || state.project_id != runtime.ctx.project_id || state.source_digest != runtime.digest
            || !state.container_ids.contains_key(runtime.web)
        {
            return Err(invalid_remote("远程运行状态与当前应用、版本或目标不一致"));
        }
        Ok(state)
    }

    pub(super) async fn deploy_remote_app(
        &self,
        runtime: &Runtime,
        app_id: &str,
        release_id: &str,
        target_id: &str,
        restore_volumes: Option<&[RemoteVolumeImport]>,
    ) -> Result<RemoteObservation, CommandError> {
        safe_component(app_id, "app_id")?;
        safe_component(release_id, "release_id")?;
        let (target, mut session) = self.connect_remote(target_id).await?;
        let dir = release_dir(app_id, release_id)?;
        let compose = remote_compose(&dir, &runtime.ctx.project_id)?;
        let base = remote_root(app_id)?;
        session.ensure_remote_dir(&format!("{base}/releases"), Some(&target.auth)).await.map_err(remote_error)?;
        exec_ok(&mut session, &format!("umask 077; mkdir -- {}", shell_single_quote(&dir)), &target.auth).await?;
        let mut restored_volumes = Vec::new();
        let mut started = false;
        let result = async {
            exec_ok(&mut session, &format!("mkdir -m 700 -- {}/.wpmmcc", shell_single_quote(&dir)), &target.auth).await?;
            let mut files = collect_remote_files(&runtime.ctx.project_root, runtime.web == "wordpress")?;
            if remote_artifact_digest(&files)? != runtime.digest {
                return Err(invalid_remote("上传前源文件摘要发生变化"));
            }
            let mut compose_seen = false;
            let mut compose_images: Vec<String> = Vec::new();
            for (relative, bytes) in &mut files {
                if relative == "deploy/docker-compose.yml" {
                    let original = String::from_utf8(bytes.clone()).map_err(|_| invalid_remote("Compose 配置不是 UTF-8"))?;
                    let marker = format!("127.0.0.1:${{WPMMCC_PORT_{}", runtime.spec.id.to_ascii_uppercase());
                    let replacement = format!("0.0.0.0:${{WPMMCC_PORT_{}", runtime.spec.id.to_ascii_uppercase());
                    if original.matches(&marker).count() != 1 {
                        return Err(invalid_remote("官方 Compose 的远程端口绑定不符合预期"));
                    }
                    let rewritten = original.replace(&marker, &replacement);
                    compose_images = wpmmcc_env_providers::extract_compose_images_from_yaml(&rewritten);
                    *bytes = rewritten.into_bytes();
                    compose_seen = true;
                }
                let remote_path = format!("{dir}/{relative}");
                if let Some((parent, _)) = relative.rsplit_once('/') {
                    session.ensure_remote_dir(&format!("{dir}/{parent}"), Some(&target.auth)).await.map_err(remote_error)?;
                }
                session.sftp_write_file(&remote_path, bytes).await.map_err(remote_error)?;
            }
            if !compose_seen {
                return Err(invalid_remote("缺少官方 Compose 配置"));
            }

            let artifact_digest = remote_artifact_digest(&files)?;
            let file_digests = required_file_digests(&files)?;
            let url = access_url(&target.record, runtime.port);
            let mut env = BTreeMap::new();
            if runtime.web == "wordpress" {
                for key in ["WP_DB_PASS", "WP_DB_ROOT_PASS"] {
                    let value = runtime.ctx.scoped_env.get(key)
                        .filter(|v| !v.is_empty() && !v.contains(['\n', '\r', '\0']))
                        .ok_or_else(|| invalid_remote("WordPress 数据库配置不完整"))?;
                    env.insert(key.to_string(), value.clone());
                }
            }
            env.insert(format!("WPMMCC_PORT_{}", runtime.spec.id.to_ascii_uppercase()), runtime.port.to_string());
            env.insert("PUBLIC_URL".into(), url.clone());
            env.insert("N8N_HOST".into(), target.record.host.clone());
            env.insert("N8N_PROTOCOL".into(), "http".into());
            session.sftp_write_file(&format!("{dir}/.wpmmcc/remote-runtime.env"), format_env_lines(&env).as_bytes())
                .await.map_err(remote_error)?;
            exec_ok(&mut session, &format!("chmod 700 {0}/.wpmmcc && chmod 600 {0}/.wpmmcc/remote-runtime.env", shell_single_quote(&dir)), &target.auth).await?;

            verify_remote_digests(&mut session, &dir, &target.auth, &file_digests).await?;
            if !compose_images.is_empty() {
                let mirror_preset = runtime
                    .ctx
                    .scoped_env
                    .get("WPMMCC_MIRROR_PRESET")
                    .map(String::as_str)
                    .unwrap_or("auto");
                let mirrors_override = runtime
                    .ctx
                    .scoped_env
                    .get("WPMMCC_MIRRORS_MANIFEST_PATH")
                    .map(Path::new);
                let intranet_mirror = runtime
                    .ctx
                    .scoped_env
                    .get("WPMMCC_INTRANET_DOCKER_MIRROR")
                    .map(String::as_str);
                Box::pin(wpmmcc_remote_deploy::image_pull::ensure_remote_images_smart(
                    &mut session,
                    &target.record,
                    &target.auth,
                    &compose_images,
                    mirror_preset,
                    mirrors_override,
                    intranet_mirror,
                    true,
                ))
                .await
                .map_err(remote_error)?;
            }
            if let Some(imports) = restore_volumes {
                Box::pin(import_remote_volumes(&mut session, runtime, &dir, &target, imports, &mut restored_volumes)).await?;
            }
            started = true;
            exec_ok(&mut session, &format!("{compose} up -d --wait --wait-timeout 90"), &target.auth).await?;
            let mut state = RemoteRuntimeState {
                schema_version: 1,
                target_id: target.record.target_id.clone(),
                app_id: app_id.into(),
                release_id: release_id.into(),
                project_id: runtime.ctx.project_id.clone(),
                source_digest: runtime.digest.clone(),
                artifact_digest,
                file_digests,
                container_ids: BTreeMap::new(),
                access_url: url,
            };
            let observed = Box::pin(observe_remote(&mut session, runtime, &dir, &target, &state)).await?;
            Box::pin(wait_business_url(runtime, &observed.access_url)).await?;
            state.container_ids = observed.container_ids.clone();
            write_secret_json_0600(&state_path(runtime), &state)?;
            Ok::<_, CommandError>(observed)
        }.await;
        if let Err(err) = result {
            let cleanup = async {
                if started {
                    remote_down(&mut session, &dir, &runtime.ctx.project_id, &target.auth).await?;
                }
                cleanup_failed_remote_release(&mut session, &dir, &target.auth, &restored_volumes).await
            }.await;
            session.close().await;
            return Err(match cleanup {
                Ok(()) => err,
                Err(cleanup) => invalid_remote(format!("{}；远端清理未完成: {}", err.message, cleanup.message)),
            });
        }
        session.close().await;
        result
    }

    pub(super) async fn manage_remote_app(
        &self,
        runtime: &Runtime,
        app_id: &str,
        target_id: &str,
        release_id: &str,
        action: &str,
    ) -> Result<Option<RemoteObservation>, CommandError> {
        let state = self.load_remote_runtime_state(runtime, app_id, target_id, release_id)?;
        let (target, mut session) = self.connect_remote(target_id).await?;
        let dir = release_dir(app_id, &state.release_id)?;
        verify_remote_digests(&mut session, &dir, &target.auth, &state.file_digests).await?;
        let running = check_remote_containers(&mut session, &dir, &target, &state).await?;
        match action {
            "start" if running => {
                let observed = observe_remote(&mut session, runtime, &dir, &target, &state).await?;
                session.close().await;
                if observed.container_ids != state.container_ids {
                    return Err(invalid_remote("已启动的容器与登记版本不一致"));
                }
                Ok(Some(observed))
            }
            "stop" | "uninstall" => {
                remote_down(&mut session, &dir, &runtime.ctx.project_id, &target.auth).await?;
                session.close().await;
                Ok(None)
            }
            "start" => {
                let compose = remote_compose(&dir, &runtime.ctx.project_id)?;
                let start = async {
                    exec_ok(&mut session, &format!("{compose} up -d --wait --wait-timeout 90"), &target.auth).await?;
                    observe_remote(&mut session, runtime, &dir, &target, &state).await
                }.await;
                let observed = match start {
                    Ok(observed) => observed,
                    Err(err) => {
                        let cleanup = remote_down(&mut session, &dir, &runtime.ctx.project_id, &target.auth).await;
                        session.close().await;
                        return Err(match cleanup {
                            Ok(()) => err,
                            Err(cleanup) => invalid_remote(format!("{}; 远端清理也未完成: {}", err.message, cleanup.message)),
                        });
                    }
                };
                if let Err(err) = write_remote_observation(runtime, &state, &observed) {
                    let cleanup = remote_down(&mut session, &dir, &runtime.ctx.project_id, &target.auth).await;
                    session.close().await;
                    return Err(match cleanup {
                        Ok(()) => err,
                        Err(cleanup) => invalid_remote(format!("{}; 远端清理也未完成: {}", err.message, cleanup.message)),
                    });
                }
                session.close().await;
                Ok(Some(observed))
            }
            "probe_health" => {
                let result = observe_remote(&mut session, runtime, &dir, &target, &state).await;
                session.close().await;
                match result {
                    Ok(observed) if observed.container_ids != state.container_ids => {
                        Err(invalid_remote("探活容器身份与登记记录不一致"))
                    }
                    Ok(observed) => Ok(Some(observed)),
                    Err(_) => Ok(None),
                }
            }
            _ => Err(invalid_remote("不支持的远程应用操作")),
        }
    }
}

async fn wait_business_url(runtime: &Runtime, url: &str) -> Result<(), CommandError> {
    let mut last_err = None;
    for attempt in 0..5 {
        match runtime.check_business_url(url).await {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < 5 {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| invalid_remote("远端业务探活失败")))
}

fn write_remote_observation(
    runtime: &Runtime,
    prior: &RemoteRuntimeState,
    observed: &RemoteObservation,
) -> Result<(), CommandError> {
    let mut next = prior.clone();
    next.container_ids = observed.container_ids.clone();
    next.artifact_digest = observed.artifact_digest.clone();
    next.access_url = observed.access_url.clone();
    write_secret_json_0600(&state_path(runtime), &next)
}

const REQUIRED_FILES: [&str; 3] = ["wpmmcc.json", "workspace.toml", "deploy/docker-compose.yml"];
const MAX_WP_BIND_FILES: usize = 5000;
const MAX_WP_BIND_FILE_BYTES: u64 = 8 * 1024 * 1024;

fn collect_remote_files(root: &Path, wordpress: bool) -> Result<Vec<(String, Vec<u8>)>, CommandError> {
    let mut files = Vec::new();
    let mut total = 0u64;
    for &relative in &REQUIRED_FILES {
        let mut path = root.to_path_buf();
        for part in relative.split('/') {
            path.push(part);
            let meta = fs::symlink_metadata(&path).map_err(|_| invalid_remote("远程发布缺少官方模板文件"))?;
            if meta.is_symlink() || (!meta.is_dir() && !meta.is_file()) || meta.len() > MAX_WP_BIND_FILE_BYTES {
                return Err(invalid_remote("远程发布文件类型或大小不符合要求"));
            }
        }
        let bytes = fs::read(path).map_err(|_| invalid_remote("读取发布文件失败"))?;
        total += bytes.len() as u64;
        if total > MAX_REMOTE_CONFIG_BYTES {
            return Err(invalid_remote("应用配置超过 64 MiB 远程传输上限"));
        }
        files.push((relative.to_owned(), bytes));
    }
    if wordpress {
        let mut bind_count = 0usize;
        for subdir in ["wp-content/themes", "wp-content/plugins"] {
            let mut check = root.to_path_buf();
            for part in subdir.split('/') {
                check.push(part);
                let meta = fs::symlink_metadata(&check).map_err(|_| invalid_remote("远程 WordPress 缺少 wp-content 目录"))?;
                if meta.is_symlink() || !meta.is_dir() {
                    return Err(invalid_remote("WordPress wp-content 目录不能是符号链接或非目录"));
                }
            }
            for entry in walkdir::WalkDir::new(&check).follow_links(false).sort_by_file_name() {
                let entry = entry.map_err(|_| invalid_remote("遍历 WordPress wp-content 失败"))?;
                let path = entry.path();
                let meta = fs::symlink_metadata(path).map_err(|_| invalid_remote("读取 WordPress 文件属性失败"))?;
                if meta.file_type().is_symlink() || (!meta.is_dir() && !meta.is_file()) {
                    return Err(invalid_remote("WordPress wp-content 包含符号链接或特殊文件，拒绝上传"));
                }
                if meta.is_dir() {
                    continue;
                }
                bind_count += 1;
                if bind_count > MAX_WP_BIND_FILES {
                    return Err(invalid_remote("WordPress wp-content 文件数量超过上限"));
                }
                if meta.len() > MAX_WP_BIND_FILE_BYTES {
                    return Err(invalid_remote("WordPress 单个主题/插件文件超过 8 MiB 上限"));
                }
                let rel_path = path.strip_prefix(root).map_err(|_| invalid_remote("WordPress 文件路径越界"))?;
                let mut parts = Vec::new();
                for comp in rel_path.components() {
                    match comp {
                        std::path::Component::Normal(seg) => {
                            let s = seg.to_str().ok_or_else(|| invalid_remote("WordPress 文件路径不是 UTF-8"))?;
                            if s.contains(['\\', ':']) {
                                return Err(invalid_remote("WordPress 文件路径包含非法字符"));
                            }
                            parts.push(s);
                        }
                        _ => return Err(invalid_remote("WordPress 文件包含非法相对路径")),
                    }
                }
                let relative = parts.join("/");
                let bytes = fs::read(path).map_err(|_| invalid_remote("读取 WordPress 绑定文件失败"))?;
                total = total.checked_add(bytes.len() as u64).ok_or_else(|| invalid_remote("传输大小溢出"))?;
                if total > MAX_REMOTE_CONFIG_BYTES {
                    return Err(invalid_remote("应用配置与 wp-content 超过 64 MiB 远程传输上限"));
                }
                files.push((relative, bytes));
            }
        }
    }
    Ok(files)
}

fn required_file_digests(files: &[(String, Vec<u8>)]) -> Result<BTreeMap<String, String>, CommandError> {
    let mut digests = BTreeMap::new();
    for required in REQUIRED_FILES {
        let bytes = files.iter().find(|(name, _)| name == required).map(|(_, bytes)| bytes)
            .ok_or_else(|| invalid_remote("远程发布缺少必需版本文件"))?;
        digests.insert(required.into(), sha256_bytes(bytes));
    }
    Ok(digests)
}

fn remote_artifact_digest(files: &[(String, Vec<u8>)]) -> Result<String, CommandError> {
    let mut hash = Sha256::new();
    for required in REQUIRED_FILES {
        let bytes = files.iter().find(|(name, _)| name == required).map(|(_, bytes)| bytes)
            .ok_or_else(|| invalid_remote("远程发布缺少必需版本文件"))?;
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    Ok(format!("{:x}", hash.finalize()))
}

pub(super) async fn check_remote_containers(
    session: &mut SshClientSession,
    dir: &str,
    target: &RemoteTarget,
    state: &RemoteRuntimeState,
) -> Result<bool, CommandError> {
    let compose = remote_compose(dir, &state.project_id)?;
    let output = exec_ok(session, &format!("{compose} ps -q"), &target.auth).await?;
    let ids: BTreeSet<_> = output.lines().map(str::trim).filter(|s| !s.is_empty()).collect();
    if ids.is_empty() {
        return Ok(false);
    }
    let expected: BTreeSet<_> = state.container_ids.values().map(String::as_str).collect();
    if ids != expected || ids.len() != state.container_ids.len() || !ids.iter().all(|id| valid_container_id(id)) {
        return Err(invalid_remote("远端容器集合与登记版本不一致，拒绝变更"));
    }
    Ok(true)
}

pub(super) async fn remote_down(
    session: &mut SshClientSession,
    dir: &str,
    project_id: &str,
    auth: &ResolvedTargetAuth,
) -> Result<(), CommandError> {
    let compose = remote_compose(dir, project_id)?;
    exec_ok(session, &format!("{compose} down"), auth).await?;
    let remaining = exec_ok(session, &format!("{compose} ps -q"), auth).await?;
    if remaining.lines().any(|line| !line.trim().is_empty()) {
        return Err(invalid_remote("Compose down 后仍存在应用容器"));
    }
    Ok(())
}

async fn observe_remote(
    session: &mut SshClientSession,
    runtime: &Runtime,
    dir: &str,
    target: &RemoteTarget,
    state: &RemoteRuntimeState,
) -> Result<RemoteObservation, CommandError> {
    let compose = remote_compose(dir, &runtime.ctx.project_id)?;
    let expected: &[&str] = if runtime.web == "wordpress" { &["wordpress", "mariadb"] } else { &["n8n"] };
    let mut last_error = invalid_remote("远端业务尚未就绪");
    for _ in 0..30 {
        let mut ids = BTreeMap::new();
        let mut identity_ok = true;
        for service in expected {
            let stdout = exec_ok(session, &format!("{compose} ps -q {service}"), &target.auth).await?;
            let values: Vec<&str> = stdout.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
            if values.len() != 1 || !valid_container_id(values[0]) {
                identity_ok = false;
                break;
            }
            let id = values[0];
            let labels = exec_ok(session, &format!(
                "docker inspect --format '{{{{index .Config.Labels \"com.docker.compose.project\"}}}}|{{{{index .Config.Labels \"com.docker.compose.service\"}}}}|{{{{.State.Running}}}}' {}",
                shell_single_quote(id)
            ), &target.auth).await?;
            let expected_labels = format!("wpmmcc-{}|{}|true", runtime.ctx.project_id, service);
            if labels.trim() != expected_labels || ids.insert((*service).to_string(), id.to_string()).is_some() {
                identity_ok = false;
                break;
            }
        }
        if identity_ok && ids.len() == expected.len() {
            let probe = if runtime.web == "wordpress" {
                format!("docker exec {} php -r '$u=\"http://127.0.0.1/wp-login.php\"; $h=@get_headers($u); if (!is_array($h)) exit(1); foreach ($h as $line) {{ if (stripos($line, \"location:\") === 0 && strpos($line, \"/wp-admin/install.php\") !== false) exit(0); }} $r=@file_get_contents($u); exit(is_string($r) && strpos($r, \"loginform\") !== false ? 0 : 1);'", shell_single_quote(&ids["wordpress"]))
            } else {
                format!("docker exec {} node -e 'fetch(\"http://127.0.0.1:5678/healthz\").then(async r=>{{const j=await r.json();process.exit(r.ok&&j.status===\"ok\"?0:1)}}).catch(()=>process.exit(1))'", shell_single_quote(&ids["n8n"]))
            };
            match exec_ok(session, &probe, &target.auth).await {
                Ok(_) => {
                    return Ok(RemoteObservation {
                        web_container_id: ids[runtime.web].clone(),
                        container_ids: ids,
                        access_url: access_url(&target.record, runtime.port),
                        artifact_digest: {
                            verify_remote_digests(session, dir, &target.auth, &state.file_digests).await?;
                            state.artifact_digest.clone()
                        },
                    });
                }
                Err(err) => last_error = err,
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Err(last_error)
}

pub(super) async fn verify_remote_digests(
    session: &mut SshClientSession,
    dir: &str,
    auth: &ResolvedTargetAuth,
    expected: &BTreeMap<String, String>,
) -> Result<(), CommandError> {
    if expected.len() != 3 || ["wpmmcc.json", "workspace.toml", "deploy/docker-compose.yml"].iter().any(|name| !expected.contains_key(*name)) {
        return Err(invalid_remote("远端版本摘要清单不完整"));
    }
    for (relative, expected_digest) in expected {
        let path = format!("{dir}/{relative}");
        let command = format!(
            "(sha256sum {0} 2>/dev/null || shasum -a 256 {0})",
            shell_single_quote(&path)
        );
        let output = exec_ok(session, &command, auth).await?;
        let actual = output.split_whitespace().next().unwrap_or_default();
        if actual.len() != 64 || !actual.bytes().all(|b| b.is_ascii_hexdigit()) || actual != expected_digest {
            return Err(invalid_remote("远端版本文件摘要不匹配"));
        }
    }
    Ok(())
}

fn valid_container_id(value: &str) -> bool {
    (12..=64).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_transfer_only_includes_template_inputs() {
        let root = std::env::temp_dir().join(format!("fade-transfer-{}", Uuid::new_v4()));
        fs::create_dir_all(root.join("deploy")).unwrap();
        for relative in REQUIRED_FILES.into_iter().chain(["private.txt", "deploy/debug.log"]) {
            atomic_write_bytes(&root.join(relative), b"fixture").unwrap();
        }
        let files = collect_remote_files(&root, false).unwrap();
        assert_eq!(files.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), REQUIRED_FILES);
        assert!(collect_remote_files(&root, true).is_err());

        // WordPress walks arbitrary non-symlink files under wp-content/{themes,plugins}
        let theme_custom = root.join("wp-content/themes/custom-theme/page.php");
        let plugin_custom = root.join("wp-content/plugins/my-plugin/plugin.php");
        atomic_write_bytes(&theme_custom, b"<?php // custom theme ?>").unwrap();
        atomic_write_bytes(&plugin_custom, b"<?php // custom plugin ?>").unwrap();
        let wp_files = collect_remote_files(&root, true).unwrap();
        let names: BTreeSet<&str> = wp_files.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains("wp-content/themes/custom-theme/page.php"));
        assert!(names.contains("wp-content/plugins/my-plugin/plugin.php"));
        assert!(!names.contains("private.txt"));

        #[cfg(unix)]
        {
            let link = root.join("wp-content/plugins/escape");
            std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();
            assert!(collect_remote_files(&root, true).is_err());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn remote_tiers_and_volume_sets_fail_closed() {
        for tier in ["production", "prod"] {
            assert_eq!(remote_tier_action(tier).unwrap(), FadeAction::RemoteDeployProd);
        }
        assert_eq!(remote_tier_action("staging").unwrap(), FadeAction::RemoteDeployStaging);
        assert!(remote_tier_action("unknown").is_err());
        let item = |name: &str| RemoteVolumeImport {
            logical_name: name.into(), archive: PathBuf::new(), sha256: "a".repeat(64),
        };
        let expected = ["wp_content", "mariadb_data"];
        assert!(validate_imports(&expected, &[item("mariadb_data"), item("wp_content")]).is_ok());
        assert!(validate_imports(&expected, &[item("wp_content")]).is_err());
        assert!(validate_imports(&expected, &[item("wp_content"), item("wp_content")]).is_err());
        assert!(validate_imports(&expected, &[item("wp_content"), item("../other")]).is_err());
    }

    #[test]
    fn remote_paths_and_ids_are_not_implicit_or_shell_fragile() {
        assert!(remote_root("fapp_example").is_ok());
        assert!(remote_root("../other").is_err());
        assert!(release_dir("fapp_1", "frel_1").unwrap().ends_with("/fapp_1/releases/frel_1"));
        assert!(!valid_container_id("fixture"));
        assert!(valid_container_id("0123456789abcdef"));
    }

    #[test]
    fn registered_target_is_required_before_credentials_are_loaded() {
        let tmp = std::env::temp_dir().join(format!("fade-remote-target-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let bus = CommandBus::new(crate::ProfileConfig::resolve_with_home(&tmp, Some("remote")));
        assert!(bus.registered_remote_target("local").is_err());
        assert!(bus.registered_remote_target("unregistered-target").is_err());
        assert!(bus.registered_remote_target("missing").is_err());
        drop(bus);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn access_url_maps_nat_public_port_and_preserves_ipv6() {
        let mut target = StoredRemoteTarget {
            target_id: "lab-nat".into(),
            display_name: "Lab NAT".into(),
            env_tier: "staging".into(),
            connection_kind: "ssh".into(),
            host: "198.51.100.10".into(),
            mesh_ip: None,
            port: 2222,
            os: None,
            arch: None,
            capabilities: vec![],
            labels: vec![],
            public_port_map: BTreeMap::from([(25080, 51727)]),
            ssh_config: None,
            panel_config: None,
        };
        assert_eq!(access_url(&target, 25080), "http://198.51.100.10:51727");
        assert_eq!(access_url(&target, 25001), "http://198.51.100.10:25001");
        target.host = "2001:db8::1".into();
        assert_eq!(access_url(&target, 25080), "http://[2001:db8::1]:51727");
        assert_eq!(access_url(&target, 25001), "http://[2001:db8::1]:25001");
    }

    #[tokio::test]
    async fn remote_target_upsert_validates_and_replaces_public_port_map() {
        let tmp = std::env::temp_dir().join(format!("fade-nat-upsert-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let bus = CommandBus::new(crate::ProfileConfig::resolve_with_home(&tmp, Some("nat")));
        let make_req = |map: Option<BTreeMap<u16, u16>>| CommandRequest::RemoteTargetUpsert {
            target_id: "lab-nat".into(),
            display_name: "Lab NAT".into(),
            env_tier: "staging".into(),
            connection_kind: "ssh".into(),
            host: "198.51.100.10".into(),
            mesh_ip: None,
            port: 2222,
            os: Some("linux".into()),
            arch: Some("amd64".into()),
            ssh_username: Some("root".into()),
            host_key_sha256: Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
            ssh_privkey: None,
            ssh_passphrase: None,
            ssh_password: None,
            panel_api_base: None,
            panel_tls_insecure: false,
            panel_endpoint_id: None,
            panel_api_token: None,
            capabilities: vec!["docker".into()],
            labels: vec![],
            public_port_map: map,
        };

        // Zero key or zero value rejected with InvalidParams.
        for bad in [BTreeMap::from([(0, 51727)]), BTreeMap::from([(25080, 0)])] {
            let res = bus.dispatch(&CallerContext::HumanUi, None, make_req(Some(bad))).await;
            assert!(!res.ok);
            assert_eq!(res.error.unwrap().code, ErrorCode::InvalidParams);
        }

        // More than 64 entries rejected with InvalidParams.
        let too_many: BTreeMap<u16, u16> = (1..=65u16).map(|i| (10000 + i, 20000 + i)).collect();
        let res = bus.dispatch(&CallerContext::HumanUi, None, make_req(Some(too_many))).await;
        assert!(!res.ok);
        assert_eq!(res.error.unwrap().code, ErrorCode::InvalidParams);

        // Valid map persists and appears in registered target & summary.
        let ok_res = bus
            .dispatch(&CallerContext::HumanUi, None, make_req(Some(BTreeMap::from([(25080, 51727)]))))
            .await;
        assert!(ok_res.ok, "{:?}", ok_res.error);
        let stored = bus.registered_remote_target("lab-nat").unwrap();
        assert_eq!(stored.public_port_map.get(&25080), Some(&51727));
        assert_eq!(access_url(&stored, 25080), "http://198.51.100.10:51727");

        // Omitting public_port_map replaces with empty map.
        let cleared = bus.dispatch(&CallerContext::HumanUi, None, make_req(None)).await;
        assert!(cleared.ok, "{:?}", cleared.error);
        let stored_after = bus.registered_remote_target("lab-nat").unwrap();
        assert!(stored_after.public_port_map.is_empty());

        drop(bus);
        fs::remove_dir_all(tmp).unwrap();
    }
}
