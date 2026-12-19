use super::*;

pub(super) const DIRECT_MOVE_SCHEMA_VERSION: u32 = 2;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum DirectMovePhase {
    QuiescedSource,
    BackedUp,
    RestoredTarget,
    RouteSwitched,
    Completed,
    RollingBack,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RouteCutoverSnapshot {
    pub route_id: String,
    pub prev_local_target_url: String,
    pub prev_container_id: Option<String>,
    pub prev_status: String,
    pub new_local_target_url: String,
    pub new_container_id: Option<String>,
}

// compat: since 2026-12-18 (R10 v2 cutover journal), remove from v3
fn default_direct_move_schema_version() -> u32 {
    1
}

// compat: since 2026-12-18 (R10 v2 cutover journal), remove from v3
fn default_direct_move_phase() -> DirectMovePhase {
    DirectMovePhase::Completed
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DirectMove {
    // compat: since 2026-12-18 (R10 v2 cutover journal), remove from v3
    #[serde(default = "default_direct_move_schema_version")]
    pub schema_version: u32,
    pub original: FadeDeployment,
    pub target_release: String,
    pub backup_id: String,
    // compat: since 2026-12-18 (R10 v2 cutover journal), remove from v3
    #[serde(default = "default_direct_move_phase")]
    pub phase: DirectMovePhase,
    #[serde(default)]
    pub target_deployment_id: Option<String>,
    #[serde(default)]
    pub target_host_id: Option<String>,
    #[serde(default)]
    pub target_port: Option<u16>,
    #[serde(default)]
    pub route_snapshot: Vec<RouteCutoverSnapshot>,
    #[serde(default)]
    pub updated_at: String,
}

impl DirectMove {
    pub(super) fn new_restored(
        original: FadeDeployment,
        target_release: String,
        target_deployment_id: String,
        target_host_id: String,
        target_port: u16,
        backup_id: String,
    ) -> Self {
        Self {
            schema_version: DIRECT_MOVE_SCHEMA_VERSION,
            original,
            target_release,
            backup_id,
            phase: DirectMovePhase::RestoredTarget,
            target_deployment_id: Some(target_deployment_id),
            target_host_id: Some(target_host_id),
            target_port: Some(target_port),
            route_snapshot: Vec::new(),
            updated_at: Utc::now().to_rfc3339(),
        }
    }
}

pub(super) struct MoveRequest<'a> {
    pub target: &'a str,
    pub deployment: &'a str,
    pub port: Option<u16>,
    pub rollback: bool,
}

fn blocked(reason: impl Into<String>) -> CommandError {
    fade_err(
        ErrorCode::EnvUnavailable,
        reason,
        "请核对源实例、目标主机与访问入口，未执行不可逆变更。",
    )
}

pub(super) fn runtime_root(
    bus: &CommandBus,
    app: &FadeApplication,
    dep: &FadeDeployment,
    moves: &BTreeMap<String, DirectMove>,
) -> Result<PathBuf, CommandError> {
    let root = bus.fade_workspace_dir(&app.envelope.workspace_id).join("apps").join(&app.app_id);
    if !dep.release_id.starts_with("frel_")
        || !dep.release_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(blocked("部署版本身份格式无效"));
    }
    let Some(record) = moves.get(&app.app_id) else {
        let release_dir = root.join(".fade-releases").join(&dep.release_id);
        if release_dir.join("wpmmcc.json").exists() {
            return Ok(release_dir);
        }
        return Ok(root);
    };
    if record.original.app_id != app.app_id || record.original.envelope.workspace_id != app.envelope.workspace_id {
        return Err(blocked("迁移记录归属不一致"));
    }
    let release_dir = root.join(".fade-releases").join(&dep.release_id);
    if release_dir.join("wpmmcc.json").exists() {
        return Ok(release_dir);
    }
    if dep.deployment_id == record.original.deployment_id && dep.release_id == record.original.release_id {
        return Ok(root);
    }
    if dep.release_id != record.target_release {
        return Err(blocked("迁移版本或部署身份不一致"));
    }
    Ok(release_dir)
}

fn route_matches(
    route: &wpmmcc_protocol::TunnelDomainRoute,
    app_id: &str,
    container: Option<&str>,
    endpoint: Option<&str>,
) -> bool {
    route.enabled
        && (route.project_id == app_id
            || container.is_some_and(|cid| route.container_id.as_deref() == Some(cid))
            || endpoint.is_some_and(|url| route.local_target_url.trim_end_matches('/') == url.trim_end_matches('/')))
}

fn load_tunnel_routes(path: &Path) -> Result<Vec<wpmmcc_protocol::TunnelDomainRoute>, CommandError> {
    match fs::read(path) {
        Ok(raw) => serde_json::from_slice(&raw).map_err(|_| blocked("路由登记损坏")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err(blocked("无法确认路由登记")),
    }
}

fn save_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), CommandError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| blocked(format!("创建存储目录失败: {e}")))?;
    }
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| blocked(format!("序列化路由状态失败: {e}")))?;
    atomic_write_bytes(path, &bytes).map_err(|e| blocked(format!("写入路由状态失败: {e}")))
}

fn expected_driver_for_host(host_id: &str) -> &'static str {
    if host_id == "local" {
        "docker_compose"
    } else {
        "remote_ssh_compose"
    }
}

fn is_valid_http_access_url(url: Option<&str>) -> bool {
    url.is_some_and(|u| u.starts_with("http://") || u.starts_with("https://"))
}

async fn probe_cutover_route_url(url: &str) -> Result<(), CommandError> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(8))
        .build()
        .map_err(|e| blocked(format!("初始化路由探活客户端失败: {e}")))?;
    let mut last_err = None;
    for attempt in 0..3 {
        match client.get(url).send().await {
            Ok(resp) if resp.status().as_u16() < 500 => return Ok(()),
            Ok(resp) => {
                last_err = Some(blocked(format!(
                    "切换后路由返回服务端错误 ({}): HTTP {}",
                    url,
                    resp.status().as_u16()
                )));
            }
            Err(e) => {
                last_err = Some(blocked(format!("切换后路由探活不可达 ({url}): {e}")));
            }
        }
        if attempt + 1 < 3 {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    }
    Err(last_err.unwrap_or_else(|| blocked(format!("切换后路由探活失败 ({url})"))))
}

impl CommandBus {
    fn collect_route_snapshots_for_cutover(
        &self,
        dep: &FadeDeployment,
        new_target_url: &str,
        new_container_id: Option<&str>,
    ) -> Result<Vec<RouteCutoverSnapshot>, CommandError> {
        let dir = self.v2_store_dir_for_ws(&dep.envelope.workspace_id)?;
        let records = load_container_records(&dir.join("containers.json"))?;
        let mut matching = records
            .iter()
            .filter(|row| row.deployment_id.as_deref() == Some(dep.deployment_id.as_str()));
        let paired = matching.next().ok_or_else(|| blocked("缺少部署容器登记"))?;
        if matching.next().is_some()
            || paired.app_id.as_ref() != Some(&dep.app_id)
            || Some(&paired.container_id) != dep.container_id.as_ref()
        {
            return Err(blocked("容器归属不明，禁止迁移"));
        }
        let routes = load_tunnel_routes(&dir.join("tunnel-routes.json"))?;
        let matched: Vec<RouteCutoverSnapshot> = routes
            .into_iter()
            .filter(|route| {
                route_matches(
                    route,
                    &dep.app_id,
                    dep.container_id.as_deref(),
                    dep.access_url.as_deref(),
                )
            })
            .map(|route| RouteCutoverSnapshot {
                route_id: route.route_id,
                prev_local_target_url: route.local_target_url,
                prev_container_id: route.container_id,
                prev_status: route.status,
                new_local_target_url: new_target_url.to_string(),
                new_container_id: new_container_id.map(str::to_string),
            })
            .collect();
        if paired.tunnel_domain.is_some() && matched.is_empty() {
            return Err(blocked("容器声明了隧道域名但找不到启用中的路由映射，无法验证原入口切换"));
        }
        Ok(matched)
    }

    async fn apply_route_cutover_snapshots(
        &self,
        ws: &str,
        snapshots: &[RouteCutoverSnapshot],
        to_new: bool,
        target_container_id: Option<&str>,
    ) -> Result<(), CommandError> {
        if snapshots.is_empty() {
            return Ok(());
        }
        let dir = self.v2_store_dir_for_ws(ws)?;
        let tunnels_path = dir.join("tunnel-routes.json");
        let containers_path = dir.join("containers.json");
        let prev_routes = load_tunnel_routes(&tunnels_path)?;
        let mut next_routes = prev_routes.clone();
        let integrations = self.load_integrations_store_pub(&dir.join("integrations-vault.json"))?;

        let mut synced_domains: Vec<(String, String)> = Vec::new();
        for snap in snapshots {
            let route = next_routes
                .iter_mut()
                .find(|r| r.route_id == snap.route_id)
                .ok_or_else(|| blocked(format!("找不到待切换路由 {}", snap.route_id)))?;
            let desired_url = if to_new {
                &snap.new_local_target_url
            } else {
                &snap.prev_local_target_url
            };
            let desired_cid = if to_new {
                snap.new_container_id.clone()
            } else {
                snap.prev_container_id.clone()
            };
            if desired_url.trim().is_empty() {
                return Err(blocked("切换目标路由 URL 为空"));
            }
            if integrations.view.cf_tunnel.token_configured {
                let status = self
                    .sync_tunnel_route_remote(
                        &route.project_id,
                        &route.env_stage,
                        &route.public_hostname,
                        desired_url,
                    )
                    .await
                    .ok_or_else(|| blocked("Cloudflare Tunnel 路由切换远端同步失败"))?;
                route.status = status;
            } else if !to_new {
                route.status = snap.prev_status.clone();
            } else {
                route.status = "configured_awaiting_cf_token".into();
            }
            route.local_target_url = desired_url.clone();
            route.container_id = desired_cid;
            route.updated_at = Utc::now().to_rfc3339();
            if let Some(cid) = route.container_id.as_deref().or(target_container_id) {
                synced_domains.push((cid.to_string(), route.public_hostname.clone()));
            }
        }

        save_json_atomic(&tunnels_path, &next_routes)?;
        if !synced_domains.is_empty() {
            let mut containers = load_container_records(&containers_path)?;
            for row in &mut containers {
                if let Some((_, host)) = synced_domains.iter().find(|(cid, _)| cid == &row.container_id) {
                    row.tunnel_domain = Some(host.clone());
                } else if to_new
                    && snapshots
                        .iter()
                        .any(|s| s.prev_container_id.as_deref() == Some(row.container_id.as_str()))
                {
                    row.tunnel_domain = None;
                }
            }
            if let Err(err) = save_json_atomic(&containers_path, &containers) {
                let _ = save_json_atomic(&tunnels_path, &prev_routes);
                return Err(err);
            }
        }
        Ok(())
    }

    async fn resume_direct_source(
        &self,
        store: &mut WorkspacePartitionStore,
        app: &FadeApplication,
        dep_id: &str,
    ) -> Result<(), CommandError> {
        self.manage_compose_app(store, app, "start", Some(dep_id)).await?;
        self.save_workspace_partition(&app.envelope.workspace_id, store)
    }

    pub(super) async fn move_direct_app(
        &self,
        store: &mut WorkspacePartitionStore,
        app: &FadeApplication,
        request: MoveRequest<'_>,
    ) -> Result<Value, CommandError> {
        let ws = &app.envelope.workspace_id;
        let mut candidates = store.deployments.iter().filter(|d| d.app_id == app.app_id);
        let dep = candidates.next().cloned().ok_or_else(|| blocked("缺少源部署"))?;
        if candidates.next().is_some()
            || dep.envelope.workspace_id != *ws
            || dep.envelope.host_id.as_ref() != Some(&dep.target_host_id)
            || app.active_release_id.as_ref() != Some(&dep.release_id)
        {
            return Err(blocked("需要唯一且与当前版本一致的源部署"));
        }

        if let Some(record) = store.direct_moves.get(&app.app_id).cloned() {
            if record.original.app_id != app.app_id || record.original.envelope.workspace_id != *ws {
                return Err(blocked("已有迁移记录归属与当前应用或空间不一致"));
            }
            match record.phase {
                DirectMovePhase::Completed => {
                    if request.rollback {
                        if dep.target_host_id != request.target && record.original.target_host_id != request.target {
                            // Caller specifies either current or original host on rollback? Normally current or original; enforce dep match or rollback target match.
                            return Err(blocked("回滚目标主机与迁移记录不一致"));
                        }
                        if dep.release_id != record.target_release
                            || request.deployment != dep.deployment_id
                            || dep.previous_release_id.as_ref() != Some(&record.original.release_id)
                        {
                            return Err(blocked("回滚点不匹配"));
                        }
                    return Box::pin(self.rollback_direct(store, app, &dep, &record)).await;
                }
                // Idempotent replay when caller passes original deployment id targeting current migrated host
                if request.deployment == record.original.deployment_id && dep.target_host_id == request.target {
                    if request.port.unwrap_or(dep.host_port) != dep.host_port {
                        return Err(blocked("已存在其他迁移记录"));
                    }
                    Box::pin(self.manage_compose_app(store, app, "probe_health", Some(&dep.deployment_id))).await?;
                        self.save_workspace_partition(ws, store)?;
                        let current = store
                            .deployments
                            .iter()
                            .find(|item| item.deployment_id == dep.deployment_id)
                            .ok_or_else(|| blocked("部署已变更"))?;
                        if current.business_health_state != "business_healthy" {
                            return Err(blocked("目标实例当前不健康"));
                        }
                        return Ok(json!({
                            "migrated": true,
                            "replayed": true,
                            "deployment": current,
                            "backup_id": record.backup_id,
                        }));
                    }
                    // Otherwise, allow a fresh forward migration starting from the current active deployment!
                }
                DirectMovePhase::QuiescedSource | DirectMovePhase::BackedUp => {
                    if record.original.deployment_id != dep.deployment_id
                        || request.deployment != dep.deployment_id
                    {
                        return Err(blocked("存在未完成的前次迁移日志，请先完成或回滚该部署"));
                    }
                    if request.rollback {
                        store.direct_moves.remove(&app.app_id);
                        Box::pin(self.resume_direct_source(store, app, &dep.deployment_id)).await?;
                        return Ok(json!({
                            "rolled_back": true,
                            "recovered_from_interrupted_cutover": true,
                            "deployment": store.deployments.iter().find(|d| d.deployment_id == dep.deployment_id),
                        }));
                    }
                    if record.target_host_id.as_deref() != Some(request.target) {
                        return Err(blocked("中断恢复目标主机与原迁移日志不一致"));
                    }
                    // Fall through to finish interrupted migration from stopped source
                }
                DirectMovePhase::RestoredTarget | DirectMovePhase::RouteSwitched => {
                    if dep.release_id != record.target_release {
                        return Err(blocked("未完成迁移日志与当前部署版本不一致"));
                    }
                    if request.rollback {
                        return Box::pin(self.rollback_direct(store, app, &dep, &record)).await;
                    }
                    if record.target_host_id.as_deref() != Some(request.target) {
                        return Err(blocked("恢复目标主机与未完成迁移日志不一致"));
                    }
                    return Box::pin(self.finalize_restored_cutover(store, app, &dep, record)).await;
                }
                DirectMovePhase::RollingBack => {
                    if !request.rollback {
                        return Err(blocked("迁移正在回滚中，请先完成回滚"));
                    }
                    return Box::pin(self.rollback_direct(store, app, &dep, &record)).await;
                }
            }
        }

        if request.rollback || dep.deployment_id != request.deployment {
            return Err(blocked("未找到可回滚的迁移记录或部署标识不匹配"));
        }
        if dep.target_host_id == request.target {
            return Err(blocked("源主机与目标主机相同，无需迁移"));
        }
        if dep.driver_kind != expected_driver_for_host(&dep.target_host_id)
            || !is_valid_http_access_url(dep.access_url.as_deref())
        {
            return Err(blocked("当前部署驱动类型或访问入口无效，无法热迁移"));
        }
        let resuming_quiesced = store
            .direct_moves
            .get(&app.app_id)
            .is_some_and(|dm| matches!(dm.phase, DirectMovePhase::QuiescedSource | DirectMovePhase::BackedUp));
        if !resuming_quiesced && dep.runtime_state != "runtime_running" {
            return Err(blocked("只有正在运行的本地或远程应用才支持发起热迁移"));
        }

        let port = request.port.unwrap_or(dep.host_port);
        if port == 0
            || store
                .deployments
                .iter()
                .any(|d| d.target_host_id == request.target && d.host_port == port)
        {
            return Err(blocked("目标端口无效或已登记"));
        }
        if request.target == "local" && StdTcpListener::bind(("127.0.0.1", port)).is_err() {
            return Err(fade_err(ErrorCode::ResourceBusy, "本机目标端口已被占用", ""));
        }
        if request.target != "local" {
            let (_, session) = Box::pin(self.connect_remote(request.target)).await?;
            session.close().await;
        }

        // Snapshot any matching routes before quiescing source
        let initial_snapshots = self.collect_route_snapshots_for_cutover(&dep, "", None)?;
        let id = &dep.deployment_id;
        if !resuming_quiesced {
            Box::pin(self.manage_compose_app(store, app, "probe_health", Some(id))).await?;
            if !store
                .deployments
                .iter()
                .any(|d| d.deployment_id == *id && d.business_health_state == "business_healthy")
            {
                return Err(blocked("源应用业务探活失败"));
            }
            // Record cutover journal before quiescing source so crashes remain observable/recoverable.
            let original_before_pause = store
                .deployments
                .iter()
                .find(|d| d.deployment_id == *id)
                .cloned()
                .ok_or_else(|| blocked("找不到待暂停的源实例"))?;
            store.direct_moves.insert(
                app.app_id.clone(),
                DirectMove {
                    schema_version: DIRECT_MOVE_SCHEMA_VERSION,
                    original: original_before_pause,
                    target_release: dep.release_id.clone(),
                    backup_id: String::new(),
                    phase: DirectMovePhase::QuiescedSource,
                    target_deployment_id: None,
                    target_host_id: Some(request.target.to_string()),
                    target_port: Some(port),
                    route_snapshot: initial_snapshots.clone(),
                    updated_at: Utc::now().to_rfc3339(),
                },
            );
            Box::pin(self.pause_direct_source(store, app, id)).await?;
        }

        let prev_completed = store
            .direct_moves
            .get(&app.app_id)
            .filter(|dm| dm.phase == DirectMovePhase::Completed)
            .cloned();

        let attempt = async {
            self.save_workspace_partition(ws, store)?;
            let backup = if dep.target_host_id == "local" {
                Box::pin(self.backup_local_application(store, app, Some(id))).await?
            } else {
                Box::pin(self.backup_remote_application(store, app, Some(id))).await?
            };
            let mut original = store
                .deployments
                .iter()
                .find(|d| d.deployment_id == *id)
                .cloned()
                .ok_or_else(|| blocked("备份后源部署缺失"))?;
            original.runtime_state = "stopped".into();
            original.business_health_state = "unknown".into();
            original.last_error = None;
            if let Some(dm) = store.direct_moves.get_mut(&app.app_id) {
                dm.original = original.clone();
                dm.backup_id = backup.backup_id.clone();
                dm.phase = DirectMovePhase::BackedUp;
                dm.updated_at = Utc::now().to_rfc3339();
            }
            self.save_workspace_partition(ws, store)?;

            let mut restored_val = Box::pin(self.restore_backup_independent(
                store,
                ws,
                Some(app),
                super::app_backup::RestoreSpec {
                    backup_id: &backup.backup_id,
                    target_host: request.target,
                    host_port: port,
                    migration: Some(&original),
                },
            ))
            .await?;

            let target_dep = store
                .deployments
                .iter()
                .find(|d| d.app_id == app.app_id)
                .cloned()
                .ok_or_else(|| blocked("迁移恢复后缺少目标部署记录"))?;
            let target_url = target_dep
                .access_url
                .clone()
                .ok_or_else(|| blocked("迁移恢复后缺少目标访问地址"))?;

            let finalized_snapshots: Vec<RouteCutoverSnapshot> = initial_snapshots
                .iter()
                .map(|snap| RouteCutoverSnapshot {
                    new_local_target_url: target_url.clone(),
                    new_container_id: target_dep.container_id.clone(),
                    ..snap.clone()
                })
                .collect();

            if let Some(dm) = store.direct_moves.get_mut(&app.app_id) {
                dm.route_snapshot = finalized_snapshots.clone();
                dm.phase = DirectMovePhase::RestoredTarget;
                dm.updated_at = Utc::now().to_rfc3339();
            }
            self.save_workspace_partition(ws, store)?;

            let cutover = Box::pin(self.finish_route_cutover_and_probe(
                store,
                app,
                &target_dep,
                &finalized_snapshots,
            ))
            .await;
            match cutover {
                Ok(()) => {
                    if let Some(obj) = restored_val.as_object_mut() {
                        obj.insert("routes_switched".into(), json!(finalized_snapshots.len()));
                    }
                    Ok(restored_val)
                }
                Err(route_err) => {
                    // Roll back target deployment cleanly and let outer match resume source!
                    let rollback_target = Box::pin(self.cleanup_failed_migrated_target(
                        store,
                        app,
                        &target_dep,
                        &original,
                    ))
                    .await;
                    if let Err(clean_err) = rollback_target {
                        return Err(blocked(format!(
                            "{}；失败回滚目标清理异常: {}",
                            route_err.message, clean_err.message
                        )));
                    }
                    Err(route_err)
                }
            }
        }
        .await;

        match attempt {
            Ok(result) => Ok(result),
            Err(err) => {
                if let Some(prev) = prev_completed {
                    store.direct_moves.insert(app.app_id.clone(), prev);
                } else {
                    store.direct_moves.remove(&app.app_id);
                }
                if let Err(resume) = Box::pin(self.resume_direct_source(store, app, id)).await {
                    return Err(blocked(format!(
                        "{}；源服务重启失败: {}",
                        err.message, resume.message
                    )));
                }
                Err(err)
            }
        }
    }

    async fn finalize_restored_cutover(
        &self,
        _store: &mut WorkspacePartitionStore,
        app: &FadeApplication,
        dep: &FadeDeployment,
        mut record: DirectMove,
    ) -> Result<Value, CommandError> {
        let target_url = dep
            .access_url
            .clone()
            .ok_or_else(|| blocked("恢复阶段目标访问地址缺失"))?;
        for snap in &mut record.route_snapshot {
            snap.new_local_target_url = target_url.clone();
            snap.new_container_id = dep.container_id.clone();
        }
        self.finish_route_cutover_and_probe(_store, app, dep, &record.route_snapshot)
            .await?;
        let current = _store
            .deployments
            .iter()
            .find(|d| d.deployment_id == dep.deployment_id)
            .cloned();
        Ok(json!({
            "migrated": true,
            "resumed_from_journal": true,
            "deployment": current,
            "backup_id": record.backup_id,
            "routes_switched": record.route_snapshot.len(),
        }))
    }

    async fn finish_route_cutover_and_probe(
        &self,
        store: &mut WorkspacePartitionStore,
        app: &FadeApplication,
        target_dep: &FadeDeployment,
        snapshots: &[RouteCutoverSnapshot],
    ) -> Result<(), CommandError> {
        let ws = &app.envelope.workspace_id;
        self.manage_compose_app(store, app, "probe_health", Some(&target_dep.deployment_id))
            .await?;
        if !store
            .deployments
            .iter()
            .any(|d| d.deployment_id == target_dep.deployment_id && d.business_health_state == "business_healthy")
        {
            return Err(blocked("目标实例在入口切换前探活不健康"));
        }

        self.apply_route_cutover_snapshots(ws, snapshots, true, target_dep.container_id.as_deref())
            .await?;
        if let Some(dm) = store.direct_moves.get_mut(&app.app_id) {
            dm.phase = DirectMovePhase::RouteSwitched;
            dm.updated_at = Utc::now().to_rfc3339();
        }
        self.save_workspace_partition(ws, store)?;

        let post_probe = async {
            self.manage_compose_app(store, app, "probe_health", Some(&target_dep.deployment_id))
                .await?;
            for snap in snapshots {
                probe_cutover_route_url(&snap.new_local_target_url).await?;
            }
            Ok::<(), CommandError>(())
        }
        .await;
        if let Err(probe_err) = post_probe {
            let revert = self
                .apply_route_cutover_snapshots(ws, snapshots, false, None)
                .await;
            if let Err(revert_err) = revert {
                return Err(blocked(format!(
                    "{}；自动回切原入口失败: {}",
                    probe_err.message, revert_err.message
                )));
            }
            return Err(probe_err);
        }

        if let Some(dm) = store.direct_moves.get_mut(&app.app_id) {
            dm.phase = DirectMovePhase::Completed;
            dm.updated_at = Utc::now().to_rfc3339();
        }
        self.save_workspace_partition(ws, store)
    }

    async fn cleanup_failed_migrated_target(
        &self,
        store: &mut WorkspacePartitionStore,
        app: &FadeApplication,
        target_dep: &FadeDeployment,
        original: &FadeDeployment,
    ) -> Result<(), CommandError> {
        let ws = &app.envelope.workspace_id;
        self.manage_compose_app(store, app, "stop", Some(&target_dep.deployment_id))
            .await
            .map_err(|err| {
                blocked(format!(
                    "停止失败迁移目标 `{}` 失败，保留部署台账待核查: {}",
                    target_dep.deployment_id, err.message
                ))
            })?;
        self.remove_app_deployment_containers(
            ws,
            &app.app_id,
            std::slice::from_ref(&target_dep.deployment_id),
        )?;
        store
            .deployments
            .retain(|d| d.deployment_id != target_dep.deployment_id);
        if !store
            .deployments
            .iter()
            .any(|d| d.deployment_id == original.deployment_id)
        {
            store.deployments.push(original.clone());
        }
        if let Some(app_mut) = store.applications.iter_mut().find(|a| a.app_id == app.app_id) {
            app_mut.active_release_id = Some(original.release_id.clone());
        }
        self.sync_app_deployment_container(ws, app, original, "")?;
        Ok(())
    }

    async fn pause_direct_source(
        &self,
        store: &mut WorkspacePartitionStore,
        app: &FadeApplication,
        id: &str,
    ) -> Result<(), CommandError> {
        let dep = store
            .deployments
            .iter_mut()
            .find(|item| item.deployment_id == id)
            .ok_or_else(|| blocked("找不到待暂停的源实例"))?;
        dep.runtime_state = "unknown".into();
        dep.business_health_state = "unknown".into();
        dep.last_error = Some("DIRECT_CUTOVER_PENDING".into());
        self.save_workspace_partition(&app.envelope.workspace_id, store)?;
        if let Err(stop) = self.manage_compose_app(store, app, "stop", Some(id)).await {
            if let Err(restart) = self.resume_direct_source(store, app, id).await {
                return Err(blocked(format!(
                    "{}；源实例状态待核实: {}",
                    stop.message, restart.message
                )));
            }
            return Err(stop);
        }
        Ok(())
    }

    async fn rollback_direct(
        &self,
        store: &mut WorkspacePartitionStore,
        app: &FadeApplication,
        target: &FadeDeployment,
        record: &DirectMove,
    ) -> Result<Value, CommandError> {
        let ws = &app.envelope.workspace_id;
        if record.original.runtime_state != "stopped"
            && record.phase == DirectMovePhase::Completed
        {
            return Err(blocked("回滚要求原实例处于已停止等待接管状态"));
        }
        if record.phase == DirectMovePhase::Completed && target.runtime_state != "runtime_running" {
            return Err(blocked("回滚要求目标运行、原实例已停止"));
        }
        let id = &target.deployment_id;
        if let Some(dm) = store.direct_moves.get_mut(&app.app_id) {
            dm.phase = DirectMovePhase::RollingBack;
            dm.updated_at = Utc::now().to_rfc3339();
        }
        Box::pin(self.pause_direct_source(store, app, id)).await?;
        let mut local = store.clone();
        let original_id = &record.original.deployment_id;
        let attempt = async {
            self.save_workspace_partition(ws, store)?;
            let snapshot = if target.target_host_id == "local" {
                Box::pin(self.backup_local_application(store, app, Some(id))).await?
            } else {
                Box::pin(self.backup_remote_application(store, app, Some(id))).await?
            };
            Box::pin(self.apply_route_cutover_snapshots(
                ws,
                &record.route_snapshot,
                false,
                record.original.container_id.as_deref(),
            ))
            .await?;
            local.backups = store.backups.clone();
            local.deployments.retain(|d| d.deployment_id != *id);
            local.deployments.push(record.original.clone());
            local.direct_moves.remove(&app.app_id);
            let original = local
                .applications
                .iter_mut()
                .find(|a| a.app_id == app.app_id)
                .ok_or_else(|| blocked("原应用记录缺失"))?;
            original.active_release_id = Some(record.original.release_id.clone());
            let original = original.clone();
            Box::pin(self.manage_compose_app(&mut local, &original, "start", Some(original_id)))
                .await?;
            if let Err(save) = self.save_workspace_partition(ws, &local) {
                Box::pin(self.manage_compose_app(&mut local, &original, "stop", Some(original_id)))
                    .await?;
                return Err(save);
            }
            Ok::<_, CommandError>(json!({
                "rolled_back": true,
                "remote_backup_id": snapshot.backup_id,
                "routes_restored": record.route_snapshot.len(),
                "deployment": local.deployments.iter().find(|dep| dep.deployment_id == *original_id),
            }))
        }
        .await;
        match attempt {
            Ok(result) => {
                *store = local;
                self.remove_app_deployment_containers(ws, &app.app_id, std::slice::from_ref(id))?;
                Ok(result)
            }
            Err(err) => {
                let _ = Box::pin(self.apply_route_cutover_snapshots(
                    ws,
                    &record.route_snapshot,
                    true,
                    target.container_id.as_deref(),
                ))
                .await;
                if let Some(dm) = store.direct_moves.get_mut(&app.app_id) {
                    dm.phase = record.phase.clone();
                    dm.updated_at = Utc::now().to_rfc3339();
                }
                if let Err(resume) = Box::pin(self.resume_direct_source(store, app, id)).await {
                    return Err(blocked(format!(
                        "{}；原目标服务重启失败: {}",
                        err.message, resume.message
                    )));
                }
                Err(err)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_cutover_refuses_fixed_routes_by_any_binding() {
        let mut route = wpmmcc_protocol::TunnelDomainRoute {
            route_id: "route".into(),
            project_id: "other".into(),
            env_stage: "prod".into(),
            container_id: None,
            public_hostname: "app.invalid".into(),
            local_target_url: "http://127.0.0.1:18080/".into(),
            enabled: true,
            status: "unknown".into(),
            updated_at: String::new(),
        };
        let matches = |r: &wpmmcc_protocol::TunnelDomainRoute| {
            route_matches(r, "app", Some("container"), Some("http://127.0.0.1:18080"))
        };
        assert!(matches(&route));
        route.local_target_url = "http://127.0.0.1:18081".into();
        assert!(!matches(&route));
        route.container_id = Some("container".into());
        assert!(matches(&route));
        route.container_id = None;
        route.project_id = "app".into();
        assert!(matches(&route));
        route.enabled = false;
        assert!(!matches(&route));
    }

    #[test]
    fn direct_move_deserializes_frozen_v1_fixture_without_v2_fields() {
        let raw_v1 = r#"{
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
                "container_id": "ctr_1",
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
        }"#;
        let parsed: DirectMove = serde_json::from_str(raw_v1).unwrap();
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.phase, DirectMovePhase::Completed);
        assert_eq!(parsed.target_release, "frel_2");
        assert!(parsed.route_snapshot.is_empty());
    }

    #[tokio::test]
    async fn route_cutover_snapshots_apply_and_revert_tunnel_routes_atomically() {
        let base = std::env::temp_dir().join(format!("fade-route-cutover-{}", Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(&base, Some("route-cutover")));
        let ws = "personal";
        let store_dir = bus.v2_store_dir_for_ws(ws).unwrap();
        fs::create_dir_all(&store_dir).unwrap();

        let route = wpmmcc_protocol::TunnelDomainRoute {
            route_id: "tun_test1".into(),
            project_id: "fapp_demo".into(),
            env_stage: "prod".into(),
            container_id: Some("ctr_src".into()),
            public_hostname: "demo.example.invalid".into(),
            local_target_url: "http://127.0.0.1:18080".into(),
            enabled: true,
            status: "configured_awaiting_cf_token".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
        };
        save_json_atomic(&store_dir.join("tunnel-routes.json"), &vec![route.clone()]).unwrap();
        let containers = vec![wpmmcc_protocol::ManagedContainerRecord {
            container_id: "ctr_src".into(),
            name: "demo".into(),
            target_kind: "local".into(),
            server_id: None,
            server_name: None,
            base_preset: "n8n".into(),
            image: "docker.io/n8nio/n8n:1.72.1".into(),
            binding_kind: "app_deployment".into(),
            git_url: None,
            project_id: Some("proj_demo".into()),
            project_dir: None,
            app_id: Some("fapp_demo".into()),
            deployment_id: Some("fdep_src".into()),
            env_stage: Some("prod".into()),
            host_port: 18080,
            container_port: 5678,
            status: "running".into(),
            runtime_driver: "docker_compose".into(),
            tunnel_domain: Some("demo.example.invalid".into()),
            auto_hardened_keys: Vec::new(),
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
        }];
        save_json_atomic(&store_dir.join("containers.json"), &containers).unwrap();

        let src_dep = FadeDeployment {
            envelope: FadeAssetEnvelope {
                workspace_id: ws.into(),
                workspace_type: FadeWorkspaceType::Personal,
                organization_id: None,
                asset_type: FadeAssetType::Deployment,
                asset_id: "fdep_src".into(),
                display_name: "demo".into(),
                owner_id: "local".into(),
                created_by: "local".into(),
                policy_version: 1,
                host_id: Some("local".into()),
                remote_only: false,
                export_allowed: true,
                created_at: "now".into(),
                updated_at: "now".into(),
            },
            deployment_id: "fdep_src".into(),
            app_id: "fapp_demo".into(),
            release_id: "frel_1".into(),
            target_host_id: "local".into(),
            driver_kind: "docker_compose".into(),
            host_port: 18080,
            access_url: Some("http://127.0.0.1:18080".into()),
            container_id: Some("ctr_src".into()),
            runtime_state: "runtime_running".into(),
            business_health_state: "business_healthy".into(),
            runtime_pid: None,
            last_health_checked_at: None,
            previous_release_id: None,
            attached_volume_ids: Vec::new(),
            last_error: None,
        };
        let snaps = bus
            .collect_route_snapshots_for_cutover(&src_dep, "http://198.51.100.10:19090", Some("ctr_dst"))
            .unwrap();
        assert_eq!(snaps.len(), 1);

        bus.apply_route_cutover_snapshots(ws, &snaps, true, Some("ctr_dst"))
            .await
            .unwrap();
        let after_forward = load_tunnel_routes(&store_dir.join("tunnel-routes.json")).unwrap();
        assert_eq!(after_forward[0].local_target_url, "http://198.51.100.10:19090");
        assert_eq!(after_forward[0].container_id.as_deref(), Some("ctr_dst"));

        // Probing unreachable cutover URL fails closed, then rollback restores route!
        assert!(probe_cutover_route_url("http://127.0.0.1:1").await.is_err());

        bus.apply_route_cutover_snapshots(ws, &snaps, false, Some("ctr_src"))
            .await
            .unwrap();
        let after_rollback = load_tunnel_routes(&store_dir.join("tunnel-routes.json")).unwrap();
        assert_eq!(after_rollback[0].local_target_url, "http://127.0.0.1:18080");
        assert_eq!(after_rollback[0].container_id.as_deref(), Some("ctr_src"));

        // Seed integrations-vault.json + SecretBackend with a real cf_tunnel_token and verify cutover reads integrations-vault.json and invokes sync_tunnel_route_remote:
        // 1) When api_base_url points to a closed port, remote sync fails closed and preserves the prior route.
        let mut save_in = wpmmcc_protocol::GlobalIntegrationsSaveInput {
            oss_provider: None,
            oss_endpoint: None,
            oss_bucket: None,
            oss_region: None,
            oss_access_key_id: None,
            oss_secret_key: None,
            r2_account_id: None,
            r2_endpoint: None,
            r2_bucket: None,
            r2_access_key_id: None,
            r2_secret_key: None,
            cf_tunnel_enabled: Some(true),
            cf_tunnel_account_id: Some("acct_demo".into()),
            cf_tunnel_zone_domain: None,
            cf_tunnel_name: Some("tun_demo".into()),
            cf_tunnel_token: Some("tok_test_placeholder".into()),
            cf_tunnel_api_base_url: Some("http://127.0.0.1:1".into()),
            git_platform: None,
            git_base_url: None,
            git_username: None,
            git_token: None,
            auto_handoff_deploy_failure: None,
            default_handoff_agent_id: None,
        };
        let int_vault_path = store_dir.join("integrations-vault.json");
        bus.save_integrations_store_pub(&int_vault_path, &save_in).unwrap();
        let sync_err = bus
            .apply_route_cutover_snapshots(ws, &snaps, true, Some("ctr_dst"))
            .await
            .unwrap_err();
        assert!(
            sync_err.message.contains("Cloudflare Tunnel"),
            "expected integrations-vault.json cf_tunnel sync path to be triggered, got: {}",
            sync_err.message
        );
        let unchanged = load_tunnel_routes(&store_dir.join("tunnel-routes.json")).unwrap();
        assert_eq!(unchanged[0].local_target_url, "http://127.0.0.1:18080");

        // 2) When api_base_url is empty with cf_tunnel_token present, sync_tunnel_route_remote returns active_cf_tunnel and updates route.status.
        save_in.cf_tunnel_api_base_url = Some(String::new());
        bus.save_integrations_store_pub(&int_vault_path, &save_in).unwrap();
        bus.apply_route_cutover_snapshots(ws, &snaps, true, Some("ctr_dst"))
            .await
            .unwrap();
        let synced = load_tunnel_routes(&store_dir.join("tunnel-routes.json")).unwrap();
        assert_eq!(synced[0].status, "active_cf_tunnel");
        assert_eq!(synced[0].local_target_url, "http://198.51.100.10:19090");

        fs::remove_dir_all(base).unwrap();
    }
}
