use super::*;
use crate::{env_err_to_cmd_err, pm_err_to_cmd_err};
use wpmmcc_env_providers::{EnvContext, ServiceSpec, load_workspace_recipe, ready_compose_container_ids};
use wpmmcc_pm_engine::official_templates::{instantiate_official_template, list_official_templates};

fn unavailable() -> CommandError {
    fade_err(ErrorCode::EnvUnavailable, "未能确认应用模板、容器身份或业务健康", "请检查本机 Compose 引擎和应用配置。")
}

fn binding(template: &str) -> Result<(&'static str, &'static str, &'static str), CommandError> {
    match template {
        "tpl_official_wordpress_site" => Ok(("official-web-wordpress-cms", "cms", "wordpress")),
        "tpl_official_n8n_workflows" => Ok(("official-script-n8n-workflows", "stack", "n8n")),
        _ => Err(unavailable()),
    }
}

pub(super) struct Runtime {
    pub(super) ctx: EnvContext,
    pub(super) spec: ServiceSpec,
    pub(super) web: &'static str,
    pub(super) port: u16,
    pub(super) digest: String,
}

impl Runtime {
    pub(super) fn logical_volumes(&self) -> &'static [&'static str] {
        if self.web == "wordpress" {
            &["wp_content", "mariadb_data"]
        } else {
            &["n8n_data"]
        }
    }

    pub(super) fn volumes(&self) -> Vec<String> {
        self.logical_volumes().iter().map(|name| format!("wpmmcc-{}_{name}", self.ctx.project_id)).collect()
    }

    async fn observe(&self) -> Result<BTreeMap<String, String>, CommandError> {
        let ids = ready_compose_container_ids(&self.ctx, &self.spec, self.web, self.port)
            .await.map_err(env_err_to_cmd_err)?;
        if self.web == "wordpress" && !ids.contains_key("mariadb") {
            return Err(unavailable());
        }
        self.check_business_url(&format!("http://127.0.0.1:{}", self.port)).await?;
        Ok(ids)
    }

    pub(super) async fn check_business_url(&self, base: &str) -> Result<(), CommandError> {
        let client = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8)).build().map_err(|_| unavailable())?;
        let path = if self.web == "wordpress" { "/wp-login.php" } else { "/healthz" };
        let resp = client.get(format!("{base}{path}"))
            .send().await.map_err(|_| unavailable())?;
        let ok = if self.web == "wordpress" {
            if resp.status().is_redirection() {
                resp.headers().get("location").and_then(|s| s.to_str().ok())
                    .is_some_and(|v| v.contains("/wp-admin/install.php"))
            } else {
                resp.status().is_success() && resp.text().await.is_ok_and(|body| {
                    body.contains("wp-login.php") && body.contains("loginform")
                })
            }
        } else {
            resp.status().is_success() && resp.json::<Value>().await.is_ok_and(|v| v["status"] == "ok")
        };
        if !ok {
            return Err(unavailable());
        }
        Ok(())
    }

    pub(super) async fn up(&self, bus: &CommandBus) -> Result<String, CommandError> {
        let provider = bus.orchestrator.try_resolve(&self.spec.provider).map_err(env_err_to_cmd_err)?;
        let started = provider.up(&self.ctx, &self.spec).await.map_err(env_err_to_cmd_err);
        if started.is_ok() {
            for _ in 0..30 {
                if let Ok(ids) = self.observe().await {
                    if let Err(e) = write_secret_json_0600(&self.ctx.project_root.join("engine-containers.json"), &ids) {
                        self.down(bus).await?;
                        return Err(e);
                    }
                    return ids.get(self.web).cloned().ok_or_else(unavailable);
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
        self.down(bus).await?;
        started?;
        Err(unavailable())
    }

    pub(super) async fn down(&self, bus: &CommandBus) -> Result<(), CommandError> {
        let provider = bus.orchestrator.try_resolve(&self.spec.provider).map_err(env_err_to_cmd_err)?;
        provider.down(&self.ctx, &self.spec).await.map_err(env_err_to_cmd_err)?;
        if wpmmcc_env_providers::compose_service_is_running(&self.ctx, &self.spec)
            .await.map_err(env_err_to_cmd_err)?
        {
            return Err(unavailable());
        }
        Ok(())
    }

    pub(super) async fn probe(&self, expected: Option<&str>) -> bool {
        let Ok(ids) = self.observe().await else { return false };
        let Ok(raw) = fs::read(self.ctx.project_root.join("engine-containers.json")) else { return false };
        ids.get(self.web).map(String::as_str) == expected
            && serde_json::from_slice::<BTreeMap<String, String>>(&raw).is_ok_and(|saved| saved == ids)
    }
}

pub(super) fn app_source_digest(root: &Path) -> Result<String, CommandError> {
    let mut hash = Sha256::new();
    for rel in ["wpmmcc.json", "workspace.toml", "deploy/docker-compose.yml"] {
        let bytes = fs::read(root.join(rel)).map_err(|_| unavailable())?;
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    Ok(format!("{:x}", hash.finalize()))
}

pub(super) struct ObservedCompose {
    pub(super) runtime_state: &'static str,
    pub(super) business_health_state: &'static str,
    pub(super) last_error: Option<String>,
}

impl CommandBus {
    pub(super) async fn observe_local_compose(
        &self,
        store: &WorkspacePartitionStore,
        app: &FadeApplication,
        dep: &FadeDeployment,
    ) -> ObservedCompose {
        if dep.target_host_id != "local" || dep.driver_kind != "docker_compose" {
            return ObservedCompose {
                runtime_state: "unknown",
                business_health_state: "unknown",
                last_error: Some("非本机 Compose 部署，无法观测本机引擎状态".into()),
            };
        }
        let Some(release) = store.releases.iter().find(|r| {
            r.app_id == app.app_id
                && r.release_id == dep.release_id
                && r.envelope.workspace_id == app.envelope.workspace_id
        }) else {
            return ObservedCompose {
                runtime_state: "unknown",
                business_health_state: "unknown",
                last_error: Some("应用版本记录缺失".into()),
            };
        };
        let Some(template) = app.source_template_id.as_deref() else {
            return ObservedCompose {
                runtime_state: "unknown",
                business_health_state: "unknown",
                last_error: Some("应用模板标识缺失".into()),
            };
        };
        let Ok(root) = super::direct_move::runtime_root(self, app, dep, &store.direct_moves) else {
            return ObservedCompose {
                runtime_state: "unknown",
                business_health_state: "unknown",
                last_error: Some("无法定位应用运行目录".into()),
            };
        };
        let Ok(runtime) = self.prepare_app_runtime(
            &root,
            template,
            &app.name,
            &release.version,
            dep.host_port,
            Some(&release.artifact_sha256),
        ) else {
            return ObservedCompose {
                runtime_state: "unknown",
                business_health_state: "unknown",
                last_error: Some("应用配置摘要不符或模板不可用".into()),
            };
        };
        match wpmmcc_env_providers::compose_service_is_running(&runtime.ctx, &runtime.spec).await {
            Err(_) => ObservedCompose {
                runtime_state: "engine_unavailable",
                business_health_state: "unknown",
                last_error: Some("本机容器引擎不可达，无法确认实际运行状态".into()),
            },
            Ok(false) => ObservedCompose {
                runtime_state: "stopped",
                business_health_state: "unknown",
                last_error: None,
            },
            Ok(true) => {
                if runtime.probe(dep.container_id.as_deref()).await {
                    ObservedCompose {
                        runtime_state: "runtime_running",
                        business_health_state: "business_healthy",
                        last_error: None,
                    }
                } else {
                    ObservedCompose {
                        runtime_state: "runtime_running",
                        business_health_state: "business_unhealthy",
                        last_error: Some("容器运行但业务探活或容器身份与登记不一致".into()),
                    }
                }
            }
        }
    }

    pub(crate) async fn observe_local_compose_status(
        &self,
        workspace_id: &str,
        deployment_id: &str,
    ) -> Option<&'static str> {
        let store = self.load_workspace_partition(workspace_id).ok()?;
        let dep = store.deployments.iter().find(|d| {
            d.deployment_id == deployment_id
                && d.target_host_id == "local"
                && d.driver_kind == "docker_compose"
        })?;
        let app = store.applications.iter().find(|a| a.app_id == dep.app_id)?;
        Some(self.observe_local_compose(&store, app, dep).await.runtime_state)
    }

    pub(super) async fn manage_compose_app(
        &self, store: &mut WorkspacePartitionStore, app: &FadeApplication, action: &str, id: Option<&str>,
    ) -> Result<(), CommandError> {
        let ws = &app.envelope.workspace_id;
        let mut deployments = store.deployments.iter_mut().filter(|d| d.app_id == app.app_id);
        let dep = deployments.next().ok_or_else(unavailable)?;
        let remote = dep.target_host_id != "local";
        if deployments.next().is_some()
            || (remote && dep.driver_kind != "remote_ssh_compose")
            || (!remote && dep.driver_kind != "docker_compose")
            || dep.envelope.workspace_id != *ws
            || (action != "uninstall" && id != Some(dep.deployment_id.as_str()))
            || !app.app_id.starts_with("fapp_") || !app.app_id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            return Err(unavailable());
        }
        let release = store.releases.iter().find(|r| {
            r.app_id == app.app_id && r.release_id == dep.release_id && r.envelope.workspace_id == *ws
        }).ok_or_else(unavailable)?;
        let root = super::direct_move::runtime_root(self, app, dep, &store.direct_moves)?;
        let expected = if remote {
            self.remote_source_digest(&root, &app.app_id, &dep.target_host_id, &dep.release_id)?
        } else {
            release.artifact_sha256.clone()
        };
        let runtime = self.prepare_app_runtime(&root, app.source_template_id.as_deref().ok_or_else(unavailable)?,
            &app.name, &release.version, dep.host_port, Some(&expected))?;
        if remote {
            if action == "start" && dep.runtime_state == "runtime_running" {
                return Err(fade_err(ErrorCode::ResourceBusy, "应用已运行，请先复核运行状态", ""));
            }
            let observed = self.manage_remote_app(
                &runtime, &app.app_id, &dep.target_host_id, &dep.release_id, action,
            ).await?;
            match action {
                "stop" | "uninstall" => {
                    dep.runtime_state = "stopped".into();
                    dep.business_health_state = "unknown".into();
                }
                "start" | "probe_health" => {
                    if let Some(observed) = observed {
                        dep.container_id = Some(observed.web_container_id);
                        dep.access_url = Some(observed.access_url);
                        dep.runtime_state = "runtime_running".into();
                        dep.business_health_state = "business_healthy".into();
                    } else {
                        dep.runtime_state = "unknown".into();
                        dep.business_health_state = "unknown".into();
                    }
                }
                _ => return Err(unavailable()),
            }
            if action == "start" {
                dep.last_error = None;
            }
            dep.last_health_checked_at = Some(Utc::now().to_rfc3339());
            if action != "uninstall" {
                self.sync_app_deployment_container(ws, app, dep, &release.version)?;
            }
            return Ok(());
        }
        let mut retained = None;
        match action {
            "stop" | "uninstall" => {
                runtime.down(self).await?;
                dep.runtime_state = "stopped".into();
                dep.business_health_state = "unknown".into();
                if action == "uninstall" {
                    retained = Some(RetainedAppData {
                        app_id: app.app_id.clone(),
                        deployment_id: dep.deployment_id.clone(),
                        app_name: app.name.clone(),
                        template_id: app.source_template_id.clone().unwrap_or_default(),
                        release_id: release.release_id.clone(),
                        release_version: release.version.clone(),
                        artifact_sha256: release.artifact_sha256.clone(),
                        host_port: dep.host_port,
                        project_id: runtime.ctx.project_id.clone(),
                        volume_names: runtime.volumes(),
                        retained_at: Utc::now().to_rfc3339(),
                    });
                }
            }
            "start" => {
                if dep.runtime_state == "runtime_running" {
                    return Err(fade_err(ErrorCode::ResourceBusy, "应用已运行，请先复核运行状态", ""));
                }
                dep.container_id = Some(runtime.up(self).await?);
                dep.runtime_state = "runtime_running".into();
                dep.business_health_state = "business_healthy".into();
            }
            "probe_health" => {
                if runtime.probe(dep.container_id.as_deref()).await {
                    dep.runtime_state = "runtime_running".into();
                    dep.business_health_state = "business_healthy".into();
                } else {
                    dep.runtime_state = match wpmmcc_env_providers::compose_service_is_running(&runtime.ctx, &runtime.spec).await {
                        Ok(false) => "stopped",
                        _ => "unknown",
                    }.into();
                    dep.business_health_state = "unknown".into();
                }
            }
            _ => return Err(unavailable()),
        }
        if action == "start" {
            dep.last_error = None;
        }
        dep.last_health_checked_at = Some(Utc::now().to_rfc3339());
        if action != "uninstall" {
            self.sync_app_deployment_container(ws, app, dep, &release.version)?;
        }
        if let Some(entry) = retained
            && !store.retained_app_data.iter().any(|r| r.deployment_id == entry.deployment_id)
        {
            store.retained_app_data.push(entry);
        }
        Ok(())
    }

    pub(super) fn prepare_app_runtime(
        &self, root: &Path, template: &str, name: &str, version: &str, port: u16, expected: Option<&str>,
    ) -> Result<Runtime, CommandError> {
        let (official, service, web) = binding(template)?;
        if port == 0 || name.trim().is_empty()
            || !list_official_templates().iter().any(|t| t.template_id == official && t.version == version)
        {
            return Err(unavailable());
        }
        if expected.is_none() {
            instantiate_official_template(official, root, name).map_err(pm_err_to_cmd_err)?;
        }
        let digest = app_source_digest(root)?;
        if expected.is_some_and(|value| value != digest) {
            return Err(unavailable());
        }
        let project = crate::load_project(root)?;
        let recipe = load_workspace_recipe(root).map_err(env_err_to_cmd_err)?;
        let spec = recipe.services.into_iter().find(|s| s.id == service && s.provider == "podman-compose")
            .ok_or_else(unavailable)?;
        let mut ctx = self.build_env_context(root, &project, None, None, false)?;
        ctx.scoped_env.remove("WPMMCC_COMPOSE_REMOVE_VOLUMES");
        ctx.allocated_ports.insert(service.into(), u32::from(port));
        ctx.scoped_env.insert(format!("WPMMCC_PORT_{}", service.to_ascii_uppercase()), port.to_string());
        ctx.scoped_env.insert("PUBLIC_URL".into(), format!("http://127.0.0.1:{port}"));
        if expected.is_none() {
            self.provision_compose_dev_secrets_if_needed(root, &project, &spec, &mut ctx, &mut Vec::new());
        }
        let ctx = wpmmcc_env_providers::service_scoped_context(&ctx, &spec);
        Ok(Runtime { ctx, spec, web, port, digest })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose_app_requires_bundled_recipe_and_matching_digest() {
        let tmp = std::env::temp_dir().join(format!("fade-app-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let bus = CommandBus::new(crate::ProfileConfig::resolve_with_home(&tmp, Some("compose")));
        let app = tmp.join("managed");
        let template = "tpl_official_n8n_workflows";
        assert!(bus.prepare_app_runtime(&app, "oss_tpl_unverified", "Test", "1.0.0", 18777, None).is_err());
        assert!(bus.prepare_app_runtime(&app, template, "Test", "unknown", 18777, None).is_err());
        assert!(!app.exists());
        let runtime = bus.prepare_app_runtime(&app, template, "Test", "1.0.0", 18777, None).unwrap();
        assert_eq!(runtime.spec.id, "stack");
        assert_eq!(runtime.ctx.allocated_ports["stack"], 18777);
        assert!(!app.join("_fade_http_runner.py").exists());
        assert!(!app.join("engine-containers.json").exists());
        let compose = app.join("deploy/docker-compose.yml");
        assert!(fs::read_to_string(&compose).unwrap().contains("docker.io/n8nio/n8n:1.72.1"));
        atomic_write_bytes(&compose, b"services: {}").unwrap();
        assert!(bus.prepare_app_runtime(&app, template, "Test", "1.0.0", 18777, Some(&runtime.digest)).is_err());
        drop(bus);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[tokio::test]
    async fn observe_local_compose_reports_unknown_without_valid_runtime() {
        let tmp = std::env::temp_dir().join(format!("fade-observe-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let bus = CommandBus::new(crate::ProfileConfig::resolve_with_home(&tmp, Some("observe")));
        let now = Utc::now().to_rfc3339();
        let env = |asset_type: FadeAssetType, id: &str, host_id: Option<String>| FadeAssetEnvelope {
            workspace_id: PERSONAL_WORKSPACE_ID.into(),
            workspace_type: FadeWorkspaceType::Personal,
            organization_id: None,
            asset_type,
            asset_id: id.into(),
            display_name: id.into(),
            owner_id: "local_personal".into(),
            created_by: "local_personal".into(),
            policy_version: 1,
            host_id,
            remote_only: false,
            export_allowed: true,
            created_at: now.clone(),
            updated_at: now.clone(),
        };
        let app = FadeApplication {
            envelope: env(FadeAssetType::Application, "fapp_obs", None),
            app_id: "fapp_obs".into(),
            name: "Test n8n".into(),
            app_type: wpmmcc_protocol::FadeAppType::ContainerService,
            origin_kind: "direct_template".into(),
            source_template_id: Some("tpl_official_n8n_workflows".into()),
            source_project_id: None,
            source_archive_path: None,
            has_source_code: false,
            license_spdx: "Apache-2.0".into(),
            license_allows_modification: true,
            active_release_id: Some("frel_obs".into()),
            shortcut_spec: None,
            data_connection_spec: None,
            workflow_node_capable: true,
            workflow_node_descriptor: None,
        };
        let release = FadeRelease {
            envelope: env(FadeAssetType::Release, "frel_obs", None),
            release_id: "frel_obs".into(),
            app_id: "fapp_obs".into(),
            version: "1.0.0".into(),
            artifact_sha256: sha256_bytes(b"wrong-digest"),
            source_project_id: None,
            source_checkpoint_id: None,
            entrypoint_spec: "docker_compose".into(),
            default_port: 18778,
            notes: String::new(),
        };
        let dep = FadeDeployment {
            envelope: env(FadeAssetType::Deployment, "fdep_obs", Some("local".into())),
            deployment_id: "fdep_obs".into(),
            app_id: "fapp_obs".into(),
            release_id: "frel_obs".into(),
            previous_release_id: None,
            target_host_id: "local".into(),
            host_port: 18778,
            driver_kind: "docker_compose".into(),
            runtime_state: "runtime_running".into(),
            business_health_state: "business_healthy".into(),
            runtime_pid: None,
            access_url: Some("http://127.0.0.1:18778".into()),
            container_id: Some("ctr_missing".into()),
            attached_volume_ids: vec!["wpmmcc-obs_n8n_data".into()],
            last_health_checked_at: None,
            last_error: None,
        };
        let store = WorkspacePartitionStore {
            schema_version: 1,
            applications: vec![app.clone()],
            releases: vec![release],
            deployments: vec![dep.clone()],
            ..Default::default()
        };
        let app_dir = bus.fade_workspace_dir(PERSONAL_WORKSPACE_ID).join("apps").join(&app.app_id);
        assert!(!app_dir.exists());
        let obs = bus.observe_local_compose(&store, &app, &dep).await;
        assert_eq!(obs.runtime_state, "unknown");
        assert_eq!(obs.business_health_state, "unknown");
        assert!(obs.last_error.is_some());
        assert!(!app_dir.exists());
        drop(bus);
        fs::remove_dir_all(tmp).unwrap();
    }
}
