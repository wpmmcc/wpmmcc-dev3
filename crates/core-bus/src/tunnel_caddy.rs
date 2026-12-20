//! Public access orchestration: Personal/Org Cloudflare Tunnel + SSH Reverse Tunnel + Loopback Caddy (Phase 2D Decision #15).
//!
//! Security & Governance invariants:
//! - Enforces `FadeAction::TunnelManage` on the target workspace before creating or modifying routes.
//! - Rejects any non-RFC-1123 or injection-bearing `tunnel_domain` (`ErrorCode::ValidationFailed`).
//! - Rejects any non-loopback Caddy Admin listen address (`ErrorCode::ValidationFailed`).
//! - In `Organization` workspace:
//!   - `cf_tunnel` proxies through `org-server` `POST /v1/org/cf/routes` (never exposing org CF API tokens to client).
//!   - `ssh_reverse_caddy` validates `org_host_grants` port ranges & domains via `org-server` `POST /v1/org/bastion/tunnel` / `/authorize`.
//! - On member/device revocation, `teardown_workspace_tunnels` cancels every active `russh` reverse tunnel and removes member Caddy routes.

use std::collections::BTreeSet;
use std::time::Duration;

use chrono::Utc;
use serde_json::{Value, json};
use uuid::Uuid;
use wpmmcc_protocol::{
    CommandError, ErrorCode, FadeAction, FadeWorkspaceType, ManagedContainerRecord,
    TunnelCaddyDeployReq, TunnelDomainRoute, TunnelReverseBindReq, TunnelRouteRecord,
    validate_tunnel_domain,
};
use wpmmcc_remote_deploy::caddy::{
    CaddyRouteSpec, LOOPBACK_CADDY_ADMIN_ADDR, build_caddy_admin_config, deploy_caddy_remote,
    reload_caddy_local, reload_caddy_remote, remove_caddy_routes_remote,
    validate_caddy_admin_listen_addr, validate_caddy_domains, validate_pinned_caddy_image,
};
use wpmmcc_remote_deploy::error::RemoteDeployError;
use wpmmcc_remote_deploy::ssh::SshClientSession;
use wpmmcc_remote_deploy::tunnel::{cloudflared_available, parse_local_target_host_port};

use wpmmcc_pm_engine::atomic_write_json;

use crate::v2_hub::read_json_vec;
use crate::{CallerContext, CommandBus};

pub const TUNNEL_ROUTES_2D_FILE: &str = "tunnel-routes-2d.json";

fn map_validation_or_remote(err: RemoteDeployError) -> CommandError {
    match err {
        RemoteDeployError::InvalidParam(msg) => CommandError {
            code: ErrorCode::ValidationFailed,
            message: msg,
            hint: "请检查域名格式 (RFC-1123) 与 Caddy 回环管理地址 (127.0.0.1:2019)。".into(),
            retryable: false,
        },
        other => crate::remote_err_to_cmd_err(other),
    }
}

fn build_org_http_client() -> Result<reqwest::Client, CommandError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| CommandError {
            code: ErrorCode::EnvUnavailable,
            message: format!("构建 HTTP 客户端失败: {e}"),
            hint: String::new(),
            retryable: true,
        })
}

fn map_org_error(status: reqwest::StatusCode, body_val: &Value, fallback: &str) -> CommandError {
    let msg = body_val["error"]
        .as_str()
        .or_else(|| body_val["message"].as_str())
        .unwrap_or(fallback)
        .to_string();
    let code = if status.as_u16() == 400 {
        ErrorCode::ValidationFailed
    } else if status.as_u16() == 401 || status.as_u16() == 403 {
        ErrorCode::AuthScopeViolation
    } else {
        ErrorCode::EnvUnavailable
    };
    CommandError {
        code,
        message: msg,
        hint: "请检查组织管理员配置的域名、端口范围或 Cloudflare 授权。".into(),
        retryable: status.is_server_error(),
    }
}

impl CommandBus {
    pub(crate) async fn handle_tunnel_caddy_deploy(
        &self,
        caller: &CallerContext,
        req: &TunnelCaddyDeployReq,
    ) -> Result<Value, CommandError> {
        let reg = self.load_fade_registry()?;
        let ws = self.check_workspace_auth(
            &reg,
            &req.workspace_id,
            None,
            FadeAction::TunnelManage,
            caller,
            false,
        )?;
        let clean_admin = validate_caddy_admin_listen_addr(req.admin_listen_addr.as_deref())
            .map_err(map_validation_or_remote)?;
        let clean_image =
            validate_pinned_caddy_image(req.image.as_deref()).map_err(map_validation_or_remote)?;
        let domains =
            validate_caddy_domains(&req.domains).map_err(map_validation_or_remote)?;

        let store_dir = self.v2_store_dir_for_ws(&ws.workspace_id)?;
        let host_id = req.target_host_id.trim();
        let upstream_port = req.upstream_port.unwrap_or(8080);

        if ws.workspace_type == FadeWorkspaceType::Organization {
            let (Some(org_url), Some(tok)) = (
                ws.org_server_url.as_deref().filter(|s| !s.trim().is_empty()),
                reg.org_tokens.get(&ws.workspace_id),
            ) else {
                return Err(CommandError {
                    code: ErrorCode::AuthScopeViolation,
                    message: "组织工作空间未连接 org-server，无法校验 Caddy 部署与路由权限".into(),
                    hint: String::new(),
                    retryable: false,
                });
            };
            if !domains.is_empty() {
                let client = build_org_http_client()?;
                let auth_url = format!(
                    "{}/v1/org/bastion/tunnels/authorize",
                    org_url.trim_end_matches('/')
                );
                for dom in &domains {
                    let resp = client
                        .post(&auth_url)
                        .bearer_auth(tok)
                        .json(&json!({
                            "host_id": host_id,
                            "tunnel_domain": dom,
                            "remote_bind_port": upstream_port,
                            "admin_listen_addr": clean_admin,
                            "enable_https": req.enable_https,
                            "dry_run": true,
                        }))
                        .send()
                        .await
                        .map_err(|e| CommandError {
                            code: ErrorCode::EnvUnavailable,
                            message: format!("校验组织隧道权限失败: {e}"),
                            hint: String::new(),
                            retryable: true,
                        })?;
                    if !resp.status().is_success() {
                        let st = resp.status();
                        let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                        return Err(map_org_error(st, &val, "组织未授权在此主机/端口部署 Caddy 路由"));
                    }
                }
            }
        }

        let specs: Vec<CaddyRouteSpec> = domains
            .iter()
            .map(|d| CaddyRouteSpec {
                domain: d.clone(),
                upstream_dial: format!("127.0.0.1:{upstream_port}"),
                enable_https: req.enable_https,
            })
            .collect();

        if host_id.is_empty() || host_id.eq_ignore_ascii_case("local") || host_id.eq_ignore_ascii_case("localhost") {
            let sim = self.load_simulation_mode().unwrap_or_default();
            if sim.enabled {
                let cfg = build_caddy_admin_config(&clean_admin, &specs)
                    .map_err(map_validation_or_remote)?;
                return Ok(json!({
                    "deployed": true,
                    "target_host_id": "local",
                    "admin_listen_addr": clean_admin,
                    "image": clean_image,
                    "domains": domains,
                    "caddy_config": cfg,
                    "mode": "simulation",
                }));
            }
            let cfg = reload_caddy_local(Some(&clean_admin), &specs)
                .await
                .map_err(map_validation_or_remote)?;
            return Ok(json!({
                "deployed": true,
                "target_host_id": "local",
                "admin_listen_addr": clean_admin,
                "image": clean_image,
                "domains": domains,
                "caddy_config": cfg,
                "mode": "local_loopback",
            }));
        }

        let (target, auth) =
            self.resolve_remote_container_target(&store_dir.join("servers.json"), host_id)?;
        let mirror_preset = self.profile.effective_mirror_preset();
        let mirrors_override = self.profile.mirrors_override_path();
        let intranet_mirror = std::env::var("WPMMCC_INTRANET_DOCKER_MIRROR").ok();
        let mut ssh = SshClientSession::connect(&target, &auth)
            .await
            .map_err(map_validation_or_remote)?;
        if let Err(e) = wpmmcc_remote_deploy::image_pull::ensure_remote_images_smart(
            &mut ssh,
            &target,
            &auth,
            std::slice::from_ref(&clean_image),
            &mirror_preset,
            Some(&mirrors_override),
            intranet_mirror.as_deref(),
            true,
        )
        .await
        {
            ssh.close().await;
            return Err(map_validation_or_remote(e));
        }
        let deploy_res = deploy_caddy_remote(&mut ssh, Some(&clean_admin), Some(&clean_image), &specs)
            .await
            .map_err(map_validation_or_remote);
        ssh.close().await;
        let cfg = deploy_res?;

        Ok(json!({
            "deployed": true,
            "target_host_id": host_id,
            "admin_listen_addr": clean_admin,
            "image": clean_image,
            "domains": domains,
            "caddy_config": cfg,
            "mode": "remote_ssh",
        }))
    }

    pub(crate) async fn handle_tunnel_reverse_bind(
        &self,
        caller: &CallerContext,
        req: &TunnelReverseBindReq,
    ) -> Result<Value, CommandError> {
        let reg = self.load_fade_registry()?;
        let ws = self.check_workspace_auth(
            &reg,
            &req.workspace_id,
            None,
            FadeAction::TunnelManage,
            caller,
            false,
        )?;
        let clean_domain = req.tunnel_domain.trim().to_ascii_lowercase();
        validate_tunnel_domain(&clean_domain).map_err(|msg| CommandError {
            code: ErrorCode::ValidationFailed,
            message: msg,
            hint: "请使用合法的 RFC-1123 域名（仅允许小写字母、数字、连字符及点分隔，禁止空格或配置注入字符）。".into(),
            retryable: false,
        })?;
        let local_target = req.local_target_url.trim();
        let _ = parse_local_target_host_port(local_target).map_err(map_validation_or_remote)?;

        let host_id = req.target_host_id.trim();
        let tunnel_mode = match req.tunnel_mode.as_deref().map(str::trim) {
            Some("cf_tunnel") => "cf_tunnel",
            Some("ssh_reverse_caddy") => "ssh_reverse_caddy",
            _ if req.remote_bind_port.is_some()
                || (!host_id.is_empty() && !host_id.eq_ignore_ascii_case("local")) =>
            {
                "ssh_reverse_caddy"
            }
            _ => "cf_tunnel",
        };

        let store_dir = self.v2_store_dir_for_ws(&ws.workspace_id)?;
        let routes_file = store_dir.join(TUNNEL_ROUTES_2D_FILE);
        let mut routes: Vec<TunnelRouteRecord> = read_json_vec(&routes_file)?;
        let route_id = routes
            .iter()
            .find(|r| r.tunnel_domain == clean_domain && r.target_host_id == host_id)
            .map(|r| r.route_id.clone())
            .unwrap_or_else(|| format!("tun2d_{}", &Uuid::new_v4().simple().to_string()[..10]));

        let mut caddy_updated = false;
        let mut reverse_tunnel_active = false;
        let mut final_remote_port = req.remote_bind_port;
        let status: String;

        if tunnel_mode == "cf_tunnel" {
            if !req.enabled {
                status = "stopped".to_string();
            } else if ws.workspace_type == FadeWorkspaceType::Organization {
                let (Some(org_url), Some(tok)) = (
                    ws.org_server_url.as_deref().filter(|s| !s.trim().is_empty()),
                    reg.org_tokens.get(&ws.workspace_id),
                ) else {
                    return Err(CommandError {
                        code: ErrorCode::AuthScopeViolation,
                        message: "组织工作空间未连接 org-server，无法代理分配 Cloudflare Tunnel 路由".into(),
                        hint: String::new(),
                        retryable: false,
                    });
                };
                let client = build_org_http_client()?;
                let cf_url = format!("{}/v1/org/cf/routes", org_url.trim_end_matches('/'));
                let resp = client
                    .post(&cf_url)
                    .bearer_auth(tok)
                    .json(&json!({
                        "hostname": clean_domain,
                        "local_target_url": local_target,
                        "project_id": req.project_id,
                        "container_id": req.container_id,
                    }))
                    .send()
                    .await
                    .map_err(|e| CommandError {
                        code: ErrorCode::EnvUnavailable,
                        message: format!("调用 org-server CF 隧道代理失败: {e}"),
                        hint: String::new(),
                        retryable: true,
                    })?;
                if !resp.status().is_success() {
                    let st = resp.status();
                    let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                    return Err(map_org_error(st, &val, "org-server 拒绝创建 Cloudflare Tunnel 路由"));
                }
                status = "active".to_string();
            } else {
                let sim = self.load_simulation_mode().unwrap_or_default();
                let integrations_file = store_dir.join("integrations-vault.json");
                let int_store = self.load_integrations_store_pub(&integrations_file)?;
                #[cfg(any(test, feature = "mock-suite"))]
                {
                    if sim.enabled
                        && let Some(mock_url) = sim.mock_service_url.as_deref().filter(|s| !s.trim().is_empty())
                    {
                        let client = build_org_http_client()?;
                        let resp = client
                            .put(format!(
                                "{}/mock-cf/client/v4/accounts/{}/cfd_tunnel/routes",
                                mock_url.trim_end_matches('/'),
                                if int_store.view.cf_tunnel.account_id.is_empty() {
                                    "sim-acct"
                                } else {
                                    int_store.view.cf_tunnel.account_id.as_str()
                                }
                            ))
                            .json(&json!({
                                "hostname": clean_domain,
                                "service": local_target,
                            }))
                            .send()
                            .await;
                        status = if resp.is_ok_and(|r| r.status().is_success()) {
                            "active".to_string()
                        } else {
                            "active_simulated".to_string()
                        };
                    } else if int_store.view.cf_tunnel.token_configured {
                        let synced = self
                            .sync_tunnel_route_remote(
                                req.project_id.as_deref().unwrap_or(""),
                                "prod",
                                &clean_domain,
                                local_target,
                            )
                            .await;
                        if synced.is_none() && !int_store.view.cf_tunnel.api_base_url.trim().is_empty() {
                            return Err(CommandError {
                                code: ErrorCode::EnvUnavailable,
                                message: "Cloudflare Tunnel API 同步失败".into(),
                                hint: "请核对 CF Account ID、API Token 与网络连通性。".into(),
                                retryable: true,
                            });
                        }
                        let _cf_bin = cloudflared_available();
                        status = "active".to_string();
                    } else {
                        status = "configured_awaiting_cf_token".to_string();
                    }
                }
                #[cfg(not(any(test, feature = "mock-suite")))]
                {
                    if int_store.view.cf_tunnel.token_configured {
                        let synced = self
                            .sync_tunnel_route_remote(
                                req.project_id.as_deref().unwrap_or(""),
                                "prod",
                                &clean_domain,
                                local_target,
                            )
                            .await;
                        if synced.is_none() && !int_store.view.cf_tunnel.api_base_url.trim().is_empty() {
                            return Err(CommandError {
                                code: ErrorCode::EnvUnavailable,
                                message: "Cloudflare Tunnel API 同步失败".into(),
                                hint: "请核对 CF Account ID、API Token 与网络连通性。".into(),
                                retryable: true,
                            });
                        }
                        let _cf_bin = cloudflared_available();
                        status = "active".to_string();
                    } else if sim.enabled {
                        status = "active_simulated".to_string();
                    } else {
                        status = "configured_awaiting_cf_token".to_string();
                    }
                }
            }
        } else {
            // ssh_reverse_caddy
            if !req.enabled {
                let _ = self.reverse_tunnels.close_route(&route_id).await;
                if !host_id.is_empty()
                    && !host_id.eq_ignore_ascii_case("local")
                    && let Ok((target, auth)) =
                        self.resolve_remote_container_target(&store_dir.join("servers.json"), host_id)
                    && let Ok(mut ssh) = SshClientSession::connect(&target, &auth).await
                {
                    let _ = remove_caddy_routes_remote(
                        &mut ssh,
                        Some(LOOPBACK_CADDY_ADMIN_ADDR),
                        std::slice::from_ref(&clean_domain),
                    )
                    .await;
                    ssh.close().await;
                    caddy_updated = true;
                }
                status = "stopped".to_string();
            } else if host_id.is_empty() || host_id.eq_ignore_ascii_case("local") {
                let dial_port = req.remote_bind_port.unwrap_or_else(|| {
                    parse_local_target_host_port(local_target)
                        .map(|(_, p)| p)
                        .unwrap_or(8080)
                });
                if ws.workspace_type == FadeWorkspaceType::Organization {
                    let (Some(org_url), Some(tok)) = (
                        ws.org_server_url.as_deref().filter(|s| !s.trim().is_empty()),
                        reg.org_tokens.get(&ws.workspace_id),
                    ) else {
                        return Err(CommandError {
                            code: ErrorCode::AuthScopeViolation,
                            message: "组织工作空间未连接 org-server，无法校验隧道权限".into(),
                            hint: String::new(),
                            retryable: false,
                        });
                    };
                    let client = build_org_http_client()?;
                    let auth_url = format!(
                        "{}/v1/org/bastion/tunnels/authorize",
                        org_url.trim_end_matches('/')
                    );
                    let resp = client
                        .post(&auth_url)
                        .bearer_auth(tok)
                        .json(&json!({
                            "host_id": "local",
                            "tunnel_domain": clean_domain,
                            "remote_bind_port": dial_port,
                            "local_target_url": local_target,
                            "admin_listen_addr": LOOPBACK_CADDY_ADMIN_ADDR,
                            "enable_https": req.enable_https,
                            "dry_run": true,
                        }))
                        .send()
                        .await
                        .map_err(|e| CommandError {
                            code: ErrorCode::EnvUnavailable,
                            message: format!("调用 org-server 隧道 ACL 授权失败: {e}"),
                            hint: String::new(),
                            retryable: true,
                        })?;
                    if !resp.status().is_success() {
                        let st = resp.status();
                        let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                        return Err(map_org_error(st, &val, "组织拒绝建立 SSH 反向隧道与 Caddy 路由"));
                    }
                }
                final_remote_port = Some(dial_port);
                let sim = self.load_simulation_mode().unwrap_or_default();
                if !sim.enabled {
                    let spec = CaddyRouteSpec {
                        domain: clean_domain.clone(),
                        upstream_dial: format!("127.0.0.1:{dial_port}"),
                        enable_https: req.enable_https,
                    };
                    reload_caddy_local(Some(LOOPBACK_CADDY_ADMIN_ADDR), &[spec])
                        .await
                        .map_err(map_validation_or_remote)?;
                }
                caddy_updated = true;
                status = "active".to_string();
            } else {
                let local_target_opt = self
                    .resolve_remote_container_target(&store_dir.join("servers.json"), host_id)
                    .ok();
                let is_org = ws.workspace_type == FadeWorkspaceType::Organization;
                let org_creds = if is_org {
                    let (Some(u), Some(t)) = (
                        ws.org_server_url.as_deref().filter(|s| !s.trim().is_empty()),
                        reg.org_tokens.get(&ws.workspace_id),
                    ) else {
                        return Err(CommandError {
                            code: ErrorCode::AuthScopeViolation,
                            message: "组织工作空间未连接 org-server，无法校验 SSH 反向隧道权限".into(),
                            hint: String::new(),
                            retryable: false,
                        });
                    };
                    Some((u, t))
                } else {
                    None
                };

                if let Some((target, auth)) = local_target_opt {
                    if let Some((org_url, tok)) = org_creds {
                        let client = build_org_http_client()?;
                        let auth_url = format!(
                            "{}/v1/org/bastion/tunnels/authorize",
                            org_url.trim_end_matches('/')
                        );
                        let resp = client
                            .post(&auth_url)
                            .bearer_auth(tok)
                            .json(&json!({
                                "host_id": host_id,
                                "tunnel_domain": clean_domain,
                                "remote_bind_port": req.remote_bind_port.unwrap_or(0),
                                "local_target_url": local_target,
                                "admin_listen_addr": LOOPBACK_CADDY_ADMIN_ADDR,
                                "enable_https": req.enable_https,
                                "dry_run": true,
                            }))
                            .send()
                            .await
                            .map_err(|e| CommandError {
                                code: ErrorCode::EnvUnavailable,
                                message: format!("调用 org-server 隧道 ACL 授权失败: {e}"),
                                hint: String::new(),
                                retryable: true,
                            })?;
                        if !resp.status().is_success() {
                            let st = resp.status();
                            let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                            return Err(map_org_error(st, &val, "组织拒绝建立 SSH 反向隧道与 Caddy 路由"));
                        }
                    }

                    let info = self
                        .reverse_tunnels
                        .open_reverse_tunnel(
                            &route_id,
                            &ws.workspace_id,
                            &target,
                            &auth,
                            &clean_domain,
                            req.remote_bind_port.unwrap_or(0),
                            local_target,
                        )
                        .await
                        .map_err(map_validation_or_remote)?;
                    final_remote_port = Some(info.remote_bind_port);
                    reverse_tunnel_active = true;

                    // Collect all enabled routes on this host + update Caddy loopback Admin API
                    let mut specs: Vec<CaddyRouteSpec> = routes
                        .iter()
                        .filter(|r| {
                            r.target_host_id == host_id
                                && r.tunnel_mode == "ssh_reverse_caddy"
                                && r.enabled
                                && r.route_id != route_id
                        })
                        .filter_map(|r| {
                            r.remote_bind_port.map(|p| CaddyRouteSpec {
                                domain: r.tunnel_domain.clone(),
                                upstream_dial: format!("127.0.0.1:{p}"),
                                enable_https: r.caddy_https_enabled,
                            })
                        })
                        .collect();
                    specs.push(CaddyRouteSpec {
                        domain: clean_domain.clone(),
                        upstream_dial: format!("127.0.0.1:{}", info.remote_bind_port),
                        enable_https: req.enable_https,
                    });

                    let mut ssh = match SshClientSession::connect(&target, &auth).await {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = self.reverse_tunnels.close_route(&route_id).await;
                            return Err(map_validation_or_remote(e));
                        }
                    };
                    let reload_res =
                        reload_caddy_remote(&mut ssh, Some(LOOPBACK_CADDY_ADMIN_ADDR), &specs)
                            .await;
                    if reload_res.is_err()
                        && let Err(e) =
                            deploy_caddy_remote(&mut ssh, Some(LOOPBACK_CADDY_ADMIN_ADDR), None, &specs)
                                .await
                    {
                        ssh.close().await;
                        let _ = self.reverse_tunnels.close_route(&route_id).await;
                        return Err(map_validation_or_remote(e));
                    }
                    ssh.close().await;

                    if let Some((org_url, tok)) = org_creds {
                        let client = match build_org_http_client() {
                            Ok(c) => c,
                            Err(e) => {
                                let _ = self.reverse_tunnels.close_route(&route_id).await;
                                return Err(e);
                            }
                        };
                        let bastion_url =
                            format!("{}/v1/org/bastion/tunnel", org_url.trim_end_matches('/'));
                        let resp = match client
                            .post(&bastion_url)
                            .bearer_auth(tok)
                            .json(&json!({
                                "host_id": host_id,
                                "tunnel_domain": clean_domain,
                                "remote_bind_port": info.remote_bind_port,
                                "local_target_url": local_target,
                                "admin_listen_addr": LOOPBACK_CADDY_ADMIN_ADDR,
                                "enable_https": req.enable_https,
                                "dry_run": true,
                            }))
                            .send()
                            .await
                        {
                            Ok(r) => r,
                            Err(e) => {
                                let _ = self.reverse_tunnels.close_route(&route_id).await;
                                return Err(CommandError {
                                    code: ErrorCode::EnvUnavailable,
                                    message: format!("登记 org-server 隧道路由失败: {e}"),
                                    hint: String::new(),
                                    retryable: true,
                                });
                            }
                        };
                        if !resp.status().is_success() {
                            let st = resp.status();
                            let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                            let _ = self.reverse_tunnels.close_route(&route_id).await;
                            return Err(map_org_error(st, &val, "组织拒绝记录 SSH 反向隧道路由"));
                        }
                    }

                    caddy_updated = true;
                    status = "active".to_string();
                } else if let Some((org_url, tok)) = org_creds {
                    let client = build_org_http_client()?;
                    let bastion_url =
                        format!("{}/v1/org/bastion/tunnel", org_url.trim_end_matches('/'));
                    let resp = client
                        .post(&bastion_url)
                        .bearer_auth(tok)
                        .json(&json!({
                            "host_id": host_id,
                            "tunnel_domain": clean_domain,
                            "remote_bind_port": req.remote_bind_port.unwrap_or(0),
                            "local_target_url": local_target,
                            "admin_listen_addr": LOOPBACK_CADDY_ADMIN_ADDR,
                            "enable_https": req.enable_https,
                        }))
                        .send()
                        .await
                        .map_err(|e| CommandError {
                            code: ErrorCode::EnvUnavailable,
                            message: format!("调用 org-server Bastion 隧道路由失败: {e}"),
                            hint: String::new(),
                            retryable: true,
                        })?;
                    if !resp.status().is_success() {
                        let st = resp.status();
                        let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                        return Err(map_org_error(st, &val, "组织拒绝建立 SSH 反向隧道与 Caddy 路由"));
                    }
                    caddy_updated = true;
                    status = "active".to_string();
                } else {
                    return Err(self
                        .resolve_remote_container_target(&store_dir.join("servers.json"), host_id)
                        .unwrap_err());
                }
            }
        }

        let rec = TunnelRouteRecord {
            route_id: route_id.clone(),
            workspace_id: ws.workspace_id.clone(),
            tunnel_mode: tunnel_mode.to_string(),
            target_host_id: host_id.to_string(),
            project_id: req.project_id.clone(),
            container_id: req.container_id.clone(),
            tunnel_domain: clean_domain,
            local_target_url: local_target.to_string(),
            remote_bind_port: final_remote_port,
            caddy_https_enabled: req.enable_https,
            enabled: req.enabled,
            status,
            updated_at: Utc::now().to_rfc3339(),
        };
        if let Some(ex) = routes.iter_mut().find(|r| r.route_id == route_id) {
            *ex = rec.clone();
        } else {
            routes.push(rec.clone());
        }
        if let Err(e) = atomic_write_json(&routes_file, &routes) {
            if reverse_tunnel_active {
                let _ = self.reverse_tunnels.close_route(&route_id).await;
            }
            return Err(CommandError {
                code: ErrorCode::EnvUnavailable,
                message: format!("保存 2D 隧道路由失败: {e}"),
                hint: String::new(),
                retryable: false,
            });
        }

        // C-05: Sync `c.tunnel_domain` on matching `ManagedContainerRecord` in `containers.json`!
        if let Some(ref cid) = req.container_id {
            let clean_cid = cid.trim();
            if !clean_cid.is_empty() {
                let containers_file = store_dir.join("containers.json");
                if let Ok(mut containers) = read_json_vec::<ManagedContainerRecord>(&containers_file)
                    && let Some(c) = containers.iter_mut().find(|c| c.container_id == clean_cid)
                {
                    c.tunnel_domain = if req.enabled {
                        Some(rec.tunnel_domain.clone())
                    } else {
                        None
                    };
                    c.updated_at = Utc::now().to_rfc3339();
                    let _ = atomic_write_json(&containers_file, &containers);
                }
            }
        }

        Ok(json!({
            "route": rec,
            "caddy_updated": caddy_updated,
            "reverse_tunnel_active": reverse_tunnel_active,
        }))
    }

    /// C-05: Unbind and remove a public access route from `tunnel-routes-2d.json` / `tunnel-routes.json`,
    /// closing any active SSH reverse tunnel, cleaning remote/local Caddy route best-effort,
    /// and clearing `c.tunnel_domain` on any bound `ManagedContainerRecord`.
    pub(crate) async fn handle_tunnel_reverse_unbind(
        &self,
        caller: &CallerContext,
        workspace_id: Option<&str>,
        route_id: &str,
    ) -> Result<Value, CommandError> {
        let clean_rid = route_id.trim();
        if clean_rid.is_empty() {
            return Err(CommandError {
                code: ErrorCode::InvalidParams,
                message: "route_id 不能为空".into(),
                hint: String::new(),
                retryable: false,
            });
        }
        let reg = self.load_fade_registry()?;
        let ws_id = workspace_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&reg.active_workspace_id)
            .to_string();
        let ws = self.check_workspace_auth(
            &reg,
            &ws_id,
            None,
            FadeAction::TunnelManage,
            caller,
            false,
        )?;
        let store_dir = self.v2_store_dir_for_ws(&ws.workspace_id)?;

        let _ = self.reverse_tunnels.close_route(clean_rid).await;

        let routes_2d_file = store_dir.join(TUNNEL_ROUTES_2D_FILE);
        let mut routes_2d: Vec<TunnelRouteRecord> = read_json_vec(&routes_2d_file)?;
        let mut removed_domain: Option<String> = None;
        let mut removed_container_id: Option<String> = None;
        let mut removed_2d = false;

        if let Some(pos) = routes_2d.iter().position(|r| r.route_id == clean_rid) {
            let removed = routes_2d.remove(pos);
            removed_2d = true;
            removed_domain = Some(removed.tunnel_domain.clone());
            removed_container_id = removed.container_id.clone();

            if removed.tunnel_mode == "ssh_reverse_caddy"
                && !removed.target_host_id.is_empty()
                && !removed.target_host_id.eq_ignore_ascii_case("local")
                && let Ok((target, auth)) = self.resolve_remote_container_target(
                    &store_dir.join("servers.json"),
                    &removed.target_host_id,
                )
                && let Ok(mut ssh) = SshClientSession::connect(&target, &auth).await
            {
                let _ = remove_caddy_routes_remote(
                    &mut ssh,
                    Some(LOOPBACK_CADDY_ADMIN_ADDR),
                    std::slice::from_ref(&removed.tunnel_domain),
                )
                .await;
                ssh.close().await;
            }
            atomic_write_json(&routes_2d_file, &routes_2d).map_err(|e| CommandError {
                code: ErrorCode::InternalError,
                message: format!("更新 2D 隧道路由文件失败: {e}"),
                hint: String::new(),
                retryable: false,
            })?;
        }

        let legacy_file = store_dir.join("tunnel-routes.json");
        let mut legacy_routes: Vec<TunnelDomainRoute> = read_json_vec(&legacy_file)?;
        let mut removed_legacy = false;
        if let Some(pos) = legacy_routes.iter().position(|r| r.route_id == clean_rid) {
            let removed = legacy_routes.remove(pos);
            removed_legacy = true;
            if removed_domain.is_none() {
                removed_domain = Some(removed.public_hostname);
            }
            if removed_container_id.is_none() {
                removed_container_id = removed.container_id;
            }
            atomic_write_json(&legacy_file, &legacy_routes).map_err(|e| CommandError {
                code: ErrorCode::InternalError,
                message: format!("更新隧道路由文件失败: {e}"),
                hint: String::new(),
                retryable: false,
            })?;
        }

        if !removed_2d && !removed_legacy {
            return Err(CommandError {
                code: ErrorCode::InvalidParams,
                message: format!("未找到隧道路由 `{clean_rid}`"),
                hint: String::new(),
                retryable: false,
            });
        }

        let containers_file = store_dir.join("containers.json");
        if let Ok(mut containers) = read_json_vec::<ManagedContainerRecord>(&containers_file) {
            let mut changed = false;
            for c in &mut containers {
                let match_cid = removed_container_id
                    .as_deref()
                    .is_some_and(|cid| c.container_id == cid);
                let match_dom = removed_domain
                    .as_deref()
                    .is_some_and(|dom| c.tunnel_domain.as_deref() == Some(dom));
                if match_cid || match_dom {
                    c.tunnel_domain = None;
                    c.updated_at = Utc::now().to_rfc3339();
                    changed = true;
                }
            }
            if changed {
                let _ = atomic_write_json(&containers_file, &containers);
            }
        }

        Ok(json!({
            "unbound": true,
            "route_id": clean_rid,
            "tunnel_domain": removed_domain,
            "container_id": removed_container_id,
        }))
    }

    /// Immediately tear down all active SSH reverse tunnels and remove Caddy routes for a revoked workspace.
    pub(crate) async fn teardown_workspace_tunnels(&self, workspace_id: &str) {
        let closed = self
            .reverse_tunnels
            .close_workspace_tunnels(workspace_id)
            .await;

        let Ok(store_dir) = self.v2_store_dir_for_ws(workspace_id) else {
            return;
        };
        let routes_file = store_dir.join(TUNNEL_ROUTES_2D_FILE);
        let mut routes: Vec<TunnelRouteRecord> = read_json_vec(&routes_file).unwrap_or_default();
        let mut domains_by_host: std::collections::BTreeMap<String, Vec<String>> =
            Default::default();

        for item in &closed {
            domains_by_host
                .entry(item.target_host_id.clone())
                .or_default()
                .push(item.tunnel_domain.clone());
        }
        let mut changed = false;
        let mut affected_route_ids: BTreeSet<String> =
            closed.iter().map(|c| c.route_id.clone()).collect();
        for r in &mut routes {
            if r.workspace_id == workspace_id && r.enabled {
                affected_route_ids.insert(r.route_id.clone());
                if r.tunnel_mode == "ssh_reverse_caddy"
                    && !r.target_host_id.is_empty()
                    && !r.target_host_id.eq_ignore_ascii_case("local")
                {
                    let list = domains_by_host.entry(r.target_host_id.clone()).or_default();
                    if !list.contains(&r.tunnel_domain) {
                        list.push(r.tunnel_domain.clone());
                    }
                }
                r.enabled = false;
                r.status = "revoked".to_string();
                r.updated_at = Utc::now().to_rfc3339();
                changed = true;
            }
        }
        if changed {
            let _ = atomic_write_json(&routes_file, &routes);
        }

        let servers_file = store_dir.join("servers.json");
        for (host_id, domains) in domains_by_host {
            if let Ok((target, auth)) = self.resolve_remote_container_target(&servers_file, &host_id)
                && let Ok(mut ssh) = SshClientSession::connect(&target, &auth).await
            {
                let _ = remove_caddy_routes_remote(&mut ssh, Some(LOOPBACK_CADDY_ADMIN_ADDR), &domains).await;
                ssh.close().await;
            }
        }
        let _ = affected_route_ids;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::post};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;
    use wpmmcc_protocol::{
        CommandRequest, FadeConnectionState, FadeLicenseState, FadeOrgMemberGrant, FadeOrgRole,
        FadeWorkspace, PERSONAL_WORKSPACE_ID,
    };

    fn setup_bus(prefix: &str) -> (CommandBus, PathBuf) {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &dir,
            Some(prefix),
        ));
        (bus, dir)
    }

    fn seed_org_workspace(bus: &CommandBus, org_url: &str, role: FadeOrgRole) -> String {
        let mut reg = bus.load_fade_registry().unwrap();
        let ws_id = FadeWorkspace::canonical_org_workspace_id("inst_tun", "org_tun");
        let now = Utc::now().to_rfc3339();
        let mut ws = reg.workspaces[0].clone();
        ws.workspace_id = ws_id.clone();
        ws.workspace_type = FadeWorkspaceType::Organization;
        ws.organization_id = Some("org_tun".into());
        ws.org_instance_id = Some("inst_tun".into());
        ws.display_name = "Org Tunnel".into();
        ws.org_server_url = Some(org_url.into());
        ws.connection_state = FadeConnectionState::ActiveOnline;
        ws.license_state = FadeLicenseState::Active;
        ws.active_member_id = Some("m_op".into());
        ws.device_id = reg.device_id.clone();
        ws.policy_version = 1;
        ws.updated_at = now.clone();
        reg.workspaces.push(ws);
        reg.org_tokens.insert(ws_id.clone(), "org_tok_tun".into());
        reg.member_grants.insert(
            ws_id.clone(),
            FadeOrgMemberGrant {
                member_id: "m_op".into(),
                org_instance_id: "inst_tun".into(),
                organization_id: "org_tun".into(),
                login_handle: "op".into(),
                display_name: "Operator".into(),
                department_id: None,
                role,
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
                organization_id: "org_tun".into(),
                member_id: "m_op".into(),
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
        ws_id
    }

    #[tokio::test]
    async fn tunnel_domain_injection_and_non_loopback_caddy_admin_fail_closed() {
        let (bus, dir) = setup_bus("tun_guard");

        let bad_domain_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TunnelReverseBind {
                    req: TunnelReverseBindReq {
                        workspace_id: PERSONAL_WORKSPACE_ID.into(),
                        target_host_id: "local".into(),
                        tunnel_domain: "evil.example.com; rm -rf /".into(),
                        local_target_url: "http://127.0.0.1:8080".into(),
                        remote_bind_port: None,
                        container_id: None,
                        project_id: None,
                        tunnel_mode: Some("cf_tunnel".into()),
                        enable_https: true,
                        enabled: true,
                    },
                },
            )
            .await;
        assert!(!bad_domain_res.ok);
        assert_eq!(bad_domain_res.error.unwrap().code, ErrorCode::ValidationFailed);

        let bad_admin_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TunnelCaddyDeploy {
                    req: TunnelCaddyDeployReq {
                        workspace_id: PERSONAL_WORKSPACE_ID.into(),
                        target_host_id: "local".into(),
                        admin_listen_addr: Some("0.0.0.0:2019".into()),
                        image: None,
                        domains: vec!["app.example.com".into()],
                        upstream_port: Some(8080),
                        enable_https: true,
                    },
                },
            )
            .await;
        assert!(!bad_admin_res.ok);
        assert_eq!(bad_admin_res.error.unwrap().code, ErrorCode::ValidationFailed);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn org_cf_tunnel_proxies_via_org_server_without_exposing_token() {
        let (bus, dir) = setup_bus("tun_org_cf");
        let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
        let captured_clone = Arc::clone(&captured);

        let app = Router::new().route(
            "/v1/org/cf/routes",
            post(move |axum::Json(body): axum::Json<Value>| {
                let c = Arc::clone(&captured_clone);
                async move {
                    c.lock().unwrap().push(body.clone());
                    axum::Json(json!({
                        "ok": true,
                        "route": { "route_id": "cfr_1", "hostname": body["hostname"], "status": "active" }
                    }))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ws_id = seed_org_workspace(&bus, &format!("http://{addr}"), FadeOrgRole::Operator);
        let res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TunnelReverseBind {
                    req: TunnelReverseBindReq {
                        workspace_id: ws_id,
                        target_host_id: "local".into(),
                        tunnel_domain: "svc.org.example.com".into(),
                        local_target_url: "http://127.0.0.1:18080".into(),
                        remote_bind_port: None,
                        container_id: None,
                        project_id: None,
                        tunnel_mode: Some("cf_tunnel".into()),
                        enable_https: true,
                        enabled: true,
                    },
                },
            )
            .await;
        assert!(res.ok, "{:?}", res.error);
        let data = res.data.unwrap();
        assert_eq!(data["route"]["status"], "active");
        assert_eq!(captured.lock().unwrap().len(), 1);
        assert_eq!(captured.lock().unwrap()[0]["hostname"], "svc.org.example.com");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn org_caddy_deploy_with_none_upstream_port_enforces_host_grant_acl_and_fails_closed() {
        use axum::{http::StatusCode, response::IntoResponse};

        let (bus, dir) = setup_bus("tun_org_caddy_acl");
        let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
        let captured_clone = Arc::clone(&captured);

        let app = Router::new().route(
            "/v1/org/bastion/tunnels/authorize",
            post(move |axum::Json(body): axum::Json<Value>| {
                let c = Arc::clone(&captured_clone);
                async move {
                    c.lock().unwrap().push(body.clone());
                    let port = body["remote_bind_port"].as_u64().unwrap_or(0);
                    if port == 8080 && body["tunnel_domain"] == "denied.org.example.com" {
                        return (
                            StatusCode::FORBIDDEN,
                            axum::Json(json!({ "error": "ORG_HOST_GRANT_DENIED: domain/port not granted" })),
                        )
                            .into_response();
                    }
                    (StatusCode::OK, axum::Json(json!({ "ok": true, "authorized": true }))).into_response()
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ws_id = seed_org_workspace(&bus, &format!("http://{addr}"), FadeOrgRole::Operator);
        bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::SimulationModeSet {
                enabled: true,
                mock_service_url: None,
            },
        )
        .await;

        // 1. Omitting `upstream_port` (`None`) MUST still hit `/v1/org/bastion/tunnels/authorize` with port 8080 and fail closed on 403
        let denied = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TunnelCaddyDeploy {
                    req: TunnelCaddyDeployReq {
                        workspace_id: ws_id.clone(),
                        target_host_id: "local".into(),
                        admin_listen_addr: None,
                        image: None,
                        domains: vec!["denied.org.example.com".into()],
                        upstream_port: None,
                        enable_https: true,
                    },
                },
            )
            .await;
        assert!(!denied.ok, "expected 403 ACL denial when upstream_port is None");
        assert_eq!(denied.error.unwrap().code, ErrorCode::AuthScopeViolation);
        assert_eq!(captured.lock().unwrap().len(), 1);
        assert_eq!(captured.lock().unwrap()[0]["remote_bind_port"], 8080);

        // 2. Allowed domain with `upstream_port: None` passes ACL check using resolved 8080
        let allowed = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TunnelCaddyDeploy {
                    req: TunnelCaddyDeployReq {
                        workspace_id: ws_id.clone(),
                        target_host_id: "local".into(),
                        admin_listen_addr: None,
                        image: None,
                        domains: vec!["ok.org.example.com".into()],
                        upstream_port: None,
                        enable_https: true,
                    },
                },
            )
            .await;
        assert!(allowed.ok, "{:?}", allowed.error);
        assert_eq!(captured.lock().unwrap().len(), 2);
        assert_eq!(captured.lock().unwrap()[1]["remote_bind_port"], 8080);

        // 3. Missing org_token / org_server_url in Organization workspace fails closed
        let mut reg = bus.load_fade_registry().unwrap();
        reg.org_tokens.remove(&ws_id);
        bus.save_fade_registry(&reg).unwrap();
        let no_session = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TunnelCaddyDeploy {
                    req: TunnelCaddyDeployReq {
                        workspace_id: ws_id,
                        target_host_id: "local".into(),
                        admin_listen_addr: None,
                        image: None,
                        domains: vec!["ok.org.example.com".into()],
                        upstream_port: None,
                        enable_https: true,
                    },
                },
            )
            .await;
        assert!(!no_session.ok);
        assert_eq!(no_session.error.unwrap().code, ErrorCode::AuthScopeViolation);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn reverse_bind_rolls_back_reverse_tunnel_when_caddy_deploy_fails() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use ring::rand::{SecureRandom, SystemRandom};
        use russh::keys::{HashAlg, PrivateKey};
        use russh::server::{Auth, Msg, Server as _, Session};
        use russh::{Channel, ChannelId};
        use wpmmcc_remote_deploy::broker::store_target_secrets;
        use wpmmcc_remote_deploy::config::{
            RemoteTargetsStore, StoredRemoteTarget, StoredSshConfig, save_targets_store,
        };

        #[derive(Clone)]
        struct FailingCaddySshServer {
            forward_requested: Arc<AtomicBool>,
            forward_cancelled: Arc<AtomicBool>,
        }

        impl russh::server::Server for FailingCaddySshServer {
            type Handler = Self;
            fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
                self.clone()
            }
        }

        impl russh::server::Handler for FailingCaddySshServer {
            type Error = russh::Error;

            async fn auth_password(&mut self, user: &str, pw: &str) -> Result<Auth, Self::Error> {
                if user == "deploy" && pw == "pw-rollback" {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }

            async fn tcpip_forward(
                &mut self,
                _address: &str,
                port: &mut u32,
                _session: &mut Session,
            ) -> Result<bool, Self::Error> {
                if *port == 0 {
                    *port = 29443;
                }
                self.forward_requested.store(true, Ordering::SeqCst);
                Ok(true)
            }

            async fn cancel_tcpip_forward(
                &mut self,
                _address: &str,
                _port: u32,
                _session: &mut Session,
            ) -> Result<bool, Self::Error> {
                self.forward_cancelled.store(true, Ordering::SeqCst);
                Ok(true)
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
                _data: &[u8],
                session: &mut Session,
            ) -> Result<(), Self::Error> {
                let _ = session.channel_success(channel);
                let _ = session.extended_data(channel, 1, b"simulated caddy failure\n".to_vec());
                let _ = session.exit_status_request(channel, 1);
                let _ = session.eof(channel);
                let _ = session.close(channel);
                Ok(())
            }
        }

        let rng = SystemRandom::new();
        let mut seed = [0u8; 32];
        rng.fill(&mut seed).unwrap();
        let host_key = PrivateKey::from(
            russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed),
        );
        let fp = host_key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let ssh_cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            ..Default::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_port = listener.local_addr().unwrap().port();
        let forward_requested = Arc::new(AtomicBool::new(false));
        let forward_cancelled = Arc::new(AtomicBool::new(false));
        let mut srv = FailingCaddySshServer {
            forward_requested: Arc::clone(&forward_requested),
            forward_cancelled: Arc::clone(&forward_cancelled),
        };
        tokio::spawn(async move {
            let _ = srv.run_on_socket(ssh_cfg, &listener).await;
        });

        let (bus, dir) = setup_bus("tun_rollback");
        let target = StoredRemoteTarget {
            target_id: "srv-rb".into(),
            display_name: "Rollback Target".into(),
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
        save_targets_store(
            &bus.profile.data_dir,
            &RemoteTargetsStore {
                schema_version: "1.0".into(),
                targets: vec![target],
            },
        )
        .unwrap();
        store_target_secrets(
            &bus.effective_secrets(),
            "srv-rb",
            None,
            None,
            Some("pw-rollback"),
            None,
        )
        .unwrap();

        let res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TunnelReverseBind {
                    req: TunnelReverseBindReq {
                        workspace_id: PERSONAL_WORKSPACE_ID.into(),
                        target_host_id: "srv-rb".into(),
                        tunnel_domain: "rollback.example.com".into(),
                        local_target_url: "http://127.0.0.1:18080".into(),
                        remote_bind_port: None,
                        container_id: None,
                        project_id: None,
                        tunnel_mode: Some("ssh_reverse_caddy".into()),
                        enable_https: true,
                        enabled: true,
                    },
                },
            )
            .await;

        assert!(!res.ok, "Caddy deploy/reload failure must fail TunnelReverseBind");
        assert!(forward_requested.load(Ordering::SeqCst));
        assert!(
            bus.reverse_tunnels.list_active().await.is_empty(),
            "failed Caddy deploy/reload must roll back ReverseTunnelRegistry"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            forward_cancelled.load(Ordering::SeqCst),
            "rollback must send cancel_tcpip_forward to remote SSH server"
        );

        let routes_file = bus
            .v2_store_dir_for_ws(PERSONAL_WORKSPACE_ID)
            .unwrap()
            .join(TUNNEL_ROUTES_2D_FILE);
        assert!(
            !routes_file.exists(),
            "failed bind must not persist an active tunnel route"
        );

        let _ = std::fs::remove_dir_all(dir);
    }
}
