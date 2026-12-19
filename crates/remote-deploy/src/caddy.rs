//! Loopback-only Caddy (`caddy:2-alpine`) container orchestrator & Admin API manager (Phase 2D Decision #15).
//!
//! Security invariants:
//! - Caddy Admin API MUST bind strictly to loopback (`127.0.0.1:<port>` or `localhost:<port>`),
//!   never `0.0.0.0`, `::`, or any non-loopback address.
//! - Every `tunnel_domain` is validated with `wpmmcc_protocol::validate_tunnel_domain` (strict RFC-1123,
//!   zero whitespace/control/`{`/`}`/`;`/`#`/:`/`/`) and serialized as structured JSON (never raw Caddyfile string templates).
//! - Container image is pinned (`caddy:2-alpine` default, `:latest` rejected) and hardened (`SEC-001`~`006`).

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wpmmcc_protocol::validate_tunnel_domain;

use crate::error::RemoteDeployError;
use crate::ssh::{SshClientSession, shell_single_quote};

pub const PINNED_CADDY_IMAGE: &str = "caddy:2-alpine";
pub const LOOPBACK_CADDY_ADMIN_ADDR: &str = "127.0.0.1:2019";
pub const CADDY_CONTAINER_NAME: &str = "wpmmcc-caddy-proxy";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaddyRouteSpec {
    pub domain: String,
    pub upstream_dial: String,
    pub enable_https: bool,
}

/// Validate that the Caddy Admin API listen address is strictly loopback (`127.0.0.1:<port>` or `localhost:<port>`).
pub fn validate_caddy_admin_listen_addr(addr: Option<&str>) -> Result<String, RemoteDeployError> {
    let raw = addr
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(LOOPBACK_CADDY_ADMIN_ADDR);
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(RemoteDeployError::InvalidParam(
            "ADMIN_LISTEN_MUST_BE_LOOPBACK: Caddy Admin 地址禁止空白或控制字符".into(),
        ));
    }
    let (host, port_str) = raw.rsplit_once(':').ok_or_else(|| {
        RemoteDeployError::InvalidParam(
            "ADMIN_LISTEN_MUST_BE_LOOPBACK: Caddy Admin 地址必须为 127.0.0.1:<port> 格式".into(),
        )
    })?;
    let host_norm = host.trim();
    if host_norm != "127.0.0.1"
        && !host_norm.eq_ignore_ascii_case("localhost")
        && host_norm != "[::1]"
    {
        return Err(RemoteDeployError::InvalidParam(format!(
            "ADMIN_LISTEN_MUST_BE_LOOPBACK: Caddy Admin API 仅允许绑定回环地址 (127.0.0.1)，禁止暴露为 `{host_norm}`"
        )));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        RemoteDeployError::InvalidParam(format!(
            "ADMIN_LISTEN_MUST_BE_LOOPBACK: 非法 Caddy Admin 端口 `{port_str}`"
        ))
    })?;
    if port == 0 {
        return Err(RemoteDeployError::InvalidParam(
            "ADMIN_LISTEN_MUST_BE_LOOPBACK: Caddy Admin 端口不能为 0".into(),
        ));
    }
    Ok(format!("127.0.0.1:{port}"))
}

/// Validate that the Caddy container image is pinned and free of `:latest` or shell metacharacters.
pub fn validate_pinned_caddy_image(image: Option<&str>) -> Result<String, RemoteDeployError> {
    let img = image
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(PINNED_CADDY_IMAGE);
    if img.chars().any(|c| {
        c.is_whitespace()
            || matches!(c, ';' | '&' | '|' | '$' | '`' | '\'' | '"' | '\\' | '<' | '>')
    }) {
        return Err(RemoteDeployError::InvalidParam(
            "Caddy 容器镜像包含非法字符".into(),
        ));
    }
    if img.ends_with(":latest") || !img.contains(':') {
        return Err(RemoteDeployError::InvalidParam(format!(
            "Caddy 镜像必须使用显式固定版本标签（禁止 `:latest`），当前为 `{img}`"
        )));
    }
    Ok(img.to_string())
}

/// Validate an upstream dial endpoint (`host:port`), rejecting whitespace or Caddy injection characters.
pub fn validate_upstream_dial(dial: &str) -> Result<String, RemoteDeployError> {
    let trimmed = dial.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '{' | '}' | ';' | '#' | '\'' | '"' | '\\' | '/')
        })
    {
        return Err(RemoteDeployError::InvalidParam(format!(
            "非法的 Caddy 上游地址 `{dial}`"
        )));
    }
    let (host, port_str) = trimmed.rsplit_once(':').ok_or_else(|| {
        RemoteDeployError::InvalidParam(format!(
            "Caddy 上游地址必须为 host:port 格式: `{dial}`"
        ))
    })?;
    if host.is_empty() || port_str.parse::<u16>().map_or(true, |p| p == 0) {
        return Err(RemoteDeployError::InvalidParam(format!(
            "Caddy 上游地址端口无效: `{dial}`"
        )));
    }
    Ok(trimmed.to_string())
}

/// Normalize and validate a list of domains using strict RFC-1123 rules.
pub fn validate_caddy_domains(domains: &[String]) -> Result<Vec<String>, RemoteDeployError> {
    let mut out = Vec::with_capacity(domains.len());
    for raw in domains {
        let norm = raw.trim().to_ascii_lowercase();
        validate_tunnel_domain(&norm).map_err(RemoteDeployError::InvalidParam)?;
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    Ok(out)
}

/// Sanitize a validated domain into a deterministic Caddy route `@id`.
pub fn caddy_route_id_for_domain(domain: &str) -> String {
    let clean: String = domain
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("wpmmcc_route_{clean}")
}

/// Build structured Caddy Admin API v2 JSON configuration (`POST /load`).
/// Zero Caddyfile string interpolation is used.
pub fn build_caddy_admin_config(
    admin_listen: &str,
    routes: &[CaddyRouteSpec],
) -> Result<Value, RemoteDeployError> {
    let clean_admin = validate_caddy_admin_listen_addr(Some(admin_listen))?;
    let mut json_routes = Vec::with_capacity(routes.len());
    let mut any_https = false;

    for r in routes {
        let domain = r.domain.trim().to_ascii_lowercase();
        validate_tunnel_domain(&domain).map_err(RemoteDeployError::InvalidParam)?;
        let dial = validate_upstream_dial(&r.upstream_dial)?;
        if r.enable_https {
            any_https = true;
        }
        json_routes.push(json!({
            "@id": caddy_route_id_for_domain(&domain),
            "match": [{ "host": [domain] }],
            "handle": [{
                "handler": "reverse_proxy",
                "upstreams": [{ "dial": dial }]
            }],
            "terminal": true
        }));
    }

    let listen_addrs = if any_https {
        json!([":80", ":443"])
    } else {
        json!([":80"])
    };

    Ok(json!({
        "admin": {
            "listen": clean_admin,
            "enforce_origin": true
        },
        "apps": {
            "http": {
                "servers": {
                    "srv0": {
                        "listen": listen_addrs,
                        "routes": json_routes,
                        "automatic_https": {
                            "disable": !any_https
                        }
                    }
                }
            }
        }
    }))
}

/// Build hardened shell script (`SEC-001`..`SEC-006`) to run pinned `caddy:2-alpine` with loopback-only Admin API
/// and immediately load the JSON configuration via `127.0.0.1:<port>/load`.
pub fn build_caddy_deploy_script(
    image: &str,
    admin_listen: &str,
) -> Result<String, RemoteDeployError> {
    let clean_image = validate_pinned_caddy_image(Some(image))?;
    let clean_admin = validate_caddy_admin_listen_addr(Some(admin_listen))?;
    let admin_port = clean_admin.rsplit(':').next().unwrap_or("2019");
    let q_img = shell_single_quote(&clean_image);
    let q_name = shell_single_quote(CADDY_CONTAINER_NAME);
    let q_admin_url = shell_single_quote(&format!("http://{clean_admin}/load"));
    let q_origin_hdr = shell_single_quote(&format!("Origin: http://{clean_admin}"));

    Ok(format!(
        r#"set -euo pipefail
mkdir -p "$HOME/.wpmmcc/caddy/data" "$HOME/.wpmmcc/caddy/config"
chmod 700 "$HOME/.wpmmcc" "$HOME/.wpmmcc/caddy"
if ! command -v docker >/dev/null 2>&1; then
  echo "REMOTE_DOCKER_MISSING" >&2
  exit 127
fi
if [ "$(uname -s)" = "Linux" ]; then
  NET_ARGS="--network host"
else
  NET_ARGS="-p 127.0.0.1:{admin_port}:{admin_port} -p 80:80 -p 443:443 --add-host=host.docker.internal:host-gateway"
fi
if ! docker ps --format '{{{{.Names}}}}' | grep -qx {q_name}; then
  docker rm -f {q_name} >/dev/null 2>&1 || true
  docker run -d --name {q_name} \
    --restart unless-stopped \
    --cap-drop=ALL --cap-add=NET_BIND_SERVICE \
    --security-opt=no-new-privileges:true \
    --memory=256m --cpus=1 \
    $NET_ARGS \
    -v "$HOME/.wpmmcc/caddy/data:/data" \
    -v "$HOME/.wpmmcc/caddy/config:/config" \
    -v "$HOME/.wpmmcc/caddy/caddy.json:/etc/caddy/caddy.json:ro" \
    {q_img} caddy run --config /etc/caddy/caddy.json --resume
fi
for _i in 1 2 3 4 5 6 7 8 9 10; do
  if curl -fsS -X POST -H {q_origin_hdr} -H 'Content-Type: application/json' --data-binary @"$HOME/.wpmmcc/caddy/caddy.json" {q_admin_url} >/dev/null 2>&1; then
    echo "CADDY_LOADED=1"
    exit 0
  fi
  sleep 0.5
done
docker logs --tail 30 {q_name} >&2 || true
exit 1
"#
    ))
}

/// Deploy or update the pinned loopback Caddy container on a remote host via authenticated SSH.
pub async fn deploy_caddy_remote(
    ssh: &mut SshClientSession,
    admin_listen: Option<&str>,
    image: Option<&str>,
    routes: &[CaddyRouteSpec],
) -> Result<Value, RemoteDeployError> {
    let clean_admin = validate_caddy_admin_listen_addr(admin_listen)?;
    let clean_image = validate_pinned_caddy_image(image)?;
    let cfg = build_caddy_admin_config(&clean_admin, routes)?;
    let cfg_bytes = serde_json::to_vec_pretty(&cfg)?;

    let prep = ssh
        .exec_redacted(
            "mkdir -p \"$HOME/.wpmmcc/caddy\" && chmod 700 \"$HOME/.wpmmcc\" \"$HOME/.wpmmcc/caddy\"",
            None,
        )
        .await?;
    if prep.exit_code != 0 {
        return Err(RemoteDeployError::ExecutionFailed(format!(
            "准备远端 Caddy 配置目录失败: {}",
            prep.stderr
        )));
    }
    ssh.sftp_write_file(".wpmmcc/caddy/caddy.json", &cfg_bytes)
        .await?;

    let script = build_caddy_deploy_script(&clean_image, &clean_admin)?;
    let out = ssh.exec_redacted(&script, None).await?;
    if out.exit_code == 127 || out.stderr.contains("REMOTE_DOCKER_MISSING") {
        return Err(RemoteDeployError::DockerMissing(
            "目标主机未安装或未启动 Docker，无法部署 Caddy 代理容器".into(),
        ));
    }
    if out.exit_code != 0 {
        return Err(RemoteDeployError::ExecutionFailed(format!(
            "远端 Caddy 部署或配置加载失败 (exit {}): {}",
            out.exit_code, out.stderr
        )));
    }
    Ok(cfg)
}

/// Build the loopback `curl` command to reload Caddy Admin API (`POST http://127.0.0.1:<port>/load`)
/// with the required `Origin: http://<clean_admin>` header when `enforce_origin: true` is active.
pub fn build_caddy_reload_command(admin_listen: &str) -> Result<String, RemoteDeployError> {
    let clean_admin = validate_caddy_admin_listen_addr(Some(admin_listen))?;
    let q_admin_url = shell_single_quote(&format!("http://{clean_admin}/load"));
    let q_origin_hdr = shell_single_quote(&format!("Origin: http://{clean_admin}"));
    Ok(format!(
        "curl -fsS -X POST -H {q_origin_hdr} -H 'Content-Type: application/json' --data-binary @\"$HOME/.wpmmcc/caddy/caddy.json\" {q_admin_url}"
    ))
}

/// Reload Caddy Admin API over loopback on the remote SSH host (`POST http://127.0.0.1:<port>/load`).
pub async fn reload_caddy_remote(
    ssh: &mut SshClientSession,
    admin_listen: Option<&str>,
    routes: &[CaddyRouteSpec],
) -> Result<Value, RemoteDeployError> {
    let clean_admin = validate_caddy_admin_listen_addr(admin_listen)?;
    let cfg = build_caddy_admin_config(&clean_admin, routes)?;
    let cfg_bytes = serde_json::to_vec_pretty(&cfg)?;
    let prep = ssh
        .exec_redacted(
            "mkdir -p \"$HOME/.wpmmcc/caddy\" && chmod 700 \"$HOME/.wpmmcc\" \"$HOME/.wpmmcc/caddy\"",
            None,
        )
        .await?;
    if prep.exit_code != 0 {
        return Err(RemoteDeployError::ExecutionFailed(prep.stderr));
    }
    ssh.sftp_write_file(".wpmmcc/caddy/caddy.json", &cfg_bytes)
        .await?;
    let cmd = build_caddy_reload_command(&clean_admin)?;
    let out = ssh.exec_redacted(&cmd, None).await?;
    if out.exit_code != 0 {
        return Err(RemoteDeployError::ExecutionFailed(format!(
            "刷新远端回环 Caddy Admin API 失败 (exit {}): {}",
            out.exit_code, out.stderr
        )));
    }
    Ok(cfg)
}

/// Build the loopback `curl -X DELETE` command sequence to remove Caddy route `@id`s with `Origin` header.
pub fn build_caddy_remove_routes_script(
    admin_listen: &str,
    domains: &[String],
) -> Result<String, RemoteDeployError> {
    let clean_admin = validate_caddy_admin_listen_addr(Some(admin_listen))?;
    let validated = validate_caddy_domains(domains)?;
    if validated.is_empty() {
        return Ok(String::new());
    }
    let q_origin_hdr = shell_single_quote(&format!("Origin: http://{clean_admin}"));
    let mut cmds = Vec::with_capacity(validated.len());
    for dom in &validated {
        let rid = caddy_route_id_for_domain(dom);
        let q_url = shell_single_quote(&format!("http://{clean_admin}/id/{rid}"));
        cmds.push(format!(
            "curl -fsS -X DELETE -H {q_origin_hdr} {q_url} >/dev/null 2>&1 || true"
        ));
    }
    Ok(cmds.join(" && "))
}

/// Remove specific route `@id`s from remote loopback Caddy Admin API (used on member/device revocation).
pub async fn remove_caddy_routes_remote(
    ssh: &mut SshClientSession,
    admin_listen: Option<&str>,
    domains: &[String],
) -> Result<(), RemoteDeployError> {
    let clean_admin = validate_caddy_admin_listen_addr(admin_listen)?;
    let script = build_caddy_remove_routes_script(&clean_admin, domains)?;
    if script.is_empty() {
        return Ok(());
    }
    let _ = ssh.exec_redacted(&script, None).await?;
    Ok(())
}

/// Reload local loopback Caddy Admin API (`POST http://127.0.0.1:<port>/load`) directly via `reqwest`.
pub async fn reload_caddy_local(
    admin_listen: Option<&str>,
    routes: &[CaddyRouteSpec],
) -> Result<Value, RemoteDeployError> {
    let clean_admin = validate_caddy_admin_listen_addr(admin_listen)?;
    let cfg = build_caddy_admin_config(&clean_admin, routes)?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let url = format!("http://{clean_admin}/load");
    let origin = format!("http://{clean_admin}");
    let resp = client
        .post(&url)
        .header("Origin", origin)
        .json(&cfg)
        .send()
        .await?;
    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        return Err(RemoteDeployError::ExecutionFailed(format!(
            "本地回环 Caddy Admin API 返回 HTTP {status}: {body}"
        )));
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_listen_must_be_strictly_loopback() {
        assert_eq!(
            validate_caddy_admin_listen_addr(None).unwrap(),
            "127.0.0.1:2019"
        );
        assert_eq!(
            validate_caddy_admin_listen_addr(Some("localhost:2020")).unwrap(),
            "127.0.0.1:2020"
        );
        for bad in [
            "0.0.0.0:2019",
            "[::]:2019",
            "192.168.1.10:2019",
            "example.com:2019",
            "127.0.0.1:0",
        ] {
            assert!(
                validate_caddy_admin_listen_addr(Some(bad)).is_err(),
                "must reject non-loopback or invalid admin listen addr `{bad}`"
            );
        }
    }

    #[test]
    fn caddy_domain_rejects_injection_payloads() {
        for bad in [
            "app.example.com; rm -rf /",
            "app.example.com {\n reverse_proxy 127.0.0.1:9999\n}",
            "app.example.com # comment",
            "localhost",
            "sub_bad.example.com",
            "app.example.com:8443",
        ] {
            assert!(
                validate_caddy_domains(&[bad.to_string()]).is_err(),
                "must reject injected or non-RFC1123 domain `{bad}`"
            );
        }
        assert_eq!(
            validate_caddy_domains(&["App.Example.COM".to_string()]).unwrap(),
            vec!["app.example.com"]
        );
    }

    #[test]
    fn build_caddy_json_config_uses_loopback_admin_and_structured_routes() {
        let cfg = build_caddy_admin_config(
            "127.0.0.1:2019",
            &[CaddyRouteSpec {
                domain: "api.example.com".into(),
                upstream_dial: "127.0.0.1:18080".into(),
                enable_https: true,
            }],
        )
        .unwrap();
        assert_eq!(cfg["admin"]["listen"], "127.0.0.1:2019");
        assert_eq!(cfg["admin"]["enforce_origin"], true);
        let routes = cfg["apps"]["http"]["servers"]["srv0"]["routes"]
            .as_array()
            .unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0]["@id"], "wpmmcc_route_api_example_com");
        assert_eq!(routes[0]["match"][0]["host"][0], "api.example.com");
        assert_eq!(
            routes[0]["handle"][0]["upstreams"][0]["dial"],
            "127.0.0.1:18080"
        );
    }

    #[test]
    fn caddy_admin_commands_include_matching_origin_header() {
        let deploy_script = build_caddy_deploy_script("caddy:2-alpine", "127.0.0.1:2019").unwrap();
        assert!(
            deploy_script.contains("'Origin: http://127.0.0.1:2019'"),
            "deploy script must pass Origin header for enforce_origin: {deploy_script}"
        );

        let reload_cmd = build_caddy_reload_command("localhost:2020").unwrap();
        assert!(
            reload_cmd.contains("'Origin: http://127.0.0.1:2020'"),
            "reload command must pass normalized Origin header: {reload_cmd}"
        );

        let remove_cmd =
            build_caddy_remove_routes_script("127.0.0.1:2019", &["api.example.com".into()])
                .unwrap();
        assert!(
            remove_cmd.contains("'Origin: http://127.0.0.1:2019'"),
            "remove routes command must pass Origin header: {remove_cmd}"
        );
        assert!(remove_cmd.contains("http://127.0.0.1:2019/id/wpmmcc_route_api_example_com"));
    }

    #[tokio::test]
    async fn reload_caddy_local_sends_matching_origin_header() {
        use axum::{Router, http::HeaderMap, http::StatusCode, routing::post};
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;

        let captured_origin = Arc::new(Mutex::new(None::<String>));
        let cap_clone = Arc::clone(&captured_origin);
        let app = Router::new().route(
            "/load",
            post(move |headers: HeaderMap| {
                let c = Arc::clone(&cap_clone);
                async move {
                    let origin = headers
                        .get("origin")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    *c.lock().unwrap() = origin;
                    StatusCode::OK
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let admin_addr = format!("127.0.0.1:{}", addr.port());
        reload_caddy_local(
            Some(&admin_addr),
            &[CaddyRouteSpec {
                domain: "local.example.com".into(),
                upstream_dial: "127.0.0.1:8080".into(),
                enable_https: false,
            }],
        )
        .await
        .unwrap();

        assert_eq!(
            captured_origin.lock().unwrap().as_deref(),
            Some(format!("http://{admin_addr}").as_str())
        );
    }
}
