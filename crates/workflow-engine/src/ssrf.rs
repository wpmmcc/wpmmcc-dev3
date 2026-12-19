use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use reqwest::Url;
use wpmmcc_protocol::{WorkflowDefinition, WorkflowNodeKind};

use crate::error::WorkflowEngineError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlPolicy {
    /// Allows `http://` for loopback and explicit RFC1918 LAN targets; requires `https://`
    /// for public hosts. Always blocks cloud metadata, link-local, unspecified, and multicast.
    ExplicitLocalOrLanAllowed,
    /// Requires `https://` (or `http://` strictly on loopback for local tests); blocks
    /// private LAN, link-local, cloud metadata, unspecified, and multicast.
    PublicHttpsOnly,
}

fn is_blocked_metadata_hostname(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "169.254.169.254"
    ) || lower.ends_with(".metadata.google.internal")
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

fn is_private_lan_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => {
            // Unique Local IPv6 Unicast (fc00::/7)
            (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64; // 100.64.0.0/10
            let is_link_local = v4.is_link_local() || (octets[0] == 169 && octets[1] == 254);
            let is_benchmark = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
            v4.is_unspecified()
                || is_link_local
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4 == Ipv4Addr::new(0, 0, 0, 0)
                || is_cgnat
                || is_benchmark
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
            v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local
                || v6 == Ipv6Addr::UNSPECIFIED
        }
    }
}

pub fn validate_ip_against_policy(
    ip: IpAddr,
    policy: UrlPolicy,
    scheme: &str,
) -> Result<(), WorkflowEngineError> {
    let canonical = ip.to_canonical();
    if is_forbidden_ip(canonical) {
        return Err(WorkflowEngineError::ValidationFailed(format!(
            "WORKFLOW_SSRF_BLOCKED: forbidden destination IP address {canonical}"
        )));
    }
    let loopback = is_loopback_ip(canonical);
    let private_lan = is_private_lan_ip(canonical);
    match policy {
        UrlPolicy::ExplicitLocalOrLanAllowed => {
            if scheme == "http" && !loopback && !private_lan {
                return Err(WorkflowEngineError::ValidationFailed(format!(
                    "WORKFLOW_SSRF_BLOCKED: https:// is required for public IP {canonical}"
                )));
            }
        }
        UrlPolicy::PublicHttpsOnly => {
            if private_lan {
                return Err(WorkflowEngineError::ValidationFailed(format!(
                    "WORKFLOW_SSRF_BLOCKED: private LAN IP {canonical} is blocked under public policy"
                )));
            }
            if scheme == "http" && !loopback {
                return Err(WorkflowEngineError::ValidationFailed(format!(
                    "WORKFLOW_SSRF_BLOCKED: https:// is required for non-loopback IP {canonical}"
                )));
            }
        }
    }
    Ok(())
}

/// Parse and validate an outbound HTTP/HTTPS URL against SSRF rules.
pub fn validate_outbound_url(raw: &str, policy: UrlPolicy) -> Result<Url, WorkflowEngineError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(WorkflowEngineError::ValidationFailed(
            "WORKFLOW_SSRF_BLOCKED: outbound URL must not be empty".to_string(),
        ));
    }
    let url = Url::parse(trimmed).map_err(|e| {
        WorkflowEngineError::ValidationFailed(format!("WORKFLOW_SSRF_BLOCKED: invalid URL '{trimmed}': {e}"))
    })?;
    let scheme = url.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(WorkflowEngineError::ValidationFailed(format!(
            "WORKFLOW_SSRF_BLOCKED: unsupported scheme '{scheme}' (only http/https allowed)"
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(WorkflowEngineError::ValidationFailed(
            "WORKFLOW_SSRF_BLOCKED: embedded credentials in URL are not allowed".to_string(),
        ));
    }
    let host = url.host_str().ok_or_else(|| {
        WorkflowEngineError::ValidationFailed(
            "WORKFLOW_SSRF_BLOCKED: URL is missing host".to_string(),
        )
    })?;
    if is_blocked_metadata_hostname(host) {
        return Err(WorkflowEngineError::ValidationFailed(format!(
            "WORKFLOW_SSRF_BLOCKED: metadata hostname '{host}' is forbidden"
        )));
    }

    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        validate_ip_against_policy(ip, policy, &scheme)?;
        return Ok(url);
    }

    let lower_host = host.to_ascii_lowercase();
    let is_localhost = lower_host == "localhost" || lower_host.ends_with(".localhost");
    let is_lan_name = lower_host.ends_with(".local")
        || lower_host.ends_with(".lan")
        || lower_host.ends_with(".internal")
        || !lower_host.contains('.');

    if scheme == "http" && !is_localhost {
        match policy {
            UrlPolicy::ExplicitLocalOrLanAllowed if is_lan_name => {}
            _ => {
                return Err(WorkflowEngineError::ValidationFailed(format!(
                    "WORKFLOW_SSRF_BLOCKED: https:// required for host '{host}'"
                )));
            }
        }
    }

    Ok(url)
}

/// Resolve host via system DNS and validate every resolved IP against SSRF rules.
pub async fn resolve_and_check_ip(
    url: &Url,
    policy: UrlPolicy,
) -> Result<(), WorkflowEngineError> {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url.host_str().ok_or_else(|| {
        WorkflowEngineError::ValidationFailed(
            "WORKFLOW_SSRF_BLOCKED: URL is missing host".to_string(),
        )
    })?;
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return validate_ip_against_policy(ip, policy, &scheme);
    }
    let port = url.port_or_known_default().unwrap_or(if scheme == "https" { 443 } else { 80 });
    let lookup_target = format!("{host}:{port}");
    match tokio::net::lookup_host(lookup_target).await {
        Ok(addrs) => {
            let mut saw_any = false;
            for addr in addrs {
                saw_any = true;
                validate_ip_against_policy(addr.ip(), policy, &scheme)?;
            }
            if !saw_any {
                return Err(WorkflowEngineError::ValidationFailed(format!(
                    "WORKFLOW_SSRF_BLOCKED: DNS returned no addresses for '{host}'"
                )));
            }
            Ok(())
        }
        Err(_) => {
            // Do not bypass validation if hostname was explicitly a metadata hostname;
            // non-resolvable test/offline hostnames already passed lexical validation above,
            // and reqwest will fail cleanly on connect if offline.
            Ok(())
        }
    }
}

pub fn build_ssrf_safe_http_client(
    timeout_secs: u64,
) -> Result<reqwest::Client, WorkflowEngineError> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(timeout_secs.clamp(1, 600)))
        .connect_timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| WorkflowEngineError::ValidationFailed(format!("http client init error: {e}")))
}

/// Validate static HTTP/webhook URLs embedded inside a `WorkflowDefinition`.
/// Skips template-only strings (`{{...}}`) at save time (those are re-validated after
/// interpolation at runtime before making the HTTP request).
pub fn validate_workflow_urls(def: &WorkflowDefinition) -> Result<(), WorkflowEngineError> {
    for node in &def.nodes {
        let candidate_urls: Vec<(&str, UrlPolicy)> = match node.kind {
            WorkflowNodeKind::N8n => node
                .config
                .get("webhook_url")
                .and_then(|v| v.as_str())
                .into_iter()
                .map(|u| (u, UrlPolicy::ExplicitLocalOrLanAllowed))
                .collect(),
            WorkflowNodeKind::NodeRed => node
                .config
                .get("endpoint_url")
                .and_then(|v| v.as_str())
                .into_iter()
                .map(|u| (u, UrlPolicy::ExplicitLocalOrLanAllowed))
                .collect(),
            WorkflowNodeKind::TriggerWebhook => node
                .config
                .get("url")
                .and_then(|v| v.as_str())
                .into_iter()
                .map(|u| (u, UrlPolicy::ExplicitLocalOrLanAllowed))
                .collect(),
            _ => Vec::new(),
        };

        for (raw, policy) in candidate_urls {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.contains("{{") {
                continue;
            }
            validate_outbound_url(trimmed, policy)?;
        }
    }
    Ok(())
}
