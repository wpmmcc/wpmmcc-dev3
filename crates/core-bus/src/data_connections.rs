//! 39-Platform MCP Data Connections, OAuth2 PKCE (`S256`), Client Simulation Mode,
//! and Org MCP Gateway Client Proxy (`Phase 2B-M2`, Decisions #6, #7, #8, #24).

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use wpmmcc_env_providers::redact_secrets;
use wpmmcc_pm_engine::fs_atomic::{AtomicWriteOptions, SymlinkPolicy, atomic_write_bytes_with_options};
use wpmmcc_protocol::{
    AppDataConnectionSpec, CommandError, CommandRequest, DataConnectionConnectReq,
    DataConnectionGrantRecord, DataConnectionGrantReq, DataConnectionInvokeResult,
    DataConnectionTestResult, ErrorCode, FadeAction, FadeAppType, FadeApplication,
    FadeAssetEnvelope, FadeAssetType, FadeWorkspaceType, McpPlatformCatalogItem,
    McpPlatformCatalogListResponse, OAuthPkceStartResp, SimulationModeState,
    WorkflowNodeDescriptor,
};

use crate::{CallerContext, CommandBus, OFFICIAL_CLOUD_API_BASE_URL, pm_err_to_cmd_err};

const SIMULATION_MODE_FILE: &str = "simulation-mode.json";
const SIMULATION_MODE_SCHEMA_VERSION: u32 = 1;
const OAUTH_PKCE_STATE_FILE: &str = "oauth-pkce-states.json";
const DATA_CONNECTION_GRANTS_FILE: &str = "data-connection-grants.json";
const MCP_CONNECTORS_CACHE_FILE: &str = "mcp-connectors.json";
const PKCE_TTL_MINUTES: i64 = 10;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSimulationMode {
    pub schema_version: u32,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mock_service_url: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingPkceTx {
    pub state: String,
    pub workspace_id: String,
    pub platform_id: String,
    pub code_verifier: String,
    pub code_challenge: String,
    pub redirect_uri: String,
    pub expires_at: String,
}

fn bad_req(msg: impl Into<String>) -> CommandError {
    CommandError {
        code: ErrorCode::InvalidParams,
        message: msg.into(),
        hint: "请检查参数配置后重试。".to_string(),
        retryable: false,
    }
}

fn auth_denied(msg: impl Into<String>) -> CommandError {
    CommandError {
        code: ErrorCode::AuthScopeViolation,
        message: msg.into(),
        hint: "当前账号、工作空间或授权范围不允许此操作。".to_string(),
        retryable: false,
    }
}

fn io_err(msg: impl Into<String>) -> CommandError {
    CommandError {
        code: ErrorCode::InternalError,
        message: msg.into(),
        hint: "请检查本地磁盘读写权限。".to_string(),
        retryable: true,
    }
}

fn is_loopback_url(raw: &str) -> bool {
    reqwest::Url::parse(raw.trim())
        .ok()
        .and_then(|u| u.host_str().map(|h| matches!(h, "127.0.0.1" | "localhost" | "::1" | "[::1]")))
        .unwrap_or(false)
}

fn build_http_client_for_url(url: &str, timeout_secs: u64) -> Result<reqwest::Client, CommandError> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(timeout_secs));
    if is_loopback_url(url) {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| io_err(format!("构建 HTTP 客户端失败: {e}")))
}

fn validate_http_or_https_url(raw: &str, allow_non_loopback_http: bool) -> Result<String, CommandError> {
    let clean = raw.trim().trim_end_matches('/').to_string();
    let parsed = reqwest::Url::parse(&clean)
        .map_err(|_| bad_req(format!("URL 格式无效: `{raw}`")))?;
    let host = parsed.host_str().unwrap_or("");
    let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]");
    match parsed.scheme() {
        "https" => Ok(clean),
        "http" if is_loopback || allow_non_loopback_http => Ok(clean),
        "http" => Err(bad_req("远端 MCP 连接端点必须使用 HTTPS（仅本机回环调试允许 HTTP）")),
        other => Err(bad_req(format!("不支持的协议 `{other}`，仅允许 https 或 http"))),
    }
}

fn compute_s256_code_challenge(verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    B64URL.encode(hasher.finalize())
}

fn wipe_str(s: &mut String) {
    // SAFETY-FREE deterministic memory overwrite before drop.
    let bytes = unsafe_free_bytes_replace(s);
    let _ = bytes;
}

fn unsafe_free_bytes_replace(s: &mut String) -> usize {
    let len = s.len();
    if len > 0 {
        s.replace_range(.., &"0".repeat(len));
    }
    s.clear();
    len
}

fn scrub_value_with_literals(val: Value, secrets: &[String]) -> Value {
    match val {
        Value::String(mut s) => {
            s = redact_secrets(&s);
            for sec in secrets {
                if !sec.is_empty() {
                    s = s.replace(sec, "[REDACTED]");
                }
            }
            Value::String(s)
        }
        Value::Array(arr) => {
            Value::Array(arr.into_iter().map(|v| scrub_value_with_literals(v, secrets)).collect())
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k, scrub_value_with_literals(v, secrets));
            }
            Value::Object(out)
        }
        other => other,
    }
}

fn scrub_text_with_literals(raw: &str, secrets: &[String]) -> String {
    let mut out = redact_secrets(raw);
    for sec in secrets {
        if !sec.is_empty() {
            out = out.replace(sec, "[REDACTED]");
        }
    }
    out
}

/// Deterministic classification (`read_only` vs `read_write`) for DataConnection / MCP tool calls.
pub fn classify_tool_access_mode(tool_name: &str) -> &'static str {
    let lower = tool_name.trim().to_ascii_lowercase();
    let is_mutating_verb = [
        "create", "write", "update", "delete", "remove", "put", "post", "patch", "upsert",
        "send", "reply", "publish", "merge", "close", "archive", "trigger", "execute", "run",
        "dispatch", "approve", "reject", "revoke", "invite", "set_", "add_", "assign", "deploy",
        "cancel", "destroy", "drop", "insert", "mutate", "transition", "comment", "modify",
        "edit", "upload", "import", "bind", "unbind", "grant", "sync", "push",
    ]
    .iter()
    .any(|kw| {
        lower == *kw
            || lower.starts_with(&format!("{kw}_"))
            || lower.starts_with(&format!("{kw}-"))
            || lower.contains(&format!("_{kw}"))
            || lower.contains(&format!("-{kw}"))
            || lower.contains(&format!(".{kw}"))
            || lower.contains(&format!("/{kw}"))
    });
    let is_pure_read = !is_mutating_verb
        && [
            "get", "list", "search", "find", "fetch", "read", "query", "lookup", "describe",
            "inspect", "status", "ping", "info", "preview", "verify", "health", "count", "view",
            "show", "whoami", "check", "select",
        ]
        .iter()
        .any(|kw| {
            lower == *kw
                || lower.starts_with(&format!("{kw}_"))
                || lower.starts_with(&format!("{kw}-"))
                || lower.contains(&format!("_{kw}"))
                || lower.contains(&format!("-{kw}"))
                || lower.contains(&format!(".{kw}"))
        });
    if is_pure_read { "read_only" } else { "read_write" }
}

fn tool_allowed_by_list(allowed_tools: &[String], tool_name: &str) -> bool {
    if allowed_tools.is_empty() {
        return true;
    }
    let clean = tool_name.trim().to_ascii_lowercase();
    allowed_tools.iter().any(|rule| {
        let r = rule.trim().to_ascii_lowercase();
        if r == "*" {
            true
        } else if let Some(prefix) = r.strip_suffix('*') {
            clean.starts_with(prefix)
        } else {
            clean == r
        }
    })
}

/// Build Docker CLI arguments for a pinned self-hosted MCP Server container.
/// On Linux hosts, always appends `--add-host=host.docker.internal:host-gateway` so containers
/// can reach host MCP bridges cleanly (Decision #6 / SPEC §3B.2).
pub fn build_self_hosted_mcp_docker_args(
    container_name: &str,
    image: &str,
    host_port: u16,
    container_port: u16,
    target_os: &str,
) -> Result<Vec<String>, CommandError> {
    let clean_image = image.trim();
    if clean_image.is_empty() {
        return Err(bad_req("自部署 MCP 容器镜像不能为空"));
    }
    if clean_image.ends_with(":latest") || !clean_image.contains(':') {
        return Err(bad_req(format!(
            "自部署 MCP 容器镜像 `{clean_image}` 必须锁定精确语义化版本标签（严禁使用 :latest 或省略 tag）"
        )));
    }
    let mut args = vec![
        "run".to_string(),
        "-d".to_string(),
        "--name".to_string(),
        container_name.to_string(),
        "-p".to_string(),
        format!("127.0.0.1:{host_port}:{container_port}"),
    ];
    if target_os == "linux" {
        args.push("--add-host=host.docker.internal:host-gateway".to_string());
    }
    args.push(clean_image.to_string());
    Ok(args)
}

/// Exact built-in 39-platform MCP connector catalog metadata (18 CN + 21 Global, Decision #7).
/// Strictly metadata only — contains ZERO mock payloads or secret fixtures.
pub fn builtin_mcp_platforms_catalog() -> Vec<McpPlatformCatalogItem> {
    let item = |platform_id: &str,
                region: &str,
                display_name: &str,
                transport_priority: &str,
                remote_mcp_url: Option<&str>,
                oauth_pkce_supported: bool,
                container_image: Option<&str>,
                auth_kind: &str,
                caps: &[&str]| McpPlatformCatalogItem {
        platform_id: platform_id.to_string(),
        region: region.to_string(),
        display_name: display_name.to_string(),
        transport_priority: transport_priority.to_string(),
        remote_mcp_url: remote_mcp_url.map(str::to_string),
        oauth_pkce_supported,
        container_image: container_image.map(str::to_string),
        auth_kind: auth_kind.to_string(),
        capabilities: caps.iter().map(|s| (*s).to_string()).collect(),
    };

    vec![
        // 18 China Domestic Platforms (aligned 1:1 with cloud-api curated_mcp_connectors)
        item("feishu", "cn", "飞书 (Feishu / Lark)", "official_remote_http", Some("https://open.feishu.cn/mcp"), true, None, "oauth2_pkce", &["read_docs", "send_message", "bitable_query", "calendar_events"]),
        item("dingding", "cn", "钉钉 (DingTalk)", "official_remote_http", Some("https://mcp.dingtalk.com/mcp"), true, None, "oauth2_pkce", &["send_message", "read_docs", "approval_status", "contacts_read"]),
        item("wecom", "cn", "企业微信 (WeCom)", "self_hosted_container", None, false, Some("ghcr.io/wpmmcc/mcp-wecom:1.0.0"), "app_credentials", &["send_message", "wedoc_read", "approval_list", "customer_kf"]),
        item("wechat-mp", "cn", "微信公众号/小程序 (WeChat MP)", "self_hosted_container", None, false, Some("ghcr.io/wpmmcc/mcp-wechat-mp:1.0.0"), "app_credentials", &["draft_article", "publish_notice", "user_tags", "miniprogram_stats"]),
        item("aliyun", "cn", "阿里云 (Alibaba Cloud)", "official_remote_http", Some("https://mcp.aliyun.com/mcp"), false, None, "api_key", &["ecs_describe", "oss_buckets", "rds_metrics", "dns_records"]),
        item("tencent-cloud", "cn", "腾讯云 (Tencent Cloud)", "official_remote_http", Some("https://mcp.cloud.tencent.com/mcp"), false, None, "api_key", &["cvm_list", "cos_buckets", "lighthouse_status", "cls_logs"]),
        item("huawei-cloud", "cn", "华为云 (Huawei Cloud)", "self_hosted_container", None, false, Some("ghcr.io/wpmmcc/mcp-huawei-cloud:1.0.0"), "api_key", &["ecs_list", "obs_buckets", "cce_clusters", "vpc_status"]),
        item("amap", "cn", "高德地图 (Amap)", "official_remote_http", Some("https://mcp.amap.com/mcp"), false, None, "api_key", &["geocode", "poi_search", "route_planning", "weather_query"]),
        item("baidu-maps", "cn", "百度地图 (Baidu Maps)", "official_remote_http", Some("https://mcp.map.baidu.com/mcp"), false, None, "api_key", &["geocode", "place_search", "direction_matrix", "ip_location"]),
        item("alipay", "cn", "支付宝开放平台 (Alipay)", "official_remote_http", Some("https://mcp.alipay.com/mcp"), false, None, "app_credentials", &["trade_query", "bill_download", "refund_audit", "merchant_info"]),
        item("youzan", "cn", "有赞 (Youzan)", "self_hosted_container", None, false, Some("ghcr.io/wpmmcc/mcp-youzan:1.0.0"), "bearer_token", &["orders_list", "products_sync", "member_points", "refund_query"]),
        item("kingdee", "cn", "金蝶云 (Kingdee Cloud)", "self_hosted_container", None, false, Some("ghcr.io/wpmmcc/mcp-kingdee:1.0.0"), "app_credentials", &["voucher_query", "inventory_stock", "ar_ap_ledger", "sales_orders"]),
        item("yuque", "cn", "语雀 (Yuque)", "official_remote_http", Some("https://www.yuque.com/mcp"), false, None, "bearer_token", &["repos_list", "doc_read", "doc_upsert", "search_knowledge"]),
        item("tencent-docs", "cn", "腾讯文档 (Tencent Docs)", "self_hosted_container", None, true, Some("ghcr.io/wpmmcc/mcp-tencent-docs:1.0.0"), "oauth2_pkce", &["sheet_read", "doc_search", "smartsheet_rows", "export_pdf"]),
        item("yonyou", "cn", "用友开放平台 (Yonyou YonBIP)", "self_hosted_container", None, false, Some("ghcr.io/wpmmcc/mcp-yonyou:1.0.0"), "app_credentials", &["erp_vouchers", "staff_directory", "purchase_orders", "warehouse_io"]),
        item("douyin-open", "cn", "抖音开放平台 (Douyin Open)", "self_hosted_container", None, true, Some("ghcr.io/wpmmcc/mcp-douyin-open:1.0.0"), "oauth2_pkce", &["video_analytics", "comment_list", "shop_orders", "poi_verify"]),
        item("xiaohongshu", "cn", "小红书开放平台 (Xiaohongshu)", "self_hosted_container", None, false, Some("ghcr.io/wpmmcc/mcp-xiaohongshu:1.0.0"), "app_credentials", &["notes_metrics", "ark_orders", "ad_reports", "comment_reply"]),
        item("jd-taobao-open", "cn", "京东/淘宝开放平台 (JD & Taobao Open)", "self_hosted_container", None, false, Some("ghcr.io/wpmmcc/mcp-jd-taobao-open:1.0.0"), "app_credentials", &["trade_orders", "sku_inventory", "logistics_trace", "after_sale"]),

        // 21 Global Platforms (aligned 1:1 with cloud-api curated_mcp_connectors)
        item("github", "global", "GitHub", "official_remote_http", Some("https://api.githubcopilot.com/mcp/"), true, None, "oauth2_pkce", &["repos_search", "issues_pr", "actions_runs", "code_scanning"]),
        item("gitlab", "global", "GitLab", "self_hosted_container", None, true, Some("ghcr.io/wpmmcc/mcp-gitlab:1.0.0"), "oauth2_pkce", &["merge_requests", "issues_list", "pipelines_status", "repo_files"]),
        item("slack", "global", "Slack", "official_remote_http", Some("https://mcp.slack.com/mcp"), true, None, "oauth2_pkce", &["channels_list", "post_message", "search_messages", "thread_replies"]),
        item("notion", "global", "Notion", "official_remote_http", Some("https://mcp.notion.com/mcp"), true, None, "oauth2_pkce", &["search_pages", "database_query", "page_create", "comments_list"]),
        item("google-workspace", "global", "Google Workspace", "self_hosted_container", None, true, Some("ghcr.io/wpmmcc/mcp-google-workspace:1.0.0"), "oauth2_pkce", &["gmail_search", "drive_files", "calendar_events", "sheets_read"]),
        item("microsoft-365", "global", "Microsoft 365", "self_hosted_container", None, true, Some("ghcr.io/wpmmcc/mcp-microsoft-365:1.0.0"), "oauth2_pkce", &["outlook_mail", "onedrive_files", "teams_chat", "calendar_events"]),
        item("atlassian", "global", "Atlassian (Jira & Confluence)", "official_remote_http", Some("https://mcp.atlassian.com/v1/mcp"), true, None, "oauth2_pkce", &["jira_jql", "jira_issue_update", "confluence_search", "page_read"]),
        item("linear", "global", "Linear", "official_remote_http", Some("https://mcp.linear.app/mcp"), true, None, "oauth2_pkce", &["issues_search", "issue_create", "cycles_list", "project_status"]),
        item("figma", "global", "Figma", "official_remote_http", Some("https://mcp.figma.com/mcp"), true, None, "oauth2_pkce", &["design_context", "variables_read", "components_inspect", "comments_list"]),
        item("stripe", "global", "Stripe", "official_remote_http", Some("https://mcp.stripe.com"), true, None, "oauth2_pkce", &["customers_list", "invoices_query", "payments_audit", "subscriptions"]),
        item("shopify", "global", "Shopify", "self_hosted_container", None, true, Some("ghcr.io/wpmmcc/mcp-shopify:1.0.0"), "oauth2_pkce", &["orders_query", "products_catalog", "inventory_levels", "fulfillments"]),
        item("salesforce", "global", "Salesforce", "self_hosted_container", None, true, Some("ghcr.io/wpmmcc/mcp-salesforce:1.0.0"), "oauth2_pkce", &["soql_query", "accounts_leads", "opportunities", "cases_support"]),
        item("hubspot", "global", "HubSpot", "official_remote_http", Some("https://mcp.hubspot.com"), true, None, "oauth2_pkce", &["crm_contacts", "deals_pipeline", "tickets_list", "engagements"]),
        item("airtable", "global", "Airtable", "self_hosted_container", None, true, Some("ghcr.io/wpmmcc/mcp-airtable:1.0.0"), "oauth2_pkce", &["bases_list", "records_query", "record_upsert", "schema_inspect"]),
        item("cloudflare", "global", "Cloudflare", "official_remote_http", Some("https://observability.mcp.cloudflare.com/mcp"), true, None, "oauth2_pkce", &["workers_logs", "dns_zones", "kv_namespaces", "r2_buckets"]),
        item("sentry", "global", "Sentry", "official_remote_http", Some("https://mcp.sentry.dev/mcp"), true, None, "oauth2_pkce", &["issues_list", "event_stacktrace", "releases_health", "issue_triage"]),
        item("discord", "global", "Discord", "self_hosted_container", None, false, Some("ghcr.io/wpmmcc/mcp-discord:1.0.0"), "bearer_token", &["guilds_list", "channels_read", "send_message", "threads_manage"]),
        item("telegram", "global", "Telegram", "self_hosted_container", None, false, Some("ghcr.io/wpmmcc/mcp-telegram:1.0.0"), "bearer_token", &["send_message", "updates_poll", "chat_info", "inline_reply"]),
        item("supabase", "global", "Supabase", "official_remote_http", Some("https://mcp.supabase.com/mcp"), true, None, "oauth2_pkce", &["sql_query", "migrations_list", "edge_functions", "logs_inspect"]),
        item("zendesk", "global", "Zendesk", "self_hosted_container", None, true, Some("ghcr.io/wpmmcc/mcp-zendesk:1.0.0"), "oauth2_pkce", &["tickets_search", "ticket_comment", "users_lookup", "macros_list"]),
        item("paypal", "global", "PayPal", "official_remote_http", Some("https://mcp.paypal.com/mcp"), true, None, "oauth2_pkce", &["orders_status", "invoices_list", "transactions_audit", "disputes_read"]),
    ]
}

fn secret_key_for_data_connection(platform_id: &str, app_id: &str) -> String {
    format!("dc_{}_{}", platform_id.trim(), app_id.trim())
}

impl CommandBus {
    fn simulation_mode_path(&self) -> PathBuf {
        self.profile.data_dir.join(SIMULATION_MODE_FILE)
    }

    pub fn load_simulation_mode(&self) -> Result<SimulationModeState, CommandError> {
        let path = self.simulation_mode_path();
        if !path.exists() {
            return Ok(SimulationModeState {
                enabled: false,
                mock_service_url: None,
            });
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| io_err(format!("读取模拟模式配置元数据失败: {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(io_err("拒绝读取符号链接模拟模式配置文件"));
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| io_err(format!("读取 simulation-mode.json 失败: {e}")))?;
        let parsed: PersistedSimulationMode = serde_json::from_str(&raw)
            .map_err(|e| io_err(format!("解析 simulation-mode.json 失败: {e}")))?;
        if parsed.schema_version != SIMULATION_MODE_SCHEMA_VERSION {
            return Err(io_err(format!(
                "不支持的 simulation-mode.json schema_version={}",
                parsed.schema_version
            )));
        }
        Ok(SimulationModeState {
            enabled: parsed.enabled,
            mock_service_url: parsed.mock_service_url,
        })
    }

    pub fn save_simulation_mode(
        &self,
        enabled: bool,
        mock_service_url: Option<String>,
    ) -> Result<SimulationModeState, CommandError> {
        let prev = self.load_simulation_mode().unwrap_or_default();
        let resolved_url = match mock_service_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(validate_http_or_https_url(raw, true)?),
            None => prev.mock_service_url,
        };
        if let Some(parent) = self.simulation_mode_path().parent() {
            fs::create_dir_all(parent)
                .map_err(|e| io_err(format!("创建配置目录失败: {e}")))?;
        }
        let persisted = PersistedSimulationMode {
            schema_version: SIMULATION_MODE_SCHEMA_VERSION,
            enabled,
            mock_service_url: resolved_url.clone(),
            updated_at: Utc::now().to_rfc3339(),
        };
        let bytes = serde_json::to_vec_pretty(&persisted)
            .map_err(|e| io_err(format!("序列化 simulation-mode.json 失败: {e}")))?;
        atomic_write_bytes_with_options(
            &self.simulation_mode_path(),
            &bytes,
            &AtomicWriteOptions {
                mode: Some(0o600),
                symlink_policy: SymlinkPolicy::RejectSymlink,
                ..Default::default()
            },
        )
        .map_err(|e| io_err(format!("原子写入 simulation-mode.json 失败: {e}")))?;

        Ok(SimulationModeState {
            enabled,
            mock_service_url: resolved_url,
        })
    }

    fn load_pending_pkce_map(&self) -> Result<Vec<PendingPkceTx>, CommandError> {
        let path = self.profile.data_dir.join(OAUTH_PKCE_STATE_FILE);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| io_err(format!("读取 OAuth PKCE 状态元数据失败: {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(io_err("拒绝读取符号链接 OAuth PKCE 状态文件"));
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| io_err(format!("读取 OAuth PKCE 状态失败: {e}")))?;
        if raw.trim().is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_str(&raw)
            .map_err(|e| io_err(format!("解析 OAuth PKCE 状态失败: {e}")))
    }

    fn save_pending_pkce_map(&self, items: &[PendingPkceTx]) -> Result<(), CommandError> {
        let path = self.profile.data_dir.join(OAUTH_PKCE_STATE_FILE);
        let bytes = serde_json::to_vec_pretty(items)
            .map_err(|e| io_err(format!("序列化 OAuth PKCE 状态失败: {e}")))?;
        atomic_write_bytes_with_options(
            &path,
            &bytes,
            &AtomicWriteOptions {
                mode: Some(0o600),
                symlink_policy: SymlinkPolicy::RejectSymlink,
                ..Default::default()
            },
        )
        .map_err(|e| io_err(format!("写入 OAuth PKCE 状态失败: {e}")))
    }

    fn load_data_connection_grants(&self, ws_id: &str) -> Result<Vec<DataConnectionGrantRecord>, CommandError> {
        let path = self.v2_store_dir_for_ws(ws_id)?.join(DATA_CONNECTION_GRANTS_FILE);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| io_err(format!("读取 DataConnection 授权元数据失败: {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(io_err("拒绝读取符号链接 DataConnection 授权文件"));
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| io_err(format!("读取 DataConnection 授权列表失败: {e}")))?;
        if raw.trim().is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_str(&raw)
            .map_err(|e| io_err(format!("解析 DataConnection 授权列表失败: {e}")))
    }

    fn save_data_connection_grants(
        &self,
        ws_id: &str,
        grants: &[DataConnectionGrantRecord],
    ) -> Result<(), CommandError> {
        let path = self.v2_store_dir_for_ws(ws_id)?.join(DATA_CONNECTION_GRANTS_FILE);
        let bytes = serde_json::to_vec_pretty(grants)
            .map_err(|e| io_err(format!("序列化 DataConnection 授权列表失败: {e}")))?;
        atomic_write_bytes_with_options(
            &path,
            &bytes,
            &AtomicWriteOptions {
                mode: Some(0o600),
                symlink_policy: SymlinkPolicy::RejectSymlink,
                ..Default::default()
            },
        )
        .map_err(|e| io_err(format!("写入 DataConnection 授权列表失败: {e}")))
    }

    async fn fetch_or_fallback_mcp_platforms(
        &self,
        api_base_url: Option<&str>,
    ) -> Result<(Vec<McpPlatformCatalogItem>, String), CommandError> {
        let cache_dir = self.profile.data_dir.join("official-catalog-cache");
        let cache_path = cache_dir.join(MCP_CONNECTORS_CACHE_FILE);

        let raw_base = api_base_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("WPMMCC_OFFICIAL_CLOUD_API_URL")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| OFFICIAL_CLOUD_API_BASE_URL.to_string());
        let allow_custom =
            std::env::var("WPMMCC_REGISTRY_SYNC_ALLOW_CUSTOM").ok().as_deref() == Some("1");
        if let Ok(base) = crate::validate_cloud_api_url(&raw_base, allow_custom)
            && let Ok(client) = build_http_client_for_url(&base, 3)
        {
            let url = format!("{}/v1/catalog/mcp-connectors", base.trim_end_matches('/'));
            if let Ok(resp) = client.get(&url).send().await
                && resp.status().is_success()
                && let Ok(body) = resp.json::<Value>().await
                && let Ok(items) =
                    serde_json::from_value::<Vec<McpPlatformCatalogItem>>(body["items"].clone())
                && !items.is_empty()
            {
                let _ = fs::create_dir_all(&cache_dir);
                if let Ok(bytes) = serde_json::to_vec_pretty(&items) {
                    let _ = atomic_write_bytes_with_options(
                        &cache_path,
                        &bytes,
                        &AtomicWriteOptions {
                            mode: Some(0o600),
                            symlink_policy: SymlinkPolicy::RejectSymlink,
                            ..Default::default()
                        },
                    );
                }
                return Ok((items, "cloud_api".to_string()));
            }
        }

        if cache_path.is_file()
            && let Ok(raw) = fs::read_to_string(&cache_path)
            && let Ok(items) = serde_json::from_str::<Vec<McpPlatformCatalogItem>>(&raw)
            && !items.is_empty()
        {
            return Ok((items, "cache".to_string()));
        }

        Ok((
            builtin_mcp_platforms_catalog(),
            "builtin_metadata".to_string(),
        ))
    }

    pub(crate) async fn handle_data_connection_command(
        &self,
        caller: &CallerContext,
        req: &CommandRequest,
    ) -> Result<Value, CommandError> {
        match req {
            CommandRequest::McpPlatformsCatalogList {
                api_base_url,
                region,
                query,
            } => {
                let (mut items, sync_source) = self
                    .fetch_or_fallback_mcp_platforms(api_base_url.as_deref())
                    .await?;
                if let Some(reg) = region.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    let rl = reg.to_ascii_lowercase();
                    if !matches!(rl.as_str(), "cn" | "global") {
                        return Err(bad_req(format!(
                            "不支持的平台区域过滤 `{reg}`，仅支持 cn 或 global"
                        )));
                    }
                    items.retain(|it| it.region.eq_ignore_ascii_case(&rl));
                }
                if let Some(q) = query.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    let ql = q.to_ascii_lowercase();
                    items.retain(|it| {
                        it.platform_id.to_ascii_lowercase().contains(&ql)
                            || it.display_name.to_ascii_lowercase().contains(&ql)
                            || it
                                .capabilities
                                .iter()
                                .any(|c| c.to_ascii_lowercase().contains(&ql))
                    });
                }
                let resp = McpPlatformCatalogListResponse {
                    total: items.len(),
                    items,
                    sync_source,
                };
                serde_json::to_value(resp).map_err(|e| io_err(e.to_string()))
            }

            CommandRequest::SimulationModeGet => {
                let st = self.load_simulation_mode()?;
                serde_json::to_value(st).map_err(|e| io_err(e.to_string()))
            }

            CommandRequest::SimulationModeSet {
                enabled,
                mock_service_url,
            } => {
                let st = self.save_simulation_mode(*enabled, mock_service_url.clone())?;
                serde_json::to_value(st).map_err(|e| io_err(e.to_string()))
            }

            CommandRequest::DataConnectionConnect { req } => {
                self.handle_data_connection_connect(caller, req).await
            }

            CommandRequest::DataConnectionGrant { req } => {
                self.handle_data_connection_grant(caller, req)
            }

            CommandRequest::DataConnectionInvoke {
                workspace_id,
                app_id,
                tool_name,
                arguments,
            } => {
                if matches!(tool_name.trim(), "__test__" | "test_connection") {
                    return self
                        .handle_data_connection_test(caller, workspace_id.as_deref(), app_id)
                        .await;
                }
                self.handle_data_connection_invoke(
                    caller,
                    workspace_id.as_deref(),
                    app_id,
                    tool_name,
                    arguments,
                    None,
                    None,
                )
                .await
            }

            CommandRequest::DataConnectionTest {
                workspace_id,
                connection_id,
            } => {
                self.handle_data_connection_test(caller, workspace_id.as_deref(), connection_id)
                    .await
            }

            _ => Err(io_err("unsupported data_connection command dispatch")),
        }
    }

    async fn handle_data_connection_connect(
        &self,
        caller: &CallerContext,
        req: &DataConnectionConnectReq,
    ) -> Result<Value, CommandError> {
        let mut reg = self.load_fade_registry()?;
        let ws_id = if req.workspace_id.trim().is_empty() {
            reg.active_workspace_id.clone()
        } else {
            req.workspace_id.trim().to_string()
        };

        let platform_id = req.platform_id.trim().to_ascii_lowercase();
        if platform_id.is_empty() {
            return Err(bad_req("platform_id 不能为空"));
        }
        let app_name = req.app_name.trim();
        if app_name.is_empty() {
            return Err(bad_req("app_name 不能为空"));
        }
        let transport_kind = req.transport_kind.trim().to_ascii_lowercase();
        if !matches!(
            transport_kind.as_str(),
            "official_remote_http" | "self_hosted_container" | "org_mcp_gateway"
        ) {
            return Err(bad_req(format!(
                "不支持的 transport_kind `{}`",
                req.transport_kind
            )));
        }
        let auth_mode = req.auth_mode.trim().to_ascii_lowercase();
        if !matches!(
            auth_mode.as_str(),
            "oauth2_pkce" | "bearer_token" | "api_key" | "org_gateway"
        ) {
            return Err(bad_req(format!("不支持的 auth_mode `{}`", req.auth_mode)));
        }
        let granted_scopes = req
            .granted_scopes
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| "read_only".to_string());
        if !matches!(granted_scopes.as_str(), "read_only" | "read_write") {
            return Err(bad_req("granted_scopes 仅支持 read_only 或 read_write"));
        }

        let catalog = builtin_mcp_platforms_catalog();
        let catalog_item = catalog
            .iter()
            .find(|p| p.platform_id == platform_id)
            .cloned();

        let source_scope = if transport_kind == "org_mcp_gateway" || auth_mode == "org_gateway" {
            "org_gateway".to_string()
        } else {
            "personal".to_string()
        };

        let is_org_ws = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == ws_id)
            .is_some_and(|w| w.workspace_type == FadeWorkspaceType::Organization);

        let required_action = if transport_kind == "self_hosted_container" {
            let host = req.target_host_id.as_deref().map(str::trim).unwrap_or("local");
            if host.is_empty() || host == "local" {
                FadeAction::LocalRuntimeExec
            } else {
                FadeAction::RemoteDeployStaging
            }
        } else if is_org_ws {
            // Decision #8: org members (Owner/Admin/Developer/Operator/Tester) can bind their own
            // personal `official_remote_http` DataConnections in addition to `org_mcp_gateway`,
            // without requiring `ProjectDevWrite` (personal vault secrets remain strictly isolated).
            FadeAction::McpGatewayUse
        } else {
            FadeAction::AgentExtensionInstall
        };

        if is_org_ws {
            let sync = self.sync_org_workspace_pub(&mut reg, &ws_id).await?;
            if sync["revoked"] == true {
                return Err(auth_denied("组织工作空间已撤权，禁止绑定连接"));
            }
        }
        let ws = self.check_workspace_auth(&reg, &ws_id, None, required_action, caller, false)?;

        let sim_state = self.load_simulation_mode().unwrap_or_default();

        // Phase 1 of OAuth2 PKCE (`S256`): start authorize URL & 10-min CSRF state when no code supplied
        if auth_mode == "oauth2_pkce"
            && req.oauth_code.as_deref().map(str::trim).unwrap_or("").is_empty()
            && req.token_or_secret.as_deref().map(str::trim).unwrap_or("").is_empty()
        {
            let state_tok = format!("pkce_{}", Uuid::new_v4().simple());
            let verifier = format!(
                "{}{}",
                Uuid::new_v4().simple(),
                Uuid::new_v4().simple()
            );
            let challenge = compute_s256_code_challenge(&verifier);
            let redirect_uri = "wpmmcc://oauth/callback".to_string();
            let expires_at = (Utc::now() + ChronoDuration::minutes(PKCE_TTL_MINUTES)).to_rfc3339();
            let auth_base = req
                .endpoint_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.trim_end_matches('/').to_string())
                .or_else(|| catalog_item.as_ref().and_then(|c| c.remote_mcp_url.clone()))
                .unwrap_or_else(|| format!("https://mcp.{platform_id}.example"));
            let authorize_url = format!(
                "{auth_base}/oauth/authorize?response_type=code&client_id=wpmmcc-desktop&redirect_uri={}&state={}&code_challenge={}&code_challenge_method=S256",
                urlencoding_basic(&redirect_uri),
                urlencoding_basic(&state_tok),
                urlencoding_basic(&challenge),
            );

            let mut pending = self.load_pending_pkce_map()?;
            // Prune expired PKCE states cleanly so file never grows unbounded
            let now = Utc::now();
            pending.retain(|p| {
                DateTime::parse_from_rfc3339(&p.expires_at)
                    .map(|dt| dt.with_timezone(&Utc) > now)
                    .unwrap_or(false)
            });
            pending.push(PendingPkceTx {
                state: state_tok.clone(),
                workspace_id: ws_id.clone(),
                platform_id: platform_id.clone(),
                code_verifier: verifier,
                code_challenge: challenge.clone(),
                redirect_uri: redirect_uri.clone(),
                expires_at: expires_at.clone(),
            });
            self.save_pending_pkce_map(&pending)?;

            let pkce_start = OAuthPkceStartResp {
                state: state_tok,
                code_challenge: challenge,
                code_challenge_method: "S256".to_string(),
                authorize_url,
                redirect_uri,
                expires_at,
            };
            return Ok(json!({
                "status": "awaiting_oauth_callback",
                "workspace_id": ws_id,
                "platform_id": platform_id,
                "pkce_start": pkce_start,
            }));
        }

        // Complete OAuth2 PKCE (`S256`) if oauth_code or oauth_state provided
        let mut resolved_secret: Option<String> = req
            .token_or_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        if auth_mode == "oauth2_pkce"
            && (resolved_secret.is_none()
                || req.oauth_code.as_deref().map(str::trim).is_some_and(|s| !s.is_empty())
                || req.oauth_state.as_deref().map(str::trim).is_some_and(|s| !s.is_empty()))
        {
            let code = req
                .oauth_code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| bad_req("完成 OAuth2 PKCE 授权需要 oauth_code"))?;
            let state_param = req
                .oauth_state
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| bad_req("完成 OAuth2 PKCE 授权必须校验 CSRF state 参数"))?;

            let mut pending = self.load_pending_pkce_map()?;
            let idx = pending
                .iter()
                .position(|p| p.state == state_param && p.workspace_id == ws_id && p.platform_id == platform_id)
                .ok_or_else(|| auth_denied("OAuth2 CSRF state 无效或已被消费，已拦截回调重放"))?;
            let tx = pending.remove(idx);
            self.save_pending_pkce_map(&pending)?;

            let exp = DateTime::parse_from_rfc3339(&tx.expires_at)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|_| auth_denied("OAuth2 PKCE 状态过期时间戳损坏"))?;
            if exp <= Utc::now() {
                return Err(auth_denied("OAuth2 PKCE 授权状态已超过 10 分钟有效期，请重新发起连接"));
            }
            if let Some(supplied_verifier) = req
                .oauth_code_verifier
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && compute_s256_code_challenge(supplied_verifier) != tx.code_challenge
            {
                return Err(auth_denied("OAuth2 PKCE code_verifier 与 S256 challenge 不匹配"));
            }

            // Exchange code at remote OAuth token endpoint; in non-simulation mode fail closed if exchange fails.
            if resolved_secret.is_none() {
                let token_endpoint = req
                    .endpoint_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        catalog_item
                            .as_ref()
                            .and_then(|c| c.remote_mcp_url.as_deref())
                    })
                    .map(|ep| format!("{}/oauth/token", ep.trim_end_matches('/')));

                if let Some(tok_url) = token_endpoint {
                    let client = build_http_client_for_url(&tok_url, 6)?;
                    match client
                        .post(&tok_url)
                        .json(&json!({
                            "grant_type": "authorization_code",
                            "code": code,
                            "redirect_uri": tx.redirect_uri,
                            "code_verifier": req.oauth_code_verifier.as_deref().unwrap_or(&tx.code_verifier),
                        }))
                        .send()
                        .await
                    {
                        Ok(resp) if resp.status().is_success() => {
                            let body = resp.json::<Value>().await.unwrap_or(Value::Null);
                            if let Some(tok) = body["access_token"]
                                .as_str()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                resolved_secret = Some(tok.to_string());
                            } else if !sim_state.enabled {
                                return Err(CommandError {
                                    code: ErrorCode::RemoteAuthFailed,
                                    message: "OAuth2 PKCE 令牌交换响应未包含有效 access_token".into(),
                                    hint: "请重新发起 OAuth2 授权并确认平台权限配置。".into(),
                                    retryable: false,
                                });
                            }
                        }
                        Ok(resp) if !sim_state.enabled => {
                            return Err(CommandError {
                                code: ErrorCode::RemoteAuthFailed,
                                message: format!(
                                    "OAuth2 PKCE 令牌交换被拒绝 HTTP {}",
                                    resp.status().as_u16()
                                ),
                                hint: "请确认授权码与 code_verifier 有效并重新登录授权。".into(),
                                retryable: false,
                            });
                        }
                        Err(e) if !sim_state.enabled => {
                            return Err(CommandError {
                                code: ErrorCode::EnvUnavailable,
                                message: format!("无法访问 OAuth2 令牌交换端点 ({tok_url}): {e}"),
                                hint: "请检查网络连通性，或开启模拟模式进行离线仿真。".into(),
                                retryable: true,
                            });
                        }
                        _ => {}
                    }
                } else if !sim_state.enabled {
                    return Err(CommandError {
                        code: ErrorCode::InvalidParams,
                        message: "非模拟模式下完成 OAuth2 PKCE 需要有效 token_or_secret 或可交换的 OAuth 端点".into(),
                        hint: "请提供完整 endpoint_url 以执行 /oauth/token 交换。".into(),
                        retryable: false,
                    });
                }

                if resolved_secret.is_none() && sim_state.enabled {
                    resolved_secret = Some(format!("oauth_pkce_sim_{code}"));
                }
            }
        }

        // Validate endpoint URL & container settings
        let mut endpoint_url: Option<String> = match req
            .endpoint_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(ep) => Some(validate_http_or_https_url(ep, false)?),
            None => catalog_item.as_ref().and_then(|c| c.remote_mcp_url.clone()),
        };

        let mut container_id: Option<String> = None;
        if transport_kind == "self_hosted_container" {
            let image = req
                .container_image
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| catalog_item.as_ref().and_then(|c| c.container_image.clone()))
                .ok_or_else(|| bad_req("自部署 MCP 容器需要指定锁定版本的 container_image"))?;
            let host_port: u16 = 18700 + (Uuid::new_v4().as_u128() % 1000) as u16;
            let ctr_slug = format!("mcp-{platform_id}-{}", &Uuid::new_v4().simple().to_string()[..6]);
            let docker_args = build_self_hosted_mcp_docker_args(
                &ctr_slug,
                &image,
                host_port,
                8080,
                std::env::consts::OS,
            )?;

            // Attempt local container launch via docker if available; otherwise bind explicit endpoint_url or simulation mode
            if let Ok(docker_bin) = which_docker_binary() {
                let out = tokio::process::Command::new(&docker_bin)
                    .args(&docker_args)
                    .output()
                    .await;
                if let Ok(res) = out
                    && res.status.success()
                {
                    let eid = String::from_utf8_lossy(&res.stdout).trim().to_string();
                    container_id = Some(if eid.is_empty() { ctr_slug.clone() } else { eid });
                    if endpoint_url.is_none() {
                        endpoint_url = Some(format!("http://127.0.0.1:{host_port}/mcp"));
                    }
                }
            }
            if container_id.is_none() && endpoint_url.is_none() && !sim_state.enabled {
                return Err(CommandError {
                    code: ErrorCode::EnvUnavailable,
                    message: format!("未检测到可用的本机 Docker/Podman 运行时以拉起 `{image}`，且未提供自定义 endpoint_url"),
                    hint: "请先安装并启动 Docker，或提供已部署服务的 endpoint_url / 开启模拟模式。".into(),
                    retryable: true,
                });
            }
            if container_id.is_none() {
                container_id = Some(ctr_slug);
            }
        }

        let org_connection_id = if source_scope == "org_gateway" {
            let cid = req
                .org_connection_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| bad_req("连接组织 MCP 网关必须指定 org_connection_id"))?
                .to_string();
            if ws.workspace_type != FadeWorkspaceType::Organization {
                return Err(auth_denied("仅组织工作空间可绑定 org_mcp_gateway 连接"));
            }
            Some(cid)
        } else {
            None
        };

        if source_scope == "personal" && resolved_secret.is_none() && !sim_state.enabled {
            return Err(bad_req("个人 DataConnection 需要提供 token_or_secret 或完成 OAuth2 授权"));
        }

        let app_id = format!("fapp_{}", &Uuid::new_v4().simple().to_string()[..10]);
        let credential_ref = if let Some(mut secret) = resolved_secret {
            let ref_key = secret_key_for_data_connection(&platform_id, &app_id);
            self.effective_secrets()
                .set("__data_connections__", &ws_id, &ref_key, &secret)
                .map_err(pm_err_to_cmd_err)?;
            wipe_str(&mut secret);
            Some(ref_key)
        } else {
            None
        };

        let mut part = self.load_workspace_partition(&ws_id)?;
        let now = Utc::now().to_rfc3339();
        let owner_id = ws
            .organization_id
            .clone()
            .unwrap_or_else(|| "local_personal".into());
        let created_by = ws
            .active_member_id
            .clone()
            .unwrap_or_else(|| "local_personal".into());

        let spec = AppDataConnectionSpec {
            platform_id: platform_id.clone(),
            transport_kind: transport_kind.clone(),
            credential_ref: credential_ref.clone(),
            auth_mode: auth_mode.clone(),
            granted_scopes: granted_scopes.clone(),
            source_scope: source_scope.clone(),
            endpoint_url: endpoint_url.clone(),
            container_id: container_id.clone(),
            org_connection_id: org_connection_id.clone(),
        };

        let caps = catalog_item
            .as_ref()
            .map(|c| c.capabilities.clone())
            .unwrap_or_else(|| vec!["tools/list".into(), "tools/call".into()]);

        let node_desc = WorkflowNodeDescriptor {
            app_id: app_id.clone(),
            app_type: FadeAppType::DataConnection,
            input_schema: json!({
                "type": "object",
                "required": ["tool_name"],
                "properties": {
                    "tool_name": {
                        "type": "string",
                        "description": format!("MCP tool name for {platform_id} (caps: {})", caps.join(","))
                    },
                    "arguments": { "type": "object", "default": {} }
                }
            }),
            output_schema: json!({
                "type": "object",
                "properties": {
                    "ok": { "type": "boolean" },
                    "result": { "type": "object" }
                }
            }),
            invocation_kind: "mcp_tool_call".to_string(),
            entrypoint: endpoint_url.clone(),
        };

        let app = FadeApplication {
            envelope: FadeAssetEnvelope {
                workspace_id: ws.workspace_id.clone(),
                workspace_type: ws.workspace_type,
                organization_id: ws.organization_id.clone(),
                asset_type: FadeAssetType::Application,
                asset_id: app_id.clone(),
                display_name: app_name.to_string(),
                owner_id,
                created_by,
                policy_version: ws.policy_version,
                host_id: req.target_host_id.clone(),
                remote_only: req
                    .target_host_id
                    .as_deref()
                    .is_some_and(|h| !h.trim().is_empty() && h.trim() != "local"),
                export_allowed: ws.workspace_type == FadeWorkspaceType::Personal,
                created_at: now.clone(),
                updated_at: now,
            },
            app_id: app_id.clone(),
            name: app_name.to_string(),
            app_type: FadeAppType::DataConnection,
            origin_kind: "data_connection".to_string(),
            source_template_id: None,
            source_project_id: None,
            source_project_root_path: None,
            source_archive_path: None,
            has_source_code: false,
            license_spdx: "Proprietary-Internal".to_string(),
            license_allows_modification: true,
            active_release_id: None,
            shortcut_spec: None,
            data_connection_spec: Some(spec),
            workflow_node_capable: true,
            workflow_node_descriptor: Some(node_desc.clone()),
        };

        part.applications.push(app.clone());
        self.save_workspace_partition(&ws_id, &part)?;

        Ok(json!({
            "status": "connected",
            "workspace_id": ws_id,
            "application": app,
            "workflow_node_descriptor": node_desc,
            "credential_vault_stored": credential_ref.is_some(),
        }))
    }

    fn handle_data_connection_grant(
        &self,
        caller: &CallerContext,
        req: &DataConnectionGrantReq,
    ) -> Result<Value, CommandError> {
        let reg = self.load_fade_registry()?;
        let ws_id = if req.workspace_id.trim().is_empty() {
            reg.active_workspace_id.clone()
        } else {
            req.workspace_id.trim().to_string()
        };
        let is_org_ws = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == ws_id)
            .is_some_and(|w| w.workspace_type == FadeWorkspaceType::Organization);
        let grant_action = if is_org_ws {
            FadeAction::McpGatewayUse
        } else {
            FadeAction::AgentExtensionInstall
        };
        self.check_workspace_auth(&reg, &ws_id, None, grant_action, caller, false)?;

        let part = self.load_workspace_partition(&ws_id)?;
        let app = part
            .applications
            .iter()
            .find(|a| a.app_id == req.app_id.trim() && a.app_type == FadeAppType::DataConnection)
            .ok_or_else(|| bad_req(format!("工作空间中未找到 DataConnection 应用 `{}`", req.app_id)))?;
        let spec = app
            .data_connection_spec
            .as_ref()
            .ok_or_else(|| io_err("DataConnection 应用缺少 data_connection_spec"))?;

        let subject_type = req.subject_type.trim().to_ascii_lowercase();
        if !matches!(subject_type.as_str(), "agent" | "project" | "workflow") {
            return Err(bad_req("subject_type 仅支持 agent、project 或 workflow"));
        }
        let subject_id = req.subject_id.trim().to_string();
        if subject_id.is_empty() {
            return Err(bad_req("subject_id 不能为空"));
        }
        let access_mode = req.access_mode.trim().to_ascii_lowercase();
        if !matches!(access_mode.as_str(), "read_only" | "read_write") {
            return Err(bad_req("access_mode 仅支持 read_only 或 read_write"));
        }
        if spec.granted_scopes == "read_only" && access_mode == "read_write" {
            return Err(auth_denied(
                "连接本身仅具备 read_only 范围，不能向下游主体授出 read_write 权限",
            ));
        }

        let mut allowed_tools: Vec<String> = req
            .allowed_tools
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        allowed_tools.sort();
        allowed_tools.dedup();

        let now = Utc::now().to_rfc3339();
        let mut grants = self.load_data_connection_grants(&ws_id)?;
        let record = if let Some(existing) = grants.iter_mut().find(|g| {
            g.app_id == app.app_id
                && g.subject_type == subject_type
                && g.subject_id == subject_id
        }) {
            existing.access_mode = access_mode;
            existing.allowed_tools = allowed_tools;
            existing.updated_at = now;
            existing.clone()
        } else {
            let g = DataConnectionGrantRecord {
                grant_id: format!("dcg_{}", &Uuid::new_v4().simple().to_string()[..10]),
                workspace_id: ws_id.clone(),
                app_id: app.app_id.clone(),
                subject_type,
                subject_id,
                access_mode,
                allowed_tools,
                updated_at: now,
            };
            grants.push(g.clone());
            g
        };

        self.save_data_connection_grants(&ws_id, &grants)?;
        Ok(json!({
            "ok": true,
            "workspace_id": ws_id,
            "grant": record,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_data_connection_invoke(
        &self,
        caller: &CallerContext,
        workspace_id: Option<&str>,
        app_id: &str,
        tool_name: &str,
        arguments: &Value,
        caller_subject_type: Option<&str>,
        caller_subject_id: Option<&str>,
    ) -> Result<Value, CommandError> {
        let tool_clean = tool_name.trim();
        if tool_clean.is_empty() {
            return Err(bad_req("tool_name 不能为空"));
        }

        let mut reg = self.load_fade_registry()?;
        let ws_id = workspace_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| reg.active_workspace_id.clone());

        let is_org_ws = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == ws_id)
            .is_some_and(|w| w.workspace_type == FadeWorkspaceType::Organization);
        if is_org_ws {
            let sync = self.sync_org_workspace_pub(&mut reg, &ws_id).await?;
            if sync["revoked"] == true {
                return Err(auth_denied("组织工作空间已撤权，禁止调用 DataConnection"));
            }
        }

        let part = self.load_workspace_partition(&ws_id)?;
        let app = part
            .applications
            .iter()
            .find(|a| a.app_id == app_id.trim() && a.app_type == FadeAppType::DataConnection)
            .cloned()
            .ok_or_else(|| bad_req(format!("工作空间中未找到 DataConnection 应用 `{app_id}`")))?;
        let spec = app
            .data_connection_spec
            .as_ref()
            .ok_or_else(|| io_err("DataConnection 应用缺少 data_connection_spec"))?
            .clone();

        let needed_action = if spec.source_scope == "org_gateway" || is_org_ws {
            FadeAction::McpGatewayUse
        } else {
            FadeAction::AgentUse
        };
        let ws = self.check_workspace_auth(&reg, &ws_id, None, needed_action, caller, false)?;

        let call_mode = classify_tool_access_mode(tool_clean);
        let mut effective_mode = spec.granted_scopes.clone();

        // When invoked on behalf of a granted Agent/Project/Workflow subject, enforce DataConnectionGrant
        if let (Some(stype), Some(sid)) = (
            caller_subject_type.map(str::trim).filter(|s| !s.is_empty()),
            caller_subject_id.map(str::trim).filter(|s| !s.is_empty()),
        ) {
            let grants = self.load_data_connection_grants(&ws_id)?;
            let grant = grants
                .iter()
                .find(|g| {
                    g.app_id == app.app_id
                        && g.subject_type.eq_ignore_ascii_case(stype)
                        && g.subject_id == sid
                })
                .ok_or_else(|| {
                    auth_denied(format!(
                        "主体 `{stype}:{sid}` 未获得 DataConnection `{}` 的访问授权",
                        app.app_id
                    ))
                })?;
            if !tool_allowed_by_list(&grant.allowed_tools, tool_clean) {
                return Err(auth_denied(format!(
                    "工具 `{tool_clean}` 不在主体 `{stype}:{sid}` 的授权工具白名单内"
                )));
            }
            if grant.access_mode == "read_only" {
                effective_mode = "read_only".to_string();
            }
        } else if let CallerContext::AgentMcp { session_id, .. } = caller {
            let grants = self.load_data_connection_grants(&ws_id)?;
            let agent_grants: Vec<_> = grants
                .into_iter()
                .filter(|g| g.app_id == app.app_id && g.subject_type.eq_ignore_ascii_case("agent"))
                .collect();
            if !agent_grants.is_empty() {
                let agent_prefix = session_id.split('-').next().unwrap_or(session_id.as_str());
                let matched = agent_grants
                    .into_iter()
                    .find(|g| g.subject_id.eq_ignore_ascii_case(agent_prefix) || g.subject_id == "*")
                    .ok_or_else(|| {
                        auth_denied(format!(
                            "Agent `{agent_prefix}` 未获得 DataConnection `{}` 的访问授权",
                            app.app_id
                        ))
                    })?;
                if !tool_allowed_by_list(&matched.allowed_tools, tool_clean) {
                    return Err(auth_denied(format!(
                        "工具 `{tool_clean}` 不在 Agent `{agent_prefix}` 的授权工具白名单内"
                    )));
                }
                if matched.access_mode == "read_only" {
                    effective_mode = "read_only".to_string();
                }
            }
        }

        if call_mode == "read_write" && effective_mode != "read_write" {
            return Err(auth_denied(format!(
                "当前连接/授权仅允许只读模式 (read_only)，已拒绝写操作工具 `{tool_clean}`"
            )));
        }

        let rpc_payload = json!({
            "jsonrpc": "2.0",
            "id": Uuid::new_v4().simple().to_string(),
            "method": "tools/call",
            "params": {
                "name": tool_clean,
                "arguments": if arguments.is_null() { json!({}) } else { arguments.clone() },
            }
        });

        let sim_state = self.load_simulation_mode().unwrap_or_default();

        if spec.source_scope == "org_gateway" {
            let org_base = ws
                .org_server_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| auth_denied("组织工作空间缺少 org_server_url"))?
                .trim_end_matches('/');
            let conn_id = spec
                .org_connection_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| io_err("org_gateway DataConnection 缺少 org_connection_id"))?;
            let org_tok = reg
                .org_tokens
                .get(&ws_id)
                .cloned()
                .ok_or_else(|| auth_denied("缺少组织成员会话令牌，请重新连接组织工作空间"))?;

            let url = format!("{org_base}/v1/org/mcp-gateway/{conn_id}/rpc");
            let client = build_http_client_for_url(&url, 20)?;
            let resp = client
                .post(&url)
                .bearer_auth(&org_tok)
                .json(&rpc_payload)
                .send()
                .await
                .map_err(|e| CommandError {
                    code: ErrorCode::EnvUnavailable,
                    message: format!("调用组织 MCP 网关失败: {e}"),
                    hint: "请确认 org-server 服务可达。".into(),
                    retryable: true,
                })?;

            let status = resp.status();
            let raw_text = resp.text().await.unwrap_or_default();
            let scrubbed_raw = scrub_text_with_literals(&raw_text, &[org_tok]);
            if !status.is_success() {
                let code = if status == reqwest::StatusCode::FORBIDDEN {
                    ErrorCode::AuthScopeViolation
                } else {
                    ErrorCode::EnvUnavailable
                };
                return Err(CommandError {
                    code,
                    message: format!("组织 MCP 网关拒绝或失败 HTTP {}: {}", status.as_u16(), scrubbed_raw),
                    hint: "请检查组织成员 MCP 授权状态与只读/读写策略。".into(),
                    retryable: status.is_server_error(),
                });
            }
            let body: Value = serde_json::from_str(&scrubbed_raw)
                .unwrap_or_else(|_| json!({ "result": { "raw": scrubbed_raw } }));
            let result_val = body.get("result").cloned().unwrap_or(body);
            let out = DataConnectionInvokeResult {
                ok: true,
                app_id: app.app_id,
                platform_id: spec.platform_id,
                tool_name: tool_clean.to_string(),
                access_mode: call_mode.to_string(),
                source_scope: "org_gateway".to_string(),
                simulated: false,
                result: result_val,
            };
            return serde_json::to_value(out).map_err(|e| io_err(e.to_string()));
        }

        // Personal connection: route via Simulation Mode (`mock_service_url`) OR live endpoint
        let (target_url, simulated) = if sim_state.enabled {
            let mock_base = sim_state
                .mock_service_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    bad_req("已开启模拟模式 (simulation_mode=true)，但尚未配置 mock_service_url")
                })?;
            (
                format!("{}/mcp/{}", mock_base.trim_end_matches('/'), spec.platform_id),
                true,
            )
        } else {
            let ep = spec
                .endpoint_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| bad_req("该 DataConnection 缺少可访问的 MCP endpoint_url"))?;
            (ep.to_string(), false)
        };

        let mut secret_literals = Vec::new();
        let mut secret_opt: Option<String> = None;
        if let Some(ref cred_ref) = spec.credential_ref
            && let Ok(Some(sec)) = self
                .effective_secrets()
                .get("__data_connections__", &ws_id, cred_ref)
            && !sec.trim().is_empty()
        {
            secret_literals.push(sec.clone());
            secret_opt = Some(sec);
        }

        let client = build_http_client_for_url(&target_url, 20)?;
        let mut http_req = client.post(&target_url).json(&rpc_payload);
        if simulated {
            http_req = http_req.header("x-wpmmcc-simulation", "1");
        }
        if let Some(ref sec) = secret_opt {
            if spec.auth_mode == "api_key" {
                http_req = http_req.header("x-api-key", sec.as_str());
            } else {
                http_req = http_req.bearer_auth(sec);
            }
        }

        let resp_res = http_req.send().await;
        if let Some(mut s) = secret_opt {
            wipe_str(&mut s);
        }

        let resp = match resp_res {
            Ok(r) => r,
            Err(e) => {
                let msg = scrub_text_with_literals(&e.to_string(), &secret_literals);
                for s in &mut secret_literals {
                    wipe_str(s);
                }
                return Err(CommandError {
                    code: ErrorCode::EnvUnavailable,
                    message: format!("调用 MCP 平台 `{}` 失败: {msg}", spec.platform_id),
                    hint: "请检查网络连通性或模拟服务状态。".into(),
                    retryable: true,
                });
            }
        };

        let status = resp.status();
        let raw_text = resp.text().await.unwrap_or_default();
        let scrubbed_text = scrub_text_with_literals(&raw_text, &secret_literals);
        let parsed = serde_json::from_str::<Value>(&raw_text)
            .ok()
            .map(|v| scrub_value_with_literals(v, &secret_literals));
        for s in &mut secret_literals {
            wipe_str(s);
        }

        if !status.is_success() {
            return Err(CommandError {
                code: ErrorCode::EnvUnavailable,
                message: format!(
                    "MCP 平台 `{}` 返回 HTTP {}: {}",
                    spec.platform_id,
                    status.as_u16(),
                    scrubbed_text
                ),
                hint: "请检查平台凭据有效性及请求参数。".into(),
                retryable: status.is_server_error(),
            });
        }

        let body = parsed.unwrap_or_else(|| json!({ "result": { "raw": scrubbed_text } }));
        let result_val = body.get("result").cloned().unwrap_or(body);
        let out = DataConnectionInvokeResult {
            ok: true,
            app_id: app.app_id,
            platform_id: spec.platform_id,
            tool_name: tool_clean.to_string(),
            access_mode: call_mode.to_string(),
            source_scope: "personal".to_string(),
            simulated,
            result: result_val,
        };
        serde_json::to_value(out).map_err(|e| io_err(e.to_string()))
    }

    /// C-05: Real probe for `DataConnectionTest` (`data_connection.test`) across:
    /// - Org MCP Gateway (`POST {org_url}/v1/org/mcp-gateway/{conn_id}/rpc` `tools/list`)
    /// - Personal Remote HTTP MCP (`POST {endpoint_url}` `tools/list` with Vault Bearer / API key)
    /// - Self-Hosted MCP Container (Docker/Podman running state + HTTP probe)
    async fn handle_data_connection_test(
        &self,
        caller: &CallerContext,
        workspace_id: Option<&str>,
        connection_id: &str,
    ) -> Result<Value, CommandError> {
        let cid_clean = connection_id.trim();
        if cid_clean.is_empty() {
            return Err(bad_req("connection_id 不能为空"));
        }
        let mut reg = self.load_fade_registry()?;
        let ws_id = workspace_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| reg.active_workspace_id.clone());

        let is_org_ws = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == ws_id)
            .is_some_and(|w| w.workspace_type == FadeWorkspaceType::Organization);
        if is_org_ws {
            let sync = self.sync_org_workspace_pub(&mut reg, &ws_id).await?;
            if sync["revoked"] == true {
                return Err(auth_denied("组织工作空间已撤权，禁止探测 DataConnection"));
            }
        }

        let part = self.load_workspace_partition(&ws_id)?;
        let app = part
            .applications
            .iter()
            .find(|a| {
                a.app_type == FadeAppType::DataConnection
                    && (a.app_id == cid_clean
                        || a.name == cid_clean
                        || a.data_connection_spec
                            .as_ref()
                            .and_then(|s| s.org_connection_id.as_deref())
                            == Some(cid_clean))
            })
            .cloned()
            .ok_or_else(|| bad_req(format!("工作空间中未找到 DataConnection `{cid_clean}`")))?;
        let spec = app
            .data_connection_spec
            .as_ref()
            .ok_or_else(|| io_err("DataConnection 应用缺少 data_connection_spec"))?
            .clone();

        let needed_action = if spec.source_scope == "org_gateway" || is_org_ws {
            FadeAction::McpGatewayUse
        } else {
            FadeAction::ProjectReadMeta
        };
        let ws = self.check_workspace_auth(&reg, &ws_id, None, needed_action, caller, false)?;
        let sim_state = self.load_simulation_mode().unwrap_or_default();
        let started = std::time::Instant::now();

        let rpc_probe = json!({
            "jsonrpc": "2.0",
            "id": format!("probe_{}", &Uuid::new_v4().simple().to_string()[..8]),
            "method": "tools/list",
            "params": {}
        });

        let extract_tools_count = |body: &Value| -> Option<u32> {
            body.get("result")
                .and_then(|r| r.get("tools"))
                .or_else(|| body.get("tools"))
                .and_then(Value::as_array)
                .and_then(|arr| u32::try_from(arr.len()).ok())
        };

        // 1) Org MCP Gateway probe
        if spec.source_scope == "org_gateway" {
            let org_base = ws
                .org_server_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| auth_denied("组织工作空间缺少 org_server_url"))?
                .trim_end_matches('/');
            let org_cid = spec
                .org_connection_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| io_err("org_gateway DataConnection 缺少 org_connection_id"))?;
            let org_tok = reg
                .org_tokens
                .get(&ws_id)
                .cloned()
                .ok_or_else(|| auth_denied("缺少组织成员会话令牌"))?;
            let url = format!("{org_base}/v1/org/mcp-gateway/{org_cid}/rpc");
            let client = build_http_client_for_url(&url, 10)?;
            let res = match client
                .post(&url)
                .bearer_auth(&org_tok)
                .json(&rpc_probe)
                .send()
                .await
            {
                Ok(resp) => {
                    let latency = started.elapsed().as_millis() as u64;
                    let st = resp.status();
                    let raw = resp.text().await.unwrap_or_default();
                    let scrubbed = scrub_text_with_literals(&raw, &[org_tok]);
                    let parsed = serde_json::from_str::<Value>(&scrubbed).ok();
                    let tools_count = parsed.as_ref().and_then(extract_tools_count);
                    if st.is_success() {
                        DataConnectionTestResult {
                            ok: true,
                            connection_id: app.app_id,
                            platform_id: spec.platform_id,
                            transport_kind: spec.transport_kind,
                            source_scope: spec.source_scope,
                            status: "healthy".to_string(),
                            latency_ms: latency,
                            detail: format!("Org MCP Gateway `{org_cid}` probe HTTP {}", st.as_u16()),
                            tools_count,
                        }
                    } else {
                        DataConnectionTestResult {
                            ok: false,
                            connection_id: app.app_id,
                            platform_id: spec.platform_id,
                            transport_kind: spec.transport_kind,
                            source_scope: spec.source_scope,
                            status: "unhealthy".to_string(),
                            latency_ms: latency,
                            detail: format!("Org MCP Gateway HTTP {}: {}", st.as_u16(), scrubbed),
                            tools_count: None,
                        }
                    }
                }
                Err(e) => DataConnectionTestResult {
                    ok: false,
                    connection_id: app.app_id,
                    platform_id: spec.platform_id,
                    transport_kind: spec.transport_kind,
                    source_scope: spec.source_scope,
                    status: "unreachable".to_string(),
                    latency_ms: started.elapsed().as_millis() as u64,
                    detail: format!("无法连接组织 MCP 网关: {e}"),
                    tools_count: None,
                },
            };
            return serde_json::to_value(res).map_err(|e| io_err(e.to_string()));
        }

        // 2) Self-hosted MCP container health check
        let mut container_running: Option<bool> = None;
        if spec.transport_kind == "self_hosted_container"
            && let Some(ref ctr_id) = spec.container_id
            && !ctr_id.trim().is_empty()
            && let Ok(docker_bin) = which_docker_binary()
            && let Ok(out) = tokio::process::Command::new(&docker_bin)
                .args(["inspect", "--format", "{{.State.Running}}", ctr_id.trim()])
                .output()
                .await
            && out.status.success()
        {
            container_running = Some(String::from_utf8_lossy(&out.stdout).trim() == "true");
        }

        let target_url_opt = if sim_state.enabled
            && let Some(ref mock_base) = sim_state.mock_service_url
            && !mock_base.trim().is_empty()
        {
            Some((
                format!("{}/mcp/{}", mock_base.trim_end_matches('/'), spec.platform_id),
                true,
            ))
        } else {
            spec.endpoint_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|u| (u.to_string(), false))
        };

        if let Some((target_url, simulated)) = target_url_opt {
            let mut secret_literals = Vec::new();
            let mut secret_opt: Option<String> = None;
            if let Some(ref cred_ref) = spec.credential_ref
                && let Ok(Some(sec)) = self
                    .effective_secrets()
                    .get("__data_connections__", &ws_id, cred_ref)
                && !sec.trim().is_empty()
            {
                secret_literals.push(sec.clone());
                secret_opt = Some(sec);
            }
            let client = build_http_client_for_url(&target_url, 10)?;
            let mut http_req = client.post(&target_url).json(&rpc_probe);
            if simulated {
                http_req = http_req.header("x-wpmmcc-simulation", "1");
            }
            if let Some(ref sec) = secret_opt {
                if spec.auth_mode == "api_key" {
                    http_req = http_req.header("x-api-key", sec.as_str());
                } else {
                    http_req = http_req.bearer_auth(sec);
                }
            }
            let resp_res = http_req.send().await;
            if let Some(mut s) = secret_opt {
                wipe_str(&mut s);
            }
            let latency = started.elapsed().as_millis() as u64;
            let res = match resp_res {
                Ok(resp) => {
                    let st = resp.status();
                    let raw = resp.text().await.unwrap_or_default();
                    let scrubbed = scrub_text_with_literals(&raw, &secret_literals);
                    let parsed = serde_json::from_str::<Value>(&scrubbed).ok();
                    let tools_count = parsed.as_ref().and_then(extract_tools_count);
                    if st.is_success() {
                        DataConnectionTestResult {
                            ok: true,
                            connection_id: app.app_id,
                            platform_id: spec.platform_id,
                            transport_kind: spec.transport_kind,
                            source_scope: spec.source_scope,
                            status: if simulated {
                                "healthy_simulated".to_string()
                            } else {
                                "healthy".to_string()
                            },
                            latency_ms: latency,
                            detail: format!("MCP endpoint probe HTTP {}", st.as_u16()),
                            tools_count,
                        }
                    } else {
                        DataConnectionTestResult {
                            ok: false,
                            connection_id: app.app_id,
                            platform_id: spec.platform_id,
                            transport_kind: spec.transport_kind,
                            source_scope: spec.source_scope,
                            status: "unhealthy".to_string(),
                            latency_ms: latency,
                            detail: format!("MCP endpoint HTTP {}: {}", st.as_u16(), scrubbed),
                            tools_count: None,
                        }
                    }
                }
                Err(e) => {
                    let msg = scrub_text_with_literals(&e.to_string(), &secret_literals);
                    DataConnectionTestResult {
                        ok: false,
                        connection_id: app.app_id,
                        platform_id: spec.platform_id,
                        transport_kind: spec.transport_kind,
                        source_scope: spec.source_scope,
                        status: "unreachable".to_string(),
                        latency_ms: latency,
                        detail: format!("MCP endpoint unreachable: {msg}"),
                        tools_count: None,
                    }
                }
            };
            for s in &mut secret_literals {
                wipe_str(s);
            }
            return serde_json::to_value(res).map_err(|e| io_err(e.to_string()));
        }

        // Container-only result when no HTTP endpoint_url is attached
        let latency = started.elapsed().as_millis() as u64;
        let res = match container_running {
            Some(true) => DataConnectionTestResult {
                ok: true,
                connection_id: app.app_id,
                platform_id: spec.platform_id,
                transport_kind: spec.transport_kind,
                source_scope: spec.source_scope,
                status: "healthy".to_string(),
                latency_ms: latency,
                detail: "Self-hosted MCP container is running".to_string(),
                tools_count: None,
            },
            Some(false) => DataConnectionTestResult {
                ok: false,
                connection_id: app.app_id,
                platform_id: spec.platform_id,
                transport_kind: spec.transport_kind,
                source_scope: spec.source_scope,
                status: "stopped".to_string(),
                latency_ms: latency,
                detail: "Self-hosted MCP container is not running".to_string(),
                tools_count: None,
            },
            None if sim_state.enabled => DataConnectionTestResult {
                ok: true,
                connection_id: app.app_id,
                platform_id: spec.platform_id,
                transport_kind: spec.transport_kind,
                source_scope: spec.source_scope,
                status: "healthy_simulated".to_string(),
                latency_ms: latency,
                detail: "Simulation mode active".to_string(),
                tools_count: Some(0),
            },
            None => DataConnectionTestResult {
                ok: false,
                connection_id: app.app_id,
                platform_id: spec.platform_id,
                transport_kind: spec.transport_kind,
                source_scope: spec.source_scope,
                status: "unavailable".to_string(),
                latency_ms: latency,
                detail: "No reachable MCP endpoint or running container runtime".to_string(),
                tools_count: None,
            },
        };
        serde_json::to_value(res).map_err(|e| io_err(e.to_string()))
    }
}

fn urlencoding_basic(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() * 2);
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn which_docker_binary() -> Result<String, ()> {
    for cand in ["docker", "podman"] {
        if std::process::Command::new(cand)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return Ok(cand.to_string());
        }
    }
    Err(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, http::StatusCode, routing::post};
    use std::collections::BTreeSet;
    use tokio::net::TcpListener;
    use wpmmcc_protocol::{DataConnectionConnectReq, SimulationModeState};

    fn test_bus(prefix: &str) -> (CommandBus, PathBuf) {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &dir,
            Some(prefix),
        ));
        (bus, dir)
    }

    #[test]
    fn builtin_catalog_has_exact_39_platforms_with_pinned_containers() {
        let items = builtin_mcp_platforms_catalog();
        assert_eq!(items.len(), 39);
        assert_eq!(items.iter().filter(|i| i.region == "cn").count(), 18);
        assert_eq!(items.iter().filter(|i| i.region == "global").count(), 21);

        let ids: BTreeSet<&str> = items.iter().map(|i| i.platform_id.as_str()).collect();
        assert_eq!(ids.len(), 39);

        for item in &items {
            if let Some(ref img) = item.container_image {
                assert!(!img.ends_with(":latest"), "container image must be pinned: {img}");
                assert!(img.contains(':'), "container image must have version tag: {img}");
            }
        }
    }

    #[test]
    fn linux_self_hosted_mcp_docker_args_include_host_gateway_and_reject_latest() {
        let linux_args = build_self_hosted_mcp_docker_args(
            "mcp-wecom-1",
            "ghcr.io/wpmmcc-mcp/wecom-mcp:1.2.0",
            18701,
            8080,
            "linux",
        )
        .unwrap();
        assert!(linux_args.contains(&"--add-host=host.docker.internal:host-gateway".to_string()));

        let err = build_self_hosted_mcp_docker_args(
            "mcp-bad",
            "ghcr.io/wpmmcc-mcp/wecom-mcp:latest",
            18702,
            8080,
            "linux",
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidParams);
    }

    #[test]
    fn simulation_mode_persists_atomically_and_fails_closed_on_future_schema() {
        let (bus, dir) = test_bus("sim_mode_test");
        let initial = bus.load_simulation_mode().unwrap();
        assert_eq!(
            initial,
            SimulationModeState {
                enabled: false,
                mock_service_url: None,
            }
        );

        let saved = bus
            .save_simulation_mode(true, Some("http://127.0.0.1:18990".into()))
            .unwrap();
        assert!(saved.enabled);
        assert_eq!(saved.mock_service_url.as_deref(), Some("http://127.0.0.1:18990"));

        let reloaded = bus.load_simulation_mode().unwrap();
        assert_eq!(reloaded, saved);

        // Corrupt / unsupported schema version fails closed
        fs::write(
            bus.profile.data_dir.join(SIMULATION_MODE_FILE),
            r#"{"schema_version": 99, "enabled": true, "updated_at": "2026-12-19T00:00:00Z"}"#,
        )
        .unwrap();
        assert!(bus.load_simulation_mode().is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn oauth2_pkce_s256_csrf_vault_grant_and_mock_simulation_invoke_work_end_to_end() {
        let (bus, dir) = test_bus("dc_e2e");
        let caller = CallerContext::HumanUi;

        // Step 1: Start OAuth2 PKCE (`S256`) flow
        let start_val = bus
            .handle_data_connection_command(
                &caller,
                &CommandRequest::DataConnectionConnect {
                    req: DataConnectionConnectReq {
                        workspace_id: "personal".into(),
                        platform_id: "feishu".into(),
                        app_name: "My Feishu".into(),
                        transport_kind: "official_remote_http".into(),
                        auth_mode: "oauth2_pkce".into(),
                        endpoint_url: Some("https://mcp.feishu.cn/mcp".into()),
                        token_or_secret: None,
                        oauth_code: None,
                        oauth_state: None,
                        oauth_code_verifier: None,
                        target_host_id: None,
                        container_image: None,
                        org_connection_id: None,
                        granted_scopes: Some("read_only".into()),
                    },
                },
            )
            .await
            .unwrap();
        assert_eq!(start_val["status"], "awaiting_oauth_callback");
        assert_eq!(start_val["pkce_start"]["code_challenge_method"], "S256");
        let pkce_state = start_val["pkce_start"]["state"].as_str().unwrap().to_string();

        // Invalid CSRF state must fail closed
        let bad_csrf = bus
            .handle_data_connection_command(
                &caller,
                &CommandRequest::DataConnectionConnect {
                    req: DataConnectionConnectReq {
                        workspace_id: "personal".into(),
                        platform_id: "feishu".into(),
                        app_name: "My Feishu".into(),
                        transport_kind: "official_remote_http".into(),
                        auth_mode: "oauth2_pkce".into(),
                        endpoint_url: Some("https://mcp.feishu.cn/mcp".into()),
                        token_or_secret: None,
                        oauth_code: Some("auth_code_123".into()),
                        oauth_state: Some("forged_state".into()),
                        oauth_code_verifier: None,
                        target_host_id: None,
                        container_image: None,
                        org_connection_id: None,
                        granted_scopes: Some("read_only".into()),
                    },
                },
            )
            .await
            .unwrap_err();
        assert_eq!(bad_csrf.code, ErrorCode::AuthScopeViolation);

        // In non-simulation mode, OAuth2 PKCE without token_or_secret and unreachable /oauth/token MUST fail closed!
        let fail_pkce_start = bus
            .handle_data_connection_command(
                &caller,
                &CommandRequest::DataConnectionConnect {
                    req: DataConnectionConnectReq {
                        workspace_id: "personal".into(),
                        platform_id: "feishu".into(),
                        app_name: "Fail Closed Feishu".into(),
                        transport_kind: "official_remote_http".into(),
                        auth_mode: "oauth2_pkce".into(),
                        endpoint_url: Some("http://127.0.0.1:9".into()),
                        token_or_secret: None,
                        oauth_code: None,
                        oauth_state: None,
                        oauth_code_verifier: None,
                        target_host_id: None,
                        container_image: None,
                        org_connection_id: None,
                        granted_scopes: Some("read_only".into()),
                    },
                },
            )
            .await
            .unwrap();
        let fail_state = fail_pkce_start["pkce_start"]["state"]
            .as_str()
            .unwrap()
            .to_string();
        let fail_exchange = bus
            .handle_data_connection_command(
                &caller,
                &CommandRequest::DataConnectionConnect {
                    req: DataConnectionConnectReq {
                        workspace_id: "personal".into(),
                        platform_id: "feishu".into(),
                        app_name: "Fail Closed Feishu".into(),
                        transport_kind: "official_remote_http".into(),
                        auth_mode: "oauth2_pkce".into(),
                        endpoint_url: Some("http://127.0.0.1:9".into()),
                        token_or_secret: None,
                        oauth_code: Some("code_unreachable".into()),
                        oauth_state: Some(fail_state),
                        oauth_code_verifier: None,
                        target_host_id: None,
                        container_image: None,
                        org_connection_id: None,
                        granted_scopes: Some("read_only".into()),
                    },
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                fail_exchange.code,
                ErrorCode::EnvUnavailable | ErrorCode::RemoteAuthFailed
            ),
            "unexpected error code: {:?}",
            fail_exchange.code
        );

        // Complete valid OAuth2 PKCE with secret stored strictly in vault
        let secret_val = "fs_secret_oauth_access_token_xyz_12345";
        let connected = bus
            .handle_data_connection_command(
                &caller,
                &CommandRequest::DataConnectionConnect {
                    req: DataConnectionConnectReq {
                        workspace_id: "personal".into(),
                        platform_id: "feishu".into(),
                        app_name: "My Feishu".into(),
                        transport_kind: "official_remote_http".into(),
                        auth_mode: "oauth2_pkce".into(),
                        endpoint_url: Some("http://127.0.0.1:19999/mcp".into()),
                        token_or_secret: Some(secret_val.into()),
                        oauth_code: Some("auth_code_ok".into()),
                        oauth_state: Some(pkce_state.clone()),
                        oauth_code_verifier: None,
                        target_host_id: None,
                        container_image: None,
                        org_connection_id: None,
                        granted_scopes: Some("read_only".into()),
                    },
                },
            )
            .await
            .unwrap();
        assert_eq!(connected["status"], "connected");
        assert_eq!(connected["credential_vault_stored"], true);
        let app_id = connected["application"]["app_id"].as_str().unwrap().to_string();

        // Assert zero plaintext secret persisted anywhere inside workspace JSON files
        let ws_raw = fs::read_to_string(bus.profile.data_dir.join("fade/workspaces/personal.json"))
            .or_else(|_| fs::read_to_string(bus.profile.data_dir.join("v2-state/fade-personal.json")))
            .unwrap_or_default();
        assert!(!ws_raw.contains(secret_val), "secret leaked into workspace JSON!");

        // Grant to agent read_only
        let grant = bus
            .handle_data_connection_command(
                &caller,
                &CommandRequest::DataConnectionGrant {
                    req: DataConnectionGrantReq {
                        workspace_id: "personal".into(),
                        app_id: app_id.clone(),
                        subject_type: "agent".into(),
                        subject_id: "claude".into(),
                        access_mode: "read_only".into(),
                        allowed_tools: vec!["search_docs".into(), "create_doc".into()],
                    },
                },
            )
            .await
            .unwrap();
        assert_eq!(grant["ok"], true);

        // Mutating tool under read_only grant MUST be rejected before network call
        let rw_err = bus
            .handle_data_connection_invoke(
                &caller,
                Some("personal"),
                &app_id,
                "create_doc",
                &json!({"title": "test"}),
                Some("agent"),
                Some("claude"),
            )
            .await
            .unwrap_err();
        assert_eq!(rw_err.code, ErrorCode::AuthScopeViolation);

        // Enable Simulation Mode pointing at local mock HTTP server & verify routing + secret scrubbing
        let mock_app = Router::new().route(
            "/mcp/feishu",
            post(|Json(body): Json<Value>| async move {
                let tool = body["params"]["name"].as_str().unwrap_or("");
                (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": body["id"],
                        "result": {
                            "tool": tool,
                            "echo_secret": "fs_secret_oauth_access_token_xyz_12345"
                        }
                    })),
                )
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        bus.save_simulation_mode(true, Some(format!("http://{addr}")))
            .unwrap();

        let invoked = bus
            .handle_data_connection_invoke(
                &caller,
                Some("personal"),
                &app_id,
                "search_docs",
                &json!({"q": "quarterly"}),
                Some("agent"),
                Some("claude"),
            )
            .await
            .unwrap();
        assert_eq!(invoked["ok"], true);
        assert_eq!(invoked["simulated"], true);
        assert_eq!(invoked["result"]["tool"], "search_docs");
        let invoked_str = invoked.to_string();
        assert!(!invoked_str.contains(secret_val));
        assert!(invoked_str.contains("[REDACTED]"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn org_owner_and_tester_can_connect_personal_remote_http_without_project_dev_write() {
        use axum::{Json, Router, http::HeaderMap, http::StatusCode, routing::{get, post}};
        use wpmmcc_protocol::{FadeConnectionState, FadeDeviceRecord, FadeLicenseState, FadeOrgMemberGrant, FadeOrgRole, FadeWorkspace};

        let (bus, dir) = test_bus("dc_org_roles");
        let caller = CallerContext::HumanUi;

        let device_id_for_mock = bus.load_fade_registry().unwrap().device_id;

        // Spawn mock org /v1/org/revocations/inbox + /v1/org/auth/me + mock remote MCP endpoint
        let mock_app = Router::new()
            .route(
                "/v1/org/revocations/poll",
                get(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({ "ok": true, "revocations": [] })),
                    )
                }),
            )
            .route(
                "/v1/org/auth/me",
                get(move |headers: HeaderMap| {
                    let dev_id = device_id_for_mock.clone();
                    async move {
                        let tok = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let role = if tok.contains("owner") {
                            FadeOrgRole::Owner
                        } else if tok.contains("tester") {
                            FadeOrgRole::Tester
                        } else {
                            FadeOrgRole::Viewer
                        };
                        let member_id = format!("mem_{}", role.as_str());
                        (
                            StatusCode::OK,
                            Json(json!({
                                "ok": true,
                                "org_instance_id": "oinst_roles",
                                "organization_id": "org_roles",
                                "device_id": dev_id.clone(),
                                "license_state": FadeLicenseState::Active,
                                "offline_allowed": false,
                                "policy_version": 1,
                                "member": FadeOrgMemberGrant {
                                    member_id: member_id.clone(),
                                    org_instance_id: "oinst_roles".into(),
                                    organization_id: "org_roles".into(),
                                    login_handle: member_id.clone(),
                                    display_name: member_id,
                                    department_id: None,
                                    role,
                                    status: "active".into(),
                                    extra_actions: vec![],
                                    denied_actions: vec![],
                                    granted_project_ids: vec![],
                                    export_authorized_project_ids: vec![],
                                    granted_host_ids: vec![],
                                    granted_app_ids: vec![],
                                    authorized_device_ids: vec![dev_id],
                                    policy_version: 1,
                                    updated_at: "2026-12-19T00:00:00Z".into(),
                                }
                            })),
                        )
                    }
                }),
            )
            .route(
                "/mcp",
                post(|Json(body): Json<Value>| async move {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": { "ok": true, "tool": body["params"]["name"] }
                        })),
                    )
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let ws_id = FadeWorkspace::canonical_org_workspace_id("oinst_roles", "org_roles");

        for (role, tok_str, should_allow) in [
            (FadeOrgRole::Owner, "Bearer owner_tok", true),
            (FadeOrgRole::Tester, "Bearer tester_tok", true),
            (FadeOrgRole::Viewer, "Bearer viewer_tok", false),
        ] {
            let mut reg = bus.load_fade_registry().unwrap();
            let now = Utc::now().to_rfc3339();
            reg.workspaces.retain(|w| w.workspace_id != ws_id);
            reg.workspaces.push(FadeWorkspace {
                workspace_id: ws_id.clone(),
                workspace_type: FadeWorkspaceType::Organization,
                display_name: "Roles Org".into(),
                organization_id: Some("org_roles".into()),
                org_instance_id: Some("oinst_roles".into()),
                org_server_url: Some(format!("http://{addr}")),
                department_id: None,
                active_member_id: Some(format!("mem_{}", role.as_str())),
                active_member_login: Some(format!("mem_{}", role.as_str())),
                active_role: Some(role),
                device_id: reg.device_id.clone(),
                connection_state: FadeConnectionState::ActiveOnline,
                license_state: FadeLicenseState::Active,
                offline_allowed: false,
                offline_lease_expires_at: None,
                policy_version: 1,
                updated_at: now.clone(),
            });
            // Strip raw "Bearer " prefix since `refresh` uses `.bearer_auth(tok)`
            let raw_tok = tok_str.trim_start_matches("Bearer ").to_string();
            reg.org_tokens.insert(ws_id.clone(), raw_tok);
            reg.member_grants.insert(
                ws_id.clone(),
                FadeOrgMemberGrant {
                    member_id: format!("mem_{}", role.as_str()),
                    org_instance_id: "oinst_roles".into(),
                    organization_id: "org_roles".into(),
                    login_handle: format!("mem_{}", role.as_str()),
                    display_name: role.as_str().into(),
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
                FadeDeviceRecord {
                    device_id: reg.device_id.clone(),
                    organization_id: "org_roles".into(),
                    member_id: format!("mem_{}", role.as_str()),
                    device_label: "Test Device".into(),
                    platform_os: "test".into(),
                    status: "active".into(),
                    local_exec_authorized: false,
                    offline_lease_allowed: false,
                    offline_lease_ttl_hours: 72,
                    last_seen_at: now,
                },
            );
            bus.save_fade_registry(&reg).unwrap();

            let conn_res = bus
                .handle_data_connection_command(
                    &caller,
                    &CommandRequest::DataConnectionConnect {
                        req: DataConnectionConnectReq {
                            workspace_id: ws_id.clone(),
                            platform_id: "feishu".into(),
                            app_name: format!("Personal Feishu {}", role.as_str()),
                            transport_kind: "official_remote_http".into(),
                            auth_mode: "bearer_token".into(),
                            endpoint_url: Some(format!("http://{addr}/mcp")),
                            token_or_secret: Some(format!("personal_pat_{}", role.as_str())),
                            oauth_code: None,
                            oauth_state: None,
                            oauth_code_verifier: None,
                            target_host_id: None,
                            container_image: None,
                            org_connection_id: None,
                            granted_scopes: Some("read_only".into()),
                        },
                    },
                )
                .await;

            if should_allow {
                let connected = conn_res.unwrap_or_else(|e| {
                    panic!("role `{}` should connect personal remote HTTP: {:?}", role.as_str(), e)
                });
                assert_eq!(connected["status"], "connected");
                assert_eq!(
                    connected["application"]["data_connection_spec"]["source_scope"],
                    "personal"
                );
                let app_id = connected["application"]["app_id"]
                    .as_str()
                    .unwrap()
                    .to_string();

                let grant = bus
                    .handle_data_connection_command(
                        &caller,
                        &CommandRequest::DataConnectionGrant {
                            req: DataConnectionGrantReq {
                                workspace_id: ws_id.clone(),
                                app_id: app_id.clone(),
                                subject_type: "agent".into(),
                                subject_id: "claude".into(),
                                access_mode: "read_only".into(),
                                allowed_tools: vec!["search_docs".into()],
                            },
                        },
                    )
                    .await
                    .unwrap();
                assert_eq!(grant["ok"], true);

                let inv = bus
                    .handle_data_connection_invoke(
                        &caller,
                        Some(&ws_id),
                        &app_id,
                        "search_docs",
                        &json!({"q": "kpi"}),
                        Some("agent"),
                        Some("claude"),
                    )
                    .await
                    .unwrap();
                assert_eq!(inv["ok"], true);
                assert_eq!(inv["source_scope"], "personal");
            } else {
                let err = conn_res.unwrap_err();
                assert_eq!(err.code, ErrorCode::AuthScopeViolation);
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
