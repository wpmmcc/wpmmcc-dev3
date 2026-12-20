//! Vendor-curated official Skill catalog & R15 real Skill/MCP/Plugin lifecycle
//! (upstream fetch + SHA-256 + 6-gate anti-poisoning + real Agent mount/verify/upgrade/uninstall).

use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wpmmcc_agent_adapters::{
    install_mcp_extension_for_agent, install_skill_for_agent, remove_mcp_extension_for_agent,
    remove_skill_for_agent, resolve_cli_binary_path, verify_agent_recognizes_extension,
};
use wpmmcc_pm_engine::fs_atomic::{AtomicWriteOptions, SymlinkPolicy, atomic_write_bytes_with_options};
use wpmmcc_pm_engine::{atomic_write_bytes, atomic_write_json};
use wpmmcc_protocol::{
    AgentExtendedConfig, CommandError, ErrorCode, FadeAction, FadeWorkspaceType,
    OfficialSkillCatalogDto, OfficialSkillItemDto, SkillCatalogItem, SkillGateVerdict,
};

use crate::{CallerContext, CommandBus};

const EMBEDDED: &str = include_str!("../../../registry/official-skills.json");

#[derive(Debug, serde::Deserialize)]
struct CatalogFile {
    schema_version: String,
    skills: Vec<OfficialSkillItemDto>,
}

pub fn load_catalog() -> Result<OfficialSkillCatalogDto, CommandError> {
    let parsed: CatalogFile = serde_json::from_str(EMBEDDED).map_err(|e| CommandError {
        code: ErrorCode::InternalError,
        message: format!("官方 Skill 目录解析失败: {e}"),
        hint: "请重新安装或同步官方 registry。".into(),
        retryable: false,
    })?;
    if parsed.schema_version != "1.0" {
        return Err(CommandError {
            code: ErrorCode::ValidationFailed,
            message: format!("不支持的 Skill 目录 schema: {}", parsed.schema_version),
            hint: "请升级客户端。".into(),
            retryable: false,
        });
    }
    Ok(OfficialSkillCatalogDto {
        schema_version: parsed.schema_version,
        skills: parsed.skills,
    })
}

pub fn find_skill(skill_id: &str) -> Result<OfficialSkillItemDto, CommandError> {
    let cat = load_catalog()?;
    cat.skills
        .into_iter()
        .find(|s| s.id == skill_id)
        .ok_or_else(|| CommandError {
            code: ErrorCode::ValidationFailed,
            message: format!("未找到官方 Skill: {skill_id}"),
            hint: "请用 skill.catalog 查看可导入列表（仅官方）。".into(),
            retryable: false,
        })
}

pub(crate) fn skill_markdown(item: &OfficialSkillItemDto) -> String {
    let when = if item.when_to_use.trim().is_empty() {
        format!("Use this skill when the task matches: {}", item.description)
    } else {
        item.when_to_use.clone()
    };
    let mcp = if item.mcp_tools.is_empty() {
        "- (see wpmmcc-dev MCP contract v2.1 — 11 L0–L2 tools)".to_string()
    } else {
        item.mcp_tools
            .iter()
            .map(|t| format!("- `{t}`"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let checklist = if item.verify_checklist.is_empty() {
        "- `skill.catalog` lists this id\n- `skill.import` writes SKILL.md under `.agents/skills/`\n- MCP self-check remains 11/0".to_string()
    } else {
        item.verify_checklist
            .iter()
            .map(|t| format!("- [ ] {t}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    // Prefer living default body for workflow, then append official metadata sections.
    let body = if item.id == "wpmmcc-workflow" {
        wpmmcc_pm_engine::render_default_skill_md().to_string()
    } else {
        format!("# {}\n\n{}\n", item.name, item.description)
    };
    format!(
        "---\nname: {}\ndescription: {}\ncompatibility: {}\n---\n\n{body}\n\n> Official skill `{id}`@{ver} from wpmmcc-dev. Do not upload custom skills through this app.\n\n## When to use\n\n{when}\n\n## MCP tools (contract v2.1)\n\n{mcp}\n\n## Verify after import (Mock)\n\n{checklist}\n\n## First steps\n\n1. Call `get_project_brief` / `wpmmcc-dev brief --summary` if a project is in scope.\n2. Follow wpmmcc-dev MCP/CLI surfaces only (no invented L3).\n",
        item.name,
        item.description,
        item.compatibility,
        body = body,
        id = item.id,
        ver = item.version,
        when = when,
        mcp = mcp,
        checklist = checklist,
    )
}

pub fn import_skill(
    item: &OfficialSkillItemDto,
    scope: &str,
    project_dir: Option<&Path>,
    home_dir: &Path,
) -> Result<PathBuf, CommandError> {
    let target = match scope {
        "user" => home_dir.join(".agents").join("skills").join(&item.id),
        "project" => {
            let root = project_dir.ok_or_else(|| CommandError {
                code: ErrorCode::ValidationFailed,
                message: "project 作用域需要 project_dir".into(),
                hint: "请先打开项目，或改用 scope=user。".into(),
                retryable: false,
            })?;
            root.join(".agents").join("skills").join(&item.id)
        }
        other => {
            return Err(CommandError {
                code: ErrorCode::ValidationFailed,
                message: format!("不支持的 Skill 作用域: {other}"),
                hint: "仅支持 user 或 project。".into(),
                retryable: false,
            });
        }
    };
    fs::create_dir_all(&target).map_err(|e| CommandError {
        code: ErrorCode::InternalError,
        message: format!("创建 Skill 目录失败: {e}"),
        hint: "请检查写权限。".into(),
        retryable: true,
    })?;
    let md_path = target.join("SKILL.md");
    fs::write(&md_path, skill_markdown(item)).map_err(|e| CommandError {
        code: ErrorCode::InternalError,
        message: format!("写入 SKILL.md 失败: {e}"),
        hint: "请检查磁盘空间。".into(),
        retryable: true,
    })?;
    Ok(md_path)
}

// ============================================================================
// R15: Real Skill / MCP / Plugin Lifecycle (Fetch, Verify, Mount, Upgrade, Uninstall)
// ============================================================================
// Note: `v2_hub.rs` is frozen during Track D parallel phase and delegates to these
// `handle_skill_install_or_upgrade` / `handle_skill_uninstall` entrypoints during the Unified Merge Window.
#[allow(dead_code)]
mod r15_lifecycle {
    use super::*;

    pub const MAX_UPSTREAM_SKILL_BYTES: usize = 2 * 1024 * 1024;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct InstalledExtensionRecord {
        pub extension_id: String,
        pub slug: String,
        pub kind: String,
        pub version: String,
        pub content_sha256: String,
        pub target_agents: Vec<String>,
        pub mounted_paths: Vec<String>,
        #[serde(default)]
        pub scope: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub project_dir: Option<String>,
        pub installed_at: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct InstalledExtensionLedger {
        pub schema_version: u32,
        #[serde(default)]
        pub extensions: Vec<InstalledExtensionRecord>,
    }

    impl Default for InstalledExtensionLedger {
        fn default() -> Self {
            Self {
                schema_version: 1,
                extensions: Vec::new(),
            }
        }
    }

    fn bad_req(msg: impl Into<String>) -> CommandError {
        CommandError {
            code: ErrorCode::InvalidParams,
            message: msg.into(),
            hint: "请检查扩展参数与目标 Agent 配置后重试。".to_string(),
            retryable: false,
        }
    }

    fn ext_err(code: ErrorCode, msg: impl Into<String>, hint: impl Into<String>) -> CommandError {
        CommandError {
            code,
            message: msg.into(),
            hint: hint.into(),
            retryable: false,
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        format!("{:x}", h.finalize())
    }

    fn sanitize_slug(raw: &str) -> Result<String, CommandError> {
        let s: String = raw
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if s.is_empty() {
            return Err(bad_req("扩展 slug 不能为空或仅包含非法字符"));
        }
        Ok(s)
    }

    fn build_upstream_http_client() -> Result<reqwest::Client, CommandError> {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(12))
            .no_proxy()
            .user_agent("wpmmcc-dev/2.0")
            .build()
            .map_err(|e| ext_err(ErrorCode::InternalError, format!("初始化 HTTP 客户端失败: {e}"), ""))
    }

    fn looks_like_html_page(raw: &str) -> bool {
        let trimmed = raw.trim_start().to_ascii_lowercase();
        trimmed.starts_with("<!doctype html")
            || trimmed.starts_with("<html")
            || trimmed.starts_with("<head")
            || trimmed.starts_with("<body")
    }

    fn candidate_raw_urls(url: &str, slug: &str, kind: &str) -> Vec<String> {
        let trimmed = url.trim().trim_end_matches('/');
        let mut candidates = Vec::new();
        if trimmed.starts_with("https://raw.githubusercontent.com/") {
            if trimmed.ends_with(".md") || trimmed.ends_with(".json") {
                candidates.push(trimmed.to_string());
            } else {
                candidates.push(format!("{trimmed}/SKILL.md"));
                candidates.push(format!("{trimmed}/README.md"));
            }
            return candidates;
        }

        if let Some(rest) = trimmed.strip_prefix("https://github.com/") {
            let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
            if segs.len() >= 4 && (segs[2] == "tree" || segs[2] == "blob") {
                let owner = segs[0];
                let repo = segs[1];
                let branch = segs[3];
                let subpath = segs[4..].join("/");
                if segs[2] == "blob" {
                    candidates.push(format!(
                        "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{subpath}"
                    ));
                } else if subpath.is_empty() {
                    if kind == "agent_plugin" {
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/.claude-plugin/plugin.json"
                        ));
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/plugin.json"
                        ));
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/README.md"
                        ));
                    } else {
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/skills/{slug}/SKILL.md"
                        ));
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/SKILL.md"
                        ));
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/README.md"
                        ));
                    }
                } else {
                    candidates.push(format!(
                        "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{subpath}/SKILL.md"
                    ));
                    candidates.push(format!(
                        "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{subpath}/README.md"
                    ));
                }
                return candidates;
            }
            if segs.len() >= 2 {
                let owner = segs[0];
                let repo = segs[1];
                if kind == "agent_plugin" {
                    candidates.push(format!(
                        "https://raw.githubusercontent.com/{owner}/{repo}/main/.claude-plugin/plugin.json"
                    ));
                    candidates.push(format!(
                        "https://raw.githubusercontent.com/{owner}/{repo}/main/plugin.json"
                    ));
                    candidates.push(format!(
                        "https://raw.githubusercontent.com/{owner}/{repo}/main/README.md"
                    ));
                } else {
                    candidates.push(format!(
                        "https://raw.githubusercontent.com/{owner}/{repo}/main/skills/{slug}/SKILL.md"
                    ));
                    candidates.push(format!(
                        "https://raw.githubusercontent.com/{owner}/{repo}/main/SKILL.md"
                    ));
                    candidates.push(format!(
                        "https://raw.githubusercontent.com/{owner}/{repo}/main/README.md"
                    ));
                }
                return candidates;
            }
        }

        if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
            candidates.push(trimmed.to_string());
        }
        candidates
    }

    async fn fetch_upstream_text(url: &str) -> Result<String, String> {
        let client = build_upstream_http_client().map_err(|e| e.message)?;
        let resp = client
            .get(url)
            .send()
            .await
            .map_err(|e| format!("请求上游 `{url}` 失败: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("上游 `{url}` 返回 HTTP {}", status.as_u16()));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("读取上游 `{url}` 响应失败: {e}"))?;
        if bytes.is_empty() {
            return Err(format!("上游 `{url}` 返回空响应"));
        }
        if bytes.len() > MAX_UPSTREAM_SKILL_BYTES {
            return Err(format!(
                "上游 `{url}` 体积超过限制 ({} > {} bytes)",
                bytes.len(),
                MAX_UPSTREAM_SKILL_BYTES
            ));
        }
        let text = String::from_utf8(bytes.to_vec())
            .map_err(|_| format!("上游 `{url}` 返回非 UTF-8 内容"))?;
        if looks_like_html_page(&text) {
            return Err(format!(
                "上游 `{url}` 返回 HTML 页面而非有效扩展清单 (Fail-Closed)"
            ));
        }
        Ok(text)
    }

    async fn probe_mcp_http_endpoint(url: &str) -> Result<String, CommandError> {
        let trimmed = url.trim();
        let is_local = trimmed.starts_with("http://127.0.0.1") || trimmed.starts_with("http://localhost");
        if !trimmed.starts_with("https://") && !is_local {
            return Err(ext_err(
                ErrorCode::ValidationFailed,
                format!("MCP HTTP 端点必须使用 HTTPS (本机回环测试除外): {trimmed}"),
                "请提供合法的 https:// MCP 端点。",
            ));
        }
        let client = build_upstream_http_client()?;
        let resp = client.get(trimmed).send().await.map_err(|e| {
            ext_err(
                ErrorCode::EnvUnavailable,
                format!("MCP HTTP 端点 `{trimmed}` 不可达: {e}"),
                "请检查网络连接或服务端点地址。",
            )
        })?;
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if status >= 500 || status == 404 || looks_like_html_page(&body) {
            return Err(ext_err(
                ErrorCode::EnvUnavailable,
                format!("MCP HTTP 端点 `{trimmed}` 验证失败 (HTTP {status} 或返回 HTML 错误页)"),
                "请确认上游 MCP 服务端点有效。",
            ));
        }
        Ok(format!("HTTP {status} reachable"))
    }

    fn parse_mcp_stdio_command(install_cmd: &str, slug: &str) -> Result<(String, Vec<String>), CommandError> {
        let trimmed = install_cmd.trim();
        let forbidden_shell = ["|", ";", "&&", "||", "`", "$(", ">", "<"];
        if forbidden_shell.iter().any(|tok| trimmed.contains(tok)) {
            return Err(ext_err(
                ErrorCode::GuardrailSecretDetected,
                format!("MCP stdio 启动命令包含高危 Shell 元字符，已拦截: {trimmed}"),
                "仅允许声明式命令与参数。",
            ));
        }
        let toks: Vec<&str> = trimmed.split_whitespace().collect();
        if let Some((first, rest)) = toks.split_first() {
            Ok((
                (*first).to_string(),
                rest.iter().map(|s| (*s).to_string()).collect(),
            ))
        } else {
            Ok(("npx".to_string(), vec!["-y".to_string(), slug.to_string()]))
        }
    }

    fn workspace_partition_file_path(bus: &CommandBus, workspace_id: &str) -> PathBuf {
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
        bus.profile
            .data_dir
            .join("fade")
            .join("workspaces")
            .join(safe)
            .join("partition_state.json")
    }

    fn write_json_0600<T: Serialize>(path: &Path, val: &T) -> Result<(), CommandError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                ext_err(
                    ErrorCode::InternalError,
                    format!("创建安全目录失败 ({}): {e}", parent.display()),
                    "",
                )
            })?;
        }
        let bytes = serde_json::to_vec_pretty(val).map_err(|e| {
            ext_err(
                ErrorCode::InternalError,
                format!("序列化扩展账本失败: {e}"),
                "",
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
            ext_err(
                ErrorCode::InternalError,
                format!("原子保存扩展状态失败 ({}): {e}", path.display()),
                "",
            )
        })
    }

    fn load_extension_ledger(ledger_path: &Path) -> Result<InstalledExtensionLedger, CommandError> {
        if !ledger_path.is_file() {
            return Ok(InstalledExtensionLedger::default());
        }
        let raw = fs::read_to_string(ledger_path).map_err(|e| {
            ext_err(
                ErrorCode::InternalError,
                format!("读取扩展账本 `{}` 失败: {e}", ledger_path.display()),
                "",
            )
        })?;
        let parsed: InstalledExtensionLedger = serde_json::from_str(&raw).map_err(|e| {
            ext_err(
                ErrorCode::CorruptTrustStore,
                format!("扩展账本 `{}` 解析损坏 (Fail-Closed): {e}", ledger_path.display()),
                "",
            )
        })?;
        if parsed.schema_version == 0 || parsed.schema_version > 1 {
            return Err(ext_err(
                ErrorCode::CorruptTrustStore,
                format!("不支持的扩展账本 schema_version={}", parsed.schema_version),
                "",
            ));
        }
        Ok(parsed)
    }

    fn sync_partition_installed_extensions(
        bus: &CommandBus,
        ws_id: &str,
        records: &[InstalledExtensionRecord],
    ) -> Result<(), CommandError> {
        let mut part = bus.load_workspace_partition(ws_id)?;
        part.installed_extensions = records
            .iter()
            .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
            .filter(|v| !v.is_null())
            .collect();
        if part.schema_version == 0 {
            part.schema_version = 1;
        }
        let part_path = workspace_partition_file_path(bus, ws_id);
        write_json_0600(&part_path, &part)
    }

    fn read_agent_configs(path: &Path) -> Result<Vec<AgentExtendedConfig>, CommandError> {
        if !path.is_file() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(path).map_err(|e| {
            ext_err(
                ErrorCode::InternalError,
                format!("读取 Agent 扩展配置失败: {e}"),
                "",
            )
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            ext_err(
                ErrorCode::CorruptTrustStore,
                format!("Agent 扩展配置损坏: {e}"),
                "",
            )
        })
    }

    pub async fn resolve_verified_extension_payload(
        item: &SkillCatalogItem,
        effective_kind: &str,
        inline_content_override: Option<&str>,
        home_dir: &Path,
    ) -> Result<(String, String), CommandError> {
        if let Some(raw_override) = inline_content_override
            && !raw_override.trim().is_empty()
        {
            return Ok((raw_override.to_string(), "inline_verified_override".to_string()));
        }

        match effective_kind {
            "mcp_http" => {
                let endpoint = if item.install_cmd.trim().starts_with("http") {
                    item.install_cmd.trim()
                } else {
                    item.url.trim()
                };
                let probe_info = probe_mcp_http_endpoint(endpoint).await?;
                let doc = format!(
                    "---\nname: {}\ndescription: {}\nsource: {}\nkind: mcp_http\nendpoint: {}\n---\n\n# {}\n\n{}\n\n- Verified Endpoint: `{}` ({})\n",
                    item.slug,
                    item.description,
                    item.url,
                    endpoint,
                    item.name,
                    item.description,
                    endpoint,
                    probe_info
                );
                Ok((doc, format!("http_probe:{endpoint}")))
            }
            "mcp_stdio" => {
                let (cmd_bin, cmd_args) = parse_mcp_stdio_command(&item.install_cmd, &item.slug)?;
                let bin_resolved = resolve_cli_binary_path(&cmd_bin, home_dir).ok_or_else(|| {
                    ext_err(
                        ErrorCode::EnvUnavailable,
                        format!(
                            "MCP stdio 命令可执行文件 `{cmd_bin}` 未安装，无法挂载 `{}`",
                            item.slug
                        ),
                        "请先安装对应运行时（如 npx / uvx / node / python3）。",
                    )
                })?;
                let doc = format!(
                    "---\nname: {}\ndescription: {}\nsource: {}\nkind: mcp_stdio\n---\n\n# {}\n\n{}\n\n- Command: `{}`\n- Resolved Binary: `{}`\n- Args: `{}`\n",
                    item.slug,
                    item.description,
                    item.url,
                    item.name,
                    item.description,
                    cmd_bin,
                    bin_resolved.display(),
                    cmd_args.join(" "),
                );
                Ok((doc, format!("stdio_bin:{}", bin_resolved.display())))
            }
            _ => {
                let candidates = candidate_raw_urls(&item.url, &item.slug, effective_kind);
                if candidates.is_empty() {
                    return Err(ext_err(
                        ErrorCode::ValidationFailed,
                        format!("扩展 `{}` 缺少可拉取的上游 HTTPS 地址", item.id),
                        "请提供合法的上游仓库或 SKILL.md HTTPS 地址。",
                    ));
                }
                let mut errors = Vec::new();
                for url in &candidates {
                    match fetch_upstream_text(url).await {
                        Ok(body) => {
                            return Ok((body, format!("upstream_https:{url}")));
                        }
                        Err(e) => errors.push(e),
                    }
                }
                Err(ext_err(
                    ErrorCode::EnvUnavailable,
                    format!(
                        "拉取扩展 `{}` 上游真实内容失败 (Fail-Closed): {}",
                        item.id,
                        errors.join("; ")
                    ),
                    "请检查网络连接或上游仓库路径是否存在。",
                ))
            }
        }
    }

    /// R15 Real Extension Install / Upgrade Handler (ready for `SkillVerifyAndMount` & `SkillUpgrade` routing).
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_skill_install_or_upgrade(
        bus: &CommandBus,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        skill_id: &str,
        target_agents: &[String],
        inline_content_override: Option<&str>,
        project_dir_override: Option<&str>,
        scope: Option<&str>,
        is_upgrade: bool,
    ) -> Result<Value, CommandError> {
        handle_skill_install_or_upgrade_for_workspace(
            bus,
            caller,
            None,
            project_dir,
            skill_id,
            target_agents,
            inline_content_override,
            project_dir_override,
            scope,
            is_upgrade,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn handle_skill_install_or_upgrade_for_workspace(
        bus: &CommandBus,
        caller: &CallerContext,
        workspace_id_override: Option<&str>,
        project_dir: Option<&Path>,
        skill_id: &str,
        target_agents: &[String],
        inline_content_override: Option<&str>,
        project_dir_override: Option<&str>,
        scope: Option<&str>,
        is_upgrade: bool,
    ) -> Result<Value, CommandError> {
        let (ws, store_dir) = if let Some(ws_id) = workspace_id_override.map(str::trim).filter(|s| !s.is_empty()) {
            let reg = bus.load_fade_registry()?;
            let ws = bus.check_workspace_auth(
                &reg,
                ws_id,
                None,
                FadeAction::AgentExtensionInstall,
                caller,
                false,
            )?;
            let store = bus.v2_store_dir_for_ws(ws_id)?;
            (ws, store)
        } else {
            let ws = bus.enforce_v2_active_workspace_auth(caller, FadeAction::AgentExtensionInstall, None)?;
            let store = bus.v2_store_dir_pub()?;
            (ws, store)
        };
        let agent_cfg_file = store_dir.join("agent-configs.json");

        let (snap, _) = bus.resolve_official_catalog_for_read(None, false).await?;
        let trimmed_id = skill_id.trim();
        let mut item = snap
            .skill_items
            .iter()
            .find(|i| i.id == trimmed_id || i.slug == trimmed_id)
            .cloned()
            .unwrap_or_else(|| {
                let inferred_url = if trimmed_id.starts_with("https://") || trimmed_id.starts_with("http://") {
                    trimmed_id.to_string()
                } else if inline_content_override.is_some_and(|s| !s.trim().is_empty()) {
                    "https://agentskills.io/custom".to_string()
                } else {
                    String::new()
                };
                let derived_slug = trimmed_id
                    .rsplit('/')
                    .next()
                    .unwrap_or(trimmed_id)
                    .trim_end_matches(".md");
                SkillCatalogItem {
                    id: trimmed_id.to_string(),
                    slug: derived_slug.to_string(),
                    name: derived_slug.to_string(),
                    kind: "skill_md".into(),
                    source_tier: "custom".into(),
                    primary_category: "ai-agents".into(),
                    subcategory: "custom".into(),
                    category_id: "custom".into(),
                    category_name: "Custom Skill".into(),
                    publisher: "Local".into(),
                    url: inferred_url,
                    description: "External skill or MCP extension".into(),
                    install_cmd: String::new(),
                    skill_markdown: String::new(),
                    compatible_agents: target_agents.to_vec(),
                    content_sha256: String::new(),
                    lifecycle_state: "active".into(),
                    can_publish: true,
                }
            });
        if item.url.trim().is_empty() && inline_content_override.is_some_and(|s| !s.trim().is_empty()) {
            item.url = "https://agentskills.io/custom".to_string();
        }

        let safe_slug = sanitize_slug(&item.slug)?;
        let effective_kind = if item.kind.trim().is_empty() {
            "skill_md".to_string()
        } else {
            item.kind.trim().to_string()
        };

        let home_dir = std::env::var_os("WPMMCC_AGENT_HOME_DIR")
            .map(PathBuf::from)
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| bus.profile.data_dir.clone());
        let (body, upstream_source) = resolve_verified_extension_payload(
            &item,
            &effective_kind,
            inline_content_override,
            &home_dir,
        )
        .await?;

        let digest = sha256_hex(body.as_bytes());
        let (can_publish, state, passed, failures) = crate::v2_hub::evaluate_skill_gates(&item, &body);
        if !can_publish {
            let verdict = SkillGateVerdict {
                skill_id: item.id,
                can_publish: false,
                lifecycle_state: state,
                content_sha256: digest,
                gates_passed: passed,
                gate_failures: failures,
                mounted_paths: Vec::new(),
                mounted_kind: effective_kind,
                agent_configs_updated: Vec::new(),
            };
            let mut out = serde_json::to_value(&verdict).unwrap_or_default();
            if let Some(obj) = out.as_object_mut() {
                obj.insert("upstream_source".into(), Value::String(upstream_source));
                obj.insert("upgraded".into(), Value::Bool(is_upgrade));
            }
            return Ok(out);
        }

        let target_pdir: Option<PathBuf> = project_dir_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| project_dir.map(Path::to_path_buf));

        let effective_scope = match scope.map(str::trim) {
            Some("global") => "global",
            Some("project") => "project",
            _ if target_pdir.as_ref().is_some_and(|p| p.is_dir()) => "project",
            _ => "global",
        };

        let plugins_root = if ws.workspace_type == FadeWorkspaceType::Organization {
            store_dir.join("mounted-skills")
        } else {
            bus.membership_plugins_dir().join("mounted-skills")
        };
        fs::create_dir_all(&plugins_root).map_err(|e| {
            ext_err(
                ErrorCode::InternalError,
                format!("创建扩展挂载根目录失败: {e}"),
                "",
            )
        })?;
        let ledger_path = plugins_root.join("ledger.json");
        let mut ledger = load_extension_ledger(&ledger_path)?;

        let existing_rec = ledger
            .extensions
            .iter()
            .find(|r| r.extension_id == item.id || r.slug == safe_slug)
            .cloned();
        if is_upgrade && existing_rec.is_none() {
            return Err(bad_req(format!(
                "尚未安装扩展 `{}`，请先执行安装后再升级",
                item.id
            )));
        }

        let agents: Vec<String> = if !target_agents.is_empty() {
            target_agents.to_vec()
        } else if let Some(ref prev) = existing_rec
            && !prev.target_agents.is_empty()
        {
            prev.target_agents.clone()
        } else if !item.compatible_agents.is_empty() {
            item.compatible_agents.clone()
        } else {
            vec!["antigravity".to_string()]
        };

        let backups_dir = bus.membership_backups_dir();
        let adapters_override = bus.profile.resolve_registry_asset("agent-adapters.json");
        let override_opt = adapters_override.is_file().then_some(adapters_override.as_path());

        let prev_cfgs = read_agent_configs(&agent_cfg_file)?;
        let mut cfgs = prev_cfgs.clone();
        let mut rollback_files: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
        let mut mounted_paths = Vec::new();
        let mut agent_configs_updated = Vec::new();
        let mut verifications = Vec::new();

        let snapshot_file = |p: &Path, snaps: &mut Vec<(PathBuf, Option<Vec<u8>>)>| {
            if !snaps.iter().any(|(sp, _)| sp == p) {
                snaps.push((p.to_path_buf(), fs::read(p).ok()));
            }
        };

        let list_agent_backups = |agent: &str| -> std::collections::BTreeSet<String> {
            fs::read_dir(backups_dir.join(agent))
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect()
        };

        let record_external_rollback = |agent: &str,
                                        written: &Path,
                                        before_bks: &std::collections::BTreeSet<String>,
                                        snaps: &mut Vec<(PathBuf, Option<Vec<u8>>)>|
         -> Result<(), CommandError> {
            if snaps.iter().any(|(sp, _)| sp == written) {
                return Ok(());
            }
            let prefix = written
                .file_name()
                .map(|f| format!("{}.", f.to_string_lossy()))
                .unwrap_or_default();
            let mut created_baks: Vec<PathBuf> = fs::read_dir(backups_dir.join(agent))
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().to_string();
                    if !before_bks.contains(&name) && !prefix.is_empty() && name.starts_with(&prefix) {
                        Some(e.path())
                    } else {
                        None
                    }
                })
                .collect();
            created_baks.sort();
            if let Some(latest_bak) = created_baks.pop() {
                let prev = fs::read(&latest_bak).map_err(|e| {
                    ext_err(
                        ErrorCode::InternalError,
                        format!("读取回滚快照失败 ({}): {e}", latest_bak.display()),
                        "",
                    )
                })?;
                snaps.push((written.to_path_buf(), Some(prev)));
            } else {
                snaps.push((written.to_path_buf(), None));
            }
            Ok(())
        };

        let install_result: Result<(), CommandError> = (|| {
            for ag in &agents {
                let safe_ag = sanitize_slug(ag)?;

                let mounted_md = plugins_root
                    .join(&safe_ag)
                    .join(&safe_slug)
                    .join("SKILL.md");
                snapshot_file(&mounted_md, &mut rollback_files);
                if let Some(parent) = mounted_md.parent() {
                    fs::create_dir_all(parent).map_err(|e| {
                        ext_err(ErrorCode::InternalError, format!("创建 Skill 挂载目录失败: {e}"), "")
                    })?;
                }
                atomic_write_bytes(&mounted_md, body.as_bytes()).map_err(|e| {
                    ext_err(ErrorCode::InternalError, format!("写入挂载 Skill 文件失败: {e}"), "")
                })?;
                mounted_paths.push(mounted_md.to_string_lossy().to_string());

                let cfg_idx = if let Some(i) = cfgs.iter().position(|c| c.agent_id == safe_ag) {
                    i
                } else {
                    cfgs.push(AgentExtendedConfig {
                        agent_id: safe_ag.clone(),
                        mcp_enabled: true,
                        mcp_extra_servers_json: "{}".to_string(),
                        acp_enabled: false,
                        acp_endpoint_or_args: String::new(),
                        quota_failover_accounts: vec![
                            format!("{safe_ag}-primary"),
                            format!("{safe_ag}-backup-02"),
                        ],
                        enabled_plugins: Vec::new(),
                        updated_at: Utc::now().to_rfc3339(),
                    });
                    cfgs.len() - 1
                };

                match effective_kind.as_str() {
                    "mcp_stdio" | "mcp_http" => {
                        let server_spec = if effective_kind == "mcp_http"
                            || item.install_cmd.trim().starts_with("http")
                        {
                            let url_s = if item.install_cmd.trim().starts_with("http") {
                                item.install_cmd.trim().to_string()
                            } else {
                                item.url.clone()
                            };
                            json!({
                                "type": "http",
                                "url": url_s,
                                "skill_id": item.id,
                                "sha256": digest,
                            })
                        } else {
                            let (cmd_bin, cmd_args) =
                                parse_mcp_stdio_command(&item.install_cmd, &safe_slug)?;
                            json!({
                                "type": "stdio",
                                "command": cmd_bin,
                                "args": cmd_args,
                                "skill_id": item.id,
                                "sha256": digest,
                            })
                        };

                        let before_bks = list_agent_backups(&safe_ag);
                        let written_mcp = install_mcp_extension_for_agent(
                            &home_dir,
                            target_pdir.as_deref(),
                            &backups_dir,
                            &safe_ag,
                            &safe_slug,
                            &server_spec,
                            effective_scope,
                            override_opt,
                        )
                        .map_err(|e| {
                            ext_err(
                                ErrorCode::InternalError,
                                format!("写入目标 Agent `{safe_ag}` MCP 扩展失败: {e}"),
                                "已回滚已写入的扩展配置更改。",
                            )
                        })?;
                        record_external_rollback(&safe_ag, &written_mcp, &before_bks, &mut rollback_files)?;
                        mounted_paths.push(written_mcp.to_string_lossy().to_string());
                        let ver_msg = verify_agent_recognizes_extension(
                            &home_dir,
                            target_pdir.as_deref(),
                            &safe_ag,
                            &effective_kind,
                            &safe_slug,
                            effective_scope,
                            override_opt,
                        )
                        .map_err(|e| {
                            ext_err(
                                ErrorCode::EnvUnavailable,
                                format!("目标 Agent `{safe_ag}` 未能识别已写入 MCP 扩展: {e}"),
                                "已回滚扩展配置更改。",
                            )
                        })?;
                        verifications.push(json!({ "agent_id": safe_ag, "detail": ver_msg }));

                        let mut root_map: serde_json::Map<String, Value> =
                            serde_json::from_str(&cfgs[cfg_idx].mcp_extra_servers_json)
                                .unwrap_or_default();
                        let mut servers_obj = root_map
                            .remove("mcpServers")
                            .and_then(|v| v.as_object().cloned())
                            .unwrap_or_default();
                        servers_obj.insert(safe_slug.clone(), server_spec);
                        root_map.insert("mcpServers".into(), Value::Object(servers_obj));
                        cfgs[cfg_idx].mcp_enabled = true;
                        cfgs[cfg_idx].mcp_extra_servers_json =
                            serde_json::to_string_pretty(&Value::Object(root_map.clone()))
                                .unwrap_or_else(|_| "{}".into());
                        if !cfgs[cfg_idx].enabled_plugins.contains(&safe_slug) {
                            cfgs[cfg_idx].enabled_plugins.push(safe_slug.clone());
                        }
                        cfgs[cfg_idx].updated_at = Utc::now().to_rfc3339();

                        let mcp_manifest_path = plugins_root.join(&safe_ag).join("mcp_servers.json");
                        snapshot_file(&mcp_manifest_path, &mut rollback_files);
                        atomic_write_json(&mcp_manifest_path, &Value::Object(root_map))
                            .map_err(|e| ext_err(ErrorCode::InternalError, format!("写入 MCP 挂载清单失败: {e}"), ""))?;
                        mounted_paths.push(mcp_manifest_path.to_string_lossy().to_string());
                        agent_configs_updated.push(safe_ag);
                    }
                    "agent_plugin" => {
                        let before_bks = list_agent_backups(&safe_ag);
                        let skill_written = install_skill_for_agent(
                            &home_dir,
                            target_pdir.as_deref(),
                            &backups_dir,
                            &safe_ag,
                            &safe_slug,
                            &body,
                            effective_scope,
                            override_opt,
                        )
                        .map_err(|e| ext_err(ErrorCode::InternalError, format!("安装插件技能文件失败: {e}"), ""))?;
                        record_external_rollback(&safe_ag, &skill_written, &before_bks, &mut rollback_files)?;
                        mounted_paths.push(skill_written.to_string_lossy().to_string());

                        if !cfgs[cfg_idx].enabled_plugins.contains(&safe_slug) {
                            cfgs[cfg_idx].enabled_plugins.push(safe_slug.clone());
                        }
                        cfgs[cfg_idx].updated_at = Utc::now().to_rfc3339();

                        let plug_manifest = plugins_root
                            .join(&safe_ag)
                            .join("plugins")
                            .join(format!("{safe_slug}.json"));
                        snapshot_file(&plug_manifest, &mut rollback_files);
                        if let Some(pp) = plug_manifest.parent() {
                            fs::create_dir_all(pp).map_err(|e| {
                                ext_err(ErrorCode::InternalError, format!("创建插件清单目录失败: {e}"), "")
                            })?;
                        }
                        atomic_write_json(
                            &plug_manifest,
                            &json!({
                                "plugin_id": item.id,
                                "slug": safe_slug,
                                "agent_id": safe_ag,
                                "install_cmd": item.install_cmd,
                                "sha256": digest,
                                "upstream_source": upstream_source,
                                "enabled": true,
                            }),
                        )
                        .map_err(|e| ext_err(ErrorCode::InternalError, format!("写入插件清单失败: {e}"), ""))?;
                        mounted_paths.push(plug_manifest.to_string_lossy().to_string());

                        let ver_msg = verify_agent_recognizes_extension(
                            &home_dir,
                            target_pdir.as_deref(),
                            &safe_ag,
                            &effective_kind,
                            &safe_slug,
                            effective_scope,
                            override_opt,
                        )
                        .map_err(|e| {
                            ext_err(
                                ErrorCode::EnvUnavailable,
                                format!("目标 Agent `{safe_ag}` 未能识别插件 `{safe_slug}`: {e}"),
                                "",
                            )
                        })?;
                        verifications.push(json!({ "agent_id": safe_ag, "detail": ver_msg }));
                        agent_configs_updated.push(safe_ag);
                    }
                    _ => {
                        let before_bks = list_agent_backups(&safe_ag);
                        let skill_written = install_skill_for_agent(
                            &home_dir,
                            target_pdir.as_deref(),
                            &backups_dir,
                            &safe_ag,
                            &safe_slug,
                            &body,
                            effective_scope,
                            override_opt,
                        )
                        .map_err(|e| ext_err(ErrorCode::InternalError, format!("安装 Skill 到目标 Agent 失败: {e}"), ""))?;
                        record_external_rollback(&safe_ag, &skill_written, &before_bks, &mut rollback_files)?;
                        mounted_paths.push(skill_written.to_string_lossy().to_string());

                        let ver_msg = verify_agent_recognizes_extension(
                            &home_dir,
                            target_pdir.as_deref(),
                            &safe_ag,
                            &effective_kind,
                            &safe_slug,
                            effective_scope,
                            override_opt,
                        )
                        .map_err(|e| {
                            ext_err(
                                ErrorCode::EnvUnavailable,
                                format!("目标 Agent `{safe_ag}` 未能识别 Skill `{safe_slug}`: {e}"),
                                "",
                            )
                        })?;
                        verifications.push(json!({ "agent_id": safe_ag, "detail": ver_msg }));

                        if !cfgs[cfg_idx].enabled_plugins.contains(&safe_slug) {
                            cfgs[cfg_idx].enabled_plugins.push(safe_slug.clone());
                            cfgs[cfg_idx].updated_at = Utc::now().to_rfc3339();
                        }
                        agent_configs_updated.push(safe_ag);
                    }
                }
            }
            Ok(())
        })();

        if let Err(err) = install_result {
            for (path, prev_bytes) in rollback_files.into_iter().rev() {
                match prev_bytes {
                    Some(bytes) => {
                        let opts = if let Some(ref pdir) = target_pdir
                            && path.starts_with(pdir)
                        {
                            let canon_pdir = fs::canonicalize(pdir).unwrap_or_else(|_| pdir.clone());
                            AtomicWriteOptions {
                                symlink_policy: SymlinkPolicy::SandboxNoEscape(canon_pdir),
                                ..Default::default()
                            }
                        } else if path.starts_with(&plugins_root) {
                            AtomicWriteOptions::default()
                        } else {
                            AtomicWriteOptions {
                                symlink_policy: SymlinkPolicy::FollowSymlink,
                                ..Default::default()
                            }
                        };
                        let _ = atomic_write_bytes_with_options(&path, &bytes, &opts);
                    }
                    None => {
                        let _ = fs::remove_file(&path);
                        if path.file_name().and_then(|s| s.to_str()) == Some("SKILL.md")
                            && let Some(parent) = path.parent()
                        {
                            let _ = fs::remove_dir(parent);
                        }
                    }
                }
            }
            let _ = atomic_write_json(&agent_cfg_file, &prev_cfgs);
            return Err(err);
        }

        atomic_write_json(&agent_cfg_file, &cfgs)
            .map_err(|e| ext_err(ErrorCode::InternalError, format!("更新 Agent 扩展配置失败: {e}"), ""))?;

        let now = Utc::now().to_rfc3339();
        let version = if is_upgrade {
            existing_rec
                .as_ref()
                .map(|r| {
                    if r.content_sha256 == digest {
                        r.version.clone()
                    } else {
                        format!("sha256:{}", &digest[..12])
                    }
                })
                .unwrap_or_else(|| format!("sha256:{}", &digest[..12]))
        } else {
            format!("sha256:{}", &digest[..12])
        };

        let record = InstalledExtensionRecord {
            extension_id: item.id.clone(),
            slug: safe_slug.clone(),
            kind: effective_kind.clone(),
            version,
            content_sha256: digest.clone(),
            target_agents: agent_configs_updated.clone(),
            mounted_paths: mounted_paths.clone(),
            scope: effective_scope.to_string(),
            project_dir: target_pdir.as_ref().map(|p| p.to_string_lossy().to_string()),
            installed_at: now,
        };

        ledger
            .extensions
            .retain(|r| r.extension_id != record.extension_id && r.slug != record.slug);
        ledger.extensions.push(record.clone());
        write_json_0600(&ledger_path, &ledger)?;
        sync_partition_installed_extensions(bus, &ws.workspace_id, &ledger.extensions)?;

        let verdict = SkillGateVerdict {
            skill_id: item.id,
            can_publish,
            lifecycle_state: state,
            content_sha256: digest,
            gates_passed: passed,
            gate_failures: failures,
            mounted_paths,
            mounted_kind: effective_kind,
            agent_configs_updated,
        };
        let mut out = serde_json::to_value(&verdict).unwrap_or_default();
        if let Some(obj) = out.as_object_mut() {
            obj.insert("extension".into(), serde_json::to_value(&record).unwrap_or(Value::Null));
            obj.insert("upstream_source".into(), Value::String(upstream_source));
            obj.insert("verifications".into(), Value::Array(verifications));
            obj.insert("upgraded".into(), Value::Bool(is_upgrade));
            obj.insert(
                "previous_sha256".into(),
                existing_rec
                    .map(|r| Value::String(r.content_sha256))
                    .unwrap_or(Value::Null),
            );
        }
        Ok(out)
    }

    /// R15 Real Extension Uninstall Handler (cleanly removes mounted Skill/MCP/Plugin files & ledger entries,
    /// preserving all unrelated user Agent configs and sibling MCP servers).
    pub async fn handle_skill_uninstall(
        bus: &CommandBus,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        extension_id_or_slug: &str,
        target_agents: &[String],
        project_dir_override: Option<&str>,
        scope: Option<&str>,
    ) -> Result<Value, CommandError> {
        let ws = bus.enforce_v2_active_workspace_auth(caller, FadeAction::AgentExtensionInstall, None)?;
        let store_dir = bus.v2_store_dir_pub()?;
        let agent_cfg_file = store_dir.join("agent-configs.json");

        let plugins_root = if ws.workspace_type == FadeWorkspaceType::Organization {
            store_dir.join("mounted-skills")
        } else {
            bus.membership_plugins_dir().join("mounted-skills")
        };
        let ledger_path = plugins_root.join("ledger.json");
        let mut ledger = load_extension_ledger(&ledger_path)?;

        let key_trimmed = extension_id_or_slug.trim();
        if key_trimmed.is_empty() {
            return Err(bad_req("请指定要卸载的扩展 ID 或 slug"));
        }

        let rec = ledger
            .extensions
            .iter()
            .find(|r| r.extension_id == key_trimmed || r.slug == key_trimmed)
            .cloned()
            .ok_or_else(|| bad_req(format!("当前工作空间未安装扩展 `{key_trimmed}`")))?;

        let target_pdir: Option<PathBuf> = project_dir_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| project_dir.map(Path::to_path_buf))
            .or_else(|| {
                rec.project_dir
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            });
        let effective_scope = match scope.map(str::trim).filter(|s| !s.is_empty()) {
            Some("global") => "global",
            Some("project") => "project",
            _ if rec.scope == "global" => "global",
            _ if rec.scope == "project" => "project",
            _ if target_pdir.as_ref().is_some_and(|p| p.is_dir()) => "project",
            _ => "global",
        };

        let home_dir = std::env::var_os("WPMMCC_AGENT_HOME_DIR")
            .map(PathBuf::from)
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| bus.profile.data_dir.clone());
        let backups_dir = bus.membership_backups_dir();
        let adapters_override = bus.profile.resolve_registry_asset("agent-adapters.json");
        let override_opt = adapters_override.is_file().then_some(adapters_override.as_path());

        let agents_to_clean = if target_agents.is_empty() {
            rec.target_agents.clone()
        } else {
            target_agents.to_vec()
        };

        let mut removed_paths = Vec::new();
        let mut updated_agents = Vec::new();
        let mut cfgs = read_agent_configs(&agent_cfg_file)?;

        for ag in &agents_to_clean {
            let safe_ag = sanitize_slug(ag)?;
            let mounted_md = plugins_root
                .join(&safe_ag)
                .join(&rec.slug)
                .join("SKILL.md");
            if mounted_md.is_file() {
                fs::remove_file(&mounted_md).map_err(|e| {
                    ext_err(ErrorCode::InternalError, format!("删除挂载 Skill 文件失败: {e}"), "")
                })?;
                removed_paths.push(mounted_md.to_string_lossy().to_string());
                if let Some(parent) = mounted_md.parent() {
                    let _ = fs::remove_dir(parent);
                }
            }

            if matches!(rec.kind.as_str(), "mcp_stdio" | "mcp_http") {
                if let Some(p) = remove_mcp_extension_for_agent(
                    &home_dir,
                    target_pdir.as_deref(),
                    &backups_dir,
                    &safe_ag,
                    &rec.slug,
                    effective_scope,
                    override_opt,
                )
                .map_err(|e| {
                    ext_err(
                        ErrorCode::InternalError,
                        format!("从 Agent `{safe_ag}` 卸载 MCP 扩展 `{}` 失败: {e}", rec.slug),
                        "",
                    )
                })? {
                    removed_paths.push(p.to_string_lossy().to_string());
                }
                let mcp_manifest_path = plugins_root.join(&safe_ag).join("mcp_servers.json");
                if mcp_manifest_path.is_file() {
                    let raw = fs::read_to_string(&mcp_manifest_path).map_err(|e| {
                        ext_err(ErrorCode::InternalError, format!("读取 MCP 挂载清单失败: {e}"), "")
                    })?;
                    let mut root = serde_json::from_str::<Value>(&raw).map_err(|e| {
                        ext_err(ErrorCode::InternalError, format!("解析 MCP 挂载清单失败: {e}"), "")
                    })?;
                    if let Some(servers) = root.get_mut("mcpServers").and_then(|v| v.as_object_mut()) {
                        servers.remove(&rec.slug);
                    }
                    atomic_write_json(&mcp_manifest_path, &root)
                        .map_err(|e| ext_err(ErrorCode::InternalError, format!("更新 MCP 挂载清单失败: {e}"), ""))?;
                }
            } else {
                if let Some(p) = remove_skill_for_agent(
                    &home_dir,
                    target_pdir.as_deref(),
                    &backups_dir,
                    &safe_ag,
                    &rec.slug,
                    effective_scope,
                    override_opt,
                )
                .map_err(|e| {
                    ext_err(
                        ErrorCode::InternalError,
                        format!("从 Agent `{safe_ag}` 卸载 Skill `{}` 失败: {e}", rec.slug),
                        "",
                    )
                })? {
                    removed_paths.push(p.to_string_lossy().to_string());
                }
                let plug_manifest = plugins_root
                    .join(&safe_ag)
                    .join("plugins")
                    .join(format!("{}.json", rec.slug));
                if plug_manifest.is_file() {
                    fs::remove_file(&plug_manifest).map_err(|e| {
                        ext_err(ErrorCode::InternalError, format!("删除插件清单失败: {e}"), "")
                    })?;
                    removed_paths.push(plug_manifest.to_string_lossy().to_string());
                }
            }

            if let Some(cfg) = cfgs.iter_mut().find(|c| c.agent_id == safe_ag) {
                cfg.enabled_plugins.retain(|p| p != &rec.slug);
                if let Ok(mut root_map) =
                    serde_json::from_str::<serde_json::Map<String, Value>>(&cfg.mcp_extra_servers_json)
                {
                    if let Some(servers) = root_map.get_mut("mcpServers").and_then(|v| v.as_object_mut())
                    {
                        servers.remove(&rec.slug);
                    }
                    cfg.mcp_extra_servers_json =
                        serde_json::to_string_pretty(&Value::Object(root_map))
                            .unwrap_or_else(|_| "{}".into());
                }
                cfg.updated_at = Utc::now().to_rfc3339();
            }
            updated_agents.push(safe_ag);
        }

        for mp in &rec.mounted_paths {
            let p = Path::new(mp);
            if p.is_file()
                && (p.starts_with(&plugins_root)
                    || target_pdir.as_ref().is_some_and(|pd| p.starts_with(pd)))
                && (p.file_name().and_then(|s| s.to_str()) == Some("SKILL.md")
                    || p.file_name().and_then(|s| s.to_str()) == Some(&format!("{}.mdc", rec.slug))
                    || p.file_name().and_then(|s| s.to_str()) == Some(&format!("{}.json", rec.slug)))
            {
                fs::remove_file(p).map_err(|e| {
                    ext_err(ErrorCode::InternalError, format!("清理扩展文件 `{}` 失败: {e}", p.display()), "")
                })?;
                removed_paths.push(mp.clone());
            }
        }

        if !cfgs.is_empty() {
            atomic_write_json(&agent_cfg_file, &cfgs)
                .map_err(|e| ext_err(ErrorCode::InternalError, format!("保存 Agent 扩展配置失败: {e}"), ""))?;
        }

        ledger
            .extensions
            .retain(|r| r.extension_id != rec.extension_id && r.slug != rec.slug);
        write_json_0600(&ledger_path, &ledger)?;
        sync_partition_installed_extensions(bus, &ws.workspace_id, &ledger.extensions)?;

        Ok(json!({
            "uninstalled": true,
            "extension_id": rec.extension_id,
            "slug": rec.slug,
            "removed_paths": removed_paths,
            "updated_agents": updated_agents,
        }))
    }

    /// R03 <-> R15 shared revocation helper: cleanly removes org-mounted Skill/MCP/Plugin files and
    /// surgical Agent entries recorded in `WorkspacePartitionStore::installed_extensions` without
    /// deleting unrelated user configs (e.g. `~/.claude.json`), failing closed on error.
    pub fn uninstall_extension_record_for_revocation(
        ext: &Value,
        canonical_ws_root: &Path,
    ) -> Result<(), String> {
        let parsed = serde_json::from_value::<InstalledExtensionRecord>(ext.clone()).ok();
        let raw_slug = parsed
            .as_ref()
            .map(|r| r.slug.clone())
            .or_else(|| ext.get("slug").and_then(|v| v.as_str()).map(str::to_string))
            .or_else(|| {
                ext.get("extension_id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.rsplit('/').next().unwrap_or(s).trim_end_matches(".md").to_string())
            })
            .unwrap_or_default();
        let safe_slug = sanitize_slug(&raw_slug).map_err(|e| e.message)?;
        let kind = parsed
            .as_ref()
            .map(|r| r.kind.clone())
            .or_else(|| ext.get("kind").and_then(|v| v.as_str()).map(str::to_string))
            .unwrap_or_else(|| "skill_md".to_string());
        let target_agents: Vec<String> = parsed
            .as_ref()
            .map(|r| r.target_agents.clone())
            .or_else(|| {
                ext.get("target_agents")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
            })
            .unwrap_or_default();
        let mounted_paths: Vec<String> = parsed
            .as_ref()
            .map(|r| r.mounted_paths.clone())
            .or_else(|| {
                ext.get("mounted_paths")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
            })
            .unwrap_or_default();
        let stored_scope = parsed
            .as_ref()
            .map(|r| r.scope.clone())
            .or_else(|| ext.get("scope").and_then(|v| v.as_str()).map(str::to_string))
            .unwrap_or_default();
        let target_pdir: Option<PathBuf> = parsed
            .as_ref()
            .and_then(|r| r.project_dir.as_deref())
            .or_else(|| ext.get("project_dir").and_then(|v| v.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        let home_dir = dirs::home_dir().unwrap_or_else(|| canonical_ws_root.to_path_buf());
        let backups_dir = std::env::temp_dir().join(format!(
            "wpmmcc-revocation-ext-bk-{}",
            uuid::Uuid::new_v4().simple()
        ));

        let res = (|| -> Result<(), String> {
            for ag in &target_agents {
                let safe_ag = sanitize_slug(ag).map_err(|e| e.message)?;
                let effective_scope = match stored_scope.trim() {
                    "global" => "global",
                    "project" => "project",
                    _ if target_pdir.as_ref().is_some_and(|p| p.is_dir()) => "project",
                    _ => "global",
                };
                if matches!(kind.as_str(), "mcp_stdio" | "mcp_http") {
                    remove_mcp_extension_for_agent(
                        &home_dir,
                        target_pdir.as_deref(),
                        &backups_dir,
                        &safe_ag,
                        &safe_slug,
                        effective_scope,
                        None,
                    )
                    .map_err(|e| {
                        format!("撤权清理 Agent `{safe_ag}` MCP 扩展 `{safe_slug}` 失败: {e}")
                    })?;
                } else {
                    remove_skill_for_agent(
                        &home_dir,
                        target_pdir.as_deref(),
                        &backups_dir,
                        &safe_ag,
                        &safe_slug,
                        effective_scope,
                        None,
                    )
                    .map_err(|e| {
                        format!("撤权清理 Agent `{safe_ag}` Skill `{safe_slug}` 失败: {e}")
                    })?;
                }
            }

            for mp in &mounted_paths {
                let p = Path::new(mp);
                let canon_p = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
                let inside_ws =
                    canon_p.starts_with(canonical_ws_root) || p.starts_with(canonical_ws_root);
                if !inside_ws || !p.is_file() {
                    continue;
                }
                let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if fname == "SKILL.md"
                    || fname == format!("{safe_slug}.mdc")
                    || fname == format!("{safe_slug}.json")
                {
                    fs::remove_file(p).map_err(|e| {
                        format!("撤权清理工作空间扩展文件 `{}` 失败: {e}", p.display())
                    })?;
                    if fname == "SKILL.md"
                        && let Some(parent) = p.parent()
                    {
                        let _ = fs::remove_dir(parent);
                    }
                } else if fname == "mcp_servers.json" || fname == ".mcp.json" {
                    let raw = fs::read_to_string(p).map_err(|e| {
                        format!("读取工作空间 MCP 清单 `{}` 失败: {e}", p.display())
                    })?;
                    let mut root: Value = serde_json::from_str(&raw).map_err(|e| {
                        format!("解析工作空间 MCP 清单 `{}` 失败: {e}", p.display())
                    })?;
                    if let Some(servers) = root.get_mut("mcpServers").and_then(|v| v.as_object_mut()) {
                        servers.remove(&safe_slug);
                    }
                    let opts = AtomicWriteOptions {
                        symlink_policy: SymlinkPolicy::SandboxNoEscape(
                            canonical_ws_root.to_path_buf(),
                        ),
                        ..Default::default()
                    };
                    let pretty = serde_json::to_vec_pretty(&root).map_err(|e| e.to_string())?;
                    atomic_write_bytes_with_options(p, &pretty, &opts).map_err(|e| {
                        format!("更新工作空间 MCP 清单 `{}` 失败: {e}", p.display())
                    })?;
                }
            }
            Ok(())
        })();
        let _ = fs::remove_dir_all(&backups_dir);
        res
    }
}

#[allow(unused_imports)]
pub use r15_lifecycle::{
    InstalledExtensionLedger, InstalledExtensionRecord, handle_skill_install_or_upgrade,
    handle_skill_install_or_upgrade_for_workspace, handle_skill_uninstall,
    uninstall_extension_record_for_revocation,
};

#[cfg(test)]
mod tests {
    use super::*;
    use r15_lifecycle::resolve_verified_extension_payload;
    use crate::profile::ProfileConfig;
    use axum::{Router, http::StatusCode, routing::get};
    use tokio::net::TcpListener;
    use uuid::Uuid;

    #[tokio::test]
    async fn r15_real_http_extension_install_upgrade_uninstall_and_html_rejection() {
        let skill_v1 = "---\nname: demo-skill\ndescription: v1\n---\n# Demo Skill v1\n".to_string();
        let skill_v2 = "---\nname: demo-skill\ndescription: v2\n---\n# Demo Skill v2\n".to_string();
        let version_flag = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(1));
        let vf = version_flag.clone();

        let app = Router::new()
            .route(
                "/skill.md",
                get(move || {
                    let vf = vf.clone();
                    let s1 = skill_v1.clone();
                    let s2 = skill_v2.clone();
                    async move {
                        if vf.load(std::sync::atomic::Ordering::SeqCst) == 1 {
                            (StatusCode::OK, s1)
                        } else {
                            (StatusCode::OK, s2)
                        }
                    }
                }),
            )
            .route(
                "/html-error",
                get(|| async { (StatusCode::OK, "<!DOCTYPE html><html><body>404 Not Found</body></html>") }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let tmp = std::env::temp_dir().join(format!("wpmmcc-r15-{}", Uuid::new_v4().simple()));
        let prof = ProfileConfig::resolve_with_home(&tmp, Some("r15test"));
        let bus = CommandBus::new(prof);
        let proj_dir = tmp.join("proj");
        fs::create_dir_all(&proj_dir).unwrap();

        // 1. HTML error page from upstream MUST fail closed!
        let html_item = SkillCatalogItem {
            id: "sk_html_bad".into(),
            slug: "html-bad".into(),
            name: "Bad HTML".into(),
            kind: "skill_md".into(),
            source_tier: "official_vendor".into(),
            primary_category: "ai-agents".into(),
            subcategory: "test".into(),
            category_id: "test".into(),
            category_name: "Test".into(),
            publisher: "Test".into(),
            url: format!("http://127.0.0.1:{}/html-error", addr.port()),
            description: "Bad".into(),
            install_cmd: "SKILL.md".into(),
            skill_markdown: String::new(),
            compatible_agents: vec!["antigravity".into()],
            content_sha256: String::new(),
            lifecycle_state: "active".into(),
            can_publish: true,
        };
        let html_res = resolve_verified_extension_payload(&html_item, "skill_md", None, &tmp).await;
        assert!(html_res.is_err(), "HTML error page MUST fail closed");

        // 2. Real HTTP fetch (without inline override!) -> install -> upgrade -> ledger & partition_state check -> uninstall!
        let url_v1 = format!("http://127.0.0.1:{}/skill.md", addr.port());
        let res1 = handle_skill_install_or_upgrade(
            &bus,
            &CallerContext::HumanUi,
            Some(&proj_dir),
            &url_v1,
            &["antigravity".into()],
            None,
            None,
            Some("project"),
            false,
        )
        .await
        .unwrap();
        assert_eq!(res1["can_publish"], true);
        assert!(res1["upstream_source"].as_str().unwrap().contains("upstream_https:"));
        let sha1 = res1["content_sha256"].as_str().unwrap().to_string();
        let proj_skill = proj_dir.join(".agents/skills/skill/SKILL.md");
        assert!(proj_skill.is_file());
        assert!(fs::read_to_string(&proj_skill).unwrap().contains("Demo Skill v1"));

        // Partition state `installed_extensions` must record the installed extension!
        let part = bus.load_workspace_partition("personal").unwrap();
        assert_eq!(part.installed_extensions.len(), 1);
        assert_eq!(part.installed_extensions[0]["slug"], "skill");
        assert_eq!(part.installed_extensions[0]["content_sha256"], sha1);

        // Upgrade to v2 via real HTTP fetch!
        version_flag.store(2, std::sync::atomic::Ordering::SeqCst);
        let res2 = handle_skill_install_or_upgrade(
            &bus,
            &CallerContext::HumanUi,
            Some(&proj_dir),
            &url_v1,
            &["antigravity".into()],
            None,
            None,
            Some("project"),
            true,
        )
        .await
        .unwrap();
        assert_eq!(res2["upgraded"], true);
        assert_eq!(res2["previous_sha256"], sha1);
        assert_ne!(res2["content_sha256"], sha1);
        assert!(fs::read_to_string(&proj_skill).unwrap().contains("Demo Skill v2"));

        // Uninstall cleanly
        let uninst = handle_skill_uninstall(
            &bus,
            &CallerContext::HumanUi,
            Some(&proj_dir),
            "skill",
            &["antigravity".into()],
            None,
            Some("project"),
        )
        .await
        .unwrap();
        assert_eq!(uninst["uninstalled"], true);
        assert!(!proj_skill.exists());
        let part_after = bus.load_workspace_partition("personal").unwrap();
        assert!(part_after.installed_extensions.is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn r15_multi_agent_rollback_and_revocation_cleanup_preserve_user_configs() {
        let tmp = std::env::temp_dir().join(format!("wpmmcc-r15-rb-{}", Uuid::new_v4().simple()));
        let home = tmp.join("home");
        let proj_dir = tmp.join("proj");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&proj_dir).unwrap();

        let prof = ProfileConfig::resolve_with_home(&home, Some("r15rb"));
        let bus = CommandBus::new(prof);
        let proj_skill_existing = proj_dir.join(".agents/skills/demo-rb/SKILL.md");
        fs::create_dir_all(proj_skill_existing.parent().unwrap()).unwrap();
        fs::write(&proj_skill_existing, "# Original User Skill\n").unwrap();

        // Agent 1 (`antigravity`) writes project skill, Agent 2 (`nonexistent-agent`) fails -> MUST restore Agent 1!
        let err = handle_skill_install_or_upgrade(
            &bus,
            &CallerContext::HumanUi,
            Some(&proj_dir),
            "demo-rb",
            &["antigravity".into(), "nonexistent-agent".into()],
            Some("---\nname: demo-rb\ndescription: rollback\n---\n# Replaced Content\n"),
            None,
            Some("project"),
            false,
        )
        .await
        .expect_err("second invalid agent must fail and trigger rollback");
        assert!(err.message.contains("nonexistent-agent") || err.message.contains("未知"));
        assert_eq!(
            fs::read_to_string(&proj_skill_existing).unwrap(),
            "# Original User Skill\n",
            "agent 1 project skill must be atomically restored on agent 2 failure"
        );

        // Now install cleanly on antigravity + verify scope/project_dir persisted + uninstall via revocation helper
        let ok = handle_skill_install_or_upgrade(
            &bus,
            &CallerContext::HumanUi,
            Some(&proj_dir),
            "demo-rb",
            &["antigravity".into()],
            Some("---\nname: demo-rb\ndescription: ok\n---\n# Installed Skill\n"),
            None,
            Some("project"),
            false,
        )
        .await
        .unwrap();
        assert_eq!(ok["extension"]["scope"], "project");
        assert_eq!(
            ok["extension"]["project_dir"].as_str().unwrap(),
            proj_dir.to_string_lossy().as_ref()
        );
        assert!(fs::read_to_string(&proj_skill_existing).unwrap().contains("Installed Skill"));

        // Also test revocation helper removes project skill & workspace mounted-skills while keeping unrelated files
        let keep_file = proj_dir.join(".agents/skills/keep-other/SKILL.md");
        fs::create_dir_all(keep_file.parent().unwrap()).unwrap();
        fs::write(&keep_file, "# Keep Me\n").unwrap();
        let ws_root = fs::canonicalize(bus.membership_plugins_dir()).unwrap();
        uninstall_extension_record_for_revocation(&ok["extension"], &ws_root).unwrap();
        assert!(!proj_skill_existing.exists());
        assert!(keep_file.is_file());

        let _ = fs::remove_dir_all(&tmp);
    }
}
