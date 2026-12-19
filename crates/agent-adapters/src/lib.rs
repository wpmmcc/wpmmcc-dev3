//! External Agent scanner and surgical 5-step MCP config installer/uninstaller (DOC-06).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use toml_edit::{Array, DocumentMut, Item, Table, Value as TomlValue};
use wpmmcc_protocol::{AdapterChangePreview, AgentAdapterStatus};

const EMBEDDED_ADAPTERS_JSON: &str = include_str!("../../../registry/agent-adapters.json");
const MAX_BACKUPS_PER_AGENT: usize = 5;
const MAX_SYMLINK_DEPTH: usize = 16;
const RULE_BRIDGE_BEGIN: &str = "<!-- wpmmcc-dev:begin -->";
const RULE_BRIDGE_END: &str = "<!-- wpmmcc-dev:end -->";
const CURSOR_MDC_FRONTMATTER: &str =
    "---\ndescription: wpmmcc-dev governance and MCP workflow\nalwaysApply: true\n---";

#[derive(Debug, Clone, Deserialize)]
struct AdapterRegistry {
    adapters: Vec<AdapterEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum DesktopPaths {
    List(Vec<String>),
    ByOs(BTreeMap<String, Vec<String>>),
}

impl Default for DesktopPaths {
    fn default() -> Self {
        Self::List(Vec::new())
    }
}

impl DesktopPaths {
    fn for_current_os(&self) -> &[String] {
        match self {
            Self::List(list) => list.as_slice(),
            Self::ByOs(map) => map
                .get(std::env::consts::OS)
                .map(Vec::as_slice)
                .unwrap_or(&[]),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct AdapterEntry {
    id: String,
    name: String,
    region: String,
    #[serde(default)]
    cli_names: Vec<String>,
    #[serde(default)]
    config_dirs: Vec<String>,
    #[serde(default)]
    desktop_paths: DesktopPaths,
    #[serde(default)]
    skills_dir: Option<String>,
    #[serde(default)]
    rule_bridge_path: Option<String>,
    mcp: McpSpec,
}

#[derive(Debug, Clone, Deserialize)]
struct McpSpec {
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    global_path: Option<String>,
    #[serde(default)]
    global_paths_by_os: BTreeMap<String, String>,
    #[serde(default)]
    project_path: Option<String>,
    format: String,
    root_key: String,
    #[serde(default)]
    server_key: Option<String>,
    install_mode: String,
}

fn mcp_server_entry_key(entry: &AdapterEntry) -> &str {
    entry
        .mcp
        .server_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("wpmmcc-dev")
}

fn effective_supported_scopes(entry: &AdapterEntry) -> String {
    if let Some(ref s) = entry.mcp.scope
        && !s.trim().is_empty()
    {
        return s.trim().to_string();
    }
    match (
        entry.mcp.global_path.is_some() || !entry.mcp.global_paths_by_os.is_empty(),
        entry.mcp.project_path.is_some(),
    ) {
        (true, true) => "global_and_project".to_string(),
        (false, true) => "project".to_string(),
        _ => "global_only".to_string(),
    }
}

fn is_recommended_adapter(agent_id: &str) -> bool {
    matches!(
        agent_id,
        "cursor" | "claude-code" | "trae" | "vscode" | "windsurf" | "antigravity"
    )
}

fn load_registry(override_path: Option<&Path>) -> Vec<AdapterEntry> {
    if let Some(p) = override_path
        && p.is_file()
        && let Ok(raw) = fs::read_to_string(p)
        && let Ok(parsed) = serde_json::from_str::<AdapterRegistry>(&raw)
    {
        return parsed.adapters;
    }
    serde_json::from_str::<AdapterRegistry>(EMBEDDED_ADAPTERS_JSON)
        .map(|r| r.adapters)
        .unwrap_or_default()
}

/// Read-only scan of locally installed external Agent tools (using embedded defaults).
pub fn scan_agents(home_dir: &Path, mcp_bin_path: &Path) -> Vec<AgentAdapterStatus> {
    scan_agents_with_override(home_dir, mcp_bin_path, None)
}

/// Read-only scan using an optional signed Track-B override `agent-adapters.json`.
pub fn scan_agents_with_override(
    home_dir: &Path,
    mcp_bin_path: &Path,
    override_path: Option<&Path>,
) -> Vec<AgentAdapterStatus> {
    scan_agents_scoped(home_dir, None, mcp_bin_path, override_path)
}

/// Read-only scan supporting both project-scoped and global Agent MCP configurations.
pub fn scan_agents_scoped(
    home_dir: &Path,
    project_dir: Option<&Path>,
    mcp_bin_path: &Path,
    override_path: Option<&Path>,
) -> Vec<AgentAdapterStatus> {
    load_registry(override_path)
        .into_iter()
        .map(|entry| inspect_entry_scoped(&entry, home_dir, project_dir, mcp_bin_path))
        .collect()
}

/// Surgical 5-step MCP installation into the selected external Agent config.
pub fn install_adapter(
    home_dir: &Path,
    backups_dir: &Path,
    mcp_bin_path: &Path,
    agent_id: &str,
) -> Result<AgentAdapterStatus, String> {
    install_adapter_with_override(home_dir, backups_dir, mcp_bin_path, agent_id, None)
}

/// Surgical 5-step MCP installation with optional signed override registry.
pub fn install_adapter_with_override(
    home_dir: &Path,
    backups_dir: &Path,
    mcp_bin_path: &Path,
    agent_id: &str,
    override_path: Option<&Path>,
) -> Result<AgentAdapterStatus, String> {
    install_adapter_scoped(
        home_dir,
        None,
        backups_dir,
        mcp_bin_path,
        &[],
        agent_id,
        "global",
        override_path,
    )
}

/// Scoped surgical MCP installation (`scope`: `"project"` or `"global"`), supporting
/// extra CLI arguments (e.g. `["--profile", "beta0"]`) and native Antigravity plugin bundles.
#[allow(clippy::too_many_arguments)]
pub fn install_adapter_scoped(
    home_dir: &Path,
    project_dir: Option<&Path>,
    backups_dir: &Path,
    mcp_bin_path: &Path,
    extra_args: &[String],
    agent_id: &str,
    scope: &str,
    override_path: Option<&Path>,
) -> Result<AgentAdapterStatus, String> {
    let registry = load_registry(override_path);
    let entry = registry
        .into_iter()
        .find(|a| a.id == agent_id)
        .ok_or_else(|| format!("未知的 Agent 适配器 `{agent_id}`"))?;
    let server_key = mcp_server_entry_key(&entry);
    let rule_path_override = rule_bridge_rel_path_for_entry(&entry);

    let is_project = scope.trim().eq_ignore_ascii_case("project");
    if is_project {
        if entry.mcp.scope.as_deref() == Some("global_only") {
            return Err(format!(
                "适配器 `{}` 仅支持全局安装 (global_only)，不支持项目级 (project) 配置",
                entry.id
            ));
        }
        let pdir = project_dir
            .ok_or_else(|| "项目级接入需要先打开或指定项目目录".to_string())?;
        let target_rel = entry.mcp.project_path.as_deref().unwrap_or(".mcp.json");
        let target_path = pdir.join(target_rel);
        let safe_target = resolve_project_target(pdir, &target_path)?;

        backup_if_exists(&safe_target, backups_dir, agent_id)?;

        let existing = fs::read_to_string(&safe_target).unwrap_or_default();
        let updated = match entry.mcp.format.as_str() {
            "toml" => upsert_toml_mcp(
                &existing,
                &entry.mcp.root_key,
                server_key,
                mcp_bin_path,
                extra_args,
            )?,
            _ => upsert_json_mcp(
                &existing,
                &entry.mcp.root_key,
                server_key,
                mcp_bin_path,
                extra_args,
                entry.id == "opencode",
            )?,
        };
        atomic_write_with_policy(&target_path, &updated, WritePolicy::Project { root: pdir })?;

        let project_skill_path = pdir.join(".agents/skills/wpmmcc-dev/SKILL.md");
        atomic_write_with_policy(
            &project_skill_path,
            render_wpmmcc_skill_md(),
            WritePolicy::Project { root: pdir },
        )?;

        sync_agent_rule_bridge_with_backup(pdir, &entry.id, rule_path_override, backups_dir)?;

        if entry.id == "antigravity" {
            let plugin_root = pdir.join(".agents/plugins/wpmmcc-dev");
            let write_mcp = target_path != plugin_root.join("mcp_config.json");
            write_antigravity_plugin_bundle(
                &plugin_root,
                Some(pdir),
                backups_dir,
                mcp_bin_path,
                extra_args,
                write_mcp,
            )?;
        }

        return Ok(inspect_entry_scoped(
            &entry,
            home_dir,
            Some(pdir),
            mcp_bin_path,
        ));
    }

    if entry.mcp.scope.as_deref() == Some("project") {
        return Err(format!(
            "适配器 `{}` 仅支持项目级接入 (project)，请先打开项目目录并执行项目级安装",
            entry.id
        ));
    }

    if entry.mcp.install_mode == "guided_manual_global" {
        let _ = sync_skill_file(&entry, home_dir);
        if let Some(pdir) = project_dir {
            sync_agent_rule_bridge_with_backup(pdir, &entry.id, rule_path_override, backups_dir)?;
        }
        return Ok(inspect_entry_scoped(
            &entry,
            home_dir,
            project_dir,
            mcp_bin_path,
        ));
    }

    let target_path = resolve_global_mcp_path(&entry, home_dir)
        .ok_or_else(|| format!("`{agent_id}` 未声明配置文件路径"))?;
    let resolved_global = resolve_global_write_target(&target_path)?;

    backup_if_exists(&resolved_global, backups_dir, agent_id)?;

    let existing = fs::read_to_string(&resolved_global).unwrap_or_default();
    let updated = match entry.mcp.format.as_str() {
        "toml" => upsert_toml_mcp(
            &existing,
            &entry.mcp.root_key,
            server_key,
            mcp_bin_path,
            extra_args,
        )?,
        _ => upsert_json_mcp(
            &existing,
            &entry.mcp.root_key,
            server_key,
            mcp_bin_path,
            extra_args,
            entry.id == "opencode",
        )?,
    };

    atomic_write_with_policy(&target_path, &updated, WritePolicy::GlobalConfig)?;
    sync_skill_file(&entry, home_dir)?;
    if let Some(pdir) = project_dir {
        sync_agent_rule_bridge_with_backup(pdir, &entry.id, rule_path_override, backups_dir)?;
    }

    if entry.id == "antigravity" {
        let plugin_root = home_dir.join(".gemini/config/plugins/wpmmcc-dev");
        let write_mcp = target_path != plugin_root.join("mcp_config.json");
        write_antigravity_plugin_bundle(
            &plugin_root,
            None,
            backups_dir,
            mcp_bin_path,
            extra_args,
            write_mcp,
        )?;
    }

    Ok(inspect_entry_scoped(
        &entry,
        home_dir,
        project_dir,
        mcp_bin_path,
    ))
}

/// Surgical removal of only the `wpmmcc-dev` entry while preserving all user MCP servers.
pub fn uninstall_adapter(
    home_dir: &Path,
    backups_dir: &Path,
    agent_id: &str,
) -> Result<AgentAdapterStatus, String> {
    uninstall_adapter_with_override(home_dir, backups_dir, agent_id, None)
}

/// Surgical removal with optional signed override registry.
pub fn uninstall_adapter_with_override(
    home_dir: &Path,
    backups_dir: &Path,
    agent_id: &str,
    override_path: Option<&Path>,
) -> Result<AgentAdapterStatus, String> {
    uninstall_adapter_scoped(home_dir, None, backups_dir, agent_id, "global", override_path)
}

/// Scoped surgical removal of `wpmmcc-dev` (`scope`: `"project"` or `"global"`),
/// cleaning up Antigravity native plugin bundles when applicable.
pub fn uninstall_adapter_scoped(
    home_dir: &Path,
    project_dir: Option<&Path>,
    backups_dir: &Path,
    agent_id: &str,
    scope: &str,
    override_path: Option<&Path>,
) -> Result<AgentAdapterStatus, String> {
    let registry = load_registry(override_path);
    let entry = registry
        .iter()
        .find(|a| a.id == agent_id)
        .cloned()
        .ok_or_else(|| format!("未知的 Agent 适配器 `{agent_id}`"))?;
    let server_key = mcp_server_entry_key(&entry);
    let rule_path_override = rule_bridge_rel_path_for_entry(&entry);

    let is_project = scope.trim().eq_ignore_ascii_case("project");
    if is_project {
        if entry.mcp.scope.as_deref() == Some("global_only") {
            return Err(format!(
                "适配器 `{}` 仅支持全局卸载 (global_only)，不支持项目级 (project) 配置",
                entry.id
            ));
        }
        let pdir = project_dir
            .ok_or_else(|| "项目级卸载需要先打开或指定项目目录".to_string())?;
        let target_rel = entry.mcp.project_path.as_deref().unwrap_or(".mcp.json");
        let target_path = pdir.join(target_rel);
        let safe_target = resolve_project_target(pdir, &target_path)?;

        if safe_target.is_file() {
            backup_if_exists(&safe_target, backups_dir, agent_id)?;
            let existing = fs::read_to_string(&safe_target).map_err(|e| e.to_string())?;
            let updated = match entry.mcp.format.as_str() {
                "toml" => remove_toml_mcp(&existing, &entry.mcp.root_key, server_key)?,
                _ => remove_json_mcp(
                    &existing,
                    &entry.mcp.root_key,
                    server_key,
                    entry.id == "opencode",
                )?,
            };
            atomic_write_with_policy(&target_path, &updated, WritePolicy::Project { root: pdir })?;
        }

        if !any_other_project_adapter_active(&registry, &entry.id, pdir) {
            let project_skill_path = pdir.join(".agents/skills/wpmmcc-dev/SKILL.md");
            if let Ok(safe_skill) = resolve_project_target(pdir, &project_skill_path)
                && safe_skill.is_file()
            {
                let _ = fs::remove_file(&safe_skill);
                if let Some(parent) = safe_skill.parent() {
                    let _ = fs::remove_dir(parent);
                }
            }
        }

        if !any_other_adapter_shares_rule_bridge(&registry, &entry, home_dir, Some(pdir)) {
            remove_agent_rule_bridge_with_backup(pdir, &entry.id, rule_path_override, backups_dir)?;
        }

        if entry.id == "antigravity" {
            let plugin_root = pdir.join(".agents/plugins/wpmmcc-dev");
            remove_antigravity_plugin_bundle(&plugin_root, Some(pdir), backups_dir)?;
        }

        return Ok(inspect_entry_scoped(
            &entry,
            home_dir,
            Some(pdir),
            Path::new("wpmmcc-dev-mcp"),
        ));
    }

    if entry.mcp.scope.as_deref() == Some("project") {
        return Err(format!(
            "适配器 `{}` 仅支持项目级接入 (project)，请先打开项目目录并执行项目级安装",
            entry.id
        ));
    }

    // guided_manual_global: no writable global MCP path — clear skills / optional project bridge only.
    if entry.mcp.install_mode == "guided_manual_global" {
        if let Some(pdir) = project_dir {
            if let Some(rel) = entry.mcp.project_path.as_deref() {
                let target_path = pdir.join(rel);
                if let Ok(safe_target) = resolve_project_target(pdir, &target_path)
                    && safe_target.is_file()
                {
                    backup_if_exists(&safe_target, backups_dir, agent_id)?;
                    let existing = fs::read_to_string(&safe_target).map_err(|e| e.to_string())?;
                    let updated = remove_json_mcp(
                        &existing,
                        &entry.mcp.root_key,
                        server_key,
                        false,
                    )?;
                    atomic_write_with_policy(
                        &target_path,
                        &updated,
                        WritePolicy::Project { root: pdir },
                    )?;
                }
            }
            if !any_other_adapter_shares_rule_bridge(&registry, &entry, home_dir, Some(pdir)) {
                remove_agent_rule_bridge_with_backup(
                    pdir,
                    &entry.id,
                    rule_path_override,
                    backups_dir,
                )?;
            }
        }
        if !any_other_global_adapter_shares_skill(&registry, &entry, home_dir) {
            remove_skill_file(&entry, home_dir);
        }
        return Ok(inspect_entry_scoped(
            &entry,
            home_dir,
            project_dir,
            Path::new("wpmmcc-dev-mcp"),
        ));
    }

    let target_path = resolve_global_mcp_path(&entry, home_dir)
        .ok_or_else(|| format!("`{agent_id}` 未声明配置文件路径"))?;
    let resolved_global = resolve_global_write_target(&target_path)?;

    if resolved_global.is_file() {
        backup_if_exists(&resolved_global, backups_dir, agent_id)?;
        let existing = fs::read_to_string(&resolved_global).map_err(|e| e.to_string())?;
        let updated = match entry.mcp.format.as_str() {
            "toml" => remove_toml_mcp(&existing, &entry.mcp.root_key, server_key)?,
            _ => remove_json_mcp(
                &existing,
                &entry.mcp.root_key,
                server_key,
                entry.id == "opencode",
            )?,
        };
        atomic_write_with_policy(&target_path, &updated, WritePolicy::GlobalConfig)?;
    }

    if !any_other_global_adapter_shares_skill(&registry, &entry, home_dir) {
        remove_skill_file(&entry, home_dir);
    }
    if let Some(pdir) = project_dir
        && !any_other_adapter_shares_rule_bridge(&registry, &entry, home_dir, Some(pdir))
    {
        remove_agent_rule_bridge_with_backup(pdir, &entry.id, rule_path_override, backups_dir)?;
    }
    if entry.id == "antigravity" {
        let plugin_root = home_dir.join(".gemini/config/plugins/wpmmcc-dev");
        remove_antigravity_plugin_bundle(&plugin_root, None, backups_dir)?;
    }

    Ok(inspect_entry_scoped(
        &entry,
        home_dir,
        project_dir,
        Path::new("wpmmcc-dev-mcp"),
    ))
}

/// Declarative, read-only preview of installing/updating an external Agent MCP config (`A11`).
/// Computes the exact target path, action (`"create"` / `"update"` / `"noop"`), and a readable
/// unified diff preview without mutating any files or directories on disk.
#[allow(clippy::too_many_arguments)]
pub fn preview_adapter_install(
    home_dir: &Path,
    project_dir: Option<&Path>,
    mcp_bin_path: &Path,
    extra_args: &[String],
    agent_id: &str,
    scope: &str,
    override_path: Option<&Path>,
) -> Result<AdapterChangePreview, String> {
    let registry = load_registry(override_path);
    let entry = registry
        .into_iter()
        .find(|a| a.id == agent_id)
        .ok_or_else(|| format!("未知的 Agent 适配器 `{agent_id}`"))?;
    let server_key = mcp_server_entry_key(&entry);

    let is_project = scope.trim().eq_ignore_ascii_case("project");
    let normalized_scope = if is_project { "project" } else { "global" };

    let (target_path, resolved_target) = if is_project {
        if entry.mcp.scope.as_deref() == Some("global_only") {
            return Err(format!(
                "适配器 `{}` 仅支持全局安装 (global_only)，不支持项目级 (project) 配置",
                entry.id
            ));
        }
        let pdir = project_dir
            .ok_or_else(|| "项目级接入需要先打开或指定项目目录".to_string())?;
        let target_rel = entry.mcp.project_path.as_deref().unwrap_or(".mcp.json");
        let target = pdir.join(target_rel);
        let safe = resolve_project_target(pdir, &target)?;
        (target, safe)
    } else {
        if entry.mcp.scope.as_deref() == Some("project") {
            return Err(format!(
                "适配器 `{}` 仅支持项目级接入 (project)，请先打开项目目录并执行项目级安装",
                entry.id
            ));
        }
        if entry.mcp.install_mode == "guided_manual_global" {
            let display_target = resolve_global_mcp_path(&entry, home_dir)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| "manual".to_string());
            return Ok(AdapterChangePreview {
                agent_id: entry.id,
                scope: normalized_scope.to_string(),
                target_path: display_target,
                action: "noop".to_string(),
                diff_preview: format!(
                    "# guided_manual_global: 请手动粘贴以下 MCP 片段\n{}",
                    guided_json_snippet(mcp_bin_path)
                ),
            });
        }
        let target = resolve_global_mcp_path(&entry, home_dir)
            .ok_or_else(|| format!("`{agent_id}` 未声明配置文件路径"))?;
        let resolved = resolve_global_write_target(&target)?;
        (target, resolved)
    };

    let existed = resolved_target.is_file();
    let existing = if existed {
        fs::read_to_string(&resolved_target).map_err(|e| e.to_string())?
    } else {
        String::new()
    };

    let updated = match entry.mcp.format.as_str() {
        "toml" => upsert_toml_mcp(
            &existing,
            &entry.mcp.root_key,
            server_key,
            mcp_bin_path,
            extra_args,
        )?,
        _ => upsert_json_mcp(
            &existing,
            &entry.mcp.root_key,
            server_key,
            mcp_bin_path,
            extra_args,
            entry.id == "opencode",
        )?,
    };

    let action = if !existed {
        "create"
    } else if existing == updated {
        "noop"
    } else {
        "update"
    };
    let display_path = target_path.to_string_lossy().to_string();
    let diff_preview = build_diff_preview(&display_path, &existing, &updated);

    Ok(AdapterChangePreview {
        agent_id: entry.id,
        scope: normalized_scope.to_string(),
        target_path: display_path,
        action: action.to_string(),
        diff_preview,
    })
}

/// Declarative, read-only preview of uninstalling an external Agent MCP config (`A11`).
/// Computes the exact target path, action (`"remove"` / `"noop"`), and a readable diff preview
/// without mutating disk.
pub fn preview_adapter_uninstall(
    home_dir: &Path,
    project_dir: Option<&Path>,
    agent_id: &str,
    scope: &str,
    override_path: Option<&Path>,
) -> Result<AdapterChangePreview, String> {
    let registry = load_registry(override_path);
    let entry = registry
        .into_iter()
        .find(|a| a.id == agent_id)
        .ok_or_else(|| format!("未知的 Agent 适配器 `{agent_id}`"))?;
    let server_key = mcp_server_entry_key(&entry);

    let is_project = scope.trim().eq_ignore_ascii_case("project");
    let normalized_scope = if is_project { "project" } else { "global" };

    let (target_path, resolved_target) = if is_project {
        if entry.mcp.scope.as_deref() == Some("global_only") {
            return Err(format!(
                "适配器 `{}` 仅支持全局卸载 (global_only)，不支持项目级 (project) 配置",
                entry.id
            ));
        }
        let pdir = project_dir
            .ok_or_else(|| "项目级卸载需要先打开或指定项目目录".to_string())?;
        let target_rel = entry.mcp.project_path.as_deref().unwrap_or(".mcp.json");
        let target = pdir.join(target_rel);
        let safe = resolve_project_target(pdir, &target)?;
        (target, safe)
    } else {
        if entry.mcp.scope.as_deref() == Some("project") {
            return Err(format!(
                "适配器 `{}` 仅支持项目级接入 (project)，请先打开项目目录并执行项目级安装",
                entry.id
            ));
        }
        let target = resolve_global_mcp_path(&entry, home_dir)
            .ok_or_else(|| format!("`{agent_id}` 未声明配置文件路径"))?;
        let resolved = resolve_global_write_target(&target)?;
        (target, resolved)
    };

    let display_path = target_path.to_string_lossy().to_string();
    if !resolved_target.is_file() {
        return Ok(AdapterChangePreview {
            agent_id: entry.id,
            scope: normalized_scope.to_string(),
            target_path: display_path,
            action: "noop".to_string(),
            diff_preview: "(no changes: target config does not exist)".to_string(),
        });
    }

    let existing = fs::read_to_string(&resolved_target).map_err(|e| e.to_string())?;
    let updated = match entry.mcp.format.as_str() {
        "toml" => remove_toml_mcp(&existing, &entry.mcp.root_key, server_key)?,
        _ => remove_json_mcp(
            &existing,
            &entry.mcp.root_key,
            server_key,
            entry.id == "opencode",
        )?,
    };

    let action = if existing == updated { "noop" } else { "remove" };
    let diff_preview = build_diff_preview(&display_path, &existing, &updated);

    Ok(AdapterChangePreview {
        agent_id: entry.id,
        scope: normalized_scope.to_string(),
        target_path: display_path,
        action: action.to_string(),
        diff_preview,
    })
}

fn build_diff_preview(path_label: &str, before: &str, after: &str) -> String {
    if before == after {
        return "(no changes)".to_string();
    }
    let old_lines: Vec<&str> = before.lines().collect();
    let new_lines: Vec<&str> = after.lines().collect();

    // Trim matching prefix & suffix lines for compact, readable unified-style output.
    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut old_end = old_lines.len();
    let mut new_end = new_lines.len();
    while old_end > prefix
        && new_end > prefix
        && old_lines[old_end - 1] == new_lines[new_end - 1]
    {
        old_end -= 1;
        new_end -= 1;
    }

    let ctx_before_start = prefix.saturating_sub(2);
    let ctx_after_old_end = (old_end + 2).min(old_lines.len());
    let mut out = String::new();
    out.push_str(&format!("--- {path_label} (before)\n"));
    out.push_str(&format!("+++ {path_label} (after)\n"));
    for line in &old_lines[ctx_before_start..prefix] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    for line in &old_lines[prefix..old_end] {
        out.push('-');
        out.push_str(line);
        out.push('\n');
    }
    for line in &new_lines[prefix..new_end] {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    for line in &old_lines[old_end..ctx_after_old_end] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn any_other_project_adapter_active(
    registry: &[AdapterEntry],
    exclude_agent_id: &str,
    project_dir: &Path,
) -> bool {
    registry.iter().any(|other| {
        if other.id == exclude_agent_id || other.mcp.scope.as_deref() == Some("global_only") {
            return false;
        }
        let Some(proj_rel) = other.mcp.project_path.as_deref() else {
            return false;
        };
        let proj_path = project_dir.join(proj_rel);
        fs::read_to_string(proj_path).ok().is_some_and(|content| {
            has_wpmmcc_entry(
                &content,
                &other.mcp.format,
                &other.mcp.root_key,
                mcp_server_entry_key(other),
            )
        })
    })
}

fn any_other_global_adapter_shares_skill(
    registry: &[AdapterEntry],
    current: &AdapterEntry,
    home_dir: &Path,
) -> bool {
    let Some(my_skill) = resolve_skills_md_path(current, home_dir) else {
        return false;
    };
    registry.iter().any(|other| {
        if other.id == current.id {
            return false;
        }
        if resolve_skills_md_path(other, home_dir).as_ref() != Some(&my_skill) {
            return false;
        }
        let other_key = mcp_server_entry_key(other);
        resolve_global_mcp_path(other, home_dir)
            .and_then(|p| fs::read_to_string(p).ok())
            .is_some_and(|c| {
                has_wpmmcc_entry(&c, &other.mcp.format, &other.mcp.root_key, other_key)
            })
    })
}

fn any_other_adapter_shares_rule_bridge(
    registry: &[AdapterEntry],
    current: &AdapterEntry,
    home_dir: &Path,
    project_dir: Option<&Path>,
) -> bool {
    let Some(my_bridge) = rule_bridge_rel_path_for_entry(current) else {
        return false;
    };
    registry.iter().any(|other| {
        if other.id == current.id {
            return false;
        }
        if rule_bridge_rel_path_for_entry(other) != Some(my_bridge) {
            return false;
        }
        let other_key = mcp_server_entry_key(other);
        let project_active = project_dir.is_some_and(|pdir| {
            other.mcp.scope.as_deref() != Some("global_only")
                && other
                    .mcp
                    .project_path
                    .as_deref()
                    .and_then(|rel| fs::read_to_string(pdir.join(rel)).ok())
                    .is_some_and(|c| {
                        has_wpmmcc_entry(&c, &other.mcp.format, &other.mcp.root_key, other_key)
                    })
        });
        if project_active {
            return true;
        }
        resolve_global_mcp_path(other, home_dir)
            .and_then(|p| fs::read_to_string(p).ok())
            .is_some_and(|c| {
                has_wpmmcc_entry(&c, &other.mcp.format, &other.mcp.root_key, other_key)
            })
    })
}

fn inspect_entry_scoped(
    entry: &AdapterEntry,
    home_dir: &Path,
    project_dir: Option<&Path>,
    mcp_bin_path: &Path,
) -> AgentAdapterStatus {
    let server_key = mcp_server_entry_key(entry);
    let supported_scopes = effective_supported_scopes(entry);
    let recommended = is_recommended_adapter(&entry.id);
    let mcp_binary_exists =
        mcp_bin_path.is_file() || binary_in_path(&mcp_bin_path.to_string_lossy());

    let installed_dir = entry
        .config_dirs
        .iter()
        .any(|d| expand_path_vars(d, home_dir).exists());
    let installed_desktop = entry
        .desktop_paths
        .for_current_os()
        .iter()
        .any(|d| expand_path_vars(d, home_dir).exists());
    let installed_cli = entry.cli_names.iter().any(|c| {
        let Some(bin_path) = resolve_cli_binary_path(c, home_dir) else {
            return false;
        };
        !(entry.id == "cursor"
            && c == "cursor"
            && is_cursor_wrapper_shim(&bin_path)
            && !installed_desktop)
    });

    // Check project-scoped MCP config first ONLY for adapters that actually support project scope.
    if let Some(pdir) = project_dir
        && entry.mcp.scope.as_deref() != Some("global_only")
        && let Some(proj_rel) = entry.mcp.project_path.as_deref()
    {
        let proj_cfg_path = pdir.join(proj_rel);
        if let Ok(content) = fs::read_to_string(&proj_cfg_path)
            && has_wpmmcc_entry(&content, &entry.mcp.format, &entry.mcp.root_key, server_key)
        {
            let status = if mcp_binary_exists
                && matches_expected_mcp_command(
                    &content,
                    &entry.mcp.format,
                    &entry.mcp.root_key,
                    server_key,
                    mcp_bin_path,
                )
            {
                "connected_healthy"
            } else {
                "connected_needs_update"
            };
            let plugin_skill = (entry.id == "antigravity")
                .then(|| pdir.join(".agents/plugins/wpmmcc-dev/skills/wpmmcc-dev/SKILL.md"));
            let proj_skill = pdir.join(".agents/skills/wpmmcc-dev/SKILL.md");
            let skill_md_path = if plugin_skill.as_ref().is_some_and(|p| p.is_file()) {
                plugin_skill
            } else {
                Some(proj_skill)
            };
            let skills_synced = skill_md_path.as_ref().is_some_and(|p| p.is_file());

            return AgentAdapterStatus {
                id: entry.id.clone(),
                name: entry.name.clone(),
                region: entry.region.clone(),
                status: status.to_string(),
                install_mode: entry.mcp.install_mode.clone(),
                config_path: Some(proj_cfg_path.to_string_lossy().to_string()),
                guided_snippet: (entry.mcp.install_mode == "guided_manual_global")
                    .then(|| guided_json_snippet(mcp_bin_path)),
                skills_synced,
                skills_path: skill_md_path.map(|p| p.to_string_lossy().to_string()),
                mcp_binary_exists,
                mcp_handshake_ok: mcp_binary_exists,
                supported_scopes,
                recommended,
            };
        }
    }

    let cfg_path = resolve_global_mcp_path(entry, home_dir);
    let installed_dir = installed_dir
        || (entry.id == "claude-desktop"
            && cfg!(target_os = "windows")
            && cfg_path
                .as_ref()
                .and_then(|p| p.parent())
                .is_some_and(|d| d.exists()));

    let skill_md_path = resolve_skills_md_path(entry, home_dir);
    let global_plugin_skill = (entry.id == "antigravity")
        .then(|| home_dir.join(".gemini/config/plugins/wpmmcc-dev/skills/wpmmcc-dev/SKILL.md"));
    let skills_synced = skill_md_path.as_ref().is_some_and(|p| p.is_file())
        || global_plugin_skill.as_ref().is_some_and(|p| p.is_file());

    let status = if entry.mcp.install_mode == "guided_manual_global" {
        if installed_dir || installed_desktop || installed_cli {
            "guided_manual_ready"
        } else {
            "not_detected"
        }
    } else {
        match cfg_path.as_ref().and_then(|p| fs::read_to_string(p).ok()) {
            Some(content)
                if has_wpmmcc_entry(
                    &content,
                    &entry.mcp.format,
                    &entry.mcp.root_key,
                    server_key,
                ) =>
            {
                if mcp_binary_exists
                    && matches_expected_mcp_command(
                        &content,
                        &entry.mcp.format,
                        &entry.mcp.root_key,
                        server_key,
                        mcp_bin_path,
                    )
                {
                    "connected_healthy"
                } else {
                    "connected_needs_update"
                }
            }
            _ if installed_dir || installed_desktop || installed_cli => "installed_not_connected",
            _ => "not_detected",
        }
    };

    AgentAdapterStatus {
        id: entry.id.clone(),
        name: entry.name.clone(),
        region: entry.region.clone(),
        status: status.to_string(),
        install_mode: entry.mcp.install_mode.clone(),
        config_path: cfg_path.map(|p| p.to_string_lossy().to_string()),
        guided_snippet: (entry.mcp.install_mode == "guided_manual_global")
            .then(|| guided_json_snippet(mcp_bin_path)),
        skills_synced,
        skills_path: skill_md_path.map(|p| p.to_string_lossy().to_string()),
        mcp_binary_exists,
        mcp_handshake_ok: mcp_binary_exists,
        supported_scopes,
        recommended,
    }
}

fn has_wpmmcc_entry(content: &str, format: &str, root_key: &str, server_key: &str) -> bool {
    if format == "toml" {
        if let Ok(doc) = content.parse::<DocumentMut>() {
            return doc
                .get(root_key)
                .and_then(|v| v.as_table())
                .and_then(|t| t.get(server_key))
                .is_some();
        }
        return false;
    }
    let stripped = strip_json_comments(content);
    serde_json::from_str::<serde_json::Value>(&stripped)
        .ok()
        .and_then(|v| v.get(root_key)?.get(server_key).cloned())
        .is_some()
}

/// Normalize executable paths for cross-platform equality comparison:
/// trims surrounding whitespace/quotes, converts `\` to `/`, collapses duplicate slashes,
/// and lowercases Windows-style drive paths (`C:\Users\...` == `c:/users/...`).
pub fn normalize_path_for_compare(p: &str) -> String {
    let mut s = p.trim();
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        s = &s[1..s.len() - 1];
    }
    let s = s
        .strip_prefix(r"\\?\")
        .or_else(|| s.strip_prefix("//?/"))
        .unwrap_or(s);

    let replaced = s.replace('\\', "/");
    let mut collapsed = String::with_capacity(replaced.len());
    let mut prev_slash = false;
    for ch in replaced.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }

    let bytes = collapsed.as_bytes();
    let is_windows_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'/';

    while collapsed.len() > 1 && collapsed.ends_with('/') {
        if is_windows_drive && collapsed.len() == 3 {
            break;
        }
        collapsed.pop();
    }

    if is_windows_drive || cfg!(target_os = "windows") {
        collapsed.to_ascii_lowercase()
    } else {
        collapsed
    }
}

fn extract_configured_command(
    content: &str,
    format: &str,
    root_key: &str,
    server_key: &str,
) -> Option<String> {
    if format == "toml" {
        let doc = content.parse::<DocumentMut>().ok()?;
        let srv = doc
            .get(root_key)?
            .as_table()?
            .get(server_key)?
            .as_table()?;
        let cmd_item = srv.get("command")?;
        if let Some(s) = cmd_item.as_str() {
            return Some(s.to_string());
        }
        if let Some(arr) = cmd_item.as_array() {
            return arr.get(0).and_then(|v| v.as_str()).map(ToString::to_string);
        }
        return None;
    }

    let stripped = strip_json_comments(content);
    let val = serde_json::from_str::<serde_json::Value>(&stripped).ok()?;
    let cmd_val = val.get(root_key)?.get(server_key)?.get("command")?;
    match cmd_val {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Array(arr) => arr
            .first()
            .and_then(|v| v.as_str())
            .map(ToString::to_string),
        _ => None,
    }
}

fn matches_expected_mcp_command(
    content: &str,
    format: &str,
    root_key: &str,
    server_key: &str,
    mcp_bin_path: &Path,
) -> bool {
    let Some(configured) = extract_configured_command(content, format, root_key, server_key) else {
        return false;
    };
    normalize_path_for_compare(&configured)
        == normalize_path_for_compare(&mcp_bin_path.to_string_lossy())
}

fn upsert_json_mcp(
    existing: &str,
    root_key: &str,
    server_key: &str,
    mcp_bin_path: &Path,
    extra_args: &[String],
    opencode_style: bool,
) -> Result<String, String> {
    let mut root: serde_json::Value = if existing.trim().is_empty() {
        serde_json::json!({})
    } else {
        let clean = strip_json_comments(existing);
        serde_json::from_str(&clean).map_err(|e| format!("解析 JSON 配置失败: {e}"))?
    };

    let obj = root
        .as_object_mut()
        .ok_or_else(|| "配置根节点必须是 JSON 对象".to_string())?;
    let servers = obj
        .entry(root_key.to_string())
        .or_insert_with(|| serde_json::json!({}));
    let servers_map = servers
        .as_object_mut()
        .ok_or_else(|| format!("节点 `{root_key}` 必须是 JSON 对象"))?;

    let bin_str = mcp_bin_path.to_string_lossy().to_string();
    let entry_val = if opencode_style {
        let mut cmd = Vec::with_capacity(1 + extra_args.len());
        cmd.push(bin_str);
        cmd.extend(extra_args.iter().cloned());
        serde_json::json!({
            "type": "local",
            "command": cmd
        })
    } else {
        serde_json::json!({
            "command": bin_str,
            "args": extra_args
        })
    };

    if (existing.contains("//") || existing.contains("/*"))
        && let Some(spliced) =
            try_surgical_jsonc_upsert(existing, root_key, server_key, &entry_val)
    {
        return Ok(spliced);
    }

    servers_map.insert(server_key.to_string(), entry_val);
    serde_json::to_string_pretty(&root)
        .map(|s| format!("{s}\n"))
        .map_err(|e| e.to_string())
}

fn remove_json_mcp(
    existing: &str,
    root_key: &str,
    server_key: &str,
    _opencode_style: bool,
) -> Result<String, String> {
    let clean = strip_json_comments(existing);
    let mut root: serde_json::Value =
        serde_json::from_str(&clean).map_err(|e| format!("解析 JSON 配置失败: {e}"))?;

    if (existing.contains("//") || existing.contains("/*"))
        && let Some(spliced) = try_surgical_jsonc_remove(existing, root_key, server_key)
    {
        return Ok(spliced);
    }

    if let Some(servers) = root
        .as_object_mut()
        .and_then(|o| o.get_mut(root_key))
        .and_then(|v| v.as_object_mut())
    {
        servers.remove(server_key);
    }
    serde_json::to_string_pretty(&root)
        .map(|s| format!("{s}\n"))
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone)]
struct JsoncPropSpan {
    key: String,
    key_start: usize,
    value_start: usize,
    value_end: usize,
    comma_after: Option<usize>,
}

fn skip_ws_and_comments(src: &str, mut i: usize) -> usize {
    let bytes = src.as_bytes();
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        break;
    }
    i
}

fn scan_json_string(src: &str, start: usize) -> Option<(usize, String)> {
    let bytes = src.as_bytes();
    if *bytes.get(start)? != b'"' {
        return None;
    }
    let mut i = start + 1;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            let decoded: String = serde_json::from_str(&src[start..=i]).ok()?;
            return Some((i + 1, decoded));
        }
        i += 1;
    }
    None
}

fn scan_balanced_container(src: &str, start: usize, open: u8, close: u8) -> Option<usize> {
    let bytes = src.as_bytes();
    if *bytes.get(start)? != open {
        return None;
    }
    let mut depth = 0usize;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            let (next, _) = scan_json_string(src, i)?;
            i = next;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 >= bytes.len() {
                return None;
            }
            i += 2;
            continue;
        }
        if b == open {
            depth += 1;
        } else if b == close {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(i + 1);
            }
        }
        i += 1;
    }
    None
}

fn scan_json_value(src: &str, start: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let i = skip_ws_and_comments(src, start);
    let b = *bytes.get(i)?;
    match b {
        b'"' => scan_json_string(src, i).map(|(end, _)| end),
        b'{' => scan_balanced_container(src, i, b'{', b'}'),
        b'[' => scan_balanced_container(src, i, b'[', b']'),
        _ => {
            let mut end = i;
            while end < bytes.len() {
                let cur = bytes[end];
                if matches!(cur, b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']') {
                    break;
                }
                if cur == b'/'
                    && matches!(bytes.get(end + 1), Some(&b'/') | Some(&b'*'))
                {
                    break;
                }
                end += 1;
            }
            (end > i).then_some(end)
        }
    }
}

fn find_object_entries(src: &str, obj_open: usize) -> Option<(usize, Vec<JsoncPropSpan>)> {
    let bytes = src.as_bytes();
    if *bytes.get(obj_open)? != b'{' {
        return None;
    }
    let mut entries = Vec::new();
    let mut i = skip_ws_and_comments(src, obj_open + 1);
    if bytes.get(i) == Some(&b'}') {
        return Some((i, entries));
    }
    loop {
        let key_start = i;
        let (after_key, key) = scan_json_string(src, i)?;
        i = skip_ws_and_comments(src, after_key);
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        let value_start = skip_ws_and_comments(src, i + 1);
        let value_end = scan_json_value(src, value_start)?;
        i = skip_ws_and_comments(src, value_end);
        if bytes.get(i) == Some(&b',') {
            let comma_pos = i;
            entries.push(JsoncPropSpan {
                key,
                key_start,
                value_start,
                value_end,
                comma_after: Some(comma_pos),
            });
            i = skip_ws_and_comments(src, comma_pos + 1);
            if bytes.get(i) == Some(&b'}') {
                return Some((i, entries));
            }
        } else if bytes.get(i) == Some(&b'}') {
            entries.push(JsoncPropSpan {
                key,
                key_start,
                value_start,
                value_end,
                comma_after: None,
            });
            return Some((i, entries));
        } else {
            return None;
        }
    }
}

fn line_indent_at(src: &str, pos: usize) -> &str {
    let line_start = src[..pos].rfind('\n').map(|idx| idx + 1).unwrap_or(0);
    let prefix = &src[line_start..pos];
    let ws_len = prefix
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    &prefix[..ws_len]
}

fn format_indented_json_value(val: &serde_json::Value, entry_indent: &str) -> Option<String> {
    let pretty = serde_json::to_string_pretty(val).ok()?;
    let mut lines = pretty.lines();
    let first = lines.next()?;
    let mut out = String::from(first);
    for line in lines {
        out.push('\n');
        out.push_str(entry_indent);
        out.push_str(line);
    }
    Some(out)
}

fn splice_jsonc_object_property(
    src: &str,
    obj_open: usize,
    prop_key: &str,
    prop_val: &serde_json::Value,
) -> Option<String> {
    let (obj_close, entries) = find_object_entries(src, obj_open)?;
    let obj_indent = line_indent_at(src, obj_open);
    let entry_indent = entries
        .first()
        .map(|e| line_indent_at(src, e.key_start).to_string())
        .filter(|ind| !ind.is_empty() || obj_indent.is_empty())
        .unwrap_or_else(|| format!("{obj_indent}  "));
    let indented_val = format_indented_json_value(prop_val, &entry_indent)?;

    if let Some(existing_entry) = entries.iter().find(|e| e.key == prop_key) {
        let mut out = String::with_capacity(src.len() + indented_val.len());
        out.push_str(&src[..existing_entry.value_start]);
        out.push_str(&indented_val);
        out.push_str(&src[existing_entry.value_end..]);
        return Some(out);
    }

    let key_json = serde_json::to_string(prop_key).ok()?;
    let Some(last) = entries.last() else {
        // Empty object `{ ... }`
        if let Some(rel_nl) = src[obj_open + 1..obj_close].rfind('\n') {
            let line_start = obj_open + 1 + rel_nl + 1;
            if src[line_start..obj_close]
                .bytes()
                .all(|b| b == b' ' || b == b'\t')
            {
                let mut out = String::with_capacity(src.len() + indented_val.len() + 32);
                out.push_str(&src[..line_start]);
                out.push_str(&entry_indent);
                out.push_str(&key_json);
                out.push_str(": ");
                out.push_str(&indented_val);
                out.push('\n');
                out.push_str(&src[line_start..]);
                return Some(out);
            }
        }
        let mut out = String::with_capacity(src.len() + indented_val.len() + 32);
        out.push_str(&src[..obj_close]);
        out.push('\n');
        out.push_str(&entry_indent);
        out.push_str(&key_json);
        out.push_str(": ");
        out.push_str(&indented_val);
        out.push('\n');
        out.push_str(obj_indent);
        out.push_str(&src[obj_close..]);
        return Some(out);
    };

    let insert_anchor = last.comma_after.map(|c| c + 1).unwrap_or(last.value_end);
    if let Some(rel_nl) = src[insert_anchor..obj_close].rfind('\n') {
        let line_start = insert_anchor + rel_nl + 1;
        if src[line_start..obj_close]
            .bytes()
            .all(|b| b == b' ' || b == b'\t')
        {
            let mut out = String::with_capacity(src.len() + indented_val.len() + 32);
            out.push_str(&src[..last.value_end]);
            if last.comma_after.is_none() {
                out.push(',');
            }
            out.push_str(&src[last.value_end..line_start]);
            out.push_str(&entry_indent);
            out.push_str(&key_json);
            out.push_str(": ");
            out.push_str(&indented_val);
            out.push('\n');
            out.push_str(&src[line_start..]);
            return Some(out);
        }
    }

    // Single-line object fallback
    let mut out = String::with_capacity(src.len() + indented_val.len() + 32);
    out.push_str(&src[..insert_anchor]);
    if last.comma_after.is_none() {
        out.push_str(", ");
    } else {
        out.push(' ');
    }
    out.push_str(&key_json);
    out.push_str(": ");
    out.push_str(&indented_val);
    out.push_str(&src[insert_anchor..]);
    Some(out)
}

fn remove_jsonc_object_property(src: &str, obj_open: usize, prop_key: &str) -> Option<String> {
    let (_obj_close, entries) = find_object_entries(src, obj_open)?;
    let Some(idx) = entries.iter().position(|e| e.key == prop_key) else {
        return Some(src.to_string());
    };
    let target = &entries[idx];
    let bytes = src.as_bytes();

    let key_line_start = src[..target.key_start]
        .rfind('\n')
        .map(|nl| nl + 1)
        .unwrap_or(0);
    let owns_line_start = key_line_start > obj_open
        && src[key_line_start..target.key_start]
            .bytes()
            .all(|b| b == b' ' || b == b'\t');
    let del_start = if owns_line_start {
        key_line_start
    } else {
        target.key_start
    };

    let base_end = target.comma_after.map(|c| c + 1).unwrap_or(target.value_end);
    let mut ws_end = base_end;
    while ws_end < bytes.len() && matches!(bytes[ws_end], b' ' | b'\t') {
        ws_end += 1;
    }
    let del_end = if owns_line_start
        && bytes.get(ws_end) == Some(&b'\r')
        && bytes.get(ws_end + 1) == Some(&b'\n')
    {
        ws_end + 2
    } else if owns_line_start && bytes.get(ws_end) == Some(&b'\n') {
        ws_end + 1
    } else {
        base_end
    };

    if idx > 0 && target.comma_after.is_none() {
        let prev_comma = entries[idx - 1].comma_after?;
        if prev_comma >= del_start {
            return None;
        }
        let mut out = String::with_capacity(src.len());
        out.push_str(&src[..prev_comma]);
        out.push_str(&src[prev_comma + 1..del_start]);
        out.push_str(&src[del_end..]);
        return Some(out);
    }

    let mut out = String::with_capacity(src.len());
    out.push_str(&src[..del_start]);
    out.push_str(&src[del_end..]);
    Some(out)
}

fn try_surgical_jsonc_upsert(
    existing: &str,
    root_key: &str,
    server_key: &str,
    entry_val: &serde_json::Value,
) -> Option<String> {
    let root_open = skip_ws_and_comments(existing, 0);
    let (_, root_entries) = find_object_entries(existing, root_open)?;
    let candidate = if let Some(mcp_prop) = root_entries.iter().find(|e| e.key == root_key) {
        if *existing.as_bytes().get(mcp_prop.value_start)? != b'{' {
            return None;
        }
        splice_jsonc_object_property(existing, mcp_prop.value_start, server_key, entry_val)?
    } else {
        let mut map = serde_json::Map::new();
        map.insert(server_key.to_string(), entry_val.clone());
        let mcp_obj = serde_json::Value::Object(map);
        splice_jsonc_object_property(existing, root_open, root_key, &mcp_obj)?
    };

    let stripped = strip_json_comments(&candidate);
    let parsed: serde_json::Value = serde_json::from_str(&stripped).ok()?;
    parsed.get(root_key)?.get(server_key)?;
    Some(candidate)
}

fn try_surgical_jsonc_remove(existing: &str, root_key: &str, server_key: &str) -> Option<String> {
    let root_open = skip_ws_and_comments(existing, 0);
    let (_, root_entries) = find_object_entries(existing, root_open)?;
    let Some(mcp_prop) = root_entries.iter().find(|e| e.key == root_key) else {
        return Some(existing.to_string());
    };
    if *existing.as_bytes().get(mcp_prop.value_start)? != b'{' {
        return None;
    }
    let candidate = remove_jsonc_object_property(existing, mcp_prop.value_start, server_key)?;
    let stripped = strip_json_comments(&candidate);
    let parsed: serde_json::Value = serde_json::from_str(&stripped).ok()?;
    if parsed
        .get(root_key)
        .and_then(|v| v.get(server_key))
        .is_some()
    {
        return None;
    }
    Some(candidate)
}

fn upsert_toml_mcp(
    existing: &str,
    root_key: &str,
    server_key: &str,
    mcp_bin_path: &Path,
    extra_args: &[String],
) -> Result<String, String> {
    let mut doc = if existing.trim().is_empty() {
        DocumentMut::new()
    } else {
        existing
            .parse::<DocumentMut>()
            .map_err(|e| format!("解析 TOML 配置失败: {e}"))?
    };

    if !doc.contains_key(root_key) {
        doc[root_key] = Item::Table(Table::new());
    }

    let mut args_arr = Array::new();
    for arg in extra_args {
        args_arr.push(arg.as_str());
    }

    let mut srv = Table::new();
    srv["command"] = toml_edit::value(mcp_bin_path.to_string_lossy().to_string());
    srv["args"] = Item::Value(TomlValue::Array(args_arr));

    let root_tbl = doc[root_key]
        .as_table_mut()
        .ok_or_else(|| format!("TOML 节点 `{root_key}` 不是表"))?;
    root_tbl.insert(server_key, Item::Table(srv));

    Ok(doc.to_string())
}

fn remove_toml_mcp(existing: &str, root_key: &str, server_key: &str) -> Result<String, String> {
    let mut doc = existing
        .parse::<DocumentMut>()
        .map_err(|e| format!("解析 TOML 配置失败: {e}"))?;
    if let Some(tbl) = doc.get_mut(root_key).and_then(|v| v.as_table_mut()) {
        tbl.remove(server_key);
    }
    Ok(doc.to_string())
}

fn parse_backup_timestamp_key(path: &Path) -> Option<u128> {
    let fname = path.file_name()?.to_str()?;
    let without_bak = fname.strip_suffix(".bak")?;
    let (_, ts_part) = without_bak.rsplit_once('.')?;
    if ts_part.len() == 17 && ts_part.bytes().all(|b| b.is_ascii_digit()) {
        ts_part.parse::<u128>().ok()
    } else {
        None
    }
}

fn backup_sort_key(path: &Path) -> (u8, u128, String) {
    if let Some(ts) = parse_backup_timestamp_key(path) {
        return (
            0,
            ts,
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string(),
        );
    }
    let mtime_ms = fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis())
        .unwrap_or(0);
    (
        1,
        mtime_ms,
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string(),
    )
}

fn backup_if_exists(target: &Path, backups_dir: &Path, agent_id: &str) -> Result<(), String> {
    if !target.is_file() {
        return Ok(());
    }
    let agent_bk_dir = backups_dir.join(agent_id);
    fs::create_dir_all(&agent_bk_dir).map_err(|e| e.to_string())?;
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let ts = Utc::now().format("%Y%m%d%H%M%S%3f");
    let bk_path = agent_bk_dir.join(format!("{fname}.{ts}.bak"));
    fs::copy(target, bk_path).map_err(|e| e.to_string())?;

    // Prune older backups beyond MAX_BACKUPS_PER_AGENT sorted chronologically oldest-first.
    if let Ok(entries) = fs::read_dir(&agent_bk_dir) {
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort_by_key(|p| backup_sort_key(p));
        if files.len() > MAX_BACKUPS_PER_AGENT {
            for old in &files[..files.len() - MAX_BACKUPS_PER_AGENT] {
                let _ = fs::remove_file(old);
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum WritePolicy<'a> {
    /// Global agent config file (e.g. `~/.cursor/mcp.json`): follows dotfile symlinks
    /// up to `MAX_SYMLINK_DEPTH`, preserves existing mode, defaults new files to `0o600`.
    GlobalConfig,
    /// Global non-config aux file (e.g. `SKILL.md`): follows symlinks up to `MAX_SYMLINK_DEPTH`,
    /// preserves existing mode, defaults new files to `0o644` (umask).
    GlobalAux,
    /// Project-scoped file inside `root`: rejects any symlink resolving outside `root`,
    /// preserves existing mode, defaults new files to `0o644` (umask).
    Project { root: &'a Path },
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn normalize_path_allowing_missing(path: &Path) -> PathBuf {
    let mut resolved = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => resolved.push(p.as_os_str()),
            Component::RootDir => resolved.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if let Ok(canon) = fs::canonicalize(&resolved) {
                    resolved = canon;
                }
                resolved.pop();
            }
            Component::Normal(seg) => {
                resolved.push(seg);
                if let Ok(canon) = fs::canonicalize(&resolved) {
                    resolved = canon;
                }
            }
        }
    }
    resolved
}

fn resolve_global_write_target(path: &Path) -> Result<PathBuf, String> {
    let mut cur = path.to_path_buf();
    for _ in 0..MAX_SYMLINK_DEPTH {
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = fs::read_link(&cur)
                    .map_err(|e| format!("读取符号链接失败 ({}): {e}", cur.display()))?;
                cur = if target.is_absolute() {
                    target
                } else {
                    cur.parent().unwrap_or_else(|| Path::new(".")).join(target)
                };
            }
            Ok(meta) => {
                if meta.is_dir() {
                    return Err(format!("目标路径是目录，无法覆盖写入: {}", cur.display()));
                }
                return Ok(cur);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(cur);
            }
            Err(e) => {
                return Err(format!("检查目标路径状态失败 ({}): {e}", cur.display()));
            }
        }
    }
    Err(format!(
        "符号链接层级超过最大深度限制 ({MAX_SYMLINK_DEPTH}): {}",
        path.display()
    ))
}

fn resolve_project_target(project_root: &Path, target_path: &Path) -> Result<PathBuf, String> {
    let canonical_root = fs::canonicalize(project_root)
        .map_err(|e| format!("无法解析项目根目录 ({}): {e}", project_root.display()))?;
    let rel = target_path
        .strip_prefix(project_root)
        .or_else(|_| target_path.strip_prefix(&canonical_root))
        .map_err(|_| {
            format!(
                "项目级配置路径 `{}` 越出项目目录 `{}`",
                target_path.display(),
                project_root.display()
            )
        })?;

    let mut cur = canonical_root.clone();
    let mut missing_prefix = false;
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "项目级配置路径包含非法或越界片段: {}",
                    target_path.display()
                ));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                if missing_prefix {
                    continue;
                }
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        let mut link_cur = cur.clone();
                        let mut resolved_non_link = None;
                        for _ in 0..MAX_SYMLINK_DEPTH {
                            let raw_target = fs::read_link(&link_cur).map_err(|e| {
                                format!("读取项目内符号链接失败 ({}): {e}", link_cur.display())
                            })?;
                            let next = if raw_target.is_absolute() {
                                raw_target
                            } else {
                                link_cur
                                    .parent()
                                    .unwrap_or(&canonical_root)
                                    .join(raw_target)
                            };
                            let normalized = normalize_path_allowing_missing(&next);
                            if !normalized.starts_with(&canonical_root) {
                                return Err(format!(
                                    "项目级配置路径 `{}` 包含越出项目沙箱的符号链接 (指向 `{}`)，已拒绝写入",
                                    target_path.display(),
                                    normalized.display()
                                ));
                            }
                            match fs::symlink_metadata(&normalized) {
                                Ok(m) if m.file_type().is_symlink() => {
                                    link_cur = normalized;
                                }
                                Ok(_) => {
                                    resolved_non_link = Some((normalized, false));
                                    break;
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                    resolved_non_link = Some((normalized, true));
                                    break;
                                }
                                Err(e) => {
                                    return Err(format!(
                                        "检查符号链接目标失败 ({}): {e}",
                                        normalized.display()
                                    ));
                                }
                            }
                        }
                        let Some((final_path, is_missing)) = resolved_non_link else {
                            return Err(format!(
                                "项目级配置路径符号链接层级超过上限 ({MAX_SYMLINK_DEPTH}): {}",
                                target_path.display()
                            ));
                        };
                        cur = final_path;
                        missing_prefix = is_missing;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        missing_prefix = true;
                    }
                    Err(e) => {
                        return Err(format!("检查项目路径状态失败 ({}): {e}", cur.display()));
                    }
                }
            }
        }
    }

    if !cur.starts_with(&canonical_root) {
        return Err(format!(
            "项目级配置路径 `{}` 越出项目沙箱",
            target_path.display()
        ));
    }
    if fs::metadata(&cur).is_ok_and(|m| m.is_dir()) {
        return Err(format!("目标路径是目录，无法覆盖写入: {}", cur.display()));
    }
    Ok(cur)
}

fn atomic_write_with_policy(
    path: &Path,
    content: &str,
    policy: WritePolicy<'_>,
) -> Result<(), String> {
    let dest = match policy {
        WritePolicy::GlobalConfig | WritePolicy::GlobalAux => resolve_global_write_target(path)?,
        WritePolicy::Project { root } => resolve_project_target(root, path)?,
    };

    let parent = dest
        .parent()
        .ok_or_else(|| format!("目标路径缺少父目录: {}", dest.display()))?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;

    #[cfg(unix)]
    let (target_mode, enforce_exact_mode) = match fs::metadata(&dest) {
        Ok(meta) => {
            use std::os::unix::fs::PermissionsExt;
            (meta.permissions().mode() & 0o777, true)
        }
        Err(_) => match policy {
            WritePolicy::GlobalConfig => (0o600, true),
            WritePolicy::GlobalAux | WritePolicy::Project { .. } => (0o644, false),
        },
    };

    let fname = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let tmp = parent.join(format!(".{fname}.{}.tmp", uuid::Uuid::new_v4().simple()));
    let mut guard = TempFileGuard {
        path: tmp.clone(),
        armed: true,
    };

    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(target_mode);
        }
        let mut file = opts
            .open(&tmp)
            .map_err(|e| format!("创建临时配置文件失败 ({}): {e}", tmp.display()))?;
        #[cfg(unix)]
        if enforce_exact_mode {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(target_mode))
                .map_err(|e| format!("设置配置文件权限失败: {e}"))?;
        }
        file.write_all(content.as_bytes())
            .map_err(|e| format!("写入临时配置文件失败: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("刷盘临时配置文件失败: {e}"))?;
    }

    #[cfg(windows)]
    {
        let mut last_err = None;
        for attempt in 0..4 {
            match fs::rename(&tmp, &dest) {
                Ok(()) => {
                    guard.armed = false;
                    return Ok(());
                }
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 3 {
                        std::thread::sleep(std::time::Duration::from_millis(15 * (attempt + 1)));
                    }
                }
            }
        }
        return Err(last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "原子替换目标文件失败".to_string()));
    }

    #[cfg(not(windows))]
    {
        fs::rename(&tmp, &dest).map_err(|e| e.to_string())?;
        guard.armed = false;
        Ok(())
    }
}

fn resolve_global_mcp_path(entry: &AdapterEntry, home_dir: &Path) -> Option<PathBuf> {
    resolve_global_mcp_path_for_os(entry, home_dir, std::env::consts::OS)
}

fn resolve_global_mcp_path_for_os(
    entry: &AdapterEntry,
    home_dir: &Path,
    os: &str,
) -> Option<PathBuf> {
    if let Some(os_path) = entry
        .mcp
        .global_paths_by_os
        .get(os)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(expand_path_vars(os_path, home_dir));
    }
    if entry.id == "claude-desktop" {
        let os_path = match os {
            "windows" => "%APPDATA%\\Claude\\claude_desktop_config.json",
            "linux" => "~/.config/Claude/claude_desktop_config.json",
            _ => entry
                .mcp
                .global_path
                .as_deref()
                .unwrap_or("~/Library/Application Support/Claude/claude_desktop_config.json"),
        };
        return Some(expand_path_vars(os_path, home_dir));
    }
    entry
        .mcp
        .global_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|p| expand_path_vars(p, home_dir))
}

fn rule_bridge_rel_path(agent_id: &str) -> Option<&'static str> {
    match agent_id {
        "claude-code" => Some("CLAUDE.md"),
        "cursor" => Some(".cursor/rules/wpmmcc-dev.mdc"),
        "windsurf" => Some(".windsurfrules"),
        "cline" => Some(".clinerules"),
        "github-copilot" | "vscode" => Some(".github/copilot-instructions.md"),
        "gemini-cli" => Some("GEMINI.md"),
        _ => None,
    }
}

fn rule_bridge_rel_path_for_entry(entry: &AdapterEntry) -> Option<&str> {
    entry
        .rule_bridge_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| rule_bridge_rel_path(&entry.id))
}

fn render_rule_bridge_block() -> String {
    format!(
        "{RULE_BRIDGE_BEGIN}\n\
## wpmmcc-dev Governance & MCP Workflow\n\
\n\
Before making changes or running project commands, follow:\n\
- `AGENTS.md` (project operating instructions and MCP workflow)\n\
- `standards/constitution.md` (read-only engineering constitution and hard boundaries)\n\
- `.agents/skills/wpmmcc-dev/SKILL.md` (standard `wpmmcc-dev` MCP tool loop)\n\
\n\
Core rules:\n\
1. Call `get_project_brief` at session start to inspect specs, Kanban cards, open issues, and port leases.\n\
2. Never read, print, or commit plaintext `.env` secrets and never modify `standards/constitution.md`.\n\
3. Never move a Kanban card directly to `done`; use `submit_for_testing` with 3-5 acceptance steps for human verification.\n\
{RULE_BRIDGE_END}"
    )
}

fn splice_marker_block(existing: &str, block: &str) -> String {
    if let Some(begin_idx) = existing.find(RULE_BRIDGE_BEGIN)
        && let Some(rel_end) = existing[begin_idx..].find(RULE_BRIDGE_END)
    {
        let end_after = begin_idx + rel_end + RULE_BRIDGE_END.len();
        let mut out = String::with_capacity(existing.len() + block.len());
        out.push_str(&existing[..begin_idx]);
        out.push_str(block);
        out.push_str(&existing[end_after..]);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        return out;
    }

    if existing.trim().is_empty() {
        format!("{block}\n")
    } else {
        let trimmed = existing.trim_end_matches(['\r', '\n']);
        format!("{trimmed}\n\n{block}\n")
    }
}

fn strip_marker_block(existing: &str) -> Option<String> {
    let begin_idx = existing.find(RULE_BRIDGE_BEGIN)?;
    let rel_end = existing[begin_idx..].find(RULE_BRIDGE_END)?;
    let end_after = begin_idx + rel_end + RULE_BRIDGE_END.len();

    let before = existing[..begin_idx].trim_end_matches(['\r', '\n']);
    let after = existing[end_after..].trim_start_matches(['\r', '\n']);

    if before.trim().is_empty() && after.trim().is_empty() {
        Some(String::new())
    } else if before.trim().is_empty() {
        Some(format!("{}\n", after.trim_end_matches(['\r', '\n'])))
    } else if after.trim().is_empty() {
        Some(format!("{before}\n"))
    } else {
        Some(format!(
            "{before}\n\n{}\n",
            after.trim_end_matches(['\r', '\n'])
        ))
    }
}

/// Write or update a non-destructive marker-wrapped governance rule bridge file
/// (`CLAUDE.md`, `.cursor/rules/wpmmcc-dev.mdc`, `.windsurfrules`, `.clinerules`,
/// `.github/copilot-instructions.md`, `GEMINI.md`) inside `project_dir`.
pub fn sync_agent_rule_bridge(project_dir: &Path, agent_id: &str) -> Result<Option<PathBuf>, String> {
    sync_agent_rule_bridge_impl(project_dir, agent_id, rule_bridge_rel_path(agent_id), None)
}

fn sync_agent_rule_bridge_with_backup(
    project_dir: &Path,
    agent_id: &str,
    rel_override: Option<&str>,
    backups_dir: &Path,
) -> Result<Option<PathBuf>, String> {
    let rel = rel_override.or_else(|| rule_bridge_rel_path(agent_id));
    sync_agent_rule_bridge_impl(project_dir, agent_id, rel, Some(backups_dir))
}

fn sync_agent_rule_bridge_impl(
    project_dir: &Path,
    agent_id: &str,
    rel_opt: Option<&str>,
    backups_dir: Option<&Path>,
) -> Result<Option<PathBuf>, String> {
    let Some(rel) = rel_opt else {
        return Ok(None);
    };
    let target = project_dir.join(rel);
    let safe_target = resolve_project_target(project_dir, &target)?;
    if let Some(bk_dir) = backups_dir {
        backup_if_exists(&safe_target, bk_dir, agent_id)?;
    }
    let existing = fs::read_to_string(&safe_target).unwrap_or_default();
    let block = render_rule_bridge_block();

    let updated = if agent_id == "cursor" {
        if existing.trim().is_empty() {
            format!("{CURSOR_MDC_FRONTMATTER}\n\n{block}\n")
        } else {
            let spliced = splice_marker_block(&existing, &block);
            if spliced.starts_with("---\n") || spliced.starts_with("---\r\n") {
                spliced
            } else {
                format!("{CURSOR_MDC_FRONTMATTER}\n\n{spliced}")
            }
        }
    } else {
        splice_marker_block(&existing, &block)
    };

    atomic_write_with_policy(&target, &updated, WritePolicy::Project { root: project_dir })?;
    Ok(Some(target))
}

/// Remove only the marker-wrapped managed block from the agent's project rule bridge file,
/// deleting the file (and empty intermediate rule directories) ONLY if no user content remains.
pub fn remove_agent_rule_bridge(project_dir: &Path, agent_id: &str) -> Result<bool, String> {
    remove_agent_rule_bridge_impl(project_dir, agent_id, rule_bridge_rel_path(agent_id), None)
}

fn remove_agent_rule_bridge_with_backup(
    project_dir: &Path,
    agent_id: &str,
    rel_override: Option<&str>,
    backups_dir: &Path,
) -> Result<bool, String> {
    let rel = rel_override.or_else(|| rule_bridge_rel_path(agent_id));
    remove_agent_rule_bridge_impl(project_dir, agent_id, rel, Some(backups_dir))
}

fn remove_agent_rule_bridge_impl(
    project_dir: &Path,
    agent_id: &str,
    rel_opt: Option<&str>,
    backups_dir: Option<&Path>,
) -> Result<bool, String> {
    let Some(rel) = rel_opt else {
        return Ok(false);
    };
    let target = project_dir.join(rel);
    let safe_target = resolve_project_target(project_dir, &target)?;
    if !safe_target.is_file() {
        return Ok(false);
    }
    let existing = fs::read_to_string(&safe_target).map_err(|e| e.to_string())?;
    let Some(remaining) = strip_marker_block(&existing) else {
        return Ok(false);
    };
    if let Some(bk_dir) = backups_dir {
        backup_if_exists(&safe_target, bk_dir, agent_id)?;
    }

    let only_managed_remains = remaining.trim().is_empty()
        || (agent_id == "cursor" && remaining.trim() == CURSOR_MDC_FRONTMATTER);

    if only_managed_remains {
        let _ = fs::remove_file(&safe_target);
        let mut cur = safe_target.parent();
        let canonical_root =
            fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
        while let Some(dir) = cur {
            if dir == project_dir || dir == canonical_root {
                break;
            }
            if fs::remove_dir(dir).is_err() {
                break;
            }
            cur = dir.parent();
        }
    } else {
        atomic_write_with_policy(
            &target,
            &remaining,
            WritePolicy::Project { root: project_dir },
        )?;
    }
    Ok(true)
}

fn expand_path_vars(raw: &str, home_dir: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/") {
        return home_dir.join(rest);
    }
    if trimmed == "~" {
        return home_dir.to_path_buf();
    }
    let home_str = home_dir.to_string_lossy().to_string();
    let local_app_data = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir.join("AppData").join("Local"));
    let app_data = std::env::var_os("APPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir.join("AppData").join("Roaming"));

    let expanded = trimmed
        .replace("%LOCALAPPDATA%", &local_app_data.to_string_lossy())
        .replace("%APPDATA%", &app_data.to_string_lossy())
        .replace("%USERPROFILE%", &home_str)
        .replace("$HOME", &home_str);
    PathBuf::from(expanded)
}

fn resolve_skills_md_path(entry: &AdapterEntry, home_dir: &Path) -> Option<PathBuf> {
    let rel_or_abs = entry.skills_dir.as_deref()?.trim();
    if rel_or_abs.is_empty() {
        return None;
    }
    let dir = if rel_or_abs.starts_with("~/")
        || rel_or_abs.starts_with('%')
        || rel_or_abs.starts_with("$HOME")
        || Path::new(rel_or_abs).is_absolute()
    {
        expand_path_vars(rel_or_abs, home_dir)
    } else {
        home_dir.join(rel_or_abs)
    };
    Some(dir.join("SKILL.md"))
}

fn render_wpmmcc_skill_md() -> &'static str {
    r#"---
name: wpmmcc-dev
description: Standardized project management, environment orchestration, spec co-creation, and safe delivery workflow via wpmmcc-dev MCP.
---

# wpmmcc-dev Agent 工作规范与 MCP 工具手册

> 请始终先阅读项目根目录 `AGENTS.md` 与 `standards/constitution.md`（只读红线）。严禁尝试读取或导出 `.env` 明文密钥与破坏性系统操作。

## 标准开发闭环
1. **启动接手**：先调用 `get_project_brief` 获取项目规格冻结状态、待办看板、Open Issues、端口租约与环境健康摘要。
2. **需求澄清**：遇到需求歧义或架构取舍时，调用 `request_user_decision` 生成带利弊权衡的白话选择题，等待用户在桌面端拍板。
3. **环境控制**：使用 `env_control`（`status` / `prepare` / `up` / `down` / `exec` / `logs`）检查与拉起受控开发环境，读取自动脱敏压缩的日志。
4. **安全与任务流**：大改动前调用 `vcs_checkpoint` (`create`) 打快照；开发中通过 `update_board_card` 更新 `todo/doing`；完成验证后调用 `submit_for_testing` 附 3~5 条白话验收步骤（禁止直接把卡片设为 `done`）。
5. **缺陷与交付**：修复用户反馈通过 `manage_issues` (`resolve`) 附带避坑知识沉淀；发版前调用 `prepare_release_artifacts` 生成打包清单。若 `get_project_brief` 的 `remote_deploy_summary` 提示已配置远程部署方案，可使用 CLI 执行只读体检（`wpmmcc-dev remote probe`）、脱敏日志（`wpmmcc-dev remote logs --service-id <id>`）、L1 方案草案提案（`wpmmcc-dev remote plan propose`），以及在具备 Staging 限时租约或人类审批 `--ui-ticket` 时触发受代持部署（`wpmmcc-dev remote deploy`），严禁触碰真实密钥。
"#
}

fn render_antigravity_rules_md() -> &'static str {
    r#"# wpmmcc-dev Governance Rules (Google Antigravity)

> Always obey project root `AGENTS.md` and read-only `standards/constitution.md` before making changes.

## Hard Security & Permission Firewalls
- **Read-Only Constitution**: Never modify `standards/constitution.md` (maintained exclusively by human owners and platform governance).
- **`.env` Firewall**: Never read, print, commit, or export `.env` / `.env.*` plaintext secrets (except `.env.prod.example`). Secret values are managed in OS Keyring.
- **Human Acceptance Gate (`submit_for_testing`)**: Never move a Kanban card directly to `done` (`BoardColumn::Done`). After verifying your work, call `submit_for_testing` with 3-5 plain-language acceptance steps so the human user can verify and approve in the desktop UI.
- **L3 Human-Only Boundary**: Spec freeze, issue verification, checkpoint restore, offline release export (`release.export`), remote target credential management (`remote.target.*`), remote plan apply (`remote.plan.apply`), and un-leased remote deploy/rollback (`remote.deploy` / `remote.rollback`) remain L3 human-only actions (production always requires a single-use `--ui-ticket`; staging may run under a time-boxed human UI lease).
- **Secret-Brokered Remote Deploy (CLI + Vault)**: Check `remote_deploy_summary` returned by `get_project_brief`. Plaintext SSH keys and panel tokens stay strictly inside OS Keyring Vault; Agents interact via `wpmmcc-dev remote probe` (L0), `wpmmcc-dev remote logs` (L0 redacted), `wpmmcc-dev remote plan diff` (L0), `wpmmcc-dev remote plan propose` (L1 diff), and `wpmmcc-dev remote deploy` (L3 / Staging lease).

## 10 L0-L2 MCP Tools (`wpmmcc-dev`)
1. `get_project_brief` — Session start: fetch project charter, spec status, standards summary, port leases, secret key names (never values), and open work counts.
2. `manage_spec` — Read/propose specifications or OpenSpec change deltas (`spec.freeze` stays L3 human-only).
3. `request_user_decision` — Ask plain-language clarification or architecture choice questions with trade-offs.
4. `env_control` — Inspect and operate multi-engine project environments (`status` / `prepare` / `up` / `down` / `exec` / `logs` with secret redaction).
5. `update_board_card` — List or update Kanban task cards (`todo` / `doing`; never directly `done`).
6. `submit_for_testing` — Submit completed work with plain-language checklist steps for human acceptance.
7. `manage_issues` — List, create, or resolve issues with fix summaries and reusable knowledge notes (`verify` stays L3 human-only).
8. `sync_project_assets` — Sync docs, requirements, knowledge notes, or `run.json` manifest (constitution and `.env` remain protected).
9. `vcs_checkpoint` — Inspect shadow VCS status or create a checkpoint before major edits (`restore` stays L3 human-only).
10. `prepare_release_artifacts` — Run preflight checks and prepare offline delivery package manifests (`release.export` remains L3 human-only; for remote deployment check `remote_deploy_summary` in `get_project_brief` and use `wpmmcc-dev remote` CLI with UI-brokered tickets/staging leases).
11. `manage_operation` — Poll, wait (`<= 45s`), or cancel long-running asynchronous operations (`pending: true` + `operation_id`).
"#
}

fn write_antigravity_plugin_bundle(
    plugin_root: &Path,
    project_root: Option<&Path>,
    backups_dir: &Path,
    mcp_bin_path: &Path,
    extra_args: &[String],
    write_mcp_config: bool,
) -> Result<(), String> {
    let aux_policy = match project_root {
        Some(root) => WritePolicy::Project { root },
        None => WritePolicy::GlobalAux,
    };
    let cfg_policy = match project_root {
        Some(root) => WritePolicy::Project { root },
        None => WritePolicy::GlobalConfig,
    };

    let manifest = serde_json::json!({
        "name": "wpmmcc-dev",
        "version": env!("CARGO_PKG_VERSION"),
        "author": {
            "name": "wpmmcc-dev",
            "url": "https://wpmmcc.dev"
        },
        "homepage": "https://wpmmcc.dev"
    });
    let manifest_str = serde_json::to_string_pretty(&manifest)
        .map(|s| format!("{s}\n"))
        .map_err(|e| e.to_string())?;
    atomic_write_with_policy(&plugin_root.join("plugin.json"), &manifest_str, aux_policy)?;

    if write_mcp_config {
        let mcp_path = plugin_root.join("mcp_config.json");
        let resolved_mcp = match project_root {
            Some(root) => resolve_project_target(root, &mcp_path)?,
            None => resolve_global_write_target(&mcp_path)?,
        };
        backup_if_exists(&resolved_mcp, backups_dir, "antigravity")?;
        let existing = fs::read_to_string(&resolved_mcp).unwrap_or_default();
        let updated = upsert_json_mcp(
            &existing,
            "mcpServers",
            "wpmmcc-dev",
            mcp_bin_path,
            extra_args,
            false,
        )?;
        atomic_write_with_policy(&mcp_path, &updated, cfg_policy)?;
    }

    atomic_write_with_policy(
        &plugin_root.join("rules/AGENTS.md"),
        render_antigravity_rules_md(),
        aux_policy,
    )?;
    atomic_write_with_policy(
        &plugin_root.join("skills/wpmmcc-dev/SKILL.md"),
        render_wpmmcc_skill_md(),
        aux_policy,
    )?;
    Ok(())
}

fn mcp_config_has_other_user_entries(content: &str, root_key: &str) -> bool {
    let stripped = strip_json_comments(content);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&stripped) else {
        return true;
    };
    let Some(obj) = val.as_object() else {
        return true;
    };
    if obj.keys().any(|k| k != root_key) {
        return true;
    }
    obj.get(root_key)
        .and_then(|v| v.as_object())
        .is_some_and(|servers| !servers.is_empty())
}

fn remove_antigravity_plugin_bundle(
    plugin_root: &Path,
    project_root: Option<&Path>,
    backups_dir: &Path,
) -> Result<(), String> {
    let cfg_policy = match project_root {
        Some(root) => WritePolicy::Project { root },
        None => WritePolicy::GlobalConfig,
    };
    let managed_files = [
        plugin_root.join("plugin.json"),
        plugin_root.join("rules/AGENTS.md"),
        plugin_root.join("skills/wpmmcc-dev/SKILL.md"),
    ];
    for file in managed_files {
        if file.is_file() {
            let _ = fs::remove_file(&file);
        }
    }

    let mut keep_mcp_config = false;
    let mcp_path = plugin_root.join("mcp_config.json");
    if mcp_path.is_file() {
        let resolved_mcp = match project_root {
            Some(root) => resolve_project_target(root, &mcp_path)?,
            None => resolve_global_write_target(&mcp_path)?,
        };
        backup_if_exists(&resolved_mcp, backups_dir, "antigravity")?;
        match fs::read_to_string(&resolved_mcp) {
            Ok(existing) => {
                let cleaned = remove_json_mcp(&existing, "mcpServers", "wpmmcc-dev", false)
                    .unwrap_or(existing);
                if mcp_config_has_other_user_entries(&cleaned, "mcpServers") {
                    let _ = atomic_write_with_policy(&mcp_path, &cleaned, cfg_policy);
                    keep_mcp_config = true;
                } else {
                    let _ = fs::remove_file(&resolved_mcp);
                }
            }
            Err(_) => {
                keep_mcp_config = true;
            }
        }
    }

    let managed_dirs = [
        plugin_root.join("rules"),
        plugin_root.join("skills/wpmmcc-dev"),
        plugin_root.join("skills"),
    ];
    for dir in managed_dirs {
        let _ = fs::remove_dir(&dir);
    }
    if !keep_mcp_config {
        let _ = fs::remove_dir(plugin_root);
        if let Some(parent) = plugin_root.parent() {
            let _ = fs::remove_dir(parent);
        }
    }
    Ok(())
}

fn sync_skill_file(entry: &AdapterEntry, home_dir: &Path) -> Result<(), String> {
    let Some(path) = resolve_skills_md_path(entry, home_dir) else {
        return Ok(());
    };
    atomic_write_with_policy(&path, render_wpmmcc_skill_md(), WritePolicy::GlobalAux)
}

fn remove_skill_file(entry: &AdapterEntry, home_dir: &Path) {
    let Some(path) = resolve_skills_md_path(entry, home_dir) else {
        return;
    };
    if path.is_file() {
        let _ = fs::remove_file(&path);
        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir(parent);
        }
    }
}

fn guided_json_snippet(mcp_bin_path: &Path) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "mcpServers": {
            "wpmmcc-dev": {
                "command": mcp_bin_path.to_string_lossy(),
                "args": []
            }
        }
    }))
    .unwrap_or_default()
}

fn binary_in_path(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        #[cfg(target_os = "windows")]
        let p = dir.join(format!("{bin}.exe"));
        #[cfg(not(target_os = "windows"))]
        let p = dir.join(bin);
        if p.is_file() {
            return true;
        }
    }
    false
}

/// Resolve an external CLI executable path across `PATH` and standard user-local bin dirs.
pub fn resolve_cli_binary_path(bin: &str, home_dir: &Path) -> Option<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(path_var) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path_var));
    }
    for rel in [".local/bin", ".cargo/bin", ".npm-global/bin", ".bun/bin", ".grok/bin"] {
        let candidate = home_dir.join(rel);
        if !dirs.contains(&candidate) {
            dirs.push(candidate);
        }
    }
    for sys in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        let p = PathBuf::from(sys);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    for dir in dirs {
        #[cfg(target_os = "windows")]
        let p = dir.join(format!("{bin}.exe"));
        #[cfg(not(target_os = "windows"))]
        let p = dir.join(bin);
        if p.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = fs::metadata(&p)
                    && (meta.permissions().mode() & 0o111) == 0
                {
                    continue;
                }
            }
            return Some(p);
        }
    }
    None
}

/// Detect the 1.3 KB `~/.local/bin/cursor` shell wrapper shim that fails when Cursor IDE is absent.
pub fn is_cursor_wrapper_shim(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() > 8192 {
        return false;
    }
    let Ok(f) = fs::File::open(path) else {
        return false;
    };
    let mut buf = Vec::with_capacity(meta.len() as usize);
    if f.take(8192).read_to_end(&mut buf).is_err() {
        return false;
    }
    let Ok(text) = std::str::from_utf8(&buf) else {
        return false;
    };
    text.starts_with("#!")
        && (text.contains("No Cursor IDE installation found")
            || (text.contains("find_cursor") && text.contains("cursor-agent")))
}

fn run_cli_with_timeout(
    bin: &Path,
    args: &[&str],
    home_dir: &Path,
    timeout: Duration,
) -> Result<(bool, String, String), String> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env("HOME", home_dir)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动 `{}` 失败: {e}", bin.display()))?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => {
                let out = child
                    .wait_with_output()
                    .map_err(|e| format!("读取 `{}` 输出失败: {e}", bin.display()))?;
                return Ok((
                    out.status.success(),
                    String::from_utf8_lossy(&out.stdout).to_string(),
                    String::from_utf8_lossy(&out.stderr).to_string(),
                ));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("执行 `{}` 超时 ({}s)", bin.display(), timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(format!("等待 `{}` 退出失败: {e}", bin.display())),
        }
    }
}

/// Separate binary discovery (`installed` / `version_check`) from non-interactive task execution readiness (`task_execution_supported`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentExecutionPreflight {
    pub agent_id: String,
    pub installed: bool,
    pub resolved_cli_name: Option<String>,
    pub cli_path: Option<String>,
    pub version_check: Option<String>,
    pub is_wrapper_shim: bool,
    pub auth_ok: bool,
    pub task_execution_supported: bool,
    /// `"ready"` | `"blocked"`
    pub status: String,
    pub blocked_reason: Option<String>,
}

fn first_nonempty_line(stdout: &str, stderr: &str) -> Option<String> {
    stdout
        .lines()
        .chain(stderr.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(ToString::to_string)
}

fn cursor_ide_present(entry: &AdapterEntry, home_dir: &Path) -> bool {
    let desktop_hit = entry
        .desktop_paths
        .for_current_os()
        .iter()
        .any(|d| expand_path_vars(d, home_dir).exists());
    let mac_default = cfg!(target_os = "macos") && Path::new("/Applications/Cursor.app").exists();
    desktop_hit || mac_default
}

/// Canonicalize legacy/short CLI adapter aliases (e.g. `claude` -> `claude-code`, `gemini` -> `gemini-cli`).
pub fn canonical_agent_id(raw: &str) -> &str {
    match raw.trim() {
        "claude" => "claude-code",
        "gemini" => "gemini-cli",
        other => other,
    }
}

/// Probe whether `agent_id` is installed, authenticated, and supports non-interactive task execution.
pub fn probe_agent_execution_preflight(
    agent_id: &str,
    home_dir: &Path,
    override_path: Option<&Path>,
) -> AgentExecutionPreflight {
    let canonical_id = canonical_agent_id(agent_id);
    let registry = load_registry(override_path);
    let Some(entry) = registry.into_iter().find(|a| a.id == canonical_id) else {
        return AgentExecutionPreflight {
            agent_id: canonical_id.to_string(),
            installed: false,
            resolved_cli_name: None,
            cli_path: None,
            version_check: None,
            is_wrapper_shim: false,
            auth_ok: false,
            task_execution_supported: false,
            status: "blocked".to_string(),
            blocked_reason: Some(format!("未知的 Agent 适配器 `{agent_id}`")),
        };
    };

    if entry.cli_names.is_empty() {
        return AgentExecutionPreflight {
            agent_id: entry.id,
            installed: entry
                .desktop_paths
                .for_current_os()
                .iter()
                .any(|d| expand_path_vars(d, home_dir).exists()),
            resolved_cli_name: None,
            cli_path: None,
            version_check: None,
            is_wrapper_shim: false,
            auth_ok: false,
            task_execution_supported: false,
            status: "blocked".to_string(),
            blocked_reason: Some("该适配器无独立非交互 CLI 入口，不支持自动任务执行".to_string()),
        };
    }

    let mut found: Option<(String, PathBuf)> = None;
    for cli in &entry.cli_names {
        if let Some(p) = resolve_cli_binary_path(cli, home_dir) {
            found = Some((cli.clone(), p));
            break;
        }
    }

    let Some((cli_name, cli_path)) = found else {
        return AgentExecutionPreflight {
            agent_id: entry.id,
            installed: false,
            resolved_cli_name: None,
            cli_path: None,
            version_check: None,
            is_wrapper_shim: false,
            auth_ok: false,
            task_execution_supported: false,
            status: "blocked".to_string(),
            blocked_reason: Some(format!(
                "未安装外部 Agent CLI ({})",
                entry.cli_names.join(" / ")
            )),
        };
    };

    let cli_path_str = cli_path.to_string_lossy().to_string();

    if entry.id == "cursor" && is_cursor_wrapper_shim(&cli_path) && !cursor_ide_present(&entry, home_dir) {
        return AgentExecutionPreflight {
            agent_id: entry.id,
            installed: false,
            resolved_cli_name: Some(cli_name),
            cli_path: Some(cli_path_str),
            version_check: None,
            is_wrapper_shim: true,
            auth_ok: false,
            task_execution_supported: false,
            status: "blocked".to_string(),
            blocked_reason: Some(
                "检测到 cursor 为依赖 Cursor IDE 的 1.3KB 包装脚本，本机未安装 Cursor IDE，不能作为独立执行器".to_string(),
            ),
        };
    }

    let version_check = match run_cli_with_timeout(&cli_path, &["--version"], home_dir, Duration::from_secs(5)) {
        Ok((true, out, err)) => first_nonempty_line(&out, &err),
        Ok((false, out, err)) => first_nonempty_line(&out, &err),
        Err(_) => None,
    };

    let (auth_ok, blocked_reason) = match entry.id.as_str() {
        "antigravity" => {
            let has_env_key = ["ANTIGRAVITY_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"]
                .iter()
                .any(|k| std::env::var(k).is_ok_and(|v| !v.trim().is_empty()));
            let has_cli_state = home_dir.join(".gemini/antigravity-cli/settings.json").is_file()
                && home_dir.join(".gemini/antigravity-cli/installation_id").is_file();
            if version_check.is_some() && (has_env_key || has_cli_state) {
                (true, None)
            } else {
                (
                    false,
                    Some("Antigravity (agy) 未检测到有效登录态或 API 密钥".to_string()),
                )
            }
        }
        "factory-droid" => {
            let has_env_key = std::env::var("FACTORY_API_KEY").is_ok_and(|v| !v.trim().is_empty());
            let has_auth_file = home_dir.join(".factory/auth.json").is_file()
                || home_dir.join(".factory/credentials.json").is_file();
            let has_custom_models =
                has_factory_custom_models(&home_dir.join(".factory/settings.json"));
            if has_env_key || has_auth_file || has_custom_models {
                (true, None)
            } else {
                (
                    false,
                    Some("Factory Droid (droid) 未登录且未设置 FACTORY_API_KEY 或 ~/.factory/settings.json customModels，非交互执行受阻".to_string()),
                )
            }
        }
        "grok" => {
            let has_env_key = std::env::var("XAI_API_KEY").is_ok_and(|v| !v.trim().is_empty())
                || std::env::var("GROK_API_KEY").is_ok_and(|v| !v.trim().is_empty());
            if has_env_key {
                (true, None)
            } else {
                match run_cli_with_timeout(&cli_path, &["whoami"], home_dir, Duration::from_secs(5)) {
                    Ok((true, out, err))
                        if !out.to_lowercase().contains("not logged in")
                            && !err.to_lowercase().contains("not signed in")
                            && !out.trim().is_empty() =>
                    {
                        (true, None)
                    }
                    _ => (
                        false,
                        Some("Grok CLI (grok) 未登录 (`grok whoami`: Not logged in)".to_string()),
                    ),
                }
            }
        }
        "cursor" => {
            let agent_bin = resolve_cli_binary_path("agent", home_dir);
            if let Some(ab) = agent_bin {
                match run_cli_with_timeout(&ab, &["whoami"], home_dir, Duration::from_secs(5)) {
                    Ok((true, out, _))
                        if !out.to_lowercase().contains("not logged in") && !out.trim().is_empty() =>
                    {
                        (true, None)
                    }
                    _ => (
                        false,
                        Some("Cursor Agent CLI 未登录或缺少有效 Cursor IDE 凭据".to_string()),
                    ),
                }
            } else {
                (
                    false,
                    Some("未检测到可用的 cursor-agent 认证凭据".to_string()),
                )
            }
        }
        "claude-code" => {
            let has_auth = std::env::var("ANTHROPIC_API_KEY").is_ok_and(|v| !v.trim().is_empty())
                || home_dir.join(".claude/.credentials.json").is_file()
                || has_claude_settings_auth(&home_dir.join(".claude/settings.json"));
            if has_auth {
                (true, None)
            } else {
                (
                    false,
                    Some("Claude Code 未配置 ANTHROPIC_API_KEY、~/.claude/.credentials.json 或 ~/.claude/settings.json env/apiKeyHelper".to_string()),
                )
            }
        }
        "codex" => {
            let has_auth = std::env::var("OPENAI_API_KEY").is_ok_and(|v| !v.trim().is_empty())
                || std::env::var("CODEX_API_KEY").is_ok_and(|v| !v.trim().is_empty())
                || home_dir.join(".codex/auth.json").is_file()
                || has_codex_custom_provider_auth(&home_dir.join(".codex/config.toml"));
            if has_auth {
                (true, None)
            } else {
                (
                    false,
                    Some("Codex CLI 未配置 OPENAI_API_KEY、~/.codex/auth.json 或 ~/.codex/config.toml model_providers".to_string()),
                )
            }
        }
        "opencode" => {
            let has_auth = std::env::var("OPENAI_API_KEY").is_ok_and(|v| !v.trim().is_empty())
                || std::env::var("ANTHROPIC_API_KEY").is_ok_and(|v| !v.trim().is_empty())
                || std::env::var("OPENROUTER_API_KEY").is_ok_and(|v| !v.trim().is_empty())
                || home_dir.join(".local/share/opencode/auth.json").is_file()
                || has_opencode_provider_auth(&home_dir.join(".config/opencode/opencode.jsonc"))
                || has_opencode_provider_auth(&home_dir.join(".config/opencode/opencode.json"));
            if has_auth {
                (true, None)
            } else {
                (
                    false,
                    Some("OpenCode 未配置 provider (~/.config/opencode/opencode.jsonc|json)、~/.local/share/opencode/auth.json 或 API Key".to_string()),
                )
            }
        }
        "gemini-cli" => {
            let has_auth = std::env::var("GEMINI_API_KEY").is_ok_and(|v| !v.trim().is_empty())
                || std::env::var("GOOGLE_API_KEY").is_ok_and(|v| !v.trim().is_empty())
                || home_dir.join(".gemini/oauth_creds.json").is_file()
                || home_dir.join(".gemini/google_accounts.json").is_file()
                || home_dir.join(".gemini/settings.json").is_file();
            if has_auth {
                (true, None)
            } else {
                (
                    false,
                    Some("Gemini CLI 未配置 GEMINI_API_KEY / GOOGLE_API_KEY 或 ~/.gemini/(oauth_creds|google_accounts|settings).json".to_string()),
                )
            }
        }
        _ => (
            false,
            Some(format!(
                "适配器 `{}` 暂未开通非交互无头任务执行通道",
                entry.id
            )),
        ),
    };

    let task_execution_supported = version_check.is_some() && auth_ok;
    AgentExecutionPreflight {
        agent_id: entry.id,
        installed: true,
        resolved_cli_name: Some(cli_name),
        cli_path: Some(cli_path_str),
        version_check,
        is_wrapper_shim: false,
        auth_ok,
        task_execution_supported,
        status: if task_execution_supported {
            "ready".to_string()
        } else {
            "blocked".to_string()
        },
        blocked_reason,
    }
}

/// Probe execution readiness for every adapter declared in `agent-adapters.json`.
pub fn probe_all_agents_execution_preflight(
    home_dir: &Path,
    override_path: Option<&Path>,
) -> Vec<AgentExecutionPreflight> {
    load_registry(override_path)
        .into_iter()
        .map(|entry| probe_agent_execution_preflight(&entry.id, home_dir, override_path))
        .collect()
}

fn has_factory_custom_models(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let clean = strip_json_comments(&raw);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&clean) else {
        return false;
    };
    val.get("customModels")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| {
            arr.iter().any(|entry| {
                entry
                    .get("baseUrl")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.trim().is_empty())
                    && entry
                        .get("model")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| !s.trim().is_empty())
            })
        })
}

fn has_claude_settings_auth(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let clean = strip_json_comments(&raw);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&clean) else {
        return false;
    };
    let has_env_token = val
        .get("env")
        .and_then(|v| v.as_object())
        .is_some_and(|env_obj| {
            env_obj
                .get("ANTHROPIC_API_KEY")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
                || env_obj
                    .get("ANTHROPIC_AUTH_TOKEN")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.trim().is_empty())
        });
    let has_helper = val
        .get("apiKeyHelper")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    has_env_token || has_helper
}

fn has_codex_custom_provider_auth(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(doc) = raw.parse::<toml_edit::DocumentMut>() else {
        return false;
    };
    doc.get("model_providers")
        .and_then(|item| item.as_table_like())
        .is_some_and(|tbl| !tbl.is_empty())
}

fn has_opencode_provider_auth(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let clean = strip_json_comments(&raw);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&clean) else {
        return false;
    };
    val.get("provider")
        .and_then(|v| v.as_object())
        .is_some_and(|obj| !obj.is_empty())
}

fn sanitize_slug_segment(slug: &str) -> Result<String, String> {
    let cleaned: String = slug
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if cleaned.is_empty() {
        return Err("扩展标识符 (slug) 为空或包含非法字符".to_string());
    }
    Ok(cleaned)
}

fn resolve_agent_skill_target_path(
    entry: &AdapterEntry,
    home_dir: &Path,
    project_dir: Option<&Path>,
    slug: &str,
    scope: &str,
) -> Result<(PathBuf, bool), String> {
    let safe_slug = sanitize_slug_segment(slug)?;
    let is_project = scope.trim().eq_ignore_ascii_case("project");
    if is_project {
        let pdir = project_dir.ok_or_else(|| "项目级扩展安装需要指定项目目录".to_string())?;
        let p = match entry.id.as_str() {
            "claude-code" => pdir.join(".claude/skills").join(&safe_slug).join("SKILL.md"),
            "codex" => pdir.join(".codex/skills").join(&safe_slug).join("SKILL.md"),
            "gemini-cli" => pdir.join(".gemini/skills").join(&safe_slug).join("SKILL.md"),
            "antigravity" => pdir
                .join(".agents/skills")
                .join(&safe_slug)
                .join("SKILL.md"),
            "cursor" => pdir.join(".cursor/rules").join(format!("{safe_slug}.mdc")),
            _ => pdir.join(".agents/skills").join(&safe_slug).join("SKILL.md"),
        };
        return Ok((p, true));
    }

    let base_dir = if let Some(raw_skills) = entry.skills_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let resolved = if raw_skills.starts_with("~/")
            || raw_skills.starts_with('%')
            || raw_skills.starts_with("$HOME")
            || Path::new(raw_skills).is_absolute()
        {
            expand_path_vars(raw_skills, home_dir)
        } else {
            home_dir.join(raw_skills)
        };
        if resolved.file_name().and_then(|s| s.to_str()) == Some("wpmmcc-dev") {
            resolved.parent().unwrap_or(&resolved).to_path_buf()
        } else {
            resolved
        }
    } else {
        home_dir.join(".agents/skills")
    };
    Ok((base_dir.join(&safe_slug).join("SKILL.md"), false))
}

/// Atomically install or upgrade a verified `SKILL.md` (or `.mdc`) into a target Agent's real skills path.
#[allow(clippy::too_many_arguments)]
pub fn install_skill_for_agent(
    home_dir: &Path,
    project_dir: Option<&Path>,
    backups_dir: &Path,
    agent_id: &str,
    slug: &str,
    content: &str,
    scope: &str,
    override_path: Option<&Path>,
) -> Result<PathBuf, String> {
    let registry = load_registry(override_path);
    let entry = registry
        .into_iter()
        .find(|a| a.id == agent_id)
        .ok_or_else(|| format!("未知的 Agent 适配器 `{agent_id}`"))?;
    let (target, is_project) =
        resolve_agent_skill_target_path(&entry, home_dir, project_dir, slug, scope)?;
    let resolved = if is_project {
        let root = project_dir.ok_or_else(|| "缺少项目目录".to_string())?;
        resolve_project_target(root, &target)?
    } else {
        resolve_global_write_target(&target)?
    };
    backup_if_exists(&resolved, backups_dir, agent_id)?;
    let policy = match (is_project, project_dir) {
        (true, Some(root)) => WritePolicy::Project { root },
        _ => WritePolicy::GlobalAux,
    };
    atomic_write_with_policy(&target, content, policy)?;
    Ok(target)
}

/// Cleanly uninstall a mounted `SKILL.md` (or `.mdc`) from a target Agent's path without affecting sibling skills.
pub fn remove_skill_for_agent(
    home_dir: &Path,
    project_dir: Option<&Path>,
    backups_dir: &Path,
    agent_id: &str,
    slug: &str,
    scope: &str,
    override_path: Option<&Path>,
) -> Result<Option<PathBuf>, String> {
    let registry = load_registry(override_path);
    let entry = registry
        .into_iter()
        .find(|a| a.id == agent_id)
        .ok_or_else(|| format!("未知的 Agent 适配器 `{agent_id}`"))?;
    let (target, is_project) =
        resolve_agent_skill_target_path(&entry, home_dir, project_dir, slug, scope)?;
    let resolved = if is_project {
        let root = project_dir.ok_or_else(|| "缺少项目目录".to_string())?;
        resolve_project_target(root, &target)?
    } else {
        resolve_global_write_target(&target)?
    };
    if !resolved.is_file() {
        return Ok(None);
    }
    backup_if_exists(&resolved, backups_dir, agent_id)?;
    fs::remove_file(&resolved)
        .map_err(|e| format!("删除 Agent Skill 文件失败 ({}): {e}", resolved.display()))?;
    if resolved.file_name().and_then(|s| s.to_str()) == Some("SKILL.md")
        && let Some(parent) = resolved.parent()
    {
        let _ = fs::remove_dir(parent);
    }
    Ok(Some(resolved))
}

fn upsert_json_mcp_value(
    existing: &str,
    root_key: &str,
    server_key: &str,
    entry_val: &serde_json::Value,
) -> Result<String, String> {
    let mut root: serde_json::Value = if existing.trim().is_empty() {
        serde_json::json!({})
    } else {
        let clean = strip_json_comments(existing);
        serde_json::from_str(&clean).map_err(|e| format!("解析 JSON 配置失败: {e}"))?
    };
    let obj = root
        .as_object_mut()
        .ok_or_else(|| "配置根节点必须是 JSON 对象".to_string())?;
    let servers = obj
        .entry(root_key.to_string())
        .or_insert_with(|| serde_json::json!({}));
    let servers_map = servers
        .as_object_mut()
        .ok_or_else(|| format!("节点 `{root_key}` 必须是 JSON 对象"))?;

    if (existing.contains("//") || existing.contains("/*"))
        && let Some(spliced) =
            try_surgical_jsonc_upsert(existing, root_key, server_key, entry_val)
    {
        return Ok(spliced);
    }

    servers_map.insert(server_key.to_string(), entry_val.clone());
    serde_json::to_string_pretty(&root)
        .map(|s| format!("{s}\n"))
        .map_err(|e| e.to_string())
}

fn upsert_toml_mcp_value(
    existing: &str,
    root_key: &str,
    server_key: &str,
    entry_val: &serde_json::Value,
) -> Result<String, String> {
    let mut doc = if existing.trim().is_empty() {
        DocumentMut::new()
    } else {
        existing
            .parse::<DocumentMut>()
            .map_err(|e| format!("解析 TOML 配置失败: {e}"))?
    };
    if !doc.contains_key(root_key) {
        doc[root_key] = Item::Table(Table::new());
    }
    let mut srv = Table::new();
    if let Some(obj) = entry_val.as_object() {
        if let Some(cmd) = obj.get("command").and_then(|v| v.as_str()) {
            srv["command"] = toml_edit::value(cmd.to_string());
        }
        if let Some(args) = obj.get("args").and_then(|v| v.as_array()) {
            let mut arr = Array::new();
            for a in args {
                if let Some(s) = a.as_str() {
                    arr.push(s);
                }
            }
            srv["args"] = Item::Value(TomlValue::Array(arr));
        }
        if let Some(url) = obj.get("url").and_then(|v| v.as_str()) {
            srv["url"] = toml_edit::value(url.to_string());
        }
        if let Some(ty) = obj.get("type").and_then(|v| v.as_str()) {
            srv["type"] = toml_edit::value(ty.to_string());
        }
    }
    let root_tbl = doc[root_key]
        .as_table_mut()
        .ok_or_else(|| format!("TOML 节点 `{root_key}` 不是表"))?;
    root_tbl.insert(server_key, Item::Table(srv));
    Ok(doc.to_string())
}

fn resolve_agent_mcp_extension_target(
    entry: &AdapterEntry,
    home_dir: &Path,
    project_dir: Option<&Path>,
    scope: &str,
) -> Result<(PathBuf, PathBuf, bool), String> {
    let is_project = scope.trim().eq_ignore_ascii_case("project");
    if is_project {
        if entry.mcp.scope.as_deref() == Some("global_only") {
            return Err(format!(
                "适配器 `{}` 仅支持全局安装 (global_only)",
                entry.id
            ));
        }
        let pdir = project_dir.ok_or_else(|| "项目级 MCP 扩展安装需要指定项目目录".to_string())?;
        let target_rel = entry.mcp.project_path.as_deref().unwrap_or(".mcp.json");
        let target = pdir.join(target_rel);
        let safe = resolve_project_target(pdir, &target)?;
        Ok((target, safe, true))
    } else {
        if entry.mcp.scope.as_deref() == Some("project") {
            return Err(format!("适配器 `{}` 仅支持项目级安装 (project)", entry.id));
        }
        let target = resolve_global_mcp_path(entry, home_dir)
            .ok_or_else(|| format!("`{}` 未声明全局 MCP 配置文件路径", entry.id))?;
        let safe = resolve_global_write_target(&target)?;
        Ok((target, safe, false))
    }
}

/// Surgically install or upgrade an MCP extension entry into a target Agent's config without
/// disturbing existing unrelated MCP servers or user settings.
#[allow(clippy::too_many_arguments)]
pub fn install_mcp_extension_for_agent(
    home_dir: &Path,
    project_dir: Option<&Path>,
    backups_dir: &Path,
    agent_id: &str,
    server_key: &str,
    server_spec: &serde_json::Value,
    scope: &str,
    override_path: Option<&Path>,
) -> Result<PathBuf, String> {
    let safe_key = sanitize_slug_segment(server_key)?;
    let registry = load_registry(override_path);
    let entry = registry
        .into_iter()
        .find(|a| a.id == agent_id)
        .ok_or_else(|| format!("未知的 Agent 适配器 `{agent_id}`"))?;
    let (target_path, safe_target, is_project) =
        resolve_agent_mcp_extension_target(&entry, home_dir, project_dir, scope)?;

    backup_if_exists(&safe_target, backups_dir, agent_id)?;
    let existing = fs::read_to_string(&safe_target).unwrap_or_default();

    let formatted_val = if entry.id == "opencode" {
        if let Some(url) = server_spec.get("url").and_then(|v| v.as_str()) {
            serde_json::json!({ "type": "remote", "url": url })
        } else {
            let mut cmd = Vec::new();
            if let Some(c) = server_spec.get("command").and_then(|v| v.as_str()) {
                cmd.push(c.to_string());
            }
            if let Some(args) = server_spec.get("args").and_then(|v| v.as_array()) {
                for a in args {
                    if let Some(s) = a.as_str() {
                        cmd.push(s.to_string());
                    }
                }
            }
            serde_json::json!({ "type": "local", "command": cmd })
        }
    } else {
        server_spec.clone()
    };

    let updated = match entry.mcp.format.as_str() {
        "toml" => upsert_toml_mcp_value(&existing, &entry.mcp.root_key, &safe_key, &formatted_val)?,
        _ => upsert_json_mcp_value(&existing, &entry.mcp.root_key, &safe_key, &formatted_val)?,
    };

    let policy = match (is_project, project_dir) {
        (true, Some(root)) => WritePolicy::Project { root },
        _ => WritePolicy::GlobalConfig,
    };
    atomic_write_with_policy(&target_path, &updated, policy)?;
    Ok(target_path)
}

/// Surgically remove only `server_key` from a target Agent's MCP config, preserving all other entries.
pub fn remove_mcp_extension_for_agent(
    home_dir: &Path,
    project_dir: Option<&Path>,
    backups_dir: &Path,
    agent_id: &str,
    server_key: &str,
    scope: &str,
    override_path: Option<&Path>,
) -> Result<Option<PathBuf>, String> {
    let safe_key = sanitize_slug_segment(server_key)?;
    let registry = load_registry(override_path);
    let entry = registry
        .into_iter()
        .find(|a| a.id == agent_id)
        .ok_or_else(|| format!("未知的 Agent 适配器 `{agent_id}`"))?;
    let (target_path, safe_target, is_project) =
        resolve_agent_mcp_extension_target(&entry, home_dir, project_dir, scope)?;
    if !safe_target.is_file() {
        return Ok(None);
    }

    backup_if_exists(&safe_target, backups_dir, agent_id)?;
    let existing = fs::read_to_string(&safe_target).map_err(|e| e.to_string())?;
    let updated = match entry.mcp.format.as_str() {
        "toml" => remove_toml_mcp(&existing, &entry.mcp.root_key, &safe_key)?,
        _ => remove_json_mcp(
            &existing,
            &entry.mcp.root_key,
            &safe_key,
            entry.id == "opencode",
        )?,
    };
    if updated == existing {
        return Ok(None);
    }
    let policy = match (is_project, project_dir) {
        (true, Some(root)) => WritePolicy::Project { root },
        _ => WritePolicy::GlobalConfig,
    };
    atomic_write_with_policy(&target_path, &updated, policy)?;
    Ok(Some(target_path))
}

/// Verify that the target Agent recognizes the installed skill/MCP/plugin without syntax errors.
pub fn verify_agent_recognizes_extension(
    home_dir: &Path,
    project_dir: Option<&Path>,
    agent_id: &str,
    kind: &str,
    slug: &str,
    scope: &str,
    override_path: Option<&Path>,
) -> Result<String, String> {
    let safe_slug = sanitize_slug_segment(slug)?;
    let registry = load_registry(override_path);
    let entry = registry
        .into_iter()
        .find(|a| a.id == agent_id)
        .ok_or_else(|| format!("未知的 Agent 适配器 `{agent_id}`"))?;

    match kind {
        "mcp_stdio" | "mcp_http" => {
            let (target_path, safe_target, is_project) =
                resolve_agent_mcp_extension_target(&entry, home_dir, project_dir, scope)?;
            let content = fs::read_to_string(&safe_target).map_err(|e| {
                format!("读取已写入 MCP 配置 `{}` 失败: {e}", target_path.display())
            })?;
            if !has_wpmmcc_entry(&content, &entry.mcp.format, &entry.mcp.root_key, &safe_slug) {
                return Err(format!(
                    "目标 Agent `{agent_id}` 配置 `{}` 中未找到扩展条目 `{safe_slug}`",
                    target_path.display()
                ));
            }
            if !is_project
                && agent_id == "antigravity"
                && let Some(agy_bin) = resolve_cli_binary_path("agy", home_dir)
                && let Ok((true, out, _)) =
                    run_cli_with_timeout(&agy_bin, &["mcp", "list"], home_dir, Duration::from_secs(5))
                && out.contains(&safe_slug)
            {
                return Ok(format!("agy mcp list verified `{safe_slug}` in {}", target_path.display()));
            }
            Ok(format!(
                "parsed {} config `{}` containing `{safe_slug}`",
                entry.mcp.format,
                target_path.display()
            ))
        }
        _ => {
            let (skill_path, _) =
                resolve_agent_skill_target_path(&entry, home_dir, project_dir, &safe_slug, scope)?;
            let raw = fs::read_to_string(&skill_path).map_err(|e| {
                format!("读取已安装 Skill `{}` 失败: {e}", skill_path.display())
            })?;
            if raw.trim().is_empty() {
                return Err(format!("已安装的 Skill `{}` 内容为空", skill_path.display()));
            }
            Ok(format!("verified skill file at {}", skill_path.display()))
        }
    }
}

fn strip_json_comments(input: &str) -> String {
    let mut no_comments = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut in_string = false;
    let mut escape = false;

    while i < chars.len() {
        let c = chars[i];
        if in_string {
            no_comments.push(c);
            if escape {
                escape = false;
            } else if c == '\\' {
                escape = true;
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
            no_comments.push(c);
            i += 1;
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i += 2;
            continue;
        }
        no_comments.push(c);
        i += 1;
    }

    // Pass 2: strip JSONC trailing commas immediately preceding `}` or `]` outside strings.
    let nc: Vec<char> = no_comments.chars().collect();
    let mut out = String::with_capacity(no_comments.len());
    let mut j = 0;
    let mut in_str = false;
    let mut esc = false;
    while j < nc.len() {
        let c = nc[j];
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
            j += 1;
            continue;
        }
        if c == '"' {
            in_str = true;
            out.push(c);
            j += 1;
            continue;
        }
        if c == ',' {
            let mut look = j + 1;
            while look < nc.len() && matches!(nc[look], ' ' | '\t' | '\r' | '\n') {
                look += 1;
            }
            if look < nc.len() && matches!(nc[look], '}' | ']') {
                j += 1;
                continue;
            }
        }
        out.push(c);
        j += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "wpmmcc-adp-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn create_dummy_mcp_bin(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, b"#!/bin/sh\n").unwrap();
    }

    #[test]
    fn json_surgical_install_and_uninstall_preserves_existing_servers() {
        let home = temp_dir("json");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin);
        let claude_cfg = home.join(".claude.json");

        fs::write(
            &claude_cfg,
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "github": { "command": "npx", "args": ["gh-mcp"] },
                    "sqlite": { "command": "uvx", "args": ["mcp-sqlite"] }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let installed = install_adapter(&home, &backups, &mcp_bin, "claude-code").unwrap();
        assert_eq!(installed.status, "connected_healthy");

        let raw_after: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        assert!(raw_after["mcpServers"]["github"].is_object());
        assert!(raw_after["mcpServers"]["sqlite"].is_object());
        assert!(raw_after["mcpServers"]["wpmmcc-dev"].is_object());

        // Backup created
        assert_eq!(
            fs::read_dir(backups.join("claude-code")).unwrap().count(),
            1
        );

        let removed = uninstall_adapter(&home, &backups, "claude-code").unwrap();
        assert_ne!(removed.status, "connected_healthy");
        let raw_removed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        assert!(raw_removed["mcpServers"]["github"].is_object());
        assert!(raw_removed["mcpServers"]["sqlite"].is_object());
        assert!(raw_removed["mcpServers"].get("wpmmcc-dev").is_none());

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn toml_surgical_install_and_uninstall_preserves_comments_and_other_servers() {
        let home = temp_dir("toml");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin);
        let codex_dir = home.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_cfg = codex_dir.join("config.toml");

        let original = "# existing user comment\nmodel = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = \"other-mcp\"\n";
        fs::write(&codex_cfg, original).unwrap();

        let installed = install_adapter(&home, &backups, &mcp_bin, "codex").unwrap();
        assert_eq!(installed.status, "connected_healthy");

        let after_install = fs::read_to_string(&codex_cfg).unwrap();
        assert!(after_install.contains("# existing user comment"));
        assert!(after_install.contains("[mcp_servers.other]"));
        assert!(after_install.contains("[mcp_servers.wpmmcc-dev]"));

        uninstall_adapter(&home, &backups, "codex").unwrap();
        let after_uninstall = fs::read_to_string(&codex_cfg).unwrap();
        assert!(after_uninstall.contains("# existing user comment"));
        assert!(after_uninstall.contains("[mcp_servers.other]"));
        assert!(!after_uninstall.contains("wpmmcc-dev"));

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn override_registry_adds_custom_agent_and_corrupt_cache_falls_back() {
        let home = temp_dir("override");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        let override_path = home.join("registry/agent-adapters.json");
        fs::create_dir_all(override_path.parent().unwrap()).unwrap();

        let custom = serde_json::json!({
            "adapters": [{
                "id": "custom-ide",
                "name": "Custom IDE",
                "region": "global",
                "cli_names": [],
                "config_dirs": [".custom-ide"],
                "mcp": {
                    "global_path": "~/.custom-ide/mcp.json",
                    "format": "json",
                    "root_key": "mcpServers",
                    "install_mode": "auto_global"
                }
            }]
        })
        .to_string();
        fs::write(&override_path, custom).unwrap();

        let list = scan_agents_with_override(&home, &mcp_bin, Some(&override_path));
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "custom-ide");

        // Corrupt override cleanly falls back to embedded adapters list
        fs::write(&override_path, "{broken json").unwrap();
        let fallback = scan_agents_with_override(&home, &mcp_bin, Some(&override_path));
        assert_eq!(fallback.len(), 17);
        assert!(fallback.iter().any(|a| a.id == "antigravity"));
        assert!(fallback.iter().any(|a| a.id == "factory-droid"));
        assert!(fallback.iter().any(|a| a.id == "grok"));
        assert!(fallback.iter().any(|a| a.id == "claude-code"));
        assert!(fallback.iter().any(|a| a.id == "codex"));
        assert!(fallback.iter().any(|a| a.id == "trae"));
        assert!(fallback.iter().any(|a| a.id == "cline"));
        assert!(fallback.iter().any(|a| a.id == "claude-desktop"));
        assert!(fallback.iter().any(|a| a.id == "gemini-cli"));
        assert!(fallback.iter().any(|a| a.id == "github-copilot"));

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn antigravity_project_plugin_bundle_install_extra_args_and_uninstall() {
        let home = temp_dir("agy-proj-home");
        let project = temp_dir("agy-proj-ws");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin);
        let extra_args = vec!["--profile".to_string(), "beta0".to_string()];

        // Pre-populate another MCP server in the project plugin mcp_config.json to verify surgical merge.
        let plugin_root = project.join(".agents/plugins/wpmmcc-dev");
        fs::create_dir_all(&plugin_root).unwrap();
        let plugin_mcp = plugin_root.join("mcp_config.json");
        fs::write(
            &plugin_mcp,
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "custom-tool": { "command": "node", "args": ["tool.js"] }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // Project scope without project_dir must return a clear error.
        let missing_dir_err = install_adapter_scoped(
            &home,
            None,
            &backups,
            &mcp_bin,
            &extra_args,
            "antigravity",
            "project",
            None,
        )
        .unwrap_err();
        assert!(missing_dir_err.contains("项目目录"));

        let installed = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &extra_args,
            "antigravity",
            "project",
            None,
        )
        .unwrap();
        assert_eq!(installed.id, "antigravity");
        assert_eq!(installed.status, "connected_healthy");
        assert!(installed.skills_synced);
        assert_eq!(
            installed.config_path.as_deref(),
            Some(plugin_mcp.to_string_lossy().as_ref())
        );

        // Verify all 4 Antigravity plugin files + project skill exist and are valid.
        let manifest: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(plugin_root.join("plugin.json")).unwrap())
                .unwrap();
        assert_eq!(manifest["name"], "wpmmcc-dev");
        assert_eq!(manifest["author"]["name"], "wpmmcc-dev");
        assert_eq!(manifest["homepage"], "https://wpmmcc.dev");
        assert!(manifest["version"].as_str().is_some());

        let mcp_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&plugin_mcp).unwrap()).unwrap();
        assert!(mcp_json["mcpServers"]["custom-tool"].is_object());
        assert_eq!(
            mcp_json["mcpServers"]["wpmmcc-dev"]["command"],
            mcp_bin.to_string_lossy().as_ref()
        );
        assert_eq!(
            mcp_json["mcpServers"]["wpmmcc-dev"]["args"],
            serde_json::json!(["--profile", "beta0"])
        );

        let rules_md = fs::read_to_string(plugin_root.join("rules/AGENTS.md")).unwrap();
        assert!(rules_md.contains("get_project_brief"));
        assert!(rules_md.contains("standards/constitution.md"));
        assert!(rules_md.contains("submit_for_testing"));
        assert!(rules_md.contains(".env"));

        let plugin_skill = plugin_root.join("skills/wpmmcc-dev/SKILL.md");
        let project_skill = project.join(".agents/skills/wpmmcc-dev/SKILL.md");
        assert!(plugin_skill.is_file());
        assert!(project_skill.is_file());

        // If Google Antigravity CLI (`agy`) is installed locally, validate the generated plugin strictly.
        let agy_bin = std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".local/bin/agy"))
            .filter(|p| p.is_file())
            .or_else(|| binary_in_path("agy").then(|| PathBuf::from("agy")));
        if let Some(agy) = agy_bin {
            let out = std::process::Command::new(&agy)
                .args(["plugin", "validate"])
                .arg(&plugin_root)
                .args(["--strict", "--json"])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "agy plugin validate --strict failed:\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(report["name"], "wpmmcc-dev");
            assert_eq!(report["components"]["mcpServers"], 2);
            assert_eq!(report["components"]["rules"], 1);
            assert_eq!(report["components"]["skills"], 1);
        }

        // Scoped scan detects project-scoped install over global fallback.
        let scanned = scan_agents_scoped(&home, Some(&project), &mcp_bin, None);
        let agy = scanned.iter().find(|a| a.id == "antigravity").unwrap();
        assert_eq!(agy.status, "connected_healthy");
        assert!(agy.skills_synced);
        assert_eq!(
            agy.config_path.as_deref(),
            Some(plugin_mcp.to_string_lossy().as_ref())
        );

        // A1: Surgical uninstall removes managed plugin files & `wpmmcc-dev` entry while PRESERVING
        // the user's pre-existing `custom-tool` MCP server inside `mcp_config.json`!
        let removed = uninstall_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            "antigravity",
            "project",
            None,
        )
        .unwrap();
        assert_ne!(removed.status, "connected_healthy");
        assert!(!plugin_root.join("plugin.json").exists());
        assert!(!plugin_root.join("rules/AGENTS.md").exists());
        assert!(!plugin_root.join("skills/wpmmcc-dev/SKILL.md").exists());
        assert!(!project_skill.exists());
        assert!(
            plugin_mcp.is_file(),
            "mcp_config.json with other user MCP servers MUST survive uninstall"
        );
        let mcp_after: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&plugin_mcp).unwrap()).unwrap();
        assert!(mcp_after["mcpServers"]["custom-tool"].is_object());
        assert!(mcp_after["mcpServers"].get("wpmmcc-dev").is_none());

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn antigravity_global_plugin_bundle_and_extra_args_across_formats() {
        let home = temp_dir("agy-global");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin);
        let extra_args = vec!["--profile".to_string(), "dogfood".to_string()];

        // Pre-existing global Antigravity MCP config
        let global_cfg = home.join(".gemini/config/mcp_config.json");
        fs::create_dir_all(global_cfg.parent().unwrap()).unwrap();
        fs::write(
            &global_cfg,
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "keep-me": { "command": "uvx", "args": ["demo"] }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let installed = install_adapter_scoped(
            &home,
            None,
            &backups,
            &mcp_bin,
            &extra_args,
            "antigravity",
            "global",
            None,
        )
        .unwrap();
        assert_eq!(installed.status, "connected_healthy");
        assert!(installed.skills_synced);

        let global_plugin = home.join(".gemini/config/plugins/wpmmcc-dev");
        assert!(global_plugin.join("plugin.json").is_file());
        assert!(global_plugin.join("mcp_config.json").is_file());
        assert!(global_plugin.join("rules/AGENTS.md").is_file());
        assert!(global_plugin.join("skills/wpmmcc-dev/SKILL.md").is_file());
        assert!(home.join(".gemini/config/skills/wpmmcc-dev/SKILL.md").is_file());

        let agy_bin = std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".local/bin/agy"))
            .filter(|p| p.is_file())
            .or_else(|| binary_in_path("agy").then(|| PathBuf::from("agy")));
        if let Some(agy) = agy_bin {
            let out = std::process::Command::new(&agy)
                .args(["plugin", "validate"])
                .arg(&global_plugin)
                .args(["--strict", "--json"])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "agy plugin validate --strict failed:\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(report["name"], "wpmmcc-dev");
            assert_eq!(report["components"]["mcpServers"], 1);
            assert_eq!(report["components"]["rules"], 1);
            assert_eq!(report["components"]["skills"], 1);
        }

        let global_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&global_cfg).unwrap()).unwrap();
        assert!(global_json["mcpServers"]["keep-me"].is_object());
        assert_eq!(
            global_json["mcpServers"]["wpmmcc-dev"]["args"],
            serde_json::json!(["--profile", "dogfood"])
        );

        // Verify extra_args in opencode (command array) and codex (TOML args array)
        let oc = install_adapter_scoped(
            &home,
            None,
            &backups,
            &mcp_bin,
            &extra_args,
            "opencode",
            "global",
            None,
        )
        .unwrap();
        assert_eq!(oc.status, "connected_healthy");
        let oc_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(home.join(".config/opencode/opencode.jsonc")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            oc_json["mcp"]["wpmmcc-dev"]["command"],
            serde_json::json!([mcp_bin.to_string_lossy().as_ref(), "--profile", "dogfood"])
        );

        let cx = install_adapter_scoped(
            &home,
            None,
            &backups,
            &mcp_bin,
            &extra_args,
            "codex",
            "global",
            None,
        )
        .unwrap();
        assert_eq!(cx.status, "connected_healthy");
        let cx_toml = fs::read_to_string(home.join(".codex/config.toml")).unwrap();
        assert!(cx_toml.contains("\"--profile\""));
        assert!(cx_toml.contains("\"dogfood\""));

        // Global uninstall removes plugin dir & wpmmcc-dev entry while preserving keep-me.
        uninstall_adapter_scoped(&home, None, &backups, "antigravity", "global", None).unwrap();
        assert!(!global_plugin.exists());
        assert!(!home.join(".gemini/config/skills/wpmmcc-dev/SKILL.md").exists());
        let after_rm: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&global_cfg).unwrap()).unwrap();
        assert!(after_rm["mcpServers"]["keep-me"].is_object());
        assert!(after_rm["mcpServers"].get("wpmmcc-dev").is_none());

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn expands_windows_vars_detects_desktop_paths_and_syncs_skills_md() {
        let home = temp_dir("skills");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin);
        let desktop_marker = home.join("AppData").join("Local").join("Programs").join("DemoIDE");
        fs::create_dir_all(&desktop_marker).unwrap();

        let expanded = expand_path_vars("%USERPROFILE%/sub", &home);
        assert_eq!(expanded, home.join("sub"));

        let override_path = home.join("registry/agent-adapters.json");
        fs::create_dir_all(override_path.parent().unwrap()).unwrap();
        let cfg = serde_json::json!({
            "adapters": [{
                "id": "demo-desktop",
                "name": "Demo Desktop",
                "region": "cn",
                "cli_names": [],
                "config_dirs": [],
                "desktop_paths": ["%USERPROFILE%/AppData/Local/Programs/DemoIDE"],
                "skills_dir": ".agents/skills/wpmmcc-dev",
                "mcp": {
                    "global_path": "~/.demo-desktop/mcp.json",
                    "format": "json",
                    "root_key": "mcpServers",
                    "install_mode": "auto_global"
                }
            }]
        });
        fs::write(&override_path, cfg.to_string()).unwrap();

        let scanned = scan_agents_with_override(&home, &mcp_bin, Some(&override_path));
        assert_eq!(scanned[0].status, "installed_not_connected");
        assert!(!scanned[0].skills_synced);

        let installed =
            install_adapter_with_override(&home, &backups, &mcp_bin, "demo-desktop", Some(&override_path))
                .unwrap();
        assert_eq!(installed.status, "connected_healthy");
        assert!(installed.skills_synced);
        let skill_path = home.join(".agents/skills/wpmmcc-dev/SKILL.md");
        assert!(skill_path.is_file());
        assert!(fs::read_to_string(&skill_path).unwrap().contains("get_project_brief"));

        let uninstalled =
            uninstall_adapter_with_override(&home, &backups, "demo-desktop", Some(&override_path))
                .unwrap();
        assert!(!uninstalled.skills_synced);
        assert!(!skill_path.exists());

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn structured_json_and_toml_parsing_matches_windows_escaped_paths_and_detects_drift() {
        let home = temp_dir("win-paths");
        let backups = home.join("backups");
        let win_bin = Path::new(r"C:\Users\Alice\AppData\Local\wpmmcc-dev\bin\wpmmcc-dev-mcp.exe");
        let alt_case_bin = Path::new("c:/users/alice/appdata/local/wpmmcc-dev/bin/wpmmcc-dev-mcp.exe");
        let different_bin = Path::new(r"C:\Users\Alice\AppData\Local\wpmmcc-dev\bin\v2\wpmmcc-dev-mcp.exe");

        // 1. JSON config with escaped backslashes (`\\`) serialized by serde_json matches win_bin & alt_case_bin
        let claude_installed = install_adapter(&home, &backups, win_bin, "claude-code").unwrap();
        // N-39: Since the synthetic Windows path does not exist on disk here, status reports connected_needs_update.
        assert_eq!(claude_installed.status, "connected_needs_update");
        assert!(!claude_installed.mcp_binary_exists);

        // Confirm raw JSON really contains double-escaped backslashes so substring check would have failed!
        let claude_raw = fs::read_to_string(home.join(".claude.json")).unwrap();
        assert!(claude_raw.contains(r"C:\\Users\\Alice\\AppData\\Local\\wpmmcc-dev\\bin\\wpmmcc-dev-mcp.exe"));
        assert!(matches_expected_mcp_command(&claude_raw, "json", "mcpServers", "wpmmcc-dev", win_bin));
        assert!(matches_expected_mcp_command(&claude_raw, "json", "mcpServers", "wpmmcc-dev", alt_case_bin));
        assert!(!matches_expected_mcp_command(&claude_raw, "json", "mcpServers", "wpmmcc-dev", different_bin));

        // 2. Real existing binary on disk reports connected_healthy and detects path drift cleanly
        let real_bin = home.join("bin/wpmmcc-dev-mcp");
        let real_bin_v2 = home.join("bin/v2/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&real_bin);
        create_dummy_mcp_bin(&real_bin_v2);
        let healthy = install_adapter(&home, &backups, &real_bin, "claude-code").unwrap();
        assert_eq!(healthy.status, "connected_healthy");
        assert!(healthy.mcp_binary_exists);
        let scanned_drift = scan_agents(&home, &real_bin_v2);
        let claude_drift = scanned_drift.iter().find(|a| a.id == "claude-code").unwrap();
        assert_eq!(claude_drift.status, "connected_needs_update");

        // 3. TOML config (Codex) with Windows backslashes matches case-insensitively and detects drift
        let _ = install_adapter(&home, &backups, win_bin, "codex").unwrap();
        let codex_raw = fs::read_to_string(home.join(".codex/config.toml")).unwrap();
        assert!(codex_raw.contains("wpmmcc-dev"));
        assert!(matches_expected_mcp_command(&codex_raw, "toml", "mcp_servers", "wpmmcc-dev", win_bin));
        assert!(matches_expected_mcp_command(&codex_raw, "toml", "mcp_servers", "wpmmcc-dev", alt_case_bin));
        assert!(!matches_expected_mcp_command(&codex_raw, "toml", "mcp_servers", "wpmmcc-dev", different_bin));

        // 4. OpenCode command-array JSON format with Windows path matches and detects drift
        let _ = install_adapter(&home, &backups, win_bin, "opencode").unwrap();
        let oc_raw = fs::read_to_string(home.join(".config/opencode/opencode.jsonc")).unwrap();
        assert!(matches_expected_mcp_command(&oc_raw, "jsonc", "mcp", "wpmmcc-dev", win_bin));
        assert!(matches_expected_mcp_command(&oc_raw, "jsonc", "mcp", "wpmmcc-dev", alt_case_bin));
        assert!(!matches_expected_mcp_command(&oc_raw, "jsonc", "mcp", "wpmmcc-dev", different_bin));

        // Path normalizer edge cases
        assert_eq!(
            normalize_path_for_compare(r#""C:\Users\\Alice\bin\wpmmcc-dev-mcp.exe""#),
            "c:/users/alice/bin/wpmmcc-dev-mcp.exe"
        );
        assert_eq!(
            normalize_path_for_compare("/usr/local//bin/wpmmcc-dev-mcp/"),
            "/usr/local/bin/wpmmcc-dev-mcp"
        );

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn p0_9_all_17_adapters_load_and_claude_desktop_resolves_os_specific_paths() {
        let home = temp_dir("all-17");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        let adapters = scan_agents(&home, &mcp_bin);
        assert_eq!(adapters.len(), 17);

        for expected_id in [
            "codebuddy",
            "trae",
            "qoder",
            "kimi-code",
            "antigravity",
            "claude-code",
            "codex",
            "factory-droid",
            "grok",
            "opencode",
            "cursor",
            "vscode",
            "windsurf",
            "cline",
            "claude-desktop",
            "gemini-cli",
            "github-copilot",
        ] {
            assert!(
                adapters.iter().any(|a| a.id == expected_id),
                "missing adapter `{expected_id}`"
            );
        }

        let registry = load_registry(None);
        let cd = registry
            .iter()
            .find(|e| e.id == "claude-desktop")
            .expect("claude-desktop entry");

        let mac_path = resolve_global_mcp_path_for_os(cd, &home, "macos").unwrap();
        assert_eq!(
            mac_path,
            home.join("Library/Application Support/Claude/claude_desktop_config.json")
        );

        let linux_path = resolve_global_mcp_path_for_os(cd, &home, "linux").unwrap();
        assert_eq!(
            linux_path,
            home.join(".config/Claude/claude_desktop_config.json")
        );

        let win_path = resolve_global_mcp_path_for_os(cd, &home, "windows").unwrap();
        assert!(
            win_path
                .to_string_lossy()
                .ends_with("Claude\\claude_desktop_config.json"),
            "unexpected Windows claude-desktop path: {}",
            win_path.display()
        );

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn p0_9_native_rule_bridges_preserve_user_content_and_strip_only_markers_on_uninstall() {
        let home = temp_dir("rule-bridges-home");
        let project = temp_dir("rule-bridges-proj");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");

        // 1. claude-code: existing CLAUDE.md with custom lines before and after
        let claude_md = project.join("CLAUDE.md");
        let custom_header = "# My Team Rules\nAlways run `cargo test`.\n";
        fs::write(&claude_md, custom_header).unwrap();

        install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "claude-code",
            "project",
            None,
        )
        .unwrap();

        let after_install = fs::read_to_string(&claude_md).unwrap();
        assert!(after_install.contains("# My Team Rules"));
        assert!(after_install.contains("Always run `cargo test`."));
        assert!(after_install.contains(RULE_BRIDGE_BEGIN));
        assert!(after_install.contains(RULE_BRIDGE_END));
        assert!(after_install.contains("AGENTS.md"));
        assert!(after_install.contains("standards/constitution.md"));
        assert!(after_install.contains(".agents/skills/wpmmcc-dev/SKILL.md"));

        // Re-running install updates idempotently without duplicating markers
        let custom_with_footer = format!("{after_install}\n# Custom Footer\nKeep this line.\n");
        fs::write(&claude_md, &custom_with_footer).unwrap();
        install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "claude-code",
            "project",
            None,
        )
        .unwrap();
        let after_reinstall = fs::read_to_string(&claude_md).unwrap();
        assert_eq!(after_reinstall.matches(RULE_BRIDGE_BEGIN).count(), 1);
        assert!(after_reinstall.contains("# My Team Rules"));
        assert!(after_reinstall.contains("# Custom Footer"));

        // Uninstall strips ONLY the marker block and preserves both custom header and footer!
        uninstall_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            "claude-code",
            "project",
            None,
        )
        .unwrap();
        assert!(claude_md.is_file(), "CLAUDE.md with user lines must remain");
        let after_uninstall = fs::read_to_string(&claude_md).unwrap();
        assert!(!after_uninstall.contains(RULE_BRIDGE_BEGIN));
        assert!(!after_uninstall.contains(RULE_BRIDGE_END));
        assert!(after_uninstall.contains("# My Team Rules"));
        assert!(after_uninstall.contains("# Custom Footer"));
        assert!(after_uninstall.contains("Keep this line."));

        // 2. cursor: creates .cursor/rules/wpmmcc-dev.mdc with Cursor YAML frontmatter,
        //    and uninstall deletes the file when no user content exists outside markers.
        install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "cursor",
            "project",
            None,
        )
        .unwrap();
        let cursor_mdc = project.join(".cursor/rules/wpmmcc-dev.mdc");
        assert!(cursor_mdc.is_file());
        let cursor_text = fs::read_to_string(&cursor_mdc).unwrap();
        assert!(cursor_text.starts_with(CURSOR_MDC_FRONTMATTER));
        assert!(cursor_text.contains(RULE_BRIDGE_BEGIN));
        assert!(cursor_text.contains("AGENTS.md"));
        assert!(cursor_text.contains("standards/constitution.md"));
        assert!(cursor_text.contains(".agents/skills/wpmmcc-dev/SKILL.md"));

        uninstall_adapter_scoped(&home, Some(&project), &backups, "cursor", "project", None)
            .unwrap();
        assert!(
            !cursor_mdc.exists(),
            "cursor .mdc with no extra user content should be deleted on uninstall"
        );

        // 3. github-copilot: creates .github/copilot-instructions.md and cleans up on uninstall
        install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "github-copilot",
            "project",
            None,
        )
        .unwrap();
        let copilot_md = project.join(".github/copilot-instructions.md");
        assert!(copilot_md.is_file());
        let copilot_text = fs::read_to_string(&copilot_md).unwrap();
        assert!(copilot_text.contains(RULE_BRIDGE_BEGIN));
        assert!(copilot_text.contains("AGENTS.md"));
        assert!(copilot_text.contains("standards/constitution.md"));
        assert!(copilot_text.contains(".agents/skills/wpmmcc-dev/SKILL.md"));

        uninstall_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            "github-copilot",
            "project",
            None,
        )
        .unwrap();
        assert!(
            !copilot_md.exists(),
            "copilot-instructions.md with only managed block should be deleted on uninstall"
        );

        // 4. windsurf, cline, gemini-cli via sync_agent_rule_bridge / remove_agent_rule_bridge
        for (agent_id, rel) in [
            ("windsurf", ".windsurfrules"),
            ("cline", ".clinerules"),
            ("gemini-cli", "GEMINI.md"),
        ] {
            let p = sync_agent_rule_bridge(&project, agent_id)
                .unwrap()
                .expect("expected bridge file path");
            assert_eq!(p, project.join(rel));
            let text = fs::read_to_string(&p).unwrap();
            assert!(text.contains(RULE_BRIDGE_BEGIN));
            assert!(text.contains("AGENTS.md"));
            assert!(remove_agent_rule_bridge(&project, agent_id).unwrap());
            assert!(!p.exists());
        }

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn p0_9_opencode_jsonc_install_update_and_uninstall_preserve_comments() {
        let home = temp_dir("opencode-jsonc-home");
        let project = temp_dir("opencode-jsonc-proj");
        let backups = home.join("backups");
        let mcp_bin_v1 = home.join("bin/wpmmcc-dev-mcp");
        let mcp_bin_v2 = home.join("bin/v2/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin_v1);
        create_dummy_mcp_bin(&mcp_bin_v2);

        let cfg_path = project.join("opencode.jsonc");
        let original = r#"// user comment: top-level header
{
  /* block comment: model setting */
  "model": "anthropic/claude-sonnet-4",
  "mcp": {
    // user comment: existing local MCP server
    "existing-tool": {
      "type": "local",
      "command": ["npx", "existing-mcp"]
    } // inline trailing comment
  }
}
"#;
        fs::write(&cfg_path, original).unwrap();

        // 1. Install into existing JSONC with comments
        let installed = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin_v1,
            &["--profile".to_string(), "dev".to_string()],
            "opencode",
            "project",
            None,
        )
        .unwrap();
        assert_eq!(installed.status, "connected_healthy");

        let after_install = fs::read_to_string(&cfg_path).unwrap();
        assert!(after_install.contains("// user comment: top-level header"));
        assert!(after_install.contains("/* block comment: model setting */"));
        assert!(after_install.contains("// user comment: existing local MCP server"));
        assert!(after_install.contains("// inline trailing comment"));

        let parsed_after: serde_json::Value =
            serde_json::from_str(&strip_json_comments(&after_install))
                .expect("spliced opencode.jsonc must remain valid JSONC");
        assert_eq!(parsed_after["model"], "anthropic/claude-sonnet-4");
        assert!(parsed_after["mcp"]["existing-tool"].is_object());
        assert_eq!(
            parsed_after["mcp"]["wpmmcc-dev"]["command"],
            serde_json::json!([mcp_bin_v1.to_string_lossy().as_ref(), "--profile", "dev"])
        );

        // 2. Re-install (update existing wpmmcc-dev entry in-place) preserves all comments
        let updated = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin_v2,
            &[],
            "opencode",
            "project",
            None,
        )
        .unwrap();
        assert_eq!(updated.status, "connected_healthy");

        let after_update = fs::read_to_string(&cfg_path).unwrap();
        assert!(after_update.contains("// user comment: top-level header"));
        assert!(after_update.contains("/* block comment: model setting */"));
        assert!(after_update.contains("// user comment: existing local MCP server"));
        assert!(after_update.contains("// inline trailing comment"));
        let parsed_updated: serde_json::Value =
            serde_json::from_str(&strip_json_comments(&after_update)).unwrap();
        assert_eq!(
            parsed_updated["mcp"]["wpmmcc-dev"]["command"],
            serde_json::json!([mcp_bin_v2.to_string_lossy().as_ref()])
        );

        // 3. Uninstall removes only wpmmcc-dev and preserves every user comment + existing-tool!
        let removed = uninstall_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            "opencode",
            "project",
            None,
        )
        .unwrap();
        assert_ne!(removed.status, "connected_healthy");

        let after_uninstall = fs::read_to_string(&cfg_path).unwrap();
        assert!(after_uninstall.contains("// user comment: top-level header"));
        assert!(after_uninstall.contains("/* block comment: model setting */"));
        assert!(after_uninstall.contains("// user comment: existing local MCP server"));
        assert!(after_uninstall.contains("// inline trailing comment"));
        let parsed_removed: serde_json::Value =
            serde_json::from_str(&strip_json_comments(&after_uninstall))
                .expect("post-uninstall opencode.jsonc must remain valid JSONC");
        assert!(parsed_removed["mcp"]["existing-tool"].is_object());
        assert!(parsed_removed["mcp"].get("wpmmcc-dev").is_none());

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn a1_antigravity_uninstall_deletes_empty_plugin_dir_and_preserves_user_mcp_nodes() {
        let home = temp_dir("a1-agy-home");
        let project = temp_dir("a1-agy-proj");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");

        // 1. Without other user servers: uninstall removes mcp_config.json and empty plugin_root cleanly
        install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "antigravity",
            "project",
            None,
        )
        .unwrap();
        let plugin_root = project.join(".agents/plugins/wpmmcc-dev");
        assert!(plugin_root.join("mcp_config.json").is_file());
        uninstall_adapter_scoped(&home, Some(&project), &backups, "antigravity", "project", None)
            .unwrap();
        assert!(
            !plugin_root.exists(),
            "empty plugin_root with no user servers should be removed cleanly"
        );

        // 2. With another user server in global plugin mcp_config.json: user server survives uninstall!
        let global_plugin = home.join(".gemini/config/plugins/wpmmcc-dev");
        fs::create_dir_all(&global_plugin).unwrap();
        let global_plugin_mcp = global_plugin.join("mcp_config.json");
        fs::write(
            &global_plugin_mcp,
            r#"{"mcpServers":{"user-db":{"command":"uvx","args":["pg-mcp"]}}}"#,
        )
        .unwrap();
        install_adapter_scoped(&home, None, &backups, &mcp_bin, &[], "antigravity", "global", None)
            .unwrap();
        uninstall_adapter_scoped(&home, None, &backups, "antigravity", "global", None).unwrap();
        assert!(global_plugin_mcp.is_file());
        let val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&global_plugin_mcp).unwrap()).unwrap();
        assert!(val["mcpServers"]["user-db"].is_object());
        assert!(val["mcpServers"].get("wpmmcc-dev").is_none());

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn a2_vscode_and_github_copilot_coexist_without_clobbering_shared_config_skill_or_rules() {
        let home = temp_dir("a2-vsc-home");
        let project = temp_dir("a2-vsc-proj");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin);

        // Install BOTH vscode and github-copilot in project scope
        let vsc = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "vscode",
            "project",
            None,
        )
        .unwrap();
        let cop = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "github-copilot",
            "project",
            None,
        )
        .unwrap();
        assert_eq!(vsc.status, "connected_healthy");
        assert_eq!(cop.status, "connected_healthy");

        let mcp_path = project.join(".vscode/mcp.json");
        let skill_path = project.join(".agents/skills/wpmmcc-dev/SKILL.md");
        let copilot_rules = project.join(".github/copilot-instructions.md");
        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&mcp_path).unwrap()).unwrap();
        assert!(parsed["servers"]["wpmmcc-dev"].is_object());
        assert!(parsed["servers"]["wpmmcc-dev-copilot"].is_object());
        assert!(skill_path.is_file());
        assert!(copilot_rules.is_file());

        // Uninstall github-copilot: vscode entry, shared skill, and shared rule bridge MUST remain!
        let cop_rm = uninstall_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            "github-copilot",
            "project",
            None,
        )
        .unwrap();
        assert_ne!(cop_rm.status, "connected_healthy");
        let after_cop_rm: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&mcp_path).unwrap()).unwrap();
        assert!(after_cop_rm["servers"].get("wpmmcc-dev-copilot").is_none());
        assert!(
            after_cop_rm["servers"]["wpmmcc-dev"].is_object(),
            "vscode node must remain intact after copilot uninstall"
        );
        assert!(skill_path.is_file(), "shared project SKILL.md must remain while vscode is active");
        assert!(
            copilot_rules.is_file(),
            "shared copilot-instructions.md must remain while vscode is active"
        );

        // Scan confirms vscode is still connected_healthy while github-copilot is disconnected
        let scanned = scan_agents_scoped(&home, Some(&project), &mcp_bin, None);
        assert_eq!(
            scanned.iter().find(|a| a.id == "vscode").unwrap().status,
            "connected_healthy"
        );
        assert_ne!(
            scanned.iter().find(|a| a.id == "github-copilot").unwrap().status,
            "connected_healthy"
        );

        // Now uninstall vscode (last active adapter): shared skill & shared rule bridge are cleaned up!
        uninstall_adapter_scoped(&home, Some(&project), &backups, "vscode", "project", None)
            .unwrap();
        assert!(!skill_path.exists());
        assert!(!copilot_rules.exists());

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn a3_global_only_scope_rejected_on_project_and_health_fields_populated() {
        let home = temp_dir("a3-scope-home");
        let project = temp_dir("a3-scope-proj");
        let backups = home.join("backups");
        let existing_bin = home.join("bin/wpmmcc-dev-mcp");
        fs::create_dir_all(existing_bin.parent().unwrap()).unwrap();
        fs::write(&existing_bin, b"stub").unwrap();
        let missing_bin = home.join("bin/nonexistent-wpmmcc-dev-mcp");

        // Project scope MUST be rejected for `windsurf` and `claude-desktop` without creating `.mcp.json`
        for id in ["windsurf", "claude-desktop"] {
            let err = install_adapter_scoped(
                &home,
                Some(&project),
                &backups,
                &existing_bin,
                &[],
                id,
                "project",
                None,
            )
            .unwrap_err();
            assert!(err.contains("global_only"), "unexpected error for {id}: {err}");
            assert!(!project.join(".mcp.json").exists());
        }

        // Installing claude-code in `.mcp.json` MUST NOT cause `windsurf` or `claude-desktop` to report connected!
        install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &existing_bin,
            &[],
            "claude-code",
            "project",
            None,
        )
        .unwrap();

        let scanned = scan_agents_scoped(&home, Some(&project), &existing_bin, None);
        let ws = scanned.iter().find(|a| a.id == "windsurf").unwrap();
        assert_ne!(ws.status, "connected_healthy");
        assert_eq!(ws.supported_scopes, "global_only");
        assert!(ws.recommended);
        assert!(ws.mcp_binary_exists);

        let cd = scanned.iter().find(|a| a.id == "claude-desktop").unwrap();
        assert_ne!(cd.status, "connected_healthy");
        assert_eq!(cd.supported_scopes, "global_only");
        assert!(!cd.recommended);

        let cc = scanned.iter().find(|a| a.id == "claude-code").unwrap();
        assert_eq!(cc.status, "connected_healthy");
        assert_eq!(cc.supported_scopes, "global_and_project");
        assert!(cc.recommended);
        assert!(cc.mcp_binary_exists);

        // Missing binary sets mcp_binary_exists = false accurately
        let scanned_missing = scan_agents_scoped(&home, Some(&project), &missing_bin, None);
        assert!(
            !scanned_missing
                .iter()
                .find(|a| a.id == "claude-code")
                .unwrap()
                .mcp_binary_exists
        );

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn a4_backup_prunes_oldest_by_timestamp_across_filenames_and_backs_up_rule_bridges() {
        let home = temp_dir("a4-bk-home");
        let project = temp_dir("a4-bk-proj");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");

        // 1. Rule bridge modification creates a backup of existing CLAUDE.md
        let claude_md = project.join("CLAUDE.md");
        fs::write(&claude_md, "# Existing user CLAUDE.md\n").unwrap();
        install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "claude-code",
            "project",
            None,
        )
        .unwrap();
        let bk_files: Vec<String> = fs::read_dir(backups.join("claude-code"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            bk_files.iter().any(|f| f.starts_with("CLAUDE.md.")),
            "expected backup of CLAUDE.md, got: {bk_files:?}"
        );

        // 2. Chronological pruning across mixed filenames keeps the 5 NEWEST timestamps,
        //    even when lexicographical filename order disagrees with timestamps!
        let bk_agent_dir = backups.join("mixed-agent");
        fs::create_dir_all(&bk_agent_dir).unwrap();
        let seed_files = [
            "z_config.json.20260101000001000.bak", // oldest (should be pruned!)
            "a_rules.md.20260101000002000.bak",    // 2nd oldest (should be pruned!)
            "z_config.json.20260101000003000.bak",
            "a_rules.md.20260101000004000.bak",
            "m_mcp.json.20260101000005000.bak",
            "a_rules.md.20260101000006000.bak",
        ];
        for name in seed_files {
            fs::write(bk_agent_dir.join(name), name).unwrap();
        }
        let dummy_target = project.join("b_new.json");
        fs::write(&dummy_target, "{}").unwrap();
        backup_if_exists(&dummy_target, &backups, "mixed-agent").unwrap();

        let remaining: Vec<String> = fs::read_dir(&bk_agent_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(remaining.len(), MAX_BACKUPS_PER_AGENT);
        assert!(
            !remaining.iter().any(|f| f.contains("20260101000001000")),
            "oldest backup z_config must be pruned first: {remaining:?}"
        );
        assert!(
            !remaining.iter().any(|f| f.contains("20260101000002000")),
            "second oldest backup a_rules must be pruned second: {remaining:?}"
        );
        assert!(
            remaining.iter().any(|f| f.contains("20260101000006000")),
            "newer backup must be kept: {remaining:?}"
        );
        assert!(
            remaining.iter().any(|f| f.starts_with("b_new.json.")),
            "newest backup must be kept: {remaining:?}"
        );

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn n34_n35_n37_n38_n39_antigravity_backup_server_keys_shared_global_skills_and_scope_guards() {
        let home = temp_dir("n34-n39-home");
        let project = temp_dir("n34-n39-proj");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin);

        // N-34: Global Antigravity plugin `mcp_config.json` is backed up before modification and removal!
        let agy_plugin = home.join(".gemini/config/plugins/wpmmcc-dev");
        fs::create_dir_all(&agy_plugin).unwrap();
        let agy_plugin_mcp = agy_plugin.join("mcp_config.json");
        fs::write(
            &agy_plugin_mcp,
            r#"{"mcpServers":{"existing":{"command":"node","args":["a.js"]}}}"#,
        )
        .unwrap();
        install_adapter_scoped(&home, None, &backups, &mcp_bin, &[], "antigravity", "global", None)
            .unwrap();
        let agy_bks: Vec<String> = fs::read_dir(backups.join("antigravity"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            agy_bks.iter().any(|f| f.starts_with("mcp_config.json.")),
            "N-34: plugin mcp_config.json must be backed up before global modify: {agy_bks:?}"
        );
        // Sleep 2ms so uninstall backup gets a distinct millisecond timestamp
        std::thread::sleep(std::time::Duration::from_millis(2));
        let bk_count_before_rm = fs::read_dir(backups.join("antigravity")).unwrap().count();
        uninstall_adapter_scoped(&home, None, &backups, "antigravity", "global", None).unwrap();
        let bk_count_after_rm = fs::read_dir(backups.join("antigravity")).unwrap().count();
        assert!(
            bk_count_after_rm > bk_count_before_rm,
            "N-34: plugin mcp_config.json must be backed up before removal"
        );

        // N-35 & N-38: `codebuddy` & `claude-code` coexist in shared project `.mcp.json` via registry `server_key`!
        let cc = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "claude-code",
            "project",
            None,
        )
        .unwrap();
        let cb = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "codebuddy",
            "project",
            None,
        )
        .unwrap();
        assert_eq!(cc.status, "connected_healthy");
        assert_eq!(cb.status, "connected_healthy");
        let proj_mcp: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(project.join(".mcp.json")).unwrap()).unwrap();
        assert!(proj_mcp["mcpServers"]["wpmmcc-dev"].is_object());
        assert!(proj_mcp["mcpServers"]["wpmmcc-dev-codebuddy"].is_object());

        uninstall_adapter_scoped(&home, Some(&project), &backups, "codebuddy", "project", None)
            .unwrap();
        let after_cb_rm: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(project.join(".mcp.json")).unwrap()).unwrap();
        assert!(after_cb_rm["mcpServers"].get("wpmmcc-dev-codebuddy").is_none());
        assert!(
            after_cb_rm["mcpServers"]["wpmmcc-dev"].is_object(),
            "claude-code entry must survive codebuddy uninstall"
        );

        // N-37: Shared global SKILL.md (`~/.claude/skills/wpmmcc-dev/SKILL.md`) survives uninstalling
        // `claude-code` while `claude-desktop` is still globally connected, and is removed when last leaves!
        install_adapter_scoped(&home, None, &backups, &mcp_bin, &[], "claude-code", "global", None)
            .unwrap();
        install_adapter_scoped(
            &home,
            None,
            &backups,
            &mcp_bin,
            &[],
            "claude-desktop",
            "global",
            None,
        )
        .unwrap();
        let shared_claude_skill = home.join(".claude/skills/wpmmcc-dev/SKILL.md");
        assert!(shared_claude_skill.is_file());
        uninstall_adapter_scoped(&home, None, &backups, "claude-code", "global", None).unwrap();
        assert!(
            shared_claude_skill.is_file(),
            "N-37: shared ~/.claude SKILL.md MUST remain while claude-desktop is active"
        );
        uninstall_adapter_scoped(&home, None, &backups, "claude-desktop", "global", None).unwrap();
        assert!(
            !shared_claude_skill.exists(),
            "N-37: shared ~/.claude SKILL.md should be cleaned up once last sharing adapter uninstalls"
        );

        // N-39: Project-only adapters (`vscode`, `github-copilot`) reject global install & uninstall,
        // `resolve_global_mcp_path` returns None (never falls back to CWD-relative project path),
        // and missing `mcp_bin` downgrades `connected_healthy` -> `connected_needs_update`!
        let registry = load_registry(None);
        for proj_only_id in ["vscode", "github-copilot"] {
            let entry = registry.iter().find(|e| e.id == proj_only_id).unwrap();
            assert!(
                resolve_global_mcp_path(entry, &home).is_none(),
                "N-39: `{proj_only_id}` global path must NEVER fall back to project_path"
            );
            let inst_err = install_adapter_scoped(
                &home,
                None,
                &backups,
                &mcp_bin,
                &[],
                proj_only_id,
                "global",
                None,
            )
            .unwrap_err();
            assert!(
                inst_err.contains("仅支持项目级接入 (project)"),
                "unexpected global install error for {proj_only_id}: {inst_err}"
            );
            let uninst_err = uninstall_adapter_scoped(
                &home,
                None,
                &backups,
                proj_only_id,
                "global",
                None,
            )
            .unwrap_err();
            assert!(
                uninst_err.contains("仅支持项目级接入 (project)"),
                "unexpected global uninstall error for {proj_only_id}: {uninst_err}"
            );
        }

        let missing_bin = home.join("bin/missing-wpmmcc-dev-mcp");
        let missing_res = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &missing_bin,
            &[],
            "cursor",
            "project",
            None,
        )
        .unwrap();
        assert!(!missing_res.mcp_binary_exists);
        assert_eq!(
            missing_res.status, "connected_needs_update",
            "N-39: missing binary must report connected_needs_update instead of connected_healthy"
        );

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn generated_rules_and_skills_omit_retired_deployment_triggers() {
        let rules = render_antigravity_rules_md();
        let rules_lower = rules.to_lowercase();
        let skill_lower = render_wpmmcc_skill_md().to_lowercase();
        let bridge_lower = render_rule_bridge_block().to_lowercase();

        let forbidden_phrases = [
            "deployment trigger",
            "deploy trigger",
            "release.trigger",
            "release trigger",
        ];
        for (name, text) in [
            ("antigravity rules", &rules_lower),
            ("wpmmcc skill", &skill_lower),
            ("rule bridge", &bridge_lower),
        ] {
            for phrase in forbidden_phrases {
                assert!(
                    !text.contains(phrase),
                    "{name} contains retired remote-deploy phrase `{phrase}`"
                );
            }
        }

        assert!(rules_lower.contains("release.export"));
        assert!(rules_lower.contains("l3 human-only"));
        assert!(rules_lower.contains("remote_deploy_summary"));
        assert!(skill_lower.contains("wpmmcc-dev remote"));
    }

    #[cfg(unix)]
    #[test]
    fn k04_global_config_created_0600_and_preserves_existing_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let home = temp_dir("k04-perms");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin);

        // 1. Newly created global config defaults to 0o600
        install_adapter(&home, &backups, &mcp_bin, "cursor").unwrap();
        let cursor_cfg = home.join(".cursor/mcp.json");
        let mode_new = fs::metadata(&cursor_cfg).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_new, 0o600, "new global config must be created 0o600, got {:o}", mode_new);

        // 2. Existing global config with 0o600 preserves 0o600 across overwrite and uninstall
        let claude_cfg = home.join(".claude.json");
        fs::write(&claude_cfg, r#"{"mcpServers":{"other":{"command":"npx","args":[]}}}"#).unwrap();
        fs::set_permissions(&claude_cfg, fs::Permissions::from_mode(0o600)).unwrap();

        install_adapter(&home, &backups, &mcp_bin, "claude-code").unwrap();
        let mode_after_install = fs::metadata(&claude_cfg).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_after_install, 0o600, "0o600 must be preserved on global install overwrite");

        uninstall_adapter(&home, &backups, "claude-code").unwrap();
        let mode_after_uninstall = fs::metadata(&claude_cfg).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_after_uninstall, 0o600, "0o600 must be preserved on global uninstall overwrite");

        // 3. Existing custom mode (e.g. 0o640) is preserved verbatim
        fs::set_permissions(&claude_cfg, fs::Permissions::from_mode(0o640)).unwrap();
        install_adapter(&home, &backups, &mcp_bin, "claude-code").unwrap();
        let mode_custom = fs::metadata(&claude_cfg).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_custom, 0o640, "existing 0o640 mode must be preserved");

        let _ = fs::remove_dir_all(home);
    }

    #[cfg(unix)]
    #[test]
    fn k05_global_symlink_preserved_and_target_updated_including_dangling() {
        use std::os::unix::fs::PermissionsExt;

        let root = temp_dir("k05-global-sym");
        let home = root.join("home");
        let dotfiles = root.join("dotfiles");
        let backups = root.join("backups");
        let mcp_bin = root.join("bin/wpmmcc-dev-mcp");
        fs::create_dir_all(home.join(".cursor")).unwrap();
        fs::create_dir_all(&dotfiles).unwrap();
        create_dummy_mcp_bin(&mcp_bin);

        // 1. Existing symlink target (with 0o600 mode)
        let real_target = dotfiles.join("cursor-mcp.json");
        fs::write(&real_target, r#"{"mcpServers":{"user":{"command":"npx","args":[]}}}"#).unwrap();
        fs::set_permissions(&real_target, fs::Permissions::from_mode(0o600)).unwrap();
        let link_path = home.join(".cursor/mcp.json");
        std::os::unix::fs::symlink(&real_target, &link_path).unwrap();

        install_adapter(&home, &backups, &mcp_bin, "cursor").unwrap();
        assert!(
            fs::symlink_metadata(&link_path).unwrap().file_type().is_symlink(),
            "global dotfile symlink MUST remain a symlink after install"
        );
        assert_eq!(fs::read_link(&link_path).unwrap(), real_target);
        let target_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&real_target).unwrap()).unwrap();
        assert!(target_json["mcpServers"]["user"].is_object());
        assert!(target_json["mcpServers"]["wpmmcc-dev"].is_object());
        assert_eq!(
            fs::metadata(&real_target).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // 2. Dangling symlink target: creates target atomically with 0o600 and preserves symlink!
        let dangling_target = dotfiles.join("nested/claude.json");
        let claude_link = home.join(".claude.json");
        std::os::unix::fs::symlink(&dangling_target, &claude_link).unwrap();
        assert!(!dangling_target.exists());

        install_adapter(&home, &backups, &mcp_bin, "claude-code").unwrap();
        assert!(
            fs::symlink_metadata(&claude_link).unwrap().file_type().is_symlink(),
            "dangling global symlink MUST remain a symlink"
        );
        assert!(dangling_target.is_file(), "dangling symlink target must be created");
        assert_eq!(
            fs::metadata(&dangling_target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let claude_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&dangling_target).unwrap()).unwrap();
        assert!(claude_json["mcpServers"]["wpmmcc-dev"].is_object());

        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn k05_project_symlink_escaping_sandbox_is_rejected() {
        let root = temp_dir("k05-proj-escape");
        let home = root.join("home");
        let project = root.join("project");
        let outside = root.join("outside");
        let backups = root.join("backups");
        let mcp_bin = root.join("bin/wpmmcc-dev-mcp");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(project.join(".vscode")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        create_dummy_mcp_bin(&mcp_bin);

        // 1. Direct file symlink escaping project_root
        let outside_file = outside.join("victim.json");
        fs::write(&outside_file, r#"{"sentinel":"untouched"}"#).unwrap();
        std::os::unix::fs::symlink(&outside_file, project.join(".vscode/mcp.json")).unwrap();

        let err1 = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "vscode",
            "project",
            None,
        )
        .unwrap_err();
        assert!(err1.contains("符号链接") || err1.contains("沙箱"), "err1={err1}");
        assert_eq!(
            fs::read_to_string(&outside_file).unwrap(),
            r#"{"sentinel":"untouched"}"#,
            "outside file must remain untouched"
        );

        // 2. Parent directory symlink escaping project_root
        let proj2 = root.join("project2");
        fs::create_dir_all(&proj2).unwrap();
        std::os::unix::fs::symlink(&outside, proj2.join(".cursor")).unwrap();
        let err2 = install_adapter_scoped(
            &home,
            Some(&proj2),
            &backups,
            &mcp_bin,
            &[],
            "cursor",
            "project",
            None,
        )
        .unwrap_err();
        assert!(err2.contains("符号链接") || err2.contains("沙箱"), "err2={err2}");
        assert!(!outside.join("mcp.json").exists(), "must not create file through parent dir symlink");

        // 3. Dangling relative symlink escaping project_root
        let proj3 = root.join("project3");
        fs::create_dir_all(proj3.join(".vscode")).unwrap();
        std::os::unix::fs::symlink("../../outside/dangling.json", proj3.join(".vscode/mcp.json"))
            .unwrap();
        let err3 = install_adapter_scoped(
            &home,
            Some(&proj3),
            &backups,
            &mcp_bin,
            &[],
            "vscode",
            "project",
            None,
        )
        .unwrap_err();
        assert!(err3.contains("符号链接") || err3.contains("沙箱"), "err3={err3}");
        assert!(!outside.join("dangling.json").exists());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn k06_vscode_and_cursor_jsonc_comments_and_trailing_commas_preserved_on_upsert_and_remove() {
        let home = temp_dir("k06-jsonc-home");
        let project = temp_dir("k06-jsonc-proj");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin);

        // 1. VS Code `.vscode/mcp.json` with line comments, block comments, and trailing commas
        let vscode_cfg = project.join(".vscode/mcp.json");
        fs::create_dir_all(vscode_cfg.parent().unwrap()).unwrap();
        let vscode_original = r#"// VS Code workspace MCP config
{
  /* keep user inputs block */
  "servers": {
    // existing user server
    "github": {
      "command": "npx",
      "args": ["@modelcontextprotocol/server-github",],
    },
  },
}
"#;
        fs::write(&vscode_cfg, vscode_original).unwrap();

        let installed_vsc = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "vscode",
            "project",
            None,
        )
        .unwrap();
        assert_eq!(installed_vsc.status, "connected_healthy");

        let vsc_after_install = fs::read_to_string(&vscode_cfg).unwrap();
        assert!(vsc_after_install.contains("// VS Code workspace MCP config"));
        assert!(vsc_after_install.contains("/* keep user inputs block */"));
        assert!(vsc_after_install.contains("// existing user server"));
        let vsc_parsed: serde_json::Value =
            serde_json::from_str(&strip_json_comments(&vsc_after_install)).unwrap();
        assert!(vsc_parsed["servers"]["github"].is_object());
        assert!(vsc_parsed["servers"]["wpmmcc-dev"].is_object());

        uninstall_adapter_scoped(&home, Some(&project), &backups, "vscode", "project", None)
            .unwrap();
        let vsc_after_rm = fs::read_to_string(&vscode_cfg).unwrap();
        assert!(vsc_after_rm.contains("// VS Code workspace MCP config"));
        assert!(vsc_after_rm.contains("/* keep user inputs block */"));
        assert!(vsc_after_rm.contains("// existing user server"));
        let vsc_parsed_rm: serde_json::Value =
            serde_json::from_str(&strip_json_comments(&vsc_after_rm)).unwrap();
        assert!(vsc_parsed_rm["servers"]["github"].is_object());
        assert!(vsc_parsed_rm["servers"].get("wpmmcc-dev").is_none());

        // 2. Cursor `~/.cursor/mcp.json` with JSONC comments + trailing commas
        let cursor_cfg = home.join(".cursor/mcp.json");
        fs::create_dir_all(cursor_cfg.parent().unwrap()).unwrap();
        let cursor_original = r#"// Cursor global MCP config
{
  "mcpServers": {
    /* my local postgres mcp */
    "pg": {
      "command": "uvx",
      "args": ["mcp-postgres",],
    },
  },
}
"#;
        fs::write(&cursor_cfg, cursor_original).unwrap();

        install_adapter(&home, &backups, &mcp_bin, "cursor").unwrap();
        let cur_after_install = fs::read_to_string(&cursor_cfg).unwrap();
        assert!(cur_after_install.contains("// Cursor global MCP config"));
        assert!(cur_after_install.contains("/* my local postgres mcp */"));
        let cur_parsed: serde_json::Value =
            serde_json::from_str(&strip_json_comments(&cur_after_install)).unwrap();
        assert!(cur_parsed["mcpServers"]["pg"].is_object());
        assert!(cur_parsed["mcpServers"]["wpmmcc-dev"].is_object());

        uninstall_adapter(&home, &backups, "cursor").unwrap();
        let cur_after_rm = fs::read_to_string(&cursor_cfg).unwrap();
        assert!(cur_after_rm.contains("// Cursor global MCP config"));
        assert!(cur_after_rm.contains("/* my local postgres mcp */"));
        let cur_parsed_rm: serde_json::Value =
            serde_json::from_str(&strip_json_comments(&cur_after_rm)).unwrap();
        assert!(cur_parsed_rm["mcpServers"]["pg"].is_object());
        assert!(cur_parsed_rm["mcpServers"].get("wpmmcc-dev").is_none());

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn k04_concurrent_atomic_writes_never_collide_on_temp_file() {
        let dir = temp_dir("k04-concurrent");
        let target = dir.join("mcp.json");

        let mut handles = Vec::new();
        for idx in 0..16 {
            let t = target.clone();
            handles.push(std::thread::spawn(move || {
                for iter in 0..10 {
                    let body = format!("{{\"worker\":{idx},\"iter\":{iter}}}\n");
                    atomic_write_with_policy(&t, &body, WritePolicy::GlobalConfig).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        // Final file must be valid JSON and ZERO leftover `.tmp` files in dir!
        let final_body = fs::read_to_string(&target).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&final_body).unwrap();
        assert!(parsed.get("worker").is_some());
        let leftovers: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover tmp files found: {leftovers:?}");

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a11_preview_adapter_install_and_uninstall_are_read_only_and_accurate() {
        let home = temp_dir("a11-preview-home");
        let project = temp_dir("a11-preview-proj");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin);

        // 1. Preview install before file exists -> action == "create", disk untouched!
        let create_prev = preview_adapter_install(
            &home,
            Some(&project),
            &mcp_bin,
            &[],
            "vscode",
            "project",
            None,
        )
        .unwrap();
        assert_eq!(create_prev.agent_id, "vscode");
        assert_eq!(create_prev.scope, "project");
        assert_eq!(create_prev.action, "create");
        assert!(create_prev.target_path.ends_with(".vscode/mcp.json") || create_prev.target_path.ends_with(".vscode\\mcp.json"));
        assert!(create_prev.diff_preview.contains("+\"wpmmcc-dev\"") || create_prev.diff_preview.contains("wpmmcc-dev"));
        assert!(!project.join(".vscode").exists(), "preview MUST NOT mutate disk");

        // 2. Preview uninstall when config does not exist -> action == "noop"
        let noop_rm = preview_adapter_uninstall(&home, Some(&project), "vscode", "project", None)
            .unwrap();
        assert_eq!(noop_rm.action, "noop");

        // 3. Actually install, then preview install again -> action == "noop"
        install_adapter_scoped(&home, Some(&project), &backups, &mcp_bin, &[], "vscode", "project", None)
            .unwrap();
        let noop_install = preview_adapter_install(
            &home,
            Some(&project),
            &mcp_bin,
            &[],
            "vscode",
            "project",
            None,
        )
        .unwrap();
        assert_eq!(noop_install.action, "noop");

        // 4. Preview install with new extra_args -> action == "update", disk untouched
        let before_disk = fs::read_to_string(project.join(".vscode/mcp.json")).unwrap();
        let update_prev = preview_adapter_install(
            &home,
            Some(&project),
            &mcp_bin,
            &["--profile".to_string(), "staging".to_string()],
            "vscode",
            "project",
            None,
        )
        .unwrap();
        assert_eq!(update_prev.action, "update");
        assert!(update_prev.diff_preview.contains("staging"));
        assert_eq!(
            fs::read_to_string(project.join(".vscode/mcp.json")).unwrap(),
            before_disk,
            "preview update MUST NOT mutate disk"
        );

        // 5. Preview uninstall -> action == "remove", disk untouched
        let rm_prev = preview_adapter_uninstall(&home, Some(&project), "vscode", "project", None)
            .unwrap();
        assert_eq!(rm_prev.action, "remove");
        assert!(rm_prev.diff_preview.contains("-"));
        assert_eq!(
            fs::read_to_string(project.join(".vscode/mcp.json")).unwrap(),
            before_disk,
            "preview uninstall MUST NOT mutate disk"
        );

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn r11_cursor_wrapper_shim_and_missing_cli_preflight_fail_closed_as_blocked() {
        let home = temp_dir("r11-preflight");
        let shim_dir = home.join(".local/bin");
        fs::create_dir_all(&shim_dir).unwrap();
        let shim_cursor = shim_dir.join("cursor");
        fs::write(
            &shim_cursor,
            "#!/bin/sh\necho \"Error: No Cursor IDE installation found.\" 1>&2\nexit 1\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&shim_cursor, fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(is_cursor_wrapper_shim(&shim_cursor));

        if !Path::new("/Applications/Cursor.app").exists() {
            let cur_pf = probe_agent_execution_preflight("cursor", &home, None);
            assert_eq!(cur_pf.status, "blocked");
            assert!(!cur_pf.task_execution_supported);
        }

        let missing_claude = probe_agent_execution_preflight("claude-code", &home, None);
        if missing_claude.cli_path.is_none() {
            assert!(!missing_claude.installed);
            assert!(!missing_claude.task_execution_supported);
            assert_eq!(missing_claude.status, "blocked");
        }

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn r15_extension_install_upgrade_verify_and_uninstall_preserve_existing_mcp_servers() {
        let home = temp_dir("r15-ext-home");
        let project = temp_dir("r15-ext-proj");
        let backups = home.join("backups");
        let cfg_path = home.join(".gemini/config/mcp_config.json");
        fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
        fs::write(
            &cfg_path,
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "user-existing": { "command": "uvx", "args": ["keep-me"] }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let installed = install_mcp_extension_for_agent(
            &home,
            Some(&project),
            &backups,
            "antigravity",
            "mcp-server-filesystem",
            &serde_json::json!({ "type": "stdio", "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "./workspace"] }),
            "global",
            None,
        )
        .unwrap();
        assert_eq!(installed, cfg_path);
        let ver = verify_agent_recognizes_extension(
            &home,
            Some(&project),
            "antigravity",
            "mcp_stdio",
            "mcp-server-filesystem",
            "global",
            None,
        )
        .unwrap();
        assert!(ver.contains("mcp-server-filesystem"));

        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert!(parsed["mcpServers"]["user-existing"].is_object());
        assert!(parsed["mcpServers"]["mcp-server-filesystem"].is_object());

        let skill_p = install_skill_for_agent(
            &home,
            Some(&project),
            &backups,
            "antigravity",
            "frontend-design",
            "---\nname: frontend-design\n---\n# Frontend\n",
            "global",
            None,
        )
        .unwrap();
        assert!(skill_p.is_file());

        let removed = remove_mcp_extension_for_agent(
            &home,
            Some(&project),
            &backups,
            "antigravity",
            "mcp-server-filesystem",
            "global",
            None,
        )
        .unwrap();
        assert!(removed.is_some());
        let after_rm: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert!(after_rm["mcpServers"]["user-existing"].is_object());
        assert!(after_rm["mcpServers"].get("mcp-server-filesystem").is_none());

        remove_skill_for_agent(
            &home,
            Some(&project),
            &backups,
            "antigravity",
            "frontend-design",
            "global",
            None,
        )
        .unwrap();
        assert!(!skill_p.exists());

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn custom_provider_preflight_isolated_home_positive_and_negative() {
        let home = temp_dir("preflight-custom-home");
        let empty_home = temp_dir("preflight-empty-home");

        // Negative checks on isolated empty HOME (skip assertions that depend on ambient env vars
        // if an API key is set in the runner environment, otherwise verify blocked).
        let droid_empty = probe_agent_execution_preflight("factory-droid", &empty_home, None);
        if droid_empty.installed
            && std::env::var("FACTORY_API_KEY").map_or(true, |v| v.trim().is_empty())
        {
            assert!(!droid_empty.auth_ok);
            assert_eq!(droid_empty.status, "blocked");
        }
        let opencode_empty = probe_agent_execution_preflight("opencode", &empty_home, None);
        if opencode_empty.installed
            && std::env::var("OPENAI_API_KEY").map_or(true, |v| v.trim().is_empty())
            && std::env::var("ANTHROPIC_API_KEY").map_or(true, |v| v.trim().is_empty())
            && std::env::var("OPENROUTER_API_KEY").map_or(true, |v| v.trim().is_empty())
        {
            assert!(!opencode_empty.auth_ok);
            assert_eq!(opencode_empty.status, "blocked");
        }

        // Invalid / empty customModels in ~/.factory/settings.json must stay false
        fs::create_dir_all(empty_home.join(".factory")).unwrap();
        fs::write(
            empty_home.join(".factory/settings.json"),
            r#"{"customModels":[{"baseUrl":"","model":"m"}]}"#,
        )
        .unwrap();
        assert!(!has_factory_custom_models(
            &empty_home.join(".factory/settings.json")
        ));

        // Positive helper & preflight checks in isolated temp HOME (no real $HOME touched)
        fs::create_dir_all(home.join(".factory")).unwrap();
        fs::write(
            home.join(".factory/settings.json"),
            serde_json::json!({
                "customModels": [
                    {
                        "id": "custom:test-luna",
                        "model": "gpt-6-luna",
                        "baseUrl": "http://127.0.0.1:18080/v1",
                        "apiKey": "dummy-local-key"
                    }
                ]
            })
            .to_string(),
        )
        .unwrap();
        assert!(has_factory_custom_models(
            &home.join(".factory/settings.json")
        ));

        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::write(
            home.join(".claude/settings.json"),
            serde_json::json!({
                "env": {
                    "ANTHROPIC_BASE_URL": "http://127.0.0.1:18080",
                    "ANTHROPIC_AUTH_TOKEN": "dummy-local-token",
                    "ANTHROPIC_MODEL": "gpt-6-luna"
                }
            })
            .to_string(),
        )
        .unwrap();
        assert!(has_claude_settings_auth(&home.join(".claude/settings.json")));

        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::write(
            home.join(".codex/config.toml"),
            r#"
model = "gpt-6-luna"
model_provider = "local_relay"

[model_providers.local_relay]
name = "Local Relay"
base_url = "http://127.0.0.1:18080/v1"
wire_api = "responses"
"#,
        )
        .unwrap();
        assert!(has_codex_custom_provider_auth(
            &home.join(".codex/config.toml")
        ));

        fs::create_dir_all(home.join(".config/opencode")).unwrap();
        fs::write(
            home.join(".config/opencode/opencode.jsonc"),
            r#"{
  // Local relay provider config
  "$schema": "https://opencode.ai/config.json",
  "model": "relay/gpt-6-luna",
  "provider": {
    "relay": {
      "npm": "@ai-sdk/openai-compatible",
      "options": { "baseURL": "http://127.0.0.1:18080/v1" },
    },
  },
}"#,
        )
        .unwrap();
        assert!(has_opencode_provider_auth(
            &home.join(".config/opencode/opencode.jsonc")
        ));

        for agent_id in ["factory-droid", "claude-code", "codex", "opencode"] {
            let probe = probe_agent_execution_preflight(agent_id, &home, None);
            if probe.installed && probe.version_check.is_some() {
                assert!(probe.auth_ok, "expected auth_ok for {agent_id}: {probe:?}");
                assert!(
                    probe.task_execution_supported,
                    "expected task_execution_supported for {agent_id}: {probe:?}"
                );
                assert_eq!(probe.status, "ready");
            }
        }

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(empty_home);
    }

    #[test]
    fn surgical_mcp_install_and_uninstall_preserve_custom_provider_configs() {
        let home = temp_dir("surgical-custom-home");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        fs::create_dir_all(mcp_bin.parent().unwrap()).unwrap();
        fs::write(&mcp_bin, "#!/bin/sh\necho ok\n").unwrap();

        // 1. OpenCode JSONC with comments + provider + model/small_model
        fs::create_dir_all(home.join(".config/opencode")).unwrap();
        let opencode_path = home.join(".config/opencode/opencode.jsonc");
        fs::write(
            &opencode_path,
            r#"{
  // Keep this comment and provider intact
  "$schema": "https://opencode.ai/config.json",
  "model": "relay/gpt-6-luna",
  "small_model": "relay/gpt-5.6-terra",
  "provider": {
    "relay": {
      "npm": "@ai-sdk/openai-compatible",
      "models": { "gpt-6-luna": { "name": "gpt-6-luna" } }
    }
  }
}
"#,
        )
        .unwrap();

        install_adapter_scoped(&home, None, &backups, &mcp_bin, &[], "opencode", "global", None)
            .unwrap();
        let after_install = fs::read_to_string(&opencode_path).unwrap();
        assert!(after_install.contains("// Keep this comment and provider intact"));
        assert!(after_install.contains("wpmmcc-dev-mcp"));
        assert!(has_opencode_provider_auth(&opencode_path));

        uninstall_adapter_scoped(&home, None, &backups, "opencode", "global", None).unwrap();
        let after_uninstall = fs::read_to_string(&opencode_path).unwrap();
        assert!(after_uninstall.contains("// Keep this comment and provider intact"));
        assert!(!after_uninstall.contains("wpmmcc-dev-mcp"));
        let parsed_oc: serde_json::Value =
            serde_json::from_str(&strip_json_comments(&after_uninstall)).unwrap();
        assert_eq!(parsed_oc["model"], "relay/gpt-6-luna");
        assert_eq!(parsed_oc["small_model"], "relay/gpt-5.6-terra");
        assert!(parsed_oc["provider"]["relay"].is_object());

        // 2. Codex TOML with model_providers + existing user mcp_servers
        fs::create_dir_all(home.join(".codex")).unwrap();
        let codex_path = home.join(".codex/config.toml");
        fs::write(
            &codex_path,
            r#"model = "gpt-6-luna"
model_provider = "relay"

[model_providers.relay]
name = "Local Relay"
base_url = "http://127.0.0.1:18080/v1"
wire_api = "responses"

[mcp_servers.user_keep]
command = "npx"
args = ["keep"]
"#,
        )
        .unwrap();

        install_adapter_scoped(&home, None, &backups, &mcp_bin, &[], "codex", "global", None)
            .unwrap();
        let codex_installed = fs::read_to_string(&codex_path).unwrap();
        assert!(codex_installed.contains("model_providers.relay"));
        assert!(codex_installed.contains("wpmmcc-dev-mcp"));
        assert!(codex_installed.contains("user_keep"));

        uninstall_adapter_scoped(&home, None, &backups, "codex", "global", None).unwrap();
        let codex_removed = fs::read_to_string(&codex_path).unwrap();
        assert!(codex_removed.contains("model_providers.relay"));
        assert!(codex_removed.contains("user_keep"));
        assert!(!codex_removed.contains("wpmmcc-dev-mcp"));
        assert!(has_codex_custom_provider_auth(&codex_path));

        // 3. Claude Code (~/.claude.json) preserving hasCompletedOnboarding while ~/.claude/settings.json stays untouched
        let claude_json = home.join(".claude.json");
        fs::write(
            &claude_json,
            serde_json::json!({
                "hasCompletedOnboarding": true,
                "mcpServers": {
                    "user-mcp": { "command": "uvx", "args": ["stay"] }
                }
            })
            .to_string(),
        )
        .unwrap();
        install_adapter_scoped(
            &home,
            None,
            &backups,
            &mcp_bin,
            &[],
            "claude-code",
            "global",
            None,
        )
        .unwrap();
        let claude_after_in: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&claude_json).unwrap()).unwrap();
        assert_eq!(claude_after_in["hasCompletedOnboarding"], true);
        assert!(claude_after_in["mcpServers"]["user-mcp"].is_object());
        assert!(claude_after_in["mcpServers"]["wpmmcc-dev"].is_object());

        uninstall_adapter_scoped(&home, None, &backups, "claude-code", "global", None).unwrap();
        let claude_after_out: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&claude_json).unwrap()).unwrap();
        assert_eq!(claude_after_out["hasCompletedOnboarding"], true);
        assert!(claude_after_out["mcpServers"]["user-mcp"].is_object());
        assert!(claude_after_out["mcpServers"].get("wpmmcc-dev").is_none());

        // 4. Factory Droid (~/.factory/mcp.json) preserving existing MCP servers while ~/.factory/settings.json is untouched
        fs::create_dir_all(home.join(".factory")).unwrap();
        let droid_mcp = home.join(".factory/mcp.json");
        fs::write(
            &droid_mcp,
            serde_json::json!({
                "mcpServers": {
                    "existing-droid-mcp": { "command": "npx", "args": ["keep"] }
                }
            })
            .to_string(),
        )
        .unwrap();
        install_adapter_scoped(
            &home,
            None,
            &backups,
            &mcp_bin,
            &[],
            "factory-droid",
            "global",
            None,
        )
        .unwrap();
        let droid_after_in: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&droid_mcp).unwrap()).unwrap();
        assert!(droid_after_in["mcpServers"]["wpmmcc-dev"].is_object());
        uninstall_adapter_scoped(&home, None, &backups, "factory-droid", "global", None).unwrap();
        let droid_after: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&droid_mcp).unwrap()).unwrap();
        assert!(droid_after["mcpServers"]["existing-droid-mcp"].is_object());
        assert!(droid_after["mcpServers"].get("wpmmcc-dev").is_none());

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    #[ignore = "Live verification against real $HOME (run only when backed up externally)"]
    fn live_real_home_preflight_and_surgical_mcp_roundtrip() {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .expect("real HOME must resolve");
        let all = probe_all_agents_execution_preflight(&home, None);
        for required in ["antigravity", "factory-droid", "codex", "claude-code", "opencode"] {
            let entry = all
                .iter()
                .find(|p| p.agent_id == required)
                .unwrap_or_else(|| panic!("missing adapter {required}"));
            assert_eq!(
                entry.status, "ready",
                "expected {required} ready on real HOME, got: {entry:?}"
            );
        }

        let tmp = temp_dir("live-mcp-bk");
        let backups = tmp.join("backups");
        let mcp_bin = tmp.join("wpmmcc-dev-mcp");
        fs::write(&mcp_bin, "#!/bin/sh\necho ok\n").unwrap();

        let factory_settings_before = fs::read(home.join(".factory/settings.json")).unwrap();
        let claude_settings_before = fs::read(home.join(".claude/settings.json")).unwrap();
        let codex_cfg_before: toml_edit::DocumentMut =
            fs::read_to_string(home.join(".codex/config.toml"))
                .unwrap()
                .parse()
                .unwrap();
        let opencode_before: serde_json::Value = serde_json::from_str(&strip_json_comments(
            &fs::read_to_string(home.join(".config/opencode/opencode.jsonc")).unwrap(),
        ))
        .unwrap();

        for agent_id in ["factory-droid", "codex", "claude-code", "opencode"] {
            install_adapter_scoped(&home, None, &backups, &mcp_bin, &[], agent_id, "global", None)
                .unwrap_or_else(|e| panic!("install {agent_id} failed: {e}"));
        }

        // Verify custom fields remain 100% intact immediately after MCP injection
        assert_eq!(
            fs::read(home.join(".factory/settings.json")).unwrap(),
            factory_settings_before
        );
        assert_eq!(
            fs::read(home.join(".claude/settings.json")).unwrap(),
            claude_settings_before
        );
        let codex_mid: toml_edit::DocumentMut =
            fs::read_to_string(home.join(".codex/config.toml"))
                .unwrap()
                .parse()
                .unwrap();
        assert_eq!(
            codex_mid.get("model_providers").map(|v| v.to_string()),
            codex_cfg_before.get("model_providers").map(|v| v.to_string())
        );
        assert!(codex_mid["mcp_servers"]["wpmmcc-dev"].is_table_like());

        let opencode_mid_raw =
            fs::read_to_string(home.join(".config/opencode/opencode.jsonc")).unwrap();
        let opencode_mid: serde_json::Value =
            serde_json::from_str(&strip_json_comments(&opencode_mid_raw)).unwrap();
        assert_eq!(opencode_mid["provider"], opencode_before["provider"]);
        assert_eq!(opencode_mid["model"], opencode_before["model"]);
        assert!(opencode_mid["mcp"]["wpmmcc-dev"].is_object());

        for agent_id in ["factory-droid", "codex", "claude-code", "opencode"] {
            uninstall_adapter_scoped(&home, None, &backups, agent_id, "global", None)
                .unwrap_or_else(|e| panic!("uninstall {agent_id} failed: {e}"));
        }

        let codex_after: toml_edit::DocumentMut =
            fs::read_to_string(home.join(".codex/config.toml"))
                .unwrap()
                .parse()
                .unwrap();
        assert_eq!(
            codex_after.get("model_providers").map(|v| v.to_string()),
            codex_cfg_before.get("model_providers").map(|v| v.to_string())
        );
        assert!(codex_after
            .get("mcp_servers")
            .and_then(|t| t.as_table_like())
            .is_none_or(|t| !t.contains_key("wpmmcc-dev")));

        let opencode_after: serde_json::Value = serde_json::from_str(&strip_json_comments(
            &fs::read_to_string(home.join(".config/opencode/opencode.jsonc")).unwrap(),
        ))
        .unwrap();
        assert_eq!(opencode_after["provider"], opencode_before["provider"]);
        assert!(opencode_after["mcp"].get("wpmmcc-dev").is_none());

        let _ = fs::remove_dir_all(tmp);
    }

    #[test]
    fn canonical_agent_id_and_gemini_cli_preflight_work() {
        assert_eq!(canonical_agent_id("claude"), "claude-code");
        assert_eq!(canonical_agent_id("claude-code"), "claude-code");
        assert_eq!(canonical_agent_id("gemini"), "gemini-cli");
        assert_eq!(canonical_agent_id("gemini-cli"), "gemini-cli");
        assert_eq!(canonical_agent_id("codex"), "codex");

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("wpmmcc-gemini-pf-{}-{nanos}", std::process::id()));
        let bin_dir = tmp.join(".local/bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let gemini_bin = bin_dir.join("gemini");
        fs::write(&gemini_bin, "#!/bin/sh\necho '0.5.0'\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&gemini_bin).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&gemini_bin, perms).unwrap();
        }
        // Without auth files, status is blocked with Gemini auth reason
        let pf_no_auth = probe_agent_execution_preflight("gemini", &tmp, None);
        assert_eq!(pf_no_auth.agent_id, "gemini-cli");
        assert!(pf_no_auth.installed);
        assert!(!pf_no_auth.auth_ok);
        assert_eq!(pf_no_auth.status, "blocked");

        // With ~/.gemini/oauth_creds.json, alias `gemini` resolves to `gemini-cli` ready
        fs::create_dir_all(tmp.join(".gemini")).unwrap();
        fs::write(tmp.join(".gemini/oauth_creds.json"), "{}").unwrap();
        let pf_ready = probe_agent_execution_preflight("gemini", &tmp, None);
        assert_eq!(pf_ready.agent_id, "gemini-cli");
        assert!(pf_ready.installed);
        assert!(pf_ready.auth_ok);
        assert!(pf_ready.task_execution_supported);
        assert_eq!(pf_ready.status, "ready");

        let _ = fs::remove_dir_all(tmp);
    }
}
