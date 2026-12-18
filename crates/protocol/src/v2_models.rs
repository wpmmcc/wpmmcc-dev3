//! Strongly-typed v2.0 refactored domain models for Servers, Containers, OSS/Skill/Project Templates,
//! Kanban ADE Agent Task Assignments (Worktree + Unified Diff + Line-Level Review),
//! Agent CLI Utility Probes, MCP/ACP/Plugin Configs, Settings Integrations, SigV4 Cloud Backups & Mock Services.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use specta::Type;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RemoteServerRecord {
    pub server_id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub ssh_user: String,
    /// `ssh_key` | `ssh_agent` | `vault_secret`
    pub auth_mode: String,
    #[serde(default)]
    pub credential_ref: Option<String>,
    /// `docker` | `podman_rootless` | `auto`
    pub runtime_kind: String,
    pub workspace_dir: String,
    /// `ready` | `unprobed` | `unreachable`
    pub status: String,
    #[serde(default)]
    pub os_arch: Option<String>,
    #[serde(default)]
    pub cpu_cores: Option<u32>,
    #[serde(default)]
    pub memory_mb: Option<u64>,
    #[serde(default)]
    pub last_probed_at: Option<String>,
    #[serde(default)]
    pub probe_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct BaseContainerPreset {
    pub preset_id: String,
    pub name: String,
    pub base_image: String,
    pub default_port: u16,
    pub stack_summary: String,
    pub sidecars: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ContainerSecurityFinding {
    pub rule_id: String,
    /// `low` | `medium` | `high` | `critical`
    pub severity: String,
    pub title: String,
    pub remediation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ManagedContainerRecord {
    pub container_id: String,
    pub name: String,
    /// `local` | `remote`
    pub target_kind: String,
    #[serde(default)]
    pub server_id: Option<String>,
    #[serde(default)]
    pub server_name: Option<String>,
    pub base_preset: String,
    pub image: String,
    /// `git_repo` | `project_env` | `app_deployment`
    pub binding_kind: String,
    #[serde(default)]
    pub git_url: Option<String>,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub project_dir: Option<String>,
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub deployment_id: Option<String>,
    /// `dev` | `test` | `prod`
    #[serde(default)]
    pub env_stage: Option<String>,
    pub host_port: u16,
    pub container_port: u16,
    /// `running` | `stopped` | `creating` | `degraded`
    pub status: String,
    pub runtime_driver: String,
    #[serde(default)]
    pub tunnel_domain: Option<String>,
    #[serde(default)]
    pub auto_hardened_keys: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OssCatalogItem {
    pub id: u64,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub primary_category: String,
    #[serde(default)]
    pub subcategory: String,
    pub cat: String,
    pub sub: String,
    #[serde(default)]
    pub delivery_form: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub homepage: String,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub lang: String,
    #[serde(default)]
    pub stars: u64,
    #[serde(default)]
    pub pushed_at: String,
    #[serde(default)]
    pub tags: String,
    #[serde(default)]
    pub desc: String,
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub recommended_preset: String,
    #[serde(default)]
    pub default_port: u16,
    #[serde(default)]
    pub health_path: String,
    #[serde(default)]
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OssCatalogPage {
    pub total: usize,
    pub page: u32,
    pub page_size: u32,
    pub categories: Vec<String>,
    pub items: Vec<OssCatalogItem>,
    #[serde(default)]
    pub catalog_version: String,
    #[serde(default)]
    #[specta(type = f64)]
    pub sequence: u64,
    #[serde(default)]
    pub synced_at: Option<String>,
    #[serde(default)]
    pub sync_source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OssProbeReport {
    pub repo_name: String,
    pub git_url_or_path: String,
    /// `L1_compose` | `L2_readme_docker` | `L3_dockerfile` | `L4_zero_config_synthesis`
    pub probe_tier: String,
    pub recommended_preset: String,
    pub detected_port: u16,
    pub sidecars: Vec<String>,
    pub passed_security_preflight: bool,
    pub security_findings: Vec<ContainerSecurityFinding>,
    pub requires_agent_assist: bool,
    pub summary_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateInstallTask {
    pub task_id: String,
    pub repo_name: String,
    pub git_url: String,
    #[serde(default)]
    pub container_id: Option<String>,
    pub assigned_agent_id: String,
    /// `pending` | `in_progress` | `waiting_rules` | `completed` | `failed`
    pub status: String,
    pub rules_text: String,
    pub requirements_text: String,
    pub task_doc_path: String,
    pub progress_logs: Vec<String>,
    #[serde(default)]
    pub workspace_path: Option<String>,
    #[serde(default)]
    pub synthesized_compose_path: Option<String>,
    #[serde(default)]
    pub active_account_used: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SkillCatalogItem {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub source_tier: String,
    #[serde(default)]
    pub primary_category: String,
    #[serde(default)]
    pub subcategory: String,
    pub category_id: String,
    pub category_name: String,
    pub publisher: String,
    pub url: String,
    pub description: String,
    pub install_cmd: String,
    #[serde(default)]
    pub skill_markdown: String,
    #[serde(default)]
    pub compatible_agents: Vec<String>,
    #[serde(default)]
    pub content_sha256: String,
    #[serde(default)]
    pub lifecycle_state: String,
    #[serde(default)]
    pub can_publish: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SkillCatalogPage {
    pub total: usize,
    pub page: u32,
    pub page_size: u32,
    pub categories: Vec<String>,
    pub items: Vec<SkillCatalogItem>,
    #[serde(default)]
    pub catalog_version: String,
    #[serde(default)]
    #[specta(type = f64)]
    pub sequence: u64,
    #[serde(default)]
    pub synced_at: Option<String>,
    #[serde(default)]
    pub sync_source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SkillGateVerdict {
    pub skill_id: String,
    pub can_publish: bool,
    pub lifecycle_state: String,
    pub content_sha256: String,
    pub gates_passed: Vec<String>,
    pub gate_failures: Vec<String>,
    pub mounted_paths: Vec<String>,
    #[serde(default)]
    pub mounted_kind: String,
    #[serde(default)]
    pub agent_configs_updated: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ProjectTemplateExportReport {
    pub template_id: String,
    pub template_name: String,
    pub version: String,
    pub archive_path: String,
    pub archive_bytes: u64,
    pub sha256: String,
    pub include_docs_and_specs: bool,
    pub include_task_and_board_config: bool,
    pub files_packed: usize,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AdeDiffLineComment {
    pub file_path: String,
    pub line_number: u32,
    pub comment: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub created_at: String,
}

fn default_ade_scope_kind() -> String {
    "project".to_string()
}

fn default_ade_lifecycle_mode() -> String {
    "stateful_worktree".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AdeTaskAssignment {
    pub assignment_id: String,
    /// `project` | `application` | `container`
    #[serde(default = "default_ade_scope_kind")]
    pub scope_kind: String,
    #[serde(default)]
    pub target_id: String,
    pub project_id: String,
    pub project_dir: String,
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub deployment_id: Option<String>,
    /// `stateful_worktree` | `stateless_followup` | `one_shot_ops`
    #[serde(default = "default_ade_lifecycle_mode")]
    pub lifecycle_mode: String,
    /// `board_task` | `test_bug` | `doc_spec` | `app_business_monitor` | `app_business_ops` | `container_ops`
    pub item_kind: String,
    pub item_id: String,
    pub title: String,
    pub assigned_agent_id: String,
    #[serde(default)]
    pub container_id: Option<String>,
    #[serde(default)]
    pub env_stage: Option<String>,
    pub execution_rules: String,
    /// `assigned` | `running` | `review_needed` | `changes_requested` | `following_up` | `paused` | `resolved`
    pub status: String,
    pub task_doc_path: String,
    pub interactions: Vec<String>,
    #[serde(default)]
    pub worktree_path: Option<String>,
    #[serde(default)]
    pub changed_files: Vec<String>,
    #[serde(default)]
    pub diff_patch: String,
    #[serde(default)]
    pub review_comments: Vec<AdeDiffLineComment>,
    #[serde(default)]
    pub active_account_used: Option<String>,
    #[serde(default)]
    pub safety_checkpoint_path: Option<String>,
    #[serde(default)]
    pub bound_skills: Vec<String>,
    #[serde(default)]
    pub last_run_logs: Vec<String>,
    #[serde(default)]
    pub followup_rounds: u32,
    #[serde(default)]
    pub last_health_snapshot: Option<String>,
    #[serde(default)]
    pub linked_fade_task_id: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AgentCliToolStatus {
    pub tool_id: String,
    pub display_name: String,
    pub binary_name: String,
    pub installed: bool,
    #[serde(default)]
    pub resolved_path: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    pub purpose: String,
    pub install_hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AgentExtendedConfig {
    pub agent_id: String,
    pub mcp_enabled: bool,
    pub mcp_extra_servers_json: String,
    pub acp_enabled: bool,
    pub acp_endpoint_or_args: String,
    pub quota_failover_accounts: Vec<String>,
    pub enabled_plugins: Vec<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OssProviderAuth {
    /// `aliyun_oss` | `tencent_cos` | `aws_s3` | `minio`
    pub provider: String,
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key_id: String,
    /// Masked on read (`***`), persisted in `0600` vault store
    pub secret_configured: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CloudflareR2Auth {
    pub account_id: String,
    pub endpoint: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_configured: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CloudflareTunnelConfig {
    pub enabled: bool,
    pub account_id: String,
    pub zone_domain: String,
    pub tunnel_name: String,
    pub token_configured: bool,
    #[serde(default)]
    pub api_base_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct GitPlatformAuth {
    /// `github` | `gitlab` | `gitee` | `forgejo`
    pub platform: String,
    pub base_url: String,
    pub username: String,
    pub token_configured: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct GlobalIntegrationsView {
    pub oss: OssProviderAuth,
    pub r2: CloudflareR2Auth,
    pub cf_tunnel: CloudflareTunnelConfig,
    pub git_platforms: Vec<GitPlatformAuth>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct GlobalIntegrationsSaveInput {
    #[serde(default)]
    pub oss_provider: Option<String>,
    #[serde(default)]
    pub oss_endpoint: Option<String>,
    #[serde(default)]
    pub oss_bucket: Option<String>,
    #[serde(default)]
    pub oss_region: Option<String>,
    #[serde(default)]
    pub oss_access_key_id: Option<String>,
    #[serde(default)]
    pub oss_secret_key: Option<String>,
    #[serde(default)]
    pub r2_account_id: Option<String>,
    #[serde(default)]
    pub r2_endpoint: Option<String>,
    #[serde(default)]
    pub r2_bucket: Option<String>,
    #[serde(default)]
    pub r2_access_key_id: Option<String>,
    #[serde(default)]
    pub r2_secret_key: Option<String>,
    #[serde(default)]
    pub cf_tunnel_enabled: Option<bool>,
    #[serde(default)]
    pub cf_tunnel_account_id: Option<String>,
    #[serde(default)]
    pub cf_tunnel_zone_domain: Option<String>,
    #[serde(default)]
    pub cf_tunnel_name: Option<String>,
    #[serde(default)]
    pub cf_tunnel_token: Option<String>,
    #[serde(default)]
    pub cf_tunnel_api_base_url: Option<String>,
    #[serde(default)]
    pub git_platform: Option<String>,
    #[serde(default)]
    pub git_base_url: Option<String>,
    #[serde(default)]
    pub git_username: Option<String>,
    #[serde(default)]
    pub git_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TunnelDomainRoute {
    pub route_id: String,
    pub project_id: String,
    /// `dev` | `test` | `prod`
    pub env_stage: String,
    #[serde(default)]
    pub container_id: Option<String>,
    pub public_hostname: String,
    pub local_target_url: String,
    pub enabled: bool,
    pub status: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct BackupSnapshotRecord {
    pub backup_id: String,
    /// `project` | `application`
    pub scope: String,
    #[serde(default)]
    pub project_name: Option<String>,
    /// `r2` | `oss` | `local`
    pub storage_target: String,
    pub archive_path: String,
    #[serde(default)]
    pub remote_object_key: Option<String>,
    #[serde(default)]
    pub remote_etag: Option<String>,
    pub size_bytes: u64,
    pub sha256: String,
    pub sync_status: String,
    pub note: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct BackupRestoreReport {
    pub backup_id: String,
    pub scope: String,
    pub downloaded_from_remote: bool,
    pub sha256_verified: bool,
    pub safety_snapshot_path: String,
    pub restored_target_dir: String,
    pub restored_files_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct MockServicesStatus {
    pub running: bool,
    pub port: u16,
    pub base_url: String,
    pub r2_endpoint: String,
    pub r2_bucket: String,
    pub oss_endpoint: String,
    pub oss_bucket: String,
    pub cf_tunnel_api: String,
    pub git_api_base: String,
    pub mock_agent_bin: String,
    pub stored_objects_count: usize,
    pub registered_tunnels_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct IntegrationProbeItem {
    pub target: String,
    pub ok: bool,
    pub endpoint: String,
    pub protocol: String,
    pub latency_ms: u64,
    pub detail: String,
}
