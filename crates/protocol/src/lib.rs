//! Pure data contracts, L0-L3 permission labels, and single-source command descriptors
//! shared across `core-bus`, `app-cli`, `app-mcp`, and Tauri desktop (`tauri-specta`).

pub mod archive_path;
pub mod fade;
pub mod v2_models;
pub use fade::*;
pub use v2_models::*;

use std::collections::BTreeMap;
use std::path::{Component, Path};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use specta::Type;

/// Protocol version emitted by every `CommandEnvelope` and owner handshake.
pub const PROTOCOL_VERSION: &str = "2.0";

/// MCP tool-surface contract version advertised to external AI Agents (DOC-05).
pub const MCP_CONTRACT_VERSION: &str = "2.2";

/// Minimum protocol version accepted by the runtime execution owner.
pub const MIN_SUPPORTED_PROTOCOL_VERSION: &str = "1.0";

/// Handshake payload advertised by the runtime execution owner on `/health` and `/v1/handshake`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ProtocolHandshake {
    pub protocol_version: String,
    pub min_supported_version: String,
    pub capabilities: Vec<String>,
    pub owner_instance_id: String,
    pub epoch: String,
    pub pid: u32,
    pub profile: String,
    pub active_operations: u32,
    #[serde(default)]
    pub safe_mode: bool,
}

fn parse_major_minor_version(raw: &str) -> Option<(u32, u32)> {
    let trimmed = raw.trim();
    let (major_s, minor_s) = trimmed.split_once('.')?;
    if major_s.is_empty()
        || minor_s.is_empty()
        || !major_s.bytes().all(|b| b.is_ascii_digit())
        || !minor_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let major = major_s.parse::<u32>().ok()?;
    let minor = minor_s.parse::<u32>().ok()?;
    Some((major, minor))
}

/// Validate a client protocol version against `MIN_SUPPORTED_PROTOCOL_VERSION..=2.x`.
/// Accepts `1.x` and `2.x` (`1.0`..=`2.*`); rejects `0.*`, `>=3.*`, and malformed strings.
pub fn validate_protocol_version(client_ver: &str) -> Result<(), CommandError> {
    let min = parse_major_minor_version(MIN_SUPPORTED_PROTOCOL_VERSION).unwrap_or((1, 0));
    let max_major = parse_major_minor_version(PROTOCOL_VERSION)
        .map(|(m, _)| m)
        .unwrap_or(2);
    match parse_major_minor_version(client_ver) {
        Some((major, minor)) if (major, minor) >= min && major <= max_major => Ok(()),
        _ => Err(CommandError {
            code: ErrorCode::UnsupportedProtocolVersion,
            message: format!(
                "不支持的协议版本 `{client_ver}`（当前支持 {MIN_SUPPORTED_PROTOCOL_VERSION}..={max_major}.x）"
            ),
            hint: format!(
                "请升级或切换客户端协议版本至 {MIN_SUPPORTED_PROTOCOL_VERSION}..={PROTOCOL_VERSION}。"
            ),
            retryable: false,
        }),
    }
}

/// L0-L3 access control tier enforced uniformly by `CommandBus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PermissionLevel {
    /// Read-only query. Safe for UI, CLI, and MCP without interactive confirmation.
    L0Read,
    /// Local soft-governed write inside project sandbox. Allowed for UI, CLI, and MCP.
    L1LocalSoftWrite,
    /// Controlled environment/runtime operation inside project scope. Allowed for UI, CLI, and MCP.
    L2ControlledEnv,
    /// Human-only high-risk action. NEVER exposed in MCP; blocked for non-interactive CLI.
    L3HumanOnly,
}

/// Supported project domain profiles (DOC-04 / DOC-07).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ProjectProfile {
    Web,
    Script,
    AiLlm,
    App,
    Hardware,
    Monorepo,
}

impl ProjectProfile {
    /// Canonical lowercase slug identifier used in `wpmmcc.json` and `workspace.toml`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Script => "script",
            Self::AiLlm => "ai-llm",
            Self::App => "app",
            Self::Hardware => "hardware",
            Self::Monorepo => "monorepo",
        }
    }
}

/// Lifecycle mode controlling operational guardrails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProjectMode {
    DevLocal,
    ContentLocal,
    DeployProd,
}

/// Standardized machine-readable error codes for frontend i18n and Agent self-healing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    AuthScopeViolation,
    AuthHumanApprovalRequired,
    GuardrailPathOutOfSandbox,
    GuardrailReadOnlyAsset,
    GuardrailSecretDetected,
    ProjectNotFound,
    InvalidParams,
    EnvUnavailable,
    InternalError,
    VersionConflict,
    LeaseConflict,
    ResourceBusy,
    OwnerUnavailable,
    UnsupportedProtocolVersion,
    CorruptTrustStore,
    ValidationFailed,
    UntrustedProject,
    RecoveryRequired,
    KeyringUnavailable,
    VaultLocked,
    RemoteHostKeyMismatch,
    RemoteAuthFailed,
    RemoteDockerMissing,
    PanelIpWhitelistBlocked,
    TopologyCycleDetected,
}

/// Non-blocking soft governance warning emitted by `CommandBus` (DOC-01 / DOC-05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AdvisoryWarning {
    pub code: String,
    pub message: String,
}

/// Structured command failure payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CommandError {
    pub code: ErrorCode,
    pub message: String,
    pub hint: String,
    pub retryable: bool,
}

/// Execution metadata attached to every response envelope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ResponseMeta {
    pub duration_ms: u32,
    pub truncated: bool,
    pub untrusted_log_excerpt: Option<String>,
    pub full_log_path: Option<String>,
}

/// Unified response envelope returned across Tauri IPC, CLI `--json`, and MCP tools.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CommandEnvelope<T> {
    pub protocol_version: String,
    pub ok: bool,
    pub command_id: String,
    pub project_id: Option<String>,
    pub advisory_warnings: Vec<AdvisoryWarning>,
    pub data: Option<T>,
    pub error: Option<CommandError>,
    pub meta: ResponseMeta,
}

impl<T> CommandEnvelope<T> {
    /// Construct a successful response envelope.
    pub fn success(
        command_id: impl Into<String>,
        project_id: Option<String>,
        data: T,
        advisory_warnings: Vec<AdvisoryWarning>,
        meta: ResponseMeta,
    ) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION.to_string(),
            ok: true,
            command_id: command_id.into(),
            project_id,
            advisory_warnings,
            data: Some(data),
            error: None,
            meta,
        }
    }

    /// Construct a failed response envelope.
    pub fn failure(
        command_id: impl Into<String>,
        project_id: Option<String>,
        error: CommandError,
        meta: ResponseMeta,
    ) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION.to_string(),
            ok: false,
            command_id: command_id.into(),
            project_id,
            advisory_warnings: Vec::new(),
            data: None,
            error: Some(error),
            meta,
        }
    }

    /// Construct a failed response envelope carrying structured conflict/diagnostic data (e.g. F01/F09).
    pub fn failure_with_data(
        command_id: impl Into<String>,
        project_id: Option<String>,
        data: T,
        error: CommandError,
        meta: ResponseMeta,
    ) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION.to_string(),
            ok: false,
            command_id: command_id.into(),
            project_id,
            advisory_warnings: Vec::new(),
            data: Some(data),
            error: Some(error),
            meta,
        }
    }
}

/// Typed live control-plane event emitted by `CommandBus` / `OwnerServer` with monotonic sequence cursor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct BusEvent {
    pub event_id: String,
    pub epoch: String,
    #[specta(type = f64)]
    pub seq: u64,
    pub event: String,
    pub project_id: Option<String>,
    pub env_id: Option<String>,
    pub execution_id: Option<String>,
    pub detail: serde_json::Value,
    #[serde(default)]
    pub resync_required: bool,
}

impl BusEvent {
    pub const DEPLOY_CONTINUATION_SUGGESTED: &'static str = "deploy.continuation_suggested";
    pub const L3_APPROVAL_REQUESTED: &'static str = "l3.approval_requested";
    pub const L3_APPROVAL_GRANTED: &'static str = "l3.approval_granted";
}

/// Cursor-based event polling response returned by `GET /v1/events` and `/api/ui/events`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct EventsPollResponse {
    pub epoch: String,
    #[specta(type = f64)]
    pub current_seq: u64,
    #[specta(type = f64)]
    pub oldest_seq: u64,
    pub resync_required: bool,
    pub events: Vec<BusEvent>,
}

/// Lifecycle state of a tracked runtime operation or child execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Unknown,
}

impl OperationState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "queued" => Self::Queued,
            "running" => Self::Running,
            "succeeded" => Self::Succeeded,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            _ => Self::Unknown,
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::Unknown
        )
    }
}

/// Persistent operation tracking record stored in `control.sqlite` (`A-01`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OperationRecord {
    pub operation_id: String,
    pub idempotency_key: Option<String>,
    pub owner_instance_id: String,
    pub caller_kind: String,
    pub caller_id: String,
    pub command_id: String,
    pub project_id: Option<String>,
    pub env_project_id: Option<String>,
    pub resource_scope: String,
    pub state: OperationState,
    pub result_json: Option<serde_json::Value>,
    pub error: Option<CommandError>,
    #[specta(type = f64)]
    pub created_at_ms: i64,
    #[specta(type = f64)]
    pub updated_at_ms: i64,
    #[serde(default)]
    pub project_scope: Option<String>,
    #[serde(default)]
    pub request_fingerprint: Option<String>,
}

/// Persistent child process / compose execution record linked to an operation (`A-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ExecutionRecord {
    pub execution_id: String,
    pub operation_id: String,
    pub env_project_id: String,
    pub command_label: String,
    pub pid: Option<u32>,
    pub compose_project_name: Option<String>,
    pub state: OperationState,
    pub exit_code: Option<i32>,
    #[specta(type = f64)]
    pub started_at_ms: i64,
    #[specta(type = f64)]
    pub ended_at_ms: Option<i64>,
}

/// Per-disk capacity summary collected by `hw-advisor`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DiskSummary {
    pub name: String,
    pub mount_point: String,
    pub total_gb: f64,
    pub available_gb: f64,
    pub low_space_warning: bool,
}

/// Presence probe result for a host tool or container runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ToolPresence {
    pub name: String,
    pub installed: bool,
    pub resolved_path: Option<String>,
}

/// Active proxy environment variables detected on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ProxySummary {
    pub http_proxy: Option<String>,
    pub https_proxy: Option<String>,
    pub no_proxy: Option<String>,
}

/// Detected local GPU or unified-memory compute accelerator (`hw-advisor`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct GpuSummary {
    pub vendor: String,
    pub name: String,
    pub vram_mb: u32,
    pub unified_memory: bool,
}

/// Complete cross-platform hardware & host system report (`hw-advisor`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct HardwareReport {
    pub os: String,
    pub arch: String,
    pub os_version: String,
    pub hostname: String,
    pub cpu_brand: String,
    pub cpu_physical_cores: u32,
    pub cpu_logical_cores: u32,
    pub ram_total_mb: u32,
    pub ram_available_mb: u32,
    pub disks: Vec<DiskSummary>,
    pub tools: Vec<ToolPresence>,
    pub proxy: ProxySummary,
    #[serde(default)]
    pub gpus: Vec<GpuSummary>,
    #[serde(default)]
    pub wsl2_status: Option<String>,
    #[serde(default)]
    pub docker_status: Option<DockerEngineStatus>,
    pub recommendations: Vec<String>,
}

/// Fit / capacity action being gated (`host.fit.evaluate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FitIntent {
    EnvUp,
    DemoRun,
    TemplateInstantiate,
    SkillImport,
    AgentInstall,
    Browse,
}

impl FitIntent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EnvUp => "env_up",
            Self::DemoRun => "demo_run",
            Self::TemplateInstantiate => "template_instantiate",
            Self::SkillImport => "skill_import",
            Self::AgentInstall => "agent_install",
            Self::Browse => "browse",
        }
    }
}

/// Declared requirements for a Fit evaluation (template / skill / agent / stack).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema, Default)]
pub struct FitRequirementDto {
    #[serde(default)]
    pub requires_docker: bool,
    #[serde(default)]
    pub min_ram_mb: Option<u32>,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub requires_agents: Vec<String>,
}

/// Probe-derived recommended capacity knobs (read-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FitPolicyRecommendedDto {
    pub max_concurrent_stacks: u32,
    pub heavy_start_parallel: u32,
    pub memory_reserve_mib: u32,
    pub strict_mode: bool,
    pub auto_hibernate_idle: bool,
    pub workload_budget_mib: u32,
    pub median_stack_mib: u32,
}

/// User overrides; `None` means “use Recommended”.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema, Default)]
pub struct FitPolicyOverridesDto {
    #[serde(default)]
    pub max_concurrent_stacks: Option<u32>,
    #[serde(default)]
    pub heavy_start_parallel: Option<u32>,
    #[serde(default)]
    pub memory_reserve_mib: Option<u32>,
    #[serde(default)]
    pub strict_mode: Option<bool>,
    #[serde(default)]
    pub auto_hibernate_idle: Option<bool>,
}

/// Effective Fit policy = Override ?? Recommended (always editable via `host.fit.policy.set`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FitPolicyEffectiveDto {
    pub schema_version: String,
    pub max_concurrent_stacks: u32,
    pub heavy_start_parallel: u32,
    pub memory_reserve_mib: u32,
    pub strict_mode: bool,
    pub auto_hibernate_idle: bool,
    pub overrides: FitPolicyOverridesDto,
    pub recommended: FitPolicyRecommendedDto,
}

/// Result of `host.fit.evaluate` (`allow` | `degrade` | `deny`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FitDecisionDto {
    pub outcome: String,
    pub uncertain: bool,
    pub reasons: Vec<String>,
    pub suggested_actions: Vec<String>,
    pub force_required: bool,
    pub force_applied: bool,
    pub intent: String,
    pub strict_mode: bool,
    pub running_stack_count: u32,
    pub max_concurrent_stacks: u32,
}

/// Host Profile SSOT snapshot for Machine / Fit consumers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct HostProfileReportDto {
    pub os: String,
    pub arch: String,
    pub ram_total_mb: u32,
    pub ram_available_mb: u32,
    pub docker_state: String,
    pub running_stack_count: u32,
    pub policy: FitPolicyEffectiveDto,
    pub capacity_summary: String,
    pub hardware: HardwareReport,
}

/// Official Skill catalog entry (vendor-curated; no user upload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OfficialSkillItemDto {
    pub id: String,
    pub name: String,
    pub version: String,
    pub category: String,
    pub description: String,
    #[serde(default)]
    pub compatibility: String,
    #[serde(default)]
    pub platforms: Vec<String>,
    #[serde(default)]
    pub requires_agents: Vec<String>,
    #[serde(default)]
    pub min_ram_mb: u32,
    /// When an Agent should load this skill.
    #[serde(default)]
    pub when_to_use: String,
    /// MCP tool names this skill typically uses (subset of L0–L2 tools).
    #[serde(default)]
    pub mcp_tools: Vec<String>,
    /// Mock-verifiable checklist after import (no real Agent session required).
    #[serde(default)]
    pub verify_checklist: Vec<String>,
}

/// Official Skill catalog listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OfficialSkillCatalogDto {
    pub schema_version: String,
    pub skills: Vec<OfficialSkillItemDto>,
}

/// Result of importing an official skill into user or project scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SkillImportReportDto {
    pub skill_id: String,
    pub scope: String,
    pub target_path: String,
    pub fit: FitDecisionDto,
}

/// Two-stage cross-platform Docker Engine CLI & Daemon readiness snapshot (`hw-advisor`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DockerEngineStatus {
    /// `"ready" | "stopped_vm" | "missing_daemon" | "missing_cli"`
    pub state: String,
    pub cli_available: bool,
    pub cli_path: Option<String>,
    pub compose_available: bool,
    pub compose_path: Option<String>,
    pub compose_version: Option<String>,
    pub daemon_reachable: bool,
    pub active_context: Option<String>,
    pub endpoint: Option<String>,
    pub server_version: Option<String>,
    #[serde(default)]
    pub detected_providers: Vec<String>,
    pub recommended_oss_plan: String,
    pub recommended_vm_memory_mb: u32,
    pub recommended_vm_cpus: u32,
    #[serde(default)]
    pub cn_registry_mirrors: Vec<String>,
    #[serde(default)]
    pub native_os_boundaries: Vec<String>,
    pub summary: String,
}

/// Resolved runtime profile & isolated path summary (`--profile <name>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ProfileRuntimeInfo {
    pub profile_name: String,
    pub instance_id: String,
    pub data_dir: String,
    pub bin_dir: String,
    pub runtimes_dir: String,
    pub logs_dir: String,
    pub daemon_file: String,
    pub app_version: String,
    #[serde(default)]
    pub default_projects_dir: String,
    /// Active membership / account key under `memberships/` (`local` when logged out).
    #[serde(default)]
    pub membership_key: String,
    /// Absolute path to the active membership home directory.
    #[serde(default)]
    pub membership_dir: String,
    /// Agent plugin staging directory scoped to the active membership.
    #[serde(default)]
    pub plugins_dir: String,
}

/// Probe result for a single mirror candidate (`runtime-mgr`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct MirrorProbe {
    pub name: String,
    pub url: String,
    pub ok: bool,
    pub latency_ms: u32,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer: Option<String>,
}

/// Result of a concurrent mirror race (`runtime-mgr`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct MirrorRaceResult {
    pub preset: String,
    pub winner_url: Option<String>,
    pub latency_ms: u32,
    pub tested: Vec<MirrorProbe>,
    #[serde(default)]
    pub layer_summary: BTreeMap<String, bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_region: Option<String>,
}

fn default_true_bool() -> bool {
    true
}

/// External AI Agent adapter status (`agent-adapters`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AgentAdapterStatus {
    pub id: String,
    pub name: String,
    pub region: String,
    pub status: String,
    pub install_mode: String,
    pub config_path: Option<String>,
    pub guided_snippet: Option<String>,
    #[serde(default)]
    pub skills_synced: bool,
    #[serde(default)]
    pub skills_path: Option<String>,
    #[serde(default)]
    pub mcp_binary_exists: bool,
    #[serde(default = "default_true_bool")]
    pub mcp_handshake_ok: bool,
    #[serde(default)]
    pub supported_scopes: String,
    #[serde(default)]
    pub recommended: bool,
}

/// Single finding emitted by the release preflight gate (`delivery`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct PreflightFinding {
    pub severity: String,
    pub rule: String,
    pub file: String,
    pub line: Option<u32>,
    pub message: String,
}

/// Result of the 5-check offline release preflight gate (`delivery`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ReleasePreflightReport {
    pub passed: bool,
    pub error_count: u32,
    pub warning_count: u32,
    pub findings: Vec<PreflightFinding>,
}

/// Input field schema inside declarative `run.json` (`preview-proxy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunTargetInputDef {
    pub name: String,
    pub label: String,
    #[serde(rename = "type", default = "default_input_type")]
    pub input_type: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub options: Vec<String>,
}

fn default_input_type() -> String {
    "string".to_string()
}

/// Target task declaration inside `run.json` (`preview-proxy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunTargetDef {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub description: Option<String>,
    pub command: String,
    #[serde(default)]
    pub inputs: Vec<RunTargetInputDef>,
    #[serde(default)]
    pub smoke_command: Option<String>,
    #[serde(default)]
    pub service_id: Option<String>,
    #[serde(default, alias = "cwd")]
    pub workdir: Option<String>,
}

/// Top-level declarative `run.json` manifest contract (`A11` schema export).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RunManifest {
    pub schema_version: String,
    #[serde(default)]
    pub targets: Vec<RunTargetDef>,
    #[serde(default)]
    pub extensions: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct RunTargetInputDefRaw {
    name: String,
    label: String,
    #[serde(rename = "type", alias = "input_type", default = "default_input_type")]
    input_type: String,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    default: Option<String>,
    #[serde(default)]
    options: Vec<String>,
    #[serde(flatten)]
    unknown_fields: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct RunTargetDefRaw {
    id: String,
    label: String,
    #[serde(default)]
    description: Option<String>,
    command: String,
    #[serde(default)]
    inputs: Vec<RunTargetInputDefRaw>,
    #[serde(default)]
    smoke_command: Option<String>,
    #[serde(default)]
    service_id: Option<String>,
    #[serde(default, alias = "cwd")]
    workdir: Option<String>,
    #[serde(flatten)]
    unknown_fields: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct RunManifestFileRaw {
    #[serde(default)]
    schema_version: Option<String>,
    #[serde(default)]
    targets: Vec<RunTargetDefRaw>,
    #[serde(flatten)]
    unknown_fields: BTreeMap<String, serde_json::Value>,
}

/// Validate that a declarative `run.json` `workdir` is relative and stays inside the project root.
pub fn validate_relative_workdir_str(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.contains('\0')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || (trimmed.len() >= 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':')
    {
        return Err(format!("run.json workdir 禁止使用绝对路径: {trimmed}"));
    }
    let p = Path::new(trimmed);
    if p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
        || trimmed.split(['/', '\\']).any(|seg| seg == "..")
    {
        return Err(format!("run.json workdir 禁止越界路径片段 `..`: {trimmed}"));
    }
    Ok(())
}

/// Parse and strictly validate declarative `run.json` manifest content across all crates.
/// Rejects unknown top-level, target-level, and input-level fields (other than `"extensions"`),
/// validates `schema_version`, and enforces relative sandbox `workdir`.
pub fn parse_and_validate_run_manifest(raw: &str) -> Result<Vec<RunTargetDef>, String> {
    let parsed: RunManifestFileRaw =
        serde_json::from_str(raw).map_err(|e| format!("解析 run.json 失败: {e}"))?;
    if let Some(ref ver) = parsed.schema_version
        && ver.trim() != "1.0"
    {
        return Err(format!(
            "不支持的 run.json schema_version `{ver}`，当前仅支持 \"1.0\""
        ));
    }
    let bad_top_keys: Vec<&str> = parsed
        .unknown_fields
        .keys()
        .map(String::as_str)
        .filter(|k| *k != "extensions")
        .collect();
    if !bad_top_keys.is_empty() {
        return Err(format!(
            "run.json 包含不支持的顶级字段: {}（扩展字段请放入 \"extensions\"）",
            bad_top_keys.join(", ")
        ));
    }

    let mut targets = Vec::with_capacity(parsed.targets.len());
    for target in parsed.targets {
        let bad_target_keys: Vec<&str> = target
            .unknown_fields
            .keys()
            .map(String::as_str)
            .filter(|k| *k != "extensions")
            .collect();
        if !bad_target_keys.is_empty() {
            return Err(format!(
                "run.json 目标 `{}` 包含不支持的字段: {}（扩展字段请放入 \"extensions\"）",
                target.id,
                bad_target_keys.join(", ")
            ));
        }
        if let Some(ref wd) = target.workdir {
            validate_relative_workdir_str(wd)?;
        }
        let mut inputs = Vec::with_capacity(target.inputs.len());
        for input in target.inputs {
            let bad_input_keys: Vec<&str> = input
                .unknown_fields
                .keys()
                .map(String::as_str)
                .filter(|k| *k != "extensions")
                .collect();
            if !bad_input_keys.is_empty() {
                return Err(format!(
                    "run.json 目标 `{}` 参数 `{}` 包含不支持的字段: {}（扩展字段请放入 \"extensions\"）",
                    target.id,
                    input.name,
                    bad_input_keys.join(", ")
                ));
            }
            inputs.push(RunTargetInputDef {
                name: input.name,
                label: input.label,
                input_type: input.input_type,
                required: input.required,
                default: input.default,
                options: input.options,
            });
        }
        targets.push(RunTargetDef {
            id: target.id,
            label: target.label,
            description: target.description,
            command: target.command,
            inputs,
            smoke_command: target.smoke_command,
            service_id: target.service_id,
            workdir: target.workdir,
        });
    }
    Ok(targets)
}

/// Output of executing a `run.json` target safely (`preview-proxy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RunExecutionResult {
    pub target_id: String,
    pub exit_code: i32,
    pub duration_ms: u32,
    pub stdout_excerpt: String,
    pub stderr_excerpt: String,
    pub truncated: bool,
    pub full_log_path: Option<String>,
    #[serde(default)]
    pub stderr_log_path: Option<String>,
}

/// Redacted browser telemetry event captured by the Axum preview proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct PreviewTelemetryEvent {
    pub timestamp: String,
    pub kind: String,
    pub message: String,
    pub url: Option<String>,
    pub status: Option<u32>,
}

/// Live status of the local Axum reverse-proxy preview server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct PreviewProxyInfo {
    pub running: bool,
    pub proxy_url: Option<String>,
    pub upstream_url: Option<String>,
    pub telemetry_count: u32,
}

/// Initial code baseline marker written on create/import (Q3/Q8). Not a git commit.
/// Stripped from `.tplpkg` on pack so authors do not leak their project baseline downstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CodeBaseline {
    /// ISO-8601 timestamp when the baseline was marked.
    pub marked_at: String,
    /// `template_import` | `official_template` | `project_init` | `github_bootstrap` | …
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// On-disk workspace metadata (`wpmmcc.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WpmmccProject {
    pub schema_version: String,
    pub project_id: String,
    pub slug: String,
    pub name: String,
    pub profile: ProjectProfile,
    pub mode: ProjectMode,
    pub governance_level: String,
    pub created_at: String,
    pub spec_frozen: bool,
    /// Project-layer initial version marker (optional for legacy projects).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_baseline: Option<CodeBaseline>,
}

/// Kanban column state (strictly 4 columns for non-technical clarity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BoardColumn {
    Todo,
    Doing,
    Testing,
    Done,
}

/// Plain acceptance step attached to a testing submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ChecklistItem {
    pub step: u32,
    pub action: String,
    pub expected: String,
    pub passed: bool,
}

/// Kanban task card (`board/TASK-xxx.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct BoardCard {
    pub card_id: String,
    pub title: String,
    pub column: BoardColumn,
    pub note: Option<String>,
    pub updated_by: String,
    pub updated_at: String,
    pub checklist: Vec<ChecklistItem>,
    #[serde(default)]
    pub claimed_by: Option<String>,
    #[serde(default)]
    pub revision: u32,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub owner_session_id: Option<String>,
    #[serde(default)]
    pub lease_expires_at: Option<String>,
    #[serde(default)]
    pub baseline_commit: Option<String>,
    #[serde(default)]
    pub changed_files: Vec<String>,
    #[serde(default)]
    pub unattributed_dirty_count: u32,
    #[serde(default)]
    pub attributed_files: Vec<String>,
    #[serde(default)]
    pub heuristic_mtime_files: Vec<String>,
    #[serde(default)]
    pub unattributed_dirty_files: Vec<String>,
}

/// Lifecycle status of an observed external-agent run (`agent_runs` table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentRunStatus {
    Active,
    Completed,
    Abandoned,
    Unknown,
}

/// Observed external-agent run / session activity record (`agent_runs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AgentRunRecord {
    pub run_id: String,
    pub project_id: String,
    pub card_id: Option<String>,
    pub issue_id: Option<String>,
    pub agent_id: String,
    pub session_id: Option<String>,
    pub worktree_path: Option<String>,
    pub status: AgentRunStatus,
    pub command_count: u32,
    #[specta(type = f64)]
    pub started_at_ms: i64,
    #[specta(type = Option<f64>)]
    pub ended_at_ms: Option<i64>,
    #[specta(type = f64)]
    pub updated_at_ms: i64,
}

/// Human-in-the-loop clarification or architecture choice option.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DecisionOption {
    pub id: String,
    pub label: String,
    pub tradeoff: Option<String>,
}

/// Clarification or decision card (`decisions/DEC-xxx.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DecisionCard {
    pub decision_id: String,
    pub status: String,
    pub question_plain: String,
    pub context_plain: String,
    pub options: Vec<DecisionOption>,
    pub chosen_option_id: Option<String>,
    pub created_at: String,
}

/// Issue lifecycle state (`DOC-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IssueStatus {
    Open,
    InProgress,
    ReadyForRetest,
    Closed,
    Reopened,
}

/// Standardized defect report (`issues/ISS-xxx.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct IssueRecord {
    pub issue_id: String,
    pub status: IssueStatus,
    pub title: String,
    pub description: String,
    pub fix_summary_plain: Option<String>,
    pub claimed_by: Option<String>,
    #[serde(default)]
    pub claimed_session_id: Option<String>,
    #[serde(default)]
    pub claimed_at: Option<String>,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub target_inputs: BTreeMap<String, String>,
    #[serde(default)]
    pub page_url: Option<String>,
    #[serde(default)]
    pub expected_behavior: Option<String>,
    #[serde(default)]
    pub repro_steps: Option<String>,
    /// Stable board card reference for acceptance linkage (R06).
    #[serde(default)]
    pub source_card_id: Option<String>,
    /// Checklist step number on `source_card_id` (1-based `ChecklistItem.step`).
    #[serde(default)]
    pub source_step: Option<u32>,
    /// Board/card baseline commit captured when the defect was filed (pending retest version).
    #[serde(default)]
    pub fix_baseline_commit: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Project specification status document (`specs/baseline.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SpecDocument {
    pub title: String,
    pub summary_plain: String,
    pub acceptance_criteria: Vec<String>,
    pub frozen: bool,
    pub updated_at: String,
}

/// Asset categories editable via `asset.upsert` (never includes `constitution.md` or `.env*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AssetType {
    Requirement,
    Doc,
    Knowledge,
    RunManifest,
}

/// Environment provider action (`env.control`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EnvAction {
    Status,
    Prepare,
    Up,
    Down,
    Exec,
    Logs,
}

/// VCS shadow checkpoint record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct VcsCheckpointRecord {
    pub checkpoint_id: String,
    pub note: String,
    pub created_at: String,
    #[serde(default)]
    pub file_count: u32,
    #[serde(default)]
    pub archive_bytes: u32,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default = "default_checkpoint_scope")]
    pub scope: String,
    #[serde(default)]
    pub paths_to_delete_on_restore: Vec<String>,
    #[serde(default = "default_checkpoint_engine")]
    pub storage_engine: String,
    #[serde(default)]
    #[specta(type = f64)]
    pub archive_bytes_u64: u64,
}

fn default_checkpoint_scope() -> String {
    "full".to_string()
}

fn default_checkpoint_engine() -> String {
    "tar_zst".to_string()
}

/// Locally indexed project entry stored in SQLite (`LocalIndex`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct IndexedProject {
    pub project_id: String,
    pub slug: String,
    pub name: String,
    pub profile: ProjectProfile,
    pub mode: ProjectMode,
    pub root_path: String,
    pub spec_frozen: bool,
    pub exists_on_disk: bool,
    pub updated_at: String,
    #[serde(default = "default_project_origin")]
    pub origin: String,
    #[serde(default = "default_true_bool")]
    pub exec_trusted_by_human: bool,
}

fn default_project_origin() -> String {
    "created".to_string()
}

/// Full-text search hit across indexed workspace assets (FTS5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SearchHit {
    pub project_id: String,
    pub kind: String,
    pub item_id: String,
    pub title: String,
    pub snippet: String,
}

/// Persisted local loopback port allocation (`18100-18999`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct PortLease {
    pub project_id: String,
    pub service_id: String,
    pub port: u32,
    pub updated_at: String,
}

/// Redacted secret key inventory item (never carries the raw secret value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SecretKeyStatus {
    pub key: String,
    pub env_profile: String,
    pub configured: bool,
    pub revision: u32,
    pub updated_at: String,
    #[serde(default)]
    pub storage_backend: String,
}

/// OpenSpec-style change delta proposal (`changes/CHG-xxx/delta.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ChangeDeltaCard {
    pub change_id: String,
    pub title: String,
    pub summary_plain: String,
    pub impacted_specs: Vec<String>,
    pub status: String,
    pub created_at: String,
}

/// Output of L3 shadow checkpoint restore operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CheckpointRestoreReport {
    pub restored_checkpoint_id: String,
    pub safety_checkpoint_id: String,
    pub restored_files_count: u32,
}

/// Declarative path rename rule in `template.json` (`migrations.renames[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateRenameRule {
    pub from: String,
    pub to: String,
}

/// Optional declarative migration rules stored inside `.tplpkg` (`template.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateMigrations {
    #[serde(default)]
    pub renames: Vec<TemplateRenameRule>,
}

/// Alias for declarative template migration manifest passed via `CommandRequest::TemplatePack` (`R-10`).
pub type TemplateMigrationManifest = TemplateMigrations;

/// Explicit reusable project snapshot instead of the legacy skeleton switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplatePackContent {
    pub include_docs_config: bool,
    pub include_task_data: bool,
}

/// Result of resetting the TOFU template registry public-key pin store (`M-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateTrustResetReport {
    pub reset: bool,
    pub registry_url: Option<String>,
    pub backup_path: Option<String>,
    pub cleared_entries: u32,
}

/// Pending managed-path rename requiring user opt-in during template upgrade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplatePendingRename {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub local_modified: bool,
}

/// Two-tier canonical template taxonomy leaf (level-2 category).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateCategorySubSpec {
    pub id: &'static str,
    pub label_zh: &'static str,
    pub label_en: &'static str,
}

/// Two-tier canonical template taxonomy primary group (level-1 category).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateCategoryPrimarySpec {
    pub id: &'static str,
    pub label_zh: &'static str,
    pub label_en: &'static str,
    pub subcategories: &'static [TemplateCategorySubSpec],
}

/// Canonical two-tier template marketplace taxonomy (8 primary groups x 33 leaf categories).
pub const TEMPLATE_CATEGORY_TAXONOMY: &[TemplateCategoryPrimarySpec] = &[
    TemplateCategoryPrimarySpec {
        id: "web-content",
        label_zh: "建站与内容管理",
        label_en: "Websites & CMS",
        subcategories: &[
            TemplateCategorySubSpec { id: "cms", label_zh: "官网与 CMS 建站", label_en: "CMS & Site Builders" },
            TemplateCategorySubSpec { id: "commerce-cms", label_zh: "电商与支付商城", label_en: "E-Commerce & Stores" },
            TemplateCategorySubSpec { id: "docs-blog", label_zh: "文档站与技术博客", label_en: "Docs & Blogs" },
            TemplateCategorySubSpec { id: "docs", label_zh: "知识库与维基站点", label_en: "Knowledge Base & Wikis" },
        ],
    },
    TemplateCategoryPrimarySpec {
        id: "app-backend",
        label_zh: "全栈应用与 API 服务",
        label_en: "Fullstack, SaaS & APIs",
        subcategories: &[
            TemplateCategorySubSpec { id: "fullstack", label_zh: "全栈 Web 起步应用", label_en: "Fullstack Web Apps" },
            TemplateCategorySubSpec { id: "fullstack-monorepo", label_zh: "Monorepo 多端工程", label_en: "Monorepo Fullstack" },
            TemplateCategorySubSpec { id: "admin-saas", label_zh: "SaaS 与管理后台", label_en: "SaaS & Admin Dashboards" },
            TemplateCategorySubSpec { id: "baas", label_zh: "BaaS 与身份认证平台", label_en: "BaaS & Auth" },
            TemplateCategorySubSpec { id: "api", label_zh: "后端微服务 API", label_en: "Backend APIs & Services" },
            TemplateCategorySubSpec { id: "lowcode", label_zh: "低代码与表单平台", label_en: "Low-Code Platforms" },
        ],
    },
    TemplateCategoryPrimarySpec {
        id: "ai-agents",
        label_zh: "AI 大模型、RAG 与智能体",
        label_en: "AI, LLMs & Agents",
        subcategories: &[
            TemplateCategorySubSpec { id: "rag", label_zh: "RAG 知识库问答", label_en: "RAG & Knowledge QA" },
            TemplateCategorySubSpec { id: "search-rag", label_zh: "混合检索与 GraphRAG", label_en: "Hybrid Search & GraphRAG" },
            TemplateCategorySubSpec { id: "mcp-agent", label_zh: "MCP 与多智能体工作流", label_en: "MCP & Agent Workflows" },
            TemplateCategorySubSpec { id: "vector-db", label_zh: "向量数据库与语义索引", label_en: "Vector Databases" },
            TemplateCategorySubSpec { id: "llm-ops", label_zh: "模型网关与 LLMOps", label_en: "LLM Gateway & Ops" },
        ],
    },
    TemplateCategoryPrimarySpec {
        id: "data-bi",
        label_zh: "数据管道、数据库与 BI",
        label_en: "Data, Databases & BI",
        subcategories: &[
            TemplateCategorySubSpec { id: "database", label_zh: "数据库与缓存底座", label_en: "Databases & Caches" },
            TemplateCategorySubSpec { id: "data-etl", label_zh: "数据采集与 ETL 管道", label_en: "Data Pipelines & ETL" },
            TemplateCategorySubSpec { id: "bi", label_zh: "BI 报表与自助看板", label_en: "BI & Reporting" },
            TemplateCategorySubSpec { id: "analytics", label_zh: "产品埋点与流量分析", label_en: "Analytics & Telemetry" },
            TemplateCategorySubSpec { id: "data-app", label_zh: "交互式数据与 Notebook", label_en: "Data Apps & Notebooks" },
            TemplateCategorySubSpec { id: "storage", label_zh: "对象存储与私有云盘", label_en: "Object Storage & Drives" },
        ],
    },
    TemplateCategoryPrimarySpec {
        id: "automation-ops",
        label_zh: "自动化、消息与运维监控",
        label_en: "Automation, Messaging & Ops",
        subcategories: &[
            TemplateCategorySubSpec { id: "automation", label_zh: "工作流与定时自动化", label_en: "Workflow Automation" },
            TemplateCategorySubSpec { id: "messaging", label_zh: "消息队列、邮件与客服", label_en: "Messaging & Support" },
            TemplateCategorySubSpec { id: "observability", label_zh: "日志监控与可观测告警", label_en: "Observability & Alerts" },
            TemplateCategorySubSpec { id: "search", label_zh: "站内全文检索引擎", label_en: "Full-Text Search" },
            TemplateCategorySubSpec { id: "growth", label_zh: "增长短链与表单收集", label_en: "Growth, Links & Forms" },
        ],
    },
    TemplateCategoryPrimarySpec {
        id: "client-apps",
        label_zh: "桌面端与跨平台客户端",
        label_en: "Desktop & Mobile Clients",
        subcategories: &[
            TemplateCategorySubSpec { id: "desktop-app", label_zh: "桌面端 GUI 应用", label_en: "Desktop GUI Apps" },
            TemplateCategorySubSpec { id: "mobile-cross", label_zh: "跨平台移动应用", label_en: "Cross-Platform Mobile" },
        ],
    },
    TemplateCategoryPrimarySpec {
        id: "hardware-iot",
        label_zh: "硬件固件与物联网遥测",
        label_en: "Hardware, Embedded & IoT",
        subcategories: &[
            TemplateCategorySubSpec { id: "embedded-esp32", label_zh: "ESP32 / MCU 嵌入式固件", label_en: "Embedded & Firmware" },
            TemplateCategorySubSpec { id: "iot", label_zh: "物联网网关与设备控制", label_en: "IoT Gateways & Home" },
            TemplateCategorySubSpec { id: "telemetry", label_zh: "设备遥测与工业时序", label_en: "Industrial Telemetry" },
            TemplateCategorySubSpec { id: "iot-logger", label_zh: "串口日志与采数脚本", label_en: "Serial Loggers & Collectors" },
        ],
    },
    TemplateCategoryPrimarySpec {
        id: "general",
        label_zh: "通用脚本与自定义模板",
        label_en: "General & Custom",
        subcategories: &[
            TemplateCategorySubSpec { id: "general", label_zh: "通用工具与脚本起步", label_en: "General Starters & Scripts" },
        ],
    },
];

/// Infer the canonical level-1 (`primary_category`) ID from a level-2 slug, legacy slug, or L1 ID.
pub fn infer_primary_category(raw: &str) -> &'static str {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.is_empty() {
        return "general";
    }
    for group in TEMPLATE_CATEGORY_TAXONOMY {
        if group.id == clean {
            return group.id;
        }
        if group.subcategories.iter().any(|sub| sub.id == clean) {
            return group.id;
        }
    }
    match clean.as_str() {
        "frontend" | "backend" | "web" | "starter" | "saas" | "monorepo" => "app-backend",
        "site" | "blog" | "ecommerce" | "wiki" => "web-content",
        "ai" | "llm" | "agent" | "agents" => "ai-agents",
        "data" | "etl" | "db" => "data-bi",
        "devops" | "ops" | "monitoring" | "workflow" => "automation-ops",
        "desktop" | "mobile" | "app" | "client" => "client-apps",
        "hardware" | "embedded" | "firmware" | "serial" => "hardware-iot",
        _ => "general",
    }
}

/// Resolve normalized `(primary_category, category)` metadata while preserving legacy explicit leaf slugs.
pub fn normalize_template_category_pair(
    primary: Option<&str>,
    leaf: Option<&str>,
) -> (String, String) {
    let clean_leaf = leaf
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let clean_primary = primary
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .filter(|p| TEMPLATE_CATEGORY_TAXONOMY.iter().any(|g| g.id == p));

    match (clean_primary, clean_leaf) {
        (Some(p), Some(c)) => (p, c),
        (Some(p), None) => {
            let default_sub = TEMPLATE_CATEGORY_TAXONOMY
                .iter()
                .find(|g| g.id == p)
                .and_then(|g| g.subcategories.first())
                .map(|s| s.id.to_string())
                .unwrap_or_else(|| p.clone());
            (p, default_sub)
        }
        (None, Some(c)) => (infer_primary_category(&c).to_string(), c),
        (None, None) => ("general".to_string(), "general".to_string()),
    }
}

/// Maximum compressed `.tplpkg` size for local import and cloud publication.
pub const MAX_TPLPKG_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;

/// Metadata stored inside `.tplpkg` (`template.json`).
///
/// COMP-01-REMAIN: unknown JSON keys are preserved via `extra_unknown_fields` so
/// upgrade/import/inspect round-trips never silently drop forward-compat fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateManifest {
    pub schema_version: String,
    pub template_id: String,
    pub name: String,
    pub version: String,
    pub profile: ProjectProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    pub description: String,
    pub author: String,
    pub managed_paths: Vec<String>,
    pub created_at: String,
    #[serde(default)]
    pub content_blake3: Option<String>,
    #[serde(default)]
    pub signer_public_key_b64: Option<String>,
    #[serde(default)]
    pub signature_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migrations: Option<TemplateMigrations>,
    /// Residual map for unknown `template.json` keys (forward-compat; not content-hashed).
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    #[specta(skip)]
    #[schemars(skip)]
    pub extra_unknown_fields: BTreeMap<String, serde_json::Value>,
}

/// Summary of the workspace `.template-lock.json` provenance & managed-file binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateLockSummary {
    pub template_id: String,
    pub template_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_source: Option<String>,
    pub source_path: String,
    pub managed_files_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_public_key_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_target_version: Option<String>,
}

/// Result returned when publishing a `.tplpkg` or new version directly from Desktop/CLI to Cloud Marketplace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CloudTemplatePublishReport {
    pub template_id: String,
    #[serde(default)]
    pub slug: String,
    pub version: String,
    #[serde(default)]
    pub primary_category: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub visibility: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub review_status: String,
    #[serde(default)]
    pub is_new_version: bool,
}

/// Equality condition controlling whether a wizard field is shown and validated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WizardVisibleWhen {
    pub key: String,
    pub equals: String,
}

/// Parameter definition extracted from a template's `wizard.schema.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateWizardField {
    pub key: String,
    pub title: String,
    #[serde(default = "default_input_type")]
    pub field_type: String,
    #[serde(default)]
    pub default_value: Option<String>,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub min_length: Option<u32>,
    #[serde(default)]
    pub max_length: Option<u32>,
    #[serde(default)]
    pub minimum: Option<f64>,
    #[serde(default)]
    pub maximum: Option<f64>,
    #[serde(default)]
    pub visible_when: Option<WizardVisibleWhen>,
}

/// User-modified managed file conflict preserved during template upgrade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateConflictItem {
    pub path: String,
    pub new_file_path: String,
    pub diff_preview: String,
}

/// Template publish / CI validation level (architecture 04 / Q2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TemplateValidationLevel {
    /// Static pack/preview checks only.
    Static,
    /// Temporary instantiate (L-B).
    Instantiate,
    /// env up + pull + smoke (L-C).
    EnvLive,
}

impl TemplateValidationLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Instantiate => "instantiate",
            Self::EnvLive => "env_live",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "static" | "l-a" | "la" => Some(Self::Static),
            "instantiate" | "l-b" | "lb" => Some(Self::Instantiate),
            "env_live" | "env-live" | "l-c" | "lc" => Some(Self::EnvLive),
            _ => None,
        }
    }

    /// Numeric rank for comparing required vs attested level.
    pub fn rank(self) -> u8 {
        match self {
            Self::Static => 1,
            Self::Instantiate => 2,
            Self::EnvLive => 3,
        }
    }
}

/// Observed identity of one real Compose container inside an L-C smoke project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateContainerEvidence {
    /// Full container ID returned by the engine, not a Compose service alias.
    pub container_id: String,
    pub compose_service: String,
    /// Image reference recorded by the actual container configuration.
    pub image_ref: String,
    /// OCI image content ID observed on the actual container (for example sha256:...).
    pub image_digest: String,
}

/// One service smoke/pull result inside a Validation Bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateSmokeResult {
    pub service_id: String,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Primary target container's image reference, retained for bundle compatibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_ref: Option<String>,
    /// Primary target container's image content ID, never inferred from the first YAML image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    /// Target and dependency containers observed in this isolated Compose project.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub containers: Vec<TemplateContainerEvidence>,
    /// Concrete readiness proof used for the target (loopback HTTP or container health).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readiness: Option<String>,
}

/// Client/CI attestation that a `.tplpkg` was validated (architecture 04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ValidationBundle {
    pub schema_version: String,
    pub template_id: String,
    pub version: String,
    pub package_sha256: String,
    pub package_blake3: Option<String>,
    pub level: TemplateValidationLevel,
    pub recipe_valid: bool,
    pub parser_contract_version: String,
    /// Host OS/arch/engine summary (desensitized).
    #[serde(default)]
    pub host: BTreeMap<String, String>,
    #[serde(default)]
    pub smoke_results: Vec<TemplateSmokeResult>,
    pub created_at: String,
    /// Unsigned local marker or a domain-separated Ed25519 attestation from a pinned verifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_attestation: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

pub const VALIDATION_ATTESTATION_ALGORITHM: &str = "wpmmcc-validation-ed25519-v1";
const VALIDATION_ATTESTATION_DOMAIN: &[u8] =
    b"wpmmcc-template-validation-ed25519-v1\npassed=true\n";

/// Known Validation Bundle `schema_version` values (COMP-04: reject unknown).
pub const VALIDATION_BUNDLE_SCHEMA_VERSIONS: &[&str] = &["1.0"];

/// Return true when `schema_version` is an explicitly supported Validation Bundle revision.
pub fn is_supported_validation_bundle_schema(schema_version: &str) -> bool {
    VALIDATION_BUNDLE_SCHEMA_VERSIONS
        .iter()
        .any(|known| *known == schema_version.trim())
}

/// Canonical signed bytes for a successful Validation Bundle. The attestation itself is excluded,
/// while package identity, host, targets, readiness, dependency images and warnings are signed.
pub fn validation_attestation_message(
    bundle: &ValidationBundle,
) -> Result<Vec<u8>, serde_json::Error> {
    let mut unsigned = bundle.clone();
    unsigned.client_attestation = None;
    validation_attestation_message_from_value(serde_json::to_value(unsigned)?)
}

/// COMP-04: build attestation message from the caller's original JSON value tree
/// (strip `client_attestation`, canonicalize object key order) — prefer this over
/// typed round-trip when the raw request/header bytes are available.
pub fn validation_attestation_message_from_value(
    mut value: serde_json::Value,
) -> Result<Vec<u8>, serde_json::Error> {
    if let Some(obj) = value.as_object_mut() {
        obj.remove("client_attestation");
    }
    let value = canonical_validation_json(value);
    let mut message = VALIDATION_ATTESTATION_DOMAIN.to_vec();
    serde_json::to_writer(&mut message, &value)?;
    Ok(message)
}

/// COMP-04: parse original canonical JSON bytes and build the attestation message.
pub fn validation_attestation_message_from_raw_json(
    raw_json: &str,
) -> Result<Vec<u8>, serde_json::Error> {
    let value: serde_json::Value = serde_json::from_str(raw_json)?;
    validation_attestation_message_from_value(value)
}

fn canonical_validation_json(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(object) => {
            let sorted: std::collections::BTreeMap<String, serde_json::Value> = object
                .into_iter()
                .map(|(key, value)| (key, canonical_validation_json(value)))
                .collect();
            serde_json::Value::Object(sorted.into_iter().collect())
        }
        serde_json::Value::Array(values) => serde_json::Value::Array(
            values.into_iter().map(canonical_validation_json).collect(),
        ),
        scalar => scalar,
    }
}

pub fn format_validation_attestation(key_id: &str, signature_b64: &str) -> String {
    format!("{VALIDATION_ATTESTATION_ALGORITHM};key_id={key_id};signature={signature_b64}")
}

/// Result of `template.validate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateValidateReport {
    pub bundle: ValidationBundle,
    pub passed: bool,
    #[serde(default)]
    pub errors: Vec<String>,
}

/// Suggested build pack from GitHub Soft Scan (Coolify-aligned).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DetectionPack {
    Compose,
    Dockerfile,
    None,
}

/// A nested / alternate detection candidate (not auto-selected).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DetectionCandidate {
    pub kind: String,
    pub path: String,
    pub in_base_dir: bool,
}

/// Soft Scan report for a public Git repo or local checkout (architecture 13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DetectionReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default)]
    pub base_dir: String,
    pub clone_ok: bool,
    pub scan_ok: bool,
    pub suggested_pack: DetectionPack,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dockerfile: Option<String>,
    #[serde(default)]
    pub candidates: Vec<DetectionCandidate>,
    #[serde(default)]
    pub env_templates: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_port: Option<u32>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub errors: Vec<String>,
    /// F01: Resolved Git HEAD commit SHA captured during preview/scan (`git rev-parse HEAD`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_commit_sha: Option<String>,
    /// F01: Whether `.gitmodules` is present (shallow clone does not auto-fetch submodules).
    #[serde(default)]
    pub submodules_present: bool,
    /// F01: Whether Git LFS configuration/pointers were detected (`.gitattributes` / `.lfsconfig`).
    #[serde(default)]
    pub lfs_detected: bool,
    /// F01: Detected repository license identifier (from manifest or LICENSE file).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_license: Option<String>,
    /// F01: Detected dependency lockfiles in repository/base directory.
    #[serde(default)]
    pub lockfiles: Vec<String>,
}

/// One Agent/IDE behavior file surfaced in template preview (IMP-06-NARROW).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateAgentIdeBehaviorFile {
    pub path: String,
    /// `instruction` (warn, stay in place) or `auto_run_hook` (quarantine when untrusted).
    pub kind: String,
    /// When true, untrusted import writes the file under `.wpmmcc-dev/quarantine/` instead.
    pub will_quarantine: bool,
    /// Full UTF-8 text (or a short binary placeholder) for human review.
    pub content: String,
}

/// Dry-run security and contents inspection of a `.tplpkg` archive.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplatePreviewReport {
    pub manifest: TemplateManifest,
    pub file_count: u32,
    pub files: Vec<String>,
    pub managed_paths: Vec<String>,
    pub safety_warnings: Vec<String>,
    pub safe_to_import: bool,
    #[serde(default)]
    pub signature_verified: bool,
    #[serde(default)]
    pub signer_public_key_b64: Option<String>,
    #[serde(default)]
    pub signature_trust_level: String,
    #[serde(default)]
    pub wizard_fields: Vec<TemplateWizardField>,
    #[serde(default = "default_true_bool")]
    pub recipe_valid: bool,
    /// IMP-06-NARROW: Agent/IDE behavior files group (instructions + auto-run hooks) with full text.
    #[serde(default)]
    pub agent_ide_behavior_files: Vec<TemplateAgentIdeBehaviorFile>,
}

/// Persistent local command execution audit trail record (`command_audit_logs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AuditLogEntry {
    pub id: i64,
    pub timestamp_ms: i64,
    pub caller_kind: String,
    pub caller_id: String,
    pub command_id: String,
    pub permission_level: String,
    pub project_scope: String,
    pub ok: bool,
    pub error_code: Option<String>,
    pub detail_summary: String,
    #[serde(default)]
    pub duration_ms: u32,
}

/// Result of importing a `.tplpkg` into a new local project directory (L3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateImportReport {
    pub project: WpmmccProject,
    pub project_dir: String,
    pub template_id: String,
    pub template_version: String,
    pub imported_files_count: u32,
    pub managed_files_count: u32,
}

/// Result of upgrading an existing project from a newer `.tplpkg` without touching user business code (L3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateUpgradeReport {
    pub template_id: String,
    pub from_version: String,
    pub to_version: String,
    pub safety_checkpoint_id: String,
    pub updated_files: Vec<String>,
    pub preserved_user_files: Vec<String>,
    pub conflict_warnings: Vec<String>,
    #[serde(default)]
    pub conflicted_files: Vec<TemplateConflictItem>,
    #[serde(default)]
    pub pending_managed_paths: Vec<String>,
    #[serde(default = "default_true_bool")]
    pub fully_applied: bool,
    #[serde(default)]
    pub removed_managed_paths: Vec<String>,
    #[serde(default)]
    pub deleted_files: Vec<String>,
    #[serde(default)]
    pub pending_renames: Vec<TemplatePendingRename>,
    #[serde(default)]
    pub renamed_files: Vec<TemplateRenameRule>,
}

/// Type alias for `IssueRecord` used by workspace schema export (`A11`).
pub type IssueCard = IssueRecord;

/// Export `schemars` JSON Schemas for core workspace files (`wpmmcc.json`, `run.json`,
/// `board/*.json`, `issues/*.json`, `specs/*.json`) (`A11`).
pub fn export_workspace_json_schemas() -> serde_json::Value {
    serde_json::json!({
        "schema_bundle_version": "1.0",
        "protocol_version": PROTOCOL_VERSION,
        "schemas": {
            "wpmmcc.json": schemars::schema_for!(WpmmccProject),
            "run.json": schemars::schema_for!(RunManifest),
            "board": schemars::schema_for!(BoardCard),
            "issues": schemars::schema_for!(IssueCard),
            "specs": schemars::schema_for!(SpecDocument),
        }
    })
}

/// Optional commercial cloud account & relay quota snapshot (`free` stays offline & login-free).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CloudSessionInfo {
    pub logged_in: bool,
    pub api_base_url: Option<String>,
    pub user_id: Option<String>,
    pub email: Option<String>,
    pub is_paid_member: bool,
    pub membership_expires_at: Option<String>,
    pub published_templates_count: u32,
    pub published_templates_limit: u32,
    pub shared_projects_count: u32,
    pub shared_projects_limit: u32,
    pub max_members_per_project: u32,
    pub relay_included_gb: f64,
    pub relay_topup_gb: f64,
    pub relay_remaining_gb: f64,
    pub relay_remaining_bytes: String,
    pub relay_max_mbps: u32,
    pub node_id: String,
    #[serde(default)]
    pub device_id: Option<String>,
}

/// Cloud template marketplace catalog entry returned by `GET /v1/templates`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CloudTemplateItem {
    pub id: String,
    pub owner_user_id: String,
    pub slug: String,
    pub name: String,
    pub profile: String,
    pub visibility: String,
    pub latest_version: String,
    pub status: String,
    pub description: String,
    pub created_at: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub is_official: bool,
    #[serde(default, deserialize_with = "de_null_default")]
    pub primary_category: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub category: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub tags: Vec<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub license: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_url: Option<String>,
}

fn de_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Cloud shared project membership entry returned by `GET /v1/shared-projects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CloudSharedProjectItem {
    pub shared_project_id: String,
    pub owner_user_id: String,
    pub name: String,
    pub created_at: String,
    pub my_role: String,
}

/// Local Ed25519 user-space P2P identity (`NodeId`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct P2pIdentityInfo {
    pub node_id: String,
    pub public_key_b64: String,
    pub preferred_mode: String,
}

/// Tracked workspace file entry normalized to LF with BLAKE3 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SyncFileEntry {
    pub path: String,
    pub blake3: String,
    #[specta(type = f64)]
    pub bytes: u64,
}

/// Summary of packing an incremental E2EE-ready P2P sync bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SyncPackReport {
    pub bundle_path: String,
    pub bundle_blake3: String,
    pub files_packed: u32,
    pub deleted_count: u32,
    #[specta(type = f64)]
    pub bundle_bytes: u64,
    pub lf_normalized_files: u32,
    pub ignored_count: u32,
}

/// Preserved conflict artifact created when local and remote P2P sync state diverged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SyncConflictCopy {
    pub path: String,
    #[serde(default)]
    pub conflict_copy_path: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub local_blake3: Option<String>,
    #[serde(default)]
    pub incoming_blake3: Option<String>,
}

/// Summary of safely applying an incoming P2P sync bundle after auto shadow backup (L3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SyncApplyReport {
    pub safety_checkpoint_id: String,
    pub applied_files: Vec<String>,
    pub deleted_files: Vec<String>,
    pub skipped_protected_files: Vec<String>,
    #[serde(default)]
    pub conflict_files: Vec<String>,
    #[serde(default)]
    pub conflict_copies: Vec<SyncConflictCopy>,
    #[serde(default)]
    pub verified_identical_files: Vec<String>,
    #[serde(default)]
    pub untracked_files: Vec<String>,
}

/// Single entry inside a read-only dry-run P2P diff preview (`p2p.sync.diff`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SyncDiffEntry {
    pub path: String,
    pub action: String,
    pub conflict: bool,
    #[specta(type = Option<f64>)]
    pub local_bytes: Option<u64>,
    #[specta(type = Option<f64>)]
    pub incoming_bytes: Option<u64>,
    pub local_blake3: Option<String>,
    pub incoming_blake3: Option<String>,
}

/// Dry-run conflict & change summary before L3 human apply of an incoming sync bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SyncDiffReport {
    pub bundle_blake3: String,
    pub added_count: u32,
    pub modified_count: u32,
    pub deleted_count: u32,
    pub conflict_count: u32,
    pub skipped_protected_files: Vec<String>,
    pub entries: Vec<SyncDiffEntry>,
}

/// Summary of networked chunked P2P sync push/pull via cloud rendezvous + direct P2P / official relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CloudP2pSyncReport {
    pub direction: String,
    pub shared_project_id: String,
    pub relay_url: String,
    pub transfer_id: String,
    pub chunk_count: u32,
    pub bundle_blake3: String,
    pub peer_count: u32,
    pub applied: bool,
    pub diff: Option<SyncDiffReport>,
    pub apply_report: Option<SyncApplyReport>,
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub e2ee_encrypted: bool,
    #[serde(default)]
    pub signature_verified: bool,
    #[serde(default)]
    pub sender_node_id: Option<String>,
    #[serde(default)]
    pub e2ee_key_fingerprint: Option<String>,
    #[serde(default)]
    pub files_packed: u32,
    #[serde(default)]
    pub incremental: bool,
    #[serde(default)]
    pub direct_addr: Option<String>,
}

/// Incoming P2P sync package notification discovered via direct P2P listener or relay mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct P2pInboxItem {
    pub source: String,
    pub shared_project_id: String,
    pub transfer_id: String,
    pub chunk_count: u32,
    pub bundle_blake3: String,
    pub sender_node_id: String,
    #[serde(default)]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub direct_addr: Option<String>,
    #[serde(default)]
    pub e2ee_key_fingerprint: Option<String>,
    #[serde(default)]
    pub files_packed: u32,
    pub created_at: String,
}

/// Granular permission levels for P2P Live Assist (`DOC-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AssistPermissionTier {
    ReadOnlyDiag,
    ConfigAssist,
    ControlledAssist,
}

/// Persisted Live Assist request requiring L3 human on-device approval for controlled execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AssistApprovalRecord {
    pub request_id: String,
    pub peer_node_id: String,
    pub tier: AssistPermissionTier,
    pub summary_plain: String,
    pub proposed_command: Option<String>,
    pub status: String,
    pub created_at: String,
}

/// Summary of migrating local managed runtimes/models storage directory (L3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct StorageMigrationReport {
    pub previous_dir: String,
    pub new_runtimes_dir: String,
    pub migrated_files: u32,
    pub migrated_kb: u32,
    pub config_path: String,
    #[serde(default)]
    pub cleanup_hint: Option<String>,
    #[serde(default)]
    pub restart_recommended: bool,
    #[serde(default)]
    pub skipped_symlinks: u32,
}

/// Windows WSL2 host readiness & guided enablement report (L3 when executing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WslAssistReport {
    pub os: String,
    pub wsl_status: String,
    pub command_to_run: String,
    pub executed: bool,
    pub output_summary: String,
}

/// Guided / OSS-default Docker Engine installation, wake-up, or mirror configuration report (L3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DockerAssistReport {
    pub os: String,
    pub action: String,
    pub plan_id: String,
    pub executed: bool,
    pub ok: bool,
    #[serde(default)]
    pub commands_to_run: Vec<String>,
    #[serde(default)]
    pub external_download_urls: Vec<String>,
    #[serde(default)]
    pub managed_tools_installed: Vec<String>,
    pub mirror_config_path: Option<String>,
    pub summary: String,
}

/// Default per-container resource caps required by `compose_residency`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CapabilityResources {
    pub mem_limit_mb: u32,
    pub cpus: String,
    pub min_host_ram_mb: u32,
    #[serde(default)]
    pub min_vram_mb: Option<u32>,
}

/// Container readiness probe definition inside `registry/capability-catalog.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CapabilityHealthcheck {
    /// `"http" | "cmd" | "tcp"`
    pub kind: String,
    pub target: String,
    pub interval_s: u32,
    pub retries: u32,
    pub start_period_s: u32,
}

/// Single curated OCI capability image entry in `registry/capability-catalog.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CapabilityAtom {
    pub capability_id: String,
    pub category: String,
    pub display_name: String,
    pub description: String,
    pub image: String,
    #[serde(default)]
    pub platforms: Vec<String>,
    pub default_resources: CapabilityResources,
    /// `"exposed_http" | "internal_dep" | "ephemeral_worker"`
    pub service_role: String,
    #[serde(default)]
    pub container_port: Option<u32>,
    pub protocol: String,
    #[serde(default)]
    pub healthcheck: Option<CapabilityHealthcheck>,
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub secrets_contract: Vec<String>,
    #[serde(default)]
    pub native_host_preferred: bool,
    #[serde(default)]
    pub native_fallback: Option<String>,
    #[serde(default)]
    pub verified_digest: Option<String>,
    #[serde(default)]
    pub profile_affinity: Vec<String>,
    #[serde(default)]
    pub lightweight_alternative: Option<String>,
    #[serde(default)]
    pub host_arch_verified: Vec<String>,
}

/// Built-in business sub-archetype preset paired with a top-level `ProjectProfile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ArchetypePresetDto {
    pub archetype_id: String,
    pub profile: ProjectProfile,
    pub display_name: String,
    pub description: String,
    #[serde(default)]
    pub default_capabilities: Vec<String>,
    #[serde(default)]
    pub optional_capabilities: Vec<String>,
    pub supports_containers: bool,
    #[serde(default)]
    pub host_native_note: Option<String>,
}

/// Response returned by `container.capabilities.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CapabilityCatalogReport {
    pub schema_version: String,
    pub updated_at: String,
    pub capabilities: Vec<CapabilityAtom>,
    pub archetypes: Vec<ArchetypePresetDto>,
}

/// Inputs consumed by `SmartContainerRuleEngine::synthesize` for both new projects and templates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ContainerSynthesisInput {
    pub project_name: String,
    pub profile: ProjectProfile,
    #[serde(default)]
    pub archetype: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub scan_dir: Option<String>,
    #[serde(default)]
    pub runtime_preference: Option<String>,
    #[serde(default)]
    pub include_compose: Option<bool>,
}

/// Hardware/OS boundary advisory emitted during smart container rule synthesis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ContainerRuleAdvisory {
    /// `"info" | "warn" | "blocked_os"`
    pub severity: String,
    pub code: String,
    pub message: String,
}

/// Synthesized isolation- and residency-compliant workspace & Compose blueprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ContainerSynthesisPlan {
    pub profile: ProjectProfile,
    pub archetype: String,
    #[serde(default)]
    pub detected_frameworks: Vec<String>,
    #[serde(default)]
    pub selected_capabilities: Vec<String>,
    #[serde(default)]
    pub advisories: Vec<ContainerRuleAdvisory>,
    pub workspace_toml: String,
    pub compose_yml: Option<String>,
    pub compose_file_rel: Option<String>,
    pub env_prod_example: String,
    pub run_json: String,
    pub estimated_memory_mb: u32,
    pub estimated_cpu_millis: u32,
    pub uses_containers: bool,
}

/// Single verification row inside post-install / first-launch `hw.setup_check` report (`W6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SetupCheckItem {
    pub id: String,
    pub label: String,
    /// `"pass" | "warn" | "fail"`
    pub status: String,
    pub summary: String,
    #[serde(default)]
    pub target_action: Option<String>,
}

/// Aggregated non-blocking first-launch & post-install readiness report (`W6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SetupCheckReport {
    /// `"ready" | "needs_attention"`
    pub overall_status: String,
    pub runtimes_dir: String,
    #[specta(type = f64)]
    pub runtimes_disk_free_mb: u64,
    pub disk_low_warning: bool,
    pub storage_override_configured: bool,
    #[serde(default)]
    pub wsl2_status: Option<String>,
    pub docker_status: DockerEngineStatus,
    pub daemon_mirrors_configured: bool,
    #[serde(default)]
    pub daemon_mirrors_path: Option<String>,
    pub mirror_probe_checked: bool,
    #[serde(default)]
    pub mirror_reachable: Option<bool>,
    #[serde(default)]
    pub mirror_best_url: Option<String>,
    #[serde(default)]
    pub installed_agents: Vec<String>,
    #[serde(default)]
    pub checks: Vec<SetupCheckItem>,
}

/// Cached local Docker image summary entry (`W7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DockerImageInfo {
    pub repository: String,
    pub tag: String,
    pub image_id: String,
    #[specta(type = f64)]
    pub size_bytes: u64,
    pub size_human: String,
    pub dangling: bool,
    pub created_since: String,
}

/// Local Docker image cache inventory returned by `container.images.list` (`W7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DockerImagesListReport {
    pub engine_reachable: bool,
    #[specta(type = f64)]
    pub total_size_bytes: u64,
    pub dangling_count: u32,
    #[specta(type = f64)]
    pub dangling_size_bytes: u64,
    #[serde(default)]
    pub images: Vec<DockerImageInfo>,
    pub summary: String,
}

/// Result of previewing or pruning dangling Docker image layers (`W7`, L3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DockerImagesPruneReport {
    pub executed: bool,
    pub ok: bool,
    #[specta(type = f64)]
    pub reclaimed_bytes: u64,
    pub deleted_count: u32,
    pub summary: String,
}

/// Collaborator environment alignment & key-name readiness report (`W8`, zero plaintext secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct P2pEnvCheckReport {
    pub project_id: String,
    #[serde(default)]
    pub missing_secret_keys: Vec<String>,
    #[serde(default)]
    pub present_secret_keys: Vec<String>,
    #[serde(default)]
    pub required_compose_images: Vec<String>,
    #[serde(default)]
    pub missing_compose_images: Vec<String>,
    pub docker_ready: bool,
    pub ready_for_collab: bool,
    #[serde(default)]
    pub advisories: Vec<String>,
    pub summary: String,
}

/// Catalog entry describing an optional managed runtime/container engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RuntimeCatalogItem {
    pub tool_id: String,
    pub display_name: String,
    pub version: String,
    pub installed: bool,
    pub managed_path: Option<String>,
    pub system_path: Option<String>,
    pub archive_format: String,
    pub download_url_official: String,
    pub download_url_cn: String,
    pub install_strategy: String,
}

/// Result of installing or importing a managed runtime binary/archive into the profile directory (L3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RuntimeInstallReport {
    pub tool_id: String,
    pub version: String,
    pub source_url: String,
    pub installed_path: String,
    pub sha256: String,
    pub bytes_written: u32,
    pub reused_existing: bool,
}

/// Built-in login-free official starter template metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OfficialTemplateSummary {
    pub template_id: String,
    pub name: String,
    pub version: String,
    pub profile: ProjectProfile,
    #[serde(default)]
    pub primary_category: String,
    #[serde(default)]
    pub category: String,
    pub description: String,
    pub tags: Vec<String>,
    pub requires_login: bool,
}

/// T06: isolated official-template demo run under profile `demos/<demo_run_id>/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateDemoRunReport {
    pub demo_run_id: String,
    pub template_id: String,
    pub template_version: String,
    pub demo_root: String,
    pub workspace_dir: String,
    pub compose_project_name: String,
    /// Honest lifecycle: prepared|starting|ready|blocked|failed|stopped.
    pub status: String,
    /// Human-readable detail for blocked/failed (engine missing, probe timeout, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_detail: Option<String>,
    /// Coarse failure stage: engine|image|port|health|fit|mirror|unknown (when blocked/failed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_stage: Option<String>,
    /// Stable recovery action id for UI/CLI CTA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_action: Option<String>,
    /// Localized (zh) recovery hint matching `recovery_action`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_hint: Option<String>,
    /// Lifecycle stage labels already completed (prepare|up|health|preview).
    #[serde(default)]
    pub stage_timeline: Vec<String>,
    pub interactive_ready_path: String,
    pub requires_docker: bool,
    /// Loopback preview URL derived from health_url/port after env up; null when not ready.
    #[serde(default)]
    pub preview_url: Option<String>,
    pub import: TemplateImportReport,
}

/// One demo run kept under profile `demos/`, including stopped or failed runs whose data remains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateDemoSummary {
    pub demo_run_id: String,
    pub template_id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_detail: Option<String>,
    /// Same values as `TemplateDemoRunReport.failure_stage`; set only when blocked/failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_url: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateDemoListReport {
    /// Newest first.
    pub demos: Vec<TemplateDemoSummary>,
}

/// T06: stop and/or purge a single demo run (never touches formal projects).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateDemoStopReport {
    pub demo_run_id: String,
    pub stopped: bool,
    pub purged: bool,
    pub demo_root: String,
    pub compose_project_name: String,
}

/// T06: convert demo → formal project via separate re-instantiate (no demo volume migration).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateDemoPromoteReport {
    pub demo_run_id: String,
    pub template_id: String,
    pub note: String,
    pub import: TemplateImportReport,
}

/// T14: one sanitized side for `env.contrast.build` (UI+CLI; no vault/keyring).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct EnvContrastSideInput {
    pub env_id: String,
    #[serde(default)]
    pub label: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_url: Option<String>,
    #[serde(default)]
    pub image_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_excerpt: Option<String>,
}

/// T14: field-level diff row in an env contrast report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct EnvContrastFieldDiffDto {
    pub field: String,
    pub left: String,
    pub right: String,
}

/// T14: secret-safe side-by-side contrast report (read-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct EnvContrastReportDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_label: Option<String>,
    pub left_env_id: String,
    pub right_env_id: String,
    pub left_status: String,
    pub right_status: String,
    pub diffs: Vec<EnvContrastFieldDiffDto>,
    pub has_material_diff: bool,
}

/// T15: bind managed environment association only (no ownership/volume transfer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ManagedEnvBindReport {
    pub env_project_id: String,
    pub project_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_id: Option<String>,
    pub canonical_root_path: String,
    pub compose_project_name: String,
    pub lease_namespace: String,
    pub updated_at_ms: i64,
    pub ownership_transferred: bool,
    pub volumes_migrated: bool,
}

/// T15: unbind managed environment association only (no volume delete).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ManagedEnvUnbindReport {
    pub env_project_id: String,
    pub removed: bool,
    pub ownership_transferred: bool,
    pub volumes_deleted: bool,
    /// True when unbind kept a still-running runtime (`retain_running`).
    #[serde(default)]
    pub runtime_retained: bool,
}

/// T04: presence of one associated-resource row (CLI `project.resources.list`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AssociatedResourcePresence {
    Present,
    Missing,
    Unknown,
    Unauthorized,
}

/// T04: kind bucket for associated-resource projection rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AssociatedResourceKindDto {
    Project,
    Template,
    RuntimeService,
    PortLease,
    RemoteTarget,
    Agent,
}

/// T04: one ID-stable associated-resource row (never invents IDs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AssociatedResourceRowDto {
    pub kind: AssociatedResourceKindDto,
    pub id: String,
    pub presence: AssociatedResourcePresence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// T04: read-only associated-resources projection for one project (CLI-first).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AssociatedResourcesReportDto {
    pub project_id: String,
    pub rows: Vec<AssociatedResourceRowDto>,
}

/// Output of exporting a secret-redacted diagnostic `.tar.gz` bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DiagnosticBundleReport {
    pub output_path: String,
    pub archive_bytes: u32,
    pub files_included: Vec<String>,
    pub redacted_entries: u32,
}

/// Output of verifying & hot-reloading an Ed25519-signed Track-B registry asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RegistryRefreshReport {
    pub asset_kind: String,
    pub version: String,
    pub installed_path: String,
    pub sha256: String,
    pub verified_ed25519: bool,
}

/// Output of syncing official Track-B registry manifests (`mirrors.json`, `capability-catalog.json`, `agent-adapters.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RegistryOfficialSyncReport {
    pub api_base_url: String,
    pub bundle_etag: String,
    pub not_modified: bool,
    pub updated_assets: Vec<RegistryRefreshReport>,
    pub skipped_assets: Vec<String>,
    pub synced_at: String,
    pub verified_ed25519: bool,
}

/// Persisted mirror region preset and effective mainland status (`mirror.preset.get` / `mirror.preset.set`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct MirrorPresetState {
    pub preset: String,
    pub effective_china_mainland: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_region: Option<String>,
}

/// Default new-project root directory (`settings.projects_dir.get` / `settings.projects_dir.set`).
/// Changing this never relocates already-managed projects (A07 / T07).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SettingsProjectsDirState {
    pub default_projects_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_default_projects_dir: Option<String>,
    /// Always `false` for this command — migration of old projects is a separate flow.
    pub relocates_existing_projects: bool,
    /// Fixed to `new_projects_only`.
    pub applies_to: String,
}

/// Per-project local Git commit identity (`project.git_identity.get` / `project.git_identity.set`).
/// Set writes only `git config --local`; never pushes remotes (A07 / T07).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ProjectGitIdentityState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    /// Fixed to `local` (repository `.git/config` only).
    pub scope: String,
    /// Always `false` — identity set must not attempt remote push.
    pub remote_push_attempted: bool,
}

/// Health & circuit-breaker telemetry for an individual mirror endpoint (`mirror.route.status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct MirrorEndpointHealthDto {
    pub url: String,
    pub layer: String,
    pub region: String,
    pub status: String,
    #[serde(default)]
    pub ewma_latency_ms: Option<u32>,
    pub consecutive_failures: u32,
    #[serde(default)]
    pub cooldown_remaining_secs: Option<u32>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

/// Active global mirror routing matrix, selected endpoints, and circuit-breaker state (`mirror.route.status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct MirrorRouteStatusReport {
    pub preset: String,
    pub effective_region: String,
    pub detection_source: String,
    pub effective_china_mainland: bool,
    pub active_endpoints: BTreeMap<String, String>,
    pub candidate_pools: BTreeMap<String, Vec<String>>,
    pub endpoint_health: Vec<MirrorEndpointHealthDto>,
    pub available_regions: Vec<String>,
    #[serde(default)]
    pub providers: Vec<MirrorProviderSummaryDto>,
    #[serde(default)]
    pub probed: bool,
    #[serde(default)]
    pub updated_at: Option<String>,
}

/// Summary of a smart mirror provider hub (one provider serves many dynamic path/index templates).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct MirrorProviderSummaryDto {
    pub provider_id: String,
    pub display_name: String,
    pub base_url: String,
    #[serde(default)]
    pub regions: Vec<String>,
    #[serde(default)]
    pub ecosystems: Vec<String>,
    pub health_status: String,
    #[serde(default)]
    pub ewma_latency_ms: Option<u32>,
}

/// Resolved candidate artifact returned by `mirror.resolve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct MirrorResolveCandidateDto {
    pub version: String,
    pub url: String,
    pub provider_id: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub latency_ms: Option<u32>,
    pub verified: bool,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

/// Dynamic resource & version resolution report (`mirror.resolve`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct MirrorResolveReport {
    pub kind: String,
    pub query: String,
    #[serde(default)]
    pub requested_version: Option<String>,
    pub effective_region: String,
    #[serde(default)]
    pub resolved_version: Option<String>,
    #[serde(default)]
    pub resolved_url: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub provider_id: Option<String>,
    pub source_mode: String,
    #[serde(default)]
    pub candidates: Vec<MirrorResolveCandidateDto>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Detected version conflict or cross-mirror compatibility advisory (`mirror.compat.check`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct MirrorCompatIssueDto {
    pub code: String,
    pub severity: String,
    pub ecosystem: String,
    pub title: String,
    pub detail: String,
    #[serde(default)]
    pub conflicting_items: Vec<String>,
    #[serde(default)]
    pub recommended_fix: Option<String>,
}

/// Cross-mirror & project runtime version compatibility diagnostics report (`mirror.compat.check`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct MirrorCompatReport {
    #[serde(default)]
    pub project_dir: Option<String>,
    pub effective_region: String,
    pub host_os: String,
    pub host_arch: String,
    pub recommended_cuda_tag: String,
    #[serde(default)]
    pub detected_runtimes: BTreeMap<String, String>,
    #[serde(default)]
    pub issues: Vec<MirrorCompatIssueDto>,
    #[serde(default)]
    pub recommended_env_overrides: BTreeMap<String, String>,
    #[serde(default)]
    pub remote_drift_checked: bool,
    pub healthy: bool,
}

/// Persisted local offline delivery archive export record (`.wpmmcc-dev/export-history.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DeployHistoryRecord {
    pub timestamp: String,
    pub version: String,
    #[serde(default)]
    pub archive_path: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub bundle_dir: String,
    #[serde(default)]
    pub compose_project_name: String,
}

/// Persisted local export history & existing release versions summary (`deploy.history.list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DeployHistoryReport {
    pub history: Vec<DeployHistoryRecord>,
    pub existing_versions: Vec<String>,
    pub suggested_next_version: String,
    #[serde(default)]
    pub corrupt_backup_warning: Option<String>,
}

/// Discovered host serial/UART port for embedded hardware workflows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SerialPortInfo {
    pub port_name: String,
    pub kind: String,
    pub description: String,
    pub available: bool,
}

/// Output of bidirectional board sync against GitHub, Gitee, Forgejo, or Plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct IssueSyncReport {
    pub provider: String,
    pub direction: String,
    pub pulled_count: u32,
    pub updated_count: u32,
    pub pushed_count: u32,
    pub skipped_count: u32,
    pub synced_at: String,
    #[serde(default)]
    pub conflict_count: u32,
    #[serde(default)]
    pub conflicts: Vec<String>,
}

/// Pre-export file size entry surfaced before offline release archive packaging (`A11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ReleaseExportFileEntry {
    pub path: String,
    #[specta(type = f64)]
    pub bytes: u64,
}

/// Pre-export content size manifest summary (`A11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ReleaseExportManifest {
    pub total_files: u32,
    #[specta(type = f64)]
    pub total_bytes: u64,
    pub largest_files: Vec<ReleaseExportFileEntry>,
}

/// Declarative preview of an external AI Agent adapter write/removal (`A11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AdapterChangePreview {
    pub agent_id: String,
    pub scope: String,
    pub target_path: String,
    pub action: String,
    pub diff_preview: String,
}

/// Compact preview-proxy runtime telemetry summary exposed to MCP Agents (`B1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct PreviewTelemetrySummary {
    pub proxy_active: bool,
    pub proxy_url: Option<String>,
    pub upstream_url: Option<String>,
    pub error_count: u32,
    pub recent_events: Vec<PreviewTelemetryEvent>,
}

/// Cloud shared project invitation inbox entry (`K29`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CloudInvitationItem {
    pub invitation_id: String,
    pub shared_project_id: String,
    pub project_name: String,
    pub inviter_user_id: String,
    pub inviter_email: String,
    pub role: String,
    pub status: String,
    pub created_at: String,
    #[serde(default)]
    pub expires_at: Option<String>,
}

fn default_ownership_project() -> String {
    "project".into()
}

/// Active managed local service summary surfaced in Desktop header (`B6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RunningServiceSummary {
    pub project_id: String,
    pub project_name: String,
    #[serde(default)]
    pub worktree_id: Option<String>,
    pub service_id: String,
    pub pid: Option<u32>,
    pub port: Option<u32>,
    pub preview_proxy_url: Option<String>,
    #[serde(default)]
    pub compose: Option<ComposeServiceObservation>,
    /// `demo` | `project` — Containers rail ownership badge.
    #[serde(default = "default_ownership_project")]
    pub ownership_kind: String,
    /// Environment label (e.g. worktree id, `default`, or demo template id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment_label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRuntimeState {
    Ready,
    Running,
    Starting,
    Restarting,
    Paused,
    Unhealthy,
    Degraded,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
pub struct PublishedPort {
    pub host: String,
    pub host_port: u32,
    pub container_port: u32,
    pub protocol: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ComposeServiceObservation {
    pub engine: String,
    pub state: ServiceRuntimeState,
    pub published_ports: Vec<PublishedPort>,
}

/// Pre-restore conflict entry surfaced before checkpoint restore overwrites diverged files (`A7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CheckpointRestoreConflict {
    pub path: String,
    pub reason: String,
}

/// Parallel per-card isolated Git worktree metadata (`.wpmmcc-dev/worktrees/<card_id>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WorktreeInfo {
    pub card_id: String,
    pub branch: String,
    pub path: String,
    pub exists_on_disk: bool,
    pub dirty: bool,
    pub created_at: String,
    #[serde(default)]
    pub allocated_port_base: Option<u32>,
}

/// Redacted SSH credential readiness metadata for a registered remote target (`ARCH-18` · zero secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RemoteTargetSshSummary {
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub host_key_sha256: Option<String>,
    pub has_privkey: bool,
    pub has_passphrase: bool,
    pub has_password: bool,
}

/// Redacted panel connector metadata for a registered remote target (`ARCH-18` · zero secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RemoteTargetPanelSummary {
    pub api_base: String,
    pub tls_insecure: bool,
    #[serde(default)]
    pub endpoint_id: Option<String>,
    pub has_api_token: bool,
}

/// Registered remote deployment node or server panel target (never embeds raw credentials).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RemoteTargetSummaryDto {
    pub target_id: String,
    pub display_name: String,
    pub env_tier: String,
    pub connection_kind: String,
    pub host: String,
    #[serde(default)]
    pub mesh_ip: Option<String>,
    pub port: u16,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub public_port_map: BTreeMap<u16, u16>,
    #[serde(default)]
    pub ssh: Option<RemoteTargetSshSummary>,
    #[serde(default)]
    pub panel: Option<RemoteTargetPanelSummary>,
}

/// Service-to-node topology binding inside a project deployment plan (`remote-plan.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RemoteServiceBindingDto {
    pub service_id: String,
    pub target_id: String,
    pub runtime_mode: String,
    #[serde(default)]
    pub panel_driver: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub public_route: Option<String>,
    #[serde(default)]
    pub tls_mode: Option<String>,
    #[serde(default = "default_private_mesh_policy")]
    pub expose_policy: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub cross_node_env_map: BTreeMap<String, String>,
}

fn default_private_mesh_policy() -> String {
    "private_mesh_only".to_string()
}

/// Multi-server consolidated cluster profile (`fanout_lb_pool`, `docker_swarm`, `panel_cluster`, `k3s_gitops`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RemoteClusterSpecDto {
    pub mode: String,
    #[serde(default)]
    pub manager_target_id: Option<String>,
    #[serde(default)]
    pub worker_target_ids: Vec<String>,
    #[serde(default = "default_cluster_replicas")]
    pub replicas: u16,
    #[serde(default)]
    pub lb_gateway_target_id: Option<String>,
    #[serde(default)]
    pub overlay_cidr: Option<String>,
}

fn default_cluster_replicas() -> u16 {
    2
}

/// Named deployment profile inside `<project>/.wpmmcc-dev/remote-plan.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RemotePlanProfileDto {
    pub profile_name: String,
    pub env_tier: String,
    pub strategy: String,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default = "default_caddy_tls_mode")]
    pub tls_mode: String,
    #[serde(default = "default_true_bool")]
    pub preserve_volumes: bool,
    #[serde(default = "default_true_bool")]
    pub preserve_remote_env: bool,
    #[serde(default = "default_interconnect_mode")]
    pub interconnect: String,
    #[serde(default)]
    pub mirror_preset_override: Option<String>,
    #[serde(default)]
    pub bindings: Vec<RemoteServiceBindingDto>,
    #[serde(default)]
    pub cluster_spec: Option<RemoteClusterSpecDto>,
}

fn default_caddy_tls_mode() -> String {
    "caddy_auto".to_string()
}

fn default_interconnect_mode() -> String {
    "tailscale_mesh_preferred".to_string()
}

/// Pending human-review proposal submitted by an external Agent or user CLI (`remote.plan.propose`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RemotePlanProposalSummaryDto {
    pub proposal_id: String,
    pub proposed_by: String,
    pub created_at: String,
    pub base_revision: u32,
    pub profile_name: String,
    pub summary_plain: String,
    #[serde(default)]
    pub diff_lines: Vec<String>,
    pub status: String,
}

/// Active time-boxed staging lease granted exclusively via Human UI (`remote.lease.grant`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RemoteStagingLeaseDto {
    pub lease_id: String,
    pub project_id: String,
    pub target_profile: String,
    #[serde(default)]
    pub target_ids: Vec<String>,
    #[serde(default)]
    pub allowed_commands: Vec<String>,
    pub remaining_secs: u32,
    pub expires_at: String,
}

/// Project deployment plan & approval status report (`remote.plan.get`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RemotePlanReportDto {
    pub project_id: String,
    pub revision: u32,
    pub active_profile: String,
    #[serde(default)]
    pub profiles: Vec<RemotePlanProfileDto>,
    #[serde(default)]
    pub pending_proposals: Vec<RemotePlanProposalSummaryDto>,
    #[serde(default)]
    pub active_staging_lease: Option<RemoteStagingLeaseDto>,
}

/// Read-only probe result for a single remote host or server panel (`remote.probe`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RemoteNodeProbeDto {
    pub target_id: String,
    pub host: String,
    pub reachable: bool,
    #[serde(default)]
    pub host_key_sha256: Option<String>,
    pub host_key_trusted: bool,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub distro: Option<String>,
    #[serde(default)]
    pub cpu_cores: Option<u32>,
    #[serde(default)]
    pub mem_total_mb: Option<u32>,
    #[serde(default)]
    pub disk_free_mb: Option<u32>,
    pub docker_installed: bool,
    pub compose_v2: bool,
    pub systemd_available: bool,
    pub launchd_available: bool,
    pub caddy_installed: bool,
    #[serde(default)]
    pub tailscale_ip: Option<String>,
    #[serde(default)]
    pub wireguard_ifaces: Vec<String>,
    #[serde(default)]
    pub gpu_summary: Option<String>,
    #[serde(default)]
    pub panel_version: Option<String>,
    #[serde(default)]
    pub mirror_compat_warnings: Vec<String>,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub error_message: Option<String>,
}

/// Aggregate multi-node & DAG readiness probe report (`remote.probe` / `remote.plan.diff`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RemoteProbeReportDto {
    pub profile_name: String,
    #[serde(default)]
    pub nodes: Vec<RemoteNodeProbeDto>,
    #[serde(default)]
    pub dag_waves: Vec<Vec<String>>,
    #[serde(default)]
    pub topology_warnings: Vec<String>,
    #[serde(default)]
    pub cross_arch_warnings: Vec<String>,
    pub healthy: bool,
}

/// Execution telemetry for a single service deployment step in a wave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RemoteDeployStepDto {
    pub wave: u32,
    pub service_id: String,
    pub target_id: String,
    pub driver_used: String,
    pub status: String,
    #[serde(default)]
    pub release_id: Option<String>,
    #[serde(default)]
    pub endpoint_resolved: Option<String>,
    pub health_ok: bool,
    pub elapsed_ms: u32,
    pub message: String,
}

/// Summary report emitted after `remote.deploy` or `remote.rollback` (secret-redacted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RemoteDeployReportDto {
    pub deploy_id: String,
    pub profile_name: String,
    pub env_tier: String,
    pub strategy: String,
    pub release_id: String,
    pub dry_run: bool,
    pub ok: bool,
    pub rolled_back: bool,
    #[serde(default)]
    pub public_urls: Vec<String>,
    #[serde(default)]
    pub steps: Vec<RemoteDeployStepDto>,
    #[serde(default)]
    pub redacted_log_excerpt: Vec<String>,
    #[serde(default)]
    pub error_code: Option<String>,
    pub summary: String,
}

/// Redacted tail log response from a remote service/panel (`remote.logs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RemoteLogsReportDto {
    pub profile_name: String,
    pub service_id: String,
    pub target_id: String,
    pub driver_used: String,
    pub tail: u32,
    #[serde(default)]
    pub lines: Vec<String>,
}

/// Redacted summary surfaced to AI Agents inside `brief.get` (never carries hosts/IPs/secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RemoteDeployBriefSummary {
    pub active_profile: String,
    pub strategy: String,
    pub env_tier: String,
    pub target_count: u32,
    pub binding_count: u32,
    pub has_pending_proposal: bool,
    pub has_active_staging_lease: bool,
}

/// Brief payload returned to external Agents on session start (`brief.get`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ProjectBriefData {
    pub project: WpmmccProject,
    pub spec: Option<SpecDocument>,
    pub open_issues_count: u32,
    pub pending_decisions_count: u32,
    pub board_cards_count: u32,
    pub hardware_summary: Option<HardwareReport>,
    pub advisory_notes: Vec<String>,
    #[serde(default)]
    pub secret_keys: Vec<SecretKeyStatus>,
    #[serde(default)]
    pub port_leases: Vec<PortLease>,
    #[serde(default)]
    pub active_changes_count: u32,
    #[serde(default)]
    pub constitution_markdown: Option<String>,
    #[serde(default)]
    pub charter_markdown: Option<String>,
    #[serde(default)]
    pub preview_telemetry: Option<PreviewTelemetrySummary>,
    /// Soft Scan / bootstrap detection summary for Agent continuity (W4.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_detection: Option<DetectionReport>,
    /// Project-scoped recommend-to-connect agents (S4-2); never auto-installed.
    #[serde(default)]
    pub recommended_agents: Vec<AgentAdapterStatus>,
    /// Recent agent runs for this project (W4.3 read-only ledger).
    #[serde(default)]
    pub agent_runs: Vec<AgentRunRecord>,
    /// Lightweight Docker engine readiness hint (`"ready" | "stopped_vm" | "missing_daemon" | "missing_cli"`, W8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_readiness: Option<String>,
    /// Active `.template-lock.json` provenance summary when created from or adopted by a template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_lock: Option<TemplateLockSummary>,
    /// Redacted remote deployment plan overview (`ARCH-18`; zero credentials/keys).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_deploy_summary: Option<RemoteDeployBriefSummary>,
    /// Relative paths under docs/ / specs/req-* / knowledge/ / run.json for human document UI.
    #[serde(default)]
    pub project_asset_files: Vec<String>,
    /// T10: ID-stable associated-resources narrow projection (template/container/server/…).
    /// Opt-in via `BriefGet.include_associated_resources`; never invents IDs; L3 stays 0 on MCP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub associated_resources: Option<AssociatedResourcesReportDto>,
}

/// Strongly-typed command union routed through `CommandBus::dispatch`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(tag = "command", content = "params", rename_all = "snake_case")]
pub enum CommandRequest {
    HwDoctor,
    MirrorRace {
        preset: String,
    },
    AgentScan,
    AgentInstall {
        agent_id: String,
        scope: String,
    },
    AgentUninstall {
        agent_id: String,
        scope: String,
    },
    ProjectInit {
        dir: String,
        name: String,
        profile: ProjectProfile,
        #[serde(default)]
        overwrite: bool,
    },
    /// Read `git remote` URL for this project (W4.4).
    ProjectGitRemoteGet {
        #[serde(default = "default_origin_remote")]
        name: String,
    },
    /// Set `git remote` URL (L3; creates remote if missing).
    ProjectGitRemoteSet {
        url: String,
        #[serde(default = "default_origin_remote")]
        name: String,
    },
    /// Read local Git commit identity (`user.name` / `user.email`) for this project (T07).
    ProjectGitIdentityGet,
    /// Set local Git commit identity only (`git config --local`; never push) (T07 / A07).
    ProjectGitIdentitySet {
        user_name: String,
        user_email: String,
    },
    /// List orphan compose-volume tombstones left after delete without --delete-volumes (W5.1).
    ProjectOrphanVolumesList,
    /// Drop a tombstone record after volumes were cleaned (L3; does not run docker volume rm).
    ProjectOrphanVolumeClear {
        tombstone_id: String,
    },
    BriefGet {
        include_standards: bool,
        include_open_issues: bool,
        /// When true, attach T10 associated-resources narrow projection (template/container/server).
        #[serde(default = "default_true_bool")]
        include_associated_resources: bool,
    },
    SpecGet,
    SpecPropose {
        title: String,
        summary_plain: String,
        acceptance_criteria: Vec<String>,
    },
    SpecFreeze,
    DecisionList,
    DecisionCreate {
        question_plain: String,
        context_plain: String,
        options: Vec<DecisionOption>,
    },
    DecisionResolve {
        decision_id: String,
        option_id: String,
    },
    EnvControl {
        target_service: Option<String>,
        action: EnvAction,
        command: Option<String>,
    },
    BoardList,
    BoardUpsert {
        card_id: Option<String>,
        title: String,
        column: BoardColumn,
        note: Option<String>,
        #[serde(default)]
        expected_revision: Option<u32>,
        #[serde(default)]
        claimed_by: Option<String>,
    },
    BoardComplete {
        card_id: String,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        expected_revision: Option<u32>,
    },
    TestSubmit {
        card_id: String,
        summary_plain: String,
        checklist: Vec<ChecklistItem>,
        #[serde(default)]
        expected_revision: Option<u32>,
    },
    TestRun {
        target_id: String,
        inputs: BTreeMap<String, String>,
    },
    IssueList {
        status: Option<IssueStatus>,
    },
    IssueCreate {
        title: String,
        description: String,
        #[serde(default)]
        target_id: Option<String>,
        #[serde(default)]
        target_inputs: BTreeMap<String, String>,
        #[serde(default)]
        page_url: Option<String>,
        #[serde(default)]
        expected_behavior: Option<String>,
        #[serde(default)]
        repro_steps: Option<String>,
        #[serde(default)]
        source_card_id: Option<String>,
        #[serde(default)]
        source_step: Option<u32>,
        #[serde(default)]
        fix_baseline_commit: Option<String>,
    },
    IssueResolve {
        issue_id: String,
        fix_summary_plain: String,
        knowledge_note: Option<String>,
        #[serde(default)]
        agent_id: Option<String>,
    },
    IssueVerify {
        issue_id: String,
        approved: bool,
    },
    AssetUpsert {
        asset_type: AssetType,
        id: String,
        title: String,
        content: String,
        /// R11: required when the target asset already exists. Missing or stale SHA → `VersionConflict`
        /// (no silent overwrite). Omit only on first create of a new path.
        #[serde(default)]
        expected_sha256: Option<String>,
    },
    SecretSet {
        key: String,
        value: String,
        env_profile: String,
    },
    VcsCheckpointStatus,
    VcsCheckpointCreate {
        note: String,
    },
    VcsCheckpointRestore {
        checkpoint_id: String,
    },
    ReleasePreflight,
    ReleasePrepare {
        version: String,
        #[serde(default)]
        strict: bool,
    },
    ReleaseExport {
        version: String,
        #[serde(default)]
        strict: bool,
    },
    DeployHistoryList,
    ProjectDelete {
        project_id: String,
        #[serde(default)]
        purge_files: bool,
        /// When true, compose teardown also removes named volumes (`docker compose down -v`).
        /// Default false (Q6/Q9). Requires L3 human confirmation in UI/CLI.
        #[serde(default)]
        delete_volumes: bool,
    },
    ProjectList,
    ProjectReindex,
    ProjectSearch {
        query: String,
    },
    ChangeDeltaList,
    ChangeDeltaCreate {
        title: String,
        summary_plain: String,
        impacted_specs: Vec<String>,
    },
    SecretListKeys {
        env_profile: Option<String>,
    },
    TemplatePack {
        output_path: String,
        template_id: String,
        name: String,
        version: String,
        description: String,
        #[serde(default = "default_true_bool")]
        clean_skeleton: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content: Option<TemplatePackContent>,
        #[serde(default)]
        extra_managed_paths: Vec<String>,
        #[serde(default)]
        migrations: Option<TemplateMigrationManifest>,
        #[serde(default)]
        primary_category: Option<String>,
        #[serde(default)]
        category: Option<String>,
        #[serde(default)]
        wizard_fields: Vec<TemplateWizardField>,
    },
    TemplatePreview {
        template_path: String,
    },
    TemplateImport {
        template_path: String,
        dest_dir: String,
        project_name: String,
        #[serde(default)]
        overwrite: bool,
        #[serde(default)]
        allow_unsigned: bool,
        #[serde(default)]
        wizard_answers: BTreeMap<String, String>,
    },
    TemplateUpgrade {
        template_path: String,
        #[serde(default)]
        accept_conflicts: Vec<String>,
        #[serde(default)]
        accept_new_managed_paths: Vec<String>,
        #[serde(default)]
        wizard_answers: BTreeMap<String, String>,
    },
    TemplateUpgradeWithMigrations {
        template_path: String,
        #[serde(default)]
        accept_conflicts: Vec<String>,
        #[serde(default)]
        accept_new_managed_paths: Vec<String>,
        #[serde(default)]
        accept_delete_paths: Vec<String>,
        #[serde(default)]
        accept_renames: Vec<String>,
        #[serde(default)]
        wizard_answers: BTreeMap<String, String>,
        #[serde(default)]
        allow_signer_change: bool,
    },
    /// Adopt a template into a lockless existing project (managed paths only; Q19).
    TemplateAdopt {
        template_path: String,
        #[serde(default)]
        accept_conflicts: Vec<String>,
        #[serde(default)]
        wizard_answers: BTreeMap<String, String>,
    },
    /// Run publish-gate validation and produce a Validation Bundle (L-A/L-B/L-C).
    TemplateValidate {
        template_path: String,
        /// `static` | `instantiate` | `env_live`
        level: String,
        #[serde(default)]
        wizard_answers: BTreeMap<String, String>,
    },
    /// Soft-scan a public Git URL or local path (Coolify Smart Scan–aligned; never blocks create).
    GithubSoftScan {
        /// HTTPS / git@ URL. When set, performs shallow clone (unless `local_path` is also set).
        #[serde(default)]
        repo_url: Option<String>,
        #[serde(default)]
        branch: Option<String>,
        /// Relative base directory inside the repo (monorepo).
        #[serde(default)]
        base_dir: String,
        /// Optional existing checkout to scan without cloning.
        #[serde(default)]
        local_path: Option<String>,
        /// Optional destination for clone (kept for bootstrap). When None, uses temp + cleanup.
        #[serde(default)]
        dest_dir: Option<String>,
        /// When true, bootstrap and index a project. Needs local_path or an empty dest_dir.
        #[serde(default)]
        ensure_governance: bool,
        #[serde(default)]
        project_name: Option<String>,
        /// Project profile for new metadata. Defaults to Web for older callers.
        #[serde(default)]
        project_profile: Option<ProjectProfile>,
        /// F01: Optional commit SHA captured during preview; import aborts with `VersionConflict`
        /// (`GIT_PREVIEW_COMMIT_DRIFT`) if the cloned branch moved.
        #[serde(default)]
        expected_commit_sha: Option<String>,
    },
    TemplateTrustReset {
        #[serde(default)]
        registry_url: Option<String>,
    },
    CloudSessionStatus,
    CloudLogin {
        api_base_url: String,
        email: String,
        access_token: String,
    },
    CloudLogout,
    P2pIdentity,
    P2pSyncPack {
        output_path: String,
        base_manifest_path: Option<String>,
        #[serde(default)]
        use_baseline: Option<bool>,
    },
    P2pSyncApply {
        bundle_path: String,
    },
    P2pSyncDiff {
        bundle_path: String,
    },
    P2pAssistPropose {
        peer_node_id: String,
        tier: AssistPermissionTier,
        summary_plain: String,
        proposed_command: Option<String>,
    },
    P2pAssistApprove {
        request_id: String,
        approved: bool,
    },
    HwMigrateStorage {
        target_dir: String,
    },
    HwWslAssist {
        execute: bool,
    },
    RuntimeCatalogList,
    RuntimeInstall {
        tool_id: String,
        preset: String,
        source_url: Option<String>,
        expected_sha256: Option<String>,
        offline_archive: Option<String>,
        #[serde(default)]
        version: Option<String>,
    },
    TemplateCatalogOfficial,
    TemplateInstantiateOfficial {
        template_id: String,
        dest_dir: String,
        project_name: String,
        #[serde(default)]
        overwrite: bool,
    },
    /// T06: create an isolated demo run, prepare/up its workspace env, return loopback preview (L3, UI/CLI only).
    TemplateDemoRun {
        template_id: String,
    },
    /// T06: list demo runs that still have data under profile `demos/` (L0, UI/CLI only).
    TemplateDemoList,
    /// T06: env-down then stop/purge a single demo_run_id tree (never formal projects).
    TemplateDemoStop {
        demo_run_id: String,
        #[serde(default)]
        purge: bool,
    },
    /// T06: re-instantiate the demo's template into a formal project directory.
    TemplateDemoPromote {
        demo_run_id: String,
        dest_dir: String,
        project_name: String,
        #[serde(default)]
        overwrite: bool,
    },
    /// T14: build a secret-safe env contrast report from caller-supplied sides (L0, UI+CLI).
    EnvContrastBuild {
        left: EnvContrastSideInput,
        right: EnvContrastSideInput,
        #[serde(default)]
        task_label: Option<String>,
    },
    /// T15: bind/rebind environment↔project association only (L1, UI+CLI; no volume migrate).
    EnvManagedBind {
        env_project_id: String,
        project_id: String,
        #[serde(default)]
        worktree_id: Option<String>,
        canonical_root_path: String,
        compose_project_name: String,
        lease_namespace: String,
    },
    /// T15: remove environment association only (L1, UI+CLI; delete_volumes rejected).
    /// When the managed runtime is still running, callers must pass either `require_stopped`
    /// (refuse until stopped) or `retain_running` (keep containers; association-only).
    EnvManagedUnbind {
        env_project_id: String,
        #[serde(default)]
        require_stopped: bool,
        /// Allow association-only unbind while Compose/native services are still running.
        #[serde(default)]
        retain_running: bool,
        #[serde(default)]
        delete_volumes: bool,
    },
    /// T04: list associated containers/servers/agents as an ID-stable read projection (L0, CLI-only).
    ProjectResourcesList,
    DiagnosticsExport {
        output_path: String,
    },
    RegistryRefresh {
        url: String,
        public_key_b64: String,
    },
    RegistrySyncOfficial {
        #[serde(default)]
        api_base_url: Option<String>,
        #[serde(default)]
        force: bool,
    },
    MirrorPresetGet,
    MirrorPresetSet {
        preset: String,
    },
    /// Read the profile default directory used for *new* projects (T07).
    SettingsProjectsDirGet,
    /// Persist a new default projects directory without relocating existing projects (T07 / A07).
    SettingsProjectsDirSet {
        dir: String,
    },
    MirrorRouteStatus {
        #[serde(default)]
        probe: bool,
    },
    MirrorResolve {
        kind: String,
        query: String,
        #[serde(default)]
        version: Option<String>,
        #[serde(default)]
        preset: Option<String>,
        #[serde(default)]
        target_os: Option<String>,
        #[serde(default)]
        target_arch: Option<String>,
        #[serde(default)]
        cuda: Option<String>,
    },
    MirrorCompatCheck {
        #[serde(default)]
        check_remote: bool,
        #[serde(default)]
        target_tool: Option<String>,
        #[serde(default)]
        target_version: Option<String>,
        #[serde(default)]
        preset: Option<String>,
    },
    HardwareSerialList,
    HardwareSerialRead {
        port: String,
        #[serde(default)]
        max_lines: Option<u32>,
    },
    BoardSyncExternal {
        provider: String,
        api_base: String,
        repo_or_workspace: String,
        token: String,
        direction: String,
    },
    WorktreeList,
    WorktreeCreate {
        card_id: String,
        #[serde(default)]
        branch_name: Option<String>,
    },
    WorktreeRemove {
        card_id: String,
        #[serde(default)]
        force: bool,
    },
    CloudTemplatesList {
        #[serde(default)]
        api_base_url: Option<String>,
        #[serde(default)]
        profile: Option<String>,
        #[serde(default)]
        primary_category: Option<String>,
        #[serde(default)]
        category: Option<String>,
        #[serde(default)]
        source: Option<String>,
        /// T05: Forward keyword search query (`q`) to `cloud-api` `/v1/templates`.
        #[serde(default)]
        query: Option<String>,
        /// T05: Forward tag filter (`tag`) to `cloud-api` `/v1/templates`.
        #[serde(default)]
        tag: Option<String>,
        /// PERF-02 forward: keyset page size (cloud-api clamps 1..=100; default 50).
        #[serde(default)]
        limit: Option<u32>,
        /// PERF-02 forward: opaque keyset cursor from a prior `next_cursor`.
        #[serde(default)]
        cursor: Option<String>,
    },
    CloudTemplatePreview {
        #[serde(default)]
        api_base_url: Option<String>,
        template_id: String,
    },
    CloudTemplateInstall {
        #[serde(default)]
        api_base_url: Option<String>,
        template_id: String,
        dest_dir: String,
        project_name: String,
        #[serde(default)]
        overwrite: bool,
        #[serde(default)]
        wizard_answers: BTreeMap<String, String>,
    },
    TemplateCloudPublish {
        #[serde(default)]
        api_base_url: Option<String>,
        template_path: String,
        #[serde(default)]
        validation_bundle_path: Option<String>,
        #[serde(default)]
        target_template_id: Option<String>,
        #[serde(default)]
        slug: Option<String>,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        version: Option<String>,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        primary_category: Option<String>,
        #[serde(default)]
        category: Option<String>,
        #[serde(default)]
        visibility: Option<String>,
        #[serde(default)]
        changelog: Option<String>,
        #[serde(default)]
        tags: Vec<String>,
        #[serde(default)]
        license: Option<String>,
        #[serde(default)]
        upstream_url: Option<String>,
        /// Required when visibility=`org`.
        #[serde(default)]
        org_id: Option<String>,
    },
    CloudSharedProjectsList,
    CloudOrgList,
    CloudOrgCreate {
        name: String,
        #[serde(default)]
        slug: Option<String>,
    },
    CloudOrgSkillCatalog {
        org_id: String,
    },
    CloudOrgSkillImport {
        org_id: String,
        skill_id: String,
        scope: String,
        #[serde(default)]
        project_dir: Option<String>,
    },
    CloudOrgP2pExpose {
        org_id: String,
        shared_project_id: String,
        service_name: String,
        #[serde(default)]
        expires_in_hours: Option<u32>,
    },
    P2pNetPush {
        shared_project_id: String,
        relay_url: String,
        #[serde(default)]
        transfer_id: Option<String>,
        #[serde(default)]
        e2ee_key: Option<String>,
        #[serde(default)]
        force_full: bool,
    },
    P2pNetPull {
        shared_project_id: String,
        relay_url: String,
        transfer_id: String,
        total_chunks: u32,
        expected_blake3: String,
        apply_now: bool,
        #[serde(default)]
        e2ee_key: Option<String>,
        #[serde(default)]
        direct_addr: Option<String>,
    },
    P2pSyncInbox {
        shared_project_id: String,
        #[serde(default)]
        relay_url: String,
    },
    BoardChecklistToggle {
        card_id: String,
        step: u32,
        passed: bool,
        #[serde(default)]
        expected_revision: Option<u32>,
    },
    AuditLogList {
        #[serde(default)]
        limit: Option<u32>,
    },
    IssueClaim {
        issue_id: String,
        #[serde(default)]
        agent_id: Option<String>,
    },
    BoardReleaseLease {
        card_id: String,
    },
    AgentRunList {
        #[serde(default)]
        limit: Option<u32>,
        #[serde(default)]
        status: Option<AgentRunStatus>,
    },
    ManageOperation {
        action: String,
        operation_id: String,
        #[serde(default)]
        wait_ms: Option<u32>,
    },
    CloudAuthExchangeCode {
        api_base_url: String,
        code: String,
        #[serde(default)]
        code_verifier: Option<String>,
        #[serde(default)]
        device_name: Option<String>,
        #[serde(default)]
        allow_custom_api_url: bool,
    },
    CloudInvitationList,
    CloudInvitationRespond {
        invitation_id: String,
        accept: bool,
    },
    CloudSharedProjectInvite {
        shared_project_id: String,
        email: String,
        #[serde(default)]
        role: Option<String>,
    },
    ProjectSetExecTrusted {
        project_id: String,
        trusted: bool,
        /// IMP-06-NARROW: when true (and trusting), restore quarantined auto-run hooks
        /// from `.wpmmcc-dev/quarantine/` back to their original paths.
        #[serde(default)]
        release_quarantine: bool,
    },
    CheckpointRestorePreview {
        checkpoint_id: String,
    },
    RunningServicesList,
    RunningServicesStopAll,
    AdapterPreview {
        agent_id: String,
        scope: String,
        #[serde(default)]
        uninstall: bool,
    },
    ReleaseExportManifest,
    SchemasExport,
    HwDockerAssist {
        execute: bool,
        #[serde(default = "default_docker_assist_action")]
        action: String,
        #[serde(default = "default_auto_preset")]
        preset: String,
        #[serde(default)]
        memory_mb: Option<u32>,
        #[serde(default)]
        cpus: Option<u32>,
    },
    ContainerCapabilitiesList,
    ContainerRulesSynthesize {
        input: ContainerSynthesisInput,
    },
    ProjectSmartInit {
        dir: String,
        input: ContainerSynthesisInput,
        #[serde(default)]
        overwrite: bool,
    },
    TemplateSmartConfigure {
        input: ContainerSynthesisInput,
        #[serde(default)]
        overwrite: bool,
    },
    HwSetupCheck {
        #[serde(default)]
        probe_mirrors: bool,
    },
    /// Host Profile SSOT (hardware + running stacks + effective Fit policy).
    HostProfileGet,
    /// Read Fit Recommended / Overrides / Effective.
    HostFitPolicyGet,
    /// Patch Fit overrides or reset to Recommended (`reset_to_recommended`).
    HostFitPolicySet {
        #[serde(default)]
        overrides: FitPolicyOverridesDto,
        #[serde(default)]
        reset_to_recommended: bool,
    },
    /// Evaluate whether an intent may proceed on this host.
    HostFitEvaluate {
        intent: FitIntent,
        #[serde(default)]
        requirements: FitRequirementDto,
        #[serde(default)]
        force: bool,
    },
    /// Official Skill catalog (vendor-only; no user publish).
    SkillCatalog,
    /// Import an official skill into `user` or `project` scope.
    SkillImport {
        skill_id: String,
        /// `user` (default when no project) or `project`.
        scope: String,
        #[serde(default)]
        project_dir: Option<String>,
        #[serde(default)]
        force: bool,
    },
    ContainerImagesList,
    ContainerImagesPrune {
        #[serde(default)]
        execute: bool,
    },
    P2pEnvCheck,
    RemoteTargetList,
    RemoteTargetUpsert {
        target_id: String,
        display_name: String,
        env_tier: String,
        connection_kind: String,
        host: String,
        #[serde(default)]
        mesh_ip: Option<String>,
        port: u16,
        #[serde(default)]
        os: Option<String>,
        #[serde(default)]
        arch: Option<String>,
        #[serde(default)]
        ssh_username: Option<String>,
        #[serde(default)]
        host_key_sha256: Option<String>,
        #[serde(default)]
        ssh_privkey: Option<String>,
        #[serde(default)]
        ssh_passphrase: Option<String>,
        #[serde(default)]
        ssh_password: Option<String>,
        #[serde(default)]
        panel_api_base: Option<String>,
        #[serde(default)]
        panel_tls_insecure: bool,
        #[serde(default)]
        panel_endpoint_id: Option<String>,
        #[serde(default)]
        panel_api_token: Option<String>,
        #[serde(default)]
        capabilities: Vec<String>,
        #[serde(default)]
        labels: Vec<String>,
        #[serde(default)]
        public_port_map: Option<BTreeMap<u16, u16>>,
    },
    RemoteTargetRemove {
        target_id: String,
        #[serde(default)]
        purge_credentials: bool,
    },
    RemotePlanGet {
        #[serde(default)]
        profile_name: Option<String>,
    },
    RemotePlanDiff {
        #[serde(default)]
        profile_name: Option<String>,
        #[serde(default)]
        proposal_id: Option<String>,
    },
    RemotePlanPropose {
        #[serde(default)]
        expected_revision: Option<u32>,
        summary_plain: String,
        plan_profile: RemotePlanProfileDto,
    },
    RemotePlanApply {
        #[serde(default)]
        proposal_id: Option<String>,
        #[serde(default)]
        expected_revision: Option<u32>,
        #[serde(default)]
        plan_profile: Option<RemotePlanProfileDto>,
        #[serde(default)]
        activate_profile: Option<String>,
    },
    RemoteProbe {
        #[serde(default)]
        profile_name: Option<String>,
    },
    RemoteDeploy {
        #[serde(default)]
        profile_name: Option<String>,
        #[serde(default)]
        version: Option<String>,
    },
    RemoteRollback {
        #[serde(default)]
        profile_name: Option<String>,
        #[serde(default)]
        service_id: Option<String>,
        #[serde(default)]
        to_release: Option<String>,
    },
    RemoteLogs {
        #[serde(default)]
        profile_name: Option<String>,
        service_id: String,
        #[serde(default)]
        tail: Option<u32>,
    },
    RemoteStagingLeaseGrant {
        profile_name: String,
        #[serde(default)]
        ttl_minutes: Option<u32>,
    },
    RemoteStagingLeaseRevoke {
        #[serde(default)]
        lease_id: Option<String>,
    },
    // --- v2.0 Refactored Domain Commands ---
    ServerList,
    ServerUpsert {
        #[serde(default)]
        server_id: Option<String>,
        name: String,
        host: String,
        #[serde(default)]
        port: u16,
        #[serde(default)]
        ssh_user: String,
        #[serde(default)]
        auth_mode: String,
        #[serde(default)]
        credential_ref: Option<String>,
        #[serde(default)]
        runtime_kind: String,
        #[serde(default)]
        workspace_dir: Option<String>,
        /// U07: Optional pinned SSH host key SHA-256 fingerprint to atomically link a unified `StoredRemoteTarget`.
        #[serde(default)]
        host_key_sha256: Option<String>,
        /// U07: Optional SSH password stored directly into Vault (never persisted in plaintext JSON).
        #[serde(default)]
        ssh_password: Option<String>,
        /// U07: Optional SSH private key PEM stored directly into Vault (never persisted in plaintext JSON).
        #[serde(default)]
        ssh_privkey: Option<String>,
    },
    ServerProbe {
        server_id: String,
    },
    ServerRemove {
        server_id: String,
        #[serde(default)]
        force: bool,
    },
    ContainerPresetsList,
    ContainerList {
        #[serde(default)]
        server_id: Option<String>,
        #[serde(default)]
        project_id: Option<String>,
        /// C04: Case-insensitive filter over display name, engine container name/ID, and compose service.
        #[serde(default)]
        query: Option<String>,
        /// C04: Optional runtime status filter (`running` | `stopped` | `degraded` | `engine_unavailable` | `unreachable`).
        #[serde(default)]
        status: Option<String>,
        /// C04: Optional linked FADE application ID filter.
        #[serde(default)]
        app_id: Option<String>,
    },
    ContainerCreate {
        name: String,
        target_kind: String,
        #[serde(default)]
        server_id: Option<String>,
        base_preset: String,
        binding_kind: String,
        #[serde(default)]
        git_url: Option<String>,
        #[serde(default)]
        project_id: Option<String>,
        #[serde(default)]
        project_dir: Option<String>,
        #[serde(default)]
        env_stage: Option<String>,
        #[serde(default)]
        host_port: Option<u16>,
        #[serde(default)]
        container_port: Option<u16>,
        #[serde(default)]
        compose_yaml: Option<String>,
    },
    ContainerAction {
        container_id: String,
        action: String,
        #[serde(default)]
        project_id: Option<String>,
        #[serde(default)]
        env_stage: Option<String>,
        #[serde(default)]
        tunnel_domain: Option<String>,
    },
    OssCatalogSearch {
        #[serde(default)]
        query: Option<String>,
        #[serde(default)]
        category: Option<String>,
        #[serde(default)]
        delivery_form: Option<String>,
        #[serde(default)]
        api_base_url: Option<String>,
        #[serde(default)]
        force_sync: Option<bool>,
        #[serde(default)]
        page: Option<u32>,
        #[serde(default)]
        page_size: Option<u32>,
    },
    OssRepoProbe {
        git_url_or_path: String,
    },
    OssRepoInstall {
        #[serde(default)]
        repo_name: String,
        git_url: String,
        #[serde(default)]
        container_id: Option<String>,
        #[serde(default)]
        auto_create_container: bool,
        #[serde(default)]
        target_kind: Option<String>,
        #[serde(default)]
        server_id: Option<String>,
        #[serde(default)]
        base_preset: Option<String>,
        #[serde(default)]
        fallback_agent_id: Option<String>,
        #[serde(default)]
        force_agent_assist: Option<bool>,
    },
    TemplateTaskList,
    TemplateTaskUpsert {
        #[serde(default)]
        task_id: Option<String>,
        repo_name: String,
        git_url: String,
        #[serde(default)]
        container_id: Option<String>,
        assigned_agent_id: String,
        #[serde(default)]
        status: String,
        rules_text: String,
        requirements_text: String,
        #[serde(default)]
        progress_note: Option<String>,
    },
    SkillCatalogSearch {
        #[serde(default)]
        query: Option<String>,
        #[serde(default)]
        category_id: Option<String>,
        #[serde(default)]
        kind: Option<String>,
        #[serde(default)]
        api_base_url: Option<String>,
        #[serde(default)]
        force_sync: Option<bool>,
        #[serde(default)]
        page: Option<u32>,
        #[serde(default)]
        page_size: Option<u32>,
    },
    SkillVerifyAndMount {
        skill_id: String,
        #[serde(default)]
        target_agents: Vec<String>,
        #[serde(default)]
        inline_content_override: Option<String>,
        #[serde(default)]
        project_dir_override: Option<String>,
    },
    SkillUpgrade {
        skill_id: String,
        #[serde(default)]
        target_agents: Vec<String>,
        #[serde(default)]
        inline_content_override: Option<String>,
        #[serde(default)]
        project_dir_override: Option<String>,
        #[serde(default)]
        scope: Option<String>,
    },
    SkillUninstall {
        extension_id_or_slug: String,
        #[serde(default)]
        target_agents: Vec<String>,
        #[serde(default)]
        project_dir_override: Option<String>,
        #[serde(default)]
        scope: Option<String>,
    },
    ProjectTemplateExport {
        #[serde(default)]
        target_project_dir: String,
        #[serde(default)]
        output_path: String,
        template_name: String,
        version: String,
        include_docs_and_specs: bool,
        include_task_and_board_config: bool,
        #[serde(default)]
        description: Option<String>,
    },
    ProjectTemplateRestore {
        archive_path: String,
        dest_dir: String,
        #[serde(default)]
        new_project_name: Option<String>,
    },
    AdeTaskList {
        #[serde(default)]
        filter_project_id: Option<String>,
        #[serde(default)]
        filter_scope_kind: Option<String>,
        #[serde(default)]
        filter_target_id: Option<String>,
    },
    AdeTaskAssign {
        #[serde(default)]
        scope_kind: Option<String>,
        #[serde(default)]
        target_project_dir: Option<String>,
        #[serde(default)]
        app_id: Option<String>,
        #[serde(default)]
        deployment_id: Option<String>,
        #[serde(default)]
        lifecycle_mode: Option<String>,
        item_kind: String,
        item_id: String,
        title: String,
        assigned_agent_id: String,
        #[serde(default)]
        container_id: Option<String>,
        #[serde(default)]
        env_stage: Option<String>,
        execution_rules: String,
        #[serde(default)]
        status: Option<String>,
        #[serde(default)]
        follow_up_message: Option<String>,
    },
    AgentToolsProbe,
    AgentConfigGet {
        #[serde(default)]
        agent_id: Option<String>,
    },
    AgentConfigSave {
        agent_id: String,
        mcp_enabled: bool,
        #[serde(default)]
        mcp_extra_servers_json: String,
        acp_enabled: bool,
        #[serde(default)]
        acp_endpoint_or_args: String,
        #[serde(default)]
        quota_failover_accounts: Vec<String>,
        #[serde(default)]
        enabled_plugins: Vec<String>,
    },
    IntegrationsGet,
    IntegrationsSave {
        input: GlobalIntegrationsSaveInput,
    },
    TunnelRouteBind {
        #[serde(default)]
        route_id: Option<String>,
        project_id: String,
        env_stage: String,
        #[serde(default)]
        container_id: Option<String>,
        subdomain_or_hostname: String,
        local_target_url: String,
        enabled: bool,
    },
    TunnelRouteList,
    BackupCreate {
        scope: String,
        #[serde(default)]
        target_project_dir: Option<String>,
        storage_target: String,
        #[serde(default)]
        note: Option<String>,
    },
    BackupList,
    TemplateTaskExecute {
        task_id: String,
        #[serde(default)]
        simulate_quota_failover: Option<bool>,
    },
    AdeTaskExecute {
        assignment_id: String,
        #[serde(default)]
        simulate_quota_failover: Option<bool>,
        #[serde(default)]
        bound_skill_ids: Option<Vec<String>>,
    },
    AdeTaskReview {
        assignment_id: String,
        /// `approve_merge` | `request_changes`
        decision: String,
        #[serde(default)]
        reviewer_note: Option<String>,
        #[serde(default)]
        line_comments: Vec<AdeDiffLineComment>,
    },
    MockServicesControl {
        /// `start` | `stop` | `status`
        action: String,
        #[serde(default)]
        port: Option<u16>,
        #[serde(default)]
        auto_bind_integrations: Option<bool>,
    },
    IntegrationVerify {
        /// `oss` | `r2` | `cf_tunnel` | `git` | `all`
        target: String,
    },
    BackupRestore {
        backup_id: String,
        #[serde(default)]
        target_dir: Option<String>,
        #[serde(default)]
        prefer_remote_download: Option<bool>,
        #[serde(default)]
        passphrase: Option<String>,
    },
    FadeWorkspaceList,
    FadeWorkspaceProbeOrgInfo {
        org_server_url: String,
    },
    FadeWorkspaceConnectOrg {
        org_server_url: String,
        login_handle: String,
        password: String,
        #[serde(default)]
        device_label: Option<String>,
        #[serde(default)]
        request_offline_lease: Option<bool>,
    },
    FadeWorkspaceAcceptInviteAndConnect {
        org_server_url: String,
        invite_code: String,
        login_handle: String,
        #[serde(default)]
        display_name: Option<String>,
        password: String,
        #[serde(default)]
        device_label: Option<String>,
        #[serde(default)]
        request_offline_lease: Option<bool>,
    },
    FadeWorkspaceSwitch {
        workspace_id: String,
    },
    FadeWorkspaceDisconnect {
        workspace_id: String,
        /// `"disconnect"` | `"leave_org"`
        mode: String,
    },
    FadeRevocationSync {
        workspace_id: String,
        #[serde(default)]
        simulate_fail_asset_id: Option<String>,
    },
    FadeLegacyMigrate {
        /// `"migrate"` | `"rollback"`
        action: String,
        #[serde(default)]
        migration_id: Option<String>,
    },
    FadeAppList {
        #[serde(default)]
        workspace_id: Option<String>,
    },
    FadeAppInstallDirect {
        workspace_id: String,
        template_id: String,
        app_name: String,
        target_host_id: String,
        host_port: u16,
        #[serde(default)]
        driver_kind: Option<String>,
        #[serde(default)]
        allow_try_install_t2: Option<bool>,
    },
    FadeProjectPublishRelease {
        workspace_id: String,
        project_id: String,
        /// C02: Optional explicit target application ID when a project produces multiple apps.
        #[serde(default)]
        app_id: Option<String>,
        #[serde(default)]
        app_name: String,
        version: String,
        default_port: u16,
        #[serde(default)]
        license_spdx: Option<String>,
        /// C02: Optional explicit SPDX license identifier (overrides auto-detected manifest license).
        #[serde(default)]
        license: Option<String>,
        /// C02: Optional relative subdirectory/target inside the project root to package.
        #[serde(default)]
        build_target: Option<String>,
        #[serde(default)]
        notes: Option<String>,
    },
    FadeAppDeployManage {
        workspace_id: String,
        /// `"deploy"` | `"upgrade"` | `"rollback"` | `"probe_health"` | `"start"` | `"stop"` | `"backup"` | `"restore"` | `"migrate"` | `"uninstall_preview"` | `"uninstall"`
        action: String,
        app_id: String,
        #[serde(default)]
        deployment_id: Option<String>,
        #[serde(default)]
        release_id: Option<String>,
        #[serde(default)]
        target_host_id: Option<String>,
        #[serde(default)]
        host_port: Option<u16>,
        #[serde(default)]
        driver_kind: Option<String>,
        #[serde(default)]
        backup_id: Option<String>,
        #[serde(default)]
        delete_volumes: Option<bool>,
        #[serde(default)]
        delete_project: Option<bool>,
        #[serde(default)]
        is_emergency_recovery: Option<bool>,
    },
    FadeAppConvertToProject {
        workspace_id: String,
        app_id: String,
        new_project_name: String,
    },
    FadeTemplateCatalogQuery {
        workspace_id: String,
        #[serde(default)]
        resource_kind: Option<String>,
        #[serde(default)]
        target_platform: Option<String>,
        #[serde(default)]
        direct_template_id: Option<String>,
    },
    FadeOrgTemplateManage {
        workspace_id: String,
        /// `"create"` | `"update_version"` | `"approve_internal"` | `"submit_public_package"`
        action: String,
        #[serde(default)]
        template_id: Option<String>,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        version: Option<String>,
        #[serde(default)]
        resource_kind: Option<String>,
        #[serde(default)]
        summary: Option<String>,
        #[serde(default)]
        cloud_api_url: Option<String>,
    },
    FadeTaskQueueList {
        #[serde(default)]
        workspace_id: Option<String>,
    },
    FadeTaskQueueManage {
        workspace_id: String,
        /// `"enqueue_and_run"` | `"cancel"` | `"retry"` | `"recover"`
        action: String,
        #[serde(default)]
        task_id: Option<String>,
        #[serde(default)]
        task_kind: Option<String>,
        #[serde(default)]
        target_asset_id: Option<String>,
        #[serde(default)]
        title: Option<String>,
        /// `"formal"` | `"mock_test"` (`F06-03`)
        #[serde(default)]
        execution_mode: Option<String>,
        #[serde(default)]
        external_agent_bin: Option<String>,
    },
    FadeProjectExportGuard {
        workspace_id: String,
        project_id: String,
        output_path: String,
    },
    // --- Phase 2A Contracts (4-Type App, Master-Password Vault, Task Center, Git Deploy Continuation) ---
    FadeAppRegisterTyped {
        #[serde(default)]
        app_id: Option<String>,
        workspace_id: String,
        app_name: String,
        app_type: FadeAppType,
        #[serde(default)]
        shortcut_spec: Option<AppShortcutSpec>,
        #[serde(default)]
        data_connection_spec: Option<AppDataConnectionSpec>,
        #[serde(default)]
        target_host_id: Option<String>,
        #[serde(default)]
        host_port: Option<u16>,
        #[serde(default)]
        source_template_id: Option<String>,
        #[serde(default)]
        source_project_id: Option<String>,
        #[serde(default)]
        workflow_node_descriptor: Option<WorkflowNodeDescriptor>,
    },
    VaultStatus,
    VaultUnlock {
        passphrase: String,
        #[serde(default)]
        idle_lock_secs: Option<u32>,
    },
    VaultLock,
    VaultSetMasterPassword {
        #[serde(default)]
        current_passphrase: Option<String>,
        new_passphrase: String,
        #[serde(default)]
        idle_lock_secs: Option<u32>,
    },
    FadeTaskProjectKanbanSummary {
        #[serde(default)]
        workspace_id: Option<String>,
    },
    TaskAgentLaunch {
        #[serde(default)]
        task_id: Option<String>,
        #[serde(default)]
        assignment_id: Option<String>,
        agent_id: String,
        #[serde(default)]
        worktree_path: Option<String>,
        #[serde(default)]
        prompt: Option<String>,
        #[serde(default)]
        bound_skill_ids: Vec<String>,
    },
    DeployContinuationConfirmApp {
        workspace_id: String,
        task_id: String,
        app_name: String,
        target_host_id: String,
        host_port: u16,
        #[serde(default)]
        worktree_path: Option<String>,
        #[serde(default)]
        compose_yaml: Option<String>,
    },
    AdeTaskClaim {
        assignment_id: String,
        agent_id: String,
        #[serde(default)]
        note: Option<String>,
    },
    AdeTaskProgress {
        assignment_id: String,
        progress_note: String,
        #[serde(default)]
        progress_pct: Option<u8>,
    },
    AdeTaskSubmit {
        assignment_id: String,
        summary: String,
        #[serde(default)]
        changed_files: Vec<String>,
        #[serde(default)]
        worktree_path: Option<String>,
    },
    DeployRecipeSubmit {
        task_id: String,
        #[serde(default)]
        worktree_path: Option<String>,
        #[serde(default)]
        compose_yaml: Option<String>,
        #[serde(default)]
        dockerfile: Option<String>,
        #[serde(default)]
        run_json: Option<String>,
        #[serde(default)]
        summary: Option<String>,
    },
    DataConnectionList {
        #[serde(default)]
        workspace_id: Option<String>,
    },
    // --- Phase 2B Contracts (Industry Solutions, 39-Platform MCP Connectors, Simulation Mode) ---
    CatalogIndustrySolutionsList {
        #[serde(default)]
        api_base_url: Option<String>,
        #[serde(default)]
        industry_key: Option<String>,
        #[serde(default)]
        force_sync: Option<bool>,
    },
    CatalogIndustrySolutionsInstall {
        req: IndustrySolutionInstallReq,
    },
    McpPlatformsCatalogList {
        #[serde(default)]
        api_base_url: Option<String>,
        #[serde(default)]
        region: Option<String>,
        #[serde(default)]
        query: Option<String>,
    },
    DataConnectionConnect {
        req: DataConnectionConnectReq,
    },
    DataConnectionGrant {
        req: DataConnectionGrantReq,
    },
    SimulationModeGet,
    SimulationModeSet {
        enabled: bool,
        #[serde(default)]
        mock_service_url: Option<String>,
    },
    DataConnectionInvoke {
        app_id: String,
        tool_name: String,
        #[serde(default)]
        arguments: serde_json::Value,
        #[serde(default)]
        workspace_id: Option<String>,
    },
    // --- Phase 2C Contracts (Workflows, DAG Engine, Remote Runner & AI Decision Nodes) ---
    WorkflowList {
        #[serde(default)]
        workspace_id: Option<String>,
    },
    WorkflowGet {
        workflow_id: String,
        #[serde(default)]
        workspace_id: Option<String>,
    },
    WorkflowSave {
        definition: WorkflowDefinition,
    },
    WorkflowDelete {
        workflow_id: String,
        #[serde(default)]
        workspace_id: Option<String>,
    },
    WorkflowInspect {
        workflow_id: String,
        #[serde(default)]
        workspace_id: Option<String>,
    },
    WorkflowTrigger {
        workflow_id: String,
        #[serde(default)]
        workspace_id: Option<String>,
        #[serde(default)]
        inputs: serde_json::Value,
        #[serde(default)]
        trigger_kind: Option<String>,
    },
    WorkflowRunStatus {
        run_id: String,
        #[serde(default)]
        workspace_id: Option<String>,
    },
    WorkflowRunCancel {
        run_id: String,
        #[serde(default)]
        workspace_id: Option<String>,
    },
    WorkflowRunnerDeploy {
        req: WorkflowRunnerDeployReq,
    },
    ByoModelConfigList {
        #[serde(default)]
        workspace_id: Option<String>,
    },
    ByoModelConfigUpsert {
        req: ByoModelConfigUpsertReq,
    },
    // --- Phase 2D Contracts (Tunnel + Caddy, Encrypted S3/WebDAV Backups, Git + Gitea, 2 GiB Org Templates) ---
    TunnelReverseBind {
        req: TunnelReverseBindReq,
    },
    TunnelCaddyDeploy {
        req: TunnelCaddyDeployReq,
    },
    BackupPlanUpsert {
        req: BackupPlanUpsertReq,
    },
    BackupPlanList {
        #[serde(default)]
        workspace_id: Option<String>,
    },
    BackupPlanRun {
        req: BackupPlanRunReq,
    },
    GitRepoOperate {
        req: GitRepoOperateReq,
    },
    GitOrgGiteaDeploy {
        req: GitOrgGiteaDeployReq,
    },
    OrgTemplateSubmit {
        req: OrgTemplateSubmitReq,
    },
    OrgTemplateReview {
        req: OrgTemplateReviewReq,
        /// T02: Explicit review decision (`"approve"` | `"reject"`).
        #[serde(default)]
        decision: Option<String>,
        /// T02: Expected version string from the exact reviewed row.
        #[serde(default)]
        expected_version: Option<String>,
        /// T02: Expected 64-hex SHA-256 digest from the exact reviewed row.
        #[serde(default)]
        expected_sha256: Option<String>,
        /// T03: Explicit opt-in required to widen template visibility scope.
        #[serde(default)]
        allow_scope_escalation: bool,
    },
    OrgTemplatePolicyUpdate {
        workspace_id: String,
        policy: OrgTemplatePolicyDto,
    },
    // --- Phase 3 Batch 2 Contracts (C01/C08 Unified Search, F09 Project Doc Read/List) ---
    /// C01/C08: Unified workspace-scoped object search across projects, apps, containers, templates,
    /// agents, servers, tasks, and workflows (UI/CLI only; strictly never exposed on MCP).
    WorkspaceObjectSearch {
        #[serde(default)]
        workspace_id: Option<String>,
        query: String,
        #[serde(default)]
        types: Option<Vec<String>>,
        #[serde(default)]
        limit: Option<u32>,
    },
    /// F09: Read a project document (`doc` | `requirement` | `knowledge` | `run_manifest`) with its SHA-256 baseline.
    ProjectDocRead {
        doc_kind: String,
        doc_id: String,
    },
    /// F09: List project governance documents with their SHA-256 baselines and updated timestamps.
    ProjectDocList {
        #[serde(default)]
        doc_kind: Option<String>,
    },
    // --- Phase 6.3 Closure Contracts (C-05, O-01) ---
    TunnelReverseUnbind {
        #[serde(default)]
        workspace_id: Option<String>,
        route_id: String,
    },
    DataConnectionTest {
        #[serde(default)]
        workspace_id: Option<String>,
        connection_id: String,
    },
    FadeAppShortcutLaunch {
        workspace_id: String,
        app_id: String,
    },
    ProjectResourceBindingsGet {
        #[serde(default)]
        project_dir: Option<String>,
    },
    ProjectResourceBindingsSave {
        bindings: ProjectResourceBindingsDto,
    },
    OrgTemplateMaterialize {
        req: OrgTemplateMaterializeReq,
    },
}

fn default_docker_assist_action() -> String {
    "oss_default".to_string()
}

fn default_auto_preset() -> String {
    "auto".to_string()
}

/// Idempotency classification for runtime operation deduplication (`A-01` / `A-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IdempotencyMode {
    PureRead,
    IdempotentWithKey,
    NonIdempotent,
}

/// Client invocation surfaces supported by a command (`A-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CommandSurface {
    Ui,
    Cli,
    Mcp,
}

pub const SURFACES_UI_ONLY: &[CommandSurface] = &[CommandSurface::Ui];
pub const SURFACES_CLI_ONLY: &[CommandSurface] = &[CommandSurface::Cli];
pub const SURFACES_UI_CLI: &[CommandSurface] = &[CommandSurface::Ui, CommandSurface::Cli];
pub const SURFACES_UI_CLI_MCP: &[CommandSurface] =
    &[CommandSurface::Ui, CommandSurface::Cli, CommandSurface::Mcp];

/// Static descriptor for exhaustive L0-L3 security and contract audits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandDescriptor {
    pub command_id: &'static str,
    pub permission: PermissionLevel,
    pub mcp_tool_name: Option<&'static str>,
    pub input_schema_id: &'static str,
    pub output_schema_id: &'static str,
    pub idempotency_mode: IdempotencyMode,
    pub cancellable: bool,
    pub supported_surfaces: &'static [CommandSurface],
}

/// Serializable / `tauri-specta` TypeScript DTO view of `CommandDescriptor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CommandDescriptorDto {
    pub command_id: String,
    pub permission: PermissionLevel,
    pub mcp_tool_name: Option<String>,
    pub input_schema_id: String,
    pub output_schema_id: String,
    pub idempotency_mode: IdempotencyMode,
    pub cancellable: bool,
    pub supported_surfaces: Vec<CommandSurface>,
}

impl From<&CommandDescriptor> for CommandDescriptorDto {
    fn from(d: &CommandDescriptor) -> Self {
        Self {
            command_id: d.command_id.to_string(),
            permission: d.permission,
            mcp_tool_name: d.mcp_tool_name.map(str::to_string),
            input_schema_id: d.input_schema_id.to_string(),
            output_schema_id: d.output_schema_id.to_string(),
            idempotency_mode: d.idempotency_mode,
            cancellable: d.cancellable,
            supported_surfaces: d.supported_surfaces.to_vec(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
const fn desc(
    command_id: &'static str,
    permission: PermissionLevel,
    mcp_tool_name: Option<&'static str>,
    input_schema_id: &'static str,
    output_schema_id: &'static str,
    idempotency_mode: IdempotencyMode,
    cancellable: bool,
    supported_surfaces: &'static [CommandSurface],
) -> CommandDescriptor {
    CommandDescriptor {
        command_id,
        permission,
        mcp_tool_name,
        input_schema_id,
        output_schema_id,
        idempotency_mode,
        cancellable,
        supported_surfaces,
    }
}

const DESC_HW_DOCTOR: CommandDescriptor = desc("hw.doctor", PermissionLevel::L0Read, None, "wpmmcc.cmd.hw_doctor.v2", "wpmmcc.res.hardware_report.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_MIRROR_RACE: CommandDescriptor = desc("runtime.mirror_race", PermissionLevel::L0Read, None, "wpmmcc.cmd.mirror_race.v2", "wpmmcc.res.mirror_race.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_AGENT_SCAN: CommandDescriptor = desc("adapter.scan", PermissionLevel::L0Read, None, "wpmmcc.cmd.agent_scan.v2", "wpmmcc.res.agent_adapter_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_AGENT_INSTALL: CommandDescriptor = desc("adapter.install", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.agent_install.v2", "wpmmcc.res.agent_adapter.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_AGENT_UNINSTALL: CommandDescriptor = desc("adapter.uninstall", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.agent_uninstall.v2", "wpmmcc.res.agent_adapter.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_PROJECT_INIT: CommandDescriptor = desc("project.init", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.project_init.v2", "wpmmcc.res.project.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_PROJECT_GIT_REMOTE_GET: CommandDescriptor = desc("project.git_remote.get", PermissionLevel::L0Read, None, "wpmmcc.cmd.project_git_remote_get.v2", "wpmmcc.res.git_remote.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_PROJECT_GIT_REMOTE_SET: CommandDescriptor = desc("project.git_remote.set", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.project_git_remote_set.v2", "wpmmcc.res.git_remote.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);
const DESC_PROJECT_GIT_IDENTITY_GET: CommandDescriptor = desc("project.git_identity.get", PermissionLevel::L0Read, None, "wpmmcc.cmd.project_git_identity_get.v2", "wpmmcc.res.project_git_identity.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_PROJECT_GIT_IDENTITY_SET: CommandDescriptor = desc("project.git_identity.set", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.project_git_identity_set.v2", "wpmmcc.res.project_git_identity.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_PROJECT_ORPHAN_VOLUMES_LIST: CommandDescriptor = desc("project.orphan_volumes.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.project_orphan_volumes_list.v2", "wpmmcc.res.orphan_volumes.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_PROJECT_ORPHAN_VOLUME_CLEAR: CommandDescriptor = desc("project.orphan_volumes.clear", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.project_orphan_volumes_clear.v2", "wpmmcc.res.orphan_volumes.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);

fn default_origin_remote() -> String {
    "origin".to_string()
}
const DESC_BRIEF_GET: CommandDescriptor = desc("brief.get", PermissionLevel::L0Read, Some("get_project_brief"), "wpmmcc.cmd.brief_get.v2", "wpmmcc.res.project_brief.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI_MCP);
const DESC_SPEC_GET: CommandDescriptor = desc("spec.get", PermissionLevel::L0Read, Some("manage_spec"), "wpmmcc.cmd.spec_get.v2", "wpmmcc.res.spec_document.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI_MCP);
const DESC_SPEC_PROPOSE: CommandDescriptor = desc("spec.propose", PermissionLevel::L1LocalSoftWrite, Some("manage_spec"), "wpmmcc.cmd.spec_propose.v2", "wpmmcc.res.spec_document.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI_MCP);
const DESC_SPEC_FREEZE: CommandDescriptor = desc("spec.freeze", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.spec_freeze.v2", "wpmmcc.res.spec_document.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_DECISION_LIST: CommandDescriptor = desc("decision.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.decision_list.v2", "wpmmcc.res.decision_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_DECISION_CREATE: CommandDescriptor = desc("decision.create", PermissionLevel::L1LocalSoftWrite, Some("request_user_decision"), "wpmmcc.cmd.decision_create.v2", "wpmmcc.res.decision_card.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI_MCP);
const DESC_DECISION_RESOLVE: CommandDescriptor = desc("decision.resolve", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.decision_resolve.v2", "wpmmcc.res.decision_card.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_ENV_CONTROL: CommandDescriptor = desc("env.control", PermissionLevel::L2ControlledEnv, Some("env_control"), "wpmmcc.cmd.env_control.v2", "wpmmcc.res.env_status.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI_MCP);
const DESC_BOARD_LIST: CommandDescriptor = desc("board.list", PermissionLevel::L0Read, Some("update_board_card"), "wpmmcc.cmd.board_list.v2", "wpmmcc.res.board_card_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI_MCP);
const DESC_BOARD_UPSERT: CommandDescriptor = desc("board.upsert", PermissionLevel::L1LocalSoftWrite, Some("update_board_card"), "wpmmcc.cmd.board_upsert.v2", "wpmmcc.res.board_card.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI_MCP);
const DESC_BOARD_COMPLETE: CommandDescriptor = desc("board.complete", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.board_complete.v2", "wpmmcc.res.board_card.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_TEST_SUBMIT: CommandDescriptor = desc("test.submit", PermissionLevel::L1LocalSoftWrite, Some("submit_for_testing"), "wpmmcc.cmd.test_submit.v2", "wpmmcc.res.board_card.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI_MCP);
const DESC_TEST_RUN: CommandDescriptor = desc("test.run", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.test_run.v2", "wpmmcc.res.run_execution.v2", IdempotencyMode::NonIdempotent, true, SURFACES_UI_CLI);
const DESC_ISSUE_LIST: CommandDescriptor = desc("issue.list", PermissionLevel::L0Read, Some("manage_issues"), "wpmmcc.cmd.issue_list.v2", "wpmmcc.res.issue_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI_MCP);
const DESC_ISSUE_CREATE: CommandDescriptor = desc("issue.create", PermissionLevel::L1LocalSoftWrite, Some("manage_issues"), "wpmmcc.cmd.issue_create.v2", "wpmmcc.res.issue_record.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI_MCP);
const DESC_ISSUE_RESOLVE: CommandDescriptor = desc("issue.resolve", PermissionLevel::L1LocalSoftWrite, Some("manage_issues"), "wpmmcc.cmd.issue_resolve.v2", "wpmmcc.res.issue_record.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI_MCP);
const DESC_ISSUE_VERIFY: CommandDescriptor = desc("issue.verify", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.issue_verify.v2", "wpmmcc.res.issue_record.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_ASSET_UPSERT: CommandDescriptor = desc("asset.upsert", PermissionLevel::L1LocalSoftWrite, Some("sync_project_assets"), "wpmmcc.cmd.asset_upsert.v2", "wpmmcc.res.asset_upsert.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI_MCP);
const DESC_SECRET_SET: CommandDescriptor = desc("secret.set", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.secret_set.v2", "wpmmcc.res.secret_key_status.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_VCS_CHECKPOINT_STATUS: CommandDescriptor = desc("vcs.checkpoint.status", PermissionLevel::L0Read, Some("vcs_checkpoint"), "wpmmcc.cmd.vcs_checkpoint_status.v2", "wpmmcc.res.vcs_checkpoint_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI_MCP);
const DESC_VCS_CHECKPOINT_CREATE: CommandDescriptor = desc("vcs.checkpoint.create", PermissionLevel::L1LocalSoftWrite, Some("vcs_checkpoint"), "wpmmcc.cmd.vcs_checkpoint_create.v2", "wpmmcc.res.vcs_checkpoint.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI_MCP);
const DESC_VCS_CHECKPOINT_RESTORE: CommandDescriptor = desc("vcs.checkpoint.restore", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.vcs_checkpoint_restore.v2", "wpmmcc.res.checkpoint_restore.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_RELEASE_PREFLIGHT: CommandDescriptor = desc("release.preflight", PermissionLevel::L0Read, None, "wpmmcc.cmd.release_preflight.v2", "wpmmcc.res.release_preflight.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_RELEASE_PREPARE: CommandDescriptor = desc("release.prepare", PermissionLevel::L2ControlledEnv, Some("prepare_release_artifacts"), "wpmmcc.cmd.release_prepare.v2", "wpmmcc.res.release_prepare.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI_MCP);
const DESC_RELEASE_EXPORT: CommandDescriptor = desc("release.export", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.release_export.v2", "wpmmcc.res.release_export.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);
const DESC_DEPLOY_HISTORY_LIST: CommandDescriptor = desc("deploy.history.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.deploy_history_list.v2", "wpmmcc.res.deploy_history.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_PROJECT_DELETE: CommandDescriptor = desc("project.delete", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.project_delete.v2", "wpmmcc.res.project_delete.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_PROJECT_LIST: CommandDescriptor = desc("project.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.project_list.v2", "wpmmcc.res.indexed_project_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_PROJECT_REINDEX: CommandDescriptor = desc("project.reindex", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.project_reindex.v2", "wpmmcc.res.indexed_project.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_PROJECT_SEARCH: CommandDescriptor = desc("project.search", PermissionLevel::L0Read, None, "wpmmcc.cmd.project_search.v2", "wpmmcc.res.search_hit_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_CHANGE_DELTA_LIST: CommandDescriptor = desc("change.delta.list", PermissionLevel::L0Read, Some("manage_spec"), "wpmmcc.cmd.change_delta_list.v2", "wpmmcc.res.change_delta_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI_MCP);
const DESC_CHANGE_DELTA_CREATE: CommandDescriptor = desc("change.delta.create", PermissionLevel::L1LocalSoftWrite, Some("manage_spec"), "wpmmcc.cmd.change_delta_create.v2", "wpmmcc.res.change_delta.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI_MCP);
const DESC_SECRET_LIST_KEYS: CommandDescriptor = desc("secret.list_keys", PermissionLevel::L0Read, Some("get_project_brief"), "wpmmcc.cmd.secret_list_keys.v2", "wpmmcc.res.secret_key_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI_MCP);
const DESC_TEMPLATE_PACK: CommandDescriptor = desc("template.pack", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.template_pack.v2", "wpmmcc.res.template_manifest.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_TEMPLATE_PREVIEW: CommandDescriptor = desc("template.preview", PermissionLevel::L0Read, None, "wpmmcc.cmd.template_preview.v2", "wpmmcc.res.template_preview.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_TEMPLATE_IMPORT: CommandDescriptor = desc("template.import", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.template_import.v2", "wpmmcc.res.template_import.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);
const DESC_TEMPLATE_UPGRADE: CommandDescriptor = desc("template.upgrade", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.template_upgrade.v2", "wpmmcc.res.template_upgrade.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);
const DESC_TEMPLATE_UPGRADE_WITH_MIGRATIONS: CommandDescriptor = desc("template.upgrade_with_migrations", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.template_upgrade_with_migrations.v2", "wpmmcc.res.template_upgrade.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);
const DESC_TEMPLATE_ADOPT: CommandDescriptor = desc("template.adopt", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.template_adopt.v2", "wpmmcc.res.template_upgrade.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);
const DESC_TEMPLATE_VALIDATE: CommandDescriptor = desc("template.validate", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.template_validate.v2", "wpmmcc.res.template_validate.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_GITHUB_SOFT_SCAN: CommandDescriptor = desc("github.soft_scan", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.github_soft_scan.v2", "wpmmcc.res.detection_report.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_CLOUD_SESSION_STATUS: CommandDescriptor = desc("cloud.session.status", PermissionLevel::L0Read, None, "wpmmcc.cmd.cloud_session_status.v2", "wpmmcc.res.cloud_session.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_CLOUD_LOGIN: CommandDescriptor = desc("cloud.login", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.cloud_login.v2", "wpmmcc.res.cloud_session.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_CLOUD_LOGOUT: CommandDescriptor = desc("cloud.logout", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.cloud_logout.v2", "wpmmcc.res.cloud_session.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_P2P_IDENTITY: CommandDescriptor = desc("p2p.identity", PermissionLevel::L0Read, None, "wpmmcc.cmd.p2p_identity.v2", "wpmmcc.res.p2p_identity.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_P2P_SYNC_PACK: CommandDescriptor = desc("p2p.sync.pack", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.p2p_sync_pack.v2", "wpmmcc.res.sync_pack.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_P2P_SYNC_APPLY: CommandDescriptor = desc("p2p.sync.apply", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.p2p_sync_apply.v2", "wpmmcc.res.sync_apply.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_P2P_SYNC_DIFF: CommandDescriptor = desc("p2p.sync.diff", PermissionLevel::L0Read, None, "wpmmcc.cmd.p2p_sync_diff.v2", "wpmmcc.res.sync_diff.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_P2P_ASSIST_PROPOSE: CommandDescriptor = desc("p2p.assist.propose", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.p2p_assist_propose.v2", "wpmmcc.res.assist_approval.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_P2P_ASSIST_APPROVE: CommandDescriptor = desc("p2p.assist.approve", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.p2p_assist_approve.v2", "wpmmcc.res.assist_approval.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_HW_STORAGE_MIGRATE: CommandDescriptor = desc("hw.storage.migrate", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.hw_storage_migrate.v2", "wpmmcc.res.storage_migration.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_HW_WSL_ASSIST: CommandDescriptor = desc("hw.wsl.assist", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.hw_wsl_assist.v2", "wpmmcc.res.wsl_assist.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_RUNTIME_CATALOG_LIST: CommandDescriptor = desc("runtime.catalog.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.runtime_catalog_list.v2", "wpmmcc.res.runtime_catalog.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_RUNTIME_INSTALL: CommandDescriptor = desc("runtime.install", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.runtime_install.v2", "wpmmcc.res.runtime_install.v2", IdempotencyMode::NonIdempotent, true, SURFACES_UI_CLI);
const DESC_TEMPLATE_CATALOG_OFFICIAL: CommandDescriptor = desc("template.catalog.official", PermissionLevel::L0Read, None, "wpmmcc.cmd.template_catalog_official.v2", "wpmmcc.res.official_template_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_TEMPLATE_INSTANTIATE_OFFICIAL: CommandDescriptor = desc("template.instantiate.official", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.template_instantiate_official.v2", "wpmmcc.res.template_import.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_TEMPLATE_DEMO_RUN: CommandDescriptor = desc("template.demo.run", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.template_demo_run.v2", "wpmmcc.res.template_demo_run.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_TEMPLATE_DEMO_LIST: CommandDescriptor = desc("template.demo.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.template_demo_list.v2", "wpmmcc.res.template_demo_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_TEMPLATE_DEMO_STOP: CommandDescriptor = desc("template.demo.stop", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.template_demo_stop.v2", "wpmmcc.res.template_demo_stop.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_TEMPLATE_DEMO_PROMOTE: CommandDescriptor = desc("template.demo.promote", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.template_demo_promote.v2", "wpmmcc.res.template_demo_promote.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_ENV_CONTRAST_BUILD: CommandDescriptor = desc("env.contrast.build", PermissionLevel::L0Read, None, "wpmmcc.cmd.env_contrast_build.v2", "wpmmcc.res.env_contrast_report.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_ENV_MANAGED_BIND: CommandDescriptor = desc("env.managed.bind", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.env_managed_bind.v2", "wpmmcc.res.managed_env_bind.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_ENV_MANAGED_UNBIND: CommandDescriptor = desc("env.managed.unbind", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.env_managed_unbind.v2", "wpmmcc.res.managed_env_unbind.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_PROJECT_RESOURCES_LIST: CommandDescriptor = desc("project.resources.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.project_resources_list.v2", "wpmmcc.res.associated_resources.v2", IdempotencyMode::PureRead, false, SURFACES_CLI_ONLY);
const DESC_DIAGNOSTICS_EXPORT: CommandDescriptor = desc("diagnostics.export", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.diagnostics_export.v2", "wpmmcc.res.diagnostic_bundle.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_REGISTRY_REFRESH: CommandDescriptor = desc("registry.refresh", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.registry_refresh.v2", "wpmmcc.res.registry_refresh.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_REGISTRY_SYNC_OFFICIAL: CommandDescriptor = desc("registry.sync_official", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.registry_sync_official.v2", "wpmmcc.res.registry_sync_official.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_MIRROR_PRESET_GET: CommandDescriptor = desc("mirror.preset.get", PermissionLevel::L0Read, None, "wpmmcc.cmd.mirror_preset_get.v2", "wpmmcc.res.mirror_preset.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_MIRROR_PRESET_SET: CommandDescriptor = desc("mirror.preset.set", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.mirror_preset_set.v2", "wpmmcc.res.mirror_preset.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_SETTINGS_PROJECTS_DIR_GET: CommandDescriptor = desc("settings.projects_dir.get", PermissionLevel::L0Read, None, "wpmmcc.cmd.settings_projects_dir_get.v2", "wpmmcc.res.settings_projects_dir.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_SETTINGS_PROJECTS_DIR_SET: CommandDescriptor = desc("settings.projects_dir.set", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.settings_projects_dir_set.v2", "wpmmcc.res.settings_projects_dir.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_MIRROR_ROUTE_STATUS: CommandDescriptor = desc("mirror.route.status", PermissionLevel::L0Read, None, "wpmmcc.cmd.mirror_route_status.v2", "wpmmcc.res.mirror_route_status.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_MIRROR_RESOLVE: CommandDescriptor = desc("mirror.resolve", PermissionLevel::L0Read, None, "wpmmcc.cmd.mirror_resolve.v2", "wpmmcc.res.mirror_resolve.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_MIRROR_COMPAT_CHECK: CommandDescriptor = desc("mirror.compat.check", PermissionLevel::L0Read, None, "wpmmcc.cmd.mirror_compat_check.v2", "wpmmcc.res.mirror_compat_check.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_HW_SERIAL_LIST: CommandDescriptor = desc("hw.serial.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.hw_serial_list.v2", "wpmmcc.res.serial_port_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_HW_SERIAL_READ: CommandDescriptor = desc("hw.serial.read", PermissionLevel::L0Read, None, "wpmmcc.cmd.hw_serial_read.v2", "wpmmcc.res.serial_read.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_BOARD_SYNC_EXTERNAL: CommandDescriptor = desc("board.sync.external", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.board_sync_external.v2", "wpmmcc.res.issue_sync.v2", IdempotencyMode::NonIdempotent, true, SURFACES_UI_CLI);
const DESC_WORKTREE_LIST: CommandDescriptor = desc("worktree.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.worktree_list.v2", "wpmmcc.res.worktree_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_WORKTREE_CREATE: CommandDescriptor = desc("worktree.create", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.worktree_create.v2", "wpmmcc.res.worktree_info.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_WORKTREE_REMOVE: CommandDescriptor = desc("worktree.remove", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.worktree_remove.v2", "wpmmcc.res.worktree_remove.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_CLOUD_TEMPLATES_LIST: CommandDescriptor = desc("cloud.templates.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.cloud_templates_list.v2", "wpmmcc.res.cloud_template_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_CLOUD_TEMPLATE_PREVIEW: CommandDescriptor = desc("cloud.template.preview", PermissionLevel::L0Read, None, "wpmmcc.cmd.cloud_template_preview.v2", "wpmmcc.res.template_preview.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_CLOUD_TEMPLATE_INSTALL: CommandDescriptor = desc("cloud.template.install", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.cloud_template_install.v2", "wpmmcc.res.template_import.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_TEMPLATE_CLOUD_PUBLISH: CommandDescriptor = desc("template.cloud_publish", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.template_cloud_publish.v2", "wpmmcc.res.template_cloud_publish.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_CLOUD_SHARED_PROJECTS_LIST: CommandDescriptor = desc("cloud.shared_projects.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.cloud_shared_projects_list.v2", "wpmmcc.res.cloud_shared_project_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);

const DESC_CLOUD_ORG_LIST: CommandDescriptor = desc("cloud.org.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.cloud_org_list.v2", "wpmmcc.res.cloud_org_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_CLOUD_ORG_CREATE: CommandDescriptor = desc("cloud.org.create", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.cloud_org_create.v2", "wpmmcc.res.cloud_org_create.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_CLOUD_ORG_SKILL_CATALOG: CommandDescriptor = desc("cloud.org.skill.catalog", PermissionLevel::L0Read, None, "wpmmcc.cmd.cloud_org_skill_catalog.v2", "wpmmcc.res.cloud_org_skill_catalog.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_CLOUD_ORG_SKILL_IMPORT: CommandDescriptor = desc("cloud.org.skill.import", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.cloud_org_skill_import.v2", "wpmmcc.res.cloud_org_skill_import.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_CLOUD_ORG_P2P_EXPOSE: CommandDescriptor = desc("cloud.org.p2p.expose", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.cloud_org_p2p_expose.v2", "wpmmcc.res.cloud_org_p2p_expose.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_P2P_NET_PUSH: CommandDescriptor = desc("p2p.net.push", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.p2p_net_push.v2", "wpmmcc.res.cloud_p2p_sync.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);
const DESC_P2P_NET_PULL: CommandDescriptor = desc("p2p.net.pull", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.p2p_net_pull.v2", "wpmmcc.res.cloud_p2p_sync.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);
const DESC_P2P_SYNC_INBOX: CommandDescriptor = desc("p2p.sync.inbox", PermissionLevel::L0Read, None, "wpmmcc.cmd.p2p_sync_inbox.v2", "wpmmcc.res.p2p_inbox.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_BOARD_CHECKLIST_TOGGLE: CommandDescriptor = desc("board.checklist.toggle", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.board_checklist_toggle.v2", "wpmmcc.res.board_card.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_AUDIT_LOG_LIST: CommandDescriptor = desc("audit.log.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.audit_log_list.v2", "wpmmcc.res.audit_log_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_ISSUE_CLAIM: CommandDescriptor = desc("issue.claim", PermissionLevel::L1LocalSoftWrite, Some("manage_issues"), "wpmmcc.cmd.issue_claim.v2", "wpmmcc.res.issue_record.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI_MCP);
const DESC_BOARD_RELEASE_LEASE: CommandDescriptor = desc("board.release_lease", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.board_release_lease.v2", "wpmmcc.res.board_card.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_AGENT_RUN_LIST: CommandDescriptor = desc("agent.run.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.agent_run_list.v2", "wpmmcc.res.agent_run_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_TEMPLATE_TRUST_RESET: CommandDescriptor = desc("template.trust.reset", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.template_trust_reset.v2", "wpmmcc.res.template_trust_reset.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_MANAGE_OPERATION: CommandDescriptor = desc("operation.manage", PermissionLevel::L2ControlledEnv, Some("manage_operation"), "wpmmcc.cmd.operation_manage.v2", "wpmmcc.res.operation_record.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI_MCP);
const DESC_CLOUD_AUTH_EXCHANGE_CODE: CommandDescriptor = desc("cloud.auth.exchange", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.cloud_auth_exchange.v2", "wpmmcc.res.cloud_session.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_CLOUD_INVITATION_LIST: CommandDescriptor = desc("cloud.invitation.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.cloud_invitation_list.v2", "wpmmcc.res.cloud_invitation_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_CLOUD_INVITATION_RESPOND: CommandDescriptor = desc("cloud.invitation.respond", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.cloud_invitation_respond.v2", "wpmmcc.res.cloud_invitation_respond.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_CLOUD_SHARED_PROJECT_INVITE: CommandDescriptor = desc("cloud.shared_project.invite", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.cloud_shared_project_invite.v2", "wpmmcc.res.cloud_shared_project_invite.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_PROJECT_SET_EXEC_TRUSTED: CommandDescriptor = desc("project.trust.set", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.project_trust_set.v2", "wpmmcc.res.indexed_project.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_CHECKPOINT_RESTORE_PREVIEW: CommandDescriptor = desc("vcs.checkpoint.restore_preview", PermissionLevel::L0Read, None, "wpmmcc.cmd.vcs_checkpoint_restore_preview.v2", "wpmmcc.res.checkpoint_restore_preview.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_RUNNING_SERVICES_LIST: CommandDescriptor = desc("env.services.running", PermissionLevel::L0Read, None, "wpmmcc.cmd.env_services_running.v2", "wpmmcc.res.running_services.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_RUNNING_SERVICES_STOP_ALL: CommandDescriptor = desc("env.services.stop_all", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.env_services_stop_all.v2", "wpmmcc.res.running_services_stop_all.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_ADAPTER_PREVIEW: CommandDescriptor = desc("agent.adapter.preview", PermissionLevel::L0Read, None, "wpmmcc.cmd.agent_adapter_preview.v2", "wpmmcc.res.adapter_change_preview.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_RELEASE_EXPORT_MANIFEST: CommandDescriptor = desc("release.export.manifest", PermissionLevel::L0Read, None, "wpmmcc.cmd.release_export_manifest.v2", "wpmmcc.res.release_export_manifest.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_SCHEMAS_EXPORT: CommandDescriptor = desc("schemas.export", PermissionLevel::L0Read, None, "wpmmcc.cmd.schemas_export.v2", "wpmmcc.res.schemas_export.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_HW_DOCKER_ASSIST: CommandDescriptor = desc("hw.docker.assist", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.hw_docker_assist.v2", "wpmmcc.res.docker_assist.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_CONTAINER_CAPABILITIES_LIST: CommandDescriptor = desc("container.capabilities.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.container_capabilities_list.v2", "wpmmcc.res.container_capabilities_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_CONTAINER_RULES_SYNTHESIZE: CommandDescriptor = desc("container.rules.synthesize", PermissionLevel::L0Read, None, "wpmmcc.cmd.container_rules_synthesize.v2", "wpmmcc.res.container_rules_synthesize.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_PROJECT_SMART_INIT: CommandDescriptor = desc("project.smart_init", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.project_smart_init.v2", "wpmmcc.res.project_init.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_TEMPLATE_SMART_CONFIGURE: CommandDescriptor = desc("template.smart_configure", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.template_smart_configure.v2", "wpmmcc.res.template_smart_configure.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_HW_SETUP_CHECK: CommandDescriptor = desc("hw.setup_check", PermissionLevel::L0Read, None, "wpmmcc.cmd.hw_setup_check.v2", "wpmmcc.res.setup_check.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_HOST_PROFILE_GET: CommandDescriptor = desc("host.profile.get", PermissionLevel::L0Read, None, "wpmmcc.cmd.host_profile_get.v2", "wpmmcc.res.host_profile.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_HOST_FIT_POLICY_GET: CommandDescriptor = desc("host.fit.policy.get", PermissionLevel::L0Read, None, "wpmmcc.cmd.host_fit_policy_get.v2", "wpmmcc.res.fit_policy.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_HOST_FIT_POLICY_SET: CommandDescriptor = desc("host.fit.policy.set", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.host_fit_policy_set.v2", "wpmmcc.res.fit_policy.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_HOST_FIT_EVALUATE: CommandDescriptor = desc("host.fit.evaluate", PermissionLevel::L0Read, None, "wpmmcc.cmd.host_fit_evaluate.v2", "wpmmcc.res.fit_decision.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_SKILL_CATALOG: CommandDescriptor = desc("skill.catalog", PermissionLevel::L0Read, None, "wpmmcc.cmd.skill_catalog.v2", "wpmmcc.res.skill_catalog.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_SKILL_IMPORT: CommandDescriptor = desc("skill.import", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.skill_import.v2", "wpmmcc.res.skill_import.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_CONTAINER_IMAGES_LIST: CommandDescriptor = desc("container.images.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.container_images_list.v2", "wpmmcc.res.container_images_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_CONTAINER_IMAGES_PRUNE: CommandDescriptor = desc("container.images.prune", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.container_images_prune.v2", "wpmmcc.res.container_images_prune.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_P2P_ENV_CHECK: CommandDescriptor = desc("p2p.env_check", PermissionLevel::L0Read, None, "wpmmcc.cmd.p2p_env_check.v2", "wpmmcc.res.p2p_env_check.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_REMOTE_TARGET_LIST: CommandDescriptor = desc("remote.target.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.remote_target_list.v2", "wpmmcc.res.remote_target_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_REMOTE_TARGET_UPSERT: CommandDescriptor = desc("remote.target.upsert", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.remote_target_upsert.v2", "wpmmcc.res.remote_target_summary.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_REMOTE_TARGET_REMOVE: CommandDescriptor = desc("remote.target.remove", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.remote_target_remove.v2", "wpmmcc.res.remote_target_remove.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_REMOTE_PLAN_GET: CommandDescriptor = desc("remote.plan.get", PermissionLevel::L0Read, None, "wpmmcc.cmd.remote_plan_get.v2", "wpmmcc.res.remote_plan.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_REMOTE_PLAN_DIFF: CommandDescriptor = desc("remote.plan.diff", PermissionLevel::L0Read, None, "wpmmcc.cmd.remote_plan_diff.v2", "wpmmcc.res.remote_probe.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_REMOTE_PLAN_PROPOSE: CommandDescriptor = desc("remote.plan.propose", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.remote_plan_propose.v2", "wpmmcc.res.remote_plan_proposal.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_REMOTE_PLAN_APPLY: CommandDescriptor = desc("remote.plan.apply", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.remote_plan_apply.v2", "wpmmcc.res.remote_plan.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_REMOTE_PROBE: CommandDescriptor = desc("remote.probe", PermissionLevel::L0Read, None, "wpmmcc.cmd.remote_probe.v2", "wpmmcc.res.remote_probe.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_REMOTE_DEPLOY: CommandDescriptor = desc("remote.deploy", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.remote_deploy.v2", "wpmmcc.res.remote_deploy.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);
const DESC_REMOTE_ROLLBACK: CommandDescriptor = desc("remote.rollback", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.remote_rollback.v2", "wpmmcc.res.remote_deploy.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_REMOTE_LOGS: CommandDescriptor = desc("remote.logs", PermissionLevel::L0Read, None, "wpmmcc.cmd.remote_logs.v2", "wpmmcc.res.remote_logs.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_REMOTE_LEASE_GRANT: CommandDescriptor = desc("remote.lease.grant", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.remote_lease_grant.v2", "wpmmcc.res.remote_staging_lease.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_ONLY);
const DESC_REMOTE_LEASE_REVOKE: CommandDescriptor = desc("remote.lease.revoke", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.remote_lease_revoke.v2", "wpmmcc.res.remote_staging_lease_revoke.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);

const DESC_SERVER_LIST: CommandDescriptor = desc("server.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.server_list.v2", "wpmmcc.res.server_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_SERVER_UPSERT: CommandDescriptor = desc("server.upsert", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.server_upsert.v2", "wpmmcc.res.server.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_SERVER_PROBE: CommandDescriptor = desc("server.probe", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.server_probe.v2", "wpmmcc.res.server.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_SERVER_REMOVE: CommandDescriptor = desc("server.remove", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.server_remove.v2", "wpmmcc.res.server_remove.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_CONTAINER_PRESETS_LIST: CommandDescriptor = desc("container.presets.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.container_presets.v2", "wpmmcc.res.container_presets.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_CONTAINER_LIST: CommandDescriptor = desc("container.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.container_list.v2", "wpmmcc.res.container_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_CONTAINER_CREATE: CommandDescriptor = desc("container.create", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.container_create.v2", "wpmmcc.res.container.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_CONTAINER_ACTION: CommandDescriptor = desc("container.action", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.container_action.v2", "wpmmcc.res.container.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_OSS_CATALOG_SEARCH: CommandDescriptor = desc("oss.catalog.search", PermissionLevel::L0Read, None, "wpmmcc.cmd.oss_catalog_search.v2", "wpmmcc.res.oss_catalog_page.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_OSS_REPO_PROBE: CommandDescriptor = desc("oss.repo.probe", PermissionLevel::L0Read, None, "wpmmcc.cmd.oss_repo_probe.v2", "wpmmcc.res.oss_probe_report.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_OSS_REPO_INSTALL: CommandDescriptor = desc("oss.repo.install", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.oss_repo_install.v2", "wpmmcc.res.oss_repo_install.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_TEMPLATE_TASK_LIST: CommandDescriptor = desc("template.task.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.template_task_list.v2", "wpmmcc.res.template_task_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_TEMPLATE_TASK_UPSERT: CommandDescriptor = desc("template.task.upsert", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.template_task_upsert.v2", "wpmmcc.res.template_task.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_SKILL_CATALOG_SEARCH: CommandDescriptor = desc("skill.catalog.search", PermissionLevel::L0Read, None, "wpmmcc.cmd.skill_catalog_search.v2", "wpmmcc.res.skill_catalog_page.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_SKILL_VERIFY_MOUNT: CommandDescriptor = desc("skill.verify_mount", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.skill_verify_mount.v2", "wpmmcc.res.skill_gate_verdict.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_SKILL_UPGRADE: CommandDescriptor = desc("skill.upgrade", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.skill_upgrade.v2", "wpmmcc.res.skill_gate_verdict.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_SKILL_UNINSTALL: CommandDescriptor = desc("skill.uninstall", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.skill_uninstall.v2", "wpmmcc.res.skill_uninstall.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_PROJECT_TEMPLATE_EXPORT: CommandDescriptor = desc("project.template.export", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.project_template_export.v2", "wpmmcc.res.project_template_export.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_PROJECT_TEMPLATE_RESTORE: CommandDescriptor = desc("project.template.restore", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.project_template_restore.v2", "wpmmcc.res.project_template_restore.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_ADE_TASK_LIST: CommandDescriptor = desc("ade.task.list", PermissionLevel::L0Read, Some("ade_task_list"), "wpmmcc.cmd.ade_task_list.v2", "wpmmcc.res.ade_task_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI_MCP);
const DESC_ADE_TASK_ASSIGN: CommandDescriptor = desc("ade.task.assign", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.ade_task_assign.v2", "wpmmcc.res.ade_task_assign.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_AGENT_TOOLS_PROBE: CommandDescriptor = desc("agent.tools.probe", PermissionLevel::L0Read, None, "wpmmcc.cmd.agent_tools_probe.v2", "wpmmcc.res.agent_tools_probe.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_AGENT_CONFIG_GET: CommandDescriptor = desc("agent.config.get", PermissionLevel::L0Read, None, "wpmmcc.cmd.agent_config_get.v2", "wpmmcc.res.agent_config_get.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_AGENT_CONFIG_SAVE: CommandDescriptor = desc("agent.config.save", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.agent_config_save.v2", "wpmmcc.res.agent_config_save.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_INTEGRATIONS_GET: CommandDescriptor = desc("settings.integrations.get", PermissionLevel::L0Read, None, "wpmmcc.cmd.integrations_get.v2", "wpmmcc.res.integrations_get.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_INTEGRATIONS_SAVE: CommandDescriptor = desc("settings.integrations.save", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.integrations_save.v2", "wpmmcc.res.integrations_save.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_TUNNEL_ROUTE_BIND: CommandDescriptor = desc("tunnel.route.bind", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.tunnel_route_bind.v2", "wpmmcc.res.tunnel_route.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_TUNNEL_ROUTE_LIST: CommandDescriptor = desc("tunnel.route.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.tunnel_route_list.v2", "wpmmcc.res.tunnel_route_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_BACKUP_CREATE: CommandDescriptor = desc("backup.create", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.backup_create.v2", "wpmmcc.res.backup_create.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_BACKUP_LIST: CommandDescriptor = desc("backup.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.backup_list.v2", "wpmmcc.res.backup_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_TEMPLATE_TASK_EXECUTE: CommandDescriptor = desc("template.task.execute", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.template_task_execute.v2", "wpmmcc.res.template_task_execute.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_ADE_TASK_EXECUTE: CommandDescriptor = desc("ade.task.execute", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.ade_task_execute.v2", "wpmmcc.res.ade_task_execute.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_ADE_TASK_REVIEW: CommandDescriptor = desc("ade.task.review", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.ade_task_review.v2", "wpmmcc.res.ade_task_review.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_MOCK_SERVICES_CONTROL: CommandDescriptor = desc("mock.services.control", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.mock_services_control.v2", "wpmmcc.res.mock_services_status.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_INTEGRATIONS_VERIFY: CommandDescriptor = desc("settings.integrations.verify", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.integrations_verify.v2", "wpmmcc.res.integrations_verify.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_BACKUP_RESTORE: CommandDescriptor = desc("backup.restore", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.backup_restore.v2", "wpmmcc.res.backup_restore.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_FADE_WORKSPACE_LIST: CommandDescriptor = desc("fade.workspace.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.fade_workspace_list.v2", "wpmmcc.res.fade_workspace_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_FADE_WORKSPACE_PROBE_ORG_INFO: CommandDescriptor = desc("fade.workspace.probe_org_info", PermissionLevel::L0Read, None, "wpmmcc.cmd.fade_workspace_probe_org_info.v2", "wpmmcc.res.fade_org_info.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_FADE_WORKSPACE_CONNECT_ORG: CommandDescriptor = desc("fade.workspace.connect_org", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.fade_workspace_connect_org.v2", "wpmmcc.res.fade_workspace.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_FADE_WORKSPACE_ACCEPT_INVITE_AND_CONNECT: CommandDescriptor = desc("fade.workspace.accept_invite_and_connect", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.fade_workspace_accept_invite_and_connect.v2", "wpmmcc.res.fade_workspace.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_FADE_WORKSPACE_SWITCH: CommandDescriptor = desc("fade.workspace.switch", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.fade_workspace_switch.v2", "wpmmcc.res.fade_workspace.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_FADE_WORKSPACE_DISCONNECT: CommandDescriptor = desc("fade.workspace.disconnect", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.fade_workspace_disconnect.v2", "wpmmcc.res.fade_workspace.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_FADE_REVOCATION_SYNC: CommandDescriptor = desc("fade.revocation.sync", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.fade_revocation_sync.v2", "wpmmcc.res.fade_revocation_sync.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_FADE_LEGACY_MIGRATE: CommandDescriptor = desc("fade.workspace.migrate_legacy", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.fade_legacy_migrate.v2", "wpmmcc.res.fade_legacy_migrate.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_FADE_APP_LIST: CommandDescriptor = desc("fade.app.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.fade_app_list.v2", "wpmmcc.res.fade_app_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_FADE_APP_INSTALL_DIRECT: CommandDescriptor = desc("fade.app.install_direct", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.fade_app_install_direct.v2", "wpmmcc.res.fade_app_install_direct.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_FADE_PROJECT_PUBLISH_RELEASE: CommandDescriptor = desc("fade.project.publish_release", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.fade_project_publish_release.v2", "wpmmcc.res.fade_release.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_FADE_APP_DEPLOY_MANAGE: CommandDescriptor = desc("fade.app.deploy_manage", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.fade_app_deploy_manage.v2", "wpmmcc.res.fade_app_deploy_manage.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_FADE_APP_CONVERT_TO_PROJECT: CommandDescriptor = desc("fade.app.convert_to_project", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.fade_app_convert_to_project.v2", "wpmmcc.res.fade_project.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_FADE_TEMPLATE_CATALOG_QUERY: CommandDescriptor = desc("fade.template.catalog", PermissionLevel::L0Read, None, "wpmmcc.cmd.fade_template_catalog.v2", "wpmmcc.res.fade_template_catalog.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_FADE_ORG_TEMPLATE_MANAGE: CommandDescriptor = desc("fade.template.org_manage", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.fade_org_template_manage.v2", "wpmmcc.res.fade_org_template.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_FADE_TASK_QUEUE_LIST: CommandDescriptor = desc("fade.task.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.fade_task_list.v2", "wpmmcc.res.fade_task_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_FADE_TASK_QUEUE_MANAGE: CommandDescriptor = desc("fade.task.manage", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.fade_task_manage.v2", "wpmmcc.res.fade_task.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);
const DESC_FADE_PROJECT_EXPORT_GUARD: CommandDescriptor = desc("fade.project.export", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.fade_project_export.v2", "wpmmcc.res.fade_project_export.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_FADE_APP_REGISTER_TYPED: CommandDescriptor = desc("fade.app.register_typed", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.fade_app_register_typed.v2", "wpmmcc.res.fade_application.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_VAULT_STATUS: CommandDescriptor = desc("vault.status", PermissionLevel::L0Read, None, "wpmmcc.cmd.vault_status.v2", "wpmmcc.res.vault_status.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_VAULT_UNLOCK: CommandDescriptor = desc("vault.unlock", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.vault_unlock.v2", "wpmmcc.res.vault_status.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_VAULT_LOCK: CommandDescriptor = desc("vault.lock", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.vault_lock.v2", "wpmmcc.res.vault_status.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_VAULT_SET_MASTER_PASSWORD: CommandDescriptor = desc("vault.set_master_password", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.vault_set_master_password.v2", "wpmmcc.res.vault_status.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_ONLY);
const DESC_FADE_TASK_PROJECT_KANBAN_SUMMARY: CommandDescriptor = desc("fade.task.project_kanban_summary", PermissionLevel::L0Read, None, "wpmmcc.cmd.fade_task_project_kanban_summary.v2", "wpmmcc.res.fade_task_project_kanban_summary.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_TASK_AGENT_LAUNCH: CommandDescriptor = desc("task.agent.launch", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.task_agent_launch.v2", "wpmmcc.res.task_agent_launch.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);
const DESC_DEPLOY_CONTINUATION_CONFIRM_APP: CommandDescriptor = desc("deploy.continuation.confirm_app", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.deploy_continuation_confirm_app.v2", "wpmmcc.res.fade_application.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_ONLY);
const DESC_ADE_TASK_CLAIM: CommandDescriptor = desc("ade.task.claim", PermissionLevel::L1LocalSoftWrite, Some("ade_task_claim"), "wpmmcc.cmd.ade_task_claim.v2", "wpmmcc.res.ade_task_assign.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI_MCP);
const DESC_ADE_TASK_PROGRESS: CommandDescriptor = desc("ade.task.progress", PermissionLevel::L1LocalSoftWrite, Some("ade_task_progress"), "wpmmcc.cmd.ade_task_progress.v2", "wpmmcc.res.ade_task_assign.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI_MCP);
const DESC_ADE_TASK_SUBMIT: CommandDescriptor = desc("ade.task.submit", PermissionLevel::L1LocalSoftWrite, Some("ade_task_submit"), "wpmmcc.cmd.ade_task_submit.v2", "wpmmcc.res.ade_task_assign.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI_MCP);
const DESC_DEPLOY_RECIPE_SUBMIT: CommandDescriptor = desc("deploy.recipe.submit", PermissionLevel::L1LocalSoftWrite, Some("deploy_recipe_submit"), "wpmmcc.cmd.deploy_recipe_submit.v2", "wpmmcc.res.deploy_recipe_submit.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI_MCP);
const DESC_DATA_CONNECTION_LIST: CommandDescriptor = desc("data_connection.list", PermissionLevel::L0Read, Some("data_connection_list"), "wpmmcc.cmd.data_connection_list.v2", "wpmmcc.res.data_connection_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI_MCP);
const DESC_CATALOG_INDUSTRY_SOLUTIONS_LIST: CommandDescriptor = desc("catalog.industry_solutions.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.catalog_industry_solutions_list.v2", "wpmmcc.res.industry_solution_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_CATALOG_INDUSTRY_SOLUTIONS_INSTALL: CommandDescriptor = desc("catalog.industry_solutions.install", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.catalog_industry_solutions_install.v2", "wpmmcc.res.industry_solution_install.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);
const DESC_MCP_PLATFORMS_CATALOG_LIST: CommandDescriptor = desc("mcp.platforms.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.mcp_platforms_list.v2", "wpmmcc.res.mcp_platform_catalog_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_DATA_CONNECTION_CONNECT: CommandDescriptor = desc("data_connection.connect", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.data_connection_connect.v2", "wpmmcc.res.fade_application.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_DATA_CONNECTION_GRANT: CommandDescriptor = desc("data_connection.grant", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.data_connection_grant.v2", "wpmmcc.res.data_connection_grant.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_SIMULATION_MODE_GET: CommandDescriptor = desc("simulation_mode.get", PermissionLevel::L0Read, None, "wpmmcc.cmd.simulation_mode_get.v2", "wpmmcc.res.simulation_mode_state.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_SIMULATION_MODE_SET: CommandDescriptor = desc("simulation_mode.set", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.simulation_mode_set.v2", "wpmmcc.res.simulation_mode_state.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_DATA_CONNECTION_INVOKE: CommandDescriptor = desc("data_connection.invoke", PermissionLevel::L2ControlledEnv, Some("data_connection_invoke"), "wpmmcc.cmd.data_connection_invoke.v2", "wpmmcc.res.data_connection_invoke.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI_MCP);
const DESC_WORKFLOW_LIST: CommandDescriptor = desc("workflow.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.workflow_list.v2", "wpmmcc.res.workflow_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_WORKFLOW_GET: CommandDescriptor = desc("workflow.get", PermissionLevel::L0Read, None, "wpmmcc.cmd.workflow_get.v2", "wpmmcc.res.workflow_definition.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_WORKFLOW_SAVE: CommandDescriptor = desc("workflow.save", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.workflow_save.v2", "wpmmcc.res.workflow_definition.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_WORKFLOW_DELETE: CommandDescriptor = desc("workflow.delete", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.workflow_delete.v2", "wpmmcc.res.workflow_delete.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_ONLY);
const DESC_WORKFLOW_INSPECT: CommandDescriptor = desc("workflow.inspect", PermissionLevel::L0Read, Some("workflow_inspect"), "wpmmcc.cmd.workflow_inspect.v2", "wpmmcc.res.workflow_inspect.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI_MCP);
const DESC_WORKFLOW_TRIGGER: CommandDescriptor = desc("workflow.trigger", PermissionLevel::L2ControlledEnv, Some("workflow_trigger"), "wpmmcc.cmd.workflow_trigger.v2", "wpmmcc.res.workflow_run_record.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI_MCP);
const DESC_WORKFLOW_RUN_STATUS: CommandDescriptor = desc("workflow.run.status", PermissionLevel::L0Read, None, "wpmmcc.cmd.workflow_run_status.v2", "wpmmcc.res.workflow_run_record.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_WORKFLOW_RUN_CANCEL: CommandDescriptor = desc("workflow.run.cancel", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.workflow_run_cancel.v2", "wpmmcc.res.workflow_run_record.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_WORKFLOW_RUNNER_DEPLOY: CommandDescriptor = desc("workflow.runner.deploy", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.workflow_runner_deploy.v2", "wpmmcc.res.workflow_runner_deploy.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);
const DESC_BYO_MODEL_CONFIG_LIST: CommandDescriptor = desc("workflow.byo_model.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.byo_model_list.v2", "wpmmcc.res.byo_model_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_BYO_MODEL_CONFIG_UPSERT: CommandDescriptor = desc("workflow.byo_model.upsert", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.byo_model_upsert.v2", "wpmmcc.res.byo_model_config.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_TUNNEL_REVERSE_BIND: CommandDescriptor = desc("tunnel.reverse.bind", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.tunnel_reverse_bind.v2", "wpmmcc.res.tunnel_route_record.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_TUNNEL_CADDY_DEPLOY: CommandDescriptor = desc("tunnel.caddy.deploy", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.tunnel_caddy_deploy.v2", "wpmmcc.res.tunnel_caddy_deploy.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);
const DESC_BACKUP_PLAN_UPSERT: CommandDescriptor = desc("backup.plan.upsert", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.backup_plan_upsert.v2", "wpmmcc.res.backup_plan.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_BACKUP_PLAN_LIST: CommandDescriptor = desc("backup.plan.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.backup_plan_list.v2", "wpmmcc.res.backup_plan_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_BACKUP_PLAN_RUN: CommandDescriptor = desc("backup.plan.run", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.backup_plan_run.v2", "wpmmcc.res.backup_snapshot.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);
const DESC_GIT_REPO_OPERATE: CommandDescriptor = desc("git.repo.operate", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.git_repo_operate.v2", "wpmmcc.res.git_repo_operate.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_GIT_ORG_GITEA_DEPLOY: CommandDescriptor = desc("git.org_gitea.deploy", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.git_org_gitea_deploy.v2", "wpmmcc.res.git_org_gitea_deploy.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);
const DESC_ORG_TEMPLATE_SUBMIT: CommandDescriptor = desc("org.template.submit", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.org_template_submit.v2", "wpmmcc.res.fade_org_template.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);
const DESC_ORG_TEMPLATE_REVIEW: CommandDescriptor = desc("org.template.review", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.org_template_review.v2", "wpmmcc.res.fade_org_template.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_ONLY);
const DESC_ORG_TEMPLATE_POLICY_UPDATE: CommandDescriptor = desc("org.template.policy.update", PermissionLevel::L3HumanOnly, None, "wpmmcc.cmd.org_template_policy_update.v2", "wpmmcc.res.org_template_policy.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_ONLY);
const DESC_WORKSPACE_OBJECT_SEARCH: CommandDescriptor = desc("workspace.object_search", PermissionLevel::L0Read, None, "wpmmcc.cmd.workspace_object_search.v2", "wpmmcc.res.workspace_object_search.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_PROJECT_DOC_READ: CommandDescriptor = desc("project.doc.read", PermissionLevel::L0Read, None, "wpmmcc.cmd.project_doc_read.v2", "wpmmcc.res.project_doc.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_PROJECT_DOC_LIST: CommandDescriptor = desc("project.doc.list", PermissionLevel::L0Read, None, "wpmmcc.cmd.project_doc_list.v2", "wpmmcc.res.project_doc_list.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_TUNNEL_REVERSE_UNBIND: CommandDescriptor = desc("tunnel.reverse.unbind", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.tunnel_reverse_unbind.v2", "wpmmcc.res.tunnel_unbind.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_DATA_CONNECTION_TEST: CommandDescriptor = desc("data_connection.test", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.data_connection_test.v2", "wpmmcc.res.data_connection_test.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_FADE_APP_SHORTCUT_LAUNCH: CommandDescriptor = desc("fade.app.shortcut_launch", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.fade_app_shortcut_launch.v2", "wpmmcc.res.fade_app_shortcut_launch.v2", IdempotencyMode::NonIdempotent, false, SURFACES_UI_CLI);
const DESC_PROJECT_RESOURCE_BINDINGS_GET: CommandDescriptor = desc("project.resource_bindings.get", PermissionLevel::L0Read, None, "wpmmcc.cmd.project_resource_bindings_get.v2", "wpmmcc.res.project_resource_bindings.v2", IdempotencyMode::PureRead, false, SURFACES_UI_CLI);
const DESC_PROJECT_RESOURCE_BINDINGS_SAVE: CommandDescriptor = desc("project.resource_bindings.save", PermissionLevel::L1LocalSoftWrite, None, "wpmmcc.cmd.project_resource_bindings_save.v2", "wpmmcc.res.project_resource_bindings.v2", IdempotencyMode::IdempotentWithKey, false, SURFACES_UI_CLI);
const DESC_ORG_TEMPLATE_MATERIALIZE: CommandDescriptor = desc("org.template.materialize", PermissionLevel::L2ControlledEnv, None, "wpmmcc.cmd.org_template_materialize.v2", "wpmmcc.res.org_template_materialize.v2", IdempotencyMode::IdempotentWithKey, true, SURFACES_UI_CLI);

/// Complete registry of all control-plane commands and their security classifications.
pub const ALL_COMMAND_DESCRIPTORS: &[CommandDescriptor] = &[
    DESC_HW_DOCTOR,
    DESC_MIRROR_RACE,
    DESC_AGENT_SCAN,
    DESC_AGENT_INSTALL,
    DESC_AGENT_UNINSTALL,
    DESC_PROJECT_INIT,
    DESC_PROJECT_GIT_REMOTE_GET,
    DESC_PROJECT_GIT_REMOTE_SET,
    DESC_PROJECT_GIT_IDENTITY_GET,
    DESC_PROJECT_GIT_IDENTITY_SET,
    DESC_PROJECT_ORPHAN_VOLUMES_LIST,
    DESC_PROJECT_ORPHAN_VOLUME_CLEAR,
    DESC_BRIEF_GET,
    DESC_SPEC_GET,
    DESC_SPEC_PROPOSE,
    DESC_SPEC_FREEZE,
    DESC_DECISION_LIST,
    DESC_DECISION_CREATE,
    DESC_DECISION_RESOLVE,
    DESC_ENV_CONTROL,
    DESC_BOARD_LIST,
    DESC_BOARD_UPSERT,
    DESC_BOARD_COMPLETE,
    DESC_TEST_SUBMIT,
    DESC_TEST_RUN,
    DESC_ISSUE_LIST,
    DESC_ISSUE_CREATE,
    DESC_ISSUE_RESOLVE,
    DESC_ISSUE_VERIFY,
    DESC_ASSET_UPSERT,
    DESC_SECRET_SET,
    DESC_VCS_CHECKPOINT_STATUS,
    DESC_VCS_CHECKPOINT_CREATE,
    DESC_VCS_CHECKPOINT_RESTORE,
    DESC_RELEASE_PREFLIGHT,
    DESC_RELEASE_PREPARE,
    DESC_RELEASE_EXPORT,
    DESC_DEPLOY_HISTORY_LIST,
    DESC_PROJECT_DELETE,
    DESC_PROJECT_LIST,
    DESC_PROJECT_REINDEX,
    DESC_PROJECT_SEARCH,
    DESC_CHANGE_DELTA_LIST,
    DESC_CHANGE_DELTA_CREATE,
    DESC_SECRET_LIST_KEYS,
    DESC_TEMPLATE_PACK,
    DESC_TEMPLATE_PREVIEW,
    DESC_TEMPLATE_IMPORT,
    DESC_TEMPLATE_UPGRADE,
    DESC_TEMPLATE_UPGRADE_WITH_MIGRATIONS,
    DESC_TEMPLATE_ADOPT,
    DESC_TEMPLATE_VALIDATE,
    DESC_GITHUB_SOFT_SCAN,
    DESC_TEMPLATE_TRUST_RESET,
    DESC_CLOUD_SESSION_STATUS,
    DESC_CLOUD_LOGIN,
    DESC_CLOUD_LOGOUT,
    DESC_P2P_IDENTITY,
    DESC_P2P_SYNC_PACK,
    DESC_P2P_SYNC_APPLY,
    DESC_P2P_SYNC_DIFF,
    DESC_P2P_ASSIST_PROPOSE,
    DESC_P2P_ASSIST_APPROVE,
    DESC_HW_STORAGE_MIGRATE,
    DESC_HW_WSL_ASSIST,
    DESC_RUNTIME_CATALOG_LIST,
    DESC_RUNTIME_INSTALL,
    DESC_TEMPLATE_CATALOG_OFFICIAL,
    DESC_TEMPLATE_INSTANTIATE_OFFICIAL,
    DESC_TEMPLATE_DEMO_RUN,
    DESC_TEMPLATE_DEMO_LIST,
    DESC_TEMPLATE_DEMO_STOP,
    DESC_TEMPLATE_DEMO_PROMOTE,
    DESC_ENV_CONTRAST_BUILD,
    DESC_ENV_MANAGED_BIND,
    DESC_ENV_MANAGED_UNBIND,
    DESC_PROJECT_RESOURCES_LIST,
    DESC_DIAGNOSTICS_EXPORT,
    DESC_REGISTRY_REFRESH,
    DESC_REGISTRY_SYNC_OFFICIAL,
    DESC_MIRROR_PRESET_GET,
    DESC_MIRROR_PRESET_SET,
    DESC_SETTINGS_PROJECTS_DIR_GET,
    DESC_SETTINGS_PROJECTS_DIR_SET,
    DESC_MIRROR_ROUTE_STATUS,
    DESC_MIRROR_RESOLVE,
    DESC_MIRROR_COMPAT_CHECK,
    DESC_HW_SERIAL_LIST,
    DESC_HW_SERIAL_READ,
    DESC_BOARD_SYNC_EXTERNAL,
    DESC_WORKTREE_LIST,
    DESC_WORKTREE_CREATE,
    DESC_WORKTREE_REMOVE,
    DESC_CLOUD_TEMPLATES_LIST,
    DESC_CLOUD_TEMPLATE_PREVIEW,
    DESC_CLOUD_TEMPLATE_INSTALL,
    DESC_TEMPLATE_CLOUD_PUBLISH,
    DESC_CLOUD_SHARED_PROJECTS_LIST,
    DESC_CLOUD_ORG_LIST,
    DESC_CLOUD_ORG_CREATE,
    DESC_CLOUD_ORG_SKILL_CATALOG,
    DESC_CLOUD_ORG_SKILL_IMPORT,
    DESC_CLOUD_ORG_P2P_EXPOSE,
    DESC_P2P_NET_PUSH,
    DESC_P2P_NET_PULL,
    DESC_P2P_SYNC_INBOX,
    DESC_BOARD_CHECKLIST_TOGGLE,
    DESC_AUDIT_LOG_LIST,
    DESC_ISSUE_CLAIM,
    DESC_BOARD_RELEASE_LEASE,
    DESC_AGENT_RUN_LIST,
    DESC_MANAGE_OPERATION,
    DESC_CLOUD_AUTH_EXCHANGE_CODE,
    DESC_CLOUD_INVITATION_LIST,
    DESC_CLOUD_INVITATION_RESPOND,
    DESC_CLOUD_SHARED_PROJECT_INVITE,
    DESC_PROJECT_SET_EXEC_TRUSTED,
    DESC_CHECKPOINT_RESTORE_PREVIEW,
    DESC_RUNNING_SERVICES_LIST,
    DESC_RUNNING_SERVICES_STOP_ALL,
    DESC_ADAPTER_PREVIEW,
    DESC_RELEASE_EXPORT_MANIFEST,
    DESC_SCHEMAS_EXPORT,
    DESC_HW_DOCKER_ASSIST,
    DESC_CONTAINER_CAPABILITIES_LIST,
    DESC_CONTAINER_RULES_SYNTHESIZE,
    DESC_PROJECT_SMART_INIT,
    DESC_TEMPLATE_SMART_CONFIGURE,
    DESC_HW_SETUP_CHECK,
    DESC_HOST_PROFILE_GET,
    DESC_HOST_FIT_POLICY_GET,
    DESC_HOST_FIT_POLICY_SET,
    DESC_HOST_FIT_EVALUATE,
    DESC_SKILL_CATALOG,
    DESC_SKILL_IMPORT,
    DESC_CONTAINER_IMAGES_LIST,
    DESC_CONTAINER_IMAGES_PRUNE,
    DESC_P2P_ENV_CHECK,
    DESC_REMOTE_TARGET_LIST,
    DESC_REMOTE_TARGET_UPSERT,
    DESC_REMOTE_TARGET_REMOVE,
    DESC_REMOTE_PLAN_GET,
    DESC_REMOTE_PLAN_DIFF,
    DESC_REMOTE_PLAN_PROPOSE,
    DESC_REMOTE_PLAN_APPLY,
    DESC_REMOTE_PROBE,
    DESC_REMOTE_DEPLOY,
    DESC_REMOTE_ROLLBACK,
    DESC_REMOTE_LOGS,
    DESC_REMOTE_LEASE_GRANT,
    DESC_REMOTE_LEASE_REVOKE,
    DESC_SERVER_LIST,
    DESC_SERVER_UPSERT,
    DESC_SERVER_PROBE,
    DESC_SERVER_REMOVE,
    DESC_CONTAINER_PRESETS_LIST,
    DESC_CONTAINER_LIST,
    DESC_CONTAINER_CREATE,
    DESC_CONTAINER_ACTION,
    DESC_OSS_CATALOG_SEARCH,
    DESC_OSS_REPO_PROBE,
    DESC_OSS_REPO_INSTALL,
    DESC_TEMPLATE_TASK_LIST,
    DESC_TEMPLATE_TASK_UPSERT,
    DESC_SKILL_CATALOG_SEARCH,
    DESC_SKILL_VERIFY_MOUNT,
    DESC_SKILL_UPGRADE,
    DESC_SKILL_UNINSTALL,
    DESC_PROJECT_TEMPLATE_EXPORT,
    DESC_PROJECT_TEMPLATE_RESTORE,
    DESC_ADE_TASK_LIST,
    DESC_ADE_TASK_ASSIGN,
    DESC_AGENT_TOOLS_PROBE,
    DESC_AGENT_CONFIG_GET,
    DESC_AGENT_CONFIG_SAVE,
    DESC_INTEGRATIONS_GET,
    DESC_INTEGRATIONS_SAVE,
    DESC_TUNNEL_ROUTE_BIND,
    DESC_TUNNEL_ROUTE_LIST,
    DESC_BACKUP_CREATE,
    DESC_BACKUP_LIST,
    DESC_TEMPLATE_TASK_EXECUTE,
    DESC_ADE_TASK_EXECUTE,
    DESC_ADE_TASK_REVIEW,
    DESC_MOCK_SERVICES_CONTROL,
    DESC_INTEGRATIONS_VERIFY,
    DESC_BACKUP_RESTORE,
    DESC_FADE_WORKSPACE_LIST,
    DESC_FADE_WORKSPACE_PROBE_ORG_INFO,
    DESC_FADE_WORKSPACE_CONNECT_ORG,
    DESC_FADE_WORKSPACE_ACCEPT_INVITE_AND_CONNECT,
    DESC_FADE_WORKSPACE_SWITCH,
    DESC_FADE_WORKSPACE_DISCONNECT,
    DESC_FADE_REVOCATION_SYNC,
    DESC_FADE_LEGACY_MIGRATE,
    DESC_FADE_APP_LIST,
    DESC_FADE_APP_INSTALL_DIRECT,
    DESC_FADE_PROJECT_PUBLISH_RELEASE,
    DESC_FADE_APP_DEPLOY_MANAGE,
    DESC_FADE_APP_CONVERT_TO_PROJECT,
    DESC_FADE_TEMPLATE_CATALOG_QUERY,
    DESC_FADE_ORG_TEMPLATE_MANAGE,
    DESC_FADE_TASK_QUEUE_LIST,
    DESC_FADE_TASK_QUEUE_MANAGE,
    DESC_FADE_PROJECT_EXPORT_GUARD,
    DESC_FADE_APP_REGISTER_TYPED,
    DESC_VAULT_STATUS,
    DESC_VAULT_UNLOCK,
    DESC_VAULT_LOCK,
    DESC_VAULT_SET_MASTER_PASSWORD,
    DESC_FADE_TASK_PROJECT_KANBAN_SUMMARY,
    DESC_TASK_AGENT_LAUNCH,
    DESC_DEPLOY_CONTINUATION_CONFIRM_APP,
    DESC_ADE_TASK_CLAIM,
    DESC_ADE_TASK_PROGRESS,
    DESC_ADE_TASK_SUBMIT,
    DESC_DEPLOY_RECIPE_SUBMIT,
    DESC_DATA_CONNECTION_LIST,
    DESC_CATALOG_INDUSTRY_SOLUTIONS_LIST,
    DESC_CATALOG_INDUSTRY_SOLUTIONS_INSTALL,
    DESC_MCP_PLATFORMS_CATALOG_LIST,
    DESC_DATA_CONNECTION_CONNECT,
    DESC_DATA_CONNECTION_GRANT,
    DESC_SIMULATION_MODE_GET,
    DESC_SIMULATION_MODE_SET,
    DESC_DATA_CONNECTION_INVOKE,
    DESC_WORKFLOW_LIST,
    DESC_WORKFLOW_GET,
    DESC_WORKFLOW_SAVE,
    DESC_WORKFLOW_DELETE,
    DESC_WORKFLOW_INSPECT,
    DESC_WORKFLOW_TRIGGER,
    DESC_WORKFLOW_RUN_STATUS,
    DESC_WORKFLOW_RUN_CANCEL,
    DESC_WORKFLOW_RUNNER_DEPLOY,
    DESC_BYO_MODEL_CONFIG_LIST,
    DESC_BYO_MODEL_CONFIG_UPSERT,
    DESC_TUNNEL_REVERSE_BIND,
    DESC_TUNNEL_CADDY_DEPLOY,
    DESC_BACKUP_PLAN_UPSERT,
    DESC_BACKUP_PLAN_LIST,
    DESC_BACKUP_PLAN_RUN,
    DESC_GIT_REPO_OPERATE,
    DESC_GIT_ORG_GITEA_DEPLOY,
    DESC_ORG_TEMPLATE_SUBMIT,
    DESC_ORG_TEMPLATE_REVIEW,
    DESC_ORG_TEMPLATE_POLICY_UPDATE,
    DESC_WORKSPACE_OBJECT_SEARCH,
    DESC_PROJECT_DOC_READ,
    DESC_PROJECT_DOC_LIST,
    DESC_TUNNEL_REVERSE_UNBIND,
    DESC_DATA_CONNECTION_TEST,
    DESC_FADE_APP_SHORTCUT_LAUNCH,
    DESC_PROJECT_RESOURCE_BINDINGS_GET,
    DESC_PROJECT_RESOURCE_BINDINGS_SAVE,
    DESC_ORG_TEMPLATE_MATERIALIZE,
];

impl CommandRequest {
    /// Compile-time exhaustive static descriptor lookup for this command variant.
    pub fn descriptor(&self) -> &'static CommandDescriptor {
        match self {
            Self::HwDoctor => &DESC_HW_DOCTOR,
            Self::MirrorRace { .. } => &DESC_MIRROR_RACE,
            Self::AgentScan => &DESC_AGENT_SCAN,
            Self::AgentInstall { .. } => &DESC_AGENT_INSTALL,
            Self::AgentUninstall { .. } => &DESC_AGENT_UNINSTALL,
            Self::ProjectInit { .. } => &DESC_PROJECT_INIT,
            Self::ProjectGitRemoteGet { .. } => &DESC_PROJECT_GIT_REMOTE_GET,
            Self::ProjectGitRemoteSet { .. } => &DESC_PROJECT_GIT_REMOTE_SET,
            Self::ProjectGitIdentityGet => &DESC_PROJECT_GIT_IDENTITY_GET,
            Self::ProjectGitIdentitySet { .. } => &DESC_PROJECT_GIT_IDENTITY_SET,
            Self::ProjectOrphanVolumesList => &DESC_PROJECT_ORPHAN_VOLUMES_LIST,
            Self::ProjectOrphanVolumeClear { .. } => &DESC_PROJECT_ORPHAN_VOLUME_CLEAR,
            Self::BriefGet { .. } => &DESC_BRIEF_GET,
            Self::SpecGet => &DESC_SPEC_GET,
            Self::SpecPropose { .. } => &DESC_SPEC_PROPOSE,
            Self::SpecFreeze => &DESC_SPEC_FREEZE,
            Self::DecisionList => &DESC_DECISION_LIST,
            Self::DecisionCreate { .. } => &DESC_DECISION_CREATE,
            Self::DecisionResolve { .. } => &DESC_DECISION_RESOLVE,
            Self::EnvControl { .. } => &DESC_ENV_CONTROL,
            Self::BoardList => &DESC_BOARD_LIST,
            Self::BoardUpsert { .. } => &DESC_BOARD_UPSERT,
            Self::BoardComplete { .. } => &DESC_BOARD_COMPLETE,
            Self::TestSubmit { .. } => &DESC_TEST_SUBMIT,
            Self::TestRun { .. } => &DESC_TEST_RUN,
            Self::IssueList { .. } => &DESC_ISSUE_LIST,
            Self::IssueCreate { .. } => &DESC_ISSUE_CREATE,
            Self::IssueResolve { .. } => &DESC_ISSUE_RESOLVE,
            Self::IssueVerify { .. } => &DESC_ISSUE_VERIFY,
            Self::AssetUpsert { .. } => &DESC_ASSET_UPSERT,
            Self::SecretSet { .. } => &DESC_SECRET_SET,
            Self::VcsCheckpointStatus => &DESC_VCS_CHECKPOINT_STATUS,
            Self::VcsCheckpointCreate { .. } => &DESC_VCS_CHECKPOINT_CREATE,
            Self::VcsCheckpointRestore { .. } => &DESC_VCS_CHECKPOINT_RESTORE,
            Self::ReleasePreflight => &DESC_RELEASE_PREFLIGHT,
            Self::ReleasePrepare { .. } => &DESC_RELEASE_PREPARE,
            Self::ReleaseExport { .. } => &DESC_RELEASE_EXPORT,
            Self::DeployHistoryList => &DESC_DEPLOY_HISTORY_LIST,
            Self::ProjectDelete { .. } => &DESC_PROJECT_DELETE,
            Self::ProjectList => &DESC_PROJECT_LIST,
            Self::ProjectReindex => &DESC_PROJECT_REINDEX,
            Self::ProjectSearch { .. } => &DESC_PROJECT_SEARCH,
            Self::ChangeDeltaList => &DESC_CHANGE_DELTA_LIST,
            Self::ChangeDeltaCreate { .. } => &DESC_CHANGE_DELTA_CREATE,
            Self::SecretListKeys { .. } => &DESC_SECRET_LIST_KEYS,
            Self::TemplatePack { .. } => &DESC_TEMPLATE_PACK,
            Self::TemplatePreview { .. } => &DESC_TEMPLATE_PREVIEW,
            Self::TemplateImport { .. } => &DESC_TEMPLATE_IMPORT,
            Self::TemplateUpgrade { .. } => &DESC_TEMPLATE_UPGRADE,
            Self::TemplateUpgradeWithMigrations { .. } => &DESC_TEMPLATE_UPGRADE_WITH_MIGRATIONS,
            Self::TemplateAdopt { .. } => &DESC_TEMPLATE_ADOPT,
            Self::TemplateValidate { .. } => &DESC_TEMPLATE_VALIDATE,
            Self::GithubSoftScan { .. } => &DESC_GITHUB_SOFT_SCAN,
            Self::TemplateTrustReset { .. } => &DESC_TEMPLATE_TRUST_RESET,
            Self::CloudSessionStatus => &DESC_CLOUD_SESSION_STATUS,
            Self::CloudLogin { .. } => &DESC_CLOUD_LOGIN,
            Self::CloudLogout => &DESC_CLOUD_LOGOUT,
            Self::P2pIdentity => &DESC_P2P_IDENTITY,
            Self::P2pSyncPack { .. } => &DESC_P2P_SYNC_PACK,
            Self::P2pSyncApply { .. } => &DESC_P2P_SYNC_APPLY,
            Self::P2pSyncDiff { .. } => &DESC_P2P_SYNC_DIFF,
            Self::P2pAssistPropose { .. } => &DESC_P2P_ASSIST_PROPOSE,
            Self::P2pAssistApprove { .. } => &DESC_P2P_ASSIST_APPROVE,
            Self::HwMigrateStorage { .. } => &DESC_HW_STORAGE_MIGRATE,
            Self::HwWslAssist { .. } => &DESC_HW_WSL_ASSIST,
            Self::RuntimeCatalogList => &DESC_RUNTIME_CATALOG_LIST,
            Self::RuntimeInstall { .. } => &DESC_RUNTIME_INSTALL,
            Self::TemplateCatalogOfficial => &DESC_TEMPLATE_CATALOG_OFFICIAL,
            Self::TemplateInstantiateOfficial { .. } => &DESC_TEMPLATE_INSTANTIATE_OFFICIAL,
            Self::TemplateDemoRun { .. } => &DESC_TEMPLATE_DEMO_RUN,
            Self::TemplateDemoList => &DESC_TEMPLATE_DEMO_LIST,
            Self::TemplateDemoStop { .. } => &DESC_TEMPLATE_DEMO_STOP,
            Self::TemplateDemoPromote { .. } => &DESC_TEMPLATE_DEMO_PROMOTE,
            Self::EnvContrastBuild { .. } => &DESC_ENV_CONTRAST_BUILD,
            Self::EnvManagedBind { .. } => &DESC_ENV_MANAGED_BIND,
            Self::EnvManagedUnbind { .. } => &DESC_ENV_MANAGED_UNBIND,
            Self::ProjectResourcesList => &DESC_PROJECT_RESOURCES_LIST,
            Self::DiagnosticsExport { .. } => &DESC_DIAGNOSTICS_EXPORT,
            Self::RegistryRefresh { .. } => &DESC_REGISTRY_REFRESH,
            Self::RegistrySyncOfficial { .. } => &DESC_REGISTRY_SYNC_OFFICIAL,
            Self::MirrorPresetGet => &DESC_MIRROR_PRESET_GET,
            Self::MirrorPresetSet { .. } => &DESC_MIRROR_PRESET_SET,
            Self::SettingsProjectsDirGet => &DESC_SETTINGS_PROJECTS_DIR_GET,
            Self::SettingsProjectsDirSet { .. } => &DESC_SETTINGS_PROJECTS_DIR_SET,
            Self::MirrorRouteStatus { .. } => &DESC_MIRROR_ROUTE_STATUS,
            Self::MirrorResolve { .. } => &DESC_MIRROR_RESOLVE,
            Self::MirrorCompatCheck { .. } => &DESC_MIRROR_COMPAT_CHECK,
            Self::HardwareSerialList => &DESC_HW_SERIAL_LIST,
            Self::HardwareSerialRead { .. } => &DESC_HW_SERIAL_READ,
            Self::BoardSyncExternal { .. } => &DESC_BOARD_SYNC_EXTERNAL,
            Self::WorktreeList => &DESC_WORKTREE_LIST,
            Self::WorktreeCreate { .. } => &DESC_WORKTREE_CREATE,
            Self::WorktreeRemove { .. } => &DESC_WORKTREE_REMOVE,
            Self::CloudTemplatesList { .. } => &DESC_CLOUD_TEMPLATES_LIST,
            Self::CloudTemplatePreview { .. } => &DESC_CLOUD_TEMPLATE_PREVIEW,
            Self::CloudTemplateInstall { .. } => &DESC_CLOUD_TEMPLATE_INSTALL,
            Self::TemplateCloudPublish { .. } => &DESC_TEMPLATE_CLOUD_PUBLISH,
            Self::CloudSharedProjectsList => &DESC_CLOUD_SHARED_PROJECTS_LIST,
            Self::CloudOrgList => &DESC_CLOUD_ORG_LIST,
            Self::CloudOrgCreate { .. } => &DESC_CLOUD_ORG_CREATE,
            Self::CloudOrgSkillCatalog { .. } => &DESC_CLOUD_ORG_SKILL_CATALOG,
            Self::CloudOrgSkillImport { .. } => &DESC_CLOUD_ORG_SKILL_IMPORT,
            Self::CloudOrgP2pExpose { .. } => &DESC_CLOUD_ORG_P2P_EXPOSE,
            Self::P2pNetPush { .. } => &DESC_P2P_NET_PUSH,
            Self::P2pNetPull { .. } => &DESC_P2P_NET_PULL,
            Self::P2pSyncInbox { .. } => &DESC_P2P_SYNC_INBOX,
            Self::BoardChecklistToggle { .. } => &DESC_BOARD_CHECKLIST_TOGGLE,
            Self::AuditLogList { .. } => &DESC_AUDIT_LOG_LIST,
            Self::IssueClaim { .. } => &DESC_ISSUE_CLAIM,
            Self::BoardReleaseLease { .. } => &DESC_BOARD_RELEASE_LEASE,
            Self::AgentRunList { .. } => &DESC_AGENT_RUN_LIST,
            Self::ManageOperation { .. } => &DESC_MANAGE_OPERATION,
            Self::CloudAuthExchangeCode { .. } => &DESC_CLOUD_AUTH_EXCHANGE_CODE,
            Self::CloudInvitationList => &DESC_CLOUD_INVITATION_LIST,
            Self::CloudInvitationRespond { .. } => &DESC_CLOUD_INVITATION_RESPOND,
            Self::CloudSharedProjectInvite { .. } => &DESC_CLOUD_SHARED_PROJECT_INVITE,
            Self::ProjectSetExecTrusted { .. } => &DESC_PROJECT_SET_EXEC_TRUSTED,
            Self::CheckpointRestorePreview { .. } => &DESC_CHECKPOINT_RESTORE_PREVIEW,
            Self::RunningServicesList => &DESC_RUNNING_SERVICES_LIST,
            Self::RunningServicesStopAll => &DESC_RUNNING_SERVICES_STOP_ALL,
            Self::AdapterPreview { .. } => &DESC_ADAPTER_PREVIEW,
            Self::ReleaseExportManifest => &DESC_RELEASE_EXPORT_MANIFEST,
            Self::SchemasExport => &DESC_SCHEMAS_EXPORT,
            Self::HwDockerAssist { .. } => &DESC_HW_DOCKER_ASSIST,
            Self::ContainerCapabilitiesList => &DESC_CONTAINER_CAPABILITIES_LIST,
            Self::ContainerRulesSynthesize { .. } => &DESC_CONTAINER_RULES_SYNTHESIZE,
            Self::ProjectSmartInit { .. } => &DESC_PROJECT_SMART_INIT,
            Self::TemplateSmartConfigure { .. } => &DESC_TEMPLATE_SMART_CONFIGURE,
            Self::HwSetupCheck { .. } => &DESC_HW_SETUP_CHECK,
            Self::HostProfileGet => &DESC_HOST_PROFILE_GET,
            Self::HostFitPolicyGet => &DESC_HOST_FIT_POLICY_GET,
            Self::HostFitPolicySet { .. } => &DESC_HOST_FIT_POLICY_SET,
            Self::HostFitEvaluate { .. } => &DESC_HOST_FIT_EVALUATE,
            Self::SkillCatalog => &DESC_SKILL_CATALOG,
            Self::SkillImport { .. } => &DESC_SKILL_IMPORT,
            Self::ContainerImagesList => &DESC_CONTAINER_IMAGES_LIST,
            Self::ContainerImagesPrune { .. } => &DESC_CONTAINER_IMAGES_PRUNE,
            Self::P2pEnvCheck => &DESC_P2P_ENV_CHECK,
            Self::RemoteTargetList => &DESC_REMOTE_TARGET_LIST,
            Self::RemoteTargetUpsert { .. } => &DESC_REMOTE_TARGET_UPSERT,
            Self::RemoteTargetRemove { .. } => &DESC_REMOTE_TARGET_REMOVE,
            Self::RemotePlanGet { .. } => &DESC_REMOTE_PLAN_GET,
            Self::RemotePlanDiff { .. } => &DESC_REMOTE_PLAN_DIFF,
            Self::RemotePlanPropose { .. } => &DESC_REMOTE_PLAN_PROPOSE,
            Self::RemotePlanApply { .. } => &DESC_REMOTE_PLAN_APPLY,
            Self::RemoteProbe { .. } => &DESC_REMOTE_PROBE,
            Self::RemoteDeploy { .. } => &DESC_REMOTE_DEPLOY,
            Self::RemoteRollback { .. } => &DESC_REMOTE_ROLLBACK,
            Self::RemoteLogs { .. } => &DESC_REMOTE_LOGS,
            Self::RemoteStagingLeaseGrant { .. } => &DESC_REMOTE_LEASE_GRANT,
            Self::RemoteStagingLeaseRevoke { .. } => &DESC_REMOTE_LEASE_REVOKE,
            Self::ServerList => &DESC_SERVER_LIST,
            Self::ServerUpsert { .. } => &DESC_SERVER_UPSERT,
            Self::ServerProbe { .. } => &DESC_SERVER_PROBE,
            Self::ServerRemove { .. } => &DESC_SERVER_REMOVE,
            Self::ContainerPresetsList => &DESC_CONTAINER_PRESETS_LIST,
            Self::ContainerList { .. } => &DESC_CONTAINER_LIST,
            Self::ContainerCreate { .. } => &DESC_CONTAINER_CREATE,
            Self::ContainerAction { .. } => &DESC_CONTAINER_ACTION,
            Self::OssCatalogSearch { .. } => &DESC_OSS_CATALOG_SEARCH,
            Self::OssRepoProbe { .. } => &DESC_OSS_REPO_PROBE,
            Self::OssRepoInstall { .. } => &DESC_OSS_REPO_INSTALL,
            Self::TemplateTaskList => &DESC_TEMPLATE_TASK_LIST,
            Self::TemplateTaskUpsert { .. } => &DESC_TEMPLATE_TASK_UPSERT,
            Self::SkillCatalogSearch { .. } => &DESC_SKILL_CATALOG_SEARCH,
            Self::SkillVerifyAndMount { .. } => &DESC_SKILL_VERIFY_MOUNT,
            Self::SkillUpgrade { .. } => &DESC_SKILL_UPGRADE,
            Self::SkillUninstall { .. } => &DESC_SKILL_UNINSTALL,
            Self::ProjectTemplateExport { .. } => &DESC_PROJECT_TEMPLATE_EXPORT,
            Self::ProjectTemplateRestore { .. } => &DESC_PROJECT_TEMPLATE_RESTORE,
            Self::AdeTaskList { .. } => &DESC_ADE_TASK_LIST,
            Self::AdeTaskAssign { .. } => &DESC_ADE_TASK_ASSIGN,
            Self::AgentToolsProbe => &DESC_AGENT_TOOLS_PROBE,
            Self::AgentConfigGet { .. } => &DESC_AGENT_CONFIG_GET,
            Self::AgentConfigSave { .. } => &DESC_AGENT_CONFIG_SAVE,
            Self::IntegrationsGet => &DESC_INTEGRATIONS_GET,
            Self::IntegrationsSave { .. } => &DESC_INTEGRATIONS_SAVE,
            Self::TunnelRouteBind { .. } => &DESC_TUNNEL_ROUTE_BIND,
            Self::TunnelRouteList => &DESC_TUNNEL_ROUTE_LIST,
            Self::BackupCreate { .. } => &DESC_BACKUP_CREATE,
            Self::BackupList => &DESC_BACKUP_LIST,
            Self::TemplateTaskExecute { .. } => &DESC_TEMPLATE_TASK_EXECUTE,
            Self::AdeTaskExecute { .. } => &DESC_ADE_TASK_EXECUTE,
            Self::AdeTaskReview { .. } => &DESC_ADE_TASK_REVIEW,
            Self::MockServicesControl { .. } => &DESC_MOCK_SERVICES_CONTROL,
            Self::IntegrationVerify { .. } => &DESC_INTEGRATIONS_VERIFY,
            Self::BackupRestore { .. } => &DESC_BACKUP_RESTORE,
            Self::FadeWorkspaceList => &DESC_FADE_WORKSPACE_LIST,
            Self::FadeWorkspaceProbeOrgInfo { .. } => &DESC_FADE_WORKSPACE_PROBE_ORG_INFO,
            Self::FadeWorkspaceConnectOrg { .. } => &DESC_FADE_WORKSPACE_CONNECT_ORG,
            Self::FadeWorkspaceAcceptInviteAndConnect { .. } => {
                &DESC_FADE_WORKSPACE_ACCEPT_INVITE_AND_CONNECT
            }
            Self::FadeWorkspaceSwitch { .. } => &DESC_FADE_WORKSPACE_SWITCH,
            Self::FadeWorkspaceDisconnect { .. } => &DESC_FADE_WORKSPACE_DISCONNECT,
            Self::FadeRevocationSync { .. } => &DESC_FADE_REVOCATION_SYNC,
            Self::FadeLegacyMigrate { .. } => &DESC_FADE_LEGACY_MIGRATE,
            Self::FadeAppList { .. } => &DESC_FADE_APP_LIST,
            Self::FadeAppInstallDirect { .. } => &DESC_FADE_APP_INSTALL_DIRECT,
            Self::FadeProjectPublishRelease { .. } => &DESC_FADE_PROJECT_PUBLISH_RELEASE,
            Self::FadeAppDeployManage { .. } => &DESC_FADE_APP_DEPLOY_MANAGE,
            Self::FadeAppConvertToProject { .. } => &DESC_FADE_APP_CONVERT_TO_PROJECT,
            Self::FadeTemplateCatalogQuery { .. } => &DESC_FADE_TEMPLATE_CATALOG_QUERY,
            Self::FadeOrgTemplateManage { .. } => &DESC_FADE_ORG_TEMPLATE_MANAGE,
            Self::FadeTaskQueueList { .. } => &DESC_FADE_TASK_QUEUE_LIST,
            Self::FadeTaskQueueManage { .. } => &DESC_FADE_TASK_QUEUE_MANAGE,
            Self::FadeProjectExportGuard { .. } => &DESC_FADE_PROJECT_EXPORT_GUARD,
            Self::FadeAppRegisterTyped { .. } => &DESC_FADE_APP_REGISTER_TYPED,
            Self::VaultStatus => &DESC_VAULT_STATUS,
            Self::VaultUnlock { .. } => &DESC_VAULT_UNLOCK,
            Self::VaultLock => &DESC_VAULT_LOCK,
            Self::VaultSetMasterPassword { .. } => &DESC_VAULT_SET_MASTER_PASSWORD,
            Self::FadeTaskProjectKanbanSummary { .. } => &DESC_FADE_TASK_PROJECT_KANBAN_SUMMARY,
            Self::TaskAgentLaunch { .. } => &DESC_TASK_AGENT_LAUNCH,
            Self::DeployContinuationConfirmApp { .. } => &DESC_DEPLOY_CONTINUATION_CONFIRM_APP,
            Self::AdeTaskClaim { .. } => &DESC_ADE_TASK_CLAIM,
            Self::AdeTaskProgress { .. } => &DESC_ADE_TASK_PROGRESS,
            Self::AdeTaskSubmit { .. } => &DESC_ADE_TASK_SUBMIT,
            Self::DeployRecipeSubmit { .. } => &DESC_DEPLOY_RECIPE_SUBMIT,
            Self::DataConnectionList { .. } => &DESC_DATA_CONNECTION_LIST,
            Self::CatalogIndustrySolutionsList { .. } => &DESC_CATALOG_INDUSTRY_SOLUTIONS_LIST,
            Self::CatalogIndustrySolutionsInstall { .. } => {
                &DESC_CATALOG_INDUSTRY_SOLUTIONS_INSTALL
            }
            Self::McpPlatformsCatalogList { .. } => &DESC_MCP_PLATFORMS_CATALOG_LIST,
            Self::DataConnectionConnect { .. } => &DESC_DATA_CONNECTION_CONNECT,
            Self::DataConnectionGrant { .. } => &DESC_DATA_CONNECTION_GRANT,
            Self::SimulationModeGet => &DESC_SIMULATION_MODE_GET,
            Self::SimulationModeSet { .. } => &DESC_SIMULATION_MODE_SET,
            Self::DataConnectionInvoke { .. } => &DESC_DATA_CONNECTION_INVOKE,
            Self::WorkflowList { .. } => &DESC_WORKFLOW_LIST,
            Self::WorkflowGet { .. } => &DESC_WORKFLOW_GET,
            Self::WorkflowSave { .. } => &DESC_WORKFLOW_SAVE,
            Self::WorkflowDelete { .. } => &DESC_WORKFLOW_DELETE,
            Self::WorkflowInspect { .. } => &DESC_WORKFLOW_INSPECT,
            Self::WorkflowTrigger { .. } => &DESC_WORKFLOW_TRIGGER,
            Self::WorkflowRunStatus { .. } => &DESC_WORKFLOW_RUN_STATUS,
            Self::WorkflowRunCancel { .. } => &DESC_WORKFLOW_RUN_CANCEL,
            Self::WorkflowRunnerDeploy { .. } => &DESC_WORKFLOW_RUNNER_DEPLOY,
            Self::ByoModelConfigList { .. } => &DESC_BYO_MODEL_CONFIG_LIST,
            Self::ByoModelConfigUpsert { .. } => &DESC_BYO_MODEL_CONFIG_UPSERT,
            Self::TunnelReverseBind { .. } => &DESC_TUNNEL_REVERSE_BIND,
            Self::TunnelCaddyDeploy { .. } => &DESC_TUNNEL_CADDY_DEPLOY,
            Self::BackupPlanUpsert { .. } => &DESC_BACKUP_PLAN_UPSERT,
            Self::BackupPlanList { .. } => &DESC_BACKUP_PLAN_LIST,
            Self::BackupPlanRun { .. } => &DESC_BACKUP_PLAN_RUN,
            Self::GitRepoOperate { .. } => &DESC_GIT_REPO_OPERATE,
            Self::GitOrgGiteaDeploy { .. } => &DESC_GIT_ORG_GITEA_DEPLOY,
            Self::OrgTemplateSubmit { .. } => &DESC_ORG_TEMPLATE_SUBMIT,
            Self::OrgTemplateReview { .. } => &DESC_ORG_TEMPLATE_REVIEW,
            Self::OrgTemplatePolicyUpdate { .. } => &DESC_ORG_TEMPLATE_POLICY_UPDATE,
            Self::WorkspaceObjectSearch { .. } => &DESC_WORKSPACE_OBJECT_SEARCH,
            Self::ProjectDocRead { .. } => &DESC_PROJECT_DOC_READ,
            Self::ProjectDocList { .. } => &DESC_PROJECT_DOC_LIST,
            Self::TunnelReverseUnbind { .. } => &DESC_TUNNEL_REVERSE_UNBIND,
            Self::DataConnectionTest { .. } => &DESC_DATA_CONNECTION_TEST,
            Self::FadeAppShortcutLaunch { .. } => &DESC_FADE_APP_SHORTCUT_LAUNCH,
            Self::ProjectResourceBindingsGet { .. } => &DESC_PROJECT_RESOURCE_BINDINGS_GET,
            Self::ProjectResourceBindingsSave { .. } => &DESC_PROJECT_RESOURCE_BINDINGS_SAVE,
            Self::OrgTemplateMaterialize { .. } => &DESC_ORG_TEMPLATE_MATERIALIZE,
        }
    }

    /// Canonical dot-separated command identifier.
    pub fn command_id(&self) -> &'static str {
        self.descriptor().command_id
    }

    /// Required L0-L3 authorization tier for this command.
    pub fn permission_level(&self) -> PermissionLevel {
        match self {
            Self::HwDoctor
            | Self::MirrorRace { .. }
            | Self::AgentScan
            | Self::BriefGet { .. }
            | Self::SpecGet
            | Self::BoardList
            | Self::IssueList { .. }
            | Self::VcsCheckpointStatus
            | Self::ReleasePreflight
            | Self::ProjectList
            | Self::ProjectSearch { .. }
            | Self::ProjectGitRemoteGet { .. }
            | Self::ProjectGitIdentityGet
            | Self::ProjectOrphanVolumesList
            | Self::TemplateDemoList
            | Self::ChangeDeltaList
            | Self::SecretListKeys { .. }
            | Self::TemplatePreview { .. }
            | Self::CloudSessionStatus
            | Self::CloudTemplatesList { .. }
            | Self::CloudTemplatePreview { .. }
            | Self::CloudSharedProjectsList
            | Self::CloudOrgList
            | Self::CloudOrgSkillCatalog { .. }
            | Self::P2pIdentity
            | Self::P2pSyncInbox { .. }
            | Self::RuntimeCatalogList
            | Self::TemplateCatalogOfficial
            | Self::P2pSyncDiff { .. }
            | Self::HardwareSerialList
            | Self::HardwareSerialRead { .. }
            | Self::DecisionList
            | Self::WorktreeList
            | Self::AuditLogList { .. }
            | Self::AgentRunList { .. }
            | Self::DeployHistoryList
            | Self::CloudInvitationList
            | Self::CheckpointRestorePreview { .. }
            | Self::RunningServicesList
            | Self::AdapterPreview { .. }
            | Self::ReleaseExportManifest
            | Self::SchemasExport
            | Self::ContainerCapabilitiesList
            | Self::ContainerRulesSynthesize { .. }
            | Self::HwSetupCheck { .. }
            | Self::HostProfileGet
            | Self::HostFitPolicyGet
            | Self::HostFitEvaluate { .. }
            | Self::SkillCatalog
            | Self::ContainerImagesList
            | Self::P2pEnvCheck
            | Self::MirrorPresetGet
            | Self::SettingsProjectsDirGet
            | Self::EnvContrastBuild { .. }
            | Self::ProjectResourcesList
            | Self::MirrorRouteStatus { .. }
            | Self::MirrorResolve { .. }
            | Self::MirrorCompatCheck { .. }
            | Self::RemoteTargetList
            | Self::RemotePlanGet { .. }
            | Self::RemotePlanDiff { .. }
            | Self::RemoteProbe { .. }
            | Self::RemoteLogs { .. }
            | Self::ServerList
            | Self::ContainerPresetsList
            | Self::ContainerList { .. }
            | Self::OssCatalogSearch { .. }
            | Self::OssRepoProbe { .. }
            | Self::TemplateTaskList
            | Self::SkillCatalogSearch { .. }
            | Self::AdeTaskList { .. }
            | Self::AgentToolsProbe
            | Self::AgentConfigGet { .. }
            | Self::IntegrationsGet
            | Self::TunnelRouteList
            | Self::BackupList
            | Self::FadeWorkspaceList
            | Self::FadeWorkspaceProbeOrgInfo { .. }
            | Self::FadeAppList { .. }
            | Self::FadeTemplateCatalogQuery { .. }
            | Self::FadeTaskQueueList { .. }
            | Self::VaultStatus
            | Self::FadeTaskProjectKanbanSummary { .. }
            | Self::DataConnectionList { .. }
            | Self::CatalogIndustrySolutionsList { .. }
            | Self::McpPlatformsCatalogList { .. }
            | Self::SimulationModeGet
            | Self::WorkflowList { .. }
            | Self::WorkflowGet { .. }
            | Self::WorkflowInspect { .. }
            | Self::WorkflowRunStatus { .. }
            | Self::ByoModelConfigList { .. }
            | Self::BackupPlanList { .. }
            | Self::WorkspaceObjectSearch { .. }
            | Self::ProjectDocRead { .. }
            | Self::ProjectDocList { .. }
            | Self::ProjectResourceBindingsGet { .. } => PermissionLevel::L0Read,
            Self::EnvControl {
                action: EnvAction::Status,
                ..
            } => PermissionLevel::L0Read,
            Self::FadeAppInstallDirect { target_host_id, .. } if target_host_id.trim() != "local" => {
                PermissionLevel::L3HumanOnly
            }
            Self::FadeAppRegisterTyped { target_host_id, .. }
                if target_host_id
                    .as_deref()
                    .is_some_and(|h| !h.trim().is_empty() && h.trim() != "local") =>
            {
                PermissionLevel::L3HumanOnly
            }
            Self::CatalogIndustrySolutionsInstall { req }
                if req
                    .target_host_id
                    .as_deref()
                    .is_some_and(|h| !h.trim().is_empty() && h.trim() != "local") =>
            {
                PermissionLevel::L3HumanOnly
            }
            Self::WorkflowRunnerDeploy { req }
                if req.target_host_id.trim() != "local" =>
            {
                PermissionLevel::L3HumanOnly
            }
            Self::TunnelReverseBind { req }
                if req.target_host_id.trim() != "local" =>
            {
                PermissionLevel::L3HumanOnly
            }
            Self::OrgTemplateMaterialize { req }
                if req.mode.trim().eq_ignore_ascii_case("install_app")
                    && req
                        .target_host_id
                        .as_deref()
                        .is_some_and(|h| !h.trim().is_empty() && h.trim() != "local") =>
            {
                PermissionLevel::L3HumanOnly
            }
            Self::GitRepoOperate { req }
                if matches!(
                    req.action.trim().to_ascii_lowercase().as_str(),
                    "pr_merge" | "merge_approve" | "approve_merge"
                ) =>
            {
                PermissionLevel::L3HumanOnly
            }
            Self::FadeAppDeployManage {
                action,
                target_host_id,
                delete_volumes,
                delete_project,
                ..
            } => {
                let act = action.trim();
                if act == "probe_health" || act == "uninstall_preview" {
                    PermissionLevel::L0Read
                } else if target_host_id.as_deref().is_some_and(|host| host != "local")
                    || delete_volumes == &Some(true)
                    || delete_project == &Some(true)
                {
                    PermissionLevel::L3HumanOnly
                } else {
                    PermissionLevel::L2ControlledEnv
                }
            }
            Self::SpecPropose { .. }
            | Self::DecisionCreate { .. }
            | Self::BoardUpsert { .. }
            | Self::TestSubmit { .. }
            | Self::IssueCreate { .. }
            | Self::IssueClaim { .. }
            | Self::IssueResolve { .. }
            | Self::AssetUpsert { .. }
            | Self::VcsCheckpointCreate { .. }
            | Self::ProjectReindex
            | Self::ChangeDeltaCreate { .. }
            | Self::P2pSyncPack { .. }
            | Self::DiagnosticsExport { .. }
            | Self::BoardReleaseLease { .. }
            | Self::RegistrySyncOfficial { .. }
            | Self::MirrorPresetSet { .. }
            | Self::SettingsProjectsDirSet { .. }
            | Self::HostFitPolicySet { .. }
            | Self::SkillImport { .. }
            | Self::CloudOrgCreate { .. }
            | Self::CloudOrgSkillImport { .. }
            | Self::CloudOrgP2pExpose { .. }
            | Self::ProjectGitIdentitySet { .. }
            | Self::EnvManagedBind { .. }
            | Self::EnvManagedUnbind { .. }
            | Self::RemotePlanPropose { .. }
            | Self::ServerProbe { .. }
            | Self::TemplateTaskUpsert { .. }
            | Self::AdeTaskAssign { .. }
            | Self::IntegrationVerify { .. }
            | Self::FadeWorkspaceSwitch { .. }
            | Self::FadeWorkspaceAcceptInviteAndConnect { .. }
            | Self::VaultUnlock { .. }
            | Self::VaultLock
            | Self::AdeTaskClaim { .. }
            | Self::AdeTaskProgress { .. }
            | Self::AdeTaskSubmit { .. }
            | Self::DeployRecipeSubmit { .. }
            | Self::SimulationModeSet { .. }
            | Self::WorkflowSave { .. }
            | Self::WorkflowRunCancel { .. }
            | Self::ByoModelConfigUpsert { .. }
            | Self::BackupPlanUpsert { .. }
            | Self::OrgTemplateSubmit { .. }
            | Self::DataConnectionTest { .. }
            | Self::ProjectResourceBindingsSave { .. } => PermissionLevel::L1LocalSoftWrite,
            Self::ProjectInit { .. }
            | Self::ProjectSmartInit { .. }
            | Self::TemplateSmartConfigure { .. }
            | Self::EnvControl { .. }
            | Self::TestRun { .. }
            | Self::ReleasePrepare { .. }
            | Self::TemplatePack { .. }
            | Self::TemplateValidate { .. }
            | Self::GithubSoftScan { .. }
            | Self::P2pAssistPropose { .. }
            | Self::P2pNetPush { .. }
            | Self::ManageOperation { .. }
            | Self::RunningServicesStopAll
            | Self::ServerUpsert { .. }
            | Self::ServerRemove { .. }
            | Self::ContainerCreate { .. }
            | Self::ContainerAction { .. }
            | Self::OssRepoInstall { .. }
            | Self::SkillVerifyAndMount { .. }
            | Self::SkillUpgrade { .. }
            | Self::ProjectTemplateExport { .. }
            | Self::ProjectTemplateRestore { .. }
            | Self::AgentConfigSave { .. }
            | Self::IntegrationsSave { .. }
            | Self::TunnelRouteBind { .. }
            | Self::BackupCreate { .. }
            | Self::TemplateTaskExecute { .. }
            | Self::AdeTaskExecute { .. }
            | Self::AdeTaskReview { .. }
            | Self::MockServicesControl { .. }
            | Self::BackupRestore { .. }
            | Self::FadeWorkspaceConnectOrg { .. }
            | Self::FadeWorkspaceDisconnect { .. }
            | Self::FadeRevocationSync { .. }
            | Self::FadeAppInstallDirect { .. }
            | Self::FadeProjectPublishRelease { .. }
            | Self::FadeAppConvertToProject { .. }
            | Self::FadeOrgTemplateManage { .. }
            | Self::FadeTaskQueueManage { .. }
            | Self::FadeProjectExportGuard { .. }
            | Self::FadeAppRegisterTyped { .. }
            | Self::TaskAgentLaunch { .. }
            | Self::CatalogIndustrySolutionsInstall { .. }
            | Self::DataConnectionConnect { .. }
            | Self::DataConnectionGrant { .. }
            | Self::DataConnectionInvoke { .. }
            | Self::WorkflowTrigger { .. }
            | Self::WorkflowRunnerDeploy { .. }
            | Self::TunnelReverseBind { .. }
            | Self::TunnelReverseUnbind { .. }
            | Self::FadeAppShortcutLaunch { .. }
            | Self::OrgTemplateMaterialize { .. }
            | Self::BackupPlanRun { .. }
            | Self::GitRepoOperate { .. } => PermissionLevel::L2ControlledEnv,
            Self::AgentInstall { .. }
            | Self::AgentUninstall { .. }
            | Self::SpecFreeze
            | Self::DecisionResolve { .. }
            | Self::BoardComplete { .. }
            | Self::BoardChecklistToggle { .. }
            | Self::IssueVerify { .. }
            | Self::SecretSet { .. }
            | Self::VcsCheckpointRestore { .. }
            | Self::ReleaseExport { .. }
            | Self::ProjectDelete { .. }
            | Self::ProjectGitRemoteSet { .. }
            | Self::ProjectOrphanVolumeClear { .. }
            | Self::TemplateImport { .. }
            | Self::TemplateUpgrade { .. }
            | Self::TemplateUpgradeWithMigrations { .. }
            | Self::TemplateAdopt { .. }
            | Self::TemplateTrustReset { .. }
            | Self::CloudLogin { .. }
            | Self::CloudLogout
            | Self::CloudAuthExchangeCode { .. }
            | Self::CloudInvitationRespond { .. }
            | Self::CloudSharedProjectInvite { .. }
            | Self::ProjectSetExecTrusted { .. }
            | Self::CloudTemplateInstall { .. }
            | Self::TemplateCloudPublish { .. }
            | Self::FadeLegacyMigrate { .. }
            | Self::P2pSyncApply { .. }
            | Self::P2pAssistApprove { .. }
            | Self::P2pNetPull { .. }
            | Self::HwMigrateStorage { .. }
            | Self::HwWslAssist { .. }
            | Self::HwDockerAssist { .. }
            | Self::ContainerImagesPrune { .. }
            | Self::RuntimeInstall { .. }
            | Self::TemplateInstantiateOfficial { .. }
            | Self::TemplateDemoRun { .. }
            | Self::TemplateDemoStop { .. }
            | Self::TemplateDemoPromote { .. }
            | Self::RegistryRefresh { .. }
            | Self::BoardSyncExternal { .. }
            | Self::WorktreeCreate { .. }
            | Self::WorktreeRemove { .. }
            | Self::RemoteTargetUpsert { .. }
            | Self::RemoteTargetRemove { .. }
            | Self::RemotePlanApply { .. }
            | Self::RemoteDeploy { .. }
            | Self::RemoteRollback { .. }
            | Self::RemoteStagingLeaseGrant { .. }
            | Self::RemoteStagingLeaseRevoke { .. }
            | Self::SkillUninstall { .. }
            | Self::VaultSetMasterPassword { .. }
            | Self::DeployContinuationConfirmApp { .. }
            | Self::WorkflowDelete { .. }
            | Self::TunnelCaddyDeploy { .. }
            | Self::GitOrgGiteaDeploy { .. }
            | Self::OrgTemplateReview { .. }
            | Self::OrgTemplatePolicyUpdate { .. } => PermissionLevel::L3HumanOnly,
        }
    }

    /// Whether this command is permitted to be invoked via `wpmmcc-dev-mcp`.
    pub fn is_mcp_exposed(&self) -> bool {
        !matches!(self.permission_level(), PermissionLevel::L3HumanOnly)
            && self.descriptor().mcp_tool_name.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn comp04_validation_attestation_prefers_original_json_bytes() {
        // Original wire JSON with non-BTree key order; typed round-trip must not be required
        // when verifying against the caller's original canonicalized Value tree.
        let raw = r#"{"version":"1.0.0","schema_version":"1.0","template_id":"t1","package_sha256":"aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899","level":"instantiate","recipe_valid":true,"parser_contract_version":"1.1","host":{"os":"linux"},"smoke_results":[],"created_at":"2026-01-01T00:00:00Z","client_attestation":"wpmmcc-validation-ed25519-v1;key_id=dead;signature=cafe","warnings":[]}"#;
        let from_raw = validation_attestation_message_from_raw_json(raw).unwrap();
        let value: serde_json::Value = serde_json::from_str(raw).unwrap();
        let from_value = validation_attestation_message_from_value(value).unwrap();
        assert_eq!(from_raw, from_value);
        assert!(!from_raw.windows(b"client_attestation".len()).any(|w| w == b"client_attestation"));
        assert!(is_supported_validation_bundle_schema("1.0"));
        assert!(!is_supported_validation_bundle_schema("9.9"));
        assert!(!is_supported_validation_bundle_schema(""));
    }

    #[test]
    fn all_l3_descriptors_never_expose_mcp_tools() {
        for desc in ALL_COMMAND_DESCRIPTORS {
            if desc.permission == PermissionLevel::L3HumanOnly {
                assert!(
                    desc.mcp_tool_name.is_none(),
                    "L3 command {} MUST NOT expose an MCP tool",
                    desc.command_id
                );
            }
        }
    }

    #[test]
    fn beta1_cloud_and_p2p_net_commands_have_valid_descriptors_and_no_mcp_exposure() {
        let ids: BTreeSet<&str> = ALL_COMMAND_DESCRIPTORS.iter().map(|d| d.command_id).collect();
        assert_eq!(ids.len(), ALL_COMMAND_DESCRIPTORS.len());

        let requests = [
            CommandRequest::CloudTemplatesList {
                api_base_url: None,
                profile: None,
                primary_category: None,
                category: None,
                source: None,
                query: None,
                tag: None,
                limit: None,
                cursor: None,
            },
            CommandRequest::CloudTemplatePreview {
                api_base_url: None,
                template_id: "tpl_1".into(),
            },
            CommandRequest::CloudTemplateInstall {
                api_base_url: None,
                template_id: "tpl_1".into(),
                dest_dir: "/tmp/demo".into(),
                project_name: "Demo".into(),
                overwrite: false,
                wizard_answers: BTreeMap::new(),
            },
            CommandRequest::TemplateCloudPublish {
                api_base_url: None,
                template_path: "demo.tplpkg".into(),
                validation_bundle_path: None,
                target_template_id: None,
                slug: Some("demo".into()),
                name: Some("Demo".into()),
                version: Some("1.0.0".into()),
                description: None,
                primary_category: Some("app-backend".into()),
                category: Some("fullstack".into()),
                visibility: Some("free_public".into()),
                changelog: None,
                tags: vec![],
                license: None,
                upstream_url: None,
                org_id: None,
            },
            CommandRequest::CloudSharedProjectsList,
            CommandRequest::CloudOrgList,
            CommandRequest::CloudOrgCreate { name: "Acme".into(), slug: None },
            CommandRequest::CloudOrgSkillCatalog { org_id: "org_1".into() },
            CommandRequest::CloudOrgSkillImport {
                org_id: "org_1".into(),
                skill_id: "oskill_1".into(),
                scope: "user".into(),
                project_dir: None,
            },
            CommandRequest::CloudOrgP2pExpose {
                org_id: "org_1".into(),
                shared_project_id: "shr_1".into(),
                service_name: "web".into(),
                expires_in_hours: Some(2),
            },
            CommandRequest::P2pNetPush {
                shared_project_id: "shr_1".into(),
                relay_url: "http://127.0.0.1:8788".into(),
                transfer_id: None,
                e2ee_key: None,
                force_full: false,
            },
            CommandRequest::P2pNetPull {
                shared_project_id: "shr_1".into(),
                relay_url: "http://127.0.0.1:8788".into(),
                transfer_id: "xfer_1".into(),
                total_chunks: 1,
                expected_blake3: "abc".into(),
                apply_now: false,
                e2ee_key: None,
                direct_addr: None,
            },
            CommandRequest::P2pSyncInbox {
                shared_project_id: "shr_1".into(),
                relay_url: "http://127.0.0.1:8788".into(),
            },
        ];

        for req in requests {
            assert!(!req.is_mcp_exposed(), "{} must not expose MCP", req.command_id());
            let desc = ALL_COMMAND_DESCRIPTORS
                .iter()
                .find(|d| d.command_id == req.command_id())
                .expect("descriptor exists");
            assert_eq!(desc.permission, req.permission_level());
            assert!(desc.mcp_tool_name.is_none());
        }
    }

    #[test]
    fn org_seat_cloud_org_commands_are_ui_cli_only_and_wire_roundtrip() {
        let cases = [
            (
                CommandRequest::CloudOrgList,
                "cloud.org.list",
                PermissionLevel::L0Read,
            ),
            (
                CommandRequest::CloudOrgCreate {
                    name: "Acme".into(),
                    slug: Some("acme".into()),
                },
                "cloud.org.create",
                PermissionLevel::L1LocalSoftWrite,
            ),
            (
                CommandRequest::CloudOrgSkillCatalog {
                    org_id: "org_abc".into(),
                },
                "cloud.org.skill.catalog",
                PermissionLevel::L0Read,
            ),
            (
                CommandRequest::CloudOrgSkillImport {
                    org_id: "org_abc".into(),
                    skill_id: "oskill_1".into(),
                    scope: "project".into(),
                    project_dir: Some("/tmp/p".into()),
                },
                "cloud.org.skill.import",
                PermissionLevel::L1LocalSoftWrite,
            ),
            (
                CommandRequest::CloudOrgP2pExpose {
                    org_id: "org_abc".into(),
                    shared_project_id: "shr_1".into(),
                    service_name: "web".into(),
                    expires_in_hours: Some(2),
                },
                "cloud.org.p2p.expose",
                PermissionLevel::L1LocalSoftWrite,
            ),
        ];

        for (req, id, level) in cases {
            assert_eq!(req.command_id(), id);
            assert_eq!(req.permission_level(), level);
            assert!(!req.is_mcp_exposed(), "{id} must stay off MCP");
            let desc = req.descriptor();
            assert_eq!(desc.command_id, id);
            assert!(desc.mcp_tool_name.is_none());
            assert!(!desc.supported_surfaces.contains(&CommandSurface::Mcp));
            assert!(desc.supported_surfaces.contains(&CommandSurface::Ui));
            assert!(desc.supported_surfaces.contains(&CommandSurface::Cli));

            let wire = serde_json::to_value(&req).unwrap();
            let back: CommandRequest = serde_json::from_value(wire).unwrap();
            assert_eq!(back.command_id(), id);
        }

        let mcp_tools: BTreeSet<&str> = ALL_COMMAND_DESCRIPTORS
            .iter()
            .filter_map(|d| d.mcp_tool_name)
            .collect();
        assert!(mcp_tools.len() >= 11, "MCP tools must retain >= 11 L0-L2 tools");
        assert_eq!(
            ALL_COMMAND_DESCRIPTORS
                .iter()
                .filter(|d| d.permission == PermissionLevel::L3HumanOnly && d.mcp_tool_name.is_some())
                .count(),
            0,
            "L3 MCP tools must remain strictly 0"
        );
    }

    #[test]
    fn error_codes_serialize_in_screaming_snake_case() {
        let raw = serde_json::to_string(&ErrorCode::AuthHumanApprovalRequired).unwrap();
        assert_eq!(raw, "\"AUTH_HUMAN_APPROVAL_REQUIRED\"");
    }

    #[test]
    fn cloud_templates_list_and_items_support_default_and_extended_fields() {
        let legacy_req: CommandRequest =
            serde_json::from_str(r#"{"command":"cloud_templates_list","params":{}}"#).unwrap();
        assert_eq!(
            legacy_req,
            CommandRequest::CloudTemplatesList {
                api_base_url: None,
                profile: None,
                primary_category: None,
                category: None,
                source: None,
                query: None,
                tag: None,
                limit: None,
                cursor: None,
            }
        );

        let filtered_req: CommandRequest = serde_json::from_str(
            r#"{"command":"cloud_templates_list","params":{"api_base_url":"https://api.wpmmcc.dev","profile":"web","category":"cms","source":"official","query":"wordpress","tag":"blog","limit":25,"cursor":"cur_abc"}}"#,
        )
        .unwrap();
        assert_eq!(
            filtered_req,
            CommandRequest::CloudTemplatesList {
                api_base_url: Some("https://api.wpmmcc.dev".into()),
                profile: Some("web".into()),
                primary_category: None,
                category: Some("cms".into()),
                source: Some("official".into()),
                query: Some("wordpress".into()),
                tag: Some("blog".into()),
                limit: Some(25),
                cursor: Some("cur_abc".into()),
            }
        );

        let item: CloudTemplateItem = serde_json::from_str(
            r#"{"id":"t1","owner_user_id":"u1","slug":"wp","name":"WP","profile":"web","visibility":"free_public","latest_version":"1.0.0","status":"active","description":"desc","created_at":"2026-01-01T00:00:00Z","is_official":true,"category":"cms","tags":["wp"],"license":"MIT","upstream_url":null}"#,
        )
        .unwrap();
        assert!(item.is_official);
        assert_eq!(item.category, "cms");
        assert_eq!(item.tags, vec!["wp".to_string()]);
        assert_eq!(item.license, "MIT");
        assert_eq!(item.upstream_url, None);
    }

    #[test]
    fn template_signature_fields_and_new_governance_commands_preserve_wire_compat() {
        let legacy_manifest: TemplateManifest = serde_json::from_str(
            r#"{"schema_version":"1.0","template_id":"t1","name":"T","version":"1.0.0","profile":"web","description":"d","author":"a","managed_paths":[],"created_at":"2026-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        assert_eq!(legacy_manifest.content_blake3, None);
        assert_eq!(legacy_manifest.signer_public_key_b64, None);
        assert_eq!(legacy_manifest.signature_b64, None);

        let legacy_preview: TemplatePreviewReport = serde_json::from_str(
            r#"{"manifest":{"schema_version":"1.0","template_id":"t1","name":"T","version":"1.0.0","profile":"web","description":"d","author":"a","managed_paths":[],"created_at":"2026-01-01T00:00:00Z"},"file_count":0,"files":[],"managed_paths":[],"safety_warnings":[],"safe_to_import":true}"#,
        )
        .unwrap();
        assert!(!legacy_preview.signature_verified);
        assert_eq!(legacy_preview.signer_public_key_b64, None);

        let toggle = CommandRequest::BoardChecklistToggle {
            card_id: "TASK-1".into(),
            step: 1,
            passed: true,
            expected_revision: None,
        };
        assert_eq!(toggle.command_id(), "board.checklist.toggle");
        assert_eq!(toggle.permission_level(), PermissionLevel::L3HumanOnly);
        assert!(!toggle.is_mcp_exposed());

        let dep_hist = CommandRequest::DeployHistoryList;
        assert_eq!(dep_hist.command_id(), "deploy.history.list");
        assert_eq!(dep_hist.permission_level(), PermissionLevel::L0Read);
        assert!(!dep_hist.is_mcp_exposed());

        let audit = CommandRequest::AuditLogList { limit: Some(25) };
        assert_eq!(audit.command_id(), "audit.log.list");
        assert_eq!(audit.permission_level(), PermissionLevel::L0Read);
        assert!(!audit.is_mcp_exposed());

        let claim = CommandRequest::IssueClaim {
            issue_id: "ISS-1".into(),
            agent_id: Some("claude-code".into()),
        };
        assert_eq!(claim.command_id(), "issue.claim");
        assert_eq!(claim.permission_level(), PermissionLevel::L1LocalSoftWrite);
        assert!(claim.is_mcp_exposed());

        let mcp_tools: BTreeSet<&str> = ALL_COMMAND_DESCRIPTORS
            .iter()
            .filter_map(|d| d.mcp_tool_name)
            .collect();
        assert!(mcp_tools.len() >= 11);
        assert_eq!(
            ALL_COMMAND_DESCRIPTORS
                .iter()
                .filter(|d| d.permission == PermissionLevel::L3HumanOnly && d.mcp_tool_name.is_some())
                .count(),
            0
        );
        assert_eq!(MCP_CONTRACT_VERSION, "2.2");
    }

    #[test]
    fn m08_rejects_unknown_run_target_and_input_fields() {
        let typo_service =
            r#"{"id":"t","label":"T","command":"pwd","service_idd":"api"}"#;
        assert!(
            serde_json::from_str::<RunTargetDef>(typo_service).is_err(),
            "RunTargetDef must reject unknown field `service_idd`"
        );

        let typo_workdir =
            r#"{"id":"t","label":"T","command":"pwd","work_dir":"sub"}"#;
        assert!(
            serde_json::from_str::<RunTargetDef>(typo_workdir).is_err(),
            "RunTargetDef must reject unknown field `work_dir`"
        );

        let typo_input =
            r#"{"name":"env","label":"Env","type":"string","requried":true}"#;
        assert!(
            serde_json::from_str::<RunTargetInputDef>(typo_input).is_err(),
            "RunTargetInputDef must reject unknown field `requried`"
        );

        let err_manifest = parse_and_validate_run_manifest(
            r#"{"schema_version":"1.0","targets":[{"id":"t","label":"T","command":"pwd","service_idd":"api"}]}"#,
        )
        .unwrap_err();
        assert!(err_manifest.contains("service_idd"), "err={err_manifest}");

        let ok_ext = parse_and_validate_run_manifest(
            r#"{"schema_version":"1.0","extensions":{"owner":"qa"},"targets":[{"id":"t","label":"T","command":"pwd","cwd":"sub","service_id":"api","extensions":{"tier":"smoke"},"inputs":[{"name":"env","label":"Env","type":"string","extensions":{"ui":"select"}}]}]}"#,
        )
        .unwrap();
        assert_eq!(ok_ext.len(), 1);
        assert_eq!(ok_ext[0].workdir.as_deref(), Some("sub"));
        assert_eq!(ok_ext[0].service_id.as_deref(), Some("api"));
    }

    #[test]
    fn a02_protocol_version_negotiation_and_new_error_codes() {
        assert_eq!(PROTOCOL_VERSION, "2.0");
        assert_eq!(MIN_SUPPORTED_PROTOCOL_VERSION, "1.0");

        for valid in ["1.0", "1.1", "1.99", "2.0", "2.5", " 2.0 "] {
            assert!(
                validate_protocol_version(valid).is_ok(),
                "expected `{valid}` to be accepted"
            );
        }

        for invalid in ["0.9", "0.0", "3.0", "3.1", "99.0", "", "2", "v2.0", "2.0.1", "1.-1", "abc"] {
            let err = validate_protocol_version(invalid)
                .expect_err(&format!("expected `{invalid}` to be rejected"));
            assert_eq!(err.code, ErrorCode::UnsupportedProtocolVersion);
            assert!(!err.retryable);
        }

        let cases = [
            (ErrorCode::VersionConflict, "\"VERSION_CONFLICT\""),
            (ErrorCode::LeaseConflict, "\"LEASE_CONFLICT\""),
            (ErrorCode::ResourceBusy, "\"RESOURCE_BUSY\""),
            (ErrorCode::OwnerUnavailable, "\"OWNER_UNAVAILABLE\""),
            (
                ErrorCode::UnsupportedProtocolVersion,
                "\"UNSUPPORTED_PROTOCOL_VERSION\"",
            ),
            (ErrorCode::CorruptTrustStore, "\"CORRUPT_TRUST_STORE\""),
            (ErrorCode::ValidationFailed, "\"VALIDATION_FAILED\""),
        ];
        for (code, expected) in cases {
            assert_eq!(serde_json::to_string(&code).unwrap(), expected);
            assert_eq!(serde_json::from_str::<ErrorCode>(expected).unwrap(), code);
        }
    }

    #[test]
    fn fade_remote_writes_require_human_approval_even_for_staging() {
        let request = CommandRequest::FadeAppInstallDirect {
            workspace_id: "personal".into(), template_id: "tpl_official_n8n_workflows".into(),
            app_name: "test".into(), target_host_id: "registered-stage".into(),
            host_port: 18080, driver_kind: None, allow_try_install_t2: None,
        };
        assert_eq!(request.permission_level(), PermissionLevel::L3HumanOnly);
        for action in ["backup", "restore", "start", "stop", "uninstall", "migrate", "rollback"] {
            let request = CommandRequest::FadeAppDeployManage {
                workspace_id: "personal".into(), action: action.into(), app_id: "app".into(),
                target_host_id: Some("registered-stage".into()), deployment_id: None,
                release_id: None, host_port: None, driver_kind: None, backup_id: None,
                delete_volumes: None, delete_project: None, is_emergency_recovery: None,
            };
            assert_eq!(request.permission_level(), PermissionLevel::L3HumanOnly);
        }
    }

    #[test]
    fn a02_all_command_descriptors_complete_and_mcp_l3_excluded() {
        assert_eq!(ALL_COMMAND_DESCRIPTORS.len(), 256);

        let mut seen_ids = BTreeSet::new();
        for desc in ALL_COMMAND_DESCRIPTORS {
            assert!(
                seen_ids.insert(desc.command_id),
                "duplicate command_id {}",
                desc.command_id
            );
            assert!(!desc.input_schema_id.trim().is_empty());
            assert!(!desc.output_schema_id.trim().is_empty());
            assert!(!desc.supported_surfaces.is_empty());

            let has_mcp_surface = desc.supported_surfaces.contains(&CommandSurface::Mcp);
            assert_eq!(
                has_mcp_surface,
                desc.mcp_tool_name.is_some(),
                "descriptor {} MCP surface mismatch with mcp_tool_name",
                desc.command_id
            );

            if desc.permission == PermissionLevel::L3HumanOnly {
                assert!(
                    !has_mcp_surface,
                    "L3HumanOnly command {} MUST NEVER include CommandSurface::Mcp",
                    desc.command_id
                );
                assert!(desc.mcp_tool_name.is_none());
            }
            if desc.permission == PermissionLevel::L0Read {
                assert_eq!(
                    desc.idempotency_mode,
                    IdempotencyMode::PureRead,
                    "L0Read command {} must be PureRead",
                    desc.command_id
                );
            }

            let dto = CommandDescriptorDto::from(desc);
            let round: CommandDescriptorDto =
                serde_json::from_str(&serde_json::to_string(&dto).unwrap()).unwrap();
            assert_eq!(dto, round);
        }

        // Verify 1:1 coverage with every variant of CommandRequest
        let all_requests = vec![
            CommandRequest::HwDoctor,
            CommandRequest::MirrorRace { preset: "cn".into() },
            CommandRequest::AgentScan,
            CommandRequest::AgentInstall { agent_id: "a".into(), scope: "user".into() },
            CommandRequest::AgentUninstall { agent_id: "a".into(), scope: "user".into() },
            CommandRequest::ProjectInit {
                dir: ".".into(),
                name: "n".into(),
                profile: ProjectProfile::Web,
                overwrite: false,
            },
            CommandRequest::ProjectGitRemoteGet {
                name: "origin".into(),
            },
            CommandRequest::ProjectGitRemoteSet {
                url: "https://github.com/example/repo.git".into(),
                name: "origin".into(),
            },
            CommandRequest::ProjectGitIdentityGet,
            CommandRequest::ProjectGitIdentitySet {
                user_name: "Ada".into(),
                user_email: "ada@example.com".into(),
            },
            CommandRequest::ProjectOrphanVolumesList,
            CommandRequest::TemplateDemoList,
            CommandRequest::ProjectOrphanVolumeClear {
                tombstone_id: "ovt_1".into(),
            },
            CommandRequest::BriefGet {
                include_standards: true,
                include_open_issues: true,
                include_associated_resources: true,
            },
            CommandRequest::SpecGet,
            CommandRequest::SpecPropose {
                title: "t".into(),
                summary_plain: "s".into(),
                acceptance_criteria: vec![],
            },
            CommandRequest::SpecFreeze,
            CommandRequest::DecisionList,
            CommandRequest::DecisionCreate {
                question_plain: "q".into(),
                context_plain: "c".into(),
                options: vec![],
            },
            CommandRequest::DecisionResolve { decision_id: "d".into(), option_id: "o".into() },
            CommandRequest::EnvControl { target_service: None, action: EnvAction::Up, command: None },
            CommandRequest::BoardList,
            CommandRequest::BoardUpsert {
                card_id: None,
                title: "t".into(),
                column: BoardColumn::Todo,
                note: None,
                expected_revision: None,
                claimed_by: None,
            },
            CommandRequest::BoardComplete { card_id: "c".into(), force: false, expected_revision: None },
            CommandRequest::TestSubmit {
                card_id: "c".into(),
                summary_plain: "s".into(),
                checklist: vec![],
                expected_revision: None,
            },
            CommandRequest::TestRun { target_id: "t".into(), inputs: BTreeMap::new() },
            CommandRequest::IssueList { status: None },
            CommandRequest::IssueCreate {
                title: "t".into(),
                description: "d".into(),
                target_id: None,
                target_inputs: BTreeMap::new(),
                page_url: None,
                expected_behavior: None,
                repro_steps: None,
                source_card_id: None,
                source_step: None,
                fix_baseline_commit: None,
            },
            CommandRequest::IssueResolve {
                issue_id: "i".into(),
                fix_summary_plain: "f".into(),
                knowledge_note: None,
                agent_id: None,
            },
            CommandRequest::IssueVerify { issue_id: "i".into(), approved: true },
            CommandRequest::AssetUpsert {
                asset_type: AssetType::Doc,
                id: "id".into(),
                title: "t".into(),
                content: "c".into(),
                    expected_sha256: None,
                },
            CommandRequest::SecretSet { key: "k".into(), value: "v".into(), env_profile: "dev".into() },
            CommandRequest::VcsCheckpointStatus,
            CommandRequest::VcsCheckpointCreate { note: "n".into() },
            CommandRequest::VcsCheckpointRestore { checkpoint_id: "cp".into() },
            CommandRequest::ReleasePreflight,
            CommandRequest::ReleasePrepare { version: "1.0.0".into(), strict: false },
            CommandRequest::ReleaseExport { version: "1.0.0".into(), strict: false },
            CommandRequest::DeployHistoryList,
            CommandRequest::ProjectDelete {
                project_id: "p".into(),
                purge_files: false,
                delete_volumes: false,
            },
            CommandRequest::ProjectList,
            CommandRequest::ProjectReindex,
            CommandRequest::ProjectSearch { query: "q".into() },
            CommandRequest::ChangeDeltaList,
            CommandRequest::ChangeDeltaCreate {
                title: "t".into(),
                summary_plain: "s".into(),
                impacted_specs: vec![],
            },
            CommandRequest::SecretListKeys { env_profile: None },
            CommandRequest::TemplatePack {
                output_path: "o".into(),
                template_id: "t".into(),
                name: "n".into(),
                version: "1".into(),
                description: "d".into(),
                clean_skeleton: true,
                content: None,
                extra_managed_paths: vec![],
                migrations: None,
                primary_category: None,
                category: None,
                wizard_fields: vec![],
            },
            CommandRequest::TemplatePreview { template_path: "p".into() },
            CommandRequest::TemplateImport {
                template_path: "p".into(),
                dest_dir: "d".into(),
                project_name: "n".into(),
                overwrite: false,
                allow_unsigned: false,
                wizard_answers: BTreeMap::new(),
            },
            CommandRequest::TemplateUpgrade {
                template_path: "p".into(),
                accept_conflicts: vec![],
                accept_new_managed_paths: vec![],
                wizard_answers: BTreeMap::new(),
            },
            CommandRequest::TemplateUpgradeWithMigrations {
                template_path: "p".into(),
                accept_conflicts: vec![],
                accept_new_managed_paths: vec![],
                accept_delete_paths: vec![],
                accept_renames: vec![],
                wizard_answers: BTreeMap::new(),
                allow_signer_change: false,
            },
            CommandRequest::TemplateAdopt {
                template_path: "p".into(),
                accept_conflicts: vec![],
                wizard_answers: BTreeMap::new(),
            },
            CommandRequest::TemplateValidate {
                template_path: "p".into(),
                level: "instantiate".into(),
                wizard_answers: BTreeMap::new(),
            },
            CommandRequest::GithubSoftScan {
                repo_url: Some("https://github.com/example/repo.git".into()),
                branch: Some("main".into()),
                base_dir: String::new(),
                local_path: None,
                dest_dir: None,
                ensure_governance: false,
                project_name: None,
                project_profile: None,
                expected_commit_sha: None,
            },
            CommandRequest::TemplateTrustReset { registry_url: None },
            CommandRequest::CloudSessionStatus,
            CommandRequest::CloudLogin {
                api_base_url: "http://127.0.0.1".into(),
                email: "a@b.c".into(),
                access_token: "tok".into(),
            },
            CommandRequest::CloudLogout,
            CommandRequest::P2pIdentity,
            CommandRequest::P2pSyncPack {
                output_path: "o".into(),
                base_manifest_path: None,
                use_baseline: None,
            },
            CommandRequest::P2pSyncApply { bundle_path: "b".into() },
            CommandRequest::P2pSyncDiff { bundle_path: "b".into() },
            CommandRequest::P2pAssistPropose {
                peer_node_id: "n".into(),
                tier: AssistPermissionTier::ReadOnlyDiag,
                summary_plain: "s".into(),
                proposed_command: None,
            },
            CommandRequest::P2pAssistApprove { request_id: "r".into(), approved: true },
            CommandRequest::HwMigrateStorage { target_dir: "d".into() },
            CommandRequest::HwWslAssist { execute: false },
            CommandRequest::RuntimeCatalogList,
            CommandRequest::RuntimeInstall {
                tool_id: "t".into(),
                preset: "cn".into(),
                source_url: None,
                expected_sha256: None,
                offline_archive: None,
                version: None,
            },
            CommandRequest::TemplateCatalogOfficial,
            CommandRequest::TemplateInstantiateOfficial {
                template_id: "t".into(),
                dest_dir: "d".into(),
                project_name: "n".into(),
                overwrite: false,
            },
            CommandRequest::TemplateDemoRun {
                template_id: "official-web-vite-api".into(),
            },
            CommandRequest::TemplateDemoStop {
                demo_run_id: "demo_abc".into(),
                purge: true,
            },
            CommandRequest::TemplateDemoPromote {
                demo_run_id: "demo_abc".into(),
                dest_dir: "d".into(),
                project_name: "n".into(),
                overwrite: false,
            },
            CommandRequest::EnvContrastBuild {
                left: EnvContrastSideInput {
                    env_id: "env_a".into(),
                    label: "A".into(),
                    status: "ready".into(),
                    preview_url: None,
                    image_refs: vec![],
                    notes_excerpt: None,
                },
                right: EnvContrastSideInput {
                    env_id: "env_b".into(),
                    label: "B".into(),
                    status: "blocked".into(),
                    preview_url: None,
                    image_refs: vec![],
                    notes_excerpt: None,
                },
                task_label: Some("t14".into()),
            },
            CommandRequest::EnvManagedBind {
                env_project_id: "env_1".into(),
                project_id: "proj_a".into(),
                worktree_id: None,
                canonical_root_path: "/tmp/wpmmcc-fixture/env_1".into(),
                compose_project_name: "wpmmcc-env-1".into(),
                lease_namespace: "env_1".into(),
            },
            CommandRequest::EnvManagedUnbind {
                env_project_id: "env_1".into(),
                require_stopped: false,
                retain_running: false,
                delete_volumes: false,
            },
            CommandRequest::ProjectResourcesList,
            CommandRequest::DiagnosticsExport { output_path: "o".into() },
            CommandRequest::RegistryRefresh { url: "u".into(), public_key_b64: "k".into() },
            CommandRequest::RegistrySyncOfficial { api_base_url: None, force: false },
            CommandRequest::MirrorPresetGet,
            CommandRequest::MirrorPresetSet { preset: "auto".into() },
            CommandRequest::SettingsProjectsDirGet,
            CommandRequest::SettingsProjectsDirSet {
                dir: "/tmp/wpmmcc-projects".into(),
            },
            CommandRequest::MirrorRouteStatus { probe: false },
            CommandRequest::MirrorResolve {
                kind: "runtime".into(),
                query: "node".into(),
                version: Some("20".into()),
                preset: None,
                target_os: None,
                target_arch: None,
                cuda: None,
            },
            CommandRequest::MirrorCompatCheck {
                check_remote: false,
                target_tool: None,
                target_version: None,
                preset: None,
            },
            CommandRequest::HardwareSerialList,
            CommandRequest::HardwareSerialRead { port: "/dev/null".into(), max_lines: None },
            CommandRequest::BoardSyncExternal {
                provider: "github".into(),
                api_base: "https://api.github.com".into(),
                repo_or_workspace: "a/b".into(),
                token: "t".into(),
                direction: "pull".into(),
            },
            CommandRequest::WorktreeList,
            CommandRequest::WorktreeCreate { card_id: "c".into(), branch_name: None },
            CommandRequest::WorktreeRemove { card_id: "c".into(), force: false },
            CommandRequest::CloudTemplatesList {
                api_base_url: None,
                profile: None,
                primary_category: None,
                category: None,
                source: None,
                query: None,
                tag: None,
                limit: None,
                cursor: None,
            },
            CommandRequest::CloudTemplatePreview {
                api_base_url: None,
                template_id: "t".into(),
            },
            CommandRequest::CloudTemplateInstall {
                api_base_url: None,
                template_id: "t".into(),
                dest_dir: "d".into(),
                project_name: "n".into(),
                overwrite: false,
                wizard_answers: BTreeMap::new(),
            },
            CommandRequest::TemplateCloudPublish {
                api_base_url: None,
                template_path: "p".into(),
                validation_bundle_path: None,
                target_template_id: None,
                slug: None,
                name: None,
                version: None,
                description: None,
                primary_category: None,
                category: None,
                visibility: None,
                changelog: None,
                tags: vec![],
                license: None,
                upstream_url: None,
                org_id: None,
            },
            CommandRequest::CloudSharedProjectsList,
            CommandRequest::CloudOrgList,
            CommandRequest::CloudOrgCreate { name: "Acme".into(), slug: None },
            CommandRequest::CloudOrgSkillCatalog { org_id: "org_1".into() },
            CommandRequest::CloudOrgSkillImport {
                org_id: "org_1".into(),
                skill_id: "oskill_1".into(),
                scope: "user".into(),
                project_dir: None,
            },
            CommandRequest::CloudOrgP2pExpose {
                org_id: "org_1".into(),
                shared_project_id: "shr_1".into(),
                service_name: "web".into(),
                expires_in_hours: Some(2),
            },
            CommandRequest::P2pNetPush {
                shared_project_id: "s".into(),
                relay_url: "r".into(),
                transfer_id: None,
                e2ee_key: None,
                force_full: false,
            },
            CommandRequest::P2pNetPull {
                shared_project_id: "s".into(),
                relay_url: "r".into(),
                transfer_id: "t".into(),
                total_chunks: 1,
                expected_blake3: "b".into(),
                apply_now: false,
                e2ee_key: None,
                direct_addr: None,
            },
            CommandRequest::P2pSyncInbox {
                shared_project_id: "s".into(),
                relay_url: "r".into(),
            },
            CommandRequest::BoardChecklistToggle {
                card_id: "c".into(),
                step: 1,
                passed: true,
                expected_revision: None,
            },
            CommandRequest::AuditLogList { limit: None },
            CommandRequest::IssueClaim { issue_id: "i".into(), agent_id: None },
            CommandRequest::BoardReleaseLease { card_id: "c".into() },
            CommandRequest::AgentRunList { limit: Some(20), status: None },
            CommandRequest::ManageOperation {
                action: "get".into(),
                operation_id: "op_1".into(),
                wait_ms: Some(1000),
            },
            CommandRequest::CloudAuthExchangeCode {
                api_base_url: "https://api.wpmmcc.dev".into(),
                code: "wpc_123".into(),
                code_verifier: Some("verifier".into()),
                device_name: Some("mac".into()),
                allow_custom_api_url: false,
            },
            CommandRequest::CloudInvitationList,
            CommandRequest::CloudInvitationRespond {
                invitation_id: "inv_1".into(),
                accept: true,
            },
            CommandRequest::CloudSharedProjectInvite {
                shared_project_id: "shr_1".into(),
                email: "peer@example.com".into(),
                role: Some("collaborator".into()),
            },
            CommandRequest::ProjectSetExecTrusted {
                project_id: "proj_1".into(),
                trusted: true,
                release_quarantine: false,
            },
            CommandRequest::CheckpointRestorePreview {
                checkpoint_id: "cp_1".into(),
            },
            CommandRequest::RunningServicesList,
            CommandRequest::RunningServicesStopAll,
            CommandRequest::AdapterPreview {
                agent_id: "claude-code".into(),
                scope: "project".into(),
                uninstall: false,
            },
            CommandRequest::ReleaseExportManifest,
            CommandRequest::SchemasExport,
            CommandRequest::HwDockerAssist {
                execute: false,
                action: "oss_default".into(),
                preset: "auto".into(),
                memory_mb: Some(4096),
                cpus: Some(4),
            },
            CommandRequest::ContainerCapabilitiesList,
            CommandRequest::ContainerRulesSynthesize {
                input: ContainerSynthesisInput {
                    project_name: "Demo".into(),
                    profile: ProjectProfile::Web,
                    archetype: Some("web.fullstack".into()),
                    capabilities: vec![],
                    scan_dir: None,
                    runtime_preference: None,
                    include_compose: None,
                },
            },
            CommandRequest::ProjectSmartInit {
                dir: ".".into(),
                input: ContainerSynthesisInput {
                    project_name: "Demo".into(),
                    profile: ProjectProfile::Web,
                    archetype: Some("web.fullstack".into()),
                    capabilities: vec![],
                    scan_dir: None,
                    runtime_preference: None,
                    include_compose: None,
                },
                overwrite: false,
            },
            CommandRequest::TemplateSmartConfigure {
                input: ContainerSynthesisInput {
                    project_name: "Demo".into(),
                    profile: ProjectProfile::Web,
                    archetype: Some("web.fullstack".into()),
                    capabilities: vec![],
                    scan_dir: None,
                    runtime_preference: None,
                    include_compose: None,
                },
                overwrite: false,
            },
            CommandRequest::HwSetupCheck {
                probe_mirrors: false,
            },
            CommandRequest::HostProfileGet,
            CommandRequest::HostFitPolicyGet,
            CommandRequest::HostFitPolicySet {
                overrides: FitPolicyOverridesDto::default(),
                reset_to_recommended: false,
            },
            CommandRequest::HostFitEvaluate {
                intent: FitIntent::Browse,
                requirements: FitRequirementDto::default(),
                force: false,
            },
            CommandRequest::SkillCatalog,
            CommandRequest::SkillImport {
                skill_id: "wpmmcc-workflow".into(),
                scope: "user".into(),
                project_dir: None,
                force: false,
            },
            CommandRequest::ContainerImagesList,
            CommandRequest::ContainerImagesPrune { execute: false },
            CommandRequest::P2pEnvCheck,
            CommandRequest::RemoteTargetList,
            CommandRequest::RemoteTargetUpsert {
                target_id: "prod-1".into(),
                display_name: "Prod 1".into(),
                env_tier: "production".into(),
                connection_kind: "ssh".into(),
                host: "127.0.0.1".into(),
                mesh_ip: None,
                port: 22,
                os: Some("linux".into()),
                arch: Some("amd64".into()),
                ssh_username: Some("deploy".into()),
                host_key_sha256: None,
                ssh_privkey: None,
                ssh_passphrase: None,
                ssh_password: None,
                panel_api_base: None,
                panel_tls_insecure: false,
                panel_endpoint_id: None,
                panel_api_token: None,
                capabilities: vec![],
                labels: vec![],
                public_port_map: None,
            },
            CommandRequest::RemoteTargetRemove {
                target_id: "prod-1".into(),
                purge_credentials: false,
            },
            CommandRequest::RemotePlanGet { profile_name: None },
            CommandRequest::RemotePlanDiff {
                profile_name: None,
                proposal_id: None,
            },
            CommandRequest::RemotePlanPropose {
                expected_revision: Some(1),
                summary_plain: "Split AI service".into(),
                plan_profile: RemotePlanProfileDto {
                    profile_name: "staging".into(),
                    env_tier: "staging".into(),
                    strategy: "direct_ssh_container".into(),
                    domain: None,
                    tls_mode: "caddy_auto".into(),
                    preserve_volumes: true,
                    preserve_remote_env: true,
                    interconnect: "tailscale_mesh_preferred".into(),
                    mirror_preset_override: None,
                    bindings: vec![],
                    cluster_spec: None,
                },
            },
            CommandRequest::RemotePlanApply {
                proposal_id: Some("rdelta_1".into()),
                expected_revision: None,
                plan_profile: None,
                activate_profile: None,
            },
            CommandRequest::RemoteProbe { profile_name: None },
            CommandRequest::RemoteDeploy {
                profile_name: None,
                version: None,
            },
            CommandRequest::RemoteRollback {
                profile_name: None,
                service_id: None,
                to_release: None,
            },
            CommandRequest::RemoteLogs {
                profile_name: None,
                service_id: "api".into(),
                tail: Some(50),
            },
            CommandRequest::RemoteStagingLeaseGrant {
                profile_name: "staging".into(),
                ttl_minutes: Some(30),
            },
            CommandRequest::RemoteStagingLeaseRevoke { lease_id: None },
            CommandRequest::ServerList,
            CommandRequest::ServerUpsert {
                server_id: None,
                name: "s1".into(),
                host: "127.0.0.1".into(),
                port: 22,
                ssh_user: "root".into(),
                auth_mode: "ssh_key".into(),
                credential_ref: None,
                runtime_kind: "docker".into(),
                workspace_dir: None,
                host_key_sha256: None,
                ssh_password: None,
                ssh_privkey: None,
            },
            CommandRequest::ServerProbe { server_id: "srv_1".into() },
            CommandRequest::ServerRemove { server_id: "srv_1".into(), force: false },
            CommandRequest::ContainerPresetsList,
            CommandRequest::ContainerList {
                server_id: None,
                project_id: None,
                query: None,
                status: None,
                app_id: None,
            },
            CommandRequest::ContainerCreate {
                name: "c1".into(),
                target_kind: "local".into(),
                server_id: None,
                base_preset: "node-ts".into(),
                binding_kind: "project_env".into(),
                git_url: None,
                project_id: Some("proj_1".into()),
                project_dir: None,
                env_stage: Some("dev".into()),
                host_port: None,
                container_port: None,
                compose_yaml: None,
            },
            CommandRequest::ContainerAction {
                container_id: "ctr_1".into(),
                action: "start".into(),
                project_id: None,
                env_stage: None,
                tunnel_domain: None,
            },
            CommandRequest::OssCatalogSearch { query: None, category: None, delivery_form: None, api_base_url: None, force_sync: None, page: None, page_size: None },
            CommandRequest::OssRepoProbe { git_url_or_path: "https://github.com/example/repo".into() },
            CommandRequest::OssRepoInstall {
                repo_name: "repo".into(),
                git_url: "https://github.com/example/repo".into(),
                container_id: None,
                auto_create_container: true,
                target_kind: None,
                server_id: None,
                base_preset: None,
                fallback_agent_id: None,
                force_agent_assist: None,
            },
            CommandRequest::TemplateTaskList,
            CommandRequest::TemplateTaskUpsert {
                task_id: None,
                repo_name: "repo".into(),
                git_url: "https://github.com/example/repo".into(),
                container_id: None,
                assigned_agent_id: "claude-code".into(),
                status: "pending".into(),
                rules_text: "rules".into(),
                requirements_text: "reqs".into(),
                progress_note: None,
            },
            CommandRequest::SkillCatalogSearch { query: None, category_id: None, kind: None, api_base_url: None, force_sync: None, page: None, page_size: None },
            CommandRequest::SkillVerifyAndMount {
                skill_id: "registry_0001".into(),
                target_agents: vec!["claude-code".into()],
                inline_content_override: None,
                project_dir_override: None,
            },
            CommandRequest::SkillUpgrade {
                skill_id: "registry_0001".into(),
                target_agents: vec!["claude-code".into()],
                inline_content_override: None,
                project_dir_override: None,
                scope: None,
            },
            CommandRequest::SkillUninstall {
                extension_id_or_slug: "registry_0001".into(),
                target_agents: vec!["claude-code".into()],
                project_dir_override: None,
                scope: None,
            },
            CommandRequest::ProjectTemplateExport {
                target_project_dir: String::new(),
                output_path: String::new(),
                template_name: "tpl".into(),
                version: "1.0.0".into(),
                include_docs_and_specs: true,
                include_task_and_board_config: true,
                description: None,
            },
            CommandRequest::ProjectTemplateRestore {
                archive_path: "a.tplpkg".into(),
                dest_dir: "dest".into(),
                new_project_name: None,
            },
            CommandRequest::AdeTaskList {
                filter_project_id: None,
                filter_scope_kind: None,
                filter_target_id: None,
            },
            CommandRequest::AdeTaskAssign {
                scope_kind: None,
                target_project_dir: None,
                app_id: None,
                deployment_id: None,
                lifecycle_mode: None,
                item_kind: "board_task".into(),
                item_id: "card-1".into(),
                title: "Fix UI".into(),
                assigned_agent_id: "claude-code".into(),
                container_id: None,
                env_stage: None,
                execution_rules: "run tests".into(),
                status: None,
                follow_up_message: None,
            },
            CommandRequest::AgentToolsProbe,
            CommandRequest::AgentConfigGet { agent_id: None },
            CommandRequest::AgentConfigSave {
                agent_id: "claude-code".into(),
                mcp_enabled: true,
                mcp_extra_servers_json: "{}".into(),
                acp_enabled: true,
                acp_endpoint_or_args: "--acp".into(),
                quota_failover_accounts: vec![],
                enabled_plugins: vec![],
            },
            CommandRequest::IntegrationsGet,
            CommandRequest::IntegrationsSave { input: GlobalIntegrationsSaveInput::default() },
            CommandRequest::TunnelRouteBind {
                route_id: None,
                project_id: "proj_1".into(),
                env_stage: "dev".into(),
                container_id: None,
                subdomain_or_hostname: "dev.example.com".into(),
                local_target_url: "http://127.0.0.1:3000".into(),
                enabled: true,
            },
            CommandRequest::TunnelRouteList,
            CommandRequest::BackupCreate {
                scope: "application".into(),
                target_project_dir: None,
                storage_target: "local".into(),
                note: None,
            },
            CommandRequest::BackupList,
            CommandRequest::TemplateTaskExecute {
                task_id: "ttask_1".into(),
                simulate_quota_failover: None,
            },
            CommandRequest::AdeTaskExecute {
                assignment_id: "ade_1".into(),
                simulate_quota_failover: None,
                bound_skill_ids: None,
            },
            CommandRequest::AdeTaskReview {
                assignment_id: "ade_1".into(),
                decision: "approve_merge".into(),
                reviewer_note: None,
                line_comments: vec![],
            },
            CommandRequest::MockServicesControl {
                action: "status".into(),
                port: None,
                auto_bind_integrations: None,
            },
            CommandRequest::IntegrationVerify {
                target: "all".into(),
            },
            CommandRequest::BackupRestore {
                backup_id: "bak_1".into(),
                target_dir: None,
                prefer_remote_download: None,
                passphrase: None,
            },
            CommandRequest::FadeWorkspaceList,
            CommandRequest::FadeWorkspaceProbeOrgInfo {
                org_server_url: "https://org.example.com".into(),
            },
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: "http://127.0.0.1:9901".into(),
                login_handle: "alice".into(),
                password: "pw".into(),
                device_label: None,
                request_offline_lease: Some(true),
            },
            CommandRequest::FadeWorkspaceAcceptInviteAndConnect {
                org_server_url: "https://org.example.com".into(),
                invite_code: "inv_demo_code".into(),
                login_handle: "alice".into(),
                display_name: Some("Alice".into()),
                password: "sample-invite-value".into(),
                device_label: None,
                request_offline_lease: Some(true),
            },
            CommandRequest::FadeWorkspaceSwitch {
                workspace_id: "personal".into(),
            },
            CommandRequest::FadeWorkspaceDisconnect {
                workspace_id: "org_ws_1_1".into(),
                mode: "disconnect".into(),
            },
            CommandRequest::FadeRevocationSync {
                workspace_id: "org_ws_1_1".into(),
                simulate_fail_asset_id: None,
            },
            CommandRequest::FadeLegacyMigrate {
                action: "migrate".into(),
                migration_id: None,
            },
            CommandRequest::FadeAppList { workspace_id: None },
            CommandRequest::FadeAppInstallDirect {
                workspace_id: "personal".into(),
                template_id: "tpl_wp".into(),
                app_name: "WP".into(),
                target_host_id: "local".into(),
                host_port: 18080,
                driver_kind: None,
                allow_try_install_t2: None,
            },
            CommandRequest::FadeProjectPublishRelease {
                workspace_id: "personal".into(),
                project_id: "proj_1".into(),
                app_id: None,
                app_name: "App".into(),
                version: "1.0.0".into(),
                default_port: 18081,
                license_spdx: None,
                license: None,
                build_target: None,
                notes: None,
            },
            CommandRequest::FadeAppDeployManage {
                workspace_id: "personal".into(),
                action: "stop".into(),
                app_id: "app_1".into(),
                deployment_id: Some("dep_1".into()),
                release_id: None,
                target_host_id: None,
                host_port: None,
                driver_kind: None,
                backup_id: None,
                delete_volumes: None,
                delete_project: None,
                is_emergency_recovery: None,
            },
            CommandRequest::FadeAppConvertToProject {
                workspace_id: "personal".into(),
                app_id: "app_1".into(),
                new_project_name: "App Dev".into(),
            },
            CommandRequest::FadeTemplateCatalogQuery {
                workspace_id: "personal".into(),
                resource_kind: None,
                target_platform: None,
                direct_template_id: None,
            },
            CommandRequest::FadeOrgTemplateManage {
                workspace_id: "org_ws_1_1".into(),
                action: "create".into(),
                template_id: None,
                name: Some("Org Tpl".into()),
                version: Some("1.0.0".into()),
                resource_kind: Some("app_template".into()),
                summary: None,
                cloud_api_url: None,
            },
            CommandRequest::FadeTaskQueueList { workspace_id: None },
            CommandRequest::FadeTaskQueueManage {
                workspace_id: "personal".into(),
                action: "enqueue_and_run".into(),
                task_id: None,
                task_kind: Some("dev".into()),
                target_asset_id: Some("proj_1".into()),
                title: Some("Run".into()),
                execution_mode: Some("formal".into()),
                external_agent_bin: None,
            },
            CommandRequest::FadeProjectExportGuard {
                workspace_id: "personal".into(),
                project_id: "proj_1".into(),
                output_path: "/tmp/out.tar.zst".into(),
            },
            CommandRequest::FadeAppRegisterTyped {
                app_id: None,
                workspace_id: "personal".into(),
                app_name: "GitHub MCP".into(),
                app_type: FadeAppType::DataConnection,
                shortcut_spec: None,
                data_connection_spec: None,
                target_host_id: Some("local".into()),
                host_port: None,
                source_template_id: None,
                source_project_id: None,
                workflow_node_descriptor: None,
            },
            CommandRequest::VaultStatus,
            CommandRequest::VaultUnlock {
                passphrase: "secret".into(),
                idle_lock_secs: Some(900),
            },
            CommandRequest::VaultLock,
            CommandRequest::VaultSetMasterPassword {
                current_passphrase: None,
                new_passphrase: "new-secret".into(),
                idle_lock_secs: Some(900),
            },
            CommandRequest::FadeTaskProjectKanbanSummary { workspace_id: None },
            CommandRequest::TaskAgentLaunch {
                task_id: Some("tsk_1".into()),
                assignment_id: None,
                agent_id: "claude".into(),
                worktree_path: None,
                prompt: None,
                bound_skill_ids: vec![],
            },
            CommandRequest::DeployContinuationConfirmApp {
                workspace_id: "personal".into(),
                task_id: "tsk_1".into(),
                app_name: "demo".into(),
                target_host_id: "local".into(),
                host_port: 18090,
                worktree_path: None,
                compose_yaml: None,
            },
            CommandRequest::AdeTaskClaim {
                assignment_id: "ade_1".into(),
                agent_id: "claude".into(),
                note: None,
            },
            CommandRequest::AdeTaskProgress {
                assignment_id: "ade_1".into(),
                progress_note: "working".into(),
                progress_pct: Some(50),
            },
            CommandRequest::AdeTaskSubmit {
                assignment_id: "ade_1".into(),
                summary: "done".into(),
                changed_files: vec!["docker-compose.yml".into()],
                worktree_path: None,
            },
            CommandRequest::DeployRecipeSubmit {
                task_id: "tsk_1".into(),
                worktree_path: None,
                compose_yaml: Some("services: {}".into()),
                dockerfile: None,
                run_json: None,
                summary: None,
            },
            CommandRequest::DataConnectionList { workspace_id: None },
            CommandRequest::CatalogIndustrySolutionsList {
                api_base_url: None,
                industry_key: None,
                force_sync: None,
            },
            CommandRequest::CatalogIndustrySolutionsInstall {
                req: IndustrySolutionInstallReq {
                    workspace_id: "personal".into(),
                    solution_id: "sol_ecommerce".into(),
                    target_host_id: Some("local".into()),
                    target_agents: vec![],
                    install_sample_workflow: false,
                    api_base_url: None,
                },
            },
            CommandRequest::McpPlatformsCatalogList {
                api_base_url: None,
                region: None,
                query: None,
            },
            CommandRequest::DataConnectionConnect {
                req: DataConnectionConnectReq {
                    workspace_id: "personal".into(),
                    platform_id: "github".into(),
                    app_name: "GitHub MCP".into(),
                    transport_kind: "official_remote_http".into(),
                    auth_mode: "bearer_token".into(),
                    endpoint_url: Some("https://api.githubcopilot.com/mcp/".into()),
                    token_or_secret: None,
                    oauth_code: None,
                    oauth_state: None,
                    oauth_code_verifier: None,
                    target_host_id: Some("local".into()),
                    container_image: None,
                    org_connection_id: None,
                    granted_scopes: Some("read_only".into()),
                },
            },
            CommandRequest::DataConnectionGrant {
                req: DataConnectionGrantReq {
                    workspace_id: "personal".into(),
                    app_id: "app_dc_1".into(),
                    subject_type: "agent".into(),
                    subject_id: "claude".into(),
                    access_mode: "read_only".into(),
                    allowed_tools: vec![],
                },
            },
            CommandRequest::SimulationModeGet,
            CommandRequest::SimulationModeSet {
                enabled: false,
                mock_service_url: None,
            },
            CommandRequest::DataConnectionInvoke {
                app_id: "app_dc_1".into(),
                tool_name: "search_repositories".into(),
                arguments: serde_json::json!({}),
                workspace_id: None,
            },
            CommandRequest::WorkflowList { workspace_id: None },
            CommandRequest::WorkflowGet {
                workflow_id: "wf_1".into(),
                workspace_id: None,
            },
            CommandRequest::WorkflowSave {
                definition: WorkflowDefinition {
                    schema_version: WORKFLOW_DEFINITION_SCHEMA_VERSION,
                    workflow_id: "wf_1".into(),
                    workspace_id: "personal".into(),
                    name: "Sample".into(),
                    description: String::new(),
                    nodes: vec![],
                    edges: vec![],
                    triggers: vec![],
                    target_execution_host: "local".into(),
                    created_at: "2026-12-19T00:00:00Z".into(),
                    updated_at: "2026-12-19T00:00:00Z".into(),
                },
            },
            CommandRequest::WorkflowDelete {
                workflow_id: "wf_1".into(),
                workspace_id: None,
            },
            CommandRequest::WorkflowInspect {
                workflow_id: "wf_1".into(),
                workspace_id: None,
            },
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_1".into(),
                workspace_id: None,
                inputs: serde_json::json!({}),
                trigger_kind: Some("manual".into()),
            },
            CommandRequest::WorkflowRunStatus {
                run_id: "run_1".into(),
                workspace_id: None,
            },
            CommandRequest::WorkflowRunCancel {
                run_id: "run_1".into(),
                workspace_id: None,
            },
            CommandRequest::WorkflowRunnerDeploy {
                req: WorkflowRunnerDeployReq {
                    workspace_id: "personal".into(),
                    target_host_id: "local".into(),
                    host_port: Some(18095),
                    runner_name: Some("local-runner".into()),
                },
            },
            CommandRequest::ByoModelConfigList { workspace_id: None },
            CommandRequest::ByoModelConfigUpsert {
                req: ByoModelConfigUpsertReq {
                    config_id: None,
                    name: "Custom OpenAI".into(),
                    provider_kind: "openai".into(),
                    base_url: "https://example.invalid/v1".into(),
                    model: "custom-model".into(),
                    api_key: None,
                    workspace_id: None,
                },
            },
            CommandRequest::TunnelReverseBind {
                req: TunnelReverseBindReq {
                    workspace_id: "personal".into(),
                    target_host_id: "local".into(),
                    tunnel_domain: "app.example.com".into(),
                    local_target_url: "http://127.0.0.1:3000".into(),
                    remote_bind_port: None,
                    container_id: None,
                    project_id: None,
                    tunnel_mode: Some("cf_tunnel".into()),
                    enable_https: true,
                    enabled: true,
                },
            },
            CommandRequest::TunnelCaddyDeploy {
                req: TunnelCaddyDeployReq {
                    workspace_id: "personal".into(),
                    target_host_id: "srv_1".into(),
                    admin_listen_addr: Some("127.0.0.1:2019".into()),
                    image: None,
                    domains: vec!["app.example.com".into()],
                    upstream_port: Some(8080),
                    enable_https: true,
                },
            },
            CommandRequest::BackupPlanUpsert {
                req: BackupPlanUpsertReq {
                    plan_id: None,
                    workspace_id: "personal".into(),
                    name: "Nightly".into(),
                    scope: "project".into(),
                    target_id: None,
                    project_dir: Some("/tmp/proj".into()),
                    target_provider: BackupProviderKind::S3,
                    addressing_style: Some("path_style".into()),
                    endpoint: Some("https://s3.example.invalid".into()),
                    bucket_or_root: Some("bak".into()),
                    region: Some("us-east-1".into()),
                    prefix: None,
                    access_key_or_user: None,
                    secret_key_or_password: None,
                    encryption_passphrase: None,
                    schedule_cron: Some("0 3 * * *".into()),
                    retention_count: Some(7),
                    encrypt: true,
                    enabled: true,
                    storage_mode: None,
                },
            },
            CommandRequest::BackupPlanList { workspace_id: None },
            CommandRequest::BackupPlanRun {
                req: BackupPlanRunReq {
                    workspace_id: "personal".into(),
                    plan_id: "plan_1".into(),
                    note: None,
                    encryption_passphrase: None,
                },
            },
            CommandRequest::GitRepoOperate {
                req: GitRepoOperateReq {
                    workspace_id: "personal".into(),
                    action: "clone".into(),
                    repo_id: None,
                    repo_url: Some("https://github.com/example/repo.git".into()),
                    local_dir: None,
                    platform: Some("github".into()),
                    branch: Some("main".into()),
                    target_branch: None,
                    pr_id: None,
                    pr_title: None,
                    pr_description: None,
                    worktree_card_id: None,
                    ..Default::default()
                },
            },
            CommandRequest::GitOrgGiteaDeploy {
                req: GitOrgGiteaDeployReq {
                    workspace_id: "org_ws_1_1".into(),
                    target_host_id: "srv_1".into(),
                    container_name: None,
                    image: None,
                    http_port: Some(3000),
                    ssh_port: Some(2222),
                    root_url: None,
                    admin_username: None,
                },
            },
            CommandRequest::OrgTemplateSubmit {
                req: OrgTemplateSubmitReq {
                    workspace_id: "org_ws_1_1".into(),
                    template_id: None,
                    name: "Org Starter".into(),
                    resource_kind: "app_template".into(),
                    version: "1.0.0".into(),
                    summary: "Internal".into(),
                    archive_path: "/tmp/starter.tplpkg".into(),
                    visibility_mode: Some("all_members".into()),
                    visible_department_ids: vec![],
                    visible_member_ids: vec![],
                },
            },
            CommandRequest::OrgTemplateReview {
                req: OrgTemplateReviewReq {
                    workspace_id: "org_ws_1_1".into(),
                    template_id: "otpl_1".into(),
                    approved: true,
                    review_note: None,
                    visibility_mode: Some("departments".into()),
                    visible_department_ids: vec!["dept_rd".into()],
                    visible_member_ids: vec![],
                },
                decision: Some("approve".into()),
                expected_version: Some("1.0.0".into()),
                expected_sha256: None,
                allow_scope_escalation: false,
            },
            CommandRequest::OrgTemplatePolicyUpdate {
                workspace_id: "org_ws_1_1".into(),
                policy: OrgTemplatePolicyDto::default(),
            },
            CommandRequest::WorkspaceObjectSearch {
                workspace_id: None,
                query: "demo".into(),
                types: None,
                limit: Some(20),
            },
            CommandRequest::ProjectDocRead {
                doc_kind: "doc".into(),
                doc_id: "rules".into(),
            },
            CommandRequest::ProjectDocList {
                doc_kind: None,
            },
            CommandRequest::TunnelReverseUnbind {
                workspace_id: None,
                route_id: "tun2d_1".into(),
            },
            CommandRequest::DataConnectionTest {
                workspace_id: None,
                connection_id: "fapp_1".into(),
            },
            CommandRequest::FadeAppShortcutLaunch {
                workspace_id: "personal".into(),
                app_id: "fapp_sc_1".into(),
            },
            CommandRequest::ProjectResourceBindingsGet {
                project_dir: None,
            },
            CommandRequest::ProjectResourceBindingsSave {
                bindings: ProjectResourceBindingsDto::default(),
            },
            CommandRequest::OrgTemplateMaterialize {
                req: OrgTemplateMaterializeReq {
                    workspace_id: "org_ws_1_1".into(),
                    template_id: "otpl_1".into(),
                    mode: "install_app".into(),
                    version: Some("1.0.0".into()),
                    app_name: Some("Org App".into()),
                    target_host_id: Some("local".into()),
                    host_port: Some(18090),
                    target_project_dir: None,
                    project_name: None,
                    target_agents: vec![],
                },
            },
        ];

        assert_eq!(all_requests.len(), ALL_COMMAND_DESCRIPTORS.len());
        let mut covered = BTreeSet::new();
        for req in &all_requests {
            let desc = req.descriptor();
            assert!(ALL_COMMAND_DESCRIPTORS.contains(desc));
            assert_eq!(desc.command_id, req.command_id());
            assert_eq!(desc.permission, req.permission_level());
            assert_eq!(
                desc.supported_surfaces.contains(&CommandSurface::Mcp),
                req.is_mcp_exposed(),
                "MCP surface mismatch for {}",
                desc.command_id
            );
            assert!(covered.insert(desc.command_id));
        }
        assert_eq!(covered, seen_ids);
    }

    #[test]
    fn a02_handshake_events_and_operation_dtos_roundtrip() {
        let hs = ProtocolHandshake {
            protocol_version: PROTOCOL_VERSION.to_string(),
            min_supported_version: MIN_SUPPORTED_PROTOCOL_VERSION.to_string(),
            capabilities: vec!["single_owner".into(), "event_resync".into()],
            owner_instance_id: "own_1".into(),
            epoch: "ep_1".into(),
            pid: 4242,
            profile: "default".into(),
            active_operations: 2,
            safe_mode: false,
        };
        let hs_round: ProtocolHandshake =
            serde_json::from_str(&serde_json::to_string(&hs).unwrap()).unwrap();
        assert_eq!(hs, hs_round);

        let ev = BusEvent {
            event_id: "ev_1".into(),
            epoch: "ep_1".into(),
            seq: 7,
            event: "operation.updated".into(),
            project_id: Some("proj_1".into()),
            env_id: Some("proj_1::wt::TASK-1".into()),
            execution_id: Some("exec_1".into()),
            detail: serde_json::json!({"state": "running"}),
            resync_required: false,
        };
        let poll = EventsPollResponse {
            epoch: "ep_1".into(),
            current_seq: 7,
            oldest_seq: 1,
            resync_required: false,
            events: vec![ev.clone()],
        };
        let poll_round: EventsPollResponse =
            serde_json::from_str(&serde_json::to_string(&poll).unwrap()).unwrap();
        assert_eq!(poll, poll_round);

        let op = OperationRecord {
            operation_id: "op_1".into(),
            idempotency_key: Some("idem_1".into()),
            owner_instance_id: "own_1".into(),
            caller_kind: "local_cli".into(),
            caller_id: "cli".into(),
            command_id: "env.control".into(),
            project_id: Some("proj_1".into()),
            env_project_id: Some("proj_1".into()),
            resource_scope: "env".into(),
            state: OperationState::Running,
            result_json: None,
            error: None,
            created_at_ms: 1700000000000,
            updated_at_ms: 1700000001000,
            project_scope: None,
            request_fingerprint: None,
        };
        let op_round: OperationRecord =
            serde_json::from_str(&serde_json::to_string(&op).unwrap()).unwrap();
        assert_eq!(op, op_round);

        let exec = ExecutionRecord {
            execution_id: "exec_1".into(),
            operation_id: "op_1".into(),
            env_project_id: "proj_1".into(),
            command_label: "up:web".into(),
            pid: Some(12345),
            compose_project_name: Some("wpmmcc-demo".into()),
            state: OperationState::Running,
            exit_code: None,
            started_at_ms: 1700000000500,
            ended_at_ms: None,
        };
        let exec_round: ExecutionRecord =
            serde_json::from_str(&serde_json::to_string(&exec).unwrap()).unwrap();
        assert_eq!(exec, exec_round);
    }

    #[test]
    fn m3b_protocol_extensions_and_backward_compat() {
        // u64 sizes > u32::MAX roundtrip cleanly without truncation
        let big: u64 = (u32::MAX as u64) + 123_456_789;
        let file_entry = SyncFileEntry {
            path: "assets/model.bin".into(),
            blake3: "deadbeef".into(),
            bytes: big,
        };
        let round_entry: SyncFileEntry =
            serde_json::from_str(&serde_json::to_string(&file_entry).unwrap()).unwrap();
        assert_eq!(round_entry.bytes, big);

        // Legacy BoardCard JSON without attribution fields deserializes cleanly
        let legacy_card_json = r#"{
            "card_id":"TASK-1",
            "title":"Demo",
            "column":"doing",
            "note":null,
            "updated_by":"agent",
            "updated_at":"2026-12-01T00:00:00Z",
            "checklist":[],
            "changed_files":["src/a.rs"],
            "unattributed_dirty_count":2
        }"#;
        let card: BoardCard = serde_json::from_str(legacy_card_json).unwrap();
        assert_eq!(card.changed_files, vec!["src/a.rs"]);
        assert_eq!(card.unattributed_dirty_count, 2);
        assert!(card.attributed_files.is_empty());
        assert!(card.heuristic_mtime_files.is_empty());
        assert!(card.unattributed_dirty_files.is_empty());

        // AgentRunList is L0 and non-MCP; TemplateUpgradeWithMigrations is L3 and non-MCP
        let run_list = CommandRequest::AgentRunList {
            limit: Some(10),
            status: Some(AgentRunStatus::Active),
        };
        assert_eq!(run_list.permission_level(), PermissionLevel::L0Read);
        assert!(!run_list.is_mcp_exposed());

        let upg_mig = CommandRequest::TemplateUpgradeWithMigrations {
            template_path: "t.tplpkg".into(),
            accept_conflicts: vec![],
            accept_new_managed_paths: vec![],
            accept_delete_paths: vec!["deploy/old.yml".into()],
            accept_renames: vec!["deploy/a.yml->deploy/b.yml".into()],
            wizard_answers: BTreeMap::new(),
            allow_signer_change: false,
        };
        assert_eq!(upg_mig.permission_level(), PermissionLevel::L3HumanOnly);
        assert!(!upg_mig.is_mcp_exposed());

        let trust_reset = CommandRequest::TemplateTrustReset {
            registry_url: Some("https://cloud.example.com".into()),
        };
        assert_eq!(trust_reset.command_id(), "template.trust.reset");
        assert_eq!(trust_reset.permission_level(), PermissionLevel::L3HumanOnly);
        assert!(!trust_reset.is_mcp_exposed());

        // R-10: TemplatePack optional migrations deserializes both omitted and populated
        let legacy_pack: CommandRequest = serde_json::from_value(serde_json::json!({
            "command": "template_pack",
            "params": {
                "output_path": "out.tplpkg",
                "template_id": "tpl-1",
                "name": "Tpl",
                "version": "1.0.0",
                "description": "desc"
            }
        }))
        .unwrap();
        assert!(matches!(
            legacy_pack,
            CommandRequest::TemplatePack { migrations: None, content: None, clean_skeleton: true, .. }
        ));
        let mig_pack: CommandRequest = serde_json::from_value(serde_json::json!({
            "command": "template_pack",
            "params": {
                "output_path": "out.tplpkg",
                "template_id": "tpl-1",
                "name": "Tpl",
                "version": "2.0.0",
                "description": "desc",
                "content": { "include_docs_config": false, "include_task_data": true },
                "migrations": {
                    "renames": [{ "from": "deploy/old.yml", "to": "deploy/new.yml" }]
                }
            }
        }))
        .unwrap();
        match mig_pack {
            CommandRequest::TemplatePack { migrations: Some(m), content: Some(content), .. } => {
                assert!(!content.include_docs_config);
                assert!(content.include_task_data);
                assert_eq!(m.renames.len(), 1);
                assert_eq!(m.renames[0].from, "deploy/old.yml");
                assert_eq!(m.renames[0].to, "deploy/new.yml");
            }
            other => panic!("expected TemplatePack with migrations, got {other:?}"),
        }

        // Strictly 0 L3 MCP tools, >= 11 L0-L2 MCP tools (Phase 2A contract v2.2)
        let mcp_tools: BTreeSet<&str> = ALL_COMMAND_DESCRIPTORS
            .iter()
            .filter_map(|d| d.mcp_tool_name)
            .collect();
        assert!(mcp_tools.len() >= 11);
        assert_eq!(
            ALL_COMMAND_DESCRIPTORS
                .iter()
                .filter(|d| d.permission == PermissionLevel::L3HumanOnly && d.mcp_tool_name.is_some())
                .count(),
            0
        );
        assert_eq!(MCP_CONTRACT_VERSION, "2.2");
    }

    #[test]
    fn wave2_additive_contracts_mcp_l0_l2_tools_and_schema_export() {
        assert_eq!(MCP_CONTRACT_VERSION, "2.2");
        let mcp_tools: BTreeSet<&str> = ALL_COMMAND_DESCRIPTORS
            .iter()
            .filter_map(|d| d.mcp_tool_name)
            .collect();
        assert!(mcp_tools.len() >= 11);
        assert!(mcp_tools.contains("manage_operation"));
        let l3_mcp_count = ALL_COMMAND_DESCRIPTORS
            .iter()
            .filter(|d| d.permission == PermissionLevel::L3HumanOnly && d.mcp_tool_name.is_some())
            .count();
        assert_eq!(l3_mcp_count, 0);

        // Legacy P2pSyncPack without use_baseline deserializes to use_baseline = None
        let legacy_pack: CommandRequest = serde_json::from_value(serde_json::json!({
            "command": "p2p_sync_pack",
            "params": {
                "output_path": "out.tar.zst",
                "base_manifest_path": null
            }
        }))
        .unwrap();
        assert!(matches!(
            legacy_pack,
            CommandRequest::P2pSyncPack {
                use_baseline: None,
                ..
            }
        ));

        // Explicit use_baseline true / false roundtrip
        let auto_pack: CommandRequest = serde_json::from_value(serde_json::json!({
            "command": "p2p_sync_pack",
            "params": {
                "output_path": "out.tar.zst",
                "base_manifest_path": null,
                "use_baseline": true
            }
        }))
        .unwrap();
        assert!(matches!(
            auto_pack,
            CommandRequest::P2pSyncPack {
                use_baseline: Some(true),
                ..
            }
        ));

        // ManageOperation roundtrip and L2 MCP exposure
        let manage_op = CommandRequest::ManageOperation {
            action: "wait".into(),
            operation_id: "op_test_123".into(),
            wait_ms: Some(15_000),
        };
        let manage_round: CommandRequest =
            serde_json::from_str(&serde_json::to_string(&manage_op).unwrap()).unwrap();
        assert_eq!(manage_round, manage_op);
        assert_eq!(manage_op.command_id(), "operation.manage");
        assert_eq!(manage_op.permission_level(), PermissionLevel::L2ControlledEnv);
        assert!(manage_op.is_mcp_exposed());

        // ProjectBriefData with preview_telemetry optional & default None
        let brief_json = serde_json::json!({
            "project": {
                "schema_version": "1.0",
                "project_id": "proj_1",
                "slug": "demo",
                "name": "Demo",
                "profile": "web",
                "mode": "DEV_LOCAL",
                "governance_level": "soft",
                "created_at": "2026-12-01T00:00:00Z",
                "spec_frozen": false
            },
            "spec": null,
            "open_issues_count": 0,
            "pending_decisions_count": 0,
            "board_cards_count": 0,
            "hardware_summary": null,
            "advisory_notes": []
        });
        let parsed_brief: ProjectBriefData = serde_json::from_value(brief_json).unwrap();
        assert!(parsed_brief.preview_telemetry.is_none());

        // Workspace JSON Schema export covers all 5 core workspace contracts
        let schemas = export_workspace_json_schemas();
        let map = schemas["schemas"].as_object().expect("schemas object");
        for key in ["wpmmcc.json", "run.json", "board", "issues", "specs"] {
            assert!(map.contains_key(key), "missing schema for {key}");
            assert!(map[key].is_object(), "schema for {key} must be JSON object");
        }
    }

    /// T04 stays CLI-only; T14 contrast + T15 bind/unbind are UI+CLI (Owner panels); none on MCP.
    #[test]
    fn t14_t15_cli_only_env_contrast_and_managed_env_descriptors() {
        let desc = ALL_COMMAND_DESCRIPTORS
            .iter()
            .find(|d| d.command_id == "project.resources.list")
            .expect("missing descriptor project.resources.list");
        assert_eq!(desc.supported_surfaces, SURFACES_CLI_ONLY);
        assert!(desc.mcp_tool_name.is_none());
        assert!(!desc.supported_surfaces.contains(&CommandSurface::Ui));
        assert!(!desc.supported_surfaces.contains(&CommandSurface::Mcp));
        for id in [
            "env.contrast.build",
            "env.managed.bind",
            "env.managed.unbind",
        ] {
            let desc = ALL_COMMAND_DESCRIPTORS
                .iter()
                .find(|d| d.command_id == id)
                .unwrap_or_else(|| panic!("missing descriptor {id}"));
            assert_eq!(desc.supported_surfaces, SURFACES_UI_CLI);
            assert!(desc.mcp_tool_name.is_none());
            assert!(desc.supported_surfaces.contains(&CommandSurface::Ui));
            assert!(desc.supported_surfaces.contains(&CommandSurface::Cli));
            assert!(!desc.supported_surfaces.contains(&CommandSurface::Mcp));
        }
        assert_eq!(
            CommandRequest::ProjectResourcesList.command_id(),
            "project.resources.list"
        );
        assert_eq!(
            CommandRequest::ProjectResourcesList.permission_level(),
            PermissionLevel::L0Read
        );
        assert!(!CommandRequest::ProjectResourcesList.is_mcp_exposed());
        assert_eq!(
            CommandRequest::EnvContrastBuild {
                left: EnvContrastSideInput {
                    env_id: "a".into(),
                    label: String::new(),
                    status: "ready".into(),
                    preview_url: None,
                    image_refs: vec![],
                    notes_excerpt: None,
                },
                right: EnvContrastSideInput {
                    env_id: "b".into(),
                    label: String::new(),
                    status: "ready".into(),
                    preview_url: None,
                    image_refs: vec![],
                    notes_excerpt: None,
                },
                task_label: None,
            }
            .permission_level(),
            PermissionLevel::L0Read
        );
        assert_eq!(
            CommandRequest::EnvManagedBind {
                env_project_id: "e".into(),
                project_id: "p".into(),
                worktree_id: None,
                canonical_root_path: "/tmp/x".into(),
                compose_project_name: "c".into(),
                lease_namespace: "n".into(),
            }
            .permission_level(),
            PermissionLevel::L1LocalSoftWrite
        );
        assert_eq!(
            CommandRequest::EnvManagedUnbind {
                env_project_id: "e".into(),
                require_stopped: false,
                retain_running: false,
                delete_volumes: false,
            }
            .permission_level(),
            PermissionLevel::L1LocalSoftWrite
        );
        assert!(!CommandRequest::EnvManagedUnbind {
            env_project_id: "e".into(),
            require_stopped: false,
            retain_running: true,
            delete_volumes: false,
        }
        .is_mcp_exposed());
    }

    /// T12/A04: Staging lease grant stays Human UI-only; revoke is UI+CLI; neither on MCP.
    #[test]
    fn t12_staging_lease_surfaces_ui_only_grant_no_mcp() {
        let grant = ALL_COMMAND_DESCRIPTORS
            .iter()
            .find(|d| d.command_id == "remote.lease.grant")
            .expect("remote.lease.grant descriptor");
        assert_eq!(grant.permission, PermissionLevel::L3HumanOnly);
        assert_eq!(grant.supported_surfaces, SURFACES_UI_ONLY);
        assert!(grant.mcp_tool_name.is_none());
        assert!(!grant.supported_surfaces.contains(&CommandSurface::Mcp));
        assert!(!grant.supported_surfaces.contains(&CommandSurface::Cli));

        let revoke = ALL_COMMAND_DESCRIPTORS
            .iter()
            .find(|d| d.command_id == "remote.lease.revoke")
            .expect("remote.lease.revoke descriptor");
        assert_eq!(revoke.permission, PermissionLevel::L3HumanOnly);
        assert_eq!(revoke.supported_surfaces, SURFACES_UI_CLI);
        assert!(revoke.mcp_tool_name.is_none());
        assert!(!revoke.supported_surfaces.contains(&CommandSurface::Mcp));

        assert_eq!(
            CommandRequest::RemoteStagingLeaseGrant {
                profile_name: "staging".into(),
                ttl_minutes: Some(120),
            }
            .command_id(),
            "remote.lease.grant"
        );
        assert!(!CommandRequest::RemoteStagingLeaseGrant {
            profile_name: "staging".into(),
            ttl_minutes: Some(120),
        }
        .is_mcp_exposed());
        assert!(!CommandRequest::RemoteStagingLeaseRevoke { lease_id: None }.is_mcp_exposed());
    }

    /// T08 entry fixtures: `template.demo.*` share UI+CLI surfaces, stable operation ids, and
    /// ErrorCode wire strings used by desktop bindings / bridge extractors.
    #[test]
    fn t08_template_demo_descriptors_and_cli_ui_error_classification_parity() {
        let demo_descs: Vec<_> = ALL_COMMAND_DESCRIPTORS
            .iter()
            .filter(|d| d.command_id.starts_with("template.demo.") && d.command_id != "template.demo.list")
            .collect();
        assert_eq!(demo_descs.len(), 3);
        let list = CommandRequest::TemplateDemoList;
        assert_eq!(list.permission_level(), PermissionLevel::L0Read);
        assert_eq!(list.descriptor().supported_surfaces, SURFACES_UI_CLI);
        assert!(!list.is_mcp_exposed());

        let requests = [
            CommandRequest::TemplateDemoRun {
                template_id: "official-web-vite-api".into(),
            },
            CommandRequest::TemplateDemoStop {
                demo_run_id: "demo_missing".into(),
                purge: true,
            },
            CommandRequest::TemplateDemoPromote {
                demo_run_id: "demo_missing".into(),
                dest_dir: "/tmp/formal".into(),
                project_name: "Formal".into(),
                overwrite: false,
            },
        ];
        assert_eq!(requests.len(), demo_descs.len());

        // Desktop bindings.ts ErrorCode union (string forms) for permission / conflict / timeout / not-found.
        let classification_fixtures = [
            (
                ErrorCode::AuthHumanApprovalRequired,
                "AUTH_HUMAN_APPROVAL_REQUIRED",
            ),
            (ErrorCode::VersionConflict, "VERSION_CONFLICT"),
            (ErrorCode::LeaseConflict, "LEASE_CONFLICT"),
            (ErrorCode::ResourceBusy, "RESOURCE_BUSY"),
            (ErrorCode::InternalError, "INTERNAL_ERROR"),
            (ErrorCode::ProjectNotFound, "PROJECT_NOT_FOUND"),
        ];

        for req in &requests {
            let desc = req.descriptor();
            assert_eq!(desc.permission, PermissionLevel::L3HumanOnly);
            assert!(desc.mcp_tool_name.is_none());
            assert_eq!(desc.supported_surfaces, SURFACES_UI_CLI);
            assert_eq!(desc.idempotency_mode, IdempotencyMode::IdempotentWithKey);
            assert_eq!(req.command_id(), desc.command_id);

            // Same request semantics: command_id + operation_id survive JSON (CLI --json / UI bridge).
            let op_id = format!("op_{}", desc.command_id.replace('.', "_"));
            let op = OperationRecord {
                operation_id: op_id.clone(),
                idempotency_key: Some(format!("cli_{}", desc.command_id)),
                owner_instance_id: "own_t08".into(),
                caller_kind: "local_cli".into(),
                caller_id: "cli".into(),
                command_id: desc.command_id.to_string(),
                project_id: None,
                env_project_id: None,
                resource_scope: "template.demo".into(),
                state: OperationState::Failed,
                result_json: None,
                error: Some(CommandError {
                    code: ErrorCode::AuthHumanApprovalRequired,
                    message: "permission prompt".into(),
                    hint: "use desktop or --ui-ticket".into(),
                    retryable: false,
                }),
                created_at_ms: 1_765_180_800_000,
                updated_at_ms: 1_765_180_801_000,
                project_scope: None,
                request_fingerprint: None,
            };
            let op_raw = serde_json::to_string(&op).unwrap();
            let op_round: OperationRecord = serde_json::from_str(&op_raw).unwrap();
            assert_eq!(op_round.operation_id, op_id);
            assert_eq!(op_round.command_id, desc.command_id);
            assert_eq!(
                op_round.error.as_ref().unwrap().code,
                ErrorCode::AuthHumanApprovalRequired
            );
            assert_eq!(
                serde_json::to_value(op_round.error.as_ref().unwrap().code).unwrap(),
                "AUTH_HUMAN_APPROVAL_REQUIRED"
            );

            for (code, expected) in classification_fixtures {
                let env = CommandEnvelope::<serde_json::Value>::failure(
                    desc.command_id,
                    Some(op_id.clone()),
                    CommandError {
                        code,
                        message: "t08 fixture".into(),
                        hint: "parity".into(),
                        retryable: matches!(
                            code,
                            ErrorCode::ResourceBusy
                                | ErrorCode::VersionConflict
                                | ErrorCode::LeaseConflict
                        ),
                    },
                    ResponseMeta::default(),
                );
                let v: serde_json::Value = serde_json::from_str(&serde_json::to_string(&env).unwrap())
                    .unwrap();
                assert_eq!(v["command_id"], desc.command_id);
                assert_eq!(v["error"]["code"], expected);
                assert_eq!(v["ok"], false);
            }
        }
    }

    #[test]
    fn phase2a_contract_freeze_vault_continuation_and_mcp_zero_l3() {
        assert_eq!(MCP_CONTRACT_VERSION, "2.2");
        assert_eq!(
            serde_json::to_string(&ErrorCode::VaultLocked).unwrap(),
            "\"VAULT_LOCKED\""
        );
        assert_eq!(
            serde_json::to_string(&ErrorCode::KeyringUnavailable).unwrap(),
            "\"KEYRING_UNAVAILABLE\""
        );
        assert_eq!(
            BusEvent::DEPLOY_CONTINUATION_SUGGESTED,
            "deploy.continuation_suggested"
        );

        let mcp_tools: BTreeSet<&str> = ALL_COMMAND_DESCRIPTORS
            .iter()
            .filter_map(|d| d.mcp_tool_name)
            .collect();
        assert!(mcp_tools.len() >= 17);
        for expected in [
            "ade_task_list",
            "ade_task_claim",
            "ade_task_progress",
            "ade_task_submit",
            "deploy_recipe_submit",
            "data_connection_list",
        ] {
            assert!(mcp_tools.contains(expected), "missing 2A MCP tool {expected}");
        }
        let l3_mcp_count = ALL_COMMAND_DESCRIPTORS
            .iter()
            .filter(|d| d.permission == PermissionLevel::L3HumanOnly && d.mcp_tool_name.is_some())
            .count();
        assert_eq!(l3_mcp_count, 0);

        let set_pw = CommandRequest::VaultSetMasterPassword {
            current_passphrase: None,
            new_passphrase: "strong-passphrase".into(),
            idle_lock_secs: Some(900),
        };
        assert_eq!(set_pw.permission_level(), PermissionLevel::L3HumanOnly);
        assert_eq!(set_pw.descriptor().supported_surfaces, SURFACES_UI_ONLY);
        assert!(!set_pw.is_mcp_exposed());

        let confirm_app = CommandRequest::DeployContinuationConfirmApp {
            workspace_id: "personal".into(),
            task_id: "tsk_1".into(),
            app_name: "demo".into(),
            target_host_id: "local".into(),
            host_port: 18080,
            worktree_path: None,
            compose_yaml: None,
        };
        assert_eq!(confirm_app.permission_level(), PermissionLevel::L3HumanOnly);
        assert_eq!(confirm_app.descriptor().supported_surfaces, SURFACES_UI_ONLY);
        assert!(!confirm_app.is_mcp_exposed());

        let ticket = DeployContinuationTicket {
            task_id: "tsk_1".into(),
            completed_steps: vec!["clone".into()],
            stuck_step: "compose_up".into(),
            redacted_log_summary: "missing DATABASE_URL".into(),
            acceptance_criteria: vec!["SEC-001~006".into(), "HTTP 200".into()],
            repo_url: "https://github.com/example/demo".into(),
            target_host_id: "local".into(),
            worktree_path: Some("/tmp/wt".into()),
            assignment_id: Some("ade_1".into()),
            app_name: Some("demo".into()),
            host_port: Some(18080),
        };
        let ticket_round: DeployContinuationTicket =
            serde_json::from_str(&serde_json::to_string(&ticket).unwrap()).unwrap();
        assert_eq!(ticket, ticket_round);
    }

    #[test]
    fn phase2b_contract_freeze_industry_solutions_mcp_connectors_and_sim_mode() {
        let mcp_tools: BTreeSet<&str> = ALL_COMMAND_DESCRIPTORS
            .iter()
            .filter_map(|d| d.mcp_tool_name)
            .collect();
        assert!(mcp_tools.len() >= 18);
        assert!(mcp_tools.contains("data_connection_invoke"));
        assert!(mcp_tools.contains("data_connection_list"));
        assert_eq!(
            ALL_COMMAND_DESCRIPTORS
                .iter()
                .filter(|d| d.permission == PermissionLevel::L3HumanOnly && d.mcp_tool_name.is_some())
                .count(),
            0
        );

        let invoke = CommandRequest::DataConnectionInvoke {
            app_id: "app_gh".into(),
            tool_name: "list_issues".into(),
            arguments: serde_json::json!({"repo":"owner/name"}),
            workspace_id: Some("personal".into()),
        };
        assert_eq!(invoke.command_id(), "data_connection.invoke");
        assert_eq!(invoke.permission_level(), PermissionLevel::L2ControlledEnv);
        assert!(invoke.is_mcp_exposed());

        let install_remote = CommandRequest::CatalogIndustrySolutionsInstall {
            req: IndustrySolutionInstallReq {
                workspace_id: "personal".into(),
                solution_id: "sol_1".into(),
                target_host_id: Some("srv_1".into()),
                target_agents: vec!["claude".into()],
                install_sample_workflow: true,
                api_base_url: None,
            },
        };
        assert_eq!(install_remote.permission_level(), PermissionLevel::L3HumanOnly);
        assert!(!install_remote.is_mcp_exposed());

        let install_local = CommandRequest::CatalogIndustrySolutionsInstall {
            req: IndustrySolutionInstallReq {
                workspace_id: "personal".into(),
                solution_id: "sol_1".into(),
                target_host_id: Some("local".into()),
                target_agents: vec![],
                install_sample_workflow: false,
                api_base_url: None,
            },
        };
        assert_eq!(install_local.permission_level(), PermissionLevel::L2ControlledEnv);
        assert!(!install_local.is_mcp_exposed());
    }

    #[test]
    fn phase2c_contract_freeze_workflows_and_ai_nodes() {
        assert_eq!(MCP_CONTRACT_VERSION, "2.2");
        assert_eq!(WORKFLOW_DEFINITION_SCHEMA_VERSION, 1);
        assert_eq!(
            serde_json::to_string(&ErrorCode::TopologyCycleDetected).unwrap(),
            "\"TOPOLOGY_CYCLE_DETECTED\""
        );

        let mcp_tools: BTreeSet<&str> = ALL_COMMAND_DESCRIPTORS
            .iter()
            .filter_map(|d| d.mcp_tool_name)
            .collect();
        assert_eq!(mcp_tools.len(), 20);
        assert!(mcp_tools.contains("workflow_inspect"));
        assert!(mcp_tools.contains("workflow_trigger"));
        assert_eq!(
            ALL_COMMAND_DESCRIPTORS
                .iter()
                .filter(|d| d.permission == PermissionLevel::L3HumanOnly && d.mcp_tool_name.is_some())
                .count(),
            0
        );

        let wf_inspect = CommandRequest::WorkflowInspect {
            workflow_id: "wf_demo".into(),
            workspace_id: Some("personal".into()),
        };
        assert_eq!(wf_inspect.command_id(), "workflow.inspect");
        assert_eq!(wf_inspect.permission_level(), PermissionLevel::L0Read);
        assert!(wf_inspect.is_mcp_exposed());

        let wf_trigger = CommandRequest::WorkflowTrigger {
            workflow_id: "wf_demo".into(),
            workspace_id: Some("personal".into()),
            inputs: serde_json::json!({"ticket":"T-1"}),
            trigger_kind: Some("mcp".into()),
        };
        assert_eq!(wf_trigger.command_id(), "workflow.trigger");
        assert_eq!(wf_trigger.permission_level(), PermissionLevel::L2ControlledEnv);
        assert!(wf_trigger.is_mcp_exposed());

        let wf_delete = CommandRequest::WorkflowDelete {
            workflow_id: "wf_demo".into(),
            workspace_id: None,
        };
        assert_eq!(wf_delete.command_id(), "workflow.delete");
        assert_eq!(wf_delete.permission_level(), PermissionLevel::L3HumanOnly);
        assert_eq!(wf_delete.descriptor().supported_surfaces, SURFACES_UI_ONLY);
        assert!(!wf_delete.is_mcp_exposed());

        let deploy_local = CommandRequest::WorkflowRunnerDeploy {
            req: WorkflowRunnerDeployReq {
                workspace_id: "personal".into(),
                target_host_id: "local".into(),
                host_port: Some(19100),
                runner_name: None,
            },
        };
        assert_eq!(deploy_local.permission_level(), PermissionLevel::L2ControlledEnv);
        assert!(!deploy_local.is_mcp_exposed());

        let deploy_remote = CommandRequest::WorkflowRunnerDeploy {
            req: WorkflowRunnerDeployReq {
                workspace_id: "personal".into(),
                target_host_id: "srv_s6".into(),
                host_port: Some(19100),
                runner_name: Some("s6-runner".into()),
            },
        };
        assert_eq!(deploy_remote.permission_level(), PermissionLevel::L3HumanOnly);
        assert!(!deploy_remote.is_mcp_exposed());

        let all_kinds = [
            WorkflowNodeKind::TriggerManual,
            WorkflowNodeKind::TriggerCron,
            WorkflowNodeKind::TriggerWebhook,
            WorkflowNodeKind::AppContainer,
            WorkflowNodeKind::AppShortcut,
            WorkflowNodeKind::AppDataConnection,
            WorkflowNodeKind::AppProjectOutput,
            WorkflowNodeKind::Agent,
            WorkflowNodeKind::Skill,
            WorkflowNodeKind::ContainerAction,
            WorkflowNodeKind::N8n,
            WorkflowNodeKind::NodeRed,
            WorkflowNodeKind::Condition,
            WorkflowNodeKind::AgentDecision,
            WorkflowNodeKind::ByoModelDecision,
        ];
        assert_eq!(all_kinds.len(), 15);
        let nodes: Vec<WorkflowNode> = all_kinds
            .iter()
            .enumerate()
            .map(|(idx, kind)| WorkflowNode {
                node_id: format!("n_{idx}"),
                kind: *kind,
                label: format!("Node {idx}"),
                position_x: (idx as f64) * 120.0,
                position_y: 40.0,
                config: serde_json::json!({}),
                timeout_secs: Some(30),
                retry_count: 1,
            })
            .collect();
        let def = WorkflowDefinition {
            schema_version: WORKFLOW_DEFINITION_SCHEMA_VERSION,
            workflow_id: "wf_freeze".into(),
            workspace_id: "personal".into(),
            name: "Phase 2C Freeze".into(),
            description: "Covers all 15 node kinds".into(),
            nodes,
            edges: vec![WorkflowEdge {
                edge_id: "e_0_1".into(),
                source: "n_0".into(),
                target: "n_13".into(),
                source_handle: Some("default".into()),
                condition_expr: None,
            }],
            triggers: vec![WorkflowTriggerSpec {
                trigger_id: "trg_1".into(),
                kind: WorkflowNodeKind::TriggerCron,
                enabled: true,
                cron_expr: Some("*/5 * * * *".into()),
                webhook_path: None,
                config: serde_json::json!({}),
            }],
            target_execution_host: "local".into(),
            created_at: "2026-12-19T00:00:00Z".into(),
            updated_at: "2026-12-19T00:00:00Z".into(),
        };
        let def_round: WorkflowDefinition =
            serde_json::from_str(&serde_json::to_string(&def).unwrap()).unwrap();
        assert_eq!(def, def_round);

        let byo = ByoModelProviderConfig {
            config_id: "byo_1".into(),
            name: "User Endpoint".into(),
            provider_kind: "anthropic".into(),
            base_url: "https://user-llm.example.invalid".into(),
            model: "user-model".into(),
            api_key_configured: true,
            credential_ref: Some("vault:byo_1".into()),
        };
        let byo_round: ByoModelProviderConfig =
            serde_json::from_str(&serde_json::to_string(&byo).unwrap()).unwrap();
        assert_eq!(byo, byo_round);
    }

    #[test]
    fn phase2d_contract_freeze_and_v1_license_signature_preservation() {
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use base64::{Engine as _, engine::general_purpose::STANDARD as B64};

        assert_eq!(MCP_CONTRACT_VERSION, "2.2");
        assert_eq!(WPMBAK1_MAGIC, b"WPMBAK1");
        assert_eq!(DEFAULT_MAX_ORG_TEMPLATE_BYTES, 2_147_483_648);

        // Keep 20 L0-L2 MCP tools and strictly 0 L3 MCP tools
        let mcp_tools: BTreeSet<&str> = ALL_COMMAND_DESCRIPTORS
            .iter()
            .filter_map(|d| d.mcp_tool_name)
            .collect();
        assert_eq!(mcp_tools.len(), 20);
        assert_eq!(
            ALL_COMMAND_DESCRIPTORS
                .iter()
                .filter(|d| d.permission == PermissionLevel::L3HumanOnly && d.mcp_tool_name.is_some())
                .count(),
            0
        );

        // All 10 Phase 2D commands have mcp_tool_name: None and expected surfaces/levels
        for cmd_id in [
            "tunnel.reverse.bind",
            "tunnel.caddy.deploy",
            "backup.plan.upsert",
            "backup.plan.list",
            "backup.plan.run",
            "git.repo.operate",
            "git.org_gitea.deploy",
            "org.template.submit",
            "org.template.review",
            "org.template.policy.update",
        ] {
            let desc = ALL_COMMAND_DESCRIPTORS
                .iter()
                .find(|d| d.command_id == cmd_id)
                .unwrap_or_else(|| panic!("missing 2D descriptor {cmd_id}"));
            assert!(desc.mcp_tool_name.is_none(), "{cmd_id} must NOT expose MCP");
            assert!(!desc.supported_surfaces.contains(&CommandSurface::Mcp));
        }

        // UI-only enforcement on org.template.review & org.template.policy.update
        for ui_only_id in ["org.template.review", "org.template.policy.update"] {
            let desc = ALL_COMMAND_DESCRIPTORS
                .iter()
                .find(|d| d.command_id == ui_only_id)
                .unwrap();
            assert_eq!(desc.permission, PermissionLevel::L3HumanOnly);
            assert_eq!(desc.supported_surfaces, SURFACES_UI_ONLY);
        }

        // TunnelReverseBind: local -> L2ControlledEnv, remote -> L3HumanOnly
        let tunnel_local = CommandRequest::TunnelReverseBind {
            req: TunnelReverseBindReq {
                workspace_id: "personal".into(),
                target_host_id: "local".into(),
                tunnel_domain: "app.example.com".into(),
                local_target_url: "http://127.0.0.1:3000".into(),
                remote_bind_port: None,
                container_id: None,
                project_id: None,
                tunnel_mode: Some("cf_tunnel".into()),
                enable_https: true,
                enabled: true,
            },
        };
        assert_eq!(tunnel_local.permission_level(), PermissionLevel::L2ControlledEnv);
        assert!(!tunnel_local.is_mcp_exposed());

        let tunnel_remote = CommandRequest::TunnelReverseBind {
            req: TunnelReverseBindReq {
                workspace_id: "personal".into(),
                target_host_id: "srv_s5".into(),
                tunnel_domain: "app.example.com".into(),
                local_target_url: "http://127.0.0.1:3000".into(),
                remote_bind_port: Some(19001),
                container_id: None,
                project_id: None,
                tunnel_mode: Some("ssh_reverse_caddy".into()),
                enable_https: true,
                enabled: true,
            },
        };
        assert_eq!(tunnel_remote.permission_level(), PermissionLevel::L3HumanOnly);
        assert!(!tunnel_remote.is_mcp_exposed());

        // GitRepoOperate: clone -> L2ControlledEnv, pr_merge / merge_approve -> L3HumanOnly
        let git_clone = CommandRequest::GitRepoOperate {
            req: GitRepoOperateReq {
                workspace_id: "personal".into(),
                action: "clone".into(),
                repo_id: None,
                repo_url: Some("https://gitea.example.com/org/app.git".into()),
                local_dir: None,
                platform: Some("gitea".into()),
                branch: Some("main".into()),
                target_branch: None,
                pr_id: None,
                pr_title: None,
                pr_description: None,
                worktree_card_id: None,
                ..Default::default()
            },
        };
        assert_eq!(git_clone.permission_level(), PermissionLevel::L2ControlledEnv);
        assert!(!git_clone.is_mcp_exposed());

        for merge_action in ["pr_merge", "merge_approve", "approve_merge"] {
            let git_merge = CommandRequest::GitRepoOperate {
                req: GitRepoOperateReq {
                    workspace_id: "org_ws_1_1".into(),
                    action: merge_action.into(),
                    repo_id: Some("repo_1".into()),
                    repo_url: None,
                    local_dir: None,
                    platform: Some("org_gitea".into()),
                    branch: Some("feat/1".into()),
                    target_branch: Some("main".into()),
                    pr_id: Some("mr_1".into()),
                    pr_title: None,
                    pr_description: None,
                    worktree_card_id: None,
                    ..Default::default()
                },
            };
            assert_eq!(git_merge.permission_level(), PermissionLevel::L3HumanOnly);
            assert!(!git_merge.is_mcp_exposed());
        }

        // OrgInstanceLicensePayload v1 byte-for-byte signature preservation + v2 seat_limit roundtrip
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let v1_bytes = br#"{"schema_version":1,"license_id":"lic_1","order_id":"ord_1","org_instance_id":"inst_1","organization_id":"org_1","plan_sku":"org_instance_annual","buyer_grants_org_admin":false,"issued_at":"2026-12-01T00:00:00Z","expires_at":"2027-12-01T00:00:00Z"}"#;
        let v1_sig = B64.encode(kp.sign(v1_bytes).as_ref());
        let v1_payload: OrgInstanceLicensePayload = serde_json::from_slice(v1_bytes).unwrap();
        assert_eq!(serde_json::to_vec(&v1_payload).unwrap(), v1_bytes);
        let signed_v1 = SignedOrgInstanceLicense {
            payload: v1_payload,
            issuer_public_key_b64: B64.encode(kp.public_key().as_ref()),
            signature_b64: v1_sig,
        };
        assert!(signed_v1.verify_signature(None).is_ok());

        let v2_payload = OrgInstanceLicensePayload {
            schema_version: 2,
            license_id: "lic_2".into(),
            order_id: "ord_2".into(),
            org_instance_id: "inst_2".into(),
            organization_id: None,
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-12-19T00:00:00Z".into(),
            expires_at: "2027-12-19T00:00:00Z".into(),
            seat_limit: Some(50),
            included_features: ORG_LICENSE_V2_INCLUDED_FEATURES
                .iter()
                .map(|s| s.to_string())
                .collect(),
        };
        let signed_v2 = SignedOrgInstanceLicense::sign_with_keypair(v2_payload, &kp).unwrap();
        let v2_round: SignedOrgInstanceLicense =
            serde_json::from_str(&serde_json::to_string(&signed_v2).unwrap()).unwrap();
        assert_eq!(v2_round.payload.seat_limit, Some(50));
        assert_eq!(
            v2_round.payload.included_features,
            vec!["mcp_gateway", "bastion", "workflow", "git_governance", "org_templates"]
        );
        assert!(v2_round.verify_signature(None).is_ok());
    }
}
