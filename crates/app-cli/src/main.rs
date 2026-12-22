//! Thin async CLI adapter (`wpmmcc-dev`) routed through the single per-profile runtime execution owner (`OwnerClient`).

use std::collections::BTreeMap;
use std::io::{IsTerminal, Read};
use std::path::PathBuf;
use std::process;

use clap::{Args, Parser, Subcommand, ValueEnum};
use wpmmcc_core_bus::{
    CallerContext, ProfileConfig,
    owner::{OwnerClient, OwnerServer},
};
use wpmmcc_protocol::{
    AgentRunStatus, AssetType, AssistPermissionTier, BackupPlanRunReq, BackupPlanUpsertReq,
    BackupProviderKind, BoardColumn, ByoModelConfigUpsertReq, ChecklistItem, CommandEnvelope,
    CommandError, CommandRequest, ContainerSynthesisInput, DataConnectionConnectReq,
    DataConnectionGrantReq, DecisionOption, EnvAction, ErrorCode, GitOrgGiteaDeployReq,
    GitRepoOperateReq, IndustrySolutionInstallReq, IssueStatus, OrgTemplatePolicyDto,
    OrgTemplateReviewReq, OrgTemplateSubmitReq, ProjectProfile, RemotePlanProfileDto,
    RemoteServiceBindingDto, ResponseMeta, TemplateMigrationManifest, TunnelCaddyDeployReq,
    TunnelReverseBindReq, WorkflowDefinition, WorkflowRunnerDeployReq,
};

#[derive(Parser)]
#[command(
    name = "wpmmcc-dev",
    version,
    about = "wpmmcc-dev unified CLI (thin adapter over core-bus)"
)]
struct Cli {
    /// Output strict single-line JSON (auto-enabled on non-TTY stdout).
    #[arg(long, global = true)]
    json: bool,

    /// Isolate daemon, data directory, and locks (`~/.wpmmcc-dev-<profile>/`).
    #[arg(long, global = true)]
    profile: Option<String>,

    /// Explicit project directory (defaults to current working directory).
    #[arg(long, global = true)]
    project_dir: Option<PathBuf>,

    /// Short-lived single-use human approval ticket issued by desktop UI.
    #[arg(long = "ui-nonce", visible_alias = "ui-ticket", global = true)]
    ui_nonce: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run host hardware, disk, proxy, and runtime readiness probe.
    Doctor,
    /// Dispatch a FADE workspace/application/template/revocation command via OwnerClient (`F01-02`).
    Fade {
        #[arg(long)]
        request_json: String,
    },
    /// Race candidate download/package mirrors concurrently.
    MirrorTest {
        #[arg(long, default_value = "auto")]
        preset: String,
    },
    /// Get or persist the active network mirror region preset (`auto` | `china_mainland` | `ap_east` | `eu_west` | `na_global` | `global`).
    MirrorPreset {
        #[command(subcommand)]
        action: MirrorPresetSub,
    },
    /// Profile settings for the no-Agent human mainline (default projects dir; T07 / A07).
    Settings {
        #[command(subcommand)]
        action: SettingsSub,
    },
    /// Show active global mirror routing matrix, candidate pools, and circuit-breaker health.
    MirrorRoute {
        #[arg(long, default_value_t = false)]
        probe: bool,
    },
    /// Resolve curated + dynamic mirror resources & verified versions across healthy provider hubs.
    MirrorResolve {
        #[arg(long)]
        kind: String,
        #[arg(long)]
        query: String,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        preset: Option<String>,
        #[arg(long = "os")]
        target_os: Option<String>,
        #[arg(long)]
        arch: Option<String>,
        #[arg(long)]
        cuda: Option<String>,
    },
    /// Analyze cross-mirror, hardware GPU/arch, and multi-config runtime compatibility conflicts.
    MirrorCompat {
        #[arg(long = "check-remote", default_value_t = false)]
        check_remote: bool,
        #[arg(long = "tool")]
        target_tool: Option<String>,
        #[arg(long = "version")]
        target_version: Option<String>,
        #[arg(long)]
        preset: Option<String>,
    },
    /// Scan or configure external AI Agent MCP integrations.
    Agents {
        #[command(subcommand)]
        action: AgentSub,
    },
    /// Initialize a standardized wpmmcc-dev project skeleton.
    Init(InitArgs),
    /// Get comprehensive project brief for human or Agent session start.
    Brief {
        #[arg(long, default_value_t = true)]
        include_standards: bool,
        #[arg(long, default_value_t = true)]
        include_open_issues: bool,
        /// Attach T10 associated-resources narrow projection (template/container/server).
        #[arg(long, default_value_t = true)]
        include_associated_resources: bool,
        /// Print isomorphic one-pager (goal/env/pending/fit) instead of full JSON.
        #[arg(long, default_value_t = false)]
        summary: bool,
    },
    /// View, propose, or freeze project specifications.
    Spec {
        #[command(subcommand)]
        action: SpecSub,
    },
    /// Manage Kanban board cards.
    Board {
        #[command(subcommand)]
        action: BoardSub,
    },
    /// Create or resolve human-in-the-loop clarification/decision cards.
    Decision {
        #[command(subcommand)]
        action: DecisionSub,
    },
    /// List, create, resolve, or verify project issues.
    Issue {
        #[command(subcommand)]
        action: IssueSub,
    },
    /// Submit testing checklists or execute declarative run.json targets.
    Test {
        #[command(subcommand)]
        action: TestSub,
    },
    /// Upsert docs, requirements, knowledge notes, or run.json manifest.
    Asset {
        #[command(subcommand)]
        action: AssetSub,
    },
    /// View, create, or restore shadow VCS checkpoints.
    Checkpoint {
        #[command(subcommand)]
        action: CheckpointSub,
    },
    /// Control multi-engine environment services.
    Env {
        #[command(subcommand)]
        action: EnvSub,
    },
    /// Run release preflight, prepare standard packages, export archives, or view export history.
    Release {
        #[command(subcommand)]
        action: ReleaseSub,
    },
    /// List, reindex, or full-text search indexed local projects (SQLite FTS5).
    Projects {
        #[command(subcommand)]
        action: ProjectsSub,
    },
    /// T04: list associated containers/servers/agents for the current project (CLI-only).
    Associated {
        #[command(subcommand)]
        action: AssociatedSub,
    },
    /// List or propose OpenSpec change deltas.
    Change {
        #[command(subcommand)]
        action: ChangeSub,
    },
    /// List secret key metadata or store environment secrets in OS Keyring / vault (L3 set).
    Secret {
        #[command(subcommand)]
        action: SecretSub,
    },
    /// Pack, preview, import, living-upgrade `.tplpkg`, or instantiate official free templates.
    Template {
        #[command(subcommand)]
        action: TemplateSub,
    },
    /// Detect Compose files and Dockerfiles in a public Git repository or local checkout.
    Github {
        #[command(subcommand)]
        action: GithubSub,
    },
    /// Inspect managed runtime catalog or install isolated runtimes into the profile directory.
    Runtime {
        #[command(subcommand)]
        action: RuntimeSub,
    },
    /// Inspect capability image catalog & synthesize smart container rules.
    Container {
        #[command(subcommand)]
        action: ContainerSub,
    },
    /// Hardware & WSL2 / Docker / storage migration assistance (`L3` for mutations).
    Hw {
        #[command(subcommand)]
        action: HwSub,
    },
    /// Official Skill catalog (vendor-only) and import into user/project scope.
    Skill {
        #[command(subcommand)]
        action: SkillSub,
    },
    /// Export redacted host & service diagnostic archives.
    Diagnostics {
        #[command(subcommand)]
        action: DiagnosticsSub,
    },
    /// Refresh signed Track-B registry assets (`mirrors.json`, `agent-adapters.json`).
    Registry {
        #[command(subcommand)]
        action: RegistrySub,
    },
    /// Manage multi-agent isolated Git worktrees (`.wpmmcc-dev/worktrees/<card_id>`).
    Worktree {
        #[command(subcommand)]
        action: WorktreeSub,
    },
    /// Optional commercial cloud membership status, login, and logout (`$15/yr`).
    Cloud {
        #[command(subcommand)]
        action: CloudSub,
    },
    /// P2P E2EE identity, `.syncignore` + LF incremental bundles, and Live Assist L3 queue.
    P2p {
        #[command(subcommand)]
        action: P2pSub,
    },
    /// View persisted local command execution audit trail.
    Audit {
        #[command(subcommand)]
        action: AuditSub,
    },
    /// Inspect, wait (<= 45s), or cancel an in-flight Owner operation (`operation.manage`).
    Operation {
        #[command(subcommand)]
        action: OperationSub,
    },
    /// Export canonical JSON Schemas for workspace manifest & governance models (`A11`).
    Schemas {
        #[command(subcommand)]
        action: SchemasSub,
    },
    /// Secret-brokered remote server/panel deployment, probe, logs & plan proposals (`ARCH-18`).
    Remote {
        #[command(subcommand)]
        action: RemoteSub,
    },
    /// Manage container servers (`服务器` menu).
    Server {
        #[command(subcommand)]
        action: ServerSub,
    },
    /// Search 27,458 open-source projects, probe, auto-install & manage Agent install tasks.
    Oss {
        #[command(subcommand)]
        action: OssSub,
    },
    /// Export or restore full Project Templates (`.tplpkg` with optional docs & task-board configs).
    #[command(name = "project-template")]
    ProjectTemplate {
        #[command(subcommand)]
        action: ProjectTemplateSub,
    },
    /// Kanban ADE task & test-bug assignment to detected Agent tools.
    Ade {
        #[command(subcommand)]
        action: AdeSub,
    },
    /// Probe common CLI utilities used by AI Agents (`git`, `rg`, `fd`, `jq`, `uv`, `docker`, etc.).
    #[command(name = "agent-tools")]
    AgentTools,
    /// Configure OSS, Cloudflare R2, Cloudflare Tunnel proxy, Git platforms, and Project/App backups.
    Integrations {
        #[command(subcommand)]
        action: IntegrationsSub,
    },
    /// Inspect, unlock, lock, or configure Master Password on the encrypted profile vault.
    Vault {
        #[command(subcommand)]
        action: VaultSub,
    },
    /// Launch an external Agent CLI headlessly for a task/worktree (`task.agent.launch`).
    #[command(name = "task-agent-launch")]
    TaskAgentLaunch {
        #[arg(long = "task-id")]
        task_id: Option<String>,
        #[arg(long = "assignment-id")]
        assignment_id: Option<String>,
        #[arg(long = "agent-id")]
        agent_id: String,
        #[arg(long = "worktree-path")]
        worktree_path: Option<String>,
        #[arg(long)]
        prompt: Option<String>,
        #[arg(long = "skill")]
        bound_skill_ids: Vec<String>,
    },
    /// Submit synthesized deploy recipe (`docker-compose.yml`) for SEC-001~006 audit & live verification.
    #[command(name = "deploy-recipe-submit")]
    DeployRecipeSubmit {
        #[arg(long = "task-id")]
        task_id: String,
        #[arg(long = "worktree-path")]
        worktree_path: Option<String>,
        #[arg(long = "compose-file")]
        compose_file: Option<PathBuf>,
        #[arg(long)]
        summary: Option<String>,
    },
    /// List granted DataConnection / MCP platform connectors (`data_connection.list`).
    #[command(name = "data-connections")]
    DataConnections {
        #[arg(long = "workspace-id")]
        workspace_id: Option<String>,
    },
    /// Manage DataConnection / MCP platform connectors (`connect`, `grant`, `invoke`, `list`).
    #[command(name = "data-connection")]
    DataConnection {
        #[command(subcommand)]
        action: DataConnectionSub,
    },
    /// List 39-platform MCP connector catalog (`mcp.platforms.list`).
    #[command(name = "mcp-platforms")]
    McpPlatforms {
        #[arg(long = "api-base-url")]
        api_base_url: Option<String>,
        #[arg(long)]
        region: Option<String>,
        #[arg(long)]
        query: Option<String>,
    },
    /// Manage workspace DAG workflows (`list`, `get`, `save`, `delete`, `inspect`, `trigger`, `run-status`, `run-cancel`, `runner-deploy`).
    Workflow {
        #[command(subcommand)]
        action: WorkflowSub,
    },
    /// Manage user-supplied BYO OpenAI/Anthropic model configurations (`list`, `upsert`).
    #[command(name = "byo-model")]
    ByoModel {
        #[command(subcommand)]
        action: ByoModelSub,
    },
    /// Industry Solutions curated suites (`catalog.industry_solutions.list` / `install`).
    #[command(name = "industry-solutions")]
    IndustrySolutions {
        #[command(subcommand)]
        action: IndustrySolutionsSub,
    },
    /// Client Simulation Mode toggle & standalone mock service URL (`simulation_mode.get` / `set`).
    #[command(name = "simulation-mode")]
    SimulationMode {
        #[command(subcommand)]
        action: SimulationModeSub,
    },
    /// Public access tunnels & loopback Caddy proxy (`tunnel.reverse.bind`, `tunnel.caddy.deploy`).
    Tunnel {
        #[command(subcommand)]
        action: TunnelSub,
    },
    /// Client-side encrypted S3/WebDAV backup plans (`backup.plan.*`).
    #[command(name = "backup-plan")]
    BackupPlan {
        #[command(subcommand)]
        action: BackupPlanSub,
    },
    /// Personal & Organization Git operations and self-hosted MIT Gitea deployment (`git.*`).
    Git {
        #[command(subcommand)]
        action: GitSub,
    },
    /// Organization private templates streaming upload, review & storage policy (`org.template.*`).
    #[command(name = "org-template")]
    OrgTemplate {
        #[command(subcommand)]
        action: OrgTemplateSub,
    },
    /// Read-only Kanban summary across visible projects (`fade.task.project_kanban_summary`).
    #[command(name = "kanban-summary")]
    KanbanSummary {
        #[arg(long = "workspace-id")]
        workspace_id: Option<String>,
    },
    /// Internal single runtime execution owner daemon (`A-01`).
    #[command(name = "__owner", hide = true)]
    Owner {
        #[arg(long)]
        ui_secret_stdin: bool,
        /// Start owner in safe recovery mode (skip auto-watchers & orphan service sweeps) (`A5`).
        #[arg(long, default_value_t = false)]
        safe_mode: bool,
    },
}

#[derive(Subcommand)]
enum DataConnectionSub {
    /// List connected DataConnection apps.
    List {
        #[arg(long = "workspace-id")]
        workspace_id: Option<String>,
    },
    /// Connect or start OAuth2 PKCE for a DataConnection app.
    Connect {
        #[arg(long = "workspace-id", default_value = "personal")]
        workspace_id: String,
        #[arg(long = "platform-id")]
        platform_id: String,
        #[arg(long = "app-name")]
        app_name: String,
        #[arg(long = "transport-kind", default_value = "official_remote_http")]
        transport_kind: String,
        #[arg(long = "auth-mode", default_value = "bearer_token")]
        auth_mode: String,
        #[arg(long = "endpoint-url")]
        endpoint_url: Option<String>,
        #[arg(long = "token")]
        token_or_secret: Option<String>,
        #[arg(long = "oauth-code")]
        oauth_code: Option<String>,
        #[arg(long = "oauth-state")]
        oauth_state: Option<String>,
        #[arg(long = "oauth-code-verifier")]
        oauth_code_verifier: Option<String>,
        #[arg(long = "target-host-id")]
        target_host_id: Option<String>,
        #[arg(long = "container-image")]
        container_image: Option<String>,
        #[arg(long = "org-connection-id")]
        org_connection_id: Option<String>,
        #[arg(long = "granted-scopes")]
        granted_scopes: Option<String>,
    },
    /// Grant a connected DataConnection app to an agent, project, or workflow.
    Grant {
        #[arg(long = "workspace-id", default_value = "personal")]
        workspace_id: String,
        #[arg(long = "app-id")]
        app_id: String,
        #[arg(long = "subject-type")]
        subject_type: String,
        #[arg(long = "subject-id")]
        subject_id: String,
        #[arg(long = "access-mode", default_value = "read_only")]
        access_mode: String,
        #[arg(long = "allowed-tool")]
        allowed_tools: Vec<String>,
    },
    /// Invoke a tool on a DataConnection app.
    Invoke {
        #[arg(long = "workspace-id")]
        workspace_id: Option<String>,
        #[arg(long = "app-id")]
        app_id: String,
        #[arg(long = "tool")]
        tool_name: String,
        #[arg(long = "args-json", default_value = "{}")]
        args_json: String,
    },
}

#[derive(Subcommand)]
enum IndustrySolutionsSub {
    /// List official signed industry solutions.
    List {
        #[arg(long = "api-base-url")]
        api_base_url: Option<String>,
        #[arg(long = "industry-key")]
        industry_key: Option<String>,
        #[arg(long = "force-sync")]
        force_sync: Option<bool>,
    },
    /// Install an industry solution suite into a workspace.
    Install {
        #[arg(long = "workspace-id", default_value = "personal")]
        workspace_id: String,
        #[arg(long = "solution-id")]
        solution_id: String,
        #[arg(long = "target-host-id")]
        target_host_id: Option<String>,
        #[arg(long = "agent")]
        target_agents: Vec<String>,
        #[arg(long = "install-sample-workflow", default_value_t = true)]
        install_sample_workflow: bool,
        #[arg(long = "api-base-url")]
        api_base_url: Option<String>,
    },
}

#[derive(Subcommand)]
enum SimulationModeSub {
    /// Read current simulation mode toggle & mock service URL.
    Get,
    /// Enable/disable simulation mode and optional mock service URL.
    Set {
        #[arg(long)]
        enabled: bool,
        #[arg(long = "mock-service-url")]
        mock_service_url: Option<String>,
    },
}

/// Manage DAG workflows, runs, and remote `workflow-runner` containers.
#[derive(Subcommand)]
enum WorkflowSub {
    /// List workflows in a workspace (`workflow.list`).
    List {
        #[arg(long = "workspace-id")]
        workspace_id: Option<String>,
    },
    /// Fetch a single workflow definition (`workflow.get`).
    Get {
        #[arg(long = "workflow-id")]
        workflow_id: String,
        #[arg(long = "workspace-id")]
        workspace_id: Option<String>,
    },
    /// Inspect workflow topology, host compatibility, and recent runs (`workflow.inspect`).
    Inspect {
        #[arg(long = "workflow-id")]
        workflow_id: String,
        #[arg(long = "workspace-id")]
        workspace_id: Option<String>,
    },
    /// Save or update a workflow definition from JSON file or inline JSON (`workflow.save`).
    Save {
        #[arg(long = "file")]
        file: Option<PathBuf>,
        #[arg(long = "json-spec")]
        json_spec: Option<String>,
    },
    /// Delete a saved workflow (`workflow.delete`).
    Delete {
        #[arg(long = "workflow-id")]
        workflow_id: String,
        #[arg(long = "workspace-id")]
        workspace_id: Option<String>,
    },
    /// Trigger workflow execution (`workflow.trigger`).
    Trigger {
        #[arg(long = "workflow-id")]
        workflow_id: String,
        #[arg(long = "workspace-id")]
        workspace_id: Option<String>,
        #[arg(long = "inputs-json", default_value = "{}")]
        inputs_json: String,
        #[arg(long = "trigger-kind")]
        trigger_kind: Option<String>,
    },
    /// Query status of a workflow run (`workflow.run.status`).
    RunStatus {
        #[arg(long = "run-id")]
        run_id: String,
        #[arg(long = "workspace-id")]
        workspace_id: Option<String>,
    },
    /// Cancel an active workflow run (`workflow.run.cancel`).
    RunCancel {
        #[arg(long = "run-id")]
        run_id: String,
        #[arg(long = "workspace-id")]
        workspace_id: Option<String>,
    },
    /// Deploy remote or local `wpmmcc-workflow-runner` container (`workflow.runner.deploy`).
    RunnerDeploy {
        #[arg(long = "workspace-id", default_value = "personal")]
        workspace_id: String,
        #[arg(long = "target-host-id", visible_alias = "target-host", default_value = "local")]
        target_host_id: String,
        #[arg(long = "host-port", visible_alias = "listen-port")]
        host_port: Option<u16>,
        #[arg(long = "runner-name")]
        runner_name: Option<String>,
    },
}

/// Manage user-supplied BYO OpenAI/Anthropic model configurations (`workflow.byo_model.*`).
#[derive(Subcommand)]
enum ByoModelSub {
    /// List configured BYO model providers (`workflow.byo_model.list`).
    List {
        #[arg(long = "workspace-id")]
        workspace_id: Option<String>,
    },
    /// Upsert a BYO model provider configuration (API key stored strictly in Vault).
    Upsert {
        #[arg(long = "workspace-id", default_value = "personal")]
        workspace_id: String,
        #[arg(long = "config-id")]
        config_id: Option<String>,
        #[arg(long)]
        name: String,
        #[arg(long = "provider-kind")]
        provider_kind: String,
        #[arg(long = "base-url")]
        base_url: String,
        #[arg(long)]
        model: String,
        #[arg(long = "api-key")]
        api_key: Option<String>,
    },
}

#[derive(Copy, Clone, ValueEnum)]
enum BackupProviderArg {
    Oss,
    Cos,
    Obs,
    R2,
    S3,
    Minio,
    Webdav,
}

impl From<BackupProviderArg> for BackupProviderKind {
    fn from(v: BackupProviderArg) -> Self {
        match v {
            BackupProviderArg::Oss => BackupProviderKind::Oss,
            BackupProviderArg::Cos => BackupProviderKind::Cos,
            BackupProviderArg::Obs => BackupProviderKind::Obs,
            BackupProviderArg::R2 => BackupProviderKind::R2,
            BackupProviderArg::S3 => BackupProviderKind::S3,
            BackupProviderArg::Minio => BackupProviderKind::Minio,
            BackupProviderArg::Webdav => BackupProviderKind::Webdav,
        }
    }
}

#[derive(Subcommand)]
enum TunnelSub {
    /// Bind a CF Tunnel or SSH reverse tunnel + loopback Caddy route (`tunnel.reverse.bind`).
    #[command(name = "reverse-bind")]
    ReverseBind {
        #[arg(long = "workspace-id", default_value = "personal")]
        workspace_id: String,
        #[arg(long = "target-host-id", default_value = "local")]
        target_host_id: String,
        #[arg(long = "tunnel-domain")]
        tunnel_domain: String,
        #[arg(long = "local-target-url")]
        local_target_url: String,
        #[arg(long = "remote-bind-port")]
        remote_bind_port: Option<u16>,
        #[arg(long = "container-id")]
        container_id: Option<String>,
        #[arg(long = "project-id")]
        project_id: Option<String>,
        #[arg(long = "tunnel-mode")]
        tunnel_mode: Option<String>,
        #[arg(long = "enable-https", default_value_t = true, action = clap::ArgAction::Set)]
        enable_https: bool,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        enabled: bool,
    },
    /// Deploy or reload loopback-only `caddy:2-alpine` (`tunnel.caddy.deploy`).
    #[command(name = "caddy-deploy")]
    CaddyDeploy {
        #[arg(long = "workspace-id", default_value = "personal")]
        workspace_id: String,
        #[arg(long = "target-host-id", default_value = "local")]
        target_host_id: String,
        #[arg(long = "admin-listen-addr")]
        admin_listen_addr: Option<String>,
        #[arg(long)]
        image: Option<String>,
        #[arg(long = "domain")]
        domains: Vec<String>,
        #[arg(long = "upstream-port")]
        upstream_port: Option<u16>,
        #[arg(long = "enable-https", default_value_t = true, action = clap::ArgAction::Set)]
        enable_https: bool,
    },
}

#[derive(Args)]
struct BackupPlanUpsertArgs {
    #[arg(long = "plan-id")]
    plan_id: Option<String>,
    #[arg(long = "workspace-id", default_value = "personal")]
    workspace_id: String,
    #[arg(long)]
    name: String,
    #[arg(long, default_value = "project")]
    scope: String,
    #[arg(long = "target-id")]
    target_id: Option<String>,
    #[arg(long = "target-provider", value_enum)]
    target_provider: BackupProviderArg,
    #[arg(long = "addressing-style")]
    addressing_style: Option<String>,
    #[arg(long)]
    endpoint: Option<String>,
    #[arg(long = "bucket-or-root")]
    bucket_or_root: Option<String>,
    #[arg(long)]
    region: Option<String>,
    #[arg(long)]
    prefix: Option<String>,
    #[arg(long = "access-key-or-user")]
    access_key_or_user: Option<String>,
    #[arg(long = "secret-key-or-password")]
    secret_key_or_password: Option<String>,
    #[arg(long = "encryption-passphrase")]
    encryption_passphrase: Option<String>,
    #[arg(long = "schedule-cron")]
    schedule_cron: Option<String>,
    #[arg(long = "retention-count")]
    retention_count: Option<u32>,
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    encrypt: bool,
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    enabled: bool,
    #[arg(long = "storage-mode")]
    storage_mode: Option<String>,
}

#[derive(Subcommand)]
enum BackupPlanSub {
    /// Create or update an encrypted S3/WebDAV backup plan (`backup.plan.upsert`).
    Upsert(Box<BackupPlanUpsertArgs>),
    /// List backup plans in workspace (`backup.plan.list`).
    List {
        #[arg(long = "workspace-id")]
        workspace_id: Option<String>,
    },
    /// Execute a backup plan (`backup.plan.run`).
    Run {
        #[arg(long = "workspace-id", default_value = "personal")]
        workspace_id: String,
        #[arg(long = "plan-id")]
        plan_id: String,
        #[arg(long)]
        note: Option<String>,
        #[arg(long = "encryption-passphrase")]
        encryption_passphrase: Option<String>,
    },
}

#[derive(Subcommand)]
enum GitSub {
    /// Execute Personal or Org Proxy Git operation (`git.repo.operate`).
    Operate {
        #[arg(long = "workspace-id", default_value = "personal")]
        workspace_id: String,
        #[arg(long)]
        action: String,
        #[arg(long = "repo-id")]
        repo_id: Option<String>,
        #[arg(long = "repo-url")]
        repo_url: Option<String>,
        #[arg(long = "local-dir")]
        local_dir: Option<String>,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long = "target-branch")]
        target_branch: Option<String>,
        #[arg(long = "pr-id")]
        pr_id: Option<String>,
        #[arg(long = "pr-title")]
        pr_title: Option<String>,
        #[arg(long = "pr-description")]
        pr_description: Option<String>,
        #[arg(long = "worktree-card-id")]
        worktree_card_id: Option<String>,
    },
    /// One-click deploy pinned MIT Gitea container (`git.org_gitea.deploy`).
    #[command(name = "deploy-gitea")]
    DeployGitea {
        #[arg(long = "workspace-id")]
        workspace_id: String,
        #[arg(long = "target-host-id")]
        target_host_id: String,
        #[arg(long = "container-name")]
        container_name: Option<String>,
        #[arg(long)]
        image: Option<String>,
        #[arg(long = "http-port")]
        http_port: Option<u16>,
        #[arg(long = "ssh-port")]
        ssh_port: Option<u16>,
        #[arg(long = "root-url")]
        root_url: Option<String>,
        #[arg(long = "admin-username")]
        admin_username: Option<String>,
    },
}

#[derive(Subcommand)]
enum OrgTemplateSub {
    /// Streaming upload of an org template `.tar.zst` package (`org.template.submit`).
    Submit {
        #[arg(long = "workspace-id")]
        workspace_id: String,
        #[arg(long = "template-id")]
        template_id: Option<String>,
        #[arg(long)]
        name: String,
        #[arg(long = "resource-kind", default_value = "app_template")]
        resource_kind: String,
        #[arg(long)]
        version: String,
        #[arg(long, default_value = "")]
        summary: String,
        #[arg(long = "archive-path")]
        archive_path: String,
        #[arg(long = "visibility-mode")]
        visibility_mode: Option<String>,
        #[arg(long = "visible-department-id")]
        visible_department_ids: Vec<String>,
        #[arg(long = "visible-member-id")]
        visible_member_ids: Vec<String>,
    },
    /// Approve or reject an org template draft (`org.template.review`).
    Review {
        #[arg(long = "workspace-id")]
        workspace_id: String,
        #[arg(long = "template-id")]
        template_id: String,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        approved: bool,
        #[arg(long = "review-note")]
        review_note: Option<String>,
        #[arg(long = "visibility-mode")]
        visibility_mode: Option<String>,
        #[arg(long = "visible-department-id")]
        visible_department_ids: Vec<String>,
        #[arg(long = "visible-member-id")]
        visible_member_ids: Vec<String>,
    },
    /// Update org template storage backend & max size limit (`org.template.policy.update`).
    #[command(name = "policy-update")]
    PolicyUpdate {
        #[arg(long = "workspace-id")]
        workspace_id: String,
        #[arg(long = "max-template-bytes", default_value_t = wpmmcc_protocol::DEFAULT_MAX_ORG_TEMPLATE_BYTES)]
        max_template_bytes: u64,
        #[arg(long = "storage-backend", default_value = "org_server_disk")]
        storage_backend: String,
        #[arg(long = "s3-bucket")]
        s3_bucket: Option<String>,
        #[arg(long = "s3-prefix")]
        s3_prefix: Option<String>,
    },
}

#[derive(Subcommand)]
enum SchemasSub {
    Export,
}

#[derive(Subcommand)]
enum AgentSub {
    Scan,
    Preview {
        #[arg(long = "agent-id")]
        agent_id: String,
        #[arg(long, default_value = "global")]
        scope: String,
        #[arg(long, default_value_t = false)]
        uninstall: bool,
    },
    Install {
        #[arg(long = "agent-id")]
        agent_id: String,
        #[arg(long, default_value = "global")]
        scope: String,
    },
    Uninstall {
        #[arg(long = "agent-id")]
        agent_id: String,
        #[arg(long, default_value = "global")]
        scope: String,
    },
    /// List observed external-agent runs for the current project (`agent.run.list`).
    Runs {
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long, value_enum)]
        status: Option<AgentRunStatusArg>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum AgentRunStatusArg {
    Active,
    Completed,
    Abandoned,
    Unknown,
}

impl From<AgentRunStatusArg> for AgentRunStatus {
    fn from(value: AgentRunStatusArg) -> Self {
        match value {
            AgentRunStatusArg::Active => Self::Active,
            AgentRunStatusArg::Completed => Self::Completed,
            AgentRunStatusArg::Abandoned => Self::Abandoned,
            AgentRunStatusArg::Unknown => Self::Unknown,
        }
    }
}

#[derive(Subcommand)]
enum OperationSub {
    /// Fetch current operation record by id.
    Get {
        #[arg(long = "operation-id")]
        operation_id: String,
    },
    /// Bounded wait for completion (`wait_ms` clamped to <= 45000).
    Wait {
        #[arg(long = "operation-id")]
        operation_id: String,
        #[arg(long = "wait-ms", default_value_t = 45_000)]
        wait_ms: u32,
    },
    /// Request cancellation of a running operation.
    Cancel {
        #[arg(long = "operation-id")]
        operation_id: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ProfileArg {
    Web,
    Script,
    AiLlm,
    App,
    Hardware,
    Monorepo,
}

impl From<ProfileArg> for ProjectProfile {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::Web => Self::Web,
            ProfileArg::Script => Self::Script,
            ProfileArg::AiLlm => Self::AiLlm,
            ProfileArg::App => Self::App,
            ProfileArg::Hardware => Self::Hardware,
            ProfileArg::Monorepo => Self::Monorepo,
        }
    }
}

#[derive(Args)]
struct InitArgs {
    #[arg(long)]
    dir: String,
    #[arg(long)]
    name: String,
    #[arg(long = "project-type", value_enum, default_value_t = ProfileArg::Web)]
    project_type: ProfileArg,
    #[arg(long, default_value_t = false)]
    overwrite: bool,
    #[arg(long)]
    archetype: Option<String>,
    #[arg(long = "capability")]
    capabilities: Vec<String>,
    #[arg(long = "scan-dir")]
    scan_dir: Option<String>,
    #[arg(long = "runtime-preference")]
    runtime_preference: Option<String>,
    #[arg(long = "no-compose", default_value_t = false)]
    no_compose: bool,
}

#[derive(Subcommand)]
enum SpecSub {
    Get,
    Propose {
        #[arg(long)]
        title: String,
        #[arg(long)]
        summary: String,
        #[arg(long = "criteria")]
        criteria: Vec<String>,
    },
    Freeze,
}

#[derive(Clone, Copy, ValueEnum)]
enum ColumnArg {
    Todo,
    Doing,
    Testing,
    Done,
}

impl From<ColumnArg> for BoardColumn {
    fn from(value: ColumnArg) -> Self {
        match value {
            ColumnArg::Todo => Self::Todo,
            ColumnArg::Doing => Self::Doing,
            ColumnArg::Testing => Self::Testing,
            ColumnArg::Done => Self::Done,
        }
    }
}

#[derive(Subcommand)]
enum BoardSub {
    List,
    Upsert {
        #[arg(long)]
        card_id: Option<String>,
        #[arg(long)]
        title: String,
        #[arg(long, value_enum, default_value_t = ColumnArg::Todo)]
        column: ColumnArg,
        #[arg(long)]
        note: Option<String>,
        #[arg(long = "expected-revision")]
        expected_revision: Option<u32>,
        #[arg(long = "claimed-by")]
        claimed_by: Option<String>,
    },
    Complete {
        #[arg(long)]
        card_id: String,
        #[arg(long, default_value_t = false)]
        force: bool,
        #[arg(long = "expected-revision")]
        expected_revision: Option<u32>,
    },
    Checklist {
        #[arg(long)]
        card_id: String,
        #[arg(long)]
        step: u32,
        #[arg(
            long,
            default_value_t = true,
            default_missing_value = "true",
            num_args = 0..=1,
            action = clap::ArgAction::Set
        )]
        passed: bool,
        #[arg(long = "expected-revision")]
        expected_revision: Option<u32>,
    },
    Sync {
        #[arg(long)]
        provider: String,
        #[arg(long = "api-base", default_value = "https://api.github.com")]
        api_base: String,
        #[arg(long)]
        repo: String,
        #[arg(long, default_value = "")]
        token: String,
        #[arg(long, default_value = "both")]
        direction: String,
    },
    ReleaseLease {
        #[arg(long, visible_alias = "card-id")]
        id: String,
    },
}

#[derive(Subcommand)]
enum DecisionSub {
    List,
    Create {
        #[arg(long)]
        question: String,
        #[arg(long, default_value = "")]
        context: String,
        #[arg(long = "option", required = true)]
        options: Vec<String>,
    },
    Resolve {
        #[arg(long)]
        id: String,
        #[arg(long)]
        option_id: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum IssueStatusArg {
    Open,
    InProgress,
    ReadyForRetest,
    Closed,
    Reopened,
}

impl From<IssueStatusArg> for IssueStatus {
    fn from(value: IssueStatusArg) -> Self {
        match value {
            IssueStatusArg::Open => Self::Open,
            IssueStatusArg::InProgress => Self::InProgress,
            IssueStatusArg::ReadyForRetest => Self::ReadyForRetest,
            IssueStatusArg::Closed => Self::Closed,
            IssueStatusArg::Reopened => Self::Reopened,
        }
    }
}

#[derive(Subcommand)]
enum IssueSub {
    List {
        #[arg(long, value_enum)]
        status: Option<IssueStatusArg>,
    },
    Create {
        #[arg(long)]
        title: String,
        #[arg(long)]
        description: String,
        #[arg(long = "target-id")]
        target_id: Option<String>,
        #[arg(long = "target-input")]
        target_inputs: Vec<String>,
        #[arg(long = "page-url")]
        page_url: Option<String>,
        #[arg(long = "expected-behavior")]
        expected_behavior: Option<String>,
        #[arg(long = "repro-steps")]
        repro_steps: Option<String>,
        #[arg(long = "source-card-id")]
        source_card_id: Option<String>,
        #[arg(long = "source-step")]
        source_step: Option<u32>,
        #[arg(long = "fix-baseline-commit")]
        fix_baseline_commit: Option<String>,
    },
    Claim {
        #[arg(long, visible_alias = "issue-id")]
        id: String,
        #[arg(long = "agent-id")]
        agent_id: Option<String>,
    },
    Resolve {
        #[arg(long)]
        id: String,
        #[arg(long)]
        summary: String,
        #[arg(long)]
        knowledge: Option<String>,
        #[arg(long = "agent-id")]
        agent_id: Option<String>,
    },
    Verify {
        #[arg(long)]
        id: String,
        #[arg(
            long,
            default_value_t = true,
            default_missing_value = "true",
            num_args = 0..=1,
            action = clap::ArgAction::Set
        )]
        approved: bool,
    },
}

#[derive(Subcommand)]
enum TestSub {
    Submit {
        #[arg(long)]
        card_id: String,
        #[arg(long)]
        summary: String,
        #[arg(long = "step")]
        steps: Vec<String>,
        #[arg(long = "expected-revision")]
        expected_revision: Option<u32>,
    },
    Run {
        #[arg(long)]
        target: String,
        #[arg(long = "param")]
        params: Vec<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum AssetTypeArg {
    Requirement,
    Doc,
    Knowledge,
    RunManifest,
}

impl From<AssetTypeArg> for AssetType {
    fn from(value: AssetTypeArg) -> Self {
        match value {
            AssetTypeArg::Requirement => Self::Requirement,
            AssetTypeArg::Doc => Self::Doc,
            AssetTypeArg::Knowledge => Self::Knowledge,
            AssetTypeArg::RunManifest => Self::RunManifest,
        }
    }
}

#[derive(Subcommand)]
enum AssetSub {
    Upsert {
        #[arg(long, value_enum)]
        asset_type: AssetTypeArg,
        #[arg(long)]
        id: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        content: String,
        #[arg(long = "expected-sha256")]
        expected_sha256: Option<String>,
    },
}

#[derive(Subcommand)]
enum CheckpointSub {
    Status,
    Create {
        #[arg(long)]
        note: String,
    },
    RestorePreview {
        #[arg(long)]
        id: String,
    },
    Restore {
        #[arg(long)]
        id: String,
    },
}

#[derive(Subcommand)]
enum EnvSub {
    Status {
        #[arg(long)]
        service: Option<String>,
    },
    Prepare {
        #[arg(long)]
        service: Option<String>,
    },
    Up {
        #[arg(long)]
        service: Option<String>,
    },
    Down {
        #[arg(long)]
        service: Option<String>,
    },
    Exec {
        #[arg(long)]
        service: Option<String>,
        #[arg(long)]
        cmd: String,
    },
    Logs {
        #[arg(long)]
        service: Option<String>,
    },
    Running,
    StopAll,
    /// T14: build a secret-safe side-by-side env contrast report (L0, CLI-first; UI deferred).
    Contrast {
        #[arg(long = "left-id")]
        left_id: String,
        #[arg(long = "left-status")]
        left_status: String,
        #[arg(long = "left-label", default_value = "")]
        left_label: String,
        #[arg(long = "left-preview")]
        left_preview: Option<String>,
        #[arg(long = "left-image")]
        left_images: Vec<String>,
        #[arg(long = "left-notes")]
        left_notes: Option<String>,
        #[arg(long = "right-id")]
        right_id: String,
        #[arg(long = "right-status")]
        right_status: String,
        #[arg(long = "right-label", default_value = "")]
        right_label: String,
        #[arg(long = "right-preview")]
        right_preview: Option<String>,
        #[arg(long = "right-image")]
        right_images: Vec<String>,
        #[arg(long = "right-notes")]
        right_notes: Option<String>,
        #[arg(long = "task-label")]
        task_label: Option<String>,
    },
    /// T15: bind/rebind managed env association only (L1; no ownership/volume transfer).
    ManagedBind {
        #[arg(long = "env-project-id")]
        env_project_id: String,
        #[arg(long = "project-id")]
        project_id: String,
        #[arg(long = "worktree-id")]
        worktree_id: Option<String>,
        #[arg(long = "root")]
        canonical_root_path: String,
        #[arg(long = "compose")]
        compose_project_name: String,
        #[arg(long = "lease-ns")]
        lease_namespace: String,
    },
    /// T15: unbind managed env association only (L1; `--delete-volumes` rejected by engine).
    /// When runtime is running, pass `--require-stopped` (after env.down) or `--retain-running`.
    ManagedUnbind {
        #[arg(long = "env-project-id")]
        env_project_id: String,
        #[arg(long = "require-stopped", default_value_t = false)]
        require_stopped: bool,
        #[arg(long = "retain-running", default_value_t = false)]
        retain_running: bool,
        #[arg(long = "delete-volumes", default_value_t = false)]
        delete_volumes: bool,
    },
}

#[derive(Subcommand)]
enum ReleaseSub {
    Preflight,
    Prepare {
        #[arg(long)]
        version: String,
        #[arg(long, default_value_t = false)]
        strict: bool,
    },
    Export {
        #[arg(long)]
        version: String,
        #[arg(long, default_value_t = false)]
        strict: bool,
    },
    History,
    Manifest,
}

#[derive(Subcommand)]
enum ProjectsSub {
    List,
    Reindex,
    Search {
        #[arg(long)]
        query: String,
    },
    /// Remove a project from the local workbench index, optionally purging its disk directory (L3).
    Delete {
        #[arg(long = "project-id")]
        project_id: String,
        #[arg(long, default_value_t = false)]
        purge_files: bool,
        /// Also remove verified project-owned Compose named volumes. Default false; destructive (Q6/Q9).
        #[arg(long = "delete-volumes", default_value_t = false)]
        delete_volumes: bool,
    },
    /// Explicitly trust or untrust project execution for external/imported projects (L3) (`B3`).
    Trust {
        #[arg(long = "project-id")]
        project_id: String,
        #[arg(
            long,
            default_value_t = true,
            default_missing_value = "true",
            num_args = 0..=1,
            action = clap::ArgAction::Set
        )]
        trusted: bool,
        /// IMP-06-NARROW: after trusting, restore quarantined auto-run hooks to their original paths.
        #[arg(long = "release-quarantine", default_value_t = false)]
        release_quarantine: bool,
    },
    /// Read project git remote URL (W4.4).
    GitRemoteGet {
        #[arg(long, default_value = "origin")]
        name: String,
    },
    /// Set project git remote URL (L3).
    GitRemoteSet {
        #[arg(long)]
        url: String,
        #[arg(long, default_value = "origin")]
        name: String,
    },
    /// Read local Git commit identity (`user.name` / `user.email`) (T07).
    GitIdentityGet,
    /// Set local Git commit identity only (`git config --local`; never push) (T07 / A07).
    GitIdentitySet {
        #[arg(long = "name")]
        user_name: String,
        #[arg(long = "email")]
        user_email: String,
    },
    /// List orphan compose-volume tombstones (kept after delete without --delete-volumes).
    OrphanVolumes,
    /// Clear a tombstone record after manual volume cleanup (L3).
    OrphanVolumeClear {
        #[arg(long = "tombstone-id")]
        tombstone_id: String,
    },
    /// T04: list associated containers/servers/agents (ID-stable read projection; CLI-only).
    Resources,
}

#[derive(Subcommand)]
enum AssociatedSub {
    /// List associated project resources (alias of `projects resources`).
    List,
}

#[derive(Subcommand)]
enum ChangeSub {
    List,
    Create {
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        summary: String,
        #[arg(long = "impacted")]
        impacted: Vec<String>,
    },
}

#[derive(Subcommand)]
enum SecretSub {
    List {
        #[arg(long = "env-profile")]
        env_profile: Option<String>,
    },
    Set {
        #[arg(long)]
        key: String,
        #[arg(long)]
        value: String,
        #[arg(long = "env-profile", default_value = "dev")]
        env_profile: String,
    },
}

#[derive(Subcommand)]
enum TemplateSub {
    Pack {
        #[arg(long)]
        output: String,
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "1.0.0")]
        version: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(
            long = "clean-skeleton",
            default_value_t = true,
            default_missing_value = "true",
            num_args = 0..=1,
            action = clap::ArgAction::Set
        )]
        clean_skeleton: bool,
        /// Explicitly include or omit author project documentation and configuration.
        #[arg(long = "include-docs-config", num_args = 0..=1, default_missing_value = "true")]
        include_docs_config: Option<bool>,
        /// Include reusable task data without the original project’s live workflow state.
        #[arg(long = "include-task-data", num_args = 0..=1, default_missing_value = "true")]
        include_task_data: Option<bool>,
        #[arg(long = "managed-path")]
        managed_paths: Vec<String>,
        /// Optional JSON file declaring template migration rules (`{"renames":[{"from":"...","to":"..."}]}`).
        #[arg(long = "migrations-file")]
        migrations_file: Option<String>,
        #[arg(long = "primary-category")]
        primary_category: Option<String>,
        #[arg(long)]
        category: Option<String>,
    },
    /// Publish a local `.tplpkg` (and optional validation bundle) directly to Cloud Marketplace (L3).
    Publish {
        #[arg(long)]
        file: String,
        #[arg(long = "validation-bundle")]
        validation_bundle: Option<String>,
        #[arg(long = "target-template-id")]
        target_template_id: Option<String>,
        #[arg(long)]
        slug: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long = "primary-category")]
        primary_category: Option<String>,
        #[arg(long)]
        category: Option<String>,
        #[arg(long)]
        visibility: Option<String>,
        #[arg(long)]
        changelog: Option<String>,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long)]
        license: Option<String>,
        #[arg(long = "upstream-url")]
        upstream_url: Option<String>,
        /// Required when visibility=`org` (publish into an organization container).
        #[arg(long = "org-id")]
        org_id: Option<String>,
        #[arg(long)]
        api_base_url: Option<String>,
    },
    Preview {
        #[arg(long)]
        file: String,
    },
    Import {
        #[arg(long)]
        file: String,
        #[arg(long)]
        dir: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = false)]
        overwrite: bool,
        #[arg(long = "allow-unsigned", default_value_t = false)]
        allow_unsigned: bool,
        #[arg(long = "answer")]
        answers: Vec<String>,
    },
    Upgrade {
        #[arg(long)]
        file: String,
        #[arg(long = "accept-conflict")]
        accept_conflicts: Vec<String>,
        #[arg(long = "accept-new-path")]
        accept_new_paths: Vec<String>,
        #[arg(long = "accept-delete")]
        accept_delete_paths: Vec<String>,
        #[arg(long = "accept-rename")]
        accept_renames: Vec<String>,
        #[arg(long = "answer")]
        answers: Vec<String>,
    },
    /// Adopt a template into a lockless existing project (managed paths only; L3).
    Adopt {
        #[arg(long)]
        file: String,
        #[arg(long = "accept-conflict")]
        accept_conflicts: Vec<String>,
        #[arg(long = "answer")]
        answers: Vec<String>,
    },
    /// Run publish-gate validation and emit a Validation Bundle (L-A/L-B/L-C).
    Validate {
        #[arg(long)]
        file: String,
        /// `static` | `instantiate` | `env_live` (aliases: l-a / l-b / l-c)
        #[arg(long, default_value = "instantiate")]
        level: String,
        #[arg(long = "answer")]
        answers: Vec<String>,
        /// Optional path to write the Validation Bundle JSON (for cloud publish).
        #[arg(long = "bundle-out")]
        bundle_out: Option<String>,
    },
    /// Reset a corrupted or rotated TOFU template registry public-key pin store with backup (L3).
    TrustReset {
        #[arg(long = "registry-url")]
        registry_url: Option<String>,
    },
    OfficialList,
    OfficialUse {
        #[arg(long)]
        id: String,
        #[arg(long)]
        dir: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = false)]
        overwrite: bool,
    },
    /// T06: run an official demo-eligible template into profile `demos/<demo_run_id>/` (L3).
    DemoRun {
        #[arg(long)]
        id: String,
    },
    /// T06: list demo runs that still have data in this profile.
    DemoList,
    /// T06: stop a demo run; `--purge` deletes that demo_run_id tree and its container volumes.
    DemoStop {
        #[arg(long = "demo-run-id")]
        demo_run_id: String,
        #[arg(long, default_value_t = false)]
        purge: bool,
    },
    /// T06: re-instantiate the demo template into a formal project directory (L3).
    DemoPromote {
        #[arg(long = "demo-run-id")]
        demo_run_id: String,
        #[arg(long)]
        dir: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = false)]
        overwrite: bool,
    },
    /// Configure smart container rules onto an existing project/template workspace (L2).
    SmartConfigure {
        #[arg(long, default_value = "")]
        name: String,
        #[arg(long = "project-type", value_enum, default_value_t = ProfileArg::Web)]
        project_type: ProfileArg,
        #[arg(long)]
        archetype: Option<String>,
        #[arg(long = "capability")]
        capabilities: Vec<String>,
        #[arg(long = "scan-dir")]
        scan_dir: Option<String>,
        #[arg(long = "runtime-preference")]
        runtime_preference: Option<String>,
        #[arg(long = "no-compose", default_value_t = false)]
        no_compose: bool,
        #[arg(long, default_value_t = false)]
        overwrite: bool,
    },
}

#[derive(Subcommand)]
enum ContainerSub {
    /// List 6 base container environment presets (`容器` menu).
    Presets,
    /// List managed local and remote containers (`容器` menu).
    List {
        #[arg(long)]
        server_id: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
    },
    /// Create a local or remote container bound to an open-source Git repo or project stage (`dev/test/prod`).
    Create {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "local")]
        target: String,
        #[arg(long)]
        server_id: Option<String>,
        #[arg(long, default_value = "node-ts")]
        preset: String,
        #[arg(long, default_value = "project_env")]
        binding: String,
        #[arg(long)]
        git_url: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long)]
        env_stage: Option<String>,
        #[arg(long)]
        compose_yaml: Option<String>,
    },
    /// Start, stop, restart, or remove a managed container.
    Action {
        #[arg(long)]
        id: String,
        #[arg(long)]
        op: String,
    },
    /// List curated capability image catalog atoms and 24 archetypes.
    Capabilities,
    /// List cached local Docker images and reclaimable dangling layers.
    ImagesList,
    /// Preview or prune dangling (`<none>`) Docker image layers only (`L3`, preserves base images & volumes).
    ImagesPrune {
        #[arg(long, default_value_t = false)]
        execute: bool,
    },
    /// Preview synthesized workspace.toml, Compose v2, .env.prod.example, and OS advisories.
    Synthesize {
        #[arg(long)]
        name: String,
        #[arg(long = "project-type", value_enum, default_value_t = ProfileArg::Web)]
        project_type: ProfileArg,
        #[arg(long)]
        archetype: Option<String>,
        #[arg(long = "capability")]
        capabilities: Vec<String>,
        #[arg(long = "scan-dir")]
        scan_dir: Option<String>,
        #[arg(long = "runtime-preference")]
        runtime_preference: Option<String>,
        #[arg(long = "no-compose", default_value_t = false)]
        no_compose: bool,
    },
}

#[derive(Subcommand)]
enum GithubSub {
    /// Soft-scan a public repo URL or local checkout; Compose > Dockerfile.
    SoftScan {
        #[arg(long = "url")]
        repo_url: Option<String>,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long = "base-dir", default_value = "")]
        base_dir: String,
        #[arg(long = "local-path")]
        local_path: Option<String>,
        #[arg(long = "dest-dir")]
        dest_dir: Option<String>,
        /// Bootstrap and index a project without running it. Requires --dest-dir or --local-path.
        #[arg(long = "ensure-governance", default_value_t = false)]
        ensure_governance: bool,
        #[arg(long = "project-name", default_value = "Imported Project")]
        project_name: String,
        #[arg(long, value_enum)]
        project_profile: Option<ProfileArg>,
    },
}

#[derive(Subcommand)]
enum RuntimeSub {
    List,
    Install {
        #[arg(long)]
        tool: String,
        #[arg(long, default_value = "auto")]
        preset: String,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        sha256: Option<String>,
        #[arg(long = "offline-file")]
        offline_file: Option<String>,
    },
}

#[derive(Subcommand)]
enum HwSub {
    /// Run 5-light post-install / first-launch readiness check (disk, virtualization, Docker, mirrors, agents).
    SetupCheck {
        #[arg(long = "probe-mirrors", default_value_t = false)]
        probe_mirrors: bool,
    },
    MigrateStorage {
        #[arg(long = "target-dir")]
        target_dir: String,
    },
    WslAssist {
        #[arg(long, default_value_t = false)]
        execute: bool,
    },
    /// Preview or run OSS Docker Engine setup (`oss_default` / `start_existing` / `configure_mirrors` / `external_guide`, L3).
    DockerAssist {
        #[arg(long, default_value_t = false)]
        execute: bool,
        #[arg(long, default_value = "oss_default")]
        action: String,
        #[arg(long, default_value = "auto")]
        preset: String,
        #[arg(long = "memory-mb")]
        memory_mb: Option<u32>,
        #[arg(long)]
        cpus: Option<u32>,
    },
    SerialList,
    SerialRead {
        #[arg(long)]
        port: String,
        #[arg(long, default_value_t = 50)]
        max_lines: u32,
    },
    /// Host Profile SSOT (hardware + Fit policy + running stack budget).
    Profile,
    /// Show Recommended / Effective Fit capacity policy.
    FitPolicyGet,
    /// Patch Fit overrides (omit a flag to leave it unchanged).
    FitPolicySet {
        #[arg(long)]
        max_concurrent_stacks: Option<u32>,
        #[arg(long)]
        heavy_start_parallel: Option<u32>,
        #[arg(long)]
        memory_reserve_mib: Option<u32>,
        #[arg(long)]
        strict_mode: Option<bool>,
        #[arg(long)]
        auto_hibernate_idle: Option<bool>,
        #[arg(long, default_value_t = false)]
        reset_to_recommended: bool,
    },
    /// Evaluate Fit for an intent (`env_up` / `skill_import` / …).
    FitEvaluate {
        #[arg(long, default_value = "env_up")]
        intent: String,
        #[arg(long, default_value_t = false)]
        requires_docker: bool,
        #[arg(long)]
        min_ram_mb: Option<u32>,
        #[arg(long, default_value_t = false)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum SkillSub {
    /// Search Official Cloud-Managed Skills/MCP/Plugins (`模板 -> Skill`).
    Search {
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        category_id: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        api_url: Option<String>,
        #[arg(long, default_value_t = false)]
        force_sync: bool,
        #[arg(long, default_value_t = 1)]
        page: u32,
        #[arg(long, default_value_t = 12)]
        page_size: u32,
    },
    /// Run 6-gate supply-chain verification and mount a Skill/MCP/Plugin to target Agents.
    VerifyMount {
        #[arg(long)]
        skill_id: String,
        #[arg(long = "agent", default_values_t = vec!["claude-code".to_string()])]
        agents: Vec<String>,
        #[arg(long = "target-project-dir")]
        target_project_dir: Option<String>,
    },
    /// Upgrade an installed Skill/MCP/Plugin after 6-gate verification (with atomic rollback).
    Upgrade {
        #[arg(long)]
        skill_id: String,
        #[arg(long = "agent", default_values_t = vec!["claude-code".to_string()])]
        agents: Vec<String>,
        #[arg(long = "target-project-dir")]
        target_project_dir: Option<String>,
        #[arg(long)]
        scope: Option<String>,
    },
    /// Cleanly uninstall a mounted Skill/MCP/Plugin (`L3HumanOnly`, requires `--ui-ticket`).
    Uninstall {
        #[arg(long = "extension-id", visible_alias = "slug")]
        extension_id_or_slug: String,
        #[arg(long = "agent")]
        agents: Vec<String>,
        #[arg(long = "target-project-dir")]
        target_project_dir: Option<String>,
        #[arg(long)]
        scope: Option<String>,
    },
    /// List official skills (no user upload).
    Catalog,
    /// Import an official skill into `user` or `project` scope.
    Import {
        #[arg(long)]
        skill_id: String,
        #[arg(long, default_value = "user")]
        scope: String,
        #[arg(from_global)]
        project_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum DiagnosticsSub {
    Export {
        #[arg(long)]
        output: String,
    },
}

#[derive(Subcommand)]
enum MirrorPresetSub {
    Get,
    Set {
        #[arg(long)]
        preset: String,
    },
}

#[derive(Subcommand)]
enum SettingsSub {
    /// Show the default directory used for newly created projects.
    ProjectsDirGet,
    /// Set the default directory for *new* projects only (does not relocate existing ones).
    ProjectsDirSet {
        #[arg(long)]
        dir: String,
    },
}

#[derive(Subcommand)]
enum RegistrySub {
    Refresh {
        #[arg(long)]
        url: String,
        #[arg(long)]
        pubkey: String,
    },
    /// Sync Track-B signed manifests (`mirrors.json`, `capability-catalog.json`, `agent-adapters.json`) from official Cloud API.
    Sync {
        #[arg(long = "api-url")]
        api_url: Option<String>,
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Sign local Track-B manifests (`mirrors.json`, `capability-catalog.json`, `agent-adapters.json`) offline into a distributable bundle.
    SignBundle {
        #[arg(long)]
        input_dir: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long = "pkcs8-b64", env = "WPMMCC_REGISTRY_SIGNING_PKCS8_B64")]
        pkcs8_b64: String,
        #[arg(long)]
        version: Option<String>,
    },
}

#[derive(Subcommand)]
enum WorktreeSub {
    List,
    Create {
        #[arg(long = "card-id")]
        card_id: String,
        #[arg(long)]
        branch: Option<String>,
    },
    Remove {
        #[arg(long = "card-id")]
        card_id: String,
        #[arg(long, default_value_t = false)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum CloudSub {
    Status,
    Login {
        #[arg(long = "api-url", default_value = "https://api.wpmmcc.dev")]
        api_url: String,
        #[arg(long)]
        email: String,
        #[arg(long)]
        token: String,
    },
    /// Exchange a one-time desktop PKCE authorization code for a dedicated device session (L3) (`B5`/`K30`).
    ExchangeCode {
        #[arg(long = "api-url", default_value = "https://api.wpmmcc.dev")]
        api_url: String,
        #[arg(long)]
        code: String,
        #[arg(long = "code-verifier")]
        code_verifier: Option<String>,
        #[arg(long = "device-name")]
        device_name: Option<String>,
        #[arg(long = "allow-custom-api-url", default_value_t = false)]
        allow_custom_api_url: bool,
    },
    Logout,
    Templates {
        #[arg(long)]
        api_base_url: Option<String>,
        #[arg(long = "project-type")]
        project_type: Option<String>,
        #[arg(long = "primary-category")]
        primary_category: Option<String>,
        #[arg(long)]
        category: Option<String>,
        #[arg(long)]
        source: Option<String>,
        /// PERF-02: keyset page size forwarded to cloud-api (1..=100).
        #[arg(long)]
        limit: Option<u32>,
        /// PERF-02: opaque keyset cursor from a prior `next_cursor`.
        #[arg(long)]
        cursor: Option<String>,
    },
    PreviewTemplate {
        #[arg(long)]
        api_base_url: Option<String>,
        #[arg(long)]
        template_id: String,
    },
    InstallTemplate {
        #[arg(long)]
        api_base_url: Option<String>,
        #[arg(long)]
        template_id: String,
        #[arg(long)]
        dest: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = false)]
        overwrite: bool,
        #[arg(long = "answer")]
        answers: Vec<String>,
    },
    SharedProjects,
    Invitations,
    InvitationRespond {
        #[arg(long = "invitation-id")]
        invitation_id: String,
        #[arg(
            long,
            default_value_t = true,
            default_missing_value = "true",
            num_args = 0..=1,
            action = clap::ArgAction::Set
        )]
        accept: bool,
    },
    Invite {
        #[arg(long = "shared-project-id")]
        shared_project_id: String,
        #[arg(long)]
        email: String,
        #[arg(long)]
        role: Option<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum AssistTierArg {
    ReadOnlyDiag,
    ConfigAssist,
    ControlledAssist,
}

impl From<AssistTierArg> for AssistPermissionTier {
    fn from(value: AssistTierArg) -> Self {
        match value {
            AssistTierArg::ReadOnlyDiag => Self::ReadOnlyDiag,
            AssistTierArg::ConfigAssist => Self::ConfigAssist,
            AssistTierArg::ControlledAssist => Self::ControlledAssist,
        }
    }
}

#[derive(Subcommand)]
enum P2pSub {
    Identity,
    /// Zero-plaintext collaborator environment readiness check (key names, Docker & Compose images).
    EnvCheck,
    Pack {
        #[arg(long)]
        output: String,
        #[arg(long = "base-manifest")]
        base_manifest: Option<String>,
        /// Automatically use & update `.wpmmcc-dev/sync-baseline.json` + tombstones (`F03`).
        #[arg(long = "use-baseline", default_value_t = false)]
        use_baseline: bool,
        /// Force a full bundle while still propagating tombstones from `.wpmmcc-dev/sync-baseline.json`.
        #[arg(long, default_value_t = false)]
        full: bool,
    },
    Apply {
        #[arg(long)]
        bundle: String,
    },
    Diff {
        #[arg(long)]
        bundle: String,
    },
    AssistPropose {
        #[arg(long)]
        peer: String,
        #[arg(long, value_enum, default_value_t = AssistTierArg::ConfigAssist)]
        tier: AssistTierArg,
        #[arg(long)]
        summary: String,
        #[arg(long)]
        cmd: Option<String>,
    },
    AssistApprove {
        #[arg(long)]
        id: String,
        #[arg(long, default_value_t = true)]
        approved: bool,
    },
    Push {
        #[arg(long)]
        shared_project_id: String,
        #[arg(long)]
        relay_url: String,
        #[arg(long)]
        transfer_id: Option<String>,
        #[arg(long = "e2ee-key")]
        e2ee_key: Option<String>,
        #[arg(long, default_value_t = false)]
        full: bool,
    },
    Pull {
        #[arg(long)]
        shared_project_id: String,
        #[arg(long)]
        relay_url: String,
        #[arg(long)]
        transfer_id: String,
        #[arg(long, default_value_t = 1)]
        total_chunks: u32,
        #[arg(long, default_value = "")]
        expected_blake3: String,
        #[arg(long, default_value_t = false)]
        apply: bool,
        #[arg(long = "e2ee-key")]
        e2ee_key: Option<String>,
        #[arg(long = "direct-addr")]
        direct_addr: Option<String>,
    },
    SyncInbox {
        #[arg(long)]
        shared_project_id: String,
        #[arg(long, default_value = "")]
        relay_url: String,
    },
}

#[derive(Subcommand)]
enum ServerSub {
    List,
    Upsert {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        name: String,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 22)]
        port: u16,
        #[arg(long, default_value = "root")]
        user: String,
        #[arg(long, default_value = "ssh_key")]
        auth_mode: String,
        #[arg(long, default_value = "auto")]
        runtime: String,
    },
    Probe {
        #[arg(long)]
        id: String,
    },
    Remove {
        #[arg(long)]
        id: String,
        #[arg(long, default_value_t = false)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum OssSub {
    Search {
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        category: Option<String>,
        #[arg(long)]
        delivery_form: Option<String>,
        #[arg(long)]
        api_url: Option<String>,
        #[arg(long, default_value_t = false)]
        force_sync: bool,
        #[arg(long, default_value_t = 1)]
        page: u32,
        #[arg(long, default_value_t = 12)]
        page_size: u32,
    },
    Probe {
        #[arg(long)]
        target: String,
    },
    Install {
        #[arg(long)]
        name: String,
        #[arg(long)]
        git_url: String,
        #[arg(long)]
        container_id: Option<String>,
        #[arg(long, default_value_t = true)]
        auto_create_container: bool,
        #[arg(long)]
        preset: Option<String>,
        #[arg(long)]
        agent: Option<String>,
        #[arg(long, default_value_t = false)]
        delegate_agent: bool,
    },
    Tasks,
    TaskExecute {
        #[arg(long)]
        task_id: String,
        #[arg(long, default_value_t = false)]
        simulate_quota_failover: bool,
    },
}

#[derive(Subcommand)]
enum ProjectTemplateSub {
    Export {
        #[arg(long)]
        dir: String,
        #[arg(long, default_value = "")]
        output: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "1.0.0")]
        version: String,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        include_docs: bool,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        include_tasks: bool,
    },
    Restore {
        #[arg(long)]
        archive: String,
        #[arg(long)]
        dest: String,
        #[arg(long)]
        name: Option<String>,
    },
}

#[derive(Subcommand)]
enum AdeSub {
    List {
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long)]
        scope_kind: Option<String>,
        #[arg(long)]
        target_id: Option<String>,
    },
    Assign {
        #[arg(long)]
        scope_kind: Option<String>,
        #[arg(long)]
        dir: Option<String>,
        #[arg(long)]
        app_id: Option<String>,
        #[arg(long)]
        deployment_id: Option<String>,
        #[arg(long)]
        container_id: Option<String>,
        #[arg(long)]
        env_stage: Option<String>,
        #[arg(long)]
        lifecycle_mode: Option<String>,
        #[arg(long, default_value = "board_task")]
        kind: String,
        #[arg(long)]
        item_id: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        agent: String,
        #[arg(long, default_value = "完成任务并补充验收测试")]
        rules: String,
        #[arg(long)]
        follow_up: Option<String>,
    },
    Execute {
        #[arg(long)]
        assignment_id: String,
        #[arg(long, default_value_t = false)]
        simulate_quota_failover: bool,
        #[arg(long)]
        skill: Vec<String>,
    },
    Review {
        #[arg(long)]
        assignment_id: String,
        #[arg(long, default_value = "approve_merge")]
        decision: String,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        comment_file: Option<String>,
        #[arg(long, default_value_t = 1)]
        comment_line: u32,
        #[arg(long)]
        comment_text: Option<String>,
    },
    Claim {
        #[arg(long)]
        assignment_id: String,
        #[arg(long)]
        agent_id: String,
        #[arg(long)]
        note: Option<String>,
    },
    Progress {
        #[arg(long)]
        assignment_id: String,
        #[arg(long)]
        note: String,
        #[arg(long)]
        pct: Option<u8>,
    },
    Submit {
        #[arg(long)]
        assignment_id: String,
        #[arg(long)]
        summary: String,
        #[arg(long = "changed-file")]
        changed_files: Vec<String>,
        #[arg(long = "worktree-path")]
        worktree_path: Option<String>,
    },
}

#[derive(Subcommand)]
enum VaultSub {
    Status,
    Unlock {
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long = "idle-lock-secs")]
        idle_lock_secs: Option<u32>,
    },
    Lock,
    SetMasterPassword {
        #[arg(long = "current-passphrase")]
        current_passphrase: Option<String>,
        #[arg(long = "new-passphrase")]
        new_passphrase: Option<String>,
        #[arg(long = "idle-lock-secs")]
        idle_lock_secs: Option<u32>,
    },
}

#[derive(Subcommand)]
enum IntegrationsSub {
    Get,
    Tunnels,
    Backups,
    BackupCreate {
        #[arg(long, default_value = "application")]
        scope: String,
        #[arg(long)]
        dir: Option<String>,
        #[arg(long, default_value = "r2")]
        target: String,
        #[arg(long)]
        note: Option<String>,
    },
    BackupRestore {
        #[arg(long)]
        backup_id: String,
        #[arg(long)]
        target_dir: Option<String>,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        prefer_remote: bool,
        #[arg(long)]
        passphrase: Option<String>,
    },
    Mock {
        #[arg(long, default_value = "status")]
        action: String,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        auto_bind: bool,
    },
    Verify {
        #[arg(long, default_value = "all")]
        target: String,
    },
}

#[derive(Subcommand)]
enum AuditSub {
    List {
        #[arg(long)]
        limit: Option<u32>,
    },
}

#[derive(Subcommand)]
enum RemoteSub {
    /// Manage global remote server & panel targets (`remote-targets.json` + OS Keyring Vault).
    Target {
        #[command(subcommand)]
        action: RemoteTargetSub,
    },
    /// Inspect, propose diffs (L1), or apply (L3) project remote deployment plans.
    Plan {
        #[command(subcommand)]
        action: RemotePlanSub,
    },
    /// Read-only SSH / Panel / Topology DAG / Mesh node probe (`L0`).
    Probe {
        #[arg(long = "plan-profile", visible_alias = "remote-profile")]
        plan_profile: Option<String>,
    },
    /// Execute secret-brokered remote deployment (`L3` or active Staging lease).
    Deploy {
        #[arg(long = "plan-profile", visible_alias = "remote-profile")]
        plan_profile: Option<String>,
        #[arg(long)]
        version: Option<String>,
    },
    /// Roll back one or all services in a remote deployment profile (`L3` or active Staging lease).
    Rollback {
        #[arg(long = "plan-profile", visible_alias = "remote-profile")]
        plan_profile: Option<String>,
        #[arg(long = "service-id")]
        service_id: Option<String>,
        #[arg(long = "to-release")]
        to_release: Option<String>,
    },
    /// Stream secret-redacted service logs from the remote target (`L0`).
    Logs {
        #[arg(long = "plan-profile", visible_alias = "remote-profile")]
        plan_profile: Option<String>,
        #[arg(long = "service-id")]
        service_id: String,
        #[arg(long)]
        tail: Option<u32>,
    },
    /// Revoke active human-granted staging leases (`L3`).
    Lease {
        #[command(subcommand)]
        action: RemoteLeaseSub,
    },
}

#[derive(Subcommand)]
enum RemoteTargetSub {
    List,
    Upsert(Box<RemoteTargetUpsertArgs>),
    Remove {
        #[arg(long = "id")]
        target_id: String,
        #[arg(long = "purge-credentials", default_value_t = false)]
        purge_credentials: bool,
    },
}

#[derive(Args)]
struct RemoteTargetUpsertArgs {
    #[arg(long = "id")]
    target_id: String,
    #[arg(long = "name", default_value = "")]
    display_name: String,
    #[arg(long = "env-tier", default_value = "staging")]
    env_tier: String,
    #[arg(long = "kind", default_value = "ssh")]
    connection_kind: String,
    #[arg(long)]
    host: String,
    #[arg(long = "mesh-ip")]
    mesh_ip: Option<String>,
    #[arg(long, default_value_t = 22)]
    port: u16,
    #[arg(long)]
    os: Option<String>,
    #[arg(long)]
    arch: Option<String>,
    #[arg(long = "ssh-user")]
    ssh_username: Option<String>,
    #[arg(long = "host-key-sha256")]
    host_key_sha256: Option<String>,
    #[arg(long = "ssh-privkey-file")]
    ssh_privkey_file: Option<String>,
    #[arg(long = "ssh-passphrase")]
    ssh_passphrase: Option<String>,
    #[arg(long = "ssh-password")]
    ssh_password: Option<String>,
    #[arg(long = "panel-api-base")]
    panel_api_base: Option<String>,
    #[arg(long = "panel-tls-insecure", default_value_t = false)]
    panel_tls_insecure: bool,
    #[arg(long = "panel-endpoint-id")]
    panel_endpoint_id: Option<String>,
    #[arg(long = "panel-api-token")]
    panel_api_token: Option<String>,
    #[arg(long = "capability")]
    capabilities: Vec<String>,
    #[arg(long = "label")]
    labels: Vec<String>,
}

#[derive(Subcommand)]
enum RemotePlanSub {
    Show {
        #[arg(long = "plan-profile", visible_alias = "remote-profile")]
        plan_profile: Option<String>,
    },
    Diff {
        #[arg(long = "plan-profile", visible_alias = "remote-profile")]
        plan_profile: Option<String>,
        #[arg(long = "proposal-id")]
        proposal_id: Option<String>,
    },
    Propose {
        #[arg(long = "expected-revision")]
        expected_revision: Option<u32>,
        #[arg(long)]
        summary: String,
        #[arg(long = "plan-json")]
        plan_json: Option<String>,
        #[arg(long = "plan-file")]
        plan_file: Option<String>,
        #[arg(long = "plan-profile", visible_alias = "remote-profile")]
        plan_profile: Option<String>,
        #[arg(long = "env-tier", default_value = "staging")]
        env_tier: String,
        #[arg(long, default_value = "direct_ssh_container")]
        strategy: String,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long = "service-id")]
        service_id: Option<String>,
        #[arg(long = "target-id")]
        target_id: Option<String>,
        #[arg(long = "runtime-mode", default_value = "docker_compose")]
        runtime_mode: String,
        #[arg(long = "panel-driver")]
        panel_driver: Option<String>,
    },
    Apply {
        #[arg(long = "proposal-id")]
        proposal_id: Option<String>,
        #[arg(long = "expected-revision")]
        expected_revision: Option<u32>,
        #[arg(long = "plan-json")]
        plan_json: Option<String>,
        #[arg(long = "plan-file")]
        plan_file: Option<String>,
        #[arg(long = "activate-profile")]
        activate_profile: Option<String>,
    },
}

#[derive(Subcommand)]
enum RemoteLeaseSub {
    Revoke {
        #[arg(long = "lease-id")]
        lease_id: Option<String>,
    },
}

fn main() {
    // Windows default thread stack (~1 MiB) overflows while clap-parsing the large
    // `Commands` enum / tokio runtime bootstrap. Keep a roomy stack on every OS.
    const STACK_SIZE: usize = 8 * 1024 * 1024;
    let thread = std::thread::Builder::new()
        .name("wpmmcc-dev-main".into())
        .stack_size(STACK_SIZE)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("failed to build tokio runtime for wpmmcc-dev");
            rt.block_on(async_main());
        })
        .expect("failed to spawn wpmmcc-dev-main thread");
    match thread.join() {
        Ok(()) => {}
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

async fn async_main() {
    let cli = Cli::parse();
    let is_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let emit_json = cli.json || !std::io::stdout().is_terminal();

    let profile_cfg = ProfileConfig::resolve(cli.profile.as_deref());

    if let Commands::Owner {
        ui_secret_stdin,
        safe_mode,
    } = cli.command
    {
        let code = run_owner_server(profile_cfg, ui_secret_stdin, safe_mode, emit_json).await;
        process::exit(code);
    }

    if let Commands::Registry {
        action:
            RegistrySub::SignBundle {
                input_dir,
                output_dir,
                pkcs8_b64,
                version,
            },
    } = cli.command
    {
        match wpmmcc_core_bus::sign_registry_bundle_dir(
            &input_dir,
            &output_dir,
            &pkcs8_b64,
            version.as_deref(),
        ) {
            Ok(data) => {
                let env = CommandEnvelope::success(
                    "registry.sign_bundle",
                    None,
                    data,
                    vec![],
                    ResponseMeta::default(),
                );
                print_envelope(&env, emit_json);
                process::exit(0);
            }
            Err(msg) => {
                let env = CommandEnvelope::<serde_json::Value>::failure(
                    "registry.sign_bundle",
                    None,
                    CommandError {
                        code: ErrorCode::InvalidParams,
                        message: msg,
                        hint: "请提供包含 mirrors.json / capability-catalog.json / agent-adapters.json 的目录与 Base64 PKCS#8 Ed25519 私钥。".to_string(),
                        retryable: false,
                    },
                    ResponseMeta::default(),
                );
                print_envelope(&env, emit_json);
                process::exit(1);
            }
        }
    }

    let caller = CallerContext::LocalCli {
        interactive_tty: is_tty,
        ui_nonce: cli.ui_nonce,
    };

    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let project_dir = cli.project_dir.as_deref().unwrap_or(&cwd);

    let validate_bundle_out = match &cli.command {
        Commands::Template {
            action: TemplateSub::Validate { bundle_out, .. },
        } => bundle_out.clone(),
        _ => None,
    };
    let brief_summary = matches!(
        &cli.command,
        Commands::Brief { summary: true, .. }
    );

    let mut req = match build_command_request(cli.command) {
        Ok(req) => req,
        Err((cmd_id, err)) => {
            let env = CommandEnvelope::<serde_json::Value>::failure(
                cmd_id,
                None,
                err,
                ResponseMeta::default(),
            );
            print_envelope(&env, emit_json);
            process::exit(1);
        }
    };
    if let CommandRequest::BackupPlanUpsert { req: ref mut bpreq } = req
        && bpreq.project_dir.is_none()
        && let Some(ref pd) = cli.project_dir
    {
        bpreq.project_dir = Some(pd.to_string_lossy().into_owned());
    }

    let command_id = req.command_id().to_string();
    let client = match OwnerClient::connect_or_spawn(&profile_cfg, None, None).await {
        Ok(c) => c,
        Err(err) => {
            let env = CommandEnvelope::<serde_json::Value>::failure(
                command_id,
                None,
                err,
                ResponseMeta::default(),
            );
            print_envelope(&env, emit_json);
            process::exit(1);
        }
    };

    let idem_key = if req.permission_level() != wpmmcc_protocol::PermissionLevel::L0Read {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Some(format!("cli_{}_{}", std::process::id(), nanos))
    } else {
        None
    };

    // A6 calling standard: long env.control uses bounded-wait + operation poll so CLI/MCP/UI
    // share one compatible path (never treat in-flight env work as a hard RESOURCE_BUSY failure).
    let is_long_env = matches!(
        &req,
        CommandRequest::EnvControl {
            action: wpmmcc_protocol::EnvAction::Prepare,
            ..
        } | CommandRequest::EnvControl {
            action: wpmmcc_protocol::EnvAction::Up,
            ..
        } | CommandRequest::EnvControl {
            action: wpmmcc_protocol::EnvAction::Down,
            ..
        }
    );
    let envelope = if is_long_env {
        match client
            .dispatch_with_wait(
                &caller,
                Some(project_dir),
                req,
                idem_key.as_deref(),
                wpmmcc_core_bus::owner::MAX_BOUNDED_WAIT_MS,
            )
            .await
        {
            Ok(wpmmcc_core_bus::owner::OwnerDispatchOutcome::Completed(resp)) => resp.envelope,
            Ok(wpmmcc_core_bus::owner::OwnerDispatchOutcome::Pending(pending)) => {
                let mut op_id = pending.operation_id;
                let mut last_env = None;
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15 * 60);
                while std::time::Instant::now() < deadline {
                    match client
                        .wait_operation(&op_id, wpmmcc_core_bus::owner::MAX_BOUNDED_WAIT_MS)
                        .await
                    {
                        Ok(waited) => {
                            op_id = waited.operation.operation_id.clone();
                            if waited.completed || waited.operation.state.is_terminal() {
                                last_env = Some(
                                    wpmmcc_core_bus::owner::reconstruct_envelope_from_operation(
                                        &waited.operation,
                                    ),
                                );
                                break;
                            }
                        }
                        Err(err) => {
                            last_env = Some(CommandEnvelope::<serde_json::Value>::failure(
                                &command_id,
                                None,
                                err,
                                ResponseMeta::default(),
                            ));
                            break;
                        }
                    }
                }
                last_env.unwrap_or_else(|| {
                    CommandEnvelope::<serde_json::Value>::failure(
                        &command_id,
                        None,
                        wpmmcc_protocol::CommandError {
                            code: wpmmcc_protocol::ErrorCode::ResourceBusy,
                            message: format!(
                                "env.control 仍在执行中 (operation_id={op_id})，已超过 CLI 最长等待窗口"
                            ),
                            hint: "请使用 manage_operation(wait/get) 继续跟进，或稍后重试 env status。"
                                .to_string(),
                            retryable: true,
                        },
                        ResponseMeta::default(),
                    )
                })
            }
            Err(err) => CommandEnvelope::<serde_json::Value>::failure(
                &command_id,
                None,
                err,
                ResponseMeta::default(),
            ),
        }
    } else {
        match client
            .dispatch_with_idempotency(&caller, Some(project_dir), req, idem_key.as_deref())
            .await
        {
            Ok(resp) => resp.envelope,
            Err(err) => CommandEnvelope::<serde_json::Value>::failure(
                &command_id,
                None,
                err,
                ResponseMeta::default(),
            ),
        }
    };
    // T08: evidence/delivery write failure must fail closed — never claim success when the
    // requested --bundle-out file was not delivered.
    let envelope = finalize_validate_bundle_out(envelope, validate_bundle_out.as_deref());

    let exit_code = i32::from(!envelope.ok);
    if brief_summary && envelope.ok && !emit_json {
        print_brief_one_pager(&envelope);
    } else {
        print_envelope(&envelope, emit_json);
    }
    process::exit(exit_code);
}

/// Persist `template.validate` Validation Bundle when `--bundle-out` is set.
/// On write/serialize failure, rewrite the envelope to a structured failure so CLI exits non-zero
/// and JSON consumers never treat an undelivered file as success.
fn finalize_validate_bundle_out(
    envelope: CommandEnvelope<serde_json::Value>,
    out_path: Option<&str>,
) -> CommandEnvelope<serde_json::Value> {
    if !envelope.ok {
        return envelope;
    }
    let Some(out_path) = out_path.map(str::trim).filter(|p| !p.is_empty()) else {
        return envelope;
    };
    let Some(bundle) = envelope
        .data
        .as_ref()
        .and_then(|data| data.get("bundle"))
        .cloned()
    else {
        return envelope;
    };

    let bytes = match serde_json::to_vec_pretty(&bundle) {
        Ok(bytes) => bytes,
        Err(e) => {
            return CommandEnvelope::failure(
                envelope.command_id,
                envelope.project_id,
                CommandError {
                    code: ErrorCode::InternalError,
                    message: format!("序列化 Validation Bundle 失败: {e}"),
                    hint: "请重试 template validate；若持续失败请检查输出内容是否可序列化。"
                        .to_string(),
                    retryable: true,
                },
                envelope.meta,
            );
        }
    };

    if let Err(e) = std::fs::write(out_path, bytes) {
        return CommandEnvelope::failure(
            envelope.command_id,
            envelope.project_id,
            CommandError {
                code: ErrorCode::InternalError,
                message: format!("写入 Validation Bundle 失败 ({out_path}): {e}"),
                hint: "请确认 --bundle-out 路径可写（目录存在、磁盘空间充足、非只读挂载）。"
                    .to_string(),
                retryable: true,
            },
            envelope.meta,
        );
    }

    envelope
}

fn load_migrations_file(path: &str) -> Result<TemplateMigrationManifest, CommandError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(CommandError {
            code: ErrorCode::InvalidParams,
            message: "--migrations-file 路径不能为空".to_string(),
            hint: "请提供包含 {\"renames\":[{\"from\":\"...\",\"to\":\"...\"}]} 的 JSON 文件路径。"
                .to_string(),
            retryable: false,
        });
    }
    let raw = std::fs::read_to_string(trimmed).map_err(|e| CommandError {
        code: ErrorCode::InvalidParams,
        message: format!("读取模板迁移规则文件 `{trimmed}` 失败: {e}"),
        hint: "请确认 --migrations-file 指向可读的 JSON 文件。".to_string(),
        retryable: false,
    })?;
    serde_json::from_str::<TemplateMigrationManifest>(&raw).map_err(|e| CommandError {
        code: ErrorCode::InvalidParams,
        message: format!("解析模板迁移规则 JSON `{trimmed}` 失败: {e}"),
        hint: "期望 JSON 格式为 {\"renames\":[{\"from\":\"deploy/old.yml\",\"to\":\"deploy/new.yml\"}]}。"
            .to_string(),
        retryable: false,
    })
}

struct RemotePlanFallback<'a> {
    profile_name: &'a str,
    env_tier: &'a str,
    strategy: &'a str,
    domain: Option<&'a str>,
    service_id: Option<&'a str>,
    target_id: Option<&'a str>,
    runtime_mode: &'a str,
    panel_driver: Option<&'a str>,
}

fn load_remote_plan_profile_input(
    cmd_id: &'static str,
    plan_json: Option<&str>,
    plan_file: Option<&str>,
    fallback_fields: Option<RemotePlanFallback<'_>>,
) -> Result<RemotePlanProfileDto, (&'static str, CommandError)> {
    let raw_json = if let Some(path) = plan_file.map(str::trim).filter(|s| !s.is_empty()) {
        Some(std::fs::read_to_string(path).map_err(|e| {
            (
                cmd_id,
                CommandError {
                    code: ErrorCode::InvalidParams,
                    message: format!("读取远程部署方案文件 `{path}` 失败: {e}"),
                    hint: "请确认 --plan-file 指向可读的 JSON 文件。".to_string(),
                    retryable: false,
                },
            )
        })?)
    } else {
        plan_json
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    };

    if let Some(raw) = raw_json {
        return serde_json::from_str::<RemotePlanProfileDto>(&raw).map_err(|e| {
            (
                cmd_id,
                CommandError {
                    code: ErrorCode::InvalidParams,
                    message: format!("解析远程部署方案 JSON 失败: {e}"),
                    hint: "请提供合法的 RemotePlanProfileDto JSON。".to_string(),
                    retryable: false,
                },
            )
        });
    }

    if let Some(fb) = fallback_fields {
        let bindings = if let (Some(s), Some(t)) = (fb.service_id, fb.target_id) {
            vec![RemoteServiceBindingDto {
                service_id: s.to_string(),
                target_id: t.to_string(),
                runtime_mode: fb.runtime_mode.to_string(),
                panel_driver: fb.panel_driver.map(ToOwned::to_owned),
                domain: fb.domain.map(ToOwned::to_owned),
                public_route: None,
                tls_mode: Some("caddy_auto".to_string()),
                expose_policy: "public_tls".to_string(),
                depends_on: vec![],
                cross_node_env_map: BTreeMap::new(),
            }]
        } else {
            vec![]
        };
        return Ok(RemotePlanProfileDto {
            profile_name: fb.profile_name.to_string(),
            env_tier: fb.env_tier.to_string(),
            strategy: fb.strategy.to_string(),
            domain: fb.domain.map(ToOwned::to_owned),
            tls_mode: "caddy_auto".to_string(),
            preserve_volumes: true,
            preserve_remote_env: true,
            interconnect: "tailscale_mesh_preferred".to_string(),
            mirror_preset_override: None,
            bindings,
            cluster_spec: None,
        });
    }

    Err((
        cmd_id,
        CommandError {
            code: ErrorCode::InvalidParams,
            message: "缺少远程部署方案 JSON 或方案参数".to_string(),
            hint: "请通过 --plan-json / --plan-file 传入 RemotePlanProfileDto，或指定 --profile/--target-id。".to_string(),
            retryable: false,
        },
    ))
}

fn build_command_request(command: Commands) -> Result<CommandRequest, (&'static str, CommandError)> {
    let req = match command {
        Commands::Owner { .. } => unreachable!(),
        Commands::Doctor => CommandRequest::HwDoctor,
        Commands::Fade { request_json } => {
            let parsed: CommandRequest = serde_json::from_str(&request_json).unwrap_or_else(|e| {
                eprintln!("Invalid FADE CommandRequest JSON: {e}");
                std::process::exit(2);
            });
            if !parsed.command_id().starts_with("fade.") {
                eprintln!("`wpmmcc-dev fade` only accepts `fade.*` commands");
                std::process::exit(2);
            }
            parsed
        }
        Commands::MirrorTest { preset } => CommandRequest::MirrorRace { preset },
        Commands::MirrorPreset { action } => match action {
            MirrorPresetSub::Get => CommandRequest::MirrorPresetGet,
            MirrorPresetSub::Set { preset } => CommandRequest::MirrorPresetSet { preset },
        },
        Commands::Settings { action } => match action {
            SettingsSub::ProjectsDirGet => CommandRequest::SettingsProjectsDirGet,
            SettingsSub::ProjectsDirSet { dir } => CommandRequest::SettingsProjectsDirSet { dir },
        },
        Commands::MirrorRoute { probe } => CommandRequest::MirrorRouteStatus { probe },
        Commands::MirrorResolve {
            kind,
            query,
            version,
            preset,
            target_os,
            arch,
            cuda,
        } => CommandRequest::MirrorResolve {
            kind,
            query,
            version,
            preset,
            target_os,
            target_arch: arch,
            cuda,
        },
        Commands::MirrorCompat {
            check_remote,
            target_tool,
            target_version,
            preset,
        } => CommandRequest::MirrorCompatCheck {
            check_remote,
            target_tool,
            target_version,
            preset,
        },
        Commands::Agents { action } => match action {
            AgentSub::Scan => CommandRequest::AgentScan,
            AgentSub::Preview {
                agent_id,
                scope,
                uninstall,
            } => CommandRequest::AdapterPreview {
                agent_id,
                scope,
                uninstall,
            },
            AgentSub::Install { agent_id, scope } => {
                CommandRequest::AgentInstall { agent_id, scope }
            }
            AgentSub::Uninstall { agent_id, scope } => {
                CommandRequest::AgentUninstall { agent_id, scope }
            }
            AgentSub::Runs { limit, status } => CommandRequest::AgentRunList {
                limit,
                status: status.map(Into::into),
            },
        },
        Commands::Operation { action } => match action {
            OperationSub::Get { operation_id } => CommandRequest::ManageOperation {
                action: "get".into(),
                operation_id,
                wait_ms: None,
            },
            OperationSub::Wait {
                operation_id,
                wait_ms,
            } => CommandRequest::ManageOperation {
                action: "wait".into(),
                operation_id,
                wait_ms: Some(wait_ms.min(45_000)),
            },
            OperationSub::Cancel { operation_id } => CommandRequest::ManageOperation {
                action: "cancel".into(),
                operation_id,
                wait_ms: None,
            },
        },
        Commands::Init(args) => {
            if args.archetype.is_some()
                || !args.capabilities.is_empty()
                || args.scan_dir.is_some()
                || args.runtime_preference.is_some()
                || args.no_compose
            {
                CommandRequest::ProjectSmartInit {
                    dir: args.dir,
                    input: ContainerSynthesisInput {
                        project_name: args.name,
                        profile: args.project_type.into(),
                        archetype: args.archetype,
                        capabilities: args.capabilities,
                        scan_dir: args.scan_dir,
                        runtime_preference: args.runtime_preference,
                        include_compose: if args.no_compose { Some(false) } else { None },
                    },
                    overwrite: args.overwrite,
                }
            } else {
                CommandRequest::ProjectInit {
                    dir: args.dir,
                    name: args.name,
                    profile: args.project_type.into(),
                    overwrite: args.overwrite,
                }
            }
        }
        Commands::Brief {
            include_standards,
            include_open_issues,
            include_associated_resources,
            summary: _,
        } => CommandRequest::BriefGet {
            include_standards,
            include_open_issues,
            include_associated_resources,
        },
        Commands::Spec { action } => match action {
            SpecSub::Get => CommandRequest::SpecGet,
            SpecSub::Propose {
                title,
                summary,
                criteria,
            } => CommandRequest::SpecPropose {
                title,
                summary_plain: summary,
                acceptance_criteria: criteria,
            },
            SpecSub::Freeze => CommandRequest::SpecFreeze,
        },
        Commands::Board { action } => match action {
            BoardSub::List => CommandRequest::BoardList,
            BoardSub::Upsert {
                card_id,
                title,
                column,
                note,
                expected_revision,
                claimed_by,
            } => CommandRequest::BoardUpsert {
                card_id,
                title,
                column: column.into(),
                note,
                expected_revision,
                claimed_by,
            },
            BoardSub::Complete {
                card_id,
                force,
                expected_revision,
            } => CommandRequest::BoardComplete {
                card_id,
                force,
                expected_revision,
            },
            BoardSub::Checklist {
                card_id,
                step,
                passed,
                expected_revision,
            } => CommandRequest::BoardChecklistToggle {
                card_id,
                step,
                passed,
                expected_revision,
            },
            BoardSub::Sync {
                provider,
                api_base,
                repo,
                token,
                direction,
            } => CommandRequest::BoardSyncExternal {
                provider,
                api_base,
                repo_or_workspace: repo,
                token,
                direction,
            },
            BoardSub::ReleaseLease { id } => CommandRequest::BoardReleaseLease { card_id: id },
        },
        Commands::Decision { action } => match action {
            DecisionSub::List => CommandRequest::DecisionList,
            DecisionSub::Create {
                question,
                context,
                options,
            } => CommandRequest::DecisionCreate {
                question_plain: question,
                context_plain: context,
                options: options
                    .into_iter()
                    .enumerate()
                    .map(|(i, label)| DecisionOption {
                        id: format!("opt_{}", i + 1),
                        label,
                        tradeoff: None,
                    })
                    .collect(),
            },
            DecisionSub::Resolve { id, option_id } => CommandRequest::DecisionResolve {
                decision_id: id,
                option_id,
            },
        },
        Commands::Issue { action } => match action {
            IssueSub::List { status } => CommandRequest::IssueList {
                status: status.map(Into::into),
            },
            IssueSub::Create {
                title,
                description,
                target_id,
                target_inputs,
                page_url,
                expected_behavior,
                repro_steps,
                source_card_id,
                source_step,
                fix_baseline_commit,
            } => CommandRequest::IssueCreate {
                title,
                description,
                target_id,
                target_inputs: parse_kv_params(&target_inputs),
                page_url,
                expected_behavior,
                repro_steps,
                source_card_id,
                source_step,
                fix_baseline_commit,
            },
            IssueSub::Claim { id, agent_id } => CommandRequest::IssueClaim {
                issue_id: id,
                agent_id,
            },
            IssueSub::Resolve {
                id,
                summary,
                knowledge,
                agent_id,
            } => CommandRequest::IssueResolve {
                issue_id: id,
                fix_summary_plain: summary,
                knowledge_note: knowledge,
                agent_id,
            },
            IssueSub::Verify { id, approved } => CommandRequest::IssueVerify {
                issue_id: id,
                approved,
            },
        },
        Commands::Test { action } => match action {
            TestSub::Submit {
                card_id,
                summary,
                steps,
                expected_revision,
            } => CommandRequest::TestSubmit {
                card_id,
                summary_plain: summary,
                checklist: steps
                    .into_iter()
                    .enumerate()
                    .map(|(i, action)| ChecklistItem {
                        step: (i + 1) as u32,
                        action,
                        expected: "确认符合预期".to_string(),
                        passed: false,
                    })
                    .collect(),
                expected_revision,
            },
            TestSub::Run { target, params } => CommandRequest::TestRun {
                target_id: target,
                inputs: parse_kv_params(&params),
            },
        },
        Commands::Asset { action } => match action {
            AssetSub::Upsert {
                asset_type,
                id,
                title,
                content,
                expected_sha256,
            } => CommandRequest::AssetUpsert {
                asset_type: asset_type.into(),
                id,
                title,
                content,
                expected_sha256,
            },
        },
        Commands::Checkpoint { action } => match action {
            CheckpointSub::Status => CommandRequest::VcsCheckpointStatus,
            CheckpointSub::Create { note } => CommandRequest::VcsCheckpointCreate { note },
            CheckpointSub::RestorePreview { id } => {
                CommandRequest::CheckpointRestorePreview { checkpoint_id: id }
            }
            CheckpointSub::Restore { id } => {
                CommandRequest::VcsCheckpointRestore { checkpoint_id: id }
            }
        },
        Commands::Env { action } => match action {
            EnvSub::Status { service } => CommandRequest::EnvControl {
                target_service: service,
                action: EnvAction::Status,
                command: None,
            },
            EnvSub::Prepare { service } => CommandRequest::EnvControl {
                target_service: service,
                action: EnvAction::Prepare,
                command: None,
            },
            EnvSub::Up { service } => CommandRequest::EnvControl {
                target_service: service,
                action: EnvAction::Up,
                command: None,
            },
            EnvSub::Down { service } => CommandRequest::EnvControl {
                target_service: service,
                action: EnvAction::Down,
                command: None,
            },
            EnvSub::Exec { service, cmd } => CommandRequest::EnvControl {
                target_service: service,
                action: EnvAction::Exec,
                command: Some(cmd),
            },
            EnvSub::Logs { service } => CommandRequest::EnvControl {
                target_service: service,
                action: EnvAction::Logs,
                command: None,
            },
            EnvSub::Running => CommandRequest::RunningServicesList,
            EnvSub::StopAll => CommandRequest::RunningServicesStopAll,
            EnvSub::Contrast {
                left_id,
                left_status,
                left_label,
                left_preview,
                left_images,
                left_notes,
                right_id,
                right_status,
                right_label,
                right_preview,
                right_images,
                right_notes,
                task_label,
            } => CommandRequest::EnvContrastBuild {
                left: wpmmcc_protocol::EnvContrastSideInput {
                    env_id: left_id,
                    label: left_label,
                    status: left_status,
                    preview_url: left_preview,
                    image_refs: left_images,
                    notes_excerpt: left_notes,
                },
                right: wpmmcc_protocol::EnvContrastSideInput {
                    env_id: right_id,
                    label: right_label,
                    status: right_status,
                    preview_url: right_preview,
                    image_refs: right_images,
                    notes_excerpt: right_notes,
                },
                task_label,
            },
            EnvSub::ManagedBind {
                env_project_id,
                project_id,
                worktree_id,
                canonical_root_path,
                compose_project_name,
                lease_namespace,
            } => CommandRequest::EnvManagedBind {
                env_project_id,
                project_id,
                worktree_id,
                canonical_root_path,
                compose_project_name,
                lease_namespace,
            },
            EnvSub::ManagedUnbind {
                env_project_id,
                require_stopped,
                retain_running,
                delete_volumes,
            } => CommandRequest::EnvManagedUnbind {
                env_project_id,
                require_stopped,
                retain_running,
                delete_volumes,
            },
        },
        Commands::Release { action } => match action {
            ReleaseSub::Preflight => CommandRequest::ReleasePreflight,
            ReleaseSub::Prepare { version, strict } => {
                CommandRequest::ReleasePrepare { version, strict }
            }
            ReleaseSub::Export { version, strict } => {
                CommandRequest::ReleaseExport { version, strict }
            }
            ReleaseSub::History => CommandRequest::DeployHistoryList,
            ReleaseSub::Manifest => CommandRequest::ReleaseExportManifest,
        },
        Commands::Projects { action } => match action {
            ProjectsSub::List => CommandRequest::ProjectList,
            ProjectsSub::Reindex => CommandRequest::ProjectReindex,
            ProjectsSub::Search { query } => CommandRequest::ProjectSearch { query },
            ProjectsSub::Delete {
                project_id,
                purge_files,
                delete_volumes,
            } => CommandRequest::ProjectDelete {
                project_id,
                purge_files,
                delete_volumes,
            },
            ProjectsSub::Trust {
                project_id,
                trusted,
                release_quarantine,
            } => CommandRequest::ProjectSetExecTrusted {
                project_id,
                trusted,
                release_quarantine,
            },
            ProjectsSub::GitRemoteGet { name } => CommandRequest::ProjectGitRemoteGet { name },
            ProjectsSub::GitRemoteSet { url, name } => {
                CommandRequest::ProjectGitRemoteSet { url, name }
            }
            ProjectsSub::GitIdentityGet => CommandRequest::ProjectGitIdentityGet,
            ProjectsSub::GitIdentitySet {
                user_name,
                user_email,
            } => CommandRequest::ProjectGitIdentitySet {
                user_name,
                user_email,
            },
            ProjectsSub::OrphanVolumes => CommandRequest::ProjectOrphanVolumesList,
            ProjectsSub::OrphanVolumeClear { tombstone_id } => {
                CommandRequest::ProjectOrphanVolumeClear { tombstone_id }
            },
            ProjectsSub::Resources => CommandRequest::ProjectResourcesList,
        },
        Commands::Associated { action } => match action {
            AssociatedSub::List => CommandRequest::ProjectResourcesList,
        },
        Commands::Change { action } => match action {
            ChangeSub::List => CommandRequest::ChangeDeltaList,
            ChangeSub::Create {
                title,
                summary,
                impacted,
            } => CommandRequest::ChangeDeltaCreate {
                title,
                summary_plain: summary,
                impacted_specs: impacted,
            },
        },
        Commands::Secret { action } => match action {
            SecretSub::List { env_profile } => CommandRequest::SecretListKeys { env_profile },
            SecretSub::Set {
                key,
                value,
                env_profile,
            } => CommandRequest::SecretSet {
                key,
                value,
                env_profile,
            },
        },
        Commands::Template { action } => match action {
            TemplateSub::Pack {
                output,
                id,
                name,
                version,
                description,
                clean_skeleton,
                include_docs_config,
                include_task_data,
                managed_paths,
                migrations_file,
                primary_category,
                category,
            } => {
                let migrations = match migrations_file.as_deref() {
                    Some(path) => Some(load_migrations_file(path).map_err(|e| ("template.pack", e))?),
                    None => None,
                };
                CommandRequest::TemplatePack {
                    output_path: output,
                    template_id: id,
                    name,
                    version,
                    description,
                    clean_skeleton,
                    content: if include_docs_config.is_some() || include_task_data.is_some() {
                        Some(wpmmcc_protocol::TemplatePackContent {
                            include_docs_config: include_docs_config.unwrap_or(true),
                            include_task_data: include_task_data.unwrap_or(false),
                        })
                    } else {
                        None
                    },
                    extra_managed_paths: managed_paths,
                    migrations,
                    primary_category,
                    category,
                    wizard_fields: vec![],
                }
            }
            TemplateSub::Publish {
                file,
                validation_bundle,
                target_template_id,
                slug,
                name,
                version,
                description,
                primary_category,
                category,
                visibility,
                changelog,
                tags,
                license,
                upstream_url,
                org_id,
                api_base_url,
            } => CommandRequest::TemplateCloudPublish {
                api_base_url,
                template_path: file,
                validation_bundle_path: validation_bundle,
                target_template_id,
                slug,
                name,
                version,
                description,
                primary_category,
                category,
                visibility,
                changelog,
                tags,
                license,
                upstream_url,
                org_id,
            },
            TemplateSub::Preview { file } => CommandRequest::TemplatePreview { template_path: file },
            TemplateSub::Import {
                file,
                dir,
                name,
                overwrite,
                allow_unsigned,
                answers,
            } => CommandRequest::TemplateImport {
                template_path: file,
                dest_dir: dir,
                project_name: name,
                overwrite,
                allow_unsigned,
                wizard_answers: parse_kv_params(&answers),
            },
            TemplateSub::Upgrade {
                file,
                accept_conflicts,
                accept_new_paths,
                accept_delete_paths,
                accept_renames,
                answers,
            } => {
                if accept_delete_paths.is_empty() && accept_renames.is_empty() {
                    CommandRequest::TemplateUpgrade {
                        template_path: file,
                        accept_conflicts,
                        accept_new_managed_paths: accept_new_paths,
                        wizard_answers: parse_kv_params(&answers),
                    }
                } else {
                    CommandRequest::TemplateUpgradeWithMigrations {
                        template_path: file,
                        accept_conflicts,
                        accept_new_managed_paths: accept_new_paths,
                        accept_delete_paths,
                        accept_renames,
                        wizard_answers: parse_kv_params(&answers),
                        allow_signer_change: false,
                    }
                }
            }
            TemplateSub::Adopt {
                file,
                accept_conflicts,
                answers,
            } => CommandRequest::TemplateAdopt {
                template_path: file,
                accept_conflicts,
                wizard_answers: parse_kv_params(&answers),
            },
            TemplateSub::Validate {
                file,
                level,
                answers,
                bundle_out: _,
            } => CommandRequest::TemplateValidate {
                template_path: file,
                level,
                wizard_answers: parse_kv_params(&answers),
            },
            TemplateSub::TrustReset { registry_url } => {
                CommandRequest::TemplateTrustReset { registry_url }
            }
            TemplateSub::OfficialList => CommandRequest::TemplateCatalogOfficial,
            TemplateSub::OfficialUse {
                id,
                dir,
                name,
                overwrite,
            } => CommandRequest::TemplateInstantiateOfficial {
                template_id: id,
                dest_dir: dir,
                project_name: name,
                overwrite,
            },
            TemplateSub::DemoRun { id } => CommandRequest::TemplateDemoRun { template_id: id },
            TemplateSub::DemoList => CommandRequest::TemplateDemoList,
            TemplateSub::DemoStop {
                demo_run_id,
                purge,
            } => CommandRequest::TemplateDemoStop {
                demo_run_id,
                purge,
            },
            TemplateSub::DemoPromote {
                demo_run_id,
                dir,
                name,
                overwrite,
            } => CommandRequest::TemplateDemoPromote {
                demo_run_id,
                dest_dir: dir,
                project_name: name,
                overwrite,
            },
            TemplateSub::SmartConfigure {
                name,
                project_type,
                archetype,
                capabilities,
                scan_dir,
                runtime_preference,
                no_compose,
                overwrite,
            } => CommandRequest::TemplateSmartConfigure {
                input: ContainerSynthesisInput {
                    project_name: name,
                    profile: project_type.into(),
                    archetype,
                    capabilities,
                    scan_dir,
                    runtime_preference,
                    include_compose: if no_compose { Some(false) } else { None },
                },
                overwrite,
            },
        },
        Commands::Github { action } => match action {
            GithubSub::SoftScan {
                repo_url,
                branch,
                base_dir,
                local_path,
                dest_dir,
                ensure_governance,
                project_name,
                project_profile,
            } => CommandRequest::GithubSoftScan {
                repo_url,
                branch,
                base_dir,
                local_path,
                dest_dir,
                ensure_governance,
                project_name: Some(project_name),
                project_profile: project_profile.map(Into::into),
                expected_commit_sha: None,
            },
        },
        Commands::Runtime { action } => match action {
            RuntimeSub::List => CommandRequest::RuntimeCatalogList,
            RuntimeSub::Install {
                tool,
                preset,
                version,
                url,
                sha256,
                offline_file,
            } => CommandRequest::RuntimeInstall {
                tool_id: tool,
                preset,
                source_url: url,
                expected_sha256: sha256,
                offline_archive: offline_file,
                version,
            },
        },
        Commands::Container { action } => match action {
            ContainerSub::Presets => CommandRequest::ContainerPresetsList,
            ContainerSub::List { server_id, project_id } => CommandRequest::ContainerList {
                server_id,
                project_id,
                query: None,
                status: None,
                app_id: None,
            },
            ContainerSub::Create { name, target, server_id, preset, binding, git_url, project_id, env_stage, compose_yaml } => CommandRequest::ContainerCreate {
                name,
                target_kind: target,
                server_id,
                base_preset: preset,
                binding_kind: binding,
                git_url,
                project_id,
                project_dir: None,
                env_stage,
                host_port: None,
                container_port: None,
                compose_yaml,
            },
            ContainerSub::Action { id, op } => CommandRequest::ContainerAction {
                container_id: id,
                action: op,
                project_id: None,
                env_stage: None,
                tunnel_domain: None,
            },
            ContainerSub::Capabilities => CommandRequest::ContainerCapabilitiesList,
            ContainerSub::ImagesList => CommandRequest::ContainerImagesList,
            ContainerSub::ImagesPrune { execute } => {
                CommandRequest::ContainerImagesPrune { execute }
            }
            ContainerSub::Synthesize {
                name,
                project_type,
                archetype,
                capabilities,
                scan_dir,
                runtime_preference,
                no_compose,
            } => CommandRequest::ContainerRulesSynthesize {
                input: ContainerSynthesisInput {
                    project_name: name,
                    profile: project_type.into(),
                    archetype,
                    capabilities,
                    scan_dir,
                    runtime_preference,
                    include_compose: if no_compose { Some(false) } else { None },
                },
            },
        },
        Commands::Hw { action } => match action {
            HwSub::SetupCheck { probe_mirrors } => CommandRequest::HwSetupCheck { probe_mirrors },
            HwSub::MigrateStorage { target_dir } => CommandRequest::HwMigrateStorage { target_dir },
            HwSub::WslAssist { execute } => CommandRequest::HwWslAssist { execute },
            HwSub::DockerAssist {
                execute,
                action,
                preset,
                memory_mb,
                cpus,
            } => CommandRequest::HwDockerAssist {
                execute,
                action,
                preset,
                memory_mb,
                cpus,
            },
            HwSub::Profile => CommandRequest::HostProfileGet,
            HwSub::FitPolicyGet => CommandRequest::HostFitPolicyGet,
            HwSub::FitPolicySet {
                max_concurrent_stacks,
                heavy_start_parallel,
                memory_reserve_mib,
                strict_mode,
                auto_hibernate_idle,
                reset_to_recommended,
            } => CommandRequest::HostFitPolicySet {
                overrides: wpmmcc_protocol::FitPolicyOverridesDto {
                    max_concurrent_stacks,
                    heavy_start_parallel,
                    memory_reserve_mib,
                    strict_mode,
                    auto_hibernate_idle,
                },
                reset_to_recommended,
            },
            HwSub::FitEvaluate {
                intent,
                requires_docker,
                min_ram_mb,
                force,
            } => {
                let intent = match intent.as_str() {
                    "demo_run" => wpmmcc_protocol::FitIntent::DemoRun,
                    "template_instantiate" => wpmmcc_protocol::FitIntent::TemplateInstantiate,
                    "skill_import" => wpmmcc_protocol::FitIntent::SkillImport,
                    "agent_install" => wpmmcc_protocol::FitIntent::AgentInstall,
                    "browse" => wpmmcc_protocol::FitIntent::Browse,
                    _ => wpmmcc_protocol::FitIntent::EnvUp,
                };
                CommandRequest::HostFitEvaluate {
                    intent,
                    requirements: wpmmcc_protocol::FitRequirementDto {
                        requires_docker,
                        min_ram_mb,
                        os: None,
                        arch: None,
                        requires_agents: vec![],
                    },
                    force,
                }
            }
            HwSub::SerialList => CommandRequest::HardwareSerialList,
            HwSub::SerialRead { port, max_lines } => CommandRequest::HardwareSerialRead {
                port,
                max_lines: Some(max_lines),
            },
        },
        Commands::Skill { action } => match action {
            SkillSub::Search { query, category_id, kind, api_url, force_sync, page, page_size } => CommandRequest::SkillCatalogSearch {
                query,
                category_id,
                kind,
                api_base_url: api_url,
                force_sync: Some(force_sync),
                page: Some(page),
                page_size: Some(page_size),
            },
            SkillSub::VerifyMount { skill_id, agents, target_project_dir } => CommandRequest::SkillVerifyAndMount {
                skill_id,
                target_agents: agents,
                inline_content_override: None,
                project_dir_override: target_project_dir,
            },
            SkillSub::Upgrade {
                skill_id,
                agents,
                target_project_dir,
                scope,
            } => CommandRequest::SkillUpgrade {
                skill_id,
                target_agents: agents,
                inline_content_override: None,
                project_dir_override: target_project_dir,
                scope,
            },
            SkillSub::Uninstall {
                extension_id_or_slug,
                agents,
                target_project_dir,
                scope,
            } => CommandRequest::SkillUninstall {
                extension_id_or_slug,
                target_agents: agents,
                project_dir_override: target_project_dir,
                scope,
            },
            SkillSub::Catalog => CommandRequest::SkillCatalog,
            SkillSub::Import {
                skill_id,
                scope,
                project_dir,
                force,
            } => CommandRequest::SkillImport {
                skill_id,
                scope,
                project_dir: project_dir
                    .map(|path| {
                        path.into_os_string().into_string().map_err(|_| {
                            (
                                "skill.import",
                                CommandError {
                                    code: ErrorCode::ValidationFailed,
                                    message: "--project-dir must be valid UTF-8".to_string(),
                                    hint: "Specify a UTF-8 project path.".to_string(),
                                    retryable: false,
                                },
                            )
                        })
                    })
                    .transpose()?,
                force,
            },
        },
        Commands::Diagnostics { action } => match action {
            DiagnosticsSub::Export { output } => {
                CommandRequest::DiagnosticsExport { output_path: output }
            }
        },
        Commands::Registry { action } => match action {
            RegistrySub::Refresh { url, pubkey } => CommandRequest::RegistryRefresh {
                url,
                public_key_b64: pubkey,
            },
            RegistrySub::Sync { api_url, force } => CommandRequest::RegistrySyncOfficial {
                api_base_url: api_url,
                force,
            },
            RegistrySub::SignBundle { .. } => unreachable!("handled before owner dispatch"),
        },
        Commands::Worktree { action } => match action {
            WorktreeSub::List => CommandRequest::WorktreeList,
            WorktreeSub::Create { card_id, branch } => CommandRequest::WorktreeCreate {
                card_id,
                branch_name: branch,
            },
            WorktreeSub::Remove { card_id, force } => {
                CommandRequest::WorktreeRemove { card_id, force }
            }
        },
        Commands::Cloud { action } => match action {
            CloudSub::Status => CommandRequest::CloudSessionStatus,
            CloudSub::Login {
                api_url,
                email,
                token,
            } => CommandRequest::CloudLogin {
                api_base_url: api_url,
                email,
                access_token: token,
            },
            CloudSub::ExchangeCode {
                api_url,
                code,
                code_verifier,
                device_name,
                allow_custom_api_url,
            } => CommandRequest::CloudAuthExchangeCode {
                api_base_url: api_url,
                code,
                code_verifier,
                device_name,
                allow_custom_api_url,
            },
            CloudSub::Logout => CommandRequest::CloudLogout,
            CloudSub::Templates {
                api_base_url,
                project_type,
                primary_category,
                category,
                source,
                limit,
                cursor,
            } => CommandRequest::CloudTemplatesList {
                api_base_url,
                profile: project_type,
                primary_category,
                category,
                source,
                query: None,
                tag: None,
                limit,
                cursor,
            },
            CloudSub::PreviewTemplate {
                api_base_url,
                template_id,
            } => CommandRequest::CloudTemplatePreview {
                api_base_url,
                template_id,
            },
            CloudSub::InstallTemplate {
                api_base_url,
                template_id,
                dest,
                name,
                overwrite,
                answers,
            } => CommandRequest::CloudTemplateInstall {
                api_base_url,
                template_id,
                dest_dir: dest,
                project_name: name,
                overwrite,
                wizard_answers: parse_kv_params(&answers),
            },
            CloudSub::SharedProjects => CommandRequest::CloudSharedProjectsList,
            CloudSub::Invitations => CommandRequest::CloudInvitationList,
            CloudSub::InvitationRespond {
                invitation_id,
                accept,
            } => CommandRequest::CloudInvitationRespond {
                invitation_id,
                accept,
            },
            CloudSub::Invite {
                shared_project_id,
                email,
                role,
            } => CommandRequest::CloudSharedProjectInvite {
                shared_project_id,
                email,
                role,
            },
        },
        Commands::P2p { action } => match action {
            P2pSub::Identity => CommandRequest::P2pIdentity,
            P2pSub::EnvCheck => CommandRequest::P2pEnvCheck,
            P2pSub::Pack {
                output,
                base_manifest,
                use_baseline,
                full,
            } => CommandRequest::P2pSyncPack {
                output_path: output,
                base_manifest_path: base_manifest,
                use_baseline: if full {
                    Some(false)
                } else if use_baseline {
                    Some(true)
                } else {
                    None
                },
            },
            P2pSub::Apply { bundle } => CommandRequest::P2pSyncApply {
                bundle_path: bundle,
            },
            P2pSub::Diff { bundle } => CommandRequest::P2pSyncDiff {
                bundle_path: bundle,
            },
            P2pSub::AssistPropose {
                peer,
                tier,
                summary,
                cmd,
            } => CommandRequest::P2pAssistPropose {
                peer_node_id: peer,
                tier: tier.into(),
                summary_plain: summary,
                proposed_command: cmd,
            },
            P2pSub::AssistApprove { id, approved } => CommandRequest::P2pAssistApprove {
                request_id: id,
                approved,
            },
            P2pSub::Push {
                shared_project_id,
                relay_url,
                transfer_id,
                e2ee_key,
                full,
            } => CommandRequest::P2pNetPush {
                shared_project_id,
                relay_url,
                transfer_id,
                e2ee_key,
                force_full: full,
            },
            P2pSub::Pull {
                shared_project_id,
                relay_url,
                transfer_id,
                total_chunks,
                expected_blake3,
                apply,
                e2ee_key,
                direct_addr,
            } => CommandRequest::P2pNetPull {
                shared_project_id,
                relay_url,
                transfer_id,
                total_chunks,
                expected_blake3,
                apply_now: apply,
                e2ee_key,
                direct_addr,
            },
            P2pSub::SyncInbox {
                shared_project_id,
                relay_url,
            } => CommandRequest::P2pSyncInbox {
                shared_project_id,
                relay_url,
            },
        },
        Commands::Audit { action } => match action {
            AuditSub::List { limit } => CommandRequest::AuditLogList { limit },
        },
        Commands::Schemas { action } => match action {
            SchemasSub::Export => CommandRequest::SchemasExport,
        },
        Commands::Server { action } => match action {
            ServerSub::List => CommandRequest::ServerList,
            ServerSub::Upsert { id, name, host, port, user, auth_mode, runtime } => CommandRequest::ServerUpsert {
                server_id: id,
                name,
                host,
                port,
                ssh_user: user,
                auth_mode,
                credential_ref: None,
                runtime_kind: runtime,
                workspace_dir: None,
                host_key_sha256: None,
                ssh_password: None,
                ssh_privkey: None,
            },
            ServerSub::Probe { id } => CommandRequest::ServerProbe { server_id: id },
            ServerSub::Remove { id, force } => CommandRequest::ServerRemove { server_id: id, force },
        },
        Commands::Oss { action } => match action {
            OssSub::Search { query, category, delivery_form, api_url, force_sync, page, page_size } => CommandRequest::OssCatalogSearch { query, category, delivery_form, api_base_url: api_url, force_sync: Some(force_sync), page: Some(page), page_size: Some(page_size) },
            OssSub::Probe { target } => CommandRequest::OssRepoProbe { git_url_or_path: target },
            OssSub::Install { name, git_url, container_id, auto_create_container, preset, agent, delegate_agent } => CommandRequest::OssRepoInstall {
                repo_name: name,
                git_url,
                container_id,
                auto_create_container,
                target_kind: Some("local".into()),
                server_id: None,
                base_preset: preset,
                fallback_agent_id: agent,
                force_agent_assist: Some(delegate_agent),
            },
            OssSub::Tasks => CommandRequest::TemplateTaskList,
            OssSub::TaskExecute { task_id, simulate_quota_failover } => CommandRequest::TemplateTaskExecute {
                task_id,
                simulate_quota_failover: Some(simulate_quota_failover),
            },
        },
        Commands::ProjectTemplate { action } => match action {
            ProjectTemplateSub::Export { dir, output, name, version, include_docs, include_tasks } => CommandRequest::ProjectTemplateExport {
                target_project_dir: dir,
                output_path: output,
                template_name: name,
                version,
                include_docs_and_specs: include_docs,
                include_task_and_board_config: include_tasks,
                description: None,
            },
            ProjectTemplateSub::Restore { archive, dest, name } => CommandRequest::ProjectTemplateRestore {
                archive_path: archive,
                dest_dir: dest,
                new_project_name: name,
            },
        },
        Commands::Ade { action } => match action {
            AdeSub::List { project_id, scope_kind, target_id } => CommandRequest::AdeTaskList {
                filter_project_id: project_id,
                filter_scope_kind: scope_kind,
                filter_target_id: target_id,
            },
            AdeSub::Assign {
                scope_kind,
                dir,
                app_id,
                deployment_id,
                container_id,
                env_stage,
                lifecycle_mode,
                kind,
                item_id,
                title,
                agent,
                rules,
                follow_up,
            } => CommandRequest::AdeTaskAssign {
                scope_kind,
                target_project_dir: dir,
                app_id,
                deployment_id,
                lifecycle_mode,
                item_kind: kind,
                item_id,
                title,
                assigned_agent_id: agent,
                container_id,
                env_stage: env_stage.or_else(|| Some("dev".into())),
                execution_rules: rules,
                status: None,
                follow_up_message: follow_up,
            },
            AdeSub::Execute { assignment_id, simulate_quota_failover, skill } => CommandRequest::AdeTaskExecute {
                assignment_id,
                simulate_quota_failover: Some(simulate_quota_failover),
                bound_skill_ids: if skill.is_empty() { None } else { Some(skill) },
            },
            AdeSub::Review { assignment_id, decision, note, comment_file, comment_line, comment_text } => {
                let mut line_comments = Vec::new();
                if let (Some(f), Some(t)) = (comment_file, comment_text) {
                    line_comments.push(wpmmcc_protocol::AdeDiffLineComment {
                        file_path: f,
                        line_number: comment_line,
                        comment: t,
                        author: "cli-reviewer".into(),
                        created_at: String::new(),
                    });
                }
                CommandRequest::AdeTaskReview {
                    assignment_id,
                    decision,
                    reviewer_note: note,
                    line_comments,
                }
            }
            AdeSub::Claim {
                assignment_id,
                agent_id,
                note,
            } => CommandRequest::AdeTaskClaim {
                assignment_id,
                agent_id,
                note,
            },
            AdeSub::Progress {
                assignment_id,
                note,
                pct,
            } => CommandRequest::AdeTaskProgress {
                assignment_id,
                progress_note: note,
                progress_pct: pct,
            },
            AdeSub::Submit {
                assignment_id,
                summary,
                changed_files,
                worktree_path,
            } => CommandRequest::AdeTaskSubmit {
                assignment_id,
                summary,
                changed_files,
                worktree_path,
            },
        },
        Commands::Vault { action } => match action {
            VaultSub::Status => CommandRequest::VaultStatus,
            VaultSub::Lock => CommandRequest::VaultLock,
            VaultSub::Unlock {
                passphrase,
                idle_lock_secs,
            } => {
                let pw = resolve_cli_vault_passphrase(
                    passphrase.as_deref(),
                    "Enter vault passphrase: ",
                    "vault.unlock",
                )?;
                CommandRequest::VaultUnlock {
                    passphrase: pw,
                    idle_lock_secs,
                }
            }
            VaultSub::SetMasterPassword {
                current_passphrase,
                new_passphrase,
                idle_lock_secs,
            } => {
                let new_pw = resolve_cli_vault_passphrase(
                    new_passphrase.as_deref(),
                    "Enter new vault master passphrase: ",
                    "vault.set_master_password",
                )?;
                CommandRequest::VaultSetMasterPassword {
                    current_passphrase,
                    new_passphrase: new_pw,
                    idle_lock_secs,
                }
            }
        },
        Commands::TaskAgentLaunch {
            task_id,
            assignment_id,
            agent_id,
            worktree_path,
            prompt,
            bound_skill_ids,
        } => CommandRequest::TaskAgentLaunch {
            task_id,
            assignment_id,
            agent_id,
            worktree_path,
            prompt,
            bound_skill_ids,
        },
        Commands::DeployRecipeSubmit {
            task_id,
            worktree_path,
            compose_file,
            summary,
        } => {
            let compose_yaml = if let Some(p) = compose_file {
                Some(std::fs::read_to_string(&p).map_err(|e| {
                    (
                        "deploy.recipe_submit",
                        CommandError {
                            code: ErrorCode::InvalidParams,
                            message: format!("读取 Compose 文件 `{}` 失败: {e}", p.display()),
                            hint: "请检查文件路径与权限。".to_string(),
                            retryable: false,
                        },
                    )
                })?)
            } else {
                None
            };
            CommandRequest::DeployRecipeSubmit {
                task_id,
                worktree_path,
                compose_yaml,
                dockerfile: None,
                run_json: None,
                summary,
            }
        }
        Commands::DataConnections { workspace_id } => {
            CommandRequest::DataConnectionList { workspace_id }
        }
        Commands::DataConnection { action } => match action {
            DataConnectionSub::List { workspace_id } => {
                CommandRequest::DataConnectionList { workspace_id }
            }
            DataConnectionSub::Connect {
                workspace_id,
                platform_id,
                app_name,
                transport_kind,
                auth_mode,
                endpoint_url,
                token_or_secret,
                oauth_code,
                oauth_state,
                oauth_code_verifier,
                target_host_id,
                container_image,
                org_connection_id,
                granted_scopes,
            } => CommandRequest::DataConnectionConnect {
                req: DataConnectionConnectReq {
                    workspace_id,
                    platform_id,
                    app_name,
                    transport_kind,
                    auth_mode,
                    endpoint_url,
                    token_or_secret,
                    oauth_code,
                    oauth_state,
                    oauth_code_verifier,
                    target_host_id,
                    container_image,
                    org_connection_id,
                    granted_scopes,
                },
            },
            DataConnectionSub::Grant {
                workspace_id,
                app_id,
                subject_type,
                subject_id,
                access_mode,
                allowed_tools,
            } => CommandRequest::DataConnectionGrant {
                req: DataConnectionGrantReq {
                    workspace_id,
                    app_id,
                    subject_type,
                    subject_id,
                    access_mode,
                    allowed_tools,
                },
            },
            DataConnectionSub::Invoke {
                workspace_id,
                app_id,
                tool_name,
                args_json,
            } => {
                let arguments: serde_json::Value = serde_json::from_str(&args_json).map_err(|e| {
                    (
                        "data_connection.invoke",
                        CommandError {
                            code: ErrorCode::InvalidParams,
                            message: format!("--args-json 解析失败: {e}"),
                            hint: "请传入合法 JSON 对象字符串。".to_string(),
                            retryable: false,
                        },
                    )
                })?;
                CommandRequest::DataConnectionInvoke {
                    workspace_id,
                    app_id,
                    tool_name,
                    arguments,
                }
            }
        },
        Commands::McpPlatforms {
            api_base_url,
            region,
            query,
        } => CommandRequest::McpPlatformsCatalogList {
            api_base_url,
            region,
            query,
        },
        Commands::IndustrySolutions { action } => match action {
            IndustrySolutionsSub::List {
                api_base_url,
                industry_key,
                force_sync,
            } => CommandRequest::CatalogIndustrySolutionsList {
                api_base_url,
                industry_key,
                force_sync,
            },
            IndustrySolutionsSub::Install {
                workspace_id,
                solution_id,
                target_host_id,
                target_agents,
                install_sample_workflow,
                api_base_url,
            } => CommandRequest::CatalogIndustrySolutionsInstall {
                req: IndustrySolutionInstallReq {
                    workspace_id,
                    solution_id,
                    target_host_id,
                    target_agents,
                    install_sample_workflow,
                    api_base_url,
                },
            },
        },
        Commands::SimulationMode { action } => match action {
            SimulationModeSub::Get => CommandRequest::SimulationModeGet,
            SimulationModeSub::Set {
                enabled,
                mock_service_url,
            } => CommandRequest::SimulationModeSet {
                enabled,
                mock_service_url,
            },
        },
        Commands::Workflow { action } => match action {
            WorkflowSub::List { workspace_id } => CommandRequest::WorkflowList { workspace_id },
            WorkflowSub::Get {
                workflow_id,
                workspace_id,
            } => CommandRequest::WorkflowGet {
                workflow_id,
                workspace_id,
            },
            WorkflowSub::Inspect {
                workflow_id,
                workspace_id,
            } => CommandRequest::WorkflowInspect {
                workflow_id,
                workspace_id,
            },
            WorkflowSub::Save { file, json_spec } => {
                let raw = match (file, json_spec) {
                    (Some(p), _) => std::fs::read_to_string(&p).map_err(|e| {
                        (
                            "workflow.save",
                            CommandError {
                                code: ErrorCode::InvalidParams,
                                message: format!("读取工作流文件 `{}` 失败: {e}", p.display()),
                                hint: "请检查文件路径与权限。".to_string(),
                                retryable: false,
                            },
                        )
                    })?,
                    (None, Some(s)) => s,
                    (None, None) => {
                        return Err((
                            "workflow.save",
                            CommandError {
                                code: ErrorCode::InvalidParams,
                                message: "缺少 --file 或 --json-spec 参数".to_string(),
                                hint: "请提供工作流 JSON 定义。".to_string(),
                                retryable: false,
                            },
                        ));
                    }
                };
                let workflow: WorkflowDefinition = serde_json::from_str(&raw).map_err(|e| {
                    (
                        "workflow.save",
                        CommandError {
                            code: ErrorCode::ValidationFailed,
                            message: format!("解析 WorkflowDefinition JSON 失败: {e}"),
                            hint: "请检查工作流 JSON 结构。".to_string(),
                            retryable: false,
                        },
                    )
                })?;
                CommandRequest::WorkflowSave { definition: workflow }
            }
            WorkflowSub::Delete {
                workflow_id,
                workspace_id,
            } => CommandRequest::WorkflowDelete {
                workflow_id,
                workspace_id,
            },
            WorkflowSub::Trigger {
                workflow_id,
                workspace_id,
                inputs_json,
                trigger_kind,
            } => {
                let inputs: serde_json::Value = serde_json::from_str(&inputs_json).map_err(|e| {
                    (
                        "workflow.trigger",
                        CommandError {
                            code: ErrorCode::InvalidParams,
                            message: format!("--inputs-json 解析失败: {e}"),
                            hint: "请传入合法 JSON。".to_string(),
                            retryable: false,
                        },
                    )
                })?;
                CommandRequest::WorkflowTrigger {
                    workflow_id,
                    workspace_id,
                    inputs,
                    trigger_kind,
                }
            }
            WorkflowSub::RunStatus {
                run_id,
                workspace_id,
            } => CommandRequest::WorkflowRunStatus {
                run_id,
                workspace_id,
            },
            WorkflowSub::RunCancel {
                run_id,
                workspace_id,
            } => CommandRequest::WorkflowRunCancel {
                run_id,
                workspace_id,
            },
            WorkflowSub::RunnerDeploy {
                workspace_id,
                target_host_id,
                host_port,
                runner_name,
            } => CommandRequest::WorkflowRunnerDeploy {
                req: WorkflowRunnerDeployReq {
                    workspace_id,
                    target_host_id,
                    host_port,
                    runner_name,
                },
            },
        },
        Commands::ByoModel { action } => match action {
            ByoModelSub::List { workspace_id } => CommandRequest::ByoModelConfigList { workspace_id },
            ByoModelSub::Upsert {
                workspace_id,
                config_id,
                name,
                provider_kind,
                base_url,
                model,
                api_key,
            } => CommandRequest::ByoModelConfigUpsert {
                req: ByoModelConfigUpsertReq {
                    config_id,
                    name,
                    provider_kind,
                    base_url,
                    model,
                    api_key,
                    workspace_id: Some(workspace_id),
                },
            },
        },
        Commands::Tunnel { action } => match action {
            TunnelSub::ReverseBind {
                workspace_id,
                target_host_id,
                tunnel_domain,
                local_target_url,
                remote_bind_port,
                container_id,
                project_id,
                tunnel_mode,
                enable_https,
                enabled,
            } => CommandRequest::TunnelReverseBind {
                req: TunnelReverseBindReq {
                    workspace_id,
                    target_host_id,
                    tunnel_domain,
                    local_target_url,
                    remote_bind_port,
                    container_id,
                    project_id,
                    tunnel_mode,
                    enable_https,
                    enabled,
                },
            },
            TunnelSub::CaddyDeploy {
                workspace_id,
                target_host_id,
                admin_listen_addr,
                image,
                domains,
                upstream_port,
                enable_https,
            } => CommandRequest::TunnelCaddyDeploy {
                req: TunnelCaddyDeployReq {
                    workspace_id,
                    target_host_id,
                    admin_listen_addr,
                    image,
                    domains,
                    upstream_port,
                    enable_https,
                },
            },
        },
        Commands::BackupPlan { action } => match action {
            BackupPlanSub::Upsert(args) => {
                let BackupPlanUpsertArgs {
                    plan_id,
                    workspace_id,
                    name,
                    scope,
                    target_id,
                    target_provider,
                    addressing_style,
                    endpoint,
                    bucket_or_root,
                    region,
                    prefix,
                    access_key_or_user,
                    secret_key_or_password,
                    encryption_passphrase,
                    schedule_cron,
                    retention_count,
                    encrypt,
                    enabled,
                    storage_mode,
                } = *args;
                CommandRequest::BackupPlanUpsert {
                    req: BackupPlanUpsertReq {
                        plan_id,
                        workspace_id,
                        name,
                        scope,
                        target_id,
                        project_dir: None,
                        target_provider: target_provider.into(),
                        addressing_style,
                        endpoint,
                        bucket_or_root,
                        region,
                        prefix,
                        access_key_or_user,
                        secret_key_or_password,
                        encryption_passphrase,
                        schedule_cron,
                        retention_count,
                        encrypt,
                        enabled,
                        storage_mode,
                    },
                }
            }
            BackupPlanSub::List { workspace_id } => CommandRequest::BackupPlanList { workspace_id },
            BackupPlanSub::Run {
                workspace_id,
                plan_id,
                note,
                encryption_passphrase,
            } => CommandRequest::BackupPlanRun {
                req: BackupPlanRunReq {
                    workspace_id,
                    plan_id,
                    note,
                    encryption_passphrase,
                },
            },
        },
        Commands::Git { action } => match action {
            GitSub::Operate {
                workspace_id,
                action,
                repo_id,
                repo_url,
                local_dir,
                platform,
                branch,
                target_branch,
                pr_id,
                pr_title,
                pr_description,
                worktree_card_id,
            } => CommandRequest::GitRepoOperate {
                req: GitRepoOperateReq {
                    workspace_id,
                    action,
                    repo_id,
                    repo_url,
                    local_dir,
                    platform,
                    branch,
                    target_branch,
                    pr_id,
                    pr_title,
                    pr_description,
                    worktree_card_id,
                    ..Default::default()
                },
            },
            GitSub::DeployGitea {
                workspace_id,
                target_host_id,
                container_name,
                image,
                http_port,
                ssh_port,
                root_url,
                admin_username,
            } => CommandRequest::GitOrgGiteaDeploy {
                req: GitOrgGiteaDeployReq {
                    workspace_id,
                    target_host_id,
                    container_name,
                    image,
                    http_port,
                    ssh_port,
                    root_url,
                    admin_username,
                },
            },
        },
        Commands::OrgTemplate { action } => match action {
            OrgTemplateSub::Submit {
                workspace_id,
                template_id,
                name,
                resource_kind,
                version,
                summary,
                archive_path,
                visibility_mode,
                visible_department_ids,
                visible_member_ids,
            } => CommandRequest::OrgTemplateSubmit {
                req: OrgTemplateSubmitReq {
                    workspace_id,
                    template_id,
                    name,
                    resource_kind,
                    version,
                    summary,
                    archive_path,
                    visibility_mode,
                    visible_department_ids,
                    visible_member_ids,
                },
            },
            OrgTemplateSub::Review {
                workspace_id,
                template_id,
                approved,
                review_note,
                visibility_mode,
                visible_department_ids,
                visible_member_ids,
            } => CommandRequest::OrgTemplateReview {
                req: OrgTemplateReviewReq {
                    workspace_id,
                    template_id,
                    approved,
                    review_note,
                    visibility_mode,
                    visible_department_ids,
                    visible_member_ids,
                },
                decision: Some(if approved { "approve" } else { "reject" }.to_string()),
                expected_version: None,
                expected_sha256: None,
                allow_scope_escalation: false,
            },
            OrgTemplateSub::PolicyUpdate {
                workspace_id,
                max_template_bytes,
                storage_backend,
                s3_bucket,
                s3_prefix,
            } => CommandRequest::OrgTemplatePolicyUpdate {
                workspace_id,
                policy: OrgTemplatePolicyDto {
                    max_template_bytes,
                    storage_backend,
                    s3_bucket,
                    s3_prefix,
                },
            },
        },
        Commands::KanbanSummary { workspace_id } => {
            CommandRequest::FadeTaskProjectKanbanSummary { workspace_id }
        }
        Commands::AgentTools => CommandRequest::AgentToolsProbe,
        Commands::Integrations { action } => match action {
            IntegrationsSub::Get => CommandRequest::IntegrationsGet,
            IntegrationsSub::Tunnels => CommandRequest::TunnelRouteList,
            IntegrationsSub::Backups => CommandRequest::BackupList,
            IntegrationsSub::BackupCreate { scope, dir, target, note } => CommandRequest::BackupCreate {
                scope,
                target_project_dir: dir,
                storage_target: target,
                note,
            },
            IntegrationsSub::BackupRestore { backup_id, target_dir, prefer_remote, passphrase } => CommandRequest::BackupRestore {
                backup_id,
                target_dir,
                prefer_remote_download: Some(prefer_remote),
                passphrase,
            },
            IntegrationsSub::Mock { action, port, auto_bind } => CommandRequest::MockServicesControl {
                action,
                port,
                auto_bind_integrations: Some(auto_bind),
            },
            IntegrationsSub::Verify { target } => CommandRequest::IntegrationVerify { target },
        },
        Commands::Remote { action } => match action {
            RemoteSub::Target { action } => match action {
                RemoteTargetSub::List => CommandRequest::RemoteTargetList,
                RemoteTargetSub::Upsert(args) => {
                    let args = *args;
                    let ssh_privkey = if let Some(path) =
                        args.ssh_privkey_file.as_deref().map(str::trim).filter(|s| !s.is_empty())
                    {
                        Some(std::fs::read_to_string(path).map_err(|e| {
                            (
                                "remote.target.upsert",
                                CommandError {
                                    code: ErrorCode::InvalidParams,
                                    message: format!("读取 SSH 私钥文件 `{path}` 失败: {e}"),
                                    hint: "请检查私钥文件路径和权限。".to_string(),
                                    retryable: false,
                                },
                            )
                        })?)
                    } else {
                        None
                    };
                    CommandRequest::RemoteTargetUpsert {
                        target_id: args.target_id,
                        display_name: args.display_name,
                        env_tier: args.env_tier,
                        connection_kind: args.connection_kind,
                        host: args.host,
                        mesh_ip: args.mesh_ip,
                        port: args.port,
                        os: args.os,
                        arch: args.arch,
                        ssh_username: args.ssh_username,
                        host_key_sha256: args.host_key_sha256,
                        ssh_privkey,
                        ssh_passphrase: args.ssh_passphrase,
                        ssh_password: args.ssh_password,
                        panel_api_base: args.panel_api_base,
                        panel_tls_insecure: args.panel_tls_insecure,
                        panel_endpoint_id: args.panel_endpoint_id,
                        panel_api_token: args.panel_api_token,
                        capabilities: args.capabilities,
                        labels: args.labels,
                        public_port_map: None,
                    }
                }
                RemoteTargetSub::Remove {
                    target_id,
                    purge_credentials,
                } => CommandRequest::RemoteTargetRemove {
                    target_id,
                    purge_credentials,
                },
            },
            RemoteSub::Plan { action } => match action {
                RemotePlanSub::Show { plan_profile } => CommandRequest::RemotePlanGet {
                    profile_name: plan_profile,
                },
                RemotePlanSub::Diff {
                    plan_profile,
                    proposal_id,
                } => CommandRequest::RemotePlanDiff {
                    profile_name: plan_profile,
                    proposal_id,
                },
                RemotePlanSub::Propose {
                    expected_revision,
                    summary,
                    plan_json,
                    plan_file,
                    plan_profile,
                    env_tier,
                    strategy,
                    domain,
                    service_id,
                    target_id,
                    runtime_mode,
                    panel_driver,
                } => {
                    let prof_name = plan_profile.unwrap_or_else(|| env_tier.clone());
                    let dto = load_remote_plan_profile_input(
                        "remote.plan.propose",
                        plan_json.as_deref(),
                        plan_file.as_deref(),
                        Some(RemotePlanFallback {
                            profile_name: &prof_name,
                            env_tier: &env_tier,
                            strategy: &strategy,
                            domain: domain.as_deref(),
                            service_id: service_id.as_deref(),
                            target_id: target_id.as_deref(),
                            runtime_mode: &runtime_mode,
                            panel_driver: panel_driver.as_deref(),
                        }),
                    )?;
                    CommandRequest::RemotePlanPropose {
                        expected_revision,
                        summary_plain: summary,
                        plan_profile: dto,
                    }
                }
                RemotePlanSub::Apply {
                    proposal_id,
                    expected_revision,
                    plan_json,
                    plan_file,
                    activate_profile,
                } => {
                    let has_inline_plan = plan_json.is_some() || plan_file.is_some();
                    let parsed = if has_inline_plan {
                        Some(load_remote_plan_profile_input(
                            "remote.plan.apply",
                            plan_json.as_deref(),
                            plan_file.as_deref(),
                            None,
                        )?)
                    } else {
                        None
                    };
                    CommandRequest::RemotePlanApply {
                        proposal_id,
                        expected_revision,
                        plan_profile: parsed,
                        activate_profile,
                    }
                }
            },
            RemoteSub::Probe { plan_profile } => CommandRequest::RemoteProbe {
                profile_name: plan_profile,
            },
            RemoteSub::Deploy {
                plan_profile,
                version,
            } => CommandRequest::RemoteDeploy {
                profile_name: plan_profile,
                version,
            },
            RemoteSub::Rollback {
                plan_profile,
                service_id,
                to_release,
            } => CommandRequest::RemoteRollback {
                profile_name: plan_profile,
                service_id,
                to_release,
            },
            RemoteSub::Logs {
                plan_profile,
                service_id,
                tail,
            } => CommandRequest::RemoteLogs {
                profile_name: plan_profile,
                service_id,
                tail,
            },
            RemoteSub::Lease { action } => match action {
                RemoteLeaseSub::Revoke { lease_id } => {
                    CommandRequest::RemoteStagingLeaseRevoke { lease_id }
                }
            },
        },
    };
    Ok(req)
}

async fn run_owner_server(
    profile_cfg: ProfileConfig,
    ui_secret_stdin: bool,
    safe_mode: bool,
    emit_json: bool,
) -> i32 {
    let ui_secret = if ui_secret_stdin {
        let mut raw = String::new();
        if let Err(e) = std::io::stdin().read_to_string(&mut raw) {
            let env = CommandEnvelope::<serde_json::Value>::failure(
                "__owner",
                None,
                CommandError {
                    code: ErrorCode::InvalidParams,
                    message: format!("读取 --ui-secret-stdin 失败: {e}"),
                    hint: "请通过标准输入管道传入非空 owner_ui_secret。".to_string(),
                    retryable: false,
                },
                ResponseMeta::default(),
            );
            print_envelope(&env, emit_json);
            return 1;
        }
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            let env = CommandEnvelope::<serde_json::Value>::failure(
                "__owner",
                None,
                CommandError {
                    code: ErrorCode::InvalidParams,
                    message: "--ui-secret-stdin 传入的密钥为空".to_string(),
                    hint: "请通过标准输入管道传入非空 owner_ui_secret。".to_string(),
                    retryable: false,
                },
                ResponseMeta::default(),
            );
            print_envelope(&env, emit_json);
            return 1;
        }
        Some(trimmed)
    } else {
        None
    };

    let mut handle = match OwnerServer::start_with_options(profile_cfg, ui_secret, safe_mode) {
        Ok(h) => h,
        Err(err) => {
            let env = CommandEnvelope::<serde_json::Value>::failure(
                "__owner",
                None,
                err,
                ResponseMeta::default(),
            );
            print_envelope(&env, emit_json);
            return 1;
        }
    };
    let _ = handle.bus().ensure_mock_suite_hydrated().await;

    tokio::select! {
        _ = owner_shutdown_signal() => {
            handle.shutdown().await;
        }
        _ = handle.wait_for_shutdown() => {}
    }
    0
}

async fn owner_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn parse_kv_params(items: &[String]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for item in items {
        if let Some((k, v)) = item.split_once('=') {
            map.insert(k.trim().to_string(), v.to_string());
        }
    }
    map
}

fn print_envelope(env: &CommandEnvelope<serde_json::Value>, emit_json: bool) {
    if emit_json {
        println!("{}", serde_json::to_string(env).unwrap_or_default());
        return;
    }

    if env.ok {
        println!("[OK] {} ({} ms)", env.command_id, env.meta.duration_ms);
        for w in &env.advisory_warnings {
            println!("  [提示 {}] {}", w.code, w.message);
        }
        if let Some(data) = &env.data {
            println!("{}", serde_json::to_string_pretty(data).unwrap_or_default());
        }
    } else if let Some(err) = &env.error {
        eprintln!("[ERR {:?}] {}", err.code, err.message);
        eprintln!("  建议: {}", err.hint);
        // Surface recovery CTA when hint/message classify cleanly (UI/CLI parity).
        let detail = format!("{} {}", err.message, err.hint);
        let cta = wpmmcc_core_bus::recovery_cta::classify_failure_detail(&detail);
        if cta.action != "none" {
            eprintln!("  阶段: {} · 下一步[{}]: {}", cta.stage, cta.action, cta.hint);
        }
    }
}

/// Isomorphic with desktop Overview one-pager (`formatProjectOnePager`).
fn print_brief_one_pager(env: &CommandEnvelope<serde_json::Value>) {
    println!("[OK] {} ({} ms) · one-pager", env.command_id, env.meta.duration_ms);
    let Some(data) = env.data.as_ref() else {
        println!("(no data)");
        return;
    };
    let project = data.get("project").unwrap_or(&serde_json::Value::Null);
    let name = project
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("(unnamed)");
    let profile = project
        .get("profile")
        .and_then(|v| v.as_str())
        .unwrap_or("—");
    let mode = project.get("mode").and_then(|v| v.as_str()).unwrap_or("—");
    let spec = data.get("spec").unwrap_or(&serde_json::Value::Null);
    let spec_title = spec
        .get("title")
        .and_then(|v| v.as_str())
        .unwrap_or("(no spec)");
    let spec_status = spec
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("—");
    let criteria = spec
        .get("acceptance_criteria")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let open_issues = data
        .get("open_issues_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let decisions = data
        .get("pending_decisions_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let board = data
        .get("board_cards_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let docker = data
        .get("docker_readiness")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let rows = data
        .pointer("/associated_resources/rows")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let resources = if rows.is_empty() {
        "resources: (none)".to_string()
    } else {
        let preview: Vec<String> = rows
            .iter()
            .take(5)
            .map(|r| {
                format!(
                    "{}[{}]",
                    r.get("label")
                        .or_else(|| r.get("id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("?"),
                    r.get("presence")
                        .and_then(|v| v.as_str())
                        .unwrap_or("?")
                )
            })
            .collect();
        format!("resources: {}", preview.join(", "))
    };
    println!("project: {name} · profile={profile} · mode={mode}");
    println!("goal/spec: {spec_title} · status={spec_status} · criteria={criteria}");
    if let Some(summary) = spec.get("summary_plain").and_then(|v| v.as_str()) {
        let clipped: String = summary.chars().take(160).collect();
        println!("summary: {clipped}");
    }
    println!("pending: open_issues={open_issues} · decisions={decisions} · board_cards={board}");
    println!("{resources}");
    println!("fit/alerts: docker={docker}");
}

fn resolve_cli_vault_passphrase(
    explicit: Option<&str>,
    prompt: &str,
    command_id: &'static str,
) -> Result<String, (&'static str, CommandError)> {
    let env_pw = std::env::var("WPMMCC_VAULT_PASSPHRASE").ok();
    resolve_cli_vault_passphrase_with(
        explicit,
        env_pw.as_deref(),
        std::io::stdin().is_terminal(),
        prompt,
        command_id,
    )
}

fn resolve_cli_vault_passphrase_with(
    explicit: Option<&str>,
    env_pw: Option<&str>,
    is_tty: bool,
    prompt: &str,
    command_id: &'static str,
) -> Result<String, (&'static str, CommandError)> {
    if let Some(pw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(pw.to_string());
    }
    if let Some(pw) = env_pw.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(pw.to_string());
    }
    if !is_tty {
        return Err((
            command_id,
            CommandError {
                code: ErrorCode::VaultLocked,
                message: "密钥保险箱已锁定且当前为非交互式无终端 (non-TTY) 环境，请设置 WPMMCC_VAULT_PASSPHRASE 后重试".to_string(),
                hint: "交互式终端可直接运行后输入主密码，或导出 WPMMCC_VAULT_PASSPHRASE 环境变量。".to_string(),
                retryable: true,
            },
        ));
    }
    use std::io::Write;
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(|e| {
        (
            command_id,
            CommandError {
                code: ErrorCode::VaultLocked,
                message: format!("读取主密码输入失败: {e}"),
                hint: "请设置 WPMMCC_VAULT_PASSPHRASE 环境变量后重试。".to_string(),
                retryable: true,
            },
        )
    })?;
    let trimmed = line.trim().to_string();
    if trimmed.is_empty() {
        return Err((
            command_id,
            CommandError {
                code: ErrorCode::VaultLocked,
                message: "主密码不能为空".to_string(),
                hint: "请输入非空主密码。".to_string(),
                retryable: true,
            },
        ));
    }
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skill_import_reuses_global_project_dir() {
        let path = r"C:\Users\RUNNER~1\AppData\Local\Temp\Skill fixture";
        let import = [
            "skill",
            "import",
            "--skill-id",
            "wpmmcc-workflow",
            "--scope",
            "project",
        ];
        let global = ["--project-dir", path];
        for options in [
            [global.as_slice(), import.as_slice()],
            [import.as_slice(), global.as_slice()],
        ] {
            let args = ["wpmmcc-dev"]
                .into_iter()
                .chain(options.into_iter().flatten().copied());
            let cli = Cli::try_parse_from(args).unwrap();
            assert_eq!(cli.project_dir.as_deref(), Some(std::path::Path::new(path)));
            assert!(matches!(
                build_command_request(cli.command).unwrap(),
                CommandRequest::SkillImport { scope, project_dir: Some(dir), .. }
                    if scope == "project" && dir == path
            ));
        }
    }

    #[test]
    fn parses_beta1_cloud_and_p2p_network_subcommands() {
        let c1 = Cli::try_parse_from([
            "wpmmcc-dev",
            "--profile",
            "dev-isolation",
            "cloud",
            "templates",
            "--api-base-url",
            "http://127.0.0.1:8787",
            "--project-type",
            "web",
            "--category",
            "cms",
            "--source",
            "official",
        ])
        .unwrap();
        assert_eq!(c1.profile.as_deref(), Some("dev-isolation"));
        assert!(matches!(
            c1.command,
            Commands::Cloud {
                action: CloudSub::Templates {
                    api_base_url: Some(_),
                    project_type: Some(_),
                    primary_category: None,
                    category: Some(_),
                    source: Some(_),
                    limit: None,
                    cursor: None,
                }
            }
        ));

        let c1_l1 = Cli::try_parse_from([
            "wpmmcc-dev",
            "cloud",
            "templates",
            "--primary-category",
            "ai_llm",
            "--category",
            "rag_app",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(c1_l1.command).unwrap(),
            CommandRequest::CloudTemplatesList {
                primary_category: Some(ref p),
                category: Some(ref c),
                ..
            } if p == "ai_llm" && c == "rag_app"
        ));

        let c1_page = Cli::try_parse_from([
            "wpmmcc-dev",
            "cloud",
            "templates",
            "--limit",
            "25",
            "--cursor",
            "cur_page2",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(c1_page.command).unwrap(),
            CommandRequest::CloudTemplatesList {
                limit: Some(25),
                cursor: Some(ref cur),
                ..
            } if cur == "cur_page2"
        ));

        let c1_min = Cli::try_parse_from(["wpmmcc-dev", "cloud", "templates"]).unwrap();
        assert!(matches!(
            c1_min.command,
            Commands::Cloud {
                action: CloudSub::Templates {
                    api_base_url: None,
                    project_type: None,
                    primary_category: None,
                    category: None,
                    source: None,
                    limit: None,
                    cursor: None,
                }
            }
        ));

        let c2 = Cli::try_parse_from([
            "wpmmcc-dev",
            "cloud",
            "install-template",
            "--template-id",
            "tpl_123",
            "--dest",
            "/tmp/dest",
            "--name",
            "MyApp",
        ])
        .unwrap();
        assert!(matches!(
            c2.command,
            Commands::Cloud {
                action: CloudSub::InstallTemplate { .. }
            }
        ));

        let c3 = Cli::try_parse_from(["wpmmcc-dev", "cloud", "shared-projects"]).unwrap();
        assert!(matches!(
            c3.command,
            Commands::Cloud {
                action: CloudSub::SharedProjects
            }
        ));

        let c4 = Cli::try_parse_from([
            "wpmmcc-dev",
            "p2p",
            "push",
            "--shared-project-id",
            "shr_1",
            "--relay-url",
            "http://127.0.0.1:8788",
            "--transfer-id",
            "xfer_1",
        ])
        .unwrap();
        assert!(matches!(
            c4.command,
            Commands::P2p {
                action: P2pSub::Push { .. }
            }
        ));

        let c5 = Cli::try_parse_from([
            "wpmmcc-dev",
            "p2p",
            "pull",
            "--shared-project-id",
            "shr_1",
            "--relay-url",
            "http://127.0.0.1:8788",
            "--transfer-id",
            "xfer_1",
            "--total-chunks",
            "2",
            "--expected-blake3",
            "deadbeef",
            "--e2ee-key",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "--direct-addr",
            "127.0.0.1:19000",
            "--apply",
        ])
        .unwrap();
        assert!(matches!(
            c5.command,
            Commands::P2p {
                action: P2pSub::Pull {
                    apply: true,
                    e2ee_key: Some(_),
                    direct_addr: Some(_),
                    ..
                }
            }
        ));

        let c6 = Cli::try_parse_from([
            "wpmmcc-dev",
            "p2p",
            "sync-inbox",
            "--shared-project-id",
            "shr_1",
            "--relay-url",
            "http://127.0.0.1:8788",
        ])
        .unwrap();
        assert!(matches!(
            c6.command,
            Commands::P2p {
                action: P2pSub::SyncInbox { .. }
            }
        ));

        let c7 = Cli::try_parse_from([
            "wpmmcc-dev",
            "--ui-ticket",
            "l3t_abc.sig",
            "p2p",
            "push",
            "--shared-project-id",
            "shr_1",
            "--relay-url",
            "http://127.0.0.1:8788",
            "--full",
        ])
        .unwrap();
        assert_eq!(c7.ui_nonce.as_deref(), Some("l3t_abc.sig"));
        assert!(matches!(
            c7.command,
            Commands::P2p {
                action: P2pSub::Push { full: true, .. }
            }
        ));

        let c8 = Cli::try_parse_from([
            "wpmmcc-dev",
            "board",
            "checklist",
            "--card-id",
            "TASK-1",
            "--step",
            "2",
            "--passed",
            "true",
        ])
        .unwrap();
        assert!(matches!(
            c8.command,
            Commands::Board {
                action: BoardSub::Checklist {
                    step: 2,
                    passed: true,
                    ..
                }
            }
        ));

        let c9 = Cli::try_parse_from(["wpmmcc-dev", "audit", "list", "--limit", "25"]).unwrap();
        assert!(matches!(
            c9.command,
            Commands::Audit {
                action: AuditSub::List { limit: Some(25) }
            }
        ));

        let c10 = Cli::try_parse_from([
            "wpmmcc-dev",
            "issue",
            "claim",
            "--id",
            "ISS-42",
            "--agent-id",
            "claude-code",
        ])
        .unwrap();
        assert!(matches!(
            c10.command,
            Commands::Issue {
                action: IssueSub::Claim {
                    agent_id: Some(_),
                    ..
                }
            }
        ));

        let c11 = Cli::try_parse_from([
            "wpmmcc-dev",
            "init",
            "--dir",
            "/tmp/p",
            "--name",
            "Demo",
            "--overwrite",
        ])
        .unwrap();
        assert!(matches!(
            c11.command,
            Commands::Init(InitArgs { overwrite: true, .. })
        ));

        let c12 = Cli::try_parse_from([
            "wpmmcc-dev",
            "board",
            "complete",
            "--card-id",
            "TASK-1",
            "--force",
        ])
        .unwrap();
        assert!(matches!(
            c12.command,
            Commands::Board {
                action: BoardSub::Complete { force: true, .. }
            }
        ));

        let c13 = Cli::try_parse_from([
            "wpmmcc-dev",
            "issue",
            "resolve",
            "--id",
            "ISS-42",
            "--summary",
            "fixed",
            "--agent-id",
            "claude-code",
        ])
        .unwrap();
        assert!(matches!(
            c13.command,
            Commands::Issue {
                action: IssueSub::Resolve {
                    agent_id: Some(_),
                    ..
                }
            }
        ));

        let c14 = Cli::try_parse_from([
            "wpmmcc-dev",
            "board",
            "complete",
            "--card-id",
            "TASK-1",
            "--expected-revision",
            "3",
        ])
        .unwrap();
        assert!(matches!(
            c14.command,
            Commands::Board {
                action: BoardSub::Complete {
                    expected_revision: Some(3),
                    ..
                }
            }
        ));

        let c15 = Cli::try_parse_from([
            "wpmmcc-dev",
            "board",
            "checklist",
            "--card-id",
            "TASK-1",
            "--step",
            "1",
            "--passed",
            "true",
            "--expected-revision",
            "2",
        ])
        .unwrap();
        assert!(matches!(
            c15.command,
            Commands::Board {
                action: BoardSub::Checklist {
                    expected_revision: Some(2),
                    ..
                }
            }
        ));

        let c16 = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "import",
            "--file",
            "/tmp/a.tplpkg",
            "--dir",
            "/tmp/out",
            "--name",
            "UnsignedApp",
            "--allow-unsigned",
        ])
        .unwrap();
        assert!(matches!(
            c16.command,
            Commands::Template {
                action: TemplateSub::Import {
                    allow_unsigned: true,
                    ..
                }
            }
        ));

        let c17 = Cli::try_parse_from(["wpmmcc-dev", "release", "history"]).unwrap();
        assert!(matches!(
            c17.command,
            Commands::Release {
                action: ReleaseSub::History
            }
        ));

        let c18 = Cli::try_parse_from([
            "wpmmcc-dev",
            "release",
            "prepare",
            "--version",
            "1.0.0",
            "--strict",
        ])
        .unwrap();
        assert!(matches!(
            c18.command,
            Commands::Release {
                action: ReleaseSub::Prepare { strict: true, .. }
            }
        ));

        let c19 = Cli::try_parse_from([
            "wpmmcc-dev",
            "release",
            "export",
            "--version",
            "1.0.0",
            "--strict",
        ])
        .unwrap();
        assert!(matches!(
            c19.command,
            Commands::Release {
                action: ReleaseSub::Export { strict: true, .. }
            }
        ));

        // ReleaseTrigger has been removed in favor of offline export history.
        assert!(
            Cli::try_parse_from([
                "wpmmcc-dev",
                "release",
                "trigger",
                "--target",
                "ssh",
                "--version",
                "1.0.0",
            ])
            .is_err()
        );

        let c20 = Cli::try_parse_from([
            "wpmmcc-dev",
            "board",
            "release-lease",
            "--id",
            "TASK-99",
        ])
        .unwrap();
        assert!(matches!(
            c20.command,
            Commands::Board {
                action: BoardSub::ReleaseLease { ref id }
            } if id == "TASK-99"
        ));

        let c21 = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "pack",
            "--output",
            "/tmp/out.tplpkg",
            "--id",
            "demo-tpl",
            "--name",
            "Demo Tpl",
            "--clean-skeleton",
            "false",
            "--managed-path",
            "deploy/Caddyfile",
            "--managed-path",
            "specs/charter.md",
        ])
        .unwrap();
        assert!(matches!(
            c21.command,
            Commands::Template {
                action: TemplateSub::Pack {
                    clean_skeleton: false,
                    ref managed_paths,
                    ..
                }
            } if managed_paths == &vec!["deploy/Caddyfile".to_string(), "specs/charter.md".to_string()]
        ));

        let c22 = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "import",
            "--file",
            "/tmp/a.tplpkg",
            "--dir",
            "/tmp/out",
            "--name",
            "WizardApp",
            "--answer",
            "db=postgres",
            "--answer",
            "port=8080",
        ])
        .unwrap();
        assert!(matches!(
            c22.command,
            Commands::Template {
                action: TemplateSub::Import { ref answers, .. }
            } if answers == &vec!["db=postgres".to_string(), "port=8080".to_string()]
        ));

        let c23 = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "upgrade",
            "--file",
            "/tmp/b.tplpkg",
            "--accept-conflict",
            "workspace.toml",
            "--accept-new-path",
            "deploy/Caddyfile",
            "--answer",
            "db=mysql",
        ])
        .unwrap();
        assert!(matches!(
            c23.command,
            Commands::Template {
                action: TemplateSub::Upgrade {
                    ref accept_conflicts,
                    ref accept_new_paths,
                    ref answers,
                    ..
                }
            } if accept_conflicts == &vec!["workspace.toml".to_string()]
                && accept_new_paths == &vec!["deploy/Caddyfile".to_string()]
                && answers == &vec!["db=mysql".to_string()]
        ));
    }

    #[test]
    fn cli_help_and_release_subcommands_omit_retired_remote_deploy_promises() {
        use clap::CommandFactory;

        let mut cmd = Cli::command();
        let root_help = cmd.render_long_help().to_string().to_lowercase();
        let release_cmd = cmd
            .find_subcommand_mut("release")
            .expect("release subcommand must exist");
        let release_sub_names: Vec<String> = release_cmd
            .get_subcommands()
            .map(|s| s.get_name().to_string())
            .collect();
        assert_eq!(
            release_sub_names,
            vec!["preflight", "prepare", "export", "history", "manifest"]
        );
        let release_help = release_cmd.render_long_help().to_string().to_lowercase();

        let forbidden_phrases = [
            "deployment trigger",
            "deploy trigger",
            "release.trigger",
            "release trigger",
        ];
        for (surface, text) in [("root --help", &root_help), ("release --help", &release_help)] {
            for phrase in forbidden_phrases {
                assert!(
                    !text.contains(phrase),
                    "{surface} contains retired remote-deploy phrase `{phrase}`:\n{text}"
                );
            }
        }
        assert!(root_help.contains("remote"), "root --help must expose remote subcommand");
        assert!(
            root_help.contains("operation"),
            "root --help must expose operation subcommand (parity with MCP manage_operation)"
        );
        assert!(
            !root_help.contains("__owner"),
            "root --help must keep hidden __owner subcommand hidden"
        );
    }

    #[test]
    fn parses_operation_and_agent_runs_cli() {
        let get = Cli::try_parse_from([
            "wpmmcc-dev",
            "operation",
            "get",
            "--operation-id",
            "op_1",
        ])
        .unwrap();
        assert!(matches!(
            get.command,
            Commands::Operation {
                action: OperationSub::Get { ref operation_id }
            } if operation_id == "op_1"
        ));

        let wait = Cli::try_parse_from([
            "wpmmcc-dev",
            "operation",
            "wait",
            "--operation-id",
            "op_2",
            "--wait-ms",
            "12000",
        ])
        .unwrap();
        assert!(matches!(
            wait.command,
            Commands::Operation {
                action: OperationSub::Wait {
                    ref operation_id,
                    wait_ms: 12_000,
                }
            } if operation_id == "op_2"
        ));

        let cancel = Cli::try_parse_from([
            "wpmmcc-dev",
            "operation",
            "cancel",
            "--operation-id",
            "op_3",
        ])
        .unwrap();
        assert!(matches!(
            cancel.command,
            Commands::Operation {
                action: OperationSub::Cancel { ref operation_id }
            } if operation_id == "op_3"
        ));

        let runs = Cli::try_parse_from([
            "wpmmcc-dev",
            "agents",
            "runs",
            "--limit",
            "20",
            "--status",
            "active",
        ])
        .unwrap();
        assert!(matches!(
            runs.command,
            Commands::Agents {
                action: AgentSub::Runs {
                    limit: Some(20),
                    status: Some(AgentRunStatusArg::Active),
                }
            }
        ));

        let req_wait = build_command_request(Commands::Operation {
            action: OperationSub::Wait {
                operation_id: "op_x".into(),
                wait_ms: 99_000,
            },
        })
        .unwrap();
        assert!(matches!(
            req_wait,
            CommandRequest::ManageOperation {
                ref action,
                ref operation_id,
                wait_ms: Some(45_000),
            } if action == "wait" && operation_id == "op_x"
        ));

        let req_runs = build_command_request(Commands::Agents {
            action: AgentSub::Runs {
                limit: Some(5),
                status: Some(AgentRunStatusArg::Completed),
            },
        })
        .unwrap();
        assert!(matches!(
            req_runs,
            CommandRequest::AgentRunList {
                limit: Some(5),
                status: Some(AgentRunStatus::Completed),
            }
        ));
    }

    #[test]
    fn parses_hidden_owner_subcommand() {
        let c1 = Cli::try_parse_from(["wpmmcc-dev", "--profile", "p1", "__owner"]).unwrap();
        assert_eq!(c1.profile.as_deref(), Some("p1"));
        assert!(matches!(
            c1.command,
            Commands::Owner {
                ui_secret_stdin: false,
                safe_mode: false,
            }
        ));

        let c2 = Cli::try_parse_from([
            "wpmmcc-dev",
            "--profile",
            "p1",
            "__owner",
            "--ui-secret-stdin",
            "--safe-mode",
        ])
        .unwrap();
        assert!(matches!(
            c2.command,
            Commands::Owner {
                ui_secret_stdin: true,
                safe_mode: true,
            }
        ));
    }

    #[test]
    fn wave2_cli_parses_all_new_subcommands_and_flags() {
        // A11: schemas export
        let s = Cli::try_parse_from(["wpmmcc-dev", "schemas", "export"]).unwrap();
        assert!(matches!(
            build_command_request(s.command).unwrap(),
            CommandRequest::SchemasExport
        ));

        // B3: projects trust
        let tr = Cli::try_parse_from([
            "wpmmcc-dev",
            "projects",
            "trust",
            "--project-id",
            "prj_1",
            "--trusted",
            "true",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(tr.command).unwrap(),
            CommandRequest::ProjectSetExecTrusted {
                ref project_id,
                trusted: true,
                release_quarantine: false,
            } if project_id == "prj_1"
        ));

        // B5 / K30: cloud exchange-code
        let ex = Cli::try_parse_from([
            "wpmmcc-dev",
            "cloud",
            "exchange-code",
            "--api-url",
            "https://cloud.example.com",
            "--code",
            "dc_123",
            "--code-verifier",
            "ver_456",
            "--device-name",
            "MacBook",
            "--allow-custom-api-url",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(ex.command).unwrap(),
            CommandRequest::CloudAuthExchangeCode {
                ref api_base_url,
                ref code,
                code_verifier: Some(_),
                device_name: Some(_),
                allow_custom_api_url: true,
            } if api_base_url == "https://cloud.example.com" && code == "dc_123"
        ));

        // K29: invitations / invitation-respond / invite
        let invs = Cli::try_parse_from(["wpmmcc-dev", "cloud", "invitations"]).unwrap();
        assert!(matches!(
            build_command_request(invs.command).unwrap(),
            CommandRequest::CloudInvitationList
        ));
        let resp = Cli::try_parse_from([
            "wpmmcc-dev",
            "cloud",
            "invitation-respond",
            "--invitation-id",
            "inv_1",
            "--accept",
            "false",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(resp.command).unwrap(),
            CommandRequest::CloudInvitationRespond {
                ref invitation_id,
                accept: false
            } if invitation_id == "inv_1"
        ));
        let inv = Cli::try_parse_from([
            "wpmmcc-dev",
            "cloud",
            "invite",
            "--shared-project-id",
            "shr_1",
            "--email",
            "teammate@example.com",
            "--role",
            "editor",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(inv.command).unwrap(),
            CommandRequest::CloudSharedProjectInvite {
                ref shared_project_id,
                ref email,
                role: Some(ref r),
            } if shared_project_id == "shr_1" && email == "teammate@example.com" && r == "editor"
        ));

        // A7: checkpoint restore-preview
        let cp = Cli::try_parse_from([
            "wpmmcc-dev",
            "checkpoint",
            "restore-preview",
            "--id",
            "cp_1",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(cp.command).unwrap(),
            CommandRequest::CheckpointRestorePreview { ref checkpoint_id } if checkpoint_id == "cp_1"
        ));

        // B6: env running / stop-all
        let er = Cli::try_parse_from(["wpmmcc-dev", "env", "running"]).unwrap();
        assert!(matches!(
            build_command_request(er.command).unwrap(),
            CommandRequest::RunningServicesList
        ));
        let es = Cli::try_parse_from(["wpmmcc-dev", "env", "stop-all"]).unwrap();
        assert!(matches!(
            build_command_request(es.command).unwrap(),
            CommandRequest::RunningServicesStopAll
        ));

        // A11: agents preview + release manifest
        let ap = Cli::try_parse_from([
            "wpmmcc-dev",
            "agents",
            "preview",
            "--agent-id",
            "codex",
            "--scope",
            "project",
            "--uninstall",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(ap.command).unwrap(),
            CommandRequest::AdapterPreview {
                ref agent_id,
                ref scope,
                uninstall: true,
            } if agent_id == "codex" && scope == "project"
        ));
        let rm = Cli::try_parse_from(["wpmmcc-dev", "release", "manifest"]).unwrap();
        assert!(matches!(
            build_command_request(rm.command).unwrap(),
            CommandRequest::ReleaseExportManifest
        ));

        // F03 扩展: p2p pack --use-baseline / --full
        let p_inc = Cli::try_parse_from([
            "wpmmcc-dev",
            "p2p",
            "pack",
            "--output",
            "/tmp/inc.tar.zst",
            "--use-baseline",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(p_inc.command).unwrap(),
            CommandRequest::P2pSyncPack {
                use_baseline: Some(true),
                ..
            }
        ));
        let p_full = Cli::try_parse_from([
            "wpmmcc-dev",
            "p2p",
            "pack",
            "--output",
            "/tmp/full.tar.zst",
            "--full",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(p_full.command).unwrap(),
            CommandRequest::P2pSyncPack {
                use_baseline: Some(false),
                ..
            }
        ));
    }

    #[test]
    fn template_pack_content_flags_override_legacy_skeleton_independently() {
        let base = ["wpmmcc-dev", "template", "pack", "--output", "/tmp/out.tplpkg",
            "--id", "fixture", "--name", "Fixture"];
        let request = |flags: &[&str]| {
            let args = base.iter().chain(flags).copied();
            build_command_request(Cli::try_parse_from(args).unwrap().command).unwrap()
        };
        assert!(matches!(
            request(&[]),
            CommandRequest::TemplatePack { content: None, clean_skeleton: true, .. }
        ));
        assert!(matches!(
            request(&["--include-docs-config=false", "--include-task-data=true"]),
            CommandRequest::TemplatePack {
                content: Some(wpmmcc_protocol::TemplatePackContent {
                    include_docs_config: false, include_task_data: true,
                }), ..
            }
        ));
        assert!(matches!(
            request(&["--include-task-data"]),
            CommandRequest::TemplatePack {
                content: Some(wpmmcc_protocol::TemplatePackContent {
                    include_docs_config: true, include_task_data: true,
                }), ..
            }
        ));
    }

    #[test]
    fn r10_m04_cli_parses_migrations_file_accept_rename_and_trust_reset() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-cli-r10-m04-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mig_file = dir.join("migrations.json");
        std::fs::write(
            &mig_file,
            r#"{"renames":[{"from":"deploy/old-name.yml","to":"deploy/new-name.yml"}]}"#,
        )
        .unwrap();

        let pack_cli = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "pack",
            "--output",
            "/tmp/out.tplpkg",
            "--id",
            "demo-tpl",
            "--name",
            "Demo",
            "--version",
            "2.0.0",
            "--managed-path",
            "deploy/new-name.yml",
            "--migrations-file",
            mig_file.to_str().unwrap(),
        ])
        .unwrap();
        let pack_req = build_command_request(pack_cli.command).unwrap();
        match pack_req {
            CommandRequest::TemplatePack {
                migrations: Some(m),
                ..
            } => {
                assert_eq!(m.renames.len(), 1);
                assert_eq!(m.renames[0].from, "deploy/old-name.yml");
                assert_eq!(m.renames[0].to, "deploy/new-name.yml");
            }
            other => panic!("expected TemplatePack with migrations, got {other:?}"),
        }

        // Invalid JSON in --migrations-file MUST fail cleanly with InvalidParams
        let bad_mig = dir.join("bad.json");
        std::fs::write(&bad_mig, "{not json").unwrap();
        let bad_cli = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "pack",
            "--output",
            "/tmp/out.tplpkg",
            "--id",
            "demo-tpl",
            "--name",
            "Demo",
            "--migrations-file",
            bad_mig.to_str().unwrap(),
        ])
        .unwrap();
        let (cmd_id, err) = build_command_request(bad_cli.command).unwrap_err();
        assert_eq!(cmd_id, "template.pack");
        assert_eq!(err.code, ErrorCode::InvalidParams);

        // Upgrade with --accept-rename routes to TemplateUpgradeWithMigrations
        let upg_cli = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "upgrade",
            "--file",
            "/tmp/v2.tplpkg",
            "--accept-rename",
            "deploy/old-name.yml->deploy/new-name.yml",
            "--accept-delete",
            "deploy/obsolete.yml",
        ])
        .unwrap();
        let upg_req = build_command_request(upg_cli.command).unwrap();
        match upg_req {
            CommandRequest::TemplateUpgradeWithMigrations {
                accept_renames,
                accept_delete_paths,
                ..
            } => {
                assert_eq!(
                    accept_renames,
                    vec!["deploy/old-name.yml->deploy/new-name.yml".to_string()]
                );
                assert_eq!(accept_delete_paths, vec!["deploy/obsolete.yml".to_string()]);
            }
            other => panic!("expected TemplateUpgradeWithMigrations, got {other:?}"),
        }

        let validate_cli = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "validate",
            "--file",
            "/tmp/demo.tplpkg",
            "--level",
            "instantiate",
            "--bundle-out",
            "/tmp/bundle.json",
        ])
        .unwrap();
        match build_command_request(validate_cli.command).unwrap() {
            CommandRequest::TemplateValidate {
                template_path,
                level,
                ..
            } => {
                assert_eq!(template_path, "/tmp/demo.tplpkg");
                assert_eq!(level, "instantiate");
            }
            other => panic!("expected TemplateValidate, got {other:?}"),
        }

        // M-04: template trust-reset parses with optional --registry-url
        let reset_all = Cli::try_parse_from(["wpmmcc-dev", "template", "trust-reset"]).unwrap();
        assert!(matches!(
            build_command_request(reset_all.command).unwrap(),
            CommandRequest::TemplateTrustReset { registry_url: None }
        ));
        let reset_one = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "trust-reset",
            "--registry-url",
            "https://cloud.example.com",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(reset_one.command).unwrap(),
            CommandRequest::TemplateTrustReset {
                registry_url: Some(ref u)
            } if u == "https://cloud.example.com"
        ));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn r10_end_to_end_cli_template_pack_migrations_to_upgrade_rename() {
        let home = std::env::temp_dir().join(format!(
            "wpmmcc-cli-r10-e2e-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let src_proj = home.join("author-src");
        let consumer_dir = home.join("consumer");
        let pkg_v1 = home.join("app-v1.tplpkg");
        let pkg_v2 = home.join("app-v2.tplpkg");
        let mig_file = home.join("migrations-v2.json");
        std::fs::create_dir_all(&home).unwrap();

        let profile = ProfileConfig::resolve_with_home(&home, Some("clir10e2e"));
        let bus = wpmmcc_core_bus::CommandBus::new(profile);

        // 1. Initialize author source project with deploy/old-config.yml
        let init_env = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: src_proj.to_string_lossy().to_string(),
                    name: "AuthorSrc".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init_env.ok, "init failed: {:?}", init_env.error);
        std::fs::create_dir_all(src_proj.join("deploy")).unwrap();
        std::fs::write(src_proj.join("deploy/old-config.yml"), "mode: v1\n").unwrap();

        // 2. Pack v1 via real CLI parser -> build_command_request -> CommandBus
        let pack_v1_cli = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "pack",
            "--output",
            pkg_v1.to_str().unwrap(),
            "--id",
            "cli-mig-tpl",
            "--name",
            "CLI Mig Template",
            "--version",
            "1.0.0",
            "--managed-path",
            "deploy/old-config.yml",
        ])
        .unwrap();
        let pack_v1_env = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&src_proj),
                build_command_request(pack_v1_cli.command).unwrap(),
            )
            .await;
        assert!(pack_v1_env.ok, "pack v1 failed: {:?}", pack_v1_env.error);

        // 3. Import v1 into consumer project via CLI parser -> CommandBus
        let import_cli = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "import",
            "--file",
            pkg_v1.to_str().unwrap(),
            "--dir",
            consumer_dir.to_str().unwrap(),
            "--name",
            "ConsumerApp",
        ])
        .unwrap();
        let import_env = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                build_command_request(import_cli.command).unwrap(),
            )
            .await;
        assert!(import_env.ok, "import v1 failed: {:?}", import_env.error);
        assert!(consumer_dir.join("deploy/old-config.yml").is_file());

        // 4. Author renames deploy/old-config.yml -> deploy/new-config.yml and packs v2 with --migrations-file
        std::fs::remove_file(src_proj.join("deploy/old-config.yml")).unwrap();
        std::fs::write(src_proj.join("deploy/new-config.yml"), "mode: v2\n").unwrap();
        std::fs::write(
            &mig_file,
            r#"{"renames":[{"from":"deploy/old-config.yml","to":"deploy/new-config.yml"}]}"#,
        )
        .unwrap();

        let pack_v2_cli = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "pack",
            "--output",
            pkg_v2.to_str().unwrap(),
            "--id",
            "cli-mig-tpl",
            "--name",
            "CLI Mig Template",
            "--version",
            "2.0.0",
            "--managed-path",
            "deploy/new-config.yml",
            "--migrations-file",
            mig_file.to_str().unwrap(),
        ])
        .unwrap();
        let pack_v2_env = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&src_proj),
                build_command_request(pack_v2_cli.command).unwrap(),
            )
            .await;
        assert!(pack_v2_env.ok, "pack v2 failed: {:?}", pack_v2_env.error);

        // 5. First upgrade without --accept-rename surfaces pending_renames without auto-renaming
        let upg_dry_cli = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "upgrade",
            "--file",
            pkg_v2.to_str().unwrap(),
        ])
        .unwrap();
        let upg_dry_env = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&consumer_dir),
                build_command_request(upg_dry_cli.command).unwrap(),
            )
            .await;
        assert!(upg_dry_env.ok, "upgrade step 1 failed: {:?}", upg_dry_env.error);
        let rep1: wpmmcc_protocol::TemplateUpgradeReport =
            serde_json::from_value(upg_dry_env.data.unwrap()).unwrap();
        assert!(!rep1.fully_applied);
        assert_eq!(rep1.pending_renames.len(), 1);
        assert_eq!(rep1.pending_renames[0].from, "deploy/old-config.yml");
        assert_eq!(rep1.pending_renames[0].to, "deploy/new-config.yml");
        assert!(consumer_dir.join("deploy/old-config.yml").is_file());

        // 6. Second upgrade with --accept-rename executes the rename migration cleanly!
        let upg_apply_cli = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "upgrade",
            "--file",
            pkg_v2.to_str().unwrap(),
            "--accept-rename",
            "deploy/old-config.yml->deploy/new-config.yml",
        ])
        .unwrap();
        let upg_apply_env = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&consumer_dir),
                build_command_request(upg_apply_cli.command).unwrap(),
            )
            .await;
        assert!(
            upg_apply_env.ok,
            "upgrade step 2 failed: {:?}",
            upg_apply_env.error
        );
        let rep2: wpmmcc_protocol::TemplateUpgradeReport =
            serde_json::from_value(upg_apply_env.data.unwrap()).unwrap();
        assert!(rep2.fully_applied, "rep2={rep2:?}");
        assert_eq!(rep2.renamed_files.len(), 1);
        assert!(!consumer_dir.join("deploy/old-config.yml").exists());
        assert_eq!(
            std::fs::read_to_string(consumer_dir.join("deploy/new-config.yml")).unwrap(),
            "mode: v2\n"
        );

        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn parses_container_smart_init_template_smart_configure_and_docker_assist_cli() {
        let cap = Cli::try_parse_from(["wpmmcc-dev", "container", "capabilities"]).unwrap();
        assert!(matches!(
            build_command_request(cap.command).unwrap(),
            CommandRequest::ContainerCapabilitiesList
        ));

        let syn = Cli::try_parse_from([
            "wpmmcc-dev",
            "container",
            "synthesize",
            "--name",
            "Telemetry",
            "--project-type",
            "hardware",
            "--archetype",
            "hardware.iot-cloud",
            "--capability",
            "iot.mqtt",
            "--capability",
            "iot.dashboard",
        ])
        .unwrap();
        match build_command_request(syn.command).unwrap() {
            CommandRequest::ContainerRulesSynthesize { input } => {
                assert_eq!(input.project_name, "Telemetry");
                assert_eq!(input.profile, ProjectProfile::Hardware);
                assert_eq!(input.archetype.as_deref(), Some("hardware.iot-cloud"));
                assert_eq!(input.capabilities, vec!["iot.mqtt", "iot.dashboard"]);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let s_init = Cli::try_parse_from([
            "wpmmcc-dev",
            "init",
            "--dir",
            "/tmp/smart-demo",
            "--name",
            "SmartDemo",
            "--project-type",
            "ai-llm",
            "--archetype",
            "ai.rag",
            "--capability",
            "vector.qdrant",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(s_init.command).unwrap(),
            CommandRequest::ProjectSmartInit { .. }
        ));

        let tpl_cfg = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "smart-configure",
            "--project-type",
            "web",
            "--archetype",
            "web.fullstack",
            "--capability",
            "db.postgres",
            "--overwrite",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(tpl_cfg.command).unwrap(),
            CommandRequest::TemplateSmartConfigure { overwrite: true, .. }
        ));

        let doc = Cli::try_parse_from([
            "wpmmcc-dev",
            "hw",
            "docker-assist",
            "--action",
            "configure_mirrors",
            "--preset",
            "cn",
            "--memory-mb",
            "4096",
            "--cpus",
            "4",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(doc.command).unwrap(),
            CommandRequest::HwDockerAssist {
                execute: false,
                memory_mb: Some(4096),
                cpus: Some(4),
                ..
            }
        ));

        let setup = Cli::try_parse_from(["wpmmcc-dev", "hw", "setup-check", "--probe-mirrors"])
            .unwrap();
        assert!(matches!(
            build_command_request(setup.command).unwrap(),
            CommandRequest::HwSetupCheck {
                probe_mirrors: true
            }
        ));

        let imgs = Cli::try_parse_from(["wpmmcc-dev", "container", "images-list"]).unwrap();
        assert!(matches!(
            build_command_request(imgs.command).unwrap(),
            CommandRequest::ContainerImagesList
        ));

        let prune =
            Cli::try_parse_from(["wpmmcc-dev", "container", "images-prune", "--execute"]).unwrap();
        assert!(matches!(
            build_command_request(prune.command).unwrap(),
            CommandRequest::ContainerImagesPrune { execute: true }
        ));

        let p2p_env = Cli::try_parse_from(["wpmmcc-dev", "p2p", "env-check"]).unwrap();
        assert!(matches!(
            build_command_request(p2p_env.command).unwrap(),
            CommandRequest::P2pEnvCheck
        ));

        let preview = Cli::try_parse_from([
            "wpmmcc-dev",
            "cloud",
            "preview-template",
            "--template-id",
            "tpl_abc",
            "--api-base-url",
            "http://127.0.0.1:8080",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(preview.command).unwrap(),
            CommandRequest::CloudTemplatePreview {
                template_id,
                api_base_url: Some(url),
            } if template_id == "tpl_abc" && url == "http://127.0.0.1:8080"
        ));

        let install_ans = Cli::try_parse_from([
            "wpmmcc-dev",
            "cloud",
            "install-template",
            "--template-id",
            "tpl_abc",
            "--dest",
            "/tmp/dest",
            "--name",
            "MyApp",
            "--overwrite",
            "--answer",
            "db=postgres",
            "--answer",
            "port=5432",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(install_ans.command).unwrap(),
            CommandRequest::CloudTemplateInstall {
                template_id,
                overwrite: true,
                ref wizard_answers,
                ..
            } if template_id == "tpl_abc"
                && wizard_answers.get("db").map(String::as_str) == Some("postgres")
                && wizard_answers.get("port").map(String::as_str) == Some("5432")
        ));

        let pack_cat = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "pack",
            "--output",
            "/tmp/cat.tplpkg",
            "--id",
            "cat-demo",
            "--name",
            "Cat Demo",
            "--primary-category",
            "ai-agents",
            "--category",
            "mcp-agent",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(pack_cat.command).unwrap(),
            CommandRequest::TemplatePack {
                primary_category: Some(ref p),
                category: Some(ref c),
                ..
            } if p == "ai-agents" && c == "mcp-agent"
        ));

        let publish_cli = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "publish",
            "--file",
            "/tmp/cat.tplpkg",
            "--slug",
            "cat-demo",
            "--name",
            "Cat Demo",
            "--version",
            "1.0.0",
            "--primary-category",
            "ai-agents",
            "--category",
            "mcp-agent",
            "--visibility",
            "free_public",
            "--tag",
            "ai",
            "--tag",
            "mcp",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(publish_cli.command).unwrap(),
            CommandRequest::TemplateCloudPublish {
                primary_category: Some(ref p),
                category: Some(ref c),
                visibility: Some(ref v),
                ref tags,
                ..
            } if p == "ai-agents" && c == "mcp-agent" && v == "free_public" && tags == &vec!["ai".to_string(), "mcp".to_string()]
        ));

        let demo_run = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "demo-run",
            "--id",
            "official-web-vite-api",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(demo_run.command).unwrap(),
            CommandRequest::TemplateDemoRun { template_id } if template_id == "official-web-vite-api"
        ));

        let demo_stop = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "demo-stop",
            "--demo-run-id",
            "demo_abc123",
            "--purge",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(demo_stop.command).unwrap(),
            CommandRequest::TemplateDemoStop {
                demo_run_id,
                purge: true,
            } if demo_run_id == "demo_abc123"
        ));

        let demo_promote = Cli::try_parse_from([
            "wpmmcc-dev",
            "template",
            "demo-promote",
            "--demo-run-id",
            "demo_abc123",
            "--dir",
            "/tmp/formal",
            "--name",
            "Formal",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(demo_promote.command).unwrap(),
            CommandRequest::TemplateDemoPromote {
                demo_run_id,
                dest_dir,
                project_name,
                overwrite: false,
            } if demo_run_id == "demo_abc123"
                && dest_dir == "/tmp/formal"
                && project_name == "Formal"
        ));

        let mp_set = Cli::try_parse_from([
            "wpmmcc-dev",
            "mirror-preset",
            "set",
            "--preset",
            "china_mainland",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(mp_set.command).unwrap(),
            CommandRequest::MirrorPresetSet { preset } if preset == "china_mainland"
        ));

        let mp_set_eu = Cli::try_parse_from([
            "wpmmcc-dev",
            "mirror-preset",
            "set",
            "--preset",
            "eu_west",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(mp_set_eu.command).unwrap(),
            CommandRequest::MirrorPresetSet { preset } if preset == "eu_west"
        ));

        let settings_get = Cli::try_parse_from(["wpmmcc-dev", "settings", "projects-dir-get"]).unwrap();
        assert!(matches!(
            build_command_request(settings_get.command).unwrap(),
            CommandRequest::SettingsProjectsDirGet
        ));
        let settings_set = Cli::try_parse_from([
            "wpmmcc-dev",
            "settings",
            "projects-dir-set",
            "--dir",
            "/tmp/wpmmcc-new-projects",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(settings_set.command).unwrap(),
            CommandRequest::SettingsProjectsDirSet { dir } if dir == "/tmp/wpmmcc-new-projects"
        ));
        let git_id_get =
            Cli::try_parse_from(["wpmmcc-dev", "projects", "git-identity-get"]).unwrap();
        assert!(matches!(
            build_command_request(git_id_get.command).unwrap(),
            CommandRequest::ProjectGitIdentityGet
        ));
        let git_id_set = Cli::try_parse_from([
            "wpmmcc-dev",
            "projects",
            "git-identity-set",
            "--name",
            "T07 Human",
            "--email",
            "t07@wpmmcc.dev",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(git_id_set.command).unwrap(),
            CommandRequest::ProjectGitIdentitySet {
                user_name,
                user_email,
            } if user_name == "T07 Human" && user_email == "t07@wpmmcc.dev"
        ));

        let mr_route = Cli::try_parse_from([
            "wpmmcc-dev",
            "mirror-route",
            "--probe",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(mr_route.command).unwrap(),
            CommandRequest::MirrorRouteStatus { probe: true }
        ));

        let reg_sync = Cli::try_parse_from([
            "wpmmcc-dev",
            "registry",
            "sync",
            "--force",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(reg_sync.command).unwrap(),
            CommandRequest::RegistrySyncOfficial { api_base_url: None, force: true }
        ));

        let rt_ver = Cli::try_parse_from([
            "wpmmcc-dev",
            "runtime",
            "install",
            "--tool",
            "node",
            "--version",
            "20",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(rt_ver.command).unwrap(),
            CommandRequest::RuntimeInstall { tool_id, version, .. } if tool_id == "node" && version.as_deref() == Some("20")
        ));

        let m_res = Cli::try_parse_from([
            "wpmmcc-dev",
            "mirror-resolve",
            "--kind",
            "pypi",
            "--query",
            "fastapi",
            "--version",
            ">=0.110",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(m_res.command).unwrap(),
            CommandRequest::MirrorResolve { kind, query, version, .. } if kind == "pypi" && query == "fastapi" && version.as_deref() == Some(">=0.110")
        ));

        let m_compat = Cli::try_parse_from([
            "wpmmcc-dev",
            "mirror-compat",
            "--check-remote",
            "--tool",
            "python",
            "--version",
            "3.11",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(m_compat.command).unwrap(),
            CommandRequest::MirrorCompatCheck { check_remote: true, target_tool, target_version, .. }
                if target_tool.as_deref() == Some("python") && target_version.as_deref() == Some("3.11")
        ));

        let r_probe = Cli::try_parse_from([
            "wpmmcc-dev",
            "--profile",
            "daemon-prof",
            "remote",
            "probe",
            "--plan-profile",
            "stg",
        ])
        .unwrap();
        assert_eq!(r_probe.profile.as_deref(), Some("daemon-prof"));
        assert!(matches!(
            build_command_request(r_probe.command).unwrap(),
            CommandRequest::RemoteProbe { profile_name } if profile_name.as_deref() == Some("stg")
        ));

        let r_prop = Cli::try_parse_from([
            "wpmmcc-dev",
            "--profile",
            "daemon-prof",
            "remote",
            "plan",
            "propose",
            "--summary",
            "Bind web to stg-1",
            "--plan-profile",
            "stg",
            "--service-id",
            "web",
            "--target-id",
            "stg-1",
        ])
        .unwrap();
        assert_eq!(r_prop.profile.as_deref(), Some("daemon-prof"));
        assert!(matches!(
            build_command_request(r_prop.command).unwrap(),
            CommandRequest::RemotePlanPropose { plan_profile, .. } if plan_profile.profile_name == "stg" && plan_profile.bindings.len() == 1
        ));

        let r_deploy = Cli::try_parse_from([
            "wpmmcc-dev",
            "--profile",
            "daemon-prof",
            "--ui-ticket",
            "tkt_1.sig",
            "remote",
            "deploy",
            "--plan-profile",
            "prd",
            "--version",
            "1.2.3",
        ])
        .unwrap();
        assert_eq!(r_deploy.profile.as_deref(), Some("daemon-prof"));
        assert_eq!(r_deploy.ui_nonce.as_deref(), Some("tkt_1.sig"));
        assert!(matches!(
            build_command_request(r_deploy.command).unwrap(),
            CommandRequest::RemoteDeploy { profile_name, version } if profile_name.as_deref() == Some("prd") && version.as_deref() == Some("1.2.3")
        ));

        let r_logs = Cli::try_parse_from([
            "wpmmcc-dev",
            "remote",
            "logs",
            "--service-id",
            "api",
            "--tail",
            "120",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(r_logs.command).unwrap(),
            CommandRequest::RemoteLogs { service_id, tail: Some(120), .. } if service_id == "api"
        ));
    }

    /// T04: `projects resources` and `associated list` both map to project.resources.list.
    #[test]
    fn t04_cli_parses_project_resources_and_associated_list() {
        let via_projects = Cli::try_parse_from(["wpmmcc-dev", "projects", "resources"]).unwrap();
        assert!(matches!(
            build_command_request(via_projects.command).unwrap(),
            CommandRequest::ProjectResourcesList
        ));
        let via_associated =
            Cli::try_parse_from(["wpmmcc-dev", "associated", "list"]).unwrap();
        assert!(matches!(
            build_command_request(via_associated.command).unwrap(),
            CommandRequest::ProjectResourcesList
        ));
        assert_eq!(
            CommandRequest::ProjectResourcesList.command_id(),
            "project.resources.list"
        );
        assert!(CommandRequest::ProjectResourcesList
            .descriptor()
            .mcp_tool_name
            .is_none());
    }

    /// T14/T15: CLI-only env contrast + managed bind/unbind map to protocol command ids.
    #[test]
    fn t14_t15_cli_parses_env_contrast_and_managed_env_commands() {
        let contrast = Cli::try_parse_from([
            "wpmmcc-dev",
            "env",
            "contrast",
            "--left-id",
            "env_a",
            "--left-status",
            "ready",
            "--right-id",
            "env_b",
            "--right-status",
            "blocked",
            "--left-image",
            "nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--task-label",
            "first business UI",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(contrast.command).unwrap(),
            CommandRequest::EnvContrastBuild {
                left,
                right,
                task_label: Some(label),
            } if left.env_id == "env_a"
                && left.status == "ready"
                && right.env_id == "env_b"
                && right.status == "blocked"
                && left.image_refs.len() == 1
                && label == "first business UI"
        ));

        let bind = Cli::try_parse_from([
            "wpmmcc-dev",
            "env",
            "managed-bind",
            "--env-project-id",
            "env_standalone_1",
            "--project-id",
            "proj_a",
            "--root",
            "/tmp/wpmmcc-fixture/env_standalone_1",
            "--compose",
            "wpmmcc-env-standalone-1",
            "--lease-ns",
            "env_standalone_1",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(bind.command).unwrap(),
            CommandRequest::EnvManagedBind {
                env_project_id,
                project_id,
                worktree_id: None,
                ..
            } if env_project_id == "env_standalone_1" && project_id == "proj_a"
        ));

        let unbind = Cli::try_parse_from([
            "wpmmcc-dev",
            "env",
            "managed-unbind",
            "--env-project-id",
            "env_standalone_1",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(unbind.command).unwrap(),
            CommandRequest::EnvManagedUnbind {
                env_project_id,
                require_stopped: false,
                retain_running: false,
                delete_volumes: false,
            } if env_project_id == "env_standalone_1"
        ));

        let retain = Cli::try_parse_from([
            "wpmmcc-dev",
            "env",
            "managed-unbind",
            "--env-project-id",
            "env_standalone_1",
            "--retain-running",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(retain.command).unwrap(),
            CommandRequest::EnvManagedUnbind {
                retain_running: true,
                require_stopped: false,
                delete_volumes: false,
                ..
            }
        ));
    }

    /// T08: CLI JSON `error.code` for `template.demo.*` must be the same SCREAMING_SNAKE_CASE
    /// string forms consumed by desktop/bridge (`ErrorCode` / `extractErrorCode`).
    #[test]
    fn t08_template_demo_cli_json_error_codes_match_protocol_bridge_forms() {
        use wpmmcc_protocol::ALL_COMMAND_DESCRIPTORS;

        let demo_ids: Vec<&str> = ALL_COMMAND_DESCRIPTORS
            .iter()
            .map(|d| d.command_id)
            .filter(|id| id.starts_with("template.demo."))
            .collect();
        assert_eq!(
            demo_ids,
            vec![
                "template.demo.run",
                "template.demo.list",
                "template.demo.stop",
                "template.demo.promote",
            ]
        );

        // Permission prompt, conflict, timeout/busy, not-found — same classification across CLI JSON & UI.
        let fixtures = [
            (
                ErrorCode::AuthHumanApprovalRequired,
                "AUTH_HUMAN_APPROVAL_REQUIRED",
            ),
            (ErrorCode::VersionConflict, "VERSION_CONFLICT"),
            (ErrorCode::LeaseConflict, "LEASE_CONFLICT"),
            (ErrorCode::ResourceBusy, "RESOURCE_BUSY"),
            (ErrorCode::InvalidParams, "INVALID_PARAMS"),
            (
                ErrorCode::GuardrailPathOutOfSandbox,
                "GUARDRAIL_PATH_OUT_OF_SANDBOX",
            ),
            (ErrorCode::ProjectNotFound, "PROJECT_NOT_FOUND"),
        ];

        for command_id in demo_ids {
            let desc = ALL_COMMAND_DESCRIPTORS
                .iter()
                .find(|d| d.command_id == command_id)
                .expect("descriptor");
            let expected_permission = if command_id == "template.demo.list" {
                wpmmcc_protocol::PermissionLevel::L0Read
            } else {
                wpmmcc_protocol::PermissionLevel::L3HumanOnly
            };
            assert_eq!(desc.permission, expected_permission, "{command_id}");
            assert!(desc.mcp_tool_name.is_none());
            assert!(desc
                .supported_surfaces
                .contains(&wpmmcc_protocol::CommandSurface::Cli));
            assert!(desc
                .supported_surfaces
                .contains(&wpmmcc_protocol::CommandSurface::Ui));

            for (code, expected) in fixtures {
                let env = CommandEnvelope::<serde_json::Value>::failure(
                    command_id,
                    Some(format!("op_demo_{command_id}")),
                    CommandError {
                        code,
                        message: format!("{command_id} fixture"),
                        hint: "t08".into(),
                        retryable: matches!(
                            code,
                            ErrorCode::ResourceBusy
                                | ErrorCode::VersionConflict
                                | ErrorCode::LeaseConflict
                        ),
                    },
                    ResponseMeta::default(),
                );
                let raw = serde_json::to_string(&env).expect("cli json");
                let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
                assert_eq!(parsed["ok"], false);
                assert_eq!(parsed["command_id"], command_id);
                assert_eq!(
                    parsed["error"]["code"].as_str(),
                    Some(expected),
                    "{command_id} code wire form"
                );
                assert!(parsed["data"].is_null());
                // Round-trip through protocol types (same as Owner → CLI --json path).
                let round: CommandEnvelope<serde_json::Value> =
                    serde_json::from_str(&raw).unwrap();
                assert!(!round.ok);
                assert_eq!(round.error.as_ref().unwrap().code, code);
            }
        }
    }

    /// T08: undelivered `--bundle-out` must flip success → structured failure (non-zero exit path).
    #[test]
    fn t08_validate_bundle_out_write_failure_does_not_claim_success() {
        let tmp = std::env::temp_dir().join(format!(
            "wpmmcc-t08-bundle-out-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let ok_env = CommandEnvelope::success(
            "template.validate",
            Some("proj_t08".into()),
            serde_json::json!({
                "bundle": {"schema_version": "1.0", "passed": true},
                "level": "static"
            }),
            vec![],
            ResponseMeta {
                duration_ms: 12,
                truncated: false,
                untrusted_log_excerpt: None,
                full_log_path: None,
            },
        );

        let good_path = tmp.join("evidence.json");
        let delivered = finalize_validate_bundle_out(
            ok_env.clone(),
            Some(good_path.to_string_lossy().as_ref()),
        );
        assert!(delivered.ok, "writable path must keep success");
        assert!(good_path.is_file());
        let written: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&good_path).unwrap()).unwrap();
        assert_eq!(written["passed"], true);

        // Directory-as-file → write fails; must not claim delivery success.
        let blocked = finalize_validate_bundle_out(
            ok_env,
            Some(tmp.to_string_lossy().as_ref()),
        );
        assert!(!blocked.ok, "write failure must clear ok");
        assert!(blocked.data.is_none(), "must not surface undelivered payload as data");
        let err = blocked.error.as_ref().expect("structured error");
        assert_eq!(err.code, ErrorCode::InternalError);
        let raw = serde_json::to_string(&blocked).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["error"]["code"], "INTERNAL_ERROR");
        assert_eq!(parsed["command_id"], "template.validate");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cli_vault_passphrase_fails_closed_without_tty_or_env() {
        let env_pw = std::env::var("WPMMCC_VAULT_PASSPHRASE").ok();
        if env_pw.as_deref().is_some_and(|s| !s.is_empty()) {
            return;
        }
        // Explicit arg always succeeds.
        assert_eq!(
            resolve_cli_vault_passphrase(Some("cli-secret"), "pw:", "vault.unlock").unwrap(),
            "cli-secret"
        );
        // Without explicit arg, env, or TTY, resolve_cli_vault_passphrase_with fails closed with VaultLocked.
        let err = resolve_cli_vault_passphrase_with(None, None, false, "pw:", "vault.unlock")
            .unwrap_err();
        assert_eq!(err.1.code, ErrorCode::VaultLocked);
        assert_eq!(
            resolve_cli_vault_passphrase_with(
                None,
                Some("env-secret"),
                false,
                "pw:",
                "vault.unlock"
            )
            .unwrap(),
            "env-secret"
        );
    }

    #[test]
    fn phase2b_cli_parses_all_new_8_commands() {
        let ind_list = Cli::try_parse_from([
            "wpmmcc-dev",
            "industry-solutions",
            "list",
            "--industry-key",
            "ecommerce-retail",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(ind_list.command).unwrap(),
            CommandRequest::CatalogIndustrySolutionsList { industry_key: Some(k), .. } if k == "ecommerce-retail"
        ));

        let ind_inst = Cli::try_parse_from([
            "wpmmcc-dev",
            "industry-solutions",
            "install",
            "--solution-id",
            "sol_ecom_1",
            "--agent",
            "claude",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(ind_inst.command).unwrap(),
            CommandRequest::CatalogIndustrySolutionsInstall { req } if req.solution_id == "sol_ecom_1"
        ));

        let mcp_plat = Cli::try_parse_from(["wpmmcc-dev", "mcp-platforms", "--region", "cn"]).unwrap();
        assert!(matches!(
            build_command_request(mcp_plat.command).unwrap(),
            CommandRequest::McpPlatformsCatalogList { region: Some(r), .. } if r == "cn"
        ));

        let dc_conn = Cli::try_parse_from([
            "wpmmcc-dev",
            "data-connection",
            "connect",
            "--platform-id",
            "feishu",
            "--app-name",
            "Feishu App",
            "--token",
            "tok_1",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(dc_conn.command).unwrap(),
            CommandRequest::DataConnectionConnect { req } if req.platform_id == "feishu"
        ));

        let dc_grant = Cli::try_parse_from([
            "wpmmcc-dev",
            "data-connection",
            "grant",
            "--app-id",
            "fapp_1",
            "--subject-type",
            "agent",
            "--subject-id",
            "claude",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(dc_grant.command).unwrap(),
            CommandRequest::DataConnectionGrant { req } if req.app_id == "fapp_1"
        ));

        let sim_get = Cli::try_parse_from(["wpmmcc-dev", "simulation-mode", "get"]).unwrap();
        assert!(matches!(
            build_command_request(sim_get.command).unwrap(),
            CommandRequest::SimulationModeGet
        ));

        let sim_set = Cli::try_parse_from([
            "wpmmcc-dev",
            "simulation-mode",
            "set",
            "--enabled",
            "--mock-service-url",
            "http://127.0.0.1:18990",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(sim_set.command).unwrap(),
            CommandRequest::SimulationModeSet { enabled: true, mock_service_url: Some(u) } if u == "http://127.0.0.1:18990"
        ));

        let dc_inv = Cli::try_parse_from([
            "wpmmcc-dev",
            "data-connection",
            "invoke",
            "--app-id",
            "fapp_1",
            "--tool",
            "search_docs",
            "--args-json",
            r#"{"q":"ok"}"#,
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(dc_inv.command).unwrap(),
            CommandRequest::DataConnectionInvoke { app_id, tool_name, .. } if app_id == "fapp_1" && tool_name == "search_docs"
        ));
    }

    #[test]
    fn phase2c_cli_parses_workflow_and_byo_model_commands() {
        let wf_list = Cli::try_parse_from(["wpmmcc-dev", "workflow", "list"]).unwrap();
        assert!(matches!(
            build_command_request(wf_list.command).unwrap(),
            CommandRequest::WorkflowList { workspace_id: None }
        ));

        let wf_insp = Cli::try_parse_from([
            "wpmmcc-dev",
            "workflow",
            "inspect",
            "--workflow-id",
            "wf_1",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(wf_insp.command).unwrap(),
            CommandRequest::WorkflowInspect { workflow_id, .. } if workflow_id == "wf_1"
        ));

        let wf_trig = Cli::try_parse_from([
            "wpmmcc-dev",
            "workflow",
            "trigger",
            "--workflow-id",
            "wf_1",
            "--inputs-json",
            r#"{"env":"staging"}"#,
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(wf_trig.command).unwrap(),
            CommandRequest::WorkflowTrigger { workflow_id, inputs, .. }
                if workflow_id == "wf_1" && inputs["env"] == "staging"
        ));

        let byo_up = Cli::try_parse_from([
            "wpmmcc-dev",
            "byo-model",
            "upsert",
            "--name",
            "Local CPA",
            "--provider-kind",
            "openai",
            "--base-url",
            "http://127.0.0.1:18080/v1",
            "--model",
            "custom-gpt",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(byo_up.command).unwrap(),
            CommandRequest::ByoModelConfigUpsert { req }
                if req.provider_kind == "openai" && req.model == "custom-gpt"
        ));

        let tun_cli = Cli::try_parse_from([
            "wpmmcc-dev",
            "tunnel",
            "caddy-deploy",
            "--workspace-id",
            "personal",
            "--target-host-id",
            "local",
            "--domain",
            "app.example.com",
            "--upstream-port",
            "18080",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(tun_cli.command).unwrap(),
            CommandRequest::TunnelCaddyDeploy { req }
                if req.domains == vec!["app.example.com".to_string()] && req.upstream_port == Some(18080)
        ));

        let bak_cli = Cli::try_parse_from([
            "wpmmcc-dev",
            "backup-plan",
            "upsert",
            "--name",
            "nightly-minio",
            "--target-provider",
            "minio",
            "--endpoint",
            "http://127.0.0.1:9000",
            "--bucket-or-root",
            "wpm-bak",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(bak_cli.command).unwrap(),
            CommandRequest::BackupPlanUpsert { req }
                if req.target_provider == BackupProviderKind::Minio && req.encrypt
        ));

        let git_cli = Cli::try_parse_from([
            "wpmmcc-dev",
            "git",
            "deploy-gitea",
            "--workspace-id",
            "org_1",
            "--target-host-id",
            "srv-1",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(git_cli.command).unwrap(),
            CommandRequest::GitOrgGiteaDeploy { req }
                if req.target_host_id == "srv-1"
        ));

        let tpl_cli = Cli::try_parse_from([
            "wpmmcc-dev",
            "org-template",
            "policy-update",
            "--workspace-id",
            "org_1",
            "--max-template-bytes",
            "2147483648",
        ])
        .unwrap();
        assert!(matches!(
            build_command_request(tpl_cli.command).unwrap(),
            CommandRequest::OrgTemplatePolicyUpdate { workspace_id, policy }
                if workspace_id == "org_1" && policy.max_template_bytes == 2_147_483_648
        ));
    }
}
