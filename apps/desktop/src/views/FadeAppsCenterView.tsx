import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  Archive,
  ArrowUpCircle,
  Code2,
  ExternalLink,
  LayoutGrid,
  Play,
  RotateCcw,
  Square,
  Trash2,
} from "lucide-react";
import {
  fetchFadeApps,
  fetchFadeTemplateCatalog,
  type FadeAppBackupRecordDto,
  type FadeAppTargetDto,
  type FadeAppUninstallPreviewDto,
  type FadeApplicationDto,
  type FadeDeploymentDto,
  type FadeEvaluatedTemplateDto,
  type FadeReleaseDto,
  type FadeRetainedAppDataDto,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { useI18n } from "../i18n";
import { dispatch } from "../services/bridge";
import { Badge, Button, Panel, PanelHeader } from "../shell/primitives";

interface Props {
  activeWorkspace: FadeWorkspaceDto;
  refreshToken: number;
  prefillTemplateId?: string | null;
  onClearPrefillTemplate?: () => void;
  onProjectsChanged: () => void;
  onOpenProjectDir: (dir: string) => void;
  initialRetainedAppData?: FadeRetainedAppDataDto[];
}

const localTemplates = new Set(["tpl_official_wordpress_site", "tpl_official_n8n_workflows"]);

export function FadeRetainedAppDataSection({ items }: { items: FadeRetainedAppDataDto[] }) {
  const { t } = useI18n();
  if (items.length === 0) return null;
  return (
    <Panel data-testid="fade-apps-retained-data-panel" className="p-4 space-y-3">
      <PanelHeader
        title={t("fadeAppsRetainedTitle")}
        action={<Badge tone="warn">{items.length}</Badge>}
      />
      <p
        data-testid="fade-apps-retained-data-notice"
        className="rounded-lg border border-amber-200 bg-amber-50/70 px-3 py-2 text-xs text-amber-900"
      >
        {t("fadeAppsRetainedNotice")}
      </p>
      <div className="space-y-2">
        {items.map((item) => (
          <div
            key={`${item.app_id}-${item.deployment_id}`}
            data-testid={`fade-retained-app-${item.deployment_id}`}
            className="rounded-lg border border-ink-200/80 bg-ink-50/50 px-3 py-2.5 text-xs text-ink-700 space-y-1"
          >
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-ink-900">{item.app_name}</span>
              <Badge tone="neutral">
                {t("fadeAppsRetainedVersion")}: v{item.release_version}
              </Badge>
            </div>
            <div className="font-mono text-[11px] text-ink-600 break-all">
              {t("fadeAppsRetainedVolumes")}: {item.volume_names.join(", ") || "-"}
            </div>
            <div className="text-[11px] text-ink-500">
              {t("fadeAppsRetainedAt")}: {item.retained_at}
            </div>
          </div>
        ))}
      </div>
    </Panel>
  );
}

export default function FadeAppsCenterView({
  activeWorkspace,
  refreshToken,
  prefillTemplateId = null,
  onClearPrefillTemplate,
  onProjectsChanged,
  onOpenProjectDir,
  initialRetainedAppData = [],
}: Props) {
  const { t } = useI18n();
  const [apps, setApps] = useState<FadeApplicationDto[]>([]);
  const [releases, setReleases] = useState<FadeReleaseDto[]>([]);
  const [deployments, setDeployments] = useState<FadeDeploymentDto[]>([]);
  const [backups, setBackups] = useState<FadeAppBackupRecordDto[]>([]);
  const [retainedAppData, setRetainedAppData] = useState<FadeRetainedAppDataDto[]>(initialRetainedAppData);
  const [catalogTemplates, setCatalogTemplates] = useState<FadeEvaluatedTemplateDto[]>([]);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [noticeBanner, setNoticeBanner] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Direct install form (`F04-02`)
  const [templateId, setTemplateId] = useState(
    prefillTemplateId || "tpl_official_wordpress_site"
  );
  const [appName, setAppName] = useState("Portal App");
  const [trialConfirmed, setTrialConfirmed] = useState(false);
  const [hostPort, setHostPort] = useState("18890");
  const [targets, setTargets] = useState<FadeAppTargetDto[]>([]);
  const [targetsUnavailable, setTargetsUnavailable] = useState(false);
  const [installHost, setInstallHost] = useState("local");
  const [restoreHost, setRestoreHost] = useState("local");
  const [restorePort, setRestorePort] = useState("");
  const [moveHost, setMoveHost] = useState("");
  const requestVersion = useRef(0);
  const installDriver = installHost === "local" ? "docker_compose" : "remote_ssh_compose";

  // Uninstall impact preview (`F04-05`)
  const [uninstallPreview, setUninstallPreview] = useState<FadeAppUninstallPreviewDto | null>(null);

  useEffect(() => {
    if (prefillTemplateId && prefillTemplateId.trim()) {
      setTemplateId(prefillTemplateId.trim());
      onClearPrefillTemplate?.();
    }
  }, [prefillTemplateId, onClearPrefillTemplate]);

  const loadApps = useCallback(async () => {
    const version = ++requestVersion.current;
    try {
      setErrorBanner(null);
      const [rep, cat] = await Promise.all([
        fetchFadeApps(activeWorkspace.workspace_id),
        fetchFadeTemplateCatalog(activeWorkspace.workspace_id, "app_template").catch(() => []),
      ]);
      if (version !== requestVersion.current) return;
      setTargets(rep.remote_targets);
      setTargetsUnavailable(!rep.remote_targets_available);
      setApps(rep.applications);
      setReleases(rep.releases);
      setDeployments(rep.deployments);
      setBackups(rep.backups);
      setRetainedAppData(rep.retained_app_data);
      setCatalogTemplates(cat.filter((c) => localTemplates.has(c.entry.template_id)));
    } catch (err) {
      if (version !== requestVersion.current) return;
      setTargets([]);
      setTargetsUnavailable(true);
      setApps([]);
      setReleases([]);
      setDeployments([]);
      setBackups([]);
      setRetainedAppData([]);
      setUninstallPreview(null);
      setCatalogTemplates([]);
      const msg = err instanceof Error ? err.message : String(err ?? "");
      setErrorBanner(msg);
    }
  }, [activeWorkspace.workspace_id]);

  useEffect(() => {
    void loadApps();
    return () => { requestVersion.current += 1; };
  }, [loadApps, refreshToken]);

  const selected = catalogTemplates.find((c) => c.entry.template_id === templateId);
  const selectedTemplateTier = selected?.effective_maturity ?? "T0";
  const available = (host: string) => host === "local" || targets.some((target) => target.target_id === host);
  const canInstall = available(installHost) &&
    (selectedTemplateTier === "T2" ? trialConfirmed : !!selected?.allows_verified_one_click);
  useEffect(() => setTrialConfirmed(false), [activeWorkspace.workspace_id, templateId, selected?.entry.version, installHost]);

  const confirmTarget = (action: string, app: string, host: string, port: number) => {
    if (host === "local") return true;
    const target = targets.find((item) => item.target_id === host);
    if (!target) {
      setErrorBanner(t("fadeAppsNoTargets"));
      return false;
    }
    const prompt = action === "migrate" ? "fadeAppsConfirmMove" :
      action === "rollback" ? "fadeAppsConfirmRollback" : "fadeAppsConfirmRemote";
    return window.confirm(t(prompt, {
      action, app, host, port, workspace: activeWorkspace.workspace_id, tier: target.env_tier,
    }));
  };

  const hostOptions = (host: string) => (
    <>
      <option value="local">local</option>
      {!available(host) && <option disabled value={host}>{host} ({t("fadeAppsNoTargets")})</option>}
      {targets.map((item) => (
        <option key={item.target_id} value={item.target_id}>{item.target_id} ({item.env_tier})</option>
      ))}
    </>
  );

  const handleDirectInstall = async () => {
    if (!canInstall) return;
    const portNum = Number(hostPort);
    if (!appName.trim() || !Number.isInteger(portNum) || portNum <= 0 || portNum > 65535) {
      setErrorBanner("INVALID_PARAMS: valid application name and port (1..65535) required");
      return;
    }
    if (!confirmTarget("install", appName.trim(), installHost, portNum)) return;
    setBusy(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    try {
      const res = await dispatch(null, {
        command: "fade_app_install_direct",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          template_id: templateId.trim(),
          app_name: appName.trim(),
          target_host_id: installHost,
          host_port: portNum,
          driver_kind: installDriver,
          allow_try_install_t2: selectedTemplateTier === "T2" && trialConfirmed,
        },
      });
      if (!res.ok) {
        setErrorBanner(`${res.error?.code ?? "INSTALL_FAILED"}: ${res.error?.message ?? ""}`);
      } else {
        setNoticeBanner(`${appName.trim()} -> ${installHost}:${portNum} (${selectedTemplateTier})`);
        await loadApps();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleDeployAction = async (
    action: string,
    appId: string,
    opts?: {
      deploymentId?: string | null;
      releaseId?: string | null;
      backupId?: string | null;
    }
  ) => {
    const matches = deployments.filter((dep) => dep.app_id === appId &&
      (!opts?.deploymentId || opts.deploymentId === dep.deployment_id));
    const dep = matches.length === 1 ? matches[0] : undefined;
    const restoring = action === "restore";
    const host = restoring ? restoreHost : action === "migrate" ? moveHost : dep?.target_host_id;
    const port = restoring ? Number(restorePort) : dep?.host_port;
    if (restoring && (!available(restoreHost) || !port || !Number.isInteger(port) || port < 1 || port > 65535 ||
      deployments.some((item) => item.target_host_id === host && item.host_port === port))) {
      setErrorBanner(t("fadeAppsRestoreInvalid"));
      return;
    }
    if (!["probe_health", "uninstall_preview"].includes(action)) {
      if (!host || !port) {
        setErrorBanner("INVALID_PARAMS: deployment_id");
        return;
      }
      if (!confirmTarget(action, appId, host, port)) return;
    }
    setBusy(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    try {
      const res = await dispatch(null, {
        command: "fade_app_deploy_manage",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          action,
          app_id: appId,
          deployment_id: restoring ? null : dep?.deployment_id ?? opts?.deploymentId ?? null,
          release_id: opts?.releaseId ?? null,
          target_host_id: host ?? null,
          host_port: restoring ? port ?? null : null,
          driver_kind: null,
          backup_id: opts?.backupId ?? null,
          delete_volumes: false,
          delete_project: false,
          is_emergency_recovery: false,
        },
      });
      if (!res.ok) {
        setErrorBanner(`${res.error?.code ?? "DEPLOY_ACTION_FAILED"}: ${res.error?.message ?? ""}`);
        return;
      }
      if (action === "uninstall_preview" && res.data && typeof res.data === "object") {
        const preview = (res.data as { uninstall_preview?: FadeAppUninstallPreviewDto })
          .uninstall_preview;
        if (preview) {
          setUninstallPreview(preview);
        }
      } else if (action === "uninstall") {
        setUninstallPreview(null);
      } else {
        setNoticeBanner(`${action}: app=${appId}`);
      }
      await loadApps();
    } finally {
      setBusy(false);
    }
  };

  const handleConvertToProject = async (app: FadeApplicationDto) => {
    setBusy(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    try {
      const displayName = app.name || app.envelope.display_name;
      const res = await dispatch(null, {
        command: "fade_app_convert_to_project",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          app_id: app.app_id,
          new_project_name: `${displayName}-dev`,
        },
      });
      if (!res.ok) {
        setErrorBanner(`${res.error?.code ?? "Q08_DENIED"}: ${res.error?.message ?? ""}`);
        return;
      }
      onProjectsChanged();
      const dataObj = (res.data ?? {}) as {
        project_root?: string;
        project?: { project_dir?: string };
      };
      const createdDir = dataObj.project_root || dataObj.project?.project_dir || "";
      if (createdDir) {
        onOpenProjectDir(createdDir);
      } else {
        await loadApps();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleStatelessAgentFollowup = async (
    app: FadeApplicationDto,
    dep: FadeDeploymentDto
  ) => {
    setBusy(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    try {
      const assignRes = await dispatch(null, {
        command: "ade_task_assign",
        params: {
          scope_kind: "application",
          target_project_dir: null,
          app_id: app.app_id,
          deployment_id: dep.deployment_id,
          lifecycle_mode: "stateless_followup",
          item_kind: "app_business_monitor",
          item_id: `APP-MON-${app.app_id}`,
          title: `${app.name} Runtime Business Follow-up`,
          assigned_agent_id: "claude-code",
          container_id: dep.container_id ?? null,
          env_stage: "prod",
          execution_rules:
            "Monitor live HTTP /health endpoint and paired container state without mutating source repositories.",
          status: null,
          follow_up_message: null,
        },
      });
      if (!assignRes.ok || !assignRes.data) {
        setErrorBanner(
          `${assignRes.error?.code ?? "ADE_ASSIGN_FAILED"}: ${assignRes.error?.message ?? ""}`
        );
        return;
      }
      const assignmentId =
        (
          assignRes.data as {
            assignment?: { assignment_id?: string };
          }
        ).assignment?.assignment_id ?? "";
      if (!assignmentId) return;
      const execRes = await dispatch(null, {
        command: "ade_task_execute",
        params: {
          assignment_id: assignmentId,
          simulate_quota_failover: false,
          bound_skill_ids: null,
        },
      });
      if (!execRes.ok) {
        setErrorBanner(
          `${execRes.error?.code ?? "ADE_EXEC_FAILED"}: ${execRes.error?.message ?? ""}`
        );
        return;
      }
      const payload = (execRes.data ?? {}) as {
        round?: number;
        assignment?: { last_health_snapshot?: string | null };
      };
      setNoticeBanner(
        t("fadeAppsAgentFollowupDone", {
          round: payload.round ?? 1,
          summary: payload.assignment?.last_health_snapshot ?? "ok",
        })
      );
      await loadApps();
    } finally {
      setBusy(false);
    }
  };

  const templateOptions =
    catalogTemplates.length > 0
      ? catalogTemplates.map((c) => ({
          id: c.entry.template_id,
          label: `${c.entry.name} (${c.effective_maturity})`,
        }))
      : [{ id: templateId, label: templateId }];

  return (
    <div data-testid="fade-apps-workbench" className="space-y-4">
      <Panel>
        <PanelHeader title={t("fadeAppsTitle")} desc={t("fadeAppsSubtitle")} />
        <div className="space-y-3 px-4 py-4">
          <div className="text-xs font-semibold text-ink-800">{t("fadeAppsDirectInstallTitle")}</div>
          <div className="grid gap-2.5 md:grid-cols-5">
            <select
              data-testid="fade-apps-template-select"
              value={templateId}
              onChange={(e) => setTemplateId(e.target.value)}
              className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
            >
              {templateOptions.map((opt) => (
                <option key={opt.id} value={opt.id}>
                  {opt.label}
                </option>
              ))}
            </select>
            <input
              data-testid="fade-apps-name-input"
              type="text"
              value={appName}
              onChange={(e) => setAppName(e.target.value)}
              placeholder={t("fadeAppsNamePlaceholder")}
              className="rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
            />
            <select
              data-testid="fade-apps-host-input"
              aria-label={t("fadeAppsTarget")}
              value={installHost}
              disabled={busy}
              onChange={(e) => setInstallHost(e.target.value)}
              className="rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
            >
              {hostOptions(installHost)}
            </select>
            <input
              data-testid="fade-apps-port-input"
              type="number"
              value={hostPort}
              onChange={(e) => setHostPort(e.target.value)}
              placeholder={t("fadeAppsPortPlaceholder")}
              className="rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
            />
            <select
              data-testid="fade-apps-driver-select"
              value={installDriver}
              disabled
              className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
            >
              <option value={installDriver}>{installDriver}</option>
            </select>
          </div>
          {targetsUnavailable && <p role="status" className="text-xs text-ink-700">{t("fadeAppsNoTargets")}</p>}
          {backups.some((backup) => backup.format_version === 1) && (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <label>{t("fadeAppsRestoreBtn")} · {t("fadeAppsTarget")}
                <select data-testid="fade-apps-restore-host" disabled={busy} value={restoreHost}
                  className="ml-2 rounded-lg border border-ink-200 px-2 py-1.5"
                  onChange={(event) => setRestoreHost(event.target.value)}>
                  {hostOptions(restoreHost)}
                </select>
              </label>
              <label>{t("fadeAppsRestorePort")}
                <input data-testid="fade-apps-restore-port" type="number" min={1} max={65535}
                  className="ml-2 rounded-lg border border-ink-200 px-2 py-1.5"
                  disabled={busy} value={restorePort} onChange={(event) => setRestorePort(event.target.value)} />
              </label>
            </div>
          )}
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[11px] text-ink-500">
              {`workspace=${activeWorkspace.workspace_id} · tier=${selectedTemplateTier}`}
            </span>
            {selectedTemplateTier === "T2" && (
              <label className="text-xs text-ink-700">
                <input type="checkbox" checked={trialConfirmed} onChange={(e) => setTrialConfirmed(e.target.checked)} />
                {t("fadeAppsTryUnverified")}
              </label>
            )}
            <Button
              size="sm"
              data-testid="fade-apps-direct-install-btn"
              disabled={busy || !canInstall}
              onClick={() => void handleDirectInstall()}
            >
              <Play className="h-3.5 w-3.5" />
              <span>{t("fadeAppsDirectInstallBtn")}</span>
            </Button>
          </div>
        </div>
      </Panel>

      {errorBanner && (
        <div
          data-testid="fade-apps-error-banner"
          className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 font-mono text-xs text-rose-800"
        >
          {errorBanner}
        </div>
      )}

      {noticeBanner && (
        <div
          data-testid="fade-apps-notice-banner"
          className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-2.5 font-mono text-xs text-emerald-900"
        >
          {noticeBanner}
        </div>
      )}

      {uninstallPreview && (
        <div
          data-testid="fade-apps-uninstall-preview"
          className="space-y-2 rounded-xl border border-amber-300 bg-amber-50 p-4 text-xs text-amber-950"
        >
          <div className="font-semibold">{uninstallPreview.impact_summary}</div>
          <div className="font-mono text-[11px]">
            {`retained_project=${uninstallPreview.retained_source_project_id ?? "none"} · retained_volumes=${uninstallPreview.retained_data_volume_ids.join(",") || "none"} · released_ports=${uninstallPreview.host_ports_to_release.join(",") || "none"}`}
          </div>
          <div className="flex gap-2">
            <Button
              size="sm"
              data-testid="fade-apps-confirm-uninstall-btn"
              disabled={busy}
              onClick={() => void handleDeployAction("uninstall", uninstallPreview.app_id)}
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>{t("fadeAppsConfirmUninstallBtn")}</span>
            </Button>
            <Button size="sm" variant="secondary" onClick={() => setUninstallPreview(null)}>
              <span>{t("close")}</span>
            </Button>
          </div>
        </div>
      )}

      {apps.length === 0 ? (
        <Panel>
          <div
            data-testid="fade-apps-empty"
            className="flex items-center gap-2.5 px-4 py-6 text-xs text-ink-500"
          >
            <LayoutGrid className="h-4 w-4 text-ink-400" />
            <span>{t("fadeAppsEmpty")}</span>
          </div>
        </Panel>
      ) : (
        <div className="space-y-3">
          {apps.map((app) => {
            const appReleases = releases.filter((r) => r.app_id === app.app_id);
            const appDeployments = deployments.filter((d) => d.app_id === app.app_id);
            const appBackups = backups.filter((b) => b.app_id === app.app_id);
            const latestRel = appReleases[appReleases.length - 1] ?? null;
            const latestBak = [...appBackups].reverse().find((backup) => backup.format_version === 1);
            return (
              <Panel key={app.app_id}>
                <div
                  data-testid={`fade-app-card-${app.app_id}`}
                  className="space-y-3 px-4 py-3.5 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="space-y-0.5">
                      <div className="flex items-center gap-2 font-semibold text-ink-900">
                        <span>{app.name || app.envelope.display_name}</span>
                        <Badge tone="accent">{app.origin_kind}</Badge>
                        <span className="font-mono text-[11px] text-ink-500">
                          {app.license_spdx}
                        </span>
                      </div>
                      <div className="font-mono text-[11px] text-ink-500">
                        {`app_id=${app.app_id} · releases=${appReleases.length} · backups=${appBackups.length} · source=${String(app.has_source_code)}`}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={busy}
                        onClick={() => void handleDeployAction("backup", app.app_id)}
                      >
                        <Archive className="h-3.5 w-3.5" />
                        <span>{t("fadeAppsBackupBtn")}</span>
                      </Button>
                      {latestBak && (
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={busy}
                          onClick={() =>
                            void handleDeployAction("restore", app.app_id, {
                              backupId: latestBak.backup_id,
                            })
                          }
                        >
                          <RotateCcw className="h-3.5 w-3.5" />
                          <span>{t("fadeAppsRestoreBtn")}</span>
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid={`fade-app-convert-btn-${app.app_id}`}
                        disabled={busy}
                        onClick={() => void handleConvertToProject(app)}
                      >
                        <Code2 className="h-3.5 w-3.5" />
                        <span>{t("fadeAppsConvertDevBtn")}</span>
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid={`fade-app-uninstall-preview-btn-${app.app_id}`}
                        disabled={busy}
                        onClick={() => void handleDeployAction("uninstall_preview", app.app_id)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        <span>{t("fadeAppsUninstallPreviewBtn")}</span>
                      </Button>
                    </div>
                  </div>

                  {appDeployments.length > 0 && (
                    <div className="divide-y divide-ink-100 rounded-xl border border-ink-200 bg-ink-50/50">
                      {appDeployments.map((dep) => {
                        const runtimeUp = dep.runtime_state === "runtime_running";
                        const healthy = dep.business_health_state === "business_healthy";
                        const url = dep.access_url ?? `http://127.0.0.1:${dep.host_port}`;
                        const canUpgrade =
                          latestRel !== null && latestRel.release_id !== dep.release_id &&
                          !latestRel.source_checkpoint_id;
                        return (
                          <div
                            key={dep.deployment_id}
                            data-testid={`fade-deployment-${dep.deployment_id}`}
                            className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5"
                          >
                            <div className="space-y-0.5">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono font-medium text-ink-900">
                                  {`${dep.target_host_id} -> ${url}`}
                                </span>
                                <Badge tone={runtimeUp ? "good" : "warn"}>
                                  {runtimeUp
                                    ? t("fadeAppsRuntimeRunning")
                                    : t("fadeAppsRuntimeStopped")}
                                </Badge>
                                <Badge tone={healthy ? "good" : "warn"}>
                                  {healthy
                                    ? t("fadeAppsHealthHealthy")
                                    : t("fadeAppsHealthUnhealthy")}
                                </Badge>
                                {dep.container_id && (
                                  <Badge tone="accent">
                                    {`${t("fadeAppsBoundContainerPrefix")}: ${dep.container_id}`}
                                  </Badge>
                                )}
                              </div>
                              <div className="font-mono text-[11px] text-ink-500">
                                {`release=${dep.release_id} · driver=${dep.driver_kind} · pid=${dep.runtime_pid ?? "-"} · volumes=${dep.attached_volume_ids.join(",") || "none"}`}
                              </div>
                              {dep.last_error && (
                                <div className="font-mono text-[11px] text-rose-700">
                                  {dep.last_error}
                                </div>
                              )}
                            </div>

                            <div className="flex flex-wrap items-center gap-1.5">
                              <a
                                href={url}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex items-center gap-1 rounded-lg border border-ink-200 bg-white px-2 py-1 font-mono text-[11px] text-ink-700 hover:bg-ink-100"
                              >
                                <ExternalLink className="h-3 w-3" />
                                <span>HTTP</span>
                              </a>
                              <Button
                                size="sm"
                                variant="secondary"
                                disabled={busy}
                                onClick={() =>
                                  void handleDeployAction(
                                    runtimeUp ? "stop" : "start",
                                    app.app_id,
                                    { deploymentId: dep.deployment_id }
                                  )
                                }
                              >
                                {runtimeUp ? (
                                  <Square className="h-3 w-3" />
                                ) : (
                                  <Play className="h-3 w-3" />
                                )}
                                <span>
                                  {runtimeUp ? t("fadeAppsStopBtn") : t("fadeAppsStartBtn")}
                                </span>
                              </Button>
                              <Button
                                size="sm"
                                variant="secondary"
                                disabled={busy}
                                onClick={() =>
                                  void handleDeployAction("probe_health", app.app_id, {
                                    deploymentId: dep.deployment_id,
                                  })
                                }
                              >
                                <Activity className="h-3 w-3" />
                                <span>{t("fadeAppsProbeBtn")}</span>
                              </Button>
                              <Button
                                size="sm"
                                variant="secondary"
                                data-testid={`fade-app-agent-followup-btn-${dep.deployment_id}`}
                                disabled={busy}
                                onClick={() => void handleStatelessAgentFollowup(app, dep)}
                              >
                                <Activity className="h-3 w-3" />
                                <span>{t("fadeAppsAgentFollowupBtn")}</span>
                              </Button>
                              {dep.target_host_id === "local" && runtimeUp && targets.length > 0 && (
                                <>
                                  <select
                                    data-testid={`fade-move-host-${dep.deployment_id}`}
                                    aria-label={t("fadeAppsMigrateBtn")}
                                    value={targets.some((target) => target.target_id === moveHost) ? moveHost : ""}
                                    onChange={(event) => setMoveHost(event.target.value)}
                                    disabled={busy}
                                    className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                                  >
                                    <option value="">{t("fadeAppsTarget")}</option>
                                    {targets.map((target) => (
                                      <option key={target.target_id} value={target.target_id}>
                                        {target.target_id} ({target.env_tier})
                                      </option>
                                    ))}
                                  </select>
                                  <Button size="sm" variant="secondary"
                                    disabled={busy || !healthy || !moveHost || !available(moveHost)}
                                    onClick={() => void handleDeployAction("migrate", app.app_id, { deploymentId: dep.deployment_id })}>
                                    {t("fadeAppsMigrateBtn")}
                                  </Button>
                                </>
                              )}
                              {canUpgrade && latestRel && (
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  disabled={busy}
                                  onClick={() =>
                                    void handleDeployAction("upgrade", app.app_id, {
                                      deploymentId: dep.deployment_id,
                                      releaseId: latestRel.release_id,
                                    })
                                  }
                                >
                                  <ArrowUpCircle className="h-3 w-3" />
                                  <span>{t("fadeAppsUpgradeBtn")}</span>
                                </Button>
                              )}
                              {dep.previous_release_id && (
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  disabled={busy}
                                  onClick={() =>
                                    void handleDeployAction("rollback", app.app_id, {
                                      deploymentId: dep.deployment_id,
                                    })
                                  }
                                >
                                  <RotateCcw className="h-3 w-3" />
                                  <span>{t("fadeAppsRollbackBtn")}</span>
                                </Button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </Panel>
            );
          })}
        </div>
      )}
      <FadeRetainedAppDataSection items={retainedAppData} />
    </div>
  );
}
