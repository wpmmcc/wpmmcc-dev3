import { useEffect, useState, type ReactNode } from "react";
import { AlertTriangle, Globe, Layers3 } from "lucide-react";
import { useI18n, type MessageKey } from "../i18n";
import { dispatch, hasLocalBridgeRuntime, hasUiBridge, isTauriRuntime } from "../services/bridge";
import { groupedGlobalViewsForWorkspace, type GlobalViewId } from "./navigation";

export interface SimulationModeState {
  enabled: boolean;
  mock_service_url?: string | null;
}

export type LocalEngineHealthState =
  | "checking"
  | "ready"
  | "degraded"
  | "unavailable"
  | "preview";

interface Props {
  activeGlobal: GlobalViewId | null;
  /** When true (project workspace open), highlight the Project Dev activity. */
  inProjectWorkspace?: boolean;
  /** Controls visibility of the Organization Governance primary entry (`F07-01`). */
  isOrgWorkspace?: boolean;
  l3PendingCount: number;
  openIssuesCount?: number;
  cloudLoggedIn: boolean;
  runningServicesCount: number;
  ownerDegraded: boolean;
  ownerStatusReason: string | null;
  /** U10: Real local engine health status (no hardcoded green dot). */
  engineHealthState?: LocalEngineHealthState;
  engineHealthDetail?: string | null;
  lastHealthCheckedAt?: string | null;
  profileLabel: string;
  lastBusEvent?: string | null;
  onSelectGlobal: (view: GlobalViewId) => void;
  onOpenL3Queue?: () => void;
  onOpenHealthDiagnostics?: () => void;
  onToggleRunningServices: () => void;
  onToggleLocale: () => void;
  sidePanel: ReactNode;
  topBar: ReactNode;
  topBanners?: ReactNode;
  simulationMode?: SimulationModeState;
  children: ReactNode;
}

const SHORT_LABEL: Record<GlobalViewId, MessageKey> = {
  home: "shellActivityShortWorkbench",
  projects: "shellActivityShortProjects",
  apps: "shellActivityShortApps",
  templates: "shellActivityShortTemplates",
  workflows: "shellActivityShortWorkflows",
  agents: "shellActivityShortAgents",
  containers: "shellActivityShortContainers",
  servers: "shellActivityShortServers",
  org_admin: "shellActivityShortOrgAdmin",
  tasks: "shellActivityShortTasks",
  settings: "shellActivityShortSettings",
  account: "shellActivityShortAccount",
  cli: "shellActivityShortCli",
};

export default function AppChrome({
  activeGlobal,
  inProjectWorkspace = false,
  isOrgWorkspace = false,
  l3PendingCount,
  openIssuesCount = 0,
  cloudLoggedIn,
  runningServicesCount,
  ownerDegraded,
  ownerStatusReason,
  engineHealthState,
  engineHealthDetail = null,
  lastHealthCheckedAt = null,
  profileLabel,
  lastBusEvent,
  onSelectGlobal,
  onOpenL3Queue,
  onOpenHealthDiagnostics,
  onToggleRunningServices,
  onToggleLocale,
  sidePanel,
  topBar,
  topBanners,
  simulationMode,
  children,
}: Props) {
  const { t } = useI18n();
  const navGroups = groupedGlobalViewsForWorkspace(isOrgWorkspace);
  const [healthPopoverOpen, setHealthPopoverOpen] = useState(false);
  const [simMode, setSimMode] = useState<SimulationModeState>(
    () => simulationMode ?? { enabled: false, mock_service_url: null }
  );
  const [disablingSim, setDisablingSim] = useState(false);

  const resolvedHealthState: LocalEngineHealthState = (() => {
    if (engineHealthState) return engineHealthState;
    if (ownerDegraded) return "degraded";
    if (typeof window !== "undefined" && !hasLocalBridgeRuntime()) return "preview";
    return "checking";
  })();

  const healthMeta: { dotClass: string; textClass: string; labelKey: MessageKey } = (() => {
    switch (resolvedHealthState) {
      case "ready":
        return {
          dotClass: "bg-emerald-500",
          textClass: "text-ink-700",
          labelKey: "shellStatusEngineReady",
        };
      case "degraded":
        return {
          dotClass: "bg-amber-500",
          textClass: "text-amber-800 font-medium",
          labelKey: "shellStatusEngineDegraded",
        };
      case "unavailable":
        return {
          dotClass: "bg-rose-500",
          textClass: "text-rose-700 font-medium",
          labelKey: "shellStatusEngineUnavailable",
        };
      case "preview":
        return {
          dotClass: "bg-amber-500",
          textClass: "text-amber-800 font-medium",
          labelKey: "shellStatusEnginePreview",
        };
      case "checking":
      default:
        return {
          dotClass: "bg-sky-500 animate-pulse",
          textClass: "text-ink-600",
          labelKey: "shellStatusEngineChecking",
        };
    }
  })();

  const formattedHealthTime = (() => {
    if (!lastHealthCheckedAt) return t("shellHealthNeverChecked");
    const parsed = new Date(lastHealthCheckedAt);
    return Number.isNaN(parsed.getTime()) ? lastHealthCheckedAt : parsed.toLocaleTimeString();
  })();

  useEffect(() => {
    if (simulationMode) {
      setSimMode(simulationMode);
    }
  }, [simulationMode]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onSimChanged = (ev: Event) => {
      const detail = (ev as CustomEvent<SimulationModeState | undefined>).detail;
      if (detail && typeof detail.enabled === "boolean") {
        setSimMode(detail);
      }
    };
    window.addEventListener("wpmmcc:simulation-mode-changed", onSimChanged);

    let cancelled = false;
    if (!simulationMode && (isTauriRuntime() || hasUiBridge())) {
      void dispatch(null, { command: "simulation_mode_get" })
        .then((res) => {
          if (!cancelled && res.ok && res.data && typeof res.data === "object") {
            const d = res.data as SimulationModeState;
            if (typeof d.enabled === "boolean") {
              setSimMode(d);
            }
          }
        })
        .catch(() => {});
    }

    return () => {
      cancelled = true;
      window.removeEventListener("wpmmcc:simulation-mode-changed", onSimChanged);
    };
  }, [simulationMode]);

  const handleDisableSimulationMode = async () => {
    setDisablingSim(true);
    try {
      const res = await dispatch(null, {
        command: "simulation_mode_set",
        params: {
          enabled: false,
          mock_service_url: simMode.mock_service_url ?? null,
        },
      });
      const next: SimulationModeState =
        res.ok && res.data && typeof res.data === "object"
          ? (res.data as SimulationModeState)
          : { enabled: false, mock_service_url: simMode.mock_service_url ?? null };
      setSimMode(next);
      if (typeof window !== "undefined") {
        window.dispatchEvent(new CustomEvent("wpmmcc:simulation-mode-changed", { detail: next }));
      }
    } finally {
      setDisablingSim(false);
    }
  };

  return (
    <div className="app-shell">
      {simMode.enabled && (
        <div
          data-testid="simulation-mode-banner"
          role="status"
          className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b-2 border-amber-500 bg-amber-100 px-4 py-1.5 text-xs text-amber-950"
        >
          <div className="flex min-w-0 items-center gap-2 font-semibold">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" />
            <span className="rounded bg-amber-600 px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wide text-white">
              {t("simModeBadge")}
            </span>
            <span className="truncate">{t("simModeBannerText")}</span>
            {simMode.mock_service_url && (
              <span className="hidden md:inline rounded bg-white/80 px-1.5 py-0.5 font-mono text-[10px] text-amber-900">
                {simMode.mock_service_url}
              </span>
            )}
          </div>
          <button
            type="button"
            data-testid="simulation-mode-banner-disable-btn"
            disabled={disablingSim}
            onClick={() => void handleDisableSimulationMode()}
            className="shrink-0 rounded-md border border-amber-700 bg-white px-2.5 py-0.5 text-[11px] font-semibold text-amber-950 hover:bg-amber-50 disabled:opacity-50"
          >
            {t("simModeBannerDisableBtn")}
          </button>
        </div>
      )}
      <div className="flex min-h-0 flex-1 overflow-hidden">
        <nav
          aria-label={t("shellActivityLabel")}
          className="flex w-[58px] shrink-0 flex-col items-center gap-0.5 overflow-y-auto border-r border-ink-900 bg-ink-950 py-2 text-white"
        >
          <button
            type="button"
            onClick={() => onSelectGlobal("home")}
            title="wpmmcc-dev"
            className="mb-1.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-accent text-white shadow-sm transition hover:bg-accent-strong"
          >
            <Layers3 className="h-[18px] w-[18px]" />
          </button>

          {navGroups.map((group, groupIdx) => (
            <div
              key={group.id}
              data-testid={`activity-group-${group.id}`}
              className={`flex w-full flex-col items-center gap-0.5 ${
                groupIdx > 0 ? "mt-1.5 border-t border-white/10 pt-1.5" : ""
              }`}
            >
              <span
                title={t(group.labelKey)}
                className="mb-0.5 text-[9px] font-semibold uppercase tracking-wider text-white/40"
              >
                {t(group.shortLabelKey)}
              </span>
              {group.items.map((item) => {
                const Icon = item.icon;
                const active =
                  activeGlobal === item.id ||
                  (inProjectWorkspace && activeGlobal == null && item.id === "projects");
                // L3 belongs to project safety; surface pending count on Home activity (global inbox cue).
                const showL3 = item.id === "home" && l3PendingCount > 0;
                const fullLabel = t(item.labelKey);
                const shortLabel = t(SHORT_LABEL[item.id]);
                return (
                  <button
                    key={item.id}
                    type="button"
                    data-testid={`activity-btn-${item.id}`}
                    aria-label={fullLabel}
                    aria-current={active ? "page" : undefined}
                    onClick={() => onSelectGlobal(item.id)}
                    className={`activity-btn group relative flex h-auto w-[50px] shrink-0 flex-col items-center gap-0.5 rounded-lg px-1 py-1.5 transition-colors ${
                      active
                        ? "bg-white/15 text-white ring-1 ring-white/20"
                        : "text-ink-400 hover:bg-white/10 hover:text-white"
                    }`}
                  >
                    {active && (
                      <span className="absolute -left-1.5 top-2 bottom-2 w-1 rounded-r-full bg-accent-muted" />
                    )}
                    <span className="relative grid h-7 w-7 place-items-center">
                      <Icon className="h-[18px] w-[18px]" />
                      {showL3 && (
                        <span
                          data-testid="activity-l3-badge"
                          className="absolute -right-1 -top-1 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-amber-500 px-1 text-[10px] font-bold text-white"
                        >
                          {l3PendingCount}
                        </span>
                      )}
                    </span>
                    <span
                      data-testid={`activity-label-${item.id}`}
                      className={`text-[10px] leading-none ${
                        active ? "font-semibold text-white" : "text-white/55 group-hover:text-white/90"
                      }`}
                    >
                      {shortLabel}
                    </span>
                    <span
                      role="tooltip"
                      className="pointer-events-none absolute left-[calc(100%+8px)] top-1/2 z-50 hidden -translate-y-1/2 whitespace-nowrap rounded-md bg-ink-900 px-2 py-1 text-[11px] font-medium text-white shadow-md ring-1 ring-white/10 group-hover:block"
                    >
                      {fullLabel}
                    </span>
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <aside className="flex w-[248px] shrink-0 flex-col overflow-hidden border-r border-ink-200 bg-white">
          {sidePanel}
        </aside>

        <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
          {topBar}
          {topBanners}
          <main className="min-h-0 flex-1 overflow-y-auto p-5">{children}</main>
        </div>
      </div>

      <footer className="relative flex h-6 shrink-0 select-none items-center justify-between border-t border-ink-200 bg-white px-3 text-[11px] text-ink-600">
        <div className="flex min-w-0 items-center gap-3">
          <div className="relative">
            <button
              type="button"
              data-testid="status-engine-health-btn"
              data-health-state={resolvedHealthState}
              onClick={() => setHealthPopoverOpen((v) => !v)}
              className={`inline-flex items-center gap-1.5 rounded px-1.5 py-0.5 hover:bg-ink-100 ${healthMeta.textClass}`}
              title={`${t(healthMeta.labelKey)} · ${formattedHealthTime}`}
            >
              <span className={`h-2 w-2 rounded-full ${healthMeta.dotClass}`} />
              <span>{t(healthMeta.labelKey)}</span>
            </button>

            {healthPopoverOpen && (
              <div
                data-testid="status-engine-health-popover"
                className="absolute bottom-7 left-0 z-50 w-72 rounded-xl border border-ink-200 bg-white p-3 text-xs text-ink-700 shadow-xl"
              >
                <div className="flex items-center justify-between gap-2 font-semibold text-ink-900">
                  <span>{t("shellHealthPopoverTitle")}</span>
                  <span
                    className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] ${
                      resolvedHealthState === "ready"
                        ? "bg-emerald-50 text-emerald-800"
                        : resolvedHealthState === "unavailable"
                          ? "bg-rose-50 text-rose-800"
                          : "bg-amber-50 text-amber-800"
                    }`}
                  >
                    <span className={`h-1.5 w-1.5 rounded-full ${healthMeta.dotClass}`} />
                    {t(healthMeta.labelKey)}
                  </span>
                </div>
                <div className="mt-2 space-y-1 text-[11px] text-ink-600">
                  <div>
                    <span className="text-ink-400">{t("shellHealthLastCheckedLabel")}: </span>
                    <span className="font-mono text-ink-800">{formattedHealthTime}</span>
                  </div>
                  {(engineHealthDetail || ownerStatusReason || resolvedHealthState === "preview") && (
                    <div className="break-words">
                      <span className="text-ink-400">{t("shellHealthDetailLabel")}: </span>
                      <span>
                        {engineHealthDetail ??
                          ownerStatusReason ??
                          (resolvedHealthState === "preview"
                            ? t("shellStatusEnginePreviewDetail")
                            : "")}
                      </span>
                    </div>
                  )}
                </div>
                <div className="mt-2.5 flex justify-end border-t border-ink-100 pt-2">
                  <button
                    type="button"
                    data-testid="status-health-open-diagnostics-btn"
                    onClick={() => {
                      setHealthPopoverOpen(false);
                      if (onOpenHealthDiagnostics) {
                        onOpenHealthDiagnostics();
                      } else {
                        onSelectGlobal("settings");
                      }
                    }}
                    className="rounded-lg bg-ink-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-ink-800"
                  >
                    {t("shellHealthOpenDiagnosticsBtn")}
                  </button>
                </div>
              </div>
            )}
          </div>

          <button
            type="button"
            data-testid="running-services-toggle"
            onClick={onToggleRunningServices}
            className="inline-flex items-center gap-1.5 rounded px-1.5 py-0.5 hover:bg-ink-100"
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                runningServicesCount > 0 ? "bg-emerald-500" : "bg-ink-300"
              }`}
            />
            <span>
              {runningServicesCount > 0
                ? t("shellStatusRunningServices", { count: runningServicesCount })
                : t("shellStatusNoRunningServices")}
            </span>
          </button>

          {l3PendingCount > 0 && (
            <button
              type="button"
              data-testid="status-l3-pending"
              onClick={() => {
                if (onOpenL3Queue) {
                  onOpenL3Queue();
                  return;
                }
                onSelectGlobal("home");
              }}
              className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-amber-800 hover:bg-amber-50"
              title={t("shellStatusL3Pending", { count: l3PendingCount })}
            >
              <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
              <span>{t("shellStatusL3Pending", { count: l3PendingCount })}</span>
            </button>
          )}

          {inProjectWorkspace && openIssuesCount > 0 && (
            <span
              data-testid="status-open-issues"
              className="inline-flex items-center gap-1 text-rose-700"
            >
              <span className="h-1.5 w-1.5 rounded-full bg-rose-500" />
              <span>{t("shellStatusOpenIssues", { count: openIssuesCount })}</span>
            </span>
          )}

          <span
            data-testid="status-owner-daemon"
            className={`hidden sm:inline-flex items-center gap-1 ${
              resolvedHealthState === "unavailable"
                ? "text-rose-700 font-medium"
                : ownerDegraded || resolvedHealthState === "preview" || resolvedHealthState === "degraded"
                  ? "text-amber-700 font-medium"
                  : "text-ink-500"
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                resolvedHealthState === "unavailable"
                  ? "bg-rose-500"
                  : ownerDegraded || resolvedHealthState === "preview" || resolvedHealthState === "degraded"
                    ? "bg-amber-500"
                    : resolvedHealthState === "ready"
                      ? "bg-emerald-500"
                      : "bg-ink-300"
              }`}
            />
            {resolvedHealthState === "preview"
              ? t("shellStatusOwnerPreview")
              : resolvedHealthState === "unavailable"
                ? t("shellStatusOwnerUnavailable")
                : ownerDegraded
                  ? t("shellStatusOwnerDegraded", { reason: ownerStatusReason ?? "error" })
                  : resolvedHealthState === "ready"
                    ? t("shellStatusOwnerOk")
                    : t("shellStatusOwnerChecking")}
          </span>

          {lastBusEvent && (
            <span
              data-testid="status-last-bus-event"
              title={lastBusEvent}
              className="hidden md:inline max-w-[260px] truncate font-mono text-[10px] text-emerald-700"
            >
              {lastBusEvent}
            </span>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-2.5">
          {profileLabel && (
            <span className="hidden md:inline-block rounded bg-ink-100 px-1.5 py-px font-mono text-[10px] text-ink-600">
              {profileLabel}
            </span>
          )}

          <button
            type="button"
            onClick={() => onSelectGlobal("account")}
            className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 hover:bg-ink-100"
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                cloudLoggedIn ? "bg-emerald-500" : "bg-ink-300"
              }`}
            />
            <span>
              {cloudLoggedIn ? t("shellStatusLoggedIn") : t("shellStatusLocalFree")}
            </span>
          </button>

          <button
            type="button"
            title="Switch ZH / EN"
            onClick={onToggleLocale}
            className="inline-flex items-center gap-1 rounded border border-ink-200 bg-ink-50 px-1.5 py-px font-medium text-ink-700 hover:bg-ink-100"
          >
            <Globe className="h-3 w-3" />
            <span>{t("localeSwitchLabel")}</span>
          </button>
        </div>
      </footer>
    </div>
  );
}
