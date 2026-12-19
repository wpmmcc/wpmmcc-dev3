import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Bell,
  Building2,
  Command,
  History,
  ListChecks,
  Loader2,
  LogOut,
  Play,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  UserRound,
  X,
} from "lucide-react";
import {
  PERSONAL_WORKSPACE_ID,
  createDefaultPersonalWorkspace,
  type FadeWorkspaceAlertDto,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";

interface SimulationModeState {
  enabled: boolean;
  mock_service_url?: string | null;
}
import { useI18n, type MessageKey } from "../i18n";
import {
  dispatch,
  hasUiBridge,
  isTauriRuntime,
  type IndexedProjectDto,
  type SearchHitDto,
  type WorkspaceObjectSearchReportDto,
  type WorkspaceObjectType,
  type WorkspaceSearchHitDto,
} from "../services/bridge";
import {
  PROJECT_VIEWS,
  primaryCtaFor,
  projectModeLabelKey,
  resolveGlobalViewDef,
  type ProjectViewId,
  type ShellLocation,
} from "./navigation";
import { Badge, Button } from "./primitives";

export type TopBarSearchScope = "workspace" | "project";
export type TopBarSearchStatus = "idle" | "loading" | "ready" | "error";

const SEARCH_GROUP_LABEL_KEY: Record<WorkspaceObjectType, MessageKey> = {
  project: "topbarSearchGroupProject",
  application: "topbarSearchGroupApplication",
  container: "topbarSearchGroupContainer",
  template: "topbarSearchGroupTemplate",
  agent: "topbarSearchGroupAgent",
  server: "topbarSearchGroupServer",
  task: "topbarSearchGroupTask",
  workflow: "topbarSearchGroupWorkflow",
};

interface Props {
  location: ShellLocation;
  activeProject: IndexedProjectDto | null;
  projectDir: string;
  searchQuery: string;
  onSearchQueryChange: (q: string) => void;
  onSearch: (overrideScope?: TopBarSearchScope) => void;
  searchScope?: TopBarSearchScope;
  onSearchScopeChange?: (scope: TopBarSearchScope) => void;
  searchOpen?: boolean;
  onSearchOpenChange?: (open: boolean) => void;
  searchStatus?: TopBarSearchStatus;
  searchError?: string | null;
  workspaceSearchResult?: WorkspaceObjectSearchReportDto | null;
  projectSearchHits?: readonly SearchHitDto[];
  onSelectWorkspaceSearchHit?: (hit: WorkspaceSearchHitDto) => void;
  onSelectProjectSearchHit?: (hit: SearchHitDto) => void;
  onOpenTimeMachine: () => void;
  onNavigateProjectView: (view: ProjectViewId) => void;
  onOpenWizard: () => void;
  onRefreshDoctor: () => void;
  onOpenPalette: () => void;
  workspaces?: readonly FadeWorkspaceDto[];
  activeWorkspace?: FadeWorkspaceDto;
  workspaceAlerts?: readonly FadeWorkspaceAlertDto[];
  workspaceTaskCount?: number;
  onSwitchWorkspace?: (workspaceId: string) => void;
  onOpenConnectOrgModal?: () => void;
  onDisconnectWorkspace?: (workspaceId: string, mode: "disconnect" | "leave_org") => void;
  onOpenTasksCenter?: () => void;
  onOpenAccountView?: () => void;
  simulationMode?: SimulationModeState;
}

export default function TopBar({
  location,
  activeProject,
  projectDir,
  searchQuery,
  onSearchQueryChange,
  onSearch,
  searchScope = "workspace",
  onSearchScopeChange,
  searchOpen = false,
  onSearchOpenChange,
  searchStatus = "idle",
  searchError = null,
  workspaceSearchResult = null,
  projectSearchHits = [],
  onSelectWorkspaceSearchHit,
  onSelectProjectSearchHit,
  onOpenTimeMachine,
  onNavigateProjectView,
  onOpenWizard,
  onRefreshDoctor,
  onOpenPalette,
  workspaces,
  activeWorkspace,
  workspaceAlerts = [],
  workspaceTaskCount = 0,
  onSwitchWorkspace,
  onOpenConnectOrgModal,
  onDisconnectWorkspace,
  onOpenTasksCenter,
  onOpenAccountView,
  simulationMode,
}: Props) {
  const { t } = useI18n();
  const [messagesOpen, setMessagesOpen] = useState(false);
  const searchBoxRef = useRef<HTMLDivElement | null>(null);
  const [simMode, setSimMode] = useState<SimulationModeState>(
    () => simulationMode ?? { enabled: false, mock_service_url: null }
  );

  useEffect(() => {
    if (!searchOpen || typeof window === "undefined") return;
    const onMouseDown = (ev: MouseEvent) => {
      if (searchBoxRef.current && !searchBoxRef.current.contains(ev.target as Node)) {
        onSearchOpenChange?.(false);
      }
    };
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        onSearchOpenChange?.(false);
      }
    };
    window.addEventListener("mousedown", onMouseDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("mousedown", onMouseDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [searchOpen, onSearchOpenChange]);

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

  const cta = primaryCtaFor(location, activeProject?.profile);

  const defaultPersonal = createDefaultPersonalWorkspace();
  const resolvedWorkspaces =
    workspaces && workspaces.length > 0 ? workspaces : [defaultPersonal];
  const currentWs = activeWorkspace ?? resolvedWorkspaces[0] ?? defaultPersonal;
  const isOrg = currentWs.workspace_type === "organization";

  const handleCta = () => {
    if (!cta) return;
    if (cta.kind === "goto_project_view") {
      onNavigateProjectView(cta.view);
    } else if (cta.kind === "open_wizard") {
      onOpenWizard();
    } else {
      onRefreshDoctor();
    }
  };

  const renderWorkspaceSelector = () => (
    <div className="flex shrink-0 items-center gap-1.5" data-testid="topbar-workspace-bar">
      <Building2 className="h-3.5 w-3.5 text-ink-500" />
      <select
        data-testid="topbar-workspace-switcher"
        aria-label={t("topbarWorkspaceSwitcherAria")}
        title={t("topbarWorkspaceSwitcherAria")}
        value={currentWs.workspace_id}
        onChange={(e) => onSwitchWorkspace?.(e.target.value)}
        className="max-w-[210px] truncate rounded-lg border border-ink-200 bg-ink-50 px-2 py-1 text-xs font-medium text-ink-900 focus:border-accent focus:bg-white focus:outline-none"
      >
        {resolvedWorkspaces.map((ws) => {
          const label =
            ws.workspace_id === PERSONAL_WORKSPACE_ID
              ? t("fadeWsPersonalLabel")
              : `${ws.display_name}${ws.active_member_login ? ` (${ws.active_member_login})` : ""}`;
          return (
            <option key={ws.workspace_id} value={ws.workspace_id}>
              {label}
            </option>
          );
        })}
      </select>

      {onOpenConnectOrgModal && (
        <button
          type="button"
          data-testid="topbar-connect-org-btn"
          onClick={onOpenConnectOrgModal}
          title={t("fadeWsConnectOrgBtn")}
          className="inline-flex items-center gap-1 rounded-lg border border-ink-200 bg-white px-2 py-1 text-[11px] font-medium text-ink-700 hover:bg-ink-50"
        >
          <Plus className="h-3 w-3" />
          <span className="hidden xl:inline">{t("fadeWsConnectOrgBtn")}</span>
        </button>
      )}

      {isOrg && onDisconnectWorkspace && (
        <div className="flex items-center gap-1">
          <button
            type="button"
            data-testid="topbar-disconnect-org-btn"
            onClick={() => onDisconnectWorkspace(currentWs.workspace_id, "disconnect")}
            title={t("fadeWsDisconnectBtn")}
            className="inline-flex items-center gap-1 rounded-lg border border-ink-200 bg-white px-1.5 py-1 text-[11px] text-ink-700 hover:bg-ink-50"
          >
            <LogOut className="h-3 w-3" />
            <span className="hidden 2xl:inline">{t("fadeWsDisconnectBtn")}</span>
          </button>
          <button
            type="button"
            data-testid="topbar-leave-org-btn"
            onClick={() => onDisconnectWorkspace(currentWs.workspace_id, "leave_org")}
            title={t("fadeWsLeaveOrgBtn")}
            className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-rose-50 px-1.5 py-1 text-[11px] text-rose-800 hover:bg-rose-100"
          >
            <span className="hidden 2xl:inline">{t("fadeWsLeaveOrgBtn")}</span>
            <span className="2xl:hidden">×</span>
          </button>
        </div>
      )}
    </div>
  );

  const hasProject = Boolean(projectDir.trim());

  const renderInPlaceSearch = (compact = false) => (
    <div
      ref={searchBoxRef}
      className={`relative ml-auto hidden md:flex items-center gap-1.5`}
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          onSearchOpenChange?.(true);
          onSearch();
        }}
        className="flex items-center gap-1.5"
      >
        <div className="relative">
          <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-ink-400" />
          <input
            data-testid="topbar-global-search"
            value={searchQuery}
            onFocus={() => {
              if (searchQuery.trim()) {
                onSearchOpenChange?.(true);
              }
            }}
            onChange={(e) => onSearchQueryChange(e.target.value)}
            placeholder={
              searchScope === "project" ? t("ftsPlaceholder") : t("topbarSearchPlaceholder")
            }
            className={`${
              compact ? "w-44" : "w-56"
            } rounded-lg border border-ink-200 bg-ink-50 py-1 pl-8 pr-6 text-xs text-ink-800 placeholder:text-ink-400 focus:border-accent focus:bg-white focus:outline-none`}
          />
          {searchQuery && (
            <button
              type="button"
              aria-label={t("close")}
              onClick={() => {
                onSearchQueryChange("");
                onSearchOpenChange?.(false);
              }}
              className="absolute right-1.5 top-1.5 rounded p-0.5 text-ink-400 hover:bg-ink-200/70 hover:text-ink-700"
            >
              <X className="h-3 w-3" />
            </button>
          )}
        </div>
        <Button type="submit" size="sm" variant="secondary" data-testid="topbar-search-submit-btn">
          {t("search")}
        </Button>
      </form>

      {searchOpen && searchQuery.trim().length > 0 && (
        <div
          data-testid="topbar-search-popover"
          className="absolute right-0 top-10 z-50 w-[440px] max-w-[90vw] overflow-hidden rounded-xl border border-ink-200 bg-white text-xs shadow-2xl"
        >
          <div className="flex flex-wrap items-center justify-between gap-1.5 border-b border-ink-100 bg-ink-50/70 px-3 py-2">
            <div className="flex items-center gap-1">
              <button
                type="button"
                data-testid="topbar-search-scope-workspace"
                onClick={() => {
                  onSearchScopeChange?.("workspace");
                  onSearch("workspace");
                }}
                className={`rounded-md px-2 py-1 text-[11px] font-medium transition ${
                  searchScope === "workspace"
                    ? "bg-accent text-white"
                    : "bg-white text-ink-600 ring-1 ring-ink-200 hover:bg-ink-100"
                }`}
              >
                {t("topbarSearchScopeWorkspace")}
              </button>
              <button
                type="button"
                data-testid="topbar-search-scope-project"
                disabled={!hasProject}
                title={hasProject ? undefined : t("topbarSearchNeedProjectHint")}
                onClick={() => {
                  if (!hasProject) return;
                  onSearchScopeChange?.("project");
                  onSearch("project");
                }}
                className={`rounded-md px-2 py-1 text-[11px] font-medium transition disabled:cursor-not-allowed disabled:opacity-45 ${
                  searchScope === "project"
                    ? "bg-accent text-white"
                    : "bg-white text-ink-600 ring-1 ring-ink-200 hover:bg-ink-100"
                }`}
              >
                {t("topbarSearchScopeProject")}
              </button>
            </div>
            <div className="flex items-center gap-1.5">
              {searchStatus === "ready" && (
                <span className="text-[10px] text-ink-500">
                  {t("topbarSearchTotalHits", {
                    count:
                      searchScope === "workspace"
                        ? (workspaceSearchResult?.total_hits ?? 0)
                        : projectSearchHits.length,
                  })}
                </span>
              )}
              <button
                type="button"
                aria-label={t("close")}
                onClick={() => onSearchOpenChange?.(false)}
                className="rounded p-0.5 text-ink-400 hover:bg-ink-200/70 hover:text-ink-700"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          <div className="max-h-[380px] overflow-y-auto p-3 space-y-2.5">
            {searchStatus === "loading" && (
              <div
                data-testid="topbar-search-loading"
                className="flex items-center gap-2 py-6 justify-center text-ink-500"
              >
                <Loader2 className="h-4 w-4 animate-spin text-accent" />
                <span>{t("topbarSearchLoading")}</span>
              </div>
            )}

            {searchStatus === "error" && (
              <div
                data-testid="topbar-search-error"
                className="space-y-2 rounded-lg border border-rose-200 bg-rose-50 p-3 text-rose-900"
              >
                <div className="font-medium">{searchError || t("v2OpFailed")}</div>
                <button
                  type="button"
                  data-testid="topbar-search-retry-btn"
                  onClick={() => onSearch()}
                  className="inline-flex items-center gap-1 rounded-md border border-rose-300 bg-white px-2.5 py-1 text-[11px] font-semibold text-rose-800 hover:bg-rose-100"
                >
                  <RefreshCw className="h-3 w-3" />
                  <span>{t("topbarSearchRetryBtn")}</span>
                </button>
              </div>
            )}

            {searchStatus !== "loading" && searchStatus !== "error" && searchScope === "workspace" && (
              <>
                {workspaceSearchResult && workspaceSearchResult.degraded_sources.length > 0 && (
                  <div
                    data-testid="topbar-search-degraded-banner"
                    className="space-y-1 rounded-lg border border-amber-200 bg-amber-50 px-2.5 py-2 text-[11px] text-amber-950"
                  >
                    <div className="flex items-center gap-1 font-semibold">
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-700" />
                      <span>{t("topbarSearchDegradedTitle")}</span>
                    </div>
                    <ul className="list-disc pl-4 text-[10px]">
                      {workspaceSearchResult.degraded_sources.map((src) => (
                        <li key={`${src.source}:${src.reason}`}>
                          <span className="font-mono font-semibold">{src.source}</span>: {src.reason}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {!workspaceSearchResult || workspaceSearchResult.groups.length === 0 ? (
                  <div
                    data-testid="topbar-search-empty"
                    className="py-6 text-center text-ink-500"
                  >
                    {t("topbarSearchNoMatch")}
                  </div>
                ) : (
                  <div className="space-y-3">
                    {workspaceSearchResult.groups.map((group) => (
                      <div
                        key={group.object_type}
                        data-testid={`topbar-search-group-${group.object_type}`}
                        className="space-y-1"
                      >
                        <div className="flex items-center justify-between text-[10px] font-semibold uppercase tracking-wide text-ink-500">
                          <span>{t(SEARCH_GROUP_LABEL_KEY[group.object_type])}</span>
                          <span className="rounded bg-ink-100 px-1.5 py-0.2 font-mono">
                            {group.hits.length}
                          </span>
                        </div>
                        <div className="space-y-1">
                          {group.hits.map((hit) => (
                            <button
                              key={`${hit.object_type}:${hit.stable_id}`}
                              type="button"
                              data-testid={`topbar-search-hit-${hit.object_type}-${hit.stable_id}`}
                              onClick={() => {
                                onSelectWorkspaceSearchHit?.(hit);
                                onSearchOpenChange?.(false);
                              }}
                              className="w-full rounded-lg border border-ink-100 bg-ink-50/50 px-2.5 py-2 text-left transition hover:border-accent/40 hover:bg-accent-soft/40"
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className="truncate font-semibold text-ink-900">
                                  {hit.display_name}
                                </span>
                                <div className="flex shrink-0 items-center gap-1">
                                  {hit.source && (
                                    <span className="rounded bg-white px-1.5 py-0.5 font-mono text-[10px] text-ink-600 ring-1 ring-ink-200">
                                      {hit.source}
                                    </span>
                                  )}
                                  {hit.version != null && String(hit.version).trim() !== "" && (
                                    <span className="rounded bg-emerald-50 px-1.5 py-0.5 font-mono text-[10px] text-emerald-800">
                                      v{String(hit.version)}
                                    </span>
                                  )}
                                </div>
                              </div>
                              {hit.disambiguation && (
                                <div className="mt-0.5 truncate font-mono text-[10px] text-ink-500">
                                  {hit.disambiguation}
                                </div>
                              )}
                            </button>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}

            {searchStatus !== "loading" && searchStatus !== "error" && searchScope === "project" && (
              projectSearchHits.length === 0 ? (
                <div data-testid="topbar-search-empty" className="py-6 text-center text-ink-500">
                  {t("ftsNoHits")}
                </div>
              ) : (
                <div className="space-y-1">
                  {projectSearchHits.map((hit) => (
                    <button
                      key={`${hit.kind}:${hit.item_id}`}
                      type="button"
                      onClick={() => {
                        onSelectProjectSearchHit?.(hit);
                        onSearchOpenChange?.(false);
                      }}
                      className="w-full rounded-lg border border-ink-100 bg-ink-50/50 px-2.5 py-2 text-left transition hover:border-accent/40 hover:bg-accent-soft/40"
                    >
                      <div className="flex items-center gap-1.5 font-semibold text-ink-900">
                        <Badge>{hit.kind}</Badge>
                        <span className="truncate">{hit.title}</span>
                      </div>
                      {hit.snippet && (
                        <div className="mt-0.5 line-clamp-2 text-[11px] text-ink-600">
                          {hit.snippet}
                        </div>
                      )}
                    </button>
                  ))}
                </div>
              )
            )}
          </div>
        </div>
      )}
    </div>
  );

  const renderLeft = () => {
    if (location.kind === "global") {
      const def = resolveGlobalViewDef(location.view);
      return (
        <div className="flex min-w-0 flex-1 items-center gap-3">
          {renderWorkspaceSelector()}

          <div className="flex min-w-0 items-center gap-2">
            <Badge tone="accent">{t("shellGlobalBadge")}</Badge>
            <span className="truncate text-sm font-semibold text-ink-900">
              {t(def.labelKey)}
            </span>
          </div>

          {renderInPlaceSearch(false)}
        </div>
      );
    }

    const viewDef = PROJECT_VIEWS.find((v) => v.id === location.view) ?? PROJECT_VIEWS[0];
    const trusted = activeProject?.exec_trusted_by_human !== false;

    return (
      <div className="flex min-w-0 flex-1 items-center gap-2.5">
        {renderWorkspaceSelector()}
        <span className="shrink-0 text-sm font-semibold text-ink-900">
          {t(viewDef.labelKey)}
        </span>
        <span className="text-ink-300">/</span>
        <span className="truncate text-xs font-medium text-ink-700">
          {activeProject?.name || projectDir}
        </span>

        <span
          title={t("shellModeReadonlyHint")}
          className="hidden md:inline-flex shrink-0 items-center rounded-full border border-ink-200 bg-ink-50 px-2 py-0.5 text-[11px] font-medium text-ink-700"
        >
          {t(projectModeLabelKey(activeProject?.mode))}
        </span>

        <Badge tone={trusted ? "good" : "warn"} className="hidden lg:inline-flex shrink-0">
          {trusted ? (
            <>
              <ShieldCheck className="h-3 w-3" />
              <span>{t("shellTrustBadgeTrusted")}</span>
            </>
          ) : (
            <>
              <ShieldAlert className="h-3 w-3" />
              <span>{t("shellTrustBadgeUntrusted")}</span>
            </>
          )}
        </Badge>

        <input
          data-testid="topbar-project-dir"
          aria-label={t("currentProjectDir")}
          readOnly
          value={projectDir}
          className="hidden 2xl:block min-w-0 max-w-[180px] flex-1 truncate rounded-md border border-ink-200 bg-ink-50 px-2 py-1 font-mono text-[11px] text-ink-600 focus:outline-none"
        />

        {renderInPlaceSearch(true)}
      </div>
    );
  };

  return (
    <header className="relative flex h-11 shrink-0 items-center justify-between gap-2 border-b border-ink-200 bg-white px-4">
      {renderLeft()}

      <div className="flex shrink-0 items-center gap-1.5">
        {simMode.enabled && (
          <span
            data-testid="topbar-simulation-mode-badge"
            title={simMode.mock_service_url ?? undefined}
            className="inline-flex items-center gap-1 rounded-full border border-amber-400 bg-amber-100 px-2 py-0.5 text-[11px] font-bold text-amber-950"
          >
            <AlertTriangle className="h-3 w-3 text-amber-700" />
            <span>{t("simModeBadge")}</span>
          </span>
        )}
        {location.kind === "project" && (
          <Button size="sm" variant="secondary" onClick={onOpenTimeMachine}>
            <History className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">{t("shellCtaTimeMachine")}</span>
          </Button>
        )}

        {cta && (
          <Button size="sm" onClick={handleCta}>
            {cta.kind === "refresh_doctor" ? (
              <RefreshCw className="h-3.5 w-3.5" />
            ) : (
              <Play className="h-3.5 w-3.5" />
            )}
            <span>{t(cta.labelKey)}</span>
          </Button>
        )}

        {onOpenTasksCenter && (
          <button
            type="button"
            data-testid="topbar-tasks-btn"
            onClick={onOpenTasksCenter}
            title={t("fadeTopbarTasks")}
            className="inline-flex items-center gap-1 rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs font-medium text-ink-700 hover:bg-ink-50"
          >
            <ListChecks className="h-3.5 w-3.5 text-ink-500" />
            <span className="hidden lg:inline">{t("fadeTopbarTasks")}</span>
            {workspaceTaskCount > 0 && (
              <span className="rounded-full bg-accent px-1.5 text-[10px] font-semibold text-white">
                {workspaceTaskCount}
              </span>
            )}
          </button>
        )}

        <button
          type="button"
          data-testid="topbar-messages-btn"
          onClick={() => setMessagesOpen((v) => !v)}
          title={t("fadeTopbarMessages")}
          className="inline-flex items-center gap-1 rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs font-medium text-ink-700 hover:bg-ink-50"
        >
          <Bell className="h-3.5 w-3.5 text-ink-500" />
          <span className="hidden lg:inline">{t("fadeTopbarMessages")}</span>
          {workspaceAlerts.length > 0 && (
            <span className="rounded-full bg-amber-500 px-1.5 text-[10px] font-semibold text-white">
              {workspaceAlerts.length}
            </span>
          )}
        </button>

        {onOpenAccountView && (
          <button
            type="button"
            data-testid="topbar-account-btn"
            onClick={onOpenAccountView}
            title={t("fadeTopbarAccount")}
            className="inline-flex items-center gap-1 rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs font-medium text-ink-700 hover:bg-ink-50"
          >
            <UserRound className="h-3.5 w-3.5 text-ink-500" />
            <span className="hidden lg:inline">{t("fadeTopbarAccount")}</span>
          </button>
        )}

        <button
          type="button"
          data-testid="command-palette-btn"
          onClick={onOpenPalette}
          className="cmd-btn"
          title={`${t("shellCommandPaletteBtn")} (⌘K)`}
        >
          <Command className="h-3.5 w-3.5 text-ink-500" />
          <span className="hidden xl:inline">{t("shellCommandPaletteBtn")}</span>
          <kbd className="rounded bg-ink-100 px-1 py-px font-mono text-[10px] text-ink-500">
            ⌘K
          </kbd>
        </button>
      </div>

      {messagesOpen && (
        <div
          data-testid="topbar-messages-popover"
          className="absolute right-4 top-11 z-40 w-80 rounded-xl border border-ink-200 bg-white p-3 text-xs shadow-xl"
        >
          <div className="mb-1.5 font-semibold text-ink-900">{t("fadeTopbarMessages")}</div>
          {workspaceAlerts.length === 0 ? (
            <div className="text-ink-500">{t("fadeTopbarNoMessages")}</div>
          ) : (
            <div className="max-h-52 space-y-1.5 overflow-y-auto">
              {workspaceAlerts.map((a) => (
                <div
                  key={a.alert_id}
                  className="rounded-lg border border-ink-100 bg-ink-50 px-2.5 py-1.5 font-mono text-[11px] text-ink-800"
                >
                  {a.message}
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </header>
  );
}
