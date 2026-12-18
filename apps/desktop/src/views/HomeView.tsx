import { useState } from "react";
import {
  ArrowRight,
  Cpu,
  Download,
  FolderOpen,
  FolderPlus,
  LayoutGrid,
  LayoutTemplate,
  PackageCheck,
  Search,
  ShieldCheck,
  X,
} from "lucide-react";
import type { FadeWorkspaceDto } from "../controllers/fadeWorkspaceController";
import SetupHealthBanner from "../components/SetupHealthBanner";
import { useI18n } from "../i18n";
import {
  dispatch,
  type IndexedProjectDto,
  type SearchHitDto,
  type SetupCheckReportDto,
} from "../services/bridge";
import {
  projectModeLabelKey,
  projectProfileLabelKey,
  type GlobalViewId,
} from "../shell/navigation";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, EmptyHint, Panel, PanelHeader } from "../shell/primitives";

interface Props {
  mode?: "workbench" | "projects";
  activeWorkspace?: FadeWorkspaceDto;
  projects: readonly IndexedProjectDto[];
  hasActiveProject: boolean;
  searchHits: readonly SearchHitDto[];
  searchAttempted: boolean;
  setupCheck?: SetupCheckReportDto | null;
  setupCheckLoading?: boolean;
  mirrorProbing?: boolean;
  onRefreshSetupCheck?: () => void;
  onProbeMirrors?: () => void;
  onNavigateSetupAction?: (action: string) => void;
  onClearSearch: () => void;
  onOpenProject: (dir: string) => void;
  onOpenWizard: () => void;
  onAddExisting: () => void;
  onGoGlobal: (view: GlobalViewId) => void;
  onOpenProjectSafety: () => void;
}

export default function HomeView({
  mode = "workbench",
  activeWorkspace,
  projects,
  hasActiveProject,
  searchHits,
  searchAttempted,
  setupCheck = null,
  setupCheckLoading = false,
  mirrorProbing = false,
  onRefreshSetupCheck,
  onProbeMirrors,
  onNavigateSetupAction,
  onClearSearch,
  onOpenProject,
  onOpenWizard,
  onAddExisting,
  onGoGlobal,
  onOpenProjectSafety,
}: Props) {
  const { t } = useI18n();
  const [selectedProjId, setSelectedProjId] = useState("");
  const [releaseVersion, setReleaseVersion] = useState("1.0.0");
  const [releasePort, setReleasePort] = useState("18920");
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);
  const [actionBusy, setActionBusy] = useState(false);

  const wsId = activeWorkspace?.workspace_id ?? "personal";
  const recentProjects = [...projects]
    .sort((a, b) => (b.updated_at || "").localeCompare(a.updated_at || ""))
    .slice(0, 6);
  const effectiveProjId = selectedProjId || projects[0]?.project_id || "";

  const handlePublishRelease = async () => {
    if (!effectiveProjId) return;
    const targetProj = projects.find((p) => p.project_id === effectiveProjId);
    const portNum = Number(releasePort) || 18920;
    setActionBusy(true);
    setActionErr(null);
    setActionMsg(null);
    try {
      const res = await dispatch(null, {
        command: "fade_project_publish_release",
        params: {
          workspace_id: wsId,
          project_id: effectiveProjId,
          app_name: targetProj?.name || effectiveProjId,
          version: releaseVersion.trim() || "1.0.0",
          default_port: portNum,
          license_spdx: "Apache-2.0",
          notes: null,
        },
      });
      if (!res.ok) {
        setActionErr(`${res.error?.code ?? "PUBLISH_DENIED"}: ${res.error?.message ?? ""}`);
      } else {
        setActionMsg(`${t("fadeProjReleasePublishedMsg")}: ${effectiveProjId}@${releaseVersion}`);
      }
    } finally {
      setActionBusy(false);
    }
  };

  const handleExportGuard = async () => {
    if (!effectiveProjId) return;
    setActionBusy(true);
    setActionErr(null);
    setActionMsg(null);
    try {
      const res = await dispatch(null, {
        command: "fade_project_export_guard",
        params: {
          workspace_id: wsId,
          project_id: effectiveProjId,
          output_path: `./export-${effectiveProjId}.tar.gz`,
        },
      });
      if (!res.ok) {
        setActionErr(`${res.error?.code ?? "Q05_EXPORT_DENIED"}: ${res.error?.message ?? ""}`);
      } else {
        setActionMsg(`${t("fadeProjExportAllowedMsg")}: ${effectiveProjId}`);
      }
    } finally {
      setActionBusy(false);
    }
  };

  return (
    <div
      data-testid={mode === "projects" ? "fade-projects-dev-view" : "fade-workbench-home-view"}
      className="mx-auto max-w-6xl space-y-4"
    >
      <TipBanner id="home">{t("tipHome")}</TipBanner>

      <Panel>
        <PanelHeader
          title={mode === "projects" ? t("shellGlobalProjects") : t("shellHomeHeroTitle")}
          desc={mode === "projects" ? t("shellGlobalProjectsDesc") : t("shellHomeHeroDesc")}
          action={
            <>
              <Button size="sm" variant="secondary" onClick={onAddExisting}>
                <FolderOpen className="h-3.5 w-3.5" />
                <span>{t("shellAddExistingBtn")}</span>
              </Button>
              <Button size="sm" onClick={onOpenWizard}>
                <FolderPlus className="h-3.5 w-3.5" />
                <span>{t("shellNewProjectBtn")}</span>
              </Button>
            </>
          }
        />

        {mode === "workbench" && (
          <div
            data-testid="fade-workbench-quickstart-triad"
            className="grid gap-3 border-t border-ink-100 px-4 py-4 md:grid-cols-3"
          >
            <button
              type="button"
              data-testid="fade-quickstart-direct-app"
              onClick={() => onGoGlobal("apps")}
              className="rounded-xl border border-ink-200 bg-ink-50/50 p-3.5 text-left transition hover:border-accent/50 hover:bg-white"
            >
              <div className="flex items-center gap-2 text-xs font-semibold text-ink-900">
                <LayoutGrid className="h-4 w-4 text-accent" />
                <span>{t("fadeWbQuickDirectUseTitle")}</span>
              </div>
              <p className="mt-1 text-[11px] leading-relaxed text-ink-600">
                {t("fadeWbQuickDirectUseDesc")}
              </p>
            </button>

            <button
              type="button"
              data-testid="fade-quickstart-secondary-dev"
              onClick={() => onGoGlobal("templates")}
              className="rounded-xl border border-ink-200 bg-ink-50/50 p-3.5 text-left transition hover:border-accent/50 hover:bg-white"
            >
              <div className="flex items-center gap-2 text-xs font-semibold text-ink-900">
                <LayoutTemplate className="h-4 w-4 text-emerald-600" />
                <span>{t("fadeWbQuickDevTitle")}</span>
              </div>
              <p className="mt-1 text-[11px] leading-relaxed text-ink-600">
                {t("fadeWbQuickDevDesc")}
              </p>
            </button>

            <button
              type="button"
              data-testid="fade-quickstart-import-project"
              onClick={onAddExisting}
              className="rounded-xl border border-ink-200 bg-ink-50/50 p-3.5 text-left transition hover:border-accent/50 hover:bg-white"
            >
              <div className="flex items-center gap-2 text-xs font-semibold text-ink-900">
                <FolderOpen className="h-4 w-4 text-indigo-600" />
                <span>{t("fadeWbQuickImportTitle")}</span>
              </div>
              <p className="mt-1 text-[11px] leading-relaxed text-ink-600">
                {t("fadeWbQuickImportDesc")}
              </p>
            </button>
          </div>
        )}

        {mode === "projects" && projects.length > 0 && (
          <div
            data-testid="fade-projects-release-export-bar"
            className="flex flex-wrap items-center gap-2 border-t border-ink-100 px-4 py-3 text-xs"
          >
            <select
              value={effectiveProjId}
              onChange={(e) => setSelectedProjId(e.target.value)}
              className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
            >
              {projects.map((p) => (
                <option key={p.project_id} value={p.project_id}>
                  {p.name || p.project_id}
                </option>
              ))}
            </select>
            <input
              type="text"
              value={releaseVersion}
              onChange={(e) => setReleaseVersion(e.target.value)}
              placeholder="1.0.0"
              className="w-24 rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
            />
            <input
              type="number"
              value={releasePort}
              onChange={(e) => setReleasePort(e.target.value)}
              placeholder="18920"
              className="w-24 rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
            />
            <Button
              size="sm"
              variant="secondary"
              data-testid="fade-project-publish-release-btn"
              disabled={actionBusy}
              onClick={() => void handlePublishRelease()}
            >
              <PackageCheck className="h-3.5 w-3.5" />
              <span>{t("fadeProjPublishReleaseBtn")}</span>
            </Button>
            <Button
              size="sm"
              variant="secondary"
              data-testid="fade-project-export-guard-btn"
              disabled={actionBusy}
              onClick={() => void handleExportGuard()}
            >
              <Download className="h-3.5 w-3.5" />
              <span>{t("fadeProjExportGuardBtn")}</span>
            </Button>
          </div>
        )}
      </Panel>

      {actionErr && (
        <div
          data-testid="fade-projects-error-banner"
          className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 font-mono text-xs text-rose-800"
        >
          {actionErr}
        </div>
      )}

      {actionMsg && (
        <div
          data-testid="fade-projects-notice-banner"
          className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-2.5 font-mono text-xs text-emerald-900"
        >
          {actionMsg}
        </div>
      )}

      {mode === "workbench" && (
        <SetupHealthBanner
          compact
          report={setupCheck}
          loading={setupCheckLoading}
          probingMirrors={mirrorProbing}
          onRefresh={onRefreshSetupCheck}
          onProbeMirrors={onProbeMirrors}
          onNavigateAction={onNavigateSetupAction}
        />
      )}

      {searchAttempted && (
        <Panel>
          <PanelHeader
            title={`${t("ftsResultsTitle")} (${searchHits.length})`}
            desc={t("shellHomeSearchTitle")}
            action={
              <Button size="sm" variant="ghost" onClick={onClearSearch}>
                <X className="h-3.5 w-3.5" />
                <span>{t("close")}</span>
              </Button>
            }
          />
          <div className="p-4">
            {searchHits.length === 0 ? (
              <EmptyHint>{t("ftsNoHits")}</EmptyHint>
            ) : (
              <div className="divide-y divide-ink-100 rounded-xl border border-ink-100">
                {searchHits.map((hit) => (
                  <div key={`${hit.kind}:${hit.item_id}`} className="px-3 py-2.5 text-xs">
                    <div className="flex items-center gap-2 font-medium text-ink-900">
                      <Search className="h-3.5 w-3.5 text-ink-400" />
                      <Badge>{hit.kind}</Badge>
                      <span>{hit.title}</span>
                    </div>
                    {hit.snippet && (
                      <p className="mt-1 pl-5 text-ink-600">{hit.snippet}</p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </Panel>
      )}

      <Panel>
        <PanelHeader
          title={t("shellHomeRecentTitle")}
          desc={t("shellGlobalHomeDesc")}
        />
        <div className="p-4">
          {recentProjects.length === 0 ? (
            <EmptyHint>{t("shellQuickJumpEmpty")}</EmptyHint>
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
              {recentProjects.map((p) => (
                <button
                  key={p.project_id}
                  type="button"
                  onClick={() => onOpenProject(p.root_path)}
                  className="group flex flex-col justify-between rounded-xl border border-ink-200 bg-ink-50/40 p-3.5 text-left transition hover:border-accent/50 hover:bg-white hover:shadow-sm"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-sm font-semibold text-ink-900">
                        {p.name || p.root_path}
                      </span>
                      <Badge tone={p.exec_trusted_by_human !== false ? "good" : "warn"}>
                        {p.exec_trusted_by_human !== false
                          ? t("shellTrustBadgeTrusted")
                          : t("shellTrustBadgeUntrusted")}
                      </Badge>
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      <Badge>{t(projectProfileLabelKey(p.profile))}</Badge>
                      <Badge tone="accent">{t(projectModeLabelKey(p.mode))}</Badge>
                    </div>
                    <div className="mt-2 truncate font-mono text-[11px] text-ink-400">
                      {p.root_path}
                    </div>
                  </div>
                  <div className="mt-3 flex items-center justify-end gap-1 text-xs font-medium text-accent group-hover:text-accent-strong">
                    <span>{t("shellHomeOpenProjectBtn")}</span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      </Panel>

      <div className="space-y-2">
        <div className="text-xs font-semibold text-ink-600">{t("shellHomeNextStepsTitle")}</div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <button
            type="button"
            onClick={() => onGoGlobal("templates")}
            className="rounded-2xl border border-ink-200 bg-white p-4 text-left shadow-sm transition hover:border-accent/40 hover:bg-ink-50/40"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-ink-900">
              <LayoutTemplate className="h-4 w-4 text-accent" />
              <span>{t("shellHomeStepTemplatesTitle")}</span>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-ink-500">
              {t("shellHomeStepTemplatesDesc")}
            </p>
          </button>

          <button
            type="button"
            onClick={() => onGoGlobal("settings")}
            className="rounded-2xl border border-ink-200 bg-white p-4 text-left shadow-sm transition hover:border-accent/40 hover:bg-ink-50/40"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-ink-900">
              <Cpu className="h-4 w-4 text-emerald-600" />
              <span>{t("shellHomeStepMachineTitle")}</span>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-ink-500">
              {t("shellHomeStepMachineDesc")}
            </p>
          </button>

          <button
            type="button"
            onClick={() => (hasActiveProject ? onOpenProjectSafety() : onGoGlobal("templates"))}
            className="rounded-2xl border border-ink-200 bg-white p-4 text-left shadow-sm transition hover:border-accent/40 hover:bg-ink-50/40"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-ink-900">
              <ShieldCheck className="h-4 w-4 text-indigo-600" />
              <span>{t("shellHomeStepSafetyTitle")}</span>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-ink-500">
              {t("shellHomeStepSafetyDesc")}
            </p>
          </button>
        </div>
      </div>
    </div>
  );
}
