import { useCallback, useEffect, useRef, useState } from "react";
import { ExternalLink, FolderOpen, FolderPlus, RefreshCw, Square, Trash2 } from "lucide-react";
import { RiskConfirmModal } from "./RiskConfirmModal";
import { useI18n, type MessageKey } from "../i18n";
import {
  dispatch,
  openExternalUrl,
  pickDirectory,
  type OfficialTemplateSummaryDto,
  type TemplateDemoRunReportDto,
  type TemplateDemoSummaryDto,
} from "../services/bridge";
import { Badge, Button, Panel, PanelHeader } from "../shell/primitives";
import { formatHumanErrorText } from "../utils/errorHumanizer";
import { classifyFailureDetail } from "../utils/recoveryCta";

const STARTING_POLL_MS = 3000;

const STAGES: ReadonlyArray<{ id: string; labelKey: MessageKey }> = [
  { id: "prepare", labelKey: "templatesDemoStage_prepare" },
  { id: "up", labelKey: "templatesDemoStage_up" },
  { id: "health", labelKey: "templatesDemoStage_health" },
  { id: "preview", labelKey: "templatesDemoStage_preview" },
];

const STATUS: Record<
  string,
  { labelKey: MessageKey; tone: "neutral" | "good" | "warn" | "danger" }
> = {
  prepared: { labelKey: "templatesDemoStatusStarting", tone: "warn" },
  starting: { labelKey: "templatesDemoStatusStarting", tone: "warn" },
  ready: { labelKey: "templatesDemoStatusReady", tone: "good" },
  stopped: { labelKey: "templatesDemoStatusStopped", tone: "neutral" },
  blocked: { labelKey: "templatesDemoStatusBlocked", tone: "danger" },
  failed: { labelKey: "templatesDemoStatusFailed", tone: "danger" },
};

type Notice = { tone: "ok" | "error"; text: string };

export function isDemoTemplate(tpl: Pick<OfficialTemplateSummaryDto, "tags">): boolean {
  return (tpl.tags ?? []).some((tag) => tag.toLowerCase() === "demo");
}

// The owner process resolves relative paths against its own directory, not one the user can see.
export function isAbsolutePath(path: string): boolean {
  return /^(\/|[A-Za-z]:[\\/]|\\\\)/.test(path);
}

export function useTemplateDemos(isPersonalWorkspace: boolean) {
  const { t, lang } = useI18n();
  const [demos, setDemos] = useState<TemplateDemoSummaryDto[]>([]);
  const [reports, setReports] = useState<Record<string, TemplateDemoRunReportDto>>({});
  const [runningTemplateId, setRunningTemplateId] = useState<string | null>(null);
  const [busyDemoId, setBusyDemoId] = useState<string | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const requestRef = useRef(0);
  const errorText = useCallback(
    (error: { code?: string | null; message?: string | null } | null | undefined) =>
      error?.message || formatHumanErrorText(error, lang),
    [lang],
  );

  const refresh = useCallback(async () => {
    const request = ++requestRef.current;
    const res = await dispatch(null, { command: "template_demo_list" }).catch((err: unknown) => ({
      ok: false as const,
      data: null,
      error: { message: String(err) },
    }));
    if (request !== requestRef.current) return;
    if (res.ok) {
      setDemos((res.data as unknown as { demos: TemplateDemoSummaryDto[] }).demos);
      setListError(null);
    } else {
      setListError(errorText(res.error));
    }
  }, [errorText]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const waiting =
    runningTemplateId !== null ||
    demos.some((demo) => demo.status === "starting" || demo.status === "prepared");
  useEffect(() => {
    if (!waiting) return;
    const timer = window.setInterval(() => void refresh(), STARTING_POLL_MS);
    return () => window.clearInterval(timer);
  }, [waiting, refresh]);

  const run = async (templateId: string) => {
    setRunningTemplateId(templateId);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "template_demo_run",
        params: { template_id: templateId },
      });
      if (res.ok && res.data) {
        const report = res.data as unknown as TemplateDemoRunReportDto;
        setReports((prev) => ({ ...prev, [report.demo_run_id]: report }));
      } else {
        setNotice({
          tone: "error",
          text: t("templatesRunDemoFailed", { message: errorText(res.error) }),
        });
      }
    } catch (err) {
      setNotice({ tone: "error", text: t("templatesRunDemoFailed", { message: String(err) }) });
    } finally {
      await refresh();
      setRunningTemplateId(null);
    }
  };

  const stop = async (demoRunId: string, purge: boolean) => {
    setBusyDemoId(demoRunId);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "template_demo_stop",
        params: { demo_run_id: demoRunId, purge },
      });
      setNotice(
        res.ok
          ? {
              tone: "ok",
              text: t(purge ? "templatesDemoPurged" : "templatesDemoStopped", { id: demoRunId }),
            }
          : {
              tone: "error",
              text: t("templatesDemoStopFailed", { message: errorText(res.error) }),
            },
      );
    } catch (err) {
      setNotice({ tone: "error", text: t("templatesDemoStopFailed", { message: String(err) }) });
    } finally {
      await refresh();
      setBusyDemoId(null);
    }
  };

  const promote = async (demoRunId: string, destDir: string, name: string): Promise<boolean> => {
    if (!destDir || !name) {
      setNotice({ tone: "error", text: t("templatesDemoPromoteNeedFields") });
      return false;
    }
    if (!isAbsolutePath(destDir)) {
      setNotice({ tone: "error", text: t("templatesDemoPromoteNeedAbsolute") });
      return false;
    }
    setBusyDemoId(demoRunId);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "template_demo_promote",
        params: { demo_run_id: demoRunId, dest_dir: destDir, project_name: name, overwrite: false },
      });
      setNotice(
        res.ok
          ? {
              tone: "ok",
              text: t(
                isPersonalWorkspace ? "templatesDemoPromoted" : "templatesDemoPromotedToPersonal",
                { id: demoRunId, name },
              ),
            }
          : {
              tone: "error",
              text: t("templatesDemoPromoteFailed", {
                message: errorText(res.error),
              }),
            },
      );
      return res.ok;
    } catch (err) {
      setNotice({ tone: "error", text: t("templatesDemoPromoteFailed", { message: String(err) }) });
      return false;
    } finally {
      setBusyDemoId(null);
    }
  };

  const openPreview = (url: string) =>
    openExternalUrl(url).catch((err: unknown) =>
      setNotice({ tone: "error", text: t("templatesDemoOpenFailed", { message: String(err) }) }),
    );

  return {
    demos,
    reports,
    runningTemplateId,
    busyDemoId,
    notice,
    listError,
    refresh,
    run,
    stop,
    promote,
    openPreview,
  };
}

function DemoRunCard({
  demo,
  report,
  templateName,
  busy,
  onOpenPreview,
  onStop,
  onPurge,
  onPromote,
}: {
  demo: TemplateDemoSummaryDto;
  report?: TemplateDemoRunReportDto;
  templateName: string;
  busy: boolean;
  onOpenPreview: (url: string) => void;
  onStop: () => void;
  onPurge: () => void;
  onPromote: (destDir: string, name: string) => void;
}) {
  const { t } = useI18n();
  const [destDir, setDestDir] = useState("");
  const [projectName, setProjectName] = useState("");
  const status = STATUS[demo.status] ?? { labelKey: null, tone: "neutral" as const };
  const isProblem = demo.status === "failed" || demo.status === "blocked";
  const isLive = demo.status === "ready" || demo.status === "starting" || demo.status === "prepared";
  // The timeline describes the run itself, so it stops being true once the demo is stopped.
  const stages = isLive || isProblem ? report?.stage_timeline : undefined;
  const cta = isProblem ? classifyFailureDetail(demo.failure_stage) : null;

  return (
    <div
      className="space-y-3 rounded-xl border border-ink-200 p-3.5 text-xs"
      data-testid={`template-demo-${demo.demo_run_id}`}
      data-status={demo.status}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="font-semibold text-ink-900">{templateName}</div>
          <code className="break-all text-[11px] text-ink-500">{demo.demo_run_id}</code>
        </div>
        <Badge tone={status.tone}>{status.labelKey ? t(status.labelKey) : demo.status}</Badge>
      </div>

      {stages && (
        <div className="flex flex-wrap gap-1.5" data-testid="template-demo-stages">
          {STAGES.map((stage) => (
            <Badge key={stage.id} tone={stages.includes(stage.id) ? "good" : "neutral"}>
              {t(stage.labelKey)}
            </Badge>
          ))}
        </div>
      )}

      {isProblem && (
        <div
          role="alert"
          data-testid="template-demo-problem"
          className="space-y-1 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900"
        >
          {demo.status_detail && <p className="break-words">{demo.status_detail}</p>}
          {cta && (
            <p className="font-medium">
              {t(cta.stage === "unknown" ? "recoveryHintNone" : cta.hintKey)}
            </p>
          )}
        </div>
      )}

      <div className="flex flex-wrap gap-2">
        {demo.status === "ready" && demo.preview_url && (
          <Button
            size="sm"
            data-testid="template-demo-open"
            onClick={() => onOpenPreview(demo.preview_url as string)}
          >
            <ExternalLink className="h-3.5 w-3.5" />
            <span>{t("templatesDemoOpenPreview")}</span>
          </Button>
        )}
        {isLive && (
          <Button
            size="sm"
            variant="secondary"
            data-testid="template-demo-stop"
            disabled={busy}
            onClick={onStop}
          >
            <Square className="h-3.5 w-3.5" />
            <span>{t("templatesDemoStopBtn")}</span>
          </Button>
        )}
        <Button
          size="sm"
          variant="secondary"
          data-testid="template-demo-purge"
          disabled={busy}
          onClick={onPurge}
        >
          <Trash2 className="h-3.5 w-3.5" />
          <span>{t("templatesDemoPurgeBtn")}</span>
        </Button>
      </div>

      {(demo.status === "ready" || demo.status === "stopped") && (
        <div className="space-y-2 border-t border-ink-100 pt-3" data-testid="template-demo-promote">
          <div>
            <p className="font-medium text-ink-900">{t("templatesDemoPromoteTitle")}</p>
            <p className="text-ink-500">{t("templatesDemoPromoteHint")}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <input
              value={destDir}
              onChange={(e) => setDestDir(e.target.value)}
              aria-label={t("templatesDemoPromoteDirPh")}
              placeholder={t("templatesDemoPromoteDirPh")}
              data-testid="template-demo-promote-dir"
              className="min-w-[200px] flex-1 rounded-lg border border-ink-200 px-2.5 py-1.5"
            />
            <Button
              size="sm"
              variant="secondary"
              aria-label={t("templatesDemoPickDirBtn")}
              title={t("templatesDemoPickDirBtn")}
              onClick={() =>
                void pickDirectory()
                  .then((dir) => dir && setDestDir(dir))
                  .catch(() => undefined)
              }
            >
              <FolderOpen className="h-3.5 w-3.5" />
            </Button>
            <input
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              aria-label={t("templatesDemoPromoteNamePh")}
              placeholder={t("templatesDemoPromoteNamePh")}
              data-testid="template-demo-promote-name"
              className="min-w-[140px] rounded-lg border border-ink-200 px-2.5 py-1.5"
            />
            <Button
              size="sm"
              data-testid="template-demo-promote-btn"
              disabled={busy || !destDir.trim() || !projectName.trim()}
              onClick={() => onPromote(destDir.trim(), projectName.trim())}
            >
              <FolderPlus className="h-3.5 w-3.5" />
              <span>{t("templatesDemoPromoteBtn")}</span>
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}

export default function TemplateDemoPanel({
  controller,
  templates,
  onPromoted,
}: {
  controller: ReturnType<typeof useTemplateDemos>;
  templates: OfficialTemplateSummaryDto[];
  onPromoted: (projectDir: string) => void;
}) {
  const { t } = useI18n();
  const { demos, reports, runningTemplateId, busyDemoId, notice, listError } = controller;
  const [purgeTarget, setPurgeTarget] = useState<TemplateDemoSummaryDto | null>(null);
  const nameOf = (templateId: string) =>
    templates.find((tpl) => tpl.template_id === templateId)?.name ?? templateId;

  if (demos.length === 0 && !notice && !listError && !runningTemplateId) return null;

  return (
    <Panel data-testid="template-demo-panel">
      <PanelHeader
        title={t("templatesDemoPanelTitle")}
        desc={t("templatesDemoPanelDesc")}
        action={
          <Button
            size="sm"
            variant="ghost"
            aria-label={t("templatesDemoRefreshBtn")}
            title={t("templatesDemoRefreshBtn")}
            onClick={() => void controller.refresh()}
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </Button>
        }
      />
      <div className="space-y-3 p-4">
        {notice && (
          <div
            role={notice.tone === "error" ? "alert" : "status"}
            data-testid="template-demo-notice"
            className={`rounded-lg border px-3 py-2 text-xs ${
              notice.tone === "error"
                ? "border-rose-200 bg-rose-50 text-rose-900"
                : "border-emerald-200 bg-emerald-50 text-emerald-900"
            }`}
          >
            {notice.text}
          </div>
        )}
        {listError && (
          <div
            role="alert"
            className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-900"
          >
            {t("templatesDemoListFailed", { message: listError })}
          </div>
        )}
        {runningTemplateId && (
          <p role="status" className="text-xs text-ink-600" data-testid="template-demo-running">
            {t("templatesDemoPreparing", { name: nameOf(runningTemplateId) })}
          </p>
        )}
        {demos.map((demo) => (
          <DemoRunCard
            key={demo.demo_run_id}
            demo={demo}
            report={reports[demo.demo_run_id]}
            templateName={nameOf(demo.template_id)}
            busy={busyDemoId !== null}
            onOpenPreview={(url) => void controller.openPreview(url)}
            onStop={() => void controller.stop(demo.demo_run_id, false)}
            onPurge={() => setPurgeTarget(demo)}
            onPromote={(destDir, name) =>
              void controller.promote(demo.demo_run_id, destDir, name).then((ok) => {
                if (ok) onPromoted(destDir);
              })
            }
          />
        ))}
      </div>
      <RiskConfirmModal
        open={purgeTarget !== null}
        risk="high"
        title={t("templatesDemoPurgeBtn")}
        summary={t("templatesDemoPurgeConfirm")}
        impacts={
          purgeTarget
            ? [
                {
                  label: t("templatesDemoImpactTemplate"),
                  value: nameOf(purgeTarget.template_id),
                },
                { label: t("templatesDemoImpactRun"), value: purgeTarget.demo_run_id },
              ]
            : []
        }
        confirmLabel={t("templatesDemoPurgeBtn")}
        busy={busyDemoId !== null}
        onCancel={() => setPurgeTarget(null)}
        onConfirm={async () => {
          if (!purgeTarget) return;
          await controller.stop(purgeTarget.demo_run_id, true);
          setPurgeTarget(null);
        }}
      />
    </Panel>
  );
}
