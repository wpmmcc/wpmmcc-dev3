import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Bot,
  Bug,
  CheckCircle2,
  FileCode2,
  KanbanSquare,
  Lock,
  MessageSquarePlus,
  Play,
  RefreshCw,
  RotateCcw,
  Send,
} from "lucide-react";
import { translate, useI18n } from "../i18n";
import { dispatch, type AgentAdapterDto, type IndexedProjectDto } from "../services/bridge";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";
import { formatHumanErrorText } from "../utils/errorHumanizer";

interface AdeDiffLineCommentDto {
  file_path: string;
  line_number: number;
  comment: string;
  author?: string;
  created_at?: string;
}

interface AdeAssignmentItem {
  assignment_id: string;
  item_kind: string;
  item_id: string;
  title: string;
  assigned_agent_id: string;
  env_stage?: string | null;
  status: string;
  interactions: string[];
  worktree_path?: string | null;
  changed_files?: string[];
  diff_patch?: string;
  diff_sha256?: string | null;
  base_sha?: string | null;
  review_comments?: AdeDiffLineCommentDto[];
  active_account_used?: string | null;
  safety_checkpoint_path?: string | null;
}

export interface AdeDiffLockSnapshot {
  diff_sha256: string;
  base_sha: string;
  recorded_at?: string | null;
}

export interface AdeReviewConflictAlert {
  kind: "diff_stale" | "main_dirty" | "partial_failed" | "generic";
  title: string;
  summary: string;
  nextStep: string;
  failedOps: string[];
  checkpointPath?: string | null;
  technicalDetail: string;
}

/**
 * F03: Parse ADE merge/review conflict errors (`ADE_REVIEW_DIFF_STALE`,
 * `ADE_MAIN_DIRTY_CONFLICT`, `ADE_MERGE_PARTIAL_FAILED`, `failed_ops`) into
 * structured humanized alerts.
 */
export function parseAdeReviewConflict(
  error: { code?: string | null; message?: string | null; hint?: string | null } | string | null | undefined,
  lang: "zh" | "en" = "zh"
): AdeReviewConflictAlert {
  const rawCode = typeof error === "object" && error ? String(error.code ?? "") : "";
  const rawMsg =
    typeof error === "string"
      ? error
      : error && typeof error === "object"
        ? String(error.message ?? "")
        : "";
  const rawHint = typeof error === "object" && error ? String(error.hint ?? "") : "";
  const combined = `${rawCode} ${rawMsg} ${rawHint}`;

  let failedOps: string[] = [];
  let checkpointPath: string | null = null;
  const jsonStart = rawMsg.indexOf("{");
  if (jsonStart >= 0) {
    try {
      const parsed = JSON.parse(rawMsg.slice(jsonStart)) as {
        failed_ops?: unknown[];
        safety_checkpoint_path?: string;
      };
      if (Array.isArray(parsed.failed_ops)) {
        failedOps = parsed.failed_ops.map((x) => String(x));
      }
      if (typeof parsed.safety_checkpoint_path === "string") {
        checkpointPath = parsed.safety_checkpoint_path;
      }
    } catch {
      // ignore non-JSON tail
    }
  }

  if (combined.includes("ADE_REVIEW_DIFF_STALE")) {
    return {
      kind: "diff_stale",
      title: translate(lang, "adeRevDiffStaleTitle"),
      summary: translate(lang, "adeRevDiffStaleSummary"),
      nextStep: translate(lang, "adeRevDiffStaleNext"),
      failedOps,
      checkpointPath,
      technicalDetail: `${rawCode ? `${rawCode}: ` : ""}${rawMsg}`,
    };
  }

  if (combined.includes("ADE_MAIN_DIRTY_CONFLICT")) {
    return {
      kind: "main_dirty",
      title: translate(lang, "adeRevMainDirtyTitle"),
      summary: translate(lang, "adeRevMainDirtySummary"),
      nextStep: translate(lang, "adeRevMainDirtyNext"),
      failedOps,
      checkpointPath,
      technicalDetail: `${rawCode ? `${rawCode}: ` : ""}${rawMsg}`,
    };
  }

  if (combined.includes("ADE_MERGE_PARTIAL_FAILED") || failedOps.length > 0) {
    return {
      kind: "partial_failed",
      title: translate(lang, "adeRevPartialFailedTitle"),
      summary: translate(lang, "adeRevPartialFailedSummary"),
      nextStep: rawHint || translate(lang, "adeRevPartialFailedNext"),
      failedOps,
      checkpointPath,
      technicalDetail: `${rawCode ? `${rawCode}: ` : ""}${rawMsg}`,
    };
  }

  return {
    kind: "generic",
    title: translate(lang, "adeRevGenericFailedTitle"),
    summary: formatHumanErrorText(error, lang),
    nextStep: rawHint || "",
    failedOps,
    checkpointPath,
    technicalDetail: `${rawCode ? `${rawCode}: ` : ""}${rawMsg}`,
  };
}

interface Props {
  projectDir: string;
  activeProject: IndexedProjectDto | null;
  refreshToken: number;
}

export default function AdeProjectBar({ projectDir, activeProject, refreshToken }: Props) {
  const { t, lang } = useI18n();
  const [assignments, setAssignments] = useState<AdeAssignmentItem[]>([]);
  const [itemKind, setItemKind] = useState<"board_task" | "test_bug">("board_task");
  const [itemId, setItemId] = useState("TASK-101");
  const [title, setTitle] = useState("");
  const [agentId, setAgentId] = useState("claude-code");
  const [scannedAgents, setScannedAgents] = useState<Array<{ id: string; label: string }>>([]);
  const [envStage, setEnvStage] = useState("dev");
  const [rules, setRules] = useState("");
  const [simulateFailover, setSimulateFailover] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  // Diff review + F03 SHA lock state
  const [reviewingId, setReviewingId] = useState<string | null>(null);
  const [diffLocks, setDiffLocks] = useState<Record<string, AdeDiffLockSnapshot>>({});
  const [reviewConflict, setReviewConflict] = useState<AdeReviewConflictAlert | null>(null);
  const [draftFile, setDraftFile] = useState("src/index.ts");
  const [draftLine, setDraftLine] = useState(1);
  const [draftComment, setDraftComment] = useState("");
  const [pendingComments, setPendingComments] = useState<AdeDiffLineCommentDto[]>([]);
  const [reviewerNote, setReviewerNote] = useState("");

  const loadAssignments = useCallback(async () => {
    const res = await dispatch(projectDir, {
      command: "ade_task_list",
      params: { filter_project_id: activeProject?.project_id ?? null },
    });
    if (res.ok && res.data) {
      const list = ((res.data as { assignments?: AdeAssignmentItem[] }).assignments) ?? [];
      setAssignments(list);
      setDiffLocks((prev) => {
        const next = { ...prev };
        for (const item of list) {
          if (item.diff_sha256 && item.base_sha && !next[item.assignment_id]) {
            next[item.assignment_id] = {
              diff_sha256: item.diff_sha256,
              base_sha: item.base_sha,
            };
          }
        }
        return next;
      });
    }
  }, [activeProject?.project_id, projectDir]);

  useEffect(() => {
    if (projectDir) {
      void loadAssignments();
    }
  }, [loadAssignments, projectDir, refreshToken]);

  useEffect(() => {
    let cancelled = false;
    void dispatch(projectDir || null, { command: "agent_scan" })
      .then((agRes) => {
        if (cancelled || !agRes.ok || !agRes.data) return;
        const raw = Array.isArray(agRes.data)
          ? (agRes.data as AgentAdapterDto[])
          : ((agRes.data as { adapters?: AgentAdapterDto[] })?.adapters ?? []);
        const byId = new Map<string, string>();
        for (const item of raw) {
          const id = String(
            (item as unknown as { agent_id?: string }).agent_id ?? item.id ?? ""
          ).trim();
          if (!id || id === "wpmmcc-mock-agent" || byId.has(id)) continue;
          const label = String(
            (item as unknown as { display_name?: string }).display_name ?? item.name ?? id
          );
          byId.set(id, label);
        }
        const defaults: Array<[string, string]> = [
          ["claude-code", "Claude Code"],
          ["codex", "OpenAI Codex"],
          ["gemini-cli", "Gemini CLI"],
          ["cursor", "Cursor"],
        ];
        for (const [id, label] of defaults) {
          if (!byId.has(id)) byId.set(id, label);
        }
        const list = Array.from(byId.entries()).map(([id, label]) => ({ id, label }));
        setScannedAgents(list);
        setAgentId((prev) => (list.some((a) => a.id === prev) ? prev : list[0]?.id ?? prev));
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [projectDir, refreshToken]);

  const refreshDiffLockSnapshot = useCallback(
    async (assignmentId: string) => {
      setReviewConflict(null);
      try {
        const res = await dispatch(projectDir, {
          command: "ade_task_diff",
          params: { assignment_id: assignmentId },
        } as unknown as Parameters<typeof dispatch>[1]);
        if (res.ok && res.data && typeof res.data === "object") {
          const d = res.data as {
            diff_sha256?: string;
            base_sha?: string;
            diff_patch?: string;
            changed_files?: string[];
            recorded_at?: string;
          };
          if (d.diff_sha256 && d.base_sha) {
            setDiffLocks((prev) => ({
              ...prev,
              [assignmentId]: {
                diff_sha256: d.diff_sha256!,
                base_sha: d.base_sha!,
                recorded_at: d.recorded_at ?? null,
              },
            }));
          }
          if (d.diff_patch !== undefined || Array.isArray(d.changed_files)) {
            setAssignments((prev) =>
              prev.map((a) =>
                a.assignment_id === assignmentId
                  ? {
                      ...a,
                      diff_patch: d.diff_patch ?? a.diff_patch,
                      changed_files: d.changed_files ?? a.changed_files,
                      diff_sha256: d.diff_sha256 ?? a.diff_sha256,
                      base_sha: d.base_sha ?? a.base_sha,
                    }
                  : a
              )
            );
          }
        }
      } catch {
        // Fallback silently to existing assignment diff snapshot
      }
    },
    [projectDir]
  );

  const handleAssign = async () => {
    if (!title.trim() || !itemId.trim()) return;
    setBusy(true);
    setNotice(null);
    setReviewConflict(null);
    try {
      const res = await dispatch(projectDir, {
        command: "ade_task_assign",
        params: {
          target_project_dir: projectDir,
          item_kind: itemKind,
          item_id: itemId.trim(),
          title: title.trim(),
          assigned_agent_id: agentId,
          container_id: null,
          env_stage: envStage,
          execution_rules: rules.trim() || "Follow project spec and run verification suite.",
          status: "assigned",
          follow_up_message: null,
        },
      });
      if (res.ok) {
        setTitle("");
        await loadAssignments();
      } else {
        setNotice(formatHumanErrorText(res.error, lang));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleExecute = async (assignment: AdeAssignmentItem) => {
    setBusy(true);
    setNotice(null);
    setReviewConflict(null);
    try {
      const res = await dispatch(projectDir, {
        command: "ade_task_execute",
        params: {
          assignment_id: assignment.assignment_id,
          simulate_quota_failover: simulateFailover,
          bound_skill_ids: null,
        },
      });
      if (res.ok && res.data) {
        const d = res.data as {
          assignment?: AdeAssignmentItem;
          account_used?: string;
          diff_sha256?: string;
          base_sha?: string;
        };
        if (d.diff_sha256 && d.base_sha) {
          setDiffLocks((prev) => ({
            ...prev,
            [assignment.assignment_id]: {
              diff_sha256: d.diff_sha256!,
              base_sha: d.base_sha!,
            },
          }));
        }
        const filesCount = d.assignment?.changed_files?.length ?? 0;
        setNotice(
          t("v2AdeExecutedMsg", {
            account: d.account_used ?? assignment.assigned_agent_id,
            files: filesCount,
          })
        );
        setReviewingId(assignment.assignment_id);
        if (d.assignment?.changed_files && d.assignment.changed_files.length > 0) {
          setDraftFile(d.assignment.changed_files[0]);
        }
        await loadAssignments();
      } else {
        setNotice(formatHumanErrorText(res.error, lang));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleAddLineComment = () => {
    if (!draftFile.trim() || !draftComment.trim()) return;
    setPendingComments((prev) => [
      ...prev,
      {
        file_path: draftFile.trim(),
        line_number: Math.max(1, Math.floor(draftLine || 1)),
        comment: draftComment.trim(),
      },
    ]);
    setDraftComment("");
  };

  const handleSubmitReview = async (
    assignmentId: string,
    decision: "request_changes" | "approve_merge"
  ) => {
    setBusy(true);
    setNotice(null);
    setReviewConflict(null);
    try {
      const lock = diffLocks[assignmentId];
      const reviewParams: Record<string, unknown> = {
        assignment_id: assignmentId,
        decision,
        reviewer_note: reviewerNote.trim() || null,
        line_comments: pendingComments,
      };
      if (decision === "approve_merge" && lock) {
        reviewParams.expected_diff_sha256 = lock.diff_sha256;
        reviewParams.expected_base_sha = lock.base_sha;
      }
      const res = await dispatch(projectDir, {
        command: "ade_task_review",
        params: reviewParams,
      } as unknown as Parameters<typeof dispatch>[1]);
      if (res.ok) {
        const d = (res.data ?? {}) as {
          failed_ops?: string[];
          merged_files?: string[];
          safety_checkpoint_path?: string;
          diff_sha256?: string;
          base_sha?: string;
        };
        if (Array.isArray(d.failed_ops) && d.failed_ops.length > 0) {
          setReviewConflict({
            kind: "partial_failed",
            title: t("adeRevFailedOpsTitle"),
            summary: t("adeRevFailedOpsSummary", { count: d.failed_ops.length }),
            nextStep: t("adeRevFailedOpsNext"),
            failedOps: d.failed_ops,
            checkpointPath: d.safety_checkpoint_path ?? null,
            technicalDetail: d.failed_ops.join("; "),
          });
          return;
        }
        setPendingComments([]);
        setReviewerNote("");
        if (decision === "approve_merge") {
          setReviewingId(null);
          const mergedCount = d.merged_files?.length;
          setNotice(
            mergedCount !== undefined
              ? `${t("v2AdeMergedMsg")} (${t("adeRevAppliedFilesLocally", { count: mergedCount })}${d.diff_sha256 ? ` · diff=${d.diff_sha256.slice(0, 12)}` : ""})`
              : t("v2AdeMergedMsg")
          );
        } else {
          setNotice(t("v2AdeReviewSavedMsg"));
        }
        await loadAssignments();
      } else {
        setReviewConflict(parseAdeReviewConflict(res.error, lang));
      }
    } finally {
      setBusy(false);
    }
  };

  const activeReviewItem =
    assignments.find((a) => a.assignment_id === reviewingId) ?? null;
  const activeLock = activeReviewItem
    ? diffLocks[activeReviewItem.assignment_id] ??
      (activeReviewItem.diff_sha256 && activeReviewItem.base_sha
        ? {
            diff_sha256: activeReviewItem.diff_sha256,
            base_sha: activeReviewItem.base_sha,
          }
        : null)
    : null;

  return (
    <Panel>
      <PanelHeader
        title={t("v2AdeBarTitle")}
        desc={t("v2AdeBarDesc")}
        action={
          <div className="flex items-center gap-2">
            <label className="flex items-center gap-1.5 text-[11px] text-ink-600">
              <input
                type="checkbox"
                checked={simulateFailover}
                onChange={(e) => setSimulateFailover(e.target.checked)}
              />
              <span>{t("v2AdeSimFailoverToggle")}</span>
            </label>
            <Badge tone="good">
              <Bot className="h-3 w-3" />
              <span>{t("v2AdeActiveCountBadge", { count: assignments.length })}</span>
            </Badge>
          </div>
        }
      />

      {notice && (
        <div className="mx-4 mt-3 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900">
          {notice}
        </div>
      )}

      {reviewConflict && (
        <div
          data-testid="ade-review-conflict-alert"
          role="alert"
          className="mx-4 mt-3 space-y-2 rounded-xl border border-rose-300 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-950"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-semibold text-rose-900">
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-600" />
              <span>{reviewConflict.title}</span>
            </div>
            {activeReviewItem && (
              <Button
                size="sm"
                variant="secondary"
                data-testid="ade-conflict-refresh-diff-btn"
                disabled={busy}
                onClick={() => void refreshDiffLockSnapshot(activeReviewItem.assignment_id)}
              >
                <RefreshCw className="h-3 w-3" />
                <span>{t("adeRevRefreshRelockBtn")}</span>
              </Button>
            )}
          </div>
          <p className="text-[11px] text-rose-900">{reviewConflict.summary}</p>
          {reviewConflict.nextStep && (
            <p className="text-[11px] text-rose-800">{reviewConflict.nextStep}</p>
          )}
          {reviewConflict.failedOps.length > 0 && (
            <div
              data-testid="ade-failed-ops-list"
              className="space-y-0.5 rounded-lg border border-rose-200 bg-white/80 p-2 font-mono text-[10px] text-rose-900"
            >
              {reviewConflict.failedOps.map((op, i) => (
                <div key={`fop-${i}`}>{op}</div>
              ))}
            </div>
          )}
          {reviewConflict.checkpointPath && (
            <div className="font-mono text-[10px] text-rose-800">
              {`safety_checkpoint=${reviewConflict.checkpointPath}`}
            </div>
          )}
        </div>
      )}

      <div className="grid gap-2.5 px-4 py-3 md:grid-cols-6">
        <Field label={t("v2AdeKindLabel")}>
          <select
            value={itemKind}
            onChange={(e) =>
              setItemKind(e.target.value === "test_bug" ? "test_bug" : "board_task")
            }
            className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
          >
            <option value="board_task">{t("v2AdeKindTaskOpt")}</option>
            <option value="test_bug">{t("v2AdeKindBugOpt")}</option>
          </select>
        </Field>
        <Field label="ID">
          <input
            type="text"
            value={itemId}
            onChange={(e) => setItemId(e.target.value)}
            className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
          />
        </Field>
        <div className="md:col-span-2">
          <Field label={t("v2AdeTitleLabel")}>
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder={t("v2AdeTitlePlaceholder")}
              className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
            />
          </Field>
        </div>
        <Field label="Agent">
          <select
            data-testid="ade-project-bar-agent-select"
            value={agentId}
            onChange={(e) => setAgentId(e.target.value)}
            className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
          >
            {(scannedAgents.length > 0
              ? scannedAgents
              : [
                  { id: "claude-code", label: "Claude Code" },
                  { id: "codex", label: "OpenAI Codex" },
                  { id: "gemini-cli", label: "Gemini CLI" },
                  { id: "cursor", label: "Cursor" },
                ]
            ).map((ag) => (
              <option key={ag.id} value={ag.id}>
                {ag.label}
              </option>
            ))}
          </select>
        </Field>
        <Field label={t("v2EnvStageLabel")}>
          <select
            value={envStage}
            onChange={(e) => setEnvStage(e.target.value)}
            className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
          >
            <option value="dev">{t("v2EnvStageDev")}</option>
            <option value="test">{t("v2EnvStageTest")}</option>
            <option value="prod">{t("v2EnvStageProd")}</option>
          </select>
        </Field>

        <div className="md:col-span-5">
          <input
            type="text"
            value={rules}
            onChange={(e) => setRules(e.target.value)}
            placeholder={t("v2AdeRulesPlaceholder")}
            className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
          />
        </div>
        <div className="flex items-center justify-end">
          <Button size="sm" disabled={busy} onClick={() => void handleAssign()}>
            <Send className="h-3.5 w-3.5" />
            <span>{t("v2AdeDispatchBtn")}</span>
          </Button>
        </div>
      </div>

      {assignments.length > 0 && (
        <div className="divide-y divide-ink-100 border-t border-ink-100">
          {assignments.slice(0, 6).map((a) => {
            const filesCount = a.changed_files?.length ?? 0;
            const isReviewOpen = reviewingId === a.assignment_id;
            return (
              <div
                key={a.assignment_id}
                className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-xs"
              >
                <div className="flex flex-wrap items-center gap-2">
                  {a.item_kind === "test_bug" ? (
                    <Bug className="h-3.5 w-3.5 text-rose-600" />
                  ) : (
                    <KanbanSquare className="h-3.5 w-3.5 text-accent" />
                  )}
                  <span className="font-mono text-[11px] text-ink-500">{a.item_id}</span>
                  <span className="font-medium text-ink-900">{a.title}</span>
                  {a.active_account_used && (
                    <Badge tone="neutral">{a.active_account_used}</Badge>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge tone="neutral">{a.assigned_agent_id}</Badge>
                  <Badge
                    tone={
                      a.status === "resolved"
                        ? "good"
                        : a.status === "changes_requested"
                          ? "warn"
                          : "good"
                    }
                  >
                    {a.status}
                  </Badge>
                  {a.status !== "resolved" && (
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={busy}
                      onClick={() => void handleExecute(a)}
                    >
                      <Play className="h-3 w-3" />
                      <span>{t("v2AdeRunAgentBtn")}</span>
                    </Button>
                  )}
                  {(filesCount > 0 || Boolean(a.diff_patch)) && (
                    <Button
                      size="sm"
                      variant={isReviewOpen ? "primary" : "secondary"}
                      onClick={() => {
                        if (isReviewOpen) {
                          setReviewingId(null);
                        } else {
                          setReviewingId(a.assignment_id);
                          if (a.changed_files && a.changed_files.length > 0) {
                            setDraftFile(a.changed_files[0]);
                          }
                          void refreshDiffLockSnapshot(a.assignment_id);
                        }
                      }}
                    >
                      <FileCode2 className="h-3 w-3" />
                      <span>
                        {isReviewOpen
                          ? t("v2AdeHideDiffBtn")
                          : t("v2AdeViewDiffBtn", { files: filesCount })}
                      </span>
                    </Button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {activeReviewItem && (
        <div className="space-y-3 border-t border-ink-200 bg-ink-50/70 px-4 py-3.5 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-semibold text-ink-900">
              {`${t("v2AdeDiffModalTitle")} — ${activeReviewItem.item_id}`}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <div className="font-mono text-[11px] text-ink-500">
                {activeReviewItem.worktree_path ?? "-"}
              </div>
              <Button
                size="sm"
                variant="secondary"
                data-testid="ade-refresh-diff-btn"
                disabled={busy}
                onClick={() => void refreshDiffLockSnapshot(activeReviewItem.assignment_id)}
              >
                <RefreshCw className="h-3 w-3" />
                <span>{t("adeRevRefreshDiffShaBtn")}</span>
              </Button>
            </div>
          </div>

          {/* F03: Diff SHA-256 & Baseline SHA Lock Bar */}
          <div
            data-testid="ade-diff-sha-lock-bar"
            className="flex flex-wrap items-center gap-3 rounded-lg border border-ink-200 bg-white px-3 py-2 font-mono text-[11px] text-ink-700"
          >
            <span className="inline-flex items-center gap-1 font-sans font-medium text-ink-800">
              <Lock className="h-3.5 w-3.5 text-emerald-600" />
              {t("adeRevDiffShaLockLabel")}
            </span>
            <span title={activeLock?.diff_sha256 ?? ""}>
              diff_sha256=
              <strong className="text-ink-900">
                {activeLock?.diff_sha256 ? activeLock.diff_sha256.slice(0, 16) : "-"}
              </strong>
            </span>
            <span title={activeLock?.base_sha ?? ""}>
              base_sha=
              <strong className="text-ink-900">
                {activeLock?.base_sha ? activeLock.base_sha.slice(0, 16) : "-"}
              </strong>
            </span>
          </div>

          <pre className="max-h-56 overflow-auto rounded-xl border border-ink-200 bg-ink-900 p-3 font-mono text-[11px] leading-relaxed text-ink-100">
            {(activeReviewItem.diff_patch || "").split("\n").map((line, i) => {
              let cls = "text-slate-200";
              if (line.startsWith("+") && !line.startsWith("+++")) {
                cls = "text-emerald-300";
              } else if (line.startsWith("-") && !line.startsWith("---")) {
                cls = "text-rose-300";
              } else if (line.startsWith("@@")) {
                cls = "text-sky-300";
              }
              return (
                <div key={`${activeReviewItem.assignment_id}-d-${i}`} className={cls}>
                  {line}
                </div>
              );
            })}
          </pre>

          <div className="grid gap-2 md:grid-cols-6">
            <div className="md:col-span-2">
              <input
                type="text"
                value={draftFile}
                onChange={(e) => setDraftFile(e.target.value)}
                placeholder={t("v2AdeLineFilePlaceholder")}
                className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </div>
            <div>
              <input
                type="number"
                min={1}
                value={draftLine}
                onChange={(e) => setDraftLine(Number(e.target.value) || 1)}
                placeholder={t("v2AdeLineNumLabel")}
                className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </div>
            <div className="md:col-span-2">
              <input
                type="text"
                value={draftComment}
                onChange={(e) => setDraftComment(e.target.value)}
                placeholder={t("v2AdeLineCommentPlaceholder")}
                className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
              />
            </div>
            <div className="flex justify-end">
              <Button size="sm" variant="secondary" onClick={handleAddLineComment}>
                <MessageSquarePlus className="h-3.5 w-3.5" />
                <span>{t("v2AdeAddLineCommentBtn")}</span>
              </Button>
            </div>
          </div>

          {(pendingComments.length > 0 ||
            (activeReviewItem.review_comments?.length ?? 0) > 0) && (
            <div className="space-y-1 rounded-lg border border-ink-200 bg-white p-2.5">
              {[...(activeReviewItem.review_comments ?? []), ...pendingComments].map(
                (c, idx) => (
                  <div
                    key={`rc-${idx}`}
                    className="font-mono text-[11px] text-ink-700"
                  >
                    {`${c.file_path}:${c.line_number} — ${c.comment}`}
                  </div>
                )
              )}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2">
            <input
              type="text"
              value={reviewerNote}
              onChange={(e) => setReviewerNote(e.target.value)}
              placeholder={t("v2AdeReviewerNotePlaceholder")}
              className="min-w-[240px] flex-1 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
            />
            <div className="flex flex-wrap gap-2">
              <Button
                size="sm"
                variant="secondary"
                disabled={busy}
                onClick={() =>
                  void handleSubmitReview(
                    activeReviewItem.assignment_id,
                    "request_changes"
                  )
                }
              >
                <RotateCcw className="h-3.5 w-3.5" />
                <span>{t("v2AdeRequestChangesBtn")}</span>
              </Button>
              <Button
                size="sm"
                disabled={busy || activeReviewItem.status === "resolved"}
                onClick={() =>
                  void handleSubmitReview(
                    activeReviewItem.assignment_id,
                    "approve_merge"
                  )
                }
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                <span>{t("v2AdeApproveMergeBtn")}</span>
              </Button>
            </div>
          </div>
        </div>
      )}
    </Panel>
  );
}
