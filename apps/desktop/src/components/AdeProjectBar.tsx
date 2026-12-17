import { useCallback, useEffect, useState } from "react";
import {
  Bot,
  Bug,
  CheckCircle2,
  FileCode2,
  KanbanSquare,
  MessageSquarePlus,
  Play,
  RotateCcw,
  Send,
} from "lucide-react";
import { useI18n } from "../i18n";
import { dispatch, type IndexedProjectDto } from "../services/bridge";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";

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
  review_comments?: AdeDiffLineCommentDto[];
  active_account_used?: string | null;
  safety_checkpoint_path?: string | null;
}

interface Props {
  projectDir: string;
  activeProject: IndexedProjectDto | null;
  refreshToken: number;
}

export default function AdeProjectBar({ projectDir, activeProject, refreshToken }: Props) {
  const { t } = useI18n();
  const [assignments, setAssignments] = useState<AdeAssignmentItem[]>([]);
  const [itemKind, setItemKind] = useState<"board_task" | "test_bug">("board_task");
  const [itemId, setItemId] = useState("TASK-101");
  const [title, setTitle] = useState("");
  const [agentId, setAgentId] = useState("claude-code");
  const [envStage, setEnvStage] = useState("dev");
  const [rules, setRules] = useState("");
  const [simulateFailover, setSimulateFailover] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  // Diff review state
  const [reviewingId, setReviewingId] = useState<string | null>(null);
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
      setAssignments(
        ((res.data as { assignments?: AdeAssignmentItem[] }).assignments) ?? []
      );
    }
  }, [activeProject?.project_id, projectDir]);

  useEffect(() => {
    if (projectDir) {
      void loadAssignments();
    }
  }, [loadAssignments, projectDir, refreshToken]);

  const handleAssign = async () => {
    if (!title.trim() || !itemId.trim()) return;
    setBusy(true);
    setNotice(null);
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
        setNotice(res.error?.message ?? t("v2OpFailed"));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleExecute = async (assignment: AdeAssignmentItem) => {
    setBusy(true);
    setNotice(null);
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
        };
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
        setNotice(res.error?.message ?? t("v2OpFailed"));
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
    try {
      const res = await dispatch(projectDir, {
        command: "ade_task_review",
        params: {
          assignment_id: assignmentId,
          decision,
          reviewer_note: reviewerNote.trim() || null,
          line_comments: pendingComments,
        },
      });
      if (res.ok) {
        setPendingComments([]);
        setReviewerNote("");
        if (decision === "approve_merge") {
          setReviewingId(null);
          setNotice(t("v2AdeMergedMsg"));
        } else {
          setNotice(t("v2AdeReviewSavedMsg"));
        }
        await loadAssignments();
      } else {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      }
    } finally {
      setBusy(false);
    }
  };

  const activeReviewItem =
    assignments.find((a) => a.assignment_id === reviewingId) ?? null;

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
            value={agentId}
            onChange={(e) => setAgentId(e.target.value)}
            className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
          >
            <option value="claude-code">Claude Code</option>
            <option value="codex">OpenAI Codex</option>
            <option value="gemini-cli">Gemini CLI</option>
            <option value="cursor">Cursor</option>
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
            <div className="font-mono text-[11px] text-ink-500">
              {activeReviewItem.worktree_path ?? "-"}
            </div>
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
