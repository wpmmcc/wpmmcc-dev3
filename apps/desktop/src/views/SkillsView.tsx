import { useCallback, useEffect, useState } from "react";
import { Building2, FolderOpen, RefreshCw, Sparkles, Upload } from "lucide-react";
import {
  fetchFadeWorkspaces,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { useI18n } from "../i18n";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";
import { dispatch, pickFile, type AgentAdapterDto } from "../services/bridge";
import { formatHumanErrorText } from "../utils/errorHumanizer";

interface SkillItem {
  id: string;
  name: string;
  version: string;
  category: string;
  description: string;
  compatibility?: string;
  platforms?: string[];
  min_ram_mb?: number;
  when_to_use?: string;
  mcp_tools?: string[];
  verify_checklist?: string[];
}

interface Props {
  projectDir: string;
  refreshToken: number;
  activeWorkspace?: FadeWorkspaceDto | null;
}

interface OrgTemplateSkillDraft {
  template_id: string;
  name: string;
  resource_kind: string;
  latest_version: string;
  approved_internal?: boolean;
  review_status?: string;
  visibility?: string;
  summary?: string;
}

/**
 * O04: Official vs Independent Organization Skill Workbench.
 * - Official public skills are fetched cleanly via `skill_catalog` without org IDs or org sessions.
 * - Independent organization skills are fetched strictly from the connected `org-server` via
 *   `fade_template_catalog_query`; legacy cloud org skill endpoints are NEVER called.
 */
export default function SkillsView({ projectDir, refreshToken, activeWorkspace }: Props) {
  const { locale, t } = useI18n();
  const [skills, setSkills] = useState<SkillItem[]>([]);
  const [orgTemplateSkills, setOrgTemplateSkills] = useState<OrgTemplateSkillDraft[]>([]);
  const [orgCatalogError, setOrgCatalogError] = useState<string | null>(null);
  const [detectedWorkspace, setDetectedWorkspace] = useState<FadeWorkspaceDto | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [orgLoading, setOrgLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [lastPath, setLastPath] = useState<string | null>(null);
  const hasProject = Boolean(projectDir.trim());

  const effectiveWorkspace = activeWorkspace ?? detectedWorkspace;
  const isOrgWorkspace = effectiveWorkspace?.workspace_type === "organization";

  // Org Skill draft submit state (org_template_submit -> connected org-server)
  const [draftName, setDraftName] = useState("org-custom-skill");
  const [draftVersion, setDraftVersion] = useState("1.0.0");
  const [draftKind, setDraftKind] = useState<"skill" | "mcp" | "plugin">("skill");
  const [draftSummary, setDraftSummary] = useState("");
  const [draftArchivePath, setDraftArchivePath] = useState("");
  const [draftVisibility, setDraftVisibility] = useState<
    "all_members" | "departments" | "members"
  >("all_members");
  const [draftDeptIds, setDraftDeptIds] = useState("");
  const [draftMemberIds, setDraftMemberIds] = useState("");
  const [agentChoices, setAgentChoices] = useState<Array<{ id: string; label: string }>>([
    { id: "claude-code", label: "Claude Code" },
    { id: "codex", label: "OpenAI Codex" },
    { id: "gemini-cli", label: "Gemini CLI" },
    { id: "cursor", label: "Cursor" },
  ]);
  const [selectedTargetAgents, setSelectedTargetAgents] = useState<string[]>(["claude-code"]);

  const load = useCallback(async () => {
    setError(null);
    try {
      const env = await dispatch(null, { command: "skill_catalog" }, null);
      if (!env.ok) {
        setError(formatHumanErrorText(env.error ?? t("skillsLoadFailed"), locale));
        return;
      }
      const data = env.data as { skills?: SkillItem[] } | null;
      setSkills(data?.skills ?? []);
    } catch (e) {
      setError(formatHumanErrorText(e instanceof Error ? e.message : String(e), locale));
    }
  }, [locale, t]);

  const loadOrgSkills = useCallback(async () => {
    setOrgCatalogError(null);
    let resolvedWs = activeWorkspace ?? null;
    if (!resolvedWs) {
      const wsRep = await fetchFadeWorkspaces().catch(() => null);
      resolvedWs =
        wsRep?.workspaces.find((w) => w.workspace_id === wsRep.active_workspace_id) ?? null;
      if (resolvedWs) {
        setDetectedWorkspace(resolvedWs);
      }
    }

    if (resolvedWs?.workspace_type !== "organization") {
      setOrgTemplateSkills([]);
      return;
    }

    setOrgLoading(true);
    try {
      const tplRes = await dispatch(null, {
        command: "fade_template_catalog_query",
        params: {
          workspace_id: resolvedWs.workspace_id,
          resource_kind: null,
          target_platform: null,
          direct_template_id: null,
        },
      }).catch(() => null);

      if (!tplRes?.ok || !tplRes.data || typeof tplRes.data !== "object") {
        setOrgTemplateSkills([]);
        setOrgCatalogError(
          t("orgSkillsServerUnavailable", {
            detail: formatHumanErrorText(tplRes?.error ?? "ENV_UNAVAILABLE", locale),
          })
        );
        return;
      }

      const payload = tplRes.data as {
        org_templates?: OrgTemplateSkillDraft[];
        org_catalog_unavailable?: boolean;
        org_catalog_error?: string | null;
      };
      if (payload.org_catalog_unavailable) {
        setOrgCatalogError(
          t("orgSkillsServerUnavailable", {
            detail: formatHumanErrorText(
              payload.org_catalog_error ?? "ENV_UNAVAILABLE",
              locale
            ),
          })
        );
      }
      const rawOrg = Array.isArray(payload.org_templates) ? payload.org_templates : [];
      setOrgTemplateSkills(
        rawOrg.filter((item) => ["skill", "mcp", "plugin"].includes(item.resource_kind))
      );
    } finally {
      setOrgLoading(false);
    }
  }, [activeWorkspace, locale, t]);

  useEffect(() => {
    void load();
    void loadOrgSkills();
    void dispatch(null, { command: "agent_scan" })
      .then((agRes) => {
        if (!agRes.ok || !agRes.data) return;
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
        if (byId.size > 0) {
          const list = Array.from(byId.entries()).map(([id, label]) => ({ id, label }));
          setAgentChoices(list);
          setSelectedTargetAgents((prev) =>
            prev.some((id) => byId.has(id))
              ? prev.filter((id) => byId.has(id))
              : [list[0].id]
          );
        }
      })
      .catch(() => {});
  }, [load, loadOrgSkills, refreshToken]);

  const toggleTargetAgent = (agentId: string) => {
    setSelectedTargetAgents((prev) =>
      prev.includes(agentId) ? prev.filter((id) => id !== agentId) : [...prev, agentId]
    );
  };

  const handleMountOrgPrivateSkill = async (tsk: OrgTemplateSkillDraft) => {
    if (!effectiveWorkspace || effectiveWorkspace.workspace_type !== "organization") return;
    if (selectedTargetAgents.length === 0) return;
    setBusyId(tsk.template_id);
    setError(null);
    setNotice(null);
    try {
      const res = await dispatch(projectDir.trim() || null, {
        command: "org_template_materialize",
        params: {
          req: {
            workspace_id: effectiveWorkspace.workspace_id,
            template_id: tsk.template_id,
            mode: "mount_skill",
            version: tsk.latest_version || null,
            app_name: null,
            target_host_id: null,
            host_port: null,
            target_project_dir: projectDir.trim() || null,
            project_name: null,
            target_agents: selectedTargetAgents,
          },
        },
      });
      if (!res.ok) {
        setError(formatHumanErrorText(res.error ?? t("v2OpFailed"), locale));
      } else {
        setNotice(
          t("orgSkillMountedOk", {
            name: tsk.name,
            agents: selectedTargetAgents.join(", "),
          })
        );
      }
    } finally {
      setBusyId(null);
    }
  };

  const importSkill = async (skillId: string, scope: "user" | "project") => {
    setBusyId(skillId);
    setError(null);
    setLastPath(null);
    try {
      const env = await dispatch(
        scope === "project" ? projectDir : null,
        {
          command: "skill_import",
          params: {
            skill_id: skillId,
            scope,
            project_dir: scope === "project" ? projectDir : null,
            force: false,
          },
        },
        null
      );
      if (!env.ok) {
        setError(formatHumanErrorText(env.error ?? t("skillsImportFailed"), locale));
        return;
      }
      const data = env.data as { target_path?: string } | null;
      setLastPath(data?.target_path ?? null);
    } catch (e) {
      setError(formatHumanErrorText(e instanceof Error ? e.message : String(e), locale));
    } finally {
      setBusyId(null);
    }
  };

  const handleSubmitOrgSkillDraft = async () => {
    if (!effectiveWorkspace || effectiveWorkspace.workspace_type !== "organization") {
      return;
    }
    if (!draftName.trim() || !draftArchivePath.trim()) {
      setError(t("v2OpFailed"));
      return;
    }
    setSubmitting(true);
    setError(null);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "org_template_submit",
        params: {
          req: {
            workspace_id: effectiveWorkspace.workspace_id,
            template_id: null,
            name: draftName.trim(),
            resource_kind: draftKind,
            version: draftVersion.trim() || "1.0.0",
            summary: draftSummary.trim(),
            archive_path: draftArchivePath.trim(),
            visibility_mode: draftVisibility,
            visible_department_ids:
              draftVisibility === "departments"
                ? draftDeptIds
                    .split(",")
                    .map((s) => s.trim())
                    .filter(Boolean)
                : [],
            visible_member_ids:
              draftVisibility === "members"
                ? draftMemberIds
                    .split(",")
                    .map((s) => s.trim())
                    .filter(Boolean)
                : [],
          },
        },
      });
      if (!res.ok) {
        setError(formatHumanErrorText(res.error ?? t("v2OpFailed"), locale));
      } else {
        setNotice(t("orgTplSubmittedOk", { name: draftName.trim() }));
        setDraftArchivePath("");
        await loadOrgSkills();
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="mx-auto max-w-6xl space-y-4" data-testid="skills-workbench">
      <TipBanner id="skills-workbench">{t("tipSkillsWorkbench")}</TipBanner>

      <Panel data-testid="skills-scope-official-section">
        <PanelHeader
          title={
            <span className="inline-flex items-center gap-1.5">
              <Sparkles className="h-3.5 w-3.5" />
              <span>{t("shellGlobalSkills")}</span>
              <Badge tone="accent">{t("tplScopeOfficialBadge")}</Badge>
            </span>
          }
          desc={t("shellGlobalSkillsDesc")}
        />
        <div className="space-y-2 px-4 py-3 text-xs text-ink-600">
          <p>{t("skillsOfficialOnlyNote")}</p>
          <p data-testid="skills-verify-note">{t("skillsVerifyNote")}</p>
          {lastPath && (
            <p className="text-emerald-700" data-testid="skills-import-path">
              {t("skillsImportedTo")}: {lastPath}
            </p>
          )}
          {notice && (
            <p className="text-emerald-700" data-testid="skills-org-submit-notice">
              {notice}
            </p>
          )}
          {error && (
            <p className="text-rose-700" data-testid="skills-error">
              {error}
            </p>
          )}
        </div>

        <div className="space-y-3 border-t border-ink-100 p-4" data-testid="skills-list">
          {skills.map((sk) => (
            <Panel key={sk.id}>
              <div className="flex flex-col gap-3 px-4 py-3 sm:flex-row sm:items-start sm:justify-between">
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium text-ink-900">{sk.name}</span>
                    <Badge tone="accent">
                      <span data-testid={`skill-scope-badge-official-${sk.id}`}>
                        {t("tplScopeOfficialBadge")}
                      </span>
                    </Badge>
                    <span className="rounded bg-ink-100 px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-ink-500">
                      {sk.category}
                    </span>
                    <span className="text-[10px] text-ink-400">v{sk.version}</span>
                  </div>
                  <p className="text-xs text-ink-600">{sk.description}</p>
                  {sk.when_to_use && (
                    <p className="text-[11px] text-ink-500" data-testid={`skill-when-${sk.id}`}>
                      <span className="font-semibold text-ink-700">{t("skillsWhenToUse")}: </span>
                      {sk.when_to_use}
                    </p>
                  )}
                  {Array.isArray(sk.mcp_tools) && sk.mcp_tools.length > 0 && (
                    <p className="text-[11px] text-ink-500" data-testid={`skill-mcp-${sk.id}`}>
                      <span className="font-semibold text-ink-700">{t("skillsMcpTools")}: </span>
                      {sk.mcp_tools.join(", ")}
                    </p>
                  )}
                  {Array.isArray(sk.verify_checklist) && sk.verify_checklist.length > 0 && (
                    <ul
                      className="list-disc pl-4 text-[11px] text-ink-500"
                      data-testid={`skill-checklist-${sk.id}`}
                    >
                      <li className="list-none font-semibold text-ink-700">
                        {t("skillsVerifyChecklist")}
                      </li>
                      {sk.verify_checklist.map((item) => (
                        <li key={item}>{item}</li>
                      ))}
                    </ul>
                  )}
                </div>
                <div className="flex shrink-0 flex-wrap gap-2">
                  <button
                    type="button"
                    className="rounded border border-ink-200 px-2.5 py-1 text-xs hover:bg-ink-50 disabled:opacity-50"
                    disabled={busyId === sk.id}
                    data-testid={`skill-import-user-${sk.id}`}
                    onClick={() => void importSkill(sk.id, "user")}
                  >
                    {t("skillsImportUser")}
                  </button>
                  <button
                    type="button"
                    className="rounded border border-ink-200 px-2.5 py-1 text-xs hover:bg-ink-50 disabled:opacity-50"
                    disabled={!hasProject || busyId === sk.id}
                    title={!hasProject ? t("skillsNeedProject") : undefined}
                    data-testid={`skill-import-project-${sk.id}`}
                    onClick={() => void importSkill(sk.id, "project")}
                  >
                    {t("skillsImportProject")}
                  </button>
                </div>
              </div>
            </Panel>
          ))}
          {skills.length === 0 && !error && (
            <p className="px-1 text-xs text-ink-500">{t("skillsEmpty")}</p>
          )}
        </div>
      </Panel>

      <Panel data-testid="org-skills-panel">
        <div data-testid="skills-scope-this-org-section">
          <PanelHeader
            title={
              <span className="inline-flex items-center gap-1.5">
                <Building2 className="h-3.5 w-3.5" />
                <span>{t("orgSkillsTitle")}</span>
                <Badge tone="warn">{t("tplScopeThisOrgBadge")}</Badge>
              </span>
            }
            desc={t("orgSkillsIndependentDesc")}
            action={
              isOrgWorkspace ? (
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="org-skills-reload-btn"
                  disabled={orgLoading}
                  onClick={() => void loadOrgSkills()}
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${orgLoading ? "animate-spin" : ""}`} />
                  <span>{t("orgSkillsReloadBtn")}</span>
                </Button>
              ) : undefined
            }
          />
          <div className="space-y-3 px-4 py-3 text-xs">
            {!isOrgWorkspace ? (
              <p className="text-ink-500" data-testid="org-skills-personal-hint">
                {t("orgSkillsNotConnectedHint")}
              </p>
            ) : (
              <>
                {effectiveWorkspace?.org_server_url && (
                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-ink-500">
                    <span className="font-semibold text-ink-700">
                      {effectiveWorkspace.display_name}
                    </span>
                    <code className="rounded bg-ink-100 px-1.5 py-0.5 font-mono text-[10px] text-ink-700">
                      {effectiveWorkspace.org_server_url}
                    </code>
                  </div>
                )}

                {orgCatalogError && (
                  <p
                    data-testid="org-skills-unavailable-banner"
                    className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-amber-950"
                  >
                    {orgCatalogError}
                  </p>
                )}

                {orgTemplateSkills.length > 0 ? (
                  <div className="space-y-3 rounded-xl border border-amber-200 bg-amber-50/40 p-3">
                    <div
                      data-testid="org-skills-target-agents-bar"
                      className="flex flex-wrap items-center gap-2 rounded-lg border border-amber-200/80 bg-white/80 px-2.5 py-1.5 text-[11px]"
                    >
                      <span className="font-semibold text-ink-800">
                        {t("orgSkillTargetAgentsLabel")}:
                      </span>
                      {agentChoices.map((ag) => (
                        <label key={ag.id} className="inline-flex cursor-pointer items-center gap-1">
                          <input
                            type="checkbox"
                            checked={selectedTargetAgents.includes(ag.id)}
                            onChange={() => toggleTargetAgent(ag.id)}
                          />
                          <span>{ag.label}</span>
                        </label>
                      ))}
                    </div>

                    {orgTemplateSkills.map((tsk) => {
                      const isApproved =
                        tsk.approved_internal === true || tsk.review_status === "approved";
                      return (
                        <div
                          key={tsk.template_id}
                          data-testid={`org-template-skill-${tsk.template_id}`}
                          className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-100 pb-2 last:border-b-0 last:pb-0"
                        >
                          <div className="space-y-0.5">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-semibold text-ink-900">{tsk.name}</span>
                              <Badge tone="warn">
                                <span data-testid={`skill-scope-badge-this-org-${tsk.template_id}`}>
                                  {t("tplScopeThisOrgBadge")}
                                </span>
                              </Badge>
                              <Badge tone="neutral">{`${tsk.resource_kind} · v${tsk.latest_version}`}</Badge>
                              {(tsk.review_status || tsk.approved_internal) && (
                                <Badge tone={isApproved ? "good" : "warn"}>
                                  {tsk.review_status ?? (isApproved ? "approved" : "pending_review")}
                                </Badge>
                              )}
                            </div>
                            {tsk.summary && (
                              <p className="text-[11px] text-ink-600">{tsk.summary}</p>
                            )}
                          </div>
                          <div className="flex flex-wrap items-center gap-2">
                            {tsk.visibility && (
                              <span className="font-mono text-[10px] text-ink-500">
                                {tsk.visibility}
                              </span>
                            )}
                            {isApproved && (
                              <Button
                                size="sm"
                                variant="secondary"
                                data-testid={`org-skill-mount-btn-${tsk.template_id}`}
                                disabled={
                                  busyId === tsk.template_id || selectedTargetAgents.length === 0
                                }
                                onClick={() => void handleMountOrgPrivateSkill(tsk)}
                              >
                                <Sparkles className="h-3.5 w-3.5" />
                                <span>{t("orgSkillMountBtn")}</span>
                              </Button>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  !orgCatalogError && <p className="text-ink-500">{t("orgSkillsEmpty")}</p>
                )}

                <div
                  data-testid="skills-org-submit-panel"
                  className="space-y-3 rounded-xl border border-ink-200 bg-ink-50/70 p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="font-semibold text-ink-900">{t("orgTplSubmitTitle")}</div>
                    <Badge tone="warn">{t("tplScopeThisOrgBadge")}</Badge>
                  </div>
                  <p className="text-[11px] text-ink-500">{t("orgTplSizeLimitHint")}</p>
                  <div className="grid gap-2.5 md:grid-cols-3">
                    <Field label={t("v2TemplateNameLabel")}>
                      <input
                        type="text"
                        data-testid="skills-org-submit-name-input"
                        value={draftName}
                        onChange={(e) => setDraftName(e.target.value)}
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      />
                    </Field>
                    <Field label={t("v2TemplateVersionLabel")}>
                      <input
                        type="text"
                        data-testid="skills-org-submit-version-input"
                        value={draftVersion}
                        onChange={(e) => setDraftVersion(e.target.value)}
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                      />
                    </Field>
                    <Field label={t("orgSkillsSubmitKindLabel")}>
                      <select
                        data-testid="skills-org-submit-kind-select"
                        value={draftKind}
                        onChange={(e) =>
                          setDraftKind(e.target.value as "skill" | "mcp" | "plugin")
                        }
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      >
                        <option value="skill">skill</option>
                        <option value="mcp">mcp</option>
                        <option value="plugin">plugin</option>
                      </select>
                    </Field>
                    <div className="md:col-span-2">
                      <Field label={t("orgTplArchivePathLabel")}>
                        <div className="flex gap-1.5">
                          <input
                            type="text"
                            data-testid="skills-org-submit-path-input"
                            value={draftArchivePath}
                            onChange={(e) => setDraftArchivePath(e.target.value)}
                            className="flex-1 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                          />
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => {
                              void pickFile().then((p) => {
                                if (p) setDraftArchivePath(p);
                              });
                            }}
                          >
                            <FolderOpen className="h-3.5 w-3.5" />
                            <span>{t("browse")}</span>
                          </Button>
                        </div>
                      </Field>
                    </div>
                    <Field label={t("orgTplVisibilityLabel")}>
                      <select
                        data-testid="skills-org-submit-visibility-select"
                        value={draftVisibility}
                        onChange={(e) =>
                          setDraftVisibility(
                            e.target.value as "all_members" | "departments" | "members"
                          )
                        }
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      >
                        <option value="all_members">{t("orgTplVisibilityAll")}</option>
                        <option value="departments">{t("orgTplVisibilityDepts")}</option>
                        <option value="members">{t("orgTplVisibilityMembers")}</option>
                      </select>
                    </Field>
                    {draftVisibility === "departments" && (
                      <Field label={t("orgSkillsSubmitDeptIdsLabel")}>
                        <input
                          type="text"
                          value={draftDeptIds}
                          onChange={(e) => setDraftDeptIds(e.target.value)}
                          className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                        />
                      </Field>
                    )}
                    {draftVisibility === "members" && (
                      <Field label={t("orgSkillsSubmitMemberIdsLabel")}>
                        <input
                          type="text"
                          value={draftMemberIds}
                          onChange={(e) => setDraftMemberIds(e.target.value)}
                          className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                        />
                      </Field>
                    )}
                    <div className="md:col-span-3">
                      <Field label={t("orgSkillsSubmitSummaryLabel")}>
                        <input
                          type="text"
                          value={draftSummary}
                          onChange={(e) => setDraftSummary(e.target.value)}
                          className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                        />
                      </Field>
                    </div>
                  </div>
                  <div className="flex justify-end">
                    <Button
                      size="sm"
                      data-testid="skills-org-submit-btn"
                      disabled={submitting || !draftName.trim() || !draftArchivePath.trim()}
                      onClick={() => void handleSubmitOrgSkillDraft()}
                    >
                      <Upload className="h-3.5 w-3.5" />
                      <span>{t("orgTplSubmitBtn")}</span>
                    </Button>
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      </Panel>
    </div>
  );
}
