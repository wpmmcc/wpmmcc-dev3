import { useCallback, useEffect, useState } from "react";
import { Building2, FolderOpen, Sparkles, Upload } from "lucide-react";
import type { CommandRequest_Deserialize } from "../bindings";
import { readCurrentOrgId } from "../components/OrgSeatPanel";
import {
  fetchFadeWorkspaces,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { useI18n } from "../i18n";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";
import { dispatch, pickFile } from "../services/bridge";

interface OrgSkillItem {
  skill_id: string;
  slug: string;
  name: string;
  description?: string;
  version: string;
  package_sha256: string;
}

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
  review_status?: string;
  visibility?: string;
  summary?: string;
}

/** Official vs This Org Skill Workbench. */
export default function SkillsView({ projectDir, refreshToken, activeWorkspace }: Props) {
  const { t } = useI18n();
  const [skills, setSkills] = useState<SkillItem[]>([]);
  const [orgSkills, setOrgSkills] = useState<OrgSkillItem[]>([]);
  const [orgTemplateSkills, setOrgTemplateSkills] = useState<OrgTemplateSkillDraft[]>([]);
  const [detectedWorkspace, setDetectedWorkspace] = useState<FadeWorkspaceDto | null>(null);
  const [orgId, setOrgId] = useState(readCurrentOrgId);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [lastPath, setLastPath] = useState<string | null>(null);
  const hasProject = Boolean(projectDir.trim());

  const effectiveWorkspace = activeWorkspace ?? detectedWorkspace;
  const isOrgWorkspace = effectiveWorkspace?.workspace_type === "organization";

  // Org Skill draft submit state (org_template_submit)
  const [draftName, setDraftName] = useState("org-custom-skill");
  const [draftVersion, setDraftVersion] = useState("1.0.0");
  const [draftKind, setDraftKind] = useState<"skill" | "mcp" | "plugin">("skill");
  const [draftSummary, setDraftSummary] = useState("");
  const [draftArchivePath, setDraftArchivePath] = useState("");
  const [draftVisibility, setDraftVisibility] = useState<"all_members" | "departments" | "members">("all_members");
  const [draftDeptIds, setDraftDeptIds] = useState("");
  const [draftMemberIds, setDraftMemberIds] = useState("");

  const load = useCallback(async () => {
    setError(null);
    try {
      const env = await dispatch(null, { command: "skill_catalog" }, null);
      if (!env.ok) {
        setError(env.error?.message ?? t("skillsLoadFailed"));
        return;
      }
      const data = env.data as { skills?: SkillItem[] } | null;
      setSkills(data?.skills ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [t]);

  const loadOrgSkills = useCallback(async () => {
    let resolvedWs = activeWorkspace ?? null;
    if (!resolvedWs) {
      const wsRep = await fetchFadeWorkspaces().catch(() => null);
      resolvedWs =
        wsRep?.workspaces.find((w) => w.workspace_id === wsRep.active_workspace_id) ?? null;
      if (resolvedWs) {
        setDetectedWorkspace(resolvedWs);
      }
    }

    if (resolvedWs?.workspace_type === "organization") {
      const tplRes = await dispatch(null, {
        command: "fade_template_catalog_query",
        params: {
          workspace_id: resolvedWs.workspace_id,
          resource_kind: null,
          target_platform: null,
          direct_template_id: null,
        },
      }).catch(() => null);
      if (tplRes?.ok && tplRes.data && typeof tplRes.data === "object") {
        const rawOrg = (tplRes.data as { org_templates?: OrgTemplateSkillDraft[] }).org_templates ?? [];
        setOrgTemplateSkills(
          rawOrg.filter((item) =>
            ["skill", "mcp", "plugin"].includes(item.resource_kind)
          )
        );
      }
    } else {
      setOrgTemplateSkills([]);
    }

    const oid =
      orgId.trim() || resolvedWs?.organization_id || readCurrentOrgId();
    setOrgId(oid);
    if (!oid) {
      setOrgSkills([]);
      return;
    }
    try {
      const env = await dispatch(
        null,
        {
          command: "cloud_org_skill_catalog",
          params: { org_id: oid },
        } as CommandRequest_Deserialize,
        null,
      );
      if (!env.ok) {
        setOrgSkills([]);
        return;
      }
      const data = env.data as { skills?: OrgSkillItem[] } | null;
      setOrgSkills(data?.skills ?? []);
    } catch {
      setOrgSkills([]);
    }
  }, [orgId, activeWorkspace]);

  useEffect(() => {
    void load();
    void loadOrgSkills();
  }, [load, loadOrgSkills, refreshToken]);

  const importOrgSkill = async (skillId: string, scope: "user" | "project") => {
    const oid = orgId.trim() || readCurrentOrgId();
    if (!oid) {
      setError(t("orgSkillsSelectOrgFirst"));
      return;
    }
    setBusyId(skillId);
    setError(null);
    try {
      const env = await dispatch(
        scope === "project" ? projectDir : null,
        {
          command: "cloud_org_skill_import",
          params: {
            org_id: oid,
            skill_id: skillId,
            scope,
            project_dir: scope === "project" ? projectDir : null,
          },
        } as CommandRequest_Deserialize,
        null,
      );
      if (!env.ok) {
        setError(env.error?.message ?? t("orgSkillsImportFailed"));
        return;
      }
      const data = env.data as { target_path?: string } | null;
      setLastPath(data?.target_path ?? null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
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
        null,
      );
      if (!env.ok) {
        setError(env.error?.message ?? t("skillsImportFailed"));
        return;
      }
      const data = env.data as { target_path?: string } | null;
      setLastPath(data?.target_path ?? null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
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
                ? draftDeptIds.split(",").map((s) => s.trim()).filter(Boolean)
                : [],
            visible_member_ids:
              draftVisibility === "members"
                ? draftMemberIds.split(",").map((s) => s.trim()).filter(Boolean)
                : [],
          },
        },
      });
      if (!res.ok) {
        setError(res.error?.message ?? t("v2OpFailed"));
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
            desc={t("orgSkillsDesc")}
          />
          <div className="space-y-3 px-4 py-3 text-xs">
            <div className="flex flex-wrap gap-2">
              <input
                value={orgId}
                onChange={(e) => setOrgId(e.target.value)}
                placeholder="org_id"
                className="min-w-[12rem] flex-1 rounded border border-ink-200 px-2 py-1.5 font-mono"
                data-testid="org-skills-org-id"
              />
              <button
                type="button"
                className="rounded border border-ink-200 px-2.5 py-1 hover:bg-ink-50"
                onClick={() => void loadOrgSkills()}
              >
                {t("orgSkillsLoad")}
              </button>
            </div>

            {orgTemplateSkills.length > 0 && (
              <div className="space-y-2 rounded-xl border border-amber-200 bg-amber-50/40 p-3">
                {orgTemplateSkills.map((tsk) => (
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
                        {tsk.review_status && (
                          <Badge tone={tsk.review_status === "approved" ? "good" : "warn"}>
                            {tsk.review_status}
                          </Badge>
                        )}
                      </div>
                      {tsk.summary && <p className="text-[11px] text-ink-600">{tsk.summary}</p>}
                    </div>
                    {tsk.visibility && (
                      <span className="font-mono text-[10px] text-ink-500">{tsk.visibility}</span>
                    )}
                  </div>
                ))}
              </div>
            )}

            {orgSkills.length === 0 && orgTemplateSkills.length === 0 ? (
              <p className="text-ink-500">{t("orgSkillsEmpty")}</p>
            ) : (
              orgSkills.map((sk) => (
                <div
                  key={sk.skill_id}
                  className="flex flex-wrap items-start justify-between gap-2 border-t border-ink-100 py-2"
                >
                  <div>
                    <div className="flex flex-wrap items-center gap-1.5 font-medium text-ink-900">
                      <span>{sk.name}</span>
                      <Badge tone="warn">
                        <span data-testid={`skill-scope-badge-this-org-${sk.skill_id}`}>
                          {t("tplScopeThisOrgBadge")}
                        </span>
                      </Badge>
                      <span className="text-[10px] text-ink-400">
                        {sk.slug}@{sk.version}
                      </span>
                    </div>
                    {sk.description ? (
                      <p className="text-ink-600">{sk.description}</p>
                    ) : null}
                  </div>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      className="rounded border border-ink-200 px-2 py-1 disabled:opacity-50"
                      disabled={busyId === sk.skill_id}
                      onClick={() => void importOrgSkill(sk.skill_id, "user")}
                    >
                      {t("orgSkillsImportUser")}
                    </button>
                    <button
                      type="button"
                      className="rounded border border-ink-200 px-2 py-1 disabled:opacity-50"
                      disabled={!hasProject || busyId === sk.skill_id}
                      onClick={() => void importOrgSkill(sk.skill_id, "project")}
                    >
                      {t("orgSkillsImportProject")}
                    </button>
                  </div>
                </div>
              ))
            )}

            {isOrgWorkspace && (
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
                  <Field label="Resource Kind">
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
                    <Field label="Department IDs (comma-separated)">
                      <input
                        type="text"
                        value={draftDeptIds}
                        onChange={(e) => setDraftDeptIds(e.target.value)}
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                      />
                    </Field>
                  )}
                  {draftVisibility === "members" && (
                    <Field label="Member IDs (comma-separated)">
                      <input
                        type="text"
                        value={draftMemberIds}
                        onChange={(e) => setDraftMemberIds(e.target.value)}
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                      />
                    </Field>
                  )}
                  <div className="md:col-span-3">
                    <Field label="Summary">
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
            )}
          </div>
        </div>
      </Panel>
    </div>
  );
}
