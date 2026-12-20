import { useEffect, useMemo, useState } from "react";
import {
  Building2,
  CheckCircle2,
  ExternalLink,
  FileSearch,
  GitBranch,
  HardDrive,
  Layers,
  Lock,
  Network,
  RefreshCw,
  ShieldCheck,
  Users,
  XCircle,
} from "lucide-react";
import ConfirmL3Modal from "../components/ConfirmL3Modal";
import {
  syncFadeRevocation,
  type FadeOrgMemberGrantDto,
  type FadeOrgRole,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { useI18n } from "../i18n";
import { dispatch } from "../services/bridge";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";
import { formatHumanErrorText } from "../utils/errorHumanizer";

export type FadeOrgMemberGrantWithCapsDto = FadeOrgMemberGrantDto & {
  effective_actions?: string[];
};

export interface OrgTemplateQueueItemDto {
  template_id: string;
  name: string;
  resource_kind: string;
  visibility?: string;
  latest_version?: string;
  archive_sha256?: string | null;
  approved_internal?: boolean;
  review_status?: string;
  size_bytes?: number;
  storage_backend?: string;
  visible_department_ids?: string[];
  visible_member_ids?: string[];
  summary?: string;
}

interface OrgServerInfoDto {
  active_members_count?: number | null;
  max_template_bytes?: number | null;
  storage_backend?: string | null;
  license_state?: string | null;
  license_expires_at?: string | null;
  departments_count?: number | null;
}

export type VisibilityScope = "all_members" | "departments" | "members";

interface RowReviewDraft {
  overrideAudience: boolean;
  visibility_mode: VisibilityScope;
  deptIdsText: string;
  memberIdsText: string;
  allowScopeEscalation: boolean;
  reviewNote: string;
}

type PendingOrgL3Action =
  | {
      kind: "review";
      template_id: string;
      template_name: string;
      approved: boolean;
      decision: "approve" | "reject";
      expected_version: string | null;
      expected_sha256: string | null;
      visibility_mode: VisibilityScope | null;
      visible_department_ids: string[];
      visible_member_ids: string[];
      allow_scope_escalation: boolean;
      audience_summary: string;
      review_note: string | null;
    }
  | {
      kind: "policy";
      max_template_bytes: number;
      storage_backend: "org_server_disk" | "org_s3_oss";
      s3_bucket: string | null;
      s3_prefix: string | null;
    };

interface Props {
  activeWorkspace: FadeWorkspaceDto;
  memberGrant: FadeOrgMemberGrantWithCapsDto | null;
  onWorkspaceChanged: () => void;
  /** Optional initial queue items for deterministic SSR tests. */
  initialOrgTemplates?: OrgTemplateQueueItemDto[];
}

const ROLE_DEFAULT_ACTIONS: Record<FadeOrgRole, readonly string[]> = {
  owner: [
    "project_create",
    "project_read_meta",
    "member_and_device_manage",
    "policy_configure",
    "license_renew",
    "revoke_member_or_device",
    "audit_read",
    "backup_create",
    "backup_restore",
    "template_use_public",
    "template_use_org_private",
    "template_approve_internal",
    "template_submit_public",
    "bastion_use",
    "mcp_gateway_use",
    "workflow_manage",
    "workflow_run",
    "tunnel_manage",
    "git_manage",
  ],
  admin: [
    "project_read_meta",
    "member_and_device_manage",
    "policy_configure",
    "revoke_member_or_device",
    "audit_read",
    "template_use_public",
    "template_use_org_private",
    "template_approve_internal",
    "mcp_gateway_use",
    "workflow_manage",
    "tunnel_manage",
    "git_manage",
  ],
  developer: [
    "project_read_meta",
    "project_source_read",
    "project_dev_write",
    "project_test_preview",
    "template_use_public",
    "template_use_org_private",
    "agent_use",
    "mcp_gateway_use",
    "workflow_manage",
    "workflow_run",
    "git_manage",
  ],
  operator: [
    "project_read_meta",
    "host_manage",
    "app_operate",
    "remote_deploy_staging",
    "template_use_public",
    "template_use_org_private",
    "bastion_use",
    "mcp_gateway_use",
    "workflow_run",
    "tunnel_manage",
  ],
  tester: [
    "project_read_meta",
    "project_test_preview",
    "template_use_public",
    "template_use_org_private",
    "bastion_use",
    "mcp_gateway_use",
    "workflow_run",
  ],
  viewer: ["project_read_meta"],
};

/**
 * O03: Resolve effective actions from server-computed `effective_actions` when present,
 * otherwise compute the exact `(role defaults ∪ extra_actions) \ denied_actions` set.
 */
export function resolveMemberEffectiveActions(
  memberGrant: FadeOrgMemberGrantWithCapsDto | null
): Set<string> {
  if (!memberGrant || memberGrant.status !== "active") {
    return new Set<string>();
  }
  if (Array.isArray(memberGrant.effective_actions)) {
    return new Set(memberGrant.effective_actions);
  }
  const denied = new Set(memberGrant.denied_actions ?? []);
  const out = new Set<string>();
  for (const act of ROLE_DEFAULT_ACTIONS[memberGrant.role] ?? []) {
    if (!denied.has(act)) out.add(act);
  }
  for (const act of memberGrant.extra_actions ?? []) {
    if (!denied.has(act)) out.add(act);
  }
  return out;
}

export function normalizeVisibilityMode(raw?: string | null): VisibilityScope {
  const clean = (raw ?? "").trim().toLowerCase();
  if (clean === "departments") return "departments";
  if (clean === "members") return "members";
  return "all_members";
}

function parseIdList(raw: string): string[] {
  return [...new Set(raw.split(",").map((s) => s.trim()).filter(Boolean))];
}

function formatAudienceSummary(
  vis: VisibilityScope,
  depts: readonly string[],
  members: readonly string[]
): string {
  if (vis === "departments") {
    return `departments [${depts.join(", ") || "-"}]`;
  }
  if (vis === "members") {
    return `members [${members.join(", ") || "-"}]`;
  }
  return "all_members";
}

/**
 * T03: Pure scope-widening detector matching org-server's escalation rule.
 */
export function isAudienceScopeWidening(
  prevVis: VisibilityScope,
  prevDepts: readonly string[],
  prevMembers: readonly string[],
  nextVis: VisibilityScope,
  nextDepts: readonly string[],
  nextMembers: readonly string[]
): boolean {
  if (prevVis === "all_members") {
    return false;
  }
  if (nextVis === "all_members") {
    return true;
  }
  if (prevVis === "members" && nextVis === "departments") {
    return true;
  }
  if (prevVis === "departments" && nextVis === "departments") {
    const prevSet = new Set(prevDepts);
    return nextDepts.some((d) => !prevSet.has(d));
  }
  if (prevVis === "members" && nextVis === "members") {
    const prevSet = new Set(prevMembers);
    return nextMembers.some((m) => !prevSet.has(m));
  }
  // Switching from departments to arbitrary member IDs may include members outside previous departments
  if (prevVis === "departments" && nextVis === "members") {
    return nextMembers.length > 0;
  }
  return false;
}

export function normalizeOrgStorageBackend(
  raw?: string | null
): "org_server_disk" | "org_s3_oss" {
  const clean = (raw ?? "").trim().toLowerCase();
  if (clean === "org_s3_oss" || clean === "s3" || clean === "oss") {
    return "org_s3_oss";
  }
  // Seamlessly normalize `"org_server"` and `"org_server_disk"`
  return "org_server_disk";
}

export function buildRowReviewDraft(tpl: OrgTemplateQueueItemDto): RowReviewDraft {
  return {
    overrideAudience: false,
    visibility_mode: normalizeVisibilityMode(tpl.visibility),
    deptIdsText: (tpl.visible_department_ids ?? []).join(", "),
    memberIdsText: (tpl.visible_member_ids ?? []).join(", "),
    allowScopeEscalation: false,
    reviewNote: "",
  };
}

/**
 * T02/T03: Build a deterministic, version- & digest-locked `org_template_review` payload
 * from the exact template row and its row-local review draft.
 */
export function buildOrgTemplateReviewPayload(params: {
  workspaceId: string;
  tpl: OrgTemplateQueueItemDto;
  draft: RowReviewDraft;
  approved: boolean;
}) {
  const { workspaceId, tpl, draft, approved } = params;
  const decision: "approve" | "reject" = approved ? "approve" : "reject";
  const prevVis = normalizeVisibilityMode(tpl.visibility);
  const prevDepts = tpl.visible_department_ids ?? [];
  const prevMembers = tpl.visible_member_ids ?? [];

  const nextDepts =
    draft.overrideAudience && draft.visibility_mode === "departments"
      ? parseIdList(draft.deptIdsText)
      : [];
  const nextMembers =
    draft.overrideAudience && draft.visibility_mode === "members"
      ? parseIdList(draft.memberIdsText)
      : [];

  return {
    req: {
      workspace_id: workspaceId,
      template_id: tpl.template_id,
      approved,
      review_note: draft.reviewNote.trim() || null,
      visibility_mode: draft.overrideAudience ? draft.visibility_mode : null,
      visible_department_ids: nextDepts,
      visible_member_ids: nextMembers,
    },
    decision,
    expected_version: tpl.latest_version?.trim() || null,
    expected_sha256: tpl.archive_sha256?.trim() || null,
    allow_scope_escalation: draft.overrideAudience ? draft.allowScopeEscalation : false,
    audience_summary: draft.overrideAudience
      ? formatAudienceSummary(draft.visibility_mode, nextDepts, nextMembers)
      : formatAudienceSummary(prevVis, prevDepts, prevMembers),
  };
}

export default function FadeOrgAdminView({
  activeWorkspace,
  memberGrant,
  onWorkspaceChanged,
  initialOrgTemplates,
}: Props) {
  const { locale, t } = useI18n();
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [tplName, setTplName] = useState("org-internal-service-starter");
  const [tplVersion, setTplVersion] = useState("1.0.0");
  const [lastCreatedTplId, setLastCreatedTplId] = useState("");

  const [orgInfo, setOrgInfo] = useState<OrgServerInfoDto | null>(null);
  const [orgTemplates, setOrgTemplates] = useState<OrgTemplateQueueItemDto[]>(
    initialOrgTemplates ?? []
  );
  const [reloadTick, setReloadTick] = useState(0);

  // T02/T03: Strictly per-row review drafts (NEVER a shared global `all_members` selector!)
  const [rowDrafts, setRowDrafts] = useState<Record<string, RowReviewDraft>>({});

  // Policy editor state (default 2 GiB = 2147483648)
  const [policyMaxBytes, setPolicyMaxBytes] = useState("2147483648");
  const [policyBackend, setPolicyBackend] = useState<"org_server_disk" | "org_s3_oss">(
    "org_server_disk"
  );
  const [policyS3Bucket, setPolicyS3Bucket] = useState("");
  const [policyS3Prefix, setPolicyS3Prefix] = useState("");
  const [pendingL3, setPendingL3] = useState<PendingOrgL3Action | null>(null);

  const isOrgWorkspace = activeWorkspace.workspace_type === "organization";
  const orgBaseUrl = activeWorkspace.org_server_url?.replace(/\/+$/, "") ?? "";
  const licenseExpired = activeWorkspace.license_state === "expired_restricted";

  const effectiveActions = useMemo(
    () => resolveMemberEffectiveActions(memberGrant),
    [memberGrant]
  );
  const effectiveActionsSorted = useMemo(
    () => [...effectiveActions].sort(),
    [effectiveActions]
  );

  // O03 capability gates
  const canAuthorTemplate =
    !licenseExpired && effectiveActions.has("template_author_internal");
  const canApproveTemplate =
    !licenseExpired && effectiveActions.has("template_approve_internal");
  const canConfigurePolicy =
    !licenseExpired && effectiveActions.has("policy_configure");
  const canManageMembers = effectiveActions.has("member_and_device_manage");
  const canManageGit = effectiveActions.has("git_manage");
  const canManageTunnels = effectiveActions.has("tunnel_manage");
  const canManageBackups =
    effectiveActions.has("backup_create") || effectiveActions.has("backup_restore");
  const canReadAudit = effectiveActions.has("audit_read");
  const canAccessTemplatesConsole =
    effectiveActions.has("template_approve_internal") ||
    effectiveActions.has("template_author_internal") ||
    effectiveActions.has("template_use_org_private");

  const capabilityDisabledHint = (capability: string, checkExpiry = false): string | undefined => {
    if (checkExpiry && licenseExpired) {
      return t("fadeOrgActionLicenseExpired");
    }
    if (!effectiveActions.has(capability)) {
      return t("fadeOrgActionRequiresCap", { capability });
    }
    return undefined;
  };

  useEffect(() => {
    if (!isOrgWorkspace) return;
    let cancelled = false;
    void (async () => {
      const catalogRes = await dispatch(null, {
        command: "fade_template_catalog_query",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          resource_kind: null,
          target_platform: null,
          direct_template_id: null,
        },
      }).catch(() => null);
      if (!cancelled && catalogRes?.ok && catalogRes.data) {
        const items = (catalogRes.data as { org_templates?: OrgTemplateQueueItemDto[] })
          .org_templates;
        if (Array.isArray(items)) {
          setOrgTemplates(items);
        }
      }

      if (orgBaseUrl && typeof fetch === "function") {
        try {
          const resp = await fetch(`${orgBaseUrl}/v1/org/info`);
          if (resp.ok) {
            const info = (await resp.json()) as OrgServerInfoDto;
            if (!cancelled && info && typeof info === "object") {
              setOrgInfo(info);
              if (typeof info.max_template_bytes === "number" && info.max_template_bytes > 0) {
                setPolicyMaxBytes(String(info.max_template_bytes));
              }
              if (typeof info.storage_backend === "string" && info.storage_backend.trim()) {
                setPolicyBackend(normalizeOrgStorageBackend(info.storage_backend));
              }
            }
          }
        } catch {
          // Org server may be offline or mocked in tests
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [isOrgWorkspace, activeWorkspace.workspace_id, orgBaseUrl, reloadTick]);

  if (!isOrgWorkspace) {
    return (
      <Panel>
        <div
          data-testid="fade-org-personal-guard"
          className="flex items-center gap-2.5 px-4 py-6 text-xs text-ink-600"
        >
          <Building2 className="h-4 w-4 text-ink-400" />
          <span>{t("fadeOrgNotInOrgWorkspace")}</span>
        </div>
      </Panel>
    );
  }

  const getRowDraft = (tpl: OrgTemplateQueueItemDto): RowReviewDraft =>
    rowDrafts[tpl.template_id] ?? buildRowReviewDraft(tpl);

  const patchRowDraft = (
    tpl: OrgTemplateQueueItemDto,
    patch: Partial<RowReviewDraft>
  ) => {
    setRowDrafts((prev) => ({
      ...prev,
      [tpl.template_id]: {
        ...(prev[tpl.template_id] ?? buildRowReviewDraft(tpl)),
        ...patch,
      },
    }));
  };

  const handleSyncRevocation = async () => {
    setBusy(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await syncFadeRevocation(activeWorkspace.workspace_id);
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error ?? "REVOCATION_SYNC_FAILED", locale));
      } else {
        setStatusMsg(`revocation_sync: workspace=${activeWorkspace.workspace_id}`);
        onWorkspaceChanged();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleCreateOrgTemplateDraft = async () => {
    if (!canAuthorTemplate) return;
    setBusy(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await dispatch(null, {
        command: "fade_org_template_manage",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          action: "create",
          template_id: lastCreatedTplId.trim() || null,
          name: tplName.trim(),
          version: tplVersion.trim() || "1.0.0",
          resource_kind: "app_template",
          summary: `${tplName.trim()} (${tplVersion.trim() || "1.0.0"})`,
          cloud_api_url: null,
        },
      });
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error ?? "ORG_TPL_DENIED", locale));
      } else {
        if (res.data && typeof res.data === "object" && "template_id" in res.data) {
          const createdId = String((res.data as { template_id?: string }).template_id ?? "");
          if (createdId) {
            setLastCreatedTplId(createdId);
          }
        }
        setStatusMsg(`create: ${lastCreatedTplId || tplName.trim()}@${tplVersion.trim()}`);
        setReloadTick((n) => n + 1);
      }
    } finally {
      setBusy(false);
    }
  };

  const consoleUrl = orgBaseUrl ? `${orgBaseUrl}/console` : null;

  const confirmPendingL3 = async () => {
    if (!pendingL3) return;
    setBusy(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      if (pendingL3.kind === "review") {
        const res = await dispatch(null, {
          command: "org_template_review",
          params: {
            req: {
              workspace_id: activeWorkspace.workspace_id,
              template_id: pendingL3.template_id,
              approved: pendingL3.approved,
              review_note: pendingL3.review_note,
              visibility_mode: pendingL3.visibility_mode,
              visible_department_ids: pendingL3.visible_department_ids,
              visible_member_ids: pendingL3.visible_member_ids,
            },
            decision: pendingL3.decision,
            expected_version: pendingL3.expected_version,
            expected_sha256: pendingL3.expected_sha256,
            allow_scope_escalation: pendingL3.allow_scope_escalation,
          },
        });
        if (!res.ok) {
          setErrorMsg(formatHumanErrorText(res.error ?? "ORG_TPL_REVIEW_FAILED", locale));
        } else {
          setStatusMsg(
            t("orgTplReviewedOk", {
              status: pendingL3.approved ? "approved" : "rejected",
            })
          );
          setReloadTick((n) => n + 1);
        }
      } else {
        const normalizedBackend = normalizeOrgStorageBackend(pendingL3.storage_backend);
        const res = await dispatch(null, {
          command: "org_template_policy_update",
          params: {
            workspace_id: activeWorkspace.workspace_id,
            policy: {
              max_template_bytes: pendingL3.max_template_bytes,
              storage_backend: normalizedBackend,
              s3_bucket: normalizedBackend === "org_s3_oss" ? pendingL3.s3_bucket : null,
              s3_prefix: normalizedBackend === "org_s3_oss" ? pendingL3.s3_prefix : null,
            },
          },
        });
        if (!res.ok) {
          setErrorMsg(formatHumanErrorText(res.error ?? "ORG_POLICY_FAILED", locale));
        } else {
          setStatusMsg(t("orgTplPolicySavedOk"));
          setReloadTick((n) => n + 1);
        }
      }
    } finally {
      setBusy(false);
      setPendingL3(null);
    }
  };

  const requestTemplateReviewL3 = (tpl: OrgTemplateQueueItemDto, approved: boolean) => {
    if (!canApproveTemplate) return;
    const draft = getRowDraft(tpl);
    const prevVis = normalizeVisibilityMode(tpl.visibility);
    const prevDepts = tpl.visible_department_ids ?? [];
    const prevMembers = tpl.visible_member_ids ?? [];

    if (draft.overrideAudience) {
      const nextDepts = parseIdList(draft.deptIdsText);
      const nextMembers = parseIdList(draft.memberIdsText);
      if (
        (draft.visibility_mode === "departments" && nextDepts.length === 0) ||
        (draft.visibility_mode === "members" && nextMembers.length === 0)
      ) {
        setErrorMsg(t("fadeOrgReviewAudienceRequiredErr"));
        return;
      }
      const widening = isAudienceScopeWidening(
        prevVis,
        prevDepts,
        prevMembers,
        draft.visibility_mode,
        nextDepts,
        nextMembers
      );
      if (approved && widening && !draft.allowScopeEscalation) {
        setErrorMsg(t("fadeOrgReviewNeedEscalateConfirmHint"));
        return;
      }
    }

    const built = buildOrgTemplateReviewPayload({
      workspaceId: activeWorkspace.workspace_id,
      tpl,
      draft,
      approved,
    });
    setErrorMsg(null);
    setPendingL3({
      kind: "review",
      template_id: tpl.template_id,
      template_name: tpl.name,
      approved,
      decision: built.decision,
      expected_version: built.expected_version,
      expected_sha256: built.expected_sha256,
      visibility_mode: built.req.visibility_mode,
      visible_department_ids: built.req.visible_department_ids,
      visible_member_ids: built.req.visible_member_ids,
      allow_scope_escalation: built.allow_scope_escalation,
      audience_summary: built.audience_summary,
      review_note: built.req.review_note,
    });
  };

  const requestPolicyUpdateL3 = () => {
    if (!canConfigurePolicy) return;
    const parsedBytes = Number(policyMaxBytes.trim());
    const maxBytes =
      Number.isFinite(parsedBytes) && parsedBytes > 0 ? Math.floor(parsedBytes) : 2147483648;
    setPendingL3({
      kind: "policy",
      max_template_bytes: maxBytes,
      storage_backend: policyBackend,
      s3_bucket: policyS3Bucket.trim() || null,
      s3_prefix: policyS3Prefix.trim() || null,
    });
  };

  const activeMembersCount = orgInfo?.active_members_count ?? null;
  const authorHint = capabilityDisabledHint("template_author_internal", true);
  const approveHint = capabilityDisabledHint("template_approve_internal", true);
  const policyHint = capabilityDisabledHint("policy_configure", true);

  const deepLinks = [
    {
      id: "members",
      hash: "#members",
      testId: "fade-org-gov-members-link",
      icon: Users,
      title: t("fadeOrgGovMembersTitle"),
      desc: t("fadeOrgGovMembersDesc"),
      linkLabel: t("fadeOrgGovMembersLinkLabel"),
      allowed: canManageMembers,
      capability: "member_and_device_manage",
    },
    {
      id: "git",
      hash: "#git",
      testId: "fade-org-gov-git-link",
      icon: GitBranch,
      title: t("gitOrgRepoTitle"),
      desc: `${t("gitBranchProtectionLabel")} · ${t("gitMergeApprovalLabel")}`,
      linkLabel: `${t("gitPlatformOrgGitea")} (#git)`,
      allowed: canManageGit,
      capability: "git_manage",
    },
    {
      id: "tunnels",
      hash: "#tunnels",
      testId: "fade-org-gov-tunnel-link",
      icon: Network,
      title: t("tunnelTitle"),
      desc: t("tunnelModeSshCaddy"),
      linkLabel: `${t("tunnelModeCf")} (#tunnels)`,
      allowed: canManageTunnels,
      capability: "tunnel_manage",
    },
    {
      id: "backups",
      hash: "#backups",
      testId: "fade-org-gov-backup-link",
      icon: HardDrive,
      title: t("backupPlanTitle"),
      desc: t("backupPlanOrgOwnershipBadge"),
      linkLabel: `${t("backupPlanOrgOwnershipBadge")} (#backups)`,
      allowed: canManageBackups,
      capability: "backup_create",
    },
    {
      id: "audit",
      hash: "#audit",
      testId: "fade-org-gov-audit-link",
      icon: FileSearch,
      title: t("fadeOrgGovAuditTitle"),
      desc: t("fadeOrgGovAuditDesc"),
      linkLabel: t("fadeOrgGovAuditLinkLabel"),
      allowed: canReadAudit,
      capability: "audit_read",
    },
    {
      id: "templates",
      hash: "#templates",
      testId: "fade-org-gov-templates-link",
      icon: Layers,
      title: t("fadeOrgGovTemplatesTitle"),
      desc: t("fadeOrgGovTemplatesDesc"),
      linkLabel: t("fadeOrgGovTemplatesLinkLabel"),
      allowed: canAccessTemplatesConsole,
      capability: "template_use_org_private",
    },
  ];

  return (
    <div data-testid="fade-org-admin-workbench" className="space-y-4">
      <Panel>
        <PanelHeader
          title={t("fadeOrgTitle")}
          desc={activeWorkspace.display_name}
          action={
            <div className="flex flex-wrap items-center gap-2">
              {consoleUrl && (
                <a
                  href={consoleUrl}
                  target="_blank"
                  rel="noreferrer"
                  data-testid="fade-org-console-link"
                  className="inline-flex items-center gap-1.5 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs font-medium text-ink-800 hover:bg-ink-50"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  <span>{t("fadeOrgConsoleHint")}</span>
                </a>
              )}
              <Button
                size="sm"
                data-testid="fade-org-sync-revocation-btn"
                disabled={busy}
                onClick={() => void handleSyncRevocation()}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                <span>{t("fadeOrgSyncRevocationBtn")}</span>
              </Button>
            </div>
          }
        />

        <div className="grid gap-3 px-4 py-4 text-xs md:grid-cols-3">
          <div className="space-y-1 rounded-xl border border-ink-200 bg-ink-50/70 p-3">
            <div className="text-[11px] text-ink-500">{t("fadeOrgInstanceLabel")}</div>
            <div className="font-mono font-semibold text-ink-900">
              {activeWorkspace.org_instance_id ?? "-"}
            </div>
            <div className="font-mono text-[11px] text-ink-500">
              {`org_id=${activeWorkspace.organization_id ?? "-"} · dept=${activeWorkspace.department_id ?? "-"}`}
            </div>
          </div>

          <div className="space-y-1 rounded-xl border border-ink-200 bg-ink-50/70 p-3">
            <div className="text-[11px] text-ink-500">{t("fadeOrgRoleLabel")}</div>
            <div className="flex items-center gap-2 font-semibold text-ink-900">
              <span>{activeWorkspace.active_member_login ?? "-"}</span>
              <Badge tone="accent">{activeWorkspace.active_role ?? "viewer"}</Badge>
            </div>
            <div className="font-mono text-[11px] text-ink-500">
              {`device=${activeWorkspace.device_id}`}
            </div>
          </div>

          <div className="space-y-1 rounded-xl border border-ink-200 bg-ink-50/70 p-3">
            <div className="text-[11px] text-ink-500">{t("fadeOrgPolicyVerLabel")}</div>
            <div className="flex flex-wrap items-center gap-1.5 font-mono font-semibold text-ink-900">
              <span>{`v${activeWorkspace.policy_version}`}</span>
              <Badge tone={activeWorkspace.license_state === "active" ? "good" : "warn"}>
                {activeWorkspace.license_state}
              </Badge>
              <Badge
                tone={activeWorkspace.connection_state === "active_online" ? "good" : "warn"}
              >
                {activeWorkspace.connection_state}
              </Badge>
            </div>
            <div className="font-mono text-[11px] text-ink-500">
              {`offline=${String(activeWorkspace.offline_allowed)} ${
                activeWorkspace.offline_lease_expires_at ?? ""
              }`}
            </div>
          </div>
        </div>
      </Panel>

      {errorMsg && (
        <div
          data-testid="fade-org-error-banner"
          className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800"
        >
          {errorMsg}
        </div>
      )}

      {statusMsg && (
        <div
          data-testid="fade-org-status-banner"
          className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-2.5 font-mono text-xs text-emerald-900"
        >
          {statusMsg}
        </div>
      )}

      {/* O01: Node License & Included Capabilities (NO seat add-on purchase button or seat quota billing!) */}
      <Panel>
        <PanelHeader
          title={t("fadeOrgNodeLicenseTitle")}
          desc={t("fadeOrgNodeLicenseDesc")}
        />
        <div data-testid="fade-org-node-license-panel" className="space-y-3 px-4 py-3 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={activeWorkspace.license_state === "active" ? "good" : "warn"}>
              {activeWorkspace.license_state}
            </Badge>
            {activeMembersCount !== null && (
              <Badge tone="neutral">
                {t("fadeOrgActiveMembersInfo", { count: activeMembersCount })}
              </Badge>
            )}
            {orgInfo?.license_expires_at && (
              <Badge tone="neutral">{orgInfo.license_expires_at}</Badge>
            )}
          </div>
          <div className="rounded-xl border border-ink-200 bg-ink-50/70 px-3 py-2 text-ink-800">
            {t("commercialIncludedFeaturesLabel")}
          </div>
        </div>
      </Panel>

      {/* O03: Current Member Grants & Effective Capabilities + D3 Org-Private Template Draft */}
      <Panel>
        <div className="space-y-3 px-4 py-4 text-xs">
          <div className="flex items-start gap-2 rounded-xl border border-amber-200 bg-amber-50/80 p-3 text-amber-950">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" />
            <span>{t("fadeOrgExportDefaultDenyNote")}</span>
          </div>
          <div className="flex items-start gap-2 rounded-xl border border-ink-200 bg-ink-50 p-3 text-ink-800">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-accent" />
            <span>{t("fadeOrgPrivateOnlyD3Note")}</span>
          </div>

          {memberGrant && (
            <div
              data-testid="fade-org-member-grants"
              className="space-y-1 rounded-xl border border-ink-200 bg-white p-3 font-mono text-[11px] text-ink-700"
            >
              <div>{`member_status=${memberGrant.status} · role=${memberGrant.role}`}</div>
              <div data-testid="fade-org-effective-actions">
                {`${t("fadeOrgEffectiveCapsLabel")}=[${effectiveActionsSorted.join(", ")}]`}
              </div>
              <div>{`granted_projects=[${memberGrant.granted_project_ids.join(", ")}]`}</div>
              <div>{`export_authorized=[${memberGrant.export_authorized_project_ids.join(", ")}]`}</div>
              <div>{`granted_hosts=[${memberGrant.granted_host_ids.join(", ")}]`}</div>
              <div>{`granted_apps=[${memberGrant.granted_app_ids.join(", ")}]`}</div>
              <div>{`authorized_devices=[${memberGrant.authorized_device_ids.join(", ")}]`}</div>
            </div>
          )}

          <div className="space-y-2 rounded-xl border border-ink-200 bg-ink-50/50 p-3">
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={tplName}
                onChange={(e) => setTplName(e.target.value)}
                disabled={!canAuthorTemplate}
                placeholder="template-name"
                className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs disabled:opacity-50"
              />
              <input
                type="text"
                value={tplVersion}
                onChange={(e) => setTplVersion(e.target.value)}
                disabled={!canAuthorTemplate}
                placeholder="1.0.0"
                className="w-24 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs disabled:opacity-50"
              />
              <Button
                size="sm"
                variant="secondary"
                data-testid="fade-org-tpl-create-btn"
                disabled={busy || !canAuthorTemplate}
                title={authorHint}
                onClick={() => void handleCreateOrgTemplateDraft()}
              >
                <span>{t("fadeOrgCreatePrivateTplBtn")}</span>
              </Button>
            </div>
            {authorHint && (
              <p
                data-testid="fade-org-tpl-create-cap-hint"
                className="flex items-center gap-1.5 text-[11px] text-ink-500"
              >
                <Lock className="h-3 w-3 shrink-0" />
                <span>{authorHint}</span>
              </p>
            )}
          </div>
        </div>
      </Panel>

      {/* T02/T03: Org Template Review Queue — per-row version/digest lock & original audience preservation */}
      <Panel>
        <PanelHeader
          title={t("fadeOrgTemplateReviewQueueTitle")}
          desc={t("fadeOrgTemplateReviewQueueDesc")}
          action={<Badge tone="warn">{t("tplScopeThisOrgBadge")}</Badge>}
        />
        <div data-testid="fade-org-template-review-queue" className="space-y-3 px-4 py-3 text-xs">
          {approveHint && (
            <div
              data-testid="fade-org-review-cap-hint"
              className="flex items-center gap-1.5 rounded-xl border border-ink-200 bg-ink-50 px-3 py-2 text-[11px] text-ink-600"
            >
              <Lock className="h-3.5 w-3.5 shrink-0 text-ink-500" />
              <span>{approveHint}</span>
            </div>
          )}

          <div className="space-y-2.5">
            {orgTemplates.length === 0 ? (
              <div className="rounded-xl border border-dashed border-ink-200 px-3 py-4 text-center text-ink-500">
                {t("tplScopeThisOrgBadge")} (0)
              </div>
            ) : (
              orgTemplates.map((tpl) => {
                const draft = getRowDraft(tpl);
                const prevVis = normalizeVisibilityMode(tpl.visibility);
                const prevDepts = tpl.visible_department_ids ?? [];
                const prevMembers = tpl.visible_member_ids ?? [];
                const nextDepts = parseIdList(draft.deptIdsText);
                const nextMembers = parseIdList(draft.memberIdsText);
                const scopeWidening =
                  draft.overrideAudience &&
                  isAudienceScopeWidening(
                    prevVis,
                    prevDepts,
                    prevMembers,
                    draft.visibility_mode,
                    nextDepts,
                    nextMembers
                  );
                const statusLabel =
                  tpl.review_status ?? (tpl.approved_internal ? "approved" : "pending_review");
                const alreadyDecided = statusLabel !== "pending_review";
                const lockedVersion = tpl.latest_version ?? "1.0.0";
                const lockedShaShort = tpl.archive_sha256
                  ? `${tpl.archive_sha256.slice(0, 12)}...`
                  : "-";
                const originalAudienceStr = formatAudienceSummary(prevVis, prevDepts, prevMembers);
                const requestedAudienceStr = formatAudienceSummary(
                  draft.visibility_mode,
                  nextDepts,
                  nextMembers
                );
                const approveDisabledReason =
                  approveHint ??
                  (alreadyDecided
                    ? t("fadeOrgReviewAlreadyDecidedHint", { status: statusLabel })
                    : scopeWidening && !draft.allowScopeEscalation
                      ? t("fadeOrgReviewNeedEscalateConfirmHint")
                      : undefined);
                const rejectDisabledReason =
                  approveHint ??
                  (alreadyDecided
                    ? t("fadeOrgReviewAlreadyDecidedHint", { status: statusLabel })
                    : undefined);

                return (
                  <div
                    key={tpl.template_id}
                    data-testid={`org-tpl-review-item-${tpl.template_id}`}
                    className="space-y-2.5 rounded-xl border border-ink-200 bg-white px-3.5 py-3"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-semibold text-ink-900">{tpl.name}</span>
                          <Badge tone="warn">{t("tplScopeThisOrgBadge")}</Badge>
                          <Badge tone={statusLabel === "approved" ? "good" : "neutral"}>
                            {statusLabel}
                          </Badge>
                          <Badge tone="neutral">{originalAudienceStr}</Badge>
                        </div>
                        <div
                          data-testid={`org-tpl-review-lock-${tpl.template_id}`}
                          className="font-mono text-[10px] text-ink-600"
                          title={tpl.archive_sha256 ?? undefined}
                        >
                          {t("fadeOrgReviewVersionLocked", {
                            version: lockedVersion,
                            sha: lockedShaShort,
                          })}
                        </div>
                        <div className="font-mono text-[10px] text-ink-500">
                          {`${tpl.template_id} · ${tpl.resource_kind} · ${tpl.size_bytes ?? 0}B · ${normalizeOrgStorageBackend(tpl.storage_backend)}`}
                        </div>
                      </div>

                      <div className="flex items-center gap-1.5">
                        <Button
                          size="sm"
                          data-testid={`org-tpl-review-approve-${tpl.template_id}`}
                          disabled={busy || Boolean(approveDisabledReason)}
                          title={approveDisabledReason}
                          onClick={() => requestTemplateReviewL3(tpl, true)}
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          <span>{t("orgTplReviewApproveBtn")}</span>
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid={`org-tpl-review-reject-${tpl.template_id}`}
                          disabled={busy || Boolean(rejectDisabledReason)}
                          title={rejectDisabledReason}
                          onClick={() => requestTemplateReviewL3(tpl, false)}
                        >
                          <XCircle className="h-3.5 w-3.5" />
                          <span>{t("orgTplReviewRejectBtn")}</span>
                        </Button>
                      </div>
                    </div>

                    {/* Per-row review note & explicit opt-in audience override (preserves original audience by default!) */}
                    <div className="space-y-2 rounded-lg border border-ink-100 bg-ink-50/60 p-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span
                          data-testid={`org-tpl-review-audience-${tpl.template_id}`}
                          className="text-[11px] font-medium text-ink-700"
                        >
                          {t("fadeOrgReviewOriginalAudience", { scope: originalAudienceStr })}
                        </span>
                        <label className="inline-flex cursor-pointer items-center gap-1.5 text-[11px] text-ink-700">
                          <input
                            type="checkbox"
                            data-testid={`org-tpl-override-audience-${tpl.template_id}`}
                            checked={draft.overrideAudience}
                            disabled={!canApproveTemplate || alreadyDecided}
                            onChange={(e) =>
                              patchRowDraft(tpl, {
                                overrideAudience: e.target.checked,
                                allowScopeEscalation: false,
                              })
                            }
                          />
                          <span>{t("fadeOrgReviewModifyScopeToggle")}</span>
                        </label>
                      </div>

                      <div className="grid gap-2 md:grid-cols-2">
                        <Field label={t("fadeOrgReviewNoteLabel")}>
                          <input
                            type="text"
                            data-testid={`org-tpl-review-note-${tpl.template_id}`}
                            value={draft.reviewNote}
                            disabled={!canApproveTemplate || alreadyDecided}
                            onChange={(e) => patchRowDraft(tpl, { reviewNote: e.target.value })}
                            placeholder={t("fadeOrgReviewNotePlaceholder")}
                            className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs disabled:opacity-50"
                          />
                        </Field>
                      </div>

                      {draft.overrideAudience && (
                        <div className="space-y-2 border-t border-ink-200 pt-2">
                          <div className="grid gap-2 md:grid-cols-3">
                            <Field label={t("orgTplVisibilityLabel")}>
                              <select
                                data-testid={`org-tpl-row-visibility-${tpl.template_id}`}
                                value={draft.visibility_mode}
                                onChange={(e) =>
                                  patchRowDraft(tpl, {
                                    visibility_mode: e.target.value as VisibilityScope,
                                    allowScopeEscalation: false,
                                  })
                                }
                                className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                              >
                                <option value="all_members">{t("orgTplVisibilityAll")}</option>
                                <option value="departments">{t("orgTplVisibilityDepts")}</option>
                                <option value="members">{t("orgTplVisibilityMembers")}</option>
                              </select>
                            </Field>
                            {draft.visibility_mode === "departments" && (
                              <Field label={t("orgTplVisibilityDepts")}>
                                <input
                                  type="text"
                                  value={draft.deptIdsText}
                                  onChange={(e) =>
                                    patchRowDraft(tpl, {
                                      deptIdsText: e.target.value,
                                      allowScopeEscalation: false,
                                    })
                                  }
                                  placeholder="dept-eng, dept-ops"
                                  className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                                />
                              </Field>
                            )}
                            {draft.visibility_mode === "members" && (
                              <Field label={t("orgTplVisibilityMembers")}>
                                <input
                                  type="text"
                                  value={draft.memberIdsText}
                                  onChange={(e) =>
                                    patchRowDraft(tpl, {
                                      memberIdsText: e.target.value,
                                      allowScopeEscalation: false,
                                    })
                                  }
                                  placeholder="member-01, member-02"
                                  className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                                />
                              </Field>
                            )}
                          </div>

                          {scopeWidening && (
                            <div
                              data-testid={`org-tpl-scope-diff-${tpl.template_id}`}
                              className="space-y-1.5 rounded-lg border border-amber-300 bg-amber-50 p-2.5 text-[11px] text-amber-950"
                            >
                              <div className="font-semibold">
                                {t("fadeOrgReviewScopeDiffTitle")}
                              </div>
                              <div className="font-mono">
                                {t("fadeOrgReviewScopeDiffDetail", {
                                  before: originalAudienceStr,
                                  after: requestedAudienceStr,
                                })}
                              </div>
                              <label className="inline-flex cursor-pointer items-center gap-1.5 font-medium">
                                <input
                                  type="checkbox"
                                  data-testid={`org-tpl-confirm-escalation-${tpl.template_id}`}
                                  checked={draft.allowScopeEscalation}
                                  onChange={(e) =>
                                    patchRowDraft(tpl, {
                                      allowScopeEscalation: e.target.checked,
                                    })
                                  }
                                />
                                <span>{t("fadeOrgReviewEscalateConfirmLabel")}</span>
                              </label>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      </Panel>

      {/* Org Template 2 GiB Size & Storage Backend Policy */}
      <Panel>
        <PanelHeader title={t("orgTplPolicyTitle")} desc={t("orgTplSizeLimitHint")} />
        <div data-testid="fade-org-template-policy-panel" className="space-y-3 px-4 py-3 text-xs">
          <div className="grid gap-3 md:grid-cols-2">
            <Field label={t("orgTplMaxSizeLabel")}>
              <input
                type="number"
                value={policyMaxBytes}
                disabled={!canConfigurePolicy}
                onChange={(e) => setPolicyMaxBytes(e.target.value)}
                placeholder="2147483648"
                className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs disabled:opacity-50"
              />
            </Field>
            <Field label={t("orgTplStorageBackendLabel")}>
              <select
                value={policyBackend}
                disabled={!canConfigurePolicy}
                onChange={(e) =>
                  setPolicyBackend(e.target.value as "org_server_disk" | "org_s3_oss")
                }
                className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs disabled:opacity-50"
              >
                <option value="org_server_disk">{t("orgTplStorageDisk")}</option>
                <option value="org_s3_oss">{t("orgTplStorageS3")}</option>
              </select>
            </Field>
          </div>
          {policyBackend === "org_s3_oss" && (
            <div className="grid gap-3 md:grid-cols-2">
              <Field label={t("backupPlanBucketLabel")}>
                <input
                  type="text"
                  value={policyS3Bucket}
                  disabled={!canConfigurePolicy}
                  onChange={(e) => setPolicyS3Bucket(e.target.value)}
                  placeholder="org-templates-bucket"
                  className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs disabled:opacity-50"
                />
              </Field>
              <Field label="S3 Prefix">
                <input
                  type="text"
                  value={policyS3Prefix}
                  disabled={!canConfigurePolicy}
                  onChange={(e) => setPolicyS3Prefix(e.target.value)}
                  placeholder="templates/"
                  className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs disabled:opacity-50"
                />
              </Field>
            </div>
          )}
          <div className="flex flex-wrap items-center justify-between gap-2">
            {policyHint ? (
              <span
                data-testid="fade-org-policy-cap-hint"
                className="inline-flex items-center gap-1 text-[11px] text-ink-500"
              >
                <Lock className="h-3 w-3 shrink-0" />
                <span>{policyHint}</span>
              </span>
            ) : (
              <span />
            )}
            <Button
              size="sm"
              data-testid="fade-org-policy-update-btn"
              disabled={busy || !canConfigurePolicy}
              title={policyHint}
              onClick={requestPolicyUpdateL3}
            >
              <HardDrive className="h-3.5 w-3.5" />
              <span>{t("orgTplPolicyUpdateBtn")}</span>
            </Button>
          </div>
        </div>
      </Panel>

      {/* Deep-Link Governance Console Routes (#members, #git, #tunnels, #backups, #audit, #templates) */}
      <Panel>
        <PanelHeader
          title={t("fadeOrgConsoleHint")}
          desc={activeWorkspace.org_server_url ?? activeWorkspace.display_name}
        />
        <div
          data-testid="fade-org-governance-links-panel"
          className="grid gap-3 px-4 py-3 text-xs md:grid-cols-3"
        >
          {deepLinks.map((item) => {
            const Icon = item.icon;
            const disabledTip = item.allowed
              ? undefined
              : t("fadeOrgActionRequiresCap", { capability: item.capability });
            return (
              <div
                key={item.id}
                className="space-y-1.5 rounded-xl border border-ink-200 bg-white p-3"
              >
                <div className="flex items-center gap-1.5 font-semibold text-ink-900">
                  <Icon className="h-3.5 w-3.5 text-accent" />
                  <span>{item.title}</span>
                </div>
                <p className="text-[11px] text-ink-600">{item.desc}</p>
                {consoleUrl && item.allowed ? (
                  <a
                    href={`${consoleUrl}${item.hash}`}
                    target="_blank"
                    rel="noreferrer"
                    data-testid={item.testId}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:underline"
                  >
                    <ExternalLink className="h-3 w-3" />
                    <span>{item.linkLabel}</span>
                  </a>
                ) : (
                  <span
                    data-testid={`${item.testId}-disabled`}
                    title={disabledTip}
                    className="inline-flex items-center gap-1 text-[11px] text-ink-400"
                  >
                    <Lock className="h-3 w-3 shrink-0" />
                    <span>{disabledTip ?? item.linkLabel}</span>
                  </span>
                )}
              </div>
            );
          })}
        </div>
      </Panel>

      <ConfirmL3Modal
        open={pendingL3 !== null}
        title={
          pendingL3?.kind === "review"
            ? t("orgTplReviewConfirmTitle", { name: pendingL3.template_name })
            : t("orgTplPolicyUpdateBtn")
        }
        description={
          pendingL3?.kind === "review"
            ? `${t("orgTplReviewConfirmDesc")} (${t("fadeOrgReviewConfirmLockDetail", {
                decision: pendingL3.decision,
                version: pendingL3.expected_version ?? "-",
                sha: pendingL3.expected_sha256 ? pendingL3.expected_sha256.slice(0, 12) : "-",
                audience: pendingL3.audience_summary,
              })})`
            : t("orgTplSizeLimitHint")
        }
        danger={pendingL3?.kind === "review" && !pendingL3.approved}
        busy={busy}
        onCancel={() => setPendingL3(null)}
        onConfirm={() => void confirmPendingL3()}
      />
    </div>
  );
}
