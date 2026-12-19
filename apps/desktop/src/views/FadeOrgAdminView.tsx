import { useEffect, useState } from "react";
import {
  Building2,
  CheckCircle2,
  ExternalLink,
  GitBranch,
  HardDrive,
  Network,
  RefreshCw,
  ShieldCheck,
  Upload,
  Users,
  XCircle,
} from "lucide-react";
import ConfirmL3Modal from "../components/ConfirmL3Modal";
import {
  syncFadeRevocation,
  type FadeOrgMemberGrantDto,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { useI18n } from "../i18n";
import { OFFICIAL_CLOUD_API_BASE_URL, dispatch } from "../services/bridge";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";

interface Props {
  activeWorkspace: FadeWorkspaceDto;
  memberGrant: FadeOrgMemberGrantDto | null;
  onWorkspaceChanged: () => void;
}

interface OrgServerInfoDto {
  seat_limit?: number | null;
  active_members_count?: number | null;
  max_template_bytes?: number | null;
  storage_backend?: string | null;
  license_state?: string | null;
  license_expires_at?: string | null;
  departments_count?: number | null;
}

interface OrgTemplateQueueItemDto {
  template_id: string;
  name: string;
  resource_kind: string;
  visibility?: string;
  latest_version?: string;
  approved_internal?: boolean;
  review_status?: string;
  size_bytes?: number;
  storage_backend?: string;
  visible_department_ids?: string[];
  visible_member_ids?: string[];
  summary?: string;
}

type PendingOrgL3Action =
  | {
      kind: "review";
      template_id: string;
      template_name: string;
      approved: boolean;
      visibility_mode: "all_members" | "departments" | "members";
      visible_department_ids: string[];
      visible_member_ids: string[];
      review_note: string | null;
    }
  | {
      kind: "policy";
      max_template_bytes: number;
      storage_backend: "org_server_disk" | "org_s3_oss";
      s3_bucket: string | null;
      s3_prefix: string | null;
    };

export default function FadeOrgAdminView({
  activeWorkspace,
  memberGrant,
  onWorkspaceChanged,
}: Props) {
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [tplName, setTplName] = useState("org-internal-service-starter");
  const [tplVersion, setTplVersion] = useState("1.0.0");
  const [lastCreatedTplId, setLastCreatedTplId] = useState("");
  const [cloudReviewApiUrl, setCloudReviewApiUrl] = useState(OFFICIAL_CLOUD_API_BASE_URL);

  const [orgInfo, setOrgInfo] = useState<OrgServerInfoDto | null>(null);
  const [orgTemplates, setOrgTemplates] = useState<OrgTemplateQueueItemDto[]>([]);
  const [reloadTick, setReloadTick] = useState(0);

  // Per-review editor state
  const [reviewVisibility, setReviewVisibility] = useState<"all_members" | "departments" | "members">(
    "all_members"
  );
  const [reviewDeptIds, setReviewDeptIds] = useState("");
  const [reviewMemberIds, setReviewMemberIds] = useState("");
  const [reviewNote, setReviewNote] = useState("");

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
              if (
                info.storage_backend === "org_server_disk" ||
                info.storage_backend === "org_s3_oss"
              ) {
                setPolicyBackend(info.storage_backend);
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

  const handleSyncRevocation = async () => {
    setBusy(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await syncFadeRevocation(activeWorkspace.workspace_id);
      if (!res.ok) {
        setErrorMsg(`${res.error?.code ?? "REVOCATION_SYNC_FAILED"}: ${res.error?.message ?? ""}`);
      } else {
        setStatusMsg(`revocation_sync: workspace=${activeWorkspace.workspace_id}`);
        onWorkspaceChanged();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleOrgTemplateAction = async (
    action: "create" | "approve_internal" | "submit_public_package"
  ) => {
    setBusy(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const targetId = lastCreatedTplId.trim() || null;
      if ((action === "approve_internal" || action === "submit_public_package") && !targetId) {
        setErrorMsg("INVALID_PARAMS: template_id required");
        return;
      }
      const res = await dispatch(null, {
        command: "fade_org_template_manage",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          action,
          template_id: targetId,
          name: action === "create" ? tplName.trim() : null,
          version: action === "create" ? tplVersion.trim() : null,
          resource_kind: "app_template",
          summary: `${tplName.trim()} (${tplVersion.trim()})`,
          cloud_api_url: action === "submit_public_package" ? cloudReviewApiUrl.trim() : null,
        },
      });
      if (!res.ok) {
        setErrorMsg(`${res.error?.code ?? "ORG_TPL_DENIED"}: ${res.error?.message ?? ""}`);
      } else {
        if (
          action === "create" &&
          res.data &&
          typeof res.data === "object" &&
          "template_id" in res.data
        ) {
          const createdId = String((res.data as { template_id?: string }).template_id ?? "");
          if (createdId) {
            setLastCreatedTplId(createdId);
          }
        }
        setStatusMsg(`${action}: ${lastCreatedTplId || tplName.trim()}@${tplVersion.trim()}`);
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
          },
        });
        if (!res.ok) {
          setErrorMsg(`${res.error?.code ?? "ORG_TPL_REVIEW_FAILED"}: ${res.error?.message ?? ""}`);
        } else {
          setStatusMsg(
            t("orgTplReviewedOk", {
              status: pendingL3.approved ? "approved" : "rejected",
            })
          );
          setReloadTick((n) => n + 1);
        }
      } else {
        const res = await dispatch(null, {
          command: "org_template_policy_update",
          params: {
            workspace_id: activeWorkspace.workspace_id,
            policy: {
              max_template_bytes: pendingL3.max_template_bytes,
              storage_backend: pendingL3.storage_backend,
              s3_bucket: pendingL3.storage_backend === "org_s3_oss" ? pendingL3.s3_bucket : null,
              s3_prefix: pendingL3.storage_backend === "org_s3_oss" ? pendingL3.s3_prefix : null,
            },
          },
        });
        if (!res.ok) {
          setErrorMsg(`${res.error?.code ?? "ORG_POLICY_FAILED"}: ${res.error?.message ?? ""}`);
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

  const requestTemplateReviewL3 = (templateId: string, templateName: string, approved: boolean) => {
    const visible_department_ids =
      reviewVisibility === "departments"
        ? reviewDeptIds.split(",").map((s) => s.trim()).filter(Boolean)
        : [];
    const visible_member_ids =
      reviewVisibility === "members"
        ? reviewMemberIds.split(",").map((s) => s.trim()).filter(Boolean)
        : [];
    setPendingL3({
      kind: "review",
      template_id: templateId,
      template_name: templateName,
      approved,
      visibility_mode: reviewVisibility,
      visible_department_ids,
      visible_member_ids,
      review_note: reviewNote.trim() || null,
    });
  };

  const requestPolicyUpdateL3 = () => {
    const parsedBytes = Number(policyMaxBytes.trim());
    const maxBytes = Number.isFinite(parsedBytes) && parsedBytes > 0 ? Math.floor(parsedBytes) : 2147483648;
    setPendingL3({
      kind: "policy",
      max_template_bytes: maxBytes,
      storage_backend: policyBackend,
      s3_bucket: policyS3Bucket.trim() || null,
      s3_prefix: policyS3Prefix.trim() || null,
    });
  };

  const seatLimit = orgInfo?.seat_limit ?? 25;
  const activeSeats = orgInfo?.active_members_count ?? 1;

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
          <div className="rounded-xl border border-ink-200 bg-ink-50/70 p-3 space-y-1">
            <div className="text-[11px] text-ink-500">{t("fadeOrgInstanceLabel")}</div>
            <div className="font-mono font-semibold text-ink-900">
              {activeWorkspace.org_instance_id ?? "-"}
            </div>
            <div className="font-mono text-[11px] text-ink-500">
              {`org_id=${activeWorkspace.organization_id ?? "-"} · dept=${activeWorkspace.department_id ?? "-"}`}
            </div>
          </div>

          <div className="rounded-xl border border-ink-200 bg-ink-50/70 p-3 space-y-1">
            <div className="text-[11px] text-ink-500">{t("fadeOrgRoleLabel")}</div>
            <div className="flex items-center gap-2 font-semibold text-ink-900">
              <span>{activeWorkspace.active_member_login ?? "-"}</span>
              <Badge tone="accent">{activeWorkspace.active_role ?? "viewer"}</Badge>
            </div>
            <div className="font-mono text-[11px] text-ink-500">
              {`device=${activeWorkspace.device_id}`}
            </div>
          </div>

          <div className="rounded-xl border border-ink-200 bg-ink-50/70 p-3 space-y-1">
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
          className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 font-mono text-xs text-rose-800"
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

      <Panel>
        <div className="space-y-3 px-4 py-4 text-xs">
          <div className="flex items-start gap-2 rounded-xl border border-amber-200 bg-amber-50/80 p-3 text-amber-950">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" />
            <span>{t("fadeOrgExportDefaultDenyNote")}</span>
          </div>
          <div className="flex items-start gap-2 rounded-xl border border-ink-200 bg-ink-50 p-3 text-ink-800">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-accent" />
            <span>{t("fadeOrgPrivateTplNote")}</span>
          </div>

          {memberGrant && (
            <div
              data-testid="fade-org-member-grants"
              className="rounded-xl border border-ink-200 bg-white p-3 font-mono text-[11px] text-ink-700 space-y-1"
            >
              <div>{`member_status=${memberGrant.status} · role=${memberGrant.role}`}</div>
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
                placeholder="template-name"
                className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
              />
              <input
                type="text"
                value={tplVersion}
                onChange={(e) => setTplVersion(e.target.value)}
                placeholder="1.0.0"
                className="w-24 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
              />
              <Button
                size="sm"
                variant="secondary"
                disabled={busy}
                onClick={() => void handleOrgTemplateAction("create")}
              >
                <span>org.template.create (private)</span>
              </Button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={lastCreatedTplId}
                onChange={(e) => setLastCreatedTplId(e.target.value)}
                placeholder="otpl_id"
                className="w-40 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
              />
              <input
                type="text"
                value={cloudReviewApiUrl}
                onChange={(e) => setCloudReviewApiUrl(e.target.value)}
                placeholder="https://api.wpmmcc.dev"
                className="min-w-[180px] flex-1 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
              />
              <Button
                size="sm"
                variant="secondary"
                data-testid="fade-org-tpl-approve-btn"
                disabled={busy}
                onClick={() => void handleOrgTemplateAction("approve_internal")}
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                <span>{t("fadeOrgTplApproveInternalBtn")}</span>
              </Button>
              <Button
                size="sm"
                variant="secondary"
                data-testid="fade-org-tpl-submit-public-btn"
                disabled={busy}
                onClick={() => void handleOrgTemplateAction("submit_public_package")}
              >
                <Upload className="h-3.5 w-3.5" />
                <span>{t("fadeOrgTplSubmitPublicBtn")}</span>
              </Button>
            </div>
          </div>
        </div>
      </Panel>

      {/* Commercial Model: Instance License + Account Seats */}
      <Panel>
        <PanelHeader
          title={t("commercialOrgInstanceSeatsTitle")}
          desc={t("commercialOrgInstanceSeatsDesc")}
          action={
            <a
              href={consoleUrl ? `${consoleUrl}#billing` : `${OFFICIAL_CLOUD_API_BASE_URL}/billing`}
              target="_blank"
              rel="noreferrer"
              data-testid="fade-org-add-seats-btn"
              className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-3 py-1.5 text-xs font-medium text-white hover:opacity-90"
            >
              <Users className="h-3.5 w-3.5" />
              <span>{t("commercialAddSeatsBtn")}</span>
            </a>
          }
        />
        <div data-testid="fade-org-commercial-seats-panel" className="space-y-3 px-4 py-3 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone="good">{t("commercialSeatLimitLabel", { limit: seatLimit })}</Badge>
            <Badge tone="accent">{`${activeSeats} / ${seatLimit}`}</Badge>
            {orgInfo?.license_expires_at && (
              <Badge tone="neutral">{orgInfo.license_expires_at}</Badge>
            )}
          </div>
          <div className="rounded-xl border border-ink-200 bg-ink-50/70 px-3 py-2 text-ink-800">
            {t("commercialIncludedFeaturesLabel")}
          </div>
          <div className="grid gap-2 md:grid-cols-2">
            <div className="rounded-xl border border-amber-200 bg-amber-50/70 px-3 py-2 text-[11px] text-amber-950">
              {t("commercialLegacyRetiredNotice")}
            </div>
            <div className="rounded-xl border border-ink-200 bg-white px-3 py-2 text-[11px] text-ink-700">
              {t("commercialLegacyPreservedNotice")}
            </div>
          </div>
        </div>
      </Panel>

      {/* Org Template Admin Review Queue + Visibility Scope */}
      <Panel>
        <PanelHeader
          title={t("orgTplVisibilityLabel")}
          desc={t("orgTplSubmitTitle")}
          action={<Badge tone="warn">{t("tplScopeThisOrgBadge")}</Badge>}
        />
        <div data-testid="fade-org-template-review-queue" className="space-y-3 px-4 py-3 text-xs">
          <div className="grid gap-3 md:grid-cols-4">
            <Field label={t("orgTplVisibilityLabel")}>
              <select
                value={reviewVisibility}
                onChange={(e) =>
                  setReviewVisibility(e.target.value as "all_members" | "departments" | "members")
                }
                className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="all_members">{t("orgTplVisibilityAll")}</option>
                <option value="departments">{t("orgTplVisibilityDepts")}</option>
                <option value="members">{t("orgTplVisibilityMembers")}</option>
              </select>
            </Field>
            <Field label={t("orgTplVisibilityDepts")}>
              <input
                type="text"
                value={reviewDeptIds}
                onChange={(e) => setReviewDeptIds(e.target.value)}
                disabled={reviewVisibility !== "departments"}
                placeholder="dept-eng, dept-ops"
                className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs disabled:opacity-50"
              />
            </Field>
            <Field label={t("orgTplVisibilityMembers")}>
              <input
                type="text"
                value={reviewMemberIds}
                onChange={(e) => setReviewMemberIds(e.target.value)}
                disabled={reviewVisibility !== "members"}
                placeholder="member-01, member-02"
                className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs disabled:opacity-50"
              />
            </Field>
            <Field label="Review Note">
              <input
                type="text"
                value={reviewNote}
                onChange={(e) => setReviewNote(e.target.value)}
                placeholder="verified by template_admin"
                className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
              />
            </Field>
          </div>

          <div className="space-y-2">
            {orgTemplates.length === 0 ? (
              <div className="rounded-xl border border-dashed border-ink-200 px-3 py-4 text-center text-ink-500">
                {t("tplScopeThisOrgBadge")} (0)
              </div>
            ) : (
              orgTemplates.map((tpl) => (
                <div
                  key={tpl.template_id}
                  data-testid={`org-tpl-review-item-${tpl.template_id}`}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-ink-200 bg-white px-3 py-2.5"
                >
                  <div className="space-y-0.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-ink-900">{tpl.name}</span>
                      <Badge tone="warn">{t("tplScopeThisOrgBadge")}</Badge>
                      <Badge tone={tpl.approved_internal ? "good" : "neutral"}>
                        {tpl.review_status ?? (tpl.approved_internal ? "approved" : "pending_review")}
                      </Badge>
                      <Badge tone="neutral">{tpl.visibility ?? "all_members"}</Badge>
                    </div>
                    <div className="font-mono text-[10px] text-ink-500">
                      {`${tpl.template_id} · ${tpl.resource_kind} · v${tpl.latest_version ?? "1.0.0"} · ${tpl.size_bytes ?? 0}B · ${tpl.storage_backend ?? "org_server_disk"}`}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button
                      size="sm"
                      data-testid={`org-tpl-review-approve-${tpl.template_id}`}
                      disabled={busy}
                      onClick={() => requestTemplateReviewL3(tpl.template_id, tpl.name, true)}
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      <span>{t("orgTplReviewApproveBtn")}</span>
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      data-testid={`org-tpl-review-reject-${tpl.template_id}`}
                      disabled={busy}
                      onClick={() => requestTemplateReviewL3(tpl.template_id, tpl.name, false)}
                    >
                      <XCircle className="h-3.5 w-3.5" />
                      <span>{t("orgTplReviewRejectBtn")}</span>
                    </Button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </Panel>

      {/* Org Template 2 GiB Size & Storage Backend Policy */}
      <Panel>
        <PanelHeader
          title={t("orgTplPolicyTitle")}
          desc={t("orgTplSizeLimitHint")}
        />
        <div data-testid="fade-org-template-policy-panel" className="space-y-3 px-4 py-3 text-xs">
          <div className="grid gap-3 md:grid-cols-2">
            <Field label={t("orgTplMaxSizeLabel")}>
              <input
                type="number"
                value={policyMaxBytes}
                onChange={(e) => setPolicyMaxBytes(e.target.value)}
                placeholder="2147483648"
                className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </Field>
            <Field label={t("orgTplStorageBackendLabel")}>
              <select
                value={policyBackend}
                onChange={(e) =>
                  setPolicyBackend(e.target.value as "org_server_disk" | "org_s3_oss")
                }
                className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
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
                  onChange={(e) => setPolicyS3Bucket(e.target.value)}
                  placeholder="org-templates-bucket"
                  className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label="S3 Prefix">
                <input
                  type="text"
                  value={policyS3Prefix}
                  onChange={(e) => setPolicyS3Prefix(e.target.value)}
                  placeholder="templates/"
                  className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                />
              </Field>
            </div>
          )}
          <div className="flex justify-end">
            <Button
              size="sm"
              data-testid="fade-org-policy-update-btn"
              disabled={busy}
              onClick={requestPolicyUpdateL3}
            >
              <HardDrive className="h-3.5 w-3.5" />
              <span>{t("orgTplPolicyUpdateBtn")}</span>
            </Button>
          </div>
        </div>
      </Panel>

      {/* Quick Org Governance Console Links: Git Governance, CF/Reverse Tunnel Grants & Backup Escrow */}
      <Panel>
        <PanelHeader
          title={t("fadeOrgConsoleHint")}
          desc={activeWorkspace.org_server_url ?? activeWorkspace.display_name}
        />
        <div
          data-testid="fade-org-governance-links-panel"
          className="grid gap-3 px-4 py-3 text-xs md:grid-cols-3"
        >
          <div className="rounded-xl border border-ink-200 bg-white p-3 space-y-1.5">
            <div className="flex items-center gap-1.5 font-semibold text-ink-900">
              <GitBranch className="h-3.5 w-3.5 text-accent" />
              <span>{t("gitOrgRepoTitle")}</span>
            </div>
            <p className="text-[11px] text-ink-600">{t("gitBranchProtectionLabel")}</p>
            <p className="text-[11px] text-ink-600">{t("gitMergeApprovalLabel")}</p>
            {consoleUrl && (
              <a
                href={`${consoleUrl}#git`}
                target="_blank"
                rel="noreferrer"
                data-testid="fade-org-gov-git-link"
                className="inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:underline"
              >
                <ExternalLink className="h-3 w-3" />
                <span>{t("gitPlatformOrgGitea")}</span>
              </a>
            )}
          </div>

          <div className="rounded-xl border border-ink-200 bg-white p-3 space-y-1.5">
            <div className="flex items-center gap-1.5 font-semibold text-ink-900">
              <Network className="h-3.5 w-3.5 text-accent" />
              <span>{t("tunnelTitle")}</span>
            </div>
            <p className="text-[11px] text-ink-600">{t("tunnelModeSshCaddy")}</p>
            {consoleUrl && (
              <a
                href={`${consoleUrl}#tunnels`}
                target="_blank"
                rel="noreferrer"
                data-testid="fade-org-gov-tunnel-link"
                className="inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:underline"
              >
                <ExternalLink className="h-3 w-3" />
                <span>{t("tunnelModeCf")}</span>
              </a>
            )}
          </div>

          <div className="rounded-xl border border-ink-200 bg-white p-3 space-y-1.5">
            <div className="flex items-center gap-1.5 font-semibold text-ink-900">
              <HardDrive className="h-3.5 w-3.5 text-accent" />
              <span>{t("backupPlanTitle")}</span>
            </div>
            <Badge tone="warn">{t("backupPlanOrgOwnershipBadge")}</Badge>
            {consoleUrl && (
              <div>
                <a
                  href={`${consoleUrl}#backups`}
                  target="_blank"
                  rel="noreferrer"
                  data-testid="fade-org-gov-backup-link"
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:underline"
                >
                  <ExternalLink className="h-3 w-3" />
                  <span>{t("backupPlanOrgOwnershipBadge")}</span>
                </a>
              </div>
            )}
          </div>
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
            ? t("orgTplReviewConfirmDesc")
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
