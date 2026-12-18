import { useState } from "react";
import { Building2, CheckCircle2, ExternalLink, RefreshCw, ShieldCheck, Upload } from "lucide-react";
import {
  syncFadeRevocation,
  type FadeOrgMemberGrantDto,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { useI18n } from "../i18n";
import { OFFICIAL_CLOUD_API_BASE_URL, dispatch } from "../services/bridge";
import { Badge, Button, Panel, PanelHeader } from "../shell/primitives";

interface Props {
  activeWorkspace: FadeWorkspaceDto;
  memberGrant: FadeOrgMemberGrantDto | null;
  onWorkspaceChanged: () => void;
}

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

  if (activeWorkspace.workspace_type !== "organization") {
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

  const consoleUrl = activeWorkspace.org_server_url
    ? `${activeWorkspace.org_server_url.replace(/\/+$/, "")}/console`
    : null;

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
    </div>
  );
}
