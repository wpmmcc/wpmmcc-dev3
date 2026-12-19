import { Building2, CheckCircle2, ChevronDown, History, Sparkles } from "lucide-react";
import CloudCollabTab from "../components/CloudCollabTab";
import OrgSeatPanel from "../components/OrgSeatPanel";
import { useI18n } from "../i18n";
import type { ProfileRuntimeInfo } from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, Panel, PanelHeader } from "../shell/primitives";

interface Props {
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  onProjectsChanged: () => void;
  onOpenConnectOrgModal?: () => void;
}

/**
 * O02: Clean Free Personal Account View.
 * 1. Personal Space (Forever Free, No Login Required)
 * 2. Connect Independent Organization (Invite Code / Member Account)
 * 3. Legacy Website Account & Historical Order Migration (Collapsed Read-Only)
 */
export default function AccountView({
  refreshToken,
  profileInfo,
  onProjectsChanged,
  onOpenConnectOrgModal,
}: Props) {
  const { t } = useI18n();

  const freeItems = [
    t("accountPersonalFreeItemProjects"),
    t("accountPersonalFreeItemApps"),
    t("accountPersonalFreeItemContainers"),
    t("accountPersonalFreeItemBackups"),
  ];

  return (
    <div className="mx-auto max-w-5xl space-y-4" data-testid="account-view">
      <TipBanner id="account">{t("tipAccount")}</TipBanner>

      {/* Section 1: Personal Space (Forever Free, No Login Required) */}
      <Panel data-testid="account-personal-free-section">
        <PanelHeader
          title={
            <span className="inline-flex items-center gap-1.5">
              <Sparkles className="h-4 w-4 text-accent" />
              <span>{t("accountPersonalFreeTitle")}</span>
            </span>
          }
          desc={t("accountPersonalFreeDesc")}
          action={<Badge tone="good">{t("accountPersonalFreeBadge")}</Badge>}
        />
        <div className="space-y-3 px-4 py-4 text-xs text-ink-700">
          <p className="leading-relaxed text-ink-800">{t("accountPersonalFreeCapabilities")}</p>
          <div className="grid gap-2 sm:grid-cols-2">
            {freeItems.map((item) => (
              <div
                key={item}
                className="flex items-start gap-2 rounded-xl border border-emerald-200/80 bg-emerald-50/40 px-3 py-2 text-ink-800"
              >
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-700" />
                <span>{item}</span>
              </div>
            ))}
          </div>

          {profileInfo && (
            <div
              data-testid="account-local-data-paths"
              className="space-y-1.5 rounded-xl border border-ink-200 bg-ink-50/60 px-3.5 py-3 text-xs text-ink-700"
            >
              <div className="font-semibold text-ink-900">{t("shellAccountDataTitle")}</div>
              <div className="text-[11px] text-ink-500">{t("shellAccountDataDesc")}</div>
              <div className="flex flex-wrap gap-x-3 gap-y-1 pt-1">
                <span className="text-ink-500">{t("shellAccountDataRoot")}</span>
                <code className="font-mono text-[11px] text-ink-800">{profileInfo.data_dir}</code>
              </div>
              <div className="flex flex-wrap gap-x-3 gap-y-1">
                <span className="text-ink-500">{t("shellAccountDataKey")}</span>
                <code className="font-mono text-[11px] text-ink-800">
                  {profileInfo.membership_dir || profileInfo.membership_key || "-"}
                </code>
              </div>
              <div className="flex flex-wrap gap-x-3 gap-y-1">
                <span className="text-ink-500">{t("shellAccountDataPlugins")}</span>
                <code className="font-mono text-[11px] text-ink-800">
                  {profileInfo.plugins_dir || "-"}
                </code>
              </div>
            </div>
          )}
        </div>
      </Panel>

      {/* Section 2: Connect Independent Organization */}
      <Panel data-testid="account-connect-org-section">
        <PanelHeader
          title={
            <span className="inline-flex items-center gap-1.5">
              <Building2 className="h-4 w-4 text-accent" />
              <span>{t("accountConnectOrgTitle")}</span>
            </span>
          }
          desc={t("accountConnectOrgDesc")}
          action={
            <Button
              size="sm"
              data-testid="account-connect-org-btn"
              onClick={() => onOpenConnectOrgModal?.()}
            >
              <Building2 className="h-3.5 w-3.5" />
              <span>{t("accountConnectOrgActionBtn")}</span>
            </Button>
          }
        />
        <div className="px-4 py-3 text-xs text-ink-700">
          <p>{t("accountConnectOrgHint")}</p>
        </div>
      </Panel>

      {/* Section 3: Legacy Website Account & Historical Order Migration (Collapsed Read-Only) */}
      <div
        data-testid="account-legacy-migration-section"
        className="rounded-2xl border border-ink-200 bg-white shadow-sm"
      >
        <details data-testid="account-legacy-migration-details" className="group">
          <summary className="flex cursor-pointer list-none items-center justify-between gap-2 px-4 py-3.5 text-xs font-semibold text-ink-700 select-none hover:bg-ink-50/70">
            <span className="inline-flex items-center gap-2">
              <History className="h-3.5 w-3.5 text-ink-500" />
              <span>{t("accountLegacySectionSummary")}</span>
            </span>
            <ChevronDown className="h-4 w-4 text-ink-400 transition-transform group-open:rotate-180" />
          </summary>
          <div className="space-y-4 border-t border-ink-100 px-4 py-4">
            <div className="rounded-xl border border-amber-200 bg-amber-50/70 px-3.5 py-2.5 text-xs text-amber-950">
              {t("accountLegacySectionNotice")}
            </div>
            <OrgSeatPanel refreshToken={refreshToken} />
            <CloudCollabTab
              sections={["account"]}
              projectDir=""
              refreshToken={refreshToken}
              profileInfo={profileInfo}
              onProjectsChanged={onProjectsChanged}
            />
          </div>
        </details>
      </div>
    </div>
  );
}
