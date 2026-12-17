import { ShieldCheck, Users, Wifi } from "lucide-react";
import CloudCollabTab from "../components/CloudCollabTab";
import OrgSeatPanel from "../components/OrgSeatPanel";
import { useI18n } from "../i18n";
import type { ProfileRuntimeInfo } from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Badge, Panel, PanelHeader } from "../shell/primitives";

interface Props {
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  onProjectsChanged: () => void;
}

export default function AccountView({
  refreshToken,
  profileInfo,
  onProjectsChanged,
}: Props) {
  const { t } = useI18n();

  const rows = [
    {
      feature: t("shellAccountRowLocal"),
      free: t("shellAccountRowLocalFree"),
      member: t("shellAccountRowLocalMember"),
    },
    {
      feature: t("shellAccountRowOfficial"),
      free: t("shellAccountRowOfficialFree"),
      member: t("shellAccountRowOfficialMember"),
    },
    {
      feature: t("shellAccountRowMarket"),
      free: t("shellAccountRowMarketFree"),
      member: t("shellAccountRowMarketMember"),
    },
    {
      feature: t("shellAccountRowCollab"),
      free: t("shellAccountRowCollabFree"),
      member: t("shellAccountRowCollabMember"),
    },
    {
      feature: t("shellAccountRowRelay"),
      free: t("shellAccountRowRelayFree"),
      member: t("shellAccountRowRelayMember"),
    },
  ];

  return (
    <div className="mx-auto max-w-6xl space-y-4">
      <TipBanner id="account">{t("tipAccount")}</TipBanner>

      <OrgSeatPanel refreshToken={refreshToken} />

      <Panel>
        <PanelHeader
          title={t("v2AccountModularTitle")}
          desc={t("v2AccountModularDesc")}
        />
        <div className="grid gap-3 px-4 py-4 md:grid-cols-3">
          <div className="space-y-1.5 rounded-xl border border-ink-200 bg-ink-50/60 p-3 text-xs">
            <div className="flex items-center gap-1.5 font-semibold text-ink-900">
              <Users className="h-3.5 w-3.5 text-accent" />
              <Badge tone="good">Seats</Badge>
            </div>
            <p className="text-ink-700">{t("v2AccountModularPillSeats")}</p>
          </div>
          <div className="space-y-1.5 rounded-xl border border-ink-200 bg-ink-50/60 p-3 text-xs">
            <div className="flex items-center gap-1.5 font-semibold text-ink-900">
              <ShieldCheck className="h-3.5 w-3.5 text-accent" />
              <Badge tone="good">5 Modules</Badge>
            </div>
            <p className="text-ink-700">{t("v2AccountModularPillPerms")}</p>
          </div>
          <div className="space-y-1.5 rounded-xl border border-ink-200 bg-ink-50/60 p-3 text-xs">
            <div className="flex items-center gap-1.5 font-semibold text-ink-900">
              <Wifi className="h-3.5 w-3.5 text-accent" />
              <Badge tone="good">P2P + 1GB+</Badge>
            </div>
            <p className="text-ink-700">{t("v2AccountModularPillTraffic")}</p>
          </div>
        </div>
        <div className="border-t border-ink-100 px-4 py-2.5 text-[11px] text-ink-500">
          {t("v2AccountModularPortalHint")}
        </div>
      </Panel>

      <CloudCollabTab
        sections={["account"]}
        projectDir=""
        refreshToken={refreshToken}
        profileInfo={profileInfo}
        onProjectsChanged={onProjectsChanged}
      />

      <Panel>
        <PanelHeader
          title={t("shellAccountCompareTitle")}
          desc={t("shellAccountCompareDesc")}
        />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-ink-100 bg-ink-50/70 text-[11px] uppercase tracking-wider text-ink-500">
              <tr>
                <th className="px-4 py-2.5 font-semibold">{t("shellAccountColFeature")}</th>
                <th className="px-4 py-2.5 font-semibold">{t("shellAccountColFree")}</th>
                <th className="px-4 py-2.5 font-semibold">{t("shellAccountColMember")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-ink-100 text-ink-700">
              {rows.map((r) => (
                <tr key={r.feature}>
                  <td className="px-4 py-2.5 font-medium text-ink-900">{r.feature}</td>
                  <td className="px-4 py-2.5 text-ink-600">{r.free}</td>
                  <td className="px-4 py-2.5 text-ink-800">{r.member}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      {profileInfo && (
        <Panel>
          <PanelHeader
            title={t("shellAccountDataTitle")}
            desc={t("shellAccountDataDesc")}
          />
          <div className="space-y-2 px-4 py-3.5 text-xs text-ink-700">
            <div className="flex flex-wrap gap-x-3 gap-y-1">
              <span className="text-ink-500">{t("shellAccountDataRoot")}</span>
              <code className="font-mono text-[11px] text-ink-800">
                {profileInfo.data_dir}
              </code>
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
        </Panel>
      )}
    </div>
  );
}
