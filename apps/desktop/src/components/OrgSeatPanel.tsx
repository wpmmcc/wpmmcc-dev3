import { useCallback, useEffect, useState } from "react";
import { Building2, RefreshCw } from "lucide-react";
import type { CommandRequest_Deserialize } from "../bindings";
import { useI18n } from "../i18n";
import { dispatch } from "../services/bridge";
import { Panel, PanelHeader } from "../shell/primitives";
import { formatHumanErrorText } from "../utils/errorHumanizer";

const ORG_STORAGE_KEY = "wpmmcc.current_org_id";

export function readCurrentOrgId(): string {
  try {
    return window.localStorage.getItem(ORG_STORAGE_KEY)?.trim() ?? "";
  } catch {
    return "";
  }
}

export function writeCurrentOrgId(orgId: string) {
  try {
    if (!orgId.trim()) window.localStorage.removeItem(ORG_STORAGE_KEY);
    else window.localStorage.setItem(ORG_STORAGE_KEY, orgId.trim());
  } catch {
    // ignore
  }
}

interface OrgItem {
  org_id: string;
  slug?: string;
  name: string;
  my_role?: string;
  member_count?: number;
}

interface Props {
  refreshToken?: number;
}

/**
 * O02: Strictly read-only legacy website organization migration lookup.
 * Creating legacy cloud organizations and per-seat personal billing are retired;
 * new teams connect to independent org-server nodes via the Connect Org modal.
 */
export default function OrgSeatPanel({ refreshToken = 0 }: Props) {
  const { locale, t } = useI18n();
  const [orgs, setOrgs] = useState<OrgItem[]>([]);
  const [currentOrgId, setCurrentOrgId] = useState(readCurrentOrgId);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [unsupported, setUnsupported] = useState(false);

  const load = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const env = await dispatch(
        null,
        { command: "cloud_org_list" } as CommandRequest_Deserialize,
        null
      );
      if (!env.ok) {
        const msg = env.error?.message ?? "cloud.org.list failed";
        if (/unknown|unsupported|not\s*implemented|INVALID/i.test(msg)) {
          setUnsupported(true);
        } else {
          setError(formatHumanErrorText(env.error ?? msg, locale));
        }
        setOrgs([]);
        return;
      }
      setUnsupported(false);
      const data = env.data as { organizations?: OrgItem[] } | null;
      setOrgs(data?.organizations ?? []);
    } catch (e) {
      setError(formatHumanErrorText(e instanceof Error ? e.message : String(e), locale));
    } finally {
      setBusy(false);
    }
  }, [locale]);

  useEffect(() => {
    void load();
  }, [load, refreshToken]);

  const selectOrg = (id: string) => {
    setCurrentOrgId(id);
    writeCurrentOrgId(id);
  };

  return (
    <Panel data-testid="org-seat-panel">
      <PanelHeader
        title={
          <span className="inline-flex items-center gap-1.5">
            <Building2 className="h-3.5 w-3.5" />
            {t("orgSeatLegacyReadOnlyTitle")}
          </span>
        }
        desc={t("orgSeatLegacyReadOnlyDesc")}
      />
      <div className="space-y-3 px-4 py-3 text-xs text-ink-700">
        <p className="rounded-lg border border-ink-200 bg-ink-50/70 px-3 py-2 text-[11px] text-ink-600">
          {t("orgSeatLegacyNoCreateNote")}
        </p>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className="inline-flex items-center gap-1 rounded border border-ink-200 px-2 py-1 hover:bg-ink-50"
            disabled={busy}
            onClick={() => void load()}
          >
            <RefreshCw className={`h-3 w-3 ${busy ? "animate-spin" : ""}`} />
            {t("orgSeatRefresh")}
          </button>
          <span className="text-ink-500">
            {t("orgSeatCurrentLabel")}
            {currentOrgId || t("orgSeatNoneSelected")}
          </span>
        </div>
        {unsupported && <p className="text-amber-800">{t("orgSeatUnsupportedHint")}</p>}
        {error && !unsupported && <p className="text-rose-700">{error}</p>}
        {orgs.length > 0 && (
          <div className="flex flex-wrap gap-2">
            {orgs.map((o) => (
              <button
                key={o.org_id}
                type="button"
                onClick={() => selectOrg(o.org_id)}
                className={`rounded-lg border px-2.5 py-1.5 text-left ${
                  currentOrgId === o.org_id
                    ? "border-ink-900 bg-ink-900 text-white"
                    : "border-ink-200 hover:bg-ink-50"
                }`}
              >
                <div className="font-medium">{o.name}</div>
                <div className="text-[10px] opacity-80">
                  {o.org_id}
                  {o.my_role ? ` · ${o.my_role}` : ""}
                </div>
              </button>
            ))}
          </div>
        )}
      </div>
    </Panel>
  );
}
