import { useCallback, useEffect, useState } from "react";
import { Globe, Link2Off, RefreshCw, ShieldCheck, X } from "lucide-react";
import { useI18n } from "../i18n";
import { dispatch } from "../services/bridge";
import { Badge, Button, Field } from "../shell/primitives";
import { formatHumanErrorText } from "../utils/errorHumanizer";

export interface TunnelDrawerRouteItem {
  route_id: string;
  workspace_id?: string;
  project_id?: string | null;
  container_id?: string | null;
  tunnel_domain?: string;
  public_hostname?: string;
  local_target_url: string;
  tunnel_mode?: string;
  target_host_id?: string;
  remote_bind_port?: number | null;
  status: string;
}

interface ServerOptionItem {
  server_id: string;
  name: string;
  host: string;
}

export interface ExternalTunnelDrawerProps {
  open: boolean;
  workspaceId: string;
  resourceName: string;
  containerId?: string | null;
  projectId?: string | null;
  defaultLocalPort?: number | null;
  defaultLocalUrl?: string | null;
  defaultDomain?: string | null;
  onClose: () => void;
  onChanged?: () => void;
}

function isValidHostname(raw: string): boolean {
  const clean = raw.trim().toLowerCase();
  if (!clean || clean.length > 253 || !clean.includes(".")) return false;
  return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
    clean
  );
}

export default function ExternalTunnelDrawer({
  open,
  workspaceId,
  resourceName,
  containerId = null,
  projectId = null,
  defaultLocalPort = null,
  defaultLocalUrl = null,
  defaultDomain = null,
  onClose,
  onChanged,
}: ExternalTunnelDrawerProps) {
  const { t, lang } = useI18n();
  const initialPort = defaultLocalPort && defaultLocalPort > 0 ? defaultLocalPort : 8080;
  const [tunnelMode, setTunnelMode] = useState<"cf_tunnel" | "ssh_reverse_caddy">("cf_tunnel");
  const [targetHostId, setTargetHostId] = useState("local");
  const [publicHostname, setPublicHostname] = useState(() => defaultDomain?.trim() || "");
  const [localTargetUrl, setLocalTargetUrl] = useState(
    () => defaultLocalUrl?.trim() || `http://127.0.0.1:${initialPort}`
  );
  const [remoteBindPort, setRemoteBindPort] = useState(() => String(initialPort));
  const [enableHttps, setEnableHttps] = useState(true);
  const [servers, setServers] = useState<ServerOptionItem[]>([]);
  const [routes, setRoutes] = useState<TunnelDrawerRouteItem[]>([]);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadDrawerData = useCallback(async () => {
    const [srvRes, rtRes] = await Promise.all([
      dispatch(null, { command: "server_list" }).catch(() => null),
      dispatch(null, { command: "tunnel_route_list" }).catch(() => null),
    ]);
    if (srvRes?.ok && srvRes.data && typeof srvRes.data === "object") {
      const list = (srvRes.data as { servers?: ServerOptionItem[] }).servers;
      if (Array.isArray(list)) {
        setServers(list);
      }
    }
    if (rtRes?.ok && rtRes.data && typeof rtRes.data === "object") {
      const dataObj = rtRes.data as {
        routes_2d?: TunnelDrawerRouteItem[];
        routes?: TunnelDrawerRouteItem[];
      };
      const raw = Array.isArray(dataObj.routes_2d)
        ? dataObj.routes_2d
        : Array.isArray(dataObj.routes)
          ? dataObj.routes
          : [];
      setRoutes(raw);
    }
  }, []);

  useEffect(() => {
    if (!open) return;
    const port = defaultLocalPort && defaultLocalPort > 0 ? defaultLocalPort : 8080;
    setLocalTargetUrl(defaultLocalUrl?.trim() || `http://127.0.0.1:${port}`);
    setRemoteBindPort(String(port));
    setPublicHostname(defaultDomain?.trim() || "");
    setNotice(null);
    setErrorMsg(null);
    void loadDrawerData();
  }, [open, defaultLocalPort, defaultLocalUrl, defaultDomain, loadDrawerData]);

  if (!open) return null;

  const matchingRoutes = routes.filter((r) => {
    if (containerId && r.container_id === containerId) return true;
    if (localTargetUrl.trim() && r.local_target_url === localTargetUrl.trim()) return true;
    if (!containerId && projectId && r.project_id === projectId) return true;
    return false;
  });

  const handleBind = async () => {
    const cleanDomain = publicHostname.trim().toLowerCase();
    if (!isValidHostname(cleanDomain)) {
      setErrorMsg(t("tunnelInvalidDomainErr"));
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    setNotice(null);
    try {
      const parsedPort = Number.parseInt(remoteBindPort.trim(), 10);
      const effectiveHost =
        tunnelMode === "ssh_reverse_caddy"
          ? targetHostId.trim() || servers[0]?.server_id || "local"
          : "local";
      const res = await dispatch(null, {
        command: "tunnel_reverse_bind",
        params: {
          req: {
            workspace_id: workspaceId,
            target_host_id: effectiveHost,
            tunnel_domain: cleanDomain,
            local_target_url: localTargetUrl.trim(),
            remote_bind_port:
              tunnelMode === "ssh_reverse_caddy" && Number.isFinite(parsedPort) && parsedPort > 0
                ? parsedPort
                : null,
            container_id: containerId || null,
            project_id: projectId || null,
            tunnel_mode: tunnelMode,
            enable_https: enableHttps,
            enabled: true,
          },
        },
      });
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
        return;
      }
      setNotice(t("tunnelBindOk", { domain: cleanDomain }));
      await loadDrawerData();
      onChanged?.();
    } finally {
      setBusy(false);
    }
  };

  const handleUnbind = async (routeId: string) => {
    setBusy(true);
    setErrorMsg(null);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "tunnel_reverse_unbind",
        params: {
          workspace_id: workspaceId,
          route_id: routeId,
        },
      });
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
        return;
      }
      setNotice(t("extTunnelUnboundOkMsg", { id: routeId }));
      setRoutes((prev) => prev.filter((r) => r.route_id !== routeId));
      await loadDrawerData();
      onChanged?.();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      data-testid="external-tunnel-drawer"
      role="dialog"
      aria-modal="true"
      className="fixed inset-0 z-50 flex items-center justify-end bg-ink-950/50 backdrop-blur-[1px]"
    >
      <div className="flex h-full w-full max-w-lg flex-col overflow-hidden border-l border-ink-200 bg-white shadow-2xl">
        <div className="flex items-start justify-between gap-2 border-b border-ink-100 px-5 py-4">
          <div className="space-y-0.5">
            <h3 className="text-sm font-bold text-ink-900">
              {t("extTunnelDrawerTitle", { name: resourceName })}
            </h3>
            <p className="text-xs text-ink-500">{t("extTunnelDrawerDesc")}</p>
            {containerId && (
              <div className="font-mono text-[11px] text-ink-500">
                {`container_id=${containerId}`}
              </div>
            )}
          </div>
          <button
            type="button"
            aria-label={t("close")}
            onClick={onClose}
            className="rounded-lg p-1 text-ink-400 hover:bg-ink-100 hover:text-ink-700"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-5 text-xs">
          <div className="grid gap-3 md:grid-cols-2">
            <Field label={t("tunnelModeLabel")}>
              <select
                data-testid="ext-tunnel-mode-select"
                value={tunnelMode}
                onChange={(e) => {
                  const next =
                    e.target.value === "ssh_reverse_caddy" ? "ssh_reverse_caddy" : "cf_tunnel";
                  setTunnelMode(next);
                  if (next === "ssh_reverse_caddy" && targetHostId === "local" && servers[0]) {
                    setTargetHostId(servers[0].server_id);
                  }
                }}
                className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
              >
                <option value="cf_tunnel">{t("tunnelModeCf")}</option>
                <option value="ssh_reverse_caddy">{t("tunnelModeSshCaddy")}</option>
              </select>
            </Field>

            <Field label={t("tunnelHostLabel")}>
              <select
                data-testid="ext-tunnel-server-select"
                value={targetHostId}
                onChange={(e) => setTargetHostId(e.target.value)}
                className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
              >
                <option value="local">local</option>
                {servers.map((s) => (
                  <option key={s.server_id} value={s.server_id}>
                    {`${s.name} (${s.host})`}
                  </option>
                ))}
              </select>
            </Field>

            <div className="md:col-span-2">
              <Field label={t("tunnelDomainLabel")}>
                <input
                  type="text"
                  data-testid="ext-tunnel-domain-input"
                  value={publicHostname}
                  onChange={(e) => setPublicHostname(e.target.value)}
                  placeholder={t("tunnelDomainPlaceholder")}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
            </div>

            <Field label={t("tunnelLocalTargetLabel")}>
              <input
                type="text"
                data-testid="ext-tunnel-local-url-input"
                value={localTargetUrl}
                onChange={(e) => setLocalTargetUrl(e.target.value)}
                className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
              />
            </Field>

            {tunnelMode === "ssh_reverse_caddy" && (
              <Field label={t("tunnelRemotePortLabel")}>
                <input
                  type="text"
                  data-testid="ext-tunnel-remote-port-input"
                  value={remoteBindPort}
                  onChange={(e) => setRemoteBindPort(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
            )}

            <div className="md:col-span-2">
              <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-ink-200 bg-ink-50/70 px-3 py-2">
                <input
                  type="checkbox"
                  data-testid="ext-tunnel-https-checkbox"
                  checked={enableHttps}
                  onChange={(e) => setEnableHttps(e.target.checked)}
                />
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
                <span className="font-medium text-ink-900">{t("tunnelEnableHttpsLabel")}</span>
              </label>
            </div>
          </div>

          <div className="flex justify-end">
            <Button
              size="sm"
              data-testid="ext-tunnel-bind-submit-btn"
              disabled={busy}
              onClick={() => void handleBind()}
            >
              <Globe className="h-3.5 w-3.5" />
              <span>{t("extTunnelBindNowBtn")}</span>
            </Button>
          </div>

          {errorMsg && (
            <div
              data-testid="ext-tunnel-error"
              className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-rose-900"
            >
              {errorMsg}
            </div>
          )}

          {notice && (
            <div
              data-testid="ext-tunnel-notice"
              className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-emerald-900"
            >
              {notice}
            </div>
          )}

          <div className="space-y-2 border-t border-ink-100 pt-3">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-ink-900">{t("extTunnelBoundRoutesTitle")}</span>
              <Button
                size="sm"
                variant="ghost"
                disabled={busy}
                onClick={() => void loadDrawerData()}
              >
                <RefreshCw className="h-3 w-3" />
              </Button>
            </div>

            {matchingRoutes.length === 0 ? (
              <div className="rounded-xl border border-ink-100 bg-ink-50/50 px-3 py-3 text-ink-500">
                {t("extTunnelNoBoundRoutes")}
              </div>
            ) : (
              <div className="divide-y divide-ink-100 rounded-xl border border-ink-200">
                {matchingRoutes.map((route) => {
                  const domain = route.tunnel_domain || route.public_hostname || "";
                  return (
                    <div
                      key={route.route_id}
                      data-testid={`ext-tunnel-route-${route.route_id}`}
                      className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono font-semibold text-ink-900">
                            {`https://${domain}`}
                          </span>
                          <Badge tone={route.status === "active" ? "good" : "warn"}>
                            {route.status}
                          </Badge>
                          {route.tunnel_mode && (
                            <Badge tone="neutral">{route.tunnel_mode}</Badge>
                          )}
                        </div>
                        <div className="font-mono text-[11px] text-ink-500">
                          {`-> ${route.local_target_url} (${route.target_host_id || "local"})`}
                        </div>
                      </div>
                      <Button
                        size="sm"
                        variant="danger"
                        data-testid={`ext-tunnel-unbind-btn-${route.route_id}`}
                        disabled={busy}
                        onClick={() => void handleUnbind(route.route_id)}
                      >
                        <Link2Off className="h-3 w-3" />
                        <span>{t("extTunnelUnbindBtn")}</span>
                      </Button>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
