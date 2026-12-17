import { useCallback, useEffect, useState } from "react";
import { Activity, Container, Plus, RefreshCw, Server, Shield, Trash2 } from "lucide-react";
import RemoteDeployPanel from "../components/RemoteDeployPanel";
import { useI18n } from "../i18n";
import { dispatch } from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";

interface ServerItem {
  server_id: string;
  name: string;
  host: string;
  port: number;
  ssh_user: string;
  auth_mode: string;
  runtime_kind: string;
  workspace_dir: string;
  status: string;
  probe_note?: string | null;
  last_probed_at?: string | null;
}

interface Props {
  projectDir?: string;
  refreshToken: number;
  onGoContainers?: () => void;
}

export default function ServersView({
  projectDir = "",
  refreshToken,
  onGoContainers,
}: Props) {
  const { t } = useI18n();
  const [servers, setServers] = useState<ServerItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [showDriver, setShowDriver] = useState(true);

  const [name, setName] = useState("SG-Container-Node-01");
  const [host, setHost] = useState("127.0.0.1");
  const [port, setPort] = useState(22);
  const [sshUser, setSshUser] = useState("ubuntu");
  const [authMode, setAuthMode] = useState("ssh_key");
  const [runtimeKind, setRuntimeKind] = useState("docker");

  const loadServers = useCallback(async () => {
    setLoading(true);
    try {
      const res = await dispatch(null, { command: "server_list" });
      if (res.ok && res.data && Array.isArray((res.data as Record<string, unknown>).servers)) {
        setServers((res.data as { servers: ServerItem[] }).servers);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadServers();
  }, [loadServers, refreshToken]);

  const handleAddServer = async () => {
    if (!name.trim() || !host.trim()) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "server_upsert",
        params: {
          server_id: null,
          name: name.trim(),
          host: host.trim(),
          port: Number(port) || 22,
          ssh_user: sshUser.trim() || "root",
          auth_mode: authMode,
          credential_ref: null,
          runtime_kind: runtimeKind,
          workspace_dir: null,
        },
      });
      if (!res.ok) {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else {
        setNotice(t("v2ServerSavedMsg"));
        await loadServers();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleProbe = async (serverId: string) => {
    setBusy(true);
    try {
      await dispatch(null, { command: "server_probe", params: { server_id: serverId } });
      await loadServers();
    } finally {
      setBusy(false);
    }
  };

  const handleRemove = async (serverId: string) => {
    setBusy(true);
    try {
      const res = await dispatch(null, {
        command: "server_remove",
        params: { server_id: serverId, force: false },
      });
      if (!res.ok) {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else {
        await loadServers();
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="mx-auto max-w-6xl space-y-4" data-testid="servers-workbench">
      <TipBanner id="servers">{t("tipServers")}</TipBanner>

      <Panel>
        <PanelHeader
          title={t("v2ServersTitle")}
          desc={t("v2ServersDesc")}
          action={
            <div className="flex items-center gap-2">
              {onGoContainers && (
                <Button size="sm" variant="secondary" onClick={onGoContainers}>
                  <Container className="h-3.5 w-3.5" />
                  <span>{t("v2GoContainersBtn")}</span>
                </Button>
              )}
              <Button
                size="sm"
                variant="secondary"
                disabled={loading}
                onClick={() => void loadServers()}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
                <span>{t("v2RefreshBtn")}</span>
              </Button>
            </div>
          }
        />
        <div className="grid gap-3 px-4 py-4 md:grid-cols-3">
          <Field label={t("v2ServerNameLabel")}>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
            />
          </Field>
          <Field label={t("v2ServerHostLabel")}>
            <input
              type="text"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
            />
          </Field>
          <Field label={t("v2ServerPortLabel")}>
            <input
              type="number"
              value={port}
              onChange={(e) => setPort(Number(e.target.value) || 22)}
              className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
            />
          </Field>
          <Field label={t("v2ServerUserLabel")}>
            <input
              type="text"
              value={sshUser}
              onChange={(e) => setSshUser(e.target.value)}
              className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
            />
          </Field>
          <Field label={t("v2ServerAuthModeLabel")}>
            <select
              value={authMode}
              onChange={(e) => setAuthMode(e.target.value)}
              className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
            >
              <option value="ssh_key">SSH Key</option>
              <option value="ssh_agent">SSH Agent</option>
              <option value="vault_secret">Keyring / Vault</option>
            </select>
          </Field>
          <Field label={t("v2ServerRuntimeLabel")}>
            <select
              value={runtimeKind}
              onChange={(e) => setRuntimeKind(e.target.value)}
              className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
            >
              <option value="docker">Docker Engine</option>
              <option value="podman_rootless">Rootless Podman</option>
              <option value="auto">Auto Detect</option>
            </select>
          </Field>
        </div>

        <div className="flex justify-end border-t border-ink-100 px-4 py-3">
          <Button size="sm" disabled={busy} onClick={() => void handleAddServer()}>
            <Plus className="h-3.5 w-3.5" />
            <span>{t("v2AddServerBtn")}</span>
          </Button>
        </div>

        {notice && (
          <div className="mx-4 mb-4 rounded-lg border border-ink-200 bg-ink-50 px-3 py-2 text-xs text-ink-800">
            {notice}
          </div>
        )}
      </Panel>

      <Panel>
        <PanelHeader
          title={t("v2ServerListTitle")}
          desc={t("v2ServerListDesc", { count: servers.length })}
        />
        <div className="divide-y divide-ink-100">
          {servers.length === 0 ? (
            <div className="px-4 py-6 text-center text-xs text-ink-500">
              {t("v2ServerEmptyHint")}
            </div>
          ) : (
            servers.map((s) => (
              <div
                key={s.server_id}
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <Server className="h-4 w-4 text-accent" />
                    <span className="font-semibold text-ink-900">{s.name}</span>
                    <Badge
                      tone={
                        s.status === "ready"
                          ? "good"
                          : s.status === "unreachable"
                            ? "warn"
                            : "neutral"
                      }
                    >
                      {s.status}
                    </Badge>
                    <Badge tone="neutral">{s.runtime_kind}</Badge>
                  </div>
                  <div className="font-mono text-[11px] text-ink-500">
                    {`${s.ssh_user}@${s.host}:${s.port} · ${s.workspace_dir}`}
                  </div>
                  {s.probe_note && (
                    <div className="text-[11px] text-ink-600">{s.probe_note}</div>
                  )}
                </div>

                <div className="flex items-center gap-1.5">
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={busy}
                    onClick={() => void handleProbe(s.server_id)}
                  >
                    <Activity className="h-3.5 w-3.5" />
                    <span>{t("v2ProbeServerBtn")}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={busy}
                    onClick={() => void handleRemove(s.server_id)}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>
            ))
          )}
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title={
            <span className="inline-flex items-center gap-1.5">
              <Shield className="h-3.5 w-3.5 text-accent" />
              {t("v2ServersDriverPanelTitle")}
            </span>
          }
          desc={t("serversWorkbenchIntro")}
          action={
            <Button
              size="sm"
              variant="secondary"
              onClick={() => setShowDriver((v) => !v)}
            >
              <span>
                {showDriver ? t("v2ServersDriverToggleHide") : t("v2ServersDriverToggleShow")}
              </span>
            </Button>
          }
        />
        {showDriver && (
          <div className="p-4">
            <RemoteDeployPanel projectDir={projectDir} refreshToken={refreshToken} />
          </div>
        )}
      </Panel>
    </div>
  );
}
