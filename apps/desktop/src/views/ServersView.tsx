import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Container,
  Globe,
  KeyRound,
  Pencil,
  Plus,
  RefreshCw,
  Server,
  Shield,
  Trash2,
} from "lucide-react";
import RemoteDeployPanel from "../components/RemoteDeployPanel";
import { RiskConfirmModal } from "../components/RiskConfirmModal";
import {
  fetchFadeWorkspaces,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { useI18n } from "../i18n";
import {
  dispatch,
  isMirrorPreset,
  MIRROR_PRESET_I18N_KEYS,
  MIRROR_PRESET_OPTIONS,
  persistMirrorPreset,
  readMirrorPreset,
  subscribeMirrorPreset,
  writeMirrorPreset,
  type MirrorPreset,
} from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";
import { formatHumanErrorText } from "../utils/errorHumanizer";

export interface ServerProbeStagesDto {
  registered?: boolean;
  tcp_reachable?: boolean;
  ssh_authenticated?: boolean;
  engine_ready?: boolean;
  deployable?: boolean;
  via_org_bastion?: boolean;
  os_arch?: string | null;
  reason?: string | null;
  ssh_error?: string | null;
}

export interface ServerItem {
  server_id: string;
  name: string;
  host: string;
  port: number;
  ssh_user: string;
  auth_mode: string;
  credential_ref?: string | null;
  linked_target_id?: string | null;
  runtime_kind: string;
  workspace_dir: string;
  status: string;
  os_arch?: string | null;
  probe_stage?: string | null;
  probe_stages?: ServerProbeStagesDto | null;
  probe_note?: string | null;
  last_probed_at?: string | null;
}

export interface NormalizedProbeStages {
  registered: boolean;
  tcp_reachable: boolean;
  ssh_authenticated: boolean;
  engine_ready: boolean;
  deployable: boolean;
}

/**
 * U06: Compute honest 5-stage server probe state.
 * A plain TCP-reachable host MUST NEVER report `ssh_authenticated`, `engine_ready`, or `deployable`.
 */
export function resolveServerProbeStages(s: Pick<ServerItem, "status" | "probe_stage" | "probe_stages">): NormalizedProbeStages {
  if (s.probe_stages) {
    const tcp = s.probe_stages.tcp_reachable === true;
    const ssh = tcp && s.probe_stages.ssh_authenticated === true;
    const engine = ssh && s.probe_stages.engine_ready === true;
    const deployable = engine && s.probe_stages.deployable === true;
    return {
      registered: s.probe_stages.registered !== false,
      tcp_reachable: tcp,
      ssh_authenticated: ssh,
      engine_ready: engine,
      deployable,
    };
  }
  const st = (s.probe_stage || s.status || "").toLowerCase();
  if (st === "deployable" || st === "ready") {
    return { registered: true, tcp_reachable: true, ssh_authenticated: true, engine_ready: true, deployable: true };
  }
  if (st === "engine_ready") {
    return { registered: true, tcp_reachable: true, ssh_authenticated: true, engine_ready: true, deployable: false };
  }
  if (st === "ssh_authenticated") {
    return { registered: true, tcp_reachable: true, ssh_authenticated: true, engine_ready: false, deployable: false };
  }
  if (st === "tcp_reachable") {
    return { registered: true, tcp_reachable: true, ssh_authenticated: false, engine_ready: false, deployable: false };
  }
  return { registered: true, tcp_reachable: false, ssh_authenticated: false, engine_ready: false, deployable: false };
}

interface Props {
  projectDir?: string;
  refreshToken: number;
  activeWorkspace?: FadeWorkspaceDto | null;
  focusId?: string | null;
  onGoContainers?: () => void;
}

export default function ServersView({
  projectDir = "",
  refreshToken,
  activeWorkspace = null,
  focusId = null,
  onGoContainers,
}: Props) {
  const { t, lang } = useI18n();
  const [servers, setServers] = useState<ServerItem[]>([]);
  const [selectedServerId, setSelectedServerId] = useState<string | null>(focusId);
  const [editingServerId, setEditingServerId] = useState<string | null>(null);
  const [detectedWorkspace, setDetectedWorkspace] = useState<FadeWorkspaceDto | null>(null);
  const [mirrorPreset, setMirrorPreset] = useState<MirrorPreset>(() => readMirrorPreset());
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [probingServerId, setProbingServerId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [pendingDeleteServer, setPendingDeleteServer] = useState<ServerItem | null>(null);

  // U07: Clean empty form state with placeholders (zero fake sample defaults!)
  const [name, setName] = useState("");
  const [host, setHost] = useState("");
  const [port, setPort] = useState(22);
  const [sshUser, setSshUser] = useState("");
  const [authMode, setAuthMode] = useState("ssh_key");
  const [runtimeKind, setRuntimeKind] = useState("docker");
  const [credentialRef, setCredentialRef] = useState("");
  const [hostKeySha256, setHostKeySha256] = useState("");
  const [sshPassword, setSshPassword] = useState("");
  const [sshPrivkey, setSshPrivkey] = useState("");

  const effectiveWorkspace = activeWorkspace ?? detectedWorkspace;
  const isOrgWorkspace = effectiveWorkspace?.workspace_type === "organization";

  useEffect(() => {
    if (focusId) setSelectedServerId(focusId);
  }, [focusId]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onFocusObj = (ev: Event) => {
      const detail = (ev as CustomEvent<{ stableId?: string; view?: string }>).detail;
      if (detail?.stableId && (!detail.view || detail.view === "servers")) {
        setSelectedServerId(detail.stableId);
      }
    };
    window.addEventListener("wpmmcc:focus-workspace-object", onFocusObj);
    return () => window.removeEventListener("wpmmcc:focus-workspace-object", onFocusObj);
  }, []);

  useEffect(() => {
    return subscribeMirrorPreset(setMirrorPreset);
  }, []);

  useEffect(() => {
    if (activeWorkspace) return;
    void fetchFadeWorkspaces()
      .then((rep) => {
        const ws = rep?.workspaces.find((w) => w.workspace_id === rep.active_workspace_id) ?? null;
        if (ws) setDetectedWorkspace(ws);
      })
      .catch(() => {});
  }, [activeWorkspace, refreshToken]);

  const handleMirrorPresetChange = (nextRaw: string) => {
    if (!isMirrorPreset(nextRaw)) return;
    setMirrorPreset(nextRaw);
    writeMirrorPreset(nextRaw);
    void persistMirrorPreset(nextRaw);
  };

  const handleStartEditServer = (srv: ServerItem) => {
    setEditingServerId(srv.server_id);
    setSelectedServerId(srv.server_id);
    setName(srv.name);
    setHost(srv.host);
    setPort(srv.port || 22);
    setSshUser(srv.ssh_user || "root");
    setAuthMode(srv.auth_mode || "ssh_key");
    setRuntimeKind(srv.runtime_kind || "docker");
    setCredentialRef(srv.credential_ref ?? "");
    setHostKeySha256("");
    setSshPassword("");
    setSshPrivkey("");
    setErrorBanner(null);
    setNotice(null);
  };

  const handleCancelEditServer = () => {
    setEditingServerId(null);
    setName("");
    setHost("");
    setPort(22);
    setSshUser("");
    setAuthMode("ssh_key");
    setRuntimeKind("docker");
    setCredentialRef("");
    setHostKeySha256("");
    setSshPassword("");
    setSshPrivkey("");
  };

  const loadServers = useCallback(async () => {
    setLoading(true);
    try {
      const res = await dispatch(null, { command: "server_list" });
      if (res.ok && res.data && Array.isArray((res.data as Record<string, unknown>).servers)) {
        const list = (res.data as { servers: ServerItem[] }).servers;
        setServers(list);
        setSelectedServerId((prev) => (prev && list.some((s) => s.server_id === prev) ? prev : list[0]?.server_id ?? null));
      } else if (!res.ok) {
        setErrorBanner(formatHumanErrorText(res.error, lang));
      }
    } finally {
      setLoading(false);
    }
  }, [lang]);

  useEffect(() => {
    void loadServers();
  }, [loadServers, refreshToken]);

  const handleAddServer = async () => {
    if (!name.trim() || !host.trim()) {
      setErrorBanner(t("srvFormNameHostRequiredErr"));
      return;
    }
    setBusy(true);
    setNotice(null);
    setErrorBanner(null);
    try {
      const res = await dispatch(null, {
        command: "server_upsert",
        params: {
          server_id: editingServerId,
          name: name.trim(),
          host: host.trim(),
          port: Number(port) || 22,
          ssh_user: sshUser.trim() || "root",
          auth_mode: authMode,
          credential_ref: credentialRef.trim() || null,
          runtime_kind: runtimeKind,
          workspace_dir: null,
          host_key_sha256: hostKeySha256.trim() || null,
          ssh_password: sshPassword.trim() || null,
          ssh_privkey: sshPrivkey.trim() || null,
        },
      });
      if (!res.ok) {
        setErrorBanner(formatHumanErrorText(res.error, lang));
      } else {
        setNotice(
          sshPassword.trim() || sshPrivkey.trim()
            ? t("srvFormSavedWithCredsMsg")
            : t("srvFormSavedProbeHintMsg")
        );
        setEditingServerId(null);
        setName("");
        setHost("");
        setPort(22);
        setSshUser("");
        setCredentialRef("");
        setHostKeySha256("");
        setSshPassword("");
        setSshPrivkey("");
        await loadServers();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleProbe = async (serverId: string) => {
    setProbingServerId(serverId);
    setNotice(null);
    setErrorBanner(null);
    try {
      const res = await dispatch(null, { command: "server_probe", params: { server_id: serverId } });
      if (!res.ok) {
        setErrorBanner(formatHumanErrorText(res.error, lang));
        return;
      }
      const probed = (res.data as { server?: ServerItem } | null)?.server;
      if (probed) {
        const stages = resolveServerProbeStages(probed);
        if (stages.deployable) {
          setNotice(
            t("srvProbeDeployableMsg", {
              name: probed.name,
              arch: probed.os_arch ?? t("srvProbeVerifiedFallback"),
            })
          );
        } else if (stages.ssh_authenticated) {
          setNotice(
            t("srvProbeSshOnlyMsg", {
              name: probed.name,
              note: probed.probe_note ?? "",
            })
          );
        } else if (stages.tcp_reachable) {
          setErrorBanner(
            t("srvProbeTcpOnlyErr", {
              name: probed.name,
              note: probed.probe_note ?? "",
            })
          );
        } else {
          setErrorBanner(
            t("srvProbeUnreachableErr", {
              name: probed.name,
              note: probed.probe_note ?? "",
            })
          );
        }
      }
      await loadServers();
    } finally {
      setProbingServerId(null);
    }
  };

  const handleRemove = async (serverId: string) => {
    setBusy(true);
    setErrorBanner(null);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "server_remove",
        params: { server_id: serverId, force: false },
      });
      if (!res.ok) {
        setErrorBanner(formatHumanErrorText(res.error, lang));
      } else {
        setNotice(t("srvRemovedMsg", { id: serverId }));
        await loadServers();
      }
    } finally {
      setBusy(false);
    }
  };

  const selectedServer = servers.find((s) => s.server_id === selectedServerId) ?? null;

  return (
    <div className="mx-auto max-w-6xl space-y-4" data-testid="servers-workbench">
      <TipBanner id="servers">{t("tipServers")}</TipBanner>

      <Panel>
        <PanelHeader
          title={t("v2ServersTitle")}
          desc={t("v2ServersDesc")}
          action={
            <div className="flex flex-wrap items-center gap-2">
              <label className="inline-flex items-center gap-1.5 rounded-lg border border-ink-200 bg-ink-50/70 px-2.5 py-1 text-xs text-ink-700">
                <Globe className="h-3.5 w-3.5 text-accent" />
                <span className="text-[11px] font-medium">{t("srvMirrorPresetLabel")}:</span>
                <select
                  data-testid="servers-mirror-preset-select"
                  value={mirrorPreset}
                  onChange={(e) => handleMirrorPresetChange(e.target.value)}
                  className="rounded border border-ink-200 bg-white px-2 py-0.5 text-xs font-medium text-ink-900"
                >
                  {MIRROR_PRESET_OPTIONS.map((opt) => {
                    const keyEntry = MIRROR_PRESET_I18N_KEYS.find((k) => k.value === opt);
                    return (
                      <option key={opt} value={opt}>
                        {keyEntry ? t(keyEntry.key) : opt}
                      </option>
                    );
                  })}
                </select>
              </label>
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
              data-testid="server-name-input"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t("srvNamePlaceholder")}
              className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
            />
          </Field>
          <Field label={t("v2ServerHostLabel")}>
            <input
              type="text"
              data-testid="server-host-input"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder={t("srvHostPlaceholder")}
              className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
            />
          </Field>
          <Field label={t("v2ServerPortLabel")}>
            <input
              type="number"
              data-testid="server-port-input"
              value={port}
              onChange={(e) => setPort(Number(e.target.value) || 22)}
              placeholder="22"
              className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
            />
          </Field>
          <Field label={t("v2ServerUserLabel")}>
            <input
              type="text"
              data-testid="server-user-input"
              value={sshUser}
              onChange={(e) => setSshUser(e.target.value)}
              placeholder={t("srvUserPlaceholder")}
              className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
            />
          </Field>
          <Field label={t("v2ServerAuthModeLabel")}>
            <select
              data-testid="server-auth-mode-select"
              value={authMode}
              onChange={(e) => setAuthMode(e.target.value)}
              className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
            >
              <option value="ssh_key">SSH Key</option>
              <option value="ssh_agent">SSH Agent</option>
              <option value="vault_secret">Keyring / Vault</option>
              {(isOrgWorkspace || authMode === "org_bastion") && (
                <option value="org_bastion">{t("srvAuthModeOrgBastion")}</option>
              )}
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

          {/* U07: Unified SSH Credential & Host-Key SHA-256 Attachment */}
          <Field label={t("srvHostKeyLabel")}>
            <input
              type="text"
              data-testid="server-host-key-input"
              value={hostKeySha256}
              onChange={(e) => setHostKeySha256(e.target.value)}
              placeholder="SHA256:..."
              className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
            />
          </Field>
          <Field label={t("srvCredRefLabel")}>
            <input
              type="text"
              data-testid="server-credential-ref-input"
              value={credentialRef}
              onChange={(e) => setCredentialRef(e.target.value)}
              placeholder="keyring:target-id"
              className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
            />
          </Field>
          <Field label={t("srvSshPasswordLabel")}>
            <input
              type="password"
              data-testid="server-ssh-password-input"
              autoComplete="new-password"
              value={sshPassword}
              onChange={(e) => setSshPassword(e.target.value)}
              placeholder="••••••••"
              className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
            />
          </Field>
          <div className="md:col-span-3">
            <Field label={t("srvSshPrivkeyLabel")}>
              <textarea
                rows={2}
                data-testid="server-ssh-privkey-input"
                value={sshPrivkey}
                onChange={(e) => setSshPrivkey(e.target.value)}
                placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-[11px]"
              />
            </Field>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-100 px-4 py-3">
          <div className="flex flex-wrap items-center gap-2 text-[11px] text-ink-500">
            <KeyRound className="h-3.5 w-3.5 text-emerald-600" />
            <span>{t("srvUnifiedTargetHint")}</span>
            {editingServerId && (
              <Badge tone="warn">
                {t("srvEditingBanner", {
                  name: name || editingServerId,
                  id: editingServerId,
                })}
              </Badge>
            )}
          </div>
          <div className="flex items-center gap-2">
            {editingServerId && (
              <Button
                size="sm"
                variant="secondary"
                data-testid="server-cancel-edit-btn"
                disabled={busy}
                onClick={handleCancelEditServer}
              >
                <span>{t("srvCancelEditBtn")}</span>
              </Button>
            )}
            <Button
              size="sm"
              data-testid="server-add-submit-btn"
              disabled={busy || !name.trim() || !host.trim()}
              onClick={() => void handleAddServer()}
            >
              {editingServerId ? (
                <Pencil className="h-3.5 w-3.5" />
              ) : (
                <Plus className="h-3.5 w-3.5" />
              )}
              <span>{editingServerId ? t("srvSaveEditBtn") : t("v2AddServerBtn")}</span>
            </Button>
          </div>
        </div>

        {errorBanner && (
          <div
            data-testid="servers-error-banner"
            role="alert"
            className="mx-4 mb-4 flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-900"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
            <span>{errorBanner}</span>
          </div>
        )}
        {notice && (
          <div
            data-testid="servers-notice-banner"
            className="mx-4 mb-4 flex items-start gap-2 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900"
          >
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
            <span>{notice}</span>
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
            servers.map((s) => {
              const stages = resolveServerProbeStages(s);
              const isSelected = selectedServerId === s.server_id;
              const isProbing = probingServerId === s.server_id;
              const verifiedOsArch = stages.ssh_authenticated && s.os_arch ? s.os_arch : null;
              const statusSummary = stages.deployable
                ? { label: t("srvStageDeployable"), tone: "good" as const }
                : stages.engine_ready
                  ? { label: t("srvStageEngineReady"), tone: "good" as const }
                  : stages.ssh_authenticated
                    ? { label: t("srvStageSshAuthNoEngine"), tone: "warn" as const }
                    : stages.tcp_reachable
                      ? { label: t("srvStageTcpOnlyNotDeployable"), tone: "warn" as const }
                      : s.status === "unreachable"
                        ? { label: t("srvStageUnreachable"), tone: "danger" as const }
                        : { label: t("srvStageRegisteredUnprobed"), tone: "neutral" as const };
              const stagePills = [
                { key: "registered", ok: stages.registered, label: t("srvStagePillRegistered") },
                { key: "tcp_reachable", ok: stages.tcp_reachable, label: t("srvStagePillTcp") },
                { key: "ssh_authenticated", ok: stages.ssh_authenticated, label: t("srvStagePillSsh") },
                { key: "engine_ready", ok: stages.engine_ready, label: t("srvStageEngineReady") },
                { key: "deployable", ok: stages.deployable, label: t("srvStageDeployable") },
              ];
              return (
                <div
                  key={s.server_id}
                  data-testid={`server-row-${s.server_id}`}
                  onClick={() => setSelectedServerId(s.server_id)}
                  className={`flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs transition ${
                    isSelected ? "bg-accent-soft/30" : "hover:bg-ink-50/50"
                  }`}
                >
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <Server className="h-4 w-4 text-accent" />
                      <span className="font-semibold text-ink-900">{s.name}</span>
                      <Badge tone={statusSummary.tone}>{statusSummary.label}</Badge>
                      <Badge tone="neutral">{s.runtime_kind}</Badge>
                      {(s.auth_mode === "org_bastion" || s.probe_stages?.via_org_bastion) && (
                        <span data-testid={`server-org-bastion-badge-${s.server_id}`}>
                          <Badge tone="warn">{t("srvOrgBastionBadge")}</Badge>
                        </span>
                      )}
                      {verifiedOsArch && <Badge tone="accent">{verifiedOsArch}</Badge>}
                      {s.linked_target_id && (
                        <Badge tone="good">{`linked:${s.linked_target_id}`}</Badge>
                      )}
                    </div>

                    {/* U06: Explicit 5-Stage Probe Chain */}
                    <div
                      data-testid={`server-probe-stages-${s.server_id}`}
                      className="flex flex-wrap items-center gap-1 text-[10px]"
                    >
                      {stagePills.map((pill, idx) => (
                        <span key={pill.key} className="inline-flex items-center gap-1">
                          <span
                            data-stage={pill.key}
                            data-stage-passed={pill.ok ? "true" : "false"}
                            className={`rounded-full border px-2 py-0.5 font-medium ${
                              pill.ok
                                ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                                : "border-ink-200 bg-ink-50 text-ink-400"
                            }`}
                          >
                            {pill.label}
                          </span>
                          {idx < stagePills.length - 1 && (
                            <span className="text-ink-300">→</span>
                          )}
                        </span>
                      ))}
                    </div>

                    <div className="font-mono text-[11px] text-ink-500">
                      {`${s.ssh_user}@${s.host}:${s.port} · ${s.workspace_dir}`}
                      {s.last_probed_at ? ` · ${t("srvLastProbedLabel")}: ${s.last_probed_at}` : ""}
                    </div>
                    {s.probe_note && (
                      <div className="text-[11px] text-ink-600">{s.probe_note}</div>
                    )}
                  </div>

                  <div
                    className="flex items-center gap-1.5"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <Button
                      size="sm"
                      variant="secondary"
                      data-testid={`server-edit-btn-${s.server_id}`}
                      disabled={busy || isProbing}
                      onClick={() => handleStartEditServer(s)}
                    >
                      <Pencil className="h-3.5 w-3.5" />
                      <span>{t("srvEditBtn")}</span>
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      data-testid={`server-probe-btn-${s.server_id}`}
                      disabled={busy || isProbing}
                      onClick={() => void handleProbe(s.server_id)}
                    >
                      <Activity className={`h-3.5 w-3.5 ${isProbing ? "animate-pulse" : ""}`} />
                      <span>{isProbing ? t("srvProbingBtn") : t("v2ProbeServerBtn")}</span>
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      data-testid={`server-remove-btn-${s.server_id}`}
                      disabled={busy || isProbing}
                      onClick={() => setPendingDeleteServer(s)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </Panel>

      {/* U07: Collapse lower RemoteDeployPanel into optional advanced section */}
      <Panel>
        <details data-testid="servers-advanced-deploy-details" className="group">
          <summary className="flex cursor-pointer list-none flex-wrap items-center justify-between gap-2 px-4 py-3.5 text-xs font-semibold text-ink-900 hover:bg-ink-50/70">
            <span className="inline-flex items-center gap-1.5">
              <Shield className="h-4 w-4 text-accent" />
              <span>
                {selectedServer
                  ? t("srvAdvancedDeploySelectedTitle", { name: selectedServer.name })
                  : t("srvAdvancedDeployOptionalTitle")}
              </span>
            </span>
            <span className="text-[11px] font-normal text-ink-500">
              {t("srvAdvancedToggleHint")}
            </span>
          </summary>
          <div className="border-t border-ink-100 p-4">
            <RemoteDeployPanel projectDir={projectDir} refreshToken={refreshToken} />
          </div>
        </details>
      </Panel>

      <RiskConfirmModal
        open={pendingDeleteServer !== null}
        risk="high"
        title={t("srvRemoveConfirmTitle")}
        summary={t("srvRemoveConfirmSummary", { name: pendingDeleteServer?.name ?? "" })}
        impacts={[
          { label: t("srvRemoveImpactIdLabel"), value: pendingDeleteServer?.server_id ?? "-" },
          {
            label: t("srvRemoveImpactHostLabel"),
            value: pendingDeleteServer ? `${pendingDeleteServer.ssh_user}@${pendingDeleteServer.host}:${pendingDeleteServer.port}` : "-",
          },
          {
            label: t("srvRemoveImpactRemoteLabel"),
            value: t("srvRemoveImpactRemoteVal"),
          },
        ]}
        confirmLabel={t("srvRemoveConfirmBtn")}
        cancelLabel={t("cancelBtn")}
        busy={busy}
        onCancel={() => setPendingDeleteServer(null)}
        onConfirm={async () => {
          const target = pendingDeleteServer;
          setPendingDeleteServer(null);
          if (target) await handleRemove(target.server_id);
        }}
      />
    </div>
  );
}
