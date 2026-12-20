import { type ChangeEvent, useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  PackageCheck,
  PlusCircle,
  RefreshCw,
  Rocket,
  RotateCcw,
  ShieldCheck,
  UploadCloud,
} from "lucide-react";
import {
  adminCreateRelease,
  adminGetReleaseStats,
  adminListReleases,
  adminPromoteReleaseChannel,
  adminRevokeReleaseChannel,
  adminUploadReleaseArtifact,
  adminVerifyReleaseArtifact,
  formatBytes,
  type AdminChannelRevisionRow,
  type AdminCredentials,
  type AdminReleaseDailyStatsRow,
  type AdminReleaseStatsTotals,
  type AdminSoftwareArtifactRow,
  type AdminSoftwareReleaseRow,
} from "../api";

export interface ReleaseGovernanceCapabilities {
  canBuild: boolean;
  canVerify: boolean;
  canPublish: boolean;
  canViewStats: boolean;
}

export function getReleaseGovernanceCapabilities(
  role: string | null | undefined
): ReleaseGovernanceCapabilities {
  const normalized = (role || "").trim().toLowerCase();
  if (normalized === "super_admin") {
    return {
      canBuild: true,
      canVerify: true,
      canPublish: true,
      canViewStats: true,
    };
  }
  if (normalized === "release_builder") {
    return {
      canBuild: true,
      canVerify: false,
      canPublish: false,
      canViewStats: true,
    };
  }
  if (normalized === "release_verifier") {
    return {
      canBuild: false,
      canVerify: true,
      canPublish: false,
      canViewStats: true,
    };
  }
  if (normalized === "release_publisher") {
    return {
      canBuild: false,
      canVerify: false,
      canPublish: true,
      canViewStats: true,
    };
  }
  return {
    canBuild: false,
    canVerify: false,
    canPublish: false,
    canViewStats: false,
  };
}

const RELEASE_TARGETS = [
  "darwin-arm64",
  "darwin-x64",
  "win-x64",
  "win-arm64",
  "linux-x64",
  "linux-arm64",
] as const;

const RELEASE_CHANNELS = ["stable", "preview", "beta", "lts"] as const;

interface Props {
  apiBase: string;
  adminAuth: AdminCredentials | string;
  adminRole: string | null;
  onNotify: (message: string, tone?: "success" | "error" | "info") => void;
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export default function AdminReleaseManager({
  apiBase,
  adminAuth,
  adminRole,
  onNotify,
}: Props) {
  const relCaps = getReleaseGovernanceCapabilities(adminRole);

  const [releases, setReleases] = useState<AdminSoftwareReleaseRow[]>([]);
  const [artifacts, setArtifacts] = useState<AdminSoftwareArtifactRow[]>([]);
  const [revisions, setRevisions] = useState<AdminChannelRevisionRow[]>([]);
  const [statsTotals, setStatsTotals] = useState<AdminReleaseStatsTotals | null>(null);
  const [statsRows, setStatsRows] = useState<AdminReleaseDailyStatsRow[]>([]);
  const [loading, setLoading] = useState(false);

  // 1. Builder: Create Release Draft
  const [draftComponent, setDraftComponent] = useState<"desktop_client" | "org_server">(
    "desktop_client"
  );
  const [draftVersion, setDraftVersion] = useState("1.0.0");
  const [draftBuildNumber, setDraftBuildNumber] = useState("100");
  const [draftGitCommit, setDraftGitCommit] = useState("000000000000");
  const [draftNotes, setDraftNotes] = useState("");
  const [busyCreate, setBusyCreate] = useState(false);

  // 2. Builder: Upload Candidate Artifact
  const [uploadReleaseId, setUploadReleaseId] = useState("");
  const [uploadPurpose, setUploadPurpose] = useState<"installer" | "updater" | "offline_bundle">(
    "installer"
  );
  const [uploadTargetKey, setUploadTargetKey] = useState<string>("darwin-arm64");
  const [uploadPackageKind, setUploadPackageKind] = useState("dmg");
  const [uploadSigningKeyId, setUploadSigningKeyId] = useState("rel-key-v1");
  const [uploadSignature, setUploadSignature] = useState("");
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [busyUpload, setBusyUpload] = useState(false);

  // 3. Verifier: Independent Verify
  const [verifyPublicKeyB64, setVerifyPublicKeyB64] = useState("");
  const [busyVerifyId, setBusyVerifyId] = useState<string | null>(null);

  // 4. Publisher: Promote / Revoke Channel Revision
  const [promoteComponent, setPromoteComponent] = useState<"desktop_client" | "org_server">(
    "desktop_client"
  );
  const [promoteChannel, setPromoteChannel] = useState<string>("stable");
  const [promoteTargetKey, setPromoteTargetKey] = useState<string>("darwin-arm64");
  const [promoteReleaseId, setPromoteReleaseId] = useState("");
  const [promoteArtifactId, setPromoteArtifactId] = useState("");
  const [promoteUpdaterArtifactId, setPromoteUpdaterArtifactId] = useState("");
  const [promoteExpectedSeq, setPromoteExpectedSeq] = useState<number>(0);
  const [revokeReason, setRevokeReason] = useState("");
  const [busyChannel, setBusyChannel] = useState(false);

  const loadReleaseData = useCallback(async () => {
    setLoading(true);
    try {
      const [listResp, statsResp] = await Promise.all([
        adminListReleases(apiBase, adminAuth),
        adminGetReleaseStats(apiBase, adminAuth).catch(() => null),
      ]);
      const relList = Array.isArray(listResp.releases) ? listResp.releases : [];
      const artList = Array.isArray(listResp.artifacts) ? listResp.artifacts : [];
      const revList = Array.isArray(listResp.revisions) ? listResp.revisions : [];
      setReleases(relList);
      setArtifacts(artList);
      setRevisions(revList);
      if (relList[0] && !uploadReleaseId) {
        setUploadReleaseId(relList[0].release_id);
        setPromoteReleaseId(relList[0].release_id);
      }
      if (statsResp) {
        setStatsTotals(statsResp.totals ?? null);
        setStatsRows(Array.isArray(statsResp.rows) ? statsResp.rows : []);
      }
    } catch (err) {
      onNotify(
        err instanceof Error ? `加载版本分发列表失败：${err.message}` : "加载版本分发列表失败",
        "error"
      );
    } finally {
      setLoading(false);
    }
  }, [apiBase, adminAuth, onNotify, uploadReleaseId]);

  useEffect(() => {
    void loadReleaseData();
  }, [loadReleaseData]);

  const handleCreateDraft = async () => {
    if (!draftVersion.trim() || !draftBuildNumber.trim() || !draftGitCommit.trim()) {
      onNotify("版本号、构建号与 Git Commit 不能为空。", "error");
      return;
    }
    setBusyCreate(true);
    try {
      const res = await adminCreateRelease(apiBase, adminAuth, {
        component: draftComponent,
        version: draftVersion.trim(),
        build_number: draftBuildNumber.trim(),
        git_commit: draftGitCommit.trim(),
        release_notes: draftNotes.trim(),
      });
      setUploadReleaseId(res.release.release_id);
      setPromoteReleaseId(res.release.release_id);
      onNotify(
        `已创建软件版本草稿 ${res.release.release_id} (${res.release.component} v${res.release.version})`,
        "success"
      );
      await loadReleaseData();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "创建版本草稿失败", "error");
    } finally {
      setBusyCreate(false);
    }
  };

  const handleArtifactFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    setUploadFile(e.target.files?.[0] ?? null);
  };

  const handleUploadCandidate = async () => {
    if (!uploadReleaseId.trim()) {
      onNotify("请先选择或创建目标版本 ID (release_id)。", "error");
      return;
    }
    if (!uploadFile) {
      onNotify("请选择待上传的候选安装包或离线制品文件。", "error");
      return;
    }
    if (!uploadSignature.trim() || !uploadSigningKeyId.trim()) {
      onNotify("请填写制品 Ed25519 签名与签名密钥 ID。", "error");
      return;
    }
    setBusyUpload(true);
    try {
      const contentBase64 = arrayBufferToBase64(await uploadFile.arrayBuffer());
      const res = await adminUploadReleaseArtifact(apiBase, adminAuth, uploadReleaseId.trim(), {
        purpose: uploadPurpose,
        target_key: uploadTargetKey,
        package_kind: uploadPackageKind.trim(),
        filename: uploadFile.name,
        content_base64: contentBase64,
        signature: uploadSignature.trim(),
        signing_key_id: uploadSigningKeyId.trim(),
      });
      setUploadFile(null);
      setPromoteArtifactId(res.artifact.artifact_id);
      onNotify(
        `已上传候选制品 ${res.artifact.artifact_id}（状态：candidate，等待独立验收员核验）`,
        "success"
      );
      await loadReleaseData();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "上传候选制品失败", "error");
    } finally {
      setBusyUpload(false);
    }
  };

  const handleVerifyArtifact = async (art: AdminSoftwareArtifactRow) => {
    setBusyVerifyId(art.artifact_id);
    try {
      const res = await adminVerifyReleaseArtifact(apiBase, adminAuth, art.artifact_id, {
        expected_sha256: art.sha256,
        public_key_b64: verifyPublicKeyB64.trim() || undefined,
      });
      setPromoteReleaseId(res.artifact.release_id);
      setPromoteArtifactId(res.artifact.artifact_id);
      onNotify(
        `制品 ${res.artifact.artifact_id} 已通过独立魔数/摘要/签名验收（状态：verified）`,
        "success"
      );
      await loadReleaseData();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "制品独立验收失败", "error");
    } finally {
      setBusyVerifyId(null);
    }
  };

  const handlePromoteChannel = async () => {
    if (!promoteReleaseId.trim() || !promoteArtifactId.trim()) {
      onNotify("发布渠道修订必须填写 release_id 与已验收的 artifact_id。", "error");
      return;
    }
    setBusyChannel(true);
    try {
      const res = await adminPromoteReleaseChannel(apiBase, adminAuth, {
        component: promoteComponent,
        channel: promoteChannel,
        target_key: promoteTargetKey,
        release_id: promoteReleaseId.trim(),
        artifact_id: promoteArtifactId.trim(),
        updater_artifact_id: promoteUpdaterArtifactId.trim() || undefined,
        expected_previous_revision_seq: Number(promoteExpectedSeq) || 0,
      });
      setPromoteExpectedSeq(res.revision.revision_seq);
      onNotify(
        `已发布渠道修订 #${res.revision.revision_seq} (${res.revision.component}/${res.revision.channel}/${res.revision.target_key})`,
        "success"
      );
      await loadReleaseData();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "提升渠道版本失败", "error");
    } finally {
      setBusyChannel(false);
    }
  };

  const handleRevokeChannel = async () => {
    if (!revokeReason.trim()) {
      onNotify("撤回渠道版本必须填写明确的撤回原因。", "error");
      return;
    }
    setBusyChannel(true);
    try {
      const res = await adminRevokeReleaseChannel(apiBase, adminAuth, {
        component: promoteComponent,
        channel: promoteChannel,
        target_key: promoteTargetKey,
        revoke_reason: revokeReason.trim(),
        revoke_artifact: true,
      });
      onNotify(
        `已紧急撤回 ${res.revoked_revision.component}/${res.revoked_revision.channel}/${res.revoked_revision.target_key} 修订 #${res.revoked_revision.revision_seq}`,
        "info"
      );
      setRevokeReason("");
      await loadReleaseData();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "撤回渠道修订失败", "error");
    } finally {
      setBusyChannel(false);
    }
  };

  return (
    <div className="space-y-4 text-xs" data-testid="admin-releases-governance-panel">
      {/* 3-Role Release Separation Banner */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-indigo-200 bg-indigo-50/60 px-4 py-3 text-[11px] text-indigo-950">
        <div className="space-y-0.5">
          <div className="font-semibold">
            版本分发三权治理（D01–D05）：构建员 (release_builder) → 独立验收员 (release_verifier) → 渠道发布员 (release_publisher)
          </div>
          <div className="text-indigo-800/90">
            候选制品先进入隔离区，经非构建人本人独立魔数/SHA-256/Ed25519 验收后，由发布员通过单调递增 CAS 修订号提升到公网下载中心、Tauri Updater 与 R2 边缘节点。
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
          <span
            className={`rounded-full px-2 py-0.5 ${
              relCaps.canBuild
                ? "bg-emerald-100 font-semibold text-emerald-800"
                : "bg-white text-slate-400"
            }`}
          >
            构建上传: {relCaps.canBuild ? "允许" : "无权"}
          </span>
          <span
            className={`rounded-full px-2 py-0.5 ${
              relCaps.canVerify
                ? "bg-emerald-100 font-semibold text-emerald-800"
                : "bg-white text-slate-400"
            }`}
          >
            独立验收: {relCaps.canVerify ? "允许" : "无权"}
          </span>
          <span
            className={`rounded-full px-2 py-0.5 ${
              relCaps.canPublish
                ? "bg-emerald-100 font-semibold text-emerald-800"
                : "bg-white text-slate-400"
            }`}
          >
            渠道发布/撤回: {relCaps.canPublish ? "允许" : "无权"}
          </span>
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadReleaseData()}
            className="inline-flex items-center gap-1 rounded-lg border border-indigo-200 bg-white px-2.5 py-1 font-sans text-[11px] font-medium text-indigo-800 hover:bg-indigo-50"
          >
            <RefreshCw className={`h-3 w-3 ${loading ? "animate-spin" : ""}`} />
            刷新分发台账
          </button>
        </div>
      </div>

      {/* Delivery & Opt-in Telemetry Totals */}
      {statsTotals && (
        <div
          data-testid="admin-releases-stats-summary"
          className="grid grid-cols-2 gap-3 sm:grid-cols-5"
        >
          <div className="rounded-xl border border-slate-200 bg-white p-3">
            <div className="text-[11px] text-slate-500">下载会话请求</div>
            <div className="mt-1 text-lg font-bold text-slate-900">
              {statsTotals.download_requests}
            </div>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-3">
            <div className="text-[11px] text-slate-500">字节传输启动</div>
            <div className="mt-1 text-lg font-bold text-sky-700">
              {statsTotals.delivery_started}
            </div>
          </div>
          <div className="rounded-xl border border-emerald-200 bg-emerald-50/40 p-3">
            <div className="text-[11px] text-emerald-800">完整区间合并完成</div>
            <div className="mt-1 text-lg font-bold text-emerald-800">
              {statsTotals.delivery_completed_estimated}
            </div>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-3">
            <div className="text-[11px] text-slate-500">传输异常计数</div>
            <div className="mt-1 text-lg font-bold text-rose-700">
              {statsTotals.delivery_errors}
            </div>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-3">
            <div className="text-[11px] text-slate-500">个人自愿装机/升级</div>
            <div className="mt-1 text-lg font-bold text-indigo-700">
              {statsTotals.optin_installed} / {statsTotals.optin_upgraded}
            </div>
          </div>
        </div>
      )}

      {/* Role-Gated Action Forms */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {relCaps.canBuild && (
          <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <PlusCircle className="h-4 w-4 text-emerald-600" />
              <span>1. 构建员：创建版本草稿与上传候选制品</span>
            </div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <select
                value={draftComponent}
                onChange={(e) =>
                  setDraftComponent(e.target.value as "desktop_client" | "org_server")
                }
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              >
                <option value="desktop_client">desktop_client</option>
                <option value="org_server">org_server</option>
              </select>
              <input
                value={draftVersion}
                onChange={(e) => setDraftVersion(e.target.value)}
                placeholder="SemVer (如 1.2.0)"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <input
                value={draftBuildNumber}
                onChange={(e) => setDraftBuildNumber(e.target.value)}
                placeholder="构建号 (如 20261220)"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <input
                value={draftGitCommit}
                onChange={(e) => setDraftGitCommit(e.target.value)}
                placeholder="Git Commit SHA"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
            </div>
            <div className="flex flex-wrap gap-2">
              <input
                value={draftNotes}
                onChange={(e) => setDraftNotes(e.target.value)}
                placeholder="版本发行说明 (Release Notes)"
                className="min-w-44 flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5"
              />
              <button
                type="button"
                disabled={busyCreate}
                onClick={() => void handleCreateDraft()}
                data-testid="admin-release-create-btn"
                className="rounded-lg bg-slate-900 px-3.5 py-1.5 font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
              >
                {busyCreate ? "创建中..." : "创建版本草稿"}
              </button>
            </div>

            <div className="space-y-2 border-t border-slate-100 pt-3">
              <div className="flex items-center gap-1.5 font-semibold text-slate-800">
                <UploadCloud className="h-3.5 w-3.5 text-sky-600" />
                上传候选制品至隔离区 (candidates/...)
              </div>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                <input
                  value={uploadReleaseId}
                  onChange={(e) => setUploadReleaseId(e.target.value)}
                  placeholder="release_id"
                  className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
                />
                <select
                  value={uploadPurpose}
                  onChange={(e) =>
                    setUploadPurpose(
                      e.target.value as "installer" | "updater" | "offline_bundle"
                    )
                  }
                  className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
                >
                  <option value="installer">installer</option>
                  <option value="updater">updater</option>
                  <option value="offline_bundle">offline_bundle</option>
                </select>
                <select
                  value={uploadTargetKey}
                  onChange={(e) => setUploadTargetKey(e.target.value)}
                  className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                >
                  {RELEASE_TARGETS.map((tk) => (
                    <option key={tk} value={tk}>
                      {tk}
                    </option>
                  ))}
                </select>
                <input
                  value={uploadPackageKind}
                  onChange={(e) => setUploadPackageKind(e.target.value)}
                  placeholder="包类型 (dmg/nsis_exe/deb/tauri_updater/tar_gz/offline_bundle)"
                  className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
                />
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <input
                  value={uploadSigningKeyId}
                  onChange={(e) => setUploadSigningKeyId(e.target.value)}
                  placeholder="签名密钥 ID (signing_key_id)"
                  className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
                />
                <input
                  value={uploadSignature}
                  onChange={(e) => setUploadSignature(e.target.value)}
                  placeholder="Ed25519 签名 Base64"
                  className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
                />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <input
                  type="file"
                  onChange={handleArtifactFileChange}
                  className="text-[11px] text-slate-600"
                />
                <button
                  type="button"
                  disabled={busyUpload}
                  onClick={() => void handleUploadCandidate()}
                  className="rounded-lg bg-sky-700 px-3.5 py-1.5 font-semibold text-white hover:bg-sky-800 disabled:opacity-50"
                >
                  {busyUpload ? "上传中..." : "上传候选制品"}
                </button>
              </div>
            </div>
          </div>
        )}

        {relCaps.canPublish && (
          <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Rocket className="h-4 w-4 text-indigo-600" />
              <span>3. 发布员：CAS 渠道提升与紧急撤回</span>
            </div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <select
                value={promoteComponent}
                onChange={(e) =>
                  setPromoteComponent(e.target.value as "desktop_client" | "org_server")
                }
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              >
                <option value="desktop_client">desktop_client</option>
                <option value="org_server">org_server</option>
              </select>
              <select
                value={promoteChannel}
                onChange={(e) => setPromoteChannel(e.target.value)}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              >
                {RELEASE_CHANNELS.map((ch) => (
                  <option key={ch} value={ch}>
                    {ch}
                  </option>
                ))}
              </select>
              <select
                value={promoteTargetKey}
                onChange={(e) => setPromoteTargetKey(e.target.value)}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
              >
                {RELEASE_TARGETS.map((tk) => (
                  <option key={tk} value={tk}>
                    {tk}
                  </option>
                ))}
              </select>
              <input
                type="number"
                min={0}
                value={promoteExpectedSeq}
                onChange={(e) => setPromoteExpectedSeq(Number(e.target.value) || 0)}
                placeholder="前序修订号 (CAS)"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <input
                value={promoteReleaseId}
                onChange={(e) => setPromoteReleaseId(e.target.value)}
                placeholder="release_id"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <input
                value={promoteArtifactId}
                onChange={(e) => setPromoteArtifactId(e.target.value)}
                placeholder="已验收主制品 artifact_id"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <input
                value={promoteUpdaterArtifactId}
                onChange={(e) => setPromoteUpdaterArtifactId(e.target.value)}
                placeholder="可选 updater_artifact_id"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <button
                type="button"
                disabled={busyChannel}
                onClick={() => void handlePromoteChannel()}
                data-testid="admin-release-promote-btn"
                className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-3.5 py-1.5 font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
              >
                <Rocket className="h-3.5 w-3.5" />
                提升发布到当前渠道
              </button>
              <div className="flex flex-wrap items-center gap-1.5">
                <input
                  value={revokeReason}
                  onChange={(e) => setRevokeReason(e.target.value)}
                  placeholder="填写紧急撤回原因"
                  className="w-44 rounded-lg border border-rose-200 px-2.5 py-1.5"
                />
                <button
                  type="button"
                  disabled={busyChannel}
                  onClick={() => void handleRevokeChannel()}
                  data-testid="admin-release-revoke-btn"
                  className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-rose-50 px-3 py-1.5 font-semibold text-rose-700 hover:bg-rose-100 disabled:opacity-50"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  撤回渠道版本
                </button>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Artifacts Verification & Immutability Table */}
      <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <PackageCheck className="h-4 w-4 text-emerald-600" />
            <span>软件版本与制品验收队列（共 {releases.length} 个版本 / {artifacts.length} 个制品）</span>
          </div>
          {relCaps.canVerify && (
            <input
              value={verifyPublicKeyB64}
              onChange={(e) => setVerifyPublicKeyB64(e.target.value)}
              placeholder="可选核验 Ed25519 公钥 (Base64)"
              className="w-64 rounded-lg border border-slate-200 px-2.5 py-1 font-mono text-[11px]"
            />
          )}
        </div>

        {artifacts.length === 0 ? (
          <p className="text-slate-500">暂无已上传的软件版本制品记录。</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-slate-200 text-[11px] text-slate-500">
                  <th className="py-2 pr-3 font-medium">制品 / 关联版本</th>
                  <th className="py-2 pr-3 font-medium">目标与包型</th>
                  <th className="py-2 pr-3 font-medium">SHA-256 / 体积</th>
                  <th className="py-2 pr-3 font-medium">存储前缀与状态</th>
                  <th className="py-2 text-right font-medium">三权操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {artifacts.map((art) => {
                  const rel = releases.find((r) => r.release_id === art.release_id);
                  return (
                    <tr key={art.artifact_id} className="hover:bg-slate-50">
                      <td className="py-2 pr-3">
                        <div className="font-mono font-semibold text-slate-900">
                          {art.artifact_id}
                        </div>
                        <div className="text-[11px] text-slate-500">
                          {rel ? `${rel.component} v${rel.version}` : art.release_id} · {art.filename}
                        </div>
                      </td>
                      <td className="py-2 pr-3 font-mono text-[11px] text-slate-700">
                        {art.os}/{art.arch} · {art.purpose} · {art.package_kind}
                      </td>
                      <td className="py-2 pr-3 font-mono text-[11px] text-slate-600">
                        <div>{art.sha256.slice(0, 16)}...</div>
                        <div className="text-[10px] text-slate-400">
                          {formatBytes(art.size_bytes)} · 构建人 {art.created_by}
                        </div>
                      </td>
                      <td className="py-2 pr-3">
                        <span
                          className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                            art.status === "published"
                              ? "bg-emerald-100 text-emerald-800"
                              : art.status === "verified"
                              ? "bg-sky-100 text-sky-800"
                              : art.status === "revoked"
                              ? "bg-rose-100 text-rose-800"
                              : "bg-amber-100 text-amber-800"
                          }`}
                        >
                          {art.status === "published" && <CheckCircle2 className="h-3 w-3" />}
                          {art.status === "revoked" && <AlertTriangle className="h-3 w-3" />}
                          {art.status}
                        </span>
                        <div className="mt-0.5 truncate font-mono text-[10px] text-slate-400 max-w-48">
                          {art.object_key}
                        </div>
                      </td>
                      <td className="py-2 text-right">
                        {relCaps.canVerify && art.status === "candidate" && (
                          <button
                            type="button"
                            disabled={busyVerifyId === art.artifact_id}
                            onClick={() => void handleVerifyArtifact(art)}
                            data-testid={`admin-release-verify-${art.artifact_id}`}
                            className="inline-flex items-center gap-1 rounded-lg bg-sky-700 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-sky-800 disabled:opacity-50"
                          >
                            <ShieldCheck className="h-3 w-3" />
                            {busyVerifyId === art.artifact_id ? "核验中..." : "独立验收通过"}
                          </button>
                        )}
                        {relCaps.canPublish && art.status === "verified" && (
                          <button
                            type="button"
                            onClick={() => {
                              if (rel) {
                                setPromoteComponent(
                                  rel.component as "desktop_client" | "org_server"
                                );
                              }
                              setPromoteReleaseId(art.release_id);
                              setPromoteArtifactId(art.artifact_id);
                            }}
                            className="rounded-lg border border-emerald-300 bg-emerald-50 px-2.5 py-1 text-[11px] font-semibold text-emerald-800 hover:bg-emerald-100"
                          >
                            填入发布表单
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Active & Historical Channel Revisions + Daily Stats */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="space-y-2 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="text-sm font-semibold text-slate-900">
            渠道修订台账 ({revisions.length} 条)
          </div>
          {revisions.length === 0 ? (
            <p className="text-slate-500">暂无渠道发布修订记录。</p>
          ) : (
            <div className="max-h-60 space-y-1.5 overflow-y-auto">
              {revisions.map((rev) => (
                <div
                  key={rev.revision_id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-100 bg-slate-50 px-3 py-2"
                >
                  <div>
                    <div className="font-mono font-semibold text-slate-900">
                      {rev.component} / {rev.channel} / {rev.target_key} · rev #{rev.revision_seq}
                    </div>
                    <div className="font-mono text-[10px] text-slate-500">
                      artifact: {rev.artifact_id} · 发布人: {rev.published_by}
                    </div>
                  </div>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                      rev.revoked_at
                        ? "bg-rose-100 text-rose-800"
                        : "bg-emerald-100 text-emerald-800"
                    }`}
                  >
                    {rev.revoked_at ? `已撤回 (${rev.revoke_reason || "revoked"})` : "生效中"}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="space-y-2 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="flex items-center gap-1.5 text-sm font-semibold text-slate-900">
            <Activity className="h-4 w-4 text-sky-600" />
            <span>按日分发统计明细 ({statsRows.length} 行)</span>
          </div>
          {statsRows.length === 0 ? (
            <p className="text-slate-500">暂无分发遥测日聚合记录。</p>
          ) : (
            <div className="max-h-60 space-y-1.5 overflow-y-auto">
              {statsRows.slice(0, 20).map((row, idx) => (
                <div
                  key={`${row.day_utc}-${row.component}-${row.platform}-${row.source}-${idx}`}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-100 bg-slate-50 px-3 py-2 font-mono text-[10px]"
                >
                  <span className="font-semibold text-slate-800">
                    {row.day_utc} · {row.component} v{row.version} ({row.platform} / {row.source})
                  </span>
                  <span className="text-emerald-800">
                    请求 {row.download_requests} · 完成 {row.delivery_completed_estimated} · 错误{" "}
                    {row.delivery_errors}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
