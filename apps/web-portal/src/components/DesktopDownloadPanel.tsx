import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Building2,
  CheckCircle2,
  Download,
  MonitorSmartphone,
  Server,
  ShieldCheck,
  Terminal,
} from "lucide-react";

export type DesktopTargetId =
  | "win-x64"
  | "win-arm64"
  | "darwin-x64"
  | "darwin-arm64"
  | "linux-x64"
  | "linux-arm64";

export type ArtifactAvailabilityStatus = "downloadable" | "unpublished" | "revoked";

export interface DesktopReleaseArtifact {
  id: DesktopTargetId;
  label: string;
  osFamily?: "windows" | "macos" | "linux";
  archLabel?: string;
  osRequirement?: string;
  packageNote?: string;
  filename: string;
  original_filename?: string | null;
  downloadUrl?: string | null;
  download_url?: string | null;
  sha256: string;
  sizeLabel: string;
  available: boolean;
  revoked?: boolean;
  status?: ArtifactAvailabilityStatus | string;
  revocationReason?: string | null;
  revoke_reason?: string | null;
}

export interface OrgSystemReleaseArtifact {
  id: string;
  label: string;
  deliveryType: "container_offline_bundle" | "native_binary";
  osRequirement: string;
  filename: string;
  original_filename?: string | null;
  downloadUrl?: string | null;
  download_url?: string | null;
  sha256: string;
  sizeLabel: string;
  available: boolean;
  revoked?: boolean;
  status?: ArtifactAvailabilityStatus | string;
  revocationReason?: string | null;
  revoke_reason?: string | null;
}

/** Build-time base for signed installers (empty → same-origin /releases/). */
export const RELEASES_BASE =
  (typeof import.meta !== "undefined" && import.meta.env?.VITE_RELEASES_BASE_URL) ||
  "/releases";

export const DESKTOP_RELEASE_VERSION =
  (typeof import.meta !== "undefined" && import.meta.env?.VITE_DESKTOP_RELEASE_VERSION) ||
  "pending";

export const DESKTOP_PUBLISHER =
  (typeof import.meta !== "undefined" && import.meta.env?.VITE_DESKTOP_PUBLISHER) ||
  "wpmmcc-dev";

/** Placeholder catalog until G3 signed artifacts are published; unavailable rows stay honest. */
export const DESKTOP_ARTIFACTS_FALLBACK: DesktopReleaseArtifact[] = [
  {
    id: "darwin-arm64",
    label: "macOS Apple Silicon (DMG)",
    osFamily: "macos",
    archLabel: "Apple Silicon (M1/M2/M3/M4 · arm64)",
    osRequirement: "macOS 13.0+ (Apple Silicon)",
    packageNote: "通过 Apple 芯片判断：左上角苹果菜单 → 关于本机 → 芯片显示 Apple M 系列。",
    filename: "wpmmcc-dev_darwin-arm64.dmg",
    sha256: "",
    sizeLabel: "—",
    available: false,
  },
  {
    id: "darwin-x64",
    label: "macOS Intel (DMG)",
    osFamily: "macos",
    archLabel: "Intel (x86_64)",
    osRequirement: "macOS 13.0+ (Intel x64)",
    packageNote: "通过 Intel 判断：左上角苹果菜单 → 关于本机 → 处理器显示 Intel。",
    filename: "wpmmcc-dev_darwin-x64.dmg",
    sha256: "",
    sizeLabel: "—",
    available: false,
  },
  {
    id: "win-x64",
    label: "Windows x64 (NSIS)",
    osFamily: "windows",
    archLabel: "Windows 64 位 (x64)",
    osRequirement: "Windows 10 / 11 (x64) · WebView2 Runtime",
    packageNote: "常规 PC / 台式机默认选择 x64（设置 → 系统 → 系统信息 → 基于 x64 的处理器）。",
    filename: "wpmmcc-dev_win-x64.exe",
    sha256: "",
    sizeLabel: "—",
    available: false,
  },
  {
    id: "win-arm64",
    label: "Windows ARM64 (NSIS)",
    osFamily: "windows",
    archLabel: "Windows ARM64 (Snapdragon 等)",
    osRequirement: "Windows 11 (ARM64) · WebView2 Runtime",
    packageNote: "适用于 Snapdragon / ARM 笔记本（系统信息显示基于 ARM 的处理器）。",
    filename: "wpmmcc-dev_win-arm64.exe",
    sha256: "",
    sizeLabel: "—",
    available: false,
  },
  {
    id: "linux-x64",
    label: "Linux x64 (.deb)",
    osFamily: "linux",
    archLabel: "Linux x64 (.deb)",
    osRequirement: "Ubuntu 22.04+ / Debian 12+ (x86_64) · WebKitGTK 4.1",
    packageNote: "Linux .deb 发行版说明：当前仅验证 Debian / Ubuntu 及衍生版，不代表全部 Linux 发行版。",
    filename: "wpmmcc-dev_linux-x64.deb",
    sha256: "",
    sizeLabel: "—",
    available: false,
  },
  {
    id: "linux-arm64",
    label: "Linux ARM64 (.deb)",
    osFamily: "linux",
    archLabel: "Linux ARM64 (.deb)",
    osRequirement: "Ubuntu 22.04+ / Debian 12+ (arm64) · WebKitGTK 4.1",
    packageNote: "Linux .deb 发行版说明：当前仅验证 Debian / Ubuntu ARM64 发行版，不代表全部 Linux 发行版。",
    filename: "wpmmcc-dev_linux-arm64.deb",
    sha256: "",
    sizeLabel: "—",
    available: false,
  },
];

/** Independent private organization server deployment packages (strictly separate from official portal stack). */
export const ORG_SYSTEM_ARTIFACTS_FALLBACK: OrgSystemReleaseArtifact[] = [
  {
    id: "org-container-amd64",
    label: "独立组织后台容器离线包 (linux/amd64 OCI)",
    deliveryType: "container_offline_bundle",
    osRequirement: "Linux x64 · Docker / containerd · 内含 org-server + /console 面板 + 迁移手册",
    filename: "wpmmcc-org-server_oci-linux-amd64.tar.zst",
    sha256: "",
    sizeLabel: "—",
    available: false,
  },
  {
    id: "org-container-arm64",
    label: "独立组织后台容器离线包 (linux/arm64 OCI)",
    deliveryType: "container_offline_bundle",
    osRequirement: "Linux ARM64 · Docker / containerd · 内含 org-server + /console 面板 + 迁移手册",
    filename: "wpmmcc-org-server_oci-linux-arm64.tar.zst",
    sha256: "",
    sizeLabel: "—",
    available: false,
  },
  {
    id: "org-native-linux-x64",
    label: "独立组织后台原生二进制包 (Linux x64)",
    deliveryType: "native_binary",
    osRequirement: "Debian 12+ / Ubuntu 22.04+ / RHEL 9+ (x86_64) · 独立非 root 运行",
    filename: "wpmmcc-org-server_linux-x64.tar.gz",
    sha256: "",
    sizeLabel: "—",
    available: false,
  },
  {
    id: "org-native-linux-arm64",
    label: "独立组织后台原生二进制包 (Linux ARM64)",
    deliveryType: "native_binary",
    osRequirement: "Debian 12+ / Ubuntu 22.04+ (arm64) · 独立非 root 运行",
    filename: "wpmmcc-org-server_linux-arm64.tar.gz",
    sha256: "",
    sizeLabel: "—",
    available: false,
  },
];

export function resolveArtifactStatus(art: {
  available?: boolean;
  sha256?: string | null;
  revoked?: boolean;
  status?: string | null;
}): ArtifactAvailabilityStatus {
  if (art.revoked || art.status === "revoked") {
    return "revoked";
  }
  const hasSha = typeof art.sha256 === "string" && art.sha256.trim().length > 0;
  if (Boolean(art.available && hasSha)) {
    return "downloadable";
  }
  return "unpublished";
}

export function isArtifactClickableDownload(art: {
  available?: boolean;
  sha256?: string | null;
  revoked?: boolean;
  status?: string | null;
}): boolean {
  return resolveArtifactStatus(art) === "downloadable";
}

export function resolveReleaseDownloadUrl(
  apiBase: string | undefined,
  rawUrl: string | null | undefined
): string | null {
  const trimmed = typeof rawUrl === "string" ? rawUrl.trim() : "";
  if (!trimmed) return null;
  if (/^https?:\/\//i.test(trimmed) || trimmed.startsWith("//")) {
    return trimmed;
  }
  const cleanApi = typeof apiBase === "string" ? apiBase.trim().replace(/\/+$/, "") : "";
  if (cleanApi && trimmed.startsWith("/v1/")) {
    return `${cleanApi}${trimmed}`;
  }
  return trimmed;
}

export function sanitizeInstallerFilename(
  candidate: string | null | undefined,
  fallbackFilename: string
): string {
  const trimmed = typeof candidate === "string" ? candidate.trim() : "";
  if (
    !trimmed ||
    trimmed.startsWith("download/") ||
    /^\/?v1\/releases\/download\//i.test(trimmed)
  ) {
    return fallbackFilename;
  }
  if (trimmed.includes("/")) {
    const tail = trimmed.split("/").filter(Boolean).pop() || "";
    if (!tail || tail.startsWith("art_")) {
      return fallbackFilename;
    }
    return tail;
  }
  if (trimmed.startsWith("art_")) {
    return fallbackFilename;
  }
  return trimmed;
}

export function buildSha256VerifyCommand(targetId: string, filename: string): string {
  const fallbackName =
    DESKTOP_ARTIFACTS_FALLBACK.find((a) => a.id === targetId)?.filename ??
    ORG_SYSTEM_ARTIFACTS_FALLBACK.find((a) => a.id === targetId)?.filename ??
    "installer";
  const safeName = sanitizeInstallerFilename(filename, fallbackName);
  if (targetId.startsWith("win-")) {
    return `certutil -hashfile "${safeName}" SHA256`;
  }
  if (targetId.startsWith("darwin-")) {
    return `shasum -a 256 "${safeName}"`;
  }
  return `sha256sum "${safeName}"`;
}

function detectAppleSiliconViaWebGL(): boolean {
  if (typeof document === "undefined") return false;
  try {
    const canvas = document.createElement("canvas");
    if (!canvas || typeof canvas.getContext !== "function") return false;
    const gl =
      (canvas.getContext("webgl") as WebGLRenderingContext | null) ||
      (canvas.getContext("experimental-webgl") as WebGLRenderingContext | null);
    if (!gl) return false;
    const dbg = gl.getExtension("WEBGL_debug_renderer_info");
    const renderer = String(
      dbg
        ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL)
        : gl.getParameter(gl.RENDERER)
    ).toLowerCase();
    return renderer.includes("apple m") || renderer.includes("apple gpu");
  } catch {
    return false;
  }
}

export function guessTarget(): DesktopTargetId | null {
  if (typeof navigator === "undefined") return null;
  const ua = (navigator.userAgent || "").toLowerCase();
  const platform = (navigator.platform || "").toLowerCase();
  const uaDataArch = (
    (navigator as Navigator & { userAgentData?: { architecture?: string } }).userAgentData
      ?.architecture || ""
  ).toLowerCase();
  const isArm =
    ua.includes("arm64") ||
    ua.includes("aarch64") ||
    platform.includes("arm") ||
    uaDataArch.startsWith("arm");
  if (ua.includes("win")) return isArm ? "win-arm64" : "win-x64";
  if (ua.includes("mac")) {
    if (isArm || detectAppleSiliconViaWebGL()) {
      return "darwin-arm64";
    }
    return "darwin-x64";
  }
  if (ua.includes("linux")) return isArm ? "linux-arm64" : "linux-x64";
  return null;
}

export async function detectHighEntropyTarget(): Promise<DesktopTargetId | null> {
  if (typeof navigator === "undefined") return null;
  const base = guessTarget();
  const uaData = (
    navigator as Navigator & {
      userAgentData?: {
        getHighEntropyValues?: (
          hints: string[]
        ) => Promise<{ architecture?: string; platform?: string }>;
      };
    }
  ).userAgentData;
  if (!uaData || typeof uaData.getHighEntropyValues !== "function") {
    return base;
  }
  try {
    const entropy = await uaData.getHighEntropyValues(["architecture", "platform"]);
    const arch = (entropy?.architecture || "").toLowerCase();
    if (!arch) return base;
    const isArm = arch.startsWith("arm") || arch.includes("aarch64");
    const ua = (navigator.userAgent || "").toLowerCase();
    const plat = (entropy?.platform || "").toLowerCase();
    if (plat.includes("mac") || ua.includes("mac")) {
      return isArm ? "darwin-arm64" : "darwin-x64";
    }
    if (plat.includes("win") || ua.includes("win")) {
      return isArm ? "win-arm64" : "win-x64";
    }
    if (plat.includes("linux") || ua.includes("linux")) {
      return isArm ? "linux-arm64" : "linux-x64";
    }
  } catch {
    // ignore permission/unsupported errors
  }
  return base;
}

export function mergeManifest(
  fallback: DesktopReleaseArtifact[],
  remote: Partial<DesktopReleaseArtifact>[] | undefined,
  apiBase?: string
): DesktopReleaseArtifact[] {
  if (!Array.isArray(remote) || remote.length === 0) return fallback;
  return fallback.map((row) => {
    const hit = remote.find((r) => r && r.id === row.id);
    if (!hit) return row;
    const isRevoked = Boolean(hit.revoked || hit.status === "revoked");
    const cleanSha = typeof hit.sha256 === "string" ? hit.sha256.trim() : "";
    const available = isRevoked ? false : Boolean(hit.available && cleanSha);
    const rawDownloadUrl =
      hit.download_url ??
      hit.downloadUrl ??
      (typeof hit.filename === "string" && hit.filename.startsWith("download/")
        ? `/v1/releases/${hit.filename}`
        : null) ??
      row.downloadUrl ??
      null;
    const realFilename = sanitizeInstallerFilename(
      hit.original_filename ?? hit.filename,
      row.filename
    );
    return {
      ...row,
      filename: realFilename,
      downloadUrl: resolveReleaseDownloadUrl(apiBase, rawDownloadUrl),
      sha256: cleanSha,
      sizeLabel: hit.sizeLabel || row.sizeLabel,
      osRequirement: hit.osRequirement || row.osRequirement,
      packageNote: hit.packageNote || row.packageNote,
      available,
      revoked: isRevoked,
      status: isRevoked ? "revoked" : available ? "downloadable" : "unpublished",
      revocationReason: hit.revoke_reason ?? hit.revocationReason ?? null,
      label: hit.label || row.label,
    };
  });
}

export function mergeOrgManifest(
  fallback: OrgSystemReleaseArtifact[],
  remote: Partial<OrgSystemReleaseArtifact>[] | undefined,
  apiBase?: string
): OrgSystemReleaseArtifact[] {
  if (!Array.isArray(remote) || remote.length === 0) return fallback;
  return fallback.map((row) => {
    const hit = remote.find((r) => r && r.id === row.id);
    if (!hit) return row;
    const isRevoked = Boolean(hit.revoked || hit.status === "revoked");
    const cleanSha = typeof hit.sha256 === "string" ? hit.sha256.trim() : "";
    const available = isRevoked ? false : Boolean(hit.available && cleanSha);
    const rawDownloadUrl =
      hit.download_url ??
      hit.downloadUrl ??
      (typeof hit.filename === "string" && hit.filename.startsWith("download/")
        ? `/v1/releases/${hit.filename}`
        : null) ??
      row.downloadUrl ??
      null;
    const realFilename = sanitizeInstallerFilename(
      hit.original_filename ?? hit.filename,
      row.filename
    );
    return {
      ...row,
      filename: realFilename,
      downloadUrl: resolveReleaseDownloadUrl(apiBase, rawDownloadUrl),
      sha256: cleanSha,
      sizeLabel: hit.sizeLabel || row.sizeLabel,
      osRequirement: hit.osRequirement || row.osRequirement,
      available,
      revoked: isRevoked,
      status: isRevoked ? "revoked" : available ? "downloadable" : "unpublished",
      revocationReason: hit.revoke_reason ?? hit.revocationReason ?? null,
      label: hit.label || row.label,
    };
  });
}

function renderStatusBadge(status: ArtifactAvailabilityStatus) {
  if (status === "downloadable") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2 py-0.5 text-[10px] font-semibold text-emerald-800">
        <CheckCircle2 className="h-3 w-3" />
        可下载
      </span>
    );
  }
  if (status === "revoked") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-rose-100 px-2 py-0.5 text-[10px] font-semibold text-rose-800">
        <AlertTriangle className="h-3 w-3" />
        已撤回
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full bg-amber-100 px-2 py-0.5 text-[10px] font-semibold text-amber-800">
      未发布
    </span>
  );
}

interface RemoteReleaseManifest {
  version?: string;
  publisher?: string;
  available_count?: number;
  org_available_count?: number;
  artifacts?: Partial<DesktopReleaseArtifact>[];
  org_artifacts?: Partial<OrgSystemReleaseArtifact>[];
}

function hasPublishedOrRevokedRelease(body: RemoteReleaseManifest | null): boolean {
  if (!body) return false;
  if ((body.available_count ?? 0) > 0 || (body.org_available_count ?? 0) > 0) {
    return true;
  }
  const hasDesktop =
    Array.isArray(body.artifacts) &&
    body.artifacts.some((a) => Boolean(a && (a.available || a.revoked || a.status === "revoked")));
  const hasOrg =
    Array.isArray(body.org_artifacts) &&
    body.org_artifacts.some((a) =>
      Boolean(a && (a.available || a.revoked || a.status === "revoked"))
    );
  return hasDesktop || hasOrg;
}

interface DesktopDownloadPanelProps {
  apiBase?: string;
  initialArtifacts?: DesktopReleaseArtifact[];
  initialOrgArtifacts?: OrgSystemReleaseArtifact[];
  initialSelectedTarget?: DesktopTargetId;
}

export default function DesktopDownloadPanel({
  apiBase,
  initialArtifacts,
  initialOrgArtifacts,
  initialSelectedTarget,
}: DesktopDownloadPanelProps = {}) {
  const [suggested, setSuggested] = useState<DesktopTargetId | null>(() => guessTarget());
  const userPickedTargetRef = useRef(false);
  const base = RELEASES_BASE.replace(/\/$/, "");
  const cleanApiBase = typeof apiBase === "string" ? apiBase.trim().replace(/\/+$/, "") : "";
  const [artifacts, setArtifacts] = useState<DesktopReleaseArtifact[]>(
    initialArtifacts ?? DESKTOP_ARTIFACTS_FALLBACK
  );
  const [orgArtifacts, setOrgArtifacts] = useState<OrgSystemReleaseArtifact[]>(
    initialOrgArtifacts ?? ORG_SYSTEM_ARTIFACTS_FALLBACK
  );
  const [selectedTarget, setSelectedTarget] = useState<DesktopTargetId>(
    initialSelectedTarget ?? suggested ?? "darwin-arm64"
  );
  const [manifestVersion, setManifestVersion] = useState(DESKTOP_RELEASE_VERSION);
  const [publisher, setPublisher] = useState(DESKTOP_PUBLISHER);
  const [manifestStatus, setManifestStatus] = useState<
    "loading" | "ok" | "missing"
  >(initialArtifacts ? "ok" : "loading");

  useEffect(() => {
    let cancelled = false;
    void detectHighEntropyTarget().then((detected) => {
      if (cancelled || !detected) return;
      setSuggested(detected);
      if (!initialSelectedTarget && !userPickedTargetRef.current) {
        setSelectedTarget(detected);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [initialSelectedTarget]);

  useEffect(() => {
    if (initialArtifacts) return;
    let cancelled = false;
    const fetchManifestJson = async (url: string): Promise<RemoteReleaseManifest | null> => {
      try {
        const resp = await fetch(url, { cache: "no-store" });
        if (!resp.ok) return null;
        return (await resp.json()) as RemoteReleaseManifest;
      } catch {
        return null;
      }
    };

    setManifestStatus("loading");
    void (async () => {
      let chosen: RemoteReleaseManifest | null = null;
      let effectiveApiBase: string | undefined = cleanApiBase || undefined;

      if (cleanApiBase) {
        const cloudBody = await fetchManifestJson(`${cleanApiBase}/v1/releases/manifest.json`);
        if (hasPublishedOrRevokedRelease(cloudBody)) {
          chosen = cloudBody;
        } else {
          const staticBody = await fetchManifestJson(`${base}/manifest.json`);
          if (hasPublishedOrRevokedRelease(staticBody)) {
            chosen = staticBody;
            effectiveApiBase = undefined;
          } else {
            chosen = cloudBody ?? staticBody;
            if (!cloudBody) effectiveApiBase = undefined;
          }
        }
      } else {
        chosen = await fetchManifestJson(`${base}/manifest.json`);
        effectiveApiBase = undefined;
      }

      if (cancelled) return;
      if (!chosen) {
        setManifestStatus("missing");
        return;
      }
      if (chosen.version) setManifestVersion(String(chosen.version));
      if (chosen.publisher) setPublisher(String(chosen.publisher));
      setArtifacts(mergeManifest(DESKTOP_ARTIFACTS_FALLBACK, chosen.artifacts, effectiveApiBase));
      if (Array.isArray(chosen.org_artifacts)) {
        setOrgArtifacts(
          mergeOrgManifest(ORG_SYSTEM_ARTIFACTS_FALLBACK, chosen.org_artifacts, effectiveApiBase)
        );
      }
      setManifestStatus("ok");
    })();

    return () => {
      cancelled = true;
    };
  }, [base, cleanApiBase, initialArtifacts]);

  const availableCount = useMemo(
    () => artifacts.filter((a) => isArtifactClickableDownload(a)).length,
    [artifacts]
  );
  const revokedCount = useMemo(
    () => artifacts.filter((a) => resolveArtifactStatus(a) === "revoked").length,
    [artifacts]
  );
  const orgAvailableCount = useMemo(
    () => orgArtifacts.filter((a) => isArtifactClickableDownload(a)).length,
    [orgArtifacts]
  );
  const activeTarget = useMemo(
    () => artifacts.find((a) => a.id === selectedTarget) ?? artifacts[0],
    [artifacts, selectedTarget]
  );
  const activeTargetStatus = activeTarget ? resolveArtifactStatus(activeTarget) : "unpublished";
  const activeTargetHref = activeTarget
    ? activeTarget.downloadUrl || `${base}/${activeTarget.filename}`
    : "";

  return (
    <section
      className="space-y-5 rounded-2xl border border-emerald-200 bg-white p-5 shadow-sm"
      data-testid="desktop-download-panel"
    >
      {/* Top Honesty Header */}
      <div className="space-y-2.5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-emerald-600 text-white">
              <MonitorSmartphone className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                软件下载中心（免费个人客户端 / 独立私有组织系统分离分发）
              </h2>
              <p className="mt-1 text-xs text-slate-600">
                公开个人客户端免登录、100% 免费且不限量；独立私有组织系统以可验证节点交付包分发。模板市场里的「立即下载」是{" "}
                <strong>.tplpkg 项目模板</strong>，不是本软件安装包。
              </p>
              <p className="mt-1 text-[11px] text-slate-500">
                候选版本：{manifestVersion} · 发布者：{publisher}
                {suggested ? ` · 自动建议适配 ${suggested}` : ""}
                {manifestStatus === "loading"
                  ? " · 正在读取发布清单"
                  : manifestStatus === "missing"
                    ? " · 清单不可达（仍可看说明与校验步骤；与本机代理无关）"
                    : availableCount === 0
                      ? " · 清单已加载，签名安装包尚未发布（G3）"
                      : ` · 桌面已发布 ${availableCount}/6 平台`}
                {revokedCount > 0 ? ` · 已撤回 ${revokedCount} 项` : ""}
              </p>
            </div>
          </div>
        </div>

        <div
          className="grid gap-2 sm:grid-cols-3"
          data-testid="portal-honesty-triad"
        >
          <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 p-2.5 text-[11px] text-emerald-950">
            <div className="font-semibold">本机免费可用</div>
            <p className="mt-0.5 text-emerald-900/80">
              免登录：项目管理、容器环境、官方模板试用、CLI/MCP。不依赖本页下载包。
            </p>
          </div>
          <div className="rounded-lg border border-sky-200 bg-sky-50/70 p-2.5 text-[11px] text-sky-950">
            <div className="font-semibold">会员权益（Mock 可测）</div>
            <p className="mt-0.5 text-sky-900/80">
              组织节点授权与中继流量在账单区演练；第三方支付继续 Mock，不接真实商户。
            </p>
          </div>
          {availableCount > 0 || orgAvailableCount > 0 ? (
            <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 p-2.5 text-[11px] text-emerald-950">
              <div className="font-semibold">官方签名安装包已就绪</div>
              <p className="mt-0.5 text-emerald-900/80">
                当前渠道已开放桌面客户端 {availableCount}/{artifacts.length} 平台与独立组织系统{" "}
                {orgAvailableCount}/{orgArtifacts.length} 项离线交付包，请核对下方 SHA-256 后安装。
              </p>
            </div>
          ) : (
            <div className="rounded-lg border border-amber-200 bg-amber-50/70 p-2.5 text-[11px] text-amber-950">
              <div className="font-semibold">签名安装包未开放</div>
              <p className="mt-0.5 text-amber-900/80">
                六平台签名/公证属生产门禁；下方 <code>available:false</code>{" "}
                表示尚未提供，不是本机功能不可用。
              </p>
            </div>
          )}
        </div>
      </div>

      {/* Primary Split Layout: Personal Free Desktop Client vs Independent Private Org System */}
      <div className="grid gap-4 lg:grid-cols-12">
        {/* Card A: Free Personal Desktop Client (No Login) */}
        <div
          data-testid="download-center-personal-card"
          className="space-y-4 rounded-2xl border border-emerald-200 bg-emerald-50/30 p-4 lg:col-span-7"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <MonitorSmartphone className="h-4 w-4 text-emerald-700" />
              <h3 className="text-sm font-bold text-slate-900">
                免费个人桌面客户端（免登录）
              </h3>
            </div>
            <span className="rounded-full bg-emerald-100 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-800">
              可下载 {availableCount} / 未发布 {artifacts.length - availableCount - revokedCount}
              {revokedCount > 0 ? ` / 已撤回 ${revokedCount}` : ""}
            </span>
          </div>

          {/* Auto-suggested + Manual OS/Arch Switcher */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-600">
              <span className="font-semibold text-slate-800">
                选择操作系统与 CPU 架构（可手动切换 Apple Silicon / Intel / Windows ARM64 / Linux .deb）：
              </span>
              {suggested && (
                <span className="rounded bg-emerald-100 px-2 py-0.5 font-mono text-[10px] text-emerald-800">
                  自动建议：{suggested}
                </span>
              )}
            </div>
            <div
              data-testid="download-arch-switch"
              className="flex flex-wrap gap-1.5"
            >
              {artifacts.map((art) => {
                const isSelected = activeTarget?.id === art.id;
                const isSuggested = suggested === art.id;
                return (
                  <button
                    key={art.id}
                    type="button"
                    data-testid={`download-arch-btn-${art.id}`}
                    onClick={() => {
                      userPickedTargetRef.current = true;
                      setSelectedTarget(art.id);
                    }}
                    className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
                      isSelected
                        ? "border-slate-900 bg-slate-900 text-white"
                        : "border-slate-200 bg-white text-slate-700 hover:bg-slate-100"
                    }`}
                  >
                    {art.label}
                    {isSuggested ? " · 推荐" : ""}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Highlighted Active Target Detail + SHA-256 Verification Command */}
          {activeTarget && (
            <div
              data-testid="download-selected-target-detail"
              className="space-y-2.5 rounded-xl border border-slate-200 bg-white p-3.5 text-xs"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-bold text-slate-900">{activeTarget.label}</span>
                    {renderStatusBadge(activeTargetStatus)}
                  </div>
                  <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                    {activeTarget.filename} · 文件大小：{activeTarget.sizeLabel}
                  </div>
                </div>
                <div>
                  {isArtifactClickableDownload(activeTarget) ? (
                    <a
                      href={activeTargetHref}
                      data-testid={`download-link-${activeTarget.id}`}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-1.5 font-semibold text-white hover:bg-slate-800"
                    >
                      <Download className="h-3.5 w-3.5" />
                      下载安装包（{activeTarget.sizeLabel}）
                    </a>
                  ) : (
                    <span
                      data-testid={`download-disabled-${activeTarget.id}`}
                      className={`inline-flex rounded-lg border px-3 py-1.5 font-medium ${
                        activeTargetStatus === "revoked"
                          ? "border-rose-200 bg-rose-50 text-rose-700"
                          : "border-slate-200 bg-slate-50 text-slate-500"
                      }`}
                    >
                      {activeTargetStatus === "revoked"
                        ? "已撤回（已禁止下载）"
                        : "未发布（暂不可下载）"}
                    </span>
                  )}
                </div>
              </div>

              {activeTarget.osRequirement && (
                <div className="text-[11px] text-slate-700">
                  <strong>系统要求：</strong>
                  {activeTarget.osRequirement}
                </div>
              )}
              {activeTarget.packageNote && (
                <div className="text-[11px] text-slate-600">{activeTarget.packageNote}</div>
              )}
              {activeTargetStatus === "revoked" && (
                <div className="rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-800">
                  该目标版本已被撤回，已禁止签发下载链接。
                  {activeTarget.revocationReason ? `原因：${activeTarget.revocationReason}` : ""}
                </div>
              )}

              <div className="space-y-1 rounded-lg border border-slate-200 bg-slate-50 p-2.5">
                <div className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-800">
                  <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
                  SHA-256 校验值与本地核验命令
                </div>
                {activeTarget.sha256 ? (
                  <div className="break-all font-mono text-[10px] text-slate-700">
                    SHA-256: {activeTarget.sha256}
                  </div>
                ) : (
                  <div className="text-[11px] text-amber-700">
                    尚未提供该平台的签名发布包（G3 候选验收通过后回填不可变 SHA-256）。
                  </div>
                )}
                <pre
                  data-testid="download-sha256-verify-cmd"
                  className="overflow-x-auto rounded bg-slate-900 px-2.5 py-1.5 font-mono text-[10px] text-emerald-300"
                >
                  {buildSha256VerifyCommand(activeTarget.id, activeTarget.filename)}
                </pre>
              </div>
            </div>
          )}

          {/* Full 6-Target Honest Matrix */}
          <div className="grid gap-2 sm:grid-cols-2" data-testid="desktop-artifacts-grid">
            {artifacts.map((art) => {
              const href = art.downloadUrl || `${base}/${art.filename}`;
              const status = resolveArtifactStatus(art);
              const clickable = isArtifactClickableDownload(art);
              const highlight = activeTarget?.id === art.id;
              return (
                <div
                  key={art.id}
                  data-testid={`desktop-artifact-card-${art.id}`}
                  data-status={status}
                  className={`rounded-xl border p-3 text-xs ${
                    highlight
                      ? "border-emerald-300 bg-white shadow-xs"
                      : "border-slate-200 bg-white/80"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-900">{art.label}</span>
                    {renderStatusBadge(status)}
                  </div>
                  <div className="mt-1 font-mono text-[10px] text-slate-500">
                    {art.filename} · {art.sizeLabel}
                  </div>
                  {art.osRequirement && (
                    <div className="mt-0.5 text-[10px] text-slate-500">
                      {art.osRequirement}
                    </div>
                  )}
                  {art.sha256 ? (
                    <div className="mt-1 break-all font-mono text-[10px] text-slate-500">
                      SHA-256: {art.sha256}
                    </div>
                  ) : (
                    <div className="mt-1 text-[10px] text-amber-700">
                      {status === "revoked"
                        ? "已撤回，禁止下载。"
                        : "未发布签名安装包（不可点击下载）。"}
                    </div>
                  )}
                  <div className="mt-2">
                    {clickable ? (
                      <a
                        href={href}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 font-semibold text-white hover:bg-slate-800"
                      >
                        <Download className="h-3.5 w-3.5" />
                        下载（{art.sizeLabel}）
                      </a>
                    ) : (
                      <span className="inline-flex rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 font-medium text-slate-500">
                        {status === "revoked" ? "已撤回" : "未发布"}
                      </span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Card B: Independent Private Organization System (Node Deployment Packages) */}
        <div
          data-testid="download-center-org-card"
          className="space-y-4 rounded-2xl border border-indigo-200 bg-indigo-50/30 p-4 lg:col-span-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Building2 className="h-4 w-4 text-indigo-700" />
              <h3 className="text-sm font-bold text-slate-900">
                独立私有组织系统（节点部署包）
              </h3>
            </div>
            <span className="rounded-full bg-indigo-100 px-2.5 py-0.5 text-[11px] font-semibold text-indigo-800">
              可下载 {orgAvailableCount}/{orgArtifacts.length}
            </span>
          </div>

          <p className="text-xs leading-relaxed text-slate-600">
            面向企业与团队自托管独立组织后台（<code>org-server</code> + 内嵌管理面板{" "}
            <code>/console</code>）。优先提供固定摘要的容器离线包与配套迁移/恢复说明；绝不将官网自身编排栈（
            <code>deploy/docker-compose.prod.yml</code>）充当组织安装包。节点部署包获取与节点商业许可激活相互独立，不收集组织成员身份或业务数据。
          </p>

          <div className="space-y-2" data-testid="org-artifacts-list">
            {orgArtifacts.map((art) => {
              const status = resolveArtifactStatus(art);
              const clickable = isArtifactClickableDownload(art);
              const href = art.downloadUrl || `${base}/${art.filename}`;
              return (
                <div
                  key={art.id}
                  data-testid={`org-artifact-card-${art.id}`}
                  data-status={status}
                  className="space-y-1.5 rounded-xl border border-indigo-200/80 bg-white p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 font-semibold text-slate-900">
                      <Server className="h-3.5 w-3.5 text-indigo-600" />
                      {art.label}
                    </span>
                    {renderStatusBadge(status)}
                  </div>
                  <div className="font-mono text-[10px] text-slate-500">
                    {art.filename} · {art.sizeLabel}
                  </div>
                  <div className="text-[11px] text-slate-600">{art.osRequirement}</div>
                  {art.sha256 ? (
                    <div className="break-all font-mono text-[10px] text-slate-500">
                      SHA-256: {art.sha256}
                    </div>
                  ) : (
                    <div className="text-[10px] text-amber-700">
                      {status === "revoked"
                        ? "该节点交付包已撤回，禁止下载。"
                        : "未发布可验证节点离线包（待签名与恢复演练验收后上架）。"}
                    </div>
                  )}
                  <div className="pt-1">
                    {clickable ? (
                      <a
                        href={href}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-700 px-3 py-1.5 font-semibold text-white hover:bg-indigo-800"
                      >
                        <Download className="h-3.5 w-3.5" />
                        下载节点部署包（{art.sizeLabel}）
                      </a>
                    ) : (
                      <span className="inline-flex rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 font-medium text-slate-500">
                        {status === "revoked" ? "已撤回" : "未发布"}
                      </span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>

          <div className="rounded-xl border border-indigo-200 bg-white p-3 text-[11px] leading-relaxed text-slate-600 space-y-1">
            <div className="flex items-center gap-1.5 font-semibold text-indigo-950">
              <Terminal className="h-3.5 w-3.5 text-indigo-600" />
              节点离线核验与初始化步骤
            </div>
            <p>
              1. 核对离线包 SHA-256（<code>sha256sum</code> / <code>shasum -a 256</code>）与版本兼容矩阵；
              2. 以独立非 root 用户（UID 10001）启动 <code>org-server</code> 并挂载持久卷；
              3. 在本地访问 <code>/v1/org/info</code> 获取节点标识，再于官网签发纯节点授权证书并导入激活（不限内部成员人数）。
            </p>
          </div>
        </div>
      </div>

      {/* Offline Package & Known-Issues / Retry Guidance */}
      <div className="grid gap-3 md:grid-cols-2">
        <div
          data-testid="download-offline-instructions"
          className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-[11px] leading-relaxed text-slate-600"
        >
          <strong className="text-slate-800">离线包、校验与安装 / 卸载说明：</strong>
          无外网环境可先在联网终端下载对应平台签名包并核对上方 SHA-256（macOS 执行{" "}
          <code>shasum -a 256</code>，Windows 执行 <code>certutil -hashfile ... SHA256</code>，Linux 执行{" "}
          <code>sha256sum</code>），再通过内网介质拷贝冷装。升级请走同一渠道的签名更新清单；卸载桌面应用默认保留本机项目目录与数据卷，绝不误删其他工作空间。
        </div>
        <div
          data-testid="download-known-issues-guidance"
          className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-[11px] leading-relaxed text-slate-600"
        >
          <strong className="text-slate-800">已知问题与下载失败重试指引：</strong>
          若下载中断请重新发起并核对最终文件大小与 SHA-256，勿使用截断文件安装；遇到 macOS Gatekeeper 或 Windows SmartScreen 提示时，请核对发布者签名与本页摘要，勿从非官方镜像站下载。Linux 当前仅提供经验证的{" "}
          <code>.deb</code> 包（Debian / Ubuntu 系），其他发行版请等待后续对应验证包。
        </div>
      </div>
    </section>
  );
}
