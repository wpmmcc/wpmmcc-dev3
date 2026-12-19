import { useCallback, useEffect, useRef, useState } from "react";
import {
  Building2,
  CalendarClock,
  CheckCircle2,
  Copy,
  Download,
  FileText,
  Globe,
  RefreshCw,
  RotateCcw,
  Server,
  Shield,
} from "lucide-react";
import {
  ORG_LICENSE_V2_FEATURE_LABELS,
  checkoutFadeOrgInstance,
  confirmFadeActivation,
  fetchApprovedPublicOrgTemplates,
  fetchFadeReleaseCatalog,
  fetchLegacyBillingReconciliation,
  fetchOrderInvoice,
  formatMoney,
  listFadeOrgInstances,
  refundFadeOrgInstanceOrder,
  settleFadeOrgInstanceOrder,
  type FadeOrgInstanceRecord,
  type FadeOrgLicenseAction,
  type FadePublicOrgTemplateItem,
  type FadeReleaseCatalogItem,
} from "../api";

interface Props {
  apiBase: string;
  token: string | null;
  onNotify: (message: string, tone?: "success" | "error" | "info") => void;
}

export type OrgReleaseArtifactStatus = "downloadable" | "unpublished" | "revoked";

export type ExtendedFadeReleaseCatalogItem = FadeReleaseCatalogItem & {
  status?: string | null;
  revoked?: boolean;
  sha256?: string | null;
  download_url?: string | null;
  size_bytes?: number | null;
  size_label?: string | null;
  revocation_reason?: string | null;
};

export interface ReleaseCatalogSummaryCounts {
  indexed_count: number;
  downloadable_count: number;
  revoked_count: number;
  unpublished_count: number;
}

/** O05: Classify each release catalog item honestly; catalogued-only rows are NEVER downloadable. */
export function classifyOrgReleaseArtifact(
  item: ExtendedFadeReleaseCatalogItem
): OrgReleaseArtifactStatus {
  if (item.revoked || item.status === "revoked") {
    return "revoked";
  }
  const hasVerifiedDigest = typeof item.sha256 === "string" && item.sha256.trim().length > 0;
  const blockedStatus =
    item.status === "unpublished" ||
    item.status === "catalogued" ||
    item.status === "pending" ||
    item.status === "draft";
  if (Boolean(item.signed_installer_available) && hasVerifiedDigest && !blockedStatus) {
    return "downloadable";
  }
  return "unpublished";
}

/** O05: Compute honest separated counts for 已收录 (indexed_count) / 可下载 (downloadable_count) / 已撤回 (revoked_count). */
export function summarizeReleaseCatalog(
  releases: readonly ExtendedFadeReleaseCatalogItem[],
  serverCounts?: Partial<ReleaseCatalogSummaryCounts> | null
): ReleaseCatalogSummaryCounts {
  if (releases.length > 0) {
    let downloadable = 0;
    let revoked = 0;
    for (const item of releases) {
      const st = classifyOrgReleaseArtifact(item);
      if (st === "downloadable") downloadable += 1;
      else if (st === "revoked") revoked += 1;
    }
    const indexed_count =
      typeof serverCounts?.indexed_count === "number"
        ? Math.max(serverCounts.indexed_count, releases.length)
        : releases.length;
    const downloadable_count = downloadable;
    const revoked_count = revoked;
    const unpublished_count = Math.max(0, indexed_count - downloadable_count - revoked_count);
    return {
      indexed_count,
      downloadable_count,
      revoked_count,
      unpublished_count,
    };
  }
  const indexed_count =
    typeof serverCounts?.indexed_count === "number" ? Math.max(0, serverCounts.indexed_count) : 0;
  const downloadable_count =
    typeof serverCounts?.downloadable_count === "number"
      ? Math.max(0, Math.min(serverCounts.downloadable_count, indexed_count))
      : 0;
  const revoked_count =
    typeof serverCounts?.revoked_count === "number"
      ? Math.max(0, Math.min(serverCounts.revoked_count, indexed_count))
      : 0;
  const unpublished_count = Math.max(0, indexed_count - downloadable_count - revoked_count);
  return {
    indexed_count,
    downloadable_count,
    revoked_count,
    unpublished_count,
  };
}

const PERIOD_PRESETS_YEARS = [1, 2, 3];

export default function FadeOrgInstanceLicensePanel({ apiBase, token, onNotify }: Props) {
  const [instanceIdInput, setInstanceIdInput] = useState("");
  const [periodYears, setPeriodYears] = useState<number>(1);
  const [licenseAction, setLicenseAction] = useState<FadeOrgLicenseAction>("purchase");
  const sandbox = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i.test(apiBase);
  const [instances, setInstances] = useState<FadeOrgInstanceRecord[]>([]);
  const [releases, setReleases] = useState<ExtendedFadeReleaseCatalogItem[]>([]);
  const [releaseServerCounts, setReleaseServerCounts] =
    useState<Partial<ReleaseCatalogSummaryCounts> | null>(null);
  const [publicOrgTemplates, setPublicOrgTemplates] = useState<FadePublicOrgTemplateItem[]>([]);
  const [legacyCount, setLegacyCount] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const request = useRef(0);

  const loadData = useCallback(async () => {
    const current = ++request.current;
    try {
      const [relResp, pubTplResp] = await Promise.all([
        fetchFadeReleaseCatalog(apiBase),
        fetchApprovedPublicOrgTemplates(apiBase).catch(() => ({ ok: true, public_templates: [] })),
      ]);
      if (current !== request.current) return;
      const extendedRelResp = relResp as {
        ok: boolean;
        releases?: ExtendedFadeReleaseCatalogItem[];
        indexed_count?: number;
        downloadable_count?: number;
        revoked_count?: number;
      };
      setReleases(Array.isArray(extendedRelResp.releases) ? extendedRelResp.releases : []);
      setReleaseServerCounts({
        indexed_count: extendedRelResp.indexed_count,
        downloadable_count: extendedRelResp.downloadable_count,
        revoked_count: extendedRelResp.revoked_count,
      });
      setPublicOrgTemplates(
        Array.isArray(pubTplResp.public_templates) ? pubTplResp.public_templates : []
      );
      if (token) {
        const [instResp, reconResp] = await Promise.all([
          listFadeOrgInstances(apiBase, token),
          fetchLegacyBillingReconciliation(apiBase, token),
        ]);
        if (current !== request.current) return;
        setInstances(Array.isArray(instResp.instances) ? instResp.instances : []);
        setLegacyCount(
          Array.isArray(reconResp.legacy_seat_or_module_orders)
            ? reconResp.legacy_seat_or_module_orders.length
            : null
        );
      } else {
        setInstances([]);
      }
    } catch {
      if (current === request.current) {
        setInstances([]);
        setLegacyCount(null);
      }
    }
  }, [apiBase, token]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handlePurchaseAndSettle = async () => {
    if (!token) {
      onNotify("请先登录官网购买账号（注：官网账号与组织内部成员账号完全独立）", "info");
      return;
    }
    if (!instanceIdInput.trim()) {
      onNotify("请输入需要激活授权的组织后台节点标识 (org_instance_id)", "error");
      return;
    }
    const years = Math.min(5, Math.max(1, Math.floor(periodYears || 1)));
    setBusy(true);
    try {
      const co = await checkoutFadeOrgInstance(
        apiBase,
        token,
        instanceIdInput.trim(),
        "sandbox",
        { periodYears: years, licenseAction }
      );
      const settled = await settleFadeOrgInstanceOrder(
        apiBase,
        token,
        co.order_id,
        `notif_${co.order_id}`
      );
      onNotify(
        `组织后台节点 ${settled.org_instance_id} 授权已签发（许可证 ${settled.license_id} · 节点授权不限内部成员人数 · ${years} 年有效期 · 购买者不自动生成组织成员账号）`,
        "success"
      );
      await loadData();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setBusy(false);
    }
  };

  const handleViewInvoice = async (orderId: string) => {
    if (!token) return;
    try {
      const inv = await fetchOrderInvoice(apiBase, token, orderId);
      onNotify(
        `发票 ${inv.invoice_number} · 原额 ${formatMoney(inv.amount_cents, inv.currency)} · 已退 ${formatMoney(inv.refunded_amount_cents, inv.currency)} · 净额 ${formatMoney(inv.net_cents, inv.currency)} (${inv.status})`,
        "info"
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), "error");
    }
  };

  const handleCopySignedLicense = async (inst: FadeOrgInstanceRecord) => {
    if (!inst.signed_license || inst.status === "revoked_refunded") return;
    const raw = JSON.stringify(inst.signed_license, null, 2);
    try {
      await navigator.clipboard.writeText(raw);
      onNotify(
        `已复制 ${inst.org_instance_id} 的 Ed25519 签名节点许可证 JSON，可前往独立 org-server 控制台导入激活`,
        "success"
      );
    } catch {
      onNotify("无法写入剪贴板，请检查浏览器权限。", "error");
    }
  };

  const handleRefundInstanceOrder = async (orderId: string, orgInstanceId: string) => {
    if (!token) return;
    setBusy(true);
    try {
      const res = await refundFadeOrgInstanceOrder(apiBase, token, orderId);
      onNotify(
        `订单 ${res.order_id} 已退款，节点 ${orgInstanceId} 授权状态已更新为 ${res.instance_license_status}`,
        "info"
      );
      await loadData();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setBusy(false);
    }
  };

  const desktopReleaseCount = releases.filter((r) => r.component === "desktop_client").length;
  const orgServerReleaseCount = releases.filter((r) => r.component === "org_server").length;
  const releaseSummary = summarizeReleaseCatalog(releases, releaseServerCounts);

  return (
    <section
      className="rounded-2xl border border-indigo-200 bg-gradient-to-br from-indigo-50/70 via-white to-slate-50 p-6 shadow-sm mb-6"
      data-testid="fade-org-instance-license-panel"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 mb-4">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full bg-indigo-100 px-3 py-1 text-xs font-semibold text-indigo-800 mb-2">
            <Building2 className="h-3.5 w-3.5" />
            纯节点商业授权 · 组织后台节点授权（不限内部成员人数）
          </div>
          <h3 className="text-lg font-bold text-slate-900">
            组织后台节点授权（不限内部成员人数）· 独立 org-server 节点年费 / 续费 / 迁移
          </h3>
          <p className="text-sm text-slate-600 mt-1">
            官网仅按独立组织后台节点（org-server）与有效期计费，不再售卖成员席位配额，不按内部成员人数、项目数量或功能模块加价。一个授权绑定一个独立组织后台节点；官网购买者不因此获得组织管理员或成员登录身份，组织成员仅在独立部署的组织后台认证。授权到期后既有已部署业务不停服，仅限制新增变更。
          </p>
          <div className="mt-2 flex flex-wrap items-center gap-1.5" data-testid="fade-org-included-features">
            <span className="text-xs font-semibold text-slate-700">单节点全量包含组织能力：</span>
            {ORG_LICENSE_V2_FEATURE_LABELS.map((feat) => (
              <span
                key={feat.id}
                className="rounded-md border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[11px] font-medium text-indigo-800"
              >
                {feat.label}
              </span>
            ))}
          </div>
        </div>
        <button
          type="button"
          onClick={() => void loadData()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          刷新节点与版本目录
        </button>
      </div>

      <div className="grid gap-4 md:grid-cols-3 mb-5">
        <div className="md:col-span-2 rounded-xl border border-slate-200 bg-white p-4 space-y-3">
          <div>
            <label className="block text-xs font-semibold text-slate-700 mb-1">
              目标组织后台节点 ID（部署 org-server 后在 /v1/org/info 查看）
            </label>
            <div className="flex flex-wrap gap-2">
              <input
                type="text"
                value={instanceIdInput}
                onChange={(e) => setInstanceIdInput(e.target.value)}
                placeholder="例如 oinst_prod_01"
                data-testid="fade-org-instance-id-input"
                className="flex-1 min-w-[180px] rounded-lg border border-slate-300 px-3 py-2 text-sm"
              />
              <button
                type="button"
                disabled={busy || !sandbox || !token || !instanceIdInput.trim()}
                onClick={() => void handlePurchaseAndSettle()}
                data-testid="fade-org-instance-buy-btn"
                className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
              >
                {busy ? "处理中..." : sandbox ? "沙箱签发 / 续费节点授权（不扣款）" : "正式销售尚未开放"}
              </button>
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-700">
                <CalendarClock className="h-3.5 w-3.5 text-indigo-600" />
                节点授权周期与操作类型（不限内部成员人数）
              </label>
              <span className="text-[11px] text-emerald-700 font-medium">
                纯节点授权 · seat_limit: 不限
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {PERIOD_PRESETS_YEARS.map((years) => (
                <button
                  key={years}
                  type="button"
                  onClick={() => setPeriodYears(years)}
                  data-testid={`fade-org-period-${years}y`}
                  className={`rounded-md border px-2.5 py-1 text-xs font-semibold transition ${
                    periodYears === years
                      ? "border-indigo-600 bg-indigo-600 text-white"
                      : "border-slate-300 bg-white text-slate-700 hover:bg-slate-100"
                  }`}
                >
                  {years} 年期节点授权
                </button>
              ))}
              <select
                value={licenseAction}
                onChange={(e) => setLicenseAction(e.target.value as FadeOrgLicenseAction)}
                aria-label="节点授权业务类型"
                data-testid="fade-org-license-action-select"
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-800"
              >
                <option value="purchase">新购节点授权</option>
                <option value="renew">存量节点续费</option>
                <option value="migrate">节点迁移换绑</option>
              </select>
            </div>
          </div>

          <p className="text-xs text-slate-500">
            {!token ? "登录原官网账号可查询历史订单与存量只读证书。" : legacyCount === null
              ? "历史套餐与旧版席位订单对账结果暂不可用。"
              : `历史旧版套餐/席位订单共 ${legacyCount} 笔（只读留存供对账与查验，不再支持新增席位购买）。`}
          </p>
        </div>

        <div
          className="rounded-xl border border-slate-200 bg-white p-4 space-y-2.5"
          data-testid="fade-release-distribution-card"
        >
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-800">
            <Server className="h-4 w-4 text-indigo-600" />
            客户端与组织后台版本分发（O05 / F08-04）
          </div>
          <div
            className="grid grid-cols-3 gap-1.5 text-center text-[11px]"
            data-testid="fade-release-counts-summary"
          >
            <div
              data-testid="fade-release-indexed-count"
              className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-1.5"
            >
              <div className="text-[10px] text-slate-500">已收录</div>
              <div className="font-mono text-sm font-bold text-slate-900">
                {releaseSummary.indexed_count}
              </div>
            </div>
            <div
              data-testid="fade-release-downloadable-count"
              className="rounded-lg border border-emerald-200 bg-emerald-50 px-2 py-1.5"
            >
              <div className="text-[10px] text-emerald-700">可下载</div>
              <div className="font-mono text-sm font-bold text-emerald-900">
                {releaseSummary.downloadable_count}
              </div>
            </div>
            <div
              data-testid="fade-release-revoked-count"
              className="rounded-lg border border-rose-200 bg-rose-50 px-2 py-1.5"
            >
              <div className="text-[10px] text-rose-700">已撤回</div>
              <div className="font-mono text-sm font-bold text-rose-900">
                {releaseSummary.revoked_count}
              </div>
            </div>
          </div>
          <p className="text-[11px] leading-relaxed text-slate-600">
            目录收录目标共 {releaseSummary.indexed_count} 项（桌面客户端 {desktopReleaseCount} 项 / 独立组织后台 {orgServerReleaseCount} 项），其中真正签名验证可下载 {releaseSummary.downloadable_count} 项、已撤回 {releaseSummary.revoked_count} 项。仅「已收录」不代表安装包已发布，未签名或无校验摘要的条目绝不渲染为可下载链接；零依赖组织私有数据。
          </p>
          {releases.length > 0 && (
            <div
              data-testid="fade-release-artifact-matrix"
              className="max-h-44 space-y-1 overflow-y-auto border-t border-slate-100 pt-2 text-[11px]"
            >
              {releases.map((rel, idx) => {
                const status = classifyOrgReleaseArtifact(rel);
                const key = `${rel.component}-${rel.platform_os}-${rel.arch}-${rel.version}-${idx}`;
                const canClick = status === "downloadable" && Boolean(rel.download_url?.trim());
                return (
                  <div
                    key={key}
                    data-testid={`fade-release-row-${rel.component}-${rel.platform_os}-${rel.arch}`}
                    data-status={status}
                    className="flex items-center justify-between gap-2 rounded-lg border border-slate-100 bg-slate-50/70 px-2 py-1"
                  >
                    <div className="min-w-0 truncate">
                      <span className="font-semibold text-slate-800">
                        {rel.component === "org_server" ? "组织后台" : "桌面端"}
                      </span>{" "}
                      <span className="font-mono text-[10px] text-slate-600">
                        {rel.platform_os}/{rel.arch} · v{rel.version}
                      </span>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      {status === "downloadable" ? (
                        canClick ? (
                          <a
                            href={rel.download_url!}
                            className="inline-flex items-center gap-1 rounded bg-emerald-600 px-1.5 py-0.5 text-[10px] font-semibold text-white hover:bg-emerald-700"
                          >
                            <Download className="h-2.5 w-2.5" />
                            可下载
                          </a>
                        ) : (
                          <span className="rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-800">
                            可下载
                          </span>
                        )
                      ) : status === "revoked" ? (
                        <span className="rounded bg-rose-100 px-1.5 py-0.5 text-[10px] font-semibold text-rose-800">
                          已撤回
                        </span>
                      ) : (
                        <span className="rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-800">
                          未发布
                        </span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
          <div
            className="border-t border-slate-100 pt-2 text-xs text-slate-600 space-y-1"
            data-testid="fade-public-org-templates-card"
          >
            <div className="inline-flex items-center gap-1 font-medium text-slate-800">
              <Globe className="h-3.5 w-3.5 text-slate-500" />
              历史组织公开投稿归档（只读元数据）：{publicOrgTemplates.length} 项
            </div>
            <p className="text-[11px] text-slate-500">
              组织私库与官网公共目录严格隔离，已永久关闭组织联网投稿通道；历史归档记录仅作元数据留痕，不可下载或安装。
            </p>
          </div>
        </div>
      </div>

      {instances.length > 0 && (
        <div className="space-y-2" data-testid="fade-org-instances-list">
          {instances.map((inst) => {
            const payload = (
              inst.signed_license as {
                payload?: {
                  schema_version?: number;
                  seat_limit?: number | null;
                  included_features?: string[];
                };
              } | null
            )?.payload;
            const seatLimit = inst.seat_limit ?? payload?.seat_limit ?? null;
            const licenseModel =
              inst.license_model ??
              (seatLimit !== null
                ? "legacy_seat_bound"
                : payload?.schema_version === 1
                ? "legacy_v1_node"
                : "node_only");
            const isLegacyCert = licenseModel !== "node_only";
            const features = inst.included_features?.length
              ? inst.included_features
              : payload?.included_features ?? [];
            return (
              <div
                key={inst.license_id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white px-4 py-3 text-xs"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <CheckCircle2 className="h-4 w-4 text-emerald-600" />
                  <span className="font-semibold text-slate-900">{inst.org_instance_id}</span>
                  <span className="rounded bg-slate-100 px-2 py-0.5 text-slate-700">
                    状态: {inst.status}
                  </span>
                  <span
                    className={`inline-flex items-center gap-1 rounded px-2 py-0.5 font-semibold ${
                      isLegacyCert
                        ? "bg-amber-50 text-amber-800"
                        : "bg-indigo-50 text-indigo-800"
                    }`}
                    data-testid={`fade-org-instance-model-${inst.license_id}`}
                  >
                    {isLegacyCert
                      ? seatLimit !== null
                        ? `历史旧版证书（只读兼容 · 原记录席位 ${seatLimit}）`
                        : "历史 v1 节点证书（只读兼容）"
                      : "纯节点授权 · 不限内部成员人数"}
                  </span>
                  {features.length > 0 && (
                    <span className="text-[11px] text-slate-500">
                      功能: MCP 网关 / 堡垒机 / 工作流 / Git 权限 / 组织模板
                    </span>
                  )}
                  <span className="text-slate-500">到期: {inst.expires_at}</span>
                  <span className="inline-flex items-center gap-1 text-amber-700">
                    <Shield className="h-3.5 w-3.5" />
                    购买者无默认组织成员身份
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {sandbox && token && inst.status === "issued" && (
                    <form
                      className="flex flex-wrap gap-2"
                      onSubmit={async (event) => {
                        event.preventDefault();
                        const form = new FormData(event.currentTarget);
                        const key = String(form.get("publicKey") ?? "").trim();
                        const proof = String(form.get("proof") ?? "").trim();
                        if (
                          !key ||
                          !proof ||
                          !window.confirm(
                            `确认将 ${inst.org_instance_id} 绑定至组织公钥 ${key}？请先与管理员核对。`
                          )
                        ) {
                          return;
                        }
                        setBusy(true);
                        try {
                          await confirmFadeActivation(apiBase, token, inst, key, proof);
                          await loadData();
                          onNotify("已确认节点实例公钥绑定。", "success");
                        } catch (error) {
                          onNotify(error instanceof Error ? error.message : String(error), "error");
                        } finally {
                          setBusy(false);
                        }
                      }}
                    >
                      <input
                        required
                        name="publicKey"
                        aria-label="组织公钥"
                        placeholder="org_public_key_b64"
                        maxLength={44}
                      />
                      <input
                        required
                        name="proof"
                        aria-label="激活证明"
                        placeholder="activation_signature_b64"
                        maxLength={88}
                      />
                      <button type="submit" disabled={busy}>
                        确认绑定实例
                      </button>
                    </form>
                  )}
                  <button
                    type="button"
                    disabled={!inst.signed_license || inst.status === "revoked_refunded"}
                    onClick={() => void handleCopySignedLicense(inst)}
                    data-testid={`fade-org-instance-copy-${inst.license_id}`}
                    className="inline-flex items-center gap-1 rounded border border-slate-300 px-2.5 py-1 text-slate-700 hover:bg-slate-50"
                  >
                    <Copy className="h-3.5 w-3.5" />
                    复制签名许可证
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleViewInvoice(inst.order_id)}
                    className="inline-flex items-center gap-1 rounded border border-slate-300 px-2.5 py-1 text-slate-700 hover:bg-slate-50"
                  >
                    <FileText className="h-3.5 w-3.5" />
                    查看发票
                  </button>
                  {sandbox && inst.status !== "revoked_refunded" && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() =>
                        void handleRefundInstanceOrder(inst.order_id, inst.org_instance_id)
                      }
                      data-testid={`fade-org-instance-refund-${inst.order_id}`}
                      className="inline-flex items-center gap-1 rounded border border-rose-200 bg-rose-50 px-2.5 py-1 text-rose-700 hover:bg-rose-100 disabled:opacity-50"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      退款撤销
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
