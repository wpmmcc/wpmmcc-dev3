import { useCallback, useEffect, useRef, useState } from "react";
import {
  Building2,
  CheckCircle2,
  Copy,
  FileText,
  Globe,
  RefreshCw,
  RotateCcw,
  Server,
  Shield,
} from "lucide-react";
import {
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
  type FadePublicOrgTemplateItem,
  type FadeReleaseCatalogItem,
} from "../api";

interface Props {
  apiBase: string;
  token: string | null;
  onNotify: (message: string, tone?: "success" | "error" | "info") => void;
}

export default function FadeOrgInstanceLicensePanel({ apiBase, token, onNotify }: Props) {
  const [instanceIdInput, setInstanceIdInput] = useState("");
  const sandbox = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i.test(apiBase);
  const [instances, setInstances] = useState<FadeOrgInstanceRecord[]>([]);
  const [releases, setReleases] = useState<FadeReleaseCatalogItem[]>([]);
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
      setReleases(Array.isArray(relResp.releases) ? relResp.releases : []);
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
      onNotify("请输入需要激活授权的组织后台实例标识 (org_instance_id)", "error");
      return;
    }
    setBusy(true);
    try {
      const co = await checkoutFadeOrgInstance(apiBase, token, instanceIdInput.trim(), "sandbox");
      const settled = await settleFadeOrgInstanceOrder(
        apiBase,
        token,
        co.order_id,
        `notif_${co.order_id}`
      );
      onNotify(
        `组织后台实例 ${settled.org_instance_id} 授权已签发（许可证 ${settled.license_id}，购买者不自动生成组织成员账号）`,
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
        `已复制 ${inst.org_instance_id} 的 Ed25519 签名实例许可证 JSON，可前往独立 org-server 控制台导入激活`,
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
        `订单 ${res.order_id} 已退款，实例 ${orgInstanceId} 授权状态已更新为 ${res.instance_license_status}`,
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

  return (
    <section
      className="rounded-2xl border border-indigo-200 bg-gradient-to-br from-indigo-50/70 via-white to-slate-50 p-6 shadow-sm mb-6"
      data-testid="fade-org-instance-license-panel"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 mb-4">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full bg-indigo-100 px-3 py-1 text-xs font-semibold text-indigo-800 mb-2">
            <Building2 className="h-3.5 w-3.5" />
            FADE 组织后台实例授权（B01 · Q01 · Q03）
          </div>
          <h3 className="text-lg font-bold text-slate-900">
            组织后台实例（org-server）年度授权 · 正式售价待确认
          </h3>
          <p className="text-sm text-slate-600 mt-1">
            不按成员人数、项目数量、项目功能模块或应用运行主机收费。一个实例对应一个组织；官网购买者不因此获得组织管理员或成员登录身份，组织成员仅在独立部署的组织后台认证。授权到期后既有已部署业务不停服，仅限制新增变更。
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadData()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          刷新实例与版本目录
        </button>
      </div>

      <div className="grid gap-4 md:grid-cols-3 mb-5">
        <div className="md:col-span-2 rounded-xl border border-slate-200 bg-white p-4">
          <label className="block text-xs font-semibold text-slate-700 mb-1">
            目标组织后台实例 ID（部署 org-server 后在 /v1/org/info 查看）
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
              {busy ? "处理中..." : sandbox ? "沙箱签发 / 续费（不扣款）" : "正式销售尚未开放"}
            </button>
          </div>
          <p className="text-xs text-slate-500 mt-2">
            {!token ? "登录原官网账号可查询历史套餐。" : legacyCount === null
              ? "历史套餐对账结果暂不可用。"
              : `历史套餐共 ${legacyCount} 笔，不含实例授权和独立流量。`}
          </p>
        </div>

        <div
          className="rounded-xl border border-slate-200 bg-white p-4 space-y-2"
          data-testid="fade-release-distribution-card"
        >
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-800">
            <Server className="h-4 w-4 text-indigo-600" />
            客户端与组织后台版本分发（F08-04）
          </div>
          <p className="text-xs text-slate-600">
            已收录 {releases.length} 个跨系统架构目标（桌面客户端 {desktopReleaseCount} 项 / 独立组织后台 {orgServerReleaseCount} 项），覆盖 Windows / macOS / Linux × x64 / ARM64，支持协议版本兼容校验与升级回退，零依赖组织私有数据。
          </p>
          <div
            className="border-t border-slate-100 pt-2 text-xs text-slate-600"
            data-testid="fade-public-org-templates-card"
          >
            <span className="inline-flex items-center gap-1 font-medium text-slate-800">
              <Globe className="h-3.5 w-3.5 text-emerald-600" />
              Q07 公开审核独立模板：{publicOrgTemplates.length} 项
            </span>
          </div>
        </div>
      </div>

      {instances.length > 0 && (
        <div className="space-y-2" data-testid="fade-org-instances-list">
          {instances.map((inst) => (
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
                <span className="text-slate-500">到期: {inst.expires_at}</span>
                <span className="inline-flex items-center gap-1 text-amber-700">
                  <Shield className="h-3.5 w-3.5" />
                  购买者无默认组织成员身份
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {sandbox && token && inst.status === "issued" && (
                  <form className="flex flex-wrap gap-2" onSubmit={async (event) => {
                    event.preventDefault();
                    const form = new FormData(event.currentTarget);
                    const key = String(form.get("publicKey") ?? "").trim();
                    const proof = String(form.get("proof") ?? "").trim();
                    if (!key || !proof || !window.confirm(`确认将 ${inst.org_instance_id} 绑定至组织公钥 ${key}？请先与管理员核对。`)) return;
                    setBusy(true);
                    try {
                      await confirmFadeActivation(apiBase, token, inst, key, proof);
                      await loadData();
                      onNotify("已确认实例公钥绑定。", "success");
                    } catch (error) {
                      onNotify(error instanceof Error ? error.message : String(error), "error");
                    } finally {
                      setBusy(false);
                    }
                  }}>
                    <input required name="publicKey" aria-label="组织公钥" placeholder="org_public_key_b64" maxLength={44} />
                    <input required name="proof" aria-label="激活证明" placeholder="activation_signature_b64" maxLength={88} />
                    <button type="submit" disabled={busy}>确认绑定实例</button>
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
          ))}
        </div>
      )}
    </section>
  );
}
