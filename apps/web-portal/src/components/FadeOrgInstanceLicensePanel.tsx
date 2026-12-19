import { useCallback, useEffect, useRef, useState } from "react";
import {
  Building2,
  CheckCircle2,
  Copy,
  FileText,
  Globe,
  Plus,
  RefreshCw,
  RotateCcw,
  Server,
  Shield,
  Users,
} from "lucide-react";
import {
  ORG_LICENSE_V2_FEATURE_LABELS,
  checkoutFadeOrgInstance,
  checkoutFadeOrgInstanceSeats,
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

const SEAT_PRESETS = [5, 10, 25, 50, 100];

export default function FadeOrgInstanceLicensePanel({ apiBase, token, onNotify }: Props) {
  const [instanceIdInput, setInstanceIdInput] = useState("");
  const [seatCountInput, setSeatCountInput] = useState<number>(10);
  const [addonSeatsByInstance, setAddonSeatsByInstance] = useState<Record<string, number>>({});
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
    const seats = Math.max(1, Math.floor(seatCountInput || 1));
    setBusy(true);
    try {
      const co = await checkoutFadeOrgInstance(
        apiBase,
        token,
        instanceIdInput.trim(),
        "sandbox",
        seats
      );
      const settled = await settleFadeOrgInstanceOrder(
        apiBase,
        token,
        co.order_id,
        `notif_${co.order_id}`
      );
      onNotify(
        `组织后台实例 ${settled.org_instance_id} 授权已签发（许可证 ${settled.license_id}，席位上限 ${settled.seat_limit ?? seats}，购买者不自动生成组织成员账号）`,
        "success"
      );
      await loadData();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setBusy(false);
    }
  };

  const handleAddSeatsAndSettle = async (orgInstanceId: string) => {
    if (!token) return;
    const addSeats = Math.max(1, Math.floor(addonSeatsByInstance[orgInstanceId] || 5));
    setBusy(true);
    try {
      const co = await checkoutFadeOrgInstanceSeats(
        apiBase,
        token,
        orgInstanceId,
        addSeats,
        "sandbox"
      );
      const settled = await settleFadeOrgInstanceOrder(
        apiBase,
        token,
        co.order_id,
        `notif_${co.order_id}`
      );
      onNotify(
        `实例 ${settled.org_instance_id} 已增购 ${addSeats} 个账号席位，当前席位上限更新为 ${settled.seat_limit ?? co.projected_seat_limit ?? "—"}`,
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
            FADE 组织授权 · 实例授权 + 账号席位 / Instance License + Account Seats
          </div>
          <h3 className="text-lg font-bold text-slate-900">
            组织后台实例（org-server）年度授权 + 账号席位 · 正式售价待确认
          </h3>
          <p className="text-sm text-slate-600 mt-1">
            组织版按「实例授权 + 账号席位」计费，不按项目数量、功能模块或应用运行主机收费。一个实例对应一个独立组织后台；官网购买者不因此获得组织管理员或成员登录身份，组织成员仅在独立部署的组织后台认证。授权到期后既有已部署业务不停服，仅限制新增变更。
          </p>
          <div className="mt-2 flex flex-wrap items-center gap-1.5" data-testid="fade-org-included-features">
            <span className="text-xs font-semibold text-slate-700">实例内置全量组织能力：</span>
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
          刷新实例与版本目录
        </button>
      </div>

      <div className="grid gap-4 md:grid-cols-3 mb-5">
        <div className="md:col-span-2 rounded-xl border border-slate-200 bg-white p-4 space-y-3">
          <div>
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
                disabled={busy || !sandbox || !token || !instanceIdInput.trim() || seatCountInput < 1}
                onClick={() => void handlePurchaseAndSettle()}
                data-testid="fade-org-instance-buy-btn"
                className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
              >
                {busy ? "处理中..." : sandbox ? "沙箱签发 / 续费（不扣款）" : "正式销售尚未开放"}
              </button>
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
              <label className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-700">
                <Users className="h-3.5 w-3.5 text-indigo-600" />
                账号席位上限（Account Seats）
              </label>
              <span className="text-[11px] text-slate-500">
                包含：MCP 网关、堡垒机、工作流、Git 权限、组织模板
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {SEAT_PRESETS.map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => setSeatCountInput(preset)}
                  className={`rounded-md border px-2.5 py-1 text-xs font-semibold transition ${
                    seatCountInput === preset
                      ? "border-indigo-600 bg-indigo-600 text-white"
                      : "border-slate-300 bg-white text-slate-700 hover:bg-slate-100"
                  }`}
                >
                  {preset} 席位
                </button>
              ))}
              <input
                type="number"
                min={1}
                max={100000}
                step={1}
                value={seatCountInput}
                onChange={(e) => setSeatCountInput(Math.max(1, Math.floor(Number(e.target.value) || 1)))}
                data-testid="fade-org-seat-count-input"
                aria-label="组织账号席位数量"
                className="w-24 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-900"
              />
            </div>
          </div>

          <p className="text-xs text-slate-500">
            {!token ? "登录原官网账号可查询历史套餐。" : legacyCount === null
              ? "历史套餐对账结果暂不可用。"
              : `历史套餐共 ${legacyCount} 笔（保留至到期），不含实例授权和独立流量。`}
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
          {instances.map((inst) => {
            const payload = (inst.signed_license as { payload?: { seat_limit?: number; included_features?: string[] } } | null)?.payload;
            const seatLimit = inst.seat_limit ?? payload?.seat_limit ?? null;
            const features = inst.included_features?.length
              ? inst.included_features
              : payload?.included_features ?? [];
            const addonVal = addonSeatsByInstance[inst.org_instance_id] ?? 5;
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
                    className="inline-flex items-center gap-1 rounded bg-indigo-50 px-2 py-0.5 font-semibold text-indigo-800"
                    data-testid={`fade-org-instance-seats-${inst.license_id}`}
                  >
                    <Users className="h-3 w-3" />
                    席位上限: {seatLimit ?? "v1 不限/旧版"}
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
                  {sandbox && token && (inst.status === "issued" || inst.status === "activated") && (
                    <div className="inline-flex items-center gap-1 rounded border border-indigo-200 bg-indigo-50/70 px-2 py-0.5">
                      <input
                        type="number"
                        min={1}
                        max={100000}
                        step={1}
                        value={addonVal}
                        onChange={(e) =>
                          setAddonSeatsByInstance((prev) => ({
                            ...prev,
                            [inst.org_instance_id]: Math.max(1, Math.floor(Number(e.target.value) || 1)),
                          }))
                        }
                        aria-label={`为 ${inst.org_instance_id} 增购席位数`}
                        className="w-16 rounded border border-indigo-200 bg-white px-1.5 py-0.5 text-xs font-semibold text-slate-900"
                      />
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void handleAddSeatsAndSettle(inst.org_instance_id)}
                        data-testid={`fade-org-instance-add-seats-${inst.license_id}`}
                        className="inline-flex items-center gap-1 rounded bg-indigo-600 px-2 py-0.5 font-medium text-white hover:bg-indigo-700 disabled:opacity-50"
                      >
                        <Plus className="h-3 w-3" />
                        增购席位
                      </button>
                    </div>
                  )}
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
            );
          })}
        </div>
      )}
    </section>
  );
}
