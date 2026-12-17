import { useEffect, useMemo, useState } from "react";
import QRCode from "qrcode";
import {
  Check,
  Copy,
  CreditCard,
  ExternalLink,
  Printer,
  QrCode,
  Receipt,
  RefreshCw,
  ShieldCheck,
  Users,
  Wifi,
  X,
} from "lucide-react";
import {
  PROJECT_PERMISSION_META,
  apiRequest,
  checkoutModularProject,
  checkoutTrafficTopupGb,
  formatMoney,
  quoteModularBilling,
  type BillingOrderItem,
  type BillingReceipt,
  type CheckoutResponse,
  type ModularQuoteResponse,
  type PaymentProvider,
  type PortalSharedProject,
  type ProjectPermissionId,
} from "../api";

interface Props {
  apiBase: string;
  token: string | null;
  sharedProjects?: PortalSharedProject[];
  onRefreshPortal: () => Promise<boolean | void>;
  onNotify: (message: string, tone?: "success" | "error" | "info") => void;
}

const LIVE_PROVIDERS: Array<{ id: PaymentProvider; label: string; desc: string }> = [
  { id: "stripe", label: "Stripe", desc: "国际信用卡 / Apple Pay (USD)" },
  { id: "alipay", label: "支付宝 Alipay", desc: "扫码 / 网页收银台 (CNY)" },
  { id: "wechat_pay", label: "微信支付 WeChat Pay", desc: "Native 二维码支付 (CNY)" },
];
const SANDBOX_PROVIDER: { id: PaymentProvider; label: string; desc: string } = {
  id: "sandbox",
  label: "本地沙箱 / 演示通道",
  desc: "本地开发与 E2E 联调（仅本地回环可见）",
};
function allowSandboxProvider(apiBase: string): boolean {
  try {
    const host = new URL(apiBase).hostname;
    return host === "127.0.0.1" || host === "localhost" || host === "::1";
  } catch {
    return false;
  }
}

const TRAFFIC_PRESETS_GB = [1, 10, 50, 200, 1000];

function skuTitle(sku: string): string {
  if (sku.startsWith("project_modular")) {
    return `按需定制项目权益 (${sku.replace("project_modular:", "")})`;
  }
  if (sku.startsWith("traffic_topup_gb:")) {
    return `跨设备通信独立流量包 (${sku.replace("traffic_topup_gb:", "")} GB)`;
  }
  if (sku === "membership_annual_15usd") return "专业会员 Pro（历史年费包）";
  if (sku === "relay_topup_1tb_3usd") return "官方中转流量包（1 TB）";
  return sku;
}

function providerLabel(provider?: string | null): string {
  switch (provider) {
    case "stripe":
      return "Stripe";
    case "alipay":
      return "支付宝";
    case "wechat_pay":
    case "wechat":
      return "微信支付";
    case "sandbox":
      return "本地沙箱 / 演示通道";
    default:
      return provider || "多通道网关";
  }
}

function statusBadge(status: string): string {
  switch (status) {
    case "paid":
      return "bg-emerald-50 text-emerald-700 border-emerald-200";
    case "partially_refunded":
      return "bg-orange-50 text-orange-800 border-orange-200";
    case "refund_pending":
      return "bg-sky-50 text-sky-700 border-sky-200";
    case "refunded":
      return "bg-rose-50 text-rose-700 border-rose-200";
    default:
      return "bg-amber-50 text-amber-700 border-amber-200";
  }
}

function isImageUrl(uri: string): boolean {
  return (
    uri.startsWith("data:image/") ||
    /\.(png|jpe?g|svg|webp)(\?.*)?$/i.test(uri)
  );
}

export default function BillingPanel({
  apiBase,
  token,
  sharedProjects = [],
  onRefreshPortal,
  onNotify,
}: Props) {
  const providers = useMemo(
    () => (allowSandboxProvider(apiBase) ? [...LIVE_PROVIDERS, SANDBOX_PROVIDER] : LIVE_PROVIDERS),
    [apiBase]
  );
  const [provider, setProvider] = useState<PaymentProvider>(() =>
    allowSandboxProvider(apiBase) ? "sandbox" : "stripe"
  );
  useEffect(() => {
    if (!providers.some((item) => item.id === provider)) {
      setProvider("stripe");
    }
  }, [providers, provider]);

  // Modular Project Configurator state
  const [targetProjectId, setTargetProjectId] = useState<string>("");
  const [newProjectName, setNewProjectName] = useState<string>("开源协同开发项目");
  const [seatCount, setSeatCount] = useState<number>(5);
  const [selectedPerms, setSelectedPerms] = useState<ProjectPermissionId[]>([
    "dev",
    "test",
    "preview",
  ]);
  const [projectQuote, setProjectQuote] = useState<ModularQuoteResponse | null>(null);
  const [busyProjectCheckout, setBusyProjectCheckout] = useState(false);

  // Separate >= 1 GB Traffic Top-Up state
  const [trafficGb, setTrafficGb] = useState<number>(10);
  const [trafficQuote, setTrafficQuote] = useState<ModularQuoteResponse | null>(null);
  const [busyTrafficCheckout, setBusyTrafficCheckout] = useState(false);

  const [checkoutModal, setCheckoutModal] = useState<CheckoutResponse | null>(null);
  const [orders, setOrders] = useState<BillingOrderItem[]>([]);
  const [loadingOrders, setLoadingOrders] = useState(false);
  const [activeReceipt, setActiveReceipt] = useState<BillingReceipt | null>(null);
  const [loadingReceiptId, setLoadingReceiptId] = useState<string | null>(null);
  const [copiedUri, setCopiedUri] = useState(false);
  const [localQrDataUrl, setLocalQrDataUrl] = useState<string | null>(null);
  const checkoutOrderStatus = checkoutModal
    ? orders.find((o) => o.order_id === checkoutModal.order_id)?.status ??
      checkoutModal.status ??
      "pending"
    : null;

  const isCny = provider === "alipay" || provider === "wechat_pay";
  const displayCurrency = isCny ? "CNY" : "USD";

  // Client-side instant fallback estimate synchronized with backend pricing
  const localProjectEstimate = useMemo(() => {
    const seats = Math.max(1, Math.min(1000, Math.floor(seatCount || 1)));
    let total = seats * (isCny ? 1400 : 200);
    for (const p of selectedPerms) {
      if (p === "dev") total += seats * (isCny ? 1000 : 150);
      if (p === "test") total += seats * (isCny ? 700 : 100);
      if (p === "preview") total += seats * (isCny ? 700 : 100);
      if (p === "deploy") total += seats * (isCny ? 1400 : 200);
      if (p === "project_template") {
        total += (isCny ? 2000 : 300) + seats * (isCny ? 700 : 100);
      }
    }
    return total;
  }, [isCny, seatCount, selectedPerms]);

  const localTrafficEstimate = useMemo(() => {
    const gb = Math.max(1, Math.floor(trafficGb || 1));
    return gb * (isCny ? 150 : 20);
  }, [isCny, trafficGb]);

  const loadOrders = async (activeTok: string | null = token): Promise<boolean> => {
    if (!activeTok) {
      setOrders([]);
      return true;
    }
    setLoadingOrders(true);
    try {
      const resp = await apiRequest<{ ok: boolean; orders: BillingOrderItem[] }>(
        apiBase,
        "/v1/billing/orders",
        activeTok
      );
      setOrders(Array.isArray(resp.orders) ? resp.orders : []);
      return true;
    } catch (err) {
      onNotify(
        err instanceof Error ? `加载订单列表失败：${err.message}` : "加载订单列表失败",
        "error"
      );
      return false;
    } finally {
      setLoadingOrders(false);
    }
  };

  useEffect(() => {
    let cancelled = false;
    const uri = checkoutModal?.qr_code_url?.trim() || "";
    if (!uri || isImageUrl(uri)) {
      setLocalQrDataUrl(null);
      return;
    }
    void QRCode.toDataURL(uri, { width: 200, margin: 1 })
      .then((url) => {
        if (!cancelled) setLocalQrDataUrl(url);
      })
      .catch(() => {
        if (!cancelled) setLocalQrDataUrl(null);
      });
    return () => {
      cancelled = true;
    };
  }, [checkoutModal?.qr_code_url]);

  const handleRefreshPaymentStatus = async () => {
    const [ordersOk, portalRes] = await Promise.all([
      loadOrders(token),
      onRefreshPortal(),
    ]);
    const portalOk = portalRes !== false;
    if (ordersOk && portalOk) {
      onNotify("已同步最新订单状态与账户配额。", "info");
    }
  };

  useEffect(() => {
    if (token) {
      void loadOrders(token);
    } else {
      setOrders([]);
      setActiveReceipt(null);
      setCheckoutModal(null);
    }
  }, [apiBase, token]);

  useEffect(() => {
    if (selectedPerms.length === 0 || seatCount < 1) {
      setProjectQuote(null);
      return;
    }
    let cancelled = false;
    void quoteModularBilling(apiBase, {
      plan_type: "project_modular",
      provider,
      seat_count: seatCount,
      permissions: selectedPerms,
    })
      .then((q) => {
        if (!cancelled) setProjectQuote(q);
      })
      .catch(() => {
        if (!cancelled) setProjectQuote(null);
      });
    return () => {
      cancelled = true;
    };
  }, [apiBase, provider, seatCount, selectedPerms]);

  useEffect(() => {
    if (trafficGb < 1) {
      setTrafficQuote(null);
      return;
    }
    let cancelled = false;
    void quoteModularBilling(apiBase, {
      plan_type: "traffic_topup",
      provider,
      traffic_gb: trafficGb,
    })
      .then((q) => {
        if (!cancelled) setTrafficQuote(q);
      })
      .catch(() => {
        if (!cancelled) setTrafficQuote(null);
      });
    return () => {
      cancelled = true;
    };
  }, [apiBase, provider, trafficGb]);

  const togglePermission = (perm: ProjectPermissionId) => {
    setSelectedPerms((prev) => {
      if (prev.includes(perm)) {
        if (prev.length <= 1) return prev;
        return prev.filter((p) => p !== perm);
      }
      return [...prev, perm];
    });
  };

  const handleModularProjectCheckout = async () => {
    if (!token) {
      onNotify("请先在上方登录或注册账号后再购买项目席位与功能权限。", "error");
      return;
    }
    if (seatCount < 1) {
      onNotify("项目成员席位数至少为 1 人。", "error");
      return;
    }
    if (selectedPerms.length === 0) {
      onNotify("请至少选择 1 项项目管理权限模块。", "error");
      return;
    }
    setBusyProjectCheckout(true);
    try {
      const resp = await checkoutModularProject(apiBase, token, {
        provider,
        shared_project_id: targetProjectId || undefined,
        project_name: targetProjectId ? undefined : newProjectName.trim() || "按需协同项目",
        seat_count: seatCount,
        permissions: selectedPerms,
      });
      setCheckoutModal(resp);
      onNotify(
        `项目定制订单已创建（${resp.order_id}，${seatCount} 席位 / ${selectedPerms.length} 项权限）`,
        "success"
      );
      await loadOrders(token);
      await onRefreshPortal();
    } catch (err) {
      onNotify(
        err instanceof Error ? `创建项目定制订单失败：${err.message}` : "创建订单失败",
        "error"
      );
    } finally {
      setBusyProjectCheckout(false);
    }
  };

  const handleTrafficCheckout = async () => {
    if (!token) {
      onNotify("请先登录账号后再充值跨设备通信流量。", "error");
      return;
    }
    if (!Number.isFinite(trafficGb) || trafficGb < 1) {
      onNotify("流量充值至少 1 GB 起充。", "error");
      return;
    }
    setBusyTrafficCheckout(true);
    try {
      const resp = await checkoutTrafficTopupGb(apiBase, token, {
        provider,
        traffic_gb: Math.floor(trafficGb),
      });
      setCheckoutModal(resp);
      onNotify(
        `跨设备流量充值订单已创建（${resp.order_id}，${Math.floor(trafficGb)} GB）`,
        "success"
      );
      await loadOrders(token);
      await onRefreshPortal();
    } catch (err) {
      onNotify(
        err instanceof Error ? `流量充值下单失败：${err.message}` : "流量充值下单失败",
        "error"
      );
    } finally {
      setBusyTrafficCheckout(false);
    }
  };

  const handleOpenReceipt = async (orderId: string) => {
    if (!token) return;
    setLoadingReceiptId(orderId);
    try {
      const resp = await apiRequest<{ ok: boolean; receipt: BillingReceipt }>(
        apiBase,
        `/v1/billing/orders/${encodeURIComponent(orderId)}/receipt`,
        token
      );
      setActiveReceipt(resp.receipt);
    } catch (err) {
      onNotify(
        err instanceof Error ? `获取电子收据失败：${err.message}` : "获取电子收据失败",
        "error"
      );
    } finally {
      setLoadingReceiptId(null);
    }
  };

  const handleCopyUri = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedUri(true);
      setTimeout(() => setCopiedUri(false), 1800);
    } catch {
      onNotify("复制失败，请手动选中文本复制", "info");
    }
  };

  return (
    <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-900">
            <CreditCard className="h-5 w-5 text-indigo-600" />
            按需项目管理计费与跨设备流量充值中心
          </h2>
          <p className="text-sm text-slate-500">
            告别固定套餐捆绑：按项目成员席位数与所需权限模块（开发 / 测试 / 预览 / 部署 / 项目模板）自由组合购买；跨设备默认走免费 P2P 直连，握手初始化及 NAT 不通时使用独立充值流量（1 GB 起充）。
          </p>
        </div>

        {token && (
          <button
            type="button"
            onClick={() => void loadOrders()}
            disabled={loadingOrders}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loadingOrders ? "animate-spin" : ""}`} />
            刷新账单与订单
          </button>
        )}
      </div>

      {/* Payment Channel Selector */}
      <div className="mb-6">
        <div className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
          选择结算通道
        </div>
        <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          {providers.map((p) => {
            const active = provider === p.id;
            return (
              <button
                key={p.id}
                type="button"
                onClick={() => setProvider(p.id)}
                className={`rounded-lg border p-3 text-left transition ${
                  active
                    ? "border-indigo-600 bg-indigo-50/70 ring-1 ring-indigo-600"
                    : "border-slate-200 hover:border-slate-300 hover:bg-slate-50"
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-slate-900">{p.label}</span>
                  {active && (
                    <span className="rounded-full bg-indigo-600 px-1.5 py-0.5 text-[10px] font-medium text-white">
                      当前选中
                    </span>
                  )}
                </div>
                <div className="mt-1 text-xs text-slate-500">{p.desc}</div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Dual Modular Configurators: [1] Project Seats & Permissions | [2] >= 1 GB Separate Traffic Top-up */}
      <div className="mb-8 grid gap-6 lg:grid-cols-12">
        {/* Card 1: Modular Project Seats + Granular Permissions */}
        <div className="flex flex-col justify-between rounded-xl border border-indigo-200 bg-gradient-to-br from-indigo-50/50 via-white to-white p-5 lg:col-span-7">
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 rounded-full bg-indigo-100 px-2.5 py-0.5 text-xs font-semibold text-indigo-800">
                <Users className="h-3.5 w-3.5" />
                按席位与权限模块定制项目
              </span>
              <span className="text-xs text-slate-500">席位越多 · 权限越多 · 按需计价</span>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">
                  绑定目标项目（新建或升级已有项目）
                </label>
                <select
                  value={targetProjectId}
                  onChange={(e) => setTargetProjectId(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-800"
                >
                  <option value="">+ 新建按需定制协同项目</option>
                  {sharedProjects.map((sp) => (
                    <option key={sp.shared_project_id} value={sp.shared_project_id}>
                      升级现有项目：{sp.name}（当前上限 {sp.seat_limit ?? 5} 人）
                    </option>
                  ))}
                </select>
              </div>

              {!targetProjectId ? (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">
                    新建项目名称
                  </label>
                  <input
                    type="text"
                    value={newProjectName}
                    onChange={(e) => setNewProjectName(e.target.value)}
                    placeholder="输入项目名称"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-800"
                  />
                </div>
              ) : (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">
                    目标项目 ID
                  </label>
                  <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-600">
                    {targetProjectId}
                  </div>
                </div>
              )}
            </div>

            {/* Seat count selector */}
            <div className="rounded-lg border border-slate-200 bg-white p-3">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-800">项目成员席位数量（Seats）</span>
                <span className="font-bold text-indigo-700">{seatCount} 名成员</span>
              </div>
              <div className="mt-2 flex items-center gap-3">
                <input
                  type="range"
                  min={1}
                  max={100}
                  value={Math.min(100, seatCount)}
                  onChange={(e) => setSeatCount(Math.max(1, Number(e.target.value)))}
                  className="flex-1 accent-indigo-600"
                />
                <input
                  type="number"
                  min={1}
                  max={1000}
                  value={seatCount}
                  onChange={(e) => setSeatCount(Math.max(1, Number(e.target.value) || 1))}
                  className="w-20 rounded border border-slate-300 px-2 py-1 text-right text-xs font-semibold text-slate-900"
                />
              </div>
            </div>

            {/* Granular permission modules */}
            <div>
              <div className="mb-2 flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-800">
                  勾选项目功能与成员权限模块（可多选）
                </span>
                <span className="text-slate-500">已选 {selectedPerms.length} / 5 项</span>
              </div>
              <div className="grid gap-2 sm:grid-cols-2">
                {PROJECT_PERMISSION_META.map((pm) => {
                  const checked = selectedPerms.includes(pm.id);
                  return (
                    <label
                      key={pm.id}
                      className={`flex cursor-pointer items-start gap-2.5 rounded-lg border p-2.5 text-xs transition ${
                        checked
                          ? "border-indigo-500 bg-indigo-50/70 text-slate-900"
                          : "border-slate-200 bg-white text-slate-600 hover:bg-slate-50"
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => togglePermission(pm.id)}
                        className="mt-0.5 rounded border-slate-300 text-indigo-600"
                      />
                      <div className="min-w-0 flex-1">
                        <div className="font-semibold">{pm.label}</div>
                        <div className="mt-0.5 text-[11px] text-slate-500">{pm.desc}</div>
                      </div>
                    </label>
                  );
                })}
              </div>
            </div>
          </div>

          <div className="mt-5 border-t border-indigo-100 pt-4">
            <div className="mb-3 flex items-baseline justify-between">
              <span className="text-xs font-medium text-slate-600">
                实时核算总价（{seatCount} 席位 + {selectedPerms.length} 项权限）
              </span>
              <span className="text-2xl font-bold text-slate-900">
                {formatMoney(
                  projectQuote?.total_amount_cents ?? localProjectEstimate,
                  projectQuote?.currency ?? displayCurrency
                )}
              </span>
            </div>
            <button
              type="button"
              disabled={busyProjectCheckout}
              onClick={() => void handleModularProjectCheckout()}
              className="w-full rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm hover:bg-indigo-700 disabled:opacity-50"
            >
              {busyProjectCheckout
                ? "正在生成项目定制订单..."
                : "按当前席位与权限组合下单购买"}
            </button>
          </div>
        </div>

        {/* Card 2: Separate Traffic Top-up (>= 1 GB min, P2P default + init/NAT fallback) */}
        <div className="flex flex-col justify-between rounded-xl border border-emerald-200 bg-gradient-to-br from-emerald-50/50 via-white to-white p-5 lg:col-span-5">
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-100 px-2.5 py-0.5 text-xs font-semibold text-emerald-800">
                <Wifi className="h-3.5 w-3.5" />
                跨设备流量独立充值（1 GB 起充）
              </span>
              <span className="text-xs font-medium text-emerald-700">按量永不过期</span>
            </div>

            <div className="rounded-lg border border-emerald-200/80 bg-emerald-50/60 p-3 text-xs leading-relaxed text-emerald-950">
              <div className="flex items-center gap-1.5 font-semibold">
                <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-700" />
                P2P 优先直连 · 初始化与不通兜底计费
              </div>
              <p className="mt-1 text-[11px] text-emerald-900/90">
                项目跨设备协同默认采用端到端加密 <strong>P2P 直连（免费不扣流量）</strong>；仅在 <strong>P2P 握手初始化阶段</strong>以及对称 NAT <strong>无法直连时走官方中转通道</strong>扣减充值流量。流量独立充值，<strong>最低 1 GB 起充</strong>。
              </p>
            </div>

            <div>
              <div className="mb-1.5 text-xs font-semibold text-slate-800">
                快捷选择充值流量档位
              </div>
              <div className="flex flex-wrap gap-2">
                {TRAFFIC_PRESETS_GB.map((gb) => (
                  <button
                    key={gb}
                    type="button"
                    onClick={() => setTrafficGb(gb)}
                    className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
                      trafficGb === gb
                        ? "border-emerald-600 bg-emerald-600 text-white"
                        : "border-slate-200 bg-white text-slate-700 hover:bg-slate-50"
                    }`}
                  >
                    {gb} GB
                  </button>
                ))}
              </div>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700">
                自定义充值流量（单位：GB，至少 1 GB 起充）
              </label>
              <div className="flex items-center gap-2">
                <input
                  type="number"
                  min={1}
                  step={1}
                  value={trafficGb}
                  onChange={(e) => setTrafficGb(Math.max(1, Math.floor(Number(e.target.value) || 1)))}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-semibold text-slate-900"
                />
                <span className="shrink-0 text-xs font-semibold text-slate-600">GB</span>
              </div>
            </div>
          </div>

          <div className="mt-5 border-t border-emerald-100 pt-4">
            <div className="mb-3 flex items-baseline justify-between">
              <span className="text-xs font-medium text-slate-600">
                本次充值：{Math.max(1, Math.floor(trafficGb || 1))} GB 跨设备流量
              </span>
              <span className="text-2xl font-bold text-slate-900">
                {formatMoney(
                  trafficQuote?.total_amount_cents ?? localTrafficEstimate,
                  trafficQuote?.currency ?? displayCurrency
                )}
              </span>
            </div>
            <button
              type="button"
              disabled={busyTrafficCheckout || trafficGb < 1}
              onClick={() => void handleTrafficCheckout()}
              className="w-full rounded-lg bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm hover:bg-emerald-700 disabled:opacity-50"
            >
              {busyTrafficCheckout
                ? "正在创建流量充值单..."
                : `立即充值 ${Math.max(1, Math.floor(trafficGb || 1))} GB 流量`}
            </button>
          </div>
        </div>
      </div>

      {/* Orders History Table */}
      <div>
        <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-800">
          <Receipt className="h-4 w-4 text-slate-500" />
          我的订单与电子收据
        </h3>

        {!token ? (
          <div className="rounded-lg border border-dashed border-slate-200 bg-slate-50 py-6 text-center text-xs text-slate-500">
            登录后可查看项目权限购买记录、流量充值批次与电子收据
          </div>
        ) : orders.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-200 bg-slate-50 py-6 text-center text-xs text-slate-500">
            {loadingOrders ? "正在加载订单列表..." : "暂无订单记录"}
          </div>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-slate-200">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <thead className="bg-slate-50 text-slate-600">
                <tr>
                  <th className="px-3 py-2.5 font-semibold">订单号</th>
                  <th className="px-3 py-2.5 font-semibold">项目配置 / 流量内容</th>
                  <th className="px-3 py-2.5 font-semibold">支付通道</th>
                  <th className="px-3 py-2.5 font-semibold">金额</th>
                  <th className="px-3 py-2.5 font-semibold">状态</th>
                  <th className="px-3 py-2.5 font-semibold">创建时间</th>
                  <th className="px-3 py-2.5 text-right font-semibold">收据</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 bg-white">
                {orders.map((ord) => (
                  <tr key={ord.order_id} className="hover:bg-slate-50/70">
                    <td className="px-3 py-2.5 font-mono text-[11px] text-slate-700">
                      {ord.order_id}
                    </td>
                    <td className="px-3 py-2.5 font-medium text-slate-900">
                      {skuTitle(ord.sku)}
                    </td>
                    <td className="px-3 py-2.5 text-slate-600">
                      {providerLabel(ord.provider)}
                    </td>
                    <td className="px-3 py-2.5 font-semibold text-slate-900">
                      {formatMoney(ord.amount_cents, ord.currency)}
                    </td>
                    <td className="px-3 py-2.5">
                      <span
                        className={`inline-flex rounded-full border px-2 py-0.5 text-[11px] font-medium ${statusBadge(
                          ord.status
                        )}`}
                      >
                        {ord.status}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 text-slate-500">
                      {new Date(ord.created_at).toLocaleString()}
                    </td>
                    <td className="px-3 py-2.5 text-right">
                      <button
                        type="button"
                        disabled={loadingReceiptId === ord.order_id}
                        onClick={() => void handleOpenReceipt(ord.order_id)}
                        className="inline-flex items-center gap-1 rounded border border-slate-200 px-2 py-1 text-[11px] font-medium text-indigo-600 hover:bg-indigo-50 disabled:opacity-50"
                      >
                        {loadingReceiptId === ord.order_id ? "加载中..." : "电子收据"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Checkout Modal */}
      {checkoutModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="收银台支付确认"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
        >
          <div className="w-full max-w-lg rounded-2xl bg-white p-6 shadow-xl">
            <div className="flex items-start justify-between">
              <div>
                <h3 className="text-base font-semibold text-slate-900">
                  订单已创建 — {providerLabel(checkoutModal.provider)}
                </h3>
                <p className="mt-0.5 text-xs text-slate-500">
                  订单号：<span className="font-mono">{checkoutModal.order_id}</span>
                </p>
              </div>
              <button
                type="button"
                aria-label="关闭弹窗"
                onClick={() => setCheckoutModal(null)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-600"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="mt-4 space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-4 text-xs">
              <div className="flex justify-between">
                <span className="text-slate-500">商品明细</span>
                <span className="font-semibold text-slate-900">
                  {skuTitle(checkoutModal.sku)}
                </span>
              </div>
              {checkoutOrderStatus && (
                <div className="flex justify-between">
                  <span className="text-slate-500">当前订单状态</span>
                  <span className="font-semibold text-slate-900">{checkoutOrderStatus}</span>
                </div>
              )}
              <div className="flex justify-between">
                <span className="text-slate-500">应付金额</span>
                <span className="text-base font-bold text-indigo-600">
                  {formatMoney(checkoutModal.amount_cents, checkoutModal.currency)}
                </span>
              </div>

              {checkoutModal.qr_code_url && (
                <div className="pt-2">
                  <div className="mb-1.5 flex items-center gap-1 font-medium text-slate-700">
                    <QrCode className="h-3.5 w-3.5 text-emerald-600" />
                    扫码支付链接 / 凭证
                  </div>
                  {(isImageUrl(checkoutModal.qr_code_url) || localQrDataUrl) && (
                    <div className="mb-2 flex justify-center rounded-lg border border-slate-200 bg-white p-3">
                      <img
                        src={
                          isImageUrl(checkoutModal.qr_code_url)
                            ? checkoutModal.qr_code_url
                            : localQrDataUrl || ""
                        }
                        alt="支付二维码"
                        className="h-44 w-44 object-contain"
                      />
                    </div>
                  )}
                  {!isImageUrl(checkoutModal.qr_code_url) && (
                    <div className="flex items-center gap-2 rounded-lg border border-slate-200 bg-white p-2">
                      <code className="flex-1 break-all font-mono text-[11px] text-slate-700">
                        {checkoutModal.qr_code_url}
                      </code>
                      <button
                        type="button"
                        onClick={() => void handleCopyUri(checkoutModal.qr_code_url!)}
                        className="inline-flex shrink-0 items-center gap-1 rounded bg-slate-100 px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-200"
                      >
                        {copiedUri ? <Check className="h-3 w-3 text-emerald-600" /> : <Copy className="h-3 w-3" />}
                        {copiedUri ? "已复制" : "复制"}
                      </button>
                    </div>
                  )}
                </div>
              )}

              {checkoutModal.checkout_url && (
                <div className="pt-2">
                  <a
                    href={checkoutModal.checkout_url}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2.5 text-xs font-semibold text-white hover:bg-indigo-700"
                  >
                    前往收银台完成支付
                    <ExternalLink className="h-3.5 w-3.5" />
                  </a>
                </div>
              )}
            </div>

            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => void handleRefreshPaymentStatus()}
                className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                我已完成支付，刷新权益
              </button>
              <button
                type="button"
                onClick={() => setCheckoutModal(null)}
                className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
              >
                关闭
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Receipt Modal */}
      {activeReceipt && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="电子收据凭证"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
        >
          <div className="w-full max-w-lg rounded-2xl bg-white p-6 shadow-xl">
            <div className="flex items-start justify-between border-b border-slate-200 pb-3">
              <div>
                <div className="text-xs font-semibold uppercase tracking-wider text-indigo-600">
                  OFFICIAL RECEIPT
                </div>
                <h3 className="text-lg font-bold text-slate-900">
                  {activeReceipt.receipt_number}
                </h3>
              </div>
              <button
                type="button"
                aria-label="关闭收据抽屉"
                onClick={() => setActiveReceipt(null)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-600"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="mt-4 space-y-2.5 text-xs text-slate-700">
              <div className="flex justify-between">
                <span className="text-slate-500">收据状态</span>
                <span className="font-semibold">{activeReceipt.status}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">客户邮箱</span>
                <span className="font-medium">{(activeReceipt.user_email ?? activeReceipt.email ?? '-')}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">商品明细</span>
                <span className="font-medium">{(activeReceipt.description ?? activeReceipt.sku_label ?? activeReceipt.sku)}</span>
              </div>
              <div className="flex justify-between border-t border-slate-200 pt-2 text-sm">
                <span className="font-semibold text-slate-900">实付净额</span>
                <span className="font-bold text-indigo-600">
                  {formatMoney((activeReceipt.amount_cents - (activeReceipt.refunded_amount_cents ?? 0)), (activeReceipt.currency ?? 'USD'))}
                </span>
              </div>
            </div>

            <div className="mt-6 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => window.print()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <Printer className="h-3.5 w-3.5" />
                打印 / 导出 PDF
              </button>
              <button
                type="button"
                onClick={() => setActiveReceipt(null)}
                className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
              >
                关闭
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
