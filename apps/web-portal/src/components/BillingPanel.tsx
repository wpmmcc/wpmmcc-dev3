import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import QRCode from "qrcode";
import FadeOrgInstanceLicensePanel from "./FadeOrgInstanceLicensePanel";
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
  Sparkles,
  Wifi,
  X,
} from "lucide-react";
import {
  apiRequest,
  billingOrderGroup,
  checkoutTrafficTopupGb,
  fetchCloudHealth,
  formatBytes,
  formatMoney,
  quoteModularBilling,
  type BillingOrderItem,
  type BillingReceipt,
  type CheckoutResponse,
  type ModularQuoteResponse,
  type PaymentProvider,
  type PortalMe,
} from "../api";

interface Props {
  apiBase: string;
  token: string | null;
  getSessionSignal?: (token: string, apiBase: string) => AbortSignal;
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
  label: "沙箱 / Mock 模拟通道",
  desc: "本地回环或服务端开启 Mock 第三方模拟模式可见（不发生真实扣款）",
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
  if (sku === "membership_annual_15usd") return "专业会员 Pro（历史年费包 · 只读留存）";
  if (sku === "relay_topup_1tb_3usd") return "官方中转流量包（1 TB）";
  if (sku.startsWith("org_seat_addon:")) {
    const parts = sku.split(":");
    return `历史旧版组织账号席位增购 (+${parts[2] ?? "?"} 席位 · 已停售只读)`;
  }
  if (
    sku.startsWith("org_instance_annual") ||
    sku.startsWith("org_node_annual") ||
    sku.startsWith("org_node")
  ) {
    return "组织后台节点授权（不限内部成员人数）";
  }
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

export default function BillingPanel(props: Props) {
  const { apiBase, token } = props;
  const [session, setSession] = useState({ apiBase, token, generation: 0 });
  if (session.apiBase !== apiBase || session.token !== token) {
    setSession({ apiBase, token, generation: session.generation + 1 });
    return null;
  }
  return <BuyerBilling key={session.generation} {...props} />;
}

function BuyerBilling({
  apiBase,
  token,
  getSessionSignal,
  onRefreshPortal,
  onNotify: notify,
}: Props) {
  const mounted = useRef(false);
  useLayoutEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  const onNotify: Props["onNotify"] = (message, tone) => {
    if (mounted.current) notify(message, tone);
  };
  const [serverMockEnabled, setServerMockEnabled] = useState(false);
  useEffect(() => {
    let cancelled = false;
    void fetchCloudHealth(apiBase)
      .then((h) => {
        if (!cancelled && mounted.current) {
          setServerMockEnabled(Boolean(h?.mock_checkout_enabled));
        }
      })
      .catch(() => {
        if (!cancelled && mounted.current) {
          setServerMockEnabled(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [apiBase]);

  const sandboxOrMockEnabled = allowSandboxProvider(apiBase) || serverMockEnabled;
  const providers = useMemo(
    () => (sandboxOrMockEnabled ? [...LIVE_PROVIDERS, SANDBOX_PROVIDER] : LIVE_PROVIDERS),
    [sandboxOrMockEnabled]
  );
  const [provider, setProvider] = useState<PaymentProvider>(() =>
    allowSandboxProvider(apiBase) ? "sandbox" : "stripe"
  );
  useEffect(() => {
    if (!providers.some((item) => item.id === provider)) {
      setProvider("stripe");
    }
  }, [providers, provider]);

  // Separate >= 1 GB Traffic Top-Up state
  const [trafficGb, setTrafficGb] = useState<number>(10);
  const [trafficQuote, setTrafficQuote] = useState<ModularQuoteResponse | null>(null);
  const [busyTrafficCheckout, setBusyTrafficCheckout] = useState(false);

  const [checkoutModal, setCheckoutModal] = useState<CheckoutResponse | null>(null);
  const [orders, setOrders] = useState<BillingOrderItem[]>([]);
  const [legacyProfile, setLegacyProfile] = useState<PortalMe | null>(null);
  const orderGroups = useMemo(() => {
    const groups = {
      instances: { title: "组织后台节点授权（不限成员人数）", rows: [] as BillingOrderItem[] },
      traffic: { title: "独立流量", rows: [] as BillingOrderItem[] },
      legacy: { title: "历史套餐（仅查询与收据）", rows: [] as BillingOrderItem[] },
      unknown: { title: "待核对订单", rows: [] as BillingOrderItem[] },
    };
    for (const order of orders) groups[billingOrderGroup(order.sku)].rows.push(order);
    return Object.values(groups);
  }, [orders]);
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

  const localTrafficEstimate = useMemo(() => {
    const gb = Math.max(1, Math.floor(trafficGb || 1));
    return gb * (isCny ? 150 : 20);
  }, [isCny, trafficGb]);

  const loadOrders = async (activeTok: string | null = token): Promise<boolean> => {
    if (!activeTok) {
      setOrders([]);
      return true;
    }
    const signal = getSessionSignal ? getSessionSignal(activeTok, apiBase) : new AbortController().signal;
    if (signal.aborted) return false;
    setLoadingOrders(true);
    try {
      const resp = await apiRequest<{ ok: boolean; orders: BillingOrderItem[] }>(
        apiBase,
        "/v1/billing/orders",
        activeTok,
        { signal }
      );
      if (signal.aborted) return false;
      setOrders(Array.isArray(resp.orders) ? resp.orders : []);
      return true;
    } catch (err) {
      if (signal.aborted) return false;
      onNotify(
        err instanceof Error ? `加载订单列表失败：${err.message}` : "加载订单列表失败",
        "error"
      );
      return false;
    } finally {
      if (!signal.aborted) setLoadingOrders(false);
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
    if (!token) return;
    const signal = getSessionSignal ? getSessionSignal(token, apiBase) : new AbortController().signal;
    if (signal.aborted) return;
    let portalOk = false;
    try {
      const result = await onRefreshPortal();
      // Support both void and boolean-returning refresh helpers (F02/F03).
      portalOk = result === undefined ? true : Boolean(result);
    } catch {
      portalOk = false;
    }
    if (signal.aborted) return;
    const ordersOk = await loadOrders(token);
    if (signal.aborted) return;
    if (ordersOk && portalOk) {
      onNotify("已同步最新订单状态与账户配额。", "success");
    } else if (!ordersOk && !portalOk) {
      onNotify(
        "同步失败：订单与账户状态均未取得新响应；当前仍显示上次数据。",
        "error"
      );
    } else if (!ordersOk) {
      onNotify(
        "账户状态可能已刷新，但订单列表未更新；当前订单仍为上次数据。",
        "error"
      );
    } else {
      onNotify(
        "订单列表已刷新，但账户配额未取得新响应；配额可能仍为上次数据。",
        "error"
      );
    }
  };

  useEffect(() => {
    setOrders([]);
    setLegacyProfile(null);
    if (token) {
      void loadOrders(token);
      const signal = getSessionSignal ? getSessionSignal(token, apiBase) : new AbortController().signal;
      void apiRequest<PortalMe>(apiBase, "/v1/me", token, { signal })
        .then((me) => {
          if (!signal.aborted && mounted.current) setLegacyProfile(me);
        })
        .catch(() => {
          if (mounted.current) setLegacyProfile(null);
        });
    } else {
      setLoadingOrders(false);
      setActiveReceipt(null);
      setCheckoutModal(null);
    }
  }, [apiBase, token]);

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
      await loadOrders(token).catch(() => false);
      await onRefreshPortal().catch(() => false);
      setCheckoutModal(resp);
      onNotify(
        `跨设备流量充值订单已创建（${resp.order_id}，${Math.floor(trafficGb)} GB）`,
        "success"
      );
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
      <FadeOrgInstanceLicensePanel apiBase={apiBase} token={token} onNotify={onNotify} />

      {/* Personal Free & Unlimited Banner (O02 / B03) */}
      <div
        className="mb-6 rounded-xl border border-emerald-200 bg-gradient-to-r from-emerald-50 via-teal-50/60 to-white p-4"
        data-testid="personal-free-unlimited-banner"
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="inline-flex items-center gap-1.5 rounded-full bg-emerald-100 px-2.5 py-0.5 text-xs font-semibold text-emerald-800 mb-1.5">
              <Sparkles className="h-3.5 w-3.5" />
              个人桌面版免登录免费不限量 · Personal Free Without Login
            </div>
            <p className="text-xs leading-relaxed text-slate-700">
              个人桌面版<strong>免登录、100% 免费且不限量</strong>（包含本地项目编排、官方公共模板检索与获取、工作流编排、客户端加密 S3/WebDAV 备份、Git 集成与平台 MCP 连接）。仅在可选使用<strong>官方中继服务器转发跨设备流量</strong>时按量充值；组织后台仅按独立节点授权、不售卖席位；旧版个人会员、项目权限包与组织席位增购均已停售，历史已购订单与权益只读保留至到期或耗尽。
            </p>
          </div>
          {legacyProfile && (legacyProfile.is_paid_member || (legacyProfile.relay_included_bytes ?? 0) > 0 || (legacyProfile.relay_topup_bytes ?? 0) > 0) && (
            <div
              className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-[11px] text-slate-700"
              data-testid="preserved-legacy-entitlements-card"
            >
              <div className="font-semibold text-slate-900">历史保留权益（只读至到期/耗尽）</div>
              {legacyProfile.membership_expires_at && (
                <div>历史会员有效期至：{new Date(legacyProfile.membership_expires_at).toLocaleDateString()}</div>
              )}
              <div>
                历史赠送中继余量：{formatBytes(legacyProfile.relay_included_bytes ?? 0)} · 已购充值余量：{formatBytes(legacyProfile.relay_topup_bytes ?? 0)}
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-900">
            <CreditCard className="h-5 w-5 text-indigo-600" />
            官方中继流量充值与历史订单
          </h2>
          <p className="text-sm text-slate-500">
            个人桌面版免登录即可免费使用；如需可选官方中继跨设备转发流量可按量独立充值。历史订单、电子收据与存量旧版席位/套餐记录均只读留存。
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
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
          <span>选择结算通道</span>
          {sandboxOrMockEnabled && (
            <span
              data-testid="billing-mock-mode-badge"
              className="rounded-full bg-indigo-50 px-2.5 py-0.5 text-[11px] font-medium normal-case text-indigo-700"
            >
              当前环境已启用第三方支付 Mock / 沙箱模拟（Stripe / 支付宝 / 微信支付 / Sandbox 均免真实密钥可测）
            </span>
          )}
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

      <div className="mb-8 grid gap-6 lg:grid-cols-12">
        <div className="flex flex-col justify-between rounded-xl border border-emerald-200 bg-gradient-to-br from-emerald-50/50 via-white to-white p-5 lg:col-span-12">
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
          orderGroups.map(({ title, rows }) => rows.length > 0 && (
          <div key={title} className="mb-4 overflow-x-auto rounded-lg border border-slate-200">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <caption className="p-3 text-left font-semibold">{title}</caption>
              <thead className="bg-slate-50 text-slate-600">
                <tr>
                  <th className="px-3 py-2.5 font-semibold">订单号</th>
                  <th className="px-3 py-2.5 font-semibold">订单内容</th>
                  <th className="px-3 py-2.5 font-semibold">支付通道</th>
                  <th className="px-3 py-2.5 font-semibold">金额</th>
                  <th className="px-3 py-2.5 font-semibold">状态</th>
                  <th className="px-3 py-2.5 font-semibold">创建时间</th>
                  <th className="px-3 py-2.5 text-right font-semibold">收据</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 bg-white">
                {rows.map((ord) => (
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
          ))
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
