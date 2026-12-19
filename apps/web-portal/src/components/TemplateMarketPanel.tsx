import {
  useCallback,
  useEffect,
  useRef,
  useState,
} from "react";
import {
  AlertCircle,
  Building2,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  Loader2,
  Lock,
  RefreshCw,
  Search,
  ShieldCheck,
  Sparkles,
  Tag,
  Ticket,
  X,
} from "lucide-react";
import {
  apiRequest,
  fetchTemplatesPage,
  formatBytes,
  resolveDownloadUrl,
  TEMPLATE_PROFILES,
  type AcquireTemplateResp,
  type PortalTemplateItem,
} from "../api";
import {
  formatCategoryDisplay,
  getPrimaryGroup,
  TEMPLATE_CATEGORY_TAXONOMY,
} from "../templateTaxonomy";

const TEMPLATE_PAGE_LIMIT = 24;
const SEARCH_DEBOUNCE_MS = 250;

interface Props {
  apiBase: string;
  token: string | null;
  currentUserId?: string;
  templates: PortalTemplateItem[];
  refreshNonce?: number;
  onRefreshTemplates: () => Promise<void>;
  onNotify: (message: string, tone?: "success" | "error" | "info") => void;
}

function isSafeHttpUrl(raw?: string): boolean {
  if (!raw) return false;
  return /^https?:\/\//i.test(raw.trim());
}

function renderReviewBadge(tpl: PortalTemplateItem) {
  const effective = (tpl.review_status || tpl.status || "active").toLowerCase();
  if (effective === "approved" || effective === "active") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2 py-0.5 text-[10px] font-semibold text-emerald-700">
        <CheckCircle2 className="h-3 w-3" />
        {effective === "approved" ? "已审核通过" : "正常分发"}
      </span>
    );
  }
  if (effective === "approved_pending_publish") {
    return (
      <span className="rounded-full bg-sky-50 px-2 py-0.5 text-[10px] font-semibold text-sky-700">
        已批准待发布
      </span>
    );
  }
  if (effective === "pending" || effective === "pending_review") {
    return (
      <span className="rounded-full bg-amber-50 px-2 py-0.5 text-[10px] font-semibold text-amber-700">
        待安全审核
      </span>
    );
  }
  if (effective === "draft") {
    return (
      <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[10px] font-semibold text-slate-700">
        草稿
      </span>
    );
  }
  if (effective === "rejected") {
    return (
      <span className="rounded-full bg-rose-50 px-2 py-0.5 text-[10px] font-semibold text-rose-700">
        审核驳回
      </span>
    );
  }
  return (
    <span className="rounded-full bg-rose-100 px-2 py-0.5 text-[10px] font-semibold text-rose-800">
      已暂停/下架 ({effective})
    </span>
  );
}

export default function TemplateMarketPanel({
  apiBase,
  token,
  templates,
  refreshNonce = 0,
  onRefreshTemplates,
  onNotify,
}: Props) {
  // Server-side catalog search, filter, and cursor pagination (T05)
  const [query, setQuery] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [tagFilter, setTagFilter] = useState("");
  const [debouncedTagFilter, setDebouncedTagFilter] = useState("");
  const [sourceFilter, setSourceFilter] = useState<"all" | "official" | "community">(
    "all"
  );
  const [primaryCategoryFilter, setPrimaryCategoryFilter] = useState<string>("all");
  const [categoryFilter, setCategoryFilter] = useState<string>("all");
  const [visibilityFilter, setVisibilityFilter] = useState<string>("all");
  const [profileFilter, setProfileFilter] = useState<string>("all");
  const [catalogItems, setCatalogItems] = useState<PortalTemplateItem[]>(templates);
  const [totalVisible, setTotalVisible] = useState<number>(templates.length);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [hasMore, setHasMore] = useState<boolean>(false);
  const [loadingCatalog, setLoadingCatalog] = useState<boolean>(false);
  const [loadingMore, setLoadingMore] = useState<boolean>(false);
  const [catalogError, setCatalogError] = useState<string | null>(null);
  const [retryNonce, setRetryNonce] = useState<number>(0);
  const requestEpochRef = useRef<number>(0);
  const catalogAbortRef = useRef<AbortController | null>(null);

  const [redeemInput, setRedeemInput] = useState("");
  const [busyRedeem, setBusyRedeem] = useState(false);

  // Acquired download result
  const [acquiredDownload, setAcquiredDownload] = useState<{
    templateId: string;
    resolvedUrl: string;
    sha256: string;
    version: string;
    expiresAt: number;
  } | null>(null);
  const [acquiringId, setAcquiringId] = useState<string | null>(null);

  // Debounce text inputs (~250ms) so typing triggers clean server-side queries.
  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedQuery(query.trim().replace(/\s+/g, " "));
      setDebouncedTagFilter(tagFilter.trim());
    }, SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [query, tagFilter]);

  // Abort any in-flight catalog request on unmount.
  useEffect(() => {
    return () => {
      catalogAbortRef.current?.abort();
    };
  }, []);

  const fetchCatalog = useCallback(
    async (options: { cursor?: string | null; append: boolean }) => {
      const epoch = ++requestEpochRef.current;
      catalogAbortRef.current?.abort();
      const controller = new AbortController();
      catalogAbortRef.current = controller;

      if (options.append) {
        setLoadingMore(true);
      } else {
        setLoadingCatalog(true);
        setNextCursor(null);
        setHasMore(false);
      }
      setCatalogError(null);

      try {
        const resp = await fetchTemplatesPage(
          apiBase,
          token,
          {
            q: debouncedQuery || undefined,
            tag: debouncedTagFilter || undefined,
            source: sourceFilter,
            primary_category: primaryCategoryFilter,
            category: categoryFilter,
            visibility: visibilityFilter,
            profile: profileFilter,
            limit: TEMPLATE_PAGE_LIMIT,
            cursor: options.append ? options.cursor ?? undefined : undefined,
          },
          controller.signal
        );
        if (controller.signal.aborted || epoch !== requestEpochRef.current) {
          return;
        }
        setCatalogItems((prev) => {
          if (!options.append) {
            return resp.templates;
          }
          const seen = new Set(prev.map((item) => item.id));
          const merged = [...prev];
          for (const item of resp.templates) {
            if (!seen.has(item.id)) {
              seen.add(item.id);
              merged.push(item);
            }
          }
          return merged;
        });
        setTotalVisible(resp.total_visible);
        setNextCursor(resp.next_cursor);
        setHasMore(resp.has_more);
      } catch (err) {
        if (controller.signal.aborted || epoch !== requestEpochRef.current) {
          return;
        }
        setCatalogError(
          err instanceof Error ? err.message : "加载云端模板目录失败"
        );
        if (!options.append) {
          setCatalogItems([]);
          setTotalVisible(0);
          setNextCursor(null);
          setHasMore(false);
        }
      } finally {
        if (epoch === requestEpochRef.current) {
          setLoadingCatalog(false);
          setLoadingMore(false);
        }
      }
    },
    [
      apiBase,
      token,
      debouncedQuery,
      debouncedTagFilter,
      sourceFilter,
      primaryCategoryFilter,
      categoryFilter,
      visibilityFilter,
      profileFilter,
    ]
  );

  // Trigger fresh first-page server query whenever search/filters/session/refresh change;
  // discards stale cursors and ignores out-of-order responses via requestEpochRef.
  useEffect(() => {
    void fetchCatalog({ append: false });
  }, [fetchCatalog, refreshNonce, retryNonce]);

  const handleLoadMore = async () => {
    if (!hasMore || !nextCursor || loadingCatalog || loadingMore) {
      return;
    }
    await fetchCatalog({ cursor: nextCursor, append: true });
  };

  const handleResetFilters = () => {
    setQuery("");
    setDebouncedQuery("");
    setTagFilter("");
    setDebouncedTagFilter("");
    setSourceFilter("all");
    setPrimaryCategoryFilter("all");
    setCategoryFilter("all");
    setVisibilityFilter("all");
    setProfileFilter("all");
  };

  const hasActiveFilters =
    Boolean(query.trim()) ||
    Boolean(tagFilter.trim()) ||
    sourceFilter !== "all" ||
    primaryCategoryFilter !== "all" ||
    categoryFilter !== "all" ||
    visibilityFilter !== "all" ||
    profileFilter !== "all";

  const handleAcquire = async (tplId: string) => {
    setAcquiringId(tplId);
    try {
      const resp = await apiRequest<AcquireTemplateResp>(
        apiBase,
        `/v1/templates/${encodeURIComponent(tplId)}/acquire`,
        token,
        { method: "POST", body: "{}" }
      );
      const resolvedUrl = resolveDownloadUrl(apiBase, resp.download_url);
      setAcquiredDownload({
        templateId: tplId,
        resolvedUrl,
        sha256: resp.package_sha256,
        version: resp.version,
        expiresAt: resp.expires_at,
      });
      onNotify(`签发 5 分钟 CDN 下载链接成功：${resolvedUrl}`, "success");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "获取下载链接失败", "error");
    } finally {
      setAcquiringId(null);
    }
  };

  const handleRedeem = async () => {
    if (!token) {
      onNotify("核销指定授权模板兑换码前，请先登录对应官网账号。", "error");
      return;
    }
    if (!redeemInput.trim()) {
      onNotify("请输入邀请兑换码。", "error");
      return;
    }
    setBusyRedeem(true);
    try {
      const resp = await apiRequest<{ ok: boolean; template_id: string }>(
        apiBase,
        "/v1/templates/redeem",
        token,
        {
          method: "POST",
          body: JSON.stringify({ code: redeemInput.trim() }),
        }
      );
      setRedeemInput("");
      onNotify(`兑换成功！已获得模板 ${resp.template_id} 的下载授权。`, "success");
      await onRefreshTemplates();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "兑换码核销失败", "error");
    } finally {
      setBusyRedeem(false);
    }
  };

  const copyText = async (val: string, label: string) => {
    try {
      await navigator.clipboard.writeText(val);
      onNotify(`已复制${label}到剪贴板。`, "info");
    } catch {
      onNotify("剪贴板写入受限，请手动复制。", "info");
    }
  };

  return (
    <section className="grid grid-cols-1 gap-6 lg:grid-cols-12">
      {/* Left: Marketplace Catalog & Redeem */}
      <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs lg:col-span-8">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              官网公共模板目录与 CDN 获取
            </h2>
            <p className="text-[11px] text-slate-500">
              公开免费模板免登录即可签发 5 分钟 CDN 下载；存量指定授权模板可凭兑换码核验获取。
            </p>
          </div>
          <div className="flex items-center gap-1.5">
            <input
              value={redeemInput}
              onChange={(e) => setRedeemInput(e.target.value)}
              placeholder="输入历史模板兑换码 (INV-...)"
              className="w-44 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono focus:border-emerald-500 focus:outline-none"
            />
            <button
              type="button"
              disabled={busyRedeem}
              onClick={() => void handleRedeem()}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-medium hover:bg-slate-100 disabled:opacity-50"
            >
              <Ticket className="h-3.5 w-3.5 text-amber-600" />
              {busyRedeem ? "核销中" : "兑换"}
            </button>
          </div>
        </div>

        {/* Search & Filter (Server-Side) */}
        <div className="space-y-2">
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                aria-label="服务端搜索模板"
                placeholder="全库搜索模板名 / Slug / 描述 / 标签 / 上游链接"
                className="w-full rounded-lg border border-slate-200 py-1.5 pl-8 pr-2.5 focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <div className="relative">
              <Tag className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
              <input
                value={tagFilter}
                onChange={(e) => setTagFilter(e.target.value)}
                aria-label="精确标签筛选"
                placeholder="精确标签筛选 (如 go，不误匹配 django)"
                className="w-full rounded-lg border border-slate-200 py-1.5 pl-8 pr-2.5 focus:border-emerald-500 focus:outline-none"
              />
            </div>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <select
              value={sourceFilter}
              onChange={(e) =>
                setSourceFilter(
                  e.target.value as "all" | "official" | "community"
                )
              }
              aria-label="模板来源筛选"
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            >
              <option value="all">全部来源 (官方+历史归档)</option>
              <option value="official">官方免费系统模板</option>
              <option value="community">历史社区模板</option>
            </select>
            <select
              value={primaryCategoryFilter}
              onChange={(e) => {
                const nextPrimary = e.target.value;
                setPrimaryCategoryFilter(nextPrimary);
                setCategoryFilter("all");
              }}
              aria-label="模板一级分类筛选"
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            >
              <option value="all">全部一级分类</option>
              {TEMPLATE_CATEGORY_TAXONOMY.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.label}
                </option>
              ))}
            </select>
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              aria-label="模板二级子类筛选"
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            >
              <option value="all">全部二级子类</option>
              {(primaryCategoryFilter === "all"
                ? TEMPLATE_CATEGORY_TAXONOMY.flatMap((g) => g.subcategories)
                : getPrimaryGroup(primaryCategoryFilter).subcategories
              ).map((c) => (
                <option key={c.id} value={c.id}>
                  {c.label}
                </option>
              ))}
            </select>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <select
              value={visibilityFilter}
              onChange={(e) => setVisibilityFilter(e.target.value)}
              aria-label="模板可见性筛选"
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            >
              <option value="all">全部可见性</option>
              <option value="free_public">公开免费 (free_public)</option>
              <option value="designated_paid">存量指定授权 (designated_paid)</option>
              <option value="org">旧版组织私有 (org)</option>
            </select>
            <select
              value={profileFilter}
              onChange={(e) => setProfileFilter(e.target.value)}
              aria-label="模板项目类型筛选"
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            >
              <option value="all">全部项目类型 (Profile)</option>
              {TEMPLATE_PROFILES.map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </select>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-50 px-3 py-1.5 text-[11px] text-slate-600">
            <span data-testid="template-catalog-count">
              {loadingCatalog
                ? "正在从服务端检索可见模板..."
                : catalogError
                ? "模板目录暂时不可用"
                : `共 ${totalVisible} 个可见模板 · 当前已展示 ${catalogItems.length} 项`}
            </span>
            <div className="flex items-center gap-2">
              {tagFilter.trim() && (
                <button
                  type="button"
                  onClick={() => {
                    setTagFilter("");
                    setDebouncedTagFilter("");
                  }}
                  className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2 py-0.5 font-mono text-[10px] font-medium text-emerald-800 hover:bg-emerald-200"
                >
                  #{tagFilter.trim()}
                  <X className="h-2.5 w-2.5" />
                </button>
              )}
              {hasActiveFilters && (
                <button
                  type="button"
                  onClick={handleResetFilters}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
                >
                  <X className="h-3 w-3" /> 清空筛选
                </button>
              )}
            </div>
          </div>
        </div>

        {/* Acquired Download Link Banner */}
        {acquiredDownload && (
          <div className="space-y-1.5 rounded-xl border border-emerald-200 bg-emerald-50 p-3 text-emerald-950">
            <div className="flex flex-wrap items-center justify-between gap-2 font-semibold">
              <span>
                已签发 CDN 下载链接：{acquiredDownload.templateId} (v
                {acquiredDownload.version})
              </span>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() =>
                    void copyText(acquiredDownload.resolvedUrl, "下载链接")
                  }
                  className="inline-flex items-center gap-1 rounded-md border border-emerald-300 bg-white px-2 py-0.5 text-[11px] hover:bg-emerald-100"
                >
                  <Copy className="h-3 w-3" /> 复制地址
                </button>
                <a
                  href={acquiredDownload.resolvedUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 rounded-md bg-emerald-700 px-2.5 py-0.5 text-[11px] font-semibold text-white hover:bg-emerald-800"
                >
                  <ExternalLink className="h-3 w-3" /> 立即下载
                </a>
              </div>
            </div>
            <div className="break-all font-mono text-[11px] text-emerald-800">
              {acquiredDownload.resolvedUrl}
            </div>
            <div className="font-mono text-[10px] text-emerald-700">
              BLAKE3/SHA256: {acquiredDownload.sha256} · 有效期至{" "}
              {new Date(acquiredDownload.expiresAt * 1000).toLocaleTimeString()}
            </div>
          </div>
        )}

        {/* Catalog List (Server-Side Search & Real Cursor Pagination) */}
        <div className="max-h-[34rem] space-y-2.5 overflow-y-auto pr-1">
          {catalogError && (
            <div
              data-testid="template-catalog-error"
              className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-200 bg-rose-50 p-3.5 text-rose-900"
            >
              <div className="flex items-start gap-2">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
                <div className="space-y-0.5">
                  <div className="font-semibold">模板目录查询失败</div>
                  <div className="text-[11px] text-rose-700">{catalogError}</div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setRetryNonce((n) => n + 1)}
                className="inline-flex items-center gap-1 rounded-lg border border-rose-300 bg-white px-2.5 py-1 font-medium text-rose-800 hover:bg-rose-100"
              >
                <RefreshCw className="h-3 w-3" /> 重试加载
              </button>
            </div>
          )}

          {loadingCatalog ? (
            <div
              data-testid="template-catalog-loading"
              className="flex items-center justify-center gap-2 rounded-xl border border-slate-200 bg-slate-50 p-6 text-slate-600"
            >
              <Loader2 className="h-4 w-4 animate-spin text-emerald-600" />
              <span>正在从服务端检索云端模板...</span>
            </div>
          ) : !catalogError && catalogItems.length === 0 ? (
            <div
              data-testid="template-catalog-empty"
              className="space-y-2 rounded-xl border border-dashed border-slate-200 bg-slate-50 p-6 text-center text-slate-500"
            >
              <div>
                {hasActiveFilters
                  ? "未找到匹配的云端模板（已检索完整可见目录，0 命中）。"
                  : "当前目录下暂无已发布的官方公共模板。官方模板须经三权审核与发布员签发后上架。"}
              </div>
              {hasActiveFilters && (
                <button
                  type="button"
                  onClick={handleResetFilters}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-3 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
                >
                  <X className="h-3 w-3" /> 清空搜索与筛选条件
                </button>
              )}
            </div>
          ) : (
            catalogItems.map((tpl) => {
              const isFree = tpl.visibility === "free_public";
              return (
                <div
                  key={tpl.id}
                  className="flex flex-col justify-between gap-3 rounded-xl border border-slate-100 bg-slate-50/80 p-3.5 sm:flex-row sm:items-center"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-slate-900">{tpl.name}</span>
                      {tpl.is_official && (
                        <span className="inline-flex items-center gap-1 rounded-full bg-sky-100 px-2 py-0.5 text-[10px] font-semibold text-sky-800">
                          <Sparkles className="h-2.5 w-2.5" /> 官方免费
                        </span>
                      )}
                      {(tpl.primary_category || tpl.category) && (() => {
                        const catMeta = formatCategoryDisplay(tpl.primary_category, tpl.category);
                        return (
                          <span className="rounded-full bg-violet-100 px-2 py-0.5 text-[10px] font-medium text-violet-800">
                            {catMeta.primaryLabel} · {catMeta.subLabel}
                          </span>
                        );
                      })()}
                      {isFree ? (
                        <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2 py-0.5 text-[10px] font-semibold text-emerald-800">
                          公开免费 · 免登录
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-full bg-indigo-100 px-2 py-0.5 text-[10px] font-semibold text-indigo-800">
                          <Lock className="h-2.5 w-2.5" /> 存量指定授权
                        </span>
                      )}
                      {renderReviewBadge(tpl)}
                    </div>
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-500">
                      <span>{tpl.id}</span>
                      <span>·</span>
                      <span>{tpl.slug}</span>
                      <span>·</span>
                      <span>v{tpl.latest_version}</span>
                      <span>·</span>
                      <span className="rounded bg-white px-1.5 py-0.5 text-slate-700">
                        {tpl.profile}
                      </span>
                      {tpl.license && (
                        <span className="rounded bg-white px-1.5 py-0.5 text-slate-600">
                          {tpl.license}
                        </span>
                      )}
                      {tpl.package_size_bytes !== undefined && (
                        <span>· {formatBytes(tpl.package_size_bytes)}</span>
                      )}
                      {isSafeHttpUrl(tpl.upstream_url) && (
                        <a
                          href={tpl.upstream_url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-0.5 text-sky-700 hover:underline"
                        >
                          <ExternalLink className="h-2.5 w-2.5" /> 上游源码
                        </a>
                      )}
                    </div>
                    {tpl.description && (
                      <p className="truncate text-[11px] text-slate-600">
                        {tpl.description}
                      </p>
                    )}
                    {Array.isArray(tpl.tags) && tpl.tags.length > 0 && (
                      <div className="flex flex-wrap gap-1 pt-0.5">
                        {tpl.tags.map((tag) => {
                          const isSelectedTag =
                            tagFilter.trim().toLowerCase() === tag.trim().toLowerCase();
                          return (
                            <button
                              key={tag}
                              type="button"
                              onClick={() => {
                                const nextTag = isSelectedTag ? "" : tag.trim();
                                setTagFilter(nextTag);
                                setDebouncedTagFilter(nextTag);
                              }}
                              title={`按精确标签 #${tag} 筛选`}
                              className={`rounded px-1.5 py-0.5 font-mono text-[10px] transition ${
                                isSelectedTag
                                  ? "bg-emerald-600 text-white"
                                  : "bg-slate-200/70 text-slate-700 hover:bg-slate-300/80"
                              }`}
                            >
                              #{tag}
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </div>
                  <button
                    type="button"
                    disabled={acquiringId === tpl.id}
                    onClick={() => void handleAcquire(tpl.id)}
                    className="inline-flex shrink-0 items-center justify-center gap-1 rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                  >
                    <Download className="h-3.5 w-3.5" />
                    {acquiringId === tpl.id ? "签发中..." : "CDN 获取"}
                  </button>
                </div>
              );
            })
          )}
        </div>

        {/* Pagination Footer */}
        {!loadingCatalog && catalogItems.length > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-2.5 text-[11px] text-slate-500">
            <span>
              已加载 {catalogItems.length} / {totalVisible} 个可见模板
            </span>
            {hasMore && nextCursor ? (
              <button
                type="button"
                data-testid="template-catalog-load-more"
                disabled={loadingMore}
                onClick={() => void handleLoadMore()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-50"
              >
                {loadingMore ? (
                  <>
                    <Loader2 className="h-3.5 w-3.5 animate-spin text-emerald-600" />
                    正在加载下一页...
                  </>
                ) : (
                  <>
                    加载更多 / 下一页
                    {totalVisible > catalogItems.length && (
                      <span className="font-normal text-slate-500">
                        （剩余 {totalVisible - catalogItems.length}）
                      </span>
                    )}
                  </>
                )}
              </button>
            ) : (
              <span className="text-slate-400">
                已加载全部 {totalVisible} 个可见模板
              </span>
            )}
          </div>
        )}
      </div>

      {/* Right: B03 / O02 / T08 / T09 Governance & Product Boundary Card */}
      <div
        data-testid="template-market-governance-boundary-card"
        className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs lg:col-span-4"
      >
        <div className="space-y-2 rounded-xl border border-emerald-200 bg-emerald-50/60 p-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-emerald-950">
            <Sparkles className="h-4 w-4 text-emerald-700" />
            <span>个人桌面版免登录免费且不限量</span>
          </div>
          <p className="leading-relaxed text-emerald-900/90">
            个人桌面版完全免费且不限量，无需登录官网账号即可免费检索、下载所有官方公共模板，并在本地创建与复用个人私有模板；如需使用官方中继服务器转发跨设备流量，可在账单页按需独立按量充值。
          </p>
          <p className="text-[11px] text-emerald-800/80">
            依据产品边界（B03 / O02），官网不再提供个人云端模板发布或创作者会员入口。
          </p>
        </div>

        <div className="space-y-2 rounded-xl border border-sky-200 bg-sky-50/60 p-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-sky-950">
            <ShieldCheck className="h-4 w-4 text-sky-700" />
            <span>官方公共目录三权治理（T08）</span>
          </div>
          <p className="leading-relaxed text-sky-900/90">
            所有官网公共模板均遵循「作者创建草稿 → 独立审核员安全复核 → 发布员核验 SHA-256 摘要上架」三权分离流程，并附带 Ed25519 官方签名与验证包证据，防止单人自审自发。
          </p>
        </div>

        <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Building2 className="h-4 w-4 text-slate-700" />
            <span>组织私库与官网公共目录严格隔离（T09）</span>
          </div>
          <p className="leading-relaxed text-slate-700">
            组织私有模板完全托管在企业自建的独立组织后台（org-server）内。官网已永久关闭组织联网投稿通道，历史归档记录仅作元数据留痕，不会混入公共可安装模板市场。
          </p>
        </div>
      </div>
    </section>
  );
}
