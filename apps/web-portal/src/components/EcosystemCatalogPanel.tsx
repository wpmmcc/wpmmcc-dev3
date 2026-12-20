import { useEffect, useMemo, useState } from "react";
import {
  Boxes,
  Check,
  Copy,
  Cpu,
  Database,
  ExternalLink,
  Globe,
  HardDrive,
  Layers,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  Workflow,
} from "lucide-react";
import {
  DEFAULT_CLOUD_API,
  fetchPublicCatalogSnapshot,
  fetchPublicIndustrySolutions,
  fetchPublicMcpConnectors,
  fetchPublicOssCatalog,
  fetchPublicSkillCatalog,
  OFFICIAL_INDUSTRIES,
  type IndustrySolutionItem,
  type McpPlatformConnectorItem,
  type OfficialCatalogOssItem,
  type OfficialCatalogSkillItem,
  type PortalEcosystemCatalogPayload,
  type PortalEcosystemMirrorsPayload,
  type PortalRegistryBundleResp,
  type PortalTemplateItem,
} from "../api";

interface Props {
  bundle: PortalRegistryBundleResp | null;
  loading: boolean;
  officialTemplates: PortalTemplateItem[];
  onRefresh: () => void;
  apiBase?: string;
  initialIndustrySolutions?: IndustrySolutionItem[];
  initialMcpConnectors?: McpPlatformConnectorItem[];
  initialOssItems?: OfficialCatalogOssItem[];
  initialSkillItems?: OfficialCatalogSkillItem[];
}

function safeParseJson<T>(raw?: string | null): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export default function EcosystemCatalogPanel({
  bundle,
  loading,
  officialTemplates,
  onRefresh,
  apiBase,
  initialIndustrySolutions,
  initialMcpConnectors,
  initialOssItems,
  initialSkillItems,
}: Props) {
  const [catFilter, setCatFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [copiedPubkey, setCopiedPubkey] = useState(false);
  const [industryFilter, setIndustryFilter] = useState("all");
  const [industrySearch, setIndustrySearch] = useState("");
  const [mcpRegionFilter, setMcpRegionFilter] = useState<"all" | "cn" | "global">("all");
  const [solutions, setSolutions] = useState<IndustrySolutionItem[]>(
    () => initialIndustrySolutions ?? []
  );
  const [mcpConnectors, setMcpConnectors] = useState<McpPlatformConnectorItem[]>(
    () => initialMcpConnectors ?? []
  );
  const [ossCatalog, setOssCatalog] = useState<OfficialCatalogOssItem[]>(
    () => initialOssItems ?? []
  );
  const [skillCatalog, setSkillCatalog] = useState<OfficialCatalogSkillItem[]>(
    () => initialSkillItems ?? []
  );
  const [publicEcoLoading, setPublicEcoLoading] = useState(false);

  const resolvedApiBase = useMemo(() => {
    if (apiBase && apiBase.trim()) return apiBase.trim();
    try {
      if (typeof window !== "undefined") {
        const stored = window.sessionStorage.getItem("wpmmcc_portal_api_base");
        if (stored && stored.trim()) return stored.trim();
      }
    } catch {
      // Ignore storage errors
    }
    return DEFAULT_CLOUD_API;
  }, [apiBase]);

  useEffect(() => {
    if (initialIndustrySolutions) setSolutions(initialIndustrySolutions);
  }, [initialIndustrySolutions]);

  useEffect(() => {
    if (initialMcpConnectors) setMcpConnectors(initialMcpConnectors);
  }, [initialMcpConnectors]);

  useEffect(() => {
    if (initialOssItems) setOssCatalog(initialOssItems);
  }, [initialOssItems]);

  useEffect(() => {
    if (initialSkillItems) setSkillCatalog(initialSkillItems);
  }, [initialSkillItems]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    if (
      initialIndustrySolutions &&
      initialMcpConnectors &&
      initialOssItems &&
      initialSkillItems
    ) {
      return;
    }
    const ac = new AbortController();
    setPublicEcoLoading(true);
    void Promise.all([
      initialIndustrySolutions
        ? Promise.resolve(null)
        : fetchPublicIndustrySolutions(resolvedApiBase, undefined, ac.signal).catch(() => null),
      initialMcpConnectors
        ? Promise.resolve(null)
        : fetchPublicMcpConnectors(resolvedApiBase, undefined, ac.signal).catch(() => null),
      initialOssItems && initialSkillItems
        ? Promise.resolve(null)
        : fetchPublicCatalogSnapshot(resolvedApiBase).catch(() => null),
    ])
      .then(async ([solResp, mcpResp, snapResp]) => {
        if (ac.signal.aborted) return;
        if (solResp && Array.isArray(solResp.items)) {
          setSolutions(solResp.items);
        } else if (!initialIndustrySolutions && snapResp?.industry_solutions) {
          setSolutions(snapResp.industry_solutions);
        }
        if (mcpResp && Array.isArray(mcpResp.items)) {
          setMcpConnectors(mcpResp.items);
        }
        if (!initialOssItems) {
          if (snapResp && Array.isArray(snapResp.oss_items) && snapResp.oss_items.length > 0) {
            setOssCatalog(snapResp.oss_items);
          } else {
            const ossPage = await fetchPublicOssCatalog(
              resolvedApiBase,
              { page_size: 100 },
              ac.signal
            ).catch(() => null);
            if (!ac.signal.aborted && ossPage && Array.isArray(ossPage.items)) {
              setOssCatalog(ossPage.items);
            }
          }
        }
        if (!initialSkillItems) {
          if (snapResp && Array.isArray(snapResp.skill_items) && snapResp.skill_items.length > 0) {
            setSkillCatalog(snapResp.skill_items);
          } else {
            const skPage = await fetchPublicSkillCatalog(
              resolvedApiBase,
              { page_size: 100 },
              ac.signal
            ).catch(() => null);
            if (!ac.signal.aborted && skPage && Array.isArray(skPage.items)) {
              setSkillCatalog(skPage.items);
            }
          }
        }
      })
      .finally(() => {
        if (!ac.signal.aborted) setPublicEcoLoading(false);
      });
    return () => ac.abort();
  }, [
    resolvedApiBase,
    bundle?.etag,
    initialIndustrySolutions,
    initialMcpConnectors,
    initialOssItems,
    initialSkillItems,
  ]);

  const ossLookup = useMemo(() => {
    const map = new Map<string, OfficialCatalogOssItem>();
    for (const item of ossCatalog) {
      map.set(String(item.id), item);
      if (item.slug) map.set(item.slug.toLowerCase(), item);
    }
    return map;
  }, [ossCatalog]);

  const skillLookup = useMemo(() => {
    const map = new Map<string, OfficialCatalogSkillItem>();
    for (const item of skillCatalog) {
      map.set(item.id, item);
      map.set(item.id.toLowerCase(), item);
      if (item.slug) map.set(item.slug.toLowerCase(), item);
    }
    return map;
  }, [skillCatalog]);

  const filteredSolutions = useMemo(() => {
    const q = industrySearch.trim().toLowerCase();
    return solutions.filter((s) => {
      if (industryFilter !== "all" && s.industry_key !== industryFilter) return false;
      if (!q) return true;
      const ossMatch = s.oss_project_ids.some((id) => {
        const hit = ossLookup.get(id) ?? ossLookup.get(id.toLowerCase());
        return (
          id.toLowerCase().includes(q) ||
          Boolean(hit?.name.toLowerCase().includes(q)) ||
          Boolean(hit?.desc?.toLowerCase().includes(q))
        );
      });
      const skillMatch = s.skill_ids.some((id) => {
        const hit = skillLookup.get(id) ?? skillLookup.get(id.toLowerCase());
        return (
          id.toLowerCase().includes(q) ||
          Boolean(hit?.name.toLowerCase().includes(q)) ||
          Boolean(hit?.description?.toLowerCase().includes(q))
        );
      });
      return (
        s.name.toLowerCase().includes(q) ||
        s.summary.toLowerCase().includes(q) ||
        s.industry_key.toLowerCase().includes(q) ||
        ossMatch ||
        skillMatch
      );
    });
  }, [solutions, industryFilter, industrySearch, ossLookup, skillLookup]);

  const filteredConnectors = useMemo(() => {
    if (mcpRegionFilter === "all") return mcpConnectors;
    return mcpConnectors.filter((c) => c.region === mcpRegionFilter);
  }, [mcpConnectors, mcpRegionFilter]);

  const cnConnectorCount = useMemo(
    () => mcpConnectors.filter((c) => c.region === "cn").length,
    [mcpConnectors]
  );
  const globalConnectorCount = useMemo(
    () => mcpConnectors.filter((c) => c.region === "global").length,
    [mcpConnectors]
  );

  const mirrorsPayload = useMemo(
    () =>
      safeParseJson<PortalEcosystemMirrorsPayload>(
        bundle?.envelopes?.["mirrors.json"]?.payload_json
      ),
    [bundle]
  );

  const catalogPayload = useMemo(
    () =>
      safeParseJson<PortalEcosystemCatalogPayload>(
        bundle?.envelopes?.["capability-catalog.json"]?.payload_json
      ),
    [bundle]
  );

  const capabilities = useMemo(
    () => catalogPayload?.capabilities ?? [],
    [catalogPayload]
  );

  const categories = useMemo(() => {
    const uniq = Array.from(new Set(capabilities.map((c) => c.category)));
    return uniq.sort();
  }, [capabilities]);

  const filteredCapabilities = useMemo(() => {
    const q = search.trim().toLowerCase();
    return capabilities.filter((cap) => {
      if (catFilter !== "all" && cap.category !== catFilter) return false;
      if (!q) return true;
      return (
        cap.capability_id.toLowerCase().includes(q) ||
        cap.display_name.toLowerCase().includes(q) ||
        cap.image.toLowerCase().includes(q) ||
        cap.description.toLowerCase().includes(q)
      );
    });
  }, [capabilities, catFilter, search]);

  const providerHubs = mirrorsPayload?.providers ?? {};
  const tools = useMemo(() => mirrorsPayload?.catalog ?? [], [mirrorsPayload]);
  const cnRegistries = mirrorsPayload?.layers?.containers?.registries_cn ?? [];
  const prefixMirrors = mirrorsPayload?.layers?.containers?.prefix_mirrors_cn ?? {};
  const prefixCandidateMap =
    mirrorsPayload?.layers?.containers?.prefix_mirror_candidates_cn ?? {};
  const aptMirrorCn = mirrorsPayload?.layers?.containers?.apt_mirror_cn;
  const ubuntuMirrorsCn = mirrorsPayload?.layers?.containers?.ubuntu_mirrors_cn ?? [];
  const alpineMirrorCn = mirrorsPayload?.layers?.containers?.alpine_mirror_cn;
  const pytorchCn = mirrorsPayload?.layers?.pytorch_wheels?.cn ?? {};
  const pmCn = mirrorsPayload?.layers?.package_managers?.cn ?? {};
  const pmCandidatePools = mirrorsPayload?.layers?.package_manager_candidates?.cn ?? {};
  const regionMatrix = mirrorsPayload?.regions ?? {};
  const modelsCn = mirrorsPayload?.layers?.models?.cn ?? {};
  const ollamaAliases = mirrorsPayload?.layers?.ollama_cn_aliases ?? {};

  const handleCopyPubkey = async () => {
    if (!bundle?.public_key_b64) return;
    try {
      await navigator.clipboard.writeText(bundle.public_key_b64);
      setCopiedPubkey(true);
      window.setTimeout(() => setCopiedPubkey(false), 2000);
    } catch {
      // Ignore clipboard failures in restricted headless browsers
    }
  };

  return (
    <section
      id="ecosystem-catalog"
      data-testid="ecosystem-catalog-panel"
      className="space-y-5 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Globe className="h-5 w-5 text-emerald-600" />
            <h2 className="text-lg font-bold text-slate-900">
              官网实时镜像源 · 能力目录与镜像版本（Track-B Ed25519 签名同步）
            </h2>
          </div>
          <p className="mt-1 text-xs text-slate-500">
            免登录公开可读：客户端启动与手动刷新将自动核验以下 Ed25519 签名清单并同步到本地，实时覆盖镜像源、工具链 SHA256 与容器能力矩阵。
          </p>
        </div>
        <button
          type="button"
          disabled={loading}
          data-testid="ecosystem-refresh-btn"
          onClick={onRefresh}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          刷新实时清单
        </button>
      </div>

      {!bundle ? (
        <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50 p-6 text-center text-xs text-slate-500">
          {loading ? "正在从 Cloud API 加载 Ed25519 签名清单..." : "暂未获取到官方注册表 Bundle。"}
        </div>
      ) : (
        <>
          {/* Cryptographic Summary + 3 Signed Assets */}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
            <div className="rounded-xl border border-emerald-200 bg-emerald-50/50 p-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-1 font-semibold text-emerald-900">
                  <ShieldCheck className="h-4 w-4 text-emerald-600" />
                  Ed25519 官方公钥
                </span>
                <button
                  type="button"
                  onClick={() => void handleCopyPubkey()}
                  className="inline-flex items-center gap-1 rounded bg-white px-1.5 py-0.5 text-[10px] font-medium text-emerald-800 ring-1 ring-emerald-200 hover:bg-emerald-50"
                >
                  {copiedPubkey ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  {copiedPubkey ? "已复制" : "复制"}
                </button>
              </div>
              <div
                data-testid="ecosystem-pubkey-b64"
                className="mt-1.5 break-all rounded bg-white/80 p-1.5 font-mono text-[10px] text-slate-700"
              >
                {bundle.public_key_b64}
              </div>
              <div className="mt-1 font-mono text-[10px] text-emerald-800">
                ETag: {bundle.etag} · 官方模板 {officialTemplates.length} 个
              </div>
            </div>

            {(["mirrors.json", "capability-catalog.json", "agent-adapters.json"] as const).map(
              (assetKey) => {
                const summary = bundle.summaries?.[assetKey];
                const env = bundle.envelopes?.[assetKey];
                return (
                  <div
                    key={assetKey}
                    data-testid={`ecosystem-asset-${assetKey}`}
                    className="rounded-xl border border-slate-200 bg-slate-50/70 p-3 text-xs"
                  >
                    <div className="font-mono text-[11px] font-bold text-slate-900">
                      {assetKey}
                    </div>
                    <div className="mt-1 text-[11px] text-slate-700">
                      版本：<strong className="font-mono">{summary?.version ?? env?.version ?? "-"}</strong>
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[10px] text-slate-500">
                      SHA256: {summary?.sha256?.slice(0, 16) ?? "-"}...
                    </div>
                    <div className="mt-1 inline-block rounded bg-white px-1.5 py-0.5 text-[10px] text-slate-600 ring-1 ring-slate-200">
                      来源：{summary?.source ?? "embedded"}
                    </div>
                  </div>
                );
              }
            )}
          </div>

          {/* Container & Mirror Matrix */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="space-y-2.5 rounded-xl border border-slate-200 bg-slate-50/60 p-4 text-xs">
              <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                <Server className="h-4 w-4 text-sky-600" />
                容器镜像加速器与非 Hub 前缀重写规则 (mirrors.json v
                {mirrorsPayload?.schema_version ?? "2.0"})
              </div>
              <div>
                <div className="mb-1 text-[11px] font-medium text-slate-600">
                  中国大陆 Docker Hub 加速节点：
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {cnRegistries.map((host) => (
                    <span
                      key={host}
                      className="rounded-md bg-white px-2 py-0.5 font-mono text-[11px] text-slate-800 ring-1 ring-slate-200"
                    >
                      {host}
                    </span>
                  ))}
                </div>
              </div>
              <div>
                <div className="mb-1 text-[11px] font-medium text-slate-600">
                  非 Docker Hub 自动代理前缀重写 (Compose / Podman)：
                </div>
                <div className="grid grid-cols-1 gap-1 sm:grid-cols-2">
                  {Object.entries(prefixMirrors).map(([orig, proxy]) => {
                    const extraCount = prefixCandidateMap[orig]?.length ?? 1;
                    return (
                      <div
                        key={orig}
                        className="flex items-center justify-between rounded bg-white px-2 py-1 font-mono text-[10px] ring-1 ring-slate-200"
                      >
                        <span className="text-slate-600">{orig}</span>
                        <span className="text-emerald-700">
                          -&gt; {proxy}
                          {extraCount > 1 ? ` (+${extraCount - 1})` : ""}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
              {Object.keys(providerHubs).length > 0 && (
                <div>
                  <div className="mb-1 text-[11px] font-medium text-slate-600">
                    智能 Provider 枢纽站模板与动态解析入口 ({Object.keys(providerHubs).length} 座核心枢纽)：
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {Object.entries(providerHubs).map(([pid, hub]) => (
                      <span
                        key={pid}
                        title={`${hub.base_url ?? ""} (${(hub.ecosystems ?? []).join(", ")})`}
                        className="rounded bg-white px-2 py-0.5 font-mono text-[10px] text-indigo-800 ring-1 ring-indigo-200"
                      >
                        {hub.display_name || pid} ({Object.keys(hub.paths ?? {}).length} 路径)
                      </span>
                    ))}
                  </div>
                </div>
              )}
              {Object.keys(regionMatrix).length > 0 && (
                <div>
                  <div className="mb-1 text-[11px] font-medium text-slate-600">
                    全球 4 区智能测速与 EWMA 自动路由矩阵 ({Object.keys(regionMatrix).length} 个大区 ·{" "}
                    {Object.keys(pmCandidatePools).length} 个多候选容灾池)：
                  </div>
                  <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                    {Object.entries(regionMatrix).map(([regKey, regProf]) => (
                      <div
                        key={regKey}
                        className="rounded bg-white px-2.5 py-1.5 text-[10px] ring-1 ring-slate-200"
                      >
                        <div className="flex items-center justify-between font-semibold text-slate-800">
                          <span className="font-mono">{regKey}</span>
                          <span className="text-slate-500">
                            {(regProf.apt_mirrors?.length ?? 0)} APT ·{" "}
                            {(regProf.alpine_mirrors?.length ?? 0)} Alpine ·{" "}
                            {(regProf.container_registries?.length ?? 0)} OCI
                          </span>
                        </div>
                        {regProf.display_name && (
                          <div className="mt-0.5 truncate text-slate-500">
                            {regProf.display_name}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
              {(aptMirrorCn || alpineMirrorCn || ubuntuMirrorsCn.length > 0 || Object.keys(pytorchCn).length > 0) && (
                <div className="flex flex-wrap gap-1.5 text-[10px] text-slate-600">
                  {aptMirrorCn && (
                    <span className="rounded bg-white px-2 py-0.5 font-mono ring-1 ring-slate-200">
                      APT_MIRROR={aptMirrorCn}
                    </span>
                  )}
                  {ubuntuMirrorsCn[0] && (
                    <span className="rounded bg-white px-2 py-0.5 font-mono ring-1 ring-slate-200">
                      UBUNTU_MIRROR={ubuntuMirrorsCn[0]}
                    </span>
                  )}
                  {alpineMirrorCn && (
                    <span className="rounded bg-white px-2 py-0.5 font-mono ring-1 ring-slate-200">
                      ALPINE_MIRROR={alpineMirrorCn}
                    </span>
                  )}
                  {Object.keys(pytorchCn).length > 0 && (
                    <span className="rounded bg-white px-2 py-0.5 font-mono text-emerald-800 ring-1 ring-emerald-200">
                      PYTORCH_WHEELS={Object.keys(pytorchCn).join("/")}
                    </span>
                  )}
                </div>
              )}
              <div className="grid grid-cols-1 gap-1.5 pt-1 text-[10px] text-slate-600 sm:grid-cols-2">
                <div className="rounded bg-white p-2 ring-1 ring-slate-200">
                  <div className="font-semibold text-slate-800">
                    语言与前端工具镜像 (CN · {Object.keys(pmCn).length} 项)
                  </div>
                  <div className="mt-1 max-h-32 space-y-0.5 overflow-y-auto pr-1 font-mono">
                    {Object.entries(pmCn).map(([k, v]) => (
                      <div key={k} className="truncate" title={`${k}=${v}`}>
                        {k}={v}
                      </div>
                    ))}
                  </div>
                </div>
                <div className="rounded bg-white p-2 ring-1 ring-slate-200">
                  <div className="font-semibold text-slate-800">大模型推理加速 (CN)</div>
                  <div className="mt-1 space-y-0.5 font-mono">
                    {Object.entries(modelsCn).map(([k, v]) => (
                      <div key={k} className="truncate" title={`${k}=${v}`}>
                        {k}={v}
                      </div>
                    ))}
                    {Object.keys(ollamaAliases).length > 0 && (
                      <div className="pt-1 font-sans text-[10px] text-emerald-700">
                        Ollama ModelScope 自动映射：{Object.keys(ollamaAliases).length} 个常用模型别名
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </div>

            {/* Managed Toolchains */}
            <div className="space-y-2.5 rounded-xl border border-slate-200 bg-slate-50/60 p-4 text-xs">
              <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                <HardDrive className="h-4 w-4 text-indigo-600" />
                受管二进制与工具链目录（{tools.length} 项 · 多源容灾 + 6 平台 SHA256）
              </div>
              <div className="max-h-56 space-y-1.5 overflow-y-auto pr-1">
                {tools.map((tool) => {
                  const plats = Object.keys(tool.platforms ?? {});
                  const cnCount = Math.max(
                    tool.cn_mirrors?.length ?? 0,
                    tool.cn_mirror ? 1 : 0
                  );
                  return (
                    <div
                      key={tool.tool_id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-white px-3 py-2 ring-1 ring-slate-200"
                    >
                      <div className="min-w-0">
                        <div className="font-semibold text-slate-900">
                          {tool.display_name}{" "}
                          <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-700">
                            {tool.version}
                          </span>
                        </div>
                        <div className="mt-0.5 text-[10px] text-slate-500">
                          策略：{tool.install_strategy} · 国内镜像候选 {cnCount} 路
                          {plats.length > 0 ? ` · 平台 SHA256 (${plats.length})` : " · 系统安装引导"}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          {/* 35+ Capability Catalog & Pinned Image Matrix */}
          <div className="space-y-3 border-t border-slate-200 pt-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900">
                <Boxes className="h-4 w-4 text-emerald-600" />
                容器能力积木目录（共 {capabilities.length} 项 · 严禁 :latest 浮动 tag）
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <div className="relative">
                  <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-400" />
                  <input
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="搜索能力 / 镜像名"
                    className="rounded-lg border border-slate-200 py-1 pr-3 pl-8 text-xs"
                  />
                </div>
                <select
                  value={catFilter}
                  onChange={(e) => setCatFilter(e.target.value)}
                  className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs"
                >
                  <option value="all">全部分类 ({capabilities.length})</option>
                  {categories.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid max-h-96 grid-cols-1 gap-2.5 overflow-y-auto pr-1 md:grid-cols-2 lg:grid-cols-3">
              {filteredCapabilities.map((cap) => (
                <div
                  key={cap.capability_id}
                  data-testid={`ecosystem-cap-${cap.capability_id}`}
                  className="flex flex-col justify-between gap-1.5 rounded-xl border border-slate-200 bg-slate-50/50 p-3 text-xs"
                >
                  <div>
                    <div className="flex items-start justify-between gap-2">
                      <span className="font-semibold text-slate-900">{cap.display_name}</span>
                      <span className="shrink-0 rounded bg-slate-200 px-1.5 py-0.5 font-mono text-[10px] text-slate-700">
                        {cap.category}
                      </span>
                    </div>
                    <div className="mt-1 break-all rounded bg-white px-2 py-1 font-mono text-[10px] text-emerald-800 ring-1 ring-slate-200">
                      {cap.image}
                    </div>
                    <p className="mt-1 line-clamp-2 text-[11px] text-slate-600">{cap.description}</p>
                  </div>
                  <div className="space-y-1 border-t border-slate-200/70 pt-1.5 text-[10px] text-slate-500">
                    <div className="flex flex-wrap items-center justify-between gap-1">
                      <span className="inline-flex items-center gap-1">
                        <Cpu className="h-3 w-3" />
                        {cap.default_resources.mem_limit_mb} MiB / {cap.default_resources.cpus} vCPU
                      </span>
                      <span>
                        {cap.verified_digest ? "Digest 已锁" : "Minor/Patch Tag 已锁"}
                      </span>
                    </div>
                    {cap.profile_affinity && cap.profile_affinity.length > 0 && (
                      <div className="truncate font-mono text-slate-600">
                        适用领域: {cap.profile_affinity.join(", ")}
                      </div>
                    )}
                    {cap.lightweight_alternative && (
                      <div className="text-amber-800">低配建议：{cap.lightweight_alternative}</div>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </>
      )}

      {/* 18 Official Industry Solutions Showcase & 39-Platform MCP Connectors Summary */}
      <div
        data-testid="ecosystem-industry-solutions-section"
        className="space-y-4 border-t border-slate-200 pt-5"
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <Layers className="h-4 w-4 text-emerald-600" />
              <h3 className="text-sm font-bold text-slate-900">
                官方行业解决方案矩阵（18 大行业 · Ed25519 签名下发至桌面端模板中心一键安装）
              </h3>
              <span className="rounded-full bg-emerald-100 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-800">
                {solutions.length} 个行业方案
              </span>
            </div>
            <p className="mt-0.5 text-[11px] text-slate-500">
              每个行业精选 3–6 个官方核验开源项目、2–5 个 Agent Skill/MCP 与可选示例工作流，可直接在桌面端「模板中心 → 行业解决方案」一键部署至本机或服务器。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <input
              value={industrySearch}
              onChange={(e) => setIndustrySearch(e.target.value)}
              placeholder="检索行业 / OSS / Skill..."
              className="w-44 rounded-lg border border-slate-200 px-2.5 py-1 text-xs"
            />
            <select
              value={industryFilter}
              onChange={(e) => setIndustryFilter(e.target.value)}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs"
            >
              <option value="all">全部 18 个行业</option>
              {OFFICIAL_INDUSTRIES.map((ind) => (
                <option key={ind.key} value={ind.key}>
                  {ind.label}
                </option>
              ))}
            </select>
          </div>
        </div>

        {filteredSolutions.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-200 bg-slate-50 px-4 py-5 text-center text-xs text-slate-500">
            {publicEcoLoading
              ? "正在加载官方行业解决方案..."
              : "暂无匹配的行业解决方案（请连接 Cloud API 或在后台发布行业方案）。"}
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
            {filteredSolutions.map((sol) => {
              const indMeta = OFFICIAL_INDUSTRIES.find((i) => i.key === sol.industry_key);
              return (
                <div
                  key={sol.solution_id}
                  data-testid={`ecosystem-solution-${sol.industry_key}`}
                  className="flex flex-col justify-between gap-2 rounded-xl border border-slate-200 bg-slate-50/60 p-3.5 text-xs"
                >
                  <div className="space-y-1.5">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <span className="font-semibold text-slate-900">{sol.name}</span>
                        <div className="font-mono text-[10px] text-emerald-700">
                          {indMeta?.label ?? sol.industry_key} ({sol.industry_key})
                        </div>
                      </div>
                      <span className="shrink-0 rounded bg-white px-1.5 py-0.5 font-mono text-[10px] text-slate-600 ring-1 ring-slate-200">
                        v{sol.version}
                      </span>
                    </div>
                    <p className="line-clamp-2 text-[11px] text-slate-600">{sol.summary}</p>
                    <div className="space-y-1.5 pt-1">
                      <div className="space-y-1">
                        <div className="text-[10px] font-semibold text-slate-600">
                          开源项目组合 ({sol.oss_project_ids.length}):
                        </div>
                        <div className="space-y-1">
                          {sol.oss_project_ids.map((oid) => {
                            const oss =
                              ossLookup.get(oid) ?? ossLookup.get(oid.toLowerCase());
                            if (!oss) {
                              return (
                                <div
                                  key={oid}
                                  className="rounded bg-white px-2 py-1 font-mono text-[10px] text-slate-600 ring-1 ring-slate-200"
                                >
                                  项目标识: {oid}
                                </div>
                              );
                            }
                            return (
                              <div
                                key={oid}
                                className="rounded-lg bg-white px-2 py-1.5 text-[10px] ring-1 ring-slate-200"
                              >
                                <div className="flex flex-wrap items-center justify-between gap-1">
                                  <span className="font-semibold text-slate-900">
                                    {oss.name}
                                  </span>
                                  <div className="flex items-center gap-1">
                                    {oss.recommended_preset && (
                                      <span className="rounded bg-emerald-50 px-1.5 py-0.5 font-mono text-[9px] text-emerald-800">
                                        {oss.recommended_preset}
                                      </span>
                                    )}
                                    {oss.url && /^https?:\/\//i.test(oss.url) && (
                                      <a
                                        href={oss.url}
                                        target="_blank"
                                        rel="noopener noreferrer"
                                        className="inline-flex items-center gap-0.5 text-sky-700 hover:underline"
                                      >
                                        <ExternalLink className="h-2.5 w-2.5" />
                                        GitHub
                                      </a>
                                    )}
                                  </div>
                                </div>
                                {oss.desc && (
                                  <p className="mt-0.5 line-clamp-1 text-slate-500">
                                    {oss.desc}
                                  </p>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      </div>
                      <div className="space-y-1">
                        <div className="text-[10px] font-semibold text-slate-600">
                          配套 Agent Skill / MCP ({sol.skill_ids.length}):
                        </div>
                        <div className="space-y-1">
                          {sol.skill_ids.map((sid) => {
                            const sk =
                              skillLookup.get(sid) ?? skillLookup.get(sid.toLowerCase());
                            if (!sk) {
                              return (
                                <div
                                  key={sid}
                                  className="rounded bg-indigo-50 px-2 py-1 font-mono text-[10px] text-indigo-800 ring-1 ring-indigo-200"
                                >
                                  能力标识: {sid}
                                </div>
                              );
                            }
                            return (
                              <div
                                key={sid}
                                className="rounded-lg bg-indigo-50/70 px-2 py-1 text-[10px] ring-1 ring-indigo-200"
                              >
                                <div className="flex items-center justify-between gap-1">
                                  <span className="font-semibold text-indigo-950">
                                    {sk.name}
                                  </span>
                                  <span className="rounded bg-white px-1.5 py-0.5 font-mono text-[9px] text-indigo-700">
                                    {sk.kind}
                                  </span>
                                </div>
                                {sk.description && (
                                  <p className="mt-0.5 line-clamp-1 text-indigo-900/80">
                                    {sk.description}
                                  </p>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center justify-between border-t border-slate-200/70 pt-2 text-[10px] text-slate-500">
                    {sol.sample_workflow_json ? (
                      <span className="inline-flex items-center gap-1 font-medium text-emerald-700">
                        <Workflow className="h-3 w-3" />
                        含示例工作流
                      </span>
                    ) : (
                      <span>可按需组合工作流</span>
                    )}
                    <span className="font-mono">
                      支持 39 家 MCP 接入 ({mcpConnectors.length || 39})
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {/* 39-Platform MCP Connectors Summary */}
        <div
          data-testid="ecosystem-mcp-connectors-summary"
          className="space-y-2.5 rounded-xl border border-slate-200 bg-slate-50/70 p-4 text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-slate-900">
              <Database className="h-4 w-4 text-sky-600" />
              <span>
                39 家平台 MCP 数据连接器目录（国内 {cnConnectorCount || 18} 家 + 海外{" "}
                {globalConnectorCount || 21} 家）
              </span>
            </div>
            <div className="flex gap-1">
              {(
                [
                  ["all", `全部 (${mcpConnectors.length})`],
                  ["cn", `国内 (${cnConnectorCount})`],
                  ["global", `海外 (${globalConnectorCount})`],
                ] as const
              ).map(([reg, label]) => (
                <button
                  key={reg}
                  type="button"
                  onClick={() => setMcpRegionFilter(reg)}
                  className={`rounded-md px-2 py-1 text-[11px] font-medium ${
                    mcpRegionFilter === reg
                      ? "bg-slate-900 text-white"
                      : "border border-slate-200 bg-white text-slate-600 hover:bg-slate-100"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
          {filteredConnectors.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {filteredConnectors.map((conn) => (
                <span
                  key={conn.platform_id}
                  title={`${conn.transport_priority} · ${conn.auth_kind} · ${conn.capabilities.join(", ")}`}
                  className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[10px] ring-1 ${
                    conn.transport_priority === "official_remote_http"
                      ? "bg-emerald-50 text-emerald-900 ring-emerald-200"
                      : "bg-white text-slate-700 ring-slate-200"
                  }`}
                >
                  <span className="font-semibold">{conn.display_name}</span>
                  <span className="font-mono opacity-70">
                    {conn.transport_priority === "official_remote_http" ? "HTTP" : "Container"}
                  </span>
                </span>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
