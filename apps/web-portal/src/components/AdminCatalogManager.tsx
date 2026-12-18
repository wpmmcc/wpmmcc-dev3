import { useEffect, useState } from "react";
import {
  BookOpen,
  CheckCircle2,
  GitBranch,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
} from "lucide-react";
import {
  adminDeleteOfficialOssItem,
  adminDeleteOfficialSkillItem,
  adminListOfficialOssCatalog,
  adminListOfficialSkillCatalog,
  adminUpdateOfficialOssStatus,
  adminUpdateOfficialSkillStatus,
  adminUpsertOfficialOssItem,
  adminUpsertOfficialSkillItem,
  OFFICIAL_CATALOG_PRIMARY_CATEGORIES,
  OFFICIAL_OSS_DELIVERY_FORMS,
  OFFICIAL_SKILL_KINDS,
  type AdminCredentials,
  type OfficialCatalogOssItem,
  type OfficialCatalogSkillItem,
} from "../api";

interface Props {
  apiBase: string;
  adminAuth: AdminCredentials | string;
  adminRole: string | null;
  onNotify: (message: string, tone?: "success" | "error" | "info") => void;
}

export default function AdminCatalogManager({
  apiBase,
  adminAuth,
  adminRole,
  onNotify,
}: Props) {
  const [subMode, setSubMode] = useState<"oss" | "skills">("oss");
  const [busy, setBusy] = useState(false);
  const [catalogVersion, setCatalogVersion] = useState("2026.12.1");
  const [sequence, setSequence] = useState<number>(1);
  const [updatedAt, setUpdatedAt] = useState<string>("");

  const [ossItems, setOssItems] = useState<OfficialCatalogOssItem[]>([]);
  const [skillItems, setSkillItems] = useState<OfficialCatalogSkillItem[]>([]);
  const [filterCategory, setFilterCategory] = useState<string>("all");
  const [filterFormOrKind, setFilterFormOrKind] = useState<string>("all");
  const [searchKw, setSearchKw] = useState<string>("");

  // OSS upsert form state
  const [ossEditId, setOssEditId] = useState<number | null>(null);
  const [ossName, setOssName] = useState("");
  const [ossUrl, setOssUrl] = useState("");
  const [ossPrimary, setOssPrimary] = useState("ai-agents");
  const [ossSubLabel, setOssSubLabel] = useState("AI 应用与工作流");
  const [ossForm, setOssForm] = useState("deployable_service");
  const [ossTier, setOssTier] = useState("L1");
  const [ossPreset, setOssPreset] = useState("python-ai");
  const [ossPort, setOssPort] = useState<number>(8000);
  const [ossLicense, setOssLicense] = useState("Apache-2.0");
  const [ossLang, setOssLang] = useState("Python");
  const [ossStars, setOssStars] = useState<number>(10000);
  const [ossTags, setOssTags] = useState("");
  const [ossDesc, setOssDesc] = useState("");

  // Skill upsert form state
  const [skillEditId, setSkillEditId] = useState<string | null>(null);
  const [skillSlug, setSkillSlug] = useState("");
  const [skillName, setSkillName] = useState("");
  const [skillKind, setSkillKind] = useState("skill_md");
  const [skillPrimary, setSkillPrimary] = useState("ai-agents");
  const [skillPublisher, setSkillPublisher] = useState("WPMMCC Official");
  const [skillUrl, setSkillUrl] = useState("");
  const [skillCmd, setSkillCmd] = useState("SKILL.md");
  const [skillDesc, setSkillDesc] = useState("");
  const [skillMd, setSkillMd] = useState("");

  const isSuperAdmin = (adminRole || "").trim().toLowerCase() === "super_admin";

  const loadCatalogs = async (silent = false) => {
    setBusy(true);
    try {
      const [ossResp, skResp] = await Promise.all([
        adminListOfficialOssCatalog(apiBase, adminAuth),
        adminListOfficialSkillCatalog(apiBase, adminAuth),
      ]);
      setOssItems(Array.isArray(ossResp.items) ? ossResp.items : []);
      setSkillItems(Array.isArray(skResp.items) ? skResp.items : []);
      setCatalogVersion(ossResp.catalog_version || skResp.catalog_version || "2026.12.1");
      setSequence(Math.max(ossResp.sequence || 1, skResp.sequence || 1));
      setUpdatedAt(ossResp.updated_at || skResp.updated_at || "");
      if (!silent) {
        onNotify(
          `已同步官方目录管理账本（sequence=${Math.max(ossResp.sequence || 1, skResp.sequence || 1)}）`,
          "success"
        );
      }
    } catch (err) {
      onNotify(
        err instanceof Error ? err.message : "加载官方开源与 Skill 目录失败",
        "error"
      );
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    void loadCatalogs(true);
  }, [apiBase]);

  const resetOssForm = () => {
    setOssEditId(null);
    setOssName("");
    setOssUrl("");
    setOssPrimary("ai-agents");
    setOssSubLabel("AI 应用与工作流");
    setOssForm("deployable_service");
    setOssTier("L1");
    setOssPreset("python-ai");
    setOssPort(8000);
    setOssLicense("Apache-2.0");
    setOssLang("Python");
    setOssStars(10000);
    setOssTags("");
    setOssDesc("");
  };

  const resetSkillForm = () => {
    setSkillEditId(null);
    setSkillSlug("");
    setSkillName("");
    setSkillKind("skill_md");
    setSkillPrimary("ai-agents");
    setSkillPublisher("WPMMCC Official");
    setSkillUrl("");
    setSkillCmd("SKILL.md");
    setSkillDesc("");
    setSkillMd("");
  };

  const handleSaveOss = async () => {
    if (!ossName.trim() || !ossUrl.trim() || !ossDesc.trim()) {
      onNotify("请填写开源项目仓库名、HTTPS 地址与核心功能说明。", "error");
      return;
    }
    setBusy(true);
    try {
      const res = await adminUpsertOfficialOssItem(apiBase, adminAuth, {
        id: ossEditId ?? undefined,
        name: ossName.trim(),
        url: ossUrl.trim(),
        primary_category: ossPrimary,
        subcategory_label: ossSubLabel.trim() || undefined,
        delivery_form: ossForm,
        tier: ossTier,
        recommended_preset: ossPreset,
        default_port: ossForm === "cli_desktop_tool" ? 0 : ossPort,
        license: ossLicense.trim() || "MIT",
        lang: ossLang.trim(),
        stars: ossStars,
        tags: ossTags.trim(),
        description: ossDesc.trim(),
        status: "active",
      });
      resetOssForm();
      await loadCatalogs(true);
      onNotify(
        `官方开源项目已保存并签名发布（#${res.id} · sequence=${res.sequence}）`,
        "success"
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "保存开源项目失败", "error");
    } finally {
      setBusy(false);
    }
  };

  const handleSaveSkill = async () => {
    if (!skillSlug.trim() || !skillName.trim() || !skillUrl.trim() || !skillCmd.trim()) {
      onNotify("请填写 Skill Slug、名称、真实上游 HTTPS 地址与可执行安装/启动命令。", "error");
      return;
    }
    setBusy(true);
    try {
      const res = await adminUpsertOfficialSkillItem(apiBase, adminAuth, {
        id: skillEditId ?? undefined,
        slug: skillSlug.trim(),
        name: skillName.trim(),
        kind: skillKind,
        primary_category: skillPrimary,
        publisher: skillPublisher.trim() || "Official",
        url: skillUrl.trim(),
        install_cmd: skillCmd.trim(),
        description: skillDesc.trim(),
        skill_markdown: skillMd.trim() || undefined,
        lifecycle_state: "active",
      });
      resetSkillForm();
      await loadCatalogs(true);
      onNotify(
        `官方 Skill/MCP 已通过 6 道防投毒门禁并签名发布（${res.id} · sequence=${res.sequence}）`,
        "success"
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "保存 Skill 失败", "error");
    } finally {
      setBusy(false);
    }
  };

  const handleToggleOssStatus = async (item: OfficialCatalogOssItem) => {
    const nextStatus = item.status === "active" ? "delisted" : "active";
    setBusy(true);
    try {
      const res = await adminUpdateOfficialOssStatus(apiBase, adminAuth, item.id, nextStatus);
      await loadCatalogs(true);
      onNotify(
        `开源项目 ${item.name} 状态已切换为 ${nextStatus}（sequence=${res.sequence}）`,
        "info"
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "更新开源项目状态失败", "error");
    } finally {
      setBusy(false);
    }
  };

  const handleToggleSkillStatus = async (
    item: OfficialCatalogSkillItem,
    targetState: "active" | "deprecated" | "quarantined_security"
  ) => {
    setBusy(true);
    try {
      const res = await adminUpdateOfficialSkillStatus(apiBase, adminAuth, item.id, targetState);
      await loadCatalogs(true);
      onNotify(
        `Skill ${item.slug} 状态已更新为 ${targetState}（sequence=${res.sequence}）`,
        "info"
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "更新 Skill 状态失败", "error");
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteOss = async (id: number, name: string) => {
    setBusy(true);
    try {
      const res = await adminDeleteOfficialOssItem(apiBase, adminAuth, id);
      await loadCatalogs(true);
      onNotify(`已删除开源项目 ${name}（sequence=${res.sequence}）`, "info");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "删除开源项目失败", "error");
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteSkill = async (id: string, slug: string) => {
    setBusy(true);
    try {
      const res = await adminDeleteOfficialSkillItem(apiBase, adminAuth, id);
      await loadCatalogs(true);
      onNotify(`已删除 Skill ${slug}（sequence=${res.sequence}）`, "info");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "删除 Skill 失败", "error");
    } finally {
      setBusy(false);
    }
  };

  const kw = searchKw.trim().toLowerCase();
  const filteredOss = ossItems.filter((it) => {
    const okCat = filterCategory === "all" || it.primary_category === filterCategory;
    const okForm = filterFormOrKind === "all" || it.delivery_form === filterFormOrKind;
    const okKw =
      !kw ||
      it.name.toLowerCase().includes(kw) ||
      it.desc.toLowerCase().includes(kw) ||
      it.tags.toLowerCase().includes(kw);
    return okCat && okForm && okKw;
  });

  const filteredSkills = skillItems.filter((it) => {
    const okCat = filterCategory === "all" || it.primary_category === filterCategory;
    const okKind = filterFormOrKind === "all" || it.kind === filterFormOrKind;
    const okKw =
      !kw ||
      it.name.toLowerCase().includes(kw) ||
      it.slug.toLowerCase().includes(kw) ||
      it.description.toLowerCase().includes(kw) ||
      it.publisher.toLowerCase().includes(kw);
    return okCat && okKind && okKw;
  });

  return (
    <div data-testid="admin-official-catalog-manager" className="space-y-4">
      {/* Official Remote Signed Feed Banner */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-emerald-200 bg-emerald-50/60 p-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-sm font-bold text-slate-900">
            <BookOpen className="h-4 w-4 text-emerald-700" />
            <span>官方云端签名目录治理中心（客户端零静态内置 · Ed25519 在线热更新）</span>
            <span className="rounded-full bg-emerald-100 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-emerald-900">
              v{catalogVersion} · seq #{sequence}
            </span>
          </div>
          <p className="text-[11px] text-slate-600">
            所有开源项目与 Agent Skill / MCP 均经过真实性核验与二维分类治理，通过
            <code className="mx-1 rounded bg-white px-1.5 py-0.5 font-mono text-emerald-800">
              GET /v1/meta/catalog/snapshot
            </code>
            签名下发给桌面端与 CLI，每次上架/下架自动递增单调防回滚序号并记录审计日志。
            {updatedAt ? ` 最近更新：${new Date(updatedAt).toLocaleString()}` : ""}
          </p>
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={() => void loadCatalogs(false)}
          className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-300 bg-white px-3 py-1.5 font-semibold text-emerald-900 hover:bg-emerald-100 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
          刷新目录账本
        </button>
      </div>

      {/* Mode Switcher & 2-D Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white p-3.5 shadow-sm">
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            data-testid="admin-catalog-submode-oss"
            onClick={() => {
              setSubMode("oss");
              setFilterFormOrKind("all");
            }}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-semibold ${
              subMode === "oss"
                ? "bg-slate-900 text-white"
                : "border border-slate-200 text-slate-700 hover:bg-slate-50"
            }`}
          >
            <GitBranch className="h-3.5 w-3.5" />
            精选开源项目库 ({ossItems.length})
          </button>
          <button
            type="button"
            data-testid="admin-catalog-submode-skills"
            onClick={() => {
              setSubMode("skills");
              setFilterFormOrKind("all");
            }}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-semibold ${
              subMode === "skills"
                ? "bg-slate-900 text-white"
                : "border border-slate-200 text-slate-700 hover:bg-slate-50"
            }`}
          >
            <Sparkles className="h-3.5 w-3.5" />
            真实 Skill / MCP / 插件库 ({skillItems.length})
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="一级业务领域筛选"
            value={filterCategory}
            onChange={(e) => setFilterCategory(e.target.value)}
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
          >
            <option value="all">全部 8 大一级领域</option>
            {OFFICIAL_CATALOG_PRIMARY_CATEGORIES.map((c) => (
              <option key={c.id} value={c.id}>
                {c.label} ({c.id})
              </option>
            ))}
          </select>

          {subMode === "oss" ? (
            <select
              aria-label="开源交付形态筛选"
              value={filterFormOrKind}
              onChange={(e) => setFilterFormOrKind(e.target.value)}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            >
              <option value="all">全部交付形态</option>
              {OFFICIAL_OSS_DELIVERY_FORMS.map((f) => (
                <option key={f.id} value={f.id}>
                  {f.label}
                </option>
              ))}
            </select>
          ) : (
            <select
              aria-label="Skill 能力形态筛选"
              value={filterFormOrKind}
              onChange={(e) => setFilterFormOrKind(e.target.value)}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            >
              <option value="all">全部能力形态</option>
              {OFFICIAL_SKILL_KINDS.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.label}
                </option>
              ))}
            </select>
          )}

          <input
            value={searchKw}
            onChange={(e) => setSearchKw(e.target.value)}
            placeholder="搜索名称 / 标签 / 发布方..."
            className="w-52 rounded-lg border border-slate-200 px-3 py-1.5"
          />
        </div>
      </div>

      {/* OSS Management Panel */}
      {subMode === "oss" && (
        <div className="space-y-4">
          <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="flex items-center justify-between">
              <div className="font-semibold text-slate-900">
                {ossEditId
                  ? `编辑官方开源项目 #${ossEditId}`
                  : "新增官方核验开源项目（自动递增签名快照序号）"}
              </div>
              {ossEditId && (
                <button
                  type="button"
                  onClick={resetOssForm}
                  className="text-[11px] text-slate-500 underline"
                >
                  取消编辑
                </button>
              )}
            </div>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
              <input
                value={ossName}
                onChange={(e) => setOssName(e.target.value)}
                placeholder="仓库标识 (如 langgenius/dify)"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <input
                value={ossUrl}
                onChange={(e) => setOssUrl(e.target.value)}
                placeholder="真实 HTTPS Git 地址"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <select
                value={ossPrimary}
                onChange={(e) => setOssPrimary(e.target.value)}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              >
                {OFFICIAL_CATALOG_PRIMARY_CATEGORIES.map((c) => (
                  <option key={c.id} value={c.id}>
                    领域：{c.label}
                  </option>
                ))}
              </select>
              <select
                value={ossForm}
                onChange={(e) => setOssForm(e.target.value)}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              >
                {OFFICIAL_OSS_DELIVERY_FORMS.map((f) => (
                  <option key={f.id} value={f.id}>
                    形态：{f.label}
                  </option>
                ))}
              </select>
              <input
                value={ossSubLabel}
                onChange={(e) => setOssSubLabel(e.target.value)}
                placeholder="二级子类说明 (如 RAG 与知识库)"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5"
              />
              <select
                value={ossTier}
                onChange={(e) => setOssTier(e.target.value)}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              >
                <option value="L1">L1 (原生 Compose 编排)</option>
                <option value="L2">L2 (标准 Docker 镜像)</option>
                <option value="L3">L3 (Dockerfile 构建)</option>
                <option value="L4">L4 (脚手架合成)</option>
              </select>
              <select
                value={ossPreset}
                onChange={(e) => setOssPreset(e.target.value)}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              >
                <option value="node-ts">预设：node-ts</option>
                <option value="python-ai">预设：python-ai</option>
                <option value="web-fullstack">预设：web-fullstack</option>
                <option value="rust-go">预设：rust-go</option>
                <option value="php-caddy">预设：php-caddy</option>
                <option value="clean-linux">预设：clean-linux</option>
              </select>
              <input
                type="number"
                min={0}
                max={65535}
                value={ossPort}
                onChange={(e) => setOssPort(Number(e.target.value) || 0)}
                placeholder="默认端口 (CLI填0)"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <input
                value={ossLicense}
                onChange={(e) => setOssLicense(e.target.value)}
                placeholder="SPDX 许可证 (如 Apache-2.0)"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <input
                value={ossLang}
                onChange={(e) => setOssLang(e.target.value)}
                placeholder="主要语言 (如 TypeScript)"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5"
              />
              <input
                type="number"
                min={0}
                value={ossStars}
                onChange={(e) => setOssStars(Number(e.target.value) || 0)}
                placeholder="Stars 数"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <input
                value={ossTags}
                onChange={(e) => setOssTags(e.target.value)}
                placeholder="标签 (逗号分隔)"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5"
              />
            </div>
            <div className="flex flex-wrap gap-2">
              <input
                value={ossDesc}
                onChange={(e) => setOssDesc(e.target.value)}
                placeholder="真实核验功能说明与部署要点..."
                className="flex-1 rounded-lg border border-slate-200 px-3 py-1.5"
              />
              <button
                type="button"
                data-testid="admin-oss-save-btn"
                disabled={busy}
                onClick={() => void handleSaveOss()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-4 py-1.5 font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" />
                {ossEditId ? "保存变更并重签快照" : "上架并签发官方快照"}
              </button>
            </div>
          </div>

          <div className="overflow-x-auto rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-slate-200 text-[11px] text-slate-500">
                  <th className="py-2 pr-3 font-medium">项目 / 仓库</th>
                  <th className="py-2 pr-3 font-medium">二维分类（领域 × 交付形态）</th>
                  <th className="py-2 pr-3 font-medium">编排参数</th>
                  <th className="py-2 pr-3 font-medium">状态</th>
                  <th className="py-2 text-right font-medium">治理操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredOss.map((it) => (
                  <tr key={it.id} className="hover:bg-slate-50">
                    <td className="py-2.5 pr-3">
                      <div className="font-mono font-semibold text-slate-900">{it.name}</div>
                      <div className="line-clamp-1 max-w-xs text-[11px] text-slate-500">
                        {it.desc}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <div className="flex flex-wrap gap-1">
                        <span className="rounded bg-slate-100 px-2 py-0.5 text-[10px] font-semibold text-slate-800">
                          {it.cat}
                        </span>
                        <span
                          className={`rounded px-2 py-0.5 font-mono text-[10px] font-semibold ${
                            it.delivery_form === "deployable_service"
                              ? "bg-emerald-50 text-emerald-800"
                              : it.delivery_form === "dev_framework_starter"
                              ? "bg-sky-50 text-sky-800"
                              : "bg-amber-50 text-amber-800"
                          }`}
                        >
                          {it.delivery_form}
                        </span>
                      </div>
                      <div className="mt-0.5 text-[10px] text-slate-400">
                        {it.sub} · {it.license} · ★ {it.stars}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-700">
                      {it.tier} · {it.recommended_preset}
                      {it.default_port > 0 ? ` :${it.default_port}` : " (无守护端口)"}
                    </td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                          it.status === "active"
                            ? "bg-emerald-100 text-emerald-800"
                            : "bg-rose-100 text-rose-800"
                        }`}
                      >
                        {it.status}
                      </span>
                    </td>
                    <td className="py-2.5 text-right">
                      <div className="inline-flex flex-wrap justify-end gap-1.5">
                        <button
                          type="button"
                          onClick={() => {
                            setOssEditId(it.id);
                            setOssName(it.name);
                            setOssUrl(it.url);
                            setOssPrimary(it.primary_category || "ai-agents");
                            setOssSubLabel(it.sub || "");
                            setOssForm(it.delivery_form || "deployable_service");
                            setOssTier(it.tier || "L1");
                            setOssPreset(it.recommended_preset || "node-ts");
                            setOssPort(it.default_port || 0);
                            setOssLicense(it.license || "MIT");
                            setOssLang(it.lang || "");
                            setOssStars(it.stars || 0);
                            setOssTags(it.tags || "");
                            setOssDesc(it.desc || "");
                          }}
                          className="rounded-md border border-slate-200 px-2.5 py-1 text-[11px] hover:bg-slate-100"
                        >
                          编辑
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleToggleOssStatus(it)}
                          className="rounded-md border border-amber-200 bg-amber-50 px-2.5 py-1 text-[11px] font-medium text-amber-900 hover:bg-amber-100"
                        >
                          {it.status === "active" ? "下架" : "重新上架"}
                        </button>
                        {isSuperAdmin && (
                          <button
                            type="button"
                            onClick={() => void handleDeleteOss(it.id, it.name)}
                            className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-rose-50 px-2 py-1 text-[11px] text-rose-700 hover:bg-rose-100"
                          >
                            <Trash2 className="h-3 w-3" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Skills / MCP / Plugins Management Panel */}
      {subMode === "skills" && (
        <div className="space-y-4">
          <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 font-semibold text-slate-900">
                <ShieldCheck className="h-4 w-4 text-emerald-600" />
                <span>
                  {skillEditId
                    ? `编辑官方 Skill / MCP (${skillEditId})`
                    : "新增官方核验 Skill / MCP / 插件（强制通过 6 道防投毒门禁与 64 位 SHA-256 校验）"}
                </span>
              </div>
              {skillEditId && (
                <button
                  type="button"
                  onClick={resetSkillForm}
                  className="text-[11px] text-slate-500 underline"
                >
                  取消编辑
                </button>
              )}
            </div>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
              <input
                value={skillSlug}
                onChange={(e) => setSkillSlug(e.target.value)}
                placeholder="唯一 Slug (如 mcp-postgres)"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <input
                value={skillName}
                onChange={(e) => setSkillName(e.target.value)}
                placeholder="展示名称"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5"
              />
              <select
                value={skillKind}
                onChange={(e) => setSkillKind(e.target.value)}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              >
                {OFFICIAL_SKILL_KINDS.map((k) => (
                  <option key={k.id} value={k.id}>
                    形态：{k.label}
                  </option>
                ))}
              </select>
              <select
                value={skillPrimary}
                onChange={(e) => setSkillPrimary(e.target.value)}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              >
                {OFFICIAL_CATALOG_PRIMARY_CATEGORIES.map((c) => (
                  <option key={c.id} value={c.id}>
                    领域：{c.label}
                  </option>
                ))}
              </select>
              <input
                value={skillPublisher}
                onChange={(e) => setSkillPublisher(e.target.value)}
                placeholder="官方发布方 (如 Anthropic / MCP Official)"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5"
              />
              <input
                value={skillUrl}
                onChange={(e) => setSkillUrl(e.target.value)}
                placeholder="真实上游 HTTPS 地址"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <input
                value={skillCmd}
                onChange={(e) => setSkillCmd(e.target.value)}
                placeholder="真实可执行命令 (SKILL.md / npx -y ... / https://...)"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono lg:col-span-2"
              />
            </div>
            <input
              value={skillDesc}
              onChange={(e) => setSkillDesc(e.target.value)}
              placeholder="能力职责说明..."
              className="w-full rounded-lg border border-slate-200 px-3 py-1.5"
            />
            <textarea
              rows={3}
              value={skillMd}
              onChange={(e) => setSkillMd(e.target.value)}
              placeholder="可选：完整 SKILL.md 正文（留空则由服务端按规范生成标准 YAML frontmatter 并计算 64 位 SHA-256）"
              className="w-full rounded-lg border border-slate-200 p-2.5 font-mono text-[11px]"
            />
            <div className="flex justify-end">
              <button
                type="button"
                data-testid="admin-skill-save-btn"
                disabled={busy}
                onClick={() => void handleSaveSkill()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-1.5 font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                {skillEditId ? "执行 6 道门禁复验并更新" : "执行 6 道门禁安检并上架"}
              </button>
            </div>
          </div>

          <div className="overflow-x-auto rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-slate-200 text-[11px] text-slate-500">
                  <th className="py-2 pr-3 font-medium">能力名称 / Slug</th>
                  <th className="py-2 pr-3 font-medium">形态与领域</th>
                  <th className="py-2 pr-3 font-medium">真实安装/接入命令 & SHA-256</th>
                  <th className="py-2 pr-3 font-medium">门禁状态</th>
                  <th className="py-2 text-right font-medium">治理操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredSkills.map((sk) => (
                  <tr key={sk.id} className="hover:bg-slate-50">
                    <td className="py-2.5 pr-3">
                      <div className="font-semibold text-slate-900">{sk.name}</div>
                      <div className="font-mono text-[10px] text-slate-500">
                        {sk.slug} · {sk.publisher}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <div className="flex flex-wrap gap-1">
                        <span className="rounded bg-indigo-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-indigo-800">
                          {sk.kind}
                        </span>
                        <span className="rounded bg-slate-100 px-2 py-0.5 text-[10px] text-slate-700">
                          {sk.category_name}
                        </span>
                      </div>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[10px] text-slate-700">
                      <div className="max-w-xs truncate">{sk.install_cmd}</div>
                      <div className="text-slate-400">
                        sha256:{(sk.content_sha256 || "").slice(0, 16)}… (
                        {(sk.content_sha256 || "").length} hex)
                      </div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                          sk.lifecycle_state === "active"
                            ? "bg-emerald-100 text-emerald-800"
                            : sk.lifecycle_state === "quarantined_security"
                            ? "bg-rose-100 text-rose-800"
                            : "bg-amber-100 text-amber-800"
                        }`}
                      >
                        {sk.lifecycle_state}
                      </span>
                    </td>
                    <td className="py-2.5 text-right">
                      <div className="inline-flex flex-wrap justify-end gap-1.5">
                        <button
                          type="button"
                          onClick={() => {
                            setSkillEditId(sk.id);
                            setSkillSlug(sk.slug);
                            setSkillName(sk.name);
                            setSkillKind(sk.kind);
                            setSkillPrimary(sk.primary_category || sk.category_id || "ai-agents");
                            setSkillPublisher(sk.publisher);
                            setSkillUrl(sk.url);
                            setSkillCmd(sk.install_cmd);
                            setSkillDesc(sk.description);
                            setSkillMd(sk.skill_markdown || "");
                          }}
                          className="rounded-md border border-slate-200 px-2.5 py-1 text-[11px] hover:bg-slate-100"
                        >
                          编辑
                        </button>
                        {sk.lifecycle_state === "active" ? (
                          <button
                            type="button"
                            onClick={() => void handleToggleSkillStatus(sk, "deprecated")}
                            className="rounded-md border border-amber-200 bg-amber-50 px-2.5 py-1 text-[11px] text-amber-900 hover:bg-amber-100"
                          >
                            下架
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() => void handleToggleSkillStatus(sk, "active")}
                            className="rounded-md border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-[11px] text-emerald-800 hover:bg-emerald-100"
                          >
                            恢复上架
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => void handleToggleSkillStatus(sk, "quarantined_security")}
                          title="触发供应链安全紧急隔离"
                          className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-rose-50 px-2 py-1 text-[11px] text-rose-700 hover:bg-rose-100"
                        >
                          <ShieldAlert className="h-3 w-3" />
                          隔离
                        </button>
                        {isSuperAdmin && (
                          <button
                            type="button"
                            onClick={() => void handleDeleteSkill(sk.id, sk.slug)}
                            className="inline-flex items-center gap-1 rounded-md border border-rose-200 px-2 py-1 text-[11px] text-rose-600 hover:bg-rose-50"
                          >
                            <Trash2 className="h-3 w-3" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
