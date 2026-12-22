import { useEffect, useState } from "react";
import {
  ArrowUpRight,
  BookOpen,
  CheckCircle2,
  GitBranch,
  Layers,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
} from "lucide-react";
import {
  adminDeleteIndustrySolution,
  adminDeleteOfficialOssItem,
  adminDeleteOfficialSkillItem,
  adminListCatalogReviewPool,
  CATALOG_AUDIT_BLOCKING,
  CATALOG_AUDIT_LABELS,
  adminListIndustrySolutions,
  adminListOfficialOssCatalog,
  adminListOfficialSkillCatalog,
  adminPromoteCatalogReviewItem,
  adminPublishIndustrySolution,
  adminPublishOfficialCatalogItem,
  adminReviewOfficialCatalogItem,
  adminSubmitOfficialCatalogForReview,
  adminUpdateOfficialOssStatus,
  adminUpdateOfficialSkillStatus,
  adminUpsertIndustrySolution,
  adminUpsertOfficialOssItem,
  adminUpsertOfficialSkillItem,
  OFFICIAL_CATALOG_PRIMARY_CATEGORIES,
  OFFICIAL_INDUSTRIES,
  OFFICIAL_OSS_DELIVERY_FORMS,
  OFFICIAL_SKILL_KINDS,
  type AdminCredentials,
  type CatalogReviewPoolItem,
  type IndustrySolutionItem,
  type OfficialCatalogGovernanceKind,
  type OfficialCatalogOssItem,
  type OfficialCatalogSkillItem,
} from "../api";
import {
  getTemplateGovernanceCapabilities,
  governanceStageMeta,
} from "./AdminConsolePanel";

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
  const [subMode, setSubMode] = useState<"oss" | "skills" | "solutions">("oss");
  const [busy, setBusy] = useState(false);
  const [catalogVersion, setCatalogVersion] = useState("2026.12.1");
  const [sequence, setSequence] = useState<number>(1);
  const [updatedAt, setUpdatedAt] = useState<string>("");

  const [ossItems, setOssItems] = useState<OfficialCatalogOssItem[]>([]);
  const [skillItems, setSkillItems] = useState<OfficialCatalogSkillItem[]>([]);
  const [solutions, setSolutions] = useState<IndustrySolutionItem[]>([]);
  const [filterCategory, setFilterCategory] = useState<string>("all");
  const [filterFormOrKind, setFilterFormOrKind] = useState<string>("all");
  const [filterIndustry, setFilterIndustry] = useState<string>("all");
  const [searchKw, setSearchKw] = useState<string>("");

  // Industry Solution form state
  const [solEditId, setSolEditId] = useState<string | null>(null);
  const [solSlug, setSolSlug] = useState("");
  const [solIndustryKey, setSolIndustryKey] = useState<string>(OFFICIAL_INDUSTRIES[0].key);
  const [solName, setSolName] = useState("");
  const [solSummary, setSolSummary] = useState("");
  const [solOssIdsText, setSolOssIdsText] = useState("101, 203, 501");
  const [solSkillIdsText, setSolSkillIdsText] = useState("sk_wpmmcc_workflow, sk_anthropic_webapp_testing");
  const [solWorkflowJson, setSolWorkflowJson] = useState("");
  const [solVersion, setSolVersion] = useState("1.0.0");
  const [solStatus, setSolStatus] = useState<"draft" | "active" | "delisted">("draft");

  // Review Pool (pinned baseline + catalog audit additions) state
  const [reviewPoolOpen, setReviewPoolOpen] = useState(false);
  const [reviewPoolBusy, setReviewPoolBusy] = useState(false);
  const [reviewSource, setReviewSource] = useState<"oss" | "skill" | "connector">("oss");
  const [reviewDisposition, setReviewDisposition] = useState<"" | "pending" | "duplicate" | "rejected">("pending");
  const [reviewRecommendation, setReviewRecommendation] = useState("");
  const [reviewQuery, setReviewQuery] = useState("");
  const [reviewPage, setReviewPage] = useState(1);
  const [reviewTotal, setReviewTotal] = useState(0);
  const [reviewItems, setReviewItems] = useState<CatalogReviewPoolItem[]>([]);
  const [promoteCategory, setPromoteCategory] = useState("ai-agents");
  const [promoteForm, setPromoteForm] = useState("deployable_service");
  const [promoteDesc, setPromoteDesc] = useState("");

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
  const [govReason, setGovReason] = useState("");

  const isSuperAdmin = (adminRole || "").trim().toLowerCase() === "super_admin";
  const govCaps = getTemplateGovernanceCapabilities(adminRole);

  const loadCatalogs = async (silent = false) => {
    setBusy(true);
    try {
      const [ossResp, skResp, solResp] = await Promise.all([
        adminListOfficialOssCatalog(apiBase, adminAuth),
        adminListOfficialSkillCatalog(apiBase, adminAuth),
        adminListIndustrySolutions(apiBase, adminAuth).catch(() => ({
          ok: true,
          catalog_version: "2026.12.1",
          sequence: 1,
          items: [] as IndustrySolutionItem[],
        })),
      ]);
      setOssItems(Array.isArray(ossResp.items) ? ossResp.items : []);
      setSkillItems(Array.isArray(skResp.items) ? skResp.items : []);
      setSolutions(Array.isArray(solResp.items) ? solResp.items : []);
      const maxSeq = Math.max(ossResp.sequence || 1, skResp.sequence || 1, solResp.sequence || 1);
      setCatalogVersion(ossResp.catalog_version || skResp.catalog_version || solResp.catalog_version || "2026.12.1");
      setSequence(maxSeq);
      setUpdatedAt(ossResp.updated_at || skResp.updated_at || "");
      if (!silent) {
        onNotify(
          `已同步官方目录管理账本（sequence=${maxSeq}）`,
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

  const loadReviewPool = async (pageOverride?: number) => {
    setReviewPoolBusy(true);
    try {
      const nextPage = pageOverride ?? reviewPage;
      const resp = await adminListCatalogReviewPool(apiBase, adminAuth, {
        source: reviewSource,
        disposition: reviewDisposition || undefined,
        recommendation: reviewRecommendation || undefined,
        query: reviewQuery.trim() || undefined,
        page: nextPage,
        page_size: 12,
      });
      setReviewItems(Array.isArray(resp.items) ? resp.items : []);
      setReviewTotal(resp.total ?? 0);
      setReviewPage(resp.page ?? nextPage);
    } catch (err) {
      onNotify(
        err instanceof Error ? err.message : "加载待审核池失败",
        "error"
      );
    } finally {
      setReviewPoolBusy(false);
    }
  };

  useEffect(() => {
    void loadCatalogs(true);
  }, [apiBase]);

  const resetSolutionForm = () => {
    setSolEditId(null);
    setSolSlug("");
    setSolIndustryKey(OFFICIAL_INDUSTRIES[0].key);
    setSolName("");
    setSolSummary("");
    setSolOssIdsText("101, 203, 501");
    setSolSkillIdsText("sk_wpmmcc_workflow, sk_anthropic_webapp_testing");
    setSolWorkflowJson("");
    setSolVersion("1.0.0");
    setSolStatus("draft");
  };

  const parseCommaIds = (raw: string): string[] =>
    Array.from(
      new Set(
        raw
          .split(/[\s,，]+/)
          .map((s) => s.trim())
          .filter(Boolean)
      )
    );

  const handleSaveSolution = async () => {
    const ossIds = parseCommaIds(solOssIdsText);
    const skillIds = parseCommaIds(solSkillIdsText);
    if (!solName.trim() || !solSummary.trim()) {
      onNotify("请填写行业解决方案名称与摘要说明。", "error");
      return;
    }
    if (ossIds.length < 3 || ossIds.length > 6) {
      onNotify(`行业解决方案须关联 3–6 个 OSS 项目（当前 ${ossIds.length} 个）。`, "error");
      return;
    }
    if (skillIds.length < 2 || skillIds.length > 5) {
      onNotify(`行业解决方案须关联 2–5 个 Skill/MCP（当前 ${skillIds.length} 个）。`, "error");
      return;
    }
    if (solWorkflowJson.trim()) {
      try {
        JSON.parse(solWorkflowJson.trim());
      } catch {
        onNotify("示例工作流 JSON 格式非法，请检查后重试。", "error");
        return;
      }
    }
    setBusy(true);
    try {
      const res = await adminUpsertIndustrySolution(apiBase, adminAuth, {
        solution_id: solEditId ?? undefined,
        slug: solSlug.trim() || undefined,
        industry_key: solIndustryKey,
        name: solName.trim(),
        summary: solSummary.trim(),
        oss_project_ids: ossIds,
        skill_ids: skillIds,
        sample_workflow_json: solWorkflowJson.trim() || null,
        status: isSuperAdmin ? solStatus : "draft",
        version: solVersion.trim() || "1.0.0",
      });
      resetSolutionForm();
      await loadCatalogs(true);
      onNotify(
        `行业解决方案「${res.item.name}」已保存（status=${res.item.status} · sequence=${res.sequence}）`,
        "success"
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "保存行业解决方案失败", "error");
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitCatalogReview = async (
    kind: OfficialCatalogGovernanceKind,
    id: string | number
  ) => {
    setBusy(true);
    try {
      await adminSubmitOfficialCatalogForReview(apiBase, adminAuth, kind, id);
      await loadCatalogs(true);
      onNotify(`官方目录项 ${kind}#${id} 已提交独立审核（状态：待审核）。`, "success");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "提交目录审核失败", "error");
    } finally {
      setBusy(false);
    }
  };

  const handleReviewCatalogItem = async (
    kind: OfficialCatalogGovernanceKind,
    id: string | number,
    action: "approve" | "reject"
  ) => {
    if (action === "reject" && !govReason.trim()) {
      onNotify("驳回官方目录项必须填写审核驳回原因。", "error");
      return;
    }
    setBusy(true);
    try {
      const res = await adminReviewOfficialCatalogItem(apiBase, adminAuth, kind, id, {
        action,
        reason: govReason.trim() || undefined,
      });
      setGovReason("");
      await loadCatalogs(true);
      onNotify(
        action === "approve"
          ? `已审核通过 ${kind}#${id}（状态：已批准待发布），等待发布员核验摘要上架。`
          : `已驳回 ${kind}#${id}（状态：${res.status}）。`,
        action === "approve" ? "success" : "info"
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "目录审核操作失败", "error");
    } finally {
      setBusy(false);
    }
  };

  const handlePublishCatalogItem = async (
    kind: OfficialCatalogGovernanceKind,
    id: string | number,
    action: "publish" | "delist" | "rollback",
    expectedSha256?: string | null,
    expectedVersion?: string | null
  ) => {
    setBusy(true);
    try {
      const res = await adminPublishOfficialCatalogItem(apiBase, adminAuth, kind, id, {
        action,
        expected_sha256: expectedSha256 || undefined,
        expected_version: expectedVersion || undefined,
        reason: govReason.trim() || undefined,
      });
      setGovReason("");
      await loadCatalogs(true);
      onNotify(
        action === "publish"
          ? `发布员已核验摘要并正式上架 ${kind}#${id}（已上架 · sequence=${res.sequence}）。`
          : `已执行 ${action}：${kind}#${id} 当前状态为 ${res.status}（sequence=${res.sequence}）。`,
        action === "publish" ? "success" : "info"
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "目录发布/下架失败", "error");
    } finally {
      setBusy(false);
    }
  };

  const handlePublishSolution = async (
    sol: IndustrySolutionItem,
    targetStatus: "active" | "delisted" | "draft"
  ) => {
    setBusy(true);
    try {
      const res = await adminPublishIndustrySolution(apiBase, adminAuth, sol.solution_id, targetStatus);
      await loadCatalogs(true);
      onNotify(
        `行业解决方案 ${sol.name} 已更新为 ${res.status} 并更新 Ed25519 签名快照（sequence=${res.sequence}）`,
        targetStatus === "active" ? "success" : "info"
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "发布/下架行业解决方案失败", "error");
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteSolution = async (sol: IndustrySolutionItem) => {
    setBusy(true);
    try {
      const res = await adminDeleteIndustrySolution(apiBase, adminAuth, sol.solution_id);
      await loadCatalogs(true);
      onNotify(`已删除行业解决方案 ${sol.name}（sequence=${res.sequence}）`, "info");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "删除行业解决方案失败", "error");
    } finally {
      setBusy(false);
    }
  };

  const handlePromoteReviewItem = async (item: CatalogReviewPoolItem) => {
    setReviewPoolBusy(true);
    try {
      const res = await adminPromoteCatalogReviewItem(
        apiBase,
        adminAuth,
        item.source,
        item.ordinal,
        {
          primary_category: promoteCategory,
          delivery_form: item.source === "oss" ? promoteForm : undefined,
          description: promoteDesc.trim() || undefined,
        }
      );
      await Promise.all([loadCatalogs(true), loadReviewPool(reviewPage)]);
      onNotify(
        res.status === "approved_pending_publish"
          ? `已通过供应链安检并预批 ${item.source}#${item.ordinal} -> 官方目录 (${res.promoted_id} · 已批准待发布 v${res.approved_version ?? "1.0.0"}，请由发布员执行发布上架)`
          : `已通过供应链安检并晋升 ${item.source}#${item.ordinal} -> 官方目录 (${res.promoted_id} · sequence=${res.sequence ?? "-"})`,
        "success"
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "审核池晋升失败", "error");
    } finally {
      setReviewPoolBusy(false);
    }
  };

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
        status: "draft",
      });
      resetOssForm();
      await loadCatalogs(true);
      onNotify(
        `官方开源项目草稿已保存（#${res.id} · 当前状态：${res.status}，请提交审核并由发布员上架）`,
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
        lifecycle_state: "draft",
      });
      resetSkillForm();
      await loadCatalogs(true);
      onNotify(
        `官方 Skill/MCP 草稿已通过防投毒检查并保存（${res.id} · 当前状态：${res.lifecycle_state}，请提交审核并由发布员上架）`,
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

  const filteredSolutions = solutions.filter((it) => {
    const okIndustry = filterIndustry === "all" || it.industry_key === filterIndustry;
    const okKw =
      !kw ||
      it.name.toLowerCase().includes(kw) ||
      it.slug.toLowerCase().includes(kw) ||
      it.industry_key.toLowerCase().includes(kw) ||
      it.summary.toLowerCase().includes(kw);
    return okIndustry && okKw;
  });

  const parsedOssCount = parseCommaIds(solOssIdsText).length;
  const parsedSkillCount = parseCommaIds(solSkillIdsText).length;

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
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            data-testid="admin-review-pool-toggle-btn"
            onClick={() => {
              const next = !reviewPoolOpen;
              setReviewPoolOpen(next);
              if (next && reviewItems.length === 0) {
                void loadReviewPool(1);
              }
            }}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 font-semibold ${
              reviewPoolOpen
                ? "border-indigo-600 bg-indigo-600 text-white"
                : "border-indigo-300 bg-white text-indigo-900 hover:bg-indigo-50"
            }`}
          >
            <ArrowUpRight className="h-3.5 w-3.5" />
            待审核池
          </button>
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
      </div>

      {/* Historical Review Pool Search & Promote Panel */}
      {reviewPoolOpen && (
        <div
          data-testid="admin-catalog-review-pool-panel"
          className="space-y-3 rounded-2xl border border-indigo-200 bg-indigo-50/40 p-4 shadow-sm"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
                <ShieldCheck className="h-4 w-4 text-indigo-600" />
                <span>开源、Skill 与平台连接器待审核池</span>
                <span className="rounded-full bg-indigo-100 px-2 py-0.5 font-mono text-[10px] text-indigo-800">
                  共 {reviewTotal} 条匹配
                </span>
              </div>
              <p className="mt-0.5 text-[11px] text-slate-600">
                未审核条目仅在官网管理员后台可见。核验结论是一审建议，不代表批准；上游无法访问或使用占位地址的条目禁止晋升。
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                data-testid="admin-review-pool-source-select"
                value={reviewSource}
                onChange={(e) => {
                  const next = e.target.value as "oss" | "skill" | "connector";
                  setReviewSource(next);
                  setReviewDisposition(next === "connector" ? "" : "pending");
                  setReviewPage(1);
                }}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="oss">开源项目</option>
                <option value="skill">Skill / MCP / 插件</option>
                <option value="connector">平台连接器</option>
              </select>
              <select
                data-testid="admin-review-pool-disposition-select"
                value={reviewDisposition}
                onChange={(e) => {
                  setReviewDisposition(e.target.value as "" | "pending" | "duplicate" | "rejected");
                  setReviewPage(1);
                }}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="">全部状态</option>
                <option value="pending">待审核 (pending)</option>
                <option value="duplicate">已重复/已晋升 (duplicate)</option>
                <option value="rejected">已拦截 (rejected)</option>
              </select>
              <select
                data-testid="admin-review-pool-recommendation-select"
                aria-label="核验结论"
                value={reviewRecommendation}
                onChange={(e) => {
                  setReviewRecommendation(e.target.value);
                  setReviewPage(1);
                }}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="">全部核验结论</option>
                <option value="any">仅看已核验</option>
                {Object.entries(CATALOG_AUDIT_LABELS)
                  .filter(([id]) => id !== "source_moved")
                  .map(([id, label]) => (
                    <option key={id} value={id}>
                      {label}
                    </option>
                  ))}
              </select>
              <input
                data-testid="admin-review-pool-search-input"
                value={reviewQuery}
                onChange={(e) => setReviewQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") void loadReviewPool(1);
                }}
                placeholder="检索名称 / Slug / URL..."
                className="w-48 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
              />
              <button
                type="button"
                data-testid="admin-review-pool-search-btn"
                disabled={reviewPoolBusy}
                onClick={() => void loadReviewPool(1)}
                className="inline-flex items-center gap-1 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
              >
                <Search className="h-3.5 w-3.5" />
                检索审核池
              </button>
            </div>
          </div>

          {/* Promotion classification defaults */}
          <div className="grid grid-cols-1 gap-2 rounded-xl border border-indigo-100 bg-white p-3 sm:grid-cols-3">
            <select
              value={promoteCategory}
              onChange={(e) => setPromoteCategory(e.target.value)}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
            >
              {OFFICIAL_CATALOG_PRIMARY_CATEGORIES.map((c) => (
                <option key={c.id} value={c.id}>
                  晋升目标领域：{c.label}
                </option>
              ))}
            </select>
            {reviewSource === "oss" && (
              <select
                value={promoteForm}
                onChange={(e) => setPromoteForm(e.target.value)}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
              >
                {OFFICIAL_OSS_DELIVERY_FORMS.map((f) => (
                  <option key={f.id} value={f.id}>
                    交付形态：{f.label}
                  </option>
                ))}
              </select>
            )}
            <input
              value={promoteDesc}
              onChange={(e) => setPromoteDesc(e.target.value)}
              placeholder="可选：人工审核备注/官方说明（留空自动生成）"
              className={`rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs ${
                reviewSource === "skill" ? "sm:col-span-2" : ""
              }`}
            />
          </div>

          <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-[11px] text-slate-500">
                  <th className="px-3 py-2 font-medium">来源#序号</th>
                  <th className="px-3 py-2 font-medium">名称 / Slug</th>
                  <th className="px-3 py-2 font-medium">HTTPS 上游地址</th>
                  <th className="min-w-[10rem] px-3 py-2 font-medium">一审核验</th>
                  <th className="px-3 py-2 font-medium">审核状态</th>
                  <th className="px-3 py-2 text-right font-medium">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {reviewItems.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-3 py-6 text-center text-slate-400">
                      {reviewPoolBusy ? "正在查询审核池..." : "当前筛选条件下无审核池条目。"}
                    </td>
                  </tr>
                ) : (
                  reviewItems.map((it) => (
                    <tr key={`${it.source}-${it.ordinal}`} className="hover:bg-slate-50">
                      <td className="px-3 py-2 font-mono text-[11px] text-slate-600">
                        {it.source}#{it.ordinal}
                      </td>
                      <td className="px-3 py-2">
                        <div className="font-semibold text-slate-900">{it.name}</div>
                        <div className="font-mono text-[10px] text-slate-500">
                          {it.slug || it.original_id} {it.kind ? `· ${it.kind}` : ""}
                        </div>
                      </td>
                      <td
                        className="max-w-[14rem] truncate px-3 py-2 font-mono text-[10px] text-slate-600"
                        title={it.canonical_url ?? undefined}
                      >
                        {it.canonical_url ?? "-"}
                      </td>
                      <td className="max-w-sm px-3 py-2 text-[11px] text-slate-600">
                        {it.audit ? (
                          <div data-testid={`admin-review-audit-${it.source}-${it.ordinal}`} className="space-y-0.5">
                            <span
                              className={`inline-block whitespace-nowrap rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                                CATALOG_AUDIT_BLOCKING.includes(it.audit.recommendation)
                                  ? "bg-rose-100 text-rose-800"
                                  : it.audit.recommendation === "retain_candidate"
                                  ? "bg-emerald-100 text-emerald-800"
                                  : "bg-amber-100 text-amber-800"
                              }`}
                            >
                              {CATALOG_AUDIT_LABELS[it.audit.recommendation] ?? it.audit.recommendation}
                            </span>
                            {it.audit.license_checked && (
                              <div>
                                许可证 {it.audit.license_checked === "NONE" ? "未找到" : it.audit.license_checked}
                                {it.audit.flags.includes("license_mismatch") && `（原登记 ${it.audit.license_claimed}）`}
                              </div>
                            )}
                            {it.audit.flags.some((f) => f !== it.audit?.recommendation && f !== "license_mismatch") && (
                              <div>
                                {it.audit.flags
                                  .filter((f) => f !== it.audit?.recommendation && f !== "license_mismatch")
                                  .map((f) => CATALOG_AUDIT_LABELS[f] ?? f)
                                  .join("、")}
                                {it.audit.flags.includes("source_moved") && `：${it.audit.upstream_repo}`}
                              </div>
                            )}
                            {it.audit.note && (
                              <div className="line-clamp-3" title={it.audit.note}>
                                {it.audit.note}
                              </div>
                            )}
                            <div className="text-[10px] text-slate-400">核验于 {it.audit.checked_on}</div>
                          </div>
                        ) : (
                          <span className="text-slate-400">未核验</span>
                        )}
                      </td>
                      <td className="px-3 py-2">
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                            it.disposition === "pending"
                              ? "bg-amber-100 text-amber-800"
                              : it.disposition === "rejected"
                              ? "bg-rose-100 text-rose-800"
                              : "bg-slate-100 text-slate-700"
                          }`}
                        >
                          {it.disposition} ({it.reason})
                        </span>
                      </td>
                      <td className="px-3 py-2 text-right">
                        <button
                          type="button"
                          data-testid={`admin-review-promote-${it.source}-${it.ordinal}`}
                          disabled={
                            reviewPoolBusy ||
                            it.disposition !== "pending" ||
                            it.source === "connector" ||
                            CATALOG_AUDIT_BLOCKING.includes(it.audit?.recommendation ?? "") ||
                            !govCaps.canReview
                          }
                          onClick={() => void handlePromoteReviewItem(it)}
                          className="inline-flex items-center min-w-[7rem] gap-1 rounded-md bg-emerald-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-emerald-700 disabled:opacity-40"
                        >
                          <CheckCircle2 className="h-3 w-3" />
                          {isSuperAdmin ? "安全审核并直接晋升" : "独立审核通过（转待发布）"}
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between text-[11px] text-slate-600">
            <span>第 {reviewPage} 页 · 共 {reviewTotal} 条</span>
            <div className="flex gap-1.5">
              <button
                type="button"
                disabled={reviewPoolBusy || reviewPage <= 1}
                onClick={() => void loadReviewPool(Math.max(1, reviewPage - 1))}
                className="rounded border border-slate-200 bg-white px-2.5 py-1 hover:bg-slate-50 disabled:opacity-40"
              >
                上一页
              </button>
              <button
                type="button"
                disabled={reviewPoolBusy || reviewPage * 12 >= reviewTotal}
                onClick={() => void loadReviewPool(reviewPage + 1)}
                className="rounded border border-slate-200 bg-white px-2.5 py-1 hover:bg-slate-50 disabled:opacity-40"
              >
                下一页
              </button>
            </div>
          </div>
        </div>
      )}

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
          <button
            type="button"
            data-testid="admin-catalog-submode-solutions"
            onClick={() => {
              setSubMode("solutions");
              setFilterFormOrKind("all");
            }}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-semibold ${
              subMode === "solutions"
                ? "bg-slate-900 text-white"
                : "border border-slate-200 text-slate-700 hover:bg-slate-50"
            }`}
          >
            <Layers className="h-3.5 w-3.5" />
            行业解决方案 ({solutions.length})
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {subMode === "solutions" ? (
            <select
              aria-label="行业分类筛选"
              value={filterIndustry}
              onChange={(e) => setFilterIndustry(e.target.value)}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            >
              <option value="all">全部 18 个行业</option>
              {OFFICIAL_INDUSTRIES.map((ind) => (
                <option key={ind.key} value={ind.key}>
                  {ind.label} ({ind.key})
                </option>
              ))}
            </select>
          ) : (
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
          )}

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
          ) : subMode === "skills" ? (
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
          ) : null}

          <input
            value={searchKw}
            onChange={(e) => setSearchKw(e.target.value)}
            placeholder="搜索名称 / 标签 / 发布方..."
            className="w-52 rounded-lg border border-slate-200 px-3 py-1.5"
          />
          <input
            value={govReason}
            onChange={(e) => setGovReason(e.target.value)}
            data-testid="admin-catalog-gov-reason-input"
            placeholder="审核驳回原因 / 发布与下架备注"
            className="w-56 rounded-lg border border-slate-200 px-3 py-1.5"
          />
        </div>
      </div>

      {/* OSS Management Panel */}
      {subMode === "oss" && (
        <div className="space-y-4">
          {govCaps.canAuthor && (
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
                {ossEditId ? "保存草稿变更" : "创建开源项目草稿"}
              </button>
            </div>
          </div>
          )}

          <div className="overflow-x-auto rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-slate-200 text-[11px] text-slate-500">
                  <th className="py-2 pr-3 font-medium">项目 / 仓库</th>
                  <th className="py-2 pr-3 font-medium">二维分类（领域 × 交付形态）</th>
                  <th className="py-2 pr-3 font-medium">编排参数</th>
                  <th className="py-2 pr-3 font-medium">治理阶段状态</th>
                  <th className="py-2 text-right font-medium">角色门禁操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredOss.map((it) => {
                  const stage = governanceStageMeta(it.status);
                  return (
                  <tr key={it.id} className="hover:bg-slate-50">
                    <td className="py-2.5 pr-3">
                      <div className="font-mono font-semibold text-slate-900">{it.name}</div>
                      <div className="line-clamp-1 max-w-xs text-[11px] text-slate-500">
                        {it.desc}
                      </div>
                      {(it.submitted_by || it.reviewed_by || it.published_by) && (
                        <div className="mt-0.5 flex flex-wrap gap-1.5 font-mono text-[10px] text-slate-400">
                          {it.submitted_by && <span>作者:{it.submitted_by}</span>}
                          {it.reviewed_by && <span>审核:{it.reviewed_by}</span>}
                          {it.published_by && <span>发布:{it.published_by}</span>}
                        </div>
                      )}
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
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${stage.className}`}
                      >
                        {stage.label}
                      </span>
                      {it.rejection_reason && (
                        <div className="mt-0.5 text-[10px] text-rose-600">
                          驳回：{it.rejection_reason}
                        </div>
                      )}
                    </td>
                    <td className="py-2.5 text-right">
                      <div className="inline-flex flex-wrap justify-end gap-1.5">
                        {govCaps.canAuthor && (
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
                        )}
                        {govCaps.canSubmitReview && (it.status === "draft" || it.status === "rejected") && (
                          <button
                            type="button"
                            onClick={() => void handleSubmitCatalogReview("oss", it.id)}
                            className="rounded-md bg-indigo-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-indigo-700"
                          >
                            提交审核
                          </button>
                        )}
                        {govCaps.canReview && it.status === "pending_review" && (
                          <>
                            <button
                              type="button"
                              onClick={() => void handleReviewCatalogItem("oss", it.id, "approve")}
                              className="rounded-md bg-emerald-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-emerald-700"
                            >
                              审核通过
                            </button>
                            <button
                              type="button"
                              onClick={() => void handleReviewCatalogItem("oss", it.id, "reject")}
                              className="rounded-md border border-amber-300 bg-amber-50 px-2.5 py-1 text-[11px] font-medium text-amber-800 hover:bg-amber-100"
                            >
                              驳回
                            </button>
                          </>
                        )}
                        {govCaps.canPublish && it.status === "approved_pending_publish" && (
                          <button
                            type="button"
                            onClick={() =>
                              void handlePublishCatalogItem(
                                "oss",
                                it.id,
                                "publish",
                                it.approved_sha256 || it.digest_sha256,
                                it.approved_version || "1"
                              )
                            }
                            className="rounded-md bg-sky-700 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-sky-800"
                          >
                            发布上架
                          </button>
                        )}
                        {govCaps.canDelist && it.status === "active" && (
                          <button
                            type="button"
                            onClick={() => void handlePublishCatalogItem("oss", it.id, "delist")}
                            className="rounded-md border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-100"
                          >
                            紧急下架
                          </button>
                        )}
                        {govCaps.canDelist && it.status === "delisted" && (
                          <button
                            type="button"
                            onClick={() => void handleToggleOssStatus(it)}
                            className="rounded-md border border-amber-200 bg-amber-50 px-2.5 py-1 text-[11px] font-medium text-amber-900 hover:bg-amber-100"
                          >
                            恢复上架
                          </button>
                        )}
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
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Skills / MCP / Plugins Management Panel */}
      {subMode === "skills" && (
        <div className="space-y-4">
          {govCaps.canAuthor && (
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
                {skillEditId ? "复验门禁并更新草稿" : "执行 6 道门禁安检并存为草稿"}
              </button>
            </div>
          </div>
          )}

          <div className="overflow-x-auto rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-slate-200 text-[11px] text-slate-500">
                  <th className="py-2 pr-3 font-medium">能力名称 / Slug</th>
                  <th className="py-2 pr-3 font-medium">形态与领域</th>
                  <th className="py-2 pr-3 font-medium">真实安装/接入命令 & SHA-256</th>
                  <th className="py-2 pr-3 font-medium">治理阶段状态</th>
                  <th className="py-2 text-right font-medium">角色门禁操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredSkills.map((sk) => {
                  const stage = governanceStageMeta(sk.lifecycle_state);
                  return (
                  <tr key={sk.id} className="hover:bg-slate-50">
                    <td className="py-2.5 pr-3">
                      <div className="font-semibold text-slate-900">{sk.name}</div>
                      <div className="font-mono text-[10px] text-slate-500">
                        {sk.slug} · {sk.publisher}
                      </div>
                      {(sk.submitted_by || sk.reviewed_by || sk.published_by) && (
                        <div className="mt-0.5 flex flex-wrap gap-1.5 font-mono text-[10px] text-slate-400">
                          {sk.submitted_by && <span>作者:{sk.submitted_by}</span>}
                          {sk.reviewed_by && <span>审核:{sk.reviewed_by}</span>}
                          {sk.published_by && <span>发布:{sk.published_by}</span>}
                        </div>
                      )}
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
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${stage.className}`}
                      >
                        {stage.label}
                      </span>
                      {sk.rejection_reason && (
                        <div className="mt-0.5 text-[10px] text-rose-600">
                          驳回：{sk.rejection_reason}
                        </div>
                      )}
                    </td>
                    <td className="py-2.5 text-right">
                      <div className="inline-flex flex-wrap justify-end gap-1.5">
                        {govCaps.canAuthor && (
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
                        )}
                        {govCaps.canSubmitReview &&
                          (sk.lifecycle_state === "draft" || sk.lifecycle_state === "rejected") && (
                            <button
                              type="button"
                              onClick={() => void handleSubmitCatalogReview("skill", sk.id)}
                              className="rounded-md bg-indigo-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-indigo-700"
                            >
                              提交审核
                            </button>
                          )}
                        {govCaps.canReview && sk.lifecycle_state === "pending_review" && (
                          <>
                            <button
                              type="button"
                              onClick={() =>
                                void handleReviewCatalogItem("skill", sk.id, "approve")
                              }
                              className="rounded-md bg-emerald-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-emerald-700"
                            >
                              审核通过
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                void handleReviewCatalogItem("skill", sk.id, "reject")
                              }
                              className="rounded-md border border-amber-300 bg-amber-50 px-2.5 py-1 text-[11px] font-medium text-amber-800 hover:bg-amber-100"
                            >
                              驳回
                            </button>
                          </>
                        )}
                        {govCaps.canPublish &&
                          sk.lifecycle_state === "approved_pending_publish" && (
                            <button
                              type="button"
                              onClick={() =>
                                void handlePublishCatalogItem(
                                  "skill",
                                  sk.id,
                                  "publish",
                                  sk.approved_sha256 || sk.content_sha256,
                                  sk.approved_version || "1"
                                )
                              }
                              className="rounded-md bg-sky-700 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-sky-800"
                            >
                              发布上架
                            </button>
                          )}
                        {govCaps.canDelist && sk.lifecycle_state === "active" && (
                          <button
                            type="button"
                            onClick={() => void handlePublishCatalogItem("skill", sk.id, "delist")}
                            className="rounded-md border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-100"
                          >
                            紧急下架
                          </button>
                        )}
                        {govCaps.canDelist &&
                          (sk.lifecycle_state === "deprecated" ||
                            sk.lifecycle_state === "quarantined_security") && (
                            <button
                              type="button"
                              onClick={() => void handleToggleSkillStatus(sk, "active")}
                              className="rounded-md border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-[11px] text-emerald-800 hover:bg-emerald-100"
                            >
                              恢复上架
                            </button>
                          )}
                        {govCaps.canDelist && (
                          <button
                            type="button"
                            onClick={() =>
                              void handleToggleSkillStatus(sk, "quarantined_security")
                            }
                            title="触发供应链安全紧急隔离"
                            className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-rose-50 px-2 py-1 text-[11px] text-rose-700 hover:bg-rose-100"
                          >
                            <ShieldAlert className="h-3 w-3" />
                            隔离
                          </button>
                        )}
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
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Industry Solutions Management Panel (18 Industries · Ed25519 Signed) */}
      {subMode === "solutions" && (
        <div data-testid="admin-industry-solutions-panel" className="space-y-4">
          {govCaps.canAuthor && (
          <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 font-semibold text-slate-900">
                <Layers className="h-4 w-4 text-emerald-600" />
                <span>
                  {solEditId
                    ? `编辑行业解决方案 (${solEditId})`
                    : "新建 / 维护行业解决方案（每行业关联 3–6 个 OSS 项目 + 2–5 个 Skill + 可选示例工作流）"}
                </span>
              </div>
              {solEditId && (
                <button
                  type="button"
                  onClick={resetSolutionForm}
                  className="text-[11px] text-slate-500 underline"
                >
                  取消编辑
                </button>
              )}
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
              <select
                data-testid="admin-sol-industry-select"
                value={solIndustryKey}
                onChange={(e) => setSolIndustryKey(e.target.value)}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              >
                {OFFICIAL_INDUSTRIES.map((ind) => (
                  <option key={ind.key} value={ind.key}>
                    {ind.label} ({ind.key})
                  </option>
                ))}
              </select>
              <input
                data-testid="admin-sol-name-input"
                value={solName}
                onChange={(e) => setSolName(e.target.value)}
                placeholder="解决方案展示名称"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5"
              />
              <input
                data-testid="admin-sol-slug-input"
                value={solSlug}
                onChange={(e) => setSolSlug(e.target.value)}
                placeholder="Slug（留空自动取 industry_key）"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <div className="flex gap-2">
                <input
                  value={solVersion}
                  onChange={(e) => setSolVersion(e.target.value)}
                  placeholder="版本 (如 1.0.0)"
                  className="w-1/2 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
                />
                <select
                  value={solStatus}
                  onChange={(e) => setSolStatus(e.target.value as "draft" | "active" | "delisted")}
                  className="w-1/2 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
                >
                  <option value="draft">draft (草稿)</option>
                  <option value="active">active (上架签名)</option>
                  <option value="delisted">delisted (下架)</option>
                </select>
              </div>
            </div>

            <input
              data-testid="admin-sol-summary-input"
              value={solSummary}
              onChange={(e) => setSolSummary(e.target.value)}
              placeholder="行业方案业务摘要说明..."
              className="w-full rounded-lg border border-slate-200 px-3 py-1.5"
            />

            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="space-y-1">
                <div className="flex items-center justify-between text-[11px] text-slate-600">
                  <span className="font-medium">关联开源项目 ID/Slug（要求 3–6 个，逗号分隔）</span>
                  <span
                    className={`font-mono font-semibold ${
                      parsedOssCount >= 3 && parsedOssCount <= 6
                        ? "text-emerald-700"
                        : "text-rose-600"
                    }`}
                  >
                    {parsedOssCount} / 3..6
                  </span>
                </div>
                <input
                  data-testid="admin-sol-oss-ids-input"
                  value={solOssIdsText}
                  onChange={(e) => setSolOssIdsText(e.target.value)}
                  placeholder="如 101, 203, 501"
                  className="w-full rounded-lg border border-slate-200 px-3 py-1.5 font-mono text-xs"
                />
              </div>

              <div className="space-y-1">
                <div className="flex items-center justify-between text-[11px] text-slate-600">
                  <span className="font-medium">关联 Skill / MCP ID（要求 2–5 个，逗号分隔）</span>
                  <span
                    className={`font-mono font-semibold ${
                      parsedSkillCount >= 2 && parsedSkillCount <= 5
                        ? "text-emerald-700"
                        : "text-rose-600"
                    }`}
                  >
                    {parsedSkillCount} / 2..5
                  </span>
                </div>
                <input
                  data-testid="admin-sol-skill-ids-input"
                  value={solSkillIdsText}
                  onChange={(e) => setSolSkillIdsText(e.target.value)}
                  placeholder="如 sk_wpmmcc_workflow, sk_anthropic_webapp_testing"
                  className="w-full rounded-lg border border-slate-200 px-3 py-1.5 font-mono text-xs"
                />
              </div>
            </div>

            <textarea
              data-testid="admin-sol-workflow-json-input"
              rows={2}
              value={solWorkflowJson}
              onChange={(e) => setSolWorkflowJson(e.target.value)}
              placeholder='可选：示例工作流 JSON（如 {"nodes":[{"id":"t1","kind":"trigger_manual"}]}）'
              className="w-full rounded-lg border border-slate-200 p-2.5 font-mono text-[11px]"
            />

            <div className="flex justify-end">
              <button
                type="button"
                data-testid="admin-sol-save-btn"
                disabled={busy}
                onClick={() => void handleSaveSolution()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-4 py-1.5 font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" />
                {solEditId ? "保存行业方案草稿" : "创建行业方案草稿"}
              </button>
            </div>
          </div>
          )}

          <div className="overflow-x-auto rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-slate-200 text-[11px] text-slate-500">
                  <th className="py-2 pr-3 font-medium">行业与解决方案</th>
                  <th className="py-2 pr-3 font-medium">包含开源项目 (3–6)</th>
                  <th className="py-2 pr-3 font-medium">包含 Skill (2–5)</th>
                  <th className="py-2 pr-3 font-medium">治理阶段 & 版本</th>
                  <th className="py-2 text-right font-medium">角色门禁操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredSolutions.map((sol) => {
                  const stage = governanceStageMeta(sol.status);
                  return (
                  <tr key={sol.solution_id} className="hover:bg-slate-50">
                    <td className="py-2.5 pr-3">
                      <div className="font-semibold text-slate-900">{sol.name}</div>
                      <div className="font-mono text-[10px] text-slate-500">
                        {sol.industry_key} · {sol.solution_id}
                        {sol.sample_workflow_json ? " · 含示例工作流" : ""}
                      </div>
                      <div className="line-clamp-1 max-w-xs text-[11px] text-slate-500">
                        {sol.summary}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <div className="flex flex-wrap gap-1">
                        {sol.oss_project_ids.map((oid) => (
                          <span
                            key={oid}
                            className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-700"
                          >
                            {oid}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <div className="flex flex-wrap gap-1">
                        {sol.skill_ids.map((sid) => (
                          <span
                            key={sid}
                            className="rounded bg-indigo-50 px-1.5 py-0.5 font-mono text-[10px] text-indigo-800"
                          >
                            {sid}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${stage.className}`}
                      >
                        {stage.label} · v{sol.version}
                      </span>
                    </td>
                    <td className="py-2.5 text-right">
                      <div className="inline-flex flex-wrap justify-end gap-1.5">
                        {govCaps.canAuthor && (
                        <button
                          type="button"
                          onClick={() => {
                            setSolEditId(sol.solution_id);
                            setSolSlug(sol.slug);
                            setSolIndustryKey(sol.industry_key);
                            setSolName(sol.name);
                            setSolSummary(sol.summary);
                            setSolOssIdsText(sol.oss_project_ids.join(", "));
                            setSolSkillIdsText(sol.skill_ids.join(", "));
                            setSolWorkflowJson(sol.sample_workflow_json || "");
                            setSolVersion(sol.version || "1.0.0");
                            setSolStatus(
                              sol.status === "active" || sol.status === "delisted"
                                ? sol.status
                                : "draft"
                            );
                          }}
                          className="rounded-md border border-slate-200 px-2.5 py-1 text-[11px] hover:bg-slate-100"
                        >
                          编辑
                        </button>
                        )}
                        {govCaps.canSubmitReview &&
                          (sol.status === "draft" || sol.status === "rejected") && (
                            <button
                              type="button"
                              onClick={() =>
                                void handleSubmitCatalogReview("industry_solution", sol.solution_id)
                              }
                              className="rounded-md bg-indigo-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-indigo-700"
                            >
                              提交审核
                            </button>
                          )}
                        {govCaps.canReview && sol.status === "pending_review" && (
                          <>
                            <button
                              type="button"
                              onClick={() =>
                                void handleReviewCatalogItem(
                                  "industry_solution",
                                  sol.solution_id,
                                  "approve"
                                )
                              }
                              className="rounded-md bg-emerald-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-emerald-700"
                            >
                              审核通过
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                void handleReviewCatalogItem(
                                  "industry_solution",
                                  sol.solution_id,
                                  "reject"
                                )
                              }
                              className="rounded-md border border-amber-300 bg-amber-50 px-2.5 py-1 text-[11px] font-medium text-amber-800 hover:bg-amber-100"
                            >
                              驳回
                            </button>
                          </>
                        )}
                        {govCaps.canPublish && sol.status === "approved_pending_publish" && (
                          <button
                            type="button"
                            data-testid={`admin-sol-publish-${sol.solution_id}`}
                            onClick={() =>
                              void handlePublishCatalogItem(
                                "industry_solution",
                                sol.solution_id,
                                "publish",
                                sol.approved_sha256 || sol.digest_sha256,
                                sol.approved_version || sol.version
                              )
                            }
                            className="rounded-md bg-sky-700 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-sky-800"
                          >
                            发布上架
                          </button>
                        )}
                        {govCaps.canDelist && sol.status === "active" && (
                          <button
                            type="button"
                            data-testid={`admin-sol-delist-${sol.solution_id}`}
                            onClick={() =>
                              void handlePublishCatalogItem(
                                "industry_solution",
                                sol.solution_id,
                                "delist"
                              )
                            }
                            className="rounded-md border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-100"
                          >
                            紧急下架
                          </button>
                        )}
                        {govCaps.canDelist && sol.status === "delisted" && (
                          <button
                            type="button"
                            onClick={() => void handlePublishSolution(sol, "active")}
                            className="rounded-md border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-[11px] font-semibold text-emerald-800 hover:bg-emerald-100"
                          >
                            恢复上架
                          </button>
                        )}
                        {isSuperAdmin && (
                          <button
                            type="button"
                            data-testid={`admin-sol-delete-${sol.solution_id}`}
                            onClick={() => void handleDeleteSolution(sol)}
                            className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-rose-50 px-2 py-1 text-[11px] text-rose-700 hover:bg-rose-100"
                          >
                            <Trash2 className="h-3 w-3" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
