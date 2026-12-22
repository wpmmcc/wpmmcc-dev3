import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ClipboardList,
  Eye,
  FolderOpen,
  FolderPlus,
  GitBranch,
  Layers,
  Package,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  ShieldCheck,
  Sparkles,
  Upload,
  Workflow,
  X,
} from "lucide-react";
export interface IndustrySolutionItemDto {
  solution_id: string;
  slug: string;
  industry_key: string;
  name: string;
  summary: string;
  oss_project_ids: string[];
  skill_ids: string[];
  sample_workflow_json?: string | null;
  status: string;
  version: string;
  updated_by?: string;
  updated_at?: string;
}

interface IndustrySolutionListResponseDto {
  ok: boolean;
  catalog_version: string;
  sequence: number;
  items: IndustrySolutionItemDto[];
  sync_source: string;
}
import TemplateDemoPanel, { isDemoTemplate, useTemplateDemos } from "../components/TemplateDemoPanel";
import WorkspaceSafetyTab from "../components/WorkspaceSafetyTab";
import OpenSourceProjectsView from "./OpenSourceProjectsView";
import SkillsView from "./SkillsView";
import {
  getPrimaryCategoryGroup,
  resolveCategoryLabelKeys,
  TEMPLATE_CATEGORY_TAXONOMY,
} from "../utils/templateTaxonomy";
import { translate, useI18n, type MessageKey } from "../i18n";
import {
  dispatch,
  hasUiBridge,
  isTauriRuntime,
  pickDirectory,
  pickFile,
  type AgentAdapterDto,
  type CloudTemplateItemDto,
  type IndexedProjectDto,
  type OfficialTemplateSummaryDto,
  type ProfileRuntimeInfo,
  type WizardTemplatePrefill,
} from "../services/bridge";
import { formatHumanErrorText } from "../utils/errorHumanizer";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";
import {
  fetchFadeTemplateCatalog,
  type FadeEvaluatedTemplateDto,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import type { ManagedContainerDto } from "./ContainersView";

export type TemplateSubTab =
  | "oss"
  | "tasks"
  | "skills"
  | "projectTemplates"
  | "industrySolutions";

const INDUSTRY_OPTIONS: ReadonlyArray<{ key: string; labelKey: MessageKey }> = [
  { key: "ecommerce-retail", labelKey: "industryKeyEcommerceRetail" },
  { key: "food-local-life", labelKey: "industryKeyFoodLocalLife" },
  { key: "education-training", labelKey: "industryKeyEducationTraining" },
  { key: "healthcare-clinic", labelKey: "industryKeyHealthcareClinic" },
  { key: "manufacturing-mes", labelKey: "industryKeyManufacturingMes" },
  { key: "logistics-warehousing", labelKey: "industryKeyLogisticsWarehousing" },
  { key: "finance-smb-erp", labelKey: "industryKeyFinanceSmbErp" },
  { key: "legal-contracts", labelKey: "industryKeyLegalContracts" },
  { key: "real-estate-property", labelKey: "industryKeyRealEstateProperty" },
  { key: "hr-recruiting", labelKey: "industryKeyHrRecruiting" },
  { key: "marketing-content", labelKey: "industryKeyMarketingContent" },
  { key: "support-ticketing", labelKey: "industryKeySupportTicketing" },
  { key: "data-analytics-bi", labelKey: "industryKeyDataAnalyticsBi" },
  { key: "hospitality-travel", labelKey: "industryKeyHospitalityTravel" },
  { key: "gov-nonprofit-community", labelKey: "industryKeyGovNonprofitCommunity" },
  { key: "agriculture", labelKey: "industryKeyAgriculture" },
  { key: "gaming-entertainment", labelKey: "industryKeyGamingEntertainment" },
  { key: "automotive-service", labelKey: "industryKeyAutomotiveService" },
];

interface RemoteServerBrief {
  server_id: string;
  name: string;
  host?: string;
}

interface OrgTemplateCatalogEntryDto {
  template_id: string;
  name: string;
  resource_kind: string;
  visibility?: string;
  latest_version?: string;
  approved_internal?: boolean;
  review_status?: string;
  size_bytes?: number;
  storage_backend?: string;
  summary?: string;
  source_scope?: string;
  source_origin?: string;
  digest?: string | null;
}

export type ExtendedFadeEvaluatedTemplateDto = FadeEvaluatedTemplateDto & {
  source_scope?: string;
  source_origin?: string;
  installable?: boolean;
  executor_kind?: string | null;
  unavailable_reason?: string | null;
  digest?: string | null;
  package_sha256?: string | null;
};

export interface ParsedCloudTemplatesPage {
  templates: CloudTemplateItemDto[];
  next_cursor: string | null;
  has_more: boolean;
  total_visible: number | null;
}

/**
 * T04: Strictly parse `cloud_templates_list` response from `data.templates`
 * (never reading broken `data.items`), preserving keyset pagination metadata.
 */
export function parseCloudTemplatesResponse(data: unknown): ParsedCloudTemplatesPage | null {
  if (!data || typeof data !== "object") return null;
  const rec = data as Record<string, unknown>;
  if (!Array.isArray(rec.templates)) return null;
  const next_cursor =
    typeof rec.next_cursor === "string" && rec.next_cursor.trim()
      ? rec.next_cursor.trim()
      : null;
  const has_more = rec.has_more === true;
  const total_visible =
    typeof rec.total_visible === "number" && Number.isFinite(rec.total_visible)
      ? rec.total_visible
      : null;
  return {
    templates: rec.templates as CloudTemplateItemDto[],
    next_cursor,
    has_more,
    total_visible,
  };
}

export type TemplateSourceOrigin =
  | "official_curated"
  | "official_indexed"
  | "community"
  | "org_private";

export function resolveTemplateSourceOrigin(
  item: Pick<ExtendedFadeEvaluatedTemplateDto, "source_origin" | "source_scope" | "entry">
): TemplateSourceOrigin {
  if (
    item.source_origin === "official_curated" ||
    item.source_origin === "official_indexed" ||
    item.source_origin === "community" ||
    item.source_origin === "org_private"
  ) {
    return item.source_origin;
  }
  if (item.source_scope === "this_org" || item.entry.catalog_scope === "org_private") {
    return "org_private";
  }
  if (item.entry.catalog_scope === "public_community") {
    return "community";
  }
  if (item.entry.official_maintained) {
    return "official_curated";
  }
  return "official_indexed";
}

export function formatSourceOriginBadge(
  origin: TemplateSourceOrigin,
  lang: "zh" | "en"
): { label: string; tone: "good" | "neutral" | "accent" | "warn" } {
  switch (origin) {
    case "official_curated":
      return { label: translate(lang, "tplSrcOfficialCurated"), tone: "good" };
    case "official_indexed":
      return { label: translate(lang, "tplSrcOfficialIndexed"), tone: "neutral" };
    case "community":
      return { label: translate(lang, "tplSrcCommunity"), tone: "accent" };
    case "org_private":
      return { label: translate(lang, "tplSrcThisOrg"), tone: "warn" };
  }
}

function bumpPatchVersion(version?: string | null): string {
  const clean = (version ?? "").trim().replace(/^v/i, "");
  const parts = clean.split(".").map((s) => Number.parseInt(s, 10));
  if (parts.length >= 3 && parts.slice(0, 3).every((n) => Number.isFinite(n) && n >= 0)) {
    return `${parts[0]}.${parts[1]}.${parts[2] + 1}`;
  }
  return "1.0.1";
}

function isThisOrgEvaluatedTemplate(item: ExtendedFadeEvaluatedTemplateDto): boolean {
  return (
    item.source_origin === "org_private" ||
    item.source_scope === "this_org" ||
    item.entry.catalog_scope === "org_private"
  );
}

interface OssItem {
  id: number;
  cat: string;
  sub?: string;
  primary_category?: string;
  delivery_form?: string;
  name: string;
  url: string;
  lang: string;
  stars: number;
  desc: string;
  tier: string;
}

interface ProbeDto {
  repo_name: string;
  probe_tier: string;
  recommended_preset: string;
  detected_port: number;
  passed_security_preflight: boolean;
  requires_agent_assist: boolean;
  summary_note: string;
}

interface InstallTaskDto {
  task_id: string;
  repo_name: string;
  git_url: string;
  container_id?: string | null;
  assigned_agent_id: string;
  status: string;
  rules_text: string;
  requirements_text: string;
  task_doc_path: string;
  progress_logs: string[];
  updated_at: string;
}

interface SkillItem {
  id: string;
  slug: string;
  name: string;
  kind: string;
  primary_category?: string;
  category_name: string;
  publisher: string;
  description: string;
  install_cmd: string;
  content_sha256?: string;
}

interface Props {
  projectDir: string;
  projects?: readonly IndexedProjectDto[];
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  initialSubTab?: TemplateSubTab;
  onSelectProjectDir: (dir: string) => void;
  onProjectsChanged: () => void;
  onOpenWizard: () => void;
  activeWorkspace?: FadeWorkspaceDto;
  onInstallTemplateToApps?: (templateId: string) => void;
  onUseTemplateInWizard?: (prefill: WizardTemplatePrefill) => void;
  onUseGitHubRepository?: (gitUrl: string) => void;
  onNavigateToSafety?: () => void;
  initialIndustrySolutions?: IndustrySolutionItemDto[];
}

export default function TemplatesView({
  projectDir,
  projects = [],
  refreshToken,
  profileInfo,
  initialSubTab = "oss",
  onSelectProjectDir,
  onProjectsChanged,
  activeWorkspace,
  onInstallTemplateToApps,
  onOpenWizard,
  onUseTemplateInWizard,
  onUseGitHubRepository,
  initialIndustrySolutions = [],
}: Props) {
  const { t, lang } = useI18n();
  const [subTab, setSubTab] = useState<TemplateSubTab>(initialSubTab);
  const hasProjectDir = Boolean(projectDir.trim());
  const [selectedPrimaryCat, setSelectedPrimaryCat] = useState<string>("all");
  const [selectedSubCat, setSelectedSubCat] = useState<string>("all");
  const [unifiedQuery, setUnifiedQuery] = useState("");
  const [cloudTagFilter, setCloudTagFilter] = useState("");
  const [sourceOriginFilter, setSourceOriginFilter] = useState<
    "all" | TemplateSourceOrigin
  >("all");
  const canOpenPersonalProject = !activeWorkspace || activeWorkspace.workspace_type === "personal";
  const demoController = useTemplateDemos(canOpenPersonalProject);
  const [officialTemplates, setOfficialTemplates] = useState<OfficialTemplateSummaryDto[]>([]);
  const [cloudTemplates, setCloudTemplates] = useState<CloudTemplateItemDto[]>([]);
  const [cloudPageMeta, setCloudPageMeta] = useState<{
    next_cursor: string | null;
    has_more: boolean;
    total_visible: number | null;
  }>({ next_cursor: null, has_more: false, total_visible: null });
  const [cloudLoadError, setCloudLoadError] = useState<string | null>(null);
  const [fadeTemplates, setFadeTemplates] = useState<ExtendedFadeEvaluatedTemplateDto[]>([]);
  const [orgCatalogTemplates, setOrgCatalogTemplates] = useState<OrgTemplateCatalogEntryDto[]>([]);
  const [orgCatalogUnavailable, setOrgCatalogUnavailable] = useState(false);
  const [orgCatalogError, setOrgCatalogError] = useState<string | null>(null);
  const [inspectingTemplateId, setInspectingTemplateId] = useState<string | null>(null);
  const [orgSubmitReload, setOrgSubmitReload] = useState(0);
  const [orgSubmitTargetTemplateId, setOrgSubmitTargetTemplateId] = useState<string | null>(null);
  const [orgSubmitName, setOrgSubmitName] = useState("");
  const [orgSubmitKind, setOrgSubmitKind] = useState("app_template");
  const [orgSubmitVersion, setOrgSubmitVersion] = useState("1.0.0");
  const [orgSubmitSummary, setOrgSubmitSummary] = useState("");
  const [orgSubmitArchivePath, setOrgSubmitArchivePath] = useState("");
  const [orgSubmitVisibility, setOrgSubmitVisibility] = useState<"all_members" | "departments" | "members">("all_members");
  const [orgSubmitDeptIds, setOrgSubmitDeptIds] = useState("");
  const [orgSubmitMemberIds, setOrgSubmitMemberIds] = useState("");
  const [orgSubmitBusy, setOrgSubmitBusy] = useState(false);
  const [orgSubmitNotice, setOrgSubmitNotice] = useState<string | null>(null);
  const [orgSubmitError, setOrgSubmitError] = useState<string | null>(null);
  const [showAdvancedCatalogSource, setShowAdvancedCatalogSource] = useState(false);
  const [autoSyncStatus, setAutoSyncStatus] = useState<
    "idle" | "syncing" | "synced" | "offline_cache" | "failed"
  >("idle");
  const [autoSyncError, setAutoSyncError] = useState<string | null>(null);
  const requestVersionRef = useRef(0);
  const autoSyncedRef = useRef(false);
  const isPersonalFadeWorkspace = activeWorkspace?.workspace_type === "personal";
  const activeWorkspaceId = activeWorkspace?.workspace_id ?? "personal";

  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Official Remote Catalog Sync & 2-D Taxonomy state
  const [catalogApiUrl, setCatalogApiUrl] = useState("");
  const [catalogVersion, setCatalogVersion] = useState("2026.12.1");
  const [catalogSeq, setCatalogSeq] = useState(0);
  const [catalogSyncSource, setCatalogSyncSource] = useState("uninitialized_offline");

  const loadTemplateCatalogs = useCallback(async () => {
    const reqVersion = ++requestVersionRef.current;
    setCloudLoadError(null);
    setOrgCatalogUnavailable(false);
    setOrgCatalogError(null);

    const cloudSourceParam =
      sourceOriginFilter === "official_curated" || sourceOriginFilter === "official_indexed"
        ? "official"
        : sourceOriginFilter === "community"
          ? "community"
          : null;

    const [offRes, cldRes, rawFadeRes] = await Promise.all([
      dispatch(null, { command: "template_catalog_official" }).catch(() => null),
      dispatch(null, {
        command: "cloud_templates_list",
        params: {
          api_base_url: catalogApiUrl.trim() || null,
          profile: null,
          primary_category: selectedPrimaryCat === "all" ? null : selectedPrimaryCat,
          category: selectedSubCat === "all" ? null : selectedSubCat,
          source: cloudSourceParam,
          query: unifiedQuery.trim() || null,
          tag: cloudTagFilter.trim() || null,
          limit: 50,
          cursor: null,
        },
      }).catch((err) => ({ ok: false as const, error: { code: "ENV_UNAVAILABLE", message: String(err) }, data: null })),
      dispatch(null, {
        command: "fade_template_catalog_query",
        params: {
          workspace_id: activeWorkspaceId,
          resource_kind: null,
          target_platform: null,
          direct_template_id: null,
        },
      }).catch(() => null),
    ]);

    if (reqVersion !== requestVersionRef.current) return;

    if (offRes?.ok && offRes.data && Array.isArray((offRes.data as { templates?: unknown[] }).templates)) {
      setOfficialTemplates((offRes.data as { templates: OfficialTemplateSummaryDto[] }).templates);
    }

    if (cldRes && cldRes.ok) {
      const parsed = parseCloudTemplatesResponse(cldRes.data);
      if (parsed) {
        setCloudTemplates(parsed.templates);
        setCloudPageMeta({
          next_cursor: parsed.next_cursor,
          has_more: parsed.has_more,
          total_visible: parsed.total_visible,
        });
        setCloudLoadError(null);
      } else {
        setCloudTemplates([]);
        setCloudPageMeta({ next_cursor: null, has_more: false, total_visible: null });
        setCloudLoadError(t("tplCloudUnexpectedFormatErr"));
      }
    } else if (cldRes && !cldRes.ok && (hasUiBridge() || isTauriRuntime())) {
      setCloudTemplates([]);
      setCloudPageMeta({ next_cursor: null, has_more: false, total_visible: null });
      setCloudLoadError(formatHumanErrorText(cldRes.error, lang));
    }

    if (rawFadeRes?.ok && rawFadeRes.data) {
      const data = rawFadeRes.data as {
        templates?: ExtendedFadeEvaluatedTemplateDto[];
        org_templates?: OrgTemplateCatalogEntryDto[];
        org_catalog_unavailable?: boolean;
        org_catalog_error?: string | null;
      };
      if (Array.isArray(data.templates)) {
        setFadeTemplates(data.templates);
      } else {
        const fadeList = await fetchFadeTemplateCatalog(activeWorkspaceId).catch(() => []);
        if (reqVersion !== requestVersionRef.current) return;
        setFadeTemplates(fadeList);
      }
      setOrgCatalogTemplates(Array.isArray(data.org_templates) ? data.org_templates : []);
      if (data.org_catalog_unavailable === true) {
        setOrgCatalogUnavailable(true);
        setOrgCatalogError(data.org_catalog_error ?? null);
      } else {
        setOrgCatalogUnavailable(false);
        setOrgCatalogError(null);
      }
    } else {
      const fadeList = await fetchFadeTemplateCatalog(activeWorkspaceId).catch(() => []);
      if (reqVersion !== requestVersionRef.current) return;
      setFadeTemplates(fadeList);
      setOrgCatalogTemplates([]);
    }
  }, [
    activeWorkspaceId,
    catalogApiUrl,
    cloudTagFilter,
    lang,
    selectedPrimaryCat,
    selectedSubCat,
    sourceOriginFilter,
    unifiedQuery,
  ]);

  // Reset workspace-scoped org catalog state immediately on workspace switch so stale org templates never linger.
  useEffect(() => {
    requestVersionRef.current += 1;
    setOrgCatalogTemplates([]);
    setOrgCatalogUnavailable(false);
    setOrgCatalogError(null);
    setOrgSubmitTargetTemplateId(null);
  }, [activeWorkspaceId]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadTemplateCatalogs();
    }, unifiedQuery.trim() || cloudTagFilter.trim() ? 220 : 0);
    return () => {
      window.clearTimeout(timer);
      requestVersionRef.current += 1;
    };
  }, [loadTemplateCatalogs, refreshToken, orgSubmitReload, unifiedQuery, cloudTagFilter]);

  function handleInstallTemplateWithContext(item: ExtendedFadeEvaluatedTemplateDto) {
    try {
      if (typeof window !== "undefined" && window.sessionStorage) {
        window.sessionStorage.setItem(
          "wpmmcc.prefill_template_meta",
          JSON.stringify({
            template_id: item.entry.template_id,
            version: item.entry.version,
            digest: item.digest ?? item.package_sha256 ?? null,
            name: item.entry.name,
            summary: item.entry.summary,
            maturity: item.effective_maturity,
            source_origin: resolveTemplateSourceOrigin(item),
          })
        );
      }
    } catch {
      // ignore storage errors
    }
    onInstallTemplateToApps?.(item.entry.template_id);
  }

  async function handleMaterializeOrgTemplate(params: {
    templateId: string;
    name: string;
    version?: string | null;
    mode: "install_app" | "create_project";
  }) {
    setBusy(true);
    setNotice(null);
    setIndustryInstallReport(null);
    try {
      let targetProjectDir: string | null = null;
      if (params.mode === "create_project") {
        targetProjectDir = await pickDirectory().catch(() => null);
      }
      const res = await dispatch(null, {
        command: "org_template_materialize",
        params: {
          req: {
            workspace_id: activeWorkspaceId,
            template_id: params.templateId,
            mode: params.mode,
            version: params.version ?? null,
            app_name: params.mode === "install_app" ? params.name : null,
            target_host_id: params.mode === "install_app" ? "local" : null,
            host_port: null,
            target_project_dir: targetProjectDir,
            project_name: params.mode === "create_project" ? params.name : null,
            target_agents: [],
          },
        },
      });
      if (!res.ok) {
        setNotice(formatHumanErrorText(res.error, lang));
        return;
      }
      const dataObj = (res.data ?? {}) as {
        application?: { app_id?: string };
        project_root?: string;
        project?: { project_dir?: string };
      };
      if (params.mode === "install_app") {
        setNotice(t("orgTplInstalledAppOk", { name: params.name }));
        if (typeof window !== "undefined") {
          window.dispatchEvent(
            new CustomEvent("wpmmcc:navigate-global", {
              detail: {
                view: "apps",
                focusId: dataObj.application?.app_id ?? null,
              },
            })
          );
        }
      } else {
        const createdDir =
          dataObj.project_root || dataObj.project?.project_dir || targetProjectDir || "";
        onProjectsChanged();
        setNotice(
          t("orgTplCreatedProjectOk", {
            name: params.name,
            dir: createdDir || params.templateId,
          })
        );
        if (createdDir) {
          onSelectProjectDir(createdDir);
        }
      }
    } finally {
      setBusy(false);
    }
  }

  function handleOpenTemplateInWizard(item: ExtendedFadeEvaluatedTemplateDto) {
    if (resolveTemplateSourceOrigin(item) === "org_private") {
      void handleMaterializeOrgTemplate({
        templateId: item.entry.template_id,
        name: item.entry.name,
        version: item.entry.version,
        mode: "create_project",
      });
      return;
    }
    if (onUseTemplateInWizard) {
      const prefill: WizardTemplatePrefill & {
        templateVersion?: string;
        templateDigest?: string | null;
        templateName?: string;
      } = {
        mode: "official",
        officialTemplateId: item.entry.template_id,
        profile: item.entry.resource_kind === "app_template" ? "web" : null,
        templateVersion: item.entry.version,
        templateDigest: item.digest ?? item.package_sha256 ?? null,
        templateName: item.entry.name,
      };
      onUseTemplateInWizard(prefill);
    } else {
      onOpenWizard();
    }
  }

  function startSubmitNewVersionForOrgTemplate(tpl: {
    template_id: string;
    name: string;
    resource_kind: string;
    version?: string | null;
    summary?: string | null;
  }) {
    setOrgSubmitTargetTemplateId(tpl.template_id);
    setOrgSubmitName(tpl.name);
    setOrgSubmitKind(tpl.resource_kind || "app_template");
    setOrgSubmitVersion(bumpPatchVersion(tpl.version));
    setOrgSubmitSummary(tpl.summary ?? "");
    setOrgSubmitError(null);
    setOrgSubmitNotice(null);
    setSubTab("projectTemplates");
  }

  async function handleBrowseOrgTemplateArchive() {
    const selected = await pickFile();
    if (selected) setOrgSubmitArchivePath(selected);
  }

  async function handleSubmitOrgTemplate() {
    if (!activeWorkspace || isPersonalFadeWorkspace) return;
    if (!orgSubmitName.trim() || !orgSubmitArchivePath.trim()) {
      setOrgSubmitError(t("wizardLocalPathLabel"));
      return;
    }
    setOrgSubmitBusy(true);
    setOrgSubmitNotice(null);
    setOrgSubmitError(null);
    try {
      const visible_department_ids = orgSubmitVisibility === "departments"
        ? orgSubmitDeptIds.split(",").map((s) => s.trim()).filter(Boolean)
        : [];
      const visible_member_ids = orgSubmitVisibility === "members"
        ? orgSubmitMemberIds.split(",").map((s) => s.trim()).filter(Boolean)
        : [];
      const res = await dispatch(null, {
        command: "org_template_submit",
        params: {
          req: {
            workspace_id: activeWorkspace.workspace_id,
            template_id: orgSubmitTargetTemplateId,
            name: orgSubmitName.trim(),
            resource_kind: orgSubmitKind,
            version: orgSubmitVersion.trim() || "1.0.0",
            summary: orgSubmitSummary.trim(),
            archive_path: orgSubmitArchivePath.trim(),
            visibility_mode: orgSubmitVisibility,
            visible_department_ids,
            visible_member_ids,
          },
        },
      });
      if (!res.ok) {
        setOrgSubmitError(formatHumanErrorText(res.error, lang));
      } else {
        setOrgSubmitNotice(t("orgTplSubmittedOk", { name: orgSubmitName.trim() }));
        setOrgSubmitTargetTemplateId(null);
        setOrgSubmitName("");
        setOrgSubmitSummary("");
        setOrgSubmitArchivePath("");
        setOrgSubmitReload((n) => n + 1);
      }
    } catch (e) {
      setOrgSubmitError(formatHumanErrorText(String(e), lang));
    } finally {
      setOrgSubmitBusy(false);
    }
  }

  // 1. Open-Source Projects state
  const [ossQuery, setOssQuery] = useState("");
  const [ossDomainFilter, setOssDomainFilter] = useState("all");
  const [ossFormFilter, setOssFormFilter] = useState("all");
  const [ossTotal, setOssTotal] = useState(0);
  const [ossItems, setOssItems] = useState<OssItem[]>([]);
  const [customGitUrl, setCustomGitUrl] = useState("https://github.com/langgenius/dify");
  const [probeResult, setProbeResult] = useState<ProbeDto | null>(null);
  const [containers, setContainers] = useState<ManagedContainerDto[]>([]);
  const [selectedContainerId, setSelectedContainerId] = useState("__auto__");
  const [autoPreset, setAutoPreset] = useState("python-ai");
  const [delegateAgentId, setDelegateAgentId] = useState("claude-code");

  // 2. Agent Install Tasks state
  const [tasks, setTasks] = useState<InstallTaskDto[]>([]);
  const [editingTask, setEditingTask] = useState<InstallTaskDto | null>(null);
  const [taskRules, setTaskRules] = useState("");
  const [taskReqs, setTaskReqs] = useState("");
  const [taskStatus, setTaskStatus] = useState("in_progress");
  const [taskNote, setTaskNote] = useState("");

  // 3. Skills Catalog state
  const [skillQuery, setSkillQuery] = useState("");
  const [skillDomainFilter, setSkillDomainFilter] = useState("all");
  const [skillKindFilter, setSkillKindFilter] = useState("all");
  const [skillTotal, setSkillTotal] = useState(0);
  const [skillItems, setSkillItems] = useState<SkillItem[]>([]);
  const [mountAgent, setMountAgent] = useState("claude-code");

  // 4. Paid Project Templates state
  const [exportSourceDir, setExportSourceDir] = useState(projectDir);
  const [tplName, setTplName] = useState("enterprise-starter");
  const [tplVersion, setTplVersion] = useState("1.0.0");
  const [includeDocs, setIncludeDocs] = useState(true);
  const [includeTasks, setIncludeTasks] = useState(true);
  const [lastExportPath, setLastExportPath] = useState("");
  const [restoreArchivePath, setRestoreArchivePath] = useState("");
  const [restoreDestDir, setRestoreDestDir] = useState("");
  const [restoreProjName, setRestoreProjName] = useState("restored-from-template");

  // 5. Industry Solutions state (Phase 2B-M4)
  const [industrySolutions, setIndustrySolutions] = useState<IndustrySolutionItemDto[]>(
    () => initialIndustrySolutions
  );
  const [industryFilter, setIndustryFilter] = useState("all");
  const [industrySearch, setIndustrySearch] = useState("");
  const [remoteServers, setRemoteServers] = useState<RemoteServerBrief[]>([]);
  const [availableAgents, setAvailableAgents] = useState<AgentAdapterDto[]>([]);
  const [installModalSol, setInstallModalSol] = useState<IndustrySolutionItemDto | null>(
    null
  );
  const [installTargetHost, setInstallTargetHost] = useState("local");
  const [installTargetAgents, setInstallTargetAgents] = useState<string[]>(["claude"]);
  const [installSampleWorkflow, setInstallSampleWorkflow] = useState(true);
  const [installRemoteConfirmed, setInstallRemoteConfirmed] = useState(false);
  const [industryInstallReport, setIndustryInstallReport] = useState<{
    solutionName: string;
    appsCount: number;
    skillsCount: number;
    warnings: string[];
    importedWorkflowId: string | null;
  } | null>(null);

  const loadOss = useCallback(
    async (
      q: string,
      domain = ossDomainFilter,
      form = ossFormFilter,
      forceSync = false,
      overrideApiUrl?: string
    ) => {
      const res = await dispatch(null, {
        command: "oss_catalog_search",
        params: {
          query: q || null,
          category: domain === "all" ? null : domain,
          delivery_form: form === "all" ? null : form,
          api_base_url: (overrideApiUrl ?? catalogApiUrl).trim() || null,
          force_sync: forceSync || null,
          page: 1,
          page_size: 24,
        },
      });
      if (res.ok && res.data) {
        const d = res.data as {
          total: number;
          items: OssItem[];
          catalog_version?: string;
          sequence?: number;
          sync_source?: string;
        };
        setOssTotal(d.total ?? 0);
        setOssItems(d.items ?? []);
        if (d.catalog_version) setCatalogVersion(d.catalog_version);
        if (typeof d.sequence === "number") setCatalogSeq(d.sequence);
        if (d.sync_source) setCatalogSyncSource(d.sync_source);
        return d;
      }
      return null;
    },
    [ossDomainFilter, ossFormFilter, catalogApiUrl]
  );

  const loadContainersAndTasks = useCallback(async () => {
    const [cRes, tRes] = await Promise.all([
      dispatch(null, { command: "container_list", params: {} }),
      dispatch(null, { command: "template_task_list" }),
    ]);
    if (cRes.ok && cRes.data) {
      setContainers(((cRes.data as { containers?: ManagedContainerDto[] }).containers) ?? []);
    }
    if (tRes.ok && tRes.data) {
      setTasks(((tRes.data as { tasks?: InstallTaskDto[] }).tasks) ?? []);
    }
  }, []);

  const loadSkills = useCallback(
    async (
      q: string,
      domain = skillDomainFilter,
      kind = skillKindFilter,
      forceSync = false,
      overrideApiUrl?: string
    ) => {
      const res = await dispatch(null, {
        command: "skill_catalog_search",
        params: {
          query: q || null,
          category_id: domain === "all" ? null : domain,
          kind: kind === "all" ? null : kind,
          api_base_url: (overrideApiUrl ?? catalogApiUrl).trim() || null,
          force_sync: forceSync || null,
          page: 1,
          page_size: 24,
        },
      });
      if (res.ok && res.data) {
        const d = res.data as {
          total: number;
          items: SkillItem[];
          catalog_version?: string;
          sequence?: number;
          sync_source?: string;
        };
        setSkillTotal(d.total ?? 0);
        setSkillItems(d.items ?? []);
        if (d.catalog_version) setCatalogVersion(d.catalog_version);
        if (typeof d.sequence === "number") setCatalogSeq(d.sequence);
        if (d.sync_source) setCatalogSyncSource(d.sync_source);
        return d;
      }
      return null;
    },
    [skillDomainFilter, skillKindFilter, catalogApiUrl]
  );

  const loadIndustrySolutions = useCallback(
    async (forceSync = false, overrideApiUrl?: string) => {
      const res = await dispatch(null, {
        command: "catalog_industry_solutions_list",
        params: {
          api_base_url: (overrideApiUrl ?? catalogApiUrl).trim() || null,
          industry_key: null,
          force_sync: forceSync || null,
        },
      }).catch(() => null);
      if (res?.ok && res.data && typeof res.data === "object") {
        const d = res.data as IndustrySolutionListResponseDto;
        if (Array.isArray(d.items)) {
          setIndustrySolutions(d.items);
        }
        if (d.catalog_version) setCatalogVersion(d.catalog_version);
        if (typeof d.sequence === "number" && d.sequence > 0) setCatalogSeq(d.sequence);
        if (d.sync_source) {
          setCatalogSyncSource(
            d.sync_source === "cloud_api" ? "official_cloud_synced" : "local_verified_cache"
          );
        }
      }
    },
    [catalogApiUrl]
  );

  const loadInstallTargetsAndAgents = useCallback(async () => {
    const [srvRes, tgtRes, agRes] = await Promise.all([
      dispatch(null, { command: "server_list" }).catch(() => null),
      dispatch(null, { command: "remote_target_list" }).catch(() => null),
      dispatch(null, { command: "agent_scan" }).catch(() => null),
    ]);
    const hosts: RemoteServerBrief[] = [];
    if (srvRes?.ok && srvRes.data && typeof srvRes.data === "object") {
      const list = (srvRes.data as { servers?: RemoteServerBrief[] }).servers ?? [];
      for (const s of list) {
        if (s?.server_id && !hosts.some((h) => h.server_id === s.server_id)) {
          hosts.push(s);
        }
      }
    }
    if (tgtRes?.ok && tgtRes.data && typeof tgtRes.data === "object") {
      const list =
        (tgtRes.data as { targets?: Array<{ target_id: string; display_name: string; host: string }> })
          .targets ?? [];
      for (const tgt of list) {
        if (tgt?.target_id && !hosts.some((h) => h.server_id === tgt.target_id)) {
          hosts.push({ server_id: tgt.target_id, name: tgt.display_name || tgt.target_id, host: tgt.host });
        }
      }
    }
    setRemoteServers(hosts);
    if (agRes?.ok && agRes.data) {
      const rawAg = Array.isArray(agRes.data)
        ? (agRes.data as AgentAdapterDto[])
        : ((agRes.data as { adapters?: AgentAdapterDto[] })?.adapters ?? []);
      setAvailableAgents(rawAg.filter((a) => a.id !== "wpmmcc-mock-agent"));
    }
  }, []);

  const handleSyncOfficialCatalogNow = useCallback(async () => {
    setBusy(true);
    setNotice(null);
    setAutoSyncStatus("syncing");
    setAutoSyncError(null);
    try {
      const d = await loadOss(ossQuery, ossDomainFilter, ossFormFilter, true, catalogApiUrl);
      await Promise.all([
        loadSkills(skillQuery, skillDomainFilter, skillKindFilter, false, catalogApiUrl),
        loadIndustrySolutions(true, catalogApiUrl),
        loadTemplateCatalogs(),
      ]);
      if (d && d.sequence) {
        setAutoSyncStatus(
          d.sync_source === "official_cloud_synced" ? "synced" : "offline_cache"
        );
        setNotice(
          t("officialCatSyncedOkMsg", {
            version: d.catalog_version || "2026.12.1",
            seq: d.sequence,
          })
        );
      } else {
        setAutoSyncStatus("offline_cache");
      }
    } catch (err) {
      setAutoSyncStatus("failed");
      setAutoSyncError(formatHumanErrorText(String(err), lang));
    } finally {
      setBusy(false);
    }
  }, [
    catalogApiUrl,
    lang,
    loadIndustrySolutions,
    loadOss,
    loadSkills,
    loadTemplateCatalogs,
    ossDomainFilter,
    ossFormFilter,
    ossQuery,
    skillDomainFilter,
    skillKindFilter,
    skillQuery,
    t,
  ]);

  useEffect(() => {
    void (async () => {
      const d = await loadOss(ossQuery, ossDomainFilter, ossFormFilter);
      // U04: In personal workspace, automatically sync official catalog once on first mount when catalog is empty.
      if (
        (isPersonalFadeWorkspace || !activeWorkspace) &&
        !autoSyncedRef.current &&
        (hasUiBridge() || isTauriRuntime()) &&
        (!d || ((d.items?.length ?? 0) === 0 && d.sync_source === "uninitialized_offline"))
      ) {
        autoSyncedRef.current = true;
        await handleSyncOfficialCatalogNow();
      } else if (d?.sync_source === "official_cloud_synced") {
        setAutoSyncStatus("synced");
      } else if (d?.sync_source === "local_verified_cache") {
        setAutoSyncStatus("offline_cache");
      }
    })();
  }, [ossDomainFilter, ossFormFilter, refreshToken, activeWorkspaceId]);

  useEffect(() => {
    void loadSkills(skillQuery, skillDomainFilter, skillKindFilter);
  }, [skillDomainFilter, skillKindFilter, refreshToken]);

  useEffect(() => {
    void loadIndustrySolutions(false);
  }, [loadIndustrySolutions, refreshToken]);

  useEffect(() => {
    void loadInstallTargetsAndAgents();
  }, [loadInstallTargetsAndAgents, refreshToken]);

  useEffect(() => {
    void loadContainersAndTasks();
  }, [loadContainersAndTasks, refreshToken]);

  useEffect(() => {
    if (projectDir && !exportSourceDir) {
      setExportSourceDir(projectDir);
    } else if (!exportSourceDir && projects[0]) {
      setExportSourceDir(projects[0].root_path);
    }
  }, [projectDir, projects, exportSourceDir]);

  const handleProbeRepo = async (url: string) => {
    setCustomGitUrl(url);
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "oss_repo_probe",
        params: { git_url_or_path: url },
      });
      if (res.ok && res.data) {
        const rep = res.data as ProbeDto;
        setProbeResult(rep);
        setAutoPreset(rep.recommended_preset || "node-ts");
      } else {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleInstallOss = async (delegateToAgent: boolean) => {
    if (!customGitUrl.trim()) return;
    setBusy(true);
    setNotice(null);
    try {
      const autoCreate = selectedContainerId === "__auto__";
      const res = await dispatch(null, {
        command: "oss_repo_install",
        params: {
          repo_name: probeResult?.repo_name ?? "",
          git_url: customGitUrl.trim(),
          container_id: autoCreate ? null : selectedContainerId,
          auto_create_container: autoCreate,
          target_kind: "local",
          server_id: null,
          base_preset: autoPreset,
          fallback_agent_id: delegateAgentId,
          force_agent_assist: delegateToAgent,
        },
      });
      if (!res.ok) {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else {
        await loadContainersAndTasks();
        if (delegateToAgent) {
          setNotice(t("v2OssDelegatedToAgentMsg"));
          setSubTab("tasks");
        } else {
          setNotice(t("v2OssInstalledMsg"));
        }
      }
    } finally {
      setBusy(false);
    }
  };

  const handleSelectTaskForEdit = (task: InstallTaskDto) => {
    setEditingTask(task);
    setTaskRules(task.rules_text);
    setTaskReqs(task.requirements_text);
    setTaskStatus(task.status);
    setTaskNote("");
  };

  const handleSaveTaskUpdate = async () => {
    if (!editingTask) return;
    setBusy(true);
    try {
      const res = await dispatch(null, {
        command: "template_task_upsert",
        params: {
          task_id: editingTask.task_id,
          repo_name: editingTask.repo_name,
          git_url: editingTask.git_url,
          container_id: editingTask.container_id ?? null,
          assigned_agent_id: editingTask.assigned_agent_id,
          status: taskStatus,
          rules_text: taskRules,
          requirements_text: taskReqs,
          progress_note: taskNote || null,
        },
      });
      if (res.ok) {
        setNotice(t("v2InstallTaskUpdatedMsg"));
        await loadContainersAndTasks();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleExecuteInstallTask = async (taskId: string) => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "template_task_execute",
        params: {
          task_id: taskId,
          simulate_quota_failover: false,
        },
      });
      if (res.ok && res.data) {
        const d = res.data as { account_used?: string; task?: typeof editingTask };
        setNotice(
          t("v2InstallTaskExecutedMsg", {
            account: d.account_used ?? editingTask?.assigned_agent_id ?? "agent",
          })
        );
        if (d.task) {
          setEditingTask(d.task);
          setTaskStatus(d.task.status);
        }
        await loadContainersAndTasks();
      } else {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyMountSkill = async (skillId: string) => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "skill_verify_and_mount",
        params: {
          skill_id: skillId,
          target_agents: [mountAgent],
          inline_content_override: null,
        },
      });
      if (res.ok && res.data) {
        const v = res.data as { can_publish: boolean; lifecycle_state: string };
        setNotice(
          v.can_publish
            ? t("v2SkillMountedOkMsg", { agent: mountAgent })
            : t("v2SkillBlockedMsg", { state: v.lifecycle_state })
        );
      }
    } finally {
      setBusy(false);
    }
  };

  const handleExportProjectTemplate = async () => {
    if (isPersonalFadeWorkspace) {
      setNotice(t("fadeTplPersonalNoPrivateNotice"));
      return;
    }
    if (!exportSourceDir.trim()) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(exportSourceDir, {
        command: "project_template_export",
        params: {
          target_project_dir: exportSourceDir.trim(),
          output_path: "",
          template_name: tplName.trim() || "project-template",
          version: tplVersion.trim() || "1.0.0",
          include_docs_and_specs: includeDocs,
          include_task_and_board_config: includeTasks,
          description: null,
        },
      });
      if (!res.ok) {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else if (res.data) {
        const rep = res.data as { archive_path: string; files_packed: number };
        setLastExportPath(rep.archive_path);
        setRestoreArchivePath(rep.archive_path);
        setNotice(
          t("v2ProjectTemplateExportedMsg", {
            files: rep.files_packed,
            path: rep.archive_path,
          })
        );
      }
    } finally {
      setBusy(false);
    }
  };

  const handleRestoreProjectTemplate = async () => {
    if (!restoreArchivePath.trim() || !restoreDestDir.trim()) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "project_template_restore",
        params: {
          archive_path: restoreArchivePath.trim(),
          dest_dir: restoreDestDir.trim(),
          new_project_name: restoreProjName.trim() || null,
        },
      });
      if (!res.ok) {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else {
        setNotice(t("v2ProjectTemplateRestoredMsg"));
        onProjectsChanged();
        onSelectProjectDir(restoreDestDir.trim());
      }
    } finally {
      setBusy(false);
    }
  };

  const openIndustryInstallModal = (sol: IndustrySolutionItemDto) => {
    setInstallModalSol(sol);
    setInstallTargetHost("local");
    setInstallRemoteConfirmed(false);
    setInstallSampleWorkflow(Boolean(sol.sample_workflow_json));
    if (availableAgents.length > 0 && installTargetAgents.length === 0) {
      setInstallTargetAgents([availableAgents[0].id]);
    }
  };

  const toggleInstallAgent = (agentId: string) => {
    setInstallTargetAgents((prev) =>
      prev.includes(agentId) ? prev.filter((id) => id !== agentId) : [...prev, agentId]
    );
  };

  const handleConfirmInstallIndustrySolution = async () => {
    if (!installModalSol) return;
    if (installTargetHost !== "local" && !installRemoteConfirmed) {
      return;
    }
    setBusy(true);
    setNotice(null);
    setIndustryInstallReport(null);
    try {
      const res = await dispatch(null, {
        command: "catalog_industry_solutions_install",
        params: {
          req: {
            workspace_id: activeWorkspaceId,
            solution_id: installModalSol.solution_id,
            target_host_id: installTargetHost,
            target_agents: installTargetAgents,
            install_sample_workflow: installSampleWorkflow,
            api_base_url: catalogApiUrl.trim() || null,
          },
        },
      });
      if (!res.ok) {
        setNotice(
          t("industrySolutionsInstallFailed", {
            message: res.error?.message ?? t("v2OpFailed"),
          })
        );
      } else {
        const d = (res.data ?? {}) as {
          installed_apps?: string[];
          mounted_skills?: string[];
          warnings?: string[];
          imported_workflow_id?: string | null;
        };
        const warnings = Array.isArray(d.warnings)
          ? d.warnings.map((w) => String(w)).filter((w) => w.trim().length > 0)
          : [];
        const importedWorkflowId =
          typeof d.imported_workflow_id === "string" && d.imported_workflow_id.trim()
            ? d.imported_workflow_id.trim()
            : null;
        setIndustryInstallReport({
          solutionName: installModalSol.name,
          appsCount: d.installed_apps?.length ?? 0,
          skillsCount: d.mounted_skills?.length ?? 0,
          warnings,
          importedWorkflowId,
        });
        if (warnings.length === 0) {
          setNotice(
            t("industrySolutionsInstallOk", {
              name: installModalSol.name,
              apps: d.installed_apps?.length ?? 0,
              skills: d.mounted_skills?.length ?? 0,
            })
          );
        }
        setInstallModalSol(null);
        await loadContainersAndTasks();
      }
    } finally {
      setBusy(false);
    }
  };

  const filteredIndustrySolutions = industrySolutions.filter((sol) => {
    if (industryFilter !== "all" && sol.industry_key !== industryFilter) return false;
    const kw = industrySearch.trim().toLowerCase();
    if (!kw) return true;
    return (
      sol.name.toLowerCase().includes(kw) ||
      sol.summary.toLowerCase().includes(kw) ||
      sol.industry_key.toLowerCase().includes(kw) ||
      sol.oss_project_ids.some((id) => id.toLowerCase().includes(kw)) ||
      sol.skill_ids.some((id) => id.toLowerCase().includes(kw))
    );
  });

  const agentOptionsList =
    availableAgents.length > 0
      ? availableAgents.map((a) => ({ id: a.id, name: a.name }))
      : [
          { id: "claude", name: "Claude Code" },
          { id: "codex", name: "OpenAI Codex" },
          { id: "gemini", name: "Gemini CLI" },
          { id: "cursor", name: "Cursor" },
        ];

  return (
    <div data-testid="templates-view" className="mx-auto max-w-6xl space-y-4">
      <TipBanner id="templates">{t("tipTemplates")}</TipBanner>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap gap-1.5">
          <Button
            size="sm"
            variant={subTab === "oss" ? "primary" : "secondary"}
            data-testid="templates-tab-oss" onClick={() => setSubTab("oss")}
          >
            <GitBranch className="h-3.5 w-3.5" />
            <span>{t("v2TplTabOss", { count: ossTotal })}</span>
          </Button>
          <Button
            size="sm"
            variant={subTab === "tasks" ? "primary" : "secondary"}
            data-testid="templates-tab-tasks" onClick={() => setSubTab("tasks")}
          >
            <ClipboardList className="h-3.5 w-3.5" />
            <span>{t("v2TplTabTasks", { count: tasks.length })}</span>
          </Button>
          <Button
            size="sm"
            variant={subTab === "skills" ? "primary" : "secondary"}
            data-testid="templates-tab-skills" onClick={() => setSubTab("skills")}
          >
            <Sparkles className="h-3.5 w-3.5" />
            <span>{t("v2TplTabSkills", { count: skillTotal })}</span>
          </Button>
          <Button
            size="sm"
            variant={subTab === "projectTemplates" ? "primary" : "secondary"}
            data-testid="templates-tab-project-templates" onClick={() => setSubTab("projectTemplates")}
          >
            <Package className="h-3.5 w-3.5" />
            <span>{t("v2TplTabProjectTpl")}</span>
          </Button>
          <Button
            size="sm"
            variant={subTab === "industrySolutions" ? "primary" : "secondary"}
            data-testid="templates-tab-industry-solutions"
            onClick={() => setSubTab("industrySolutions")}
          >
            <Layers className="h-3.5 w-3.5" />
            <span>
              {t("industrySolutionsTab")} ({industrySolutions.length})
            </span>
          </Button>
        </div>

        <Button size="sm" variant="secondary" onClick={onOpenWizard}>
          <FolderPlus className="h-3.5 w-3.5" />
          <span>{t("shellCtaOpenWizard")}</span>
        </Button>
      </div>

      {industryInstallReport && industryInstallReport.warnings.length > 0 && (
        <div
          data-testid="industry-solution-warnings-banner"
          className="space-y-2 rounded-xl border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-950"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-semibold">
              <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" />
              <span>
                {t("industrySolutionsInstallWarnTitle", {
                  name: industryInstallReport.solutionName,
                  count: industryInstallReport.warnings.length,
                })}
              </span>
            </div>
            {industryInstallReport.importedWorkflowId && (
              <Button
                size="sm"
                variant="secondary"
                data-testid="industry-solution-open-workflow-btn"
                onClick={() => {
                  if (typeof window !== "undefined") {
                    window.dispatchEvent(
                      new CustomEvent("wpmmcc:navigate-global", {
                        detail: {
                          view: "workflows",
                          focusId: industryInstallReport.importedWorkflowId,
                        },
                      })
                    );
                  }
                }}
              >
                <Workflow className="h-3.5 w-3.5" />
                <span>
                  {t("industrySolutionsOpenWorkflowBtn", {
                    id: industryInstallReport.importedWorkflowId,
                  })}
                </span>
              </Button>
            )}
          </div>
          <ul className="list-disc space-y-0.5 pl-5 text-[11px] text-amber-900">
            {industryInstallReport.warnings.map((w, idx) => (
              <li key={idx}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      {notice && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-xs text-emerald-900">
          <span>{notice}</span>
          {industryInstallReport &&
            industryInstallReport.warnings.length === 0 &&
            industryInstallReport.importedWorkflowId && (
              <Button
                size="sm"
                variant="secondary"
                data-testid="industry-solution-open-workflow-btn"
                onClick={() => {
                  if (typeof window !== "undefined") {
                    window.dispatchEvent(
                      new CustomEvent("wpmmcc:navigate-global", {
                        detail: {
                          view: "workflows",
                          focusId: industryInstallReport.importedWorkflowId,
                        },
                      })
                    );
                  }
                }}
              >
                <Workflow className="h-3.5 w-3.5" />
                <span>
                  {t("industrySolutionsOpenWorkflowBtn", {
                    id: industryInstallReport.importedWorkflowId,
                  })}
                </span>
              </Button>
            )}
        </div>
      )}

      <div
        data-testid="official-catalog-sync-bar"
        className="space-y-2.5 rounded-xl border border-ink-200 bg-white px-4 py-3 text-xs"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="flex flex-wrap items-center gap-2 font-semibold text-ink-900">
              <span>{t("officialCatSyncBarTitle")}</span>
              <Badge
                tone={
                  autoSyncStatus === "syncing"
                    ? "accent"
                    : catalogSyncSource === "official_cloud_synced"
                      ? "good"
                      : catalogSyncSource === "local_verified_cache"
                        ? "neutral"
                        : "warn"
                }
              >
                {autoSyncStatus === "syncing"
                  ? t("tplCatalogSyncingBadge")
                  : catalogSyncSource === "official_cloud_synced"
                    ? t("officialCatSourceCloudBadge")
                    : catalogSyncSource === "local_verified_cache"
                      ? t("officialCatSourceCacheBadge")
                      : t("officialCatSourceOfflineBadge")}
              </Badge>
              {(catalogSyncSource === "official_cloud_synced" ||
                catalogSyncSource === "local_verified_cache") && (
                <span data-testid="official-catalog-sig-verified-badge">
                  <Badge tone="good">
                    <ShieldCheck className="h-3 w-3" />
                    <span>{t("tplCatalogSigVerifiedBadge")}</span>
                  </Badge>
                </span>
              )}
              {catalogSeq > 0 && (
                <span className="font-mono text-[11px] text-ink-500">
                  {`v${catalogVersion} · #${catalogSeq}`}
                </span>
              )}
            </div>
            <p className="text-[11px] text-ink-500">{t("officialCatSyncBarDesc")}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="secondary"
              data-testid="official-catalog-sync-btn"
              disabled={busy}
              onClick={() => void handleSyncOfficialCatalogNow()}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${busy || autoSyncStatus === "syncing" ? "animate-spin" : ""}`} />
              <span>{t("officialCatSyncNowBtn")}</span>
            </Button>
            <Button
              size="sm"
              variant="ghost"
              data-testid="official-catalog-advanced-source-toggle"
              onClick={() => setShowAdvancedCatalogSource((v) => !v)}
            >
              {showAdvancedCatalogSource ? (
                <ChevronDown className="h-3.5 w-3.5" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5" />
              )}
              <span>{t("tplCatalogAdvancedSourceToggle")}</span>
            </Button>
          </div>
        </div>

        {(autoSyncStatus === "failed" ||
          (catalogSyncSource === "uninitialized_offline" && ossItems.length === 0)) && (
          <div
            data-testid="official-catalog-offline-fallback"
            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-amber-50/70 px-3 py-2 text-[11px] text-amber-900"
          >
            <span>
              {autoSyncError ?? t("tplCatalogOfflineFallbackDesc")}
            </span>
            <div className="flex flex-wrap items-center gap-1.5">
              <Button
                size="sm"
                variant="secondary"
                disabled={busy}
                onClick={() => void handleSyncOfficialCatalogNow()}
              >
                <RotateCcw className="h-3 w-3" />
                <span>{t("tplCatalogRetrySyncBtn")}</span>
              </Button>
              <Button size="sm" variant="secondary" onClick={onOpenWizard}>
                <FolderPlus className="h-3 w-3" />
                <span>{t("tplCatalogNewBlankProjectBtn")}</span>
              </Button>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setSubTab("projectTemplates")}
              >
                <Package className="h-3 w-3" />
                <span>{t("tplCatalogImportTplpkgBtn")}</span>
              </Button>
            </div>
          </div>
        )}

        {showAdvancedCatalogSource && (
          <div
            data-testid="official-catalog-advanced-source-panel"
            className="flex flex-wrap items-center gap-2 border-t border-ink-100 pt-2"
          >
            <label className="text-[11px] text-ink-600">
              {t("tplCatalogCustomApiUrlLabel")}
            </label>
            <input
              type="text"
              data-testid="official-catalog-api-url-input"
              value={catalogApiUrl}
              onChange={(e) => setCatalogApiUrl(e.target.value)}
              placeholder={t("officialCatApiUrlPlaceholder")}
              className="w-72 rounded-lg border border-ink-200 px-2.5 py-1 font-mono text-xs"
            />
          </div>
        )}
      </div>

      {/* Unified Template Search & Filter Bar (T05 / T06 / C07) */}
      <div
        data-testid="templates-unified-search-bar"
        className="flex flex-wrap items-center gap-2 rounded-xl border border-ink-200 bg-white px-4 py-2.5 text-xs"
      >
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-ink-400" />
          <input
            type="text"
            data-testid="templates-unified-search-input"
            value={unifiedQuery}
            onChange={(e) => setUnifiedQuery(e.target.value)}
            placeholder={t("tplUnifiedSearchPlaceholder")}
            className="w-full rounded-lg border border-ink-200 py-1.5 pl-8 pr-3 text-xs"
          />
        </div>
        <select
          data-testid="templates-source-filter"
          value={sourceOriginFilter}
          onChange={(e) =>
            setSourceOriginFilter(e.target.value as "all" | TemplateSourceOrigin)
          }
          className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
        >
          <option value="all">{t("tplUnifiedAllSourcesOpt")}</option>
          <option value="official_curated">{t("tplSrcOfficialCurated")}</option>
          <option value="official_indexed">{t("tplSrcOfficialIndexed")}</option>
          <option value="community">{t("tplSrcCommunity")}</option>
          {!isPersonalFadeWorkspace && (
            <option value="org_private">{t("tplSrcThisOrg")}</option>
          )}
        </select>
        <input
          type="text"
          data-testid="templates-tag-filter-input"
          value={cloudTagFilter}
          onChange={(e) => setCloudTagFilter(e.target.value)}
          placeholder={t("tplUnifiedTagFilterPlaceholder")}
          className="w-44 rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
        />
        {(unifiedQuery || cloudTagFilter || sourceOriginFilter !== "all") && (
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              setUnifiedQuery("");
              setCloudTagFilter("");
              setSourceOriginFilter("all");
            }}
          >
            <X className="h-3.5 w-3.5" />
            <span>{t("tplUnifiedClearFiltersBtn")}</span>
          </Button>
        )}
      </div>

      {orgCatalogUnavailable && (
        <div
          data-testid="templates-org-catalog-unavailable-banner"
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs text-amber-950"
        >
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" />
            <div>
              <div className="font-semibold">
                {t("tplOrgCatalogUnavailableTitle")}
              </div>
              {orgCatalogError && (
                <div className="mt-0.5 font-mono text-[11px] text-amber-800">{orgCatalogError}</div>
              )}
            </div>
          </div>
          <Button
            size="sm"
            variant="secondary"
            disabled={busy}
            onClick={() => void loadTemplateCatalogs()}
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>{t("tplOrgCatalogRetryBtn")}</span>
          </Button>
        </div>
      )}

      {cloudLoadError && (
        <div
          data-testid="templates-cloud-error-banner"
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-900"
        >
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
            <span>{cloudLoadError}</span>
          </div>
          <Button
            size="sm"
            variant="secondary"
            data-testid="templates-cloud-retry-btn"
            disabled={busy}
            onClick={() => void loadTemplateCatalogs()}
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>{t("tplCloudRetryBtn")}</span>
          </Button>
        </div>
      )}

      <Panel>
        <PanelHeader
          title={t("fadeTplMaturityTitle")}
          desc={t("fadeTplMaturityDesc")}
        />
        <div data-testid="fade-template-maturity-panel" className="space-y-4 px-4 py-3">
          {/* Scope 1: Public / Official / Community (never mixed with This Org) */}
          <div data-testid="templates-scope-official-section" className="space-y-2">
            <div className="flex items-center gap-2">
              <Badge tone="good">{t("tplScopeOfficialBadge")}</Badge>
              <span className="text-[11px] font-semibold text-ink-700">
                {t("officialTemplatesTitle")}
              </span>
            </div>
            <div className="grid gap-2.5 md:grid-cols-2 lg:grid-cols-3">
              {fadeTemplates
                .filter((item) => {
                  if (isThisOrgEvaluatedTemplate(item)) return false;
                  const origin = resolveTemplateSourceOrigin(item);
                  if (sourceOriginFilter !== "all" && origin !== sourceOriginFilter) return false;
                  const kw = unifiedQuery.trim().toLowerCase();
                  if (!kw) return true;
                  return (
                    item.entry.name.toLowerCase().includes(kw) ||
                    item.entry.template_id.toLowerCase().includes(kw) ||
                    item.entry.summary.toLowerCase().includes(kw)
                  );
                })
                .map((item) => {
                  const tier = item.effective_maturity;
                  const tplId = item.entry.template_id;
                  const origin = resolveTemplateSourceOrigin(item);
                  const originBadge = formatSourceOriginBadge(origin, lang);
                  const isInstallable =
                    item.installable !== undefined
                      ? item.installable
                      : item.allows_verified_one_click || tier === "T2";
                  const isInspectOpen = inspectingTemplateId === tplId;
                  return (
                    <div
                      key={tplId}
                      data-testid={`fade-tpl-card-${tplId}`}
                      className="flex flex-col justify-between rounded-xl border border-ink-200 bg-white p-3 text-xs space-y-2"
                    >
                      <div className="space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-ink-900">{item.entry.name}</span>
                          <div className="flex items-center gap-1">
                            <span
                              data-testid={`tpl-scope-badge-official-${tplId}`}
                              data-source-origin={origin}
                            >
                              <Badge tone={originBadge.tone}>{originBadge.label}</Badge>
                            </span>
                            <Badge
                              tone={
                                tier === "T4" || tier === "T3"
                                  ? "good"
                                  : tier === "T2"
                                    ? "warn"
                                    : "neutral"
                              }
                            >
                              {`${tier} · v${item.entry.version}`}
                            </Badge>
                          </div>
                        </div>
                        <div className="font-mono text-[10px] text-ink-500">
                          {`${item.entry.resource_kind} · ${item.target_platform}${item.executor_kind ? ` · ${item.executor_kind}` : ""}`}
                        </div>
                        <p className="line-clamp-2 text-[11px] text-ink-600">{item.entry.summary}</p>
                        {!isInstallable && item.unavailable_reason && (
                          <div className="rounded bg-ink-50 px-2 py-1 text-[10px] text-ink-600">
                            {item.unavailable_reason}
                          </div>
                        )}
                        {isInspectOpen && (
                          <div
                            data-testid={`fade-tpl-inspect-detail-${tplId}`}
                            className="space-y-1 rounded-lg border border-ink-200 bg-ink-50 p-2 font-mono text-[10px] text-ink-700"
                          >
                            <div>{`id=${tplId} · version=${item.entry.version}`}</div>
                            <div>{`origin=${origin} · executor=${item.executor_kind ?? "none"}`}</div>
                            {(item.digest || item.package_sha256) && (
                              <div className="truncate">{`digest=${item.digest ?? item.package_sha256}`}</div>
                            )}
                            {item.unavailable_reason && <div>{item.unavailable_reason}</div>}
                          </div>
                        )}
                      </div>
                      <div className="flex justify-end gap-1.5 pt-1">
                        {isInstallable && item.allows_verified_one_click ? (
                          <Button
                            size="sm"
                            data-testid={`fade-tpl-install-${tplId}`}
                            onClick={() => handleInstallTemplateWithContext(item)}
                          >
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            <span>{t("fadeTplOneClickInstallBtn")}</span>
                          </Button>
                        ) : isInstallable && tier === "T2" ? (
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`fade-tpl-try-${tplId}`}
                            onClick={() => handleInstallTemplateWithContext(item)}
                          >
                            <span>{t("fadeTplTryInstallT2Btn")}</span>
                          </Button>
                        ) : tier === "T1" ? (
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`fade-tpl-dev-${tplId}`}
                            onClick={() => handleOpenTemplateInWizard(item)}
                          >
                            <FolderPlus className="h-3.5 w-3.5" />
                            <span>{t("fadeTplImportDevT1Btn")}</span>
                          </Button>
                        ) : (
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`fade-tpl-inspect-${tplId}`}
                            onClick={() =>
                              setInspectingTemplateId((prev) => (prev === tplId ? null : tplId))
                            }
                          >
                            <Eye className="h-3.5 w-3.5" />
                            <span>{t("tplInspectAnalyzeBtn")}</span>
                          </Button>
                        )}
                      </div>
                    </div>
                  );
                })}
            </div>
          </div>

          {/* Scope 2: This Org (strictly separated from Official) */}
          {(!isPersonalFadeWorkspace && (fadeTemplates.some(isThisOrgEvaluatedTemplate) || orgCatalogTemplates.length > 0)) && (
            <div data-testid="templates-scope-this-org-section" className="space-y-2 border-t border-ink-200 pt-3">
              <div className="flex items-center gap-2">
                <Badge tone="warn">{t("tplScopeThisOrgBadge")}</Badge>
                <span className="text-[11px] font-semibold text-ink-700">
                  {activeWorkspace?.display_name ?? t("tplScopeThisOrgBadge")}
                </span>
              </div>
              <div className="grid gap-2.5 md:grid-cols-2 lg:grid-cols-3">
                {fadeTemplates
                  .filter((item) => {
                    if (!isThisOrgEvaluatedTemplate(item)) return false;
                    if (sourceOriginFilter !== "all" && sourceOriginFilter !== "org_private") {
                      return false;
                    }
                    const kw = unifiedQuery.trim().toLowerCase();
                    if (!kw) return true;
                    return (
                      item.entry.name.toLowerCase().includes(kw) ||
                      item.entry.template_id.toLowerCase().includes(kw) ||
                      item.entry.summary.toLowerCase().includes(kw)
                    );
                  })
                  .map((item) => {
                    const tier = item.effective_maturity;
                    const tplId = item.entry.template_id;
                    const isInstallable =
                      item.installable !== undefined
                        ? item.installable
                        : item.allows_verified_one_click;
                    return (
                      <div
                        key={tplId}
                        data-testid={`fade-tpl-card-${tplId}`}
                        className="flex flex-col justify-between rounded-xl border border-amber-200 bg-amber-50/40 p-3 text-xs space-y-2"
                      >
                        <div className="space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-semibold text-ink-900">{item.entry.name}</span>
                            <div className="flex items-center gap-1">
                              <span
                                data-testid={`tpl-scope-badge-this-org-${tplId}`}
                                data-source-origin="org_private"
                              >
                                <Badge tone="warn">{t("tplSrcThisOrg")}</Badge>
                              </span>
                              <Badge
                                tone={
                                  tier === "T4" || tier === "T3"
                                    ? "good"
                                    : tier === "T2"
                                      ? "warn"
                                      : "neutral"
                                }
                              >
                                {`${tier} · v${item.entry.version}`}
                              </Badge>
                            </div>
                          </div>
                          <div className="font-mono text-[10px] text-ink-500">
                            {`${item.entry.catalog_scope} · ${item.entry.resource_kind} · ${item.target_platform}`}
                          </div>
                          <p className="line-clamp-2 text-[11px] text-ink-600">{item.entry.summary}</p>
                        </div>
                        <div className="flex flex-wrap justify-end gap-1.5 pt-1">
                          <Button
                            size="sm"
                            variant="ghost"
                            data-testid={`org-tpl-new-version-btn-${tplId}`}
                            onClick={() =>
                              startSubmitNewVersionForOrgTemplate({
                                template_id: tplId,
                                name: item.entry.name,
                                resource_kind: item.entry.resource_kind,
                                version: item.entry.version,
                                summary: item.entry.summary,
                              })
                            }
                          >
                            <Upload className="h-3 w-3" />
                            <span>{t("tplOrgSubmitNewVersionBtn")}</span>
                          </Button>
                          {isInstallable ? (
                            <Button
                              size="sm"
                              data-testid={`fade-tpl-install-${tplId}`}
                              onClick={() => handleInstallTemplateWithContext(item)}
                            >
                              <CheckCircle2 className="h-3.5 w-3.5" />
                              <span>{t("fadeTplOneClickInstallBtn")}</span>
                            </Button>
                          ) : (
                            <Button
                              size="sm"
                              variant="secondary"
                              data-testid={`fade-tpl-dev-${tplId}`}
                              onClick={() => handleOpenTemplateInWizard(item)}
                            >
                              <FolderPlus className="h-3.5 w-3.5" />
                              <span>{t("fadeTplImportDevT1Btn")}</span>
                            </Button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                {orgCatalogTemplates
                  .filter((ot) => {
                    if (fadeTemplates.some((ft) => ft.entry.template_id === ot.template_id)) {
                      return false;
                    }
                    if (sourceOriginFilter !== "all" && sourceOriginFilter !== "org_private") {
                      return false;
                    }
                    const kw = unifiedQuery.trim().toLowerCase();
                    if (!kw) return true;
                    return (
                      ot.name.toLowerCase().includes(kw) ||
                      ot.template_id.toLowerCase().includes(kw) ||
                      (ot.summary ?? "").toLowerCase().includes(kw)
                    );
                  })
                  .map((ot) => (
                    <div
                      key={ot.template_id}
                      data-testid={`org-catalog-tpl-card-${ot.template_id}`}
                      className="flex flex-col justify-between rounded-xl border border-amber-200 bg-amber-50/40 p-3 text-xs space-y-2"
                    >
                      <div className="space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-ink-900">{ot.name}</span>
                          <div className="flex items-center gap-1">
                            <span
                              data-testid={`tpl-scope-badge-this-org-${ot.template_id}`}
                              data-source-origin="org_private"
                            >
                              <Badge tone="warn">{t("tplSrcThisOrg")}</Badge>
                            </span>
                            <Badge tone={ot.approved_internal ? "good" : "neutral"}>
                              {ot.latest_version ?? ot.review_status ?? "draft"}
                            </Badge>
                          </div>
                        </div>
                        <div className="font-mono text-[10px] text-ink-500">
                          {`${ot.resource_kind} · ${ot.visibility ?? "all_members"} · ${ot.review_status ?? "pending_review"}`}
                        </div>
                        {ot.summary && <p className="line-clamp-2 text-[11px] text-ink-600">{ot.summary}</p>}
                      </div>
                      <div className="flex flex-wrap justify-end gap-1.5 pt-1">
                        <Button
                          size="sm"
                          variant="ghost"
                          data-testid={`org-tpl-new-version-btn-${ot.template_id}`}
                          onClick={() =>
                            startSubmitNewVersionForOrgTemplate({
                              template_id: ot.template_id,
                              name: ot.name,
                              resource_kind: ot.resource_kind,
                              version: ot.latest_version,
                              summary: ot.summary,
                            })
                          }
                        >
                          <Upload className="h-3 w-3" />
                          <span>{t("tplOrgSubmitNewVersionBtn")}</span>
                        </Button>
                        {(ot.approved_internal || ot.review_status === "approved") && (
                          <>
                            <Button
                              size="sm"
                              data-testid={`org-tpl-install-app-btn-${ot.template_id}`}
                              disabled={busy}
                              onClick={() =>
                                void handleMaterializeOrgTemplate({
                                  templateId: ot.template_id,
                                  name: ot.name,
                                  version: ot.latest_version,
                                  mode: "install_app",
                                })
                              }
                            >
                              <CheckCircle2 className="h-3.5 w-3.5" />
                              <span>{t("orgTplInstallToAppsBtn")}</span>
                            </Button>
                            <Button
                              size="sm"
                              variant="secondary"
                              data-testid={`org-tpl-create-project-btn-${ot.template_id}`}
                              disabled={busy}
                              onClick={() =>
                                void handleMaterializeOrgTemplate({
                                  templateId: ot.template_id,
                                  name: ot.name,
                                  version: ot.latest_version,
                                  mode: "create_project",
                                })
                              }
                            >
                              <FolderPlus className="h-3.5 w-3.5" />
                              <span>{t("orgTplCreateDevProjectBtn")}</span>
                            </Button>
                          </>
                        )}
                      </div>
                    </div>
                  ))}
              </div>
            </div>
          )}
        </div>
      </Panel>

      {/* Sub-tab 1: Open-Source Projects Auto-Probe & Container Install */}
      {subTab === "oss" && (
        <>
          <OpenSourceProjectsView
            onUseRepository={
              onUseGitHubRepository ??
              ((gitUrl) => {
                onUseTemplateInWizard?.({ mode: "git", gitUrl, openEnvironment: true });
              })
            }
          />
          <Panel>
            <PanelHeader
              title={t("v2OssProbePanelTitle")}
              desc={t("v2OssProbePanelDesc")}
            />
            <div className="space-y-3 px-4 py-4">
              <div className="flex flex-wrap gap-2">
                <input
                  type="text"
                  value={customGitUrl}
                  onChange={(e) => setCustomGitUrl(e.target.value)}
                  className="min-w-[260px] flex-1 rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
                <Button
                  size="sm"
                  disabled={busy}
                  onClick={() => void handleProbeRepo(customGitUrl)}
                >
                  <Search className="h-3.5 w-3.5" />
                  <span>{t("v2ProbeRepoBtn")}</span>
                </Button>
              </div>

              <div className="grid gap-3 md:grid-cols-3">
                <Field label={t("v2TargetContainerSelectLabel")}>
                  <select
                    value={selectedContainerId}
                    onChange={(e) => setSelectedContainerId(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                  >
                    <option value="__auto__">{t("v2AutoCreateContainerOpt")}</option>
                    {containers.map((c) => (
                      <option key={c.container_id} value={c.container_id}>
                        {c.name} ({c.target_kind} · {c.host_port})
                      </option>
                    ))}
                  </select>
                </Field>

                <Field label={t("v2ContainerBasePresetLabel")}>
                  <select
                    value={autoPreset}
                    onChange={(e) => setAutoPreset(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                  >
                    <option value="node-ts">Node.js 22 + TypeScript</option>
                    <option value="python-ai">Python 3.12 + uv AI</option>
                    <option value="web-fullstack">Web + Postgres + Redis</option>
                    <option value="rust-go">Rust + Go</option>
                    <option value="php-caddy">PHP 8.3 + Caddy</option>
                    <option value="clean-linux">Clean Debian 12</option>
                  </select>
                </Field>

                <Field label={t("v2AssignAgentFallbackLabel")}>
                  <select
                    value={delegateAgentId}
                    onChange={(e) => setDelegateAgentId(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                  >
                    <option value="claude-code">Claude Code</option>
                    <option value="codex">OpenAI Codex</option>
                    <option value="gemini-cli">Gemini CLI</option>
                    <option value="cursor">Cursor</option>
                  </select>
                </Field>
              </div>

              {probeResult && (
                <div className="rounded-xl border border-ink-200 bg-ink-50 p-3 text-xs space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-ink-900">{probeResult.repo_name}</span>
                    <Badge tone="good">{probeResult.probe_tier}</Badge>
                    <Badge tone={probeResult.passed_security_preflight ? "good" : "warn"}>
                      {probeResult.passed_security_preflight
                        ? t("v2SecPreflightPassBadge")
                        : t("v2SecPreflightWarnBadge")}
                    </Badge>
                  </div>
                  <p className="text-ink-600">{probeResult.summary_note}</p>
                </div>
              )}

              <div className="flex flex-wrap justify-end gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={busy}
                  onClick={() => void handleInstallOss(true)}
                >
                  <Bot className="h-3.5 w-3.5" />
                  <span>{t("v2AssignAgentInstallBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  disabled={busy}
                  onClick={() => void handleInstallOss(false)}
                >
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  <span>{t("v2AutoProbeInstallBtn")}</span>
                </Button>
              </div>
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title={t("v2OssCatalogTitle")}
              desc={t("v2OssCatalogDesc", { total: ossTotal })}
              action={
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    data-testid="oss-domain-filter"
                    value={ossDomainFilter}
                    onChange={(e) => setOssDomainFilter(e.target.value)}
                    className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                  >
                    <option value="all">{t("officialCatDomainAll")}</option>
                    <option value="ai-agents">{t("officialCatDomainAiAgents")}</option>
                    <option value="web-content">{t("officialCatDomainWebContent")}</option>
                    <option value="app-backend">{t("officialCatDomainAppBackend")}</option>
                    <option value="data-bi">{t("officialCatDomainDataBi")}</option>
                    <option value="automation-ops">{t("officialCatDomainAutomationOps")}</option>
                    <option value="collab-office">{t("officialCatDomainCollabOffice")}</option>
                    <option value="client-apps">{t("officialCatDomainClientApps")}</option>
                    <option value="hardware-iot">{t("officialCatDomainHardwareIot")}</option>
                  </select>
                  <select
                    data-testid="oss-delivery-form-filter"
                    value={ossFormFilter}
                    onChange={(e) => setOssFormFilter(e.target.value)}
                    className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                  >
                    <option value="all">{t("officialOssFormAll")}</option>
                    <option value="deployable_service">{t("officialOssFormDeployable")}</option>
                    <option value="dev_framework_starter">{t("officialOssFormFramework")}</option>
                    <option value="cli_desktop_tool">{t("officialOssFormCliDesktop")}</option>
                  </select>
                  <input
                    type="text"
                    value={ossQuery}
                    onChange={(e) => setOssQuery(e.target.value)}
                    placeholder={t("v2SearchPlaceholder")}
                    className="rounded-lg border border-ink-200 px-2.5 py-1 text-xs"
                  />
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void loadOss(ossQuery, ossDomainFilter, ossFormFilter)}
                  >
                    <Search className="h-3.5 w-3.5" />
                  </Button>
                </div>
              }
            />
            {ossItems.length === 0 ? (
              <div className="px-4 py-8 text-center text-xs text-ink-500">
                {t("officialCatEmptyOfflineHint")}
              </div>
            ) : (
              <div className="grid gap-2.5 px-4 py-4 md:grid-cols-2">
                {ossItems.map((it) => (
                  <div
                    key={it.id}
                    className="flex flex-col justify-between rounded-xl border border-ink-200 p-3 text-xs space-y-2"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-ink-900">{it.name}</span>
                        <Badge tone="neutral">{it.stars > 0 ? `${it.tier} · ★ ${it.stars}` : it.tier}</Badge>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-ink-500">
                        <span>{`${it.cat} · ${it.lang}`}</span>
                        {it.delivery_form && (
                          <Badge
                            tone={
                              it.delivery_form === "deployable_service"
                                ? "good"
                                : it.delivery_form === "cli_desktop_tool"
                                  ? "warn"
                                  : "neutral"
                            }
                          >
                            {it.delivery_form}
                          </Badge>
                        )}
                      </div>
                      <p className="line-clamp-2 text-[11px] text-ink-600">{it.desc}</p>
                    </div>
                    <div className="flex justify-end gap-1.5">
                      {it.delivery_form === "cli_desktop_tool" ? (
                        <span className="rounded-md bg-ink-100 px-2 py-1 text-[11px] font-medium text-ink-600">
                          {t("officialOssCliToolNoContainerBadge")}
                        </span>
                      ) : (
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => void handleProbeRepo(it.url)}
                        >
                          <span>{t("v2SelectAndProbeBtn")}</span>
                        </Button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </>
      )}

      {/* Sub-tab 2: Agent-Assisted Install Tasks */}
      {subTab === "tasks" && (
        <div className="grid gap-4 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <Panel>
              <PanelHeader
                title={t("v2InstallTaskListTitle")}
                desc={t("v2InstallTaskListDesc")}
              />
              <div className="divide-y divide-ink-100">
                {tasks.length === 0 ? (
                  <div className="px-4 py-8 text-center text-xs text-ink-500">
                    {t("v2InstallTaskEmptyHint")}
                  </div>
                ) : (
                  tasks.map((tk) => (
                    <button
                      key={tk.task_id}
                      type="button"
                      onClick={() => handleSelectTaskForEdit(tk)}
                      className={`w-full px-4 py-3 text-left text-xs transition ${
                        editingTask?.task_id === tk.task_id ? "bg-accent-soft" : "hover:bg-ink-50"
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-ink-900">{tk.repo_name}</span>
                        <Badge tone={tk.status === "completed" ? "good" : "warn"}>
                          {tk.status}
                        </Badge>
                      </div>
                      <div className="mt-1 font-mono text-[10px] text-ink-500">
                        {`${tk.assigned_agent_id} · ${tk.container_id ?? "-"}`}
                      </div>
                    </button>
                  ))
                )}
              </div>
            </Panel>
          </div>

          <div className="lg:col-span-7">
            <Panel>
              <PanelHeader
                title={t("v2InstallTaskDetailTitle")}
                desc={t("v2InstallTaskDetailDesc")}
              />
              {!editingTask ? (
                <div className="px-4 py-8 text-center text-xs text-ink-500">
                  {t("v2SelectInstallTaskHint")}
                </div>
              ) : (
                <div className="space-y-3 px-4 py-4 text-xs">
                  <div className="rounded-lg border border-ink-200 bg-ink-50 p-2.5 font-mono text-[11px] text-ink-700">
                    {`${t("v2TaskDocPathLabel")}: ${editingTask.task_doc_path}`}
                  </div>
                  <Field label={t("v2TaskStatusLabel")}>
                    <select
                      value={taskStatus}
                      onChange={(e) => setTaskStatus(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                    >
                      <option value="pending">pending</option>
                      <option value="in_progress">in_progress</option>
                      <option value="waiting_rules">waiting_rules</option>
                      <option value="completed">completed</option>
                    </select>
                  </Field>
                  <Field label={t("v2TaskRulesLabel")}>
                    <textarea
                      rows={3}
                      value={taskRules}
                      onChange={(e) => setTaskRules(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 p-2 text-xs"
                    />
                  </Field>
                  <Field label={t("v2TaskReqsLabel")}>
                    <textarea
                      rows={3}
                      value={taskReqs}
                      onChange={(e) => setTaskReqs(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 p-2 text-xs"
                    />
                  </Field>
                  <Field label={t("v2TaskFollowUpNoteLabel")}>
                    <input
                      type="text"
                      value={taskNote}
                      onChange={(e) => setTaskNote(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                    />
                  </Field>
                  <div className="flex flex-wrap justify-end gap-2">
                    {editingTask.status !== "completed" && (
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={busy}
                        onClick={() => void handleExecuteInstallTask(editingTask.task_id)}
                      >
                        <span>{t("v2RunInstallTaskBtn")}</span>
                      </Button>
                    )}
                    <Button size="sm" disabled={busy} onClick={() => void handleSaveTaskUpdate()}>
                      <span>{t("v2SaveTaskDocBtn")}</span>
                    </Button>
                  </div>
                  {editingTask.progress_logs.length > 0 && (
                    <div className="max-h-36 space-y-1 overflow-auto rounded-lg border border-ink-200 bg-ink-50 p-2.5 font-mono text-[11px] text-ink-700">
                      {editingTask.progress_logs.map((lg, i) => (
                        <div key={`${editingTask.task_id}-log-${i}`}>{lg}</div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}

      {/* Sub-tab 3: 7,917 Skills / MCP / Plugins Catalog */}
      {subTab === "skills" && (
        <div className="space-y-4">
          <SkillsView projectDir={projectDir} refreshToken={refreshToken} activeWorkspace={activeWorkspace} />
          <Panel>
          <PanelHeader
            title={t("v2SkillCatalogTitle")}
            desc={t("v2SkillCatalogDesc", { total: skillTotal })}
            action={
              <div className="flex flex-wrap items-center gap-2">
                <select
                  data-testid="skill-domain-filter"
                  value={skillDomainFilter}
                  onChange={(e) => setSkillDomainFilter(e.target.value)}
                  className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                >
                  <option value="all">{t("officialCatDomainAll")}</option>
                  <option value="ai-agents">{t("officialCatDomainAiAgents")}</option>
                  <option value="web-content">{t("officialCatDomainWebContent")}</option>
                  <option value="app-backend">{t("officialCatDomainAppBackend")}</option>
                  <option value="data-bi">{t("officialCatDomainDataBi")}</option>
                  <option value="automation-ops">{t("officialCatDomainAutomationOps")}</option>
                  <option value="collab-office">{t("officialCatDomainCollabOffice")}</option>
                  <option value="client-apps">{t("officialCatDomainClientApps")}</option>
                  <option value="hardware-iot">{t("officialCatDomainHardwareIot")}</option>
                </select>
                <select
                  data-testid="skill-kind-filter"
                  value={skillKindFilter}
                  onChange={(e) => setSkillKindFilter(e.target.value)}
                  className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                >
                  <option value="all">{t("officialSkillKindAll")}</option>
                  <option value="skill_md">{t("officialSkillKindMd")}</option>
                  <option value="mcp_stdio">{t("officialSkillKindMcpStdio")}</option>
                  <option value="mcp_http">{t("officialSkillKindMcpHttp")}</option>
                  <option value="agent_plugin">{t("officialSkillKindPlugin")}</option>
                </select>
                <select
                  value={mountAgent}
                  onChange={(e) => setMountAgent(e.target.value)}
                  className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                >
                  <option value="claude-code">Claude Code</option>
                  <option value="codex">Codex CLI</option>
                  <option value="gemini-cli">Gemini CLI</option>
                  <option value="cursor">Cursor</option>
                </select>
                <input
                  type="text"
                  value={skillQuery}
                  onChange={(e) => setSkillQuery(e.target.value)}
                  placeholder={t("v2SearchPlaceholder")}
                  className="rounded-lg border border-ink-200 px-2.5 py-1 text-xs"
                />
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => void loadSkills(skillQuery, skillDomainFilter, skillKindFilter)}
                >
                  <Search className="h-3.5 w-3.5" />
                </Button>
              </div>
            }
          />
          {skillItems.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-ink-500">
              {t("officialCatEmptyOfflineHint")}
            </div>
          ) : (
            <div className="grid gap-2.5 px-4 py-4 md:grid-cols-2">
              {skillItems.map((sk) => (
                <div
                  key={sk.id}
                  className="flex flex-col justify-between rounded-xl border border-ink-200 p-3 text-xs space-y-2"
                >
                  <div className="space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-ink-900">{sk.name}</span>
                      <Badge tone="good">{sk.kind}</Badge>
                    </div>
                    <div className="text-[11px] text-ink-500">
                      {`${sk.publisher} · ${sk.category_name}`}
                    </div>
                    <p className="line-clamp-2 text-[11px] text-ink-600">{sk.description}</p>
                  </div>
                  <div className="flex items-center justify-between gap-2 pt-1">
                    <span className="truncate font-mono text-[10px] text-ink-400">
                      {sk.content_sha256
                        ? `${sk.install_cmd} · sha256:${sk.content_sha256.slice(0, 12)}`
                        : sk.install_cmd}
                    </span>
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={busy}
                      onClick={() => void handleVerifyMountSkill(sk.id)}
                    >
                      <ShieldCheck className="h-3.5 w-3.5" />
                      <span>{t("v2VerifyAndMountBtn")}</span>
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Panel>
        </div>
      )}

      {/* Sub-tab 4: Paid Project Templates (Code + Selectable Docs & Task-Board Configs) */}
      {subTab === "projectTemplates" && (
        <>
          {isPersonalFadeWorkspace && (
            <div
              data-testid="fade-b03-personal-no-private-tpl"
              className="rounded-xl border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs font-medium text-amber-950"
            >
              {t("fadeTplPersonalNoPrivateNotice")}
            </div>
          )}
          {!isPersonalFadeWorkspace && activeWorkspace && (
            <Panel>
              <PanelHeader
                title={t("orgTplSubmitTitle")}
                desc={t("orgTplSizeLimitHint")}
                action={<Badge tone="warn">{t("tplScopeThisOrgBadge")}</Badge>}
              />
              <div data-testid="templates-org-submit-panel" className="space-y-3 px-4 py-3 text-xs">
                {orgSubmitTargetTemplateId && (
                  <div
                    data-testid="templates-org-submit-target-banner"
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-amber-950"
                  >
                    <span>
                      {t("tplOrgSubmitTargetBanner", { id: orgSubmitTargetTemplateId })}
                    </span>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => setOrgSubmitTargetTemplateId(null)}
                    >
                      <X className="h-3.5 w-3.5" />
                      <span>{t("tplOrgSubmitSwitchNewBtn")}</span>
                    </Button>
                  </div>
                )}
                <div className="grid gap-3 md:grid-cols-4">
                  <Field label={t("backupPlanNameLabel")}>
                    <input
                      type="text"
                      value={orgSubmitName}
                      onChange={(e) => setOrgSubmitName(e.target.value)}
                      placeholder="org-starter-template"
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                    />
                  </Field>
                  <Field label={t("templatesPrimaryFilterLabel")}>
                    <select
                      value={orgSubmitKind}
                      onChange={(e) => setOrgSubmitKind(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                    >
                      <option value="app_template">app_template</option>
                      <option value="dev_template">dev_template</option>
                      <option value="skill">skill</option>
                      <option value="mcp">mcp</option>
                      <option value="plugin">plugin</option>
                    </select>
                  </Field>
                  <Field label="Version">
                    <input
                      type="text"
                      value={orgSubmitVersion}
                      onChange={(e) => setOrgSubmitVersion(e.target.value)}
                      placeholder="1.0.0"
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                  <Field label={t("orgTplVisibilityLabel")}>
                    <select
                      value={orgSubmitVisibility}
                      onChange={(e) =>
                        setOrgSubmitVisibility(
                          e.target.value as "all_members" | "departments" | "members"
                        )
                      }
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                    >
                      <option value="all_members">{t("orgTplVisibilityAll")}</option>
                      <option value="departments">{t("orgTplVisibilityDepts")}</option>
                      <option value="members">{t("orgTplVisibilityMembers")}</option>
                    </select>
                  </Field>
                </div>

                {orgSubmitVisibility === "departments" && (
                  <Field label={t("orgTplVisibilityDepts")}>
                    <input
                      type="text"
                      value={orgSubmitDeptIds}
                      onChange={(e) => setOrgSubmitDeptIds(e.target.value)}
                      placeholder="dept-eng, dept-ops"
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                )}

                {orgSubmitVisibility === "members" && (
                  <Field label={t("orgTplVisibilityMembers")}>
                    <input
                      type="text"
                      value={orgSubmitMemberIds}
                      onChange={(e) => setOrgSubmitMemberIds(e.target.value)}
                      placeholder="member-01, member-02"
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                )}

                <div className="grid gap-3 md:grid-cols-2">
                  <Field label={t("orgTplArchivePathLabel")}>
                    <div className="flex gap-1.5">
                      <input
                        type="text"
                        value={orgSubmitArchivePath}
                        onChange={(e) => setOrgSubmitArchivePath(e.target.value)}
                        placeholder="/path/to/template.tplpkg"
                        className="flex-1 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                      />
                      <Button size="sm" variant="secondary" onClick={() => void handleBrowseOrgTemplateArchive()}>
                        <FolderOpen className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </Field>
                  <Field label={t("safetyTplDescriptionLabel")}>
                    <input
                      type="text"
                      value={orgSubmitSummary}
                      onChange={(e) => setOrgSubmitSummary(e.target.value)}
                      placeholder="summary"
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                    />
                  </Field>
                </div>

                {orgSubmitError && (
                  <div className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-rose-800">
                    {orgSubmitError}
                  </div>
                )}
                {orgSubmitNotice && (
                  <div className="rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-1.5 text-emerald-800">
                    {orgSubmitNotice}
                  </div>
                )}

                <div className="flex justify-end">
                  <Button
                    size="sm"
                    data-testid="templates-org-submit-btn"
                    disabled={orgSubmitBusy}
                    onClick={() => void handleSubmitOrgTemplate()}
                  >
                    <Upload className="h-3.5 w-3.5" />
                    <span>{t("orgTplSubmitBtn")}</span>
                  </Button>
                </div>
              </div>
            </Panel>
          )}
          <Panel>
            <PanelHeader
              title={t("v2ProjectTplTitle")}
              desc={t("v2ProjectTplDesc")}
              action={<Badge tone="warn">{t("v2PaidFeatureBadge")}</Badge>}
            />
            <div className="grid gap-3 px-4 py-4 md:grid-cols-3">
              <Field label={t("v2SourceProjectDirLabel")}>
                <input
                  type="text"
                  value={exportSourceDir}
                  onChange={(e) => setExportSourceDir(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("v2TemplateNameLabel")}>
                <input
                  type="text"
                  value={tplName}
                  onChange={(e) => setTplName(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                />
              </Field>
              <Field label={t("v2TemplateVersionLabel")}>
                <input
                  type="text"
                  value={tplVersion}
                  onChange={(e) => setTplVersion(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>

              <div className="md:col-span-3 flex flex-wrap gap-4 pt-1 text-xs text-ink-800">
                <label className="inline-flex items-center gap-2 font-medium">
                  <input
                    type="checkbox"
                    checked={includeDocs}
                    onChange={(e) => setIncludeDocs(e.target.checked)}
                  />
                  <span>{t("v2IncludeDocsToggleLabel")}</span>
                </label>
                <label className="inline-flex items-center gap-2 font-medium">
                  <input
                    type="checkbox"
                    checked={includeTasks}
                    onChange={(e) => setIncludeTasks(e.target.checked)}
                  />
                  <span>{t("v2IncludeTasksToggleLabel")}</span>
                </label>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-100 px-4 py-3">
              <span className="font-mono text-[11px] text-ink-500">
                {lastExportPath || t("v2ProjectTplHint")}
              </span>
              <Button
                size="sm"
                data-testid="fade-export-private-tpl-btn"
                disabled={busy || isPersonalFadeWorkspace}
                onClick={() => void handleExportProjectTemplate()}
              >
                <Package className="h-3.5 w-3.5" />
                <span>{t("v2ExportProjectTplBtn")}</span>
              </Button>
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title={t("v2RestoreProjectTplTitle")}
              desc={t("v2RestoreProjectTplDesc")}
            />
            <div className="grid gap-3 px-4 py-4 md:grid-cols-3">
              <Field label={t("v2TplArchivePathLabel")}>
                <input
                  type="text"
                  value={restoreArchivePath}
                  onChange={(e) => setRestoreArchivePath(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("v2RestoreDestDirLabel")}>
                <input
                  type="text"
                  value={restoreDestDir}
                  onChange={(e) => setRestoreDestDir(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("v2RestoreNewNameLabel")}>
                <input
                  type="text"
                  value={restoreProjName}
                  onChange={(e) => setRestoreProjName(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                />
              </Field>
            </div>
            <div className="flex justify-end border-t border-ink-100 px-4 py-3">
              <Button
                size="sm"
                variant="secondary"
                disabled={busy}
                onClick={() => void handleRestoreProjectTemplate()}
              >
                <span>{t("v2RestoreProjectTplBtn")}</span>
              </Button>
            </div>
          </Panel>

          <TemplateDemoPanel
            controller={demoController}
            templates={officialTemplates}
            onPromoted={(dir) => {
              onProjectsChanged();
              if (canOpenPersonalProject) onSelectProjectDir(dir);
            }}
          />

          <Panel>
            <PanelHeader
              title={t("v2ProjectTplMarketSectionTitle")}
              desc={t("v2ProjectTplMarketSectionDesc")}
              action={
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="templates-import-local-btn"
                    onClick={onOpenWizard}
                  >
                    <FolderPlus className="h-3.5 w-3.5" />
                    <span>{t("templatesImportLocalInWizardBtn")}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="templates-import-git-btn"
                    onClick={() => setSubTab("oss")}
                  >
                    <GitBranch className="h-3.5 w-3.5" />
                    <span>{t("templatesImportGitInWizardBtn")}</span>
                  </Button>
                </div>
              }
            />
            <div className="space-y-3 px-4 py-4">
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  data-testid="tpl-l1-filter-all"
                  onClick={() => {
                    setSelectedPrimaryCat("all");
                    setSelectedSubCat("all");
                  }}
                  className={`rounded-full px-3 py-1 text-xs font-medium transition ${
                    selectedPrimaryCat === "all"
                      ? "bg-ink-900 text-white"
                      : "bg-ink-100 text-ink-700 hover:bg-ink-200"
                  }`}
                >
                  {t("templatesSubCategoryAll")}
                </button>
                {TEMPLATE_CATEGORY_TAXONOMY.map((grp) => (
                  <button
                    key={grp.id}
                    type="button"
                    data-testid={`tpl-l1-filter-${grp.id}`}
                    onClick={() => {
                      setSelectedPrimaryCat(grp.id);
                      setSelectedSubCat("all");
                    }}
                    className={`rounded-full px-3 py-1 text-xs font-medium transition ${
                      selectedPrimaryCat === grp.id
                        ? "bg-ink-900 text-white"
                        : "bg-ink-100 text-ink-700 hover:bg-ink-200"
                    }`}
                  >
                    {t(grp.labelKey)}
                  </button>
                ))}
              </div>

              {selectedPrimaryCat !== "all" && (
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {(getPrimaryCategoryGroup(selectedPrimaryCat)?.subcategories ?? []).map((sub) => (
                    <button
                      key={sub.id}
                      type="button"
                      data-testid={`tpl-l2-filter-${sub.id}`}
                      onClick={() => setSelectedSubCat(sub.id)}
                      className={`rounded-lg border px-2.5 py-1 text-[11px] transition ${
                        selectedSubCat === sub.id
                          ? "border-accent bg-accent-soft font-semibold text-ink-900"
                          : "border-ink-200 bg-white text-ink-600 hover:bg-ink-50"
                      }`}
                    >
                      {t(sub.labelKey)}
                    </button>
                  ))}
                </div>
              )}

              {officialTemplates.length > 0 && (
                <div className="grid gap-3 pt-2 md:grid-cols-2 lg:grid-cols-3">
                  {officialTemplates
                    .filter((item) => {
                      const cat = resolveCategoryLabelKeys(item.primary_category, item.category);
                      if (selectedPrimaryCat !== "all" && cat.primaryId !== selectedPrimaryCat) {
                        return false;
                      }
                      if (selectedSubCat !== "all" && cat.subId !== selectedSubCat) {
                        return false;
                      }
                      return true;
                    })
                    .map((item) => {
                      const cat = resolveCategoryLabelKeys(item.primary_category, item.category);
                      return (
                        <div
                          key={item.template_id}
                          className="flex flex-col justify-between rounded-xl border border-ink-200 bg-white p-3.5 text-xs shadow-xs"
                        >
                          <div className="space-y-1.5">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-semibold text-ink-900">{item.name}</span>
                              <div className="flex items-center gap-1">
                                <Badge tone="good">{t("tplScopeOfficialBadge")}</Badge>
                                <Badge tone="neutral">{item.version}</Badge>
                              </div>
                            </div>
                            <p className="text-[11px] text-ink-600">{item.description}</p>
                          </div>
                          <div className="mt-3 space-y-2 pt-2 border-t border-ink-100">
                            {isDemoTemplate(item) && (
                              <Button
                                size="sm"
                                variant="secondary"
                                className="w-full"
                                data-testid={`run-demo-${item.template_id}`}
                                disabled={demoController.runningTemplateId !== null}
                                onClick={() => void demoController.run(item.template_id)}
                              >
                                <Play className="h-3.5 w-3.5" />
                                <span>
                                  {t(
                                    demoController.runningTemplateId === item.template_id
                                      ? "templatesRunDemoRunning"
                                      : "templatesRunDemoBtn",
                                  )}
                                </span>
                              </Button>
                            )}
                            <Button
                              size="sm"
                              className="w-full"
                              data-testid={`use-template-wizard-${item.template_id}`}
                              onClick={() => {
                                if (onUseTemplateInWizard) {
                                  onUseTemplateInWizard({
                                    mode: "official",
                                    profile: item.profile,
                                    primaryCategory: item.primary_category ?? cat.primaryId,
                                    category: item.category ?? cat.subId,
                                    officialTemplateId: item.template_id,
                                  });
                                } else {
                                  onOpenWizard();
                                }
                              }}
                            >
                              <FolderPlus className="h-3.5 w-3.5" />
                              <span>{t("templatesUseInWizardBtn")}</span>
                            </Button>
                          </div>
                        </div>
                      );
                    })}
                </div>
              )}

              {cloudTemplates.length > 0 && (
                <div className="space-y-2 pt-2">
                  {cloudPageMeta.total_visible !== null && (
                    <div className="flex items-center justify-between text-[11px] text-ink-500">
                      <span>
                        {t("tplCloudVisibleCount", { count: cloudPageMeta.total_visible })}
                      </span>
                      {cloudPageMeta.has_more && cloudPageMeta.next_cursor && (
                        <Badge tone="neutral">{t("tplCloudMoreAvailableBadge")}</Badge>
                      )}
                    </div>
                  )}
                  <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
                  {cloudTemplates
                    .filter((tpl) => {
                      const cat = resolveCategoryLabelKeys(tpl.primary_category, tpl.category);
                      if (selectedPrimaryCat !== "all" && cat.primaryId !== selectedPrimaryCat) {
                        return false;
                      }
                      if (selectedSubCat !== "all" && cat.subId !== selectedSubCat) {
                        return false;
                      }
                      const kw = unifiedQuery.trim().toLowerCase();
                      if (
                        kw &&
                        !tpl.name.toLowerCase().includes(kw) &&
                        !tpl.slug.toLowerCase().includes(kw) &&
                        !tpl.description.toLowerCase().includes(kw)
                      ) {
                        return false;
                      }
                      return true;
                    })
                    .map((tpl) => {
                      const cat = resolveCategoryLabelKeys(tpl.primary_category, tpl.category);
                      return (
                        <div
                          key={tpl.id}
                          className="flex flex-col justify-between rounded-xl border border-sky-200 bg-sky-50/40 p-3.5 text-xs"
                        >
                          <div className="space-y-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-semibold text-ink-900">{tpl.name}</span>
                              <div className="flex items-center gap-1">
                                <Badge tone={tpl.is_official ? "good" : "accent"}>
                                  {tpl.is_official
                                    ? t("tplSrcOfficialCurated")
                                    : t("tplSrcCommunity")}
                                </Badge>
                                <Badge tone="good">{tpl.latest_version}</Badge>
                              </div>
                            </div>
                            <p className="text-[11px] text-ink-600">{tpl.description}</p>
                          </div>
                          <div className="mt-3 pt-2 border-t border-sky-100">
                            <Button
                              size="sm"
                              className="w-full"
                              data-testid={`use-cloud-template-wizard-${tpl.id}`}
                              onClick={() => {
                                if (onUseTemplateInWizard) {
                                  onUseTemplateInWizard({
                                    mode: "cloud",
                                    profile: tpl.profile,
                                    primaryCategory: tpl.primary_category ?? cat.primaryId,
                                    category: tpl.category ?? cat.subId,
                                    cloudTemplateId: tpl.id,
                                    cloudTemplateItem: tpl,
                                  });
                                } else {
                                  onOpenWizard();
                                }
                              }}
                            >
                              <FolderPlus className="h-3.5 w-3.5" />
                              <span>{t("templatesUseInWizardBtn")}</span>
                            </Button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          </Panel>

          {hasProjectDir ? (
            <WorkspaceSafetyTab
              sections={["templates"]}
              projectDir={projectDir}
              refreshToken={refreshToken}
              profileInfo={profileInfo}
              onSelectProjectDir={onSelectProjectDir}
              onProjectsChanged={onProjectsChanged}
            />
          ) : (
            <TipBanner id="templates-project-hint">{t("templatesProjectHint")}</TipBanner>
          )}
        </>
      )}

      {/* Sub-tab 5: 18 Official Industry Solutions & 1-Click Suite Installer */}
      {subTab === "industrySolutions" && (
        <Panel data-testid="industry-solutions-panel">
          <PanelHeader
            title={t("industrySolutionsTitle")}
            desc={t("industrySolutionsSubtitle")}
            action={
              <div className="flex flex-wrap items-center gap-2">
                <select
                  data-testid="industry-solutions-filter"
                  value={industryFilter}
                  onChange={(e) => setIndustryFilter(e.target.value)}
                  className="rounded-lg border border-ink-200 bg-white px-2.5 py-1 text-xs"
                >
                  <option value="all">{t("industryKeyAll")}</option>
                  {INDUSTRY_OPTIONS.map((ind) => (
                    <option key={ind.key} value={ind.key}>
                      {t(ind.labelKey)}
                    </option>
                  ))}
                </select>
                <input
                  type="text"
                  data-testid="industry-solutions-search"
                  value={industrySearch}
                  onChange={(e) => setIndustrySearch(e.target.value)}
                  placeholder={t("v2SearchPlaceholder")}
                  className="rounded-lg border border-ink-200 px-2.5 py-1 text-xs"
                />
              </div>
            }
          />
          {filteredIndustrySolutions.length === 0 ? (
            <div
              data-testid="industry-solutions-empty"
              className="px-4 py-8 text-center text-xs text-ink-500"
            >
              {t("industrySolutionsEmpty")}
            </div>
          ) : (
            <div className="grid gap-3 px-4 py-4 md:grid-cols-2 lg:grid-cols-3">
              {filteredIndustrySolutions.map((sol) => {
                const indMeta = INDUSTRY_OPTIONS.find((i) => i.key === sol.industry_key);
                return (
                  <div
                    key={sol.solution_id}
                    data-testid={`industry-solution-card-${sol.solution_id}`}
                    className="flex flex-col justify-between gap-3 rounded-xl border border-ink-200 bg-white p-3.5 text-xs"
                  >
                    <div className="space-y-2">
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <div className="font-semibold text-ink-900">{sol.name}</div>
                          <div className="font-mono text-[10px] text-emerald-700">
                            {indMeta ? t(indMeta.labelKey) : sol.industry_key}
                          </div>
                        </div>
                        <div className="flex items-center gap-1">
                          <Badge tone="good">{t("tplScopeOfficialBadge")}</Badge>
                          <Badge tone="neutral">{`v${sol.version}`}</Badge>
                        </div>
                      </div>
                      <p className="line-clamp-2 text-[11px] text-ink-600">{sol.summary}</p>
                      <div className="flex flex-wrap gap-1.5">
                        <Badge tone="accent">
                          {t("industrySolutionsOssCount", {
                            count: sol.oss_project_ids.length,
                          })}
                        </Badge>
                        <Badge tone="good">
                          {t("industrySolutionsSkillCount", {
                            count: sol.skill_ids.length,
                          })}
                        </Badge>
                        {sol.sample_workflow_json && (
                          <Badge tone="neutral">
                            <span className="inline-flex items-center gap-1">
                              <Workflow className="h-3 w-3" />
                              {t("industrySolutionsWorkflowIncluded")}
                            </span>
                          </Badge>
                        )}
                      </div>
                      <div className="space-y-1 font-mono text-[10px] text-ink-500">
                        <div className="truncate">
                          {`OSS: ${sol.oss_project_ids.join(", ") || "-"}`}
                        </div>
                        <div className="truncate">
                          {`Skills: ${sol.skill_ids.join(", ") || "-"}`}
                        </div>
                      </div>
                    </div>

                    <Button
                      size="sm"
                      data-testid={`industry-solution-install-btn-${sol.solution_id}`}
                      disabled={busy}
                      onClick={() => openIndustryInstallModal(sol)}
                    >
                      <Layers className="h-3.5 w-3.5" />
                      <span>{t("industrySolutionsOneClickInstallBtn")}</span>
                    </Button>
                  </div>
                );
              })}
            </div>
          )}
        </Panel>
      )}

      {/* 1-Click Industry Solution Suite Install Modal */}
      {installModalSol && (
        <div
          data-testid="industry-solution-install-modal"
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-ink-950/55 p-4 backdrop-blur-[1px]"
        >
          <div className="w-full max-w-lg space-y-4 rounded-2xl border border-ink-200 bg-white p-5 text-xs shadow-2xl">
            <div className="flex items-start justify-between gap-2">
              <div className="space-y-0.5">
                <h3 className="text-sm font-bold text-ink-900">
                  {t("industrySolutionsModalTitle", { name: installModalSol.name })}
                </h3>
                <p className="text-[11px] text-ink-600">{t("industrySolutionsModalDesc")}</p>
              </div>
              <button
                type="button"
                aria-label={t("close")}
                onClick={() => setInstallModalSol(null)}
                className="rounded-lg p-1 text-ink-400 hover:bg-ink-100 hover:text-ink-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-3">
              <Field label={t("industrySolutionsModalHostLabel")}>
                <div className="flex items-center gap-2">
                  <Server className="h-4 w-4 shrink-0 text-ink-500" />
                  <select
                    data-testid="industry-solution-modal-host-select"
                    value={installTargetHost}
                    onChange={(e) => {
                      setInstallTargetHost(e.target.value);
                      setInstallRemoteConfirmed(false);
                    }}
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                  >
                    <option value="local">local</option>
                    {remoteServers.map((s) => (
                      <option key={s.server_id} value={s.server_id}>
                        {s.name} ({s.server_id})
                      </option>
                    ))}
                  </select>
                </div>
              </Field>

              <Field label={t("industrySolutionsModalAgentsLabel")}>
                <div className="flex flex-wrap gap-2">
                  {agentOptionsList.map((ag) => (
                    <label
                      key={ag.id}
                      className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-ink-200 bg-ink-50 px-2.5 py-1.5"
                    >
                      <input
                        type="checkbox"
                        checked={installTargetAgents.includes(ag.id)}
                        onChange={() => toggleInstallAgent(ag.id)}
                      />
                      <span>{ag.name}</span>
                    </label>
                  ))}
                </div>
              </Field>

              {installModalSol.sample_workflow_json && (
                <label className="flex cursor-pointer items-center gap-2 rounded-xl border border-ink-200 bg-ink-50 px-3 py-2">
                  <input
                    type="checkbox"
                    data-testid="industry-solution-modal-workflow-checkbox"
                    checked={installSampleWorkflow}
                    onChange={(e) => setInstallSampleWorkflow(e.target.checked)}
                  />
                  <span className="font-medium text-ink-900">
                    {t("industrySolutionsModalWorkflowLabel")}
                  </span>
                </label>
              )}

              {installTargetHost !== "local" && (
                <div
                  data-testid="industry-solution-remote-confirm-box"
                  className="space-y-2 rounded-xl border border-amber-300 bg-amber-50 p-3 text-amber-950"
                >
                  <div className="font-semibold">
                    {t("industrySolutionsModalRemoteConfirmTitle")}
                  </div>
                  <p className="text-[11px]">
                    {t("industrySolutionsModalRemoteConfirmDesc", {
                      host: installTargetHost,
                      name: installModalSol.name,
                    })}
                  </p>
                  <label className="flex cursor-pointer items-center gap-2 font-medium">
                    <input
                      type="checkbox"
                      data-testid="industry-solution-remote-confirm-checkbox"
                      checked={installRemoteConfirmed}
                      onChange={(e) => setInstallRemoteConfirmed(e.target.checked)}
                    />
                    <span>{t("confirmActionBtn")}</span>
                  </label>
                </div>
              )}
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setInstallModalSol(null)}
              >
                <span>{t("cancelBtn")}</span>
              </Button>
              <Button
                size="sm"
                data-testid="industry-solution-modal-confirm-btn"
                disabled={
                  busy || (installTargetHost !== "local" && !installRemoteConfirmed)
                }
                onClick={() => void handleConfirmInstallIndustrySolution()}
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                <span>{t("industrySolutionsModalConfirmBtn")}</span>
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
