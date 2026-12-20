import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  KeyRound,
  Play,
  Plus,
  RefreshCw,
  Rocket,
  Save,
  ShieldCheck,
  Square,
  Trash2,
  Workflow,
  X,
} from "lucide-react";
import ConfirmL3Modal from "../components/ConfirmL3Modal";
import WorkflowCanvas, {
  WORKFLOW_NODE_PALETTE_GROUPS,
  defaultConfigForKind,
  extractTriggersFromNodes,
  getNodeMeta,
  hasWorkflowCycle,
  type WorkflowDefinitionDto,
  type WorkflowNodeDto,
  type WorkflowNodeKind,
  type WorkflowNodeRunLogDto,
  type WorkflowRunRecordDto,
} from "../components/WorkflowCanvas";
import {
  fetchFadeApps,
  type FadeApplicationDto,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { useI18n } from "../i18n";
import { dispatch, hasUiBridge, isTauriRuntime } from "../services/bridge";
import { Badge, Button, EmptyHint, Field, Panel, PanelHeader } from "../shell/primitives";
import { formatHumanErrorText } from "../utils/errorHumanizer";

type TypedFadeApp = FadeApplicationDto & {
  app_type?: string;
  bound_container_id?: string | null;
  workflow_node_capable?: boolean;
  workflow_node_descriptor?: {
    app_id: string;
    app_type: string;
    invocation_kind: string;
  } | null;
};

interface ServerOptionItem {
  server_id: string;
  name: string;
  host: string;
  status: string;
}

interface DataConnectionItem {
  app_id: string;
  name?: string;
  platform_id?: string;
  transport_kind?: string;
}

interface AgentAdapterOption {
  agent_id?: string;
  id?: string;
  display_name?: string;
  name?: string;
}

export interface ByoModelProviderConfigDto {
  config_id: string;
  name: string;
  provider_kind: string;
  base_url: string;
  model: string;
  api_key_configured: boolean;
  credential_ref?: string | null;
}

interface WorkflowRunnerDeployResultDto {
  ok?: boolean;
  runner_id?: string;
  target_host_id?: string;
  target_host?: string;
  endpoint_url?: string;
  endpoint?: string;
  container_id?: string | null;
  status?: string;
  healthy?: boolean;
  auth_configured?: boolean;
}

interface AvailableSkillChoice {
  id: string;
  label: string;
  source?: string;
}

interface Props {
  activeWorkspace: FadeWorkspaceDto;
  refreshToken: number;
  focusId?: string | null;
}

function notifyVaultIfRequired(code?: string | null) {
  if (
    (code === "VAULT_LOCKED" || code === "KEYRING_UNAVAILABLE") &&
    typeof window !== "undefined"
  ) {
    window.dispatchEvent(new CustomEvent("wpmmcc:vault-action-required", { detail: { code } }));
  }
}

async function dispatchWorkflowCmd(
  command: string,
  params?: Record<string, unknown>
) {
  return dispatch(null, {
    command,
    ...(params ? { params } : {}),
  } as unknown as Parameters<typeof dispatch>[1]);
}

function createDraftWorkflow(
  workspaceId: string,
  defaultLabel: string,
  existingCount: number
): WorkflowDefinitionDto {
  const suffix = Date.now().toString(36);
  const now = new Date().toISOString();
  const triggerId = `n_trigger_${suffix}`;
  return {
    schema_version: 1,
    workflow_id: `wf_${suffix}`,
    workspace_id: workspaceId,
    name: `workflow-${existingCount + 1}`,
    description: "",
    nodes: [
      {
        node_id: triggerId,
        kind: "trigger_manual",
        label: defaultLabel,
        position_x: 80,
        position_y: 140,
        config: defaultConfigForKind("trigger_manual"),
        timeout_secs: 30,
        retry_count: 0,
      },
    ],
    edges: [],
    triggers: [
      {
        trigger_id: `trg_${triggerId}`,
        kind: "trigger_manual",
        enabled: true,
        cron_expr: null,
        webhook_path: null,
        config: defaultConfigForKind("trigger_manual"),
      },
    ],
    target_execution_host: "local",
    created_at: now,
    updated_at: now,
  };
}

type ExtendedWorkflowDefinitionDto = WorkflowDefinitionDto & {
  revision_id?: string | null;
  published_revision_id?: string | null;
  definition_sha256?: string | null;
};

type ExtendedWorkflowRunRecordDto = WorkflowRunRecordDto & {
  revision_id?: string | null;
  definition_sha256?: string | null;
  cancel_state?: string | null;
  already_terminal?: boolean;
  cancelled?: boolean;
};

function serializeWorkflowComparable(wf: WorkflowDefinitionDto | null): string {
  if (!wf) return "";
  return JSON.stringify({
    workflow_id: wf.workflow_id,
    name: wf.name,
    description: wf.description,
    nodes: wf.nodes,
    edges: wf.edges,
    target_execution_host: wf.target_execution_host,
  });
}

function unwrapWorkflowDefinition(data: unknown): ExtendedWorkflowDefinitionDto | null {
  if (!data || typeof data !== "object") return null;
  const rec = data as Record<string, unknown>;
  const candidate = (rec.workflow ?? rec.definition ?? rec) as ExtendedWorkflowDefinitionDto;
  if (candidate && typeof candidate.workflow_id === "string" && Array.isArray(candidate.nodes)) {
    return {
      ...candidate,
      revision_id:
        (typeof rec.revision_id === "string" ? rec.revision_id : null) ??
        candidate.revision_id ??
        candidate.published_revision_id ??
        null,
      definition_sha256:
        (typeof rec.definition_sha256 === "string" ? rec.definition_sha256 : null) ??
        candidate.definition_sha256 ??
        null,
    };
  }
  return null;
}

function unwrapWorkflowRun(data: unknown): ExtendedWorkflowRunRecordDto | null {
  if (!data || typeof data !== "object") return null;
  const rec = data as Record<string, unknown>;
  const candidate = (rec.run ?? rec) as ExtendedWorkflowRunRecordDto;
  if (candidate && typeof candidate.run_id === "string") {
    return {
      ...candidate,
      status:
        (typeof rec.status === "string" && rec.status ? rec.status : candidate.status) || "queued",
      node_logs: Array.isArray(candidate.node_logs) ? candidate.node_logs : [],
      revision_id:
        (typeof rec.revision_id === "string" ? rec.revision_id : null) ??
        candidate.revision_id ??
        null,
      definition_sha256:
        (typeof rec.definition_sha256 === "string" ? rec.definition_sha256 : null) ??
        candidate.definition_sha256 ??
        null,
      cancel_state:
        typeof rec.cancel_state === "string" ? rec.cancel_state : candidate.cancel_state ?? null,
      already_terminal:
        typeof rec.already_terminal === "boolean"
          ? rec.already_terminal
          : candidate.already_terminal,
      cancelled: typeof rec.cancelled === "boolean" ? rec.cancelled : candidate.cancelled,
    };
  }
  return null;
}

function isActivePollStatus(status: string): boolean {
  return (
    status === "queued" ||
    status === "running" ||
    status === "cancelling" ||
    status === "cancel_pending_reconcile"
  );
}

function formatJsonSafe(val: unknown): string {
  if (val === undefined || val === null) return "{}";
  if (typeof val === "string") return val;
  try {
    return JSON.stringify(val, null, 2);
  } catch {
    return String(val);
  }
}

export default function WorkflowsView({ activeWorkspace, refreshToken, focusId = null }: Props) {
  const { t, lang } = useI18n();
  const [workflows, setWorkflows] = useState<ExtendedWorkflowDefinitionDto[]>([]);
  // U11: When workspace has NO saved workflows, draft starts as null (no phantom `workflow-1` or "1 node"!).
  const [draft, setDraft] = useState<ExtendedWorkflowDefinitionDto | null>(null);
  const [pendingFocusId, setPendingFocusId] = useState<string | null>(focusId);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);

  const [apps, setApps] = useState<TypedFadeApp[]>([]);
  const [boundContainerByAppId, setBoundContainerByAppId] = useState<Record<string, string>>({});
  const [dataConnections, setDataConnections] = useState<DataConnectionItem[]>([]);
  const [servers, setServers] = useState<ServerOptionItem[]>([]);
  const [agentOptions, setAgentOptions] = useState<AgentAdapterOption[]>([]);
  const [availableSkills, setAvailableSkills] = useState<AvailableSkillChoice[]>([]);
  const [byoConfigs, setByoConfigs] = useState<ByoModelProviderConfigDto[]>([]);

  const [activeRun, setActiveRun] = useState<ExtendedWorkflowRunRecordDto | null>(null);
  const [runHistory, setRunHistory] = useState<ExtendedWorkflowRunRecordDto[]>([]);
  const [runsHasMore, setRunsHasMore] = useState(false);
  const [runsNextOffset, setRunsNextOffset] = useState<number | null>(null);
  const [loadingMoreRuns, setLoadingMoreRuns] = useState(false);
  const [runUnsavedPromptOpen, setRunUnsavedPromptOpen] = useState(false);

  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [byoModalOpen, setByoModalOpen] = useState(false);
  const [byoEditId, setByoEditId] = useState<string | null>(null);
  const [byoName, setByoName] = useState("");
  const [byoProviderKind, setByoProviderKind] = useState<"openai" | "anthropic">("openai");
  const [byoBaseUrl, setByoBaseUrl] = useState("");
  const [byoModel, setByoModel] = useState("");
  const [byoApiKey, setByoApiKey] = useState("");
  const [byoBusy, setByoBusy] = useState(false);

  const [runnerModalOpen, setRunnerModalOpen] = useState(false);
  const [runnerHostId, setRunnerHostId] = useState("local");
  const [runnerPort, setRunnerPort] = useState("");
  const [runnerName, setRunnerName] = useState("");
  const [runnerRemoteConfirmOpen, setRunnerRemoteConfirmOpen] = useState(false);
  const [runnerBusy, setRunnerBusy] = useState(false);
  const [runnerResult, setRunnerResult] = useState<WorkflowRunnerDeployResultDto | null>(null);

  const [nodeConfigRaw, setNodeConfigRaw] = useState<string>("{}");
  const [nodeSchemaRaw, setNodeSchemaRaw] = useState<string>("{}");
  const workspaceIdRef = useRef(activeWorkspace.workspace_id);
  workspaceIdRef.current = activeWorkspace.workspace_id;
  const savedComparableRef = useRef<Record<string, string>>({});

  const isSavedWorkflow = Boolean(
    draft && workflows.some((w) => w.workflow_id === draft.workflow_id)
  );
  const isDirty = useMemo(() => {
    if (!draft) return false;
    const baseline = savedComparableRef.current[draft.workflow_id];
    if (!baseline) return true;
    return serializeWorkflowComparable(draft) !== baseline;
  }, [draft, workflows]);
  const isDirtyRef = useRef(isDirty);
  isDirtyRef.current = isDirty;

  const activeNodes = draft?.nodes ?? [];
  const activeEdges = draft?.edges ?? [];

  const selectedNode = useMemo(
    () => activeNodes.find((n) => n.node_id === selectedNodeId) ?? null,
    [activeNodes, selectedNodeId]
  );
  const selectedEdge = useMemo(
    () => activeEdges.find((e) => e.edge_id === selectedEdgeId) ?? null,
    [activeEdges, selectedEdgeId]
  );

  useEffect(() => {
    if (!selectedNode) {
      setNodeConfigRaw("{}");
      setNodeSchemaRaw("{}");
      return;
    }
    setNodeConfigRaw(formatJsonSafe(selectedNode.config));
    setNodeSchemaRaw(formatJsonSafe(selectedNode.config?.output_schema ?? {}));
  }, [selectedNode?.node_id]);

  const runLogsByNodeId = useMemo(() => {
    const map: Record<string, WorkflowNodeRunLogDto> = {};
    for (const log of activeRun?.node_logs ?? []) {
      map[log.node_id] = log;
    }
    return map;
  }, [activeRun]);

  const applyRunsPage = useCallback(
    (rawData: Record<string, unknown>, append: boolean) => {
      const rawRuns = Array.isArray(rawData.runs)
        ? (rawData.runs as unknown[])
            .map((r) => unwrapWorkflowRun(r))
            .filter((r): r is ExtendedWorkflowRunRecordDto => r !== null)
        : [];
      setRunHistory((prev) => {
        if (!append) return rawRuns;
        const seen = new Set(prev.map((r) => r.run_id));
        return [...prev, ...rawRuns.filter((r) => !seen.has(r.run_id))];
      });
      setRunsHasMore(rawData.has_more === true);
      setRunsNextOffset(
        typeof rawData.next_offset === "number" ? rawData.next_offset : null
      );
    },
    []
  );

  const loadWorkspaceResources = useCallback(async () => {
    if (!isTauriRuntime() && !hasUiBridge()) {
      return;
    }
    const wsId = activeWorkspace.workspace_id;
    const [wfRes, appSnap, dcRes, srvRes, agRes, byoRes, skRes, orgTplRes] = await Promise.all([
      dispatchWorkflowCmd("workflow_list", { workspace_id: wsId }).catch(() => null),
      fetchFadeApps(wsId).catch(() => null),
      dispatchWorkflowCmd("data_connection_list", { workspace_id: wsId }).catch(() => null),
      dispatchWorkflowCmd("server_list").catch(() => null),
      dispatchWorkflowCmd("agent_scan").catch(() => null),
      dispatchWorkflowCmd("byo_model_config_list", { workspace_id: wsId }).catch(() => null),
      dispatchWorkflowCmd("skill_catalog_search", {
        query: null,
        category_id: null,
        kind: null,
        api_base_url: null,
        force_sync: null,
        page: 1,
        page_size: 50,
      }).catch(() => null),
      dispatchWorkflowCmd("fade_template_catalog_query", {
        workspace_id: wsId,
        resource_kind: null,
        target_platform: null,
        direct_template_id: null,
      }).catch(() => null),
    ]);

    if (workspaceIdRef.current !== wsId) return;

    if (wfRes?.ok && wfRes.data && typeof wfRes.data === "object") {
      const dataObj = wfRes.data as Record<string, unknown>;
      const list = dataObj.workflows as ExtendedWorkflowDefinitionDto[] | undefined;
      if (Array.isArray(list)) {
        const nextSnapMap: Record<string, string> = {};
        for (const w of list) {
          nextSnapMap[w.workflow_id] = serializeWorkflowComparable(w);
        }
        savedComparableRef.current = nextSnapMap;
        setWorkflows(list);
        // F05: Do NOT discard dirty draft on list refresh!
        if (!isDirtyRef.current) {
          if (list.length > 0) {
            setDraft((prev) =>
              prev ? list.find((w) => w.workflow_id === prev.workflow_id) ?? list[0] : list[0]
            );
          } else {
            setDraft(null);
          }
        }
      }
      if (Array.isArray(dataObj.runs)) {
        applyRunsPage(dataObj, false);
      }
    }

    if (appSnap && Array.isArray(appSnap.applications)) {
      setApps(appSnap.applications as TypedFadeApp[]);
      const depMap: Record<string, string> = {};
      if (Array.isArray(appSnap.deployments)) {
        for (const dep of appSnap.deployments) {
          if (dep.app_id && dep.container_id && !depMap[dep.app_id]) {
            depMap[dep.app_id] = dep.container_id;
          }
        }
      }
      setBoundContainerByAppId(depMap);
    }

    if (dcRes?.ok && dcRes.data && typeof dcRes.data === "object") {
      const conns = (dcRes.data as { connections?: DataConnectionItem[] }).connections;
      if (Array.isArray(conns)) {
        setDataConnections(conns);
      }
    }

    if (srvRes?.ok && srvRes.data && typeof srvRes.data === "object") {
      const srvs = (srvRes.data as { servers?: ServerOptionItem[] }).servers;
      if (Array.isArray(srvs)) {
        setServers(srvs);
      }
    }

    if (agRes?.ok && agRes.data) {
      const ads = Array.isArray(agRes.data)
        ? (agRes.data as AgentAdapterOption[])
        : ((agRes.data as { adapters?: AgentAdapterOption[] })?.adapters ?? []);
      if (Array.isArray(ads)) {
        setAgentOptions(
          ads.filter((a) => (a.agent_id ?? a.id) !== "wpmmcc-mock-agent")
        );
      }
    }

    const nextSkills: AvailableSkillChoice[] = [];
    const seenSkillIds = new Set<string>();
    if (skRes?.ok && skRes.data && typeof skRes.data === "object") {
      const items = (
        skRes.data as {
          items?: Array<{
            skill_id?: string;
            id?: string;
            slug?: string;
            name?: string;
            installed?: boolean;
          }>;
        }
      ).items;
      if (Array.isArray(items)) {
        for (const item of items) {
          const sid = (item.skill_id ?? item.slug ?? item.id ?? "").trim();
          if (sid && !seenSkillIds.has(sid)) {
            seenSkillIds.add(sid);
            nextSkills.push({
              id: sid,
              label: item.name ? `${item.name} (${sid})` : sid,
              source: "official",
            });
          }
        }
      }
    }
    if (orgTplRes?.ok && orgTplRes.data && typeof orgTplRes.data === "object") {
      const orgTpls = (
        orgTplRes.data as {
          org_templates?: Array<{
            template_id?: string;
            name?: string;
            resource_kind?: string;
          }>;
        }
      ).org_templates;
      if (Array.isArray(orgTpls)) {
        for (const ot of orgTpls) {
          if (
            ot.template_id &&
            ["skill", "mcp", "plugin"].includes(ot.resource_kind ?? "") &&
            !seenSkillIds.has(ot.template_id)
          ) {
            seenSkillIds.add(ot.template_id);
            nextSkills.push({
              id: ot.template_id,
              label: ot.name ? `[Org] ${ot.name} (${ot.template_id})` : ot.template_id,
              source: "org",
            });
          }
        }
      }
    }
    if (!seenSkillIds.has("wpmmcc-workflow")) {
      nextSkills.push({
        id: "wpmmcc-workflow",
        label: "wpmmcc-workflow",
        source: "builtin",
      });
    }
    setAvailableSkills(nextSkills);

    if (byoRes?.ok && byoRes.data && typeof byoRes.data === "object") {
      const cfgs = (byoRes.data as { configs?: ByoModelProviderConfigDto[] }).configs;
      if (Array.isArray(cfgs)) {
        setByoConfigs(cfgs);
      }
    }
  }, [activeWorkspace.workspace_id, applyRunsPage]);

  useEffect(() => {
    void loadWorkspaceResources();
  }, [loadWorkspaceResources, refreshToken]);

  useEffect(() => {
    if (focusId) {
      setPendingFocusId(focusId);
    }
  }, [focusId]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onFocusObj = (ev: Event) => {
      const detail = (ev as CustomEvent<{ stableId?: string; view?: string }>).detail;
      if (detail?.stableId && (!detail.view || detail.view === "workflows")) {
        setPendingFocusId(detail.stableId);
      }
    };
    window.addEventListener("wpmmcc:focus-workspace-object", onFocusObj);
    return () => window.removeEventListener("wpmmcc:focus-workspace-object", onFocusObj);
  }, []);

  useEffect(() => {
    if (!pendingFocusId || workflows.length === 0) return;
    const matched = workflows.find((w) => w.workflow_id === pendingFocusId);
    if (matched) {
      setDraft(matched);
      setSelectedNodeId(matched.nodes[0]?.node_id ?? null);
      setSelectedEdgeId(null);
      setPendingFocusId(null);
    }
  }, [pendingFocusId, workflows]);

  useEffect(() => {
    if (!activeRun || !isActivePollStatus(activeRun.status)) {
      return;
    }
    const timer = window.setInterval(() => {
      void dispatchWorkflowCmd("workflow_run_status", {
        run_id: activeRun.run_id,
        workspace_id: activeWorkspace.workspace_id,
      }).then((res) => {
        if (res?.ok) {
          const parsed = unwrapWorkflowRun(res.data);
          if (parsed) {
            setActiveRun(parsed);
            setRunHistory((prev) =>
              prev.map((r) => (r.run_id === parsed.run_id ? parsed : r))
            );
          }
        }
      });
    }, 1500);
    return () => window.clearInterval(timer);
  }, [activeRun?.run_id, activeRun?.status, activeWorkspace.workspace_id]);

  const addNodeToCanvas = useCallback(
    (
      kind: WorkflowNodeKind,
      posX?: number,
      posY?: number,
      preset?: { label?: string; config?: Record<string, unknown> }
    ) => {
      const baseDraft =
        draft ??
        createDraftWorkflow(
          activeWorkspace.workspace_id,
          t("wfNodeTriggerManual"),
          workflows.length
        );
      const idx = draft ? baseDraft.nodes.length : 0;
      const nodeId = `n_${kind}_${Date.now().toString(36)}_${idx}`;
      const meta = getNodeMeta(kind);
      const nextNode: WorkflowNodeDto = {
        node_id: nodeId,
        kind,
        label: preset?.label ?? t(meta.labelKey),
        position_x: posX ?? 120 + (idx % 4) * 240,
        position_y: posY ?? 100 + Math.floor(idx / 4) * 140,
        config: { ...defaultConfigForKind(kind), ...(preset?.config ?? {}) },
        timeout_secs: 60,
        retry_count: 0,
      };
      setDraft((prev) => {
        const target =
          prev ??
          {
            ...createDraftWorkflow(
              activeWorkspace.workspace_id,
              t("wfNodeTriggerManual"),
              workflows.length
            ),
            nodes: [],
            triggers: [],
          };
        const nextNodes = [...target.nodes, nextNode];
        return {
          ...target,
          nodes: nextNodes,
          triggers: extractTriggersFromNodes(nextNodes),
        };
      });
      setSelectedNodeId(nodeId);
      setSelectedEdgeId(null);
      setErrorMsg(null);
    },
    [activeWorkspace.workspace_id, draft, t, workflows.length]
  );

  const updateSelectedNode = useCallback(
    (updater: (node: WorkflowNodeDto) => WorkflowNodeDto) => {
      if (!selectedNodeId) return;
      setDraft((prev) => {
        if (!prev) return prev;
        const nextNodes = prev.nodes.map((n) => (n.node_id === selectedNodeId ? updater(n) : n));
        return {
          ...prev,
          nodes: nextNodes,
          triggers: extractTriggersFromNodes(nextNodes),
        };
      });
    },
    [selectedNodeId]
  );

  const updateSelectedNodeConfig = useCallback(
    (patch: Record<string, unknown>) => {
      updateSelectedNode((n) => {
        const nextCfg = { ...(n.config ?? {}), ...patch };
        setNodeConfigRaw(formatJsonSafe(nextCfg));
        return { ...n, config: nextCfg };
      });
    },
    [updateSelectedNode]
  );

  const removeSelectedNode = useCallback(() => {
    if (!selectedNodeId) return;
    setDraft((prev) => {
      if (!prev) return prev;
      const nextNodes = prev.nodes.filter((n) => n.node_id !== selectedNodeId);
      const nextEdges = prev.edges.filter(
        (e) => e.source !== selectedNodeId && e.target !== selectedNodeId
      );
      return {
        ...prev,
        nodes: nextNodes,
        edges: nextEdges,
        triggers: extractTriggersFromNodes(nextNodes),
      };
    });
    setSelectedNodeId(null);
  }, [selectedNodeId]);

  const removeSelectedEdge = useCallback(() => {
    if (!selectedEdgeId) return;
    setDraft((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        edges: prev.edges.filter((e) => e.edge_id !== selectedEdgeId),
      };
    });
    setSelectedEdgeId(null);
  }, [selectedEdgeId]);

  // F05: Validate DAG MUST NEVER claim workflow was saved (`wfSavedOk`)!
  const handleValidateDag = useCallback(() => {
    setErrorMsg(null);
    setNotice(null);
    if (!draft || draft.nodes.length === 0) {
      setErrorMsg(t("wfDagEmptyValidateErr"));
      return false;
    }
    if (hasWorkflowCycle(draft.nodes, draft.edges)) {
      setErrorMsg(t("wfCycleDetectedErr"));
      return false;
    }
    setNotice(t("wfValidatePassUnsaved"));
    return true;
  }, [draft, t]);

  const handleSaveWorkflow = useCallback(async (): Promise<ExtendedWorkflowDefinitionDto | null> => {
    if (!draft) {
      setErrorMsg(t("wfDraftRequiredSaveErr"));
      return null;
    }
    setErrorMsg(null);
    setNotice(null);
    if (hasWorkflowCycle(draft.nodes, draft.edges)) {
      setErrorMsg(t("wfCycleDetectedErr"));
      return null;
    }
    setBusy(true);
    try {
      const payload: WorkflowDefinitionDto = {
        ...draft,
        schema_version: 1,
        workspace_id: activeWorkspace.workspace_id,
        triggers: extractTriggersFromNodes(draft.nodes),
        updated_at: new Date().toISOString(),
      };
      const res = await dispatchWorkflowCmd("workflow_save", { definition: payload });
      if (!res.ok) {
        notifyVaultIfRequired(res.error?.code);
        if (res.error?.code === "TOPOLOGY_CYCLE_DETECTED") {
          setErrorMsg(t("wfCycleDetectedErr"));
        } else {
          setErrorMsg(formatHumanErrorText(res.error, lang));
        }
        return null;
      }
      const saved = unwrapWorkflowDefinition(res.data) ?? payload;
      savedComparableRef.current[saved.workflow_id] = serializeWorkflowComparable(saved);
      setDraft(saved);
      setWorkflows((prev) => {
        const exists = prev.some((w) => w.workflow_id === saved.workflow_id);
        return exists
          ? prev.map((w) => (w.workflow_id === saved.workflow_id ? saved : w))
          : [saved, ...prev];
      });
      setNotice(t("wfSavedOk", { name: saved.name }));
      return saved;
    } finally {
      setBusy(false);
    }
  }, [activeWorkspace.workspace_id, draft, lang, t]);

  // F05: Trigger saved/published workflow directly by workflow_id WITHOUT calling workflow_save!
  const triggerPublishedWorkflowById = useCallback(
    async (workflowId: string) => {
      setBusy(true);
      setErrorMsg(null);
      setNotice(null);
      try {
        const res = await dispatchWorkflowCmd("workflow_trigger", {
          workflow_id: workflowId,
          workspace_id: activeWorkspace.workspace_id,
          inputs: { __async: true },
          trigger_kind: "manual",
        });
        if (!res.ok) {
          notifyVaultIfRequired(res.error?.code);
          setErrorMsg(formatHumanErrorText(res.error, lang));
          return;
        }
        const run = unwrapWorkflowRun(res.data);
        if (run) {
          setActiveRun(run);
          setRunHistory((prev) => [run, ...prev.filter((r) => r.run_id !== run.run_id)]);
          setNotice(t("wfTriggeredOk", { runId: run.run_id }));
        }
      } finally {
        setBusy(false);
      }
    },
    [activeWorkspace.workspace_id, lang, t]
  );

  const handleTriggerRun = useCallback(async () => {
    setErrorMsg(null);
    setNotice(null);
    if (!draft) {
      setErrorMsg(t("wfDraftRequiredRunErr"));
      return;
    }
    if (hasWorkflowCycle(draft.nodes, draft.edges)) {
      setErrorMsg(t("wfCycleDetectedErr"));
      return;
    }
    // F05: If already saved with no unsaved edits, trigger directly without calling workflow_save!
    if (isSavedWorkflow && !isDirty) {
      await triggerPublishedWorkflowById(draft.workflow_id);
      return;
    }
    // If dirty or brand-new unsaved draft, ask explicitly: "保存并运行" vs "仅运行已保存版本"
    setRunUnsavedPromptOpen(true);
  }, [draft, isDirty, isSavedWorkflow, lang, t, triggerPublishedWorkflowById]);

  const handleSaveAndRun = useCallback(async () => {
    setRunUnsavedPromptOpen(false);
    const saved = await handleSaveWorkflow();
    if (!saved) return;
    await triggerPublishedWorkflowById(saved.workflow_id);
  }, [handleSaveWorkflow, triggerPublishedWorkflowById]);

  const handleRunPublishedOnly = useCallback(async () => {
    setRunUnsavedPromptOpen(false);
    if (!draft || !isSavedWorkflow) return;
    await triggerPublishedWorkflowById(draft.workflow_id);
  }, [draft, isSavedWorkflow, triggerPublishedWorkflowById]);

  const handleLoadMoreRunHistory = useCallback(async () => {
    if (loadingMoreRuns || !runsHasMore) return;
    setLoadingMoreRuns(true);
    try {
      const cmd = draft && isSavedWorkflow ? "workflow_get" : "workflow_list";
      const params: Record<string, unknown> = {
        workspace_id: activeWorkspace.workspace_id,
        limit: 20,
        offset: runsNextOffset ?? runHistory.length,
      };
      if (cmd === "workflow_get" && draft) {
        params.workflow_id = draft.workflow_id;
      }
      const res = await dispatchWorkflowCmd(cmd, params);
      if (res.ok && res.data && typeof res.data === "object") {
        applyRunsPage(res.data as Record<string, unknown>, true);
      } else if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      }
    } finally {
      setLoadingMoreRuns(false);
    }
  }, [
    activeWorkspace.workspace_id,
    applyRunsPage,
    draft,
    isSavedWorkflow,
    lang,
    loadingMoreRuns,
    runHistory.length,
    runsHasMore,
    runsNextOffset,
  ]);

  const handleRefreshRunStatus = useCallback(async () => {
    if (!activeRun) return;
    const res = await dispatchWorkflowCmd("workflow_run_status", {
      run_id: activeRun.run_id,
      workspace_id: activeWorkspace.workspace_id,
    });
    if (res.ok) {
      const run = unwrapWorkflowRun(res.data);
      if (run) {
        setActiveRun(run);
        setRunHistory((prev) => prev.map((r) => (r.run_id === run.run_id ? run : r)));
      }
    } else {
      setErrorMsg(formatHumanErrorText(res.error, lang));
    }
  }, [activeRun, activeWorkspace.workspace_id, lang]);

  // F06: Never pretend an unconfirmed cancel succeeded; surface cancelling / cancel_pending_reconcile honestly!
  const handleCancelRun = useCallback(async () => {
    if (!activeRun) return;
    setBusy(true);
    setErrorMsg(null);
    setNotice(null);
    try {
      const res = await dispatchWorkflowCmd("workflow_run_cancel", {
        run_id: activeRun.run_id,
        workspace_id: activeWorkspace.workspace_id,
      });
      if (res.ok) {
        const rec = (res.data ?? {}) as Record<string, unknown>;
        const run = unwrapWorkflowRun(res.data);
        if (run) {
          setActiveRun(run);
          setRunHistory((prev) => prev.map((r) => (r.run_id === run.run_id ? run : r)));
        }
        const st = run?.status ?? (typeof rec.status === "string" ? rec.status : "");
        const cancelled = rec.cancelled === true || st === "cancelled";
        const alreadyTerminal = rec.already_terminal === true;
        const cancelState = typeof rec.cancel_state === "string" ? rec.cancel_state : st;
        const msg = typeof rec.message === "string" ? rec.message : "";
        if (cancelled) {
          setNotice(t("wfInspectorCancelledOk", { runId: activeRun.run_id }));
        } else if (cancelState === "cancel_pending_reconcile" || st === "cancel_pending_reconcile") {
          setErrorMsg(msg || t("wfCancelPendingReconcileMsg"));
        } else if (st === "cancelling") {
          setNotice(t("wfCancellingRunMsg", { runId: activeRun.run_id }));
        } else if (alreadyTerminal) {
          setNotice(t("wfCancelAlreadyTerminalMsg", { status: st }));
        } else {
          setNotice(t("wfCancelStatusMsg", { status: st || "pending" }));
        }
      } else {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      }
    } finally {
      setBusy(false);
    }
  }, [activeRun, activeWorkspace.workspace_id, lang, t]);

  const handleConfirmDeleteWorkflow = useCallback(async () => {
    if (!draft) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const targetId = draft.workflow_id;
      const res = await dispatchWorkflowCmd("workflow_delete", {
        workflow_id: targetId,
        workspace_id: activeWorkspace.workspace_id,
      });
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
        return;
      }
      setDeleteModalOpen(false);
      delete savedComparableRef.current[targetId];
      setWorkflows((prev) => {
        const remaining = prev.filter((w) => w.workflow_id !== targetId);
        if (remaining.length > 0) {
          setDraft(remaining[0]);
        } else {
          setDraft(null);
        }
        return remaining;
      });
      setSelectedNodeId(null);
      setSelectedEdgeId(null);
      setNotice(t("wfDeletedOk"));
    } finally {
      setBusy(false);
    }
  }, [activeWorkspace.workspace_id, draft, lang, t]);

  const handleUpsertByoConfig = useCallback(async () => {
    if (!byoName.trim() || !byoBaseUrl.trim() || !byoModel.trim()) {
      setErrorMsg("VALIDATION_FAILED: name, base_url, and model are required");
      return;
    }
    setByoBusy(true);
    setErrorMsg(null);
    try {
      const res = await dispatchWorkflowCmd("byo_model_config_upsert", {
        req: {
          config_id: byoEditId,
          name: byoName.trim(),
          provider_kind: byoProviderKind,
          base_url: byoBaseUrl.trim(),
          model: byoModel.trim(),
          api_key: byoApiKey.trim() ? byoApiKey.trim() : null,
          workspace_id: activeWorkspace.workspace_id,
        },
      });
      if (!res.ok) {
        notifyVaultIfRequired(res.error?.code);
        setErrorMsg(`${res.error?.code ?? "BYO_SAVE_FAILED"}: ${res.error?.message ?? t("v2OpFailed")}`);
        return;
      }
      const savedCfg =
        res.data && typeof res.data === "object" && "config" in res.data
          ? (res.data as { config: ByoModelProviderConfigDto }).config
          : (res.data as ByoModelProviderConfigDto | null);
      if (savedCfg && savedCfg.config_id) {
        setByoConfigs((prev) => {
          const exists = prev.some((c) => c.config_id === savedCfg.config_id);
          return exists
            ? prev.map((c) => (c.config_id === savedCfg.config_id ? savedCfg : c))
            : [savedCfg, ...prev];
        });
      }
      setByoEditId(null);
      setByoName("");
      setByoBaseUrl("");
      setByoModel("");
      setByoApiKey("");
      setNotice(t("wfByoSavedOk", { name: savedCfg?.name ?? byoName.trim() }));
    } finally {
      setByoBusy(false);
    }
  }, [activeWorkspace.workspace_id, byoApiKey, byoBaseUrl, byoEditId, byoModel, byoName, byoProviderKind, t]);

  const executeDeployRunner = useCallback(async () => {
    setRunnerBusy(true);
    setErrorMsg(null);
    try {
      const parsedPort = runnerPort.trim() ? Number.parseInt(runnerPort.trim(), 10) : null;
      const res = await dispatchWorkflowCmd("workflow_runner_deploy", {
        req: {
          workspace_id: activeWorkspace.workspace_id,
          target_host_id: runnerHostId,
          host_port: Number.isFinite(parsedPort) && (parsedPort ?? 0) > 0 ? parsedPort : null,
          runner_name: runnerName.trim() ? runnerName.trim() : null,
        },
      });
      if (!res.ok) {
        notifyVaultIfRequired(res.error?.code);
        setErrorMsg(`${res.error?.code ?? "DEPLOY_FAILED"}: ${res.error?.message ?? t("v2OpFailed")}`);
        return;
      }
      const result = (res.data ?? {}) as WorkflowRunnerDeployResultDto;
      setRunnerResult(result);
      setRunnerRemoteConfirmOpen(false);
      setNotice(
        t("wfRunnerDeployOk", {
          host: result.target_host_id ?? result.target_host ?? runnerHostId,
          endpoint: result.endpoint_url ?? result.endpoint ?? "",
        })
      );
    } finally {
      setRunnerBusy(false);
    }
  }, [activeWorkspace.workspace_id, runnerHostId, runnerName, runnerPort, t]);

  const containerApps = useMemo(
    () => apps.filter((a) => !a.app_type || a.app_type === "container_service"),
    [apps]
  );
  const shortcutApps = useMemo(
    () => apps.filter((a) => a.app_type === "shortcut"),
    [apps]
  );
  const dataConnApps = useMemo(
    () => apps.filter((a) => a.app_type === "data_connection"),
    [apps]
  );
  const projectOutputApps = useMemo(
    () => apps.filter((a) => a.app_type === "project_output"),
    [apps]
  );
  const resolvedAgentChoices = useMemo(() => {
    const byId = new Map<string, string>();
    for (const ag of agentOptions) {
      const id = (ag.agent_id ?? ag.id ?? "").trim();
      if (id && !byId.has(id)) {
        byId.set(id, ag.display_name ?? ag.name ?? id);
      }
    }
    const defaults: Array<[string, string]> = [
      ["claude-code", "Claude Code"],
      ["codex", "Codex"],
      ["gemini-cli", "Gemini CLI"],
      ["opencode", "OpenCode"],
    ];
    for (const [id, label] of defaults) {
      if (!byId.has(id)) {
        byId.set(id, label);
      }
    }
    return Array.from(byId.entries()).map(([id, label]) => ({ id, label }));
  }, [agentOptions]);

  return (
    <div className="mx-auto max-w-[1440px] space-y-4" data-testid="workflows-workbench">
      {/* Top Header & Workflow Actions Toolbar */}
      <Panel>
        <PanelHeader
          title={
            <div className="flex items-center gap-2">
              <Workflow className="h-4 w-4 text-accent" />
              <span>{t("wfTitle")}</span>
            </div>
          }
          desc={t("wfSubtitle")}
          action={
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="secondary"
                data-testid="wf-byo-open-btn"
                onClick={() => setByoModalOpen(true)}
              >
                <KeyRound className="h-3.5 w-3.5" />
                <span>{t("wfByoOpenBtn")}</span>
              </Button>
              <Button
                size="sm"
                variant="secondary"
                data-testid="wf-runner-deploy-open-btn"
                onClick={() => setRunnerModalOpen(true)}
              >
                <Rocket className="h-3.5 w-3.5" />
                <span>{t("wfRunnerDeployOpenBtn")}</span>
              </Button>
              <Button
                size="sm"
                variant="secondary"
                data-testid="wf-create-btn"
                onClick={() => {
                  const fresh = createDraftWorkflow(
                    activeWorkspace.workspace_id,
                    t("wfNodeTriggerManual"),
                    workflows.length
                  );
                  setDraft(fresh);
                  setSelectedNodeId(fresh.nodes[0]?.node_id ?? null);
                  setSelectedEdgeId(null);
                  setActiveRun(null);
                  setErrorMsg(null);
                  setNotice(null);
                }}
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{t("wfCreateBtn")}</span>
              </Button>
              <Button
                size="sm"
                variant="secondary"
                data-testid="wf-validate-btn"
                onClick={handleValidateDag}
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                <span>{t("wfValidateBtn")}</span>
              </Button>
              <Button
                size="sm"
                variant="secondary"
                data-testid="wf-save-btn"
                disabled={busy || !draft}
                onClick={() => void handleSaveWorkflow()}
              >
                <Save className="h-3.5 w-3.5" />
                <span>{t("wfSaveBtn")}</span>
              </Button>
              <Button
                size="sm"
                data-testid="wf-run-btn"
                disabled={busy || !draft}
                onClick={() => void handleTriggerRun()}
              >
                <Play className="h-3.5 w-3.5" />
                <span>
                  {isSavedWorkflow && !isDirty
                    ? t("wfRunPublishedBtn")
                    : t("wfRunBtn")}
                </span>
              </Button>
              <Button
                size="sm"
                variant="danger"
                data-testid="wf-delete-btn"
                disabled={busy || !draft || !isSavedWorkflow}
                onClick={() => setDeleteModalOpen(true)}
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>{t("wfDeleteBtn")}</span>
              </Button>
            </div>
          }
        />

        <div className="grid gap-3 px-4 py-3 md:grid-cols-4">
          <Field label={t("shellGlobalWorkflows")}>
            <select
              data-testid="wf-select"
              value={draft?.workflow_id ?? ""}
              onChange={(e) => {
                const found = workflows.find((w) => w.workflow_id === e.target.value);
                if (found) {
                  setDraft(found);
                  setSelectedNodeId(null);
                  setSelectedEdgeId(null);
                  setErrorMsg(null);
                }
              }}
              className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
            >
              {!draft && (
                <option value="">
                  {t("wfSelectEmptyOpt")}
                </option>
              )}
              {draft && !isSavedWorkflow && (
                <option value={draft.workflow_id}>
                  {`${draft.name || draft.workflow_id} (${t("wfUnsavedDraftLabel")})`}
                </option>
              )}
              {workflows.map((w) => (
                <option key={w.workflow_id} value={w.workflow_id}>
                  {w.name} ({w.workflow_id})
                </option>
              ))}
            </select>
          </Field>

          <Field label={t("wfNodeLabelField")}>
            <input
              data-testid="wf-name-input"
              type="text"
              value={draft?.name ?? ""}
              disabled={!draft}
              placeholder={t("wfNameEmptyPlaceholder")}
              onChange={(e) =>
                setDraft((prev) => (prev ? { ...prev, name: e.target.value } : prev))
              }
              className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs disabled:bg-ink-50"
            />
          </Field>

          <Field label={t("wfExecutionHostLabel")}>
            <select
              data-testid="wf-host-select"
              value={draft?.target_execution_host ?? "local"}
              disabled={!draft}
              onChange={(e) =>
                setDraft((prev) =>
                  prev ? { ...prev, target_execution_host: e.target.value } : prev
                )
              }
              className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs disabled:bg-ink-50"
            >
              <option value="local">{t("wfExecutionHostLocal")}</option>
              {servers.map((srv) => (
                <option key={srv.server_id} value={srv.server_id}>
                  {srv.name} ({srv.host})
                </option>
              ))}
            </select>
          </Field>

          <Field label={t("wfInspectorStatus")}>
            <div className="flex flex-wrap items-center gap-1.5 pt-1">
              <Badge tone="accent">{activeNodes.length} nodes</Badge>
              <Badge tone="neutral">{activeEdges.length} edges</Badge>
              {draft && !isSavedWorkflow && (
                <span data-testid="wf-unsaved-draft-badge">
                  <Badge tone="warn">{t("wfUnsavedDraftLabel")}</Badge>
                </span>
              )}
              {draft && isSavedWorkflow && isDirty && (
                <span data-testid="wf-unsaved-changes-badge">
                  <Badge tone="warn">{t("wfUnsavedChangesLabel")}</Badge>
                </span>
              )}
              {draft?.revision_id && (
                <span data-testid="wf-published-revision-badge">
                  <Badge tone="good">{draft.revision_id}</Badge>
                </span>
              )}
              <Button
                size="sm"
                variant="ghost"
                onClick={() => void loadWorkspaceResources()}
                title={t("v2RefreshBtn")}
              >
                <RefreshCw className="h-3.5 w-3.5" />
              </Button>
            </div>
          </Field>
        </div>

        {workflows.length === 0 && !draft && (
          <div data-testid="wf-empty-workspace-hint" className="px-4 pb-3">
            <EmptyHint>{t("wfEmptyHint")}</EmptyHint>
          </div>
        )}

        {notice && (
          <div
            data-testid="wf-notice"
            className="mx-4 mb-3 flex items-center gap-2 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900"
          >
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-700" />
            <span>{notice}</span>
          </div>
        )}

        {errorMsg && (
          <div
            data-testid="wf-error"
            className="mx-4 mb-3 flex items-center gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-900"
          >
            <AlertTriangle className="h-4 w-4 shrink-0 text-rose-700" />
            <span className="break-all">{errorMsg}</span>
          </div>
        )}
      </Panel>

      {/* Main 3-Column Builder: Left Palette + Center React Flow Canvas + Right Inspector */}
      <div className="grid gap-4 lg:grid-cols-12">
        {/* Left Palette (3 cols) */}
        <Panel className="lg:col-span-3" data-testid="wf-palette">
          <PanelHeader title={t("wfPaletteTitle")} />
          <div className="max-h-[540px] space-y-4 overflow-y-auto p-3">
            {WORKFLOW_NODE_PALETTE_GROUPS.map((group) => (
              <div key={group.category} className="space-y-1.5">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-ink-500">
                  {t(group.titleKey)}
                </div>
                <div className="space-y-1">
                  {group.items.map((item) => {
                    const Icon = item.icon;
                    return (
                      <button
                        key={item.kind}
                        type="button"
                        draggable
                        data-testid={`wf-palette-node-${item.kind}`}
                        onDragStart={(ev) => {
                          ev.dataTransfer.setData("application/x-wpmmcc-wf-kind", item.kind);
                          ev.dataTransfer.effectAllowed = "move";
                        }}
                        onClick={() => addNodeToCanvas(item.kind)}
                        className="flex w-full items-center gap-2 rounded-lg border border-ink-200 bg-white px-2.5 py-2 text-left text-xs font-medium text-ink-800 transition hover:border-accent hover:bg-accent-soft/40"
                      >
                        <span
                          className={`inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md border ${item.accentClass}`}
                        >
                          <Icon className="h-3.5 w-3.5" />
                        </span>
                        <span className="min-w-0 flex-1 truncate">{t(item.labelKey)}</span>
                        <Plus className="h-3.5 w-3.5 shrink-0 text-ink-400" />
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}

            {apps.length > 0 && (
              <div className="space-y-1.5 border-t border-ink-100 pt-3">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-ink-500">
                  {t("wfPaletteApps")} ({apps.length})
                </div>
                <div className="space-y-1">
                  {apps.slice(0, 8).map((app) => {
                    const mappedKind: WorkflowNodeKind =
                      app.app_type === "shortcut"
                        ? "app_shortcut"
                        : app.app_type === "data_connection"
                          ? "app_data_connection"
                          : app.app_type === "project_output"
                            ? "app_project_output"
                            : "app_container";
                    const resolvedContainerId =
                      app.bound_container_id ?? boundContainerByAppId[app.app_id] ?? app.app_id;
                    const presetCfg: Record<string, unknown> =
                      mappedKind === "app_shortcut"
                        ? { shortcut_id: app.app_id, app_id: app.app_id }
                        : mappedKind === "app_data_connection"
                          ? { connection_id: app.app_id, app_id: app.app_id }
                          : mappedKind === "app_project_output"
                            ? { project_id: app.source_project_id ?? app.app_id, app_id: app.app_id }
                            : { container_id: resolvedContainerId, app_id: app.app_id, action: "status" };
                    return (
                      <button
                        key={app.app_id}
                        type="button"
                        data-testid={`wf-palette-app-${app.app_id}`}
                        onClick={() =>
                          addNodeToCanvas(mappedKind, undefined, undefined, {
                            label: app.name,
                            config: presetCfg,
                          })
                        }
                        className="flex w-full items-center justify-between gap-2 rounded-lg border border-emerald-200 bg-emerald-50/50 px-2.5 py-1.5 text-left text-[11px] text-emerald-950 hover:bg-emerald-100/70"
                      >
                        <span className="truncate font-medium">{app.name}</span>
                        <Badge tone="good">
                          {app.app_type ?? "container_service"}
                        </Badge>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </Panel>

        {/* Center Interactive React Flow Canvas (6 cols) */}
        <div className="space-y-4 lg:col-span-6">
          <Panel className="p-3">
            <WorkflowCanvas
              nodes={activeNodes}
              edges={activeEdges}
              selectedNodeId={selectedNodeId}
              selectedEdgeId={selectedEdgeId}
              runLogsByNodeId={runLogsByNodeId}
              onChangeNodes={(nextNodes) =>
                setDraft((prev) =>
                  prev
                    ? {
                        ...prev,
                        nodes: nextNodes,
                        triggers: extractTriggersFromNodes(nextNodes),
                      }
                    : prev
                )
              }
              onChangeEdges={(nextEdges) =>
                setDraft((prev) =>
                  prev
                    ? {
                        ...prev,
                        edges: nextEdges,
                      }
                    : prev
                )
              }
              onSelectNode={setSelectedNodeId}
              onSelectEdge={setSelectedEdgeId}
              onDropAddNode={(kind, x, y) => addNodeToCanvas(kind, x, y)}
            />
          </Panel>

          {/* Live Run Inspector Drawer */}
          <Panel data-testid="wf-inspector">
            <PanelHeader
              title={
                <div className="flex items-center gap-2">
                  <Activity className="h-4 w-4 text-accent" />
                  <span>{t("wfInspectorTitle")}</span>
                </div>
              }
              action={
                activeRun && (
                  <div className="flex items-center gap-2">
                    <Button
                      size="sm"
                      variant="secondary"
                      data-testid="wf-inspector-refresh-btn"
                      onClick={() => void handleRefreshRunStatus()}
                    >
                      <RefreshCw className="h-3.5 w-3.5" />
                      <span>{t("wfInspectorRefreshBtn")}</span>
                    </Button>
                    {isActivePollStatus(activeRun.status) && (
                      <Button
                        size="sm"
                        variant="danger"
                        data-testid="wf-inspector-cancel-btn"
                        disabled={busy}
                        onClick={() => void handleCancelRun()}
                      >
                        <Square className="h-3.5 w-3.5" />
                        <span>
                          {activeRun.status === "cancel_pending_reconcile"
                            ? t("wfReconcileCancelBtn")
                            : t("wfInspectorCancelBtn")}
                        </span>
                      </Button>
                    )}
                  </div>
                )
              }
            />
            <div className="p-4 text-xs space-y-3">
              {!activeRun ? (
                <EmptyHint>{t("wfInspectorEmpty")}</EmptyHint>
              ) : (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center gap-3 rounded-xl border border-ink-200 bg-ink-50/70 px-3 py-2">
                    <span>
                      <strong>{t("wfInspectorRunId")}:</strong>{" "}
                      <code className="font-mono">{activeRun.run_id}</code>
                    </span>
                    <Badge
                      tone={
                        activeRun.status === "succeeded"
                          ? "good"
                          : activeRun.status === "failed"
                            ? "danger"
                            : activeRun.status === "running"
                              ? "accent"
                              : "warn"
                      }
                    >
                      {t("wfInspectorStatus")}:{" "}
                      {activeRun.status === "cancelling"
                        ? t("wfStatusCancelling")
                        : activeRun.status === "cancel_pending_reconcile"
                          ? t("wfStatusCancelPendingReconcile")
                          : activeRun.status}
                    </Badge>
                    <span>
                      <strong>{t("wfInspectorTriggerKind")}:</strong> {activeRun.trigger_kind}
                    </span>
                    {(activeRun.revision_id || activeRun.definition_sha256) && (
                      <span
                        data-testid="wf-run-revision-meta"
                        className="font-mono text-[10px] text-ink-600"
                      >
                        {activeRun.revision_id ? `rev=${activeRun.revision_id}` : ""}
                        {activeRun.revision_id && activeRun.definition_sha256 ? " · " : ""}
                        {activeRun.definition_sha256
                          ? `sha256=${activeRun.definition_sha256.slice(0, 12)}`
                          : ""}
                      </span>
                    )}
                  </div>

                  {(activeRun.status === "cancelling" ||
                    activeRun.status === "cancel_pending_reconcile") && (
                    <div
                      data-testid="wf-run-cancel-honest-banner"
                      className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-[11px] text-amber-950"
                    >
                      {activeRun.status === "cancel_pending_reconcile"
                        ? t("wfCancelPendingReconcileBanner")
                        : t("wfCancellingBanner")}
                    </div>
                  )}

                  {activeRun.error_message && (
                    <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 font-mono text-[11px] text-rose-800">
                      {activeRun.error_code ? `${activeRun.error_code}: ` : ""}
                      {activeRun.error_message}
                    </div>
                  )}

                  <div className="space-y-2">
                    {activeRun.node_logs.map((log) => (
                      <div
                        key={log.node_id}
                        data-testid={`wf-run-node-log-${log.node_id}`}
                        className="rounded-xl border border-ink-200 bg-white p-3 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2 font-mono text-xs font-semibold text-ink-900">
                            <span>{log.node_id}</span>
                            <Badge tone="neutral">{log.kind}</Badge>
                          </div>
                          <div className="flex items-center gap-2">
                            <Badge
                              tone={
                                log.status === "succeeded"
                                  ? "good"
                                  : log.status === "failed"
                                    ? "danger"
                                    : "warn"
                              }
                            >
                              {log.status}
                            </Badge>
                            <span className="font-mono text-[11px] text-ink-500">
                              {t("wfInspectorLatencyMs")}: {log.latency_ms}
                            </span>
                          </div>
                        </div>

                        {log.redacted_log && (
                          <div>
                            <div className="text-[11px] font-medium text-ink-500">
                              {t("wfInspectorLogs")}
                            </div>
                            <pre className="mt-1 max-h-28 overflow-auto rounded-lg bg-ink-950 p-2 font-mono text-[11px] text-emerald-200">
                              {log.redacted_log}
                            </pre>
                          </div>
                        )}

                        <div>
                          <div className="text-[11px] font-medium text-ink-500">
                            {t("wfInspectorOutput")}
                          </div>
                          <pre className="mt-1 max-h-32 overflow-auto rounded-lg border border-ink-200 bg-ink-50 p-2 font-mono text-[11px] text-ink-800">
                            {formatJsonSafe(log.output)}
                          </pre>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
                  <div className="space-y-2">
                    {runHistory.length > 0 && (
                      <div
                        data-testid="wf-run-history"
                        className="space-y-2 border-t border-ink-100 pt-3"
                      >
                        <div className="text-[11px] font-semibold text-ink-600">
                          {t("wfRunHistoryCountTitle", { count: runHistory.length })}
                        </div>
                        <div className="space-y-1.5">
                          {runHistory.map((runItem) => (
                            <button
                              key={runItem.run_id}
                              type="button"
                              data-testid={`wf-run-history-item-${runItem.run_id}`}
                              onClick={() => setActiveRun(runItem)}
                              className={`flex w-full flex-wrap items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 text-left text-[11px] transition ${
                                activeRun?.run_id === runItem.run_id
                                  ? "border-accent bg-accent-soft/40"
                                  : "border-ink-200 bg-white hover:bg-ink-50"
                              }`}
                            >
                              <div className="flex flex-wrap items-center gap-2 font-mono">
                                <span className="font-semibold text-ink-900">{runItem.run_id}</span>
                                {runItem.revision_id && (
                                  <span className="text-ink-500">{runItem.revision_id}</span>
                                )}
                                {runItem.definition_sha256 && (
                                  <span className="text-ink-400">
                                    {runItem.definition_sha256.slice(0, 8)}
                                  </span>
                                )}
                              </div>
                              <Badge
                                tone={
                                  runItem.status === "succeeded"
                                    ? "good"
                                    : runItem.status === "failed"
                                      ? "danger"
                                      : "warn"
                                }
                              >
                                {runItem.status}
                              </Badge>
                            </button>
                          ))}
                        </div>
                        {runsHasMore && (
                          <div className="pt-1">
                            <Button
                              size="sm"
                              variant="secondary"
                              data-testid="wf-run-history-load-more-btn"
                              disabled={loadingMoreRuns}
                              onClick={() => void handleLoadMoreRunHistory()}
                            >
                              <span>
                                {loadingMoreRuns
                                  ? t("wfLoadingMoreRunsBtn")
                                  : t("wfLoadMoreRunsBtn")}
                              </span>
                            </Button>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
            </div>
          </Panel>
        </div>

        {/* Right Node / Edge Inspector Panel (3 cols) */}
        <Panel className="lg:col-span-3" data-testid="wf-node-inspector">
          <PanelHeader title={t("wfNodeConfigTitle")} />
          <div className="max-h-[700px] space-y-3 overflow-y-auto p-3 text-xs">
            {selectedNode ? (
              <>
                <div className="flex items-center justify-between gap-2">
                  <Badge tone="accent">{selectedNode.kind}</Badge>
                  <Button
                    size="sm"
                    variant="danger"
                    data-testid="wf-remove-selected-node-btn"
                    onClick={removeSelectedNode}
                  >
                    <Trash2 className="h-3 w-3" />
                  </Button>
                </div>

                <Field label={t("wfNodeLabelField")}>
                  <input
                    data-testid="wf-inspector-node-label"
                    type="text"
                    value={selectedNode.label}
                    onChange={(e) =>
                      updateSelectedNode((n) => ({ ...n, label: e.target.value }))
                    }
                    className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
                  />
                </Field>

                <div className="grid grid-cols-2 gap-2">
                  <Field label={t("wfNodeTimeoutLabel")}>
                    <input
                      type="number"
                      min={1}
                      value={selectedNode.timeout_secs ?? 60}
                      onChange={(e) =>
                        updateSelectedNode((n) => ({
                          ...n,
                          timeout_secs: Number.parseInt(e.target.value, 10) || 60,
                        }))
                      }
                      className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
                    />
                  </Field>
                  <Field label={t("wfNodeRetryLabel")}>
                    <input
                      type="number"
                      min={0}
                      value={selectedNode.retry_count ?? 0}
                      onChange={(e) =>
                        updateSelectedNode((n) => ({
                          ...n,
                          retry_count: Math.max(0, Number.parseInt(e.target.value, 10) || 0),
                        }))
                      }
                      className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
                    />
                  </Field>
                </div>

                {selectedNode.kind === "trigger_cron" && (
                  <Field label={t("wfNodeCronLabel")}>
                    <input
                      type="text"
                      value={String(selectedNode.config.cron_expr ?? "")}
                      onChange={(e) => updateSelectedNodeConfig({ cron_expr: e.target.value })}
                      placeholder="*/15 * * * *"
                      className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                )}

                {selectedNode.kind === "trigger_webhook" && (
                  <Field label={t("wfNodeWebhookPathLabel")}>
                    <input
                      type="text"
                      value={String(selectedNode.config.webhook_path ?? "")}
                      onChange={(e) => updateSelectedNodeConfig({ webhook_path: e.target.value })}
                      placeholder="/hooks/orders"
                      className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                )}

                {(selectedNode.kind === "app_container" || selectedNode.kind === "container_action") && (
                  <>
                    <Field label={t("wfNodeAppContainer")}>
                      <select
                        value={String(selectedNode.config.container_id ?? "")}
                        onChange={(e) => updateSelectedNodeConfig({ container_id: e.target.value })}
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      >
                        <option value="">--</option>
                        {containerApps.map((a) => {
                          const cid = a.bound_container_id ?? boundContainerByAppId[a.app_id] ?? a.app_id;
                          return (
                            <option key={a.app_id} value={cid}>
                              {a.name} ({cid})
                            </option>
                          );
                        })}
                      </select>
                    </Field>
                    <Field label={t("wfNodeContainerAction")}>
                      <select
                        value={String(selectedNode.config.action ?? "status")}
                        onChange={(e) => updateSelectedNodeConfig({ action: e.target.value })}
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      >
                        <option value="status">status</option>
                        <option value="start">start</option>
                        <option value="stop">stop</option>
                        <option value="restart">restart</option>
                        <option value="inspect">inspect</option>
                      </select>
                    </Field>
                  </>
                )}

                {selectedNode.kind === "app_shortcut" && (
                  <Field label={t("wfNodeAppShortcut")}>
                    <select
                      value={String(selectedNode.config.shortcut_id ?? "")}
                      onChange={(e) => updateSelectedNodeConfig({ shortcut_id: e.target.value })}
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                    >
                      <option value="">--</option>
                      {shortcutApps.map((a) => (
                        <option key={a.app_id} value={a.app_id}>
                          {a.name} ({a.app_id})
                        </option>
                      ))}
                    </select>
                  </Field>
                )}

                {selectedNode.kind === "app_data_connection" && (
                  <>
                    <Field label={t("wfNodeAppDataConnection")}>
                      <select
                        value={String(selectedNode.config.connection_id ?? "")}
                        onChange={(e) => updateSelectedNodeConfig({ connection_id: e.target.value })}
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      >
                        <option value="">--</option>
                        {dataConnApps.map((a) => (
                          <option key={a.app_id} value={a.app_id}>
                            {a.name} ({a.app_id})
                          </option>
                        ))}
                        {dataConnections
                          .filter((c) => !dataConnApps.some((a) => a.app_id === c.app_id))
                          .map((c) => (
                            <option key={c.app_id} value={c.app_id}>
                              {c.name ?? c.platform_id ?? c.app_id}
                            </option>
                          ))}
                      </select>
                    </Field>
                    <Field label={t("dataConnGrantAllowedToolsLabel")}>
                      <input
                        type="text"
                        value={String(selectedNode.config.tool_name ?? "")}
                        onChange={(e) => updateSelectedNodeConfig({ tool_name: e.target.value })}
                        placeholder="list_issues"
                        className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                      />
                    </Field>
                  </>
                )}

                {selectedNode.kind === "app_project_output" && (
                  <>
                    <Field label={t("wfNodeAppProjectOutput")}>
                      <select
                        value={String(selectedNode.config.project_id ?? "")}
                        onChange={(e) => updateSelectedNodeConfig({ project_id: e.target.value })}
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      >
                        <option value="">--</option>
                        {projectOutputApps.map((a) => (
                          <option key={a.app_id} value={a.source_project_id ?? a.app_id}>
                            {a.name} ({a.app_id})
                          </option>
                        ))}
                      </select>
                    </Field>
                    <Field label={t("wfNodeWebhookPathLabel")}>
                      <input
                        type="text"
                        value={String(selectedNode.config.output_path ?? "")}
                        onChange={(e) => updateSelectedNodeConfig({ output_path: e.target.value })}
                        placeholder="dist/report.json"
                        className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                      />
                    </Field>
                  </>
                )}

                {(selectedNode.kind === "agent" || selectedNode.kind === "agent_decision") && (
                  <Field label={t("v2AgentTargetSelectLabel")}>
                    <select
                      data-testid="wf-inspector-agent-select"
                      value={String(selectedNode.config.agent_id ?? "claude-code")}
                      onChange={(e) => updateSelectedNodeConfig({ agent_id: e.target.value })}
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                    >
                      {resolvedAgentChoices.map((ag) => (
                        <option key={ag.id} value={ag.id}>
                          {ag.label}
                        </option>
                      ))}
                    </select>
                  </Field>
                )}

                {selectedNode.kind === "byo_model_decision" && (
                  <Field label={t("wfNodeByoConfigLabel")}>
                    <select
                      data-testid="wf-inspector-byo-select"
                      value={String(selectedNode.config.byo_model_config_id ?? "")}
                      onChange={(e) =>
                        updateSelectedNodeConfig({ byo_model_config_id: e.target.value })
                      }
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                    >
                      <option value="">--</option>
                      {byoConfigs.map((cfg) => (
                        <option key={cfg.config_id} value={cfg.config_id}>
                          {cfg.name} ({cfg.provider_kind}: {cfg.model})
                        </option>
                      ))}
                    </select>
                  </Field>
                )}

                {(selectedNode.kind === "agent" ||
                  selectedNode.kind === "agent_decision" ||
                  selectedNode.kind === "byo_model_decision") && (
                  <Field label={t("wfNodePromptLabel")}>
                    <textarea
                      rows={3}
                      data-testid="wf-inspector-prompt"
                      value={String(selectedNode.config.prompt ?? "")}
                      onChange={(e) => updateSelectedNodeConfig({ prompt: e.target.value })}
                      className="w-full rounded-lg border border-ink-200 p-2 font-mono text-xs"
                    />
                  </Field>
                )}

                {(selectedNode.kind === "agent_decision" ||
                  selectedNode.kind === "byo_model_decision") && (
                  <>
                    <Field label={t("wfNodeJsonSchemaLabel")}>
                      <textarea
                        rows={4}
                        data-testid="wf-inspector-json-schema"
                        value={nodeSchemaRaw}
                        onChange={(e) => {
                          setNodeSchemaRaw(e.target.value);
                          try {
                            const parsed = JSON.parse(e.target.value);
                            updateSelectedNodeConfig({ output_schema: parsed });
                          } catch {
                            // Keep editing buffer until valid JSON
                          }
                        }}
                        className="w-full rounded-lg border border-ink-200 p-2 font-mono text-[11px]"
                      />
                    </Field>
                    <Field label={t("wfEdgeConditionLabel")}>
                      <input
                        type="text"
                        value={
                          Array.isArray(selectedNode.config.route_keys)
                            ? selectedNode.config.route_keys.join(",")
                            : "approve,reject"
                        }
                        onChange={(e) =>
                          updateSelectedNodeConfig({
                            route_keys: e.target.value
                              .split(",")
                              .map((s) => s.trim())
                              .filter(Boolean),
                          })
                        }
                        placeholder="approve,reject"
                        className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                      />
                    </Field>
                  </>
                )}

                {selectedNode.kind === "condition" && (
                  <Field label={t("wfNodeConditionExprLabel")}>
                    <input
                      type="text"
                      data-testid="wf-inspector-condition-expr"
                      value={String(selectedNode.config.expression ?? "")}
                      onChange={(e) => updateSelectedNodeConfig({ expression: e.target.value })}
                      placeholder="nodes.step1.output.ok == true"
                      className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                )}

                {selectedNode.kind === "n8n" && (
                  <Field label={t("wfNodeN8n")}>
                    <input
                      type="text"
                      value={String(selectedNode.config.webhook_url ?? "")}
                      onChange={(e) => updateSelectedNodeConfig({ webhook_url: e.target.value })}
                      placeholder="http://127.0.0.1:5678/webhook/..."
                      className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                )}

                {selectedNode.kind === "node_red" && (
                  <Field label={t("wfNodeNodeRed")}>
                    <input
                      type="text"
                      value={String(selectedNode.config.endpoint_url ?? "")}
                      onChange={(e) => updateSelectedNodeConfig({ endpoint_url: e.target.value })}
                      placeholder="http://127.0.0.1:1880/flow/..."
                      className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                )}

                {selectedNode.kind === "skill" && (
                  <>
                    <Field label={t("wfSkillSelectLabel")}>
                      <select
                        data-testid="wf-inspector-skill-select"
                        value={
                          availableSkills.some(
                            (sk) => sk.id === String(selectedNode.config.skill_id ?? "")
                          )
                            ? String(selectedNode.config.skill_id ?? "")
                            : "__custom__"
                        }
                        onChange={(e) => {
                          if (e.target.value !== "__custom__") {
                            updateSelectedNodeConfig({ skill_id: e.target.value });
                          }
                        }}
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      >
                        {availableSkills.map((sk) => (
                          <option key={sk.id} value={sk.id}>
                            {sk.label}
                          </option>
                        ))}
                        <option value="__custom__">{t("wfSkillCustomOption")}</option>
                      </select>
                    </Field>
                    <Field label={t("wfSkillCustomIdLabel")}>
                      <input
                        type="text"
                        data-testid="wf-inspector-skill-id-input"
                        value={String(selectedNode.config.skill_id ?? "")}
                        onChange={(e) => updateSelectedNodeConfig({ skill_id: e.target.value })}
                        placeholder="wpmmcc-workflow"
                        className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                      />
                    </Field>
                    <Field label={t("wfSkillByoModelLabel")}>
                      <select
                        data-testid="wf-inspector-skill-byo-select"
                        value={String(selectedNode.config.byo_model_id ?? "")}
                        onChange={(e) =>
                          updateSelectedNodeConfig({
                            byo_model_id: e.target.value || null,
                          })
                        }
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      >
                        <option value="">{t("wfSkillByoModelNoneOpt")}</option>
                        {byoConfigs.map((cfg) => (
                          <option key={cfg.config_id} value={cfg.config_id}>
                            {cfg.name} ({cfg.provider_kind}: {cfg.model})
                          </option>
                        ))}
                      </select>
                    </Field>
                  </>
                )}

                <Field label="JSON Config">
                  <textarea
                    rows={4}
                    value={nodeConfigRaw}
                    onChange={(e) => {
                      setNodeConfigRaw(e.target.value);
                      try {
                        const parsed = JSON.parse(e.target.value);
                        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
                          updateSelectedNode((n) => ({
                            ...n,
                            config: parsed as Record<string, unknown>,
                          }));
                        }
                      } catch {
                        // Keep typing
                      }
                    }}
                    className="w-full rounded-lg border border-ink-200 p-2 font-mono text-[11px]"
                  />
                </Field>
              </>
            ) : selectedEdge ? (
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <Badge tone="accent">{selectedEdge.source} -&gt; {selectedEdge.target}</Badge>
                  <Button
                    size="sm"
                    variant="danger"
                    onClick={removeSelectedEdge}
                  >
                    <Trash2 className="h-3 w-3" />
                  </Button>
                </div>
                <Field label={t("wfEdgeConditionLabel")}>
                  <input
                    type="text"
                    value={selectedEdge.condition_expr ?? ""}
                    onChange={(e) =>
                      setDraft((prev) =>
                        prev
                          ? {
                              ...prev,
                              edges: prev.edges.map((ed) =>
                                ed.edge_id === selectedEdge.edge_id
                                  ? { ...ed, condition_expr: e.target.value || null }
                                  : ed
                              ),
                            }
                          : prev
                      )
                    }
                    placeholder="approve"
                    className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                  />
                </Field>
              </div>
            ) : (
              <div data-testid="wf-node-inspector-empty">
                <EmptyHint>
                  {t("wfNodeInspectorEmptyHint")}
                </EmptyHint>
              </div>
            )}
          </div>
        </Panel>
      </div>

      {/* F05: Unsaved changes Run choice modal */}
      {runUnsavedPromptOpen && draft && (
        <div
          data-testid="wf-run-unsaved-modal"
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-ink-950/50 p-4 backdrop-blur-[1px]"
        >
          <div className="w-full max-w-md space-y-4 rounded-2xl border border-ink-200 bg-white p-5 text-xs shadow-2xl">
            <div className="space-y-1">
              <h3 className="text-sm font-bold text-ink-900">
                {isSavedWorkflow
                  ? t("wfUnsavedModalTitle")
                  : t("wfUnsavedDraftModalTitle")}
              </h3>
              <p className="text-ink-600">
                {isSavedWorkflow
                  ? t("wfUnsavedModalDesc")
                  : t("wfUnsavedDraftModalDesc")}
              </p>
            </div>
            <div className="flex flex-wrap justify-end gap-2">
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setRunUnsavedPromptOpen(false)}
              >
                <span>{t("cancelBtn")}</span>
              </Button>
              {isSavedWorkflow && (
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="wf-run-published-only-btn"
                  disabled={busy}
                  onClick={() => void handleRunPublishedOnly()}
                >
                  <Play className="h-3.5 w-3.5" />
                  <span>{t("wfRunSavedOnlyBtn")}</span>
                </Button>
              )}
              <Button
                size="sm"
                data-testid="wf-run-save-and-run-btn"
                disabled={busy}
                onClick={() => void handleSaveAndRun()}
              >
                <Save className="h-3.5 w-3.5" />
                <span>{t("wfSaveAndRunBtn")}</span>
              </Button>
            </div>
          </div>
        </div>
      )}

      {/* Delete Workflow Confirmation (L3HumanOnly) */}
      <ConfirmL3Modal
        open={deleteModalOpen && draft !== null}
        title={t("wfDeleteConfirmTitle", { name: draft?.name || draft?.workflow_id || "" })}
        description={t("wfDeleteConfirmDesc")}
        targetSummary={`${draft?.workflow_id ?? ""} (${activeWorkspace.workspace_id})`}
        confirmLabel={t("wfDeleteBtn")}
        danger
        busy={busy}
        onCancel={() => setDeleteModalOpen(false)}
        onConfirm={() => void handleConfirmDeleteWorkflow()}
      />

      {/* BYO Model Config Modal (Zero Official Model / Zero Defaults / Vault-Only Key) */}
      {byoModalOpen && (
        <div
          data-testid="wf-byo-modal"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/55 p-4 backdrop-blur-xs"
          role="dialog"
          aria-modal="true"
        >
          <div className="max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-2xl border border-slate-200 bg-white p-5 shadow-2xl space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2">
                <Cpu className="h-5 w-5 text-accent" />
                <h3 className="text-base font-bold text-slate-900">{t("wfByoModalTitle")}</h3>
              </div>
              <button
                type="button"
                onClick={() => setByoModalOpen(false)}
                aria-label={t("close")}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div
              data-testid="wf-byo-zero-builtin-notice"
              className="rounded-xl border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-950"
            >
              {t("wfByoZeroBuiltinNotice")}
            </div>

            <div className="space-y-2">
              {byoConfigs.length === 0 ? (
                <EmptyHint>{t("wfByoEmptyHint")}</EmptyHint>
              ) : (
                byoConfigs.map((cfg) => (
                  <button
                    key={cfg.config_id}
                    type="button"
                    data-testid={`wf-byo-item-${cfg.config_id}`}
                    onClick={() => {
                      setByoEditId(cfg.config_id);
                      setByoName(cfg.name);
                      setByoProviderKind(cfg.provider_kind === "anthropic" ? "anthropic" : "openai");
                      setByoBaseUrl(cfg.base_url);
                      setByoModel(cfg.model);
                      setByoApiKey("");
                    }}
                    className="flex w-full items-center justify-between rounded-xl border border-ink-200 bg-ink-50/60 px-3 py-2 text-left text-xs hover:border-accent"
                  >
                    <div className="min-w-0">
                      <div className="font-semibold text-ink-900">{cfg.name}</div>
                      <div className="truncate font-mono text-[11px] text-ink-500">
                        {cfg.provider_kind} · {cfg.model} · {cfg.base_url}
                      </div>
                    </div>
                    {cfg.api_key_configured && (
                      <Badge tone="good">{t("wfByoApiKeyConfiguredBadge")}</Badge>
                    )}
                  </button>
                ))
              )}
            </div>

            <div className="grid gap-3 border-t border-ink-100 pt-3 md:grid-cols-2">
              <Field label={t("wfByoNameLabel")}>
                <input
                  data-testid="wf-byo-name-input"
                  type="text"
                  value={byoName}
                  onChange={(e) => setByoName(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
                />
              </Field>
              <Field label={t("wfByoProviderKindLabel")}>
                <select
                  data-testid="wf-byo-provider-select"
                  value={byoProviderKind}
                  onChange={(e) =>
                    setByoProviderKind(e.target.value === "anthropic" ? "anthropic" : "openai")
                  }
                  className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="openai">{t("wfByoProviderOpenAi")}</option>
                  <option value="anthropic">{t("wfByoProviderAnthropic")}</option>
                </select>
              </Field>
              <Field label={t("wfByoBaseUrlLabel")}>
                <input
                  data-testid="wf-byo-baseurl-input"
                  type="url"
                  value={byoBaseUrl}
                  onChange={(e) => setByoBaseUrl(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("wfByoModelLabel")}>
                <input
                  data-testid="wf-byo-model-input"
                  type="text"
                  value={byoModel}
                  onChange={(e) => setByoModel(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                />
              </Field>
              <div className="md:col-span-2">
                <Field label={t("wfByoApiKeyLabel")}>
                  <input
                    data-testid="wf-byo-apikey-input"
                    type="password"
                    value={byoApiKey}
                    onChange={(e) => setByoApiKey(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                  />
                </Field>
              </div>
            </div>

            <div className="flex justify-end gap-2">
              <Button size="sm" variant="secondary" onClick={() => setByoModalOpen(false)}>
                {t("close")}
              </Button>
              <Button
                size="sm"
                data-testid="wf-byo-save-btn"
                disabled={byoBusy}
                onClick={() => void handleUpsertByoConfig()}
              >
                <Save className="h-3.5 w-3.5" />
                <span>{t("wfByoSaveBtn")}</span>
              </Button>
            </div>
          </div>
        </div>
      )}

      {/* Deploy workflow-runner Modal */}
      {runnerModalOpen && (
        <div
          data-testid="wf-runner-deploy-modal"
          className="fixed inset-0 z-40 flex items-center justify-center bg-slate-950/55 p-4 backdrop-blur-xs"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-lg rounded-2xl border border-slate-200 bg-white p-5 shadow-2xl space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-base font-bold text-slate-900">
                  {t("wfRunnerDeployTitle")}
                </h3>
                <p className="mt-1 text-xs text-slate-600">{t("wfRunnerDeployDesc")}</p>
              </div>
              <button
                type="button"
                onClick={() => setRunnerModalOpen(false)}
                aria-label={t("close")}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-3">
              <Field label={t("wfRunnerTargetHostLabel")}>
                <select
                  data-testid="wf-runner-host-select"
                  value={runnerHostId}
                  onChange={(e) => setRunnerHostId(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="local">{t("wfExecutionHostLocal")}</option>
                  {servers.map((srv) => (
                    <option key={srv.server_id} value={srv.server_id}>
                      {srv.name} ({srv.host})
                    </option>
                  ))}
                </select>
              </Field>
              <Field label={t("wfRunnerPortLabel")}>
                <input
                  data-testid="wf-runner-port-input"
                  type="number"
                  value={runnerPort}
                  onChange={(e) => setRunnerPort(e.target.value)}
                  placeholder="19100"
                  className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("wfRunnerNameLabel")}>
                <input
                  data-testid="wf-runner-name-input"
                  type="text"
                  value={runnerName}
                  onChange={(e) => setRunnerName(e.target.value)}
                  placeholder="wpmmcc-workflow-runner"
                  className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                />
              </Field>
            </div>

            {runnerResult && (
              <div
                data-testid="wf-runner-deploy-result"
                className="space-y-1 rounded-xl border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-950"
              >
                <div>
                  <strong>{t("wfRunnerEndpointLabel")}:</strong>{" "}
                  <code className="font-mono">
                    {runnerResult.endpoint_url ?? runnerResult.endpoint ?? "-"}
                  </code>
                </div>
                <div>
                  <strong>{t("wfRunnerStatusLabel")}:</strong>{" "}
                  {runnerResult.status ?? (runnerResult.healthy ? "healthy" : "deployed")}
                </div>
              </div>
            )}

            <div className="flex justify-end gap-2">
              <Button size="sm" variant="secondary" onClick={() => setRunnerModalOpen(false)}>
                {t("close")}
              </Button>
              <Button
                size="sm"
                data-testid="wf-runner-deploy-submit-btn"
                disabled={runnerBusy}
                onClick={() => {
                  if (runnerHostId !== "local") {
                    setRunnerRemoteConfirmOpen(true);
                  } else {
                    void executeDeployRunner();
                  }
                }}
              >
                <Rocket className="h-3.5 w-3.5" />
                <span>{t("wfRunnerDeployBtn")}</span>
              </Button>
            </div>
          </div>
        </div>
      )}

      <ConfirmL3Modal
        open={runnerRemoteConfirmOpen}
        title={t("wfRunnerDeployRemoteConfirmTitle")}
        description={t("wfRunnerDeployRemoteConfirmDesc", { host: runnerHostId })}
        targetSummary={`${runnerHostId} (${activeWorkspace.workspace_id})`}
        confirmLabel={t("wfRunnerDeployBtn")}
        busy={runnerBusy}
        onCancel={() => setRunnerRemoteConfirmOpen(false)}
        onConfirm={() => void executeDeployRunner()}
      />
    </div>
  );
}
