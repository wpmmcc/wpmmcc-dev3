import { useCallback, useEffect, useMemo, useRef, type DragEvent } from "react";
import {
  Background,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
  type Connection,
  type Edge,
  type Node,
  type NodeProps,
  type NodeTypes,
  type OnEdgesChange,
  type OnNodesChange,
} from "@xyflow/react";
import {
  Bot,
  Boxes,
  BrainCircuit,
  Clock,
  Container,
  Database,
  GitBranch,
  Globe,
  Link2,
  Package,
  Play,
  Sparkles,
  Webhook,
  Workflow,
  Zap,
  type LucideIcon,
} from "lucide-react";
import { useI18n, type MessageKey } from "../i18n";

if (typeof document !== "undefined") {
  // @ts-expect-error Vite bundles this local CSS into dist/assets while Node SSR skips CSS imports
  void import("@xyflow/react/dist/style.css");
}

export type WorkflowNodeKind =
  | "trigger_manual"
  | "trigger_cron"
  | "trigger_webhook"
  | "app_container"
  | "app_shortcut"
  | "app_data_connection"
  | "app_project_output"
  | "agent"
  | "skill"
  | "container_action"
  | "n8n"
  | "node_red"
  | "condition"
  | "agent_decision"
  | "byo_model_decision";

export interface WorkflowTriggerSpecDto {
  trigger_id: string;
  kind: WorkflowNodeKind;
  enabled: boolean;
  cron_expr?: string | null;
  webhook_path?: string | null;
  config: Record<string, unknown>;
}

export interface WorkflowNodeDto {
  node_id: string;
  kind: WorkflowNodeKind;
  label: string;
  position_x: number;
  position_y: number;
  config: Record<string, unknown>;
  timeout_secs?: number | null;
  retry_count: number;
}

export interface WorkflowEdgeDto {
  edge_id: string;
  source: string;
  target: string;
  source_handle?: string | null;
  condition_expr?: string | null;
}

export interface WorkflowDefinitionDto {
  schema_version: number;
  workflow_id: string;
  workspace_id: string;
  name: string;
  description: string;
  nodes: WorkflowNodeDto[];
  edges: WorkflowEdgeDto[];
  triggers: WorkflowTriggerSpecDto[];
  target_execution_host: string;
  created_at: string;
  updated_at: string;
}

export interface WorkflowNodeRunLogDto {
  node_id: string;
  kind: WorkflowNodeKind;
  status: string;
  latency_ms: number;
  output: unknown;
  redacted_log: string;
  error_code?: string | null;
  error_message?: string | null;
  started_at: string;
  finished_at?: string | null;
}

export interface WorkflowRunRecordDto {
  run_id: string;
  workflow_id: string;
  workspace_id: string;
  trigger_kind: string;
  target_execution_host: string;
  status: string;
  node_logs: WorkflowNodeRunLogDto[];
  final_output?: unknown;
  error_code?: string | null;
  error_message?: string | null;
  started_at: string;
  finished_at?: string | null;
}

export interface PaletteNodeMeta {
  kind: WorkflowNodeKind;
  labelKey: MessageKey;
  category: "triggers" | "apps" | "ecosystem" | "control_ai";
  accentClass: string;
  icon: LucideIcon;
}

export const ALL_WORKFLOW_NODE_META: readonly PaletteNodeMeta[] = [
  {
    kind: "trigger_manual",
    labelKey: "wfNodeTriggerManual",
    category: "triggers",
    accentClass: "border-sky-300 bg-sky-50 text-sky-900",
    icon: Play,
  },
  {
    kind: "trigger_cron",
    labelKey: "wfNodeTriggerCron",
    category: "triggers",
    accentClass: "border-sky-300 bg-sky-50 text-sky-900",
    icon: Clock,
  },
  {
    kind: "trigger_webhook",
    labelKey: "wfNodeTriggerWebhook",
    category: "triggers",
    accentClass: "border-sky-300 bg-sky-50 text-sky-900",
    icon: Webhook,
  },
  {
    kind: "app_container",
    labelKey: "wfNodeAppContainer",
    category: "apps",
    accentClass: "border-emerald-300 bg-emerald-50 text-emerald-900",
    icon: Container,
  },
  {
    kind: "app_shortcut",
    labelKey: "wfNodeAppShortcut",
    category: "apps",
    accentClass: "border-emerald-300 bg-emerald-50 text-emerald-900",
    icon: Zap,
  },
  {
    kind: "app_data_connection",
    labelKey: "wfNodeAppDataConnection",
    category: "apps",
    accentClass: "border-emerald-300 bg-emerald-50 text-emerald-900",
    icon: Database,
  },
  {
    kind: "app_project_output",
    labelKey: "wfNodeAppProjectOutput",
    category: "apps",
    accentClass: "border-emerald-300 bg-emerald-50 text-emerald-900",
    icon: Package,
  },
  {
    kind: "agent",
    labelKey: "wfNodeAgent",
    category: "ecosystem",
    accentClass: "border-indigo-300 bg-indigo-50 text-indigo-900",
    icon: Bot,
  },
  {
    kind: "skill",
    labelKey: "wfNodeSkill",
    category: "ecosystem",
    accentClass: "border-indigo-300 bg-indigo-50 text-indigo-900",
    icon: Sparkles,
  },
  {
    kind: "container_action",
    labelKey: "wfNodeContainerAction",
    category: "ecosystem",
    accentClass: "border-indigo-300 bg-indigo-50 text-indigo-900",
    icon: Boxes,
  },
  {
    kind: "n8n",
    labelKey: "wfNodeN8n",
    category: "ecosystem",
    accentClass: "border-orange-300 bg-orange-50 text-orange-900",
    icon: Workflow,
  },
  {
    kind: "node_red",
    labelKey: "wfNodeNodeRed",
    category: "ecosystem",
    accentClass: "border-rose-300 bg-rose-50 text-rose-900",
    icon: Globe,
  },
  {
    kind: "condition",
    labelKey: "wfNodeCondition",
    category: "control_ai",
    accentClass: "border-amber-300 bg-amber-50 text-amber-950",
    icon: GitBranch,
  },
  {
    kind: "agent_decision",
    labelKey: "wfNodeAgentDecision",
    category: "control_ai",
    accentClass: "border-violet-300 bg-violet-50 text-violet-900",
    icon: BrainCircuit,
  },
  {
    kind: "byo_model_decision",
    labelKey: "wfNodeByoModelDecision",
    category: "control_ai",
    accentClass: "border-fuchsia-300 bg-fuchsia-50 text-fuchsia-900",
    icon: Link2,
  },
];

export const WORKFLOW_NODE_PALETTE_GROUPS: ReadonlyArray<{
  category: PaletteNodeMeta["category"];
  titleKey: MessageKey;
  items: readonly PaletteNodeMeta[];
}> = [
  {
    category: "triggers",
    titleKey: "wfPaletteTriggers",
    items: ALL_WORKFLOW_NODE_META.filter((m) => m.category === "triggers"),
  },
  {
    category: "apps",
    titleKey: "wfPaletteApps",
    items: ALL_WORKFLOW_NODE_META.filter((m) => m.category === "apps"),
  },
  {
    category: "ecosystem",
    titleKey: "wfPaletteEcosystem",
    items: ALL_WORKFLOW_NODE_META.filter((m) => m.category === "ecosystem"),
  },
  {
    category: "control_ai",
    titleKey: "wfPaletteControlAi",
    items: ALL_WORKFLOW_NODE_META.filter((m) => m.category === "control_ai"),
  },
];

export function getNodeMeta(kind: WorkflowNodeKind): PaletteNodeMeta {
  return ALL_WORKFLOW_NODE_META.find((m) => m.kind === kind) ?? ALL_WORKFLOW_NODE_META[0];
}

export function isTriggerNodeKind(kind: WorkflowNodeKind): boolean {
  return kind === "trigger_manual" || kind === "trigger_cron" || kind === "trigger_webhook";
}

export function defaultConfigForKind(kind: WorkflowNodeKind): Record<string, unknown> {
  switch (kind) {
    case "trigger_manual":
      return { input_schema: { type: "object" } };
    case "trigger_cron":
      return { cron_expr: "*/15 * * * *", timezone: "UTC" };
    case "trigger_webhook":
      return { webhook_path: "/hooks/workflow", method: "POST" };
    case "app_container":
      return { container_id: "", action: "status" };
    case "app_shortcut":
      return { shortcut_id: "", args: [] };
    case "app_data_connection":
      return { connection_id: "", tool_name: "", params: {} };
    case "app_project_output":
      return { project_id: "", output_path: "", format: "json" };
    case "agent":
      return { agent_id: "claude-code", prompt: "", output_format: "text" };
    case "skill":
      return { skill_id: "", instructions: "", inputs: {} };
    case "container_action":
      return { container_id: "", action: "status", command: [] };
    case "n8n":
      return { webhook_url: "", method: "POST", payload: {} };
    case "node_red":
      return { endpoint_url: "", method: "POST", payload: {} };
    case "condition":
      return { expression: "true", true_route: "true", false_route: "false" };
    case "agent_decision":
      return {
        agent_id: "claude-code",
        prompt: "",
        output_schema: {
          type: "object",
          required: ["route_key"],
          properties: {
            route_key: { type: "string" },
            reason: { type: "string" },
          },
        },
        route_keys: ["approve", "reject"],
      };
    case "byo_model_decision":
      return {
        byo_model_config_id: "",
        system_prompt: "",
        prompt: "",
        output_schema: {
          type: "object",
          required: ["route_key"],
          properties: {
            route_key: { type: "string" },
            confidence: { type: "number" },
          },
        },
        route_keys: ["approve", "reject"],
      };
  }
}

export function resolveSourceHandlesForNode(node: WorkflowNodeDto): string[] {
  if (node.kind === "condition") {
    const tRoute =
      typeof node.config.true_route === "string" && node.config.true_route.trim()
        ? node.config.true_route.trim()
        : "true";
    const fRoute =
      typeof node.config.false_route === "string" && node.config.false_route.trim()
        ? node.config.false_route.trim()
        : "false";
    return tRoute === fRoute ? [tRoute] : [tRoute, fRoute];
  }
  if (node.kind === "agent_decision" || node.kind === "byo_model_decision") {
    const raw = Array.isArray(node.config.route_keys)
      ? node.config.route_keys.filter((v): v is string => typeof v === "string" && v.trim().length > 0)
      : [];
    const dedup = Array.from(new Set(raw.map((s) => s.trim())));
    if (!dedup.includes("default")) {
      dedup.push("default");
    }
    return dedup;
  }
  return ["default"];
}

/** Kahn topological cycle detector (mirrors Rust DAG validation for immediate UI feedback). */
export function hasWorkflowCycle(
  nodes: readonly WorkflowNodeDto[],
  edges: readonly WorkflowEdgeDto[]
): boolean {
  const ids = new Set(nodes.map((n) => n.node_id));
  const inDegree = new Map<string, number>();
  const adj = new Map<string, string[]>();
  for (const id of ids) {
    inDegree.set(id, 0);
    adj.set(id, []);
  }
  for (const edge of edges) {
    if (!ids.has(edge.source) || !ids.has(edge.target)) continue;
    if (edge.source === edge.target) return true;
    adj.get(edge.source)?.push(edge.target);
    inDegree.set(edge.target, (inDegree.get(edge.target) ?? 0) + 1);
  }
  const queue: string[] = [];
  for (const [id, deg] of inDegree.entries()) {
    if (deg === 0) queue.push(id);
  }
  let visited = 0;
  while (queue.length > 0) {
    const curr = queue.shift()!;
    visited += 1;
    for (const next of adj.get(curr) ?? []) {
      const nextDeg = (inDegree.get(next) ?? 0) - 1;
      inDegree.set(next, nextDeg);
      if (nextDeg === 0) queue.push(next);
    }
  }
  return visited !== ids.size;
}

export function extractTriggersFromNodes(
  nodes: readonly WorkflowNodeDto[]
): WorkflowTriggerSpecDto[] {
  return nodes
    .filter((n) => isTriggerNodeKind(n.kind))
    .map((n) => ({
      trigger_id: `trg_${n.node_id}`,
      kind: n.kind,
      enabled: true,
      cron_expr:
        n.kind === "trigger_cron" && typeof n.config.cron_expr === "string"
          ? n.config.cron_expr
          : null,
      webhook_path:
        n.kind === "trigger_webhook" && typeof n.config.webhook_path === "string"
          ? n.config.webhook_path
          : null,
      config: n.config ?? {},
    }));
}

interface DagNodeData extends Record<string, unknown> {
  wfNode: WorkflowNodeDto;
  runLog?: WorkflowNodeRunLogDto;
  kindLabel: string;
}

function statusPillClasses(status: string): string {
  switch (status) {
    case "succeeded":
      return "bg-emerald-100 text-emerald-800 border-emerald-300";
    case "running":
      return "bg-blue-100 text-blue-800 border-blue-300";
    case "failed":
      return "bg-rose-100 text-rose-800 border-rose-300";
    case "cancelled":
    case "skipped":
      return "bg-amber-100 text-amber-800 border-amber-300";
    default:
      return "bg-ink-100 text-ink-700 border-ink-200";
  }
}

function WorkflowDagNode({ data, selected }: NodeProps<Node<DagNodeData>>) {
  const { wfNode, runLog, kindLabel } = data;
  const meta = getNodeMeta(wfNode.kind);
  const Icon = meta.icon;
  const sourceHandles = resolveSourceHandlesForNode(wfNode);
  const isMultiHandle = sourceHandles.length > 1;

  return (
    <div
      data-testid={`wf-canvas-node-${wfNode.node_id}`}
      className={`min-w-[210px] max-w-[260px] rounded-xl border bg-white px-3 py-2.5 shadow-sm transition ${
        selected ? "border-accent ring-2 ring-accent/25" : "border-ink-200"
      }`}
    >
      {!isTriggerNodeKind(wfNode.kind) && (
        <Handle
          type="target"
          position={Position.Left}
          className="!h-2.5 !w-2.5 !border-2 !border-white !bg-ink-500"
        />
      )}

      <div className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-1.5">
          <span
            className={`inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-lg border ${meta.accentClass}`}
          >
            <Icon className="h-3.5 w-3.5" />
          </span>
          <div className="min-w-0">
            <div className="truncate text-xs font-semibold text-ink-900">
              {wfNode.label || kindLabel}
            </div>
            <div className="truncate text-[10px] text-ink-500">{kindLabel}</div>
          </div>
        </div>
        {runLog && (
          <span
            className={`shrink-0 rounded-full border px-1.5 py-0.5 text-[10px] font-semibold ${statusPillClasses(runLog.status)}`}
          >
            {runLog.status}
          </span>
        )}
      </div>

      {runLog && (
        <div className="mt-1.5 flex items-center justify-between border-t border-ink-100 pt-1 text-[10px] font-mono text-ink-500">
          <span>{wfNode.node_id}</span>
          <span>{runLog.latency_ms} ms</span>
        </div>
      )}

      {isMultiHandle ? (
        <div className="mt-2 space-y-1 border-t border-ink-100 pt-1.5">
          {sourceHandles.map((handleId, idx) => {
            const topPct = ((idx + 1) / (sourceHandles.length + 1)) * 100;
            return (
              <div
                key={handleId}
                className="relative flex items-center justify-end pr-2 text-[10px] font-mono text-ink-600"
              >
                <span>{handleId}</span>
                <Handle
                  id={handleId}
                  type="source"
                  position={Position.Right}
                  style={{ top: `${Math.round(topPct)}%` }}
                  className="!h-2.5 !w-2.5 !border-2 !border-white !bg-accent"
                />
              </div>
            );
          })}
        </div>
      ) : (
        <Handle
          id={sourceHandles[0] ?? "default"}
          type="source"
          position={Position.Right}
          className="!h-2.5 !w-2.5 !border-2 !border-white !bg-accent"
        />
      )}
    </div>
  );
}

const NODE_TYPES: NodeTypes = {
  workflowDagNode: WorkflowDagNode as NodeTypes[string],
};

export interface WorkflowCanvasProps {
  nodes: readonly WorkflowNodeDto[];
  edges: readonly WorkflowEdgeDto[];
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  runLogsByNodeId: Record<string, WorkflowNodeRunLogDto>;
  onChangeNodes: (next: WorkflowNodeDto[]) => void;
  onChangeEdges: (next: WorkflowEdgeDto[]) => void;
  onSelectNode: (nodeId: string | null) => void;
  onSelectEdge: (edgeId: string | null) => void;
  onDropAddNode: (kind: WorkflowNodeKind, x: number, y: number) => void;
}

function WorkflowCanvasInner({
  nodes,
  edges,
  selectedNodeId,
  selectedEdgeId,
  runLogsByNodeId,
  onChangeNodes,
  onChangeEdges,
  onSelectNode,
  onSelectEdge,
  onDropAddNode,
}: WorkflowCanvasProps) {
  const { t } = useI18n();
  const wrapperRef = useRef<HTMLDivElement | null>(null);
  const { screenToFlowPosition } = useReactFlow();

  const rfNodes = useMemo<Node<DagNodeData>[]>(
    () =>
      nodes.map((n) => ({
        id: n.node_id,
        type: "workflowDagNode",
        position: { x: n.position_x, y: n.position_y },
        selected: n.node_id === selectedNodeId,
        data: {
          wfNode: n,
          runLog: runLogsByNodeId[n.node_id],
          kindLabel: t(getNodeMeta(n.kind).labelKey),
        },
      })),
    [nodes, selectedNodeId, runLogsByNodeId, t]
  );

  const rfEdges = useMemo<Edge[]>(
    () =>
      edges.map((e) => {
        const label =
          e.condition_expr?.trim() ||
          (e.source_handle && e.source_handle !== "default" ? e.source_handle : undefined);
        return {
          id: e.edge_id,
          source: e.source,
          target: e.target,
          sourceHandle: e.source_handle ?? "default",
          selected: e.edge_id === selectedEdgeId,
          label,
          markerEnd: { type: MarkerType.ArrowClosed, width: 16, height: 16 },
          style:
            e.edge_id === selectedEdgeId
              ? { stroke: "#2563eb", strokeWidth: 2.2 }
              : { stroke: "#64748b", strokeWidth: 1.6 },
        };
      }),
    [edges, selectedEdgeId]
  );

  const handleNodesChange = useCallback<OnNodesChange<Node<DagNodeData>>>(
    (changes) => {
      const updated = changes.applyTo(rfNodes);
      const byId = new Map(updated.map((n) => [n.id, n]));
      const nextNodes: WorkflowNodeDto[] = [];
      for (const orig of nodes) {
        const rf = byId.get(orig.node_id);
        if (!rf) continue;
        nextNodes.push({
          ...orig,
          position_x: Math.round(rf.position.x),
          position_y: Math.round(rf.position.y),
        });
      }
      onChangeNodes(nextNodes);
    },
    [nodes, rfNodes, onChangeNodes]
  );

  const handleEdgesChange = useCallback<OnEdgesChange<Edge>>(
    (changes) => {
      const updated = changes.applyTo(rfEdges);
      const keptIds = new Set(updated.map((e) => e.id));
      onChangeEdges(edges.filter((e) => keptIds.has(e.edge_id)));
    },
    [edges, rfEdges, onChangeEdges]
  );

  const handleConnect = useCallback(
    (connection: Connection) => {
      if (!connection.source || !connection.target) return;
      const sourceHandle = connection.sourceHandle ?? "default";
      const duplicate = edges.some(
        (e) =>
          e.source === connection.source &&
          e.target === connection.target &&
          (e.source_handle ?? "default") === sourceHandle
      );
      if (duplicate) return;
      const newEdge: WorkflowEdgeDto = {
        edge_id: `edge_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
        source: connection.source,
        target: connection.target,
        source_handle: sourceHandle,
        condition_expr: null,
      };
      onChangeEdges([...edges, newEdge]);
      onSelectEdge(newEdge.edge_id);
      onSelectNode(null);
    },
    [edges, onChangeEdges, onSelectEdge, onSelectNode]
  );

  const handleDragOver = useCallback((event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    event.dataTransfer.dropEffect = "move";
  }, []);

  const handleDrop = useCallback(
    (event: DragEvent<HTMLDivElement>) => {
      event.preventDefault();
      const rawKind = event.dataTransfer.getData("application/x-wpmmcc-wf-kind");
      if (!rawKind) return;
      const meta = ALL_WORKFLOW_NODE_META.find((m) => m.kind === rawKind);
      if (!meta) return;
      const pos = screenToFlowPosition({ x: event.clientX, y: event.clientY });
      onDropAddNode(meta.kind, Math.round(pos.x), Math.round(pos.y));
    },
    [onDropAddNode, screenToFlowPosition]
  );

  useEffect(() => {
    if (selectedNodeId && !nodes.some((n) => n.node_id === selectedNodeId)) {
      onSelectNode(null);
    }
  }, [nodes, selectedNodeId, onSelectNode]);

  return (
    <div
      ref={wrapperRef}
      data-testid="wf-reactflow-canvas"
      onDragOver={handleDragOver}
      onDrop={handleDrop}
      className="h-[460px] w-full overflow-hidden rounded-xl border border-ink-200 bg-slate-50"
    >
      <ReactFlow
        nodes={rfNodes}
        edges={rfEdges}
        nodeTypes={NODE_TYPES}
        onNodesChange={handleNodesChange}
        onEdgesChange={handleEdgesChange}
        onConnect={handleConnect}
        onNodeClick={(_ev, node) => {
          onSelectNode(node.id);
          onSelectEdge(null);
        }}
        onEdgeClick={(_ev, edge) => {
          onSelectEdge(edge.id);
          onSelectNode(null);
        }}
        onPaneClick={() => {
          onSelectNode(null);
          onSelectEdge(null);
        }}
        fitView
        deleteKeyCode={["Backspace", "Delete"]}
        ariaLabelConfig={{
          "controls.ariaLabel": t("wfControlsAriaLabel"),
          "controls.zoomIn.ariaLabel": t("wfControlsZoomIn"),
          "controls.zoomOut.ariaLabel": t("wfControlsZoomOut"),
          "controls.fitView.ariaLabel": t("wfControlsFitView"),
          "controls.interactive.ariaLabel": t("wfControlsToggleInteractive"),
        }}
        proOptions={{ hideAttribution: true }}
      >
        <Background gap={18} size={1} color="#cbd5e1" />
        <Controls aria-label={t("wfControlsAriaLabel")} />
        <MiniMap pannable zoomable />
      </ReactFlow>
    </div>
  );
}

export default function WorkflowCanvas(props: WorkflowCanvasProps) {
  return (
    <ReactFlowProvider>
      <WorkflowCanvasInner {...props} />
    </ReactFlowProvider>
  );
}
