import "./ts-loader.mjs";

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider, MESSAGES } = await import("../src/i18n.tsx");
const { createDefaultPersonalWorkspace } = await import(
  "../src/controllers/fadeWorkspaceController.ts"
);
const { GLOBAL_VIEWS, visibleGlobalViewsForWorkspace } = await import(
  "../src/shell/navigation.ts"
);
const { default: AppChrome } = await import("../src/shell/AppChrome.tsx");
const { default: WorkflowsView } = await import("../src/views/WorkflowsView.tsx");
const { ALL_WORKFLOW_NODE_META, hasWorkflowCycle } = await import(
  "../src/components/WorkflowCanvas.tsx"
);

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(createElement(I18nProvider, { initialLocale: locale }, element));
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DESKTOP_DIR = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(DESKTOP_DIR, "../..");
const DESKTOP_SRC_DIR = path.join(DESKTOP_DIR, "src");
const I18N_FILE = path.join(DESKTOP_SRC_DIR, "i18n.tsx");
const PROTOCOL_LIB_RS = path.join(REPO_ROOT, "crates/protocol/src/lib.rs");
const BRIDGE_TS = path.join(DESKTOP_DIR, "src/services/bridge.ts");
const BINDINGS_TS = path.join(DESKTOP_DIR, "src/bindings.ts");

const CJK_RE = /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3001-\u303f\uff01-\uffef]/;
const SOURCE_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs"]);

const EXPECTED_15_NODE_KINDS = [
  "trigger_manual",
  "trigger_cron",
  "trigger_webhook",
  "app_container",
  "app_shortcut",
  "app_data_connection",
  "app_project_output",
  "agent",
  "skill",
  "container_action",
  "n8n",
  "node_red",
  "condition",
  "agent_decision",
  "byo_model_decision",
];

function toSnakeCase(variantName) {
  return variantName.replace(/(?<!^)(?=[A-Z])/g, "_").toLowerCase();
}

function collectSourceFiles(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectSourceFiles(full));
    } else if (entry.isFile() && SOURCE_EXTS.has(path.extname(entry.name))) {
      results.push(full);
    }
  }
  results.sort();
  return results;
}

function scriptKindFor(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === ".tsx") return ts.ScriptKind.TSX;
  if (ext === ".jsx") return ts.ScriptKind.JSX;
  if (ext === ".js" || ext === ".mjs") return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

test("2C-CONTRACT-01: bridge.ts PURE_READ_REQUEST_COMMANDS matches protocol L0Read+Ui with Phase 2C commands", () => {
  const protoText = fs.readFileSync(PROTOCOL_LIB_RS, "utf8");
  const bridgeText = fs.readFileSync(BRIDGE_TS, "utf8");
  const bindingsText = fs.readFileSync(BINDINGS_TS, "utf8");

  const surfaceHasUi = new Map();
  for (const [, name, body] of protoText.matchAll(
    /pub\s+const\s+(SURFACES_[A-Z0-9_]+)\s*:\s*&\[CommandSurface\]\s*=\s*&\[([^\]]+)\];/g
  )) {
    surfaceHasUi.set(name, body.includes("CommandSurface::Ui"));
  }

  const descDefs = new Map();
  for (const [, name, body] of protoText.matchAll(
    /const\s+(DESC_[A-Z0-9_]+)\s*:\s*CommandDescriptor\s*=\s*desc\(([^;]+)\);/g
  )) {
    const cidM = body.match(/"([^"]+)"/);
    const permM = body.match(/PermissionLevel::(\w+)/);
    const surfM = body.match(/\b(SURFACES_[A-Z0-9_]+)\b/);
    if (cidM && permM && surfM) {
      descDefs.set(name, {
        commandId: cidM[1],
        permission: permM[1],
        surface: surfM[1],
      });
    }
  }

  const implStart = protoText.indexOf("pub fn descriptor(&self)");
  const implEnd = protoText.indexOf("pub fn command_id(&self)", implStart);
  assert.ok(implStart >= 0 && implEnd > implStart, "Missing CommandRequest::descriptor()");
  const implBlock = protoText.slice(implStart, implEnd);

  const allL0Reads = new Set();
  const uiL0Reads = new Set();
  const mutatingCommands = new Set();
  for (const [, variant, descName] of implBlock.matchAll(
    /Self::([A-Za-z0-9_]+)(?:\s*\{[^}]*\})?\s*=>\s*&(DESC_[A-Z0-9_]+)/g
  )) {
    const info = descDefs.get(descName);
    assert.ok(info, `Missing descriptor definition for ${descName}`);
    const snake = toSnakeCase(variant);
    if (info.permission === "L0Read") {
      allL0Reads.add(snake);
      if (surfaceHasUi.get(info.surface)) {
        uiL0Reads.add(snake);
      }
    } else {
      mutatingCommands.add(snake);
    }
  }

  const tsMatch = bridgeText.match(
    /const\s+PURE_READ_REQUEST_COMMANDS\s*=\s*new\s+Set<string>\(\[(.*?)\]\);/s
  );
  assert.ok(tsMatch, "PURE_READ_REQUEST_COMMANDS not found in bridge.ts");
  const tsPureReads = new Set([...tsMatch[1].matchAll(/"([a-z0-9_]+)"/g)].map((m) => m[1]));

  const missingUiL0 = [...uiL0Reads].filter((cmd) => !tsPureReads.has(cmd)).sort();
  const mutatingInTs = [...tsPureReads].filter((cmd) => mutatingCommands.has(cmd)).sort();
  const unknownInTs = [...tsPureReads]
    .filter((cmd) => !allL0Reads.has(cmd) && !mutatingCommands.has(cmd))
    .sort();

  assert.deepEqual(missingUiL0, [], `Missing L0Read+UI commands: ${missingUiL0.join(", ")}`);
  assert.deepEqual(mutatingInTs, [], `Mutating commands in PURE_READ: ${mutatingInTs.join(", ")}`);
  assert.deepEqual(unknownInTs, [], `Unknown commands in PURE_READ: ${unknownInTs.join(", ")}`);

  for (const pure2C of [
    "workflow_list",
    "workflow_get",
    "workflow_inspect",
    "workflow_run_status",
    "byo_model_config_list",
  ]) {
    assert.ok(tsPureReads.has(pure2C), `${pure2C} must be in PURE_READ_REQUEST_COMMANDS`);
  }

  for (const mutating2C of [
    "workflow_save",
    "workflow_delete",
    "workflow_trigger",
    "workflow_run_cancel",
    "workflow_runner_deploy",
    "byo_model_config_upsert",
  ]) {
    assert.equal(
      tsPureReads.has(mutating2C),
      false,
      `${mutating2C} must NOT be in PURE_READ_REQUEST_COMMANDS`
    );
  }

  for (const symbol of [
    'command: "workflow_list"',
    'command: "workflow_get"',
    'command: "workflow_save"',
    'command: "workflow_delete"',
    'command: "workflow_inspect"',
    'command: "workflow_trigger"',
    'command: "workflow_run_status"',
    'command: "workflow_run_cancel"',
    'command: "workflow_runner_deploy"',
    'command: "byo_model_config_list"',
    'command: "byo_model_config_upsert"',
    "export type WorkflowDefinition =",
    "export type WorkflowNodeKind =",
    "export type WorkflowRunnerDeployReq =",
    "export type ByoModelConfigUpsertReq =",
  ]) {
    assert.ok(bindingsText.includes(symbol), `bindings.ts missing Phase 2C contract: ${symbol}`);
  }
});

test("2C-CONTRACT-02: i18n.tsx maintains 100% ZH/EN parity (>= 2625 keys), Phase 2C keys, and zero CJK outside i18n.tsx", () => {
  const zhKeys = Object.keys(MESSAGES.zh).sort();
  const enKeys = Object.keys(MESSAGES.en).sort();

  assert.ok(
    zhKeys.length >= 2625,
    `Expected >= 2625 i18n keys after Phase 2C, got ${zhKeys.length}`
  );
  assert.deepEqual(
    zhKeys.filter((k) => !(k in MESSAGES.en)),
    [],
    "Keys missing from MESSAGES.en"
  );
  assert.deepEqual(
    enKeys.filter((k) => !(k in MESSAGES.zh)),
    [],
    "Extra keys in MESSAGES.en"
  );

  for (const key of zhKeys) {
    const zhVal = MESSAGES.zh[key];
    const enVal = MESSAGES.en[key];
    assert.ok(zhVal.trim().length > 0, `Empty ZH value for ${key}`);
    assert.ok(enVal.trim().length > 0, `Empty EN value for ${key}`);
    if (key !== "localeSwitchLabel") {
      assert.equal(CJK_RE.test(enVal), false, `EN key ${key} leaked CJK: ${enVal}`);
    }
    const zhVars = [...zhVal.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map((m) => m[1]).sort();
    const enVars = [...enVal.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map((m) => m[1]).sort();
    assert.deepEqual(enVars, zhVars, `Placeholder mismatch for ${key}`);
  }

  for (const key2C of [
    "shellGlobalWorkflows",
    "shellActivityShortWorkflows",
    "wfTitle",
    "wfSubtitle",
    "wfByoOpenBtn",
    "wfByoZeroBuiltinNotice",
    "wfRunnerDeployOpenBtn",
    "wfValidateBtn",
    "wfSaveBtn",
    "wfRunBtn",
    "wfCycleDetectedErr",
    "wfInspectorTitle",
    "wfNodeTriggerManual",
    "wfNodeTriggerCron",
    "wfNodeTriggerWebhook",
    "wfNodeByoModelDecision",
  ]) {
    assert.ok(key2C in MESSAGES.zh && key2C in MESSAGES.en, `Missing 2C i18n key: ${key2C}`);
  }

  const files = collectSourceFiles(DESKTOP_SRC_DIR).filter(
    (filePath) => path.resolve(filePath) !== I18N_FILE
  );
  const violations = [];
  for (const filePath of files) {
    const content = fs.readFileSync(filePath, "utf8");
    const sf = ts.createSourceFile(
      filePath,
      content,
      ts.ScriptTarget.Latest,
      true,
      scriptKindFor(filePath)
    );
    const visit = (node) => {
      if (
        ts.isStringLiteral(node) ||
        ts.isNoSubstitutionTemplateLiteral(node) ||
        ts.isTemplateHead(node) ||
        ts.isTemplateMiddle(node) ||
        ts.isTemplateTail(node) ||
        ts.isJsxText(node)
      ) {
        if (CJK_RE.test(node.text)) {
          const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
          violations.push(`${path.relative(DESKTOP_SRC_DIR, filePath)}:${line + 1}: ${node.text}`);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  assert.deepEqual(violations, [], `Hardcoded CJK outside i18n.tsx:\n${violations.join("\n")}`);
});

test("2C-UI-01: navigation.ts and AppChrome expose workflows as top-level primary navigation entry", () => {
  assert.ok(
    GLOBAL_VIEWS.some((v) => v.id === "workflows"),
    "GLOBAL_VIEWS must include workflows"
  );
  assert.ok(
    visibleGlobalViewsForWorkspace(false).some((v) => v.id === "workflows"),
    "Personal workspace must show workflows activity"
  );
  assert.ok(
    visibleGlobalViewsForWorkspace(true).some((v) => v.id === "workflows"),
    "Organization workspace must show workflows activity"
  );

  for (const locale of ["zh", "en"]) {
    const chromeHtml = renderWithLocale(
      locale,
      createElement(AppChrome, {
        activeGlobal: "workflows",
        l3PendingCount: 0,
        cloudLoggedIn: false,
        runningServicesCount: 0,
        ownerDegraded: false,
        ownerStatusReason: null,
        profileLabel: "default",
        onSelectGlobal: () => {},
        onToggleRunningServices: () => {},
        onToggleLocale: () => {},
        sidePanel: createElement("div", null, "side"),
        topBar: createElement("div", null, "top"),
        children: createElement("div", null, "wf-body"),
      })
    );
    assert.ok(chromeHtml.includes('data-testid="activity-btn-workflows"'));
    if (locale === "en") {
      const stripped = chromeHtml.replaceAll(MESSAGES.en.localeSwitchLabel, "");
      assert.equal(CJK_RE.test(stripped), false, "EN AppChrome leaked CJK");
    }
  }
});

test("2C-UI-02: WorkflowsView & WorkflowCanvas cover all 15 node kinds, cycle helper, BYO zero-builtin notice, and live run inspector", () => {
  const actualKinds = ALL_WORKFLOW_NODE_META.map((m) => m.kind);
  assert.equal(actualKinds.length, 15, "ALL_WORKFLOW_NODE_META must define exact 15 node kinds");
  assert.deepEqual(
    [...actualKinds].sort(),
    [...EXPECTED_15_NODE_KINDS].sort(),
    "ALL_WORKFLOW_NODE_META kind mismatch"
  );

  // Cyclic DAG helper check
  const n1 = { node_id: "n1", kind: "trigger_manual", label: "A", position_x: 0, position_y: 0, config: {}, retry_count: 0 };
  const n2 = { node_id: "n2", kind: "condition", label: "B", position_x: 100, position_y: 0, config: {}, retry_count: 0 };
  assert.equal(
    hasWorkflowCycle([n1, n2], [{ edge_id: "e1", source: "n1", target: "n2" }]),
    false
  );
  assert.equal(
    hasWorkflowCycle(
      [n1, n2],
      [
        { edge_id: "e1", source: "n1", target: "n2" },
        { edge_id: "e2", source: "n2", target: "n1" },
      ]
    ),
    true
  );

  const personal = createDefaultPersonalWorkspace();
  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(WorkflowsView, {
        activeWorkspace: personal,
        refreshToken: 0,
      })
    );
    for (const tid of [
      "workflows-workbench",
      "wf-byo-open-btn",
      "wf-runner-deploy-open-btn",
      "wf-create-btn",
      "wf-validate-btn",
      "wf-save-btn",
      "wf-run-btn",
      "wf-palette",
      "wf-reactflow-canvas",
      "wf-inspector",
      "wf-node-inspector",
    ]) {
      assert.ok(html.includes(`data-testid="${tid}"`), `WorkflowsView missing testid: ${tid}`);
    }
    for (const kind of EXPECTED_15_NODE_KINDS) {
      assert.ok(
        html.includes(`data-testid="wf-palette-node-${kind}"`),
        `WorkflowsView palette missing node kind: ${kind}`
      );
    }
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN WorkflowsView leaked CJK");
    }
  }

  const wfSrc = fs.readFileSync(path.join(DESKTOP_DIR, "src/views/WorkflowsView.tsx"), "utf8");
  for (const marker of [
    "wf-byo-modal",
    "wf-byo-zero-builtin-notice",
    "wfByoZeroBuiltinNotice",
    "wf-runner-deploy-modal",
    "wf-run-node-log-",
    "wfCycleDetectedErr",
    "workflow_save",
    "workflow_trigger",
    "workflow_run_status",
    "byo_model_config_upsert",
    "workflow_runner_deploy",
  ]) {
    assert.ok(wfSrc.includes(marker), `WorkflowsView missing 2C marker: ${marker}`);
  }
});
