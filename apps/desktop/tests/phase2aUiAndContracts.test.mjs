import "./ts-loader.mjs";

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider, MESSAGES } = await import("../src/i18n.tsx");
const { createDefaultPersonalWorkspace } = await import(
  "../src/controllers/fadeWorkspaceController.ts"
);
const { default: FadeAppsCenterView } = await import("../src/views/FadeAppsCenterView.tsx");
const { default: FadeTasksCenterView } = await import("../src/views/FadeTasksCenterView.tsx");
const { default: VaultUnlockModal } = await import("../src/components/VaultUnlockModal.tsx");
const { default: DeployContinuationModal } = await import(
  "../src/components/DeployContinuationModal.tsx"
);
const { default: SettingsView } = await import("../src/views/SettingsView.tsx");

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(createElement(I18nProvider, { initialLocale: locale }, element));
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DESKTOP_DIR = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(DESKTOP_DIR, "../..");
const PROTOCOL_LIB_RS = path.join(REPO_ROOT, "crates/protocol/src/lib.rs");
const BRIDGE_TS = path.join(DESKTOP_DIR, "src/services/bridge.ts");
const BINDINGS_TS = path.join(DESKTOP_DIR, "src/bindings.ts");

const CJK_RE = /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3001-\u303f\uff01-\uffef]/;

function toSnakeCase(variantName) {
  return variantName.replace(/(?<!^)(?=[A-Z])/g, "_").toLowerCase();
}

test("2A-CONTRACT-01: bridge.ts PURE_READ_REQUEST_COMMANDS exactly matches protocol L0Read + Ui commands (zero mutating commands)", () => {
  const protoText = fs.readFileSync(PROTOCOL_LIB_RS, "utf8");
  const bridgeText = fs.readFileSync(BRIDGE_TS, "utf8");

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
  assert.ok(implStart >= 0 && implEnd > implStart, "Could not locate CommandRequest::descriptor()");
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

  assert.deepEqual(
    missingUiL0,
    [],
    `L0Read+UI commands missing from PURE_READ_REQUEST_COMMANDS: ${missingUiL0.join(", ")}`
  );
  assert.deepEqual(
    mutatingInTs,
    [],
    `Mutating L1/L2/L3 commands MUST NOT appear in PURE_READ_REQUEST_COMMANDS: ${mutatingInTs.join(", ")}`
  );
  assert.deepEqual(
    unknownInTs,
    [],
    `Unknown/non-UI commands in PURE_READ_REQUEST_COMMANDS: ${unknownInTs.join(", ")}`
  );

  // Explicit 2A spot-checks: L0Read 2A commands are pure-read, mutating 2A commands are excluded.
  for (const pureRead2A of [
    "vault_status",
    "fade_task_project_kanban_summary",
    "data_connection_list",
  ]) {
    assert.ok(tsPureReads.has(pureRead2A), `${pureRead2A} must be in PURE_READ_REQUEST_COMMANDS`);
  }
  for (const mutating2A of [
    "vault_unlock",
    "vault_lock",
    "vault_set_master_password",
    "fade_app_register_typed",
    "task_agent_launch",
    "deploy_continuation_confirm_app",
    "ade_task_claim",
    "ade_task_progress",
    "ade_task_submit",
    "deploy_recipe_submit",
  ]) {
    assert.equal(
      tsPureReads.has(mutating2A),
      false,
      `${mutating2A} is mutating and must NOT be in PURE_READ_REQUEST_COMMANDS`
    );
  }
});

test("2A-CONTRACT-02: i18n.tsx maintains 100% ZH/EN key parity, placeholder parity, and Phase 2A key coverage", () => {
  const zhKeys = Object.keys(MESSAGES.zh).sort();
  const enKeys = Object.keys(MESSAGES.en).sort();
  const missingInEn = zhKeys.filter((k) => !(k in MESSAGES.en));
  const extraInEn = enKeys.filter((k) => !(k in MESSAGES.zh));

  assert.deepEqual(missingInEn, [], `Missing EN i18n keys: ${missingInEn.join(", ")}`);
  assert.deepEqual(extraInEn, [], `Extra EN i18n keys: ${extraInEn.join(", ")}`);

  for (const key of zhKeys) {
    const zhVal = MESSAGES.zh[key];
    const enVal = MESSAGES.en[key];
    assert.equal(typeof zhVal, "string");
    assert.equal(typeof enVal, "string");
    assert.ok(zhVal.trim().length > 0, `Empty ZH i18n value for ${key}`);
    assert.ok(enVal.trim().length > 0, `Empty EN i18n value for ${key}`);
    if (key !== "localeSwitchLabel") {
      assert.equal(CJK_RE.test(enVal), false, `EN i18n key ${key} leaks CJK: ${enVal}`);
    }
    const zhVars = [...zhVal.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map((m) => m[1]).sort();
    const enVars = [...enVal.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map((m) => m[1]).sort();
    assert.deepEqual(enVars, zhVars, `Placeholder mismatch for ${key}`);
  }

  const required2AKeys = [
    "fadeAppTypeAll",
    "fadeAppTypeContainerService",
    "fadeAppTypeShortcut",
    "fadeAppTypeDataConnection",
    "fadeAppTypeProjectOutput",
    "fadeAppWorkflowNodeCapableBadge",
    "vaultStatusLabel",
    "vaultUnlockTitle",
    "vaultUnlockBtn",
    "vaultLockBtn",
    "vaultSetPasswordTitle",
    "vaultSetPasswordBtn",
    "vaultKeyringUnavailableHint",
    "tasksCenterTabOps",
    "tasksCenterTabAde",
    "tasksCenterTabKanban",
    "tasksCenterOpenBoardBtn",
    "deployContModalTitle",
    "deployContLaunchHeadlessBtn",
    "deployContAssignMcpBtn",
    "deployContVerifyRedeployBtn",
    "deployContConfirmCreateAppBtn",
    "settingsAutoHandoffLabel",
    "settingsDefaultHandoffAgentLabel",
  ];
  for (const k of required2AKeys) {
    assert.ok(k in MESSAGES.zh && k in MESSAGES.en, `Missing required Phase 2A i18n key: ${k}`);
  }
});

test("2A-CONTRACT-03: bindings.ts includes Phase 2A CommandRequest variants and DTO types", () => {
  const bindingsText = fs.readFileSync(BINDINGS_TS, "utf8");
  for (const symbol of [
    'command: "fade_app_register_typed"',
    'command: "vault_status"',
    'command: "vault_unlock"',
    'command: "vault_lock"',
    'command: "vault_set_master_password"',
    'command: "fade_task_project_kanban_summary"',
    'command: "task_agent_launch"',
    'command: "deploy_continuation_confirm_app"',
    'command: "ade_task_claim"',
    'command: "ade_task_progress"',
    'command: "ade_task_submit"',
    'command: "deploy_recipe_submit"',
    'command: "data_connection_list"',
    "export type FadeAppType =",
    "export type AppShortcutSpec =",
    "export type AppDataConnectionSpec =",
    "export type WorkflowNodeDescriptor =",
  ]) {
    assert.ok(bindingsText.includes(symbol), `bindings.ts missing Phase 2A contract symbol: ${symbol}`);
  }
});

test("2A-UI-01: FadeAppsCenterView exposes 4 App type filter tabs and typed registration toggle without EN CJK leakage", () => {
  const personal = createDefaultPersonalWorkspace();
  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(FadeAppsCenterView, {
        activeWorkspace: personal,
        refreshToken: 0,
        onProjectsChanged: () => {},
        onOpenProjectDir: () => {},
      })
    );
    assert.ok(html.includes('data-testid="fade-apps-register-typed-toggle-btn"'));
    assert.ok(html.includes('data-testid="fade-apps-type-filter-tabs"'));
    for (const filterKey of [
      "all",
      "container_service",
      "shortcut",
      "data_connection",
      "project_output",
    ]) {
      assert.ok(
        html.includes(`data-testid="fade-apps-filter-${filterKey}"`),
        `Missing filter tab ${filterKey}`
      );
    }
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN FadeAppsCenterView leaked CJK characters");
    }
  }
  const src = fs.readFileSync(path.join(DESKTOP_DIR, "src/views/FadeAppsCenterView.tsx"), "utf8");
  assert.ok(src.includes("fade_app_register_typed"), "FadeAppsCenterView must dispatch fade_app_register_typed");
  assert.ok(src.includes("workflow_node_capable"), "FadeAppsCenterView must display workflow node capability");
});

test("2A-UI-02: FadeTasksCenterView exposes Ops/ADE/Kanban tabs, category filters, and read-only Kanban jump", () => {
  const personal = createDefaultPersonalWorkspace();
  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(FadeTasksCenterView, {
        activeWorkspace: personal,
        refreshToken: 0,
        onOpenBoard: () => {},
      })
    );
    assert.ok(html.includes('data-testid="fade-tasks-tabs"'));
    assert.ok(html.includes('data-testid="fade-tasks-tab-ops"'));
    assert.ok(html.includes('data-testid="fade-tasks-tab-ade"'));
    assert.ok(html.includes('data-testid="fade-tasks-tab-kanban"'));
    for (const cat of [
      "deploy_continuation",
      "container_ops",
      "app_ops",
      "workflow_trigger",
      "backup_anomaly",
      "revocation_cleanup",
    ]) {
      assert.ok(html.includes(`data-testid="fade-tasks-ops-filter-${cat}"`));
    }
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN FadeTasksCenterView leaked CJK characters");
    }
  }
  const src = fs.readFileSync(path.join(DESKTOP_DIR, "src/views/FadeTasksCenterView.tsx"), "utf8");
  assert.ok(src.includes("fade_task_project_kanban_summary"));
  assert.ok(src.includes("fade-tasks-kanban-summary-panel"));
  assert.ok(src.includes("onOpenBoard(item.project_dir)"));
});

test("2A-UI-03: VaultUnlockModal handles unlock, set-password, and explicit K18 KeyringUnavailable prompt without silent downgrade", () => {
  const lockedFileVault = {
    backend: "profile_file_vault",
    schema_version: 2,
    master_password_configured: true,
    unlocked: false,
    idle_lock_secs: 900,
    legacy_v1_pending_migration: false,
  };
  const k18HtmlEn = renderWithLocale(
    "en",
    createElement(VaultUnlockModal, {
      open: true,
      initialMode: "unlock",
      vaultStatus: { ...lockedFileVault, backend: "os_keyring" },
      errorCode: "KEYRING_UNAVAILABLE",
      onClose: () => {},
      onSuccess: () => {},
    })
  );
  assert.ok(k18HtmlEn.includes('data-testid="vault-unlock-modal"'));
  assert.ok(k18HtmlEn.includes('data-testid="vault-keyring-unavailable-banner"'));
  assert.ok(k18HtmlEn.includes('data-testid="vault-retry-keyring-btn"'));
  assert.ok(k18HtmlEn.includes('data-testid="vault-switch-file-vault-btn"'));
  assert.ok(k18HtmlEn.includes('data-testid="vault-unlock-passphrase-input"'));
  assert.ok(k18HtmlEn.includes('data-testid="vault-unlock-submit-btn"'));
  assert.equal(CJK_RE.test(k18HtmlEn), false, "EN VaultUnlockModal (unlock) leaked CJK");

  const setPwHtmlEn = renderWithLocale(
    "en",
    createElement(VaultUnlockModal, {
      open: true,
      initialMode: "set_password",
      vaultStatus: lockedFileVault,
      onClose: () => {},
      onSuccess: () => {},
    })
  );
  assert.ok(setPwHtmlEn.includes('data-testid="vault-new-passphrase-input"'));
  assert.ok(setPwHtmlEn.includes('data-testid="vault-confirm-passphrase-input"'));
  assert.ok(setPwHtmlEn.includes('data-testid="vault-set-password-submit-btn"'));
  assert.equal(CJK_RE.test(setPwHtmlEn), false, "EN VaultUnlockModal (set_password) leaked CJK");
});

test("2A-UI-04: DeployContinuationModal renders prefilled ticket fields, Headless/MCP actions, and L3 confirm gate", () => {
  const sampleTicket = {
    task_id: "ttask_p2a_1",
    completed_steps: ["git_clone", "env_probe"],
    stuck_step: "docker_compose_up",
    redacted_log_summary: "Error: port 8080 conflict; token=[REDACTED]",
    acceptance_criteria: ["SEC-001~006 clean", "HTTP 200 ready"],
    repo_url: "https://github.com/example/demo-app.git",
    target_host_id: "local",
    worktree_path: ".wpmmcc-dev/worktrees/ttask_p2a_1",
    assignment_id: "ade_p2a_1",
    app_name: "Demo App",
    host_port: 18080,
  };
  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(DeployContinuationModal, {
        open: true,
        ticket: sampleTicket,
        workspaceId: "personal",
        autoHandedOffAgent: "codex",
        onClose: () => {},
      })
    );
    assert.ok(html.includes('data-testid="deploy-continuation-modal"'));
    assert.ok(html.includes('data-testid="deploy-cont-auto-handoff-banner"'));
    assert.ok(html.includes("https://github.com/example/demo-app.git"));
    assert.ok(html.includes("docker_compose_up"));
    assert.ok(html.includes("git_clone"));
    assert.ok(html.includes("token=[REDACTED]"));
    assert.ok(html.includes("SEC-001~006 clean"));
    assert.ok(html.includes('data-testid="deploy-cont-agent-select"'));
    assert.ok(html.includes('data-testid="deploy-cont-launch-headless-btn"'));
    assert.ok(html.includes('data-testid="deploy-cont-assign-mcp-btn"'));
    assert.ok(html.includes('data-testid="deploy-cont-verify-redeploy-btn"'));
    assert.ok(html.includes('data-testid="deploy-cont-confirm-create-app-btn"'));
    assert.match(html, /data-testid="deploy-cont-confirm-create-app-btn"[^>]*disabled=""/);
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN DeployContinuationModal leaked CJK");
    }
  }
});

test("2A-UI-05: SettingsView exposes Personal Vault status/controls and Git deploy failure auto-handoff toggle", () => {
  const lockedFileVault = {
    backend: "profile_file_vault",
    schema_version: 2,
    master_password_configured: true,
    unlocked: false,
    idle_lock_secs: 900,
    legacy_v1_pending_migration: false,
  };
  const unlockedFileVault = { ...lockedFileVault, unlocked: true };

  for (const locale of ["zh", "en"]) {
    const lockedHtml = renderWithLocale(
      locale,
      createElement(SettingsView, {
        refreshToken: 0,
        profileInfo: null,
        activeSettingsTab: "system",
        ownerStatus: null,
        ownerActionBusy: false,
        diagBusy: false,
        diagReport: null,
        vaultStatus: lockedFileVault,
        onRestartOwner: () => {},
        onExportDiagnostics: () => {},
        onSelectProjectDir: () => {},
        onProjectsChanged: () => {},
      })
    );
    assert.ok(lockedHtml.includes('data-testid="settings-vault-panel"'));
    assert.ok(lockedHtml.includes('data-testid="settings-vault-unlock-btn"'));
    assert.ok(lockedHtml.includes('data-testid="settings-vault-set-password-btn"'));
    assert.ok(lockedHtml.includes('data-testid="settings-auto-handoff-panel"'));
    assert.ok(lockedHtml.includes('data-testid="settings-auto-handoff-checkbox"'));
    assert.ok(lockedHtml.includes('data-testid="settings-default-handoff-agent-select"'));
    assert.ok(lockedHtml.includes('data-testid="settings-auto-handoff-save-btn"'));
    if (locale === "en") {
      assert.equal(CJK_RE.test(lockedHtml), false, "EN SettingsView (system) leaked CJK");
    }
  }

  const unlockedHtml = renderWithLocale(
    "en",
    createElement(SettingsView, {
      refreshToken: 0,
      profileInfo: null,
      activeSettingsTab: "system",
      ownerStatus: null,
      ownerActionBusy: false,
      diagBusy: false,
      diagReport: null,
      vaultStatus: unlockedFileVault,
      onRestartOwner: () => {},
      onExportDiagnostics: () => {},
      onSelectProjectDir: () => {},
      onProjectsChanged: () => {},
    })
  );
  assert.ok(unlockedHtml.includes('data-testid="settings-vault-lock-btn"'));
  assert.equal(unlockedHtml.includes('data-testid="settings-vault-unlock-btn"'), false);
});
