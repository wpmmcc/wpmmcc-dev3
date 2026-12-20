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
const { dispatch } = await import("../src/services/bridge.ts");
const { deriveFolderBasename } = await import("../src/utils/paths.ts");

const { default: ExternalTunnelDrawer } = await import(
  "../src/components/ExternalTunnelDrawer.tsx"
);
const { default: DeployContinuationModal } = await import(
  "../src/components/DeployContinuationModal.tsx"
);
const { default: DeliveryTab } = await import("../src/components/DeliveryTab.tsx");
const { default: AdeProjectBar } = await import("../src/components/AdeProjectBar.tsx");
const { default: AssociatedResourcesPanel } = await import(
  "../src/components/AssociatedResourcesPanel.tsx"
);
const { default: AssociationMappingPanel } = await import(
  "../src/components/AssociationMappingPanel.tsx"
);
const { resolveAppCapabilities } = await import("../src/views/FadeAppsCenterView.tsx");
const { normalizeOrgStorageBackend } = await import("../src/views/FadeOrgAdminView.tsx");
const { default: ServersView } = await import("../src/views/ServersView.tsx");
const { default: SettingsView } = await import("../src/views/SettingsView.tsx");
const { projectAssociatedResources } = await import("../src/utils/associatedResources.ts");

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DESKTOP_SRC = path.resolve(__dirname, "../src");
const CJK_RE = /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3001-\u303f\uff01-\uffef]/;

function readSrc(relPath) {
  return fs.readFileSync(path.join(DESKTOP_SRC, relPath), "utf8");
}

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(createElement(I18nProvider, { initialLocale: locale }, element));
}

function makeOrgWorkspace() {
  const personal = createDefaultPersonalWorkspace();
  return {
    ...personal,
    workspace_id: "ws_org_oinst_63_org_63",
    workspace_type: "organization",
    organization_id: "org_63",
    org_instance_id: "oinst_63",
    display_name: "Phase 6.3 Org",
    org_server_url: "http://127.0.0.1:8787",
    connection_state: "active_online",
    license_state: "active",
    active_member_id: "mem_owner_63",
    policy_version: 3,
  };
}

test("6.3-GROUP1-01: bridge.ts registers project_resource_bindings_get in PURE_READ_REQUEST_COMMANDS and auto-emits wpmmcc:vault-action-required on VAULT_LOCKED", async () => {
  const bridgeSrc = readSrc("services/bridge.ts");
  const bindingsSrc = readSrc("bindings.ts");

  assert.ok(
    bridgeSrc.includes('"project_resource_bindings_get"'),
    "bridge.ts must include project_resource_bindings_get in PURE_READ_REQUEST_COMMANDS"
  );
  for (const cmd of [
    "tunnel_reverse_unbind",
    "data_connection_test",
    "fade_app_shortcut_launch",
    "project_resource_bindings_get",
    "project_resource_bindings_save",
    "org_template_materialize",
    "DataConnectionTestResult",
    "ProjectResourceBindingsDto",
    "OrgTemplateMaterializeReq",
  ]) {
    assert.ok(bindingsSrc.includes(cmd), `bindings.ts missing Phase 6.3 binding: ${cmd}`);
  }

  // Simulate UI bridge returning VAULT_LOCKED and verify global vault event is emitted
  const prevWindow = globalThis.window;
  const prevFetch = globalThis.fetch;
  const prevCustomEvent = globalThis.CustomEvent;
  const emittedEvents = [];

  globalThis.CustomEvent =
    prevCustomEvent ??
    class MockCustomEvent {
      constructor(type, init) {
        this.type = type;
        this.detail = init?.detail;
      }
    };

  globalThis.window = {
    __WPMMCC_UI_BRIDGE__: { apiBase: "http://127.0.0.1:19999", token: "tok_test" },
    dispatchEvent(ev) {
      emittedEvents.push(ev);
      return true;
    },
  };
  globalThis.fetch = async () => ({
    ok: true,
    async json() {
      return {
        protocol_version: "1.0",
        ok: false,
        command_id: "server.upsert",
        project_id: null,
        advisory_warnings: [],
        data: null,
        error: {
          code: "VAULT_LOCKED",
          message: "Vault is locked",
          hint: "Unlock vault",
          retryable: true,
        },
        meta: {
          duration_ms: 1,
          truncated: false,
          untrusted_log_excerpt: null,
          full_log_path: null,
        },
      };
    },
  });

  try {
    const res = await dispatch(null, {
      command: "server_upsert",
      params: { name: "srv", host: "10.0.0.2" },
    });
    assert.equal(res.ok, false);
    assert.equal(res.error?.code, "VAULT_LOCKED");
    assert.equal(emittedEvents.length, 1);
    assert.equal(emittedEvents[0].type, "wpmmcc:vault-action-required");
    assert.equal(emittedEvents[0].detail?.commandId, "server.upsert");
    assert.equal(emittedEvents[0].detail?.code, "VAULT_LOCKED");
  } finally {
    globalThis.window = prevWindow;
    globalThis.fetch = prevFetch;
    globalThis.CustomEvent = prevCustomEvent;
  }
});

test("6.3-GROUP1-02: App.tsx & OverviewTab.tsx wire global navigation, search focus, auto-init existing folder, and org invite governed hint", () => {
  assert.equal(deriveFolderBasename("/Users/dev/my-existing-app/"), "my-existing-app");
  assert.equal(deriveFolderBasename("C:\\Work\\billing-service\\"), "billing-service");
  assert.equal(deriveFolderBasename("///"), "imported-project");

  const appSrc = readSrc("App.tsx");
  const overviewSrc = readSrc("components/OverviewTab.tsx");

  assert.ok(
    appSrc.includes('window.addEventListener("wpmmcc:navigate-global"'),
    "App.tsx must listen to wpmmcc:navigate-global"
  );
  assert.ok(
    appSrc.includes('"wpmmcc:focus-workspace-object"'),
    "App.tsx must emit wpmmcc:focus-workspace-object on search/navigation focus"
  );
  assert.ok(
    appSrc.includes("handleOpenExistingLocalDirectory"),
    "App.tsx must provide handleOpenExistingLocalDirectory auto-init flow"
  );
  assert.ok(
    appSrc.includes('command: "project_init"') && overviewSrc.includes('command: "project_init"'),
    "Both App.tsx and OverviewTab.tsx must auto-init uninitialized folders via project_init"
  );
  assert.ok(
    appSrc.includes('data-testid="connect-org-invite-governed-hint"'),
    "App.tsx connect-org-mode-invite must show governed handle/display-name hint"
  );
});

test("6.3-GROUP2-01: FadeAppsCenterView, ContainersView, & ExternalTunnelDrawer wire Type-4 deploy, safe source project root, real probes, shortcut launch/edit, and tunnel drawer", () => {
  const appsSrc = readSrc("views/FadeAppsCenterView.tsx");
  const containersSrc = readSrc("views/ContainersView.tsx");

  for (const marker of [
    "fade-app-deploy-btn-",
    "fade-app-deploy-port-input-",
    "handleDeployProjectOutputApp",
    "source_project_root_path",
    "handleOpenSourceProject",
    'command: "data_connection_test"',
    'command: "fade_app_shortcut_launch"',
    "app_id: registerType === \"shortcut\" ? editingAppId : null",
    "fade-app-tunnel-btn-",
    "<ExternalTunnelDrawer",
  ]) {
    assert.ok(appsSrc.includes(marker), `FadeAppsCenterView missing marker: ${marker}`);
  }
  assert.equal(
    appsSrc.includes("onOpenProjectDir(app.source_archive_path"),
    false,
    "FadeAppsCenterView must NEVER pass .tar.gz source_archive_path into onOpenProjectDir"
  );

  const caps = resolveAppCapabilities(
    {
      app_id: "fapp_out_1",
      name: "Out App",
      app_type: "project_output",
      origin_kind: "project_release",
      source_project_root_path: "/tmp/proj_out",
      source_project_id: null,
      source_archive_path: "/tmp/archive.tar.gz",
      has_source_code: true,
      license_spdx: "MIT",
      license_allows_modification: true,
      envelope: {
        workspace_id: "personal",
        workspace_type: "personal",
        asset_type: "application",
        asset_id: "fapp_out_1",
        display_name: "Out App",
        owner_id: "local",
        created_by: "local",
        policy_version: 1,
        remote_only: false,
        export_allowed: true,
        created_at: "",
        updated_at: "",
      },
    },
    []
  );
  assert.equal(caps.can_open_source_project, true);

  for (const marker of [
    "container-tunnel-btn-",
    "<ExternalTunnelDrawer",
    "p.project_id === svc.project_id || p.name === svc.project_name",
  ]) {
    assert.ok(containersSrc.includes(marker), `ContainersView missing marker: ${marker}`);
  }

  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(ExternalTunnelDrawer, {
        open: true,
        workspaceId: "personal",
        resourceName: "Demo Web Container",
        containerId: "ctr_demo_1",
        projectId: "proj_demo_1",
        defaultLocalPort: 18080,
        onClose: () => {},
      })
    );
    assert.ok(html.includes('data-testid="external-tunnel-drawer"'));
    assert.ok(html.includes('data-testid="ext-tunnel-mode-select"'));
    assert.ok(html.includes('data-testid="ext-tunnel-server-select"'));
    assert.ok(html.includes('data-testid="ext-tunnel-domain-input"'));
    assert.ok(html.includes('data-testid="ext-tunnel-local-url-input"'));
    assert.ok(html.includes('data-testid="ext-tunnel-bind-submit-btn"'));
    assert.ok(html.includes("http://127.0.0.1:18080"));
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN ExternalTunnelDrawer leaked CJK");
    }
  }
});

test("6.3-GROUP3-01: WorkflowsView & AdeProjectBar support array/object agent_scan, async __async workflow trigger, 1.5s polling, and Skill + BYO model dropdowns", () => {
  const wfSrc = readSrc("views/WorkflowsView.tsx");
  const adeSrc = readSrc("components/AdeProjectBar.tsx");

  assert.ok(
    wfSrc.includes("Array.isArray(agRes.data)"),
    "WorkflowsView must parse top-level array from agent_scan"
  );
  assert.ok(
    wfSrc.includes("inputs: { __async: true }"),
    "WorkflowsView must trigger workflows asynchronously with __async: true"
  );
  assert.ok(wfSrc.includes("}, 1500);"), "WorkflowsView must poll live run status every 1500ms");
  for (const marker of [
    "wf-inspector-cancel-btn",
    "wf-inspector-skill-select",
    "wf-inspector-skill-id-input",
    "wf-inspector-skill-byo-select",
    "byo_model_id",
  ]) {
    assert.ok(wfSrc.includes(marker), `WorkflowsView missing marker: ${marker}`);
  }

  assert.ok(
    adeSrc.includes("Array.isArray(agRes.data)") &&
      adeSrc.includes("ade-project-bar-agent-select"),
    "AdeProjectBar must dynamically populate scanned agents"
  );
  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(AdeProjectBar, {
        projectDir: "/tmp/proj",
        activeProject: null,
        refreshToken: 0,
      })
    );
    assert.ok(html.includes('data-testid="ade-project-bar-agent-select"'));
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN AdeProjectBar leaked CJK");
    }
  }
});

test("6.3-GROUP4-01: TemplatesView, SkillsView, FadeOrgAdminView, & DeployContinuationModal wire warnings, workflow jump, org_template_materialize, storage normalization, and 3s task poll", () => {
  const tplSrc = readSrc("views/TemplatesView.tsx");
  const skillsSrc = readSrc("views/SkillsView.tsx");
  const contSrc = readSrc("components/DeployContinuationModal.tsx");

  for (const marker of [
    "industry-solution-warnings-banner",
    "industry-solution-open-workflow-btn",
    "imported_workflow_id",
    'command: "org_template_materialize"',
    "org-tpl-install-app-btn-",
    "org-tpl-create-project-btn-",
    'resolveTemplateSourceOrigin(item) === "org_private"',
  ]) {
    assert.ok(tplSrc.includes(marker), `TemplatesView missing marker: ${marker}`);
  }

  for (const marker of [
    'command: "org_template_materialize"',
    'mode: "mount_skill"',
    "org-skill-mount-btn-",
    "org-skills-target-agents-bar",
  ]) {
    assert.ok(skillsSrc.includes(marker), `SkillsView missing marker: ${marker}`);
  }

  assert.equal(normalizeOrgStorageBackend("org_server"), "org_server_disk");
  assert.equal(normalizeOrgStorageBackend("org_server_disk"), "org_server_disk");
  assert.equal(normalizeOrgStorageBackend("org_s3_oss"), "org_s3_oss");
  assert.equal(normalizeOrgStorageBackend(null), "org_server_disk");

  assert.ok(contSrc.includes("}, 3000);"), "DeployContinuationModal must auto-refresh every 3s");
  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(DeployContinuationModal, {
        open: true,
        workspaceId: "personal",
        ticket: {
          task_id: "tsk_cont_63",
          completed_steps: ["clone"],
          stuck_step: "compose_build",
          redacted_log_summary: "missing env",
          acceptance_criteria: ["HTTP 200"],
          repo_url: "https://github.com/example/demo.git",
          target_host_id: "local",
        },
        onClose: () => {},
      })
    );
    assert.ok(html.includes('data-testid="deploy-cont-open-tasks-btn"'));
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN DeployContinuationModal leaked CJK");
    }
  }
});

test("6.3-GROUP5-01: ServersView, SettingsView, DeliveryTab, AssociationMappingPanel, AssociatedResourcesPanel, & i18n MCP 20/0 parity", () => {
  const orgWs = makeOrgWorkspace();
  const srvSrc = readSrc("views/ServersView.tsx");
  const setSrc = readSrc("views/SettingsView.tsx");
  const assocMapSrc = readSrc("components/AssociationMappingPanel.tsx");
  const assocResSrc = readSrc("components/AssociatedResourcesPanel.tsx");

  // ServersView: edit server, org_bastion auth & badge, mirror preset selector
  for (const marker of [
    "editingServerId",
    "server_id: editingServerId",
    "server-edit-btn-",
    "server-org-bastion-badge-",
    'value="org_bastion"',
    "servers-mirror-preset-select",
    "MIRROR_PRESET_OPTIONS",
    "readMirrorPreset",
    "writeMirrorPreset",
  ]) {
    assert.ok(srvSrc.includes(marker), `ServersView missing marker: ${marker}`);
  }
  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(ServersView, {
        projectDir: "",
        refreshToken: 0,
        activeWorkspace: orgWs,
      })
    );
    assert.ok(html.includes('data-testid="servers-mirror-preset-select"'));
    assert.ok(html.includes('value="org_bastion"'));
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN ServersView leaked CJK");
    }
  }

  // SettingsView: tunnel unbind, org backup storage_mode (hiding AK/SK in org_escrow), restore passphrase + picker, org git repo_list + pr_list + execute_merge
  for (const marker of [
    'command: "tunnel_reverse_unbind"',
    "settings-tunnel-unbind-btn-",
    "backup-org-storage-mode-bar",
    "backup-storage-mode-org-escrow",
    "backup-storage-mode-personal",
    "backup-org-member-enabled-status",
    "backup-restore-passphrase-input",
    "backup-restore-target-dir-input",
    "backup-restore-pick-dir-btn",
    "git-op-repo-list-btn",
    "git-org-repo-select",
    "git-op-pr-list-btn",
    "git-mr-table",
    "git-op-upstream-pr-number-input",
    "git-op-execute-merge-checkbox",
  ]) {
    assert.ok(setSrc.includes(marker), `SettingsView missing marker: ${marker}`);
  }
  for (const locale of ["zh", "en"]) {
    const backupHtml = renderWithLocale(
      locale,
      createElement(SettingsView, {
        refreshToken: 0,
        profileInfo: null,
        activeSettingsTab: "localBackup",
        activeWorkspace: orgWs,
        ownerStatus: null,
        ownerActionBusy: false,
        diagBusy: false,
        diagReport: null,
        onRestartOwner: () => {},
        onExportDiagnostics: () => {},
        onSelectProjectDir: () => {},
        onProjectsChanged: () => {},
      })
    );
    assert.ok(backupHtml.includes('data-testid="backup-org-storage-mode-bar"'));
    assert.ok(backupHtml.includes('data-testid="backup-storage-mode-org-escrow"'));
    assert.ok(backupHtml.includes('data-testid="backup-restore-passphrase-input"'));
    assert.equal(
      backupHtml.includes('data-testid="backup-plan-ak-input"'),
      false,
      "Org escrow backup mode must hide raw S3 AK/SK fields"
    );

    const gitHtml = renderWithLocale(
      locale,
      createElement(SettingsView, {
        refreshToken: 0,
        profileInfo: null,
        activeSettingsTab: "gitAuth",
        activeWorkspace: orgWs,
        ownerStatus: null,
        ownerActionBusy: false,
        diagBusy: false,
        diagReport: null,
        onRestartOwner: () => {},
        onExportDiagnostics: () => {},
        onSelectProjectDir: () => {},
        onProjectsChanged: () => {},
      })
    );
    assert.ok(gitHtml.includes('data-testid="git-op-repo-list-btn"'));
    assert.ok(gitHtml.includes('data-testid="git-op-pr-list-btn"'));
    assert.ok(gitHtml.includes('data-testid="git-op-upstream-pr-number-input"'));
    assert.ok(gitHtml.includes('data-testid="git-op-execute-merge-checkbox"'));
    if (locale === "en") {
      assert.equal(CJK_RE.test(backupHtml), false, "EN SettingsView(backup) leaked CJK");
      assert.equal(CJK_RE.test(gitHtml), false, "EN SettingsView(git) leaked CJK");
    }
  }

  // DeliveryTab: publish release to App Center + quick Git push / PR panel
  for (const locale of ["zh", "en"]) {
    const delivHtml = renderWithLocale(
      locale,
      createElement(DeliveryTab, {
        sections: ["delivery"],
        projectDir: "/tmp/proj_deliv",
        activeWorkspace: orgWs,
      })
    );
    assert.ok(delivHtml.includes('data-testid="delivery-publish-fade-app-panel"'));
    assert.ok(delivHtml.includes('data-testid="delivery-publish-app-btn"'));
    assert.ok(delivHtml.includes('data-testid="delivery-quick-git-panel"'));
    assert.ok(delivHtml.includes('data-testid="delivery-git-push-btn"'));
    assert.ok(delivHtml.includes('data-testid="delivery-git-pr-create-btn"'));
    if (locale === "en") {
      assert.equal(CJK_RE.test(delivHtml), false, "EN DeliveryTab leaked CJK");
    }
  }

  // AssociationMappingPanel & AssociatedResourcesPanel
  assert.ok(assocMapSrc.includes('command: "project_resource_bindings_get"'));
  assert.ok(assocMapSrc.includes('command: "project_resource_bindings_save"'));
  const mapHtml = renderWithLocale(
    "en",
    createElement(AssociationMappingPanel, {
      projectDir: "/tmp/proj_map",
      seedTargets: [],
      seedPlan: null,
    })
  );
  assert.ok(mapHtml.includes("20/0"), "AssociationMappingPanel note must reflect MCP 20/0");

  assert.equal(
    assocResSrc.includes("wpmmcc.current_org_id"),
    false,
    "AssociatedResourcesPanel must not read dead localStorage wpmmcc.current_org_id"
  );
  const resHtml = renderWithLocale(
    "en",
    createElement(AssociatedResourcesPanel, {
      projectDir: "/tmp/proj_res",
      projectId: "proj_res",
      refreshToken: 0,
      runningServices: [],
      activeWorkspace: orgWs,
      onNavigateView: () => {},
      projectionOverride: projectAssociatedResources({ projectId: "proj_res" }),
    })
  );
  assert.ok(
    resHtml.includes('value="org_63"'),
    "AssociatedResourcesPanel must prefill active org workspace ID"
  );

  // i18n MCP 20/0 check
  assert.ok(MESSAGES.zh.assocMapSaveNote.includes("20/0"));
  assert.ok(MESSAGES.en.assocMapSaveNote.includes("20/0"));
  assert.ok(MESSAGES.zh.agentsLayerMcp.includes("20"));
  assert.ok(MESSAGES.en.agentsLayerMcp.includes("20"));
});
