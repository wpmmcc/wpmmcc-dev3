import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider } = await import("../src/i18n.tsx");
const {
  PERSONAL_WORKSPACE_ID,
  WorkspaceEpochTracker,
  createDefaultPersonalWorkspace,
  filterAlertsForWorkspace,
  filterProjectsForWorkspace,
  filterSearchHitsForWorkspace,
  resolveWorkspaceStatusBannerKey,
} = await import("../src/controllers/fadeWorkspaceController.ts");
const { default: TopBar } = await import("../src/shell/TopBar.tsx");
const { default: HomeView } = await import("../src/views/HomeView.tsx");
const { default: TemplatesView } = await import("../src/views/TemplatesView.tsx");
const { default: FadeAppsCenterView } = await import("../src/views/FadeAppsCenterView.tsx");
const { default: FadeOrgAdminView } = await import("../src/views/FadeOrgAdminView.tsx");
const { default: FadeTasksCenterView } = await import("../src/views/FadeTasksCenterView.tsx");
const { default: SettingsView } = await import("../src/views/SettingsView.tsx");

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(createElement(I18nProvider, { initialLocale: locale }, element));
}

test("F07-02 WorkspaceEpochTracker drops stale async callbacks across rapid workspace switches (Q06)", () => {
  const tracker = new WorkspaceEpochTracker();
  assert.equal(tracker.currentWorkspaceId, PERSONAL_WORKSPACE_ID);

  const personalTok = tracker.capture();
  assert.equal(tracker.accepts(personalTok), true);

  const orgATok = tracker.switchTo("org_ws_instA_orgA");
  assert.equal(tracker.accepts(personalTok), false, "stale personal response must be dropped");
  assert.equal(tracker.accepts(orgATok), true);

  const orgBTok = tracker.switchTo("org_ws_instB_orgB");
  assert.equal(tracker.accepts(orgATok), false, "stale Org A response must be dropped");
  assert.equal(tracker.accepts(orgBTok), true);

  // Switching back to Personal gets a brand-new epoch so late Org A / earlier Personal callbacks still drop!
  const personalTok2 = tracker.switchTo(PERSONAL_WORKSPACE_ID);
  assert.equal(tracker.accepts(personalTok), false);
  assert.equal(tracker.accepts(orgBTok), false);
  assert.equal(tracker.accepts(personalTok2), true);
});

test("F07-02 workspace project, search, and alert filters strictly isolate Personal, Org A, and Org B same-name assets", () => {
  const projects = [
    { project_id: "p_personal", name: "order-hub", root_path: "/home/dev/projects/order-hub" },
    {
      project_id: "p_org_a",
      name: "order-hub",
      root_path: "/home/dev/.wpmmcc-dev/fade/workspaces/org_ws_instA_orgA/projects/order-hub",
    },
    {
      project_id: "p_org_b",
      name: "order-hub",
      root_path: "/home/dev/.wpmmcc-dev/fade_workspaces/org_ws_instB_orgB/projects/order-hub",
    },
  ];
  const envelopes = [
    {
      workspace_id: "personal",
      workspace_type: "personal",
      asset_type: "project",
      asset_id: "p_personal",
      display_name: "order-hub",
      owner_id: "local",
      created_by: "local",
      policy_version: 1,
      remote_only: false,
      export_allowed: true,
      created_at: "2026-12-17T00:00:00Z",
      updated_at: "2026-12-17T00:00:00Z",
    },
    {
      workspace_id: "org_ws_instA_orgA",
      workspace_type: "organization",
      organization_id: "orgA",
      asset_type: "project",
      asset_id: "p_org_a",
      display_name: "order-hub",
      owner_id: "orgA",
      created_by: "alice_a",
      policy_version: 3,
      remote_only: false,
      export_allowed: false,
      created_at: "2026-12-17T00:00:00Z",
      updated_at: "2026-12-17T00:00:00Z",
    },
  ];

  assert.deepEqual(filterProjectsForWorkspace(projects, "org_ws_instB_orgB", envelopes), []);
  assert.deepEqual(filterProjectsForWorkspace(projects, "personal", []), []);
  assert.deepEqual(filterProjectsForWorkspace(projects, "", envelopes), []);
  assert.deepEqual(filterProjectsForWorkspace(projects, "personal", [
    ...envelopes, { ...envelopes[1], asset_id: "p_personal" },
  ]), []);
  assert.deepEqual(filterProjectsForWorkspace([...projects, { ...projects[0], root_path: "/copy" }],
    "personal", envelopes), []);
  envelopes.push({ ...envelopes[1], workspace_id: "org_ws_instB_orgB", organization_id: "orgB",
    asset_id: "p_org_b", owner_id: "orgB" });
  const personalFiltered = filterProjectsForWorkspace(projects, "personal", envelopes);
  const orgAFiltered = filterProjectsForWorkspace(projects, "org_ws_instA_orgA", envelopes);
  const orgBFiltered = filterProjectsForWorkspace(projects, "org_ws_instB_orgB", envelopes);

  assert.deepEqual(
    personalFiltered.map((p) => p.project_id),
    ["p_personal"]
  );
  assert.deepEqual(
    orgAFiltered.map((p) => p.project_id),
    ["p_org_a"]
  );
  assert.deepEqual(
    orgBFiltered.map((p) => p.project_id),
    ["p_org_b"]
  );

  const hits = [
    { path: "/home/dev/projects/order-hub/README.md" },
    { snippet: "no ownership" },
    { project_id: "unknown" },
    { project_id: "p_personal", path: "/home/dev/projects/order-hub/README.md", snippet: "personal" },
    {
      project_id: "p_org_a",
      path: "/home/dev/.wpmmcc-dev/fade/workspaces/org_ws_instA_orgA/projects/order-hub/README.md",
      snippet: "secret org A",
    },
  ];
  assert.deepEqual(
    filterSearchHitsForWorkspace(hits, personalFiltered).map((h) => h.project_id),
    ["p_personal"]
  );
  assert.deepEqual(
    filterSearchHitsForWorkspace(hits, orgAFiltered).map((h) => h.project_id),
    ["p_org_a"]
  );

  const alerts = [
    { alert_id: "a1", workspace_id: "org_ws_instA_orgA", severity: "warn", message: "A", created_at: "now" },
    { alert_id: "a2", workspace_id: "personal", severity: "info", message: "P", created_at: "now" },
  ];
  assert.equal(filterAlertsForWorkspace(alerts, "personal").length, 1);
  assert.equal(filterAlertsForWorkspace(alerts, "org_ws_instA_orgA")[0].alert_id, "a1");
});

test("F07-03 resolveWorkspaceStatusBannerKey surfaces B04 license expiry, Q04 offline lease, and revocation banners", () => {
  const personal = createDefaultPersonalWorkspace();
  assert.equal(resolveWorkspaceStatusBannerKey(personal), null);

  const orgBase = {
    ...personal,
    workspace_id: "org_ws_1_1",
    workspace_type: "organization",
    organization_id: "org_1",
    org_instance_id: "inst_1",
    license_state: "active",
    connection_state: "active_online",
  };
  assert.equal(resolveWorkspaceStatusBannerKey(orgBase), null);
  assert.equal(
    resolveWorkspaceStatusBannerKey({ ...orgBase, license_state: "expired_restricted" }),
    "fadeWsBannerExpired"
  );
  assert.equal(
    resolveWorkspaceStatusBannerKey({ ...orgBase, connection_state: "offline_lease_valid" }),
    "fadeWsBannerOfflineValid"
  );
  assert.equal(
    resolveWorkspaceStatusBannerKey({ ...orgBase, connection_state: "offline_lease_expired" }),
    "fadeWsBannerOfflineExpired"
  );
  assert.equal(
    resolveWorkspaceStatusBannerKey({ ...orgBase, connection_state: "revoked_locked" }),
    "fadeWsBannerRevoked"
  );
});

test("F07-01..05 SSR TopBar, HomeView (Workbench vs Projects), TemplatesView (B03 & T0-T4), FadeAppsCenterView, FadeOrgAdminView, FadeTasksCenterView, and Settings CLI", () => {
  const personal = createDefaultPersonalWorkspace();
  const orgWs = {
    ...personal,
    workspace_id: "org_ws_instA_orgA",
    workspace_type: "organization",
    display_name: "Acme Org A",
    organization_id: "orgA",
    org_instance_id: "instA",
    org_server_url: "http://127.0.0.1:9890",
    active_member_id: "mem_alice_a",
    active_member_login: "alice@team.local",
    active_role: "developer",
    license_state: "active",
    connection_state: "active_online",
    policy_version: 4,
  };

  const topBarHtml = renderWithLocale(
    "en",
    createElement(TopBar, {
      location: { kind: "global", view: "apps" },
      activeProject: null,
      projectDir: "",
      searchQuery: "",
      onSearchQueryChange: () => {},
      onSearch: () => {},
      onOpenTimeMachine: () => {},
      onNavigateProjectView: () => {},
      onOpenWizard: () => {},
      onRefreshDoctor: () => {},
      onOpenPalette: () => {},
      workspaces: [personal, orgWs],
      activeWorkspace: orgWs,
      workspaceAlerts: [],
      workspaceTaskCount: 2,
      onSwitchWorkspace: () => {},
      onOpenConnectOrgModal: () => {},
      onDisconnectWorkspace: () => {},
      onOpenTasksCenter: () => {},
      onOpenAccountView: () => {},
    })
  );
  assert.ok(topBarHtml.includes('data-testid="topbar-workspace-switcher"'));
  assert.ok(topBarHtml.includes('data-testid="topbar-connect-org-btn"'));
  assert.ok(topBarHtml.includes('data-testid="topbar-disconnect-org-btn"'));
  assert.ok(topBarHtml.includes('data-testid="topbar-leave-org-btn"'));
  assert.ok(topBarHtml.includes('data-testid="topbar-global-search"'));
  assert.ok(topBarHtml.includes('data-testid="topbar-tasks-btn"'));
  assert.ok(topBarHtml.includes('data-testid="topbar-messages-btn"'));
  assert.ok(topBarHtml.includes('data-testid="topbar-account-btn"'));
  assert.equal(/[\u4E00-\u9FFF]/.test(topBarHtml), false, "EN TopBar must not leak CJK");

  const workbenchHtmlEn = renderWithLocale(
    "en",
    createElement(HomeView, {
      mode: "workbench",
      activeWorkspace: personal,
      projects: [],
      hasActiveProject: false,
      searchHits: [],
      searchAttempted: false,
      onClearSearch: () => {},
      onOpenProject: () => {},
      onOpenWizard: () => {},
      onAddExisting: () => {},
      onGoGlobal: () => {},
      onOpenProjectSafety: () => {},
    })
  );
  assert.ok(workbenchHtmlEn.includes('data-testid="fade-workbench-quickstart-triad"'));
  assert.ok(workbenchHtmlEn.includes('data-testid="fade-quickstart-direct-app"'));
  assert.ok(workbenchHtmlEn.includes('data-testid="fade-quickstart-secondary-dev"'));
  assert.ok(workbenchHtmlEn.includes('data-testid="fade-quickstart-import-project"'));
  assert.equal(/[\u4E00-\u9FFF]/.test(workbenchHtmlEn), false);

  const projectsDevHtmlEn = renderWithLocale(
    "en",
    createElement(HomeView, {
      mode: "projects",
      activeWorkspace: orgWs,
      projects: [
        {
          project_id: "p_org_a",
          name: "order-hub",
          root_path: "/tmp/org_a/order-hub",
          profile: "web-fullstack",
          mode: "local",
          updated_at: "2026-12-17T00:00:00Z",
        },
      ],
      hasActiveProject: false,
      searchHits: [],
      searchAttempted: false,
      onClearSearch: () => {},
      onOpenProject: () => {},
      onOpenWizard: () => {},
      onAddExisting: () => {},
      onGoGlobal: () => {},
      onOpenProjectSafety: () => {},
    })
  );
  assert.ok(projectsDevHtmlEn.includes('data-testid="fade-projects-release-export-bar"'));
  assert.ok(projectsDevHtmlEn.includes('data-testid="fade-project-publish-release-btn"'));
  assert.equal(/[\u4E00-\u9FFF]/.test(projectsDevHtmlEn), false);

  const templatesPersonalHtmlEn = renderWithLocale(
    "en",
    createElement(TemplatesView, {
      activeWorkspace: personal,
      projectDir: "",
      refreshToken: 0,
      profileInfo: null,
      initialSubTab: "projectTemplates",
      onSelectProjectDir: () => {},
      onProjectsChanged: () => {},
      onOpenWizard: () => {},
    })
  );
  assert.ok(templatesPersonalHtmlEn.includes('data-testid="fade-template-maturity-panel"'));
  assert.ok(templatesPersonalHtmlEn.includes('data-testid="fade-b03-personal-no-private-tpl"'));
  assert.equal(/[\u4E00-\u9FFF]/.test(templatesPersonalHtmlEn), false);

  const templatesOrgHtmlEn = renderWithLocale(
    "en",
    createElement(TemplatesView, {
      activeWorkspace: orgWs,
      projectDir: "",
      refreshToken: 0,
      profileInfo: null,
      initialSubTab: "projectTemplates",
      onSelectProjectDir: () => {},
      onProjectsChanged: () => {},
      onOpenWizard: () => {},
    })
  );
  assert.ok(templatesOrgHtmlEn.includes('data-testid="fade-template-maturity-panel"'));
  assert.equal(
    templatesOrgHtmlEn.includes('data-testid="fade-b03-personal-no-private-tpl"'),
    false,
    "Org workspace must allow org-private template authoring"
  );
  assert.equal(/[\u4E00-\u9FFF]/.test(templatesOrgHtmlEn), false);

  const appsHtmlEn = renderWithLocale(
    "en",
    createElement(FadeAppsCenterView, {
      activeWorkspace: personal,
      refreshToken: 0,
      prefillTemplateId: "tpl_official_wordpress_site",
      onProjectsChanged: () => {},
      onOpenProjectDir: () => {},
    })
  );
  assert.ok(appsHtmlEn.includes('data-testid="fade-apps-workbench"'));
  assert.ok(appsHtmlEn.includes('data-testid="fade-apps-direct-install-btn"'));
  assert.match(appsHtmlEn, /<select[^>]*data-testid="fade-apps-host-input"[^>]*aria-label="Target host"/);
  assert.ok(!appsHtmlEn.includes("staging-host-1"));
  assert.ok(!appsHtmlEn.includes('data-testid="fade-apps-restore-port"'));
  assert.ok(appsHtmlEn.includes("tpl_official_wordpress_site"));
  assert.ok(appsHtmlEn.includes("tier=T0"));
  assert.ok(!appsHtmlEn.includes("local_http_process"));
  assert.ok(!appsHtmlEn.includes("(T4)"));
  assert.equal(/[\u4E00-\u9FFF]/.test(appsHtmlEn), false);

  const orgGuardHtml = renderWithLocale(
    "en",
    createElement(FadeOrgAdminView, {
      activeWorkspace: personal,
      memberGrant: null,
      onWorkspaceChanged: () => {},
    })
  );
  assert.ok(orgGuardHtml.includes('data-testid="fade-org-personal-guard"'));

  const orgAdminHtmlEn = renderWithLocale(
    "en",
    createElement(FadeOrgAdminView, {
      activeWorkspace: orgWs,
      memberGrant: {
        member_id: "mem_alice_a",
        org_instance_id: "instA",
        organization_id: "orgA",
        login_handle: "alice@team.local",
        display_name: "Alice",
        role: "developer",
        status: "active",
        extra_actions: ["local_runtime_exec"],
        denied_actions: [],
        granted_project_ids: ["order-hub"],
        export_authorized_project_ids: [],
        granted_host_ids: ["local"],
        granted_app_ids: [],
        authorized_device_ids: ["local-device"],
        policy_version: 4,
        updated_at: "2026-12-17T00:00:00Z",
      },
      onWorkspaceChanged: () => {},
    })
  );
  assert.ok(orgAdminHtmlEn.includes('data-testid="fade-org-admin-workbench"'));
  assert.ok(orgAdminHtmlEn.includes('data-testid="fade-org-console-link"'));
  assert.ok(orgAdminHtmlEn.includes('data-testid="fade-org-member-grants"'));
  assert.equal(/[\u4E00-\u9FFF]/.test(orgAdminHtmlEn), false);

  const tasksHtmlEn = renderWithLocale(
    "en",
    createElement(FadeTasksCenterView, {
      activeWorkspace: orgWs,
      refreshToken: 0,
    })
  );
  assert.ok(tasksHtmlEn.includes('data-testid="fade-tasks-workbench"'));
  assert.ok(tasksHtmlEn.includes('data-testid="fade-tasks-run-formal-btn"'));
  assert.ok(tasksHtmlEn.includes("Check Git version"));
  assert.equal(/[\u4E00-\u9FFF]/.test(tasksHtmlEn), false);

  const settingsCliHtml = renderWithLocale(
    "en",
    createElement(SettingsView, {
      refreshToken: 0,
      profileInfo: null,
      activeSettingsTab: "advancedCli",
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
  assert.ok(settingsCliHtml.includes('data-testid="settings-tab-advanced-cli"'));
  assert.equal(/[\u4E00-\u9FFF]/.test(settingsCliHtml), false);
});

test("FADE-R07b FadeAppsCenterView displays read-only retained_app_data without delete or remount actions", () => {
  const personal = createDefaultPersonalWorkspace();
  const emptyHtml = renderWithLocale(
    "zh",
    createElement(FadeAppsCenterView, {
      activeWorkspace: personal,
      refreshToken: 0,
      onProjectsChanged: () => {},
      onOpenProjectDir: () => {},
    })
  );
  assert.equal(emptyHtml.includes('data-testid="fade-apps-retained-data-panel"'), false);

  const retainedSample = [
    {
      app_id: "fapp_retained_n8n",
      deployment_id: "fdep_retained_n8n",
      app_name: "Legacy n8n",
      template_id: "tpl_official_n8n_workflows",
      release_id: "frel_retained_n8n",
      release_version: "1.0.0",
      artifact_sha256: "abc123",
      host_port: 15678,
      project_id: "proj_retained_n8n",
      volume_names: ["wpmmcc-proj_retained_n8n_n8n_data"],
      retained_at: "2026-12-18T06:45:00Z",
    },
  ];

  const zhHtml = renderWithLocale(
    "zh",
    createElement(FadeAppsCenterView, {
      activeWorkspace: personal,
      refreshToken: 0,
      onProjectsChanged: () => {},
      onOpenProjectDir: () => {},
      initialRetainedAppData: retainedSample,
    })
  );
  const zhMarker = 'data-testid="fade-apps-retained-data-panel"';
  const zhStart = zhHtml.indexOf(zhMarker);
  assert.ok(zhStart >= 0, "retained data panel must render when retained_app_data is non-empty");
  const zhPanelSlice = zhHtml.slice(zhStart);
  assert.ok(zhPanelSlice.includes("Legacy n8n"));
  assert.ok(zhPanelSlice.includes("v1.0.0"));
  assert.ok(zhPanelSlice.includes("wpmmcc-proj_retained_n8n_n8n_data"));
  assert.ok(zhPanelSlice.includes("2026-12-18T06:45:00Z"));
  assert.ok(
    zhPanelSlice.includes("应用已卸载，数据卷与配置仍保留在本机；当前版本不支持重新挂载，撤权时会阻止清理")
  );
  assert.equal(/<button\b/i.test(zhPanelSlice), false, "retained data panel must be strictly read-only with no buttons");

  const enHtml = renderWithLocale(
    "en",
    createElement(FadeAppsCenterView, {
      activeWorkspace: personal,
      refreshToken: 0,
      onProjectsChanged: () => {},
      onOpenProjectDir: () => {},
      initialRetainedAppData: retainedSample,
    })
  );
  const enStart = enHtml.indexOf(zhMarker);
  assert.ok(enStart >= 0, "retained data panel must render in EN");
  const enPanelSlice = enHtml.slice(enStart);
  assert.equal(/<button\b/i.test(enPanelSlice), false, "EN retained data panel must have no buttons");
  assert.equal(/[\u4E00-\u9FFF]/.test(enPanelSlice), false, "EN retained data panel must not leak CJK");
});
