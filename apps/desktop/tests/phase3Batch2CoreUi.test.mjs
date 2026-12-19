import "./ts-loader.mjs";

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider, MESSAGES, translate } = await import("../src/i18n.tsx");
const {
  CORE_GLOBAL_VIEW_IDS,
  ORG_GLOBAL_VIEW_IDS,
  PROJECT_NAV_ITEMS,
  PROJECT_VIEWS,
  SECONDARY_GLOBAL_VIEW_IDS,
  groupedGlobalViewsForWorkspace,
} = await import("../src/shell/navigation.ts");
const { default: AppChrome } = await import("../src/shell/AppChrome.tsx");
const { default: GlobalSidePanel } = await import("../src/shell/GlobalSidePanel.tsx");
const { default: TopBar } = await import("../src/shell/TopBar.tsx");
const { default: HomeView } = await import("../src/views/HomeView.tsx");
const { default: OverviewTab } = await import("../src/components/OverviewTab.tsx");
const { default: VaultUnlockModal } = await import("../src/components/VaultUnlockModal.tsx");
const { createDefaultPersonalWorkspace } = await import(
  "../src/controllers/fadeWorkspaceController.ts"
);
const { formatHumanErrorText, humanizeError } = await import("../src/utils/errorHumanizer.ts");

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DESKTOP_SRC_DIR = path.resolve(__dirname, "../src");

const CJK_RE = /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3001-\u303f\uff01-\uffef]/;

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(createElement(I18nProvider, { initialLocale: locale }, element));
}

function readSrc(relPath) {
  return fs.readFileSync(path.join(DESKTOP_SRC_DIR, relPath), "utf8");
}

test("2D-CORE-01: errorHumanizer maps raw protocol codes cleanly and App/AppChrome/VaultUnlockModal avoid raw INVALID_PARAMS and hardcoded online labels", () => {
  const zhInvalid = humanizeError("INVALID_PARAMS: org server URL required", "zh");
  assert.equal(zhInvalid.code, "INVALID_PARAMS");
  assert.ok(!zhInvalid.summary.startsWith("INVALID_PARAMS:"));
  assert.ok(zhInvalid.unchangedNote.length > 0);
  assert.ok(zhInvalid.nextStep.length > 0);
  assert.ok(zhInvalid.technicalDetail.includes("INVALID_PARAMS"));

  const enVault = humanizeError({ code: "VAULT_LOCKED", message: "locked" }, "en");
  assert.equal(enVault.code, "VAULT_LOCKED");
  assert.equal(CJK_RE.test(enVault.summary), false);
  assert.equal(CJK_RE.test(enVault.unchangedNote), false);
  assert.equal(CJK_RE.test(enVault.nextStep), false);

  const compactZh = formatHumanErrorText({ code: "ENV_UNAVAILABLE", message: "no bridge" }, "zh");
  assert.equal(compactZh.includes("ENV_UNAVAILABLE"), false);

  const appSrc = readSrc("App.tsx");
  const chromeSrc = readSrc("shell/AppChrome.tsx");
  const vaultSrc = readSrc("components/VaultUnlockModal.tsx");

  assert.equal(appSrc.includes('"INVALID_PARAMS:'), false, "App.tsx must not emit raw INVALID_PARAMS:");
  assert.equal(vaultSrc.includes('"INVALID_PARAMS:'), false, "VaultUnlockModal.tsx must not emit raw INVALID_PARAMS:");
  assert.equal(
    appSrc.includes('useState("http://127.0.0.1:9890")'),
    false,
    "App.tsx Connect Org modal must not prefill http://127.0.0.1:9890"
  );
  assert.equal(
    chromeSrc.includes('t("shellStatusOnline")'),
    false,
    "AppChrome.tsx must not render hardcoded shellStatusOnline green dot"
  );

  // U10: Real Health Status Bar reflects preview / unavailable / ready distinctly
  const baseChromeProps = {
    activeGlobal: "home",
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
    topBar: createElement("header", null, "top"),
    children: createElement("div", null, "body"),
  };

  const previewZh = renderWithLocale(
    "zh",
    createElement(AppChrome, {
      ...baseChromeProps,
      engineHealthState: "preview",
      lastHealthCheckedAt: "2026-12-19T12:00:00Z",
    })
  );
  assert.ok(previewZh.includes('data-testid="status-engine-health-btn"'));
  assert.ok(previewZh.includes('data-health-state="preview"'));
  assert.ok(previewZh.includes(MESSAGES.zh.shellStatusEnginePreview));
  assert.ok(previewZh.includes(MESSAGES.zh.shellStatusOwnerPreview));
  assert.equal(previewZh.includes("本地引擎就绪"), false);
  assert.equal(previewZh.includes("后台托管正常"), false);

  const unavailableZh = renderWithLocale(
    "zh",
    createElement(AppChrome, {
      ...baseChromeProps,
      engineHealthState: "unavailable",
      ownerDegraded: true,
      ownerStatusReason: "OWNER_UNAVAILABLE",
    })
  );
  assert.ok(unavailableZh.includes('data-health-state="unavailable"'));
  assert.ok(unavailableZh.includes(MESSAGES.zh.shellStatusEngineUnavailable));
  assert.ok(unavailableZh.includes(MESSAGES.zh.shellStatusOwnerUnavailable));
  assert.equal(unavailableZh.includes("后台托管正常"), false);

  const readyEn = renderWithLocale(
    "en",
    createElement(AppChrome, {
      ...baseChromeProps,
      engineHealthState: "ready",
      lastHealthCheckedAt: "2026-12-19T12:00:00Z",
    })
  );
  assert.ok(readyEn.includes('data-health-state="ready"'));
  assert.ok(readyEn.includes(MESSAGES.en.shellStatusEngineReady));
  assert.equal(CJK_RE.test(readyEn.replace(">中文<", "><")), false);
});

test("2D-CORE-02: navigation.ts exposes 5 core + secondary + org groups and dynamic PROJECT_NAV_ITEMS count eliminates 8-vs-9 conflict", () => {
  assert.equal(PROJECT_NAV_ITEMS.length, 9);
  assert.equal(PROJECT_NAV_ITEMS.length, PROJECT_VIEWS.length);

  assert.deepEqual(CORE_GLOBAL_VIEW_IDS, [
    "projects",
    "apps",
    "containers",
    "templates",
    "agents",
  ]);
  assert.deepEqual(SECONDARY_GLOBAL_VIEW_IDS, [
    "home",
    "workflows",
    "tasks",
    "servers",
    "settings",
  ]);
  assert.deepEqual(ORG_GLOBAL_VIEW_IDS, ["org_admin"]);

  const personalGroups = groupedGlobalViewsForWorkspace(false);
  assert.equal(personalGroups.length, 2);
  assert.equal(personalGroups[0].id, "core");
  assert.equal(personalGroups[0].items.length, 5);
  assert.equal(personalGroups[1].id, "secondary");
  assert.equal(personalGroups[1].items.length, 5);

  const orgGroups = groupedGlobalViewsForWorkspace(true);
  assert.equal(orgGroups.length, 3);
  assert.equal(orgGroups[2].id, "org");
  assert.deepEqual(
    orgGroups[2].items.map((i) => i.id),
    ["org_admin"]
  );

  // GlobalSidePanel renders grouped nav links when onSelectGlobal is provided
  const sideZh = renderWithLocale(
    "zh",
    createElement(GlobalSidePanel, {
      activeGlobal: "apps",
      isOrgWorkspace: true,
      projects: [],
      activeProjectDir: "",
      onSelectGlobal: () => {},
      onSelectProject: () => {},
      onOpenWizard: () => {},
      onAddExisting: () => {},
      onRefresh: () => {},
      onReindexProject: () => {},
      onDeleteProject: () => {},
    })
  );
  assert.ok(sideZh.includes('data-testid="sidepanel-nav-group-core"'));
  assert.ok(sideZh.includes('data-testid="sidepanel-nav-group-secondary"'));
  assert.ok(sideZh.includes('data-testid="sidepanel-nav-group-org"'));

  // Dynamic project menu count in HomeView hero & tip banner — zero 8-vs-9 mismatch!
  const personal = createDefaultPersonalWorkspace();
  for (const locale of ["zh", "en"]) {
    const homeHtml = renderWithLocale(
      locale,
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
        onOpenGitImport: () => {},
        onOpenConnectOrgModal: () => {},
        onAddExisting: () => {},
        onGoGlobal: () => {},
        onOpenProjectSafety: () => {},
      })
    );
    const expectedTip = translate(locale, "tipHome", { count: PROJECT_NAV_ITEMS.length });
    const expectedHero = translate(locale, "shellHomeHeroDesc", { count: PROJECT_NAV_ITEMS.length });
    assert.ok(homeHtml.includes(expectedTip), `HomeView(${locale}) missing dynamic tip count`);
    assert.ok(homeHtml.includes(expectedHero), `HomeView(${locale}) missing dynamic hero count`);
    assert.equal(homeHtml.includes("8 项"), false);
    assert.equal(homeHtml.includes("8 dedicated"), false);

    // 4-path first-run onboarding on HomeView
    assert.ok(homeHtml.includes('data-testid="fade-quickstart-direct-app"'));
    assert.ok(homeHtml.includes('data-testid="fade-quickstart-secondary-dev"'));
    assert.ok(homeHtml.includes('data-testid="fade-quickstart-import-project"'));
    assert.ok(homeHtml.includes('data-testid="fade-quickstart-connect-org"'));
    assert.ok(homeHtml.includes('data-testid="fade-quickstart-import-git"'));
    if (locale === "en") {
      assert.equal(CJK_RE.test(homeHtml), false, "EN HomeView leaked CJK");
    }
  }

  // C02: Upgraded Project Publish form (target app + license selector + Delivery export link)
  const projHtmlZh = renderWithLocale(
    "zh",
    createElement(HomeView, {
      mode: "projects",
      activeWorkspace: personal,
      projects: [
        {
          project_id: "proj_demo",
          slug: "demo",
          name: "Demo App",
          profile: "web",
          mode: "DEV_LOCAL",
          root_path: "/tmp/demo",
          spec_frozen: false,
          exists_on_disk: true,
          updated_at: "2026-12-19T00:00:00Z",
        },
      ],
      hasActiveProject: true,
      searchHits: [],
      searchAttempted: false,
      onClearSearch: () => {},
      onOpenProject: () => {},
      onOpenProjectDelivery: () => {},
      onOpenWizard: () => {},
      onAddExisting: () => {},
      onGoGlobal: () => {},
      onOpenProjectSafety: () => {},
    })
  );
  assert.ok(projHtmlZh.includes('data-testid="fade-project-publish-target-app-select"'));
  assert.ok(projHtmlZh.includes('data-testid="fade-project-publish-license-select"'));
  assert.ok(projHtmlZh.includes('data-testid="fade-project-go-delivery-btn"'));
  assert.ok(projHtmlZh.includes(MESSAGES.zh.fadeProjExportGuardBtn));
  const homeSrc = readSrc("views/HomeView.tsx");
  assert.equal(
    homeSrc.includes('license_spdx: "Apache-2.0"'),
    false,
    "HomeView.tsx must not hardcode Apache-2.0 on publish"
  );

  // U12: Removed old menu labels and internal dev codes in i18n.tsx
  for (const key of [
    "navIssues",
    "shellBackToHome",
    "templatesMarketHeading",
    "fadeAppsDirectInstallTitle",
    "fadeTasksTitle",
    "fadeTplMaturityTitle",
    "fadeTplPersonalNoPrivateNotice",
    "v2ContainerSecurityHint",
  ]) {
    const zhVal = MESSAGES.zh[key];
    const enVal = MESSAGES.en[key];
    for (const forbidden of [
      "模板市场",
      "项目大厅",
      "问题与 Agent",
      "F04-02",
      "(F05)",
      "(F07-04)",
      "B03 策略",
      "B03 Policy",
      "SEC-001~006",
    ]) {
      assert.equal(zhVal.includes(forbidden), false, `MESSAGES.zh.${key} still contains ${forbidden}`);
      assert.equal(enVal.includes(forbidden), false, `MESSAGES.en.${key} still contains ${forbidden}`);
    }
  }
});

test("2D-CORE-03: TopBar in-place grouped workspace search popover, localization, WorkflowCanvas controls, and App.tsx workspace key remount", () => {
  const personal = createDefaultPersonalWorkspace();
  const baseTopBarProps = {
    location: { kind: "global", view: "apps" },
    activeProject: null,
    projectDir: "/tmp/demo",
    searchQuery: "DemoApplication",
    onSearchQueryChange: () => {},
    onSearch: () => {},
    searchScope: "workspace",
    searchOpen: true,
    onOpenTimeMachine: () => {},
    onNavigateProjectView: () => {},
    onOpenWizard: () => {},
    onRefreshDoctor: () => {},
    onOpenPalette: () => {},
    workspaces: [personal],
    activeWorkspace: personal,
  };

  // Ready state with grouped results + degraded_sources
  const readyZh = renderWithLocale(
    "zh",
    createElement(TopBar, {
      ...baseTopBarProps,
      searchStatus: "ready",
      workspaceSearchResult: {
        workspace_id: "personal",
        query: "DemoApplication",
        total_hits: 2,
        groups: [
          {
            object_type: "application",
            hits: [
              {
                object_type: "application",
                stable_id: "fapp_demo_1",
                display_name: "DemoApplication",
                workspace_id: "personal",
                disambiguation: "container_service · 1 deployment",
                source: "personal",
                version: "1.2.0",
              },
            ],
          },
          {
            object_type: "project",
            hits: [
              {
                object_type: "project",
                stable_id: "proj_demo_1",
                display_name: "DemoApplication Repo",
                workspace_id: "personal",
                disambiguation: "Personal · /tmp/demo",
                source: "personal",
              },
            ],
          },
        ],
        degraded_sources: [{ source: "org_templates", reason: "offline" }],
      },
    })
  );
  assert.ok(readyZh.includes('aria-label="工作空间切换"'), "ZH TopBar switcher must be localized");
  assert.ok(readyZh.includes('data-testid="topbar-search-popover"'));
  assert.ok(readyZh.includes('data-testid="topbar-search-scope-workspace"'));
  assert.ok(readyZh.includes('data-testid="topbar-search-scope-project"'));
  assert.ok(readyZh.includes('data-testid="topbar-search-degraded-banner"'));
  assert.ok(readyZh.includes('data-testid="topbar-search-group-application"'));
  assert.ok(readyZh.includes('data-testid="topbar-search-hit-application-fapp_demo_1"'));
  assert.ok(readyZh.includes('data-testid="topbar-search-group-project"'));
  assert.ok(readyZh.includes("DemoApplication"));

  // Loading, Error + Retry, and Empty states in EN (zero CJK)
  const loadingEn = renderWithLocale(
    "en",
    createElement(TopBar, { ...baseTopBarProps, searchStatus: "loading" })
  );
  assert.ok(loadingEn.includes('data-testid="topbar-search-loading"'));
  assert.equal(CJK_RE.test(loadingEn), false);

  const errorEn = renderWithLocale(
    "en",
    createElement(TopBar, {
      ...baseTopBarProps,
      searchStatus: "error",
      searchError: "Search failed",
    })
  );
  assert.ok(errorEn.includes('data-testid="topbar-search-error"'));
  assert.ok(errorEn.includes('data-testid="topbar-search-retry-btn"'));
  assert.equal(CJK_RE.test(errorEn), false);

  const emptyEn = renderWithLocale(
    "en",
    createElement(TopBar, {
      ...baseTopBarProps,
      searchStatus: "ready",
      workspaceSearchResult: {
        workspace_id: "personal",
        query: "DemoApplication",
        total_hits: 0,
        groups: [],
        degraded_sources: [],
      },
    })
  );
  assert.ok(emptyEn.includes('data-testid="topbar-search-empty"'));
  assert.equal(CJK_RE.test(emptyEn), false);

  // App.tsx wiring checks: workspace_object_search + C07 workspace key isolation + U18 vault resume
  const appSrc = readSrc("App.tsx");
  assert.ok(appSrc.includes('command: "workspace_object_search"'));
  assert.ok(appSrc.includes("searchRequestSeqRef"));
  assert.ok(appSrc.includes('data-testid="vault-resume-banner"'));
  assert.ok(appSrc.includes('data-testid="vault-resume-confirm-btn"'));
  for (const viewTag of [
    "<TemplatesView",
    "<ContainersView",
    "<ServersView",
    "<AgentsView",
    "<WorkflowsView",
    "<FadeAppsCenterView",
    "<FadeTasksCenterView",
    "<FadeOrgAdminView",
  ]) {
    const idx = appSrc.indexOf(viewTag);
    assert.ok(idx >= 0, `App.tsx missing ${viewTag}`);
    const slice = appSrc.slice(idx, idx + 200);
    assert.ok(
      slice.includes("key={activeFadeWorkspace.workspace_id}"),
      `App.tsx ${viewTag} must remount with key={activeFadeWorkspace.workspace_id}`
    );
  }

  // U12: WorkflowCanvas localizes controls via ariaLabelConfig
  const wfCanvasSrc = readSrc("components/WorkflowCanvas.tsx");
  assert.ok(wfCanvasSrc.includes("controls.zoomIn.ariaLabel"));
  assert.ok(wfCanvasSrc.includes("controls.fitView.ariaLabel"));
  assert.ok(wfCanvasSrc.includes("controls.interactive.ariaLabel"));

  // U18: VaultUnlockModal renders pending operation banner
  const vaultResumeHtml = renderWithLocale(
    "zh",
    createElement(VaultUnlockModal, {
      open: true,
      initialMode: "unlock",
      vaultStatus: {
        backend: "profile_file_vault",
        schema_version: 2,
        master_password_configured: true,
        unlocked: false,
        idle_lock_secs: 900,
      },
      pendingOperationLabel: "Save Git Token",
      onClose: () => {},
      onSuccess: () => {},
    })
  );
  assert.ok(vaultResumeHtml.includes('data-testid="vault-pending-operation-banner"'));
  assert.ok(vaultResumeHtml.includes("Save Git Token"));
});

test("2D-CORE-04: OverviewTab implements Source-First Wizard (U02), Git Commit Lock (U03/F01), and Project Doc Read-Back + 3-Way Conflict (F09)", () => {
  for (const locale of ["zh", "en"]) {
    const wizardHtml = renderWithLocale(
      locale,
      createElement(OverviewTab, {
        sections: ["wizard"],
        projectDir: "",
        refreshToken: 0,
        profileInfo: null,
        hwReport: null,
        onSelectProjectDir: () => {},
        onProjectsChanged: () => {},
      })
    );
    // Step 1 selects source FIRST without showing domain profile upfront
    assert.ok(wizardHtml.includes('data-testid="wizard-step1-source"'));
    assert.ok(wizardHtml.includes('data-testid="wizard-source-none"'));
    assert.ok(wizardHtml.includes('data-testid="wizard-source-official"'));
    assert.ok(wizardHtml.includes('data-testid="wizard-source-local"'));
    assert.ok(wizardHtml.includes('data-testid="wizard-source-git"'));
    assert.ok(wizardHtml.includes('data-testid="wizard-source-existing"'));
    assert.equal(
      wizardHtml.includes('data-testid="wizard-profile-selector"'),
      false,
      "Step 1 must pick source first before domain profile"
    );
    if (locale === "en") {
      assert.equal(CJK_RE.test(wizardHtml), false, "EN OverviewTab wizard leaked CJK");
    }

    const specHtml = renderWithLocale(
      locale,
      createElement(OverviewTab, {
        sections: ["spec"],
        projectDir: "/tmp/demo-proj",
        refreshToken: 0,
        profileInfo: null,
        hwReport: null,
        onSelectProjectDir: () => {},
        onProjectsChanged: () => {},
      })
    );
    assert.ok(specHtml.includes('data-testid="overview-assets-panel"'));
    assert.ok(specHtml.includes('data-testid="overview-asset-read-btn"'));
    assert.ok(specHtml.includes('data-testid="overview-asset-save-btn"'));
    assert.ok(specHtml.includes('data-testid="overview-asset-baseline-hint"'));
    if (locale === "en") {
      assert.equal(CJK_RE.test(specHtml), false, "EN OverviewTab spec leaked CJK");
    }
  }

  const overviewSrc = readSrc("components/OverviewTab.tsx");
  for (const marker of [
    "expected_commit_sha",
    "resolved_commit_sha",
    "GIT_PREVIEW_COMMIT_DRIFT",
    "wizard-git-commit-drift-banner",
    "wizard-git-repreview-btn",
    "wizard-git-flow-summary",
    "git-detection-submodules-warning",
    "git-detection-lfs-warning",
    "git-detection-license",
    "git-detection-lockfiles",
    'command: "project_doc_list"',
    'command: "project_doc_read"',
    "overview-asset-conflict-panel",
    "overview-asset-conflict-draft",
    "overview-asset-conflict-latest",
    "overview-asset-refresh-baseline-btn",
  ]) {
    assert.ok(overviewSrc.includes(marker), `OverviewTab.tsx missing ${marker}`);
  }
});

test("2D-CORE-05: SettingsView uses 3-tier layering without repeated Simulation Mode across normal tabs and localizes Git labels", async () => {
  const { default: SettingsView } = await import("../src/views/SettingsView.tsx");
  const personal = createDefaultPersonalWorkspace();
  const baseProps = {
    projectDir: "/tmp/demo",
    refreshToken: 0,
    profileInfo: null,
    ownerStatus: null,
    ownerActionBusy: false,
    diagBusy: false,
    diagReport: null,
    onRestartOwner: () => {},
    onExportDiagnostics: () => {},
    onSelectProjectDir: () => {},
    onProjectsChanged: () => {},
    activeWorkspace: personal,
  };

  for (const normalTab of ["preferences", "localBackup", "localEnv", "tunnel", "gitAuth", "system"]) {
    for (const locale of ["zh", "en"]) {
      const html = renderWithLocale(
        locale,
        createElement(SettingsView, { ...baseProps, activeSettingsTab: normalTab })
      );
      assert.ok(html.includes('data-testid="settings-tier-tabs"'));
      assert.ok(html.includes('data-testid="settings-tier-preferences"'));
      assert.ok(html.includes('data-testid="settings-tier-local-backup"'));
      assert.ok(html.includes('data-testid="settings-tier-advanced-diag"'));
      assert.equal(
        html.includes('data-testid="settings-simulation-mode-panel"'),
        false,
        `SettingsView(${normalTab}, ${locale}) must NOT repeat Simulation Mode panel`
      );
      if (locale === "en") {
        assert.equal(CJK_RE.test(html), false, `EN SettingsView(${normalTab}) leaked CJK`);
      }
    }
  }

  // Tier 3 Advanced Diagnostics DOES house Simulation Mode + Diagnostics + Owner
  for (const locale of ["zh", "en"]) {
    const advHtml = renderWithLocale(
      locale,
      createElement(SettingsView, { ...baseProps, activeSettingsTab: "advancedDiag" })
    );
    assert.ok(advHtml.includes('data-testid="settings-simulation-mode-panel"'));
    assert.ok(advHtml.includes('data-testid="settings-diagnostics-panel"'));
    assert.ok(advHtml.includes('data-testid="settings-owner-panel"'));
    if (locale === "en") {
      assert.equal(CJK_RE.test(advHtml), false, "EN SettingsView(advancedDiag) leaked CJK");
    }
  }

  // U12/U13: Git tab shows Project->Code notice and localized ZH labels (no raw English labels)
  const gitZhHtml = renderWithLocale(
    "zh",
    createElement(SettingsView, { ...baseProps, activeSettingsTab: "gitAuth" })
  );
  assert.ok(gitZhHtml.includes('data-testid="settings-git-project-code-notice"'));
  assert.ok(gitZhHtml.includes(MESSAGES.zh.settingsGitRepoIdLabel));
  assert.ok(gitZhHtml.includes(MESSAGES.zh.settingsGitSourceBranchLabel));
  assert.equal(gitZhHtml.includes("Repo ID / Slug"), false);
  assert.equal(gitZhHtml.includes("Source Branch"), false);
});

test("2D-CORE-06: All Track 2D edited files contain zero hardcoded CJK literals outside i18n.tsx and preserve i18n parity", () => {
  const zhKeys = Object.keys(MESSAGES.zh).sort();
  const enKeys = Object.keys(MESSAGES.en).sort();
  assert.deepStrictEqual(zhKeys, enKeys);

  const ownedNonI18nFiles = [
    "shell/navigation.ts",
    "shell/AppChrome.tsx",
    "shell/TopBar.tsx",
    "shell/GlobalSidePanel.tsx",
    "App.tsx",
    "services/bridge.ts",
    "views/HomeView.tsx",
    "views/SettingsView.tsx",
    "components/OverviewTab.tsx",
    "components/VaultUnlockModal.tsx",
    "components/WorkflowCanvas.tsx",
  ];

  const violations = [];
  for (const rel of ownedNonI18nFiles) {
    const filePath = path.join(DESKTOP_SRC_DIR, rel);
    const content = fs.readFileSync(filePath, "utf8");
    const kind = rel.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
    const sf = ts.createSourceFile(filePath, content, ts.ScriptTarget.Latest, true, kind);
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
          const { line, character } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
          violations.push(`${rel}:${line + 1}:${character + 1}: ${JSON.stringify(node.text.trim())}`);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  assert.deepEqual(violations, [], `Hardcoded CJK in Track 2D files:\n${violations.join("\n")}`);
});
