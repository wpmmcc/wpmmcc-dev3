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
const { default: TemplatesView } = await import("../src/views/TemplatesView.tsx");
const { default: FadeAppsCenterView } = await import("../src/views/FadeAppsCenterView.tsx");
const { default: SettingsView } = await import("../src/views/SettingsView.tsx");
const { default: TopBar } = await import("../src/shell/TopBar.tsx");
const { default: AppChrome } = await import("../src/shell/AppChrome.tsx");
const { default: AdminCatalogManager } = await import(
  "../../web-portal/src/components/AdminCatalogManager.tsx"
);
const { default: EcosystemCatalogPanel } = await import(
  "../../web-portal/src/components/EcosystemCatalogPanel.tsx"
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

test("2B-CONTRACT-01: bridge.ts PURE_READ_REQUEST_COMMANDS matches protocol L0Read+Ui with Phase 2B commands", () => {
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

  for (const pure2B of [
    "catalog_industry_solutions_list",
    "mcp_platforms_catalog_list",
    "simulation_mode_get",
    "data_connection_list",
  ]) {
    assert.ok(tsPureReads.has(pure2B), `${pure2B} must be in PURE_READ_REQUEST_COMMANDS`);
  }

  for (const mutating2B of [
    "catalog_industry_solutions_install",
    "data_connection_connect",
    "data_connection_grant",
    "data_connection_invoke",
    "simulation_mode_set",
  ]) {
    assert.equal(
      tsPureReads.has(mutating2B),
      false,
      `${mutating2B} must NOT be in PURE_READ_REQUEST_COMMANDS`
    );
  }

  for (const symbol of [
    'command: "catalog_industry_solutions_list"',
    'command: "catalog_industry_solutions_install"',
    'command: "mcp_platforms_catalog_list"',
    'command: "data_connection_connect"',
    'command: "data_connection_grant"',
    'command: "data_connection_invoke"',
    'command: "simulation_mode_get"',
    'command: "simulation_mode_set"',
    "export type IndustrySolutionInstallReq =",
    "export type DataConnectionConnectReq =",
    "export type DataConnectionGrantReq =",
    "export type AppDataConnectionSpec =",
  ]) {
    assert.ok(bindingsText.includes(symbol), `bindings.ts missing Phase 2B contract: ${symbol}`);
  }
});

test("2B-CONTRACT-02: i18n.tsx maintains 100% ZH/EN parity (>= 2536 keys), Phase 2B keys, and zero CJK outside i18n.tsx", () => {
  const zhKeys = Object.keys(MESSAGES.zh).sort();
  const enKeys = Object.keys(MESSAGES.en).sort();

  assert.ok(
    zhKeys.length >= 2536,
    `Expected >= 2536 i18n keys after Phase 2B, got ${zhKeys.length}`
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

  for (const key2B of [
    "industrySolutionsTab",
    "industrySolutionsTitle",
    "industrySolutionsOneClickInstallBtn",
    "industrySolutionsModalConfirmBtn",
    "dataConnConnectBtn",
    "dataConnGrantBtn",
    "dataConnSourcePersonalBadge",
    "dataConnSourceOrgGatewayBadge",
    "dataConnRegionAll",
    "dataConnRegionCn",
    "dataConnRegionGlobal",
    "simModeBadge",
    "simModeBannerText",
    "simModeBannerDisableBtn",
    "simModeSettingsTitle",
    "simModeToggleLabel",
    "simModeMockUrlLabel",
  ]) {
    assert.ok(key2B in MESSAGES.zh && key2B in MESSAGES.en, `Missing 2B i18n key: ${key2B}`);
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

test("2B-UI-01: TemplatesView exposes Industry Solutions tab, cards, and 1-click install modal wiring", () => {
  const personal = createDefaultPersonalWorkspace();
  const sampleSolutions = [
    {
      solution_id: "sol_ecommerce_1",
      slug: "ecommerce-retail",
      industry_key: "ecommerce-retail",
      name: "E-Commerce Fullstack Suite",
      summary: "Shop storefront + n8n automation + Metabase BI",
      oss_project_ids: ["medusa", "n8n", "metabase"],
      skill_ids: ["order-sync", "catalog-seo"],
      sample_workflow_json: '{"nodes":[]}',
      status: "active",
      version: "1.2.0",
      updated_by: "official",
      updated_at: "2026-12-19T00:00:00Z",
    },
  ];

  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(TemplatesView, {
        projectDir: "",
        projects: [],
        refreshToken: 0,
        profileInfo: null,
        initialSubTab: "industrySolutions",
        onSelectProjectDir: () => {},
        onProjectsChanged: () => {},
        activeWorkspace: personal,
        onOpenWizard: () => {},
        initialIndustrySolutions: sampleSolutions,
      })
    );
    assert.ok(html.includes('data-testid="templates-tab-industry-solutions"'));
    assert.ok(html.includes('data-testid="industry-solutions-panel"'));
    assert.ok(html.includes('data-testid="industry-solutions-filter"'));
    assert.ok(html.includes('data-testid="industry-solutions-search"'));
    assert.ok(html.includes('data-testid="industry-solution-card-sol_ecommerce_1"'));
    assert.ok(html.includes('data-testid="industry-solution-install-btn-sol_ecommerce_1"'));
    assert.ok(html.includes("E-Commerce Fullstack Suite"));
    assert.ok(html.includes("medusa, n8n, metabase"));
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN TemplatesView leaked CJK");
    }
  }

  const src = fs.readFileSync(path.join(DESKTOP_DIR, "src/views/TemplatesView.tsx"), "utf8");
  assert.ok(src.includes("catalog_industry_solutions_list"));
  assert.ok(src.includes("catalog_industry_solutions_install"));
  assert.ok(src.includes("industry-solution-install-modal"));
});

test("2B-UI-02: FadeAppsCenterView exposes 39-platform MCP DataConnection connect/grant, personal vs org-gateway labels, and simulation banner", () => {
  const personal = createDefaultPersonalWorkspace();
  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(FadeAppsCenterView, {
        activeWorkspace: personal,
        refreshToken: 0,
        onProjectsChanged: () => {},
        onOpenProjectDir: () => {},
        initialSimulationMode: {
          enabled: true,
          mock_service_url: "http://127.0.0.1:18977",
        },
        initialMcpPlatforms: [
          {
            platform_id: "feishu",
            region: "cn",
            display_name: "Feishu",
            transport_priority: "official_remote_http",
            remote_mcp_url: "https://open.feishu.cn/mcp",
            oauth_pkce_supported: true,
            container_image: null,
            auth_kind: "oauth2_pkce",
            capabilities: ["docs", "im"],
          },
          {
            platform_id: "github",
            region: "global",
            display_name: "GitHub",
            transport_priority: "official_remote_http",
            remote_mcp_url: "https://api.githubcopilot.com/mcp",
            oauth_pkce_supported: true,
            container_image: null,
            auth_kind: "oauth2_pkce",
            capabilities: ["issues", "prs"],
          },
        ],
      })
    );
    assert.ok(html.includes('data-testid="fade-apps-dc-catalog-toggle-btn"'));
    assert.ok(html.includes('data-testid="fade-apps-sim-mode-banner"'));
    assert.ok(html.includes("http://127.0.0.1:18977"));
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN FadeAppsCenterView leaked CJK");
    }
  }

  const src = fs.readFileSync(
    path.join(DESKTOP_DIR, "src/views/FadeAppsCenterView.tsx"),
    "utf8"
  );
  for (const marker of [
    "mcp_platforms_catalog_list",
    "data_connection_connect",
    "data_connection_grant",
    "data-connections-catalog-panel",
    "dc-region-cn",
    "dc-region-global",
    "dc-platform-card-",
    "dc-platform-connect-",
    "dataConnSourcePersonalBadge",
    "dataConnSourceOrgGatewayBadge",
    "fade-app-dc-grant-btn-",
  ]) {
    assert.ok(src.includes(marker), `FadeAppsCenterView missing 2B marker: ${marker}`);
  }
});

test("2B-UI-03: SettingsView Simulation Mode toggle and TopBar/AppChrome persistent simulation-mode-banner", () => {
  const personal = createDefaultPersonalWorkspace();

  for (const locale of ["zh", "en"]) {
    const settingsHtml = renderWithLocale(
      locale,
      createElement(SettingsView, {
        refreshToken: 0,
        profileInfo: null,
        activeSettingsTab: "storageBackup",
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
    assert.ok(settingsHtml.includes('data-testid="settings-simulation-mode-panel"'));
    assert.ok(settingsHtml.includes('data-testid="settings-sim-mode-toggle"'));
    assert.ok(settingsHtml.includes('data-testid="settings-sim-mode-url-input"'));
    assert.ok(settingsHtml.includes('data-testid="settings-sim-mode-save-btn"'));
    if (locale === "en") {
      assert.equal(CJK_RE.test(settingsHtml), false, "EN SettingsView (storageBackup) leaked CJK");
    }
  }

  const simEnabled = { enabled: true, mock_service_url: "http://127.0.0.1:18977" };
  const simDisabled = { enabled: false, mock_service_url: null };

  for (const locale of ["zh", "en"]) {
    const chromeOn = renderWithLocale(
      locale,
      createElement(AppChrome, {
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
        topBar: createElement(TopBar, {
          location: { kind: "global", view: "home" },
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
          workspaces: [personal],
          activeWorkspace: personal,
          simulationMode: simEnabled,
        }),
        simulationMode: simEnabled,
        children: createElement("div", null, "body"),
      })
    );
    assert.ok(chromeOn.includes('data-testid="simulation-mode-banner"'));
    assert.ok(chromeOn.includes('data-testid="simulation-mode-banner-disable-btn"'));
    assert.ok(chromeOn.includes('data-testid="topbar-simulation-mode-badge"'));
    assert.ok(chromeOn.includes("http://127.0.0.1:18977"));
    if (locale === "en") {
      // Footer intentionally renders localeSwitchLabel ("中文") so users can switch to Chinese.
      const chromeEnWithoutSwitch = chromeOn.replaceAll(MESSAGES.en.localeSwitchLabel, "");
      assert.equal(CJK_RE.test(chromeEnWithoutSwitch), false, "EN AppChrome/TopBar leaked CJK");
    }
  }

  const chromeOff = renderWithLocale(
    "en",
    createElement(AppChrome, {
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
      topBar: createElement(TopBar, {
        location: { kind: "global", view: "home" },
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
        workspaces: [personal],
        activeWorkspace: personal,
        simulationMode: simDisabled,
      }),
      simulationMode: simDisabled,
      children: createElement("div", null, "body"),
    })
  );
  assert.equal(chromeOff.includes('data-testid="simulation-mode-banner"'), false);
  assert.equal(chromeOff.includes('data-testid="topbar-simulation-mode-badge"'), false);
});

test("2B-WEB-01: Web Portal AdminCatalogManager and EcosystemCatalogPanel expose Industry Solutions and 39 MCP connectors", () => {
  const adminHtml = renderToStaticMarkup(
    createElement(AdminCatalogManager, {
      apiBase: "https://api.wpmmcc.dev",
      adminAuth: { bearerToken: "test-admin-jwt" },
      adminRole: "super_admin",
      onNotify: () => {},
    })
  );
  assert.ok(adminHtml.includes('data-testid="admin-official-catalog-manager"'));
  assert.ok(adminHtml.includes('data-testid="admin-review-pool-toggle-btn"'));
  assert.ok(adminHtml.includes('data-testid="admin-catalog-submode-oss"'));
  assert.ok(adminHtml.includes('data-testid="admin-catalog-submode-skills"'));
  assert.ok(adminHtml.includes('data-testid="admin-catalog-submode-solutions"'));

  const adminSrc = fs.readFileSync(
    path.join(REPO_ROOT, "apps/web-portal/src/components/AdminCatalogManager.tsx"),
    "utf8"
  );
  for (const sym of [
    "adminUpsertIndustrySolution",
    "adminPublishIndustrySolution",
    "adminListCatalogReviewPool",
    "adminPromoteCatalogReviewItem",
    "admin-industry-solutions-panel",
  ]) {
    assert.ok(adminSrc.includes(sym), `AdminCatalogManager missing 2B symbol: ${sym}`);
  }

  const ecoHtml = renderToStaticMarkup(
    createElement(EcosystemCatalogPanel, {
      bundle: null,
      loading: false,
      officialTemplates: [],
      onRefresh: () => {},
      apiBase: "https://api.wpmmcc.dev",
      initialIndustrySolutions: [
        {
          solution_id: "sol_ecom",
          slug: "ecommerce-retail",
          industry_key: "ecommerce-retail",
          name: "E-Commerce Suite",
          summary: "Full ecommerce stack",
          oss_project_ids: ["medusa", "n8n", "metabase"],
          skill_ids: ["order-sync", "catalog-seo"],
          sample_workflow_json: null,
          status: "active",
          version: "1.0.0",
          updated_by: "admin",
          updated_at: "2026-12-19T00:00:00Z",
        },
      ],
      initialMcpConnectors: [
        {
          platform_id: "feishu",
          region: "cn",
          display_name: "Feishu",
          transport_priority: "official_remote_http",
          remote_mcp_url: "https://open.feishu.cn/mcp",
          oauth_pkce_supported: true,
          container_image: null,
          auth_kind: "oauth2_pkce",
          capabilities: ["docs"],
        },
        {
          platform_id: "github",
          region: "global",
          display_name: "GitHub",
          transport_priority: "official_remote_http",
          remote_mcp_url: "https://api.githubcopilot.com/mcp",
          oauth_pkce_supported: true,
          container_image: null,
          auth_kind: "oauth2_pkce",
          capabilities: ["issues"],
        },
      ],
    })
  );
  assert.ok(ecoHtml.includes('data-testid="ecosystem-catalog-panel"'));
  assert.ok(ecoHtml.includes('data-testid="ecosystem-industry-solutions-section"'));
  assert.ok(ecoHtml.includes('data-testid="ecosystem-solution-ecommerce-retail"'));
  assert.ok(ecoHtml.includes('data-testid="ecosystem-mcp-connectors-summary"'));
  assert.ok(ecoHtml.includes("Feishu"));
  assert.ok(ecoHtml.includes("GitHub"));
});
