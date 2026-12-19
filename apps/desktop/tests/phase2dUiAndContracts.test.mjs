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
const { default: SettingsView } = await import("../src/views/SettingsView.tsx");
const { default: TemplatesView } = await import("../src/views/TemplatesView.tsx");
const { default: SkillsView } = await import("../src/views/SkillsView.tsx");
const { default: FadeOrgAdminView } = await import("../src/views/FadeOrgAdminView.tsx");
const { default: FadeOrgInstanceLicensePanel } = await import(
  "../../web-portal/src/components/FadeOrgInstanceLicensePanel.tsx"
);
const { default: BillingPanel } = await import(
  "../../web-portal/src/components/BillingPanel.tsx"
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

function makeOrgWorkspace(overrides = {}) {
  const personal = createDefaultPersonalWorkspace();
  return {
    ...personal,
    workspace_id: "ws_org_oinst_2d_org_2d",
    workspace_type: "organization",
    organization_id: "org_2d",
    org_instance_id: "oinst_2d",
    display_name: "Phase 2D Org",
    org_server_url: "http://127.0.0.1:8787",
    connection_state: "active_online",
    license_state: "active",
    active_member_id: "mem_owner_2d",
    policy_version: 2,
    ...overrides,
  };
}

function makeOwnerGrant() {
  return {
    member_id: "mem_owner_2d",
    org_instance_id: "oinst_2d",
    organization_id: "org_2d",
    login_handle: "owner@2d.internal",
    display_name: "Org Owner",
    department_id: "dept_eng",
    role: "owner",
    status: "active",
    extra_actions: [],
    denied_actions: [],
    granted_project_ids: [],
    export_authorized_project_ids: [],
    granted_host_ids: [],
    granted_app_ids: [],
    authorized_device_ids: ["dev_2d"],
    policy_version: 2,
    updated_at: "2026-12-19T00:00:00Z",
  };
}

test("2D-CONTRACT-01: bridge.ts PURE_READ_REQUEST_COMMANDS matches protocol L0Read+Ui (ui_l0_count>=90, mcp_l3=0, backup_plan_list)", () => {
  const protoText = fs.readFileSync(PROTOCOL_LIB_RS, "utf8");
  const bridgeText = fs.readFileSync(BRIDGE_TS, "utf8");
  const bindingsText = fs.readFileSync(BINDINGS_TS, "utf8");

  const surfaceHasUi = new Map();
  const surfaceHasMcp = new Map();
  for (const [, name, body] of protoText.matchAll(
    /pub\s+const\s+(SURFACES_[A-Z0-9_]+)\s*:\s*&\[CommandSurface\]\s*=\s*&\[([^\]]+)\];/g
  )) {
    surfaceHasUi.set(name, body.includes("CommandSurface::Ui"));
    surfaceHasMcp.set(name, body.includes("CommandSurface::Mcp"));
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
        isL0Read: permM[1] === "L0Read",
        isL3: permM[1] === "L3HumanOnly",
        hasUi: Boolean(surfaceHasUi.get(surfM[1])),
        hasMcp: Boolean(surfaceHasMcp.get(surfM[1])),
      });
    }
  }

  const implStart = protoText.indexOf("pub fn descriptor(&self)");
  const implEnd = protoText.indexOf("pub fn command_id(&self)", implStart);
  assert.ok(implStart >= 0 && implEnd > implStart, "Missing CommandRequest::descriptor()");
  const implBlock = protoText.slice(implStart, implEnd);

  const allL0Reads = new Set();
  const expectedUiL0Reads = new Set();
  const mutatingCommands = new Set();
  const mcpL3Commands = [];
  for (const [, variant, descName] of implBlock.matchAll(
    /Self::([A-Za-z0-9_]+)(?:\s*\{[^}]*\})?\s*=>\s*&(DESC_[A-Z0-9_]+)/g
  )) {
    const snake = toSnakeCase(variant);
    const info = descDefs.get(descName);
    assert.ok(info, `Missing descriptor ${descName} for ${variant}`);
    if (info.isL3 && info.hasMcp) {
      mcpL3Commands.push(snake);
    }
    if (info.isL0Read) {
      allL0Reads.add(snake);
      if (info.hasUi) {
        expectedUiL0Reads.add(snake);
      }
    } else {
      mutatingCommands.add(snake);
    }
  }

  const setMatch = bridgeText.match(
    /const\s+PURE_READ_REQUEST_COMMANDS\s*=\s*new\s+Set<string>\(\[([\s\S]*?)\]\);/
  );
  assert.ok(setMatch, "PURE_READ_REQUEST_COMMANDS not found in bridge.ts");
  const bridgeReadCmds = new Set([...setMatch[1].matchAll(/"([a-z0-9_]+)"/g)].map((m) => m[1]));

  assert.equal(
    mcpL3Commands.length,
    0,
    `Strictly 0 L3 MCP tools allowed, found: ${mcpL3Commands.join(", ")}`
  );
  assert.ok(
    expectedUiL0Reads.size >= 90,
    `Expected ui_l0_count >= 90 L0Read+Ui commands, found ${expectedUiL0Reads.size}`
  );
  assert.ok(bridgeReadCmds.has("backup_plan_list"), "backup_plan_list must be in PURE_READ_REQUEST_COMMANDS");

  const missingUiL0 = [...expectedUiL0Reads].filter((c) => !bridgeReadCmds.has(c));
  const mutatingInBridge = [...bridgeReadCmds].filter((c) => mutatingCommands.has(c));
  const unknownInBridge = [...bridgeReadCmds].filter(
    (c) => !allL0Reads.has(c) && !mutatingCommands.has(c)
  );

  assert.deepEqual(missingUiL0, [], `Missing L0Read+Ui commands in bridge.ts: ${missingUiL0}`);
  assert.deepEqual(mutatingInBridge, [], `Mutating commands leaked into PURE_READ_REQUEST_COMMANDS: ${mutatingInBridge}`);
  assert.deepEqual(unknownInBridge, [], `Unknown commands in PURE_READ_REQUEST_COMMANDS: ${unknownInBridge}`);

  for (const sym of [
    "tunnel_reverse_bind",
    "tunnel_caddy_deploy",
    "backup_plan_upsert",
    "backup_plan_list",
    "backup_plan_run",
    "git_repo_operate",
    "git_org_gitea_deploy",
    "org_template_submit",
    "org_template_review",
    "org_template_policy_update",
    "TunnelReverseBindReq",
    "TunnelCaddyDeployReq",
    "BackupPlanUpsertReq",
    "BackupPlanRunReq",
    "GitRepoOperateReq",
    "GitOrgGiteaDeployReq",
    "OrgTemplateSubmitReq",
    "OrgTemplateReviewReq",
    "OrgTemplatePolicyDto",
  ]) {
    assert.ok(bindingsText.includes(sym), `bindings.ts missing 2D symbol: ${sym}`);
  }
});

test("2D-CONTRACT-02: i18n.tsx maintains 100% ZH/EN parity (>= 2727 keys) and zero CJK outside i18n.tsx", () => {
  const zhKeys = Object.keys(MESSAGES.zh);
  const enKeys = Object.keys(MESSAGES.en);

  assert.ok(zhKeys.length >= 2727, `Expected >= 2727 i18n keys, got ${zhKeys.length}`);
  assert.deepEqual(
    zhKeys.filter((k) => !(k in MESSAGES.en)),
    [],
    "Keys in zh missing from en"
  );
  assert.deepEqual(
    enKeys.filter((k) => !(k in MESSAGES.zh)),
    [],
    "Keys in en missing from zh"
  );

  for (const k of [
    "v2SettingsTabOssR2",
    "v2SettingsTabTunnel",
    "v2SettingsTabGit",
    "backupPlanTitle",
    "backupPlanOrgOwnershipBadge",
    "tplScopeOfficialBadge",
    "tplScopeThisOrgBadge",
    "orgTplSubmitTitle",
    "commercialSeatLimitLabel",
    "commercialAddSeatsBtn",
  ]) {
    assert.ok(k in MESSAGES.zh && k in MESSAGES.en, `Missing 2D i18n key: ${k}`);
  }

  const violations = [];
  for (const filePath of collectSourceFiles(DESKTOP_SRC_DIR)) {
    if (path.resolve(filePath) === path.resolve(I18N_FILE)) continue;
    const content = fs.readFileSync(filePath, "utf8");
    const sf = ts.createSourceFile(filePath, content, ts.ScriptTarget.Latest, true, scriptKindFor(filePath));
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

test("2D-UI-01: SettingsView exposes encrypted backup plans, tunnel/Caddy, and Git/MIT Gitea tabs in ZH & EN", () => {
  const personal = createDefaultPersonalWorkspace();
  const baseProps = {
    projectDir: "/tmp/p2d-proj",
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

  for (const [tab, expectedTestIds] of [
    [
      "storageBackup",
      [
        "settings-backup-plans-panel",
        "backup-plan-wpmbak1-badge",
        "backup-plan-provider-select",
        "backup-plan-passphrase-input",
        "backup-plan-save-btn",
      ],
    ],
    [
      "tunnel",
      [
        "settings-tunnel-2d-panel",
        "settings-tunnel-caddy-deploy-btn",
        "settings-tunnel-reverse-bind-btn",
        "tunnel-domain-input",
      ],
    ],
    [
      "gitAuth",
      [
        "settings-git-platform-select",
        "settings-git-ops-panel",
        "git-op-clone-btn",
        "settings-org-gitea-deploy-panel",
        "settings-org-gitea-deploy-btn",
      ],
    ],
  ]) {
    for (const locale of ["zh", "en"]) {
      const html = renderWithLocale(
        locale,
        createElement(SettingsView, { ...baseProps, activeSettingsTab: tab })
      );
      for (const tid of expectedTestIds) {
        assert.ok(html.includes(`data-testid="${tid}"`), `SettingsView(${tab},${locale}) missing ${tid}`);
      }
      if (locale === "en") {
        assert.equal(CJK_RE.test(html), false, `EN SettingsView(${tab}) leaked CJK`);
      }
    }
  }

  const src = fs.readFileSync(path.join(DESKTOP_DIR, "src/views/SettingsView.tsx"), "utf8");
  for (const sym of [
    "backup_plan_upsert",
    "backup_plan_run",
    "tunnel_caddy_deploy",
    "tunnel_reverse_bind",
    "git_repo_operate",
    "git_org_gitea_deploy",
    "webdav",
    "gitea/gitea:1.22.6",
  ]) {
    assert.ok(src.includes(sym), `SettingsView.tsx missing 2D symbol: ${sym}`);
  }
});

test("2D-UI-02: TemplatesView and SkillsView enforce Official vs ThisOrg scope separation", () => {
  const personal = createDefaultPersonalWorkspace();
  const orgWs = makeOrgWorkspace();

  for (const locale of ["zh", "en"]) {
    const tplPersonal = renderWithLocale(
      locale,
      createElement(TemplatesView, {
        projectDir: "",
        projects: [],
        refreshToken: 0,
        profileInfo: null,
        initialSubTab: "projectTemplates",
        onSelectProjectDir: () => {},
        onProjectsChanged: () => {},
        activeWorkspace: personal,
        onOpenWizard: () => {},
      })
    );
    assert.ok(tplPersonal.includes('data-testid="templates-scope-official-section"'));
    assert.ok(tplPersonal.includes('data-testid="fade-b03-personal-no-private-tpl"'));
    assert.equal(tplPersonal.includes('data-testid="templates-org-submit-panel"'), false);

    const tplOrg = renderWithLocale(
      locale,
      createElement(TemplatesView, {
        projectDir: "",
        projects: [],
        refreshToken: 0,
        profileInfo: null,
        initialSubTab: "projectTemplates",
        onSelectProjectDir: () => {},
        onProjectsChanged: () => {},
        activeWorkspace: orgWs,
        onOpenWizard: () => {},
      })
    );
    assert.ok(tplOrg.includes('data-testid="templates-scope-official-section"'));
    assert.ok(tplOrg.includes('data-testid="templates-org-submit-panel"'));
    assert.ok(tplOrg.includes('data-testid="templates-org-submit-btn"'));
    assert.equal(tplOrg.includes('data-testid="fade-b03-personal-no-private-tpl"'), false);

    const skillsOrg = renderWithLocale(
      locale,
      createElement(SkillsView, {
        projectDir: "",
        refreshToken: 0,
        activeWorkspace: orgWs,
      })
    );
    assert.ok(skillsOrg.includes('data-testid="skills-scope-official-section"'));
    assert.ok(skillsOrg.includes('data-testid="skills-scope-this-org-section"'));
    assert.ok(skillsOrg.includes('data-testid="skills-org-submit-panel"'));

    if (locale === "en") {
      assert.equal(CJK_RE.test(tplPersonal), false, "EN TemplatesView(personal) leaked CJK");
      assert.equal(CJK_RE.test(tplOrg), false, "EN TemplatesView(org) leaked CJK");
      assert.equal(CJK_RE.test(skillsOrg), false, "EN SkillsView(org) leaked CJK");
    }
  }

  const tplSrc = fs.readFileSync(path.join(DESKTOP_DIR, "src/views/TemplatesView.tsx"), "utf8");
  for (const sym of [
    "templates-scope-official-section",
    "templates-scope-this-org-section",
    "isThisOrgEvaluatedTemplate",
    "org_template_submit",
  ]) {
    assert.ok(tplSrc.includes(sym), `TemplatesView.tsx missing 2D scope symbol: ${sym}`);
  }
});

test("2D-UI-03: FadeOrgAdminView exposes pure node license, org template review/policy, and governance links (O01/T09)", () => {
  const personal = createDefaultPersonalWorkspace();
  const orgWs = makeOrgWorkspace();
  const ownerGrant = makeOwnerGrant();

  const personalHtml = renderWithLocale(
    "en",
    createElement(FadeOrgAdminView, {
      activeWorkspace: personal,
      memberGrant: null,
      onWorkspaceChanged: () => {},
    })
  );
  assert.ok(personalHtml.includes('data-testid="fade-org-personal-guard"'));

  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(FadeOrgAdminView, {
        activeWorkspace: orgWs,
        memberGrant: ownerGrant,
        onWorkspaceChanged: () => {},
      })
    );
    for (const tid of [
      "fade-org-admin-workbench",
      "fade-org-template-review-queue",
      "fade-org-template-policy-panel",
      "fade-org-policy-update-btn",
      "fade-org-governance-links-panel",
    ]) {
      assert.ok(html.includes(`data-testid="${tid}"`), `FadeOrgAdminView(${locale}) missing ${tid}`);
    }
    assert.ok(!html.includes('data-testid="fade-org-add-seats-btn"'), "O01: seat add-on button must stay removed");
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN FadeOrgAdminView leaked CJK");
    }
  }

  const src = fs.readFileSync(path.join(DESKTOP_DIR, "src/views/FadeOrgAdminView.tsx"), "utf8");
  assert.ok(src.includes("org_template_review"));
  assert.ok(src.includes("org_template_policy_update"));
});

test("2D-WEB-01: Web Portal FadeOrgInstanceLicensePanel & BillingPanel expose Pure Node License (O01/D2)", () => {
  const licHtml = renderToStaticMarkup(
    createElement(FadeOrgInstanceLicensePanel, {
      apiBase: "https://api.wpmmcc.dev",
      token: "test-user-jwt",
      onNotify: () => {},
    })
  );
  for (const tid of [
    "fade-org-instance-license-panel",
    "fade-org-included-features",
    "fade-org-instance-id-input",
    "fade-org-instance-buy-btn",
    "fade-release-distribution-card",
  ]) {
    assert.ok(licHtml.includes(`data-testid="${tid}"`), `FadeOrgInstanceLicensePanel missing ${tid}`);
  }
  assert.ok(!licHtml.includes('data-testid="fade-org-seat-count-input"'), "O01: seat count selector must stay removed");

  const billingHtml = renderToStaticMarkup(
    createElement(BillingPanel, {
      apiBase: "https://api.wpmmcc.dev",
      token: "test-user-jwt",
      initialEntitlements: null,
      onRefresh: () => {},
      onNotify: () => {},
    })
  );
  assert.ok(billingHtml.includes('data-testid="personal-free-unlimited-banner"'));
  assert.ok(billingHtml.includes('data-testid="fade-org-instance-license-panel"'));

  const licSrc = fs.readFileSync(
    path.join(REPO_ROOT, "apps/web-portal/src/components/FadeOrgInstanceLicensePanel.tsx"),
    "utf8"
  );
  assert.ok(licSrc.includes("fade-org-instances-list"));
  assert.ok(!licSrc.includes("fade-org-instance-add-seats-"), "O01: seat add-on controls must stay removed");
  assert.ok(licSrc.includes("seat_limit"));
});
