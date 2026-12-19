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

const {
  default: TemplatesView,
  parseCloudTemplatesResponse,
  resolveTemplateSourceOrigin,
  formatSourceOriginBadge,
} = await import("../src/views/TemplatesView.tsx");
const {
  default: FadeAppsCenterView,
  filterInstallableTemplates,
  resolveAppCapabilities,
} = await import("../src/views/FadeAppsCenterView.tsx");
const { default: ContainersView } = await import("../src/views/ContainersView.tsx");
const { default: ServersView, resolveServerProbeStages } = await import(
  "../src/views/ServersView.tsx"
);
const {
  default: AgentsView,
  EMPTY_AGENT_CONFIG_FORM,
  diffAgentConfigForm,
} = await import("../src/views/AgentsView.tsx");
const { default: WorkflowsView } = await import("../src/views/WorkflowsView.tsx");
const { default: RemoteDeployPanel } = await import(
  "../src/components/RemoteDeployPanel.tsx"
);
const { default: AdeProjectBar, parseAdeReviewConflict } = await import(
  "../src/components/AdeProjectBar.tsx"
);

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

test("TemplatesView (T04/T05/T06/T07/C05/C07/U04): parseCloudTemplatesResponse reads data.templates, distinguishes source_origin, auto-syncs, and supports org new-version submit", () => {
  // T04: Strictly parse data.templates (NOT broken data.items!)
  assert.equal(parseCloudTemplatesResponse({ items: [{ id: "bad" }] }), null);
  assert.equal(parseCloudTemplatesResponse(null), null);

  const parsed = parseCloudTemplatesResponse({
    templates: [{ id: "tpl_cloud_1", name: "Cloud Blog", latest_version: "1.2.0" }],
    next_cursor: "cur_99",
    has_more: true,
    total_visible: 42,
  });
  assert.ok(parsed);
  assert.equal(parsed.templates.length, 1);
  assert.equal(parsed.templates[0].id, "tpl_cloud_1");
  assert.equal(parsed.next_cursor, "cur_99");
  assert.equal(parsed.has_more, true);
  assert.equal(parsed.total_visible, 42);

  // T06/C07: Honest source_origin badges
  assert.equal(
    resolveTemplateSourceOrigin({
      source_origin: "official_curated",
      entry: { catalog_scope: "official", official_maintained: true },
    }),
    "official_curated"
  );
  assert.equal(
    resolveTemplateSourceOrigin({
      source_origin: "official_indexed",
      entry: { catalog_scope: "official", official_maintained: false },
    }),
    "official_indexed"
  );
  assert.equal(
    resolveTemplateSourceOrigin({
      source_origin: "community",
      entry: { catalog_scope: "public_community", official_maintained: false },
    }),
    "community"
  );
  assert.equal(
    resolveTemplateSourceOrigin({
      source_scope: "this_org",
      entry: { catalog_scope: "org_private", official_maintained: false },
    }),
    "org_private"
  );
  assert.equal(formatSourceOriginBadge("official_curated", "zh").label, "官方制作");
  assert.equal(formatSourceOriginBadge("official_indexed", "zh").label, "官网收录");
  assert.equal(formatSourceOriginBadge("community", "zh").label, "社区");
  assert.equal(formatSourceOriginBadge("org_private", "zh").label, "本组织");

  // Source contracts
  const src = readSrc("views/TemplatesView.tsx");
  assert.ok(src.includes("parseCloudTemplatesResponse("));
  assert.equal(src.includes("(cldRes.data as { items?"), false, "Must not read broken data.items");
  assert.ok(src.includes("requestVersionRef"), "Must guard against out-of-order responses");
  assert.ok(src.includes("org_catalog_unavailable"), "Must surface org catalog unavailable state");
  assert.ok(src.includes("templates-cloud-error-banner"), "Must render explicit cloud error banner");
  assert.ok(src.includes("templates-cloud-retry-btn"), "Must render cloud retry button");
  assert.ok(src.includes("official-catalog-advanced-source-toggle"), "Must hide raw API URL behind collapsible toggle");
  const orgSubmitBlock = src.slice(
    src.indexOf("async function handleSubmitOrgTemplate"),
    src.indexOf("async function handleSubmitOrgTemplate") + 1600
  );
  assert.ok(orgSubmitBlock.includes("template_id: orgSubmitTargetTemplateId"), "Must forward existing template_id for org new version submit");
  assert.equal(/\btemplate_id:\s*null\b/.test(orgSubmitBlock), false, "Must not hardcode template_id: null on org_template_submit");
  assert.ok(src.includes("handleOpenTemplateInWizard"), "Must preserve template metadata when opening wizard");

  // SSR render in ZH & EN
  const personal = createDefaultPersonalWorkspace();
  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(TemplatesView, {
        activeWorkspace: personal,
        projectDir: "",
        refreshToken: 0,
        profileInfo: null,
        onSelectProjectDir: () => {},
        onProjectsChanged: () => {},
        onOpenWizard: () => {},
      })
    );
    assert.ok(html.includes('data-testid="templates-unified-search-bar"'));
    assert.ok(html.includes('data-testid="templates-unified-search-input"'));
    assert.ok(html.includes('data-testid="templates-source-filter"'));
    assert.ok(html.includes('data-testid="templates-tag-filter-input"'));
    assert.ok(html.includes('data-testid="official-catalog-advanced-source-toggle"'));
    // Raw API URL input must be collapsed by default
    assert.equal(html.includes('data-testid="official-catalog-api-url-input"'), false);
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN TemplatesView leaked CJK");
    }
  }
});

test("FadeAppsCenterView (C03/C05/U05/U08/U16/U17): dynamic catalog filter, zero Portal App / localTemplates / window.confirm / claude-code hardcoding, honest capabilities", () => {
  // C05: Dynamic installable filtering includes generic compose templates & excludes installable=false
  const filtered = filterInstallableTemplates([
    {
      entry: { template_id: "tpl_official_wordpress_site", name: "WordPress", version: "1.0.0", summary: "CMS" },
      effective_maturity: "T4",
      allows_verified_one_click: true,
      installable: true,
      executor_kind: "docker_compose_builtin",
    },
    {
      entry: { template_id: "tpl_official_wiki_experimental", name: "Wiki.js", version: "0.3.0", summary: "Wiki" },
      effective_maturity: "T2",
      allows_verified_one_click: false,
      installable: true,
      executor_kind: "docker_compose_generic",
    },
    {
      entry: { template_id: "tpl_catalog_only_t0", name: "Catalog Only", version: "0.1.0", summary: "Metadata" },
      effective_maturity: "T0",
      allows_verified_one_click: false,
      installable: false,
      executor_kind: null,
    },
  ]);
  assert.deepEqual(
    filtered.map((x) => x.entry.template_id),
    ["tpl_official_wordpress_site", "tpl_official_wiki_experimental"]
  );

  // C03: Per-app capabilities
  const shortcutCaps = resolveAppCapabilities(
    { app_id: "a1", app_type: "shortcut", origin_kind: "shortcut", has_source_code: false, license_allows_modification: false },
    []
  );
  assert.equal(shortcutCaps.can_backup, false);
  assert.equal(shortcutCaps.can_derive_project, false);

  const dcCaps = resolveAppCapabilities(
    { app_id: "a2", app_type: "data_connection", origin_kind: "data_connection", has_source_code: false, license_allows_modification: false },
    []
  );
  assert.equal(dcCaps.can_backup, false);
  assert.equal(dcCaps.can_derive_project, false);

  const multiCaps = resolveAppCapabilities(
    {
      app_id: "a3",
      app_type: "container_service",
      origin_kind: "direct_template",
      has_source_code: true,
      source_archive_path: "/tmp/a3.tar.gz",
      license_allows_modification: true,
    },
    [{ deployment_id: "d1" }, { deployment_id: "d2" }]
  );
  assert.equal(multiCaps.can_backup, true);
  assert.equal(multiCaps.requires_deployment_selection, true);

  // Source invariants
  const src = readSrc("views/FadeAppsCenterView.tsx");
  assert.equal(src.includes("const localTemplates = new Set"), false, "Must remove hardcoded 2-ID localTemplates whitelist");
  assert.equal(src.includes('useState("Portal App")'), false, "Must remove hardcoded English default Portal App");
  assert.equal(src.includes("window.confirm"), false, "Must replace window.confirm with RiskConfirmModal");
  assert.equal(src.includes('assigned_agent_id: "claude-code"'), false, "Must not hardcode claude-code in app maintenance ops");
  assert.equal(src.includes("!latestRel.source_checkpoint_id"), false, "Must not unnecessarily exclude source_checkpoint_id upgrades");
  assert.ok(src.includes("RiskConfirmModal"), "Must use RiskConfirmModal");
  assert.ok(src.includes("formatHumanErrorText"), "Must humanize errors");

  // SSR render in ZH & EN
  const personal = createDefaultPersonalWorkspace();
  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(FadeAppsCenterView, {
        activeWorkspace: personal,
        refreshToken: 0,
        prefillTemplateId: "tpl_official_wordpress_site",
        onProjectsChanged: () => {},
        onOpenProjectDir: () => {},
      })
    );
    assert.ok(html.includes('data-testid="fade-apps-search-input"'));
    assert.ok(html.includes('data-testid="fade-apps-install-summary"'));
    assert.ok(html.includes('data-testid="fade-apps-tech-details"'));
    assert.ok(html.includes('data-testid="fade-apps-ops-agent-bar"'));
    assert.equal(html.includes('value="Portal App"'), false);
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN FadeAppsCenterView leaked CJK");
    }
  }
});

test("ContainersView (C04/U08/U16/U17): search/filters, explicit res.ok error handling, RiskConfirmModal, real agent picker", () => {
  const src = readSrc("views/ContainersView.tsx");
  assert.equal(src.includes("window.confirm"), false, "ContainersView must not call window.confirm");
  assert.equal(src.includes('assigned_agent_id: "claude-code"'), false, "ContainersView must not hardcode claude-code");
  assert.ok(src.includes("RiskConfirmModal"), "ContainersView must use RiskConfirmModal");
  assert.ok(src.includes("if (!res.ok)"), "ContainersView handleAction must check res.ok");
  assert.ok(src.includes("actionInFlight"), "ContainersView must track per-row actionInFlight");
  assert.ok(src.includes("delete_impact"), "ContainersView must surface delete_impact");

  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(ContainersView, {
        projects: [],
        refreshToken: 0,
        onStopAllServices: () => {},
        onSelectProjectDir: () => {},
      })
    );
    assert.ok(html.includes('data-testid="containers-filter-bar"'));
    assert.ok(html.includes('data-testid="containers-search-input"'));
    assert.ok(html.includes('data-testid="containers-host-filter"'));
    assert.ok(html.includes('data-testid="containers-status-filter"'));
    assert.ok(html.includes('data-testid="containers-app-filter"'));
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN ContainersView leaked CJK");
    }
  }
});

test("ServersView (U06/U07/U16): zero fake defaults, unified SSH credential attachment, 5-stage probe model, collapsed advanced deploy", () => {
  // U06: TCP-only target MUST NOT report ssh_authenticated / engine_ready / deployable
  const tcpOnly = resolveServerProbeStages({ status: "tcp_reachable", probe_stage: "tcp_reachable" });
  assert.deepEqual(tcpOnly, {
    registered: true,
    tcp_reachable: true,
    ssh_authenticated: false,
    engine_ready: false,
    deployable: false,
  });

  const fullReady = resolveServerProbeStages({
    status: "ready",
    probe_stages: {
      registered: true,
      tcp_reachable: true,
      ssh_authenticated: true,
      engine_ready: true,
      deployable: true,
    },
  });
  assert.equal(fullReady.deployable, true);

  // Source invariants
  const src = readSrc("views/ServersView.tsx");
  assert.equal(src.includes('"SG-Container-Node-01"'), false, "Must remove fake server name default");
  assert.equal(src.includes('useState("127.0.0.1")'), false, "Must remove fake 127.0.0.1 default");
  assert.equal(src.includes('useState("ubuntu")'), false, "Must remove fake ubuntu default");
  assert.equal(src.includes("credential_ref: null,"), false, "Must not hardcode credential_ref: null");
  assert.ok(src.includes("host_key_sha256:"), "Must send host_key_sha256 on server_upsert");
  assert.ok(src.includes("ssh_password:"), "Must send ssh_password on server_upsert");
  assert.ok(src.includes("ssh_privkey:"), "Must send ssh_privkey on server_upsert");
  assert.ok(src.includes("if (!res.ok)"), "Must check res.ok on server_probe");

  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(ServersView, { projectDir: "", refreshToken: 0 })
    );
    assert.ok(html.includes('data-testid="server-host-key-input"'));
    assert.ok(html.includes('data-testid="server-credential-ref-input"'));
    assert.ok(html.includes('data-testid="server-ssh-password-input"'));
    assert.ok(html.includes('data-testid="server-ssh-privkey-input"'));
    assert.ok(html.includes('data-testid="servers-advanced-deploy-details"'));
    assert.ok(html.includes('data-testid="remote-deploy-panel"'));
    assert.equal(html.includes("SG-Container-Node-01"), false);
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN ServersView leaked CJK");
    }
  }
});

test("AgentsView (C06/U08): zero fake initial state values, switch reset + monotonic sequence guard, diff summary & name-only search", () => {
  // U08: Empty initial config snapshot
  assert.equal(EMPTY_AGENT_CONFIG_FORM.acpArgs, "");
  assert.equal(EMPTY_AGENT_CONFIG_FORM.failoverAccounts, "");
  assert.equal(EMPTY_AGENT_CONFIG_FORM.pluginsCsv, "");
  assert.equal(EMPTY_AGENT_CONFIG_FORM.mcpExtraJson, "");

  // C06: Diff computation
  const diffs = diffAgentConfigForm(
    EMPTY_AGENT_CONFIG_FORM,
    { ...EMPTY_AGENT_CONFIG_FORM, mcpEnabled: true, pluginsCsv: "code-review" },
    "en"
  );
  assert.equal(diffs.length, 2);

  const src = readSrc("views/AgentsView.tsx");
  assert.equal(src.includes('useState("--acp")'), false, "Must not prefill fake --acp");
  assert.equal(src.includes('useState("primary,backup-pro")'), false, "Must not prefill fake failover accounts");
  assert.equal(src.includes('useState("superpowers,code-review")'), false, "Must not prefill fake plugins");
  assert.ok(src.includes("configReqSeqRef"), "Must guard agent_config_get with monotonic sequence ref");
  assert.ok(src.includes("setConfigLoading(true)"), "Must lock Save while switching agents");
  assert.ok(src.includes("agent-config-retry-btn"), "Must expose retry on config load failure");

  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(AgentsView, { projectDir: "", refreshToken: 0 })
    );
    assert.ok(html.includes('data-testid="agents-search-input"'));
    assert.ok(html.includes('data-testid="agent-config-status-badge"'));
    assert.ok(html.includes('data-testid="agent-config-diff-summary"'));
    assert.equal(html.includes('value="--acp"'), false);
    assert.equal(html.includes('value="primary,backup-pro"'), false);
    assert.equal(html.includes('value="superpowers,code-review"'), false);
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN AgentsView leaked CJK");
    }
  }
});

test("WorkflowsView (F05/F06/U11): honest empty workspace, validate != wfSavedOk, decoupled Run vs Save, honest cancel & paginated history", () => {
  const src = readSrc("views/WorkflowsView.tsx");

  // F05: Validate MUST NOT emit wfSavedOk
  const validateBlock = src.slice(
    src.indexOf("const handleValidateDag"),
    src.indexOf("const handleSaveWorkflow")
  );
  assert.equal(validateBlock.includes('t("wfSavedOk"'), false, "handleValidateDag must NEVER emit wfSavedOk");
  assert.ok(validateBlock.includes('t("wfValidatePassUnsaved")'), "handleValidateDag must emit wfValidatePassUnsaved");
  assert.ok(MESSAGES.zh.wfValidatePassUnsaved.includes("拓扑校验通过（尚未保存）"));

  // F05: Run decoupled from Save + dirty preservation
  assert.ok(src.includes("triggerPublishedWorkflowById"), "Must trigger saved workflow directly by workflow_id");
  assert.ok(src.includes("wf-run-published-only-btn"), "Must offer Run Saved Version Only when dirty");
  assert.ok(src.includes("wf-run-save-and-run-btn"), "Must offer Save & Run when dirty");
  assert.ok(src.includes("if (!isDirtyRef.current)"), "Must not discard dirty draft on list refresh");

  // F06: Revision/SHA, honest cancel states, paginated history
  assert.ok(src.includes("cancel_pending_reconcile"));
  assert.ok(src.includes("wf-run-revision-meta"));
  assert.ok(src.includes("wf-run-history-load-more-btn"));

  // U11: SSR with empty workspace shows 0 nodes (NO phantom workflow-1) and dedicated node-inspector empty hint
  const personal = createDefaultPersonalWorkspace();
  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(WorkflowsView, { activeWorkspace: personal, refreshToken: 0 })
    );
    assert.equal(html.includes("workflow-1"), false, "Empty workspace must not render phantom workflow-1");
    assert.ok(html.includes("0 nodes"), "Empty workspace must show 0 nodes");
    assert.ok(html.includes('data-testid="wf-node-inspector-empty"'));
    // Node inspector empty state must NOT reuse wfInspectorEmpty
    const nodeInspIdx = html.indexOf('data-testid="wf-node-inspector-empty"');
    const nodeInspSlice = html.slice(nodeInspIdx, nodeInspIdx + 240);
    assert.equal(
      nodeInspSlice.includes(MESSAGES[locale].wfInspectorEmpty),
      false,
      "Node inspector must have its own empty state instead of wfInspectorEmpty"
    );
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN WorkflowsView leaked CJK");
    }
  }
});

test("RemoteDeployPanel (U11/U17): replaces window.prompt with RiskConfirmModal(requireReasonInput) and renders L3 prerequisite hints", () => {
  const src = readSrc("components/RemoteDeployPanel.tsx");
  assert.equal(src.includes("window.prompt"), false, "RemoteDeployPanel must not use window.prompt");
  assert.equal(src.includes("window.confirm"), false, "RemoteDeployPanel must not use window.confirm");
  assert.ok(src.includes("RiskConfirmModal"), "RemoteDeployPanel must use RiskConfirmModal");
  assert.ok(src.includes("requireReasonInput={true}"), "RemoteDeployPanel proposal modal must require reason input");

  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(RemoteDeployPanel, { projectDir: "", refreshToken: 0 })
    );
    assert.ok(html.includes('data-testid="remote-l3-prereq-hint"'));
    assert.ok(html.includes('data-testid="remote-plan-prereq-hint"'));
    assert.ok(html.includes('data-testid="remote-deploy-prereq-hint"'));
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN RemoteDeployPanel leaked CJK");
    }
  }
});

test("AdeProjectBar (F03): displays diff_sha256/base_sha lock, passes them on approve_merge, and humanizes stale/dirty/partial conflicts", () => {
  const stale = parseAdeReviewConflict(
    { code: "VERSION_CONFLICT", message: "ADE_REVIEW_DIFF_STALE: worktree mutated" },
    "zh"
  );
  assert.equal(stale.kind, "diff_stale");
  assert.ok(stale.title.includes("ADE_REVIEW_DIFF_STALE"));

  const dirty = parseAdeReviewConflict(
    { code: "VERSION_CONFLICT", message: "ADE_MAIN_DIRTY_CONFLICT: src/app.ts changed" },
    "zh"
  );
  assert.equal(dirty.kind, "main_dirty");
  assert.ok(dirty.title.includes("ADE_MAIN_DIRTY_CONFLICT"));

  const partial = parseAdeReviewConflict(
    {
      code: "INTERNAL_ERROR",
      message:
        'ADE_MERGE_PARTIAL_FAILED: partial: {"failed_ops":["write src/a.ts: EACCES"],"safety_checkpoint_path":"/tmp/cp.tar.zst"}',
    },
    "en"
  );
  assert.equal(partial.kind, "partial_failed");
  assert.deepEqual(partial.failedOps, ["write src/a.ts: EACCES"]);
  assert.equal(partial.checkpointPath, "/tmp/cp.tar.zst");

  const src = readSrc("components/AdeProjectBar.tsx");
  assert.ok(src.includes("ade_task_diff"));
  assert.ok(src.includes("expected_diff_sha256"));
  assert.ok(src.includes("expected_base_sha"));
  assert.ok(src.includes("ade-diff-sha-lock-bar"));
  assert.ok(src.includes("ade-review-conflict-alert"));

  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(AdeProjectBar, {
        projectDir: "/tmp/demo",
        activeProject: null,
        refreshToken: 0,
      })
    );
    assert.ok(html.includes("TASK-101"));
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN AdeProjectBar leaked CJK");
    }
  }
});
