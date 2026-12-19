import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider, translate } = await import("../src/i18n.tsx");
const { createWorkspaceSafetyController } = await import(
  "../src/controllers/workspaceSafetyController.ts"
);
const { default: WorkspaceSafetyTab } = await import(
  "../src/components/WorkspaceSafetyTab.tsx"
);
const {
  default: SettingsView,
  OPTIN_INSTALL_TELEMETRY_KEY,
  OPTIN_TELEMETRY_QUEUE_KEY,
  readOptInInstallTelemetryPreference,
  writeOptInInstallTelemetryPreference,
} = await import("../src/views/SettingsView.tsx");
const { createDefaultPersonalWorkspace } = await import(
  "../src/controllers/fadeWorkspaceController.ts"
);

const CJK_RE = /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]/;

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(
    createElement(I18nProvider, { initialLocale: locale }, element)
  );
}

function createMemoryStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => {
      map.set(k, String(v));
    },
    removeItem: (k) => {
      map.delete(k);
    },
    dump: () => Object.fromEntries(map.entries()),
  };
}

function okResponse(command, data) {
  return {
    protocol_version: "1.0",
    ok: true,
    command_id: command,
    project_id: null,
    advisory_warnings: [],
    data,
    error: null,
    meta: {
      duration_ms: 1,
      truncated: false,
      untrusted_log_excerpt: null,
      full_log_path: null,
    },
  };
}

function createUpdaterBridge(overrides = {}) {
  const installLocks = [];
  return {
    installLocks,
    dispatch: async (_dir, req) => okResponse(req.command, { checkpoints: [], keys: [], templates: [] }),
    listPendingL3CliRequests: async () => [],
    approvePendingL3CliRequest: async (requestId) => ({
      ok: true,
      request_id: requestId,
      ticket: "tkt",
      ttl_secs: 60,
    }),
    checkDesktopUpdate:
      overrides.checkDesktopUpdate ??
      (async () => ({
        current_version: "1.1.0",
        update_available: true,
        latest_version: "1.2.0",
        endpoint_configured: true,
        detail: "Candidate ready",
        status: "update_available",
        candidate: {
          component: "desktop_client",
          channel: "stable",
          target: "darwin-aarch64",
          version: "1.2.0",
          build_number: "20261219.1",
          sha256: "a".repeat(64),
          revision_seq: 12,
          expires_at: "2026-12-25T00:00:00Z",
          revoked: false,
          notes: "Security & UX fixes",
        },
        checked_at: "2026-12-19T20:00:00Z",
      })),
    installDesktopUpdate: async (lock) => {
      installLocks.push(lock);
      if (overrides.installDesktopUpdate) {
        return overrides.installDesktopUpdate(lock);
      }
      return {
        installed: true,
        version: lock?.expected_version ?? "1.2.0",
        detail: "Staged pending restart",
        stage: "pending_restart",
        pending_restart: true,
        upgraded_ok: false,
      };
    },
    pickDirectory: async () => null,
  };
}

test("D03: controller binds confirmed candidate lock and passes exact expected_version/sha256/build/seq/expires on install", async () => {
  const bridge = createUpdaterBridge();
  const ctrl = createWorkspaceSafetyController(bridge, {
    t: (k, v) => translate("zh", k, v),
  });
  ctrl.mount();

  await ctrl.handleCheckUpdate();
  const snapAfterCheck = ctrl.getSnapshot();
  assert.equal(snapAfterCheck.updateCheck?.status, "update_available");
  assert.equal(snapAfterCheck.confirmedUpdateCandidate?.version, "1.2.0");
  assert.equal(snapAfterCheck.confirmedUpdateCandidate?.sha256, "a".repeat(64));
  assert.equal(snapAfterCheck.confirmedUpdateCandidate?.revision_seq, 12);

  await ctrl.handleInstallUpdate();
  assert.equal(bridge.installLocks.length, 1);
  assert.deepEqual(bridge.installLocks[0], {
    expected_version: "1.2.0",
    expected_sha256: "a".repeat(64),
    expected_build_number: "20261219.1",
    expected_revision_seq: 12,
    expected_expires_at: "2026-12-25T00:00:00Z",
  });

  const snapAfterInstall = ctrl.getSnapshot();
  assert.equal(snapAfterInstall.updaterStage, "pending_restart");
  assert.equal(snapAfterInstall.updateInstall?.installed, true);
  assert.equal(snapAfterInstall.updateInstall?.pending_restart, true);
  assert.equal(snapAfterInstall.updateInstall?.upgraded_ok, false);

  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(WorkspaceSafetyTab, {
        projectDir: "",
        refreshToken: 0,
        profileInfo: null,
        onSelectProjectDir: () => {},
        onProjectsChanged: () => {},
        controller: ctrl,
        sections: ["updater"],
      })
    );
    assert.ok(html.includes('data-testid="updater-candidate-lock-summary"'));
    assert.ok(html.includes('data-testid="updater-progress-stage"'));
    assert.ok(html.includes('data-stage="pending_restart"'));
    assert.ok(html.includes('data-testid="updater-pending-restart-notice"'));
    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN WorkspaceSafetyTab updater leaked CJK");
    }
  }
});

test("D03: UPDATE_CANDIDATE_CHANGED blocks blind retry, displays exact version/digest diff, and requires explicit re-confirmation", async () => {
  const sha12 = "a".repeat(64);
  const sha13 = "b".repeat(64);
  let attempt = 0;

  const bridge = createUpdaterBridge({
    installDesktopUpdate: async (lock) => {
      attempt += 1;
      if (attempt === 1) {
        return {
          installed: false,
          version: "1.3.0",
          detail: "Candidate changed from 1.2.0 to 1.3.0",
          stage: "failed",
          error_code: "UPDATE_CANDIDATE_CHANGED",
          expected_version: lock.expected_version,
          actual_version: "1.3.0",
          expected_sha256: lock.expected_sha256,
          actual_sha256: sha13,
          actual_candidate: {
            component: "desktop_client",
            channel: "stable",
            target: "darwin-aarch64",
            version: "1.3.0",
            build_number: "20261219.2",
            sha256: sha13,
            revision_seq: 13,
            expires_at: "2026-12-26T00:00:00Z",
            revoked: false,
            notes: "Newer channel build",
          },
          pending_restart: false,
          upgraded_ok: false,
        };
      }
      return {
        installed: true,
        version: lock.expected_version,
        detail: "Verified 1.3.0 pending restart",
        stage: "pending_restart",
        pending_restart: true,
        upgraded_ok: false,
      };
    },
  });

  const ctrl = createWorkspaceSafetyController(bridge);
  ctrl.mount();
  await ctrl.handleCheckUpdate();

  // First install hits UPDATE_CANDIDATE_CHANGED
  await ctrl.handleInstallUpdate();
  assert.equal(bridge.installLocks.length, 1);
  assert.equal(bridge.installLocks[0].expected_version, "1.2.0");
  assert.equal(bridge.installLocks[0].expected_sha256, sha12);
  assert.equal(ctrl.getSnapshot().updaterReconfirmRequired, true);
  assert.equal(ctrl.getSnapshot().updaterCandidateDiff?.actual_version, "1.3.0");
  assert.equal(ctrl.getSnapshot().updaterCandidateDiff?.actual_sha256, sha13);

  // Blind retry BEFORE explicit re-confirmation MUST be ignored
  await ctrl.handleInstallUpdate();
  assert.equal(
    bridge.installLocks.length,
    1,
    "Must not invoke installDesktopUpdate again before explicit candidate re-confirmation"
  );

  // SSR renders diff panel & disables install button until re-confirmed
  for (const locale of ["zh", "en"]) {
    const diffHtml = renderWithLocale(
      locale,
      createElement(WorkspaceSafetyTab, {
        projectDir: "",
        refreshToken: 0,
        profileInfo: null,
        onSelectProjectDir: () => {},
        onProjectsChanged: () => {},
        controller: ctrl,
        sections: ["updater"],
      })
    );
    assert.ok(diffHtml.includes('data-testid="updater-candidate-changed-diff"'));
    assert.ok(diffHtml.includes('data-testid="updater-reconfirm-candidate-btn"'));
    assert.ok(diffHtml.includes("1.2.0"));
    assert.ok(diffHtml.includes("1.3.0"));
    assert.ok(diffHtml.includes(sha12));
    assert.ok(diffHtml.includes(sha13));
    assert.match(
      diffHtml,
      /data-testid="install-desktop-update-btn"[^>]*disabled=""/,
      "Install button must stay disabled until re-confirmed"
    );
    if (locale === "en") {
      assert.equal(CJK_RE.test(diffHtml), false, "EN candidate-changed diff leaked CJK");
    }
  }

  // User explicitly re-confirms new candidate 1.3.0 -> next install locks to 1.3.0 / sha13
  ctrl.handleReconfirmChangedCandidate();
  assert.equal(ctrl.getSnapshot().updaterReconfirmRequired, false);
  assert.equal(ctrl.getSnapshot().confirmedUpdateCandidate?.version, "1.3.0");
  assert.equal(ctrl.getSnapshot().confirmedUpdateCandidate?.sha256, sha13);

  await ctrl.handleInstallUpdate();
  assert.equal(bridge.installLocks.length, 2);
  assert.equal(bridge.installLocks[1].expected_version, "1.3.0");
  assert.equal(bridge.installLocks[1].expected_sha256, sha13);
  assert.equal(bridge.installLocks[1].expected_revision_seq, 13);
  assert.equal(ctrl.getSnapshot().updaterStage, "pending_restart");
});

test("D03: separates source_unavailable (offline/error) and revoked from up_to_date and renders staged progress", async () => {
  // 1. Offline / network rejection MUST NOT say up_to_date
  const offlineBridge = createUpdaterBridge({
    checkDesktopUpdate: async () => {
      throw new Error("network unreachable");
    },
  });
  const offlineCtrl = createWorkspaceSafetyController(offlineBridge);
  offlineCtrl.mount();
  await offlineCtrl.handleCheckUpdate();
  assert.equal(offlineCtrl.getSnapshot().updateCheck?.status, "source_unavailable");

  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(WorkspaceSafetyTab, {
        projectDir: "",
        refreshToken: 0,
        profileInfo: null,
        onSelectProjectDir: () => {},
        onProjectsChanged: () => {},
        controller: offlineCtrl,
        sections: ["updater"],
      })
    );
    assert.ok(html.includes('data-testid="updater-status-source-unavailable"'));
    assert.equal(html.includes('data-testid="updater-status-up-to-date"'), false);
    assert.equal(html.includes("当前已是最新版本"), false);
    if (locale === "zh") {
      assert.ok(html.includes("来源不可达（无法判断是否为最新）"));
    } else {
      assert.equal(CJK_RE.test(html), false);
    }
  }

  // 2. Genuine up_to_date response renders up-to-date state cleanly
  const upToDateBridge = createUpdaterBridge({
    checkDesktopUpdate: async () => ({
      current_version: "1.2.0",
      update_available: false,
      latest_version: null,
      endpoint_configured: true,
      status: "up_to_date",
      detail: "Up to date",
    }),
  });
  const upToDateCtrl = createWorkspaceSafetyController(upToDateBridge);
  upToDateCtrl.mount();
  await upToDateCtrl.handleCheckUpdate();
  const upZh = renderWithLocale(
    "zh",
    createElement(WorkspaceSafetyTab, {
      projectDir: "",
      refreshToken: 0,
      profileInfo: null,
      onSelectProjectDir: () => {},
      onProjectsChanged: () => {},
      controller: upToDateCtrl,
      sections: ["updater"],
    })
  );
  assert.ok(upZh.includes('data-testid="updater-status-up-to-date"'));
  assert.ok(upZh.includes("当前已是最新版本"));
  assert.equal(upZh.includes('data-testid="updater-status-source-unavailable"'), false);

  // 3. Revoked channel release blocks install button
  const revokedBridge = createUpdaterBridge({
    checkDesktopUpdate: async () => ({
      current_version: "1.1.0",
      update_available: false,
      latest_version: null,
      endpoint_configured: true,
      status: "revoked",
      error_code: "UPDATE_REVOKED",
      detail: "Revoked",
    }),
  });
  const revokedCtrl = createWorkspaceSafetyController(revokedBridge);
  revokedCtrl.mount();
  await revokedCtrl.handleCheckUpdate();
  const revZh = renderWithLocale(
    "zh",
    createElement(WorkspaceSafetyTab, {
      projectDir: "",
      refreshToken: 0,
      profileInfo: null,
      onSelectProjectDir: () => {},
      onProjectsChanged: () => {},
      controller: revokedCtrl,
      sections: ["updater"],
    })
  );
  assert.ok(revZh.includes('data-testid="updater-status-revoked"'));
  assert.equal(revZh.includes('data-testid="install-desktop-update-btn"'), false);

  // 4. Staged progress rendering across downloading / verifying_signature / installing
  for (const [stage, pct] of [
    ["downloading", 55],
    ["verifying_signature", null],
    ["installing", 100],
  ]) {
    upToDateCtrl.setUpdaterProgress(stage, pct);
    const htmlEn = renderWithLocale(
      "en",
      createElement(WorkspaceSafetyTab, {
        projectDir: "",
        refreshToken: 0,
        profileInfo: null,
        onSelectProjectDir: () => {},
        onProjectsChanged: () => {},
        controller: upToDateCtrl,
        sections: ["updater"],
      })
    );
    assert.ok(htmlEn.includes(`data-stage="${stage}"`), `Missing stage=${stage}`);
    assert.equal(CJK_RE.test(htmlEn), false, `EN stage=${stage} leaked CJK`);
  }
});

test("D04: SettingsView opt-in install telemetry defaults OFF, clears pending queue on disable, and stays permanently disabled in Org workspaces", () => {
  // 1. Default OFF when storage is empty
  const store = createMemoryStorage();
  assert.equal(readOptInInstallTelemetryPreference(store, false), false);

  // 2. Enabling in Personal workspace writes "1"
  assert.equal(writeOptInInstallTelemetryPreference(true, store, false), true);
  assert.equal(store.getItem(OPTIN_INSTALL_TELEMETRY_KEY), "1");
  assert.equal(readOptInInstallTelemetryPreference(store, false), true);

  // 3. Turning OFF immediately clears pending local queue key
  store.setItem(
    OPTIN_TELEMETRY_QUEUE_KEY,
    JSON.stringify([{ event_id: "rnd-1", component: "desktop_client", version: "1.2.0" }])
  );
  assert.equal(writeOptInInstallTelemetryPreference(false, store, false), false);
  assert.equal(store.getItem(OPTIN_INSTALL_TELEMETRY_KEY), "0");
  assert.equal(
    store.getItem(OPTIN_TELEMETRY_QUEUE_KEY),
    null,
    "Disabling opt-in telemetry must immediately clear wpmmcc.optin_telemetry_queue"
  );

  // 4. Organization workspace ALWAYS reads false and refuses enabling while clearing queue
  store.setItem(OPTIN_INSTALL_TELEMETRY_KEY, "1");
  store.setItem(OPTIN_TELEMETRY_QUEUE_KEY, '[{"event_id":"stale"}]');
  assert.equal(readOptInInstallTelemetryPreference(store, true), false);
  assert.equal(writeOptInInstallTelemetryPreference(true, store, true), false);
  assert.equal(store.getItem(OPTIN_TELEMETRY_QUEUE_KEY), null);

  // 5. SSR render in Personal workspace: toggle present, unchecked by default, zero CJK in EN
  const personalWs = createDefaultPersonalWorkspace();
  const baseProps = {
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
    activeSettingsTab: "preferences",
  };

  for (const locale of ["zh", "en"]) {
    const personalHtml = renderWithLocale(
      locale,
      createElement(SettingsView, { ...baseProps, activeWorkspace: personalWs })
    );
    assert.ok(personalHtml.includes('data-testid="settings-optin-telemetry-panel"'));
    assert.ok(personalHtml.includes('data-testid="settings-optin-telemetry-toggle"'));
    assert.equal(
      /data-testid="settings-optin-telemetry-toggle"[^>]*\bchecked(?:=""|\b)/.test(personalHtml),
      false,
      "Personal opt-in telemetry toggle must default to OFF (unchecked)"
    );
    assert.equal(
      personalHtml.includes('data-testid="settings-optin-telemetry-org-locked"'),
      false
    );
    if (locale === "en") {
      assert.equal(CJK_RE.test(personalHtml), false, "EN SettingsView(personal) leaked CJK");
    }
  }

  // 6. SSR render in Organization workspace: locked notice + disabled unchecked toggle
  const orgWs = {
    ...personalWs,
    workspace_id: "org_ws_inst1_org1",
    workspace_type: "organization",
    display_name: "Acme Org",
    organization_id: "org1",
    org_instance_id: "inst1",
    org_server_url: "https://org.example.com",
  };
  for (const locale of ["zh", "en"]) {
    const orgHtml = renderWithLocale(
      locale,
      createElement(SettingsView, { ...baseProps, activeWorkspace: orgWs })
    );
    assert.ok(orgHtml.includes('data-testid="settings-optin-telemetry-org-locked"'));
    assert.match(
      orgHtml,
      /data-testid="settings-optin-telemetry-toggle"[^>]*disabled=""/,
      "Org workspace must keep telemetry toggle permanently disabled"
    );
    if (locale === "zh") {
      assert.ok(orgHtml.includes("组织空间已永久关闭安装遥测"));
    } else {
      assert.equal(CJK_RE.test(orgHtml), false, "EN SettingsView(org) leaked CJK");
    }
  }
});
