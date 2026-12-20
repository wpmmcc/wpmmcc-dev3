import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import * as lucideReact from "lucide-react";
import ts from "typescript";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const require = createRequire(import.meta.url);

function loadTsxModule(relPath, extraDeps = {}) {
  const fullPath = join(root, relPath);
  const source = readFileSync(fullPath, "utf8").replace(
    /\bimport\.meta\b/g,
    "({ env: {} })"
  );
  const transpiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      jsx: ts.JsxEmit.ReactJSX,
      esModuleInterop: true,
    },
    fileName: fullPath,
  });
  const mod = { exports: {} };
  const customRequire = (specifier) => {
    if (specifier === "react") return React;
    if (specifier === "react/jsx-runtime") return require("react/jsx-runtime");
    if (specifier === "lucide-react") return lucideReact;
    if (specifier in extraDeps) return extraDeps[specifier];
    return require(specifier);
  };
  const fn = new Function("exports", "require", "module", transpiled.outputText);
  fn(mod.exports, customRequire, mod);
  return mod.exports;
}

const PLATFORM_IDS = [
  "win-x64",
  "win-arm64",
  "darwin-x64",
  "darwin-arm64",
  "linux-x64",
  "linux-arm64",
];
const EXPECTED_FILENAMES = {
  "win-x64": "wpmmcc-dev_win-x64.exe",
  "win-arm64": "wpmmcc-dev_win-arm64.exe",
  "darwin-x64": "wpmmcc-dev_darwin-x64.dmg",
  "darwin-arm64": "wpmmcc-dev_darwin-arm64.dmg",
  "linux-x64": "wpmmcc-dev_linux-x64.deb",
  "linux-arm64": "wpmmcc-dev_linux-arm64.deb",
};
const PACK_SUFFIXES = new Set([".exe", ".dmg", ".deb", ".AppImage", ".msi"]);

function assertManifestUnavailableUntilPacks(relPath) {
  const releasesDir = join(root, "public/releases");
  const raw = readFileSync(join(root, relPath), "utf8");
  const body = JSON.parse(raw);
  assert.equal(Array.isArray(body.artifacts), true);
  assert.equal(body.artifacts.length, 6);
  const ids = new Set();
  for (const a of body.artifacts) {
    assert.ok(a.id);
    assert.ok(a.filename);
    ids.add(a.id);
    const packPath = join(releasesDir, EXPECTED_FILENAMES[a.id] || a.filename);
    const packExists =
      existsSync(packPath) && statSync(packPath).isFile() && statSync(packPath).size > 0;
    if (!packExists) {
      assert.equal(
        a.available,
        false,
        `${relPath}: ${a.id} available must stay false until pack exists`
      );
      assert.equal(
        a.sha256 || "",
        "",
        `${relPath}: ${a.id} sha256 must be empty while pack absent`
      );
    } else if (a.available) {
      assert.ok(
        a.sha256,
        `${relPath}: ${a.id} available=true requires non-empty sha256`
      );
    }
  }
  for (const id of PLATFORM_IDS) {
    assert.ok(ids.has(id), `${relPath}: missing platform ${id}`);
  }
}

test("R03 manifest lists six platforms all unavailable until G3 signing packs exist", () => {
  assertManifestUnavailableUntilPacks("public/releases/manifest.json");
});

test("R03 manifest.example stays unavailable until packs exist", () => {
  assertManifestUnavailableUntilPacks("public/releases/manifest.example.json");
});

test("T13 public/releases has no installer packs while available is false", () => {
  const releasesDir = join(root, "public/releases");
  const blobs = readdirSync(releasesDir).filter((name) => {
    const lower = name.toLowerCase();
    return [...PACK_SUFFIXES].some((suf) => lower.endsWith(suf.toLowerCase()));
  });
  assert.deepEqual(
    blobs,
    [],
    "installer blobs under public/releases must be absent until G3 signed packs land"
  );
});

test("DesktopDownloadPanel wires manifest fetch, guest copy, and strict revoked/sha256 availability guard", () => {
  const src = readFileSync(
    join(root, "src/components/DesktopDownloadPanel.tsx"),
    "utf8"
  );
  assert.match(src, /data-testid="desktop-download-panel"/);
  assert.match(src, /manifest\.json/);
  assert.match(src, /\.tplpkg/);
  assert.match(src, /DESKTOP_ARTIFACTS_FALLBACK/);
  assert.match(
    src,
    /available\s*=\s*isRevoked\s*\?\s*false\s*:\s*Boolean\(\s*hit\.available\s*&&\s*cleanSha\s*\)/
  );
  const fallbackFalses = [...src.matchAll(/available:\s*false/g)];
  assert.ok(
    fallbackFalses.length >= 6,
    "DESKTOP_ARTIFACTS_FALLBACK must keep six available: false rows"
  );
});

test("Portal honesty triad stays present and distinguishes free vs membership vs unsigned packs", () => {
  const src = readFileSync(
    join(root, "src/components/DesktopDownloadPanel.tsx"),
    "utf8"
  );
  assert.match(src, /data-testid="portal-honesty-triad"/);
  assert.match(src, /本机免费可用/);
  assert.match(src, /会员权益（Mock 可测）/);
  assert.match(src, /签名安装包未开放/);
  assert.match(src, /available:false/);
});

test("D01/D02/D04: DesktopDownloadPanel splits Personal vs Org, supports manual arch switch, SHA-256 commands, and enforces non-clickable unpublished/revoked/empty-sha256 entries", () => {
  const mod = loadTsxModule("src/components/DesktopDownloadPanel.tsx");
  const {
    default: DesktopDownloadPanel,
    DESKTOP_ARTIFACTS_FALLBACK,
    ORG_SYSTEM_ARTIFACTS_FALLBACK,
    resolveArtifactStatus,
    isArtifactClickableDownload,
    buildSha256VerifyCommand,
    mergeManifest,
  } = mod;

  // 1. Pure status & clickability enforcement
  const validSha = "a".repeat(64);
  assert.equal(
    resolveArtifactStatus({ available: true, sha256: validSha, revoked: false }),
    "downloadable"
  );
  assert.equal(
    isArtifactClickableDownload({ available: true, sha256: validSha, revoked: false }),
    true
  );

  // available:false -> unpublished & non-clickable
  assert.equal(
    resolveArtifactStatus({ available: false, sha256: validSha }),
    "unpublished"
  );
  assert.equal(
    isArtifactClickableDownload({ available: false, sha256: validSha }),
    false
  );

  // empty sha256 -> unpublished & non-clickable even if available:true
  assert.equal(
    resolveArtifactStatus({ available: true, sha256: "" }),
    "unpublished"
  );
  assert.equal(
    isArtifactClickableDownload({ available: true, sha256: "   " }),
    false
  );

  // revoked -> revoked & non-clickable even if available:true and sha256 non-empty
  assert.equal(
    resolveArtifactStatus({ available: true, sha256: validSha, revoked: true }),
    "revoked"
  );
  assert.equal(
    isArtifactClickableDownload({ available: true, sha256: validSha, revoked: true }),
    false
  );

  // 2. SHA-256 verification command snippets per OS
  assert.equal(
    buildSha256VerifyCommand("darwin-arm64", "wpmmcc-dev_darwin-arm64.dmg"),
    'shasum -a 256 "wpmmcc-dev_darwin-arm64.dmg"'
  );
  assert.equal(
    buildSha256VerifyCommand("win-x64", "wpmmcc-dev_win-x64.exe"),
    'certutil -hashfile "wpmmcc-dev_win-x64.exe" SHA256'
  );
  assert.equal(
    buildSha256VerifyCommand("linux-x64", "wpmmcc-dev_linux-x64.deb"),
    'sha256sum "wpmmcc-dev_linux-x64.deb"'
  );

  // 3. mergeManifest forces revoked & empty-sha256 entries to available:false
  const merged = mergeManifest(DESKTOP_ARTIFACTS_FALLBACK, [
    { id: "darwin-arm64", available: true, sha256: validSha, sizeLabel: "84 MB" },
    { id: "darwin-x64", available: true, sha256: validSha, revoked: true, sizeLabel: "86 MB" },
    { id: "win-x64", available: true, sha256: "", sizeLabel: "78 MB" },
  ]);
  const armRow = merged.find((a) => a.id === "darwin-arm64");
  const intelRow = merged.find((a) => a.id === "darwin-x64");
  const winRow = merged.find((a) => a.id === "win-x64");
  assert.equal(armRow.available, true);
  assert.equal(armRow.status, "downloadable");
  assert.equal(intelRow.available, false);
  assert.equal(intelRow.status, "revoked");
  assert.equal(winRow.available, false);
  assert.equal(winRow.status, "unpublished");

  // 4. Real SSR render verifies split Personal/Org layout, arch switchers, verify snippet, offline & known-issues guidance, and exact <a> enforcement
  const htmlArm = renderToStaticMarkup(
    React.createElement(DesktopDownloadPanel, {
      initialArtifacts: merged,
      initialOrgArtifacts: ORG_SYSTEM_ARTIFACTS_FALLBACK,
      initialSelectedTarget: "darwin-arm64",
    })
  );
  assert.ok(htmlArm.includes('data-testid="download-center-personal-card"'));
  assert.ok(htmlArm.includes("免费个人桌面客户端（免登录）"));
  assert.ok(htmlArm.includes('data-testid="download-center-org-card"'));
  assert.ok(htmlArm.includes("独立私有组织系统（节点部署包）"));
  assert.ok(htmlArm.includes('data-testid="download-arch-switch"'));
  for (const id of PLATFORM_IDS) {
    assert.ok(htmlArm.includes(`data-testid="download-arch-btn-${id}"`), `Missing arch switcher for ${id}`);
  }
  assert.ok(htmlArm.includes('data-testid="download-sha256-verify-cmd"'));
  assert.ok(htmlArm.includes("shasum -a 256"));
  assert.ok(htmlArm.includes('data-testid="download-offline-instructions"'));
  assert.ok(htmlArm.includes('data-testid="download-known-issues-guidance"'));
  assert.ok(htmlArm.includes("certutil -hashfile"));
  assert.ok(htmlArm.includes(".deb"));

  // Downloadable darwin-arm64 renders clickable <a>
  assert.ok(htmlArm.includes('href="/releases/wpmmcc-dev_darwin-arm64.dmg"'));
  // Revoked darwin-x64 and empty-sha256 win-x64 MUST NEVER render clickable <a>!
  assert.equal(
    htmlArm.includes('href="/releases/wpmmcc-dev_darwin-x64.dmg"'),
    false,
    "Revoked artifact must NEVER render clickable download link"
  );
  assert.equal(
    htmlArm.includes('href="/releases/wpmmcc-dev_win-x64.exe"'),
    false,
    "Empty-sha256 artifact must NEVER render clickable download link"
  );
  assert.equal(
    htmlArm.includes('href="/releases/wpmmcc-org-server_oci-linux-amd64.tar.zst"'),
    false,
    "Unpublished org system artifact must NEVER render clickable download link"
  );

  // Selected Windows target switches SHA-256 snippet to certutil -hashfile and blocks click when sha256 empty
  const htmlWin = renderToStaticMarkup(
    React.createElement(DesktopDownloadPanel, {
      initialArtifacts: merged,
      initialOrgArtifacts: ORG_SYSTEM_ARTIFACTS_FALLBACK,
      initialSelectedTarget: "win-x64",
    })
  );
  assert.ok(htmlWin.includes('certutil -hashfile &quot;wpmmcc-dev_win-x64.exe&quot; SHA256'));
  assert.ok(htmlWin.includes('data-testid="download-disabled-win-x64"'));
});

test("O05: FadeOrgInstanceLicensePanel honestly separates indexed / downloadable / revoked counts and per-artifact badges", () => {
  const mockApi = {
    ORG_LICENSE_V2_FEATURE_LABELS: [{ id: "mcp_gateway", label: "组织 MCP 网关" }],
    checkoutFadeOrgInstance: async () => ({}),
    confirmFadeActivation: async () => ({}),
    fetchApprovedPublicOrgTemplates: async () => ({ ok: true, public_templates: [] }),
    fetchFadeReleaseCatalog: async () => ({ ok: true, releases: [] }),
    fetchLegacyBillingReconciliation: async () => ({ ok: true, legacy_seat_or_module_orders: [] }),
    fetchOrderInvoice: async () => ({}),
    formatMoney: () => "$0.00",
    listFadeOrgInstances: async () => ({ ok: true, instances: [] }),
    refundFadeOrgInstanceOrder: async () => ({}),
    settleFadeOrgInstanceOrder: async () => ({}),
  };
  const mod = loadTsxModule("src/components/FadeOrgInstanceLicensePanel.tsx", {
    "../api": mockApi,
  });
  const { classifyOrgReleaseArtifact, summarizeReleaseCatalog } = mod;

  const sampleReleases = [
    // Catalogued-only (signed_installer_available: false) -> unpublished, NEVER downloadable
    {
      component: "org_server",
      version: "0.2.0-fade",
      platform_os: "linux",
      arch: "x64",
      min_compatible_protocol: "1.0",
      min_compatible_counterpart: "0.1.0",
      rollback_to_version: "0.1.0",
      signed_installer_available: false,
      depends_on_org_private_data: false,
    },
    // Claimed available but missing sha256 -> unpublished, NEVER downloadable
    {
      component: "org_server",
      version: "0.2.0-fade",
      platform_os: "linux",
      arch: "arm64",
      min_compatible_protocol: "1.0",
      min_compatible_counterpart: "0.1.0",
      rollback_to_version: "0.1.0",
      signed_installer_available: true,
      sha256: "",
      depends_on_org_private_data: false,
    },
    // Verified signed + sha256 -> downloadable
    {
      component: "desktop_client",
      version: "1.2.0",
      platform_os: "macos",
      arch: "arm64",
      min_compatible_protocol: "1.0",
      min_compatible_counterpart: "0.2.0",
      rollback_to_version: "1.1.0",
      signed_installer_available: true,
      sha256: "d".repeat(64),
      download_url: "/releases/wpmmcc-dev_darwin-arm64.dmg",
      depends_on_org_private_data: false,
    },
    // Revoked release -> revoked, NEVER downloadable
    {
      component: "desktop_client",
      version: "1.1.9",
      platform_os: "windows",
      arch: "x64",
      min_compatible_protocol: "1.0",
      min_compatible_counterpart: "0.2.0",
      rollback_to_version: "1.1.0",
      signed_installer_available: true,
      sha256: "e".repeat(64),
      revoked: true,
      depends_on_org_private_data: false,
    },
  ];

  assert.equal(classifyOrgReleaseArtifact(sampleReleases[0]), "unpublished");
  assert.equal(classifyOrgReleaseArtifact(sampleReleases[1]), "unpublished");
  assert.equal(classifyOrgReleaseArtifact(sampleReleases[2]), "downloadable");
  assert.equal(classifyOrgReleaseArtifact(sampleReleases[3]), "revoked");

  const summary = summarizeReleaseCatalog(sampleReleases);
  assert.deepEqual(summary, {
    indexed_count: 4,
    downloadable_count: 1,
    revoked_count: 1,
    unpublished_count: 2,
  });

  const panelSrc = readFileSync(
    join(root, "src/components/FadeOrgInstanceLicensePanel.tsx"),
    "utf8"
  );
  assert.ok(panelSrc.includes('data-testid="fade-release-indexed-count"'));
  assert.ok(panelSrc.includes('data-testid="fade-release-downloadable-count"'));
  assert.ok(panelSrc.includes('data-testid="fade-release-revoked-count"'));
  assert.ok(panelSrc.includes('data-testid="fade-release-artifact-matrix"'));
  assert.ok(panelSrc.includes("已收录"));
  assert.ok(panelSrc.includes("可下载"));
  assert.ok(panelSrc.includes("已撤回"));
  assert.ok(panelSrc.includes("未发布"));
});

test("W-02: DesktopDownloadPanel maps Cloud API snake_case download_url/original_filename/revoke_reason, resolves apiBase, and never uses download/art_... in SHA-256 command", () => {
  const mod = loadTsxModule("src/components/DesktopDownloadPanel.tsx");
  const {
    default: DesktopDownloadPanel,
    DESKTOP_ARTIFACTS_FALLBACK,
    ORG_SYSTEM_ARTIFACTS_FALLBACK,
    buildSha256VerifyCommand,
    mergeManifest,
    mergeOrgManifest,
  } = mod;

  const sha = "f".repeat(64);
  const mergedDesktop = mergeManifest(
    DESKTOP_ARTIFACTS_FALLBACK,
    [
      {
        id: "darwin-arm64",
        filename: "download/art_1234567890abcdef",
        original_filename: "wpmmcc-dev_1.2.0_aarch64.dmg",
        download_url: "/v1/releases/download/art_1234567890abcdef",
        sha256: sha,
        sizeLabel: "91.20 MiB",
        available: true,
        status: "published",
      },
      {
        id: "win-x64",
        filename: "wpmmcc-dev_win-x64.exe",
        sha256: "",
        available: false,
        status: "revoked",
        revoke_reason: "证书链轮换紧急撤回",
      },
    ],
    "https://api.portal.test:8443/"
  );

  const arm = mergedDesktop.find((a) => a.id === "darwin-arm64");
  const win = mergedDesktop.find((a) => a.id === "win-x64");
  assert.equal(arm.filename, "wpmmcc-dev_1.2.0_aarch64.dmg");
  assert.equal(
    arm.downloadUrl,
    "https://api.portal.test:8443/v1/releases/download/art_1234567890abcdef"
  );
  assert.equal(
    buildSha256VerifyCommand("darwin-arm64", arm.filename),
    'shasum -a 256 "wpmmcc-dev_1.2.0_aarch64.dmg"'
  );
  assert.equal(
    buildSha256VerifyCommand("darwin-arm64", "download/art_1234567890abcdef"),
    'shasum -a 256 "wpmmcc-dev_darwin-arm64.dmg"'
  );
  assert.equal(win.status, "revoked");
  assert.equal(win.revocationReason, "证书链轮换紧急撤回");

  const mergedOrg = mergeOrgManifest(
    ORG_SYSTEM_ARTIFACTS_FALLBACK,
    [
      {
        id: "org-container-amd64",
        filename: "download/art_org999",
        original_filename: "wpmmcc-org-server_1.2.0_oci-amd64.tar.zst",
        download_url: "/v1/releases/download/art_org999",
        sha256: sha,
        sizeLabel: "148.00 MiB",
        available: true,
        status: "published",
      },
    ],
    "https://api.portal.test:8443"
  );
  assert.equal(mergedOrg[0].available, true);
  assert.equal(
    mergedOrg[0].downloadUrl,
    "https://api.portal.test:8443/v1/releases/download/art_org999"
  );

  const htmlReady = renderToStaticMarkup(
    React.createElement(DesktopDownloadPanel, {
      apiBase: "https://api.portal.test:8443",
      initialArtifacts: mergedDesktop,
      initialOrgArtifacts: mergedOrg,
      initialSelectedTarget: "darwin-arm64",
    })
  );
  assert.ok(htmlReady.includes("官方签名安装包已就绪"));
  assert.ok(
    htmlReady.includes(
      'href="https://api.portal.test:8443/v1/releases/download/art_1234567890abcdef"'
    )
  );
  assert.ok(
    htmlReady.includes(
      'href="https://api.portal.test:8443/v1/releases/download/art_org999"'
    )
  );
  assert.equal(htmlReady.includes("download/art_1234567890abcdef&quot;"), false);
});
