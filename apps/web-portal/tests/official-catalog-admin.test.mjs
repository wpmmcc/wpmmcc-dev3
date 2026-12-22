import assert from "node:assert/strict";
import test from "node:test";

test("Official Cloud Catalog 2-D Taxonomy & Admin Governance API Helpers", async () => {
  const api = await import("../src/api.ts");

  assert.equal(api.OFFICIAL_CATALOG_PRIMARY_CATEGORIES.length, 8);
  assert.deepEqual(
    api.OFFICIAL_OSS_DELIVERY_FORMS.map((f) => f.id),
    ["deployable_service", "dev_framework_starter", "cli_desktop_tool"]
  );
  assert.deepEqual(
    api.OFFICIAL_SKILL_KINDS.map((k) => k.id),
    ["skill_md", "mcp_stdio", "mcp_http", "agent_plugin"]
  );

  const calls = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url: String(url), method: init.method || "GET", headers: init.headers, body: init.body });
    return new Response(
      JSON.stringify({
        ok: true,
        catalog_version: "2026.12.1",
        sequence: 5,
        items: [],
        id: "sk_test",
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };

  try {
    await api.fetchPublicCatalogSnapshot("https://api.wpmmcc.dev/");
    assert.equal(calls[0].url, "https://api.wpmmcc.dev/v1/meta/catalog/snapshot");

    await api.adminUpsertOfficialOssItem(
      "https://api.wpmmcc.dev",
      { secret: "adm_sec_1", totp: "123456" },
      {
        name: "langgenius/dify",
        url: "https://github.com/langgenius/dify",
        primary_category: "ai-agents",
        delivery_form: "deployable_service",
        description: "Production Agentic workflow platform",
      }
    );
    assert.equal(calls[1].url, "https://api.wpmmcc.dev/v1/admin/catalog/oss");
    assert.equal(calls[1].method, "POST");
    assert.equal(calls[1].headers["X-Admin-Secret"], "adm_sec_1");

    await api.adminUpdateOfficialSkillStatus(
      "https://api.wpmmcc.dev",
      "adm_session_bearer_tok",
      "sk_mcp_postgres",
      "quarantined_security"
    );
    assert.equal(
      calls[2].url,
      "https://api.wpmmcc.dev/v1/admin/catalog/skills/sk_mcp_postgres/status"
    );
    assert.equal(calls[2].headers.Authorization, "Bearer adm_session_bearer_tok");

    await api.fetchPublicOssCatalog("https://api.wpmmcc.dev", {
      query: "dify",
      primary_category: "ai-agents",
      page: 1,
      page_size: 24,
    });
    assert.equal(
      calls[3].url,
      "https://api.wpmmcc.dev/v1/catalog/oss?query=dify&primary_category=ai-agents&page=1&page_size=24"
    );

    await api.fetchPublicSkillCatalog("https://api.wpmmcc.dev", {
      query: "postgres",
      kind: "mcp_stdio",
      page: 1,
      page_size: 24,
    });
    assert.equal(
      calls[4].url,
      "https://api.wpmmcc.dev/v1/catalog/skills?query=postgres&kind=mcp_stdio&page=1&page_size=24"
    );

    await api.adminListReleases("https://api.wpmmcc.dev", "adm_release_tok", {
      component: "desktop_client",
      channel: "stable",
    });
    assert.equal(
      calls[5].url,
      "https://api.wpmmcc.dev/v1/admin/releases?component=desktop_client&channel=stable"
    );
    assert.equal(calls[5].headers.Authorization, "Bearer adm_release_tok");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("W-03: TemplateMarketPanel exposes 行业解决方案 sub-menu and AdminConsolePanel exposes Releases 3-role tab", async () => {
  const { readFileSync } = await import("node:fs");
  const { dirname, join } = await import("node:path");
  const { fileURLToPath } = await import("node:url");
  const root = join(dirname(fileURLToPath(import.meta.url)), "..");

  const marketSrc = readFileSync(join(root, "src/components/TemplateMarketPanel.tsx"), "utf8");
  assert.match(marketSrc, /data-testid="template-market-subview-switcher"/);
  assert.match(marketSrc, /data-testid="template-subview-templates"/);
  assert.match(marketSrc, /data-testid="template-subview-industry-solutions"/);
  assert.match(marketSrc, /data-testid="template-subview-oss-skills"/);
  assert.match(marketSrc, /行业解决方案（18 大常规行业）/);
  assert.match(marketSrc, /ossLookup\.get/);
  assert.match(marketSrc, /skillLookup\.get/);

  const ecoSrc = readFileSync(join(root, "src/components/EcosystemCatalogPanel.tsx"), "utf8");
  assert.match(ecoSrc, /ossLookup\.get/);
  assert.match(ecoSrc, /skillLookup\.get/);

  const adminSrc = readFileSync(join(root, "src/components/AdminConsolePanel.tsx"), "utf8");
  assert.match(adminSrc, /版本分发治理 \(Releases\)/);
  assert.match(adminSrc, /release_builder/);
  assert.match(adminSrc, /release_verifier/);
  assert.match(adminSrc, /release_publisher/);
});

test("Review pool requests carry the audit recommendation filter", async () => {
  const api = await import("../src/api.ts");
  const origFetch = globalThis.fetch;
  let requested = "";
  globalThis.fetch = async (url) => {
    requested = String(url);
    return new Response(JSON.stringify({ ok: true, total: 0, page: 1, page_size: 12, items: [] }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    await api.adminListCatalogReviewPool("https://api.wpmmcc.dev", { secret: "s" }, {
      source: "connector",
      recommendation: "any",
    });
  } finally {
    globalThis.fetch = origFetch;
  }
  const params = new URL(requested).searchParams;
  assert.equal(params.get("source"), "connector");
  assert.equal(params.get("recommendation"), "any");
  assert.equal(params.has("disposition"), false);
  for (const id of api.CATALOG_AUDIT_BLOCKING) assert.ok(api.CATALOG_AUDIT_LABELS[id]);
});
