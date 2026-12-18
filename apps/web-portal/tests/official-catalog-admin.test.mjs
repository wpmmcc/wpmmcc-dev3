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
  } finally {
    globalThis.fetch = origFetch;
  }
});
