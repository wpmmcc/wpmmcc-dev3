import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  adminPublishApprovedTemplate,
  adminPublishOfficialCatalogItem,
  adminReviewOfficialCatalogItem,
  adminSubmitOfficialCatalogForReview,
  adminSubmitTemplateForReview,
  billingOrderGroup,
  checkoutFadeOrgInstance,
  confirmFadeActivation,
  fetchApprovedPublicOrgTemplates,
  fetchFadeReleaseCatalog,
  fetchLegacyBillingReconciliation,
  fetchOrderInvoice,
  listFadeOrgInstances,
  refundFadeOrgInstanceOrder,
  settleFadeOrgInstanceOrder,
} from "../src/api.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

test("O01/R19: separate node licenses, traffic, and retired legacy seat/module order codes", () => {
  assert.equal(billingOrderGroup("org_instance_annual:fixture"), "instances");
  assert.equal(billingOrderGroup("org_node_annual:fixture"), "instances");
  assert.equal(billingOrderGroup("org_node:fixture"), "instances");
  // O01: retired seat addon orders stay preserved read-only under legacy reconciliation
  assert.equal(billingOrderGroup("org_seat_addon:fixture:5"), "legacy");
  assert.equal(billingOrderGroup("org_instance_annual_other"), "unknown");
  assert.equal(billingOrderGroup("project_modular:seats=3"), "legacy");
  assert.equal(billingOrderGroup("membership_annual_15usd"), "legacy");
  assert.equal(billingOrderGroup("relay_topup_1tb_3usd"), "traffic");
  assert.equal(billingOrderGroup("traffic_topup_gb:10"), "traffic");
});

test("O01/F08: checkoutFadeOrgInstance posts pure node license (org_instance_annual) with zero seat_count", async () => {
  const calls = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return new Response(
      JSON.stringify({
        ok: true,
        order_id: "ord_fade_1",
        org_instance_id: "oinst_1",
        sku: "org_instance_annual",
        license_model: "node_only",
        seat_limit: null,
        period_years: 2,
        amount_cents: 200,
        currency: "USD",
        provider: "sandbox",
        buyer_grants_org_admin: false,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };
  try {
    const res = await checkoutFadeOrgInstance(
      "http://127.0.0.1:8787",
      "wpm_tok",
      "oinst_1",
      "sandbox",
      { periodYears: 2, licenseAction: "renew" }
    );
    assert.equal(res.buyer_grants_org_admin, false);
    assert.equal(res.license_model, "node_only");
    assert.equal(res.seat_limit, null);
    assert.equal(calls.length, 1);
    assert.ok(calls[0].url.endsWith("/v1/fade/org-instances/checkout"));
    const body = JSON.parse(calls[0].init.body);
    assert.equal(body.sku, "org_instance_annual");
    assert.equal(body.org_instance_id, "oinst_1");
    assert.equal(body.period_years, 2);
    assert.equal(body.license_action, "renew");
    assert.equal(body.seat_count, undefined);
    assert.equal(body.permissions, undefined);

    await confirmFadeActivation(
      "http://127.0.0.1:8787",
      "wpm_tok",
      { license_id: "lic", org_instance_id: "oinst_1", private_data: "not forwarded" },
      " public ",
      " proof "
    );
    assert.ok(calls[1].url.endsWith("/v1/fade/org-instances/activate"));
    assert.equal(new Headers(calls[1].init.headers).get("authorization"), "Bearer wpm_tok");
    assert.deepEqual(JSON.parse(calls[1].init.body), {
      license_id: "lic",
      org_instance_id: "oinst_1",
      org_public_key_b64: "public",
      activation_signature_b64: "proof",
    });
    await checkoutFadeOrgInstance(
      "https://api.portal.test:8443",
      "wpm_tok",
      "oinst_new",
      "stripe",
      {
        periodYears: 1,
        licenseAction: "purchase",
      }
    );
    const purchaseBody = JSON.parse(calls[2].init.body);
    assert.equal(purchaseBody.license_action, "new");
    assert.equal(purchaseBody.provider, "stripe");

    await checkoutFadeOrgInstance(
      "https://api.portal.test:8443",
      "wpm_tok",
      "oinst_target",
      "alipay",
      {
        periodYears: 1,
        licenseAction: "migrate",
        sourceOrgInstanceId: "oinst_old",
      }
    );
    const migrateBody = JSON.parse(calls[3].init.body);
    assert.equal(migrateBody.license_action, "migrate");
    assert.equal(migrateBody.source_org_instance_id, "oinst_old");
    assert.equal(migrateBody.provider, "alipay");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("O01/T09/F08: settle, refund, list instances, release catalog, historical public-submissions archive, invoice, and legacy reconciliation hit canonical routes", async () => {
  const urls = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    urls.push(String(url));
    return new Response(
      JSON.stringify({
        ok: true,
        instances: [],
        releases: [],
        submission_channel_disabled: true,
        historical_archive_only: true,
        public_templates: [],
        submissions: [],
        legacy_seat_or_module_orders: [],
        fade_org_instance_orders: [],
        traffic_orders: [{ order_id: "traffic" }],
        unclassified_orders: [],
        invoice_number: "INV-1",
        order_id: "ord_1",
        amount_cents: 100,
        refunded_amount_cents: 25,
        net_cents: 75,
        currency: "USD",
        status: "partially_refunded",
        instance_license_status: "revoked_refunded",
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };
  try {
    await settleFadeOrgInstanceOrder("http://127.0.0.1:8787", "wpm_tok", "ord_1", "n_1");
    await refundFadeOrgInstanceOrder("http://127.0.0.1:8787", "wpm_tok", "ord_1");
    await listFadeOrgInstances("http://127.0.0.1:8787", "wpm_tok");
    await fetchFadeReleaseCatalog("http://127.0.0.1:8787", "org_server");
    const archive = await fetchApprovedPublicOrgTemplates("http://127.0.0.1:8787");
    assert.equal(archive.submission_channel_disabled, true);
    assert.equal(archive.historical_archive_only, true);
    const ledger = await fetchLegacyBillingReconciliation("http://127.0.0.1:8787", "wpm_tok");
    assert.equal(ledger.traffic_orders[0].order_id, "traffic");
    assert.equal(ledger.legacy_seat_or_module_orders.length, 0);
    const invoice = await fetchOrderInvoice("http://127.0.0.1:8787", "wpm_tok", "ord_1");
    assert.equal(invoice.net_cents, 75);
    assert.equal(invoice.refunded_amount_cents, 25);
    assert.deepEqual(urls, [
      "http://127.0.0.1:8787/v1/fade/org-instances/orders/ord_1/settle",
      "http://127.0.0.1:8787/v1/fade/org-instances/orders/ord_1/refund",
      "http://127.0.0.1:8787/v1/fade/org-instances",
      "http://127.0.0.1:8787/v1/fade/releases/catalog?component=org_server",
      "http://127.0.0.1:8787/v1/fade/public-submissions",
      "http://127.0.0.1:8787/v1/billing/legacy-reconciliation",
      "http://127.0.0.1:8787/v1/billing/orders/ord_1/invoice",
    ]);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("O01/O02/B03/T09: Pure node UI removes seat selector/add-on UI, cleans conflicting copy, and hides personal cloud publish CTA", () => {
  const panelSrc = fs.readFileSync(
    path.join(__dirname, "../src/components/FadeOrgInstanceLicensePanel.tsx"),
    "utf8"
  );
  const billingSrc = fs.readFileSync(
    path.join(__dirname, "../src/components/BillingPanel.tsx"),
    "utf8"
  );
  const marketSrc = fs.readFileSync(
    path.join(__dirname, "../src/components/TemplateMarketPanel.tsx"),
    "utf8"
  );

  // O01 pure node license panel
  assert.ok(panelSrc.includes('data-testid="fade-org-instance-license-panel"'));
  assert.ok(panelSrc.includes('data-testid="fade-public-org-templates-card"'));
  assert.ok(panelSrc.includes("组织后台节点授权（不限内部成员人数）"));
  assert.ok(panelSrc.includes("ORG_LICENSE_V2_FEATURE_LABELS"));
  assert.ok(panelSrc.includes("购买者无默认组织成员身份"));
  assert.ok(panelSrc.includes("refundFadeOrgInstanceOrder"));
  assert.ok(panelSrc.includes("下载许可证 .json"));
  assert.ok(panelSrc.includes("source_org_instance_id"));
  assert.doesNotMatch(
    panelSrc,
    /SEAT_PRESETS|seatCountInput|fade-org-seat-count-input|checkoutFadeOrgInstanceSeats|增购席位|\$500|¥3,600|value="stripe"/
  );
  assert.match(panelSrc, /正式销售尚未开放/);
  // T09 archive isolation notice
  assert.match(panelSrc, /已永久关闭组织联网投稿通道/);

  // O02 / B03 BillingPanel copy cleanup
  assert.ok(billingSrc.includes("FadeOrgInstanceLicensePanel"));
  assert.doesNotMatch(billingSrc, /checkoutModularProject|selectedPerms|setSeatCount|模板发布与获取/);
  assert.match(billingSrc, /\/v1\/billing\/orders/);
  assert.match(billingSrc, /免登录、100% 免费且不限量/);

  // O02 / B03 TemplateMarketPanel hides personal cloud publishing CTA and removes Pro creator copy
  assert.ok(marketSrc.includes('data-testid="template-market-governance-boundary-card"'));
  assert.doesNotMatch(marketSrc, /付费席位|\$15\/年 Pro 付费会员|上传 \.tplpkg 并发布|执行批量 CSV 授权/);
  assert.match(marketSrc, /个人桌面版完全免费且不限量/);
  assert.match(marketSrc, /已永久关闭组织联网投稿通道/);
});

test("R18: BillingPanel supports stripe, alipay, wechat_pay, sandbox parity and >= 1GB traffic minimum", () => {
  const billingSrc = fs.readFileSync(
    path.join(__dirname, "../src/components/BillingPanel.tsx"),
    "utf8"
  );
  for (const id of ["stripe", "alipay", "wechat_pay", "sandbox"]) {
    assert.ok(billingSrc.includes(`"${id}"`), `BillingPanel missing channel ${id}`);
  }
  assert.match(billingSrc, /trafficGb\s*<\s*1/);
  assert.match(billingSrc, /历史套餐（仅查询与收据）/);
  assert.match(billingSrc, /personal-free-unlimited-banner/);
  assert.match(billingSrc, /preserved-legacy-entitlements-card/);
});

test("T08: Official 3-role governance API helpers and Admin UI badges/actions are wired", async () => {
  const calls = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), method: init?.method, body: init?.body ? JSON.parse(init.body) : null });
    return new Response(JSON.stringify({ ok: true, status: "active", sequence: 3 }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    await adminSubmitTemplateForReview("http://127.0.0.1:8787", "adm_author", "tpl_1");
    await adminPublishApprovedTemplate("http://127.0.0.1:8787", "adm_pub", "tpl_1", {
      expected_sha256: "a".repeat(64),
      expected_version: "1.0.0",
    });
    await adminSubmitOfficialCatalogForReview("http://127.0.0.1:8787", "adm_author", "oss", 101);
    await adminReviewOfficialCatalogItem("http://127.0.0.1:8787", "adm_rev", "oss", 101, {
      action: "approve",
    });
    await adminPublishOfficialCatalogItem("http://127.0.0.1:8787", "adm_pub", "oss", 101, {
      action: "publish",
      expected_sha256: "b".repeat(64),
    });

    assert.deepEqual(
      calls.map((c) => c.url),
      [
        "http://127.0.0.1:8787/v1/admin/templates/tpl_1/submit-review",
        "http://127.0.0.1:8787/v1/admin/templates/tpl_1/publish",
        "http://127.0.0.1:8787/v1/admin/official-catalog/oss/101/submit-review",
        "http://127.0.0.1:8787/v1/admin/official-catalog/oss/101/review",
        "http://127.0.0.1:8787/v1/admin/official-catalog/oss/101/publish",
      ]
    );
  } finally {
    globalThis.fetch = origFetch;
  }

  const adminSrc = fs.readFileSync(
    path.join(__dirname, "../src/components/AdminConsolePanel.tsx"),
    "utf8"
  );
  const catalogSrc = fs.readFileSync(
    path.join(__dirname, "../src/components/AdminCatalogManager.tsx"),
    "utf8"
  );
  for (const label of ["草稿", "待审核", "已批准待发布", "已上架", "已下架", "提交审核", "审核通过", "发布上架", "紧急下架"]) {
    assert.ok(adminSrc.includes(label), `AdminConsolePanel missing T08 label ${label}`);
  }
  for (const label of ["提交审核", "审核通过", "发布上架", "紧急下架"]) {
    assert.ok(catalogSrc.includes(label), `AdminCatalogManager missing T08 label ${label}`);
  }
  assert.ok(adminSrc.includes("export function getTemplateGovernanceCapabilities"));
  assert.doesNotMatch(adminSrc, /public-submissions\/.*\/decide/);
});
