import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  billingOrderGroup,
  checkoutFadeOrgInstance,
  checkoutFadeOrgInstanceSeats,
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

test("R19: separate traffic and preserve unrecognized order codes for reconciliation", () => {
  assert.equal(billingOrderGroup("org_instance_annual:fixture"), "instances");
  assert.equal(billingOrderGroup("org_seat_addon:fixture:5"), "instances");
  assert.equal(billingOrderGroup("org_instance_annual_other"), "unknown");
  assert.equal(billingOrderGroup("project_modular:seats=3"), "legacy");
  assert.equal(billingOrderGroup("membership_annual_15usd"), "legacy");
  assert.equal(billingOrderGroup("relay_topup_1tb_3usd"), "traffic");
  assert.equal(billingOrderGroup("traffic_topup_gb:10"), "traffic");
});

test("F08: checkoutFadeOrgInstance posts per-instance org_instance_annual without seat/module/host charges", async () => {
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
        amount_cents: 100,
        currency: "USD",
        provider: "sandbox",
        buyer_grants_org_admin: false,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };
  try {
    const res = await checkoutFadeOrgInstance("http://127.0.0.1:8787", "wpm_tok", "oinst_1", "sandbox");
    assert.equal(res.buyer_grants_org_admin, false);
    assert.equal(calls.length, 1);
    assert.ok(calls[0].url.endsWith("/v1/fade/org-instances/checkout"));
    const body = JSON.parse(calls[0].init.body);
    assert.equal(body.sku, "org_instance_annual");
    assert.equal(body.org_instance_id, "oinst_1");
    assert.equal(body.seat_count, undefined);
    assert.equal(body.permissions, undefined);
    await confirmFadeActivation("http://127.0.0.1:8787", "wpm_tok",
      { license_id: "lic", org_instance_id: "oinst_1", private_data: "not forwarded" },
      " public ", " proof ");
    assert.ok(calls[1].url.endsWith("/v1/fade/org-instances/activate"));
    assert.equal(new Headers(calls[1].init.headers).get("authorization"), "Bearer wpm_tok");
    assert.deepEqual(JSON.parse(calls[1].init.body), {
      license_id: "lic", org_instance_id: "oinst_1",
      org_public_key_b64: "public", activation_signature_b64: "proof",
    });
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("F08: settle, refund, list instances, release catalog, public org templates, invoice, and legacy reconciliation hit canonical routes", async () => {
  const urls = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    urls.push(String(url));
    return new Response(
      JSON.stringify({
        ok: true,
        instances: [],
        releases: [],
        public_templates: [],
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
    await fetchApprovedPublicOrgTemplates("http://127.0.0.1:8787");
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
      "http://127.0.0.1:8787/v1/org-templates/public-submissions",
      "http://127.0.0.1:8787/v1/billing/legacy-reconciliation",
      "http://127.0.0.1:8787/v1/billing/orders/ord_1/invoice",
    ]);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("F08: BillingPanel mounts FadeOrgInstanceLicensePanel with B01/Q01/Q03/Q07/F08-05 boundaries", () => {
  const panelSrc = fs.readFileSync(
    path.join(__dirname, "../src/components/FadeOrgInstanceLicensePanel.tsx"),
    "utf8"
  );
  const billingSrc = fs.readFileSync(
    path.join(__dirname, "../src/components/BillingPanel.tsx"),
    "utf8"
  );
  assert.ok(panelSrc.includes('data-testid="fade-org-instance-license-panel"'));
  assert.ok(panelSrc.includes('data-testid="fade-public-org-templates-card"'));
  assert.ok(panelSrc.includes("购买者无默认组织成员身份"));
  assert.ok(panelSrc.includes("refundFadeOrgInstanceOrder"));
  assert.ok(billingSrc.includes("FadeOrgInstanceLicensePanel"));
  assert.doesNotMatch(billingSrc, /checkoutModularProject|selectedPerms|setSeatCount/);
  assert.match(billingSrc, /\/v1\/billing\/orders/);
  assert.doesNotMatch(panelSrc, /\$500|¥3,600|value="stripe"/);
  assert.match(panelSrc, /正式销售尚未开放/);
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

test("Decision #21: checkoutFadeOrgInstance accepts seatCount and checkoutFadeOrgInstanceSeats hits /v1/fade/org-instances/seats/checkout", async () => {
  const calls = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return new Response(
      JSON.stringify({
        ok: true,
        order_id: "ord_seat_1",
        org_instance_id: "oinst_1",
        sku: "org_seat_addon",
        seat_count: 5,
        amount_cents: 50,
        currency: "USD",
        provider: "sandbox",
        buyer_grants_org_admin: false,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };
  try {
    await checkoutFadeOrgInstance("http://127.0.0.1:8787", "wpm_tok", "oinst_1", "sandbox", 25);
    await checkoutFadeOrgInstanceSeats("http://127.0.0.1:8787", "wpm_tok", "oinst_1", 5, "sandbox");
    assert.equal(calls.length, 2);
    assert.equal(JSON.parse(calls[0].init.body).seat_count, 25);
    assert.ok(calls[1].url.endsWith("/v1/fade/org-instances/seats/checkout"));
    assert.deepEqual(JSON.parse(calls[1].init.body), {
      org_instance_id: "oinst_1",
      seat_count: 5,
      sku: "org_seat_addon",
      provider: "sandbox",
    });
    const panelSrc = fs.readFileSync(
      path.join(__dirname, "../src/components/FadeOrgInstanceLicensePanel.tsx"),
      "utf8"
    );
    assert.ok(panelSrc.includes("实例授权 + 账号席位"));
    assert.ok(panelSrc.includes("fade-org-seat-count-input"));
    assert.ok(panelSrc.includes("checkoutFadeOrgInstanceSeats"));
    assert.ok(panelSrc.includes("ORG_LICENSE_V2_FEATURE_LABELS"));
  } finally {
    globalThis.fetch = origFetch;
  }
});
