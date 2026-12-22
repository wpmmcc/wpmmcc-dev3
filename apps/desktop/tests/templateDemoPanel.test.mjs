import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

const { I18nProvider } = await import("../src/i18n.tsx");
const { default: TemplateDemoPanel, isAbsolutePath, isDemoTemplate } = await import(
  "../src/components/TemplateDemoPanel.tsx"
);
const { default: AgentsView } = await import("../src/views/AgentsView.tsx");

const CJK_RE = /[\u4e00-\u9fff]/;
const templates = [{ template_id: "official-web-vite-api", name: "Web starter", tags: ["web", "Demo"] }];

function render(node, lang = "en") {
  globalThis.window = {
    localStorage: { getItem: () => lang, setItem() {}, removeItem() {} },
    addEventListener() {},
    removeEventListener() {},
  };
  try {
    return renderToStaticMarkup(createElement(I18nProvider, { initialLocale: lang }, node));
  } finally {
    delete globalThis.window;
  }
}

function panel(demos, extra = {}) {
  return render(
    createElement(TemplateDemoPanel, {
      controller: {
        demos: demos.map((demo) => ({
          demo_run_id: "demo_1",
          template_id: "official-web-vite-api",
          created_at: "2026-12-22T00:00:00Z",
          ...demo,
        })),
        reports: {},
        runningTemplateId: null,
        busyDemoId: null,
        notice: null,
        listError: null,
        ...extra,
      },
      templates,
      onPromoted() {},
    }),
  );
}

test("only templates tagged demo offer a demo run", () => {
  assert.equal(isDemoTemplate(templates[0]), true);
  assert.equal(isDemoTemplate({ tags: ["web"] }), false);
});

test("promotion only accepts full folder paths", () => {
  for (const path of ["/Users/me/site", "D:\\site", "D:/site", "\\\\nas\\site"]) {
    assert.equal(isAbsolutePath(path), true, path);
  }
  for (const path of ["site", "./site", "~/site", "D:site"]) {
    assert.equal(isAbsolutePath(path), false, path);
  }
});

test("each demo state offers exactly the actions that work in that state", () => {
  const cases = [
    [{ status: "ready", preview_url: "http://127.0.0.1:18310/" }, ["open", "stop", "purge", "promote"]],
    [{ status: "starting" }, ["stop", "purge"]],
    [{ status: "stopped" }, ["purge", "promote"]],
    [{ status: "blocked", failure_stage: "engine" }, ["purge"]],
    [{ status: "failed", failure_stage: "health" }, ["purge"]],
  ];
  for (const [demo, expected] of cases) {
    const html = panel([demo]);
    const shown = ["open", "stop", "purge", "promote"].filter((action) =>
      html.includes(`data-testid="template-demo-${action}"`),
    );
    assert.deepEqual(shown, expected, demo.status);
    assert.equal(CJK_RE.test(html), false, `EN panel leaked CJK for ${demo.status}`);
  }
});

test("a failed demo shows its cause and the matching next step", () => {
  const blocked = panel([
    { status: "blocked", status_detail: "no container engine", failure_stage: "engine" },
  ]);
  assert.match(blocked, /no container engine/);
  assert.match(blocked, /Start Docker Desktop/);
  const unknown = panel([{ status: "failed", status_detail: "boom", failure_stage: "unknown" }]);
  assert.match(unknown, /Inspect the detail, then retry/);
});

test("the panel stays hidden until there is something to report, and never hides a load error", () => {
  assert.equal(panel([]), "");
  assert.match(panel([], { listError: "owner offline" }), /owner offline/);
});

test("AgentsView explains missing tool results and keeps the scan button", () => {
  const view = (props) =>
    render(createElement(AgentsView, { projectDir: "", refreshToken: 0, onProbeTools() {}, ...props }));

  const empty = view({ tools: [] });
  assert.match(empty, /No local tool report/);
  assert.match(empty, /Scan again/);
  assert.match(view({ tools: [], probingTools: true }), /Checking local tools/);
  const found = view({ tools: [{ name: "git", installed: true }] });
  assert.match(found, /<code>git<\/code>/);
  assert.doesNotMatch(found, /No local tool report/);
});
