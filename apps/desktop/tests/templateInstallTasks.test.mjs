import assert from "node:assert/strict";
import test from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { I18nProvider, MESSAGES } from "../src/i18n.tsx";
import TemplateInstallTasksView from "../src/views/TemplateInstallTasksView.tsx";
import { normalizeGitHubRepository } from "../src/utils/githubRepository.ts";

test("install task form rejects non-repository GitHub URLs and retains the canonical origin", () => {
  assert.equal(normalizeGitHubRepository(" HTTPS://GITHUB.COM/acme/demo.GIT/ "), "https://github.com/acme/demo.git");
  for (const url of [
    "https://github.com/acme/demo/issues",
    "https://github.com/acme/demo?token=fixture",
    "https://user@github.com/acme/demo",
    "https://github.com.example.com/acme/demo",
    "https://github.com/acme/..",
    "http://github.com/acme/demo",
  ]) {
    assert.equal(normalizeGitHubRepository(url), null, url);
  }
});

test("install task form names inputs, only offers existing projects, and does not imply dispatch", () => {
  const keys = Object.keys(MESSAGES.en).filter((key) => key.startsWith("templatesInstallTask"));
  assert.deepEqual(keys.sort(), Object.keys(MESSAGES.zh).filter((key) => key.startsWith("templatesInstallTask")).sort());
  for (const locale of ["zh", "en"]) {
    const messages = MESSAGES[locale];
    const html = renderToStaticMarkup(createElement(I18nProvider, { initialLocale: locale },
      createElement(TemplateInstallTasksView, {
        projects: [
          { project_id: "a", name: "Exists", root_path: "/fixture/a", exists_on_disk: true },
          { project_id: "b", name: "Missing", root_path: "/fixture/b", exists_on_disk: false },
        ],
        initialRepository: "https://github.com/acme/demo.git",
        initialProjectDir: "/fixture/a",
        onOpenBoard: () => {},
      }),
    ));
    assert.match(html, /<option value="\/fixture\/a" selected="">Exists<\/option>/);
    assert.doesNotMatch(html, /\/fixture\/b/);
    assert.ok(html.includes(`aria-label="${messages.templatesInstallTaskRequirements}"`));
    assert.ok(html.includes(messages.templatesInstallTaskDesc.replaceAll("'", "&#x27;")));
    assert.ok(html.includes(messages.templatesInstallTaskScanning));
    assert.doesNotMatch(html, /已创建|task created/i);
    assert.match(html, /<button type="submit"[^>]* disabled=""/);
  }
});
