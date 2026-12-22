#!/usr/bin/env python3
"""Unit tests for scripts/catalog-review-batch.py. Run: python3 scripts/test_catalog_review_batch.py"""
from __future__ import annotations

import argparse
import contextlib
import copy
import datetime as dt
import importlib.util
import io
import json
import pathlib
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("catalog_review_batch", HERE / "catalog-review-batch.py")
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)
EXAMPLES = HERE.parent / "docs/catalog-standard/examples/review"


def example(name: str) -> dict:
    batch = json.loads((EXAMPLES / name).read_text(encoding="utf-8"))
    for item in batch["items"]:
        item["evidence"]["checked_on"] = MOD.today()
    return batch


def fact(**changes) -> dict:
    return {"name": "acme/crm", "description": "Customer records", "topics": [], "stars": 5, "pushed": MOD.today(),
            "archived": False, "fork": False, "language": "Go", "homepage": "", "license": "MIT", "branch": "main",
            "commit": "abc", **changes}


def row(advice="retain_candidate", url="https://github.com/acme/crm", moved="acme/crm") -> dict:
    return {"source": "oss", "ordinal": 1, "name": "acme/crm", "kind": "repo", "canonical_url": url,
            "audit": {"recommendation": advice, "upstream_repo": moved}}


class Facts(unittest.TestCase):
    def test_hard_and_soft_blockers(self):
        self.assertEqual(MOD.blockers(row(), fact()), [])
        self.assertEqual(MOD.blockers(row(), None), ["source_unavailable"])
        self.assertEqual(MOD.blockers(row("restricted_license"), fact(archived=True)), ["archived", "license_restricted"])
        old = (dt.date.today() - dt.timedelta(days=MOD.STALE_DAYS + 1)).isoformat()
        self.assertEqual(MOD.blockers(row(), fact(pushed=old, fork=True)), ["fork", "stale"])
        self.assertEqual(MOD.blockers(row(), fact(description="Roblox aimbot")), ["maybe_unsafe"])
        self.assertEqual(MOD.blockers(row(url="https://gitlab.com/a/b", moved=""), None), ["not_github"])

    def test_registry_wrapper_is_not_mistaken_for_its_upstream(self):
        wrapped = row(url="https://github.com/docker/mcp-registry/tree/main/servers/x", moved="acme/crm")
        self.assertEqual(MOD.row_repo(wrapped), "docker/mcp-registry")

    def test_gpl_form_needs_the_projects_own_statement(self):
        self.assertEqual(MOD.gpl_statements({"README.md": "Licensed under GPL-3.0. Use --only-main-content."}), [])
        self.assertTrue(MOD.gpl_statements({"package.json": '"license": "AGPL-3.0-only"'}))
        self.assertTrue(MOD.gpl_statements({"README.md": "GPL version 3, or any later version"}))

    def test_images_ignore_ordinary_paths(self):
        readme = 'see mcp/actions\n"Accept": "application/json"\n"command": "docker"\n"acme/server:1.0"\ndocker run -i acme/other'
        self.assertEqual(MOD.container_images(readme), ["acme/other", "acme/server"])

    def test_folder_keeps_upstream_letter_case(self):
        up = MOD.Upstream.__new__(MOD.Upstream)
        up.files = ["README.md", "Skills/PDF-Tools/SKILL.md", "Skills/PDF-Tools/scripts/run.py"]
        url = "https://github.com/acme/kit/tree/main/skills/pdf-tools"
        self.assertEqual(MOD.resolve_folder(up, url), "Skills/PDF-Tools")
        self.assertEqual(MOD.resolve_folder(up, url.replace("/tree/", "/blob/") + "/skill.md"), "Skills/PDF-Tools")
        self.assertIsNone(MOD.resolve_folder(up, url + "-gone"))


class Check(unittest.TestCase):
    def errors(self, batch) -> list[str]:
        return [f.message for f in MOD.check_batch(batch).findings if f.level == "ERROR"]

    def test_documented_examples_pass(self):
        for name in ("oss.review.json", "skill.review.json"):
            self.assertEqual(self.errors(example(name)), [], name)

    def test_expired_evidence_and_missing_decision(self):
        batch = example("oss.review.json")
        batch["items"][0]["evidence"]["checked_on"] = "2026-01-01"
        batch["items"][1]["decision"] = ""
        text = "\n".join(self.errors(batch))
        self.assertIn("请重新 prepare", text)
        self.assertIn("decision 须填", text)

    def test_oss_rules(self):
        cases = [
            ({"name": "excalidraw/excalidraw"}, "仓库路径"),
            ({"name": "Excalidraw 官方版"}, "禁用词"),
            ({"description": "一个很好用的在线白板工具，团队可以自行部署使用。"}, "不能以"),
            ({"description": "获得 50k stars 的在线白板，团队可以自行部署使用。"}, "星标数"),
            ({"description": "在浏览器里画流程图。适合团队自行部署后协作使用。"}, "一句话"),
            ({"subcategory": "crm"}, "不属于"),
            ({"tags": ["whiteboard"]}, "标签字典"),
            ({"license": "Apache-2.0"}, "不一致"),
            ({"source_url": "https://github.com/other/fork"}, "已取证的仓库"),
            ({"default_port": None}, "default_port"),
            ({"review_note": ""}, "review_note"),
        ]
        for change, expected in cases:
            batch = example("oss.review.json")
            batch["items"][0]["release"].update(change)
            self.assertIn(expected, "\n".join(self.errors(batch)), change)

    def test_blockers_need_a_reason_or_cannot_be_released(self):
        batch = example("oss.review.json")
        item = batch["items"][0]
        item["blockers"] = ["stale"]
        self.assertIn("accepted", "\n".join(self.errors(batch)))
        item["accepted"] = {"stale": "协议稳定，上游说明仍在维护，最近回复见 issue 讨论。"}
        self.assertEqual(self.errors(batch), [])
        item["blockers"] = ["archived"]
        self.assertIn("不能放出", "\n".join(self.errors(batch)))

    def test_skill_and_mcp_rules(self):
        cases = [
            (0, {"source_url": "https://github.com/obra/superpowers"}, "SKILL.md 所在目录"),
            (0, {"install_cmd": "wpmmcc-dev skill import --skill-id x"}, "平台内置"),
            (1, {"install_cmd": "npx -y some-other-package"}, "对应关系"),
            (1, {"install_cmd": "uvx mcp-youtube-transcript | tee log"}, "Shell"),
            (1, {"install_cmd": "uvx mcp-youtube-transcript --key YOUR_KEY"}, "占位"),
        ]
        for index, change, expected in cases:
            batch = example("skill.review.json")
            batch["items"][index]["release"].update(change)
            self.assertIn(expected, "\n".join(self.errors(batch)), change)

    def test_gpl_needs_a_basis(self):
        batch = example("oss.review.json")
        item = batch["items"][0]
        item["evidence"]["license_checked"], item["release"]["license"] = "GPL-3.0", "GPL-3.0-or-later"
        self.assertIn("license_basis", "\n".join(self.errors(batch)))
        item["license_basis"] = "README 写明 version 3 or any later version"
        self.assertEqual(self.errors(batch), [])


class FakeApi:
    role = "template_reviewer"
    refuse = ""

    def __init__(self, _role):
        self.sent = []
        FakeApi.last = self

    def call(self, method, path, body=None):
        if method == "GET":
            return {"items": []}
        self.sent.append(body)
        if self.refuse and body["name"] == self.refuse:
            raise MOD.ApiError("HTTP 400: refused")
        if body["dry_run"] if "dry_run" in body else False:
            return {"status": "dry_run"}
        return {"promoted_id": "7", "digest_sha256": "d" * 64}


class Submit(unittest.TestCase):
    def run_submit(self, **api):
        with tempfile.TemporaryDirectory() as folder:
            work = pathlib.Path(folder)
            batch = example("skill.review.json")
            MOD.write_json(work / "batches/example-skill.json", batch)
            args = argparse.Namespace(work=work, batch="example-skill", dry_run=False)
            fake = type("Fake", (FakeApi,), api)
            with mock.patch.object(MOD, "Api", fake), contextlib.redirect_stdout(io.StringIO()):
                codes = [MOD.cmd_submit(args), MOD.cmd_submit(args)]
            return codes, FakeApi.last, MOD.Ledger(work)

    def test_records_decisions_and_does_not_repeat_them(self):
        codes, second, ledger = self.run_submit()
        self.assertEqual(codes, [0, 0])
        self.assertEqual(second.sent, [])
        self.assertEqual(sorted(e["event"] for e in ledger.events), ["approved", "approved", "hold"])

    def test_one_refusal_stops_the_whole_batch(self):
        codes, _, ledger = self.run_submit(refuse="YouTube 字幕提取")
        self.assertEqual(codes, [1, 1])
        self.assertEqual(ledger.events, [])

    def test_super_admin_would_skip_publishing(self):
        with self.assertRaises(SystemExit):
            self.run_submit(role="super_admin")

    def test_takedown_delists_published_and_rejects_approved(self):
        for event, role, action in (("published", "PUBLISHER", "delist"), ("approved", "REVIEWER", "reject")):
            with tempfile.TemporaryDirectory() as folder:
                work, used = pathlib.Path(folder), []
                MOD.Ledger(work).add("oss:1", event, batch="b", pool="p", name="n", id="7", digest="d")

                class Fake(FakeApi):
                    def __init__(self, name):
                        used.append(name)
                        super().__init__(name)

                args = argparse.Namespace(work=work, key="oss:1", reason="wrong source")
                with mock.patch.object(MOD, "Api", Fake), contextlib.redirect_stdout(io.StringIO()):
                    MOD.cmd_takedown(args)
                self.assertEqual((used, FakeApi.last.sent[0]["action"]), ([role], action))
                self.assertEqual(MOD.Ledger(work).event("oss:1"), "withdrawn")

    def test_payload_drops_empty_fields_and_keeps_the_basis(self):
        item = copy.deepcopy(example("skill.review.json")["items"][1])
        body = MOD.payload(item)
        self.assertTrue(body["require_complete"])
        self.assertNotIn("dry_run", body)
        self.assertIn("maybe_needs_config", body["review_note"])
        self.assertTrue(all(v not in ("", None, []) for v in body.values()))


if __name__ == "__main__":
    unittest.main()
