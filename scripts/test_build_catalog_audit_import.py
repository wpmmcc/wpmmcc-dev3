#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import pathlib
import unittest

SPEC = importlib.util.spec_from_file_location(
    "build_catalog_audit_import", pathlib.Path(__file__).with_name("build-catalog-audit-import.py"))
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)

GPL3 = """                    GNU GENERAL PUBLIC LICENSE
                       Version 3, 29 June 2007
""" + "body " * 400 + "Use with the GNU Affero General Public License."


def fact(license_id="MIT", name="acme/tool", archived=False):
    return {"name": name, "archived": archived, "license": license_id}


class IdentifyLicense(unittest.TestCase):
    def test_title_wins_over_mentions_in_body(self):
        self.assertEqual(MOD.identify_license(GPL3), "GPL-3.0")
        mpl = "Mozilla Public License Version 2.0\n1.12 Secondary License means the GNU General Public License, Version 2.0"
        self.assertEqual(MOD.identify_license(mpl), "MPL-2.0")

    def test_restricted_and_unknown(self):
        self.assertEqual(MOD.identify_license("Elastic License 2.0\n\nAcceptance"), "Elastic-2.0")
        commons = '"Commons Clause" License Condition v1.0\n\nMIT License\nPermission is hereby granted, free of charge'
        self.assertEqual(MOD.identify_license(commons), "LicenseRef-Commons-Clause")
        self.assertEqual(MOD.identify_license("All rights reserved."), "LicenseRef-Custom")


class Assess(unittest.TestCase):
    def advice(self, claimed="MIT", info=None, repo="acme/tool", reason="", placeholder=False):
        return MOD.assess(claimed, info, repo, reason, placeholder)

    def test_missing_or_placeholder_sources(self):
        self.assertEqual(self.advice()[0], "source_unavailable")
        self.assertEqual(self.advice(info=fact(), placeholder=True)[0], "placeholder_source")
        self.assertEqual(self.advice(repo=None)[0], "manual_review")

    def test_license_comparison_ignores_only_and_later_suffix(self):
        self.assertEqual(self.advice("GPL-3.0-or-later", fact("GPL-3.0"))[0], "retain_candidate")
        self.assertEqual(self.advice("MIT OR Apache-2.0", fact("Apache-2.0"))[0], "retain_candidate")
        self.assertEqual(self.advice("MIT", fact("AGPL-3.0"))[0], "license_mismatch")
        self.assertEqual(self.advice("", fact("NONE"))[0], "no_root_license")

    def test_most_severe_problem_wins_and_others_stay_flagged(self):
        advice, flags, _ = self.advice("MIT", fact("BUSL-1.1", name="acme/renamed", archived=True))
        self.assertEqual(advice, "archived")
        self.assertEqual(set(flags), {"archived", "restricted_license", "license_mismatch", "source_moved"})

    def test_deprecation_keyword_must_describe_the_project(self):
        real = "Deprecation: 'This repository is deprecated'"
        false_hit = "Deprecation: 'it is **not** being deprecated'"
        self.assertEqual(self.advice(info=fact(), reason=real)[0], "deprecated_notice")
        self.assertEqual(self.advice(info=fact(), reason=false_hit)[0], "retain_candidate")


if __name__ == "__main__":
    unittest.main()
