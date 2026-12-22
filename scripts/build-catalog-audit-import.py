#!/usr/bin/env python3
"""Build the review-pool import file from a completed catalog V2 audit workpack.

  facts   query GitHub (read-only, via `gh`) for existence, archive state, renames and licenses
  build   merge workpack + facts into apps/cloud-api/catalog-data/catalog-audit-v2.json.gz

The workpack ledger is first-pass advice without a second reviewer. Its license column is not
used: it matched keywords, so GPL-3.0 (whose text mentions Affero) was reported as AGPL-3.0.
Nothing produced here approves or publishes an item.
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import csv
import gzip
import io
import json
import pathlib
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "apps/cloud-api/catalog-data/catalog-audit-v2.json.gz"
SCHEMA = "wpmmcc.catalog.audit-import.v1"
PREFIX = "catalog-v2-reaudit-2026-12-21/"

RESTRICTED = {
    "Elastic-2.0", "BUSL-1.1", "FSL-1.1", "SSPL-1.0",
    "LicenseRef-Sustainable-Use", "LicenseRef-PolyForm", "LicenseRef-Commons-Clause",
}
RESTRICTED_MARKERS = (
    ("commons clause", "LicenseRef-Commons-Clause"),
    ("elastic license 2.0", "Elastic-2.0"),
    ("business source license", "BUSL-1.1"),
    ("functional source license", "FSL-1.1"),
    ("server side public license", "SSPL-1.0"),
    ("sustainable use license", "LicenseRef-Sustainable-Use"),
    ("polyform", "LicenseRef-PolyForm"),
)
TITLES = (
    ("gnu affero general public license version 3", "AGPL-3.0"),
    ("gnu lesser general public license version 3", "LGPL-3.0"),
    ("gnu lesser general public license version 2.1", "LGPL-2.1"),
    ("gnu general public license version 3", "GPL-3.0"),
    ("gnu general public license version 2", "GPL-2.0"),
    ("mozilla public license version 2.0", "MPL-2.0"),
    ("mozilla public license, version 2.0", "MPL-2.0"),
    ("apache license version 2.0", "Apache-2.0"),
    ("apache license, version 2.0", "Apache-2.0"),
    ("eclipse public license - v 2.0", "EPL-2.0"),
    ("eclipse public license v 2.0", "EPL-2.0"),
)
LICENSE_FILES = (
    "LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "COPYING", "license.md",
    "License.txt", "LICENCE.md", "LICENSE-MIT", "MIT-LICENSE", "UNLICENSE",
)
# Keyword hits in the ledger that do not say the project itself is deprecated.
DEPRECATION_FALSE_HITS = ("port 8095 is deprecated", "is **not** being deprecated")


def identify_license(text: str) -> str:
    """Identify by the earliest license title, never by a mention later in the body."""
    flat = re.sub(r"[\s*#>_=-]+", " ", text).lower()
    head = flat[:1500]
    for marker, spdx in RESTRICTED_MARKERS:
        if marker in head:
            return spdx
    hits = [(head.find(title.replace(" - ", " ")), spdx) for title, spdx in TITLES
            if title.replace(" - ", " ") in head]
    if hits:
        return min(hits)[1]
    if "permission is hereby granted, free of charge" in flat:
        return "MIT"
    if "permission to use, copy, modify, and/or distribute this software" in flat or \
            "permission to use, copy, modify, and distribute this software" in flat:
        return "ISC" if "provided that the above copyright notice" in flat else "0BSD"
    if "redistribution and use in source and binary forms" in flat:
        three = re.search(r"neither the name|nor the names|may not be used to endorse", flat)
        return "BSD-3-Clause" if three else "BSD-2-Clause"
    if "unencumbered software released into the public domain" in flat:
        return "Unlicense"
    return "LicenseRef-Custom"


def license_family(value: str) -> set[str]:
    parts = re.split(r"\s+(?:OR|AND|WITH)\s+|[()/,]", value)
    return {re.sub(r"-(only|or-later)$", "", p.strip()) for p in parts if p.strip()}


class Workpack:
    def __init__(self, path: pathlib.Path):
        self.zip = zipfile.ZipFile(path)
        inner = zipfile.ZipFile(io.BytesIO(self.zip.read(PREFIX + "inputs/incoming.zip")))
        queue = self.zip.read(PREFIX + "work/QUEUE.csv").decode("utf-8-sig")
        self.queue = list(csv.DictReader(io.StringIO(queue)))
        ledger = json.loads(self.zip.read(PREFIX + "work/notes/LIVE-VERIFIED-15487-LEDGER.json"))
        self.ledger = {row["resource_id"]: row for row in ledger["items"]}
        if len(self.queue) != len(self.ledger) or {q["resource_id"] for q in self.queue} != set(self.ledger):
            raise SystemExit("workpack queue and ledger do not cover the same resources")
        suffix = self.queue[0]["ZIP内文件"]
        base = next(n for n in inner.namelist() if n.endswith(suffix)).removesuffix(suffix)
        batches: dict[str, list] = {}
        self.original = {}
        for row in self.queue:
            name = row["ZIP内文件"]
            if name not in batches:
                batches[name] = json.loads(inner.read(base + name))["items"]
            self.original[row["resource_id"]] = batches[name][int(row["items下标从0起"])]

    def repo(self, rid: str) -> str | None:
        reason = self.ledger[rid]["reason"]
        original = self.original[rid]
        match = (
            re.search(r"upstream=https://github\.com/([\w.-]+/[\w.-]+)", reason)
            or re.search(r"Repo ([\w.-]+/[\w.-]+) ", reason)
            or re.match(r"https://github\.com/([\w.-]+/[\w.-]+)", original.get("source_url", ""))
        )
        return match[1].removesuffix(".git").lower() if match else None


def fetch_text(url: str) -> tuple[int, str]:
    for attempt in range(3):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "wpmmcc-catalog-audit"})
            with urllib.request.urlopen(request, timeout=25) as response:
                return 200, response.read(400_000).decode("utf-8", "replace")
        except urllib.error.HTTPError as error:
            if error.code not in (429, 500, 502, 503):
                return error.code, ""
        except OSError:
            pass
        time.sleep(3 * (attempt + 1))
    return 0, ""


def query_repos(chunk: list[str]) -> dict:
    fields = " ".join(
        "a%d:repository(owner:%s,name:%s){nameWithOwner isArchived licenseInfo{spdxId}}"
        % (i, *(json.dumps(part) for part in repo.split("/")))
        for i, repo in enumerate(chunk)
    )
    error = None
    for attempt in range(5):
        done = subprocess.run(["gh", "api", "graphql", "-f", f"query=query{{{fields}}}"],
                              capture_output=True, text=True)
        try:
            body = json.loads(done.stdout)
        except ValueError:
            body, error = {}, done.stderr[:200]
        blocking = [e for e in body.get("errors", []) if e.get("type") != "NOT_FOUND"]
        if body.get("data") and not blocking:
            return {repo: body["data"][f"a{i}"] for i, repo in enumerate(chunk)}
        error = blocking[:1] or error
        time.sleep(4 * (attempt + 1))
    raise SystemExit(f"GitHub query failed near {chunk[0]}: {error}")


def license_from_text(repo: str, info: dict) -> str:
    names = LICENSE_FILES if info["licenseInfo"] else LICENSE_FILES[:3]
    for name in names:
        status, text = fetch_text(f"https://raw.githubusercontent.com/{info['nameWithOwner']}/HEAD/{name}")
        if status == 200 and text.strip():
            return identify_license(text)
        if status not in (200, 404):
            raise SystemExit(f"license fetch failed for {repo}: HTTP {status}")
    return "NOASSERTION" if info["licenseInfo"] else "NONE"


def cmd_facts(args: argparse.Namespace) -> None:
    pack = Workpack(args.workpack)
    repos = sorted({r for r in map(pack.repo, pack.ledger) if r})
    raw: dict = {}
    chunks = [repos[i:i + 50] for i in range(0, len(repos), 50)]
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        for part in pool.map(query_repos, chunks):
            raw.update(part)
    unclear = [r for r, v in raw.items()
               if v and (v["licenseInfo"] or {}).get("spdxId") in (None, "NOASSERTION")]
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        texts = dict(zip(unclear, pool.map(lambda r: license_from_text(r, raw[r]), unclear)))
    facts = {
        repo: None if info is None else {
            "name": info["nameWithOwner"],
            "archived": info["isArchived"],
            "license": texts.get(repo) or info["licenseInfo"]["spdxId"],
        }
        for repo, info in raw.items()
    }
    args.out.write_text(json.dumps({"checked_on": args.date, "repos": facts}, sort_keys=True))
    print(f"{len(facts)} repositories, {sum(v is None for v in facts.values())} unavailable")


def assess(claimed: str, fact: dict | None, repo: str | None, reason: str, placeholder: bool) -> tuple[str, list[str], str]:
    """Return (recommendation, flags, checked license)."""
    flags = []
    checked = ""
    if placeholder:
        return "placeholder_source", ["placeholder_source"], checked
    if repo is None:
        return "manual_review", flags, checked
    if fact is None:
        return "source_unavailable", ["source_unavailable"], checked
    checked = fact["license"]
    if fact["archived"]:
        flags.append("archived")
    notice = re.search(r"eprecation[^:]*: '([^']*)'", reason)
    if notice and not any(hit in notice[1] for hit in DEPRECATION_FALSE_HITS):
        flags.append("deprecated_notice")
    if checked in RESTRICTED:
        flags.append("restricted_license")
    elif checked == "NONE":
        flags.append("no_root_license")
    elif checked in ("NOASSERTION", "LicenseRef-Custom"):
        flags.append("license_unidentified")
    if claimed and checked not in ("NONE", "NOASSERTION", "LicenseRef-Custom") \
            and checked not in license_family(claimed):
        flags.append("license_mismatch")
    if "NO_ROOT_README" in reason:
        flags.append("no_readme")
    if fact["name"].lower() != repo or "ARCHIVED_DOCKER_REGISTRY_WRAPPER" in reason:
        flags.append("source_moved")
    for flag in ("archived", "deprecated_notice", "restricted_license", "no_root_license",
                 "license_unidentified", "license_mismatch", "no_readme"):
        if flag in flags:
            return flag, flags, checked
    return "retain_candidate", flags, checked


def cmd_build(args: argparse.Namespace) -> None:
    pack = Workpack(args.workpack)
    facts = json.loads(args.facts.read_text())
    rows = []
    for queued in pack.queue:
        rid = queued["resource_id"]
        item_type, slug = rid.split(":", 1)
        original, review = pack.original[rid], pack.ledger[rid]
        if review["decision"] != "hold" or review["editor"] == "":
            raise SystemExit(f"{rid}: expected an unapproved first-pass record")
        reason = review["reason"]
        repo = pack.repo(rid)
        if repo and repo not in facts["repos"]:
            raise SystemExit(f"{rid}: no upstream facts for {repo}")
        fact = facts["repos"].get(repo) if repo else None
        claimed = original.get("license") or ""
        placeholder = "SUSPECT_OWNER" in queued["风险标记JSON"]
        advice, flags, checked = assess(claimed, fact, repo, reason, placeholder)
        note = ""
        if not reason.startswith("[Pass-1 Live"):
            note = re.sub(r"[；;，,]?\s*(详单|详参|详见|见|详)?\s*(见)?\s*work/notes/[\w.-]+\.md", "", reason)
            if advice == "retain_candidate":
                advice = "manual_review"
        head = re.search(r"HEAD=([0-9a-f]{12})", reason)
        tag = re.search(r"tag=([^,)]+)", reason)
        rows.append({
            "resource_id": rid,
            "item_type": item_type,
            "name": repo_name(original) if item_type == "oss_project" else original["title"],
            "slug": slug,
            "kind": original.get("kind", "") if item_type not in ("oss_project", "mcp_connector") else "",
            "url": original.get("source_url") or original.get("remote_mcp_url") or original.get("docs_url") or "",
            "recommendation": advice,
            "flags": flags,
            "license_claimed": claimed,
            "license_checked": checked,
            "upstream_repo": fact["name"] if fact else (repo or ""),
            "upstream_head": head[1] if head else "",
            "upstream_tag": tag[1] if tag and tag[1] != "none" else "",
            "checked_on": facts["checked_on"] if repo else review["reviewed_on"],
            "note": note,
        })
    payload = {"schema": SCHEMA, "audit": args.label, "items": rows}
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(gzip.compress(data, 9, mtime=0))
    print(json.dumps({
        "items": len(rows),
        "bytes": args.out.stat().st_size,
        "types": collections.Counter(r["item_type"] for r in rows),
        "recommendations": collections.Counter(r["recommendation"] for r in rows),
        "flags": collections.Counter(f for r in rows for f in r["flags"]),
    }, ensure_ascii=False, indent=2))


def repo_name(original: dict) -> str:
    # First-pass titles contain fabricated product names, so OSS rows show the repository path.
    return original["repo"]


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    facts = commands.add_parser("facts")
    facts.add_argument("workpack", type=pathlib.Path)
    facts.add_argument("--out", type=pathlib.Path, required=True)
    facts.add_argument("--date", default=time.strftime("%Y-%m-%d"))
    facts.set_defaults(run=cmd_facts)
    build = commands.add_parser("build")
    build.add_argument("workpack", type=pathlib.Path)
    build.add_argument("--facts", type=pathlib.Path, required=True)
    build.add_argument("--label", default="catalog-v2-2026-12-22")
    build.add_argument("--out", type=pathlib.Path, default=DEFAULT_OUT)
    build.set_defaults(run=cmd_build)
    args = parser.parse_args(argv)
    args.run(args)


if __name__ == "__main__":
    sys.exit(main())
