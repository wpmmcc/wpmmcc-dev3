#!/usr/bin/env python3
"""Review and release catalog items in batches. Rules: docs/catalog-standard/REVIEW.md

  index     read every pending item from the admin API and refresh its GitHub facts
  hold      record items the facts already rule out, without judging the rest
  prepare   collect upstream evidence for the next items into a batch file to fill in
  check     validate a filled batch offline
  submit    dry-run the whole batch, then approve the released items
  publish   publish the approved items of a batch and compare the public result
  takedown  delist a published item, or withdraw an approved one before it is published
  report    summarise the ledger

Decisions live in <work>/ledger.jsonl: the server has no "on hold" state, so losing the ledger
means reviewing held items again. Accounts come from environment variables and are never written.
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import datetime as dt
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


rules = _load("catalog-batch-validate")
audit = _load("build-catalog-audit-import")

BATCH_SCHEMA = "wpmmcc.catalog.review-batch.v1"
STALE_DAYS = 730
EVIDENCE_MAX_AGE_DAYS = 7
GPL_FAMILY = re.compile(r"^(A|L)?GPL-")

# code -> (meaning, may the reviewer accept it with a written reason)
HOLD_CODES = {
    "source_unavailable": ("来源不存在、已转私有或是占位地址", False),
    "archived": ("上游已归档或停用", False),
    "deprecated": ("上游声明弃用", False),
    "license_missing": ("没有许可证文件", False),
    "license_unclear": ("许可证不是词表登记的标识", False),
    "license_restricted": ("源码可见但限制商用或托管，等待产品决定", False),
    "license_form_unclear": ("GPL 系列无法确认 -only 或 -or-later", False),
    "needs_decision": ("一审提出的问题等待产品决定", False),
    "wrapper": ("只是 docker/mcp-registry 的封装条目，等待产品决定", False),
    "marketplace": ("插件市场或合集仓库，不是单个插件", False),
    "entry_missing": ("来源目录里没有 SKILL.md 或插件说明", False),
    "no_start_command": ("没有可核实的发布包、镜像或服务端点", False),
    "needs_config": ("不设置密钥或环境变量就无法启动，目录和客户端目前存不下这些设置", False),
    "library": ("被其他程序引用的库或 SDK，用户不能独立使用", False),
    "duplicate": ("与已上架或已放出的条目重复", False),
    "unsafe": ("存在滥用、侵权或安全风险", False),
    "low_value": ("说明不足、演示或作业性质，用户无法据此使用", False),
    "stale": (f"超过 {STALE_DAYS} 天没有提交", True),
    "fork": ("复刻仓库或模板仓库", True),
    "no_readme": ("没有 README", True),
    "not_github": ("不在 GitHub，工具无法自动取证", True),
    "maybe_needs_config": ("上游说明里出现环境变量，需确认不设置也能启动", True),
    "maybe_unsafe": ("名称或简介含滥用类关键词，需人工判断", True),
    "maybe_not_product": ("名称或简介像教程、清单或作业，需人工判断", True),
}
UNSAFE_WORDS = re.compile(
    r"\b(crack(ed|er)?|keygen|botnet|phishing|ransomware|stealer|ddos|cheat|aimbot|jailbreak|"
    r"spam(mer|bot)?|account[- ]generator|free[- ]api[- ]keys?|paywall|exploit|"
    r"credential[- ]stuffing|leaked)\b|破解|外挂|刷单|刷粉|群发器|撞库|盗版|免杀", re.I)
NOT_PRODUCT_WORDS = re.compile(
    r"\b(awesome|tutorials?|homework|assignments?|course(work)?|leetcode|cheat ?sheet|interview|"
    r"roadmap|hello[- ]world|demo|example|workshop|bootcamp)\b|教程|作业|课程设计|面试|毕业设计", re.I)
REPO_PATH = re.compile(r"^[\w.-]+/[\w.-]+$")
FACT_FIELDS = (
    "nameWithOwner description isArchived isDisabled isFork isTemplate pushedAt stargazerCount "
    "homepageUrl primaryLanguage{name} licenseInfo{spdxId} defaultBranchRef{name target{oid}} "
    "repositoryTopics(first:12){nodes{topic{name}}}"
)


def today() -> str:
    return dt.date.today().isoformat()


def key_of(row: dict) -> str:
    return f"{row['source']}:{row['ordinal']}"


def write_json(path: pathlib.Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


class Ledger:
    """Append-only decisions; the last event of an item is its current state."""

    def __init__(self, work: pathlib.Path):
        self.path = work / "ledger.jsonl"
        self.events: list[dict] = []
        if self.path.exists():
            for number, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), 1):
                try:
                    self.events.append(json.loads(line))
                except ValueError:
                    raise SystemExit(f"{self.path} 第 {number} 行损坏，请先修复，不要删除整个文件")
        self.state = {event["key"]: event for event in self.events}

    def add(self, key: str, event: str, **detail) -> None:
        record = {"at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                  "key": key, "event": event, **detail}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        self.events.append(record)
        self.state[key] = record

    def event(self, key: str) -> str:
        return self.state.get(key, {}).get("event", "")


class ApiError(Exception):
    pass


class Api:
    def __init__(self, role: str):
        self.base = os.environ.get("WPMMCC_API_BASE", "").rstrip("/")
        local = re.match(r"^http://(127\.0\.0\.1|localhost)(:\d+)?$", self.base)
        if not local and not self.base.startswith("https://"):
            raise SystemExit("请设置 WPMMCC_API_BASE（https:// 地址；仅本机可用 http）")
        self.token = os.environ.get(f"WPMMCC_{role}_TOKEN", "")
        if not self.token:
            email = os.environ.get(f"WPMMCC_{role}_EMAIL")
            password = os.environ.get(f"WPMMCC_{role}_PASSWORD")
            if not email or not password:
                raise SystemExit(f"请设置 WPMMCC_{role}_EMAIL 和 WPMMCC_{role}_PASSWORD，或 WPMMCC_{role}_TOKEN")
            body = {"email": email, "password": password}
            if os.environ.get(f"WPMMCC_{role}_TOTP"):
                body["totp_code"] = os.environ[f"WPMMCC_{role}_TOTP"]
            login = self.call("POST", "/v1/admin/auth/login", body)
            self.token = next((login[k] for k in ("access_token", "token", "session_token") if login.get(k)), "")
            if not self.token:
                raise SystemExit("登录成功但没有返回会话令牌")
        self.role = self.call("GET", "/v1/admin/auth/me").get("role", "")

    def call(self, method: str, path: str, body=None) -> dict:
        headers = {"Accept": "application/json", "User-Agent": "wpmmcc-catalog-review"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        data = None
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode()
            headers["Content-Type"] = "application/json"
        for _ in range(8):
            request = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(request, timeout=60) as response:
                    return json.load(response)
            except urllib.error.HTTPError as error:
                text = error.read().decode("utf-8", "replace")
                if error.code == 429:
                    wait = int(error.headers.get("Retry-After") or 15)
                    print(f"  接口限流，{wait} 秒后继续", file=sys.stderr)
                    time.sleep(wait + 1)
                    continue
                try:
                    parsed = json.loads(text)
                    text = parsed.get("message") or parsed.get("error") or text
                except ValueError:
                    pass
                raise ApiError(f"HTTP {error.code}: {str(text)[:400]}") from None
            except urllib.error.URLError as error:
                raise ApiError(f"无法连接 {self.base}: {error.reason}") from None
        raise ApiError("接口持续限流")


# --- facts and evidence -------------------------------------------------------------------------

def repo_of(url: str) -> str | None:
    match = re.match(r"https://github\.com/([\w.-]+)/([\w.-]+)", url or "", re.I)
    return f"{match[1]}/{match[2].removesuffix('.git')}" if match else None


def row_repo(row: dict) -> str | None:
    """The reviewed repository, or where the audit saw it move to; a registry wrapper keeps its own."""
    own = repo_of(row.get("canonical_url") or "")
    moved = ((row.get("audit") or {}).get("upstream_repo") or "").strip()
    if own and own.lower() == "docker/mcp-registry":
        return own
    return moved if REPO_PATH.match(moved) else own


def gh_json(*args: str) -> dict:
    error = ""
    for attempt in range(4):
        done = subprocess.run(["gh", "api", *args], capture_output=True, text=True)
        try:
            body = json.loads(done.stdout)
        except ValueError:
            body = {}
        fatal = [e for e in body.get("errors", []) if e.get("type") != "NOT_FOUND"]
        if (done.returncode == 0 or body.get("data")) and not fatal:
            return body
        if "HTTP 404" in done.stderr:
            return {}
        error = str(fatal[:1] or done.stderr[:200])
        time.sleep(4 * (attempt + 1))
    raise SystemExit(f"GitHub 查询失败：{error}")


def fetch_facts(repos: list[str]) -> dict:
    fields = " ".join(
        "a%d:repository(owner:%s,name:%s){%s}" % (i, *(json.dumps(p) for p in repo.split("/")), FACT_FIELDS)
        for i, repo in enumerate(repos))
    data = gh_json("graphql", "-f", f"query=query{{{fields}}}")["data"]
    facts = {}
    for i, repo in enumerate(repos):
        info = data[f"a{i}"]
        branch = (info or {}).get("defaultBranchRef") or {}
        facts[repo.lower()] = info and {
            "name": info["nameWithOwner"],
            "description": info["description"] or "",
            "topics": [n["topic"]["name"] for n in info["repositoryTopics"]["nodes"]],
            "stars": info["stargazerCount"],
            "pushed": (info["pushedAt"] or "")[:10],
            "archived": info["isArchived"] or info["isDisabled"],
            "fork": info["isFork"] or info["isTemplate"],
            "language": (info["primaryLanguage"] or {}).get("name", ""),
            "homepage": info["homepageUrl"] or "",
            "license": (info["licenseInfo"] or {}).get("spdxId", "NONE"),
            "branch": branch.get("name", ""),
            "commit": (branch.get("target") or {}).get("oid", ""),
        }
    return facts


def blockers(row: dict, fact: dict | None) -> list[str]:
    """What the pool row and repository facts alone already show."""
    found = []
    advice = (row.get("audit") or {}).get("recommendation", "")
    if row_repo(row) is None:
        return ["not_github"] if row.get("canonical_url") else ["source_unavailable"]
    if advice == "placeholder_source" or not fact or not fact["commit"]:
        return ["source_unavailable"]
    if fact["archived"]:
        found.append("archived")
    if advice == "deprecated_notice":
        found.append("deprecated")
    if advice == "restricted_license":
        found.append("license_restricted")
    if advice == "manual_review":
        found.append("needs_decision")
    if fact["name"].lower() == "docker/mcp-registry":
        found.append("wrapper")
    if fact["fork"]:
        found.append("fork")
    age = (dt.date.today() - dt.date.fromisoformat(fact["pushed"])).days if fact["pushed"] else STALE_DAYS + 1
    if age > STALE_DAYS:
        found.append("stale")
    about = " ".join([fact["name"].replace("-", " ").replace("_", " "), fact["description"], *fact["topics"]])
    if UNSAFE_WORDS.search(about):
        found.append("maybe_unsafe")
    if NOT_PRODUCT_WORDS.search(about):
        found.append("maybe_not_product")
    return found


class Upstream:
    """Files of one repository at the commit recorded in the facts."""

    def __init__(self, fact: dict):
        self.fact = fact
        tree = gh_json(f"repos/{fact['name']}/git/trees/{fact['commit']}?recursive=1")
        self.truncated = bool(tree.get("truncated"))
        self.files = [e["path"] for e in tree.get("tree", []) if e["type"] == "blob"]

    def text(self, path: str) -> str:
        url = f"https://raw.githubusercontent.com/{self.fact['name']}/{self.fact['commit']}/{urllib.parse.quote(path)}"
        status, body = audit.fetch_text(url)
        if status not in (200, 404):
            raise SystemExit(f"读取失败（HTTP {status}）：{url}")
        return body if status == 200 else ""

    def named(self, pattern: str, folder: str = "") -> list[str]:
        """Files directly in `folder` whose name matches."""
        prefix = f"{folder}/" if folder else ""
        return [f for f in self.files if f.startswith(prefix) and "/" not in f[len(prefix):]
                and re.fullmatch(pattern, f[len(prefix):], re.I)]


def license_of(up: Upstream, folder: str) -> tuple[str, str]:
    """(identifier, file). A licence next to the item takes precedence over the repository's."""
    for place in dict.fromkeys([folder, ""]):
        for path in up.named(r"(licen[cs]e|copying|unlicense)([-.].*)?", place):
            found = audit.identify_license(up.text(path))
            if found != "LicenseRef-Custom":
                return found, path
            if place or up.fact["license"] in ("NONE", "NOASSERTION"):
                return found, path
    if up.fact["license"] not in ("NONE", "NOASSERTION"):
        return up.fact["license"], "GitHub 识别"
    return "NONE", ""


def gpl_statements(texts: dict[str, str]) -> list[str]:
    """Where the project itself says -only or -or-later; the licence text always mentions both."""
    pattern = re.compile(
        r"[^\n]{0,90}(?:GPL[\s_-]*v?[\d.]*[\s_-]*(?:only|or[\s_-]later)\b|GPL[^\n]{0,40}\+|any later version|"
        r"version [23](?:\.\d)? only)[^\n]{0,60}", re.I)
    return [f"{path}: {m[0].strip()}" for path, text in texts.items() for m in pattern.finditer(text)][:6]


def published_packages(up: Upstream, folder: str, readme: str) -> list[dict]:
    """npm / PyPI packages the repository names itself, and whether the registry links back to it.

    Both directions are needed: anyone can publish a package that points at someone else's repository.
    """
    wanted: list[tuple[str, str]] = []
    for place in dict.fromkeys([folder, ""]):
        prefix = f"{place}/" if place else ""
        try:
            if f"{prefix}package.json" in up.files:
                wanted.append(("npx", json.loads(up.text(f"{prefix}package.json")).get("name")))
            if f"{prefix}pyproject.toml" in up.files:
                wanted.append(("uvx", tomllib.loads(up.text(f"{prefix}pyproject.toml")).get("project", {}).get("name")))
        except (ValueError, AttributeError):
            pass
    for runner, name in re.findall(
            r"\b(npx|uvx)[\"',\s\[\]:]+(?:args[\"\s:\[]+)?(?:(?:-y|--yes)[\"',\s]+)?(@?[a-z][\w.-]*(?:/[\w.-]+)?)", readme):
        if name not in ("args", "env", "command", "type"):
            wanted.append((runner, name))
    found = []
    for runner, name in list(dict.fromkeys(w for w in wanted if w[1]))[:8]:
        url = (f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}" if runner == "npx"
               else f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")
        status, body = audit.fetch_text(url)
        if status not in (200, 404):
            raise SystemExit(f"读取失败（HTTP {status}）：{url}")
        links = re.search(rf"github\.com[/:]{re.escape(up.fact['name'])}(?![\w-])", body, re.I)
        found.append({"runner": runner, "name": name, "published": status == 200, "links_back": bool(links)})
    return found


def container_images(readme: str) -> list[str]:
    images = re.findall(r"\b(?:ghcr\.io|docker\.io|quay\.io|mcr\.microsoft\.com)/[a-z0-9._/-]+[a-z0-9]", readme)
    for command in re.findall(r"docker (?:run|pull)[^\n]*", readme):
        images += re.findall(r"(?<=\s)[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*[a-z0-9]", command)
    if re.search(r"\"docker\"", readme):
        images += re.findall(r"\"([a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*[a-z0-9])(?::[\w.-]+)?\"", readme)
    return sorted({i for i in images if "/charts/" not in i and not i.startswith("application/")})[:8]


def resolve_folder(up: Upstream, url: str) -> str | None:
    """Pool addresses were lower-cased; return the real folder of a /tree/ address, "" for the root."""
    match = re.match(r"https://github\.com/[^/]+/[^/]+/(?:tree|blob)/[^/]+/(.+)$", url, re.I)
    if not match:
        return ""
    wanted = re.sub(r"/skill\.md$", "", urllib.parse.unquote(match[1]).rstrip("/"), flags=re.I).lower()
    folders = {f.rsplit("/", depth)[0] for f in up.files for depth in range(1, f.count("/") + 1)}
    return next((d for d in sorted(folders) if d.lower() == wanted), None)


def gather(row: dict, fact: dict) -> tuple[dict, list[str], dict]:
    """Return (evidence, blockers, prefilled release fields) for one item."""
    up = Upstream(fact)
    stop: list[str] = []
    is_oss = row["source"] == "oss"
    kind = "" if is_oss else row["kind"]
    folder = "" if is_oss else resolve_folder(up, row.get("canonical_url") or "")
    if folder is None:
        return {"error": "来源目录在默认分支上不存在"}, ["entry_missing"], {}

    readmes = up.named(r"readme(\.(md|mdx|rst|txt|adoc))?", folder) or up.named(r"readme(\.(md|mdx|rst|txt|adoc))?")
    readme = up.text(readmes[0]) if readmes else ""
    if not readme.strip():
        stop.append("no_readme")
    if re.search(r"\b(no longer maintained|has been deprecated|is deprecated|deprecated in favou?r)\b", readme[:3000], re.I):
        stop.append("deprecated")
    license_id, license_file = license_of(up, folder)
    evidence = {
        "checked_on": today(), "repo": fact["name"], "commit": fact["commit"], "stars": fact["stars"],
        "pushed": fact["pushed"], "language": fact["language"], "description": fact["description"],
        "topics": fact["topics"], "license_checked": license_id, "license_file": license_file,
        "readme_file": readmes[0] if readmes else "", "readme_excerpt": readme[:6000],
    }
    if up.truncated:
        evidence["warning"] = "仓库文件过多，GitHub 只返回了部分文件清单，缺文件的结论须人工确认"
    release = {"name": "", "description": "", "primary_category": "", "subcategory": "", "tags": [],
               "license": "", "source_url": f"https://github.com/{fact['name']}", "review_note": ""}

    base = re.sub(r"-(only|or-later)$", "", license_id)
    if license_id == "NONE":
        stop.append("license_missing")
    elif license_id in audit.RESTRICTED:
        stop.append("license_restricted")
    elif GPL_FAMILY.match(license_id):
        manifests = ("package.json", "composer.json", "pyproject.toml", "Cargo.toml", "setup.py", "setup.cfg")
        texts = {m: up.text(m) for m in manifests if m in up.files}
        evidence["gpl_statements"] = gpl_statements({**({readmes[0]: readme} if readmes else {}), **texts})
        evidence["license_options"] = [f"{base}-only", f"{base}-or-later"]
        if not evidence["gpl_statements"]:
            stop.append("license_form_unclear")
    elif license_id in rules.Taxonomy.load(rules.DEFAULT_TAXONOMY).licenses:
        release["license"] = license_id
    else:
        stop.append("license_unclear")

    if is_oss:
        compose = sorted((f for f in up.files if re.search(r"(^|/)(docker-)?compose([.-][^/]*)?\.ya?ml$", f, re.I)),
                         key=lambda f: (f.count("/"), len(f)))
        docker = sorted((f for f in up.files if re.search(r"(^|/)Dockerfile[^/]*$", f)), key=lambda f: (f.count("/"), len(f)))
        others = [f for f in up.files if re.search(r"(^|/)licen[cs]e[^/]*$", f, re.I) and f != license_file]
        mixed = [f for f in others if re.search(r"(^|/)(ee|enterprise|pro|premium)/", f, re.I) or "/" not in f]
        if mixed:
            evidence["other_licenses"] = mixed[:8]
        evidence["compose_files"] = compose[:8]
        evidence["compose_excerpt"] = up.text(compose[0])[:5000] if compose else ""
        evidence["dockerfiles"] = docker[:8]
        evidence["dockerfile_ports"] = [
            line.strip() for line in (up.text(docker[0]) if docker else "").splitlines()
            if re.match(r"\s*(EXPOSE|HEALTHCHECK|CMD|ENTRYPOINT)\b", line)][:8]
        evidence["manifests"] = [f for f in up.files if "/" not in f and re.fullmatch(
            r"package\.json|composer\.json|pyproject\.toml|requirements\.txt|Cargo\.toml|go\.mod|pom\.xml|"
            r"build\.gradle(\.kts)?|Gemfile|.*\.sln", f)]
        homepage = fact["homepage"].strip()
        clean = homepage.startswith("https://") and not re.search(r"[?#@]", homepage)
        release.update({"delivery_form": "", "lang": fact["language"], "tier": "", "homepage": homepage if clean else "",
                        "recommended_preset": "", "default_port": None, "health_path": ""})
        return evidence, stop, release

    if folder:
        release["source_url"] += f"/tree/{fact['branch']}/{folder}"
    prefix = f"{folder}/" if folder else ""
    evidence["folder"] = folder
    evidence["folder_files"] = [f[len(prefix):] for f in up.files if f.startswith(prefix)][:40]
    release.update({"publisher": "", "source_tier": "official_curated", "install_cmd": "", "compatible_agents": []})
    skill_files = up.named(r"skill\.md", folder)
    if skill_files:
        evidence["skill_excerpt"] = up.text(skill_files[0])[:6000]
    if kind == "skill_md":
        # The desktop client downloads exactly <folder>/SKILL.md.
        if not folder or f"{prefix}SKILL.md" not in up.files:
            stop.append("entry_missing")
        else:
            release["install_cmd"] = f"npx skills add {fact['name']} --skill {folder.rsplit('/', 1)[-1]}"
    elif kind == "agent_plugin":
        manifests = [f for f in up.files if f.startswith(prefix) and re.search(r"(^|/)(plugin|gemini-extension)\.json$", f)]
        evidence["plugin_manifests"] = manifests[:8]
        inside = [f[len(prefix):] for f in manifests]
        own = any(re.fullmatch(r"(\.[\w-]+/)?(plugin|gemini-extension)\.json", f) for f in inside)
        if any(f.endswith("marketplace.json") for f in up.files if f.startswith(prefix)) and not own:
            stop.append("marketplace")
        elif not own:
            stop.append("entry_missing")
        else:
            evidence["plugin_manifest"] = up.text(prefix + min(inside, key=len))[:2000]
    else:
        evidence["packages"] = published_packages(up, folder, readme)
        evidence["start_lines"] = [line.strip()[:240] for line in readme.splitlines()
                                   if re.search(r"\b(npx|uvx|docker run|bunx|pipx)\b|\"(command|args|url)\"|https://\S+/mcp", line)][:14]
        evidence["images"] = container_images(readme)
        # The client mounts only the command itself; variables would be lost.
        evidence["env_names"] = sorted(set(re.findall(
            r"(?:\"|\s-e\s|\bexport\s)([A-Z][A-Z0-9_]{2,})(?=\"\s*:|=|\s)", readme)))[:12]
        if evidence["env_names"] or re.search(r"\bAPI[ _-]?KEY\b", readme, re.I):
            stop.append("maybe_needs_config")
        usable = [p for p in evidence["packages"] if p["published"] and p["links_back"]]
        if kind == "mcp_stdio" and not usable and not evidence["images"]:
            stop.append("no_start_command")
        if kind == "mcp_http" and not re.search(r"https://\S+/(mcp|sse)\b", readme):
            stop.append("no_start_command")
    return evidence, stop, release


# --- offline checks -----------------------------------------------------------------------------

RELEASE_FIELDS = {"name", "description", "primary_category", "subcategory", "tags", "license", "source_url", "review_note"}
OSS_FIELDS = RELEASE_FIELDS | {"delivery_form", "lang", "tier", "homepage", "recommended_preset", "default_port", "health_path"}
SKILL_FIELDS = RELEASE_FIELDS | {"publisher", "source_tier", "install_cmd", "compatible_agents", "skill_markdown"}


def check_release(rep, tax, where: str, item: dict) -> None:
    release, evidence = item["release"], item["evidence"]
    is_oss = item["source"] == "oss"
    extra = set(release) - (OSS_FIELDS if is_oss else SKILL_FIELDS)
    if extra:
        rep.error(where, f"不认识的字段：{', '.join(sorted(extra))}")

    accepted = item.get("accepted") or {}
    for code in item["blockers"]:
        meaning, acceptable = HOLD_CODES[code]
        if not acceptable:
            rep.error(where, f"不能放出：{meaning}（{code}）")
        elif len(str(accepted.get(code, "")).strip()) < 10:
            rep.error(where, f"{meaning}（{code}）：要放出须在 accepted 写明理由，否则改为 hold")

    name = rules.check_text(rep, where, "name", release.get("name"), 2, 40)
    if name:
        for word in rules.TITLE_FORBIDDEN:
            if word in name.lower():
                rep.error(where, f"name 含禁用词“{word}”")
        if REPO_PATH.match(name):
            rep.error(where, "name 不能写仓库路径")
    text = rules.check_text(rep, where, "description", release.get("description"), 15, 100)
    if text:
        if not text.endswith("。") or "。" in text[:-1]:
            rep.error(where, "description 须是一句话，并以“。”结尾")
        if not re.search(r"[\u4e00-\u9fff]{4}", text):
            rep.error(where, "description 须用中文写")
        if text.startswith(rules.SUMMARY_WEAK_STARTS):
            rep.error(where, f"description 不能以“{next(w for w in rules.SUMMARY_WEAK_STARTS if text.startswith(w))}”开头")
        if re.search(r"\d[\d.,]*\s*[kKwW万]?\+?\s*(星|stars?)|\bv?\d+\.\d+\.\d+\b", text, re.I):
            rep.error(where, "description 不能写星标数或版本号")
        for word in ("最强", "最好", "神器", "一站式", "！", "!"):
            if word in text:
                rep.error(where, f"description 含营销用语“{word}”")

    primary = rules.check_enum(rep, where, "primary_category", release.get("primary_category"), tax.primaries)
    sub = rules.check_enum(rep, where, "subcategory", release.get("subcategory"), set(tax.subcats))
    if primary and sub and tax.subcats[sub]["primary"] != primary:
        rep.error(where, f"子分类 {sub} 属于 {tax.subcats[sub]['primary']}，不属于 {primary}")
    tags = rules.check_str_list(rep, where, "tags", release.get("tags"), 1, 6)
    for tag in tags:
        if tag not in tax.tags:
            rep.error(where, f"标签 {tag} 不在标签字典中")

    license_id = rules.check_license(rep, tax, where, release.get("license"), True) or ""
    checked = evidence.get("license_checked", "")
    if any(tax.licenses.get(part) == "source_available" for part in license_id.split()):
        rep.error(where, f"{license_id} 限制商用或托管，等待产品决定前只能搁置（license_restricted）")
    if evidence.get("other_licenses") and len(str(item.get("license_basis", "")).strip()) < 10:
        rep.error(where, "仓库另有许可证文件（other_licenses），须在 license_basis 写明哪部分适用哪种许可证")
    if license_id and audit.license_family(checked).isdisjoint(audit.license_family(license_id)):
        rep.error(where, f"license {license_id} 与上游许可证文件（{checked}）不一致")
    if GPL_FAMILY.match(license_id) and len(str(item.get("license_basis", "")).strip()) < 10:
        rep.error(where, "GPL 系列须在 license_basis 写明 -only 或 -or-later 的依据和出处")

    source = rules.check_url(rep, where, "source_url", release.get("source_url"), True)
    if source and (repo_of(source) or "").lower() != evidence.get("repo", "").lower() and evidence.get("repo"):
        rep.error(where, f"source_url 不在已取证的仓库 {evidence['repo']} 内")
    if len(str(release.get("review_note") or "").strip()) < 10:
        rep.error(where, "review_note 须写明判断依据（README 哪部分、许可证文件、安装命令出处）")
    elif len(release["review_note"]) > 500:
        rep.error(where, "review_note 最多 500 字")
    rules.scan_poison(rep, where, release)

    if is_oss:
        check_oss_release(rep, tax, where, release, evidence)
    else:
        check_skill_release(rep, tax, where, item["pool"]["kind"], release, evidence, tags)


def check_oss_release(rep, tax, where: str, release: dict, evidence: dict) -> None:
    form = rules.check_enum(rep, where, "delivery_form", release.get("delivery_form"), tax.ids("oss_delivery_forms"))
    tier = rules.check_enum(rep, where, "tier", release.get("tier"), tax.ids("oss_tiers"))
    rules.check_text(rep, where, "lang", release.get("lang"), 1, 40)
    rules.check_url(rep, where, "homepage", release.get("homepage"))
    preset, port, health = (release.get(k) for k in ("recommended_preset", "default_port", "health_path"))
    if form == "cli_desktop_tool":
        if preset or port or health:
            rep.error(where, "命令行与桌面工具不填运行环境、端口和健康检查")
        if tier == "L1":
            rep.error(where, "L1 只用于可部署服务")
        return
    if form == "deployable_service" or preset:
        rules.check_enum(rep, where, "recommended_preset", preset, tax.ids("oss_recommended_presets"))
    if form == "deployable_service" or port is not None:
        if not isinstance(port, int) or not 1 <= port <= 65535:
            rep.error(where, "default_port 须为 1–65535 的整数")
    if form == "deployable_service" or health:
        if not isinstance(health, str) or not re.fullmatch(r"/\S*", health):
            rep.error(where, "health_path 须以 / 开头且不含空白")
    if form != "deployable_service":
        if tier == "L1":
            rep.error(where, "L1 只用于可部署服务")
        return
    if not evidence.get("compose_files") and not evidence.get("dockerfiles"):
        rep.warn(where, "仓库中没有容器编排或 Dockerfile，请确认它真是可部署服务")
    if tier == "L1" and not evidence.get("compose_files"):
        rep.error(where, "L1 须有上游容器编排文件")
    seen = " ".join([evidence.get("readme_excerpt", ""), evidence.get("compose_excerpt", ""),
                     *evidence.get("dockerfile_ports", [])])
    if isinstance(port, int) and not re.search(rf"(?<!\d){port}(?!\d)", seen):
        rep.warn(where, f"证据摘录中没有出现端口 {port}，请在 review_note 写明出处")


def check_skill_release(rep, tax, where: str, kind: str, release: dict, evidence: dict, tags: list) -> None:
    publisher = rules.check_text(rep, where, "publisher", release.get("publisher"), 2, 60)
    if publisher and re.search(r"wpmmcc", publisher, re.I):
        rep.error(where, "publisher 须写上游维护者，不能写平台自己")
    tier = rules.check_enum(rep, where, "source_tier", release.get("source_tier"), {"official_vendor", "official_curated"})
    if "official-vendor" in tags and tier != "official_vendor":
        rep.error(where, "标签 official-vendor 只用于厂商自己维护的条目")
    agents = rules.check_str_list(rep, where, "compatible_agents", release.get("compatible_agents"), 1, 17)
    for agent in agents:
        if agent not in tax.ids("compatible_agents"):
            rep.error(where, f"Agent {agent} 不在词表中")
    command = rules.check_text(rep, where, "install_cmd", release.get("install_cmd"), 3, 500) or ""
    if "wpmmcc-dev skill import" in command:
        rep.error(where, "wpmmcc-dev skill import 只适用于平台内置 Skill")
    if re.search(r"your[_-]|<[^>]+>|\$\{|xxx", command, re.I):
        rep.error(where, "install_cmd 含占位内容，客户端无法直接使用")
    if kind == "skill_md":
        want = f"/{evidence.get('folder')}"
        if not str(release.get("source_url", "")).endswith(want):
            rep.error(where, f"source_url 须指向 SKILL.md 所在目录，以 {want} 结尾并保留大小写")
    elif kind == "mcp_http":
        rules.check_url(rep, where, "install_cmd（服务端点）", command, True)
    elif kind == "mcp_stdio":
        words = command.split()
        if any(mark in command for mark in ("|", ";", "&&", "`", "$(", ">")):
            rep.error(where, "启动命令不能包含管道、重定向等 Shell 写法")
        packages = {(p["runner"], p["name"]) for p in evidence.get("packages", []) if p["published"] and p["links_back"]}
        if words and words[0] in ("npx", "uvx"):
            named = [re.sub(r"(?<=.)@[^@/]+$", "", w) for w in words[1:]]
            if not any(runner == words[0] and name in named for runner, name in packages):
                rep.error(where, "启动命令里的包没有核实到与本仓库的对应关系，可能装到别人的包")
        elif words and words[0] == "docker":
            if not any(image in command for image in evidence.get("images", [])):
                rep.error(where, "启动命令里的镜像没有出现在上游说明中")
        elif words:
            rep.error(where, "本地 MCP 的启动命令须以 npx、uvx 或 docker 开头")


def check_batch(batch: dict, ledger: Ledger | None = None):
    rep, tax = rules.Report(), rules.Taxonomy.load(rules.DEFAULT_TAXONOMY)
    if batch.get("schema") != BATCH_SCHEMA:
        rep.error("批次", f"schema 须为 {BATCH_SCHEMA}")
        return rep
    names, texts, sources = collections.Counter(), collections.Counter(), collections.Counter()
    released = {e.get("name") for e in (ledger.state.values() if ledger else [])
                if e["event"] in ("approved", "published") and e.get("batch") != batch["batch"]}
    for item in batch["items"]:
        where = f"{key_of(item)} {item['pool']['name']}"
        decision = item.get("decision")
        if decision == "hold":
            if item.get("reason") not in HOLD_CODES:
                rep.error(where, f"hold 须填写 reason（可选：{', '.join(HOLD_CODES)}）")
            if len(str(item.get("note", "")).strip()) < 4:
                rep.error(where, "hold 须在 note 用一句话写明原因")
            continue
        if decision != "release":
            rep.error(where, "decision 须填 release 或 hold")
            continue
        age = (dt.date.today() - dt.date.fromisoformat(item["evidence"].get("checked_on", "2000-01-01"))).days
        if age > EVIDENCE_MAX_AGE_DAYS:
            rep.error(where, f"证据已超过 {EVIDENCE_MAX_AGE_DAYS} 天，请重新 prepare")
        check_release(rep, tax, where, item)
        release = item["release"]
        names[release.get("name")] += 1
        texts[release.get("description")] += 1
        sources[str(release.get("source_url")).lower()] += 1
        if release.get("name") in released:
            rep.error(where, f"已有另一个放出的条目叫“{release['name']}”")
    for counter, label in ((names, "name"), (texts, "description"), (sources, "source_url")):
        for value, count in counter.items():
            if value and count > 1:
                rep.error("批次", f"{label} 重复 {count} 次：{value}")
    return rep


def require_clean(batch: dict, ledger: Ledger) -> None:
    rep = check_batch(batch, ledger)
    for finding in rep.findings:
        print(f"{finding.level:5} {finding.where}: {finding.message}")
    if rep.errors:
        raise SystemExit(f"{rep.errors} 个错误，未发送任何请求")


# --- commands -----------------------------------------------------------------------------------

def load_index(work: pathlib.Path) -> dict:
    path = work / "index.json"
    if not path.exists():
        raise SystemExit("还没有索引，请先运行 index")
    return json.loads(path.read_text(encoding="utf-8"))


def batch_path(args) -> pathlib.Path:
    return args.work / "batches" / f"{args.batch}.json"


def load_batch(args) -> dict:
    path = batch_path(args)
    if not path.exists():
        raise SystemExit(f"找不到批次文件 {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def cmd_index(args) -> None:
    api = Api("REVIEWER")
    rows = []
    for source in ("oss", "skill"):
        page = 1
        while True:
            query = urllib.parse.urlencode({"source": source, "disposition": "pending", "page": page, "page_size": 100,
                                            **({"recommendation": args.recommendation} if args.recommendation else {})})
            got = api.call("GET", f"/v1/admin/catalog/review-pool?{query}")
            rows += got["items"]
            if len(rows) >= args.limit > 0 or page * 100 >= got["total"]:
                break
            page += 1
        if len(rows) >= args.limit > 0:
            rows = rows[:args.limit]
            break
    repos = sorted({r.lower() for r in map(row_repo, rows) if r})
    chunks = [repos[i:i + 40] for i in range(0, len(repos), 40)]
    facts: dict = {}
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        for done, part in enumerate(pool.map(fetch_facts, chunks), 1):
            facts.update(part)
            if done % 25 == 0 or done == len(chunks):
                print(f"  GitHub 查询 {done}/{len(chunks)}", file=sys.stderr)
    write_json(args.work / "index.json", {"api": api.base, "checked_on": today(), "rows": rows, "facts": facts})
    print(f"待审核 {len(rows)} 条，仓库 {len(repos)} 个，其中 {sum(v is None for v in facts.values())} 个无法访问")


def candidates(index: dict, ledger: Ledger):
    for row in index["rows"]:
        if not ledger.event(key_of(row)):
            repo = row_repo(row)
            yield row, index["facts"].get(repo.lower()) if repo else None


def cmd_hold(args) -> None:
    ledger, counts = Ledger(args.work), collections.Counter()
    for row, fact in list(candidates(load_index(args.work), ledger)):
        final = [code for code in blockers(row, fact) if not HOLD_CODES[code][1]]
        advice = (row.get("audit") or {}).get("recommendation")
        if not final and row["source"] == "oss" and fact and fact["license"] == "NONE" and advice == "no_root_license":
            final = ["license_missing"]
        if final:
            counts[final[0]] += 1
            if not args.dry_run:
                ledger.add(key_of(row), "hold", reason=final[0], note="按仓库事实自动搁置", batch="auto", pool=row["name"])
    for code, count in counts.most_common():
        print(f"{count:6}  {HOLD_CODES[code][0]}（{code}）")
    print(f"{'将搁置' if args.dry_run else '已搁置'} {sum(counts.values())} 条")


def cmd_prepare(args) -> None:
    path = batch_path(args)
    if path.exists():
        raise SystemExit(f"{path} 已存在，请换一个批次名")
    ledger, index = Ledger(args.work), load_index(args.work)
    pending = {key_of(i) for p in (args.work / "batches").glob("*.json")
               for i in json.loads(p.read_text(encoding="utf-8"))["items"]}
    wanted = set(args.key or [])
    chosen = []
    for row in index["rows"]:
        key, repo = key_of(row), row_repo(row)
        fact = index["facts"].get(repo.lower()) if repo else None
        if wanted:
            if key in wanted:
                chosen.append((row, fact))
            continue
        if ledger.event(key) or key in pending or row["source"] != args.source:
            continue
        if args.kind and row["kind"] != args.kind:
            continue
        if any(not HOLD_CODES[code][1] for code in blockers(row, fact)):
            continue
        chosen.append((row, fact))
    if wanted - {key_of(row) for row, _ in chosen}:
        raise SystemExit(f"索引里没有：{', '.join(sorted(wanted - {key_of(r) for r, _ in chosen}))}")
    chosen.sort(key=lambda pair: -((pair[1] or {}).get("stars") or 0))
    chosen = chosen[:args.count] if not wanted else chosen
    if args.count > 50 or len(chosen) > 50:
        raise SystemExit("一批最多 50 条")
    if not chosen:
        raise SystemExit("没有符合条件的待审条目")

    def build(pair):
        row, fact = pair
        found = blockers(row, fact)
        evidence, release = {"checked_on": today()}, {}
        if fact and fact["commit"]:
            evidence, more, release = gather(row, fact)
            found = list(dict.fromkeys(found + more))
        final = [code for code in found if not HOLD_CODES[code][1]]
        return {
            "source": row["source"], "ordinal": row["ordinal"],
            "pool": {k: row.get(k) for k in ("name", "kind", "slug", "canonical_url", "audit")},
            "evidence": evidence, "blockers": found,
            "decision": "hold" if final else "", "reason": final[0] if final else "",
            "note": HOLD_CODES[final[0]][0] if final else "", "accepted": {}, "license_basis": "",
            "release": release,
        }

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        items = list(pool.map(build, chosen))
    write_json(path, {"schema": BATCH_SCHEMA, "batch": args.batch, "prepared_on": today(), "items": items})
    held = sum(i["decision"] == "hold" for i in items)
    print(f"{path}\n共 {len(items)} 条，其中 {held} 条按证据预先搁置，{len(items) - held} 条待填写")


def cmd_check(args) -> int:
    batch = load_batch(args)
    rep = check_batch(batch, Ledger(args.work))
    rules.print_report(rep, False, 1, len(batch["items"]))
    return 1 if rep.errors else 0


def payload(item: dict, **flags) -> dict:
    body = {k: v for k, v in item["release"].items() if v not in ("", None, [])}
    basis = str(item.get("license_basis", "")).strip()
    accepted = "；".join(f"{code}: {why}" for code, why in (item.get("accepted") or {}).items())
    note = "；".join(part for part in (body.get("review_note"), basis and f"许可证依据 {basis}", accepted) if part)
    body["review_note"] = note[:500]
    return {**body, "require_complete": True, **flags}


def promote_path(item: dict) -> str:
    return f"/v1/admin/catalog/review-pool/{item['source']}/{item['ordinal']}/promote"


def official_rows(api: Api, source: str) -> dict:
    path = "/v1/admin/catalog/oss" if source == "oss" else "/v1/admin/catalog/skills"
    return {row["url"].lower(): row for row in api.call("GET", path)["items"]}


def recover_approved(api: Api, item: dict) -> dict | None:
    """An approval whose ledger write was lost: same address and name, waiting to be published."""
    row = official_rows(api, item["source"]).get(item["release"]["source_url"].lower())
    if not row or row["name"] != item["release"]["name"]:
        return None
    status = row.get("status") or row.get("lifecycle_state")
    if status != "approved_pending_publish" or not row.get("approved_sha256"):
        return None
    return {"promoted_id": str(row["id"]), "digest_sha256": row["approved_sha256"]}


def cmd_submit(args) -> int:
    batch, ledger = load_batch(args), Ledger(args.work)
    require_clean(batch, ledger)
    api = Api("REVIEWER")
    if api.role != "template_reviewer":
        raise SystemExit(f"当前账号角色是 {api.role}。请用 template_reviewer：超级管理员提交会跳过发布环节直接上架")
    todo = [i for i in batch["items"] if i["decision"] == "release" and ledger.event(key_of(i)) not in ("approved", "published")]
    failed, recovered = [], {}
    for item in todo:
        try:
            result = api.call("POST", promote_path(item), payload(item, dry_run=True))
            if result.get("status") != "dry_run":
                raise SystemExit("服务端没有按试跑处理，可能是旧版本。已停止，请先部署新版服务端")
        except ApiError as error:
            found = recover_approved(api, item)
            if found:
                recovered[key_of(item)] = found
            else:
                failed.append(f"{key_of(item)} {item['release']['name']}: {error}")
    if failed:
        print("试跑未通过，本批没有写入任何内容：\n  " + "\n  ".join(failed))
        return 1
    print(f"试跑通过 {len(todo)} 条")
    if args.dry_run:
        return 0
    for item in batch["items"]:
        key = key_of(item)
        if item["decision"] == "hold" and not ledger.event(key):
            ledger.add(key, "hold", reason=item["reason"], note=item["note"], batch=batch["batch"], pool=item["pool"]["name"])
    for item in todo:
        key = key_of(item)
        result = recovered.get(key) or api.call("POST", promote_path(item), payload(item))
        ledger.add(key, "approved", batch=batch["batch"], pool=item["pool"]["name"], name=item["release"]["name"],
                   id=result["promoted_id"], digest=result["digest_sha256"], commit=item["evidence"]["commit"])
        print(f"  已通过 {key} {item['release']['name']} → {result['promoted_id']}")
    print(f"通过 {len(todo)} 条，搁置 {sum(i['decision'] == 'hold' for i in batch['items'])} 条；尚未公开，下一步由发布员 publish")
    return 0


def public_mismatches(api: Api, item: dict, item_id: str) -> list[str]:
    release, is_oss = item["release"], item["source"] == "oss"
    query = urllib.parse.urlencode({"query": release["name"], "page_size": 100})
    path = "/v1/catalog/oss" if is_oss else "/v1/catalog/skills"
    row = next((r for r in api.call("GET", f"{path}?{query}")["items"] if str(r["id"]) == str(item_id)), None)
    if row is None:
        return ["公开目录里查不到"]
    expected = {"name": release["name"], ("desc" if is_oss else "description"): release["description"],
                "primary_category": release["primary_category"], "subcategory": release["subcategory"],
                "tags": ",".join(release["tags"]), "license": release["license"], "url": release["source_url"]}
    return [f"{field} 显示为 {row.get(field)!r}" for field, want in expected.items() if row.get(field) != want]


def cmd_publish(args) -> int:
    batch, ledger = load_batch(args), Ledger(args.work)
    api = Api("PUBLISHER")
    if api.role not in ("template_publisher", "super_admin"):
        raise SystemExit(f"当前账号角色是 {api.role}，发布须用 template_publisher")
    todo = [i for i in batch["items"] if ledger.event(key_of(i)) == "approved"]
    if args.key:
        todo = [i for i in todo if key_of(i) in args.key]
    problems = []
    for item in todo:
        key = key_of(item)
        approved = ledger.state[key]
        path = f"/v1/admin/official-catalog/{item['source']}/{urllib.parse.quote(approved['id'])}/publish"
        try:
            api.call("POST", path, {"action": "publish", "expected_version": "1.0.0", "expected_sha256": approved["digest"],
                                    "reason": f"审核批次 {batch['batch']}"})
        except ApiError as error:
            row = official_rows(api, item["source"]).get(item["release"]["source_url"].lower(), {})
            if (row.get("status") or row.get("lifecycle_state")) != "active":
                problems.append(f"{key} {approved['name']}: {error}")
                continue
        ledger.add(key, "published", **{k: approved[k] for k in ("batch", "pool", "name", "id", "digest")})
        wrong = public_mismatches(api, item, approved["id"])
        print(f"  已上架 {key} {approved['name']}" + (f"（{'；'.join(wrong)}）" if wrong else ""))
        if wrong:
            problems.append(f"{key} {approved['name']}: {'；'.join(wrong)}")
    print(f"上架 {len(todo) - sum('HTTP' in p for p in problems)} / {len(todo)} 条")
    if problems:
        print("需要处理：\n  " + "\n  ".join(problems))
    return 1 if problems else 0


def cmd_takedown(args) -> None:
    ledger = Ledger(args.work)
    event = ledger.event(args.key)
    if event not in ("approved", "published"):
        raise SystemExit(f"{args.key} 当前既不是已上架，也不是待发布")
    item = ledger.state[args.key]
    path = f"/v1/admin/official-catalog/{args.key.split(':')[0]}/{urllib.parse.quote(item['id'])}"
    if event == "published":
        Api("PUBLISHER").call("POST", f"{path}/publish", {"action": "delist", "reason": args.reason})
    else:
        Api("REVIEWER").call("POST", f"{path}/review", {"action": "reject", "reason": args.reason})
    ledger.add(args.key, "withdrawn", note=args.reason, **{k: item[k] for k in ("batch", "pool", "name", "id", "digest")})
    print(f"已{'下架' if event == 'published' else '撤回'} {args.key} {item['name']}")


def cmd_report(args) -> None:
    ledger = Ledger(args.work)
    states = collections.Counter(e["event"] for e in ledger.state.values())
    labels = {"published": "已上架", "approved": "已通过，待发布", "hold": "已搁置", "withdrawn": "已下架或撤回"}
    lines = [f"# 目录审核进度（{today()}）", "", "| 状态 | 数量 |", "|---|---:|"]
    lines += [f"| {labels[k]} | {states[k]} |" for k in labels]
    if (args.work / "index.json").exists():
        rows = load_index(args.work)["rows"]
        lines.append(f"| 未审核 | {sum(not ledger.event(key_of(r)) for r in rows)} |")
    reasons = collections.Counter(e["reason"] for e in ledger.state.values() if e["event"] == "hold")
    lines += ["", "| 搁置原因 | 数量 |", "|---|---:|"]
    lines += [f"| {HOLD_CODES[code][0]} | {count} |" for code, count in reasons.most_common()]
    text = "\n".join(lines) + "\n"
    (args.work / "report.md").write_text(text, encoding="utf-8")
    print(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", type=pathlib.Path, default=ROOT / ".catalog-review", help="索引、批次和决定的存放目录")
    sub = parser.add_subparsers(dest="command", required=True)
    index = sub.add_parser("index")
    index.add_argument("--recommendation", default="any", help="any 为全部已核验条目（默认）；也可只取一种结论")
    index.add_argument("--limit", type=int, default=0, help="只取前 N 条，用于演练")
    index.set_defaults(run=cmd_index)
    hold = sub.add_parser("hold")
    hold.add_argument("--dry-run", action="store_true")
    hold.set_defaults(run=cmd_hold)
    prepare = sub.add_parser("prepare")
    prepare.add_argument("batch")
    prepare.add_argument("--source", choices=("oss", "skill"), default="oss")
    prepare.add_argument("--kind", choices=("skill_md", "agent_plugin", "mcp_stdio", "mcp_http"))
    prepare.add_argument("--count", type=int, default=20)
    prepare.add_argument("--key", action="append", help="指定条目，如 oss:123；可重复，也可用来复审已搁置的条目")
    prepare.set_defaults(run=cmd_prepare)
    for name, run in (("check", cmd_check), ("submit", cmd_submit), ("publish", cmd_publish)):
        command = sub.add_parser(name)
        command.add_argument("batch")
        command.set_defaults(run=run)
        if name == "submit":
            command.add_argument("--dry-run", action="store_true")
        if name == "publish":
            command.add_argument("--key", action="append", help="只发布指定条目")
    takedown = sub.add_parser("takedown")
    takedown.add_argument("key")
    takedown.add_argument("--reason", required=True)
    takedown.set_defaults(run=cmd_takedown)
    sub.add_parser("report").set_defaults(run=cmd_report)
    args = parser.parse_args(argv)
    try:
        return args.run(args) or 0
    except ApiError as error:
        raise SystemExit(f"接口错误：{error}")


if __name__ == "__main__":
    sys.exit(main())
