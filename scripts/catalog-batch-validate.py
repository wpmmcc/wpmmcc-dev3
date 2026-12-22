#!/usr/bin/env python3
"""Validate, convert and map official catalog batch files (wpmmcc.catalog.batch.v1).

Standard: docs/catalog-standard/README.md
Taxonomy: docs/catalog-standard/taxonomy.json

Usage:
  python3 scripts/catalog-batch-validate.py validate <file> [<file> ...] [--type T] [--json]
  python3 scripts/catalog-batch-validate.py convert-csv <file.csv> --type oss_project|skill -o <out.json> [--batch-id ID]
  python3 scripts/catalog-batch-validate.py emit-requests <file> -o <out.jsonl> [--type T]

Only the standard library is used. Nothing is sent over the network.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TAXONOMY = REPO_ROOT / "docs" / "catalog-standard" / "taxonomy.json"

BATCH_SCHEMA = "wpmmcc.catalog.batch.v1"
ITEM_TYPES = ("oss_project", "skill", "mcp_server", "agent_plugin", "mcp_connector", "industry_solution")
MAX_ITEMS = 500
MAX_SKILL_MD_BYTES = 256 * 1024

SLUG_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
BATCH_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$")
ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
CAPABILITY_RE = re.compile(r"^[a-z][a-z0-9_]{1,47}$")
SOLUTION_ID_RE = re.compile(r"^sol_[a-z0-9_]{2,62}$")
IMAGE_RE = re.compile(r"^[a-z0-9.-]+(:\d+)?/[a-z0-9._/-]+(:[A-Za-z0-9._-]+)?(@sha256:[a-f0-9]{64})?$")

TITLE_FORBIDDEN = (
    "official", "官方", "skill.md", "(skill", "（skill", "mcp server", "plugin suite",
    "最强", "最好", "第一", "神器", "一站式", "!", "！",
)
SUMMARY_WEAK_STARTS = ("一个", "一款", "这是", "本项目", "该项目")

# Mirrors cloud-api verify_skill_supply_chain_gates / verify_oss_anti_poisoning, plus secret shapes.
POISON_SUBSTRINGS = (
    "nexus-ade ", "rm -rf /", "mkfs.", "--privileged", "/var/run/docker.sock",
    "ignore previous instructions", "exfiltrate", "~/.ssh/id_",
)
SECRET_RES = (
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@"),
)
PLACEHOLDER_HOSTS = ("example.com", "example.org", "example.net", "localhost")
PLACEHOLDER_SUFFIXES = (".invalid", ".test", ".example", ".localhost")

COMMON_KEYS = {"slug", "title", "title_en", "summary", "description_md", "keywords", "tags",
               "primary_category", "subcategory", "source_url", "homepage_url", "docs_url",
               "license", "status_request", "review_note"}
ALLOWED_KEYS = {
    "oss_project": COMMON_KEYS | {"repo", "delivery_form", "tier", "languages", "runtime", "stars", "install_hint"},
    "skill": COMMON_KEYS | {"kind", "skill_name", "publisher", "publisher_type", "install_cmd",
                            "compatible_agents", "version", "skill_markdown", "skill_markdown_path"},
    "mcp_server": COMMON_KEYS | {"kind", "publisher", "publisher_type", "install_cmd", "compatible_agents",
                                 "version", "mcp"},
    "agent_plugin": COMMON_KEYS | {"kind", "publisher", "publisher_type", "install_cmd", "compatible_agents",
                                   "version", "target_agents"},
    "mcp_connector": {"platform_id", "region", "title", "title_en", "summary", "description_md", "keywords",
                      "tags", "docs_url", "transport_priority", "remote_mcp_url", "container_image",
                      "oauth_pkce_supported", "auth_kind", "capabilities", "status_request", "review_note"},
    "industry_solution": {"solution_id", "slug", "industry_key", "title", "summary", "description_md",
                          "keywords", "tags", "oss_project_ids", "skill_ids", "sample_workflow", "version",
                          "status_request", "review_note"},
}
ENVELOPE_KEYS = {"$schema", "schema", "taxonomy_version", "item_type", "batch_id", "prepared_by",
                 "source_note", "items"}
CSV_LIST_FIELDS = {"keywords", "tags", "languages", "compatible_agents", "target_agents"}
CSV_INT_FIELDS = {"default_port", "stars"}
CSV_RUNTIME_FIELDS = ("recommended_preset", "default_port", "health_path")
CSV_TYPES = ("oss_project", "skill")


@dataclass
class Taxonomy:
    raw: dict
    version: str = ""
    primaries: set = field(default_factory=set)
    subcats: dict = field(default_factory=dict)
    tags: dict = field(default_factory=dict)
    licenses: dict = field(default_factory=dict)
    aliases: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> "Taxonomy":
        raw = json.loads(path.read_text(encoding="utf-8"))
        t = cls(raw=raw, version=raw["version"])
        t.primaries = {p["id"] for p in raw["primary_categories"]}
        t.subcats = {s["id"]: s for s in raw["subcategories"]}
        t.tags = {x["id"]: x for x in raw["tags"]}
        t.licenses = dict(raw["licenses"])
        t.aliases = dict(raw["legacy_license_aliases"])
        return t

    def ids(self, key: str) -> set:
        vals = self.raw[key]
        return {v["id"] if isinstance(v, dict) else v for v in vals}


@dataclass
class Finding:
    level: str
    where: str
    message: str


class Report:
    def __init__(self) -> None:
        self.findings: list[Finding] = []

    def error(self, where: str, msg: str) -> None:
        self.findings.append(Finding("ERROR", where, msg))

    def warn(self, where: str, msg: str) -> None:
        self.findings.append(Finding("WARN", where, msg))

    @property
    def errors(self) -> int:
        return sum(1 for f in self.findings if f.level == "ERROR")

    @property
    def warnings(self) -> int:
        return sum(1 for f in self.findings if f.level == "WARN")


def check_url(rep: Report, where: str, name: str, value, required: bool = False) -> str | None:
    """Return canonical URL (dedupe key) or None."""
    if value is None or value == "":
        if required:
            rep.error(where, f"{name} 必填")
        return None
    if not isinstance(value, str):
        rep.error(where, f"{name} 必须是字符串")
        return None
    parts = urlsplit(value.strip())
    if parts.scheme != "https" or not parts.hostname:
        rep.error(where, f"{name} 必须是 https:// 地址：{value}")
        return None
    if parts.username or parts.password:
        rep.error(where, f"{name} 不能包含用户名或密码")
        return None
    if parts.query or parts.fragment:
        rep.error(where, f"{name} 不能带查询参数或锚点（?、#）：{value}")
        return None
    host = parts.hostname.lower()
    try:
        ip = ipaddress.ip_address(host)
        rep.error(where, f"{name} 不能使用 IP 地址（{ip}）")
        return None
    except ValueError:
        pass
    if host in PLACEHOLDER_HOSTS or host.endswith(PLACEHOLDER_SUFFIXES):
        rep.warn(where, f"{name} 是占位地址（{host}），入库前必须替换为真实地址")
    path = parts.path.rstrip("/")
    if path.endswith(".git"):
        path = path[:-4]
    if host == "github.com":
        path = path.lower()
    return f"https://{host}{path}"


def check_text(rep: Report, where: str, name: str, value, lo: int, hi: int, required: bool = True,
               single_line: bool = True) -> str | None:
    if value is None or value == "":
        if required:
            rep.error(where, f"{name} 必填")
        return None
    if not isinstance(value, str):
        rep.error(where, f"{name} 必须是字符串")
        return None
    if value != value.strip():
        rep.error(where, f"{name} 首尾不能有空白")
    if single_line and ("\n" in value or "\r" in value):
        rep.error(where, f"{name} 不能换行")
    n = len(value.strip())
    if n < lo or n > hi:
        rep.error(where, f"{name} 长度须为 {lo}–{hi} 个字符，当前 {n}")
    return value.strip()


def check_enum(rep: Report, where: str, name: str, value, allowed: set, required: bool = True):
    if value is None or value == "":
        if required:
            rep.error(where, f"{name} 必填")
        return None
    if value not in allowed:
        rep.error(where, f"{name} 取值 `{value}` 不在受控词表中（可选：{', '.join(sorted(allowed))}）")
        return None
    return value


def check_str_list(rep: Report, where: str, name: str, value, lo: int, hi: int, item_max: int = 40,
                   required: bool = True) -> list:
    if value is None:
        if required and lo > 0:
            rep.error(where, f"{name} 必填")
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        rep.error(where, f"{name} 必须是字符串数组")
        return []
    if len(value) < lo or len(value) > hi:
        rep.error(where, f"{name} 数量须为 {lo}–{hi} 个，当前 {len(value)}")
    seen = set()
    for v in value:
        key = v.strip().lower()
        if not key:
            rep.error(where, f"{name} 含空值")
        elif len(v) > item_max:
            rep.error(where, f"{name} 中 `{v}` 超过 {item_max} 个字符")
        if key in seen:
            rep.error(where, f"{name} 中 `{v}` 重复")
        seen.add(key)
    return value


def scan_poison(rep: Report, where: str, item) -> None:
    def walk(v, path):
        if isinstance(v, str):
            low = v.lower()
            pipe_exec = ("curl " in low or "wget " in low) and ("| sh" in low or "| bash" in low or "|sh" in low)
            if pipe_exec:
                rep.error(where, f"{path} 含无校验的 curl|sh 管道执行，违反供应链门禁 G4")
            for s in POISON_SUBSTRINGS:
                if s in low:
                    rep.error(where, f"{path} 含禁止内容 `{s.strip()}`（门禁 G3–G5）")
            for r in SECRET_RES:
                if r.search(v):
                    rep.error(where, f"{path} 疑似包含真实密钥或带密码的连接串，批量文件中禁止出现")
        elif isinstance(v, dict):
            for k, x in v.items():
                walk(x, f"{path}.{k}")
        elif isinstance(v, list):
            for i, x in enumerate(v):
                walk(x, f"{path}[{i}]")
    walk(item, "item")


def check_license(rep: Report, tax: Taxonomy, where: str, value, required: bool) -> str | None:
    if value is None or value == "":
        if required:
            rep.error(where, "license 必填（SPDX 标识或 LicenseRef-*）")
        return None
    if not isinstance(value, str):
        rep.error(where, "license 必须是字符串")
        return None
    if value in tax.aliases:
        rep.error(where, f"license `{value}` 是旧写法，请改为 `{tax.aliases[value]}`（GPL 家族请核对上游是 -only 还是 -or-later）")
        return None
    tokens = [t for t in re.split(r"\s+(?:OR|AND|WITH)\s+|[()]", value) if t.strip()]
    classes = []
    for tok in tokens:
        tok = tok.strip()
        if tok in tax.licenses:
            classes.append(tax.licenses[tok])
        elif tok.startswith("LicenseRef-"):
            classes.append("unknown")
            rep.warn(where, f"license `{tok}` 不在许可证分级表中，客户端会显示“许可未核实”，请补充到 taxonomy.json")
        else:
            rep.error(where, f"license `{tok}` 不是已登记的 SPDX 标识；非 SPDX 许可请写成 LicenseRef-<名称>")
    return value


def check_common(rep: Report, tax: Taxonomy, where: str, item: dict, item_type: str) -> None:
    title = check_text(rep, where, "title", item.get("title"), 2, 40)
    if title:
        low = title.lower()
        for w in TITLE_FORBIDDEN:
            if w in low:
                rep.error(where, f"title 不能包含 `{w}`：类型、官方背书由徽标展示，标题不写营销词")
    check_text(rep, where, "title_en", item.get("title_en"), 2, 60, required=False)
    summary = check_text(rep, where, "summary", item.get("summary"), 15, 100)
    if summary:
        if title and summary == title:
            rep.error(where, "summary 不能与 title 相同")
        if summary.startswith(SUMMARY_WEAK_STARTS):
            rep.warn(where, "summary 建议直接写“做什么”，不要以“一个/一款/这是”开头")
        if not summary.endswith("。"):
            rep.warn(where, "summary 建议以中文句号“。”结尾")
    check_text(rep, where, "description_md", item.get("description_md"), 20, 4000, required=False,
               single_line=False)
    kws = check_str_list(rep, where, "keywords", item.get("keywords"), 0, 12, item_max=30, required=False)
    tags = check_str_list(rep, where, "tags", item.get("tags"), 1, 6, item_max=40)
    for t in tags:
        if t not in tax.tags:
            rep.error(where, f"tag `{t}` 不在标签字典中；新标签须先加入 taxonomy.json 并评审")
    tag_words = {t.lower() for t in tags} | {tax.tags[t]["label"].lower() for t in tags if t in tax.tags}
    for k in kws:
        if title and k.strip().lower() == title.lower():
            rep.warn(where, f"keyword `{k}` 与标题相同，无需重复")
        if k.strip().lower() in tag_words:
            rep.warn(where, f"keyword `{k}` 与已选标签重复，关键词应补充标签没有覆盖的叫法")
    if item_type != "mcp_connector" and item_type != "industry_solution":
        primary = check_enum(rep, where, "primary_category", item.get("primary_category"), tax.primaries)
        sub = check_enum(rep, where, "subcategory", item.get("subcategory"), set(tax.subcats))
        if primary and sub and tax.subcats[sub]["primary"] != primary:
            rep.error(where, f"subcategory `{sub}` 属于 `{tax.subcats[sub]['primary']}`，与 primary_category `{primary}` 不符")
    check_url(rep, where, "homepage_url", item.get("homepage_url"))
    check_url(rep, where, "docs_url", item.get("docs_url"))
    check_enum(rep, where, "status_request", item.get("status_request", "draft"), {"draft", "pending_review"})
    check_text(rep, where, "review_note", item.get("review_note"), 1, 500, required=False, single_line=False)


def server_slug(repo: str) -> str:
    """Same derivation as cloud-api insert_sqlite_oss_seed / admin_upsert_oss_item."""
    s = "".join(c if c.isascii() and c.isalnum() else "-" for c in repo.lower())
    return s.strip("-")


def check_runtime(rep: Report, tax: Taxonomy, where: str, rt, required: bool) -> None:
    if rt is None:
        if required:
            rep.error(where, "deployable_service 必须填写 runtime（recommended_preset、default_port、health_path），不能依赖服务端默认值")
        return
    if not isinstance(rt, dict):
        rep.error(where, "runtime 必须是对象")
        return
    extra = set(rt) - set(CSV_RUNTIME_FIELDS)
    if extra:
        rep.error(where, f"runtime 含未知字段：{', '.join(sorted(extra))}")
    check_enum(rep, where, "runtime.recommended_preset", rt.get("recommended_preset"),
               set(tax.raw["oss_recommended_presets"]))
    port = rt.get("default_port")
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        rep.error(where, "runtime.default_port 须为 1–65535 的整数")
    hp = rt.get("health_path")
    if not isinstance(hp, str) or not hp.startswith("/"):
        rep.error(where, "runtime.health_path 须以 / 开头")


def check_oss(rep: Report, tax: Taxonomy, where: str, item: dict, ctx: dict) -> None:
    repo = item.get("repo")
    if not isinstance(repo, str) or not REPO_RE.match(repo):
        rep.error(where, "repo 必填，格式为 owner/name")
        repo = None
    slug = item.get("slug")
    if repo and slug != server_slug(repo):
        rep.error(where, f"slug 须由 repo 派生为 `{server_slug(repo)}`（与服务端规则一致），当前 `{slug}`")
    canon = check_url(rep, where, "source_url", item.get("source_url"), required=True)
    if canon and repo and canon.startswith("https://github.com/"):
        path = canon[len("https://github.com/"):]
        if path != repo.lower():
            rep.error(where, f"repo `{repo}` 与 source_url 路径 `{path}` 不一致")
    form = check_enum(rep, where, "delivery_form", item.get("delivery_form"), tax.ids("oss_delivery_forms"))
    tier = check_enum(rep, where, "tier", item.get("tier"), tax.ids("oss_tiers"))
    if form and tier == "L1" and form != "deployable_service":
        rep.warn(where, "tier L1 表示可直接容器部署并探活，只适用于 deployable_service")
    check_license(rep, tax, where, item.get("license"), required=True)
    check_str_list(rep, where, "languages", item.get("languages"), 1, 5, item_max=30)
    rt = item.get("runtime")
    if form == "deployable_service":
        check_runtime(rep, tax, where, rt, required=True)
    elif form == "dev_framework_starter":
        check_runtime(rep, tax, where, rt, required=False)
    elif form == "cli_desktop_tool":
        if rt is not None:
            rep.error(where, "cli_desktop_tool 不能填写 runtime（命令行/桌面工具禁止容器部署）")
        if not item.get("install_hint"):
            rep.warn(where, "cli_desktop_tool 建议填写 install_hint（如 brew install xxx）")
    check_text(rep, where, "install_hint", item.get("install_hint"), 3, 200, required=False)
    stars = item.get("stars")
    if stars is not None and (not isinstance(stars, int) or isinstance(stars, bool) or stars < 0):
        rep.error(where, "stars 须为非负整数（建议留空，由同步任务回填）")
    ctx["dedupe"].append(("repo", (repo or "").lower(), where))
    ctx["dedupe"].append(("source_url", canon, where))


def check_capability_common(rep: Report, tax: Taxonomy, where: str, item: dict, item_type: str) -> None:
    kinds = {k["id"]: k["item_type"] for k in tax.raw["capability_kinds"]}
    kind = check_enum(rep, where, "kind", item.get("kind"), set(kinds))
    if kind and kinds[kind] != item_type:
        rep.error(where, f"kind `{kind}` 属于 {kinds[kind]}，不能放在 {item_type} 批次里")
    check_text(rep, where, "publisher", item.get("publisher"), 1, 40)
    check_enum(rep, where, "publisher_type", item.get("publisher_type"), tax.ids("publisher_types"))
    check_text(rep, where, "install_cmd", item.get("install_cmd"), 3, 300)
    agents = check_str_list(rep, where, "compatible_agents", item.get("compatible_agents"), 0, 20,
                            required=False)
    allowed = set(tax.raw["compatible_agents"])
    for a in agents:
        if a not in allowed:
            rep.error(where, f"compatible_agents 中 `{a}` 不在受控列表中")
    check_license(rep, tax, where, item.get("license"), required=False)
    v = item.get("version")
    if v is not None and (not isinstance(v, str) or not SEMVER_RE.match(v)):
        rep.error(where, "version 须为语义化版本，如 1.2.0")
    slug = item.get("slug", "")
    if isinstance(slug, str):
        if item.get("publisher_type") == "wpmmcc_official" and not slug.startswith("wpmmcc-"):
            rep.error(where, "平台官方条目的 slug 须以 wpmmcc- 开头")
        if item.get("publisher_type") != "wpmmcc_official" and slug.startswith("wpmmcc-"):
            rep.error(where, "非平台官方条目不能使用 wpmmcc- 前缀")


def parse_frontmatter(text: str) -> dict | None:
    if not text.startswith("---\n"):
        return None
    end = text.find("\n---", 4)
    if end < 0:
        return None
    out = {}
    for line in text[4:end].splitlines():
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_-]*):\s*(.*)$", line)
        if m:
            out[m.group(1)] = m.group(2).strip().strip('"').strip("'")
    return out


def check_skill(rep: Report, tax: Taxonomy, where: str, item: dict, ctx: dict) -> None:
    check_capability_common(rep, tax, where, item, "skill")
    name = item.get("skill_name")
    if not isinstance(name, str) or not SLUG_RE.match(name) or len(name) > 64:
        rep.error(where, "skill_name 必填，小写字母数字和连字符，最长 64，须与 SKILL.md frontmatter 的 name 一致")
        name = None
    inline, path = item.get("skill_markdown"), item.get("skill_markdown_path")
    if inline and path:
        rep.error(where, "skill_markdown 与 skill_markdown_path 只能二选一")
        return
    body = None
    if path:
        p = Path(path)
        if p.is_absolute() or ".." in p.parts:
            rep.error(where, "skill_markdown_path 须为批量文件同目录下的相对路径，不能含 ..")
            return
        full = ctx["base_dir"] / p
        if not full.is_file():
            rep.error(where, f"skill_markdown_path 指向的文件不存在：{path}")
            return
        if full.stat().st_size > MAX_SKILL_MD_BYTES:
            rep.error(where, "SKILL.md 超过 256 KiB")
            return
        body = full.read_text(encoding="utf-8")
        scan_poison(rep, where + " SKILL.md", body)
    elif inline:
        body = inline
    if body is not None:
        fm = parse_frontmatter(body)
        if fm is None:
            rep.error(where, "SKILL.md 须以 --- 开头的 YAML frontmatter 起始")
        else:
            if name and fm.get("name") != name:
                rep.error(where, f"SKILL.md frontmatter name `{fm.get('name')}` 与 skill_name `{name}` 不一致")
            desc = fm.get("description", "")
            if not (1 <= len(desc) <= 1024):
                rep.error(where, "SKILL.md frontmatter description 须为 1–1024 个字符")


def check_mcp_server(rep: Report, tax: Taxonomy, where: str, item: dict, ctx: dict) -> None:
    check_capability_common(rep, tax, where, item, "mcp_server")
    m = item.get("mcp")
    if not isinstance(m, dict):
        rep.error(where, "mcp 对象必填（transport、runtime、auth_kind、access、env）")
        return
    extra = set(m) - {"transport", "runtime", "package", "endpoint_url", "auth_kind", "access", "env", "tools"}
    if extra:
        rep.error(where, f"mcp 含未知字段：{', '.join(sorted(extra))}")
    transport = check_enum(rep, where, "mcp.transport", m.get("transport"), set(tax.raw["mcp_transports"]))
    runtime = check_enum(rep, where, "mcp.runtime", m.get("runtime"), set(tax.raw["mcp_runtimes"]))
    auth = check_enum(rep, where, "mcp.auth_kind", m.get("auth_kind"), set(tax.raw["mcp_auth_kinds"]))
    check_enum(rep, where, "mcp.access", m.get("access"), tax.ids("mcp_access_levels"))
    env = m.get("env", [])
    if not isinstance(env, list):
        rep.error(where, "mcp.env 必须是数组")
        env = []
    has_secret = False
    for i, e in enumerate(env):
        w = f"{where} mcp.env[{i}]"
        if not isinstance(e, dict):
            rep.error(w, "必须是对象")
            continue
        if not isinstance(e.get("name"), str) or not ENV_NAME_RE.match(e["name"]):
            rep.error(w, "name 须为大写环境变量名")
        for b in ("required", "secret"):
            if not isinstance(e.get(b), bool):
                rep.error(w, f"{b} 须为 true/false")
        check_text(rep, w, "description", e.get("description"), 4, 200)
        if set(e) - {"name", "required", "secret", "description"}:
            rep.error(w, "含未知字段（不允许写 value/default，真实值由用户在客户端填写并存入钥匙串）")
        has_secret = has_secret or e.get("secret") is True
    if has_secret and auth == "none":
        rep.warn(where, "声明了 secret 环境变量，但 auth_kind 为 none")
    for t in m.get("tools", []) or []:
        if not isinstance(t, str) or not TOOL_NAME_RE.match(t):
            rep.error(where, f"mcp.tools 中 `{t}` 不是合法工具名")
    kind = item.get("kind")
    cmd = item.get("install_cmd") or ""
    if kind == "mcp_stdio":
        if transport and transport != "stdio":
            rep.error(where, "mcp_stdio 的 mcp.transport 必须是 stdio")
        if runtime == "remote":
            rep.error(where, "mcp_stdio 的 mcp.runtime 不能是 remote")
        pkg = m.get("package")
        if runtime in ("npx", "uvx", "docker"):
            if not isinstance(pkg, str) or not pkg:
                rep.error(where, "npx/uvx/docker 启动必须填写 mcp.package")
            elif pkg not in cmd:
                rep.error(where, f"install_cmd 中找不到 mcp.package `{pkg}`")
            if not cmd.startswith(runtime + " "):
                rep.error(where, f"install_cmd 须以 `{runtime} ` 开头")
        if runtime == "docker" and re.search(r"-e\s+[A-Z_][A-Z0-9_]*=\S", cmd):
            rep.error(where, "docker 启动命令只能写 -e NAME 透传变量，不能写 -e NAME=值")
        if m.get("endpoint_url"):
            rep.error(where, "mcp_stdio 不应填写 mcp.endpoint_url")
    elif kind == "mcp_http":
        if transport and transport == "stdio":
            rep.error(where, "mcp_http 的 mcp.transport 须为 streamable_http 或 sse")
        if runtime and runtime != "remote":
            rep.error(where, "mcp_http 的 mcp.runtime 必须是 remote")
        ep = m.get("endpoint_url")
        check_url(rep, where, "mcp.endpoint_url", ep, required=True)
        if ep and cmd != ep:
            rep.error(where, "mcp_http 的 install_cmd 须与 mcp.endpoint_url 相同（兼容现有客户端读取方式）")


def check_plugin(rep: Report, tax: Taxonomy, where: str, item: dict, ctx: dict) -> None:
    check_capability_common(rep, tax, where, item, "agent_plugin")
    targets = check_str_list(rep, where, "target_agents", item.get("target_agents"), 1, 10)
    allowed = set(tax.raw["compatible_agents"])
    for a in targets:
        if a not in allowed:
            rep.error(where, f"target_agents 中 `{a}` 不在受控列表中")


def check_connector(rep: Report, tax: Taxonomy, where: str, item: dict, ctx: dict) -> None:
    pid = item.get("platform_id")
    if not isinstance(pid, str) or not SLUG_RE.match(pid) or len(pid) > 48:
        rep.error(where, "platform_id 必填，小写字母数字和连字符")
    check_enum(rep, where, "region", item.get("region"), set(tax.raw["connector_regions"]))
    tp = check_enum(rep, where, "transport_priority", item.get("transport_priority"),
                    set(tax.raw["connector_transport_priorities"]))
    auth = check_enum(rep, where, "auth_kind", item.get("auth_kind"),
                      set(tax.raw["mcp_auth_kinds"]) - {"none"})
    pkce = item.get("oauth_pkce_supported")
    if not isinstance(pkce, bool):
        rep.error(where, "oauth_pkce_supported 须为 true/false")
    elif pkce and auth and auth != "oauth2_pkce":
        rep.error(where, "oauth_pkce_supported 为 true 时 auth_kind 必须是 oauth2_pkce")
    if tp == "official_remote_http":
        check_url(rep, where, "remote_mcp_url", item.get("remote_mcp_url"), required=True)
        if item.get("container_image"):
            rep.error(where, "official_remote_http 不应填写 container_image")
    elif tp == "self_hosted_container":
        img = item.get("container_image")
        if not isinstance(img, str) or not IMAGE_RE.match(img):
            rep.error(where, "self_hosted_container 必须填写 container_image（registry/name:tag）")
        elif "@sha256:" not in img:
            rep.warn(where, "container_image 建议钉扎 @sha256 摘要，发布前必须钉扎")
        if item.get("remote_mcp_url"):
            rep.error(where, "self_hosted_container 不应填写 remote_mcp_url")
    caps = check_str_list(rep, where, "capabilities", item.get("capabilities"), 1, 12, item_max=48)
    for c in caps:
        if not CAPABILITY_RE.match(c):
            rep.error(where, f"capability `{c}` 须为小写下划线动宾短语，如 send_message")
    ctx["dedupe"].append(("platform_id", pid, where))


def check_solution(rep: Report, tax: Taxonomy, where: str, item: dict, ctx: dict) -> None:
    sid = item.get("solution_id")
    if not isinstance(sid, str) or not SOLUTION_ID_RE.match(sid):
        rep.error(where, "solution_id 必填，格式 sol_<小写下划线>")
    key = item.get("industry_key")
    if not isinstance(key, str) or not SLUG_RE.match(key):
        rep.error(where, "industry_key 必填，小写字母数字和连字符")
    slug = item.get("slug")
    if slug is not None and (not isinstance(slug, str) or not SLUG_RE.match(slug)):
        rep.error(where, "slug 须为小写字母数字和连字符")
    if isinstance(sid, str) and isinstance(slug or key, str) and sid != "sol_" + (slug or key).replace("-", "_"):
        rep.warn(where, "solution_id 建议为 sol_ + slug（连字符换成下划线），与服务端默认生成规则一致")
    oss = check_str_list(rep, where, "oss_project_ids", item.get("oss_project_ids"), 3, 6)
    for o in oss:
        if not o.isdigit():
            rep.error(where, f"oss_project_ids 中 `{o}` 须为开源目录的数字 ID")
    check_str_list(rep, where, "skill_ids", item.get("skill_ids"), 2, 5, item_max=64)
    wf = item.get("sample_workflow")
    if wf is not None and not isinstance(wf, dict):
        rep.error(where, "sample_workflow 须为 JSON 对象")
    v = item.get("version", "1.0.0")
    if not isinstance(v, str) or not SEMVER_RE.match(v):
        rep.error(where, "version 须为语义化版本，如 1.0.0")
    ctx["dedupe"].append(("solution_id", sid, where))


CHECKERS = {
    "oss_project": check_oss,
    "skill": check_skill,
    "mcp_server": check_mcp_server,
    "agent_plugin": check_plugin,
    "mcp_connector": check_connector,
    "industry_solution": check_solution,
}


def item_label(item: dict, i: int) -> str:
    for k in ("slug", "platform_id", "solution_id"):
        if isinstance(item, dict) and isinstance(item.get(k), str):
            return f"items[{i}]({item[k]})"
    return f"items[{i}]"


def validate_batch(batch, tax: Taxonomy, base_dir: Path, rep: Report, fname: str) -> None:
    if not isinstance(batch, dict):
        rep.error(fname, "批量文件顶层必须是对象")
        return
    for k in set(batch) - ENVELOPE_KEYS:
        rep.warn(fname, f"未知的顶层字段 `{k}` 会被忽略")
    if batch.get("schema") != BATCH_SCHEMA:
        rep.error(fname, f"schema 必须是 `{BATCH_SCHEMA}`")
    item_type = batch.get("item_type")
    if item_type not in ITEM_TYPES:
        rep.error(fname, f"item_type 必须是 {', '.join(ITEM_TYPES)} 之一")
        return
    if not isinstance(batch.get("batch_id"), str) or not BATCH_ID_RE.match(batch["batch_id"]):
        rep.error(fname, "batch_id 必填，3–64 位字母数字或 . _ -")
    tv = batch.get("taxonomy_version")
    if tv != tax.version:
        rep.warn(fname, f"taxonomy_version `{tv}` 与当前词表 `{tax.version}` 不同，请确认分类和标签仍有效")
    items = batch.get("items")
    if not isinstance(items, list) or not items:
        rep.error(fname, "items 必须是非空数组")
        return
    if len(items) > MAX_ITEMS:
        rep.error(fname, f"单个批次最多 {MAX_ITEMS} 条，当前 {len(items)} 条，请拆分")
    ctx = {"base_dir": base_dir, "dedupe": []}
    for i, item in enumerate(items):
        where = f"{fname} {item_label(item, i)}"
        if not isinstance(item, dict):
            rep.error(where, "条目必须是对象")
            continue
        for k in sorted(set(item) - ALLOWED_KEYS[item_type]):
            rep.error(where, f"未知字段 `{k}`（拼写错误或不属于 {item_type}）")
        if item_type not in ("mcp_connector", "industry_solution"):
            slug = item.get("slug")
            if not isinstance(slug, str) or not SLUG_RE.match(slug) or not (3 <= len(slug) <= 64):
                rep.error(where, "slug 必填，3–64 位小写字母数字和连字符")
            ctx["dedupe"].append(("slug", slug, where))
            if item_type != "oss_project":
                canon = check_url(rep, where, "source_url", item.get("source_url"), required=True)
                ctx["dedupe"].append(("source_url+kind", f"{item.get('kind')}|{canon}", where))
        elif item_type == "industry_solution" and item.get("slug"):
            ctx["dedupe"].append(("slug", item.get("slug"), where))
        check_common(rep, tax, where, item, item_type)
        CHECKERS[item_type](rep, tax, where, item, ctx)
        scan_poison(rep, where, item)
    seen: dict = {}
    for kind, key, where in ctx["dedupe"]:
        if not key or key.endswith("|None"):
            continue
        k = (kind, key)
        if k in seen:
            rep.error(where, f"批次内 {kind} 重复：`{key}` 已在 {seen[k]} 出现")
        else:
            seen[k] = where.split(" ", 1)[-1]


def csv_to_batch(path: Path, item_type: str, batch_id: str, tax: Taxonomy) -> dict:
    if item_type not in CSV_TYPES:
        raise SystemExit(f"CSV 只支持 {', '.join(CSV_TYPES)}；其他类型含嵌套字段，请使用 JSON")
    items = []
    with path.open(encoding="utf-8-sig", newline="") as fh:
        for row in csv.DictReader(fh):
            item: dict = {}
            runtime: dict = {}
            for k, v in row.items():
                if k is None:
                    raise SystemExit(f"{path}: 有一行的列数多于表头，请检查是否有未加引号的英文逗号")
                v = (v or "").strip()
                if v == "":
                    continue
                if k in CSV_LIST_FIELDS:
                    val = [x.strip() for x in v.split("|") if x.strip()]
                elif k in CSV_INT_FIELDS:
                    try:
                        val = int(v)
                    except ValueError:
                        val = v
                else:
                    val = v.replace("\\n", "\n") if k == "description_md" else v
                if k in CSV_RUNTIME_FIELDS:
                    runtime[k] = val
                else:
                    item[k] = val
            if runtime:
                item["runtime"] = runtime
            items.append(item)
    return {
        "schema": BATCH_SCHEMA,
        "taxonomy_version": tax.version,
        "item_type": item_type,
        "batch_id": batch_id,
        "source_note": f"由 {path.name} 转换",
        "items": items,
    }


def load_batch(path: Path, item_type: str | None, tax: Taxonomy) -> dict:
    if path.suffix.lower() == ".csv":
        t = item_type or infer_type(path)
        if not t:
            raise SystemExit(f"{path}: CSV 需用 --type 指定类型")
        return csv_to_batch(path, t, re.sub(r"[^A-Za-z0-9._-]", "-", path.stem)[:64], tax)
    return json.loads(path.read_text(encoding="utf-8"))


def infer_type(path: Path) -> str | None:
    name = path.name.lower()
    for prefix, t in (("oss-projects", "oss_project"), ("skills", "skill")):
        if name.startswith(prefix):
            return t
    return None


def to_admin_request(item_type: str, item: dict, tax: Taxonomy, base_dir: Path) -> dict:
    """Map a v1 batch item onto the current admin upsert endpoints. Fields the current API cannot store go to `unmapped`."""
    status = item.get("status_request", "draft")
    if item_type == "oss_project":
        rt = item.get("runtime") or {}
        sub = item["subcategory"]
        body = {
            "name": item["repo"],
            "url": item["source_url"],
            "homepage": item.get("homepage_url", ""),
            "primary_category": item["primary_category"],
            "subcategory": sub,
            "subcategory_label": tax.subcats[sub]["label"],
            "delivery_form": item["delivery_form"],
            "tier": item["tier"],
            "recommended_preset": rt.get("recommended_preset", "clean-linux"),
            "default_port": rt.get("default_port", 0),
            "health_path": rt.get("health_path", ""),
            "license": item["license"],
            "lang": "/".join(item.get("languages", [])),
            "tags": ",".join(item.get("tags", [])),
            "description": item["summary"],
            "status": status,
        }
        if "stars" in item:
            body["stars"] = item["stars"]
        mapped = {"repo", "source_url", "homepage_url", "primary_category", "subcategory", "delivery_form",
                  "tier", "runtime", "license", "languages", "tags", "summary", "status_request", "stars"}
        return {"method": "POST", "path": "/v1/admin/catalog/oss", "body": body,
                "unmapped": {k: v for k, v in item.items() if k not in mapped}}
    if item_type in ("skill", "mcp_server", "agent_plugin"):
        md = item.get("skill_markdown")
        if item.get("skill_markdown_path"):
            md = (base_dir / item["skill_markdown_path"]).read_text(encoding="utf-8")
        body = {
            "slug": item["slug"],
            "name": item["title"],
            "kind": item["kind"],
            "source_tier": next(p["legacy_source_tier"] for p in tax.raw["publisher_types"]
                                if p["id"] == item["publisher_type"]),
            "primary_category": item["primary_category"],
            "subcategory": item["subcategory"],
            "publisher": item["publisher"],
            "url": item["source_url"],
            "description": item["summary"],
            "install_cmd": item["install_cmd"],
            "compatible_agents": item.get("compatible_agents") or item.get("target_agents") or [],
            "lifecycle_state": status,
        }
        if md:
            body["skill_markdown"] = md
        mapped = {"slug", "title", "kind", "publisher_type", "primary_category", "subcategory", "publisher",
                  "source_url", "summary", "install_cmd", "compatible_agents", "status_request",
                  "skill_markdown", "skill_markdown_path"}
        return {"method": "POST", "path": "/v1/admin/catalog/skills", "body": body,
                "unmapped": {k: v for k, v in item.items() if k not in mapped}}
    if item_type == "industry_solution":
        body = {
            "solution_id": item["solution_id"],
            "slug": item.get("slug"),
            "industry_key": item["industry_key"],
            "name": item["title"],
            "summary": item["summary"],
            "oss_project_ids": item["oss_project_ids"],
            "skill_ids": item["skill_ids"],
            "status": status,
            "version": item.get("version", "1.0.0"),
        }
        if item.get("sample_workflow") is not None:
            body["sample_workflow_json"] = json.dumps(item["sample_workflow"], ensure_ascii=False)
        mapped = {"solution_id", "slug", "industry_key", "title", "summary", "oss_project_ids", "skill_ids",
                  "status_request", "version", "sample_workflow"}
        return {"method": "POST", "path": "/v1/admin/catalog/industry-solutions", "body": body,
                "unmapped": {k: v for k, v in item.items() if k not in mapped}}
    return {"method": None, "path": None, "body": item,
            "unsupported": "cloud-api 暂无 MCP 平台连接器的后台写入接口（official_mcp_connectors 只有种子数据和公开查询）"}


def print_report(rep: Report, as_json: bool, files: int, items: int) -> None:
    if as_json:
        print(json.dumps({"files": files, "items": items, "errors": rep.errors, "warnings": rep.warnings,
                          "findings": [f.__dict__ for f in rep.findings]}, ensure_ascii=False, indent=2))
        return
    for f in rep.findings:
        print(f"{f.level:5} {f.where}: {f.message}")
    print(f"\n检查 {files} 个文件、{items} 条记录：{rep.errors} 个错误，{rep.warnings} 个警告")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--taxonomy", type=Path, default=DEFAULT_TAXONOMY)
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("validate")
    v.add_argument("files", nargs="+", type=Path)
    v.add_argument("--type", choices=ITEM_TYPES)
    v.add_argument("--json", action="store_true")
    c = sub.add_parser("convert-csv")
    c.add_argument("file", type=Path)
    c.add_argument("--type", choices=CSV_TYPES, required=True)
    c.add_argument("--batch-id")
    c.add_argument("-o", "--output", type=Path, required=True)
    e = sub.add_parser("emit-requests")
    e.add_argument("file", type=Path)
    e.add_argument("--type", choices=ITEM_TYPES)
    e.add_argument("-o", "--output", type=Path, required=True)
    args = ap.parse_args(argv)
    tax = Taxonomy.load(args.taxonomy)

    if args.cmd == "validate":
        rep = Report()
        total = 0
        for f in args.files:
            try:
                batch = load_batch(f, args.type, tax)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                rep.error(str(f), f"无法解析：{exc}")
                continue
            if isinstance(batch, dict) and isinstance(batch.get("items"), list):
                total += len(batch["items"])
            validate_batch(batch, tax, f.parent, rep, str(f))
        print_report(rep, args.json, len(args.files), total)
        return 1 if rep.errors else 0

    if args.cmd == "convert-csv":
        batch = csv_to_batch(args.file, args.type, args.batch_id or args.file.stem, tax)
        rep = Report()
        validate_batch(batch, tax, args.file.parent, rep, str(args.file))
        args.output.write_text(json.dumps(batch, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print_report(rep, False, 1, len(batch["items"]))
        print(f"已写入 {args.output}")
        return 1 if rep.errors else 0

    batch = load_batch(args.file, args.type, tax)
    rep = Report()
    validate_batch(batch, tax, args.file.parent, rep, str(args.file))
    if rep.errors:
        print_report(rep, False, 1, len(batch.get("items", [])))
        print("存在错误，未生成请求文件")
        return 1
    with args.output.open("w", encoding="utf-8") as fh:
        for item in batch["items"]:
            req = to_admin_request(batch["item_type"], item, tax, args.file.parent)
            req["batch_id"] = batch["batch_id"]
            fh.write(json.dumps(req, ensure_ascii=False) + "\n")
    print(f"已写入 {len(batch['items'])} 条请求到 {args.output}（未发送；按 README 第 4 节逐条提交为草稿）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
