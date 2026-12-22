//! Prepares the public content of a review-pool item before it enters the official catalog.
//!
//! SQLite and PostgreSQL share this step, so both stores accept, default and reject the same input.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use serde::Deserialize;

use super::review::canonical_url;
use crate::{CloudError, storage::sha256_hex};

/// Copy of `docs/catalog-standard/taxonomy.json`: server images are built without `docs/`.
const TAXONOMY_JSON: &str = include_str!("../../catalog-data/taxonomy.json");

const MAX_SKILL_MARKDOWN_BYTES: usize = 256 * 1024;

#[derive(Deserialize)]
struct Term {
    id: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    primary: String,
}

#[derive(Deserialize)]
struct Taxonomy {
    subcategories: Vec<Term>,
    oss_tiers: Vec<Term>,
    oss_recommended_presets: Vec<String>,
    compatible_agents: Vec<String>,
    licenses: BTreeMap<String, String>,
    tags: Vec<Term>,
}

static TAXONOMY: LazyLock<Taxonomy> =
    LazyLock::new(|| serde_json::from_str(TAXONOMY_JSON).expect("bundled taxonomy.json is valid"));

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AdminPromoteReviewPoolReq {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub primary_category: Option<String>,
    #[serde(default)]
    pub subcategory: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub license: Option<String>,
    /// Must stay in the reviewed repository, or the repository it moved to.
    #[serde(default)]
    pub source_url: Option<String>,
    #[serde(default)]
    pub delivery_form: Option<String>,
    #[serde(default)]
    pub homepage: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub recommended_preset: Option<String>,
    #[serde(default)]
    pub default_port: Option<i64>,
    #[serde(default)]
    pub health_path: Option<String>,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub source_tier: Option<String>,
    #[serde(default)]
    pub install_cmd: Option<String>,
    #[serde(default)]
    pub skill_markdown: Option<String>,
    #[serde(default)]
    pub compatible_agents: Option<Vec<String>>,
    /// Kept in the audit log only.
    #[serde(default)]
    pub review_note: Option<String>,
    /// Reject the request when any field would fall back to a placeholder.
    #[serde(default)]
    pub require_complete: bool,
    /// Run every check without writing anything.
    #[serde(default)]
    pub dry_run: bool,
}

pub(crate) struct PoolRow<'a> {
    pub source: &'a str,
    pub ordinal: i64,
    pub name: &'a str,
    pub kind: &'a str,
    pub slug: &'a str,
    pub url: &'a str,
    pub upstream_repo: &'a str,
}

#[derive(Debug)]
pub(crate) struct ReleaseContent {
    pub name: String,
    pub description: String,
    pub url: String,
    pub primary: String,
    pub subcategory: String,
    pub category_label: &'static str,
    pub subcategory_label: String,
    pub tags: String,
    pub license: String,
    pub review_note: String,
    pub defaulted_fields: Vec<&'static str>,
    pub detail: ReleaseDetail,
}

#[derive(Debug)]
pub(crate) enum ReleaseDetail {
    Oss {
        slug_base: String,
        delivery_form: String,
        homepage: String,
        lang: String,
        tier: String,
        preset: String,
        port: i64,
        health_path: String,
    },
    Skill {
        id: String,
        slug: String,
        kind: String,
        publisher: String,
        source_tier: String,
        install_cmd: String,
        markdown: String,
        agents_json: String,
        content_sha256: String,
    },
}

impl ReleaseContent {
    pub fn digest(&self) -> String {
        match &self.detail {
            ReleaseDetail::Oss { delivery_form, .. } => super::compute_oss_digest_sha256(
                &self.name,
                &self.url,
                &self.primary,
                delivery_form,
                &self.description,
            ),
            ReleaseDetail::Skill { content_sha256, .. } => content_sha256.clone(),
        }
    }

    pub fn dry_run_response(&self, source: &str) -> serde_json::Value {
        serde_json::json!({
            "ok": true,
            "dry_run": true,
            "source": source,
            "status": "dry_run",
            "digest_sha256": self.digest(),
            "defaulted_fields": self.defaulted_fields,
        })
    }
}

fn bad(msg: impl Into<String>) -> CloudError {
    CloudError::BadRequest(msg.into())
}

fn text(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

pub(crate) fn validate_tags(tags: &[String]) -> Result<String, CloudError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for tag in tags.iter().map(|t| t.trim()) {
        if !TAXONOMY.tags.iter().any(|t| t.id == tag) {
            return Err(bad(format!("标签 `{tag}` 不在标签字典中")));
        }
        if !seen.insert(tag) {
            return Err(bad(format!("标签 `{tag}` 重复")));
        }
        out.push(tag);
    }
    if out.len() > 6 {
        return Err(bad("标签最多 6 个"));
    }
    Ok(out.join(","))
}

/// Accepts one registered identifier or a flat `AND` / `OR` expression of them.
pub(crate) fn validate_license(license: &str) -> Result<(), CloudError> {
    let words: Vec<&str> = license.split_whitespace().collect();
    let known = |id: &&str| TAXONOMY.licenses.contains_key(*id);
    let valid = words.len() % 2 == 1
        && words.iter().step_by(2).all(known)
        && words.iter().skip(1).step_by(2).all(|op| matches!(*op, "AND" | "OR"));
    if valid {
        Ok(())
    } else {
        Err(bad(format!(
            "许可证 `{license}` 不是词表登记的 SPDX 标识；GPL 系列须写明 -only 或 -or-later"
        )))
    }
}

/// `host/owner/repo` for GitHub, host alone elsewhere.
fn repository_key(url: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(url).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    if host != "github.com" {
        return Some(host);
    }
    let mut parts = parsed.path_segments()?.filter(|s| !s.is_empty());
    let (owner, repo) = (parts.next()?, parts.next()?);
    Some(format!("{host}/{owner}/{}", repo.trim_end_matches(".git")).to_ascii_lowercase())
}

fn release_url(row: &PoolRow<'_>, requested: Option<&str>) -> Result<String, CloudError> {
    let Some(raw) = requested else {
        return Ok(row.url.to_string());
    };
    if canonical_url(raw).is_none() || raw.contains('#') {
        return Err(bad("source_url 须为不带账号、查询参数和锚点的 https:// 地址"));
    }
    let moved_to = format!("https://github.com/{}", row.upstream_repo);
    let wanted = repository_key(raw);
    let same_repository = wanted.is_some()
        && (wanted == repository_key(row.url)
            || (!row.upstream_repo.is_empty() && wanted == repository_key(&moved_to)));
    if !same_repository {
        return Err(bad("source_url 与被审核的上游仓库不一致，不能借审核换成另一个来源"));
    }
    Ok(raw.trim_end_matches('/').trim_end_matches(".git").to_string())
}

fn slug_base(row: &PoolRow<'_>) -> String {
    if !row.slug.trim().is_empty() {
        return row.slug.to_string();
    }
    row.name
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

fn single_line(field: &str, value: &str, min: usize, max: usize) -> Result<(), CloudError> {
    let len = value.chars().count();
    if value.chars().any(char::is_control) || !(min..=max).contains(&len) {
        return Err(bad(format!("{field} 须为单行文字，{min}–{max} 字（当前 {len} 字）")));
    }
    Ok(())
}

pub(crate) fn prepare(
    row: &PoolRow<'_>,
    req: &AdminPromoteReviewPoolReq,
) -> Result<ReleaseContent, CloudError> {
    let is_oss = row.source == "oss";
    let mut defaulted: Vec<&'static str> = Vec::new();

    let primary = text(&req.primary_category).unwrap_or_else(|| {
        defaulted.push("primary_category");
        "ai-agents"
    });
    if !super::VALID_PRIMARY_CATEGORIES.iter().any(|(id, _)| *id == primary) {
        return Err(bad(format!("不支持的一级分类 `{primary}`")));
    }
    let category_label = super::primary_category_label(primary);
    let (subcategory, subcategory_label) = match text(&req.subcategory) {
        // compat: since 2026-12-23, remove once no caller sends the pre-taxonomy placeholder.
        None | Some("general") => {
            defaulted.push("subcategory");
            ("general".to_string(), category_label.to_string())
        }
        Some(sub) => {
            let term = TAXONOMY
                .subcategories
                .iter()
                .find(|t| t.id == sub && t.primary == primary)
                .ok_or_else(|| bad(format!("子分类 `{sub}` 不属于一级分类 `{primary}`")))?;
            (term.id.clone(), term.label.clone())
        }
    };

    let name = match text(&req.name) {
        Some(name) => {
            single_line("name", name, 2, 60)?;
            name.to_string()
        }
        None => {
            defaulted.push("name");
            row.name.trim().to_string()
        }
    };
    let description = match text(&req.description) {
        Some(desc) => {
            if req.require_complete {
                single_line("description", desc, 15, 100)?;
            }
            desc.to_string()
        }
        None => {
            defaulted.push("description");
            let what = if is_oss { "开源项目" } else { "能力" };
            format!("由历史审核池人工安全审核晋升的官方{what}：{}", row.name)
        }
    };
    let tags = match req.tags.as_deref() {
        Some(tags) if !tags.is_empty() => validate_tags(tags)?,
        _ => {
            defaulted.push("tags");
            if is_oss { "review-pool".into() } else { String::new() }
        }
    };
    let license = match text(&req.license) {
        Some(license) => {
            validate_license(license)?;
            license.to_string()
        }
        None => {
            defaulted.push("license");
            String::new()
        }
    };
    let review_note = text(&req.review_note).unwrap_or_default().to_string();
    if review_note.chars().count() > 500 {
        return Err(bad("review_note 最多 500 字"));
    }
    let url = release_url(row, text(&req.source_url))?;

    let detail = if is_oss {
        super::verify_oss_anti_poisoning(&name, &url, &description)?;
        prepare_oss(row, req, &mut defaulted)?
    } else {
        prepare_skill(row, req, &mut defaulted, &name, &description, &url, primary, &subcategory)?
    };

    if req.require_complete && !defaulted.is_empty() {
        return Err(bad(format!("放出资料不完整，缺少: {}", defaulted.join(", "))));
    }
    Ok(ReleaseContent {
        name,
        description,
        url,
        primary: primary.to_string(),
        subcategory,
        category_label,
        subcategory_label,
        tags,
        license,
        review_note,
        defaulted_fields: defaulted,
        detail,
    })
}

fn prepare_oss(
    row: &PoolRow<'_>,
    req: &AdminPromoteReviewPoolReq,
    defaulted: &mut Vec<&'static str>,
) -> Result<ReleaseDetail, CloudError> {
    let form = text(&req.delivery_form).unwrap_or_else(|| {
        defaulted.push("delivery_form");
        "deployable_service"
    });
    if !super::VALID_OSS_DELIVERY_FORMS.contains(&form) {
        return Err(bad(format!("不支持的开源项目交付形态 `{form}`")));
    }
    let tier = text(&req.tier).unwrap_or_else(|| {
        defaulted.push("tier");
        "L2"
    });
    if !TAXONOMY.oss_tiers.iter().any(|t| t.id == tier) {
        return Err(bad("探测等级须为 L1 / L2 / L3 / L4"));
    }
    if tier == "L1" && form != "deployable_service" {
        return Err(bad("只有可部署服务才能标为 L1"));
    }
    let lang = text(&req.lang).unwrap_or_else(|| {
        defaulted.push("lang");
        ""
    });
    let homepage = text(&req.homepage).unwrap_or_default();
    if !homepage.is_empty() && canonical_url_or_origin(homepage).is_none() {
        return Err(bad("homepage 须为不带账号、查询参数和锚点的 https:// 地址"));
    }

    let preset = text(&req.recommended_preset);
    if let Some(p) = preset
        && !TAXONOMY.oss_recommended_presets.iter().any(|x| x == p)
    {
        return Err(bad(format!("不支持的运行环境 `{p}`")));
    }
    if let Some(port) = req.default_port
        && !(1..=65535).contains(&port)
    {
        return Err(bad("default_port 须在 1–65535 之间"));
    }
    let health = text(&req.health_path);
    if let Some(h) = health
        && (!h.starts_with('/') || h.chars().any(char::is_whitespace))
    {
        return Err(bad("health_path 须以 / 开头且不含空白"));
    }

    let (preset, port, health_path) = match form {
        "cli_desktop_tool" => {
            if preset.is_some() || req.default_port.is_some() || health.is_some() {
                return Err(bad("命令行或桌面工具不能填写运行环境、端口和健康检查"));
            }
            ("", 0, "")
        }
        "dev_framework_starter" => (
            preset.unwrap_or_default(),
            req.default_port.unwrap_or(0),
            health.unwrap_or_default(),
        ),
        _ => (
            preset.unwrap_or_else(|| {
                defaulted.push("recommended_preset");
                "node-ts"
            }),
            req.default_port.unwrap_or_else(|| {
                defaulted.push("default_port");
                3000
            }),
            health.unwrap_or_else(|| {
                defaulted.push("health_path");
                "/health"
            }),
        ),
    };
    Ok(ReleaseDetail::Oss {
        slug_base: slug_base(row),
        delivery_form: form.to_string(),
        homepage: homepage.to_string(),
        lang: lang.to_string(),
        tier: tier.to_string(),
        preset: preset.to_string(),
        port,
        health_path: health_path.to_string(),
    })
}

fn canonical_url_or_origin(raw: &str) -> Option<String> {
    let url = reqwest::Url::parse(raw).ok()?;
    let clean = url.scheme() == "https"
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none();
    clean.then(|| url.to_string())
}

#[allow(clippy::too_many_arguments)]
fn prepare_skill(
    row: &PoolRow<'_>,
    req: &AdminPromoteReviewPoolReq,
    defaulted: &mut Vec<&'static str>,
    name: &str,
    description: &str,
    url: &str,
    primary: &str,
    subcategory: &str,
) -> Result<ReleaseDetail, CloudError> {
    let kind = row.kind.trim();
    if !super::VALID_SKILL_KINDS.contains(&kind) {
        return Err(bad(format!("安全门禁拒绝：不支持的 Skill 类型 `{kind}`")));
    }
    let slug = format!("{}-r{}", slug_base(row), row.ordinal);
    let publisher = text(&req.publisher).unwrap_or_else(|| {
        defaulted.push("publisher");
        "wpmmcc Review Pool"
    });
    single_line("publisher", publisher, 2, 60)?;
    let source_tier = text(&req.source_tier).unwrap_or_else(|| {
        defaulted.push("source_tier");
        "official_curated"
    });
    if !matches!(source_tier, "official_vendor" | "official_curated") {
        return Err(bad("source_tier 须为 official_vendor 或 official_curated"));
    }
    let install_cmd = match text(&req.install_cmd) {
        Some(cmd) => {
            single_line("install_cmd", cmd, 3, 500)?;
            match kind {
                "mcp_http" if canonical_url_or_origin(cmd).is_none() => {
                    return Err(bad("远程 MCP 的 install_cmd 须为 https:// 服务端点"));
                }
                // The desktop client refuses to mount a stdio command that needs a shell.
                "mcp_stdio"
                    if ["|", ";", "&&", "`", "$(", ">", "<"].iter().any(|t| cmd.contains(t)) =>
                {
                    return Err(bad("本地 MCP 的启动命令不能包含 Shell 连接符、重定向或占位括号"));
                }
                _ => {}
            }
            cmd.to_string()
        }
        None => {
            defaulted.push("install_cmd");
            if kind == "mcp_http" {
                url.to_string()
            } else {
                format!("wpmmcc-dev skill import --skill-id {slug}")
            }
        }
    };
    let agents: Vec<&str> = match req.compatible_agents.as_deref() {
        Some(list) if !list.is_empty() => {
            let mut seen = BTreeSet::new();
            for agent in list {
                if !TAXONOMY.compatible_agents.contains(agent) {
                    return Err(bad(format!("Agent `{agent}` 不在词表中")));
                }
                if !seen.insert(agent) {
                    return Err(bad(format!("Agent `{agent}` 重复")));
                }
            }
            list.iter().map(String::as_str).collect()
        }
        _ => {
            defaulted.push("compatible_agents");
            vec!["claude-code", "codex", "gemini-cli", "cursor"]
        }
    };
    let markdown = match req.skill_markdown.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(md) => {
            if md.len() > MAX_SKILL_MARKDOWN_BYTES || !md.starts_with("---\n") {
                return Err(bad("skill_markdown 须以 YAML frontmatter 开头且不超过 256 KiB"));
            }
            md.to_string()
        }
        None => format!(
            "---\nname: {slug}\ndescription: {description}\nsource: {url}\nkind: {kind}\ncategory: {primary}/{subcategory}\n---\n\n# {name}\n\n{description}\n\n- Upstream: {url}\n- Verified Entrypoint: `{install_cmd}`\n"
        ),
    };
    let (can_publish, _, _, failures) =
        super::verify_skill_supply_chain_gates(url, &install_cmd, &markdown, "active");
    if !can_publish {
        return Err(bad(format!(
            "安全门禁拒绝：Skill 未通过防投毒检查: {}",
            failures.join("; ")
        )));
    }
    Ok(ReleaseDetail::Skill {
        id: format!("sk_{}", slug.replace('-', "_")),
        kind: kind.to_string(),
        publisher: publisher.to_string(),
        source_tier: source_tier.to_string(),
        agents_json: serde_json::to_string(&agents)?,
        content_sha256: sha256_hex(markdown.as_bytes()),
        slug,
        install_cmd,
        markdown,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row<'a>(source: &'a str, kind: &'a str, url: &'a str) -> PoolRow<'a> {
        PoolRow {
            source,
            ordinal: 7,
            name: "Acme/Widget",
            kind,
            slug: "acme-widget",
            url,
            upstream_repo: "acme/widget-next",
        }
    }

    fn oss_req() -> AdminPromoteReviewPoolReq {
        serde_json::from_value(serde_json::json!({
            "name": "Widget",
            "description": "帮助小团队记录采购入库和销售出库，并按商品查看剩余库存。",
            "primary_category": "app-backend",
            "subcategory": "inventory-assets",
            "tags": ["self-hosted"],
            "license": "AGPL-3.0-or-later",
            "delivery_form": "deployable_service",
            "lang": "Go",
            "tier": "L2",
            "recommended_preset": "rust-go",
            "default_port": 8080,
            "health_path": "/healthz",
            "require_complete": true
        }))
        .unwrap()
    }

    const URL: &str = "https://github.com/acme/widget";

    #[test]
    fn bundled_taxonomy_matches_the_documented_one() {
        let documented = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/catalog-standard/taxonomy.json"
        );
        assert_eq!(std::fs::read_to_string(documented).unwrap(), TAXONOMY_JSON);
        for (id, _) in super::super::VALID_PRIMARY_CATEGORIES {
            assert!(TAXONOMY.subcategories.iter().any(|s| s.primary == *id));
        }
    }

    #[test]
    fn complete_oss_request_keeps_every_field() {
        let out = prepare(&row("oss", "", URL), &oss_req()).unwrap();
        assert!(out.defaulted_fields.is_empty());
        assert_eq!(out.tags, "self-hosted");
        assert_eq!(out.license, "AGPL-3.0-or-later");
        assert_ne!(out.subcategory_label, out.category_label);
        let ReleaseDetail::Oss { port, health_path, preset, .. } = out.detail else {
            panic!("oss detail expected")
        };
        assert_eq!((port, health_path.as_str(), preset.as_str()), (8080, "/healthz", "rust-go"));
    }

    #[test]
    fn incomplete_requests_are_refused_only_when_asked() {
        let mut req = AdminPromoteReviewPoolReq::default();
        let out = prepare(&row("oss", "", URL), &req).unwrap();
        assert!(out.defaulted_fields.contains(&"tags"));
        assert!(out.defaulted_fields.contains(&"default_port"));
        req.require_complete = true;
        let err = prepare(&row("oss", "", URL), &req).unwrap_err().to_string();
        assert!(err.contains("license") && err.contains("subcategory"), "{err}");
    }

    #[test]
    fn invalid_metadata_is_refused() {
        type Edit = fn(&mut AdminPromoteReviewPoolReq);
        let edits: [(&str, Edit); 9] = [
            ("tag outside dictionary", |r| r.tags = Some(vec!["made-up".into()])),
            ("subcategory of another category", |r| r.subcategory = Some("llm-runtime".into())),
            ("ambiguous GPL id", |r| r.license = Some("GPL-3.0".into())),
            ("broken expression", |r| r.license = Some("MIT OR".into())),
            ("other repository", |r| r.source_url = Some("https://github.com/evil/widget".into())),
            ("runtime on a CLI", |r| {
                r.delivery_form = Some("cli_desktop_tool".into());
            }),
            ("L1 on a framework", |r| {
                r.delivery_form = Some("dev_framework_starter".into());
                r.tier = Some("L1".into());
            }),
            ("port", |r| r.default_port = Some(70000)),
            ("too short", |r| r.description = Some("库存工具".into())),
        ];
        for (what, edit) in edits {
            let mut req = oss_req();
            edit(&mut req);
            assert!(prepare(&row("oss", "", URL), &req).is_err(), "{what}");
        }
    }

    #[test]
    fn source_url_keeps_case_and_follows_a_moved_repository() {
        let skill = row("skill", "skill_md", "https://github.com/acme/widget/tree/main/skills/deploykit");
        let mut req = AdminPromoteReviewPoolReq {
            source_url: Some("https://github.com/Acme/Widget/tree/main/skills/DeployKit/".into()),
            ..Default::default()
        };
        assert_eq!(
            prepare(&skill, &req).unwrap().url,
            "https://github.com/Acme/Widget/tree/main/skills/DeployKit"
        );
        req.source_url = Some("https://github.com/acme/widget-next".into());
        assert!(prepare(&skill, &req).is_ok());
    }

    #[test]
    fn mcp_commands_are_checked_against_what_the_client_can_start() {
        let mut req = AdminPromoteReviewPoolReq {
            install_cmd: Some("npx -y acme-mcp && echo done".into()),
            ..Default::default()
        };
        assert!(prepare(&row("skill", "mcp_stdio", URL), &req).is_err());
        req.install_cmd = Some("npx -y acme-mcp".into());
        assert!(prepare(&row("skill", "mcp_stdio", URL), &req).is_ok());
        assert!(prepare(&row("skill", "mcp_http", URL), &req).is_err());
        req.install_cmd = Some("https://mcp.acme.dev/mcp".into());
        assert!(prepare(&row("skill", "mcp_http", URL), &req).is_ok());
    }
}
