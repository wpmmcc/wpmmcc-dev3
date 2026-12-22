//! Links the bundled first-pass catalog audit to the unpublished review pool.
//!
//! Audit results are advice for a human reviewer. Importing them never touches the public
//! catalog tables or the signed snapshot sequence.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use chrono::Utc;
use flate2::read::GzDecoder;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::review::{PreparedReviewRow, canonical_url};
use crate::{CloudError, pg_store::PgMirrorStore};

/// Pool rows added by an audit start here, so they never collide with the pinned baseline
/// ordinals or break its record-count reconciliation. A row's ordinal is its position in the
/// bundle, so a later audit with different items needs its own base.
pub const AUDIT_ORDINAL_BASE: i64 = 1_000_000;

pub const RECOMMENDATIONS: &[&str] = &[
    "retain_candidate",
    "manual_review",
    "license_mismatch",
    "license_unidentified",
    "no_root_license",
    "restricted_license",
    "no_readme",
    "deprecated_notice",
    "archived",
    "source_unavailable",
    "placeholder_source",
];

const SCHEMA: &str = "wpmmcc.catalog.audit-import.v1";
const BUNDLE: &[u8] = include_bytes!("../../catalog-data/catalog-audit-v2.json.gz");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogAuditInfo {
    pub resource_id: String,
    pub recommendation: String,
    pub flags: Vec<String>,
    pub license_claimed: String,
    pub license_checked: String,
    pub upstream_repo: String,
    pub upstream_head: String,
    pub upstream_tag: String,
    pub checked_on: String,
    pub note: String,
}

#[derive(Deserialize)]
pub(crate) struct AuditItem {
    #[serde(flatten)]
    pub info: CatalogAuditInfo,
    pub item_type: String,
    pub name: String,
    pub slug: String,
    pub kind: String,
    pub url: String,
}

#[derive(Deserialize)]
pub(crate) struct AuditImport {
    pub schema: String,
    pub audit: String,
    pub items: Vec<AuditItem>,
}

pub(crate) struct PlannedAudit<'a> {
    pub item: &'a AuditItem,
    pub source: &'static str,
    pub ordinal: i64,
    pub new_row: Option<PreparedReviewRow>,
}

#[derive(Default)]
pub(crate) struct PoolIndex {
    baseline: BTreeMap<(String, String), i64>,
    baseline_sources: BTreeSet<String>,
    live_urls: BTreeMap<(&'static str, String), String>,
    live_skill_slugs: BTreeMap<String, String>,
    live_connectors: BTreeSet<String>,
}

impl PoolIndex {
    /// Rows must arrive in ordinal order: the first row for a URL is the one left pending.
    ///
    /// Rows rejected only for their legacy kind name stay out of the index. The audit supplies a
    /// valid kind, so those items get a reviewable row of their own.
    pub fn add_baseline(&mut self, source: String, ordinal: i64, url: Option<String>, reason: &str) {
        self.baseline_sources.insert(source.clone());
        if reason == "unsupported_kind" {
            return;
        }
        if let Some(url) = url {
            self.baseline.entry((source, url)).or_insert(ordinal);
        }
    }

    pub fn add_live_oss(&mut self, id: i64, url: String) {
        if let Some(url) = canonical_url(&url) {
            self.live_urls
                .insert(("oss", url), format!("official_oss:{id}"));
        }
    }

    pub fn add_live_skill(&mut self, id: String, slug: String, url: String) {
        let reference = format!("official_skill:{id}");
        self.live_skill_slugs
            .insert(slug.trim().to_ascii_lowercase(), reference.clone());
        if let Some(url) = canonical_url(&url) {
            self.live_urls.insert(("skill", url), reference);
        }
    }

    pub fn add_live_connector(&mut self, platform_id: String) {
        self.live_connectors.insert(platform_id);
    }

    fn live_match(&self, source: &'static str, item: &AuditItem, url: Option<&str>) -> Option<String> {
        if source == "connector" {
            return self
                .live_connectors
                .contains(&item.slug)
                .then(|| format!("official_mcp:{}", item.slug));
        }
        let renamed = (source == "oss" && !item.info.upstream_repo.is_empty()).then(|| {
            format!(
                "https://github.com/{}",
                item.info.upstream_repo.to_ascii_lowercase()
            )
        });
        url.map(str::to_string)
            .into_iter()
            .chain(renamed)
            .find_map(|url| self.live_urls.get(&(source, url)))
            .or_else(|| (source == "skill").then(|| self.live_skill_slugs.get(&item.slug))?)
            .cloned()
    }
}

pub(crate) fn load_bundled_audit() -> Result<AuditImport, CloudError> {
    let import: AuditImport = serde_json::from_reader(GzDecoder::new(BUNDLE))?;
    if import.schema != SCHEMA {
        return Err(CloudError::Internal(format!(
            "不支持的核验数据格式 `{}`",
            import.schema
        )));
    }
    Ok(import)
}

/// Connector endpoints may sit at the host root, which `canonical_url` rejects because a bare
/// host never identifies a repository.
fn connector_root_url(source: &str, raw: &str) -> Option<String> {
    let url = reqwest::Url::parse(raw.trim()).ok()?;
    (source == "connector"
        && url.scheme() == "https"
        && url.path() == "/"
        && url.query().is_none()
        && url.username().is_empty()
        && url.password().is_none())
    .then(|| url.origin().ascii_serialization())
}

pub(crate) fn plan_import<'a>(
    import: &'a AuditImport,
    index: &PoolIndex,
) -> Result<Vec<PlannedAudit<'a>>, CloudError> {
    if !["oss", "skill"]
        .iter()
        .all(|source| index.baseline_sources.contains(*source))
    {
        return Err(CloudError::BadRequest(
            "请先用 --import-fade-catalog 导入审核池基线，再导入核验结论".into(),
        ));
    }
    let mut taken = HashSet::new();
    let mut plan = Vec::with_capacity(import.items.len());
    for (position, item) in import.items.iter().enumerate() {
        if !RECOMMENDATIONS.contains(&item.info.recommendation.as_str()) {
            return Err(CloudError::Internal(format!(
                "{}: 未知核验结论 `{}`",
                item.info.resource_id, item.info.recommendation
            )));
        }
        let source = match item.item_type.as_str() {
            "oss_project" => "oss",
            "skill" | "mcp_server" | "agent_plugin" => "skill",
            "mcp_connector" => "connector",
            other => {
                return Err(CloudError::Internal(format!(
                    "{}: 未知资源类型 `{other}`",
                    item.info.resource_id
                )));
            }
        };
        let url = canonical_url(&item.url).or_else(|| connector_root_url(source, &item.url));
        let existing = url
            .as_ref()
            .and_then(|url| index.baseline.get(&(source.to_string(), url.clone())))
            .copied()
            .filter(|ordinal| taken.insert((source, *ordinal)));
        if let Some(ordinal) = existing {
            plan.push(PlannedAudit {
                item,
                source,
                ordinal,
                new_row: None,
            });
            continue;
        }
        let ordinal = AUDIT_ORDINAL_BASE + position as i64;
        let matched_source = index.live_match(source, item, url.as_deref());
        let (disposition, reason) = if matched_source.is_some() {
            ("duplicate", "already_in_official_catalog")
        } else if url.is_none() {
            ("rejected", "invalid_or_non_https_source")
        } else {
            ("pending", "requires_independent_review")
        };
        plan.push(PlannedAudit {
            item,
            source,
            ordinal,
            new_row: Some(PreparedReviewRow {
                source,
                ordinal,
                original_id: item.info.resource_id.clone(),
                name: item.name.clone(),
                kind: item.kind.clone(),
                slug: item.slug.clone(),
                canonical_url: url,
                disposition,
                reason,
                matched_source,
            }),
        });
    }
    Ok(plan)
}

pub(crate) fn import_report(import: &AuditImport, plan: &[PlannedAudit<'_>], inserted: usize) -> Value {
    let mut recommendations = BTreeMap::<&str, usize>::new();
    for planned in plan {
        *recommendations
            .entry(planned.item.info.recommendation.as_str())
            .or_default() += 1;
    }
    json!({
        "audit": import.audit,
        "total": plan.len(),
        "linked_to_baseline": plan.iter().filter(|p| p.new_row.is_none()).count(),
        "added_by_audit": plan.iter().filter(|p| p.new_row.is_some()).count(),
        "inserted": inserted,
        "recommendations": recommendations,
    })
}

/// Reviewers may override advice, but a source nobody can open cannot be reviewed at all.
pub(crate) fn ensure_promotable(recommendation: &str) -> Result<(), CloudError> {
    match recommendation {
        "source_unavailable" => Err(CloudError::BadRequest(
            "核验门禁拒绝：上游仓库无法访问（已删除、改为私有或地址错误），禁止晋升".into(),
        )),
        "placeholder_source" => Err(CloudError::BadRequest(
            "核验门禁拒绝：来源是占位仓库地址，禁止晋升".into(),
        )),
        _ => Ok(()),
    }
}

pub fn import_audit(conn: &mut Connection) -> Result<Value, CloudError> {
    write_audit(conn, &load_bundled_audit()?)
}

pub async fn import_audit_pg(pg: &PgMirrorStore) -> Result<Value, CloudError> {
    pg.import_catalog_audit(&load_bundled_audit()?).await
}

fn write_audit(conn: &mut Connection, import: &AuditImport) -> Result<Value, CloudError> {
    let tx = conn.transaction()?;
    let mut index = PoolIndex::default();
    {
        let mut stmt = tx.prepare(
            "SELECT source, ordinal, canonical_url, reason FROM fade_catalog_review_v1
             WHERE ordinal < ?1 ORDER BY source, ordinal",
        )?;
        let mut rows = stmt.query([AUDIT_ORDINAL_BASE])?;
        while let Some(r) = rows.next()? {
            index.add_baseline(r.get(0)?, r.get(1)?, r.get(2)?, &r.get::<_, String>(3)?);
        }
        let mut stmt = tx.prepare("SELECT id, url FROM official_oss_catalog")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            index.add_live_oss(r.get(0)?, r.get(1)?);
        }
        let mut stmt = tx.prepare("SELECT id, slug, url FROM official_skill_catalog")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            index.add_live_skill(r.get(0)?, r.get(1)?, r.get(2)?);
        }
        let mut stmt = tx.prepare("SELECT platform_id FROM official_mcp_connectors")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            index.add_live_connector(r.get(0)?);
        }
    }

    let plan = plan_import(import, &index)?;
    let now = Utc::now().to_rfc3339();
    let mut inserted = 0usize;
    {
        let mut insert_row = tx.prepare(
            "INSERT INTO fade_catalog_review_v1
             (source, ordinal, original_id, name, kind, slug, canonical_url, disposition, reason, matched_source)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) ON CONFLICT(source,ordinal) DO NOTHING",
        )?;
        tx.execute("DELETE FROM official_catalog_audit_v2", [])?;
        let mut insert_audit = tx.prepare(
            "INSERT INTO official_catalog_audit_v2
             (resource_id, source, ordinal, audit_label, recommendation, flags_json, license_claimed,
              license_checked, upstream_repo, upstream_head, upstream_tag, checked_on, note, imported_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
        )?;
        for planned in &plan {
            if let Some(row) = &planned.new_row {
                inserted += insert_row.execute(params![
                    row.source,
                    row.ordinal,
                    row.original_id,
                    row.name,
                    row.kind,
                    row.slug,
                    row.canonical_url,
                    row.disposition,
                    row.reason,
                    row.matched_source,
                ])?;
            }
            let info = &planned.item.info;
            insert_audit.execute(params![
                info.resource_id,
                planned.source,
                planned.ordinal,
                import.audit,
                info.recommendation,
                json!(info.flags).to_string(),
                info.license_claimed,
                info.license_checked,
                info.upstream_repo,
                info.upstream_head,
                info.upstream_tag,
                info.checked_on,
                info.note,
                now,
            ])?;
        }
    }
    tx.commit()?;
    Ok(import_report(import, &plan, inserted))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db_with_baseline() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        super::super::init_sqlite_official_catalog_tables(&db).unwrap();
        db.execute_batch(
            "INSERT INTO fade_catalog_review_v1 VALUES
             ('oss', 0, '1', 'acme/known', '', '', 'https://github.com/acme/known', 'pending', 'requires_independent_review', NULL),
             ('oss', 1, '2', 'acme/known', '', '', 'https://github.com/acme/known', 'duplicate', 'canonical_url_or_slug', 'oss:0'),
             ('skill', 0, 's1', 'known', 'skill_md', 'known', 'https://github.com/acme/skills/tree/main/known', 'pending', 'requires_independent_review', NULL),
             ('skill', 1, 's2', 'legacy', 'skill', 'legacy', 'https://github.com/acme/legacy', 'rejected', 'unsupported_kind', NULL);",
        )
        .unwrap();
        db
    }

    fn item(kind: &str, slug: &str, url: &str, recommendation: &str) -> AuditItem {
        AuditItem {
            info: CatalogAuditInfo {
                resource_id: format!("{kind}:{slug}"),
                recommendation: recommendation.into(),
                flags: vec![],
                license_claimed: "MIT".into(),
                license_checked: "MIT".into(),
                upstream_repo: String::new(),
                upstream_head: String::new(),
                upstream_tag: String::new(),
                checked_on: "2026-12-22".into(),
                note: String::new(),
            },
            item_type: kind.into(),
            name: slug.into(),
            slug: slug.into(),
            kind: String::new(),
            url: url.into(),
        }
    }

    fn import(items: Vec<AuditItem>) -> AuditImport {
        AuditImport {
            schema: SCHEMA.into(),
            audit: "test".into(),
            items,
        }
    }

    #[test]
    fn catalog_audit_links_existing_rows_and_keeps_public_catalog_unchanged() {
        let mut db = db_with_baseline();
        let public = |db: &Connection| -> (i64, i64, i64, i64) {
            db.query_row(
                "SELECT (SELECT COUNT(*) FROM official_oss_catalog), (SELECT COUNT(*) FROM official_skill_catalog),
                        (SELECT COUNT(*) FROM official_mcp_connectors), (SELECT sequence FROM official_catalog_meta)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap()
        };
        let before = public(&db);
        let live_url = super::super::curated_oss_seeds()[0].url;
        let live_repo = live_url.trim_start_matches("https://github.com/").to_string();
        let mut renamed = item("oss_project", "old-name", "https://github.com/old/name", "retain_candidate");
        renamed.info.upstream_repo = live_repo;
        let mut legacy = item("skill", "legacy", "https://github.com/acme/legacy", "retain_candidate");
        legacy.kind = "skill_md".into();
        let data = import(vec![
            item("oss_project", "acme-known", "https://github.com/Acme/Known", "retain_candidate"),
            item("oss_project", "acme-new", "https://github.com/acme/new", "source_unavailable"),
            renamed,
            item("mcp_connector", "feishu", "https://mcp.feishu.cn/mcp", "manual_review"),
            legacy,
            item("mcp_connector", "vercel", "https://mcp.vercel.com", "manual_review"),
            item("mcp_connector", "plain", "http://mcp.example.com", "manual_review"),
        ]);
        let report = write_audit(&mut db, &data).unwrap();
        assert_eq!(report["linked_to_baseline"], 1);
        assert_eq!(report["inserted"], 6);

        let row = |id: &str| -> (String, i64, String) {
            db.query_row(
                "SELECT p.source, p.ordinal, p.disposition FROM fade_catalog_review_v1 p
                 JOIN official_catalog_audit_v2 a ON a.source=p.source AND a.ordinal=p.ordinal
                 WHERE a.resource_id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
        };
        assert_eq!(row("oss_project:acme-known"), ("oss".into(), 0, "pending".into()));
        assert_eq!(row("oss_project:acme-new").2, "pending");
        assert_eq!(row("oss_project:old-name").2, "duplicate");
        assert_eq!(row("mcp_connector:feishu").2, "duplicate");
        let legacy_row = row("skill:legacy");
        assert!(legacy_row.1 >= AUDIT_ORDINAL_BASE);
        assert_eq!(legacy_row.2, "pending");
        assert_eq!(row("mcp_connector:vercel").2, "pending");
        assert_eq!(row("mcp_connector:plain").2, "rejected");
        assert_eq!(write_audit(&mut db, &data).unwrap()["inserted"], 0);
        assert_eq!(public(&db), before);
    }

    #[test]
    fn catalog_audit_requires_baseline_and_rolls_back_on_bad_data() {
        let mut empty = Connection::open_in_memory().unwrap();
        super::super::init_sqlite_official_catalog_tables(&empty).unwrap();
        assert!(write_audit(&mut empty, &import(vec![])).is_err());

        let mut db = db_with_baseline();
        let good = item("oss_project", "a", "https://github.com/a/a", "archived");
        write_audit(&mut db, &import(vec![good])).unwrap();
        // The second resource id is a duplicate, so the write fails after the old rows were cleared.
        let bad = import(vec![
            item("oss_project", "b", "https://github.com/b/b", "archived"),
            item("oss_project", "b", "https://github.com/b/c", "archived"),
        ]);
        assert!(write_audit(&mut db, &bad).is_err());
        let kept: String = db
            .query_row("SELECT resource_id FROM official_catalog_audit_v2", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kept, "oss_project:a");
        assert!(write_audit(&mut db, &import(vec![item("oss_project", "x", "https://x.io/a", "approved")])).is_err());
    }

    #[test]
    fn catalog_audit_bundle_is_advice_only_and_blocks_dead_sources() {
        let data = load_bundled_audit().unwrap();
        assert_eq!(data.items.len(), 15_487);
        for item in &data.items {
            assert!(RECOMMENDATIONS.contains(&item.info.recommendation.as_str()));
            assert!(!item.name.trim().is_empty());
        }
        for blocked in ["source_unavailable", "placeholder_source"] {
            assert!(ensure_promotable(blocked).is_err());
        }
        assert!(ensure_promotable("license_mismatch").is_ok());
    }
}
