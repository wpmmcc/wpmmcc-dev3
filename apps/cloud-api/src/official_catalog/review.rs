use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

use axum::{
    Json,
    extract::{Path as AxumPath, Query, State},
    http::HeaderMap,
    response::IntoResponse,
};
use chrono::Utc;
use flate2::read::MultiGzDecoder;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    CloudError, CloudState,
    pg_store::PgMirrorStore,
    storage::sha256_hex,
    templates::{CatalogGovernanceRole, verify_catalog_governance_role},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(crate) const OSS_BASELINE_BLOB: &str = "0e249f1b7c0ece24fcc8b029536839672b7b78f1";
pub(crate) const SKILL_BASELINE_BLOB: &str = "7ea7a563c55c5019716fbd031e5449f7809319e4";

#[derive(Deserialize)]
#[serde(untagged)]
enum Bundle {
    Projects(Vec<Row>),
    Skills { items: Vec<Row> },
}

#[derive(Clone, Deserialize)]
pub(crate) struct Row {
    pub id: Value,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub slug: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewPoolItem {
    pub source: String,
    pub ordinal: i64,
    pub original_id: String,
    pub name: String,
    pub kind: String,
    pub slug: String,
    pub canonical_url: Option<String>,
    pub disposition: String,
    pub reason: String,
    pub matched_source: Option<String>,
    #[serde(default)]
    pub audit: Option<super::audit::CatalogAuditInfo>,
}

pub(crate) struct PreparedReviewRow {
    pub source: &'static str,
    pub ordinal: i64,
    pub original_id: String,
    pub name: String,
    pub kind: String,
    pub slug: String,
    pub canonical_url: Option<String>,
    pub disposition: &'static str,
    pub reason: &'static str,
    pub matched_source: Option<String>,
}

fn load(dir: &Path, file: &str, blob: &str) -> Result<Bundle> {
    let path = dir.join(file);
    let meta = fs::symlink_metadata(&path)?;
    if !meta.is_file() || meta.len() > 4 * 1024 * 1024 {
        return Err("invalid baseline input".into());
    }
    let bytes = fs::read(path)?;
    // Compare Git's blob identity, not the truncated legacy per-item digests.
    let mut git = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    git.update(format!("blob {}\0", bytes.len()).as_bytes());
    git.update(&bytes);
    let id = git
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    if id != blob {
        return Err(format!("{file}: not the pinned baseline blob").into());
    }
    let decoder = MultiGzDecoder::new(bytes.as_slice()).take(128 * 1024 * 1024);
    Ok(serde_json::from_reader(decoder)?)
}

pub(crate) fn load_verified_baselines(dir: &Path) -> Result<(Vec<Row>, Vec<Row>)> {
    let Bundle::Projects(projects) = load(dir, "oss-catalog-27458.json.gz", OSS_BASELINE_BLOB)? else {
        return Err("unexpected project bundle".into());
    };
    let Bundle::Skills { items } = load(dir, "skill-catalog-7917.json.gz", SKILL_BASELINE_BLOB)? else {
        return Err("unexpected skill bundle".into());
    };
    if projects.len() != 27_458 || items.len() != 7_917 {
        return Err("baseline record count mismatch".into());
    }
    Ok((projects, items))
}

pub(crate) fn canonical_url(raw: &str) -> Option<String> {
    let mut url = reqwest::Url::parse(raw.trim()).ok()?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
    {
        return None;
    }
    url.set_fragment(None);
    let path = url.path().trim_end_matches('/').trim_end_matches(".git");
    if path.is_empty() {
        return None;
    }
    let origin = url.origin().ascii_serialization();
    Some(if url.host_str() == Some("github.com") {
        format!("{origin}{}", path.to_ascii_lowercase())
    } else {
        format!("{origin}{path}")
    })
}

pub(crate) fn classify_rows_against_live(
    source: &'static str,
    rows: &[Row],
    mut seen: BTreeMap<String, String>,
    mut slugs: BTreeMap<String, String>,
) -> Vec<PreparedReviewRow> {
    let mut out = Vec::with_capacity(rows.len());
    for (index, row) in rows.iter().enumerate() {
        let url = canonical_url(&row.url);
        let slug = row.slug.trim().to_ascii_lowercase();
        let matched = url
            .as_ref()
            .and_then(|key| seen.get(key))
            .or_else(|| if slug.is_empty() { None } else { slugs.get(&slug) })
            .cloned();
        let (status, reason) = if row.name.trim().is_empty() || row.id.is_null() {
            ("rejected", "missing_identity")
        } else if url.is_none() {
            ("rejected", "invalid_or_non_https_source")
        } else if matched.is_some() {
            ("duplicate", "canonical_url_or_slug")
        } else if source == "skill" && !super::VALID_SKILL_KINDS.contains(&row.kind.as_str()) {
            ("rejected", "unsupported_kind")
        } else {
            let reference = format!("{source}:{index}");
            if let Some(key) = &url {
                seen.insert(key.clone(), reference.clone());
            }
            if !slug.is_empty() {
                slugs.insert(slug.clone(), reference);
            }
            ("pending", "requires_independent_review")
        };
        out.push(PreparedReviewRow {
            source,
            ordinal: index as i64,
            original_id: row.id.to_string(),
            name: row.name.clone(),
            kind: row.kind.clone(),
            slug,
            canonical_url: url,
            disposition: status,
            reason,
            matched_source: matched,
        });
    }
    out
}

pub fn import_baseline(conn: &mut Connection, dir: &Path) -> Result<Value> {
    let (projects, items) = load_verified_baselines(dir)?;
    reconcile(conn, &projects, &items)
}

pub async fn import_baseline_pg(pg: &PgMirrorStore, dir: &Path) -> Result<Value> {
    let (projects, items) = load_verified_baselines(dir)?;
    Ok(pg.reconcile_catalog_review(&projects, &items).await?)
}

fn reconcile(conn: &mut Connection, projects: &[Row], skills: &[Row]) -> Result<Value> {
    let tx = conn.transaction()?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS fade_catalog_review_v1 (
            source TEXT NOT NULL, ordinal INTEGER NOT NULL, original_id TEXT NOT NULL,
            name TEXT NOT NULL, kind TEXT NOT NULL, slug TEXT NOT NULL, canonical_url TEXT,
            disposition TEXT NOT NULL CHECK(disposition IN ('pending','duplicate','rejected')),
            reason TEXT NOT NULL, matched_source TEXT, PRIMARY KEY(source, ordinal)
        );
        CREATE INDEX IF NOT EXISTS fade_catalog_review_status_v1
            ON fade_catalog_review_v1(disposition, source);",
    )?;

    // Reconcile dynamically against live rows in official_oss_catalog & official_skill_catalog.
    let mut live_oss_seen = BTreeMap::new();
    {
        let mut stmt = tx.prepare("SELECT id, url FROM official_oss_catalog")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let id: i64 = r.get(0)?;
            let url: String = r.get(1)?;
            if let Some(canon) = canonical_url(&url) {
                live_oss_seen.insert(canon, format!("official_oss:{id}"));
            }
        }
    }

    let mut live_skill_seen = BTreeMap::new();
    let mut live_skill_slugs = BTreeMap::new();
    {
        let mut stmt = tx.prepare("SELECT id, slug, url FROM official_skill_catalog")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let id: String = r.get(0)?;
            let slug: String = r.get(1)?;
            let url: String = r.get(2)?;
            let reference = format!("official_skill:{id}");
            let slug_lc = slug.trim().to_ascii_lowercase();
            if !slug_lc.is_empty() {
                live_skill_slugs.insert(slug_lc, reference.clone());
            }
            if let Some(canon) = canonical_url(&url) {
                live_skill_seen.insert(canon, reference);
            }
        }
    }

    let mut report = json!({"baseline": "953a32e296257e8af05ce6b19970e696f459a938"});
    for (source, rows, seen, slugs) in [
        ("oss", projects, live_oss_seen, BTreeMap::new()),
        ("skill", skills, live_skill_seen, live_skill_slugs),
    ] {
        let prepared = classify_rows_against_live(source, rows, seen, slugs);
        let mut inserted = 0usize;
        {
            let mut insert = tx.prepare(
                "INSERT INTO fade_catalog_review_v1
                 (source, ordinal, original_id, name, kind, slug, canonical_url, disposition, reason, matched_source)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) ON CONFLICT(source,ordinal) DO NOTHING",
            )?;
            for item in &prepared {
                inserted += insert.execute(params![
                    item.source,
                    item.ordinal,
                    item.original_id,
                    item.name,
                    item.kind,
                    item.slug,
                    item.canonical_url,
                    item.disposition,
                    item.reason,
                    item.matched_source,
                ])?;
            }
        }
        let mut counts = json!({"pending":0,"duplicate":0,"rejected":0,"inserted":inserted,"total":rows.len()});
        {
            let mut query = tx.prepare(
                "SELECT disposition, COUNT(*) FROM fade_catalog_review_v1
                 WHERE source=?1 AND ordinal < ?2 GROUP BY disposition",
            )?;
            let mut cursor = query.query(params![source, super::audit::AUDIT_ORDINAL_BASE])?;
            let mut total = 0usize;
            while let Some(record) = cursor.next()? {
                let status: String = record.get(0)?;
                let count = usize::try_from(record.get::<_, i64>(1)?)?;
                counts[status] = json!(count);
                total += count;
            }
            if total != rows.len() {
                return Err("review inventory does not reconcile".into());
            }
        }
        report[source] = counts;
    }
    tx.commit()?;
    Ok(report)
}

#[derive(Debug, Default, Deserialize)]
pub struct AdminReviewPoolQuery {
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub disposition: Option<String>,
    /// Audit recommendation id, or `any` for every audited row.
    #[serde(default)]
    pub recommendation: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub page_size: Option<u32>,
}

pub(crate) const REVIEW_POOL_FROM: &str = "fade_catalog_review_v1 p \
     LEFT JOIN official_catalog_audit_v2 a ON a.source = p.source AND a.ordinal = p.ordinal";
pub(crate) const REVIEW_POOL_COLUMNS: &str =
    "p.source, p.ordinal, p.original_id, p.name, p.kind, p.slug, p.canonical_url, \
     p.disposition, p.reason, p.matched_source, \
     a.resource_id, a.recommendation, a.flags_json, a.license_claimed, a.license_checked, \
     a.upstream_repo, a.upstream_head, a.upstream_tag, a.checked_on, a.note";

fn review_pool_item_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ReviewPoolItem> {
    let audit = match r.get::<_, Option<String>>(10)? {
        None => None,
        Some(resource_id) => Some(super::audit::CatalogAuditInfo {
            resource_id,
            recommendation: r.get(11)?,
            flags: serde_json::from_str(&r.get::<_, String>(12)?).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(12, rusqlite::types::Type::Text, e.into())
            })?,
            license_claimed: r.get(13)?,
            license_checked: r.get(14)?,
            upstream_repo: r.get(15)?,
            upstream_head: r.get(16)?,
            upstream_tag: r.get(17)?,
            checked_on: r.get(18)?,
            note: r.get(19)?,
        }),
    };
    Ok(ReviewPoolItem {
        source: r.get(0)?,
        ordinal: r.get(1)?,
        original_id: r.get(2)?,
        name: r.get(3)?,
        kind: r.get(4)?,
        slug: r.get(5)?,
        canonical_url: r.get(6)?,
        disposition: r.get(7)?,
        reason: r.get(8)?,
        matched_source: r.get(9)?,
        audit,
    })
}

/// `GET /v1/admin/catalog/review-pool` — Paginated search over `fade_catalog_review_v1`.
pub async fn admin_list_review_pool(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Query(q): Query<AdminReviewPoolQuery>,
) -> std::result::Result<impl IntoResponse, CloudError> {
    let _admin = verify_catalog_governance_role(
        &state,
        &headers,
        &[
            CatalogGovernanceRole::SuperAdmin,
            CatalogGovernanceRole::TemplateAuthor,
            CatalogGovernanceRole::TemplateReviewer,
            CatalogGovernanceRole::TemplatePublisher,
        ],
    )
    .await?;

    let source = q
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(src) = source
        && !matches!(src, "oss" | "skill" | "connector")
    {
        return Err(CloudError::BadRequest(format!(
            "不支持的审核池来源 `{src}`（须为 oss、skill 或 connector）"
        )));
    }
    let disposition = q
        .disposition
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(disp) = disposition
        && !matches!(disp, "pending" | "duplicate" | "rejected")
    {
        return Err(CloudError::BadRequest(format!(
            "不支持的审核状态 `{disp}`（须为 pending / duplicate / rejected）"
        )));
    }
    let recommendation = q
        .recommendation
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(rec) = recommendation
        && rec != "any"
        && !super::audit::RECOMMENDATIONS.contains(&rec)
    {
        return Err(CloudError::BadRequest(format!("不支持的核验结论 `{rec}`")));
    }
    let kw = q
        .query
        .as_deref()
        .or(q.q.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(24).clamp(1, 100);

    let (total, items) = if let Some(pg) = &state.pg_store {
        pg.list_catalog_review_pool(source, disposition, recommendation, kw.as_deref(), page, page_size)
            .await?
    } else {
        let conn = state.db.conn.lock().expect("db");
        let mut clauses: Vec<String> = Vec::new();
        let mut bind_vals: Vec<String> = Vec::new();
        if let Some(src) = source {
            clauses.push(format!("p.source = ?{}", bind_vals.len() + 1));
            bind_vals.push(src.to_string());
        }
        if let Some(disp) = disposition {
            clauses.push(format!("p.disposition = ?{}", bind_vals.len() + 1));
            bind_vals.push(disp.to_string());
        }
        match recommendation {
            Some("any") => clauses.push("a.recommendation IS NOT NULL".into()),
            Some(rec) => {
                clauses.push(format!("a.recommendation = ?{}", bind_vals.len() + 1));
                bind_vals.push(rec.to_string());
            }
            None => {}
        }
        if let Some(ref needle) = kw {
            let idx = bind_vals.len() + 1;
            clauses.push(format!(
                "(LOWER(p.name) LIKE ?{idx} OR LOWER(p.slug) LIKE ?{idx} OR LOWER(p.original_id) LIKE ?{idx} OR LOWER(COALESCE(p.canonical_url, '')) LIKE ?{idx})"
            ));
            bind_vals.push(format!("%{needle}%"));
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        let count_sql = format!("SELECT COUNT(*) FROM {REVIEW_POOL_FROM} {where_sql}");
        let total: i64 = conn.query_row(
            &count_sql,
            rusqlite::params_from_iter(bind_vals.iter()),
            |r| r.get(0),
        )?;

        let offset = ((page - 1) as i64).saturating_mul(page_size as i64);
        let list_sql = format!(
            "SELECT {REVIEW_POOL_COLUMNS}
             FROM {REVIEW_POOL_FROM} {where_sql}
             ORDER BY p.source ASC, p.ordinal ASC
             LIMIT {} OFFSET {}",
            page_size, offset
        );
        let mut stmt = conn.prepare(&list_sql)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(bind_vals.iter()), review_pool_item_from_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        (total.max(0) as usize, rows)
    };

    Ok(Json(json!({
        "ok": true,
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": items,
    })))
}

#[derive(Debug, Default, Deserialize)]
pub struct AdminPromoteReviewPoolReq {
    #[serde(default)]
    pub primary_category: Option<String>,
    #[serde(default)]
    pub subcategory: Option<String>,
    #[serde(default)]
    pub delivery_form: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

/// `POST /v1/admin/catalog/review-pool/{source}/{ordinal}/promote`
/// Runs anti-poisoning security gate checks before promoting an item into the official curated catalog.
pub async fn admin_promote_review_pool_item(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath((source, ordinal)): AxumPath<(String, i64)>,
    body: Option<Json<AdminPromoteReviewPoolReq>>,
) -> std::result::Result<impl IntoResponse, CloudError> {
    let admin_actor = verify_catalog_governance_role(
        &state,
        &headers,
        &[
            CatalogGovernanceRole::SuperAdmin,
            CatalogGovernanceRole::TemplateReviewer,
            CatalogGovernanceRole::TemplatePublisher,
        ],
    )
    .await?;
    if admin_actor.role == CatalogGovernanceRole::TemplatePublisher {
        return Err(CloudError::Forbidden(
            "T08 三权分离：发布员不得跳过独立审核直接晋升未审核的审核池条目，请先由 template_reviewer 安全审核通过后再由 template_publisher 执行发布上架"
                .into(),
        ));
    }
    let reviewer_staging = admin_actor.role == CatalogGovernanceRole::TemplateReviewer;

    let src = source.trim();
    if !matches!(src, "oss" | "skill") {
        return Err(CloudError::BadRequest(format!(
            "不支持的审核池来源 `{src}`（须为 oss 或 skill）"
        )));
    }
    let req = body.map(|Json(b)| b).unwrap_or_default();

    let primary = req
        .primary_category
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("ai-agents");
    if !super::VALID_PRIMARY_CATEGORIES
        .iter()
        .any(|(id, _)| *id == primary)
    {
        return Err(CloudError::BadRequest(format!("不支持的一级分类 `{primary}`")));
    }
    let sub = req
        .subcategory
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("general");
    let form = req
        .delivery_form
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("deployable_service");
    if src == "oss" && !super::VALID_OSS_DELIVERY_FORMS.contains(&form) {
        return Err(CloudError::BadRequest(format!(
            "不支持的开源项目交付形态 `{form}`"
        )));
    }

    if let Some(pg) = &state.pg_store {
        let resp = pg
            .promote_catalog_review_item(
                src,
                ordinal,
                primary,
                sub,
                form,
                req.description.as_deref(),
                &admin_actor.actor,
                &admin_actor.admin_id,
                reviewer_staging,
            )
            .await?;
        return Ok(Json(resp));
    }

    let conn = state.db.conn.lock().expect("db");
    let row: Option<ReviewPoolItem> = conn
        .query_row(
            &format!(
                "SELECT {REVIEW_POOL_COLUMNS} FROM {REVIEW_POOL_FROM} WHERE p.source = ?1 AND p.ordinal = ?2"
            ),
            params![src, ordinal],
            review_pool_item_from_row,
        )
        .optional()?;

    let Some(item) = row else {
        return Err(CloudError::NotFound(format!(
            "未找到审核池条目 {src}#{ordinal}"
        )));
    };
    if item.disposition == "rejected" {
        return Err(CloudError::BadRequest(format!(
            "该条目处于 rejected 状态（原因: {}），禁止晋升到官方目录",
            item.reason
        )));
    }
    if item.disposition == "duplicate" {
        return Err(CloudError::BadRequest(
            "该条目已存在于官方目录或属于重复条目，无需重复晋升".into(),
        ));
    }
    if let Some(audit) = &item.audit {
        super::audit::ensure_promotable(&audit.recommendation)?;
    }
    let Some(url) = item
        .canonical_url
        .as_deref()
        .map(str::trim)
        .filter(|u| u.starts_with("https://"))
    else {
        return Err(CloudError::BadRequest(
            "安全门禁拒绝：缺少有效的 https:// 上游来源地址".into(),
        ));
    };

    let now = Utc::now().to_rfc3339();
    let cat_label = super::primary_category_label(primary);
    let target_status = if reviewer_staging {
        "approved_pending_publish"
    } else {
        "active"
    };
    let (promoted_id, promoted_digest): (String, String) = if src == "oss" {
        let description = req
            .description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("由历史审核池人工安全审核晋升的官方开源项目：{}", item.name));
        super::verify_oss_anti_poisoning(&item.name, url, &description)?;

        let dup_url: Option<i64> = conn
            .query_row(
                "SELECT id FROM official_oss_catalog WHERE LOWER(url) = LOWER(?1)",
                params![url],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(existing_id) = dup_url {
            return Err(CloudError::BadRequest(format!(
                "该仓库 URL 已存在于官方目录 (#{existing_id})"
            )));
        }

        let next_id: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(id), 1000) + 1 FROM official_oss_catalog",
                [],
                |r| r.get(0),
            )
            .unwrap_or(1001);
        let slug_base = if item.slug.trim().is_empty() {
            item.name
                .to_ascii_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .collect::<String>()
                .trim_matches('-')
                .to_string()
        } else {
            item.slug.clone()
        };
        let unique_slug = format!("{slug_base}-{next_id}");
        conn.execute(
            "INSERT INTO official_oss_catalog (
                id, slug, name, url, homepage, primary_category, subcategory,
                category_label, subcategory_label, delivery_form, tier,
                recommended_preset, default_port, health_path, license, lang,
                stars, tags, description, status, updated_by, updated_at
             ) VALUES (?1, ?2, ?3, ?4, '', ?5, ?6, ?7, ?8, ?9, 'L2', 'node-ts', 3000, '/health', '', '', 0, 'review-pool', ?10, ?11, ?12, ?13)",
            params![
                next_id,
                unique_slug,
                item.name.trim(),
                url,
                primary,
                sub,
                cat_label,
                cat_label,
                form,
                description,
                target_status,
                admin_actor.actor,
                now
            ],
        )?;
        let digest =
            super::compute_oss_digest_sha256(item.name.trim(), url, primary, form, &description);
        let promoted_str = next_id.to_string();
        if reviewer_staging {
            super::record_catalog_review_staging_sqlite(
                &conn,
                "oss",
                &promoted_str,
                &admin_actor,
                "1.0.0",
                &digest,
                &now,
            )?;
        }
        (promoted_str, digest)
    } else {
        let kind = item.kind.trim();
        if !super::VALID_SKILL_KINDS.contains(&kind) {
            return Err(CloudError::BadRequest(format!(
                "安全门禁拒绝：不支持的 Skill 类型 `{kind}`"
            )));
        }
        let description = req
            .description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("由历史审核池人工安全审核晋升的官方能力：{}", item.name));
        let slug_base = if item.slug.trim().is_empty() {
            item.name
                .to_ascii_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .collect::<String>()
                .trim_matches('-')
                .to_string()
        } else {
            item.slug.clone()
        };
        let unique_slug = format!("{slug_base}-r{ordinal}");
        let skill_id = format!("sk_{}", unique_slug.replace('-', "_"));
        let install_cmd = if kind == "mcp_http" {
            url.to_string()
        } else {
            format!("wpmmcc-dev skill import --skill-id {unique_slug}")
        };
        let md = format!(
            "---\nname: {}\ndescription: {}\nsource: {}\nkind: {}\ncategory: {}/{}\n---\n\n# {}\n\n{}\n\n- Upstream: {}\n- Verified Entrypoint: `{}`\n",
            unique_slug, description, url, kind, primary, sub, item.name, description, url, install_cmd
        );
        let (can_pub, _, _, gate_failures) =
            super::verify_skill_supply_chain_gates(url, &install_cmd, &md, "active");
        if !can_pub {
            return Err(CloudError::BadRequest(format!(
                "安全门禁拒绝：Skill 未通过防投毒检查: {}",
                gate_failures.join("; ")
            )));
        }
        let dup_sk: Option<String> = conn
            .query_row(
                "SELECT id FROM official_skill_catalog WHERE id = ?1 OR LOWER(slug) = LOWER(?2) OR LOWER(url) = LOWER(?3)",
                params![skill_id, unique_slug, url],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(existing) = dup_sk {
            return Err(CloudError::BadRequest(format!(
                "该 Skill 已存在于官方目录 (`{existing}`)"
            )));
        }
        let sha = sha256_hex(md.as_bytes());
        let agents_json = serde_json::to_string(&vec![
            "claude-code",
            "codex",
            "gemini-cli",
            "cursor",
        ])?;
        let can_publish_flag: i64 = if reviewer_staging { 0 } else { 1 };
        conn.execute(
            "INSERT INTO official_skill_catalog (
                id, slug, name, kind, source_tier, primary_category, subcategory,
                category_label, publisher, url, description, install_cmd,
                skill_markdown, compatible_agents_json, content_sha256,
                lifecycle_state, can_publish, updated_by, updated_at
             ) VALUES (?1, ?2, ?3, ?4, 'official_curated', ?5, ?6, ?7, 'wpmmcc Review Pool', ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                skill_id,
                unique_slug,
                item.name.trim(),
                kind,
                primary,
                sub,
                cat_label,
                url,
                description,
                install_cmd,
                md,
                agents_json,
                sha,
                target_status,
                can_publish_flag,
                admin_actor.actor,
                now
            ],
        )?;
        if reviewer_staging {
            super::record_catalog_review_staging_sqlite(
                &conn,
                "skill",
                &skill_id,
                &admin_actor,
                "1.0.0",
                &sha,
                &now,
            )?;
        }
        (skill_id, sha)
    };

    conn.execute(
        "UPDATE fade_catalog_review_v1
         SET disposition = 'duplicate', reason = ?1, matched_source = ?2
         WHERE source = ?3 AND ordinal = ?4",
        params![
            if reviewer_staging {
                "approved_pending_publish"
            } else {
                "promoted_to_official"
            },
            format!("official:{promoted_id}"),
            src,
            ordinal
        ],
    )?;

    if reviewer_staging {
        let _ = conn.execute(
            "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
             VALUES (?1, ?2, 'catalog.review_pool.stage_approved', ?3, ?4, ?5)",
            params![
                format!("aud_{}", Uuid::new_v4().simple()),
                admin_actor.actor,
                promoted_id,
                json!({
                    "source": src,
                    "ordinal": ordinal,
                    "url": url,
                    "status": "approved_pending_publish",
                    "digest_sha256": promoted_digest,
                })
                .to_string(),
                now
            ],
        );
        return Ok(Json(json!({
            "ok": true,
            "promoted_id": promoted_id,
            "source": src,
            "status": "approved_pending_publish",
            "requires_publisher_release": true,
            "digest_sha256": promoted_digest,
            "approved_version": "1.0.0",
        })));
    }

    let (_, seq, _) = super::bump_catalog_sequence(&conn)?;
    let _ = conn.execute(
        "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
         VALUES (?1, ?2, 'catalog.review_pool.promote', ?3, ?4, ?5)",
        params![
            format!("aud_{}", Uuid::new_v4().simple()),
            admin_actor.actor,
            promoted_id,
            json!({"source": src, "ordinal": ordinal, "url": url, "sequence": seq, "digest_sha256": promoted_digest}).to_string(),
            now
        ],
    );

    Ok(Json(json!({
        "ok": true,
        "promoted_id": promoted_id,
        "source": src,
        "status": "active",
        "sequence": seq,
        "digest_sha256": promoted_digest,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_preserves_public_catalog_and_reconciles_reimports() {
        let mut db = Connection::open_in_memory().unwrap();
        super::super::init_sqlite_official_catalog_tables(&db).unwrap();
        let initial_oss = super::super::curated_oss_seeds().len() as i64;
        let initial_skills = super::super::curated_skill_seeds().len() as i64;
        assert!(initial_oss >= 36);
        assert!(initial_skills >= 24);

        // Insert a dynamically added live OSS item to verify reconciliation tracks live DB rows, not a static constant.
        db.execute(
            "INSERT INTO official_oss_catalog (
                id, slug, name, url, homepage, primary_category, subcategory,
                category_label, subcategory_label, delivery_form, tier,
                recommended_preset, default_port, health_path, license, lang,
                stars, tags, description, status, updated_by, updated_at
             ) VALUES (9991, 'dynamic-live-oss', 'org/dynamic-live', 'https://github.com/org/dynamic-live', '',
                       'ai-agents', 'general', 'AI 与智能体工程', '通用', 'deployable_service', 'L1',
                       'node-ts', 3000, '/health', 'MIT', 'Rust', 100, '', 'Dynamic live test item', 'active', 'test', '2026-12-19T00:00:00Z')",
            [],
        )
        .unwrap();

        let seed = super::super::curated_oss_seeds()[0].url;
        let row = |url: &str| Row {
            id: json!(42),
            name: "sample".into(),
            url: url.into(),
            slug: String::new(),
            kind: String::new(),
        };
        let rows = [
            row(seed),
            row("https://github.com/org/dynamic-live.git"),
            row("https://github.com/Example/Sample.git"),
            row("https://github.com/example/sample/"),
            row("file:///untrusted"),
        ];
        let skill: Row = serde_json::from_value(json!({
            "id":"s1","name":"sample","kind":"skill_md","url":"https://example.org/skill",
            "install_cmd":"discard-me","content_sha256":"truncated"
        }))
        .unwrap();
        let skills = [skill];
        let report = reconcile(&mut db, &rows, &skills).unwrap();
        assert_eq!(
            report["oss"],
            json!({"pending":1,"duplicate":3,"rejected":1,"inserted":5,"total":5})
        );
        assert_eq!(report["skill"]["pending"], 1);
        let again = reconcile(&mut db, &rows, &skills).unwrap();
        assert_eq!(again["oss"]["inserted"], 0);
        assert_eq!(again["skill"]["inserted"], 0);
        for (table, expected) in [
            ("official_oss_catalog", initial_oss + 1),
            ("official_skill_catalog", initial_skills),
        ] {
            let count: i64 = db
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, expected);
        }
        assert_eq!(
            db.query_row("SELECT sequence FROM official_catalog_meta", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
    }
}
