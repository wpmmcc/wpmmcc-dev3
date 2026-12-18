use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

use flate2::read::MultiGzDecoder;
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Deserialize)]
#[serde(untagged)]
enum Bundle {
    Projects(Vec<Row>),
    Skills { items: Vec<Row> },
}

#[derive(Deserialize)]
struct Row {
    id: Value,
    name: String,
    url: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    slug: String,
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
    let id = git.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>();
    if id != blob {
        return Err(format!("{file}: not the pinned baseline blob").into());
    }
    let decoder = MultiGzDecoder::new(bytes.as_slice()).take(128 * 1024 * 1024);
    Ok(serde_json::from_reader(decoder)?)
}

fn canonical_url(raw: &str) -> Option<String> {
    let mut url = reqwest::Url::parse(raw.trim()).ok()?;
    if url.scheme() != "https" || url.host_str().is_none() || !url.username().is_empty()
        || url.password().is_some() || url.query().is_some()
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

pub fn import_baseline(conn: &mut Connection, dir: &Path) -> Result<Value> {
    let Bundle::Projects(projects) = load(dir, "oss-catalog-27458.json.gz", "0e249f1b7c0ece24fcc8b029536839672b7b78f1")? else {
        return Err("unexpected project bundle".into());
    };
    let Bundle::Skills { items } = load(dir, "skill-catalog-7917.json.gz", "7ea7a563c55c5019716fbd031e5449f7809319e4")? else {
        return Err("unexpected skill bundle".into());
    };
    if projects.len() != 27_458 || items.len() != 7_917 {
        return Err("baseline record count mismatch".into());
    }
    reconcile(conn, &projects, &items)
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
            ON fade_catalog_review_v1(disposition, source);"
    )?;
    let oss = super::curated_oss_seeds();
    let ecosystem = super::curated_skill_seeds();
    if oss.len() != 36 || ecosystem.len() != 24 {
        return Err("curated seed inventory changed; reconcile before importing".into());
    }
    let mut report = json!({"baseline": "953a32e296257e8af05ce6b19970e696f459a938"});
    for (source, rows) in [("oss", projects), ("skill", skills)] {
        let mut seen = BTreeMap::new();
        let mut slugs = BTreeMap::new();
        if source == "oss" {
            for seed in &oss {
                if let Some(url) = canonical_url(seed.url) {
                    seen.insert(url, format!("seed:{}", seed.id));
                }
            }
        } else {
            for seed in &ecosystem {
                let reference = format!("seed:{}", seed.id);
                slugs.insert(seed.slug.to_ascii_lowercase(), reference.clone());
                if let Some(url) = canonical_url(seed.url) {
                    seen.insert(url, reference);
                }
            }
        }
        let mut inserted = 0usize;
        let mut insert = tx.prepare(
            "INSERT INTO fade_catalog_review_v1
             (source, ordinal, original_id, name, kind, slug, canonical_url, disposition, reason, matched_source)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) ON CONFLICT(source,ordinal) DO NOTHING"
        )?;
        for (index, row) in rows.iter().enumerate() {
            let url = canonical_url(&row.url);
            let slug = row.slug.trim().to_ascii_lowercase();
            let matched = url.as_ref().and_then(|key| seen.get(key))
                .or_else(|| slugs.get(&slug)).cloned();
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
            inserted += insert.execute(params![
                source, index as i64, row.id.to_string(), row.name, row.kind, slug, url, status, reason, matched
            ])?;
        }
        let mut counts = json!({"pending":0,"duplicate":0,"rejected":0,"inserted":inserted,"total":rows.len()});
        let mut query = tx.prepare("SELECT disposition, COUNT(*) FROM fade_catalog_review_v1 WHERE source=?1 GROUP BY disposition")?;
        let mut cursor = query.query([source])?;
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
        report[source] = counts;
    }
    tx.commit()?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_preserves_public_catalog_and_reconciles_reimports() {
        let mut db = Connection::open_in_memory().unwrap();
        super::super::init_sqlite_official_catalog_tables(&db).unwrap();
        let seed = super::super::curated_oss_seeds()[0].url;
        let row = |url: &str| Row {
            id: json!(42), name: "sample".into(), url: url.into(), slug: String::new(), kind: String::new(),
        };
        let rows = [row(seed), row("https://github.com/Example/Sample.git"),
            row("https://github.com/example/sample/"), row("file:///untrusted")];
        let skill: Row = serde_json::from_value(json!({
            "id":"s1","name":"sample","kind":"skill_md","url":"https://example.org/skill",
            "install_cmd":"discard-me","content_sha256":"truncated"
        })).unwrap();
        let skills = [skill];
        let report = reconcile(&mut db, &rows, &skills).unwrap();
        assert_eq!(report["oss"], json!({"pending":1,"duplicate":2,"rejected":1,"inserted":4,"total":4}));
        assert_eq!(report["skill"]["pending"], 1);
        let again = reconcile(&mut db, &rows, &skills).unwrap();
        assert_eq!(again["oss"]["inserted"], 0);
        assert_eq!(again["skill"]["inserted"], 0);
        for (table, expected) in [("official_oss_catalog", 36), ("official_skill_catalog", 24)] {
            let count: i64 = db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0)).unwrap();
            assert_eq!(count, expected);
        }
        assert_eq!(db.query_row("SELECT sequence FROM official_catalog_meta", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
    }
}
