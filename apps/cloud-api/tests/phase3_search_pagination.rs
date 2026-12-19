//! Phase 3 Track 2A-Cloud (T05 + D5) integration tests:
//! Real server-side search, exact normalized tag filtering, 1-2 char CJK short-word path,
//! permission-first visibility & count isolation, relevance ranking, and query-bound keyset
//! cursor pagination across 55+ templates.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use chrono::{Duration, TimeZone, Utc};
use reqwest::StatusCode;
use rusqlite::params;
use tokio::net::TcpListener;
use uuid::Uuid;

use wpmmcc_cloud_api::{CloudState, build_router, db::CloudDb};

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-phase3-search-{label}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct SeedTemplate<'a> {
    id: &'a str,
    owner_user_id: &'a str,
    slug: &'a str,
    name: &'a str,
    profile: &'a str,
    visibility: &'a str,
    status: &'a str,
    description: &'a str,
    is_official: bool,
    primary_category: &'a str,
    category: &'a str,
    tags: &'a [&'a str],
    upstream_url: &'a str,
    created_at: String,
    updated_at: String,
}

fn insert_seed_template(state: &CloudState, seed: &SeedTemplate<'_>) {
    let conn = state.db.conn.lock().expect("db lock");
    let tags_json = serde_json::to_string(seed.tags).expect("serialize tags");
    conn.execute(
        "INSERT INTO templates (
            id, owner_user_id, slug, name, profile, visibility, latest_version,
            status, file_path, package_sha256, description, review_status,
            security_scan_json, rejection_reason, is_official, primary_category,
            category, tags_json, license, upstream_url, org_id, created_at, updated_at
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, '1.0.0',
            ?7, 'templates/seed.tplpkg', 'deadbeef', ?8, 'approved',
            '{}', '', ?9, ?10,
            ?11, ?12, 'Apache-2.0', ?13, NULL, ?14, ?15
         )",
        params![
            seed.id,
            seed.owner_user_id,
            seed.slug,
            seed.name,
            seed.profile,
            seed.visibility,
            seed.status,
            seed.description,
            if seed.is_official { 1i64 } else { 0i64 },
            seed.primary_category,
            seed.category,
            tags_json,
            seed.upstream_url,
            seed.created_at,
            seed.updated_at,
        ],
    )
    .expect("insert seed template");
}

async fn spawn_test_server(label: &str) -> (TempTestDir, CloudState, String, tokio::task::JoinHandle<()>) {
    let dir = TempTestDir::new(label);
    let db = CloudDb::open_in_memory().expect("open in-memory db");
    let state = CloudState::new(
        db,
        dir.0.join("storage"),
        "test-billing-secret".to_string(),
        "test-internal-secret".to_string(),
        "test-cdn-secret".to_string(),
        "test-admin-secret".to_string(),
    )
    .expect("build cloud state")
    .with_rate_limit_per_min(10_000);

    let router = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (dir, state, format!("http://{addr}"), handle)
}

async fn register_user(client: &reqwest::Client, base: &str, email: &str) -> (String, String) {
    let resp: serde_json::Value = client
        .post(format!("{base}/v1/auth/register"))
        .json(&serde_json::json!({
            "email": email,
            "password": "TestPassword!2026"
        }))
        .send()
        .await
        .expect("register request")
        .json()
        .await
        .expect("register json");
    assert_eq!(resp["ok"], true, "register failed: {resp}");
    (
        resp["user_id"].as_str().unwrap().to_string(),
        resp["access_token"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn phase3_t05_search_exact_tag_cjk_short_query_visibility_and_full_55_cursor_pagination() {
    let (_dir, state, base, handle) = spawn_test_server("t05-main").await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let (author_uid, _author_tok) = register_user(&client, &base, "author@example.test").await;
    let (grantee_uid, grantee_tok) = register_user(&client, &base, "grantee@example.test").await;
    let (_other_uid, other_tok) = register_user(&client, &base, "other@example.test").await;

    // Base timestamp for deterministic ordering across 55 visible templates.
    // Item #01 is newest, item #55 is oldest (strictly past the default page size of 50!).
    let base_ts = Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap();

    let mut expected_visible_ids: HashSet<String> = HashSet::new();

    for idx in 1..=55usize {
        // Assign monotonically decreasing timestamps so item #55 sits at position 55
        // (outside the first page of 50 when browsing without filters).
        // Deliberately give items #10 and #11 identical timestamps to verify stable id tie-breaking.
        let minutes_offset = if idx == 11 { 10 } else { idx as i64 };
        let ts = (base_ts - Duration::minutes(minutes_offset)).to_rfc3339();
        let id = format!("tpl_vis_{idx:03}");
        let slug = format!("catalog-item-{idx:03}");

        let (name, description, tags, upstream_url, is_official, primary_cat, cat): (
            String,
            String,
            Vec<&str>,
            &str,
            bool,
            &str,
            &str,
        ) = match idx {
            1 => (
                "Django Commerce Starter".to_string(),
                "Python web store built with Django ORM".to_string(),
                vec!["django", "python", "batch55"],
                "https://github.com/example/django-commerce",
                false,
                "web-content",
                "commerce-cms",
            ),
            2 => (
                "Go Microservice Kit".to_string(),
                "High throughput backend template".to_string(),
                vec![" Go ", "backend", "batch55"],
                "https://github.com/example/go-micro",
                false,
                "app-backend",
                "fullstack",
            ),
            3 => (
                "Golang CLI Skeleton".to_string(),
                "Command-line scaffold in Go ecosystem".to_string(),
                vec!["golang", "cli", "batch55"],
                "https://github.com/example/golang-cli",
                false,
                "automation-ops",
                "automation",
            ),
            4 => (
                "智能订单履约中心".to_string(),
                "面向电商零售的实时结算与发货编排".to_string(),
                vec!["电商", "订单", "batch55"],
                "https://github.com/example/order-hub",
                true,
                "web-content",
                "commerce-cms",
            ),
            5 => (
                "Enterprise Fulfillment Engine".to_string(),
                "支持多渠道订单对账、退单审计与库存回补".to_string(),
                vec!["erp", "batch55"],
                "https://github.com/example/fulfillment",
                false,
                "app-backend",
                "admin-saas",
            ),
            6 => (
                "Description Only Match Target".to_string(),
                "Contains rare token zenith-telemetry-collector in description only".to_string(),
                vec!["observability", "batch55"],
                "https://github.com/example/obs-kit",
                false,
                "automation-ops",
                "automation",
            ),
            7 => (
                "Upstream Match Target".to_string(),
                "Plain description".to_string(),
                vec!["upstream-test", "batch55"],
                "https://github.com/acme-widgets/aurora-upstream-repo",
                false,
                "app-backend",
                "fullstack",
            ),
            55 => (
                "Deep Page FiftyFive Phoenix".to_string(),
                "Item #55 sits beyond the first 50 rows with unique needle nebula-item55-only"
                    .to_string(),
                vec!["nebula55", "deep-tail", "batch55"],
                "https://github.com/example/nebula-item55",
                false,
                "ai-agents",
                "rag",
            ),
            _ => (
                format!("Standard Template {idx:03}"),
                format!("General catalog starter number {idx:03}"),
                vec!["starter", "batch55"],
                "https://github.com/example/standard-starter",
                idx <= 5,
                "web-content",
                "fullstack",
            ),
        };

        insert_seed_template(
            &state,
            &SeedTemplate {
                id: &id,
                owner_user_id: &author_uid,
                slug: &slug,
                name: &name,
                profile: "web",
                visibility: "free_public",
                status: "active",
                description: &description,
                is_official,
                primary_category: primary_cat,
                category: cat,
                tags: &tags,
                upstream_url,
                created_at: ts.clone(),
                updated_at: ts,
            },
        );
        expected_visible_ids.insert(id);
    }

    // Seed non-visible items that MUST NEVER leak into anonymous/unprivileged results or total_visible:
    // 1) Draft template matching unique keyword + "订单" + tag "go"
    let hidden_ts = (base_ts + Duration::minutes(10)).to_rfc3339();
    insert_seed_template(
        &state,
        &SeedTemplate {
            id: "tpl_hidden_draft",
            owner_user_id: &author_uid,
            slug: "secret-draft-order",
            name: "Secret Draft 订单 nebula-item55-only",
            profile: "web",
            visibility: "free_public",
            status: "draft",
            description: "top-secret-draft-only-token",
            is_official: false,
            primary_category: "web-content",
            category: "cms",
            tags: &["go", "nebula55"],
            upstream_url: "https://github.com/example/secret-draft",
            created_at: hidden_ts.clone(),
            updated_at: hidden_ts.clone(),
        },
    );
    // 2) Suspended/delisted template
    insert_seed_template(
        &state,
        &SeedTemplate {
            id: "tpl_hidden_delisted",
            owner_user_id: &author_uid,
            slug: "delisted-go-kit",
            name: "Delisted Go 订单 Kit",
            profile: "web",
            visibility: "free_public",
            status: "suspended",
            description: "top-secret-delisted-token",
            is_official: false,
            primary_category: "web-content",
            category: "cms",
            tags: &["go"],
            upstream_url: "https://github.com/example/delisted",
            created_at: hidden_ts.clone(),
            updated_at: hidden_ts.clone(),
        },
    );
    // 3) Active designated_paid template granted ONLY to `grantee_uid` (unauthorized for anon & other_uid)
    insert_seed_template(
        &state,
        &SeedTemplate {
            id: "tpl_paid_private",
            owner_user_id: &author_uid,
            slug: "vip-paid-order-kit",
            name: "VIP Private 订单 Paid Kit",
            profile: "web",
            visibility: "designated_paid",
            status: "active",
            description: "vip-private-paid-only-token",
            is_official: false,
            primary_category: "app-backend",
            category: "admin-saas",
            tags: &["go", "vip"],
            upstream_url: "https://github.com/example/vip-paid",
            created_at: hidden_ts.clone(),
            updated_at: hidden_ts.clone(),
        },
    );
    {
        let conn = state.db.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO template_grants (template_id, grantee_user_id, grant_source, granted_at, revoked_at)
             VALUES ('tpl_paid_private', ?1, 'manual', ?2, NULL)",
            params![grantee_uid, hidden_ts],
        )
        .expect("grant vip template");
    }

    // =========================================================================
    // 1. Default page of 50 does NOT contain item #55, yet total_visible == 55
    // =========================================================================
    let default_page: serde_json::Value = client
        .get(format!("{base}/v1/templates"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(default_page["ok"], true);
    assert_eq!(default_page["templates"].as_array().unwrap().len(), 50);
    assert_eq!(default_page["total_visible"], 55);
    assert_eq!(default_page["has_more"], true);
    assert!(default_page["next_cursor"].as_str().is_some());
    assert!(
        !default_page["templates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["id"] == "tpl_vis_055"),
        "item #55 should sit past the default first page of 50"
    );

    // =========================================================================
    // 2. Searching item #55 by unique name, description, or tag finds it on page 1
    // =========================================================================
    let search_55_desc: serde_json::Value = client
        .get(format!("{base}/v1/templates?q=  NEBULA-ITEM55-ONLY  "))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(search_55_desc["templates"].as_array().unwrap().len(), 1);
    assert_eq!(search_55_desc["templates"][0]["id"], "tpl_vis_055");
    assert_eq!(search_55_desc["total_visible"], 1);
    assert_eq!(search_55_desc["has_more"], false);

    let search_55_name: serde_json::Value = client
        .get(format!(
            "{base}/v1/templates?q=%20Deep%20%20%20Page%20FiftyFive%20Phoenix%20"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(search_55_name["templates"].as_array().unwrap().len(), 1);
    assert_eq!(search_55_name["templates"][0]["id"], "tpl_vis_055");
    assert_eq!(search_55_name["total_visible"], 1);

    let search_55_tag: serde_json::Value = client
        .get(format!("{base}/v1/templates?tag=NEBULA55"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(search_55_tag["templates"].as_array().unwrap().len(), 1);
    assert_eq!(search_55_tag["templates"][0]["id"], "tpl_vis_055");
    assert_eq!(search_55_tag["total_visible"], 1);

    // =========================================================================
    // 3. Exact normalized tag filter: tag=go matches ONLY `go`, NEVER `django` or `golang`
    // =========================================================================
    let tag_go: serde_json::Value = client
        .get(format!("{base}/v1/templates?tag=go"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let go_ids: Vec<&str> = tag_go["templates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        go_ids,
        vec!["tpl_vis_002"],
        "tag=go MUST match only exact tag 'go' (trimmed/case-insensitive), never 'django', 'golang', draft, delisted, or unauthorized paid"
    );
    assert_eq!(tag_go["total_visible"], 1);

    // =========================================================================
    // 4. 2-char Chinese/CJK short-word search (`订单`) matches accurately
    // =========================================================================
    let cjk_resp: serde_json::Value = client
        .get(format!("{base}/v1/templates"))
        .query(&[("q", "订单")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cjk_ids: Vec<&str> = cjk_resp["templates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["id"].as_str().unwrap())
        .collect();
    assert_eq!(cjk_ids, vec!["tpl_vis_004", "tpl_vis_005"]);
    assert_eq!(cjk_resp["total_visible"], 2);

    // Description-only & upstream_url matches
    let desc_only: serde_json::Value = client
        .get(format!("{base}/v1/templates"))
        .query(&[("q", "zenith-telemetry-collector")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(desc_only["templates"].as_array().unwrap().len(), 1);
    assert_eq!(desc_only["templates"][0]["id"], "tpl_vis_006");

    let upstream_match: serde_json::Value = client
        .get(format!("{base}/v1/templates"))
        .query(&[("q", "aurora-upstream-repo")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(upstream_match["templates"].as_array().unwrap().len(), 1);
    assert_eq!(upstream_match["templates"][0]["id"], "tpl_vis_007");

    // =========================================================================
    // 5. Permission-first visibility isolation: draft, delisted, and unauthorized
    //    designated_paid templates NEVER appear in results or total_visible
    // =========================================================================
    for secret_q in [
        "top-secret-draft-only-token",
        "top-secret-delisted-token",
        "vip-private-paid-only-token",
    ] {
        let anon_res: serde_json::Value = client
            .get(format!("{base}/v1/templates"))
            .query(&[("q", secret_q)])
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(anon_res["templates"].as_array().unwrap().len(), 0);
        assert_eq!(anon_res["total_visible"], 0);

        let other_res: serde_json::Value = client
            .get(format!("{base}/v1/templates"))
            .bearer_auth(&other_tok)
            .query(&[("q", secret_q)])
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(other_res["templates"].as_array().unwrap().len(), 0);
        assert_eq!(other_res["total_visible"], 0);
    }

    // Explicitly granted user CAN see `tpl_paid_private` (total_visible == 56), still not draft/delisted
    let grantee_vip: serde_json::Value = client
        .get(format!("{base}/v1/templates"))
        .bearer_auth(&grantee_tok)
        .query(&[("q", "vip-private-paid-only-token")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(grantee_vip["templates"].as_array().unwrap().len(), 1);
    assert_eq!(grantee_vip["templates"][0]["id"], "tpl_paid_private");
    assert_eq!(grantee_vip["total_visible"], 1);

    let grantee_all: serde_json::Value = client
        .get(format!("{base}/v1/templates?limit=24"))
        .bearer_auth(&grantee_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(grantee_all["total_visible"], 56);

    // =========================================================================
    // 6. Full cursor pagination across all 55 visible items (limit=12):
    //    returns 55 unique items, zero duplicates, zero drops
    // =========================================================================
    let mut collected_ids: Vec<String> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut cursor: Option<String> = None;
    let mut page_count = 0usize;
    let mut first_page_cursor: Option<String> = None;

    loop {
        page_count += 1;
        assert!(page_count <= 10, "pagination loop exceeded expected page count");
        let mut req = client
            .get(format!("{base}/v1/templates"))
            .query(&[("limit", "12")]);
        if let Some(ref cur) = cursor {
            req = req.query(&[("cursor", cur.as_str())]);
        }
        let page: serde_json::Value = req.send().await.unwrap().json().await.unwrap();
        assert_eq!(page["ok"], true);
        assert_eq!(page["total_visible"], 55);

        let items = page["templates"].as_array().unwrap();
        assert!(items.len() <= 12);
        for item in items {
            let id = item["id"].as_str().unwrap().to_string();
            assert!(
                seen_ids.insert(id.clone()),
                "duplicate template {id} returned during cursor pagination"
            );
            collected_ids.push(id);
        }

        let has_more = page["has_more"].as_bool().unwrap();
        let next_cur = page["next_cursor"].as_str().map(ToString::to_string);
        if page_count == 1 {
            first_page_cursor = next_cur.clone();
        }
        if has_more {
            assert!(next_cur.is_some(), "has_more=true must provide next_cursor");
            cursor = next_cur;
        } else {
            assert!(next_cur.is_none(), "has_more=false must have null next_cursor");
            break;
        }
    }

    assert_eq!(page_count, 5, "55 items at limit=12 should span 5 pages (12+12+12+12+7)");
    assert_eq!(collected_ids.len(), 55);
    assert_eq!(seen_ids, expected_visible_ids);

    // =========================================================================
    // 7. Query-bound cursor validation: reusing a browse cursor under different
    //    filter parameters fails cleanly with 400 BAD_REQUEST
    // =========================================================================
    let stale_cur = first_page_cursor.expect("first page cursor");
    let mismatched_cursor_resp = client
        .get(format!("{base}/v1/templates"))
        .query(&[("q", "订单"), ("cursor", stale_cur.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(mismatched_cursor_resp.status(), StatusCode::BAD_REQUEST);

    handle.abort();
}

#[tokio::test]
async fn phase3_t05_search_relevance_ranking_and_ranked_cursor_pagination() {
    let (_dir, state, base, handle) = spawn_test_server("t05-ranking").await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let (author_uid, _) = register_user(&client, &base, "rank@example.test").await;

    // Give description match the NEWEST updated_at and exact match the OLDEST updated_at
    // so we prove relevance rank beats recency, and ties break by (updated_at DESC, id DESC).
    let t1 = "2026-06-01T10:00:00Z".to_string();
    let t2 = "2026-06-01T11:00:00Z".to_string();
    let t3 = "2026-06-01T12:00:00Z".to_string();
    let t4 = "2026-06-01T13:00:00Z".to_string();

    // Rank 5: description-only match (newest timestamp!)
    insert_seed_template(
        &state,
        &SeedTemplate {
            id: "tpl_r5_desc",
            owner_user_id: &author_uid,
            slug: "misc-tool",
            name: "Misc Tool",
            profile: "web",
            visibility: "free_public",
            status: "active",
            description: "Integrates with phoenix workflow engine",
            is_official: true,
            primary_category: "web-content",
            category: "fullstack",
            tags: &["misc"],
            upstream_url: "https://github.com/example/misc",
            created_at: t4.clone(),
            updated_at: t4.clone(),
        },
    );
    // Rank 2: exact tag match
    insert_seed_template(
        &state,
        &SeedTemplate {
            id: "tpl_r2_tag",
            owner_user_id: &author_uid,
            slug: "elixir-starter",
            name: "Elixir Web Starter",
            profile: "web",
            visibility: "free_public",
            status: "active",
            description: "Starter kit",
            is_official: false,
            primary_category: "web-content",
            category: "fullstack",
            tags: &["Phoenix", "elixir"],
            upstream_url: "https://github.com/example/elixir",
            created_at: t3.clone(),
            updated_at: t3.clone(),
        },
    );
    // Rank 1: prefix name/slug match (two ties with same updated_at -> id DESC breaks tie)
    insert_seed_template(
        &state,
        &SeedTemplate {
            id: "tpl_r1_prefix_a",
            owner_user_id: &author_uid,
            slug: "phoenix-admin",
            name: "Phoenix Admin",
            profile: "web",
            visibility: "free_public",
            status: "active",
            description: "Admin panel",
            is_official: false,
            primary_category: "web-content",
            category: "fullstack",
            tags: &["admin"],
            upstream_url: "https://github.com/example/phoenix-admin",
            created_at: t2.clone(),
            updated_at: t2.clone(),
        },
    );
    insert_seed_template(
        &state,
        &SeedTemplate {
            id: "tpl_r1_prefix_b",
            owner_user_id: &author_uid,
            slug: "phoenix-blog",
            name: "Phoenix Blog",
            profile: "web",
            visibility: "free_public",
            status: "active",
            description: "Blog engine",
            is_official: false,
            primary_category: "web-content",
            category: "fullstack",
            tags: &["blog"],
            upstream_url: "https://github.com/example/phoenix-blog",
            created_at: t2.clone(),
            updated_at: t2.clone(),
        },
    );
    // Rank 0: exact name/slug match (oldest timestamp, non-official — must STILL rank #1!)
    insert_seed_template(
        &state,
        &SeedTemplate {
            id: "tpl_r0_exact",
            owner_user_id: &author_uid,
            slug: "phoenix",
            name: "Phoenix",
            profile: "web",
            visibility: "free_public",
            status: "active",
            description: "Core framework",
            is_official: false,
            primary_category: "web-content",
            category: "fullstack",
            tags: &["core"],
            upstream_url: "https://github.com/example/phoenix",
            created_at: t1.clone(),
            updated_at: t1.clone(),
        },
    );

    // Paginate with limit=2 over ranked search results
    let mut ranked_ids = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut req = client
            .get(format!("{base}/v1/templates"))
            .query(&[("q", "phoenix"), ("limit", "2")]);
        if let Some(ref cur) = cursor {
            req = req.query(&[("cursor", cur.as_str())]);
        }
        let page: serde_json::Value = req.send().await.unwrap().json().await.unwrap();
        assert_eq!(page["total_visible"], 5);
        for item in page["templates"].as_array().unwrap() {
            ranked_ids.push(item["id"].as_str().unwrap().to_string());
        }
        if page["has_more"].as_bool().unwrap() {
            cursor = page["next_cursor"].as_str().map(ToString::to_string);
            assert!(cursor.is_some());
        } else {
            break;
        }
    }

    assert_eq!(
        ranked_ids,
        vec![
            "tpl_r0_exact",
            "tpl_r1_prefix_b",
            "tpl_r1_prefix_a",
            "tpl_r2_tag",
            "tpl_r5_desc",
        ],
        "exact match must outrank prefix (tie-broken by id DESC), tag match, and description match across cursor pages"
    );

    // Also verify offline Postgres 0026 pg_trgm migration parity
    wpmmcc_cloud_api::pg_store::validate_pg_schema_parity()
        .expect("pg_trgm 0026 migration parity check must pass");

    handle.abort();
}
