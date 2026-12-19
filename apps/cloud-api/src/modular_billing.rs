//! v2.0 Modular On-Demand Project Entitlements (Seats + Granular Permissions) & Separate >= 1 GB Traffic Top-Up.
//!
//! Pricing & Governance Rules:
//! - Replaces rigid single-bundle pricing with user-selected project seats + permissions:
//!   `dev` (开发), `test` (测试), `preview` (预览), `deploy` (部署), `project_template` (项目模板打包与分享).
//!   More seats + more permission modules = higher dynamic price.
//! - Cross-device sync defaults to direct P2P (`iroh`); metered traffic is consumed during P2P
//!   signaling/initialization and when direct P2P cannot punch through NAT.
//! - Traffic is recharged separately, strictly `>= 1 GB` (`1,073,741,824` bytes) minimum per top-up.
//! - Full & cumulative partial refunds atomically revoke modular grants / traffic batches, recompute
//!   project `seat_limit` & `enabled_permissions` from remaining active paid orders, and prune revoked
//!   member permissions.

use axum::{
    Json,
    extract::{Path as AxumPath, State},
    http::HeaderMap,
    response::IntoResponse,
};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    CloudError, CloudState, auth,
    db::{MAX_MEMBERS_PER_SHARED_PROJECT, next_ledger_id},
};

pub const ONE_GB_BYTES: i64 = 1_073_741_824;
pub const VALID_PERMISSIONS: &[&str] = &["dev", "test", "preview", "deploy", "project_template"];

#[derive(Debug, Clone, Deserialize)]
pub struct ModularQuoteReq {
    /// `project_modular` | `traffic_topup`
    pub plan_type: String,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub seat_count: Option<i64>,
    #[serde(default)]
    pub permissions: Option<Vec<String>>,
    #[serde(default)]
    pub traffic_gb: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct QuoteBreakdownLine {
    pub code: String,
    pub label: String,
    pub amount_cents: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModularQuoteResp {
    pub ok: bool,
    pub plan_type: String,
    pub currency: String,
    pub total_amount_cents: i64,
    pub seat_count: Option<i64>,
    pub permissions: Vec<String>,
    pub traffic_gb: Option<i64>,
    pub traffic_bytes: Option<i64>,
    pub breakdown: Vec<QuoteBreakdownLine>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateMemberPermissionsReq {
    pub permissions: Vec<String>,
}

pub fn normalize_permissions(raw: &[String]) -> Result<Vec<String>, CloudError> {
    let mut out = Vec::new();
    for p in raw {
        let clean = p.trim().to_ascii_lowercase();
        if clean.is_empty() {
            continue;
        }
        if !VALID_PERMISSIONS.contains(&clean.as_str()) {
            return Err(CloudError::BadRequest(format!(
                "不支持的项目权限模块 `{clean}`（可选：dev / test / preview / deploy / project_template）"
            )));
        }
        if !out.contains(&clean) {
            out.push(clean);
        }
    }
    if out.is_empty() {
        return Err(CloudError::BadRequest(
            "请至少勾选 1 项项目权限模块（如 dev 开发权限）".to_string(),
        ));
    }
    Ok(out)
}

pub fn compute_modular_quote(req: &ModularQuoteReq) -> Result<ModularQuoteResp, CloudError> {
    let prov = crate::billing::normalize_provider(req.provider.as_deref())?;
    let is_cny = matches!(prov.as_str(), "alipay" | "wechat_pay");
    let currency = if is_cny { "CNY" } else { "USD" }.to_string();

    match req.plan_type.trim() {
        "traffic_topup" | "traffic_topup_gb" => {
            let gb = req.traffic_gb.unwrap_or(0);
            if gb < 1 {
                return Err(CloudError::BadRequest(
                    "跨设备通信流量必须独立充值且至少 1 GB 起充".to_string(),
                ));
            }
            if gb > 100_000 {
                return Err(CloudError::BadRequest(
                    "单笔流量充值上限为 100,000 GB".to_string(),
                ));
            }
            let unit = if is_cny { 150 } else { 20 }; // ¥1.50/GB or $0.20/GB
            let total = gb * unit;
            let bytes = gb
                .checked_mul(ONE_GB_BYTES)
                .ok_or_else(|| CloudError::BadRequest("流量字节数溢出".to_string()))?;
            Ok(ModularQuoteResp {
                ok: true,
                plan_type: "traffic_topup".to_string(),
                currency,
                total_amount_cents: total,
                seat_count: None,
                permissions: Vec::new(),
                traffic_gb: Some(gb),
                traffic_bytes: Some(bytes),
                breakdown: vec![QuoteBreakdownLine {
                    code: "traffic_gb".into(),
                    label: format!("跨设备 P2P 握手与中转兜底流量 ({gb} GB)"),
                    amount_cents: total,
                }],
            })
        }
        "project_modular" => {
            let seats = req.seat_count.unwrap_or(0);
            if !(1..=1000).contains(&seats) {
                return Err(CloudError::BadRequest(
                    "项目成员席位数须在 1 ~ 1000 之间".to_string(),
                ));
            }
            let perms = normalize_permissions(req.permissions.as_deref().unwrap_or(&[]))?;
            let mut breakdown = Vec::new();
            let seat_unit = if is_cny { 1400 } else { 200 };
            let seat_cost = seats * seat_unit;
            breakdown.push(QuoteBreakdownLine {
                code: "base_seats".into(),
                label: format!("项目成员席位 ({seats} 人)"),
                amount_cents: seat_cost,
            });
            let mut total = seat_cost;
            for p in &perms {
                let (label, cost) = match p.as_str() {
                    "dev" => (
                        "开发协同权限 (dev)",
                        seats * if is_cny { 1000 } else { 150 },
                    ),
                    "test" => (
                        "测试与 Bug 协同权限 (test)",
                        seats * if is_cny { 700 } else { 100 },
                    ),
                    "preview" => (
                        "预览与隧道域名权限 (preview)",
                        seats * if is_cny { 700 } else { 100 },
                    ),
                    "deploy" => (
                        "多环境容器部署权限 (deploy)",
                        seats * if is_cny { 1400 } else { 200 },
                    ),
                    "project_template" => (
                        "项目级模板打包与分享权限 (project_template)",
                        (if is_cny { 2000 } else { 300 })
                            + seats * if is_cny { 700 } else { 100 },
                    ),
                    _ => unreachable!(),
                };
                total += cost;
                breakdown.push(QuoteBreakdownLine {
                    code: p.clone(),
                    label: label.to_string(),
                    amount_cents: cost,
                });
            }
            Ok(ModularQuoteResp {
                ok: true,
                plan_type: "project_modular".to_string(),
                currency,
                total_amount_cents: total,
                seat_count: Some(seats),
                permissions: perms,
                traffic_gb: None,
                traffic_bytes: None,
                breakdown,
            })
        }
        other => Err(CloudError::BadRequest(format!(
            "不支持的按需计费类型: {other}"
        ))),
    }
}

pub async fn quote_modular_billing(
    State(_state): State<CloudState>,
    Json(req): Json<ModularQuoteReq>,
) -> Result<impl IntoResponse, CloudError> {
    let plan = req.plan_type.trim();
    if matches!(
        plan,
        "project_modular" | "membership_annual_15usd" | "seat" | "app_host"
    ) || req.seat_count.is_some()
        || req.permissions.is_some()
    {
        return Err(CloudError::LegacyModularRetired(
            "旧版个人会员、共享项目席位与权限模块报价已下线，个人功能全面免费不限量，仅官方中继流量支持按量报价".into(),
        ));
    }
    let quote = compute_modular_quote(&req)?;
    Ok(Json(quote))
}

/// Returns `true` when `proj_id` has an active v2.0 modular project entitlement (`seat_limit >= 1`).
pub fn has_modular_project_entitlement_sqlite(
    conn: &Connection,
    proj_id: &str,
) -> Result<bool, CloudError> {
    let seats: Option<i64> = conn
        .query_row(
            "SELECT seat_limit FROM shared_project_entitlements WHERE shared_project_id = ?1",
            params![proj_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(seats.is_some_and(|s| s >= 1))
}

/// Returns `true` when `user_id` holds an active paid v2.0 separate `>= 1 GB` traffic top-up batch.
pub fn has_modular_traffic_topup_sqlite(
    conn: &Connection,
    user_id: &str,
) -> Result<bool, CloudError> {
    let cnt: i64 = conn.query_row(
        "SELECT COUNT(*)
         FROM quota_topup_batches b
         JOIN modular_orders_meta m ON m.order_id = b.order_id
         WHERE b.user_id = ?1
           AND b.status = 'active'
           AND b.remaining_bytes > 0
           AND m.plan_type = 'traffic_topup'",
        params![user_id],
        |r| r.get(0),
    )?;
    Ok(cnt > 0)
}

/// Returns `true` when `user_id` is authorized to publish/share `.tplpkg` Project Templates to the cloud:
/// - Either holds a legacy annual Pro grant (`included_bytes > 0` or `membership_annual_15usd`),
/// - Or holds `project_template` in at least one active shared project where they are owner/member.
pub fn user_has_project_template_permission_sqlite(
    conn: &Connection,
    user_id: &str,
) -> Result<bool, CloudError> {
    let legacy_grants: i64 = conn.query_row(
        "SELECT COUNT(*)
         FROM membership_grants
         WHERE user_id = ?1
           AND status = 'active'
           AND included_bytes > 0",
        params![user_id],
        |r| r.get(0),
    )?;
    if legacy_grants > 0 {
        return Ok(true);
    }
    // Also check memberships table for legacy direct seeds in unit tests without membership_grants rows
    let total_grants: i64 = conn.query_row(
        "SELECT COUNT(*) FROM membership_grants WHERE user_id = ?1",
        params![user_id],
        |r| r.get(0),
    )?;
    if total_grants == 0 && crate::db::is_user_active_paid_member(conn, user_id)? {
        return Ok(true);
    }

    let mut stmt = conn.prepare(
        "SELECT spm.shared_project_id, spm.role, spm.permissions_json
         FROM shared_project_members spm
         WHERE spm.user_id = ?1",
    )?;
    let rows = stmt
        .query_map(params![user_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (pid, role, raw_p) in rows {
        let (_, proj_perms) = get_project_entitlements_sqlite(conn, &pid)?;
        if !proj_perms.iter().any(|p| p == "project_template") {
            continue;
        }
        if role == "owner" {
            return Ok(true);
        }
        if let Some(s) = raw_p
            && let Ok(mperms) = serde_json::from_str::<Vec<String>>(&s)
            && mperms.iter().any(|p| p == "project_template")
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn get_project_entitlements_sqlite(
    conn: &Connection,
    proj_id: &str,
) -> Result<(i64, Vec<String>), CloudError> {
    let row: Option<(i64, String)> = conn
        .query_row(
            "SELECT seat_limit, permissions_json FROM shared_project_entitlements WHERE shared_project_id = ?1",
            params![proj_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((seats, pjson)) = row {
        let perms: Vec<String> = serde_json::from_str(&pjson)
            .unwrap_or_else(|_| vec!["dev".into(), "preview".into()]);
        Ok((seats.max(1), perms))
    } else {
        Ok((
            MAX_MEMBERS_PER_SHARED_PROJECT,
            vec![
                "dev".into(),
                "test".into(),
                "preview".into(),
                "deploy".into(),
                "project_template".into(),
            ],
        ))
    }
}

pub fn get_member_permissions_sqlite(
    conn: &Connection,
    proj_id: &str,
    user_id: &str,
    role: &str,
) -> Vec<String> {
    let proj_perms = get_project_entitlements_sqlite(conn, proj_id)
        .map(|(_, p)| p)
        .unwrap_or_else(|_| vec!["dev".into(), "preview".into()]);
    if role == "owner" {
        return proj_perms;
    }
    let raw: Option<String> = conn
        .query_row(
            "SELECT permissions_json FROM shared_project_members WHERE shared_project_id = ?1 AND user_id = ?2",
            params![proj_id, user_id],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    let parsed = raw
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["dev".into(), "preview".into()]);
    let filtered: Vec<String> = parsed
        .into_iter()
        .filter(|p| proj_perms.contains(p))
        .collect();
    if filtered.is_empty() {
        proj_perms.into_iter().take(1).collect()
    } else {
        filtered
    }
}

type ModularOrderMetaRow = (String, Option<String>, Option<String>, Option<i64>, String, Option<i64>);

pub fn settle_modular_order_sqlite(
    tx: &Transaction<'_>,
    order_id: &str,
    user_id: &str,
    now_str: &str,
) -> Result<bool, CloudError> {
    let meta: Option<ModularOrderMetaRow> = tx
        .query_row(
            "SELECT plan_type, shared_project_id, project_name, seat_count, permissions_json, traffic_gb
             FROM modular_orders_meta
             WHERE order_id = ?1",
            params![order_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    let Some((plan_type, shared_proj_id, proj_name, seat_count, perms_json, traffic_gb)) = meta
    else {
        return Ok(false);
    };

    if plan_type == "traffic_topup" {
        let gb = traffic_gb.unwrap_or(1).max(1);
        let add_bytes = gb.saturating_mul(ONE_GB_BYTES);
        let batch_id = next_ledger_id("bat");
        tx.execute(
            "INSERT OR IGNORE INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?4, 0, 'active', ?5, NULL)",
            params![batch_id, user_id, order_id, add_bytes, now_str],
        )?;
        return Ok(true);
    }

    if plan_type == "project_modular" {
        let seats = seat_count.unwrap_or(5).max(1);
        let perms: Vec<String> = serde_json::from_str(&perms_json)
            .unwrap_or_else(|_| vec!["dev".into()]);
        let perms_clean = serde_json::to_string(&perms).unwrap_or_else(|_| "[\"dev\"]".into());

        // Grant paid project capability status (0 included traffic bytes — traffic is recharged separately >= 1 GB!)
        let grant_id = next_ledger_id("mgr");
        tx.execute(
            "INSERT OR IGNORE INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
             VALUES (?1, ?2, ?3, 365, 0, 0, 'active', ?4, NULL)",
            params![grant_id, user_id, order_id, now_str],
        )?;

        let target_pid = if let Some(pid) = shared_proj_id.filter(|s| !s.trim().is_empty()) {
            let exists: Option<String> = tx
                .query_row(
                    "SELECT owner_user_id FROM shared_projects WHERE id = ?1",
                    params![pid],
                    |r| r.get(0),
                )
                .optional()?;
            if exists.is_some() {
                pid
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        let final_pid = if !target_pid.is_empty() {
            target_pid
        } else {
            let new_pid = format!("shr_{}", &Uuid::new_v4().simple().to_string()[..12]);
            let pname = proj_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("按需定制项目");
            tx.execute(
                "INSERT INTO shared_projects (id, owner_user_id, name, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![new_pid, user_id, pname, now_str],
            )?;
            tx.execute(
                "INSERT INTO shared_project_members (shared_project_id, user_id, role, node_id, direct_addrs_json, last_seen_at, permissions_json)
                 VALUES (?1, ?2, 'owner', '', '[]', NULL, ?3)",
                params![new_pid, user_id, perms_clean],
            )?;
            new_pid
        };

        // Persist resolved shared_project_id back into modular_orders_meta so future refunds trace cleanly!
        tx.execute(
            "UPDATE modular_orders_meta SET shared_project_id = ?2 WHERE order_id = ?1",
            params![order_id, final_pid],
        )?;

        // Union permissions & max seat_limit across all active paid modular orders on this project
        let (eff_seats, eff_perms, last_oid) =
            recompute_project_entitlements_from_active_orders(tx, &final_pid)?
                .unwrap_or((seats, perms, order_id.to_string()));
        let eff_perms_json =
            serde_json::to_string(&eff_perms).unwrap_or_else(|_| perms_clean.clone());

        tx.execute(
            "INSERT INTO shared_project_entitlements (shared_project_id, seat_limit, permissions_json, last_order_id, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(shared_project_id) DO UPDATE SET
               seat_limit = excluded.seat_limit,
               permissions_json = excluded.permissions_json,
               last_order_id = excluded.last_order_id,
               updated_at = excluded.updated_at",
            params![final_pid, eff_seats, eff_perms_json, last_oid, now_str],
        )?;
        tx.execute(
            "UPDATE shared_project_members SET permissions_json = ?3
             WHERE shared_project_id = ?1 AND user_id = ?2",
            params![final_pid, user_id, eff_perms_json],
        )?;
        return Ok(true);
    }

    Ok(false)
}

fn recompute_project_entitlements_from_active_orders(
    tx: &Transaction<'_>,
    proj_id: &str,
) -> Result<Option<(i64, Vec<String>, String)>, CloudError> {
    let mut stmt = tx.prepare(
        "SELECT m.order_id, COALESCE(m.seat_count, 1), m.permissions_json
         FROM modular_orders_meta m
         JOIN billing_orders o ON o.order_id = m.order_id
         WHERE m.shared_project_id = ?1
           AND m.plan_type = 'project_modular'
           AND o.status IN ('paid', 'refund_pending')
         ORDER BY COALESCE(o.paid_at, o.created_at) DESC, m.order_id DESC",
    )?;
    let rows = stmt
        .query_map(params![proj_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if rows.is_empty() {
        return Ok(None);
    }
    let last_oid = rows[0].0.clone();
    let mut max_seats = 1i64;
    let mut union_perms: Vec<String> = Vec::new();
    for (_, s, pjson) in rows {
        max_seats = max_seats.max(s.max(1));
        if let Ok(ps) = serde_json::from_str::<Vec<String>>(&pjson) {
            for p in ps {
                if !union_perms.contains(&p) {
                    union_perms.push(p);
                }
            }
        }
    }
    if union_perms.is_empty() {
        union_perms.push("dev".into());
    }
    Ok(Some((max_seats, union_perms, last_oid)))
}

/// Roll back modular entitlements (`traffic_topup` batches or `project_modular` seats & permissions)
/// when an order is refunded (full refund or cumulative partial refund reaching 100%).
pub fn refund_modular_order_sqlite(
    tx: &Transaction<'_>,
    order_id: &str,
    user_id: &str,
    now: DateTime<Utc>,
    now_str: &str,
) -> Result<bool, CloudError> {
    let meta: Option<(String, Option<String>)> = tx
        .query_row(
            "SELECT plan_type, shared_project_id FROM modular_orders_meta WHERE order_id = ?1",
            params![order_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((plan_type, shared_proj_id)) = meta else {
        return Ok(false);
    };

    if plan_type == "traffic_topup" {
        tx.execute(
            "UPDATE quota_topup_batches
             SET status = 'revoked', remaining_bytes = 0, revoked_at = ?2
             WHERE order_id = ?1 AND status = 'active'",
            params![order_id, now_str],
        )?;
        crate::billing::recompute_sqlite_topup_from_batches(tx, user_id, now_str)?;
        return Ok(true);
    }

    if plan_type == "project_modular" {
        tx.execute(
            "UPDATE membership_grants
             SET status = 'revoked', included_remaining_bytes = 0, revoked_at = ?2
             WHERE order_id = ?1 AND status = 'active'",
            params![order_id, now_str],
        )?;
        crate::billing::recompute_sqlite_membership_from_grants(tx, user_id, now)?;

        let pid_opt = shared_proj_id.or_else(|| {
            tx.query_row(
                "SELECT shared_project_id FROM shared_project_entitlements WHERE last_order_id = ?1",
                params![order_id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
        });

        if let Some(pid) = pid_opt.filter(|s| !s.trim().is_empty()) {
            let (new_seats, new_perms, new_last_oid): (i64, Vec<String>, Option<String>) =
                if let Some((s, p, oid)) =
                    recompute_project_entitlements_from_active_orders(tx, &pid)?
                {
                    (s, p, Some(oid))
                } else {
                    (1, vec!["dev".into()], None)
                };
            let new_perms_json =
                serde_json::to_string(&new_perms).unwrap_or_else(|_| "[\"dev\"]".into());
            tx.execute(
                "UPDATE shared_project_entitlements
                 SET seat_limit = ?2, permissions_json = ?3, last_order_id = ?4, updated_at = ?5
                 WHERE shared_project_id = ?1",
                params![pid, new_seats, new_perms_json, new_last_oid, now_str],
            )?;

            // Trim revoked permissions from all project members
            let mut mstmt = tx.prepare(
                "SELECT user_id, role, permissions_json FROM shared_project_members WHERE shared_project_id = ?1",
            )?;
            let mrows = mstmt
                .query_map(params![pid], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(mstmt);

            for (muid, mrole, mp_raw) in mrows {
                let trimmed = if mrole == "owner" {
                    new_perms.clone()
                } else {
                    let cur: Vec<String> = mp_raw
                        .and_then(|s| serde_json::from_str(&s).ok())
                        .unwrap_or_else(|| vec!["dev".into()]);
                    let kept: Vec<String> = cur
                        .into_iter()
                        .filter(|p| new_perms.contains(p))
                        .collect();
                    if kept.is_empty() {
                        vec![new_perms[0].clone()]
                    } else {
                        kept
                    }
                };
                let tjson = serde_json::to_string(&trimmed).unwrap_or_else(|_| "[\"dev\"]".into());
                tx.execute(
                    "UPDATE shared_project_members SET permissions_json = ?3
                     WHERE shared_project_id = ?1 AND user_id = ?2",
                    params![pid, muid, tjson],
                )?;
            }
        }
        return Ok(true);
    }

    Ok(false)
}

pub async fn get_project_entitlements(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(proj_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    if let Some(pg) = &state.pg_store {
        let val = pg
            .get_project_entitlements(&proj_id, &authed.user_id)
            .await?;
        return Ok(Json(val));
    }
    let conn = state.db.conn.lock().expect("db lock");
    let member_role: Option<String> = conn
        .query_row(
            "SELECT role FROM shared_project_members WHERE shared_project_id = ?1 AND user_id = ?2",
            params![proj_id, authed.user_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(my_role) = member_role else {
        return Err(CloudError::Unauthorized("您不是该共享项目成员".to_string()));
    };
    let (seat_limit, enabled_permissions) = get_project_entitlements_sqlite(&conn, &proj_id)?;
    let used_seats: i64 = conn.query_row(
        "SELECT COUNT(*) FROM shared_project_members WHERE shared_project_id = ?1",
        params![proj_id],
        |r| r.get(0),
    )?;
    let my_permissions = get_member_permissions_sqlite(&conn, &proj_id, &authed.user_id, &my_role);
    Ok(Json(json!({
        "ok": true,
        "shared_project_id": proj_id,
        "seat_limit": seat_limit,
        "used_seats": used_seats,
        "enabled_permissions": enabled_permissions,
        "my_role": my_role,
        "my_permissions": my_permissions,
        "transport_policy": "p2p_default_relay_on_init_or_nat_fallback"
    })))
}

pub async fn update_member_permissions(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath((proj_id, target_user_id)): AxumPath<(String, String)>,
    Json(req): Json<UpdateMemberPermissionsReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let requested = normalize_permissions(&req.permissions)?;

    if let Some(pg) = &state.pg_store {
        pg.update_member_permissions(&proj_id, &authed.user_id, target_user_id.trim(), &requested)
            .await?;
        return Ok::<Json<Value>, CloudError>(Json(json!({
            "ok": true,
            "shared_project_id": proj_id,
            "user_id": target_user_id.trim(),
            "permissions": requested
        })));
    }

    let conn = state.db.conn.lock().expect("db lock");
    let owner_id: Option<String> = conn
        .query_row(
            "SELECT owner_user_id FROM shared_projects WHERE id = ?1",
            params![proj_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(owner_id) = owner_id else {
        return Err(CloudError::NotFound("共享项目不存在".to_string()));
    };
    if owner_id != authed.user_id {
        return Err(CloudError::Unauthorized(
            "仅项目所有者可在官网调整项目成员权限".to_string(),
        ));
    }

    let (_, project_perms) = get_project_entitlements_sqlite(&conn, &proj_id)?;
    for p in &requested {
        if !project_perms.contains(p) {
            return Err(CloudError::ForbiddenQuota(format!(
                "当前项目尚未购买 `{p}` 权限模块，请先在官网计费中心按需升级项目权限"
            )));
        }
    }

    let pjson = serde_json::to_string(&requested).unwrap_or_else(|_| "[\"dev\"]".to_string());
    let updated = conn.execute(
        "UPDATE shared_project_members
         SET permissions_json = ?3
         WHERE shared_project_id = ?1 AND user_id = ?2",
        params![proj_id, target_user_id.trim(), pjson],
    )?;
    if updated == 0 {
        return Err(CloudError::NotFound("目标项目成员不存在".to_string()));
    }

    Ok::<Json<Value>, CloudError>(Json(json!({
        "ok": true,
        "shared_project_id": proj_id,
        "user_id": target_user_id.trim(),
        "permissions": requested
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::CloudDb;

    #[test]
    fn modular_quote_enforces_1gb_minimum_and_scales_with_seats_and_permissions() {
        let bad_traffic = compute_modular_quote(&ModularQuoteReq {
            plan_type: "traffic_topup".into(),
            provider: Some("stripe".into()),
            seat_count: None,
            permissions: None,
            traffic_gb: Some(0),
        });
        assert!(bad_traffic.is_err(), "0 GB must be rejected");

        let ok_1gb = compute_modular_quote(&ModularQuoteReq {
            plan_type: "traffic_topup".into(),
            provider: Some("stripe".into()),
            seat_count: None,
            permissions: None,
            traffic_gb: Some(1),
        })
        .unwrap();
        assert_eq!(ok_1gb.traffic_bytes, Some(ONE_GB_BYTES));

        let small = compute_modular_quote(&ModularQuoteReq {
            plan_type: "project_modular".into(),
            provider: Some("stripe".into()),
            seat_count: Some(2),
            permissions: Some(vec!["dev".into()]),
            traffic_gb: None,
        })
        .unwrap();
        let full = compute_modular_quote(&ModularQuoteReq {
            plan_type: "project_modular".into(),
            provider: Some("stripe".into()),
            seat_count: Some(12),
            permissions: Some(vec![
                "dev".into(),
                "test".into(),
                "preview".into(),
                "deploy".into(),
                "project_template".into(),
            ]),
            traffic_gb: None,
        })
        .unwrap();
        assert!(full.total_amount_cents > small.total_amount_cents);
    }

    #[test]
    fn modular_settlement_and_full_or_partial_refund_rollback_seats_permissions_and_traffic() {
        let tmp = std::env::temp_dir().join(format!("wpmmcc-mod-bill-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp).unwrap();
        let db = CloudDb::open(&tmp.join("cloud.db")).unwrap();
        let mut conn = db.conn.lock().unwrap();
        let now = Utc::now();
        let now_s = now.to_rfc3339();

        conn.execute(
            "INSERT INTO users (id, email, password_hash, email_verified, status, created_at)
             VALUES ('u_mod', 'mod@example.com', 'hash', 1, 'active', ?1)",
            params![now_s],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO memberships (user_id, status, expires_at, updated_at)
             VALUES ('u_mod', 'expired', ?1, ?1)",
            params![now_s],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
             VALUES ('u_mod', 0, 0, 0, ?1)",
            params![now_s],
        )
        .unwrap();

        // 1. Order #1: project_modular with 4 seats + [dev, deploy, project_template]
        conn.execute(
            "INSERT INTO billing_orders (order_id, user_id, sku, provider, amount_cents, currency, status, created_at)
             VALUES ('ord_mod_1', 'u_mod', 'project_modular', 'stripe', 2600, 'USD', 'pending', ?1)",
            params![now_s],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO modular_orders_meta (order_id, plan_type, shared_project_id, project_name, seat_count, permissions_json, traffic_gb, created_at)
             VALUES ('ord_mod_1', 'project_modular', NULL, 'Modular Flagship', 4, '[\"dev\",\"deploy\",\"project_template\"]', NULL, ?1)",
            params![now_s],
        )
        .unwrap();

        {
            let tx = conn.transaction().unwrap();
            let settled =
                crate::billing::apply_paid_order_settlement_verified(&tx, "ord_mod_1", Some("tr_1"), None, None)
                    .unwrap();
            assert!(settled);
            tx.commit().unwrap();
        }
        assert!(user_has_project_template_permission_sqlite(&conn, "u_mod").unwrap());

        let pid: String = conn
            .query_row(
                "SELECT shared_project_id FROM modular_orders_meta WHERE order_id = 'ord_mod_1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let (seats, perms) = get_project_entitlements_sqlite(&conn, &pid).unwrap();
        assert_eq!(seats, 4);
        assert!(perms.contains(&"project_template".to_string()));

        // 2. Order #2: separate 2 GB traffic top-up
        conn.execute(
            "INSERT INTO billing_orders (order_id, user_id, sku, provider, amount_cents, currency, status, created_at)
             VALUES ('ord_traf_2', 'u_mod', 'traffic_topup_gb:2', 'stripe', 40, 'USD', 'pending', ?1)",
            params![now_s],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO modular_orders_meta (order_id, plan_type, shared_project_id, project_name, seat_count, permissions_json, traffic_gb, created_at)
             VALUES ('ord_traf_2', 'traffic_topup', NULL, NULL, NULL, '[]', 2, ?1)",
            params![now_s],
        )
        .unwrap();
        {
            let tx = conn.transaction().unwrap();
            crate::billing::apply_paid_order_settlement_verified(&tx, "ord_traf_2", Some("tr_2"), None, None)
                .unwrap();
            tx.commit().unwrap();
        }
        let topup_before: i64 = conn
            .query_row(
                "SELECT topup_remaining_bytes FROM relay_quotas WHERE user_id = 'u_mod'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(topup_before, 2 * ONE_GB_BYTES);
        assert!(has_modular_traffic_topup_sqlite(&conn, "u_mod").unwrap());

        // 3. Cumulative partial refunds (20c + 20c = 40c) on `ord_traf_2` -> revokes traffic batch!
        {
            let tx = conn.transaction().unwrap();
            let st1 = crate::billing::record_partial_or_full_refund(
                &tx,
                "ord_traf_2",
                "re_part_1",
                Some(20),
                false,
                None,
                Some("re_1"),
            )
            .unwrap();
            assert_eq!(st1, "partially_refunded");
            let st2 = crate::billing::record_partial_or_full_refund(
                &tx,
                "ord_traf_2",
                "re_part_2",
                Some(20),
                false,
                None,
                Some("re_2"),
            )
            .unwrap();
            assert_eq!(st2, "refunded");
            tx.commit().unwrap();
        }
        let topup_after: i64 = conn
            .query_row(
                "SELECT topup_remaining_bytes FROM relay_quotas WHERE user_id = 'u_mod'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(topup_after, 0, "refunded separate traffic batch must drop to 0");
        assert!(!has_modular_traffic_topup_sqlite(&conn, "u_mod").unwrap());

        // 4. Full refund on `ord_mod_1` -> downgrades project seat_limit to 1 and revokes `project_template` & `deploy`!
        {
            let tx = conn.transaction().unwrap();
            let refunded = crate::billing::apply_order_refund_with_channel(
                &tx,
                "ord_mod_1",
                Some("req_mod_ref"),
                Some("succeeded"),
                Some("re_mod_1"),
            )
            .unwrap();
            assert!(refunded);
            tx.commit().unwrap();
        }
        let (seats_after, perms_after) = get_project_entitlements_sqlite(&conn, &pid).unwrap();
        assert_eq!(seats_after, 1);
        assert_eq!(perms_after, vec!["dev".to_string()]);
        assert!(!user_has_project_template_permission_sqlite(&conn, "u_mod").unwrap());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn modular_collab_seat_invite_1gb_traffic_relay_ticket_and_granular_permission_enforcement() {
        let tmp = std::env::temp_dir().join(format!("wpmmcc-mod-http-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp).unwrap();
        let db = CloudDb::open(&tmp.join("cloud.db")).unwrap();
        let mut state = CloudState::new(
            db,
            tmp.join("storage"),
            "webhook_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true);
        state.expose_dev_tokens = true;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let historical_db = state.db.conn.clone();
        let router = crate::build_router(state);
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router.into_make_service_with_connect_info::<std::net::SocketAddr>()).await;
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let register_user = |email: &'static str| {
            let c = client.clone();
            let b = base.clone();
            async move {
                let reg: Value = c
                    .post(format!("{b}/v1/auth/register"))
                    .json(&json!({ "email": email, "password": "Password123!" }))
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                reg["access_token"].as_str().unwrap().to_string()
            }
        };

        let owner_tok = register_user("owner-v2@example.com").await;
        let collab_tok = register_user("collab-v2@example.com").await;

        for provider in ["sandbox", "stripe", "alipay", "wechat_pay", "custom_hmac_proxy"] {
            for sku in ["project_modular", "app_host", "membership_annual_15usd"] {
                let response = client.post(format!("{base}/v1/billing/checkout"))
                    .bearer_auth(&owner_tok).json(&json!({"sku":sku,"provider":provider}))
                    .send().await.unwrap();
                assert_eq!(response.status().as_u16(), 410);
                let body: Value = response.json().await.unwrap();
                assert_eq!(body["code"], "FADE_LEGACY_MODULAR_RETIRED");
            }
            {
                let response = client.post(format!("{base}/v1/billing/checkout"))
                    .bearer_auth(&owner_tok).json(&json!({"sku":"org_instance_annual","provider":provider}))
                    .send().await.unwrap();
                assert_eq!(response.status().as_u16(), 400);
            }
            {
                let response = client.post(format!("{base}/v1/billing/checkout"))
                    .bearer_auth(&owner_tok).json(&json!({"sku":"org_seat_addon","provider":provider}))
                    .send().await.unwrap();
                assert_eq!(response.status().as_u16(), 410);
                let body: Value = response.json().await.unwrap();
                assert_eq!(body["code"], "FADE_SEAT_SKU_RETIRED");
            }
        }
        let ord1 = "legacy_project_order";
        {
            let conn = historical_db.lock().unwrap();
            let now = chrono::Utc::now().to_rfc3339();
            assert_eq!(conn.execute(
                "INSERT INTO billing_orders (order_id,user_id,sku,provider,amount_cents,currency,status,created_at)
                 SELECT ?1,id,'project_modular','stripe',900,'USD','pending',?2 FROM users WHERE email=?3",
                params![ord1, now, "owner-v2@example.com"],
            ).unwrap(), 1);
            conn.execute(
                "INSERT INTO modular_orders_meta (order_id,plan_type,project_name,seat_count,permissions_json,created_at)
                 VALUES (?1,'project_modular','Kanban Cloud V2',2,'[\"dev\",\"test\"]',?2)",
                params![ord1, now],
            ).unwrap();
        }
        let wh_body1 = serde_json::to_vec(&json!({ "order_id": ord1 })).unwrap();
        let wh1 = client
            .post(format!("{base}/v1/billing/webhook"))
            .header("X-Billing-Signature", crate::sign_hmac_b64("webhook_sec", &wh_body1))
            .header("Content-Type", "application/json")
            .body(wh_body1)
            .send()
            .await
            .unwrap();
        assert!(wh1.status().is_success());

        let projs: Value = client
            .get(format!("{base}/v1/shared-projects"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp_id = projs["shared_projects"][0]["shared_project_id"]
            .as_str()
            .unwrap()
            .to_string();

        // 2. Owner invites non-paid collaborator into seat #2 and collaborator accepts!
        let inv_res = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/invitations"))
            .bearer_auth(&owner_tok)
            .json(&json!({ "email_or_id": "collab-v2@example.com" }))
            .send()
            .await
            .unwrap();
        assert_eq!(inv_res.status(), axum::http::StatusCode::OK);

        let my_invs: Value = client
            .get(format!("{base}/v1/shared-projects/invitations"))
            .bearer_auth(&collab_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let inv_id = my_invs["invitations"][0]["invitation_id"]
            .as_str()
            .unwrap()
            .to_string();
        let acc_res = client
            .post(format!("{base}/v1/shared-projects/invitations/{inv_id}/accept"))
            .bearer_auth(&collab_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(acc_res.status(), axum::http::StatusCode::OK);

        // 3. Collaborator (no annual $15/yr plan!) recharges separate 1 GB traffic and issues P2P init/fallback RelayTicket!
        let traf_co: Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&collab_tok)
            .json(&json!({
                "sku": "traffic_topup",
                "provider": "stripe",
                "traffic_gb": 1
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord2 = traf_co["order_id"].as_str().unwrap();
        let wh_body2 = serde_json::to_vec(&json!({ "order_id": ord2 })).unwrap();
        let wh2 = client
            .post(format!("{base}/v1/billing/webhook"))
            .header("X-Billing-Signature", crate::sign_hmac_b64("webhook_sec", &wh_body2))
            .header("Content-Type", "application/json")
            .body(wh_body2)
            .send()
            .await
            .unwrap();
        assert!(wh2.status().is_success());

        let tkt_res = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/relay-ticket"))
            .bearer_auth(&collab_tok)
            .json(&json!({ "node_id": "node_collab_v2", "requested_bytes": 4096 }))
            .send()
            .await
            .unwrap();
        assert_eq!(tkt_res.status(), axum::http::StatusCode::OK);
        let tkt_body: Value = tkt_res.json().await.unwrap();
        assert_eq!(tkt_body["ticket"]["remaining_bytes"], ONE_GB_BYTES as u64);

        // 4. Granular permission check on rendezvous: `dev` allowed (200), `deploy` rejected (403)!
        let rv_ok = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/rendezvous"))
            .bearer_auth(&collab_tok)
            .json(&json!({ "node_id": "node_collab_v2", "direct_addrs": [], "required_permission": "dev" }))
            .send()
            .await
            .unwrap();
        assert_eq!(rv_ok.status(), axum::http::StatusCode::OK);

        let rv_denied = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/rendezvous"))
            .bearer_auth(&collab_tok)
            .json(&json!({ "node_id": "node_collab_v2", "direct_addrs": [], "required_permission": "deploy" }))
            .send()
            .await
            .unwrap();
        assert_eq!(rv_denied.status(), axum::http::StatusCode::FORBIDDEN);

        handle.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
