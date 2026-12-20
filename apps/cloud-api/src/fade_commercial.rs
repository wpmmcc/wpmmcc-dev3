//! FADE Official Website & Commercialization Endpoints (`F08-01`..`F08-05`):
//! - `B01` / `Q01` (`F08-02`): Per-Instance Organization Server License checkout (`org_instance_annual`);
//!   sandbox & FADE orders reject charging by member count, project feature modules, or application runtime hosts.
//! - `Q03` (`F08-01`, `F08-03`): Website buyers never automatically gain org member accounts or org admin login;
//!   zero org member identity data enters `cloud-api`'s user database.
//! - `F08-03` / `F08-05`: Ed25519-signed `SignedOrgInstanceLicense` issuance, activation recording, renewal, expiration,
//!   idempotent payment webhook/settle deduplication (duplicate notifications never double-grant!), invoice generation,
//!   refund revocation, and legacy seat/module billing reconciliation ledger (SQLite & PostgreSQL schema parity).
//! - `F08-04`: Multi-OS / Multi-Arch release version distribution catalog for both `desktop_client` and `org_server`.
//! - `Q07` (`F05-04`): Dual-approval public template moderation (verifying org Ed25519 signature & publishing standalone public release).

use axum::{
    Json,
    extract::{Path as AxumPath, Query, State},
    http::HeaderMap,
    response::IntoResponse,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{Duration, Utc};
use ring::signature::{UnparsedPublicKey, ED25519};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;
use wpmmcc_protocol::{OrgInstanceLicensePayload, SignedOrgInstanceLicense};

use crate::{CloudError, CloudState, auth, billing};

mod ledger;

const SANDBOX_INSTANCE_CENTS: i64 = 100;
const SANDBOX_SEAT_CENTS: i64 = 10;
const DEFAULT_ORG_INSTANCE_SEATS: u32 = 10;
const MAX_ORG_INSTANCE_SEATS: u32 = 100_000;
const MAX_NODE_LICENSE_YEARS: i64 = 5;

const FADE_SEAT_RETIRED_MSG: &str = "官网仅按独立组织后台节点授权，不再售卖成员席位配额";
const ORG_PUBLIC_SUBMISSION_DISABLED_MSG: &str =
    "组织私库与官网公共目录严格隔离，已永久关闭组织联网投稿通道";

fn require_instance_sandbox(state: &CloudState) -> Result<(), CloudError> {
    if !state.mock_checkout_enabled() {
        return Err(CloudError::Forbidden(
            "实例正式销售尚未开放，仅允许显式启用的隔离沙箱或模拟第三方支付模式".into(),
        ));
    }
    Ok(())
}

pub fn init_sqlite_fade_tables(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS fade_org_instance_licenses (
            license_id TEXT PRIMARY KEY,
            order_id TEXT NOT NULL REFERENCES billing_orders(order_id) ON DELETE CASCADE,
            buyer_user_id TEXT NOT NULL REFERENCES users(id),
            org_instance_id TEXT NOT NULL UNIQUE,
            plan_sku TEXT NOT NULL DEFAULT 'org_instance_annual',
            status TEXT NOT NULL,
            seat_limit INTEGER,
            signed_license_json TEXT NOT NULL,
            activated_at TEXT,
            activated_org_pubkey_b64 TEXT,
            expires_at TEXT NOT NULL,
            renewed_count INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_fade_org_inst_buyer
            ON fade_org_instance_licenses (buyer_user_id, status);
        CREATE TABLE IF NOT EXISTS fade_org_instance_audit_events (
            event_id TEXT PRIMARY KEY,
            license_id TEXT NOT NULL,
            org_instance_id TEXT NOT NULL,
            event_kind TEXT NOT NULL,
            detail_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS fade_payment_notification_nonces (
            notification_key TEXT PRIMARY KEY,
            order_id TEXT NOT NULL,
            processed_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS fade_public_template_submissions (
            submission_id TEXT PRIMARY KEY,
            org_instance_id TEXT NOT NULL,
            source_org_template_id TEXT NOT NULL,
            name TEXT NOT NULL,
            resource_kind TEXT NOT NULL,
            version TEXT NOT NULL,
            status TEXT NOT NULL,
            bundle_json TEXT NOT NULL,
            org_signature_b64 TEXT NOT NULL,
            org_public_key_b64 TEXT NOT NULL,
            reviewed_by TEXT,
            published_public_template_id TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );",
    )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FadeOrgInstanceCheckoutReq {
    pub org_instance_id: String,
    #[serde(default)]
    pub sku: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    /// Optional validity period in years (1..=5, default 1 year) for pure node licensing (O01).
    #[serde(default)]
    pub period_years: Option<u32>,
    /// Optional validity period in months (12/24/36/48/60) for pure node licensing (O01).
    #[serde(default)]
    pub period_months: Option<u32>,
    /// Optional lifecycle intent (`new` | `purchase` | `renew` | `migrate`).
    #[serde(default)]
    pub license_action: Option<String>,
    /// Required when `license_action == "migrate"`: existing active/issued buyer node ID to supersede and rebind from.
    #[serde(default)]
    pub source_org_instance_id: Option<String>,
    /// Legacy optional field accepted for backward-compatible parsing only — NEVER multiplied into price or issued as seat_limit!
    #[serde(default)]
    pub seat_count: Option<u32>,
    /// Strictly rejected if populated (`Q01` / `F08-02`)!
    #[serde(default)]
    pub permissions: Option<Vec<String>>,
    #[serde(default)]
    pub app_host_count: Option<i64>,
}

/// Wrapper for `POST /v1/billing/checkout` enforcing O01 pure node policy:
/// `org_seat_addon` is retired with `410 FADE_SEAT_SKU_RETIRED` before delegating to `billing::checkout`.
pub async fn checkout_billing_with_o01_guard(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<billing::CheckoutReq>,
) -> Result<axum::response::Response, CloudError> {
    let clean_sku = req.sku.trim();
    if clean_sku == "org_seat_addon" || clean_sku.starts_with("org_seat_addon:") {
        let _authed = auth::authenticate_required(&state, &headers).await?;
        return Err(CloudError::FadeSeatSkuRetired(FADE_SEAT_RETIRED_MSG.into()));
    }
    billing::checkout(State(state), headers, Json(req))
        .await
        .map(IntoResponse::into_response)
}

/// `POST /v1/fade/org-instances/checkout` (O01 Pure Organization Backend Node License)
/// Official portal sells ONLY independent organization backend node licenses (`org_node` / `org_instance` + validity period / renewal / migration)
/// with ZERO seat-count multiplication and `seat_limit: null` (`license_model: "node_only"`).
pub async fn checkout_org_instance_license(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<FadeOrgInstanceCheckoutReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let sku = req.sku.as_deref().unwrap_or("org_instance_annual").trim();
    if sku == "org_seat_addon" || sku.starts_with("org_seat_addon:") {
        return Err(CloudError::FadeSeatSkuRetired(FADE_SEAT_RETIRED_MSG.into()));
    }
    let valid_node_sku = matches!(sku, "org_instance_annual" | "org_node_annual" | "org_node");
    if !valid_node_sku
        || req.permissions.is_some()
        || req.app_host_count.is_some()
    {
        return Err(CloudError::BadRequest(
            "FADE_Q01_PER_INSTANCE_ONLY: 官网仅按独立组织后台节点授权，严禁按项目功能模块或应用运行主机收费"
                .into(),
        ));
    }
    if req.seat_count == Some(0) {
        return Err(CloudError::BadRequest(
            "无效参数：官网组织授权按独立节点计费，不接受 0 席位参数".into(),
        ));
    }
    let period_years: i64 = match (req.period_years, req.period_months) {
        (Some(y), Some(m)) if y * 12 != m => {
            return Err(CloudError::BadRequest("period_years 与 period_months 不一致".into()));
        }
        (Some(y), _) => {
            if !(1..=MAX_NODE_LICENSE_YEARS as u32).contains(&y) {
                return Err(CloudError::BadRequest("节点授权周期须在 1 ~ 5 年之间".into()));
            }
            i64::from(y)
        }
        (None, Some(m)) => {
            if m == 0 || m % 12 != 0 || i64::from(m / 12) > MAX_NODE_LICENSE_YEARS {
                return Err(CloudError::BadRequest(
                    "period_months 须为 12 的整倍数（12 ~ 60 个月）".into(),
                ));
            }
            i64::from(m / 12)
        }
        (None, None) => 1,
    };
    let raw_action = req.license_action.as_deref().unwrap_or("new").trim();
    let license_action = match raw_action {
        "new" | "purchase" => "new",
        "renew" => "renew",
        "migrate" => "migrate",
        _ => {
            return Err(CloudError::BadRequest(
                "license_action 仅支持 new (purchase) / renew / migrate".into(),
            ));
        }
    };
    let instance = req.org_instance_id.trim();
    if !ledger::valid_instance(instance) {
        return Err(CloudError::BadRequest("无效的 org_instance_id".into()));
    }
    let source_instance: Option<&str> = if license_action == "migrate" {
        let src = req
            .source_org_instance_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CloudError::BadRequest(
                    "节点迁移换绑 (migrate) 必须提供源节点 ID (source_org_instance_id)".into(),
                )
            })?;
        if !ledger::valid_instance(src) {
            return Err(CloudError::BadRequest("无效的 source_org_instance_id".into()));
        }
        if src == instance {
            return Err(CloudError::BadRequest(
                "源节点 ID (source_org_instance_id) 不能与目标节点 ID 相同".into(),
            ));
        }
        Some(src)
    } else {
        None
    };

    let prov = billing::normalize_provider(req.provider.as_deref().or(Some("sandbox")))?;
    require_instance_sandbox(&state)?;
    if !matches!(prov.as_str(), "sandbox" | "stripe" | "alipay" | "wechat_pay") {
        return Err(CloudError::BadRequest(
            "不支持的实例模拟支付渠道（仅支持 sandbox / stripe / alipay / wechat_pay）".into(),
        ));
    }
    let currency = if matches!(prov.as_str(), "alipay" | "wechat_pay") {
        "CNY"
    } else {
        "USD"
    };
    // O01: Flat node license rate per period — strictly ZERO seat-count multiplication!
    let amount_cents = SANDBOX_INSTANCE_CENTS * period_years;
    let order_id = format!("ord_fade_{}", &Uuid::new_v4().simple().to_string()[..16]);
    ledger::execute(&state, &authed.user_id, ledger::Request::Checkout {
        instance,
        source_instance,
        order: &order_id,
        period_years,
        license_action,
        amount_cents,
        provider: &prov,
        currency,
    }).await
}

/// `POST /v1/fade/org-instances/seats/checkout` — Permanently retired under O01 pure node licensing.
pub async fn checkout_org_instance_seats(
    State(state): State<CloudState>,
    headers: HeaderMap,
    _body: axum::body::Bytes,
) -> Result<impl IntoResponse, CloudError> {
    let _authed = auth::authenticate_required(&state, &headers).await?;
    Err::<Json<Value>, CloudError>(CloudError::FadeSeatSkuRetired(
        FADE_SEAT_RETIRED_MSG.into(),
    ))
}

#[derive(Debug, Deserialize)]
pub struct SettleOrgInstanceOrderReq {
    pub notification_id: String,
    #[serde(default)]
    pub provider_trade_no: Option<String>,
}

/// `POST /v1/fade/org-instances/orders/{order_id}/settle` (`F08-03`, `F08-05`)
/// Idempotent settlement: duplicate `notification_id` or already-settled order NEVER double-grants!
/// Buyer does NOT gain any org member record!
pub async fn settle_org_instance_order(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(order_id): AxumPath<String>,
    Json(req): Json<SettleOrgInstanceOrderReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    require_instance_sandbox(&state)?;
    if req.notification_id.trim().is_empty() || req.notification_id.len() > 128 {
        return Err(CloudError::BadRequest("无效的结算通知 ID".into()));
    }
    if std::env::var("WPMMCC_REQUIRE_PAYMENT_WEBHOOK_HMAC").ok().as_deref() == Some("1") {
        let provided_sig = headers
            .get("x-wpmmcc-webhook-signature")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim();
        let secret = std::env::var("WPMMCC_BILLING_HMAC_SECRET").unwrap_or_default();
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
        let expected_tag = ring::hmac::sign(&key, format!("{order_id}:{}", req.notification_id.trim()).as_bytes());
        let expected_hex: String = expected_tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        if secret.is_empty() || provided_sig != expected_hex {
            return Err(CloudError::Forbidden("生产环境要求有效支付网关 HMAC 签名方可签发实例许可证".into()));
        }
    }
    ledger::execute(&state, &authed.user_id, ledger::Request::Settle {
        order: &order_id, notification: req.notification_id.trim(), trade: req.provider_trade_no.as_deref(),
    }).await
}

#[derive(Debug, Deserialize)]
pub struct RecordActivationReq {
    pub license_id: String,
    pub org_instance_id: String,
    pub org_public_key_b64: String,
    #[serde(default)]
    pub activation_signature_b64: Option<String>,
}

/// `POST /v1/fade/org-instances/activate` (`F08-03`)
/// The buyer confirms the binding; only the instance signs the challenge.
pub async fn record_org_instance_activation(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<RecordActivationReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let pub_clean = req.org_public_key_b64.trim();
    let pub_bytes = B64
        .decode(pub_clean)
        .map_err(|_| CloudError::BadRequest("无效的组织实例 Ed25519 公钥 Base64".into()))?;
    if pub_bytes.len() != 32 {
        return Err(CloudError::BadRequest("组织实例 Ed25519 公钥长度必须为 32 字节".into()));
    }
    {
        let sig_b64 = req.activation_signature_b64.as_deref()
            .ok_or_else(|| CloudError::Forbidden("缺少实例公钥持有证明".into()))?;
        let sig_bytes = B64
            .decode(sig_b64.trim())
            .map_err(|_| CloudError::BadRequest("无效的实例激活证明签名 Base64".into()))?;
        let challenge = format!(
            "wpmmcc-activate-v1:{}:{}",
            req.license_id.trim(),
            req.org_instance_id.trim()
        );
        UnparsedPublicKey::new(&ED25519, &pub_bytes)
            .verify(challenge.as_bytes(), &sig_bytes)
            .map_err(|_| CloudError::Forbidden("实例激活私钥持有证明验签失败".into()))?;
    }

    ledger::execute(&state, &authed.user_id, ledger::Request::Activate {
        instance: req.org_instance_id.trim(), license: req.license_id.trim(), key: pub_clean,
    }).await
}

pub(crate) type BuyerLicenseRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    i64,
    Option<i64>,
    Option<String>,
);

// Both engines accept $1. Check the order owner as well as the license owner before returning signed data.
pub(crate) const BUYER_LICENSES_SQL: &str =
    "SELECT l.license_id, l.order_id, l.org_instance_id, l.status, l.activated_at,
            l.expires_at, l.renewed_count, CAST(l.seat_limit AS BIGINT),
            CASE WHEN l.status IN ('issued', 'activated') AND o.status = 'paid'
                      AND o.sku = 'org_instance_annual:' || l.org_instance_id
                 THEN l.signed_license_json END
     FROM fade_org_instance_licenses l
     JOIN billing_orders o ON o.order_id = l.order_id AND o.user_id = l.buyer_user_id
     WHERE l.buyer_user_id = $1 ORDER BY l.updated_at DESC, l.license_id DESC";

fn buyer_license_json(row: BuyerLicenseRow, issuer: &str) -> Result<Value, CloudError> {
    let (license_id, order_id, instance_id, status, activated_at, expiry, count, db_seat_limit, raw) = row;
    let signed = if let Some(raw) = raw {
        let license: SignedOrgInstanceLicense = serde_json::from_str(&raw)
            .map_err(|_| CloudError::Conflict("授权记录损坏，需人工核对".into()))?;
        let payload = &license.payload;
        let version_ok = match payload.schema_version {
            // Legacy v1 node certificate (read-only verifiable)
            1 => payload.seat_limit.is_none() && payload.included_features.is_empty(),
            // v2 pure-node certificate (`seat_limit: None`) OR legacy v2 seat-bound certificate (read-only verifiable)
            2 => payload.seat_limit.is_none_or(|s| s >= 1)
                && !payload.included_features.is_empty()
                && match (payload.seat_limit, db_seat_limit) {
                    (None, None) => true,
                    (Some(p_s), Some(db_s)) => u32::try_from(db_s).ok() == Some(p_s),
                    (Some(_), None) => true,
                    (None, Some(_)) => false,
                },
            _ => false,
        };
        if payload.license_id != license_id || payload.order_id != order_id
            || payload.org_instance_id != instance_id || payload.expires_at != expiry
            || payload.plan_sku != "org_instance_annual" || !version_ok
            || license.issuer_public_key_b64 != issuer || license.verify_signature(Some(issuer)).is_err()
        {
            return Err(CloudError::Conflict("签名授权与订单记录不一致，需人工核对".into()));
        }
        Some(license)
    } else {
        None
    };
    let effective_seat_limit = signed
        .as_ref()
        .and_then(|s| s.payload.seat_limit)
        .or_else(|| db_seat_limit.and_then(|s| u32::try_from(s).ok()));
    let license_model = match (
        signed.as_ref().map(|s| s.payload.schema_version),
        effective_seat_limit,
    ) {
        (Some(1), _) => "legacy_v1_node",
        (_, Some(_)) => "legacy_seat_bound",
        (_, None) => "node_only",
    };
    let included_features: Vec<String> = signed
        .as_ref()
        .map(|s| s.payload.included_features.clone())
        .unwrap_or_default();
    Ok(json!({
        "license_id": license_id, "order_id": order_id, "org_instance_id": instance_id,
        "status": status, "activated_at": activated_at, "expires_at": expiry,
        "renewed_count": count,
        "license_model": license_model,
        "seat_limit": effective_seat_limit,
        "legacy_readonly_verified": license_model != "node_only",
        "included_features": included_features,
        "buyer_has_org_login": false, "signed_license": signed,
    }))
}

/// `GET /v1/fade/org-instances` (`F08-03`) — Reconcile buyer orders against instance activation/expiry states.
pub async fn list_buyer_org_instances(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let rows = if let Some(pg) = &state.pg_store {
        pg.list_buyer_licenses(&authed.user_id).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(BUYER_LICENSES_SQL)?;
        let rows = stmt.query_map(params![authed.user_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?))
        })?;
        rows.collect::<rusqlite::Result<Vec<BuyerLicenseRow>>>()?
    };
    let issuer = state.official_template_public_key_b64();
    let list = rows.into_iter().map(|row| buyer_license_json(row, &issuer)).collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({
        "ok": true,
        "mock_checkout_enabled": state.mock_checkout_enabled(),
        "instances": list
    })))
}

/// `POST /v1/fade/org-instances/orders/{order_id}/refund` (`F08-05`)
pub async fn refund_org_instance_order(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(order_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    require_instance_sandbox(&state)?;
    ledger::execute(&state, &authed.user_id, ledger::Request::Refund { order: &order_id }).await
}

/// `POST /v1/fade/org-instances/refund-status` (`F08-05` / `R19`)
///
/// Snapshot Recovery Window Invariant:
/// - Returns signed `refunded: true` if either `fade_org_instance_audit_events` has `'refunded'`
///   or `fade_org_instance_licenses.status = 'revoked_refunded'` (survives repurchase row replacement).
/// - Returns signed `refunded: false` only when a matching active/expired paid license row exists
///   with `refunded_amount_cents = 0` and matching `org_instance_annual:<org_instance_id>` SKU.
/// - If the database was restored to an older snapshot prior to license issuance or repurchase
///   (missing row in both tables), returns `409 Conflict` fail-closed instead of asserting `refunded: false`;
///   clients (`org-server` `refund_sync`) retain any already-recorded `license.refunded` marker locally.
pub async fn refund_status(
    State(state): State<CloudState>,
    Json(query): Json<wpmmcc_protocol::LicenseRefundQuery>,
) -> Result<Json<wpmmcc_protocol::LicenseRefundStatus>, CloudError> {
    if query.nonce.len() != 32 || !query.nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CloudError::BadRequest("无效的查询随机数".into()));
    }
    let issuer = state.official_template_public_key_b64();
    let cert = &query.signed_license;
    if cert.issuer_public_key_b64 != issuer || cert.verify_signature(Some(&issuer)).is_err() {
        return Err(CloudError::Forbidden("无法验证实例授权".into()));
    }
    // The current license row is replaced on repurchase. A refund remains final for the old ID.
    const SQL: &str = "SELECT CASE WHEN EXISTS (
        SELECT 1 FROM fade_org_instance_audit_events
        WHERE license_id=$1 AND org_instance_id=$2 AND event_kind IN ('refunded', 'migrated_superseded')
        UNION ALL SELECT 1 FROM fade_org_instance_licenses
        WHERE license_id=$1 AND org_instance_id=$2 AND status IN ('revoked_refunded', 'migrated_superseded')
    ) THEN TRUE WHEN EXISTS (
        SELECT 1 FROM fade_org_instance_licenses l JOIN billing_orders o ON l.order_id=o.order_id
        WHERE l.license_id=$1 AND l.org_instance_id=$2 AND l.status IN ('issued','activated','expired')
          AND l.buyer_user_id=o.user_id AND o.status='paid' AND o.refunded_amount_cents=0
          AND o.sku=('org_instance_annual:' || l.org_instance_id)
    ) THEN FALSE ELSE NULL END";
    let p = &cert.payload;
    let refunded: Option<bool> = if let Some(pg) = &state.pg_store {
        sqlx::query_scalar(SQL).bind(&p.license_id).bind(&p.org_instance_id)
            .fetch_one(pg.pool()).await.map_err(|_| CloudError::Internal("无法读取退款记录".into()))?
    } else {
        let db = state.db.conn.lock().expect("db lock");
        db.query_row(SQL, params![p.license_id, p.org_instance_id], |r| r.get(0))?
    };
    let refunded = refunded.ok_or_else(|| CloudError::Conflict("无法核对原授权账本".into()))?;
    Ok(Json(query.sign_status(refunded, &state.official_template_signing_key)))
}

/// `GET /v1/billing/orders/{id}/invoice` (`F08-05`)
pub async fn get_order_invoice(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(order_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let Some(order) = billing::load_order(&state, &order_id).await? else {
        return Err(CloudError::NotFound("订单不存在".into()));
    };
    if order.user_id != authed.user_id {
        return Err(CloudError::Forbidden("无权查看他人发票".into()));
    }
    Ok(Json(json!({
        "ok": true,
        "invoice_number": format!("INV-{}", order_id.to_ascii_uppercase()),
        "order_id": order_id,
        "buyer_email": authed.email,
        "sku": order.sku,
        "amount_cents": order.amount_cents,
        "refunded_amount_cents": order.refunded_amount_cents,
        "net_cents": order_net(&order)?,
        "currency": order.currency,
        "status": order.status,
        "paid_at": order.paid_at,
        "note": "Website order record; does not confer organization membership",
    })))
}

fn order_net(order: &billing::OrderRecord) -> Result<i64, CloudError> {
    if !(0..=order.amount_cents).contains(&order.refunded_amount_cents) {
        return Err(CloudError::Conflict("订单金额或累计退款额异常，请核对账本".into()));
    }
    Ok(order.amount_cents - order.refunded_amount_cents)
}

/// `GET /v1/billing/legacy-reconciliation` (`F08-05`)
/// Audits & reconciles historical seat/module orders without deleting historical financial records!
pub async fn get_legacy_billing_reconciliation(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let orders = billing::load_user_orders(&state, &authed.user_id).await?;
    let mut legacy_orders = Vec::new();
    let mut instance_orders = Vec::new();
    let mut traffic_orders = Vec::new();
    let mut other_orders = Vec::new();
    for order in orders {
        let entry = json!({
            "order_id": order.order_id, "sku": order.sku, "amount_cents": order.amount_cents,
            "currency": order.currency, "refunded_amount_cents": order.refunded_amount_cents,
            "net_cents": order_net(&order)?, "status": order.status, "created_at": order.created_at,
        });
        match order.sku.split(':').next().unwrap_or_default() {
            "org_instance_annual" | "org_node_annual" | "org_node" => instance_orders.push(entry),
            "traffic_topup_gb" | "traffic_topup" | "relay_topup_1tb_3usd" => traffic_orders.push(entry),
            "project_modular" | "membership_annual_15usd" | "seat" | "app_host" | "org_seat_addon" => legacy_orders.push(entry),
            _ => other_orders.push(entry),
        }
    }
    Ok(Json(json!({
        "ok": true,
        "historical_records_preserved": true,
        "legacy_seat_or_module_orders": legacy_orders,
        "fade_org_instance_orders": instance_orders,
        "traffic_orders": traffic_orders,
        "unclassified_orders": other_orders,
        "sqlite_postgres_schema_migration": "0025_org_instance_seats_commercial",
    })))
}

#[derive(Debug, Default, Deserialize)]
pub struct ReleaseCatalogQuery {
    #[serde(default)]
    pub component: Option<String>,
    #[serde(default)]
    pub platform_os: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub channel: Option<String>,
}

/// `GET /v1/fade/releases/catalog` (`F08-04` / Phase 3 `O05`)
/// Reads live release/artifact/channel revision statuses from `release_distribution` for
/// `desktop_client` and `org_server` across all 6 OS/arch targets (zero org private data dependency!).
pub async fn get_release_distribution_catalog(
    State(state): State<CloudState>,
    Query(q): Query<ReleaseCatalogQuery>,
) -> Result<impl IntoResponse, CloudError> {
    let body = crate::release_distribution::build_fade_release_catalog_response(
        &state,
        q.component.as_deref(),
        q.platform_os.as_deref(),
        q.arch.as_deref(),
        q.channel.as_deref(),
    )
    .await?;
    Ok(Json(body))
}

/// `POST /v1/fade/public-submissions` & `POST /v1/org-templates/public-submissions` (T09 / Decision D3)
/// Permanently disabled: organization private libraries are strictly isolated from the official public catalog.
pub async fn submit_org_template_for_public_review(
    _body: axum::body::Bytes,
) -> Result<impl IntoResponse, CloudError> {
    Err::<Json<Value>, CloudError>(CloudError::OrgPublicSubmissionDisabled(
        ORG_PUBLIC_SUBMISSION_DISABLED_MSG.into(),
    ))
}

fn moderation_error(_: sqlx::Error) -> CloudError {
    CloudError::Internal("读取历史组织模板投稿档案失败".into())
}

/// `POST /v1/admin/org-templates/public-submissions/{submission_id}/decide` &
/// `POST /v1/admin/fade/public-submissions/{submission_id}/decide` (T09 / Decision D3)
/// Permanently disabled: historical submissions cannot be approved or promoted into the live public catalog.
pub async fn admin_decide_public_template_submission(
    AxumPath(_submission_id): AxumPath<String>,
    _body: axum::body::Bytes,
) -> Result<impl IntoResponse, CloudError> {
    Err::<Json<Value>, CloudError>(CloudError::OrgPublicSubmissionDisabled(
        format!("{ORG_PUBLIC_SUBMISSION_DISABLED_MSG}；历史投稿记录仅保留只读归档，不可审批上架"),
    ))
}

/// `GET /v1/fade/public-submissions` & `GET /v1/org-templates/public-submissions` (T09)
/// Read-only historical archive inspection. All rows are strictly marked `historical_metadata_only: true`,
/// `downloadable: false`, `installable: false` and NEVER surface as installable public templates.
pub async fn list_approved_public_org_templates(
    State(state): State<CloudState>,
) -> Result<impl IntoResponse, CloudError> {
    const LIST: &str = "SELECT submission_id, published_public_template_id, name, resource_kind, version, status, updated_at
        FROM fade_public_template_submissions
        ORDER BY updated_at DESC, submission_id DESC";
    type ArchiveRow = (String, Option<String>, String, String, String, String, String);
    let rows: Vec<ArchiveRow> = if let Some(pg) = &state.pg_store {
        sqlx::query_as(LIST).fetch_all(pg.pool()).await.map_err(moderation_error)?
    } else {
        let db = state.db.conn.lock().expect("db lock");
        let mut stmt = db.prepare(LIST)?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
        })?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    let list: Vec<_> = rows
        .into_iter()
        .map(|(sub_id, pub_id, name, kind, version, status, at)| {
            json!({
                "submission_id": sub_id,
                "public_template_id": pub_id,
                "name": name,
                "resource_kind": kind,
                "version": version,
                "status": status,
                "visibility": "historical_archive_only",
                "published_at": at,
                "historical_metadata_only": true,
                "downloadable": false,
                "installable": false,
            })
        })
        .collect();
    Ok(Json(json!({
        "ok": true,
        "historical_archive_only": true,
        "submission_channel_disabled": true,
        "public_templates": list,
        "submissions": list,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CloudDb, CloudState, build_router};
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::path::PathBuf;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn f08_org_instance_checkout_idempotent_settle_reconcile_and_public_template_review() {
        let dir: PathBuf = std::env::temp_dir().join(format!(
            "wpmmcc-fade-f08-test-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = CloudDb::open(&dir.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let s_clone = state.clone();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                build_router(s_clone)
                    .into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 1. Register buyer on website (`Q03`: website buyer is independent of org member accounts)
        let reg: Value = client
            .post(format!("{base}/v1/auth/register"))
            .json(&json!({
                "email": "buyer@acme.example",
                "password": "BuyerPassword#2026"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let buyer_tok = reg["access_token"].as_str().expect("buyer access_token").to_string();

        // 2. Decision #21: Org checkout accepts `seat_count`, while rejecting legacy `permissions` & `app_host_count`.
        let bad_seat = client
            .post(format!("{base}/v1/fade/org-instances/checkout"))
            .bearer_auth(&buyer_tok)
            .json(&json!({
                "org_instance_id": "inst-acme-01",
                "provider": "sandbox",
                "seat_count": 0
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_seat.status().as_u16(), 400);

        let bad_perms = client
            .post(format!("{base}/v1/fade/org-instances/checkout"))
            .bearer_auth(&buyer_tok)
            .json(&json!({
                "org_instance_id": "inst-acme-01",
                "provider": "stripe",
                "permissions": ["dev"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_perms.status().as_u16(), 400);

        let bad_host = client
            .post(format!("{base}/v1/fade/org-instances/checkout"))
            .bearer_auth(&buyer_tok)
            .json(&json!({
                "org_instance_id": "inst-acme-01",
                "provider": "stripe",
                "app_host_count": 4
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_host.status().as_u16(), 400);

        let unsupported = client.post(format!("{base}/v1/fade/org-instances/checkout"))
            .bearer_auth(&buyer_tok)
            .json(&json!({"org_instance_id":"inst_live","provider":"paypal","license_action":"purchase"}))
            .send().await.unwrap();
        assert_eq!(unsupported.status().as_u16(), 400);
        let co: Value = client
            .post(format!("{base}/v1/fade/org-instances/checkout"))
            .bearer_auth(&buyer_tok)
            .json(&json!({
                "org_instance_id": "inst-acme-01",
                "provider": "sandbox"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(co["ok"], json!(true));
        assert_eq!(co["amount_cents"], json!(SANDBOX_INSTANCE_CENTS));
        {
            let mut db = state.db.conn.lock().unwrap();
            let tx = db.transaction().unwrap();
            let id = co["order_id"].as_str().unwrap();
            assert!(matches!(crate::billing::apply_paid_order_settlement_verified(
                &tx, id, None, None, None), Err(CloudError::Conflict(_))));
            assert!(matches!(crate::billing::record_partial_or_full_refund(
                &tx, id, "partial", Some(1), false, None, None), Err(CloudError::Conflict(_))));
            assert!(matches!(crate::billing::apply_order_refund_with_channel(
                &tx, id, None, None, None), Err(CloudError::Conflict(_))));
        }
        assert_eq!(co["buyer_grants_org_admin"], json!(false));
        let order_id = co["order_id"].as_str().unwrap().to_string();

        state.db.conn.lock().unwrap().execute_batch(
            "CREATE TEMP TRIGGER reject_issue BEFORE INSERT ON fade_org_instance_audit_events
             BEGIN SELECT RAISE(ABORT,'fixture audit unavailable'); END;",
        ).unwrap();
        let failed = client.post(format!("{base}/v1/fade/org-instances/orders/{order_id}/settle"))
            .bearer_auth(&buyer_tok).json(&json!({"notification_id":"stripe_evt_001"}))
            .send().await.unwrap();
        assert!(failed.status().is_server_error());
        {
            let db = state.db.conn.lock().unwrap();
            let snapshot: (String, i64, i64) = db.query_row(
                "SELECT status, (SELECT COUNT(*) FROM fade_org_instance_licenses),
                        (SELECT COUNT(*) FROM fade_payment_notification_nonces)
                 FROM billing_orders WHERE order_id=?1", params![order_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            ).unwrap();
            assert_eq!(snapshot, ("pending".to_string(), 0, 0));
            db.execute_batch("DROP TRIGGER reject_issue").unwrap();
        }

        // 4. Idempotent settlement (`F08-05`: duplicate notification_id never double-grants!)
        let settle1: Value = client
            .post(format!("{base}/v1/fade/org-instances/orders/{order_id}/settle"))
            .bearer_auth(&buyer_tok)
            .json(&json!({ "notification_id": "stripe_evt_001" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(settle1["ok"], json!(true));
        assert_eq!(settle1["idempotent_duplicate"], json!(false));
        assert_eq!(settle1["org_member_created"], json!(false));
        let lic: SignedOrgInstanceLicense =
            serde_json::from_value(settle1["signed_license"].clone()).unwrap();
        lic.verify_signature(Some(&lic.issuer_public_key_b64))
            .expect("valid Ed25519 org instance license");
        assert!(!lic.payload.buyer_grants_org_admin);
        let exp1 = lic.payload.expires_at.clone();

        let settle2: Value = client
            .post(format!("{base}/v1/fade/org-instances/orders/{order_id}/settle"))
            .bearer_auth(&buyer_tok)
            .json(&json!({ "notification_id": "stripe_evt_001" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(settle2["idempotent_duplicate"], json!(true));
        assert_eq!(
            settle2["signed_license"]["payload"]["expires_at"].as_str().unwrap(),
            exp1
        );

        // 5. Activation record + Invoice + Legacy Reconcile (`F08-03`, `F08-05`)
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let org_kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let challenge = format!("wpmmcc-activate-v1:{}:inst-acme-01", lic.payload.license_id);
        let unsigned = client.post(format!("{base}/v1/fade/org-instances/activate"))
            .bearer_auth(&buyer_tok)
            .json(&json!({
                "org_instance_id": "inst-acme-01", "license_id": lic.payload.license_id,
                "org_public_key_b64": B64.encode(org_kp.public_key().as_ref())
            })).send().await.unwrap();
        assert_eq!(unsigned.status().as_u16(), 403);

        let act: Value = client
            .post(format!("{base}/v1/fade/org-instances/activate"))
            .bearer_auth(&buyer_tok)
            .json(&json!({
                "org_instance_id": "inst-acme-01",
                "license_id": lic.payload.license_id,
                "activation_signature_b64": B64.encode(org_kp.sign(challenge.as_bytes()).as_ref()),
                "org_public_key_b64": B64.encode(org_kp.public_key().as_ref())
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(act["status"], json!("activated"));
        let other_key = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let other = Ed25519KeyPair::from_pkcs8(other_key.as_ref()).unwrap();
        for (key, expected) in [(&org_kp, 200), (&other, 409)] {
            let response = client.post(format!("{base}/v1/fade/org-instances/activate"))
                .bearer_auth(&buyer_tok)
                .json(&json!({
                    "org_instance_id": "inst-acme-01", "license_id": lic.payload.license_id,
                    "activation_signature_b64": B64.encode(key.sign(challenge.as_bytes()).as_ref()),
                    "org_public_key_b64": B64.encode(key.public_key().as_ref())
                })).send().await.unwrap();
            assert_eq!(response.status().as_u16(), expected);
            if expected == 200 {
                let duplicate: Value = response.json().await.unwrap();
                assert_eq!(duplicate["idempotent_duplicate"], true);
                assert_eq!(duplicate["activated_at"], act["activated_at"]);
            }
        }

        let inv: Value = client
            .get(format!("{base}/v1/billing/orders/{order_id}/invoice"))
            .bearer_auth(&buyer_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(inv["ok"], json!(true));
        assert!(inv["sku"].as_str().unwrap().starts_with("org_instance_annual:"));
        assert_eq!(inv["net_cents"], SANDBOX_INSTANCE_CENTS);
        assert_eq!(inv["refunded_amount_cents"], 0);
        {
            let db = state.db.conn.lock().unwrap();
            for (id, sku, refund) in [
                ("old", "project_modular:seats=3", 25),
                ("traffic", "traffic_topup_gb:10", 0),
                ("unknown", "org_instance_annual_other", 0),
            ] {
                assert_eq!(db.execute(
                    "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency,
                     refunded_amount_cents, status, provider, created_at)
                     SELECT ?1, user_id, ?2, 100, 'USD', ?3, ?4, 'sandbox', created_at
                     FROM billing_orders WHERE order_id = ?5",
                    params![id, sku, refund, if refund == 0 { "paid" } else { "partially_refunded" }, order_id],
                ).unwrap(), 1);
            }
        }

        let rec: Value = client
            .get(format!("{base}/v1/billing/legacy-reconciliation"))
            .bearer_auth(&buyer_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rec["ok"], json!(true));
        assert_eq!(rec["historical_records_preserved"], json!(true));
        assert_eq!(rec["fade_org_instance_orders"].as_array().unwrap().len(), 1);
        for (bucket, id, net) in [
            ("legacy_seat_or_module_orders", "old", 75),
            ("traffic_orders", "traffic", 100),
            ("unclassified_orders", "unknown", 100),
        ] {
            assert_eq!(rec[bucket].as_array().unwrap().len(), 1);
            assert_eq!(rec[bucket][0]["order_id"], id);
            assert_eq!(rec[bucket][0]["net_cents"], net);
        }
        let mismatch = (
            lic.payload.license_id.clone(), "different-order".to_string(), "inst-acme-01".to_string(),
            "issued".to_string(), None, exp1.clone(), 0, Some(DEFAULT_ORG_INSTANCE_SEATS as i64),
            Some(serde_json::to_string(&lic).unwrap()),
        );
        assert!(matches!(buyer_license_json(mismatch, &lic.issuer_public_key_b64), Err(CloudError::Conflict(_))));
        let mut invalid = billing::load_order(&state, &order_id).await.unwrap().unwrap();
        invalid.refunded_amount_cents = invalid.amount_cents + 1;
        assert!(matches!(order_net(&invalid), Err(CloudError::Conflict(_))));

        // 6. Release matrix (`F08-04`)
        let rels: Value = client
            .get(format!("{base}/v1/fade/releases/catalog"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rels["releases"].as_array().unwrap().len(), 12);

        // 7. T09 (Decision D3): Org -> Official online public template submission is permanently disabled (410),
        // while GET remains read-only for historical archive inspection (historical_metadata_only=true, downloadable=false).
        let bundle = json!({
            "license_id": lic.payload.license_id,
            "org_instance_id": "inst-acme-01",
            "source_org_template_id": "otpl_001",
            "name": "Acme Clean Public Starter",
            "resource_kind": "dev_template",
            "version": "1.2.0",
            "sanitized_no_private_secrets": true
        });
        let bundle_bytes = serde_json::to_vec(&bundle).unwrap();
        let sig = org_kp.sign(&bundle_bytes);

        for path in [
            "/v1/org-templates/public-submissions",
            "/v1/fade/public-submissions",
        ] {
            let disabled = client
                .post(format!("{base}{path}"))
                .json(&json!({
                    "public_submission_bundle": bundle,
                    "org_approval_signature_b64": B64.encode(sig.as_ref()),
                    "org_public_key_b64": B64.encode(org_kp.public_key().as_ref())
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(disabled.status().as_u16(), 410);
            let body: Value = disabled.json().await.unwrap();
            assert_eq!(body["code"], "ORG_PUBLIC_SUBMISSION_DISABLED");
        }
        let decide_disabled = client
            .post(format!("{base}/v1/admin/org-templates/public-submissions/ptsub_legacy_1/decide"))
            .header("x-admin-secret", "admin_sec")
            .json(&json!({ "approved": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(decide_disabled.status().as_u16(), 410);

        // Seed a historical submission row and verify read-only archive flags
        {
            let db = state.db.conn.lock().unwrap();
            db.execute(
                "INSERT INTO fade_public_template_submissions (
                    submission_id, org_instance_id, source_org_template_id, name, resource_kind, version,
                    status, bundle_json, org_signature_b64, org_public_key_b64, published_public_template_id,
                    created_at, updated_at
                 ) VALUES (
                    'ptsub_legacy_1', 'inst-acme-01', 'otpl_001', 'Historical Org Template', 'dev_template', '1.0.0',
                    'approved_public', '{}', 'sig', 'pk', 'pub_tpl_legacy',
                    '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'
                 )",
                [],
            )
            .unwrap();
        }
        let pub_list: Value = client
            .get(format!("{base}/v1/fade/public-submissions"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(pub_list["historical_archive_only"], json!(true));
        assert_eq!(pub_list["public_templates"].as_array().unwrap().len(), 1);
        assert_eq!(pub_list["public_templates"][0]["historical_metadata_only"], json!(true));
        assert_eq!(pub_list["public_templates"][0]["downloadable"], json!(false));

        for duplicate in [false, true] {
            let refund: Value = client.post(format!("{base}/v1/fade/org-instances/orders/{order_id}/refund"))
                .bearer_auth(&buyer_tok).send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
            assert_eq!(refund["status"], "refunded");
            assert_eq!(refund["idempotent_duplicate"].as_bool().unwrap_or(false), duplicate);
        }
        let refunded: Value = client.get(format!("{base}/v1/fade/org-instances"))
            .bearer_auth(&buyer_tok).send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
        assert_eq!(refunded["instances"][0]["status"], "revoked_refunded");
        assert!(refunded["instances"][0]["signed_license"].is_null());
        let after: Value = client.get(format!("{base}/v1/org-templates/public-submissions"))
            .send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
        assert_eq!(after, pub_list);
        let invoice: Value = client.get(format!("{base}/v1/billing/orders/{order_id}/invoice"))
            .bearer_auth(&buyer_tok).send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
        assert_eq!(invoice["net_cents"], 0);
        assert_eq!(invoice["refunded_amount_cents"], SANDBOX_INSTANCE_CENTS);
        let replay = client.post(format!("{base}/v1/fade/org-instances/orders/{order_id}/settle"))
            .bearer_auth(&buyer_tok).json(&json!({"notification_id":"stripe_evt_001"})).send().await.unwrap();
        assert_eq!(replay.status().as_u16(), 409);
        let mut previous_expiry = None;
        for count in 0..=1 {
            let checkout: Value = client.post(format!("{base}/v1/fade/org-instances/checkout"))
                .bearer_auth(&buyer_tok).json(&json!({"org_instance_id":"inst-acme-01","provider":"sandbox"}))
                .send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
            let id = checkout["order_id"].as_str().unwrap();
            let order: Value = client.post(format!("{base}/v1/fade/org-instances/orders/{id}/settle"))
                .bearer_auth(&buyer_tok).json(&json!({"notification_id":id}))
                .send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
            assert_ne!(order["license_id"], lic.payload.license_id);
            assert_eq!(order["renewed_count"], count);
            let payload = &order["signed_license"]["payload"];
            let parse = |name: &str| chrono::DateTime::parse_from_rfc3339(payload[name].as_str().unwrap()).unwrap();
            let anchor = previous_expiry.unwrap_or_else(|| parse("issued_at"));
            assert_eq!(parse("expires_at"), anchor + Duration::days(365));
            previous_expiry = Some(parse("expires_at"));
            let list: Value = client.get(format!("{base}/v1/fade/org-instances"))
                .bearer_auth(&buyer_tok).send().await.unwrap().json().await.unwrap();
            assert_eq!(list["instances"][0]["status"], "issued");
            assert!(list["instances"][0]["activated_at"].is_null());
        }

        let mut query = wpmmcc_protocol::LicenseRefundQuery {
            signed_license: lic,
            nonce: Uuid::new_v4().simple().to_string(),
        };
        let mut status: wpmmcc_protocol::LicenseRefundStatus = client
            .post(format!("{base}/v1/fade/org-instances/refund-status"))
            .json(&query).send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
        let issuer = state.official_template_public_key_b64();
        assert!(status.refunded);
        query.verify_status(&status, &issuer).unwrap();
        status.refunded = false;
        assert!(query.verify_status(&status, &issuer).is_err());
        status.refunded = true;
        query.nonce = Uuid::new_v4().simple().to_string();
        assert!(query.verify_status(&status, &issuer).is_err());
        let mut missing = query.signed_license.payload.clone();
        missing.license_id = "not-in-ledger".into();
        query.signed_license = SignedOrgInstanceLicense::sign_with_keypair(
            missing, &state.official_template_signing_key).unwrap();
        let unknown = client.post(format!("{base}/v1/fade/org-instances/refund-status"))
            .json(&query).send().await.unwrap();
        assert_eq!(unknown.status().as_u16(), 409);
        query.signed_license.payload.org_instance_id = "unrelated".into();
        let rejected = client.post(format!("{base}/v1/fade/org-instances/refund-status"))
            .json(&query).send().await.unwrap();
        assert_eq!(rejected.status().as_u16(), 403);
        handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn r17_r18_r19_identity_channel_parity_expiry_and_snapshot_recovery_window() {
        let dir: PathBuf = std::env::temp_dir().join(format!(
            "wpmmcc-fade-r17-r19-test-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = CloudDb::open(&dir.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.join("storage"),
            "bill_sec_test_123456".into(),
            "internal_sec_test_1234".into(),
            "cdn_sec_test_123456".into(),
            "admin_sec_test_12345".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let s_clone = state.clone();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                build_router(s_clone)
                    .into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // R17: Personal free & public catalog/registry/template routes require zero login.
        for path in [
            "/v1/templates",
            "/v1/meta/catalog/snapshot",
            "/v1/meta/registry/bundle",
            "/v1/fade/releases/catalog",
        ] {
            let resp = client.get(format!("{base}{path}")).send().await.unwrap();
            assert_eq!(resp.status().as_u16(), 200, "public free path {path} failed");
        }

        // Register buyer (website account) and verify zero org membership exists.
        let reg: Value = client
            .post(format!("{base}/v1/auth/register"))
            .json(&json!({
                "email": "r17-buyer@acme.example",
                "password": "BuyerPassword#2026"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let buyer_tok = reg["access_token"].as_str().unwrap().to_string();
        let buyer_uid = reg["user_id"].as_str().unwrap().to_string();

        // R18: Channel parity across stripe, alipay, wechat_pay, sandbox for quote & checkout.
        for (provider, expected_currency, expected_1gb_cents) in [
            ("stripe", "USD", 20_i64),
            ("alipay", "CNY", 150_i64),
            ("wechat_pay", "CNY", 150_i64),
            ("sandbox", "USD", 20_i64),
        ] {
            let q_ok = client
                .post(format!("{base}/v1/billing/quote"))
                .json(&json!({
                    "plan_type": "traffic_topup",
                    "provider": provider,
                    "traffic_gb": 5
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(q_ok.status().as_u16(), 200);
            let q_json: Value = q_ok.json().await.unwrap();
            assert_eq!(q_json["currency"], json!(expected_currency));
            assert_eq!(q_json["total_amount_cents"], json!(expected_1gb_cents * 5));

            let q_zero = client
                .post(format!("{base}/v1/billing/quote"))
                .json(&json!({
                    "plan_type": "traffic_topup_gb",
                    "provider": provider,
                    "traffic_gb": 0
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(q_zero.status().as_u16(), 400);

            for forbidden_plan in ["project_modular", "app_host", "seat"] {
                let q_bad = client
                    .post(format!("{base}/v1/billing/quote"))
                    .json(&json!({
                        "plan_type": forbidden_plan,
                        "provider": provider,
                        "seat_count": 3
                    }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(q_bad.status().as_u16(), 410);
                let q_bad_body: Value = q_bad.json().await.unwrap();
                assert_eq!(q_bad_body["code"], "FADE_LEGACY_MODULAR_RETIRED");

                let co_bad = client
                    .post(format!("{base}/v1/billing/checkout"))
                    .bearer_auth(&buyer_tok)
                    .json(&json!({
                        "sku": forbidden_plan,
                        "provider": provider
                    }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(co_bad.status().as_u16(), 410);
                let co_bad_body: Value = co_bad.json().await.unwrap();
                assert_eq!(co_bad_body["code"], "FADE_LEGACY_MODULAR_RETIRED");
            }

            let traf_co = client
                .post(format!("{base}/v1/billing/checkout"))
                .bearer_auth(&buyer_tok)
                .json(&json!({
                    "sku": "traffic_topup_gb:2",
                    "provider": provider,
                    "traffic_gb": 2
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(traf_co.status().as_u16(), 200);
            let traf_json: Value = traf_co.json().await.unwrap();
            assert_eq!(traf_json["currency"], json!(expected_currency));
            assert_eq!(traf_json["amount_cents"], json!(expected_1gb_cents * 2));
        }

        // Unsupported channel rejected consistently across quote & instance checkout.
        let bad_quote_prov = client
            .post(format!("{base}/v1/billing/quote"))
            .json(&json!({
                "plan_type": "traffic_topup",
                "provider": "unsupported_pay",
                "traffic_gb": 2
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_quote_prov.status().as_u16(), 400);

        let mismatch_gb = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&buyer_tok)
            .json(&json!({
                "sku": "traffic_topup_gb:2",
                "provider": "sandbox",
                "traffic_gb": 5
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(mismatch_gb.status().as_u16(), 400);

        for (idx, (live_prov, exp_cur)) in [("stripe", "USD"), ("alipay", "CNY"), ("wechat_pay", "CNY")]
            .into_iter()
            .enumerate()
        {
            let resp = client
                .post(format!("{base}/v1/fade/org-instances/checkout"))
                .bearer_auth(&buyer_tok)
                .json(&json!({
                    "org_instance_id": format!("inst-r18-parity-{idx}"),
                    "provider": live_prov,
                    "license_action": "purchase"
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status().as_u16(), 200);
            let body: Value = resp.json().await.unwrap();
            assert_eq!(body["provider"], json!(live_prov));
            assert_eq!(body["currency"], json!(exp_cur));
            assert_eq!(body["license_action"], json!("new"));
        }

        // R17 + R19: Purchase & settle org instance license -> verify zero org_members created.
        let co: Value = client
            .post(format!("{base}/v1/fade/org-instances/checkout"))
            .bearer_auth(&buyer_tok)
            .json(&json!({
                "org_instance_id": "inst-r19-cycle",
                "provider": "sandbox"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(co["buyer_grants_org_admin"], json!(false));
        let ord1 = co["order_id"].as_str().unwrap().to_string();

        let settle1: Value = client
            .post(format!("{base}/v1/fade/org-instances/orders/{ord1}/settle"))
            .bearer_auth(&buyer_tok)
            .json(&json!({ "notification_id": "r19_evt_1" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(settle1["org_member_created"], json!(false));
        let lic1: SignedOrgInstanceLicense =
            serde_json::from_value(settle1["signed_license"].clone()).unwrap();

        {
            let db = state.db.conn.lock().unwrap();
            let org_cnt: i64 = db
                .query_row(
                    "SELECT COUNT(*) FROM org_members WHERE user_id = ?1",
                    params![buyer_uid],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(org_cnt, 0, "R17: website buyer must never auto-bind as org member");
        }

        let me_resp: Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&buyer_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_resp["role"], json!("user"));
        assert!(me_resp.get("org_id").is_none());

        // R19: Simulate expiry -> expired license rejects activation, refund-status still signed false,
        // and renewal from expired anchors new expiry to >= now + 365 days.
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let org_kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let past_exp = (Utc::now() - Duration::days(2)).to_rfc3339();
        let mut expired_payload = lic1.payload.clone();
        expired_payload.expires_at = past_exp.clone();
        let expired_cert = SignedOrgInstanceLicense::sign_with_keypair(
            expired_payload,
            &state.official_template_signing_key,
        )
        .unwrap();
        {
            let db = state.db.conn.lock().unwrap();
            db.execute(
                "UPDATE fade_org_instance_licenses SET expires_at = ?1, signed_license_json = ?2 WHERE license_id = ?3",
                params![past_exp, serde_json::to_string(&expired_cert).unwrap(), lic1.payload.license_id],
            )
            .unwrap();
        }
        let challenge1 = format!("wpmmcc-activate-v1:{}:inst-r19-cycle", lic1.payload.license_id);
        let expired_act = client
            .post(format!("{base}/v1/fade/org-instances/activate"))
            .bearer_auth(&buyer_tok)
            .json(&json!({
                "org_instance_id": "inst-r19-cycle",
                "license_id": lic1.payload.license_id,
                "org_public_key_b64": B64.encode(org_kp.public_key().as_ref()),
                "activation_signature_b64": B64.encode(org_kp.sign(challenge1.as_bytes()).as_ref())
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(expired_act.status().as_u16(), 403);

        let issuer = state.official_template_public_key_b64();
        let q_exp = wpmmcc_protocol::LicenseRefundQuery {
            signed_license: lic1.clone(),
            nonce: Uuid::new_v4().simple().to_string(),
        };
        let st_exp: wpmmcc_protocol::LicenseRefundStatus = client
            .post(format!("{base}/v1/fade/org-instances/refund-status"))
            .json(&q_exp)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        q_exp.verify_status(&st_exp, &issuer).unwrap();
        assert!(!st_exp.refunded, "expired unrefunded license must report refunded=false");

        // Renew from expired -> expires_at anchored at now + 365 days (not past_exp + 365 days!)
        let co_ren: Value = client
            .post(format!("{base}/v1/fade/org-instances/checkout"))
            .bearer_auth(&buyer_tok)
            .json(&json!({ "org_instance_id": "inst-r19-cycle", "provider": "sandbox" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord2 = co_ren["order_id"].as_str().unwrap().to_string();
        let before_renew = Utc::now();
        let settle2: Value = client
            .post(format!("{base}/v1/fade/org-instances/orders/{ord2}/settle"))
            .bearer_auth(&buyer_tok)
            .json(&json!({ "notification_id": "r19_evt_2" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(settle2["renewed_count"], json!(1));
        let lic2: SignedOrgInstanceLicense =
            serde_json::from_value(settle2["signed_license"].clone()).unwrap();
        let new_exp = chrono::DateTime::parse_from_rfc3339(&lic2.payload.expires_at)
            .unwrap()
            .with_timezone(&Utc);
        assert!(new_exp >= before_renew + Duration::days(364));

        // Activate renewed license, then refund -> repurchase -> check refund-status for both.
        let challenge2 = format!("wpmmcc-activate-v1:{}:inst-r19-cycle", lic2.payload.license_id);
        let act2 = client
            .post(format!("{base}/v1/fade/org-instances/activate"))
            .bearer_auth(&buyer_tok)
            .json(&json!({
                "org_instance_id": "inst-r19-cycle",
                "license_id": lic2.payload.license_id,
                "org_public_key_b64": B64.encode(org_kp.public_key().as_ref()),
                "activation_signature_b64": B64.encode(org_kp.sign(challenge2.as_bytes()).as_ref())
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(act2.status().as_u16(), 200);

        let ref_resp = client
            .post(format!("{base}/v1/fade/org-instances/orders/{ord2}/refund"))
            .bearer_auth(&buyer_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(ref_resp.status().as_u16(), 200);

        let co_rep: Value = client
            .post(format!("{base}/v1/fade/org-instances/checkout"))
            .bearer_auth(&buyer_tok)
            .json(&json!({ "org_instance_id": "inst-r19-cycle", "provider": "sandbox" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord3 = co_rep["order_id"].as_str().unwrap().to_string();
        let settle3: Value = client
            .post(format!("{base}/v1/fade/org-instances/orders/{ord3}/settle"))
            .bearer_auth(&buyer_tok)
            .json(&json!({ "notification_id": "r19_evt_3" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let lic3: SignedOrgInstanceLicense =
            serde_json::from_value(settle3["signed_license"].clone()).unwrap();

        // Refunded lic2 remains refunded=true even after lic3 replaced the row; lic3 is refunded=false.
        let q_old = wpmmcc_protocol::LicenseRefundQuery {
            signed_license: lic2.clone(),
            nonce: Uuid::new_v4().simple().to_string(),
        };
        let st_old: wpmmcc_protocol::LicenseRefundStatus = client
            .post(format!("{base}/v1/fade/org-instances/refund-status"))
            .json(&q_old)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        q_old.verify_status(&st_old, &issuer).unwrap();
        assert!(st_old.refunded);

        let q_new = wpmmcc_protocol::LicenseRefundQuery {
            signed_license: lic3.clone(),
            nonce: Uuid::new_v4().simple().to_string(),
        };
        let st_new: wpmmcc_protocol::LicenseRefundStatus = client
            .post(format!("{base}/v1/fade/org-instances/refund-status"))
            .json(&q_new)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        q_new.verify_status(&st_new, &issuer).unwrap();
        assert!(!st_new.refunded);

        // Snapshot recovery window check: simulate DB restored to pre-repurchase snapshot
        // (remove lic3 from ledger) -> refund-status MUST fail closed with 409 Conflict!
        {
            let db = state.db.conn.lock().unwrap();
            db.execute(
                "DELETE FROM fade_org_instance_licenses WHERE license_id = ?1",
                params![lic3.payload.license_id],
            )
            .unwrap();
        }
        let q_missing = wpmmcc_protocol::LicenseRefundQuery {
            signed_license: lic3,
            nonce: Uuid::new_v4().simple().to_string(),
        };
        let st_missing = client
            .post(format!("{base}/v1/fade/org-instances/refund-status"))
            .json(&q_missing)
            .send()
            .await
            .unwrap();
        assert_eq!(
            st_missing.status().as_u16(),
            409,
            "post-restore missing license must fail closed (409), never falsely claim refunded=false"
        );

        handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn decision_21_org_instance_seats_checkout_addon_refund_and_v1_compat() {
        let dir = std::env::temp_dir().join(format!("wpmmcc_d21_seats_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = CloudDb::open(&dir.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let s_clone = state.clone();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                build_router(s_clone)
                    .into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        let reg: Value = client
            .post(format!("{base}/v1/auth/register"))
            .json(&json!({ "email": "d21-buyer@acme.example", "password": "BuyerPassword#2026" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let buyer_tok = reg["access_token"].as_str().unwrap().to_string();
        let buyer_uid = reg["user_id"].as_str().unwrap().to_string();

        // 1. O01 Pure Node Checkout: flat node license rate (NO seat multiplication even if seat_count passed)
        let co: Value = client
            .post(format!("{base}/v1/fade/org-instances/checkout"))
            .bearer_auth(&buyer_tok)
            .json(&json!({
                "org_instance_id": "inst-d21-01",
                "provider": "sandbox",
                "seat_count": 25
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(co["license_model"], json!("node_only"));
        assert!(co["seat_limit"].is_null());
        assert_eq!(co["amount_cents"], json!(SANDBOX_INSTANCE_CENTS));
        let inst_ord_id = co["order_id"].as_str().unwrap().to_string();

        client
            .post(format!("{base}/v1/fade/org-instances/orders/{inst_ord_id}/settle"))
            .bearer_auth(&buyer_tok)
            .json(&json!({ "notification_id": "d21_evt_1" }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        let list1: Value = client
            .get(format!("{base}/v1/fade/org-instances"))
            .bearer_auth(&buyer_tok)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(list1["instances"].as_array().unwrap().len(), 1);
        let lic1_json = &list1["instances"][0];
        assert!(lic1_json["seat_limit"].is_null());
        assert_eq!(lic1_json["license_model"], json!("node_only"));
        let lic1: wpmmcc_protocol::SignedOrgInstanceLicense =
            serde_json::from_value(lic1_json["signed_license"].clone()).unwrap();
        assert_eq!(lic1.payload.schema_version, 2);
        assert_eq!(lic1.payload.seat_limit, None);
        assert_eq!(
            lic1.payload.included_features,
            wpmmcc_protocol::ORG_LICENSE_V2_INCLUDED_FEATURES
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>()
        );
        let issuer = state.official_template_public_key_b64();
        lic1.verify_signature(Some(&issuer)).unwrap();

        // 2. O01: Seat addon SKU is retired with 410 FADE_SEAT_SKU_RETIRED across all checkout routes
        let addon_co = client
            .post(format!("{base}/v1/fade/org-instances/seats/checkout"))
            .bearer_auth(&buyer_tok)
            .json(&json!({
                "org_instance_id": "inst-d21-01",
                "provider": "sandbox",
                "seat_count": 10
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(addon_co.status().as_u16(), 410);
        let addon_body: Value = addon_co.json().await.unwrap();
        assert_eq!(addon_body["code"], json!("FADE_SEAT_SKU_RETIRED"));

        let seat_sku_inst = client
            .post(format!("{base}/v1/fade/org-instances/checkout"))
            .bearer_auth(&buyer_tok)
            .json(&json!({
                "org_instance_id": "inst-d21-01",
                "sku": "org_seat_addon",
                "provider": "sandbox"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(seat_sku_inst.status().as_u16(), 410);
        let seat_sku_body: Value = seat_sku_inst.json().await.unwrap();
        assert_eq!(seat_sku_body["code"], json!("FADE_SEAT_SKU_RETIRED"));

        // 3. Legacy v1 & v2 seat-bound certificates stay strictly read-only verifiable in GET /v1/fade/org-instances
        let now_str = Utc::now().to_rfc3339();
        let exp_str = (Utc::now() + Duration::days(365)).to_rfc3339();
        let legacy_v1_payload = wpmmcc_protocol::OrgInstanceLicensePayload {
            schema_version: 1,
            license_id: "lic_v1_compat".into(),
            org_instance_id: "inst-v1-compat".into(),
            order_id: "ord_v1_compat".into(),
            organization_id: None,
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: now_str.clone(),
            expires_at: exp_str.clone(),
            seat_limit: None,
            included_features: Vec::new(),
        };
        let legacy_v1_signed = wpmmcc_protocol::SignedOrgInstanceLicense::sign_with_keypair(
            legacy_v1_payload,
            &state.official_template_signing_key,
        )
        .unwrap();
        let legacy_v2_payload = wpmmcc_protocol::OrgInstanceLicensePayload {
            schema_version: 2,
            license_id: "lic_v2_legacy_seats".into(),
            org_instance_id: "inst-v2-legacy-seats".into(),
            order_id: "ord_v2_legacy_seats".into(),
            organization_id: None,
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: now_str.clone(),
            expires_at: exp_str.clone(),
            seat_limit: Some(25),
            included_features: wpmmcc_protocol::ORG_LICENSE_V2_INCLUDED_FEATURES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        };
        let legacy_v2_signed = wpmmcc_protocol::SignedOrgInstanceLicense::sign_with_keypair(
            legacy_v2_payload,
            &state.official_template_signing_key,
        )
        .unwrap();
        {
            let conn = state.db.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, status, provider, paid_at, created_at)
                 VALUES ('ord_v1_compat', ?1, 'org_instance_annual:inst-v1-compat', 100, 'USD', 'paid', 'sandbox', ?2, ?2),
                        ('ord_v2_legacy_seats', ?1, 'org_instance_annual:inst-v2-legacy-seats', 350, 'USD', 'paid', 'sandbox', ?2, ?2)",
                params![buyer_uid, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO fade_org_instance_licenses (
                    license_id, order_id, buyer_user_id, org_instance_id, status,
                    expires_at, signed_license_json, seat_limit, created_at, updated_at
                 ) VALUES ('lic_v1_compat', 'ord_v1_compat', ?1, 'inst-v1-compat', 'issued', ?2, ?3, NULL, ?4, ?4),
                          ('lic_v2_legacy_seats', 'ord_v2_legacy_seats', ?1, 'inst-v2-legacy-seats', 'issued', ?2, ?5, 25, ?4, ?4)",
                params![
                    buyer_uid,
                    exp_str,
                    serde_json::to_string(&legacy_v1_signed).unwrap(),
                    now_str,
                    serde_json::to_string(&legacy_v2_signed).unwrap(),
                ],
            )
            .unwrap();
        }
        let list4: Value = client
            .get(format!("{base}/v1/fade/org-instances"))
            .bearer_auth(&buyer_tok)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let v1_entry = list4["instances"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["license_id"] == "lic_v1_compat")
            .expect("legacy v1 license must be returned");
        assert!(v1_entry["seat_limit"].is_null());
        assert_eq!(v1_entry["license_model"], json!("legacy_v1_node"));
        let v1_signed: wpmmcc_protocol::SignedOrgInstanceLicense =
            serde_json::from_value(v1_entry["signed_license"].clone()).unwrap();
        assert_eq!(v1_signed.payload.schema_version, 1);

        let v2_legacy_entry = list4["instances"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["license_id"] == "lic_v2_legacy_seats")
            .expect("legacy v2 seat-bound license must remain verifiable read-only");
        assert_eq!(v2_legacy_entry["seat_limit"], json!(25));
        assert_eq!(v2_legacy_entry["license_model"], json!("legacy_seat_bound"));
        let v2_legacy_signed: wpmmcc_protocol::SignedOrgInstanceLicense =
            serde_json::from_value(v2_legacy_entry["signed_license"].clone()).unwrap();
        v2_legacy_signed.verify_signature(Some(&issuer)).unwrap();

        handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
