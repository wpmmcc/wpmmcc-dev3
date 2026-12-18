use super::*;
use crate::pg_store::PgMirrorStore;

type Order = (String, String, String, i64, String, i64);
type License = (String, String, String, String, i64, String, String, Option<String>, Option<String>);

const LICENSE_SQL: &str =
    "SELECT l.buyer_user_id, l.license_id, l.order_id,
            CASE WHEN o.provider='sandbox' AND o.user_id=l.buyer_user_id
                  AND o.sku=('org_instance_annual:' || l.org_instance_id)
                  AND ((o.status='paid' AND l.status<>'revoked_refunded' AND o.refunded_amount_cents=0)
                    OR (o.status='refunded' AND l.status='revoked_refunded' AND o.refunded_amount_cents=o.amount_cents))
                 THEN l.status ELSE 'inconsistent' END,
            l.renewed_count, l.expires_at, l.signed_license_json, l.activated_org_pubkey_b64, l.activated_at
     FROM fade_org_instance_licenses l LEFT JOIN billing_orders o ON o.order_id=l.order_id
     WHERE l.org_instance_id=$1";

pub(super) enum Request<'a> {
    Checkout { instance: &'a str, order: &'a str },
    Settle { order: &'a str, notification: &'a str, trade: Option<&'a str> },
    Activate { instance: &'a str, license: &'a str, key: &'a str },
    Refund { order: &'a str },
}

impl<'a> Request<'a> {
    fn order_id(&self) -> Option<&'a str> {
        match *self {
            Self::Settle { order, .. } | Self::Refund { order } => Some(order),
            _ => None,
        }
    }

    fn instance(&self, buyer: &str, row: Option<Order>) -> Result<String, CloudError> {
        match *self {
            Self::Checkout { instance, .. } | Self::Activate { instance, .. } => Ok(instance.to_owned()),
            Self::Settle { .. } | Self::Refund { .. } => {
                let (owner, sku, status, amount, currency, refunded) =
                    row.ok_or_else(|| CloudError::NotFound("订单不存在".into()))?;
                if owner != buyer {
                    return Err(CloudError::Forbidden("无权操作他人订单".into()));
                }
                let id = sku.strip_prefix("org_instance_annual:").filter(|id| valid_instance(id))
                    .ok_or_else(|| CloudError::BadRequest("非组织后台实例授权订单".into()))?;
                let expected_refund = if status == "refunded" { amount } else { 0 };
                if amount <= 0 || refunded != expected_refund {
                    return Err(CloudError::Conflict("退款金额与订单状态不一致".into()));
                }
                match self {
                    Self::Settle { .. } if status == "pending" && amount == SANDBOX_INSTANCE_CENTS && currency == "USD" => {}
                    Self::Settle { .. } if status == "paid" => {}
                    Self::Refund { .. } if matches!(status.as_str(), "paid" | "refunded") => {}
                    _ => return Err(CloudError::Conflict("订单金额或状态不允许本次操作".into())),
                }
                Ok(id.to_owned())
            }
        }
    }
}

pub(super) fn valid_instance(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

struct Audit {
    license: String,
    event: &'static str,
    detail: String,
}

enum Write {
    Checkout(String),
    Grant { cert: Box<SignedOrgInstanceLicense>, count: i64, nonce: String, trade: String },
    Activate { key: String, at: String },
    Refund(String),
}

struct Decision {
    response: Value,
    write: Option<Write>,
    audit: Option<Audit>,
}

fn decide(
    state: &CloudState, buyer: &str, instance: &str, request: Request<'_>,
    status: &str, current: Option<License>,
) -> Result<Decision, CloudError> {
    if let Some(row) = &current && row.0 != buyer {
        return Err(if matches!(request, Request::Activate { .. }) {
            CloudError::NotFound("实例许可证不存在".into())
        } else {
            CloudError::Forbidden("FADE_INSTANCE_OWNERSHIP_CONFLICT: 实例已归属其他购买者".into())
        });
    }
    if let Some((_, id, order, prior, count, expiry, raw, _, at)) = &current {
        if prior == "inconsistent" {
            return Err(CloudError::Conflict("实例与沙箱订单不一致，请先对账".into()));
        }
        if prior != "revoked_refunded" && status != "paid"
            && matches!(request, Request::Settle { .. } | Request::Activate { .. })
        {
            buyer_license_json(
                (id.clone(), order.clone(), instance.into(), prior.clone(), at.clone(), expiry.clone(), *count, Some(raw.clone())),
                &state.official_template_public_key_b64(),
            )?;
        }
    }
    let now = Utc::now();
    match request {
        Request::Checkout { order, .. } => Ok(Decision {
            response: json!({
                "ok":true, "order_id":order, "org_instance_id":instance, "sku":"org_instance_annual",
                "amount_cents":SANDBOX_INSTANCE_CENTS, "currency":"USD", "provider":"sandbox",
                "buyer_grants_org_admin":false,
            }),
            write: Some(Write::Checkout(order.into())), audit: None,
        }),
        Request::Settle { order, notification, trade } => {
            if status == "paid" {
                let Some((_, id, previous, prior, count, expiry, raw, _, at)) = current else {
                    return Err(CloudError::Conflict("已结算订单缺少授权记录".into()));
                };
                if previous != order || !matches!(prior.as_str(), "issued" | "activated") {
                    return Err(CloudError::Conflict("订单与当前有效授权不一致，请查阅历史订单".into()));
                }
                let verified = buyer_license_json(
                    (id.clone(), previous, instance.into(), prior, at, expiry, count, Some(raw)),
                    &state.official_template_public_key_b64(),
                )?;
                return Ok(Decision {
                    response: json!({
                        "ok":true, "idempotent_duplicate":true, "license_id":id,
                        "org_instance_id":instance, "renewed_count":count,
                        "signed_license":verified["signed_license"], "org_member_created":false,
                    }),
                    write: None, audit: None,
                });
            }
            let (id, anchor, count, event) = match current {
                Some((_, id, _, prior, count, expiry, _, _, _)) if prior != "revoked_refunded" => {
                    if !matches!(prior.as_str(), "issued" | "activated" | "expired") || count < 0 {
                        return Err(CloudError::Conflict("原授权状态异常，无法续费".into()));
                    }
                    let expiry = chrono::DateTime::parse_from_rfc3339(&expiry)
                        .map_err(|_| CloudError::Conflict("原授权到期时间无效".into()))?;
                    let next = count.checked_add(1).ok_or_else(|| CloudError::Conflict("续费次数异常".into()))?;
                    (id, expiry.with_timezone(&Utc).max(now), next, "renewed")
                }
                _ => (format!("flic_{}", &Uuid::new_v4().simple().to_string()[..14]), now, 0, "issued"),
            };
            let expiry = anchor.checked_add_signed(Duration::days(365))
                .ok_or_else(|| CloudError::Conflict("授权期限超出范围".into()))?.to_rfc3339();
            let cert = SignedOrgInstanceLicense::sign_with_keypair(OrgInstanceLicensePayload {
                schema_version: 1, license_id: id.clone(), order_id: order.into(),
                org_instance_id: instance.into(), organization_id: None,
                plan_sku: "org_instance_annual".into(), buyer_grants_org_admin: false,
                issued_at: now.to_rfc3339(), expires_at: expiry.clone(),
            }, &state.official_template_signing_key).map_err(CloudError::Internal)?;
            Ok(Decision {
                response: json!({
                    "ok":true, "idempotent_duplicate":false, "license_id":id, "org_instance_id":instance,
                    "event_kind":event, "renewed_count":count, "expires_at":expiry,
                    "signed_license":cert, "org_member_created":false,
                }),
                write: Some(Write::Grant {
                    cert: Box::new(cert), count, nonce: format!("{order}:{notification}"),
                    trade: trade.unwrap_or("sandbox_trade").into(),
                }),
                audit: Some(Audit { license:id, event, detail:json!({"order_id":order,"expires_at":expiry}).to_string() }),
            })
        }
        Request::Activate { license, key, .. } => {
            let Some((_, id, _, prior, _, expiry, _, pinned, activated)) = current.filter(|row| row.1 == license) else {
                return Err(CloudError::NotFound("实例许可证不存在".into()));
            };
            if !matches!(prior.as_str(), "issued" | "activated")
                || !chrono::DateTime::parse_from_rfc3339(&expiry).is_ok_and(|date| date > now)
            {
                return Err(CloudError::Forbidden("实例许可证已失效，禁止激活".into()));
            }
            if pinned.as_deref().is_some_and(|pk| pk != key) {
                return Err(CloudError::Conflict("FADE_LICENSE_CLONE_DETECTED: 许可证已绑定其他实例公钥".into()));
            }
            let duplicate = prior == "activated" && pinned.is_some() && activated.is_some();
            let at = activated.unwrap_or_else(|| now.to_rfc3339());
            Ok(Decision {
                response: json!({"ok":true,"license_id":id,"org_instance_id":instance,
                    "status":"activated","activated_at":at,"idempotent_duplicate":duplicate}),
                write: (!duplicate).then(|| Write::Activate { key: key.into(), at }),
                audit: (!duplicate).then(|| Audit {
                    license:id, event:"activated", detail:json!({"org_public_key_b64":key}).to_string(),
                }),
            })
        }
        Request::Refund { order } => {
            let duplicate = status == "refunded";
            let audit = if duplicate {
                None
            } else {
                let Some(row) = current.filter(|row| row.2 == order && row.3 != "revoked_refunded") else {
                    return Err(CloudError::Conflict("仅可撤销当前授权对应的订单，历史续费需单独对账".into()));
                };
                Some(Audit { license:row.1, event:"refunded", detail:json!({"order_id":order}).to_string() })
            };
            Ok(Decision {
                response: json!({"ok":true,"order_id":order,"status":"refunded",
                    "instance_license_status":"revoked_refunded","idempotent_duplicate":duplicate}),
                write: (!duplicate).then(|| Write::Refund(order.into())), audit,
            })
        }
    }
}

const NONCE: &str =
    "INSERT INTO fade_payment_notification_nonces (notification_key, order_id, processed_at)
     VALUES ($1, $2, $3) ON CONFLICT(notification_key) DO NOTHING";
const GRANT: &str =
    "INSERT INTO fade_org_instance_licenses
     (license_id, order_id, buyer_user_id, org_instance_id, plan_sku, status, signed_license_json,
      expires_at, renewed_count, created_at, updated_at)
     VALUES ($1, $2, $3, $4, 'org_instance_annual', 'issued', $5, $6, $7, $8, $8)
     ON CONFLICT(org_instance_id) DO UPDATE SET
         license_id = excluded.license_id, order_id = excluded.order_id,
         status = CASE WHEN fade_org_instance_licenses.license_id = excluded.license_id
                       AND fade_org_instance_licenses.activated_at IS NOT NULL
                       AND length(fade_org_instance_licenses.activated_org_pubkey_b64) > 0
                       THEN 'activated' ELSE 'issued' END,
         activated_at = CASE WHEN fade_org_instance_licenses.license_id = excluded.license_id
                             THEN fade_org_instance_licenses.activated_at END,
         signed_license_json = excluded.signed_license_json, expires_at = excluded.expires_at,
         renewed_count = excluded.renewed_count, updated_at = excluded.updated_at
     WHERE fade_org_instance_licenses.buyer_user_id = excluded.buyer_user_id";
const ACTIVATE: &str =
    "UPDATE fade_org_instance_licenses SET status='activated', activated_at=$1,
     activated_org_pubkey_b64=$2, updated_at=$1 WHERE org_instance_id=$3 AND buyer_user_id=$4
     AND (activated_org_pubkey_b64 IS NULL OR activated_org_pubkey_b64=$2)";
const REVOKE: &str =
    "UPDATE fade_org_instance_licenses SET status='revoked_refunded', updated_at=$1
     WHERE order_id=$2 AND buyer_user_id=$3 AND org_instance_id=$4";
const AUDIT: &str =
    "INSERT INTO fade_org_instance_audit_events
     (event_id, license_id, org_instance_id, event_kind, detail_json, created_at)
     VALUES ($1,$2,$3,$4,$5,$6)";

fn one(rows: u64) -> Result<(), CloudError> {
    if rows != 1 {
        return Err(CloudError::Conflict("实例订单记录冲突，未提交变更".into()));
    }
    Ok(())
}

pub(super) async fn execute(
    state: &CloudState, buyer: &str, request: Request<'_>,
) -> Result<Json<Value>, CloudError> {
    if let Some(pg) = &state.pg_store {
        postgres(pg, state, buyer, request).await
    } else {
        sqlite(state, buyer, request)
    }
}

fn sqlite(state: &CloudState, buyer: &str, request: Request<'_>) -> Result<Json<Value>, CloudError> {
    let mut db = state.db.conn.lock().expect("db lock");
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let order: Option<Order> = if let Some(id) = request.order_id() {
        tx.query_row(
            "SELECT user_id,sku,status,amount_cents,currency,refunded_amount_cents FROM billing_orders
             WHERE order_id=?1 AND provider='sandbox'", params![id],
            |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?)),
        ).optional()?
    } else { None };
    let status = order.as_ref().map(|o| o.2.clone()).unwrap_or_default();
    let instance = request.instance(buyer, order)?;
    let current = tx.query_row(LICENSE_SQL, params![instance], |r| {
        Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?))
    }).optional()?;
    let decision = decide(state, buyer, &instance, request, &status, current)?;
    let now = Utc::now().to_rfc3339();
    let run = |sql: &str, args: &[&dyn rusqlite::ToSql]| one(tx.execute(sql, args)? as u64);
    match decision.write {
        None => return Ok(Json(decision.response)),
        Some(Write::Checkout(id)) => run(
            "INSERT INTO billing_orders (order_id,user_id,sku,amount_cents,currency,refunded_amount_cents,status,provider,created_at)
             VALUES (?1,?2,?3,?4,'USD',0,'pending','sandbox',?5)",
            params![id, buyer, format!("org_instance_annual:{instance}"), SANDBOX_INSTANCE_CENTS, now],
        )?,
        Some(Write::Grant { cert, count, nonce, trade }) => {
            let p = &cert.payload;
            run(NONCE, params![nonce, p.order_id, now])?;
            run("UPDATE billing_orders SET status='paid',paid_at=?1,provider_trade_no=?2
                 WHERE order_id=?3 AND status='pending'", params![now,trade,p.order_id])?;
            run(GRANT, params![p.license_id,p.order_id,buyer,instance,serde_json::to_string(&cert)?,
                              p.expires_at,count,p.issued_at])?;
        }
        Some(Write::Activate { key, at }) => run(ACTIVATE, params![at,key,instance,buyer])?,
        Some(Write::Refund(id)) => {
            run("UPDATE billing_orders SET status='refunded',refunded_amount_cents=amount_cents,refunded_at=?1
                 WHERE order_id=?2 AND status='paid'", params![now,id])?;
            run(REVOKE, params![now,id,buyer,instance])?;
        }
    }
    if let Some(a) = decision.audit {
        run(AUDIT, params![Uuid::new_v4().to_string(),a.license,instance,a.event,a.detail,now])?;
    }
    tx.commit()?;
    Ok(Json(decision.response))
}

fn pg_error(_: sqlx::Error) -> CloudError {
    CloudError::Internal("PostgreSQL 实例账本事务失败，请先查询订单状态再重试".into())
}

async fn postgres(
    pg: &PgMirrorStore, state: &CloudState, buyer: &str, request: Request<'_>,
) -> Result<Json<Value>, CloudError> {
    let mut tx = pg.pool().begin().await.map_err(pg_error)?;
    let order: Option<Order> = if let Some(id) = request.order_id() {
        sqlx::query_as(
            "SELECT user_id,sku,status,amount_cents::bigint,currency,refunded_amount_cents::bigint
             FROM billing_orders WHERE order_id=$1 AND provider='sandbox' FOR UPDATE",
        ).bind(id).fetch_optional(&mut *tx).await.map_err(pg_error)?
    } else { None };
    let status = order.as_ref().map(|o| o.2.clone()).unwrap_or_default();
    let instance = request.instance(buyer, order)?;
    // No license row exists at first settlement. Lock the instance even across different pending orders.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 1901))")
        .bind(&instance).execute(&mut *tx).await.map_err(pg_error)?;
    let current = sqlx::query_as(LICENSE_SQL).bind(&instance)
        .fetch_optional(&mut *tx).await.map_err(pg_error)?;
    let decision = decide(state, buyer, &instance, request, &status, current)?;
    let now = Utc::now().to_rfc3339();
    match decision.write {
        None => return Ok(Json(decision.response)),
        Some(Write::Checkout(id)) => {
            one(sqlx::query(
                "INSERT INTO billing_orders (order_id,user_id,sku,amount_cents,currency,refunded_amount_cents,status,provider,created_at)
                 VALUES ($1,$2,$3,$4,'USD',0,'pending','sandbox',clock_timestamp())",
            ).bind(id).bind(buyer).bind(format!("org_instance_annual:{instance}"))
                .bind(SANDBOX_INSTANCE_CENTS).execute(&mut *tx).await.map_err(pg_error)?.rows_affected())?;
        }
        Some(Write::Grant { cert, count, nonce, trade }) => {
            let p = &cert.payload;
            one(sqlx::query(NONCE).bind(nonce).bind(&p.order_id).bind(&now)
                .execute(&mut *tx).await.map_err(pg_error)?.rows_affected())?;
            one(sqlx::query("UPDATE billing_orders SET status='paid',paid_at=clock_timestamp(),provider_trade_no=$1
                             WHERE order_id=$2 AND status='pending'")
                .bind(trade).bind(&p.order_id).execute(&mut *tx).await.map_err(pg_error)?.rows_affected())?;
            one(sqlx::query(GRANT).bind(&p.license_id).bind(&p.order_id).bind(buyer).bind(&instance)
                .bind(serde_json::to_string(&cert)?).bind(&p.expires_at).bind(count).bind(&p.issued_at)
                .execute(&mut *tx).await.map_err(pg_error)?.rows_affected())?;
        }
        Some(Write::Activate { key, at }) => {
            one(sqlx::query(ACTIVATE).bind(at).bind(key).bind(&instance).bind(buyer)
                .execute(&mut *tx).await.map_err(pg_error)?.rows_affected())?;
        }
        Some(Write::Refund(id)) => {
            one(sqlx::query("UPDATE billing_orders SET status='refunded',refunded_amount_cents=amount_cents,
                             refunded_at=clock_timestamp() WHERE order_id=$1 AND status='paid'")
                .bind(&id).execute(&mut *tx).await.map_err(pg_error)?.rows_affected())?;
            one(sqlx::query(REVOKE).bind(&now).bind(id).bind(buyer).bind(&instance)
                .execute(&mut *tx).await.map_err(pg_error)?.rows_affected())?;
        }
    }
    if let Some(a) = decision.audit {
        one(sqlx::query(AUDIT).bind(Uuid::new_v4().to_string()).bind(a.license).bind(&instance)
            .bind(a.event).bind(a.detail).bind(now).execute(&mut *tx).await.map_err(pg_error)?.rows_affected())?;
    }
    tx.commit().await.map_err(pg_error)?;
    Ok(Json(decision.response))
}
