use super::*;
use crate::pg_store::PgMirrorStore;

type OrderRow = (String, String, String, i64, String, i64, Option<i64>);
type LicenseRow = (
    String,
    String,
    String,
    String,
    i64,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<i64>,
);

const LICENSE_SQL: &str =
    "SELECT l.buyer_user_id, l.license_id, l.order_id,
            CASE WHEN o.provider='sandbox' AND o.user_id=l.buyer_user_id
                  AND o.sku=('org_instance_annual:' || l.org_instance_id)
                  AND ((o.status='paid' AND l.status<>'revoked_refunded' AND o.refunded_amount_cents=0)
                    OR (o.status='refunded' AND l.status='revoked_refunded' AND o.refunded_amount_cents=o.amount_cents))
                 THEN l.status ELSE 'inconsistent' END,
            l.renewed_count, l.expires_at, l.signed_license_json, l.activated_org_pubkey_b64, l.activated_at,
            CAST(l.seat_limit AS BIGINT)
     FROM fade_org_instance_licenses l LEFT JOIN billing_orders o ON o.order_id=l.order_id
     WHERE l.org_instance_id=$1";

#[derive(Clone, Debug)]
enum OrderKind {
    InstanceAnnual {
        seat_count: Option<u32>,
    },
    SeatAddon {
        add_seats: u32,
    },
}

pub(super) enum Request<'a> {
    Checkout {
        instance: &'a str,
        order: &'a str,
        seat_count: Option<u32>,
        amount_cents: i64,
    },
    SeatAddonCheckout {
        instance: &'a str,
        order: &'a str,
        add_seats: u32,
        amount_cents: i64,
    },
    Settle {
        order: &'a str,
        notification: &'a str,
        trade: Option<&'a str>,
    },
    Activate {
        instance: &'a str,
        license: &'a str,
        key: &'a str,
    },
    Refund {
        order: &'a str,
    },
}

fn parse_seat_addon_sku(sku: &str) -> Option<(&str, u32)> {
    let rest = sku.strip_prefix("org_seat_addon:")?;
    let (id, raw_seats) = rest.split_once(':')?;
    if !valid_instance(id) {
        return None;
    }
    let seats = raw_seats.parse::<u32>().ok()?;
    if !(1..=MAX_ORG_INSTANCE_SEATS).contains(&seats) {
        return None;
    }
    Some((id, seats))
}

impl<'a> Request<'a> {
    fn order_id(&self) -> Option<&'a str> {
        match *self {
            Self::Settle { order, .. } | Self::Refund { order } => Some(order),
            _ => None,
        }
    }

    fn resolve_order(&self, buyer: &str, row: Option<OrderRow>) -> Result<(String, Option<OrderKind>), CloudError> {
        match *self {
            Self::Checkout { instance, seat_count, .. } => {
                Ok((instance.to_owned(), Some(OrderKind::InstanceAnnual { seat_count })))
            }
            Self::SeatAddonCheckout { instance, add_seats, .. } => {
                Ok((instance.to_owned(), Some(OrderKind::SeatAddon { add_seats })))
            }
            Self::Activate { instance, .. } => Ok((instance.to_owned(), None)),
            Self::Settle { .. } | Self::Refund { .. } => {
                let (owner, sku, _status, amount, currency, refunded, meta_seat_count) =
                    row.ok_or_else(|| CloudError::NotFound("订单不存在".into()))?;
                if owner != buyer {
                    return Err(CloudError::Forbidden("无权操作他人订单".into()));
                }
                let (id, kind, expected_amount) = if let Some(id) = sku
                    .strip_prefix("org_instance_annual:")
                    .filter(|id| valid_instance(id))
                {
                    let seats_u32 = meta_seat_count
                        .and_then(|s| u32::try_from(s).ok())
                        .filter(|&s| (1..=MAX_ORG_INSTANCE_SEATS).contains(&s));
                    if meta_seat_count.is_some() && seats_u32.is_none() {
                        return Err(CloudError::Conflict("订单席位元数据异常".into()));
                    }
                    let exp = SANDBOX_INSTANCE_CENTS
                        + seats_u32.map(|s| i64::from(s) * SANDBOX_SEAT_CENTS).unwrap_or(0);
                    (id.to_owned(), OrderKind::InstanceAnnual { seat_count: seats_u32 }, exp)
                } else if let Some((id, add_seats)) = parse_seat_addon_sku(&sku) {
                    let exp = i64::from(add_seats) * SANDBOX_SEAT_CENTS;
                    (id.to_owned(), OrderKind::SeatAddon { add_seats }, exp)
                } else {
                    return Err(CloudError::BadRequest("非组织后台实例授权订单".into()));
                };

                let status = _status;
                let expected_refund = if status == "refunded" { amount } else { 0 };
                if amount <= 0 || refunded != expected_refund {
                    return Err(CloudError::Conflict("退款金额与订单状态不一致".into()));
                }
                match self {
                    Self::Settle { .. }
                        if status == "pending" && amount == expected_amount && currency == "USD" => {}
                    Self::Settle { .. } if status == "paid" => {}
                    Self::Refund { .. } if matches!(status.as_str(), "paid" | "refunded") => {}
                    _ => return Err(CloudError::Conflict("订单金额或状态不允许本次操作".into())),
                }
                Ok((id, Some(kind)))
            }
        }
    }
}

pub(super) fn valid_instance(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

struct Audit {
    license: String,
    event: &'static str,
    detail: String,
}

enum Write {
    Checkout {
        order: String,
        seat_count: Option<u32>,
        amount_cents: i64,
    },
    SeatAddonCheckout {
        order: String,
        add_seats: u32,
        amount_cents: i64,
    },
    Grant {
        cert: Box<SignedOrgInstanceLicense>,
        count: i64,
        seat_limit: u32,
        nonce: String,
        trade: String,
    },
    SeatAddonGrant {
        seat_order_id: String,
        cert: Box<SignedOrgInstanceLicense>,
        new_seat_limit: u32,
        nonce: String,
        trade: String,
    },
    Activate {
        key: String,
        at: String,
    },
    Refund {
        order: String,
    },
    SeatAddonRefund {
        seat_order_id: String,
        cert: Box<SignedOrgInstanceLicense>,
        new_seat_limit: u32,
    },
}

struct Decision {
    response: Value,
    write: Option<Write>,
    audit: Option<Audit>,
}

fn build_v2_features() -> Vec<String> {
    wpmmcc_protocol::ORG_LICENSE_V2_INCLUDED_FEATURES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

fn decide(
    state: &CloudState,
    buyer: &str,
    instance: &str,
    request: Request<'_>,
    order_kind: Option<OrderKind>,
    status: &str,
    current: Option<LicenseRow>,
) -> Result<Decision, CloudError> {
    if let Some(row) = &current && row.0 != buyer {
        return Err(if matches!(request, Request::Activate { .. }) {
            CloudError::NotFound("实例许可证不存在".into())
        } else {
            CloudError::Forbidden("FADE_INSTANCE_OWNERSHIP_CONFLICT: 实例已归属其他购买者".into())
        });
    }
    if let Some((_, id, order, prior, count, expiry, raw, _, at, seat_limit)) = &current {
        if prior == "inconsistent" {
            return Err(CloudError::Conflict("实例与沙箱订单不一致，请先对账".into()));
        }
        if prior != "revoked_refunded" && status != "paid"
            && matches!(request, Request::Settle { .. } | Request::Activate { .. })
        {
            buyer_license_json(
                (
                    id.clone(),
                    order.clone(),
                    instance.into(),
                    prior.clone(),
                    at.clone(),
                    expiry.clone(),
                    *count,
                    *seat_limit,
                    Some(raw.clone()),
                ),
                &state.official_template_public_key_b64(),
            )?;
        }
    }
    let now = Utc::now();
    match request {
        Request::Checkout { order, seat_count, amount_cents, .. } => Ok(Decision {
            response: json!({
                "ok": true,
                "order_id": order,
                "org_instance_id": instance,
                "sku": "org_instance_annual",
                "seat_count": seat_count,
                "amount_cents": amount_cents,
                "currency": "USD",
                "provider": "sandbox",
                "buyer_grants_org_admin": false,
            }),
            write: Some(Write::Checkout {
                order: order.into(),
                seat_count,
                amount_cents,
            }),
            audit: None,
        }),
        Request::SeatAddonCheckout { order, add_seats, amount_cents, .. } => {
            let Some((_, _, _, prior, _, expiry, _, _, _, cur_seat_limit)) = current else {
                return Err(CloudError::NotFound("实例许可证不存在，请先购买实例授权".into()));
            };
            if !matches!(prior.as_str(), "issued" | "activated")
                || !chrono::DateTime::parse_from_rfc3339(&expiry).is_ok_and(|date| date > now)
            {
                return Err(CloudError::Conflict("实例授权已退款或过期，请先购买或续费实例授权".into()));
            }
            let current_seat_limit = cur_seat_limit
                .and_then(|s| u32::try_from(s).ok())
                .filter(|&s| s >= 1)
                .unwrap_or(DEFAULT_ORG_INSTANCE_SEATS);
            let projected_seat_limit = current_seat_limit
                .checked_add(add_seats)
                .filter(|&s| s <= MAX_ORG_INSTANCE_SEATS)
                .ok_or_else(|| CloudError::BadRequest("组织席位总数超出上限".into()))?;
            Ok(Decision {
                response: json!({
                    "ok": true,
                    "order_id": order,
                    "org_instance_id": instance,
                    "sku": "org_seat_addon",
                    "seat_count": add_seats,
                    "current_seat_limit": current_seat_limit,
                    "projected_seat_limit": projected_seat_limit,
                    "amount_cents": amount_cents,
                    "currency": "USD",
                    "provider": "sandbox",
                    "buyer_grants_org_admin": false,
                }),
                write: Some(Write::SeatAddonCheckout {
                    order: order.into(),
                    add_seats,
                    amount_cents,
                }),
                audit: None,
            })
        }
        Request::Settle { order, notification, trade } => match order_kind {
            Some(OrderKind::SeatAddon { add_seats }) => {
                let Some((_, id, base_order_id, prior, count, expiry, raw, _, at, cur_seat_limit)) = current else {
                    return Err(CloudError::Conflict("增购席位订单缺少有效实例授权记录".into()));
                };
                if !matches!(prior.as_str(), "issued" | "activated") {
                    return Err(CloudError::Conflict("实例授权状态异常，无法增购席位".into()));
                }
                if status == "paid" {
                    let verified = buyer_license_json(
                        (
                            id.clone(),
                            base_order_id,
                            instance.into(),
                            prior,
                            at,
                            expiry.clone(),
                            count,
                            cur_seat_limit,
                            Some(raw),
                        ),
                        &state.official_template_public_key_b64(),
                    )?;
                    return Ok(Decision {
                        response: json!({
                            "ok": true,
                            "idempotent_duplicate": true,
                            "license_id": id,
                            "org_instance_id": instance,
                            "added_seats": add_seats,
                            "seat_limit": verified["seat_limit"],
                            "included_features": verified["included_features"],
                            "renewed_count": count,
                            "expires_at": expiry,
                            "signed_license": verified["signed_license"],
                            "org_member_created": false,
                        }),
                        write: None,
                        audit: None,
                    });
                }
                if !chrono::DateTime::parse_from_rfc3339(&expiry).is_ok_and(|date| date > now) {
                    return Err(CloudError::Conflict("实例授权已过期，无法结算增购席位".into()));
                }
                let prev_seats = cur_seat_limit
                    .and_then(|s| u32::try_from(s).ok())
                    .filter(|&s| s >= 1)
                    .unwrap_or(DEFAULT_ORG_INSTANCE_SEATS);
                let new_seat_limit = prev_seats
                    .checked_add(add_seats)
                    .filter(|&s| s <= MAX_ORG_INSTANCE_SEATS)
                    .ok_or_else(|| CloudError::BadRequest("组织席位总数超出上限".into()))?;
                let features = build_v2_features();
                let cert = SignedOrgInstanceLicense::sign_with_keypair(
                    OrgInstanceLicensePayload {
                        schema_version: 2,
                        license_id: id.clone(),
                        order_id: base_order_id,
                        org_instance_id: instance.into(),
                        organization_id: None,
                        plan_sku: "org_instance_annual".into(),
                        buyer_grants_org_admin: false,
                        issued_at: now.to_rfc3339(),
                        expires_at: expiry.clone(),
                        seat_limit: Some(new_seat_limit),
                        included_features: features.clone(),
                    },
                    &state.official_template_signing_key,
                )
                .map_err(CloudError::Internal)?;
                Ok(Decision {
                    response: json!({
                        "ok": true,
                        "idempotent_duplicate": false,
                        "license_id": id,
                        "org_instance_id": instance,
                        "event_kind": "seats_added",
                        "added_seats": add_seats,
                        "seat_limit": new_seat_limit,
                        "included_features": features,
                        "renewed_count": count,
                        "expires_at": expiry,
                        "signed_license": cert,
                        "org_member_created": false,
                    }),
                    write: Some(Write::SeatAddonGrant {
                        seat_order_id: order.into(),
                        cert: Box::new(cert),
                        new_seat_limit,
                        nonce: format!("{order}:{notification}"),
                        trade: trade.unwrap_or("sandbox_trade").into(),
                    }),
                    audit: Some(Audit {
                        license: id,
                        event: "seats_added",
                        detail: json!({
                            "order_id": order,
                            "added_seats": add_seats,
                            "seat_limit": new_seat_limit,
                        })
                        .to_string(),
                    }),
                })
            }
            Some(OrderKind::InstanceAnnual { seat_count }) => {
                if status == "paid" {
                    let Some((_, id, previous, prior, count, expiry, raw, _, at, cur_seat_limit)) = current else {
                        return Err(CloudError::Conflict("已结算订单缺少授权记录".into()));
                    };
                    if previous != order || !matches!(prior.as_str(), "issued" | "activated") {
                        return Err(CloudError::Conflict("订单与当前有效授权不一致，请查阅历史订单".into()));
                    }
                    let verified = buyer_license_json(
                        (
                            id.clone(),
                            previous,
                            instance.into(),
                            prior,
                            at,
                            expiry,
                            count,
                            cur_seat_limit,
                            Some(raw),
                        ),
                        &state.official_template_public_key_b64(),
                    )?;
                    return Ok(Decision {
                        response: json!({
                            "ok": true,
                            "idempotent_duplicate": true,
                            "license_id": id,
                            "org_instance_id": instance,
                            "renewed_count": count,
                            "seat_limit": verified["seat_limit"],
                            "included_features": verified["included_features"],
                            "signed_license": verified["signed_license"],
                            "org_member_created": false,
                        }),
                        write: None,
                        audit: None,
                    });
                }
                let (id, anchor, count, event, prev_seat_limit) = match current {
                    Some((_, id, _, prior, count, expiry, _, _, _, prev_seats)) if prior != "revoked_refunded" => {
                        if !matches!(prior.as_str(), "issued" | "activated" | "expired") || count < 0 {
                            return Err(CloudError::Conflict("原授权状态异常，无法续费".into()));
                        }
                        let expiry = chrono::DateTime::parse_from_rfc3339(&expiry)
                            .map_err(|_| CloudError::Conflict("原授权到期时间无效".into()))?;
                        let next = count.checked_add(1).ok_or_else(|| CloudError::Conflict("续费次数异常".into()))?;
                        (id, expiry.with_timezone(&Utc).max(now), next, "renewed", prev_seats)
                    }
                    _ => (
                        format!("flic_{}", &Uuid::new_v4().simple().to_string()[..14]),
                        now,
                        0,
                        "issued",
                        None,
                    ),
                };
                let effective_seat_limit = seat_count
                    .or_else(|| prev_seat_limit.and_then(|s| u32::try_from(s).ok()).filter(|&s| s >= 1))
                    .unwrap_or(DEFAULT_ORG_INSTANCE_SEATS);
                let features = build_v2_features();
                let expiry = anchor
                    .checked_add_signed(Duration::days(365))
                    .ok_or_else(|| CloudError::Conflict("授权期限超出范围".into()))?
                    .to_rfc3339();
                let cert = SignedOrgInstanceLicense::sign_with_keypair(
                    OrgInstanceLicensePayload {
                        schema_version: 2,
                        license_id: id.clone(),
                        order_id: order.into(),
                        org_instance_id: instance.into(),
                        organization_id: None,
                        plan_sku: "org_instance_annual".into(),
                        buyer_grants_org_admin: false,
                        issued_at: now.to_rfc3339(),
                        expires_at: expiry.clone(),
                        seat_limit: Some(effective_seat_limit),
                        included_features: features.clone(),
                    },
                    &state.official_template_signing_key,
                )
                .map_err(CloudError::Internal)?;
                Ok(Decision {
                    response: json!({
                        "ok": true,
                        "idempotent_duplicate": false,
                        "license_id": id,
                        "org_instance_id": instance,
                        "event_kind": event,
                        "renewed_count": count,
                        "seat_limit": effective_seat_limit,
                        "included_features": features,
                        "expires_at": expiry,
                        "signed_license": cert,
                        "org_member_created": false,
                    }),
                    write: Some(Write::Grant {
                        cert: Box::new(cert),
                        count,
                        seat_limit: effective_seat_limit,
                        nonce: format!("{order}:{notification}"),
                        trade: trade.unwrap_or("sandbox_trade").into(),
                    }),
                    audit: Some(Audit {
                        license: id,
                        event,
                        detail: json!({
                            "order_id": order,
                            "expires_at": expiry,
                            "seat_limit": effective_seat_limit,
                        })
                        .to_string(),
                    }),
                })
            }
            None => Err(CloudError::BadRequest("非组织后台实例授权订单".into())),
        },
        Request::Activate { license, key, .. } => {
            let Some((_, id, _, prior, _, expiry, _, pinned, activated, _)) =
                current.filter(|row| row.1 == license)
            else {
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
                response: json!({
                    "ok": true,
                    "license_id": id,
                    "org_instance_id": instance,
                    "status": "activated",
                    "activated_at": at,
                    "idempotent_duplicate": duplicate,
                }),
                write: (!duplicate).then(|| Write::Activate { key: key.into(), at }),
                audit: (!duplicate).then(|| Audit {
                    license: id,
                    event: "activated",
                    detail: json!({"org_public_key_b64": key}).to_string(),
                }),
            })
        }
        Request::Refund { order } => match order_kind {
            Some(OrderKind::SeatAddon { add_seats }) => {
                let duplicate = status == "refunded";
                if duplicate {
                    let cur_status = current
                        .as_ref()
                        .map(|r| r.3.as_str())
                        .unwrap_or("issued");
                    return Ok(Decision {
                        response: json!({
                            "ok": true,
                            "order_id": order,
                            "status": "refunded",
                            "instance_license_status": cur_status,
                            "idempotent_duplicate": true,
                        }),
                        write: None,
                        audit: None,
                    });
                }
                let Some((_, id, base_order_id, prior, _, expiry, _, _, _, cur_seat_limit)) =
                    current.filter(|row| matches!(row.3.as_str(), "issued" | "activated"))
                else {
                    return Err(CloudError::Conflict("当前实例授权状态不允许退回席位增购订单".into()));
                };
                let prev_seats = cur_seat_limit
                    .and_then(|s| u32::try_from(s).ok())
                    .filter(|&s| s >= 1)
                    .unwrap_or(DEFAULT_ORG_INSTANCE_SEATS);
                let new_seat_limit = prev_seats.saturating_sub(add_seats).max(1);
                let features = build_v2_features();
                let cert = SignedOrgInstanceLicense::sign_with_keypair(
                    OrgInstanceLicensePayload {
                        schema_version: 2,
                        license_id: id.clone(),
                        order_id: base_order_id,
                        org_instance_id: instance.into(),
                        organization_id: None,
                        plan_sku: "org_instance_annual".into(),
                        buyer_grants_org_admin: false,
                        issued_at: now.to_rfc3339(),
                        expires_at: expiry,
                        seat_limit: Some(new_seat_limit),
                        included_features: features,
                    },
                    &state.official_template_signing_key,
                )
                .map_err(CloudError::Internal)?;
                Ok(Decision {
                    response: json!({
                        "ok": true,
                        "order_id": order,
                        "status": "refunded",
                        "instance_license_status": prior,
                        "seat_limit": new_seat_limit,
                        "idempotent_duplicate": false,
                    }),
                    write: Some(Write::SeatAddonRefund {
                        seat_order_id: order.into(),
                        cert: Box::new(cert),
                        new_seat_limit,
                    }),
                    audit: Some(Audit {
                        license: id,
                        event: "seats_refunded",
                        detail: json!({
                            "order_id": order,
                            "removed_seats": add_seats,
                            "seat_limit": new_seat_limit,
                        })
                        .to_string(),
                    }),
                })
            }
            Some(OrderKind::InstanceAnnual { .. }) | None => {
                let duplicate = status == "refunded";
                let audit = if duplicate {
                    None
                } else {
                    let Some(row) = current.filter(|row| row.2 == order && row.3 != "revoked_refunded") else {
                        return Err(CloudError::Conflict("仅可撤销当前授权对应的订单，历史续费需单独对账".into()));
                    };
                    Some(Audit {
                        license: row.1,
                        event: "refunded",
                        detail: json!({"order_id": order}).to_string(),
                    })
                };
                Ok(Decision {
                    response: json!({
                        "ok": true,
                        "order_id": order,
                        "status": "refunded",
                        "instance_license_status": "revoked_refunded",
                        "idempotent_duplicate": duplicate,
                    }),
                    write: (!duplicate).then(|| Write::Refund { order: order.into() }),
                    audit,
                })
            }
        },
    }
}

const NONCE: &str =
    "INSERT INTO fade_payment_notification_nonces (notification_key, order_id, processed_at)
     VALUES ($1, $2, $3) ON CONFLICT(notification_key) DO NOTHING";
const GRANT: &str =
    "INSERT INTO fade_org_instance_licenses
     (license_id, order_id, buyer_user_id, org_instance_id, plan_sku, status, seat_limit, signed_license_json,
      expires_at, renewed_count, created_at, updated_at)
     VALUES ($1, $2, $3, $4, 'org_instance_annual', 'issued', $5, $6, $7, $8, $9, $9)
     ON CONFLICT(org_instance_id) DO UPDATE SET
         license_id = excluded.license_id, order_id = excluded.order_id,
         status = CASE WHEN fade_org_instance_licenses.license_id = excluded.license_id
                       AND fade_org_instance_licenses.activated_at IS NOT NULL
                       AND length(fade_org_instance_licenses.activated_org_pubkey_b64) > 0
                       THEN 'activated' ELSE 'issued' END,
         activated_at = CASE WHEN fade_org_instance_licenses.license_id = excluded.license_id
                             THEN fade_org_instance_licenses.activated_at END,
         seat_limit = excluded.seat_limit,
         signed_license_json = excluded.signed_license_json, expires_at = excluded.expires_at,
         renewed_count = excluded.renewed_count, updated_at = excluded.updated_at
     WHERE fade_org_instance_licenses.buyer_user_id = excluded.buyer_user_id";
const UPDATE_SEATS: &str =
    "UPDATE fade_org_instance_licenses SET seat_limit=$1, signed_license_json=$2, updated_at=$3
     WHERE org_instance_id=$4 AND buyer_user_id=$5 AND status IN ('issued', 'activated')";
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
    state: &CloudState,
    buyer: &str,
    request: Request<'_>,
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
    let order: Option<OrderRow> = if let Some(id) = request.order_id() {
        tx.query_row(
            "SELECT b.user_id, b.sku, b.status, b.amount_cents, b.currency, b.refunded_amount_cents, m.seat_count
             FROM billing_orders b
             LEFT JOIN modular_orders_meta m ON m.order_id = b.order_id
             WHERE b.order_id=?1 AND b.provider='sandbox'",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
        )
        .optional()?
    } else {
        None
    };
    let status = order.as_ref().map(|o| o.2.clone()).unwrap_or_default();
    let (instance, order_kind) = request.resolve_order(buyer, order)?;
    let current = tx
        .query_row(LICENSE_SQL, params![instance], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
                r.get(9)?,
            ))
        })
        .optional()?;
    let decision = decide(state, buyer, &instance, request, order_kind, &status, current)?;
    let now = Utc::now().to_rfc3339();
    let run = |sql: &str, args: &[&dyn rusqlite::ToSql]| one(tx.execute(sql, args)? as u64);
    match decision.write {
        None => return Ok(Json(decision.response)),
        Some(Write::Checkout { order: id, seat_count, amount_cents }) => {
            run(
                "INSERT INTO billing_orders (order_id,user_id,sku,amount_cents,currency,refunded_amount_cents,status,provider,created_at)
                 VALUES (?1,?2,?3,?4,'USD',0,'pending','sandbox',?5)",
                params![id, buyer, format!("org_instance_annual:{instance}"), amount_cents, now],
            )?;
            if let Some(seats) = seat_count {
                run(
                    "INSERT INTO modular_orders_meta (order_id, plan_type, shared_project_id, project_name, seat_count, permissions_json, traffic_gb, created_at)
                     VALUES (?1, 'org_instance_annual', ?2, NULL, ?3, '[]', NULL, ?4)",
                    params![id, instance, i64::from(seats), now],
                )?;
            }
        }
        Some(Write::SeatAddonCheckout { order: id, add_seats, amount_cents }) => {
            run(
                "INSERT INTO billing_orders (order_id,user_id,sku,amount_cents,currency,refunded_amount_cents,status,provider,created_at)
                 VALUES (?1,?2,?3,?4,'USD',0,'pending','sandbox',?5)",
                params![id, buyer, format!("org_seat_addon:{instance}:{add_seats}"), amount_cents, now],
            )?;
            run(
                "INSERT INTO modular_orders_meta (order_id, plan_type, shared_project_id, project_name, seat_count, permissions_json, traffic_gb, created_at)
                 VALUES (?1, 'org_seat_addon', ?2, NULL, ?3, '[]', NULL, ?4)",
                params![id, instance, i64::from(add_seats), now],
            )?;
        }
        Some(Write::Grant { cert, count, seat_limit, nonce, trade }) => {
            let p = &cert.payload;
            run(NONCE, params![nonce, p.order_id, now])?;
            run(
                "UPDATE billing_orders SET status='paid',paid_at=?1,provider_trade_no=?2
                 WHERE order_id=?3 AND status='pending'",
                params![now, trade, p.order_id],
            )?;
            run(
                GRANT,
                params![
                    p.license_id,
                    p.order_id,
                    buyer,
                    instance,
                    i64::from(seat_limit),
                    serde_json::to_string(&cert)?,
                    p.expires_at,
                    count,
                    p.issued_at
                ],
            )?;
        }
        Some(Write::SeatAddonGrant { seat_order_id, cert, new_seat_limit, nonce, trade }) => {
            run(NONCE, params![nonce, seat_order_id, now])?;
            run(
                "UPDATE billing_orders SET status='paid',paid_at=?1,provider_trade_no=?2
                 WHERE order_id=?3 AND status='pending'",
                params![now, trade, seat_order_id],
            )?;
            run(
                UPDATE_SEATS,
                params![
                    i64::from(new_seat_limit),
                    serde_json::to_string(&cert)?,
                    now,
                    instance,
                    buyer
                ],
            )?;
        }
        Some(Write::Activate { key, at }) => run(ACTIVATE, params![at, key, instance, buyer])?,
        Some(Write::Refund { order: id }) => {
            run(
                "UPDATE billing_orders SET status='refunded',refunded_amount_cents=amount_cents,refunded_at=?1
                 WHERE order_id=?2 AND status='paid'",
                params![now, id],
            )?;
            run(REVOKE, params![now, id, buyer, instance])?;
        }
        Some(Write::SeatAddonRefund { seat_order_id, cert, new_seat_limit }) => {
            run(
                "UPDATE billing_orders SET status='refunded',refunded_amount_cents=amount_cents,refunded_at=?1
                 WHERE order_id=?2 AND status='paid'",
                params![now, seat_order_id],
            )?;
            run(
                UPDATE_SEATS,
                params![
                    i64::from(new_seat_limit),
                    serde_json::to_string(&cert)?,
                    now,
                    instance,
                    buyer
                ],
            )?;
        }
    }
    if let Some(a) = decision.audit {
        run(
            AUDIT,
            params![Uuid::new_v4().to_string(), a.license, instance, a.event, a.detail, now],
        )?;
    }
    tx.commit()?;
    Ok(Json(decision.response))
}

fn pg_error(_: sqlx::Error) -> CloudError {
    CloudError::Internal("PostgreSQL 实例账本事务失败，请先查询订单状态再重试".into())
}

async fn postgres(
    pg: &PgMirrorStore,
    state: &CloudState,
    buyer: &str,
    request: Request<'_>,
) -> Result<Json<Value>, CloudError> {
    let mut tx = pg.pool().begin().await.map_err(pg_error)?;
    let order: Option<OrderRow> = if let Some(id) = request.order_id() {
        sqlx::query_as(
            "SELECT b.user_id, b.sku, b.status, b.amount_cents::bigint, b.currency,
                    b.refunded_amount_cents::bigint, m.seat_count::bigint
             FROM billing_orders b
             LEFT JOIN modular_orders_meta m ON m.order_id = b.order_id
             WHERE b.order_id=$1 AND b.provider='sandbox'
             FOR UPDATE OF b",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(pg_error)?
    } else {
        None
    };
    let status = order.as_ref().map(|o| o.2.clone()).unwrap_or_default();
    let (instance, order_kind) = request.resolve_order(buyer, order)?;
    // No license row exists at first settlement. Lock the instance even across different pending orders.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 1901))")
        .bind(&instance)
        .execute(&mut *tx)
        .await
        .map_err(pg_error)?;
    let current = sqlx::query_as(LICENSE_SQL)
        .bind(&instance)
        .fetch_optional(&mut *tx)
        .await
        .map_err(pg_error)?;
    let decision = decide(state, buyer, &instance, request, order_kind, &status, current)?;
    let now = Utc::now().to_rfc3339();
    match decision.write {
        None => return Ok(Json(decision.response)),
        Some(Write::Checkout { order: id, seat_count, amount_cents }) => {
            let amount_i32 = i32::try_from(amount_cents)
                .map_err(|_| CloudError::BadRequest("订单金额超出允许范围".into()))?;
            one(
                sqlx::query(
                    "INSERT INTO billing_orders (order_id,user_id,sku,amount_cents,currency,refunded_amount_cents,status,provider,created_at)
                     VALUES ($1,$2,$3,$4,'USD',0,'pending','sandbox',clock_timestamp())",
                )
                .bind(&id)
                .bind(buyer)
                .bind(format!("org_instance_annual:{instance}"))
                .bind(amount_i32)
                .execute(&mut *tx)
                .await
                .map_err(pg_error)?
                .rows_affected(),
            )?;
            if let Some(seats) = seat_count {
                one(
                    sqlx::query(
                        "INSERT INTO modular_orders_meta (order_id, plan_type, shared_project_id, project_name, seat_count, permissions_json, traffic_gb, created_at)
                         VALUES ($1, 'org_instance_annual', $2, NULL, $3, '[]', NULL, $4)",
                    )
                    .bind(&id)
                    .bind(&instance)
                    .bind(i64::from(seats))
                    .bind(&now)
                    .execute(&mut *tx)
                    .await
                    .map_err(pg_error)?
                    .rows_affected(),
                )?;
            }
        }
        Some(Write::SeatAddonCheckout { order: id, add_seats, amount_cents }) => {
            let amount_i32 = i32::try_from(amount_cents)
                .map_err(|_| CloudError::BadRequest("订单金额超出允许范围".into()))?;
            one(
                sqlx::query(
                    "INSERT INTO billing_orders (order_id,user_id,sku,amount_cents,currency,refunded_amount_cents,status,provider,created_at)
                     VALUES ($1,$2,$3,$4,'USD',0,'pending','sandbox',clock_timestamp())",
                )
                .bind(&id)
                .bind(buyer)
                .bind(format!("org_seat_addon:{instance}:{add_seats}"))
                .bind(amount_i32)
                .execute(&mut *tx)
                .await
                .map_err(pg_error)?
                .rows_affected(),
            )?;
            one(
                sqlx::query(
                    "INSERT INTO modular_orders_meta (order_id, plan_type, shared_project_id, project_name, seat_count, permissions_json, traffic_gb, created_at)
                     VALUES ($1, 'org_seat_addon', $2, NULL, $3, '[]', NULL, $4)",
                )
                .bind(&id)
                .bind(&instance)
                .bind(i64::from(add_seats))
                .bind(&now)
                .execute(&mut *tx)
                .await
                .map_err(pg_error)?
                .rows_affected(),
            )?;
        }
        Some(Write::Grant { cert, count, seat_limit, nonce, trade }) => {
            let p = &cert.payload;
            let seat_i32 = i32::try_from(seat_limit)
                .map_err(|_| CloudError::BadRequest("席位数量超出允许范围".into()))?;
            one(
                sqlx::query(NONCE)
                    .bind(nonce)
                    .bind(&p.order_id)
                    .bind(&now)
                    .execute(&mut *tx)
                    .await
                    .map_err(pg_error)?
                    .rows_affected(),
            )?;
            one(
                sqlx::query(
                    "UPDATE billing_orders SET status='paid',paid_at=clock_timestamp(),provider_trade_no=$1
                     WHERE order_id=$2 AND status='pending'",
                )
                .bind(trade)
                .bind(&p.order_id)
                .execute(&mut *tx)
                .await
                .map_err(pg_error)?
                .rows_affected(),
            )?;
            one(
                sqlx::query(GRANT)
                    .bind(&p.license_id)
                    .bind(&p.order_id)
                    .bind(buyer)
                    .bind(&instance)
                    .bind(seat_i32)
                    .bind(serde_json::to_string(&cert)?)
                    .bind(&p.expires_at)
                    .bind(count)
                    .bind(&p.issued_at)
                    .execute(&mut *tx)
                    .await
                    .map_err(pg_error)?
                    .rows_affected(),
            )?;
        }
        Some(Write::SeatAddonGrant { seat_order_id, cert, new_seat_limit, nonce, trade }) => {
            let seat_i32 = i32::try_from(new_seat_limit)
                .map_err(|_| CloudError::BadRequest("席位数量超出允许范围".into()))?;
            one(
                sqlx::query(NONCE)
                    .bind(nonce)
                    .bind(&seat_order_id)
                    .bind(&now)
                    .execute(&mut *tx)
                    .await
                    .map_err(pg_error)?
                    .rows_affected(),
            )?;
            one(
                sqlx::query(
                    "UPDATE billing_orders SET status='paid',paid_at=clock_timestamp(),provider_trade_no=$1
                     WHERE order_id=$2 AND status='pending'",
                )
                .bind(trade)
                .bind(&seat_order_id)
                .execute(&mut *tx)
                .await
                .map_err(pg_error)?
                .rows_affected(),
            )?;
            one(
                sqlx::query(UPDATE_SEATS)
                    .bind(seat_i32)
                    .bind(serde_json::to_string(&cert)?)
                    .bind(&now)
                    .bind(&instance)
                    .bind(buyer)
                    .execute(&mut *tx)
                    .await
                    .map_err(pg_error)?
                    .rows_affected(),
            )?;
        }
        Some(Write::Activate { key, at }) => {
            one(
                sqlx::query(ACTIVATE)
                    .bind(at)
                    .bind(key)
                    .bind(&instance)
                    .bind(buyer)
                    .execute(&mut *tx)
                    .await
                    .map_err(pg_error)?
                    .rows_affected(),
            )?;
        }
        Some(Write::Refund { order: id }) => {
            one(
                sqlx::query(
                    "UPDATE billing_orders SET status='refunded',refunded_amount_cents=amount_cents,
                     refunded_at=clock_timestamp() WHERE order_id=$1 AND status='paid'",
                )
                .bind(&id)
                .execute(&mut *tx)
                .await
                .map_err(pg_error)?
                .rows_affected(),
            )?;
            one(
                sqlx::query(REVOKE)
                    .bind(&now)
                    .bind(id)
                    .bind(buyer)
                    .bind(&instance)
                    .execute(&mut *tx)
                    .await
                    .map_err(pg_error)?
                    .rows_affected(),
            )?;
        }
        Some(Write::SeatAddonRefund { seat_order_id, cert, new_seat_limit }) => {
            let seat_i32 = i32::try_from(new_seat_limit)
                .map_err(|_| CloudError::BadRequest("席位数量超出允许范围".into()))?;
            one(
                sqlx::query(
                    "UPDATE billing_orders SET status='refunded',refunded_amount_cents=amount_cents,
                     refunded_at=clock_timestamp() WHERE order_id=$1 AND status='paid'",
                )
                .bind(&seat_order_id)
                .execute(&mut *tx)
                .await
                .map_err(pg_error)?
                .rows_affected(),
            )?;
            one(
                sqlx::query(UPDATE_SEATS)
                    .bind(seat_i32)
                    .bind(serde_json::to_string(&cert)?)
                    .bind(&now)
                    .bind(&instance)
                    .bind(buyer)
                    .execute(&mut *tx)
                    .await
                    .map_err(pg_error)?
                    .rows_affected(),
            )?;
        }
    }
    if let Some(a) = decision.audit {
        one(
            sqlx::query(AUDIT)
                .bind(Uuid::new_v4().to_string())
                .bind(a.license)
                .bind(&instance)
                .bind(a.event)
                .bind(a.detail)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(pg_error)?
                .rows_affected(),
        )?;
    }
    tx.commit().await.map_err(pg_error)?;
    Ok(Json(decision.response))
}
