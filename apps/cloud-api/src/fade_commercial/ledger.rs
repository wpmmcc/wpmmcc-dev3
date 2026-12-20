use super::*;
use crate::pg_store::PgMirrorStore;

type OrderRow = (
    String,
    String,
    String,
    i64,
    String,
    i64,
    Option<i64>,
    String,
    Option<String>,
    Option<String>,
);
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
            CASE WHEN o.provider IN ('sandbox','stripe','alipay','wechat_pay') AND o.user_id=l.buyer_user_id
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
        period_years: i64,
        provider: String,
        license_action: String,
        source_instance: Option<String>,
    },
    /// Legacy historical read-only / refund support only; new seat add-on checkouts are retired (O01).
    LegacySeatAddon {
        add_seats: u32,
    },
}

pub(super) enum Request<'a> {
    Checkout {
        instance: &'a str,
        source_instance: Option<&'a str>,
        order: &'a str,
        period_years: i64,
        license_action: &'a str,
        amount_cents: i64,
        provider: &'a str,
        currency: &'a str,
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
            Self::Checkout {
                instance,
                source_instance,
                period_years,
                license_action,
                provider,
                ..
            } => Ok((
                instance.to_owned(),
                Some(OrderKind::InstanceAnnual {
                    period_years,
                    provider: provider.to_owned(),
                    license_action: license_action.to_owned(),
                    source_instance: source_instance.map(str::to_owned),
                }),
            )),
            Self::Activate { instance, .. } => Ok((instance.to_owned(), None)),
            Self::Settle { .. } | Self::Refund { .. } => {
                let (
                    owner,
                    sku,
                    status,
                    amount,
                    currency,
                    refunded,
                    meta_seat_count,
                    provider,
                    meta_plan_type,
                    meta_project_name,
                ) = row.ok_or_else(|| CloudError::NotFound("订单不存在".into()))?;
                if owner != buyer {
                    return Err(CloudError::Forbidden("无权操作他人订单".into()));
                }
                let license_action = meta_plan_type
                    .as_deref()
                    .and_then(|pt| pt.strip_prefix("fade_node:"))
                    .unwrap_or("new")
                    .to_string();
                let source_instance = if license_action == "migrate" {
                    meta_project_name.filter(|s| !s.trim().is_empty())
                } else {
                    None
                };

                let (id, kind, expected_amount) = if let Some(id) = sku
                    .strip_prefix("org_instance_annual:")
                    .filter(|id| valid_instance(id))
                {
                    if let Some(legacy_seats) = meta_seat_count {
                        let seats_u32 = u32::try_from(legacy_seats)
                            .ok()
                            .filter(|&s| (1..=MAX_ORG_INSTANCE_SEATS).contains(&s))
                            .ok_or_else(|| CloudError::Conflict("订单席位元数据异常".into()))?;
                        let exp = SANDBOX_INSTANCE_CENTS + i64::from(seats_u32) * SANDBOX_SEAT_CENTS;
                        (
                            id.to_owned(),
                            OrderKind::InstanceAnnual {
                                period_years: 1,
                                provider: provider.clone(),
                                license_action,
                                source_instance,
                            },
                            exp,
                        )
                    } else if amount > 0
                        && amount % SANDBOX_INSTANCE_CENTS == 0
                        && (1..=MAX_NODE_LICENSE_YEARS).contains(&(amount / SANDBOX_INSTANCE_CENTS))
                    {
                        let period_years = amount / SANDBOX_INSTANCE_CENTS;
                        (
                            id.to_owned(),
                            OrderKind::InstanceAnnual {
                                period_years,
                                provider: provider.clone(),
                                license_action,
                                source_instance,
                            },
                            amount,
                        )
                    } else {
                        (
                            id.to_owned(),
                            OrderKind::InstanceAnnual {
                                period_years: 1,
                                provider: provider.clone(),
                                license_action,
                                source_instance,
                            },
                            SANDBOX_INSTANCE_CENTS,
                        )
                    }
                } else if let Some((id, add_seats)) = parse_seat_addon_sku(&sku) {
                    if matches!(self, Self::Settle { .. }) && status == "pending" {
                        return Err(CloudError::FadeSeatSkuRetired(
                            "官网仅按独立组织后台节点授权，不再售卖成员席位配额".into(),
                        ));
                    }
                    let exp = i64::from(add_seats) * SANDBOX_SEAT_CENTS;
                    (id.to_owned(), OrderKind::LegacySeatAddon { add_seats }, exp)
                } else {
                    return Err(CloudError::BadRequest("非组织后台节点授权订单".into()));
                };

                let expected_refund = if status == "refunded" { amount } else { 0 };
                if amount <= 0 || refunded != expected_refund {
                    return Err(CloudError::Conflict("退款金额与订单状态不一致".into()));
                }
                match self {
                    Self::Settle { .. }
                        if status == "pending"
                            && amount == expected_amount
                            && matches!(currency.as_str(), "USD" | "CNY") => {}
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
    instance: String,
    event: &'static str,
    detail: String,
}

enum Write {
    Checkout {
        order: String,
        amount_cents: i64,
        provider: String,
        currency: String,
        license_action: String,
        source_instance: Option<String>,
    },
    Grant {
        cert: Box<SignedOrgInstanceLicense>,
        count: i64,
        seat_limit: Option<u32>,
        nonce: String,
        trade: String,
        supersede_source_instance: Option<String>,
    },
    Activate {
        key: String,
        at: String,
    },
    Refund {
        order: String,
    },
    LegacySeatAddonRefund {
        seat_order_id: String,
        cert: Box<SignedOrgInstanceLicense>,
        new_seat_limit: u32,
    },
}

struct Decision {
    response: Value,
    write: Option<Write>,
    audits: Vec<Audit>,
}

fn build_v2_features() -> Vec<String> {
    wpmmcc_protocol::ORG_LICENSE_V2_INCLUDED_FEATURES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

fn validate_migrate_source_row<'a>(
    buyer: &str,
    src_id: &str,
    source_current: Option<&'a LicenseRow>,
) -> Result<&'a LicenseRow, CloudError> {
    let Some(src_row) = source_current else {
        return Err(CloudError::NotFound(format!(
            "未找到源组织节点 `{src_id}` 的有效授权记录"
        )));
    };
    if src_row.0 != buyer {
        return Err(CloudError::Forbidden(
            "FADE_INSTANCE_OWNERSHIP_CONFLICT: 源节点授权不属于当前购买者".into(),
        ));
    }
    if src_row.3 == "inconsistent" {
        return Err(CloudError::Conflict("源节点授权与账本不一致，请先对账".into()));
    }
    if !matches!(src_row.3.as_str(), "issued" | "activated" | "expired") {
        return Err(CloudError::Conflict(format!(
            "源节点 `{src_id}` 当前状态为 `{}`，不可执行迁移换绑",
            src_row.3
        )));
    }
    Ok(src_row)
}

#[allow(clippy::too_many_arguments)]
fn decide(
    state: &CloudState,
    buyer: &str,
    instance: &str,
    request: Request<'_>,
    order_kind: Option<OrderKind>,
    status: &str,
    current: Option<LicenseRow>,
    source_current: Option<LicenseRow>,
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
        if !matches!(prior.as_str(), "revoked_refunded" | "migrated_superseded")
            && status != "paid"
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
        Request::Checkout {
            source_instance,
            order,
            period_years,
            license_action,
            amount_cents,
            provider,
            currency,
            ..
        } => {
            if license_action == "migrate" {
                let src_id = source_instance.ok_or_else(|| {
                    CloudError::BadRequest(
                        "节点迁移换绑 (migrate) 必须提供 source_org_instance_id".into(),
                    )
                })?;
                validate_migrate_source_row(buyer, src_id, source_current.as_ref())?;
            }
            Ok(Decision {
                response: json!({
                    "ok": true,
                    "order_id": order,
                    "org_instance_id": instance,
                    "source_org_instance_id": source_instance,
                    "sku": "org_instance_annual",
                    "license_model": "node_only",
                    "license_action": license_action,
                    "period_years": period_years,
                    "seat_count": null,
                    "seat_limit": null,
                    "amount_cents": amount_cents,
                    "currency": currency,
                    "provider": provider,
                    "mock_checkout_enabled": state.mock_checkout_enabled(),
                    "buyer_grants_org_admin": false,
                }),
                write: Some(Write::Checkout {
                    order: order.into(),
                    amount_cents,
                    provider: provider.into(),
                    currency: currency.into(),
                    license_action: license_action.into(),
                    source_instance: source_instance.map(str::to_owned),
                }),
                audits: Vec::new(),
            })
        }
        Request::Settle { order, notification, trade } => match order_kind {
            Some(OrderKind::LegacySeatAddon { add_seats }) => {
                if status == "paid" {
                    let Some((_, id, base_order_id, prior, count, expiry, raw, _, at, cur_seat_limit)) = current else {
                        return Err(CloudError::Conflict("历史席位订单缺少实例授权记录".into()));
                    };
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
                            "license_model": verified["license_model"],
                            "included_features": verified["included_features"],
                            "renewed_count": count,
                            "expires_at": expiry,
                            "signed_license": verified["signed_license"],
                            "org_member_created": false,
                        }),
                        write: None,
                        audits: Vec::new(),
                    });
                }
                Err(CloudError::FadeSeatSkuRetired(
                    "官网仅按独立组织后台节点授权，不再售卖成员席位配额".into(),
                ))
            }
            Some(OrderKind::InstanceAnnual {
                period_years,
                provider,
                license_action,
                source_instance,
            }) => {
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
                            "source_org_instance_id": source_instance,
                            "migrated_from_org_instance_id": source_instance,
                            "renewed_count": count,
                            "license_model": verified["license_model"],
                            "seat_limit": verified["seat_limit"],
                            "included_features": verified["included_features"],
                            "signed_license": verified["signed_license"],
                            "org_member_created": false,
                        }),
                        write: None,
                        audits: Vec::new(),
                    });
                }

                let mut audits = Vec::new();
                let mut supersede_source_instance: Option<String> = None;

                let (id, anchor, count, event) = if license_action == "migrate" {
                    let src_id = source_instance.as_deref().ok_or_else(|| {
                        CloudError::BadRequest("迁移订单缺少 source_org_instance_id".into())
                    })?;
                    let src_row =
                        validate_migrate_source_row(buyer, src_id, source_current.as_ref())?;
                    let src_lic_id = src_row.1.clone();
                    supersede_source_instance = Some(src_id.to_string());
                    audits.push(Audit {
                        license: src_lic_id,
                        instance: src_id.to_string(),
                        event: "migrated_superseded",
                        detail: json!({
                            "order_id": order,
                            "migrated_to_org_instance_id": instance,
                        })
                        .to_string(),
                    });
                    (
                        format!("flic_{}", &Uuid::new_v4().simple().to_string()[..14]),
                        now,
                        0,
                        "migrated",
                    )
                } else {
                    match current {
                        Some((_, id, _, prior, count, expiry, _, _, _, _))
                            if !matches!(prior.as_str(), "revoked_refunded" | "migrated_superseded") =>
                        {
                            if !matches!(prior.as_str(), "issued" | "activated" | "expired")
                                || count < 0
                            {
                                return Err(CloudError::Conflict("原授权状态异常，无法续费".into()));
                            }
                            let expiry = chrono::DateTime::parse_from_rfc3339(&expiry)
                                .map_err(|_| CloudError::Conflict("原授权到期时间无效".into()))?;
                            let next = count
                                .checked_add(1)
                                .ok_or_else(|| CloudError::Conflict("续费次数异常".into()))?;
                            (id, expiry.with_timezone(&Utc).max(now), next, "renewed")
                        }
                        _ => (
                            format!("flic_{}", &Uuid::new_v4().simple().to_string()[..14]),
                            now,
                            0,
                            "issued",
                        ),
                    }
                };

                // O01: Pure Node License — official portal NEVER issues a member seat cap.
                let features = build_v2_features();
                let days = 365_i64
                    .checked_mul(period_years.clamp(1, MAX_NODE_LICENSE_YEARS))
                    .ok_or_else(|| CloudError::Conflict("授权期限超出范围".into()))?;
                let expiry = anchor
                    .checked_add_signed(Duration::days(days))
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
                        seat_limit: None,
                        included_features: features.clone(),
                    },
                    &state.official_template_signing_key,
                )
                .map_err(CloudError::Internal)?;

                let default_trade = if provider == "sandbox" {
                    "sandbox_trade".to_string()
                } else {
                    format!("{provider}_mock_trade")
                };

                audits.push(Audit {
                    license: id.clone(),
                    instance: instance.to_string(),
                    event,
                    detail: json!({
                        "order_id": order,
                        "expires_at": expiry,
                        "license_model": "node_only",
                        "license_action": license_action,
                        "migrated_from_org_instance_id": supersede_source_instance,
                        "provider": provider,
                        "seat_limit": null,
                        "period_years": period_years,
                    })
                    .to_string(),
                });

                Ok(Decision {
                    response: json!({
                        "ok": true,
                        "idempotent_duplicate": false,
                        "license_id": id,
                        "org_instance_id": instance,
                        "source_org_instance_id": supersede_source_instance,
                        "migrated_from_org_instance_id": supersede_source_instance,
                        "source_license_status": supersede_source_instance.as_ref().map(|_| "migrated_superseded"),
                        "event_kind": event,
                        "renewed_count": count,
                        "license_model": "node_only",
                        "seat_limit": null,
                        "included_features": features,
                        "expires_at": expiry,
                        "provider": provider,
                        "signed_license": cert,
                        "org_member_created": false,
                    }),
                    write: Some(Write::Grant {
                        cert: Box::new(cert),
                        count,
                        seat_limit: None,
                        nonce: format!("{order}:{notification}"),
                        trade: trade.map(str::to_owned).unwrap_or(default_trade),
                        supersede_source_instance,
                    }),
                    audits,
                })
            }
            None => Err(CloudError::BadRequest("非组织后台节点授权订单".into())),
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
                audits: (!duplicate)
                    .then(|| Audit {
                        license: id,
                        instance: instance.to_string(),
                        event: "activated",
                        detail: json!({"org_public_key_b64": key}).to_string(),
                    })
                    .into_iter()
                    .collect(),
            })
        }
        Request::Refund { order } => match order_kind {
            Some(OrderKind::LegacySeatAddon { add_seats }) => {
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
                        audits: Vec::new(),
                    });
                }
                let Some((_, id, base_order_id, prior, _, expiry, _, _, _, cur_seat_limit)) =
                    current.filter(|row| matches!(row.3.as_str(), "issued" | "activated"))
                else {
                    return Err(CloudError::Conflict("当前实例授权状态不允许退回历史席位增购订单".into()));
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
                    write: Some(Write::LegacySeatAddonRefund {
                        seat_order_id: order.into(),
                        cert: Box::new(cert),
                        new_seat_limit,
                    }),
                    audits: vec![Audit {
                        license: id,
                        instance: instance.to_string(),
                        event: "seats_refunded",
                        detail: json!({
                            "order_id": order,
                            "removed_seats": add_seats,
                            "seat_limit": new_seat_limit,
                        })
                        .to_string(),
                    }],
                })
            }
            Some(OrderKind::InstanceAnnual { .. }) | None => {
                let duplicate = status == "refunded";
                let audits = if duplicate {
                    Vec::new()
                } else {
                    let Some(row) = current.filter(|row| {
                        row.2 == order && !matches!(row.3.as_str(), "revoked_refunded" | "migrated_superseded")
                    }) else {
                        return Err(CloudError::Conflict("仅可撤销当前授权对应的订单，历史续费需单独对账".into()));
                    };
                    vec![Audit {
                        license: row.1,
                        instance: instance.to_string(),
                        event: "refunded",
                        detail: json!({"order_id": order}).to_string(),
                    }]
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
                    audits,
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
         activated_org_pubkey_b64 = CASE WHEN fade_org_instance_licenses.license_id = excluded.license_id
                             THEN fade_org_instance_licenses.activated_org_pubkey_b64 END,
         seat_limit = excluded.seat_limit,
         signed_license_json = excluded.signed_license_json, expires_at = excluded.expires_at,
         renewed_count = excluded.renewed_count, updated_at = excluded.updated_at
     WHERE fade_org_instance_licenses.buyer_user_id = excluded.buyer_user_id";
const SUPERSEDE_MIGRATED: &str =
    "UPDATE fade_org_instance_licenses
     SET status='migrated_superseded', activated_at=NULL, activated_org_pubkey_b64=NULL, updated_at=$1
     WHERE org_instance_id=$2 AND buyer_user_id=$3 AND status IN ('issued', 'activated', 'expired')";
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

fn extract_source_instance(order_kind: &Option<OrderKind>) -> Option<String> {
    match order_kind {
        Some(OrderKind::InstanceAnnual {
            source_instance: Some(s),
            ..
        }) => Some(s.clone()),
        _ => None,
    }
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
            "SELECT b.user_id, b.sku, b.status, b.amount_cents, b.currency, b.refunded_amount_cents,
                    m.seat_count, b.provider, m.plan_type, m.project_name
             FROM billing_orders b
             LEFT JOIN modular_orders_meta m ON m.order_id = b.order_id
             WHERE b.order_id=?1 AND b.provider IN ('sandbox','stripe','alipay','wechat_pay')",
            params![id],
            |r| {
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
            },
        )
        .optional()?
    } else {
        None
    };
    let status = order.as_ref().map(|o| o.2.clone()).unwrap_or_default();
    let (instance, order_kind) = request.resolve_order(buyer, order)?;
    let query_license = |inst: &str| -> rusqlite::Result<Option<LicenseRow>> {
        tx.query_row(LICENSE_SQL, params![inst], |r| {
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
        .optional()
    };
    let current = query_license(&instance)?;
    let source_current = match extract_source_instance(&order_kind) {
        Some(ref src_id) => query_license(src_id)?,
        None => None,
    };
    let decision = decide(
        state,
        buyer,
        &instance,
        request,
        order_kind,
        &status,
        current,
        source_current,
    )?;
    let now = Utc::now().to_rfc3339();
    let run = |sql: &str, args: &[&dyn rusqlite::ToSql]| one(tx.execute(sql, args)? as u64);
    match decision.write {
        None => return Ok(Json(decision.response)),
        Some(Write::Checkout {
            order: id,
            amount_cents,
            provider,
            currency,
            license_action,
            source_instance,
        }) => {
            run(
                "INSERT INTO billing_orders (order_id,user_id,sku,amount_cents,currency,refunded_amount_cents,status,provider,created_at)
                 VALUES (?1,?2,?3,?4,?5,0,'pending',?6,?7)",
                params![
                    id,
                    buyer,
                    format!("org_instance_annual:{instance}"),
                    amount_cents,
                    currency,
                    provider,
                    now
                ],
            )?;
            if license_action != "new" || source_instance.is_some() {
                run(
                    "INSERT INTO modular_orders_meta (order_id, plan_type, shared_project_id, project_name, seat_count, permissions_json, traffic_gb, created_at)
                     VALUES (?1, ?2, NULL, ?3, NULL, '[]', NULL, ?4)",
                    params![
                        id,
                        format!("fade_node:{license_action}"),
                        source_instance,
                        now
                    ],
                )?;
            }
        }
        Some(Write::Grant {
            cert,
            count,
            seat_limit,
            nonce,
            trade,
            supersede_source_instance,
        }) => {
            let p = &cert.payload;
            run(NONCE, params![nonce, p.order_id, now])?;
            run(
                "UPDATE billing_orders SET status='paid',paid_at=?1,provider_trade_no=?2
                 WHERE order_id=?3 AND status='pending'",
                params![now, trade, p.order_id],
            )?;
            if let Some(ref src_id) = supersede_source_instance {
                run(SUPERSEDE_MIGRATED, params![now, src_id, buyer])?;
            }
            let seat_db: Option<i64> = seat_limit.map(i64::from);
            run(
                GRANT,
                params![
                    p.license_id,
                    p.order_id,
                    buyer,
                    instance,
                    seat_db,
                    serde_json::to_string(&cert)?,
                    p.expires_at,
                    count,
                    p.issued_at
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
        Some(Write::LegacySeatAddonRefund { seat_order_id, cert, new_seat_limit }) => {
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
    for a in decision.audits {
        run(
            AUDIT,
            params![Uuid::new_v4().to_string(), a.license, a.instance, a.event, a.detail, now],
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
                    b.refunded_amount_cents::bigint, m.seat_count::bigint,
                    b.provider, m.plan_type, m.project_name
             FROM billing_orders b
             LEFT JOIN modular_orders_meta m ON m.order_id = b.order_id
             WHERE b.order_id=$1 AND b.provider IN ('sandbox','stripe','alipay','wechat_pay')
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
    let source_inst_opt = extract_source_instance(&order_kind);

    // Lock involved instances in deterministic lexicographical order to avoid deadlocks on migrate.
    let mut lock_targets = vec![instance.as_str()];
    if let Some(ref src_id) = source_inst_opt
        && src_id.as_str() != instance.as_str()
    {
        lock_targets.push(src_id.as_str());
        lock_targets.sort_unstable();
    }
    for target in lock_targets {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 1901))")
            .bind(target)
            .execute(&mut *tx)
            .await
            .map_err(pg_error)?;
    }

    let current = sqlx::query_as(LICENSE_SQL)
        .bind(&instance)
        .fetch_optional(&mut *tx)
        .await
        .map_err(pg_error)?;
    let source_current = if let Some(ref src_id) = source_inst_opt {
        sqlx::query_as(LICENSE_SQL)
            .bind(src_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(pg_error)?
    } else {
        None
    };
    let decision = decide(
        state,
        buyer,
        &instance,
        request,
        order_kind,
        &status,
        current,
        source_current,
    )?;
    let now = Utc::now().to_rfc3339();
    match decision.write {
        None => return Ok(Json(decision.response)),
        Some(Write::Checkout {
            order: id,
            amount_cents,
            provider,
            currency,
            license_action,
            source_instance,
        }) => {
            let amount_i32 = i32::try_from(amount_cents)
                .map_err(|_| CloudError::BadRequest("订单金额超出允许范围".into()))?;
            one(
                sqlx::query(
                    "INSERT INTO billing_orders (order_id,user_id,sku,amount_cents,currency,refunded_amount_cents,status,provider,created_at)
                     VALUES ($1,$2,$3,$4,$5,0,'pending',$6,clock_timestamp())",
                )
                .bind(&id)
                .bind(buyer)
                .bind(format!("org_instance_annual:{instance}"))
                .bind(amount_i32)
                .bind(&currency)
                .bind(&provider)
                .execute(&mut *tx)
                .await
                .map_err(pg_error)?
                .rows_affected(),
            )?;
            if license_action != "new" || source_instance.is_some() {
                one(
                    sqlx::query(
                        "INSERT INTO modular_orders_meta (order_id, plan_type, shared_project_id, project_name, seat_count, permissions_json, traffic_gb, created_at)
                         VALUES ($1, $2, NULL, $3, NULL, '[]', NULL, $4)",
                    )
                    .bind(&id)
                    .bind(format!("fade_node:{license_action}"))
                    .bind(&source_instance)
                    .bind(&now)
                    .execute(&mut *tx)
                    .await
                    .map_err(pg_error)?
                    .rows_affected(),
                )?;
            }
        }
        Some(Write::Grant {
            cert,
            count,
            seat_limit,
            nonce,
            trade,
            supersede_source_instance,
        }) => {
            let p = &cert.payload;
            let seat_i32: Option<i32> = seat_limit
                .map(i32::try_from)
                .transpose()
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
            if let Some(ref src_id) = supersede_source_instance {
                one(
                    sqlx::query(SUPERSEDE_MIGRATED)
                        .bind(&now)
                        .bind(src_id)
                        .bind(buyer)
                        .execute(&mut *tx)
                        .await
                        .map_err(pg_error)?
                        .rows_affected(),
                )?;
            }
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
        Some(Write::LegacySeatAddonRefund { seat_order_id, cert, new_seat_limit }) => {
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
    for a in decision.audits {
        one(
            sqlx::query(AUDIT)
                .bind(Uuid::new_v4().to_string())
                .bind(a.license)
                .bind(a.instance)
                .bind(a.event)
                .bind(a.detail)
                .bind(&now)
                .execute(&mut *tx)
                .await
                .map_err(pg_error)?
                .rows_affected(),
        )?;
    }
    tx.commit().await.map_err(pg_error)?;
    Ok(Json(decision.response))
}
