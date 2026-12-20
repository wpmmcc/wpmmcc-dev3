use super::*;

#[derive(Deserialize)]
struct Membership {
    ok: bool,
    org_instance_id: String,
    organization_id: String,
    device_id: String,
    member: FadeOrgMemberGrant,
    license_state: FadeLicenseState,
    offline_allowed: bool,
    policy_version: u64,
}

#[derive(Deserialize)]
struct Inbox {
    ok: bool,
    revocations: Vec<FadeRevocationOrder>,
}

enum Refresh {
    Offline,
    Denied,
    Revoked(Box<FadeRevocationOrder>),
    Online(Box<Membership>),
}

async fn refresh(ws: &FadeWorkspace, token: Option<&String>) -> Refresh {
    let (Some(url), Some(member)) = (&ws.org_server_url, &ws.active_member_id) else {
        return Refresh::Denied;
    };
    let base = url.trim_end_matches('/');
    let lower = base.to_ascii_lowercase();
    let is_loopback = lower.starts_with("http://127.0.0.1")
        || lower.starts_with("https://127.0.0.1")
        || lower.starts_with("http://localhost")
        || lower.starts_with("https://localhost");
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(4))
        .redirect(reqwest::redirect::Policy::none());
    if is_loopback {
        builder = builder.no_proxy();
    }
    let Ok(client) = builder.build() else {
        return Refresh::Denied;
    };
    let Ok(resp) = client.get(format!("{base}/v1/org/revocations/poll"))
        .query(&[("member_id", member), ("device_id", &ws.device_id)]).send().await else {
        return Refresh::Offline;
    };
    if !resp.status().is_success() {
        return Refresh::Denied;
    }
    let Ok(inbox) = resp.json::<Inbox>().await else { return Refresh::Denied };
    if !inbox.ok {
        return Refresh::Denied;
    }
    if let Some(order) = inbox.revocations.into_iter().next() {
        return if order.workspace_id == ws.workspace_id && order.member_id == *member
            && Some(&order.organization_id) == ws.organization_id.as_ref()
            && Some(&order.org_instance_id) == ws.org_instance_id.as_ref()
            && order.target_device_id.as_ref().is_none_or(|d| d == &ws.device_id)
            && order.state == FadeRevocationState::PendingDelivery
        {
            Refresh::Revoked(Box::new(order))
        } else {
            Refresh::Denied
        };
    }
    let Some(token) = token else { return Refresh::Denied };
    let Ok(response) = client.get(format!("{base}/v1/org/auth/me")).bearer_auth(token).send().await else {
        return Refresh::Offline;
    };
    if !response.status().is_success() {
        return Refresh::Denied;
    }
    let Ok(me) = response.json::<Membership>().await else { return Refresh::Denied };
    if !me.ok || me.policy_version == 0 || me.policy_version < ws.policy_version
        || me.license_state == FadeLicenseState::NotApplicable
        || Some(&me.org_instance_id) != ws.org_instance_id.as_ref()
        || Some(&me.organization_id) != ws.organization_id.as_ref()
        || me.device_id != ws.device_id || me.member.member_id != *member
        || me.member.organization_id != me.organization_id
        || me.member.org_instance_id != me.org_instance_id || me.member.status != "active"
    {
        return Refresh::Denied;
    }
    Refresh::Online(Box::new(me))
}

fn valid_lease(reg: &PersistedFadeRegistry, ws: &FadeWorkspace, now: &str) -> bool {
    let id = &ws.workspace_id;
    let (Some(lease), Some(key), Some(member), Some(device)) = (
        reg.offline_leases.get(id), reg.org_pubkeys.get(id), ws.active_member_id.as_ref(),
        reg.device_records.get(id),
    ) else { return false };
    matches!(ws.license_state, FadeLicenseState::Active | FadeLicenseState::CloudUnreachableGrace)
        && ws.offline_allowed && device.offline_lease_allowed && device.status == "active"
        && Some(&device.organization_id) == ws.organization_id.as_ref()
        && device.device_id == reg.device_id && device.member_id == *member
        && ws.policy_version > 0 && lease.payload.policy_version == ws.policy_version
        && Some(&lease.payload.organization_id) == ws.organization_id.as_ref()
        && Some(&lease.payload.org_instance_id) == ws.org_instance_id.as_ref()
        && lease.verify_active_at(key, id, member, &reg.device_id, now).is_ok()
}

impl CommandBus {
    pub(crate) fn invalidate_stale_online_state(&self) -> Result<(), CommandError> {
        let mut reg = self.load_fade_registry()?;
        let now = Utc::now().to_rfc3339();
        let mut changed = false;
        for index in 0..reg.workspaces.len() {
            let ws = &reg.workspaces[index];
            if ws.workspace_type == FadeWorkspaceType::Organization
                && matches!(ws.connection_state, FadeConnectionState::ActiveOnline | FadeConnectionState::OfflineLeaseValid)
            {
                let state = if valid_lease(&reg, ws, &now) {
                    FadeConnectionState::OfflineLeaseValid
                } else {
                    FadeConnectionState::OfflineLeaseExpired
                };
                reg.workspaces[index].connection_state = state;
                changed = true;
            }
        }
        if changed {
            self.save_fade_registry(&reg)?;
        }
        Ok(())
    }

    pub(super) async fn sync_org_workspace(
        &self, reg: &mut PersistedFadeRegistry, id: &str, simulate_failure: Option<&str>,
    ) -> Result<Value, CommandError> {
        let index = reg.workspaces.iter().position(|w| w.workspace_id == id && w.device_id == reg.device_id)
            .ok_or_else(|| fade_err(ErrorCode::AuthScopeViolation, "工作空间或设备不匹配", ""))?;
        let mut ws = reg.workspaces[index].clone();
        if ws.workspace_type == FadeWorkspaceType::Personal {
            return Ok(json!({"revoked": false, "workspace": ws}));
        }
        let result = if let Some(order) = reg.pending_revocations.get(id) {
            Refresh::Revoked(Box::new(order.clone()))
        } else if ws.connection_state == FadeConnectionState::RevokedLocked {
            return Ok(json!({"revoked": true, "workspace": ws}));
        } else {
            refresh(&ws, reg.org_tokens.get(id)).await
        };
        let now = Utc::now().to_rfc3339();
        match result {
            Refresh::Revoked(order) => {
                let processed = self.apply_five_step_revocation(reg, *order, simulate_failure).await?;
                return Ok(json!({"revoked": true, "revocation": processed}));
            }
            Refresh::Online(me) => {
                ws.connection_state = FadeConnectionState::ActiveOnline;
                ws.license_state = me.license_state;
                ws.active_role = Some(me.member.role);
                ws.department_id = me.member.department_id.clone();
                ws.policy_version = me.policy_version;
                ws.offline_allowed = me.offline_allowed && ws.license_state != FadeLicenseState::ExpiredRestricted;
                if !valid_lease(reg, &ws, &now) {
                    reg.offline_leases.remove(id);
                    ws.offline_lease_expires_at = None;
                }
                let latest_member = me.member.clone();
                reg.member_grants.insert(id.to_owned(), me.member);
                ws.updated_at = now;
                reg.workspaces[index] = ws.clone();
                self.save_fade_registry(reg)?;

                // O-03.2: Best-effort auto-sync of Org Projects, Org MCP Gateway Connections & Org Bastion Hosts
                let _ = self.sync_org_projects_for_ws(&ws, reg.org_tokens.get(id).map(String::as_str), &latest_member).await;
                let _ = self.sync_org_mcp_gateway_connections_for_ws(id).await;
                let _ = self.sync_org_bastion_servers_for_ws(id).await;
                return Ok(json!({"revoked": false, "workspace": ws}));
            }
            Refresh::Denied => {
                ws.connection_state = FadeConnectionState::DisconnectedLocked;
                ws.offline_allowed = false;
                ws.offline_lease_expires_at = None;
                reg.offline_leases.remove(id);
            }
            Refresh::Offline => {
                if ws.connection_state != FadeConnectionState::DisconnectedLocked {
                    ws.connection_state = if valid_lease(reg, &ws, &now) {
                        FadeConnectionState::OfflineLeaseValid
                    } else {
                        FadeConnectionState::OfflineLeaseExpired
                    };
                }
            }
        }
        ws.updated_at = now;
        reg.workspaces[index] = ws.clone();
        self.save_fade_registry(reg)?;
        Ok(json!({"revoked": false, "workspace": ws}))
    }

    pub(crate) async fn refresh_org_policies(&self) -> Result<(), CommandError> {
        let reg = self.load_fade_registry()?;
        for ws in reg.workspaces {
            if ws.workspace_type != FadeWorkspaceType::Organization
                || (ws.connection_state == FadeConnectionState::RevokedLocked
                    && !reg.pending_revocations.contains_key(&ws.workspace_id))
            {
                continue;
            }
            let _guard = self.acquire_resource_lock("fade:registry").await.lock_owned().await;
            let mut current = self.load_fade_registry()?;
            if let Err(err) = self.sync_org_workspace(&mut current, &ws.workspace_id, None).await {
                tracing::warn!(code = ?err.code, "FADE workspace policy refresh deferred");
            }
        }
        Ok(())
    }
}
