use super::*;
use std::time::Duration as Timeout;
use wpmmcc_protocol::{LicenseRefundQuery, LicenseRefundStatus};

pub(super) fn is_refunded(db: &Connection, id: &str) -> rusqlite::Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM org_refunded_licenses WHERE license_id=?1)",
        params![id], |r| r.get(0))
}

impl OrgServerState {
    pub fn start_refund_sync(&self, origin: &str) -> Result<(), String> {
        let mut url = reqwest::Url::parse(origin).map_err(|_| "无效的授权服务地址")?;
        let local = matches!(url.host_str(), Some("127.0.0.1" | "[::1]"));
        if !(url.scheme() == "https" || (local && url.scheme() == "http"))
            || !url.username().is_empty() || url.password().is_some()
            || url.query().is_some() || url.fragment().is_some() || url.path() != "/"
        {
            return Err("授权状态查询仅接受 HTTPS 源或回环测试地址".into());
        }
        url.set_path("/v1/fade/org-instances/refund-status");
        let client = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
            .timeout(Timeout::from_secs(8)).build().map_err(|_| "授权查询客户端不可用")?;
        let state = self.clone();
        let interval = if local && state.allow_test_clock { 2 } else { 60 };
        tokio::spawn(async move {
            loop {
                if let Err(reason) = state.sync_once(&client, &url).await {
                    tracing::warn!("授权退款同步未完成: {reason}");
                }
                tokio::time::sleep(Timeout::from_secs(interval)).await;
            }
        });
        Ok(())
    }

    async fn sync_once(&self, client: &reqwest::Client, url: &reqwest::Url) -> Result<(), &'static str> {
        let issuer = self.trusted_cloud_pubkey_b64.lock().expect("pk").clone().ok_or("缺少签发公钥")?;
        let Some(signed_license) = ({
            let db = self.conn.lock().expect("db");
            self.current_license_state(&db).1
        }) else { return Ok(()) };
        if signed_license.payload.org_instance_id != self.org_instance_id
            || signed_license.verify_signature(Some(&issuer)).is_err()
        {
            return Err("本地许可证与签发方不一致");
        }
        let query = LicenseRefundQuery { signed_license, nonce: Uuid::new_v4().simple().to_string() };
        let response = async {
            let mut resp = client.post(url.clone()).json(&query).send().await.ok()?;
            if !resp.status().is_success() { return None; }
            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await.ok()? {
                if body.len() + chunk.len() > 4096 { return None; }
                body.extend_from_slice(&chunk);
            }
            let status: LicenseRefundStatus = serde_json::from_slice(&body).ok()?;
            query.verify_status(&status, &issuer).ok()?;
            Some(status.refunded)
        }.await;
        self.record_status(&query.signed_license, response).map_err(|_| "保存状态失败")?;
        response.map(|_| ()).ok_or("官网不可达或响应未通过验签")
    }

    pub(super) fn record_status(&self, checked: &SignedOrgInstanceLicense, result: Option<bool>) -> rusqlite::Result<()> {
        let mut db = self.conn.lock().expect("db");
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if self.current_license_state(&tx).1.as_ref() != Some(checked) {
            return Ok(());
        }
        let id = &checked.payload.license_id;
        let now = self.now_rfc3339();
        let revoke = result == Some(true) && !is_refunded(&tx, id)?;
        if revoke {
            tx.execute("INSERT INTO org_refunded_licenses (license_id,recorded_at) VALUES (?1,?2)", params![id, now])?;
            tx.execute("INSERT INTO org_audit_logs (actor_id,action,target_id,outcome,detail,created_at)
                        VALUES ('issuer','license.refunded',?1,'allow','Signed refund notice',?2)",
                        params![id, now])?;
        }
        tx.execute("UPDATE org_singleton SET cloud_unreachable=?1,policy_version=policy_version+?2,updated_at=?3
                    WHERE singleton_id=1 AND (cloud_unreachable<>?1 OR ?2=1)",
                    params![result.is_none(), revoke, now])?;
        tx.commit()
    }
}
