//! Executable entrypoint for the `wpmmcc-cloud-api` lightweight commercial control plane.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use tokio::net::TcpListener;
use wpmmcc_cloud_api::{
    CloudState, admin, auth, build_router, db::CloudDb,
    official_catalog::{audit, review},
    payment_providers,
    pg_store::PgMirrorStore,
};

#[derive(Parser)]
#[command(name = "wpmmcc-cloud-api", version)]
struct CloudCli {
    #[arg(long, value_name = "BASELINE_REGISTRY_DIR")]
    import_fade_catalog: Option<PathBuf>,
    /// Link the bundled catalog audit results to the review pool, then exit.
    #[arg(long)]
    import_catalog_audit: bool,
    #[arg(long, env = "WPMMCC_CLOUD_LISTEN", default_value = "127.0.0.1:8787")]
    listen: String,
    #[arg(long, env = "WPMMCC_CLOUD_DATA_DIR", default_value = "./.cloud-data")]
    data_dir: PathBuf,
    #[arg(long, env = "WPMMCC_DATABASE_URL")]
    database_url: Option<String>,
    #[arg(
        long,
        env = "WPMMCC_BILLING_HMAC_SECRET",
        default_value = "dev-billing-hmac-secret"
    )]
    billing_hmac_secret: String,
    #[arg(
        long,
        env = "WPMMCC_GRANT_WEBHOOK_HMAC_SECRET",
        default_value = "dev-grant-webhook-hmac-secret"
    )]
    grant_hmac_secret: String,
    #[arg(
        long,
        env = "WPMMCC_INTERNAL_HMAC_SECRET",
        default_value = "dev-internal-hmac-secret"
    )]
    internal_hmac_secret: String,
    #[arg(
        long,
        env = "WPMMCC_CDN_HMAC_SECRET",
        default_value = "dev-cdn-hmac-secret"
    )]
    cdn_hmac_secret: String,
    #[arg(long, env = "WPMMCC_ADMIN_SECRET", default_value = "dev-admin-secret")]
    admin_secret: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let cli = CloudCli::parse();

    let db = CloudDb::open(&cli.data_dir.join("cloud.sqlite"))?;
    if cli.import_fade_catalog.is_some() || cli.import_catalog_audit {
        let pg = match cli.database_url.as_deref().map(str::trim) {
            Some(db_url) if !db_url.is_empty() => {
                let pg = PgMirrorStore::connect(db_url).await?;
                pg.init_schema().await?;
                pg.health_check().await?;
                tracing::info!(
                    "PostgreSQL dual-backend connected and migrated for catalog import: {}",
                    pg.masked_url()
                );
                Some(pg)
            }
            _ => None,
        };
        if let Some(dir) = &cli.import_fade_catalog {
            let report = if let Some(pg) = &pg {
                review::import_baseline_pg(pg, dir).await?
            } else {
                let mut conn = db.conn.lock().map_err(|_| "catalog database unavailable")?;
                review::import_baseline(&mut conn, dir)?
            };
            println!("{}", serde_json::to_string(&report)?);
        }
        if cli.import_catalog_audit {
            let report = if let Some(pg) = &pg {
                audit::import_audit_pg(pg).await?
            } else {
                let mut conn = db.conn.lock().map_err(|_| "catalog database unavailable")?;
                audit::import_audit(&mut conn)?
            };
            println!("{}", serde_json::to_string(&report)?);
        }
        return Ok(());
    }
    let state = CloudState::new(
        db,
        cli.data_dir.join("storage"),
        cli.billing_hmac_secret,
        cli.internal_hmac_secret,
        cli.cdn_hmac_secret,
        cli.admin_secret,
    )?
    .with_grant_hmac_secret(cli.grant_hmac_secret);

    state
        .validate_production_readiness(&cli.listen)
        .map_err(|e| format!("cloud-api production readiness check failed: {e}"))?;

    let mut state = state;

    if let Some(ref db_url) = cli.database_url
        && !db_url.trim().is_empty()
    {
        let pg = PgMirrorStore::connect(db_url).await?;
        pg.init_schema().await?;
        pg.health_check().await?;
        tracing::info!(
            "PostgreSQL dual-backend connected and migrated: {}",
            pg.masked_url()
        );
        state = state.with_pg_store(pg);
    }

    admin::seed_bootstrap_admin_from_env(&state).await?;
    let _email_worker = if state.has_mail_delivery() {
        Some(auth::spawn_email_outbox_worker(
            state.clone(),
            Duration::from_secs(15),
        ))
    } else {
        None
    };
    let _wechat_cert_reloader = if state.wechat_platform_certs_path.is_some() {
        Some(payment_providers::spawn_wechat_cert_reloader(
            state.clone(),
            Duration::from_secs(30),
        ))
    } else {
        None
    };

    let listener = TcpListener::bind(&cli.listen).await?;
    if state.allow_mock_checkout_fallback && !listener.local_addr()?.ip().is_loopback() {
        return Err("模拟结算仅允许回环监听".into());
    }
    tracing::info!(
        "wpmmcc-cloud-api listening on {} (mock_checkout_enabled: {}, relay pubkey: {}, community template pubkey: {}, official template pubkey: {}, registry pubkey: {})",
        cli.listen,
        state.mock_checkout_enabled(),
        state.relay_public_key_b64(),
        state.template_public_key_b64(),
        state.official_template_public_key_b64(),
        state.registry_public_key_b64()
    );
    axum::serve(
        listener,
        build_router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
