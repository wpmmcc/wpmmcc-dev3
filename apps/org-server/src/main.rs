use std::path::PathBuf;

use clap::Parser;
use tokio::net::TcpListener;
use wpmmcc_org_server::{OrgServerState, build_org_server_router};

#[derive(Debug, Parser)]
#[command(name = "wpmmcc-org-server", about = "Independent Single-Organization FADE Server & Console")]
struct Cli {
    #[arg(long, env = "WPMMCC_ORG_LISTEN", default_value = "127.0.0.1:9890")]
    listen: String,
    #[arg(long, env = "WPMMCC_ORG_DATA_DIR", default_value = "./org-server-data")]
    data_dir: PathBuf,
    #[arg(long, env = "WPMMCC_ORG_INSTANCE_ID")]
    instance_id: Option<String>,
    /// Import handoff.json and listed workspace files, print receipt, then exit.
    #[arg(long)]
    accept_handoff: Option<PathBuf>,
    /// Verify an organization snapshot and restore it to a new data directory without serving.
    #[arg(long, conflicts_with = "accept_handoff", requires_all = ["instance_id", "organization_id", "snapshot_sha256"])]
    restore_snapshot: Option<PathBuf>,
    #[arg(long, requires = "restore_snapshot")]
    organization_id: Option<String>,
    #[arg(long, requires = "restore_snapshot")]
    snapshot_sha256: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let cli = Cli::parse();
    if let Some(source) = cli.restore_snapshot {
        OrgServerState::restore_snapshot(
            &source, &cli.data_dir, cli.snapshot_sha256.as_deref().ok_or("missing snapshot hash")?,
            cli.instance_id.as_deref().ok_or("missing instance")?,
            cli.organization_id.as_deref().ok_or("missing organization")?,
        )?;
        return Ok(());
    }
    let mut state = OrgServerState::open(&cli.data_dir, cli.instance_id.as_deref())?;
    if let Some(dir) = cli.accept_handoff {
        println!("{}", state.accept_handoff(&dir)?);
        return Ok(());
    }
    let listener = TcpListener::bind(&cli.listen).await?;
    *state.trusted_cloud_pubkey_b64.lock().expect("pk") = std::env::var("WPMMCC_ORG_LICENSE_PUBKEY_B64")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    state.bootstrap_token = std::env::var("WPMMCC_ORG_BOOTSTRAP_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    state.allow_test_clock = listener.local_addr()?.ip().is_loopback()
        && std::env::var("WPMMCC_ORG_TEST_CLOCK").as_deref() == Ok("1");
    if let Some(origin) = std::env::var("WPMMCC_ORG_LICENSE_ORIGIN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        state.start_refund_sync(&origin)?;
    }
    tracing::info!(
        "wpmmcc-org-server instance={} listening on http://{} (console: http://{}/console)",
        state.org_instance_id,
        cli.listen,
        cli.listen
    );
    axum::serve(listener, build_org_server_router(state)).await?;
    Ok(())
}
