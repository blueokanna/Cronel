#[path = "server_access.rs"]
mod access;
#[path = "server_control.rs"]
mod control;
#[path = "server_dashboard.rs"]
mod dashboard;
#[path = "server_metrics.rs"]
mod metrics;
#[path = "server_overlay.rs"]
mod overlay;
#[path = "server_service.rs"]
mod service;
#[path = "server_tunnel.rs"]
mod tunnel;

use anyhow::Result;
use clap::Parser;
use cronel::core::config::ServerConfig;
use cronel::core::logging;

#[derive(Parser, Debug)]
#[command(
    name = "cronel-server",
    about = "cronel server",
    after_help = "Example:\n  cronel-server -c conf/cronel-server.toml"
)]
struct Args {
    #[arg(short, long, value_name = "FILE")]
    config: Option<String>,
    #[command(flatten)]
    overlay: overlay::Options,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    cronel::core::net::validate_dns_environment()?;
    let (mut cfg, config_src) = load_server_config(&args)?;
    args.overlay.apply(&mut cfg).await?;
    let _guard = logging::init(&cfg.log)?;

    match config_src {
        Some(path) => tracing::info!(config = %path, "config loaded"),
        None => tracing::info!("using built-in defaults"),
    }
    tracing::info!(
        listen = %cfg.listen,
        quic_port = cfg.quic_port,
        kcp_port = cfg.kcp_port,
        http_gw = cfg.http_gw_port,
        https_gw = cfg.https_gw_port,
        "starting cronel-server"
    );

    service::Service::new(cfg)?.run().await
}

fn load_server_config(args: &Args) -> Result<(ServerConfig, Option<String>)> {
    if let Some(path) = args
        .config
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        return Ok((ServerConfig::load(path)?, Some(path.to_string())));
    }

    let mut cfg = ServerConfig::default();
    cfg.complete();
    cfg.validate()?;
    Ok((cfg, None))
}
