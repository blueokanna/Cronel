//! Native Cloudflare Tunnel integration backed by the released edge connector.
#[path = "cloudflare_config.rs"]
mod config;
pub use config::Config;

#[cfg(feature = "cloudflare-edge")]
#[path = "cloudflare_proxy.rs"]
mod proxy;
#[cfg(feature = "cloudflare-edge")]
#[path = "cloudflare_routes.rs"]
mod routes;
#[cfg(all(test, feature = "cloudflare-edge"))]
#[path = "cloudflare_tests.rs"]
mod tests;

use crate::client::ClientHandle;
use anyhow::Result;
use tokio_util::sync::CancellationToken;

#[cfg(feature = "cloudflare-edge")]
use {
    crate::client::ClientStatus,
    anyhow::bail,
    std::{sync::Arc, time::Duration},
};

#[cfg(feature = "cloudflare-edge")]
pub(crate) async fn run(
    config: Config,
    handle: ClientHandle,
    cancel: CancellationToken,
) -> Result<()> {
    use tokio_util::task::TaskTracker;

    let credentials = config.credentials()?;
    let (configuration_json, routes) = config.load_routes()?;
    let tunnel = libcfd::Tunnel::Named(libcfd::NamedTunnel {
        account_tag: credentials.account,
        tunnel_secret: credentials.secret,
        tunnel_identifier: credentials.tunnel_identifier.to_string(),
        endpoint: credentials.endpoint,
    });
    let transport = config.transport()?;
    for rule in &routes.rules {
        if !rule.hostname.is_empty() {
            let path = rule.path.as_ref().map_or("", |pattern| pattern.as_str());
            handle.set_tunnel_remote(
                format!("{}{path}", rule.hostname),
                format!("https://{}", rule.hostname),
            );
        }
    }
    let proxy = proxy::Proxy {
        routes: Arc::new(routes),
        cancel: cancel.child_token(),
        tasks: TaskTracker::new(),
    };
    let _cancel_on_drop = proxy.cancel.clone().drop_guard();
    let state = handle.clone();
    let stopped = cancel.clone();
    let options = libcfd::EdgeOptions {
        transport,
        region: (!config.region.is_empty()).then_some(config.region),
        configuration_json,
        grace_period: Duration::from_secs(1),
        maximum_quic_failures: 2,
        on_connected: Some(Arc::new(move || {
            if !stopped.is_cancelled() && state.status() != ClientStatus::Stopping {
                state.set_status(ClientStatus::Running);
                state.push_log("INFO  Cloudflare edge registration succeeded");
            }
        })),
        ..Default::default()
    };
    let origin = libcfd::Origin::http(proxy.clone()).with_websocket(proxy.clone());
    let result = libcfd::EdgeConnector::new(options)
        .run(tunnel, origin, cancel.clone().cancelled_owned())
        .await;
    proxy.cancel.cancel();
    proxy.tasks.close();
    proxy.tasks.wait().await;
    result?;
    if !cancel.is_cancelled() {
        bail!("Cloudflare connector ended unexpectedly");
    }
    Ok(())
}

#[cfg(feature = "cloudflare-edge")]
pub(crate) async fn run_service(
    cfg: crate::client::ClientConfig,
    handle: ClientHandle,
    cancel: CancellationToken,
    reload: &mut tokio::sync::mpsc::Receiver<crate::client::service::ReloadRequest>,
) -> Result<()> {
    run_service_with(cfg, handle, cancel, reload, run).await
}

#[cfg(feature = "cloudflare-edge")]
async fn run_service_with<F, Fut>(
    mut cfg: crate::client::ClientConfig,
    handle: ClientHandle,
    cancel: CancellationToken,
    reload: &mut tokio::sync::mpsc::Receiver<crate::client::service::ReloadRequest>,
    start: F,
) -> Result<()>
where
    F: Fn(Config, ClientHandle, CancellationToken) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    loop {
        let child = cancel.child_token();
        let running = start(
            cfg.cloudflare.clone().expect("cloudflare mode"),
            handle.clone(),
            child.clone(),
        );
        tokio::pin!(running);
        let request = loop {
            let request = tokio::select! {
                result = &mut running => return result,
                _ = cancel.cancelled() => { child.cancel(); return running.await; }
                request = reload.recv() => request,
            };
            let Some(mut request) = request else {
                child.cancel();
                return running.await;
            };
            request.cfg.prepare_runtime(&request.config_path);
            let validation = request.cfg.validate().and_then(|_| {
                anyhow::ensure!(
                    request.cfg.cloudflare.is_some(),
                    "Disconnect before changing connector mode"
                );
                Ok(())
            });
            if let Err(error) = validation {
                let _ = request.reply.send(Err(error));
                continue;
            }
            break request;
        };
        child.cancel();
        if tokio::time::timeout(Duration::from_secs(3), &mut running)
            .await
            .is_err()
        {
            let _ = request.reply.send(Err(anyhow::anyhow!(
                "Cloudflare shutdown timed out during reload"
            )));
            bail!("Cloudflare shutdown timed out during reload");
        }
        cfg = request.cfg;
        handle.clear_tunnel_remotes();
        handle.set_status(ClientStatus::Reconnecting);
        let _ = request.reply.send(Ok(crate::client::ReloadOutcome {
            level: crate::client::ReloadLevel::ReconnectControl,
            connection_settings_changed: true,
            ..Default::default()
        }));
    }
}

#[cfg(not(feature = "cloudflare-edge"))]
pub(crate) async fn run_service(
    _: crate::client::ClientConfig,
    _: ClientHandle,
    _: CancellationToken,
    _: &mut tokio::sync::mpsc::Receiver<crate::client::service::ReloadRequest>,
) -> Result<()> {
    anyhow::bail!("Cloudflare Tunnel requires the cloudflare-edge Cargo feature")
}
