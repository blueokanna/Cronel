use super::{ConnectionInfo, Plugin, PluginContext};
use crate::core::config::PluginConfig;
use crate::core::net::TcpKeepaliveConfig;
use crate::core::tls::load_or_generate_https_server_config;
use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use courierust::courierust_tls::TlsAcceptor;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;

pub struct TlsTermPlugin {
    local_host: String,
    local_port: u16,
    host_header_rewrite: String,
    acceptor: Arc<TlsAcceptor>,
    tcp_keepalive: TcpKeepaliveConfig,
}

impl TlsTermPlugin {
    pub fn new(ctx: PluginContext, cfg: &PluginConfig) -> Result<Self> {
        let local_addr = cfg.service.trim().to_string();
        if local_addr.is_empty() {
            bail!("tls-term requires plugin.service (e.g. \"127.0.0.1:8080\")");
        }

        let (local_host, local_port) = crate::core::net::split_host_port(&local_addr, 0)?;
        if local_host.is_empty() || local_port == 0 {
            bail!("tls-term plugin.service requires a host and nonzero port");
        }
        let cn = if ctx.cert_common_name.is_empty() {
            "localhost".to_string()
        } else {
            ctx.cert_common_name.clone()
        };
        let acceptor = load_or_generate_https_server_config(&cfg.cert_file, &cfg.key_file, &cn)?;

        tracing::info!(
            tunnel = %ctx.name,
            %local_addr,
            rewrite = %cfg.host_header_rewrite,
            "plugin tls-term ready (TLS terminates on agent)"
        );

        Ok(Self {
            local_host,
            local_port,
            host_header_rewrite: cfg.host_header_rewrite.clone(),
            acceptor,
            tcp_keepalive: ctx.tcp_keepalive,
        })
    }
}

#[async_trait]
impl Plugin for TlsTermPlugin {
    fn name(&self) -> &str {
        "tls-term"
    }

    async fn handle(&self, conn: ConnectionInfo) -> Result<()> {
        let mut tls = crate::core::transport::accept_tls(conn.stream, self.acceptor.clone())
            .await
            .map_err(|e| anyhow!("tls-term TLS accept failed: {e}"))?;

        let mut local = crate::core::net::connect_tcp_host(&self.local_host, self.local_port)
            .await
            .map_err(|e| {
                anyhow!(
                    "tls-term dial {}:{}: {e:#}",
                    self.local_host,
                    self.local_port
                )
            })?;
        crate::core::net::tune_tcp_stream(&local, self.tcp_keepalive);

        let (mut headers, body_prefix, ()) = tokio::time::timeout(
            crate::core::net::HANDSHAKE_TIMEOUT,
            crate::core::net::read_request_head(&mut tls, |_, _, _| Ok(())),
        )
        .await??;
        crate::core::net::forward_request_headers(
            &mut headers,
            &self.host_header_rewrite,
            &conn.src_addr,
            "https",
        )?;

        local.write_all(&headers).await?;
        if !body_prefix.is_empty() {
            local.write_all(&body_prefix).await?;
        }

        tracing::debug!(
            local = ?local.peer_addr(),
            src = %format!("{}:{}", conn.src_addr, conn.src_port),
            "tls-term joining decrypted <-> local HTTP"
        );

        crate::core::io::join(tls, local).await?;
        Ok(())
    }
}
