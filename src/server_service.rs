#[path = "server_service_agent_registry.rs"]
mod agent_registry;
#[path = "server_service_ingress.rs"]
mod ingress;
#[path = "server_service_session_registry.rs"]
mod session_registry;
#[path = "server_service_session_table.rs"]
mod session_table;

use crate::metrics::MemMetrics;
use crate::tunnel::{
    HttpGw, HttpsGw, PortTable, TunnelRegistry, run_http_gw_listener, run_https_gw_listener,
};
use agent_registry::AgentRegistry;
use anyhow::{Result, anyhow};
use cronel::core::auth::ReplayCache;
use cronel::core::config::ServerConfig;
use cronel::core::transport;
use session_table::SessionMap;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinSet;

pub struct Service {
    cfg: Arc<ServerConfig>,
    pub(crate) controls: Arc<Mutex<SessionMap>>,
    pub(crate) agents: Arc<AgentRegistry>,
    pub(crate) auth_replay: Arc<ReplayCache>,
    http_gw: Option<Arc<HttpGw>>,
    https_gw: Option<Arc<HttpsGw>>,
    tls_config: Arc<courierust::courierust_tls::TlsAcceptor>,
    pub(crate) metrics: Arc<MemMetrics>,
    pub(crate) tunnel_registry: Arc<TunnelRegistry>,
    tcp_ports: Arc<PortTable>,
    udp_ports: Arc<PortTable>,
    next_generation: AtomicU64,
}

impl Service {
    pub fn new(cfg: ServerConfig) -> Result<Self> {
        if cfg.auth.token.is_empty() {
            tracing::warn!("auth.token is empty; authentication is disabled");
        }
        let http_gw = if cfg.http_gw_enabled() {
            Some(Arc::new(HttpGw::new(cfg.http_gw_port)))
        } else {
            None
        };
        let https_gw = if cfg.https_gw_enabled() {
            Some(Arc::new(HttpsGw::new(cfg.https_gw_port)))
        } else {
            None
        };
        let tls = &cfg.transport.tls;
        let tls_config =
            transport::new_server_tls_config(&tls.cert_file, &tls.key_file, &tls.trusted_ca_file)?;
        if tls.force {
            tracing::info!("transport.tls.force=true, rejecting non-TLS control connections");
        }
        Ok(Self {
            cfg: Arc::new(cfg),
            controls: Arc::new(Mutex::new(HashMap::new())),
            agents: Arc::new(AgentRegistry::new()),
            auth_replay: Arc::new(ReplayCache::new()),
            http_gw,
            https_gw,
            tls_config,
            metrics: MemMetrics::new(),
            tunnel_registry: Arc::new(TunnelRegistry::new()),
            tcp_ports: Arc::new(PortTable::new()),
            udp_ports: Arc::new(PortTable::new()),
            next_generation: AtomicU64::new(1),
        })
    }

    pub async fn run(self) -> Result<()> {
        let this = Arc::new(self);

        let tcp_addr = this.cfg.listen.clone();
        let tcp_listener = TcpListener::bind(&tcp_addr).await?;
        tracing::info!(
            %tcp_addr,
            ws_path = %this.cfg.transport.ws_path,
            tcp_mux = this.cfg.transport.tcp_mux,
            "tcp or websocket control or data listener ready"
        );

        let gw_shutdown = Arc::new(Notify::new());
        let mut set = JoinSet::new();
        let control_addr = tcp_listener.local_addr()?;
        if let Some(ref gw) = this.http_gw {
            let bind = this.cfg.proxy_addr.clone();
            let port = this.cfg.http_gw_port;
            let gw = Arc::clone(gw);
            let shutdown = Arc::clone(&gw_shutdown);
            let keepalive = this.cfg.transport.tcp_keepalive();
            set.spawn(
                async move { run_http_gw_listener(bind, port, gw, keepalive, shutdown).await },
            );
        }

        if let Some(ref gw) = this.https_gw {
            let bind = this.cfg.proxy_addr.clone();
            let port = this.cfg.https_gw_port;
            let gw = Arc::clone(gw);
            let shutdown = Arc::clone(&gw_shutdown);
            let keepalive = this.cfg.transport.tcp_keepalive();
            set.spawn(
                async move { run_https_gw_listener(bind, port, gw, keepalive, shutdown).await },
            );
        }

        if this.cfg.quic_enabled() {
            let mut quic_addr = control_addr;
            quic_addr.set_port(this.cfg.quic_port);
            let endpoint = transport::build_server_endpoint(
                quic_addr,
                this.cfg.transport.quic.keepalive(),
                this.cfg.transport.quic.idle_timeout(),
                this.cfg.transport.quic.max_incoming_streams,
                &this.cfg.transport.tls.cert_file,
                &this.cfg.transport.tls.key_file,
                &this.cfg.transport.tls.trusted_ca_file,
            )?;
            tracing::info!(%quic_addr, "quic control or data listener ready");
            let svc = Arc::clone(&this);
            set.spawn(async move { svc.run_quic(endpoint).await });
        }

        if this.cfg.kcp_enabled() {
            let mut kcp_addr = control_addr;
            kcp_addr.set_port(this.cfg.kcp_port);
            let listener = transport::bind_kcp_listener(kcp_addr).await?;
            tracing::info!(
                %kcp_addr,
                tcp_mux = this.cfg.transport.tcp_mux,
                "kcp control or data listener ready"
            );
            let svc = Arc::clone(&this);
            set.spawn(async move { svc.run_kcp(listener).await });
        }

        if this.cfg.dashboard.enabled() {
            let web_cfg = this.cfg.dashboard.clone();
            let svc = Arc::clone(&this);
            set.spawn(async move { crate::dashboard::run(svc, web_cfg).await });
        }

        let svc = Arc::clone(&this);
        set.spawn(async move { svc.run_tcp(tcp_listener).await });

        let first = set
            .join_next()
            .await
            .ok_or_else(|| anyhow!("no listener tasks"))?;
        gw_shutdown.notify_waiters();
        set.abort_all();
        while set.join_next().await.is_some() {}

        match first {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e),
            Err(e) if e.is_cancelled() => Ok(()),
            Err(e) => Err(anyhow!("listener task join: {e}")),
        }
    }

    pub fn cfg(&self) -> &ServerConfig {
        &self.cfg
    }

    pub fn metrics(&self) -> &Arc<MemMetrics> {
        &self.metrics
    }

    pub async fn kick_client(&self, session_id: &str) -> Result<()> {
        let (gate, control) = {
            let map = self.controls.lock().await;
            match map.get(session_id) {
                Some(entry) => (Arc::clone(&entry.gate), Arc::clone(&entry.control)),
                None => return Err(anyhow!("client not online: {session_id}")),
            }
        };

        let guard = gate.lock_owned().await;
        {
            let map = self.controls.lock().await;
            let still = map
                .get(session_id)
                .map(|e| Arc::ptr_eq(&e.control, &control))
                .unwrap_or(false);
            if !still {
                return Err(anyhow!("client not online: {session_id}"));
            }
        }

        let tunnel_count = control.tunnel_count().await;
        let generation = control.generation;
        control.kick("kicked from dashboard").await;

        {
            let mut map = self.controls.lock().await;
            if map
                .get(session_id)
                .map(|cur| Arc::ptr_eq(&cur.control, &control))
                .unwrap_or(false)
            {
                map.remove(session_id);
            }
        }
        drop(guard);

        self.agents.release(session_id, generation, tunnel_count);
        Ok(())
    }
}
