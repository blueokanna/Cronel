#[path = "server_control_session_data_pool.rs"]
mod data_pool;
#[path = "server_control_session_register.rs"]
mod register;

pub use data_pool::DataConn;

use crate::metrics::MemMetrics;
use crate::tunnel::{
    DetachedTunnel, HttpGw, HttpsGw, PortTable, TunnelManager, TunnelOwner, TunnelRegistry,
};
use anyhow::Result;
use cronel::core::config::ServerConfig;
use cronel::core::msg::{self, Codec, KickOut, Message, Ping, Pong};
use cronel::core::net::Heartbeat;
use cronel::core::transport::DynStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::{Mutex, Notify, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::sleep;

type CtrlRead = ReadHalf<DynStream>;
type CtrlWrite = WriteHalf<DynStream>;
const KICK_WRITE_TIMEOUT: Duration = Duration::from_secs(1);
const WRITER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
const FINISHED_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Control {
    pub session_id: String,
    pub generation: u64,
    pub user: String,
    pub agent_id: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub version: String,
    pub client_ip: String,
    pub connected_at: Instant,
    cfg: Arc<ServerConfig>,
    reader: Mutex<CtrlRead>,
    writer: Mutex<CtrlWrite>,
    data_tx: mpsc::Sender<DataConn>,
    data_rx: Mutex<mpsc::Receiver<DataConn>>,
    data_notify: Notify,
    shutdown_notify: Notify,
    tunnels: Mutex<TunnelManager>,
    tunnel_registry: Arc<TunnelRegistry>,
    tcp_ports: Arc<PortTable>,
    udp_ports: Arc<PortTable>,
    bg_tasks: Mutex<JoinSet<()>>,
    closed: AtomicBool,
    cleaning: AtomicBool,
    finished: watch::Sender<bool>,
    activated: AtomicBool,
    pool_count: usize,
    http_gw: Option<Arc<HttpGw>>,
    https_gw: Option<Arc<HttpsGw>>,
    pub metrics: Arc<MemMetrics>,
    last_ping: Heartbeat,
    /// Codec of the last frame received; replies mirror it.
    codec: AtomicU8,
}

impl Control {
    pub fn new(
        session_id: String,
        generation: u64,
        stream: DynStream,
        cfg: Arc<ServerConfig>,
        pool_count: usize,
        http_gw: Option<Arc<HttpGw>>,
        https_gw: Option<Arc<HttpsGw>>,
        user: String,
        agent_id: String,
        hostname: String,
        os: String,
        arch: String,
        version: String,
        client_ip: String,
        metrics: Arc<MemMetrics>,
        tunnel_registry: Arc<TunnelRegistry>,
        tcp_ports: Arc<PortTable>,
        udp_ports: Arc<PortTable>,
    ) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        let (finished, _) = watch::channel(false);
        let (data_tx, data_rx) = mpsc::channel(64);
        Self {
            session_id,
            generation,
            user,
            agent_id,
            hostname,
            os,
            arch,
            version,
            client_ip,
            connected_at: Instant::now(),
            cfg,
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
            data_tx,
            data_rx: Mutex::new(data_rx),
            data_notify: Notify::new(),
            shutdown_notify: Notify::new(),
            tunnels: Mutex::new(TunnelManager::new()),
            tunnel_registry,
            tcp_ports,
            udp_ports,
            bg_tasks: Mutex::new(JoinSet::new()),
            closed: AtomicBool::new(false),
            cleaning: AtomicBool::new(false),
            finished,
            activated: AtomicBool::new(false),
            pool_count: pool_count.max(1),
            http_gw,
            https_gw,
            metrics,
            last_ping: Heartbeat::default(),
            codec: AtomicU8::new(0),
        }
    }

    pub(super) fn codec(&self) -> Codec {
        if self.codec.load(Ordering::Relaxed) == 1 {
            Codec::Binary
        } else {
            Codec::Json
        }
    }

    fn remember_codec(&self, codec: Codec) {
        self.codec
            .store(u8::from(codec.is_binary()), Ordering::Relaxed);
    }

    pub fn owner(&self) -> TunnelOwner {
        TunnelOwner {
            session_id: self.session_id.clone(),
            generation: self.generation,
        }
    }

    pub fn tcp_keepalive(&self) -> cronel::core::net::TcpKeepaliveConfig {
        self.cfg.transport.tcp_keepalive()
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn is_accepting_data(&self) -> bool {
        self.activated.load(Ordering::Acquire) && !self.is_closed()
    }

    pub async fn tunnel_summary(&self, name: &str) -> Option<crate::tunnel::TunnelSummary> {
        self.tunnels.lock().await.summary(name)
    }

    pub async fn dashboard_counts(&self) -> (usize, usize) {
        let tunnels = self.tunnels.lock().await;
        (tunnels.len(), self.metrics.active_for(tunnels.names()))
    }

    pub async fn tunnel_count(&self) -> usize {
        self.tunnels.lock().await.len()
    }

    pub async fn wait_finished(&self) {
        let mut rx = self.finished.subscribe();
        loop {
            if *rx.borrow_and_update() {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    fn mark_finished(&self) {
        let _ = self.finished.send(true);
    }

    pub async fn send_login_ok(&self, version: &str) -> Result<()> {
        let mut writer = self.writer.lock().await;
        msg::write_msg(
            &mut *writer,
            &Message::LoginResp(cronel::core::msg::LoginResp {
                version: version.into(),
                session_id: self.session_id.clone(),
                error: String::new(),
                codec: Codec::Binary.as_str().into(),
            }),
            Codec::Json,
        )
        .await?;
        drop(writer);
        self.activated.store(true, Ordering::Release);
        Ok(())
    }

    pub async fn send_login_err(&self, version: &str, error: &str) -> Result<()> {
        let mut writer = self.writer.lock().await;
        msg::write_msg(
            &mut *writer,
            &Message::LoginResp(cronel::core::msg::LoginResp {
                version: version.into(),
                session_id: String::new(),
                error: error.into(),
                codec: String::new(),
            }),
            Codec::Json,
        )
        .await?;
        Ok(())
    }

    pub(super) fn release_global_slot(&self, name: &str, detached: &DetachedTunnel) {
        self.metrics.close_tunnel(name, detached.tunnel_type);
        if let Some(port) = detached.remote_port {
            match detached.tunnel_type {
                "tcp" => self.tcp_ports.release(port, name),
                "udp" => self.udp_ports.release(port, name),
                _ => {}
            }
        }
        self.tunnel_registry.remove_if_owner(name, &self.owner());
    }

    pub(super) async fn detach_tunnel(&self, name: &str) {
        let detached = {
            let mut tm = self.tunnels.lock().await;
            tm.remove(name).await
        };
        if let Some(detached) = detached {
            self.release_global_slot(name, &detached);
        }
    }

    pub async fn run(self: Arc<Self>) -> Result<()> {
        for _ in 0..self.pool_count {
            if self.closed.load(Ordering::SeqCst) {
                return Ok(());
            }
            self.request_data_conn().await?;
        }

        {
            let timeout = self.effective_ping_timeout();
            if timeout > 0 {
                let this = Arc::clone(&self);
                self.spawn_bg(async move {
                    loop {
                        if this.closed.load(Ordering::SeqCst) {
                            break;
                        }
                        sleep(Duration::from_secs(1)).await;
                        if this.last_ping.age().as_secs() > timeout as u64 {
                            tracing::warn!(
                                session_id = %this.session_id,
                                generation = this.generation,
                                timeout_secs = timeout,
                                "heartbeat timeout"
                            );
                            this.signal_close();
                            break;
                        }
                    }
                })
                .await;
            }
        }

        let mut reader = self.reader.lock().await;
        let mut body = Vec::new();
        loop {
            if self.closed.load(Ordering::SeqCst) {
                break;
            }
            self.reap_bg_tasks().await;
            if self.closed.load(Ordering::SeqCst) {
                break;
            }
            let shutdown = self.shutdown_notify.notified();
            tokio::pin!(shutdown);
            if self.closed.load(Ordering::SeqCst) {
                break;
            }
            let msg = tokio::select! {
                _ = &mut shutdown => {
                    break;
                }
                msg = msg::read_msg_into(&mut *reader, &mut body) => {
                    match msg {
                        Ok((m, codec)) => {
                            self.remember_codec(codec);
                            m
                        }
                        Err(e) => {
                            if !self.closed.load(Ordering::SeqCst) {
                                tracing::debug!(error = %e, "control read ended");
                            }
                            break;
                        }
                    }
                }
            };

            match msg {
                Message::NewTunnel(np) => self.handle_new_tunnel(np).await?,
                Message::CloseTunnel(cp) => self.handle_close_tunnel(cp).await?,
                Message::Ping(p) => self.handle_ping(p).await?,
                other => {
                    tracing::warn!(ty = other.type_byte(), "ignored control message");
                }
            }
        }
        Ok(())
    }

    pub(super) fn signal_close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.shutdown_notify.notify_waiters();
        self.data_notify.notify_waiters();
    }

    pub(super) async fn spawn_bg<F>(&self, fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let mut bg = self.bg_tasks.lock().await;
        if self.cleaning.load(Ordering::SeqCst) || self.closed.load(Ordering::SeqCst) {
            return;
        }
        reap_join_set(&mut bg);
        bg.spawn(fut);
    }

    async fn reap_bg_tasks(&self) {
        let mut bg = self.bg_tasks.lock().await;
        reap_join_set(&mut bg);
    }

    pub async fn shutdown(&self) {
        self.signal_close();
        if self.cleaning.swap(true, Ordering::SeqCst) {
            let _ = tokio::time::timeout(FINISHED_WAIT_TIMEOUT, self.wait_finished()).await;
            return;
        }
        {
            let mut tm = self.tunnels.lock().await;
            for (name, detached) in tm.close_all().await {
                self.release_global_slot(&name, &detached);
            }
        }
        {
            let shut = async {
                let mut writer = self.writer.lock().await;
                let _ = writer.shutdown().await;
            };
            if tokio::time::timeout(WRITER_SHUTDOWN_TIMEOUT, shut)
                .await
                .is_err()
            {
                tracing::warn!(
                    session_id = %self.session_id,
                    generation = self.generation,
                    "control writer shutdown timed out"
                );
            }
        }
        {
            let mut bg = self.bg_tasks.lock().await;
            bg.abort_all();
            while bg.join_next().await.is_some() {}
        }
        self.mark_finished();
    }

    pub async fn kick(&self, reason: impl Into<String>) {
        let reason = reason.into();
        self.signal_close();
        let wrote = tokio::time::timeout(KICK_WRITE_TIMEOUT, async {
            let mut writer = self.writer.lock().await;
            msg::write_msg(
                &mut *writer,
                &Message::KickOut(KickOut {
                    reason: reason.clone(),
                }),
                self.codec(),
            )
            .await
        })
        .await;
        if !matches!(wrote, Ok(Ok(()))) {
            tracing::debug!(
                session_id = %self.session_id,
                generation = self.generation,
                "kick-out write skipped or failed"
            );
        }
        tracing::info!(
            session_id = %self.session_id,
            generation = self.generation,
            %reason,
            "kicking client"
        );
        self.shutdown().await;
    }

    fn effective_ping_timeout(&self) -> i64 {
        let hb_to = self.cfg.transport.heartbeat_timeout;
        if hb_to > 0 {
            return hb_to;
        }
        if self.cfg.transport.tcp_mux {
            let mux_ka = self.cfg.transport.mux_keepalive_secs;
            if mux_ka > 0 {
                return mux_ka.saturating_mul(3);
            }
        }
        -1
    }

    async fn handle_ping(&self, _p: Ping) -> Result<()> {
        self.last_ping.received();
        let mut writer = self.writer.lock().await;
        msg::write_msg(&mut *writer, &Message::Pong(Pong::default()), self.codec()).await?;
        Ok(())
    }
}

fn reap_join_set(bg: &mut JoinSet<()>) {
    while let Some(res) = bg.try_join_next() {
        if let Err(e) = res
            && !e.is_cancelled()
        {
            tracing::debug!(error = %e, "bg task join error");
        }
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        if *self.finished.borrow() {
            return;
        }
        if let Ok(mut tm) = self.tunnels.try_lock() {
            for (name, detached) in tm.abandon_all() {
                self.release_global_slot(&name, &detached);
            }
        }
        self.mark_finished();
    }
}
