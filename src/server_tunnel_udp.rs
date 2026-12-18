use crate::control::Control;
use crate::control::DataConn;
use crate::metrics::MemMetrics;
use anyhow::Result;
use cronel::core::limit::{BandwidthLimiter, maybe_limit};
use cronel::core::msg::{self, FrameWriter, Message, UdpPacket};
use cronel::core::udp::{
    MAX_DATAGRAM, SERVER_DATA_READ_DEADLINE, forward_user_conn, queue_capacity, valid_packet,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::AsyncRead;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify, mpsc};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_util::task::AbortOnDropHandle;

pub struct UdpTunnel {
    pub name: String,
    pub remote_port: u16,
    closed: Arc<AtomicBool>,
    notify: Arc<Notify>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    _udp: Arc<UdpSocket>,
}

impl UdpTunnel {
    pub async fn start(
        name: String,
        bind_addr: String,
        remote_port: u16,
        control: Arc<Control>,
        limiter: Option<Arc<BandwidthLimiter>>,
        packet_size: usize,
    ) -> Result<Self> {
        let addr = format!("{bind_addr}:{remote_port}");
        let udp = Arc::new(UdpSocket::bind(&addr).await?);
        tracing::info!(%addr, tunnel = %name, "udp tunnel listening");

        let closed = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());

        let (send_tx, send_rx) = mpsc::channel::<UdpPacket>(queue_capacity(packet_size));
        let (read_tx, read_rx) = mpsc::channel::<UdpPacket>(queue_capacity(MAX_DATAGRAM));

        let mut tasks = Vec::new();

        {
            let udp_f = Arc::clone(&udp);
            let notify_f = Arc::clone(&notify);
            tasks.push(tokio::spawn(async move {
                tokio::select! {
                    _ = notify_f.notified() => {}
                    _ = forward_user_conn(udp_f, read_rx, send_tx, packet_size) => {}
                }
            }));
        }

        {
            let closed_flag = Arc::clone(&closed);
            let notify_wait = Arc::clone(&notify);
            let tunnel_name = name.clone();
            let control = Arc::downgrade(&control);
            tasks.push(tokio::spawn(async move {
                sleep(Duration::from_millis(500)).await;
                data_conn_loop(
                    tunnel_name,
                    control,
                    limiter,
                    send_rx,
                    read_tx,
                    closed_flag,
                    notify_wait,
                )
                .await;
            }));
        }

        Ok(Self {
            name,
            remote_port,
            closed,
            notify,
            tasks: Mutex::new(tasks),
            _udp: udp,
        })
    }

    pub async fn close(&self) {
        tracing::info!(tunnel = %self.name, remote_port = self.remote_port, "udp tunnel closing");
        self.closed.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
        let tasks = std::mem::take(&mut *self.tasks.lock().await);
        for h in tasks {
            h.abort();
            let _ = h.await;
        }
    }
}

impl Drop for UdpTunnel {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
        for h in self.tasks.get_mut().drain(..) {
            h.abort();
        }
    }
}

async fn abort_wait(h: AbortOnDropHandle<()>) {
    h.abort();
    let _ = h.await;
}

/// Frames coalesced into a single write, see `client::tunnel::udp`.
const WRITE_BATCH: usize = 64;

async fn data_conn_loop(
    tunnel_name: String,
    control: std::sync::Weak<Control>,
    limiter: Option<Arc<BandwidthLimiter>>,
    mut send_rx: mpsc::Receiver<UdpPacket>,
    read_tx: mpsc::Sender<UdpPacket>,
    closed: Arc<AtomicBool>,
    notify: Arc<Notify>,
) {
    let mut batch = Vec::new();

    while !closed.load(Ordering::SeqCst) {
        let Some(control) = control.upgrade() else {
            return;
        };

        let data = {
            tokio::select! {
                _ = notify.notified() => return,
                w = control.get_data_conn() => w,
            }
        };

        let data = match data {
            Ok(w) => w,
            Err(e) => {
                tracing::warn!(tunnel = %tunnel_name, error = %e, "udp get data conn failed");
                tokio::select! {
                    _ = notify.notified() => return,
                    _ = sleep(Duration::from_secs(1)) => continue,
                }
            }
        };

        let data = match control
            .start_data_conn(data, &tunnel_name, String::new(), 0, String::new(), 0)
            .await
        {
            Ok(w) => w,
            Err(e) => {
                tracing::warn!(tunnel = %tunnel_name, error = %e, "udp StartDataConn failed");
                sleep(Duration::from_secs(1)).await;
                continue;
            }
        };

        let DataConn { stream, codec } = data;
        let data = maybe_limit(stream, limiter.clone());
        let (reader, writer) = tokio::io::split(data);
        let mut frames = FrameWriter::new(writer);
        tracing::info!(
            tunnel = %tunnel_name,
            "udp data conn established"
        );
        let metrics = Arc::clone(&control.metrics);
        let _guard = metrics.track_connection(&tunnel_name, "udp");

        let (fail_tx, mut fail_rx) = mpsc::channel::<()>(1);
        let read_tx_r = read_tx.clone();
        let fail_r = fail_tx.clone();
        let name_r = tunnel_name.clone();
        let metrics_r = Arc::clone(&metrics);
        let mut reader_task = Some(AbortOnDropHandle::new(tokio::spawn(async move {
            data_reader(reader, read_tx_r, fail_r, name_r, metrics_r).await;
        })));

        let reconnect = loop {
            tokio::select! {
                _ = notify.notified() => {
                    if let Some(h) = reader_task.take() {
                        abort_wait(h).await;
                    }
                    return;
                }
                _ = fail_rx.recv() => {
                    if let Some(h) = reader_task.take() {
                        abort_wait(h).await;
                    }
                    break true;
                }
                queued = send_rx.recv_many(&mut batch, WRITE_BATCH) => {
                    if queued == 0 {
                        if let Some(h) = reader_task.take() {
                            abort_wait(h).await;
                        }
                        return;
                    }
                    let nbytes: u64 = batch.iter().map(|p| p.content.len() as u64).sum();
                    tracing::trace!(
                        tunnel = %tunnel_name,
                        packets = queued,
                        len = nbytes,
                        "udp packets to data"
                    );
                    let written = frames.write_batch(&batch, codec).await;
                    batch.clear();
                    if let Err(e) = written {
                        tracing::warn!(tunnel = %tunnel_name, error = %e, "udp data write error");
                        if let Some(h) = reader_task.take() {
                            abort_wait(h).await;
                        }
                        break true;
                    }
                    metrics.record_traffic(&tunnel_name, nbytes, 0);
                }
            }
        };

        if reconnect {
            tracing::info!(tunnel = %tunnel_name, "udp data conn lost; reconnecting");
        }
    }
}

async fn data_reader<R: AsyncRead + Unpin + Send + 'static>(
    mut reader: R,
    read_tx: mpsc::Sender<UdpPacket>,
    fail_tx: mpsc::Sender<()>,
    tunnel_name: String,
    metrics: Arc<MemMetrics>,
) {
    let mut body = Vec::with_capacity(2 * 1024);
    loop {
        match timeout(
            SERVER_DATA_READ_DEADLINE,
            msg::read_udp_msg_into(&mut reader, &mut body),
        )
        .await
        {
            Ok(Ok((Message::Ping(_), _))) => {
                tracing::trace!(tunnel = %tunnel_name, "udp data ping");
            }
            Ok(Ok((Message::UdpPacket(pkt), _))) => {
                if !valid_packet(&pkt) {
                    continue;
                }
                let nbytes = pkt.content.len() as u64;
                tracing::trace!(
                    tunnel = %tunnel_name,
                    len = nbytes,
                    "udp packet from data"
                );
                metrics.record_traffic(&tunnel_name, 0, nbytes);
                let _ = read_tx.try_send(pkt);
            }
            Ok(Ok((other, _))) => {
                tracing::debug!(
                    tunnel = %tunnel_name,
                    ty = other.type_byte(),
                    "udp data unexpected message"
                );
            }
            Ok(Err(e)) => {
                tracing::warn!(tunnel = %tunnel_name, error = %e, "udp data read error");
                let _ = fail_tx.send(()).await;
                return;
            }
            Err(_) => {
                tracing::warn!(tunnel = %tunnel_name, "udp data read deadline exceeded");
                let _ = fail_tx.send(()).await;
                return;
            }
        }
    }
}
