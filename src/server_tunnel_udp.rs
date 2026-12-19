use crate::control::Control;
use crate::control::DataConn;
use crate::metrics::MemMetrics;
use anyhow::{Context, Result};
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
        let addr = super::format_local_addr(&bind_addr, remote_port.into());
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

        let data = DataConn {
            stream: maybe_limit(data.stream, limiter.clone()),
            ..data
        };
        tracing::info!(tunnel = %tunnel_name, "udp data conn established");
        let _guard = control.metrics.track_connection(&tunnel_name, "udp");
        tokio::select! {
            _ = notify.notified() => return,
            result = data_session(data, &tunnel_name, &mut send_rx, &read_tx, &control.metrics) => match result {
                Ok(()) => return,
                Err(e) => tracing::warn!(tunnel = %tunnel_name, error = %e, "udp data conn lost; reconnecting"),
            }
        }
    }
}

async fn data_session(
    data: DataConn,
    tunnel_name: &str,
    send_rx: &mut mpsc::Receiver<UdpPacket>,
    read_tx: &mpsc::Sender<UdpPacket>,
    metrics: &MemMetrics,
) -> Result<()> {
    let (reader, writer) = tokio::io::split(data.stream);
    let write = async {
        // A partial batch belongs to this stream and must never be replayed.
        let mut batch = Vec::new();
        let mut frames = FrameWriter::new(writer);
        while send_rx.recv_many(&mut batch, WRITE_BATCH).await != 0 {
            let nbytes: u64 = batch.iter().map(|p| p.content.len() as u64).sum();
            tracing::trace!(tunnel = %tunnel_name, packets = batch.len(), len = nbytes, "udp packets to data");
            frames
                .write_udp_batch(&batch, data.codec)
                .await
                .context("udp data write")?;
            batch.clear();
            metrics.record_traffic(tunnel_name, nbytes, 0);
        }
        Ok(())
    };
    tokio::select! {
        result = data_reader(reader, read_tx, tunnel_name, metrics) => result,
        result = write => result,
    }
}

async fn data_reader<R: AsyncRead + Unpin>(
    mut reader: R,
    read_tx: &mpsc::Sender<UdpPacket>,
    tunnel_name: &str,
    metrics: &MemMetrics,
) -> Result<()> {
    let mut body = Vec::with_capacity(2 * 1024);
    loop {
        let (message, _) = timeout(
            SERVER_DATA_READ_DEADLINE,
            msg::read_udp_msg_into(&mut reader, &mut body),
        )
        .await
        .context("udp data read deadline exceeded")??;
        match message {
            Message::Ping(_) => {
                tracing::trace!(tunnel = %tunnel_name, "udp data ping");
            }
            Message::UdpPacket(pkt) => {
                if !valid_packet(&pkt) {
                    continue;
                }
                let nbytes = pkt.content.len() as u64;
                tracing::trace!(
                    tunnel = %tunnel_name,
                    len = nbytes,
                    "udp packet from data"
                );
                metrics.record_traffic(tunnel_name, 0, nbytes);
                let _ = read_tx.try_send(pkt);
            }
            other => {
                tracing::debug!(
                    tunnel = %tunnel_name,
                    ty = other.type_byte(),
                    "udp data unexpected message"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cronel::core::transport::boxed_stream;
    use tokio::io::{AsyncReadExt, duplex};

    #[tokio::test(start_paused = true)]
    async fn read_deadline_interrupts_a_partial_batch_without_replaying_it() {
        let (stream, mut peer) = duplex(1);
        let data = DataConn {
            stream: boxed_stream(stream),
            codec: msg::Codec::Binary,
        };
        let (tx, mut rx) = mpsc::channel(2);
        let (replies, _rx) = mpsc::channel(1);
        let metrics = MemMetrics::new();
        let packet = |n| UdpPacket::new(vec![n], Some("127.0.0.1:9000".parse().unwrap()));
        tx.send(packet(1)).await.unwrap();
        let session = data_session(data, "test", &mut rx, &replies, &metrics);
        let visitor = async {
            peer.read_u8().await.unwrap();
            tx.send(packet(2)).await.unwrap();
        };
        let (failed, ()) = timeout(SERVER_DATA_READ_DEADLINE + Duration::from_secs(1), async {
            tokio::join!(session, visitor)
        })
        .await
        .expect("stalled write masked the read deadline");
        assert!(failed.unwrap_err().is::<tokio::time::error::Elapsed>());
        assert_eq!(metrics.server_snapshot().total_traffic_in, 0);
        assert_eq!(rx.try_recv().unwrap().content, [2]);
        assert!(rx.try_recv().is_err());
    }
}
