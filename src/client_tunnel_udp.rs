use crate::core::msg::{self, Codec, FrameWriter, Message, Ping};
use crate::core::transport::DynStream;
use crate::core::udp::{DATA_PING_INTERVAL, MAX_DATAGRAM, forwarder, queue_capacity, valid_packet};
use anyhow::{Context, Result};
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio_util::task::AbortOnDropHandle;

/// Drain at most this many queued datagrams per write.
const WRITE_BATCH: usize = 64;

pub async fn run_udp_session(
    data: DynStream,
    local_addr: SocketAddr,
    packet_size: usize,
    proxy_protocol_version: Option<String>,
    cancel_rx: oneshot::Receiver<()>,
    codec: Codec,
) -> Result<()> {
    let (reader, writer) = tokio::io::split(data);

    let (to_data_tx, to_data_rx) = mpsc::channel(queue_capacity(packet_size));
    let (from_data_tx, from_data_rx) = mpsc::channel(queue_capacity(MAX_DATAGRAM));

    let forward = tokio::spawn(forwarder(
        local_addr,
        from_data_rx,
        to_data_tx,
        packet_size,
        proxy_protocol_version,
    ));

    let forward = AbortOnDropHandle::new(forward);

    // Dropping a partial write is safe only when the entire session is discarded.
    tokio::select! {
        _ = cancel_rx => {
            tracing::info!(%local_addr, "udp session replaced");
            Ok(())
        }
        result = data_reader(reader, from_data_tx) => result,
        result = forward => Ok(result?),
        result = data_writer(writer, to_data_rx, codec) => result,
    }
}

async fn data_writer<W: AsyncWrite + Unpin>(
    writer: W,
    mut to_data_rx: mpsc::Receiver<msg::UdpPacket>,
    codec: Codec,
) -> Result<()> {
    let mut frames = FrameWriter::new(writer);
    let mut batch = Vec::new();
    let mut ping = tokio::time::interval_at(
        tokio::time::Instant::now() + DATA_PING_INTERVAL,
        DATA_PING_INTERVAL,
    );
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = ping.tick() => {
                frames.write(&Message::Ping(Ping::default()), codec).await.context("udp data ping")?;
            }
            queued = to_data_rx.recv_many(&mut batch, WRITE_BATCH) => {
                if queued == 0 {
                    return Ok(());
                }
                frames.write_udp_batch(&batch, codec).await.context("udp data write")?;
                batch.clear();
            }
        }
    }
}

async fn data_reader<R: AsyncRead + Unpin>(
    mut reader: R,
    from_data_tx: mpsc::Sender<msg::UdpPacket>,
) -> Result<()> {
    // One scratch buffer per connection: the decoded message owns its payload,
    // so the buffer is immediately reusable.
    let mut body = Vec::with_capacity(2 * 1024);
    loop {
        match msg::read_udp_msg_into(&mut reader, &mut body)
            .await
            .context("udp data read")?
            .0
        {
            Message::UdpPacket(pkt) => {
                tracing::trace!(len = pkt.content.len(), "udp packet from data");
                if valid_packet(&pkt) {
                    let _ = from_data_tx.try_send(pkt);
                }
            }
            Message::Ping(_) => {}
            other => tracing::debug!(ty = other.type_byte(), "udp data unexpected message"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::transport::boxed_stream;
    use tokio::io::{AsyncReadExt, duplex};

    #[tokio::test(start_paused = true)]
    async fn replacement_interrupts_a_blocked_ping() {
        let (data, mut peer) = duplex(1);
        let (cancel, replaced) = oneshot::channel();
        let session = tokio::spawn(run_udp_session(
            boxed_stream(data),
            "127.0.0.1:9000".parse().unwrap(),
            1500,
            None,
            replaced,
            Codec::Binary,
        ));
        peer.read_u8().await.unwrap();
        cancel.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), session)
            .await
            .expect("blocked ping prevented UDP session replacement")
            .unwrap()
            .unwrap();
    }
}
