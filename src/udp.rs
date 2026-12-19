use crate::core::msg::{UdpPacket, UdpSocketAddr};
use std::cell::RefCell;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::Instant;

pub const CHANNEL_CAP: usize = 1024;
const MAX_LOCAL_PEERS: usize = 1024;
pub const MAX_DATAGRAM: usize = u16::MAX as usize;
pub fn queue_capacity(packet_size: usize) -> usize {
    (2 * 1024 * 1024 / packet_size.clamp(512, MAX_DATAGRAM)).clamp(1, CHANNEL_CAP)
}
pub fn valid_packet(packet: &UdpPacket) -> bool {
    packet.content.len() <= MAX_DATAGRAM
        && packet
            .remote_addr
            .as_ref()
            .is_some_and(|a| a.ip.len() <= UdpSocketAddr::MAX_IP_TEXT_LEN)
        && packet
            .local_addr
            .as_ref()
            .is_none_or(|a| a.ip.len() <= UdpSocketAddr::MAX_IP_TEXT_LEN)
}
pub const CLIENT_IDLE: Duration = Duration::from_secs(30);
pub const DATA_PING_INTERVAL: Duration = Duration::from_secs(30);
pub const SERVER_DATA_READ_DEADLINE: Duration = Duration::from_secs(60);

// Read the whole datagram before enforcing the configured limit. Short reads
// truncate on Unix and can fail with WSAEMSGSIZE on Windows.
fn with_receive_buffer<T>(read: impl FnOnce(&mut [u8]) -> T) -> T {
    thread_local! { static RECEIVE: RefCell<Vec<u8>> = RefCell::new(vec![0; MAX_DATAGRAM]); }
    RECEIVE.with_borrow_mut(|buf| read(buf))
}

pub async fn forward_user_conn(
    udp: Arc<UdpSocket>,
    mut read_rx: mpsc::Receiver<UdpPacket>,
    send_tx: mpsc::Sender<UdpPacket>,
    buf_size: usize,
) {
    let udp_w = Arc::clone(&udp);
    let writer = async move {
        while let Some(pkt) = read_rx.recv().await {
            let Some(remote) = pkt.remote_addr.as_ref().and_then(|a| a.to_std()) else {
                continue;
            };
            if let Err(e) = udp_w.send_to(&pkt.content, remote).await {
                tracing::debug!(error = %e, "udp data→local datagram dropped");
            }
        }
    };

    let reader = async {
        while udp.readable().await.is_ok() {
            let received: std::io::Result<bool> = with_receive_buffer(|buf| {
                let (n, remote) = udp.try_recv_from(buf)?;
                if n > buf_size {
                    tracing::trace!(n, buf_size, "oversized UDP datagram dropped");
                    return Ok(true);
                }
                match send_tx.try_reserve() {
                    Ok(slot) => slot.send(UdpPacket::new(buf[..n].to_vec(), Some(remote))),
                    Err(mpsc::error::TrySendError::Closed(_)) => return Ok(false),
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        tracing::trace!("udp sendCh full; drop packet")
                    }
                }
                Ok(true)
            });
            match received {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::HostUnreachable
                            | std::io::ErrorKind::NetworkUnreachable
                    ) =>
                {
                    tracing::debug!(error = %e, "udp destination unreachable");
                }
                Err(e) => {
                    tracing::debug!(error = %e, "udp local→data read ended");
                    break;
                }
            }
        }
    };
    tokio::select! { _=writer=>{}, _=reader=>{} }
}

pub async fn forwarder(
    local_addr: SocketAddr,
    mut read_rx: mpsc::Receiver<UdpPacket>,
    send_tx: mpsc::Sender<UdpPacket>,
    buf_size: usize,
    proxy_protocol_version: Option<String>,
) {
    let map = Arc::new(Mutex::new(HashMap::<SocketAddr, LocalPeer>::new()));
    let pp_ver = proxy_protocol_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let mut readers = tokio::task::JoinSet::new();
    while let Some(pkt) = read_rx.recv().await {
        while readers.try_join_next().is_some() {}
        let Some(remote) = pkt.remote_addr.as_ref().and_then(|a| a.to_std()) else {
            continue;
        };

        let existing = {
            let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
            guard.get_mut(&remote).map(|peer| {
                peer.last_request = Instant::now();
                Arc::clone(&peer.socket)
            })
        };

        let (udp_conn, is_new) = match existing {
            Some(conn) => (conn, false),
            None => {
                if readers.len() >= MAX_LOCAL_PEERS {
                    continue;
                }
                let bind = if local_addr.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let sock = match UdpSocket::bind(bind).await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::debug!(error = %e, "udp bind ephemeral failed");
                        continue;
                    }
                };
                if let Err(e) = sock.connect(local_addr).await {
                    tracing::debug!(error = %e, %local_addr, "udp dial local failed");
                    continue;
                }
                (Arc::new(sock), true)
            }
        };

        let payload = if is_new {
            if let Some(ref ver) = pp_ver {
                match crate::core::net::build_proxy_protocol_header(remote, local_addr, ver) {
                    Ok(hdr) => {
                        let mut buf = Vec::with_capacity(hdr.len() + pkt.content.len());
                        buf.extend_from_slice(&hdr);
                        buf.extend_from_slice(&pkt.content);
                        buf
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "udp PROXY Protocol header build failed; send raw");
                        pkt.content
                    }
                }
            } else {
                pkt.content
            }
        } else {
            pkt.content
        };

        if let Err(e) = udp_conn.send(&payload).await {
            tracing::debug!(error = %e, "udp write to local failed");
            continue;
        }

        if is_new {
            let peer = LocalPeer {
                socket: Arc::clone(&udp_conn),
                last_request: Instant::now(),
            };
            map.lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(remote, peer);
            readers.spawn(read_replies(LocalReaderCtx {
                udp_conn,
                remote,
                map: Arc::clone(&map),
                send_tx: send_tx.clone(),
                buf_size,
            }));
        }
    }
}

struct LocalPeer {
    socket: Arc<UdpSocket>,
    last_request: Instant,
}

struct LocalReaderCtx {
    udp_conn: Arc<UdpSocket>,
    remote: SocketAddr,
    map: Arc<Mutex<HashMap<SocketAddr, LocalPeer>>>,
    send_tx: mpsc::Sender<UdpPacket>,
    buf_size: usize,
}

async fn read_replies(ctx: LocalReaderCtx) {
    let remote = UdpSocketAddr::from_std(ctx.remote);
    // Only consult the request timestamp when the previous deadline expires.
    let mut last_reply = Instant::now();
    let idle = tokio::time::sleep_until(last_reply + CLIENT_IDLE);
    tokio::pin!(idle);

    loop {
        tokio::select! {
            ready = ctx.udp_conn.readable() => {
                if ready.is_err() { break; }
                let received = with_receive_buffer(|buf| {
                    let n = ctx.udp_conn.try_recv(buf)?;
                    if n > ctx.buf_size {
                        tracing::trace!(n, limit = ctx.buf_size, "oversized UDP reply dropped");
                        return Ok(false);
                    }
                    if let Ok(slot) = ctx.send_tx.try_reserve() {
                        slot.send(UdpPacket {
                            content: buf[..n].to_vec(), local_addr: None, remote_addr: Some(remote.clone()),
                        });
                    }
                    Ok::<_, std::io::Error>(true)
                });
                match received {
                    Ok(_) if ctx.send_tx.is_closed() => break,
                    Ok(true) => last_reply = Instant::now(),
                    Ok(false) => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(_) => break,
                }
            }
            _ = &mut idle => {
                let mut map = ctx.map.lock().unwrap_or_else(|e| e.into_inner());
                let Some(peer) = map.get(&ctx.remote) else { return };
                let deadline = last_reply.max(peer.last_request) + CLIENT_IDLE;
                if deadline <= Instant::now() {
                    map.remove(&ctx.remote);
                    return;
                }
                idle.as_mut().reset(deadline);
            }
        }
    }
    ctx.map
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&ctx.remote);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    #[tokio::test]
    async fn one_way_requests_keep_the_mapping_until_both_directions_are_idle() {
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = "127.0.0.1:8001".parse().unwrap();
        let (requests, rx) = mpsc::channel(4);
        let (tx, mut replies) = mpsc::channel(4);
        let task = tokio::spawn(forwarder(backend.local_addr().unwrap(), rx, tx, 16, None));
        let mut source = None;
        for seq in 0..3 {
            requests
                .send(UdpPacket::new(vec![seq], Some(remote)))
                .await
                .unwrap();
            let mut buf = [0; 16];
            let (n, addr) = timeout(Duration::from_secs(2), backend.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], &[seq]);
            assert_eq!(*source.get_or_insert(addr), addr);
            tokio::time::pause();
            tokio::time::advance(CLIENT_IDLE * 2 / 3).await;
            tokio::task::yield_now().await;
            tokio::time::resume();
        }
        let source = source.unwrap();
        backend.send_to(&[1; 17], source).await.unwrap();
        backend.send_to(&[2; 16], source).await.unwrap();
        let reply = timeout(Duration::from_secs(2), replies.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.content, [2; 16]);
        assert_eq!(reply.remote_addr.unwrap().to_std(), Some(remote));
        tokio::time::pause();
        tokio::time::advance(CLIENT_IDLE + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        tokio::time::resume();
        let _released = UdpSocket::bind(source)
            .await
            .expect("idle mapping retained its port");
        drop(requests);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn oversized_datagram_is_dropped_without_truncating_or_closing_the_tunnel() {
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let target = udp.local_addr().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (input, rx) = mpsc::channel(4);
        let (tx, mut output) = mpsc::channel(4);
        let task = tokio::spawn(forward_user_conn(udp, rx, tx, 512));
        peer.send_to(&[1; 513], target).await.unwrap();
        peer.send_to(&[2; 512], target).await.unwrap();
        peer.send_to(&[], target).await.unwrap();
        for expected in [&[2; 512][..], &[]] {
            let packet = timeout(Duration::from_secs(2), output.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(packet.content == expected);
        }
        let visitor = peer.local_addr().unwrap();
        input
            .send(UdpPacket::new(vec![1; MAX_DATAGRAM], Some(visitor)))
            .await
            .unwrap();
        input
            .send(UdpPacket::new(vec![3], Some(visitor)))
            .await
            .unwrap();
        let mut buf = [0; 8];
        let (n, from) = timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, target);
        assert_eq!(&buf[..n], &[3]);
        drop(input);
        task.await.unwrap();
    }
}
