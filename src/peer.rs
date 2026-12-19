//! Connect two certificate-pinned endpoints over QUIC or an authenticated relay.
#[path = "peer_dual.rs"]
mod dual;
#[path = "peer_relay.rs"]
mod relay;
#[path = "peer_rendezvous.rs"]
mod rendezvous;
#[cfg(test)]
#[path = "peer_test_support.rs"]
mod test_support;

use anyhow::{Context, Result, ensure};
use courierust::courierust_crypto::sha256::sha256;
use cronel::core::{
    config::{LogConfig, load_profile},
    io::join,
    logging,
    net::enable_nodelay,
    transport,
};
use nextjson::NsonDeserialize;
use quinn::{Connection, Endpoint, EndpointConfig};
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{sleep, timeout},
};

const HANDSHAKE: Duration = Duration::from_secs(10);
const STREAM_LIMIT: usize = 128;

#[derive(NsonDeserialize)]
#[njson(deny_unknown_fields)]
struct Identity {
    cert: String,
    key: String,
    ca: String,
}

impl Identity {
    fn validate(&self) -> Result<()> {
        ensure!(
            [&self.cert, &self.key, &self.ca]
                .iter()
                .all(|p| !p.trim().is_empty()),
            "cert, key and ca are required"
        );
        Ok(())
    }

    fn endpoint(
        &self,
        bind: SocketAddr,
        accept: bool,
        v6_only: bool,
    ) -> Result<(Endpoint, std::net::UdpSocket)> {
        self.validate()?;
        let mut limits = quinn::TransportConfig::default();
        limits.keep_alive_interval(Some(Duration::from_secs(5)));
        limits.max_idle_timeout(Some(Duration::from_secs(25).try_into()?));
        limits.max_concurrent_bidi_streams((STREAM_LIMIT as u32).into());
        limits.max_concurrent_uni_streams(0u32.into());
        limits.datagram_receive_buffer_size(None);
        limits.datagram_send_buffer_size(0);
        let limits = Arc::new(limits);
        let server = if accept {
            let mut config = quinn::ServerConfig::with_crypto(Arc::new(
                transport::server_crypto_from_tls_files(&self.cert, &self.key, &self.ca)?,
            ));
            config.transport_config(limits.clone());
            Some(config)
        } else {
            None
        };
        let mut client = quinn::ClientConfig::new(Arc::new(
            transport::client_crypto_from_tls_files(&self.cert, &self.key, &self.ca)?,
        ));
        client.transport_config(limits);
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(bind),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        if v6_only {
            socket.set_only_v6(true)?;
        }
        socket.set_nonblocking(true)?;
        socket.bind(&bind.into())?;
        let socket: std::net::UdpSocket = socket.into();
        let probe = socket.try_clone()?;
        let mut endpoint = Endpoint::new(
            EndpointConfig::default(),
            server,
            socket,
            quinn::default_runtime().context("QUIC runtime")?,
        )?;
        endpoint.set_default_client_config(client);
        Ok((endpoint, probe))
    }
}

fn pin(value: &str) -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    ensure!(
        cronel::proto::hex::decode_into(value.as_bytes(), &mut bytes).is_some(),
        "expected a 64-digit certificate SHA-256 fingerprint"
    );
    Ok(bytes)
}

fn identity(conn: &Connection) -> Result<[u8; 32]> {
    let chain = conn
        .peer_identity()
        .and_then(|p| {
            p.downcast::<Vec<quinn::rustls::pki_types::CertificateDer<'static>>>()
                .ok()
        })
        .context("peer certificate unavailable")?;
    Ok(sha256(
        chain
            .first()
            .context("empty peer certificate chain")?
            .as_ref(),
    ))
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Role {
    Publish,
    Consume,
}

impl<'de> NsonDeserialize<'de> for Role {
    fn nextdecode_into<D: nextjson::FormatDecoder<'de>>(
        decoder: &mut D,
        out: &mut nextjson::DecodeSlot<Self>,
    ) -> Result<(), D::Error> {
        use nextjson::FormatError;
        out.write(match String::nextdecode(decoder)?.as_str() {
            "publish" => Self::Publish,
            "consume" => Self::Consume,
            _ => return Err(D::Error::custom("expected peer role publish or consume")),
        });
        Ok(())
    }
}

#[derive(NsonDeserialize)]
#[njson(deny_unknown_fields)]
struct Peer {
    role: Role,
    #[njson(default)]
    relay: String,
    bind: SocketAddr,
    rendezvous: SocketAddr,
    #[njson(default)]
    bind_v4: Option<SocketAddr>,
    #[njson(default)]
    rendezvous_v4: Option<SocketAddr>,
    rendezvous_name: String,
    peer_name: String,
    peer_sha256: String,
    local: SocketAddr,
    tls: Identity,
}

pub async fn run(path: &str, broker: bool) -> Result<()> {
    let path = Path::new(path);
    let _guard = logging::init(&LogConfig::default())?;
    if broker {
        return rendezvous::serve(load_profile(path)?).await;
    }
    let cfg: Peer = load_profile(path)?;
    ensure!(
        cfg.local.ip().is_loopback() && cfg.local.port() != 0,
        "local must be a loopback TCP address with a nonzero port"
    );
    let expected = pin(&cfg.peer_sha256)?;
    let publisher = cfg.role == Role::Publish;
    let mode = relay::Mode::parse(&cfg.relay)?;
    cfg.tls.validate()?;
    ensure!(
        cfg.rendezvous.port() != 0 && !cfg.rendezvous.ip().is_unspecified(),
        "rendezvous must be a reachable IP and port"
    );
    let secondary = dual::Ipv4Path::from_profile(&cfg, &mode)?;
    let direct = if mode == relay::Mode::Only {
        None
    } else {
        match cfg.tls.endpoint(cfg.bind, publisher, secondary.is_some()) {
            Ok(endpoint) => Some(endpoint),
            Err(error) if mode == relay::Mode::Auto && error.is::<std::io::Error>() => {
                tracing::warn!(%error, "UDP endpoint unavailable, using TCP relay");
                None
            }
            Err(error) => return Err(error),
        }
    };
    let listener = if publisher {
        None
    } else {
        Some(
            TcpListener::bind(cfg.local)
                .await
                .context("bind peer TCP listener")?,
        )
    };
    let mut delay = Duration::from_secs(1);
    loop {
        let mut connected = false;
        if let Some((endpoint, probe)) = &direct {
            match connect(&cfg, endpoint, probe, cfg.rendezvous, &expected).await {
                Ok(link) => {
                    connected = true;
                    tracing::info!(peer = %link.remote_address(), local = %cfg.local, "direct peer link ready");
                    if let Err(error) =
                        forward(link, listener.as_ref(), &cfg, &expected, secondary).await
                    {
                        tracing::warn!(%error, "peer link closed");
                    }
                }
                Err(error)
                    if error.is::<PeerPinMismatch>()
                        || matches!(
                            error.downcast_ref::<quinn::ConnectionError>(),
                            Some(quinn::ConnectionError::TransportError(_))
                        ) =>
                {
                    return Err(error);
                }
                Err(error) => tracing::warn!(%error, "direct peer connection failed"),
            }
        }
        if !connected && mode != relay::Mode::Off {
            match relay::connect(&cfg, expected).await {
                Ok(stream) => {
                    connected = true;
                    tracing::info!(relay = %cfg.rendezvous, local = %cfg.local, "authenticated peer relay ready");
                    if let Err(error) = relay::forward(stream, listener.as_ref(), cfg.local).await {
                        tracing::warn!(%error, "peer relay disconnected");
                    }
                }
                Err(error) => tracing::warn!(%error, "peer relay connection failed"),
            }
        }
        if connected {
            delay = Duration::from_secs(1);
        }
        sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(15));
    }
}

fn canonical_address(addr: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = addr
        && let Some(ip) = v6.ip().to_ipv4_mapped()
    {
        return (ip, v6.port()).into();
    }
    addr
}

#[derive(Debug, thiserror::Error)]
#[error("peer certificate fingerprint mismatch")]
struct PeerPinMismatch;

async fn connect(
    cfg: &Peer,
    endpoint: &Endpoint,
    probe: &std::net::UdpSocket,
    broker: SocketAddr,
    expected: &[u8; 32],
) -> Result<Connection> {
    let remote = rendezvous::discover(endpoint, broker, &cfg.rendezvous_name).await?;
    ensure!(
        canonical_address(broker).is_ipv4() == remote.is_ipv4(),
        "rendezvous returned the wrong address family"
    );
    ensure!(
        remote.port() != 0 && !remote.ip().is_unspecified() && !remote.ip().is_multicast(),
        "invalid peer address"
    );
    let link = if cfg.role == Role::Consume {
        timeout(HANDSHAKE, endpoint.connect(remote, &cfg.peer_name)?).await??
    } else {
        // Quinn owns all reads. Probes leave through the same UDP socket.
        let destination = match remote {
            SocketAddr::V4(addr) if probe.local_addr()?.is_ipv6() => {
                SocketAddr::new(addr.ip().to_ipv6_mapped().into(), addr.port())
            }
            _ => remote,
        };
        timeout(HANDSHAKE, async {
            let mut interval = tokio::time::interval(Duration::from_millis(200));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        if let Err(err) = probe.send_to(b"\0", destination)
                            && err.kind() != std::io::ErrorKind::WouldBlock {
                            return Err(err.into());
                        }
                    }
                    incoming = endpoint.accept() => {
                        let incoming = incoming.context("endpoint closed")?;
                        if canonical_address(incoming.remote_address()) == remote {
                            break Ok::<_, anyhow::Error>(incoming.await?);
                        }
                        incoming.ignore();
                    }
                }
            }
        })
        .await??
    };
    if &identity(&link)? != expected {
        link.close(1u32.into(), b"unauthorized");
        return Err(PeerPinMismatch.into());
    }
    Ok(link)
}

async fn forward(
    link: Connection,
    listener: Option<&TcpListener>,
    cfg: &Peer,
    expected: &[u8; 32],
    secondary: Option<dual::Ipv4Path>,
) -> Result<()> {
    let upgrade = secondary.map(|path| {
        let link = link.clone();
        async move { path.connect(cfg, &link, expected).await }
    });
    forward_paths(link, listener, cfg.local, upgrade).await
}

async fn forward_paths(
    link: Connection,
    listener: Option<&TcpListener>,
    local: SocketAddr,
    upgrade: Option<impl Future<Output = Result<Connection>>>,
) -> Result<()> {
    let mut upgrading = upgrade.is_some();
    let upgrade = async {
        match upgrade {
            Some(future) => future.await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(upgrade);
    let mut primary = Some(link);
    let mut ipv4: Option<Connection> = None;
    let mut streams = JoinSet::<Result<()>>::new();
    while primary.is_some() || ipv4.is_some() {
        let available = streams.len() < STREAM_LIMIT;
        tokio::select! {
            result = &mut upgrade, if upgrading && primary.is_some() => {
                upgrading = false;
                match result {
                    Ok(link) => {
                        tracing::info!(peer = %link.remote_address(), "IPv4 peer link ready");
                        ipv4 = Some(link);
                    }
                    Err(error) => tracing::warn!(%error, "IPv4 upgrade failed; keeping IPv6 peer link"),
                }
            }
            reason = async { primary.as_ref().unwrap().closed().await }, if primary.is_some() => {
                tracing::info!(%reason, "primary peer link closed");
                primary = None;
            }
            reason = async { ipv4.as_ref().unwrap().closed().await }, if ipv4.is_some() => {
                tracing::info!(%reason, "IPv4 peer link closed");
                ipv4 = None;
            }
            Some(result) = streams.join_next(), if !streams.is_empty() => {
                match result {
                    Ok(Ok(())) => (),
                    Ok(Err(e)) => tracing::debug!(%e, "peer stream closed"),
                    Err(e) => tracing::warn!(%e, "peer stream task failed"),
                }
            }
            socket = async { listener.unwrap().accept().await }, if listener.is_some() && available => {
                let (socket, _) = socket?;
                enable_nodelay(&socket);
                let preferred_v4 = ipv4.clone().filter(|link| link.close_reason().is_none());
                let primary = primary.clone();
                streams.spawn(async move {
                    let (mut send, recv) = match preferred_v4 {
                        Some(link) => match link.open_bi().await {
                            Err(_) if primary.is_some() => primary.unwrap().open_bi().await?,
                            result => result?,
                        },
                        None => primary.context("peer link closed")?.open_bi().await?,
                    };
                    // Signal even for server-first protocols such as SSH.
                    send.write_all(&[1]).await?;
                    join(socket, transport::QuicBiStream::new(send, recv)).await?;
                    Ok(())
                });
            }
            stream = accept_bi(&primary, &ipv4), if listener.is_none() && available => {
                if let Ok((send, mut recv)) = stream {
                    streams.spawn(async move {
                        let mut marker = [0];
                        timeout(HANDSHAKE, recv.read_exact(&mut marker)).await??;
                        ensure!(marker == [1], "unknown peer stream type");
                        let socket = timeout(HANDSHAKE, TcpStream::connect(local)).await??;
                        enable_nodelay(&socket);
                        join(socket, transport::QuicBiStream::new(send, recv)).await?;
                        Ok(())
                    });
                }
            }
        }
    }
    Ok(())
}

async fn accept_bi(
    primary: &Option<Connection>,
    ipv4: &Option<Connection>,
) -> std::result::Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError> {
    tokio::select! {
        stream = async { primary.as_ref().unwrap().accept_bi().await }, if primary.is_some() => stream,
        stream = async { ipv4.as_ref().unwrap().accept_bi().await }, if ipv4.is_some() => stream,
    }
}
