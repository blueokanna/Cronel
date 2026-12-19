//! The broker pairs authenticated outbound sockets. A second, pinned mTLS
//! session between the peers protects the multiplexed streams from the broker.
use super::{HANDSHAKE, Identity, Peer, Role, STREAM_LIMIT};
use anyhow::{Context, Result, bail, ensure};
use cronel::core::{
    io::join,
    net::{enable_nodelay, tune_tcp_stream},
    transport::{self, DynStream, YamuxClient, boxed_stream},
};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinSet,
    time::timeout,
};

const PROTOCOL: &[u8] = b"cronel-relay/1";
const PAIR_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(PartialEq)]
pub(super) enum Mode {
    Off,
    Auto,
    Only,
}

impl Mode {
    pub fn parse(text: &str) -> Result<Self> {
        match text {
            "" | "off" => Ok(Self::Off),
            "auto" => Ok(Self::Auto),
            "only" => Ok(Self::Only),
            _ => bail!("relay must be off, auto or only"),
        }
    }
}

struct Waiting {
    slot: usize,
    role: u8,
    reply: oneshot::Sender<DynStream>,
}

type Queue = Mutex<Option<Waiting>>;

pub(super) async fn serve(
    listener: TcpListener,
    tls: &Identity,
    allowed: [[u8; 32]; 2],
) -> Result<()> {
    tls.validate()?;
    let acceptor = transport::new_server_tls_config(&tls.cert, &tls.key, &tls.ca)?;
    let queue = Arc::new(Queue::default());
    let mut clients = JoinSet::<Result<()>>::new();
    loop {
        tokio::select! {
            Some(result) = clients.join_next() => {
                if let Err(e) = result.unwrap_or_else(|e| Err(e.into())) {
                    tracing::debug!(error = %e, "relay session ended");
                }
            }
            accepted = listener.accept(), if clients.len() < 32 => {
                let (socket, _) = accepted?;
                tune_tcp_stream(&socket, Default::default());
                let queue = queue.clone();
                let acceptor = acceptor.clone();
                clients.spawn(async move {
                    let (socket, slot, role) = timeout(HANDSHAKE, async {
                        let (mut socket, peer) = transport::accept_tls_identified(boxed_stream(socket), acceptor).await?;
                        let slot = allowed.iter().position(|pin| Some(*pin) == peer).context("unregistered relay client")?;
                        let mut version = [0; PROTOCOL.len()];
                        socket.read_exact(&mut version).await?;
                        ensure!(version == PROTOCOL, "unknown relay protocol");
                        let role = socket.read_u8().await?;
                        ensure!(role <= 1, "invalid relay role");
                        Ok::<_, anyhow::Error>((socket, slot, role))
                    }).await??;
                    pair(socket, slot, role, &queue).await
                });
            }
        }
    }
}

async fn pair(mut socket: DynStream, slot: usize, role: u8, queue: &Queue) -> Result<()> {
    let (reply, receive) = oneshot::channel();
    {
        let mut waiting = queue.lock().unwrap_or_else(|e| e.into_inner());
        if waiting.as_ref().is_some_and(|w| !w.reply.is_closed()) {
            ensure!(
                waiting
                    .as_ref()
                    .is_some_and(|w| w.slot != slot && w.role != role),
                "incompatible relay pair"
            );
            let other = waiting.take().context("relay peer left")?;
            return other
                .reply
                .send(socket)
                .map_err(|_| anyhow::anyhow!("relay peer left"));
        }
        *waiting = Some(Waiting { slot, role, reply });
    }
    let mut other = tokio::select! {
        result = timeout(PAIR_TIMEOUT, receive) => result??,
        _ = socket.read_u8() => bail!("relay client sent early data or disconnected"),
    };
    timeout(HANDSHAKE, async {
        tokio::try_join!(socket.write_u8(1), other.write_u8(1))?;
        tokio::try_join!(socket.flush(), other.flush())?;
        Ok::<_, std::io::Error>(())
    })
    .await??;
    join(socket, other).await?;
    Ok(())
}

pub(super) async fn connect(cfg: &Peer, expected: [u8; 32]) -> Result<DynStream> {
    let identity = &cfg.tls;
    identity.validate()?;
    let client = transport::new_client_tls_config(&identity.cert, &identity.key, &identity.ca)?;
    let mut outer = timeout(HANDSHAKE, async {
        let socket = TcpStream::connect(cfg.rendezvous).await?;
        tune_tcp_stream(&socket, Default::default());
        let mut outer = transport::client_enable_tls(
            boxed_stream(socket),
            client.clone(),
            &cfg.rendezvous_name,
        )
        .await?;
        outer.write_all(PROTOCOL).await?;
        outer.write_u8(u8::from(cfg.role == Role::Consume)).await?;
        outer.flush().await?;
        Ok::<_, anyhow::Error>(outer)
    })
    .await??;
    ensure!(
        timeout(PAIR_TIMEOUT + HANDSHAKE, outer.read_u8()).await?? == 1,
        "relay refused pairing"
    );
    let (mut stream, actual) = match cfg.role {
        Role::Consume => transport::connect_tls_identified(outer, client, &cfg.peer_name).await?,
        Role::Publish => {
            let acceptor =
                transport::new_server_tls_config(&identity.cert, &identity.key, &identity.ca)?;
            transport::accept_tls_identified(outer, acceptor).await?
        }
    };
    ensure!(
        actual == Some(expected),
        "relayed peer certificate fingerprint mismatch"
    );
    // Neither side starts a local service connection until both pins pass.
    timeout(HANDSHAKE, async {
        stream.write_all(PROTOCOL).await?;
        stream.flush().await?;
        let mut version = [0; PROTOCOL.len()];
        stream.read_exact(&mut version).await?;
        ensure!(version == PROTOCOL, "unexpected peer protocol");
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(stream)
}

pub(super) async fn forward(
    stream: DynStream,
    listener: Option<&TcpListener>,
    local: SocketAddr,
) -> Result<()> {
    let mut streams = JoinSet::<Result<()>>::new();
    if let Some(listener) = listener {
        let session = Arc::new(YamuxClient::start(stream));
        loop {
            tokio::select! {
                _ = session.closed() => bail!("peer disconnected"),
                Some(result) = streams.join_next() => log_stream(result),
                accepted = listener.accept(), if streams.len() < STREAM_LIMIT => {
                    let (socket, _) = accepted?;
                    enable_nodelay(&socket);
                    let session = session.clone();
                    streams.spawn(async move {
                        let mut channel = timeout(HANDSHAKE, session.open_stream()).await??;
                        channel.write_u8(1).await?;
                        channel.flush().await?;
                        join(socket, channel).await?;
                        Ok(())
                    });
                }
            }
        }
    }
    transport::serve_yamux_session(stream, |mut channel| {
        while let Some(result) = streams.try_join_next() {
            log_stream(result);
        }
        if streams.len() >= STREAM_LIMIT {
            return;
        }
        streams.spawn(async move {
            ensure!(
                timeout(HANDSHAKE, channel.read_u8()).await?? == 1,
                "invalid peer stream type"
            );
            let socket = timeout(HANDSHAKE, TcpStream::connect(local)).await??;
            enable_nodelay(&socket);
            join(socket, channel).await?;
            Ok(())
        });
    })
    .await
}

fn log_stream(result: Result<Result<()>, tokio::task::JoinError>) {
    if let Err(error) = result.unwrap_or_else(|e| Err(e.into())) {
        tracing::debug!(%error, "relayed stream ended");
    }
}

#[cfg(test)]
#[path = "peer_relay_tests.rs"]
mod tests;
