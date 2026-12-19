use super::{ActiveSession, Control, LoginRejected};
use crate::core::auth::{unix_now_secs, verify_auth_digest};
use crate::core::config::{ClientConfig, parse_config_toml};
use crate::core::msg::{self, Codec, LoginResp, Message, ReqDataConn};
use crate::core::net::HANDSHAKE_TIMEOUT;
use crate::core::transport::{self, DynStream, Protocol, boxed_stream};
use crate::proto::base64::encode_pem;
use anyhow::{Result, anyhow, bail};
use std::path::Path;
use std::sync::Arc;
use tempfile::NamedTempFile;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{RwLock, mpsc};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

struct Identity {
    cert: NamedTempFile,
    key: NamedTempFile,
}

impl Identity {
    fn new(name: &str) -> Result<Self> {
        let id = rcgen::generate_simple_self_signed(vec![name.to_owned()])?;
        let cert = NamedTempFile::new_in(".")?;
        let key = NamedTempFile::new_in(".")?;
        std::fs::write(cert.path(), encode_pem("CERTIFICATE", id.cert.der()))?;
        std::fs::write(
            key.path(),
            encode_pem("PRIVATE KEY", &id.signing_key.serialize_der()),
        )?;
        Ok(Self { cert, key })
    }

    fn cert(&self) -> &str {
        self.cert.path().to_str().unwrap()
    }

    fn key(&self) -> &str {
        self.key.path().to_str().unwrap()
    }

    async fn accept(&self, stream: DynStream) -> Result<DynStream> {
        let tls = transport::new_server_tls_config(self.cert(), self.key(), "")?;
        transport::check_and_enable_tls(stream, tls, true).await
    }
}

fn profile(listener: &TcpListener, origin: &Identity, settings: &str) -> Result<ClientConfig> {
    let mut cfg: ClientConfig = parse_config_toml(
        &format!(
            "server='{}'\nuser='test'\nagentId='agent'\nauth.token='secret'\n[transport]\n{settings}",
            listener.local_addr()?
        ),
        Path::new("agent.toml"),
    )?;
    cfg.transport.tls.server_name = "origin.test".into();
    cfg.transport.tls.trusted_ca_file = origin.cert().into();
    cfg.complete();
    cfg.validate()?;
    Ok(cfg)
}

async fn connect(cfg: ClientConfig, connected: impl FnOnce(Protocol)) -> Result<ActiveSession> {
    Control::open_session(
        Arc::new(RwLock::new(cfg)),
        "previous".into(),
        0,
        CancellationToken::new(),
        connected,
        Arc::new(|_, _| {}),
        Arc::new(|_| {}),
    )
    .await
}

async fn login(stream: &mut DynStream, error: &str) -> Result<()> {
    let (Message::Login(login), Codec::Json) = msg::read_msg(stream).await? else {
        bail!("expected Login");
    };
    assert_eq!(login.user, "test");
    assert_eq!(login.agent_id, "agent");
    assert_eq!(login.session_id, "previous");
    verify_auth_digest(
        "secret",
        &login.auth_digest,
        login.timestamp,
        unix_now_secs(),
    )?;
    let reply = Message::LoginResp(LoginResp {
        session_id: "session".into(),
        error: error.into(),
        codec: Codec::Binary.as_str().into(),
        ..Default::default()
    });
    msg::write_msg(stream, &reply, Codec::Json).await?;
    Ok(())
}

#[tokio::test]
async fn silent_quic_uses_authenticated_tls_and_reuses_yamux_for_data() -> Result<()> {
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let udp = UdpSocket::bind(tcp.local_addr()?).await?;
    let origin = Identity::new("origin.test")?;
    let cfg = profile(&tcp, &origin, "protocol='quic'\nfallbackProtocol='tcp'")?;
    let server = async {
        udp.recv_from(&mut [0; 2048]).await?;
        let stream = origin.accept(boxed_stream(tcp.accept().await?.0)).await?;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mux = transport::serve_yamux_session(stream, |stream| tx.send(stream).unwrap());
        let exchange = async {
            let mut control = rx
                .recv()
                .await
                .ok_or_else(|| anyhow!("no control stream"))?;
            login(&mut control, "").await?;
            msg::write_msg(
                &mut control,
                &Message::ReqDataConn(ReqDataConn {}),
                Codec::Binary,
            )
            .await?;
            let mut data = rx.recv().await.ok_or_else(|| anyhow!("no data stream"))?;
            let (Message::NewDataConn(data), Codec::Binary) = msg::read_msg(&mut data).await?
            else {
                bail!("expected binary NewDataConn");
            };
            assert_eq!(data.session_id, "session");
            verify_auth_digest("secret", &data.auth_digest, data.timestamp, unix_now_secs())?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            result = mux => bail!("yamux ended before data authentication: {result:?}"),
            result = exchange => result,
        }
    };
    let client = connect(cfg, |p| assert_eq!(p, Protocol::Tcp));
    let (session, ()) = timeout(HANDSHAKE_TIMEOUT, async {
        tokio::try_join!(client, server)
    })
    .await??;
    session.control.request_disconnect();
    session.done.await??;
    Ok(())
}

#[tokio::test]
async fn silent_kcp_uses_wss_with_separate_edge_and_origin_tls() -> Result<()> {
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let udp = UdpSocket::bind(tcp.local_addr()?).await?;
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let edge = Identity::new("127.0.0.1")?;
    let origin = Identity::new("origin.test")?;
    let mut cfg = profile(
        &tcp,
        &origin,
        "protocol='kcp'\nfallbackProtocol='wss'\ntcpMux=false\nwsPath='/control'",
    )?;
    cfg.transport.ws_trusted_ca_file = edge.cert().into();
    let relay = async {
        udp.recv_from(&mut [0; 2048]).await?;
        let mut secure = edge.accept(boxed_stream(tcp.accept().await?.0)).await?;
        let mut socket = TcpStream::connect(upstream.local_addr()?).await?;
        tokio::io::copy_bidirectional(&mut secure, &mut socket).await?;
        Ok::<_, anyhow::Error>(())
    };
    let server = async {
        let stream =
            transport::accept_websocket_on_path(upstream.accept().await?.0, "/control").await?;
        let mut stream = origin.accept(stream).await?;
        login(&mut stream, "").await?;
        Ok::<_, anyhow::Error>(stream)
    };
    let client = connect(cfg, |p| assert_eq!(p, Protocol::Wss));
    let (session, _stream) = timeout(HANDSHAKE_TIMEOUT, async {
        tokio::select! {
            result = relay => bail!("WSS relay ended before login: {result:?}"),
            result = async { tokio::try_join!(client, server) } => result,
        }
    })
    .await??;
    session.control.request_disconnect();
    session.done.await??;
    Ok(())
}

#[tokio::test]
async fn quic_timeout_without_opt_in_never_dials_tcp() -> Result<()> {
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let _udp = UdpSocket::bind(tcp.local_addr()?).await?;
    let origin = Identity::new("origin.test")?;
    let cfg = profile(&tcp, &origin, "protocol='quic'\nquic.maxIdleTimeout=1")?;
    let result = tokio::select! {
        biased;
        _ = tcp.accept() => bail!("unexpected TCP connection without opt-in"),
        result = connect(cfg, |_| panic!("unexpected login success")) => result,
    };
    let err = result.err().ok_or_else(|| anyhow!("unexpected session"))?;
    assert!(
        matches!(err.downcast_ref(), Some(quinn::ConnectionError::TimedOut)),
        "{err:#}"
    );
    Ok(())
}

#[tokio::test]
async fn quic_timeout_then_untrusted_tls_never_sends_login() -> Result<()> {
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let _udp = UdpSocket::bind(tcp.local_addr()?).await?;
    let trusted = Identity::new("origin.test")?;
    let untrusted = Identity::new("origin.test")?;
    let cfg = profile(
        &tcp,
        &trusted,
        "protocol='quic'\nfallbackProtocol='tcp'\nquic.maxIdleTimeout=1",
    )?;
    let client = connect(cfg, |_| panic!("unexpected login success"));
    let server = async {
        let (socket, _) = tcp.accept().await?;
        if let Ok(mut stream) = untrusted.accept(boxed_stream(socket)).await {
            assert!(
                msg::read_msg(&mut stream).await.is_err(),
                "sent a frame to an untrusted server"
            );
        }
        Ok::<_, anyhow::Error>(())
    };
    let (client, server) =
        timeout(HANDSHAKE_TIMEOUT, async { tokio::join!(client, server) }).await?;
    server?;
    let err = client.err().ok_or_else(|| anyhow!("unexpected session"))?;
    assert!(
        format!("{err:#}")
            .to_ascii_lowercase()
            .contains("certificate"),
        "{err:#}"
    );
    Ok(())
}

#[tokio::test]
async fn quic_certificate_failure_and_login_rejection_never_dial_tcp() -> Result<()> {
    for name in ["wrong.test", "origin.test"] {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let origin = Identity::new(name)?;
        let cfg = profile(&tcp, &origin, "protocol='quic'\nfallbackProtocol='tcp'")?;
        let quic = &cfg.transport.quic;
        let endpoint = transport::build_server_endpoint(
            tcp.local_addr()?,
            quic.keepalive(),
            quic.idle_timeout(),
            quic.max_incoming_streams,
            origin.cert(),
            origin.key(),
            "",
        )?;
        let server = async {
            let conn = endpoint.accept().await.unwrap().await?;
            let (send, recv) = conn.accept_bi().await?;
            let mut stream = transport::quic_bi(send, recv);
            login(&mut stream, "denied").await?;
            Ok::<_, anyhow::Error>((conn, stream))
        };
        let client = connect(cfg, |_| panic!("unexpected login success"));
        let (client, server) = tokio::select! {
            biased;
            _ = tcp.accept() => bail!("tried TCP after a QUIC security error"),
            result = timeout(HANDSHAKE_TIMEOUT, async { tokio::join!(client, server) }) => result?,
        };
        let err = client
            .err()
            .ok_or_else(|| anyhow!("login unexpectedly accepted"))?;
        if name == "wrong.test" {
            assert!(server.is_err());
            assert!(
                matches!(
                    err.downcast_ref(),
                    Some(quinn::ConnectionError::TransportError(_))
                ),
                "{err:#}"
            );
        } else {
            server?;
            assert_eq!(
                err.downcast_ref::<LoginRejected>().unwrap().reason,
                "denied"
            );
        }
    }
    Ok(())
}
