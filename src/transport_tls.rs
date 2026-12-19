use super::stream::{DynStream, boxed_stream};
use super::tls_stream;
use anyhow::{Context, Result, ensure};
use courierust::courierust_tls::{
    ClientAuth, ClientConfig, Identity, RootStore, ServerConfig, TlsAcceptor, TlsConnector,
    TlsVersion, x509,
};
use std::sync::Arc;
use tokio::io::AsyncReadExt;

pub const ALPN_CRONEL: &[u8] = b"cronel";
const TLS_HANDSHAKE_TYPE: u8 = 0x16;

pub(super) fn load_identity(cert_file: &str, key_file: &str) -> Result<Identity> {
    Identity::from_pem_file(cert_file, key_file)
        .map_err(|e| anyhow::anyhow!("invalid certificate or key: {e}"))
}

pub(crate) fn roots(path: &str) -> Result<RootStore> {
    if path.trim().is_empty() {
        return crate::system_roots();
    }
    let mut roots = RootStore::new();
    roots
        .add_pem_file(path)
        .map_err(|e| anyhow::anyhow!("read trusted CA bundle {path}: {e}"))?;
    ensure!(!roots.is_empty(), "empty CA bundle {path}");
    for root in roots.roots() {
        x509::parse_certificate(&root.der)
            .map_err(|e| anyhow::anyhow!("invalid CA certificate: {e}"))?;
    }
    Ok(roots)
}

pub fn server_acceptor(
    cert_file: &str,
    key_file: &str,
    ca_path: &str,
    common_name: &str,
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<TlsAcceptor>> {
    ensure!(
        cert_file.trim().is_empty() == key_file.trim().is_empty(),
        "certFile and keyFile must be configured together"
    );
    let identity = if cert_file.trim().is_empty() {
        let generated = super::generate_self_signed_cert(common_name)?;
        Identity::from_der(
            generated.certs.iter().map(|c| c.to_vec()).collect(),
            generated.key.secret_pkcs8_der().to_vec(),
        )
        .map_err(|e| anyhow::anyhow!("generate ephemeral TLS identity: {e}"))?
    } else {
        load_identity(cert_file, key_file)?
    };
    let mut config = ServerConfig {
        identity,
        alpn,
        ..Default::default()
    };
    if !ca_path.trim().is_empty() {
        config.client_auth = Some(ClientAuth::required(roots(ca_path)?));
        config.min_version = TlsVersion::Tls13;
        // Courierust reserves the all-zero value for disabling session tickets.
        config.session_ticket_key = Some([0; 32]);
    }
    Ok(Arc::new(TlsAcceptor::new(config)))
}

pub fn new_server_tls_config(
    cert_file: &str,
    key_file: &str,
    ca_path: &str,
) -> Result<Arc<TlsAcceptor>> {
    server_acceptor(cert_file, key_file, ca_path, "cronel-server", Vec::new())
}

pub fn new_client_tls_config(
    cert_file: &str,
    key_file: &str,
    ca_path: &str,
) -> Result<Arc<ClientConfig>> {
    ensure!(
        cert_file.trim().is_empty() == key_file.trim().is_empty(),
        "certFile and keyFile must be configured together"
    );
    let identity = if cert_file.trim().is_empty() {
        None
    } else {
        Some(load_identity(cert_file, key_file)?)
    };
    Ok(Arc::new(ClientConfig {
        identity,
        roots: roots(ca_path)?,
        ..Default::default()
    }))
}

pub async fn connect_tls_identified(
    stream: DynStream,
    config: Arc<ClientConfig>,
    name: &str,
) -> Result<(DynStream, Option<[u8; 32]>)> {
    ensure!(
        crate::core::tls::valid_server_name(name),
        "invalid TLS server name"
    );
    let name = name.to_owned();
    tls_stream::handshake(stream, move |r, w| {
        let mut cfg = (*config).clone();
        cfg.now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs()
            .try_into()?;
        TlsConnector::new(cfg)
            .connect(&name, r, w)
            .map_err(|e| anyhow::anyhow!("client TLS handshake: {e}"))
    })
    .await
}

pub async fn client_enable_tls(
    stream: DynStream,
    config: Arc<ClientConfig>,
    name: &str,
) -> Result<DynStream> {
    Ok(connect_tls_identified(stream, config, name).await?.0)
}

pub async fn accept_tls_identified(
    stream: DynStream,
    acceptor: Arc<TlsAcceptor>,
) -> Result<(DynStream, Option<[u8; 32]>)> {
    tls_stream::handshake(stream, move |r, w| {
        acceptor
            .accept(r, w)
            .map_err(|e| anyhow::anyhow!("server TLS handshake: {e}"))
    })
    .await
}

pub async fn accept_tls(stream: DynStream, acceptor: Arc<TlsAcceptor>) -> Result<DynStream> {
    Ok(accept_tls_identified(stream, acceptor).await?.0)
}

pub async fn check_and_enable_tls(
    mut stream: DynStream,
    acceptor: Arc<TlsAcceptor>,
    force: bool,
) -> Result<DynStream> {
    let first = stream.read_u8().await.context("peek TLS first byte")?;
    let stream = boxed_stream(crate::core::tls::PrefixedStream::new(vec![first], stream));
    if first == TLS_HANDSHAKE_TYPE {
        accept_tls(stream, acceptor).await
    } else {
        ensure!(!force, "transport.tls.force=true requires a TLS handshake");
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::transport::WsByteStream;
    use tokio::io::{AsyncWriteExt, duplex, split};

    type Pair = (DynStream, DynStream);

    fn small_pipe() -> Pair {
        let (a, b) = duplex(257);
        (boxed_stream(a), boxed_stream(b))
    }

    fn websocket_pair((a, b): Pair) -> Pair {
        (
            WsByteStream::client(a).boxed(),
            WsByteStream::server(b).boxed(),
        )
    }

    async fn tls_pair((a, b): Pair) -> Result<Pair> {
        let server = new_server_tls_config("", "", "")?;
        let mut roots = RootStore::new();
        roots.add_der(server.config().identity.cert_chain()[0].clone());
        let client = Arc::new(ClientConfig {
            roots,
            ..Default::default()
        });
        tokio::try_join!(
            client_enable_tls(a, client, "cronel-server"),
            accept_tls(b, server)
        )
    }

    async fn exchange_greeting((client, mut server): Pair) -> Result<()> {
        let (mut reader, mut writer) = split(client);
        server.write_all(b"hi").await?;
        server.flush().await?;
        let (started, waiting) = tokio::sync::oneshot::channel();
        let sender = tokio::spawn(async move {
            writer.write_all(&[42; 4096]).await?;
            let _ = started.send(());
            writer.flush().await
        });
        waiting.await?;
        let mut greeting = [0; 2];
        reader.read_exact(&mut greeting).await?;
        assert_eq!(&greeting, b"hi");
        let mut bytes = [0; 4096];
        server.read_exact(&mut bytes).await?;
        assert_eq!(bytes, [42; 4096]);
        sender.await??;
        Ok(())
    }

    #[tokio::test]
    async fn reading_a_greeting_does_not_stall_a_separate_writer() -> Result<()> {
        let wss = websocket_pair(tls_pair(small_pipe()).await?);
        for (name, pair) in [
            ("TLS", tls_pair(small_pipe()).await?),
            ("WebSocket", websocket_pair(small_pipe())),
            ("TLS over WSS", tls_pair(wss).await?),
        ] {
            tokio::time::timeout(std::time::Duration::from_secs(2), exchange_greeting(pair))
                .await
                .with_context(|| format!("{name} writer stalled"))??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_tls_writes_make_progress_on_a_small_duplex_stream() -> Result<()> {
        tokio::time::timeout(crate::core::net::HANDSHAKE_TIMEOUT, async {
            let (one, two) = tls_pair(small_pipe()).await?;
            let (mut ar, mut aw) = split(one);
            let (mut br, mut bw) = split(two);
            let left = vec![47; 65539];
            let right = vec![51; 81929];
            let mut from_a = vec![0; left.len()];
            let mut from_b = vec![0; right.len()];
            tokio::try_join!(
                async {
                    aw.write_all(&left).await?;
                    aw.flush().await
                },
                async {
                    bw.write_all(&right).await?;
                    bw.flush().await
                },
                ar.read_exact(&mut from_b),
                br.read_exact(&mut from_a),
            )?;
            assert_eq!(left, from_a);
            assert_eq!(right, from_b);
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }
}
