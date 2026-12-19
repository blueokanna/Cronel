use super::super::{forward_paths, rendezvous::serve_endpoint, test_support::identities};
use super::*;
use cronel::proto::hex;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinSet,
};

#[tokio::test]
async fn ipv6_bootstraps_ipv4_and_keeps_existing_streams_and_fallback() -> Result<()> {
    timeout(Duration::from_secs(12), exercise()).await??;
    Ok(())
}

async fn exercise() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let [
        (broker, _),
        (publisher_tls, publish_pin),
        (consumer_tls, consume_pin),
    ] = identities(dir.path())?;
    let v6 = "[::1]:0".parse()?;
    let v4 = "127.0.0.1:0".parse()?;
    let (broker_v6, _) = broker.endpoint(v6, true, true)?;
    let (broker_v4, _) = broker.endpoint(v4, true, false)?;
    let address_v6 = broker_v6.local_addr()?;
    let address_v4 = broker_v4.local_addr()?;
    let mut tasks = JoinSet::new();
    tasks.spawn(serve_endpoint(broker_v6, [publish_pin, consume_pin]));
    tasks.spawn(serve_endpoint(broker_v4, [publish_pin, consume_pin]));

    let backend = TcpListener::bind(v4).await?;
    let local = backend.local_addr()?;
    let visitor = TcpListener::bind(v4).await?;
    let published = visitor.local_addr()?;
    tasks.spawn(async move {
        let mut echo = JoinSet::new();
        loop {
            tokio::select! {
                result = echo.join_next(), if !echo.is_empty() => { result.unwrap()??; }
                accepted = backend.accept() => {
                    let (mut socket, _) = accepted?;
                    echo.spawn(async move {
                        let (mut rx, mut tx) = socket.split();
                        tokio::io::copy(&mut rx, &mut tx).await?;
                        tx.shutdown().await
                    });
                }
            }
        }
    });
    let profile = |tls, role, peer_name: &str, pin: [u8; 32]| Peer {
        role,
        bind: v6,
        rendezvous: address_v6,
        bind_v4: Some(v4),
        rendezvous_v4: Some(address_v4),
        rendezvous_name: "broker.test".into(),
        peer_name: peer_name.into(),
        peer_sha256: hex::encode(&pin),
        local,
        relay: "off".into(),
        tls,
    };
    let publisher = profile(publisher_tls, Role::Publish, "consumer.test", consume_pin);
    let consumer = profile(consumer_tls, Role::Consume, "publisher.test", publish_pin);
    let (a, a_probe) = publisher.tls.endpoint(v6, true, true)?;
    let (b, b_probe) = consumer.tls.endpoint(v6, false, true)?;
    let (primary_a, primary_b) = tokio::try_join!(
        connect(&publisher, &a, &a_probe, address_v6, &consume_pin),
        connect(&consumer, &b, &b_probe, address_v6, &publish_pin),
    )?;
    assert!(native_ipv6(primary_b.remote_address()));
    let stats_v6 = primary_b.clone();

    let (start_a, start_upgrade_a) = oneshot::channel();
    let (start_b, start_upgrade_b) = oneshot::channel();
    let (ready_a, ipv4_a) = oneshot::channel();
    let (ready_b, ipv4_b) = oneshot::channel();
    tasks.spawn(async move {
        let ipv6 = primary_a.clone();
        forward_paths(
            primary_a,
            None,
            local,
            Some(async move {
                start_upgrade_a.await?;
                let path = Ipv4Path::from_profile(&publisher, &Mode::Off)?.unwrap();
                let ipv4 = path.connect(&publisher, &ipv6, &consume_pin).await?;
                let _ = ready_a.send(ipv4.clone());
                Ok(ipv4)
            }),
        )
        .await
    });
    tasks.spawn(async move {
        let ipv6 = primary_b.clone();
        forward_paths(
            primary_b,
            Some(&visitor),
            local,
            Some(async move {
                start_upgrade_b.await?;
                let path = Ipv4Path::from_profile(&consumer, &Mode::Off)?.unwrap();
                let ipv4 = path.connect(&consumer, &ipv6, &publish_pin).await?;
                let _ = ready_b.send(ipv4.clone());
                Ok(ipv4)
            }),
        )
        .await
    });

    let mut first = TcpStream::connect(published).await?;
    roundtrip(&mut first, 1).await?;
    assert!(stats_v6.stats().frame_tx.stream > 0);
    start_a.send(()).unwrap();
    start_b.send(()).unwrap();
    let (ipv4_a, ipv4_b) = tokio::try_join!(ipv4_a, ipv4_b)?;
    assert!(ipv4_b.remote_address().is_ipv4());
    let baseline = ipv4_b.stats().frame_tx.stream;
    let mut second = TcpStream::connect(published).await?;
    roundtrip(&mut second, 2).await?;
    assert!(ipv4_b.stats().frame_tx.stream > baseline);
    roundtrip(&mut first, 3).await?;

    ipv4_a.close(0u32.into(), b"end secondary path");
    ipv4_b.closed().await;
    let baseline = stats_v6.stats().frame_tx.stream;
    let mut fallback = TcpStream::connect(published).await?;
    roundtrip(&mut fallback, 4).await?;
    assert!(stats_v6.stats().frame_tx.stream > baseline);
    first.shutdown().await?;
    assert_eq!(
        first.read_u8().await.unwrap_err().kind(),
        std::io::ErrorKind::UnexpectedEof
    );
    tasks.shutdown().await;
    Ok(())
}

async fn roundtrip(socket: &mut TcpStream, byte: u8) -> Result<()> {
    let data = [byte; 8192];
    socket.write_all(&data).await?;
    let mut read = [0; 8192];
    socket.read_exact(&mut read).await?;
    assert_eq!(data, read);
    Ok(())
}
