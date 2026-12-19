use super::super::test_support::identities;
use super::*;
use cronel::proto::hex;

#[tokio::test]
async fn outbound_only_relay_authenticates_both_pins_and_transfers_bidirectional_streams()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let [(broker, _), (a, a_pin), (b, b_pin)] = identities(dir.path())?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let mut tasks = JoinSet::new();
    tasks.spawn(async move { serve(listener, &broker, [a_pin, b_pin]).await });
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let visitor = TcpListener::bind("127.0.0.1:0").await?;
    let destination = visitor.local_addr()?;
    let peer = |tls, role, local, pin: [u8; 32]| Peer {
        tls,
        role,
        local,
        relay: "only".into(),
        bind: "127.0.0.1:0".parse().unwrap(),
        rendezvous: address,
        bind_v4: None,
        rendezvous_v4: None,
        rendezvous_name: "broker.test".into(),
        peer_name: "publisher.test".into(),
        peer_sha256: hex::encode(&pin),
    };
    let publisher = peer(a, Role::Publish, origin.local_addr()?, b_pin);
    let consumer = peer(b, Role::Consume, destination, a_pin);
    timeout(Duration::from_secs(25), async {
        let (rejected, remote) =
            tokio::join!(connect(&publisher, [0; 32]), connect(&consumer, a_pin));
        assert!(matches!(rejected, Err(e) if e.to_string().contains("fingerprint mismatch")));
        assert!(remote.is_err());
        let (publish, consume) =
            tokio::try_join!(connect(&publisher, b_pin), connect(&consumer, a_pin))?;
        tasks.spawn(forward(publish, None, publisher.local));
        tasks.spawn(async move { forward(consume, Some(&visitor), destination).await });
        for size in [1, 128 * 1024 + 5] {
            let mut client = TcpStream::connect(destination).await?;
            let (mut service, _) = origin.accept().await?;
            service.write_all(b"ready").await?;
            let mut greeting = [0; 5];
            client.read_exact(&mut greeting).await?;
            assert_eq!(&greeting, b"ready");
            let input = vec![0xa5; size];
            let mut received = vec![0; size];
            tokio::try_join!(client.write_all(&input), service.read_exact(&mut received))?;
            assert_eq!(input, received);
            client.shutdown().await?;
            assert_eq!(service.read(&mut greeting).await?, 0);
            service.write_all(b"done").await?;
            service.shutdown().await?;
            let mut tail = Vec::new();
            client.read_to_end(&mut tail).await?;
            assert_eq!(tail, b"done");
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    tasks.shutdown().await;
    Ok(())
}
