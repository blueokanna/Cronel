use super::{proxy::Proxy, routes::Routes};
use courierust::courierust_http::Method;
use futures_util::io::AsyncReadExt as FuturesRead;
use libcfd::{Body, Request};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_util::{compat::FuturesAsyncReadCompatExt, sync::CancellationToken, task::TaskTracker};

fn empty_request() -> Request {
    Request::new(
        "GET".parse().unwrap(),
        "/".parse().unwrap(),
        Default::default(),
        Body::empty(),
    )
}

fn proxy(service: &str) -> Proxy {
    let source = nextjson::json!({"ingress":[{"service":service}]});
    Proxy {
        routes: Arc::new(Routes::parse(&nextjson::to_vec(&source).unwrap()).unwrap()),
        cancel: CancellationToken::new(),
        tasks: TaskTracker::new(),
    }
}

#[tokio::test]
async fn https_checks_ca_and_server_name_and_supports_explicit_override() {
    use crate::core::transport::{accept_tls, boxed_stream, new_server_tls_config};
    use crate::proto::base64::encode_pem;

    let identity = rcgen::generate_simple_self_signed(vec!["origin.test".into()]).unwrap();
    let ca = tempfile::NamedTempFile::new_in(".").unwrap();
    let key = tempfile::NamedTempFile::new_in(".").unwrap();
    std::fs::write(ca.path(), encode_pem("CERTIFICATE", identity.cert.der())).unwrap();
    std::fs::write(
        key.path(),
        encode_pem("PRIVATE KEY", &identity.signing_key.serialize_der()),
    )
    .unwrap();
    let acceptor = new_server_tls_config(
        ca.path().to_str().unwrap(),
        key.path().to_str().unwrap(),
        "",
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let service = format!("https://{}", listener.local_addr().unwrap());
    let origin = tokio::spawn(async move {
        let mut successes = 0;
        for _ in 0..4 {
            let (socket, _) = listener.accept().await.unwrap();
            if let Ok(mut stream) = accept_tls(boxed_stream(socket), acceptor.clone()).await {
                let request = head(&mut stream).await.to_lowercase();
                assert!(request.contains("host: internal.test"));
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
                successes += 1;
            }
        }
        successes
    });
    for (options, success) in [
        (nextjson::json!({"originServerName":"origin.test"}), false),
        (
            nextjson::json!({"originServerName":"wrong.test","caPool":ca.path().to_str().unwrap()}),
            false,
        ),
        (
            nextjson::json!({"originServerName":"origin.test","caPool":ca.path().to_str().unwrap()}),
            true,
        ),
        (nextjson::json!({"noTLSVerify":true}), true),
    ] {
        let mut proxy = proxy(&service);
        let _guard = proxy.cancel.clone().drop_guard();
        let mut options = options;
        options
            .as_object_mut()
            .unwrap()
            .insert("httpHostHeader".into(), "internal.test".into());
        let source = nextjson::json!({"ingress":[{"service":service,"originRequest":options}]});
        proxy.routes = Arc::new(Routes::parse(&nextjson::to_vec(&source).unwrap()).unwrap());
        let request = Request::new(
            "GET".parse().unwrap(),
            "https://web.example.com/".parse().unwrap(),
            Default::default(),
            Body::empty(),
        );
        let result = proxy.http(request).await;
        assert_eq!(result.is_ok(), success);
        if let Ok(mut response) = result {
            assert_eq!(response.body.collect().await.unwrap(), b"ok");
        }
    }
    assert_eq!(origin.await.unwrap(), 2);
}

#[cfg(feature = "app")]
#[test]
fn native_profile_loads_relative_token_file_and_rejects_mixed_modes() {
    let dir = tempfile::tempdir().unwrap();
    let token = crate::proto::base64::encode(
        br#"{"a":"test-account","s":"c2VjcmV0","t":"550e8400-e29b-41d4-a716-446655440000"}"#,
    );
    std::fs::write(dir.path().join("token.txt"), format!("{token}\n")).unwrap();
    std::fs::write(
        dir.path().join("ingress.json"),
        r#"{"ingress":[{"service":"http_status:404"}]}"#,
    )
    .unwrap();
    let file = dir.path().join("profile.toml");
    std::fs::write(
        &file,
        "[cloudflare]\ntokenFile='token.txt'\ningressFile='ingress.json'\n",
    )
    .unwrap();
    let mut cfg = crate::client::ClientConfig::load(&file).unwrap();
    cfg.prepare_runtime(&file);
    cfg.validate().unwrap();
    assert!(!format!("{cfg:?}").contains(&token));
    assert_eq!(
        cfg.cloudflare
            .as_ref()
            .unwrap()
            .credentials()
            .unwrap()
            .tunnel_identifier
            .to_string(),
        "550e8400-e29b-41d4-a716-446655440000"
    );
    cfg.cloudflare.as_mut().unwrap().token = token;
    assert!(cfg.validate().is_err());
    std::fs::write(
        &file,
        "[cloudflare]\ntokenFile='token.txt'\ningressFile='ingress.json'\n[[tunnels]]\nname='mixed'\nservice='127.0.0.1:80'\n",
    )
    .unwrap();
    assert!(crate::client::ClientConfig::load(&file).is_err());
}

async fn head(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        let byte = stream.read_u8().await.unwrap();
        bytes.push(byte);
        assert!(bytes.len() < 16384);
    }
    String::from_utf8(bytes).unwrap()
}

#[tokio::test]
async fn streams_chunked_response_before_origin_finishes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = proxy(&format!("http://{}", listener.local_addr().unwrap()));
    let _guard = proxy.cancel.clone().drop_guard();
    let (release, hold) = tokio::sync::oneshot::channel();
    let origin = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = head(&mut stream).await;
        assert!(request.starts_with("GET /events?q=1 HTTP/1.1"));
        assert!(request.to_lowercase().contains("host: web.example.com"));
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n5\r\nhello\r\n").await.unwrap();
        hold.await.unwrap();
        stream.write_all(b"6\r\n world\r\n0\r\n\r\n").await.unwrap();
    });
    let request = Request::new(
        "GET".parse().unwrap(),
        "https://web.example.com/events?q=1".parse().unwrap(),
        Default::default(),
        Body::empty(),
    );
    let mut response = proxy.http(request).await.unwrap();
    assert_eq!(response.headers.get_all("set-cookie").iter().count(), 2);
    assert!(!response.headers.contains_key("transfer-encoding"));
    let mut first = [0; 5];
    tokio::time::timeout(
        Duration::from_secs(2),
        FuturesRead::read_exact(&mut response.body, &mut first),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&first, b"hello");
    release.send(()).unwrap();
    assert_eq!(response.body.collect().await.unwrap(), b" world");
    origin.await.unwrap();
    proxy.cancel.cancel();
    proxy.tasks.close();
    proxy.tasks.wait().await;
}

#[tokio::test]
async fn streams_unknown_upload_and_chunked_reply_concurrently() {
    use tokio_util::compat::TokioAsyncReadCompatExt;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = proxy(&format!("http://{}", listener.local_addr().unwrap()));
    let _guard = proxy.cancel.clone().drop_guard();
    let origin = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = head(&mut stream).await.to_lowercase();
        assert!(request.contains("transfer-encoding: chunked\r\n"));
        assert!(!request.contains("content-length") && !request.contains("x-local"));
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .unwrap();
        let mut first = [0; 8];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"3\r\none\r\n");
        stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: x-local\r\nX-Local: drop\r\n\r\n6;ext=1\r\none").await.unwrap();
        let mut rest = [0; 13];
        stream.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"3\r\ntwo\r\n0\r\n\r\n");
        stream
            .write_all(b"two\r\n0\r\nX-End: yes\r\n\r\n")
            .await
            .unwrap();
    };
    let edge = async {
        let (mut tx, rx) = tokio::io::duplex(3);
        tx.write_all(b"one").await.unwrap();
        let mut headers = empty_request().headers;
        headers.insert("connection", "X-Local".parse().unwrap());
        headers.insert("x-local", "drop".parse().unwrap());
        let mut response = proxy
            .http(Request::new(
                "POST".parse().unwrap(),
                "https://web.example.com/upload".parse().unwrap(),
                headers,
                Body::from_reader(rx.compat()),
            ))
            .await
            .unwrap();
        assert!(!response.headers.contains_key("x-local"));
        let mut first = [0; 3];
        FuturesRead::read_exact(&mut response.body, &mut first)
            .await
            .unwrap();
        assert_eq!(&first, b"one");
        tx.write_all(b"two").await.unwrap();
        tx.shutdown().await.unwrap();
        assert_eq!(response.body.collect().await.unwrap(), b"two");
    };
    tokio::time::timeout(Duration::from_secs(3), async { tokio::join!(origin, edge) })
        .await
        .unwrap();
}

#[tokio::test]
async fn forwards_request_body_host_and_origin_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = proxy(&format!("http://{}", listener.local_addr().unwrap()));
    let _guard = proxy.cancel.clone().drop_guard();
    let origin = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert!(head(&mut stream).await.starts_with("POST /upload HTTP/1.1"));
        let mut body = [0; 7];
        stream.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"payload");
        stream
            .write_all(b"HTTP/1.1 418 Teapot\r\nContent-Length: 5\r\n\r\nerror")
            .await
            .unwrap();
    });
    let mut headers = empty_request().headers;
    headers.insert("content-length", "7".parse().unwrap());
    let mut response = proxy
        .http(Request::new(
            "POST".parse().unwrap(),
            "https://web.example.com/upload".parse().unwrap(),
            headers,
            Body::from_bytes(b"payload".to_vec()),
        ))
        .await
        .unwrap();
    assert_eq!(response.status.as_u16(), 418);
    assert_eq!(response.body.collect().await.unwrap(), b"error");
    origin.await.unwrap();
}

async fn origin_reply(method: Method, reply: &[u8]) -> anyhow::Result<libcfd::Response> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy = proxy(&format!("http://{}", listener.local_addr()?));
    let origin = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        head(&mut stream).await;
        stream.write_all(reply).await.unwrap();
    };
    let request = Request::new(
        method.as_str().parse()?,
        "/".parse()?,
        Default::default(),
        Body::empty(),
    );
    let (_, response) = tokio::join!(origin, proxy.http(request));
    response
}

#[tokio::test]
async fn distinguishes_bodyless_and_close_delimited_replies_from_truncation() {
    for (method, reply, expected) in [
        (
            Method::HEAD,
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n",
            "",
        ),
        (
            Method::GET,
            "HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n",
            "",
        ),
        (Method::GET, "HTTP/1.0 200 OK\r\n\r\nunframed", "unframed"),
    ] {
        let mut response = origin_reply(method, reply.as_bytes()).await.unwrap();
        assert_eq!(response.body.collect().await.unwrap(), expected.as_bytes());
    }
    for reply in [
        "Content-Length: 4\r\n\r\nabc",
        "Transfer-Encoding: chunked\r\n\r\n3\r\nabcXX0\r\n\r\n",
        "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n",
        "Transfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nx",
    ] {
        let mut response = origin_reply(
            Method::GET,
            format!("HTTP/1.1 200 OK\r\n{reply}").as_bytes(),
        )
        .await
        .unwrap();
        assert!(response.body.collect().await.is_err(), "{reply:?}");
    }
    assert!(
        origin_reply(
            Method::GET,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .await
        .is_err()
    );
}

fn websocket_request() -> Request {
    let mut headers = empty_request().headers;
    headers.insert(
        "sec-websocket-key",
        "dGhlIHNhbXBsZSBub25jZQ==".parse().unwrap(),
    );
    headers.insert("sec-websocket-version", "13".parse().unwrap());
    Request::new(
        "GET".parse().unwrap(),
        "https://web.example.com/socket".parse().unwrap(),
        headers,
        Body::empty(),
    )
}

#[tokio::test]
async fn websocket_upgrade_preserves_early_frames_and_bidirectional_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = proxy(&format!("http://{}", listener.local_addr().unwrap()));
    let _guard = proxy.cancel.clone().drop_guard();
    let origin = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert!(
            head(&mut stream)
                .await
                .to_lowercase()
                .contains("upgrade: websocket")
        );
        stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x82\x02hi").await.unwrap();
        let mut payload = [0; 4];
        stream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"test");
    });
    let connection = proxy.websocket(websocket_request()).await.unwrap().unwrap();
    let mut stream = connection.origin.compat();
    let mut first = [0; 4];
    stream.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"\x82\x02hi");
    stream.write_all(b"test").await.unwrap();
    origin.await.unwrap();
}

#[tokio::test]
async fn public_tcp_route_translates_websocket_frames() {
    use crate::core::transport::WsByteStream;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = proxy(&format!("tcp://{}", listener.local_addr().unwrap()));
    let _guard = proxy.cancel.clone().drop_guard();
    let mut incomplete = websocket_request();
    incomplete.headers.remove("sec-websocket-key");
    let mut noncanonical = websocket_request();
    noncanonical.headers.insert(
        "sec-websocket-key",
        "dGhlIHNhbXBsZSBub25jZR==".parse().unwrap(),
    );
    for invalid in [incomplete, noncanonical] {
        let rejected = proxy.websocket(invalid).await.unwrap().err().unwrap();
        assert_eq!(rejected.status.as_u16(), 400);
    }
    let origin = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = [0; 6];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"secret");
        stream.write_all(b"reply").await.unwrap();
    });
    let connection = proxy.websocket(websocket_request()).await.unwrap().unwrap();
    assert_eq!(
        connection.response.headers["sec-websocket-accept"],
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    let mut ws = WsByteStream::client(connection.origin.compat());
    ws.write_all(b"secret").await.unwrap();
    let mut reply = [0; 5];
    ws.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"reply");
    origin.await.unwrap();
}

#[tokio::test]
async fn rejects_invalid_origin_upgrade_even_with_a_matching_accept() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = proxy(&format!("http://{}", listener.local_addr().unwrap()));
    for extra in [
        "Connection: close",
        "Connection: Upgrade\r\nContent-Length: 1",
        "Connection: Upgrade\r\nSec-WebSocket-Accept: duplicate",
    ] {
        let origin = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            head(&mut stream).await;
            stream.write_all(format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n{extra}\r\n\r\n").as_bytes()).await.unwrap();
        };
        let (_, result) = tokio::join!(origin, proxy.websocket(websocket_request()));
        assert!(result.is_err(), "{extra}");
    }
}

#[tokio::test]
async fn websocket_rejection_preserves_origin_status_and_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = proxy(&format!("http://{}", listener.local_addr().unwrap()));
    let _guard = proxy.cancel.clone().drop_guard();
    let origin = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\ndenied")
            .await
            .unwrap();
    });
    let mut response = match proxy.websocket(websocket_request()).await.unwrap() {
        Err(response) => response,
        Ok(_) => panic!("rejected upgrade must remain an HTTP response"),
    };
    assert_eq!(response.status.as_u16(), 403);
    assert_eq!(response.body.collect().await.unwrap(), b"denied");
    origin.await.unwrap();
}

#[cfg(feature = "app")]
#[tokio::test]
async fn invalid_reload_keeps_connector_alive_and_valid_reload_restarts_it() {
    let token = crate::proto::base64::encode(
        br#"{"a":"test-account","s":"c2VjcmV0","t":"550e8400-e29b-41d4-a716-446655440000"}"#,
    );
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("test.toml");
    std::fs::write(
        temp.path().join("ingress.json"),
        r#"{"ingress":[{"service":"http_status:404"}]}"#,
    )
    .unwrap();
    let cfg: crate::client::ClientConfig = crate::core::config::parse_config_toml(
        &format!("[cloudflare]\ntoken='{token}'\ningressFile='ingress.json'\n"),
        &path,
    )
    .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
    let (stopped, mut stops) = tokio::sync::mpsc::unbounded_channel();
    let cancel = CancellationToken::new();
    let shutdown = cancel.clone();
    let initial = cfg.clone();
    let task = tokio::spawn(async move {
        super::run_service_with(
            initial,
            crate::client::ClientHandle::new(),
            shutdown,
            &mut rx,
            move |_, _, cancel| {
                let started = started.clone();
                let stopped = stopped.clone();
                async move {
                    started.send(()).unwrap();
                    cancel.cancelled().await;
                    stopped.send(()).unwrap();
                    Ok(())
                }
            },
        )
        .await
    });
    starts.recv().await.unwrap();
    let mut invalid = cfg.clone();
    invalid.cloudflare.as_mut().unwrap().token = "invalid".into();
    let (reply, result) = tokio::sync::oneshot::channel();
    tx.send(crate::client::service::ReloadRequest {
        cfg: invalid,
        config_path: path.clone(),
        reply,
    })
    .await
    .unwrap();
    assert!(result.await.unwrap().is_err());
    assert!(stops.try_recv().is_err());
    assert!(starts.try_recv().is_err());
    let (reply, result) = tokio::sync::oneshot::channel();
    tx.send(crate::client::service::ReloadRequest {
        cfg,
        config_path: path.clone(),
        reply,
    })
    .await
    .unwrap();
    result.await.unwrap().unwrap();
    stops.recv().await.unwrap();
    starts.recv().await.unwrap();
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    stops.recv().await.unwrap();
}

#[tokio::test]
async fn dropping_or_cancelling_a_stalled_response_releases_the_origin() {
    for cancel in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = proxy(&format!("http://{}", listener.local_addr().unwrap()));
        let _guard = proxy.cancel.clone().drop_guard();
        let origin = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            head(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n")
                .await
                .unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        };
        let edge = async {
            let request = Request::new(
                "GET".parse().unwrap(),
                "/".parse().unwrap(),
                Default::default(),
                Body::empty(),
            );
            let mut response = proxy.http(request).await.unwrap();
            if cancel {
                proxy.cancel.cancel();
                assert!(response.body.collect().await.is_err());
            } else {
                drop(response);
            }
            proxy.tasks.close();
            proxy.tasks.wait().await;
        };
        tokio::time::timeout(Duration::from_secs(3), async { tokio::join!(origin, edge) })
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn stop_cancels_outstanding_origin_tasks() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = proxy(&format!("http://{}", listener.local_addr().unwrap()));
    let _guard = proxy.cancel.clone().drop_guard();
    let (accepted, ready) = tokio::sync::oneshot::channel();
    let origin = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        head(&mut stream).await;
        accepted.send(()).unwrap();
        let mut byte = [0];
        stream.read(&mut byte).await.unwrap()
    });
    let running = proxy.clone();
    proxy.spawn(async move {
        let _ = running
            .http(Request::new(
                "GET".parse().unwrap(),
                "https://web.example.com/".parse().unwrap(),
                Default::default(),
                Body::empty(),
            ))
            .await;
    });
    ready.await.unwrap();
    proxy.cancel.cancel();
    proxy.tasks.close();
    tokio::time::timeout(Duration::from_secs(2), proxy.tasks.wait())
        .await
        .unwrap();
    // GET may contain a terminating chunk before EOF; consume all remaining bytes.
    let _ = origin.await.unwrap();
}

#[cfg(feature = "http")]
#[tokio::test]
#[ignore = "Creates a temporary public Cloudflare quick tunnel carrying only a test response"]
async fn live_native_cloudflare_http2_and_quic() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .try_init();
    let tunnel = libcfd::create_quick_tunnel(&Default::default())
        .await
        .unwrap();
    for transport in [libcfd::Transport::H2, libcfd::Transport::Quic] {
        let tunnel = tunnel.clone();
        let public = tunnel.url();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let service = format!("http://{}", listener.local_addr().unwrap());
        let public_client = proxy(&public);
        let proxy = proxy(&service);
        let cancel = proxy.cancel.clone();
        let _guard = cancel.clone().drop_guard();
        proxy.spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                head(&mut stream).await;
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 24\r\nConnection: close\r\n\r\ncronel-native-edge-proof").await;
            }
        });
        let connector = libcfd::EdgeConnector::new(libcfd::EdgeOptions {
            transport,
            grace_period: Duration::from_secs(1),
            configuration_json: nextjson::to_vec(
                &nextjson::json!({"ingress":[{"service":service}],"warp-routing":{}}),
            )
            .unwrap(),
            ..Default::default()
        });
        let shutdown = cancel.clone();
        let origin = libcfd::Origin::http(proxy.clone()).with_websocket(proxy.clone());
        let run = tokio::spawn(async move {
            connector
                .run(
                    libcfd::Tunnel::Quick(tunnel),
                    origin,
                    shutdown.cancelled_owned(),
                )
                .await
        });
        let mut last_error = String::new();
        let verified = tokio::time::timeout(Duration::from_secs(90), async {
            loop {
                let request = Request::new(
                    "GET".parse().unwrap(),
                    public.parse().unwrap(),
                    Default::default(),
                    Body::empty(),
                );
                match tokio::time::timeout(Duration::from_secs(8), public_client.http(request))
                    .await
                {
                    Ok(Ok(mut response)) => {
                        if response.status.as_u16() == 200
                            && response.body.collect().await.unwrap_or_default()
                                == b"cronel-native-edge-proof"
                        {
                            break;
                        }
                        last_error = format!("HTTP {}", response.status);
                    }
                    Ok(Err(error)) => last_error = format!("{error:#}"),
                    Err(_) => last_error = "public request timed out".into(),
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        })
        .await;
        cancel.cancel();
        public_client.cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(5), run).await;
        assert!(
            verified.is_ok(),
            "Cloudflare {transport:?} public HTTP verification failed: {last_error}"
        );
        result.unwrap().unwrap().unwrap();
        eprintln!("Native Cloudflare {transport:?}: registered and verified public response");
    }
}
