//! Bounded HTTPS requests for certificate providers and release metadata.
//! Courierust supplies TLS and HTTP/1.1 framing. Explicit CONNECT handling
//! keeps HTTPS proxies available without downgrading their TLS transport.

use anyhow::{Context, Result, bail, ensure};
use courierust::courierust_http::header::{HeaderMap, HeaderName, HeaderValue};
pub use courierust::courierust_http::{Method, StatusCode, uri::Url};
use courierust::courierust_tls::{ClientConfig, RootStore, TlsConnector};
use courierust::{courierust_h1 as h1, courierust_io as wire};
use std::{
    cell::RefCell,
    io::{self, Read, Write},
    net::TcpStream,
    rc::Rc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;

#[path = "http_proxy.rs"]
mod http_proxy;

const MAX_BODY: usize = 4 << 20;
static SLOTS: Semaphore = Semaphore::const_new(4);

#[cfg(all(test, feature = "app"))]
tokio::task_local! {
    pub(crate) static TEST_HTTP: Box<dyn Fn(&Method, &str, &[u8]) -> Result<Response> + Send + Sync>;
}

struct Socket(TcpStream, Instant);

impl Socket {
    fn remaining(&self) -> courierust::Result<Duration> {
        self.1
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or_else(|| courierust::Error::timeout("HTTPS request deadline expired"))
    }
}

fn socket_error(error: io::Error) -> courierust::Error {
    if error.kind() == io::ErrorKind::WouldBlock {
        courierust::Error::timeout("HTTPS request deadline expired")
    } else {
        error.into()
    }
}

impl wire::Read for Socket {
    fn read(&mut self, buf: &mut [u8]) -> courierust::Result<usize> {
        self.0.set_read_timeout(Some(self.remaining()?))?;
        self.0.read(buf).map_err(socket_error)
    }
}
impl wire::Write for Socket {
    fn write(&mut self, buf: &[u8]) -> courierust::Result<usize> {
        self.0.set_write_timeout(Some(self.remaining()?))?;
        self.0.write(buf).map_err(socket_error)
    }
    fn flush(&mut self) -> courierust::Result<()> {
        Ok(self.0.flush()?)
    }
}

// Courierust takes separate reader and writer handles. Both use the same
// socket or proxy TLS state, sequentially on one blocking worker.
trait Stream: wire::Read + wire::Write {}
impl<T: wire::Read + wire::Write> Stream for T {}

#[derive(Clone)]
struct SharedIo(Rc<RefCell<dyn Stream>>);

impl SharedIo {
    fn new(stream: impl Stream + 'static) -> Self {
        Self(Rc::new(RefCell::new(stream)))
    }

    fn tls(self, host: &str, roots: RootStore) -> Result<Self> {
        let connector = TlsConnector::new(ClientConfig {
            roots,
            verify: true,
            alpn: vec![b"http/1.1".to_vec()],
            now: SystemTime::now()
                .duration_since(UNIX_EPOCH)?
                .as_secs()
                .try_into()?,
            ..Default::default()
        });
        let stream = connector
            .connect(host, self.clone(), self)
            .map_err(|e| anyhow::anyhow!("TLS handshake failed: {e}"))?;
        ensure!(
            stream.alpn().is_none_or(|p| p == b"http/1.1"),
            "unexpected TLS protocol"
        );
        Ok(Self::new(stream))
    }
}

impl wire::Read for SharedIo {
    fn read(&mut self, buf: &mut [u8]) -> courierust::Result<usize> {
        self.0.borrow_mut().read(buf)
    }
}

impl wire::Write for SharedIo {
    fn write(&mut self, buf: &[u8]) -> courierust::Result<usize> {
        self.0.borrow_mut().write(buf)
    }

    fn flush(&mut self) -> courierust::Result<()> {
        self.0.borrow_mut().flush()
    }
}

fn head(reader: &mut wire::BufReader<impl wire::Read>) -> Result<(StatusCode, HeaderMap)> {
    for _ in 0..16 {
        let line = reader.read_until(b'\n', 8192)?;
        let (status, _) = h1::parse_status_line(&line)?;
        let headers = h1::read_headers(reader)?;
        if !status.is_informational() {
            return Ok((status, headers));
        }
        ensure!(status.as_u16() != 101, "unexpected HTTP upgrade");
    }
    bail!("too many informational HTTP responses")
}

pub struct Response {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub(crate) body: Vec<u8>,
}
impl Response {
    pub fn json<'de, T: nextjson::NsonDeserialize<'de>>(&'de self) -> Result<T> {
        ensure!(self.status.is_success(), "HTTP status {}", self.status);
        nextjson::nextdecode(&self.body).map_err(|e| anyhow::anyhow!("invalid JSON response: {e}"))
    }
}

fn connect_tunnel(
    stream: &mut dyn Stream,
    authority: &str,
    proxy: &http_proxy::Proxy,
) -> Result<()> {
    let mut connect = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n").into_bytes();
    let mut fields = HeaderMap::new();
    if let Some(auth) = proxy.authorization() {
        fields.insert("proxy-authorization".into(), auth.into());
    }
    h1::write_headers(&mut connect, &fields)?;
    stream.write_all(&connect)?;
    stream.flush()?;
    let mut reader = wire::BufReader::new(stream, 8192);
    let (status, _) = head(&mut reader)?;
    ensure!(status.is_success(), "HTTPS proxy returned {status}");
    ensure!(
        reader.buffered() == 0,
        "unexpected data before origin TLS handshake"
    );
    Ok(())
}

fn https_stream(
    socket: Socket,
    url: &Url,
    proxy: Option<&http_proxy::Proxy>,
    roots: RootStore,
) -> Result<SharedIo> {
    let mut stream = SharedIo::new(socket);
    if let Some(proxy) = proxy {
        if proxy.secure() {
            stream = stream
                .tls(proxy.host(), roots.clone())
                .context("HTTPS proxy TLS")?;
        }
        connect_tunnel(&mut stream, &url.authority(), proxy)?;
    }
    stream.tls(&url.host, roots).context("HTTPS origin TLS")
}

fn response(stream: impl wire::Read, method: &Method) -> Result<Response> {
    let mut reader = wire::BufReader::new(stream, 8192);
    let (status, headers) = head(&mut reader)?;
    let body = match h1::body_length(&headers, Some(method), Some(status))? {
        h1::BodyLen::Length(len) => h1::read_body_fixed(&mut reader, len, MAX_BODY)?.into_vec(),
        h1::BodyLen::Chunked => h1::read_body_chunked(&mut reader, MAX_BODY)?.into_vec(),
        h1::BodyLen::None if method == &Method::HEAD || matches!(status.as_u16(), 204 | 304) => {
            Vec::new()
        }
        h1::BodyLen::None => {
            let mut body = Vec::new();
            loop {
                let chunk = reader.fill_buf()?;
                if chunk.is_empty() {
                    break;
                }
                ensure!(
                    chunk.len() <= MAX_BODY - body.len(),
                    "HTTP response too large"
                );
                body.extend_from_slice(chunk);
                let count = chunk.len();
                reader.consume(count);
            }
            body
        }
    };
    Ok(Response {
        status,
        headers,
        body,
    })
}

pub async fn request(
    method: Method,
    address: &str,
    headers: &[(&'static str, &str)],
    body: &str,
    timeout: Duration,
) -> Result<Response> {
    let mut fields = HeaderMap::new();
    for &(name, value) in headers {
        fields.insert(
            HeaderName::from_bytes(name.as_bytes())?,
            HeaderValue::from_bytes(value.as_bytes())?,
        );
    }
    send(method, address, fields, body.as_bytes(), timeout).await
}

pub(crate) async fn send(
    method: Method,
    address: &str,
    fields: HeaderMap,
    body: &[u8],
    timeout: Duration,
) -> Result<Response> {
    #[cfg(all(test, feature = "app"))]
    if let Ok(reply) = TEST_HTTP.try_with(|exchange| exchange(&method, address, body)) {
        return reply;
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("invalid HTTPS timeout")?;
    let url = Url::parse(address).map_err(|_| anyhow::anyhow!("invalid HTTPS address"))?;
    ensure!(
        url.scheme == "https" && url.userinfo.is_none() && valid_host(&url.host),
        "expected an HTTPS origin"
    );
    let message = origin_request(&method, &url, fields, body)?;
    let proxy = http_proxy::for_url(&url)?;
    tokio::time::timeout_at(deadline.into(), async {
        let slot = SLOTS.acquire().await?;
        let endpoint = match &proxy {
            Some(proxy) => (proxy.host(), proxy.port()),
            None => (url.host.as_str(), url.port),
        };
        #[cfg(feature = "runtime")]
        let socket = crate::core::net::connect_tcp_host(endpoint.0, endpoint.1).await?;
        #[cfg(not(feature = "runtime"))]
        let socket = tokio::net::TcpStream::connect(endpoint).await?;
        let socket = socket.into_std()?;
        socket.set_nonblocking(false)?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let mut stream = https_stream(
                Socket(socket, deadline),
                &url,
                proxy.as_ref(),
                crate::system_roots()?,
            )?;
            wire::Write::write_all(&mut stream, &message)?;
            wire::Write::flush(&mut stream)?;
            response(stream, &method)
        })
        .await?
    })
    .await
    .context("HTTPS request deadline expired")?
}

fn valid_host(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host);
    host.parse::<std::net::IpAddr>().is_ok()
        || (name.len() <= 253
            && name.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            }))
}

fn origin_request(
    method: &Method,
    url: &Url,
    mut fields: HeaderMap,
    body: &[u8],
) -> Result<Vec<u8>> {
    Method::from_bytes(method.as_str().as_bytes())?;
    let target = url.path_and_query.as_str();
    ensure!(
        target.starts_with('/') && !target.bytes().any(|b| b <= b' ' || b == 127),
        "invalid HTTP request target"
    );
    // TC3 signs the exact Host field. Omit the default HTTPS port on the wire.
    let authority = url.authority();
    let host_header = if url.port == 443 {
        authority.strip_suffix(":443").unwrap_or(&authority)
    } else {
        &authority
    };
    fields.insert("host".into(), host_header.into());
    if !fields.contains_key("user-agent") {
        fields.insert(
            "user-agent".into(),
            concat!("cronel/", env!("CARGO_PKG_VERSION")).into(),
        );
    }
    fields.remove("proxy-authorization");
    fields.insert("connection".into(), "close".into());
    ensure!(
        !fields.contains_key("transfer-encoding"),
        "unsupported request transfer encoding"
    );
    if !body.is_empty() || method == &Method::POST || fields.contains_key("content-length") {
        fields.insert("content-length".into(), body.len().to_string().into());
    }
    // Courierust 1.1.3's write_request_head can dump signed URLs and credentials to disk.
    let mut message = format!("{} {target} HTTP/1.1\r\n", method.as_str()).into_bytes();
    h1::write_headers(&mut message, &fields)?;
    message.extend_from_slice(body);
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_keeps_signed_target_and_headers_but_never_proxy_auth() {
        let url = Url::parse("https://api.test:443/data?sig=a%2Bb").unwrap();
        for method in [Method::GET, Method::POST, Method::HEAD, Method::DELETE] {
            let mut fields = HeaderMap::new();
            fields.insert("Authorization".into(), "Bearer origin".into());
            fields.insert("Proxy-Authorization".into(), "Basic proxy".into());
            let bytes = origin_request(&method, &url, fields, b"").unwrap();
            let request = std::str::from_utf8(&bytes).unwrap();
            assert!(request.starts_with(&format!("{method} /data?sig=a%2Bb HTTP/1.1\r\n")));
            assert!(request.contains("\r\nhost: api.test\r\n"));
            assert!(request.contains("\r\nauthorization: Bearer origin\r\n"));
            assert!(!request.contains("proxy"));
            assert_eq!(
                request.contains("content-length: 0\r\n"),
                method == Method::POST
            );
        }
    }

    fn socket_pair() -> (Socket, Socket) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        (Socket(client, deadline), Socket(server, deadline))
    }

    #[test]
    fn proxy_rejection_stops_before_origin_request_and_redacts_details() {
        let (mut client, mut server) = socket_pair();
        let proxy = http_proxy::parse("http://alice:p%40ss@proxy.test").unwrap();
        wire::Write::write_all(&mut server, b"HTTP/1.1 407 secret\r\n\r\n").unwrap();
        let error = connect_tunnel(&mut client, "[::1]:8443", &proxy).unwrap_err();
        drop(client);
        let mut bytes = String::new();
        server.0.read_to_string(&mut bytes).unwrap();
        assert_eq!(
            bytes,
            "CONNECT [::1]:8443 HTTP/1.1\r\nHost: [::1]:8443\r\nproxy-authorization: Basic YWxpY2U6cEBzcw==\r\n\r\n"
        );
        assert!(error.to_string().contains("407"));
        assert!(!format!("{error:#}").contains("secret"));
    }

    #[test]
    fn expired_deadline_prevents_even_a_ready_socket_write() {
        let (mut client, _server) = socket_pair();
        client.1 = Instant::now();
        let err = wire::Write::write(&mut client, b"late").unwrap_err();
        assert_eq!(err.kind, courierust::ErrorKind::Timeout);
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn verifies_each_tls_hop_and_sends_connect_inside_proxy_tls() {
        use courierust::courierust_tls::{Identity, ServerConfig, TlsAcceptor};

        fn acceptor(name: &str, roots: &mut RootStore) -> TlsAcceptor {
            let id = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
            let der = id.cert.der().to_vec();
            roots.add_der(der.clone());
            TlsAcceptor::new(ServerConfig {
                identity: Identity::from_der(vec![der], id.signing_key.serialize_der()).unwrap(),
                alpn: vec![b"http/1.1".to_vec()],
                ..Default::default()
            })
        }

        let mut roots = RootStore::new();
        let proxy_tls = acceptor("proxy.test", &mut roots);
        let origin_tls = acceptor("api.test", &mut roots);
        let (client, server) = socket_pair();
        let peer = std::thread::spawn(move || {
            let io = SharedIo::new(server);
            let mut outer = proxy_tls.accept(io.clone(), io).unwrap();
            let mut reader = wire::BufReader::new(&mut outer, 8192);
            assert_eq!(
                reader.read_until(b'\n', 8192).unwrap(),
                b"CONNECT api.test:443 HTTP/1.1\r\n"
            );
            let fields = h1::read_headers(&mut reader).unwrap();
            assert_eq!(
                fields.get("proxy-authorization").unwrap().as_bytes(),
                b"Basic dTpw"
            );
            assert!(!fields.contains_key("authorization"));
            outer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            let io = SharedIo::new(outer);
            let mut inner = origin_tls.accept(io.clone(), io).unwrap();
            let mut reader = wire::BufReader::new(&mut inner, 8192);
            assert_eq!(
                reader.read_until(b'\n', 8192).unwrap(),
                b"GET /private HTTP/1.1\r\n"
            );
            let fields = h1::read_headers(&mut reader).unwrap();
            assert_eq!(
                fields.get("authorization").unwrap().as_bytes(),
                b"Bearer origin"
            );
            assert!(!fields.contains_key("proxy-authorization"));
            inner
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
        });
        let url = Url::parse("https://api.test/private").unwrap();
        let proxy = http_proxy::parse("https://u:p@proxy.test").unwrap();
        let mut stream = https_stream(client, &url, Some(&proxy), roots.clone()).unwrap();
        let mut fields = HeaderMap::new();
        fields.insert("authorization".into(), "Bearer origin".into());
        let message = origin_request(&Method::GET, &url, fields, b"").unwrap();
        wire::Write::write_all(&mut stream, &message).unwrap();
        assert_eq!(response(stream, &Method::GET).unwrap().body, b"ok");
        peer.join().unwrap();

        let wrong_name = acceptor("other.test", &mut roots);
        let (client, server) = socket_pair();
        let peer = std::thread::spawn(move || {
            let io = SharedIo::new(server);
            let _ = wrong_name.accept(io.clone(), io);
        });
        let error = https_stream(client, &url, Some(&proxy), roots)
            .err()
            .unwrap();
        assert!(format!("{error:#}").contains("hostname mismatch"));
        peer.join().unwrap();
    }

    #[test]
    fn reads_fragmented_chunked_json_after_informational_response() {
        let input = b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n[1\r\n1\r\n]\r\n0\r\n\r\n";
        assert_eq!(
            response(wire::SliceReader::new(input), &Method::GET)
                .unwrap()
                .json::<Vec<u8>>()
                .unwrap(),
            [1]
        );
    }

    #[test]
    fn rejects_truncation_and_oversized_lengths() {
        for length in [10, MAX_BODY + 1] {
            let bytes = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\nx");
            assert!(response(wire::SliceReader::new(bytes.as_bytes()), &Method::GET).is_err());
        }
    }

    #[test]
    fn acme_nonce_head_keeps_headers_without_reading_a_body() {
        let input = b"HTTP/1.1 200 OK\r\nReplay-Nonce: next\r\nContent-Length: 500\r\n\r\n";
        let reply = response(wire::SliceReader::new(input), &Method::HEAD).unwrap();
        assert!(reply.body.is_empty());
        assert_eq!(
            reply.headers.get("replay-nonce").unwrap().as_bytes(),
            b"next"
        );
    }
}
