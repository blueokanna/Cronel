//! DNS routing for tunnel endpoints and origins.

use anyhow::{Context, Result, anyhow, bail, ensure};
use futures_util::{StreamExt, stream::FuturesUnordered};
use recurse_x::{Name, RData, Rcode, Resolver, ResolverConfig, RrType, upstream::Proto};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout, timeout_at};

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(6);
static FORWARD_WORKERS: Semaphore = Semaphore::const_new(8);
static SYSTEM_WORKERS: Semaphore = Semaphore::const_new(16);
static DNS_ROUTE: OnceLock<Result<Option<DnsRoute>, String>> = OnceLock::new();

struct DnsRoute {
    zones: Vec<Name>,
    resolver: Resolver,
}

impl DnsRoute {
    fn new(zones: &str, upstreams: &str, ca: Option<&str>) -> Result<Self> {
        let zones = zones
            .split(',')
            .map(|zone| {
                let zone = zone.trim();
                ensure!(
                    !zone.trim_end_matches('.').is_empty()
                        && zone
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')),
                    "expected a DNS suffix in CRONEL_DNS_ZONES"
                );
                let name = Name::from_ascii(zone).context("invalid suffix in CRONEL_DNS_ZONES")?;
                ensure!(
                    !os_zone(&name),
                    "CRONEL_DNS_ZONES cannot override .local or .localhost"
                );
                Ok(name)
            })
            .collect::<Result<Vec<_>>>()?;
        let mut config = ResolverConfig::default();
        config.engine.timeout_ms = 1_500;
        config.engine.query_budget_ms = 2_500;
        config.engine.max_attempts_per_server = 1;
        config.cache.hot_capacity = 1024;
        config.cache.warm_capacity = 4096;
        config.max_prefetch_per_tick = 0;
        config.audit_exchanges_per_second = 0;
        let mut encrypted = None;
        for (i, upstream) in upstreams.split(',').enumerate() {
            ensure!(i < 8, "CRONEL_DNS_UPSTREAMS accepts up to eight upstreams");
            let upstream = recurse_x::config::parse_upstream(upstream.trim())
                .with_context(|| format!("invalid DNS upstream at position {}", i + 1))?;
            upstream.validate()?;
            let tls = !matches!(upstream.endpoint.proto, Proto::Udp | Proto::Tcp);
            ensure!(
                encrypted.is_none_or(|previous| previous == tls),
                "DNS upstreams must all use the same plaintext or encrypted policy"
            );
            encrypted = Some(tls);
            config.engine.forwarders.push(upstream);
        }
        config.dns.privacy.max_upstreams = config.engine.forwarders.len();
        if encrypted == Some(true) {
            config.dns.privacy.encrypted_only = true;
            config.engine.forwarder_roots = if let Some(path) = ca {
                ensure!(!path.trim().is_empty(), "CRONEL_DNS_CA_FILE is empty");
                crate::core::transport::load_trusted_roots(path)
                    .context("read CRONEL_DNS_CA_FILE")?
            } else {
                crate::system_roots()?
            };
        } else {
            ensure!(
                ca.is_none(),
                "CRONEL_DNS_CA_FILE requires encrypted DNS upstreams"
            );
        }
        Ok(Self {
            zones,
            resolver: Resolver::new(config),
        })
    }

    fn from_env() -> Result<Option<Self>> {
        fn setting(key: &str) -> Result<Option<String>> {
            match std::env::var(key) {
                Ok(value) => Ok(Some(value)),
                Err(std::env::VarError::NotPresent) => Ok(None),
                Err(std::env::VarError::NotUnicode(_)) => bail!("{key} must be valid UTF-8"),
            }
        }
        let zones = setting("CRONEL_DNS_ZONES")?;
        let upstreams = setting("CRONEL_DNS_UPSTREAMS")?;
        let ca = setting("CRONEL_DNS_CA_FILE")?;
        match (zones, upstreams) {
            (None, None) if ca.is_none() => Ok(None),
            (Some(zones), Some(upstreams)) => {
                Ok(Some(Self::new(&zones, &upstreams, ca.as_deref())?))
            }
            _ => bail!("set CRONEL_DNS_ZONES and CRONEL_DNS_UPSTREAMS together"),
        }
    }

    fn matches(&self, name: &Name) -> bool {
        name.label_count() > 1
            && !os_zone(name)
            && self.zones.iter().any(|zone| name.is_subdomain_of(zone))
    }

    async fn lookup(&self, name: Name, deadline: Instant) -> Result<Vec<IpAddr>> {
        let resolver = self.resolver.clone();
        timeout_at(deadline, async move {
            let slot = FORWARD_WORKERS.acquire().await?;
            let worker = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                let mut addresses = Vec::new();
                let mut failure = None;
                for rr_type in [RrType::A, RrType::AAAA] {
                    match resolver.resolve(&name, rr_type) {
                        Ok(response) if response.rcode == Rcode::NOERROR => {
                            addresses.extend(response.answers.into_iter().filter_map(|rr| {
                                match rr.rdata {
                                    RData::A(ip) => Some(IpAddr::V4(ip)),
                                    RData::Aaaa(ip) => Some(IpAddr::V6(ip)),
                                    _ => None,
                                }
                            }));
                        }
                        Ok(response) if response.rcode == Rcode::NXDOMAIN => break,
                        Ok(response) => {
                            failure = Some(anyhow!("DNS upstream returned {:?}", response.rcode))
                        }
                        Err(error) => failure = Some(anyhow::Error::new(error)),
                    }
                }
                if addresses.is_empty()
                    && let Some(error) = failure
                {
                    return Err(error);
                }
                Ok(addresses)
            });
            worker.await?
        })
        .await
        .context("DNS forwarding deadline exceeded")?
    }
}

fn os_zone(name: &Name) -> bool {
    static ZONES: OnceLock<[Name; 2]> = OnceLock::new();
    ZONES
        .get_or_init(|| {
            [
                Name::from_ascii("local").unwrap(),
                Name::from_ascii("localhost").unwrap(),
            ]
        })
        .iter()
        .any(|zone| name.is_subdomain_of(zone))
}

fn dns_route() -> Result<Option<&'static DnsRoute>> {
    DNS_ROUTE
        .get_or_init(|| DnsRoute::from_env().map_err(|error| format!("{error:#}")))
        .as_ref()
        .map(Option::as_ref)
        .map_err(|error| anyhow!("DNS configuration: {error}"))
}

/// Validates and initializes the process-wide DNS policy from the environment.
/// Changes to the environment take effect after restarting the process.
pub fn validate_dns_environment() -> Result<()> {
    dns_route().map(|_| ())
}

/// Resolves `host` to IPv4 and IPv6 addresses using the process DNS policy.
pub async fn resolve_host(host: &str) -> Result<Vec<IpAddr>> {
    Ok(resolve_socket_addrs(host, 0)
        .await?
        .into_iter()
        .map(|addr| addr.ip())
        .collect())
}

/// Resolves `host:port` to a socket address, preferring IPv4.
pub async fn resolve_socket_addr(host: &str, port: u16) -> Result<SocketAddr> {
    let addrs = resolve_socket_addrs(host, port).await?;
    addrs
        .iter()
        .find(|ip| ip.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| anyhow!("no address records for {host}"))
}

pub(crate) async fn resolve_socket_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let host = host.trim();
    let name = host.strip_suffix('.').unwrap_or(host);
    ensure!(!name.is_empty(), "empty host name");
    let literal = name
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(name);
    if let Ok(ip) = literal.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    if literal.contains('%')
        && let Ok(addr) = format!("[{literal}]:{port}").parse::<std::net::SocketAddrV6>()
    {
        return Ok(vec![addr.into()]);
    }
    if name.eq_ignore_ascii_case("localhost") {
        return Ok(vec![
            (Ipv4Addr::LOCALHOST, port).into(),
            (Ipv6Addr::LOCALHOST, port).into(),
        ]);
    }
    let deadline = Instant::now() + LOOKUP_TIMEOUT;
    let route = dns_route()?;
    let mut addresses = if let Some(route) = route
        && name.contains('.')
        && let Ok(name) = Name::from_ascii(host)
        && route.matches(&name)
    {
        route
            .lookup(name, deadline)
            .await
            .with_context(|| format!("Recurse-X lookup for {host}"))?
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect()
    } else {
        system_lookup(host.to_owned(), port, deadline).await?
    };
    let mut seen = std::collections::HashSet::new();
    addresses.retain(|addr| seen.insert(*addr));
    ensure!(!addresses.is_empty(), "no address records for {host}");
    Ok(addresses)
}

async fn system_lookup(host: String, port: u16, deadline: Instant) -> Result<Vec<SocketAddr>> {
    timeout_at(deadline, async {
        let slot = SYSTEM_WORKERS.acquire().await?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            (host.as_str(), port)
                .to_socket_addrs()
                .map(|addrs| addrs.collect())
                .with_context(|| format!("system lookup for {host}"))
        })
        .await?
    })
    .await
    .context("system DNS deadline exceeded")?
}

/// Splits `host:port`, accepting `[v6]:port` and a missing port.
pub fn split_host_port(input: &str, default_port: u16) -> Result<(String, u16)> {
    let input = input.trim();
    if input.is_empty() {
        bail!("empty address");
    }
    if let Some(rest) = input.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("unterminated IPv6 literal in {input}"))?;
        ensure!(host.contains(':'), "expected an IPv6 literal in {input}");
        let port = if tail.is_empty() {
            default_port
        } else {
            tail.strip_prefix(':')
                .and_then(|port| port.parse().ok())
                .ok_or_else(|| anyhow!("invalid port in {input}"))?
        };
        return Ok((host.to_string(), port));
    }
    match input.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Ok((
            host.to_string(),
            port.parse()
                .with_context(|| format!("invalid port in {input}"))?,
        )),
        _ => Ok((input.to_string(), default_port)),
    }
}

/// Resolves `host:port` or a bare host to a socket address.
pub async fn resolve_endpoint(endpoint: &str, default_port: u16) -> Result<SocketAddr> {
    let (host, port) = split_host_port(endpoint, default_port)?;
    resolve_socket_addr(&host, port).await
}

/// Keep the original hostname for TLS. Stagger TCP attempts across both
/// address families so a stale record cannot consume the handshake deadline.
pub(crate) async fn connect_tcp_endpoint(
    endpoint: &str,
    default_port: u16,
) -> Result<tokio::net::TcpStream> {
    let (host, port) = split_host_port(endpoint, default_port)?;
    connect_tcp_host(&host, port).await
}

pub(crate) async fn connect_tcp_host(host: &str, port: u16) -> Result<tokio::net::TcpStream> {
    let addresses = resolve_socket_addrs(host, port).await?;
    Ok(connect_tcp_addresses(&addresses, true).await?)
}

pub(crate) fn ordered_addresses(
    addresses: &[SocketAddr],
    prefer_v4: bool,
) -> impl Iterator<Item = &SocketAddr> {
    let mut preferred = addresses.iter().filter(move |a| a.is_ipv4() == prefer_v4);
    let mut other = addresses.iter().filter(move |a| a.is_ipv4() != prefer_v4);
    let mut alternate = false;
    std::iter::from_fn(move || {
        alternate = !alternate;
        if alternate {
            preferred.next().or_else(|| other.next())
        } else {
            other.next().or_else(|| preferred.next())
        }
    })
}

/// Stagger the two address families, keeping at most two sockets in flight.
pub(crate) async fn connect_tcp_addresses(
    addresses: &[SocketAddr],
    prefer_v4: bool,
) -> std::io::Result<tokio::net::TcpStream> {
    use std::io::{Error, ErrorKind};
    if let [address] = addresses {
        return timeout(
            Duration::from_secs(4),
            tokio::net::TcpStream::connect(address),
        )
        .await?;
    }
    let mut candidates = ordered_addresses(addresses, prefer_v4).peekable();
    let mut next = Some(
        candidates
            .next()
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "no TCP addresses"))?,
    );
    let mut attempts = FuturesUnordered::new();
    loop {
        if let Some(addr) = next.take() {
            attempts.push(async move {
                timeout(Duration::from_secs(4), tokio::net::TcpStream::connect(addr))
                    .await
                    .map_err(Error::from)?
            });
        }
        tokio::select! {
            Some(result) = attempts.next() => match result {
                Ok(stream) => return Ok(stream),
                Err(error) if candidates.peek().is_none() && attempts.is_empty() => return Err(error),
                Err(_) => next = candidates.next(),
            },
            _ = tokio::time::sleep(Duration::from_millis(250)), if candidates.peek().is_some() && attempts.len() < 2 => next = candidates.next(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_host_ports() {
        assert_eq!(
            split_host_port("example.com:443", 80).unwrap(),
            ("example.com".into(), 443)
        );
        assert_eq!(
            split_host_port("example.com", 80).unwrap(),
            ("example.com".into(), 80)
        );
        assert_eq!(
            split_host_port("[::1]:9000", 80).unwrap(),
            ("::1".into(), 9000)
        );
        assert_eq!(split_host_port("::1", 80).unwrap(), ("::1".into(), 80));
        assert!(split_host_port("example.com:notaport", 80).is_err());
        for invalid in ["[::1]:", "[::1]443", "[example.com]:443"] {
            assert!(split_host_port(invalid, 80).is_err());
        }
    }

    #[tokio::test]
    async fn literals_skip_the_resolver() {
        assert_eq!(
            resolve_host("127.0.0.1").await.unwrap(),
            vec![IpAddr::from([127, 0, 0, 1])]
        );
        assert_eq!(
            resolve_host("localhost").await.unwrap()[0],
            IpAddr::from([127, 0, 0, 1])
        );
    }

    #[tokio::test]
    async fn tcp_falls_back_past_two_unreachable_candidates() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let unavailable = SocketAddr::new(address.ip(), 0);
        let socket = connect_tcp_addresses(&[unavailable, unavailable, address], true)
            .await
            .unwrap();
        assert_eq!(socket.peer_addr().unwrap(), address);
        assert!(
            connect_tcp_addresses(&[unavailable, unavailable], false)
                .await
                .is_err()
        );
        assert_eq!(
            connect_tcp_addresses(&[], false).await.unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }

    #[tokio::test]
    async fn tcp_tries_ipv6_after_the_first_localhost_address_fails() {
        let Ok(listener) = tokio::net::TcpListener::bind("[::1]:0").await else {
            return;
        };
        let socket = connect_tcp_endpoint("localhost", listener.local_addr().unwrap().port())
            .await
            .unwrap();
        assert!(socket.peer_addr().unwrap().is_ipv6());
    }

    #[test]
    fn routes_only_complete_dns_labels_to_explicit_upstreams() {
        let route = DnsRoute::new("Corp.Example.,internal", "127.0.0.1:5353", None).unwrap();
        for host in ["corp.example", "child.CORP.example.", "db.internal"] {
            assert!(route.matches(&Name::from_ascii(host).unwrap()), "{host}");
        }
        for host in [
            "othercorp.example",
            "corp.example.invalid",
            "internal",
            "printer.local",
            "host.localhost",
        ] {
            assert!(!route.matches(&Name::from_ascii(host).unwrap()), "{host}");
        }
        for zones in [
            ".",
            "*,corp.example",
            "local",
            "printer.local",
            "corp.example,",
        ] {
            assert!(DnsRoute::new(zones, "127.0.0.1", None).is_err(), "{zones}");
        }
        assert!(
            DnsRoute::new(
                "corp.example",
                "tls://127.0.0.1#dns.example,127.0.0.1",
                None
            )
            .is_err()
        );
        assert!(DnsRoute::new("corp.example", "tls://127.0.0.1", None).is_err());
    }

    #[tokio::test]
    async fn forwards_truncated_udp_over_tcp_and_reuses_a_and_aaaa_cache() {
        use recurse_x::{Record, RrClass, message::Message};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, UdpSocket};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let socket = UdpSocket::bind(endpoint).await.unwrap();
        let udp = tokio::spawn(async move {
            let mut buf = [0; 1500];
            for _ in 0..3 {
                let (n, client) = socket.recv_from(&mut buf).await.unwrap();
                let query = Message::parse(&buf[..n]).unwrap();
                let mut response = query.error_response(Rcode::NOERROR);
                response.flags.tc = true;
                socket
                    .send_to(&response.to_bytes().unwrap(), client)
                    .await
                    .unwrap();
            }
        });
        let tcp = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let n = socket.read_u16().await.unwrap() as usize;
                let mut buf = vec![0; n];
                socket.read_exact(&mut buf).await.unwrap();
                let query = Message::parse(&buf).unwrap();
                let question = query.question().unwrap();
                let nonexistent = Name::from_ascii("missing.corp.example").unwrap();
                let mut response = query.error_response(if question.qname == nonexistent {
                    Rcode::NXDOMAIN
                } else {
                    Rcode::NOERROR
                });
                if response.flags.rcode == Rcode::NOERROR {
                    let target = Name::from_ascii("backend.corp.example").unwrap();
                    response.answers.push(Record {
                        name: question.qname.clone(),
                        rr_type: RrType::CNAME,
                        class: RrClass::IN,
                        ttl: 60,
                        rdata: RData::Cname(target.clone()),
                    });
                    let rdata = match question.qtype {
                        RrType::A => RData::A(Ipv4Addr::new(192, 0, 2, 5)),
                        RrType::AAAA => RData::Aaaa("2001:db8::5".parse().unwrap()),
                        other => panic!("unexpected DNS question {other}"),
                    };
                    response.answers.push(Record {
                        name: target,
                        rr_type: question.qtype,
                        class: RrClass::IN,
                        ttl: 60,
                        rdata,
                    });
                }
                let bytes = response.to_bytes().unwrap();
                socket.write_u16(bytes.len() as u16).await.unwrap();
                socket.write_all(&bytes).await.unwrap();
            }
        });

        let route = DnsRoute::new("corp.example", &endpoint.to_string(), None).unwrap();
        let lookup = |name| {
            route.lookup(
                Name::from_ascii(name).unwrap(),
                Instant::now() + LOOKUP_TIMEOUT,
            )
        };
        assert!(lookup("missing.corp.example").await.unwrap().is_empty());
        let expected = [
            "192.0.2.5".parse::<IpAddr>().unwrap(),
            "2001:db8::5".parse().unwrap(),
        ];
        assert_eq!(lookup("alias.corp.example").await.unwrap(), expected);
        timeout(Duration::from_secs(1), udp).await.unwrap().unwrap();
        timeout(Duration::from_secs(1), tcp).await.unwrap().unwrap();
        assert_eq!(lookup("alias.corp.example").await.unwrap(), expected);
    }

    #[tokio::test]
    async fn dot_checks_the_configured_hostname_against_the_ca() {
        use crate::core::transport::{accept_tls, boxed_stream, new_server_tls_config};
        use recurse_x::{Record, RrClass, message::Message};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::task::JoinSet;
        use tokio_util::task::AbortOnDropHandle;

        let cert =
            rcgen::generate_simple_self_signed(vec!["resolver.corp.example".into()]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        use crate::proto::base64::encode_pem;
        std::fs::write(&cert_path, encode_pem("CERTIFICATE", cert.cert.der())).unwrap();
        std::fs::write(
            &key_path,
            encode_pem("PRIVATE KEY", &cert.signing_key.serialize_der()),
        )
        .unwrap();
        let ca = cert_path.to_str().unwrap();
        let acceptor = new_server_tls_config(ca, key_path.to_str().unwrap(), "").unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut sessions = JoinSet::new();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                sessions.spawn(async move {
                    let Ok(mut stream) = accept_tls(boxed_stream(stream), acceptor).await else {
                        return;
                    };
                    while let Ok(n) = stream.read_u16().await {
                        let mut buf = vec![0; n as usize];
                        stream.read_exact(&mut buf).await.unwrap();
                        let query = Message::parse(&buf).unwrap();
                        let question = query.question().unwrap();
                        let mut response = query.error_response(Rcode::NOERROR);
                        if question.qtype == RrType::A {
                            response.answers.push(Record {
                                name: question.qname.clone(),
                                rr_type: RrType::A,
                                class: RrClass::IN,
                                ttl: 60,
                                rdata: RData::A(Ipv4Addr::new(192, 0, 2, 8)),
                            });
                        }
                        let bytes = response.to_bytes().unwrap();
                        stream.write_u16(bytes.len() as u16).await.unwrap();
                        stream.write_all(&bytes).await.unwrap();
                        stream.flush().await.unwrap();
                    }
                });
            }
        }));

        let route = |identity| {
            DnsRoute::new(
                "corp.example",
                &format!("tls://{endpoint}#{identity}"),
                Some(ca),
            )
            .unwrap()
        };
        let name = Name::from_ascii("service.corp.example").unwrap();
        let valid = route("resolver.corp.example")
            .lookup(name.clone(), Instant::now() + LOOKUP_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(valid, [IpAddr::from([192, 0, 2, 8])]);
        assert!(
            route("wrong.corp.example")
                .lookup(name, Instant::now() + LOOKUP_TIMEOUT)
                .await
                .is_err()
        );
        server.abort();
    }

    /// Network-dependent: `cargo test --lib resolves_a_public_name -- --ignored`.
    #[tokio::test]
    #[ignore = "requires outbound DNS"]
    async fn resolves_a_public_name() {
        let addrs = resolve_host("example.com").await.unwrap();
        assert!(!addrs.is_empty());
    }
}
