//! Shared DNS cache and bounded recursive lookups with a system resolver fallback.

use anyhow::{Context, Result, anyhow, bail};
use futures_util::{StreamExt, stream::FuturesUnordered};
use recurse_x::{Name, Resolver, ResolverConfig};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout, timeout_at};

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
static RECURSIVE_WORKERS: Semaphore = Semaphore::const_new(4);

fn resolver() -> &'static Resolver {
    static RESOLVER: OnceLock<Resolver> = OnceLock::new();
    RESOLVER.get_or_init(|| Resolver::new(build_config()))
}

fn build_config() -> ResolverConfig {
    let mut config = ResolverConfig::default();
    config.engine.timeout_ms = 1_200;
    config.engine.query_budget_ms = 1_500;
    config.engine.max_attempts_per_server = 1;

    for server in system_nameservers() {
        let text = match server {
            IpAddr::V4(ip) => format!("{ip}"),
            IpAddr::V6(ip) => format!("[{ip}]"),
        };
        match recurse_x::config::parse_upstream(&text) {
            Ok(forwarder) => config.engine.forwarders.push(forwarder),
            Err(err) => tracing::debug!(%server, error = %err, "ignoring nameserver"),
        }
    }
    if config.engine.forwarders.is_empty() {
        tracing::debug!("no system nameserver found; resolving from the root");
    } else {
        tracing::debug!(
            count = config.engine.forwarders.len(),
            "resolving through system nameservers"
        );
    }
    config
}

fn system_nameservers() -> Vec<IpAddr> {
    #[cfg(unix)]
    {
        resolv_conf_servers()
    }
    #[cfg(windows)]
    {
        registry_servers()
    }
    #[cfg(not(any(unix, windows)))]
    {
        Vec::new()
    }
}

#[cfg(unix)]
fn resolv_conf_servers() -> Vec<IpAddr> {
    let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver "))
        .filter_map(|addr| IpAddr::from_str(addr.trim()).ok())
        .collect()
}

#[cfg(windows)]
fn registry_servers() -> Vec<IpAddr> {
    const KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
    let Ok(output) = std::process::Command::new("reg")
        .args(["query", KEY, "/s"])
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut servers: Vec<IpAddr> = Vec::new();
    for line in text.lines() {
        let Some((name, value)) = line.split_once("REG_SZ") else {
            continue;
        };
        let name = name.trim();
        if name != "NameServer" && name != "DhcpNameServer" {
            continue;
        }
        for token in value.split([' ', ',', ';']) {
            if let Ok(ip) = IpAddr::from_str(token.trim())
                && !servers.contains(&ip)
            {
                servers.push(ip);
            }
        }
    }
    servers
}

/// Resolves `host` to its addresses, following CNAME/DNAME chains.
///
/// Literal IPv4/IPv6 addresses and `localhost` never touch the network.
pub async fn resolve_host(host: &str) -> Result<Vec<IpAddr>> {
    let host = host.trim().trim_end_matches('.');
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if host.is_empty() {
        bail!("empty host name");
    }

    if let Ok(ip) = IpAddr::from_str(host) {
        return Ok(vec![ip]);
    }
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(vec![
            IpAddr::from([127, 0, 0, 1]),
            IpAddr::from([0u16, 0, 0, 0, 0, 0, 0, 1]),
        ]);
    }

    let name = Name::from_ascii(host).map_err(|e| anyhow!("invalid host name {host}: {e}"))?;
    let deadline = Instant::now() + LOOKUP_TIMEOUT;

    let degraded_until = *DEGRADED_UNTIL.lock().unwrap_or_else(|e| e.into_inner());
    if degraded_until.is_none_or(|until| until <= Instant::now())
        && let Ok(slot) = RECURSIVE_WORKERS.try_acquire()
    {
        let lookup = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            resolver().resolve_addresses(&name)
        });
        match timeout(Duration::from_secs(3), lookup).await {
            Ok(Ok(addrs)) if !addrs.is_empty() => return Ok(addrs),
            Ok(Err(err)) => tracing::debug!(%host, error = %err, "dns worker failed"),
            _ => {
                *DEGRADED_UNTIL.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(Instant::now() + DEGRADED_WINDOW)
            }
        }
    }

    tracing::debug!(%host, "resolving through the system stub resolver");
    let system: Vec<IpAddr> = timeout_at(deadline, tokio::net::lookup_host((host, 0u16)))
        .await
        .with_context(|| format!("dns lookup for {host} timed out"))?
        .with_context(|| format!("system lookup for {host}"))?
        .map(|addr| addr.ip())
        .collect();
    if system.is_empty() {
        bail!("no address records for {host}");
    }
    Ok(system)
}

/// How long the recursive resolver is skipped after it produced nothing.
const DEGRADED_WINDOW: Duration = Duration::from_secs(60);

static DEGRADED_UNTIL: Mutex<Option<Instant>> = Mutex::new(None);

/// Resolves `host:port` to a socket address, preferring IPv4.
///
/// IPv4 is tried first because a v6-first choice fails on hosts with a broken
/// v6 route, which is common on the machines Cronel is deployed to.
pub async fn resolve_socket_addr(host: &str, port: u16) -> Result<SocketAddr> {
    let addrs = resolve_host(host).await?;
    let ip = addrs
        .iter()
        .find(|ip| ip.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| anyhow!("no address records for {host}"))?;
    Ok(SocketAddr::new(ip, port))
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
        let port = match tail.trim_start_matches(':') {
            "" => default_port,
            p => p
                .parse()
                .with_context(|| format!("invalid port in {input}"))?,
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
    let addresses: Vec<_> = resolve_host(&host)
        .await?
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect();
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
        return tokio::net::TcpStream::connect(address).await;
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

    /// Network-dependent: `cargo test --lib resolves_a_public_name -- --ignored`.
    #[tokio::test]
    #[ignore = "requires outbound DNS"]
    async fn resolves_a_public_name() {
        let addrs = resolve_host("example.com").await.unwrap();
        assert!(!addrs.is_empty());
    }
}
