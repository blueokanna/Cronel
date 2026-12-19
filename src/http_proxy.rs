//! Environment-selected forward proxies for the bounded HTTPS client.
//!
//! HTTPS_PROXY takes precedence over ALL_PROXY. NO_PROXY covers domains,
//! IPs, CIDRs and optional ports. No PAC/WPAD or desktop proxy discovery.
//! Basic credentials travel in cleartext to an explicitly HTTP proxy.

use anyhow::{Result, anyhow, bail, ensure};
use courierust::courierust_http::uri::Url;
use std::{env, fmt, net::IpAddr};

pub(super) struct Proxy {
    secure: bool,
    host: String,
    port: u16,
    authorization: Option<String>,
}

impl Proxy {
    pub(crate) fn secure(&self) -> bool {
        self.secure
    }

    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn authorization(&self) -> Option<&str> {
        self.authorization.as_deref()
    }
}

impl fmt::Debug for Proxy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Proxy")
            .field("secure", &self.secure)
            .field("host", &self.host)
            .field("port", &self.port)
            .field(
                "authorization",
                &self.authorization.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

pub(super) fn for_url(url: &Url) -> Result<Option<Proxy>> {
    // Preserve the previous matcher's CGI safeguard.
    if env::var_os("REQUEST_METHOD").is_some() {
        return Ok(None);
    }
    select(url, |name| env::var_os(name))
}

fn select(url: &Url, get: impl Fn(&str) -> Option<std::ffi::OsString>) -> Result<Option<Proxy>> {
    let no_proxy = get("NO_PROXY")
        .or_else(|| get("no_proxy"))
        .unwrap_or_default();
    if no_proxy
        .to_string_lossy()
        .split(',')
        .any(|entry| matches(entry, &url.host, url.port))
    {
        return Ok(None);
    }
    for name in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        if let Some(value) = get(name).filter(|value| !value.is_empty()) {
            let raw = value
                .to_str()
                .ok_or_else(|| anyhow!("invalid HTTPS proxy encoding"))?;
            return parse(raw).map(Some);
        }
    }
    Ok(None)
}

pub(super) fn parse(raw: &str) -> Result<Proxy> {
    let raw = raw.trim();
    ensure!(
        !raw.contains(['#', '?', '\\']) && !raw.bytes().any(|b| b <= b' ' || b == 127),
        "invalid HTTPS proxy URL"
    );
    let absolute;
    let address = if raw.contains("://") {
        raw
    } else {
        absolute = format!("http://{raw}");
        &absolute
    };
    let url = Url::parse(address).map_err(|_| anyhow!("invalid or unsupported HTTPS proxy URL"))?;
    ensure!(
        url.path_and_query.as_str() == "/" && super::valid_host(&url.host),
        "invalid HTTPS proxy address"
    );

    let authorization = url
        .userinfo
        .as_deref()
        .map(proxy_authorization)
        .transpose()?;
    Ok(Proxy {
        secure: url.scheme == "https",
        host: url.host,
        port: url.port,
        authorization,
    })
}

fn proxy_authorization(userinfo: &str) -> Result<String> {
    let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    let mut credentials = percent_decode(user)?;
    ensure!(!credentials.contains(&b':'), "invalid HTTPS proxy username");
    credentials.push(b':');
    credentials.extend(percent_decode(password)?);
    Ok(format!(
        "Basic {}",
        crate::proto::base64::encode(&credentials)
    ))
}

fn percent_decode(value: &str) -> Result<Vec<u8>> {
    let mut decoded = Vec::with_capacity(value.len());
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            decoded.push(byte);
            continue;
        }
        let high = bytes.next().and_then(hex_value);
        let low = bytes.next().and_then(hex_value);
        match (high, low) {
            (Some(high), Some(low)) => decoded.push((high << 4) | low),
            _ => bail!("invalid HTTPS proxy credentials"),
        }
    }
    Ok(decoded)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn matches(entry: &str, host: &str, port: u16) -> bool {
    let entry = entry.trim();
    if entry.is_empty() {
        return false;
    }
    if entry == "*" {
        return true;
    }
    if let Some((network, prefix)) = entry.split_once('/') {
        let Ok(prefix) = prefix.parse::<u32>() else {
            return false;
        };
        return match (network.parse::<IpAddr>(), host.parse::<IpAddr>()) {
            (Ok(IpAddr::V4(net)), Ok(IpAddr::V4(ip))) => {
                (net.to_bits() ^ ip.to_bits()).leading_zeros() >= prefix
            }
            (Ok(IpAddr::V6(net)), Ok(IpAddr::V6(ip))) => {
                (net.to_bits() ^ ip.to_bits()).leading_zeros() >= prefix
            }
            _ => false,
        };
    }
    let name = match entry.rsplit_once(':') {
        Some((name, p)) if !name.contains(':') || name.ends_with(']') => {
            if p.parse::<u16>() != Ok(port) {
                return false;
            }
            name
        }
        _ => entry,
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        let name = name
            .strip_prefix('[')
            .and_then(|n| n.strip_suffix(']'))
            .unwrap_or(name);
        return name.parse::<IpAddr>() == Ok(ip);
    }
    let name = name
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    !name.is_empty()
        && host
            .strip_suffix(&name)
            .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_redacts_proxy_credentials() {
        let proxy = parse("https://alice:p%40ss@example.test:8443/").unwrap();
        assert!(proxy.secure());
        assert_eq!(proxy.host(), "example.test");
        assert_eq!(proxy.port(), 8443);
        assert_eq!(proxy.authorization(), Some("Basic YWxpY2U6cEBzcw=="));
        let debug = format!("{proxy:?}");
        assert!(!debug.contains("alice"));
        assert!(!debug.contains("p%40ss"));
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn matches_no_proxy_domains_and_ports() {
        assert!(matches("example.test", "api.example.test", 443));
        assert!(matches(".example.test:443", "example.test", 443));
        assert!(!matches("example.test:8443", "api.example.test", 443));
        assert!(matches("[::1]", "::1", 443));
        assert!(matches("*", "anything.test", 443));
        assert!(!matches("ample.test", "example.test", 443));
    }

    #[test]
    fn prefers_https_proxy_and_honors_bypass_before_parsing() {
        let url = Url::parse("https://api.example.test/").unwrap();
        let proxy = select(&url, |key| match key {
            "https_proxy" => Some("https://proxy.test".into()),
            "ALL_PROXY" => Some("other.test:8080".into()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        assert!(proxy.secure());
        assert_eq!((proxy.host(), proxy.port()), ("proxy.test", 443));
        assert!(
            select(&url, |key| match key {
                "HTTPS_PROXY" => Some("socks5://proxy.test".into()),
                "no_proxy" => Some("localhost, .EXAMPLE.test".into()),
                _ => None,
            })
            .unwrap()
            .is_none()
        );
        let proxy = select(&url, |key| {
            (key == "all_proxy").then(|| "proxy.test:3128".into())
        })
        .unwrap()
        .unwrap();
        assert!(!proxy.secure());
        assert_eq!(proxy.port(), 3128);
    }

    #[test]
    fn bypasses_only_matching_ip_addresses_and_networks() {
        assert!(matches("192.0.2.0/24", "192.0.2.42", 443));
        assert!(!matches("192.0.2.0/24", "192.0.3.42", 443));
        assert!(matches("2001:db8::/32", "2001:db8::1", 443));
        assert!(!matches("[::1]:bad", "::1", 443));
        assert!(!matches("0.2.42", "192.0.2.42", 443));
    }

    #[test]
    fn rejects_invalid_proxies_without_disclosing_credentials() {
        for raw in [
            "http://proxy.test/base",
            "http://user%ZZ:secret@proxy.test",
            "https://user:secret#@proxy.test",
            "socks5://user:secret@proxy.test",
        ] {
            let error = parse(raw).unwrap_err();
            assert!(!format!("{error:#}").contains("secret"));
        }
    }
}
