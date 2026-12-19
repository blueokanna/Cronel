use super::server::{QuicConfig, parse_host_port};
use crate::core::transport::Protocol;
use anyhow::anyhow;
use nextjson::{NsonDeserialize, NsonSerialize};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, NsonSerialize, NsonDeserialize)]
pub struct ClientConfig {
    #[njson(default)]
    pub cloudflare: Option<crate::cloudflare::Config>,
    #[njson(default = "default_server")]
    pub server: String,

    #[njson(default)]
    pub user: String,

    #[njson(default, rename = "agentId", alias = "agent_id")]
    pub agent_id: String,

    #[njson(default)]
    pub auth: AuthConfig,

    #[njson(default)]
    pub transport: TransportConfig,

    #[njson(default)]
    pub tunnels: Vec<TunnelConfig>,

    #[njson(
        default = "default_udp_packet_size",
        rename = "udpPacketSize",
        alias = "udp_packet_size"
    )]
    pub udp_packet_size: usize,

    #[njson(default)]
    pub log: super::LogConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, NsonSerialize, NsonDeserialize, Default)]
pub struct AuthConfig {
    #[njson(default = "default_auth_type", rename = "type", alias = "auth_type")]
    pub auth_type: String,
    #[njson(default)]
    pub token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, NsonSerialize, NsonDeserialize)]
pub struct TransportConfig {
    #[njson(default = "default_protocol")]
    pub protocol: String,

    /// One verified stream transport to try if the UDP dial is unavailable.
    #[njson(default, rename = "fallbackProtocol", alias = "fallback_protocol")]
    pub fallback_protocol: Option<String>,

    #[njson(
        default = "default_pool_count",
        rename = "poolCount",
        alias = "pool_count"
    )]
    pub pool_count: i32,

    #[njson(default = "default_tcp_mux", rename = "tcpMux", alias = "tcp_mux")]
    pub tcp_mux: bool,

    #[njson(
        default = "default_mux_keepalive_secs",
        rename = "muxKeepaliveSecs",
        alias = "mux_keepalive_secs"
    )]
    pub mux_keepalive_secs: i64,

    #[njson(
        default = "default_tcp_keepalive_idle",
        rename = "tcpKeepaliveIdle",
        alias = "tcp_keepalive_idle"
    )]
    pub tcp_keepalive_idle: u64,

    #[njson(
        default = "default_tcp_keepalive_interval",
        rename = "tcpKeepaliveInterval",
        alias = "tcp_keepalive_interval"
    )]
    pub tcp_keepalive_interval: u64,

    #[njson(
        default = "default_heartbeat_interval",
        rename = "heartbeatInterval",
        alias = "heartbeat_interval"
    )]
    pub heartbeat_interval: i64,
    #[njson(
        default = "default_heartbeat_timeout",
        rename = "heartbeatTimeout",
        alias = "heartbeat_timeout"
    )]
    pub heartbeat_timeout: i64,
    #[njson(default)]
    pub quic: QuicConfig,

    #[njson(default = "default_ws_path", rename = "wsPath", alias = "ws_path")]
    pub ws_path: String,

    #[njson(default, rename = "wsTrustedCaFile", alias = "ws_trusted_ca_file")]
    pub ws_trusted_ca_file: String,

    #[njson(default, rename = "cloudflareAccess", alias = "cloudflare_access")]
    pub cloudflare_access: Option<CloudflareAccess>,

    /// WSS edge authentication headers mapped to process environment variables.
    #[njson(default, rename = "wsHeaderEnv")]
    pub ws_header_env: std::collections::BTreeMap<String, String>,

    #[njson(default)]
    pub tls: ClientTlsConfig,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            protocol: default_protocol(),
            fallback_protocol: None,
            pool_count: default_pool_count(),
            tcp_mux: default_tcp_mux(),
            mux_keepalive_secs: default_mux_keepalive_secs(),
            tcp_keepalive_idle: default_tcp_keepalive_idle(),
            tcp_keepalive_interval: default_tcp_keepalive_interval(),
            heartbeat_interval: default_heartbeat_interval(),
            heartbeat_timeout: default_heartbeat_timeout(),
            quic: QuicConfig::default(),
            ws_path: default_ws_path(),
            ws_trusted_ca_file: String::new(),
            cloudflare_access: None,
            ws_header_env: Default::default(),
            tls: ClientTlsConfig::default(),
        }
    }
}

impl TransportConfig {
    fn validate_ws_headers(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.ws_header_env.len() <= 8,
            "too many wsHeaderEnv entries"
        );
        let mut names = std::collections::HashSet::new();
        for (name, var) in &self.ws_header_env {
            let lower = name.to_ascii_lowercase();
            anyhow::ensure!(
                matches!(
                    lower.as_str(),
                    "authorization" | "api-key" | "ocp-apim-subscription-key"
                ) || lower.starts_with("x-"),
                "wsHeaderEnv requires an authentication header"
            );
            anyhow::ensure!(
                name.len() <= 64
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && names.insert(lower),
                "invalid or duplicate wsHeaderEnv header"
            );
            anyhow::ensure!(
                !var.is_empty() && var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "invalid wsHeaderEnv variable name"
            );
        }
        Ok(())
    }

    pub(crate) fn uses_yamux(&self, protocol: Protocol) -> bool {
        self.tcp_mux && protocol != Protocol::Quic
    }

    pub fn tcp_keepalive(&self) -> crate::core::net::TcpKeepaliveConfig {
        crate::core::net::TcpKeepaliveConfig::new(
            self.tcp_keepalive_idle,
            self.tcp_keepalive_interval,
        )
    }
}

#[derive(Clone, PartialEq, Eq, NsonSerialize, NsonDeserialize)]
pub struct CloudflareAccess {
    #[njson(rename = "clientId")]
    pub client_id: String,
    #[njson(rename = "clientSecret")]
    pub client_secret: String,
}

impl std::fmt::Debug for CloudflareAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudflareAccess").finish_non_exhaustive()
    }
}

impl CloudflareAccess {
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        for value in [&self.client_id, &self.client_secret] {
            if value.is_empty()
                || value.len() > 1024
                || !value.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(anyhow!(
                    "cloudflareAccess requires a valid clientId and clientSecret"
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, NsonSerialize, NsonDeserialize)]
pub struct ClientTlsConfig {
    #[njson(default = "default_tls_enable")]
    pub enable: bool,
    #[njson(default, rename = "certFile", alias = "cert_file")]
    pub cert_file: String,
    #[njson(default, rename = "keyFile", alias = "key_file")]
    pub key_file: String,
    #[njson(default, rename = "trustedCaFile", alias = "trusted_ca_file")]
    pub trusted_ca_file: String,
    #[njson(default, rename = "serverName", alias = "server_name")]
    pub server_name: String,
}

impl Default for ClientTlsConfig {
    fn default() -> Self {
        Self {
            enable: default_tls_enable(),
            cert_file: String::new(),
            key_file: String::new(),
            trusted_ca_file: String::new(),
            server_name: String::new(),
        }
    }
}

fn default_tls_enable() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, NsonSerialize, NsonDeserialize)]
pub struct TunnelConfig {
    pub name: String,

    pub protocol: String,

    #[njson(default)]
    pub service: String,

    #[njson(default, rename = "remotePort", alias = "remote_port")]
    pub remote_port: u16,

    #[njson(default)]
    pub domains: Vec<String>,

    #[njson(default)]
    pub locations: Vec<String>,

    #[njson(default, rename = "basicAuthUser", alias = "basic_auth_user")]
    pub basic_auth_user: String,
    #[njson(default, rename = "basicAuthPassword", alias = "basic_auth_password")]
    pub basic_auth_password: String,

    #[njson(default, rename = "hostHeaderRewrite", alias = "host_header_rewrite")]
    pub host_header_rewrite: String,

    #[njson(default)]
    pub transport: TunnelTransportConfig,

    #[njson(default)]
    pub plugin: Option<PluginConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, NsonSerialize, NsonDeserialize, Default)]
pub struct PluginConfig {
    #[njson(rename = "type", alias = "plugin_type")]
    pub plugin_type: String,

    #[njson(default)]
    pub service: String,

    #[njson(default, rename = "certFile", alias = "cert_file")]
    pub cert_file: String,
    #[njson(default, rename = "keyFile", alias = "key_file")]
    pub key_file: String,
    #[njson(default, rename = "hostHeaderRewrite", alias = "host_header_rewrite")]
    pub host_header_rewrite: String,

    #[njson(default)]
    pub username: String,
    #[njson(default)]
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, NsonSerialize, NsonDeserialize, Default)]
pub struct TunnelTransportConfig {
    #[njson(default)]
    pub bandwidth: f64,

    #[njson(
        default = "default_bandwidth_limit_side",
        rename = "bandwidthLimitSide",
        alias = "bandwidth_limit_side"
    )]
    pub bandwidth_limit_side: String,

    #[njson(
        default,
        rename = "proxyProtocolVersion",
        alias = "proxy_protocol_version"
    )]
    pub proxy_protocol_version: String,
}

fn default_bandwidth_limit_side() -> String {
    "client".into()
}

fn default_auth_type() -> String {
    "token".into()
}

fn default_protocol() -> String {
    "tcp".into()
}

fn default_pool_count() -> i32 {
    1
}

fn default_tcp_mux() -> bool {
    true
}

fn default_ws_path() -> String {
    crate::core::transport::CRONEL_WEBSOCKET_PATH.to_string()
}

fn default_mux_keepalive_secs() -> i64 {
    30
}

fn default_tcp_keepalive_idle() -> u64 {
    crate::core::net::DEFAULT_TCP_KEEPALIVE_IDLE_SECS
}

fn default_tcp_keepalive_interval() -> u64 {
    crate::core::net::DEFAULT_TCP_KEEPALIVE_INTERVAL_SECS
}

fn default_heartbeat_interval() -> i64 {
    -1
}

fn default_heartbeat_timeout() -> i64 {
    -1
}

fn default_udp_packet_size() -> usize {
    1500
}

fn default_server() -> String {
    "127.0.0.1:9527".into()
}

impl TunnelConfig {
    pub fn service_host_port(&self) -> anyhow::Result<(String, u16)> {
        let raw = self.service.trim();
        if raw.is_empty() {
            return Ok(("127.0.0.1".into(), 0));
        }
        let (host, port) = parse_host_port(raw, 0)
            .map_err(|e| anyhow!("tunnel `{}` invalid service: {e}", self.name))?;
        if port == 0 {
            return Err(anyhow!(
                "tunnel `{}` service must include a port (got {raw:?})",
                self.name
            ));
        }
        if host.is_empty() {
            return Err(anyhow!("tunnel `{}` service has empty host", self.name));
        }
        Ok((host, port))
    }

    pub fn has_plugin(&self) -> bool {
        matches!(
            self.plugin
                .as_ref()
                .map(|p| p.plugin_type.trim().is_empty()),
            Some(false)
        )
    }

    pub fn requires_local_service(&self) -> bool {
        !self.has_plugin()
    }
}

enum LoadMode {
    Runtime,
    Edit,
}

impl ClientConfig {
    pub fn load(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        Self::load_with(path, LoadMode::Runtime)
    }

    pub fn load_for_edit(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        Self::load_with(path, LoadMode::Edit)
    }

    fn load_with(path: impl AsRef<Path>, mode: LoadMode) -> anyhow::Result<Self> {
        let path = path.as_ref();
        let mut cfg: Self = match mode {
            LoadMode::Runtime => super::load_profile(path)?,
            LoadMode::Edit => {
                let source = super::read_config_file(path)?;
                super::env::reject_env_placeholders(&source)?;
                super::parse_profile(&source, path, false)?
            }
        };
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        if matches!(mode, LoadMode::Runtime) {
            cfg.resolve_paths(base);
        }
        cfg.complete();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn prepare_runtime(&mut self, config_path: &Path) {
        let base = config_path.parent().unwrap_or_else(|| Path::new("."));
        self.resolve_paths(base);
        self.complete();
    }

    fn resolve_paths(&mut self, base: &Path) {
        if let Some(config) = &mut self.cloudflare {
            config.resolve_paths(base);
        }
        self.transport.ws_trusted_ca_file =
            super::resolve_maybe_relative(base, &self.transport.ws_trusted_ca_file);
        let tls = &mut self.transport.tls;
        tls.cert_file = super::resolve_maybe_relative(base, &tls.cert_file);
        tls.key_file = super::resolve_maybe_relative(base, &tls.key_file);
        tls.trusted_ca_file = super::resolve_maybe_relative(base, &tls.trusted_ca_file);
        for t in &mut self.tunnels {
            if let Some(ref mut plugin) = t.plugin {
                plugin.cert_file = super::resolve_maybe_relative(base, &plugin.cert_file);
                plugin.key_file = super::resolve_maybe_relative(base, &plugin.key_file);
            }
        }
    }

    pub fn complete(&mut self) {
        // A QUIC profile with a stream fallback still needs its configured tcpMux.
        if self.protocol().ok() == Some(Protocol::Quic)
            && self.transport.fallback_protocol.is_none()
        {
            self.transport.tcp_mux = false;
            self.transport.tls.enable = true;
        }

        if !self.uses_yamux() {
            if self.transport.heartbeat_interval < 0 {
                self.transport.heartbeat_interval = 30;
            }
            if self.transport.heartbeat_timeout < 0 {
                self.transport.heartbeat_timeout = 90;
            }
        }

        if self.auth.auth_type.trim().is_empty() {
            self.auth.auth_type = default_auth_type();
        }

        if self.udp_packet_size == 0 {
            self.udp_packet_size = default_udp_packet_size();
        }

        if self.transport.tls.server_name.trim().is_empty()
            && let Ok(host) = self.server_host()
        {
            self.transport.tls.server_name = host.trim_matches(['[', ']']).to_owned();
        }

        self.transport.ws_path = crate::core::transport::normalize_ws_path(&self.transport.ws_path);
        for tunnel in &mut self.tunnels {
            tunnel.protocol = tunnel.protocol.trim().to_ascii_lowercase();
        }
        self.log.complete();
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        self.log.validate()?;
        if let Some(config) = &self.cloudflare {
            anyhow::ensure!(
                self.transport.fallback_protocol.is_none(),
                "transport.fallbackProtocol is unavailable in Cloudflare mode"
            );
            anyhow::ensure!(
                self.tunnels.is_empty(),
                "Cloudflare mode uses local ingress rules; remove [[tunnels]]"
            );
            return config.validate();
        }
        if self.server.trim().is_empty() {
            return Err(anyhow!("server is required (host:port)"));
        }
        let (host, port) = self
            .server_address()
            .map_err(|e| anyhow!("invalid server {:?}: {e}", self.server))?;
        if host.is_empty() {
            return Err(anyhow!("server host is empty"));
        }
        if port == 0 {
            return Err(anyhow!("server port must be > 0"));
        }
        let (protocol, _) = self.control_protocols()?;
        let tls = &self.transport.tls;
        if tls.enable || protocol == Protocol::Quic {
            anyhow::ensure!(
                tls.cert_file.trim().is_empty() == tls.key_file.trim().is_empty(),
                "transport.tls.certFile and keyFile must be configured together"
            );
            anyhow::ensure!(
                crate::core::tls::valid_server_name(&self.tls_server_name()),
                "invalid transport.tls.serverName"
            );
        }
        if self.transport.pool_count < 1 {
            return Err(anyhow!(
                "transport.poolCount must be >= 1, got {}",
                self.transport.pool_count
            ));
        }
        if self.udp_packet_size == 0 || self.udp_packet_size > 65535 {
            return Err(anyhow!(
                "udpPacketSize out of range: {}",
                self.udp_packet_size
            ));
        }
        if self.transport.heartbeat_timeout > 0
            && self.transport.heartbeat_interval > 0
            && self.transport.heartbeat_timeout < self.transport.heartbeat_interval
        {
            return Err(anyhow!(
                "heartbeatTimeout ({}) must be >= heartbeatInterval ({})",
                self.transport.heartbeat_timeout,
                self.transport.heartbeat_interval
            ));
        }
        let mut seen_names = std::collections::HashSet::new();
        for t in &self.tunnels {
            if t.name.trim().is_empty() {
                return Err(anyhow!("tunnel name is required"));
            }
            if !seen_names.insert(t.name.clone()) {
                return Err(anyhow!("duplicate tunnel name `{}`", t.name));
            }
            let proto = t.protocol.trim().to_ascii_lowercase();
            if !matches!(proto.as_str(), "tcp" | "udp" | "http" | "https") {
                return Err(anyhow!(
                    "tunnel `{}` unsupported protocol {:?}",
                    t.name,
                    t.protocol
                ));
            }
            if t.requires_local_service() && t.service.trim().is_empty() {
                return Err(anyhow!("tunnel `{}` requires a local service", t.name));
            }
            if t.has_plugin() && matches!(proto.as_str(), "udp" | "http") {
                return Err(anyhow!(
                    "tunnel `{}` cannot use a stream plugin with {proto}",
                    t.name
                ));
            }
            if !t.transport.bandwidth.is_finite() || t.transport.bandwidth < 0.0 {
                return Err(anyhow!(
                    "tunnel `{}` invalid bandwidth {}",
                    t.name,
                    t.transport.bandwidth
                ));
            }
            let side = t.transport.bandwidth_limit_side.trim().to_ascii_lowercase();
            if !side.is_empty() && side != "client" && side != "server" {
                return Err(anyhow!(
                    "tunnel `{}` invalid bandwidthLimitSide {:?}",
                    t.name,
                    t.transport.bandwidth_limit_side
                ));
            }
            match proto.as_str() {
                "tcp" | "udp" => {
                    if t.remote_port == 0 {
                        return Err(anyhow!(
                            "tunnel `{}` remotePort is required for {}",
                            t.name,
                            proto
                        ));
                    }
                    if t.requires_local_service() {
                        let _ = t.service_host_port()?;
                    }
                    if let Some(plugin) = &t.plugin {
                        Self::validate_tcp_tunnel_plugin(t.name.as_str(), plugin)?;
                    }
                }
                "http" | "https" => {
                    if t.domains.is_empty() {
                        return Err(anyhow!(
                            "tunnel `{}` domains is required for {}",
                            t.name,
                            proto
                        ));
                    }
                    if t.requires_local_service() {
                        let _ = t.service_host_port()?;
                    }
                    if let Some(plugin) = &t.plugin {
                        Self::validate_https_tunnel_plugin(t.name.as_str(), plugin)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn validate_tcp_tunnel_plugin(name: &str, plugin: &PluginConfig) -> anyhow::Result<()> {
        let pt = plugin.plugin_type.trim().to_ascii_lowercase();
        if pt.is_empty() {
            return Ok(());
        }
        match pt.as_str() {
            "socks5" => Self::validate_socks5_plugin_fields(name, plugin),
            other => Err(anyhow!(
                "tunnel `{}` unsupported plugin.type {:?}",
                name,
                other
            )),
        }
    }

    fn validate_https_tunnel_plugin(name: &str, plugin: &PluginConfig) -> anyhow::Result<()> {
        let pt = plugin.plugin_type.trim().to_ascii_lowercase();
        if pt.is_empty() {
            return Ok(());
        }
        match pt.as_str() {
            "tls-term" => {
                if plugin.service.trim().is_empty() {
                    return Err(anyhow!(
                        "tunnel `{}` plugin.service is required for tls-term",
                        name
                    ));
                }
                let (h, p) = parse_host_port(&plugin.service, 0)
                    .map_err(|e| anyhow!("tunnel `{}` invalid plugin.service: {e}", name))?;
                if h.is_empty() || p == 0 {
                    return Err(anyhow!(
                        "tunnel `{}` plugin.service must be host:port",
                        name
                    ));
                }
                Ok(())
            }
            other => Err(anyhow!(
                "tunnel `{}` unsupported plugin.type {:?}",
                name,
                other
            )),
        }
    }

    fn validate_socks5_plugin_fields(name: &str, plugin: &PluginConfig) -> anyhow::Result<()> {
        let user = plugin.username.trim();
        let pass = plugin.password.trim();
        if user.is_empty() || pass.is_empty() {
            return Err(anyhow!(
                "tunnel `{}` socks5 requires username and password",
                name
            ));
        }
        Ok(())
    }

    fn server_address(&self) -> anyhow::Result<(String, u16)> {
        let port = if self.protocol()? == Protocol::Wss {
            443
        } else {
            9527
        };
        parse_host_port(&self.server, port)
    }

    pub fn server_host(&self) -> anyhow::Result<String> {
        Ok(self.server_address()?.0)
    }

    pub fn server_port(&self) -> anyhow::Result<u16> {
        Ok(self.server_address()?.1)
    }

    pub fn tls_server_name(&self) -> String {
        let sn = self.transport.tls.server_name.trim();
        if sn.is_empty() {
            self.server_host()
                .unwrap_or_else(|_| "localhost".into())
                .trim_matches(['[', ']'])
                .to_owned()
        } else {
            sn.to_string()
        }
    }

    pub fn server_endpoint(&self) -> String {
        self.server.trim().to_string()
    }

    pub fn protocol(&self) -> anyhow::Result<Protocol> {
        Protocol::parse(&self.transport.protocol).ok_or_else(|| {
            anyhow::anyhow!(
                "unsupported transport.protocol {:?}, use tcp|quic|websocket|wss|kcp",
                self.transport.protocol
            )
        })
    }

    pub(crate) fn control_protocols(&self) -> anyhow::Result<(Protocol, Option<Protocol>)> {
        let primary = self.protocol()?;
        let wss = primary == Protocol::Wss;
        if wss && !self.transport.tls.enable {
            return Err(anyhow!(
                "wss requires transport.tls.enable=true for the Cronel origin"
            ));
        }
        // Edge credentials require WSS on every connection, including the primary.
        if let Some(access) = &self.transport.cloudflare_access {
            anyhow::ensure!(wss, "cloudflareAccess requires transport.protocol=wss");
            access.validate()?;
        }
        if !self.transport.ws_header_env.is_empty() {
            anyhow::ensure!(wss, "wsHeaderEnv requires transport.protocol=wss");
            self.transport.validate_ws_headers()?;
        }

        let Some(raw) = &self.transport.fallback_protocol else {
            return Ok((primary, None));
        };
        anyhow::ensure!(
            matches!(primary, Protocol::Quic | Protocol::Kcp),
            "transport.fallbackProtocol requires transport.protocol=quic or kcp"
        );
        anyhow::ensure!(
            self.transport.tls.enable,
            "transport.fallbackProtocol requires transport.tls.enable=true"
        );
        let fallback = match Protocol::parse(raw) {
            Some(protocol @ (Protocol::Tcp | Protocol::Wss)) if !raw.trim().is_empty() => protocol,
            _ => return Err(anyhow!("transport.fallbackProtocol must be tcp or wss")),
        };
        Ok((primary, Some(fallback)))
    }

    pub fn uses_yamux(&self) -> bool {
        self.protocol().is_ok_and(|p| self.transport.uses_yamux(p))
    }

    pub fn connection_settings_eq(&self, other: &Self) -> bool {
        if self.cloudflare != other.cloudflare {
            return false;
        }
        self.server == other.server
            && self.user == other.user
            && self.agent_id == other.agent_id
            && self.auth == other.auth
            && self.transport == other.transport
            && self.udp_packet_size == other.udp_packet_size
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(transport: &str) -> ClientConfig {
        let mut cfg: ClientConfig = super::super::parse_config_toml(
            &format!("server='[::1]'\n[transport]\n{transport}"),
            Path::new("agent.toml"),
        )
        .unwrap();
        cfg.complete();
        cfg
    }

    #[test]
    fn failover_preserves_the_udp_endpoint_and_stream_mux_setting() {
        let quic = profile("protocol='quic'");
        assert_eq!(quic.control_protocols().unwrap(), (Protocol::Quic, None));
        assert!(!quic.transport.tcp_mux);
        let mut cfg = profile("protocol='quic'\nfallbackProtocol='WSS'");
        cfg.complete();
        cfg.validate().unwrap();
        assert_eq!(
            cfg.control_protocols().unwrap(),
            (Protocol::Quic, Some(Protocol::Wss))
        );
        assert_eq!(cfg.server_port().unwrap(), 9527);
        assert_eq!(cfg.tls_server_name(), "::1");
        assert!(cfg.transport.tcp_mux && !cfg.uses_yamux());
        let kcp = profile("protocol='kcp'\nfallback_protocol='tcp'\ntcpMux=false");
        kcp.validate().unwrap();
        assert_eq!(
            kcp.control_protocols().unwrap(),
            (Protocol::Kcp, Some(Protocol::Tcp))
        );
        assert!(!kcp.uses_yamux());
    }

    #[test]
    fn failover_rejects_downgrades_and_wss_only_access_policies() {
        for settings in [
            "protocol='tcp'\nfallbackProtocol='wss'",
            "protocol='wss'\nfallbackProtocol='tcp'",
            "protocol='quic'\nfallbackProtocol='ws'",
            "protocol='quic'\nfallbackProtocol=' '",
            "protocol='kcp'\nfallbackProtocol='quic'",
            "protocol='kcp'\nfallbackProtocol='tcp'\ntls.enable=false",
            "protocol='quic'\nfallbackProtocol='wss'\ntls.enable=false",
            "protocol='quic'\nfallbackProtocol='wss'\nwsHeaderEnv.Authorization='TOKEN'",
            "protocol='kcp'\nfallbackProtocol='wss'\ncloudflareAccess={clientId='id',clientSecret='value'}",
        ] {
            assert!(profile(settings).validate().is_err(), "{settings}");
        }
    }
}
