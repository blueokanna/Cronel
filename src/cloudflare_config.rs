use anyhow::Result;
use nextjson::{NsonDeserialize, NsonSerialize};
use std::path::Path;
#[cfg(any(feature = "app", feature = "cloudflare-edge", test))]
use {
    crate::proto::base64,
    anyhow::{Context, ensure},
    std::io::Read,
};

#[derive(Clone, PartialEq, NsonSerialize, NsonDeserialize)]
#[njson(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    pub token: String,
    pub token_file: String,
    pub tunnel_id: String,
    #[njson(default = "default_protocol")]
    pub protocol: String,
    #[njson(default = "default_connections")]
    pub connections: u8,
    pub region: String,
    pub ingress_file: String,
}

#[cfg(any(feature = "app", feature = "cloudflare-edge", test))]
#[derive(NsonDeserialize)]
struct Token {
    #[njson(rename = "a")]
    account: String,
    #[njson(rename = "s")]
    secret: String,
    #[njson(rename = "t")]
    tunnel: String,
    #[njson(rename = "e")]
    endpoint: Option<String>,
}

#[cfg(any(feature = "app", feature = "cloudflare-edge", test))]
pub(crate) struct Credentials {
    pub tunnel_identifier: uuid::Uuid,
    #[cfg(feature = "cloudflare-edge")]
    pub account: String,
    #[cfg(feature = "cloudflare-edge")]
    pub secret: Vec<u8>,
    #[cfg(feature = "cloudflare-edge")]
    pub endpoint: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            token: String::new(),
            token_file: String::new(),
            tunnel_id: String::new(),
            protocol: default_protocol(),
            connections: default_connections(),
            region: String::new(),
            ingress_file: String::new(),
        }
    }
}

fn default_protocol() -> String {
    "auto".into()
}

fn default_connections() -> u8 {
    1
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudflareConfig")
            .field("tunnel_id", &self.tunnel_id)
            .field("protocol", &self.protocol)
            .field("connections", &self.connections)
            .field("token", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl Config {
    pub fn resolve_paths(&mut self, base: &Path) {
        self.token_file = crate::core::config::resolve_maybe_relative(base, &self.token_file);
        self.ingress_file = crate::core::config::resolve_maybe_relative(base, &self.ingress_file);
    }

    #[cfg(any(feature = "app", feature = "cloudflare-edge", test))]
    pub(crate) fn credentials(&self) -> Result<Credentials> {
        ensure!(
            self.token.is_empty() != self.token_file.is_empty(),
            "cloudflare requires exactly one of token or tokenFile"
        );
        let mut token = self.token.clone();
        if !self.token_file.is_empty() {
            std::fs::File::open(&self.token_file)
                .context("Cannot open Cloudflare tokenFile")?
                .take(16385)
                .read_to_string(&mut token)
                .context("Cannot read Cloudflare tokenFile")?;
        }
        ensure!(token.len() <= 16384, "Cloudflare token exceeds 16 KiB");
        fn decode_token(encoded: &str) -> Option<Vec<u8>> {
            let decoded = base64::decode(encoded.as_bytes())?;
            (!decoded.is_empty() && base64::encode(&decoded) == encoded).then_some(decoded)
        }

        let invalid = || {
            anyhow::anyhow!(
                "Invalid Cloudflare Tunnel Token; use the connector token from the tunnel installation page"
            )
        };
        let raw = decode_token(token.trim()).ok_or_else(invalid)?;
        let token: Token = nextjson::nextdecode(&raw).map_err(|_| invalid())?;
        let _secret = decode_token(&token.secret).ok_or_else(invalid)?;
        let tunnel_identifier = uuid::Uuid::parse_str(&token.tunnel).map_err(|_| invalid())?;
        ensure!(
            !token.account.is_empty()
                && token.endpoint.as_deref().is_none_or(|value| {
                    value.len() <= 63
                        && value
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                }),
            invalid()
        );
        if !self.tunnel_id.is_empty() {
            let expected =
                uuid::Uuid::parse_str(&self.tunnel_id).context("Invalid cloudflare.tunnelId")?;
            ensure!(
                expected == tunnel_identifier,
                "cloudflare.tunnelId does not match the Tunnel Token"
            );
        }
        Ok(Credentials {
            tunnel_identifier,
            #[cfg(feature = "cloudflare-edge")]
            account: token.account,
            #[cfg(feature = "cloudflare-edge")]
            secret: _secret,
            #[cfg(feature = "cloudflare-edge")]
            endpoint: token.endpoint.filter(|value| !value.is_empty()),
        })
    }

    #[cfg(feature = "cloudflare-edge")]
    pub fn transport(&self) -> Result<libcfd::Transport> {
        match self.protocol.as_str() {
            "auto" => Ok(libcfd::Transport::Auto),
            "quic" => Ok(libcfd::Transport::Quic),
            "http2" => Ok(libcfd::Transport::H2),
            _ => anyhow::bail!("cloudflare.protocol must be auto, quic or http2"),
        }
    }

    #[cfg(feature = "cloudflare-edge")]
    pub(super) fn load_routes(&self) -> Result<(Vec<u8>, super::routes::Routes)> {
        ensure!(
            !self.ingress_file.trim().is_empty(),
            "cloudflare.ingressFile is required"
        );
        let mut bytes = Vec::new();
        std::fs::File::open(&self.ingress_file)
            .context("Cannot open cloudflare.ingressFile")?
            .take(super::routes::MAX_CONFIG_SIZE as u64 + 1)
            .read_to_end(&mut bytes)
            .context("Cannot read cloudflare.ingressFile")?;
        let routes = super::routes::Routes::parse(&bytes)?;
        Ok((bytes, routes))
    }

    #[cfg(feature = "cloudflare-edge")]
    pub fn validate(&self) -> Result<()> {
        self.credentials()?;
        self.transport()?;
        ensure!(
            self.connections == 1,
            "cloudflare.connections must be 1 with the current connector"
        );
        ensure!(
            matches!(self.region.as_str(), "" | "us"),
            "cloudflare.region must be empty or us"
        );
        self.load_routes()?;
        Ok(())
    }

    #[cfg(not(feature = "cloudflare-edge"))]
    pub fn validate(&self) -> Result<()> {
        anyhow::bail!("Cloudflare Tunnel requires the cloudflare-edge Cargo feature")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn config() -> Config {
        Config { token: crate::proto::base64::encode(
            br#"{"a":"test-account","s":"c2VjcmV0","t":"550e8400-e29b-41d4-a716-446655440000"}"#), ..Config::default() }
    }

    #[test]
    fn token_identity_and_errors_do_not_expose_credentials() {
        let mut cfg = config();
        assert_eq!(
            cfg.credentials().unwrap().tunnel_identifier.to_string(),
            "550e8400-e29b-41d4-a716-446655440000"
        );
        assert!(!format!("{cfg:?}").contains(&cfg.token));
        cfg.tunnel_id = "550e8400-e29b-41d4-a716-446655440001".into();
        assert!(
            cfg.credentials()
                .err()
                .unwrap()
                .to_string()
                .contains("does not match")
        );
        cfg.token = "private-invalid-token".into();
        assert!(!format!("{:#}", cfg.credentials().err().unwrap()).contains(&cfg.token));
    }
}
