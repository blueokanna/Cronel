#[path = "config_client.rs"]
mod client;
#[path = "config_env.rs"]
mod env;
#[path = "config_log.rs"]
mod log;
#[path = "config_server.rs"]
mod server;

pub use client::{
    ClientConfig, ClientTlsConfig, CloudflareAccess, PluginConfig, TransportConfig, TunnelConfig,
    TunnelTransportConfig,
};
pub use env::{contains_env_placeholders, expand_env_placeholders};
pub use log::LogConfig;
pub use server::{
    DashboardConfig, QuicConfig, ServerConfig, ServerTlsConfig, ServerTransportConfig,
    parse_host_port,
};

use anyhow::Context;
use std::fs;
use std::path::{Path, PathBuf};

pub const CLIENT_CONFIG_CANDIDATES: &[&str] = &["cronel.toml", "conf/cronel.toml"];

pub fn resolve_client_config_path(explicit: Option<&str>) -> anyhow::Result<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let path = PathBuf::from(raw);
        if path.is_file() {
            return Ok(path);
        }
        anyhow::bail!(
            "config file not found: '{raw}'\n\
             \n\
             Specify a valid TOML or JSON profile with -c/--config.\n\
             Example:\n\
               cronel -c conf/cronel.toml"
        );
    }

    for cand in CLIENT_CONFIG_CANDIDATES {
        let path = PathBuf::from(cand);
        if path.is_file() {
            return Ok(path);
        }
    }

    let tried = CLIENT_CONFIG_CANDIDATES.join(", ");
    anyhow::bail!(
        "no config file found (tried: {tried})\n\
         \n\
         A config file is required.\n\
         Specify one with -c/--config.\n\
         Example:\n\
           cronel -c conf/cronel.toml"
    )
}

pub(crate) fn read_config_file(path: &Path) -> anyhow::Result<String> {
    fs::read_to_string(path).with_context(|| {
        format!(
            "failed to read config file '{}'; specify a valid path with -c/--config",
            path.display()
        )
    })
}

/// Reads and decodes a TOML or `.json` runtime profile with environment expansion.
/// JSON expansion applies to string values after parsing. TOML retains template
/// substitution before parsing for compatibility with existing profiles.
pub fn load_profile<T: for<'de> nextjson::NsonDeserialize<'de>>(path: &Path) -> anyhow::Result<T> {
    parse_profile(&read_config_file(path)?, path, true)
}

pub(crate) fn parse_profile<T: for<'de> nextjson::NsonDeserialize<'de>>(
    text: &str,
    path: &Path,
    expand: bool,
) -> anyhow::Result<T> {
    let extension = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if extension.eq_ignore_ascii_case("json") {
        let mut value = nextjson::nextdecode(text.as_bytes()).map_err(|error| {
            let line = text.as_bytes()[..error.offset().min(text.len())]
                .iter()
                .filter(|&&byte| byte == b'\n')
                .count()
                + 1;
            anyhow::anyhow!("Invalid JSON in '{}' at line {line}", path.display())
        })?;
        if expand {
            expand_json_values(&mut value)?;
        }
        return nextjson::from_value(value)
            .map_err(|_| anyhow::anyhow!("Invalid JSON profile fields in '{}'", path.display()));
    }
    anyhow::ensure!(
        !extension.eq_ignore_ascii_case("yaml") && !extension.eq_ignore_ascii_case("yml"),
        "YAML profiles are unsupported; use TOML or JSON"
    );
    if expand {
        return parse_config_toml(&expand_env_placeholders(text)?, path);
    }
    parse_config_toml(text, path)
}

fn expand_json_values(value: &mut nextjson::Value) -> anyhow::Result<()> {
    use nextjson::Value;
    match value {
        Value::String(text) => {
            if let std::borrow::Cow::Owned(expanded) = expand_env_placeholders(text)? {
                *text = expanded;
            }
        }
        Value::Array(items) => items.iter_mut().try_for_each(expand_json_values)?,
        Value::Object(map) => map
            .iter_mut()
            .try_for_each(|(_, value)| expand_json_values(value))?,
        _ => {}
    }
    Ok(())
}

/// Parser diagnostics can quote credentials expanded from the environment.
/// Report the source path and position without carrying parser errors across this boundary.
pub fn parse_config_toml<T: for<'de> nextjson::NsonDeserialize<'de>>(
    text: &str,
    path: &Path,
) -> anyhow::Result<T> {
    let invalid = |offset: Option<usize>| {
        if let Some(offset) = offset {
            let before = &text.as_bytes()[..offset.min(text.len())];
            let line = before.iter().filter(|&&byte| byte == b'\n').count() + 1;
            anyhow::anyhow!("Invalid TOML in '{}' at line {line}", path.display())
        } else {
            anyhow::anyhow!("Invalid TOML in '{}'", path.display())
        }
    };
    let document = toml_edit::Document::parse(text)
        .map_err(|error| invalid(error.span().map(|span| span.start)))?;
    let mut json = ConfigJson::default();
    json.write_item(document.as_item()).map_err(&invalid)?;
    nextjson::nextdecode(&json.bytes).map_err(|error| {
        let offset = error.offset();
        let index = json
            .positions
            .partition_point(|(position, _)| *position <= offset);
        invalid(index.checked_sub(1).map(|index| json.positions[index].1))
    })
}

#[derive(Default)]
struct ConfigJson {
    bytes: Vec<u8>,
    positions: Vec<(usize, usize)>,
}

impl ConfigJson {
    fn mark(&mut self, span: Option<std::ops::Range<usize>>) -> Option<usize> {
        let offset = span.map(|span| span.start);
        if let Some(offset) = offset {
            self.positions.push((self.bytes.len(), offset));
        }
        offset
    }

    fn write_item(&mut self, item: &toml_edit::Item) -> Result<(), Option<usize>> {
        use toml_edit::Item;
        match item {
            Item::None => unreachable!("TOML iterator returned an absent item"),
            Item::Value(value) => self.write_value(value),
            Item::Table(table) => {
                self.mark(table.span());
                self.write_table(table)
            }
            Item::ArrayOfTables(tables) => {
                self.mark(tables.span());
                self.bytes.push(b'[');
                for (index, table) in tables.iter().enumerate() {
                    self.separator(index);
                    self.mark(table.span());
                    self.write_table(table)?;
                }
                self.bytes.push(b']');
                Ok(())
            }
        }
    }

    fn write_table(&mut self, table: &dyn toml_edit::TableLike) -> Result<(), Option<usize>> {
        self.bytes.push(b'{');
        for (index, (key, item)) in table.iter().enumerate() {
            self.separator(index);
            let offset = self.mark(table.key(key).and_then(toml_edit::Key::span));
            nextjson::to_writer(&mut self.bytes, key).map_err(|_| offset)?;
            self.bytes.push(b':');
            self.write_item(item)?;
        }
        self.bytes.push(b'}');
        Ok(())
    }

    fn write_value(&mut self, value: &toml_edit::Value) -> Result<(), Option<usize>> {
        use toml_edit::Value;
        let offset = self.mark(value.span());
        let result = match value {
            Value::String(value) => nextjson::to_writer(&mut self.bytes, value.value()),
            Value::Integer(value) => nextjson::to_writer(&mut self.bytes, value.value()),
            Value::Float(value) => nextjson::to_writer(&mut self.bytes, value.value()),
            Value::Boolean(value) => nextjson::to_writer(&mut self.bytes, value.value()),
            Value::Datetime(value) => {
                nextjson::to_writer(&mut self.bytes, &value.value().to_string())
            }
            Value::InlineTable(table) => return self.write_table(table),
            Value::Array(array) => {
                self.bytes.push(b'[');
                for (index, element) in array.iter().enumerate() {
                    self.separator(index);
                    self.write_value(element)?;
                }
                self.bytes.push(b']');
                Ok(())
            }
        };
        result.map_err(|_| offset)
    }

    fn separator(&mut self, index: usize) {
        if index != 0 {
            self.bytes.push(b',');
        }
    }
}

pub fn decode_config_string<'de, D, T>(decoder: &mut D) -> Result<T, D::Error>
where
    D: nextjson::FormatDecoder<'de>,
    T: std::str::FromStr,
{
    use nextjson::{FormatError, NsonDeserialize};
    String::nextdecode(decoder)?
        .parse()
        .map_err(|_| D::Error::custom("invalid configuration string"))
}

pub fn decode_config_strings<'de, D, T>(decoder: &mut D) -> Result<Vec<T>, D::Error>
where
    D: nextjson::FormatDecoder<'de>,
    T: std::str::FromStr,
{
    use nextjson::{FormatError, NsonDeserialize};
    Vec::<String>::nextdecode(decoder)?
        .into_iter()
        .map(|value| {
            value
                .parse()
                .map_err(|_| D::Error::custom("invalid configuration string"))
        })
        .collect()
}

pub(crate) fn resolve_maybe_relative(base: &Path, p: &str) -> String {
    let p = p.trim();
    if p.is_empty() {
        return String::new();
    }
    let path = Path::new(p);
    if path.is_absolute() {
        p.to_string()
    } else {
        base.join(path)
            .canonicalize()
            .unwrap_or_else(|_| base.join(path))
            .to_string_lossy()
            .into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_profile_loads_through_the_same_schema_and_keeps_tokens_as_strings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cronel.JSON");
        let input = r#"{
            "server": "127.0.0.1:9527",
            "transport": { "protocol": "tcp", "tls": { "enable": false } },
            "auth": { "token": "{{env.CRONEL_TEST_JSON_UNSET_5DB1:key\"value\\tail}}" },
            "tunnels": [{ "name": "loopback", "protocol": "tcp", "service": "127.0.0.1:8080", "remotePort": 9000 }]
        }"#;
        std::fs::write(&path, input).unwrap();
        let config = ClientConfig::load(&path).unwrap();
        assert_eq!(config.auth.token, "key\"value\\tail");
        assert_eq!(config.tunnels[0].remote_port, 9000);
        assert!(!config.transport.tls.enable);
        std::fs::write(&path, r#"{"server": { "secret": "do-not-print" }}"#).unwrap();
        let error = ClientConfig::load(path).unwrap_err().to_string();
        assert!(error.contains("Invalid JSON profile fields"));
        assert!(!error.contains("do-not-print"));
    }

    #[test]
    fn wss_uses_https_port_and_requires_origin_tls() {
        let mut cfg: ClientConfig = parse_config_toml("server='edge.example'\ntransport.protocol='WSS'\ntransport.tls.serverName='origin.example'", Path::new("agent.toml")).unwrap();
        cfg.complete();
        cfg.validate().unwrap();
        assert_eq!(cfg.server_port().unwrap(), 443);
        assert_eq!(cfg.tls_server_name(), "origin.example");
        assert!(cfg.uses_yamux());
        cfg.transport.tls.enable = false;
        assert!(cfg.validate().is_err());
        cfg.transport.protocol = "ws".into();
        cfg.validate().unwrap();
        assert_eq!(cfg.server_port().unwrap(), 9527);
    }

    #[test]
    fn client_tls_rejects_incomplete_identities_and_invalid_names() {
        let mut cfg: ClientConfig =
            parse_config_toml("server='[::1]:9527'", Path::new("agent.toml")).unwrap();
        cfg.validate().unwrap();
        cfg.transport.tls.cert_file = "agent.pem".into();
        assert!(cfg.validate().unwrap_err().to_string().contains("keyFile"));
        cfg.transport.tls.key_file = "agent.key".into();
        cfg.transport.tls.server_name = "https://gateway".into();
        assert!(
            cfg.validate()
                .unwrap_err()
                .to_string()
                .contains("serverName")
        );
        cfg.transport.tls.enable = false;
        cfg.validate().unwrap();
        cfg.transport.protocol = "quic".into();
        assert!(
            cfg.validate()
                .unwrap_err()
                .to_string()
                .contains("serverName")
        );
    }

    #[test]
    fn access_tokens_require_wss_and_valid_header_values() {
        let source = "server='edge.example'\ntransport.protocol='wss'\n[transport.cloudflareAccess]\nclientId='service.access'\nclientSecret='private-test-value'";
        let mut cfg: ClientConfig = parse_config_toml(source, Path::new("agent.toml")).unwrap();
        cfg.validate().unwrap();
        assert!(!format!("{cfg:?}").contains("private-test-value"));
        cfg.transport.protocol = "websocket".into();
        assert!(cfg.validate().is_err());
        cfg.transport.protocol = "wss".into();
        cfg.transport
            .cloudflare_access
            .as_mut()
            .unwrap()
            .client_secret
            .push('\n');
        let error = cfg.validate().unwrap_err().to_string();
        assert!(error.contains("cloudflareAccess") && !error.contains("private-test-value"));
    }

    #[test]
    fn edge_header_config_rejects_plaintext_reserved_and_duplicate_names() {
        let mut cfg: ClientConfig = parse_config_toml("server='[::1]'\ntransport.protocol='wss'\ntransport.wsHeaderEnv.Authorization='EDGE_BEARER'", Path::new("agent.toml")).unwrap();
        cfg.complete();
        assert_eq!(cfg.tls_server_name(), "::1");
        cfg.validate().unwrap();
        cfg.transport.protocol = "ws".into();
        assert!(cfg.validate().is_err());
        cfg.transport.protocol = "wss".into();
        for name in [
            "Host",
            "Sec-WebSocket-Key",
            "X-Invalid Header",
            "authorization",
        ] {
            cfg.transport
                .ws_header_env
                .insert(name.into(), "OTHER".into());
            assert!(cfg.validate().is_err());
            cfg.transport.ws_header_env.remove(name);
        }
    }

    #[test]
    fn config_parse_errors_report_location_without_source_values() {
        let malformed = "[auth]\ntoken = 'private-test-value\n";
        let wrong_type = "[dashboard]\nport = 'private-test-value'\n";
        for source in [malformed, wrong_type] {
            let error =
                parse_config_toml::<ServerConfig>(source, Path::new("server.toml")).unwrap_err();
            let message = format!("{error:#?}");
            assert!(message.contains("server.toml") && message.contains("line 2"));
            assert!(!message.contains("private-test-value"));
        }
    }
}
