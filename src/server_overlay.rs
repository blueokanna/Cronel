//! Resolve a local overlay address once, before opening any listening sockets.
use anyhow::{Context, Result, ensure};
use cronel::core::config::ServerConfig;
use nextjson::NsonDeserialize;
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    process::Stdio,
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

#[derive(Debug, clap::Args)]
pub struct Options {
    /// Bind control and published ports to this node's Tailscale address.
    #[arg(long, conflicts_with = "zerotier")]
    tailscale: bool,
    /// Bind to the address assigned by this joined ZeroTier network.
    #[arg(long, value_name = "NETWORK_ID")]
    zerotier: Option<String>,
    /// Select an IPv6 overlay address instead of IPv4.
    #[arg(long)]
    overlay_ipv6: bool,
    /// Path to the native Tailscale or ZeroTier CLI executable.
    #[arg(long, value_name = "FILE")]
    overlay_agent: Option<PathBuf>,
}

impl Options {
    pub async fn apply(&self, config: &mut ServerConfig) -> Result<()> {
        let program = if let Some(id) = &self.zerotier {
            ensure!(
                id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()),
                "expected a 16-digit hexadecimal ZeroTier network ID"
            );
            "zerotier-cli"
        } else if self.tailscale {
            "tailscale"
        } else {
            ensure!(
                !self.overlay_ipv6 && self.overlay_agent.is_none(),
                "overlay options require --tailscale or --zerotier"
            );
            return Ok(());
        };
        let program = self.overlay_agent.clone().unwrap_or_else(|| {
            #[cfg(windows)]
            if self.zerotier.is_some() {
                for root in ["ProgramFiles(x86)", "ProgramFiles"]
                    .into_iter()
                    .filter_map(std::env::var_os)
                {
                    let dir = PathBuf::from(root).join(r"ZeroTier\One");
                    for exe in [
                        "zerotier-cli.exe",
                        "zerotier-one_x64.exe",
                        "zerotier-one_x86.exe",
                    ] {
                        let tool = dir.join(exe);
                        if tool.is_file() {
                            return tool;
                        }
                    }
                }
            }
            PathBuf::from(format!("{program}{}", std::env::consts::EXE_SUFFIX))
        });
        #[cfg(windows)]
        ensure!(
            program
                .extension()
                .is_some_and(|v| v.eq_ignore_ascii_case("exe")),
            "--overlay-agent must be a native .exe"
        );
        let mut command = Command::new(&program);
        if self.tailscale {
            command.args(["ip", if self.overlay_ipv6 { "-6" } else { "-4" }]);
        } else {
            if program.file_stem().is_some_and(|n| {
                n.to_string_lossy()
                    .to_ascii_lowercase()
                    .starts_with("zerotier-one")
            }) {
                command.arg("-q");
            }
            command.args(["-j", "listnetworks"]);
        }
        let output = timeout(Duration::from_secs(5), query(command))
            .await
            .context("overlay address lookup timed out")??;
        let address = select_address(&output, self.zerotier.as_deref(), self.overlay_ipv6)?;
        config.listen = SocketAddr::new(address, config.listen_port()?).to_string();
        config.proxy_addr = match address {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => format!("[{ip}]"),
        };
        config.validate()
    }
}

async fn query(mut command: Command) -> Result<Vec<u8>> {
    const LIMIT: u64 = 1 << 20;
    let mut child = command
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("start local overlay CLI")?;
    let mut bytes = Vec::new();
    child
        .stdout
        .take()
        .context("missing CLI output")?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .await?;
    ensure!(
        bytes.len() as u64 <= LIMIT,
        "overlay response exceeds 1 MiB"
    );
    ensure!(
        child.wait().await?.success(),
        "overlay CLI failed, check local service and membership"
    );
    Ok(bytes)
}

#[derive(NsonDeserialize)]
struct Network {
    nwid: Option<String>,
    id: Option<String>,
    status: String,
    #[njson(rename = "assignedAddresses", default)]
    addresses: Vec<String>,
}

fn select_address(bytes: &[u8], network: Option<&str>, v6: bool) -> Result<IpAddr> {
    let valid = |ip: &IpAddr| {
        ip.is_ipv6() == v6
            && !ip.is_loopback()
            && !ip.is_multicast()
            && !ip.is_unspecified()
            && match ip {
                IpAddr::V4(ip) => !ip.is_broadcast() && !ip.is_link_local(),
                IpAddr::V6(ip) => !ip.is_unicast_link_local() && ip.to_ipv4_mapped().is_none(),
            }
    };
    let ip = if let Some(id) = network {
        let networks: Vec<Network> = nextjson::nextdecode(bytes)
            .map_err(|_| anyhow::anyhow!("invalid ZeroTier network response"))?;
        let joined = networks
            .into_iter()
            .find(|n| {
                n.status == "OK"
                    && n.nwid
                        .as_ref()
                        .or(n.id.as_ref())
                        .is_some_and(|value| value.eq_ignore_ascii_case(id))
            })
            .context("ZeroTier network is not joined or authorized")?;
        joined
            .addresses
            .iter()
            .filter_map(|address| {
                let (ip, bits) = address.split_once('/')?;
                let ip = ip.parse::<IpAddr>().ok()?;
                (bits.parse::<u8>().ok()? <= if ip.is_ipv4() { 32 } else { 128 }).then_some(ip)
            })
            .find(valid)
    } else {
        std::str::from_utf8(bytes)?
            .lines()
            .filter_map(|s| s.trim().parse().ok())
            .find(valid)
    };
    ip.context("no usable overlay address for the selected IP family")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_only_authorized_network_and_requested_family() {
        let list = br#"[{"nwid":"1111111111111111","status":"ACCESS_DENIED","assignedAddresses":["10.1.1.1/24"]},{"nwid":"abcdef0123456789","status":"OK","assignedAddresses":["0.0.0.0/0","10.2.1.4/24","fd23::6/64"]}]"#;
        let id = Some("ABCDEF0123456789");
        let aliases = br#"[{"nwid":"abcdef0123456789","id":"abcdef0123456789","status":"OK","assignedAddresses":["10.2.1.5/24"]}]"#;
        assert_eq!(
            select_address(aliases, id, false).unwrap().to_string(),
            "10.2.1.5"
        );
        assert_eq!(
            select_address(list, id, false).unwrap().to_string(),
            "10.2.1.4"
        );
        assert_eq!(
            select_address(list, id, true).unwrap().to_string(),
            "fd23::6"
        );
        assert!(select_address(list, Some("1111111111111111"), false).is_err());
        assert!(select_address(list, Some("2222222222222222"), false).is_err());
        assert!(select_address(b"::\n::ffff:0.0.0.0\n", None, true).is_err());
        assert!(select_address(b"0.0.0.0\n", None, false).is_err());
    }
}
