#[cfg(test)]
#[path = "peer_dual_tests.rs"]
mod tests;

use super::{HANDSHAKE, Peer, Role, connect, relay::Mode};
use anyhow::{Context, Result, anyhow, bail, ensure};
use quinn::Connection;
use std::{net::SocketAddr, time::Duration};
use tokio::time::timeout;

const INTRO: &[u8] = b"cronel-peer-ipv4/1";
const NEGOTIATE_TIMEOUT: Duration = Duration::from_secs(3);
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy)]
pub(super) struct Ipv4Path {
    bind: SocketAddr,
    broker: SocketAddr,
}

impl Ipv4Path {
    pub(super) fn from_profile(cfg: &Peer, mode: &Mode) -> Result<Option<Self>> {
        match (cfg.bind_v4, cfg.rendezvous_v4) {
            (None, None) => Ok(None),
            (Some(bind), Some(broker)) => {
                ensure!(*mode != Mode::Only, "the IPv4 upgrade requires direct UDP");
                ensure!(
                    native_ipv6(cfg.bind) && native_ipv6(cfg.rendezvous),
                    "the IPv4 upgrade requires IPv6 bind and rendezvous addresses"
                );
                ensure!(
                    bind.is_ipv4() && broker.is_ipv4(),
                    "bind_v4 and rendezvous_v4 must be IPv4 addresses"
                );
                ensure!(
                    broker.port() != 0
                        && !broker.ip().is_unspecified()
                        && !broker.ip().is_multicast(),
                    "rendezvous_v4 must be a reachable IPv4 address and port"
                );
                Ok(Some(Self { bind, broker }))
            }
            _ => bail!("configure bind_v4 and rendezvous_v4 together"),
        }
    }

    pub(super) async fn connect(
        self,
        cfg: &Peer,
        primary: &Connection,
        expected: &[u8; 32],
    ) -> Result<Connection> {
        ensure!(
            native_ipv6(primary.remote_address()),
            "the primary peer link is not IPv6"
        );
        timeout(NEGOTIATE_TIMEOUT, exchange(primary, INTRO))
            .await
            .context("IPv4 capability negotiation timed out")??;
        let mut binding = [0; 32];
        primary
            .export_keying_material(&mut binding, b"EXPORTER-Cronel-peer-ipv4", INTRO)
            .map_err(|_| anyhow!("cannot bind the IPv4 link to the IPv6 session"))?;
        let (endpoint, probe) = cfg
            .tls
            .endpoint(self.bind, cfg.role == Role::Publish, false)?;
        let link = timeout(
            UPGRADE_TIMEOUT,
            connect(cfg, &endpoint, &probe, self.broker, expected),
        )
        .await
        .context("IPv4 direct path timed out")??;
        // Only a second connection bound to this exact primary session can carry traffic.
        timeout(HANDSHAKE, exchange(&link, &binding))
            .await
            .context("IPv4 session binding timed out")??;
        Ok(link)
    }
}

pub(super) fn native_ipv6(address: SocketAddr) -> bool {
    matches!(address, SocketAddr::V6(v6) if v6.ip().to_ipv4_mapped().is_none())
}

async fn exchange(link: &Connection, expected: &[u8]) -> Result<()> {
    link.set_max_concurrent_uni_streams(1u32.into());
    let mut send = link.open_uni().await?;
    send.write_all(expected).await?;
    send.finish()?;
    let mut recv = link.accept_uni().await?;
    let message = recv.read_to_end(expected.len()).await?;
    ensure!(message == expected, "unexpected IPv4 upgrade message");
    Ok(())
}
