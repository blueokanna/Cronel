use super::{ConnectionInfo, Plugin, PluginContext};
use crate::core::config::PluginConfig;
use crate::core::transport::DynStream;
use anyhow::{Result, bail};
use async_trait::async_trait;
use fast_socks5::{
    ReplyError, Socks5Command, server::Socks5ServerProtocol, util::target_addr::TargetAddr,
};
use std::{io::ErrorKind, time::Duration};
use tokio::{net::TcpStream, time::timeout};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Socks5Plugin {
    tunnel_name: String,
    username: String,
    password: String,
}

impl Socks5Plugin {
    pub fn new(ctx: PluginContext, cfg: &PluginConfig) -> Result<Self> {
        let (username, password) = required_credentials(cfg)?;
        tracing::info!(
            tunnel = %ctx.name,
            username = %username,
            "plugin socks5 ready"
        );
        Ok(Self {
            tunnel_name: ctx.name,
            username,
            password,
        })
    }

    async fn serve(&self, stream: DynStream) -> Result<()> {
        let (proto, cmd, target) = timeout(CONNECT_TIMEOUT, async {
            Socks5ServerProtocol::accept_password_auth(stream, |user, pass| {
                user == self.username && pass == self.password
            })
            .await?
            .0
            .read_command()
            .await
        })
        .await??;
        if cmd != Socks5Command::TCPConnect {
            proto.reply_error(&ReplyError::CommandNotSupported).await?;
            bail!("socks5 unsupported command {cmd:?}");
        }

        let result = timeout(CONNECT_TIMEOUT, async {
            match &target {
                TargetAddr::Ip(addr) => Ok(TcpStream::connect(addr).await?),
                TargetAddr::Domain(host, port) => {
                    crate::core::net::connect_tcp_host(host, *port).await
                }
            }
        })
        .await;
        let remote = match result {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                let reply = match error
                    .downcast_ref::<std::io::Error>()
                    .map(std::io::Error::kind)
                {
                    Some(ErrorKind::ConnectionRefused) => ReplyError::ConnectionRefused,
                    Some(ErrorKind::NetworkUnreachable) => ReplyError::NetworkUnreachable,
                    Some(ErrorKind::TimedOut) => ReplyError::ConnectionTimeout,
                    _ => ReplyError::HostUnreachable,
                };
                proto.reply_error(&reply).await?;
                return Err(error);
            }
            Err(error) => {
                proto.reply_error(&ReplyError::ConnectionTimeout).await?;
                return Err(error.into());
            }
        };
        tracing::debug!(tunnel = %self.tunnel_name, %target, "socks5 relay starting");
        let stream = proto.reply_success(remote.local_addr()?).await?;
        crate::core::io::join(stream, remote).await?;
        Ok(())
    }
}

#[async_trait]
impl Plugin for Socks5Plugin {
    fn name(&self) -> &str {
        "socks5"
    }

    async fn handle(&self, conn: ConnectionInfo) -> Result<()> {
        self.serve(conn.stream).await
    }
}

fn required_credentials(cfg: &PluginConfig) -> Result<(String, String)> {
    let user = cfg.username.trim();
    let pass = cfg.password.trim();
    if user.is_empty() || pass.is_empty() {
        bail!("socks5 plugin requires username and password");
    }
    Ok((user.to_string(), pass.to_string()))
}
