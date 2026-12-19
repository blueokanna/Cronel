#[path = "cloudflare_origin.rs"]
mod origin;

use super::routes::{Route, Routes, Target};
use crate::core::transport::{DynStream, WsByteStream};
use anyhow::{Context, Result};
use courierust::courierust_http::{StatusCode, uri::Url};
use libcfd::{
    Body, HttpOrigin, HttpResponder, Request, Response, StreamOrigin, WebSocketConnection,
    WebSocketResponder,
};
use std::{future::Future, sync::Arc, time::Duration};
use tokio::io::{self, AsyncWriteExt};
use tokio_util::{compat::TokioAsyncReadCompatExt, sync::CancellationToken, task::TaskTracker};

#[derive(Clone)]
pub struct Proxy {
    pub routes: Arc<Routes>,
    pub cancel: CancellationToken,
    pub tasks: TaskTracker,
}

impl Proxy {
    pub fn spawn(&self, future: impl Future<Output = ()> + Send + 'static) {
        let cancel = self.cancel.clone();
        self.tasks.spawn(async move {
            tokio::select! { _ = cancel.cancelled() => {}, _ = future => {} }
        });
    }

    fn route(&self, request: &Request) -> Result<Arc<Route>> {
        self.routes
            .find(request)
            .context("Cloudflare ingress configuration has not been received")
    }

    async fn connect(
        &self,
        route: &Route,
        uri: &Url,
        request_host: Option<&str>,
    ) -> Result<DynStream> {
        let host = uri.host.as_str();
        let port = uri.port;
        let tcp = tokio::time::timeout(
            route.connect_timeout,
            dial_origin(host, port, route.no_happy_eyeballs),
        )
        .await
        .context("Origin connection timed out")??;
        tcp.set_nodelay(true)?;
        socket2::SockRef::from(&tcp)
            .set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(route.tcp_keep_alive))?;
        let stream = crate::core::transport::boxed_stream(tcp);
        if let Some(tls) = &route.tls {
            let name = if route.match_sni_to_host {
                request_host.unwrap_or(host)
            } else {
                route.server_name.as_deref().unwrap_or(host)
            };
            Ok(tokio::time::timeout(
                route.tls_timeout,
                crate::core::transport::client_enable_tls(stream, tls.clone(), name),
            )
            .await
            .context("Origin TLS handshake timed out")??)
        } else {
            Ok(stream)
        }
    }

    async fn exchange(
        &self,
        mut request: Request,
        route: &Route,
        uri: &Url,
        websocket: bool,
    ) -> Result<origin::Reply> {
        let public_name = super::routes::request_host(&request);
        let stream = self.connect(route, uri, public_name.as_deref()).await?;
        let headers = &mut request.headers;
        let names: Vec<_> = headers
            .get_all("connection")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|s| s.split(','))
            .map(|s| s.trim().to_owned())
            .collect();
        for name in &names {
            headers.remove(name.as_str());
        }
        for name in HOP_HEADERS {
            headers.remove(*name);
        }
        headers.remove("cf-cloudflared-proxy-connection-upgrade");
        headers.remove("cf-cloudflared-proxy-src");
        if let Some(host) = &route.host_header {
            headers.insert("host", host.parse()?);
        } else if !headers.contains_key("host") {
            let host = request
                .uri
                .authority()
                .map_or_else(|| uri.authority(), |a| a.to_string());
            headers.insert("host", host.parse()?);
        }
        if websocket {
            headers.insert("connection", "Upgrade".parse()?);
            headers.insert("upgrade", "websocket".parse()?);
        }
        tokio::time::timeout(
            Duration::from_secs(90),
            origin::exchange(self, stream, request, websocket),
        )
        .await
        .context("Origin response headers timed out")?
    }

    pub async fn http(&self, request: Request) -> Result<Response> {
        let route = self.route(&request)?;
        match &route.target {
            Target::Status(status) => response(*status, Body::empty()),
            Target::Http(uri) => Ok(self.exchange(request, &route, uri, false).await?.response),
            Target::Tcp(_) => response(
                StatusCode::BAD_REQUEST,
                Body::from_bytes(b"This route requires a WebSocket TCP client".to_vec()),
            ),
        }
    }

    pub async fn websocket(
        &self,
        request: Request,
    ) -> Result<Result<WebSocketConnection, Response>> {
        let route = self.route(&request)?;
        match &route.target {
            Target::Http(uri) => {
                let origin::Reply { response, upgraded } =
                    self.exchange(request, &route, uri, true).await?;
                Ok(match upgraded {
                    Some(origin) => Ok(WebSocketConnection { response, origin }),
                    None => Err(response),
                })
            }
            Target::Tcp(uri) => {
                let Some(accept) = websocket_accept(&request) else {
                    return Ok(Err(response(StatusCode::BAD_REQUEST, Body::empty())?));
                };
                let tcp = self.connect(&route, uri, None).await?;
                let mut reply = response(StatusCode::SWITCHING_PROTOCOLS, Body::empty())?;
                let headers = &mut reply.headers;
                headers.insert("connection", "Upgrade".parse()?);
                headers.insert("upgrade", "websocket".parse()?);
                headers.insert("sec-websocket-accept", accept.parse()?);
                let (edge, bridge) = tokio::io::duplex(64 * 1024);
                self.spawn(async move {
                    if let Err(e) = websocket_tcp(bridge, tcp).await {
                        tracing::debug!(error = %e, "Cloudflare TCP WebSocket ended");
                    }
                });
                Ok(Ok(WebSocketConnection {
                    response: reply,
                    origin: libcfd::Stream::from_io(edge.compat()),
                }))
            }
            Target::Status(status) => Ok(Err(response(*status, Body::empty())?)),
        }
    }
}

async fn dial_origin(host: &str, port: u16, sequential: bool) -> Result<tokio::net::TcpStream> {
    let addresses = crate::core::net::resolve_socket_addrs(host, port).await?;
    if sequential {
        return Ok(tokio::net::TcpStream::connect(addresses.as_slice()).await?);
    }
    let prefer_v4 = addresses.first().is_some_and(std::net::SocketAddr::is_ipv4);
    Ok(crate::core::net::connect_tcp_addresses(&addresses, prefer_v4).await?)
}

impl HttpOrigin for Proxy {
    fn handle(&self, request: Request, respond: HttpResponder) {
        let proxy = self.clone();
        self.spawn(async move {
            match proxy.http(request).await {
                Ok(response) => respond.send(response),
                Err(error) => {
                    tracing::warn!(error = %error, "Cloudflare origin request failed");
                    respond.fail("Cronel could not reach the configured origin");
                }
            }
        });
    }
}

impl StreamOrigin<WebSocketResponder> for Proxy {
    fn connect(&self, request: Request, respond: WebSocketResponder) {
        let proxy = self.clone();
        self.spawn(async move {
            match proxy.websocket(request).await {
                Ok(Ok(connection)) => respond.upgrade(connection),
                Ok(Err(_)) => respond.fail("Origin rejected the WebSocket upgrade"),
                Err(error) => {
                    tracing::warn!(error = %error, "Cloudflare WebSocket origin failed");
                    respond.fail("Cronel could not establish the origin stream");
                }
            }
        });
    }
}

const HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn response(status: StatusCode, body: Body) -> Result<Response> {
    Ok(Response::new(
        status.as_u16().try_into()?,
        Default::default(),
        body,
    ))
}

fn websocket_accept(request: &Request) -> Option<String> {
    let mut keys = request.headers.get_all("sec-websocket-key").iter();
    let key = keys.next()?.to_str().ok()?;
    if keys.next().is_some() {
        return None;
    }
    crate::core::transport::websocket_accept(key)
}

async fn websocket_tcp(edge: io::DuplexStream, tcp: DynStream) -> Result<()> {
    let (mut source, mut sink) = io::split(WsByteStream::server(edge));
    let (mut reader, mut writer) = io::split(tcp);
    let result = tokio::select! {
        result = io::copy(&mut source, &mut writer) => result,
        result = io::copy(&mut reader, &mut sink) => result,
    };
    let _ = writer.shutdown().await;
    let _ = sink.shutdown().await;
    result?;
    Ok(())
}
