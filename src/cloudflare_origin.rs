//! HTTP/1 on the existing async origin socket. Courierust's synchronous H1
//! client collects bodies, so only the bounded heads go through its slice reader.

use super::{HOP_HEADERS, Proxy, websocket_accept};
use crate::core::transport::DynStream;
use anyhow::{Context, Result, bail, ensure};
use courierust::courierust_http::StatusCode;
use courierust::{
    courierust_h1::{self as h1, BodyLen},
    courierust_http::{
        Method, Version,
        header::{HeaderMap, HeaderName, HeaderValue},
        response::ResponseHead,
    },
    courierust_io::{self as wire, SliceReader},
    courierust_ws::handshake,
};
use libcfd::{Body, Request, Response, Stream};
use std::{
    future::Future,
    pin::Pin,
    task::{Context as TaskContext, Poll, ready},
};
use tokio::{
    io::{
        self, AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        BufReader, ReadBuf,
    },
    sync::oneshot,
};
use tokio_util::compat::{
    FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt,
};

const MAX_HEAD: usize = 64 * 1024;
const MAX_CHUNK_LINE: usize = 8192;
const BUFFER: usize = 16 * 1024;

pub(super) struct Reply {
    pub response: Response,
    pub upgraded: Option<Stream>,
}

fn request_head(request: &Request, websocket: bool) -> Result<(Vec<u8>, Method, BodyLen)> {
    let method = Method::from_bytes(request.method.as_str().as_bytes())?;
    let target = request.uri.path_and_query().map_or("/", |p| p.as_str());
    let mut size = method.as_str().len() + target.len() + 13;
    ensure!(size <= MAX_HEAD, "Origin request target too long");
    let mut headers = HeaderMap::new();
    for (name, value) in &request.headers {
        size += name.as_str().len() + value.as_bytes().len() + 4;
        ensure!(size <= MAX_HEAD, "Origin request headers too large");
        headers.append(
            HeaderName::from_bytes(name.as_str().as_bytes())?,
            HeaderValue::from_bytes(value.as_bytes())?,
        );
    }
    if let Some(reason) = h1::host_header_error(Version::HTTP_11, &headers) {
        bail!(reason);
    }
    // libcfd supplies decoded bytes. Only a validated Content-Length can be
    // reused; an unknown-length reader needs fresh HTTP/1 chunk framing.
    let hint = request.body.size_hint();
    let length = match h1::body_length(&headers, Some(&method), None)? {
        BodyLen::Length(n) => {
            ensure!(
                hint.is_none_or(|size| size == n as u64),
                "Origin request length mismatch"
            );
            headers.insert("content-length".into(), n.to_string().into());
            BodyLen::Length(n)
        }
        _ => match hint {
            Some(0) => BodyLen::None,
            Some(n) => {
                headers.insert("content-length".into(), n.to_string().into());
                BodyLen::Length(n.try_into()?)
            }
            None => {
                headers.insert("transfer-encoding".into(), "chunked".into());
                BodyLen::Chunked
            }
        },
    };
    if websocket {
        ensure!(
            matches!(length, BodyLen::None | BodyLen::Length(0)),
            "Unexpected WebSocket request body"
        );
    } else {
        headers.insert("connection".into(), "close".into());
    }
    let mut bytes = Vec::with_capacity(size);
    h1::write_request_head(
        &mut bytes,
        &method,
        &target.parse()?,
        Version::HTTP_11,
        &headers,
    )?;
    ensure!(bytes.len() <= MAX_HEAD, "Origin request headers too large");
    Ok((bytes, method, length))
}

async fn upload(body: Body, length: BodyLen, mut writer: impl AsyncWrite + Unpin) -> Result<()> {
    let mut reader = body.compat();
    match length {
        BodyLen::None | BodyLen::Length(0) => return Ok(()),
        BodyLen::Length(n) => {
            let sent = io::copy(&mut reader.take(n as u64), &mut writer).await?;
            ensure!(sent == n as u64, "Truncated origin request body");
        }
        BodyLen::Chunked => {
            let mut data = vec![0; BUFFER];
            let mut chunk = Vec::with_capacity(BUFFER + 16);
            loop {
                let n = reader.read(&mut data).await?;
                if n == 0 {
                    writer.write_all(h1::CHUNKED_END).await?;
                    break;
                }
                chunk.clear();
                h1::encode_chunk(&data[..n], &mut chunk);
                writer.write_all(&chunk).await?;
                writer.flush().await?;
            }
        }
    }
    writer.flush().await?;
    Ok(())
}

async fn line(
    reader: &mut (impl AsyncBufRead + Unpin),
    bytes: &mut Vec<u8>,
    max: usize,
) -> Result<usize> {
    let n = reader
        .take((max - bytes.len()) as u64)
        .read_until(b'\n', bytes)
        .await?;
    ensure!(
        n >= 2 && bytes.ends_with(b"\r\n"),
        "Incomplete or oversized HTTP/1 line"
    );
    Ok(n)
}

async fn fields(reader: &mut (impl AsyncBufRead + Unpin), limit: usize) -> Result<HeaderMap> {
    let mut block = Vec::new();
    while line(reader, &mut block, limit).await? != 2 {}
    let mut input = wire::BufReader::new(SliceReader::new(&block), block.len());
    let headers = h1::read_headers(&mut input)?;
    ensure!(input.buffered() == 0, "Malformed origin headers");
    Ok(headers)
}

async fn read_head(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<ResponseHead> {
    let mut status_line = Vec::new();
    for _ in 0..=16 {
        status_line.clear();
        line(reader, &mut status_line, MAX_HEAD).await?;
        let (status, version) = h1::parse_status_line(&status_line)?;
        let headers = fields(reader, MAX_HEAD - status_line.len()).await?;
        if !status.is_informational() || status.as_u16() == 101 {
            return Ok(ResponseHead {
                status,
                version,
                headers,
            });
        }
    }
    bail!("Too many informational origin responses")
}

// Only this conversion depends on the header representation chosen by libcfd.
fn edge_response(
    status: StatusCode,
    mut headers: HeaderMap,
    body: Body,
    upgrade: bool,
) -> Result<Response> {
    if !upgrade {
        let names: Vec<_> = headers
            .get_all("connection")
            .filter_map(|v| v.to_str().ok())
            .flat_map(|s| s.split(','))
            .map(|s| s.trim().to_owned())
            .collect();
        for name in &names {
            headers.remove(name);
        }
        for name in HOP_HEADERS {
            headers.remove(name);
        }
    }
    let fields = headers
        .iter()
        .map(|(name, value)| Ok((name.as_bytes().try_into()?, value.as_bytes().try_into()?)))
        .collect::<Result<_>>()?;
    Ok(Response::new(status.as_u16().try_into()?, fields, body))
}

pub(super) async fn exchange(
    proxy: &Proxy,
    mut stream: DynStream,
    request: Request,
    websocket: bool,
) -> Result<Reply> {
    let (bytes, method, length) = request_head(&request, websocket)?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    let (read, write) = io::split(stream);
    let mut reader = BufReader::with_capacity(BUFFER, read);
    let mut pending = None;
    let head = if websocket {
        let head = read_head(&mut reader).await?;
        if head.status.as_u16() == 101 {
            let expected = websocket_accept(&request).context("Invalid WebSocket key")?;
            let headers = &head.headers;
            ensure!(
                head.version == Version::HTTP_11
                    && handshake::header_has_token(headers, "connection", "upgrade")
                    && handshake::header_has_token(headers, "upgrade", "websocket")
                    && !headers.contains_key("transfer-encoding")
                    && !headers.contains_key("content-length")
                    && headers
                        .get_all("sec-websocket-accept")
                        .map(|v| v.as_bytes())
                        .eq([expected.as_bytes()]),
                "Invalid origin WebSocket handshake"
            );
            // Keep the Tokio reader: the first frames can share the 101 read.
            return Ok(Reply {
                response: edge_response(head.status, head.headers, Body::empty(), true)?,
                upgraded: Some(Stream::new(reader.compat(), write.compat_write())),
            });
        }
        head
    } else {
        // An origin can start responding before the edge finishes uploading.
        let mut sending = Box::pin(upload(request.body, length, write));
        let receive = read_head(&mut reader);
        tokio::pin!(receive);
        tokio::select! {
            received = &mut receive => {
                pending = Some(sending);
                received?
            }
            sent = &mut sending => {
                match sent {
                    Ok(()) => receive.await?,
                    Err(upload_error) => match receive.await {
                        Ok(head) => head,
                        Err(_) => return Err(upload_error),
                    },
                }
            }
        }
    };
    let status = head.status;
    ensure!(
        status != StatusCode::SWITCHING_PROTOCOLS,
        "Unsolicited origin upgrade"
    );
    let length = h1::body_length(&head.headers, Some(&method), Some(head.status))?;
    let body = if method == Method::HEAD
        || matches!(status.as_u16(), 204 | 304)
        || length == BodyLen::Length(0)
    {
        Body::empty()
    } else {
        let (pipe, mut output) = io::duplex(BUFFER);
        let (mut done, result) = oneshot::channel();
        proxy.spawn(async move {
            let transfer = async {
                let download = download(&mut reader, &mut output, length);
                tokio::pin!(download);
                if let Some(sending) = pending {
                    tokio::select! {
                        received = &mut download => return received,
                        sent = sending => { let _ = sent; }
                    }
                }
                download.await
            };
            tokio::select! {
                _ = done.closed() => (),
                result = transfer => { let _ = done.send(result); }
            }
        });
        Body::from_reader(
            Download {
                pipe,
                result: Some(result),
            }
            .compat(),
        )
    };
    Ok(Reply {
        response: edge_response(status, head.headers, body, false)?,
        upgraded: None,
    })
}

// A closed pipe alone cannot distinguish normal EOF from a truncated response
// or a cancelled task. Dropping the receiver also interrupts an idle origin.
struct Download {
    pipe: io::DuplexStream,
    result: Option<oneshot::Receiver<Result<()>>>,
}

impl AsyncRead for Download {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buf.filled().len();
        ready!(Pin::new(&mut self.pipe).poll_read(cx, buf))?;
        if buf.filled().len() == start
            && buf.remaining() > 0
            && let Some(result) = &mut self.result
        {
            let outcome = ready!(Pin::new(result).poll(cx));
            self.result = None;
            outcome
                .map_err(io::Error::other)?
                .map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }
}

fn trim_ows_end(value: &[u8]) -> &[u8] {
    let mut end = value.len();
    while end > 0 && matches!(value[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    &value[..end]
}

async fn download(
    reader: &mut (impl AsyncBufRead + Unpin),
    writer: &mut io::DuplexStream,
    length: BodyLen,
) -> Result<()> {
    if length == BodyLen::None {
        io::copy_buf(reader, writer).await?;
        return Ok(());
    }
    let mut size = Vec::new();
    loop {
        let n = if let BodyLen::Length(n) = length {
            n as u64
        } else {
            size.clear();
            line(reader, &mut size, MAX_CHUNK_LINE).await?;
            // Courierust 1.1.3 exposes only a collecting chunk decoder.
            let value = &size[..size.len() - 2];
            let digits = match value.iter().position(|&c| c == b';') {
                Some(i) => trim_ows_end(&value[..i]),
                None => value,
            };
            ensure!(
                (1..=16).contains(&digits.len()) && digits.iter().all(u8::is_ascii_hexdigit),
                "Invalid chunk size"
            );
            let n = u64::from_str_radix(std::str::from_utf8(digits)?, 16)?;
            if n == 0 {
                fields(reader, MAX_HEAD).await?;
                return Ok(());
            }
            n
        };
        let copied = io::copy_buf(&mut reader.take(n), writer).await?;
        ensure!(copied == n, "Truncated origin response body");
        if length != BodyLen::Chunked {
            return Ok(());
        }
        let mut end = [0; 2];
        reader.read_exact(&mut end).await?;
        ensure!(&end == b"\r\n", "Invalid chunk terminator");
    }
}
