//! Bridge Courierust's synchronous handshake to Tokio. Once connected, only
//! complete encrypted records are queued. Idle tunnels hold no worker thread.
use super::{DynStream, boxed_stream};
use anyhow::{Context, Result};
use courierust::{
    courierust_crypto::sha256::sha256, courierust_io as wire, courierust_tls::TlsStream,
};
use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context as TaskContext, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    runtime::Handle,
    sync::Semaphore,
};
use tokio_util::sync::CancellationToken;

const RECORD: usize = 16 * 1024;
static HANDSHAKES: Semaphore = Semaphore::const_new(64);

struct Handshake {
    stream: DynStream,
    cancel: CancellationToken,
}

impl Handshake {
    fn wait<T>(
        cancel: &CancellationToken,
        io: impl Future<Output = io::Result<T>>,
    ) -> courierust::Result<T> {
        Handle::current().block_on(async {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(courierust::Error::io("handshake cancelled")),
                result = io => Ok(result?),
            }
        })
    }
}

#[derive(Default)]
struct Buffers {
    handshake: Option<Handshake>,
    incoming: VecDeque<u8>,
    outgoing: VecDeque<u8>,
}

#[derive(Clone, Default)]
pub(super) struct Wire(Arc<Mutex<Buffers>>);

impl Wire {
    fn lock(&self) -> MutexGuard<'_, Buffers> {
        self.0.lock().unwrap_or_else(|err| err.into_inner())
    }
}

impl wire::Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> courierust::Result<usize> {
        let mut io = self.lock();
        if let Some(h) = &mut io.handshake {
            return Handshake::wait(&h.cancel, h.stream.read(buf));
        }
        if io.incoming.is_empty() {
            return Err(courierust::Error::new(courierust::ErrorKind::WouldBlock));
        }
        Ok(std::io::Read::read(&mut io.incoming, buf)?)
    }
}

impl wire::Write for Wire {
    fn write(&mut self, buf: &[u8]) -> courierust::Result<usize> {
        let mut io = self.lock();
        if let Some(h) = &mut io.handshake {
            return Handshake::wait(&h.cancel, h.stream.write(buf));
        }
        if io.outgoing.len().saturating_add(buf.len()) > 3 * RECORD {
            return Err(courierust::Error::io("TLS pending output limit exceeded"));
        }
        io.outgoing.extend(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> courierust::Result<()> {
        if let Some(h) = &mut self.lock().handshake {
            Handshake::wait(&h.cancel, h.stream.flush())?;
        }
        Ok(())
    }
}

pub(super) async fn handshake(
    stream: DynStream,
    run: impl FnOnce(Wire, Wire) -> Result<TlsStream<Wire, Wire>> + Send + 'static,
) -> Result<(DynStream, Option<[u8; 32]>)> {
    let permit = HANDSHAKES
        .try_acquire()
        .context("TLS handshake capacity reached")?;
    let cancel = CancellationToken::new();
    let _guard = cancel.clone().drop_guard();
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let io = Wire::default();
        io.lock().handshake = Some(Handshake { stream, cancel });
        let tls = run(io.clone(), io.clone())?;
        let peer = tls.peer_certificate().map(sha256);
        let stream = io
            .lock()
            .handshake
            .take()
            .context("missing TLS transport")?
            .stream;
        Ok((
            boxed_stream(AsyncTls {
                io,
                stream,
                tls,
                writer_waiting: false,
                closing: false,
            }),
            peer,
        ))
    });
    tokio::time::timeout(crate::core::net::HANDSHAKE_TIMEOUT, task)
        .await
        .context("TLS handshake deadline expired")??
}

struct AsyncTls {
    io: Wire,
    stream: DynStream,
    tls: TlsStream<Wire, Wire>,
    writer_waiting: bool,
    closing: bool,
}

impl AsyncTls {
    fn poll_output(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let result = self.drain(cx);
        self.writer_waiting = result.is_pending();
        result
    }

    fn drain(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let mut io = self.io.lock();
        while !io.outgoing.is_empty() {
            let n = ready!(Pin::new(&mut self.stream).poll_write(cx, io.outgoing.as_slices().0))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            io.outgoing.drain(..n);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for AsyncTls {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // A socket retains only the last write waker. Never displace a blocked
        // writer with a reader that can finish before the socket is writable.
        if !self.writer_waiting {
            let _ = self.drain(cx)?;
        }
        loop {
            let result = wire::Read::read(
                &mut self.tls,
                buf.initialize_unfilled_to(buf.remaining().min(RECORD)),
            );
            match result {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e)
                    if matches!(
                        e.kind,
                        courierust::ErrorKind::Timeout | courierust::ErrorKind::WouldBlock
                    ) => {}
                Err(e) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e))),
            }
            let mut encrypted = [0u8; RECORD];
            let mut input = ReadBuf::new(&mut encrypted);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut input))?;
            if input.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.io.lock().incoming.extend(input.filled());
        }
    }
}

impl AsyncWrite for AsyncTls {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_output(cx))?;
        let n = buf.len().min(RECORD);
        self.tls
            .write_all(&buf[..n])
            .map_err(|e| io::Error::other(e.to_string()))?;
        let _ = self.drain(cx)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_output(cx))?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if !self.closing {
            self.tls
                .close_notify()
                .map_err(|e| io::Error::other(e.to_string()))?;
            self.closing = true;
        }
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
