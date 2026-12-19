use anyhow::{Context as _, Result, ensure};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

const MAX_HELLO: usize = 64 * 1024;
const MAX_RECORDS: usize = 32;

/// Capture complete records for replay, even when the handshake header or SNI
/// spans records. No TLS keys or plaintext application data are required.
pub async fn peek_client_hello_sni<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(String, Vec<u8>)> {
    let mut prefix = Vec::with_capacity(2048);
    let mut hello = Vec::with_capacity(2048);
    for _ in 0..MAX_RECORDS {
        let mut header = [0; 5];
        reader
            .read_exact(&mut header)
            .await
            .context("read TLS record header")?;
        ensure!(header[0] == 22 && header[1] == 3, "expected TLS handshake");
        let n = u16::from_be_bytes([header[3], header[4]]) as usize;
        ensure!(
            (1..=16384).contains(&n) && hello.len() + n <= MAX_HELLO,
            "invalid TLS ClientHello size"
        );
        prefix.extend_from_slice(&header);
        let start = prefix.len();
        prefix.resize(start + n, 0);
        reader
            .read_exact(&mut prefix[start..])
            .await
            .context("read TLS ClientHello")?;
        hello.extend_from_slice(&prefix[start..]);
        ensure!(hello[0] == 1, "expected ClientHello");
        if hello.len() < 4 {
            continue;
        }
        let end = 4 + u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize;
        ensure!(end <= MAX_HELLO, "ClientHello exceeds 64 KiB");
        if let Some(body) = hello.get(4..end) {
            return Ok((
                server_name(body).context("missing or malformed TLS SNI")?,
                prefix,
            ));
        }
    }
    anyhow::bail!("too many TLS ClientHello records")
}

fn word(input: &mut &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(input.split_off(..2)?.try_into().ok()?))
}

fn vector<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::from(word(input)?);
    input.split_off(..len)
}

fn server_name(body: &[u8]) -> Option<String> {
    let mut data = body.get(34..)?; // legacy version and random
    let session = *data.split_off_first()? as usize;
    if session > 32 {
        return None;
    }
    data.split_off(..session)?;
    let suites = vector(&mut data)?;
    if suites.is_empty() || !suites.len().is_multiple_of(2) {
        return None;
    }
    let compressions = *data.split_off_first()? as usize;
    if compressions == 0 {
        return None;
    }
    data.split_off(..compressions)?;
    let mut extensions = vector(&mut data)?;
    if !data.is_empty() {
        return None;
    }
    let mut name = None;
    while !extensions.is_empty() {
        let kind = word(&mut extensions)?;
        let mut ext = vector(&mut extensions)?;
        if kind != 0 {
            continue;
        }
        if name.is_some() {
            return None;
        }
        let mut names = vector(&mut ext)?;
        if !ext.is_empty() || names.split_off_first()? != &0 {
            return None;
        }
        let host = std::str::from_utf8(vector(&mut names)?).ok()?;
        if !names.is_empty() || !super::valid_dns_name(host) {
            return None;
        }
        name = Some(host.to_ascii_lowercase());
    }
    name
}

pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let remain = &this.prefix[this.pos..];
            let n = remain.len().min(buf.remaining());
            buf.put_slice(&remain[..n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                this.prefix = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fragmented_hello_preserves_records_and_remaining_data() {
        let mut hello = vec![1, 0, 0, 64, 3, 3];
        hello.extend([0; 32]);
        hello.extend([0, 0, 2, 0x13, 1, 1, 0, 0, 21, 0, 0, 0, 17, 0, 15, 0, 0, 12]);
        hello.extend(b"Example.TEST");
        let mut wire = Vec::new();
        for part in hello.chunks(3) {
            wire.extend([22, 3, 3, 0, part.len() as u8]);
            wire.extend(part);
        }
        let end = wire.len();
        wire.extend(b"next");
        let mut stream = wire.as_slice();
        let (name, prefix) = peek_client_hello_sni(&mut stream).await.unwrap();
        assert_eq!(name, "example.test");
        assert_eq!(prefix, &wire[..end]);
        assert_eq!(stream, b"next");
        let mut replay = PrefixedStream::new(prefix, stream);
        let mut bytes = Vec::new();
        replay.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, wire);
        assert!(peek_client_hello_sni(&mut &wire[..end - 1]).await.is_err());
        let mut repeated = hello[4..].to_vec();
        repeated[42] = 42;
        repeated.extend_from_within(43..);
        assert!(server_name(&repeated).is_none());
        hello[46] = 20;
        assert!(server_name(&hello[4..]).is_none());
        wire[end - 1] = 0;
        assert!(peek_client_hello_sni(&mut wire.as_slice()).await.is_err());
    }
}
