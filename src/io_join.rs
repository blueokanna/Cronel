use std::{
    future::poll_fn,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const INITIAL_BUFFER_SIZE: usize = 4 * 1024;
const MAX_BUFFER_SIZE: usize = 32 * 1024;

enum TransferState {
    Copying,
    Flushing,
    ShuttingDown,
    Done,
}

struct Transfer {
    buf: Vec<u8>,
    pos: usize,
    end: usize,
    bytes_read: u64,
    needs_flush: bool,
    state: TransferState,
}

impl Transfer {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
            end: 0,
            bytes_read: 0,
            needs_flush: false,
            state: TransferState::Copying,
        }
    }

    fn poll<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
    ) -> Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut reader = Pin::new(reader);
        let mut writer = Pin::new(writer);
        let budget = ready!(tokio::task::coop::poll_proceed(cx));

        loop {
            match self.state {
                TransferState::Copying => {
                    while self.pos < self.end {
                        let n = ready!(retry_interrupted(|| {
                            writer
                                .as_mut()
                                .poll_write(cx, &self.buf[self.pos..self.end])
                        }))?;
                        if n == 0 {
                            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                        }
                        self.pos += n;
                        self.needs_flush = true;
                        budget.made_progress();
                    }

                    // Grow only after draining a full buffer. Idle and small-message
                    // directions retain their initial capacity.
                    let size = self.buf.len();
                    if self.end == size && size < MAX_BUFFER_SIZE {
                        self.buf.resize((size * 2).max(INITIAL_BUFFER_SIZE), 0);
                    }
                    self.pos = 0;
                    self.end = 0;

                    let mut buf = ReadBuf::new(&mut self.buf);
                    match retry_interrupted(|| reader.as_mut().poll_read(cx, &mut buf))? {
                        Poll::Ready(()) => {
                            budget.made_progress();
                            self.end = buf.filled().len();
                            self.bytes_read += self.end as u64;
                            if self.end == 0 {
                                self.buf = Vec::new();
                                self.state = TransferState::Flushing;
                            }
                        }
                        Poll::Pending => {
                            // A buffered writer may need to flush before the reader
                            // can receive a response from the remote end.
                            if self.needs_flush {
                                ready!(writer.as_mut().poll_flush(cx))?;
                                self.needs_flush = false;
                                budget.made_progress();
                            }
                            return Poll::Pending;
                        }
                    }
                }
                TransferState::Flushing => {
                    ready!(writer.as_mut().poll_flush(cx))?;
                    budget.made_progress();
                    self.state = TransferState::ShuttingDown;
                }
                TransferState::ShuttingDown => {
                    ready!(writer.as_mut().poll_shutdown(cx))?;
                    budget.made_progress();
                    self.state = TransferState::Done;
                }
                TransferState::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

fn retry_interrupted<T>(mut poll: impl FnMut() -> Poll<io::Result<T>>) -> Poll<io::Result<T>> {
    loop {
        match poll() {
            Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

pub async fn join<A, B>(a: A, b: B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (a_to_b, b_to_a, err) = join_counted(a, b).await;
    match err {
        Some(err) => Err(err),
        None => Ok((a_to_b, b_to_a)),
    }
}

pub async fn join_counted<A, B>(mut a: A, mut b: B) -> (u64, u64, Option<io::Error>)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut a_to_b = Transfer::new();
    let mut b_to_a = Transfer::new();
    let err = poll_fn(|cx| {
        let forward = a_to_b.poll(cx, &mut a, &mut b)?;
        let reverse = b_to_a.poll(cx, &mut b, &mut a)?;
        ready!(forward);
        ready!(reverse);
        Poll::Ready(Ok(()))
    })
    .await
    .err();

    (a_to_b.bytes_read, b_to_a.bytes_read, err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncWriteExt, duplex};

    #[tokio::test]
    async fn counted_join_keeps_bytes_read_before_a_failed_write() {
        let (mut source, a) = duplex(64);
        let (target, b) = duplex(64);
        source.write_all(b"request").await.unwrap();
        drop(target);

        let (forward, reverse, error) = join_counted(a, b).await;
        assert_eq!((forward, reverse), (7, 0));
        assert_eq!(error.unwrap().kind(), io::ErrorKind::BrokenPipe);
    }
}
