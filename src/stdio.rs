//! The client's stdin and stdout, serviced by dedicated threads.
//!
//! tokio's `Stdin` and `Stdout` hand every single read and write to the
//! blocking thread pool, which costs a thread hand-off per operation and
//! dominated the proxy's per-message overhead. The descriptors belong to the
//! client and may be shared with the parent process, so they cannot simply
//! be switched to non-blocking mode either. Instead one thread blocks on
//! stdin and one on stdout for the whole session, and the async relay talks
//! to them through channels: one wake-up per chunk or batch of messages.

use std::io::{self, BufWriter, Read, Write};
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncBufRead, AsyncRead, ReadBuf};
use tokio::sync::{mpsc, oneshot};

const CHUNK: usize = 64 * 1024;

/// An [`AsyncBufRead`] over chunks read from a blocking source by a
/// dedicated thread.
///
/// The thread stops at end of input, on an error, or once the reader is gone
/// and the next read completes. A read that blocks forever keeps the thread
/// alive until the process exits, which is fine: nothing waits for it.
#[derive(Debug)]
pub(crate) struct ThreadedReader {
    chunks: mpsc::Receiver<io::Result<Vec<u8>>>,
    chunk: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl ThreadedReader {
    /// Starts reading `source` on a new thread called `name`.
    pub(crate) fn spawn<R>(name: &str, mut source: R) -> io::Result<Self>
    where
        R: Read + Send + 'static,
    {
        let (sender, chunks) = mpsc::channel(4);
        std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                let mut buffer = vec![0u8; CHUNK];
                loop {
                    match source.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(n) => {
                            if sender.blocking_send(Ok(buffer[..n].to_vec())).is_err() {
                                break;
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                        Err(err) => {
                            let _ = sender.blocking_send(Err(err));
                            break;
                        }
                    }
                }
            })?;
        Ok(Self {
            chunks,
            chunk: Vec::new(),
            pos: 0,
            eof: false,
        })
    }

    fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pos >= self.chunk.len() && !self.eof {
            match ready!(self.chunks.poll_recv(cx)) {
                Some(Ok(chunk)) => {
                    self.chunk = chunk;
                    self.pos = 0;
                }
                Some(Err(err)) => return Poll::Ready(Err(err)),
                None => self.eof = true,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for ThreadedReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_chunk(cx))?;
        let available = &this.chunk[this.pos..];
        let n = available.len().min(buf.remaining());
        buf.put_slice(&available[..n]);
        this.pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncBufRead for ThreadedReader {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        ready!(this.poll_chunk(cx))?;
        Poll::Ready(Ok(&this.chunk[this.pos..]))
    }

    fn consume(self: Pin<&mut Self>, amt: usize) {
        let this = self.get_mut();
        this.pos = (this.pos + amt).min(this.chunk.len());
    }
}

/// Writes each message from `messages`, followed by a newline, to `sink` on
/// a new thread called `name`. Messages already queued are written together
/// and flushed once.
///
/// The returned receiver resolves when the channel has closed and every
/// message has been flushed, or when writing failed.
pub(crate) fn spawn_writer<W>(
    name: &str,
    sink: W,
    mut messages: mpsc::Receiver<Vec<u8>>,
) -> io::Result<oneshot::Receiver<io::Result<()>>>
where
    W: Write + Send + 'static,
{
    let (done, finished) = oneshot::channel();
    std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            let mut out = BufWriter::with_capacity(CHUNK, sink);
            let mut write_all = || -> io::Result<()> {
                while let Some(mut message) = messages.blocking_recv() {
                    message.push(b'\n');
                    out.write_all(&message)?;
                    while let Ok(mut next) = messages.try_recv() {
                        next.push(b'\n');
                        out.write_all(&next)?;
                    }
                    out.flush()?;
                }
                out.flush()
            };
            let _ = done.send(write_all());
        })?;
    Ok(finished)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::{Frame, LineReader};
    use std::io::Cursor;
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn reader_yields_lines_across_chunks() {
        let mut input = Vec::new();
        for i in 0..2_000 {
            input.extend_from_slice(format!("{{\"line\":{i}}}\n").as_bytes());
        }
        let reader = ThreadedReader::spawn("test-reader", Cursor::new(input)).unwrap();
        let mut lines = LineReader::new(reader, 1024);
        let mut count = 0;
        while let Some(frame) = lines.next_frame().await.unwrap() {
            assert_eq!(
                frame,
                Frame::Line(format!("{{\"line\":{count}}}").into_bytes())
            );
            count += 1;
        }
        assert_eq!(count, 2_000);
    }

    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn writer_terminates_messages_and_reports_completion() {
        let sink = Shared::default();
        let (sender, receiver) = mpsc::channel(8);
        let finished = spawn_writer("test-writer", sink.clone(), receiver).unwrap();
        for i in 0..100 {
            sender.send(format!("m{i}").into_bytes()).await.unwrap();
        }
        drop(sender);
        finished.await.unwrap().unwrap();
        let written = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        let expected: String = (0..100).map(|i| format!("m{i}\n")).collect();
        assert_eq!(written, expected);
    }

    struct Failing;

    impl Write for Failing {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
        }
    }

    #[tokio::test]
    async fn writer_reports_errors() {
        let (sender, receiver) = mpsc::channel(8);
        let finished = spawn_writer("test-writer", Failing, receiver).unwrap();
        sender.send(b"x".to_vec()).await.unwrap();
        let err = finished.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }
}
