//! Newline-delimited framing with a hard per-message size cap.
//!
//! MCP's stdio transport sends one JSON-RPC message per line. A peer that
//! never sends a newline (or sends a gigantic one) must not be able to make
//! the proxy buffer unbounded amounts of memory, so lines longer than the
//! configured cap are discarded and reported as [`Frame::Oversized`], keeping
//! only a short head and tail for diagnostics and id recovery.

use std::io;

use tokio::io::{AsyncBufRead, AsyncBufReadExt};

/// Number of bytes kept from the start and the end of an oversized line.
pub const SNIPPET_BYTES: usize = 4096;

/// One unit read from a newline-delimited stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// A complete line, without its trailing `\n` or `\r\n`.
    Line(Vec<u8>),
    /// A line that exceeded the size cap. Its contents were discarded except
    /// for the first and last [`SNIPPET_BYTES`] bytes.
    Oversized {
        /// Total length of the line in bytes.
        len: usize,
        /// The first bytes of the line.
        head: Vec<u8>,
        /// The last bytes of the line.
        tail: Vec<u8>,
    },
}

/// Reads newline-delimited frames from an async buffered reader.
#[derive(Debug)]
pub struct LineReader<R> {
    inner: R,
    max_line_bytes: usize,
}

impl<R: AsyncBufRead + Unpin> LineReader<R> {
    /// Creates a reader that rejects lines longer than `max_line_bytes`.
    pub fn new(inner: R, max_line_bytes: usize) -> Self {
        Self {
            inner,
            max_line_bytes: max_line_bytes.max(1),
        }
    }

    /// Reads the next frame. Returns `Ok(None)` at end of stream.
    ///
    /// A final line that is not terminated by a newline is still returned.
    pub async fn next_frame(&mut self) -> io::Result<Option<Frame>> {
        let mut line = Vec::new();
        let mut tail = Vec::new();
        let mut len = 0usize;
        let mut oversized = false;
        let mut read_anything = false;

        loop {
            let available = self.inner.fill_buf().await?;
            if available.is_empty() {
                break;
            }
            read_anything = true;
            let newline = available.iter().position(|&b| b == b'\n');
            let chunk = &available[..newline.unwrap_or(available.len())];
            len += chunk.len();
            if oversized {
                if line.len() < SNIPPET_BYTES {
                    let take = (SNIPPET_BYTES - line.len()).min(chunk.len());
                    line.extend_from_slice(&chunk[..take]);
                }
                push_tail(&mut tail, chunk);
            } else if len > self.max_line_bytes {
                oversized = true;
                line.extend_from_slice(chunk);
                tail = line[line.len().saturating_sub(SNIPPET_BYTES)..].to_vec();
                line.truncate(SNIPPET_BYTES);
            } else {
                line.extend_from_slice(chunk);
            }
            let consumed = chunk.len() + usize::from(newline.is_some());
            let found_newline = newline.is_some();
            self.inner.consume(consumed);
            if found_newline {
                break;
            }
        }

        if !read_anything {
            return Ok(None);
        }
        if oversized {
            if tail.len() > SNIPPET_BYTES {
                tail.drain(..tail.len() - SNIPPET_BYTES);
            }
            if tail.last() == Some(&b'\r') {
                tail.pop();
            }
            return Ok(Some(Frame::Oversized {
                len,
                head: line,
                tail,
            }));
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        Ok(Some(Frame::Line(line)))
    }
}

fn push_tail(tail: &mut Vec<u8>, chunk: &[u8]) {
    tail.extend_from_slice(chunk);
    if tail.len() > 2 * SNIPPET_BYTES {
        tail.drain(..tail.len() - SNIPPET_BYTES);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    async fn frames(input: &[u8], max: usize, capacity: usize) -> Vec<Frame> {
        let reader = BufReader::with_capacity(capacity, input);
        let mut lines = LineReader::new(reader, max);
        let mut out = Vec::new();
        while let Some(frame) = lines.next_frame().await.unwrap() {
            out.push(frame);
        }
        out
    }

    fn line(s: &str) -> Frame {
        Frame::Line(s.as_bytes().to_vec())
    }

    #[tokio::test]
    async fn splits_lines_and_strips_crlf() {
        let got = frames(b"one\ntwo\r\n\nlast", 1024, 3).await;
        assert_eq!(got, vec![line("one"), line("two"), line(""), line("last")]);
    }

    #[tokio::test]
    async fn empty_input_yields_nothing() {
        assert!(frames(b"", 1024, 8).await.is_empty());
    }

    #[tokio::test]
    async fn oversized_lines_are_reported_and_reading_recovers() {
        let mut input = Vec::new();
        input.extend_from_slice(b"HEAD");
        input.extend(std::iter::repeat_n(b'x', 10_000));
        input.extend_from_slice(b"TAIL\nnext\n");
        let got = frames(&input, 100, 64).await;
        assert_eq!(got.len(), 2);
        match &got[0] {
            Frame::Oversized { len, head, tail } => {
                assert_eq!(*len, 10_008);
                assert!(head.starts_with(b"HEAD"));
                assert_eq!(head.len(), SNIPPET_BYTES);
                assert!(tail.ends_with(b"TAIL"));
                assert_eq!(tail.len(), SNIPPET_BYTES);
            }
            other => panic!("expected oversized frame, got {other:?}"),
        }
        assert_eq!(got[1], line("next"));
    }

    #[tokio::test]
    async fn line_exactly_at_limit_is_accepted() {
        let got = frames(b"12345\n123456\n", 5, 2).await;
        assert_eq!(got[0], line("12345"));
        assert!(matches!(got[1], Frame::Oversized { len: 6, .. }));
    }
}
