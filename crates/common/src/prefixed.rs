//! A stream that first yields `prefix` bytes, then delegates to the inner
//! stream — hands bytes read past the HTTP header terminator to the next
//! protocol layer (yamux) instead of discarding them. The client needs it
//! for bytes past the 101 response (issue #10), the server for bytes a
//! client pipelines after its Upgrade request (#190). One implementation
//! in common so the two sides cannot drift apart.

pub struct PrefixedStream<S> {
    pub prefix: std::io::Cursor<Vec<u8>>,
    pub inner: S,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let pos = self.prefix.position() as usize;
        let total = self.prefix.get_ref().len();
        if pos < total {
            let take = (total - pos).min(buf.remaining());
            let start = pos;
            buf.put_slice(&self.prefix.get_ref()[start..start + take]);
            self.prefix.set_position((pos + take) as u64);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn yields_prefix_then_inner_bytes() {
        let (a, mut b) = tokio::io::duplex(64);
        let mut io = PrefixedStream {
            prefix: std::io::Cursor::new(b"PREFIX".to_vec()),
            inner: a,
        };
        b.write_all(b"INNER").await.unwrap();
        drop(b);
        let mut out = Vec::new();
        io.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"PREFIXINNER");
    }

    #[tokio::test]
    async fn empty_prefix_delegates_directly() {
        let (a, mut b) = tokio::io::duplex(64);
        let mut io = PrefixedStream {
            prefix: std::io::Cursor::new(Vec::new()),
            inner: a,
        };
        b.write_all(b"INNER").await.unwrap();
        drop(b);
        let mut out = Vec::new();
        io.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"INNER");
    }

    #[tokio::test]
    async fn pipelined_bytes_past_the_header_terminator_reach_the_next_layer() {
        // #190 integration pattern (both roles): a peer pipelines its
        // first yamux bytes with the HTTP Upgrade request/response. One
        // write carries headers + pipelined bytes; read_headers may
        // consume all of them, so the bytes past the terminator must be
        // prepended to the stream the next layer reads.
        let (mut a, mut b) = tokio::io::duplex(256);
        b.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\nPIPELINED")
            .await
            .unwrap();
        let (buf, end) =
            crate::headers::read_headers(&mut a, std::time::Duration::from_secs(5), 64 * 1024)
                .await
                .unwrap();
        assert_eq!(&buf[end..], b"PIPELINED");
        let mut io = PrefixedStream {
            prefix: std::io::Cursor::new(buf[end..].to_vec()),
            inner: a,
        };
        // The pipelined bytes come first …
        let mut first = [0u8; 9];
        io.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"PIPELINED");
        // … then bytes the peer sends later arrive via the inner stream.
        b.write_all(b"LATER").await.unwrap();
        let mut rest = [0u8; 5];
        io.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"LATER");
    }
}
