//! Bidirectional piping with an optional idle timeout.
//!
//! Shared by the server edge and the client backend pipe. The idle
//! timeout bounds every pipe, so a malicious server cannot park request
//! tasks indefinitely.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The idle-timeout teardown, typed so adapters can recognize it and
/// log through their own budgets — common stays log-free (an ungated
/// log here flooded at low idle-timeout settings, one line per pipe).
#[derive(Debug, thiserror::Error)]
#[error("no traffic for {silent:?} (idle limit {idle:?}), tearing down")]
pub struct IdleTimeout {
    /// how long the pipe had been silent when the limit fired.
    pub silent: Duration,
    /// the configured idle limit.
    pub idle: Duration,
}

/// Extract the typed idle timeout from a pipe error, if it is one.
/// Carried inside the `io::Error` (kind `TimedOut`) so existing
/// kind-based handling keeps working.
pub fn idle_timeout(e: &io::Error) -> Option<&IdleTimeout> {
    e.get_ref().and_then(|r| r.downcast_ref::<IdleTimeout>())
}

/// Pipe `a` <-> `b` bidirectionally. If `idle` is zero this is a plain
/// copy_bidirectional. Otherwise the pipe is torn down when no bytes have
/// moved in either direction for `idle`: idle connections must not
/// hold the per-client stream budget forever. The default is 300 s;
/// 0 opts out explicitly for long-lived streams (WebSockets, downloads,
/// SSE). The idle teardown returns a typed [`IdleTimeout`] inside the
/// `io::Error` — adapters log it through their own budgets.
pub async fn pipe_with_idle_timeout<A, B>(
    mut a: A,
    mut b: B,
    idle: Duration,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    if idle.is_zero() {
        return tokio::io::copy_bidirectional(&mut a, &mut b).await;
    }
    let last = Arc::new(AtomicU64::new(0));
    let base = Instant::now();
    let mut a = ActivityStream::new(a, Arc::clone(&last), base);
    let mut b = ActivityStream::new(b, Arc::clone(&last), base);
    let copy = tokio::io::copy_bidirectional(&mut a, &mut b);
    tokio::pin!(copy);
    // Check at most once per second and at least four times per idle
    // period; detection latency is bounded by one check interval.
    let check = (idle / 4).clamp(Duration::from_millis(50), Duration::from_secs(1));
    loop {
        tokio::select! {
            r = &mut copy => return r,
            _ = tokio::time::sleep(check) => {
                // `last` holds the milliseconds since `base` of the
                // most recent byte in EITHER direction (both ActivityStream
                // wrappers share it). So `base.elapsed() - last` is the
                // current silence duration: time since the last activity.
                // saturating_sub guards the (impossible) case of `last`
                // being ahead of the clock reading.
                let silent = base
                    .elapsed()
                    .saturating_sub(Duration::from_millis(last.load(Ordering::Relaxed)));
                if silent >= idle {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        IdleTimeout { silent, idle },
                    ));
                }
            }
        }
    }
}

/// Stream wrapper that records the last activity (any byte read or
/// written) as milliseconds since `base`.
struct ActivityStream<S> {
    inner: S,
    last: Arc<AtomicU64>,
    base: Instant,
}

impl<S> ActivityStream<S> {
    fn new(inner: S, last: Arc<AtomicU64>, base: Instant) -> Self {
        Self { inner, last, base }
    }

    fn touch(&self) {
        self.last
            .store(self.base.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(&r, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.touch();
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = &r {
            if *n > 0 {
                self.touch();
            }
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Connection-wide data-write pause gate.
///
/// Workaround for an upstream yamux 0.14.1 behavior: drop commands for
/// released stream handles wait behind a pending write frame, so yamux
/// reclaims them only once the write path drains. The server's
/// stream-open guard pauses visitor data writes briefly so that
/// reclamation can catch up. REMOVAL CONDITION: delete this gate,
/// [`PauseStream`] and the guard in the server outbound opener once a
/// yamux release contains the upstream fix (libp2p/rust-yamux PR 223 /
/// issue 235: non-fatal TooManyStreams, drop reclamation not gated on
/// the pending write frame).
#[derive(Clone, Default)]
pub struct DataPauseGate {
    /// Pause deadline as milliseconds since the UNIX epoch; 0 = open.
    until_ms: Arc<AtomicU64>,
}

impl DataPauseGate {
    /// Park data writes for `d` from now. Self-expiring by deadline, so
    /// a dead opener task cannot leave the gate stuck.
    pub fn pause(&self, d: Duration) {
        let ms = SystemTime::now()
            .checked_add(d)
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        self.until_ms.store(ms, Ordering::Relaxed);
    }

    pub fn is_paused(&self) -> bool {
        !self.remaining().is_zero()
    }

    /// Time left on the current pause (zero when open).
    pub fn remaining(&self) -> Duration {
        let until = self.until_ms.load(Ordering::Relaxed);
        if until == 0 {
            return Duration::ZERO;
        }
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        Duration::from_millis(until.saturating_sub(now))
    }
}

/// Stream wrapper that parks WRITES while a [`DataPauseGate`] is
/// paused. Reads, flush and shutdown are never gated — teardown must
/// not be delayed — and the control stream never wraps itself in this:
/// the gate rides only the visitor data pipes.
pub struct PauseStream<S> {
    inner: S,
    gate: DataPauseGate,
    sleep: Pin<Box<tokio::time::Sleep>>,
}

impl<S> PauseStream<S> {
    pub fn new(inner: S, gate: DataPauseGate) -> Self {
        PauseStream {
            inner,
            gate,
            sleep: Box::pin(tokio::time::sleep(Duration::ZERO)),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PauseStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PauseStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.gate.is_paused() {
            // Park until the gate's deadline; the sleep registers the
            // waker so the task resumes exactly when the pause ends.
            let rem = self.gate.remaining();
            self.sleep.as_mut().reset(tokio::time::Instant::now() + rem);
            match self.sleep.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => {}
            }
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Two duplex pairs wired through the pipe; returns the outer ends.
    fn wired(
        idle: Duration,
    ) -> (
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<io::Result<(u64, u64)>>,
    ) {
        let (a_outer, a_inner) = tokio::io::duplex(64);
        let (b_inner, b_outer) = tokio::io::duplex(64);
        let handle = tokio::spawn(pipe_with_idle_timeout(a_inner, b_inner, idle));
        (a_outer, b_outer, handle)
    }

    #[tokio::test]
    async fn zero_idle_is_plain_copy() {
        let (mut a, mut b, handle) = wired(Duration::ZERO);
        a.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        b.write_all(b"pong").await.unwrap();
        a.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        drop(a);
        drop(b);
        assert!(handle.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn idle_timeout_fires_without_traffic() {
        let (a, b, handle) = wired(Duration::from_millis(100));
        let start = Instant::now();
        let r = handle.await.unwrap();
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "idle timeout took too long: {:?}",
            start.elapsed()
        );
        drop(a);
        drop(b);
    }

    #[tokio::test]
    async fn idle_timeout_is_typed_for_adapter_budgets() {
        let (_a, _b, handle) = wired(Duration::from_millis(100));
        let err = handle.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let t = idle_timeout(&err).expect("typed idle timeout");
        assert!(t.silent >= Duration::from_millis(100));
        assert_eq!(t.idle, Duration::from_millis(100));
        // a plain io error is not an idle timeout
        let plain = io::Error::new(io::ErrorKind::BrokenPipe, "x");
        assert!(idle_timeout(&plain).is_none());
    }

    #[tokio::test]
    async fn activity_keeps_the_pipe_alive() {
        let (mut a, _b, handle) = wired(Duration::from_millis(200));
        // Traffic every 50 ms for 500 ms — well past the 200 ms idle limit.
        let writer = tokio::spawn(async move {
            for _ in 0..10 {
                a.write_all(b"x").await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            a
        });
        // While traffic flows the pipe must not have timed out.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!handle.is_finished(), "pipe died despite regular traffic");
        // After the writer stops, the idle timeout fires.
        let _a = writer.await.unwrap();
        let r = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("pipe did not time out after traffic stopped")
            .unwrap();
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
