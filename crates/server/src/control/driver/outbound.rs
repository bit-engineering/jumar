//! The bounded stream-open request queue plus the transport-cap guard.
//! The queue cap equals the per-client stream limit: every queued
//! request corresponds to a visitor holding a stream permit, so
//! legitimate load never reaches it.
//!
//! The guard is a WORKAROUND for an upstream yamux 0.14.1 behavior:
//! drop commands for released stream handles wait behind a pending
//! write frame, so under write backpressure yamux's stream count lags
//! the application's slots — and an outbound open at the count cap
//! tears down the WHOLE connection (TooManyStreams -> cleanup ->
//! drop_all_streams). REMOVAL CONDITION: remove the guard, the pause
//! gate (pipe::DataPauseGate) and the drop counter once a yamux RELEASE
//! contains the upstream fix (tracked in rust-yamux#242: non-fatal
//! TooManyStreams on both paths, drop reclamation not gated on the
//! pending write frame). Until then the guard never calls poll_new_outbound at
//! the estimated cap: it pauses visitor data writes briefly so
//! reclamation can catch up, and rejects single opens gracefully when
//! the estimate stays at the cap.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures::io::{AsyncRead, AsyncWrite};

use jumar_common::pipe::DataPauseGate;

use crate::state::{CountedStream, OpenFailure, OpenRequest};

/// How long a guard pause parks visitor data writes. Tuned
/// empirically; safety never depends on it — when the bound expires
/// the guard either sees a recovered estimate or rejects that one open.
const PAUSE_BOUND: Duration = Duration::from_millis(100);

/// The stream-cap guard, separated from the request queue so the
/// upstream-yamux workaround (module doc) and its removal condition
/// have ONE home. Behavior is pinned by the tests below — keep any
/// future move mechanical.
struct StreamCapGuard {
    /// yamux max_num_streams of this connection. yamux counts EVERY
    /// stream — including the one client-opened control stream (v4
    /// invariant: exactly one) — while the estimate counts only
    /// server-outbound opens, so the guard reserves one slot for the
    /// control stream (see [`StreamCapGuard::outbound_cap`]).
    transport_cap: usize,
    /// Drop reports for handed-out handles. Every opened stream is
    /// wrapped in a [`CountedStream`] whose Drop reports here exactly
    /// once — sender failure, receiver cancellation and the no-waiter
    /// case included — so no manual report site can miss a drop.
    drops: Arc<AtomicUsize>,
    /// Data-write pause gate shared with this connection's visitor pipes.
    gate: DataPauseGate,
    /// Successful opens so far.
    opened: usize,
    /// Drops a completed pause cycle confirmed as reclaimed.
    confirmed_drops: usize,
    /// Running pause cycle: start time + drop snapshot at its start.
    pause: Option<PauseCycle>,
}

/// Bounded queue of pending stream-open requests. Timed-out visitors
/// leave their OpenRequest behind (the oneshot receiver is dropped), so
/// without a cap a slow driver plus visitor churn would accumulate
/// entries without bound.
pub(super) struct OutboundOpener {
    pending: VecDeque<OpenRequest>,
    cap: usize,
    cap_guard: StreamCapGuard,
}

#[derive(Clone, Copy)]
struct PauseCycle {
    started: Instant,
    snapshot: usize,
}

/// What the cap guard decided for this wake.
#[derive(Debug, PartialEq, Eq)]
enum Guard {
    /// Estimated count below the transport cap: open.
    Open,
    /// At the estimated cap: hold (pause cycle running or just started).
    Hold,
    /// Pause bound expired and the estimate still says cap: reject one.
    Reject,
}

impl StreamCapGuard {
    fn new(transport_cap: usize, drops: Arc<AtomicUsize>, gate: DataPauseGate) -> Self {
        StreamCapGuard {
            transport_cap,
            drops,
            gate,
            opened: 0,
            confirmed_drops: 0,
            pause: None,
        }
    }

    /// All drop reports observed so far.
    fn observed_drops(&self) -> usize {
        self.drops.load(Ordering::Relaxed)
    }

    /// Upper-bound estimate of yamux's stream count: every opened stream
    /// minus the drops a completed pause cycle confirmed as reclaimed.
    /// Unconfirmed drops count as still held — the pessimistic direction.
    /// Between pause cycles the estimate counts LIFETIME opens, so it
    /// reaches the cap periodically even without lag (documented in
    /// THREAT-MODEL as a periodic-pause throughput tax).
    /// Residual (documented in THREAT-MODEL): confirming at pause expiry
    /// assumes the pause gave yamux's poll the chance to reclaim; under
    /// sustained backpressure — not only a fully stalled peer — that
    /// assumption can fail and the estimate can run below the real count;
    /// a fully stalled peer is additionally bounded by the write stall
    /// timeout.
    fn estimate(&self) -> usize {
        self.opened.saturating_sub(self.confirmed_drops)
    }

    /// The cap for server-outbound opens: the transport cap minus one,
    /// reserving the single client-opened control stream that yamux
    /// also counts. Without this reservation the guard's stop line sits
    /// one open too high: at estimate == transport_cap - 1 it would still
    /// open, while the real yamux count (estimate + control stream) is
    /// already AT the cap — the fatal open this guard exists to prevent.
    fn outbound_cap(&self) -> usize {
        self.transport_cap.saturating_sub(1)
    }

    /// The cap guard, pure apart from starting the pause gate.
    fn guard(&mut self, now: Instant) -> Guard {
        if self.estimate() < self.outbound_cap() {
            return Guard::Open;
        }
        let Some(c) = self.pause else {
            // Churn triggered: an open is pending at the estimated cap.
            // Pause visitor data writes so yamux's poll can reclaim the
            // dropped handles the estimate still counts.
            let snapshot = self.observed_drops();
            self.gate.pause(PAUSE_BOUND);
            self.pause = Some(PauseCycle {
                started: now,
                snapshot,
            });
            return Guard::Hold;
        };
        if now.saturating_duration_since(c.started) < PAUSE_BOUND {
            return Guard::Hold;
        }
        // Bound expired: confirm the drops that existed when the pause
        // started (the pause gave reclamation the chance to catch up).
        let snapshot = c.snapshot;
        self.pause = None;
        self.confirmed_drops = self.confirmed_drops.max(snapshot);
        if self.estimate() >= self.outbound_cap() {
            Guard::Reject
        } else {
            Guard::Open
        }
    }

    /// Record one successful open.
    fn note_opened(&mut self) {
        self.opened += 1;
    }
}

impl OutboundOpener {
    pub(super) fn new(
        cap: usize,
        transport_cap: usize,
        drops: Arc<AtomicUsize>,
        gate: DataPauseGate,
    ) -> Self {
        OutboundOpener {
            pending: VecDeque::new(),
            cap,
            cap_guard: StreamCapGuard::new(transport_cap, drops, gate),
        }
    }

    /// Queue one request. Timed-out visitors leave closed receivers
    /// behind; purge them first so they neither count against the cap
    /// nor cause a live waiter to be failed. At the cap, fail the
    /// OLDEST live waiter promptly (the send fails silently if that
    /// visitor already timed out and left) and take the new request —
    /// the queue stays bounded.
    pub(super) fn push(&mut self, req: OpenRequest) {
        self.pending.retain(|r| !r.is_closed());
        if self.pending.len() >= self.cap {
            if let Some(stale) = self.pending.pop_front() {
                let _ = stale.send(Err(OpenFailure::Gone));
            }
        }
        self.pending.push_back(req);
    }

    /// Pop the oldest LIVE waiter, discarding receivers whose visitor
    /// timed out — a dead entry must not be served ahead of a live one.
    /// Returns None when no live waiter remains.
    fn pop_live(&mut self) -> Option<OpenRequest> {
        while let Some(r) = self.pending.pop_front() {
            if !r.is_closed() {
                return Some(r);
            }
        }
        None
    }

    /// Answer one waiter when yamux has a new outbound stream ready.
    /// Returns the yamux error on open failure so the caller can log it
    /// with the connection context. The cap guard runs first: at the
    /// estimated transport cap it holds (pause cycle) or rejects ALL
    /// queued waiters gracefully with `AtCapacity` (one pause cycle per
    /// batch), which the edge maps to its stream-limit rejection —
    /// never a fatal poll_new_outbound at cap.
    pub(super) fn poll_outbound<S>(
        &mut self,
        conn: &mut yamux::Connection<S>,
        cx: &mut Context<'_>,
    ) -> Option<yamux::ConnectionError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if self.pending.is_empty() {
            return None;
        }
        match self.cap_guard.guard(Instant::now()) {
            Guard::Hold => return None,
            Guard::Reject => {
                // Answer ALL live waiters in this one cycle: a single
                // pause cycle per batch instead of per waiter (answering
                // one waiter per cycle used to cost N consecutive 100 ms
                // data pauses for N queued opens). New arrivals start a
                // fresh cycle, so the pause share stays ~one bound per
                // batch. The edge maps AtCapacity to its stream-limit
                // rejection — never a fatal open at the cap.
                while let Some(r) = self.pop_live() {
                    let _ = r.send(Err(OpenFailure::AtCapacity));
                }
                return None;
            }
            Guard::Open => {}
        }
        match conn.poll_new_outbound(cx) {
            Poll::Ready(Ok(s)) => {
                self.cap_guard.note_opened();
                // The RAII wrapper reports the drop wherever the handle
                // dies: a failed send returns it in the Err and it drops
                // at the end of the statement; no live waiter drops it
                // here; a receiver dropped after a successful send drops
                // the completed value inside the oneshot.
                let counted = CountedStream::new(s, self.cap_guard.drops.clone());
                if let Some(r) = self.pop_live() {
                    let _ = r.send(Ok(counted));
                } else {
                    // No live waiter: the opened stream is dropped
                    // unused — and reported by the wrapper's Drop.
                    drop(counted);
                }
                None
            }
            Poll::Ready(Err(e)) => {
                if let Some(r) = self.pop_live() {
                    let _ = r.send(Err(OpenFailure::Gone));
                }
                Some(e)
            }
            Poll::Pending => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;
    use tokio_util::compat::TokioAsyncReadCompatExt;

    fn channel() -> (
        OpenRequest,
        oneshot::Receiver<Result<CountedStream, OpenFailure>>,
    ) {
        oneshot::channel()
    }

    fn opener(cap: usize, transport_cap: usize) -> OutboundOpener {
        OutboundOpener::new(
            cap,
            transport_cap,
            Arc::new(AtomicUsize::new(0)),
            DataPauseGate::default(),
        )
    }

    fn cap_guard(transport_cap: usize) -> StreamCapGuard {
        StreamCapGuard::new(
            transport_cap,
            Arc::new(AtomicUsize::new(0)),
            DataPauseGate::default(),
        )
    }

    #[test]
    fn push_purges_closed_receivers_before_the_cap_check() {
        let mut opener = opener(2, 8);
        let (live_a, mut rx_a) = channel();
        let (waiter_b, rx_b) = channel();
        opener.push(live_a);
        opener.push(waiter_b);
        // Visitor B times out after queueing — its receiver closes
        // while the entry is still in the queue.
        drop(rx_b);
        // A new live waiter arrives at the cap: the dead entry must be
        // purged first, so the OLDEST LIVE waiter is not failed.
        let (live_c, _rx_c) = channel();
        opener.push(live_c);
        assert!(
            matches!(rx_a.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
            "live waiter A must not be rejected while a dead entry held a slot"
        );
    }

    #[test]
    fn pop_live_skips_closed_receivers_and_keeps_fifo_order() {
        let mut opener = opener(4, 8);
        let (w_1, rx_1) = channel();
        let (w_2, mut rx_2) = channel();
        let (w_3, rx_3) = channel();
        let (w_4, mut rx_4) = channel();
        opener.push(w_1);
        opener.push(w_2);
        opener.push(w_3);
        opener.push(w_4);
        // Visitors 1 and 3 time out AFTER queueing — their receivers
        // close while the entries are still in the queue.
        drop(rx_1);
        drop(rx_3);

        // The dead entries are skipped; the live waiters are served in
        // FIFO order.
        let first = opener.pop_live().expect("live waiter 2");
        let second = opener.pop_live().expect("live waiter 4");
        assert!(opener.pop_live().is_none(), "queue drained");
        drop(first);
        drop(second);
        // Receivers 2 and 4 were the live ones: their senders went to
        // them (dropping the sender resolves the receiver as Canceled).
        assert!(matches!(
            rx_2.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        assert!(matches!(
            rx_4.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
    }

    #[test]
    fn guard_never_pauses_below_the_cap() {
        let mut g = cap_guard(8);
        g.opened = 3;
        let now = Instant::now();
        for i in 0..10u64 {
            assert_eq!(g.guard(now + Duration::from_millis(i * 50)), Guard::Open);
        }
        assert!(!g.gate.is_paused(), "no pause below the cap");
    }

    #[test]
    fn guard_pauses_at_the_cap_then_recovers_or_rejects() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut g = StreamCapGuard::new(4, drops.clone(), DataPauseGate::default());
        let now = Instant::now();
        // Four opened streams, no confirmed drops: estimate == cap.
        g.opened = 4;
        // First wake at the cap: starts a pause cycle and holds.
        assert_eq!(g.guard(now), Guard::Hold);
        assert!(g.gate.is_paused(), "the cycle parks visitor data writes");
        // Within the bound: still holding.
        assert_eq!(g.guard(now + Duration::from_millis(50)), Guard::Hold);
        // Drops reported during the pause; bound expired: the snapshot
        // taken at pause start (0) is confirmed, the estimate stays at
        // the cap, so exactly one waiter is rejected.
        drops.store(2, Ordering::Relaxed);
        assert_eq!(g.guard(now + PAUSE_BOUND), Guard::Reject);
        // The next wake starts a new cycle (snapshot now includes the 2
        // reported drops) and holds again.
        assert_eq!(g.guard(now + PAUSE_BOUND), Guard::Hold);
        // That cycle confirms the 2 drops: the estimate recovers below
        // the cap and opens resume.
        assert_eq!(g.guard(now + 2 * PAUSE_BOUND), Guard::Open);
        assert_eq!(g.estimate(), 2);
    }

    #[tokio::test]
    async fn no_waiter_open_reports_the_drop_through_the_counter() {
        // A queued request whose visitor timed out (receiver closed)
        // leaves no live waiter: the opened stream is dropped unused,
        // and the RAII wrapper must report that drop exactly once —
        // the case the removed internal_drops counter used to cover.
        let drops = Arc::new(AtomicUsize::new(0));
        let mut o = OutboundOpener::new(4, 8, drops.clone(), DataPauseGate::default());
        let (req, rx) = oneshot::channel();
        o.push(req);
        drop(rx);
        let (a_io, _b_io) = tokio::io::duplex(1024);
        let mut conn =
            yamux::Connection::new(a_io.compat(), yamux::Config::default(), yamux::Mode::Server);
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            futures::future::poll_fn(|cx| std::task::Poll::Ready(o.poll_outbound(&mut conn, cx))),
        )
        .await
        .expect("poll_outbound must not park");
        assert!(err.is_none());
        assert_eq!(o.cap_guard.opened, 1);
        assert_eq!(
            drops.load(Ordering::Relaxed),
            1,
            "the no-waiter drop is reported exactly once"
        );
    }

    #[test]
    fn guard_reserves_one_slot_for_the_control_stream() {
        // The transport cap includes the one client-opened control
        // stream, but the estimate counts only server-outbound opens.
        // Without the reservation the guard would
        // still Open at estimate == transport_cap - 1 while the real
        // yamux count (estimate + control stream) is already AT the cap
        // — the fatal open. transport_cap 5 → outbound cap 4.
        let mut g = cap_guard(5);
        let now = Instant::now();
        // estimate 3 < outbound cap 4: open (real count 3 + 1 = 4 < 5, safe).
        g.opened = 3;
        assert_eq!(g.guard(now), Guard::Open);
        // estimate 4 == outbound cap 4: HOLD, not Open — the real count
        // would be 4 + 1 = 5 == transport cap, the fatal boundary.
        g.opened = 4;
        assert_eq!(g.guard(now), Guard::Hold);
        assert!(g.gate.is_paused(), "the boundary starts a pause cycle");
        // Pause expires with no drops confirmed: still at the cap →
        // reject one waiter gracefully instead of opening fatally.
        assert_eq!(g.guard(now + PAUSE_BOUND), Guard::Reject);
    }

    #[tokio::test]
    async fn reject_answers_all_queued_waiters_in_one_cycle() {
        // Regression: answering ONE waiter per Reject cycle reset the
        // pause each time, so N queued opens at the cap cost N
        // consecutive 100 ms data pauses. One cycle now rejects the
        // whole batch.
        let drops = Arc::new(AtomicUsize::new(0));
        let mut o = OutboundOpener::new(4, 4, drops.clone(), DataPauseGate::default());
        o.cap_guard.opened = 3; // estimate == outbound_cap (transport 4 − 1 control)
        let (w1, mut r1) = channel();
        let (w2, mut r2) = channel();
        let (w3, mut r3) = channel();
        o.push(w1);
        o.push(w2);
        o.push(w3);
        let (a_io, _b_io) = tokio::io::duplex(1024);
        let mut conn =
            yamux::Connection::new(a_io.compat(), yamux::Config::default(), yamux::Mode::Server);
        // First wake at the cap: the pause cycle starts, nobody is
        // answered yet.
        let err =
            futures::future::poll_fn(|cx| std::task::Poll::Ready(o.poll_outbound(&mut conn, cx)))
                .await;
        assert!(err.is_none());
        assert!(matches!(
            r1.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        // After the pause bound expires with no confirmed drops, the
        // WHOLE batch is rejected in one cycle.
        tokio::time::sleep(Duration::from_millis(150)).await;
        let err =
            futures::future::poll_fn(|cx| std::task::Poll::Ready(o.poll_outbound(&mut conn, cx)))
                .await;
        assert!(err.is_none());
        for rx in [&mut r1, &mut r2, &mut r3] {
            assert!(
                matches!(rx.try_recv(), Ok(Err(OpenFailure::AtCapacity))),
                "every queued waiter is rejected in the same cycle"
            );
        }
    }
}
