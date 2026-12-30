//! The bounded stream-open request queue: a dumb container with
//! push and poll_outbound only — no other behavior. The cap equals the
//! per-client stream limit: every queued request corresponds to a
//! visitor holding a stream permit, so legitimate load never reaches it.

use std::collections::VecDeque;
use std::task::{Context, Poll};

use futures::io::{AsyncRead, AsyncWrite};

use crate::state::OpenRequest;

/// Bounded queue of pending stream-open requests. Timed-out visitors
/// leave their OpenRequest behind (the oneshot receiver is dropped), so
/// without a cap a slow driver plus visitor churn would accumulate
/// entries without bound.
pub(super) struct OutboundOpener {
    pending: VecDeque<OpenRequest>,
    cap: usize,
}

impl OutboundOpener {
    pub(super) fn new(cap: usize) -> Self {
        OutboundOpener {
            pending: VecDeque::new(),
            cap,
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
                let _ = stale.send(None);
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
    /// with the connection context (the waiter itself only learns
    /// `None`, which the edge maps to its generic rejection).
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
        match conn.poll_new_outbound(cx) {
            Poll::Ready(Ok(s)) => {
                // No live waiter: the opened stream is dropped unused.
                if let Some(r) = self.pop_live() {
                    let _ = r.send(Some(s));
                }
                None
            }
            Poll::Ready(Err(e)) => {
                if let Some(r) = self.pop_live() {
                    let _ = r.send(None);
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

    fn channel() -> (OpenRequest, oneshot::Receiver<Option<yamux::Stream>>) {
        oneshot::channel()
    }

    #[test]
    fn push_purges_closed_receivers_before_the_cap_check() {
        let mut opener = OutboundOpener::new(2);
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
        let mut opener = OutboundOpener::new(4);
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
}
