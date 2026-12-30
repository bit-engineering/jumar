//! The bounded stream-open request queue (#150): a dumb container with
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
/// entries without bound (#150).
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

    /// Queue one request. At the cap, fail the OLDEST waiter promptly
    /// (the send fails silently if that visitor already timed out and
    /// left) and take the new request — the queue stays bounded.
    pub(super) fn push(&mut self, req: OpenRequest) {
        if self.pending.len() >= self.cap {
            if let Some(stale) = self.pending.pop_front() {
                let _ = stale.send(None);
            }
        }
        self.pending.push_back(req);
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
                let r = self.pending.pop_front().expect("non-empty");
                let _ = r.send(Some(s));
                None
            }
            Poll::Ready(Err(e)) => {
                let r = self.pending.pop_front().expect("non-empty");
                let _ = r.send(None);
                Some(e)
            }
            Poll::Pending => None,
        }
    }
}
