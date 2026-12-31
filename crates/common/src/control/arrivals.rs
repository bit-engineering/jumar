//! Read-time Pong arrival record, shared between the reader task and
//! the deadline enforcers (the server's arbitrator and both roles'
//! drive loops).
//!
//! A Pong frame is stamped at TCP read completion, then travels through
//! a bounded channel and a pending queue before the machine or the
//! arbitrator processes it. A deadline tick can overtake that journey —
//! on a multi-threaded runtime another worker can enqueue the arrival
//! record after the enforcer's drain, and a frame channeled while
//! earlier pending events await queues behind an already-queued tick.
//! The reader therefore records every Pong arrival here SYNCHRONOUSLY
//! at read time (before any channel send), and the enforcers reconcile
//! this record before expiring a ping or probe it answers.
//!
//! Bounded growth: inflow is rate-limited by the reader's per-connection
//! frame budget (10/s sustained, burst 64), and entries are TTL-pruned
//! on every enforcer tick ([`arrival_ttl`]). A peer can only degrade
//! its OWN connection's records — entries are keyed by connection, and
//! a sprayed nonce that predates the ping it guesses fails the
//! enforcers' postdating guard, so spraying buys no liveness.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::timing::DRIVER_TICK;

/// Retention window for arrival records: an entry is created at read
/// time and must survive until the enforcer's expiry tick for the ping
/// it answers (up to one liveness timeout after creation) plus the
/// deferral re-checks while the Pong event is still queued behind
/// stalled earlier work (bounded by the write stall timeout, one more
/// liveness timeout), plus tick granularity margin.
pub fn arrival_ttl(liveness_timeout: Duration) -> Duration {
    liveness_timeout
        .saturating_mul(2)
        .saturating_add(DRIVER_TICK.saturating_mul(2))
}

/// (connection, nonce) → earliest read-completion stamp. Cloneable
/// handle; cloning shares the same map.
#[derive(Clone, Default)]
pub struct PongArrivals {
    inner: Arc<Mutex<HashMap<(u64, u64), Instant>>>,
}

impl PongArrivals {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an arrival at read completion, before any channel send.
    /// Keeps the EARLIEST stamp per key — a duplicate nonce spray must
    /// not overwrite timely proof with a later, losing timestamp.
    pub fn record(&self, conn: u64, nonce: u64, at: Instant) {
        let mut map = self.inner.lock().unwrap();
        map.entry((conn, nonce))
            .and_modify(|first| *first = (*first).min(at))
            .or_insert(at);
    }

    /// The earliest recorded arrival for one key, if any.
    pub fn get(&self, conn: u64, nonce: u64) -> Option<Instant> {
        self.inner.lock().unwrap().get(&(conn, nonce)).copied()
    }

    /// Drop one entry once an enforcer has consumed it through another
    /// path (the arbitrator's mailbox record).
    pub fn remove(&self, conn: u64, nonce: u64) {
        self.inner.lock().unwrap().remove(&(conn, nonce));
    }

    /// Snapshot all entries of one connection (nonce → earliest stamp)
    /// for the drive loop's tick reconciliation.
    pub fn snapshot_for(&self, conn: u64) -> HashMap<u64, Instant> {
        self.inner
            .lock()
            .unwrap()
            .iter()
            .filter(|((c, _), _)| *c == conn)
            .map(|((_, nonce), at)| (*nonce, *at))
            .collect()
    }

    /// Drop entries older than `ttl` — the bounded-growth pass, run on
    /// every enforcer tick.
    pub fn prune(&self, now: Instant, ttl: Duration) {
        self.inner
            .lock()
            .unwrap()
            .retain(|_, at| now.saturating_duration_since(*at) < ttl);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_keeps_the_earliest_stamp() {
        let a = PongArrivals::new();
        let t0 = Instant::now();
        a.record(1, 7, t0 + Duration::from_secs(5));
        a.record(1, 7, t0 + Duration::from_secs(2));
        a.record(1, 7, t0 + Duration::from_secs(9));
        assert_eq!(a.get(1, 7), Some(t0 + Duration::from_secs(2)));
    }

    #[test]
    fn keys_are_per_connection() {
        let a = PongArrivals::new();
        let t0 = Instant::now();
        a.record(1, 7, t0);
        a.record(2, 7, t0 + Duration::from_secs(1));
        assert_eq!(a.get(1, 7), Some(t0));
        assert_eq!(a.get(2, 7), Some(t0 + Duration::from_secs(1)));
        assert_eq!(a.get(3, 7), None);
        let snap = a.snapshot_for(2);
        assert_eq!(snap.len(), 1);
        assert_eq!(snap.get(&7), Some(&(t0 + Duration::from_secs(1))));
    }

    #[test]
    fn remove_drops_one_entry() {
        let a = PongArrivals::new();
        let t0 = Instant::now();
        a.record(1, 7, t0);
        a.remove(1, 7);
        assert_eq!(a.get(1, 7), None);
    }

    #[test]
    fn prune_drops_only_expired_entries() {
        let a = PongArrivals::new();
        let t0 = Instant::now();
        a.record(1, 1, t0);
        a.record(1, 2, t0 + Duration::from_secs(10));
        a.prune(t0 + Duration::from_secs(20), Duration::from_secs(15));
        assert_eq!(a.get(1, 1), None);
        assert_eq!(a.get(1, 2), Some(t0 + Duration::from_secs(10)));
    }

    #[test]
    fn ttl_covers_timeout_plus_deferral_rechecks() {
        let ttl = arrival_ttl(Duration::from_secs(15));
        assert!(ttl >= Duration::from_secs(30));
        assert!(ttl <= Duration::from_secs(32));
    }
}
