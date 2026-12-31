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
//! Bounded growth: entries are sharded per connection, each shard has
//! a fixed entry cap ([`MAX_ENTRIES_PER_CONN`]) enforced in `record`
//! itself — so growth is bounded even when enforcer ticks are delayed —
//! and entries are additionally TTL-pruned on every enforcer tick
//! ([`arrival_ttl`]). A peer can only degrade its OWN connection's
//! records — entries are keyed by connection, and a sprayed nonce that
//! predates the ping it guesses fails the enforcers' postdating guard,
//! so spraying buys no liveness.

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

/// Fixed per-connection entry cap, enforced in `record` so growth is
/// bounded even when enforcer ticks are delayed. Sized above the
/// legitimate peak (outstanding probes ≤ 64, a few outstanding pings,
/// queued Pong frames bounded by the reader channel) with margin;
/// a nonce spray at the default frame budget reaches ~374 entries over
/// one TTL, so the cap also trims spray accumulation.
pub(crate) const MAX_ENTRIES_PER_CONN: usize = 256;

/// connection → (nonce → earliest read-completion stamp). Cloneable
/// handle; cloning shares the same map. Sharded per connection so a
/// snapshot or point lookup never scans other connections' entries.
#[derive(Clone, Default)]
pub struct PongArrivals {
    inner: Arc<Mutex<HashMap<u64, HashMap<u64, Instant>>>>,
}

impl PongArrivals {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an arrival at read completion, before any channel send.
    /// Keeps the EARLIEST stamp per key — a duplicate nonce spray must
    /// not overwrite timely proof with a later, losing timestamp. At
    /// the per-connection cap, evicts the oldest stamp first: under a
    /// nonce spray the oldest entries are the sprayed ones, while a
    /// legitimate answer is always recent.
    pub fn record(&self, conn: u64, nonce: u64, at: Instant) {
        let mut outer = self.inner.lock().unwrap();
        let shard = outer.entry(conn).or_default();
        if shard.len() >= MAX_ENTRIES_PER_CONN && !shard.contains_key(&nonce) {
            if let Some(oldest) = shard.iter().min_by_key(|(_, at)| *at).map(|(n, _)| *n) {
                shard.remove(&oldest);
            }
        }
        shard
            .entry(nonce)
            .and_modify(|first| *first = (*first).min(at))
            .or_insert(at);
    }

    /// The earliest recorded arrival for one key, if any. Point lookup
    /// into the connection's own shard.
    pub fn get(&self, conn: u64, nonce: u64) -> Option<Instant> {
        self.inner.lock().unwrap().get(&conn)?.get(&nonce).copied()
    }

    /// Drop one entry once an enforcer has consumed it through another
    /// path (the arbitrator's mailbox record). Empty shards are dropped
    /// so connection churn cannot grow the outer map.
    pub fn remove(&self, conn: u64, nonce: u64) {
        let mut outer = self.inner.lock().unwrap();
        let empty = match outer.get_mut(&conn) {
            Some(shard) => {
                shard.remove(&nonce);
                shard.is_empty()
            }
            None => false,
        };
        if empty {
            outer.remove(&conn);
        }
    }

    /// Snapshot one connection's entries (nonce → earliest stamp) for
    /// the drive loop's tick reconciliation: a clone of just that
    /// connection's small shard, never a scan of the whole map.
    pub fn snapshot_for(&self, conn: u64) -> HashMap<u64, Instant> {
        self.inner
            .lock()
            .unwrap()
            .get(&conn)
            .cloned()
            .unwrap_or_default()
    }

    /// Drop entries older than `ttl` — the TTL pass, run on every
    /// enforcer tick. Empty shards are dropped with them.
    pub fn prune(&self, now: Instant, ttl: Duration) {
        self.inner.lock().unwrap().retain(|_, shard| {
            shard.retain(|_, at| now.saturating_duration_since(*at) < ttl);
            !shard.is_empty()
        });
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

    #[test]
    fn record_enforces_the_per_connection_cap_evicting_oldest() {
        let a = PongArrivals::new();
        let t0 = Instant::now();
        for i in 0..MAX_ENTRIES_PER_CONN + 10 {
            a.record(1, i as u64, t0 + Duration::from_millis(i as u64));
        }
        let snap = a.snapshot_for(1);
        assert_eq!(snap.len(), MAX_ENTRIES_PER_CONN, "the cap holds");
        // The oldest stamps were evicted first.
        assert_eq!(a.get(1, 0), None, "the oldest entry was evicted");
        assert_eq!(
            a.get(1, (MAX_ENTRIES_PER_CONN + 9) as u64),
            Some(t0 + Duration::from_millis((MAX_ENTRIES_PER_CONN + 9) as u64)),
            "the newest entry survives"
        );
        // Other connections are unaffected.
        a.record(2, 1, t0);
        assert_eq!(a.snapshot_for(2).len(), 1);
        assert_eq!(a.snapshot_for(1).len(), MAX_ENTRIES_PER_CONN);
    }

    #[test]
    fn remove_drops_empty_shards() {
        let a = PongArrivals::new();
        let t0 = Instant::now();
        a.record(1, 7, t0);
        a.remove(1, 7);
        assert_eq!(a.get(1, 7), None);
        assert!(a.snapshot_for(1).is_empty(), "the empty shard is gone");
        // Recording again starts a fresh shard.
        a.record(1, 8, t0);
        assert_eq!(a.snapshot_for(1).len(), 1);
    }
}
