//! Edge limiters (issues #13, #3, #5): per-source-IP connection limits,
//! token-bucket rate limits, and auth-failure tracking.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use parking_lot::Mutex;
use std::time::{Duration, Instant};

/// Upper bound for per-IP tracker maps (rate buckets, failure windows) so a
/// botnet cannot grow memory without bound. On overflow the OLDEST entries
/// are evicted (#74) — never a wholesale clear, which would reset every
/// client's rate bucket and auth-failure counter at once. With /64 keying
/// (#20) reaching this needs 10k distinct /64 networks, not 10k addresses.
const MAX_TRACKED_IPS: usize = 10_000;

/// Evict the oldest ~10% of entries when the map is over the cap (#74).
/// `age` extracts the recency timestamp from a value. Evicting a batch
/// (not one entry) keeps the O(n) scan off the hot path while over the
/// cap. Idle entries go first — an active attacker's bucket stays recent
/// and keeps its (empty) state, which is exactly the semantics a
/// wholesale clear destroyed.
fn evict_oldest<V>(map: &mut HashMap<IpAddr, V>, age: impl Fn(&V) -> Instant) {
    if map.len() <= MAX_TRACKED_IPS {
        return;
    }
    let remove_count = (map.len() / 10).max(1);
    let mut by_age: Vec<(Instant, IpAddr)> = map.iter().map(|(k, v)| (age(v), *k)).collect();
    by_age.sort_unstable_by_key(|(t, _)| *t);
    for (_, k) in by_age.into_iter().take(remove_count) {
        map.remove(&k);
    }
}

/// Limiter key for a source address (#20): canonicalize FIRST (IPv4-mapped
/// IPv6 ::ffff:a.b.c.d → a.b.c.d, so IPv4 visitors on a dual-stack listener
/// do not all collapse into one bucket), then key IPv6 by /64 network — a
/// host normally controls a whole /64, so keying by full address lets one
/// attacker rotate source addresses to bypass every per-IP limit. Done
/// inside the limiters so no call site can forget it; logs keep the real
/// address.
pub(crate) fn limit_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets[8..].fill(0);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
    }
}

// ---------------------------------------------------------------------------
// Per-source stream budget within one client connection (#201)
// ---------------------------------------------------------------------------

/// #201: per-source-IP stream budget WITHIN one client connection. The
/// per-client stream pool (`max_streams_per_client`) is shared by ALL of
/// the client's routes — without a per-source cap, a few addresses
/// holding idle (passthrough) streams fill the pool and starve every
/// other route of that client (round-5 external review M1: 4 IPs × 64
/// connections took down a whole mail client via its SMTP port).
///
/// Keyed like every other per-IP limit (`limit_key`: canonicalize first,
/// IPv6 by /64 #20). The count map only holds sources with live streams
/// and entries are removed when the count returns to zero, so address
/// rotation cannot grow it without bound. `limit == 0` disables the
/// budget (every acquire succeeds, nothing is counted).
pub struct IpStreamBudget {
    limit: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

/// A held per-source stream slot; releases on drop.
pub struct IpStreamPermit {
    budget: Arc<IpStreamBudget>,
    key: IpAddr,
    armed: bool,
}

impl IpStreamBudget {
    pub fn new(limit: usize) -> Self {
        IpStreamBudget {
            limit,
            counts: Mutex::new(HashMap::new()),
        }
    }

    /// Acquire one stream slot for `ip`. Returns None when this source
    /// already holds `limit` streams on this client connection.
    pub fn acquire(self: &Arc<Self>, ip: IpAddr) -> Option<IpStreamPermit> {
        if self.limit == 0 {
            return Some(IpStreamPermit {
                budget: Arc::clone(self),
                key: ip,
                armed: false,
            });
        }
        let key = limit_key(ip);
        let mut counts = self.counts.lock();
        let count = counts.entry(key).or_insert(0);
        if *count >= self.limit {
            return None;
        }
        *count += 1;
        drop(counts);
        Some(IpStreamPermit {
            budget: Arc::clone(self),
            key,
            armed: true,
        })
    }

    /// Current number of tracked sources (test/inspection helper).
    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.counts.lock().len()
    }
}

impl Drop for IpStreamPermit {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut counts = self.budget.counts.lock();
        if let Some(count) = counts.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Edge limiters (issues #13, #3, #5)
// ---------------------------------------------------------------------------

/// Per-source-IP concurrent connection limit. The guard decrements on drop,
/// so a connection slot is held for exactly the connection's lifetime.
///
/// #82/C7: unlike the rate/failure maps, `counts` deliberately has NO
/// MAX_TRACKED_IPS bound — an entry exists only while a connection is
/// open (guards self-remove on drop), so the map is bounded by actual
/// open connections (each already holding a socket and a task), not by
/// history. A cap here would evict live accounting and corrupt the
/// per-IP counts, protecting nothing.
pub struct ConnLimiter {
    max: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

pub struct ConnGuard {
    ip: IpAddr,
    limiter: Arc<ConnLimiter>,
}

impl ConnLimiter {
    pub fn new(max: usize) -> Self {
        Self {
            max,
            counts: Mutex::new(HashMap::new()),
        }
    }

    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        let ip = limit_key(ip);
        let mut counts = self.counts.lock();
        let c = counts.entry(ip).or_insert(0);
        if *c >= self.max {
            return None;
        }
        *c += 1;
        Some(ConnGuard {
            ip,
            limiter: Arc::clone(self),
        })
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut counts = self.limiter.counts.lock();
        if let Some(c) = counts.get_mut(&self.ip) {
            *c -= 1;
            if *c == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

/// Per-source-IP token bucket. `burst` is ten seconds of rate (min 5), so
/// short legitimate bursts (a browser opening connections, a stack
/// restarting) pass while sustained floods are held to the configured rate.
pub struct RateLimiter {
    rate_per_sec: f64,
    burst: f64,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

impl RateLimiter {
    pub fn new(rate_per_sec: f64) -> Self {
        Self {
            rate_per_sec,
            burst: (rate_per_sec * 10.0).max(5.0),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        let ip = limit_key(ip);
        let mut buckets = self.buckets.lock();
        evict_oldest(&mut buckets, |b| b.last);
        let b = buckets.entry(ip).or_insert_with(|| Bucket {
            tokens: self.burst,
            last: Instant::now(),
        });
        let now = Instant::now();
        b.tokens = (b.tokens + now.duration_since(b.last).as_secs_f64() * self.rate_per_sec)
            .min(self.burst);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Per-source-IP bad-token failure counter over a fixed window (issue #5).
/// Over the threshold, bad-token handshakes get 429 instead of 401; valid
/// tokens are never affected (a successful auth resets the counter).
pub struct FailureTracker {
    threshold: u32,
    window: Duration,
    inner: Mutex<HashMap<IpAddr, FailWindow>>,
}

struct FailWindow {
    count: u32,
    start: Instant,
}

impl FailureTracker {
    pub fn new(threshold: u32, window: Duration) -> Self {
        Self {
            threshold,
            window,
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Record a failure; returns true when the IP is over the threshold.
    pub fn record(&self, ip: IpAddr) -> bool {
        let ip = limit_key(ip);
        let mut inner = self.inner.lock();
        evict_oldest(&mut inner, |w| w.start);
        let w = inner.entry(ip).or_insert_with(|| FailWindow {
            count: 0,
            start: Instant::now(),
        });
        if w.start.elapsed() > self.window {
            w.count = 0;
            w.start = Instant::now();
        }
        w.count += 1;
        w.count > self.threshold
    }

    pub fn reset(&self, ip: IpAddr) {
        self.inner.lock().remove(&limit_key(ip));
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(octet: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, octet])
    }

    #[test]
    fn conn_limiter_bounds_concurrent_connections_per_ip() {
        let limiter = Arc::new(ConnLimiter::new(2));
        let g1 = limiter.try_acquire(ip(1)).unwrap();
        let g2 = limiter.try_acquire(ip(1)).unwrap();
        assert!(
            limiter.try_acquire(ip(1)).is_none(),
            "third concurrent conn refused"
        );
        // A different IP is unaffected.
        assert!(limiter.try_acquire(ip(2)).is_some());
        // Dropping a guard frees the slot.
        drop(g1);
        assert!(limiter.try_acquire(ip(1)).is_some());
        drop(g2);
    }

    #[test]
    fn conn_limiter_removes_empty_entries() {
        let limiter = Arc::new(ConnLimiter::new(1));
        let g = limiter.try_acquire(ip(1)).unwrap();
        drop(g);
        assert!(limiter.counts.lock().is_empty());
    }

    #[test]
    fn rate_limiter_allows_burst_then_throttles() {
        // 0.1 tokens/sec -> burst = max(5, 0.1*10) = 5.
        let limiter = RateLimiter::new(0.1);
        for _ in 0..5 {
            assert!(limiter.allow(ip(1)), "burst token should be available");
        }
        assert!(!limiter.allow(ip(1)), "burst exhausted -> throttled");
        // Another IP has its own bucket.
        assert!(limiter.allow(ip(2)));
    }

    #[test]
    fn rate_limiter_refills_over_time() {
        // 1 token/sec -> burst = max(5, 1*10) = 10.
        let limiter = RateLimiter::new(1.0);
        for _ in 0..10 {
            assert!(limiter.allow(ip(1)));
        }
        assert!(!limiter.allow(ip(1)));
        std::thread::sleep(Duration::from_millis(1100));
        assert!(limiter.allow(ip(1)), "one token refilled after ~1s");
        assert!(!limiter.allow(ip(1)));
    }

    #[test]
    fn failure_tracker_thresholds_and_resets() {
        let tracker = FailureTracker::new(2, Duration::from_secs(60));
        assert!(!tracker.record(ip(1)), "failure 1: under threshold");
        assert!(!tracker.record(ip(1)), "failure 2: at threshold, still 401");
        assert!(tracker.record(ip(1)), "failure 3: over threshold -> 429");
        assert!(tracker.record(ip(1)), "further failures stay over");
        // A successful auth resets the counter.
        tracker.reset(ip(1));
        assert!(!tracker.record(ip(1)));
        // Other IPs are unaffected.
        assert!(!tracker.record(ip(2)));
    }

    #[test]
    fn failure_tracker_window_expires() {
        let tracker = FailureTracker::new(1, Duration::from_millis(50));
        assert!(!tracker.record(ip(1)));
        assert!(tracker.record(ip(1)));
        std::thread::sleep(Duration::from_millis(60));
        assert!(!tracker.record(ip(1)), "window expired -> counter reset");
    }

    #[test]
    fn failure_tracker_overflow_evicts_oldest_not_all() {
        // #74: overflow must not wipe every counter. A recently active IP
        // keeps its failure count across evictions; only idle entries go.
        let tracker = FailureTracker::new(2, Duration::from_secs(3600));
        for i in 0..(MAX_TRACKED_IPS as u32 + 100) {
            tracker.record(fill_ip(11, i));
        }
        assert!(
            tracker.inner.lock().len() <= MAX_TRACKED_IPS + 100,
            "map stays bounded"
        );
        // Active IP: two failures recorded recently.
        let active = ip(1);
        tracker.record(active);
        tracker.record(active);
        // Force further evictions with fresh (newer) entries.
        for i in 0..2000u32 {
            tracker.record(fill_ip(12, i));
        }
        // The active IP was touched recently, so it is not among the
        // oldest — its counter survived and the third failure trips 429.
        // (A wholesale clear would have reset it to 1 -> still 401.)
        assert!(
            tracker.record(active),
            "recently active IP keeps its counter across overflow"
        );
    }

    #[test]
    fn rate_limiter_overflow_evicts_oldest_not_all() {
        // #74: an exhausted bucket of a recently active IP must not be
        // reset to a full burst by overflow evictions.
        let limiter = RateLimiter::new(0.0001); // burst = max(5, ...) = 5
                                                // Fill past the cap first (triggering evictions), so the IPs
                                                // touched afterwards are the most recent ones.
        for i in 0..(MAX_TRACKED_IPS as u32 + 100) {
            limiter.allow(fill_ip(11, i));
        }
        assert!(
            limiter.buckets.lock().len() <= MAX_TRACKED_IPS + 100,
            "map stays bounded"
        );
        // Exhaust ip(1)'s burst — it is now one of the most recent entries.
        for _ in 0..5 {
            assert!(limiter.allow(ip(1)));
        }
        assert!(!limiter.allow(ip(1)), "burst exhausted");
        // Force further evictions with newer entries; ip(1) is newer than
        // the fill IPs, so it is not among the oldest and survives.
        for i in 0..2000u32 {
            limiter.allow(fill_ip(12, i));
        }
        // ip(1)'s bucket survived with ~0 tokens (refill at this rate is
        // negligible). A wholesale clear would have given it a fresh full
        // burst -> allowed.
        assert!(
            !limiter.allow(ip(1)),
            "exhausted bucket of a recent IP survives overflow"
        );
    }

    fn v6(last: u8) -> IpAddr {
        // 2001:db8::xx — same /64 for all values of `last`.
        IpAddr::from([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last,
        ])
    }

    /// Many distinct IPv4 addresses for overflow tests, from a different
    /// /8 than the `ip()` helper so test IPs never collide with fill IPs.
    fn fill_ip(net: u8, i: u32) -> IpAddr {
        IpAddr::from([net, (i >> 16) as u8, (i >> 8) as u8, i as u8])
    }

    #[test]
    fn limit_key_canonicalizes_then_masks_to_64() {
        // IPv4 passes through unchanged.
        assert_eq!(limit_key(ip(7)), ip(7));
        // IPv4-mapped IPv6 canonicalizes to plain IPv4 FIRST — without this
        // step every IPv4 visitor on a dual-stack listener would collapse
        // into the single ::/64 bucket.
        let mapped: IpAddr = "::ffff:10.0.0.7".parse().unwrap();
        assert_eq!(limit_key(mapped), ip(7));
        // IPv6 addresses within one /64 share a key...
        assert_eq!(limit_key(v6(1)), limit_key(v6(200)));
        assert_eq!(limit_key(v6(1)), "2001:db8::".parse::<IpAddr>().unwrap());
        // ...but different /64s do not.
        let other: IpAddr = "2001:db9::1".parse().unwrap();
        assert_ne!(limit_key(v6(1)), limit_key(other));
    }

    #[test]
    fn ipv6_rotation_within_64_shares_one_bucket() {
        // #20: rotating source addresses inside a /64 must not bypass limits.
        let limiter = Arc::new(ConnLimiter::new(1));
        let _g = limiter.try_acquire(v6(1)).unwrap();
        assert!(
            limiter.try_acquire(v6(2)).is_none(),
            "second address in the same /64 must share the connection slot"
        );

        let rate = RateLimiter::new(0.1); // burst 5
        for i in 0..5 {
            assert!(rate.allow(v6(i)), "burst token {i} should be available");
        }
        assert!(
            !rate.allow(v6(99)),
            "rotated address in the same /64 must be throttled"
        );

        let tracker = FailureTracker::new(2, Duration::from_secs(60));
        assert!(!tracker.record(v6(1)));
        assert!(!tracker.record(v6(2)));
        assert!(
            tracker.record(v6(3)),
            "failures from rotated addresses in one /64 accumulate"
        );
    }

    #[test]
    fn mapped_ipv4_visitors_do_not_collapse_into_one_bucket() {
        // The #20 trap: without canonicalizing first, ::ffff:a.b.c.d and
        // ::ffff:e.f.g.h would both mask to ::/64 and share every limit.
        let limiter = Arc::new(ConnLimiter::new(1));
        let a: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        let b: IpAddr = "::ffff:10.0.0.2".parse().unwrap();
        let _ga = limiter.try_acquire(a).unwrap();
        assert!(
            limiter.try_acquire(b).is_some(),
            "different IPv4 visitors must keep separate slots"
        );
        // ...and a mapped address shares its plain-IPv4 bucket.
        assert!(
            limiter.try_acquire(ip(1)).is_none(),
            "::ffff:10.0.0.1 and 10.0.0.1 are the same visitor"
        );
    }

    #[test]
    fn handshake_cap_boot_burst_converges_in_batches() {
        // #169: 25 same-IP clients (a docker-host boot burst) against a
        // handshake cap of 8, fail-fast + retry rounds (mirrors the
        // client's reconnect backoff): every client connects within
        // ceil(25/8) = 4 rounds, never more than 8 handshakes at once.
        let limiter = Arc::new(ConnLimiter::new(8));
        let mut connected = 0usize;
        let mut rounds = 0usize;
        while connected < 25 && rounds < 8 {
            rounds += 1;
            // Only 25 clients exist — a batch never exceeds the remaining
            // supply (the cap bounds concurrency, not the total).
            let remaining = 25 - connected;
            let mut batch = Vec::new();
            while batch.len() < remaining {
                let Some(g) = limiter.try_acquire(ip(1)) else {
                    break;
                };
                batch.push(g);
            }
            assert!(batch.len() <= 8, "cap never exceeded");
            // Each batch handshakes (sub-second) and releases at auth.
            connected += batch.len();
            drop(batch);
        }
        assert_eq!(connected, 25, "all boot clients eventually connect");
        assert!(rounds <= 4, "converges within ceil(25/8) rounds");
    }

    #[test]
    fn handshake_cap_flood_isolation_per_ip_and_per_64() {
        // #169: one source's flood holds only its OWN handshake slots —
        // it cannot block clients connecting from other IPs (/64s).
        let limiter = Arc::new(ConnLimiter::new(8));
        // Attacker fills all 8 slots of its IPv4 address.
        let held: Vec<_> = (0..8)
            .map(|_| limiter.try_acquire(ip(1)).unwrap())
            .collect();
        assert!(limiter.try_acquire(ip(1)).is_none(), "attacker capped");
        // A victim on a different IPv4 address connects fine.
        assert!(
            limiter.try_acquire(ip(2)).is_some(),
            "victim on another IP unaffected"
        );
        // IPv6: the attacker's whole /64 is one bucket...
        let v6_held: Vec<_> = (0..8)
            .map(|_| limiter.try_acquire(v6(1)).unwrap())
            .collect();
        assert!(
            limiter.try_acquire(v6(200)).is_none(),
            "same /64 shares the bucket"
        );
        // ...but a different /64 is unaffected.
        let other64: IpAddr = "2001:db9::1".parse().unwrap();
        assert!(
            limiter.try_acquire(other64).is_some(),
            "other /64 unaffected"
        );
        drop(held);
        drop(v6_held);
    }

    #[test]
    fn ip_stream_budget_caps_per_source_and_releases_on_drop() {
        // #201: one source holds at most `limit` streams on a client
        // connection; dropping permits frees slots again.
        let budget = Arc::new(IpStreamBudget::new(2));
        let a = ip(1);
        let p1 = budget.acquire(a).unwrap();
        let p2 = budget.acquire(a).unwrap();
        assert!(
            budget.acquire(a).is_none(),
            "third stream from one source refused"
        );
        // A different source is unaffected.
        let q = budget.acquire(ip(2)).unwrap();
        // IPv6: the whole /64 shares one budget...
        let v6a = budget.acquire(v6(1)).unwrap();
        let v6b = budget.acquire(v6(1)).unwrap();
        assert!(
            budget.acquire(v6(200)).is_none(),
            "same /64 shares the budget"
        );
        // ...but a different /64 has its own.
        let other64: IpAddr = "2001:db9::1".parse().unwrap();
        let o = budget.acquire(other64).unwrap();
        assert_eq!(budget.tracked(), 4, "four sources tracked");
        // Release on drop: slots free up again.
        drop(p1);
        let p3 = budget.acquire(a).unwrap();
        assert!(budget.acquire(a).is_none(), "slot taken again");
        // All permits dropped → every entry removed; rotation cannot
        // grow the map without bound.
        drop(p2);
        drop(p3);
        drop(q);
        drop(v6a);
        drop(v6b);
        drop(o);
        assert_eq!(budget.tracked(), 0, "zero-count entries are removed");
    }

    #[test]
    fn ip_stream_budget_zero_disables() {
        // #201: limit 0 = off — every acquire succeeds, nothing counted.
        let budget = Arc::new(IpStreamBudget::new(0));
        let held: Vec<_> = (0..100).map(|_| budget.acquire(ip(1)).unwrap()).collect();
        assert_eq!(held.len(), 100);
        assert_eq!(budget.tracked(), 0, "disabled budget tracks nothing");
    }

    #[test]
    fn ip_stream_budget_canonicalizes_mapped_addresses() {
        // #201: ::ffff:a.b.c.d and a.b.c.d share one budget (#20 keying).
        let budget = Arc::new(IpStreamBudget::new(1));
        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
        let _p = budget.acquire(v4).unwrap();
        assert!(
            budget.acquire(mapped).is_none(),
            "mapped and plain IPv4 share the budget"
        );
    }
}
